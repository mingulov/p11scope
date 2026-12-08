# SPDX-License-Identifier: GPL-3.0-or-later
# SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
"""Caller inventory via rustc's own migration lint.

Prepends a same-line ``#[deprecated]`` to each live
``MIRRORS.toml`` declaration in one hardlinked scratch tree (nothing
is renamed, so every target compiles), runs one
``cargo check --message-format=json`` per feature config, and collects
the ``deprecated`` diagnostics. Each diagnostic names its resolved
item canonically with an exact primary span, so uses attribute by
resolution: aliased imports, glob imports, method calls, enum
variants, const patterns and macro arguments all resolve precisely,
while shadowed locals and foreign same-named items stay silent.

Stdout is the pinned artifact: ``item:count`` per mirrored item,
sorted, one row per item (``caller_counts.tsv``). Counts survive
code moves (a move deletes here and adds there, net zero) while a
lost caller drops its item's count and a new caller raises it.
``--sites-out`` writes the live ``path:line:U:item`` site list for
the switch; it is generated on demand, never pinned.

Fail-closed throughout: marker lines must declare their item, every
diagnostic must attribute to a mirrored item, error-level output
refuses (a broken tree suppresses warnings), and foreign spans
refuse. Coverage is an allowlist: reverse dependents must be
workspace members on a direct, unconditional, non-optional edge,
in featureless members with no required-features targets and no
re-export of the root; declarations must be unique per file; no
``allow``/``expect`` of ``deprecated``/``warnings`` may sit in
compiled code; inherited lint-silencing flags refuse. No ``syn``
facts, no import rewriting, no rename/break cycles: one tree,
four checks.
"""

import argparse
import json
import os
import re
import shlex
import shutil
import subprocess
import sys
import tempfile
import time

try:
    import tomllib
except ImportError:
    tomllib = None  # refused at use: manifests need a TOML parser

ATTR = '#[deprecated(note = "records-inventory-probe")] '

DECL_KEYWORDS = ("fn", "const", "static", "struct", "enum", "union", "type")

# Mirrored types whose own declaration and same-file impl blocks are
# not callers (derived from MIRRORS kinds at runtime; listed here for
# the reader): CoverageNote, DeferredReason, RefusalKind,
# ScanStopKind, Skipped, UnknownReason, UseCoverage.


class Refusal(Exception):
    """Typed fail-closed refusal (exit 2, never a guess)."""

    def __init__(self, reason, detail=""):
        super().__init__(f"{reason}: {detail}" if detail else reason)
        self.reason = reason


def _elapsed(start):
    """Whole seconds since `start` (stderr phase/check timing)."""
    return f"{time.monotonic() - start:.0f}s"


def parse_mirrors(path):
    """[(old_file, item)] for `live = true` rows, in file order."""
    rows = []
    old_file, item, live = None, None, False
    with open(path) as handle:
        for line in handle:
            stripped = line.strip()
            if stripped == "[[mirrors]]":
                if old_file is not None and live:
                    rows.append((old_file, item))
                old_file, item, live = None, None, False
                continue
            match = re.match(r'old_file = "(.*)"', stripped)
            if match:
                old_file = match.group(1)
            match = re.match(r'item = "(.*)"', stripped)
            if match:
                item = match.group(1)
            if stripped == "live = true":
                live = True
    if old_file is not None and live:
        rows.append((old_file, item))
    if not rows:
        raise Refusal("probe-no-mirrors", f"{path} has no live rows")
    return rows


def parse_markers(path):
    """{(file, item): line} from CALLERS.md PORTED rows."""
    markers = {}
    with open(path) as handle:
        for line in handle:
            line = line.strip()
            if not line.startswith("|"):
                continue
            cells = [cell.strip() for cell in line.strip("|").split("|")]
            if len(cells) != 3 or not cells[1:]:
                continue
            if not re.match(r"^PORTED\b", cells[2]):
                continue
            found = re.findall(r"`([^`]+\.rs):(\d+)`", cells[0])
            names_cell = re.sub(r"`[^`]+\.rs:\d+`", "", cells[0])
            names = []
            for span in re.findall(r"`([^`]*)`", names_cell):
                names.extend(piece.strip() for piece in span.split(","))
            if len(found) == 1 and len(names) == 1:
                markers[(found[0][0], names[0])] = int(found[0][1])
    if not markers:
        raise Refusal("probe-no-markers", f"{path} has no PORTED rows")
    return markers


def link_or_copy(source, target):
    """Hardlink when possible, copying across devices."""
    try:
        os.link(source, target)
    except OSError:
        shutil.copy2(source, target)


def make_probe_tree(root, work, tag="probe"):
    """Hardlink copy of the working tree minus .git and target/."""
    probe = os.path.join(work, f"probe-{tag}")
    shutil.rmtree(probe, ignore_errors=True)
    os.makedirs(probe)
    for entry in sorted(os.listdir(root)):
        if entry in (".git", "target"):
            continue
        source = os.path.join(root, entry)
        target = os.path.join(probe, entry)
        if os.path.isdir(source) and not os.path.islink(source):
            shutil.copytree(source, target, copy_function=link_or_copy)
        else:
            link_or_copy(source, target)
    return probe


def tracked_rs_files(root):
    """Tracked Rust paths via NUL-separated git listing."""
    out = subprocess.run(
        ["git", "-C", root, "ls-files", "-z", "*.rs"],
        stdout=subprocess.PIPE,
        stderr=subprocess.DEVNULL,
        check=False,
    )
    if out.returncode != 0:
        raise Refusal("probe-not-a-repo", f"git ls-files failed in {root}")
    return sorted(
        path
        for path in out.stdout.decode("utf-8", "surrogateescape").split("\0")
        if path.endswith(".rs")
    )


def decl_pattern(item):
    """Compiled regex the item's declaration line must match."""
    if "::" in item:
        _scope, name = item.rsplit("::", 1)
        return re.compile(r"\bfn\s+" + re.escape(name) + r"\b")
    keywords = "|".join(DECL_KEYWORDS)
    return re.compile(
        r"\b(" + keywords + r")\s+" + re.escape(item) + r"\b"
    )


def decl_kind(item, line):
    """Declaration keyword for a bare item ('fn', 'struct', ...)."""
    match = decl_pattern(item).search(line)
    if match is None:
        return None
    return match.group(1)


def marker_declares(item, line):
    """True when a marker line declares the item (insertion gate)."""
    return decl_pattern(item).search(line) is not None


def insert_deprecated(probe, mirrors, markers):
    """Prepend same-line #[deprecated] to every declaration.

    Same-line insertion shifts no lines, so diagnostic spans need
    no remapping (asserted per file). Every marker line must
    declare its item or the run refuses: a moved declaration
    fails loud here, never silently un-instrumented. Each
    item's declaration pattern must match exactly once per
    file (a cfg-gated twin would stay un-instrumented and
    silently uncovered). All insertions must land under src/
    (the p11scope package); the manifest check is dropped on
    that proof.
    """
    by_file = {}
    for old_file, item in mirrors:
        lineno = markers.get((old_file, item))
        if lineno is None:
            raise Refusal("probe-marker-missing", f"{old_file} {item}")
        by_file.setdefault(old_file, []).append((lineno, item))
    count = 0
    for old_file in sorted(by_file):
        if old_file != "src/lib.rs" and not old_file.startswith("src/"):
            raise Refusal("probe-insert-outside-src", old_file)
        full = os.path.join(probe, old_file)
        try:
            with open(full, "rb") as handle:
                raw = handle.read()
        except OSError:
            raise Refusal("rename-file-missing", full)
        lines = raw.splitlines(keepends=True)
        before = len(lines)
        code = _strip_to_braces(raw.decode("utf-8", "replace"))
        seen = set()
        for _lineno, item in by_file[old_file]:
            if item in seen:
                continue
            seen.add(item)
            matches = decl_pattern(item).findall(code)
            if len(matches) != 1:
                raise Refusal(
                    "probe-twin-declaration",
                    f"{old_file} {item}: {len(matches)} matches",
                )
        for lineno, item in sorted(by_file[old_file]):
            if lineno < 1 or lineno > len(lines):
                raise Refusal(
                    "probe-marker-line-out-of-range",
                    f"{old_file}:{lineno} {item}",
                )
            original = lines[lineno - 1]
            # Match on a lossy decode (idents are ASCII); splice
            # bytes so non-UTF8 elsewhere on the line survives.
            raw = original.decode("utf-8", "replace")
            if not marker_declares(item, raw):
                raise Refusal(
                    "probe-marker-stale",
                    f"{old_file}:{lineno} {item}: {raw.strip()[:80]!r}",
                )
            lines[lineno - 1] = ATTR.encode("utf-8") + original
            count += 1
        if len(lines) != before:
            raise Refusal("probe-insert-shifted-lines", old_file)
        directory = os.path.dirname(full)
        fd, tmp = tempfile.mkstemp(dir=directory, prefix=".probe-write-")
        try:
            with os.fdopen(fd, "wb") as handle:
                handle.writelines(lines)
            os.replace(tmp, full)
        except BaseException:
            try:
                os.unlink(tmp)
            except OSError:
                pass
            raise
    return count


def _strip_to_braces(text):
    """Text with strings, chars and comments blanked (braces kept).

    Covers cooked, raw (any hashes) and byte strings, char
    literals (lifetimes need no blanking: no braces in idents)
    and line/block comments (nesting).
    """
    out = list(text)
    n = len(text)

    def blank(a, b):
        for k in range(a, b):
            if out[k] not in "\n":
                out[k] = " "

    i = 0
    while i < n:
        c = text[i]
        nxt = text[i + 1] if i + 1 < n else ""
        if c == "/" and nxt == "/":
            j = text.find("\n", i)
            blank(i, n if j < 0 else j)
            i = n if j < 0 else j
        elif c == "/" and nxt == "*":
            depth = 1
            j = i + 2
            while j < n and depth:
                if text[j] == "/" and j + 1 < n and text[j + 1] == "*":
                    depth += 1
                    j += 2
                elif text[j] == "*" and j + 1 < n and text[j + 1] == "/":
                    depth -= 1
                    j += 2
                else:
                    j += 1
            blank(i, j)
            i = j
        elif c == '"' or (
            c in "bcr"
            and (i == 0 or not (text[i - 1].isalnum() or text[i - 1] == "_"))
            and re.match(r'(?:[bc]?r)?#*"', text[i:])
        ):
            match = re.match(r"(?:([bc])?(r)?)?(#*)\"", text[i:])
            if match.group(2) == "r":
                closer = '"' + "#" * len(match.group(3))
                end = text.find(closer, i + match.end())
                end = n if end < 0 else end + len(closer)
                blank(i, end)
                i = end
            else:
                j = i + (1 if c == '"' else match.end())
                while j < n:
                    if text[j] == "\\":
                        j += 2
                        continue
                    if text[j] == '"':
                        j += 1
                        break
                    j += 1
                blank(i, j)
                i = j
        elif c == "'":
            j = i + 1
            if j < n and text[j] == "\\":
                j += 2
            else:
                j += 1
            if j < n and text[j] == "'":
                j += 1
                blank(i, j)
                i = j
            else:
                i += 1
        else:
            i += 1
    return "".join(out)


def _blank_macro_rules(clean):
    """Blank macro_rules! bodies (their braces still balance, but
    their text can name fake `mod` blocks for the inline-module
    refusal below)."""
    out = list(clean)
    n = len(clean)
    pairs = {"{": "}", "[": "]", "(": ")"}
    for match in re.finditer(r"macro_rules!\s*[A-Za-z_][A-Za-z0-9_]*\s*", clean):
        i = match.end()
        if i >= n or clean[i] not in pairs:
            continue
        closer = pairs[clean[i]]
        depth = 0
        j = i
        while j < n:
            if clean[j] == clean[i]:
                depth += 1
            elif clean[j] == closer:
                depth -= 1
                if depth == 0:
                    break
            j += 1
        for k in range(match.start(), min(j + 1, n)):
            if out[k] != "\n":
                out[k] = " "
    return "".join(out)


def own_spans(root, mirrors, markers):
    """{(file, item): [(start, end)]} own-declaration line spans.

    A mirrored type's own declaration body and same-file impl
    blocks are not callers. Spans are brace-matched from the
    marker line (declaration) and from same-file inherent or
    trait-for impl headers outside any inline module. A marker,
    a same-named twin declaration, or an impl header inside an
    inline `mod` block refuses instead of guessing (a nested
    scope could resolve identically-named headers differently).
    """
    decl_line = {}
    for old_file, item in mirrors:
        if "::" in item:
            continue
        with open(
            os.path.join(root, old_file), encoding="utf-8", errors="replace"
        ) as handle:
            text = handle.read()
        lineno = markers[(old_file, item)]
        kind = decl_kind(item, text.splitlines()[lineno - 1])
        if kind not in ("struct", "enum", "union"):
            continue
        decl_line[(old_file, item)] = lineno
    spans = {}
    for (old_file, item), lineno in sorted(decl_line.items()):
        with open(
            os.path.join(root, old_file), encoding="utf-8", errors="replace"
        ) as handle:
            text = handle.read()
        lines = text.splitlines()
        clean = _strip_to_braces(text)
        scoped = _blank_macro_rules(clean)
        mod_spans = []
        for lineno_block, raw in enumerate(scoped.splitlines(), 1):
            if not re.match(
                r"\s*(?:pub(?:\([^)]*\))?\s+)?mod\s+"
                r"[A-Za-z_][A-Za-z0-9_]*\s*\{",
                raw,
            ):
                continue
            offset = sum(len(line) + 1 for line in lines[: lineno_block - 1])
            opening = scoped.find("{", offset)
            depth = 0
            end = None
            for pos in range(opening, len(scoped)):
                if scoped[pos] == "{":
                    depth += 1
                elif scoped[pos] == "}":
                    depth -= 1
                    if depth == 0:
                        end = pos
                        break
            if end is None:
                raise Refusal(
                    "probe-span-unbalanced",
                    f"{old_file}:{lineno_block} {item}",
                )
            mod_spans.append(
                (lineno_block, scoped.count("\n", 0, end) + 1)
            )

        def inside_mod(number):
            return any(
                start <= number <= end for start, end in mod_spans
            )

        if inside_mod(lineno):
            raise Refusal(
                "probe-nested-decl-ambiguous",
                f"{old_file}:{lineno} {item}",
            )
        decl_pat = re.compile(
            r"\b(struct|enum|union)\s+" + re.escape(item) + r"\b"
        )
        for number, raw in enumerate(lines, 1):
            if number == lineno:
                continue
            if decl_pat.search(raw) and inside_mod(number):
                raise Refusal(
                    "probe-nested-twin-ambiguous",
                    f"{old_file}:{number} {item}",
                )
        # Declaration span: a bodyless declaration (unit
        # struct, `;` first) covers its line only; otherwise
        # brace-match from the opening brace.
        offset = sum(len(line) + 1 for line in lines[: lineno - 1])
        opening = clean.find("{", offset)
        semicolon = clean.find(";", offset)
        item_spans = []
        if opening != -1 and (semicolon == -1 or opening < semicolon):
            depth = 0
            end = None
            for pos in range(opening, len(clean)):
                if clean[pos] == "{":
                    depth += 1
                elif clean[pos] == "}":
                    depth -= 1
                    if depth == 0:
                        end = pos
                        break
            if end is None:
                raise Refusal(
                    "probe-span-unbalanced", f"{old_file}:{lineno} {item}"
                )
            end_line = clean.count("\n", 0, end) + 1
            item_spans.append((lineno, end_line))
        else:
            item_spans.append((lineno, lineno))
        # Same-file impl spans (inherent or trait-for, outside any
        # inline module per the refusal above).
        impl_pat = re.compile(
            r"^\s*(?:unsafe\s+)?impl\s*(?:<[^;{]*>)?\s*"
            + re.escape(item)
            + r"\b"
        )
        for_pat = re.compile(r"\bfor\s+" + re.escape(item) + r"\b")
        for number, raw in enumerate(lines, 1):
            if not raw.lstrip().startswith(("impl ", "impl<", "unsafe impl")):
                continue
            if impl_pat.search(raw) is None and for_pat.search(raw) is None:
                continue
            if inside_mod(number):
                raise Refusal(
                    "probe-nested-impl-ambiguous",
                    f"{old_file}:{number} {item}",
                )
            offset = sum(len(line) + 1 for line in lines[: number - 1])
            opening = clean.find("{", offset)
            if opening == -1:
                raise Refusal(
                    "probe-impl-without-body",
                    f"{old_file}:{number} {item}",
                )
            depth = 0
            end = None
            for pos in range(opening, len(clean)):
                if clean[pos] == "{":
                    depth += 1
                elif clean[pos] == "}":
                    depth -= 1
                    if depth == 0:
                        end = pos
                        break
            if end is None:
                raise Refusal(
                    "probe-span-unbalanced",
                    f"{old_file}:{number} {item}",
                )
            end_line = clean.count("\n", 0, end) + 1
            item_spans.append((number, end_line))
        spans[(old_file, item)] = item_spans
    return spans


def cargo_metadata(root):
    """Parsed `cargo metadata --no-deps` (offline, git-free).

    The guard runs on hosts without a git checkout (remote
    build trees), so workspace shape comes from cargo, and
    detached-manifest discovery walks the filesystem (build
    and VCS directories excluded).
    """
    try:
        proc = subprocess.run(
            [
                "cargo", "metadata", "--offline",
                "--format-version", "1", "--no-deps",
                "--manifest-path", os.path.join(root, "Cargo.toml"),
            ],
            stdout=subprocess.PIPE,
            stderr=subprocess.DEVNULL,
            check=False,
            text=True,
        )
    except OSError:
        raise Refusal("probe-metadata-unavailable", root)
    if proc.returncode != 0:
        raise Refusal("probe-metadata-failed", f"exit {proc.returncode}")
    try:
        return json.loads(proc.stdout)
    except ValueError:
        raise Refusal("probe-metadata-unparseable", root)


def walk_files(root, suffix):
    """Git-free file walk (skips VCS/build output dirs)."""
    found = []
    for directory, dirnames, filenames in os.walk(root):
        dirnames[:] = sorted(
            name for name in dirnames if name not in (".git", "target")
        )
        for name in sorted(filenames):
            if name.endswith(suffix):
                found.append(os.path.relpath(os.path.join(directory, name), root))
    return sorted(found)


DEP_TABLE_NAMES = ("dependencies", "dev-dependencies", "build-dependencies")


def load_manifest(path):
    """Parsed TOML manifest (refuses when missing/unparseable)."""
    if tomllib is None:
        raise Refusal("probe-needs-tomllib", path)
    try:
        with open(path, "rb") as handle:
            return tomllib.load(handle)
    except OSError:
        raise Refusal("probe-manifest-unreadable", path)
    except tomllib.TOMLDecodeError as error:
        raise Refusal("probe-manifest-unparseable", f"{path}: {error}")


def dependency_tables(manifest):
    """[(table, mapping)] for every dependency table in a manifest."""
    tables = []
    for name in DEP_TABLE_NAMES:
        mapping = manifest.get(name)
        if isinstance(mapping, dict):
            tables.append((name, mapping))
    target = manifest.get("target")
    if isinstance(target, dict):
        for cfg, group in sorted(target.items()):
            if not isinstance(group, dict):
                continue
            for name in DEP_TABLE_NAMES:
                mapping = group.get(name)
                if isinstance(mapping, dict):
                    tables.append((f"target.{cfg}.{name}", mapping))
    return tables


def edge_targets_root(key, spec, root_pkg):
    """True when a manifest edge entry names the root package."""
    if isinstance(spec, str):
        return key == root_pkg
    if not isinstance(spec, dict):
        return False
    return key == root_pkg or spec.get("package") == root_pkg


def check_dependent_edges(dep, manifest, metadata_deps, root_pkg):
    """Refuse a root edge outside the known-good shape.

    Known-good: direct (not workspace-inherited),
    unconditional (no target gate), non-optional. Kinds
    (normal/dev/build) are all covered: the member check
    compiles every target including build scripts. Edge
    kinds come from cargo metadata; workspace inheritance
    (which metadata resolves away) comes from the manifest
    text. Anything else refuses with its typed reason.
    """
    for entry in metadata_deps:
        if entry.get("name") != root_pkg:
            continue
        detail = f"{dep}: kind={entry.get('kind') or 'normal'}"
        if entry.get("optional"):
            raise Refusal("probe-optional-dependent", detail)
        if entry.get("target") is not None:
            raise Refusal(
                "probe-target-gated-dependent",
                f"{detail} target={entry['target']}",
            )
    for table, mapping in dependency_tables(manifest):
        for key, spec in mapping.items():
            if not edge_targets_root(key, spec, root_pkg):
                continue
            if isinstance(spec, dict) and spec.get("workspace") is True:
                raise Refusal(
                    "probe-workspace-inherited-dependent",
                    f"{dep} [{table}] {key}",
                )


def check_dependent_featureless(dep, manifest, metadata_deps, metadata_targets):
    """Refuse a dependent whose code can branch on features.

    A `[features]` table, any optional edge (an implicit
    feature even without the table), or a target with
    `required-features` means the default-resolve member
    check may skip code that names root items.
    """
    if "features" in manifest:
        raise Refusal("probe-featured-dependent", dep)
    for entry in metadata_deps:
        if entry.get("optional"):
            raise Refusal(
                "probe-featured-dependent",
                f"{dep}: optional {entry.get('name')}",
            )
    for target in metadata_targets:
        required = target.get("required-features") or []
        if required:
            raise Refusal(
                "probe-required-features-target",
                f"{dep}: {target.get('name')} needs {','.join(required)}",
            )


def _brace_idents(text):
    """Idents bound by a `{a, b as c}` import list."""
    idents = []
    for piece in text.split(","):
        piece = piece.strip()
        if " as " in f" {piece} ":
            piece = piece.rsplit(" as ", 1)[1].strip()
        else:
            piece = piece.split("::", 1)[0].strip()
        if re.match(r"^[A-Za-z_][A-Za-z0-9_]*$", piece):
            idents.append(piece)
    return idents


def root_visible_names(stripped, root_pkg):
    """Idents that can start a path to root items in one file.

    The crate name itself, `extern crate` renames, `use`
    renames (`as`), and single-segment imports from the root
    (`use root::Segment`, brace lists included), closed to a
    fixpoint so multi-hop renames are covered too. A `pub
    use` starting with any of them bridges root items
    outward.
    """
    names = {root_pkg}
    changed = True
    while changed:
        changed = False
        alternatives = "|".join(
            re.escape(name) for name in sorted(names, key=len, reverse=True)
        )
        for match in re.finditer(
            r"use\s+(?:::)?(?:" + alternatives + r")\b[^;]*?"
            r"\bas\s+([A-Za-z_][A-Za-z0-9_]*)",
            stripped,
        ):
            if match.group(1) not in names:
                names.add(match.group(1))
                changed = True
        for match in re.finditer(
            r"extern\s+crate\s+"
            + re.escape(root_pkg)
            + r"\s+as\s+([A-Za-z_][A-Za-z0-9_]*)",
            stripped,
        ):
            if match.group(1) not in names:
                names.add(match.group(1))
                changed = True
        for match in re.finditer(
            r"use\s+(?:::)?(?:" + alternatives + r")::\{([^}]*)\}",
            stripped,
        ):
            for piece in _brace_idents(match.group(1)):
                if piece not in names:
                    names.add(piece)
                    changed = True
        for match in re.finditer(
            r"use\s+(?:::)?(?:" + alternatives + r")::"
            r"([A-Za-z_][A-Za-z0-9_]*)\s*;",
            stripped,
        ):
            if match.group(1) not in names:
                names.add(match.group(1))
                changed = True
    return names


PUB_USE_RE = re.compile(r"pub\s+use\s+([^;]*);")

HOP_ROOTS = ("crate", "self", "super")


def check_no_root_reexport(root, members, root_pkg):
    """Refuse any member re-export that could bridge root out.

    Only non-root members are scanned: the root's own files
    cannot self-import, and detached trees are refused at
    the dependency edge when they matter. Strings and
    comments are blanked first; continued lines, leading
    `::`, and renames are covered via the visible-names
    closure, `extern crate` aliases are unioned crate-wide
    (2015 `extern crate` is crate-global), and indirect
    hops (`pub use crate|self|super::SEG` through a name
    imported from the root in the same file) resolve their
    next segment. Every compiled re-export chain bottoms
    out at a direct or in-file-indirect bridge, so
    via-member and detached chains always trip this scan
    at the bridge. Residual: macro-generated paths need
    name resolution and are not covered.
    """
    code_name = root_pkg.replace("-", "_")
    prefixes = sorted(
        member + "/" for member in members if member not in (".", "")
    )
    files = [
        path
        for path in walk_files(root, ".rs")
        if any(path.startswith(prefix) for prefix in prefixes)
    ]
    bodies = {}
    crate_aliases = set()
    for path in files:
        with open(
            os.path.join(root, path), encoding="utf-8", errors="replace"
        ) as handle:
            stripped = _strip_to_braces(handle.read())
        bodies[path] = stripped
        for match in re.finditer(
            r"extern\s+crate\s+"
            + re.escape(code_name)
            + r"\s+as\s+([A-Za-z_][A-Za-z0-9_]*)",
            stripped,
        ):
            crate_aliases.add(match.group(1))
    for path in files:
        stripped = bodies[path]
        names = root_visible_names(stripped, code_name) | crate_aliases
        for match in PUB_USE_RE.finditer(stripped):
            stmt = match.group(1).strip()
            if stmt.startswith("::"):
                stmt = stmt[2:]
            first = stmt.split("::", 1)[0].split("{", 1)[0].strip()
            bridged = first in names
            if not bridged and first in HOP_ROOTS:
                rest = stmt.split("::", 1)[1] if "::" in stmt else ""
                head = rest.split("::", 1)[0]
                if "{" in head:
                    segs = _brace_idents(
                        head.split("{", 1)[1].rsplit("}", 1)[0]
                    )
                else:
                    segs = [head.strip()]
                bridged = any(seg in names for seg in segs)
            if bridged:
                lineno = stripped.count("\n", 0, match.start()) + 1
                raise Refusal("probe-root-reexport", f"{path}:{lineno}")


ALLOW_RE = re.compile(r"\b(allow|expect)\s*\([^)]*\b(deprecated|warnings)\b")


def check_no_allow_lints(root, members, checked_dirs):
    """Refuse allow/expect(deprecated|warnings) in compiled code.

    Only checked packages compile (the root plus the guard's
    dependents); an allow there would shrink the counts
    silently. Comments and strings are blanked first so
    documentation never trips the scan. Non-checked members
    and detached manifest trees never compile and are
    skipped.
    """
    cargodirs = set()
    for path in walk_files(root, "Cargo.toml"):
        cargodirs.add(os.path.normpath(os.path.dirname(path)))
    excluded = sorted(
        directory
        for directory in set(members) | cargodirs
        if directory not in checked_dirs and directory != "."
    )
    for path in walk_files(root, ".rs"):
        if any(path.startswith(directory + "/") for directory in excluded):
            continue
        with open(
            os.path.join(root, path), encoding="utf-8", errors="replace"
        ) as handle:
            stripped = _strip_to_braces(handle.read())
        match = ALLOW_RE.search(stripped)
        if match:
            lineno = stripped.count("\n", 0, match.start()) + 1
            lint = match.group(2)
            reason = (
                "probe-allow-deprecated"
                if lint == "deprecated"
                else "probe-allow-warnings"
            )
            raise Refusal(reason, f"{path}:{lineno}")


def check_manifest_lints(root, root_manifest, dependents):
    """Refuse `[lints]` silencing of the signal in built packages.

    The root package and every dependent compile; a
    `[lints.<tool>] deprecated|warnings = "allow"` entry
    (bare or `{ level = ... }`, direct or workspace
    inherited) would mute the signal package-wide as
    surely as an attribute. Only `allow` refuses: `warn`
    keeps the diagnostic stream intact.
    """
    workspace = root_manifest.get("workspace")
    workspace_lints = (
        workspace.get("lints") if isinstance(workspace, dict) else None
    )
    if not isinstance(workspace_lints, dict):
        workspace_lints = {}
    manifests = [(".", root_manifest)]
    for dep in dependents:
        manifests.append(
            (dep, load_manifest(os.path.join(root, dep, "Cargo.toml")))
        )
    for where, manifest in manifests:
        lints = manifest.get("lints")
        if not isinstance(lints, dict):
            continue
        tables = [lints]
        if lints.get("workspace") is True:
            tables.append(workspace_lints)
        for table in tables:
            for tool, keys in table.items():
                if tool == "workspace" or not isinstance(keys, dict):
                    continue
                for lint, level in keys.items():
                    if lint not in ("deprecated", "warnings"):
                        continue
                    if isinstance(level, dict):
                        level = level.get("level")
                    if level == "allow":
                        reason = (
                            "probe-allow-deprecated"
                            if lint == "deprecated"
                            else "probe-allow-warnings"
                        )
                        raise Refusal(
                            reason,
                            f"{where}/Cargo.toml [lints.{tool}] {lint}",
                        )


def check_reverse_dependents(root):
    """{pkg: is_root} checked set; allowlist, fail closed on gaps.

    Every direct dependent of the root package must be a
    workspace member on a known-good edge (direct, not
    workspace-inherited; unconditional, no target gate;
    non-optional), in a featureless member (no `[features]`
    table, no optional edge, no `required-features`
    target), and no member may re-export the root (a bridge
    would let non-dependents name root items through it).
    Compiled code must carry no `allow`/`expect` of
    `deprecated`/`warnings`, and no built manifest may
    silence them via `[lints]`. The returned set drives the
    check plan, so a new dependent is covered the run it
    appears (and the counts pin goes loud if it adds a
    use). Git-free: members come from cargo metadata,
    detached discovery and the source scans walk the tree.
    """
    metadata = cargo_metadata(root)
    by_dir = {}
    deps_by_dir = {}
    targets_by_dir = {}
    for package in metadata.get("packages", []):
        manifest = package.get("manifest_path", "")
        rel = os.path.relpath(os.path.dirname(manifest), root)
        key = os.path.normpath(rel)
        by_dir[key] = package["name"]
        deps_by_dir[key] = package.get("dependencies", [])
        targets_by_dir[key] = package.get("targets", [])
    if "." not in by_dir and "" not in by_dir:
        raise Refusal("probe-no-root-package", root)
    root_pkg = by_dir.get(".", by_dir.get(""))
    members = set(by_dir)
    dependents = set()
    for path in walk_files(root, "Cargo.toml"):
        manifest = load_manifest(os.path.join(root, path))
        for _table, mapping in dependency_tables(manifest):
            found = any(
                edge_targets_root(key, spec, root_pkg)
                for key, spec in mapping.items()
            )
            if found:
                dependents.add(os.path.dirname(path))
                break
    dependents.discard("")
    dependents.discard(".")
    for dep in sorted(dependents):
        if dep not in members:
            raise Refusal("probe-detached-dependent", dep)
    checked = {root_pkg: True}
    for dep in sorted(dependents):
        manifest = load_manifest(os.path.join(root, dep, "Cargo.toml"))
        check_dependent_edges(dep, manifest, deps_by_dir[dep], root_pkg)
        check_dependent_featureless(
            dep, manifest, deps_by_dir[dep], targets_by_dir[dep]
        )
        checked[by_dir[dep]] = False
    check_no_root_reexport(root, members, root_pkg)
    checked_dirs = {dep for dep in members if by_dir[dep] in checked}
    check_no_allow_lints(root, members, checked_dirs)
    root_manifest = load_manifest(os.path.join(root, "Cargo.toml"))
    check_manifest_lints(root, root_manifest, sorted(dependents))
    return checked


def check_configs():
    """[(name, cargo_flags)] for the valid root-package configs.

    The root package is checked under every config with its
    own true feature polarity (`-p`, never `--workspace`: a
    workspace-wide stub would pull defaults back in through
    reverse-dependency edges and lose `not(feature)` rows).
    """
    return [
        ("default", ["--all-targets"]),
        (
            "stub",
            [
                "--all-targets",
                "--no-default-features", "--features",
                "stub-object-attributes",
            ],
        ),
        (
            "combo-root",
            [
                "--all-targets", "--features",
                ",".join(
                    [
                        "h6-reexec-diagnostic",
                        "skip-attribution",
                        "unsafe-unvalidated-metadata",
                    ]
                ),
            ],
        ),
    ]


def check_plan(checked):
    """[(name, package, cargo_flags)] derived from the checked set.

    The root package runs every config. Reverse dependents are
    allowlisted (guarded by `check_reverse_dependents`: direct
    unconditional non-optional edge, featureless member, no
    required-features target, no re-export), so one
    default-resolve check each covers them completely: their
    code cannot branch on features, and the p11scope APIs they
    use are ungated, so any feature set warns identically.
    """
    roots = sorted(pkg for pkg, is_root in checked.items() if is_root)
    dependents = sorted(pkg for pkg, is_root in checked.items() if not is_root)
    if len(roots) != 1:
        raise Refusal("probe-no-root", f"{len(roots)} roots")
    plan = []
    for name, flags in check_configs():
        plan.append((name, roots[0], ["-p", roots[0]] + flags))
    for package in dependents:
        plan.append(("default", package, ["-p", package, "--all-targets"]))
    return plan


def cargo_prefix():
    """Direct cargo wrapper (no mise: CI runners lack it).

    ``scripts/cargo.sh`` needs only cargo (rustup selects the
    pinned toolchain via ``+1.99.1``) and python3, identical
    with or without a mise environment.
    """
    return ["./scripts/cargo.sh", "+1.99.1"]


LINT_SILENCE_PREFIXES = ("-A", "--allow", "--cap-lints")


def check_probe_rustflags():
    """Refuse inherited lint-silencing flags for the probe run.

    `-A`/`--allow`/`--cap-lints` in RUSTFLAGS (shell words)
    or CARGO_ENCODED_RUSTFLAGS (`\\x1f`-joined) would
    survive the appended `--cap-lints=warn` (it caps
    downward only) and mute the signal run-wide. Anything
    else is inherited unchanged.
    """
    inherited = {}
    if "RUSTFLAGS" in os.environ:
        try:
            inherited["RUSTFLAGS"] = shlex.split(os.environ["RUSTFLAGS"])
        except ValueError as error:
            raise Refusal("probe-rustflags-unparseable", f"RUSTFLAGS: {error}")
    if "CARGO_ENCODED_RUSTFLAGS" in os.environ:
        inherited["CARGO_ENCODED_RUSTFLAGS"] = os.environ[
            "CARGO_ENCODED_RUSTFLAGS"
        ].split("\x1f")
    for var, tokens in inherited.items():
        for token in tokens:
            if any(
                token.startswith(prefix) for prefix in LINT_SILENCE_PREFIXES
            ):
                raise Refusal("probe-inherited-lint-silence", f"{var}: {token}")


def run_check(probe, name, flags, work):
    """Deprecated diagnostics for one config; refuse on errors.

    Error-level output refuses (a broken tree suppresses
    warnings, so the list would be silently short): the check
    is its own precheck. Returns [(message, spans)] with spans
    [(file, start_line)] for primary .rs spans.
    """
    check_probe_rustflags()
    cmd = cargo_prefix() + ["check", "--locked", "--message-format=json"]
    cmd.extend(flags)
    env = dict(os.environ)
    env["RUSTFLAGS"] = (env.get("RUSTFLAGS", "") + " --cap-lints=warn").strip()
    env["CARGO_TARGET_DIR"] = os.path.join(work, "target")
    start = time.monotonic()
    print(f"probe: check start {name}", file=sys.stderr, flush=True)
    try:
        proc = subprocess.run(
            cmd,
            cwd=probe,
            stdout=subprocess.PIPE,
            stderr=subprocess.DEVNULL,
            check=False,
            text=True,
        )
    finally:
        print(
            f"probe: check done {name} in {_elapsed(start)}",
            file=sys.stderr,
        )
    if proc.returncode not in (0, 101):
        raise Refusal(
            "probe-check-infra", f"exit {proc.returncode} (expected 0 or 101)"
        )
    found = []
    for line in proc.stdout.splitlines():
        line = line.strip()
        if not line.startswith("{"):
            continue
        try:
            envelope = json.loads(line)
        except ValueError:
            continue
        if envelope.get("reason") != "compiler-message":
            continue
        message = envelope.get("message", {})
        level = message.get("level")
        if level == "error":
            raise Refusal(
                "probe-tree-not-clean",
                f"[{name}] {(message.get('code') or {}).get('code')} "
                f"{(message.get('message') or '')[:120]}",
            )
        if level != "warning":
            continue
        if (message.get("code") or {}).get("code") != "deprecated":
            continue
        spans = []
        for span in message.get("spans", []) or []:
            if not span.get("is_primary"):
                continue
            spans.append(
                (
                    span.get("file_name", ""),
                    span.get("line_start", 0),
                )
            )
        found.append((message.get("message") or "", spans))
    return found


MSG_RE = re.compile(r"use of deprecated (\S+(?: \S+)?) `([^`]+)`")

# Message kinds attributed to the resolved item. `field` is
# excluded (a field access names no item: the struct/enum use
# on a nominal line warns separately, and a bare field access
# needs no switch edit). rustc 1.99.1 reports struct-variant
# uses as plain `variant` (proven on a scratch crate); the
# `struct variant` arm is unobserved but kept defensively.
# Both are pinned.
VARIANT_KINDS = ("variant", "unit variant", "tuple variant", "struct variant")


def attribute_message(text, items, bare):
    """Mirrored item for a deprecated message, or None for fields.

    Methods attribute by their `Scope::method` path, variants by
    their enum, everything else by bare name. Refuses when the
    message names nothing mirrored (a new shape or a leak).
    """
    match = MSG_RE.match(text)
    if not match:
        raise Refusal("probe-message-shape", text[:100])
    kind, path = match.group(1), match.group(2)
    if kind == "field":
        return None
    segments = path.split("::")
    if kind == "method":
        candidate = "::".join(segments[-2:])
        if candidate in items:
            return candidate
    elif kind in VARIANT_KINDS:
        if len(segments) >= 2 and segments[-2] in bare:
            return segments[-2]
    elif segments[-1] in bare:
        return segments[-1]
    raise Refusal("probe-message-unattributed", f"{kind} {path}"[:100])


def normalize_span(probe, file_name, tracked):
    """Repo-relative path for a span; refuses foreign/generated."""
    probe = os.path.realpath(probe)
    if os.path.isabs(file_name):
        try:
            rel = os.path.relpath(os.path.realpath(file_name), probe)
        except ValueError:
            raise Refusal("probe-foreign-span", file_name[:100])
        if rel.startswith(".."):
            raise Refusal("probe-foreign-span", file_name[:100])
    else:
        rel = os.path.normpath(file_name)
    if rel == "target" or rel.startswith("target" + os.sep):
        raise Refusal("probe-generated-span", rel[:100])
    if rel not in tracked:
        raise Refusal("probe-untracked-span", rel[:100])
    return rel


def collect_rows(probe, diagnostics, items, bare, tracked, spans, markers):
    """{(path, line, item)} rows for diagnostics.

    Drops field warnings (no nominal use) and rows inside the
    row item's own declaration/impl spans (self-uses are not
    callers). Every other diagnostic must attribute and land
    on a tracked file.
    """
    rows = set()
    for text, diag_spans in diagnostics:
        item = attribute_message(text, items, bare)
        if item is None:
            continue
        for file_name, lineno in diag_spans:
            if not file_name.endswith(".rs"):
                raise Refusal("probe-non-rs-span", file_name[:100])
            rel = normalize_span(probe, file_name, tracked)
            own = spans.get((rel, item), [])
            if any(start <= lineno <= end for start, end in own):
                continue
            marker = markers.get((rel, item))
            if marker is not None and marker == lineno:
                continue
            rows.add((rel, lineno, item))
    return rows


def cmd_inventory(args):
    """Full inventory: counts to stdout, sites to --sites-out."""
    root = os.path.realpath(args.root)
    mirrors = parse_mirrors(rooted(root, args.mirrors))
    markers = parse_markers(rooted(root, args.callers))
    missing = [(f, i) for f, i in mirrors if (f, i) not in markers]
    if missing:
        raise Refusal("probe-marker-missing", f"{missing[0]}")
    items = {item for _, item in mirrors}
    if len(items) != len(mirrors):
        raise Refusal("probe-duplicate-mirror", f"{len(mirrors)} rows")
    bare = {item for _, item in mirrors if "::" not in item}
    print(
        f"probe: {len(mirrors)} mirrors ({len(bare)} bare, "
        f"{len(items - bare)} methods)",
        file=sys.stderr,
    )
    checked = check_reverse_dependents(root)
    print(f"probe: checked packages {sorted(checked)}", file=sys.stderr)
    tracked = set(tracked_rs_files(root))
    work = args.work or tempfile.mkdtemp(prefix="records-probe-")
    os.makedirs(work, exist_ok=True)
    print(f"probe: workdir {work}", file=sys.stderr)
    inv_start = time.monotonic()
    try:
        probe = make_probe_tree(root, work)
        inserted = insert_deprecated(probe, mirrors, markers)
        print(f"probe: inserted {inserted} attributes", file=sys.stderr)
        spans = own_spans(root, mirrors, markers)
        print(
            f"probe: {sum(len(v) for v in spans.values())} own-spans "
            f"over {len(spans)} items",
            file=sys.stderr,
        )
        if getattr(args, "dry_run", False):
            print("probe: dry run clean", file=sys.stderr)
            return 0
        only = getattr(args, "only", None)
        plan = [
            (name, package, flags)
            for name, package, flags in check_plan(checked)
            if only is None or name == only
        ]
        if only is not None and not plan:
            raise Refusal("probe-unknown-config", only)
        rows = set()
        for name, package, flags in plan:
            label = f"{name} {package}"
            diagnostics = run_check(probe, label, flags, work)
            rows |= collect_rows(
                probe, diagnostics, items, bare, tracked, spans, markers
            )
            print(f"probe: {label} {len(rows)} rows so far", file=sys.stderr)
        counts = {item: 0 for _, item in mirrors}
        for _path, _line, item in rows:
            counts[item] += 1
        for item in sorted(counts):
            print(f"{item}:{counts[item]}")
        sites_out = getattr(args, "sites_out", None)
        if sites_out:
            with open(
                sites_out, "w", encoding="utf-8", errors="surrogateescape"
            ) as handle:
                for path, number, item in sorted(
                    rows, key=lambda row: (row[0], row[1], row[2])
                ):
                    handle.write(f"{path}:{number}:U:{item}\n")
        print(
            f"probe: emitted {len(rows)} sites "
            f"for {len(counts)} items in {_elapsed(inv_start)}",
            file=sys.stderr,
        )
    finally:
        if not args.keep_work:
            shutil.rmtree(work, ignore_errors=True)
    return 0


def rooted(root, path):
    """Absolute path for a maybe-relative argument."""
    return path if os.path.isabs(path) else os.path.join(root, path)


def main(argv):
    """CLI entry (0 ok, 2 refusal, 1 broken pipe)."""
    parser = argparse.ArgumentParser(
        description="deprecated-warning caller inventory"
    )
    parser.add_argument("--root", default=None)
    parser.add_argument("--mirrors", default="src/records/MIRRORS.toml")
    parser.add_argument("--callers", default="src/records/CALLERS.md")
    parser.add_argument("--work", default=None)
    parser.add_argument("--keep-work", action="store_true")
    sub = parser.add_subparsers(dest="command")
    inventory_p = sub.add_parser(
        "inventory", help="counts to stdout, sites to --sites-out"
    )
    inventory_p.add_argument("--dry-run", action="store_true")
    inventory_p.add_argument("--sites-out", default=None)
    inventory_p.add_argument("--only", default=None)
    args = parser.parse_args(argv)
    if args.root is None:
        out = subprocess.run(
            ["git", "rev-parse", "--show-toplevel"],
            stdout=subprocess.PIPE,
            stderr=subprocess.DEVNULL,
            check=False,
            text=True,
        )
        args.root = out.stdout.strip() or "."
    try:
        return cmd_inventory(args)
    except Refusal as refusal:
        print(str(refusal), file=sys.stderr)
        return 2
    except BrokenPipeError:
        return 1


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
