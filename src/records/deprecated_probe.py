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
refuse. Discovery comes only from Cargo's resolve graph
(transitive) matched exactly against a checked-in allowlist;
re-export bridges (`pub use`, `pub extern crate`, glob and
macro-generated forms) count through the lint at the use
site (proven by fixture, no text scans for discovery),
while a transparent alias binding of a mirrored item
refuses; probe cargo runs in a sanitised environment with
config rustflags refused; twin declarations and lint
silencing refuse. One tree, four checks.
"""

import argparse
import json
import os
import re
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


def insert_deprecated(probe, mirrors, markers):
    """Prepend same-line #[deprecated] to every declaration.

    Same-line insertion shifts no lines, so diagnostic spans need
    no remapping (asserted per file). Every marker must be
    the line the item's unique declaration match starts on,
    in comment/string-blanked text: a moved declaration or
    a marker that only names the item in a comment or string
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
            unique = list(decl_pattern(item).finditer(code))
            starts = (
                code.count("\n", 0, unique[0].start()) + 1
                if len(unique) == 1
                else None
            )
            if starts != lineno:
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


def _strip_to_braces(text, keep_strings=False):
    """Text with strings, chars and comments blanked (braces kept).

    Covers cooked, raw (any hashes) and byte strings, char
    literals (lifetimes need no blanking: no braces in idents)
    and line/block comments (nesting). With `keep_strings`,
    only comments blank: string contents (e.g. `#[path]`
    values) stay readable while comment lookalikes inside
    strings still lex correctly.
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
                if not keep_strings:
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
                if not keep_strings:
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
                if not keep_strings:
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
    """Parsed `cargo metadata` with the full resolve graph.

    `--all-features` with no platform filter so optional
    and target-gated edges resolve too: discovery must not
    depend on host evaluation. Offline: the lockfile pins
    everything. Git-free (remote build trees have no
    checkout).
    """
    try:
        proc = subprocess.run(
            [
                "cargo", "metadata", "--offline",
                "--format-version", "1", "--all-features",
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


def load_toml(path, kind):
    """Parsed TOML file (refuses when missing/unparseable).

    `kind` selects the typed reason (`manifest`,
    `dependents`).
    """
    if tomllib is None:
        raise Refusal("probe-needs-tomllib", path)
    try:
        with open(path, "rb") as handle:
            return tomllib.load(handle)
    except OSError:
        raise Refusal(f"probe-{kind}-unreadable", path)
    except tomllib.TOMLDecodeError as error:
        raise Refusal(f"probe-{kind}-unparseable", f"{path}: {error}")


def load_manifest(path):
    """Parsed TOML manifest (refuses when missing/unparseable)."""
    return load_toml(path, "manifest")


EDGE_PIN_KEYS = (
    "name",
    "kind",
    "target",
    "optional",
    "features",
    "uses_default_features",
    "rename",
)


def load_dependents(path):
    """{name: [pinned edges]} from the checked-in allowlist.

    Every entry pins the member's whole metadata edge
    set (name, kind, target, optional, features,
    defaults, rename): dependents compile at default
    resolve, so any edge change (direct or one hop out)
    refuses for re-review. All keys are required,
    unknown keys refuse: the pin must be unambiguous.
    """
    manifest = load_toml(path, "dependents")
    dependents = manifest.get("dependents", [])
    if not isinstance(dependents, list):
        raise Refusal("probe-dependents-unparseable", path)
    pinned = {}
    for entry in dependents:
        if not isinstance(entry, dict):
            raise Refusal("probe-dependents-unparseable", path)
        name = entry.get("name")
        edges = entry.get("edges")
        if (
            not isinstance(name, str)
            or not isinstance(edges, list)
            or name in pinned
        ):
            raise Refusal("probe-dependents-unparseable", path)
        norm = []
        for edge in edges:
            if not isinstance(edge, dict) or set(edge) != set(EDGE_PIN_KEYS):
                raise Refusal("probe-dependents-unparseable", f"{path} {name}")
            dep = edge["name"]
            kind = edge["kind"]
            target = edge["target"]
            optional = edge["optional"]
            features = edge["features"]
            defaults = edge["uses_default_features"]
            rename = edge["rename"]
            if (
                not isinstance(dep, str)
                or not isinstance(kind, str)
                or not isinstance(target, str)
                or not isinstance(optional, bool)
                or not isinstance(features, list)
                or not all(isinstance(feat, str) for feat in features)
                or not isinstance(defaults, bool)
                or not isinstance(rename, str)
            ):
                raise Refusal("probe-dependents-unparseable", f"{path} {name}")
            norm.append(
                {
                    "name": dep,
                    "kind": kind,
                    "target": target,
                    "optional": optional,
                    "features": sorted(features),
                    "uses_default_features": defaults,
                    "rename": rename,
                }
            )
        pinned[name] = sorted(norm, key=repr)
    return pinned


def metadata_edges(package):
    """Edge signatures (same shape as the pin) for every dep."""
    edges = []
    for dep in package.get("dependencies", []):
        edges.append(
            {
                "name": dep.get("name", ""),
                "kind": dep.get("kind") or "normal",
                "target": dep.get("target") or "",
                "optional": bool(dep.get("optional")),
                "features": sorted(dep.get("features", [])),
                "uses_default_features": dep.get("uses_default_features", True),
                "rename": dep.get("rename") or "",
            }
        )
    return sorted(edges, key=repr)


def check_dependent_unfeatured(name, manifest, package):
    """Refuse a checked member whose code can branch on features.

    A `[features]` table, an optional dependency (an
    implicit feature, direct or one hop out) or a target
    with `required-features` means the default-resolve
    member check may skip code that names root items.
    """
    if "features" in manifest:
        raise Refusal("probe-dependent-featured", f"{name}: [features] table")
    for dep in package.get("dependencies", []):
        if dep.get("optional"):
            raise Refusal(
                "probe-dependent-featured",
                f"{name}: optional dep {dep.get('name')}",
            )
    for target in package.get("targets", []):
        required = target.get("required-features") or []
        if required:
            raise Refusal(
                "probe-dependent-featured",
                f"{name}: {target.get('name')} needs {','.join(required)}",
            )


def transitive_dependents(metadata, root_id):
    """(member_ids, nonmember_ids) (transitively) depending on root.

    Reverse reachability over the resolve graph: renames,
    workspace inheritance, optional and target-gated edges
    are already resolved by Cargo, so every declaration
    form is covered by construction. Nonmember reverse
    users (excluded or outside path crates) are reported
    separately so the caller can refuse them by name.
    """
    resolve = metadata.get("resolve")
    if resolve is None:
        raise Refusal("probe-metadata-no-resolve", "")
    users = {}
    for node in resolve.get("nodes", []):
        for dep in node.get("dependencies", []):
            users.setdefault(dep, []).append(node["id"])
    seen = set()
    stack = [root_id]
    while stack:
        for user in users.get(stack.pop(), []):
            if user not in seen:
                seen.add(user)
                stack.append(user)
    seen.discard(root_id)
    members = set(metadata.get("workspace_members", []))
    return sorted(seen & members), sorted(seen - members)


ALLOW_RE = re.compile(r"\b(allow|expect)\s*\([^)]*\b(deprecated|warnings)\b")


PATH_ATTR_RE = re.compile(r'#\[\s*path\s*=\s*"([^"]+)"\s*\]')
PATH_CFG_ATTR_RE = re.compile(
    r"#\[\s*cfg_attr\s*\([^]]*?\bpath\s*=\s*\"([^\"]+)\""
)
INCLUDE_RE = re.compile(r"\binclude\s*!\s*\(\s*\"([^\"]+)\"\s*\)")


def checked_rs_files(root, metadata, checked):
    """Sorted .rs paths that compile into checked packages.

    Scoped by each checked package's own target source
    roots from cargo metadata: a target under a dedicated
    directory (src/, tests/, ...) contributes that whole
    tree, while a target rooted at the package directory
    itself (build.rs, path targets) contributes only its
    top-level siblings — never descending, so a nested
    package below a checked directory is not swept in
    (and a checked package nested below an unchecked one
    is not skipped either). `#[path]` and `include!`
    references resolve to a fixpoint, so a module file
    shared from outside the roots (even from an unchecked
    member) is still scanned: it compiles into the
    target. No directory exclusion.
    """
    by_id = {
        package["id"]: package for package in metadata.get("packages", [])
    }
    members = set(metadata.get("workspace_members", []))
    found = set()
    for pid in sorted(members):
        package = by_id.get(pid)
        if package is None or package["name"] not in checked:
            continue
        pkgdir = os.path.normpath(
            os.path.relpath(
                os.path.dirname(package["manifest_path"]), root
            )
        )
        for target in package.get("targets", []):
            src = os.path.normpath(
                os.path.relpath(target["src_path"], root)
            )
            if src == ".." or src.startswith(".." + os.sep):
                # A target outside the tree cannot yield a
                # tracked row (span normalization refuses),
                # so there is nothing to scan for allows.
                continue
            parent = os.path.normpath(os.path.dirname(src))
            if parent == pkgdir:
                try:
                    names = sorted(os.listdir(os.path.join(root, parent)))
                except OSError:
                    continue
                for name in names:
                    if name.endswith(".rs"):
                        found.add(os.path.normpath(os.path.join(parent, name)))
                continue
            for directory, dirnames, filenames in os.walk(
                os.path.join(root, parent)
            ):
                dirnames[:] = sorted(dirnames)
                for name in sorted(filenames):
                    if name.endswith(".rs"):
                        found.add(
                            os.path.normpath(
                                os.path.relpath(
                                    os.path.join(directory, name), root
                                )
                            )
                        )
    # `#[path]`/`include!` closure: an included file
    # compiles into the target wherever it lives in the
    # tree. A dangling reference fails the build itself
    # (error-level refusal); an outside-tree reference
    # cannot yield a tracked row (span refusal).
    queue = sorted(found)
    while queue:
        path = queue.pop()
        try:
            with open(
                os.path.join(root, path), encoding="utf-8", errors="replace"
            ) as handle:
                # Comments blanked, strings kept: the
                # references live inside string literals.
                code = _strip_to_braces(handle.read(), keep_strings=True)
        except OSError:
            continue
        refs = PATH_ATTR_RE.findall(code)
        refs += PATH_CFG_ATTR_RE.findall(code)
        refs += INCLUDE_RE.findall(code)
        for ref in refs:
            if not ref.endswith(".rs"):
                continue
            inc = os.path.normpath(
                os.path.join(os.path.dirname(path), ref)
            )
            if inc == ".." or inc.startswith(".." + os.sep):
                continue
            if inc in found:
                continue
            if not os.path.isfile(os.path.join(root, inc)):
                continue
            found.add(inc)
            queue.append(inc)
    return sorted(found)


def check_no_allow_lints(root, metadata, checked):
    """Refuse allow/expect(deprecated|warnings) in compiled code.

    Only checked packages compile (the root plus the guard's
    dependents); an allow there would shrink the counts
    silently. The scan covers exactly the checked
    packages' target source roots (comments and strings
    blanked first so documentation never trips it).
    """
    for path in checked_rs_files(root, metadata, checked):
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


def check_reverse_dependents(root, dependents_path=None):
    """{pkg: is_root} checked set; resolve discovery + allowlist.

    Discovery comes only from Cargo's resolve graph: the
    transitive workspace members depending on the root
    package (any kind, target, rename or inheritance —
    Cargo resolved them all). A nonmember reverse user
    (excluded or outside path crate) refuses by name: only
    members compile. The checked-in allowlist must match
    the transitive set exactly and pin every member's
    whole edge set plus featurelessness (no `[features]`
    table, no optional dependency, no `required-features`
    targets): any change refuses for re-review. Compiled
    code must carry no `allow`/`expect` of
    `deprecated`/`warnings`, and no built manifest may
    silence them via `[lints]`.
    """
    if dependents_path is None:
        dependents_path = os.path.join(root, "src/records/DEPENDENTS.toml")
    metadata = cargo_metadata(root)
    by_id = {
        package["id"]: package for package in metadata.get("packages", [])
    }
    root_id = None
    for pid, package in by_id.items():
        directory = os.path.dirname(package.get("manifest_path", ""))
        if os.path.realpath(directory) == os.path.realpath(root):
            root_id = pid
    if root_id is None:
        raise Refusal("probe-no-root-package", root)
    root_pkg = by_id[root_id]["name"]
    member_dirs = {}
    member_pkgs = {}
    for pid in metadata.get("workspace_members", []):
        package = by_id.get(pid)
        if package is None:
            continue
        rel = os.path.relpath(
            os.path.dirname(package["manifest_path"]), root
        )
        member_dirs[package["name"]] = os.path.normpath(rel)
        member_pkgs[package["name"]] = package
    member_ids, nonmember_ids = transitive_dependents(metadata, root_id)
    if nonmember_ids:
        package = by_id[nonmember_ids[0]]
        raise Refusal(
            "probe-nonmember-dependent",
            f"{package['name']} {package.get('manifest_path', '')}",
        )
    transitive = {by_id[pid]["name"] for pid in member_ids}
    pinned = load_dependents(dependents_path)
    allowlist = set(pinned)
    unlisted = sorted(transitive - allowlist)
    if unlisted:
        raise Refusal("probe-unlisted-dependent", unlisted[0])
    stale = sorted(allowlist - transitive)
    if stale:
        raise Refusal("probe-stale-dependent", stale[0])
    for name in sorted(allowlist):
        package = member_pkgs[name]
        if metadata_edges(package) != pinned[name]:
            raise Refusal(
                "probe-dependent-edge-changed",
                f"{name}: edge changed, re-review",
            )
        manifest = load_manifest(
            os.path.join(root, member_dirs[name], "Cargo.toml")
        )
        check_dependent_unfeatured(name, manifest, package)
    checked = {root_pkg: True}
    for package in sorted(allowlist):
        checked[package] = False
    check_no_allow_lints(root, metadata, set(checked))
    root_manifest = load_manifest(os.path.join(root, "Cargo.toml"))
    dependent_dirs = sorted(member_dirs[name] for name in allowlist)
    check_manifest_lints(root, root_manifest, dependent_dirs)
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

    The root package runs every config. Each allowlisted
    dependent runs once at default resolve: allowlisting
    attests (human-reviewed, see DEPENDENTS.toml) that this
    compiles every use the member can name.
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


PROBE_ENV_KEEP = (
    "PATH",
    "HOME",
    "TMPDIR",
    "TMP",
    "TEMP",
    "CARGO_HOME",
    "RUSTUP_HOME",
    "CARGO_NET_OFFLINE",
)


def probe_env(work):
    """Sanitised environment for probe cargo runs.

    Only the pass-through allowlist survives; every
    flag-bearing variable (RUSTFLAGS,
    CARGO_ENCODED_RUSTFLAGS, CARGO_BUILD_RUSTFLAGS,
    CARGO_TARGET_*_RUSTFLAGS, ...) is dropped by
    construction instead of scanned. The probe sets its
    own flags, target dir and job cap.
    """
    env = {
        key: value
        for key, value in os.environ.items()
        if key in PROBE_ENV_KEEP
    }
    env["RUSTFLAGS"] = "--cap-lints=warn"
    env["CARGO_TARGET_DIR"] = os.path.join(work, "target")
    env["CARGO_BUILD_JOBS"] = "2"
    return env


def check_command(flags):
    """cargo check argv; build rustflags pinned empty (CLI
    wins over files for that one key; target rustflags
    and wrappers have no CLI neutralization, so the
    reachable configs that set them refuse instead)."""
    cmd = cargo_prefix() + ["check", "--locked", "--message-format=json"]
    cmd += ["--config", "build.rustflags=[]"]
    cmd.extend(flags)
    return cmd


def cargo_config_files(probe):
    """Reachable `.cargo/config*` files (probe chain + home)."""
    files = []
    directory = os.path.abspath(probe)
    while True:
        for name in ("config.toml", "config"):
            candidate = os.path.join(directory, ".cargo", name)
            if os.path.isfile(candidate):
                files.append(candidate)
        parent = os.path.dirname(directory)
        if parent == directory:
            break
        directory = parent
    home = os.environ.get("CARGO_HOME") or os.path.join(
        os.path.expanduser("~"), ".cargo"
    )
    for name in ("config.toml", "config"):
        candidate = os.path.join(home, name)
        if os.path.isfile(candidate):
            files.append(candidate)
    return files


def check_cargo_config_clean(probe):
    """Refuse config-file rustflags and wrappers reachable
    from the probe.

    `target.*.rustflags` has no CLI neutralization, so any
    reachable `.cargo/config*` that sets rustflags (build
    or target, non-empty) refuses, as does one that
    selects a compiler wrapper (which could append its
    own suppression flags outside rustc's view). The
    probe tree carries the root's `.cargo` copy, so it is
    covered by the probe chain.
    """
    for path in cargo_config_files(probe):
        if tomllib is None:
            raise Refusal("probe-needs-tomllib", path)
        try:
            with open(path, "rb") as handle:
                config = tomllib.load(handle)
        except OSError:
            raise Refusal("probe-cargo-config-unreadable", path)
        except tomllib.TOMLDecodeError as error:
            raise Refusal("probe-cargo-config-unparseable", f"{path}: {error}")
        build = config.get("build")
        if isinstance(build, dict):
            if build.get("rustflags"):
                raise Refusal("probe-config-rustflags", f"{path} [build]")
            for key in ("rustc-wrapper", "rustc-workspace-wrapper"):
                if build.get(key):
                    raise Refusal(
                        "probe-config-rustc-wrapper", f"{path} [build.{key}]"
                    )
        target = config.get("target")
        if isinstance(target, dict):
            for triple, table in sorted(target.items()):
                if isinstance(table, dict) and table.get("rustflags"):
                    raise Refusal(
                        "probe-config-rustflags", f"{path} [target.{triple}]"
                    )


def _stderr_tail(text):
    """Last cargo stderr lines for a refusal detail."""
    lines = [line for line in (text or "").splitlines() if line.strip()]
    tail = " / ".join(lines[-3:])
    return tail[:300]


def run_check(probe, name, flags, work):
    """Deprecated diagnostics for one config; refuse on errors.

    Error-level output refuses (a broken tree suppresses
    warnings, so the list would be silently short): the check
    is its own precheck. A check that emits no artifact, or
    exits nonzero without error output (a cargo-level
    failure, e.g. a panicking build script), refuses too:
    either would otherwise print short counts as success.
    Cargo runs sanitised (`probe_env`, config rustflags
    refused). Returns [(message, spans)] with spans
    [(file, start_line)] for primary .rs spans.
    """
    check_cargo_config_clean(probe)
    cmd = check_command(flags)
    env = probe_env(work)
    start = time.monotonic()
    print(f"probe: check start {name}", file=sys.stderr, flush=True)
    try:
        proc = subprocess.run(
            cmd,
            cwd=probe,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            check=False,
            text=True,
            env=env,
        )
    finally:
        print(
            f"probe: check done {name} in {_elapsed(start)}",
            file=sys.stderr,
        )
    found = []
    saw_artifact = False
    for line in proc.stdout.splitlines():
        line = line.strip()
        if not line.startswith("{"):
            continue
        try:
            envelope = json.loads(line)
        except ValueError:
            continue
        if envelope.get("reason") == "compiler-artifact":
            saw_artifact = True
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
    if not saw_artifact:
        raise Refusal(
            "probe-check-failed",
            f"[{name}] no compiler-artifact envelope: "
            f"{_stderr_tail(proc.stderr)}",
        )
    if proc.returncode != 0:
        # Error envelopes raise above; any other nonzero
        # exit is a cargo-level failure with no
        # diagnostics at all (build-script panic,
        # resolution failure, bad toolchain directive).
        raise Refusal(
            "probe-check-failed",
            f"[{name}] exit {proc.returncode} without error output: "
            f"{_stderr_tail(proc.stderr)}",
        )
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

# rustc qualifies an inherent method whose impl block lives outside
# its type's module with the impl path: `mod::<impl Type>::method`
# (observed after the render split moved `impl Evidence` beside its
# declaration file). The self type may itself carry `::`; the method
# name never does.
IMPL_METHOD_RE = re.compile(r"^(.*)::<impl ([^<>]+)>::([^:]+)$")


def attribute_message(text, items, bare):
    """Mirrored item for a deprecated message, or None for fields.

    Methods attribute by their `Scope::method` path, variants by
    their enum, everything else by bare name. An impl-qualified
    method (`mod::<impl Type>::method`) attributes by its self
    type and method name; trait-impl methods refuse. Refuses when
    the message names nothing mirrored (a new shape or a leak).
    """
    match = MSG_RE.match(text)
    if not match:
        raise Refusal("probe-message-shape", text[:100])
    kind, path = match.group(1), match.group(2)
    if kind == "field":
        return None
    segments = path.split("::")
    if kind == "method":
        impl = IMPL_METHOD_RE.match(path)
        if impl is None:
            candidate = "::".join(segments[-2:])
        elif " as " in impl.group(2):
            raise Refusal("probe-message-unattributed", f"{kind} {path}"[:100])
        else:
            self_ty = impl.group(2).split("::")[-1]
            candidate = f"{self_ty}::{impl.group(3)}"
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


ALIAS_ITEM_RE = re.compile(
    r"(?<![A-Za-z0-9_'])(?:pub(?:\s*\([^)]*\))?\s+)?"
    r"(type|const|static)\s+([A-Za-z_][A-Za-z0-9_]*)"
)


def transparent_target(rhs):
    """Dotted path when the RHS is one transparent path, else None.

    A `&`/`&mut` reference to the path is still
    transparent (a re-export of the value by reference).
    """
    text = rhs.strip()
    if text.startswith("&"):
        text = text[1:].strip()
        if text.startswith("mut ") or text == "mut":
            text = text[3:].strip()
    if re.fullmatch(
        r"(::)?[A-Za-z_][A-Za-z0-9_]*(?:::[A-Za-z_][A-Za-z0-9_]*)*", text
    ):
        return text
    return None


def alias_spans(text):
    """[(kind, name, start, end, target)] alias-item spans.

    `text` is comment/string-blanked (braces balanced,
    newlines kept). A span starts at a `type`/`const`/
    `static` item with an initializer (`=` at depth 0
    before `;`/`{`/`}`) and ends at its `;` at depth 0.
    `target` is the dotted path when the whole
    initializer is one transparent path, else None.
    `const fn` (incl. qualifiers), bare declarations
    (`type A;`, trait `const X: T;`, extern `static`),
    lifetimes (`&'static`) and idents merely containing
    the keywords form no span. Macro bodies are covered
    textually (their expansions are real bridges).
    """
    spans = []
    for match in ALIAS_ITEM_RE.finditer(text):
        kind = match.group(1)
        rest = text[match.end():]
        if kind == "const":
            qual = re.match(r"\s*(?:unsafe\s+|extern\s+\"[^\"]*\"\s+)*", rest)
            after = rest[qual.end():]
            if re.match(r"fn\b", after):
                continue
        depth = 0
        i = match.end()
        n = len(text)
        init = None
        while i < n:
            c = text[i]
            if c in "{([":
                depth += 1
            elif c in "})]":
                if depth == 0:
                    break
                depth -= 1
            elif depth == 0:
                if c == "=":
                    # `==`, `=>`, `>=`, `<=`, `!=` are not bindings.
                    nxt = text[i + 1] if i + 1 < n else ""
                    prv = text[i - 1] if i > 0 else ""
                    if nxt not in "=>" and prv not in "=<>!":
                        init = i
                        break
                elif c in ";{}":
                    break
            i += 1
        if init is None:
            continue
        depth = 0
        j = init + 1
        while j < n:
            c = text[j]
            if c in "{([":
                depth += 1
            elif c in "})]":
                if depth == 0:
                    break
                depth -= 1
            elif c == ";" and depth == 0:
                start = text.count("\n", 0, match.start()) + 1
                end = text.count("\n", 0, j) + 1
                target = transparent_target(text[init + 1:j])
                spans.append((kind, match.group(2), start, end, target))
                break
            j += 1
    return spans


def check_no_alias_bridges(probe, rows):
    """Refuse rows enclosed in a transparent alias binding.

    A downstream use of `type A = Old` (or a `const`/
    `static` bound to one mirrored path) emits no
    deprecation diagnostic, so the alias definition's own
    row would silently stand for any number of hidden
    callers. Composite initializers (arrays, expressions,
    blocks) are not transparent: their users are not
    switch-callers of the mentioned item.
    """
    by_file = {}
    for rel, lineno, item in rows:
        by_file.setdefault(rel, []).append((lineno, item))
    for rel in sorted(by_file):
        with open(
            os.path.join(probe, rel), encoding="utf-8", errors="replace"
        ) as handle:
            spans = alias_spans(_strip_to_braces(handle.read()))
        for lineno, item in sorted(by_file[rel]):
            for kind, name, start, end, target in spans:
                if not (start <= lineno <= end):
                    continue
                if target is None:
                    continue
                if target == item or target.endswith("::" + item):
                    raise Refusal(
                        "probe-alias-bridge",
                        f"{rel}:{lineno} {item} in {kind} {name} = {target}",
                    )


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
    checked = check_reverse_dependents(root, rooted(root, args.dependents))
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
        check_no_alias_bridges(probe, rows)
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
    parser.add_argument("--dependents", default="src/records/DEPENDENTS.toml")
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
