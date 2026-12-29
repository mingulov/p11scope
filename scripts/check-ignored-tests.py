#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-3.0-or-later
# SPDX-FileCopyrightText: 2026 Denis Mingulov
"""Every ignored Rust test is a tracked obligation (v0.5 closure).

Scans the workspace Rust sources under src/, tests/ and crates/ for real
`#[ignore]` attributes (comment and string mentions do not count) and
compares them both ways against tests/ignored-tests.json:

- an ignore site with no inventory entry fails;
- an inventory entry with no matching site fails;
- a skip entry (its path is curated in the runner's SKIP_TESTS list)
  without an `until` field fails, and so does an `until` on any other
  entry: `until` is either a dotted version ("0.8.0") or an object
  {"item": work item, "owner": lane/role that revisits it}. A version
  at or below the release under development fails as expired, so a
  deferral ("deferred to 0.6.0") cannot outlive its release silently;
  a version above it must name a known release
  (ALLOWED_UNTIL_VERSIONS), so a stale label ("0.8.1") cannot stand
  silently either. A dict `until` is a permanent standing skip only:
  its item must start with "permanent:"; any other dict names no
  version and fails, so every real deferral carries an expiry.
- a `feature` entry without a non-empty `owner` fails: the owner names
  the lane that runs the test (a runner list or a dedicated build).
  The owner must be one of ALLOWED_OWNERS, and every allowed owner has
  a curation list in OWNER_LISTS; a new lane extends that map. An owned
  entry missing from its owner's list fails, and a list member that
  resolves to no owned entry fails;
- a `privileged` or `live-kernel` entry outside tests/ whose test is
  not curated in scripts/run-privileged-lib-tests.sh fails. A
  `performance`/`helper` lib entry whose source #[ignore] reason starts
  (after leading whitespace) with a `privileged:`/`root:` marker fails
  too: the marker declares a
  privileged test, so the row must be curated as privileged instead of
  hiding in a curation-free cell. Macro-defined
  sites (path ending in `!`) expand to their `name!(test, ...)`
  invocations in the same file; every default-build expansion must be
  curated in the default lists, while expansions gated on a cargo
  feature exist in no default binary, so they must be curated in
  WIDE_DETAILED_2112_TESTS instead (the runner's own drift check cannot
  see them);
- a `live-kernel` or `privileged` entry under tests/ (an ignored
  integration test) must be curated as `file:path` in the runner's
  INTEGRATION_TESTS list, and every list member must resolve back to
  such an entry.
- a `known-failing` entry is a ledger-owned co-site recorded
  alongside the lane cell (at most one lane cell plus one co-site per
  test); its curation is the typed known-failing row, so the
  lane-marker rules do not apply to it.

A test file cut into `include!("<dir>/part_NNN.rs");` parts is scanned as
the uncut file: a part's text stands in place of its `include!` line, and
its sites belong to the including file, so cutting a file again moves no
inventory entry. A missing part fails, and so does a part included from
two places; a part nothing includes is scanned as a file of its own.

Every run prints the exact size of each curation list, so the relation
between the privileged selection and the inventory stays explicit.

Usage:
  python3 -I scripts/check-ignored-tests.py [--root DIR]
      [--inventory PATH] [--runner PATH]
"""

import importlib.util
import os
import re
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
DEFAULT_INVENTORY = "tests/ignored-tests.json"
DEFAULT_RUNNER = "scripts/run-privileged-lib-tests.sh"
DEFAULT_MANIFEST = "Cargo.toml"
# Skip-expiry source: the release under development. Cargo.toml still
# carries the last RELEASED version, so expiry cannot be judged from it
# alone ("deferred to 0.6.0" would never expire while 0.6.0 is built).
# The checker judges against the greater of this constant and the
# Cargo.toml version; bump the constant when development moves to the
# next release (the Cargo.toml side then covers the release-cut window
# even if the bump lags). If the constant lags when 0.7.0 development
# starts (manifest still 0.6.0), "0.7.0" untils stand all cycle and
# expire only at the 0.7.0 release cut: fail-closed, but late. The
# suite pins the value so bumps are deliberate and reviewed.
DEVELOPMENT_VERSION = "0.6.0"
# Known release labels a version `until` may name (controller fix1
# note 2026-11-26: postponed items go to the next feature release;
# an unknown label fails instead of standing silently). Extend
# deliberately when a new release line opens; the suite pins refusals.
ALLOWED_UNTIL_VERSIONS = ("0.7.3", "0.8.0", "0.9.0")
SCAN_DIRS = ("src", "tests", "crates")
EXCLUDED_SEGMENTS = ("third-party", "target")
RUNNER_LISTS = (
    "DEFAULT_TESTS",
    "ALTERNATIVE_TESTS",
    "LONG_TESTS",
    "BTRFS_TESTS",
    "OVERLAY_TESTS",
    "EXPECTED_FAILURE_TESTS",
    "SKIP_TESTS",
)
# Fixture membership, not a campaign list: documents which DEFAULT_TESTS
# members need runner-built inputs. Sized in the counts line; it never
# curates by itself.
FIXTURE_LIST = "COUNTER_FIXTURE_TESTS"
# Wrap-fixture membership, not a campaign list either: documents which
# LONG_TESTS members need the runner-built prebuilt32-object inputs.
WRAP_FIXTURE_LIST = "WRAP_FIXTURE_TESTS"
# Btrfs provisioning for expected failures, not a campaign list either:
# the xfail members that also need the loop-mounted btrfs TMPDIR.
BTRFS_XFAIL_LIST = "BTRFS_TMPDIR_XFAIL_TESTS"
# Wide-only membership, not a campaign list either: the DEFAULT_TESTS
# and LONG_TESTS members that exist only in a wide-detailed-2112
# binary. Sized in the counts line; the --full-512 runner mode proves
# a FULL-512 binary lacks exactly these. Every member must stay a
# default/long campaign member (checked below); the suite pins the set
# against the cfg gates.
WIDE_ONLY_LIST = "WIDE_ONLY_TESTS"
WIDE_LIST = "WIDE_DETAILED_2112_TESTS"
WIDE_OWNER = "wide-detailed-2112 runner"
COUNTER_PROOF_LIST = "COUNTER_BANK_PROOF_TESTS"
COUNTER_PROOF_OWNER = "counter-bank-proof build"
COUNTER_ARTIFACTS_LIST = "COUNTER_ARTIFACTS_TESTS"
COUNTER_ARTIFACTS_OWNER = "counter-artifacts build"
DISCOVER_BTRFS_SUBVOL_LIST = "DISCOVER_BTRFS_SUBVOL_TESTS"
DISCOVER_BTRFS_SUBVOL_OWNER = "discover-btrfs-subvol cell"
# Every allowed feature owner and the curation list that proves it. The
# form tells how an entry resolves to a member: the wide runner
# curates plain lib paths, the counter builds and the
# discover btrfs-subvolume cell curate `file:path` selectors (their
# tests are integration targets).
OWNER_LISTS = (
    (WIDE_OWNER, WIDE_LIST, "path"),
    (COUNTER_PROOF_OWNER, COUNTER_PROOF_LIST, "file:path"),
    (COUNTER_ARTIFACTS_OWNER, COUNTER_ARTIFACTS_LIST, "file:path"),
    (DISCOVER_BTRFS_SUBVOL_OWNER, DISCOVER_BTRFS_SUBVOL_LIST, "file:path"),
)
ALLOWED_OWNERS = tuple(owner for owner, _, _ in OWNER_LISTS)
INTEGRATION_LIST = "INTEGRATION_TESTS"
INTEGRATION_CELLS = ("live-kernel", "privileged")
COUNT_LISTS = (
    *RUNNER_LISTS,
    FIXTURE_LIST,
    WRAP_FIXTURE_LIST,
    BTRFS_XFAIL_LIST,
    WIDE_ONLY_LIST,
    *(name for _, name, _ in OWNER_LISTS),
    INTEGRATION_LIST,
)
LIB_CELLS = ("privileged", "live-kernel")
PRIVILEGED_REASON_MARKERS = ("privileged:", "root:")

MOD_RE = re.compile(
    r"((?:#\s*\[[^\]]*\]\s*)*)"
    r"(?:pub(?:\s*\([^)]*\))?\s+)?"
    r"mod\s+([A-Za-z_][A-Za-z0-9_]*)\s*(;|\{)"
)
IGNORE_RE = re.compile(r"#\s*\[\s*ignore\b")
FN_RE = re.compile(r"\bfn\s+([A-Za-z_][A-Za-z0-9_]*|\$name)\b")
MACRO_DEF_RE = re.compile(r"macro_rules!\s*([A-Za-z_][A-Za-z0-9_]*)\s*\{")
PART_RE = re.compile(
    r'^[ \t]*include!\("([^"\n]+/part_[0-9]+\.rs)"\);[ \t]*(?:\n|\Z)', re.M)
PATH_ATTR_RE = re.compile(r'path\s*=\s*"([^"]+)"')


def strip_code(text):
    """Blank comments and string/char literals, keeping offsets and newlines."""
    out = list(text)
    n = len(text)

    def blank(a, b):
        for k in range(a, b):
            if out[k] != "\n":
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
        elif c == "r" and nxt in "#\"":
            m = re.match(r'r#*"', text[i:])
            if m:
                close = '"' + "#" * (len(m.group(0)) - 2)
                j = text.find(close, i + len(m.group(0)))
                j = n if j < 0 else j + len(close)
                blank(i, j)
                i = j
            else:
                i += 1
        elif c == '"':
            j = i + 1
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
            m = re.match(r"'(?:\\.|[^'\\])'", text[i:])
            if m:
                blank(i, i + len(m.group(0)))
                i += len(m.group(0))
            else:
                i += 1
        else:
            i += 1
    return "".join(out)


def decode_rust_str(raw):
    """Decode the escapes of a plain (non-raw) Rust string body."""
    out = []
    i = 0
    while i < len(raw):
        if raw[i] == "\\" and i + 1 < len(raw):
            esc = raw[i + 1]
            simple = {"n": "\n", "t": "\t", "r": "\r",
                      "\\": "\\", '"': '"', "0": "\0"}
            if esc in simple:
                out.append(simple[esc])
                i += 2
            elif esc == "x":
                out.append(chr(int(raw[i + 2:i + 4], 16)))
                i += 4
            elif esc == "u":
                end = raw.find("}", i + 3)
                out.append(chr(int(raw[i + 3:end], 16)))
                i = end + 1
            else:
                out.append(esc)
                i += 2
        else:
            out.append(raw[i])
            i += 1
    return "".join(out)


def join_parts(path):
    """(text, parts): the file with its generated parts put back in place.

    Raises like `read_text` for an unreadable file or part.
    """
    text = path.read_text(encoding="utf-8")
    parts = []

    def body(match):
        part = path.parent / match.group(1)
        try:
            joined, nested = join_parts(part)
        except FileNotFoundError as exc:
            raise OSError(f"missing include! part {part}") from exc
        parts.append(part)
        parts.extend(nested)
        return joined if joined.endswith("\n") else joined + "\n"

    return PART_RE.sub(body, text), parts


def included_parts(files):
    """{part: [files including it]} over `files`; unreadable files add none."""
    included = {}
    for path in files:
        try:
            parts = join_parts(path)[1]
        except (OSError, UnicodeDecodeError):
            continue  # whoever scans the file reports it
        for part in parts:
            included.setdefault(part, []).append(path)
    return included


def scan_dir_files(directory, predicate):
    """(files, problems): matching regular files directly inside `directory`.

    `pathlib` globbing swallows listing failures, so this uses
    `os.scandir` and reports them as typed problems instead.
    """
    try:
        entries = sorted(os.scandir(directory), key=lambda entry: entry.name)
    except OSError as exc:
        return [], [f"cannot scan directory {directory}: {exc.strerror or exc}"]
    return [Path(entry.path) for entry in entries
            if predicate(entry.name) and entry.is_file()], []


def scan_tree_files(top, predicate, excluded=()):
    """(files, problems): every matching file under `top`, sorted.

    Enumeration failures are typed problems, never silent skips:
    `os.walk` reports unreadable directories through `onerror`
    (bare `Path.rglob` suppresses them). Directory symlinks are not
    followed; `excluded` prunes matching directory names at every
    level. File symlinks are yielded and fail at read time when
    dangling. Shared with the privileged producer, which imports
    this module for its token-index scan.
    """
    files = []
    problems = []

    def onerror(exc):
        problems.append(f"cannot scan directory {exc.filename}: {exc.strerror or exc}")

    for dirpath, dirnames, filenames in os.walk(top, onerror=onerror, followlinks=False):
        dirnames[:] = sorted(name for name in dirnames if name not in excluded)
        for name in sorted(filenames):
            if predicate(name):
                files.append(Path(dirpath) / name)
    return files, problems


def crate_roots(root):
    """Crate-root files: workspace lib/bin, every tests/ file, every crates/ member.

    Returns (roots, problems): listing failures are typed problems.
    """
    roots = []
    problems = []
    for cand in (root / "src" / "lib.rs", root / "src" / "main.rs"):
        if cand.is_file():
            roots.append(cand)
    tests = root / "tests"
    if tests.is_dir():
        found, scan_problems = scan_dir_files(tests, lambda name: name.endswith(".rs"))
        roots.extend(found)
        problems.extend(scan_problems)
    crates = root / "crates"
    if crates.is_dir():
        cargo_files, cargo_problems = scan_tree_files(
            crates, lambda name: name == "Cargo.toml", EXCLUDED_SEGMENTS)
        problems.extend(cargo_problems)
        for cargo in cargo_files:
            member = cargo.parent
            for cand in (member / "src" / "lib.rs", member / "src" / "main.rs"):
                if cand.is_file():
                    roots.append(cand)
            for sub in ("tests", "benches", "examples"):
                subdir = member / sub
                if subdir.is_dir():
                    found, scan_problems = scan_dir_files(
                        subdir, lambda name: name.endswith(".rs"))
                    roots.extend(found)
                    problems.extend(scan_problems)
    return roots, problems


def child_candidates(path, name, inline=()):
    """Where `mod name;` inside `path` may live (Rust file lookup rules).

    Inline modules in the enclosing file (`mod tests { mod child; }`)
    add directory segments after the file stem, mirroring rustc's
    `#[path]`/file lookup for inline modules. For an inline child
    only the nested candidates are rustc's: the legacy parent/base
    fallbacks name files rustc never selects for that module, and
    scanning one as the child would attribute its sites to the
    child's module path (a legacy-path shadow).
    """
    if path.stem in ("mod", "lib", "main"):
        base = path.parent
    else:
        base = path.parent / path.stem
    nested = base.joinpath(*inline) if inline else base
    if inline:
        candidates = [
            nested / f"{name}.rs",
            nested / name / "mod.rs",
        ]
    else:
        candidates = [
            nested / f"{name}.rs",
            nested / name / "mod.rs",
            base / f"{name}.rs",
            base / name / "mod.rs",
            path.parent / f"{name}.rs",
        ]
    seen, unique = set(), []
    for cand in candidates:
        if cand not in seen:
            seen.add(cand)
            unique.append(cand)
    return unique


def build_filemap(root):
    """Map every reachable .rs file to its module path segments.

    Returns (filemap, problems): unreadable files are typed
    problems. Files that are merely absent (an unresolvable `mod`
    target names no file that could hide an ignore site) stay silent.
    """
    filemap = {}
    problems = []

    def visit(path, prefix):
        if path in filemap:
            return
        try:
            text, _ = join_parts(path)
        except FileNotFoundError:
            return
        except (OSError, UnicodeDecodeError) as exc:
            problems.append(f"cannot read source {path}: {exc}")
            return
        filemap[path] = prefix
        stripped = strip_code(text)
        for match in MOD_RE.finditer(stripped):
            # #[path] strings are blanked above; read them from the original.
            original_attrs = text[match.start(1):match.end(1)]
            path_match = PATH_ATTR_RE.search(original_attrs)
            name, term = match.group(2), match.group(3)
            if term != ";":
                continue
            inline = inline_mods_at(stripped, match.start())
            if path_match:
                stem_dir = (
                    [] if path.stem in ("mod", "lib", "main") else [path.stem]
                )
                nested = path.parent.joinpath(*(stem_dir + inline))
                nested_target = nested / path_match.group(1)
                legacy_target = path.parent / path_match.group(1)
                # #[path] resolution is context-deterministic, with
                # no existence fallback either way: an inline child
                # resolves only under the nested directory (the
                # legacy parent-relative file is a shadow rustc
                # never selects), and a non-inline decl resolves
                # only relative to the directory containing this
                # source file (a nested <stem>/ file is likewise a
                # shadow). Existence must never choose the target.
                target = nested_target if inline else legacy_target
                visit(target, prefix + inline + [name])
            else:
                found = [
                    c for c in child_candidates(path, name, inline) if c.is_file()
                ]
                if found:
                    visit(found[0], prefix + inline + [name])

    entries, root_problems = crate_roots(root)
    problems.extend(root_problems)
    for entry in entries:
        visit(entry, [])
    return filemap, problems


def rust_files(root):
    """Every scanned .rs file, sorted, minus excluded segments.

    Returns (files, problems): enumeration failures are typed
    problems, never silent skips.
    """
    found = []
    problems = []
    for dirname in SCAN_DIRS:
        top = root / dirname
        if not top.is_dir():
            continue
        files, scan_problems = scan_tree_files(
            top, lambda name: name.endswith(".rs"), EXCLUDED_SEGMENTS)
        found.extend(files)
        problems.extend(scan_problems)
    return found, problems


def macro_spans(stripped):
    """(name, start, end) brace spans of every macro_rules! definition."""
    spans = []
    for match in MACRO_DEF_RE.finditer(stripped):
        depth = 1
        i = match.end()
        while i < len(stripped) and depth:
            if stripped[i] == "{":
                depth += 1
            elif stripped[i] == "}":
                depth -= 1
            i += 1
        spans.append((match.group(1), match.start(), i))
    return spans


def inline_mods_at(stripped, upto):
    """Inline `mod name {` segments enclosing the offset."""
    mods = []
    depth = 0
    pattern = re.compile(
        r"(?:pub(?:\s*\([^)]*\))?\s+)?mod\s+([A-Za-z_][A-Za-z0-9_]*)\s*\{|\{|\}"
    )
    for match in pattern.finditer(stripped[:upto]):
        token = match.group(0)
        if token == "{":
            depth += 1
        elif token == "}":
            depth -= 1
            while mods and mods[-1][1] >= depth:
                mods.pop()
        else:
            mods.append((match.group(1), depth))
            depth += 1
    return [name for name, _ in mods]


def attribute_end(stripped, start):
    """Offset just past the `#[...]` attribute starting at `start`."""
    depth = 0
    for idx in range(start, len(stripped)):
        char = stripped[idx]
        if char == "[":
            depth += 1
        elif char == "]":
            depth -= 1
            if depth == 0:
                return idx + 1
    raise ValueError("unterminated attribute")


def parse_reason(text, start, end):
    """The ignore reason: `= "..."` (possibly multiline) or "" when bare."""
    body = text[start:end]
    eq = body.find("=")
    if eq < 0:
        return ""
    quote = body.find('"', eq)
    if quote < 0:
        raise ValueError("ignore reason is not a string")
    i = start + quote + 1
    while True:
        if i >= len(text):
            raise ValueError("unterminated ignore reason")
        if text[i] == "\\":
            i += 2
            continue
        if text[i] == '"':
            return decode_rust_str(text[start + quote + 1:i])
        i += 1


def scan_file(path, filemap):
    """All ignore sites in one file.

    Returns (sites, errors). A site is (line, module_segments, item, macro,
    reason) where item is the following fn name ($name in macros) and macro
    is the enclosing macro_rules! name or None. Unreadable files are
    errors, never silent skips.
    """
    try:
        text, _ = join_parts(path)
    except (OSError, UnicodeDecodeError) as exc:
        return [], [f"cannot read source: {exc}"]
    stripped = strip_code(text)
    spans = macro_spans(stripped)
    base = filemap.get(path, [])
    sites, errors = [], []
    for match in IGNORE_RE.finditer(stripped):
        line = text.count("\n", 0, match.start()) + 1
        try:
            end = attribute_end(stripped, match.start())
            reason = parse_reason(text, match.start(), end)
        except ValueError as exc:
            errors.append(f"{path}:{line}: {exc}")
            continue
        fn_match = FN_RE.search(stripped, end, min(len(stripped), end + 2000))
        if fn_match is None:
            errors.append(f"{path}:{line}: #[ignore] with no following fn")
            continue
        gap = stripped[end:fn_match.start()]
        if re.search(r"[{;}()=]", gap):
            errors.append(f"{path}:{line}: #[ignore] is not on a fn item")
            continue
        enclosing = [name for name, lo, hi in spans if lo <= match.start() < hi]
        macro = enclosing[-1] if enclosing else None
        mods = inline_mods_at(stripped, match.start())
        sites.append((line, base + mods, fn_match.group(1), macro, reason))
    return sites, errors


def scan_sources(root):
    """{file: [(line, path, macro, reason)]} plus parse errors."""
    root = Path(root)
    filemap, map_problems = build_filemap(root)
    found, errors = {}, list(map_problems)
    files, list_problems = rust_files(root)
    errors.extend(list_problems)
    included = included_parts(files)
    for part, owners in sorted(included.items()):
        if len(owners) > 1:
            errors.append(f"{part.relative_to(root)}: included by both "
                          + " and ".join(str(owner.relative_to(root)) for owner in owners))
    for path in files:
        if path in included:
            continue
        sites, file_errors = scan_file(path, filemap)
        for message in file_errors:
            errors.append(f"{path.relative_to(root)}: {message}")
        if sites:
            rel = path.relative_to(root).as_posix()
            found[rel] = []
            for line, segments, item, macro, reason in sites:
                if macro is not None:
                    full = "::".join([*segments, macro]) + "!"
                else:
                    full = "::".join([*segments, item])
                found[rel].append((line, full, macro, reason))
    return found, errors


def runner_lists(runner_path):
    """{list name: set of curated items} for every runner curation list."""
    text = Path(runner_path).read_text(encoding="utf-8")
    lists = {}
    for name in COUNT_LISTS:
        # A list may be empty, so its closing line may follow the opening one.
        match = re.search(rf"^{name}=\(\n(.*?)^\)", text, re.M | re.S)
        if match is None:
            raise ValueError(f"{runner_path} has no {name} list")
        items = set()
        for line in match.group(1).splitlines():
            entry = line.split("#")[0].strip()
            if entry:
                items.add(entry.split()[0])
        lists[name] = items
    return lists


def runner_registered(runner_path):
    """Test paths curated by the privileged runner's campaign lists."""
    lists = runner_lists(runner_path)
    registered = set()
    for name in RUNNER_LISTS:
        registered |= lists[name]
    return registered


def parse_version(text):
    """(1, 2, 3) from "1.2.3"; None when not a dotted-int version."""
    if not isinstance(text, str):
        return None
    match = re.fullmatch(r"\d+(?:\.\d+)*", text.strip())
    if match is None:
        return None
    return tuple(int(part) for part in match.group(0).split("."))


def version_at_most(a, b):
    """True when version tuple a <= b (shorter side zero-padded)."""
    width = max(len(a), len(b))
    left = a + (0,) * (width - len(a))
    right = b + (0,) * (width - len(b))
    return left <= right


def manifest_version(root):
    """The root Cargo.toml package version, or None when unreadable."""
    try:
        text = (Path(root) / DEFAULT_MANIFEST).read_text(encoding="utf-8")
    except (OSError, UnicodeDecodeError):
        return None
    match = re.search(r'^version\s*=\s*"([^"]+)"', text, re.M)
    if match is None:
        return None
    return parse_version(match.group(1))


def current_version(root):
    """The release under development: max(manifest, DEVELOPMENT_VERSION).

    Returns None only when Cargo.toml is missing or unparseable, in
    which case expiry cannot be judged and the check fails closed.
    """
    manifest = manifest_version(root)
    development = parse_version(DEVELOPMENT_VERSION)
    if manifest is None or development is None:
        return None
    if version_at_most(development, manifest):
        return manifest
    return development


def until_problem(until, current):
    """Failure detail for an `until` value, or None when it stands.

    A version fails when it is malformed, at/below the release under
    development (expiry judges first, so a past label reports
    expired, never unknown), or above it without naming a known
    release; a work item fails when it is not exactly
    {"item": ..., "owner": ...} with non-empty strings, and when its
    item is not a permanent standing skip (only "permanent:" items
    stand versionless; every other deferral names a version).
    """
    if isinstance(until, str):
        version = parse_version(until)
        if version is None:
            return f"until {until!r} is not a dotted version"
        if version_at_most(version, current):
            dotted = ".".join(str(part) for part in current)
            return f"until {until!r} expired at {dotted}"
        if until not in ALLOWED_UNTIL_VERSIONS:
            known = ", ".join(ALLOWED_UNTIL_VERSIONS)
            return f"until {until!r} names no known release (allowed: {known})"
        return None
    if not isinstance(until, dict) or set(until) != {"item", "owner"}:
        return f"until {until!r} must be a version or {{\"item\", \"owner\"}}"
    for key in ("item", "owner"):
        if not isinstance(until[key], str) or not until[key].strip():
            return f"until {key} must be a non-empty string"
    if not until["item"].startswith("permanent:"):
        return f"until item {until['item']!r} names no version: standing skips say 'permanent:', deferrals name a version"
    return None


def cfg_blocked_above(stripped, original, offset):
    """Attributes directly above `offset`, from the original text."""
    i = offset
    chunks = []
    while True:
        j = i - 1
        while j >= 0 and stripped[j] in " \t\n":
            j -= 1
        if j < 0 or stripped[j] != "]":
            break
        depth = 0
        k = j
        while k >= 0:
            if stripped[k] == "]":
                depth += 1
            elif stripped[k] == "[":
                depth -= 1
                if depth == 0:
                    break
            k -= 1
        if k < 1 or stripped[k - 1] != "#":
            break
        chunks.append(original[k - 1:j + 1])
        i = k - 1
    return "\n".join(reversed(chunks))


def default_absent(cfg_attrs):
    """True when the cfg gates need a cargo feature (absent by default).

    `not(...)` spans are removed first, so `cfg(not(feature = "x"))`
    counts as present while `cfg(feature = "x")` counts as absent —
    except `wide-detailed-2112`, the default profile since v0.7.0,
    which counts as present. Only plain `feature = "..."` gates occur.
    """
    remaining = re.sub(r"not\s*\([^()]*\)", "", cfg_attrs)
    feats = re.findall(r'feature\s*=\s*"([^"]+)"', remaining)
    if feats:
        return any(f != "wide-detailed-2112" for f in feats)
    return "feature" in remaining


def macro_expansions(path, macro):
    """(expansions, error): (name, default_absent) for each `macro!(name, ...)` invocation.

    An unreadable macro file is a typed error, never a silent empty
    expansion list.
    """
    try:
        text, _ = join_parts(Path(path))
    except (OSError, UnicodeDecodeError) as exc:
        return [], f"cannot read macro source {path}: {exc}"
    stripped = strip_code(text)
    def_spans = [(lo, hi) for _, lo, hi in macro_spans(stripped)
                 if _ == macro]
    found = []
    pattern = re.compile(rf"(?<![A-Za-z0-9_:]){re.escape(macro)}\s*!"
                         r"\s*([(\[{])")
    for match in pattern.finditer(stripped):
        if any(lo <= match.start() < hi for lo, hi in def_spans):
            continue
        arg = re.match(r"\s*([A-Za-z_][A-Za-z0-9_]*)",
                       stripped[match.end():])
        if arg is None:
            found.append((None, False))
            continue
        attrs = cfg_blocked_above(stripped, text, match.start())
        found.append((arg.group(1), default_absent(attrs)))
    return found, None


def known_failing_checker_module():
    path = Path(__file__).resolve().parents[1] / "scripts/check-known-failing.py"
    spec = importlib.util.spec_from_file_location("known_failing_checker", path)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


def load_inventory(inventory_path):
    """(schema_cells, entries, errors). Entries are raw dicts in file order."""
    checker = known_failing_checker_module()
    try:
        raw = Path(inventory_path).read_bytes().decode("utf-8")
    except FileNotFoundError:
        return set(), [], [f"{inventory_path}: missing inventory file"]
    except (OSError, UnicodeDecodeError) as exc:
        return set(), [], [f"{inventory_path}: cannot read inventory: {exc}"]
    data, parse_problems = checker.strict_json(raw, str(inventory_path))
    if data is checker.PARSE_FAILED:
        return set(), [], parse_problems
    if not isinstance(data, dict) or not isinstance(data.get("sites"), list):
        return set(), [], [f"{inventory_path}: expected an object with a "
                           '"sites" list']
    cells = data.get("cells", {})
    if not isinstance(cells, dict) or not cells:
        return set(), [], [f"{inventory_path}: expected a nonempty "
                           '"cells" legend']
    return set(cells), data["sites"], []


def check(root=ROOT, inventory=None, runner=None):
    """The full inventory check. Returns a list of failure lines (empty OK)."""
    root = Path(root)
    inventory = Path(inventory) if inventory else root / DEFAULT_INVENTORY
    runner = Path(runner) if runner else root / DEFAULT_RUNNER
    failures = []

    cells, entries, load_errors = load_inventory(inventory)
    failures.extend(f"FAIL inventory: {e}" for e in load_errors)
    try:
        lists = runner_lists(runner)
    except (OSError, ValueError) as exc:
        failures.append(f"FAIL runner: {exc}")
        lists = {}
    registered = set()
    for name in RUNNER_LISTS:
        registered |= lists.get(name, set())
    skip_paths = lists.get("SKIP_TESTS", set())
    wide = lists.get(WIDE_LIST, set())
    integration = lists.get(INTEGRATION_LIST, set())
    wide_only = lists.get(WIDE_ONLY_LIST, set())
    campaign = (lists.get("DEFAULT_TESTS", set())
                | lists.get("LONG_TESTS", set()))
    for member in sorted(wide_only):
        if member not in campaign:
            failures.append(f"FAIL runner: {WIDE_ONLY_LIST} member "
                            f"{member} is not a default/long campaign "
                            "member")
    current = current_version(root)
    if current is None:
        failures.append(f"FAIL {root / DEFAULT_MANIFEST}: cannot read "
                        "a package version, skip expiry cannot be judged")
    owned = {owner: (name, lists.get(name, set()), form)
             for owner, name, form in OWNER_LISTS}

    sites, scan_errors = scan_sources(root)
    failures.extend(f"FAIL scan: {e}" for e in scan_errors)

    indexed = {}
    for rel, items in sites.items():
        for line, full, macro, reason in items:
            indexed.setdefault((rel, full), []).append((line, macro, reason))

    seen = {}
    for pos, entry in enumerate(entries):
        where = f"{inventory} entry {pos}"
        if not isinstance(entry, dict):
            failures.append(f"FAIL {where}: not an object")
            continue
        keys = set(entry)
        is_feature = (isinstance(entry.get("cell"), str)
                      and entry["cell"] == "feature")
        is_skip = (isinstance(entry.get("path"), str)
                   and entry["path"] in skip_paths)
        want = ["file", "path", "reason", "cell"]
        if is_feature:
            want.append("owner")
        if is_skip:
            want.append("until")
        if keys != set(want):
            detail = []
            missing = sorted(set(want) - keys)
            extra = sorted(keys - set(want))
            if missing:
                detail.append("missing: " + ",".join(missing))
            if extra:
                detail.append("unexpected: " + ",".join(extra))
            failures.append(f"FAIL {where}: keys must be exactly "
                            f"{'/'.join(want)} ({'; '.join(detail)})")
            continue
        primitive = {"file": str, "path": str, "reason": str, "cell": str}
        if "owner" in entry:
            primitive["owner"] = str
        mistyped = sorted(key for key in primitive if not isinstance(entry[key], str))
        if mistyped:
            failures.append(f"FAIL {where}: {', '.join(mistyped)} must be strings")
            continue
        if "until" in entry and current is not None:
            problem = until_problem(entry["until"], current)
            if problem is not None:
                failures.append(f"FAIL {where}: {entry['path']} {problem}")
        key = (entry["file"], entry["path"])
        if key in seen:
            prior = seen[key]
            pair = {prior, entry.get("cell")} if isinstance(prior, str) else set()
            if len(pair) != 2 or "known-failing" not in pair:
                failures.append(f"FAIL {where}: duplicate of {key[0]} {key[1]}")
                continue
            # One lane cell plus one known-failing co-site: the ledger
            # owns the failure record while the lane keeps its curation.
            # A third site for the key still fails (pair is not a string).
            seen[key] = ("known-failing", "co-site")
        else:
            seen[key] = entry.get("cell")
        if not isinstance(entry["cell"], str) or entry["cell"] not in cells:
            failures.append(f"FAIL {where}: cell {entry['cell']!r} is not in "
                            f"the closed set {sorted(cells)}")
        matches = indexed.get(key, [])
        if not matches:
            failures.append(f"FAIL {where}: no matching #[ignore] site for "
                            f"{key[0]} {key[1]}")
            continue
        if entry["cell"] == "feature":
            owner = entry["owner"]
            if not isinstance(owner, str) or not owner.strip():
                failures.append(
                    f"FAIL {where}: feature {entry['path']} must name "
                    "a non-empty owner")
                continue
            if owner not in ALLOWED_OWNERS:
                failures.append(
                    f"FAIL {where}: feature {entry['path']} has unknown "
                    f"owner {owner!r} (expected one of "
                    f"{', '.join(ALLOWED_OWNERS)})")
                continue
            owned_name, members, form = owned[owner]
            key = entry["path"] if form == "path" else (
                f"{entry['file']}:{entry['path']}")
            if key not in members:
                failures.append(
                    f"FAIL {where}: feature {entry['path']} is owned by "
                    f"{owner} but not curated in {owned_name}")
            continue
        if (isinstance(entry.get("file"), str)
                and entry["file"].startswith("tests/")):
            if entry["cell"] in INTEGRATION_CELLS:
                curated = f"{entry['file']}:{entry['path']}"
                if curated not in integration:
                    failures.append(
                        f"FAIL {where}: {entry['cell']} integration "
                        f"{entry['path']} is not curated in "
                        f"{INTEGRATION_LIST}")
            continue
        if entry["cell"] not in LIB_CELLS:
            if entry["cell"] == "known-failing":
                # Ledger-owned co-site: curation lives in the typed
                # known-failing row, not the lane lists.
                continue
            _line, _macro, reason = matches[0]
            marker = next((mark for mark in PRIVILEGED_REASON_MARKERS
                           if reason.strip().startswith(mark)), None)
            if marker is not None:
                failures.append(
                    f"FAIL {where}: {entry['cell']} {entry['path']} carries "
                    f"a {marker} source marker in its #[ignore] reason but "
                    "is not filed as privileged/live-kernel")
            continue
        _line, macro, _reason = matches[0]
        if macro is None:
            if entry["path"] not in registered:
                failures.append(
                    f"FAIL {where}: {entry['cell']} {entry['path']} is not "
                    f"curated in {runner.relative_to(root)
                                     if runner.is_relative_to(root)
                                     else runner}")
        else:
            stem = entry["path"][:-1]
            module = stem.rsplit("::", 1)[0] if "::" in stem else ""
            expansions, macro_error = macro_expansions(root / entry["file"], macro)
            if macro_error is not None:
                failures.append(f"FAIL {where}: {macro_error}")
            elif not expansions:
                failures.append(f"FAIL {where}: macro {macro} has no "
                                "invocations to verify")
            for name, absent in expansions:
                expanded = f"{module}::{name}" if module else name
                if name is None:
                    failures.append(f"FAIL {where}: cannot parse a "
                                    f"{macro}! invocation")
                elif not absent and expanded not in registered:
                    failures.append(
                        f"FAIL {where}: {entry['cell']} macro {macro}! "
                        f"expands to {expanded}, not curated in "
                        f"{runner.relative_to(root)
                            if runner.is_relative_to(root) else runner}")
                elif absent and expanded not in wide:
                    failures.append(
                        f"FAIL {where}: {entry['cell']} macro {macro}! "
                        f"expands to feature-gated {expanded}, not "
                        f"curated in {WIDE_LIST}")

    for (rel, full), matches in sorted(indexed.items()):
        if (rel, full) not in seen:
            lines = ",".join(str(line) for line, _, _ in matches)
            failures.append(f"FAIL {rel}:{lines}: #[ignore] site {full} "
                            "has no inventory entry")

    wide_sites = set()
    for entry in entries:
        if not isinstance(entry, dict):
            continue
        if entry.get("cell") == "feature" and entry.get("owner") == WIDE_OWNER:
            wide_sites.add(entry.get("path"))
        path = entry.get("path")
        if (isinstance(path, str) and path.endswith("!")
                and entry.get("cell") in LIB_CELLS
                and (entry.get("file"), path) in indexed):
            stem = path[:-1]
            macro = stem.rsplit("::", 1)[-1]
            module = stem.rsplit("::", 1)[0] if "::" in stem else ""
            expansions, macro_error = macro_expansions(root / entry["file"], macro)
            if macro_error is not None:
                failures.append(f"FAIL {entry['file']}: {macro_error}")
                continue
            for name, absent in expansions:
                if name is not None and absent:
                    wide_sites.add(f"{module}::{name}" if module else name)
    for member in sorted(wide):
        if member not in wide_sites:
            failures.append(f"FAIL runner: {WIDE_LIST} member {member} is "
                            "not a wide-owned inventory site or a "
                            "feature-gated expansion")

    curated_sites = set()
    for entry in entries:
        if (isinstance(entry, dict) and isinstance(entry.get("file"), str)
                and entry["file"].startswith("tests/")
                and entry.get("cell") in INTEGRATION_CELLS):
            curated_sites.add(f"{entry['file']}:{entry.get('path')}")
    for member in sorted(integration):
        if member not in curated_sites:
            failures.append(f"FAIL runner: {INTEGRATION_LIST} member "
                            f"{member} is not a live-kernel/privileged "
                            "integration inventory entry")

    owned_sites = {owner: set() for owner, _, _ in OWNER_LISTS}
    for entry in entries:
        if not isinstance(entry, dict):
            continue
        if entry.get("cell") != "feature":
            continue
        for owner, _name, form in OWNER_LISTS:
            if entry.get("owner") == owner:
                key = entry.get("path") if form == "path" else (
                    f"{entry.get('file')}:{entry.get('path')}")
                owned_sites[owner].add(key)
    for owner, name, _ in OWNER_LISTS:
        if name == WIDE_LIST:
            continue  # the wide list owns expansions too; checked above
        for member in sorted(lists.get(name, set())):
            if member not in owned_sites[owner]:
                failures.append(f"FAIL runner: {name} member {member} is "
                                f"not an inventory site owned by {owner}")
    return failures


def main(argv):
    import argparse
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--root", default=str(ROOT))
    parser.add_argument("--inventory", default=None)
    parser.add_argument("--runner", default=None)
    args = parser.parse_args(argv)
    root = Path(args.root)
    failures = check(root=root, inventory=args.inventory, runner=args.runner)
    inv = Path(args.inventory) if args.inventory else root / DEFAULT_INVENTORY
    try:
        entries = load_inventory(inv)[1]
        count = len(entries)
    except (FileNotFoundError, OSError):
        count = 0
    runner = Path(args.runner) if args.runner else root / DEFAULT_RUNNER
    try:
        lists = runner_lists(runner)
        print("ignored-tests counts: " + " ".join(
            f"{name}={len(lists[name])}" for name in COUNT_LISTS))
    except (OSError, ValueError):
        pass
    for failure in failures:
        print(failure)
    if failures:
        print(f"ignored-tests: {len(failures)} problem(s), "
              f"{count} inventoried site(s)")
        return 1
    print(f"ignored-tests: all {count} inventoried site(s) match the sources; "
          "privileged, feature-owner and integration curation verified")
    return 0


def entry(argv):
    """CLI entry point: every operational failure is a typed refusal, never a traceback."""
    try:
        return main(argv)
    except (OSError, RecursionError, TypeError, ValueError, KeyError, UnicodeError) as exc:
        print(f"ignored-tests: internal refusal: {type(exc).__name__}: {exc}",
              file=sys.stderr)
        return 1


if __name__ == "__main__":
    sys.exit(entry(sys.argv[1:]))
