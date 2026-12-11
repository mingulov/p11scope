#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-3.0-or-later
# SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
"""Caller anchors: every CALLERS.md site pins the file holding its item.

Each `anchors.tsv` row names one item identity that is unique in the
post-split tree: the file plus the item path plus the item kind
(`Ty::method` for methods, `kind Name` for free items), resolved
through the `syn` item index (the prebuilt `split_sources_tool`
authority) -- never a bare name or substring.
`text` rows pin one needle occurrence inside one enclosing item, with
identifier-boundary matching, so superstrings (`fstatfs` for `fstat`)
do not satisfy them. `verbatim` rows pin a crate span token-equal to
its upstream span.

The expected row set is generated from the machine-readable site
spec: `Sites:` footers in CALLERS.md table rows and §7 bullets, the
§1.19 full-list bullets, and the oracle README `Items` column. The
checker requires the table to equal that set exactly (unknown refs,
missing rows, duplicate refs and row/site mismatches all fail), and
every row to name a live item (an empty table fails).

Prerequisite: a prebuilt `split_sources_tool` test binary under the
root (`target` plain and `build-dir` layouts, `$CARGO_TARGET_DIR`, or
`P11SCOPE_SPLIT_TOOL_BIN`). Without one the checker refuses with a
typed `split-tool-missing` message instead of building: build the
tool through the host lock first (the refusal names the command).
The checker never spawns Cargo itself.

Usage:
    check_anchors.py --check ROOT [TSV]
    check_anchors.py --self-test ROOT [TSV]
    check_anchors.py --find-tool ROOT
Exit 0 holds, 1 fails, 2 bad usage.
"""
import glob
import json
import os
import re
import subprocess
import sys

ITEM_KINDS = ("fn", "struct", "enum", "mod", "const", "static", "type", "trait", "union")
WORD_CHAR = re.compile(r"[A-Za-z0-9_]")
IDENT = re.compile(r"[A-Za-z_][A-Za-z0-9_]*\Z")
ROW_ID = re.compile(r"\d+\.\d+")
REF_NUMERIC = re.compile(r"(\d+\.\d+)(?:-([a-z]+))?\Z")
REF_119 = re.compile(r"1\.19-(\d+)-([a-z]+)\Z")
REF_7 = re.compile(r"7-([a-z]+)\Z")
REF_ORACLE = re.compile(r"oracle-([a-z_0-9]+)-([a-z]+)\Z")


def excel_letters(index):
    """Bijective base-26 letters: 0->a .. 25->z, 26->aa, ..."""
    out = ""
    value = index + 1
    while value:
        value, digit = divmod(value - 1, 26)
        out = chr(ord("a") + digit) + out
    return out


# --------------------------------------------------------------------------
# syn item index (split_sources_tool authority)
# --------------------------------------------------------------------------

_TOOL_TIMEOUT = 300


TOOL_MISSING = (
    "split-tool-missing: no prebuilt split_sources_tool under this root "
    "(P11SCOPE_SPLIT_TOOL_BIN, $CARGO_TARGET_DIR, target debug/build-dir layouts). "
    "Build it through the host lock first: "
    "p11-lock mise exec -- ./scripts/cargo.sh +1.99.1 test --locked "
    "--test split_sources_tool --no-run --target-dir target/<lane>"
)


def find_tool_binary(root):
    """Locate a prebuilt `split_sources_tool` test binary, newest first.

    Covers plain `debug` layouts and `build-dir` layouts (remote and
    redirected builds). Fake-root fixtures carry no target dir; fall
    back to the checkout that holds this script (walk up to
    `scripts/cargo.sh`).
    """
    candidates = []
    override = os.environ.get("P11SCOPE_SPLIT_TOOL_BIN")
    if override:
        candidates.append(override)
    target = os.environ.get("CARGO_TARGET_DIR")
    if target:
        candidates.extend(glob.glob(os.path.join(target, "debug", "deps", "split_sources_tool-*")))
        candidates.extend(glob.glob(os.path.join(target, "build-dir", "debug", "deps", "split_sources_tool-*")))
    candidates.extend(glob.glob(os.path.join(root, "target", "debug", "deps", "split_sources_tool-*")))
    candidates.extend(glob.glob(os.path.join(root, "target", "*", "debug", "deps", "split_sources_tool-*")))
    candidates.extend(glob.glob(os.path.join(root, "target", "build-dir", "debug", "deps", "split_sources_tool-*")))
    candidates.extend(glob.glob(os.path.join(root, "target", "*", "build-dir", "debug", "deps", "split_sources_tool-*")))
    anchor = os.path.dirname(os.path.abspath(__file__))
    for _ in range(6):
        if os.path.isfile(os.path.join(anchor, "scripts", "cargo.sh")):
            candidates.extend(glob.glob(os.path.join(anchor, "target", "debug", "deps", "split_sources_tool-*")))
            candidates.extend(glob.glob(os.path.join(anchor, "target", "*", "debug", "deps", "split_sources_tool-*")))
            candidates.extend(glob.glob(os.path.join(anchor, "target", "build-dir", "debug", "deps", "split_sources_tool-*")))
            candidates.extend(glob.glob(os.path.join(anchor, "target", "*", "build-dir", "debug", "deps", "split_sources_tool-*")))
            break
        parent = os.path.dirname(anchor)
        if parent == anchor:
            break
        anchor = parent
    binaries = [
        path for path in candidates
        if os.path.isfile(path) and os.access(path, os.X_OK)
        and "." not in os.path.basename(path).rsplit("-", 1)[-1]
    ]
    binaries.sort(key=lambda path: os.path.getmtime(path), reverse=True)
    return binaries[0] if binaries else None


def query_items_binary(tool, root, path):
    """Run one `items` query through the prebuilt binary."""
    env = dict(os.environ)
    env["P11SCOPE_SOURCE_ROOT"] = root
    env["P11SCOPE_SPLIT_TOOL_OP"] = "items"
    env["P11SCOPE_SPLIT_TOOL_PATH"] = path
    env.pop("P11SCOPE_SPLIT_TOOL_ITEM", None)
    proc = subprocess.run(
        [tool, "print_split_tool", "--exact", "--ignored", "--nocapture"],
        cwd=root, env=env, stdout=subprocess.PIPE, stderr=subprocess.PIPE,
        timeout=_TOOL_TIMEOUT,
    )
    if proc.returncode != 0:
        detail = proc.stderr.decode("utf-8", errors="replace").strip()
        raise AnchorQueryError(f"split tool failed for {path}: {detail[-300:]}")
    match = re.search(rb"SPLIT-TOOL (\d+)\n", proc.stdout)
    if match is None:
        raise AnchorQueryError(f"split tool response has no payload for {path}")
    size = int(match.group(1))
    payload = proc.stdout[match.end():match.end() + size]
    if len(payload) < size:
        raise AnchorQueryError(f"split tool response truncated for {path}")
    try:
        decoded = json.loads(payload.decode("utf-8"))
    except ValueError as error:
        raise AnchorQueryError(f"split tool response is not JSON for {path}: {error}")
    if not isinstance(decoded, list):
        raise AnchorQueryError(f"split tool response malformed for {path}")
    return decoded


class AnchorQueryError(Exception):
    """The syn authority could not answer (missing/unparseable file, tool failure)."""


class SplitToolMissing(AnchorQueryError):
    """No prebuilt tool: build it through the host lock (never nested Cargo)."""


def missing_tool_refusal(root):
    """Typed refusal when a real root has no prebuilt tool; else None.

    Fake roots refuse per query with their own message, so they never
    take this path.
    """
    if find_tool_binary(root) is not None:
        return None
    if not os.path.isfile(os.path.join(root, "scripts", "cargo.sh")):
        return None
    return TOOL_MISSING


class ItemIndex:
    """File-scoped syn item cache for one checker run."""

    def __init__(self, root):
        self.root = root
        self.tool = find_tool_binary(root)
        self._by_path = {}

    def entries(self, path):
        """File-scoped entries for `path` (raises AnchorQueryError)."""
        if path not in self._by_path:
            self._by_path[path] = self._query(path)
        return self._by_path[path]

    def _query(self, path):
        if not path.endswith(".rs"):
            raise AnchorQueryError(f"not a Rust file: {path}")
        if not os.path.isfile(os.path.join(self.root, path)):
            raise AnchorQueryError(f"file not in tree: {path}")
        if self.tool is not None:
            decoded = query_items_binary(self.tool, self.root, path)
        elif not os.path.isfile(os.path.join(self.root, "scripts", "cargo.sh")):
            raise AnchorQueryError(
                "fake root needs the prebuilt split_sources_tool "
                "(build the workspace or set P11SCOPE_SPLIT_TOOL_BIN)"
            )
        else:
            raise SplitToolMissing(TOOL_MISSING)
        scoped = [entry for entry in decoded if entry.get("file") == path]
        # Bonus cache: the query may cover family members too.
        by_file = {}
        for entry in decoded:
            by_file.setdefault(entry.get("file"), []).append(entry)
        for other, entries in by_file.items():
            if other != path and other not in self._by_path:
                self._by_path[other] = entries
        return scoped

def parse_triple(text):
    """Parse `Ty::method` or `kind Name` into (name, kind, ty).

    Returns None when the shape is not a triple (fail closed).
    """
    if "::" in text:
        parts = text.split("::")
        if len(parts) != 2:
            return None
        ty, method = parts
        if not IDENT.match(ty) or not IDENT.match(method):
            return None
        return (method, "fn", ty)
    words = text.split()
    if len(words) != 2:
        return None
    kind, name = words
    if kind == "impl":
        if not IDENT.match(name):
            return None
        return (name, "impl", name)
    if kind not in ITEM_KINDS or not IDENT.match(name):
        return None
    return (name, kind, None)


def triple_string(entry):
    """Canonical triple string for one syn entry."""
    name, kind, ty = entry.get("name"), entry.get("kind"), entry.get("ty")
    if kind == "fn" and ty is not None:
        return f"{ty}::{name}"
    if kind == "impl":
        return f"impl {name}"
    return f"{kind} {name}"


def resolve_bullet_name(index, file, name):
    """Resolve a §1.19 bare name to its unique triple string.

    Bare idents must match exactly one file-scoped item (struct and
    impl twins count separately: qualify them in the bullet).
    Qualified names must match exactly one item. Raises SpecError.
    """
    try:
        entries = index.entries(file)
    except AnchorQueryError as error:
        raise SpecError(f"§1.19: cannot read {file}: {error}")
    if "::" in name or " " in name:
        triple = parse_triple(name)
        if triple is None:
            raise SpecError(f"§1.19: bad qualified name `{name}` in {file}")
        hits = match_entries(entries, triple)
        if len(hits) != 1:
            raise SpecError(f"§1.19: `{name}` matches {len(hits)} items in {file}")
        return triple_string(hits[0])
    hits = [entry for entry in entries if entry.get("name") == name]
    if len(hits) != 1:
        raise SpecError(
            f"§1.19: `{name}` matches {len(hits)} items in {file} (qualify it)"
        )
    return triple_string(hits[0])


def innermost_at(entries, line):
    """Entries starting nearest at-or-before `line` (may be several)."""
    candidates = [entry for entry in entries if entry.get("line", 0) <= line]
    if not candidates:
        return []
    top = max(entry.get("line", 0) for entry in candidates)
    return [entry for entry in candidates if entry.get("line", 0) == top]


def validate_bullet_lines(index, spec):
    """Every cited bullet line must sit inside its named item.

    Returns a list of failure strings (empty when clean).
    """
    failures = []
    for file, line, name, _ref in spec.bullet_lines:
        try:
            triple = resolve_bullet_name(index, file, name)
        except SpecError as error:
            failures.append(str(error))
            continue
        try:
            entries = index.entries(file)
        except AnchorQueryError as error:
            failures.append(f"§1.19: cannot read {file}: {error}")
            continue
        innermost = {triple_string(entry) for entry in innermost_at(entries, line)}
        if triple not in innermost:
            failures.append(f"§1.19: {file}:{line} is not inside `{name}`")
    return failures


def ref_shape(ref):
    """Classify a table ref: numeric/119/7/oracle, else None."""
    if REF_119.match(ref):
        return "119"
    if REF_NUMERIC.match(ref):
        return "numeric"
    if REF_7.match(ref):
        return "7"
    if REF_ORACLE.match(ref):
        return "oracle"
    return None


def parse_text_item(item):
    """Parse `Enclosing::"needle"` into (triple, needle); else None."""
    quote = item.find('"')
    if quote < 0 or not item.endswith('"'):
        return None
    head, needle = item[:quote], item[quote + 1 : -1]
    if not needle or not head.endswith("::"):
        return None
    triple = parse_triple(head[:-2])
    if triple is None:
        return None
    return (triple, needle)


def parse_verbatim_note(note):
    """Parse `upstream.rs::spec` into (file, triple-or-impl); else None."""
    file, sep, spec = note.partition("::")
    if not sep or not file:
        return None
    triple = parse_triple(spec) or parse_impl_for(spec)
    if triple is None:
        return None
    return (file, triple)


def check_def_row(index, file, triple):
    """None when the triple resolves uniquely in `file`, else a reason."""
    try:
        entries = index.entries(file)
    except AnchorQueryError as error:
        message = str(error)
        if "not a Rust file" in message:
            return "not-rust"
        if "not in tree" in message:
            return "file-missing"
        return f"query-fail {error}"
    hits = match_entries(entries, triple)
    if not hits:
        return "def-missing"
    if len(hits) > 1:
        return "def-ambiguous"
    return None


def check_text_row(index, file, enclosing, needle):
    """None when the needle occurs in the enclosing body, else a reason."""
    try:
        entries = index.entries(file)
    except AnchorQueryError as error:
        message = str(error)
        if "not a Rust file" in message:
            return "not-rust"
        if "not in tree" in message:
            return "file-missing"
        return f"query-fail {error}"
    hits = match_entries(entries, enclosing)
    if not hits:
        return "enclosing-missing"
    if len(hits) > 1:
        return "enclosing-ambiguous"
    body = strip_comments(hits[0].get("body", ""))
    if boundary_pattern(needle).search(body) is None:
        return "needle-absent"
    return None


def check_row(index, root, row):
    """None when the row holds, else a failure reason."""
    _lineno, kind, ref, file, item, note = row
    if ref_shape(ref) is None:
        return "bad-ref"
    if kind == "def":
        triple = parse_triple(item)
        if triple is None:
            return "bad-row"
        return check_def_row(index, file, triple)
    if kind == "text":
        parsed = parse_text_item(item)
        if parsed is None:
            return "bad-row"
        enclosing, needle = parsed
        return check_text_row(index, file, enclosing, needle)
    if kind == "verbatim":
        crate_spec = item
        if parse_triple(crate_spec) is None and parse_impl_for(crate_spec) is None:
            return "bad-row"
        if parse_verbatim_note(note) is None:
            return "bad-row"
        upstream_file, _sep, upstream_raw = note.partition("::")
        return check_verbatim_spans(index, root, file, crate_spec, upstream_file, upstream_raw)
    return "bad-row"


def check_verbatim_spans(index, root, file, crate_spec, upstream_file, upstream_raw):
    """Verbatim identity (both sides) plus span token-equality."""
    crate_triple = parse_triple(crate_spec) or parse_impl_for(crate_spec)
    try:
        entries = index.entries(file)
    except AnchorQueryError:
        return "query-fail crate"
    if crate_triple[1] == "impl":
        if not match_entries(entries, crate_triple):
            return "verbatim-crate-missing"
    elif len(match_entries(entries, crate_triple)) != 1:
        return "verbatim-crate-ambiguous"
    upstream_triple = parse_triple(upstream_raw) or parse_impl_for(upstream_raw)
    try:
        upstream_entries = index.entries(upstream_file)
    except AnchorQueryError:
        return "query-fail upstream"
    if upstream_triple[1] == "impl":
        if not match_entries(upstream_entries, upstream_triple):
            return "verbatim-upstream-missing"
    elif len(match_entries(upstream_entries, upstream_triple)) != 1:
        return "verbatim-upstream-ambiguous"
    with open(os.path.join(root, file), encoding="utf-8") as handle:
        ours = extract_span(handle.read(), crate_spec)
    with open(os.path.join(root, upstream_file), encoding="utf-8") as handle:
        theirs = extract_span(handle.read(), upstream_raw)
    if ours is None or theirs is None:
        return "verbatim-span-missing"
    if normalize_span(ours) != normalize_span(theirs):
        return "verbatim-drift"
    return None


def crate_paths(root):
    """(callers, oracle readme) paths under ROOT (fake roots mirror them)."""
    crate = os.path.join(root, "crates", "shared", "scopekit-credit")
    return (
        os.path.join(crate, "CALLERS.md"),
        os.path.join(crate, "oracle", "README.md"),
    )


def evaluate_rows(index, root, rows):
    """Identity verdicts for table rows: {ref: reason} failures only."""
    failures = {}
    for row in rows:
        _lineno, _kind, ref, _file, _item, _note = row
        reason = check_row(index, root, row)
        if reason is not None and ref not in failures:
            failures[ref] = reason
    return failures


def resolve_expected(index, spec):
    """Expected rows with bullet names resolved to triples.

    Returns (entries, problems): entries are (ref, kind, file, item,
    note-or-None) with note set only for verbatim pairs; problems are
    spec failure strings.
    """
    entries, problems = [], []
    for ref, kind, file, item in spec.expected:
        if kind != "bullet":
            if kind == "verbatim":
                _left, _sep, right = item.partition("==")
                left = _left.strip()
                _left_file, _s, left_spec = left.partition("::")
                entries.append((ref, kind, file, left_spec.strip(), right.strip()))
            else:
                entries.append((ref, kind, file, item, None))
            continue
        try:
            triple = resolve_bullet_name(index, file, item)
        except SpecError as error:
            problems.append(str(error))
            continue
        entries.append((ref, "def", file, triple, None))
    return entries, problems


def check_coverage(rows, expected):
    """Table/spec set equality: unknown refs, missing rows, duplicate
    refs and row/site mismatches all fail. Returns {ref: reason}."""
    table = {}
    for _lineno, kind, ref, file, item, note in rows:
        table.setdefault(ref, []).append((kind, file, item, note if kind == "verbatim" else None))
    want = {}
    for ref, kind, file, item, note in expected:
        want.setdefault(ref, []).append((kind, file, item, note))
    failures = {}
    for ref, copies in table.items():
        if ref not in want:
            failures[ref] = "unknown-ref"
        elif len(copies) > 1:
            failures[ref] = "dup-ref"
        elif copies[0] != want[ref][0]:
            failures[ref] = "row-mismatch"
    for ref in want:
        if ref not in table:
            failures[ref] = "missing-row"
    return failures


def run_check(root, table_path):
    """Full --check: spec parses, bullets validate, rows hold. Returns
    (holds, total, failures): total is the spec size (the denominator
    must not change), holds the expected refs with exactly one
    holding row, failures a {ref: reason} dict."""
    try:
        rows = load_table(table_path)
    except SpecError as error:
        return (0, 0, {"table": f"bad-table {error}"})
    callers_path, oracle_path = crate_paths(root)
    try:
        with open(callers_path, encoding="utf-8") as handle:
            callers_text = handle.read()
        with open(oracle_path, encoding="utf-8") as handle:
            oracle_text = handle.read()
        spec = parse_spec(callers_text, oracle_text)
    except (OSError, SpecError) as error:
        return (0, 0, {"spec": f"bad-spec {error}"})
    if not rows:
        return (0, len(spec.expected), {"table": "empty-table"})
    layout = check_oracle_layout(root, os.path.dirname(os.path.abspath(table_path)))
    if layout:
        return (0, len(spec.expected), {"oracle": "; ".join(layout)})
    refusal = missing_tool_refusal(root)
    if refusal is not None:
        return (0, len(spec.expected), {"tool": refusal})
    index = ItemIndex(root)
    failures = {}
    for message in validate_bullet_lines(index, spec):
        failures.setdefault("spec", message)
        break
    expected, problems = resolve_expected(index, spec)
    for message in problems:
        failures.setdefault("spec", message)
        break
    failures.update(evaluate_rows(index, root, rows))
    for ref, reason in check_coverage(rows, expected).items():
        failures.setdefault(ref, reason)
    by_ref = {}
    for _lineno, _kind, ref, _file, _item, _note in rows:
        by_ref.setdefault(ref, []).append(ref)
    holds = sum(
        1
        for ref, _kind, _file, _item, _note in expected
        if ref not in failures and len(by_ref.get(ref, [])) == 1
    )
    return (holds, len(expected), failures)


def cmd_check(root, table_path):
    holds, total, failures = run_check(root, table_path)
    print(f"anchors: {holds}/{total} hold")
    for ref in sorted(failures):
        print(f"fail\t{ref}\t{failures[ref]}")
    return 0 if not failures else 1


def cmd_find_tool(root):
    """Discovery only: print the tool path, or the typed refusal."""
    binary = find_tool_binary(root)
    if binary is None:
        print(TOOL_MISSING)
        return 1
    print(binary)
    return 0


# --------------------------------------------------------------------------
# self-test: batched mis-anchor plants, exact failure sets
# --------------------------------------------------------------------------

def splitsources_text(root):
    sys.path.insert(0, os.path.join(root, "scripts", "lib"))
    import splitsources as module  # noqa: E402

    return module


_SCAN_CACHE = {}


def module_family(ss, root, rel):
    """The anchor file plus its split-module kin, via the header graph."""
    from pathlib import Path  # noqa: E402

    root = Path(root)
    chain = [rel]
    seen = {rel}
    current = rel
    for _ in range(10):
        try:
            parent = ss.header_parent_at(root, current)
        except AssertionError:
            parent = None
        if parent is None or parent in seen:
            break
        seen.add(parent)
        chain.append(parent)
        current = parent
    top = chain[-1]
    directory = top.rpartition("/")[0]
    if directory not in _SCAN_CACHE:
        _SCAN_CACHE[directory] = ss.scan_dir_at(root, directory)
    files, _ = ss.descendants_of(top, _SCAN_CACHE[directory])
    ordered = [top] + [entry for entry in files if entry != top]
    for extra in chain:
        if extra not in ordered:
            ordered.append(extra)
    return top, ordered


def row_name(row):
    """The identity name a row pins (def name or text needle)."""
    _lineno, kind, _ref, _file, item, _note = row
    if kind == "def":
        triple = parse_triple(item)
        return triple[0] if triple else None
    if kind == "text":
        parsed = parse_text_item(item)
        return parsed[1] if parsed else None
    return None


def twin_groups(rows):
    """Def rows sharing one (name, kind, ty) across ≥2 files.

    Same-triple twins are the one identity the file+triple key
    cannot split; each twin def needs a companion text row pinning
    a distinguishing body line. Returns {triple: [positions]}.
    """
    groups = {}
    for pos, row in enumerate(rows):
        _lineno, kind, _ref, file, item, _note = row
        if kind != "def":
            continue
        triple = parse_triple(item)
        if triple is None:
            continue
        groups.setdefault(triple, []).append(pos)
    return {
        triple: positions
        for triple, positions in groups.items()
        if len({rows[pos][3] for pos in positions}) >= 2
    }


def companion_of(rows, pos):
    """Twin-def positions whose triple+file a text row's enclosing matches."""
    _lineno, kind, _ref, file, item, _note = rows[pos]
    if kind != "text":
        return []
    parsed = parse_text_item(item)
    if parsed is None:
        return []
    enclosing, _needle = parsed
    matches = []
    for other, row in enumerate(rows):
        if row[1] != "def" or row[3] != file:
            continue
        if parse_triple(row[4]) == enclosing:
            matches.append(other)
    return matches


def plant_swaps(rows):
    """Derange files within same-name groups (≥2 files). Returns
    (mutated rows, planted refs, skipped twin-def refs). Twin defs
    keep their triple under a twin swap by construction; the twin
    batch below proves their companions catch it instead."""
    twins = set()
    for positions in twin_groups(rows).values():
        twins.update(positions)
    groups = {}
    for pos, row in enumerate(rows):
        if pos in twins:
            continue
        name = row_name(row)
        if name is None:
            continue
        groups.setdefault(name, []).append(pos)
    mutated = [tuple(row) for row in rows]
    planted = set()
    for positions in groups.values():
        files = sorted({rows[pos][3] for pos in positions})
        if len(files) < 2:
            continue
        for pos in positions:
            _lineno, kind, ref, file, item, note = rows[pos]
            target = files[(files.index(file) + 1) % len(files)]
            mutated[pos] = (_lineno, kind, ref, target, item, note)
            planted.add(ref)
    skipped = {rows[pos][2] for pos in twins}
    return mutated, planted, skipped


def plant_twin_swaps(rows):
    """Swap every twin group across its files. Returns (mutated rows,
    companion refs, twin-def refs). Companions must all fail; twin
    defs keep their triple and may stay green."""
    groups = twin_groups(rows)
    twin_positions = set()
    for positions in groups.values():
        twin_positions.update(positions)
    companions = {}
    for pos in twin_positions:
        found = [
            other for other, row in enumerate(rows)
            if row[1] == "text" and pos in companion_of(rows, other)
        ]
        companions[pos] = found
    orphans = sorted(rows[pos][2] for pos, found in companions.items() if not found)
    if orphans:
        raise SpecError(f"twin defs without companions: {', '.join(orphans)}")
    mutated = [tuple(row) for row in rows]
    for positions in groups.values():
        files = sorted({rows[pos][3] for pos in positions})
        at_file = {}
        for pos in positions:
            at_file.setdefault(rows[pos][3], []).append(pos)
            for other in companions[pos]:
                at_file.setdefault(rows[other][3], []).append(other)
        for file, members in at_file.items():
            target = files[(files.index(file) + 1) % len(files)]
            for pos in members:
                _lineno, kind, ref, _old, item, note = rows[pos]
                mutated[pos] = (_lineno, kind, ref, target, item, note)
    companion_refs = {rows[pos][2] for found in companions.values() for pos in found}
    twin_refs = {rows[pos][2] for pos in twin_positions}
    return mutated, companion_refs, twin_refs


def superstring_plants(root, rows):
    """Re-point text rows at superstring-only files. Returns
    (mutated rows, planted refs, skipped refs)."""
    needles = {}
    for pos, row in enumerate(rows):
        if row[1] != "text":
            continue
        parsed = parse_text_item(row[4])
        if parsed is None:
            continue
        needles.setdefault(parsed[1], []).append(pos)
    if not needles:
        return [tuple(row) for row in rows], set(), set()
    import tempfile  # noqa: E402

    with tempfile.NamedTemporaryFile(
        "w", suffix=".txt", prefix="anchor-needles-", delete=True
    ) as handle:
        for needle in needles:
            handle.write(needle + "\n")
        handle.flush()
        proc = subprocess.run(
            ["grep", "-rlF", "-f", handle.name, "--include=*.rs", "src", "crates"],
            cwd=root, stdout=subprocess.PIPE, stderr=subprocess.PIPE, timeout=300,
        )
    if proc.returncode not in (0, 1):
        raise AnchorQueryError(f"needle grep failed: {proc.stderr.decode()[-200:]}")
    candidates = proc.stdout.decode("utf-8", errors="replace").split()
    file_text = {}
    for rel in candidates:
        try:
            with open(os.path.join(root, rel), encoding="utf-8") as handle:
                file_text[rel] = handle.read()
        except OSError:
            continue
    mutated = [tuple(row) for row in rows]
    planted, skipped = set(), set()
    for needle, positions in needles.items():
        pattern = boundary_pattern(needle)
        options = sorted(
            rel for rel in file_text
            if needle in file_text[rel] and pattern.search(file_text[rel]) is None
            and rel != rows[positions[0]][3]
        )
        if not options:
            for pos in positions:
                skipped.add(rows[pos][2])
            continue
        target = options[0]
        for pos in positions:
            _lineno, kind, ref, _file, item, note = rows[pos]
            mutated[pos] = (_lineno, kind, ref, target, item, note)
            planted.add(ref)
    return mutated, planted, skipped


def plant_families(root, rows):
    """Re-point every row at a same-family sibling (else Cargo.toml)."""
    ss = splitsources_text(root)
    mutated = []
    for row in rows:
        _lineno, kind, ref, file, item, note = row
        try:
            _top, family = module_family(ss, root, file)
        except (AssertionError, ValueError):
            family = [file]
        siblings = sorted(entry for entry in family if entry != file)
        target = siblings[0] if siblings else "Cargo.toml"
        mutated.append((_lineno, kind, ref, target, item, note))
    return mutated, {row[2] for row in rows}


def plant_verbatim(rows):
    """Point verbatim upstreams at Cargo.toml (upstream must be read)."""
    mutated = [tuple(row) for row in rows]
    planted = set()
    for pos, row in enumerate(rows):
        _lineno, kind, ref, file, item, note = row
        if kind != "verbatim":
            continue
        _upstream_file, sep, upstream_raw = note.partition("::")
        mutated[pos] = (_lineno, kind, ref, file, item, f"Cargo.toml{sep}{upstream_raw}")
        planted.add(ref)
    return mutated, planted


def check_batch(index, root, spec, mutated, planted, label):
    """One batched plant run: failures must equal the planted set."""
    failures = evaluate_rows(index, root, mutated)
    failed = set(failures)
    missing = sorted(planted - failed)
    extra = sorted(failed - planted)
    print(f"self-test: batch {label}: {len(planted)} plants, "
          f"{len(planted) - len(missing)} caught")
    for ref in missing:
        print(f"self-test: MISSED {ref} ({label})")
    for ref in extra:
        print(f"self-test: EXTRA {ref}: {failures[ref]} ({label})")
    return not missing and not extra


def plant_coverage(index, rows, expected):
    """Structural mutants in one table: drop/invent/dup/twin-file-swap.

    Returns (mutated rows, expected {ref: reason}). The twin-file swap
    plants a twin def at its twin file, where identity holds and only
    coverage can catch it. Raises SpecError when a pinned ref is gone
    (the batch pins its mutants explicitly).
    """
    by_ref = {}
    for pos, row in enumerate(rows):
        by_ref.setdefault(row[2], []).append(pos)
    drop_refs = ["1.1", "1.19-6-e", "oracle-capture-a"]
    ordered = sorted(by_ref)
    drop_refs.extend([ordered[len(ordered) // 2], ordered[-1]])
    for ref in drop_refs:
        if ref not in by_ref:
            raise SpecError(f"coverage batch: pinned row {ref} is gone")
    twin_ref, twin_file = "1.19-1-a", "src/discovery/engine/retire.rs"
    dup_ref = "2.3"
    for ref in (twin_ref, dup_ref):
        if ref not in by_ref:
            raise SpecError(f"coverage batch: pinned row {ref} is gone")
        if ref in set(drop_refs):
            raise SpecError(f"coverage batch: pinned row {ref} collides with a drop")
    triple = parse_triple(rows[by_ref[twin_ref][0]][4])
    try:
        twin_hits = match_entries(index.entries(twin_file), triple)
    except AnchorQueryError as error:
        raise SpecError(f"coverage batch: cannot read {twin_file}: {error}")
    if len(twin_hits) != 1:
        raise SpecError("coverage batch: 1.19-1-a twin plant is ill-formed")
    keep = [row for row in rows if row[2] not in set(drop_refs)]
    mutated = []
    for row in keep:
        lineno, kind, ref, file, item, note = row
        if ref == twin_ref:
            mutated.append((lineno, kind, ref, twin_file, item, note))
        else:
            mutated.append(row)
    _lineno, kind, _ref, file, item, _note = rows[by_ref["1.1"][0]]
    mutated.append((0, kind, "1.1-bogus", file, item, "invented"))
    mutated.append((0, kind, "9.99", file, item, "invented"))
    lineno, kind, _ref, file, item, note = rows[by_ref[dup_ref][0]]
    mutated.append((lineno, kind, dup_ref, file, item, note))
    want = {ref: "missing-row" for ref in drop_refs}
    want.update({"1.1-bogus": "unknown-ref", "9.99": "unknown-ref"})
    want[dup_ref] = "dup-ref"
    want[twin_ref] = "row-mismatch"
    return mutated, want


def check_coverage_batch(index, root, rows, expected):
    """One structural-mutant run: exact refs and exact reasons."""
    try:
        mutated, want = plant_coverage(index, rows, expected)
    except SpecError as error:
        print(f"self-test: {error}")
        return False
    failures = evaluate_rows(index, root, mutated)
    for ref, reason in check_coverage(mutated, expected).items():
        failures.setdefault(ref, reason)
    missing = sorted(set(want) - set(failures))
    extra = sorted(set(failures) - set(want))
    wrong = sorted(ref for ref in want if ref in failures and failures[ref] != want[ref])
    print(f"self-test: batch coverage: {len(want)} plants, "
          f"{len(want) - len(missing) - len(wrong)} caught with reason")
    for ref in missing:
        print(f"self-test: MISSED {ref} (coverage)")
    for ref in extra:
        print(f"self-test: EXTRA {ref}: {failures[ref]} (coverage)")
    for ref in wrong:
        print(f"self-test: WRONG REASON {ref}: {failures[ref]} want {want[ref]} (coverage)")
    return not missing and not extra and not wrong


def check_shape_batch(callers_text, oracle_text, table_path):
    """Garbled table rows fail the shape check (synthetic roots)."""
    import shutil
    import tempfile

    def garble(lines):
        """Append a raw cell to a row inside a multi-line `|` block."""
        runs, current = [], []
        for lineno, line in enumerate(lines, 1):
            if line.startswith("|"):
                current.append((lineno, line))
            elif current:
                runs.append(current)
                current = []
        if current:
            runs.append(current)
        run = next(run for run in runs if len(run) > 1)
        lineno, line = run[0]
        copies = list(lines)
        copies[lineno - 1] = line + " | extra"
        return copies, lineno

    callers_lines = callers_text.splitlines()
    oracle_lines = oracle_text.splitlines()
    garbled_callers, callers_lineno = garble(callers_lines)
    garbled_oracle, oracle_lineno = garble(oracle_lines)
    wants = {
        "callers": (garbled_callers, oracle_lines, f"CALLERS.md:{callers_lineno}"),
        "oracle": (callers_lines, garbled_oracle, f"oracle/README.md:{oracle_lineno}"),
    }
    caught = 0
    for label, (callers, oracle, want) in wants.items():
        root = tempfile.mkdtemp(prefix="shape-")
        try:
            crate = os.path.join(root, "crates", "shared", "scopekit-credit")
            os.makedirs(os.path.join(crate, "oracle"))
            with open(os.path.join(crate, "CALLERS.md"), "w", encoding="utf-8") as handle:
                handle.write("\n".join(callers) + "\n")
            with open(os.path.join(crate, "oracle", "README.md"), "w", encoding="utf-8") as handle:
                handle.write("\n".join(oracle) + "\n")
            _holds, _total, failures = run_check(root, table_path)
        finally:
            shutil.rmtree(root, ignore_errors=True)
        reason = failures.get("spec", "")
        if list(failures) == ["spec"] and want in reason and "splits into" in reason:
            caught += 1
        else:
            print(f"self-test: MISSED shape plant ({label}): {failures}")
    total = 3
    if callers_text.count("`|| -> bool`") == 1:
        unneeded = callers_text.replace("`|| -> bool`", "closure")
        root = tempfile.mkdtemp(prefix="shape-")
        try:
            crate = os.path.join(root, "crates", "shared", "scopekit-credit")
            os.makedirs(os.path.join(crate, "oracle"))
            with open(os.path.join(crate, "CALLERS.md"), "w", encoding="utf-8") as handle:
                handle.write(unneeded)
            with open(os.path.join(crate, "oracle", "README.md"), "w", encoding="utf-8") as handle:
                handle.write(oracle_text)
            _holds, _total, failures = run_check(root, table_path)
        finally:
            shutil.rmtree(root, ignore_errors=True)
        reason = failures.get("spec", "")
        if list(failures) == ["spec"] and "stale" in reason and "4.2" in reason:
            caught += 1
        else:
            print(f"self-test: MISSED shape plant (stale): {failures}")
    else:
        print("self-test: MISSED shape plant (stale): exempt span gone from CALLERS.md")
    print(f"self-test: batch shape: {total} plants, {caught} caught with reason")
    return caught == total


def check_oracle_batch(root, crate_dir):
    """Kit layout plants fail on their leg (synthetic crate dirs)."""
    import shutil
    import tempfile

    def layout(readme_rows, listed, files, real_root=False):
        scratch = tempfile.mkdtemp(prefix="oracle-")
        crate = os.path.join(scratch, "crates", "shared", "scopekit-credit")
        os.makedirs(os.path.join(crate, "oracle", "src"))
        if listed is not None:
            entries = ", ".join(f"`{path}`" for path in listed)
            with open(os.path.join(crate, "ORACLE.md"), "w", encoding="utf-8") as handle:
                handle.write(f"Shim files (all scratch-only): {entries}.\n")
        with open(os.path.join(crate, "oracle", "README.md"), "w", encoding="utf-8") as handle:
            handle.write(
                "".join(
                    f"| `src/{path}` | `x.rs` | `m` | `x.rs::struct Y` |\n"
                    for path in readme_rows
                )
            )
        for path in files:
            full = os.path.join(crate, "oracle", "src", path)
            os.makedirs(os.path.dirname(full), exist_ok=True)
            with open(full, "w", encoding="utf-8") as handle:
                handle.write("// shim\n")
        if real_root:
            os.makedirs(os.path.join(scratch, "scripts"), exist_ok=True)
            with open(os.path.join(scratch, "scripts", "cargo.sh"), "w", encoding="utf-8") as handle:
                handle.write("#!/bin/sh\n")
        return scratch, crate

    demo = "demo/oracle_demo.rs"
    scenarios = [
        ("clean", [demo], [demo], [demo], False, []),
        ("missing-file", [demo], [demo], [], False, ["no oracle/src file"]),
        ("extra-file", [demo], [demo], [demo, "stray/x.rs"], False, ["stray/x.rs"]),
        ("list-stale", [demo], [demo, "stale/y.rs"], [demo], False, ["stale/y.rs"]),
        ("readme-stale", [demo, "ghost/z.rs"], [demo], [demo], False, ["ghost/z.rs"]),
        ("no-oraclemd-fixture", [demo], None, [demo], False, []),
        ("no-oraclemd-real", [demo], None, [demo], True, ["ORACLE.md is missing"]),
    ]
    caught, total = 0, 0
    for label, readme_rows, listed, files, real_root, wants in scenarios:
        scratch, crate = layout(readme_rows, listed, files, real_root)
        try:
            problems = check_oracle_layout(scratch, crate)
        finally:
            shutil.rmtree(scratch, ignore_errors=True)
        total += 1
        joined = "\n".join(problems)
        if not wants and not problems:
            caught += 1
        elif wants and all(want in joined for want in wants):
            caught += 1
        else:
            print(f"self-test: MISSED oracle plant ({label}): {problems}")
    total += 1
    real_callers = open(os.path.join(crate_dir, "CALLERS.md"), encoding="utf-8").read()
    real_readme = open(os.path.join(crate_dir, "oracle", "README.md"), encoding="utf-8").read()
    real_oracle = open(os.path.join(crate_dir, "ORACLE.md"), encoding="utf-8").read()
    real_table = open(os.path.join(crate_dir, "anchors.tsv"), encoding="utf-8").read()
    if real_oracle.count("`run/oracle_run_ready.rs`") == 1:
        stale = real_oracle.replace("`run/oracle_run_ready.rs`", "`oracle_run_ready.rs`")
        scratch = tempfile.mkdtemp(prefix="oracle-")
        try:
            wired = os.path.join(scratch, "crates", "shared", "scopekit-credit")
            os.makedirs(os.path.join(wired, "oracle"))
            with open(os.path.join(wired, "CALLERS.md"), "w", encoding="utf-8") as handle:
                handle.write(real_callers)
            with open(os.path.join(wired, "ORACLE.md"), "w", encoding="utf-8") as handle:
                handle.write(stale)
            with open(os.path.join(wired, "oracle", "README.md"), "w", encoding="utf-8") as handle:
                handle.write(real_readme)
            with open(os.path.join(wired, "anchors.tsv"), "w", encoding="utf-8") as handle:
                handle.write(real_table)
            os.symlink(
                os.path.join(crate_dir, "oracle", "src"),
                os.path.join(wired, "oracle", "src"),
            )
            _holds, _total, failures = run_check(
                scratch, os.path.join(wired, "anchors.tsv")
            )
        finally:
            shutil.rmtree(scratch, ignore_errors=True)
        reason = failures.get("oracle", "")
        if list(failures) == ["oracle"] and "oracle_run_ready" in reason:
            caught += 1
        else:
            print(f"self-test: MISSED oracle plant (wiring): {failures}")
    else:
        print("self-test: MISSED oracle plant (wiring): run_ready path gone")
    if check_oracle_layout(root, crate_dir):
        print(f"self-test: MISSED oracle clean control: {crate_dir}")
    else:
        caught += 1
        total += 1
    print(f"self-test: batch oracle: {total} plants, {caught} caught with reason")
    return caught == total


def check_twin_batch(index, root, spec, mutated, companion_refs, twin_refs):
    """Twin swaps: every companion must fail; twin defs may hold."""
    failures = evaluate_rows(index, root, mutated)
    failed = set(failures)
    missing = sorted(companion_refs - failed)
    extra = sorted(failed - companion_refs - twin_refs)
    print(f"self-test: batch twin-swaps: {len(companion_refs)} companions, "
          f"{len(companion_refs) - len(missing)} caught "
          f"({len(twin_refs)} twin defs exempt)")
    for ref in missing:
        print(f"self-test: MISSED companion {ref} (twin-swaps)")
    for ref in extra:
        print(f"self-test: EXTRA {ref}: {failures[ref]} (twin-swaps)")
    return not missing and not extra


def print_plants(rows, mutated, limit=60):
    """Name each re-pointed row (small batches only)."""
    shown = 0
    for before, after in zip(rows, mutated):
        if before[3] != after[3]:
            detail = after[3]
        elif before[5] != after[5]:
            detail = f"note {after[5][:60]}"
        else:
            continue
        if shown < limit:
            print(f"self-test: plant {before[2]} -> {detail}")
        shown += 1
    if shown > limit:
        print(f"self-test: ... and {shown - limit} more plants")


def cmd_self_test(root, table_path):
    try:
        rows = load_table(table_path)
    except SpecError as error:
        print(f"self-test: bad table: {error}")
        return 1
    if not rows:
        print("self-test: empty table")
        return 1
    callers_path, oracle_path = crate_paths(root)
    try:
        with open(callers_path, encoding="utf-8") as handle:
            callers_text = handle.read()
        with open(oracle_path, encoding="utf-8") as handle:
            oracle_text = handle.read()
        spec = parse_spec(callers_text, oracle_text)
    except (OSError, SpecError) as error:
        print(f"self-test: bad spec: {error}")
        return 1
    refusal = missing_tool_refusal(root)
    if refusal is not None:
        print(f"self-test: {refusal}")
        return 1
    index = ItemIndex(root)
    problems = validate_bullet_lines(index, spec)
    if problems:
        print(f"self-test: bad bullets: {problems[0]}")
        return 1
    expected, problems = resolve_expected(index, spec)
    if problems:
        print(f"self-test: bad spec: {problems[0]}")
        return 1
    clean = evaluate_rows(index, root, rows)
    if clean:
        first = sorted(clean)[0]
        print(f"self-test: clean table is red: {first}: {clean[first]}")
        return 1
    coverage_clean = check_coverage(rows, expected)
    if coverage_clean:
        first = sorted(coverage_clean)[0]
        print(f"self-test: clean table breaks coverage: {first}: {coverage_clean[first]}")
        return 1
    green = True
    mutated, planted, twin_skips = plant_swaps(rows)
    if twin_skips:
        print(f"self-test: swap skips (twin defs, proven via companions): "
              f"{len(twin_skips)}: {', '.join(sorted(twin_skips))}")
    print_plants(rows, mutated)
    green &= check_batch(index, root, spec, mutated, planted, "swaps")
    try:
        mutated, companion_refs, twin_refs = plant_twin_swaps(rows)
    except SpecError as error:
        print(f"self-test: {error}")
        return 1
    print_plants(rows, mutated)
    green &= check_twin_batch(index, root, spec, mutated, companion_refs, twin_refs)
    mutated, planted, skipped = superstring_plants(root, rows)
    if skipped:
        print(f"self-test: superstring skips (no superstring-only file): "
              f"{len(skipped)}: {', '.join(sorted(skipped))}")
    print_plants(rows, mutated)
    green &= check_batch(index, root, spec, mutated, planted, "superstrings")
    mutated, planted = plant_families(root, rows)
    green &= check_batch(index, root, spec, mutated, planted, "families")
    mutated, planted = plant_verbatim(rows)
    print_plants(rows, mutated)
    green &= check_batch(index, root, spec, mutated, planted, "verbatim")
    green &= check_coverage_batch(index, root, rows, expected)
    green &= check_shape_batch(callers_text, oracle_text, table_path)
    green &= check_oracle_batch(root, os.path.dirname(os.path.abspath(table_path)))
    total = sum(1 for _ in rows)
    print(f"self-test: {'clean' if green else 'FAILED'} ({total} rows)")
    return 0 if green else 1


def main(argv):
    if len(argv) < 3 or argv[1] not in ("--check", "--self-test", "--find-tool"):
        print("usage: check_anchors.py (--check|--self-test|--find-tool) ROOT [TSV]", file=sys.stderr)
        return 2
    root = os.path.abspath(argv[2])
    if not os.path.isdir(root):
        print(f"check_anchors.py: root not found: {root}", file=sys.stderr)
        return 2
    if argv[1] == "--find-tool":
        return cmd_find_tool(root)
    default_tsv = os.path.join(root, "crates", "shared", "scopekit-credit", "anchors.tsv")
    table_path = os.path.abspath(argv[3]) if len(argv) > 3 else default_tsv
    if not os.path.isfile(table_path):
        print(f"check_anchors.py: table not found: {table_path}", file=sys.stderr)
        return 2
    if argv[1] == "--check":
        return cmd_check(root, table_path)
    return cmd_self_test(root, table_path)


def match_entries(entries, triple):
    """Entries equal to (name, kind, ty)."""
    name, kind, ty = triple
    return [
        entry for entry in entries
        if entry.get("name") == name and entry.get("kind") == kind
        and entry.get("ty") == ty
    ]


def boundary_pattern(needle):
    """Compile `needle` with identifier-boundary guards on word sides."""
    pattern = re.escape(needle)
    if WORD_CHAR.match(needle[0]):
        pattern = r"(?<![A-Za-z0-9_])" + pattern
    if WORD_CHAR.match(needle[-1]):
        pattern = pattern + r"(?![A-Za-z0-9_])"
    return re.compile(pattern)


def strip_comments(text):
    """Drop `//` line comments (except `://`) and `/* */` blocks."""
    out = []
    for line in text.splitlines():
        cut = None
        i = 0
        while True:
            i = line.find("//", i)
            if i < 0:
                break
            if i == 0 or line[i - 1] != ":":
                cut = i
                break
            i += 2
        if cut is not None:
            line = line[:cut]
        out.append(line)
    text = "\n".join(out)
    return re.sub(r"/\*.*?\*/", "", text, flags=re.S)


CFG_DROPPED = '#[cfg(feature = "identify")]'


def extract_span(text, needle):
    """The balanced-brace (or `;`-terminated) span at `needle`, with its
    leading doc/attribute lines. Returns None when absent."""
    if needle[:1].isalnum() or needle[:1] == "_":
        match = re.search(r"\b%s\b" % re.escape(needle), text)
        at = match.start() if match else -1
    else:
        at = text.find(needle)
    if at < 0:
        return None
    start = text.rfind("\n", 0, at) + 1
    while start > 0:
        prev_end = start - 1
        prev_start = text.rfind("\n", 0, prev_end) + 1
        prev = text[prev_start:prev_end].strip()
        if prev.startswith("#[") or prev.startswith("///") or prev.startswith("//!"):
            start = prev_start
            continue
        break
    brace = text.find("{", at)
    semi = text.find(";", at)
    if brace < 0 or (semi >= 0 and semi < brace):
        end = text.find("\n", semi if semi >= 0 else at)
        return text[start:] if end < 0 else text[start : end + 1]
    depth = 0
    i = brace
    end = len(text)
    while i < end:
        ch = text[i]
        nxt = text[i + 1] if i + 1 < end else ""
        if ch == "/" and nxt == "/":
            nl = text.find("\n", i + 2)
            i = end if nl < 0 else nl + 1
            continue
        if ch == "/" and nxt == "*":
            nested = 1
            i += 2
            while i < end and nested:
                if text[i] == "/" and i + 1 < end and text[i + 1] == "*":
                    nested += 1
                    i += 2
                elif text[i] == "*" and i + 1 < end and text[i + 1] == "/":
                    nested -= 1
                    i += 2
                else:
                    i += 1
            continue
        if ch == "r" and (nxt == '"' or (nxt == "#" and '"' in text[i : i + 4])):
            hashes = 0
            j = i + 1
            while j < end and text[j] == "#":
                hashes += 1
                j += 1
            if j < end and text[j] == '"':
                closer = '"' + "#" * hashes
                k = text.find(closer, j + 1)
                i = end if k < 0 else k + len(closer)
                continue
        if ch == '"':
            i += 1
            while i < end:
                if text[i] == "\\":
                    i += 2
                    continue
                if text[i] == '"':
                    i += 1
                    break
                i += 1
            continue
        if ch == "'":
            # A char literal opens a string; a lifetime or an apostrophe
            # in prose never does.
            if nxt == "\\" or (i + 2 < end and text[i + 2] == "'"):
                i += 2 if nxt != "\\" else 3
                while i < end and text[i] != "'":
                    i += 2 if text[i] == "\\" else 1
                i += 1
                continue
            i += 1
            continue
        if ch == "{":
            depth += 1
        elif ch == "}":
            depth -= 1
            if depth == 0:
                return text[start : i + 1]
        i += 1
    return None


def normalize_span(span):
    lines = [ln for ln in span.splitlines() if ln.strip() != CFG_DROPPED]
    return re.sub(r"\s+", " ", "\n".join(lines)).strip()


def split_cells(line):
    """Split a markdown table line on unescaped pipes."""
    cells, current, escaped = [], [], False
    for char in line:
        if escaped:
            current.append(char)
            escaped = False
        elif char == "\\":
            current.append(char)
            escaped = True
        elif char == "|":
            cells.append("".join(current))
            current = []
        else:
            current.append(char)
    cells.append("".join(current))
    return cells


def backticked_spans(text):
    return re.findall(r"`([^`]*)`", text)


class SpecError(Exception):
    """The site spec (footers/bullets/oracle) is malformed."""


def parse_site_span(span):
    """Parse one footer/Items span into a site tuple.

    Returns (kind, file, spec) with kind def/text/verbatim; spec is a
    triple string, `Enclosing::"needle"`, or a `A == B` pair. Raises
    SpecError on any other shape.
    """
    if "==" in span:
        sides = span.split("==")
        if len(sides) != 2:
            raise SpecError(f"bad verbatim pair: `{span}`")
        left, right = sides[0].strip(), sides[1].strip()
        left_file, sep, left_spec = left.partition("::")
        right_file, sep2, right_spec = right.partition("::")
        if not sep or not sep2 or not left_file.endswith(".rs") or not right_file.endswith(".rs"):
            raise SpecError(f"bad verbatim pair: `{span}`")
        for spec in (left_spec, right_spec):
            if parse_triple(spec) is None and parse_impl_for(spec) is None:
                raise SpecError(f"bad verbatim spec: `{span}`")
        return ("verbatim", left_file, span)
    quote = span.find('"')
    if quote >= 0:
        if not span.endswith('"'):
            raise SpecError(f"bad quoted needle: `{span}`")
        head, needle = span[:quote], span[quote + 1 : -1]
        if not needle or not head.endswith("::"):
            raise SpecError(f"bad quoted needle: `{span}`")
        head = head[:-2]
        file, sep, enclosing = head.partition("::")
        if not sep or not file.endswith(".rs"):
            raise SpecError(f"bad text site: `{span}`")
        if parse_triple(enclosing) is None:
            raise SpecError(f"bad text enclosing: `{span}`")
        return ("text", file, f"{enclosing}::\"{needle}\"")
    file, sep, spec = span.partition("::")
    if not sep or not file.endswith(".rs") or parse_triple(spec) is None:
        raise SpecError(f"bad def site: `{span}`")
    return ("def", file, spec)


def parse_impl_for(text):
    """Parse `impl Trait for Ty` into (Ty, 'impl', Ty); else None."""
    match = re.fullmatch(r"impl ([A-Za-z_][A-Za-z0-9_]*) for ([A-Za-z_][A-Za-z0-9_]*)", text)
    if match is None:
        return None
    return (match.group(2), "impl", match.group(2))


def load_table(path):
    """Load anchors.tsv rows as (lineno, kind, ref, file, item, note).

    Malformed lines raise SpecError (the table is an artifact under
    test, reported red, never a crash).
    """
    rows = []
    with open(path, encoding="utf-8") as handle:
        for lineno, line in enumerate(handle.read().splitlines(), 1):
            if not line.strip() or line.startswith("#"):
                continue
            if line.startswith("kind\t"):
                continue
            parts = line.split("\t")
            if len(parts) != 5:
                raise SpecError(f"{path}:{lineno}: want 5 tab columns")
            rows.append((lineno,) + tuple(parts))
    return rows


class Spec:
    """The generated site spec: row ids plus expected (ref, kind, file, spec)."""

    def __init__(self):
        self.row_ids = set()
        self.expected = []  # (ref, kind, file, spec)
        self.bullet_lines = []  # (file, line, name, ref) containment checks


def parse_callers_footer(lines):
    """Yield (row_id, [site spans]) for table rows carrying `Sites:`."""
    for lineno, line in enumerate(lines, 1):
        if not line.startswith("| "):
            continue
        cells = split_cells(line)
        if len(cells) < 5:
            continue
        row_id = cells[1].strip()
        if not ROW_ID.fullmatch(row_id):
            continue
        if "Sites:" not in line:
            if row_id != "1.19":
                raise SpecError(f"CALLERS.md:{lineno}: row {row_id} has no Sites: footer")
            yield (row_id, [])
            continue
        if "Sites:" not in cells[2]:
            raise SpecError(f"CALLERS.md:{lineno}: Sites: outside the site cell")
        if row_id == "1.19":
            raise SpecError("CALLERS.md: §1.19 sites come from its bullets, not a footer")
        footer = cells[2].split("Sites:", 1)[1]
        spans = backticked_spans(footer)
        if not spans:
            raise SpecError(f"CALLERS.md:{lineno}: empty Sites: footer")
        yield (row_id, spans)


# Reviewed table-shape exemptions: (file, row id) -> reason. A row
# listed here may split wider than its block (a legitimate raw pipe
# inside a code span); an exemption on a row that no longer needs it
# is stale and fails, so exemptions never silently outlive their site
# (rows the document does not have simply never match).
SHAPE_EXEMPTIONS = {
    ("CALLERS.md", "4.2"): "legit `|| -> bool` closure-signature span",
}


def validate_table_shape(lines, name):
    """Contiguous `|` blocks keep one raw width; else SpecError.

    Lines split on unescaped pipes with no span awareness: a mid-cell
    insertion adds a raw pipe and breaks the block width, while a
    split code span re-pairs its backticks around the raw pipe, so
    span-aware splitting would eat the evidence. Reviewed exemptions
    (SHAPE_EXEMPTIONS) cover legitimate span-internal pipes.
    """
    blocks, current = [], []
    for lineno, line in enumerate(lines, 1):
        if line.startswith("|"):
            current.append((lineno, line))
        elif current:
            blocks.append(current)
            current = []
    if current:
        blocks.append(current)
    for block in blocks:
        widths, exempt = [], []
        for lineno, line in block:
            cells = split_cells(line)
            row_id = cells[1].strip() if len(cells) > 1 else ""
            if (name, row_id) in SHAPE_EXEMPTIONS:
                exempt.append((lineno, row_id, len(cells)))
                continue
            widths.append((lineno, len(cells)))
        tallies = {}
        for _, width in widths:
            tallies[width] = tallies.get(width, 0) + 1
        if not tallies:
            continue
        common = max(tallies, key=lambda width: (tallies[width], -width))
        for lineno, width in widths:
            if width != common:
                raise SpecError(
                    f"{name}:{lineno}: table row splits into {width} cells, "
                    f"want the block width {common}"
                )
        for lineno, row_id, width in exempt:
            if width == common:
                raise SpecError(
                    f"{name}:{lineno}: table-shape exemption for row {row_id} "
                    "is stale (the row no longer splits wider)"
                )


def parse_spec(callers_text, oracle_text):
    """Generate the expected site set from CALLERS.md and oracle headers."""
    spec = Spec()
    lines = callers_text.splitlines()
    validate_table_shape(lines, "CALLERS.md")
    validate_table_shape(oracle_text.splitlines(), "oracle/README.md")
    for row_id, spans in parse_callers_footer(lines):
        spec.row_ids.add(row_id)
        if len(spans) == 1:
            kind, file, item = parse_site_span(spans[0])
            spec.expected.append((row_id, kind, file, item))
        else:
            for index, span in enumerate(spans):
                kind, file, item = parse_site_span(span)
                spec.expected.append((f"{row_id}-{excel_letters(index)}", kind, file, item))
    parse_bullets_119(lines, spec)
    parse_bullets_7(lines, spec)
    parse_oracle_items(oracle_text, spec)
    refs = [ref for ref, _, _, _ in spec.expected]
    if len(set(refs)) != len(refs):
        raise SpecError("generated refs collide")
    if not spec.expected:
        raise SpecError("generated site set is empty")
    return spec


def section_lines(lines, start_marker, end_marker):
    """Lines between two `## ` headers (start exclusive, end exclusive)."""
    inside = False
    for line in lines:
        if line.startswith("## "):
            if end_marker is not None and line.startswith(end_marker) and inside:
                return
            inside = inside or line.startswith(start_marker)
            continue
        if inside:
            yield line


def parse_line_list(text, where):
    """Parse `:12/34` into [12, 34]; ranges fail closed."""
    if "-" in text:
        raise SpecError(f"{where}: line ranges are not positional: `{text}`")
    numbers = []
    for part in text.split("/"):
        if not part.isdigit() or int(part) < 1:
            raise SpecError(f"{where}: bad line cite: `{text}`")
        numbers.append(int(part))
    return numbers


def parse_bullet_name(span, where):
    """Validate a §1.19 bare name: ident, `Ty::method` or `kind Name`."""
    if IDENT.match(span):
        return span
    if "::" in span:
        parts = span.split("::")
        if len(parts) == 2 and IDENT.match(parts[0]) and IDENT.match(parts[1]):
            return span
        raise SpecError(f"{where}: bad qualified name: `{span}`")
    words = span.split()
    if len(words) == 2 and words[0] in ITEM_KINDS and IDENT.match(words[1]):
        return span
    raise SpecError(f"{where}: not a site name: `{span}`")


def parse_bullets_119(lines, spec):
    """Strict §1.19 full-list bullets: file spans set the file, line
    spans pair positionally with names; a `Sites:` footer adds sites
    (twin companions) after the bare names."""
    bullets = [line for line in section_lines(lines, "## 1.", "## 2.") if line.startswith("- ")]
    if not bullets:
        raise SpecError("§1.19 full-list bullets not found")
    for number, bullet in enumerate(bullets, 1):
        where = f"§1.19 bullet {number}"
        head, sep, footer = bullet.partition("Sites:")
        if sep:
            footer_spans = backticked_spans(footer)
            if not footer_spans:
                raise SpecError(f"{where}: empty Sites: footer")
        else:
            head, footer_spans = bullet, []
        current, pending, names = None, [], []
        for span in backticked_spans(head):
            if ".rs" in span:
                file, colon, rest = span.partition(":")
                if not file.endswith(".rs"):
                    raise SpecError(f"{where}: bad file span: `{span}`")
                if pending:
                    raise SpecError(f"{where}: lines without names: `{span}`")
                current = file
                if colon:
                    pending = parse_line_list(rest, where)
                continue
            if span.startswith(":"):
                if current is None:
                    raise SpecError(f"{where}: continuation without a file: `{span}`")
                if pending:
                    raise SpecError(f"{where}: lines without names: `{span}`")
                pending = parse_line_list(span[1:], where)
                continue
            name = parse_bullet_name(span, where)
            if current is None:
                raise SpecError(f"{where}: name without a file: `{span}`")
            names.append((current, name))
            if pending:
                spec.bullet_lines.append((current, pending.pop(0), name, None))
        if pending and not footer_spans:
            raise SpecError(f"{where}: lines without names")
        if not names and not footer_spans:
            raise SpecError(f"{where}: no sites")
        index = 0
        for file, name in names:
            spec.expected.append((f"1.19-{number}-{excel_letters(index)}", "bullet", file, name))
            index += 1
        for span in footer_spans:
            kind, file, item = parse_site_span(span)
            spec.expected.append((f"1.19-{number}-{excel_letters(index)}", kind, file, item))
            index += 1


def parse_bullets_7(lines, spec):
    """§7 bullets: footer sites in section order (bare bullets are prose)."""
    bullets = [line for line in section_lines(lines, "## 7.", "## 8.") if line.startswith("- ")]
    if not bullets:
        raise SpecError("§7 bullets not found")
    sites = []
    for number, bullet in enumerate(bullets, 1):
        if "Sites:" not in bullet:
            continue
        footer = bullet.split("Sites:", 1)[1]
        spans = backticked_spans(footer)
        if not spans:
            raise SpecError(f"§7 bullet {number}: empty Sites: footer")
        for span in spans:
            sites.append(parse_site_span(span))
    for index, (kind, file, item) in enumerate(sites):
        spec.expected.append((f"7-{excel_letters(index)}", kind, file, item))


def oracle_readme_kit_paths(oracle_text):
    """Kit-relative shim paths from the README application table."""
    paths, problems = [], []
    for lineno, line in enumerate(oracle_text.splitlines(), 1):
        if not line.startswith("| `src/"):
            continue
        cells = split_cells(line)
        kit = cells[1].strip().strip("`") if len(cells) > 1 else ""
        if not kit.startswith("src/") or not kit.endswith(".rs"):
            problems.append(f"oracle/README.md:{lineno}: bad kit path: `{kit}`")
            continue
        paths.append(kit[len("src/"):])
    return paths, problems


def oracle_md_shim_list(text):
    """Kit-relative shim paths from the ORACLE.md shim paragraph."""
    lines = text.splitlines()
    try:
        start = next(
            index for index, line in enumerate(lines)
            if "Shim files (all scratch-only):" in line
        )
    except StopIteration:
        return None
    paths, problems = [], []
    for lineno, line in enumerate(lines[start:], start + 1):
        if not line.strip():
            break
        for span in backticked_spans(line):
            if span.endswith(".rs"):
                paths.append(span)
            else:
                problems.append(
                    f"ORACLE.md:{lineno}: not a shim path: `{span}`"
                )
    return paths, problems


def check_oracle_layout(root, crate_dir):
    """Three-way kit consistency: ORACLE.md list, README table, files.

    Returns a list of problem strings (empty when consistent). Crate
    dirs without ORACLE.md (minimal fixtures) skip the check; on a
    real root a missing ORACLE.md is itself a problem.
    """
    problems = []
    oracle_md = os.path.join(crate_dir, "ORACLE.md")
    if not os.path.isfile(oracle_md):
        if os.path.isfile(os.path.join(root, "scripts", "cargo.sh")):
            problems.append("ORACLE.md is missing")
        return problems
    with open(oracle_md, encoding="utf-8") as handle:
        listed = oracle_md_shim_list(handle.read())
    if listed is None:
        return ["ORACLE.md: shim-files paragraph not found"]
    listed_paths, problems = listed
    readme_path = os.path.join(crate_dir, "oracle", "README.md")
    try:
        with open(readme_path, encoding="utf-8") as handle:
            table_paths, table_problems = oracle_readme_kit_paths(handle.read())
    except OSError:
        return problems + ["oracle/README.md is missing"]
    problems += table_problems
    src_dir = os.path.join(crate_dir, "oracle", "src")
    files = []
    for dirpath, _dirnames, filenames in os.walk(src_dir):
        for name in filenames:
            if name.endswith(".rs"):
                files.append(
                    os.path.relpath(os.path.join(dirpath, name), src_dir)
                )
    listed_set, table_set, file_set = set(listed_paths), set(table_paths), set(files)
    for missing in sorted(table_set - listed_set):
        problems.append(f"README table names `{missing}`, ORACLE.md list does not")
    for missing in sorted(listed_set - table_set):
        problems.append(f"ORACLE.md list names `{missing}`, README table does not")
    for missing in sorted(table_set - file_set):
        problems.append(f"README table names `{missing}`, no oracle/src file")
    for missing in sorted(file_set - table_set):
        problems.append(f"oracle/src has `{missing}`, README table does not")
    return problems


def parse_oracle_items(oracle_text, spec):
    """Oracle README application table: items per shim file."""
    rows = 0
    for lineno, line in enumerate(oracle_text.splitlines(), 1):
        if not line.startswith("| `src/"):
            continue
        rows += 1
        cells = split_cells(line)
        if len(cells) < 6:
            raise SpecError(f"oracle/README.md:{lineno}: want 4 table columns")
        kit = cells[1].strip().strip("`")
        items_cell = cells[4]
        if not kit.startswith("src/") or not kit.endswith(".rs"):
            raise SpecError(f"oracle/README.md:{lineno}: bad kit path: `{kit}`")
        stem = kit.rpartition("/")[2]
        if not stem.startswith("oracle_") or not stem.endswith(".rs"):
            raise SpecError(f"oracle/README.md:{lineno}: bad shim name: `{kit}`")
        stem = stem[len("oracle_"):-len(".rs")]
        spans = backticked_spans(items_cell)
        for index, span in enumerate(spans):
            kind, file, item = parse_site_span(span)
            spec.expected.append((f"oracle-{stem}-{excel_letters(index)}", kind, file, item))
    if not rows:
        raise SpecError("oracle/README.md: application table not found")


if __name__ == "__main__":
    sys.exit(main(sys.argv))
