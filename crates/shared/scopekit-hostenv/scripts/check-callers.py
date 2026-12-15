# SPDX-License-Identifier: GPL-3.0-or-later
# SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
"""CALLERS.md closure check for scopekit-hostenv (fix round 1).

Verifies that the caller inventory lists every in-tree production site
doing the hostenv job (fd limits/counts/reserves, handle-exhaustion
classification, capability bits, user namespace, security label, glibc
allocator tuning) and cites only real sites:

1. HYGIENE (only with --lane-base): no worktree changes outside
   `crates/shared/scopekit-hostenv/` (CALLERS.md line numbers are
   base-relative; the lane forbids touching product source, so the
   worktree must match base there), and the committed whole-tree
   delta outside the lane is exactly the approved workspace member
   line plus its lockfile package block (validated by content, not
   by name). Default mode runs the content checks (2-5) against the
   current tree, so integrated trees (whose committed sources
   legitimately differ from the lane base) stay checkable.
2. MARKERS EXIST: every `` `path:line` `` marker in CALLERS.md §§1-11
   resolves (path exists, line in range), and the cited line carries
   content: it is not blank or a plain comment (doc comments may
   anchor a definition). A labelled pair row (site cell is exactly
   alternating `` `path:line` `` / plain-identifier spans) also pins
   each cited line to its named identifier. Catches wrong paths and
   stale anchors shifted onto blanks, comments, or neighbours.
3. EXACT (strict both ways, stable sort): for every hostenv symbol or
   domain literal in EXACT_PATTERNS, the production grep hits must be
   cited by a non-TEST row. Missing hits are uninventoried sites.
   PORTED/SERVED/SHAPE markers must ground in a machine hit of either
   layer; ungrounded ones are vacuous claims.
4. COVERAGE: every production hit of the domain battery must share its
   enclosing function with at least one marker (any non-TEST
   disposition). Catches sites no exact pattern names. STAYS markers
   must anchor to a function containing a hit. OUT markers are exempt:
   they point at another lane's owner (procfs text parsers), whose own
   checker anchors them.
5. TEST BLANKET: every file with test-classified battery hits must match
   a TEST-row file pattern, unless all its test hits sit in inline test
   spans (reported for eyeball).

Disposition tokens are the row's last cell, first word: PORTED, SERVED,
SHAPE, STAYS, OUT, TEST, NOT. Rows the parser cannot classify fail loudly.

Universe: `src/` + `crates/` (the lane brief scope), minus
`crates/shared/` (beside-built crates reuse the same symbol names).
`tests/` is out of scope by brief; the three test files touching
hostenv vocabulary (guards + fixtures, no mechanism) are noted in
CALLERS.md §11, not rowed.

Usage: check-callers.py [--lane-base] [REPO_ROOT]   (default root: git toplevel)
--lane-base also runs the lane hygiene checks (worktree-dirt and
committed-delta against the Base: revision); without it only the
content checks run. Exit 0 iff every check passes. Deterministic
output (stable sorts).
"""
import importlib.util
import fnmatch
import os
import re
import subprocess
import sys

LANE_DIR = "crates/shared/scopekit-hostenv"
CALLERS = f"{LANE_DIR}/CALLERS.md"

# Sections parsed as inventory (§§1-11; method/shapes/API ignored).
INVENTORY_SECTIONS = {1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11}


# The battery scanner lives in the sibling callers_scan.py, loaded by
# path so the gate works from any cwd and under `python3 -I`.
def _load_scan():
    path = os.path.join(os.path.dirname(os.path.abspath(__file__)), "callers_scan.py")
    spec = importlib.util.spec_from_file_location("callers_scan", path)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


_scan = _load_scan()
EXACT_PATTERNS = _scan.EXACT_PATTERNS
COVER_PATTERNS = _scan.COVER_PATTERNS
TEST_PATH = _scan.TEST_PATH
FileModel = _scan.FileModel

# The only committed Cargo.toml change the lane allows: the workspace
# member line gains this crate, nothing else.
MEMBER_INSERT = ', "crates/shared/scopekit-hostenv"'

# The only committed Cargo.lock additions the lane allows: the new
# package block (stripped lines). Any removed line fails.
LOCK_ADDED = {
    "[[package]]",
    'name = "scopekit-hostenv"',
    'version = "0.0.0"',
    "dependencies = [",
    '"libc",',
    '"p11scope",',
    "]",
    "",
}


def check_manifest_delta(root, base, touched):
    """Validate the committed Cargo.toml/Cargo.lock delta content.

    Returns a failure message, or "" when the delta is exactly the
    approved member line plus its lockfile package block. A product
    edit hiding in the manifest (a dependency, a patch, a feature)
    fails loudly; bump MEMBER_INSERT/LOCK_ADDED if the lane's own
    approved delta legitimately grows.
    """
    for path in sorted(touched):
        diff = subprocess.run(
            ["git", "diff", "-U0", base, "HEAD", "--", path],
            cwd=root, capture_output=True, text=True,
        )
        if diff.returncode != 0:
            return f"git diff {base}..HEAD -- {path} failed; cannot prove manifest delta is approved"
        added = [l[1:] for l in diff.stdout.splitlines()
                 if l.startswith("+") and not l.startswith("+++")]
        removed = [l[1:] for l in diff.stdout.splitlines()
                   if l.startswith("-") and not l.startswith("---")]
        if path == "Cargo.toml":
            if len(removed) != 1 or len(added) != 1:
                return (f"Cargo.toml delta is not the single member line "
                        f"({len(removed)} removed, {len(added)} added)")
            if MEMBER_INSERT not in added[0] or added[0].replace(MEMBER_INSERT, "", 1) != removed[0]:
                return "Cargo.toml delta is not the approved member-line insert"
        elif path == "Cargo.lock":
            if removed:
                return f"Cargo.lock delta removes lines: {removed[:4]}"
            if 'name = "scopekit-hostenv"' not in added:
                return "Cargo.lock delta lacks the scopekit-hostenv package block"
            foreign = sorted({l.strip() for l in added} - LOCK_ADDED)
            if foreign:
                return f"Cargo.lock delta has non-lane lines: {foreign[:4]}"
    return ""


def main():
    args = [arg for arg in sys.argv[1:] if arg != "--lane-base"]
    lane_base = len(args) != len(sys.argv[1:])
    root = args[0] if args else subprocess.run(
        ["git", "rev-parse", "--show-toplevel"], capture_output=True, text=True, check=True
    ).stdout.strip()
    failures = []

    def fail(msg):
        failures.append(msg)

    # --- 0. base SHA + hygiene (lane mode only) ---------------------------
    # Default mode skips this whole section: the content checks below
    # read the current tree, so integrated trees (whose committed
    # sources legitimately differ from the lane base) check clean.
    # --lane-base restores the lane-era base pinning byte for byte.
    callers_path = os.path.join(root, CALLERS)
    try:
        callers_text = open(callers_path).read()
    except OSError:
        print(f"FATAL: cannot read {CALLERS}")
        return 2
    mbase = re.search(r"Base:\s*`([0-9a-f]{7,40})`", callers_text)
    base = mbase.group(1) if mbase else None
    print(f"base: {base or 'UNPARSED'}")
    if not lane_base:
        print("hygiene: skipped (content mode; pass --lane-base for base-pinned checks)")
    else:
        if not base:
            fail("CALLERS.md header does not state Base: `<hex>`")
        # Fail closed when git is unavailable: a tree without .git (or with
        # a broken git) must never report OK on an empty status output.
        status = subprocess.run(
            ["git", "status", "--porcelain"], cwd=root, capture_output=True, text=True
        )
        if status.returncode != 0:
            fail(f"git status failed ({status.returncode}); cannot prove a clean worktree")
        else:
            outside = [
                line for line in status.stdout.splitlines()
                if line and not line[3:].startswith(LANE_DIR + "/")
            ]
            # No manifest/lock exclusion: the lane's member line is a
            # committed delta (validated by content below), so any worktree
            # dirt outside the lane — manifests included — breaks the gate
            # until committed.
            if outside:
                fail(f"worktree dirt outside {LANE_DIR}/ breaks base-pinning: {outside[:5]}")
            else:
                print("hygiene: worktree matches base outside lane")
        # Committed product sources must still match the base: worktree-dirt
        # alone would miss a committed edit outside the lane (line numbers
        # are base-relative, and the lane contract is new-files-only).
        # Whole tree: the only allowed committed delta outside the lane is
        # the workspace member line plus its lockfile package block.
        if base:
            diff = subprocess.run(
                ["git", "diff", "--name-status", base, "HEAD"],
                cwd=root, capture_output=True, text=True,
            )
            if diff.returncode != 0:
                fail(f"git diff {base}..HEAD failed; cannot prove committed sources match base")
            else:
                touched = []
                for line in diff.stdout.splitlines():
                    parts = line.split("\t")
                    # name-status rows: <status> <path> [<path> for renames].
                    touched.extend(
                        path for path in parts[1:] if path
                        and not path.startswith(LANE_DIR + "/")
                    )
                manifest = {"Cargo.toml", "Cargo.lock"}
                other = sorted(set(touched) - manifest)
                if other:
                    fail(f"committed product sources differ from base: {other[:8]}")
                else:
                    bad_manifest = check_manifest_delta(root, base, set(touched) & manifest)
                    if bad_manifest:
                        fail(bad_manifest)
                    else:
                        print("hygiene: committed sources match base outside lane")

    # --- 1. parse CALLERS.md markers --------------------------------------
    markers = []  # (path, line|None, disposition, rowno)
    labelled = []  # (path, line, ident, rowno) from labelled pair rows
    section = 0
    for rowno, line in enumerate(callers_text.split("\n"), start=1):
        msect = re.match(r"## (\d+)\.", line)
        if msect:
            section = int(msect.group(1))
            continue
        if section not in INVENTORY_SECTIONS or not line.startswith("|"):
            continue
        cells = [c.strip() for c in line.strip().strip("|").split("|")]
        if len(cells) < 3 or cells[0].lower() == "site" or set(cells[0]) <= set("-: "):
            continue
        disp = cells[-1].split()[0].rstrip(":,;") if cells[-1].split() else ""
        if disp not in ("PORTED", "SERVED", "SHAPE", "STAYS", "OUT", "TEST", "NOT"):
            fail(f"CALLERS.md:{rowno}: unparseable disposition {cells[-1][:40]!r}")
            continue
        found = re.findall(r"`([^`]+)`", cells[0])
        # Labelled pair rows: the site cell is exactly alternating
        # `path:line` / plain-identifier spans with no other text.
        # Each pair pins its cited line to the named identifier
        # (layer 2b below); group rows that list several hits under
        # one trailing symbol name are not pair rows.
        if (
            len(found) >= 2
            and len(found) % 2 == 0
            and not re.sub(r"`[^`]+`", "", cells[0]).strip()
            and all(
                re.match(r"^(?:src|crates|tests)/[^*?\s]+\.rs:\d+$", found[k])
                and re.fullmatch(r"[A-Za-z_][A-Za-z0-9_]*", found[k + 1])
                for k in range(0, len(found), 2)
            )
        ):
            for k in range(0, len(found), 2):
                pth, lno_s = found[k].rsplit(":", 1)
                labelled.append((pth, int(lno_s), found[k + 1], rowno))
        # Only path-like spans are machine markers; other code spans
        # (symbol names) are prose and ignored.
        pathlike = [m for m in found if re.match(r"^(?:src|crates|tests)/\S+$", m)]
        if not pathlike:
            fail(f"CALLERS.md:{rowno}: no machine site marker in first cell")
            continue
        for mark in pathlike:
            if mark.count(":") >= 1 and mark.rsplit(":", 1)[1].isdigit():
                p, lno = mark.rsplit(":", 1)
                if not re.match(r"^(?:src|crates|tests)/[^*?\s]+\.rs$", p):
                    fail(f"CALLERS.md:{rowno}: bad path in marker {mark!r}")
                    continue
                markers.append((p, int(lno), disp, rowno))
            elif "*" in mark or "?" in mark:
                if disp != "TEST":
                    fail(f"CALLERS.md:{rowno}: glob marker needs TEST disposition")
                    continue
                markers.append((mark, None, disp, rowno))
            elif re.match(r"^(?:src|crates|tests)/\S+$", mark):
                if "," in mark:
                    fail(f"CALLERS.md:{rowno}: expand comma/range lists into one "
                         f"`path:line` marker per site: {mark!r}")
                    continue
                if disp not in ("TEST", "OUT"):
                    fail(f"CALLERS.md:{rowno}: bare path marker needs TEST/OUT disposition")
                    continue
                markers.append((mark, None, disp, rowno))
            else:
                fail(f"CALLERS.md:{rowno}: unparseable marker {mark!r}")
                continue
    print(f"markers: {len(markers)}")

    # --- 2. existence -------------------------------------------------------
    for path, lno, _disp, rowno in markers:
        full = os.path.join(root, path)
        if "*" in path or "?" in path:
            continue
        if lno is None:
            if not os.path.exists(full):
                fail(f"CALLERS.md:{rowno}: cited path does not exist: {path}")
            continue
        if not os.path.isfile(full):
            fail(f"CALLERS.md:{rowno}: cited path does not exist: {path}")
            continue
        with open(full, encoding="utf-8", errors="replace") as fh:
            nlines = sum(1 for _ in fh)
        if lno < 1 or lno > nlines:
            fail(f"CALLERS.md:{rowno}: line {lno} out of range for {path} ({nlines})")

    # --- 2b. line content ---------------------------------------------------
    # A cited line must be a code line: a blank or plain-comment line
    # is not a site (doc comments may anchor the definition they
    # document). Labelled pair rows additionally require the named
    # identifier on the cited line itself, so a stale anchor shifted
    # by an insertion above the item fails here instead of passing
    # on path/range/test-span alone.
    line_cache = {}

    def cited_line(path, lno):
        if path not in line_cache:
            try:
                with open(os.path.join(root, path), encoding="utf-8", errors="replace") as fh:
                    line_cache[path] = fh.read().split("\n")
            except OSError:
                line_cache[path] = []
        lines = line_cache[path]
        return lines[lno - 1] if 1 <= lno <= len(lines) else ""

    for path, lno, _disp, rowno in markers:
        if lno is None or "*" in path or "?" in path:
            continue
        stripped = cited_line(path, lno).strip()
        if not stripped:
            fail(f"CALLERS.md:{rowno}: cited line is blank: {path}:{lno}")
        elif (
            stripped.startswith("//")
            and not stripped.startswith("///")
            and not stripped.startswith("//!")
        ):
            fail(f"CALLERS.md:{rowno}: cited line is a plain comment: {path}:{lno}")
    for path, lno, ident, rowno in labelled:
        if not re.search(rf"\b{re.escape(ident)}\b", cited_line(path, lno)):
            fail(
                f"CALLERS.md:{rowno}: cited line does not contain labelled "
                f"item `{ident}`: {path}:{lno}"
            )
    print(f"labelled pairs: {len(labelled)}")

    # --- grep universe ------------------------------------------------------
    def run_grep(patterns):
        # Plain groups: valid in both ERE (grep) and Python re.
        # `(?:...)` is NOT valid ERE and silently degrades matching.
        combined = "|".join(f"({e[1]})" for e in patterns)
        out = subprocess.run(
            ["grep", "-rn", "-E", combined, "--include=*.rs",
             "--exclude-dir=shared", "src", "crates"],
            cwd=root, capture_output=True, text=True,
        )
        hits = []
        for mline in out.stdout.splitlines():
            parts = mline.split(":", 2)
            if len(parts) < 3:
                continue
            hits.append((parts[0], int(parts[1]), parts[2]))
        return hits

    models: dict[str, FileModel] = {}

    def model(path):
        if path not in models:
            models[path] = FileModel(root, path)
        return models[path]

    def is_noise(path, lno, text):
        stripped = text.strip()
        if stripped.startswith("//"):
            return True
        try:
            spans = model(path).use_spans
        except OSError:
            spans = []
        if any(s <= lno <= e for s, e in spans):
            return True
        return False

    def attribute(patterns, path, text):
        labels = []
        for entry in patterns:
            label, pat = entry[0], entry[1]
            scope = entry[2] if len(entry) > 2 else None
            if scope is not None and not re.search(scope, path):
                continue
            try:
                if re.search(pat, text):
                    labels.append(label)
            except re.error:
                pass
        return labels

    def production_hits(patterns):
        prod = []  # (path, line, labels)
        for path, lno, text in run_grep(patterns):
            labels = attribute(patterns, path, text)
            if not labels:
                continue
            if is_noise(path, lno, text):
                continue
            if model(path).is_test_line(lno):
                continue
            prod.append((path, lno, labels))
        return prod

    # --- 3. exact layer -----------------------------------------------------
    exact_prod = production_hits(EXACT_PATTERNS)
    cover_prod = production_hits(COVER_PATTERNS)
    hit_set = sorted({(p, l) for p, l, _ in exact_prod})
    cover_set = {(p, l) for p, l, _ in cover_prod}
    cited_pss = sorted({(p, l) for p, l, d, _ in markers
                        if d in ("PORTED", "SERVED", "SHAPE") and l is not None})
    cited_any = sorted({(p, l) for p, l, d, _ in markers
                        if d != "TEST" and l is not None})
    missing = [h for h in hit_set if h not in set(cited_any)]
    # A PORTED/SERVED/SHAPE marker must ground in a machine hit of either
    # layer. Ungrounded PSS markers are vacuous claims.
    extra = [c for c in cited_pss if c not in set(hit_set) and c not in cover_set]
    print(f"exact: {len(hit_set)} prod hits, {len(cited_pss)} PORTED/SERVED/SHAPE markers")
    for path, lno in missing:
        labels = sorted({l for p, l2, ls in exact_prod if (p, l2) == (path, lno) for l in ls})
        fail(f"exact MISSING row for {path}:{lno} [{','.join(labels)}]")
    for path, lno in extra:
        fail(f"exact EXTRA marker with no in-tree hit: {path}:{lno}")

    # --- 4. coverage layer --------------------------------------------------
    uncovered = []
    fns_with_markers: dict[str, set] = {}
    for p, lno, _d, _r in markers:
        if lno is None:
            continue
        try:
            fn = model(p).enclosing_fn(lno)
        except OSError:
            continue
        fns_with_markers.setdefault(p, set()).add(fn.split(":")[0])
    for path, lno, text in [(p, l, "") for p, l, _ in cover_prod]:
        fn = model(path).enclosing_fn(lno).split(":")[0]
        if fn not in fns_with_markers.get(path, set()):
            uncovered.append((path, lno, fn))
    print(f"coverage: {len(cover_prod)} adjunct lines, {len(uncovered)} uncovered fns' hits")
    for path, lno, fn in sorted(uncovered):
        fail(f"coverage UNCOVERED {path}:{lno} in {fn}()")
    # STAYS/NOT markers must anchor to a function containing a hit.
    # OUT markers are exempt: they point at another lane's owner, whose
    # own checker anchors them.
    anchored = set()
    for path, lno, _ in exact_prod:
        try:
            anchored.add((path, model(path).enclosing_fn(lno).split(":")[0]))
        except OSError:
            pass
    for path, lno, _ in cover_prod:
        anchored.add((path, model(path).enclosing_fn(lno).split(":")[0]))
    for p, lno, d, rowno in markers:
        if d not in ("STAYS", "NOT") or lno is None:
            continue
        try:
            fn = model(p).enclosing_fn(lno).split(":")[0]
        except OSError:
            continue  # existence check already reported it
        if (p, fn) not in anchored:
            fail(f"anchor UNGROUNDED {d} marker {p}:{lno} (no hit in {fn}())")

    # --- 5. test blanket ----------------------------------------------------
    test_pats = [p for p, lno, d, _ in markers if d == "TEST" and lno is None]
    for p, lno, d, rowno in markers:
        if d != "TEST" or lno is None:
            continue
        try:
            if not model(p).is_test_line(lno):
                fail(f"CALLERS.md:{rowno}: TEST marker on production line: {p}:{lno}")
        except OSError:
            pass  # existence check already reported it
    test_files: dict[str, int] = {}
    inline_spans = 0
    all_hits = run_grep(EXACT_PATTERNS) + run_grep(COVER_PATTERNS)
    for path, lno, text in all_hits:
        # Same attribution as the production side: a raw ERE hit no
        # in-scope pattern claims (e.g. a non-lease `.pin(` outside the
        # lease-file scope) is not a battery hit at all.
        if not attribute(EXACT_PATTERNS + COVER_PATTERNS, path, text):
            continue
        if not model(path).is_test_line(lno):
            continue
        test_files[path] = test_files.get(path, 0) + 1
    uncovered_test = []
    for path in sorted(test_files):
        if any(fnmatch.fnmatch(path, pat) for pat in test_pats):
            continue
        # inline spans in prod-path files are blanket-exempt (reported)
        if not TEST_PATH.search(path):
            inline_spans += test_files[path]
            continue
        uncovered_test.append(path)
    print(f"test-blanket: {len(test_files)} files with test hits, "
          f"{len(uncovered_test)} uncovered, {inline_spans} inline-span hits exempt")
    for path in uncovered_test:
        fail(f"test-blanket UNCOVERED file: {path}")

    # --- verdict ------------------------------------------------------------
    if failures:
        print(f"\nFAIL: {len(failures)} problem(s)")
        for f in failures:
            print(f"  - {f}")
        return 1
    print("\nOK: inventory closed")
    return 0


if __name__ == "__main__":
    sys.exit(main())

