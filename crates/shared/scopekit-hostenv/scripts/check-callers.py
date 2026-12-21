# SPDX-License-Identifier: GPL-3.0-or-later
# SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
"""CALLERS.md closure check for scopekit-hostenv.

The caller inventory is generated, not hand-validated. `CALLERS.md`
carries a generated table (between the `generated:begin/end`
markers) with one row per hostenv battery hit from the shared
scanner in `scripts/callers_scan.py`: site (`path:line`), call text,
battery labels and the scanner's production/test class, sorted.
`scripts/generate-callers.py` regenerates it (preserving the
hand-written Notes column, which the gate does not parse).

1. HYGIENE (only with --lane-base): no worktree changes outside
   `crates/shared/scopekit-hostenv/`, and the committed whole-tree
   delta outside the lane is exactly the approved workspace member
   line plus its lockfile package block (validated by content, not
   by name). The Base: SHA in CALLERS.md is provenance for this
   mode only; generated rows are current-tree. Default mode runs
   the content checks (2-3) against the current tree, so integrated
   trees (whose committed sources legitimately differ from the lane
   base) stay checkable.
2. GENERATED TABLE PARSE + CITED LINES: the committed generated
   region parses strictly (one header, five cells per row, one row
   per site); every cited site exists, is in range, and lands on a
   code line - not blank, not a plain comment (doc comments may
   anchor a definition). These messages name the universal
   line-content layer independently of the equality diff.
3. EXACT EQUALITY: the committed mechanical cells (site, call,
   battery, class) must equal a fresh regeneration from the
   scanner, byte for byte in canonical rendering. Any drift fails
   with a unified diff: a stale or edited anchor, a missing hit
   row, an extra/vacuous row, a wrong call text. This subsumes the
   former exact/coverage/test-blanket layers: every production and
   test hit is listed by construction, and no row can cite a line
   the scanner did not hit. Hand-written claims are not validated
   one by one; they are not in the table.

Universe: `src/` + `crates/` (the lane brief scope), minus
`crates/shared/` (beside-built crates reuse the same symbol names),
except the switched shared crates in the scanner's
SWITCHED_SHARED_CRATES (their old copy is deleted, so the surviving
implementation must stay covered).
`tests/` is out of scope by brief; test files touching hostenv
vocabulary there (guards + fixtures) are noted as prose in
CALLERS.md, not rowed.

Usage: check-callers.py [--lane-base] [REPO_ROOT]   (default root: git toplevel)
--lane-base also runs the lane hygiene checks (worktree-dirt and
committed-delta against the Base: revision); without it only the
content checks run. Exit 0 iff every check passes. Deterministic
output (stable sorts).
"""
import importlib.util
import os
import re
import subprocess
import sys

LANE_DIR = "crates/shared/scopekit-hostenv"
CALLERS = f"{LANE_DIR}/CALLERS.md"


# The battery scanner lives in the sibling callers_scan.py, loaded by
# path so the gate works from any cwd and under `python3 -I`.
def _load_scan():
    path = os.path.join(os.path.dirname(os.path.abspath(__file__)), "callers_scan.py")
    spec = importlib.util.spec_from_file_location("callers_scan", path)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


_scan = _load_scan()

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
        # alone would miss a committed edit outside the lane (the lane
        # contract is new-files-only outside the lane directory).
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

    # --- 1. parse the generated table -------------------------------------
    rows, parse_errors = _scan.parse_generated(callers_text)
    for err in parse_errors:
        fail(err)
    print(f"generated rows: {len(rows)} committed")

    seen_sites = {}
    for row in rows:
        site = (row["path"], row["line"])
        if site in seen_sites:
            fail(f"CALLERS.md:{row['rowno']}: duplicate generated row for "
                 f"{row['path']}:{row['line']} (first at CALLERS.md:{seen_sites[site]})")
        else:
            seen_sites[site] = row["rowno"]

    # --- 2. cited-line existence and content -------------------------------
    # A cited line must exist and be a code line: a blank or
    # plain-comment line is not a site (doc comments may anchor the
    # definition they document). This universal layer is reported
    # independently of the equality diff below so its failures name
    # the blank/comment condition directly.
    line_cache = {}

    def cited_lines(path):
        if path not in line_cache:
            try:
                with open(os.path.join(root, path), encoding="utf-8", errors="replace") as fh:
                    line_cache[path] = fh.read().split("\n")
            except OSError:
                line_cache[path] = None
        return line_cache[path]

    for row in rows:
        path, lno, rowno = row["path"], row["line"], row["rowno"]
        lines = cited_lines(path)
        if lines is None:
            fail(f"CALLERS.md:{rowno}: cited path does not exist: {path}")
            continue
        if lno < 1 or lno > len(lines):
            fail(f"CALLERS.md:{rowno}: line {lno} out of range for {path} ({len(lines)})")
            continue
        stripped = lines[lno - 1].strip()
        if not stripped:
            fail(f"CALLERS.md:{rowno}: cited line is blank: {path}:{lno}")
        elif (
            stripped.startswith("//")
            and not stripped.startswith("///")
            and not stripped.startswith("//!")
        ):
            fail(f"CALLERS.md:{rowno}: cited line is a plain comment: {path}:{lno}")

    # --- 3. exact equality against the regenerated table -------------------
    # A degraded scan (grep failure, bad pattern) is a hard refusal:
    # never bless a truncated hit list by comparing against it.
    try:
        hits = _scan.scan(root)
    except Exception as exc:
        fail(f"scan failed: {exc}")
        hits = None
    if hits is not None:
        equal, diff = _scan.table_drift(rows, hits)
        prod = sum(1 for h in hits if h[4] == "prod")
        print(f"generated rows: {len(hits)} regenerated ({prod} production, "
              f"{len(hits) - prod} test)")
        if not equal:
            shown = diff[:160]
            fail("generated CALLERS table drift (committed != regenerated; "
                 "run scripts/generate-callers.py):\n" + "\n".join(shown)
                 + (f"\n... ({len(diff) - len(shown)} more diff lines)"
                    if len(diff) > len(shown) else ""))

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
