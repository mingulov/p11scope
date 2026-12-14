#!/usr/bin/env python3
"""Mechanical safe-open inventory check for scopekit-heldfile.

Scans the pre-existing tree (src/, crates/ except crates/shared/,
tests/) for every line using the safe-open family, and requires
CALLERS.md's ```inventory block to list exactly that set: strict
equality in both directions over stably sorted `path:line` rows, each
carrying one disposition token (`path:line [token]`, validated against
the TOKENS set below).

Family = ported-function uses+defs (open_object/open_regular +
_errno twins, inspect_file*, ProbeBudget, OpenObjectError,
read_object_bytes*, identity::hex, the rooted/mapped/host entry
family, fallback gate, transient retry, manifest identify) plus raw
patterns (openat2/SYS_openat2, openat, raw libc::open, RESOLVE_*,
O_NOFOLLOW, O_PATH, /proc/self/fd census + fd/ reopen + fdinfo uses,
/proc/<...>/root path construction, fd_path held-dirfd reopens).
Backquoted spans are prose mentions, not uses, and are stripped before
matching. Bare `identify` is scoped to crates/manifest/ (its only
home; the same-name process-tracker function is out of family).

Out of scope by design (see CALLERS.md): crates/shared/** (sibling
shared crates carry their own inventories), non-Rust files,
orchestration types (MappedOpenError/RootedOpenFailure),
identity-lane proofs, per-site read_at/reader seams, plain
File::open/read call sites (not safe-opens), and the same-name
process-tracker identify (listed in prose, not machine-checked).

Usage: run with no args (exit 0 iff exact match; prints the diff and
counts). `--print-block` prints only the inventory block for pasting
into CALLERS.md after an intentional tree change (a base move or the
switchover, which legitimately adds migrated-caller rows — the check
fails until the block is updated, which is the point).
Bounded: one linear pass over ~1.3k Rust files, no network, no writes.
"""
import re
import sys
from pathlib import Path

CRATE_DIR = Path(__file__).resolve().parent.parent
ROOT = CRATE_DIR.parent.parent.parent
CALLERS = CRATE_DIR / "CALLERS.md"

TREES = ["src", "crates", "tests"]
EXCLUDE_PREFIXES = ["crates/shared/"]

# (name, regex, only_under_prefixes_or_None)
PATTERNS = [
    ("open_object", re.compile(r"\bopen_object(_errno)?\b"), None),
    ("open_regular", re.compile(r"\bopen_regular(_errno)?\b"), None),
    ("inspect_file", re.compile(
        r"\binspect_file_with_reader_exporting\b"
        r"|\binspect_file_with_reader\b"
        r"|\binspect_file\b"), None),
    ("ProbeBudget", re.compile(r"\bProbeBudget\b|\bUnboundedProbeBudget\b"), None),
    ("OpenObjectError", re.compile(r"\bOpenObjectError\b"), None),
    ("read_object_bytes", re.compile(r"\bread_object_bytes(_with)?\b"), None),
    ("hex", re.compile(r"identity::hex|fn hex\("), None),
    ("rooted_entries", re.compile(
        r"\bopen_rooted_detailed\b|\bopen_rooted_object_detailed\b"
        r"|\bopen_mapped_object\b|\bopen_mapped\b"
        r"|\bopen_host_regular\b|\bopen_host_object\b"
        r"|\bpin_rooted_regular_detailed\b|\bopen_pinned_regular\b"
        r"|\bopen_mapped_fallback\b"), None),
    ("fallback_gate", re.compile(
        r"\bfallback_allowed\b|\bis_resolution_errno\b"
        r"|\bpath_needs_absolute_no_traversal\b"), None),
    ("transient_retry", re.compile(
        r"\bretry_transient_open\b|\bTRANSIENT_PROBE_RETRIES\b"
        r"|\bis_transient_probe_error\b"), None),
    ("local_scan_fn", re.compile(r"\bopen_object_with_map_files_fallback\b"), None),
    ("identify_qualified", re.compile(
        r"::identity::identify\b|(?<![\w:])identity::identify\b"), None),
    ("identify_bare", re.compile(r"(?<![\w.:])identify\b(?!\x22)"), ["crates/manifest/"]),
    ("openat2", re.compile(r"SYS_openat2|\bopenat2\w*\b"), None),
    ("openat", re.compile(r"\bopenat\b"), None),
    ("raw_open", re.compile(r"\blibc::open\("), None),
    ("fd_path", re.compile(r"\bfd_path\s*\("), None),
    ("RESOLVE", re.compile(r"\bRESOLVE_[A-Z_]+\b"), None),
    ("O_NOFOLLOW", re.compile(r"\bO_NOFOLLOW\b"), None),
    ("O_PATH", re.compile(r"\bO_PATH\b"), None),
    ("proc_self_fd_dir", re.compile(r'"/proc/self/fd"'), None),
    ("proc_self_fd_reopen", re.compile(r'"/proc/self/fd/'), None),
    ("proc_self_fdinfo", re.compile(r'"/proc/self/fdinfo'), None),
    ("proc_pid_root", re.compile(
        r"/proc/[^/\s\"']*/root|\{[^}]*\}/root|owned_path\(\"root\"\)"), None),
]

BACKQUOTED = re.compile(r"`[^`]*`")


def iter_files():
    for tree in TREES:
        base = ROOT / tree
        for path in sorted(base.rglob("*.rs")):
            rel = path.relative_to(ROOT).as_posix()
            if any(rel.startswith(p) for p in EXCLUDE_PREFIXES):
                continue
            yield rel, path


def scan():
    matches = {}
    for rel, path in iter_files():
        try:
            text = path.read_text(encoding="utf-8", errors="strict")
        except (OSError, UnicodeError) as error:
            print("UNREADABLE %s: %s" % (rel, error))
            return None
        for lineno, line in enumerate(text.splitlines(), 1):
            code = BACKQUOTED.sub("", line)
            hits = sorted(
                name for name, rx, only in PATTERNS
                if (only is None or any(rel.startswith(p) for p in only))
                and rx.search(code)
            )
            if hits:
                matches["%s:%d" % (rel, lineno)] = hits
    return matches


TOKENS = {
    "port-caller", "different-shape", "adopt", "no-change", "import",
    "comment", "test-name", "test-caller", "test-only", "donor-def",
    "donor-test", "procfs", "identity", "output", "scope-cgroup",
    "fanotify", "hostenv", "attach", "attach-path", "fd-custody",
    "discovery", "orchestration-stays", "local-scan-fn",
    "receipt-fixture", "string-ref", "discover-sandbox",
}

ROW = re.compile(r"^(\S+):(\d+) \[([a-z0-9-]+)\]$")


def read_block():
    text = CALLERS.read_text(encoding="utf-8")
    try:
        block = text.split("```inventory\n", 1)[1].split("```", 1)[0]
    except IndexError:
        print("CALLERS.md has no ```inventory block")
        return None
    rows = []
    for line in block.splitlines():
        line = line.strip()
        if not line:
            continue
        match = ROW.match(line)
        if match is None:
            print("unparseable inventory row: %r" % line)
            return None
        rows.append(("%s:%s" % (match.group(1), match.group(2)), match.group(3)))
    return rows


def main(argv):
    if not (ROOT / "Cargo.toml").is_file() or not (ROOT / "src").is_dir():
        print("repo root not found from %s" % CRATE_DIR)
        return 2
    matches = scan()
    if matches is None:
        return 2
    if argv == ["--print-block"]:
        for row in sorted(matches):
            print(row)
        return 0
    listed = read_block()
    if listed is None:
        return 2
    found = sorted(matches)
    listed_lines = [row for row, _ in listed]
    listed_set, found_set = set(listed_lines), set(found)
    missing = [row for row in found if row not in listed_set]
    stale = [row for row in listed_lines if row not in found_set]
    dupes = len(listed_lines) - len(listed_set)
    bad_tokens = sorted({tok for _, tok in listed if tok not in TOKENS})
    print("scan: %d matching lines; block: %d rows" % (len(found), len(listed)))
    code = 0
    if missing:
        code = 1
        print("MISSING from CALLERS.md (%d):" % len(missing))
        for row in missing:
            print("  %s  [%s]" % (row, ",".join(matches[row])))
    if stale:
        code = 1
        print("STALE rows in CALLERS.md (%d):" % len(stale))
        for row in stale:
            print("  %s" % row)
    if dupes:
        code = 1
        print("DUPLICATE rows in CALLERS.md: %d" % dupes)
    if bad_tokens:
        code = 1
        print("UNKNOWN dispositions: %s" % ", ".join(bad_tokens))
    if code == 0:
        print("MATCH: CALLERS.md lists exactly the scanned set")
    return code


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
