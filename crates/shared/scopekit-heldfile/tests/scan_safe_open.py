#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-3.0-or-later
# SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
"""Mechanical safe-open inventory check for scopekit-heldfile.

Scans the pre-existing tree (src/, crates/ except crates/shared/,
tests/) for every line using the safe-open family, and requires
CALLERS.md's ```inventory block to list exactly that set: strict
equality in both directions over stably sorted `path:line` rows, each
carrying one disposition token (`path:line [token]`, validated against
the TOKENS set below).

Family = ported-function uses+defs (open_object/open_regular +
_errno twins, inspect_file*, ProbeBudget, OpenObjectError,
read_object_bytes*, hex (qualified, defined, or bare donor-local
calls), the rooted/mapped/host entry family, fallback gate,
transient retry, manifest identify) plus raw patterns
(openat2/SYS_openat2, openat, raw libc::open, RESOLVE_*,
O_NOFOLLOW, O_PATH, /proc/self/fd census + fd/ reopen + fdinfo uses,
/proc/<...>/root path construction, fd_path held-dirfd reopens).
Backquoted spans are prose mentions, not uses, and are stripped before
matching. Bare `identify` is scoped to crates/manifest/ (its only
home; the same-name process-tracker function is out of family).

Fail-closed rules (a green run proves each, a miss is red):
- Canaries: one spelling per pattern family (plus negative controls)
  must be detected by the patterns above on every run (`--self-test`
  or any check run); a pattern that stops matching its shape fails
  loud instead of silently shrinking the inventory.
- `donor-def` rows outside the donor file itself
  (`crates/manifest/src/identity.rs`) must sit inside a ported item:
  the enclosing item (by brace span) must be listed in
  PORTED_DONOR_ITEMS. A donor-def row naming a staying item (fd_path,
  filesystem_at, target-root helpers) is red.
- Unreadable files, a missing/unparseable block, duplicate rows and
  unknown disposition tokens are all red (exit 1/2, never a skip).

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
    ("hex", re.compile(r"identity::hex|fn hex\(|(?<![\w:.])hex\s*\("), None),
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


def hits_for_line(line, rel):
    code = BACKQUOTED.sub("", line)
    return sorted(
        name for name, rx, only in PATTERNS
        if (only is None or any(rel.startswith(p) for p in only))
        and rx.search(code)
    )


def scan():
    matches = {}
    for rel, path in iter_files():
        try:
            text = path.read_text(encoding="utf-8", errors="strict")
        except (OSError, UnicodeError) as error:
            print("UNREADABLE %s: %s" % (rel, error))
            return None
        for lineno, line in enumerate(text.splitlines(), 1):
            hits = hits_for_line(line, rel)
            if hits:
                matches["%s:%d" % (rel, lineno)] = hits
    return matches


# --- fail-closed canaries -------------------------------------------------
# (line, relpath, family that must hit) per pattern family; negatives must
# hit nothing (or not the named family). A canary miss means the pattern
# stopped seeing a spelling the inventory claims to cover: red.
CANARY_HITS = [
    ("let f = open_object(p)?;", "src/x.rs", "open_object"),
    ("let f = open_object_errno(p)?;", "src/x.rs", "open_object"),
    ("let f = open_regular(p)?;", "src/x.rs", "open_regular"),
    ("let f = open_regular_errno(p)?;", "src/x.rs", "open_regular"),
    ("let v = inspect_file(&f)?;", "src/x.rs", "inspect_file"),
    ("let v = inspect_file_with_reader(&f, r)?;", "src/x.rs", "inspect_file"),
    ("let v = inspect_file_with_reader_exporting(&f, r, w)?;", "src/x.rs", "inspect_file"),
    ("let b: &dyn ProbeBudget = &UnboundedProbeBudget;", "src/x.rs", "ProbeBudget"),
    ("let e = OpenObjectError { reason: s, errno: None };", "src/x.rs", "OpenObjectError"),
    ("let b = read_object_bytes(&f)?;", "src/x.rs", "read_object_bytes"),
    ("let b = read_object_bytes_with(&f, r)?;", "src/x.rs", "read_object_bytes"),
    ("let s = identity::hex(&digest);", "src/x.rs", "hex"),
    ("let s = hex(&digest);", "crates/manifest/src/identity.rs", "hex"),
    ("pub fn hex(bytes: &[u8]) -> String { todo!() }", "src/x.rs", "hex"),
    ("let f = open_rooted_detailed(&v, p)?;", "src/x.rs", "rooted_entries"),
    ("let f = open_rooted_object_detailed(&v, p)?;", "src/x.rs", "rooted_entries"),
    ("let f = open_mapped_object(&v, p)?;", "src/x.rs", "rooted_entries"),
    ("let f = open_host_object(p)?;", "src/x.rs", "rooted_entries"),
    ("let f = pin_rooted_regular_detailed(&v, p)?;", "src/x.rs", "rooted_entries"),
    ("let f = open_pinned_regular(&v, p)?;", "src/x.rs", "rooted_entries"),
    ("if fallback_allowed(now) { adopt() }", "src/x.rs", "fallback_gate"),
    ("if is_resolution_errno(e) { adopt() }", "src/x.rs", "fallback_gate"),
    ("if path_needs_absolute_no_traversal(p) { adopt() }", "src/x.rs", "fallback_gate"),
    ("retry_transient_open(64, f)?;", "src/x.rs", "transient_retry"),
    ("const N = TRANSIENT_PROBE_RETRIES;", "src/x.rs", "transient_retry"),
    ("if is_transient_probe_error(&e) { again() }", "src/x.rs", "transient_retry"),
    ("let f = open_object_with_map_files_fallback(&v, p)?;", "src/x.rs", "local_scan_fn"),
    ("let v = identity::identify(&p)?;", "src/x.rs", "identify_qualified"),
    ("let v = identify(&p)?;", "crates/manifest/src/identity.rs", "identify_bare"),
    ("let n = libc::SYS_openat2;", "src/x.rs", "openat2"),
    ("let r = openat2(fd, p, &a, 0)?;", "src/x.rs", "openat2"),
    ("let r = libc::openat(fd, p, 0)?;", "src/x.rs", "openat"),
    ("let r = libc::open(p, 0)?;", "src/x.rs", "raw_open"),
    ("let p = fd_path(dir.as_fd(), \"root\");", "src/x.rs", "fd_path"),
    ("let m = RESOLVE_IN_ROOT | RESOLVE_NO_MAGICLINKS;", "src/x.rs", "RESOLVE"),
    ("let f = flags | libc::O_NOFOLLOW;", "src/x.rs", "O_NOFOLLOW"),
    ("let f = flags | libc::O_PATH;", "src/x.rs", "O_PATH"),
    ("let d = std::fs::read_dir(\"/proc/self/fd\")?;", "src/x.rs", "proc_self_fd_dir"),
    ("let p = format!(\"/proc/self/fd/{}\", fd);", "src/x.rs", "proc_self_fd_reopen"),
    ("let p = format!(\"/proc/self/fdinfo/{}\", fd);", "src/x.rs", "proc_self_fdinfo"),
    ("let root = format!(\"/proc/{pid}/root\");", "src/x.rs", "proc_pid_root"),
]

CANARY_MISSES = [
    ("see `open_object` in the docs", "src/x.rs"),
    ("let hex_value = 1;", "crates/manifest/src/identity.rs"),
    ("let v = parse_hex_field(f)?;", "crates/manifest/src/identity.rs"),
    ("let v = identify(&p)?;", "src/process.rs"),
    ("fn myidentify(p: &Path) {}", "crates/manifest/src/identity.rs"),
]


def self_test():
    failures = []
    for line, rel, family in CANARY_HITS:
        if family not in hits_for_line(line, rel):
            failures.append("canary miss: %r in %s does not hit %s" % (line, rel, family))
    for line, rel in CANARY_MISSES:
        hits = hits_for_line(line, rel)
        if hits:
            failures.append("canary false hit: %r in %s hits %s" % (line, rel, ",".join(hits)))
    # donor-def rule teeth on the real tree (see below): a staying item
    # must violate, a ported item must not.
    viewfs = ROOT / "src/process/view_filesystem.rs"
    lines = viewfs.read_text(encoding="utf-8").splitlines()
    fd_path_line = next(i for i, l in enumerate(lines, 1) if l.startswith("fn fd_path("))
    if donor_def_violation("src/process/view_filesystem.rs", fd_path_line, lines) is None:
        failures.append("canary: donor-def on fd_path (staying) not caught")
    host_line = next(i for i, l in enumerate(lines, 1) if "fn open_host_regular(" in l)
    if donor_def_violation("src/process/view_filesystem.rs", host_line, lines) is not None:
        failures.append("canary: donor-def on open_host_regular (ported) wrongly caught")
    for failure in failures:
        print("SELF-TEST FAIL: %s" % failure)
    if not failures:
        print("self-test: %d canary hits, %d canary misses, donor-def teeth ok"
              % (len(CANARY_HITS), len(CANARY_MISSES)))
    return not failures


# --- donor-def item rule ----------------------------------------------------
# Outside the donor file itself, a [donor-def] row must sit inside one of
# these ported items. Anything else is a staying mechanism mislabelled as
# ported (the inventory feeds the ownership split, so the label is load-
# bearing). Adding a row demands adding its item here, in review.
PORTED_DONOR_ITEMS = {
    "src/process/view_filesystem.rs": {
        "open_rooted_detailed", "open_rooted_object_detailed",
        "pin_rooted_regular_detailed", "open_pinned_regular",
        "open_host_regular", "open_host_object",
        "fallback_allowed", "host_fallback_allowed",
        "is_resolution_errno", "path_needs_absolute_no_traversal",
        "retry_transient_open",
    },
    "src/process.rs": {"is_transient_probe_error", "TRANSIENT_PROBE_RETRIES"},
}
DONOR_DEF_FREE_FILES = {"crates/manifest/src/identity.rs"}

FN_RE = re.compile(r"\bfn\s+([A-Za-z_][A-Za-z0-9_]*)")
TOP_ITEM_RE = re.compile(
    r"^\s*(?:pub(?:\([^)]*\))?\s+)?(?:const|static|struct|enum|trait|type|union)\s+([A-Za-z_][A-Za-z0-9_]*)"
)


def _strip_strings(line):
    out = []
    i = 0
    in_str = False
    while i < len(line):
        c = line[i]
        if in_str:
            if c == "\\":
                i += 1
            elif c == '"':
                in_str = False
                out.append('"')
            i += 1
            continue
        if c == '"':
            in_str = True
            out.append('"')
        elif c == "/" and i + 1 < len(line) and line[i + 1] == "/":
            break
        elif c == "'":
            # char literal or lifetime: drop a simple 'x' / '\x' span
            j = i + 1
            if j < len(line) and line[j] == "\\":
                j += 2
                while j < len(line) and line[j] != "'":
                    j += 1
            elif j + 1 < len(line) and line[j + 1] == "'":
                j += 2
            else:
                out.append(c)
                i += 1
                continue
            i = j + 1
            out.append("''")
            continue
        else:
            out.append(c)
        i += 1
    return "".join(out)


def fn_spans(lines):
    """(start, end, name) per fn, by brace matching on string-stripped code."""
    stripped = [_strip_strings(l) for l in lines]
    depth = [0]
    for code in stripped:
        depth.append(depth[-1] + code.count("{") - code.count("}"))
    spans = []
    for idx, code in enumerate(stripped):
        for m in FN_RE.finditer(code):
            # find the body's opening brace (or ';' for a declaration)
            brace_line = None
            for j in range(idx, len(stripped)):
                seg = stripped[j]
                b = seg.find("{")
                s = seg.find(";")
                if b != -1 and (s == -1 or b < s):
                    brace_line = j
                    break
                if s != -1:
                    break
            if brace_line is None:
                spans.append((idx + 1, idx + 1, m.group(1)))
                continue
            base = depth[brace_line]
            end = brace_line + 1
            while end < len(stripped) and depth[end + 1] > base:
                end += 1
            spans.append((idx + 1, end, m.group(1)))
    return spans


def enclosing_item(rel, lineno, lines):
    top = TOP_ITEM_RE.match(lines[lineno - 1])
    candidates = [s for s in fn_spans(lines) if s[0] <= lineno <= s[1]]
    if candidates:
        # innermost span wins (same-name twins: the narrowest span)
        return min(candidates, key=lambda s: s[1] - s[0])[2]
    return top.group(1) if top else None


def donor_def_violation(rel, lineno, lines):
    """None iff a [donor-def] row at rel:lineno names a ported item."""
    if rel in DONOR_DEF_FREE_FILES:
        return None
    allowed = PORTED_DONOR_ITEMS.get(rel)
    item = enclosing_item(rel, lineno, lines)
    if allowed is not None and item in allowed:
        return None
    return item


_FILE_LINES = {}


def file_lines(rel):
    if rel not in _FILE_LINES:
        _FILE_LINES[rel] = (ROOT / rel).read_text(
            encoding="utf-8", errors="strict").splitlines()
    return _FILE_LINES[rel]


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
    if argv == ["--self-test"]:
        return 0 if self_test() else 1
    if not self_test():
        print("scan aborted: canary self-test failed (fail-closed)")
        return 1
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
    donor_bad = []
    for row, tok in listed:
        if tok != "donor-def":
            continue
        rel, lineno = row.rsplit(":", 1)
        item = donor_def_violation(rel, int(lineno), file_lines(rel))
        if item is not None:
            donor_bad.append("%s [donor-def] enclosing item %r is not a ported donor item"
                             % (row, item))
    if donor_bad:
        code = 1
        print("DONOR-DEF rows outside ported items (%d):" % len(donor_bad))
        for row in donor_bad:
            print("  %s" % row)
    if code == 0:
        print("MATCH: CALLERS.md lists exactly the scanned set")
    return code


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
