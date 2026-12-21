#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-3.0-or-later
# SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
"""Mechanical safe-open inventory check for scopekit-heldfile.

Scans the pre-existing tree (src/, crates/, tests/), excluding
crates/shared/ except the switched heldfile crate itself, for every
line using the safe-open family, and requires CALLERS.md's
```inventory block to list exactly that set: strict equality in both
directions over stably sorted `path:line` rows, each carrying one
disposition token (`path:line [token]`, validated against the TOKENS
set below). The switched crate's own implementation rows carry
`crate-def` (production, enclosing item must be a crate
implementation item) or the test tokens below; sibling shared
crates stay out of scope.

Family = ported-function uses+defs (open_object/open_regular +
_errno twins, inspect_file*, ProbeBudget, OpenObjectError,
read_object_bytes*, hex (qualified — including `super::`/`crate::`/
`self::` spellings — defined, or bare donor-local calls), the
rooted/mapped/host entry family, fallback gate (both
`fallback_allowed` and `host_fallback_allowed`), transient retry,
manifest identify) plus raw patterns
(openat2/SYS_openat2, openat/SYS_openat, raw libc::open, RESOLVE_*,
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
- `donor-def` rows in every donor file — including the mixed
  manifest donor `crates/manifest/src/identity.rs`, modelled per
  item — must sit inside a ported item: the enclosing item (by
  brace span) must be listed in PORTED_DONOR_ITEMS for that file.
  A donor-def row naming a staying item (fd_path, filesystem_at,
  target-root helpers, `identify`, the inspect composition,
  self-mapping helpers) is red, and so is a row whose enclosing
  item cannot be resolved at all (unresolved is a refusal, never
  an acceptance).
- Production-only disposition tokens (`port-caller`,
  `different-shape`, `adopt`, `donor-def`, `crate-def`,
  `compound-gated`) must not sit in test context, and test-only
  tokens (`test-caller`, `test-only`, `donor-test`, `test-name`)
  must not sit in production context, where context is derived
  from the enclosing
  item under a closed allowlist (see `_gate_kind`): an attribute
  line that is exactly `#[cfg(test)]` on its own line above the
  item (or, for fns, exactly `#[test]`), items inside a module
  proven that way, files in a package-rooted Cargo `tests/` tree
  (its parent holds a `[package]` Cargo.toml, manifests parsed
  with tomllib) or an explicit manifest target, and files
  included only through proven test
  modules (inline-module components resolved). Every other shape
  is production context, so a disposition swapped between a
  production and a test site with identical line text is red. A
  `compound-gated` row additionally requires a proven compound
  gate refusal at the site (an enclosing compound cfg requiring
  `test`, i.e. `all(test, ...)`, or a compound-gated inclusion
  edge) — and, for the inclusion path, every inclusion edge
  reaching the file effectively test-requiring: any
  production-capable inclusion (ungated, feature-only, `not(test)`,
  `cfg_attr`, ...) strikes the proof. A production crate root
  (lib/bin/build-script target) is a production inclusion source
  in its own right, so production reachability forward from such
  a root — root included, dual-compiled seeds included — strikes
  the proof too. It is not a context-free escape.
- Unreadable files, a missing/unparseable block, duplicate rows and
  unknown disposition tokens are all red (exit 1/2, never a skip).

Out of scope by design (see CALLERS.md): sibling shared crates
under crates/shared/** other than scopekit-heldfile itself (they
carry their own inventories), non-Rust files,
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


def _select_toml_parser():
    try:
        import tomllib
    except ModuleNotFoundError as error:
        if error.name != "tomllib":
            raise
        try:
            import tomli as tomllib
        except ModuleNotFoundError as error:
            if error.name != "tomli":
                raise
            raise ImportError(
                "Python TOML parser unavailable; use Python >=3.11 or "
                "install distro package python3-tomli for Python 3.10"
            ) from error
    return tomllib


tomllib = _select_toml_parser()

CRATE_DIR = Path(__file__).resolve().parent.parent
ROOT = CRATE_DIR.parent.parent.parent
CALLERS = CRATE_DIR / "CALLERS.md"

TREES = ["src", "crates", "tests"]
EXCLUDE_PREFIXES = ["crates/shared/"]
# Switched crates rejoin the scan even though they live under an
# excluded prefix: after the swap their canonical implementation is
# this inventory's subject, not a sibling's. Later swap lanes append
# their own crate here; every other shared crate stays out. Entries
# carry trailing slashes so `scopekit-heldfile2/` never matches.
SCAN_INCLUDE_PREFIXES = ["crates/shared/scopekit-heldfile/"]


def _path_excluded(rel):
    """True when repo-relative `rel` is outside the scan: under an
    excluded prefix without being under an include prefix."""
    if any(rel.startswith(p) for p in SCAN_INCLUDE_PREFIXES):
        return False
    return any(rel.startswith(p) for p in EXCLUDE_PREFIXES)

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
    ("read_object_bytes", re.compile(
        r"\bread_object_bytes(?:_capped(?:_with_digest|_inner)?"
        r"|_with(?:_digest|_inner)?)?\b"), None),
    ("hex", re.compile(r"identity::hex|fn hex\(|(?<![\w.])hex\s*\("), None),
    ("eof_at", re.compile(r"\beof_at\b"), None),
    ("rooted_entries", re.compile(
        r"\bopen_rooted_detailed\b|\bopen_rooted_object_detailed\b"
        r"|\bopen_mapped_object\b|\bopen_mapped\b"
        r"|\bopen_host_regular\b|\bopen_host_object\b"
        r"|\bpin_rooted_regular_detailed\b|\bopen_pinned_regular\b"
        r"|\bopen_mapped_fallback\b"), None),
    ("fallback_gate", re.compile(
        r"\bfallback_allowed\b|\bhost_fallback_allowed\b"
        r"|\bis_resolution_errno\b"
        r"|\bpath_needs_absolute_no_traversal\b"), None),
    ("transient_retry", re.compile(
        r"\bretry_transient_open\b|\bTRANSIENT_PROBE_RETRIES\b"
        r"|\bis_transient_probe_error\b"), None),
    ("local_scan_fn", re.compile(r"\bopen_object_with_map_files_fallback\b"), None),
    ("identify_qualified", re.compile(
        r"::identity::identify\b|(?<![\w:])identity::identify\b"), None),
    ("identify_bare", re.compile(r"(?<![\w.:])identify\b(?!\x22)"), ["crates/manifest/"]),
    ("openat2", re.compile(r"SYS_openat2|\bopenat2\w*\b"), None),
    ("openat", re.compile(r"\bopenat\b|SYS_openat\b"), None),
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
            if _path_excluded(rel):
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
RETIRED_TABLE = ROOT / "architecture/retired-paths.d/heldfile.toml"
# Retired items with no pattern family by design: bound constants
# with no production callers (def, re-export and pin-test references
# only). Everything else retired must hit at least one family.
KNOWN_UNPATTERNED = {"MAX_RETAINED_OBJECT_BYTES"}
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
    ("let b = read_object_bytes_with_digest(&f, r)?;", "src/x.rs", "read_object_bytes"),
    ("let b = read_object_bytes_capped(&f, r, 3)?;", "src/x.rs", "read_object_bytes"),
    ("let b = read_object_bytes_capped_with_digest(&f, r, 3)?;", "src/x.rs", "read_object_bytes"),
    ("let b = read_object_bytes_capped_inner(&f, r, 3, true)?;", "src/x.rs", "read_object_bytes"),
    ("let s = identity::hex(&digest);", "src/x.rs", "hex"),
    ("let s = super::hex(&digest);", "src/x.rs", "hex"),
    ("let s = crate::hex(&digest);", "src/x.rs", "hex"),
    ("let s = self::hex(&digest);", "src/x.rs", "hex"),
    ("let s = hex(&digest);", "crates/manifest/src/identity.rs", "hex"),
    ("pub fn hex(bytes: &[u8]) -> String { todo!() }", "src/x.rs", "hex"),
    ("if identity::eof_at(file, offset)? {", "src/x.rs", "eof_at"),
    ("pub fn eof_at(file: &std::fs::File, offset: u64) -> std::io::Result<bool> {", "src/x.rs", "eof_at"),
    ("let f = open_rooted_detailed(&v, p)?;", "src/x.rs", "rooted_entries"),
    ("let f = open_rooted_object_detailed(&v, p)?;", "src/x.rs", "rooted_entries"),
    ("let f = open_mapped_object(&v, p)?;", "src/x.rs", "rooted_entries"),
    ("let f = open_mapped(&v, p)?;", "src/x.rs", "rooted_entries"),
    ("let f = open_mapped_fallback(&v, p)?;", "src/x.rs", "rooted_entries"),
    ("let f = open_host_regular(p)?;", "src/x.rs", "rooted_entries"),
    ("let f = open_host_object(p)?;", "src/x.rs", "rooted_entries"),
    ("let f = pin_rooted_regular_detailed(&v, p)?;", "src/x.rs", "rooted_entries"),
    ("let f = open_pinned_regular(&v, p)?;", "src/x.rs", "rooted_entries"),
    ("if fallback_allowed(now) { adopt() }", "src/x.rs", "fallback_gate"),
    ("if host_fallback_allowed(t, o, a, b) { adopt() }", "src/x.rs", "fallback_gate"),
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
    ("let n = libc::SYS_openat;", "src/x.rs", "openat"),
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
    ("let eof_atomic = at_eof;", "src/x.rs"),
    ("let hex_value = 1;", "crates/manifest/src/identity.rs"),
    ("let v = parse_hex_field(f)?;", "crates/manifest/src/identity.rs"),
    ("let v = identify(&p)?;", "src/process.rs"),
    ("fn myidentify(p: &Path) {}", "crates/manifest/src/identity.rs"),
]


def self_test():
    global _CARGO_EXPLICIT_ROOTS, _CARGO_TEST_SEEDS
    failures = []
    for line, rel, family in CANARY_HITS:
        if family not in hits_for_line(line, rel):
            failures.append("canary miss: %r in %s does not hit %s" % (line, rel, family))
    for line, rel in CANARY_MISSES:
        hits = hits_for_line(line, rel)
        if hits:
            failures.append("canary false hit: %r in %s hits %s" % (line, rel, ",".join(hits)))
    # donor-def rule teeth on the real tree (see below): a staying item
    # must violate, a ported item must not. Missing anchors are clean
    # self-test failures, never tracebacks.
    def find_line(rel_lines, needle, what):
        for i, l in enumerate(rel_lines, 1):
            if needle in l:
                return i
        failures.append("canary: anchor %r (%s) not found" % (needle, what))
        return None

    viewfs = ROOT / "src/process/view_filesystem.rs"
    lines = viewfs.read_text(encoding="utf-8").splitlines()
    fd_path_line = find_line(lines, "fn fd_path(", "viewfs fd_path")
    if fd_path_line is not None and donor_def_violation(
            "src/process/view_filesystem.rs", fd_path_line, lines) is None:
        failures.append("canary: donor-def on fd_path (staying) not caught")
    host_line = find_line(lines, "fn open_host_regular(", "viewfs open_host_regular")
    if host_line is not None and donor_def_violation(
            "src/process/view_filesystem.rs", host_line, lines) is not None:
        failures.append("canary: donor-def on open_host_regular (ported) wrongly caught")
    # The mixed manifest donor file is modelled per item, not exempt:
    # a staying item there must violate, ported items must not. The
    # swap retired the donor's only ported impl block; the budget
    # re-export (a use, not a def) must violate instead, so a
    # donor-def row there is refused and a reverted twin is caught
    # by the missing anchor.
    id_rel = "crates/manifest/src/identity.rs"
    id_lines = (ROOT / id_rel).read_text(encoding="utf-8").splitlines()
    for needle, must_violate, what in [
            ("pub fn fd_mount_id(", True, "identity fd_mount_id (staying)"),
            ("pub fn open_object(", False, "identity open_object (ported)"),
            ("pub fn eof_at(", False, "identity eof_at (ported)"),
            ("pub use scopekit_heldfile::{ProbeBudget,", True,
             "identity budget re-export (use, not def)")]:
        ln = find_line(id_lines, needle, what)
        if ln is not None and (donor_def_violation(id_rel, ln, id_lines) is None) == must_violate:
            failures.append("canary: donor-def teeth wrong for %s" % what)
    # Unresolved enclosing item is a refusal, never an acceptance: a
    # donor-def row inside a non-ported trait must violate.
    fake = ["trait Probe {", "    fn probe(", "        &self,",
            "        budget: &mut dyn ProbeBudget,", "    ) -> Option<u32>;", "}"]
    if donor_def_violation("src/traitfile.rs", 4, fake) is None:
        failures.append("canary: donor-def in unresolved/staying trait context not caught")
    fake_unresolved = ["let a = 1;", "let b: &dyn ProbeBudget = x;"]
    if donor_def_violation("src/x.rs", 2, fake_unresolved) is None:
        failures.append("canary: donor-def with no enclosing item not refused")
    # Scan scope: the switched crate rejoins the scan while every
    # other shared crate stays out (trailing slashes pin the
    # boundary: a `scopekit-heldfile2` sibling must not match).
    for rel, want_out, what in [
            ("crates/shared/scopekit-heldfile/src/open.rs", False,
             "switched crate file"),
            ("crates/shared/scopekit-heldfile/tests/differential.rs",
             False, "switched crate test"),
            ("crates/shared/scopekit-credit/src/probe.rs", True,
             "sibling shared crate"),
            ("crates/shared/scopekit-heldfile2/src/open.rs", True,
             "prefix-collision sibling"),
            ("crates/manifest/src/identity.rs", False,
             "manifest donor")]:
        if _path_excluded(rel) != want_out:
            failures.append(
                "canary: scope for %s (%s) wrong" % (rel, what))
    if "crates/shared/scopekit-heldfile/src/lib.rs" not in \
            {r for r, _p in iter_files()}:
        failures.append("canary: switched crate lib.rs not iterated")
    # crate-def teeth on the real tree: a canonical implementation
    # item must not violate, a top-level re-export line (no enclosing
    # item) and a use line must violate.
    crate_rel = "crates/shared/scopekit-heldfile/src/hash.rs"
    crate_lines = (ROOT / crate_rel).read_text(encoding="utf-8").splitlines()
    hex_line = find_line(crate_lines, "pub fn hex(", "crate hex")
    if hex_line is not None and crate_def_violation(
            crate_rel, hex_line, crate_lines) is not None:
        failures.append("canary: crate-def on hex (implementation) wrongly caught")
    budget_rel = "crates/shared/scopekit-heldfile/src/budget.rs"
    budget_lines = (ROOT / budget_rel).read_text(encoding="utf-8").splitlines()
    use_line = find_line(budget_lines, "pub use scopekit_credit::probe::",
                         "crate budget re-export")
    if use_line is not None and crate_def_violation(
            budget_rel, use_line, budget_lines) is None:
        failures.append("canary: crate-def on re-export use line not caught")
    # A single-line fn body must not swallow following lines into its span.
    fake2 = ["fn outer() {", "    fn inner() {}", "    if x {",
             "        let y = 1;", "    }", "}"]
    if enclosing_item("src/x.rs", 4, fake2) != "outer":
        failures.append("canary: single-line fn span swallows following block")
    # Raw strings and block comments must not corrupt brace spans.
    fake3 = ["fn staying() {", '    let s = r#"" {{{ "#;', "    /* { { */",
             "    let x = open_object(p)?;", "}", "fn also_staying() {",
             "    let y = 1;", "}"]
    if enclosing_item("src/x.rs", 4, fake3) != "staying" or \
            enclosing_item("src/x.rs", 7, fake3) != "also_staying":
        failures.append("canary: raw-string/block-comment braces corrupt item spans")
    fake3_spans = {n: (s, e) for s, e, n in fn_spans(fake3)}
    if fake3_spans.get("staying") != (1, 5) or fake3_spans.get("also_staying") != (6, 8):
        failures.append("canary: raw-string/block-comment braces corrupt fn spans")
    # Prod/test context teeth (local regions): the production inspect
    # caller is production, the swapped test caller is test.
    id_src = ROOT / "src/discovery/identity.rs"
    id_src_lines = id_src.read_text(encoding="utf-8").splitlines()
    if not _in_regions(_local_test_regions(
            "src/discovery/identity.rs", id_src_lines), 19888):
        failures.append("canary: identity.rs:19888 (in mod tests) not classified test")
    mpr_lines = (ROOT / "src/discovery/identity/manifest_pin_read.rs").read_text(
        encoding="utf-8").splitlines()
    if _in_regions(_local_test_regions(
            "src/discovery/identity/manifest_pin_read.rs", mpr_lines), 141):
        failures.append("canary: manifest_pin_read.rs:141 (production) classified test")
    # Fail-closed cfg gates on the real tree: a negated cfg twin and a
    # doc-comment mention must stay production, their test twin test.
    leaves_lines = (ROOT / "src/semantics_objects/journal/leaves.rs").read_text(
        encoding="utf-8").splitlines()
    visit_lines = [i for i, l in enumerate(leaves_lines, 1) if "fn visit(" in l]
    leaves_regions = _local_test_regions(
        "src/semantics_objects/journal/leaves.rs", leaves_lines)
    if len(visit_lines) < 2 or not _in_regions(leaves_regions, visit_lines[0]) \
            or _in_regions(leaves_regions, visit_lines[1]):
        failures.append("canary: leaves.rs cfg(not(test)) twin classified test")
    probe_lines = (ROOT / "src/attach/identity_iter/probe.rs").read_text(
        encoding="utf-8").splitlines()
    probe_regions = _local_test_regions(
        "src/attach/identity_iter/probe.rs", probe_lines)
    for needle, what in [
            ("pub fn spawn_exec_mapping_child(", "spawn_exec_mapping_child"),
            ("let fd = libc::open(cpath.as_ptr(), libc::O_RDONLY);",
             "child open line 260")]:
        ln = find_line(probe_lines, needle, "probe " + what)
        if ln is not None and _in_regions(probe_regions, ln):
            failures.append("canary: probe.rs %s gated by doc mention" % what)
    # Synthetic gate shapes: the closed allowlist grants test context
    # ONLY for an attribute line that is exactly #[cfg(test)] (or, for
    # fns, exactly #[test]) on its own line above the item, with no
    # other cfg/cfg_attr line in the stack. Every other shape —
    # compound/comma/negated/vacuous predicates, cfg_attr, cfg mentions
    # inside other attributes or trailing comments, same-line forms,
    # path-prefixed test macros, multi-line cfgs — is production.
    gate_fakes = [
        (["#[cfg(not(test))]", "fn gated() {", "    let x = 1;", "}"],
         3, False, "cfg(not(test)) fn"),
        (["#[cfg(any(test, feature = \"x\"))]", "fn gated() {",
          "    let x = 1;", "}"], 3, False, "cfg(any(test, ..)) fn"),
        (["#[cfg(all(test, feature = \"x\"))]", "fn gated() {",
          "    let x = 1;", "}"], 3, False, "cfg(all(test, ..)) fn"),
        (["#[cfg(feature = \"x\", test)]", "fn gated() {",
          "    let x = 1;", "}"], 3, False, "cfg comma fn"),
        (["#[cfg(any())]", "fn gated() {", "    let x = 1;", "}"],
         3, False, "vacuous cfg(any()) fn"),
        (["#[cfg(test junk)]", "fn gated() {", "    let x = 1;", "}"],
         3, False, "cfg trailing-junk fn"),
        (["#[cfg(all(not(test), test))]", "fn gated() {",
          "    let x = 1;", "}"], 3, False, "cfg contradictory-expr fn"),
        (["#[cfg_attr(test, allow(dead_code))]", "fn gated() {",
          "    let x = 1;", "}"], 3, False, "cfg_attr(test) fn"),
        (["#[cfg_attr(not(test), allow(dead_code))]", "fn gated() {",
          "    let x = 1;", "}"], 3, False, "cfg_attr(not(test)) fn"),
        (["#[cfg(", "test)]", "fn gated() {", "    let x = 1;", "}"],
         4, False, "multi-line cfg fn"),
        (["/// only a mention of `#[cfg(test)]` here", "fn gated() {",
          "    let x = 1;", "}"], 3, False, "doc-mention fn"),
        (["#[doc = \"prose #[cfg(test)] more\"]", "fn gated() {",
          "    let x = 1;", "}"], 3, False, "doc-attr-carried cfg fn"),
        (["#[derive(Debug)] // #[cfg(test)]", "fn gated() {",
          "    let x = 1;", "}"], 3, False, "trailing-comment cfg fn"),
        (["#[test]", "fn gated() {", "    let x = 1;", "}"],
         3, True, "plain #[test] fn"),
        (["#[tokio::test]", "fn gated() {", "    let x = 1;", "}"],
         3, False, "tokio::test fn"),
        (["#[cfg(test)]", "fn gated() {", "    let x = 1;", "}"],
         3, True, "own-line cfg(test) fn"),
        (["#[cfg(test)] // proof run", "fn gated() {",
          "    let x = 1;", "}"], 3, True, "cfg(test) trailing-comment fn"),
        (["#[cfg(test)] fn gated() { let x = 1; }"],
         1, False, "same-line cfg(test) fn"),
        (["#[cfg(test)]", "mod gated {", "    fn inside() {}", "}"],
         3, True, "cfg(test) mod body"),
        (["#[cfg(test)] mod gated { fn inside() {} }"],
         1, False, "same-line cfg(test) mod body"),
        (["mod tests {", "    fn inside() {}", "}"],
         2, False, "ungated mod tests body"),
        (["mod tests {", "    #[test]", "    fn inside() { let x = 1; }",
          "}"],
         3, True, "#[test] fn inside ungated mod tests"),
        (["#[cfg(not(test))]", "struct Gated {", "    f: u8,", "}"],
         3, False, "cfg(not(test)) struct"),
        (["#[cfg(test)]", "struct Gated {", "    f: u8,", "}"],
         3, True, "cfg(test) struct"),
        (["#[cfg(test)] struct Gated { f: u8 }"],
         1, False, "same-line cfg(test) struct"),
        (["#[cfg(test)]", "impl Gated {", "    fn m() {}", "}"],
         3, True, "cfg(test) impl body"),
        (["#[cfg(test)] impl Gated { fn m() {} }"],
         1, False, "same-line cfg(test) impl"),
        (["#[test]", "struct Gated {", "    f: u8,", "}"],
         3, False, "#[test] struct"),
        (["#[cfg(test)]", "const GATED: u8 = 1;"],
         2, False, "cfg(test) const"),
        (["#[cfg(test)]", "use std::vec::Vec;"],
         2, False, "cfg(test) use"),
        (["#[cfg(test)]", "type Gated = u8;"],
         2, False, "cfg(test) type"),
        (["#[cfg(test)]", "#[cfg(not(test))]", "fn gated() {",
          "    let x = 1;", "}"],
         4, False, "contradictory cfg stack fn"),
        (["#[cfg(test)]", "#[cfg(feature = \"x\")]", "fn gated() {",
          "    let x = 1;", "}"],
         4, False, "cfg(test)+cfg(feature) stack fn"),
        (["#[cfg(test)]", "#[allow(dead_code)]", "fn gated() {",
          "    let x = 1;", "}"],
         4, True, "cfg(test)+allow stack fn"),
        (["#[test]", "#[cfg(feature = \"x\")]", "fn gated() {",
          "    let x = 1;", "}"],
         4, False, "#[test]+cfg(feature) stack fn"),
        (["#[cfg(test"] + [""] * 70 + ["fn gated() {",
          "    let x = 1;", "}"],
         73, False, "unterminated cfg fn (far gap)"),
        (["#[cfg(test)]"] + [""] * 70 + ["fn gated() {",
          "    let x = 1;", "}"],
         73, True, "cfg(test) fn past any lookback bound"),
        (["#[cfg(test!)]", "fn gated() {", "    let x = 1;", "}"],
         3, False, "malformed cfg fn"),
        (["#[test] fn one() {}", "fn gated() {", "    let x = 1;", "}"],
         3, False, "one-line prior item lends no gate"),
        (["#[doc(cfg(test))]", "fn gated() {", "    let x = 1;", "}"],
         3, False, "doc(cfg(test)) fn"),
        (["#[cfg(test)]", "#[cfg (not(test))]", "fn gated() {",
          "    let x = 1;", "}"], 4, False, "spaced cfg veto fn"),
    ]
    for fake_lines, body_line, want_test, what in gate_fakes:
        got = _in_regions(_local_test_regions("src/x.rs", fake_lines), body_line)
        if got != want_test:
            failures.append("canary: gate fake %s classified test=%s want %s"
                            % (what, got, want_test))
    # Typed gate verdicts (exact equality on the allowlist record):
    # cfg-test wins over test-attr, #[test] counts only where allowed,
    # and a cfg mention carried in another attribute's string is None.
    for fake_lines, idx, allow, want_kind in [
            (["#[cfg(test)]", "fn g() {}"], 1, False, "cfg-test"),
            (["#[test]", "fn g() {}"], 1, True, "test-attr"),
            (["#[test]", "fn g() {}"], 1, False, None),
            (["#[cfg(test)]", "#[test]", "fn g() {}"], 2, True, "cfg-test"),
            (["#[doc = \"#[cfg(test)]\"]", "fn g() {}"], 1, True, None),
            (["#[doc(cfg(test))]", "fn g() {}"], 1, True, None),
            (["#[cfg(test)]", "#[cfg_attr(test, allow(x))]", "fn g() {}"],
             2, True, None)]:
        got_kind = _gate_kind(fake_lines, _strip_lines(fake_lines), idx, allow)
        if got_kind != want_kind:
            failures.append(
                "canary: gate kind for %r classified %r want %r"
                % (fake_lines, got_kind, want_kind))
    # Exact module candidates (Rust's rule): crate roots (lib /
    # main / mod / build, plus immediate files Cargo discovers as
    # package target roots — tests/*.rs seeds, package-root
    # examples/benches/*.rs, package src/bin/*.rs) resolve children
    # beside the file; an ordinary file module (src/**/tests/
    # files above all) resolves children only under its stem
    # directory — there is no sibling fallback.
    for rel, name, want_cands in [
            ("src/attach/inventory/activation.rs", "privileged_tests",
             ("src/attach/inventory/activation/privileged_tests.rs",
              "src/attach/inventory/activation/privileged_tests/mod.rs")),
            ("src/lib.rs", "foo", ("src/foo.rs", "src/foo/mod.rs")),
            ("src/foo/mod.rs", "bar",
             ("src/foo/bar.rs", "src/foo/bar/mod.rs")),
            ("src/foo.rs", "bar",
             ("src/foo/bar.rs", "src/foo/bar/mod.rs")),
            ("tests/x.rs", "support",
             ("tests/support.rs", "tests/support/mod.rs")),
            ("build.rs", "foo", ("foo.rs", "foo/mod.rs")),
            ("crates/x/build.rs", "foo",
             ("crates/x/foo.rs", "crates/x/foo/mod.rs")),
            ("src/bin/tool.rs", "helper",
             ("src/bin/helper.rs", "src/bin/helper/mod.rs")),
            ("examples/demo.rs", "helper",
             ("examples/helper.rs", "examples/helper/mod.rs")),
            ("benches/demo.rs", "helper",
             ("benches/helper.rs", "benches/helper/mod.rs")),
            ("src/x/benches/foo.rs", "bar",
             ("src/x/benches/foo/bar.rs",
              "src/x/benches/foo/bar/mod.rs")),
            ("main.rs", "x", ("x.rs", "x/mod.rs")),
            ("crates/x/tests/sub/file.rs", "y",
             ("crates/x/tests/sub/file/y.rs",
              "crates/x/tests/sub/file/y/mod.rs")),
            ("src/x/tests/foo.rs", "bar",
             ("src/x/tests/foo/bar.rs",
              "src/x/tests/foo/bar/mod.rs")),
            ("crates/manifest/tests/identity.rs", "support",
             ("crates/manifest/tests/support.rs",
              "crates/manifest/tests/support/mod.rs")),
            ("src/x/examples/foo.rs", "bar",
             ("src/x/examples/foo/bar.rs",
              "src/x/examples/foo/bar/mod.rs")),
            ("src/x/bin/foo.rs", "bar",
             ("src/x/bin/foo/bar.rs",
              "src/x/bin/foo/bar/mod.rs"))]:
        if _mod_candidates(rel, name) != want_cands:
            failures.append(
                "canary: mod candidates for %s mod %s wrong: %r"
                % (rel, name, _mod_candidates(rel, name)))
    # Explicit manifest target paths are crate roots wherever they
    # live (a custom [[test]]/[[bin]] path resolves children beside
    # the file, never under its stem), checked before any
    # target-directory arm. Synthetic seed sets are installed only
    # for these checks and restored exactly afterwards.
    crate_root_fn = globals().get("_is_crate_root_with")
    if crate_root_fn is None:
        failures.append("canary: explicit-root predicate helper missing")
    else:
        for rel, roots_arg, explicit_arg, want_root in [
                ("src/custom/it.rs", set(), {"src/custom/it.rs"}, True),
                ("it.rs", set(), {"it.rs"}, True),
                ("src/custom/tool.rs", set(), {"src/custom/tool.rs"},
                 True),
                ("src/custom/other.rs", set(), {"src/custom/it.rs"},
                 False)]:
            if crate_root_fn(rel, roots_arg, explicit_arg) != want_root:
                failures.append(
                    "canary: explicit crate root for %s classified"
                    " wrong want %s" % (rel, want_root))
    saved_seeds = _cargo_test_seed_sets()
    saved_explicit_roots = globals().get("_CARGO_EXPLICIT_ROOTS")
    explicit_checks = []
    try:
        _CARGO_TEST_SEEDS = ({"", "crates/x"}, {"src/explicit_custom.rs"})
        _CARGO_EXPLICIT_ROOTS = {
            "src/explicit_custom.rs", "crates/x/custom/it.rs",
            "src/custom/it.rs", "src/custom/tool.rs"}
        for rel, want_cands in [
                ("src/explicit_custom.rs",
                 ("src/helper.rs", "src/helper/mod.rs")),
                ("crates/x/custom/it.rs",
                 ("crates/x/custom/helper.rs",
                  "crates/x/custom/helper/mod.rs")),
                ("src/custom/it.rs",
                 ("src/custom/helper.rs", "src/custom/helper/mod.rs")),
                ("src/custom/tool.rs",
                 ("src/custom/helper.rs", "src/custom/helper/mod.rs")),
                ("src/custom/plain.rs",
                 ("src/custom/plain/helper.rs",
                  "src/custom/plain/helper/mod.rs"))]:
            explicit_checks.append(
                (rel, _mod_candidates(rel, "helper"), want_cands))
    finally:
        _CARGO_TEST_SEEDS = saved_seeds
        _CARGO_EXPLICIT_ROOTS = saved_explicit_roots
    for rel, got_cands, want_cands in explicit_checks:
        if got_cands != want_cands:
            failures.append(
                "canary: explicit-target candidates for %s wrong: %r"
                " want %r" % (rel, got_cands, want_cands))
    # Exact #[path] extraction: only a stripped #[path line counts.
    for fake_lines, want_path in [
            (['#[path = "sub/thing.rs"]', "mod thing;"], "sub/thing.rs"),
            (['#[doc = "x #[path = "evil.rs"]"]', "mod thing;"], None),
            (["#[cfg(test)]", '#[path = "a/b.rs"]', "mod thing;"], "a/b.rs")]:
        got_path = _path_attr_value(
            fake_lines, _strip_lines(fake_lines), len(fake_lines) - 1)
        if got_path != want_path:
            failures.append(
                "canary: path attr for %r classified %r want %r"
                % (fake_lines, got_path, want_path))
    # A file included only at depth 2 through a #[cfg(test)] module is
    # test context regardless of declaration processing order.
    if not is_test_context(
            "src/first_use_probe/native.rs", 1,
            file_lines("src/first_use_probe/native.rs")):
        failures.append(
            "canary: first_use_probe/native.rs (only via cfg(test) module)"
            " not classified test")
    # Allowlist seeds are package-rooted Cargo integration-test trees
    # only (a `tests` directory whose parent holds a Cargo.toml
    # package manifest); any other `tests` component — including
    # src/**/tests/ module trees — proves nothing, and a tests.rs /
    # *_tests.rs filename alone proves nothing either. Such files are
    # test only through a proven inclusion edge.
    seed_roots = {"", "crates/x", "crates/devtools/movecheck"}
    for rel, want_seed in [
            ("tests/foo.rs", True), ("crates/x/tests/foo.rs", True),
            ("crates/devtools/movecheck/tests/cli.rs", True),
            ("crates/x/tests/sub/helper.rs", False),
            ("src/x/tests/foo.rs", False), ("src/x/tests.rs", False),
            ("src/x/foo_tests.rs", False), ("src/x.rs", False),
            ("src/semantic_capture/tests/custody_chain_tests/"
             "semantic_validation.rs", False)]:
        if _path_is_test_seed(rel, seed_roots, set()) != want_seed:
            failures.append(
                "canary: seed shape %s classified %s want %s"
                % (rel, _path_is_test_seed(rel, seed_roots, set()),
                   want_seed))
    if _path_is_test_seed("src/explicit_custom.rs", set(),
                           {"src/explicit_custom.rs"}) is not True:
        failures.append(
            "canary: explicit [[test]] path target not a seed")
    # Live manifest proof: the real package roots include the repo
    # root and the nested package manifests, never a src/ directory;
    # the custody-chain target is therefore no seed, and its test
    # status must come from the proven inclusion chain below.
    live_roots, live_explicit = _cargo_test_seed_sets()
    custody_rel = ("src/semantic_capture/tests/custody_chain_tests/"
                   "semantic_validation.rs")
    want_roots = {"", "crates/bpf-multi", "crates/devtools/call-extract",
                  "crates/devtools/cutscan", "crates/devtools/movecheck",
                  "crates/devtools/regroup", "crates/devtools/split-tool",
                  "crates/discover",
                  "crates/ebpf", "crates/ebpf-common", "crates/manifest",
                  "crates/shared/scopekit-heldfile"}
    want_explicit = {"crates/manifest/tests/elf.rs",
                     "crates/manifest/tests/flood_consumers.rs",
                     "crates/manifest/tests/hash_authority.rs",
                     "crates/manifest/tests/identity.rs",
                     "crates/manifest/tests/overcap.rs",
                     "crates/manifest/tests/scattered.rs"}
    if live_roots != want_roots or live_explicit != want_explicit \
            or _path_is_test_seed(custody_rel, live_roots,
                                  live_explicit):
        failures.append(
            "canary: live seed proof wrong (roots %r explicit %r)"
            % (sorted(live_roots), sorted(live_explicit)))
    # Live explicit-root and production-root proof: the exact sets
    # harvested from the real manifests (explicit [lib] paths are
    # the two src/lib.rs defaults; production roots are every
    # lib/bin/build-script target present in the scanned trees —
    # the root build.rs is outside those trees and names no
    # scanned file — examples/benches/tests never). Empty or
    # partial harvests
    # fail here even where filename arms would mask them in scans.
    prod_fn = globals().get("_cargo_production_roots")
    want_live_explicit_roots = {
        "src/lib.rs", "crates/devtools/call-extract/src/lib.rs",
        "crates/devtools/call-extract/src/main.rs",
        "crates/devtools/cutscan/src/lib.rs",
        "crates/devtools/cutscan/src/main.rs",
        "crates/devtools/movecheck/src/main.rs",
        "crates/devtools/regroup/src/main.rs",
        "crates/devtools/split-tool/src/main.rs",
        "crates/ebpf/src/main.rs"}
    want_live_prod_roots = {
        "src/lib.rs", "src/main.rs",
        "crates/bpf-multi/src/lib.rs",
        "crates/devtools/call-extract/src/lib.rs",
        "crates/devtools/call-extract/src/main.rs",
        "crates/devtools/cutscan/src/lib.rs",
        "crates/devtools/cutscan/src/main.rs",
        "crates/devtools/movecheck/src/lib.rs",
        "crates/devtools/movecheck/src/main.rs",
        "crates/devtools/regroup/src/lib.rs",
        "crates/devtools/regroup/src/main.rs",
        "crates/devtools/split-tool/src/main.rs",
        "crates/discover/src/lib.rs", "crates/discover/src/main.rs",
        "crates/ebpf/src/main.rs", "crates/ebpf-common/src/lib.rs",
        "crates/manifest/src/lib.rs",
        "crates/shared/scopekit-heldfile/src/lib.rs"}
    live_present = {r for r, _p in iter_files()}
    if _cargo_explicit_target_roots() != want_live_explicit_roots \
            or prod_fn is None \
            or prod_fn(live_present) != want_live_prod_roots:
        failures.append(
            "canary: live explicit/production roots wrong"
            " (explicit %r production %r)"
            % (sorted(_cargo_explicit_target_roots()),
               sorted(prod_fn(live_present)) if prod_fn else "missing"))
    # Manifest-parser guards (synthetic texts, parsed with
    # tomllib): [package] needs a string name in that table,
    # autotests=false suppresses the root, [[test]] name defaults
    # to tests/<name>.rs (package and repo root) and path overrides
    # it (a name-less [[test]] entry targets nothing, as Cargo
    # rejects it; a multiline-string path parses),
    # table scope confines both checks, text inside a multiline
    # string seeds nothing, invalid TOML seeds nothing, and
    # skipped manifest dirs (excluded prefixes, target segments)
    # seed nothing.
    for text, pkg_dir, want_root, want_files in [
            ('[package]\nname = "x"\n', "crates/x", True, set()),
            ('[package]\nversion = "0.1"\n', "crates/x", False, set()),
            ('[dependencies]\nname = "x"\n', "crates/x", False, set()),
            ('[package]\nname = "x"\nautotests = false\n',
             "crates/x", False, set()),
            ('[package]\nname = "x"\n[dependencies]\n'
             'autotests = false\n', "crates/x", True, set()),
            ('[package]\nname = "x"\n\n[[test]]\nname = "foo"\n',
             "crates/x", True, {"crates/x/tests/foo.rs"}),
            ('[package]\nname = "x"\n[[test]]\nname = "foo"\n'
             'path = "custom/it.rs"\n',
             "crates/x", True, {"crates/x/custom/it.rs"}),
            ('[package]\nname = "x"\n[[test]]\nname = "foo"\n'
             'path = "custom/it.rs"\n',
             "", True, {"custom/it.rs"}),
            ('[package]\nname = "x"\n[[test]]\nname = "foo"\n[lib]\n',
             "crates/x", True, {"crates/x/tests/foo.rs"}),
            ('[package]\nname = "x"\n[[test]]\nname = "foo"\n',
             "", True, {"tests/foo.rs"}),
            ('[package]\nname = "x"\n[[test]]\npath = "custom/only.rs"\n',
             "crates/x", True, set()),
            ('[package]\nname = "x"\ndescription = """\n[[test]]\n'
             'name = "ghost"\n"""\n',
             "crates/x", True, set()),
            ('[package]\nname = "x"\n[[test]]\nname = "foo"\n'
             'path = """custom/it.rs"""\n',
             "crates/x", True, {"crates/x/custom/it.rs"}),
            ('[package\nname = "x"\n', "crates/x", False, set())]:
        got_root, got_files = _manifest_test_seeds(text, pkg_dir)
        if got_root != want_root or got_files != want_files:
            failures.append(
                "canary: manifest seeds for %r (%s) classified"
                " root=%s files=%r want %s/%r"
                % (text, pkg_dir, got_root, sorted(got_files),
                   want_root, sorted(want_files)))
    for pkg_dir, want_skip in [
            ("crates/shared/scopekit-heldfile", False),
            ("crates/shared/scopekit-credit", True),
            ("crates/x/target/debug", True),
            ("crates/manifest", False), ("", False),
            ("src/targets", False)]:
        if _manifest_dir_skipped(pkg_dir) != want_skip:
            failures.append(
                "canary: manifest dir %r skipped=%s want %s"
                % (pkg_dir, _manifest_dir_skipped(pkg_dir), want_skip))
    # Explicit target paths for every target kind (named path
    # entries only; name-only defaults are covered by the directory
    # arms): a [[test]]/[[bin]]/[[example]]/[[bench]] path file, an
    # explicit [lib] path and a string [package] build path are
    # crate roots, name-less array entries target nothing (Cargo
    # rejects them), and text inside a multiline string is never a
    # target.
    paths_fn = globals().get("_manifest_explicit_target_paths")
    if paths_fn is None:
        failures.append("canary: explicit target paths helper missing")
    else:
        for text, pkg_dir, want_paths in [
                ('[package]\nname = "x"\nbuild = "support/custom_build.rs"\n'
                 '[lib]\npath = "src/custom/engine.rs"\n'
                 '[[test]]\nname = "it"\npath = "src/custom/it.rs"\n'
                 '[[bin]]\nname = "t"\npath = "src/custom/tool.rs"\n'
                 '[[example]]\nname = "demo"\npath = "src/custom/demo.rs"\n'
                 '[[bench]]\nname = "benchy"\npath = "src/custom/benchy.rs"\n',
                 "crates/x",
                 {"crates/x/src/custom/it.rs",
                  "crates/x/src/custom/tool.rs",
                  "crates/x/src/custom/demo.rs",
                  "crates/x/src/custom/benchy.rs",
                  "crates/x/src/custom/engine.rs",
                  "crates/x/support/custom_build.rs"}),
                ('[package]\nname = "x"\n[[bin]]\nname = "t"\n',
                 "crates/x", set()),
                ('[package]\nname = "x"\n[[test]]\npath = "src/custom/it.rs"\n'
                 '[[bin]]\npath = "src/custom/tool.rs"\n',
                 "crates/x", set()),
                ('[package]\nname = "x"\ndescription = """\n[[bin]]\n'
                 'path = "evil.rs"\n"""\n',
                 "crates/x", set()),
                ('[package\nname = "x"\n', "crates/x", set())]:
            if paths_fn(text, pkg_dir) != want_paths:
                failures.append(
                    "canary: explicit target paths for %r classified"
                    " %r want %r"
                    % (text, sorted(paths_fn(text, pkg_dir)),
                       sorted(want_paths)))
    # Typed manifest target table (the single source the seed,
    # explicit-root and production-root harvests read): exact
    # dict equality per synthetic manifest, including custom
    # [lib]/build paths, build=false, autolib/autobins discovery
    # and suppression, name-only defaults with the <name>/main.rs
    # fallback, and name-less entries targeting nothing.
    targets_fn = globals().get("_manifest_targets")
    if targets_fn is None:
        failures.append("canary: manifest target table helper missing")
    else:
        for text, pkg_dir, present, want in [
                ('[package]\nname = "x"\nbuild = "support/custom_build.rs"\n'
                 '[lib]\npath = "src/custom/engine.rs"\n', "crates/x",
                 {"crates/x/src/custom/engine.rs",
                  "crates/x/support/custom_build.rs"},
                 {"package_root": True,
                  "lib": "crates/x/src/custom/engine.rs",
                  "bins": set(),
                  "build": "crates/x/support/custom_build.rs",
                  "test_seeds": set(),
                  "explicit_paths": {"crates/x/src/custom/engine.rs",
                                     "crates/x/support/custom_build.rs"}}),
                ('[package]\nname = "x"\nbuild = false\n', "crates/x",
                 {"crates/x/build.rs", "crates/x/src/lib.rs"},
                 {"package_root": True, "lib": "crates/x/src/lib.rs",
                  "bins": set(), "build": None, "test_seeds": set(),
                  "explicit_paths": set()}),
                ('[package]\nname = "x"\n', "crates/x",
                 {"crates/x/build.rs", "crates/x/src/lib.rs"},
                 {"package_root": True, "lib": "crates/x/src/lib.rs",
                  "bins": set(), "build": "crates/x/build.rs",
                  "test_seeds": set(), "explicit_paths": set()}),
                ('[package]\nname = "x"\nautolib = false\n', "crates/x",
                 {"crates/x/src/lib.rs", "crates/x/src/main.rs"},
                 {"package_root": True, "lib": None,
                  "bins": {"crates/x/src/main.rs"}, "build": None,
                  "test_seeds": set(), "explicit_paths": set()}),
                ('[package]\nname = "x"\n[[bin]]\nname = "foo"\n',
                 "crates/x", {"crates/x/src/bin/foo.rs"},
                 {"package_root": True, "lib": None,
                  "bins": {"crates/x/src/bin/foo.rs"}, "build": None,
                  "test_seeds": set(), "explicit_paths": set()}),
                ('[package]\nname = "x"\n[[bin]]\npath = "src/tool.rs"\n'
                 '[[test]]\npath = "custom/it.rs"\n', "crates/x",
                 {"crates/x/src/tool.rs", "crates/x/custom/it.rs"},
                 {"package_root": True, "lib": None, "bins": set(),
                  "build": None, "test_seeds": set(),
                  "explicit_paths": set()}),
                ('[package]\nname = "x"\n', "crates/x",
                 {"crates/x/src/lib.rs", "crates/x/src/main.rs",
                  "crates/x/src/bin/bar.rs",
                  "crates/x/src/bin/nested/main.rs"},
                 {"package_root": True, "lib": "crates/x/src/lib.rs",
                  "bins": {"crates/x/src/main.rs",
                           "crates/x/src/bin/bar.rs",
                           "crates/x/src/bin/nested/main.rs"},
                  "build": None, "test_seeds": set(),
                  "explicit_paths": set()}),
                ('[package]\nname = "x"\nautobins = false\n'
                 '[[bin]]\nname = "tool"\npath = "src/tool.rs"\n',
                 "crates/x",
                 {"crates/x/src/lib.rs", "crates/x/src/main.rs",
                  "crates/x/src/tool.rs"},
                 {"package_root": True, "lib": "crates/x/src/lib.rs",
                  "bins": {"crates/x/src/tool.rs"}, "build": None,
                  "test_seeds": set(),
                  "explicit_paths": {"crates/x/src/tool.rs"}}),
                ('[package]\nname = "x"\n[[test]]\nname = "t1"\n',
                 "crates/x", {"crates/x/tests/t1/main.rs"},
                 {"package_root": True, "lib": None, "bins": set(),
                  "build": None,
                  "test_seeds": {"crates/x/tests/t1/main.rs"},
                  "explicit_paths": set()}),
                ('[package]\nname = "x"\n[[test]]\nname = "t1"\n',
                 "crates/x", {"crates/x/tests/t1.rs"},
                 {"package_root": True, "lib": None, "bins": set(),
                  "build": None,
                  "test_seeds": {"crates/x/tests/t1.rs"},
                  "explicit_paths": set()}),
                ('[package\nname = "x"\n', "crates/x", set(),
                 {"package_root": False, "lib": None, "bins": set(),
                  "build": None, "test_seeds": set(),
                  "explicit_paths": set()})]:
            got = targets_fn(text, pkg_dir, present)
            if got != want:
                failures.append(
                    "canary: manifest targets for %r (%s) classified"
                    " %r want %r" % (text, pkg_dir, got, want))
    # Inline-module resolution: `mod semantic_validation;` inside
    # `mod custody_chain_tests {` in src/semantic_capture/tests.rs
    # resolves under tests/custody_chain_tests/, not beside the file.
    want_inline = ("src/semantic_capture/tests/custody_chain_tests/"
                   "semantic_validation.rs",
                   "src/semantic_capture/tests/custody_chain_tests/"
                   "semantic_validation/mod.rs")
    if _mod_candidates("src/semantic_capture/tests.rs",
                       "semantic_validation",
                       ("custody_chain_tests",)) != want_inline:
        failures.append(
            "canary: inline-module candidates for semantic_validation wrong")
    # compound-gated is a production-context token: it must sit in
    # production context (checked in main) and name a proven
    # compound-gate refusal, never escape the prod/test guard.
    if "compound-gated" not in PROD_ONLY_TOKENS:
        failures.append(
            "canary: compound-gated not in PROD_ONLY_TOKENS")
    for rel, ln, want_ok, what in [
            ("crates/manifest/src/identity/tests.rs", 318, True,
             "identity/tests.rs compound-included row"),
            ("src/attach/image_bank_proof.rs", 336, True,
             "image_bank_proof compound inclusion row"),
            ("src/process/view_filesystem.rs", 547, False,
              "plain production row"),
            ("crates/manifest/src/elf.rs", 924, False,
              "elf plain production row (no compound gate)")]:
        if (_disposition_context_violation(
                rel, ln, file_lines(rel), "compound-gated") is None) \
                != want_ok:
            failures.append(
                "canary: compound-gated disposition wrong for %s" % what)
    fake_cg = ["#[cfg(test)]", "fn gated() {", "    let x = 1;", "}"]
    if _disposition_context_violation(
            "src/x.rs", 3, fake_cg, "compound-gated") is None:
        failures.append(
            "canary: compound-gated accepted in test context")
    fake_cg2 = ["#[cfg(all(test, feature = \"x\"))]", "mod gated {",
                "    fn inside() { let x = 1; }", "}"]
    if _disposition_context_violation(
            "src/x.rs", 3, fake_cg2, "compound-gated") is not None:
        failures.append(
            "canary: compound-gated refused under compound cfg")
    for fake_cg3, what in [
            (["#[cfg(feature = \"x\")]", "mod gated {",
              "    fn inside() { let x = 1; }", "}"],
             "feature-only cfg"),
            (["#[cfg_attr(not(test), allow(dead_code))]", "mod gated {",
              "    fn inside() { let x = 1; }", "}"],
             "cfg_attr(not(test))")]:
        if _disposition_context_violation(
                "src/x.rs", 3, fake_cg3, "compound-gated") is None:
            failures.append(
                "canary: compound-gated accepted under %s" % what)
    # Gates that do not REQUIRE test, and plain (non-compound) gates,
    # never prove compound-gated: any(test, ..) is true in production
    # when the other disjunct holds, not(test) is production itself,
    # and exact #[cfg(test)] / all(test) alone are plain test gates
    # (fixed test edges for mod/fn, non-region production for
    # const/type), not compound refusals.
    for fake_cg4, ln4, what in [
            (["#[cfg(any(test, feature = \"x\"))]", "mod gated {",
              "    fn inside() { let x = 1; }", "}"],
             3, "any(test, ..) cfg"),
            (["#[cfg(not(test))]", "mod gated {",
              "    fn inside() { let x = 1; }", "}"],
             3, "cfg(not(test))"),
            (["#[cfg(test)]", "const GATED: u8 = 1;"],
             2, "exact cfg(test) const"),
            (["#[cfg(test)]", "type Gated = u8;"],
             2, "exact cfg(test) type"),
            (["#[cfg(all(test))]", "mod gated {",
              "    fn inside() { let x = 1; }", "}"],
             3, "all(test) alone")]:
        if _disposition_context_violation(
                "src/x.rs", ln4, fake_cg4, "compound-gated") is None:
            failures.append(
                "canary: compound-gated accepted under %s" % what)
    # Direct predicate pins: compound proof needs all(..) with test
    # as a top-level conjunct plus a non-empty other conjunct, in an
    # attribute line anchored at its start. Refuse everything else.
    for code, want_comp in [
            ("#[cfg(test)]", False),
            ("#[ cfg ( test ) ]", False),
            ("#[cfg(all(test, feature = \"x\"))]", True),
            ("#[cfg(all(feature = \"x\", test))]", True),
            ("#[cfg(all(test, not(feature = \"x\")))]", True),
            ("#[cfg(all(test))]", False),
            ("#[cfg(any(test, feature = \"x\"))]", False),
            ("#[cfg(any(feature = \"x\", test))]", False),
            ("#[cfg(not(test))]", False),
            ("#[cfg(not(not(test)))]", False),
            ("#[cfg(feature = \"x\", test)]", False),
            ("#[cfg(test, feature = \"x\")]", False),
            ("#[cfg_attr(test, allow(dead_code))]", False),
            ("#[cfg_attr(not(test), allow(dead_code))]", False),
            ("#[cfg(all(not(test), test))]", False),
            ("#[cfg(all(any(test, feature = \"x\"), unix))]",
             False),
            ("#[cfg(all(test,))]", False),
            ("#[cfg(all(test, ))]", False),
            ("#[cfg(all(, test))]", False),
            ("#[allow(x)] #[cfg(all(test, feature = \"x\"))]",
             False),
            ("#[doc(cfg(test))]", False)]:
        if _cfg_compound_requires_test(code) != want_comp:
            failures.append(
                "canary: cfg predicates for %r classified"
                " compound=%s want %s"
                % (code, _cfg_compound_requires_test(code), want_comp))
    # Refused-gate propagation (synthetic): a compound target's
    # parent-dependent descendants inherit the refusal transitively
    # with the refusing gate line, unless also plain-included
    # (struck, descendants not reached through it) or reached only
    # by a fixed-test edge (no propagation).
    gate_line = '#[cfg(all(test, feature = "x"))] mod a;'
    prop_decls = {
        "src/a.rs": [("src/b.rs", False, True),
                     ("src/plain.rs", False, True),
                     ("src/fixed.rs", True, False)],
        "src/b.rs": [("src/c.rs", False, True)],
        "src/fixed.rs": [("src/fixed_child.rs", False, True)],
    }
    prop = _refused_gates({"src/a.rs": gate_line}, {"src/plain.rs"},
                          prop_decls)
    if set(prop) != {"src/a.rs", "src/b.rs", "src/c.rs"} \
            or prop.get("src/c.rs") != gate_line:
        failures.append(
            "canary: refused propagation wrong: %r" % sorted(prop))
    prop_plain = _refused_gates(
        {"src/a.rs": gate_line}, {"src/a.rs", "src/b.rs"}, prop_decls)
    if set(prop_plain) != set():
        failures.append(
            "canary: plain-included descendant not struck: %r"
            % sorted(prop_plain))
    prop_direct = _refused_gates(
        {"src/a.rs": gate_line, "src/b.rs": gate_line}, {"src/a.rs"},
        {**prop_decls, "src/b.rs": [("src/c.rs", False, True)]})
    if set(prop_direct) != {"src/b.rs", "src/c.rs"}:
        failures.append(
            "canary: plain direct target not struck: %r"
            % sorted(prop_direct))
    # A struck descendant (also reached by a production-capable
    # edge) is excluded at the propagation step, not only at the
    # direct step, while its unstruck parent stays refused.
    prop_struck_child = _refused_gates(
        {"src/a.rs": gate_line}, {"src/plain.rs", "src/c.rs"}, prop_decls)
    if set(prop_struck_child) != {"src/a.rs", "src/b.rs"}:
        failures.append(
            "canary: struck propagated descendant not excluded: %r"
            % sorted(prop_struck_child))
    # Production-capable striking: a target is struck iff ANY
    # incoming inclusion edge is not effectively test-requiring.
    # An edge (src, tgt, decl_test_requiring) counts test-requiring
    # when its own gate is fixed/compound (True) or its source is
    # itself test-only (a seed, or every incoming edge of the source
    # effectively test-requiring). Dual inclusion through a
    # production-capable edge (ungated, feature-only, not(test),
    # cfg_attr, all(test) alone: decl flag False) strikes even when
    # another edge is a proven compound gate.
    struck_fn = globals().get("_production_capable_targets")
    if struck_fn is None:
        failures.append(
            "canary: production-capable strike helper missing")
    else:
        for edges, seeds, want_struck, what in [
                ([("src/p.rs", "src/f.rs", True)], set(), set(),
                 "compound only"),
                ([("src/p.rs", "src/f.rs", True), ("src/q.rs", "src/f.rs", False)],
                 set(), {"src/f.rs"}, "compound + not(test) dual"),
                ([("src/p.rs", "src/f.rs", True), ("src/q.rs", "src/f.rs", False)],
                 set(), {"src/f.rs"}, "compound + feature-only dual"),
                ([("src/p.rs", "src/f.rs", True), ("src/q.rs", "src/f.rs", False)],
                 set(), {"src/f.rs"}, "compound + ungated dual"),
                ([("src/p.rs", "src/f.rs", False)], set(), {"src/f.rs"},
                 "production-capable only"),
                ([("src/p.rs", "src/f.rs", True),
                  ("src/m.rs", "src/child.rs", False),
                  ("src/p.rs", "src/m.rs", True)],
                 set(), set(), "ordinary edge from compound-only source"),
                ([("tests/seed.rs", "src/child.rs", False)],
                 {"tests/seed.rs"}, set(), "ordinary edge from seed source"),
                ([("src/a.rs", "src/b.rs", False),
                  ("src/b.rs", "src/a.rs", False)],
                 set(), {"src/a.rs", "src/b.rs"}, "unseeded cycle"),
                ([("src/p.rs", "src/m.rs", True),
                  ("src/q.rs", "src/m.rs", False),
                  ("src/m.rs", "src/child.rs", False)],
                 set(), {"src/m.rs", "src/child.rs"},
                 "mixed incoming, ordinary child")]:
            if struck_fn(edges, seeds) != want_struck:
                failures.append(
                    "canary: struck targets wrong for %s: %r want %r"
                    % (what, sorted(struck_fn(edges, seeds)),
                       sorted(want_struck)))
        # Production crate roots are production inclusion sources
        # in their own right (Cargo compiles them independently of
        # every incoming edge): a compound-only root and its
        # ordinary descendants strike, a compound edge out of a
        # root propagates no production, and a dual-compiled seed
        # (reached by a production edge) strikes and propagates.
        for edges, seeds, prod, want_struck, what in [
                ([("src/main.rs", "src/lib.rs", True),
                  ("src/lib.rs", "src/child.rs", False)],
                 set(), {"src/main.rs", "src/lib.rs"},
                 {"src/main.rs", "src/lib.rs", "src/child.rs"},
                 "production roots strike compound-only root+child"),
                ([("src/main.rs", "src/lib.rs", True)],
                 set(), {"src/lib.rs"}, {"src/lib.rs"},
                 "production root itself struck"),
                ([("src/lib.rs", "src/f.rs", True)],
                 set(), {"src/lib.rs"}, {"src/lib.rs"},
                 "compound edge from prod root propagates nothing"),
                ([("src/lib.rs", "tests/seed.rs", False),
                  ("tests/seed.rs", "src/f.rs", False),
                  ("src/p.rs", "src/f.rs", True)],
                 {"tests/seed.rs"}, {"src/lib.rs"},
                 {"src/lib.rs", "tests/seed.rs", "src/f.rs"},
                 "dual-compiled seed struck and propagates"),
                ([("src/lib.rs", "src/child.rs", False)],
                 set(), {"src/lib.rs"},
                 {"src/lib.rs", "src/child.rs"},
                 "ordinary child of prod root struck")]:
            try:
                got_struck = struck_fn(edges, seeds, prod)
            except TypeError:
                failures.append(
                    "canary: production-root strike seam missing")
                break
            if got_struck != want_struck:
                failures.append(
                    "canary: struck targets wrong for %s: %r want %r"
                    % (what, sorted(got_struck), sorted(want_struck)))
    # End-to-end test-context core (the _compute_test_context seam
    # the live scan uses): synthetic file universes pin the
    # mod-decl -> edge-record -> struck -> refused wiring and the
    # seeds/production-roots arguments at that call site, which
    # helper-level pins above cannot reach.
    gate_x = '#[cfg(all(test, feature = "x"))]'
    for universe, seeds_arg, prod_arg, want_refused, what in [
            ({"src/main.rs": [gate_x, '#[path = "lib.rs"]',
                              "mod lib_copy;"],
              "src/lib.rs": ["mod child;"],
              "src/child.rs": ["pub fn child() {}"]},
             set(), {"src/main.rs", "src/lib.rs"}, {},
             "prod-root tree: compound into lib, ordinary child"),
            ({"src/main.rs": ["mod mid;"],
              "src/other.rs": [gate_x, '#[path = "mid.rs"]', "mod m;"],
              "src/mid.rs": []},
             set(), {"src/main.rs"}, {},
             "wiring dual: prod ordinary + compound into mid"),
            ({"tests/seed.rs": ["mod f;"],
              "src/prod.rs": [gate_x, '#[path = "../tests/f.rs"]',
                              "mod f;"],
              "tests/f.rs": []},
             {"tests/seed.rs"}, {"src/prod.rs"},
             {"tests/f.rs": gate_x},
             "seed source ordinary edge keeps compound proof"),
            ({"src/lib.rs": ['#[path = "../tests/seed.rs"]',
                             "mod seed;"],
              "tests/seed.rs": ["mod f;"],
              "src/other.rs": [gate_x, '#[path = "../tests/f.rs"]',
                               "mod f;"],
              "tests/f.rs": []},
             {"tests/seed.rs"}, {"src/lib.rs"}, {},
             "dual-compiled seed: prod edge into seed strikes f")]:
        try:
            _tf, _rg, got_refused = _compute_test_context(
                universe, seeds_arg, prod_arg)
        except TypeError:
            failures.append("canary: test-context core seam missing")
            break
        if got_refused != want_refused:
            failures.append(
                "canary: core refused gates wrong for %s: %r want %r"
                % (what, got_refused, want_refused))
    # Decl-gate classification seam: only a compound all(test, ..)
    # stack (and not a fixed edge) makes an inclusion test-requiring;
    # not(test), feature-only, cfg_attr and all(test) alone do not.
    gate_fn = globals().get("_decl_compound_gate")
    if gate_fn is None:
        failures.append("canary: decl compound-gate helper missing")
    else:
        for fake_lines, idx, want_gate, want_fixed, what in [
                (["#[cfg(not(test))]", "mod f;"], 1, False, False,
                 "cfg(not(test)) decl"),
                (["#[cfg(feature = \"x\")]", "mod f;"], 1, False, False,
                 "feature-only decl"),
                (["#[cfg_attr(not(test), allow(x))]", "mod f;"], 1, False,
                 False, "cfg_attr(not(test)) decl"),
                (["#[cfg(all(test))]", "mod f;"], 1, False, False,
                 "all(test) alone decl"),
                (["mod f;"], 0, False, False, "ungated decl"),
                (["#[cfg(all(test, feature = \"x\"))]", "mod f;"], 1, True,
                 False, "compound decl")]:
            got_gate = gate_fn(fake_lines, _strip_lines(fake_lines), idx)
            got_fixed = _fixed_edge(
                fake_lines, _strip_lines(fake_lines), idx, [])
            if (got_gate is not None) != want_gate or got_fixed != want_fixed:
                failures.append(
                    "canary: decl gate for %s classified gate=%r fixed=%s"
                    " want %s/%s" % (what, got_gate, got_fixed, want_gate,
                                     want_fixed))
    # Live inclusion pins: files reached only through exactly-gated
    # #[cfg(test)] module declarations are test context (the decl
    # resolves under the declaring file's stem directory), while a
    # file reached only through a compound cfg(all(test, ..))
    # declaration is production under the allowlist.
    for rel, ln, want_test, what in [
            ("src/attach/inventory/activation/privileged_tests.rs", 1,
             True, "activation privileged_tests via cfg(test) decl"),
            ("src/attach/inventory/capture/privileged_tests.rs", 1,
             True, "capture privileged_tests via cfg(test) decl"),
            ("src/attach/counter_banks/tests.rs", 1,
             True, "counter_banks tests via cfg(test) decl"),
            ("src/attach/inventory/activation/tests.rs", 1,
             True, "activation tests via cfg(test) decl"),
            ("src/attach/image_bank_proof.rs", 336,
             False, "image_bank_proof via cfg(all(test, ..)) decl"),
            ("src/semantic_capture/tests/custody_chain_tests/"
             "semantic_validation.rs", 134,
             True, "custody semantic_validation via inline-mod edge"),
            ("src/semantic_capture/tests/custody_chain_tests/"
             "owner_admission.rs", 1,
             True, "custody owner_admission via path edge")]:
        got_test = is_test_context(rel, ln, file_lines(rel))
        if got_test != want_test:
            failures.append(
                "canary: live inclusion %s (%s:%d) classified test=%s"
                " want %s" % (what, rel, ln, got_test, want_test))
    # A seed-directory file stays test even when a production file also
    # declares it (seeds are exempt from production inclusion winning),
    # and its own included child inherits test context through it.
    seed_files = {"src/prod.rs": [], "tests/dual.rs": [],
                  "tests/dual_child.rs": []}
    seed_decls = {"src/prod.rs": [("tests/dual.rs", False, True)],
                  "tests/dual.rs": [("tests/dual_child.rs", False, True)]}
    seed_closed = _close_test_files(
        seed_files, seed_decls, {"tests/dual.rs"})
    if "tests/dual.rs" not in seed_closed \
            or "tests/dual_child.rs" not in seed_closed:
        failures.append("canary: seed exemption from prod inclusion lost")
    # Fixed-edge decision (exact records): a #[test] line above a mod
    # declaration never makes it fixed; an exact #[cfg(test)] line or
    # sitting inside a proven region does.
    for fake_lines, idx, fake_regions, want_fixed in [
            (["#[test]", "mod thing;"], 1, [], False),
            (["#[cfg(test)]", "mod thing;"], 1, [], True),
            (["mod thing;"], 0, [(1, 3)], True),
            (["mod thing;"], 0, [], False)]:
        got_fixed = _fixed_edge(
            fake_lines, _strip_lines(fake_lines), idx, fake_regions)
        if got_fixed != want_fixed:
            failures.append(
                "canary: fixed edge for %r classified %s want %s"
                % (fake_lines, got_fixed, want_fixed))
    # Synthetic depth-2 inclusion graph, child keyed before its parent:
    # the closure must be order-independent, reach depth 2+, and let a
    # production inclusion win over a test inclusion of the same file.
    synth_files = {r: [] for r in [
        "src/deep/leaf.rs", "src/deep/child.rs", "src/deep/mid.rs",
        "src/root.rs", "src/prod.rs", "src/dual.rs"]}
    synth_decls = {
        "src/root.rs": [("src/deep/mid.rs", True, False),
                        ("src/dual.rs", True, False)],
        "src/deep/mid.rs": [("src/deep/child.rs", False, True)],
        "src/deep/child.rs": [("src/deep/leaf.rs", False, True)],
        "src/prod.rs": [("src/dual.rs", False, True)],
    }
    closed = _close_test_files(synth_files, synth_decls, set())
    closed_rev = _close_test_files(
        dict(reversed(list(synth_files.items()))),
        dict(reversed(list(synth_decls.items()))), set())
    if closed != closed_rev or "src/deep/child.rs" not in closed \
            or "src/deep/leaf.rs" not in closed \
            or "src/dual.rs" in closed or "src/root.rs" in closed:
        failures.append("canary: inclusion closure wrong on synthetic graph")
    # Long signatures: the span search must not truncate at a line cap.
    long_sig = (["fn wide("]
                + ["    a%d: u8," % i for i in range(20)]
                + ["    last: u8) {", "    let x = 1;", "}"])
    if {n: (s, e) for s, e, n in fn_spans(long_sig)}.get("wide") \
            != (1, len(long_sig)):
        failures.append("canary: long-signature fn span truncated")
    # An array length in a return type is not a declaration end: the
    # `;` in `[u8; 32]` sits inside []/<> and must not truncate the span.
    arr_sig = ["fn wide_arr(",
               "    x: u8) -> Result<(Vec<u8>, [u8; 32]), String> {",
               "    let y = 1;", "}"]
    if {n: (s, e) for s, e, n in fn_spans(arr_sig)}.get("wide_arr") \
            != (1, len(arr_sig)):
        failures.append("canary: array-return fn span truncated")
    long_test = (["#[test]", "fn long_test("]
                 + ["    a%d: u8," % i for i in range(20)]
                 + [") {", "    let x = 1;", "}"])
    if not _in_regions(_local_test_regions("src/x.rs", long_test),
                       len(long_test) - 1):
        failures.append("canary: long-signature #[test] fn body outside region")
    # C raw strings must not corrupt brace spans either.
    fake_cr = ["fn cr_staying() {", '    let s = cr#"" {{{ "#;',
               "    let x = 1;", "}", "fn cr_after() {",
               "    let y = 1;", "}"]
    if enclosing_item("src/x.rs", 3, fake_cr) != "cr_staying" or \
            enclosing_item("src/x.rs", 6, fake_cr) != "cr_after" or \
            {n: (s, e) for s, e, n in fn_spans(fake_cr)} != \
            {"cr_staying": (1, 4), "cr_after": (5, 7)}:
        failures.append("canary: cr-string braces corrupt item spans")
    # Retired-table coverage: every swapped old item must be visible
    # to at least one pattern family, or be a pinned
    # KNOWN_UNPATTERNED exception. A moved function with no regex is
    # otherwise invisible to the strict-equality green: the canary
    # probes each retired name with a canonical use line. The
    # exception set is exact in both directions, so adding a family
    # for an exception (or dropping a family) turns red until the
    # pin is updated in review.
    retired_names = []
    try:
        with open(RETIRED_TABLE, "rb") as handle:
            retired = tomllib.load(handle)
        if retired.get("schema") != "p11scope-retired-paths/1":
            raise ValueError("schema %r" % retired.get("schema"))
        retired_names = [p["old"].rsplit("::", 1)[1]
                         for p in retired["path"]]
    except (OSError, ValueError, KeyError, IndexError) as error:
        failures.append("canary: retired table unreadable: %s" % error)
    uncovered = []
    for name in retired_names:
        if name[0].isupper():
            probe = "let _retired_probe: %s = x;" % name
        else:
            probe = "let _retired_probe = %s(x)?;" % name
        if not hits_for_line(
                probe, "crates/manifest/src/identity.rs"):
            uncovered.append(name)
    if set(uncovered) != KNOWN_UNPATTERNED:
        failures.append(
            "canary: retired items without a pattern family: %r "
            "(want exactly %r)"
            % (sorted(uncovered), sorted(KNOWN_UNPATTERNED)))
    for failure in failures:
        print("SELF-TEST FAIL: %s" % failure)
    if not failures:
        print("self-test: %d canary hits, %d canary misses, donor-def teeth ok, "
              "crate-def teeth ok, scope ok"
              % (len(CANARY_HITS), len(CANARY_MISSES)))
    return not failures


# --- donor-def item rule + prod/test context --------------------------------
# A [donor-def] row must sit inside one of these ported items for its file.
# Anything else is a staying mechanism mislabelled as ported (the inventory
# feeds the ownership split, so the label is load-bearing). The mixed
# manifest donor is modelled per item like every other donor file: its
# ported set is only what the crate actually exports (open/read/hex/
# ProbeBudget core); `identify`, the `inspect_file*` composition and the
# self-mapping helpers stay with their real owners. Adding a row demands
# adding its item here, in review.
PORTED_DONOR_ITEMS = {
    "crates/manifest/src/identity.rs": {
        "OpenObjectError", "open_object", "open_object_errno",
        "open_regular", "open_regular_errno", "read_object_bytes",
        "read_object_bytes_with", "read_object_bytes_with_digest",
        "read_object_bytes_with_inner", "eof_at", "hex", "ProbeBudget",
        "UnboundedProbeBudget",
    },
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

# A [crate-def] row must sit inside one of the switched crate's own
# implementation items for its file: the canonical post-swap home of
# the family. `use` lines, test items and doc prose carry `import`,
# the test tokens or `comment` instead. Adding a row demands adding
# its item here, in review — same rule as the donor map above.
CRATE_DEF_ITEMS = {
    "crates/shared/scopekit-heldfile/src/open.rs": {
        "open_object", "open_regular", "reopen_pinned",
    },
    "crates/shared/scopekit-heldfile/src/read.rs": {
        "read_object_bytes", "read_object_bytes_with",
        "read_object_bytes_with_digest", "read_object_bytes_with_inner",
        "eof_at",
    },
    "crates/shared/scopekit-heldfile/src/hash.rs": {"hex"},
    # budget.rs and lib.rs surface the family only through `use`
    # lines (token `import`): they hold no `crate-def` rows, so any
    # such row there is refused.
    "crates/shared/scopekit-heldfile/src/budget.rs": set(),
    "crates/shared/scopekit-heldfile/src/rooted.rs": {
        "path_needs_absolute_no_traversal", "is_resolution_errno",
        "host_fallback_allowed", "fallback_allowed",
        "TRANSIENT_PROBE_RETRIES", "is_transient_probe_error",
        "retry_transient_open", "pin_rooted_regular",
        "open_host_regular",
    },
    "crates/shared/scopekit-heldfile/src/lib.rs": set(),
}

# Disposition tokens restricted to one context (CALLERS.md legend marks):
PROD_ONLY_TOKENS = {"port-caller", "different-shape", "adopt", "donor-def",
                    "crate-def", "compound-gated"}
TEST_ONLY_TOKENS = {"test-caller", "test-only", "donor-test", "test-name"}

FN_RE = re.compile(r"\bfn\s+([A-Za-z_][A-Za-z0-9_]*)")
TOP_ITEM_RE = re.compile(
    r"^\s*(?:pub(?:\([^)]*\))?\s+)?(?:const|static|struct|enum|trait|type|union)\s+([A-Za-z_][A-Za-z0-9_]*)"
)


def _strip_lines(lines):
    """Blank strings (incl. raw), char literals, line and (nested) block
    comments, carrying state across lines so braces inside them never
    corrupt item spans. Lifetimes pass through."""
    out_lines = []
    in_str = False
    raw_hashes = None  # None, or number of '#' terminating a raw string
    block_depth = 0
    for line in lines:
        out = []
        i = 0
        while i < len(line):
            c = line[i]
            if block_depth:
                if c == "/" and i + 1 < len(line) and line[i + 1] == "*":
                    block_depth += 1
                    i += 2
                    continue
                if c == "*" and i + 1 < len(line) and line[i + 1] == "/":
                    block_depth -= 1
                    i += 2
                    continue
                i += 1
                continue
            if raw_hashes is not None:
                if c == '"' and line[i + 1:i + 1 + raw_hashes] == "#" * raw_hashes:
                    i += 1 + raw_hashes
                    raw_hashes = None
                else:
                    i += 1
                continue
            if in_str:
                if c == "\\":
                    i += 2
                    continue
                if c == '"':
                    in_str = False
                i += 1
                continue
            # raw / byte-raw / C-raw string opener?
            raw_prefix = 0
            if c == "r":
                raw_prefix = 1
            elif c in ("b", "c") and i + 1 < len(line) and line[i + 1] == "r":
                raw_prefix = 2
            raw_at = None
            if raw_prefix:
                j = i + raw_prefix
                k = j
                while k < len(line) and line[k] == "#":
                    k += 1
                if k < len(line) and line[k] == '"' and (
                        i == 0 or not (line[i - 1].isalnum() or line[i - 1] == "_")):
                    raw_at = k - j
            if raw_at is not None:
                raw_hashes = raw_at
                i += raw_prefix + raw_at + 1
                out.append('""')
                continue
            if c == '"':
                in_str = True
                out.append('"')
            elif c == "/" and i + 1 < len(line) and line[i + 1] == "/":
                break
            elif c == "/" and i + 1 < len(line) and line[i + 1] == "*":
                block_depth = 1
                i += 2
                continue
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
        out_lines.append("".join(out))
    return out_lines


def _depths(stripped):
    depth = [0]
    for code in stripped:
        depth.append(depth[-1] + code.count("{") - code.count("}"))
    return depth


def _span_from(stripped, depth, start):
    """(start_line, end_line) 1-indexed brace span opening at/after the
    0-indexed `start` line; a `;` first (declaration) gives a single line.
    The end is the first line whose closing depth returns to the opening
    line's base depth, so a balanced single-line body ends on its own line
    instead of swallowing following blocks."""
    brace = None
    # A `;` or `{` inside the signature's own (), [] or <> (array
    # lengths such as `[u8; 32]` in a return type) neither ends the
    # declaration nor opens the body; only a brace or semicolon at
    # zero bracket depth counts. Strings/comments are already
    # stripped, so a plain character scan is sound here.
    paren = bracket = angle = 0
    for j in range(start, len(stripped)):
        found = None
        for ch in stripped[j]:
            if ch in "([{<":
                if ch == "{" and paren == bracket == angle == 0:
                    found = "brace"
                    break
                if ch == "(":
                    paren += 1
                elif ch == "[":
                    bracket += 1
                elif ch == "<":
                    angle += 1
            elif ch in ")]}>":
                if ch == ")":
                    paren = max(0, paren - 1)
                elif ch == "]":
                    bracket = max(0, bracket - 1)
                elif ch == ">":
                    angle = max(0, angle - 1)
            elif ch == ";" and paren == bracket == angle == 0:
                return (start + 1, start + 1)
        if found == "brace":
            brace = j
            break
    if brace is None:
        return (start + 1, start + 1)
    base = depth[brace]
    e = brace
    while e < len(stripped) and depth[e + 1] != base:
        e += 1
    return (start + 1, e + 1)


MOD_RE = re.compile(r"^\s*(?:pub(?:\([^)]*\))?\s+)?mod\s+([A-Za-z_][A-Za-z0-9_]*)")
IMPL_RE = re.compile(r"^\s*(?:pub(?:\([^)]*\))?\s+)?unsafe\s+impl\b|^\s*(?:pub(?:\([^)]*\))?\s+)?impl\b")


def _impl_name(code):
    """Item name for an impl header line: the implemented trait for
    `impl Trait for Type`, the type for an inherent impl."""
    s = code.strip()
    if s.startswith("pub"):
        s = s[3:].strip()
        if s.startswith("("):
            s = s[s.find(")") + 1:].strip()
    if s.startswith("unsafe"):
        s = s[6:].strip()
    if not s.startswith("impl"):
        return None
    s = s[4:].strip()
    if s.startswith("<"):  # skip impl generics
        depth = 0
        for k, ch in enumerate(s):
            if ch == "<":
                depth += 1
            elif ch == ">":
                depth -= 1
                if depth == 0:
                    s = s[k + 1:].strip()
                    break
    m = re.match(r"([A-Za-z_][A-Za-z0-9_]*(?:::[A-Za-z_][A-Za-z0-9_]*)*)", s)
    if not m:
        return None
    return m.group(1).split("::")[-1]


def item_spans(lines):
    """(start, end, name, prio) per item (fn/mod/type/impl), by brace
    matching on stripped code. Lower prio wins ties (fn over container)."""
    stripped = _strip_lines(lines)
    depth = _depths(stripped)
    spans = []
    for idx, code in enumerate(stripped):
        for m in FN_RE.finditer(code):
            s, e = _span_from(stripped, depth, idx)
            spans.append((s, e, m.group(1), 0))
        m = MOD_RE.match(code)
        if m:
            s, e = _span_from(stripped, depth, idx)
            spans.append((s, e, m.group(1), 2))
        m = TOP_ITEM_RE.match(code)
        if m:
            s, e = _span_from(stripped, depth, idx)
            spans.append((s, e, m.group(1), 1))
        if IMPL_RE.search(code):
            name = _impl_name(code)
            if name:
                s, e = _span_from(stripped, depth, idx)
                spans.append((s, e, name, 1))
    return spans


def fn_spans(lines):
    """(start, end, name) per fn (kept for the test-region detector)."""
    return [(s, e, n) for s, e, n, p in item_spans(lines) if p == 0]


_ITEM_SPANS_CACHE = {}


def _cached_item_spans(lines):
    key = id(lines)
    hit = _ITEM_SPANS_CACHE.get(key)
    if hit is not None and hit[0] is lines:
        return hit[1]
    spans = item_spans(lines)
    _ITEM_SPANS_CACHE[key] = (lines, spans)
    return spans


def enclosing_item(rel, lineno, lines):
    candidates = [s for s in _cached_item_spans(lines) if s[0] <= lineno <= s[1]]
    if candidates:
        # innermost span wins (same-name twins: the narrowest span)
        return min(candidates, key=lambda s: (s[1] - s[0], s[3]))[2]
    top = TOP_ITEM_RE.match(lines[lineno - 1]) if 1 <= lineno <= len(lines) else None
    return top.group(1) if top else None


def donor_def_violation(rel, lineno, lines):
    """None iff a [donor-def] row at rel:lineno names a ported item for
    its file. Otherwise the offending item name, or '<unresolved>' when
    no enclosing item could be resolved — a refusal, never acceptance."""
    allowed = PORTED_DONOR_ITEMS.get(rel, set())
    item = enclosing_item(rel, lineno, lines)
    if item is not None and item in allowed:
        return None
    return item if item is not None else "<unresolved>"


def crate_def_violation(rel, lineno, lines):
    """None iff a [crate-def] row at rel:lineno names a switched-crate
    implementation item for its file. Otherwise the offending item
    name, or '<unresolved>' when no enclosing item could be resolved
    (top-level `use` lines, doc prose outside items) — a refusal,
    never acceptance."""
    allowed = CRATE_DEF_ITEMS.get(rel, set())
    item = enclosing_item(rel, lineno, lines)
    if item is not None and item in allowed:
        return None
    return item if item is not None else "<unresolved>"


# --- prod/test context --------------------------------------------------------
MOD_DECL_RE = re.compile(r"^\s*(?:pub(?:\([^)]*\))?\s+)?mod\s+([A-Za-z_][A-Za-z0-9_]*)\s*;")
PATH_ATTR_RE = re.compile(r'#\[path\s*=\s*"([^"]+)"\]')
CFG_TEST_LINE = "#[cfg(test)]"
TEST_LINE = "#[test]"
# Any cfg/cfg_attr attribute line, allowing legal whitespace
# (`#[cfg (not(test))]`, `#[ cfg_attr(...)]`).
CFG_LINE_RE = re.compile(r"^#\[\s*cfg(_attr)?\s*\(")


_CFG_COMPOUND_TEST_RES = (
    re.compile(r"^#\[\s*cfg\s*\(\s*all\s*\(\s*test\s*,\s*[^,\s)]"),
    re.compile(r"^#\[\s*cfg\s*\(\s*all\s*\(\s*[^(),\s][^()]*,\s*test\s*[,)]"),
)


def _cfg_compound_requires_test(code):
    """True iff the stripped cfg attribute line is a COMPOUND gate
    requiring `test`: an anchored #[cfg(all(..))] with `test` as a
    top-level conjunct plus at least one non-empty other conjunct
    (a trailing comma alone is not a conjunct). Exact #[cfg(test)]
    and all(test) alone are plain gates, not compound refusals, and
    never prove compound-gated; any(test, ..), not(..), cfg_attr,
    feature-only and second-on-line shapes refuse."""
    return any(r.search(code) for r in _CFG_COMPOUND_TEST_RES)


def _in_regions(regions, lineno):
    return any(s <= lineno <= e for s, e in regions)


def _attr_stack(lines, stripped, idx):
    """(stripped, raw) attribute lines directly above 0-indexed line
    `idx`, closest first. The walk runs on stripped lines (strings
    and comments blanked), so cfg/path text carried inside another
    attribute's string or a trailing comment is never collected;
    blank/comment lines are skipped and the first code line stops
    the walk, so an attribute can never be borrowed from a previous
    item. There is no lookback bound: the walk ends at the first
    code line however far above it sits, matching how outer
    attributes apply. Only lines strictly above the item count: a
    same-line attribute prefix grants nothing."""
    out = []
    j = idx - 1
    while j >= 0:
        s = stripped[j].strip()
        if s.startswith("#["):
            out.append((s, lines[j].strip()))
        elif s == "":
            pass
        else:
            break
        j -= 1
    return out


def _gate_kind(lines, stripped, idx, allow_test_attr):
    """Allowlist verdict for the item at 0-indexed `idx`: "cfg-test"
    when the attribute stack above it contains a line that is
    exactly #[cfg(test)], else "test-attr" when `allow_test_attr`
    and a line is exactly #[test], else None (production). Any other
    cfg/cfg_attr line in the stack (compound, negated, vacuous,
    comma, unparseable or contradictory predicates) vetoes the
    grant: only the exact proven shapes count, everything else is
    production, fail-closed."""
    stack = [s for s, _raw in _attr_stack(lines, stripped, idx)]
    if any(CFG_LINE_RE.match(a) and a != CFG_TEST_LINE for a in stack):
        return None
    if CFG_TEST_LINE in stack:
        return "cfg-test"
    if allow_test_attr and TEST_LINE in stack:
        return "test-attr"
    return None


def _is_test_gated(lines, stripped, idx, allow_test_attr=False):
    return _gate_kind(lines, stripped, idx, allow_test_attr) is not None


def _fixed_edge(lines, stripped, idx, file_regions):
    """A mod declaration at `idx` is a fixed test edge only via an
    exact #[cfg(test)] line above it (#[test] never counts for a
    declaration) or by sitting inside a proven local test region."""
    return _is_test_gated(lines, stripped, idx, False) \
        or _in_regions(file_regions, idx + 1)


def _decl_compound_gate(lines, stripped, idx):
    """The raw compound cfg line in the attribute stack above the
    declaration at `idx`, or None. Only an anchored compound
    #[cfg(all(test, ..))] line counts; not(test), feature-only,
    cfg_attr, any(..) and all(test) alone return None."""
    for s, raw in _attr_stack(lines, stripped, idx):
        if _cfg_compound_requires_test(s):
            return raw
    return None


def _path_attr_value(lines, stripped, idx):
    """The #[path = "..."] value above 0-indexed `idx`, or None. Only
    a stripped line starting #[path counts, so path text inside a
    doc string or comment never redirects resolution."""
    for s, raw in _attr_stack(lines, stripped, idx):
        if s.startswith("#[path"):
            m = PATH_ATTR_RE.search(raw)
            if m:
                return m.group(1)
    return None


_CRATE_ROOT_FILES = {"lib.rs", "main.rs", "mod.rs", "build.rs"}
_CRATE_ROOT_DIRS = {"tests", "examples", "benches", "bin"}


def _is_crate_root_with(rel, package_roots, explicit_files):
    """Crate-root verdict for `rel` against proven seed sets: a
    lib/main/mod/build file, or any explicit manifest target file
    ([[test]]/[[bin]]/[[example]]/[[bench]] `path`, an explicit
    [lib] `path`, a string [package] build path, or a [[test]]
    name default proven in `explicit_files`) — checked before the
    directory arms, since Cargo invokes such a file as a crate
    root wherever it lives — or an immediate file Cargo discovers
    as a target root of a proven package: tests/*.rs seeds (same
    predicate as _path_is_test_seed), examples/benches/*.rs at a
    package root, or src/bin/*.rs of a package root. An immediate
    file of any other tests/examples/benches/bin directory (src/
    module trees above all) is an ordinary file module."""
    parts = rel.split("/")
    if parts[-1] in _CRATE_ROOT_FILES:
        return True
    if rel in explicit_files:
        return True
    if len(parts) < 2 or not parts[-1].endswith(".rs"):
        return False
    if parts[-2] not in _CRATE_ROOT_DIRS:
        return False
    if parts[-2] == "tests":
        return _path_is_test_seed(rel, package_roots, explicit_files)
    if parts[-2] in ("examples", "benches"):
        return "/".join(parts[:-2]) in package_roots
    return len(parts) >= 3 and parts[-3] == "src" \
        and "/".join(parts[:-3]) in package_roots


def _is_crate_root(rel):
    """True when `rel` is a crate root for module resolution (see
    `_is_crate_root_with`), proven from the live manifests:
    explicit [[test]] files plus explicit target `path` files of
    every target kind. Children of a crate root resolve beside
    it; children of any other file module resolve only under
    that file's stem directory — Rust has no sibling fallback."""
    roots, explicit_tests = _cargo_test_seed_sets()
    return _is_crate_root_with(
        rel, roots, explicit_tests | _cargo_explicit_target_roots())


def _mod_candidates(rel, name, inline=()):
    """Rust module-file candidates for `mod name;` in `rel`,
    optionally inside inline modules `inline` (outermost first):
    the base directory is the file's own directory for a crate
    root, else its stem directory, extended by each inline module
    component. Exactly two candidates: <base>/name.rs and
    <base>/name/mod.rs."""
    parent = rel.rsplit("/", 1)[0] if "/" in rel else ""
    stem = rel.rsplit("/", 1)[-1].rsplit(".", 1)[0]

    def join(*parts):
        return "/".join(p for p in parts if p)

    base = parent if _is_crate_root(rel) else join(parent, stem)
    if inline:
        base = join(base, *inline)
    return (join(base, name + ".rs"), join(base, name, "mod.rs"))


def _inline_module_stack(lines, lineno):
    """Inline `mod name { ... }` components enclosing the 1-indexed
    `lineno`, outermost first. A file declaration (`mod name;`) has
    a single-line span and never encloses anything."""
    spans = [(s, e, n) for s, e, n, p in _cached_item_spans(lines)
             if p == 2 and s < lineno <= e]
    spans.sort(key=lambda t: (t[0], -t[1]))
    return tuple(n for _s, _e, n in spans)



def _local_test_regions(rel, lines, stripped=None):
    """Test regions provable from this file alone under the
    allowlist: modules gated by an exact #[cfg(test)] line (their
    bodies are regions; a module merely named `tests` is not), fns
    gated by exactly #[cfg(test)] or #[test], and struct/impl/
    enum/trait/union items gated by exactly #[cfg(test)]. Other
    item kinds (use/const/static/type/fields) never open a region:
    unparsed-by-the-model items are production."""
    if stripped is None:
        stripped = _strip_lines(lines)
    depth = _depths(stripped)
    regions = []
    for idx, code in enumerate(stripped):
        m = re.search(r"\bmod\s+([A-Za-z_][A-Za-z0-9_]*)\s*\{", code)
        if m and _is_test_gated(lines, stripped, idx, False):
            regions.append(_span_from(stripped, depth, idx))
    for idx, code in enumerate(stripped):
        for m in FN_RE.finditer(code):
            if _is_test_gated(lines, stripped, idx, True):
                regions.append(_span_from(stripped, depth, idx))
    for idx, code in enumerate(stripped):
        mm = re.match(r"\s*(?:pub(?:\([^)]*\))?\s+)?"
                      r"(?:unsafe\s+)?(struct|impl|enum|trait|union)\b", code)
        if mm and _is_test_gated(lines, stripped, idx, False):
            regions.append(_span_from(stripped, depth, idx))
    return regions


_CARGO_TEST_SEEDS = None
_CARGO_EXPLICIT_ROOTS = None


def _manifest_dir_skipped(pkg_dir):
    """True when manifests under pkg_dir seed nothing: a target/
    build segment anywhere in the path, or an excluded prefix
    (switched crates rejoin through SCAN_INCLUDE_PREFIXES)."""
    if "target" in pkg_dir.split("/"):
        return True
    return _path_excluded("%s/" % pkg_dir)


def _parse_manifest(text):
    """The manifest document via a real TOML parser (tomllib), or
    None when the text is not valid TOML. String content (including
    multiline strings) is never read as syntax, so a `[[test]]`
    shape inside a description seeds nothing."""
    try:
        doc = tomllib.loads(text)
    except tomllib.TOMLDecodeError:
        return None
    return doc if isinstance(doc, dict) else None


def _manifest_targets(text, pkg_dir, present=()):
    """Typed Cargo target table for one manifest text in pkg_dir,
    parsed with tomllib (invalid TOML yields the empty table).
    Keys: package_root (a string [package] name without
    autotests=false), lib (an explicit [lib] `path`, else the
    src/lib.rs default when a [lib] table is present, else the
    autolib-discovered src/lib.rs when present in `present`),
    bins (named [[bin]] entries resolved by `path` or the
    src/bin/<name>.rs default, plus autobins-discovered
    src/main.rs / src/bin/*.rs / src/bin/*/main.rs present
    files), build (a string [package] build path, else
    build = true/absent build.rs when present, else None),
    test_seeds (named [[test]] entries resolved by `path` or
    the tests/<name>.rs default, with the tests/<name>/main.rs
    fallback when only it is present), and explicit_paths
    (named array-target `path` entries plus any explicit
    [lib] path and any string [package] build path). Cargo
    requires a target `name` for every array target kind
    ([lib] alone may omit it), so name-less entries target
    nothing here, exactly as Cargo rejects them. With no
    present set, defaults resolve to their canonical paths.
    Examples and benches appear only in explicit_paths: they
    are never production roots and never test seeds."""
    empty = {"package_root": False, "lib": None, "bins": set(),
             "build": None, "test_seeds": set(), "explicit_paths": set()}
    doc = _parse_manifest(text)
    if doc is None:
        return empty
    present = set(present)

    def j(p):
        return posix_norm(("%s/%s" % (pkg_dir, p)) if pkg_dir else p)

    def named(kind):
        entries = doc.get(kind)
        if not isinstance(entries, list):
            return []
        return [e for e in entries if isinstance(e, dict)
                and isinstance(e.get("name"), str) and e["name"]]

    pkg = doc.get("package")
    if not isinstance(pkg, dict):
        pkg = {}
    is_pkg = isinstance(pkg.get("name"), str)
    out = dict(empty)
    out["package_root"] = is_pkg and pkg.get("autotests") is not False
    explicit = set()
    for kind in ("test", "bin", "example", "bench"):
        for entry in named(kind):
            if isinstance(entry.get("path"), str) and entry["path"]:
                explicit.add(j(entry["path"]))
    lib = None
    lib_doc = doc.get("lib")
    if isinstance(lib_doc, dict):
        if isinstance(lib_doc.get("path"), str) and lib_doc["path"]:
            lib = j(lib_doc["path"])
            explicit.add(lib)
        else:
            lib = j("src/lib.rs")
    elif is_pkg and pkg.get("autolib") is not False:
        cand = j("src/lib.rs")
        if cand in present:
            lib = cand
    out["lib"] = lib
    bins = set()
    for entry in named("bin"):
        if isinstance(entry.get("path"), str) and entry["path"]:
            bins.add(j(entry["path"]))
        else:
            cand = j("src/bin/%s.rs" % entry["name"])
            alt = j("src/bin/%s/main.rs" % entry["name"])
            bins.add(alt if cand not in present and alt in present
                     else cand)
    if is_pkg and pkg.get("autobins") is not False:
        main_rs = j("src/main.rs")
        if main_rs in present:
            bins.add(main_rs)
        prefix = ("%s/src/bin/" % pkg_dir) if pkg_dir else "src/bin/"
        for rel in present:
            if not rel.startswith(prefix):
                continue
            rest = rel[len(prefix):]
            if "/" not in rest and rest.endswith(".rs"):
                bins.add(rel)
            elif rest.count("/") == 1 and rest.endswith("/main.rs"):
                bins.add(rel)
    out["bins"] = bins
    build = None
    build_val = pkg.get("build")
    if isinstance(build_val, str) and build_val:
        build = j(build_val)
        explicit.add(build)
    elif build_val is True or build_val is None:
        cand = j("build.rs")
        if cand in present:
            build = cand
    out["build"] = build
    seeds = set()
    for entry in named("test"):
        if isinstance(entry.get("path"), str) and entry["path"]:
            seeds.add(j(entry["path"]))
        else:
            cand = j("tests/%s.rs" % entry["name"])
            alt = j("tests/%s/main.rs" % entry["name"])
            seeds.add(alt if cand not in present and alt in present
                      else cand)
    out["test_seeds"] = seeds
    out["explicit_paths"] = explicit
    return out


def _manifest_test_seeds(text, pkg_dir):
    """(is_package_root, explicit_test_files) for one manifest text
    in pkg_dir, parsed with tomllib (see `_manifest_targets`): a
    package root needs a string `name` in [package] without
    `autotests = false` there; each named [[test]] entry seeds
    its `path` when present, else its name default
    tests/<name>.rs. Name-less entries seed nothing (Cargo
    rejects them). Invalid TOML seeds nothing (fail-closed
    toward production)."""
    targets = _manifest_targets(text, pkg_dir)
    return (targets["package_root"], targets["test_seeds"])


def _manifest_explicit_target_paths(text, pkg_dir):
    """Explicit target `path` files for named
    [[test]]/[[bin]]/[[example]]/[[bench]] entries, an explicit
    [lib] `path`, and a string [package] build path, in one
    manifest text (parsed with tomllib; invalid TOML yields
    nothing; see `_manifest_targets`). Name-less and name-only
    entries yield nothing: their defaults are the package
    target-directory arms. Every returned file is a
    Cargo-invoked crate root wherever it lives."""
    return _manifest_targets(text, pkg_dir)["explicit_paths"]


def _iter_manifest_texts():
    """(pkg_dir, text) per readable manifest in the scanned trees;
    manifests in skipped dirs and unreadable manifests are omitted."""
    manifests = [ROOT / "Cargo.toml"]
    for tree in TREES:
        manifests.extend(sorted((ROOT / tree).rglob("Cargo.toml")))
    for manifest in manifests:
        rel_dir = manifest.parent.relative_to(ROOT).as_posix()
        pkg_dir = "" if rel_dir == "." else rel_dir
        if _manifest_dir_skipped(pkg_dir):
            continue
        try:
            text = manifest.read_text(encoding="utf-8", errors="strict")
        except (OSError, UnicodeError):
            continue
        yield pkg_dir, text


def _cargo_test_seed_sets():
    """(package_roots, explicit_test_files) proven from the Cargo
    manifests in the scanned trees: a package root is a directory
    whose Cargo.toml declares [package] without `autotests = false`
    (its `tests/` tree then holds integration-test targets), and an
    explicit named `[[test]]` target with a `path` (a `name`
    alone defaults to tests/<name>.rs) is a seed wherever
    it lives. Manifests are parsed with tomllib, so string content
    never seeds. A `tests` component under src/ is an ordinary
    module tree and proves nothing on its own. Computed once."""
    global _CARGO_TEST_SEEDS
    if _CARGO_TEST_SEEDS is not None:
        return _CARGO_TEST_SEEDS
    roots = set()
    explicit = set()
    for pkg_dir, text in _iter_manifest_texts():
        is_root, found = _manifest_test_seeds(text, pkg_dir)
        explicit |= found
        if is_root:
            roots.add(pkg_dir)
    _CARGO_TEST_SEEDS = (roots, explicit)
    return _CARGO_TEST_SEEDS


def _cargo_explicit_target_roots():
    """Explicit target `path` files of every target kind proven
    from the live manifests (see `_manifest_explicit_target_paths`,
    including [lib] paths and string [package] build paths):
    Cargo invokes each as a crate root. Computed once."""
    global _CARGO_EXPLICIT_ROOTS
    if _CARGO_EXPLICIT_ROOTS is not None:
        return _CARGO_EXPLICIT_ROOTS
    roots = set()
    for pkg_dir, text in _iter_manifest_texts():
        roots |= _manifest_explicit_target_paths(text, pkg_dir)
    _CARGO_EXPLICIT_ROOTS = roots
    return _CARGO_EXPLICIT_ROOTS


def _cargo_production_roots(present):
    """Production crate roots proven from the live manifests
    against the scanned-file set `present`: every lib, bin and
    build-script target (explicit or Cargo-discovered) present
    in the scanned trees (see `_manifest_targets`). Examples,
    benches and tests are never production roots: Cargo compiles
    them only as dev targets, never as shipped production code,
    so they seed no production reachability. Filtered to
    `present` so phantom defaults name no scanned file."""
    present = set(present)
    roots = set()
    for pkg_dir, text in _iter_manifest_texts():
        targets = _manifest_targets(text, pkg_dir, present)
        if targets["lib"] is not None:
            roots.add(targets["lib"])
        roots |= targets["bins"]
        if targets["build"] is not None:
            roots.add(targets["build"])
    return roots & present


def _path_is_test_seed(rel, package_roots, explicit_files=()):
    """Cargo integration-test target-root seed, proven from a
    manifest: `rel` is an explicit [[test]] target file, or an
    immediate file of the tests/ directory of a package root (a
    directory holding a [package] Cargo.toml without
    autotests=false) — Cargo auto-discovers exactly those files as
    test-target crate roots. Deeper files under tests/ (helpers,
    fixtures) are not targets and are test only via a proven
    inclusion edge from a target. Any other `tests` path component
    — under src/ above all — proves nothing; filename shapes
    (tests.rs, *_tests.rs) are not seeds either."""
    if rel in explicit_files:
        return True
    parts = rel.split("/")
    return len(parts) >= 2 and parts[-2] == "tests" \
        and "/".join(parts[:-2]) in package_roots


def _close_test_files(all_files, decls, seeds):
    """Least fixpoint of the inclusion graph, independent of iteration
    order. A file is test iff it is a seed, or reached by a fixed-test
    edge or a parent-dependent edge from a test file, and not also
    reached by a parent-dependent edge from a production file (any
    production inclusion wins; seeds are exempt). Each round recomputes
    the production set from the current test set and then the test set
    from it; the operator is monotone, so iterating from the seeds
    reaches the least fixpoint in at most len(all_files) rounds and a
    depth-2 chain converges however the declarations are ordered."""
    seeds = set(seeds)
    test_files = set(seeds)
    while True:
        prod_included = set()
        stack = []
        for rel in all_files:
            if rel in test_files:
                continue
            for tgt, _fixed, parent_dep in decls.get(rel, ()):
                if parent_dep and tgt not in prod_included and tgt not in seeds:
                    prod_included.add(tgt)
                    stack.append(tgt)
        while stack:
            src = stack.pop()
            for tgt, _fixed, parent_dep in decls.get(src, ()):
                if parent_dep and tgt not in prod_included and tgt not in seeds:
                    prod_included.add(tgt)
                    stack.append(tgt)
        new_test = set(seeds)
        for rel in all_files:
            for tgt, fixed, parent_dep in decls.get(rel, ()):
                if tgt in prod_included:
                    continue
                if fixed or (parent_dep and rel in test_files):
                    new_test.add(tgt)
        if new_test == test_files:
            return test_files
        test_files = new_test


def _production_capable_targets(edges, seeds, prod_roots=()):
    """Targets struck by a production-capable inclusion.

    `edges` is (source, target, decl_test_requiring) per inclusion:
    decl_test_requiring is True only for a fixed exact-test edge or
    a compound all(test, ..) edge. `prod_roots` are the production
    crate roots (see `_cargo_production_roots`): Cargo compiles
    each independently of every incoming edge, so each is a
    production inclusion source in its own right.

    Inverse rule: an edge is *effectively* test-requiring when its
    own gate requires test or its source is itself test-only: a
    seed file, or a file whose every incoming edge is effectively
    test-requiring (least fixpoint from the seeds; a file with no
    incoming edge is never test-only). Every other edge (ungated,
    feature-only, not(test), cfg_attr, any(..), all(test) alone,
    malformed) is production-capable, and a target with any such
    incoming edge is struck: compound proof requires ALL
    inclusion edges reaching the file to be effectively
    test-requiring.

    Forward rule (unioned in): production reachability seeded
    from `prod_roots` and propagated through every
    non-test-requiring edge. A production-reachable file is
    struck regardless of its incoming edges — a crate root itself
    (however test-gated the edge into it), its ordinary
    descendants, and a dual-compiled test seed a production file
    also reaches (seed status exempts nothing once production
    reaches the seed) are all production-compiled code."""
    incoming = {}
    outgoing = {}
    for src, tgt, req in edges:
        incoming.setdefault(tgt, []).append((src, req))
        outgoing.setdefault(src, []).append((tgt, req))
    test_only = set(seeds)
    changed = True
    while changed:
        changed = False
        for tgt, inc in incoming.items():
            if tgt not in test_only and inc and all(
                    req or src in test_only for src, req in inc):
                test_only.add(tgt)
                changed = True
    struck = {tgt for tgt, inc in incoming.items()
              if any(not req and src not in test_only
                     for src, req in inc)}
    prod_reachable = set(prod_roots)
    stack = list(prod_reachable)
    while stack:
        src = stack.pop()
        for tgt, req in outgoing.get(src, ()):
            if not req and tgt not in prod_reachable:
                prod_reachable.add(tgt)
                stack.append(tgt)
    return struck | prod_reachable


def _refused_gates(compound_gates, struck_targets, decls):
    """Refused edges from compound-gated inclusions: each direct
    compound target (struck when also reached by a
    production-capable inclusion) plus its parent-dependent
    descendants, transitively, except any struck file and except
    fixed-test edges (parent_dep False, which propagate test
    context, not a refusal). Recorded so a [compound-gated] row
    must name a proven refusal of this shape (or an enclosing
    compound cfg in its own file)."""
    refused = {f: g for f, g in compound_gates.items()
               if f not in struck_targets}
    stack = list(refused)
    while stack:
        src = stack.pop()
        for tgt, _fixed, parent_dep in decls.get(src, ()):
            if parent_dep and tgt not in refused \
                    and tgt not in struck_targets:
                refused[tgt] = refused[src]
                stack.append(tgt)
    return refused


_TEST_CONTEXT = None  # (test_files, regions_by_rel, refused_gates), computed once


def _test_context_core(all_lines, seeds, prod_roots):
    """(test_files, regions, refused_gates) for one file universe:
    the pure core `_compute_test_context` gathers the live inputs
    for (all scanned lines, test seeds, production roots) and the
    self-test drives with synthetic universes, so the
    mod-decl -> edge-record -> struck -> refused wiring and the
    seeds/prod_roots arguments are pinned end to end, not only at
    helper level."""
    stripped_all = {r: _strip_lines(ls) for r, ls in all_lines.items()}
    regions = {r: _local_test_regions(r, ls, stripped_all[r])
               for r, ls in all_lines.items()}

    compound_gates = {}
    edge_records = []

    def mod_decls(rel):
        """(target, fixed_test, parent_dependent) per `mod` declaration;
        fixed_test = an exact #[cfg(test)] line above the decl (the
        allowlist, #[test] never counts for a decl) or the decl sits
        inside a local test region; parent_dependent = target inherits
        the declaring file's context. The target resolves via an exact
        #[path] line when present, else Rust module resolution
        including any enclosing inline-module path components. A
        decl whose stack carries a compound cfg line requiring
        `test` (#[cfg(all(test, ..))]) is a compound-gated
        inclusion: its target is recorded in `compound_gates` with
        the refusing gate line (a refused test edge under the
        allowlist), never silently dropped. Every decl is also
        recorded in `edge_records` as (source, target,
        decl_test_requiring) with decl_test_requiring only for a
        fixed or compound-gated edge; any other inclusion is
        production-capable and strikes compound proof (see
        `_production_capable_targets`)."""
        lines = all_lines[rel]
        stripped = stripped_all[rel]
        out = []
        for idx, code in enumerate(stripped):
            m = MOD_DECL_RE.match(code)
            if not m:
                continue
            path_val = _path_attr_value(lines, stripped, idx)
            parent = rel.rsplit("/", 1)[0] if "/" in rel else ""
            if path_val is not None:
                tgt = posix_norm(parent + "/" + path_val) if parent else path_val
            else:
                inline = _inline_module_stack(lines, idx + 1)
                cands = _mod_candidates(rel, m.group(1), inline)
                tgt = posix_norm(
                    next((c for c in cands if c in all_lines), cands[0]))
            if tgt not in all_lines:
                continue
            fixed = _fixed_edge(lines, stripped, idx, regions[rel])
            out.append((tgt, fixed, not fixed))
            gate = _decl_compound_gate(lines, stripped, idx)
            compound = gate is not None and not fixed
            if compound:
                compound_gates.setdefault(tgt, gate)
            edge_records.append((rel, tgt, fixed or compound))
        return out

    decls = {r: mod_decls(r) for r in all_lines}
    test_files = _close_test_files(all_lines, decls, seeds)
    # Files reached from a compound-gated inclusion (and their
    # parent-dependent descendants) are the refused edges: test-shaped
    # files the allowlist classifies as production, recorded with the
    # refusing gate line. A file also reached by any
    # production-capable inclusion (ungated, feature-only, not(test),
    # cfg_attr, or any other edge not effectively test-requiring), a
    # production crate root itself, or any file production reaches
    # forward from such a root (including a dual-compiled test seed)
    # is an ordinary production inclusion and is struck: proof
    # requires every inclusion edge reaching the file to be
    # effectively test-requiring and no production compilation of
    # the file itself. Recorded so a [compound-gated] row must name a
    # proven refusal of this shape (or an enclosing compound cfg in
    # its own file), never serve as a context-free escape.
    struck = _production_capable_targets(edge_records, seeds, prod_roots)
    refused_gates = _refused_gates(compound_gates, struck, decls)
    return (test_files, regions, refused_gates)


def _compute_test_context(all_lines=None, seeds=None, prod_roots=None):
    """Live test context, computed once and cached. With an
    injected `all_lines` universe (self-test only) the core runs
    uncached on the given seeds/production roots instead."""
    global _TEST_CONTEXT
    if all_lines is not None:
        return _test_context_core(all_lines, seeds or set(),
                                  prod_roots or set())
    if _TEST_CONTEXT is not None:
        return _TEST_CONTEXT
    gathered = {}
    for rel, _path in iter_files():
        try:
            gathered[rel] = file_lines(rel)
        except (OSError, UnicodeError):
            gathered[rel] = []
    if seeds is None:
        pkg_roots, explicit_tests = _cargo_test_seed_sets()
        seeds = {r for r in gathered
                 if _path_is_test_seed(r, pkg_roots, explicit_tests)}
    if prod_roots is None:
        prod_roots = _cargo_production_roots(gathered)
    _TEST_CONTEXT = _test_context_core(gathered, seeds, prod_roots)
    return _TEST_CONTEXT


def posix_norm(p):
    parts = []
    for seg in p.split("/"):
        if seg in ("", "."):
            continue
        if seg == "..":
            if parts:
                parts.pop()
        else:
            parts.append(seg)
    return "/".join(parts)


def is_test_context(rel, lineno, lines):
    test_files, regions, _refused = _compute_test_context()
    if rel in test_files:
        return True
    return _in_regions(regions.get(rel) or _local_test_regions(rel, lines), lineno)


def _compound_gate_proven(rel, lineno, lines):
    """The refusing compound gate for a [compound-gated] row at
    rel:lineno, or None: either an enclosing item in this file whose
    attribute stack carries a compound cfg line requiring `test`
    (#[cfg(all(test, ..))] on the enclosing module), or the file is
    reached through a compound-gated inclusion edge (itself, or a
    parent-dependent descendant of such a target). A plain
    production row proves neither and must not carry the token."""
    stripped = _strip_lines(lines)
    for s, e, _n, _p in _cached_item_spans(lines):
        if s <= lineno <= e:
            for a, raw in _attr_stack(lines, stripped, s - 1):
                if _cfg_compound_requires_test(a):
                    return raw
    _t, _r, refused_gates = _compute_test_context()
    if rel in refused_gates:
        return refused_gates[rel]
    return None


def _disposition_context_violation(rel, lineno, lines, tok):
    """None iff disposition `tok`'s context claim holds at
    rel:lineno. Production-only tokens (including compound-gated)
    must sit in production context; test-only tokens in test
    context; compound-gated additionally requires a proven compound
    gate refusal at the site."""
    if tok in PROD_ONLY_TOKENS:
        if is_test_context(rel, lineno, lines):
            return ("%s:%d [%s] production-only token in test context "
                    "(enclosing item %r)"
                    % (rel, lineno, tok,
                       enclosing_item(rel, lineno, lines)))
        if tok == "compound-gated" \
                and _compound_gate_proven(rel, lineno, lines) is None:
            return ("%s:%d [compound-gated] no compound cfg gate proven "
                    "(enclosing item %r)"
                    % (rel, lineno,
                       enclosing_item(rel, lineno, lines)))
        return None
    if tok in TEST_ONLY_TOKENS:
        if not is_test_context(rel, lineno, lines):
            return ("%s:%d [%s] test-only token in production context "
                    "(enclosing item %r)"
                    % (rel, lineno, tok,
                       enclosing_item(rel, lineno, lines)))
    return None


_FILE_LINES = {}


def file_lines(rel):
    if rel not in _FILE_LINES:
        _FILE_LINES[rel] = (ROOT / rel).read_text(
            encoding="utf-8", errors="strict").splitlines()
    return _FILE_LINES[rel]


TOKENS = {
    "port-caller", "different-shape", "adopt", "no-change", "import",
    "comment", "test-name", "test-caller", "test-only", "donor-def",
    "crate-def",
    "donor-test", "procfs", "identity", "output", "scope-cgroup",
    "fanotify", "hostenv", "attach", "attach-path", "fd-custody",
    "discovery", "orchestration-stays", "local-scan-fn",
    "receipt-fixture", "string-ref", "discover-sandbox",
    "compound-gated",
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
    crate_bad = []
    for row, tok in listed:
        if tok != "crate-def":
            continue
        rel, lineno = row.rsplit(":", 1)
        item = crate_def_violation(rel, int(lineno), file_lines(rel))
        if item is not None:
            crate_bad.append("%s [crate-def] enclosing item %r is not a crate implementation item"
                             % (row, item))
    if crate_bad:
        code = 1
        print("CRATE-DEF rows outside crate items (%d):" % len(crate_bad))
        for row in crate_bad:
            print("  %s" % row)
    context_bad = []
    for row, tok in listed:
        if tok not in PROD_ONLY_TOKENS and tok not in TEST_ONLY_TOKENS:
            continue
        rel, lineno_s = row.rsplit(":", 1)
        lineno = int(lineno_s)
        violation = _disposition_context_violation(
            rel, lineno, file_lines(rel), tok)
        if violation is not None:
            context_bad.append(violation)
    if context_bad:
        code = 1
        print("PROD/TEST disposition rows (%d):" % len(context_bad))
        for row in context_bad:
            print("  %s" % row)
    if code == 0:
        print("MATCH: CALLERS.md lists exactly the scanned set")
    return code


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
