# SPDX-License-Identifier: GPL-3.0-or-later
# SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
"""CALLERS.md closure check for scopekit-procfs (fix round 5: syn-based).

Every production filesystem-read call that may touch /proc (or whose
target cannot be ruled out), plus every replaced-symbol/ported-shape
mention, is a machine record; every record has exactly one inventory
row; every row matches a record. No substring battery, no
function-granular anchoring.

Hit universe = EXACT_PATTERNS matches (replaced symbols, ported shapes;
in-tree only; exact spellings of ported names are still text by design)
plus API-call enumeration from the syn extractor
(`crates/devtools/call-extract`, one `*`/`*` run over every in-scope
file): calls resolve by path (use-aliases and full paths included).
Resolved `std::fs::{read, read_to_string, read_dir, read_link, metadata,
symlink_metadata, canonicalize}`, `File::open`, `OpenOptions::open`
(plus any `.open(` receiver), every resolved `libc::*` call
fail-closed (every resolved `libc::*`/`nix::*` call rows in
RESOLVED_API, raw `libc::syscall` dispatches on its `SYS_*` argv0,
and anything else rows `call:libc-unknown`/`call:nix-unknown` plus
an `unlisted` failure naming the site),
`Path::` `canonicalize`/`symlink_metadata`/`exists`/`try_exists`/
`is_file`/`is_dir`/`read_link`/`read_dir` (receiver selects; the
probe finals over-approximate `FileType`/`Metadata` pure predicates
by design), and the checked-in project WRAPPERS table (path form by
final segment when a prod def exists; method form only when a def
takes `self`). This crate's own tests are excluded; its prod `src/`
is enumerated API-only (SELF rows). Defs are never calls. Resolved
non-API paths are proven non-members; unproven tabled-name calls row
fail-closed (`call:unresolved`, `call:ambiguous`, `call:opaque`).
Test/product attribution comes from the extractor's JSON alone
(`test_context` per call/def/macro record, `test_spans` per file for
text matches); a missing or non-boolean marker fails closed to
product. Test files are scoped by path (cross-file `mod` gates are
invisible per file).
One record per (line, tag): (path, line, enclosing-symbol, kind) with
kind `exact:<label>` or `call:<api>:<evidence>`.

Argument classification per call: `proc_root` (operand mentions
proc_root), `literal` (a "/proc string), `const` (a PROC_* ident),
`bound` (an operand identifier bound from those in the same function,
transitively over the extractor's let facts), `wrapper` (held role),
else `unknown`. A single bare string-literal arg without markers is
the only CLEAN verdict (no record). Anything else needs a row. The
evidence is part of the kind, so verdict drift fails loudly as a
missing record plus an extra row.

Row grammar (strict, §§1-8 site rows, exactly 7 cells):
  | `path:line` | `symbol` | `kind` | target-or-owner | test-or-dash |
    IN-or-OUT | notes |
- site/symbol/kind: exactly one backticked marker each; symbol is
  recomputed from the tree and the kind must equal the emitted record
  (a wrong one is both missing and extra).
- IN rows name a backticked crate item (`mod::Item[::Assoc]`, verified
  against crate sources, test-only items excluded). OUT rows name a
  bare owner from OWNERS with a non-empty reason.
- test linkage (parser mappings): an IN row whose target is a TABLE
  new-symbol must cite `` `test:old:new` ``; the checker verifies the
  test exists, is #[test], is not ignored, the pair is in TABLE[test],
  both refs occur in the test body, new matches the target, and old is
  allowed for the kind (KIND_TEST, with line/symbol conditions) or the
  site (SITE_TEST). All other IN rows must satisfy the R3 allowlist
  (or, for reads inside a ported fn, cite that fn's own target via
  port-inherit) and carry `-`. OUT rows always carry `-`.
- disposition cell is exactly `IN` or `OUT`. Notes: free text.
  Literal `|` must be escaped `\\|`.
TEST blanket rows keep the 3-cell glob shape with TEST disposition.
TEST site rows are rejected.

Checks: hygiene, existence, grammar, symbol recomputation, duplicate
tuples, target membership, test linkage, R3 pairs, MUST_SWITCH (ported
exact kinds cannot be OUT), SELF rows (lane-src reads map to their own
item), MIRRORS.toml resolution (§3f), set equality both ways, wrapper
staleness guards (§6a defs and bodies, §6b reaching-params survey, §6c
resolved-final survey), devtools scope guard (§0b), test blanket.
Exit 0 iff all pass. `--emit-records` prints the hit universe as TSV
and exits 0, or prints the FAIL refusal lines and exits nonzero when
the extraction itself fails. `--facts PATH` replays a saved extractor run (sweep
reruns only; the test always extracts fresh). `--dump-facts PATH`
saves the fresh run for later replay. `P11_CALL_EXTRACT=<path>` uses
a prebuilt extractor (a set but unusable path is a loud refusal);
otherwise the script builds the tool into its own `target/` (an
inherited `CARGO_TARGET_DIR`/`CARGO_BUILD_BUILD_DIR` never leaks
in). Both extractor subprocesses are bounded
(`P11_CALL_EXTRACT_TIMEOUT` overrides both bounds). Deterministic
output (stable sorts).
"""
import fnmatch
import hashlib
import json
import os
import re
import subprocess
import sys
import tomllib

LANE_DIR = "crates/shared/scopekit-procfs"
CALLERS = f"{LANE_DIR}/CALLERS.md"
CRATE_SRC = f"{LANE_DIR}/src"

# Sections parsed as inventory (§1-§9; method/deltas/findings/API ignored).
INVENTORY_SECTIONS = {1, 2, 3, 4, 5, 6, 7, 8, 9}

DISPOSITIONS = ("IN", "OUT")

# OUT owner vocabulary (reviewed; every OUT row names one + a reason).
OWNERS = ("product", "mem", "ebpf", "identity", "hostenv", "heldfile",
          "cgroup", "uprobe-multi", "elf")

# ---------------------------------------------------------------------------
# Exact layer: replaced symbols + ported shapes.
# Each entry: (label, regex[, path-scope]). One record per matching label.
# ---------------------------------------------------------------------------
EXACT_PATTERNS = [
    # stat module
    ("read_stat_bytes", r"\bread_stat_bytes\b"),
    ("stat_pair_from_stat", r"\bstat_pair_from_stat\b"),
    ("start_time_from_stat", r"\bstart_time_from_stat\b"),
    ("stat_flags_from_stat_text", r"\bstat_flags_from_stat_text\b"),
    ("stat_state_is_dead", r"\bstat_state_is_dead\b"),
    ("stat_state_live_word", r"\bstat_state_live_word\b"),
    ("PF_KTHREAD", r"\bPF_KTHREAD\b"),
    ("PF_EXITING", r"\bPF_EXITING\b"),
    ("stat-frame", "rfind\\('\\)'\\)|rsplit_once\\('\\)'|rsplit_once\\(\"\\) \"\\)|rposition\\([^)]*b'\\)'"),
    ("parse_stat", r"\bparse_stat\b"),
    ("parse_task_state", r"\bparse_task_state\b"),
    ("parse_task_start", r"\bparse_task_start\b"),
    ("parse_stat_cpu_ms", r"\bparse_stat_cpu_ms\b"),
    ("parse_statm_rss_kb", r"\bparse_statm_rss_kb\b"),
    # status module
    ("parse_nspid", r"\bparse_nspid\b"),
    ("nspid_is_container_init", r"\bnspid_is_container_init\b"),
    ("nspid_field", r"\bnspid_field\b"),
    ("parse_status_hwm_kb", r"\bparse_status_hwm_kb\b"),
    ("parse_io_bytes", r"\bparse_io_bytes\b"),
    ("self_rss_hwm_kb", r"\bself_rss_hwm_kb\b"),
    ("RssHwm-live", r"\bscopekit_procfs::status::status_rss_hwm_kb\("),
    ("RssHwm-inline-key", r'"(VmRSS|VmHWM)"'),
    ("Tgid-strip", r'strip_prefix\("Tgid:"'),
    ("Tgid-live", r"\bscopekit_procfs::status::status_tgid\("),
    ("CapEff-strip", r'strip_prefix\("CapEff:"'),
    ("CapEff-live", r"\bscopekit_procfs::status::status_cap_eff\("),
    ("CapEff-live-detailed", r"\bscopekit_procfs::status::status_cap_eff_detailed\("),
    ("Seccomp-strip", r'strip_prefix\("Seccomp:"'),
    ("Seccomp_filters-strip", r'strip_prefix\("Seccomp_filters:"'),
    ("Threads-strip", r'strip_prefix\("Threads:"'),
    # maps module
    ("parse_maps", r"\bparse_maps\b"),
    ("executable_file_keys", r"\bexecutable_file_keys\b"),
    ("MapIndex::new", r"MapIndex::new"),
    ("mapped_path", r"fn\s+mapped_path\b|[^_.a-zA-Z]mapped_path\s*\("),
    ("ObjectKey::of", r"ObjectKey::of"),
    ("Device::from_kdev", r"Device::from_kdev"),
    ("Device::to_kdev", r"Device::to_kdev"),
    ("maps-resolve", r"(fn\s+resolve\s*\(\s*maps\s*:|[^_:a-zA-Z]resolve\s*\(&(maps|m|entries)\b)"),
    ("maps-types-def", r"(struct|enum)\s+(MapEntry|ObjectKey|Device|MapIndex|Resolved|MappedPath|InvalidMapSnapshot)\b",
     r"^crates/manifest/src/maps\.rs$"),
    ("maps-reexport", r"pub\s+use\s+.*maps::"),
    # maps_read module
    ("read_maps_with_limits", r"\bread_maps_with_limits\b"),
    ("read_maps_bytes_with_buffers", r"\bread_maps_bytes_with_buffers\b"),
    ("read_maps_or_refuse_with_buffers", r"\bread_maps_or_refuse_with_buffers\b"),
    ("read_maps_or_refuse", r"\bread_maps_or_refuse\b"),
    ("read_maps_checked", r"\bread_maps_checked\b"),
    ("read_self_maps_key_for_reader", r"\bread_self_maps_key_for_reader\b"),
    ("read_self_maps_key_for", r"\bread_self_maps_key_for\b"),
    ("parse_probed_maps_line", r"\bparse_probed_maps_line\b"),
    ("maps-budget-types-def", r"(struct|enum|trait)\s+(MapsReadLimits|MapsReadBuffers|MapsReadBudget|UnboundedMapsBudget|ProbeBudget|UnboundedProbeBudget)\b"),
    ("maps-consts-def", r"\bMAX_MAPS_BYTES\s*[:=]|\bMAX_MAP_ENTRIES\s*[:=]|\bMAPS_CEILING_REASON\s*[:=]|\bMAPS_ENTRY_CEILING_REASON\s*[:=]"),
    # mountinfo module
    ("read_mountinfo_with", r"\bread_mountinfo_with\b"),
    ("read_mountinfo_resumable_with", r"\bread_mountinfo_resumable_with\b"),
    ("read_mountinfo_resumable", r"\bread_mountinfo_resumable\b"),
    ("read_mountinfo", r"\bread_mountinfo\b"),
    ("read_mountinfo_pass", r"\bread_mountinfo_pass\b"),
    ("scan_mountinfo_segment", r"\bscan_mountinfo_segment\b"),
    ("drain_mountinfo_segment", r"\bdrain_mountinfo_segment\b"),
    ("mountinfo_stop_parks", r"\bmountinfo_stop_parks\b"),
    ("unescape_mountinfo_field", r"\bunescape_mountinfo_field\b"),
    ("unescape_mountinfo", r"\bunescape_mountinfo\b"),
    ("overlay_row_for", r"\boverlay_row_for\b"),
    ("overlay_upperdir", r"\boverlay_upperdir\b"),
    ("overlay_lowerdirs", r"\boverlay_lowerdirs\b"),
    ("lower_candidates_from_mountinfo", r"\blower_candidates_from_mountinfo\b"),
    ("lower_rooted_candidates_from_mountinfo", r"\blower_rooted_candidates_from_mountinfo\b"),
    ("upper_candidate_from_mountinfo", r"\bupper_candidate_from_mountinfo\b"),
    ("upper_rooted_candidate_from_mountinfo", r"\bupper_rooted_candidate_from_mountinfo\b"),
    ("mount_super_options_for_tmpfs_device", r"\bmount_super_options_for_tmpfs_device\b"),
    ("mount_super_options", r"\bmount_super_options\b"),
    ("tmpfs_row_super_options_for_device", r"\btmpfs_row_super_options_for_device\b"),
    ("parse_mount_identity", r"\bparse_mount_identity\b"),
    ("fd_mount_id", r"\bfd_mount_id\b"),
    ("MountinfoProgress-use", r"MountinfoProgress::(default|bytes_read|held_bytes)|\.bytes_read\(\)|\.held_bytes\(\)"),
    ("Mountinfo-types-def", r"(struct|enum)\s+(MountinfoProgress|MountinfoStep|MountinfoUtf8|MountinfoBound)\b"),
    ("MountinfoStep-variant", r"MountinfoStep::(Complete|LegReached|Stopped)\b"),
    ("MountinfoBound-variant", r"MountinfoBound::(OneShot|Resumable)\b"),
    ("mountinfo-consts-def", r"\bMAX_MOUNTINFO_BYTES\s*[:=]|\bMAX_MOUNTINFO_ENTRIES\s*[:=]|\bMOUNTINFO_STRIDE\s*[:=]|\bMOUNTINFO_BYTE_STRIDE\s*[:=]|\bREAD_CHUNK\s*[:=]|\bMOUNTINFO_CEILING_REASON\s*[:=]|\bMOUNTINFO_ENTRY_CEILING_REASON\s*[:=]"),
    # metered module
    ("MeteredFile-open", r"MeteredFile::(open|directory)\b"),
    ("find_line", r"\bfind_line\b"),
    ("read_record", r"\bread_record\b"),
    ("readlink_once", r"\breadlink_once\b"),
    ("poll_ready_once", r"\bpoll_ready_once\b"),
    ("metered-fstat", r"(?:metered_io|metered)::fstat\b|fn\s+fstat\b"),
    ("pread_once", r"\bpread_once\b"),
    ("fstatfs", r"(?:metered_io|metered)::fstatfs\b|fn\s+fstatfs\b"),
    ("stat_path", r"\bstat_path\b"),
    ("statx_path", r"\bstatx_path\b"),
    ("dirent_names", r"\bdirent_names\b"),
    ("pid_absent", r"\bpid_absent\b"),
    ("metered_start_time", r"\bmetered_start_time\b"),
    ("Unproven-ctor", r"Unproven::(new|invalid)\b"),
    ("Unproven-routing", r"\.(denied|entry_absent|io_error)\(\)"),
    ("metered-native", r"(metered_io::native|[^_a-zA-Z]native\()"),
    ("c_path-def", r"fn\s+c_path\b"),
    ("Statx-def", r"struct\s+Statx\b"),
    ("LinkRead-variant", r"LinkRead::(Target|Unknown)\b"),
    ("NativeOp-variant", r"NativeOp::[A-Za-z]+\b"),
    ("MAX_ROW_BYTES-def", r"\bMAX_ROW_BYTES\s*[:=]"),
    # fdinfo module
    ("fdinfo-mntid-strict", r'strip_prefix\("mnt_id:\\t"\)'),
    ("fdinfo-mntid-trim", r'strip_prefix\("mnt_id:"\)'),
    ("fdinfo-Pid", r'strip_prefix\("Pid:"\)'),
    ("FdinfoMountId-first-live", r"\bscopekit_procfs::fdinfo::fdinfo_mnt_id_first_trimmed\("),
    ("FdinfoPid-live", r"\bscopekit_procfs::fdinfo::fdinfo_pid\("),
    ("FdinfoPid-signed-live", r"\bscopekit_procfs::fdinfo::fdinfo_pid_signed\("),
    # cgroup module
    ("read_cgroup_text", r"\bread_cgroup_text\b"),
    ("parse_cgroup_v2_relative", r"\bparse_cgroup_v2_relative\b"),
    ("cgroup-0sep", r'"0::'),
    # ns module
    ("parse_pid_ns_link", r"\bparse_pid_ns_link\b"),
    ("parse_user_ns_link", r"\bparse_user_ns_link\b"),
    # proc_dir module
    ("open_proc_dir", r"\bopen_proc_dir\b"),
    ("relative_proc_open", r"\brelative_proc_open\b"),
    ("open_relative-retained", r"\bopen_relative\b",
     r"^src/discovery/retained_member\.rs$"),
    ("open_relative-cgroup", r"\bopen_relative\b",
     r"^src/scope/inventory_cgroup\.rs$"),
    ("open_follow_relative", r"\bopen_follow_relative\b"),
    ("open_maps", r"\bopen_maps\b"),
    ("read_relative", r"\bread_relative\b"),
    ("read_relative_io", r"\bread_relative_io\b"),
]
EXACT_LABELS = {e[0] for e in EXACT_PATTERNS}

# ---------------------------------------------------------------------------
# API layer: the enumerated read surface. (kind-tag, regex over MASKED
# text). Every match in non-test prod code is judged; bare string
# literals without markers are the only CLEAN verdict (no record).
# ---------------------------------------------------------------------------
# #: Resolved std/libc read-API paths, consumed from the syn extractor
# (`crates/devtools/call-extract`; resolved dotted path -> kind-tag).
# Resolution is by path: use-aliases and full `::`-led paths included,
# macro-expanded code re-parsed, unevaluable opacities rowed separately.
# UFCS forms (`OpenOptions::open`) classify argv[1] (receiver is argv[0]).
RESOLVED_API = {
    "scopekit_procfs.metered.fstat": "call:scopekit-fstat",
    "scopekit_procfs.metered.fstatfs": "call:scopekit-fstatfs",
    "std.fs.read": "call:read",
    "std.fs.read_to_string": "call:read_to_string",
    "std.fs.read_dir": "call:read_dir",
    "std.fs.read_link": "call:read_link",
    "std.fs.metadata": "call:metadata",
    "std.fs.symlink_metadata": "call:symlink_metadata",
    "std.fs.canonicalize": "call:canonicalize",
    "std.fs.File.open": "call:File-open",
    "std.fs.OpenOptions.open": "call:open",
    "libc.open": "call:libc-open",
    "libc.openat": "call:libc-openat",
    "libc.opendir": "call:libc-opendir",
    "libc.readlink": "call:libc-readlink",
    "libc.stat": "call:libc-stat",
    "libc.fstatat": "call:libc-fstatat",
    "libc.readlinkat": "call:libc-readlinkat",
    "libc.faccessat": "call:libc-faccessat",
    "libc.statx": "call:libc-statx",
    "libc.lstat": "call:libc-lstat",
    "libc.statfs": "call:libc-statfs",
    "libc.statvfs": "call:libc-statvfs",
    "libc.mkdir": "call:libc-mkdir",
    "libc.mkdirat": "call:libc-mkdirat",
    "libc.rmdir": "call:libc-rmdir",
    "libc.unlinkat": "call:libc-unlinkat",
    "libc.renameat": "call:libc-renameat",
    "libc.linkat": "call:libc-linkat",
    "libc.mount": "call:libc-mount",
    "libc.umount": "call:libc-umount",
    "libc.execve": "call:libc-execve",
    "libc.lgetxattr": "call:libc-lgetxattr",
    "libc.fanotify_mark": "call:libc-fanotify_mark",
    "libc.fstat": "call:libc-fstat",
    "libc.fstatfs": "call:libc-fstatfs",
    "libc.fstatvfs": "call:libc-fstatvfs",
    "libc.pread": "call:libc-pread",
    "libc.lseek": "call:libc-lseek",
    "libc.readdir": "call:libc-readdir",
    "libc.closedir": "call:libc-closedir",
    "libc.dirfd": "call:libc-dirfd",
    "libc.fchmod": "call:libc-fchmod",
    "libc.fchown": "call:libc-fchown",
    "libc.ftruncate": "call:libc-ftruncate",
    "libc.mmap": "call:libc-mmap",
    "libc.memfd_create": "call:libc-memfd_create",
    "libc.ioctl": "call:libc-ioctl",
    "libc.fcntl": "call:libc-fcntl",
    "libc.write": "call:libc-write",
    "libc.getpwnam_r": "call:libc-getpwnam_r",
    "libc.getpwuid_r": "call:libc-getpwuid_r",
    "libc.getgrouplist": "call:libc-getgrouplist",
    "libc.syscall.SYS_openat2": "call:libc-syscall-openat2",
    "libc.syscall.SYS_statx": "call:libc-syscall-statx",
    "libc.syscall.SYS_getdents64": "call:libc-syscall-getdents64",
    "libc.syscall.SYS_renameat2": "call:libc-syscall-renameat2",
    "libc.syscall.SYS_bpf": "call:libc-syscall-bpf",
    "libc.read": "call:libc-read",
    "libc.prctl": "call:libc-prctl",
    "libc.close": "call:libc-close",
    "libc.dup2": "call:libc-dup2",
    "libc.poll": "call:libc-poll",
    "libc.isatty": "call:libc-isatty",
    "libc.tcgetattr": "call:libc-tcgetattr",
    "libc.tcsetattr": "call:libc-tcsetattr",
    "libc.send": "call:libc-send",
    "libc.getsockopt": "call:libc-getsockopt",
    "libc.syscall.SYS_prctl": "call:libc-syscall-prctl",
    "libc.syscall.SYS_seccomp": "call:libc-syscall-seccomp",
    "libc.syscall.SYS_close_range": "call:libc-syscall-close_range",
    "libc.syscall.SYS_pidfd_send_signal": "call:libc-syscall-pidfd_send_signal",
    "libc.syscall.SYS_LANDLOCK_ADD_RULE": "call:libc-syscall-landlock_add_rule",
    "libc.syscall.SYS_LANDLOCK_RESTRICT_SELF": "call:libc-syscall-landlock_restrict_self",
    "libc.WEXITSTATUS": "call:libc-WEXITSTATUS",
    "libc.WIFEXITED": "call:libc-WIFEXITED",
    "libc.WIFSIGNALED": "call:libc-WIFSIGNALED",
    "libc.WTERMSIG": "call:libc-WTERMSIG",
    "libc.__errno_location": "call:libc-__errno_location",
    "libc._exit": "call:libc-_exit",
    "libc.c_long.from": "call:libc-c_long-from",
    "libc.off_t.try_from": "call:libc-off_t-try_from",
    "libc.pid_t.try_from": "call:libc-pid_t-try_from",
    "libc.clock_gettime": "call:libc-clock_gettime",
    "libc.pipe": "call:libc-pipe",
    "libc.pipe2": "call:libc-pipe2",
    "libc.munmap": "call:libc-munmap",
    "libc.fork": "call:libc-fork",
    "libc.pause": "call:libc-pause",
    "libc.kill": "call:libc-kill",
    "libc.signal": "call:libc-signal",
    "libc.sigaction": "call:libc-sigaction",
    "libc.waitpid": "call:libc-waitpid",
    "libc.waitid": "call:libc-waitid",
    "libc.setsid": "call:libc-setsid",
    "libc.getppid": "call:libc-getppid",
    "libc.geteuid": "call:libc-geteuid",
    "libc.getegid": "call:libc-getegid",
    "libc.getresuid": "call:libc-getresuid",
    "libc.getresgid": "call:libc-getresgid",
    "libc.getgroups": "call:libc-getgroups",
    "libc.setgroups": "call:libc-setgroups",
    "libc.setresuid": "call:libc-setresuid",
    "libc.setresgid": "call:libc-setresgid",
    "libc.setfsgid": "call:libc-setfsgid",
    "libc.setfsuid": "call:libc-setfsuid",
    "libc.getrlimit": "call:libc-getrlimit",
    "libc.setrlimit": "call:libc-setrlimit",
    "libc.getrandom": "call:libc-getrandom",
    "libc.sysconf": "call:libc-sysconf",
    "libc.malloc_trim": "call:libc-malloc_trim",
    "libc.mallopt": "call:libc-mallopt",
    "libc.major": "call:libc-major",
    "libc.minor": "call:libc-minor",
    "libc.makedev": "call:libc-makedev",
    "libc.fanotify_init": "call:libc-fanotify_init",
    "libc.syscall.SYS_capget": "call:libc-syscall-capget",
    "libc.syscall.SYS_capset": "call:libc-syscall-capset",
    "libc.syscall.SYS_getgroups": "call:libc-syscall-getgroups",
    "libc.syscall.SYS_getresgid": "call:libc-syscall-getresgid",
    "libc.syscall.SYS_getresuid": "call:libc-syscall-getresuid",
    "libc.syscall.SYS_gettid": "call:libc-syscall-gettid",
    "libc.syscall.SYS_membarrier": "call:libc-syscall-membarrier",
    "libc.syscall.SYS_pidfd_open": "call:libc-syscall-pidfd_open",
    "libc.syscall.SYS_tgkill": "call:libc-syscall-tgkill",
    "libc.syscall.SYS_prlimit64": "call:libc-syscall-prlimit64",
    "libc.syscall.SYS_setgroups": "call:libc-syscall-setgroups",
    "libc.syscall.SYS_setresgid": "call:libc-syscall-setresgid",
    "libc.syscall.SYS_setresuid": "call:libc-syscall-setresuid",
    "libc.syscall.SYS_LANDLOCK_CREATE_RULESET": "call:libc-syscall-landlock_create_ruleset",
}
UFCS_ARGV1 = frozenset({"std.fs.OpenOptions.open"})
# #: `*at` APIs select two ways: argv0 holds the directory fd (which
# directory object) and argv1 the entry name. Both count (fix4 parity:
# positional any-match for these two); every other base API selects
# through argv0 alone (or the receiver), unless API_SELECTING says
# otherwise. `libc.syscall.*` members offset by one (their argv0 is
# the SYS number, so the pair is argv1+argv2).
AT_ARGV01 = frozenset({
    "libc.openat", "libc.fstatat",
    "libc.readlinkat", "libc.faccessat", "libc.statx",
    "libc.syscall.SYS_openat2", "libc.syscall.SYS_statx",
    "libc.mkdirat", "libc.unlinkat",
})
# #: Selecting argv positions for resolved base APIs with non-default
# shapes (consulted before AT_ARGV01 and the {0} default). Only
# path/name operands select: a bare fd/DIR* operand is held (its
# opener selected), so held-only shapes map to the empty set and
# never flag §6b candidates. Double-pair renames select through
# their two names; fanotify_mark through its pathname (a NULL there
# marks the held fd and flags nothing).
API_SELECTING = {
    "libc.linkat": frozenset({1, 3}),
    "libc.renameat": frozenset({1, 3}),
    "libc.mount": frozenset({0, 1}),
    "libc.fanotify_mark": frozenset({4}),
    "libc.syscall.SYS_renameat2": frozenset({2, 4}),
    "libc.syscall.SYS_getdents64": frozenset(),
    "libc.fstat": frozenset(),
    "libc.fstatfs": frozenset(),
    "libc.fstatvfs": frozenset(),
    "libc.pread": frozenset(),
    "libc.lseek": frozenset(),
    "libc.readdir": frozenset(),
    "libc.closedir": frozenset(),
    "libc.dirfd": frozenset(),
    "libc.fchmod": frozenset(),
    "libc.fchown": frozenset(),
    "libc.ftruncate": frozenset(),
    "libc.mmap": frozenset(),
    "libc.ioctl": frozenset(),
    "libc.fcntl": frozenset(),
    "libc.write": frozenset(),
    "libc.getpwnam_r": frozenset(),
    "libc.getpwuid_r": frozenset(),
    "libc.getgrouplist": frozenset(),
    "libc.syscall.SYS_bpf": frozenset(),
    "libc.read": frozenset(),
    "libc.prctl": frozenset(),
    "libc.close": frozenset(),
    "libc.dup2": frozenset(),
    "libc.poll": frozenset(),
    "libc.isatty": frozenset(),
    "libc.tcgetattr": frozenset(),
    "libc.tcsetattr": frozenset(),
    "libc.send": frozenset(),
    "libc.getsockopt": frozenset(),
    "libc.syscall.SYS_prctl": frozenset(),
    "libc.syscall.SYS_seccomp": frozenset(),
    "libc.syscall.SYS_close_range": frozenset(),
    "libc.syscall.SYS_pidfd_send_signal": frozenset(),
    "libc.syscall.SYS_LANDLOCK_ADD_RULE": frozenset(),
    "libc.syscall.SYS_LANDLOCK_RESTRICT_SELF": frozenset(),
    "libc.WEXITSTATUS": frozenset(),
    "libc.WIFEXITED": frozenset(),
    "libc.WIFSIGNALED": frozenset(),
    "libc.WTERMSIG": frozenset(),
    "libc.__errno_location": frozenset(),
    "libc._exit": frozenset(),
    "libc.c_long.from": frozenset(),
    "libc.off_t.try_from": frozenset(),
    "libc.pid_t.try_from": frozenset(),
    "libc.clock_gettime": frozenset(),
    "libc.pipe": frozenset(),
    "libc.pipe2": frozenset(),
    "libc.munmap": frozenset(),
    "libc.fork": frozenset(),
    "libc.pause": frozenset(),
    "libc.kill": frozenset(),
    "libc.signal": frozenset(),
    "libc.sigaction": frozenset(),
    "libc.waitpid": frozenset(),
    "libc.waitid": frozenset(),
    "libc.setsid": frozenset(),
    "libc.getppid": frozenset(),
    "libc.geteuid": frozenset(),
    "libc.getegid": frozenset(),
    "libc.getresuid": frozenset(),
    "libc.getresgid": frozenset(),
    "libc.getgroups": frozenset(),
    "libc.setgroups": frozenset(),
    "libc.setresuid": frozenset(),
    "libc.setresgid": frozenset(),
    "libc.setfsgid": frozenset(),
    "libc.setfsuid": frozenset(),
    "libc.getrlimit": frozenset(),
    "libc.setrlimit": frozenset(),
    "libc.getrandom": frozenset(),
    "libc.sysconf": frozenset(),
    "libc.malloc_trim": frozenset(),
    "libc.mallopt": frozenset(),
    "libc.major": frozenset(),
    "libc.minor": frozenset(),
    "libc.makedev": frozenset(),
    "libc.fanotify_init": frozenset(),
    "libc.syscall.SYS_capget": frozenset(),
    "libc.syscall.SYS_capset": frozenset(),
    "libc.syscall.SYS_getgroups": frozenset(),
    "libc.syscall.SYS_getresgid": frozenset(),
    "libc.syscall.SYS_getresuid": frozenset(),
    "libc.syscall.SYS_gettid": frozenset(),
    "libc.syscall.SYS_membarrier": frozenset(),
    "libc.syscall.SYS_pidfd_open": frozenset(),
    "libc.syscall.SYS_tgkill": frozenset(),
    "libc.syscall.SYS_prlimit64": frozenset(),
    "libc.syscall.SYS_setgroups": frozenset(),
    "libc.syscall.SYS_setresgid": frozenset(),
    "libc.syscall.SYS_setresuid": frozenset(),
    "libc.syscall.SYS_LANDLOCK_CREATE_RULESET": frozenset(),
}

# #: Pinned held/memory shapes: resolved API-final paths rooted at
# std that select no file target (`ptr::read` reads memory;
# `Read::read`/`read_to_string` read held readers, never a path).
# Any other std/core/alloc-rooted API final is red (judge and
# extend, or row); libc/nix-rooted calls always row (no exemptions).
STD_HELD_API = frozenset({
    "std.io.Read.read",
    "std.io.Read.read_to_string",
    "std.ptr.read",
})

# #: No exemption class: every resolved `libc::*` and `nix::*`
# call in product code rows in RESOLVED_API with a CALLERS.md row
# (SERVED/IN when the crate owns it, STAYS/OUT with a reviewed
# reason otherwise; harmless calls row cheaply). A resolved call
# outside RESOLVED_API (and STD_HELD_API) is fail-closed red: a
# `call:libc-unknown` / `call:nix-unknown` record (hence a MISSING
# row) plus an `unlisted` failure naming the site. `libc::syscall`
# dispatches on its argv0 `SYS_*` number (`libc.syscall.SYS_*`
# keys); a syscall whose number is not a `SYS_*` ident is red the
# same way.


# #: Project-owned wrappers of the read APIs, found in the extractor
# defs (name -> every defining file verified non-test) and closed under
# the §6b facts (every parameter-reaches-read candidate is tabled here
# or pinned in UNTABLED_READERS). name -> (kind-tag, arg-role). Tabled
# iff the call-site arguments select the read target (path/fd/name);
# fixed-target readers need no site rows (their inner reads are rowed).
#   path0: (path, ...) reader; argv[0] of the balanced call is classified.
#   held: (dirfd/fd, name/id) held-object reader; verdict always
#     `wrapper` (the NAME selects the entry; the bound object is held).
WRAPPERS = {
    "read_proc_file": ("call:read_proc_file", "path0"),
    "metered_find_line": ("call:metered_find_line", "path0"),
    "metered_task": ("call:metered_task", "path0"),
    "read_bounded_value": ("call:read_bounded_value", "path0"),
    "open_regular_errno": ("call:open_regular_errno", "path0"),
    "open_regular": ("call:open_regular", "path0"),
    "open_object_errno": ("call:open_object_errno", "path0"),
    "open_object": ("call:open_object", "path0"),
    "open_manifest_locator": ("call:open_manifest_locator", "path0"),
    "private_file": ("call:private_file", "path0"),
    "private_log": ("call:private_log", "path0"),
    "open_probe": ("call:open_probe", "path0"),
    "open_proc_exe_link": ("call:open_proc_exe_link", "path0"),
    "open_mount_for_mark": ("call:open_mount_for_mark", "path0"),
    "open_file_for_mark": ("call:open_file_for_mark", "path0"),
    "open_host_regular": ("call:open_host_regular", "path0"),
    "pin_rooted_regular_detailed": ("call:pin_rooted", "path0"),
    "map_files_entry_identity": ("call:map_files_entry_identity", "path0"),
    "canonical_spelling": ("call:canonical_spelling", "path0"),
    "open_fd_count_in": ("call:open_fd_count_in", "path0"),
    "text_at": ("call:text_at", "held"),
    "task_at": ("call:task_at", "held"),
    "stat_at": ("call:stat_at", "held"),
    "read_retained": ("call:read_retained", "held"),
    "open_pinned_regular": ("call:open_pinned", "held"),
    "open_task_dir": ("call:open_task_dir", "held"),
    "read_link_relative": ("call:read_link_relative", "held"),
}

# Beside-crate ports of a product wrapper, each explicitly justified:
# the port mirrors the product def by construction (same name, same
# table role), so §6a attribution follows the product def while it
# exists. A shared def NOT in this table keeps participating: twin
# defs of other wrappers stay red until justified here, and when the
# product def is gone (post-swap) the single remaining port def
# attributes. (Justified: hostenv's open_fd_count_in pairs with
# src/fd_budget.rs:215; the port's own call sites still row by name.)
PORT_WRAPPER_DEFS = frozenset({
    ("crates/shared/scopekit-hostenv/src/fd.rs", "open_fd_count_in"),
    # heldfile twins of the manifest identity opens and the
    # view_filesystem host open (beside ports, same table role).
    ("crates/shared/scopekit-heldfile/src/open.rs", "open_regular"),
    ("crates/shared/scopekit-heldfile/src/open.rs", "open_object"),
    ("crates/shared/scopekit-heldfile/src/rooted.rs", "open_host_regular"),
    # ElfSnapshot::read_retained is a distinct associated fn over a
    # held file (elf lane), not the process read_retained held
    # wrapper; it steps aside so attribution follows the process def.
    ("crates/manifest/src/elf_snapshot.rs", "read_retained"),
    # scopekit-identity file module: its map_files_entry_identity is the
    # beside-crate copy of the product wrapper in file_proofs_keys.rs
    # (same name, same path0 role); call sites still row by name.
    ("crates/shared/scopekit-identity/src/file/map_files.rs", "map_files_entry_identity"),
    # The scopekit-elf vendored copy of that same associated fn.
    ("crates/shared/scopekit-elf/src/owner/elf_snapshot.rs", "read_retained"),
})

# #: Selecting argv positions per tabled wrapper (METHOD-form convention:
# indices into the call's args; "receiver" means the method receiver).
# The positions whose operand selects the read target; every other argv
# (limits, budgets, deadlines, callbacks) never selects. path0 default
# is ({0}, no receiver); only non-default entries are listed.
# Path-form calls to self-taking wrappers shift by one (UFCS puts the
# object in argv[0]; a receiver position becomes argv[0]).
WRAPPER_SELECTING = {
    "read_retained": (frozenset({0}), True),
    "stat_at": (frozenset({0, 1}), False),
    "open_task_dir": (frozenset({0, 1}), False),
    "text_at": (frozenset({0, 1}), False),
    "task_at": (frozenset({0, 1}), False),
    "read_link_relative": (frozenset({0, 1}), False),
}

# #: Method-form read APIs (method name -> (kind-tag, operand)).
# Only methods PROVABLY target-selecting without type resolution are
# rowed: `open` takes the path as argv[0] (fix4 parity); `canonicalize`
# and `symlink_metadata` exist only as `Path` methods (no held-object
# form), so their RECEIVER selects the target. `metadata`/`read` are
# surveyed but not rowed: `File::metadata`/`Read::read` held forms are
# type-indistinguishable from `Path` forms, and held operations select
# no target (their open site is rowed); project methods named `read`
# that take paths are §6b candidates. Wrappers match by final segment
# in method form too (§6a rule: only when a def takes `self`).
# `exists`/`try_exists`/`is_file`/`is_dir`/`read_link`/`read_dir`
# over-approximate by design: `FileType`/`Metadata` pure predicates
# and project namesakes share these finals and are rowed with an
# honest no-I/O reason, since no textual rule separates them from
# the `Path` probes (a missed `/proc` probe is worse than a
# documented pure row).
METHOD_API = {
    "open": ("call:open", "argv0"),
    "canonicalize": ("call:canonicalize", "receiver"),
    "symlink_metadata": ("call:symlink_metadata", "receiver"),
    "exists": ("call:exists", "receiver"),
    "try_exists": ("call:try_exists", "receiver"),
    "is_file": ("call:is_file", "receiver"),
    "is_dir": ("call:is_dir", "receiver"),
    "read_link": ("call:read_link", "receiver"),
    "read_dir": ("call:read_dir", "receiver"),
}
API_FINALS = frozenset(
    ["read", "read_to_string", "read_dir", "read_link", "metadata",
     "symlink_metadata", "canonicalize", "open", "openat", "opendir",
     "readlink", "stat", "fstatat", "exists", "try_exists", "is_file",
     "is_dir", "readlinkat", "faccessat", "statx", "lstat", "statfs",
     "statvfs", "mkdir", "mkdirat", "rmdir", "unlinkat", "renameat",
     "linkat", "mount", "umount", "execve", "lgetxattr",
     "fanotify_mark", "fstat", "fstatfs", "fstatvfs", "pread", "lseek",
     "readdir", "closedir", "dirfd", "fchmod", "fchown", "ftruncate",
     "openat2", "getdents64", "renameat2", "syscall"]
)

# #: Argument classifier markers: any of these (substring) in the
# comment-stripped argument text, or a same-function variable bound from
# them (transitively over let/assign), is MAY.
MAY_TOKENS = ("proc_root", "/proc", "PROC_")

EVIDENCES = ("proc_root", "literal", "const", "bound", "wrapper", "unknown")

# #: Differential-test pair table, curated from reading the 15 exact-
# equality tests in tests/differential_*.rs. test-name -> ((old, new),
# ...). `old` is the
# oracle path as referenced in the test body (`oracle::X`,
# `oracle_pure::X`); `new` is the crate path as referenced there
# (`procfs::X`, `fdinfofs::X`, `nsfs::X`, `cgroupfs::X` aliases).
# Exact-equality pairs only; conditional (when-small / delta-pinning)
# pairs are excluded (their tests pin documented deltas, not equality).
TABLE = {
    "parse_maps_matches_the_oracle": (
        ("oracle::parse_maps", "procfs::parse_maps"),
    ),
    "mapped_path_matches_the_oracle": (
        ("oracle::mapped_path", "procfs::mapped_path"),
    ),
    "executable_keys_match_on_device_and_inode": (
        ("oracle::executable_file_keys", "procfs::executable_keys"),
    ),
    "status_fields_match_the_oracle": (
        ("oracle::status_tgid", "procfs::status_tgid"),
        ("oracle::parse_nspid", "procfs::parse_nspid"),
        ("oracle::nspid_is_container_init", "procfs::nspid_is_container_init"),
        ("oracle::parse_status_hwm_kb", "procfs::parse_status_hwm_kb"),
        ("oracle::parse_cap_eff", "procfs::status_cap_eff"),
        ("oracle::parse_cap_eff", "procfs::status_cap_eff_detailed"),
        ("oracle::seccomp_value", "procfs::status_seccomp_value"),
        ("oracle::seccomp_filters", "procfs::status_seccomp_filters"),
        ("oracle::status_threads", "procfs::status_threads"),
        ("oracle::rss_hwm_kb", "procfs::status_rss_hwm_kb"),
    ),
    "io_bytes_match_the_oracle_including_the_colon_rule": (
        ("oracle::parse_io_bytes", "procfs::parse_io_bytes"),
    ),
    "str_parsers_match_the_oracle_on_corpus_and_generated": (
        ("oracle::parse_stat_cpu_ms", "procfs::parse_stat_cpu_ms"),
        ("oracle::start_time_from_stat", "procfs::start_time_from_stat"),
        ("oracle::stat_flags_from_stat_text", "procfs::stat_flags_from_stat_text"),
        ("oracle::stat_pair_from_stat", "procfs::stat_pair_from_stat"),
        ("oracle::stat_state_is_dead", "procfs::stat_state_is_dead"),
        ("oracle::stat_state_live_word", "procfs::stat_state_live_word"),
        ("oracle::task_triple", "procfs::parse_stat"),
    ),
    "byte_framers_match_the_oracle_including_non_utf8": (
        ("oracle::parse_task_state", "procfs::parse_task_state"),
        ("oracle::parse_task_start", "procfs::parse_task_start"),
    ),
    "statm_matches_the_oracle": (
        ("oracle::parse_statm_rss_kb", "procfs::parse_statm_rss_kb"),
    ),
    "pure_lookups_match_the_oracle": (
        ("oracle_pure::lower_candidates_from_mountinfo", "procfs::lower_candidates_from_mountinfo"),
        ("oracle_pure::lower_rooted_candidates_from_mountinfo", "procfs::lower_rooted_candidates_from_mountinfo"),
        ("oracle_pure::mount_super_options_for_tmpfs_device", "procfs::mount_super_options_for_tmpfs_device"),
        ("oracle_pure::parse_mount_identity", "procfs::mount_identity_pair"),
        ("oracle_pure::upper_rooted_candidate_from_mountinfo", "procfs::upper_rooted_candidate_from_mountinfo"),
        ("oracle_pure::mount_super_options", "procfs::mount_super_options"),
    ),
    "unescape_shapes_match_including_the_overflow_edge": (
        ("oracle_pure::unescape_mountinfo_field", "procfs::unescape_field"),
        ("oracle_pure::unescape_mountinfo", "procfs::unescape_octal"),
    ),
    "fdinfo_matches_strict_and_pins_the_trim_delta": (
        ("oracle::fd_mount_id_text", "fdinfofs::fdinfo_mnt_id_text"),
    ),
    "fdinfo_pid_matches_trim_and_pins_the_split_delta": (
        ("oracle::fdinfo_pid", "fdinfofs::fdinfo_pid"),
    ),
    "cold_mount_id_preserves_first_field_and_does_not_skip_refusals": (
        ("oracle::cold_mnt_id", "fdinfofs::fdinfo_mnt_id_first_trimmed"),
    ),
    "fdinfo_signed_pid_preserves_the_census_sentinel": (
        ("oracle::fdinfo_pid_signed", "fdinfofs::fdinfo_pid_signed"),
    ),
    "ns_pid_shape_matches_exactly": (
        ("oracle::parse_pid_ns_link", "nsfs::parse_pid_ns_link"),
    ),
    "user_ns_shape_matches_frozen_parse": (
        ("oracle::parse_user_ns_link", "nsfs::parse_ns_link"),
    ),
    "cgroup_bounded_shape_matches_and_agrees_unbounded_when_small": (
        ("oracle::cgroup_v2_line", "cgroupfs::cgroup_v2_path"),
        ("oracle::cgroup_v2_relative", "cgroupfs::cgroup_v2_relative"),
    ),
}

# New-symbol last segments: any IN-row target ending in one of these is a
# parser mapping and must carry test linkage (R1 fires on the target).
NEWS = {new.rsplit("::", 1)[-1] for pairs in TABLE.values() for _, new in pairs}

# #: KIND_TEST: exact kinds whose IN rows map to a replacement PARSER.
# kind -> ((line_re|None, sym_re|None, test, old), ...). A row cites one
# applicable entry's (test, old) plus a TABLE new matching its target.
# (stat-frame splits by idiom: rposition lines are the byte framers,
# rfind/rsplit_once lines feed the triple; overlay_row_for splits by
# enclosing lookup; fd_mount_id links the strict pair with the D2
# trim/strict delta documented in the row notes.)
KIND_TEST = {
    "parse_maps": ((None, None, "parse_maps_matches_the_oracle", "oracle::parse_maps"),),
    "mapped_path": ((None, None, "mapped_path_matches_the_oracle", "oracle::mapped_path"),),
    "executable_file_keys": ((None, None, "executable_keys_match_on_device_and_inode", "oracle::executable_file_keys"),),
    "stat-frame": (
        ("rposition", "^parse_task_state$", "byte_framers_match_the_oracle_including_non_utf8", "oracle::parse_task_state"),
        ("rposition", "^parse_task_start$", "byte_framers_match_the_oracle_including_non_utf8", "oracle::parse_task_start"),
        ("rfind|rsplit_once", None, "str_parsers_match_the_oracle_on_corpus_and_generated", "oracle::task_triple"),
    ),
    "parse_stat": ((None, None, "str_parsers_match_the_oracle_on_corpus_and_generated", "oracle::task_triple"),),
    "parse_task_state": ((None, None, "byte_framers_match_the_oracle_including_non_utf8", "oracle::parse_task_state"),),
    "parse_task_start": ((None, None, "byte_framers_match_the_oracle_including_non_utf8", "oracle::parse_task_start"),),
    "parse_stat_cpu_ms": ((None, None, "str_parsers_match_the_oracle_on_corpus_and_generated", "oracle::parse_stat_cpu_ms"),),
    "parse_statm_rss_kb": ((None, None, "statm_matches_the_oracle", "oracle::parse_statm_rss_kb"),),
    "start_time_from_stat": ((None, None, "str_parsers_match_the_oracle_on_corpus_and_generated", "oracle::start_time_from_stat"),),
    "stat_pair_from_stat": ((None, None, "str_parsers_match_the_oracle_on_corpus_and_generated", "oracle::stat_pair_from_stat"),),
    "stat_flags_from_stat_text": ((None, None, "str_parsers_match_the_oracle_on_corpus_and_generated", "oracle::stat_flags_from_stat_text"),),
    "stat_state_is_dead": ((None, None, "str_parsers_match_the_oracle_on_corpus_and_generated", "oracle::stat_state_is_dead"),),
    "stat_state_live_word": ((None, None, "str_parsers_match_the_oracle_on_corpus_and_generated", "oracle::stat_state_live_word"),),
    "Tgid-strip": ((None, None, "status_fields_match_the_oracle", "oracle::status_tgid"),),
    "Tgid-live": ((None, None, "status_fields_match_the_oracle", "oracle::status_tgid"),),
    "CapEff-strip": ((None, None, "status_fields_match_the_oracle", "oracle::parse_cap_eff"),),
    "CapEff-live": ((None, None, "status_fields_match_the_oracle", "oracle::parse_cap_eff"),),
    "CapEff-live-detailed": ((None, None, "status_fields_match_the_oracle", "oracle::parse_cap_eff"),),
    "Seccomp-strip": ((None, None, "status_fields_match_the_oracle", "oracle::seccomp_value"),),
    "Seccomp_filters-strip": ((None, None, "status_fields_match_the_oracle", "oracle::seccomp_filters"),),
    "Threads-strip": ((None, None, "status_fields_match_the_oracle", "oracle::status_threads"),),
    "nspid_field": ((None, None, "status_fields_match_the_oracle", "oracle::parse_nspid"),),
    "parse_nspid": ((None, None, "status_fields_match_the_oracle", "oracle::parse_nspid"),),
    "nspid_is_container_init": ((None, None, "status_fields_match_the_oracle", "oracle::nspid_is_container_init"),),
    "parse_status_hwm_kb": ((None, None, "status_fields_match_the_oracle", "oracle::parse_status_hwm_kb"),),
    "parse_io_bytes": ((None, None, "io_bytes_match_the_oracle_including_the_colon_rule", "oracle::parse_io_bytes"),),
    "self_rss_hwm_kb": ((None, None, "status_fields_match_the_oracle", "oracle::rss_hwm_kb"),),
    "RssHwm-live": ((None, None, "status_fields_match_the_oracle", "oracle::rss_hwm_kb"),),
    "RssHwm-inline-key": ((None, None, "status_fields_match_the_oracle", "oracle::rss_hwm_kb"),),
    "parse_cgroup_v2_relative": ((None, None, "cgroup_bounded_shape_matches_and_agrees_unbounded_when_small", "oracle::cgroup_v2_relative"),),
    "cgroup-0sep": ((None, None, "cgroup_bounded_shape_matches_and_agrees_unbounded_when_small", "oracle::cgroup_v2_line"),),
    "fdinfo-mntid-strict": ((None, None, "fdinfo_matches_strict_and_pins_the_trim_delta", "oracle::fd_mount_id_text"),),
    "fdinfo-mntid-trim": ((None, None, "fdinfo_matches_strict_and_pins_the_trim_delta", "oracle::fd_mount_id_text"),),
    "fd_mount_id": ((None, None, "fdinfo_matches_strict_and_pins_the_trim_delta", "oracle::fd_mount_id_text"),),
    "fdinfo-Pid": ((None, None, "fdinfo_pid_matches_trim_and_pins_the_split_delta", "oracle::fdinfo_pid"),),
    "FdinfoPid-live": ((None, None, "fdinfo_pid_matches_trim_and_pins_the_split_delta", "oracle::fdinfo_pid"),),
    "FdinfoPid-signed-live": ((None, None, "fdinfo_signed_pid_preserves_the_census_sentinel", "oracle::fdinfo_pid_signed"),),
    "FdinfoMountId-first-live": ((None, None, "cold_mount_id_preserves_first_field_and_does_not_skip_refusals", "oracle::cold_mnt_id"),),
    "parse_pid_ns_link": ((None, None, "ns_pid_shape_matches_exactly", "oracle::parse_pid_ns_link"),),
    "parse_user_ns_link": ((None, None, "user_ns_shape_matches_frozen_parse", "oracle::parse_user_ns_link"),),
    "parse_mount_identity": ((None, None, "pure_lookups_match_the_oracle", "oracle_pure::parse_mount_identity"),),
    "unescape_mountinfo_field": ((None, None, "unescape_shapes_match_including_the_overflow_edge", "oracle_pure::unescape_mountinfo_field"),),
    "unescape_mountinfo": ((None, None, "unescape_shapes_match_including_the_overflow_edge", "oracle_pure::unescape_mountinfo"),),
    "overlay_row_for": (
        (None, "^overlay_row_for$", "pure_lookups_match_the_oracle", "oracle_pure::upper_rooted_candidate_from_mountinfo"),
        (None, "^lower_rooted_candidates_from_mountinfo$", "pure_lookups_match_the_oracle", "oracle_pure::lower_rooted_candidates_from_mountinfo"),
        (None, "^upper_rooted_candidate_from_mountinfo$", "pure_lookups_match_the_oracle", "oracle_pure::upper_rooted_candidate_from_mountinfo"),
    ),
    "overlay_upperdir": ((None, None, "pure_lookups_match_the_oracle", "oracle_pure::upper_rooted_candidate_from_mountinfo"),),
    "overlay_lowerdirs": ((None, None, "pure_lookups_match_the_oracle", "oracle_pure::lower_rooted_candidates_from_mountinfo"),),
    "lower_candidates_from_mountinfo": ((None, None, "pure_lookups_match_the_oracle", "oracle_pure::lower_candidates_from_mountinfo"),),
    "lower_rooted_candidates_from_mountinfo": ((None, None, "pure_lookups_match_the_oracle", "oracle_pure::lower_rooted_candidates_from_mountinfo"),),
    "upper_rooted_candidate_from_mountinfo": ((None, None, "pure_lookups_match_the_oracle", "oracle_pure::upper_rooted_candidate_from_mountinfo"),),
    "mount_super_options": ((None, None, "pure_lookups_match_the_oracle", "oracle_pure::mount_super_options"),),
    "mount_super_options_for_tmpfs_device": ((None, None, "pure_lookups_match_the_oracle", "oracle_pure::mount_super_options_for_tmpfs_device"),),
    "tmpfs_row_super_options_for_device": ((None, None, "pure_lookups_match_the_oracle", "oracle_pure::mount_super_options_for_tmpfs_device"),),
}

# #: SITE_TEST: call-kind IN rows mapping to a replacement parser, keyed
# by exact site. (path, line) -> ((test, old), ...). Each entry was
# judged by reading the call: the read feeds the cited in-tree parse
# (an inline/custom parse with no exact row; reads feeding labeled
# parses stay OUT with a pointer to the exact row).
SITE_TEST = {
    # rss_bytes reads statm for a custom inline resident-pages parse
    # (split_whitespace().nth(1)) that switches to parse_statm_rss_kb.
    ("src/discovery/inventory_workload.rs", 431): (
        ("statm_matches_the_oracle", "oracle::parse_statm_rss_kb"),
    ),
}

# #: R3 allowlist: non-parser IN rows. (kind2, line_re|None,
# sym_re|None, targets). kind2 is the kind without evidence
# (`exact:<label>` or `call:<api>`). targets is a set of crate paths, or
# "DEFNAME" (target's last segment must equal the item defined on the
# cited line), or ("TMPL", fmt) with {sym} = the row symbol. A row
# passes iff some applicable entry's set (after resolution) contains
# its target. No applicable entry, or no R3 kind entry at all, fails.
R3 = (
    ("read_stat_bytes", None, None, {"stat::read_stat_bytes"}),
    ("PF_KTHREAD", None, None, {"stat::PF_KTHREAD"}),
    ("PF_EXITING", None, None, {"stat::PF_EXITING"}),
    ("MapIndex::new", None, None, {"maps::MapIndex::new"}),
    ("ObjectKey::of", None, None, {"maps::ObjectKey::of"}),
    ("Device::from_kdev", None, None, {"maps::Device::from_kdev"}),
    ("Device::to_kdev", None, None, {"maps::Device::to_kdev"}),
    ("maps-resolve", None, None, {"maps::resolve"}),
    ("maps-types-def", None, None, "DEFNAME"),
    ("read_maps_with_limits", None, None, {"maps_read::read_maps_with_limits"}),
    ("read_maps_bytes_with_buffers", None, None, {"maps_read::read_maps_with_limits"}),
    ("read_maps_or_refuse_with_buffers", None, None, {"maps_read::read_maps_or_refuse_with_buffers"}),
    ("read_maps_or_refuse", None, None, {"maps_read::read_maps_or_refuse"}),
    ("read_maps_checked", None, None, {"maps_read::read_maps_checked"}),
    ("read_self_maps_key_for_reader", None, None, {"maps_read::read_self_maps_key_for_reader"}),
    ("read_self_maps_key_for", None, None, {"maps_read::read_self_maps_key_for"}),
    ("parse_probed_maps_line", None, None, {"maps_read::read_self_maps_key_for_reader"}),
    ("maps-budget-types-def", None, None, "DEFNAME"),
    ("maps-consts-def", None, None, "DEFNAME"),
    ("read_mountinfo_with", None, None, {"mountinfo::read_mountinfo_with"}),
    ("read_mountinfo_resumable_with", None, None, {"mountinfo::read_mountinfo_resumable_with"}),
    ("read_mountinfo_resumable", None, None, {"mountinfo::read_mountinfo_resumable"}),
    ("read_mountinfo", None, None, {"mountinfo::read_mountinfo"}),
    ("read_mountinfo_pass", None, "^read_mountinfo_with$", {"mountinfo::read_mountinfo_with"}),
    ("read_mountinfo_pass", None, "^read_mountinfo_resumable_with$", {"mountinfo::read_mountinfo_resumable_with"}),
    ("read_mountinfo_pass", None, "^read_mountinfo_pass$", {"mountinfo::read_mountinfo_resumable_with"}),
    ("scan_mountinfo_segment", None, None, {"mountinfo::read_mountinfo_resumable_with"}),
    ("drain_mountinfo_segment", None, None, {"mountinfo::read_mountinfo_resumable_with"}),
    ("mountinfo_stop_parks", None, None, {"mountinfo::read_mountinfo_resumable_with"}),
    ("MountinfoProgress-use", None, None, {"mountinfo::MountinfoProgress"}),
    ("Mountinfo-types-def", "Mountinfo(Utf8|Bound)", None, {"mountinfo::read_mountinfo_resumable_with"}),
    ("Mountinfo-types-def", "Mountinfo(Progress|Step)", None, "DEFNAME"),
    ("MountinfoStep-variant", None, None, {"mountinfo::MountinfoStep"}),
    ("MountinfoBound-variant", "OneShot", "^read_mountinfo_with$", {"mountinfo::read_mountinfo_with"}),
    ("MountinfoBound-variant", "OneShot", "^read_mountinfo_pass$", {"mountinfo::read_mountinfo_resumable_with"}),
    ("MountinfoBound-variant", "Resumable", None, {"mountinfo::read_mountinfo_resumable_with"}),
    ("mountinfo-consts-def", None, None, "DEFNAME"),
    ("MeteredFile-open", "MeteredFile::directory", None, {"metered::MeteredFile::directory"}),
    ("MeteredFile-open", "MeteredFile::open", None, {"metered::MeteredFile::open"}),
    ("find_line", None, None, {"metered::find_line"}),
    ("read_record", None, None, {"metered::read_record"}),
    ("readlink_once", None, None, {"metered::readlink_once"}),
    ("poll_ready_once", None, None, {"metered::poll_ready_once"}),
    ("metered-fstat", None, None, {"metered::fstat"}),
    ("pread_once", None, None, {"metered::pread_once"}),
    ("fstatfs", None, None, {"metered::fstatfs"}),
    ("stat_path", None, None, {"metered::stat_path"}),
    ("statx_path", None, None, {"metered::statx_path"}),
    ("dirent_names", None, None, {"metered::dirent_names"}),
    ("pid_absent", None, None, {"metered::pid_absent"}),
    ("metered_start_time", None, None, {"metered::metered_start_time"}),
    ("Unproven-ctor", "Unproven::invalid", None, {"metered::Unproven"}),
    ("Unproven-ctor", "Unproven::new", None, {"metered::Unproven::new"}),
    ("Unproven-routing", "entry_absent", None, {"metered::Unproven::entry_absent"}),
    ("Unproven-routing", "denied", None, {"metered::Unproven::denied"}),
    ("metered-native", None, "^(open|directory|getdents|read)$", ("TMPL", "metered::MeteredFile::{sym}")),
    ("metered-native", None, "^drop$", {"metered::MeteredFile"}),
    ("metered-native", None, "^(readlink_once|poll_ready_once|fstat|pread_once|fstatfs|stat_path|statx_path|pid_absent)$", ("TMPL", "metered::{sym}")),
    ("Statx-def", None, None, "DEFNAME"),
    ("LinkRead-variant", None, None, {"metered::LinkRead"}),
    ("NativeOp-variant", None, None, {"metered::NativeOp"}),
    ("MAX_ROW_BYTES-def", None, None, "DEFNAME"),
    ("read_cgroup_text", None, None, {"cgroup::read_cgroup_text"}),
    ("open_proc_dir", None, None, {"proc_dir::ProcDir::open"}),
    ("relative_proc_open", None, None, {"proc_dir::ProcDir::open_entry"}),
    ("open_relative-retained", r",\s*false\s*\)", None, {"proc_dir::ProcDir::open_entry"}),
    ("open_relative-retained", r",\s*true\s*\)", None, {"proc_dir::ProcDir::open_entry_dir"}),
    ("open_relative-retained", r"fn\s+open_relative", None, {"proc_dir::ProcDir::open_entry", "proc_dir::ProcDir::open_entry_dir"}),
    ("open_follow_relative", None, None, {"proc_dir::ProcDir::open_entry_follow"}),
    ("open_maps", None, None, {"proc_dir::ProcDir::open_entry"}),
    ("read_relative", None, None, {"proc_dir::read_limited_text"}),
    ("read_relative_io", None, None, {"proc_dir::read_limited_text"}),
    ("call:open", None, None, {"proc_dir::ProcDir::open"}),
    ("call:libc-open", None, "^open$", {"metered::MeteredFile::open"}),
    ("call:libc-open", None, "^directory$", {"metered::MeteredFile::directory"}),
    ("call:libc-openat", None, "^open_mapped_file$", {"proc_dir::ProcDir::open_entry_follow"}),
    ("call:libc-openat", None, "^open_task_dir$", {"proc_dir::ProcDir::open_entry"}),
    ("call:read_to_string", None, "^mapping_file_key$", {"mountinfo::read_mountinfo"}),
    ("call:libc-fstat", None, "^fstat$", {"metered::fstat"}),
    ("call:scopekit-fstat", None, None, {"metered::fstat"}),
    ("call:scopekit-fstatfs", None, None, {"metered::fstatfs"}),
    ("call:libc-syscall-getdents64", None, "^getdents$", {"metered::MeteredFile::getdents"}),
)

# #: OUT_OK: exact labels whose OUT rows are legitimate (dual-use kinds:
# seams, cgroup-walker namesakes, dissolved dispatch, dropped consts,
# synthetic-input idioms). Every other exact label is MUST_SWITCH: an
# OUT row with that kind fails. Call kinds are always OUT-eligible.
OUT_OK = frozenset({
    "maps-reexport",
    "read_mountinfo",
    "open_maps",
    "open_relative-cgroup",
    "metered-native",
    "c_path-def",
    "nspid_field",
    "mountinfo-consts-def",
    "cgroup-0sep",
    "NativeOp-variant",
})

# #: SELF_ROWS: this crate's own prod reads (lane src/, API-enumerated).
# (path, line) -> target: the ported item the read implements. A lane-src
# IN row must cite exactly its SELF triple; OUT rows in lane src/ fail.
SELF_ROWS = {
    ("crates/shared/scopekit-procfs/src/maps_read.rs", 404): "maps_read::read_self_maps_key_for",
    ("crates/shared/scopekit-procfs/src/metered.rs", 196): "metered::MeteredFile::open",
    ("crates/shared/scopekit-procfs/src/metered.rs", 217): "metered::MeteredFile::directory",
    ("crates/shared/scopekit-procfs/src/metered.rs", 237): "metered::MeteredFile::getdents",
    ("crates/shared/scopekit-procfs/src/metered.rs", 393): "metered::readlink_once",
    ("crates/shared/scopekit-procfs/src/metered.rs", 444): "metered::fstat",
    ("crates/shared/scopekit-procfs/src/metered.rs", 473): "metered::pread_once",
    ("crates/shared/scopekit-procfs/src/metered.rs", 487): "metered::fstatfs",
    ("crates/shared/scopekit-procfs/src/metered.rs", 509): "metered::stat_path",
    ("crates/shared/scopekit-procfs/src/metered.rs", 572): "metered::statx_path",
    ("crates/shared/scopekit-procfs/src/proc_dir.rs", 85): "proc_dir::ProcDir::open_at_root",
    ("crates/shared/scopekit-procfs/src/proc_dir.rs", 149): "proc_dir::ProcDir::open_entry",
    ("crates/shared/scopekit-procfs/src/metered.rs", 254): "metered::MeteredFile::read",
    ("crates/shared/scopekit-procfs/src/metered.rs", 266): "metered::MeteredFile",
    ("crates/shared/scopekit-procfs/src/metered.rs", 424): "metered::poll_ready_once",
    ("crates/shared/scopekit-procfs/src/metered.rs", 461): "metered::pread_once",
    ("crates/shared/scopekit-procfs/src/metered.rs", 617): "metered::pid_absent",
    ("crates/shared/scopekit-procfs/src/metered.rs", 627): "metered::pid_absent",
}

KNOWN_CALL_TAGS = frozenset(
    list(RESOLVED_API.values()) + [t for t, _ in WRAPPERS.values()]
    + [t for t, _ in METHOD_API.values()]
    + ["call:opaque", "call:unresolved", "call:ambiguous",
       "call:libc-unknown", "call:nix-unknown"])

# #: DEVTOOLS_READS: every read-API call in crates/devtools/ prod code,
# keyed (path, enclosing-symbol, kind-tag) -> (expected count, reason).
# Devtools are argv-driven offline tools outside product scope (explicit
# fix5 boundary exception): their reads need no CALLERS.md rows, but
# each must be judged once here, and none may carry /proc-domain
# markers (those fail unconditionally). Counts keep the list honest.
DEVTOOLS_READS = {
    ("crates/devtools/call-extract/src/extract.rs", "extract_file", "call:read"): (
        1, "reads argv-given source files only",
    ),
    ("crates/devtools/cutscan/src/lib.rs", "depcheck", "call:read_to_string"): (
        1, "reads the argv-given depinfo file",
    ),
    ("crates/devtools/cutscan/src/lib.rs", "parse", "call:read_to_string"): (
        1, "reads argv-given source files",
    ),
    ("crates/devtools/cutscan/src/main.rs", "main", "call:read_to_string"): (
        1, "reads the argv-given source file",
    ),
    ("crates/devtools/cutscan/src/main.rs", "read_allowlist", "call:read_to_string"): (
        1, "reads the argv-given allowlist file",
    ),
    ("crates/devtools/cutscan/src/mods.rs", "canon_path", "call:canonicalize"): (
        1, "canonicalizes paths under the argv-given source root",
    ),
    ("crates/devtools/cutscan/src/mods.rs", "check_scanner_census", "call:read_to_string"): (
        1, "reads source files under the argv-given root for the census",
    ),
    ("crates/devtools/cutscan/src/mods.rs", "closure_files_lenient", "call:is_file"): (
        1, "probes crate-root files under the argv-given source root",
    ),
    ("crates/devtools/cutscan/src/mods.rs", "collect_lenient", "call:is_file"): (
        3, "probes candidate files under the argv-given source root",
    ),
    ("crates/devtools/cutscan/src/mods.rs", "collect_lenient", "call:read_to_string"): (
        1, "reads source files under the argv-given root",
    ),
    ("crates/devtools/cutscan/src/mods.rs", "display_path", "call:canonicalize"): (
        1, "canonicalizes the argv-given source root for display",
    ),
    ("crates/devtools/movecheck/src/fmtnorm.rs", "resolve_from", "call:is_file"): (
        2, "probes rustfmt candidates on PATH",
    ),
    ("crates/devtools/movecheck/src/lib.rs", "read_source", "call:read_to_string"): (
        1, "reads argv-given source files",
    ),
    ("crates/devtools/regroup/src/cargo.rs", "resolve_span_file", "call:canonicalize"): (
        2, "canonicalizes cargo-reported spans under the argv-given tree",
    ),
    ("crates/devtools/regroup/src/files.rs", "rust_files", "call:is_dir"): (
        1, "walks the argv-given tree for .rs files",
    ),
    ("crates/devtools/regroup/src/files.rs", "rust_files", "call:is_file"): (
        1, "walks the argv-given tree for .rs files",
    ),
    ("crates/devtools/regroup/src/files.rs", "rust_files", "call:read_dir"): (
        1, "walks the argv-given tree for .rs files",
    ),
    ("crates/devtools/regroup/src/lib.rs", "read_text", "call:read_to_string"): (
        1, "reads argv-given source files",
    ),
    ("crates/devtools/regroup/src/plan.rs", "plan_with", "call:is_file"): (
        1, "probes owner files under the argv-given tree",
    ),
    ("crates/devtools/regroup/src/verify.rs", "check_non_rust", "call:read"): (
        2, "reads base/head files under argv-given trees for comparison",
    ),
    ("crates/devtools/regroup/src/verify.rs", "verify_files", "call:is_dir"): (
        1, "walks the argv-given tree",
    ),
    ("crates/devtools/regroup/src/verify.rs", "verify_files", "call:is_file"): (
        1, "walks the argv-given tree",
    ),
    ("crates/devtools/regroup/src/verify.rs", "verify_files", "call:read_dir"): (
        1, "walks the argv-given tree",
    ),
    ("crates/devtools/split-tool/src/dispatch.rs", "run", "call:read_to_string"): (
        1, "reads the input source file for the offline test ID inventory",
    ),
    ("crates/devtools/split-tool/src/dispatch.rs", "split_child_items", "call:read_to_string"): (
        1, "reads one declared split child of the argv-given test file (split-from header checked, path confined to the file's directory)",
    ),
}

# #: UNTABLED_READERS: triage of every wrapper-candidate the §6b survey
# flags (a parameter reaching a read call's arguments, directly or by
# delegation to a tabled/ported/held reader). (path, name) -> category:
#   ported: exact-covered; moves to the crate (inner reads enumerated).
#   domain: domain reader; call sites uniformly staying (no per-site
#     judgment needed); inner reads rowed.
#   pid: pid-domain reader (pid selects /proc/{pid}, fixed entry).
#   output: output-tree walker/writer (never /proc).
#   fixture: probe/fixture scaffolding.
#   sandbox: discover-process sandbox plumbing.
#   self: method reading via self-held domain state.
#   tool: host tooling probe (doctor/sysctl/btf/capability).
#   delegate: staying delegator/impl detail (private or domain).
# Tabled wrappers need no pin. The guard fails on any unpinned
# candidate or stale pin, so the table stays complete.
UNTABLED_CATEGORIES = frozenset({
    "ported", "domain", "pid", "output", "fixture", "sandbox",
    "self", "tool", "delegate",
})
UNTABLED_READERS = {
    ("crates/discover/src/discover.rs", "discover"): "sandbox",
    ("crates/discover/src/discover.rs", "discover_with_budget"): "sandbox",
    ("crates/discover/src/discover.rs", "discover_with_self_memory"): "sandbox",
    ("crates/discover/src/discover.rs", "dlopen_with_sibling_fallback"): "sandbox",
    ("crates/discover/src/discover.rs", "identity_and_key"): "sandbox",
    ("crates/discover/src/discover.rs", "loaded_module_key"): "sandbox",
    ("crates/discover/src/discover.rs", "loaded_module_key_with_probe"): "sandbox",
    ("crates/discover/src/discover.rs", "preload_sibling_dependencies"): "sandbox",
    ("crates/discover/src/discover.rs", "provenance_objects"): "sandbox",
    ("crates/discover/src/discover.rs", "resolve"): "sandbox",
    ("crates/discover/src/discover.rs", "selection_acquisition"): "sandbox",
    ("crates/discover/src/discover.rs", "selection_bracket"): "sandbox",
    ("crates/discover/src/discover.rs", "sibling_is_usable"): "sandbox",
    ("crates/discover/src/discover.rs", "stable_selection_maps"): "sandbox",
    ("crates/discover/src/discover.rs", "stable_selection_maps_with_probe"): "sandbox",
    ("crates/discover/src/discover.rs", "validated_identity"): "sandbox",
    ("crates/discover/src/discover.rs", "validated_identity_with_probe"): "sandbox",
    ("crates/discover/src/isolation.rs", "open_output_dir"): "sandbox",
    ("crates/discover/src/isolation.rs", "open_rule_path"): "sandbox",
    ("crates/discover/src/main.rs", "collect_proc_fd_snapshot"): "sandbox",
    ("crates/discover/src/main.rs", "publish_manifest"): "sandbox",
    ("crates/discover/src/main.rs", "write_private_atomically"): "sandbox",
    ("crates/discover/src/main.rs", "write_private_atomically_with"): "sandbox",
    ("crates/manifest/src/identity.rs", "inspect_file"): "delegate",
    ("crates/manifest/src/identity.rs", "inspect_file_with_reader"): "delegate",
    ("crates/manifest/src/identity.rs", "inspect_file_with_reader_exporting"): "delegate",
    ("crates/manifest/src/identity.rs", "read_object_bytes"): "delegate",
    ("crates/manifest/src/identity.rs", "read_object_bytes_with"): "domain",
    ("crates/manifest/src/identity.rs", "fd_mount_id"): "ported",
    ("crates/manifest/src/identity.rs", "identify"): "delegate",
    ("crates/manifest/src/identity.rs", "mapping_file_key"): "domain",
    ("crates/manifest/src/identity.rs", "mapping_file_key_in_mountinfo"): "domain",
    ("crates/shared/scopekit-cgroup/oracle/src/main.rs", "relative_proc_open"): "fixture",
    ("crates/shared/scopekit-cgroup/oracle/src/main.rs", "run_area"): "fixture",
    ("crates/shared/scopekit-cgroup/oracle/src/mem_area.rs", "run_retained"): "fixture",
    ("crates/shared/scopekit-cgroup/oracle/src/walk_area.rs", "build_tree"): "fixture",
    ("crates/shared/scopekit-cgroup/oracle/src/walk_area.rs", "cleanup"): "fixture",
    ("crates/shared/scopekit-cgroup/oracle/src/walk_area.rs", "run_walk"): "fixture",
    ("crates/shared/scopekit-cgroup/oracle/src/walk_area.rs", "shape_hash"): "fixture",
    ("crates/shared/scopekit-cgroup/src/walk/discover.rs", "next_candidates"): "domain",
    ("crates/shared/scopekit-cgroup/src/walk/discover.rs", "walk_inner"): "domain",
    ("crates/shared/scopekit-cgroup/src/walk/sample.rs", "sample_inner"): "domain",
    ("crates/shared/scopekit-cgroup/src/walk/sample.rs", "sample_members"): "domain",
    ("crates/shared/scopekit-cgroup/src/walk/stream.rs", "locator"): "domain",
    ("crates/shared/scopekit-cgroup/src/walk/stream.rs", "open_members"): "domain",
    ("crates/shared/scopekit-cgroup/src/walk/stream.rs", "open_relative"): "domain",
    ("crates/shared/scopekit-cgroup/src/walk/stream.rs", "peek"): "domain",
    ("crates/shared/scopekit-cgroup/src/walk/stream.rs", "validate"): "domain",
    ("crates/shared/scopekit-credit/oracle/src/oracle_common.rs", "load"): "fixture",
    ("crates/shared/scopekit-elf/oracle/src/oracle_elf_needed.rs", "emit"): "fixture",
    ("crates/shared/scopekit-elf/oracle/src/oracle_engine_elf.rs", "emit_interp"): "fixture",
    ("crates/shared/scopekit-elf/oracle/src/oracle_engine_elf.rs", "emit_loader_state"): "fixture",
    ("crates/shared/scopekit-elf/oracle/src/oracle_engine_layout.rs", "emit"): "fixture",
    ("crates/shared/scopekit-elf/oracle/src/oracle_fanotify_elf.rs", "emit"): "fixture",
    ("crates/shared/scopekit-elf/oracle/src/oracle_run_elf.rs", "emit"): "fixture",
    ("crates/shared/scopekit-elf/src/mapped.rs", "read_raw_scan_facts_bounded"): "delegate",
    ("crates/shared/scopekit-elf/src/exports.rs", "raw_scan_facts_from_bytes"): "delegate",
    ("crates/shared/scopekit-elf/src/mapped.rs", "needed_libraries"): "delegate",
    ("crates/shared/scopekit-elf/src/mapped.rs", "read_export_facts"): "delegate",
    ("crates/shared/scopekit-elf/src/mapped.rs", "read_export_facts_bounded"): "delegate",
    ("crates/shared/scopekit-elf/src/owner/elf_agreement.rs", "dynamic_symbol_views_agree"): "delegate",
    ("crates/shared/scopekit-elf/src/owner/elf_agreement.rs", "exports_proof_within_prefix"): "delegate",
    ("crates/shared/scopekit-elf/src/owner/elf_agreement.rs", "found_exports_resolve_within_prefix"): "delegate",
    ("crates/shared/scopekit-elf/src/owner/elf_agreement.rs", "found_names_resolve"): "delegate",
    ("crates/shared/scopekit-elf/src/owner/elf_exports.rs", "export_facts_from_bytes"): "delegate",
    ("crates/shared/scopekit-elf/src/owner/elf_exports.rs", "export_facts_scattered"): "delegate",
    ("crates/shared/scopekit-elf/src/owner/elf_exports.rs", "exports_matching"): "delegate",
    ("crates/shared/scopekit-elf/src/owner/elf_exports.rs", "exports_matching_bounded"): "delegate",
    ("crates/shared/scopekit-elf/src/owner/elf_exports.rs", "read_export_facts"): "delegate",
    ("crates/shared/scopekit-elf/src/owner/elf_exports.rs", "read_export_facts_bounded"): "delegate",
    ("crates/shared/scopekit-elf/src/owner/elf_exports.rs", "read_export_facts_inner"): "delegate",
    ("crates/shared/scopekit-elf/src/owner/elf_hash.rs", "chain_word"): "delegate",
    ("crates/shared/scopekit-elf/src/owner/elf_hash.rs", "gnu_count_from_parsed"): "delegate",
    ("crates/shared/scopekit-elf/src/owner/elf_hash.rs", "gnu_resolve_from_parsed"): "delegate",
    ("crates/shared/scopekit-elf/src/owner/elf_hash.rs", "parse_gnu_table"): "delegate",
    ("crates/shared/scopekit-elf/src/owner/elf_hash.rs", "parse_sysv_table"): "delegate",
    ("crates/shared/scopekit-elf/src/owner/elf_hash.rs", "read"): "delegate",
    ("crates/shared/scopekit-elf/src/owner/elf_needed.rs", "needed_libraries"): "delegate",
    ("crates/shared/scopekit-elf/src/owner/elf_needed.rs", "needed_libraries_from_bytes"): "delegate",
    ("crates/shared/scopekit-elf/src/owner/elf_needed.rs", "needed_libraries_scattered"): "delegate",
    ("crates/shared/scopekit-elf/src/owner/elf_rawscan.rs", "raw_scan_facts_from_bytes_with_names"): "delegate",
    ("crates/shared/scopekit-elf/src/owner/elf_rawscan.rs", "read_raw_scan_facts_bounded"): "delegate",
    ("crates/shared/scopekit-elf/src/owner/elf_rawscan.rs", "read_raw_scan_facts_bounded_with_reader"): "delegate",
    ("crates/shared/scopekit-elf/src/owner/elf_snapshot.rs", "raw_scan_facts"): "delegate",
    ("crates/shared/scopekit-elf/src/owner/elf_snapshot.rs", "read"): "delegate",
    ("crates/shared/scopekit-elf/src/owner/elf_snapshot.rs", "read_bounded"): "delegate",
    ("crates/shared/scopekit-elf/src/owner/elf_snapshot.rs", "read_capped_with_reader"): "delegate",
    ("crates/shared/scopekit-elf/src/owner/elf_snapshot.rs", "read_with_reader"): "delegate",
    ("crates/shared/scopekit-elf/src/owner/elf_tables.rs", "entry_file_offset"): "delegate",
    ("crates/shared/scopekit-elf/src/owner/elf_tables.rs", "raw_scan_facts_from_bytes"): "delegate",
    ("crates/shared/scopekit-elf/src/owner/elf_tables.rs", "symbol_file_offset"): "delegate",
    ("crates/shared/scopekit-elf/src/owner/elf_tables.rs", "symbol_file_offset_bounded"): "delegate",
    ("crates/shared/scopekit-elf/src/owner/identity.rs", "read_object_bytes"): "delegate",
    ("crates/shared/scopekit-elf/src/owner/identity.rs", "read_object_bytes_capped"): "domain",
    ("crates/shared/scopekit-elf/src/owner/identity.rs", "read_object_bytes_capped_inner"): "domain",
    ("crates/shared/scopekit-elf/src/owner/identity.rs", "read_object_bytes_with"): "domain",
    ("crates/shared/scopekit-elf/src/owner/identity.rs", "read_object_bytes_with_inner"): "domain",
    ("crates/shared/scopekit-elf/src/owner/ranged.rs", "fetch_ranged_elf"): "delegate",
    ("crates/shared/scopekit-elf/src/owner/ranged.rs", "fetch_ranged_elf_with_proof"): "delegate",
    ("crates/shared/scopekit-elf/src/owner/ranged.rs", "open"): "delegate",
    ("crates/shared/scopekit-elf/src/owner/ranged_walk.rs", "ranged_dynamic_agreement"): "delegate",
    ("crates/shared/scopekit-elf/src/owner/ranged_walk.rs", "ranged_found_exports_resolve"): "delegate",
    ("crates/shared/scopekit-elf/src/snapshot.rs", "raw_scan_facts"): "delegate",
    ("crates/shared/scopekit-hostenv/src/fd.rs", "sample_in"): "delegate",
    # scopekit-identity file module: the same four readers as the app
    # owner's pins above (`file_proofs_keys.rs`), same categories.
    # map_files_identity/open/self_mapped_file read a /proc/{pid} (or
    # /proc/self) map_files entry through fixed-shape names; the inner
    # reads are the rowed fstatat/open/stat calls. self_mapped_identity
    # only delegates to self_mapped_file (the app twin is cfg(test)).
    ("crates/shared/scopekit-identity/src/file/map_files.rs", "identity"): "self",
    ("crates/shared/scopekit-identity/src/file/map_files.rs", "map_files_entry_file"): "delegate",
    ("crates/shared/scopekit-identity/src/file/map_files.rs", "map_files_identity"): "domain",
    ("crates/shared/scopekit-identity/src/file/map_files.rs", "open"): "domain",
    ("crates/shared/scopekit-identity/src/file/map_files.rs", "self_mapped_file"): "domain",
    ("crates/shared/scopekit-identity/src/file/map_files.rs", "self_mapped_identity"): "delegate",
    ("src/app_hint.rs", "read_cgroup_text"): "domain",
    ("src/app_hint.rs", "read_cmdline_once"): "domain",
    ("src/app_hint.rs", "read_cmdline_prefix"): "domain",
    ("src/app_hint.rs", "read_comm"): "domain",
    ("src/app_hint.rs", "sample_for_pid"): "domain",
    ("src/app_hint.rs", "sample_for_pid_with_proc"): "delegate",
    ("src/app_hint.rs", "sample_for_pid_with_proc_hook"): "delegate",
    ("src/attach/host_btf.rs", "cached"): "tool",
    ("src/attach/identity_iter/reader.rs", "drive_read_run"): "delegate",
    ("src/attach/session.rs", "attach_plan"): "domain",
    ("src/attach/probes_single.rs", "attach_targets"): "domain",
    ("src/attach/snapshot.rs", "eligible_slot_with"): "delegate",
    ("src/attach/session.rs", "freeze_object_table_with"): "self",
    ("src/attach/session.rs", "prepare_completed_rearm"): "self",
    ("src/attach/session.rs", "prepare_preservation"): "self",
    ("src/attach/links.rs", "replace_targets"): "domain",
    ("src/attach/links.rs", "detach_links"): "domain",
    ("src/attach/links.rs", "detach_links_with_ended"): "domain",
    ("src/attach/session.rs", "seal_attached_subset_from_programs"): "domain",
    ("src/attach/session.rs", "seal_attached_subset_native"): "domain",
    ("src/attach/snapshot.rs", "semantic_receipt_readback_range"): "delegate",
    ("src/attach/snapshot.rs", "semantic_receipt_readback_stride"): "delegate",
    ("src/attach/snapshot.rs", "semantic_receipt_state"): "domain",
    ("src/attach/snapshot.rs", "semantic_receipt_target"): "delegate",
    ("src/attach/session.rs", "start_attested"): "domain",
    ("src/attach/session.rs", "start_on_backend"): "domain",
    ("src/attach/session.rs", "validate_completed_rearm"): "self",
    ("src/attach/session.rs", "validate_preservation"): "self",
    ("src/attach/session.rs", "validate_semantic_set"): "self",
    ("src/attach/session.rs", "validate_with"): "delegate",
    ("src/attach/counter_banks/io.rs", "attach_inactive"): "domain",
    ("src/attach/counter_banks/io.rs", "retire_links"): "domain",
    ("src/attach/counter_banks/collect.rs", "counter_bank_view"): "self",
    ("src/attach/counter_banks/collect.rs", "published_snapshot"): "self",
    ("src/attach/counter_banks/collect.rs", "reserve_detail_window"): "domain",
    ("src/attach/counter_banks/collect.rs", "reserve_gate_window"): "domain",
    ("src/attach/counter_banks/directory.rs", "retained_binding"): "domain",
    ("src/attach/counter_banks/io.rs", "stage_counter_banks"): "domain",
    ("src/attach/counter_banks/io.rs", "stage_counter_growth"): "domain",
    ("src/attach/counter_banks/directory.rs", "stage_with"): "delegate",
    ("src/attach/counter_banks/directory.rs", "stage_with_checked"): "delegate",
    ("src/attach/counter_banks/directory.rs", "stage_with_detailed"): "delegate",
    ("src/attach/counter_banks/collect.rs", "validate_binding"): "self",
    ("src/attach/counter_banks/collect.rs", "validate_plan"): "self",
    ("src/attach/counter_banks/directory.rs", "validate_provider_union"): "domain",
    ("src/attach/counter_banks/io.rs", "validate_targets"): "domain",
    ("src/attach/counter_banks/io.rs", "validate_targets_detailed"): "domain",
    ("src/attach/counter_banks/io.rs", "verify_candidate"): "domain",
    ("src/attach/detailed_identity.rs", "confirm_cgroup"): "domain",
    ("src/attach/detailed_identity.rs", "confirm_cgroup_from"): "domain",
    ("src/attach/detailed_identity.rs", "cookie"): "domain",
    ("src/attach/detailed_identity.rs", "cookie_from"): "domain",
    ("src/attach/detailed_identity.rs", "sample"): "domain",
    ("src/attach/detailed_identity.rs", "sample_cgroup"): "domain",
    ("src/attach/detailed_identity.rs", "sample_cgroup_from"): "domain",
    ("src/attach/detailed_identity.rs", "sample_from"): "domain",
    ("src/attach/detailed_identity.rs", "sample_identity"): "domain",
    ("src/attach/detailed_identity.rs", "trace_cookie"): "domain",
    ("src/attach/detailed_identity/sample_sources.rs", "birth"): "self",
    ("src/attach/detailed_identity/sample_sources.rs", "link"): "self",
    ("src/attach/detailed_identity/sample_sources.rs", "namespace"): "self",
    ("src/attach/detailed_identity/sample_sources.rs", "stat"): "self",
    ("src/attach/global_retirement.rs", "select"): "domain",
    ("src/attach/global_retirement.rs", "held_inodes_unique"): "domain",
    ("src/attach/global_retirement.rs", "point_evidence"): "domain",
    ("src/attach/global_retirement.rs", "publish_selection"): "domain",
    ("src/attach/global_retirement.rs", "retire_selected"): "domain",
    ("src/attach/global_retirement.rs", "select_retained"): "domain",
    ("src/attach/global_retirement_fixture.rs", "retire"): "fixture",
    ("src/attach/native_retirement.rs", "begin_with"): "domain",
    ("src/attach/native_retirement_fixture.rs", "begin"): "fixture",
    ("src/attach/probes_multi.rs", "detach_dynamic_context"): "domain",
    ("src/attach/retire.rs", "begin_global_static_retirement"): "domain",
    ("src/attach/retire.rs", "detach_ended_pid_slots"): "domain",
    ("src/attach/retire.rs", "detach_failed_slots"): "domain",
    ("src/attach/retire.rs", "detach_slots"): "domain",
    ("src/attach/retire.rs", "detach_slots_with_ended"): "domain",
    ("src/attach/retire.rs", "rebuild_affected_groups"): "domain",
    ("src/attach/host_btf.rs", "read_btf"): "tool",
    ("src/attach/identity_iter/probe.rs", "run_functional_probe"): "domain",
    ("src/attach/identity_iter/probe.rs", "spawn_exec_mapping_child"): "domain",
    ("src/attach/identity_iter/probe.rs", "write_probe_fixture"): "fixture",
    ("src/attach/image_bank_proof.rs", "mount_bpffs"): "fixture",
    ("src/attach/image_bank_proof.rs", "unmount_bpffs"): "fixture",
    ("src/attach/image_bank_proof.rs", "attach_direct_entry"): "self",
    ("src/attach/image_bank_proof.rs", "attach_entry"): "self",
    ("src/attach/image_bank_proof.rs", "attach_ref"): "self",
    ("src/attach/image_bank_proof.rs", "compile_fixture"): "domain",
    ("src/attach/image_bank_proof.rs", "fixture_symbol_file_offset"): "fixture",
    ("src/attach/image_bank_proof.rs", "map_memlock"): "domain",
    ("src/attach/image_bank_proof.rs", "n5_run_untraced"): "domain",
    ("src/attach/image_bank_proof.rs", "setup"): "domain",
    ("src/attach/image_bank_proof.rs", "setup_shared"): "domain",
    ("src/attach/image_query.rs", "confirm"): "self",
    ("src/attach/image_query.rs", "prove_image_absence"): "domain",
    ("src/attach/image_query.rs", "query"): "domain",
    ("src/attach/image_query.rs", "query_images"): "domain",
    ("src/attach/image_query.rs", "ranges"): "self",
    ("src/attach/image_query.rs", "read_confirmed_ranges_with"): "delegate",
    ("src/attach/image_query.rs", "read_parsed_maps_with"): "delegate",
    ("src/attach/image_query.rs", "scan_image"): "domain",
    ("src/attach/instance.rs", "calibrate"): "domain",
    ("src/attach/instance.rs", "lto_refusal_for_release"): "tool",
    ("src/attach/instance.rs", "lto_refusal_for_roots"): "tool",
    ("src/attach/instance.rs", "lto_verdict_for_roots"): "tool",
    ("src/attach/instance.rs", "map_file_identity"): "domain",
    ("src/attach/instance.rs", "modules_build_matches_release"): "tool",
    ("src/attach/instance.rs", "prepare_targets"): "delegate",
    ("src/attach/instance.rs", "publish_targets"): "domain",
    ("src/attach/instance.rs", "watch"): "domain",
    ("src/attach/inventory/activation.rs", "activate_roots"): "domain",
    ("src/attach/inventory/activation.rs", "observe_caller_image"): "domain",
    ("src/attach/inventory/activation.rs", "query_promotion_baselines"): "domain",
    ("src/attach/inventory/activation.rs", "require_live_pid_custody"): "domain",
    ("src/attach/inventory/activation.rs", "validate_capture_activation"): "domain",
    ("src/attach/inventory/activation/owned_ids.rs", "inspect_links"): "self",
    ("src/attach/inventory/capture.rs", "custody"): "self",
    ("src/attach/inventory/capture.rs", "extend"): "self",
    ("src/attach/inventory/capture.rs", "observe_caller_image"): "domain",
    ("src/attach/inventory/capture.rs", "poll_book"): "domain",
    ("src/attach/inventory/capture.rs", "poll_custody"): "domain",
    ("src/attach/inventory/capture.rs", "query_cookie"): "domain",
    ("src/attach/inventory/capture.rs", "query_cookie_in"): "domain",
    ("src/attach/inventory/capture.rs", "query_promotion_baselines"): "domain",
    ("src/attach/inventory/capture.rs", "read_leader_stat"): "domain",
    ("src/attach/inventory/capture.rs", "read_witnesses"): "self",
    ("src/attach/member_stop.rs", "contains"): "domain",
    ("src/attach/member_stop.rs", "contains_pinned"): "domain",
    ("src/attach/member_stop.rs", "drop"): "self",
    ("src/attach/member_stop.rs", "is_run_member"): "domain",
    ("src/attach/member_stop.rs", "release_pending"): "self",
    ("src/attach/member_stop/watchdog.rs", "entry"): "domain",
    ("src/attach/member_stop/watchdog.rs", "process_stopped"): "domain",
    ("src/attach/member_stop/watchdog.rs", "resume_if_stopped_member"): "domain",
    ("src/attach/member_stop/watchdog.rs", "resume_stopped_members"): "domain",
    ("src/attach/member_stop/watchdog.rs", "run_tree_pids"): "domain",
    ("src/attach/member_stop/watchdog.rs", "watchdog_main"): "domain",
    ("src/attach/pid_continuity.rs", "prepare"): "self",
    ("src/attach/pid_continuity.rs", "prepare_completed_rearm"): "self",
    ("src/attach/pid_continuity.rs", "read_ns_link"): "delegate",
    ("src/attach/pid_continuity.rs", "read_ns_offsets"): "delegate",
    ("src/attach/pid_continuity.rs", "receipt_pairs_current"): "self",
    ("src/attach/pid_continuity.rs", "retarget_gap"): "domain",
    ("src/attach/pid_continuity.rs", "stamp_for"): "domain",
    ("src/attach/pid_continuity.rs", "validate"): "self",
    ("src/attach/pid_continuity.rs", "validate_completed_rearm"): "self",
    ("src/attach/pid_continuity.rs", "validate_completed_rearm_with"): "self",
    ("src/attach/prearm_witness.rs", "calibration_backing_accepted"): "domain",
    ("src/attach/prearm_witness.rs", "calibration_backing_accepted_with"): "domain",
    ("src/attach/prearm_witness.rs", "layer_entry"): "domain",
    ("src/attach/prearm_witness.rs", "map_file_identity"): "domain",
    ("src/attach/prearm_witness.rs", "start"): "domain",
    ("src/attach/prearm_witness.rs", "start_with"): "delegate",
    ("src/attach/selected_detailed.rs", "bootstrap"): "domain",
    ("src/attach/selected_detailed.rs", "into_provisional_lane"): "self",
    ("src/attach/selected_detailed.rs", "prepare"): "domain",
    ("src/attach/selected_detailed.rs", "publish"): "domain",
    ("src/attach/selected_detailed.rs", "select_selected_backend"): "domain",
    ("src/attach/selected_detailed.rs", "start_selected"): "domain",
    ("src/attach/selected_detailed.rs", "start_selected_attempt"): "domain",
    ("src/attach/selected_detailed.rs", "validate"): "domain",
    ("src/attach/selected_detailed.rs", "validate_conversion"): "domain",
    ("src/attach/selected_detailed/baseline.rs", "for_request"): "domain",
    ("src/attach/selected_detailed/baseline.rs", "query"): "domain",
    ("src/attach/selected_detailed/baseline.rs", "query_native"): "domain",
    ("src/attach/selected_detailed/caller_image.rs", "observe_caller_image"): "domain",
    ("src/caller_metadata/consumer.rs", "emit"): "domain",
    ("src/caller_metadata/runtime/job.rs", "sample_original"): "domain",
    ("src/caller_metadata/runtime/job.rs", "tick"): "domain",
    ("src/cli_validation.rs", "exclude_conflict"): "domain",
    ("src/cli_validation.rs", "include_exclude_conflict"): "domain",
    ("src/cli_validation.rs", "manifest_attested_paths"): "delegate",
    ("src/cli_validation.rs", "manifest_exclude_conflict"): "domain",
    ("src/cli_validation.rs", "validate_excludes"): "domain",
    ("src/cli_validation.rs", "validate_forwarding"): "domain",
    ("src/cli_validation.rs", "validate_manifest_excludes"): "domain",
    ("src/cli_validation.rs", "validate_module_only_excludes"): "domain",
    ("src/cli_validation.rs", "validate_prearm_excludes"): "domain",
    ("src/discovery/caller_registry/process_identity.rs", "exe_identity_from_followed_metadata"): "delegate",
    ("src/discovery/caller_registry/caller_adapter_admit.rs", "admit"): "domain",
    ("src/discovery/caller_registry/caller_adapter_lifecycle.rs", "admit_retained_successor"): "domain",
    ("src/discovery/caller_registry/process_identity.rs", "ancestor_exe"): "domain",
    ("src/discovery/caller_registry/process_identity.rs", "app_hint"): "domain",
    ("src/discovery/caller_registry/process_identity.rs", "capture_launcher_chain"): "domain",
    ("src/discovery/caller_registry/process_identity.rs", "cgroup_text"): "domain",
    ("src/discovery/caller_registry/cold_admission.rs", "cold_admit_member"): "domain",
    ("src/discovery/caller_registry/cold_admission.rs", "cold_admit_member_with_relist"): "delegate",
    ("src/discovery/caller_registry/process_identity.rs", "cold_zombie_exe"): "domain",
    ("src/discovery/caller_registry/caller_adapter_lifecycle.rs", "commit_retained_successor"): "domain",
    ("src/discovery/caller_registry/process_identity.rs", "exe_identity"): "domain",
    ("src/discovery/caller_registry/process_identity.rs", "exe_maps_identity"): "domain",
    ("src/discovery/caller_registry/caller_adapter_lifecycle.rs", "exec_transition"): "domain",
    ("src/discovery/caller_registry/caller_adapter_lifecycle.rs", "exec_transition_inner"): "delegate",
    ("src/discovery/caller_registry/caller_adapter_lifecycle.rs", "exec_transition_scoped"): "domain",
    ("src/discovery/caller_registry/process_identity.rs", "gone"): "domain",
    ("src/discovery/caller_registry/process_identity.rs", "is_kthread"): "domain",
    ("src/discovery/caller_registry/process_identity.rs", "leader_exit_observation"): "domain",
    ("src/discovery/caller_registry/process_identity.rs", "leader_proven_live"): "domain",
    ("src/discovery/caller_registry/cold_admission.rs", "live_survivor_tids"): "domain",
    ("src/discovery/caller_registry/process_identity.rs", "open"): "domain",
    ("src/discovery/caller_registry/caller_adapter_admit.rs", "prepare_scoped_caller"): "delegate",
    ("src/discovery/caller_registry/process_identity.rs", "read_cgroup_text"): "domain",
    ("src/discovery/caller_registry/process_identity.rs", "read_exe_identity"): "pid",
    ("src/discovery/caller_registry/process_identity.rs", "read_exe_maps_identity"): "domain",
    ("src/discovery/caller_registry/process_identity.rs", "read_exe_maps_identity_with"): "delegate",
    ("src/discovery/caller_registry/caller_adapter_lifecycle.rs", "reconcile"): "domain",
    ("src/discovery/caller_registry/caller_adapter_lifecycle.rs", "reconcile_detected"): "domain",
    ("src/discovery/caller_registry/caller_adapter_lifecycle.rs", "reconcile_inner"): "delegate",
    ("src/discovery/caller_registry/caller_adapter_lifecycle.rs", "reconcile_scoped"): "domain",
    ("src/discovery/caller_registry/process_identity.rs", "start_time"): "domain",
    ("src/discovery/caller_registry/process_identity.rs", "stat_pair"): "domain",
    ("src/discovery/caller_registry/process_identity.rs", "status_nspid"): "domain",
    ("src/discovery/caller_registry/process_identity.rs", "still_the_same"): "domain",
    ("src/discovery/caller_registry/caller_adapter_admit.rs", "try_admit"): "delegate",
    ("src/discovery/confirm_shards.rs", "attribute_failed_install_sweep"): "domain",
    ("src/discovery/confirm_shards.rs", "attribute_unselected_capture_excluded_with_witness"): "delegate",
    ("src/discovery/confirm_shards.rs", "attribute_unselected_with_optional_proof"): "delegate",
    ("src/discovery/confirm_shards.rs", "attribute_unselected_with_policy"): "delegate",
    ("src/discovery/confirm_shards.rs", "attribute_unselected_with_segment_proof"): "delegate",
    ("src/discovery/confirm_shards.rs", "attribute_unselected_with_segment_proof_with_witness"): "delegate",
    ("src/discovery/confirm_shards.rs", "immediate_one"): "domain",
    ("src/discovery/confirm_shards.rs", "prepare_segment"): "delegate",
    ("src/discovery/confirm_shards.rs", "record"): "pid",
    ("src/discovery/elf_needed.rs", "analyze_executable"): "delegate",
    ("src/discovery/elf_needed.rs", "classify_gap"): "domain",
    ("src/discovery/elf_needed.rs", "classify_target_exec"): "domain",
    ("src/discovery/elf_needed.rs", "learn_view_exe"): "domain",
    ("src/discovery/elf_needed.rs", "resolve_needed"): "domain",
    ("src/discovery/elf_needed.rs", "verify_entry"): "domain",
    ("src/discovery/elf_needed.rs", "verify_unchanged"): "domain",
    ("src/discovery/elf_needed.rs", "walk_dependencies"): "domain",
    ("src/discovery/engine/getter.rs", "attach_initial_exports"): "delegate",
    ("src/discovery/engine/getter.rs", "detach_orphaned_getter_contexts"): "delegate",
    ("src/discovery/engine/getter.rs", "retire_view_getter_context"): "delegate",
    ("src/discovery/engine/getter.rs", "attach_manifest_getters"): "delegate",
    ("src/discovery/engine/getter.rs", "attach_manifest_getters_unsettled"): "delegate",
    ("src/discovery/engine/getter.rs", "attach_refreshed_exports"): "delegate",
    ("src/discovery/engine/loader_arm.rs", "loader_arm_scan_authority"): "delegate",
    ("src/discovery/engine/loader.rs", "loader_elf_facts"): "delegate",
    ("src/discovery/engine/getter.rs", "manifest_getter_context"): "delegate",
    ("src/discovery/engine/getter/prefault.rs", "prefault_manifest_getter_data"): "delegate",
    ("src/discovery/engine/getter/prefault.rs", "prefault_manifest_getter_data_with"): "delegate",
    ("src/discovery/engine/getter/prefault.rs", "prefault_range_proven_any_with"): "delegate",
    ("src/discovery/engine/telemetry.rs", "note_export_attach_outcome"): "delegate",
    ("src/discovery/engine/getter/skipped_exports.rs", "book_export_attach"): "delegate",
    ("src/discovery/engine/retire.rs", "promote_stale_execs"): "delegate",
    ("src/discovery/engine/retire.rs", "begin_global_static_retirement"): "delegate",
    ("src/discovery/engine/retire.rs", "detach_dynamic_context"): "delegate",
    ("src/discovery/engine/retire.rs", "detach_ended_pid_slots"): "delegate",
    ("src/discovery/engine/retire.rs", "detach_failed_slots"): "delegate",
    ("src/discovery/engine/retire.rs", "detach_slots"): "delegate",
    ("src/discovery/engine/retire.rs", "queue_apply_outcome"): "delegate",
    ("src/discovery/engine/retire.rs", "queue_conservative_outcome"): "delegate",
    ("src/discovery/engine/retire.rs", "queue_inventory_retirements"): "delegate",
    ("src/discovery/engine/scan_orch.rs", "queue_polling_rescans"): "delegate",
    ("src/discovery/engine/retire.rs", "queue_retirement"): "delegate",
    ("src/discovery/engine/retire.rs", "queue_retirement_within"): "delegate",
    ("src/discovery/engine/views.rs", "queue_stale_views"): "delegate",
    ("src/discovery/engine/views.rs", "queue_stale_views_within"): "delegate",
    ("src/discovery/engine/getter.rs", "queue_stamp_redrive"): "delegate",
    ("src/discovery/engine.rs", "read"): "delegate",
    ("src/discovery/engine/refresh.rs", "refused_refresh_retryable"): "self",
    ("src/discovery/engine/refresh.rs", "request_refresh"): "delegate",
    ("src/discovery/engine/refresh.rs", "request_refresh_consumed_for_matched"): "delegate",
    ("src/discovery/engine/refresh.rs", "request_refresh_consumed_for_record"): "delegate",
    ("src/discovery/engine/refresh.rs", "request_refresh_with"): "delegate",
    ("src/discovery/engine/refresh.rs", "request_replaced_owner_refresh"): "delegate",
    ("src/discovery/engine/getter/skipped_exports.rs", "request_skipped_export_views"): "delegate",
    ("src/discovery/engine/getter/skipped_exports.rs", "request_batch_tail_skips"): "delegate",
    ("src/discovery/engine/initial.rs", "retain_named_view_pending"): "delegate",
    ("src/discovery/engine/getter.rs", "run_owed_getter_passes"): "delegate",
    ("src/discovery/engine/leader_exit.rs", "settle_leader_exit_assessment"): "delegate",
    ("src/discovery/engine/leader_exit.rs", "settle_leader_exit_assessments"): "delegate",
    ("src/discovery/engine/getter.rs", "stamp_deferred_rearm"): "delegate",
    ("src/discovery/engine/getter.rs", "stamp_skipped_arm_marks"): "delegate",
    ("src/discovery/engine/views.rs", "admit_inventory_new_views"): "domain",
    ("src/discovery/engine/records.rs", "apply_candidate"): "domain",
    ("src/discovery/engine/records.rs", "finalize_candidate"): "domain",
    ("src/discovery/engine/records.rs", "apply_candidate_inner"): "delegate",
    ("src/discovery/engine/records.rs", "apply_candidate_with_ended"): "delegate",
    ("src/discovery/engine/records.rs", "apply_discovery_batch"): "domain",
    ("src/discovery/engine/records.rs", "apply_discovery_batch_inner"): "delegate",
    ("src/discovery/engine/records.rs", "apply_discovery_batch_with"): "delegate",
    ("src/discovery/engine/records.rs", "publish_batch_tail"): "delegate",
    ("src/discovery/engine/learn.rs", "apply_learned_staging"): "domain",
    ("src/discovery/engine/selection.rs", "apply_lowered_module"): "domain",
    ("src/discovery/engine/selection.rs", "retire_stale_candidate_sources"): "domain",
    ("src/discovery/engine/selection.rs", "apply_pinned_lowered_module"): "domain",
    ("src/discovery/engine/records.rs", "apply_quiesced_discovery"): "domain",
    ("src/discovery/engine/records.rs", "apply_quiesced_discovery_observed"): "domain",
    ("src/discovery/engine/records.rs", "apply_unowned_publication"): "domain",
    ("src/discovery/engine/initial.rs", "arm_initial_views"): "domain",
    ("src/discovery/engine/loader_arm.rs", "arm_loader_for_view"): "domain",
    ("src/discovery/engine/loader_arm.rs", "arm_loader_or_partial"): "delegate",
    ("src/discovery/engine/loader_arm.rs", "arm_owned_loader_before_release"): "domain",
    ("src/discovery/engine/retire.rs", "attach_targets"): "domain",
    ("src/discovery/engine/loader.rs", "broad_fixed_pool_module"): "domain",
    ("src/discovery/engine/loader.rs", "broad_fixed_pool_pass"): "domain",
    ("src/discovery/engine/loader.rs", "broad_pool_table"): "domain",
    ("src/discovery/engine/selection.rs", "cached_user_process_pids"): "domain",
    ("src/discovery/engine/views.rs", "classify_newly_listed_pid"): "domain",
    ("src/discovery/engine/loader.rs", "classify_pid_target_exec"): "domain",
    ("src/discovery/engine/initial.rs", "complete_initial_arming"): "domain",
    ("src/discovery/engine/finish.rs", "continue_terminal_batch"): "domain",
    ("src/discovery/engine/module_only.rs", "count_trusted_reservation_rows"): "domain",
    ("src/discovery/engine/module_only.rs", "pin_module_only"): "delegate",
    ("src/discovery/engine/initial.rs", "discover"): "domain",
    ("src/discovery/engine/initial_plan.rs", "discover_plan"): "domain",
    ("src/discovery/engine/initial.rs", "discover_with_cancel"): "delegate",
    ("src/discovery/engine/records_dispatch.rs", "dispatch_discovery_record"): "domain",
    ("src/discovery/engine/records_dispatch.rs", "dispatch_lifecycle_record"): "domain",
    ("src/discovery/engine/records_dispatch.rs", "dispatch_one_queued_record"): "domain",
    ("src/discovery/engine/finish.rs", "dispatch_terminal_batch"): "domain",
    ("src/discovery/engine/records.rs", "drain_discovery"): "domain",
    ("src/discovery/engine/records.rs", "drain_discovery_from"): "domain",
    ("src/discovery/engine/records.rs", "drain_discovery_shallow"): "domain",
    ("src/discovery/engine/records.rs", "drain_discovery_shallow_from"): "domain",
    ("src/discovery/engine/finish.rs", "drain_discovery_terminal"): "domain",
    ("src/discovery/engine/finish.rs", "drain_discovery_terminal_from"): "domain",
    ("src/discovery/engine/finish.rs", "drain_discovery_terminal_from_inner"): "delegate",
    ("src/discovery/engine/finish.rs", "drain_discovery_terminal_to_position"): "domain",
    ("src/discovery/engine/finish.rs", "drain_discovery_terminal_to_position_inner"): "delegate",
    ("src/discovery/engine/finish.rs", "drain_discovery_terminal_to_position_observed"): "domain",
    ("src/discovery/engine/loader_arm.rs", "fail_owned_prearm_attachment"): "domain",
    ("src/discovery/engine/retire.rs", "file_coverage_retire"): "domain",
    ("src/discovery/engine/finish.rs", "finish_prearm_capture"): "self",
    ("src/discovery/engine/learn.rs", "flush_learned_files_at_capture_end"): "self",
    ("src/discovery/engine/views.rs", "freshen_newcomer_marks"): "self",
    ("src/discovery/engine/initial_plan.rs", "getter_manifest_objects"): "domain",
    ("src/discovery/engine/learn.rs", "harvest_commit"): "domain",
    ("src/discovery/engine/learn.rs", "harvest_run_learned_tables"): "domain",
    ("src/discovery/engine/views.rs", "inventory_candidate"): "domain",
    ("src/discovery/engine/retire.rs", "isolate_broken_newcomers"): "domain",
    ("src/discovery/engine/initial.rs", "kernel_thread_exclusions"): "domain",
    ("src/discovery/engine/learn.rs", "learn_owned_proofs_with_views"): "delegate",
    ("src/discovery/engine/learn.rs", "learned_held_dentry_unlinked"): "domain",
    ("src/discovery/engine/loader.rs", "loader_exe_is_gone"): "domain",
    ("src/discovery/engine/loader.rs", "loader_locator"): "domain",
    ("src/discovery/engine/getter.rs", "lower_export_record"): "domain",
    ("src/discovery/engine.rs", "lower_heap_publication_record"): "domain",
    ("src/discovery/engine/selection.rs", "lower_publication_record"): "domain",
    ("src/discovery/engine/loader_arm.rs", "maps_is_empty"): "pid",
    ("src/discovery/engine/telemetry.rs", "missing_named_process_message"): "domain",
    ("src/discovery/engine.rs", "newcomer_arrival_possible"): "pid",
    ("src/discovery/engine/views.rs", "note_scope_walk"): "domain",
    ("src/discovery/engine/owned_watch.rs", "owned_tree_watch"): "domain",
    ("src/discovery/engine/owned_watch.rs", "owned_watch_member_image"): "pid",
    ("src/discovery/engine/views.rs", "pid_is_kernel_thread"): "pid",
    ("src/discovery/engine.rs", "pid_is_user_process"): "pid",
    ("src/discovery/engine/selection.rs", "pin_lowered_module"): "domain",
    ("src/discovery/engine/views.rs", "pin_retained_manifest"): "domain",
    ("src/discovery/engine/retire.rs", "prepare_completed_rearm"): "self",
    ("src/discovery/engine/retire.rs", "prepare_preservation"): "self",
    ("src/discovery/engine/pressure.rs", "pressure_service_pass"): "domain",
    ("src/discovery/engine/records_dispatch.rs", "process_discovery_records"): "domain",
    ("src/discovery/engine/getter.rs", "process_export_record"): "domain",
    ("src/discovery/engine/loader.rs", "process_loader_record"): "domain",
    ("src/discovery/engine/selection.rs", "process_selection_lowering"): "domain",
    ("src/discovery/engine/selection.rs", "process_selection_record_inner"): "delegate",
    ("src/discovery/engine/selection.rs", "process_selection_record_with_session"): "delegate",
    ("src/discovery/engine/loader_arm.rs", "process_validated_loader_scan"): "domain",
    ("src/discovery/engine/selection.rs", "read_acquired_table_bracketed"): "domain",
    ("src/discovery/engine/selection.rs", "read_exact_table_bracketed"): "domain",
    ("src/discovery/engine.rs", "read_manifest_file"): "domain",
    ("src/discovery/engine/scan_orch.rs", "read_maps"): "domain",
    ("src/discovery/engine/selection.rs", "read_process_table_layout"): "domain",
    ("src/discovery/engine/scan_orch.rs", "reconcile_slice"): "self",
    ("src/discovery/engine/leader_exit.rs", "record_unmatched_cgroup_leader_exit"): "domain",
    ("src/discovery/engine/refresh.rs", "refresh_inventory"): "domain",
    ("src/discovery/engine/refresh.rs", "refresh_inventory_inner"): "delegate",
    ("src/discovery/engine/refresh.rs", "waiter_proof"): "pid",
    ("src/discovery/engine/retire.rs", "replace_targets"): "domain",
    ("src/discovery/engine/retire.rs", "replay_pending_conservative"): "domain",
    ("src/discovery/engine/retire.rs", "retire_loader_contexts"): "domain",
    ("src/discovery/engine/owned_watch_revalidate.rs", "revalidate_owned_session_with"): "delegate",
    ("src/discovery/engine/resume_arm.rs", "live_exe_identity"): "pid",
    ("src/discovery/engine/resume_arm.rs", "record_resume_arm"): "delegate",
    ("src/discovery/engine/resume_arm.rs", "serve_resume_arm_stride"): "domain",
    ("src/discovery/engine/resume_arm.rs", "serve_resume_arm_up_to"): "delegate",
    ("src/discovery/engine/resume_arm.rs", "request_stride_skipped_exports"): "delegate",
    ("src/discovery/engine/scan_orch.rs", "scan_and_pin_with"): "delegate",
    ("src/discovery/engine/initial_plan.rs", "scan_and_pin_with_proof"): "delegate",
    ("src/discovery/engine/scan_orch.rs", "scan_inventory_views"): "domain",
    ("src/discovery/engine/owned_watch.rs", "scan_owned_watch_member"): "domain",
    ("src/discovery/engine/scan_orch.rs", "scan_retained_view"): "domain",
    ("src/discovery/engine/scan_orch.rs", "scan_retained_view_without_memory"): "domain",
    ("src/discovery/engine.rs", "scope_pids"): "domain",
    ("src/discovery/engine/views.rs", "seed_initial_kernel_threads"): "domain",
    ("src/discovery/engine.rs", "select_excluding_kernel_threads"): "domain",
    ("src/discovery/engine/scan_orch.rs", "select_over_cap_desired"): "domain",
    ("src/discovery/engine/tick.rs", "service_backlog_quantum"): "domain",
    ("src/discovery/engine/tick.rs", "service_backlog_quantum_inner"): "delegate",
    ("src/discovery/engine/graph.rs", "service_collected_finish_records_inner"): "delegate",
    ("src/discovery/engine/graph.rs", "service_collected_finish_records_with"): "delegate",
    ("src/discovery/engine/initial.rs", "service_discovery_during_initial_arming"): "domain",
    ("src/discovery/engine/learn.rs", "service_learned_files"): "self",
    ("src/discovery/engine/learn.rs", "service_learned_files_inner"): "self",
    ("src/discovery/engine/loader_arm.rs", "service_loader_arm_scans"): "domain",
    ("src/discovery/engine/scan_orch.rs", "service_pending_loader_scans"): "domain",
    ("src/discovery/engine/trace.rs", "service_trace_images"): "domain",
    ("src/discovery/engine/trace.rs", "with_trace_frame"): "delegate",
    ("src/discovery/engine/learn.rs", "shutdown_file_learning"): "self",
    ("src/discovery/engine/retire.rs", "stage_counter_growth"): "domain",
    ("src/discovery/engine/telemetry.rs", "stage_counter_initial"): "domain",
    ("src/discovery/engine/learn.rs", "stage_deferred_owned_learn_proof"): "domain",
    ("src/discovery/engine/learn.rs", "stage_learned_candidate"): "domain",
    ("src/discovery/engine/learn.rs", "stage_owned_learn_proof"): "domain",
    ("src/discovery/engine/initial.rs", "start_owned_session"): "domain",
    ("src/discovery/engine/initial.rs", "start_retained_with"): "delegate",
    ("src/discovery/engine/initial.rs", "start_session"): "domain",
    ("src/discovery/engine/initial.rs", "start_session_with"): "delegate",
    ("src/discovery/engine/tick.rs", "step_collected_graph"): "domain",
    ("src/discovery/engine/tick.rs", "step_graph_consume"): "domain",
    ("src/discovery/engine/tick.rs", "step_graph_consume_view"): "domain",
    ("src/discovery/engine/tick.rs", "step_graph_inner"): "delegate",
    ("src/discovery/engine.rs", "sweep_process_maps"): "domain",
    ("src/discovery/engine/loader_arm.rs", "teardown_wait_and_reprove"): "domain",
    ("src/discovery/engine.rs", "user_process_pids"): "domain",
    ("src/discovery/engine/retire.rs", "validate_completed_rearm"): "self",
    ("src/discovery/engine/retire.rs", "validate_preservation"): "self",
    ("src/discovery/identity/pins_basics.rs", "absorb"): "domain",
    ("src/discovery/identity/file_proofs_identity.rs", "file_inodes_are_unique"): "domain",
    ("src/discovery/identity/file_proofs_identity.rs", "file_inodes_are_unique_metered"): "domain",
    ("src/discovery/identity/prearm_pin.rs", "file_prearm_proved"): "domain",
    ("src/discovery/identity/prearm_pin.rs", "file_prearm_proved_objects"): "domain",
    ("src/discovery/identity/file_proofs_identity.rs", "filesystem_without_unique_inodes"): "domain",
    ("src/discovery/identity/file_proofs_identity.rs", "filesystem_without_unique_inodes_metered"): "domain",
    ("src/discovery/identity/pins_basics.rs", "fresh_pins_contradict_module"): "domain",
    ("src/discovery/identity/file_proofs_keys.rs", "identity"): "self",
    ("src/discovery/identity/file_proofs_open.rs", "identity_in_cached_table"): "domain",
    ("src/discovery/identity/file_proofs_identity.rs", "identity_of"): "domain",
    ("src/discovery/identity/manifest_pin.rs", "identity_of_in_loader_table"): "domain",
    ("src/discovery/identity/manifest_pin.rs", "identity_of_in_loader_table_with_verifier"): "delegate",
    ("src/discovery/identity/file_proofs_mounts.rs", "identity_of_in_mountinfo"): "domain",
    ("src/discovery/identity/manifest_pin.rs", "identity_of_manifest"): "domain",
    ("src/discovery/identity/manifest_pin.rs", "identity_with_loader_fallback"): "delegate",
    ("src/discovery/identity/pins_mutations.rs", "insert_entry"): "domain",
    ("src/discovery/identity/pins_mutations.rs", "insert_entry_with_aliases"): "delegate",
    ("src/discovery/identity/manifest_pin_read.rs", "inspect_count_manifest_file"): "domain",
    ("src/discovery/identity/file_proofs_open.rs", "learned_retry_maps_key"): "domain",
    ("src/discovery/identity/file_proofs_keys.rs", "map_files_entry_file"): "delegate",
    ("src/discovery/identity/file_proofs_keys.rs", "map_files_identity"): "domain",
    ("src/discovery/identity/file_proofs_mounts.rs", "mapping_file_key_in_mountinfo_metered_with"): "domain",
    ("src/discovery/identity/pins_retire.rs", "nonunique_inode_filesystem"): "domain",
    ("src/discovery/identity/pins_retire.rs", "object_mapped_identity"): "domain",
    ("src/discovery/identity/file_proofs_keys.rs", "open"): "domain",
    ("src/discovery/identity/file_proofs_open.rs", "open_view_executable_cached"): "domain",
    ("src/discovery/identity/file_proofs_open.rs", "open_view_object"): "domain",
    ("src/discovery/identity/file_proofs_open.rs", "open_view_object_cached"): "delegate",
    ("src/discovery/identity/file_proofs_open.rs", "open_view_object_with"): "delegate",
    ("src/discovery/identity/file_proofs_open.rs", "open_view_rooted_object_cached"): "domain",
    ("src/discovery/identity/file_proofs_identity.rs", "ordinary_identity_equal"): "domain",
    ("src/discovery/identity/manifest_pin_read.rs", "pin_count_manifest_objects_in_views_with_prior_and_table"): "delegate",
    ("src/discovery/identity/manifest_pin_read.rs", "pin_manifest_objects"): "domain",
    ("src/discovery/identity/manifest_pin.rs", "pin_manifest_objects_deferred"): "domain",
    ("src/discovery/identity/manifest_pin.rs", "pin_manifest_objects_deferred_in_views"): "domain",
    ("src/discovery/identity/manifest_pin.rs", "pin_manifest_objects_deferred_in_views_with_budget"): "delegate",
    ("src/discovery/identity/manifest_pin.rs", "pin_manifest_objects_deferred_in_views_with_budget_and_filing"): "delegate",
    ("src/discovery/identity/manifest_pin.rs", "pin_manifest_objects_deferred_in_views_with_prior_and_filing"): "delegate",
    ("src/discovery/identity/manifest_pin.rs", "pin_manifest_objects_deferred_in_views_with_probe"): "delegate",
    ("src/discovery/identity/manifest_pin.rs", "pin_manifest_objects_deferred_in_views_with_probe_and_filing"): "delegate",
    ("src/discovery/identity/manifest_pin_read.rs", "pin_manifest_objects_with_read_policy"): "domain",
    ("src/discovery/identity/file_proofs_keys.rs", "pin_map_files_fallback"): "delegate",
    ("src/discovery/identity/prearm_pin.rs", "pin_prearm_objects_in_views_with_budget_and_filing"): "delegate",
    ("src/discovery/identity/prearm_pin.rs", "pin_prearm_proved_in_views_with_budget"): "delegate",
    ("src/discovery/identity/prearm_pin.rs", "pin_prearm_requests_in_views_with_budget"): "delegate",
    ("src/discovery/identity/scanned_bind_modules.rs", "pin_scanned_object"): "domain",
    ("src/discovery/identity/scanned_bind_modules.rs", "pin_scanned_object_inner"): "delegate",
    ("src/discovery/identity/scanned_bind.rs", "pin_scanned_objects"): "domain",
    ("src/discovery/identity/scanned_bind.rs", "pin_scanned_view_objects"): "domain",
    ("src/discovery/identity/scanned_bind.rs", "pin_scanned_view_objects_with"): "delegate",
    ("src/discovery/identity/scanned_bind.rs", "pin_scanned_view_objects_with_filing"): "delegate",
    ("src/discovery/identity/scanned_bind.rs", "pin_scanned_view_objects_with_table"): "delegate",
    ("src/discovery/identity/file_proofs_open.rs", "preexec_object_key"): "domain",
    ("src/discovery/identity/file_proofs_open.rs", "preexec_object_key_with"): "delegate",
    ("src/discovery/identity/retained.rs", "prove"): "domain",
    ("src/discovery/identity/prearm_pin.rs", "prove_prearm_requests_in_views"): "domain",
    ("src/discovery/identity/scanned_bind.rs", "record_pin_stop"): "domain",
    ("src/discovery/identity/scanned_bind_modules.rs", "record_scanned_candidate"): "domain",
    ("src/discovery/identity/pins_views.rs", "replace_view_pins"): "domain",
    ("src/discovery/identity/pins_views.rs", "replace_view_pins_inner"): "delegate",
    ("src/discovery/identity/pins_views.rs", "replace_view_pins_proven"): "domain",
    ("src/discovery/identity/pins_views.rs", "replace_view_pins_with_claims_for"): "delegate",
    ("src/discovery/identity/pins_views.rs", "replace_view_pins_without_claims"): "domain",
    ("src/discovery/identity/file_proofs_mounts.rs", "reread_on_missing_mount"): "domain",
    ("src/discovery/identity/file_proofs_open.rs", "retained_object_key"): "domain",
    ("src/discovery/identity/file_proofs_open.rs", "retained_object_key_cached"): "domain",
    ("src/discovery/identity/pins_mutations.rs", "rotate_same_file_generation"): "domain",
    ("src/discovery/identity/file_proofs_identity.rs", "same_kernel_file"): "domain",
    ("src/discovery/identity/retained.rs", "same_kernel_file_as"): "self",
    ("src/discovery/identity/retained.rs", "same_object_as"): "self",
    ("src/discovery/identity/file_proofs_identity.rs", "same_open_file"): "domain",
    ("src/discovery/identity/file_proofs_keys.rs", "self_mapped_file"): "domain",
    ("src/discovery/identity/manifest_pin.rs", "verify_loader_pin"): "domain",
    ("src/discovery/identity/file_proofs_open.rs", "view_object_key"): "domain",
    ("src/discovery/inventory.rs", "prepare_inventory_reconciliation"): "delegate",
    ("src/discovery/inventory.rs", "scan_inventory_owner"): "domain",
    ("src/discovery/inventory.rs", "scan_inventory_owner_with"): "delegate",
    ("src/discovery/inventory/image_guard.rs", "acquire_caller_image"): "domain",
    ("src/discovery/inventory_attach_set.rs", "prepare_absorption"): "delegate",
    ("src/discovery/inventory_coordinator.rs", "absorb_prearm_plan"): "self",
    ("src/discovery/inventory_coordinator/catalog.rs", "apply_catalog"): "domain",
    ("src/discovery/inventory_coordinator/window.rs", "apply_cgroup_collection"): "domain",
    ("src/discovery/inventory_coordinator/exec_stash.rs", "apply_exec_hook"): "domain",
    ("src/discovery/inventory_coordinator/exec_stash.rs", "apply_exec_transition"): "domain",
    ("src/discovery/inventory_coordinator/window.rs", "cgroup_collector"): "domain",
    ("src/discovery/inventory_coordinator/window.rs", "cgroup_collector_observed"): "domain",
    ("src/discovery/inventory_coordinator/window.rs", "collector"): "domain",
    ("src/discovery/inventory_coordinator/window.rs", "collector_with_identity"): "delegate",
    ("src/discovery/inventory_coordinator/window.rs", "commit_batch"): "self",
    ("src/discovery/inventory_coordinator/window.rs", "commit_batch_inner"): "delegate",
    ("src/discovery/inventory_coordinator/window.rs", "commit_batch_with_acquisition"): "delegate",
    ("src/discovery/inventory_coordinator/window.rs", "commit_batch_with_semantics"): "delegate",
    ("src/discovery/inventory_coordinator/window.rs", "commit_pending_successor"): "domain",
    ("src/discovery/inventory_coordinator/fold.rs", "fold_context"): "self",
    ("src/discovery/inventory_coordinator/window.rs", "mint_pending_successor"): "domain",
    ("src/discovery/inventory_coordinator/window.rs", "observe_empty_pass"): "domain",
    ("src/discovery/inventory_coordinator/catalog.rs", "prearm_rows"): "self",
    ("src/discovery/inventory_coordinator/catalog.rs", "prearm_undeclared_max_all"): "self",
    ("src/discovery/inventory_coordinator/native_owner.rs", "prepare_one_scoped_native_owner"): "delegate",
    ("src/discovery/inventory_coordinator/native_owner.rs", "prepare_one_scoped_native_refresh"): "delegate",
    ("src/discovery/inventory_coordinator/publication.rs", "prepare_physical_publication"): "delegate",
    ("src/discovery/inventory_coordinator/window.rs", "peek_scan_semantic_subset"): "delegate",
    ("src/discovery/inventory_coordinator/window.rs", "prepare_scan_semantic_subset"): "self",
    ("src/discovery/inventory_coordinator/native_owner.rs", "prepare_scoped_native_owners"): "delegate",
    ("src/discovery/inventory_coordinator/native_owner.rs", "prepare_scoped_native_refreshes"): "delegate",
    ("src/discovery/inventory_coordinator/fold.rs", "retire_inner"): "self",
    ("src/discovery/inventory_coordinator/fold.rs", "retire_rendered_callers"): "self",
    ("src/discovery/inventory_coordinator/fold.rs", "retire_rendered_callers_with_stop"): "self",
    ("src/discovery/inventory_coordinator/exec_stash.rs", "revalidate_for_exec_coverage"): "domain",
    ("src/discovery/inventory_coordinator/native_owner.rs", "scan_owner"): "domain",
    ("src/discovery/inventory_coordinator.rs", "service_collected_finish_session"): "domain",
    ("src/discovery/inventory_coordinator.rs", "set_manifests"): "domain",
    ("src/discovery/inventory_coordinator.rs", "set_prearm_pinning"): "domain",
    ("src/discovery/inventory_coordinator/native_owner.rs", "stage_binder_output"): "domain",
    ("src/discovery/inventory_coordinator/native_owner.rs", "stage_native"): "domain",
    ("src/discovery/inventory_coordinator/window.rs", "verify_pending_successor"): "domain",
    ("src/discovery/inventory_coordinator/semantics.rs", "finalize_batch"): "domain",
    ("src/discovery/inventory_coordinator/semantics.rs", "finalize_physical_tail"): "domain",
    ("src/discovery/inventory_coordinator/semantics.rs", "finalize_semantic_batches"): "domain",
    ("src/discovery/inventory_coordinator/semantics.rs", "finalize_with_lane"): "delegate",
    ("src/discovery/inventory_coordinator/semantics.rs", "prepare"): "domain",
    ("src/discovery/inventory_coordinator/semantics.rs", "prepare_current_promotion_candidate"): "delegate",
    ("src/discovery/inventory_coordinator/semantics.rs", "prepare_legacy_promotion_candidate"): "delegate",
    ("src/discovery/inventory_coordinator/semantics.rs", "prepare_legacy_semantic_candidate"): "delegate",
    ("src/discovery/inventory_coordinator/semantics.rs", "prepare_scan"): "delegate",
    ("src/discovery/inventory_coordinator/semantics.rs", "prepare_scan_admitting"): "delegate",
    ("src/discovery/inventory_coordinator/semantics.rs", "prepare_scan_start"): "delegate",
    ("src/discovery/inventory_coordinator/semantics.rs", "prepare_scoped_promotion_candidate"): "delegate",
    ("src/discovery/inventory_coordinator/semantics.rs", "prepare_scoped_semantic_candidate"): "delegate",
    ("src/discovery/inventory_coordinator/semantics.rs", "prepare_selected_subset"): "self",
    ("src/discovery/inventory_coordinator/semantics.rs", "prepare_semantic_batch"): "delegate",
    ("src/discovery/inventory_coordinator/semantics.rs", "retained_or_load"): "delegate",
    ("src/discovery/inventory_coordinator/semantics.rs", "seal_semantic_candidate"): "domain",
    ("src/discovery/inventory_coordinator/semantics/joint.rs", "commit_joint_batch_with_io"): "self",
    ("src/discovery/inventory_coordinator/semantics/joint.rs", "commit_joint_finish_batch_with_io"): "self",
    ("src/discovery/inventory_coordinator/semantics/joint.rs", "prepare_joint_publication"): "delegate",
    ("src/discovery/inventory_coordinator/semantics/joint.rs", "prepare_joint_publication_with_acquisition"): "delegate",
    ("src/discovery/inventory_coordinator/semantics/joint.rs", "prepare_staged_semantic_batch"): "delegate",
    ("src/discovery/kernel_identity.rs", "confirm"): "domain",
    ("src/discovery/kernel_identity.rs", "probe_and_load_detailed"): "domain",
    ("src/discovery/member_stop.rs", "drain_after_guard_loss"): "domain",
    ("src/discovery/member_stop.rs", "force_resume"): "domain",
    ("src/discovery/member_stop.rs", "intake_member_stop"): "domain",
    ("src/discovery/member_stop.rs", "member_mount_devices"): "domain",
    ("src/discovery/member_stop.rs", "open_exec_row"): "domain",
    ("src/discovery/member_stop.rs", "open_member_pin"): "domain",
    ("src/discovery/member_stop.rs", "process_gone"): "domain",
    ("src/discovery/member_stop.rs", "prove_member_rows"): "domain",
    ("src/discovery/member_stop.rs", "release_after_guard_loss"): "domain",
    ("src/discovery/member_stop.rs", "release_member_stops"): "domain",
    ("src/discovery/member_stop.rs", "resume_member_with"): "delegate",
    ("src/discovery/member_stop.rs", "resume_or_force"): "delegate",
    ("src/discovery/member_stop.rs", "resume_pending_after_guard_loss"): "domain",
    ("src/discovery/member_stop.rs", "resume_pending_at_release"): "domain",
    ("src/discovery/member_stop.rs", "retry_or_force"): "delegate",
    ("src/discovery/member_stop.rs", "service_member_stops"): "domain",
    ("src/discovery/member_stop.rs", "settle_member"): "domain",
    ("src/discovery/member_stop.rs", "stopped_member_moved_out"): "domain",
    ("src/discovery/native_binding.rs", "query_cookie"): "domain",
    ("src/discovery/pause.rs", "apply_batch"): "domain",
    ("src/discovery/pause.rs", "apply_unowned"): "domain",
    ("src/discovery/pause.rs", "apply_unowned_opening_on_error"): "domain",
    ("src/discovery/pause.rs", "arm"): "domain",
    ("src/discovery/pause.rs", "arm_cleanup_failed"): "domain",
    ("src/discovery/pause.rs", "arm_failed"): "domain",
    ("src/discovery/pause.rs", "cleanup"): "domain",
    ("src/discovery/pause.rs", "fail_cycle"): "domain",
    ("src/discovery/pause.rs", "fail_cycle_inner"): "delegate",
    ("src/discovery/pause.rs", "observe_resumed"): "self",
    ("src/discovery/pause.rs", "preflight"): "domain",
    ("src/discovery/pause.rs", "read_task_samples"): "domain",
    ("src/discovery/pause.rs", "read_task_states"): "domain",
    ("src/discovery/pause.rs", "reject_cycle"): "domain",
    ("src/discovery/pause.rs", "revalidate_after_release"): "domain",
    ("src/discovery/pause.rs", "sample_stopped"): "self",
    ("src/discovery/pause.rs", "sample_tasks"): "self",
    ("src/discovery/pause.rs", "sample_until_stopped"): "self",
    ("src/discovery/pause.rs", "service"): "domain",
    ("src/discovery/pause.rs", "service_deferred"): "domain",
    ("src/discovery/pause.rs", "service_disarm_backlog"): "domain",
    ("src/discovery/pause.rs", "service_received"): "domain",
    ("src/discovery/pause.rs", "service_requested"): "domain",
    ("src/discovery/pause.rs", "task_samples"): "domain",
    ("src/discovery/pause.rs", "task_states"): "domain",
    ("src/discovery/pause.rs", "terminal_cleanup"): "domain",
    ("src/discovery/pause.rs", "terminal_cleanup_with_cause"): "delegate",
    ("src/discovery/pause.rs", "terminal_cleanup_with_errors"): "delegate",
    ("src/discovery/refresh_queue.rs", "relieve_one"): "pid",
    ("src/discovery/refresh_queue.rs", "request"): "delegate",
    ("src/discovery/retained_member.rs", "acquire_with_proc_opener"): "delegate",
    ("src/discovery/retained_member.rs", "live_identity"): "self",
    ("src/discovery/retained_member.rs", "open_follow_relative"): "ported",
    ("src/discovery/retained_member.rs", "open_map_files_dir"): "self",
    ("src/discovery/retained_member.rs", "open_map_files_dir_with_opener"): "delegate",
    ("src/discovery/retained_member.rs", "open_maps"): "self",
    ("src/discovery/retained_member.rs", "open_proc_dir"): "ported",
    ("src/discovery/retained_member.rs", "open_relative"): "ported",
    ("src/discovery/retained_member.rs", "read_exe_identity"): "self",
    ("src/discovery/retained_member.rs", "read_relative_stat"): "domain",
    ("src/discovery/retained_member.rs", "read_relative_tgid"): "domain",
    ("src/discovery/retained_member.rs", "read_task_stat"): "domain",
    ("src/discovery/retained_member.rs", "selector"): "self",
    ("src/discovery/retained_member.rs", "stat"): "self",
    ("src/discovery/retained_member.rs", "stat_guarded"): "self",
    ("src/discovery/retained_member.rs", "stat_map_file"): "domain",
    ("src/discovery/retained_member.rs", "stat_map_file_with_opener"): "delegate",
    ("src/discovery/retained_member.rs", "validate"): "self",
    ("src/discovery/scan/cache.rs", "preopen_target_fs"): "domain",
    ("src/discovery/scan/cache.rs", "read_elf_snapshot"): "delegate",
    ("src/discovery/scan/cache.rs", "read_elf_snapshot_with"): "delegate",
    ("src/discovery/scan/cache.rs", "read_raw_scan_facts_budgeted"): "delegate",
    ("src/discovery/scan/acquire.rs", "acquire_cold_survivor_maps"): "domain",
    ("src/discovery/scan/acquire.rs", "acquire_scan_maps"): "domain",
    ("src/discovery/scan/bracket.rs", "attribute_module_hint"): "domain",
    ("src/discovery/scan/cache.rs", "cursor_file_key_for"): "domain",
    ("src/discovery/scan/acquire.rs", "exe_link"): "domain",
    ("src/discovery/scan/acquire.rs", "exe_target"): "domain",
    ("src/discovery/scan/acquire.rs", "final_generation"): "domain",
    ("src/discovery/scan/witness.rs", "first_attributable_hint"): "domain",
    ("src/discovery/scan/acquire.rs", "held_identity"): "domain",
    ("src/discovery/scan/witness.rs", "hint_gate"): "delegate",
    ("src/discovery/scan/witness.rs", "hint_identity"): "delegate",
    ("src/discovery/scan/acquire.rs", "lower_candidates"): "domain",
    ("src/discovery/scan/witness.rs", "lower_proven_key"): "domain",
    ("src/discovery/scan/witness.rs", "map_files_open_proven"): "domain",
    ("src/discovery/scan/witness.rs", "mapped_file_guard"): "domain",
    ("src/discovery/scan/witness.rs", "mem_open_exited"): "domain",
    ("src/discovery/scan/witness.rs", "mem_open_exited_for_view"): "domain",
    ("src/discovery/scan/acquire.rs", "open_lower_candidate"): "delegate",
    ("src/discovery/scan/acquire.rs", "open_map_files"): "domain",
    ("src/discovery/scan/acquire.rs", "open_mapped_object"): "domain",
    ("src/discovery/scan/acquire.rs", "open_maps"): "domain",
    ("src/discovery/scan/acquire.rs", "open_mem"): "domain",
    ("src/discovery/scan/witness.rs", "open_object_with_map_files_fallback"): "delegate",
    ("src/discovery/scan/witness.rs", "opened_file_identity_guard"): "domain",
    ("src/discovery/scan/cache.rs", "preopen_consult"): "domain",
    ("src/discovery/scan/cache.rs", "preopen_roots_match"): "domain",
    ("src/discovery/scan/cache.rs", "preopen_same_root"): "domain",
    ("src/discovery/scan/witness.rs", "prove_lower_candidates"): "domain",
    ("src/discovery/scan/cache.rs", "provider_facts_for"): "domain",
    ("src/discovery/scan/acquire.rs", "range_identities"): "domain",
    ("src/discovery/scan/acquire.rs", "range_identity"): "domain",
    ("src/discovery/scan/budget.rs", "record_decode_cursor"): "domain",
    ("src/discovery/scan/cache.rs", "record_module_cursor"): "domain",
    ("src/discovery/scan/cache.rs", "record_pending_cursor"): "domain",
    ("src/discovery/scan/cache.rs", "record_pending_cursor_uncompleted"): "domain",
    ("src/discovery/scan.rs", "scan_pid"): "domain",
    ("src/discovery/scan.rs", "scan_process_view"): "domain",
    ("src/discovery/scan/bracket.rs", "resume_view_exec"): "delegate",
    ("src/discovery/scan/bracket.rs", "scan_process_view_examined"): "domain",
    ("src/discovery/scan/bracket.rs", "scan_process_view_held"): "domain",
    ("src/discovery/scan/bracket.rs", "scan_process_view_with_io_mode"): "delegate",
    ("src/discovery/scan/bracket.rs", "scan_view_examined_mode"): "domain",
    ("src/discovery/scan/bracket.rs", "scan_view_with_custody"): "delegate",
    ("src/discovery/scan/bracket.rs", "scan_view_with_examined"): "delegate",
    ("src/discovery/scan/bracket.rs", "startup_exclude_conflict"): "domain",
    ("src/discovery/scan/acquire.rs", "stat_text"): "domain",
    ("src/discovery/scan/witness.rs", "target_maps_now_empty"): "domain",
    ("src/discovery/scan/acquire.rs", "target_mountinfo_is_empty"): "domain",
    ("src/discovery/scan/witness.rs", "witness_join_with_copyup"): "delegate",
    ("src/discovery/scan/witness.rs", "zero_read_names_exit"): "domain",
    ("src/discovery/scan_pass.rs", "decode_generation_live_cached"): "domain",
    ("src/discovery/scan_pass.rs", "record_decode_cursor"): "domain",
    ("src/discovery/scan_pass.rs", "retain_decode_cursor"): "domain",
    ("src/discovery/sweep_attribution.rs", "confirm"): "domain",
    ("src/discovery/sweep_attribution.rs", "confirm_with"): "delegate",
    ("src/discovery/sweep_attribution.rs", "confirm_with_resources"): "delegate",
    ("src/discovery/sweep_attribution.rs", "exe"): "domain",
    ("src/discovery/sweep_attribution.rs", "gone"): "domain",
    ("src/discovery/sweep_attribution.rs", "held"): "domain",
    ("src/discovery/sweep_attribution.rs", "lone_survivor_tid"): "domain",
    ("src/discovery/sweep_attribution.rs", "mapped_file"): "domain",
    ("src/discovery/sweep_attribution.rs", "mapped_files"): "domain",
    ("src/discovery/sweep_attribution.rs", "mapped_files_reserved"): "domain",
    ("src/discovery/sweep_attribution.rs", "mapped_identity"): "domain",
    ("src/discovery/sweep_attribution.rs", "maps"): "self",
    ("src/discovery/sweep_attribution.rs", "mint_member"): "domain",
    ("src/discovery/sweep_attribution.rs", "nonunique_inodes"): "domain",
    ("src/discovery/sweep_attribution.rs", "open"): "domain",
    ("src/discovery/sweep_attribution.rs", "open_maps"): "domain",
    ("src/discovery/sweep_attribution.rs", "prepare_confirmation"): "pid",
    ("src/discovery/unbound_exe.rs", "maps_identity_of_open_file"): "delegate",
    ("src/discovery/unbound_exe.rs", "index_dir"): "domain",
    ("src/discovery/unbound_exe.rs", "maps_identity_of"): "domain",
    ("src/discovery/unbound_exe.rs", "real_maps_identity"): "delegate",
    ("src/discovery/unbound_exe.rs", "real_maps_identity_proc_exe_link"): "delegate",
    ("src/discovery/unbound_exe.rs", "rebuild"): "self",
    ("src/discovery/unbound_exe.rs", "refresh_index_if_stale"): "self",
    ("src/discovery/unbound_exe.rs", "resolve"): "domain",
    ("src/discovery/unbound_exe.rs", "system_index_hits"): "self",
    ("src/doctor.rs", "assess_target_readability"): "tool",
    ("src/doctor.rs", "cgroup_check"): "tool",
    ("src/doctor.rs", "cgroup_version_check_at"): "tool",
    ("src/doctor.rs", "loader_sample_at"): "tool",
    ("src/doctor.rs", "probe"): "tool",
    ("src/doctor.rs", "probe_with_host"): "tool",
    ("src/doctor.rs", "proc_maps_check"): "tool",
    ("src/doctor.rs", "proc_mem_check"): "tool",
    ("src/doctor.rs", "run"): "tool",
    ("src/doctor.rs", "sysctl_check"): "tool",
    ("src/doctor.rs", "target_readability_check"): "tool",
    ("src/doctor.rs", "unified_hierarchy"): "tool",
    ("src/fanotify.rs", "prove_with_loader"): "delegate",
    ("src/fanotify.rs", "cancel_aware_mark"): "domain",
    ("src/fanotify.rs", "capture_loader_mount_pin"): "domain",
    ("src/fanotify.rs", "display_path_for"): "domain",
    ("src/fanotify.rs", "drain_final_tail"): "domain",
    ("src/fanotify.rs", "drain_final_tail_with"): "delegate",
    ("src/fanotify.rs", "drain_loop"): "domain",
    ("src/fanotify.rs", "drive_startup_slices"): "domain",
    ("src/fanotify.rs", "loader_exe_for_pidfd"): "domain",
    ("src/fanotify.rs", "mark_visible_filesystems"): "domain",
    ("src/fanotify.rs", "mount_identity_of_fd"): "domain",
    ("src/fanotify.rs", "open_file_for_mark_impl"): "delegate",
    ("src/fanotify.rs", "pid_of_pidfd"): "domain",
    ("src/fanotify.rs", "process_event"): "domain",
    ("src/fanotify.rs", "process_read"): "domain",
    ("src/fanotify.rs", "production_mark_slice"): "domain",
    ("src/fanotify.rs", "read_mount_table"): "domain",
    ("src/fanotify.rs", "resolve_loader_exe"): "domain",
    ("src/fanotify.rs", "run_slice_for_prev"): "domain",
    ("src/fanotify.rs", "startup_arming"): "domain",
    ("src/fanotify.rs", "try_mark_filesystem"): "delegate",
    ("src/fanotify.rs", "try_mark_filesystem_shared"): "delegate",
    ("src/fanotify.rs", "try_mark_filesystem_with"): "delegate",
    ("src/fd_budget.rs", "sample_in"): "delegate",
    ("src/first_use_probe/native.rs", "validate"): "domain",
    ("src/fixture_guard.rs", "cleanup_descendants"): "domain",
    ("src/fixture_guard.rs", "poll_descendants_gone"): "domain",
    ("src/inspect.rs", "run"): "domain",
    ("src/inspect.rs", "run_with_view"): "delegate",
    ("src/inspect.rs", "run_with_writer"): "delegate",
    ("src/inspect_identity.rs", "exe_identity"): "self",
    ("src/inspect_identity.rs", "start_time"): "self",
    ("src/inspect_system/identity.rs", "drop"): "output",
    ("src/inspect_system/identity.rs", "owns"): "output",
    ("src/inspect_system/identity.rs", "attribute_pass_with_kernel"): "domain",
    ("src/inspect_system/identity.rs", "attribute_sweep_with_kernel"): "domain",
    ("src/inspect_system/collect.rs", "census_over_cap"): "domain",
    ("src/inspect_system/collect.rs", "collect"): "domain",
    ("src/inspect_system/identity.rs", "collect_identity"): "domain",
    ("src/inspect_system/collect.rs", "collect_inventory_identity"): "domain",
    ("src/inspect_system/collect.rs", "collect_members"): "domain",
    ("src/inspect_system/collect.rs", "collect_members_identity"): "domain",
    ("src/inspect_system/collect.rs", "collect_pid_with_count_manifests"): "domain",
    ("src/inspect_system/identity.rs", "collect_system_with_identity"): "domain",
    ("src/inspect_system/collect.rs", "collect_with_budget"): "domain",
    ("src/inspect_system/collect.rs", "collect_with_count_manifests"): "domain",
    ("src/inspect_system/assemble.rs", "count_manifest_objects_for_reservation"): "delegate",
    ("src/inspect_system/identity.rs", "create"): "output",
    ("src/inspect_system/identity.rs", "create_at"): "output",
    ("src/inspect_system/collect.rs", "member_not_scanned"): "domain",
    ("src/inspect_system/assemble.rs", "prepare_count_manifests"): "domain",
    ("src/inspect_system/assemble.rs", "read_count_manifest_file"): "delegate",
    ("src/inspect_system/assemble.rs", "reserve_count_manifest_rows"): "domain",
    ("src/inspect_system/collect.rs", "run"): "domain",
    ("src/inspect_system/collect.rs", "run_with_writer"): "domain",
    ("src/inspect_system/collect.rs", "scan_member"): "domain",
    ("src/inspect_system/collect.rs", "scan_member_identity"): "domain",
    ("src/inspect_system/collect.rs", "scan_pinned_member"): "domain",
    ("src/inspect_system/collect.rs", "scan_pinned_member_identity"): "domain",
    ("src/inspect_system/collect.rs", "scan_pinned_member_inner"): "domain",
    ("src/inspect_system/identity.rs", "supports_exec_map"): "tool",
    ("src/inspect_system/inventory_cgroup.rs", "sample"): "domain",
    ("src/inspect_system/inventory_cgroup.rs", "check"): "self",
    ("src/inspect_system/inventory_cgroup.rs", "collect"): "domain",
    ("src/inspect_system/inventory_cgroup.rs", "collect_with"): "domain",
    ("src/inspect_system/inventory_cgroup.rs", "original_matches"): "domain",
    ("src/inspect_system/inventory_cgroup.rs", "sample_end"): "domain",
    ("src/inventory/capture.rs", "after_cgroup_commit"): "domain",
    ("src/inventory/capture.rs", "after_pass"): "domain",
    ("src/inventory/capture.rs", "after_pass_stopped"): "domain",
    ("src/inventory/capture.rs", "before_cgroup_commit"): "domain",
    ("src/inventory/capture.rs", "run_classic_finalizing"): "delegate",
    ("src/inventory/capture.rs", "service"): "self",
    ("src/inventory/capture.rs", "stage_held"): "self",
    ("src/inventory/capture.rs", "stage_native"): "domain",
    ("src/inventory/capture.rs", "stage_pass_evidence"): "domain",
    ("src/inventory/capture.rs", "step"): "domain",
    ("src/inventory/capture.rs", "stop"): "domain",
    ("src/inventory/capture.rs", "stop_after_error"): "domain",
    ("src/inventory/capture.rs", "stop_cancelled_scoped_startup"): "domain",
    ("src/inventory/capture.rs", "stop_cancelled_unscoped_startup"): "domain",
    ("src/inventory/capture.rs", "tick"): "self",
    ("src/inventory/capture_terminal_sweep.rs", "sweep_terminal_lifecycle"): "delegate",
    ("src/inventory/cbom/input.rs", "read_input"): "delegate",
    ("src/inventory/cbom/mod.rs", "check_output_alias"): "output",
    ("src/inventory/cbom/mod.rs", "run"): "output",
    ("src/inventory/cbom/mod.rs", "run_inner"): "delegate",
    ("src/inventory/cbom/mod.rs", "run_with_writer"): "delegate",
    ("src/inventory/cbom/mod.rs", "write_sink"): "output",
    ("src/inventory/dashboard.rs", "open"): "domain",
    ("src/inventory/diagnostics_output.rs", "deliver"): "output",
    ("src/inventory/diagnostics_output.rs", "existing_identity"): "output",
    ("src/inventory/diagnostics_output.rs", "fail_over"): "self",
    ("src/inventory/diagnostics_output.rs", "migrate_staging"): "self",
    ("src/inventory/diagnostics_output.rs", "prepare"): "domain",
    ("src/inventory/diagnostics_output.rs", "publish_tail"): "output",
    ("src/inventory/diagnostics_output.rs", "validate_aliases"): "domain",
    ("src/inventory/diagnostics_output.rs", "validate_aliases_with_identity"): "delegate",
    ("src/inventory/diagnostics_output.rs", "write"): "self",
    ("src/inventory/diagnostics_output.rs", "write_to_staging"): "self",
    ("src/inventory/diff/input.rs", "read_snapshot"): "delegate",
    ("src/inventory/diff/input.rs", "read_with_limits"): "delegate",
    ("src/inventory/diff/mod.rs", "check_output_alias"): "output",
    ("src/inventory/diff/mod.rs", "run"): "output",
    ("src/inventory/diff/mod.rs", "run_inner"): "delegate",
    ("src/inventory/diff/mod.rs", "run_with_writer"): "delegate",
    ("src/inventory/diff/mod.rs", "write_report"): "output",
    ("src/inventory/driver.rs", "commit_retry_unarmed_disclosure"): "self",
    ("src/inventory/driver.rs", "snapshot_identity_summary_for_final"): "self",
    ("src/inventory/events.rs", "rename_noreplace"): "output",
    ("src/inventory/events.rs", "append"): "self",
    ("src/inventory/events.rs", "append_sized"): "self",
    ("src/inventory/events.rs", "create"): "output",
    ("src/inventory/events.rs", "dump_all"): "output",
    ("src/inventory/events.rs", "emit"): "output",
    ("src/inventory/events.rs", "enforce_retention"): "self",
    ("src/inventory/events.rs", "existing_target_kind"): "output",
    ("src/inventory/events.rs", "finish"): "self",
    ("src/inventory/events.rs", "next_rotation_seq"): "output",
    ("src/inventory/events.rs", "open_event_live_file"): "output",
    ("src/inventory/events.rs", "open_failed"): "output",
    ("src/inventory/events.rs", "remove_retained_file"): "output",
    ("src/inventory/events.rs", "rename_live_to_rotated"): "output",
    ("src/inventory/events.rs", "reserve"): "self",
    ("src/inventory/events.rs", "rotate"): "self",
    ("src/inventory/events.rs", "rotate_if_needed"): "self",
    ("src/inventory/events.rs", "sweep"): "output",
    ("src/inventory/events.rs", "sweep_exact"): "output",
    ("src/inventory/events.rs", "write"): "output",
    ("src/inventory/semantics.rs", "refresh_candidate_with_custody_driving"): "delegate",
    ("src/inventory/semantics.rs", "service_terminal_quantum_committing_driving"): "self",
    ("src/inventory/semantics.rs", "tick_driving"): "domain",
    ("src/inventory/semantics.rs", "validate_current_driving"): "domain",
    ("src/inventory/setup.rs", "finish"): "output",
    ("src/inventory/pass.rs", "apply"): "domain",
    ("src/inventory/pass.rs", "apply_one_pass"): "domain",
    ("src/inventory/driver.rs", "attempt_deferred_scan_seal"): "domain",
    ("src/inventory/setup.rs", "bind_semantic_callers"): "domain",
    ("src/inventory/setup.rs", "bind_semantic_callers_inner"): "delegate",
    ("src/inventory/pass.rs", "collector"): "self",
    ("src/inventory/pass.rs", "commit"): "self",
    ("src/inventory/driver.rs", "commit_reclaim_stall_disclosure"): "self",
    ("src/inventory/driver.rs", "commit_scan_terminal_disclosures"): "self",
    ("src/inventory/seal.rs", "commit_semantic_finish"): "domain",
    ("src/inventory/driver.rs", "commit_settled_aggregate_disclosure"): "self",
    ("src/inventory/driver.rs", "commit_tail_disclosure"): "self",
    ("src/inventory/driver.rs", "commit_terminal_disclosures_for_final"): "self",
    ("src/inventory/driver.rs", "commit_with_acquisition"): "delegate",
    ("src/inventory/pass.rs", "emit_commit"): "domain",
    ("src/inventory/pass.rs", "emit_pass_events"): "domain",
    ("src/inventory/pass.rs", "emit_stop_events"): "domain",
    ("src/inventory/pass.rs", "emit_totals_if_due"): "domain",
    ("src/inventory/seal.rs", "fallback_shell"): "domain",
    ("src/inventory/terminal.rs", "finish_failed_startup"): "domain",
    ("src/inventory/terminal.rs", "finish_failed_startup_guarded"): "domain",
    ("src/inventory/dashboard_run.rs", "finish_output"): "domain",
    ("src/inventory/pass.rs", "finish_pass"): "self",
    ("src/inventory/dashboard_run.rs", "finish_runtime_output"): "domain",
    ("src/inventory/driver.rs", "disclose_post_seat_scan_seal_pending"): "delegate",
    ("src/inventory/driver.rs", "disclose_terminal_scan_seal_pending"): "delegate",
    ("src/inventory/driver.rs", "hold_joint_commit_lane_and_publish"): "domain",
    ("src/inventory/driver.rs", "hold_joint_lane_for_exit"): "domain",
    ("src/inventory/pass.rs", "on_lane_stopped"): "self",
    ("src/inventory/pass.rs", "on_stop_requested"): "self",
    ("src/inventory/pass.rs", "on_tick"): "self",
    ("src/inventory/pass.rs", "on_tick_with_acquisition"): "delegate",
    ("src/inventory/setup.rs", "open_native_lane"): "domain",
    ("src/inventory/setup.rs", "open_native_lane_with"): "delegate",
    ("src/inventory/setup.rs", "pin_inventory_prearm"): "domain",
    ("src/inventory/pass.rs", "poll_commit"): "self",
    ("src/inventory/pass.rs", "poll_commit_with_acquisition"): "delegate",
    ("src/inventory/driver.rs", "poll_joint_commit_path"): "domain",
    ("src/inventory/driver.rs", "poll_promotion"): "self",
    ("src/inventory/setup.rs", "prepare"): "domain",
    ("src/inventory/setup.rs", "primary_existing_identity"): "output",
    ("src/inventory/driver.rs", "resolve_preparation_job"): "domain",
    ("src/inventory/dashboard_run.rs", "retire_rendered_callers"): "domain",
    ("src/inventory/dashboard_run.rs", "retire_rendered_callers_with_stop"): "delegate",
    ("src/inventory/seal.rs", "retry_journal_without_sizes"): "domain",
    ("src/inventory/dashboard_run.rs", "run"): "domain",
    ("src/inventory/dashboard_run.rs", "run_dashboard"): "delegate",
    ("src/inventory/driver.rs", "run_semantic_terminal_sequence"): "self",
    ("src/inventory/terminal.rs", "run_with_terminal_budget"): "delegate",
    ("src/inventory/seal.rs", "scan_seal_peek_sets"): "domain",
    ("src/inventory/seal.rs", "seal_mint_start_subsets"): "domain",
    ("src/inventory/seal.rs", "seal_prepare_subset"): "domain",
    ("src/inventory/seal.rs", "seal_start_live"): "domain",
    ("src/inventory/terminal.rs", "service_linked_joint_hook"): "delegate",
    ("src/inventory/driver.rs", "step_begun_joint_finish_with_warn"): "delegate",
    ("src/inventory/driver.rs", "step_not_begun_joint_finish"): "delegate",
    ("src/inventory/driver.rs", "settle_scan_seal"): "self",
    ("src/inventory/setup.rs", "start_semantic_lane"): "domain",
    ("src/inventory/driver.rs", "take_promotion_work"): "self",
    ("src/inventory/setup.rs", "validate_primary_destinations"): "domain",
    ("src/inventory/driver.rs", "wind_down_installed_promotion"): "self",
    ("src/inventory/present/snapshot.rs", "capture_inner"): "delegate",
    ("src/inventory/promotion/lifecycle.rs", "prepare"): "self",
    ("src/inventory/semantics.rs", "commit_drained_batch"): "domain",
    ("src/inventory/semantics.rs", "current_provider_subject"): "self",
    ("src/inventory/semantics.rs", "from_live_owner"): "domain",
    ("src/inventory/semantics.rs", "prepare_caller_admission"): "delegate",
    ("src/inventory/semantics.rs", "prepare_caller_admission_collected"): "delegate",
    ("src/inventory/semantics.rs", "prepare_caller_admission_collected_at_q"): "delegate",
    ("src/inventory/semantics.rs", "prepare_refreshed_caller_admission"): "delegate",
    ("src/inventory/semantics.rs", "refresh_candidate_with_custody"): "delegate",
    ("src/inventory/semantics.rs", "refresh_candidate_with_custody_inner"): "delegate",
    ("src/inventory/semantics.rs", "service_joint_for_linked_hook"): "delegate",
    ("src/inventory/semantics.rs", "service_quantum"): "self",
    ("src/inventory/semantics.rs", "service_take_refresh_sweep"): "self",
    ("src/inventory/semantics.rs", "service_terminal_quantum_committing"): "self",
    ("src/inventory/semantics.rs", "start_live"): "domain",
    ("src/inventory/semantics.rs", "tick"): "domain",
    ("src/inventory/semantics.rs", "validate_current"): "domain",
    ("src/inventory/semantics.rs", "validate_current_for_provider"): "domain",
    ("src/inventory/semantics.rs", "validate_current_provider_subject"): "domain",
    ("src/inventory/semantics/joint.rs", "bind_collected_semantic_callers"): "domain",
    ("src/inventory/semantics/joint.rs", "bind_collected_semantic_callers_at_q"): "domain",
    ("src/inventory/semantics/joint.rs", "bind_semantic_callers_inner"): "delegate",
    ("src/inventory/semantics/joint.rs", "bind_semantic_callers_with_q"): "delegate",
    ("src/inventory/semantics/joint.rs", "recheck_birth"): "domain",
    ("src/inventory/semantics/joint.rs", "take_for"): "domain",
    ("src/inventory/semantics/joint/machine.rs", "acquire_absence"): "domain",
    ("src/inventory/semantics/joint/machine.rs", "advance"): "domain",
    ("src/inventory/semantics/joint/machine.rs", "consume_birth"): "domain",
    ("src/inventory/semantics/joint/machine.rs", "consume_birth_at_q"): "domain",
    ("src/inventory/semantics/joint/machine.rs", "drive_finish"): "domain",
    ("src/inventory/semantics/joint/machine.rs", "poll_commit_with_io"): "delegate",
    ("src/inventory/semantics/joint/machine.rs", "poll_commit_with_io_and_acquisition"): "delegate",
    ("src/inventory/semantics/joint/machine.rs", "poll_finish_inner"): "delegate",
    ("src/inventory/semantics/joint/machine.rs", "poll_finish_with_io"): "delegate",
    ("src/inventory/semantics/joint/machine.rs", "poll_joint_commit"): "delegate",
    ("src/inventory/semantics/joint/machine.rs", "poll_joint_commit_with_acquisition"): "delegate",
    ("src/inventory/semantics/joint/machine.rs", "poll_joint_finish"): "delegate",
    ("src/inventory/semantics/joint/machine.rs", "prepare_publication"): "delegate",
    ("src/inventory/semantics/joint/machine.rs", "prepare_publication_at_q"): "delegate",
    ("src/inventory/semantics/joint/machine.rs", "prepare_publication_at_q_with_acquisition"): "delegate",
    ("src/inventory/semantics/joint/machine.rs", "prepare_publication_with_acquisition"): "delegate",
    ("src/inventory/semantics/joint/machine.rs", "service_finish_discovery"): "domain",
    ("src/inventory/semantics/joint/machine.rs", "service_joint"): "delegate",
    ("src/inventory/semantics/joint/machine.rs", "service_joint_with_acquisition"): "delegate",
    ("src/inventory/semantics/joint/machine.rs", "service_with_io"): "delegate",
    ("src/inventory/semantics/joint/machine.rs", "service_with_io_and_acquisition"): "delegate",
    ("src/inventory/semantics/selected.rs", "from_closed_native"): "domain",
    ("src/manifest_input.rs", "read_manifest"): "delegate",
    ("src/memory_counters.rs", "proc_pid_live"): "pid",
    ("src/metrics/counter_reader.rs", "read_banked"): "domain",
    ("src/metrics/counter_reader.rs", "read_bound"): "domain",
    ("src/metrics/k0_live_cells.rs", "build_with_base"): "fixture",
    ("src/metrics/k0_live_cells.rs", "has"): "self",
    ("src/metrics/k0_live_cells.rs", "has_line"): "self",
    ("src/metrics/k0_live_cells.rs", "k0_detail_inner"): "fixture",
    ("src/metrics/k0_live_cells.rs", "k0_exec_inner"): "fixture",
    ("src/metrics/k0_live_cells.rs", "k0_owned_run"): "fixture",
    ("src/metrics/k0_live_cells.rs", "k0_pid_exit_inner"): "fixture",
    ("src/metrics/k0_live_cells.rs", "k0_run_inner"): "fixture",
    ("src/metrics/k0_live_cells.rs", "ledger_main_counts"): "fixture",
    ("src/metrics/k0_live_cells.rs", "observer_evidence"): "fixture",
    ("src/metrics/k0_live_cells.rs", "observer_log_tail"): "fixture",
    ("src/metrics/k0_live_cells.rs", "require_attached_probes"): "fixture",
    ("src/metrics/k0_live_cells.rs", "spawn_chain"): "delegate",
    ("src/metrics/k0_live_cells.rs", "spawn_mech"): "delegate",
    ("src/metrics/k0_live_cells.rs", "tail"): "fixture",
    ("src/metrics/k0_live_cells.rs", "wait_for"): "delegate",
    ("src/metrics/k0_live_cells.rs", "wait_for_line"): "delegate",
    ("src/metrics/k0_live_cells.rs", "wait_for_observer_row"): "fixture",
    ("src/metrics/k0_live_cells.rs", "wait_for_observer_stop"): "fixture",
    ("src/metrics/selected_detail.rs", "reserve_detail_window"): "domain",
    ("src/metrics/selected_detail.rs", "reserve_detail_window_on_banks"): "domain",
    ("src/metrics/selected_detail.rs", "reserve_detail_window_on_banks_collecting"): "domain",
    ("src/metrics/selected_detail.rs", "reserve_gate"): "domain",
    ("src/metrics/selected_detail_driver.rs", "close_k0_production"): "domain",
    ("src/metrics/selected_detail_driver.rs", "k0_broad_read"): "domain",
    ("src/metrics/selected_detail_driver.rs", "open_k0_production"): "domain",
    ("src/metrics/selected_detail_driver.rs", "reserve"): "domain",
    ("src/metrics/selected_detail_driver.rs", "resolve_selection"): "domain",
    ("src/metrics/selected_detail_driver.rs", "run_metrics_selection_stage"): "domain",
    ("src/output.rs", "abort"): "output",
    ("src/output.rs", "check_stream_file"): "output",
    ("src/output.rs", "fail_streaming_write_with_recovery"): "output",
    ("src/output.rs", "fail_write_with_recovery"): "output",
    ("src/output.rs", "finish"): "output",
    ("src/output.rs", "flush"): "output",
    ("src/output.rs", "handover_stream_file"): "output",
    ("src/output.rs", "linkat_unnamed"): "output",
    ("src/output.rs", "noted_error"): "output",
    ("src/output.rs", "openat2_directory"): "output",
    ("src/output.rs", "renameat"): "output",
    ("src/output.rs", "renameat_noreplace"): "output",
    ("src/output.rs", "save_report_file_to_recovery"): "output",
    ("src/output.rs", "unlinkat"): "output",
    ("src/output.rs", "write"): "output",
    ("src/output.rs", "begin"): "self",
    ("src/output.rs", "check_final_name"): "output",
    ("src/output.rs", "check_link_source"): "output",
    ("src/output.rs", "commit"): "self",
    ("src/output.rs", "commit_with_outcome"): "self",
    ("src/output.rs", "create"): "output",
    ("src/output.rs", "create_exact"): "output",
    ("src/output.rs", "create_fallback_recovered_dir"): "output",
    ("src/output.rs", "create_in"): "output",
    ("src/output.rs", "create_private_stream"): "output",
    ("src/output.rs", "create_private_stream_with"): "output",
    ("src/output.rs", "create_staging_over_chain"): "output",
    ("src/output.rs", "destination_identity"): "self",
    ("src/output.rs", "drop"): "self",
    ("src/output.rs", "finish_staging_over_chain"): "output",
    ("src/output.rs", "link_unnamed"): "self",
    ("src/output.rs", "metadata_at"): "output",
    ("src/output.rs", "migrate_staging_over_chain"): "output",
    ("src/output.rs", "open_candidate_file"): "output",
    ("src/output.rs", "open_directory_nofollow_walk"): "output",
    ("src/output.rs", "open_output_directory"): "output",
    ("src/output.rs", "open_output_directory_with"): "output",
    ("src/output.rs", "open_recovered_dir"): "output",
    ("src/output.rs", "open_recovered_dir_or_sibling_fallback"): "output",
    ("src/output.rs", "open_recovery_parent"): "output",
    ("src/output.rs", "openat_profile"): "output",
    ("src/output.rs", "openat_stream"): "output",
    ("src/output.rs", "openat_tmpfile"): "output",
    ("src/output.rs", "probe_handover"): "output",
    ("src/output.rs", "publish"): "self",
    ("src/output.rs", "recovery_parent_unusable"): "output",
    ("src/output.rs", "save_capture_at"): "output",
    ("src/output.rs", "save_over_chain"): "output",
    ("src/output.rs", "save_recovered_bytes"): "output",
    ("src/output.rs", "save_recovered_capture"): "output",
    ("src/output.rs", "save_stream_at"): "output",
    ("src/output.rs", "try_commit_once"): "self",
    ("src/output.rs", "verify_temp_identity"): "self",
    ("src/pidns.rs", "numbering_from"): "domain",
    ("src/pidns.rs", "read_proc_view_at"): "domain",
    ("src/pidns.rs", "visible_pids_at"): "domain",
    ("src/process.rs", "cold_closing_proof"): "domain",
    ("src/process.rs", "ensure_filesystem"): "self",
    ("src/process.rs", "generation_dead"): "domain",
    ("src/process.rs", "generation_gone"): "domain",
    ("src/process.rs", "generation_sameness"): "self",
    ("src/process.rs", "leader_exiting_not_zombie"): "domain",
    ("src/process.rs", "leader_is_sole_task"): "pid",
    ("src/process.rs", "leader_stat_live"): "domain",
    ("src/process.rs", "mapped_file_identity"): "self",
    ("src/process.rs", "metered_generation"): "self",
    ("src/process.rs", "metered_pid_generation"): "domain",
    ("src/process.rs", "metered_start_time"): "domain",
    ("src/process.rs", "mount_namespace_id"): "domain",
    ("src/process.rs", "mount_namespace_id_io"): "domain",
    ("src/process.rs", "open"): "domain",
    ("src/process.rs", "open_mapped_file"): "self",
    ("src/process.rs", "open_proc_dir"): "self",
    ("src/process.rs", "open_then_cached_mountinfo"): "delegate",
    ("src/process.rs", "open_then_mountinfo"): "delegate",
    ("src/process.rs", "open_with_filesystem"): "delegate",
    ("src/process.rs", "original_exited"): "self",
    ("src/process.rs", "original_generation_state"): "self",
    ("src/process.rs", "pid_generation_ended"): "pid",
    ("src/process.rs", "process_is_kthread"): "domain",
    ("src/process.rs", "process_is_zombie"): "domain",
    ("src/process.rs", "process_start_time"): "domain",
    ("src/process.rs", "process_stat_pair"): "domain",
    ("src/process.rs", "read_maps"): "self",
    ("src/process.rs", "read_maps_with"): "self",
    ("src/process.rs", "read_mountinfo"): "self",
    ("src/process.rs", "read_proc_stat"): "pid",
    ("src/process.rs", "relative_proc_open"): "ported",
    ("src/process.rs", "scan_failure_gone"): "domain",
    ("src/process.rs", "still_the_same"): "self",
    ("src/process.rs", "tgid_of"): "domain",
    ("src/process.rs", "verify"): "self",
    ("src/process.rs", "with_filesystem"): "delegate",
    ("src/process/cgroup_context.rs", "open_membership"): "domain",
    ("src/process/leader_exit.rs", "final_exit_in_progress"): "self",
    ("src/process/leader_exit.rs", "final_exit_with"): "delegate",
    ("src/process/leader_exit.rs", "hinted_member"): "self",
    ("src/process/leader_exit.rs", "leader"): "self",
    ("src/process/leader_exit.rs", "leader_exit_observation"): "self",
    ("src/process/leader_exit.rs", "member"): "domain",
    ("src/process/leader_exit.rs", "member_tgid"): "domain",
    ("src/process/leader_exit.rs", "observe_with"): "delegate",
    ("src/process/leader_exit.rs", "open_member"): "self",
    ("src/process/leader_exit.rs", "read_relative"): "ported",
    ("src/process/leader_exit.rs", "read_relative_io"): "ported",
    ("src/process/leader_exit.rs", "task_tgid"): "domain",
    ("src/process/leader_exit.rs", "tasks"): "self",
    ("src/process/metered_io.rs", "statx_path"): "ported",
    ("src/process/metered_io.rs", "directory"): "ported",
    ("src/process/metered_io.rs", "find_line"): "ported",
    ("src/process/metered_io.rs", "open"): "ported",
    ("src/process/metered_io.rs", "read_record"): "ported",
    ("src/process/metered_io.rs", "readlink_once"): "ported",
    ("src/process/view_filesystem.rs", "filesystem_at"): "domain",
    ("src/process/view_filesystem.rs", "mapped_file_metadata"): "self",
    ("src/process/view_filesystem.rs", "metered_cold_closing_proof"): "domain",
    ("src/process/view_filesystem.rs", "metered_group_current"): "domain",
    ("src/process/view_filesystem.rs", "metered_leader_at_z"): "domain",
    ("src/process/view_filesystem.rs", "open_before_with_namespace"): "delegate",
    ("src/process/view_filesystem.rs", "open_executable"): "self",
    ("src/process/view_filesystem.rs", "open_host_object"): "delegate",
    ("src/process/view_filesystem.rs", "open_mapped"): "domain",
    ("src/process/view_filesystem.rs", "open_mapped_fallback"): "delegate",
    ("src/process/view_filesystem.rs", "open_mapped_object"): "domain",
    ("src/process/view_filesystem.rs", "open_maps"): "self",
    ("src/process/view_filesystem.rs", "open_memory"): "self",
    ("src/process/view_filesystem.rs", "open_mountinfo"): "self",
    ("src/process/view_filesystem.rs", "open_rooted_detailed"): "delegate",
    ("src/process/view_filesystem.rs", "open_rooted_object_detailed"): "domain",
    ("src/process/view_filesystem.rs", "snapshot_leader_is_zombie"): "domain",
    ("src/process/view_filesystem.rs", "target_root_display"): "self",
    ("src/process/view_filesystem.rs", "target_root_identity"): "self",
    ("src/process/view_filesystem.rs", "task_ids"): "domain",
    ("src/process/view_filesystem.rs", "validate"): "delegate",
    ("src/process/view_filesystem.rs", "validate_with"): "delegate",
    ("src/process/view_filesystem.rs", "with_cold_snapshot_filesystem"): "delegate",
    ("src/process_access.rs", "live_has_maps"): "domain",
    ("src/process_access.rs", "live_open_mem"): "domain",
    ("src/render/json.rs", "cgroup_verbose_section_with_live_root"): "delegate",
    ("src/render/json.rs", "cgroups_out_with_live_root"): "delegate",
    ("src/render/discovery.rs", "match_forwarding_inputs"): "domain",
    ("src/render/discovery.rs", "match_forwarding_inputs_counted"): "domain",
    ("src/render/discovery.rs", "match_module_inputs"): "domain",
    ("src/run/child_exec.rs", "drain_exec_with"): "delegate",
    ("src/run/launch_exec.rs", "classify_launch_file"): "domain",
    ("src/run/account_drain.rs", "begin_trace_identity_stop"): "domain",
    ("src/run/launch_run.rs", "capture"): "domain",
    ("src/run/capture_profile.rs", "capture_profile"): "domain",
    ("src/run/capture_trace.rs", "capture_trace"): "domain",
    ("src/run/launch_run.rs", "capture_with_host"): "delegate",
    ("src/run/launch_exec.rs", "check_owned_target_runnable"): "domain",
    ("src/run/launch_exec.rs", "check_owned_target_runnable_with"): "delegate",
    ("src/run/seal.rs", "commit_streamed_report"): "domain",
    ("src/run/account_tick.rs", "drain_discovery_tick"): "domain",
    ("src/run/account_drain.rs", "drain_profile_events"): "domain",
    ("src/run/account_drain.rs", "drain_profile_events_to_position"): "domain",
    ("src/run/account_drain.rs", "drain_trace_events"): "domain",
    ("src/run/account_drain.rs", "drain_trace_events_from_with_identities"): "delegate",
    ("src/run/account_drain.rs", "drain_trace_events_to_position"): "domain",
    ("src/run/child.rs", "end_member_stops"): "domain",
    ("src/run/child.rs", "finish"): "self",
    ("src/run/handoff.rs", "finish_prearm_terminal"): "domain",
    ("src/run/account_metrics.rs", "identify_tracked"): "domain",
    ("src/run/launch_exec.rs", "launch_path_check"): "domain",
    ("src/run/child.rs", "observe_fork"): "domain",
    ("src/run/account_tick.rs", "pending_stop_pass"): "domain",
    ("src/run/account_drain.rs", "post_release_pass"): "domain",
    ("src/run/launch_env.rs", "production_dir_owner"): "domain",
    ("src/run/account_metrics.rs", "read_exe_observation"): "domain",
    ("src/run/account_metrics.rs", "read_exe_observation_with"): "domain",
    ("src/run/account_drain.rs", "reduce_profile_event"): "domain",
    ("src/run/account_drain.rs", "reduce_trace_event_with_identities"): "delegate",
    ("src/run/launch_exec.rs", "resolve"): "domain",
    ("src/run/account_metrics.rs", "resolve_pid_caller"): "domain",
    ("src/run/launch_exec.rs", "resolve_program"): "domain",
    ("src/run/launch_exec.rs", "resolve_program_in_path"): "domain",
    ("src/run/child.rs", "revalidate_after_exec"): "self",
    ("src/run/launch_run.rs", "run_loop"): "domain",
    ("src/run/launch_run.rs", "run_owned"): "domain",
    ("src/run/launch_run.rs", "run_owned_inner"): "delegate",
    ("src/run/launch_run.rs", "run_owned_inner_with_host"): "delegate",
    ("src/run/capture_profile.rs", "run_terminal"): "domain",
    ("src/run/account_display.rs", "run_tree_scope_or_exact"): "delegate",
    ("src/run/launch_env.rs", "runtime_dir_parent_trusted"): "domain",
    ("src/run/handoff_seal.rs", "seal_owned_handoff_partial"): "domain",
    ("src/run/handoff_seal.rs", "seal_owned_handoff_profile"): "domain",
    ("src/run/handoff_seal.rs", "seal_owned_handoff_trace"): "domain",
    ("src/run/account_tick.rs", "service_pause"): "domain",
    ("src/run/account_tick.rs", "service_pending_stop"): "domain",
    ("src/run/account_drain.rs", "service_trace_identity_terminal"): "domain",
    ("src/run/launch_exec.rs", "snap_path_candidate_is_runnable"): "domain",
    ("src/run/child.rs", "spawn_prepared"): "domain",
    ("src/run/launch_run.rs", "start_run_member_stops"): "domain",
    ("src/run/launch_exec.rs", "unchanged"): "self",
    ("src/run/account_drain.rs", "with_trace_identity_frame"): "delegate",
    ("src/run/root_fence_runtime.rs", "run_mode"): "domain",
    ("src/run/root_fence_runtime.rs", "scenario"): "domain",
    ("src/scope.rs", "openat2_nofollow_dir"): "domain",
    ("src/scope.rs", "capture_cgroup"): "domain",
    ("src/scope.rs", "cgroup"): "domain",
    ("src/scope.rs", "drop"): "self",
    ("src/scope.rs", "label"): "domain",
    ("src/scope.rs", "open_cgroup_dir"): "domain",
    ("src/scope.rs", "open_dir_nofollow_walk"): "domain",
    ("src/scope.rs", "place"): "domain",
    ("src/scope.rs", "remove_best_effort"): "self",
    ("src/scope.rs", "retention_notice"): "self",
    ("src/scope.rs", "survivors_excluding"): "self",
    ("src/scope/inventory_cgroup.rs", "locator"): "domain",
    ("src/scope/inventory_cgroup.rs", "open_members"): "domain",
    ("src/scope/inventory_cgroup.rs", "open_relative"): "domain",
    ("src/scope/inventory_cgroup.rs", "peek"): "domain",
    ("src/scope/inventory_cgroup.rs", "sample_inner"): "domain",
    ("src/scope/inventory_cgroup.rs", "sample_members"): "domain",
    ("src/scope/inventory_cgroup.rs", "validate"): "domain",
    ("src/scope/inventory_cgroup.rs", "next_candidates"): "domain",
    ("src/scope/inventory_cgroup.rs", "walk_inner"): "domain",
    ("src/semantic_capture.rs", "acquire_absence_birth"): "domain",
    ("src/semantic_capture.rs", "attachment_readback_stride"): "delegate",
    ("src/semantic_capture.rs", "consume_birth"): "domain",
    ("src/semantic_capture.rs", "custody"): "domain",
    ("src/semantic_capture.rs", "fresh_evidence"): "self",
    ("src/semantic_capture.rs", "receipt_state"): "domain",
    ("src/semantic_capture.rs", "refresh"): "domain",
    ("src/semantic_capture.rs", "refresh_collected"): "domain",
    ("src/semantic_capture.rs", "refresh_collected_with"): "delegate",
    ("src/semantic_capture.rs", "refresh_stage"): "domain",
    ("src/semantic_capture.rs", "refresh_with"): "delegate",
    ("src/semantic_capture.rs", "refresh_with_inner"): "delegate",
    ("src/semantic_capture.rs", "retain_post_attach"): "domain",
    ("src/semantic_capture.rs", "revalidate_for_take"): "self",
    ("src/semantic_capture.rs", "scan"): "domain",
    ("src/semantic_capture.rs", "scan_one_joined_key"): "domain",
    ("src/semantic_capture.rs", "scan_selected"): "domain",
    ("src/semantic_capture.rs", "sweep_take_refresh"): "domain",
    ("src/semantic_capture.rs", "sweep_take_refresh_with"): "delegate",
    ("src/semantic_capture.rs", "tick"): "domain",
    ("src/semantic_capture.rs", "tick_collected"): "domain",
    ("src/semantic_capture.rs", "tick_collected_with"): "delegate",
    ("src/semantic_capture.rs", "tick_with"): "delegate",
    ("src/semantic_capture.rs", "tick_with_inner"): "delegate",
    ("src/semantic_capture.rs", "validate_birth_candidate"): "domain",
    ("src/semantic_capture.rs", "validate_current"): "domain",
    ("src/semantic_capture.rs", "validate_current_with"): "delegate",
    ("src/semantics.rs", "note_cgroup_sighting"): "self",
    ("src/semantics.rs", "observe"): "self",
    ("src/semantics.rs", "observe_process"): "self",
    ("src/semantics.rs", "reject_history"): "self",
    ("src/semantics.rs", "reject_unadmitted"): "self",
    ("src/sink.rs", "private_description"): "domain",
    ("src/sink.rs", "proc_self_fd_reopen"): "domain",
    ("src/trace.rs", "on_event"): "domain",
    ("src/trace.rs", "on_event_process"): "domain",
    ("src/trace.rs", "on_event_process_with_executable"): "delegate",
    ("src/uretprobe_hazard.rs", "target_seccomp_mode"): "domain",
    ("crates/discover/src/discover/siblings.rs", "parse_queued"): "sandbox",
    ("crates/manifest/src/elf_agreement.rs", "dynamic_symbol_views_agree"): "delegate",
    ("crates/manifest/src/elf_agreement.rs", "exports_proof_within_prefix"): "delegate",
    ("crates/manifest/src/elf_agreement.rs", "found_exports_resolve_within_prefix"): "delegate",
    ("crates/manifest/src/elf_agreement.rs", "found_names_resolve"): "delegate",
    ("crates/manifest/src/elf_exports.rs", "export_facts_from_bytes"): "delegate",
    ("crates/manifest/src/elf_exports.rs", "export_facts_scattered"): "delegate",
    ("crates/manifest/src/elf_exports.rs", "exports_matching"): "delegate",
    ("crates/manifest/src/elf_exports.rs", "exports_matching_bounded"): "delegate",
    ("crates/manifest/src/elf_exports.rs", "read_export_facts"): "delegate",
    ("crates/manifest/src/elf_exports.rs", "read_export_facts_bounded"): "delegate",
    ("crates/manifest/src/elf_exports.rs", "read_export_facts_inner"): "delegate",
    ("crates/manifest/src/elf_hash.rs", "chain_word"): "delegate",
    ("crates/manifest/src/elf_hash.rs", "gnu_count_from_parsed"): "delegate",
    ("crates/manifest/src/elf_hash.rs", "gnu_resolve_from_parsed"): "delegate",
    ("crates/manifest/src/elf_hash.rs", "parse_gnu_table"): "delegate",
    ("crates/manifest/src/elf_hash.rs", "parse_sysv_table"): "delegate",
    ("crates/manifest/src/elf_hash.rs", "read"): "delegate",
    ("crates/manifest/src/elf_needed.rs", "needed_libraries"): "delegate",
    ("crates/manifest/src/elf_needed.rs", "needed_libraries_from_bytes"): "delegate",
    ("crates/manifest/src/elf_needed.rs", "needed_libraries_scattered"): "delegate",
    ("crates/manifest/src/elf_rawscan.rs", "raw_scan_facts_from_bytes_with_names"): "delegate",
    ("crates/manifest/src/elf_rawscan.rs", "read_raw_scan_facts_bounded"): "delegate",
    ("crates/manifest/src/elf_rawscan.rs", "read_raw_scan_facts_bounded_with_reader"): "delegate",
    ("crates/manifest/src/elf_snapshot.rs", "raw_scan_facts"): "delegate",
    ("crates/manifest/src/elf_snapshot.rs", "read"): "delegate",
    ("crates/manifest/src/elf_snapshot.rs", "read_bounded"): "delegate",
    ("crates/manifest/src/elf_snapshot.rs", "read_capped_with_reader"): "delegate",
    ("crates/manifest/src/elf_snapshot.rs", "read_with_reader"): "delegate",
    ("crates/manifest/src/elf_tables.rs", "entry_file_offset"): "delegate",
    ("crates/manifest/src/elf_tables.rs", "raw_scan_facts_from_bytes"): "delegate",
    ("crates/manifest/src/elf_tables.rs", "symbol_file_offset"): "delegate",
    ("crates/manifest/src/elf_tables.rs", "symbol_file_offset_bounded"): "delegate",
    ("crates/manifest/src/identity.rs", "finish_with_scattered"): "delegate",
    ("crates/manifest/src/identity.rs", "inspect_file_with_reader_bounded"): "delegate",
    ("crates/manifest/src/identity.rs", "inspect_scattered_with_reader"): "delegate",
    ("crates/manifest/src/identity.rs", "read_object_bytes_capped"): "domain",
    ("crates/manifest/src/identity.rs", "read_object_bytes_capped_inner"): "domain",
    ("crates/manifest/src/identity.rs", "read_object_bytes_capped_with_digest"): "domain",
    ("crates/manifest/src/identity.rs", "read_object_bytes_with_digest"): "domain",
    ("crates/manifest/src/identity.rs", "read_object_bytes_with_inner"): "domain",
    ("crates/manifest/src/ranged.rs", "fetch_ranged_elf"): "delegate",
    ("crates/manifest/src/ranged.rs", "fetch_ranged_elf_with_proof"): "delegate",
    ("crates/manifest/src/ranged.rs", "open"): "delegate",
    ("crates/manifest/src/ranged_walk.rs", "ranged_dynamic_agreement"): "delegate",
    ("crates/manifest/src/ranged_walk.rs", "ranged_found_exports_resolve"): "delegate",
    ("crates/shared/scopekit-heldfile/src/open.rs", "reopen_pinned"): "ported",
    ("crates/shared/scopekit-heldfile/src/read.rs", "read_object_bytes"): "ported",
    ("crates/shared/scopekit-heldfile/src/read.rs", "read_object_bytes_with"): "ported",
    ("crates/shared/scopekit-heldfile/src/read.rs", "read_object_bytes_with_digest"): "ported",
    ("crates/shared/scopekit-heldfile/src/read.rs", "read_object_bytes_with_inner"): "ported",
    ("crates/shared/scopekit-heldfile/src/rooted.rs", "open_rooted"): "ported",
    ("crates/shared/scopekit-heldfile/src/rooted.rs", "pin_rooted_regular"): "ported",
    ("crates/shared/scopekit-heldfile/src/rooted.rs", "reopen_pinned_regular"): "ported",
    ("src/attach/image_query.rs", "live_scan_query"): "domain",
    ("src/attach/image_query.rs", "query_images_raised"): "domain",
    ("src/attach/image_query.rs", "raised_query"): "domain",
    ("src/discovery/scan/acquire/empty_maps.rs", "classify_empty_maps_snapshot"): "domain",
    ("src/discovery/scan/bracket/entry.rs", "scan_process_view_with_io"): "delegate",
    ("src/discovery/scan/bracket/entry.rs", "scan_process_view_without_memory"): "domain",
    ("src/discovery/scan/cache/proof_charge.rs", "snapshot_raw_scan_facts"): "delegate",
    ("src/fanotify.rs", "process_event_inner"): "domain",
}


# Fuzzy layer: TEST-blanket scan only (whole-file globs for test files).
FUZZY_PATTERNS = [
    ("proc-literal", r'"/proc'),
    ("proc-root-param", r"proc_root|ProcRoot|proc-root"),
    ("dir-ops", r"\b(opendir|readdir|closedir|dirfd|getdents(64)?)\b"),
    ("link-ops", r"\bread_link\b|readlink"),
    ("meta-ops", r"\b(metadata|symlink_metadata)\b"),
    ("open-verbs", r"File::open|\.open\(|openat\(|OpenOptions"),
    ("stat-verbs", r"\b(statx|statfs|fstat)\b|::stat\(|libc::stat\b"),
    ("fd-census", r"/proc/self/fd|/proc/\{[^}]*\}/fd"),
    ("task-entries", r"/task/|/task\""),
    ("proc-entries", r"/(maps|stat|status|mountinfo|mounts|fdinfo|cgroup|exe|mem|cmdline|comm|io|statm|ns|root|attr|sys)(\"|/|\b)"),
    ("sys-entries", r"/proc/sys|/proc/(meminfo|filesystems|uptime|loadavg|pid_max|config\.gz)|smaps_rollup|timens_offsets|cgroup\.procs"),
    ("entry-names", r'c"(stat|status|maps|mountinfo|task|fdinfo|exe|mem)"'),
]

TEST_PATH = re.compile(r"test|/tests/|^tests/|d4_.*_cells\.rs$|test_subject\.rs$")


def is_test_file(path):
    """Test files by location: cross-file `#[cfg(test)] mod` gates and
    integration-test dirs are invisible to per-file parsing, so the
    filename rule scopes whole files (unchanged)."""
    return TEST_PATH.search(path) is not None


_CHAR_RE = re.compile(r"'(?:\\(?:u\{[0-9a-fA-F]{1,6}\}|x[0-9a-fA-F]{2}|.)|[^'\\])'")


def _is_char_start(text, i):
    r"""True when `text[i]` opens a char literal rather than a lifetime.

    `'x'`, `'\n'`, `'\x7f'`, `'\u{...}'` are chars; `'a`, `'static`
    are lifetimes (no closing quote after a 1-char or escape body).
    """
    return _CHAR_RE.match(text, i) is not None


def _lex_raw_string(text, i):
    """Consume `r"..."`, `r#"..."#`, `br"..."` at `text[i]`; return end."""
    j = i + (1 if text[i] == "b" else 0)
    assert text[j] == "r"
    j += 1
    hashes = 0
    while j < len(text) and text[j] == "#":
        hashes += 1
        j += 1
    assert j < len(text) and text[j] == '"'
    close = '"' + "#" * hashes
    end = text.find(close, j + 1)
    return len(text) if end < 0 else end + len(close)


def _lex_quoted(text, i, quote='"'):
    """Consume a `"..."`, `b"..."`, `'...'` or `b'...'` literal; return end."""
    j = i + (1 if text[i] == "b" else 0)
    assert text[j] == quote
    j += 1
    while j < len(text):
        if text[j] == "\\":
            j += 2
            continue
        if text[j] == quote:
            return j + 1
        j += 1
    return j


def rust_item_tokens(text):
    """Lex `text` into normalized tokens for item-identity comparison.

    Line and (nested) block comments are removed; string, char, byte,
    and raw-string literals survive as single opaque tokens so comment
    markers inside them cannot desynchronize the stream. Visibility
    (`pub` plus an optional `(...)` scope) is dropped and trailing
    commas (`,` before `)`, `]`, `}`) are normalized away, so rustfmt
    rewraps compare equal. Both mirror sides pass through this one
    function, so every normalization applies symmetrically.
    """
    toks = []
    i, n = 0, len(text)
    while i < n:
        c = text[i]
        if c.isspace():
            i += 1
            continue
        nxt = text[i + 1] if i + 1 < n else ""
        if c == "/" and nxt == "/":
            nl = text.find("\n", i)
            i = n if nl < 0 else nl + 1
            continue
        if c == "/" and nxt == "*":
            depth = 1
            i += 2
            while i < n and depth:
                if text[i] == "/" and i + 1 < n and text[i + 1] == "*":
                    depth += 1
                    i += 2
                elif text[i] == "*" and i + 1 < n and text[i + 1] == "/":
                    depth -= 1
                    i += 2
                else:
                    i += 1
            continue
        if c == '"' or (c == "b" and nxt == '"'):
            j = _lex_quoted(text, i)
            toks.append(text[i:j])
            i = j
            continue
        if (c == "r" and re.match(r"r#*\"", text[i:])) or \
                (c == "b" and re.match(r"br#*\"", text[i:])):
            j = _lex_raw_string(text, i)
            toks.append(text[i:j])
            i = j
            continue
        if c == "'" and _is_char_start(text, i):
            j = _lex_quoted(text, i, quote="'")
            toks.append(text[i:j])
            i = j
            continue
        if c == "b" and nxt == "'" and _is_char_start(text, i + 1):
            j = _lex_quoted(text, i, quote="'")
            toks.append(text[i:j])
            i = j
            continue
        if c == "r" and nxt == "#" and i + 2 < n and \
                (text[i + 2] == "_" or text[i + 2].isalpha()):
            m = re.match(r"r#[A-Za-z_][A-Za-z0-9_]*", text[i:])
            toks.append(m.group(0))
            i += len(m.group(0))
            continue
        if c == "_" or c.isalpha():
            m = re.match(r"[A-Za-z_][A-Za-z0-9_]*", text[i:])
            toks.append(m.group(0))
            i += len(m.group(0))
            continue
        if c.isdigit():
            m = re.match(r"[0-9][0-9a-zA-Z_]*"
                         r"(?:\.[0-9][0-9a-zA-Z_]*)?"
                         r"(?:[eE][+-]?[0-9][0-9a-zA-Z_]*)?", text[i:])
            toks.append(m.group(0))
            i += len(m.group(0))
            continue
        toks.append(c)
        i += 1
    # Drop visibility (`pub`, `pub(crate)`, `pub(in path)`, ...).
    novis = []
    k = 0
    while k < len(toks):
        if toks[k] == "pub":
            k += 1
            if k < len(toks) and toks[k] == "(":
                depth = 1
                k += 1
                while k < len(toks) and depth:
                    if toks[k] == "(":
                        depth += 1
                    elif toks[k] == ")":
                        depth -= 1
                    k += 1
            continue
        novis.append(toks[k])
        k += 1
    # Drop trailing commas (`,` immediately before a closer).
    out = []
    for k, tok in enumerate(novis):
        if tok == "," and k + 1 < len(novis) and \
                novis[k + 1] in (")", "]", "}"):
            continue
        out.append(tok)
    return out


def token_hash(tokens):
    """Stable sha256 over a normalized token stream (identity key)."""
    h = hashlib.sha256()
    for tok in tokens:
        h.update(tok.encode("utf-8"))
        h.update(b"\x00")
    return h.hexdigest()


def bound_item_hash(path, tokens):
    """File-bound identity hash: the holding file plus the tokens.

    A token-identical twin in another file (verbatim relocation)
    hashes differently, so a row or pin pointing at the twin
    drifts. The old-vs-copy verbatim comparison stays file-free:
    a faithful copy in another file MUST match.
    """
    return token_hash([path, *tokens])


# ONE exact resolver for every layer: a (file, full-path) pair names
# THE item only when the parser reports exactly one def with that
# path in that file. Bare names, suffixes, regexes and substrings
# never resolve here. Module-level (not nested) so the totality
# self-check and the L1 unit probe can import it; every `resolve_*`
# call site in this file targets this function and nothing else.
def resolve_item_identity(facts_map, path, segs):
    """Exact full-path def lookup: None (file unknown), [] / [d] / [...]."""
    fe = facts_map.get(path)
    if fe is None:
        return None
    return [d for d in fe.get("defs", [])
            if (d.get("path") or [d.get("name", "")]) == segs]


def _check_row_enclosing(facts_by_path, fail, p, lno, sym, rowno):
    # L1: the row's (file, line) locates the enclosing item through
    # the parser; the row sym must name it. A fn line carries the
    # fn's path tail, anything else `<top>` — the same contract the
    # §4 records keep via FileModel, so a row can never sit on a
    # regex/parser divergence (22214 such lines exist tree-wide;
    # zero are rowed). Files outside the facts belong to §4 (EXTRA),
    # not to this check. Deliberately a span *search*, not a path
    # resolution: same-path twins in disjoint spans (trait impls
    # sharing a method name, `#[cfg]` pairs) are disambiguated by
    # line, so this function never calls the resolver.
    where = f"CALLERS.md:{rowno}"
    fe = facts_by_path.get(p)
    if fe is None:
        return
    cands = [d for d in fe.get("defs", [])
             if isinstance(d.get("span"), dict)
             and d["span"].get("start_line", 1) <= lno
             <= d["span"].get("end_line", -1)]
    if not cands:
        if sym != "<top>":
            fail(f"{where}: row {p}:{lno} sym `{sym}` but the "
                 f"parser finds no enclosing item")
        return

    def _width(d):
        s = d["span"]
        return s.get("end_line", -1) - s.get("start_line", 1)

    width = min(_width(d) for d in cands)
    narrow = [d for d in cands if _width(d) == width]
    if len(narrow) > 1:
        fail(f"{where}: row {p}:{lno} sits in {len(narrow)} "
             f"same-span items (ambiguous)")
        return
    deep = narrow[0]
    tail = (deep.get("path") or [deep.get("name", "")])[-1]
    if deep.get("kind") == "fn":
        if tail != sym:
            fail(f"{where}: row {p}:{lno} sym `{sym}` disagrees "
                 f"with parser enclosing `{tail}`")
    elif sym != "<top>":
        fail(f"{where}: row {p}:{lno} sym `{sym}` is inside "
             f"{deep.get('kind')} `{tail}`, not a fn "
             f"(want `<top>`)")


def in_test_span(spans_by_file, path, lno):
    """Exact-layer test lookup from the extractor's `test_spans`.
    Files without facts fail closed to product (loud via rows)."""
    if is_test_file(path):
        return True
    spans = spans_by_file.get(path)
    if spans is None:
        return False
    return any(s <= lno <= e for s, e in spans)


def blank_strings_comments(text):
    """Copy of text with string/char-literal and comment chars blanked
    (newlines kept), so structural regexes never match inside them."""
    out = list(text)
    i, n = 0, len(text)

    def blank(a, b):
        for k in range(a, b):
            if out[k] != "\n":
                out[k] = " "

    while i < n:
        c = text[i]
        if c == "/" and i + 1 < n and text[i + 1] == "/":
            j = i
            while j < n and text[j] != "\n":
                j += 1
            blank(i, j)
            i = j
        elif c == "/" and i + 1 < n and text[i + 1] == "*":
            depth_c = 1
            j = i + 2
            while j < n and depth_c:
                if text[j] == "/" and j + 1 < n and text[j + 1] == "*":
                    depth_c += 1
                    j += 2
                elif text[j] == "*" and j + 1 < n and text[j + 1] == "/":
                    depth_c -= 1
                    j += 2
                else:
                    j += 1
            blank(i, j)
            i = j
        elif c == '"':
            j = i + 1
            while j < n and text[j] != '"':
                if text[j] == "\\":
                    j += 1
                j += 1
            blank(i, min(j + 1, n))
            i = min(j + 1, n)
        elif c == "r" and i + 1 < n and text[i + 1] in "#\"":
            j = i + 1
            hashes = 0
            while j < n and text[j] == "#":
                hashes += 1
                j += 1
            if j < n and text[j] == '"':
                j += 1
                closer = '"' + "#" * hashes
                k = text.find(closer, j)
                end = n if k == -1 else k + len(closer)
                blank(i, end)
                i = end
            else:
                i += 1
        elif c == "'" and i + 2 < n and (text[i + 2] == "'" or text[i + 1] == "\\"):
            j = i + 1
            while j < n and text[j] != "'":
                if text[j] == "\\":
                    j += 1
                j += 1
            blank(i, min(j + 1, n))
            i = min(j + 1, n)
        else:
            i += 1
    return "".join(out)


def tokenize(text):
    i, n, line = 0, len(text), 0
    while i < n:
        c = text[i]
        if c == "\n":
            line += 1
            i += 1
        elif c == "/" and i + 1 < n and text[i + 1] == "/":
            while i < n and text[i] != "\n":
                i += 1
        elif c == "/" and i + 1 < n and text[i + 1] == "*":
            depth_c = 1
            i += 2
            while i < n and depth_c:
                if text[i] == "/" and i + 1 < n and text[i + 1] == "*":
                    depth_c += 1
                    i += 2
                elif text[i] == "*" and i + 1 < n and text[i + 1] == "/":
                    depth_c -= 1
                    i += 2
                else:
                    if text[i] == "\n":
                        line += 1
                    i += 1
        elif c == '"':
            i += 1
            while i < n and text[i] != '"':
                if text[i] == "\\":
                    i += 1
                if text[i] == "\n":
                    line += 1
                i += 1
            i += 1
        elif c == "r" and i + 1 < n and text[i + 1] in "#\"":
            j = i + 1
            hashes = 0
            while j < n and text[j] == "#":
                hashes += 1
                j += 1
            if j < n and text[j] == '"':
                j += 1
                closer = '"' + "#" * hashes
                k = text.find(closer, j)
                if k == -1:
                    line += text[j:].count("\n")
                    i = n
                else:
                    line += text[j:k].count("\n")
                    i = k + len(closer)
            else:
                i += 1
        elif c == "'" and i + 2 < n and (text[i + 2] == "'" or text[i + 1] == "\\"):
            i += 1
            while i < n and text[i] != "'":
                if text[i] == "\\":
                    i += 1
                i += 1
            i += 1
        elif c in "{}":
            yield (c, line)
            i += 1
        else:
            i += 1


class FileModel:
    def __init__(self, root, path):
        self.path = path
        with open(os.path.join(root, path), encoding="utf-8", errors="replace") as fh:
            self.text = fh.read()
        self.lines = self.text.split("\n")
        # Masked twin: strings/comments blanked, so structural matches
        # (fn spans, use spans) never fire inside them.
        self.masked = blank_strings_comments(self.text)
        self.masked_lines = self.masked.split("\n")
        toks = list(tokenize(self.text))
        self.depth_at = [0] * (len(self.lines) + 1)
        d, ti = 0, 0
        for ln in range(len(self.lines)):
            while ti < len(toks) and toks[ti][1] < ln:
                d += 1 if toks[ti][0] == "{" else -1
                ti += 1
            self.depth_at[ln] = max(d, 0)
        # Test/product attribution comes from the extractor's JSON
        # (`test_context` per record, `test_spans` per file); this
        # model keeps only fn/use spans and enclosing symbols.
        # `use` statement spans (possibly multi-line): imports are not reads.
        self.use_spans = []
        for m in re.finditer(
            r"(?m)^[ \t]*(?:pub(?:\([^)]*\))?\s+)?use\b[^;]*;", self.masked
        ):
            start = self.masked.count("\n", 0, m.start()) + 1
            end = self.masked.count("\n", 0, m.end()) + 1
            self.use_spans.append((start, end))
        # enclosing-fn index: fn spans at any depth.
        self.fn_spans = []  # (name, start1, end1)
        for m in re.finditer(r"fn\s+([A-Za-z0-9_]+)\s*(?:<[^;{}]*>)?\s*\(", self.masked):
            lno = self.masked.count("\n", 0, m.start())
            self.fn_spans.append((m.group(1), lno + 1, None))
        # resolve ends: the closing brace caps every span (a top-level item
        # after a method body must not inherit the method's span), falling
        # back to next-fn-start for brace-less declarations.
        ordered = sorted(self.fn_spans, key=lambda s: s[1])
        braces = [(ln, b) for b, ln in toks]
        resolved = []
        for idx, (name, start, _) in enumerate(ordered):
            start_depth = self.depth_at[start - 1] if start - 1 < len(self.depth_at) else 0
            end = len(self.lines)
            for j in range(idx + 1, len(ordered)):
                _, other_start, _ = ordered[j]
                if self.depth_at[other_start - 1] <= start_depth:
                    end = other_start - 1
                    break
            # brace cap: match the first `{` at/after the fn line.
            opens = [ln for ln, b in braces if b == "{" and ln >= start - 1]
            if opens:
                depth = start_depth
                for ln, b in sorted(braces):
                    if ln < opens[0]:
                        continue
                    depth += 1 if b == "{" else -1
                    if depth <= start_depth:
                        end = min(end, ln + 1)
                        break
            # depth-drop cap: a span never outlives its enclosing block
            # (trait-decl spans end when the trait closes).
            for k in range(start, len(self.depth_at)):
                if self.depth_at[k] < start_depth:
                    end = min(end, k)
                    break
            resolved.append((name, start, end))
        self.fn_spans = resolved

    def enclosing_fn(self, lno):
        best = None
        for name, start, end in self.fn_spans:
            if start <= lno <= end and (best is None or start >= best[1]):
                best = (name, start, end)
        if best:
            return f"{best[0]}:{best[1]}-{best[2]}"
        return f"<top>:{lno}"

    def enclosing_symbol(self, lno):
        return self.enclosing_fn(lno).split(":")[0]


def unanalyzed_roots(root):
    """Extern crate names whose bodies are NOT in the parsed file set:
    registry deps (no `path`) plus path deps outside the parsed scopes
    (sibling `crates/shared/` lanes, out-of-tree paths). Names are
    normalized (`-` -> `_`); `[target.*]` tables included."""
    roots = set()

    def parsed_dir(path):
        rel = os.path.relpath(path, root)
        if rel == "." or rel.startswith(".."):
            return False
        if rel == "src" or rel.startswith("src/"):
            return True
        if rel == LANE_DIR + "/src" or rel.startswith(LANE_DIR + "/src/"):
            return True
        if rel == "crates" or rel.startswith("crates/"):
            rest = rel[len("crates/"):] if rel != "crates" else ""
            if rest in ("shared", "devtools"):
                return False
            if rest.startswith("shared/") or rest.startswith("devtools/"):
                return False
            return True
        return False

    def walk_deps(node, base):
        if isinstance(node, dict):
            for key, val in node.items():
                if key in ("dependencies", "dev-dependencies",
                           "build-dependencies") and isinstance(val, dict):
                    for name, spec in val.items():
                        norm = name.replace("-", "_")
                        p = spec.get("path") if isinstance(spec, dict) else None
                        if p is None:
                            roots.add(norm)
                        elif not parsed_dir(os.path.normpath(
                                os.path.join(base, p))):
                            roots.add(norm)
                else:
                    walk_deps(val, base)

    manifests = [os.path.join(root, "Cargo.toml")]
    crates = os.path.join(root, "crates")
    try:
        tops = sorted(os.listdir(crates))
    except OSError:
        tops = []
    for top in tops:
        mf = os.path.join(crates, top, "Cargo.toml")
        if os.path.isfile(mf):
            manifests.append(mf)
        sub = os.path.join(crates, top)
        try:
            subs = sorted(os.listdir(sub))
        except OSError:
            continue
        for s in subs:
            mf2 = os.path.join(sub, s, "Cargo.toml")
            if os.path.isfile(mf2):
                manifests.append(mf2)
    for mf in manifests:
        try:
            with open(mf, "rb") as fh:
                doc = tomllib.load(fh)
        except (OSError, tomllib.TOMLDecodeError):
            continue
        walk_deps(doc, os.path.dirname(mf))
    return roots


def normalize_type(text):
    """Concrete type name from a raw type slice, or None when
    unfilterable (impl/dyn/fn/tuple/generic/never). Strips
    references, lifetimes, smart-pointer wrappers that Deref
    (`Box`/`Rc`/`Arc`/`Ref`/`RefMut`), generics and module paths.
    Primitives pass through (`str`, `u32`); nothing in-tree matches
    them, so they fall back to consensus (correct: std binds)."""
    t = text
    for _ in range(6):
        m = re.match(r"^&\s*(?:'[a-zA-Z_]\w*\s*)?(?:mut\s*)?", t)
        if m:
            t = t[m.end():]
            continue
        m = re.match(r"^\*\s*(?:const|mut)\s*", t)
        if m:
            t = t[m.end():]
            continue
        break
    if (re.match(r"^\s*(?:unsafe\s+)?(?:extern\s*(?:\"[^\"]*\"\s*)?)?fn\b", t)
            or re.match(r"^\s*(?:impl|dyn)\b", t)
            or re.match(r"^\s*for\s*<", t)):
        return None
    t = re.sub(r"\s+", "", t)
    for _ in range(6):
        m = re.match(r"^(?:\w+::)*(Box|Rc|Arc|Ref|RefMut)<(.*)>$", t)
        if not m:
            break
        t = m.group(2)
    cut = None
    for i, ch in enumerate(t):
        if ch == "<" and cut is None:
            cut = i
    base = t[:cut] if cut is not None else t
    if not base or base[0] in "([!":
        return None
    name = base.split("::")[-1]
    if not re.fullmatch(r"[A-Za-z_][A-Za-z0-9_]*", name):
        return None
    if name in ("Self", "self", "super", "crate"):
        return None
    return name


def crate_inventory(root):
    """Public API of this crate as `mod::Item` / `mod::Type::Assoc` paths.

    Line-based over masked text with brace-depth tracking: top-level
    `pub` items, inherent-`impl` assoc fns/consts, enum variants, and
    pub struct fields. `#[cfg(test)]` items are excluded.
    """
    items = set()
    lib = os.path.join(root, CRATE_SRC, "lib.rs")
    try:
        lib_text = open(lib, encoding="utf-8", errors="replace").read()
    except OSError:
        return items
    mods = re.findall(r"(?m)^pub\s+mod\s+([A-Za-z0-9_]+)\s*;", lib_text)
    for mod in mods:
        path = os.path.join(root, CRATE_SRC, f"{mod}.rs")
        try:
            text = open(path, encoding="utf-8", errors="replace").read()
        except OSError:
            continue
        masked = blank_strings_comments(text)
        lines = masked.split("\n")
        toks = list(tokenize(text))
        depth_at = [0] * (len(lines) + 1)
        d, ti = 0, 0
        for ln in range(len(lines)):
            while ti < len(toks) and toks[ti][1] < ln:
                d += 1 if toks[ti][0] == "{" else -1
                ti += 1
            depth_at[ln] = max(d, 0)
        # cfg(test) gating: attribute line marks the next item line, and
        # a gated `mod` poisons its whole span (test-only helpers with
        # `pub` items, e.g. `syscall_test`, must not be valid targets).
        gated = set()
        for i, line in enumerate(lines):
            if not line.strip().startswith("#[cfg(test)]"):
                continue
            j = i + 1
            while j < len(lines) and not lines[j].strip():
                j += 1
            gated.add(j)
            if re.match(r"(pub\s+)?mod\s+[A-Za-z0-9_]*", lines[j].strip()):
                if "{" not in lines[j]:
                    continue  # `mod foo;` file decl: no inline span
                open_ln = j
                inner = depth_at[open_ln] + 1
                for k in range(j, len(lines)):
                    if k > open_ln and depth_at[k] < inner:
                        break
                    gated.add(k)
        # inherent impl spans: (type, start0, end0); trait impls skipped.
        impls = []
        for m in re.finditer(r"(?m)^impl\s*(?:<[^>]*>\s*)?([A-Za-z_][A-Za-z0-9_]*)", masked):
            lno = masked.count("\n", 0, m.start())
            if " for " in lines[lno].split("{")[0]:
                continue  # trait impl: no pub assoc items
            brace = masked.find("{", m.start())
            if brace == -1:
                continue
            open_ln = masked.count("\n", 0, brace)
            base = depth_at[open_ln + 1] if open_ln + 1 < len(depth_at) else 1
            end = len(lines) - 1
            for k in range(open_ln + 1, len(lines)):
                if depth_at[k] < base:
                    end = k - 1
                    break
            impls.append((m.group(1), open_ln, end))
        # enum spans for variants: (name, body_start0, end0).
        enums = []
        for m in re.finditer(r"(?m)^pub\s+enum\s+([A-Za-z_][A-Za-z0-9_]*)", masked):
            lno = masked.count("\n", 0, m.start())
            brace = masked.find("{", m.start())
            if brace == -1:
                continue
            open_ln = masked.count("\n", 0, brace)
            base = depth_at[open_ln + 1] if open_ln + 1 < len(depth_at) else 1
            end = len(lines) - 1
            for k in range(open_ln + 1, len(lines)):
                if depth_at[k] < base:
                    end = k - 1
                    break
            enums.append((m.group(1), open_ln, end, base))
        for i, line in enumerate(lines):
            if i in gated:
                continue
            stripped = line.strip()
            m = re.match(
                r"pub\s+(?:unsafe\s+)?(fn|struct|enum|const|static|trait|type)\s+"
                r"([A-Za-z_][A-Za-z0-9_]*)", stripped)
            if not m:
                continue
            name = m.group(2)
            if depth_at[i] != 0:
                continue  # nested (test mods, fn bodies): not public API
            items.add(f"{mod}::{name}")
        for typ, start, end in impls:
            for i in range(start + 1, end + 1):
                if i in gated:
                    continue
                m = re.match(
                    r"pub\s+(?:unsafe\s+)?(fn|const|static|type)\s+"
                    r"([A-Za-z_][A-Za-z0-9_]*)", lines[i].strip())
                if m:
                    items.add(f"{mod}::{typ}::{m.group(2)}")
        # pub struct fields: `mod::Struct::field` (braced structs only).
        for m in re.finditer(r"(?m)^pub\s+struct\s+([A-Za-z_][A-Za-z0-9_]*)", masked):
            brace = masked.find("{", m.start())
            semi = masked.find(";", m.start())
            if brace == -1 or (semi != -1 and semi < brace):
                continue  # tuple/unit struct: no named fields
            open_ln = masked.count("\n", 0, brace)
            base = depth_at[open_ln + 1] if open_ln + 1 < len(depth_at) else 1
            end = len(lines) - 1
            for k in range(open_ln + 1, len(lines)):
                if depth_at[k] < base:
                    end = k - 1
                    break
            for i in range(open_ln + 1, end + 1):
                if depth_at[i] != base or i in gated:
                    continue
                f = re.match(r"pub\s+([a-z_][A-Za-z0-9_]*)\s*:", lines[i].strip())
                if f:
                    items.add(f"{mod}::{m.group(1)}::{f.group(1)}")
        for enum, _start, end, base in enums:
            for i in range(_start + 1, end + 1):
                if depth_at[i] != base or i in gated:
                    continue
                m = re.match(r"([A-Z][A-Za-z0-9_]*)\s*(?:\(|\{|,|=|$)", lines[i].strip())
                if m:
                    items.add(f"{mod}::{enum}::{m.group(1)}")
    return items


def strip_comments_keep_strings(text):
    """Copy of text with // and /* */ comments blanked (strings kept)."""
    out = list(text)
    i, n = 0, len(text)

    def blank(a, b):
        for k in range(a, b):
            if out[k] != "\n":
                out[k] = " "

    while i < n:
        c = text[i]
        if c == "/" and i + 1 < n and text[i + 1] == "/":
            j = i
            while j < n and text[j] != "\n":
                j += 1
            blank(i, j)
            i = j
        elif c == "/" and i + 1 < n and text[i + 1] == "*":
            depth_c = 1
            j = i + 2
            while j < n and depth_c:
                if text[j] == "/" and j + 1 < n and text[j + 1] == "*":
                    depth_c += 1
                    j += 2
                elif text[j] == "*" and j + 1 < n and text[j + 1] == "/":
                    depth_c -= 1
                    j += 2
                else:
                    j += 1
            blank(i, j)
            i = j
        elif c == '"':
            j = i + 1
            while j < n and text[j] != '"':
                if text[j] == "\\":
                    j += 1
                j += 1
            i = min(j + 1, n)
        elif c == "r" and i + 1 < n and text[i + 1] in "#\"":
            j = i + 1
            hashes = 0
            while j < n and text[j] == "#":
                hashes += 1
                j += 1
            if j < n and text[j] == '"':
                closer = '"' + "#" * hashes
                k = text.find(closer, j + 1)
                i = n if k == -1 else k + len(closer)
            else:
                i += 1
        elif c == "'" and i + 2 < n and (text[i + 2] == "'" or text[i + 1] == "\\"):
            j = i + 1
            while j < n and text[j] != "'":
                if text[j] == "\\":
                    j += 1
                j += 1
            i = min(j + 1, n)
        else:
            i += 1
    return "".join(out)



def kind2_of(kind):
    """R3/KIND_TEST key: `exact:<label>` strips to the bare label;
    `call:<api>:<evidence>` strips to `call:<api>`."""
    if kind.startswith("exact:"):
        return kind[len("exact:"):]
    if kind.startswith("call:"):
        return "call:" + kind[len("call:"):].rsplit(":", 1)[0]
    return kind


def defname_of(line):
    """Item name defined on one raw line, or None."""
    m = re.search(r"(?:struct|enum|trait|const|static|type|fn)\s+([A-Za-z_]\w*)", line)
    return m.group(1) if m else None


def split_cells(line):
    """Split a markdown table row on unescaped pipes."""
    return [c.strip() for c in re.split(r"(?<!\\)\|", line.strip().strip("|"))]


_SYS_IDENT_RE = re.compile(r"(?:libc::)?SYS_[A-Za-z0-9_]+")


def syscall_number_key(arg_text):
    """`libc.syscall.SYS_*` for an exact syscall-number ident, else None.

    Only a complete bare `SYS_*` ident (local consts keep working) or an
    exact `libc::SYS_*` path attributes. Arithmetic, casts, strings,
    numbers, prefixed idents (`mySYS_*`), and anything else is
    unjudgeable: None (fail closed). Comments strip first, so a `SYS_*`
    mention in a comment is not the number. Shared with the sweep's
    liveness mining so the two cannot drift.
    """
    expr = strip_comments_keep_strings(arg_text).strip()
    m = _SYS_IDENT_RE.fullmatch(expr)
    if not m:
        return None
    return "libc.syscall." + m.group(0).split("::")[-1]


def main():
    argv = list(sys.argv[1:])
    emit_only = "--emit-records" in argv
    argv = [a for a in argv if a != "--emit-records"]
    emit_gaps = "--emit-mirror-gaps" in argv
    argv = [a for a in argv if a != "--emit-mirror-gaps"]
    facts_path = None
    if "--facts" in argv:
        i = argv.index("--facts")
        if i + 1 >= len(argv):
            print("usage: check-callers.py [--emit-records] [--facts PATH] "
                  "[--dump-facts PATH] [ROOT]", file=sys.stderr)
            sys.exit(2)
        facts_path = argv[i + 1]
        del argv[i:i + 2]
    dump_facts = None
    if "--dump-facts" in argv:
        i = argv.index("--dump-facts")
        if i + 1 >= len(argv):
            print("usage: check-callers.py [--emit-records] [--facts PATH] "
                  "[--dump-facts PATH] [ROOT]", file=sys.stderr)
            sys.exit(2)
        dump_facts = argv[i + 1]
        del argv[i:i + 2]
    args = argv
    # Absolute: tool_binary() joins root into --target-dir but builds
    # with cwd=tool_dir, so a relative root would nest the target dir
    # inside the tool dir and the exe check would miss it.
    root = os.path.abspath(args[0]) if args else subprocess.run(
        ["git", "rev-parse", "--show-toplevel"], capture_output=True, text=True, check=True
    ).stdout.strip()
    failures = []
    # Typed row-set gap records (Leg A/B stash here; printed under
    # --emit-mirror-gaps for exact-table sweep decisions).
    _mirror_gaps = []

    def fail(msg):
        failures.append(msg)

    # --- grep universe ------------------------------------------------------
    # Anchored exclusions (root-relative prefixes): this lane's own dir
    # (its src/tests join the universe separately) and the tool's
    # build outputs. The devtools tool area is likewise anchored (not
    # basename-matched) but re-included for its own §0b walk. Sibling
    # crates under crates/shared stay visible: only this crate's own
    # directory is cut out. Basename matching would hide every
    # sibling after the crates join.
    TOOL_DIRNAME = "crates/devtools/call-extract"
    DEVTOOLS_DIRNAME = os.path.dirname(TOOL_DIRNAME)
    EXCLUDED_PREFIXES = (
        LANE_DIR + "/",
        os.path.join(TOOL_DIRNAME, "target") + "/",
    )

    def excluded_tree(relpath):
        return relpath.startswith(EXCLUDED_PREFIXES)

    def run_grep(patterns):
        # Plain groups: valid in both ERE (grep) and Python re.
        # `(?:...)` is NOT valid ERE and silently degrades matching.
        combined = "|".join(f"({e[1]})" for e in patterns)
        out = subprocess.run(
            ["grep", "-rn", "-E", combined, "--include=*.rs",
             "src", "crates", "tests"],
            cwd=root, capture_output=True, text=True,
        )
        hits = []
        for mline in out.stdout.splitlines():
            parts = mline.split(":", 2)
            if len(parts) < 3:
                continue
            # The tool area stays out of the prod grep universe (§0b
            # covers devtools via syn facts instead).
            if excluded_tree(parts[0]) or \
                    parts[0].startswith(DEVTOOLS_DIRNAME + "/"):
                continue
            hits.append((parts[0], int(parts[1]), parts[2]))
        return hits

    # --- syn extraction universe (API discovery, no text matching) ------
    # #: call-extract subprocess bounds (seconds): the nested build
    # compiles a syn workspace from a warm cache; the run walks every
    # in-scope file. P11_CALL_EXTRACT_TIMEOUT overrides both (test
    # knob and CI tuning); unparseable values keep the default.
    CALL_EXTRACT_BUILD_TIMEOUT_S = 1200
    CALL_EXTRACT_RUN_TIMEOUT_S = 600

    def extract_timeout(default):
        try:
            return max(1, int(os.environ.get(
                "P11_CALL_EXTRACT_TIMEOUT", str(default))))
        except (TypeError, ValueError):
            return default

    def clean_cargo_env():
        env = dict(os.environ)
        # An inherited target dir would redirect (or break) the nested
        # build; the tool always builds into its own target/ below.
        env.pop("CARGO_TARGET_DIR", None)
        env.pop("CARGO_BUILD_BUILD_DIR", None)
        # An instrumented tool (coverage build) must write its raw
        # profile into the tool target dir (gitignored), never into
        # the worktree root where the hygiene scan would read it as
        # source dirt. The tool target dir exists by the time the
        # tool runs (the nested build creates it).
        env["LLVM_PROFILE_FILE"] = os.path.join(
            root, TOOL_DIRNAME, "target", "profraw-%p-%m.profraw")
        return env

    def tool_binary():
        # A prebuilt binary (CI: fetch + build + test the tool, then
        # point the closure at it) wins over the nested build; a set
        # but unusable path is a loud refusal, never a silent rebuild.
        prebuilt = os.environ.get("P11_CALL_EXTRACT")
        # Set-but-empty counts as set: a loud refusal, never a silent
        # nested build.
        if prebuilt is not None:
            if os.path.isfile(prebuilt) and os.access(prebuilt, os.X_OK):
                return prebuilt
            fail(f"call-extract refused: P11_CALL_EXTRACT={prebuilt!r} "
                 f"is not an executable file")
            return None
        tool_dir = os.path.join(root, TOOL_DIRNAME)
        target_dir = os.path.join(tool_dir, "target")
        exe = os.path.join(target_dir, "debug/call-extract")
        # No mtime fast path: always consult cargo, whose fingerprint
        # already no-ops when fresh and accounts for every input a
        # hand-rolled predicate would miss (Cargo.lock included).
        try:
            b = subprocess.run(
                ["cargo", "build", "--locked", "--offline",
                 "--target-dir", target_dir],
                cwd=tool_dir, capture_output=True, text=True,
                env=clean_cargo_env(),
                timeout=extract_timeout(CALL_EXTRACT_BUILD_TIMEOUT_S))
        except subprocess.TimeoutExpired:
            fail("call-extract refused: nested build timed out")
            return None
        except OSError as e:
            fail(f"call-extract refused: cannot run cargo: {e}")
            return None
        if b.returncode != 0:
            fail("call-extract build failed:\n" + b.stderr[-2000:])
            return None
        if not (os.path.isfile(exe) and os.access(exe, os.X_OK)):
            fail("call-extract refused: build succeeded but "
                 f"{exe} is missing or not executable")
            return None
        return exe

    def rs_files_under(top):
        hits = []
        base = os.path.join(root, top)
        in_devtools = (top == DEVTOOLS_DIRNAME)
        for dirpath, dirnames, filenames in os.walk(base):
            keep = []
            for d in dirnames:
                rel = os.path.relpath(os.path.join(dirpath, d), root) + "/"
                if excluded_tree(rel):
                    continue
                if not in_devtools and \
                        rel.startswith(DEVTOOLS_DIRNAME + "/"):
                    continue
                keep.append(d)
            dirnames[:] = keep
            for fn in filenames:
                if fn.endswith(".rs"):
                    hits.append(os.path.relpath(
                        os.path.join(dirpath, fn), root))
        return hits

    def product_files():
        files = rs_files_under("src")
        files += rs_files_under("crates")
        files += rs_files_under(LANE_DIR + "/src")
        return sorted(set(files))

    def devtools_files():
        return sorted(rs_files_under("crates/devtools"))

    def lane_test_files():
        return sorted(rs_files_under(LANE_DIR + "/tests"))

    def run_facts(files):
        # One extractor run over every in-scope file; the checker filters
        # the whole-graph facts itself. `--facts PATH` replays a saved
        # run (the sweep's rerun script only: mutants there never touch
        # product sources, asserted by the script; the cargo test always
        # extracts fresh).
        if facts_path is not None:
            try:
                with open(facts_path, encoding="utf-8") as fh:
                    raw = fh.read()
            except OSError as e:
                fail(f"--facts unreadable: {e}")
                return None
        else:
            exe = tool_binary()
            if exe is None:
                return None
            try:
                p = subprocess.run(
                    [exe, "--calls", "*", "--methods", "*"] + files,
                    cwd=root, capture_output=True, text=True,
                    env=clean_cargo_env(),
                    timeout=extract_timeout(CALL_EXTRACT_RUN_TIMEOUT_S))
            except subprocess.TimeoutExpired:
                fail("call-extract refused: extractor run timed out")
                return None
            except OSError as e:
                fail(f"call-extract refused: cannot run {exe}: {e}")
                return None
            if p.returncode != 0:
                fail("call-extract failed:\n" + p.stderr[-2000:])
                return None
            raw = p.stdout
        if dump_facts is not None and facts_path is None:
            try:
                with open(dump_facts, "w", encoding="utf-8") as _fh:
                    _fh.write(raw)
            except OSError as e:
                fail(f"--dump-facts unwritable: {e}")
                return None
        try:
            doc = json.loads(raw)
        except ValueError as e:
            fail(f"call-extract output is not JSON: {e}")
            return None
        if not isinstance(doc, dict) or doc.get("schema") != 1:
            fail("call-extract schema != 1")
            return None
        got = {f["path"]: f for f in doc.get("files", [])}
        missing = sorted(set(files) - set(got))
        extra = sorted(set(got) - set(files))
        if missing:
            fail(f"call-extract omitted {len(missing)} files: {missing[:5]}")
        if extra:
            fail(f"call-extract added {len(extra)} files: {extra[:5]}")
        for p in sorted(got):
            err = got[p].get("error")
            if err:
                fail(f"call-extract error {p}: {err.get('code')}: "
                     f"{err.get('detail', '')[:200]}")
        # Strict call-record shape: the producer emits form "path" or
        # "method" only, and every downstream read assumes the field
        # types below. Anything else is a typed refusal, never a
        # silent path-like default.
        for p in sorted(got):
            calls = got[p].get("calls", [])
            if not isinstance(calls, list):
                fail(f"call-extract malformed calls in {p}")
                continue
            for c in calls:
                if not isinstance(c, dict):
                    fail(f"call-extract malformed call record in {p}")
                    continue
                if c.get("form") not in ("path", "method"):
                    fail(f"call-extract malformed call form in {p}: "
                         f"{c.get('form')!r}")
                    continue
                if type(c.get("line")) is not int \
                        or type(c.get("col")) is not int:
                    fail(f"call-extract malformed call position in {p}")
                    continue
                enc = c.get("enclosing")
                if enc is not None and not isinstance(enc, str):
                    fail(f"call-extract malformed call enclosing in {p}")
                    continue
                if not isinstance(c.get("segments"), list):
                    fail(f"call-extract malformed call segments in {p}")
                    continue
                res = c.get("resolved")
                if res is not None and not isinstance(res, list):
                    fail(f"call-extract malformed call resolved in {p}")
                    continue
                if not isinstance(c.get("resolution"), str):
                    fail(f"call-extract malformed call resolution in {p}")
                    continue
                args = c.get("args")
                if not isinstance(args, list) or \
                        any(not isinstance(a, dict)
                            or not isinstance(a.get("text"), str)
                            for a in args):
                    fail(f"call-extract malformed call args in {p}")
                    continue
                rtext = c.get("receiver_text")
                if rtext is not None and not isinstance(rtext, str):
                    fail(f"call-extract malformed call receiver in {p}")
                    continue
                if not isinstance(c.get("receiver_idents"), list):
                    fail(f"call-extract malformed call receiver in {p}")
                    continue
                rsimple = c.get("receiver_simple")
                if rsimple is not None and not isinstance(rsimple, str):
                    fail(f"call-extract malformed call receiver in {p}")
                    continue
                tc = c.get("test_context")
                if tc is not None and type(tc) is not bool:
                    fail(f"call-extract malformed call test_context in {p}")
                    continue
        if failures:
            return None
        return doc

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

    all_files = product_files() + devtools_files() + lane_test_files()
    facts = run_facts(all_files)
    prod_facts = {}
    dev_facts = {}
    test_facts = {}
    if facts is not None:
        for f in facts.get("files", []):
            if f["path"].startswith("crates/devtools/"):
                dev_facts[f["path"]] = f
            elif f["path"].startswith(LANE_DIR + "/tests/"):
                test_facts[f["path"]] = f
            else:
                prod_facts[f["path"]] = f
    facts_by_path = {}
    if facts is not None:
        for f in facts.get("files", []):
            facts_by_path[f["path"]] = f

    # --- item-identity family (rows, pins, headers) ------------------------
    # `resolve_item_identity` and `_check_row_enclosing` live at
    # module level (shared with the totality self-check and the L1
    # unit probe); the cached readers below stay nested (root/fail).

    _file_lines_cache: dict[str, list] = {}

    def _cached_lines(path, where):
        lines = _file_lines_cache.get(path)
        if lines is None:
            try:
                with open(os.path.join(root, path), encoding="utf-8",
                            errors="replace") as _f:
                    lines = _f.read().split("\n")
            except OSError:
                fail(f"{where}: cannot read {path}")
                return None
            _file_lines_cache[path] = lines
        return lines

    def _span_text(path, span, where):
        # Item-anchored read: the extractor span (not a positional
        # cut) on the file that holds the item today. The spans
        # come from the same syn authority as every other check,
        # so no cargo round-trip is needed inside the checker.
        lines = _cached_lines(path, where)
        if lines is None:
            return None
        if not isinstance(span, dict):
            fail(f"{where}: malformed span")
            return None
        start, end = span.get("start_line"), span.get("end_line")
        if type(start) is not int or type(end) is not int or \
                start < 1 or end > len(lines) or start > end:
            fail(f"{where}: span [{start}, {end}] out of range")
            return None
        return "\n".join(lines[start - 1:end])

    # Exact-layer test lookup from the extractor's `test_spans`
    # (records carry their own `test_context`).
    spans_by_file: dict[str, list] = {}
    if facts is not None:
        for f in facts.get("files", []):
            spans = []
            for s in f.get("test_spans", []) or []:
                try:
                    start, end = s["start_line"], s["end_line"]
                except (KeyError, TypeError):
                    fail(f"malformed test span in {f.get('path')}")
                    continue
                if type(start) is not int or type(end) is not int:
                    fail(f"malformed test span in {f.get('path')}")
                    continue
                spans.append((start, end))
            spans_by_file[f["path"]] = spans
    # --- hit universe: one record per (line, match) --------------------------
    # record = (path, line, symbol, kind); kind is exact:<label> or
    # call:<api>:<evidence>.
    stripped_cache: dict[str, list] = {}

    def stripped_lines(path):
        if path not in stripped_cache:
            stripped_cache[path] = strip_comments_keep_strings(
                model(path).text).split("\n")
        return stripped_cache[path]

    records = set()
    for path, lno, text in run_grep(EXACT_PATTERNS):
        labels = attribute(EXACT_PATTERNS, path, text)
        if not labels:
            continue
        # Re-export lines are real dependency edges despite being `use`.
        if is_noise(path, lno, text) and "maps-reexport" not in labels:
            continue
        if in_test_span(spans_by_file, path, lno):
            continue
        sym = model(path).enclosing_symbol(lno)
        guard = stripped_lines(path)[lno - 1]
        for label in labels:
            pat = next(e[1] for e in EXACT_PATTERNS if e[0] == label)
            # A match living entirely inside a comment is not a mention.
            if not re.search(pat, guard):
                continue
            records.add((path, lno, sym, f"exact:{label}"))
    # --- syn record loop: one record per (line, tag) ---------------------
    # Calls are discovered by resolved path (use-aliases and full paths
    # included), never by spelling. A wrapper's own `fn NAME` never
    # appears here (defs are not calls). Several same-tag calls on one
    # line share one record with the strongest evidence (fix4 parity).
    def markers_of(clean_text):
        if "proc_root" in clean_text:
            return "proc_root"
        if "/proc" in clean_text:
            return "literal"
        if "PROC_" in clean_text:
            return "const"
        return None

    bound_cache = {}

    def syn_bound(path, fns_by_name, fn_name):
        key = (path, fn_name)
        if key in bound_cache:
            return bound_cache[key]
        lets = []
        for fn in fns_by_name.get(fn_name, []):
            lets += fn.get("lets", [])
        qual = [(L["name"], strip_comments_keep_strings(
            L.get("rhs_text", "")), set(L.get("rhs_idents", [])))
            for L in lets]
        bound = set()
        changed = True
        while changed:
            changed = False
            for name, rhs_clean, idents in qual:
                if name in bound:
                    continue
                if markers_of(rhs_clean) or (idents & bound):
                    bound.add(name)
                    changed = True
        bound_cache[key] = bound
        return bound

    def syn_evidence(call, role, bound):
        if role == "held":
            return "wrapper"
        args = call.get("args", [])
        if role == "receiver":
            rtext = strip_comments_keep_strings(
                call.get("receiver_text") or "")
            m = markers_of(rtext)
            if m:
                return m
            if set(call.get("receiver_idents", [])) & bound:
                return "bound"
            return "unknown"
        if role == "path0":
            scope = args[:1]
        elif role in ("argv1", "path0ufcs"):
            scope = args[1:2]
        else:
            scope = args
        clean = strip_comments_keep_strings(
            " ".join(a.get("text", "") for a in scope))
        m = markers_of(clean)
        if m:
            return m
        if len(args) == 1 and args[0].get("is_bare_str"):
            return "CLEAN"
        idents = set()
        for a in scope:
            idents.update(a.get("idents", []))
        if idents & bound:
            return "bound"
        return "unknown"

    EV_STRONGEST = ("proc_root", "literal", "const", "bound",
                    "unknown", "wrapper")

    # §6a data, computed before the loop (the method-form wrapper rule
    # needs it): names with a non-test def, and names with a self-taking
    # non-test def.
    has_def = set()
    has_self = set()
    for _path, _f in prod_facts.items():
        for _d in _f.get("defs", []):
            if _d.get("kind") != "fn":
                continue
            if not _d.get("has_body", True):
                continue
            if is_test_file(_path) or _d.get("test_context") is True:
                continue
            has_def.add(_d["name"])
            if _d.get("params", [])[:1] == ["self"]:
                has_self.add(_d["name"])

    def syscall_key(call):
        # Strict argv0 keying via the shared module-level helper.
        args = call.get("args", [])
        if not args:
            return None
        return syscall_number_key(args[0].get("text", ""))

    def tag_of(call):
        # (tag, role) or None (not an inventory-class call). Resolved
        # non-API paths are PROVEN non-members (the precision win over
        # text matching); unproven tabled-name calls row fail-closed.
        # Resolved `libc::*`/`nix::*` calls are fail-closed: rowed
        # in RESOLVED_API (or pinned in STD_HELD_API), or a
        # `call:libc-unknown`/`call:nix-unknown` record (§6c names
        # the site; the row can never go green until judged).
        segs = call.get("segments") or []
        final = segs[-1] if segs else ""
        if call.get("form") == "method":
            if final in METHOD_API:
                tag, operand = METHOD_API[final]
                return (tag, "call" if operand == "argv0" else "receiver")
            if final in WRAPPERS:
                if final in has_self:
                    return (WRAPPERS[final][0], WRAPPERS[final][1])
                return ("call:ambiguous", "call")
            return None
        res = call.get("resolved")
        if res:
            dotted = ".".join(res)
            if dotted in RESOLVED_API:
                tag = RESOLVED_API[dotted]
                role = "argv1" if dotted in UFCS_ARGV1 else "call"
                return (tag, role)
            if res[0] == "libc":
                if res == ["libc", "syscall"]:
                    syskey = syscall_key(call)
                    if syskey is not None and syskey in RESOLVED_API:
                        return (RESOLVED_API[syskey], "call")
                    return ("call:libc-unknown", "call")
                if dotted in STD_HELD_API:
                    return None
                return ("call:libc-unknown", "call")
            if res[0] == "nix":
                return ("call:nix-unknown", "call")
            if res[-1] in WRAPPERS:
                wtag, wrole = WRAPPERS[res[-1]]
                if wrole == "path0" and res[-1] in has_self:
                    wrole = "path0ufcs"  # UFCS: argv[0] is the object
                return (wtag, wrole)
            return None  # resolved elsewhere: proven non-API
        if call.get("resolution") == "shadowed":
            return None  # locally bound, no import/glob: proven non-API
        if final in WRAPPERS:
            if final in has_def:
                wtag, wrole = WRAPPERS[final]
                if wrole == "path0" and final in has_self:
                    wrole = "path0ufcs"  # UFCS: argv[0] is the object
                return (wtag, wrole)
            return ("call:unresolved", "call")
        if final in API_FINALS:
            return ("call:unresolved", "call")
        return None

    if facts is not None:
        keyed = {}
        for path, f in prod_facts.items():
            fm = model(path)
            fns_by_name = {}
            for fn in f.get("fns", []):
                fns_by_name.setdefault(fn["name"], []).append(fn)
            for call in f.get("calls", []):
                tagged = tag_of(call)
                if tagged is None:
                    continue
                tag, role = tagged
                lno = call["line"]
                if is_test_file(path) or call.get("test_context") is True:
                    continue
                sym = call.get("enclosing") or "<top>"
                if sym != fm.enclosing_symbol(lno):
                    fail(f"enclosing-symbol disagreement at "
                         f"{path}:{lno}: tool={sym!r} text="
                         f"{fm.enclosing_symbol(lno)!r}")
                    continue
                bound = syn_bound(path, fns_by_name, call.get("enclosing") or "")
                ev = syn_evidence(call, role, bound)
                if ev == "CLEAN":
                    continue
                key = (path, lno, sym, tag)
                prev = keyed.get(key)
                if prev is None or EV_STRONGEST.index(ev) < \
                        EV_STRONGEST.index(prev):
                    keyed[key] = ev
            for mac in f.get("macros", []):
                idents = set(mac.get("idents", []))
                if not (idents & (API_FINALS | frozenset(WRAPPERS))):
                    continue
                lno = mac["line"]
                if is_test_file(path) or mac.get("test_context") is True:
                    continue
                sym = mac.get("enclosing") or "<top>"
                if sym != fm.enclosing_symbol(lno):
                    fail(f"enclosing-symbol disagreement at "
                         f"{path}:{lno} (macro {mac.get('path')})")
                    continue
                # Opaque: operands unevaluated, never CLEAN, fail-closed.
                key = (path, lno, sym, "call:opaque")
                if key not in keyed:
                    keyed[key] = "unknown"
        for (path, lno, sym, tag), ev in keyed.items():
            records.add((path, lno, sym, f"{tag}:{ev}"))
    print(f"records: {len(records)} hit records", file=sys.stderr)

    # --- 0b. devtools scope guard -------------------------------------------
    # crates/devtools/ is outside product scope (explicit fix5 boundary
    # exception): argv-driven offline tools need no rows, but every read
    # call must be allowlisted in DEVTOOLS_READS, and marker-bearing
    # args (/proc-domain) fail unconditionally. Same syn discovery as
    # the product loop (tag_of over the same facts run).
    dev_seen: dict = {}
    if facts is not None:
        for dpath, df in dev_facts.items():
            dfm = model(dpath)
            dfns = {}
            for fn in df.get("fns", []):
                dfns.setdefault(fn["name"], []).append(fn)
            for call in df.get("calls", []):
                tagged = tag_of(call)
                if tagged is None:
                    continue
                dtag, drole = tagged
                dlno = call["line"]
                if is_test_file(dpath) or call.get("test_context") is True:
                    continue
                dsym = call.get("enclosing") or "<top>"
                if dsym != dfm.enclosing_symbol(dlno):
                    fail(f"enclosing-symbol disagreement at "
                         f"{dpath}:{dlno} (devtools)")
                    continue
                dbound = syn_bound(dpath, dfns, call.get("enclosing") or "")
                dev = syn_evidence(call, drole, dbound)
                if dev == "CLEAN":
                    continue
                if dev in ("proc_root", "literal", "const", "bound"):
                    fail(f"devtools read touches /proc-domain markers: "
                         f"{dpath}:{dlno} `{dsym}` {dtag}:{dev}")
                    continue
                key = (dpath, dsym, dtag)
                dev_seen[key] = dev_seen.get(key, 0) + 1
    for key in sorted(dev_seen):
        if key not in DEVTOOLS_READS:
            fail(f"new devtools read not in DEVTOOLS_READS: {key[0]}:{key[1]}:{key[2]} "
                 f"(judge it and allowlist, or row it)")
    for key, (want, _reason) in DEVTOOLS_READS.items():
        if dev_seen.get(key, 0) != want:
            fail(f"DEVTOOLS_READS count drift for {key[0]}:{key[1]}:{key[2]}: "
                 f"want {want}, found {dev_seen.get(key, 0)}")

    if emit_only:
        # Fail closed like the verdict below: a broken extraction is a
        # refusal, never a silently partial universe with exit 0.
        if failures:
            print(f"\nFAIL: {len(failures)} problem(s)")
            for f in failures:
                print(f"  - {f}")
            return 1
        for p, lno, sym, kind in sorted(records):
            print(f"{p}\t{lno}\t{sym}\t{kind}")
        print(f"# {len(records)} records", file=sys.stderr)
        return 0

    # --- 0. base SHA + hygiene -------------------------------------------
    callers_path = os.path.join(root, CALLERS)
    try:
        with open(callers_path, encoding="utf-8",
                  errors="replace") as _cf:
            callers_text = _cf.read()
    except OSError:
        print(f"FATAL: cannot read {CALLERS}")
        return 2
    mbase = re.search(r"Base:\s*`([0-9a-f]{7,40})`", callers_text)
    base = mbase.group(1) if mbase else None
    print(f"base: {base or 'UNPARSED'}")
    if not base:
        fail("CALLERS.md header does not state Base: `<40-hex>`")
    status = subprocess.run(
        ["git", "status", "--porcelain"], cwd=root, capture_output=True, text=True
    )
    outside = [
        line for line in status.stdout.splitlines()
        if line and not line[3:].startswith(LANE_DIR + "/")
    ]
    # Cargo.toml/Cargo.lock deltas are the lane's committed member line;
    # anything else outside the lane breaks base-pinning.
    outside = [l for l in outside if l[3:] not in ("Cargo.toml", "Cargo.lock")]
    # Untracked *.profraw are llvm-cov artifacts: instrumented binaries
    # spawned with a scrubbed environment (env_clear/sudo) during a
    # coverage run write default_*.profraw into their cwd. They carry
    # no source and cannot move a line pin; the checker's own spawned
    # tool is pointed into the tool target dir below so it never adds
    # new ones at the worktree root.
    outside = [
        l for l in outside
        if not (l.startswith("?? ") and l[3:].endswith(".profraw"))
    ]
    if outside:
        fail(f"worktree dirt outside {LANE_DIR}/ breaks base-pinning: {outside[:5]}")
    else:
        print("hygiene: worktree matches base outside lane")

    # --- 1. parse + grammar-check CALLERS.md rows ---------------------------
    # site_rows: (path, line, symbol, kind, target|None, disp, reason, rowno)
    site_rows = []
    test_pats = []
    section = 0
    for rowno, line in enumerate(callers_text.split("\n"), start=1):
        msect = re.match(r"## (\d+)\.", line)
        if msect:
            section = int(msect.group(1))
            continue
        if section not in INVENTORY_SECTIONS or not line.startswith("|"):
            continue
        cells = split_cells(line)
        if len(cells) < 3 or cells[0].lower() == "site" or set(cells[0]) <= set("-: "):
            continue
        first_spans = re.findall(r"`([^`]+)`", cells[0])
        if not first_spans:
            fail(f"CALLERS.md:{rowno}: no machine site marker in first cell")
            continue
        has_site = any(":" in s and s.rsplit(":", 1)[1].isdigit() for s in first_spans)
        if not has_site:
            # TEST blanket row: 3 cells, globs/bare paths only, TEST disp.
            if len(cells) != 3:
                fail(f"CALLERS.md:{rowno}: blanket row needs exactly 3 cells")
                continue
            disp = cells[-1].split()[0].rstrip(":,;") if cells[-1].split() else ""
            if disp != "TEST":
                fail(f"CALLERS.md:{rowno}: non-site row needs TEST disposition")
                continue
            for mark in first_spans:
                if not re.match(r"^(?:src|crates|tests)/\S+$", mark) and "*" not in mark and "?" not in mark:
                    fail(f"CALLERS.md:{rowno}: bad blanket marker {mark!r}")
                    continue
                test_pats.append(mark)
            continue
        # Site row: strict 7-cell grammar.
        # | `path:line` | `symbol` | `kind` | target-or-owner |
        #   test-or-dash | IN-or-OUT | notes |
        if len(cells) != 7:
            fail(f"CALLERS.md:{rowno}: site row needs exactly 7 cells, has {len(cells)}")
            continue
        site_spans = re.findall(r"`([^`]+)`", cells[0])
        if len(site_spans) != 1 or cells[0].strip() != f"`{site_spans[0]}`":
            fail(f"CALLERS.md:{rowno}: site cell must be exactly one `path:line` marker")
            continue
        mark = site_spans[0]
        if mark.count(":") < 1 or not mark.rsplit(":", 1)[1].isdigit():
            fail(f"CALLERS.md:{rowno}: bad site marker {mark!r}")
            continue
        p, lno = mark.rsplit(":", 1)
        if not re.match(r"^(?:src|crates|tests)/[^*?\s]+$", p):
            fail(f"CALLERS.md:{rowno}: bad path in marker {mark!r}")
            continue
        lno = int(lno)
        sym_spans = re.findall(r"`([^`]+)`", cells[1])
        if len(sym_spans) != 1 or cells[1].strip() != f"`{sym_spans[0]}`":
            fail(f"CALLERS.md:{rowno}: symbol cell must be exactly one `symbol` marker")
            continue
        sym = sym_spans[0]
        if sym != "<top>" and not re.match(r"^[A-Za-z_][A-Za-z0-9_]*$", sym):
            fail(f"CALLERS.md:{rowno}: bad symbol {sym!r}")
            continue
        kind_spans = re.findall(r"`([^`]+)`", cells[2])
        if len(kind_spans) != 1 or cells[2].strip() != f"`{kind_spans[0]}`":
            fail(f"CALLERS.md:{rowno}: kind cell must be exactly one `kind` marker")
            continue
        kind = kind_spans[0]
        if kind.startswith("exact:"):
            if not re.match(r"^exact:[A-Za-z0-9_:.\-]+$", kind):
                fail(f"CALLERS.md:{rowno}: bad kind {kind!r}")
                continue
            if kind[6:] not in EXACT_LABELS:
                fail(f"CALLERS.md:{rowno}: unknown exact label {kind[6:]!r}")
                continue
        elif kind.startswith("call:"):
            parts = kind.split(":")
            if len(parts) != 3 or f"{parts[0]}:{parts[1]}" not in KNOWN_CALL_TAGS \
                    or parts[2] not in EVIDENCES:
                fail(f"CALLERS.md:{rowno}: bad kind {kind!r}")
                continue
        else:
            fail(f"CALLERS.md:{rowno}: bad kind {kind!r}")
            continue
        disp = cells[5].strip()
        if disp not in DISPOSITIONS:
            fail(f"CALLERS.md:{rowno}: disposition cell must be exactly IN or OUT, "
                 f"has {cells[5][:40]!r}")
            disp = None
        # Target-or-owner + reason violations fail loudly but still cite
        # the tuple, so the equality check stays precise (no phantom
        # MISSING for a row that exists with a bad classification).
        tcell = cells[3].strip()
        target, owner, reason = None, None, ""
        if disp == "IN":
            tspans = re.findall(r"`([^`]+)`", tcell)
            if len(tspans) != 1 or tcell != f"`{tspans[0]}`":
                fail(f"CALLERS.md:{rowno}: IN row needs exactly one `mod::Item[::Assoc]` target")
            else:
                target = tspans[0]
                if not re.match(r"^[a-z_][a-z0-9_]*(::[A-Za-z_][A-Za-z0-9_]*){1,2}$", target):
                    fail(f"CALLERS.md:{rowno}: bad target path {target!r}")
                    target = None
        elif disp == "OUT":
            # Owner = first bare word; the reason is free text (code
            # spans in backticks allowed). A leading backtick means a
            # target was cited instead of an owner.
            if tcell.startswith("`"):
                fail(f"CALLERS.md:{rowno}: OUT row names a bare owner, not a target")
            else:
                words = tcell.split(None, 1)
                owner = words[0].rstrip(":,;") if words else ""
                if owner not in OWNERS:
                    fail(f"CALLERS.md:{rowno}: OUT owner {owner!r} not in {sorted(OWNERS)}")
                    owner = None
                reason = words[1].strip() if len(words) > 1 else ""
                if not reason:
                    fail(f"CALLERS.md:{rowno}: OUT row needs a non-empty reason")
        testcell = cells[4].strip()
        testtup = None
        if testcell != "-":
            tspans = re.findall(r"`([^`]+)`", testcell)
            if len(tspans) != 1 or testcell != f"`{tspans[0]}`":
                fail(f"CALLERS.md:{rowno}: test cell must be `test:old:new` or `-`")
            else:
                tm = re.match(
                    r"^([a-z][a-z0-9_]*):"
                    r"(oracle(?:_pure)?::[A-Za-z_][A-Za-z0-9_]*):"
                    r"([a-z_][a-z0-9_]*(?:::[A-Za-z_][A-Za-z0-9_]*)+)$",
                    tspans[0])
                if not tm:
                    fail(f"CALLERS.md:{rowno}: bad test triple {tspans[0]!r}")
                else:
                    testtup = (tm.group(1), tm.group(2), tm.group(3))
        site_rows.append((p, lno, sym, kind, target, testtup, disp, owner, reason, rowno))
    print(f"rows: {len(site_rows)} site rows, {len(test_pats)} blanket patterns")

    # --- 2. existence + symbol recomputation --------------------------------
    for p, lno, sym, _kind, _t, _tt, _d, _o, _r, rowno in site_rows:
        full = os.path.join(root, p)
        if not os.path.isfile(full):
            fail(f"CALLERS.md:{rowno}: cited path does not exist: {p}")
            continue
        with open(full, encoding="utf-8", errors="replace") as fh:
            nlines = sum(1 for _ in fh)
        if lno < 1 or lno > nlines:
            fail(f"CALLERS.md:{rowno}: line {lno} out of range for {p} ({nlines})")
            continue
        try:
            actual = model(p).enclosing_symbol(lno)
        except OSError:
            continue
        if actual != sym:
            fail(f"CALLERS.md:{rowno}: symbol mismatch at {p}:{lno}: row says `{sym}`, tree has `{actual}`")

    # --- 3. crate-target membership ------------------------------------------
    inventory = crate_inventory(root)
    print(f"crate: {len(inventory)} public items")
    if not inventory:
        fail("crate inventory empty: cannot validate targets")
    for p, lno, _s, _k, target, _tt, disp, _o, _r, rowno in site_rows:
        if target is None:
            continue
        mod = target.split("::")[0]
        if not os.path.isfile(os.path.join(root, CRATE_SRC, f"{mod}.rs")):
            fail(f"CALLERS.md:{rowno}: target module {mod!r} is not this crate's ({p}:{lno})")
        elif target not in inventory:
            fail(f"CALLERS.md:{rowno}: bogus target `{target}` ({p}:{lno} {disp})")

    # --- 3a. table self-check -------------------------------------------------
    r3_kinds = {e[0] for e in R3}
    overlap = set(KIND_TEST) & r3_kinds
    if overlap:
        fail(f"checker tables overlap (kind in KIND_TEST and R3): {sorted(overlap)}")
    uncovered = set(EXACT_LABELS) - set(KIND_TEST) - r3_kinds - set(OUT_OK) \
        - {"upper_candidate_from_mountinfo"}
    for lab in sorted(uncovered):
        fail(f"checker tables lack exact label {lab!r} "
             f"(add KIND_TEST, R3, or OUT_OK entry)")
    if not set(OUT_OK) <= set(EXACT_LABELS):
        fail(f"OUT_OK names non-labels: {sorted(set(OUT_OK) - set(EXACT_LABELS))}")
    for _k2, _lr, _sr, _tg in R3:
        if isinstance(_tg, tuple) and ("{sym}" not in _tg[1] or _tg[0] != "TMPL"):
            fail(f"bad R3 template for {_k2}: {_tg!r}")
    for (sp, sl) in list(SITE_TEST):
        if not any(r[0] == sp and r[1] == sl and r[3].startswith("call:")
                   for r in records):
            fail(f"SITE_TEST site {sp}:{sl} has no call record (stale line?)")
    for (sp, sl) in SELF_ROWS:
        if not any(r[0] == sp and r[1] == sl for r in records):
            fail(f"SELF_ROWS site {sp}:{sl} has no record (stale line?)")

    # --- 3b. test linkage (R1: parser targets) --------------------------------
    # --- 3c. R3 allowlist (non-parser targets) --------------------------------
    # --- 3d. MUST_SWITCH (ported kinds cannot be OUT) -------------------------
    # --- 3e. SELF rows (lane-src reads) ---------------------------------------
    lane_src = LANE_DIR + "/src/"
    for p, lno, sym, kind, target, testtup, disp, _owner, _reason, rowno in site_rows:
        if facts is not None:
            _check_row_enclosing(facts_by_path, fail, p, lno, sym,
                                 rowno)
        full = os.path.join(root, p)
        raw_line = ""
        if os.path.isfile(full):
            try:
                raw_line = open(full, encoding="utf-8", errors="replace").read().split("\n")[lno - 1]
            except IndexError:
                pass
        k2 = kind2_of(kind)
        in_lane = p.startswith(lane_src)
        if in_lane:
            if disp == "OUT":
                fail(f"CALLERS.md:{rowno}: lane-src reads are IN-self, never OUT ({p}:{lno})")
            elif disp == "IN":
                want = SELF_ROWS.get((p, lno))
                if want is None:
                    fail(f"CALLERS.md:{rowno}: lane-src site {p}:{lno} not in SELF_ROWS")
                elif target != want:
                    fail(f"CALLERS.md:{rowno}: lane-src target must be `{want}`, "
                         f"has `{target}` ({p}:{lno})")
                if testtup is not None:
                    fail(f"CALLERS.md:{rowno}: SELF row carries `-`, not a test triple")
            continue
        if disp == "OUT":
            if testtup is not None:
                fail(f"CALLERS.md:{rowno}: OUT row carries `-`, not a test triple")
            if kind.startswith("exact:") and k2 not in OUT_OK:
                fail(f"CALLERS.md:{rowno}: ported kind `{kind}` cannot be OUT ({p}:{lno})")
            continue
        if disp != "IN" or target is None:
            continue  # grammar already failed
        tlast = target.rsplit("::", 1)[-1]
        if tlast in NEWS:
            if testtup is None:
                fail(f"CALLERS.md:{rowno}: parser target `{target}` needs "
                     f"`test:old:new` linkage ({p}:{lno})")
                continue
            t, o, n = testtup
            allowed = set()
            for lr, sr, kt, ko in KIND_TEST.get(k2, ()):
                if (lr is None or re.search(lr, raw_line)) \
                        and (sr is None or re.search(sr, sym)):
                    allowed.add((kt, ko))
            allowed |= set(SITE_TEST.get((p, lno), ()))
            if (t, o) not in allowed:
                fail(f"CALLERS.md:{rowno}: test/old `{t}`/`{o}` not allowed for "
                     f"`{kind}` at {p}:{lno} (sym `{sym}`)")
                continue
            if t not in TABLE or (o, n) not in TABLE[t]:
                fail(f"CALLERS.md:{rowno}: pair `{o}`/`{n}` not in TABLE[`{t}`]")
                continue
            if n.rsplit("::", 1)[-1] != tlast:
                fail(f"CALLERS.md:{rowno}: test new `{n}` does not match target `{target}`")
                continue
            # L3: test headers resolve through the parser. The test
            # fn is exactly one `fn` def across the differential
            # files; `o`/`n` must be real resolved calls inside its
            # span (a comment or string naming them is not a call).
            # Each violation is reported independently (no early
            # skip past a sibling check on the same row).
            if facts is None:
                continue
            # The file search stays (rows name tests without a
            # file), but each file resolves through the ONE exact
            # function; exactly one `fn` hit across all files wins.
            _tdefs = []
            for _fp in sorted(test_facts):
                for _d in resolve_item_identity(
                        test_facts, _fp, [t]) or []:
                    if _d.get("kind") == "fn":
                        _tdefs.append((_fp, _d))
            if not _tdefs:
                fail(f"CALLERS.md:{rowno}: test `{t}` not found in "
                     f"differential_*.rs")
                continue
            if len(_tdefs) > 1:
                fail(f"CALLERS.md:{rowno}: test `{t}` resolves "
                     f"{len(_tdefs)}x in differential_*.rs "
                     f"(want exactly once)")
                continue
            _tfile, _tdef = _tdefs[0]
            _tspan = _tdef.get("span") or {}
            _ts, _te = _tspan.get("start_line"), _tspan.get("end_line")
            _kw = _tdef.get("keyword_line")
            if type(_ts) is not int or type(_te) is not int or \
                    type(_kw) is not int:
                fail(f"CALLERS.md:{rowno}: test `{t}` has a malformed "
                     f"span")
                continue
            _tlines = _cached_lines(
                _tfile, f"CALLERS.md:{rowno}: test `{t}`")
            if _tlines is None:
                continue
            _attrs = []
            for _al in reversed(_tlines[:_kw - 1]):
                _s = _al.strip()
                if not _s or _s.startswith("///") or \
                        _s.startswith("//!"):
                    continue
                if _s.startswith("#["):
                    _attrs.append(_s)
                    continue
                break
            if not any(a == "#[test]" for a in _attrs):
                fail(f"CALLERS.md:{rowno}: test `{t}` ({_tfile}) "
                     f"lacks #[test]")
            if any(a.startswith("#[ignore") for a in _attrs):
                fail(f"CALLERS.md:{rowno}: test `{t}` ({_tfile}) "
                     f"is ignored")
            _tfe = test_facts.get(_tfile) or {}
            _tcalls = [c for c in _tfe.get("calls", [])
                       if type(c.get("line")) is int
                       and _ts <= c["line"] <= _te]
            _osegs = o.split("::")
            if len(_osegs) != 2 or not all(_osegs):
                fail(f"CALLERS.md:{rowno}: oracle `{o}` is not a "
                     f"two-segment path")
            else:
                if not any(c.get("segments") == _osegs
                           and c.get("resolution") == "resolved"
                           and (c.get("resolved") or []) == _osegs
                           for c in _tcalls):
                    fail(f"CALLERS.md:{rowno}: test `{t}` body has no "
                         f"`{o}` call")
                _ohits = resolve_item_identity(test_facts, _tfile, _osegs)
                if not _ohits:
                    fail(f"CALLERS.md:{rowno}: oracle `{o}` unresolved "
                         f"in {_tfile}")
                elif len(_ohits) > 1:
                    fail(f"CALLERS.md:{rowno}: oracle `{o}` resolves "
                         f"{len(_ohits)}x in {_tfile} "
                         f"(want exactly once)")
            _nsegs = n.split("::")
            if len(_nsegs) != 2 or not all(_nsegs):
                fail(f"CALLERS.md:{rowno}: new `{n}` is not a "
                     f"two-segment path")
            else:
                _nres = [c.get("resolved") for c in _tcalls
                         if c.get("segments") == _nsegs
                         and c.get("resolution") == "resolved"
                         and isinstance(c.get("resolved"), list)
                         and len(c["resolved"]) == 3
                         and c["resolved"][0] == "scopekit_procfs"
                         and c["resolved"][-1] == _nsegs[-1]]
                if not _nres:
                    fail(f"CALLERS.md:{rowno}: test `{t}` body has no "
                         f"`{n}` call")
                elif any(r != _nres[0] for r in _nres):
                    fail(f"CALLERS.md:{rowno}: new `{n}` resolves to "
                         f"several modules in test `{t}`")
                else:
                    _nfile = f"{LANE_DIR}/src/{_nres[0][1]}.rs"
                    if _nfile not in prod_facts:
                        fail(f"CALLERS.md:{rowno}: new `{n}` resolves "
                             f"outside the lane ({_nfile} not in facts)")
                    else:
                        _nhits = resolve_item_identity(
                            prod_facts, _nfile, [_nsegs[-1]])
                        if not _nhits:
                            fail(f"CALLERS.md:{rowno}: new `{n}` "
                                 f"unresolved in {_nfile}")
                        elif len(_nhits) > 1:
                            fail(f"CALLERS.md:{rowno}: new `{n}` "
                                 f"resolves {len(_nhits)}x in {_nfile} "
                                 f"(want exactly once)")
            continue
        if testtup is not None:
            fail(f"CALLERS.md:{rowno}: test linkage is for parser targets only "
                 f"(`{target}` is not a TABLE new)")
            continue
        entries = [e for e in R3 if e[0] == k2]
        applicable = [
            e for e in entries
            if (e[1] is None or re.search(e[1], raw_line))
            and (e[2] is None or re.search(e[2], sym))
        ]
        ok = False
        for _k2, _lr, _sr, tg in applicable:
            if tg == "DEFNAME":
                if defname_of(raw_line) == tlast:
                    ok = True
            elif isinstance(tg, tuple):
                if tg[1].format(sym=sym) == target:
                    ok = True
            elif target in tg:
                ok = True
        if not ok and k2.startswith("call:"):
            # Port-inherit: a read inside ported fn S cites S's own
            # target (the call moves with the port). The anchor is an
            # exact IN row for the enclosing symbol whose kind is
            # `exact:S` or an `exact:S-...` label-family split.
            anchor = f"exact:{sym}"
            for _p, _l, _s, _k, _t, _tt, _d, _o, _r, _rn in site_rows:
                if _s == sym and _t == target and _d == "IN" and (
                        _k == anchor or _k.startswith(anchor + "-")):
                    ok = True
                    break
        if not ok:
            if not applicable:
                fail(f"CALLERS.md:{rowno}: no R3 rule and no port anchor for `{k2}` "
                     f"at {p}:{lno} (sym `{sym}`)")
            else:
                fail(f"CALLERS.md:{rowno}: target `{target}` not allowed by R3 for `{k2}` "
                     f"at {p}:{lno} (sym `{sym}`)")

    # --- 3f. MIRRORS.toml resolution ----------------------------------------
    # A row is anchored only when the named file holds THE item, not a
    # same-named item: each side carries (file, full item path, sha256
    # of the normalized token stream, literals included) and resolves
    # through the ONE exact function (zero or several matches fail);
    # recorded hashes must equal recomputed hashes, the copy kind must
    # match the old kind, and both spans must lex to the same
    # normalized token stream. No line pins anywhere in this section.
    # `old_file` must be product code: lane, test, and devtools paths
    # are refused outright, so a row relocated into the beside port
    # can never resolve green. Copies must live in the lane's tests.
    # Delta ids check against CALLERS.md.
    MIRROR_KEYS = frozenset({
        "old_file", "item", "old_hash", "copy_file", "copy_item",
        "copy_hash", "live", "recorded", "pinned", "deltas", "state",
    })
    mirrors_path = os.path.join(root, LANE_DIR, "MIRRORS.toml")
    try:
        with open(mirrors_path, "rb") as _mf:
            mdoc = tomllib.load(_mf)
    except (OSError, tomllib.TOMLDecodeError) as _e:
        fail(f"cannot read {LANE_DIR}/MIRRORS.toml: {_e}")
        mdoc = None
    if mdoc is not None:
        if mdoc.get("schema") != 4:
            fail("MIRRORS.toml: schema != 4")
        if mdoc.get("crate") != "scopekit-procfs":
            fail("MIRRORS.toml: crate != scopekit-procfs")
        mrows = mdoc.get("mirrors", [])
        if not isinstance(mrows, list) or not mrows:
            fail("MIRRORS.toml: no [[mirrors]] rows")
            mrows = []

        # Leg A: every mirrored pair is rowed exactly once. A
        # duplicated row would double-count one pair and hide a
        # deleted row elsewhere, so exact-duplicate pairs fail.
        _seen_old = {}
        _seen_copy = {}
        # (row index, old file, old item, copy file, copy item) per
        # mirrored row with a well-formed pair (Leg B input; hash
        # verification outcome does not matter here).
        _mirrored_pairs = []
        for _i, _row in enumerate(mrows):
            if not isinstance(_row, dict):
                continue
            if _row.get("old_file") and _row.get("item"):
                _okey = (_row.get("old_file"), _row.get("item"))
                if _okey in _seen_old:
                    fail(f"MIRRORS.toml row {_i}: duplicate old pair "
                         f"{_okey[0]}:{_okey[1]} (first at row "
                         f"{_seen_old[_okey]})")
                    _mirror_gaps.append(
                        f"MIRROR-GAP\tdup-old\t{_i}\t{_seen_old[_okey]}\t"
                        f"{_okey[0]}\t{_okey[1]}")
                else:
                    _seen_old[_okey] = _i
            if _row.get("copy_file") and _row.get("copy_item"):
                _ckey = (_row.get("copy_file"), _row.get("copy_item"))
                if _ckey in _seen_copy:
                    fail(f"MIRRORS.toml row {_i}: duplicate copy pair "
                         f"{_ckey[0]}:{_ckey[1]} (first at row "
                         f"{_seen_copy[_ckey]})")
                    _mirror_gaps.append(
                        f"MIRROR-GAP\tdup-copy\t{_i}\t"
                        f"{_seen_copy[_ckey]}\t{LANE_DIR}/{_ckey[0]}\t"
                        f"{_ckey[1]}")
                else:
                    _seen_copy[_ckey] = _i

        def _old_path_refusal(path):
            # Old items are product code: the beside port, test files,
            # and devtools can never hold one. Shared with §3g pins.
            if not isinstance(path, str) or not path:
                return "is not a repo-relative path"
            if os.path.isabs(path) or ".." in path.split("/"):
                return "escapes the repo"
            if path.startswith(LANE_DIR + "/"):
                return ("is inside the beside crate "
                        "(old items are product code)")
            if path.startswith(DEVTOOLS_DIRNAME + "/"):
                return "is inside devtools (old items are product code)"
            if is_test_file(path):
                return "is a test file (old items are product code)"
            return None

        # `_span_text`/`_cached_lines` live in the hoisted
        # item-identity family above (shared with rows and pins).

        def _check_mirror_content(where, old_path, old_def, copy_path,
                                  copy_def):
            otext = _span_text(old_path, old_def.get("span"), where)
            ctext = _span_text(copy_path, copy_def.get("span"), where)
            if otext is None or ctext is None:
                return
            otoks = rust_item_tokens(otext)
            ctoks = rust_item_tokens(ctext)
            if otoks == ctoks:
                return
            oh = token_hash(otoks)[:16]
            ch = token_hash(ctoks)[:16]
            k = next((j for j, pair in enumerate(zip(otoks, ctoks))
                      if pair[0] != pair[1]),
                     min(len(otoks), len(ctoks)))
            fail(f"{where}: content drift (old {oh} vs copy {ch}; "
                 f"first divergence at token {k}: "
                 f"{otoks[k:k + 4]!r} vs {ctoks[k:k + 4]!r})")

        for _i, _row in enumerate(mrows):
            if not isinstance(_row, dict):
                fail(f"MIRRORS.toml row {_i}: not a table")
                continue
            unknown = sorted(set(_row) - MIRROR_KEYS)
            if unknown:
                fail(f"MIRRORS.toml row {_i}: unknown keys {unknown}")
                continue
            _state = _row.get("state")
            if _state not in ("mirrored", "switched", "blocked"):
                fail(f"MIRRORS.toml row {_i}: bad state {_state!r}")
                continue
            for _d in _row.get("deltas", []) or []:
                if not re.search(r"\b" + re.escape(_d) + r"\b", callers_text):
                    fail(f"MIRRORS.toml row {_i}: delta {_d!r} not in "
                         f"CALLERS.md")
            if facts is None:
                continue
            _old, _item = _row.get("old_file"), _row.get("item")
            if not _old or not _item:
                fail(f"MIRRORS.toml row {_i}: missing old_file/item")
                continue
            _segs = _item.split("::")
            if not all(re.fullmatch(r"[A-Za-z_][A-Za-z0-9_]*", s)
                       for s in _segs):
                fail(f"MIRRORS.toml row {_i}: bad old item {_item!r}")
                continue
            _ohash = _row.get("old_hash")
            if not isinstance(_ohash, str) or \
                    not re.fullmatch(r"[0-9a-f]{64}", _ohash):
                fail(f"MIRRORS.toml row {_i}: bad old_hash")
                continue
            _refusal = _old_path_refusal(_old)
            if _refusal is not None:
                fail(f"MIRRORS.toml row {_i}: old_file {_old} {_refusal}")
            if facts is None:
                continue
            _hits = resolve_item_identity(prod_facts, _old, _segs)
            _old_def = None
            if _hits is None:
                fail(f"MIRRORS.toml row {_i}: old file {_old} not in "
                     f"extractor facts")
            elif len(_hits) != 1:
                fail(f"MIRRORS.toml row {_i}: old item {_old}:{_item} "
                     f"resolves {len(_hits)}x (want exactly once)")
            else:
                _old_def = _hits[0]
                if is_test_file(_old) or \
                        _hits[0].get("test_context") is True:
                    fail(f"MIRRORS.toml row {_i}: old item {_old}:{_item} "
                         f"is test code")
                _otext = _span_text(_old, _hits[0].get("span"),
                                    f"MIRRORS.toml row {_i}")
                if _otext is not None:
                    _ocur = bound_item_hash(
                        _old, rust_item_tokens(_otext))
                    if _ocur != _ohash:
                        fail(f"MIRRORS.toml row {_i}: old item "
                             f"{_old}:{_item} content drift (recorded "
                             f"{_ohash[:16]} vs current {_ocur[:16]})")
            if _state == "blocked":
                # Blocked: the old presence above is pinned, but no
                # verbatim-copy claim is made (the row comment records
                # why); copy/recorded checks below do not apply.
                continue
            if _row.get("live") is True:
                if "copy_file" in _row or "copy_item" in _row:
                    fail(f"MIRRORS.toml row {_i}: live row with a copy")
                continue
            if "recorded" in _row:
                _rec = os.path.join(root, LANE_DIR, _row["recorded"])
                if not os.path.isfile(_rec):
                    fail(f"MIRRORS.toml row {_i}: recorded corpus missing")
                if not re.fullmatch(r"sha256:[0-9a-f]{64}",
                                    str(_row.get("pinned", ""))):
                    fail(f"MIRRORS.toml row {_i}: bad pinned hash")
                continue
            _cf, _ci = _row.get("copy_file"), _row.get("copy_item")
            # Each violation reported independently (no early skip past
            # a sibling check on the same row).
            _cpath = os.path.normpath(f"{LANE_DIR}/{_cf}") if _cf else None
            if _cf and (os.path.isabs(_cf) or not _cpath.startswith(LANE_DIR + "/")):
                fail(f"MIRRORS.toml row {_i}: copy escapes the lane")
            if _cf and _cpath == _old:
                fail(f"MIRRORS.toml row {_i}: copy is the old file itself")
            if not _cf or not _ci:
                fail(f"MIRRORS.toml row {_i}: copy row without copy_file/item")
                continue
            _csegs = _ci.split("::")
            if not all(re.fullmatch(r"[A-Za-z_][A-Za-z0-9_]*", s)
                       for s in _csegs):
                fail(f"MIRRORS.toml row {_i}: bad copy item {_ci!r}")
                continue
            if _state == "mirrored":
                _mirrored_pairs.append((_i, _old, _item, _cpath, _ci))
            _chits = resolve_item_identity(test_facts, _cpath, _csegs)
            if _chits is None:
                fail(f"MIRRORS.toml row {_i}: copy file {_cpath} not in "
                     f"extractor facts")
                continue
            if _state == "switched":
                # Absence is the claim: a switched row must not
                # carry copy_hash (it would pin content that must
                # be gone), and absence against an unknown file
                # refuses above (it proves nothing).
                if "copy_hash" in _row:
                    fail(f"MIRRORS.toml row {_i}: switched row carries "
                         f"copy_hash")
                if _chits:
                    fail(f"MIRRORS.toml row {_i} ({_item}): switched copy "
                         f"still present")
                continue
            if len(_chits) != 1:
                fail(f"MIRRORS.toml row {_i}: copy item {_cpath}:{_ci} "
                     f"resolves {len(_chits)}x (want exactly once)")
                continue
            _chash = _row.get("copy_hash")
            if not isinstance(_chash, str) or \
                    not re.fullmatch(r"[0-9a-f]{64}", _chash):
                fail(f"MIRRORS.toml row {_i}: bad copy_hash")
                continue
            if _old_def is not None and \
                    _chits[0].get("kind") != _old_def.get("kind"):
                fail(f"MIRRORS.toml row {_i}: kind drift (old "
                     f"{_old_def.get('kind')} vs copy "
                     f"{_chits[0].get('kind')})")
            if _old_def is not None:
                _ctext = _span_text(_cpath, _chits[0].get("span"),
                                    f"MIRRORS.toml row {_i}")
                if _ctext is not None:
                    _ccur = bound_item_hash(
                        _cpath, rust_item_tokens(_ctext))
                    if _ccur != _chash:
                        fail(f"MIRRORS.toml row {_i}: copy item "
                             f"{_cpath}:{_ci} content drift (recorded "
                             f"{_chash[:16]} vs current {_ccur[:16]})")
                _check_mirror_content(f"MIRRORS.toml row {_i}", _old,
                                      _old_def, _cpath, _chits[0])

        # --- 3g. oracle-pin verification ----------------------------------
        # Every `// oracle-pin:` header in the differential tests and the
        # maps probe oracle is checker input: comma-separated groups of
        # `file=<path> item=<full::path> hash=<sha256>
        # [shape=<offset>:<sha256>]`. The item resolves through the ONE
        # exact function (zero or several matches fail); the holding
        # file plus its current token stream must hash to the
        # recorded freeze hash (`bound_item_hash` over
        # `rust_item_tokens`: comments, whitespace, visibility and
        # trailing commas are not identity; the file is).
        # A shape group additionally freezes one line: the offset below
        # the keyword line whose line tokens must hash equal (shape pins
        # are line-positional by design: reflow above the shape line
        # means re-freezing the pin). There is no pin↔MIRRORS value
        # agreement anymore: with no line coordinates on either side it
        # would be vacuous (pin == source and source == copy already
        # imply pin == copy). Any other `file.rs:line` provenance
        # comment is a non-canonical pin and fails.
        _pin_files = sorted(
            f"{LANE_DIR}/tests/{fn}"
            for fn in os.listdir(os.path.join(root, LANE_DIR, "tests"))
            if fnmatch.fnmatch(fn, "differential_*.rs"))
        _pin_files.append(f"{LANE_DIR}/src/maps_read.rs")
        _pin_count = 0
        # (file, item, span text) per pin that resolves and cuts
        # (Leg B input; the pin's own hash verdict does not matter
        # here — presence plus current content defines the pair).
        _pin_texts = []
        for _pf in _pin_files:
            try:
                with open(os.path.join(root, _pf), encoding="utf-8",
                            errors="replace") as _f:
                    _plines = _f.read().split("\n")
            except OSError:
                fail(f"oracle pins: cannot read {_pf}")
                continue
            for _plno, _pline in enumerate(_plines, start=1):
                _stripped = _pline.strip()
                if not (_stripped.startswith("//") and
                        "oracle-pin:" in _stripped):
                    if re.search(r"\.rs:\d+", _pline):
                        fail(f"{_pf}:{_plno}: non-canonical file:line pin "
                             f"(use oracle-pin:)")
                    continue
                _body = _stripped.split("oracle-pin:", 1)[1].strip()
                if not _body:
                    fail(f"{_pf}:{_plno}: empty oracle-pin")
                    continue
                for _grp in _body.split(","):
                    _pin_count += 1
                    _kv = {}
                    _bad = False
                    for _tok in _grp.split():
                        if "=" not in _tok:
                            _bad = True
                            break
                        _k, _v = _tok.split("=", 1)
                        if _k in _kv or not _k or not _v:
                            _bad = True
                            break
                        _kv[_k] = _v
                    if _bad or set(_kv) - {"file", "item", "hash", "shape"} \
                            or {"file", "item", "hash"} - set(_kv):
                        fail(f"{_pf}:{_plno}: malformed oracle-pin group "
                             f"{_grp.strip()!r}")
                        continue
                    _ppath, _pitem = _kv["file"], _kv["item"]
                    _phash, _pshape = _kv["hash"], _kv.get("shape")
                    _pmark = "shape" if _pshape is not None else "def"
                    _segs = _pitem.split("::")
                    if not all(re.fullmatch(r"[A-Za-z_][A-Za-z0-9_]*", s)
                               for s in _segs):
                        fail(f"{_pf}:{_plno}: bad pin item {_pitem!r}")
                        continue
                    if not re.fullmatch(r"[0-9a-f]{64}", _phash):
                        fail(f"{_pf}:{_plno}: bad pin hash {_phash!r}")
                        continue
                    _poff, _ptok = None, None
                    if _pshape is not None:
                        _sm = re.fullmatch(r"(\d+):([0-9a-f]{64})", _pshape)
                        if _sm is None:
                            fail(f"{_pf}:{_plno}: bad pin shape "
                                 f"{_pshape!r}")
                            continue
                        _poff, _ptok = int(_sm.group(1)), _sm.group(2)
                    _pref = _old_path_refusal(_ppath)
                    if _pref is not None:
                        fail(f"{_pf}:{_plno}: pin target {_ppath} {_pref}")
                        continue
                    if facts is None:
                        continue
                    _phits = resolve_item_identity(
                        prod_facts, _ppath, _segs)
                    if _phits is None:
                        fail(f"{_pf}:{_plno}: pin target {_ppath} not in "
                             f"extractor facts")
                        continue
                    if not _phits:
                        fail(f"{_pf}:{_plno}: pin {_ppath} {_pitem} "
                             f"({_pmark}) unresolved")
                        continue
                    if len(_phits) > 1:
                        fail(f"{_pf}:{_plno}: pin {_ppath} {_pitem} "
                             f"({_pmark}) resolves {len(_phits)}x "
                             f"(want exactly once)")
                        continue
                    _pdef = _phits[0]
                    _ptext = _span_text(
                        _ppath, _pdef.get("span"),
                        f"{_pf}:{_plno}: pin {_ppath} {_pitem}")
                    if _ptext is None:
                        continue
                    _pin_texts.append((_ppath, _pitem, _ptext))
                    _cur = bound_item_hash(
                        _ppath, rust_item_tokens(_ptext))
                    if _cur != _phash:
                        fail(f"{_pf}:{_plno}: pin {_ppath} {_pitem} "
                             f"content drift (recorded {_phash[:16]} vs "
                             f"current {_cur[:16]})")
                        continue
                    if _pshape is not None:
                        _pkw = _pdef.get("keyword_line")
                        _pspan = _pdef.get("span") or {}
                        _pline = _pkw + _poff \
                            if type(_pkw) is int else -1
                        if _pline < _pspan.get("start_line", 1) or \
                                _pline > _pspan.get("end_line", -1):
                            fail(f"{_pf}:{_plno}: pin {_ppath} {_pitem} "
                                 f"shape offset {_poff} lands outside "
                                 f"the item span")
                            continue
                        _slines = _cached_lines(
                            _ppath, f"{_pf}:{_plno}: pin {_ppath} {_pitem}")
                        if _slines is None or _pline > len(_slines):
                            continue
                        _stok = token_hash(rust_item_tokens(
                            _slines[_pline - 1]))
                        if _stok != _ptok:
                            fail(f"{_pf}:{_plno}: pin {_ppath} {_pitem} "
                                 f"shape token mismatch at line {_pline} "
                                 f"(offset {_poff})")
                            continue
        print(f"oracle-pins: {_pin_count} tuples in {len(_pin_files)} files")

        # Leg B: the mirrored row set equals the pinned-and-twinned
        # pair set, derived from the code itself (no count literal).
        # A pinned app item with a verbatim twin in the lane
        # differential files must have a mirrored row; a mirrored
        # row must claim such a pair (Leg A owns uniqueness, so a
        # doubled row fails there, not here). Pairing compares
        # token streams only (file-free): binding lives in the
        # row/pin hashes, not in the pairing rule. No new resolve
        # calls: pins reuse their §3g span text, copies enumerate
        # test facts directly.
        _copy_hashes = {}
        if facts is not None:
            for _cfile, _cfe in test_facts.items():
                if not _cfile.startswith(LANE_DIR + "/tests/differential_"):
                    continue
                if not _cfile.endswith(".rs"):
                    continue
                for _d in _cfe.get("defs", []):
                    if not _d.get("has_body", True):
                        continue
                    _dp = _d.get("path") or [_d.get("name", "")]
                    if len(_dp) < 2 or not _dp[0].startswith("oracle"):
                        continue
                    _ckey = (_cfile, "::".join(_dp))
                    if _ckey in _copy_hashes:
                        continue
                    _ctx = _span_text(_cfile, _d.get("span"),
                                      "mirror row-set")
                    if _ctx is not None:
                        _copy_hashes[_ckey] = token_hash(
                            rust_item_tokens(_ctx))
        _derived = set()
        for (_pf0, _pi0, _ptx0) in _pin_texts:
            _ph0 = token_hash(rust_item_tokens(_ptx0))
            for _ckey, _chh in _copy_hashes.items():
                if _chh == _ph0:
                    _derived.add(((_pf0, _pi0), _ckey))
        _rowed = set()
        _rowed_at = {}
        for (_ri, _ro, _rm, _rc, _rci) in _mirrored_pairs:
            _rkey = ((_ro, _rm), (_rc, _rci))
            _rowed.add(_rkey)
            _rowed_at.setdefault(_rkey, _ri)
        print(f"mirror row-set: {len(_rowed)} mirrored pairs, "
              f"{len(_derived)} pinned-twinned pairs")
        for (_do, _dc) in sorted(_derived - _rowed):
            fail(f"mirrored pair {_do[0]}:{_do[1]} = "
                 f"{_dc[0]}:{_dc[1]} has no mirrored row")
            _mirror_gaps.append(
                f"MIRROR-GAP\tunrowed\t{_do[0]}\t{_do[1]}\t"
                f"{_dc[0]}\t{_dc[1]}")
        for (_do, _dc) in sorted(_rowed - _derived):
            fail(f"MIRRORS.toml row {_rowed_at[(_do, _dc)]}: "
                 f"mirrored pair {_do[0]}:{_do[1]} = "
                 f"{_dc[0]}:{_dc[1]} is not a pinned verbatim pair")
            _mirror_gaps.append(
                f"MIRROR-GAP\trowed-underived\t{_rowed_at[(_do, _dc)]}\t"
                f"{_do[0]}\t{_do[1]}\t{_dc[0]}\t{_dc[1]}")

    # --- 4. set equality on full tuples --------------------------------------
    cited = {}
    for p, lno, sym, kind, _t, _tt, _d, _o, _r, rowno in site_rows:
        key = (p, lno, sym, kind)
        if key in cited:
            fail(f"CALLERS.md:{rowno}: duplicate row for {p}:{lno} `{sym}` `{kind}` "
                 f"(first at :{cited[key]})")
        else:
            cited[key] = rowno
    missing = sorted(set(records) - set(cited))
    extra = sorted(set(cited) - set(records))
    print(f"equality: {len(records)} hit records, {len(cited)} cited tuples")
    for p, lno, sym, kind in missing:
        fail(f"MISSING row for {p}:{lno} `{sym}` `{kind}` "
             f"|| skeleton: | `{p}:{lno}` | `{sym}` | `{kind}` | `TARGET`/owner+reason | test/`-` | IN/OUT | notes |")
    for p, lno, sym, kind in extra:
        fail(f"CALLERS.md:{cited[(p, lno, sym, kind)]}: EXTRA row with no in-tree hit: "
             f"{p}:{lno} `{sym}` `{kind}`")

    # --- 5. test blanket ------------------------------------------------------
    fuzzy_hits = run_grep(FUZZY_PATTERNS)
    exact_hits = run_grep(EXACT_PATTERNS)
    test_files: dict[str, int] = {}
    inline_spans = 0
    for path, lno, _text in fuzzy_hits + [(p, l, "") for p, l, _ in exact_hits]:
        if not in_test_span(spans_by_file, path, lno):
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

    # --- 6. wrapper staleness guards (facts-driven) -------------------------
    # (§6b's survey runs first; §6a consumes its reader set.)
    # 6b: reaching-params survey, two phases (fix4 shape, facts-driven,
    # no name heuristics: positions decide). Pass 1 flags fns whose
    # params reach a base-API selecting operand or a tabled wrapper's
    # selecting argv. Pass 2 iterates delegators into flagged readers
    # (multi-hop through helpers), args only; the receiver edge
    # applies to tabled wrappers alone, whose names are unique.
    # Delegation resolves by (name, arity, binding class) plus
    # type-directed filtering: resolved paths match defs by trailing
    # suffix (exact); method calls on bare `self`/param receivers
    # match the receiver's normalized type against the impl self-type;
    # unresolved multi-segment paths match written segments against
    # defpath suffixes (module path or UFCS). Whatever disambiguation
    # cannot narrow (single-segment paths, complex receivers, type
    # mismatches from aliases/generics/extern items) falls back to
    # CONSENSUS: every in-tree def with the key must be flagged, else
    # the edge is dropped and the key counted as `mixed` (a bare union
    # would poison ubiquitous std names like `contains`/`new`). Mixed
    # keys and no-arg calls on param receivers to self-only readers
    # are documented residuals: each names a callee that itself flags
    # (its body reads) and is judged by its pin. Candidates are tabled
    # (WRAPPERS) or pinned (UNTABLED_READERS).
    def selecting_of(callee, form):
        # (argv indices, receiver_selects) for a tabled wrapper, with
        # the UFCS shift for self-taking wrappers in path form.
        idx, recv = WRAPPER_SELECTING.get(callee, (frozenset({0}), False))
        if form == "method":
            return (set(idx), recv and callee in has_self)
        if callee in has_self:
            shifted = {i + 1 for i in idx}
            if recv:
                shifted.add(0)
            return (shifted, False)
        return (set(idx), False)

    def callee_name(call):
        if call.get("form") == "method":
            return (call.get("segments") or ["?"])[-1]
        res = call.get("resolved")
        if res:
            return res[-1]
        return ((call.get("segments") or ["?"])[-1])

    def arg_idents_at(call, indices):
        idents = set()
        args = call.get("args", [])
        for i in indices:
            if 0 <= i < len(args):
                idents.update(args[i].get("idents", []))
        return idents

    def base_idents(call):
        # Selecting-operand idents of a BASE-API call, else None.
        # Method `open` over-approximates project `.open` methods (fail-
        # closed: an opener's caller selects via argv[0] whatever the
        # receiver's type; each flagged fn is judged once).
        if call.get("form") == "method":
            m = (call.get("segments") or ["?"])[-1]
            if m not in METHOD_API:
                return None
            _tag, operand = METHOD_API[m]
            if operand == "receiver":
                return set(call.get("receiver_idents", []))
            return arg_idents_at(call, {0})
        res = call.get("resolved")
        if not res:
            return None
        dotted = ".".join(res)
        if dotted == "libc.syscall":
            # Raw syscalls dispatch on the SYS number; an unjudgeable
            # number still rows (the record), it just flags nothing.
            dotted = syscall_key(call)
            if dotted is None:
                return None
        if dotted not in RESOLVED_API:
            return None
        if dotted in API_SELECTING:
            pos = API_SELECTING[dotted]
        elif dotted in UFCS_ARGV1:
            pos = {1}
        elif dotted in AT_ARGV01:
            pos = {1, 2} if dotted.startswith("libc.syscall.") else {0, 1}
        else:
            pos = {0}
        return arg_idents_at(call, pos)

    if facts is not None:
        units = {}
        for _path, _f in prod_facts.items():
            if _path.startswith(LANE_DIR + "/"):
                continue
            by_enc = {}
            for _c in _f.get("calls", []):
                by_enc.setdefault(_c.get("enclosing") or "", []).append(_c)
            lets_by_name = {}
            for _fn in _f.get("fns", []):
                lets_by_name.setdefault(
                    _fn["name"], []).extend(_fn.get("lets", []))
            for _d in _f.get("defs", []):
                if _d.get("kind") != "fn":
                    continue
                if is_test_file(_path) or _d.get("test_context") is True:
                    continue
                s, e = _d["span"]["start_line"], _d["span"]["end_line"]
                own = [c for c in by_enc.get(_d["name"], [])
                       if s <= c["line"] <= e]
                uid = (_path, _d["keyword_line"], _d["name"])
                params = _d.get("params", [])
                units[uid] = {"params": params,
                              "calls": own,
                              "lets": lets_by_name.get(_d["name"], []),
                              "name": _d["name"],
                              "defpath": _d.get("path", [_d["name"]]),
                              "has_body": _d.get("has_body", True),
                              "arity": _d.get("arity", len(params)),
                              "param_types": _d.get("param_types", []),
                              "param_inputs": _d.get(
                                  "param_inputs", list(range(len(params)))),
                              "impl_self": _d.get("impl_self")}

        closures = {}

        def unit_closure(uid):
            if uid in closures:
                return closures[uid]
            u = units[uid]
            deriv = {p: {p} for p in u["params"]}
            qual = [(L["name"], set(L.get("rhs_idents", [])))
                    for L in u["lets"]]
            changed = True
            while changed:
                changed = False
                for name, idents in qual:
                    src = set()
                    for i in idents:
                        if i in deriv:
                            src |= deriv[i]
                    if src and not src <= deriv.get(name, set()):
                        deriv[name] = deriv.get(name, set()) | src
                        changed = True
            closures[uid] = deriv
            return deriv

        def reach_through(uid, sel):
            deriv = unit_closure(uid)
            out = set()
            for i in sel:
                if i in deriv:
                    out |= deriv[i]
            return out & set(units[uid]["params"])

        reaching = {}
        for uid, u in units.items():
            reach = set()
            for c in u["calls"]:
                sel = base_idents(c)
                if sel is not None:
                    reach |= reach_through(uid, sel)
                n = callee_name(c)
                if n in WRAPPERS:
                    idx, recv = selecting_of(n, c.get("form"))
                    sel2 = arg_idents_at(c, idx)
                    if recv:
                        sel2 |= set(c.get("receiver_idents", []))
                    reach |= reach_through(uid, sel2)
            reaching[uid] = reach
        # Pass 2: delegators into flagged readers, iterated to a
        # bounded fixpoint (multi-hop chains through helpers, not just
        # direct wrappers). Positions come from reaching sets, keyed
        # (name, arity) (a call binds only same-arity defs). Resolved
        # path calls match defs by trailing path suffix (exact: a
        # resolved-extern call binds no in-tree def); unresolved and
        # method calls use the (name, arity) union (fail-closed).
        # Shadowed calls bind the local value and are skipped. Method
        # calls use args only (no receiver edge: see the header note).
        pass1 = {uid: set(r) for uid, r in reaching.items() if r}
        # Targets split by binding class (Rust binding rules: a method
        # call binds only self-taking defs; a single-segment path call
        # binds only free defs (never a method); a multi-segment path
        # binds either (module path or UFCS). Without the split,
        # prelude `drop(x)` matches in-tree `drop(&self)` methods and
        # every drop site flags.
        # Unresolved calls additionally need CONSENSUS: every in-tree
        # def with the callee's (name, arity, class) must be flagged,
        # else the union poisons ubiquitous std names (`contains`,
        # `new`, `insert`): one flagged project method would flag
        # every std call site. Resolved calls match by suffix instead
        # (exact). Mixed-def names (some flagged, some not) are a
        # documented residual, counted below as `mixed`.
        free_targets = {}
        method_targets = {}
        free_defcount = {}
        method_defcount = {}
        for uid, u in units.items():
            if not u["has_body"]:
                continue  # bodyless trait decl: binds no calls
            key = (u["name"], u["arity"])
            if u["params"][:1] == ["self"]:
                method_defcount[key] = method_defcount.get(key, 0) + 1
            else:
                free_defcount[key] = free_defcount.get(key, 0) + 1

        def add_target(uid, r):
            u = units[uid]
            key = (u["name"], u["arity"])
            idx = set()
            for i, p in enumerate(u["params"]):
                if p in r and i < len(u["param_inputs"]):
                    idx.add(u["param_inputs"][i])
            entry = (u["defpath"], idx, uid)
            if u["params"][:1] == ["self"]:
                method_targets[key] = method_targets.get(key, []) + [entry]
            else:
                free_targets[key] = free_targets.get(key, []) + [entry]
            return key

        for uid, r in pass1.items():
            add_target(uid, r)

        mixed = set()

        def consensus(cands, key, defcount):
            if not cands:
                return []
            # Distinct uids: widening re-adds the same uid.
            if len({u for (_dp, _ii, u) in cands}) < defcount.get(key, 0):
                mixed.add(key)
                return []
            return cands

        def receiver_type(uid, simple):
            u = units[uid]
            if simple == "self":
                return u["impl_self"]
            if simple in u["params"]:
                i = u["params"].index(simple)
                if i < len(u["param_inputs"]):
                    ii = u["param_inputs"][i]
                    if ii < len(u["param_types"]):
                        return normalize_type(u["param_types"][ii])
            return None

        def pass2_idents(uid, call):
            n = callee_name(call)
            argc = len(call.get("args", []))
            if call.get("form") == "method":
                key = (n, argc + 1)
                cands = method_targets.get(key, [])
                simple = call.get("receiver_simple")
                typed = []
                if simple is not None:
                    want = receiver_type(uid, simple)
                    if want is not None:
                        typed = [e for e in cands
                                 if len(e[0]) >= 2 and e[0][-2] == want]
                narrowed = bool(typed)
                if not typed:
                    # No type narrowing (complex receiver, unknown type,
                    # or alias/generic/extern mismatch): consensus over
                    # all candidates (fail-closed).
                    cands = consensus(cands, key, method_defcount)
                else:
                    # The receiver type disambiguates: union over the
                    # matching implementations (usually one; inherent +
                    # trait impls at most), no consensus needed.
                    cands = typed
                idx = set()
                for _dp, ii, _u in cands:
                    idx |= ii
                sel = arg_idents_at(
                    call, {i - 1 for i in idx if i >= 1})
                # Narrow receiver edge: a bare receiver flowing into a
                # self-reaching implementation the call provably binds:
                # either the receiver type picked it, or it is the only
                # bodied in-tree def. Without that the edge would poison
                # ubiquitous names.
                if (simple is not None and 0 in idx
                        and (narrowed or method_defcount.get(key, 0) == 1)):
                    sel |= set(call.get("receiver_idents", []))
                return sel
            res = call.get("resolved")
            segs = call.get("segments") or []
            multi = len(segs) > 1
            key = (n, argc)
            if res:
                cands = free_targets.get(key, [])
                if multi:
                    cands = cands + method_targets.get(key, [])
                matched = [ii for (dp, ii, _u) in cands
                           if dp == res[-len(dp):]]
                if not matched:
                    return set()  # resolved elsewhere: binds no target
                idx = set()
                for ii in matched:
                    idx |= ii
                return arg_idents_at(call, idx)
            if multi:
                # Module path or UFCS: suffix-match defpaths (union over
                # matches, no consensus needed). No match binds extern
                # or hidden code (resolved would have said so): skip.
                cands = free_targets.get(key, []) + method_targets.get(key, [])
                matched = [ii for (dp, ii, _u) in cands
                           if dp[-len(segs):] == segs]
                idx = set()
                for ii in matched:
                    idx |= ii
                return arg_idents_at(call, idx)
            cands = consensus(free_targets.get(key, []), key, free_defcount)
            idx = set()
            for _dp, ii, _u in cands:
                idx |= ii
            return arg_idents_at(call, idx)

        def pass2_reaching(uid):
            u = units[uid]
            new = set()
            for c in u["calls"]:
                if c.get("resolution") == "shadowed":
                    continue
                new |= reach_through(uid, pass2_idents(uid, c))
            return new & set(u["params"])

        # Worklist: callers of newly flagged (name, arity) keys only.
        callers_of_key = {}
        for uid, u in units.items():
            for c in u["calls"]:
                if c.get("resolution") == "shadowed":
                    continue
                argc = len(c.get("args", []))
                if c.get("form") == "method":
                    argc += 1
                callers_of_key.setdefault(
                    (callee_name(c), argc), set()).add(uid)
        flagged = dict(pass1)
        pending = set(free_targets) | set(method_targets)
        rounds = 0
        while pending:
            rounds += 1
            if rounds > 100:
                fail("§6b pass 2 did not converge in 100 rounds")
                break
            todo = set()
            for k in pending:
                todo |= callers_of_key.get(k, set())
            pending = set()
            # Rescan without a flagged-skip: an early narrow reaching
            # set must widen when targets grow, otherwise the result
            # depends on scan order (same fixpoint, different freeze).
            for uid in sorted(todo):
                new = pass2_reaching(uid)
                if new - flagged.get(uid, set()):
                    merged_reaching = flagged.get(uid, set()) | new
                    flagged[uid] = merged_reaching
                    key = add_target(uid, merged_reaching)
                    pending.add(key)
        readers = {(u[0], u[2]) for u in flagged}
        print(f"wrapper-guard: units={len(units)} readers={len(readers)} "
              f"pass1={len(pass1)} rounds={rounds} mixed={len(mixed)}",
              file=sys.stderr)
    else:
        readers = set()
    # 6a: every tabled wrapper resolves to prod definition(s) in exactly
    # one file (attribution soundness: a second def elsewhere would
    # mis-tag sites); path0 bodies must still reach a read: an
    # inventory-class call, or a call to a tabled, pinned, flagged, or
    # ported reader (delegation; by name, fail-closed). A body that
    # stops reading is stale. Held wrappers read via held fds and need
    # no body check. (fix4's body check was vacuous: the body span
    # includes the `fn` line, which self-matched the wrapper's own
    # pattern, so it could never fire.)
    if facts is not None:
        ported_names = {
            e[0] for e in EXACT_PATTERNS
            if re.fullmatch(r"[a-z_][a-z0-9_]*", e[0])
        }
        reader_names = (set(WRAPPERS)
                        | {n for (_p, n) in UNTABLED_READERS}
                        | {n for (_p, n) in readers}
                        | ported_names)
        wdefs = {}
        for _path, _f in prod_facts.items():
            for _d in _f.get("defs", []):
                if _d.get("kind") != "fn" or _d["name"] not in WRAPPERS:
                    continue
                if not _d.get("has_body", True):
                    continue  # a trait decl is not a definition
                if is_test_file(_path) or _d.get("test_context") is True:
                    continue
                wdefs.setdefault(_d["name"], []).append((_path, _d))
        for wname, (_wtag, _wrole) in WRAPPERS.items():
            defs = wdefs.get(wname, [])
            _unshared = [(p, d) for p, d in defs
                         if not p.startswith("crates/shared/")]
            if _unshared:
                # A justified port twin steps aside for the product
                # def; any other shared def stays and trips the
                # ambiguity check below.
                defs = _unshared + [
                    (p, d) for p, d in defs
                    if p.startswith("crates/shared/")
                    and (p, wname) not in PORT_WRAPPER_DEFS
                ]
            # No product def (post-swap): the shared def(s) attribute;
            # two of them still fail below.
            if not defs:
                fail(f"wrapper `{wname}` has no prod definition (stale table?)")
                continue
            dfiles = sorted({p for p, _ in defs})
            if len(dfiles) > 1:
                _aside = [(p, d) for p, d in defs
                          if (p, wname) not in PORT_WRAPPER_DEFS]
                if _aside and len({p for p, _ in _aside}) == 1:
                    defs = _aside
                    dfiles = sorted({p for p, _ in defs})
            if len(dfiles) > 1:
                fail(f"wrapper `{wname}` defined in {len(dfiles)} files "
                     f"(ambiguous attribution): {dfiles}")
                continue
            if _wrole != "path0":
                continue
            for dp, dd in defs:
                s, e = dd["span"]["start_line"], dd["span"]["end_line"]
                body_reads = False
                for c in prod_facts[dp].get("calls", []):
                    if not (s <= c["line"] <= e):
                        continue
                    if c.get("enclosing") != wname:
                        continue
                    segs = c.get("segments") or []
                    if segs and segs[-1] == wname:
                        continue  # self-recursion is not reading
                    if tag_of(c) is not None:
                        body_reads = True
                        break
                    if callee_name(c) in reader_names:
                        body_reads = True
                        break
                if not body_reads:
                    fail(f"wrapper `{wname}` body at "
                         f"{dp}:{dd['keyword_line']} has no read call "
                         f"(stale table?)")
    tabled_names = set(WRAPPERS)
    bad_cat = sorted(
        f"{p}::{n}={c}" for (p, n), c in UNTABLED_READERS.items()
        if c not in UNTABLED_CATEGORIES)
    for bc in bad_cat:
        fail(f"UNTABLED_READERS category not in vocabulary: {bc}")
    new_readers = sorted(
        (p, n) for (p, n) in readers
        if n not in tabled_names and (p, n) not in UNTABLED_READERS)
    gone_pins = sorted(
        (p, n) for (p, n) in UNTABLED_READERS
        if (p, n) not in readers and n not in tabled_names)
    print(f"wrapper-guard: unpinned={len(new_readers)} "
          f"stale={len(gone_pins)}", file=sys.stderr)
    for p, n in new_readers:
        fail(f"unpinned reader fn {p}::{n} (table it in WRAPPERS or pin in UNTABLED_READERS)")
    for p, n in gone_pins:
        fail(f"stale UNTABLED_READERS pin {p}::{n} (fn no longer reads?)")
    # 6c: resolved-API-final survey. A resolved call with an API final
    # that is neither a rowed API nor a tabled wrapper must resolve to
    # analyzed code (in-tree parsed sources) or a pinned held/memory
    # shape; anything else (third-party file readers, sibling shared
    # crates outside the parsed set, new std shapes) is red: judge and
    # extend, or row. Resolved `libc::*` calls are fail-closed over
    # every final (not just API finals): rowed, allowlisted, held, or
    # an `unlisted libc call` failure naming the site.
    if facts is not None:
        bad_roots = unanalyzed_roots(root)
        both = list(prod_facts.items()) + list(dev_facts.items())
        for _path, _f in both:
            fm = model(_path)
            for c in _f.get("calls", []):
                if c.get("form") == "method":
                    continue
                res = c.get("resolved")
                if not res:
                    continue
                if res[0] == "libc":
                    dotted = ".".join(res)
                    if dotted in RESOLVED_API or dotted in STD_HELD_API:
                        continue
                    if res == ["libc", "syscall"]:
                        syskey = syscall_key(c)
                        if syskey is not None and syskey in RESOLVED_API:
                            continue
                        show = syskey if syskey is not None else \
                            "libc.syscall(unresolved-number)"
                        if is_test_file(_path) or c.get("test_context") is True:
                            continue
                        fail(f"unlisted libc call {show} at "
                             f"{_path}:{c['line']} (judge: RESOLVED_API + row)")
                        continue
                    if is_test_file(_path) or c.get("test_context") is True:
                        continue
                    fail(f"unlisted libc call {dotted} at "
                         f"{_path}:{c['line']} (judge: RESOLVED_API + row)")
                    continue
                if res[0] == "nix":
                    dotted = ".".join(res)
                    if dotted in RESOLVED_API:
                        continue
                    if is_test_file(_path) or c.get("test_context") is True:
                        continue
                    fail(f"unlisted nix call {dotted} at "
                         f"{_path}:{c['line']} (judge: RESOLVED_API + row)")
                    continue
                final = res[-1]
                if final not in API_FINALS and final not in WRAPPERS:
                    continue
                dotted = ".".join(res)
                if dotted in RESOLVED_API:
                    continue
                if is_test_file(_path) or c.get("test_context") is True:
                    continue
                if res[0] in ("crate", "self", "Self", "super"):
                    continue
                if res[0] in ("std", "core", "alloc"):
                    if dotted not in STD_HELD_API:
                        fail(f"new std API-final shape at "
                             f"{_path}:{c['line']}: {dotted} (judge: pin "
                             f"in STD_HELD_API, add to RESOLVED_API, or row)")
                    continue
                if final in WRAPPERS:
                    if res[0] in bad_roots:
                        fail(f"wrapper-named call resolves outside analyzed "
                             f"code at {_path}:{c['line']}: {dotted}")
                    continue
                if res[0] in bad_roots:
                    fail(f"third-party/sibling API-final call at "
                         f"{_path}:{c['line']}: {dotted} (judge: extend "
                         f"RESOLVED_API, or row)")

    if emit_gaps:
        for _g in sorted(_mirror_gaps):
            print(_g)
        print(f"# {len(_mirror_gaps)} mirror gaps", file=sys.stderr)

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
