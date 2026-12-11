# SPDX-License-Identifier: GPL-3.0-or-later
# SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
"""CALLERS.md closure check for scopekit-procfs (fix round 4: API-based).

Every production filesystem-read call that may touch /proc (or whose
target cannot be ruled out), plus every replaced-symbol/ported-shape
mention, is a machine record; every record has exactly one inventory
row; every row matches a record. No substring battery, no
function-granular anchoring.

Hit universe = EXACT_PATTERNS matches (replaced symbols, ported shapes;
in-tree only) plus API-call enumeration: every call in non-test code
under `src/` and `crates/` of `std::fs::{read, read_to_string, read_dir,
read_link, metadata, symlink_metadata, canonicalize}`, `File::open`,
`OpenOptions::open` (any `.open(` receiver), the raw calls the tree
demonstrably uses for this job (`libc::{open, openat, opendir, readlink,
stat, fstatat}`), and the checked-in project WRAPPERS table. This
crate's own tests are excluded; its prod `src/` is enumerated API-only
(SELF rows: the port's own reads, not replaced symbols). A wrapper's
own `fn` line is a definition, not a call (excluded).
One record per (line, match): (path, line, enclosing-symbol, kind) with
kind `exact:<label>` or `call:<api>:<evidence>`.

Argument classification per call: `proc_root` (arg mentions proc_root),
`literal` (a "/proc string), `const` (a PROC_* ident), `bound` (an
argument identifier bound from those in the same function, transitively
over let/assign), `wrapper` (wrapper-table rule: fd-bound, fixed-target
or pathless readers), else `unknown`. Bare string-literal args without
markers are the only CLEAN verdict (no record). Anything else needs a
row. The evidence is part of the kind, so verdict drift fails loudly
as a missing record plus an extra row.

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
item), set equality both ways, wrapper staleness guards, test blanket.
Exit 0 iff all pass. `--emit-records` prints the hit universe as TSV
and exits 0. Deterministic output (stable sorts).
"""
import fnmatch
import os
import re
import subprocess
import sys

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
    ("Tgid-strip", r'strip_prefix\("Tgid:"'),
    ("CapEff-strip", r'strip_prefix\("CapEff:"'),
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
    ("metered-fstat", r"metered_io::fstat\b|fn\s+fstat\b"),
    ("pread_once", r"\bpread_once\b"),
    ("fstatfs", r"metered_io::fstatfs|fn\s+fstatfs\b"),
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
API_PATTERNS = (
    ("call:read", r"\bfs::read\s*\("),
    ("call:read_to_string", r"\bfs::read_to_string\s*\("),
    ("call:read_dir", r"\bfs::read_dir\s*\("),
    ("call:read_link", r"\bfs::read_link\s*\("),
    ("call:metadata", r"\bfs::metadata\s*\("),
    ("call:symlink_metadata", r"\bfs::symlink_metadata\s*\("),
    ("call:canonicalize", r"\bfs::canonicalize\s*\("),
    ("call:File-open", r"\bFile::open\s*\("),
    ("call:open", r"\.open\s*\("),
    ("call:libc-open", r"\blibc::open\s*\("),
    ("call:libc-openat", r"\blibc::openat\s*\("),
    ("call:libc-opendir", r"\blibc::opendir\s*\("),
    ("call:libc-readlink", r"\blibc::readlink\s*\("),
    ("call:libc-stat", r"\blibc::stat\s*\("),
    ("call:libc-fstatat", r"\blibc::fstatat\s*\("),
)

# #: Project-owned wrappers of the read APIs, found by grepping their
# definitions (`fn NAME` in non-test src/crates code) and reading each
# body for the inner read, then closed under the §6b survey (every
# parameter-reaches-read candidate is tabled here or pinned in
# UNTABLED_READERS). name -> (kind-tag, arg-role). Tabled iff the
# call-site arguments select the read target (path/fd/name); fixed-
# target readers need no site rows (their inner reads are rowed).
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
}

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
    "CapEff-strip": ((None, None, "status_fields_match_the_oracle", "oracle::parse_cap_eff"),),
    "Seccomp-strip": ((None, None, "status_fields_match_the_oracle", "oracle::seccomp_value"),),
    "Seccomp_filters-strip": ((None, None, "status_fields_match_the_oracle", "oracle::seccomp_filters"),),
    "Threads-strip": ((None, None, "status_fields_match_the_oracle", "oracle::status_threads"),),
    "nspid_field": ((None, None, "status_fields_match_the_oracle", "oracle::parse_nspid"),),
    "parse_nspid": ((None, None, "status_fields_match_the_oracle", "oracle::parse_nspid"),),
    "nspid_is_container_init": ((None, None, "status_fields_match_the_oracle", "oracle::nspid_is_container_init"),),
    "parse_status_hwm_kb": ((None, None, "status_fields_match_the_oracle", "oracle::parse_status_hwm_kb"),),
    "parse_io_bytes": ((None, None, "io_bytes_match_the_oracle_including_the_colon_rule", "oracle::parse_io_bytes"),),
    "self_rss_hwm_kb": ((None, None, "status_fields_match_the_oracle", "oracle::rss_hwm_kb"),),
    "parse_cgroup_v2_relative": ((None, None, "cgroup_bounded_shape_matches_and_agrees_unbounded_when_small", "oracle::cgroup_v2_relative"),),
    "cgroup-0sep": ((None, None, "cgroup_bounded_shape_matches_and_agrees_unbounded_when_small", "oracle::cgroup_v2_line"),),
    "fdinfo-mntid-strict": ((None, None, "fdinfo_matches_strict_and_pins_the_trim_delta", "oracle::fd_mount_id_text"),),
    "fdinfo-mntid-trim": ((None, None, "fdinfo_matches_strict_and_pins_the_trim_delta", "oracle::fd_mount_id_text"),),
    "fd_mount_id": ((None, None, "fdinfo_matches_strict_and_pins_the_trim_delta", "oracle::fd_mount_id_text"),),
    "fdinfo-Pid": ((None, None, "fdinfo_pid_matches_trim_and_pins_the_split_delta", "oracle::fdinfo_pid"),),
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
    ("call:read_to_string", "mountinfo", "^mapping_file_key$", {"mountinfo::read_mountinfo"}),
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
    ("crates/shared/scopekit-procfs/src/maps_read.rs", 394): "maps_read::read_self_maps_key_for",
    ("crates/shared/scopekit-procfs/src/metered.rs", 196): "metered::MeteredFile::open",
    ("crates/shared/scopekit-procfs/src/metered.rs", 217): "metered::MeteredFile::directory",
    ("crates/shared/scopekit-procfs/src/metered.rs", 393): "metered::readlink_once",
    ("crates/shared/scopekit-procfs/src/metered.rs", 509): "metered::stat_path",
    ("crates/shared/scopekit-procfs/src/proc_dir.rs", 85): "proc_dir::ProcDir::open_at_root",
    ("crates/shared/scopekit-procfs/src/proc_dir.rs", 149): "proc_dir::ProcDir::open_entry",
}

KNOWN_CALL_TAGS = frozenset([t for t, _ in API_PATTERNS] + [t for t, _ in WRAPPERS.values()])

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
    ("src/discovery/identity.rs", "pin_manifest_objects_with_read_policy"): "domain",
    ("crates/discover/src/discover.rs", "discover_with_budget"): "sandbox",
    ("crates/discover/src/discover.rs", "identity_and_key"): "sandbox",
    ("crates/discover/src/discover.rs", "provenance_objects"): "sandbox",
    ("crates/discover/src/discover.rs", "stable_selection_maps_with_probe"): "sandbox",
    ("crates/discover/src/discover.rs", "validated_identity_with_probe"): "sandbox",
    ("crates/manifest/src/identity.rs", "identify"): "delegate",
    ("src/discovery/scan.rs", "hint_gate"): "delegate",
    ("src/discovery/scan.rs", "hint_identity"): "delegate",
    ("src/discovery/scan.rs", "open_lower_candidate"): "delegate",
    ("src/cli.rs", "manifest_attested_paths"): "delegate",
    ("src/discovery/elf_needed.rs", "analyze_executable"): "delegate",
    ("src/discovery/identity.rs", "map_files_entry_file"): "delegate",
    ("src/discovery/identity.rs", "open_view_object_cached"): "delegate",
    ("src/fd_budget.rs", "sample_in"): "delegate",
    ("src/inspect_system.rs", "count_manifest_objects_for_reservation"): "delegate",
    ("src/inspect_system.rs", "read_count_manifest_file"): "delegate",
    ("src/manifest_input.rs", "read_manifest"): "delegate",
    ("crates/discover/src/discover.rs", "preload_sibling_dependencies"): "sandbox",
    ("crates/discover/src/discover.rs", "sibling_is_usable"): "sandbox",
    ("crates/discover/src/isolation.rs", "open_output_dir"): "sandbox",
    ("crates/discover/src/main.rs", "collect_proc_fd_snapshot"): "sandbox",
    ("crates/discover/src/main.rs", "write_private_atomically_with"): "sandbox",
    ("crates/manifest/src/identity.rs", "fd_is_on_btrfs"): "domain",
    ("crates/manifest/src/identity.rs", "fd_is_on_overlayfs"): "domain",
    ("crates/manifest/src/identity.rs", "fd_mount_id"): "ported",
    ("crates/manifest/src/identity.rs", "mapping_file_key_in_mountinfo"): "domain",
    ("src/attach.rs", "freeze_object_table_with"): "self",
    ("src/attach.rs", "validate_semantic_set"): "self",
    ("src/attach/detailed_identity.rs", "birth"): "self",
    ("src/attach/detailed_identity.rs", "link"): "self",
    ("src/attach/detailed_identity.rs", "namespace"): "self",
    ("src/attach/detailed_identity.rs", "stat"): "self",
    ("src/attach/host_btf.rs", "read_btf"): "tool",
    ("src/attach/identity_iter.rs", "write_probe_fixture"): "fixture",
    ("src/attach/image_bank_proof.rs", "fixture_symbol_file_offset"): "fixture",
    ("src/attach/image_query.rs", "confirm"): "self",
    ("src/attach/instance.rs", "calibrate"): "domain",
    ("src/attach/instance.rs", "lto_refusal_for_release"): "tool",
    ("src/attach/instance.rs", "modules_build_matches_release"): "tool",
    ("src/attach/prearm_witness.rs", "calibration_backing_accepted_with"): "domain",
    ("src/attach/prearm_witness.rs", "layer_entry"): "domain",
    ("src/cli.rs", "exclude_conflict"): "domain",
    ("src/discovery/caller_registry.rs", "read_exe_identity"): "pid",
    ("src/discovery/elf_needed.rs", "learn_view_exe"): "domain",
    ("src/discovery/engine.rs", "cached_user_process_pids"): "domain",
    ("src/discovery/engine.rs", "kernel_thread_exclusions"): "domain",
    ("src/discovery/engine.rs", "maps_is_empty"): "pid",
    ("src/discovery/engine.rs", "newcomer_arrival_possible"): "pid",
    ("src/discovery/engine.rs", "owned_watch_member_image"): "pid",
    ("src/discovery/engine.rs", "pid_is_kernel_thread"): "pid",
    ("src/discovery/engine.rs", "pid_is_user_process"): "pid",
    ("src/discovery/engine.rs", "reconcile_slice"): "self",
    ("src/discovery/engine.rs", "scope_pids"): "domain",
    ("src/discovery/identity.rs", "filesystem_without_unique_inodes_metered"): "domain",
    ("src/discovery/identity.rs", "identity"): "self",
    ("src/discovery/identity.rs", "mapping_file_key_in_mountinfo_metered_with"): "domain",
    ("src/discovery/identity.rs", "on_overlayfs"): "domain",
    ("src/discovery/member_stop.rs", "open_exec_row"): "domain",
    ("src/discovery/retained_member.rs", "open_follow_relative"): "ported",
    ("src/discovery/retained_member.rs", "open_proc_dir"): "ported",
    ("src/discovery/retained_member.rs", "open_relative"): "ported",
    ("src/discovery/retained_member.rs", "read_exe_identity"): "self",
    ("src/discovery/retained_member.rs", "stat"): "self",
    ("src/discovery/retained_member.rs", "stat_guarded"): "self",
    ("src/discovery/scan.rs", "lower_candidates_from_mountinfo"): "ported",
    ("src/discovery/scan.rs", "lower_rooted_candidates_from_mountinfo"): "ported",
    ("src/discovery/scan.rs", "preopen_consult"): "domain",
    ("src/discovery/scan.rs", "preopen_roots_match"): "domain",
    ("src/discovery/scan.rs", "read_mountinfo_pass"): "ported",
    ("src/discovery/scan.rs", "read_mountinfo_resumable_with"): "ported",
    ("src/discovery/scan.rs", "read_mountinfo_with"): "ported",
    ("src/discovery/scan.rs", "replay_read_at"): "self",
    ("src/discovery/scan.rs", "startup_exclude_conflict"): "domain",
    ("src/discovery/scan.rs", "upper_rooted_candidate_from_mountinfo"): "ported",
    ("src/discovery/sweep_attribution.rs", "maps"): "self",
    ("src/discovery/unbound_exe.rs", "index_dir"): "domain",
    ("src/discovery/unbound_exe.rs", "real_maps_identity"): "delegate",
    ("src/discovery/unbound_exe.rs", "real_maps_identity_proc_exe_link"): "delegate",
    ("src/doctor.rs", "assess_target_readability"): "tool",
    ("src/doctor.rs", "cgroup_check"): "tool",
    ("src/doctor.rs", "loader_sample_at"): "tool",
    ("src/doctor.rs", "proc_maps_check"): "tool",
    ("src/doctor.rs", "proc_mem_check"): "tool",
    ("src/doctor.rs", "sysctl_check"): "tool",
    ("src/doctor.rs", "unified_hierarchy"): "tool",
    ("src/fanotify.rs", "display_path_for"): "domain",
    ("src/fanotify.rs", "mount_identity_of_fd"): "domain",
    ("src/fanotify.rs", "open_file_for_mark_impl"): "delegate",
    ("src/fanotify.rs", "pid_of_pidfd"): "domain",
    ("src/fanotify.rs", "try_mark_filesystem_with"): "delegate",
    ("src/inspect_system.rs", "create"): "output",
    ("src/inspect_system.rs", "create_at"): "output",
    ("src/inspect_system.rs", "supports_exec_map"): "tool",
    ("src/inventory/cbom/input.rs", "read_input"): "delegate",
    ("src/inventory/cbom/mod.rs", "check_output_alias"): "output",
    ("src/inventory/diagnostics_output.rs", "existing_identity"): "output",
    ("src/inventory/diff/input.rs", "read_with_limits"): "delegate",
    ("src/inventory/diff/mod.rs", "check_output_alias"): "output",
    ("src/inventory/diff/render.rs", "render_text"): "output",
    ("src/inventory/diff/render.rs", "snapshot"): "output",
    ("src/inventory/events.rs", "existing_target_kind"): "output",
    ("src/inventory/events.rs", "remove_retained_file"): "output",
    ("src/inventory/events.rs", "rename_live_to_rotated"): "output",
    ("src/inventory/mod.rs", "primary_existing_identity"): "output",
    ("src/metrics/k0_live_cells.rs", "has"): "self",
    ("src/metrics/k0_live_cells.rs", "has_line"): "self",
    ("src/metrics/k0_live_cells.rs", "ledger_main_counts"): "fixture",
    ("src/metrics/k0_live_cells.rs", "observer_log_tail"): "fixture",
    ("src/metrics/k0_live_cells.rs", "require_attached_probes"): "fixture",
    ("src/metrics/k0_live_cells.rs", "spawn_chain"): "delegate",
    ("src/metrics/k0_live_cells.rs", "spawn_mech"): "delegate",
    ("src/metrics/k0_live_cells.rs", "tail"): "fixture",
    ("src/metrics/k0_live_cells.rs", "wait_for"): "delegate",
    ("src/metrics/k0_live_cells.rs", "wait_for_line"): "delegate",
    ("src/metrics/k0_live_cells.rs", "wait_for_observer_row"): "fixture",
    ("src/output.rs", "check_link_source"): "output",
    ("src/output.rs", "create_fallback_recovered_dir"): "output",
    ("src/output.rs", "metadata_at"): "output",
    ("src/output.rs", "open_candidate_file"): "output",
    ("src/output.rs", "open_directory_nofollow_walk"): "output",
    ("src/output.rs", "open_recovered_dir"): "output",
    ("src/output.rs", "openat_profile"): "output",
    ("src/output.rs", "openat_stream"): "output",
    ("src/output.rs", "openat_tmpfile"): "output",
    ("src/pidns.rs", "classify"): "domain",
    ("src/pidns.rs", "classify_proc_view"): "domain",
    ("src/pidns.rs", "parse_nspid"): "ported",
    ("src/pidns.rs", "read_proc_view_at"): "domain",
    ("src/pidns.rs", "visible_pids_at"): "domain",
    ("src/plan.rs", "join_source"): "domain",
    ("src/process.rs", "ensure_filesystem"): "self",
    ("src/process.rs", "mapped_file_identity"): "self",
    ("src/process.rs", "metered_closing_proof"): "self",
    ("src/process.rs", "open_mapped_file"): "self",
    ("src/process.rs", "open_proc_dir"): "self",
    ("src/process.rs", "open_then_cached_mountinfo"): "delegate",
    ("src/process.rs", "open_then_mountinfo"): "delegate",
    ("src/process.rs", "open_with_budget"): "domain",
    ("src/process.rs", "read_maps_with"): "self",
    ("src/process.rs", "read_mountinfo"): "self",
    ("src/process.rs", "read_proc_stat"): "pid",
    ("src/process.rs", "relative_proc_open"): "ported",
    ("src/process.rs", "start_time_from_stat"): "ported",
    ("src/process/cgroup_context.rs", "open_membership"): "domain",
    ("src/process/leader_exit.rs", "final_exit_in_progress"): "self",
    ("src/process/leader_exit.rs", "hinted_member"): "self",
    ("src/process/leader_exit.rs", "leader"): "self",
    ("src/process/leader_exit.rs", "leader_exit_observation"): "self",
    ("src/process/leader_exit.rs", "open_member"): "self",
    ("src/process/leader_exit.rs", "parse_exiting_task"): "delegate",
    ("src/process/leader_exit.rs", "read_relative"): "ported",
    ("src/process/leader_exit.rs", "read_relative_io"): "ported",
    ("src/process/leader_exit.rs", "tasks"): "self",
    ("src/process/metered_io.rs", "directory"): "ported",
    ("src/process/metered_io.rs", "fstatfs"): "ported",
    ("src/process/metered_io.rs", "open"): "ported",
    ("src/process/metered_io.rs", "readlink_once"): "ported",
    ("src/process/metered_io.rs", "stat_path"): "ported",
    ("src/process/view_filesystem.rs", "filesystem_at"): "domain",
    ("src/process/view_filesystem.rs", "mapped_file_metadata"): "self",
    ("src/process/view_filesystem.rs", "open_before_with_namespace"): "delegate",
    ("src/process/view_filesystem.rs", "open_executable"): "self",
    ("src/process/view_filesystem.rs", "open_host_object"): "delegate",
    ("src/process/view_filesystem.rs", "open_mapped_fallback"): "delegate",
    ("src/process/view_filesystem.rs", "open_maps"): "self",
    ("src/process/view_filesystem.rs", "open_memory"): "self",
    ("src/process/view_filesystem.rs", "open_mountinfo"): "self",
    ("src/process/view_filesystem.rs", "open_rooted_detailed"): "delegate",
    ("src/process/view_filesystem.rs", "target_root_display"): "self",
    ("src/process/view_filesystem.rs", "target_root_identity"): "self",
    ("src/process/view_filesystem.rs", "task_from_stat"): "delegate",
    ("src/process/view_filesystem.rs", "validate"): "delegate",
    ("src/process/view_filesystem.rs", "validate_with"): "delegate",
    ("src/run.rs", "finish"): "self",
    ("src/run.rs", "launch_path_check"): "domain",
    ("src/run.rs", "production_dir_owner"): "domain",
    ("src/run.rs", "read_exe_observation_with"): "domain",
    ("src/run.rs", "resolve"): "domain",
    ("src/run.rs", "resolve_program_in_path"): "domain",
    ("src/run.rs", "revalidate_after_exec"): "self",
    ("src/run.rs", "runtime_dir_parent_trusted"): "domain",
    ("src/run.rs", "snap_path_candidate_is_runnable"): "domain",
    ("src/run.rs", "unchanged"): "self",
    ("src/scope.rs", "filesystem_magic"): "domain",
    ("src/scope.rs", "observer_run_cgroup_base_from_text"): "domain",
    ("src/scope.rs", "open_dir_nofollow_walk"): "domain",
    ("src/scope.rs", "remove_best_effort"): "self",
    ("src/scope.rs", "retention_notice"): "self",
    ("src/scope.rs", "survivors_excluding"): "self",
    ("src/scope/inventory_cgroup.rs", "walk_inner"): "domain",
    ("src/semantics.rs", "cmp"): "domain",
    ("src/semantics.rs", "eq"): "domain",
    ("src/semantics_objects/journal.rs", "seal_domain_inner"): "domain",
    ("src/semantics_objects/journal.rs", "shape"): "domain",
    ("src/semantics_objects/journal/joint_audit.rs", "abandon_unfinished"): "domain",
    ("src/semantics_objects/journal/joint_audit.rs", "finish_frame_inner"): "domain",
    ("src/semantics_objects/journal/joint_audit.rs", "finish_pending_h3_with_view"): "domain",
    ("src/userns.rs", "classify"): "domain",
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
        # (fn spans, use spans, depth-0 items) never fire inside them.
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
        # depth-0 items + test spans
        self.test_spans = []
        items = []
        pending_cfg = False
        for i, line in enumerate(self.masked_lines):
            stripped = line.strip()
            if self.depth_at[i] != 0:
                continue
            if stripped.startswith("#[test]"):
                pending_cfg = True
            else:
                mcfg = re.match(r"#\[cfg\((.*)\)\]", stripped)
                if (
                    mcfg
                    and re.search(r"(?<![a-z_])test(?![a-z_])", mcfg.group(1))
                    and "not(test)" not in mcfg.group(1).replace(" ", "")
                ):
                    pending_cfg = True
            m = re.match(r"(pub(\([^)]*\))?\s+)?mod\s+([A-Za-z0-9_]+)", stripped)
            if m and not stripped.startswith("//"):
                items.append((i, "mod", m.group(3), pending_cfg))
                pending_cfg = False
            elif re.match(
                r"(pub(\([^)]*\))?\s+)?(fn|struct|enum|trait|impl|const|static|type|macro_rules!|use|extern)\b",
                stripped,
            ) and not stripped.startswith("//"):
                items.append((i, "item", "", pending_cfg))
                pending_cfg = False
        for idx, (start, kind, name, cfg) in enumerate(items):
            end = items[idx + 1][0] - 1 if idx + 1 < len(items) else len(self.lines) - 1
            if cfg or (kind == "mod" and "test" in name):
                self.test_spans.append((start + 1, end + 1))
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
        # `#[cfg(test)]` statements nested inside functions (depth-0 items
        # are handled above): the attributed statement is test code. A
        # nested `fn` attributes its whole span; anything else attributes
        # the next non-blank line only.
        for i, line in enumerate(self.masked_lines):
            if not line.strip().startswith("#[cfg(test)]"):
                continue
            self.test_spans.append((i + 1, i + 1))
            if self.depth_at[i] == 0:
                continue
            j = i + 1
            while j < len(self.masked_lines) and not self.masked_lines[j].strip():
                j += 1
            if j >= len(self.masked_lines):
                continue
            mfn = re.match(r"(pub(\([^)]*\))?\s+)?fn\s+([A-Za-z0-9_]+)", self.masked_lines[j].strip())
            if mfn:
                for _name, start, end in self.fn_spans:
                    if start == j + 1:
                        self.test_spans.append((start, end))
                        break
                else:
                    self.test_spans.append((j + 1, j + 1))
            else:
                self.test_spans.append((j + 1, j + 1))

    def is_test_line(self, lno):
        if TEST_PATH.search(self.path):
            return True
        return any(s <= lno <= e for s, e in self.test_spans)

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


def balanced_call_args(masked_lines, raw_lines, lno0, open_idx, cap=60):
    """Raw text between the parens of the call opening at masked
    (lno0, open_idx). Returns (arg_text, end_lno0) or None if the call
    does not balance within `cap` lines (fail-closed: unknown)."""
    depth = 0
    chars = []
    ln = lno0
    col = open_idx
    while ln < len(masked_lines) and ln - lno0 < cap:
        line = masked_lines[ln]
        raw = raw_lines[ln] if ln < len(raw_lines) else ""
        start = col
        for k in range(start, len(line)):
            c = line[k]
            if c == "(":
                depth += 1
                if depth > 1 or ln > lno0 or k > open_idx:
                    chars.append(raw[k] if k < len(raw) else c)
                elif ln == lno0 and k == open_idx:
                    pass  # the opening paren itself
            elif c == ")":
                depth -= 1
                if depth == 0:
                    return "".join(chars), ln
                chars.append(raw[k] if k < len(raw) else c)
            elif depth >= 1:
                chars.append(raw[k] if k < len(raw) else c)
        if depth >= 1:
            chars.append("\n")
        ln += 1
        col = 0
    return None


def split_top_level(arg_text):
    """Split raw arg text on top-level commas (masking a copy to find
    them; offsets preserved so raw segments are exact)."""
    masked = blank_strings_comments(arg_text)
    segs, depth, cur = [], 0, 0
    for i, c in enumerate(masked):
        if c in "( [":
            depth += 1
        elif c in ") ]}":
            depth = max(depth - 1, 0)
        elif c == "," and depth == 0:
            segs.append(arg_text[cur:i])
            cur = i + 1
    segs.append(arg_text[cur:])
    return segs


def fn_bound_vars(stripped_lines):
    """Identifiers bound from MAY markers in one function body
    (comment-stripped lines, strings kept), transitively over let/for
    bindings and assignment. Over-approximates (safe: MAY verdicts and
    unknown verdicts alike need rows; only the evidence differs)."""
    bound = set()
    stmts = []
    buf: list[str] = []
    for line in stripped_lines:
        buf.append(line)
        if ";" in line or len(buf) >= 8:
            stmts.append(" ".join(buf))
            buf = []
    if buf:
        stmts.append(" ".join(buf))
    for _ in range(6):
        grown = False
        for stmt in stmts:
            names = re.findall(r"\blet\s+(?:mut\s+)?([A-Za-z_]\w*)", stmt)
            names += re.findall(r"\bfor\s+([A-Za-z_]\w*)\s+in\b", stmt)
            names += re.findall(r"([A-Za-z_]\w*)\s*=(?!=|>)", stmt)
            if not names:
                continue
            marked = (
                any(t in stmt for t in MAY_TOKENS)
                or any(re.search(r"\b" + re.escape(b) + r"\b", stmt) for b in bound)
            )
            if marked:
                for nm in names:
                    if nm not in bound:
                        bound.add(nm)
                        grown = True
        if not grown:
            break
    return bound


# A parameter declaration selecting the read target: path-ish names or
# types (wrappers), or the held receiver itself (checked separately).
FLOW_PATHLIKE = re.compile(
    r"Path|path|String|str|OsStr|CStr|name|file|File|dir|Dir|root|Root|Fd|fd")


def fn_params(sig, name):
    """Parameter declarations of `fn name` in a signature fragment:
    name -> `name: type` text (`self` included)."""
    mfn = re.search(r"fn\s+" + re.escape(name) + r"\s*(?:<[^;{}]*>)?\s*\(", sig)
    if not mfn:
        return {}
    depth = 0
    params: dict[str, str] = {}
    cur: list[str] = []

    def flush(text):
        m2 = re.match(r"\s*(?:mut\s+)?([A-Za-z_]\w*)\s*:(.*)$", text, re.S)
        if m2:
            params[m2.group(1)] = m2.group(2)
        if re.match(r"[\s&]*(?:mut\s+)?self\b", text):
            params["self"] = "self"

    for ch in sig[mfn.end() - 1:]:
        if ch == "(":
            depth += 1
            continue
        if ch == ")":
            depth -= 1
            if depth <= 0:
                break
            continue
        if depth == 1 and ch == ",":
            flush("".join(cur))
            cur = []
        elif depth >= 1:
            cur.append(ch)
    flush("".join(cur))
    return params


def seeded_bound(stripped_lines, seeds):
    """Fixpoint: seeds plus identifiers assigned from them (let/assign)."""
    bound = set(seeds)
    stmts = []
    buf: list[str] = []
    for line in stripped_lines:
        buf.append(line)
        if ";" in line or len(buf) >= 8:
            stmts.append(" ".join(buf))
            buf = []
    if buf:
        stmts.append(" ".join(buf))
    for _ in range(6):
        grown = False
        for stmt in stmts:
            names = re.findall(r"\blet\s+(?:mut\s+)?([A-Za-z_]\w*)", stmt)
            names += re.findall(r"([A-Za-z_]\w*)\s*=(?!=|>)", stmt)
            if names and any(
                re.search(r"\b" + re.escape(b) + r"\b", stmt) for b in bound
            ):
                for nm in names:
                    if nm not in bound:
                        bound.add(nm)
                        grown = True
        if not grown:
            break
    return bound


def flows_into_calls(fm, start0, end1, bound, patterns, skip_pos=None):
    """Bound identifiers reaching call arguments (or the `recv.` of a
    `recv.name(args)` delegation call) for matches of `patterns`
    (compiled, optional group 1 = receiver) on masked span lines.
    `skip_pos` (lno0, paren idx) excludes the signature's own paren so
    a fn named like a target never matches its definition."""
    found = set()
    for lno0 in range(start0, end1):
        ml = fm.masked_lines[lno0]
        for rx in patterns:
            for m in rx.finditer(ml):
                if skip_pos is not None and (lno0, m.end() - 1) == skip_pos:
                    continue
                got = balanced_call_args(fm.masked_lines, fm.lines, lno0, m.end() - 1)
                args = strip_comments_keep_strings(got[0]) if got else ""
                recv = ""
                if rx.groups >= 1:
                    try:
                        recv = m.group(1) or ""
                    except IndexError:
                        recv = ""
                    # A dotted receiver (`self.permit.x()`) projects a
                    # different object, not the bound reader itself.
                    if "." in recv:
                        recv = ""
                code = blank_strings_comments(recv + " " + args)
                for pm in bound:
                    if re.search(r"\b" + re.escape(pm) + r"\b", code):
                        found.add(pm)
    return found


BARE_LITERAL = re.compile(r'\s*(?:[cb]|r#*)?"[^"\n]*"(?:#*)?\s*')


def _one_call_evidence(fm, lno1, open_idx, role, bound):
    got = balanced_call_args(fm.masked_lines, fm.lines, lno1 - 1, open_idx)
    if got is None:
        return "unknown"
    text = strip_comments_keep_strings(got[0])
    if role == "path0":
        segs = split_top_level(text)
        text = segs[0] if segs else text
    if "proc_root" in text:
        return "proc_root"
    if "/proc" in text:
        return "literal"
    if "PROC_" in text:
        return "const"
    if BARE_LITERAL.fullmatch(text):
        return "CLEAN"
    code = blank_strings_comments(text)
    if any(re.search(r"\b" + re.escape(b) + r"\b", code) for b in bound):
        return "bound"
    return "unknown"


def api_evidence(masked_line, fm, lno1, tag, role, bound):
    """Evidence for one line's API-call match(es). Returns the evidence
    string or "CLEAN" (every match a bare marker-less literal: no
    record). Unparseable and unmarked calls are `unknown` (fail-closed:
    they need rows). Several same-tag matches on one line share one
    record with the strongest non-CLEAN evidence (the row notes cover
    each call)."""
    if role == "held":
        return "wrapper"
    pat = dict(API_PATTERNS).get(tag)
    if pat is None:
        for wname, (wtag, _wrole) in WRAPPERS.items():
            if wtag == tag:
                pat = r"\b" + re.escape(wname) + r"\s*\("
                break
    if pat is None:
        return "unknown"
    evs = [
        _one_call_evidence(fm, lno1, m.end() - 1, role, bound)
        for m in re.finditer(pat, masked_line)
    ]
    if not evs:
        return "unknown"
    for ev in ("proc_root", "literal", "const", "bound", "unknown"):
        if ev in evs:
            return ev
    return "CLEAN"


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


def find_test(root, test):
    """Locate differential test `test`: (file, attached attrs, body).
    Attrs are the #[...] lines directly above the fn (doc comments and
    blanks skipped); the body ends at the next fn/attr or +8000 chars."""
    base = os.path.join(root, LANE_DIR, "tests")
    try:
        names = sorted(
            n for n in os.listdir(base)
            if n.startswith("differential_") and n.endswith(".rs")
        )
    except OSError:
        return None
    for name in names:
        try:
            text = open(os.path.join(base, name), encoding="utf-8", errors="replace").read()
        except OSError:
            continue
        m = re.search(r"fn\s+" + re.escape(test) + r"\s*\(", text)
        if not m:
            continue
        before = text[: m.start()].split("\n")
        attrs = []
        for ln in reversed(before[:-1]):
            s = ln.strip()
            if not s or s.startswith("///") or s.startswith("//!"):
                continue
            if s.startswith("#["):
                attrs.append(s)
                continue
            break
        rest = text[m.start():]
        nxt = re.search(r"\n(?:pub\s+)?fn\s+[A-Za-z_]", rest[1:])
        nxta = re.search(r"\n#\[", rest[1:])
        end = len(rest)
        if nxt:
            end = min(end, nxt.start() + 1)
        if nxta:
            end = min(end, nxta.start() + 1)
        return {"file": name, "attrs": attrs, "body": rest[: min(end, 8000)]}
    return None


def split_cells(line):
    """Split a markdown table row on unescaped pipes."""
    return [c.strip() for c in re.split(r"(?<!\\)\|", line.strip().strip("|"))]


def main():
    emit_only = "--emit-records" in sys.argv[1:]
    args = [a for a in sys.argv[1:] if a != "--emit-records"]
    root = args[0] if args else subprocess.run(
        ["git", "rev-parse", "--show-toplevel"], capture_output=True, text=True, check=True
    ).stdout.strip()
    failures = []

    def fail(msg):
        failures.append(msg)

    # --- grep universe ------------------------------------------------------
    def run_grep(patterns):
        # Plain groups: valid in both ERE (grep) and Python re.
        # `(?:...)` is NOT valid ERE and silently degrades matching.
        combined = "|".join(f"({e[1]})" for e in patterns)
        out = subprocess.run(
            ["grep", "-rn", "-E", combined, "--include=*.rs",
             "--exclude-dir=shared", "src", "crates", "tests"],
            cwd=root, capture_output=True, text=True,
        )
        hits = []
        for mline in out.stdout.splitlines():
            parts = mline.split(":", 2)
            if len(parts) < 3:
                continue
            hits.append((parts[0], int(parts[1]), parts[2]))
        return hits

    # Wrapper call patterns (same ERE-safe shape as API_PATTERNS).
    WRAPPER_PATTERNS = [
        (tag, r"\b" + name + r"\s*\(") for name, (tag, _role) in WRAPPERS.items()
    ]
    API_ALL = list(API_PATTERNS) + WRAPPER_PATTERNS

    def run_api_grep():
        combined = "|".join(f"({e[1]})" for e in API_ALL)
        hits = []
        for argv in (
            ["grep", "-rn", "-E", combined, "--include=*.rs",
             "--exclude-dir=shared", "src", "crates"],
            ["grep", "-rn", "-E", combined, "--include=*.rs",
             f"{LANE_DIR}/src"],
        ):
            out = subprocess.run(argv, cwd=root, capture_output=True, text=True)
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

    # --- hit universe: one record per (line, match) --------------------------
    # record = (path, line, symbol, kind); kind is exact:<label> or
    # call:<api>:<evidence>.
    stripped_cache: dict[str, list] = {}

    def stripped_lines(path):
        if path not in stripped_cache:
            stripped_cache[path] = strip_comments_keep_strings(
                model(path).text).split("\n")
        return stripped_cache[path]

    bound_cache: dict = {}

    def fn_bound(path, lno):
        fm = model(path)
        best = None
        for _name, start, end in fm.fn_spans:
            if start <= lno <= end and (best is None or start >= best[0]):
                best = (start, end)
        if best is None:
            return frozenset()
        key = (path, best[0], best[1])
        if key not in bound_cache:
            sl = stripped_lines(path)
            bound_cache[key] = frozenset(
                fn_bound_vars(sl[best[0] - 1: best[1]]))
        return bound_cache[key]

    records = set()
    for path, lno, text in run_grep(EXACT_PATTERNS):
        labels = attribute(EXACT_PATTERNS, path, text)
        if not labels:
            continue
        # Re-export lines are real dependency edges despite being `use`.
        if is_noise(path, lno, text) and "maps-reexport" not in labels:
            continue
        if model(path).is_test_line(lno):
            continue
        sym = model(path).enclosing_symbol(lno)
        guard = stripped_lines(path)[lno - 1]
        for label in labels:
            pat = next(e[1] for e in EXACT_PATTERNS if e[0] == label)
            # A match living entirely inside a comment is not a mention.
            if not re.search(pat, guard):
                continue
            records.add((path, lno, sym, f"exact:{label}"))
    api_role = {tag: "call" for tag, _ in API_PATTERNS}
    WRAPPER_TAGS = {}
    for _name, (_tag, _role) in WRAPPERS.items():
        api_role[_tag] = _role
        WRAPPER_TAGS[_tag] = _name
    api_hit_files = set()
    for path, lno, text in run_api_grep():
        api_hit_files.add(path)
        if is_noise(path, lno, text):
            continue
        if model(path).is_test_line(lno):
            continue
        fm = model(path)
        masked = fm.masked_lines[lno - 1] if lno - 1 < len(fm.masked_lines) else ""
        tags = [
            tag for tag, pat in API_ALL
            if re.search(pat, masked)
        ]
        if not tags:
            continue  # grep hit inside a string/comment, not a call
        sym = fm.enclosing_symbol(lno)
        bound = fn_bound(path, lno)
        for tag in tags:
            # A wrapper's own `fn NAME` line is a definition, not a call.
            if tag in WRAPPER_TAGS:
                wname = WRAPPER_TAGS[tag]
                if re.search(r"fn\s+" + re.escape(wname) + r"\b", text):
                    continue
            ev = api_evidence(masked, fm, lno, tag, api_role[tag], bound)
            if ev == "CLEAN":
                continue
            records.add((path, lno, sym, f"{tag}:{ev}"))
    print(f"records: {len(records)} hit records", file=sys.stderr)

    if emit_only:
        for p, lno, sym, kind in sorted(records):
            print(f"{p}\t{lno}\t{sym}\t{kind}")
        print(f"# {len(records)} records", file=sys.stderr)
        return 0

    # --- 0. base SHA + hygiene -------------------------------------------
    callers_path = os.path.join(root, CALLERS)
    try:
        callers_text = open(callers_path).read()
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
            ft = find_test(root, t)
            if ft is None:
                fail(f"CALLERS.md:{rowno}: test `{t}` not found in differential_*.rs")
                continue
            if not any(a == "#[test]" for a in ft["attrs"]):
                fail(f"CALLERS.md:{rowno}: test `{t}` ({ft['file']}) lacks #[test]")
            if any(a.startswith("#[ignore") for a in ft["attrs"]):
                fail(f"CALLERS.md:{rowno}: test `{t}` ({ft['file']}) is ignored")
            if o not in ft["body"]:
                fail(f"CALLERS.md:{rowno}: test `{t}` body does not reference `{o}`")
            if n not in ft["body"]:
                fail(f"CALLERS.md:{rowno}: test `{t}` body does not reference `{n}`")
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

    # --- 6. wrapper staleness guards ------------------------------------------
    # 6a: every tabled wrapper resolves to a prod definition whose body
    # reads (path0 roles must contain a read call; held roles read via
    # held fds, possibly through delegation).
    api_any = re.compile("|".join(f"(?:{e[1]})" for e in API_ALL))
    for wname, (_wtag, _wrole) in WRAPPERS.items():
        defs = []
        out = subprocess.run(
            ["grep", "-rn", "-E", rf"fn\s+{_name}\b", "--include=*.rs",
             "--exclude-dir=shared", "src", "crates"],
            cwd=root, capture_output=True, text=True,
        )
        for mline in out.stdout.splitlines():
            parts = mline.split(":", 2)
            if len(parts) < 3:
                continue
            dp, dl = parts[0], int(parts[1])
            if not model(dp).is_test_line(dl):
                defs.append((dp, dl))
        # Table members defined in the lane itself (none today) resolve
        # under LANE_DIR instead.
        out = subprocess.run(
            ["grep", "-rn", "-E", rf"fn\s+{wname}\b", "--include=*.rs",
             f"{LANE_DIR}/src"],
            cwd=root, capture_output=True, text=True,
        )
        for mline in out.stdout.splitlines():
            parts = mline.split(":", 2)
            if len(parts) < 3:
                continue
            dp, dl = parts[0], int(parts[1])
            if not model(dp).is_test_line(dl):
                defs.append((dp, dl))
        if not defs:
            fail(f"wrapper `{wname}` has no prod definition (stale table?)")
            continue
        if _wrole != "path0":
            continue
        for dp, dl in defs:
            fm = model(dp)
            span = None
            for _n, s, e in fm.fn_spans:
                if s <= dl <= e and (span is None or s >= span[0]):
                    span = (s, e)
            body = "\n".join(fm.masked_lines[span[0] - 1: span[1]]) if span else ""
            if not api_any.search(body):
                fail(f"wrapper `{wname}` body at {dp}:{dl} has no read call (stale table?)")
    # 6b: wrapper-candidate survey. Pass 1 flags prod fns whose
    # parameter (transitively) reaches a read call's arguments.
    # Pass 2 flags delegators: params reaching calls of tabled,
    # ported, or held (self-flow) readers, args or receiver.
    # Candidates are tabled (WRAPPERS) or pinned (UNTABLED_READERS).
    def fn_flow(fpath, fm, fname, start, end, patterns):
        sig = "\n".join(fm.masked_lines[start - 1: min(start + 29, end)])
        mfn = re.search(r"fn\s+" + re.escape(fname) + r"\s*(?:<[^;{}]*>)?\s*\(", sig)
        if not mfn:
            return None
        # Bodyless iff `;` precedes `{` after the parameter list closes.
        depth = 0
        close = None
        for i in range(mfn.end() - 1, len(sig)):
            if sig[i] == "(":
                depth += 1
            elif sig[i] == ")":
                depth -= 1
                if depth == 0:
                    close = i
                    break
        if close is None:
            return None
        tail = sig[close + 1:]
        semi = tail.find(";")
        brace = tail.find("{")
        if semi != -1 and (brace == -1 or semi < brace):
            return None  # bodyless declaration (trait/extern decl)
        cut = len(sig)
        if brace != -1:
            cut = close + 1 + brace
        prm = fn_params(sig[:cut], fname)
        if not prm:
            return None
        # Absolute position of the signature's own paren (never a call).
        pre = sig[: mfn.end() - 1]
        skip_pos = (start - 1 + pre.count("\n"),
                    len(pre.rsplit("\n", 1)[-1]))
        sl = stripped_lines(fpath)
        bound = seeded_bound(sl[start - 1: end], set(prm))
        flows = flows_into_calls(fm, start - 1, end, bound, patterns, skip_pos)
        return prm, flows

    def is_candidate(flow):
        if flow is None:
            return False
        prm, flows = flow
        return any(
            x == "self" or FLOW_PATHLIKE.search(x + " " + prm.get(x, ""))
            for x in flows
        )

    api_rx = [re.compile(e[1]) for e in API_ALL]
    flag1, self_flow_names = set(), set()
    for fpath in sorted(api_hit_files):
        if fpath.startswith(LANE_DIR + "/"):
            continue
        fm = model(fpath)
        for _n, s, e in fm.fn_spans:
            if fm.is_test_line(s):
                continue
            seg = "\n".join(fm.masked_lines[s - 1: e])
            if not api_any.search(seg):
                continue
            flow = fn_flow(fpath, fm, _n, s, e, api_rx)
            if is_candidate(flow):
                flag1.add((fpath, _n))
                if "self" in flow[1]:
                    self_flow_names.add(_n)
    ported_names = {
        e[0] for e in EXACT_PATTERNS
        if re.fullmatch(r"[a-z_][a-z0-9_]*", e[0])
    }
    targets2 = sorted(set(WRAPPERS) | ported_names | self_flow_names)
    deleg_rx = [
        re.compile(r"(?:([A-Za-z_][\w.]*)\.\s*)?\b" + re.escape(t) + r"\s*\(")
        for t in targets2
    ]
    # Delegators may live in files without direct API matches.
    deleg_files = set()
    out = subprocess.run(
        ["grep", "-rln", "-E",
         "|".join(rf"(\b{t}\s*\()" for t in targets2),
         "--include=*.rs", "--exclude-dir=shared", "src", "crates"],
        cwd=root, capture_output=True, text=True,
    )
    for ln in out.stdout.splitlines():
        if ln and not ln.startswith(LANE_DIR + "/"):
            deleg_files.add(ln)
    flag2 = set()
    for fpath in sorted(deleg_files):
        fm = model(fpath)
        for _n, s, e in fm.fn_spans:
            if fm.is_test_line(s) or (fpath, _n) in flag1:
                continue
            seg = "\n".join(fm.masked_lines[s - 1: e])
            if not any(rx.search(seg) for rx in deleg_rx):
                continue
            if is_candidate(fn_flow(fpath, fm, _n, s, e, deleg_rx)):
                flag2.add((fpath, _n))
    readers = flag1 | flag2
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
    print(f"wrapper-guard: pass1={len(flag1)} pass2={len(flag2)} "
          f"unpinned={len(new_readers)} stale={len(gone_pins)}", file=sys.stderr)
    for p, n in new_readers:
        fail(f"unpinned reader fn {p}::{n} (table it in WRAPPERS or pin in UNTABLED_READERS)")
    for p, n in gone_pins:
        fail(f"stale UNTABLED_READERS pin {p}::{n} (fn no longer reads?)")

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
