<!-- SPDX-License-Identifier: GPL-3.0-or-later -->
<!-- SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com> -->
# Caller inventory for `scopekit-procfs`

Base: `656260c35` (post-M1 tree). Line numbers are at that revision.
## Method

Line-exact machine-checked inventory. `scripts/check-callers.py` (run
by `tests/callers_closure.rs`) enumerates two record kinds in
non-test code under `src/` and `crates/`, one record per
`(path, line, enclosing-symbol, kind)`:
`exact:<label>` (replaced symbols and ported shapes/idioms; in-tree
only; exact spellings of ported names are still text by design) and
`call:<api>:<evidence>` (filesystem calls resolved by path via
the syn extractor `crates/devtools/call-extract`, never by spelling:
resolved `std::fs::{read, read_to_string, read_dir, read_link,
metadata, symlink_metadata, canonicalize}`, `File::open`,
`OpenOptions::open` (plus any `.open(` receiver), every resolved
`libc::*`/`nix::*` call (no exemptions: each rows SERVED/IN when
the crate owns it, STAYS/OUT with a reviewed reason otherwise;
raw `libc::syscall` dispatches on its `SYS_*` argv0, anything
unlisted is an `unlisted` red naming the site),
`Path::canonicalize`/`symlink_metadata`/`exists`/`try_exists`/
`is_file`/`is_dir`/`read_link`/`read_dir` (receiver selects; the
probe finals over-approximate `FileType`/`Metadata` pure predicates
by design, rowed with honest no-I/O reasons), and the project
WRAPPERS table below — whatever the path argument looks like).
Resolved non-API paths are proven non-members; unproven tabled-name
calls row fail-closed (`call:unresolved`, `call:ambiguous`,
`call:opaque`, `call:libc-unknown`). Sections 1–8
hold the exact rows, section 9 the call rows; the checker asserts
set equality both ways on the full tuple, so a second read on a new
line in an already-inventoried function fails without its own row.
There is no substring battery and no function-granular shortcut.

Argument classification per call: `proc_root` (operand mentions
`proc_root`), `literal` (a `/proc` string), `const` (a `PROC_*`
ident), `bound` (an operand identifier bound from those in the same
function, transitively over the extractor's `let` facts), `wrapper`
(held role), else `unknown`. A single bare string-literal arg
without markers is the only CLEAN verdict (no record); defs are
never calls. The evidence is part of the kind, so verdict drift
fails loudly as a missing record plus an extra row. This crate's own
tests are excluded; its prod `src/` is enumerated API-only (SELF
rows: the port's own reads, not replaced symbols).

Row grammar (strict, 7 cells):
`| \`path:line\` | \`symbol\` | \`kind\` | target-or-owner | test-or-dash | IN-or-OUT | notes |`.
The checker recomputes the enclosing symbol and requires equality.
IN rows name a backticked crate item (`mod::Item[::Assoc]`,
verified against the crate sources, test-only items excluded); OUT
rows name a bare owner (`product`, `mem`, `ebpf`, `identity`,
`hostenv`, `heldfile`, `cgroup`, `uprobe-multi`, `elf`) with a
non-empty reason. Test/product attribution comes from the
extractor's JSON alone (`test_context` per record, `test_spans` per
file); test files are scoped by path. Test files and
`#[cfg(test)]` spans are covered by TEST blanket globs
(whole-file) with an inline-span exemption and reported counts;
TEST site rows are rejected. The worktree outside the lane must be
clean (base-pinned line numbers); the script greps the worktree,
never git history.

Dispositions: **IN** — the site switches to the named crate item:
ported defs and lines inside ported functions (which move with the
port), inline idioms with identical logic (strips, frames),
consolidated machinery with the absorbing item named, same-shape
call sites (SERVED), and restructured mappings (SHAPE: renamed
functions, split read+parse, dissolved dispatch, pid-based→
reader-based). IN tolerates the ruled D1–D7 deltas. **OUT** — stays
outside the crate, with the owning lane and a reason: staying
product code (drivers, verdicts, validation, seams, knob reads,
probe/diagnostic policy, test-support, wrapper bodies and their
uniformly-staying call sites), or another lane (`mem`, BTF/ebpf,
identity, hostenv, heldfile, cgroup, uprobe-multi, elf).

Target correctness is machine-checked, not merely real. An IN row
whose target is a replacement parser (a TABLE new-symbol) must cite
`` `test:old:new` ``; the checker verifies the differential test
exists, is `#[test]`, is not ignored, the pair is in TABLE, both
symbols occur in the test body, `new` matches the target, and `old`
is allowed for the kind (KIND_TEST, with line/symbol conditions)
or the site (SITE_TEST: reads whose inline/custom parse has no
exact row). All other IN rows must satisfy the R3 allowlist
(per-kind targets with line/symbol conditions, `DEFNAME` items, and
port-inherit for reads inside ported functions) and carry `-`.
Ported exact kinds cannot be OUT (MUST_SWITCH); lane-src reads map
to their own item (SELF_ROWS). A wrong real target fails because
no differential test proves that pair.

Project wrappers (path-taking readers whose call sites each need a
row; found by grepping their definitions and reading each body):
`read_proc_file`, `metered_find_line`, `metered_task`,
`read_bounded_value`, `open_regular_errno`, `open_regular`,
`open_object_errno`, `open_object`, `open_manifest_locator`,
`private_file`, `private_log`, `open_probe`,
`open_proc_exe_link`, `open_mount_for_mark`,
`open_file_for_mark`, `open_host_regular`,
`pin_rooted_regular_detailed`, `map_files_entry_identity`,
`canonical_spelling`, `open_fd_count_in` (classify argv0);
`text_at`, `task_at`, `stat_at`, `read_retained`,
`open_pinned_regular`, `open_task_dir` (held: the name/id selects
the entry). Tabled iff the call-site arguments select the read
target; fixed-target readers need no site rows (their inner reads
are rowed). The §6b survey flags every function whose parameter
reaches a read call's arguments, directly or by delegation to a
tabled/ported/held reader; each candidate is tabled above or pinned
in UNTABLED_READERS with a reviewed category, and the guard fails
on any new candidate or stale pin, so the table stays complete.

Scope rules: a read whose text feeds a labeled parse stays OUT with
a pointer to the exact row (the parse carries the linkage); only
reads feeding an unlabeled inline/custom parse that switches map
to the parser (SITE_TEST). Pure verdicts over already-parsed data
with no direct `/proc` contact get no row; unqualifiable method
calls (`.resolve`) and private-parse internals without tracked
idioms (match arms, inline splits) are covered transitively via
their tracked boundary (def/call/read rows); enum-variant uses are
tracked only for the read protocol enums (`NativeOp`, `LinkRead`,
`MountinfoStep`, `MountinfoBound`) — matches on data enums are
downstream consumers; `crates/ebpf` and `crates/ebpf-common` have
no `/proc` use. Pid-domain readers (`/proc/{pid}` fixed entries)
stay untabled: their inner reads are rowed and their call sites
pass only pids (uniformly staying).

Deliberate behaviour deltas (all else is bit-parity, pinned by the
differential tests in `tests/`):

| ID | What | Ruling |
|----|------|--------|
| D1 | `stat::parse_stat` frames on bytes, so a non-UTF-8 comm still yields the fields past it; the in-tree `read_stat_bytes` fails the whole line. | The section-2 defect the `/proc` lane fixes (design §14 behaviour-delta row). UTF-8 input is identical. |
| D2 | `fdinfo::fdinfo_mnt_id` requires the strict `mnt_id:\t` shape (2 of 4 sites); the fanotify and view_filesystem readers trim after `mnt_id:`. | Kernel text is always `mnt_id:\t<N>`, so live reads agree; strict is fail-closed. |
| D3 | `cgroup::read_cgroup_text` is bounded (64 KiB, the `app_hint` shape); the `caller_registry` reader is unbounded. | Real files are a few lines; the bounded shape is strictly safer. |
| D4 | `mountinfo::MountinfoStep::Stopped` carries `MountStopReason(&'static str)` instead of `String`. | All producers hand `&'static str`; the text is identical, the type is. |
| D5 | `maps::executable_keys` returns `ObjectKey` (device + inode); in-tree `executable_file_keys` returns `MappingFileKey` with `mount_id: 0`. | Same device/inode; the mount-unknown marker moves to the identity lane. |
| D6 | `fdinfo::fdinfo_pid` and `fdinfo::fdinfo_pid_signed` share first-line trim; the first refuses negatives, the signed census preserves the existing `-1` sentinel. | The separately pinned workload count keeps its first parsing whitespace token. Its differences from trim are on non-kernel text (trailing garbage or repeated lines). |
| D7 | the port's `read_limited_text` caps with `limit.saturating_add(1)` where in-tree `read_relative` uses `limit + 1`. | Identical results except `limit = u64::MAX`, where in-tree arithmetic wraps (release) or panics (debug) and the port reads the whole stream. |

Findings (in-tree latent bugs, preserved bit-for-bit and pinned by tests;
the switch-over lane rules on each):

| ID | What |
|----|------|
| F1 | `mount_super_options` (`src/discovery/identity/file_proofs_mounts.rs:69`, ported to `mountinfo.rs`): `(after.len() == 3).then_some(after[2])` indexes eagerly, so a mount-id-matching row with fewer than 3 post-separator fields panics instead of failing the row closed. Kernel tables always carry 3. Likely fix: `then` instead of `then_some`. |
| F2 | `unescape_mountinfo` (`src/fanotify.rs:702`, ported to `mountinfo::unescape_octal`): the octal value accumulates in `u8`, so any triplet at/above `\400` (e.g. `\777`) overflows — a debug-build panic, release wraparound. The kernel only emits `\040 \011 \012 \134`. |

## 1. `stat` readers and field parsers

| Site | Symbol | Kind | Target-or-owner | Test-or-dash | IN-or-OUT | Notes |
|------|--------|------|---------------|------------|---------|-------|

| `src/attach/detailed_identity/sample_sources.rs:53` | `drain_birth` | `exact:stat-frame` | `stat::parse_stat` | `str_parsers_match_the_oracle_on_corpus_and_generated:oracle::task_triple:procfs::parse_stat` | IN | stat-frame \| stat::parse_stat (framing) |
| `src/attach/inventory/capture.rs:1941` | `read_leader_stat` | `exact:stat-frame` | `stat::parse_stat` | `str_parsers_match_the_oracle_on_corpus_and_generated:oracle::task_triple:procfs::parse_stat` | IN | stat-frame \| stat::parse_stat (framing) |
| `src/attach/inventory/capture.rs:1985` | `poll_custody_with` | `exact:PF_EXITING` | `stat::PF_EXITING` | - | IN | PF_EXITING \| stat::PF_EXITING |
| `src/attach/inventory/capture.rs:2019` | `<top>` | `exact:PF_EXITING` | `stat::PF_EXITING` | - | IN | PF_EXITING \| stat::PF_EXITING |
| `src/discovery/engine.rs:4206` | `kernel_thread_exclusions_with` | `exact:stat_flags_from_stat_text` | `stat::stat_flags_from_stat_text` | `str_parsers_match_the_oracle_on_corpus_and_generated:oracle::stat_flags_from_stat_text:procfs::stat_flags_from_stat_text` | IN | stat_flags_from_stat_text \| stat::stat_flags_from_stat_text |
| `src/discovery/engine.rs:4207` | `kernel_thread_exclusions_with` | `exact:PF_KTHREAD` | `stat::PF_KTHREAD` | - | IN | PF_KTHREAD \| stat::PF_KTHREAD |
| `src/discovery/engine.rs:4240` | `pid_is_user_process` | `exact:stat_flags_from_stat_text` | `stat::stat_flags_from_stat_text` | `str_parsers_match_the_oracle_on_corpus_and_generated:oracle::stat_flags_from_stat_text:procfs::stat_flags_from_stat_text` | IN | stat_flags_from_stat_text \| stat::stat_flags_from_stat_text |
| `src/discovery/engine.rs:4241` | `pid_is_user_process` | `exact:PF_KTHREAD` | `stat::PF_KTHREAD` | - | IN | PF_KTHREAD \| stat::PF_KTHREAD |
| `src/discovery/engine.rs:4277` | `newcomer_arrival_possible` | `exact:stat-frame` | `stat::parse_stat` | `str_parsers_match_the_oracle_on_corpus_and_generated:oracle::task_triple:procfs::parse_stat` | IN | zombie-vs-live-leader rule |
| `src/discovery/engine.rs:4283` | `newcomer_arrival_possible` | `exact:stat_state_is_dead` | `stat::stat_state_is_dead` | `str_parsers_match_the_oracle_on_corpus_and_generated:oracle::stat_state_is_dead:procfs::stat_state_is_dead` | IN | stat_state_is_dead \| stat::stat_state_is_dead |
| `src/discovery/engine/selection.rs:63` | `cached_user_process_pids` | `exact:stat_flags_from_stat_text` | `stat::stat_flags_from_stat_text` | `str_parsers_match_the_oracle_on_corpus_and_generated:oracle::stat_flags_from_stat_text:procfs::stat_flags_from_stat_text` | IN | stat_flags_from_stat_text \| stat::stat_flags_from_stat_text |
| `src/discovery/engine/selection.rs:64` | `cached_user_process_pids` | `exact:PF_KTHREAD` | `stat::PF_KTHREAD` | - | IN | PF_KTHREAD \| stat::PF_KTHREAD |
| `src/discovery/engine/views.rs:3083` | `pid_is_kernel_thread` | `exact:stat_flags_from_stat_text` | `stat::stat_flags_from_stat_text` | `str_parsers_match_the_oracle_on_corpus_and_generated:oracle::stat_flags_from_stat_text:procfs::stat_flags_from_stat_text` | IN | stat_flags_from_stat_text \| stat::stat_flags_from_stat_text |
| `src/discovery/engine/views.rs:3084` | `pid_is_kernel_thread` | `exact:PF_KTHREAD` | `stat::PF_KTHREAD` | - | IN | PF_KTHREAD \| stat::PF_KTHREAD |
| `src/discovery/pause.rs:3393` | `read_task_states` | `exact:parse_task_state` | `stat::parse_task_state` | `byte_framers_match_the_oracle_including_non_utf8:oracle::parse_task_state:procfs::parse_task_state` | IN | parse_task_state \| stat::parse_task_state |
| `src/discovery/pause.rs:3403` | `parse_task_state` | `exact:parse_task_state` | `stat::parse_task_state` | `byte_framers_match_the_oracle_including_non_utf8:oracle::parse_task_state:procfs::parse_task_state` | IN | byte-framed state (`close+1 == ' '`) |
| `src/discovery/pause.rs:3404` | `parse_task_state` | `exact:stat-frame` | `stat::parse_task_state` | `byte_framers_match_the_oracle_including_non_utf8:oracle::parse_task_state:procfs::parse_task_state` | IN | byte-framer rposition idiom (state) |
| `src/discovery/pause.rs:3431` | `read_task_samples` | `exact:parse_task_state` | `stat::parse_task_state` | `byte_framers_match_the_oracle_including_non_utf8:oracle::parse_task_state:procfs::parse_task_state` | IN | parse_task_state \| stat::parse_task_state |
| `src/discovery/pause.rs:3432` | `read_task_samples` | `exact:parse_task_start` | `stat::parse_task_start` | `byte_framers_match_the_oracle_including_non_utf8:oracle::parse_task_start:procfs::parse_task_start` | IN | parse_task_start \| stat::parse_task_start |
| `src/discovery/pause.rs:3525` | `parse_task_start` | `exact:parse_task_start` | `stat::parse_task_start` | `byte_framers_match_the_oracle_including_non_utf8:oracle::parse_task_start:procfs::parse_task_start` | IN | byte-framed field 22 |
| `src/discovery/pause.rs:3526` | `parse_task_start` | `exact:stat-frame` | `stat::parse_task_start` | `byte_framers_match_the_oracle_including_non_utf8:oracle::parse_task_start:procfs::parse_task_start` | IN | byte-framer rposition idiom (start) |
| `src/discovery/retained_member.rs:590` | `parse_stat` | `exact:parse_stat` | `stat::parse_stat` | `str_parsers_match_the_oracle_on_corpus_and_generated:oracle::task_triple:procfs::parse_stat` | IN | parse_stat \| stat::parse_stat (byte-oriented StatFields; reshaped) |
| `src/discovery/retained_member.rs:591` | `parse_stat` | `exact:stat-frame` | `stat::parse_stat` | `str_parsers_match_the_oracle_on_corpus_and_generated:oracle::task_triple:procfs::parse_stat` | IN | byte framing; exact logic in parse_stat |
| `src/discovery/retained_member.rs:601` | `read_task_stat` | `exact:parse_stat` | `stat::parse_stat` | `str_parsers_match_the_oracle_on_corpus_and_generated:oracle::task_triple:procfs::parse_stat` | IN | parse_stat \| stat::parse_stat (byte-oriented StatFields; reshaped) |
| `src/discovery/retained_member.rs:610` | `read_relative_stat` | `exact:parse_stat` | `stat::parse_stat` | `str_parsers_match_the_oracle_on_corpus_and_generated:oracle::task_triple:procfs::parse_stat` | IN | parse_stat \| stat::parse_stat (byte-oriented StatFields; reshaped) |
| `src/discovery/scan/acquire/empty_maps.rs:38` | `classify_empty_maps_snapshot` | `exact:stat_flags_from_stat_text` | `stat::stat_flags_from_stat_text` | `str_parsers_match_the_oracle_on_corpus_and_generated:oracle::stat_flags_from_stat_text:procfs::stat_flags_from_stat_text` | IN | stat_flags_from_stat_text \| stat::stat_flags_from_stat_text |
| `src/discovery/scan/acquire/empty_maps.rs:45` | `classify_empty_maps_snapshot` | `exact:start_time_from_stat` | `stat::start_time_from_stat` | `str_parsers_match_the_oracle_on_corpus_and_generated:oracle::start_time_from_stat:procfs::start_time_from_stat` | IN | start_time_from_stat \| stat::start_time_from_stat |
| `src/discovery/scan/acquire/empty_maps.rs:50` | `classify_empty_maps_snapshot` | `exact:PF_KTHREAD` | `stat::PF_KTHREAD` | - | IN | PF_KTHREAD \| stat::PF_KTHREAD |
| `src/process.rs:1379` | `metered_start_time` | `exact:start_time_from_stat` | `stat::start_time_from_stat` | `str_parsers_match_the_oracle_on_corpus_and_generated:oracle::start_time_from_stat:procfs::start_time_from_stat` | IN | start_time_from_stat \| stat::start_time_from_stat (part of the port) |
| `src/process.rs:1604` | `open_proc_dir` | `exact:read_stat_bytes` | `stat::read_stat_bytes` | - | IN | read_stat_bytes \| inside SHAPE ProcPin::open_proc_dir (rewritten as ProcDir::open) |
| `src/process.rs:1606` | `open_proc_dir` | `exact:start_time_from_stat` | `stat::start_time_from_stat` | `str_parsers_match_the_oracle_on_corpus_and_generated:oracle::start_time_from_stat:procfs::start_time_from_stat` | IN | start_time_from_stat \| inside SHAPE ProcPin::open_proc_dir (rewritten as ProcDir::open) |
| `src/process.rs:2268` | `tgid_of` | `exact:Tgid-strip` | `status::status_tgid` | `status_fields_match_the_oracle:oracle::status_tgid:procfs::status_tgid` | IN | status read + `Tgid`/`u32` (4th identical site) |
| `src/process.rs:2498` | `leader_exiting_not_zombie` | `exact:start_time_from_stat` | `stat::start_time_from_stat` | `str_parsers_match_the_oracle_on_corpus_and_generated:oracle::start_time_from_stat:procfs::start_time_from_stat` | IN | start_time_from_stat \| stat::start_time_from_stat |
| `src/process.rs:2504` | `leader_exiting_not_zombie` | `exact:stat-frame` | `stat::parse_stat` | `str_parsers_match_the_oracle_on_corpus_and_generated:oracle::task_triple:procfs::parse_stat` | IN | stat-frame \| stat::parse_stat (framing) |
| `src/process.rs:2509` | `leader_exiting_not_zombie` | `exact:stat_state_is_dead` | `stat::stat_state_is_dead` | `str_parsers_match_the_oracle_on_corpus_and_generated:oracle::stat_state_is_dead:procfs::stat_state_is_dead` | IN | stat_state_is_dead \| stat::stat_state_is_dead |
| `src/process.rs:2512` | `leader_exiting_not_zombie` | `exact:PF_EXITING` | `stat::PF_EXITING` | - | IN | PF_EXITING \| stat::PF_EXITING |
| `src/process.rs:2512` | `leader_exiting_not_zombie` | `exact:stat_flags_from_stat_text` | `stat::stat_flags_from_stat_text` | `str_parsers_match_the_oracle_on_corpus_and_generated:oracle::stat_flags_from_stat_text:procfs::stat_flags_from_stat_text` | IN | flags word feeding the PF_EXITING test |
| `src/process.rs:2523` | `read_proc_stat` | `exact:read_stat_bytes` | `stat::read_stat_bytes` | - | IN | read_stat_bytes \| stat::read_stat_bytes |
| `src/process.rs:2528` | `read_stat_bytes` | `exact:read_stat_bytes` | `stat::read_stat_bytes` | - | IN | 4 KiB first read, `Interrupted` retry, overflow via `read_to_end`, `InvalidData("stat utf8")` |
| `src/process.rs:2567` | `process_is_zombie` | `exact:stat-frame` | `stat::parse_stat` | `str_parsers_match_the_oracle_on_corpus_and_generated:oracle::task_triple:procfs::parse_stat` | IN | stat-frame \| stat::parse_stat (framing) |
| `src/process.rs:2582` | `process_is_kthread` | `exact:stat_flags_from_stat_text` | `stat::stat_flags_from_stat_text` | `str_parsers_match_the_oracle_on_corpus_and_generated:oracle::stat_flags_from_stat_text:procfs::stat_flags_from_stat_text` | IN | stat_flags_from_stat_text \| stat::stat_flags_from_stat_text |
| `src/process.rs:2583` | `process_is_kthread` | `exact:PF_KTHREAD` | `stat::PF_KTHREAD` | - | IN | PF_KTHREAD \| stat::PF_KTHREAD |
| `src/process.rs:2589` | `stat_state_is_dead` | `exact:stat_state_is_dead` | `stat::stat_state_is_dead` | `str_parsers_match_the_oracle_on_corpus_and_generated:oracle::stat_state_is_dead:procfs::stat_state_is_dead` | IN | `Z`/`X`/`x` word test |
| `src/process.rs:2604` | `leader_stat_live` | `exact:stat_state_live_word` | `stat::stat_state_live_word` | `str_parsers_match_the_oracle_on_corpus_and_generated:oracle::stat_state_live_word:procfs::stat_state_live_word` | IN | stat_state_live_word \| stat::stat_state_live_word |
| `src/process.rs:2613` | `stat_state_live_word` | `exact:stat_state_live_word` | `stat::stat_state_live_word` | `str_parsers_match_the_oracle_on_corpus_and_generated:oracle::stat_state_live_word:procfs::stat_state_live_word` | IN | framed single-letter live test |
| `src/process.rs:2614` | `stat_state_live_word` | `exact:stat-frame` | `stat::parse_stat` | `str_parsers_match_the_oracle_on_corpus_and_generated:oracle::task_triple:procfs::parse_stat` | IN | stat-frame \| stat::parse_stat (framing) |
| `src/process.rs:2622` | `stat_state_live_word` | `exact:stat_state_is_dead` | `stat::stat_state_is_dead` | `str_parsers_match_the_oracle_on_corpus_and_generated:oracle::stat_state_is_dead:procfs::stat_state_is_dead` | IN | stat_state_is_dead \| stat::stat_state_is_dead (part of the port) |
| `src/process.rs:2679` | `generation_dead` | `exact:stat-frame` | `stat::parse_stat` | `str_parsers_match_the_oracle_on_corpus_and_generated:oracle::task_triple:procfs::parse_stat` | IN | stat-frame \| stat::parse_stat (framing) |
| `src/process.rs:2685` | `generation_dead` | `exact:stat_state_is_dead` | `stat::stat_state_is_dead` | `str_parsers_match_the_oracle_on_corpus_and_generated:oracle::stat_state_is_dead:procfs::stat_state_is_dead` | IN | stat_state_is_dead \| stat::stat_state_is_dead |
| `src/process.rs:2704` | `process_start_time` | `exact:start_time_from_stat` | `stat::start_time_from_stat` | `str_parsers_match_the_oracle_on_corpus_and_generated:oracle::start_time_from_stat:procfs::start_time_from_stat` | IN | start_time_from_stat \| stat::start_time_from_stat |
| `src/process.rs:2713` | `stat_pair_from_stat` | `exact:stat_pair_from_stat` | `stat::stat_pair_from_stat` | `str_parsers_match_the_oracle_on_corpus_and_generated:oracle::stat_pair_from_stat:procfs::stat_pair_from_stat` | IN | `(start_time, ppid)`, fieldwise independent |
| `src/process.rs:2714` | `stat_pair_from_stat` | `exact:stat-frame` | `stat::parse_stat` | `str_parsers_match_the_oracle_on_corpus_and_generated:oracle::task_triple:procfs::parse_stat` | IN | stat-frame \| stat::parse_stat (framing) |
| `src/process.rs:2730` | `start_time_from_stat` | `exact:start_time_from_stat` | `stat::start_time_from_stat` | `str_parsers_match_the_oracle_on_corpus_and_generated:oracle::start_time_from_stat:procfs::start_time_from_stat` | IN | start time or `InvalidData("stat starttime")` |
| `src/process.rs:2731` | `start_time_from_stat` | `exact:stat_pair_from_stat` | `stat::stat_pair_from_stat` | `str_parsers_match_the_oracle_on_corpus_and_generated:oracle::stat_pair_from_stat:procfs::stat_pair_from_stat` | IN | stat_pair_from_stat \| stat::stat_pair_from_stat (part of the port) |
| `src/process.rs:2745` | `process_stat_pair` | `exact:stat_pair_from_stat` | `stat::stat_pair_from_stat` | `str_parsers_match_the_oracle_on_corpus_and_generated:oracle::stat_pair_from_stat:procfs::stat_pair_from_stat` | IN | stat_pair_from_stat \| stat::stat_pair_from_stat |
| `src/process.rs:2750` | `<top>` | `exact:PF_KTHREAD` | `stat::PF_KTHREAD` | - | IN | `0x0020_0000` |
| `src/process.rs:2755` | `stat_flags_from_stat_text` | `exact:stat_flags_from_stat_text` | `stat::stat_flags_from_stat_text` | `str_parsers_match_the_oracle_on_corpus_and_generated:oracle::stat_flags_from_stat_text:procfs::stat_flags_from_stat_text` | IN | flags `u32` past last `)` |
| `src/process.rs:2756` | `stat_flags_from_stat_text` | `exact:stat-frame` | `stat::parse_stat` | `str_parsers_match_the_oracle_on_corpus_and_generated:oracle::task_triple:procfs::parse_stat` | IN | stat-frame \| stat::parse_stat (framing) |
| `src/process/leader_exit.rs:9` | `<top>` | `exact:PF_EXITING` | `stat::PF_EXITING` | - | IN | PF_EXITING \| stat::PF_EXITING (canonical in-tree const; ported) |
| `src/process/leader_exit.rs:71` | `live_nonexiting` | `exact:PF_EXITING` | `stat::PF_EXITING` | - | IN | PF_EXITING \| stat::PF_EXITING |
| `src/process/leader_exit.rs:196` | `stat_at` | `exact:stat-frame` | `stat::parse_stat` | `str_parsers_match_the_oracle_on_corpus_and_generated:oracle::task_triple:procfs::parse_stat` | IN | stat-frame \| stat::parse_stat (framing) |
| `src/process/leader_exit.rs:198` | `stat_at` | `exact:start_time_from_stat` | `stat::start_time_from_stat` | `str_parsers_match_the_oracle_on_corpus_and_generated:oracle::start_time_from_stat:procfs::start_time_from_stat` | IN | start_time_from_stat \| stat::start_time_from_stat |
| `src/process/leader_exit.rs:205` | `stat_at` | `exact:stat_flags_from_stat_text` | `stat::stat_flags_from_stat_text` | `str_parsers_match_the_oracle_on_corpus_and_generated:oracle::stat_flags_from_stat_text:procfs::stat_flags_from_stat_text` | IN | stat_flags_from_stat_text \| stat::stat_flags_from_stat_text |
| `src/process/leader_exit.rs:320` | `past_user_mode` | `exact:PF_EXITING` | `stat::PF_EXITING` | - | IN | PF_EXITING \| stat::PF_EXITING |
| `src/process/leader_exit.rs:566` | `parse_exiting_task` | `exact:stat-frame` | `stat::parse_stat` | `str_parsers_match_the_oracle_on_corpus_and_generated:oracle::task_triple:procfs::parse_stat` | IN | same triple for the exit proof |
| `src/process/leader_exit.rs:569` | `parse_exiting_task` | `exact:start_time_from_stat` | `stat::start_time_from_stat` | `str_parsers_match_the_oracle_on_corpus_and_generated:oracle::start_time_from_stat:procfs::start_time_from_stat` | IN | start_time_from_stat \| stat::start_time_from_stat |
| `src/process/leader_exit.rs:576` | `parse_exiting_task` | `exact:stat_flags_from_stat_text` | `stat::stat_flags_from_stat_text` | `str_parsers_match_the_oracle_on_corpus_and_generated:oracle::stat_flags_from_stat_text:procfs::stat_flags_from_stat_text` | IN | stat_flags_from_stat_text \| stat::stat_flags_from_stat_text |
| `src/process/view_filesystem.rs:15` | `<top>` | `exact:PF_EXITING` | `stat::PF_EXITING` | - | IN | PF_EXITING \| stat::PF_EXITING (same value+type; consolidate) |
| `src/process/view_filesystem.rs:71` | `snapshot_leader_is_zombie` | `exact:stat-frame` | `stat::parse_stat` | `str_parsers_match_the_oracle_on_corpus_and_generated:oracle::task_triple:procfs::parse_stat` | IN | stat-frame \| stat::parse_stat (framing) |
| `src/process/view_filesystem.rs:109` | `live` | `exact:PF_EXITING` | `stat::PF_EXITING` | - | IN | PF_EXITING \| stat::PF_EXITING |
| `src/process/view_filesystem.rs:213` | `task_from_stat` | `exact:stat-frame` | `stat::parse_stat` | `str_parsers_match_the_oracle_on_corpus_and_generated:oracle::task_triple:procfs::parse_stat` | IN | stat-frame \| stat::parse_stat (framing) |
| `src/process/view_filesystem.rs:216` | `task_from_stat` | `exact:start_time_from_stat` | `stat::start_time_from_stat` | `str_parsers_match_the_oracle_on_corpus_and_generated:oracle::start_time_from_stat:procfs::start_time_from_stat` | IN | start_time_from_stat \| stat::start_time_from_stat |
| `src/process/view_filesystem.rs:223` | `task_from_stat` | `exact:stat_flags_from_stat_text` | `stat::stat_flags_from_stat_text` | `str_parsers_match_the_oracle_on_corpus_and_generated:oracle::stat_flags_from_stat_text:procfs::stat_flags_from_stat_text` | IN | stat_flags_from_stat_text \| stat::stat_flags_from_stat_text |
| `src/process/view_filesystem.rs:230` | `metered_task` | `exact:read_record` | `metered::read_record` | - | IN | read_record + lossy + task_from_stat |
| `src/timing.rs:473` | `parse_statm_rss_kb` | `exact:parse_statm_rss_kb` | `stat::parse_statm_rss_kb` | `statm_matches_the_oracle:oracle::parse_statm_rss_kb:procfs::parse_statm_rss_kb` | IN | statm field 2 × page kB |
| `src/timing.rs:481` | `parse_stat_cpu_ms` | `exact:parse_stat_cpu_ms` | `stat::parse_stat_cpu_ms` | `str_parsers_match_the_oracle_on_corpus_and_generated:oracle::parse_stat_cpu_ms:procfs::parse_stat_cpu_ms` | IN | utime/stime ticks → ms |
| `src/timing.rs:485` | `parse_stat_cpu_ms` | `exact:stat-frame` | `stat::parse_stat` | `str_parsers_match_the_oracle_on_corpus_and_generated:oracle::task_triple:procfs::parse_stat` | IN | stat-frame \| stat::parse_stat (framing) |
| `src/timing.rs:545` | `read_resource_sample` | `exact:parse_statm_rss_kb` | `stat::parse_statm_rss_kb` | `statm_matches_the_oracle:oracle::parse_statm_rss_kb:procfs::parse_statm_rss_kb` | IN | parse_statm_rss_kb \| stat::parse_statm_rss_kb |
| `src/timing.rs:549` | `read_resource_sample` | `exact:parse_stat_cpu_ms` | `stat::parse_stat_cpu_ms` | `str_parsers_match_the_oracle_on_corpus_and_generated:oracle::parse_stat_cpu_ms:procfs::parse_stat_cpu_ms` | IN | parse_stat_cpu_ms \| stat::parse_stat_cpu_ms |

| `src/process.rs:2636` | `pid_generation_ended` | `exact:start_time_from_stat` | `stat::start_time_from_stat` | `str_parsers_match_the_oracle_on_corpus_and_generated:oracle::start_time_from_stat:procfs::start_time_from_stat` | IN | start_time_from_stat \| stat::start_time_from_stat |
| `src/process.rs:2640` | `pid_generation_ended` | `exact:stat-frame` | `stat::parse_stat` | `str_parsers_match_the_oracle_on_corpus_and_generated:oracle::task_triple:procfs::parse_stat` | IN | stat-frame \| stat::parse_stat (framing) |
## 2. Held-dir opens and bounded entry reads

| Site | Symbol | Kind | Target-or-owner | Test-or-dash | IN-or-OUT | Notes |
|------|--------|------|---------------|------------|---------|-------|

| `crates/shared/scopekit-cgroup/oracle/src/main.rs:115` | `relative_proc_open` | `exact:relative_proc_open` | `proc_dir::ProcDir::open_entry` | - | IN | relative_proc_open \| proc_dir::ProcDir::open_entry family (oracle copy) |
| `src/attach/image_query.rs:174` | `query` | `exact:open_proc_dir` | `proc_dir::ProcDir::open` | - | IN | open_proc_dir \| proc_dir::ProcDir::open/open_at_root |
| `src/attach/image_query.rs:781` | `scan_image` | `exact:open_proc_dir` | `proc_dir::ProcDir::open` | - | IN | open_proc_dir \| proc_dir::ProcDir::open/open_at_root |
| `src/attach/image_query.rs:818` | `prove_image_absence` | `exact:open_proc_dir` | `proc_dir::ProcDir::open` | - | IN | open_proc_dir \| proc_dir::ProcDir::open/open_at_root |
| `src/attach/member_stop.rs:454` | `release_pending` | `exact:open_proc_dir` | `proc_dir::ProcDir::open` | - | IN | open_proc_dir \| proc_dir::ProcDir::open/open_at_root |
| `src/attach/selected_detailed.rs:514` | `publish` | `exact:open_proc_dir` | `proc_dir::ProcDir::open` | - | IN | open_proc_dir \| proc_dir::ProcDir::open/open_at_root |
| `src/attach/selected_detailed.rs:703` | `bootstrap` | `exact:open_proc_dir` | `proc_dir::ProcDir::open` | - | IN | open_proc_dir \| proc_dir::ProcDir::open/open_at_root |
| `src/attach/selected_detailed.rs:766` | `bootstrap` | `exact:open_proc_dir` | `proc_dir::ProcDir::open` | - | IN | open_proc_dir \| proc_dir::ProcDir::open/open_at_root |
| `src/attach/selected_detailed.rs:910` | `validate` | `exact:open_proc_dir` | `proc_dir::ProcDir::open` | - | IN | open_proc_dir \| proc_dir::ProcDir::open/open_at_root |
| `src/attach/selected_detailed.rs:1083` | `select_selected_backend` | `exact:open_proc_dir` | `proc_dir::ProcDir::open` | - | IN | open_proc_dir \| proc_dir::ProcDir::open/open_at_root |
| `src/attach/selected_detailed/baseline.rs:214` | `for_request` | `exact:open_proc_dir` | `proc_dir::ProcDir::open` | - | IN | open_proc_dir \| proc_dir::ProcDir::open/open_at_root |
| `src/attach/selected_detailed/baseline.rs:409` | `query_native` | `exact:open_proc_dir` | `proc_dir::ProcDir::open` | - | IN | open_proc_dir \| proc_dir::ProcDir::open/open_at_root |
| `src/attach/selected_detailed/baseline.rs:514` | `query_native` | `exact:open_proc_dir` | `proc_dir::ProcDir::open` | - | IN | open_proc_dir \| proc_dir::ProcDir::open/open_at_root |
| `src/caller_metadata/runtime/job.rs:408` | `sample_original` | `exact:open_proc_dir` | `proc_dir::ProcDir::open` | - | IN | open_proc_dir \| proc_dir::ProcDir::open/open_at_root |
| `src/discovery/confirm_shards.rs:346` | `open_maps` | `exact:open_maps` | product ShardableIo seam decl (stays); impls switch to ProcDir::open_entry | - | OUT | open_maps \| ShardableIo seam decl (stays); impls switch to ProcDir::open_entry |
| `src/discovery/confirm_shards.rs:613` | `record` | `exact:open_maps` | product ShardableIo seam use (stays) | - | OUT | open_maps \| ShardableIo seam use (stays) |
| `src/discovery/engine/loader_arm.rs:416` | `read_cold_maps_snapshot` | `exact:open_maps` | `proc_dir::ProcDir::open_entry` | - | IN | open_maps \| proc_dir::ProcDir::open_entry(c"maps") |
| `src/discovery/engine/scan_orch.rs:69` | `read_maps` | `exact:open_maps` | `proc_dir::ProcDir::open_entry` | - | IN | open_maps \| proc_dir::ProcDir::open_entry(c"maps") |
| `src/discovery/identity/file_proofs_keys.rs:703` | `pin_map_files_fallback` | `exact:open_maps` | `proc_dir::ProcDir::open_entry` | - | IN | open_maps \| proc_dir::ProcDir::open_entry(c"maps") |
| `src/discovery/member_stop.rs:673` | `member_mount_devices` | `exact:read_mountinfo` | product (via `read_retained`) | - | OUT | `ProcPin::read_mountinfo` |
| `src/discovery/member_stop.rs:881` | `intake_member_stop` | `exact:open_proc_dir` | `proc_dir::ProcDir::open` | - | IN | open_proc_dir \| proc_dir::ProcDir::open/open_at_root |
| `src/discovery/member_stop.rs:1723` | `settle_member` | `exact:open_proc_dir` | `proc_dir::ProcDir::open` | - | IN | open_proc_dir \| proc_dir::ProcDir::open/open_at_root |
| `src/discovery/retained_member.rs:155` | `acquire` | `exact:open_proc_dir` | `proc_dir::ProcDir::open` | - | IN | open_proc_dir \| proc_dir::ProcDir::open/open_at_root |
| `src/discovery/retained_member.rs:329` | `read_exe_identity` | `exact:open_follow_relative` | `proc_dir::ProcDir::open_entry_follow` | - | IN | open_follow_relative \| proc_dir::ProcDir::open_entry_follow |
| `src/discovery/retained_member.rs:344` | `open_maps` | `exact:open_maps` | `proc_dir::ProcDir::open_entry` | - | IN | `open_relative(member_dir, "maps")` |
| `src/discovery/retained_member.rs:351` | `open_maps` | `exact:open_relative-retained` | `proc_dir::ProcDir::open_entry` | - | IN | open_relative \| proc_dir::ProcDir::open_entry/open_entry_dir |
| `src/discovery/retained_member.rs:366` | `open_map_files_dir` | `exact:open_proc_dir` | `proc_dir::ProcDir::open` | - | IN | open_proc_dir \| proc_dir::ProcDir::open/open_at_root |
| `src/discovery/retained_member.rs:401` | `open_map_files_dir_with_opener` | `exact:open_relative-retained` | `proc_dir::ProcDir::open_entry_dir` | - | IN | open_relative \| proc_dir::ProcDir::open_entry/open_entry_dir |
| `src/discovery/retained_member.rs:411` | `stat_map_file` | `exact:open_proc_dir` | `proc_dir::ProcDir::open` | - | IN | open_proc_dir \| proc_dir::ProcDir::open/open_at_root |
| `src/discovery/retained_member.rs:504` | `open_proc_dir` | `exact:open_proc_dir` | `proc_dir::ProcDir::open` | - | IN | `open(O_RDONLY\ \| O_DIRECTORY\ \| O_CLOEXEC\ \| O_NOFOLLOW)` |
| `src/discovery/retained_member.rs:527` | `open_relative` | `exact:open_relative-retained` | `proc_dir::ProcDir::open_entry` | - | IN | `openat` nofollow + optional `O_DIRECTORY` |
| `src/discovery/retained_member.rs:547` | `open_follow_relative` | `exact:open_follow_relative` | `proc_dir::ProcDir::open_entry_follow` | - | IN | `openat` following (for `exe`) |
| `src/discovery/retained_member.rs:606` | `read_relative_stat` | `exact:open_relative-retained` | `proc_dir::ProcDir::open_entry` | - | IN | open_relative \| proc_dir::ProcDir::open_entry/open_entry_dir |
| `src/discovery/retained_member.rs:615` | `read_relative_tgid` | `exact:open_relative-retained` | `proc_dir::ProcDir::open_entry` | - | IN | open_relative \| proc_dir::ProcDir::open_entry/open_entry_dir |
| `src/discovery/scan/acquire.rs:1153` | `open_maps` | `exact:open_maps` | product ScanIo seam decl (stays); impls switch to ProcDir::open_entry | - | OUT | open_maps \| ScanIo seam decl (stays); impls switch to ProcDir::open_entry |
| `src/discovery/scan/acquire.rs:1419` | `open_maps` | `exact:open_maps` | product ProcScanIo seam impl (stays); inner opens switch | - | OUT | open_maps \| ProcScanIo seam impl (stays); inner opens switch |
| `src/discovery/scan/acquire.rs:1427` | `open_maps` | `exact:open_maps` | `proc_dir::ProcDir::open_entry` | - | IN | open_maps \| proc_dir::ProcDir::open_entry(c"maps") |
| `src/discovery/scan/acquire.rs:1429` | `open_maps` | `exact:open_maps` | `proc_dir::ProcDir::open_entry` | - | IN | open_maps \| proc_dir::ProcDir::open_entry(c"maps") |
| `src/discovery/scan/acquire.rs:1690` | `acquire_scan_maps` | `exact:open_maps` | product ScanIo seam use (stays) | - | OUT | open_maps \| ScanIo seam use (stays) |
| `src/discovery/scan/acquire.rs:1770` | `acquire_cold_survivor_maps` | `exact:open_maps` | product ScanIo seam use (stays) | - | OUT | open_maps \| ScanIo seam use (stays) |
| `src/discovery/sweep_attribution.rs:2444` | `maps` | `exact:open_maps` | product ShardableIo seam use (stays) | - | OUT | open_maps \| ShardableIo seam use (stays) |
| `src/discovery/sweep_attribution.rs:2616` | `open_maps` | `exact:open_maps` | product OsConfirmIo seam impl (stays); inner opens switch | - | OUT | open_maps \| OsConfirmIo seam impl (stays); inner opens switch |
| `src/discovery/sweep_attribution.rs:2620` | `open_maps` | `exact:open_maps` | `proc_dir::ProcDir::open_entry` | - | IN | open_maps \| proc_dir::ProcDir::open_entry(c"maps") |
| `src/metrics/selected_detail_driver.rs:184` | `resolve_selection` | `exact:open_proc_dir` | `proc_dir::ProcDir::open` | - | IN | open_proc_dir \| proc_dir::ProcDir::open/open_at_root |
| `src/process.rs:1556` | `relative_proc_open` | `exact:relative_proc_open` | `proc_dir::ProcDir::open_entry` | - | IN | restructured onto ProcDir::open_entry (receiver + error type differ) |
| `src/process.rs:1576` | `open_proc_dir` | `exact:open_proc_dir` | `proc_dir::ProcDir::open` | - | IN | generation-checked dir acquisition |
| `src/process.rs:1603` | `open_proc_dir` | `exact:relative_proc_open` | `proc_dir::ProcDir::open_entry` | - | IN | relative_proc_open \| proc_dir::ProcDir::open_entry family |
| `src/process.rs:1640` | `read_mountinfo` | `exact:read_mountinfo` | product deadline/liveness-checked policy wrapper; core open switches | - | OUT | deadline/liveness-checked 8 KiB-chunk read to EOF with byte bound |
| `src/process.rs:1669` | `read_retained` | `exact:relative_proc_open` | `proc_dir::ProcDir::open_entry` | - | IN | relative_proc_open \| proc_dir::ProcDir::open_entry family |
| `src/process/cgroup_context.rs:72` | `open_membership` | `exact:relative_proc_open` | `proc_dir::ProcDir::open_entry` | - | IN | relative_proc_open \| proc_dir::ProcDir::open_entry family |
| `src/process/leader_exit.rs:177` | `read_relative` | `exact:read_relative` | `proc_dir::read_limited_text` | - | IN | read_relative \| proc_dir::read_limited_text (bounded-reader mechanism ported) |
| `src/process/leader_exit.rs:182` | `read_relative` | `exact:relative_proc_open` | `proc_dir::ProcDir::open_entry` | - | IN | relative_proc_open \| proc_dir::ProcDir::open_entry family |
| `src/process/leader_exit.rs:195` | `stat_at` | `exact:read_relative` | `proc_dir::read_limited_text` | - | IN | read_relative \| proc_dir::read_limited_text (bounded-reader mechanism ported) |
| `src/process/leader_exit.rs:248` | `open_member` | `exact:relative_proc_open` | `proc_dir::ProcDir::open_entry` | - | IN | relative_proc_open \| proc_dir::ProcDir::open_entry family |
| `src/process/leader_exit.rs:254` | `member_tgid` | `exact:read_relative` | `proc_dir::read_limited_text` | - | IN | read_relative \| proc_dir::read_limited_text (bounded-reader mechanism ported) |
| `src/process/leader_exit.rs:287` | `leader_exit_observation` | `exact:open_proc_dir` | `proc_dir::ProcDir::open` | - | IN | open_proc_dir \| proc_dir::ProcDir::open/open_at_root |
| `src/process/leader_exit.rs:518` | `read_relative_io` | `exact:read_relative_io` | `proc_dir::read_limited_text` | - | IN | read_relative_io \| proc_dir::read_limited_text (bounded-reader mechanism ported) |
| `src/process/leader_exit.rs:595` | `leader` | `exact:read_relative_io` | `proc_dir::read_limited_text` | - | IN | read_relative_io \| proc_dir::read_limited_text (bounded-reader mechanism ported) |
| `src/process/leader_exit.rs:605` | `member` | `exact:read_relative_io` | `proc_dir::read_limited_text` | - | IN | read_relative_io \| proc_dir::read_limited_text (bounded-reader mechanism ported) |
| `src/process/leader_exit.rs:609` | `task_tgid` | `exact:read_relative_io` | `proc_dir::read_limited_text` | - | IN | read_relative_io \| proc_dir::read_limited_text (bounded-reader mechanism ported) |
| `src/process/leader_exit.rs:637` | `final_exit_in_progress` | `exact:open_proc_dir` | `proc_dir::ProcDir::open` | - | IN | open_proc_dir \| proc_dir::ProcDir::open/open_at_root |
| `src/process/view_filesystem.rs:197` | `text_at` | `exact:relative_proc_open` | `proc_dir::ProcDir::open_entry` | - | IN | relative_proc_open \| proc_dir::ProcDir::open_entry family |
| `src/process/view_filesystem.rs:816` | `open_before_with_namespace` | `exact:open_proc_dir` | `proc_dir::ProcDir::open` | - | IN | open_proc_dir \| proc_dir::ProcDir::open/open_at_root |
| `src/process/view_filesystem.rs:839` | `open_before_with_namespace` | `exact:relative_proc_open` | `proc_dir::ProcDir::open_entry` | - | IN | relative_proc_open \| proc_dir::ProcDir::open_entry family |
| `src/process/view_filesystem.rs:893` | `open_maps` | `exact:open_maps` | `proc_dir::ProcDir::open_entry` | - | IN | open_maps \| proc_dir::ProcDir::open_entry(c"maps") |
| `src/scope/inventory_cgroup.rs:542` | `open_relative` | `exact:open_relative-cgroup` | cgroup cgroup-tree walker open_relative (different function; not replaced) | - | OUT | open_relative \| cgroup-tree walker open_relative (different function; not replaced) |
| `src/scope/inventory_cgroup.rs:611` | `validate` | `exact:open_relative-cgroup` | cgroup cgroup-tree walker (different function; not replaced) | - | OUT | open_relative \| cgroup-tree walker (different function; not replaced) |
| `src/scope/inventory_cgroup.rs:725` | `walk_inner` | `exact:open_relative-cgroup` | cgroup cgroup-tree walker (different function; not replaced) | - | OUT | open_relative \| cgroup-tree walker (different function; not replaced) |
| `src/scope/inventory_cgroup.rs:943` | `walk_inner` | `exact:open_relative-cgroup` | cgroup cgroup-tree walker (different function; not replaced) | - | OUT | open_relative \| cgroup-tree walker (different function; not replaced) |
| `src/scope/inventory_cgroup.rs:1021` | `sample_inner` | `exact:open_relative-cgroup` | cgroup cgroup-tree walker (different function; not replaced) | - | OUT | open_relative \| cgroup-tree walker (different function; not replaced) |

## 3. `status`/`io` fields

| Site | Symbol | Kind | Target-or-owner | Test-or-dash | IN-or-OUT | Notes |
|------|--------|------|---------------|------------|---------|-------|

| `crates/discover/src/isolation.rs:876` | `read_fence_context` | `exact:Threads-strip` | `status::status_threads` | `status_fields_match_the_oracle:oracle::status_threads:procfs::status_threads` | IN | trim + `u32` |
| `crates/shared/scopekit-hostenv/src/caps.rs:95` | `read_effective` | `exact:CapEff-live` | `status::status_cap_eff` | `status_fields_match_the_oracle:oracle::parse_cap_eff:procfs::status_cap_eff` | IN | Live call; status read and policy stay with the caller |
| `src/caps.rs:322` | `read_effective` | `exact:CapEff-live` | `status::status_cap_eff` | `status_fields_match_the_oracle:oracle::parse_cap_eff:procfs::status_cap_eff` | IN | Live call; status read and policy stay with the caller |
| `src/discovery/caller_registry/process_identity.rs:367` | `capture_launcher_chain` | `exact:nspid_is_container_init` | `status::nspid_is_container_init` | `status_fields_match_the_oracle:oracle::nspid_is_container_init:procfs::nspid_is_container_init` | IN | nspid_is_container_init \| status::nspid_is_container_init |
| `src/discovery/caller_registry/process_identity.rs:424` | `capture_launcher_chain` | `exact:nspid_is_container_init` | `status::nspid_is_container_init` | `status_fields_match_the_oracle:oracle::nspid_is_container_init:procfs::nspid_is_container_init` | IN | nspid_is_container_init \| status::nspid_is_container_init |
| `src/discovery/caller_registry/process_identity.rs:530` | `status_nspid` | `exact:parse_nspid` | `status::parse_nspid` | `status_fields_match_the_oracle:oracle::parse_nspid:procfs::parse_nspid` | IN | parse_nspid \| status::parse_nspid |
| `src/discovery/retained_member.rs:620` | `read_relative_tgid` | `exact:Tgid-strip` | `status::status_tgid` | `status_fields_match_the_oracle:oracle::status_tgid:procfs::status_tgid` | IN | same acceptance |
| `src/doctor.rs:776` | `read_cap_eff` | `exact:CapEff-live-detailed` | `status::status_cap_eff_detailed` | `status_fields_match_the_oracle:oracle::parse_cap_eff:procfs::status_cap_eff_detailed` | IN | Live call; status read and policy stay with the caller |
| `src/memory_counters.rs:685` | `for_inventory` | `exact:self_rss_hwm_kb` | `status::status_rss_hwm_kb` | `status_fields_match_the_oracle:oracle::rss_hwm_kb:procfs::status_rss_hwm_kb` | IN | self_rss_hwm_kb \| read /proc/self/status + status::status_rss_hwm_kb |
| `src/memory_counters.rs:877` | `baseline_rss_if_diagnostics` | `exact:self_rss_hwm_kb` | `status::status_rss_hwm_kb` | `status_fields_match_the_oracle:oracle::rss_hwm_kb:procfs::status_rss_hwm_kb` | IN | self_rss_hwm_kb \| read /proc/self/status + status::status_rss_hwm_kb |
| `src/memory_counters.rs:908` | `self_rss_hwm_kb` | `exact:self_rss_hwm_kb` | `status::status_rss_hwm_kb` | `status_fields_match_the_oracle:oracle::rss_hwm_kb:procfs::status_rss_hwm_kb` | IN | self_rss_hwm_kb \| read /proc/self/status + status::status_rss_hwm_kb |
| `src/memory_counters.rs:910` | `self_rss_hwm_kb` | `exact:RssHwm-live` | `status::status_rss_hwm_kb` | `status_fields_match_the_oracle:oracle::rss_hwm_kb:procfs::status_rss_hwm_kb` | IN | live paired, last-valid-value parser; no in-app status scan |
| `src/pidns.rs:162` | `classify_proc_view` | `exact:nspid_field` | product needs raw NSpid text; crate serves parsed Vec<u32> (consider pub nspid_field) | - | OUT | nspid_field \| needs raw NSpid text; crate serves parsed Vec<u32> (consider pub nspid_field) |
| `src/pidns.rs:178` | `nspid_field` | `exact:nspid_field` | `status::parse_nspid` | `status_fields_match_the_oracle:oracle::parse_nspid:procfs::parse_nspid` | IN | raw `NSpid:` line finder |
| `src/pidns.rs:185` | `parse_nspid` | `exact:parse_nspid` | `status::parse_nspid` | `status_fields_match_the_oracle:oracle::parse_nspid:procfs::parse_nspid` | IN | all-or-nothing `Vec<u32>`, nonempty |
| `src/pidns.rs:186` | `parse_nspid` | `exact:nspid_field` | `status::parse_nspid` | `status_fields_match_the_oracle:oracle::parse_nspid:procfs::parse_nspid` | IN | nspid_field \| status::nspid_field (private) (part of the port) |
| `src/pidns.rs:197` | `nspid_is_container_init` | `exact:nspid_is_container_init` | `status::nspid_is_container_init` | `status_fields_match_the_oracle:oracle::nspid_is_container_init:procfs::nspid_is_container_init` | IN | init predicate over parsed values |
| `src/process/leader_exit.rs:256` | `member_tgid` | `exact:Tgid-strip` | `status::status_tgid` | `status_fields_match_the_oracle:oracle::status_tgid:procfs::status_tgid` | IN | same acceptance (two read shapes) |
| `src/process/leader_exit.rs:611` | `task_tgid` | `exact:Tgid-strip` | `status::status_tgid` | `status_fields_match_the_oracle:oracle::status_tgid:procfs::status_tgid` | IN | Tgid-strip \| status::status_tgid |
| `src/process/view_filesystem.rs:680` | `validate_with` | `exact:Tgid-strip` | `status::status_tgid` | `status_fields_match_the_oracle:oracle::status_tgid:procfs::status_tgid` | IN | Tgid-strip \| status::status_tgid |
| `src/process/view_filesystem.rs:932` | `mapped_file_metadata` | `exact:Tgid-strip` | `status::status_tgid` | `status_fields_match_the_oracle:oracle::status_tgid:procfs::status_tgid` | IN | Tgid-strip \| status::status_tgid |
| `src/run/account_metrics.rs:244` | `capture_memory_lens` | `exact:self_rss_hwm_kb` | `status::status_rss_hwm_kb` | `status_fields_match_the_oracle:oracle::rss_hwm_kb:procfs::status_rss_hwm_kb` | IN | self_rss_hwm_kb \| read /proc/self/status + status::status_rss_hwm_kb |
| `src/timing.rs:499` | `parse_status_hwm_kb` | `exact:parse_status_hwm_kb` | `status::parse_status_hwm_kb` | `status_fields_match_the_oracle:oracle::parse_status_hwm_kb:procfs::parse_status_hwm_kb` | IN | `VmHWM:` first token kB |
| `src/timing.rs:508` | `parse_io_bytes` | `exact:parse_io_bytes` | `status::parse_io_bytes` | `io_bytes_match_the_oracle_including_the_colon_rule:oracle::parse_io_bytes:procfs::parse_io_bytes` | IN | `/proc/self/io`, coloned-lines-all rule |
| `src/timing.rs:554` | `read_resource_sample` | `exact:parse_io_bytes` | `status::parse_io_bytes` | `io_bytes_match_the_oracle_including_the_colon_rule:oracle::parse_io_bytes:procfs::parse_io_bytes` | IN | parse_io_bytes \| status::parse_io_bytes |
| `src/timing.rs:578` | `read_peak_rss_kb` | `exact:parse_status_hwm_kb` | `status::parse_status_hwm_kb` | `status_fields_match_the_oracle:oracle::parse_status_hwm_kb:procfs::parse_status_hwm_kb` | IN | parse_status_hwm_kb \| status::parse_status_hwm_kb |
| `src/uretprobe_hazard.rs:151` | `current` | `exact:Seccomp_filters-strip` | `status::status_seccomp_filters` | `status_fields_match_the_oracle:oracle::seccomp_filters:procfs::status_seccomp_filters` | IN | trim + `u64` |
| `src/uretprobe_hazard.rs:448` | `parse_seccomp_mode` | `exact:Seccomp-strip` | `status::status_seccomp_value` | `status_fields_match_the_oracle:oracle::seccomp_value:procfs::status_seccomp_value` | IN | `Seccomp:` trimmed value → 0/1/2/unknown-`Filter` enum |
| `src/uretprobe_hazard.rs:141` | `current` | `exact:CapEff-live` | `status::status_cap_eff` | `status_fields_match_the_oracle:oracle::parse_cap_eff:procfs::status_cap_eff` | IN | Live call; status read and policy stay with the caller |
| `src/uretprobe_hazard.rs:617` | `current` | `exact:CapEff-live` | `status::status_cap_eff` | `status_fields_match_the_oracle:oracle::parse_cap_eff:procfs::status_cap_eff` | IN | Live call; status read and policy stay with the caller |
| `src/discovery/d4_zombie_cells.rs` | `State:` scan, test liveness poll | TEST (blanket) |

## 4. `maps` parse and snapshot reads

| Site | Symbol | Kind | Target-or-owner | Test-or-dash | IN-or-OUT | Notes |
|------|--------|------|---------------|------------|---------|-------|

| `crates/discover/src/discover.rs:251` | `discover_with_budget` | `exact:ObjectKey::of` | `maps::ObjectKey::of` | - | IN | ObjectKey::of \| maps::ObjectKey::of |
| `crates/discover/src/discover.rs:289` | `discover_with_budget` | `exact:ObjectKey::of` | `maps::ObjectKey::of` | - | IN | ObjectKey::of \| maps::ObjectKey::of |
| `crates/discover/src/discover.rs:295` | `discover_with_budget` | `exact:ObjectKey::of` | `maps::ObjectKey::of` | - | IN | ObjectKey::of \| maps::ObjectKey::of |
| `crates/discover/src/discover.rs:413` | `read_self_maps_with` | `exact:parse_maps` | `maps::parse_maps` | `parse_maps_matches_the_oracle:oracle::parse_maps:procfs::parse_maps` | IN | parse_maps \| maps::parse_maps |
| `crates/discover/src/discover.rs:414` | `read_self_maps_with` | `exact:MapIndex::new` | `maps::MapIndex::new` | - | IN | MapIndex::new \| maps::MapIndex::new |
| `crates/discover/src/discover.rs:423` | `validated_map_index` | `exact:MapIndex::new` | `maps::MapIndex::new` | - | IN | MapIndex::new \| maps::MapIndex::new |
| `crates/discover/src/discover.rs:454` | `provenance_objects` | `exact:ObjectKey::of` | `maps::ObjectKey::of` | - | IN | ObjectKey::of \| maps::ObjectKey::of |
| `crates/discover/src/discover.rs:482` | `provenance_objects` | `exact:ObjectKey::of` | `maps::ObjectKey::of` | - | IN | ObjectKey::of \| maps::ObjectKey::of |
| `crates/discover/src/discover.rs:1448` | `selection_bracket` | `exact:MapIndex::new` | `maps::MapIndex::new` | - | IN | index comparisons |
| `crates/discover/src/discover.rs:1451` | `selection_bracket` | `exact:MapIndex::new` | `maps::MapIndex::new` | - | IN | MapIndex::new \| maps::MapIndex::new |
| `crates/discover/src/discover.rs:1939` | `stable_selection_maps_with_probe` | `exact:ObjectKey::of` | `maps::ObjectKey::of` | - | IN | ObjectKey::of \| maps::ObjectKey::of |
| `crates/discover/src/discover.rs:1949` | `stable_selection_maps_with_probe` | `exact:ObjectKey::of` | `maps::ObjectKey::of` | - | IN | ObjectKey::of \| maps::ObjectKey::of |
| `crates/discover/src/maps.rs:7` | `<top>` | `exact:maps-reexport` | product (re-export re-points) | - | OUT | re-export of manifest maps |
| `crates/manifest/src/identity.rs:1203` | `<top>` | `exact:maps-budget-types-def` | `maps_read::ProbeBudget` | - | IN | probe budget trait |
| `crates/manifest/src/identity.rs:1219` | `<top>` | `exact:maps-budget-types-def` | `maps_read::UnboundedProbeBudget` | - | IN | maps-budget-types-def \| maps_read::* (same item) |
| `crates/manifest/src/identity/mapping.rs:91` | `kernel_maps_key_for` | `exact:read_self_maps_key_for` | `maps_read::read_self_maps_key_for` | - | IN | key read via the ported reader |
| `crates/manifest/src/identity/mapping.rs:117` | `read_self_maps_key_for` | `exact:read_self_maps_key_for` | `maps_read::read_self_maps_key_for` | - | IN | stop-at-match key read over own maps |
| `crates/manifest/src/identity/mapping.rs:119` | `read_self_maps_key_for` | `exact:read_self_maps_key_for_reader` | `maps_read::read_self_maps_key_for_reader` | - | IN | delegate to the reader core (part of the port) |
| `crates/manifest/src/identity/mapping.rs:127` | `read_self_maps_key_for_reader` | `exact:read_self_maps_key_for_reader` | `maps_read::read_self_maps_key_for_reader` | - | IN | stop-at-match key read (4 KiB chunks, 1 MiB line cap) |
| `crates/manifest/src/identity/mapping.rs:171` | `read_self_maps_key_for_reader` | `exact:parse_probed_maps_line` | `maps_read::read_self_maps_key_for_reader` | - | IN | private probe-line parse; consolidated into the reader core |
| `crates/manifest/src/identity/mapping.rs:179` | `read_self_maps_key_for_reader` | `exact:parse_probed_maps_line` | `maps_read::read_self_maps_key_for_reader` | - | IN | private probe-line parse; consolidated into the reader core |
| `crates/manifest/src/identity/mapping.rs:327` | `parse_probed_maps_line` | `exact:parse_probed_maps_line` | `maps_read::read_self_maps_key_for_reader` | - | IN | lenient probe line parse + addr containment |
| `crates/manifest/src/maps.rs:11` | `<top>` | `exact:maps-types-def` | `maps::Device` | - | IN | maps-types-def \| maps::* (same item) |
| `crates/manifest/src/maps.rs:55` | `<top>` | `exact:maps-types-def` | `maps::ObjectKey` | - | IN | maps-types-def \| maps::* (same item) |
| `crates/manifest/src/maps.rs:70` | `<top>` | `exact:maps-types-def` | `maps::MapEntry` | - | IN | maps-types-def \| maps::* (same item) |
| `crates/manifest/src/maps.rs:82` | `parse_maps` | `exact:parse_maps` | `maps::parse_maps` | `parse_maps_matches_the_oracle:oracle::parse_maps:procfs::parse_maps` | IN | parse_maps \| maps::parse_maps |
| `crates/manifest/src/maps.rs:95` | `executable_file_keys` | `exact:executable_file_keys` | `maps::executable_keys` | `executable_keys_match_on_device_and_inode:oracle::executable_file_keys:procfs::executable_keys` | IN | executable_file_keys \| maps::executable_keys (renamed, ObjectKey elements) |
| `crates/manifest/src/maps.rs:190` | `<top>` | `exact:maps-types-def` | `maps::MappedPath` | - | IN | maps-types-def \| maps::* (same item) |
| `crates/manifest/src/maps.rs:196` | `<top>` | `exact:maps-types-def` | `maps::Resolved` | - | IN | maps-types-def \| maps::* (same item) |
| `crates/manifest/src/maps.rs:210` | `<top>` | `exact:maps-types-def` | `maps::InvalidMapSnapshot` | - | IN | maps-types-def \| maps::* (same item) |
| `crates/manifest/src/maps.rs:241` | `<top>` | `exact:maps-types-def` | `maps::MapIndex` | - | IN | maps-types-def \| maps::* (same item) |
| `crates/manifest/src/maps.rs:293` | `mapped_path` | `exact:mapped_path` | `maps::mapped_path` | `mapped_path_matches_the_oracle:oracle::mapped_path:procfs::mapped_path` | IN | mapped_path \| maps::mapped_path |
| `crates/manifest/src/maps.rs:324` | `resolved_for` | `exact:mapped_path` | `maps::mapped_path` | `mapped_path_matches_the_oracle:oracle::mapped_path:procfs::mapped_path` | IN | mapped_path \| maps::mapped_path (part of the port) |
| `crates/manifest/src/maps.rs:337` | `resolve` | `exact:maps-resolve` | `maps::resolve` | - | IN | maps-resolve \| maps::resolve |
| `crates/manifest/src/maps.rs:338` | `resolve` | `exact:MapIndex::new` | `maps::MapIndex::new` | - | IN | MapIndex::new \| maps::MapIndex::new (part of the port) |
| `crates/shared/scopekit-credit/src/probe.rs:18` | `<top>` | `exact:maps-budget-types-def` | `maps_read::ProbeBudget` | - | IN | probe budget trait (credit crate copy) |
| `crates/shared/scopekit-credit/src/probe.rs:33` | `<top>` | `exact:maps-budget-types-def` | `maps_read::UnboundedProbeBudget` | - | IN | maps-budget-types-def \| maps_read::* (same item) |
| `crates/shared/scopekit-heldfile/src/budget.rs:25` | `<top>` | `exact:maps-budget-types-def` | `maps_read::ProbeBudget` | - | IN | probe budget trait (heldfile crate twin copy) |
| `crates/shared/scopekit-heldfile/src/budget.rs:39` | `<top>` | `exact:maps-budget-types-def` | `maps_read::UnboundedProbeBudget` | - | IN | unbounded probe budget (heldfile crate twin copy) |
| `src/attach/image_query.rs:1063` | `parse_absence_maps` | `exact:parse_maps` | `maps::parse_maps` | `parse_maps_matches_the_oracle:oracle::parse_maps:procfs::parse_maps` | IN | maps parse |
| `src/attach/image_query.rs:1083` | `read_parsed_maps_with` | `exact:parse_maps` | `maps::parse_maps` | `parse_maps_matches_the_oracle:oracle::parse_maps:procfs::parse_maps` | IN | parse_maps \| maps::parse_maps |
| `src/discovery/confirm_shards.rs:151` | `witness_overlay_refused` | `exact:ObjectKey::of` | `maps::ObjectKey::of` | - | IN | ObjectKey::of \| maps::ObjectKey::of |
| `src/discovery/elf_needed.rs:136` | `kdev_key` | `exact:Device::from_kdev` | `maps::Device::from_kdev` | - | IN | Device::from_kdev \| maps::Device::from_kdev |
| `src/discovery/engine.rs:4002` | `select_deep_scan_candidates` | `exact:ObjectKey::of` | `maps::ObjectKey::of` | - | IN | ObjectKey::of \| maps::ObjectKey::of |
| `src/discovery/engine/getter.rs:508` | `manifest_getter_sites` | `exact:ObjectKey::of` | `maps::ObjectKey::of` | - | IN | ObjectKey::of \| maps::ObjectKey::of |
| `src/discovery/engine/loader.rs:837` | `process_loader_record` | `exact:ObjectKey::of` | `maps::ObjectKey::of` | - | IN | ObjectKey::of \| maps::ObjectKey::of |
| `src/discovery/engine/loader.rs:1663` | `executable_map_snapshot` | `exact:ObjectKey::of` | `maps::ObjectKey::of` | - | IN | ObjectKey::of \| maps::ObjectKey::of |
| `src/discovery/engine/loader.rs:1685` | `loader_map_snapshot` | `exact:ObjectKey::of` | `maps::ObjectKey::of` | - | IN | ObjectKey::of \| maps::ObjectKey::of |
| `src/discovery/engine/loader_arm.rs:307` | `shape_key` | `exact:ObjectKey::of` | `maps::ObjectKey::of` | - | IN | ObjectKey::of \| maps::ObjectKey::of |
| `src/discovery/engine/loader_arm.rs:352` | `select_fresh_first_candidates` | `exact:ObjectKey::of` | `maps::ObjectKey::of` | - | IN | ObjectKey::of \| maps::ObjectKey::of |
| `src/discovery/engine/loader_arm.rs:417` | `read_cold_maps_snapshot` | `exact:read_maps_or_refuse` | `maps_read::read_maps_or_refuse` | - | IN | cold/live/sweep snapshots |
| `src/discovery/engine/loader_arm.rs:686` | `same_object_remapped` | `exact:ObjectKey::of` | `maps::ObjectKey::of` | - | IN | ObjectKey::of \| maps::ObjectKey::of |
| `src/discovery/engine/loader_arm.rs:733` | `mapped_object` | `exact:ObjectKey::of` | `maps::ObjectKey::of` | - | IN | ObjectKey::of \| maps::ObjectKey::of |
| `src/discovery/engine/loader_arm.rs:1439` | `loader_arm_scan_authority` | `exact:ObjectKey::of` | `maps::ObjectKey::of` | - | IN | ObjectKey::of \| maps::ObjectKey::of |
| `src/discovery/engine/scan_orch.rs:70` | `read_maps` | `exact:read_maps_or_refuse` | `maps_read::read_maps_or_refuse` | - | IN | read_maps_or_refuse \| maps_read::read_maps_or_refuse |
| `src/discovery/engine/scan_orch.rs:1406` | `reconcile_slice` | `exact:read_maps_or_refuse_with_buffers` | `maps_read::read_maps_or_refuse_with_buffers` | - | IN | read_maps_or_refuse_with_buffers \| maps_read::read_maps_or_refuse_with_buffers |
| `src/discovery/engine/scan_orch.rs:1699` | `select_rotation_candidates` | `exact:ObjectKey::of` | `maps::ObjectKey::of` | - | IN | ObjectKey::of \| maps::ObjectKey::of |
| `src/discovery/engine/selection.rs:1505` | `process_selection_record_inner` | `exact:ObjectKey::of` | `maps::ObjectKey::of` | - | IN | ObjectKey::of \| maps::ObjectKey::of |
| `src/discovery/engine/selection.rs:2347` | `selection_mapping_bracket` | `exact:MapIndex::new` | `maps::MapIndex::new` | - | IN | index comparisons |
| `src/discovery/engine/selection.rs:2351` | `selection_mapping_bracket` | `exact:MapIndex::new` | `maps::MapIndex::new` | - | IN | MapIndex::new \| maps::MapIndex::new |
| `src/discovery/identity/file_proofs_keys.rs:520` | `pin_fallback_ranges` | `exact:ObjectKey::of` | `maps::ObjectKey::of` | - | IN | ObjectKey::of \| maps::ObjectKey::of |
| `src/discovery/identity/file_proofs_keys.rs:540` | `pin_proof_ranges` | `exact:ObjectKey::of` | `maps::ObjectKey::of` | - | IN | ObjectKey::of \| maps::ObjectKey::of |
| `src/discovery/identity/file_proofs_keys.rs:707` | `pin_map_files_fallback` | `exact:read_maps_or_refuse` | `maps_read::read_maps_or_refuse` | - | IN | read_maps_or_refuse \| maps_read::read_maps_or_refuse |
| `src/discovery/kernel_identity.rs:827` | `request_keys` | `exact:ObjectKey::of` | `maps::ObjectKey::of` | - | IN | ObjectKey::of \| maps::ObjectKey::of |
| `src/discovery/kernel_identity.rs:846` | `overlay_refused_ranges` | `exact:ObjectKey::of` | `maps::ObjectKey::of` | - | IN | ObjectKey::of \| maps::ObjectKey::of |
| `src/discovery/kernel_identity.rs:1268` | `prove` | `exact:ObjectKey::of` | `maps::ObjectKey::of` | - | IN | ObjectKey::of \| maps::ObjectKey::of |
| `src/discovery/scan/acquire.rs:9` | `<top>` | `exact:maps-consts-def` | `maps_read::MAX_MAPS_BYTES` | - | IN | bounds + ceiling texts |
| `src/discovery/scan/acquire.rs:11` | `<top>` | `exact:maps-consts-def` | `maps_read::MAX_MAP_ENTRIES` | - | IN | maps-consts-def \| maps_read::* (same const) |
| `src/discovery/scan/acquire.rs:30` | `<top>` | `exact:maps-consts-def` | `maps_read::MAPS_CEILING_REASON` | - | IN | maps-consts-def \| maps_read::* (same const) |
| `src/discovery/scan/acquire.rs:33` | `<top>` | `exact:maps-consts-def` | `maps_read::MAPS_ENTRY_CEILING_REASON` | - | IN | maps-consts-def \| maps_read::* (same const) |
| `src/discovery/scan/acquire.rs:772` | `<top>` | `exact:maps-budget-types-def` | `maps_read::MapsReadBuffers` | - | IN | maps-budget-types-def \| maps_read::* (same item) |
| `src/discovery/scan/acquire.rs:784` | `read_maps_with_limits` | `exact:read_maps_with_limits` | `maps_read::read_maps_with_limits` | - | IN | trimmed bytes + reasons |
| `src/discovery/scan/acquire.rs:793` | `read_maps_with_limits` | `exact:read_maps_bytes_with_buffers` | `maps_read::read_maps_with_limits` | - | IN | read_maps_bytes_with_buffers \| maps_read::read_maps_with_limits core (private) (part of the port) |
| `src/discovery/scan/acquire.rs:805` | `read_maps_bytes_with_buffers` | `exact:read_maps_bytes_with_buffers` | `maps_read::read_maps_with_limits` | - | IN | chunked read + ceiling/entry/io/deadline trim rules |
| `src/discovery/scan/acquire.rs:910` | `read_maps_or_refuse` | `exact:read_maps_or_refuse` | `maps_read::read_maps_or_refuse` | - | IN | refuse-whole live snapshot |
| `src/discovery/scan/acquire.rs:916` | `read_maps_or_refuse` | `exact:read_maps_or_refuse_with_buffers` | `maps_read::read_maps_or_refuse_with_buffers` | - | IN | read_maps_or_refuse_with_buffers \| maps_read::read_maps_or_refuse_with_buffers (part of the port) |
| `src/discovery/scan/acquire.rs:921` | `read_maps_or_refuse_with_buffers` | `exact:read_maps_or_refuse_with_buffers` | `maps_read::read_maps_or_refuse_with_buffers` | - | IN | read_maps_or_refuse_with_buffers \| maps_read::read_maps_or_refuse_with_buffers |
| `src/discovery/scan/acquire.rs:927` | `read_maps_or_refuse_with_buffers` | `exact:read_maps_checked` | `maps_read::read_maps_checked` | - | IN | read_maps_checked \| maps_read::read_maps_checked (part of the port) |
| `src/discovery/scan/acquire.rs:928` | `read_maps_or_refuse_with_buffers` | `exact:parse_maps` | `maps::parse_maps` | `parse_maps_matches_the_oracle:oracle::parse_maps:procfs::parse_maps` | IN | parse_maps \| maps::parse_maps (part of the port) |
| `src/discovery/scan/acquire.rs:935` | `<top>` | `exact:maps-budget-types-def` | `maps_read::MapsReadLimits` | - | IN | limits/buffers/budget trait |
| `src/discovery/scan/acquire.rs:954` | `read_maps_checked` | `exact:read_maps_checked` | `maps_read::read_maps_checked` | - | IN | read_maps_checked \| maps_read::read_maps_checked |
| `src/discovery/scan/acquire.rs:968` | `read_maps_checked` | `exact:read_maps_bytes_with_buffers` | `maps_read::read_maps_with_limits` | - | IN | read_maps_bytes_with_buffers \| maps_read::read_maps_with_limits core (private) (part of the port) |
| `src/discovery/scan/acquire.rs:988` | `<top>` | `exact:maps-budget-types-def` | `maps_read::MapsReadBudget` | - | IN | maps-budget-types-def \| maps_read::* (same item) |
| `src/discovery/scan/acquire.rs:1098` | `index_maps_or_refuse` | `exact:MapIndex::new` | `maps::MapIndex::new` | - | IN | lookup |
| `src/discovery/scan/acquire.rs:1707` | `read_and_parse_maps` | `exact:read_maps_with_limits` | `maps_read::read_maps_with_limits` | - | IN | read_maps_with_limits \| maps_read::read_maps_with_limits |
| `src/discovery/scan/acquire.rs:1736` | `read_and_parse_maps` | `exact:parse_maps` | `maps::parse_maps` | `parse_maps_matches_the_oracle:oracle::parse_maps:procfs::parse_maps` | IN | parse_maps \| maps::parse_maps |
| `src/discovery/scan/bracket.rs:64` | `candidate_groups` | `exact:ObjectKey::of` | `maps::ObjectKey::of` | - | IN | ObjectKey::of \| maps::ObjectKey::of |
| `src/discovery/scan/bracket.rs:885` | `scan_view_examined_mode` | `exact:ObjectKey::of` | `maps::ObjectKey::of` | - | IN | ObjectKey::of \| maps::ObjectKey::of |
| `src/discovery/sweep_attribution.rs:1149` | `provider_groups` | `exact:ObjectKey::of` | `maps::ObjectKey::of` | - | IN | ObjectKey::of \| maps::ObjectKey::of |
| `src/discovery/sweep_attribution.rs:1161` | `proof_ranges` | `exact:ObjectKey::of` | `maps::ObjectKey::of` | - | IN | ObjectKey::of \| maps::ObjectKey::of |
| `src/discovery/sweep_attribution.rs:1176` | `usable_path` | `exact:mapped_path` | `maps::mapped_path` | `mapped_path_matches_the_oracle:oracle::mapped_path:procfs::mapped_path` | IN | mapped_path \| maps::mapped_path |
| `src/discovery/sweep_attribution.rs:2445` | `maps` | `exact:read_maps_or_refuse` | `maps_read::read_maps_or_refuse` | - | IN | read_maps_or_refuse \| maps_read::read_maps_or_refuse |
| `src/discovery/sweep_shards.rs:236` | `sweep_maps_serial` | `exact:read_maps_checked` | `maps_read::read_maps_checked` | - | IN | read_maps_checked \| maps_read::read_maps_checked |
| `src/discovery/sweep_shards.rs:237` | `sweep_maps_serial` | `exact:parse_maps` | `maps::parse_maps` | `parse_maps_matches_the_oracle:oracle::parse_maps:procfs::parse_maps` | IN | sharded parse sites |
| `src/discovery/sweep_shards.rs:406` | `record_read` | `exact:read_maps_checked` | `maps_read::read_maps_checked` | - | IN | read_maps_checked \| maps_read::read_maps_checked |
| `src/discovery/sweep_shards.rs:419` | `record_read` | `exact:parse_maps` | `maps::parse_maps` | `parse_maps_matches_the_oracle:oracle::parse_maps:procfs::parse_maps` | IN | parse_maps \| maps::parse_maps |
| `src/discovery/sweep_shards.rs:524` | `replay_one` | `exact:read_maps_checked` | `maps_read::read_maps_checked` | - | IN | read_maps_checked \| maps_read::read_maps_checked |
| `src/discovery/sweep_shards.rs:547` | `replay_one` | `exact:parse_maps` | `maps::parse_maps` | `parse_maps_matches_the_oracle:oracle::parse_maps:procfs::parse_maps` | IN | parse_maps \| maps::parse_maps |
| `src/doctor.rs:1501` | `libc_path_in_maps` | `exact:parse_maps` | `maps::parse_maps` | `parse_maps_matches_the_oracle:oracle::parse_maps:procfs::parse_maps` | IN | maps reads + parse + index |
| `src/doctor.rs:1559` | `static_probe_anchor` | `exact:parse_maps` | `maps::parse_maps` | `parse_maps_matches_the_oracle:oracle::parse_maps:procfs::parse_maps` | IN | parse_maps \| maps::parse_maps |
| `src/doctor.rs:1590` | `assess_target_readability` | `exact:parse_maps` | `maps::parse_maps` | `parse_maps_matches_the_oracle:oracle::parse_maps:procfs::parse_maps` | IN | parse_maps \| maps::parse_maps |
| `src/doctor.rs:1591` | `assess_target_readability` | `exact:MapIndex::new` | `maps::MapIndex::new` | - | IN | MapIndex::new \| maps::MapIndex::new |
| `src/inspect_system/assemble.rs:703` | `retain_refused_to_unselected` | `exact:ObjectKey::of` | `maps::ObjectKey::of` | - | IN | ObjectKey::of \| maps::ObjectKey::of |
| `src/inspect_system/collect.rs:740` | `collect_members_identity` | `exact:ObjectKey::of` | `maps::ObjectKey::of` | - | IN | ObjectKey::of \| maps::ObjectKey::of |
| `src/inventory/dashboard_run.rs:1896` | `module_json` | `exact:Device::from_kdev` | `maps::Device::from_kdev` | - | IN | Device::from_kdev \| maps::Device::from_kdev |
| `src/inventory/present/rows.rs:441` | `unknown_exe_label` | `exact:Device::from_kdev` | `maps::Device::from_kdev` | - | IN | Device::from_kdev \| maps::Device::from_kdev |
| `src/inventory/present/rows.rs:1645` | `render_snapshot_inner` | `exact:Device::from_kdev` | `maps::Device::from_kdev` | - | IN | Device::from_kdev \| maps::Device::from_kdev |
| `src/uretprobe_hazard.rs:956` | `own_text_file_offset` | `exact:parse_maps` | `maps::parse_maps` | `parse_maps_matches_the_oracle:oracle::parse_maps:procfs::parse_maps` | IN | maps parse |

| `src/records/skip.rs:27` | `<top>` | `exact:maps-consts-def` | `maps_read::MAPS_CEILING_REASON` | - | IN | same value as the scan const; records-local port |
| `src/records/skip.rs:30` | `<top>` | `exact:maps-consts-def` | `maps_read::MAPS_ENTRY_CEILING_REASON` | - | IN | same value as the scan const; records-local port |
## 5. `mountinfo` lookups, overlay and table reads

| Site | Symbol | Kind | Target-or-owner | Test-or-dash | IN-or-OUT | Notes |
|------|--------|------|---------------|------------|---------|-------|


| `crates/manifest/src/identity.rs:200` | `fd_mount_id` | `exact:fd_mount_id` | `fdinfo::fdinfo_mnt_id_text` | `fdinfo_matches_strict_and_pins_the_trim_delta:oracle::fd_mount_id_text:fdinfofs::fdinfo_mnt_id_text` | IN | trim in-tree; strict target agrees on kernel text (delta D2) |
| `src/attach/prearm_witness.rs:680` | `calibration_backing_accepted_with` | `exact:upper_rooted_candidate_from_mountinfo` | `mountinfo::upper_rooted_candidate_from_mountinfo` | `pure_lookups_match_the_oracle:oracle_pure::upper_rooted_candidate_from_mountinfo:procfs::upper_rooted_candidate_from_mountinfo` | IN | upper_rooted_candidate_from_mountinfo \| mountinfo::upper_rooted_candidate_from_mountinfo |
| `src/attach/prearm_witness.rs:691` | `calibration_backing_accepted_with` | `exact:lower_rooted_candidates_from_mountinfo` | `mountinfo::lower_rooted_candidates_from_mountinfo` | `pure_lookups_match_the_oracle:oracle_pure::lower_rooted_candidates_from_mountinfo:procfs::lower_rooted_candidates_from_mountinfo` | IN | lower_rooted_candidates_from_mountinfo \| mountinfo::lower_rooted_candidates_from_mountinfo |
| `src/attach/prearm_witness.rs:906` | `start_with` | `exact:read_mountinfo` | `mountinfo::read_mountinfo` | - | IN | read_mountinfo \| mountinfo::read_mountinfo |
| `src/discovery/identity/file_proofs_identity.rs:142` | `filesystem_without_unique_inodes_metered` | `exact:mount_super_options` | `mountinfo::mount_super_options` | `pure_lookups_match_the_oracle:oracle_pure::mount_super_options:procfs::mount_super_options` | IN | mount_super_options \| mountinfo::mount_super_options |
| `src/discovery/identity/file_proofs_identity.rs:169` | `filesystem_without_unique_inodes_metered` | `exact:mount_super_options_for_tmpfs_device` | `mountinfo::mount_super_options_for_tmpfs_device` | `pure_lookups_match_the_oracle:oracle_pure::mount_super_options_for_tmpfs_device:procfs::mount_super_options_for_tmpfs_device` | IN | mount_super_options_for_tmpfs_device \| mountinfo::mount_super_options_for_tmpfs_device |
| `src/discovery/identity/file_proofs_identity.rs:311` | `identity_of` | `exact:read_mountinfo` | `mountinfo::read_mountinfo` | - | IN | read_mountinfo \| mountinfo::read_mountinfo |
| `src/discovery/identity/file_proofs_mounts.rs:21` | `mount_super_options_for_tmpfs_device` | `exact:mount_super_options_for_tmpfs_device` | `mountinfo::mount_super_options_for_tmpfs_device` | `pure_lookups_match_the_oracle:oracle_pure::mount_super_options_for_tmpfs_device:procfs::mount_super_options_for_tmpfs_device` | IN | mount_super_options_for_tmpfs_device \| mountinfo::mount_super_options_for_tmpfs_device |
| `src/discovery/identity/file_proofs_mounts.rs:28` | `mount_super_options_for_tmpfs_device` | `exact:tmpfs_row_super_options_for_device` | `mountinfo::mount_super_options_for_tmpfs_device` | `pure_lookups_match_the_oracle:oracle_pure::mount_super_options_for_tmpfs_device:procfs::mount_super_options_for_tmpfs_device` | IN | tmpfs_row_super_options_for_device \| mountinfo::mount_super_options_for_tmpfs_device (consolidated) (part of the port) |
| `src/discovery/identity/file_proofs_mounts.rs:35` | `tmpfs_row_super_options_for_device` | `exact:tmpfs_row_super_options_for_device` | `mountinfo::mount_super_options_for_tmpfs_device` | `pure_lookups_match_the_oracle:oracle_pure::mount_super_options_for_tmpfs_device:procfs::mount_super_options_for_tmpfs_device` | IN | tmpfs_row_super_options_for_device \| mountinfo::mount_super_options_for_tmpfs_device (consolidated) |
| `src/discovery/identity/file_proofs_mounts.rs:57` | `mount_super_options` | `exact:mount_super_options` | `mountinfo::mount_super_options` | `pure_lookups_match_the_oracle:oracle_pure::mount_super_options:procfs::mount_super_options` | IN | super-options by mount id |
| `src/discovery/identity/file_proofs_open.rs:122` | `identity_in_cached_table` | `exact:read_mountinfo` | `mountinfo::read_mountinfo` | - | IN | read_mountinfo \| mountinfo::read_mountinfo |
| `src/discovery/identity/file_proofs_open.rs:232` | `learned_retry_maps_key` | `exact:read_mountinfo` | `mountinfo::read_mountinfo` | - | IN | read_mountinfo \| mountinfo::read_mountinfo |
| `src/discovery/identity/manifest_pin.rs:246` | `identity_of_in_loader_table_with_verifier` | `exact:read_mountinfo` | `mountinfo::read_mountinfo` | - | IN | read_mountinfo \| mountinfo::read_mountinfo |
| `src/discovery/identity/manifest_pin_read.rs:262` | `pin_manifest_objects_with_read_policy` | `exact:read_mountinfo` | `mountinfo::read_mountinfo` | - | IN | read_mountinfo \| mountinfo::read_mountinfo |
| `src/discovery/identity/prearm_pin.rs:21` | `read_mountinfo_for_prearm` | `exact:read_mountinfo` | `mountinfo::read_mountinfo` | - | IN | read_mountinfo \| mountinfo::read_mountinfo |
| `src/discovery/identity/scanned_bind_modules.rs:749` | `pin_scanned_object_inner` | `exact:lower_candidates_from_mountinfo` | `mountinfo::lower_candidates_from_mountinfo` | `pure_lookups_match_the_oracle:oracle_pure::lower_candidates_from_mountinfo:procfs::lower_candidates_from_mountinfo` | IN | lower_candidates_from_mountinfo \| mountinfo::lower_candidates_from_mountinfo |
| `src/discovery/scan/acquire.rs:13` | `<top>` | `exact:mountinfo-consts-def` | `mountinfo::MAX_MOUNTINFO_BYTES` | - | IN | bounds, strides, ceiling texts |
| `src/discovery/scan/acquire.rs:15` | `<top>` | `exact:mountinfo-consts-def` | `mountinfo::MAX_MOUNTINFO_ENTRIES` | - | IN | mountinfo-consts-def \| mountinfo::* (same const) |
| `src/discovery/scan/acquire.rs:21` | `<top>` | `exact:mountinfo-consts-def` | `mountinfo::MOUNTINFO_STRIDE` | - | IN | mountinfo-consts-def \| mountinfo::* (same const) |
| `src/discovery/scan/acquire.rs:28` | `<top>` | `exact:mountinfo-consts-def` | `mountinfo::MOUNTINFO_BYTE_STRIDE` | - | IN | mountinfo-consts-def \| mountinfo::* (same const) |
| `src/discovery/scan/acquire.rs:36` | `<top>` | `exact:mountinfo-consts-def` | `mountinfo::MOUNTINFO_CEILING_REASON` | - | IN | mountinfo-consts-def \| mountinfo::* (same const) |
| `src/discovery/scan/acquire.rs:39` | `<top>` | `exact:mountinfo-consts-def` | `mountinfo::MOUNTINFO_ENTRY_CEILING_REASON` | - | IN | mountinfo-consts-def \| mountinfo::* (same const) |
| `src/discovery/scan/acquire.rs:68` | `<top>` | `exact:Mountinfo-types-def` | `mountinfo::read_mountinfo_resumable_with` | - | IN | incremental UTF-8 validator consolidated |
| `src/discovery/scan/acquire.rs:110` | `read_mountinfo` | `exact:read_mountinfo` | `mountinfo::read_mountinfo` | - | IN | one-shot + resumable table reads |
| `src/discovery/scan/acquire.rs:114` | `read_mountinfo` | `exact:read_mountinfo_with` | `mountinfo::read_mountinfo_with` | - | IN | read_mountinfo_with \| mountinfo::read_mountinfo_with (part of the port) |
| `src/discovery/scan/acquire.rs:122` | `read_mountinfo_with` | `exact:read_mountinfo_with` | `mountinfo::read_mountinfo_with` | - | IN | read_mountinfo_with \| mountinfo::read_mountinfo_with |
| `src/discovery/scan/acquire.rs:128` | `read_mountinfo_with` | `exact:MountinfoProgress-use` | `mountinfo::MountinfoProgress` | - | IN | MountinfoProgress-use \| mountinfo::MountinfoProgress (part of the port) |
| `src/discovery/scan/acquire.rs:129` | `read_mountinfo_with` | `exact:read_mountinfo_pass` | `mountinfo::read_mountinfo_with` | - | IN | read_mountinfo_pass \| driver call consolidated into ported mountinfo::read_mountinfo_with |
| `src/discovery/scan/acquire.rs:135` | `read_mountinfo_with` | `exact:MountinfoBound-variant` | `mountinfo::read_mountinfo_with` | - | IN | bound arg (part of the port) |
| `src/discovery/scan/acquire.rs:137` | `read_mountinfo_with` | `exact:MountinfoStep-variant` | `mountinfo::MountinfoStep` | - | IN | MountinfoStep-variant \| mountinfo::MountinfoStep (part of the port) |
| `src/discovery/scan/acquire.rs:139` | `read_mountinfo_with` | `exact:MountinfoStep-variant` | `mountinfo::MountinfoStep` | - | IN | MountinfoStep-variant \| mountinfo::MountinfoStep (part of the port) |
| `src/discovery/scan/acquire.rs:141` | `read_mountinfo_with` | `exact:MountinfoStep-variant` | `mountinfo::MountinfoStep` | - | IN | MountinfoStep-variant \| mountinfo::MountinfoStep (part of the port) |
| `src/discovery/scan/acquire.rs:149` | `read_mountinfo_resumable` | `exact:read_mountinfo_resumable` | `mountinfo::read_mountinfo_resumable` | - | IN | read_mountinfo_resumable \| mountinfo::read_mountinfo_resumable |
| `src/discovery/scan/acquire.rs:154` | `read_mountinfo_resumable` | `exact:read_mountinfo_resumable_with` | `mountinfo::read_mountinfo_resumable_with` | - | IN | read_mountinfo_resumable_with \| mountinfo::read_mountinfo_resumable_with (part of the port) |
| `src/discovery/scan/acquire.rs:163` | `read_mountinfo_resumable_with` | `exact:read_mountinfo_resumable_with` | `mountinfo::read_mountinfo_resumable_with` | - | IN | read_mountinfo_resumable_with \| mountinfo::read_mountinfo_resumable_with |
| `src/discovery/scan/acquire.rs:170` | `read_mountinfo_resumable_with` | `exact:read_mountinfo_pass` | `mountinfo::read_mountinfo_resumable_with` | - | IN | read_mountinfo_pass \| driver call consolidated into ported mountinfo::read_mountinfo_resumable_with |
| `src/discovery/scan/acquire.rs:176` | `read_mountinfo_resumable_with` | `exact:MountinfoBound-variant` | `mountinfo::read_mountinfo_resumable_with` | - | IN | bound arg (part of the port) |
| `src/discovery/scan/acquire.rs:184` | `<top>` | `exact:Mountinfo-types-def` | `mountinfo::MountinfoProgress` | - | IN | progress/step/validator/park rule |
| `src/discovery/scan/acquire.rs:227` | `<top>` | `exact:Mountinfo-types-def` | `mountinfo::MountinfoStep` | - | IN | Mountinfo-types-def \| mountinfo::* (same item) |
| `src/discovery/scan/acquire.rs:244` | `<top>` | `exact:Mountinfo-types-def` | `mountinfo::read_mountinfo_resumable_with` | - | IN | bound selection consolidated into one-shot/resumable split |
| `src/discovery/scan/acquire.rs:260` | `mountinfo_stop_parks` | `exact:mountinfo_stop_parks` | `mountinfo::read_mountinfo_resumable_with` | - | IN | stop classifier consolidated |
| `src/discovery/scan/acquire.rs:276` | `scan_mountinfo_segment` | `exact:scan_mountinfo_segment` | `mountinfo::read_mountinfo_resumable_with` | - | IN | scan_mountinfo_segment \| mountinfo::read_mountinfo_resumable_with (consolidated) |
| `src/discovery/scan/acquire.rs:379` | `drain_mountinfo_segment` | `exact:drain_mountinfo_segment` | `mountinfo::read_mountinfo_resumable_with` | - | IN | drain_mountinfo_segment \| mountinfo::read_mountinfo_resumable_with (consolidated) |
| `src/discovery/scan/acquire.rs:476` | `drain_mountinfo_segment` | `exact:MountinfoBound-variant` | `mountinfo::read_mountinfo_resumable_with` | - | IN | bound check (superseded with the in-tree pass) |
| `src/discovery/scan/acquire.rs:481` | `drain_mountinfo_segment` | `exact:MountinfoStep-variant` | `mountinfo::MountinfoStep` | - | IN | MountinfoStep-variant \| mountinfo::MountinfoStep (part of the port) |
| `src/discovery/scan/acquire.rs:486` | `read_mountinfo_pass` | `exact:read_mountinfo_pass` | `mountinfo::read_mountinfo_resumable_with` | - | IN | stride-charged pass core; consolidated into resumable_with; orphaned when ported callers switch |
| `src/discovery/scan/acquire.rs:504` | `read_mountinfo_pass` | `exact:MountinfoBound-variant` | `mountinfo::read_mountinfo_resumable_with` | - | IN | bound match (superseded with the in-tree pass) |
| `src/discovery/scan/acquire.rs:505` | `read_mountinfo_pass` | `exact:MountinfoBound-variant` | `mountinfo::read_mountinfo_resumable_with` | - | IN | bound match (superseded with the in-tree pass) |
| `src/discovery/scan/acquire.rs:513` | `read_mountinfo_pass` | `exact:MountinfoBound-variant` | `mountinfo::read_mountinfo_resumable_with` | - | IN | bound match (superseded with the in-tree pass) |
| `src/discovery/scan/acquire.rs:514` | `read_mountinfo_pass` | `exact:MountinfoBound-variant` | `mountinfo::read_mountinfo_resumable_with` | - | IN | bound match (superseded with the in-tree pass) |
| `src/discovery/scan/acquire.rs:514` | `read_mountinfo_pass` | `exact:mountinfo_stop_parks` | `mountinfo::read_mountinfo_resumable_with` | - | IN | superseded with the in-tree pass |
| `src/discovery/scan/acquire.rs:515` | `read_mountinfo_pass` | `exact:MountinfoStep-variant` | `mountinfo::MountinfoStep` | - | IN | superseded with the in-tree pass |
| `src/discovery/scan/acquire.rs:517` | `read_mountinfo_pass` | `exact:MountinfoBound-variant` | `mountinfo::read_mountinfo_resumable_with` | - | IN | bound match (superseded with the in-tree pass) |
| `src/discovery/scan/acquire.rs:529` | `read_mountinfo_pass` | `exact:scan_mountinfo_segment` | `mountinfo::read_mountinfo_resumable_with` | - | IN | superseded with the in-tree pass |
| `src/discovery/scan/acquire.rs:533` | `read_mountinfo_pass` | `exact:drain_mountinfo_segment` | `mountinfo::read_mountinfo_resumable_with` | - | IN | superseded with the in-tree pass |
| `src/discovery/scan/acquire.rs:558` | `read_mountinfo_pass` | `exact:MountinfoBound-variant` | `mountinfo::read_mountinfo_resumable_with` | - | IN | bound check (superseded with the in-tree pass) |
| `src/discovery/scan/acquire.rs:630` | `read_mountinfo_pass` | `exact:MountinfoStep-variant` | `mountinfo::MountinfoStep` | - | IN | superseded with the in-tree pass |
| `src/discovery/scan/acquire.rs:646` | `read_mountinfo_pass` | `exact:scan_mountinfo_segment` | `mountinfo::read_mountinfo_resumable_with` | - | IN | superseded with the in-tree pass |
| `src/discovery/scan/acquire.rs:650` | `read_mountinfo_pass` | `exact:drain_mountinfo_segment` | `mountinfo::read_mountinfo_resumable_with` | - | IN | superseded with the in-tree pass |
| `src/discovery/scan/acquire.rs:1616` | `lower_candidates` | `exact:lower_candidates_from_mountinfo` | `mountinfo::lower_candidates_from_mountinfo` | `pure_lookups_match_the_oracle:oracle_pure::lower_candidates_from_mountinfo:procfs::lower_candidates_from_mountinfo` | IN | lower_candidates_from_mountinfo \| mountinfo::lower_candidates_from_mountinfo |
| `src/discovery/scan/witness.rs:986` | `unescape_mountinfo_field` | `exact:unescape_mountinfo_field` | `mountinfo::unescape_field` | `unescape_shapes_match_including_the_overflow_edge:oracle_pure::unescape_mountinfo_field:procfs::unescape_field` | IN | 4-sequence string unescape |
| `src/discovery/scan/witness.rs:1002` | `overlay_row_for` | `exact:overlay_row_for` | `mountinfo::upper_rooted_candidate_from_mountinfo` | `pure_lookups_match_the_oracle:oracle_pure::upper_rooted_candidate_from_mountinfo:procfs::upper_rooted_candidate_from_mountinfo` | IN | covering-row + layer stack parse |
| `src/discovery/scan/witness.rs:1020` | `overlay_row_for` | `exact:unescape_mountinfo_field` | `mountinfo::unescape_field` | `unescape_shapes_match_including_the_overflow_edge:oracle_pure::unescape_mountinfo_field:procfs::unescape_field` | IN | unescape_mountinfo_field \| mountinfo::unescape_field (part of the port) |
| `src/discovery/scan/witness.rs:1075` | `lower_candidates_from_mountinfo` | `exact:lower_candidates_from_mountinfo` | `mountinfo::lower_candidates_from_mountinfo` | `pure_lookups_match_the_oracle:oracle_pure::lower_candidates_from_mountinfo:procfs::lower_candidates_from_mountinfo` | IN | layer path resolution |
| `src/discovery/scan/witness.rs:1079` | `lower_candidates_from_mountinfo` | `exact:lower_rooted_candidates_from_mountinfo` | `mountinfo::lower_rooted_candidates_from_mountinfo` | `pure_lookups_match_the_oracle:oracle_pure::lower_rooted_candidates_from_mountinfo:procfs::lower_rooted_candidates_from_mountinfo` | IN | lower_rooted_candidates_from_mountinfo \| mountinfo::lower_rooted_candidates_from_mountinfo (part of the port) |
| `src/discovery/scan/witness.rs:1090` | `lower_rooted_candidates_from_mountinfo` | `exact:lower_rooted_candidates_from_mountinfo` | `mountinfo::lower_rooted_candidates_from_mountinfo` | `pure_lookups_match_the_oracle:oracle_pure::lower_rooted_candidates_from_mountinfo:procfs::lower_rooted_candidates_from_mountinfo` | IN | lower_rooted_candidates_from_mountinfo \| mountinfo::lower_rooted_candidates_from_mountinfo |
| `src/discovery/scan/witness.rs:1094` | `lower_rooted_candidates_from_mountinfo` | `exact:overlay_row_for` | `mountinfo::lower_rooted_candidates_from_mountinfo` | `pure_lookups_match_the_oracle:oracle_pure::lower_rooted_candidates_from_mountinfo:procfs::lower_rooted_candidates_from_mountinfo` | IN | overlay_row_for \| mountinfo::upper/lower_rooted_candidate_from_mountinfo (consolidated) (part of the port) |
| `src/discovery/scan/witness.rs:1097` | `lower_rooted_candidates_from_mountinfo` | `exact:overlay_lowerdirs` | `mountinfo::lower_rooted_candidates_from_mountinfo` | `pure_lookups_match_the_oracle:oracle_pure::lower_rooted_candidates_from_mountinfo:procfs::lower_rooted_candidates_from_mountinfo` | IN | overlay_lowerdirs \| mountinfo::lower_rooted_candidates_from_mountinfo (consolidated) (part of the port) |
| `src/discovery/scan/witness.rs:1119` | `overlay_upperdir` | `exact:overlay_upperdir` | `mountinfo::upper_rooted_candidate_from_mountinfo` | `pure_lookups_match_the_oracle:oracle_pure::upper_rooted_candidate_from_mountinfo:procfs::upper_rooted_candidate_from_mountinfo` | IN | overlay_upperdir \| mountinfo::upper_rooted_candidate_from_mountinfo (consolidated) |
| `src/discovery/scan/witness.rs:1124` | `overlay_upperdir` | `exact:unescape_mountinfo_field` | `mountinfo::unescape_field` | `unescape_shapes_match_including_the_overflow_edge:oracle_pure::unescape_mountinfo_field:procfs::unescape_field` | IN | unescape_mountinfo_field \| mountinfo::unescape_field (part of the port) |
| `src/discovery/scan/witness.rs:1131` | `overlay_lowerdirs` | `exact:overlay_lowerdirs` | `mountinfo::lower_rooted_candidates_from_mountinfo` | `pure_lookups_match_the_oracle:oracle_pure::lower_rooted_candidates_from_mountinfo:procfs::lower_rooted_candidates_from_mountinfo` | IN | overlay_lowerdirs \| mountinfo::lower_rooted_candidates_from_mountinfo (consolidated) |
| `src/discovery/scan/witness.rs:1157` | `overlay_lowerdirs` | `exact:unescape_mountinfo_field` | `mountinfo::unescape_field` | `unescape_shapes_match_including_the_overflow_edge:oracle_pure::unescape_mountinfo_field:procfs::unescape_field` | IN | unescape_mountinfo_field \| mountinfo::unescape_field (part of the port) |
| `src/discovery/scan/witness.rs:1163` | `overlay_lowerdirs` | `exact:unescape_mountinfo_field` | `mountinfo::unescape_field` | `unescape_shapes_match_including_the_overflow_edge:oracle_pure::unescape_mountinfo_field:procfs::unescape_field` | IN | unescape_mountinfo_field \| mountinfo::unescape_field (part of the port) |
| `src/discovery/scan/witness.rs:1175` | `upper_rooted_candidate_from_mountinfo` | `exact:upper_rooted_candidate_from_mountinfo` | `mountinfo::upper_rooted_candidate_from_mountinfo` | `pure_lookups_match_the_oracle:oracle_pure::upper_rooted_candidate_from_mountinfo:procfs::upper_rooted_candidate_from_mountinfo` | IN | upper_rooted_candidate_from_mountinfo \| mountinfo::upper_rooted_candidate_from_mountinfo |
| `src/discovery/scan/witness.rs:1179` | `upper_rooted_candidate_from_mountinfo` | `exact:overlay_row_for` | `mountinfo::upper_rooted_candidate_from_mountinfo` | `pure_lookups_match_the_oracle:oracle_pure::upper_rooted_candidate_from_mountinfo:procfs::upper_rooted_candidate_from_mountinfo` | IN | overlay_row_for \| mountinfo::upper/lower_rooted_candidate_from_mountinfo (consolidated) (part of the port) |
| `src/discovery/scan/witness.rs:1180` | `upper_rooted_candidate_from_mountinfo` | `exact:overlay_upperdir` | `mountinfo::upper_rooted_candidate_from_mountinfo` | `pure_lookups_match_the_oracle:oracle_pure::upper_rooted_candidate_from_mountinfo:procfs::upper_rooted_candidate_from_mountinfo` | IN | overlay_upperdir \| mountinfo::upper_rooted_candidate_from_mountinfo (consolidated) (part of the port) |
| `src/fanotify.rs:1030` | `mounts_for_marks` | `exact:unescape_mountinfo` | `mountinfo::unescape_octal` | `unescape_shapes_match_including_the_overflow_edge:oracle_pure::unescape_mountinfo:procfs::unescape_octal` | IN | unescape_mountinfo \| mountinfo::unescape_octal (renamed) |
| `src/fanotify.rs:1052` | `mounts_for_marks` | `exact:parse_mount_identity` | `mountinfo::mount_identity_pair` | `pure_lookups_match_the_oracle:oracle_pure::parse_mount_identity:procfs::mount_identity_pair` | IN | parse_mount_identity \| mountinfo::mount_identity_pair (renamed, MountIdDev) |
| `src/fanotify.rs:1064` | `parse_mount_identity` | `exact:parse_mount_identity` | `mountinfo::mount_identity_pair` | `pure_lookups_match_the_oracle:oracle_pure::parse_mount_identity:procfs::mount_identity_pair` | IN | `(mount id, major:minor)` pair |
| `src/fanotify.rs:1074` | `unescape_mountinfo` | `exact:unescape_mountinfo` | `mountinfo::unescape_octal` | `unescape_shapes_match_including_the_overflow_edge:oracle_pure::unescape_mountinfo:procfs::unescape_octal` | IN | generic octal byte-exact unescape (renamed) |
| `src/process.rs:569` | `parked_mount_table_charge` | `exact:MountinfoProgress-use` | `mountinfo::MountinfoProgress` | - | IN | MountinfoProgress-use \| mountinfo::MountinfoProgress |
| `src/process.rs:598` | `park_mount_table` | `exact:MountinfoProgress-use` | `mountinfo::MountinfoProgress` | - | IN | MountinfoProgress-use \| mountinfo::MountinfoProgress |
| `src/process.rs:645` | `read_view_mountinfo_resumable` | `exact:MountinfoProgress-use` | `mountinfo::MountinfoProgress` | - | IN | MountinfoProgress-use \| mountinfo::MountinfoProgress |
| `src/process.rs:648` | `read_view_mountinfo_resumable` | `exact:read_mountinfo_resumable` | `mountinfo::read_mountinfo_resumable` | - | IN | read_mountinfo_resumable \| mountinfo::read_mountinfo_resumable |
| `src/process.rs:649` | `read_view_mountinfo_resumable` | `exact:MountinfoStep-variant` | `mountinfo::MountinfoStep` | - | IN | MountinfoStep-variant \| mountinfo::MountinfoStep |
| `src/process.rs:661` | `read_view_mountinfo_resumable` | `exact:MountinfoStep-variant` | `mountinfo::MountinfoStep` | - | IN | MountinfoStep-variant \| mountinfo::MountinfoStep |
| `src/process.rs:664` | `read_view_mountinfo_resumable` | `exact:MountinfoProgress-use` | `mountinfo::MountinfoProgress` | - | IN | MountinfoProgress-use \| mountinfo::MountinfoProgress |
| `src/process.rs:672` | `read_view_mountinfo_resumable` | `exact:MountinfoStep-variant` | `mountinfo::MountinfoStep` | - | IN | MountinfoStep-variant \| mountinfo::MountinfoStep |
| `src/process.rs:702` | `read_view_mountinfo` | `exact:read_mountinfo` | `mountinfo::read_mountinfo` | - | IN | read_mountinfo \| mountinfo::read_mountinfo |
| `src/process.rs:816` | `open_then_mountinfo_checked` | `exact:read_mountinfo` | product callback parameter; callers pass crate-backed closures | - | OUT | read_mountinfo \| callback parameter; callers pass crate-backed closures |
| `src/process.rs:821` | `open_then_mountinfo_checked` | `exact:read_mountinfo` | `mountinfo::read_mountinfo` | - | IN | read_mountinfo \| mountinfo::read_mountinfo |
| `src/records/skip.rs:33` | `<top>` | `exact:mountinfo-consts-def` | `mountinfo::MOUNTINFO_CEILING_REASON` | - | IN | same value as the scan const; records-local port |
| `src/records/skip.rs:36` | `<top>` | `exact:mountinfo-consts-def` | `mountinfo::MOUNTINFO_ENTRY_CEILING_REASON` | - | IN | same value as the scan const; records-local port |
| `src/discovery/d4_*` mountinfo | fixtures | TEST (blanket) |
## 6. Metered primitives

| Site | Symbol | Kind | Target-or-owner | Test-or-dash | IN-or-OUT | Notes |
|------|--------|------|---------------|------------|---------|-------|

| `src/discovery/identity/file_proofs_identity.rs:111` | `filesystem_without_unique_inodes_metered` | `exact:fstatfs` | `metered::fstatfs` | - | IN | metered fstatfs via admit |
| `src/discovery/identity/file_proofs_identity.rs:159` | `filesystem_without_unique_inodes_metered` | `exact:metered-fstat` | `metered::fstat` | - | IN | metered-fstat \| metered::fstat |
| `src/discovery/identity/file_proofs_identity.rs:191` | `metered_find_line` | `exact:find_line` | `metered::find_line` | - | IN | find_line \| metered::find_line |
| `src/discovery/scan/acquire.rs:1132` | `replay_read_at` | `exact:pread_once` | `metered::pread_once` | - | IN | pread_once \| metered::pread_once |
| `src/discovery/scan/acquire.rs:1236` | `exe_link` | `exact:readlink_once` | `metered::readlink_once` | - | IN | metered readlink_once of exe link |
| `src/discovery/scan/bracket.rs:294` | `resume_view_exec` | `exact:LinkRead-variant` | `metered::LinkRead` | - | IN | LinkRead-variant \| metered::LinkRead |
| `src/discovery/scan/bracket.rs:295` | `resume_view_exec` | `exact:LinkRead-variant` | `metered::LinkRead` | - | IN | LinkRead-variant \| metered::LinkRead |
| `src/discovery/scan/cache.rs:1457` | `cursor_file_key_for` | `exact:metered-fstat` | `metered::fstat` | - | IN | metered-fstat \| metered::fstat |
| `src/fanotify.rs:1924` | `read_mount_table` | `exact:MeteredFile-open` | `metered::MeteredFile::open` | - | IN | MeteredFile-open \| metered::MeteredFile::open/directory |
| `src/process.rs:1148` | `metered_closing_proof` | `exact:stat_path` | `metered::stat_path` | - | IN | metered ns stat |
| `src/process.rs:1154` | `metered_closing_proof` | `exact:Unproven-routing` | `metered::Unproven::entry_absent` | - | IN | Unproven-routing \| error::ProcError::entry_absent/denied |
| `src/process.rs:1156` | `metered_closing_proof` | `exact:Unproven-routing` | `metered::Unproven::denied` | - | IN | Unproven-routing \| error::ProcError::entry_absent/denied |
| `src/process.rs:1369` | `metered_start_time` | `exact:metered_start_time` | `metered::metered_start_time` | - | IN | metered_start_time \| metered::metered_start_time |
| `src/process.rs:1377` | `metered_start_time` | `exact:read_record` | `metered::read_record` | - | IN | `read_record` for the start-time proof |
| `src/process.rs:1380` | `metered_start_time` | `exact:Unproven-ctor` | `metered::Unproven::new` | - | IN | Unproven-ctor \| metered::Unproven::new/invalid (part of the port) |
| `src/process.rs:1398` | `metered_pid_generation` | `exact:metered_start_time` | `metered::metered_start_time` | - | IN | metered_start_time \| metered::metered_start_time |
| `src/process.rs:1401` | `metered_pid_generation` | `exact:pid_absent` | `metered::pid_absent` | - | IN | pid_absent \| metered::pid_absent |
| `src/process.rs:2087` | `metered_generation` | `exact:poll_ready_once` | `metered::poll_ready_once` | - | IN | poll_ready_once \| metered::poll_ready_once |
| `src/process/metered_io.rs:144` | `native` | `exact:metered-native` | product dispatch dissolved into per-primitive errno handling; recording moves to cfg(test) hooks — no single replacement item | - | OUT | metered-native \| errno core inlined per primitive; recording via metered::syscall_test::issue |
| `src/process/metered_io.rs:162` | `c_path` | `exact:c_path-def` | product private helper mirrored by the crate's private copy; not a switch-over site | - | OUT | c_path-def \| metered::c_path (private) |
| `src/process/metered_io.rs:163` | `c_path` | `exact:Unproven-ctor` | `metered::Unproven` | - | IN | Unproven::invalid construction (part of the port) |
| `src/process/metered_io.rs:188` | `open` | `exact:NativeOp-variant` | `metered::NativeOp` | - | IN | NativeOp-variant \| metered::NativeOp (part of the port) |
| `src/process/metered_io.rs:188` | `open` | `exact:metered-native` | `metered::MeteredFile::open` | - | IN | dispatch part of the ported open |
| `src/process/metered_io.rs:209` | `directory` | `exact:NativeOp-variant` | `metered::NativeOp` | - | IN | NativeOp-variant \| metered::NativeOp (part of the port) |
| `src/process/metered_io.rs:209` | `directory` | `exact:metered-native` | `metered::MeteredFile::directory` | - | IN | dispatch part of the ported directory open |
| `src/process/metered_io.rs:229` | `getdents` | `exact:NativeOp-variant` | `metered::NativeOp` | - | IN | NativeOp-variant \| metered::NativeOp (part of the port) |
| `src/process/metered_io.rs:229` | `getdents` | `exact:metered-native` | `metered::MeteredFile::getdents` | - | IN | dispatch part of the ported getdents |
| `src/process/metered_io.rs:246` | `read` | `exact:NativeOp-variant` | `metered::NativeOp` | - | IN | NativeOp-variant \| metered::NativeOp (part of the port) |
| `src/process/metered_io.rs:246` | `read` | `exact:metered-native` | `metered::MeteredFile::read` | - | IN | dispatch part of the ported read |
| `src/process/metered_io.rs:259` | `drop` | `exact:NativeOp-variant` | `metered::NativeOp` | - | IN | NativeOp-variant \| metered::NativeOp (part of the port) |
| `src/process/metered_io.rs:259` | `drop` | `exact:metered-native` | `metered::MeteredFile` | - | IN | close-on-drop part of the ported type |
| `src/process/metered_io.rs:264` | `<top>` | `exact:MAX_ROW_BYTES-def` | `metered::MAX_ROW_BYTES` | - | IN | MAX_ROW_BYTES-def \| metered::MAX_ROW_BYTES |
| `src/process/metered_io.rs:274` | `find_line` | `exact:find_line` | `metered::find_line` | - | IN | find_line \| metered::find_line |
| `src/process/metered_io.rs:279` | `find_line` | `exact:MeteredFile-open` | `metered::MeteredFile::open` | - | IN | MeteredFile-open \| metered::MeteredFile::open/directory (part of the port) |
| `src/process/metered_io.rs:303` | `find_line` | `exact:Unproven-ctor` | `metered::Unproven` | - | IN | Unproven::invalid construction (part of the port) |
| `src/process/metered_io.rs:310` | `find_line` | `exact:Unproven-ctor` | `metered::Unproven` | - | IN | Unproven::invalid construction (part of the port) |
| `src/process/metered_io.rs:326` | `find_line` | `exact:Unproven-ctor` | `metered::Unproven` | - | IN | Unproven::invalid construction (part of the port) |
| `src/process/metered_io.rs:336` | `read_record` | `exact:read_record` | `metered::read_record` | - | IN | read_record \| metered::read_record |
| `src/process/metered_io.rs:341` | `read_record` | `exact:MeteredFile-open` | `metered::MeteredFile::open` | - | IN | MeteredFile-open \| metered::MeteredFile::open/directory (part of the port) |
| `src/process/metered_io.rs:356` | `read_record` | `exact:Unproven-ctor` | `metered::Unproven` | - | IN | Unproven::invalid construction (part of the port) |
| `src/process/metered_io.rs:374` | `readlink_once` | `exact:readlink_once` | `metered::readlink_once` | - | IN | readlink_once \| metered::readlink_once |
| `src/process/metered_io.rs:376` | `readlink_once` | `exact:LinkRead-variant` | `metered::LinkRead` | - | IN | LinkRead-variant \| metered::LinkRead (part of the port) |
| `src/process/metered_io.rs:385` | `readlink_once` | `exact:NativeOp-variant` | `metered::NativeOp` | - | IN | NativeOp-variant \| metered::NativeOp (part of the port) |
| `src/process/metered_io.rs:385` | `readlink_once` | `exact:metered-native` | `metered::readlink_once` | - | IN | dispatch part of the port |
| `src/process/metered_io.rs:389` | `readlink_once` | `exact:LinkRead-variant` | `metered::LinkRead` | - | IN | LinkRead-variant \| metered::LinkRead (part of the port) |
| `src/process/metered_io.rs:393` | `readlink_once` | `exact:LinkRead-variant` | `metered::LinkRead` | - | IN | LinkRead-variant \| metered::LinkRead (part of the port) |
| `src/process/metered_io.rs:396` | `readlink_once` | `exact:LinkRead-variant` | `metered::LinkRead` | - | IN | LinkRead-variant \| metered::LinkRead (part of the port) |
| `src/process/metered_io.rs:402` | `poll_ready_once` | `exact:poll_ready_once` | `metered::poll_ready_once` | - | IN | poll_ready_once \| metered::poll_ready_once |
| `src/process/metered_io.rs:416` | `poll_ready_once` | `exact:NativeOp-variant` | `metered::NativeOp` | - | IN | NativeOp-variant \| metered::NativeOp (part of the port) |
| `src/process/metered_io.rs:416` | `poll_ready_once` | `exact:metered-native` | `metered::poll_ready_once` | - | IN | dispatch part of the port |
| `src/process/metered_io.rs:429` | `fstat` | `exact:metered-fstat` | `metered::fstat` | - | IN | metered-fstat \| metered::fstat |
| `src/process/metered_io.rs:438` | `fstat` | `exact:NativeOp-variant` | `metered::NativeOp` | - | IN | NativeOp-variant \| metered::NativeOp (part of the port) |
| `src/process/metered_io.rs:438` | `fstat` | `exact:metered-native` | `metered::fstat` | - | IN | dispatch part of the port |
| `src/process/metered_io.rs:450` | `pread_once` | `exact:pread_once` | `metered::pread_once` | - | IN | pread_once \| metered::pread_once |
| `src/process/metered_io.rs:457` | `pread_once` | `exact:Unproven-ctor` | `metered::Unproven` | - | IN | Unproven::invalid construction (part of the port) |
| `src/process/metered_io.rs:467` | `pread_once` | `exact:NativeOp-variant` | `metered::NativeOp` | - | IN | NativeOp-variant \| metered::NativeOp (part of the port) |
| `src/process/metered_io.rs:467` | `pread_once` | `exact:metered-native` | `metered::pread_once` | - | IN | dispatch part of the port |
| `src/process/metered_io.rs:474` | `fstatfs` | `exact:fstatfs` | `metered::fstatfs` | - | IN | fstatfs \| metered::fstatfs |
| `src/process/metered_io.rs:483` | `fstatfs` | `exact:NativeOp-variant` | `metered::NativeOp` | - | IN | NativeOp-variant \| metered::NativeOp (part of the port) |
| `src/process/metered_io.rs:483` | `fstatfs` | `exact:metered-native` | `metered::fstatfs` | - | IN | dispatch part of the port |
| `src/process/metered_io.rs:494` | `stat_path` | `exact:stat_path` | `metered::stat_path` | - | IN | stat_path \| metered::stat_path |
| `src/process/metered_io.rs:505` | `stat_path` | `exact:NativeOp-variant` | `metered::NativeOp` | - | IN | NativeOp-variant \| metered::NativeOp (part of the port) |
| `src/process/metered_io.rs:505` | `stat_path` | `exact:metered-native` | `metered::stat_path` | - | IN | dispatch part of the port |
| `src/process/metered_io.rs:529` | `<top>` | `exact:Statx-def` | `metered::Statx` | - | IN | Statx-def \| metered::Statx |
| `src/process/metered_io.rs:555` | `statx_path` | `exact:statx_path` | `metered::statx_path` | - | IN | statx_path \| metered::statx_path |
| `src/process/metered_io.rs:568` | `statx_path` | `exact:NativeOp-variant` | `metered::NativeOp` | - | IN | NativeOp-variant \| metered::NativeOp (part of the port) |
| `src/process/metered_io.rs:568` | `statx_path` | `exact:metered-native` | `metered::statx_path` | - | IN | dispatch part of the port |
| `src/process/metered_io.rs:587` | `dirent_names` | `exact:dirent_names` | `metered::dirent_names` | - | IN | dirent_names \| metered::dirent_names |
| `src/process/metered_io.rs:613` | `pid_absent` | `exact:pid_absent` | `metered::pid_absent` | - | IN | pid_absent \| metered::pid_absent |
| `src/process/metered_io.rs:618` | `pid_absent` | `exact:Unproven-ctor` | `metered::Unproven` | - | IN | Unproven::invalid construction (part of the port) |
| `src/process/metered_io.rs:624` | `pid_absent` | `exact:NativeOp-variant` | `metered::NativeOp` | - | IN | NativeOp-variant \| metered::NativeOp (part of the port) |
| `src/process/metered_io.rs:624` | `pid_absent` | `exact:metered-native` | `metered::pid_absent` | - | IN | dispatch part of the port |
| `src/process/view_filesystem.rs:241` | `metered_task_ids` | `exact:MeteredFile-open` | `metered::MeteredFile::directory` | - | IN | MeteredFile::directory of task dir |
| `src/process/view_filesystem.rs:270` | `metered_task_ids` | `exact:dirent_names` | `metered::dirent_names` | - | IN | dirent_names \| metered::dirent_names |
| `src/process/view_filesystem.rs:379` | `metered_cold_closing_proof` | `exact:stat_path` | `metered::stat_path` | - | IN | stat_path \| metered::stat_path |
| `src/process/view_filesystem.rs:393` | `metered_cold_closing_proof` | `exact:statx_path` | `metered::statx_path` | - | IN | statx_path \| metered::statx_path |

## 7. `cgroup` file, namespace links, `fdinfo` pid

| Site | Symbol | Kind | Target-or-owner | Test-or-dash | IN-or-OUT | Notes |
|------|--------|------|---------------|------------|---------|-------|

| `crates/manifest/src/identity.rs:207` | `fd_mount_id` | `exact:fdinfo-mntid-strict` | `fdinfo::fdinfo_mnt_id_text` | `fdinfo_matches_strict_and_pins_the_trim_delta:oracle::fd_mount_id_text:fdinfofs::fdinfo_mnt_id_text` | IN | fdinfo-mntid-strict \| fdinfo::fdinfo_mnt_id_text |
| `crates/manifest/src/identity.rs:225` | `mapping_file_key_in_mountinfo` | `exact:fd_mount_id` | `fdinfo::fdinfo_mnt_id_text` | `fdinfo_matches_strict_and_pins_the_trim_delta:oracle::fd_mount_id_text:fdinfofs::fdinfo_mnt_id_text` | IN | trim call; strict target agrees on kernel text (delta D2) |
| `crates/shared/scopekit-cgroup/oracle/src/mem_area.rs:313` | `run_retained` | `exact:cgroup-0sep` | cgroup oracle fixture synthetic cgroup text (stays in oracle harness) | - | OUT | cgroup-0sep \| oracle fixture write |
| `src/app_hint.rs:574` | `cgroup_hint` | `exact:cgroup-0sep` | `cgroup::cgroup_v2_path` | `cgroup_bounded_shape_matches_and_agrees_unbounded_when_small:oracle::cgroup_v2_line:cgroupfs::cgroup_v2_path` | IN | first `0::` line, verbatim |
| `src/app_hint.rs:762` | `read_cgroup_text` | `exact:read_cgroup_text` | `cgroup::read_cgroup_text` | - | IN | `take(65536)` bounded text; restructured pid-based to reader-based |
| `src/app_hint.rs:862` | `sample_for_pid_with_proc_hook` | `exact:read_cgroup_text` | `cgroup::read_cgroup_text` | - | IN | call restructured to open + reader-based read |
| `src/attach/member_stop.rs:70` | `contains` | `exact:parse_cgroup_v2_relative` | `cgroup::cgroup_v2_relative` | `cgroup_bounded_shape_matches_and_agrees_unbounded_when_small:oracle::cgroup_v2_relative:cgroupfs::cgroup_v2_relative` | IN | parse_cgroup_v2_relative \| cgroup::cgroup_v2_relative (renamed) |
| `src/caller_metadata.rs:200` | `workload_label_for_cgroup_path` | `exact:cgroup-0sep` | product synthetic input to the cgroup membership parser | - | OUT | cgroup-0sep \| synthetic input stays app-owned; grammar is shared cgroup membership |
| `src/caller_metadata.rs:271` | `systemd_unit_from_relative_path` | `exact:cgroup-0sep` | product synthetic input to product unit parser (stays) | - | OUT | cgroup-0sep \| synthetic input to product unit parser (stays) |
| `src/discovery/caller_registry/process_identity.rs:267` | `read_cgroup_text` | `exact:read_cgroup_text` | `cgroup::read_cgroup_text` | - | IN | unbounded text; adopts bounded reader-based shape (D3) |
| `src/discovery/caller_registry/process_identity.rs:524` | `cgroup_text` | `exact:read_cgroup_text` | `cgroup::read_cgroup_text` | - | IN | call restructured to open + bounded reader-based read (D3) |
| `src/discovery/identity/file_proofs_identity.rs:132` | `filesystem_without_unique_inodes_metered` | `exact:fdinfo-mntid-strict` | `fdinfo::fdinfo_mnt_id_text` | `fdinfo_matches_strict_and_pins_the_trim_delta:oracle::fd_mount_id_text:fdinfofs::fdinfo_mnt_id_text` | IN | fdinfo-mntid-strict \| fdinfo::fdinfo_mnt_id_text |
| `src/discovery/identity/file_proofs_mounts.rs:208` | `mapping_file_key_in_mountinfo_metered_with` | `exact:fd_mount_id` | `fdinfo::fdinfo_mnt_id_text` | `fdinfo_matches_strict_and_pins_the_trim_delta:oracle::fd_mount_id_text:fdinfofs::fdinfo_mnt_id_text` | IN | trim call; strict target agrees on kernel text (delta D2) |
| `src/discovery/inventory_workload.rs:472` | `count_owned_pidfds` | `exact:fdinfo-Pid` | `fdinfo::fdinfo_pid` | `fdinfo_pid_matches_trim_and_pins_the_split_delta:oracle::fdinfo_pid:fdinfofs::fdinfo_pid` | IN | first-token (split) shape |
| `src/discovery/inventory_workload.rs:585` | `fd_resources_attempt` | `exact:FdinfoPid-signed-live` | `fdinfo::fdinfo_pid_signed` | `fdinfo_signed_pid_preserves_the_census_sentinel:oracle::fdinfo_pid_signed:fdinfofs::fdinfo_pid_signed` | IN | live signed census parse; the existing -1 sentinel is preserved |
| `src/doctor.rs:1750` | `unified_hierarchy` | `exact:cgroup-0sep` | cgroup distinct 0::/ membership predicate (stays) | - | OUT | cgroup-0sep \| distinct 0::/ membership predicate (stays) |
| `src/fanotify.rs:2021` | `mount_identity_of_fd` | `exact:fdinfo-mntid-trim` | `fdinfo::fdinfo_mnt_id_text` | `fdinfo_matches_strict_and_pins_the_trim_delta:oracle::fd_mount_id_text:fdinfofs::fdinfo_mnt_id_text` | IN | fdinfo-mntid-trim \| fdinfo::fdinfo_mnt_id_text (strict; agrees on kernel text, delta D2) |
| `src/fanotify.rs:2617` | `pid_of_pidfd` | `exact:FdinfoPid-live` | `fdinfo::fdinfo_pid` | `fdinfo_pid_matches_trim_and_pins_the_split_delta:oracle::fdinfo_pid:fdinfofs::fdinfo_pid` | IN | live unsigned parse; -1 is rejected |
| `src/pidns.rs:72` | `classify` | `exact:parse_pid_ns_link` | `ns::parse_pid_ns_link` | `ns_pid_shape_matches_exactly:oracle::parse_pid_ns_link:nsfs::parse_pid_ns_link` | IN | parse_pid_ns_link \| ns::parse_pid_ns_link |
| `src/pidns.rs:83` | `parse_pid_ns_link` | `exact:parse_pid_ns_link` | `ns::parse_pid_ns_link` | `ns_pid_shape_matches_exactly:oracle::parse_pid_ns_link:nsfs::parse_pid_ns_link` | IN | `pid:[ino]` strict parse |
| `src/process/view_filesystem.rs:483` | `filesystem_at` | `exact:fdinfo-mntid-trim` | `fdinfo::fdinfo_mnt_id_text` | `fdinfo_matches_strict_and_pins_the_trim_delta:oracle::fd_mount_id_text:fdinfofs::fdinfo_mnt_id_text` | IN | fdinfo-mntid-trim \| fdinfo::fdinfo_mnt_id_text (strict; agrees on kernel text, delta D2) |
| `src/scope.rs:130` | `place` | `exact:parse_cgroup_v2_relative` | `cgroup::cgroup_v2_relative` | `cgroup_bounded_shape_matches_and_agrees_unbounded_when_small:oracle::cgroup_v2_relative:cgroupfs::cgroup_v2_relative` | IN | parse_cgroup_v2_relative \| cgroup::cgroup_v2_relative (renamed) |
| `src/scope.rs:238` | `parse_cgroup_v2_relative` | `exact:parse_cgroup_v2_relative` | `cgroup::cgroup_v2_relative` | `cgroup_bounded_shape_matches_and_agrees_unbounded_when_small:oracle::cgroup_v2_relative:cgroupfs::cgroup_v2_relative` | IN | first `0::` line, one `/` stripped (renamed) |
| `src/scope.rs:240` | `parse_cgroup_v2_relative` | `exact:cgroup-0sep` | `cgroup::cgroup_v2_path` | `cgroup_bounded_shape_matches_and_agrees_unbounded_when_small:oracle::cgroup_v2_line:cgroupfs::cgroup_v2_path` | IN | cgroup-0sep \| cgroup::cgroup_v2_path |
| `src/scope.rs:254` | `observer_run_cgroup_base_from_text` | `exact:parse_cgroup_v2_relative` | `cgroup::cgroup_v2_relative` | `cgroup_bounded_shape_matches_and_agrees_unbounded_when_small:oracle::cgroup_v2_relative:cgroupfs::cgroup_v2_relative` | IN | parse_cgroup_v2_relative \| cgroup::cgroup_v2_relative (renamed) |
| `src/uretprobe_hazard.rs:146` | `current` | `exact:parse_user_ns_link` | `ns::parse_ns_link` | `user_ns_shape_matches_frozen_parse:oracle::parse_user_ns_link:nsfs::parse_ns_link` | IN | parse_user_ns_link \| ns::parse_ns_link + kind == user check |
| `src/userns.rs:96` | `classify` | `exact:parse_user_ns_link` | `ns::parse_ns_link` | `user_ns_shape_matches_frozen_parse:oracle::parse_user_ns_link:nsfs::parse_ns_link` | IN | parse_user_ns_link \| ns::parse_ns_link + kind == user check |
| `src/userns.rs:107` | `parse_user_ns_link` | `exact:parse_user_ns_link` | `ns::parse_ns_link` | `user_ns_shape_matches_frozen_parse:oracle::parse_user_ns_link:nsfs::parse_ns_link` | IN | parse_user_ns_link \| ns::parse_ns_link + kind == user check |

## 8. Exe links, fd census, fd paths, mem, map_files, root, sys, misc

| Site | Symbol | Kind | Target-or-owner | Test-or-dash | IN-or-OUT | Notes |
|------|--------|------|---------------|------------|---------|-------|

| `src/discovery/scan/acquire.rs:7` | `<top>` | `exact:mountinfo-consts-def` | product scan-local chunk const shared by several readers; the ported pass carries its own bound | - | OUT | chunk-size const consumed by the ported pass loop |
| `*_tests.rs`, `*_tests/*`, `*/tests/*`, `*/tests.rs`, `tests/*`, `*_test_support.rs`, `*test_subject.rs`, `d4_*_cells.rs`, `*/test_support/*` | fixtures, polls, oracles in whole-test files; inline `mod tests` spans exempt with counts reported | TEST (blanket; every test-hit file must match) |

## 9. Filesystem-read call sites (API enumeration)

One row per API-call record, sorted by (path, line). Kinds are
`call:<api>:<evidence>`. IN rows name the crate item the call
switches to (test linkage for parser targets); OUT rows name the
owning lane with a reason.

| Site | Symbol | Kind | Target-or-owner | Test-or-dash | IN-or-OUT | Notes |
|------|--------|------|---------------|------------|---------|-------|

| `crates/bpf-multi/src/lib.rs:91` | `bpf` | `call:libc-syscall-bpf:unknown` | ebpf raw bpf() wrapper over runtime command | - | OUT |  |
| `crates/bpf-multi/src/lib.rs:567` | `own_function_offset` | `call:read_to_string:literal` | uprobe-multi own-maps scan for uprobe attach offset | - | OUT |  |
| `crates/bpf-multi/src/lib.rs:568` | `own_function_offset` | `call:read_link:literal` | uprobe-multi own-exe link for uprobe attach | - | OUT |  |
| `crates/bpf-multi/src/lib.rs:706` | `probe_pid_filter_with` | `call:libc-fork:unknown` | ebpf process spawn, no file contact | - | OUT |  |
| `crates/bpf-multi/src/lib.rs:716` | `probe_pid_filter_with` | `call:libc-write:unknown` | product probe report write to held fd | - | OUT |  |
| `crates/bpf-multi/src/lib.rs:717` | `probe_pid_filter_with` | `call:libc-_exit:unknown` | ebpf process termination, no file contact | - | OUT |  |
| `crates/bpf-multi/src/lib.rs:725` | `probe_pid_filter_with` | `call:libc-waitpid:unknown` | ebpf child reap by pid, no file contact | - | OUT |  |
| `crates/bpf-multi/src/lib.rs:742` | `probe_pid_filter_with` | `call:libc-WEXITSTATUS:unknown` | ebpf wait-status decode, no syscall | - | OUT |  |
| `crates/bpf-multi/src/lib.rs:742` | `probe_pid_filter_with` | `call:libc-WIFEXITED:unknown` | ebpf wait-status decode, no syscall | - | OUT |  |
| `crates/bpf-multi/src/lib.rs:759` | `cloexec_pipe` | `call:libc-pipe2:unknown` | ebpf pipe fd plumbing, no path operand | - | OUT |  |
| `crates/bpf-multi/src/lib.rs:772` | `read_handshake` | `call:libc-read:unknown` | ebpf handshake-pipe byte read on held fd | - | OUT |  |
| `crates/discover/src/discover.rs:63` | `sibling_is_usable` | `call:symlink_metadata:unknown` | product discover sandbox path handling | - | OUT |  |
| `crates/discover/src/discover.rs:66` | `sibling_is_usable` | `call:is_file:unknown` | product discover sandbox path handling; pure Metadata predicate on the symlink_metadata above (no I/O) | - | OUT |  |
| `crates/discover/src/discover.rs:75` | `sibling_is_usable` | `call:canonicalize:unknown` | product discover sandbox path handling | - | OUT |  |
| `crates/discover/src/discover.rs:75` | `sibling_is_usable` | `call:is_file:unknown` | product discover sandbox containment probe stats the canonicalized sibling target | - | OUT | Path::is_file on the resolved target (real stat, stays sandbox-side) |
| `crates/discover/src/discover.rs:102` | `preload_sibling_dependencies` | `call:canonicalize:unknown` | product discover sandbox path handling | - | OUT |  |
| `crates/discover/src/discover.rs:276` | `discover_with_budget` | `call:open_object:unknown` | product discover module open via staying wrapper | - | OUT |  |
| `crates/discover/src/discover.rs:360` | `discover_with_budget` | `call:read:literal` | product discover-process maps read with its own budget; helper stays independent | - | OUT | read closure; callee parse switches (exact rows) |
| `crates/discover/src/discover.rs:404` | `read_self_maps` | `call:read:literal` | product discover-process maps read with its own budget; helper stays independent | - | OUT | read closure; callee parse switches (exact rows) |
| `crates/discover/src/discover.rs:412` | `read_self_maps_with` | `call:unresolved:unknown` | product discover self-maps read via injected closure | - | OUT | param closure shadows the fs name (ambiguous resolution, rowed fail-closed); calls the injected reader |
| `crates/discover/src/discover.rs:497` | `provenance_objects` | `call:open_object:unknown` | product discover module open via staying wrapper | - | OUT |  |
| `crates/discover/src/discover.rs:641` | `loaded_module_key_with_probe` | `call:metadata:unknown` | product discover sandbox path handling | - | OUT |  |
| `crates/discover/src/discover.rs:695` | `validated_identity_with_probe` | `call:open_object:unknown` | product discover module open via staying wrapper | - | OUT |  |
| `crates/discover/src/discover.rs:704` | `identity_and_key` | `call:open_object:unknown` | product discover module open via staying wrapper | - | OUT |  |
| `crates/discover/src/discover.rs:872` | `open` | `call:File-open:literal` | mem self-mem open post-privilege-drop; discover-private | - | OUT |  |
| `crates/discover/src/discover.rs:1923` | `stable_selection_maps_with_probe` | `call:open_object:unknown` | product discover module open via staying wrapper | - | OUT |  |
| `crates/discover/src/discover/siblings.rs:25` | `parse_queued` | `call:File-open:unknown` | product discover sandbox path handling | - | OUT |  |
| `crates/discover/src/isolation.rs:593` | `open_rule_path` | `call:libc-open:unknown` | product discover sandbox path handling | - | OUT |  |
| `crates/discover/src/isolation.rs:635` | `open_output_dir` | `call:libc-open:unknown` | product discover sandbox path handling | - | OUT |  |
| `crates/discover/src/isolation.rs:644` | `open_output_dir` | `call:is_dir:unknown` | product discover sandbox path handling; pure FileType predicate on symlink_metadata (no I/O) | - | OUT |  |
| `crates/discover/src/isolation.rs:644` | `open_output_dir` | `call:symlink_metadata:unknown` | product discover sandbox path handling | - | OUT |  |
| `crates/discover/src/isolation.rs:668` | `open_output_dir` | `call:read_dir:literal` | product sandbox fd listing for sandbox checks | - | OUT |  |
| `crates/discover/src/isolation.rs:696` | `open_output_dir` | `call:libc-fstatat:unknown` | product discover sandbox path handling | - | OUT | argv dirfd plus expected entry name; the /proc/self/fd listing is a separately rowed site |
| `crates/discover/src/isolation.rs:720` | `landlock_abi` | `call:libc-syscall-landlock_create_ruleset:unknown` | identity sandbox ruleset fd creation, no path operand; identity lane | - | OUT |  |
| `crates/discover/src/isolation.rs:778` | `apply_landlock` | `call:libc-syscall-landlock_create_ruleset:unknown` | identity sandbox ruleset fd creation, no path operand; identity lane | - | OUT |  |
| `crates/discover/src/isolation.rs:790` | `apply_landlock` | `call:libc-syscall-landlock_add_rule:unknown` | identity path-beneath rule add over held ruleset fd (LANDLOCK_RULE_PATH_BENEATH); identity lane | - | OUT |  |
| `crates/discover/src/isolation.rs:807` | `apply_landlock` | `call:libc-syscall-landlock_restrict_self:unknown` | identity self-restriction over held ruleset fd; identity lane | - | OUT |  |
| `crates/discover/src/isolation.rs:823` | `apply_seccomp` | `call:libc-prctl:unknown` | identity seccomp filter install (PR_SET_SECCOMP, MODE_FILTER); identity lane | - | OUT |  |
| `crates/discover/src/isolation.rs:867` | `read_fence_context` | `call:libc-prctl:unknown` | identity no-new-privs query (PR_GET_NO_NEW_PRIVS); identity lane | - | OUT |  |
| `crates/discover/src/isolation.rs:871` | `read_fence_context` | `call:libc-geteuid:unknown` | identity euid identity query, no file contact; identity lane | - | OUT |  |
| `crates/discover/src/isolation.rs:872` | `read_fence_context` | `call:read_to_string:literal` | product status read stays; Threads parse switches (exact row) | - | OUT |  |
| `crates/discover/src/main.rs:26` | `active_caps` | `call:read_to_string:literal` | product discover fail-open status read; per-field acceptance matches status_cap_eff | - | OUT |  |
| `crates/discover/src/main.rs:56` | `current_ids` | `call:libc-getresuid:unknown` | identity ruid identity query, no file contact; identity lane | - | OUT |  |
| `crates/discover/src/main.rs:57` | `current_ids` | `call:libc-getresgid:unknown` | identity rgid identity query, no file contact; identity lane | - | OUT |  |
| `crates/discover/src/main.rs:126` | `clear_capabilities` | `call:libc-syscall-capset:unknown` | identity capability set, no file contact; identity lane | - | OUT |  |
| `crates/discover/src/main.rs:128` | `clear_capabilities` | `call:libc-prctl:unknown` | identity ambient capability clear (PR_CAP_AMBIENT, CLEAR_ALL); identity lane | - | OUT |  |
| `crates/discover/src/main.rs:146` | `set_dumpable_zero` | `call:libc-prctl:unknown` | identity dumpable clear (PR_SET_DUMPABLE); identity lane | - | OUT |  |
| `crates/discover/src/main.rs:152` | `set_dumpable_zero` | `call:libc-prctl:unknown` | identity dumpable verify (PR_GET_DUMPABLE); identity lane | - | OUT |  |
| `crates/discover/src/main.rs:159` | `close_range_syscall` | `call:libc-syscall-close_range:unknown` | identity close-range over 3..MAX (fd sweep); identity lane | - | OUT |  |
| `crates/discover/src/main.rs:167` | `close_fd` | `call:libc-close:unknown` | identity held-fd close; identity lane | - | OUT |  |
| `crates/discover/src/main.rs:177` | `collect_proc_fd_snapshot` | `call:libc-opendir:unknown` | product discover fd-snapshot census opendir | - | OUT |  |
| `crates/discover/src/main.rs:182` | `collect_proc_fd_snapshot` | `call:libc-dirfd:unknown` | product discover fd-snapshot census dirfd (held DIR*, opener rowed :177) | - | OUT |  |
| `crates/discover/src/main.rs:188` | `collect_proc_fd_snapshot` | `call:libc-__errno_location:unknown` | identity errno cell address, no file contact; identity lane | - | OUT |  |
| `crates/discover/src/main.rs:189` | `collect_proc_fd_snapshot` | `call:libc-readdir:unknown` | product discover fd-snapshot census readdir (held DIR*) | - | OUT |  |
| `crates/discover/src/main.rs:213` | `collect_proc_fd_snapshot` | `call:libc-closedir:unknown` | product discover fd-snapshot census closedir (held DIR*) | - | OUT |  |
| `crates/discover/src/main.rs:345` | `drop_privileges_and_open_self_memory` | `call:File-open:literal` | mem mem open post-privilege-drop; discover-private | - | OUT |  |
| `crates/discover/src/main.rs:346` | `drop_privileges_and_open_self_memory` | `call:libc-setgroups:unknown` | identity groups identity set, no file contact; identity lane | - | OUT |  |
| `crates/discover/src/main.rs:352` | `drop_privileges_and_open_self_memory` | `call:libc-setresgid:unknown` | identity rgid identity set, no file contact; identity lane | - | OUT |  |
| `crates/discover/src/main.rs:358` | `drop_privileges_and_open_self_memory` | `call:libc-setresuid:unknown` | identity ruid identity set, no file contact; identity lane | - | OUT |  |
| `crates/discover/src/main.rs:366` | `drop_privileges_and_open_self_memory` | `call:libc-prctl:unknown` | identity no-new-privs set (PR_SET_NO_NEW_PRIVS); identity lane | - | OUT |  |
| `crates/discover/src/main.rs:372` | `drop_privileges_and_open_self_memory` | `call:libc-prctl:unknown` | identity no-new-privs verify (PR_GET_NO_NEW_PRIVS); identity lane | - | OUT |  |
| `crates/discover/src/main.rs:377` | `drop_privileges_and_open_self_memory` | `call:libc-setfsuid:unknown` | identity fsuid identity set, no file contact; identity lane | - | OUT |  |
| `crates/discover/src/main.rs:378` | `drop_privileges_and_open_self_memory` | `call:libc-setfsgid:unknown` | identity fsgid identity set, no file contact; identity lane | - | OUT |  |
| `crates/discover/src/main.rs:391` | `drop_privileges_and_open_self_memory` | `call:libc-getgroups:unknown` | identity groups identity query, no file contact; identity lane | - | OUT |  |
| `crates/discover/src/main.rs:404` | `drop_privileges_and_open_self_memory` | `call:libc-getgroups:unknown` | identity groups identity query, no file contact; identity lane | - | OUT |  |
| `crates/discover/src/main.rs:456` | `write_private_atomically_with` | `call:libc-open:unknown` | product discover-private fd/plumbing | - | OUT |  |
| `crates/discover/src/main.rs:492` | `write_private_atomically_with` | `call:libc-fstatat:unknown` | product discover-private fd/plumbing | - | OUT |  |
| `crates/discover/src/main.rs:527` | `write_private_atomically_with` | `call:libc-getrandom:unknown` | identity randomness, no file contact; identity lane | - | OUT |  |
| `crates/discover/src/main.rs:560` | `write_private_atomically_with` | `call:libc-openat:unknown` | product discover-private fd/plumbing | - | OUT |  |
| `crates/discover/src/main.rs:588` | `write_private_atomically_with` | `call:libc-fstatat:unknown` | product discover-private fd/plumbing | - | OUT |  |
| `crates/discover/src/main.rs:602` | `write_private_atomically_with` | `call:libc-fstat:unknown` | product discover-private fd/plumbing (temp-file fstat) | - | OUT |  |
| `crates/discover/src/main.rs:625` | `write_private_atomically_with` | `call:libc-renameat:unknown` | product discover-private atomic rename (mutation, never a read) | - | OUT |  |
| `crates/discover/src/main.rs:640` | `write_private_atomically_with` | `call:libc-unlinkat:unknown` | product discover-private temp cleanup (mutation, never a read) | - | OUT |  |
| `crates/manifest/src/elf_rawscan.rs:140` | `raw_scan_facts_from_bytes_with_names` | `call:opaque:unknown` | product ELF metadata template over parsed bytes | - | OUT | macro_rules template; `metadata` is an in-memory binding, never fs::metadata (opaque, judged by reading the template) |
| `crates/manifest/src/identity.rs:103` | `identify` | `call:open_object:unknown` | product object open via staying wrapper | - | OUT |  |
| `crates/manifest/src/identity.rs:169` | `open_object` | `call:open_object_errno:unknown` | product manifest object open via staying wrapper | - | OUT | inner call of staying wrapper open_object |
| `crates/manifest/src/identity.rs:176` | `open_object_errno` | `call:open_regular_errno:unknown` | product manifest object open via staying wrapper | - | OUT | inner call of staying delegator open_object_errno |
| `crates/manifest/src/identity.rs:189` | `mapping_file_key` | `call:read_to_string:literal` | `mountinfo::read_mountinfo` | - | IN | mountinfo text read switches to the bounded crate reader; custom mapping-key parse stays |
| `crates/manifest/src/identity.rs:203` | `fd_mount_id` | `call:read_to_string:literal` | product fdinfo text read stays; strict parse switches (exact row) | - | OUT |  |
| `crates/manifest/src/identity.rs:268` | `open_regular` | `call:open_regular_errno:unknown` | product manifest object open via staying wrapper | - | OUT | inner call of staying delegator open_regular |
| `crates/manifest/src/identity.rs:278` | `open_regular_errno` | `call:open:unknown` | product plain path open inside staying wrapper open_regular_errno | - | OUT |  |
| `crates/manifest/src/identity.rs:287` | `open_regular_errno` | `call:is_file:unknown` | heldfile regularity check inside heldfile-lane opener (pure FileType predicate, no I/O) | - | OUT |  |
| `crates/manifest/src/identity.rs:296` | `open_regular_errno` | `call:open:literal` | heldfile pinned-fd reopen is heldfile-lane mechanism | - | OUT |  |
| `crates/manifest/src/identity.rs:591` | `inspect_file_with_reader_bounded` | `call:is_file:unknown` | product object regularity gate (pure FileType predicate on held metadata, no I/O) | - | OUT |  |
| `crates/manifest/src/identity/mapping.rs:26` | `fd_fstatfs_type` | `call:libc-fstatfs:unknown` | identity overlay fstype check; identity lane | - | OUT | fail-closed overlay question via the held fd |
| `crates/manifest/src/identity/mapping.rs:73` | `kernel_maps_key_for` | `call:libc-sysconf:unknown` | identity system configuration query, no file contact; identity lane | - | OUT |  |
| `crates/manifest/src/identity/mapping.rs:78` | `kernel_maps_key_for` | `call:libc-mmap:unknown` | identity maps-key file mapping (MAP_PRIVATE off held fd); identity lane | - | OUT |  |
| `crates/manifest/src/identity/mapping.rs:108` | `drop` | `call:libc-munmap:unknown` | identity memory unmapping, no file contact; identity lane | - | OUT |  |
| `crates/manifest/src/identity/mapping.rs:118` | `read_self_maps_key_for` | `call:File-open:literal` | `maps_read::read_self_maps_key_for` | - | IN | part of the port (in-tree DEF opens its own maps) |
| `crates/manifest/src/identity/mapping.rs:245` | `fstatfs_failed` | `call:libc-fstatfs:unknown` | identity btrfs fstype check; identity lane | - | OUT |  |
| `crates/shared/scopekit-cgroup/oracle/src/main.rs:125` | `relative_proc_open` | `call:libc-openat:unknown` | cgroup oracle fixture opener on sandbox dirfd (scripted backend paths) | - | OUT |  |
| `crates/shared/scopekit-cgroup/oracle/src/main.rs:148` | `relative_proc_open` | `call:libc-memfd_create:unknown` | cgroup oracle scripted-membership memfd fixture (anonymous memory file, no /proc contact) | - | OUT |  |
| `crates/shared/scopekit-cgroup/oracle/src/main.rs:212` | `main` | `call:read_to_string:unknown` | cgroup oracle corpus load from argv path (harness fixture, not a /proc read) | - | OUT |  |
| `crates/shared/scopekit-cgroup/oracle/src/mem_area.rs:338` | `run_retained` | `call:File-open:unknown` | cgroup oracle fixture dir open (sandbox tree) | - | OUT |  |
| `crates/shared/scopekit-cgroup/oracle/src/mem_area.rs:360` | `run_retained` | `call:is_file:unknown` | cgroup oracle fixture file check (pure predicate over fixture path) | - | OUT |  |
| `crates/shared/scopekit-cgroup/oracle/src/walk_area.rs:77` | `shape_hash` | `call:symlink_metadata:unknown` | cgroup oracle fixture tree stat | - | OUT |  |
| `crates/shared/scopekit-cgroup/oracle/src/walk_area.rs:79` | `shape_hash` | `call:read_link:unknown` | cgroup oracle fixture symlink read | - | OUT |  |
| `crates/shared/scopekit-cgroup/oracle/src/walk_area.rs:90` | `shape_hash` | `call:is_dir:unknown` | cgroup oracle fixture dir predicate (pure Metadata check) | - | OUT |  |
| `crates/shared/scopekit-cgroup/oracle/src/walk_area.rs:92` | `shape_hash` | `call:read_dir:unknown` | cgroup oracle fixture tree walk | - | OUT |  |
| `crates/shared/scopekit-cgroup/oracle/src/walk_area.rs:102` | `shape_hash` | `call:read:unknown` | cgroup oracle fixture file read | - | OUT |  |
| `crates/shared/scopekit-cgroup/oracle/src/walk_area.rs:246` | `cleanup` | `call:read_dir:unknown` | cgroup oracle fixture cleanup walk | - | OUT |  |
| `crates/shared/scopekit-cgroup/oracle/src/walk_area.rs:424` | `run_walk` | `call:File-open:unknown` | cgroup oracle fixture root open | - | OUT |  |
| `crates/shared/scopekit-cgroup/oracle/src/walk_area.rs:438` | `run_walk` | `call:File-open:unknown` | cgroup oracle fixture root reopen | - | OUT |  |
| `crates/shared/scopekit-cgroup/src/walk/discover.rs:236` | `walk_inner` | `call:libc-syscall-getdents64:unknown` | cgroup tree-dir enumeration; cgroup lane (held dirfd) | - | OUT |  |
| `crates/shared/scopekit-cgroup/src/walk/discover.rs:298` | `walk_inner` | `call:libc-fstatat:unknown` | cgroup walker fstatat; cgroup lane | - | OUT |  |
| `crates/shared/scopekit-cgroup/src/walk/stream.rs:128` | `peek` | `call:libc-read:unknown` | cgroup peek read on held file | - | OUT |  |
| `crates/shared/scopekit-cgroup/src/walk/stream.rs:210` | `open_relative` | `call:libc-syscall-openat2:unknown` | cgroup cgroup-tree walker open; cgroup lane | - | OUT |  |
| `crates/shared/scopekit-cgroup/src/walk/stream.rs:239` | `locator` | `call:is_dir:unknown` | cgroup member-locator dir check; cgroup lane (pure Metadata predicate, no I/O) | - | OUT |  |
| `crates/shared/scopekit-cgroup/src/walk/stream.rs:290` | `open_members` | `call:libc-syscall-openat2:unknown` | cgroup cgroup.procs member open; cgroup lane | - | OUT |  |
| `crates/shared/scopekit-cgroup/src/walk/stream.rs:309` | `open_members` | `call:is_file:unknown` | cgroup member-file regularity check; cgroup lane (pure Metadata predicate, no I/O) | - | OUT |  |
| `crates/shared/scopekit-credit/oracle/src/oracle_common.rs:18` | `load` | `call:read_to_string:unknown` | product credit oracle corpus load from fixture path (harness input, not a /proc read) | - | OUT |  |
| `crates/shared/scopekit-hostenv/src/allocator.rs:79` | `set_arena_max` | `call:libc-mallopt:unknown` | hostenv allocator arena cap; libc-only, no files | - | OUT |  |
| `crates/shared/scopekit-hostenv/src/caps.rs:75` | `read_sets_via_capget` | `call:libc-syscall-capget:unknown` | hostenv capability-set read via capget; syscall, no /proc | - | OUT |  |
| `crates/shared/scopekit-hostenv/src/caps.rs:94` | `read_effective` | `call:read_to_string:literal` | hostenv owns the status read; decoding goes through procfs | - | OUT | feeds the CapEff-live row |
| `crates/shared/scopekit-hostenv/src/caps.rs:144` | `drop_to_keep` | `call:libc-syscall-capget:unknown` | hostenv capability-set read via capget; syscall, no /proc | - | OUT |  |
| `crates/shared/scopekit-hostenv/src/caps.rs:154` | `drop_to_keep` | `call:libc-syscall-capset:unknown` | hostenv capability-set write via capset; syscall, no /proc | - | OUT |  |
| `crates/shared/scopekit-hostenv/src/caps.rs:159` | `drop_to_keep` | `call:libc-syscall-prctl:unknown` | hostenv ambient-cap clear via prctl; syscall, no /proc | - | OUT |  |
| `crates/shared/scopekit-hostenv/src/fd.rs:127` | `read_nofile_limits` | `call:libc-getrlimit:unknown` | hostenv rlimit read; syscall, no files | - | OUT |  |
| `crates/shared/scopekit-hostenv/src/fd.rs:152` | `raise_nofile_soft_to_hard` | `call:libc-setrlimit:unknown` | hostenv soft-limit raise; syscall, no files | - | OUT |  |
| `crates/shared/scopekit-hostenv/src/fd.rs:176` | `raise_nofile` | `call:libc-setrlimit:unknown` | hostenv beside-crate twin of the product raise_nofile probe | - | OUT |  |
| `crates/shared/scopekit-hostenv/src/fd.rs:196` | `open_fd_count_in` | `call:read_dir:unknown` | hostenv fd-census wrapper body over a caller-held dir | - | OUT | tabled wrapper def; call sites rowed separately |
| `crates/shared/scopekit-hostenv/src/fd.rs:240` | `sample_in` | `call:open_fd_count_in:unknown` | hostenv fd-census sample via the tabled wrapper | - | OUT |  |
| `crates/shared/scopekit-hostenv/src/label.rs:35` | `own_label` | `call:read_to_string:literal` | hostenv LSM label read; hostenv-owned procfs contact | - | OUT |  |
| `crates/shared/scopekit-hostenv/src/label.rs:36` | `own_label` | `call:read_to_string:literal` | hostenv LSM label fallback read; hostenv-owned procfs contact | - | OUT |  |
| `crates/shared/scopekit-hostenv/src/userns.rs:101` | `read_own_userns_link` | `call:read_link:literal` | hostenv userns-link read; hostenv-owned procfs contact | - | OUT |  |
| `crates/shared/scopekit-procfs/src/maps_read.rs:404` | `read_self_maps_key_for` | `call:File-open:literal` | `maps_read::read_self_maps_key_for` | - | IN | the port's own read (SELF) |
| `crates/shared/scopekit-procfs/src/metered.rs:196` | `open` | `call:libc-open:unknown` | `metered::MeteredFile::open` | - | IN | the port's own read (SELF) |
| `crates/shared/scopekit-procfs/src/metered.rs:217` | `directory` | `call:libc-open:unknown` | `metered::MeteredFile::directory` | - | IN | the port's own read (SELF) |
| `crates/shared/scopekit-procfs/src/metered.rs:237` | `getdents` | `call:libc-syscall-getdents64:unknown` | `metered::MeteredFile::getdents` | - | IN | the port's own read (SELF) |
| `crates/shared/scopekit-procfs/src/metered.rs:254` | `read` | `call:libc-read:unknown` | `metered::MeteredFile::read` | - | IN | the port's own read (SELF) |
| `crates/shared/scopekit-procfs/src/metered.rs:266` | `drop` | `call:libc-close:unknown` | `metered::MeteredFile` | - | IN | the port's own close (SELF) |
| `crates/shared/scopekit-procfs/src/metered.rs:393` | `readlink_once` | `call:libc-readlink:unknown` | `metered::readlink_once` | - | IN | the port's own read (SELF) |
| `crates/shared/scopekit-procfs/src/metered.rs:424` | `poll_ready_once` | `call:libc-poll:unknown` | `metered::poll_ready_once` | - | IN | the port's own poll (SELF) |
| `crates/shared/scopekit-procfs/src/metered.rs:444` | `fstat` | `call:libc-fstat:unknown` | `metered::fstat` | - | IN | the port's own read (SELF) |
| `crates/shared/scopekit-procfs/src/metered.rs:461` | `pread_once` | `call:libc-off_t-try_from:unknown` | `metered::pread_once` | - | IN | the port's own offset conversion (SELF) |
| `crates/shared/scopekit-procfs/src/metered.rs:473` | `pread_once` | `call:libc-pread:unknown` | `metered::pread_once` | - | IN | the port's own read (SELF) |
| `crates/shared/scopekit-procfs/src/metered.rs:487` | `fstatfs` | `call:libc-fstatfs:unknown` | `metered::fstatfs` | - | IN | the port's own read (SELF) |
| `crates/shared/scopekit-procfs/src/metered.rs:509` | `stat_path` | `call:libc-stat:unknown` | `metered::stat_path` | - | IN | the port's own read (SELF) |
| `crates/shared/scopekit-procfs/src/metered.rs:572` | `statx_path` | `call:libc-syscall-statx:unknown` | `metered::statx_path` | - | IN | the port's own read (SELF) |
| `crates/shared/scopekit-procfs/src/metered.rs:617` | `pid_absent` | `call:libc-pid_t-try_from:unknown` | `metered::pid_absent` | - | IN | the port's own pid conversion (SELF) |
| `crates/shared/scopekit-procfs/src/metered.rs:627` | `pid_absent` | `call:libc-kill:unknown` | `metered::pid_absent` | - | IN | the port's own liveness probe (SELF) |
| `crates/shared/scopekit-procfs/src/proc_dir.rs:85` | `open_at_root` | `call:libc-open:unknown` | `proc_dir::ProcDir::open_at_root` | - | IN | the port's own read (SELF) |
| `crates/shared/scopekit-procfs/src/proc_dir.rs:149` | `open_at` | `call:libc-openat:unknown` | `proc_dir::ProcDir::open_entry` | - | IN | the port's own read (SELF) (shared openat helper also serving open_entry_dir/open_entry_follow) |
| `src/allocator.rs:91` | `set_arena_max` | `call:libc-mallopt:unknown` | product allocator control, no file contact | - | OUT |  |
| `src/app_hint.rs:725` | `read_comm` | `call:read_to_string:literal` | product comm read for select interpreters (hint policy) | - | OUT |  |
| `src/app_hint.rs:734` | `read_cmdline_once` | `call:File-open:literal` | product argv capture stays out by design (privacy: no argv reader) | - | OUT |  |
| `src/app_hint.rs:764` | `read_cgroup_text` | `call:File-open:literal` | `cgroup::read_cgroup_text` | - | IN | part of the port |
| `src/attach/clock.rs:57` | `monotonic_ns` | `call:libc-clock_gettime:unknown` | product clock read, no file contact | - | OUT |  |
| `src/attach/counter_banks/budgets.rs:501` | `check_fd_headroom_with` | `call:unresolved:unknown` | product fd-snapshot seam | - | OUT | injected `read` FnOnce param (unresolved, rowed fail-closed); no /proc at this site |
| `src/attach/counter_banks/budgets.rs:522` | `read_fd_snapshot` | `call:libc-getrlimit:unknown` | product resource limit query, no file contact | - | OUT |  |
| `src/attach/counter_banks/budgets.rs:530` | `read_fd_snapshot` | `call:read_dir:literal` | hostenv fd-count copy collapses to the hostenv lane | - | OUT |  |
| `src/attach/counter_banks/io.rs:562` | `validate_maps_for` | `call:unresolved:unknown` | ebpf map-metadata seam | - | OUT | injected `metadata` FnMut param (unresolved, rowed fail-closed); BPF map metadata, no /proc |
| `src/attach/detailed_identity/sample_sources.rs:73` | `stat` | `call:metadata:literal` | identity trace-proof exe identity via metered mechanism | - | OUT |  |
| `src/attach/detailed_identity/sample_sources.rs:86` | `link` | `call:libc-readlink:bound` | identity raw link read for trace-proof exe identity | - | OUT | NUL-safe path build |
| `src/attach/detailed_identity/sample_sources.rs:98` | `birth` | `call:File-open:literal` | identity trace-proof birth stat read | - | OUT |  |
| `src/attach/detailed_identity/sample_sources.rs:104` | `namespace` | `call:metadata:literal` | identity mountns identity numbering | - | OUT |  |
| `src/attach/host_btf.rs:124` | `read_btf` | `call:read:unknown` | ebpf BTF object read (aya::BtfError domain) | - | OUT |  |
| `src/attach/identity_iter/iter_sys.rs:189` | `bpf` | `call:libc-syscall-bpf:unknown` | ebpf raw bpf() wrapper over runtime command | - | OUT |  |
| `src/attach/identity_iter/iter_sys.rs:220` | `encode_tid_selector` | `call:libc-syscall-tgkill:unknown` | product thread signal delivery, no file contact | - | OUT |  |
| `src/attach/identity_iter/iter_sys.rs:222` | `encode_tid_selector` | `call:libc-c_long-from:unknown` | product integer conversion, no syscall | - | OUT |  |
| `src/attach/identity_iter/iter_sys.rs:223` | `encode_tid_selector` | `call:libc-c_long-from:unknown` | product integer conversion, no syscall | - | OUT |  |
| `src/attach/identity_iter/iter_sys.rs:379` | `validated_map_fd` | `call:libc-fcntl:unknown` | product access-mode check on held map fd (F_GETFL) | - | OUT |  |
| `src/attach/identity_iter/loader.rs:467` | `read_vmlinux_btf` | `call:read:unknown` | ebpf vmlinux BTF read | - | OUT |  |
| `src/attach/identity_iter/loader.rs:508` | `reserve` | `call:libc-mmap:unknown` | product anonymous address-space reservation (PROT_NONE, no fd) | - | OUT |  |
| `src/attach/identity_iter/loader.rs:562` | `map_slot` | `call:libc-mmap:unknown` | product file-backed slot mapping (MAP_FIXED off held fd) | - | OUT |  |
| `src/attach/identity_iter/loader.rs:586` | `release_slot` | `call:libc-mmap:unknown` | product slot release via anonymous fixed remap (no fd) | - | OUT |  |
| `src/attach/identity_iter/loader.rs:627` | `drop` | `call:libc-munmap:unknown` | product memory unmapping, no file contact | - | OUT |  |
| `src/attach/identity_iter/probe.rs:39` | `write_probe_fixture` | `call:libc-open:bound` | product probe-fixture plumbing | - | OUT |  |
| `src/attach/identity_iter/probe.rs:51` | `write_probe_fixture` | `call:libc-fstat:bound` | product probe-fixture plumbing (fixture dirfd fstat) | - | OUT |  |
| `src/attach/identity_iter/probe.rs:63` | `write_probe_fixture` | `call:libc-geteuid:unknown` | product euid identity query, no file contact | - | OUT |  |
| `src/attach/identity_iter/probe.rs:68` | `write_probe_fixture` | `call:read_link:literal` | product probe-fixture plumbing | - | OUT |  |
| `src/attach/identity_iter/probe.rs:76` | `write_probe_fixture` | `call:libc-openat:bound` | product probe-fixture plumbing | - | OUT |  |
| `src/attach/identity_iter/probe.rs:109` | `write_probe_fixture` | `call:libc-linkat:bound` | product probe-fixture plumbing (fixture hardlink; mutation, never a read) | - | OUT |  |
| `src/attach/identity_iter/probe.rs:126` | `write_probe_fixture` | `call:metadata:unknown` | product probe-fixture plumbing | - | OUT |  |
| `src/attach/identity_iter/probe.rs:135` | `write_probe_fixture` | `call:read:bound` | product probe-fixture plumbing | - | OUT |  |
| `src/attach/identity_iter/probe.rs:180` | `reap` | `call:libc-kill:unknown` | product signal delivery to pid, no file contact | - | OUT |  |
| `src/attach/identity_iter/probe.rs:183` | `reap` | `call:libc-waitpid:unknown` | product child reap by pid, no file contact | - | OUT |  |
| `src/attach/identity_iter/probe.rs:227` | `spawn_exec_mapping_child` | `call:libc-pipe:unknown` | product pipe fd plumbing, no path operand | - | OUT |  |
| `src/attach/identity_iter/probe.rs:237` | `spawn_exec_mapping_child` | `call:libc-fork:unknown` | product process spawn, no file contact | - | OUT |  |
| `src/attach/identity_iter/probe.rs:241` | `spawn_exec_mapping_child` | `call:libc-close:unknown` | product spawn-pipe read-end close (spawn handshake) | - | OUT |  |
| `src/attach/identity_iter/probe.rs:242` | `spawn_exec_mapping_child` | `call:libc-close:unknown` | product spawn-pipe write-end close (spawn handshake) | - | OUT |  |
| `src/attach/identity_iter/probe.rs:257` | `spawn_exec_mapping_child` | `call:libc-close:unknown` | product spawn-pipe read-end close (spawn handshake) | - | OUT |  |
| `src/attach/identity_iter/probe.rs:260` | `spawn_exec_mapping_child` | `call:libc-open:unknown` | product probe-fixture plumbing | - | OUT |  |
| `src/attach/identity_iter/probe.rs:262` | `spawn_exec_mapping_child` | `call:libc-_exit:unknown` | product process termination, no file contact | - | OUT |  |
| `src/attach/identity_iter/probe.rs:264` | `spawn_exec_mapping_child` | `call:libc-mmap:unknown` | product exec mapping of held fd for child (MAP_PRIVATE, PROT_EXEC) | - | OUT |  |
| `src/attach/identity_iter/probe.rs:272` | `spawn_exec_mapping_child` | `call:libc-close:unknown` | product held-fd close (spawn handshake) | - | OUT |  |
| `src/attach/identity_iter/probe.rs:274` | `spawn_exec_mapping_child` | `call:libc-_exit:unknown` | product process termination, no file contact | - | OUT |  |
| `src/attach/identity_iter/probe.rs:281` | `spawn_exec_mapping_child` | `call:libc-write:unknown` | product child-pipe write (spawn handshake) | - | OUT |  |
| `src/attach/identity_iter/probe.rs:283` | `spawn_exec_mapping_child` | `call:libc-_exit:unknown` | product process termination, no file contact | - | OUT |  |
| `src/attach/identity_iter/probe.rs:288` | `spawn_exec_mapping_child` | `call:libc-close:unknown` | product spawn-pipe write-end close (spawn handshake) | - | OUT |  |
| `src/attach/identity_iter/probe.rs:290` | `spawn_exec_mapping_child` | `call:libc-pause:unknown` | product signal wait, no file contact | - | OUT |  |
| `src/attach/identity_iter/probe.rs:296` | `spawn_exec_mapping_child` | `call:libc-close:unknown` | product spawn-pipe write-end close (spawn handshake) | - | OUT |  |
| `src/attach/identity_iter/probe.rs:305` | `spawn_exec_mapping_child` | `call:libc-read:unknown` | product exec-event word read from held pipe (spawn handshake) | - | OUT |  |
| `src/attach/identity_iter/probe.rs:311` | `spawn_exec_mapping_child` | `call:libc-close:unknown` | product spawn-pipe read-end close (spawn handshake) | - | OUT |  |
| `src/attach/identity_iter/probe.rs:312` | `spawn_exec_mapping_child` | `call:libc-waitpid:unknown` | product child reap by pid, no file contact | - | OUT |  |
| `src/attach/identity_iter/probe.rs:324` | `spawn_exec_mapping_child` | `call:libc-close:unknown` | product spawn-pipe read-end close (spawn handshake) | - | OUT |  |
| `src/attach/identity_iter/probe.rs:325` | `spawn_exec_mapping_child` | `call:libc-kill:unknown` | product signal delivery to pid, no file contact | - | OUT |  |
| `src/attach/identity_iter/probe.rs:327` | `spawn_exec_mapping_child` | `call:libc-waitpid:unknown` | product child reap by pid, no file contact | - | OUT |  |
| `src/attach/identity_iter/probe.rs:336` | `spawn_exec_mapping_child` | `call:libc-close:unknown` | product spawn-pipe read-end close (spawn handshake) | - | OUT |  |
| `src/attach/identity_iter/probe.rs:380` | `spawn_pause_children` | `call:libc-fork:unknown` | product process spawn, no file contact | - | OUT |  |
| `src/attach/identity_iter/probe.rs:407` | `spawn_pause_children` | `call:libc-pause:unknown` | product signal wait, no file contact | - | OUT |  |
| `src/attach/identity_iter/probe.rs:551` | `run_functional_probe` | `call:read_to_string:literal` | product probe-child maps read feeding probe-local parse (find_exec_range stays) | - | OUT |  |
| `src/attach/identity_iter/probe.rs:560` | `run_functional_probe` | `call:File-open:unknown` | product probe-fixture plumbing | - | OUT |  |
| `src/attach/identity_iter/probe.rs:561` | `run_functional_probe` | `call:File-open:unknown` | product probe-fixture plumbing | - | OUT |  |
| `src/attach/identity_iter/reader.rs:69` | `drive_read_run` | `call:unresolved:unknown` | product byte-stream read seam | - | OUT | injected `read` FnMut param (unresolved, rowed fail-closed); chunk bytes, no /proc at this site |
| `src/attach/identity_iter/reader.rs:125` | `read_run_counted` | `call:libc-read:unknown` | product counted run read from held fd | - | OUT |  |
| `src/attach/identity_iter/reader.rs:298` | `open_pidfd` | `call:libc-syscall-pidfd_open:unknown` | product pid-to-fd lookup, no path operand | - | OUT |  |
| `src/attach/identity_iter/reader.rs:309` | `open_pidfd` | `call:libc-fcntl:unknown` | product fd duplication with cloexec (F_DUPFD_CLOEXEC) | - | OUT |  |
| `src/attach/image_bank_proof.rs:336` | `map_memlock` | `call:read_to_string:literal` | product BPF-map policy fdinfo read (stays) | - | OUT |  |
| `src/attach/image_bank_proof.rs:386` | `compile_fixture` | `call:read:unknown` | product fixture/proof bytes | - | OUT |  |
| `src/attach/image_bank_proof.rs:452` | `proof_object_bytes` | `call:read:unknown` | product fixture/proof bytes | - | OUT |  |
| `src/attach/image_bank_proof.rs:464` | `default_object_bytes` | `call:read:unknown` | product fixture/proof bytes | - | OUT |  |
| `src/attach/image_bank_proof.rs:488` | `mount_bpffs` | `call:libc-mount:unknown` | product proof-cell private bpffs mount (mutation, never a read) | - | OUT |  |
| `src/attach/image_bank_proof.rs:511` | `unmount_bpffs` | `call:libc-umount:unknown` | product proof-cell private bpffs unmount (mutation, never a read) | - | OUT |  |
| `src/attach/image_bank_proof.rs:678` | `kernel_release` | `call:read_to_string:literal` | product kernel-facts reads; hostenv candidacy | - | OUT |  |
| `src/attach/image_bank_proof.rs:1137` | `fixture_symbol_file_offset` | `call:read:unknown` | product fixture/proof bytes | - | OUT |  |
| `src/attach/image_bank_proof.rs:1194` | `monotonic_ns` | `call:libc-clock_gettime:unknown` | product clock read, no file contact | - | OUT |  |
| `src/attach/image_bank_proof.rs:1264` | `live_ids` | `call:libc-syscall-bpf:unknown` | ebpf live-id query over runtime command | - | OUT |  |
| `src/attach/image_bank_proof.rs:2315` | `read_line` | `call:libc-poll:unknown` | product line-readiness poll on held fd | - | OUT |  |
| `src/attach/image_query.rs:503` | `task_link` | `call:libc-syscall-bpf:unknown` | ebpf task link create (BPF_LINK_CREATE) | - | OUT |  |
| `src/attach/image_query.rs:521` | `read_iterator` | `call:libc-read:unknown` | product notify-fd control read on held fd | - | OUT |  |
| `src/attach/image_query.rs:1252` | `new` | `call:libc-mmap:unknown` | product shared file mapping off held map fd | - | OUT |  |
| `src/attach/image_query.rs:1336` | `drop` | `call:libc-munmap:unknown` | product memory unmapping, no file contact | - | OUT |  |
| `src/attach/image_query.rs:1480` | `read_fd_access_mode` | `call:libc-fcntl:unknown` | product access-mode read on held fd (F_GETFL) | - | OUT |  |
| `src/attach/instance.rs:472` | `modules_build_matches_release` | `call:read_to_string:unknown` | product host kernel version/config reads; hostenv candidacy | - | OUT |  |
| `src/attach/instance.rs:477` | `modules_build_matches_release` | `call:read_to_string:unknown` | product host kernel version/config reads; hostenv candidacy | - | OUT |  |
| `src/attach/instance.rs:581` | `lto_verdict_for_roots` | `call:read:unknown` | product host kernel version/config reads; hostenv candidacy | - | OUT |  |
| `src/attach/instance.rs:591` | `lto_verdict_for_roots` | `call:read_to_string:unknown` | product host kernel version/config reads; hostenv candidacy | - | OUT |  |
| `src/attach/instance.rs:604` | `lto_verdict_for_roots` | `call:read_to_string:unknown` | product host kernel version/config reads; hostenv candidacy | - | OUT |  |
| `src/attach/instance.rs:667` | `lto_verdict` | `call:read_to_string:literal` | product host kernel version/config reads; hostenv candidacy | - | OUT |  |
| `src/attach/instance.rs:795` | `start_with_failure_ownership` | `call:read_to_string:literal` | product host kernel version/config reads; hostenv candidacy | - | OUT |  |
| `src/attach/instance.rs:866` | `audit` | `call:read_to_string:literal` | product host kernel version/config reads; hostenv candidacy | - | OUT |  |
| `src/attach/instance.rs:907` | `audit_step` | `call:read_to_string:literal` | product host kernel version/config reads; hostenv candidacy | - | OUT |  |
| `src/attach/instance.rs:1491` | `calibrate` | `call:File-open:unknown` | product calibration reopen | - | OUT |  |
| `src/attach/instance.rs:1493` | `calibrate` | `call:libc-syscall-gettid:unknown` | product tid identity query, no file contact | - | OUT |  |
| `src/attach/instance.rs:1510` | `calibrate` | `call:libc-mmap:unknown` | product private file mapping for calibration off held fd | - | OUT |  |
| `src/attach/instance.rs:1530` | `calibrate` | `call:libc-munmap:unknown` | product memory unmapping, no file contact | - | OUT |  |
| `src/attach/instance.rs:1594` | `map_file_identity` | `call:metadata:unknown` | identity map file identity metadata | - | OUT |  |
| `src/attach/instance.rs:2449` | `raise_mmapped_fault` | `call:libc-mmap:unknown` | product shared file mapping for fault probe off held fd | - | OUT |  |
| `src/attach/instance.rs:2468` | `raise_mmapped_fault` | `call:libc-munmap:unknown` | product memory unmapping, no file contact | - | OUT |  |
| `src/attach/instance.rs:2553` | `fetch_add_mmapped_attach` | `call:libc-mmap:unknown` | product shared file mapping for attach counter off held fd | - | OUT |  |
| `src/attach/instance.rs:2574` | `fetch_add_mmapped_attach` | `call:libc-munmap:unknown` | product memory unmapping, no file contact | - | OUT |  |
| `src/attach/instance.rs:2764` | `prog_stats` | `call:libc-syscall-bpf:unknown` | ebpf program stats query (BPF_OBJ_GET_INFO_BY_FD) | - | OUT |  |
| `src/attach/inventory/activation/owned_ids.rs:32` | `id_exists` | `call:libc-syscall-bpf:unknown` | ebpf ID-existence probe over owned-ID command (GET_NEXT_ID reads the registry, acquires no reference) | - | OUT |  |
| `src/attach/inventory/activation/owned_ids.rs:224` | `inspect_links` | `call:metadata:unknown` | ebpf retained-ID link metadata via pin path | - | OUT |  |
| `src/attach/inventory/activation/owned_ids.rs:281` | `inspect_links` | `call:opaque:unknown` | product owned-ID link inspection event JSON | - | OUT | serde_json::json! DSL; `metadata` reuses the :224 binding (dev/ino), never a fresh fs read (opaque) |
| `src/attach/inventory/callers.rs:461` | `bpf_map_batch_syscall` | `call:libc-syscall-bpf:unknown` | ebpf map batch ops over runtime command | - | OUT |  |
| `src/attach/inventory/capture.rs:274` | `fds_in_use` | `call:read_dir:literal` | hostenv fd-count copy collapses to the hostenv lane | - | OUT |  |
| `src/attach/inventory/capture.rs:1939` | `read_leader_stat` | `call:read_to_string:literal` | product stat text read stays std; state+flags+start parses switch (exact rows) | - | OUT |  |
| `src/attach/load.rs:754` | `freeze_map_data` | `call:libc-syscall-bpf:unknown` | ebpf loop program load (BPF_PROG_LOAD) | - | OUT |  |
| `src/attach/load.rs:806` | `root_affiliation_element_with` | `call:unresolved:unknown` | ebpf map-element update seam | - | OUT | injected `syscall` FnMut param (unresolved, rowed fail-closed); BPF_MAP_UPDATE_ELEM, no /proc |
| `src/attach/load.rs:841` | `pidfd_task_storage_lookup_with` | `call:unresolved:unknown` | ebpf map-element lookup seam | - | OUT | injected `syscall` FnMut param (unresolved, rowed fail-closed); BPF_MAP_LOOKUP_ELEM, no /proc |
| `src/attach/load.rs:852` | `bpf_map_element_syscall` | `call:libc-syscall-bpf:unknown` | ebpf map element ops over runtime command | - | OUT |  |
| `src/attach/load.rs:896` | `program_array_id` | `call:libc-syscall-bpf:unknown` | ebpf loop program load with verifier log (BPF_PROG_LOAD) | - | OUT |  |
| `src/attach/load.rs:1065` | `bpf_loop_prog_load` | `call:libc-syscall-bpf:unknown` | ebpf map freeze (BPF_MAP_FREEZE) | - | OUT |  |
| `src/attach/load.rs:1102` | `bpf_loop_prog_load_with_log` | `call:libc-syscall-bpf:unknown` | ebpf program-array lookup (BPF_MAP_LOOKUP_ELEM) | - | OUT |  |
| `src/attach/member_stop.rs:68` | `contains` | `call:read_to_string:literal` | cgroup member cgroup read; cgroup lane | - | OUT |  |
| `src/attach/member_stop.rs:161` | `bpf_call` | `call:libc-syscall-bpf:unknown` | ebpf member-stop bpf calls over runtime command | - | OUT |  |
| `src/attach/member_stop.rs:224` | `rcu_grace_period` | `call:libc-sysconf:unknown` | product system configuration query, no file contact | - | OUT |  |
| `src/attach/member_stop.rs:228` | `rcu_grace_period` | `call:libc-syscall-membarrier:unknown` | product memory ordering barrier (command-multiplexed), no file contact | - | OUT |  |
| `src/attach/member_stop/watchdog.rs:148` | `start` | `call:libc-setsid:unknown` | product session control, no file contact | - | OUT |  |
| `src/attach/member_stop/watchdog.rs:338` | `wait_ready` | `call:libc-poll:unknown` | product readiness poll on held fd (watchdog) | - | OUT |  |
| `src/attach/member_stop/watchdog.rs:442` | `watchdog_main` | `call:read_to_string:literal` | product mountinfo read stays (caller + cap-shed policy parse) | - | OUT |  |
| `src/attach/member_stop/watchdog.rs:453` | `watchdog_main` | `call:libc-prctl:unknown` | product no-new-privs set for watchdog (PR_SET_NO_NEW_PRIVS) | - | OUT |  |
| `src/attach/member_stop/watchdog.rs:471` | `watchdog_main` | `call:libc-signal:unknown` | product signal disposition install, no file contact | - | OUT |  |
| `src/attach/member_stop/watchdog.rs:494` | `watchdog_main` | `call:libc-dup2:unknown` | product stdout redirect to null (watchdog) | - | OUT |  |
| `src/attach/member_stop/watchdog.rs:552` | `run_tree_pids` | `call:File-open:unknown` | cgroup cgroup.procs open in tree walk; cgroup lane | - | OUT |  |
| `src/attach/member_stop/watchdog.rs:564` | `run_tree_pids` | `call:read_dir:unknown` | cgroup tree-dir walk; cgroup lane | - | OUT |  |
| `src/attach/member_stop/watchdog.rs:566` | `run_tree_pids` | `call:is_dir:unknown` | cgroup tree-dir entry check; cgroup lane (pure FileType predicate, no I/O) | - | OUT |  |
| `src/attach/native_retirement_fixture.rs:1027` | `exported_owner_case` | `call:File-open:unknown` | product retirement fixture open | - | OUT |  |
| `src/attach/native_retirement_fixture.rs:1029` | `exported_owner_case` | `call:unresolved:unknown` | product in-memory ELF parse, not a file read | - | OUT | full extern-crate path p11scope_manifest::elf::ElfSnapshot::read (no import to resolve); reads bytes, not files |
| `src/attach/native_retirement_fixture.rs:1057` | `exported_owner_case` | `call:libc-major:unknown` | product dev_t number math, no syscall | - | OUT |  |
| `src/attach/native_retirement_fixture.rs:1058` | `exported_owner_case` | `call:libc-minor:unknown` | product dev_t number math, no syscall | - | OUT |  |
| `src/attach/pid_continuity.rs:923` | `read_ns_link` | `call:read_link:unknown` | product clock-comparability policy; no crate equivalent | - | OUT |  |
| `src/attach/pid_continuity.rs:931` | `read_ns_offsets` | `call:read_to_string:unknown` | product clock-comparability policy; no crate equivalent | - | OUT |  |
| `src/attach/prearm_witness.rs:538` | `finalize` | `call:read_to_string:literal` | product tracer-knob verdict read | - | OUT |  |
| `src/attach/prearm_witness.rs:590` | `map_file_identity` | `call:metadata:bound` | identity identity pin from metadata | - | OUT |  |
| `src/attach/prearm_witness.rs:608` | `upper_is_metacopy` | `call:libc-lgetxattr:unknown` | product witness overlay-metacopy xattr check | - | OUT |  |
| `src/attach/prearm_witness.rs:652` | `calibration_backing_accepted_with` | `call:canonicalize:unknown` | product witness path checks | - | OUT |  |
| `src/attach/prearm_witness.rs:666` | `layer_entry` | `call:is_dir:unknown` | product witness path checks (pure Metadata predicate, no I/O) | - | OUT |  |
| `src/attach/prearm_witness.rs:666` | `layer_entry` | `call:metadata:unknown` | product witness path checks | - | OUT |  |
| `src/attach/prearm_witness.rs:669` | `layer_entry` | `call:symlink_metadata:unknown` | product witness path checks | - | OUT |  |
| `src/attach/prearm_witness.rs:674` | `layer_entry` | `call:is_file:unknown` | product witness path checks (pure FileType predicate, no I/O) | - | OUT |  |
| `src/attach/prearm_witness.rs:793` | `start_with` | `call:metadata:unknown` | identity identity pin from metadata | - | OUT |  |
| `src/attach/prearm_witness.rs:799` | `start_with` | `call:open:unknown` | product witness path open (OpenOptions) | - | OUT |  |
| `src/attach/prearm_witness.rs:808` | `start_with` | `call:is_file:unknown` | product witness path checks (pure FileType predicate on the witness fstat, no I/O) | - | OUT |  |
| `src/attach/prearm_witness.rs:850` | `start_with` | `call:libc-syscall-gettid:unknown` | product tid identity query, no file contact | - | OUT |  |
| `src/attach/prearm_witness.rs:866` | `start_with` | `call:libc-mmap:unknown` | product private file mapping off held fd | - | OUT |  |
| `src/attach/prearm_witness.rs:886` | `start_with` | `call:libc-munmap:unknown` | product memory unmapping, no file contact | - | OUT |  |
| `src/attach/prearm_witness.rs:904` | `start_with` | `call:File-open:literal` | product mountinfo open stays; caller served | - | OUT |  |
| `src/attach/prearm_witness.rs:1135` | `witness_prog_misses` | `call:libc-syscall-bpf:unknown` | ebpf witness program info query (BPF_OBJ_GET_INFO_BY_FD) | - | OUT |  |
| `src/attach/prearm_witness.rs:1569` | `start` | `call:read_to_string:literal` | product tracer-knob verdict read | - | OUT |  |
| `src/attach/prearm_witness.rs:1582` | `start` | `call:read:unknown` | ebpf vmlinux BTF read | - | OUT |  |
| `src/attach/prearm_witness.rs:1597` | `start` | `call:libc-syscall-pidfd_open:unknown` | product pid-to-fd lookup, no path operand | - | OUT |  |
| `src/attach/selected_detailed.rs:396` | `with_cell` | `call:libc-sysconf:unknown` | product system configuration query, no file contact | - | OUT |  |
| `src/attach/selected_detailed.rs:399` | `with_cell` | `call:libc-mmap:unknown` | product shared mapping off held cell fd | - | OUT |  |
| `src/attach/selected_detailed.rs:417` | `drop` | `call:libc-munmap:unknown` | product memory unmapping, no file contact | - | OUT |  |
| `src/attach/snapshot.rs:37` | `counter_snapshot_with` | `call:unresolved:unknown` | ebpf BPF counter snapshot | - | OUT | injected `read` FnMut param (unresolved, rowed fail-closed); counter-map cells, no /proc |
| `src/attach/snapshot.rs:38` | `counter_snapshot_with` | `call:unresolved:unknown` | ebpf BPF counter snapshot | - | OUT | injected `read` FnMut param (unresolved, rowed fail-closed); counter-map cells, no /proc |
| `src/attach/snapshot.rs:39` | `counter_snapshot_with` | `call:unresolved:unknown` | ebpf BPF counter snapshot | - | OUT | injected `read` FnMut param (unresolved, rowed fail-closed); counter-map cells, no /proc |
| `src/attach/snapshot.rs:40` | `counter_snapshot_with` | `call:unresolved:unknown` | ebpf BPF counter snapshot | - | OUT | injected `read` FnMut param (unresolved, rowed fail-closed); counter-map cells, no /proc |
| `src/attach/snapshot.rs:41` | `counter_snapshot_with` | `call:unresolved:unknown` | ebpf BPF counter snapshot | - | OUT | injected `read` FnMut param (unresolved, rowed fail-closed); counter-map cells, no /proc |
| `src/attach/snapshot.rs:69` | `produced_snapshot_with` | `call:unresolved:unknown` | ebpf produced-counters snapshot | - | OUT | injected `read` FnMut param (unresolved, rowed fail-closed); counter-map cells, no /proc |
| `src/attach/snapshot.rs:70` | `produced_snapshot_with` | `call:unresolved:unknown` | ebpf produced-counters snapshot | - | OUT | injected `read` FnMut param (unresolved, rowed fail-closed); counter-map cells, no /proc |
| `src/attach/snapshot.rs:102` | `semantic_receipt_readback_range` | `call:unresolved:unknown` | ebpf receipt-table readback | - | OUT | injected `open` FnMut param (unresolved, rowed fail-closed); table gate, no /proc |
| `src/attach/snapshot.rs:105` | `semantic_receipt_readback_range` | `call:unresolved:unknown` | ebpf receipt-table readback | - | OUT | injected `read` FnMut param (unresolved, rowed fail-closed); receipt cells, no /proc |
| `src/attach/snapshot.rs:677` | `publish_tail_calls_with` | `call:unresolved:unknown` | ebpf tail-call slot readback | - | OUT | injected `read` FnMut param (unresolved, rowed fail-closed); map slots, no /proc |
| `src/attach/snapshot.rs:683` | `publish_tail_calls_with` | `call:unresolved:unknown` | ebpf tail-call slot readback | - | OUT | injected `read` FnMut param (unresolved, rowed fail-closed); map slots, no /proc |
| `src/attach/snapshot.rs:700` | `publish_pair_calls_with` | `call:unresolved:unknown` | ebpf pair-call slot readback | - | OUT | injected `read` FnMut param (unresolved, rowed fail-closed); map slots, no /proc |
| `src/attach/stop_gate.rs:72` | `from_map_fd` | `call:libc-sysconf:unknown` | product system configuration query, no file contact | - | OUT |  |
| `src/attach/stop_gate.rs:75` | `from_map_fd` | `call:libc-mmap:unknown` | product shared mapping off held map fd | - | OUT |  |
| `src/attach/stop_gate.rs:91` | `from_map_fd` | `call:libc-munmap:unknown` | product memory unmapping, no file contact | - | OUT |  |
| `src/attach/stop_gate.rs:166` | `drop` | `call:libc-munmap:unknown` | product memory unmapping, no file contact | - | OUT |  |
| `src/caller_metadata/consumer.rs:76` | `emit` | `call:opaque:unknown` | product JSON event writer | - | OUT | serde_json::json! DSL; `metadata` is a JSON key plus a binding, never fs::metadata (opaque) |
| `src/capacity.rs:691` | `mem_total_bytes` | `call:read_to_string:literal` | product capacity sizing policy | - | OUT |  |
| `src/caps.rs:290` | `read_sets_via_capget` | `call:libc-syscall-capget:unknown` | product capability query, no file contact | - | OUT |  |
| `src/caps.rs:321` | `read_effective` | `call:read_to_string:literal` | product status read stays; CapEff parse switches (exact row) | - | OUT |  |
| `src/caps.rs:397` | `drop_to_keep` | `call:libc-syscall-capget:unknown` | product capability query, no file contact | - | OUT |  |
| `src/caps.rs:413` | `drop_to_keep` | `call:libc-syscall-capset:unknown` | product capability set, no file contact | - | OUT |  |
| `src/caps.rs:418` | `drop_to_keep` | `call:libc-syscall-prctl:unknown` | product ambient capability clear (PR_CAP_AMBIENT, CLEAR_ALL) | - | OUT |  |
| `src/caps.rs:493` | `keep_mask_for_command` | `call:libc-geteuid:unknown` | product euid identity query, no file contact | - | OUT |  |
| `src/caps.rs:504` | `keep_mask_for_command` | `call:libc-geteuid:unknown` | product euid identity query, no file contact | - | OUT |  |
| `src/cgroup_stop_acceptance.rs:89` | `poll` | `call:libc-poll:unknown` | product stop-descriptor poll | - | OUT |  |
| `src/cgroup_stop_acceptance.rs:224` | `from_environment` | `call:libc-fcntl:unknown` | product descriptor-flags read on env fd (F_GETFD) | - | OUT |  |
| `src/cgroup_stop_acceptance.rs:228` | `from_environment` | `call:libc-fcntl:unknown` | product cloexec set on env fd (F_SETFD) | - | OUT |  |
| `src/cgroup_stop_acceptance.rs:234` | `from_environment` | `call:libc-getsockopt:unknown` | product peer-credential query (SO_PEERCRED) | - | OUT |  |
| `src/cgroup_stop_acceptance.rs:244` | `from_environment` | `call:libc-getppid:unknown` | product ppid identity query, no file contact | - | OUT |  |
| `src/cgroup_stop_acceptance.rs:245` | `from_environment` | `call:libc-geteuid:unknown` | product euid identity query, no file contact | - | OUT |  |
| `src/cgroup_stop_acceptance.rs:252` | `from_environment` | `call:libc-getsockopt:unknown` | product socket-type query (SO_TYPE) | - | OUT |  |
| `src/cli_validation.rs:28` | `validate_excludes` | `call:metadata:unknown` | product CLI path validation | - | OUT |  |
| `src/cli_validation.rs:68` | `exclude_conflict` | `call:metadata:unknown` | product CLI path validation | - | OUT |  |
| `src/cli_validation.rs:158` | `validate_forwarding` | `call:metadata:unknown` | product CLI path validation | - | OUT |  |
| `src/cli_validation.rs:211` | `manifest_attested_paths` | `call:open_regular:unknown` | product CLI path validation | - | OUT |  |
| `src/discovery/caller_registry/caller_adapter_admit.rs:214` | `admit` | `call:open:unknown` | product caller source open (non-fs) | - | OUT |  |
| `src/discovery/caller_registry/caller_adapter_admit.rs:309` | `prepare_scoped_caller` | `call:open:unknown` | product caller source open (non-fs) | - | OUT |  |
| `src/discovery/caller_registry/cold_admission.rs:58` | `live_survivor_tids` | `call:read_dir:literal` | product mint/composition policy stays | - | OUT |  |
| `src/discovery/caller_registry/cold_admission.rs:105` | `cold_admit_member_with_relist` | `call:read_dir:literal` | product mint/composition policy stays | - | OUT |  |
| `src/discovery/caller_registry/process_identity.rs:186` | `read_exe_maps_identity_with` | `call:read_link:bound` | identity exe link for maps identity | - | OUT |  |
| `src/discovery/caller_registry/process_identity.rs:188` | `read_exe_maps_identity_with` | `call:metadata:bound` | identity exe metadata for maps identity | - | OUT |  |
| `src/discovery/caller_registry/process_identity.rs:213` | `read_exe_identity` | `call:metadata:bound` | identity exe stat for pid identity | - | OUT |  |
| `src/discovery/caller_registry/process_identity.rs:214` | `read_exe_identity` | `call:read_link:bound` | identity exe link for pid identity | - | OUT |  |
| `src/discovery/caller_registry/process_identity.rs:231` | `exe_identity_from_followed_metadata` | `call:is_file:unknown` | identity exe regularity gate on held metadata; identity lane (pure predicate, no I/O) | - | OUT |  |
| `src/discovery/caller_registry/process_identity.rs:268` | `read_cgroup_text` | `call:read_to_string:literal` | `cgroup::read_cgroup_text` | - | IN | part of the port |
| `src/discovery/caller_registry/process_identity.rs:494` | `open` | `call:unresolved:unknown` | product pidfd custody opener | - | OUT | glob-imported PidPin::open root (unresolved, rowed fail-closed); pid custody open stays, no pidfd port |
| `src/discovery/caller_registry/process_identity.rs:528` | `status_nspid` | `call:read_to_string:literal` | product status read stays (composition) | - | OUT |  |
| `src/discovery/confirm_shards.rs:597` | `record` | `call:open:unknown` | product io.open(pid) (non-fs) | - | OUT |  |
| `src/discovery/elf_needed.rs:155` | `learn_view_exe` | `call:read_link:literal` | elf exe link for loader facts; elf lane | - | OUT |  |
| `src/discovery/elf_needed.rs:156` | `learn_view_exe` | `call:metadata:bound` | elf exe metadata for loader facts; elf lane | - | OUT |  |
| `src/discovery/elf_needed.rs:171` | `cache_key_of_metadata` | `call:libc-major:unknown` | elf dev_t number math, no syscall; elf lane | - | OUT |  |
| `src/discovery/elf_needed.rs:172` | `cache_key_of_metadata` | `call:libc-minor:unknown` | elf dev_t number math, no syscall; elf lane | - | OUT |  |
| `src/discovery/elf_needed.rs:265` | `identity_of` | `call:libc-major:unknown` | elf dev_t number math, no syscall; elf lane | - | OUT |  |
| `src/discovery/elf_needed.rs:266` | `identity_of` | `call:libc-minor:unknown` | elf dev_t number math, no syscall; elf lane | - | OUT |  |
| `src/discovery/elf_needed.rs:538` | `analyze_executable` | `call:open_regular:unknown` | elf exe open for loader analysis via staying wrapper | - | OUT |  |
| `src/discovery/elf_needed.rs:630` | `verify_unchanged` | `call:open_regular:unknown` | elf exe open for unchanged check via staying wrapper | - | OUT |  |
| `src/discovery/elf_needed.rs:778` | `resolve_needed` | `call:open_regular:unknown` | elf exe open for needed-resolve via staying wrapper | - | OUT |  |
| `src/discovery/engine.rs:3751` | `scope_pids` | `call:read_dir:literal` | product discovery census policy | - | OUT |  |
| `src/discovery/engine.rs:3798` | `scope_pids` | `call:read_to_string:bound` | cgroup cgroup.procs read in scope census; cgroup lane | - | OUT |  |
| `src/discovery/engine.rs:3835` | `scope_pids` | `call:read_dir:bound` | product discovery census policy | - | OUT |  |
| `src/discovery/engine.rs:3852` | `scope_pids` | `call:is_dir:unknown` | product discovery census policy (pure FileType predicate on dir entries, no I/O) | - | OUT |  |
| `src/discovery/engine.rs:4239` | `pid_is_user_process` | `call:read_to_string:proc_root` | product stat text stays; flags+PF_KTHREAD verdict switches (exact rows :9936-:9937) | - | OUT |  |
| `src/discovery/engine.rs:4274` | `newcomer_arrival_possible` | `call:read_to_string:proc_root` | product stat text stays; frame+is-dead verdict switches (exact rows :10075/:10081) | - | OUT |  |
| `src/discovery/engine.rs:4392` | `sweep_process_maps` | `call:File-open:literal` | product maps openers stay (paths via ProcRoot) | - | OUT |  |
| `src/discovery/engine.rs:5131` | `read` | `call:is_file:unknown` | product retained-executable snapshot regularity gate (pure FileType predicate, no I/O) | - | OUT |  |
| `src/discovery/engine/getter/prefault.rs:295` | `prefault_read_ranges` | `call:unresolved:unknown` | product prefault range read | - | OUT | caller-supplied read closure root (unresolved, rowed fail-closed); prefault stays, no port |
| `src/discovery/engine/initial.rs:2810` | `kernel_thread_exclusions` | `call:read_to_string:proc_root` | product stat text stays; kthread verdict switches (exact row :9772) | - | OUT |  |
| `src/discovery/engine/initial_plan.rs:1583` | `getter_manifest_objects` | `call:metadata:unknown` | product manifest check | - | OUT |  |
| `src/discovery/engine/learn.rs:1582` | `learned_held_dentry_unlinked` | `call:read_link:literal` | product unmetered one-shot dentry check (readlink_once needs an admission policy) | - | OUT |  |
| `src/discovery/engine/learn.rs:1590` | `learned_held_dentry_unlinked` | `call:metadata:bound` | product dentry check | - | OUT | stats an own-fd-derived path (bound via /proc/self/fd link); dentry-identity check stays, no metadata port |
| `src/discovery/engine/loader.rs:197` | `loader_locator` | `call:unresolved:unknown` | product retained-executable snapshot reads | - | OUT | glob-imported FileSnapshot::read root (unresolved, rowed fail-closed); executable bytes, never /proc |
| `src/discovery/engine/loader.rs:200` | `loader_locator` | `call:unresolved:unknown` | product retained-executable snapshot reads | - | OUT | glob-imported FileSnapshot::read root (unresolved, rowed fail-closed); executable bytes, never /proc |
| `src/discovery/engine/loader.rs:216` | `loader_locator` | `call:unresolved:unknown` | product retained-executable snapshot reads | - | OUT | glob-imported FileSnapshot::read root (unresolved, rowed fail-closed); executable bytes, never /proc |
| `src/discovery/engine/loader.rs:1015` | `loader_exe_is_gone` | `call:read_link:literal` | product loader verdict | - | OUT |  |
| `src/discovery/engine/loader_arm.rs:313` | `maps_is_empty` | `call:File-open:proc_root` | product maps emptiness probe stays; no crate equivalent | - | OUT |  |
| `src/discovery/engine/loader_arm.rs:1480` | `loader_arm_scan_authority` | `call:unresolved:unknown` | product retained-executable snapshot reads | - | OUT | glob-imported FileSnapshot::read root (unresolved, rowed fail-closed); executable bytes, never /proc |
| `src/discovery/engine/loader_arm.rs:2357` | `arm_loader_for_view` | `call:unresolved:unknown` | product retained-executable snapshot reads | - | OUT | glob-imported FileSnapshot::read root (unresolved, rowed fail-closed); executable bytes, never /proc |
| `src/discovery/engine/loader_arm.rs:3498` | `active_loader_hook_count` | `call:unresolved:unknown` | product retained-executable snapshot reads | - | OUT | glob-imported FileSnapshot::read root (unresolved, rowed fail-closed); executable bytes, never /proc |
| `src/discovery/engine/owned_watch.rs:851` | `owned_watch_member_image` | `call:metadata:proc_root` | product exe metadata stays (watch verdict; custom) | - | OUT |  |
| `src/discovery/engine/refresh.rs:241` | `waiter_proof` | `call:exists:proc_root` | product refresh-retry reachability probe stays (scheduler liveness, not identity) | - | OUT |  |
| `src/discovery/engine/resume_arm.rs:123` | `live_exe_identity` | `call:File-open:literal` | product exe identity for deferred-arm resume validation stays (fails closed on any error) | - | OUT |  |
| `src/discovery/engine/retire.rs:292` | `file_coverage_retire` | `call:open:unknown` | product coverage opens (non-fs) | - | OUT |  |
| `src/discovery/engine/scan_orch.rs:1403` | `reconcile_slice` | `call:File-open:literal` | product maps openers stay (paths via ProcRoot) | - | OUT |  |
| `src/discovery/engine/selection.rs:29` | `cached_user_process_pids` | `call:metadata:bound` | product pids cache guards | - | OUT |  |
| `src/discovery/engine/selection.rs:61` | `cached_user_process_pids` | `call:read_to_string:bound` | product pids cache guards | - | OUT |  |
| `src/discovery/engine/selection.rs:318` | `open_owned_selection` | `call:open:unknown` | product coverage opens (non-fs) | - | OUT |  |
| `src/discovery/engine/selection.rs:1687` | `read_process_table_layout` | `call:unresolved:unknown` | product process-table layout reads | - | OUT | local `open` closure over the view filesystem (unresolved, rowed fail-closed); executable open, never /proc |
| `src/discovery/engine/selection.rs:1690` | `read_process_table_layout` | `call:unresolved:unknown` | product process-table layout reads | - | OUT | glob-imported FileSnapshot::read root (unresolved, rowed fail-closed); executable bytes, never /proc |
| `src/discovery/engine/selection.rs:1699` | `read_process_table_layout` | `call:unresolved:unknown` | product process-table layout reads | - | OUT | local `open` closure over the view filesystem (unresolved, rowed fail-closed); executable open, never /proc |
| `src/discovery/engine/selection.rs:1702` | `read_process_table_layout` | `call:unresolved:unknown` | product process-table layout reads | - | OUT | glob-imported FileSnapshot::read root (unresolved, rowed fail-closed); executable bytes, never /proc |
| `src/discovery/engine/selection.rs:1703` | `read_process_table_layout` | `call:unresolved:unknown` | product process-table layout reads | - | OUT | glob-imported FileSnapshot::read root (unresolved, rowed fail-closed); executable bytes, never /proc |
| `src/discovery/engine/views.rs:3081` | `pid_is_kernel_thread` | `call:read_to_string:proc_root` | product stat text stays; flags+PF_KTHREAD verdict switches (exact rows :10023-:10024) | - | OUT |  |
| `src/discovery/identity/file_proofs_identity.rs:15` | `on_overlayfs` | `call:libc-fstatfs:unknown` | identity overlay fstype check; identity lane | - | OUT |  |
| `src/discovery/identity/file_proofs_identity.rs:93` | `stat_dev_pair` | `call:libc-major:unknown` | identity dev_t number math, no syscall; identity lane | - | OUT |  |
| `src/discovery/identity/file_proofs_identity.rs:94` | `stat_dev_pair` | `call:libc-minor:unknown` | identity dev_t number math, no syscall; identity lane | - | OUT |  |
| `src/discovery/identity/file_proofs_identity.rs:131` | `filesystem_without_unique_inodes_metered` | `call:metered_find_line:literal` | product fdinfo path for admit-policy find; wrapper stays product-side | - | OUT |  |
| `src/discovery/identity/file_proofs_identity.rs:141` | `filesystem_without_unique_inodes_metered` | `call:metered_find_line:literal` | product mountinfo path for admit-policy find; wrapper stays product-side | - | OUT |  |
| `src/discovery/identity/file_proofs_identity.rs:168` | `filesystem_without_unique_inodes_metered` | `call:metered_find_line:literal` | product mountinfo path for admit-policy find; wrapper stays product-side | - | OUT |  |
| `src/discovery/identity/file_proofs_identity.rs:309` | `identity_of` | `call:File-open:literal` | product mountinfo open stays; callers served | - | OUT |  |
| `src/discovery/identity/file_proofs_keys.rs:174` | `key_is_identity` | `call:libc-makedev:unknown` | identity dev_t number math, no syscall; identity lane | - | OUT |  |
| `src/discovery/identity/file_proofs_keys.rs:191` | `map_files_identity` | `call:map_files_entry_identity:literal` | identity map_files entry identity via staying wrapper | - | OUT | literal /proc/{pid}/map_files path |
| `src/discovery/identity/file_proofs_keys.rs:210` | `open` | `call:open:literal` | identity map_files dir open (bridge); identity lane | - | OUT | OpenOptions O_DIRECTORY |
| `src/discovery/identity/file_proofs_keys.rs:232` | `identity` | `call:libc-fstatat:unknown` | identity map_files entry stat; identity lane | - | OUT |  |
| `src/discovery/identity/file_proofs_keys.rs:288` | `map_files_entry_identity` | `call:metadata:unknown` | identity map_files entry identity metadata | - | OUT |  |
| `src/discovery/identity/file_proofs_keys.rs:298` | `map_files_entry_file` | `call:map_files_entry_identity:unknown` | identity map_files entry identity via staying wrapper | - | OUT |  |
| `src/discovery/identity/file_proofs_keys.rs:302` | `map_files_entry_file` | `call:libc-statfs:unknown` | identity map_files fs-magic stat; identity lane | - | OUT |  |
| `src/discovery/identity/file_proofs_keys.rs:323` | `self_mapped_file` | `call:libc-sysconf:unknown` | identity system configuration query, no file contact; identity lane | - | OUT |  |
| `src/discovery/identity/file_proofs_keys.rs:328` | `self_mapped_file` | `call:libc-mmap:unknown` | identity private self-mapping off held fd; identity lane | - | OUT |  |
| `src/discovery/identity/file_proofs_keys.rs:351` | `self_mapped_file` | `call:read_to_string:literal` | identity probe-policy maps read; identity lane | - | OUT |  |
| `src/discovery/identity/file_proofs_keys.rs:407` | `drop` | `call:libc-munmap:unknown` | identity memory unmapping, no file contact; identity lane | - | OUT |  |
| `src/discovery/identity/file_proofs_keys.rs:715` | `pin_map_files_fallback` | `call:File-open:literal` | identity map_files bridge open; identity lane | - | OUT |  |
| `src/discovery/identity/file_proofs_keys.rs:730` | `pin_map_files_fallback` | `call:is_file:bound` | identity map_files fallback regularity gate; identity lane (pure predicate on held metadata, no I/O) | - | OUT |  |
| `src/discovery/identity/file_proofs_keys.rs:811` | `pin_map_files_fallback` | `call:libc-major:bound` | identity dev_t number math, no syscall; identity lane | - | OUT |  |
| `src/discovery/identity/file_proofs_keys.rs:812` | `pin_map_files_fallback` | `call:libc-minor:bound` | identity dev_t number math, no syscall; identity lane | - | OUT |  |
| `src/discovery/identity/file_proofs_open.rs:30` | `open_view_object_cached` | `call:open_regular:unknown` | product object open via staying wrapper | - | OUT |  |
| `src/discovery/identity/file_proofs_open.rs:120` | `identity_in_cached_table` | `call:File-open:literal` | product mountinfo open stays; callers served | - | OUT |  |
| `src/discovery/identity/file_proofs_open.rs:225` | `learned_retry_maps_key` | `call:libc-major:unknown` | identity dev_t number math, no syscall; identity lane | - | OUT |  |
| `src/discovery/identity/file_proofs_open.rs:226` | `learned_retry_maps_key` | `call:libc-minor:unknown` | identity dev_t number math, no syscall; identity lane | - | OUT |  |
| `src/discovery/identity/file_proofs_open.rs:230` | `learned_retry_maps_key` | `call:File-open:literal` | product mountinfo open stays; callers served | - | OUT |  |
| `src/discovery/identity/manifest_pin.rs:156` | `open_manifest_locator` | `call:try_exists:unknown` | product manifest locator existence probe via staying wrapper | - | OUT |  |
| `src/discovery/identity/manifest_pin.rs:169` | `open_manifest_locator` | `call:open_object:unknown` | product inner call of staying wrapper open_manifest_locator | - | OUT |  |
| `src/discovery/identity/manifest_pin.rs:244` | `identity_of_in_loader_table_with_verifier` | `call:File-open:literal` | product mountinfo open stays; caller served | - | OUT |  |
| `src/discovery/identity/manifest_pin_read.rs:205` | `pin_manifest_objects_with_read_policy` | `call:try_exists:bound` | product manifest pin existence probe | - | OUT |  |
| `src/discovery/identity/manifest_pin_read.rs:221` | `pin_manifest_objects_with_read_policy` | `call:open_manifest_locator:bound` | product locator open via staying wrapper | - | OUT |  |
| `src/discovery/identity/manifest_pin_read.rs:233` | `pin_manifest_objects_with_read_policy` | `call:open_manifest_locator:bound` | product locator open via staying wrapper | - | OUT |  |
| `src/discovery/identity/manifest_pin_read.rs:260` | `pin_manifest_objects_with_read_policy` | `call:File-open:literal` | product mountinfo open stays; callers served | - | OUT |  |
| `src/discovery/identity/pins_table.rs:32` | `pin_of_fd` | `call:libc-fstat:unknown` | identity identity pin from held fd; identity lane | - | OUT |  |
| `src/discovery/identity/prearm_pin.rs:313` | `prove_prearm_requests_in_views` | `call:open_manifest_locator:unknown` | product locator open via staying wrapper | - | OUT |  |
| `src/discovery/identity/prearm_pin.rs:325` | `prove_prearm_requests_in_views` | `call:open_manifest_locator:unknown` | product locator open via staying wrapper | - | OUT |  |
| `src/discovery/identity/prearm_pin.rs:349` | `prove_prearm_requests_in_views` | `call:File-open:literal` | product mountinfo open stays; callers served | - | OUT |  |
| `src/discovery/identity/scanned_bind_modules.rs:768` | `pin_scanned_object_inner` | `call:open_object_errno:unknown` | product object open via staying wrapper | - | OUT |  |
| `src/discovery/inventory_workload.rs:424` | `count_fds` | `call:read_dir:literal` | product test-supporting census reads | - | OUT |  |
| `src/discovery/inventory_workload.rs:431` | `rss_bytes` | `call:read_to_string:literal` | `stat::parse_statm_rss_kb` | `statm_matches_the_oracle:oracle::parse_statm_rss_kb:procfs::parse_statm_rss_kb` | IN | read feeds a custom inline resident-pages parse (split_whitespace().nth(1)) with no exact row; the parse switches (read stays std) |
| `src/discovery/inventory_workload.rs:438` | `rss_bytes` | `call:libc-sysconf:unknown` | product system configuration query, no file contact | - | OUT |  |
| `src/discovery/inventory_workload.rs:455` | `count_owned_pidfds` | `call:read_dir:literal` | product test-supporting census reads | - | OUT |  |
| `src/discovery/inventory_workload.rs:460` | `count_owned_pidfds` | `call:read_link:bound` | product test-supporting census reads | - | OUT |  |
| `src/discovery/inventory_workload.rs:468` | `count_owned_pidfds` | `call:read_to_string:literal` | product fdinfo read stays; Pid parse switches (exact row) | - | OUT |  |
| `src/discovery/inventory_workload.rs:517` | `drop` | `call:libc-closedir:unknown` | product fd-census dir handle close (held DIR*) | - | OUT |  |
| `src/discovery/inventory_workload.rs:521` | `fd_resources_attempt` | `call:libc-opendir:literal` | product raw fd-census opendir stays; the census loop is product-side | - | OUT |  |
| `src/discovery/inventory_workload.rs:527` | `fd_resources_attempt` | `call:libc-dirfd:bound` | product fd-census dirfd (held DIR*) | - | OUT |  |
| `src/discovery/inventory_workload.rs:536` | `fd_resources_attempt` | `call:libc-__errno_location:unknown` | product errno cell address, no file contact | - | OUT |  |
| `src/discovery/inventory_workload.rs:537` | `fd_resources_attempt` | `call:libc-readdir:bound` | product fd-census readdir over proc pid-fd entries (held DIR*) | - | OUT |  |
| `src/discovery/inventory_workload.rs:568` | `fd_resources_attempt` | `call:read_link:bound` | product census link/metadata reads | - | OUT |  |
| `src/discovery/inventory_workload.rs:573` | `fd_resources_attempt` | `call:metadata:bound` | product census link/metadata reads | - | OUT |  |
| `src/discovery/inventory_workload.rs:579` | `fd_resources_attempt` | `call:read_to_string:literal` | product fdinfo read stays; Pid parse switches (exact row) | - | OUT |  |
| `src/discovery/inventory_workload.rs:717` | `peak_rss_bytes` | `call:read_to_string:literal` | product test-supporting census reads | - | OUT |  |
| `src/discovery/loader.rs:223` | `host_monotonic_ns` | `call:read_link:literal` | product clock-comparability policy; no crate equivalent | - | OUT |  |
| `src/discovery/loader.rs:224` | `host_monotonic_ns` | `call:read_link:literal` | product clock-comparability policy; no crate equivalent | - | OUT |  |
| `src/discovery/loader.rs:225` | `host_monotonic_ns` | `call:read_to_string:literal` | product clock-comparability policy; no crate equivalent | - | OUT |  |
| `src/discovery/member_stop.rs:351` | `process_gone` | `call:symlink_metadata:literal` | product exit verdict | - | OUT |  |
| `src/discovery/member_stop.rs:360` | `signal_by_number` | `call:libc-kill:unknown` | product signal delivery to pid, no file contact | - | OUT |  |
| `src/discovery/member_stop.rs:553` | `open_exec_row` | `call:File-open:bound` | product member exec row open | - | OUT |  |
| `src/discovery/member_stop.rs:1099` | `outside_module_selection` | `call:metadata:unknown` | product module selection checks | - | OUT |  |
| `src/discovery/member_stop.rs:1121` | `outside_module_selection` | `call:metadata:unknown` | product module selection checks | - | OUT |  |
| `src/discovery/pause.rs:3379` | `read_task_states` | `call:read_dir:literal` | product task-dir census via read_dir stays; no crate census API | - | OUT |  |
| `src/discovery/pause.rs:3390` | `read_task_states` | `call:read:bound` | product task stat byte read stays; byte framers switch (exact rows) | - | OUT | framers need bytes (non-UTF8); read_stat_bytes serves UTF-8 |
| `src/discovery/pause.rs:3417` | `read_task_samples` | `call:read_dir:literal` | product task-dir census via read_dir stays; no crate census API | - | OUT |  |
| `src/discovery/pause.rs:3428` | `read_task_samples` | `call:read:bound` | product task stat byte read stays; byte framers switch (exact rows) | - | OUT | framers need bytes (non-UTF8); read_stat_bytes serves UTF-8 |
| `src/discovery/pause.rs:3543` | `clock_tick_ns` | `call:libc-sysconf:unknown` | product system configuration query, no file contact | - | OUT |  |
| `src/discovery/pause.rs:3556` | `boot_ns` | `call:libc-clock_gettime:unknown` | product clock read, no file contact | - | OUT |  |
| `src/discovery/pause.rs:3633` | `hook_attach_window` | `call:open:unknown` | product HOOK_ATTACH_CLOCK open (non-fs) | - | OUT |  |
| `src/discovery/refresh_queue.rs:455` | `relieve_one` | `call:exists:literal` | product queue-relief victim scan probe stays (scheduler, not identity) | - | OUT |  |
| `src/discovery/retained_member.rs:125` | `stat` | `call:libc-fstatat:unknown` | product held-dir entry stat stays; no crate dirfd-stat (stat_at stays in-tree) | - | OUT |  |
| `src/discovery/retained_member.rs:338` | `read_exe_identity` | `call:read_link_relative:wrapper` | identity member exe-link read off the held dir; identity lane | - | OUT | call of staying wrapper read_link_relative |
| `src/discovery/retained_member.rs:475` | `thread_alive_in_group` | `call:libc-syscall-tgkill:unknown` | product thread signal delivery, no file contact | - | OUT |  |
| `src/discovery/retained_member.rs:477` | `thread_alive_in_group` | `call:libc-c_long-from:unknown` | product integer conversion, no syscall | - | OUT |  |
| `src/discovery/retained_member.rs:478` | `thread_alive_in_group` | `call:libc-c_long-from:unknown` | product integer conversion, no syscall | - | OUT |  |
| `src/discovery/retained_member.rs:509` | `open_proc_dir` | `call:libc-open:unknown` | `proc_dir::ProcDir::open` | - | IN | part of the port |
| `src/discovery/retained_member.rs:533` | `open_relative` | `call:libc-openat:unknown` | `proc_dir::ProcDir::open_entry` | - | IN | part of the port (open_entry shape; the dir shape shares these flags, see the DEF row) |
| `src/discovery/retained_member.rs:550` | `open_follow_relative` | `call:libc-openat:unknown` | `proc_dir::ProcDir::open_entry_follow` | - | IN | part of the port |
| `src/discovery/retained_member.rs:575` | `read_link_relative` | `call:libc-readlinkat:unknown` | identity member exe-link read off the held dir; identity lane | - | OUT |  |
| `src/discovery/retained_member.rs:599` | `read_task_stat` | `call:read_to_string:unknown` | product task stat text read stays; parse_stat switches (exact rows) | - | OUT |  |
| `src/discovery/scan/acquire.rs:1202` | `open_map_files` | `call:File-open:literal` | identity map_files bridge open; identity lane | - | OUT |  |
| `src/discovery/scan/acquire.rs:1220` | `stat_text` | `call:read_to_string:literal` | product seam-default stat read | - | OUT |  |
| `src/discovery/scan/acquire.rs:1227` | `exe_target` | `call:read_link:literal` | product seam-default exe link | - | OUT |  |
| `src/discovery/scan/acquire.rs:1291` | `restated_fd_key` | `call:libc-major:unknown` | product dev_t number math, no syscall | - | OUT |  |
| `src/discovery/scan/acquire.rs:1292` | `restated_fd_key` | `call:libc-minor:unknown` | product dev_t number math, no syscall | - | OUT |  |
| `src/discovery/scan/acquire.rs:1633` | `open_lower_candidate` | `call:open_object:unknown` | product object open via staying wrapper | - | OUT |  |
| `src/discovery/scan/bracket.rs:199` | `startup_exclude_conflict` | `call:File-open:unknown` | product startup exclude checks | - | OUT |  |
| `src/discovery/scan/bracket.rs:204` | `startup_exclude_conflict` | `call:metadata:unknown` | product startup exclude checks | - | OUT |  |
| `src/discovery/scan/bracket.rs:216` | `startup_exclude_conflict` | `call:canonicalize:unknown` | product startup exclude checks | - | OUT |  |
| `src/discovery/scan/bracket.rs:293` | `resume_view_exec` | `call:unresolved:unknown` | product exe-link read seam | - | OUT | injected `read` FnOnce param returning LinkRead (unresolved, rowed fail-closed); target proven at the seam callers |
| `src/discovery/scan/bracket.rs:971` | `scan_view_examined_mode` | `call:metadata:unknown` | product examined-mode check | - | OUT |  |
| `src/discovery/scan/cache.rs:285` | `preopen_target_fs` | `call:libc-statfs:unknown` | product preopen fs-magic gate | - | OUT |  |
| `src/discovery/scan/cache.rs:296` | `preopen_target_fs` | `call:libc-statvfs:unknown` | product preopen read-only gate | - | OUT |  |
| `src/discovery/scan/cache.rs:314` | `preopen_same_mount_ns` | `call:metadata:literal` | product identity numbering | - | OUT |  |
| `src/discovery/scan/cache.rs:327` | `preopen_roots_match` | `call:metadata:unknown` | product preopen root checks | - | OUT |  |
| `src/discovery/scan/cache.rs:328` | `preopen_roots_match` | `call:metadata:unknown` | product preopen root checks | - | OUT |  |
| `src/discovery/scan/cache.rs:469` | `preopen_consult` | `call:metadata:unknown` | product preopen root checks | - | OUT |  |
| `src/discovery/scan/witness.rs:367` | `target_maps_now_empty` | `call:File-open:literal` | product one-byte maps emptiness probe stays; no crate equivalent | - | OUT |  |
| `src/discovery/scan/witness.rs:524` | `map_files_open_proven` | `call:is_file:unknown` | identity map_files regularity gate; identity lane (pure predicate on held metadata, no I/O) | - | OUT |  |
| `src/discovery/scan/witness.rs:653` | `hint_identity` | `call:open_object:unknown` | product object open via staying wrapper | - | OUT |  |
| `src/discovery/scan/witness.rs:712` | `hint_gate` | `call:open_object:unknown` | product object open via staying wrapper | - | OUT |  |
| `src/discovery/scan/witness.rs:781` | `opened_file_identity_guard` | `call:libc-major:unknown` | product dev_t number math, no syscall | - | OUT |  |
| `src/discovery/scan/witness.rs:782` | `opened_file_identity_guard` | `call:libc-minor:unknown` | product dev_t number math, no syscall | - | OUT |  |
| `src/discovery/sweep_attribution.rs:1334` | `try_snapshot_typed` | `call:libc-getrlimit:unknown` | product resource limit query, no file contact | - | OUT |  |
| `src/discovery/sweep_attribution.rs:1340` | `try_snapshot_typed` | `call:read_dir:literal` | hostenv fd-census copy collapses to the hostenv lane | - | OUT |  |
| `src/discovery/sweep_attribution.rs:1400` | `allowance` | `call:libc-getrlimit:unknown` | product resource limit query, no file contact | - | OUT |  |
| `src/discovery/sweep_attribution.rs:1405` | `allowance` | `call:read_dir:literal` | product fd census stays; no crate API | - | OUT |  |
| `src/discovery/sweep_attribution.rs:1909` | `prepare_confirmation` | `call:open:unknown` | product io.open(pid) (non-fs) | - | OUT |  |
| `src/discovery/sweep_attribution.rs:2172` | `lone_survivor_tid` | `call:read_dir:literal` | product attribution policy task census | - | OUT |  |
| `src/discovery/sweep_attribution.rs:2572` | `open` | `call:open:unknown` | product io.open(pid) (non-fs) | - | OUT |  |
| `src/discovery/sweep_attribution.rs:2622` | `open_maps` | `call:File-open:literal` | product maps opener stays | - | OUT |  |
| `src/discovery/unbound_exe.rs:71` | `canonical_spelling` | `call:canonicalize:unknown` | product spelling canonicalization | - | OUT | inner canonicalize of staying wrapper canonical_spelling |
| `src/discovery/unbound_exe.rs:82` | `dedupe_canonical` | `call:canonical_spelling:unknown` | product spelling dedupe via staying wrapper | - | OUT |  |
| `src/discovery/unbound_exe.rs:99` | `open_probe` | `call:open:unknown` | product inner open of staying wrapper open_proc_exe_link | - | OUT |  |
| `src/discovery/unbound_exe.rs:117` | `open_proc_exe_link` | `call:open:unknown` | product inner open of staying wrapper open_probe | - | OUT |  |
| `src/discovery/unbound_exe.rs:131` | `real_maps_identity` | `call:open_probe:unknown` | product probe open via staying wrapper; custom maps identity stays | - | OUT |  |
| `src/discovery/unbound_exe.rs:141` | `real_maps_identity_proc_exe_link` | `call:open_proc_exe_link:unknown` | product exe-link open via staying wrapper; custom maps identity stays | - | OUT |  |
| `src/discovery/unbound_exe.rs:150` | `maps_identity_of_open_file` | `call:is_file:unknown` | product maps-identity probe regularity gate (pure predicate, no I/O); custom identity stays | - | OUT |  |
| `src/discovery/unbound_exe.rs:157` | `maps_identity_of_open_file` | `call:libc-mmap:unknown` | identity private mapping of open file for identity; identity lane | - | OUT |  |
| `src/discovery/unbound_exe.rs:170` | `maps_identity_of_open_file` | `call:read_to_string:literal` | product maps text read stays for custom maps_identity_at (stays); parse_maps not used here | - | OUT | round-3 SHAPE split: the custom identity match stays product-side |
| `src/discovery/unbound_exe.rs:175` | `maps_identity_of_open_file` | `call:libc-munmap:unknown` | product memory unmapping, no file contact | - | OUT |  |
| `src/discovery/unbound_exe.rs:327` | `resolve` | `call:canonical_spelling:unknown` | product spelling dedupe via staying wrapper | - | OUT |  |
| `src/discovery/unbound_exe.rs:497` | `index_dir` | `call:read_dir:unknown` | product dir index | - | OUT |  |
| `src/discovery/unbound_exe.rs:509` | `index_dir` | `call:symlink_metadata:unknown` | product dir index | - | OUT |  |
| `src/discovery/unbound_exe.rs:514` | `index_dir` | `call:metadata:unknown` | product dir index | - | OUT |  |
| `src/discovery/unbound_exe.rs:518` | `index_dir` | `call:is_file:unknown` | product exe-index entry check (pure Metadata predicate, no I/O) | - | OUT |  |
| `src/discovery/unbound_exe.rs:536` | `index_dir` | `call:is_dir:unknown` | product exe-index libexec subdir probe (Path::is_dir over the fixed libexec root) | - | OUT |  |
| `src/doctor.rs:577` | `kernel_release_check` | `call:read_to_string:literal` | product kernel-facts reads; hostenv candidacy | - | OUT |  |
| `src/doctor.rs:591` | `btf_check` | `call:File-open:unknown` | ebpf BTF object open in btf_check | - | OUT |  |
| `src/doctor.rs:611` | `lockdown_check` | `call:read_to_string:unknown` | product lockdown check | - | OUT |  |
| `src/doctor.rs:636` | `sysctl_check` | `call:read_to_string:unknown` | product sysctl check | - | OUT |  |
| `src/doctor.rs:692` | `paranoid_check` | `call:read_to_string:literal` | product kernel-facts reads; hostenv candidacy | - | OUT |  |
| `src/doctor.rs:773` | `read_cap_eff` | `call:read_to_string:literal` | product status read stays; CapEff parse switches (exact row) | - | OUT |  |
| `src/doctor.rs:1049` | `running_in_container` | `call:exists:unknown` | hostenv container detection (dockerenv probe); hostenv lane | - | OUT |  |
| `src/doctor.rs:1050` | `running_in_container` | `call:exists:unknown` | hostenv container detection (containerenv probe); hostenv lane | - | OUT |  |
| `src/doctor.rs:1369` | `loader_sample_at` | `call:File-open:unknown` | product loader sampling | - | OUT |  |
| `src/doctor.rs:1393` | `loader_sample_at` | `call:File-open:unknown` | product loader sampling | - | OUT |  |
| `src/doctor.rs:1491` | `own_libc_path` | `call:read:literal` | product own-maps read stays; parse switches (exact row) | - | OUT |  |
| `src/doctor.rs:1519` | `self_probe_anchor` | `call:File-open:unknown` | product anchor open | - | OUT |  |
| `src/doctor.rs:1544` | `self_probe_anchor` | `call:read:literal` | product maps read stays; parse switches (exact row) | - | OUT |  |
| `src/doctor.rs:1586` | `assess_target_readability` | `call:read:literal` | product readability/map/mem checks via constructed names | - | OUT |  |
| `src/doctor.rs:1593` | `assess_target_readability` | `call:File-open:literal` | mem mem mechanism open stays per owner | - | OUT |  |
| `src/doctor.rs:1598` | `assess_target_readability` | `call:File-open:bound` | product readability/map/mem checks via constructed names | - | OUT |  |
| `src/doctor.rs:1721` | `proc_maps_check` | `call:File-open:bound` | product readability/map/mem checks via constructed names | - | OUT |  |
| `src/doctor.rs:1733` | `proc_mem_check` | `call:File-open:bound` | product readability/map/mem checks via constructed names | - | OUT |  |
| `src/doctor.rs:1748` | `unified_hierarchy` | `call:is_file:unknown` | cgroup v2 hierarchy check; cgroup lane (pure Metadata predicate, no I/O) | - | OUT |  |
| `src/doctor.rs:1748` | `unified_hierarchy` | `call:metadata:unknown` | cgroup cgroup controllers check; cgroup lane | - | OUT |  |
| `src/doctor.rs:1749` | `unified_hierarchy` | `call:read_to_string:unknown` | cgroup cgroup self-read in hierarchy check; cgroup lane | - | OUT |  |
| `src/doctor.rs:1790` | `cgroup_check` | `call:metadata:unknown` | cgroup cgroup check metadata; cgroup lane | - | OUT |  |
| `src/doctor.rs:1791` | `cgroup_check` | `call:is_dir:unknown` | cgroup cgroup-path check; cgroup lane (pure Metadata predicate, no I/O) | - | OUT |  |
| `src/doctor.rs:1793` | `cgroup_check` | `call:metadata:unknown` | cgroup cgroup procs check; cgroup lane | - | OUT |  |
| `src/doctor.rs:2242` | `process_is_privileged` | `call:libc-geteuid:unknown` | product euid identity query, no file contact | - | OUT |  |
| `src/fanotify.rs:211` | `observer_mount_namespace_differs_from_init` | `call:read_link:unknown` | product mountns link compare | - | OUT |  |
| `src/fanotify.rs:297` | `prove_with_loader` | `call:is_file:unknown` | product loader-proof regularity gate (pure FileType predicate, no I/O) | - | OUT |  |
| `src/fanotify.rs:301` | `prove_with_loader` | `call:libc-fcntl:unknown` | product access-mode read on held file (F_GETFL) | - | OUT |  |
| `src/fanotify.rs:304` | `prove_with_loader` | `call:libc-fcntl:unknown` | product nonblocking set on held file (F_SETFL) | - | OUT |  |
| `src/fanotify.rs:803` | `display_path_for` | `call:read_link:literal` | product fd display-path link stays (identity-adjacent naming) | - | OUT |  |
| `src/fanotify.rs:816` | `resolve_loader_exe` | `call:read_link:literal` | product loader-exe link stays (identity-adjacent naming) | - | OUT |  |
| `src/fanotify.rs:1196` | `close_unread_tail` | `call:libc-close:unknown` | product unread-tail fd close | - | OUT |  |
| `src/fanotify.rs:1202` | `close_unread_tail` | `call:libc-close:unknown` | product pidfd close | - | OUT |  |
| `src/fanotify.rs:1235` | `set_cloexec` | `call:libc-fcntl:unknown` | product cloexec set on held fd (F_SETFD) | - | OUT |  |
| `src/fanotify.rs:1248` | `pidfd_exited` | `call:libc-poll:unknown` | product pidfd exit poll | - | OUT |  |
| `src/fanotify.rs:1333` | `drain_group_closing_to_eagain` | `call:libc-read:unknown` | product group drain read to EAGAIN on held fd | - | OUT |  |
| `src/fanotify.rs:1418` | `open_learn_group` | `call:libc-fanotify_init:unknown` | product fanotify group fd setup, no path operand | - | OUT |  |
| `src/fanotify.rs:1421` | `open_learn_group` | `call:libc-fanotify_init:unknown` | product fanotify group fd setup, no path operand | - | OUT |  |
| `src/fanotify.rs:2019` | `mount_identity_of_fd` | `call:read_to_string:literal` | product fdinfo read stays; strict parse switches (exact row) | - | OUT |  |
| `src/fanotify.rs:2033` | `mount_identity_of_fd` | `call:libc-fstat:unknown` | product fdinfo-adjacent mount identity stat via held fd | - | OUT |  |
| `src/fanotify.rs:2038` | `mount_identity_of_fd` | `call:libc-major:unknown` | product dev_t number math, no syscall | - | OUT |  |
| `src/fanotify.rs:2039` | `mount_identity_of_fd` | `call:libc-minor:unknown` | product dev_t number math, no syscall | - | OUT |  |
| `src/fanotify.rs:2059` | `open_mount_for_mark` | `call:libc-open:unknown` | product mark fd opens | - | OUT |  |
| `src/fanotify.rs:2132` | `open_file_for_mark_impl` | `call:libc-open:unknown` | product mark fd opens | - | OUT |  |
| `src/fanotify.rs:2144` | `open_file_for_mark_impl` | `call:libc-fstat:unknown` | product mark fd stats | - | OUT |  |
| `src/fanotify.rs:2164` | `open_file_for_mark_impl` | `call:libc-open:bound` | product mark fd opens | - | OUT |  |
| `src/fanotify.rs:2176` | `open_file_for_mark_impl` | `call:libc-fstat:bound` | product mark fd stats (held final stat) | - | OUT |  |
| `src/fanotify.rs:2215` | `try_mark_filesystem` | `call:libc-fanotify_mark:unknown` | product fanotify filesystem mark (mutation, never a read) | - | OUT |  |
| `src/fanotify.rs:2246` | `try_mark_filesystem_shared` | `call:libc-fanotify_mark:unknown` | product fanotify shared-filesystem mark (mutation, never a read) | - | OUT |  |
| `src/fanotify.rs:2266` | `try_mark_filesystem_with` | `call:open_file_for_mark:unknown` | product mark opens via staying wrappers | - | OUT |  |
| `src/fanotify.rs:2266` | `try_mark_filesystem_with` | `call:open_mount_for_mark:unknown` | product mark opens via staying wrappers | - | OUT |  |
| `src/fanotify.rs:2616` | `pid_of_pidfd` | `call:read_to_string:literal` | product fdinfo read stays; Pid parse switches (exact row) | - | OUT |  |
| `src/fanotify.rs:2833` | `ignore_negative_inode` | `call:libc-fanotify_mark:unknown` | product fanotify ignore-mask mark (mutation, never a read) | - | OUT |  |
| `src/fanotify.rs:2852` | `remove_ignore_mark` | `call:libc-fanotify_mark:unknown` | product fanotify ignore-mark removal (mutation, never a read) | - | OUT |  |
| `src/fanotify.rs:2882` | `flush_filesystem_marks` | `call:libc-fanotify_mark:unknown` | product fanotify mark flush (mutation, never a read) | - | OUT |  |
| `src/fanotify.rs:2910` | `flush_ignore_marks` | `call:libc-fanotify_mark:unknown` | product fanotify ignore-mark flush (mutation, never a read) | - | OUT |  |
| `src/fanotify.rs:3247` | `queued_event_bytes` | `call:libc-ioctl:unknown` | product queued-bytes query on held fd (FIONREAD) | - | OUT |  |
| `src/fanotify.rs:3285` | `measure_fionread_unit` | `call:open:unknown` | product FIONREAD measurement opens | - | OUT | OpenOptions (create_new / read) |
| `src/fanotify.rs:3306` | `measure_fionread_unit` | `call:libc-fanotify_mark:unknown` | product fanotify probe mark for the fionread unit (mutation, never a read) | - | OUT |  |
| `src/fanotify.rs:3325` | `measure_fionread_unit` | `call:open:bound` | product FIONREAD measurement opens | - | OUT | OpenOptions (create_new / read) |
| `src/fanotify.rs:3331` | `measure_fionread_unit` | `call:libc-read:unknown` | product FIONREAD probe read on held group fd | - | OUT |  |
| `src/fanotify.rs:3343` | `measure_fionread_unit` | `call:libc-fanotify_mark:unknown` | product fanotify probe unmark for the fionread unit (mutation, never a read) | - | OUT |  |
| `src/fanotify.rs:3458` | `shed_backlog_past_cap` | `call:libc-read:unknown` | product backlog-shed read on held fd | - | OUT |  |
| `src/fanotify.rs:3507` | `drain_final_tail` | `call:libc-read:unknown` | product final-tail drain read on held fd | - | OUT |  |
| `src/fanotify.rs:3819` | `drain_loop` | `call:libc-poll:unknown` | product drain-readiness poll on held fd | - | OUT |  |
| `src/fanotify.rs:3898` | `drain_loop` | `call:libc-read:unknown` | product drain-loop read on held group fd | - | OUT |  |
| `src/fanotify.rs:3931` | `drain_loop` | `call:libc-poll:unknown` | product final-drain poll on held fd | - | OUT |  |
| `src/fd_budget.rs:160` | `raise_nofile_soft_to_hard` | `call:libc-getrlimit:unknown` | product resource limit query, no file contact | - | OUT |  |
| `src/fd_budget.rs:176` | `raise_nofile_soft_to_hard` | `call:libc-setrlimit:unknown` | product resource limit set, no file contact | - | OUT |  |
| `src/fd_budget.rs:217` | `open_fd_count_in` | `call:read_dir:unknown` | product fd budget dir walk | - | OUT |  |
| `src/fd_budget.rs:261` | `sample_in` | `call:libc-getrlimit:unknown` | product resource limit query, no file contact | - | OUT |  |
| `src/fd_budget.rs:264` | `sample_in` | `call:open_fd_count_in:unknown` | hostenv fd-count sample for budget; hostenv lane | - | OUT | call of staying wrapper open_fd_count_in |
| `src/first_use_probe/native.rs:30` | `private_file` | `call:open:unknown` | product inner open of staying wrapper private_file | - | OUT |  |
| `src/first_use_probe/native.rs:103` | `validate` | `call:canonicalize:unknown` | product first-use probe output-path fencing | - | OUT | receiver is an argv/config output path parent (never /proc); method form newly covered |
| `src/first_use_probe/native.rs:111` | `validate` | `call:try_exists:unknown` | product first-use probe output-path fencing (existence probe on the fenced path) | - | OUT |  |
| `src/fixture_guard.rs:85` | `die_with_parent` | `call:libc-prctl:unknown` | product parent-death signal arm (PR_SET_PDEATHSIG, SIGKILL) | - | OUT |  |
| `src/fixture_guard.rs:88` | `die_with_parent` | `call:libc-getppid:unknown` | product ppid identity query, no file contact | - | OUT |  |
| `src/fixture_guard.rs:89` | `die_with_parent` | `call:libc-_exit:unknown` | product process termination, no file contact | - | OUT |  |
| `src/fixture_guard.rs:111` | `reap_known_descendant` | `call:libc-waitpid:unknown` | product child reap by pid, no file contact | - | OUT |  |
| `src/fixture_guard.rs:148` | `cleanup_descendants` | `call:libc-kill:unknown` | product signal delivery to pid, no file contact | - | OUT |  |
| `src/fixture_guard.rs:158` | `cleanup_descendants` | `call:libc-waitpid:unknown` | product child reap by pid, no file contact | - | OUT |  |
| `src/inspect_system/assemble.rs:373` | `read_count_manifest_file` | `call:open_regular:unknown` | product manifest open via staying wrapper | - | OUT |  |
| `src/inspect_system/assemble.rs:408` | `count_manifest_objects_for_reservation` | `call:open_regular:unknown` | product manifest open via staying wrapper | - | OUT |  |
| `src/inspect_system/identity.rs:486` | `supports_exec_map` | `call:libc-openat:unknown` | product exec-map probe | - | OUT |  |
| `src/inspect_system/identity.rs:499` | `supports_exec_map` | `call:libc-ftruncate:unknown` | product exec-map probe file sizing (mutation, never a read) | - | OUT |  |
| `src/inspect_system/identity.rs:504` | `supports_exec_map` | `call:libc-mmap:unknown` | product exec-mapping probe off held file (capability check) | - | OUT |  |
| `src/inspect_system/identity.rs:516` | `supports_exec_map` | `call:libc-munmap:unknown` | product memory unmapping, no file contact | - | OUT |  |
| `src/inspect_system/identity.rs:523` | `supports_exec_map` | `call:libc-unlinkat:unknown` | product exec-map probe cleanup (mutation, never a read) | - | OUT |  |
| `src/inspect_system/identity.rs:540` | `create_at` | `call:libc-mkdir:unknown` | product output-staging directory plumbing (mutation, never a read) | - | OUT |  |
| `src/inspect_system/identity.rs:548` | `create_at` | `call:libc-open:unknown` | product inspect output create | - | OUT |  |
| `src/inspect_system/identity.rs:558` | `create_at` | `call:libc-rmdir:unknown` | product output-staging directory plumbing (mutation, never a read) | - | OUT |  |
| `src/inspect_system/identity.rs:566` | `create_at` | `call:libc-fstat:unknown` | product output-staging dir verification stat (held dirfd) | - | OUT |  |
| `src/inspect_system/identity.rs:572` | `create_at` | `call:libc-rmdir:unknown` | product output-staging directory plumbing (mutation, never a read) | - | OUT |  |
| `src/inspect_system/identity.rs:579` | `create_at` | `call:libc-geteuid:unknown` | product euid identity query, no file contact | - | OUT |  |
| `src/inspect_system/identity.rs:587` | `create_at` | `call:libc-rmdir:unknown` | product output-staging directory plumbing (mutation, never a read) | - | OUT |  |
| `src/inspect_system/identity.rs:593` | `create_at` | `call:libc-fchmod:unknown` | product output-staging dir mode fix (mutation, never a read) | - | OUT |  |
| `src/inspect_system/identity.rs:599` | `create_at` | `call:libc-rmdir:unknown` | product output-staging directory plumbing (mutation, never a read) | - | OUT |  |
| `src/inspect_system/identity.rs:629` | `owns` | `call:libc-lstat:unknown` | product output-staging ownership check (lstat identity compare) | - | OUT |  |
| `src/inspect_system/identity.rs:661` | `drop` | `call:libc-unlinkat:unknown` | product output-staging entry cleanup (mutation, never a read) | - | OUT |  |
| `src/inspect_system/inventory_cgroup.rs:1129` | `collect_with` | `call:File-open:literal` | product census closures | - | OUT |  |
| `src/inspect_system/inventory_cgroup.rs:1144` | `collect_with` | `call:read_to_string:literal` | product census closures | - | OUT |  |
| `src/inventory/cbom/input.rs:40` | `read_input` | `call:read_bounded_value:unknown` | product input value via staying wrapper read_bounded_value | - | OUT |  |
| `src/inventory/cbom/mod.rs:176` | `check_output_alias` | `call:metadata:unknown` | product output bookkeeping | - | OUT |  |
| `src/inventory/dashboard.rs:336` | `from_fd` | `call:libc-ioctl:unknown` | product terminal-size query on held fd (TIOCGWINSZ) | - | OUT |  |
| `src/inventory/dashboard.rs:2124` | `open` | `call:open:literal` | product fd-path open is output/sink mechanism | - | OUT |  |
| `src/inventory/dashboard.rs:2242` | `enter_fd` | `call:libc-isatty:unknown` | product tty check on held fd | - | OUT |  |
| `src/inventory/dashboard.rs:2246` | `enter_fd` | `call:libc-tcgetattr:unknown` | product tty attribute save on held fd | - | OUT |  |
| `src/inventory/dashboard.rs:2253` | `enter_fd` | `call:libc-tcsetattr:unknown` | product raw tty mode set on held fd | - | OUT |  |
| `src/inventory/dashboard.rs:2268` | `drop` | `call:libc-tcsetattr:unknown` | product tty attribute restore on held fd | - | OUT |  |
| `src/inventory/dashboard.rs:2360` | `read_key_byte` | `call:libc-poll:unknown` | product key-readiness poll on held tty fd | - | OUT |  |
| `src/inventory/dashboard.rs:2365` | `read_key_byte` | `call:libc-read:unknown` | product key-byte read on held tty fd | - | OUT |  |
| `src/inventory/dashboard.rs:2459` | `install_for` | `call:libc-_exit:unknown` | product process termination, no file contact | - | OUT |  |
| `src/inventory/dashboard.rs:2507` | `fd_is_tty` | `call:libc-isatty:unknown` | product tty check on held fd | - | OUT |  |
| `src/inventory/dashboard.rs:2624` | `begin` | `call:libc-fcntl:unknown` | product fd duplication with cloexec (F_DUPFD_CLOEXEC) | - | OUT |  |
| `src/inventory/dashboard.rs:2632` | `begin` | `call:libc-pipe2:unknown` | product pipe fd plumbing, no path operand | - | OUT |  |
| `src/inventory/dashboard.rs:2640` | `begin` | `call:libc-fcntl:unknown` | product pipe capacity raise on held pipe (F_SETPIPE_SZ) | - | OUT |  |
| `src/inventory/dashboard.rs:2653` | `begin` | `call:libc-dup2:unknown` | product fd redirect onto dashboard fd | - | OUT |  |
| `src/inventory/dashboard.rs:2713` | `end` | `call:libc-dup2:unknown` | product saved-fd restore onto dashboard fd | - | OUT |  |
| `src/inventory/diagnostics_output.rs:572` | `validate_aliases_with_identity` | `call:read_dir:unknown` | product output bookkeeping | - | OUT |  |
| `src/inventory/diagnostics_output.rs:630` | `existing_identity` | `call:metadata:unknown` | product output bookkeeping | - | OUT |  |
| `src/inventory/diff/input.rs:514` | `read_with_limits` | `call:read_bounded_value:unknown` | product input value via staying wrapper read_bounded_value | - | OUT |  |
| `src/inventory/diff/input.rs:539` | `read_bounded_value` | `call:open:unknown` | product inner open of staying wrapper read_bounded_value | - | OUT |  |
| `src/inventory/diff/input.rs:546` | `read_bounded_value` | `call:is_file:unknown` | product regularity check inside staying wrapper read_bounded_value (pure FileType predicate, no I/O) | - | OUT |  |
| `src/inventory/diff/mod.rs:180` | `check_output_alias` | `call:metadata:unknown` | product output bookkeeping | - | OUT |  |
| `src/inventory/driver.rs:747` | `run_semantic_terminal_sequence` | `call:unresolved:unknown` | product in-memory metrics read | - | OUT | glob-imported SemanticStopCounts::read root (unresolved, rowed fail-closed); reads stop counts, never files |
| `src/inventory/driver.rs:1244` | `hold_joint_lane_for_exit` | `call:unresolved:unknown` | product in-memory metrics read | - | OUT | glob-imported SemanticStopCounts::read root (unresolved, rowed fail-closed); reads stop counts, never files |
| `src/inventory/driver.rs:1566` | `complete_final_joint_lane` | `call:unresolved:unknown` | product in-memory metrics read | - | OUT | glob-imported SemanticStopCounts::read root (unresolved, rowed fail-closed); reads stop counts, never files |
| `src/inventory/driver.rs:1753` | `poll_joint_winding` | `call:unresolved:unknown` | product in-memory metrics read | - | OUT | glob-imported SemanticStopCounts::read root (unresolved, rowed fail-closed); reads stop counts, never files |
| `src/inventory/driver.rs:3065` | `record_unjoined_winding_gap` | `call:unresolved:unknown` | product in-memory metrics read | - | OUT | glob-imported SemanticStopCounts::read root (unresolved, rowed fail-closed); reads stop counts, never files |
| `src/inventory/events.rs:274` | `write_bounded` | `call:libc-poll:unknown` | product write-readiness poll on held fd | - | OUT |  |
| `src/inventory/events.rs:919` | `next_rotation_seq` | `call:read_dir:unknown` | product output bookkeeping | - | OUT |  |
| `src/inventory/events.rs:968` | `existing_target_kind` | `call:symlink_metadata:unknown` | product output bookkeeping | - | OUT |  |
| `src/inventory/events.rs:979` | `existing_target_kind` | `call:is_dir:unknown` | product output bookkeeping (pure FileType predicate on the target kind, no I/O) | - | OUT |  |
| `src/inventory/events.rs:993` | `rename_live_to_rotated` | `call:symlink_metadata:unknown` | product output bookkeeping | - | OUT |  |
| `src/inventory/events.rs:1020` | `rename_live_to_rotated` | `call:symlink_metadata:unknown` | product output bookkeeping | - | OUT |  |
| `src/inventory/events.rs:1062` | `rename_noreplace` | `call:libc-syscall-renameat2:unknown` | product output bookkeeping (retained-file atomic rename; mutation, never a read) | - | OUT |  |
| `src/inventory/events.rs:1096` | `remove_retained_file` | `call:symlink_metadata:unknown` | product output bookkeeping | - | OUT |  |
| `src/inventory/events.rs:1106` | `remove_retained_file` | `call:is_file:unknown` | product output bookkeeping (pure Metadata predicate, no I/O) | - | OUT |  |
| `src/inventory/events.rs:1115` | `remove_retained_file` | `call:libc-geteuid:unknown` | product euid identity query, no file contact | - | OUT |  |
| `src/inventory/output.rs:169` | `write_document` | `call:libc-poll:unknown` | product write-readiness poll on held fd | - | OUT |  |
| `src/inventory/pass.rs:42` | `trim_pass_heap` | `call:libc-malloc_trim:unknown` | product allocator control, no file contact | - | OUT |  |
| `src/inventory/setup.rs:655` | `validate_primary_destinations` | `call:read_dir:unknown` | product output bookkeeping | - | OUT |  |
| `src/inventory/setup.rs:709` | `primary_existing_identity` | `call:metadata:unknown` | product output bookkeeping | - | OUT |  |
| `src/inventory/setup.rs:1903` | `open_native_lane_with` | `call:unresolved:unknown` | product pidfd custody opener | - | OUT | glob-imported PidPin::open root (unresolved, rowed fail-closed); pid custody open stays, no pidfd port |
| `src/inventory/terminal.rs:368` | `run_with_terminal_budget` | `call:unresolved:unknown` | product dashboard display opener | - | OUT | glob-imported Display::open root (unresolved, rowed fail-closed); display open stays, no port |
| `src/manifest_input.rs:26` | `read_manifest` | `call:open_regular:unknown` | product manifest open via staying wrapper | - | OUT |  |
| `src/memory_counters.rs:868` | `proc_pid_live` | `call:exists:literal` | product pid-liveness probe for the R12 sample (stays; scheduler input) | - | OUT |  |
| `src/memory_counters.rs:889` | `self_private_dirty_kb` | `call:read_to_string:literal` | product memory-counters policy | - | OUT |  |
| `src/memory_counters.rs:909` | `self_rss_hwm_kb` | `call:read_to_string:literal` | product status text read stays; status_rss_hwm_kb owns the parse (exact rows) | - | OUT | round-3 SHAPE split: scopekit-procfs parses the live text; the read stays std |
| `src/metrics/k0_live_cells.rs:50` | `softhsm_path` | `call:exists:unknown` | product k0 SoftHSM candidate probe | - | OUT |  |
| `src/metrics/k0_live_cells.rs:67` | `observer_binary` | `call:exists:unknown` | product k0 observer-binary probe (env-provided path) | - | OUT |  |
| `src/metrics/k0_live_cells.rs:77` | `observer_binary` | `call:exists:unknown` | product k0 observer-binary probe (sibling binary) | - | OUT |  |
| `src/metrics/k0_live_cells.rs:93` | `monotonic_ns` | `call:libc-clock_gettime:unknown` | product clock read, no file contact | - | OUT |  |
| `src/metrics/k0_live_cells.rs:137` | `build_with_base` | `call:exists:unknown` | product k0 provider-path probe (SoftHSM module presence) | - | OUT |  |
| `src/metrics/k0_live_cells.rs:140` | `build_with_base` | `call:exists:unknown` | product k0 ledger-fixture presence probe | - | OUT |  |
| `src/metrics/k0_live_cells.rs:192` | `private_log` | `call:open:unknown` | product inner open of staying wrapper private_log | - | OUT |  |
| `src/metrics/k0_live_cells.rs:207` | `spawn_mech` | `call:exists:unknown` | product k0 spawn-gate probe | - | OUT |  |
| `src/metrics/k0_live_cells.rs:228` | `spawn_mech` | `call:private_log:unknown` | product k0 cell output reads | - | OUT |  |
| `src/metrics/k0_live_cells.rs:229` | `spawn_mech` | `call:private_log:unknown` | product k0 cell output reads | - | OUT |  |
| `src/metrics/k0_live_cells.rs:251` | `spawn_chain` | `call:exists:unknown` | product k0 spawn-gate probe | - | OUT |  |
| `src/metrics/k0_live_cells.rs:280` | `spawn_chain` | `call:private_log:unknown` | product k0 cell output reads | - | OUT |  |
| `src/metrics/k0_live_cells.rs:281` | `spawn_chain` | `call:private_log:unknown` | product k0 cell output reads | - | OUT |  |
| `src/metrics/k0_live_cells.rs:300` | `has` | `call:read_to_string:unknown` | product k0 cell output reads | - | OUT |  |
| `src/metrics/k0_live_cells.rs:305` | `has_line` | `call:read_to_string:unknown` | product k0 cell output reads | - | OUT |  |
| `src/metrics/k0_live_cells.rs:315` | `tail` | `call:File-open:unknown` | product k0 cell output reads | - | OUT |  |
| `src/metrics/k0_live_cells.rs:402` | `ledger_main_counts` | `call:read_to_string:unknown` | product k0 cell output reads | - | OUT |  |
| `src/metrics/k0_live_cells.rs:436` | `observer_log_tail` | `call:read_to_string:unknown` | product k0 cell output reads | - | OUT |  |
| `src/metrics/k0_live_cells.rs:483` | `wait_for_observer_row` | `call:read_to_string:unknown` | product k0 cell output reads | - | OUT |  |
| `src/metrics/k0_live_cells.rs:534` | `require_attached_probes` | `call:read_to_string:unknown` | product k0 cell output reads | - | OUT |  |
| `src/metrics/k0_live_cells.rs:656` | `k0_detail_inner` | `call:read_to_string:unknown` | product k0 cell output reads | - | OUT |  |
| `src/metrics/k0_live_cells.rs:837` | `k0_owned_run` | `call:exists:unknown` | product k0 run-gate probe | - | OUT |  |
| `src/metrics/k0_live_cells.rs:922` | `k0_owned_run` | `call:read_to_string:unknown` | product k0 cell output reads | - | OUT |  |
| `src/metrics/k0_live_cells.rs:935` | `k0_owned_run` | `call:libc-kill:unknown` | product signal delivery to pid, no file contact | - | OUT |  |
| `src/metrics/k0_live_cells.rs:939` | `k0_owned_run` | `call:libc-waitpid:unknown` | product child reap by pid, no file contact | - | OUT |  |
| `src/metrics/k0_live_cells.rs:948` | `k0_owned_run` | `call:read_to_string:unknown` | product k0 cell output reads | - | OUT |  |
| `src/metrics/k0_live_cells.rs:1333` | `k0_pid_exit_inner` | `call:read_to_string:unknown` | product k0 cell output reads | - | OUT |  |
| `src/metrics/k0_live_cells.rs:1386` | `k0_exec_inner` | `call:read_to_string:unknown` | product k0 cell output reads | - | OUT |  |
| `src/metrics/k0_live_cells.rs:1393` | `k0_exec_inner` | `call:read_to_string:unknown` | product k0 cell output reads | - | OUT |  |
| `src/output.rs:217` | `create` | `call:is_file:unknown` | product output-tree plumbing (temp-file regularity check; pure Metadata predicate, no I/O) | - | OUT |  |
| `src/output.rs:225` | `create` | `call:libc-geteuid:unknown` | product euid identity query, no file contact | - | OUT |  |
| `src/output.rs:237` | `create` | `call:libc-fstatvfs:unknown` | product output-tree plumbing (filesystem space check via held dirfd) | - | OUT |  |
| `src/output.rs:358` | `fail_write_with_recovery` | `call:libc-geteuid:unknown` | product euid identity query, no file contact | - | OUT |  |
| `src/output.rs:491` | `commit_with_outcome` | `call:libc-geteuid:unknown` | product euid identity query, no file contact | - | OUT |  |
| `src/output.rs:660` | `verify_temp_identity` | `call:is_file:unknown` | product output-tree plumbing (project AtMetadata::is_file mode check, no I/O) | - | OUT |  |
| `src/output.rs:676` | `verify_temp_identity` | `call:is_file:unknown` | product output-tree plumbing (retained temp regularity check; pure Metadata predicate, no I/O) | - | OUT |  |
| `src/output.rs:702` | `commit_failure_for_recovery_save` | `call:libc-geteuid:unknown` | product euid identity query, no file contact | - | OUT |  |
| `src/output.rs:789` | `drop` | `call:is_file:unknown` | product output-tree plumbing (project AtMetadata::is_file mode check before cleanup, no I/O) | - | OUT |  |
| `src/output.rs:940` | `drop` | `call:libc-geteuid:unknown` | product euid identity query, no file contact | - | OUT |  |
| `src/output.rs:944` | `drop` | `call:is_file:unknown` | product output-tree plumbing (project AtMetadata::is_file mode check before cleanup, no I/O) | - | OUT |  |
| `src/output.rs:1055` | `check_stream_file` | `call:is_file:unknown` | product output-tree plumbing (stream-file regularity check; pure Metadata predicate, no I/O) | - | OUT |  |
| `src/output.rs:1083` | `check_stream_file` | `call:libc-geteuid:unknown` | product euid identity query, no file contact | - | OUT |  |
| `src/output.rs:1172` | `openat2_directory` | `call:libc-syscall-openat2:unknown` | product output-tree plumbing (no-symlink directory open) | - | OUT |  |
| `src/output.rs:1196` | `open_directory_nofollow_walk` | `call:libc-open:unknown` | product output-tree plumbing | - | OUT |  |
| `src/output.rs:1222` | `open_directory_nofollow_walk` | `call:libc-openat:unknown` | product output-tree plumbing | - | OUT |  |
| `src/output.rs:1266` | `validate_trusted_directory` | `call:libc-geteuid:unknown` | product euid identity query, no file contact | - | OUT |  |
| `src/output.rs:1278` | `sudo_uid` | `call:libc-geteuid:unknown` | product euid identity query, no file contact | - | OUT |  |
| `src/output.rs:1298` | `account_primary_gid` | `call:libc-getpwuid_r:unknown` | product primary-gid lookup for account output (userdb) | - | OUT |  |
| `src/output.rs:1374` | `output_owner_root_refusal` | `call:libc-geteuid:unknown` | product euid identity query, no file contact | - | OUT |  |
| `src/output.rs:1493` | `handover_target_for` | `call:libc-geteuid:unknown` | product euid identity query, no file contact | - | OUT |  |
| `src/output.rs:1529` | `handover_new_file` | `call:libc-fchown:unknown` | product output-tree plumbing (handover ownership change; mutation, never a read) | - | OUT |  |
| `src/output.rs:1612` | `openat_stream` | `call:libc-openat:unknown` | product output-tree plumbing | - | OUT |  |
| `src/output.rs:1636` | `openat_stream` | `call:libc-openat:unknown` | product output-tree plumbing | - | OUT |  |
| `src/output.rs:1661` | `openat_tmpfile` | `call:libc-openat:unknown` | product output-tree plumbing | - | OUT |  |
| `src/output.rs:1693` | `check_link_source` | `call:metadata:unknown` | product output-tree plumbing | - | OUT |  |
| `src/output.rs:1726` | `linkat_unnamed` | `call:libc-linkat:unknown` | product output-tree plumbing (unnamed-temp hardlink; mutation, never a read) | - | OUT |  |
| `src/output.rs:1746` | `openat_profile` | `call:libc-openat:unknown` | product output-tree plumbing | - | OUT |  |
| `src/output.rs:1763` | `metadata_at` | `call:libc-fstatat:unknown` | product output-tree plumbing | - | OUT |  |
| `src/output.rs:1791` | `renameat` | `call:libc-renameat:unknown` | product output-tree plumbing (atomic rename; mutation, never a read) | - | OUT |  |
| `src/output.rs:1817` | `renameat_noreplace` | `call:libc-syscall-renameat2:unknown` | product output-tree plumbing (noreplace rename; mutation, never a read) | - | OUT |  |
| `src/output.rs:1876` | `unlinkat` | `call:libc-unlinkat:unknown` | product output-tree plumbing (entry removal; mutation, never a read) | - | OUT |  |
| `src/output.rs:1893` | `recovered_base_dir` | `call:libc-geteuid:unknown` | product euid identity query, no file contact | - | OUT |  |
| `src/output.rs:1922` | `recovery_base_chain_with_tmpdir` | `call:libc-geteuid:unknown` | product euid identity query, no file contact | - | OUT |  |
| `src/output.rs:1964` | `recovery_parent_unusable` | `call:libc-faccessat:unknown` | product output-tree plumbing (recovery-parent writability probe) | - | OUT |  |
| `src/output.rs:1994` | `open_recovered_dir` | `call:libc-mkdirat:unknown` | product output-tree plumbing (recovery dir creation; mutation, never a read) | - | OUT |  |
| `src/output.rs:2005` | `open_recovered_dir` | `call:libc-openat:unknown` | product output-tree plumbing | - | OUT |  |
| `src/output.rs:2157` | `open_recovery_parent` | `call:libc-open:unknown` | product output-tree plumbing | - | OUT |  |
| `src/output.rs:2194` | `verify_recovered_dir` | `call:libc-geteuid:unknown` | product euid identity query, no file contact | - | OUT |  |
| `src/output.rs:2228` | `create_fallback_recovered_dir` | `call:libc-getrandom:unknown` | product randomness, no file contact | - | OUT |  |
| `src/output.rs:2261` | `create_fallback_recovered_dir` | `call:libc-mkdirat:unknown` | product output-tree plumbing (fallback recovery dir creation; mutation, never a read) | - | OUT |  |
| `src/output.rs:2274` | `create_fallback_recovered_dir` | `call:libc-openat:unknown` | product output-tree plumbing | - | OUT |  |
| `src/output.rs:2349` | `account_name` | `call:libc-getpwuid_r:unknown` | product account-name lookup for output (userdb) | - | OUT |  |
| `src/output.rs:2535` | `open_candidate_file` | `call:libc-openat:unknown` | product output-tree plumbing | - | OUT |  |
| `src/pidns.rs:94` | `read_own_pidns_link` | `call:read_link:literal` | product ns link read stays; parse switches (exact row) | - | OUT |  |
| `src/pidns.rs:206` | `read_proc_view_at` | `call:read_link:proc_root` | product pidns view helpers | - | OUT |  |
| `src/pidns.rs:207` | `read_proc_view_at` | `call:read_to_string:proc_root` | product pidns view helpers | - | OUT |  |
| `src/pidns.rs:512` | `visible_pids_at` | `call:read_dir:proc_root` | product pidns view helpers | - | OUT |  |
| `src/process.rs:418` | `mount_namespace_id_io` | `call:metadata:literal` | product identity numbering | - | OUT |  |
| `src/process.rs:718` | `mount_table_changed` | `call:libc-poll:unknown` | product readiness poll (mount-table watch) | - | OUT |  |
| `src/process.rs:1559` | `relative_proc_open` | `call:libc-openat:unknown` | `proc_dir::ProcDir::open_entry` | - | IN | part of the port |
| `src/process.rs:1588` | `open_proc_dir` | `call:libc-open:bound` | `proc_dir::ProcDir::open` | - | IN | ProcPin method opens the /proc/{pid} dir; same shape as the ported free fn (shared-name anchor) |
| `src/process.rs:1645` | `read_mountinfo` | `call:read_retained:wrapper` | product entry name for budget-charged retained read via staying wrapper | - | OUT |  |
| `src/process.rs:1654` | `read_maps_with` | `call:read_retained:wrapper` | product entry name for budget-charged retained read via staying wrapper | - | OUT |  |
| `src/process.rs:1736` | `open_mapped_file` | `call:libc-openat:unknown` | `proc_dir::ProcDir::open_entry_follow` | - | IN | map_files open deliberately follows the link (see comment); the follow shape (SERVED) |
| `src/process.rs:1770` | `mapped_file_identity` | `call:libc-fstatat:unknown` | identity map_files stat for identity | - | OUT |  |
| `src/process.rs:1918` | `max_pid` | `call:read_to_string:literal` | product pid_max knob read stays; no crate knob API | - | OUT |  |
| `src/process.rs:2245` | `raise_nofile` | `call:libc-getrlimit:unknown` | product resource limit query, no file contact | - | OUT |  |
| `src/process.rs:2254` | `raise_nofile` | `call:libc-setrlimit:unknown` | product resource limit set, no file contact | - | OUT |  |
| `src/process.rs:2265` | `tgid_of` | `call:read_to_string:literal` | product status read stays; Tgid parse switches (exact row) | - | OUT |  |
| `src/process.rs:2274` | `pidfd_open` | `call:libc-syscall-pidfd_open:unknown` | product pid-to-fd lookup, no path operand | - | OUT |  |
| `src/process.rs:2377` | `poll_pidfd_once` | `call:libc-poll:unknown` | product pidfd poll | - | OUT |  |
| `src/process.rs:2393` | `pidfd_send_signal` | `call:libc-syscall-pidfd_send_signal:unknown` | product pidfd signal send | - | OUT |  |
| `src/process.rs:2429` | `process_proven_exited` | `call:libc-pid_t-try_from:unknown` | product integer conversion, no syscall | - | OUT |  |
| `src/process.rs:2435` | `process_proven_exited` | `call:libc-kill:unknown` | product signal delivery to pid, no file contact | - | OUT |  |
| `src/process.rs:2522` | `read_proc_stat` | `call:File-open:literal` | product plain File::open feeding read_stat_bytes stays std; the read switches | - | OUT |  |
| `src/process.rs:2651` | `leader_is_sole_task` | `call:read_dir:literal` | product task-dir census via read_dir stays; no crate census API | - | OUT |  |
| `src/process/leader_exit.rs:232` | `leader` | `call:stat_at:wrapper` | product held stat via staying wrapper stat_at | - | OUT |  |
| `src/process/leader_exit.rs:235` | `tasks` | `call:read_dir:literal` | product task census | - | OUT |  |
| `src/process/leader_exit.rs:244` | `hinted_member` | `call:stat_at:wrapper` | product held stat via staying wrapper stat_at | - | OUT |  |
| `src/process/leader_exit.rs:251` | `member` | `call:stat_at:wrapper` | product held stat via staying wrapper stat_at | - | OUT |  |
| `src/process/leader_exit.rs:525` | `read_relative_io` | `call:libc-openat:unknown` | `proc_dir::read_limited_text` | - | IN | part of the port |
| `src/process/leader_exit.rs:548` | `open_task_dir` | `call:libc-openat:unknown` | `proc_dir::ProcDir::open_entry` | - | IN | task-dir open without O_DIRECTORY; faithful flags (SERVED) |
| `src/process/leader_exit.rs:602` | `open_member` | `call:open_task_dir:wrapper` | product task dir open via staying wrapper | - | OUT |  |
| `src/process/metered_io.rs:189` | `open` | `call:libc-open:unknown` | `metered::MeteredFile::open` | - | IN | part of the port |
| `src/process/metered_io.rs:210` | `directory` | `call:libc-open:unknown` | `metered::MeteredFile::directory` | - | IN | part of the port |
| `src/process/metered_io.rs:230` | `getdents` | `call:libc-syscall-getdents64:unknown` | `metered::MeteredFile::getdents` | - | IN | part of the port |
| `src/process/metered_io.rs:247` | `read` | `call:libc-read:unknown` | product held-fd read (metered native) | - | OUT |  |
| `src/process/metered_io.rs:259` | `drop` | `call:libc-close:unknown` | product held-fd close (metered native) | - | OUT |  |
| `src/process/metered_io.rs:386` | `readlink_once` | `call:libc-readlink:unknown` | `metered::readlink_once` | - | IN | part of the port |
| `src/process/metered_io.rs:417` | `poll_ready_once` | `call:libc-poll:unknown` | product readiness poll (metered native) | - | OUT |  |
| `src/process/metered_io.rs:439` | `fstat` | `call:libc-fstat:unknown` | `metered::fstat` | - | IN | part of the port |
| `src/process/metered_io.rs:456` | `pread_once` | `call:libc-off_t-try_from:unknown` | product integer conversion, no syscall | - | OUT |  |
| `src/process/metered_io.rs:468` | `pread_once` | `call:libc-pread:unknown` | `metered::pread_once` | - | IN | part of the port |
| `src/process/metered_io.rs:484` | `fstatfs` | `call:libc-fstatfs:unknown` | `metered::fstatfs` | - | IN | part of the port |
| `src/process/metered_io.rs:506` | `stat_path` | `call:libc-stat:unknown` | `metered::stat_path` | - | IN | part of the port |
| `src/process/metered_io.rs:569` | `statx_path` | `call:libc-syscall-statx:unknown` | `metered::statx_path` | - | IN | part of the port |
| `src/process/metered_io.rs:614` | `pid_absent` | `call:libc-pid_t-try_from:unknown` | product integer conversion, no syscall | - | OUT |  |
| `src/process/metered_io.rs:624` | `pid_absent` | `call:libc-kill:unknown` | product signal delivery to pid, no file contact | - | OUT |  |
| `src/process/view_filesystem.rs:67` | `snapshot_leader_is_zombie` | `call:File-open:literal` | product advisory stat open+read stays; framing switches (exact row) | - | OUT |  |
| `src/process/view_filesystem.rs:89` | `with_cold_snapshot_filesystem` | `call:unresolved:unknown` | product pidfd custody opener | - | OUT | glob-imported PidPin::open root (unresolved, rowed fail-closed); pid custody open stays, no pidfd port |
| `src/process/view_filesystem.rs:92` | `with_cold_snapshot_filesystem` | `call:unresolved:unknown` | product cold-snapshot filesystem probe | - | OUT | param closure shadows the read name (ambiguous resolution, rowed fail-closed); calls the injected reader |
| `src/process/view_filesystem.rs:207` | `task_at` | `call:text_at:wrapper` | product inner text_at call of staying wrapper task_at | - | OUT |  |
| `src/process/view_filesystem.rs:300` | `metered_leader_at_z` | `call:metered_task:literal` | product stat path for read_record call via staying wrapper metered_task | - | OUT |  |
| `src/process/view_filesystem.rs:371` | `metered_cold_closing_proof` | `call:metered_task:bound` | product stat path spelling for staying wrapper metered_task; open path switches separately | - | OUT | argv0 is a pid-derived /proc task path (bound); the spelling stays, the read switches via ported read_record |
| `src/process/view_filesystem.rs:406` | `metered_cold_closing_proof` | `call:metered_task:bound` | product stat path spelling for staying wrapper metered_task; open path switches separately | - | OUT | argv0 is a pid-derived /proc task path (bound); the spelling stays, the read switches via ported read_record |
| `src/process/view_filesystem.rs:429` | `task_ids` | `call:read_dir:unknown` | product task census | - | OUT |  |
| `src/process/view_filesystem.rs:464` | `filesystem_at` | `call:File-open:unknown` | product view filesystem construction | - | OUT |  |
| `src/process/view_filesystem.rs:474` | `filesystem_at` | `call:open:unknown` | product view filesystem construction | - | OUT |  |
| `src/process/view_filesystem.rs:478` | `filesystem_at` | `call:File-open:literal` | product fdinfo open stays; strict parse switches (exact row) | - | OUT |  |
| `src/process/view_filesystem.rs:626` | `observer_mount_namespace` | `call:metadata:literal` | product namespace identity via metadata stays (identity numbering) | - | OUT |  |
| `src/process/view_filesystem.rs:652` | `validate_with` | `call:task_at:wrapper` | product task/status reads via staying wrappers | - | OUT |  |
| `src/process/view_filesystem.rs:667` | `validate_with` | `call:task_at:wrapper` | product task/status reads via staying wrappers | - | OUT |  |
| `src/process/view_filesystem.rs:671` | `validate_with` | `call:text_at:wrapper` | product task/status reads via staying wrappers | - | OUT |  |
| `src/process/view_filesystem.rs:691` | `validate_with` | `call:task_at:wrapper` | product task/status reads via staying wrappers | - | OUT |  |
| `src/process/view_filesystem.rs:699` | `validate_with` | `call:task_at:wrapper` | product task/status reads via staying wrappers | - | OUT |  |
| `src/process/view_filesystem.rs:724` | `retry_transient_open` | `call:unresolved:unknown` | product transient-open retry driver | - | OUT | param closure shadows the open name (ambiguous resolution, rowed fail-closed); calls the injected opener |
| `src/process/view_filesystem.rs:817` | `open_before_with_namespace` | `call:task_at:wrapper` | product task/status reads via staying wrappers | - | OUT |  |
| `src/process/view_filesystem.rs:827` | `open_before_with_namespace` | `call:task_at:wrapper` | product task/status reads via staying wrappers | - | OUT |  |
| `src/process/view_filesystem.rs:840` | `open_before_with_namespace` | `call:task_at:wrapper` | product task/status reads via staying wrappers | - | OUT |  |
| `src/process/view_filesystem.rs:894` | `open_maps` | `call:File-open:unknown` | product owned-path opens (view policy) | - | OUT |  |
| `src/process/view_filesystem.rs:898` | `open_memory` | `call:File-open:unknown` | product owned-path opens (view policy) | - | OUT |  |
| `src/process/view_filesystem.rs:902` | `open_executable` | `call:File-open:unknown` | product owned-path opens (view policy) | - | OUT |  |
| `src/process/view_filesystem.rs:910` | `open_mountinfo` | `call:File-open:unknown` | product owned-path mountinfo open stays (entry name) | - | OUT |  |
| `src/process/view_filesystem.rs:923` | `mapped_file_metadata` | `call:metadata:unknown` | identity map_files metadata for identity | - | OUT |  |
| `src/process/view_filesystem.rs:928` | `mapped_file_metadata` | `call:task_at:wrapper` | product task/status reads via staying wrappers | - | OUT |  |
| `src/process/view_filesystem.rs:929` | `mapped_file_metadata` | `call:text_at:wrapper` | product task/status reads via staying wrappers | - | OUT |  |
| `src/process/view_filesystem.rs:945` | `mapped_file_metadata` | `call:open:literal` | `proc_dir::ProcDir::open` | - | IN | opens the /proc/{tid} dir via OpenOptions; switches to ProcDir::open (SERVED) |
| `src/process/view_filesystem.rs:947` | `mapped_file_metadata` | `call:metadata:bound` | identity fd metadata for map_files identity | - | OUT |  |
| `src/process/view_filesystem.rs:959` | `open_rooted_detailed` | `call:pin_rooted:unknown` | heldfile pinning via heldfile-lane wrapper | - | OUT |  |
| `src/process/view_filesystem.rs:960` | `open_rooted_detailed` | `call:open_pinned:wrapper` | heldfile pinned open via heldfile-lane wrapper | - | OUT |  |
| `src/process/view_filesystem.rs:1031` | `open_mapped_fallback` | `call:open_host_regular:unknown` | heldfile host open via heldfile-lane wrapper | - | OUT |  |
| `src/process/view_filesystem.rs:1066` | `open_host_regular` | `call:libc-syscall-openat2:unknown` | heldfile inner openat2 of heldfile-lane host opener | - | OUT |  |
| `src/process/view_filesystem.rs:1082` | `open_host_regular` | `call:is_file:unknown` | heldfile regularity check of heldfile-lane host open (pure Metadata predicate, no I/O) | - | OUT |  |
| `src/process/view_filesystem.rs:1089` | `open_host_regular` | `call:open:literal` | heldfile pinned-fd reopen is heldfile-lane mechanism | - | OUT |  |
| `src/process/view_filesystem.rs:1097` | `open_host_object` | `call:open_host_regular:unknown` | heldfile host open via heldfile-lane wrapper | - | OUT |  |
| `src/process/view_filesystem.rs:1109` | `target_root_identity` | `call:metadata:unknown` | product target-root checks | - | OUT |  |
| `src/process/view_filesystem.rs:1120` | `target_root_display` | `call:read_link:unknown` | product target-root checks | - | OUT |  |
| `src/process/view_filesystem.rs:1147` | `pin_rooted_regular_detailed` | `call:open:unknown` | heldfile inner open of heldfile-lane pinning wrapper | - | OUT |  |
| `src/process/view_filesystem.rs:1178` | `pin_rooted_regular_detailed` | `call:libc-syscall-openat2:unknown` | heldfile inner openat2 of heldfile-lane pinning wrapper | - | OUT |  |
| `src/process/view_filesystem.rs:1206` | `pin_rooted_regular_detailed` | `call:is_file:unknown` | heldfile regularity check of heldfile-lane pin (pure Metadata predicate, no I/O) | - | OUT |  |
| `src/process/view_filesystem.rs:1225` | `open_pinned_regular` | `call:open:literal` | heldfile pinned-fd reopen is heldfile-lane mechanism | - | OUT |  |
| `src/process_access.rs:75` | `own_label` | `call:read_to_string:literal` | hostenv LSM label read; hostenv lane | - | OUT |  |
| `src/process_access.rs:76` | `own_label` | `call:read_to_string:literal` | hostenv LSM label fallback read; hostenv lane | - | OUT | same hostenv-owned label as the primary path above |
| `src/process_access.rs:151` | `live_has_maps` | `call:File-open:literal` | product detection policy | - | OUT |  |
| `src/process_access.rs:163` | `live_open_mem` | `call:File-open:literal` | mem mem mechanism open stays per owner | - | OUT |  |
| `src/render/discovery.rs:666` | `match_forwarding_inputs_counted` | `call:metadata:unknown` | product render input checks | - | OUT |  |
| `src/render/discovery.rs:735` | `match_module_inputs` | `call:metadata:unknown` | product render input checks | - | OUT |  |
| `src/run/account_metrics.rs:389` | `read_exe_observation_with` | `call:libc-open:unknown` | identity exe observation open for identity | - | OUT |  |
| `src/run/account_metrics.rs:400` | `read_exe_observation_with` | `call:libc-fstat:unknown` | identity exe identity via held fd; identity lane | - | OUT |  |
| `src/run/account_metrics.rs:406` | `read_exe_observation_with` | `call:read_link:bound` | identity exe link for observation identity | - | OUT |  |
| `src/run/account_tick.rs:495` | `wait_until_ready` | `call:libc-poll:unknown` | product readiness poll (wait until ready) | - | OUT |  |
| `src/run/capture_profile.rs:1578` | `run_terminal` | `call:read_to_string:literal` | product kernel facts; hostenv candidacy | - | OUT |  |
| `src/run/capture_trace.rs:1022` | `capture_trace` | `call:unresolved:unknown` | product in-memory metrics read | - | OUT | module-path metrics::read (unresolved root, rowed fail-closed); reads session metrics, never files |
| `src/run/child.rs:104` | `spawn_prepared` | `call:unresolved:unknown` | product launch/resolve opens | - | OUT | File::open via `use super::*`; single-file extractor, fail-closed |
| `src/run/child.rs:189` | `spawn_prepared` | `call:libc-fork:unknown` | product process spawn, no file contact | - | OUT |  |
| `src/run/child.rs:223` | `spawn_prepared` | `call:libc-sigaction:unknown` | product signal disposition install, no file contact | - | OUT |  |
| `src/run/child.rs:227` | `spawn_prepared` | `call:libc-sigaction:unknown` | product signal disposition install, no file contact | - | OUT |  |
| `src/run/child.rs:247` | `spawn_prepared` | `call:libc-setsid:unknown` | product session control, no file contact | - | OUT |  |
| `src/run/child.rs:265` | `spawn_prepared` | `call:libc-read:unknown` | product release-pipe byte read (spawn handshake) | - | OUT |  |
| `src/run/child.rs:270` | `spawn_prepared` | `call:libc-_exit:unknown` | product process termination, no file contact | - | OUT |  |
| `src/run/child.rs:284` | `spawn_prepared` | `call:libc-execve:unknown` | product child script exec (launch path stays) | - | OUT |  |
| `src/run/child.rs:286` | `spawn_prepared` | `call:libc-execve:bound` | product child image re-exec via proc path (launch path stays) | - | OUT |  |
| `src/run/child.rs:297` | `spawn_prepared` | `call:unresolved:unknown` | product pidfd custody opener | - | OUT | glob-imported PidPin::open root (unresolved, rowed fail-closed); pid custody open stays, no pidfd port |
| `src/run/child.rs:419` | `release_until_with_pending` | `call:libc-write:unknown` | product release-signal byte write to held fd | - | OUT |  |
| `src/run/child.rs:456` | `await_exec` | `call:libc-read:unknown` | product exec-event read on held fd (spawn handshake) | - | OUT |  |
| `src/run/child.rs:514` | `await_exec` | `call:libc-poll:unknown` | product exec-event poll (spawn handshake) | - | OUT |  |
| `src/run/child.rs:542` | `revalidate_after_exec` | `call:metadata:literal` | product exe metadata stays (run policy; identity-shaped) | - | OUT |  |
| `src/run/child.rs:786` | `try_reap` | `call:libc-waitid:unknown` | product child reap via idtype/id (pidfd-capable), no file contact | - | OUT |  |
| `src/run/child.rs:879` | `pipe_pair` | `call:libc-pipe2:unknown` | product pipe fd plumbing, no path operand | - | OUT |  |
| `src/run/child.rs:888` | `set_nonblocking` | `call:libc-fcntl:unknown` | product flag read for nonblocking set (F_GETFL) | - | OUT |  |
| `src/run/child.rs:893` | `set_nonblocking` | `call:libc-fcntl:unknown` | product nonblocking set on held fd (F_SETFL) | - | OUT |  |
| `src/run/child.rs:905` | `child_exec_failure_errno` | `call:libc-write:unknown` | product exec-failure errno write to held fd | - | OUT |  |
| `src/run/child.rs:910` | `child_exec_failure_errno` | `call:libc-__errno_location:unknown` | product errno cell address, no file contact | - | OUT |  |
| `src/run/child.rs:915` | `child_exec_failure_errno` | `call:libc-_exit:unknown` | product process termination, no file contact | - | OUT |  |
| `src/run/child.rs:923` | `kill_and_reap_fork_child` | `call:libc-kill:unknown` | product signal delivery to pid, no file contact | - | OUT |  |
| `src/run/child.rs:932` | `reap_fork_child` | `call:libc-waitpid:unknown` | product child reap by pid, no file contact | - | OUT |  |
| `src/run/child.rs:955` | `signal_group` | `call:libc-kill:unknown` | product signal delivery to pid, no file contact | - | OUT |  |
| `src/run/child_exec.rs:90` | `drain_exec_with` | `call:unresolved:unknown` | product exec-drain byte seam | - | OUT | injected `read` FnMut param (unresolved, rowed fail-closed); exec bytes, no /proc at this site |
| `src/run/handoff.rs:1107` | `open_capture_stdout` | `call:unresolved:unknown` | product capture-stdout sink seam | - | OUT | injected `open` FnOnce param (unresolved, rowed fail-closed); sink open, no /proc at this site |
| `src/run/handoff_seal.rs:371` | `seal_owned_handoff_profile` | `call:read_to_string:literal` | product kernel facts; hostenv candidacy | - | OUT |  |
| `src/run/handoff_seal.rs:696` | `seal_owned_handoff_trace` | `call:unresolved:unknown` | product in-memory metrics read | - | OUT | module-path metrics::read (unresolved root, rowed fail-closed); reads session metrics, never files |
| `src/run/launch_env.rs:79` | `for_run_selection` | `call:libc-getresuid:unknown` | product ruid identity query, no file contact | - | OUT |  |
| `src/run/launch_env.rs:80` | `for_run_selection` | `call:libc-getresgid:unknown` | product rgid identity query, no file contact | - | OUT |  |
| `src/run/launch_env.rs:354` | `production_passwd_lookup` | `call:libc-getpwuid_r:unknown` | product passwd lookup by uid (userdb) | - | OUT |  |
| `src/run/launch_env.rs:366` | `production_passwd_by_name` | `call:libc-getpwnam_r:unknown` | product passwd lookup by login name (userdb) | - | OUT |  |
| `src/run/launch_env.rs:417` | `production_group_lookup` | `call:libc-getgrouplist:unknown` | product group-membership lookup (userdb) | - | OUT |  |
| `src/run/launch_env.rs:438` | `production_dir_owner` | `call:symlink_metadata:unknown` | product runtime dir trust checks | - | OUT |  |
| `src/run/launch_env.rs:439` | `production_dir_owner` | `call:is_dir:unknown` | product runtime dir trust checks (pure Metadata predicate, no I/O) | - | OUT |  |
| `src/run/launch_env.rs:445` | `runtime_dir_parent_trusted` | `call:symlink_metadata:unknown` | product runtime dir trust checks | - | OUT |  |
| `src/run/launch_env.rs:448` | `runtime_dir_parent_trusted` | `call:is_dir:unknown` | product runtime dir trust checks (pure Metadata predicate, no I/O) | - | OUT |  |
| `src/run/launch_env.rs:659` | `last_errno` | `call:libc-__errno_location:unknown` | product errno cell address, no file contact | - | OUT |  |
| `src/run/launch_env.rs:706` | `close_inherited_descriptors` | `call:libc-fcntl:unknown` | product cloexec set while closing inherited fds (F_SETFD) | - | OUT |  |
| `src/run/launch_env.rs:713` | `close_inherited_descriptors` | `call:libc-close:unknown` | product inherited-descriptor close | - | OUT |  |
| `src/run/launch_env.rs:751` | `close` | `call:libc-syscall-close_range:unknown` | product close-range over first..last (fd sweep) | - | OUT |  |
| `src/run/launch_env.rs:785` | `open_own_fd_enumeration` | `call:libc-open:unknown` | hostenv own-fd census for spawn hygiene; hostenv lane | - | OUT |  |
| `src/run/launch_env.rs:797` | `open_own_fd_enumeration` | `call:libc-syscall-prlimit64:unknown` | product resource limit query/set, no file contact | - | OUT |  |
| `src/run/launch_env.rs:816` | `open_own_fd_enumeration` | `call:libc-fcntl:unknown` | product descriptor-flags probe on candidate fd (F_GETFD) | - | OUT |  |
| `src/run/launch_env.rs:817` | `open_own_fd_enumeration` | `call:libc-close:unknown` | product fd close during own-fd enumeration | - | OUT |  |
| `src/run/launch_env.rs:827` | `open_own_fd_enumeration` | `call:libc-open:unknown` | hostenv own-fd census for spawn hygiene; hostenv lane | - | OUT |  |
| `src/run/launch_env.rs:848` | `close_enumerated_range` | `call:libc-lseek:unknown` | hostenv own-fd census for spawn hygiene; hostenv lane (enumeration rewind) | - | OUT |  |
| `src/run/launch_env.rs:858` | `close_enumerated_range` | `call:libc-syscall-getdents64:unknown` | hostenv own-fd census for spawn hygiene; hostenv lane | - | OUT |  |
| `src/run/launch_env.rs:926` | `close_enumerated_range` | `call:libc-close:unknown` | product enumerated-fd close | - | OUT |  |
| `src/run/launch_env.rs:942` | `close_sweep_range` | `call:libc-syscall-prlimit64:unknown` | product resource limit query/set, no file contact | - | OUT |  |
| `src/run/launch_env.rs:957` | `close_sweep_range` | `call:libc-close:unknown` | product sweep-range fd close | - | OUT |  |
| `src/run/launch_env.rs:964` | `harden_owned_child` | `call:libc-syscall-prctl:unknown` | product no-new-privs set for child (PR_SET_NO_NEW_PRIVS) | - | OUT |  |
| `src/run/launch_env.rs:966` | `harden_owned_child` | `call:libc-syscall-prctl:unknown` | product ambient capability clear for child (PR_CAP_AMBIENT, CLEAR_ALL) | - | OUT |  |
| `src/run/launch_env.rs:982` | `harden_owned_child` | `call:libc-syscall-setgroups:unknown` | product groups identity set, no file contact | - | OUT |  |
| `src/run/launch_env.rs:989` | `harden_owned_child` | `call:libc-syscall-setresgid:unknown` | product rgid identity set, no file contact | - | OUT |  |
| `src/run/launch_env.rs:997` | `harden_owned_child` | `call:libc-syscall-setresuid:unknown` | product ruid identity set, no file contact | - | OUT |  |
| `src/run/launch_env.rs:1016` | `harden_owned_child` | `call:libc-syscall-capset:unknown` | product capability set, no file contact | - | OUT |  |
| `src/run/launch_env.rs:1018` | `harden_owned_child` | `call:libc-syscall-prctl:unknown` | product ambient capability clear for child (PR_CAP_AMBIENT, CLEAR_ALL) | - | OUT |  |
| `src/run/launch_env.rs:1038` | `harden_owned_child` | `call:libc-syscall-getresuid:unknown` | product ruid identity query, no file contact | - | OUT |  |
| `src/run/launch_env.rs:1046` | `harden_owned_child` | `call:libc-syscall-getresgid:unknown` | product rgid identity query, no file contact | - | OUT |  |
| `src/run/launch_env.rs:1053` | `harden_owned_child` | `call:libc-syscall-capget:unknown` | product capability query, no file contact | - | OUT |  |
| `src/run/launch_env.rs:1063` | `harden_owned_child` | `call:libc-syscall-prctl:unknown` | product no-new-privs verify (PR_GET_NO_NEW_PRIVS) | - | OUT |  |
| `src/run/launch_env.rs:1085` | `child_groups_match` | `call:libc-syscall-getgroups:unknown` | product groups identity query, no file contact | - | OUT |  |
| `src/run/launch_env.rs:1093` | `child_groups_match` | `call:libc-syscall-getgroups:unknown` | product groups identity query, no file contact | - | OUT |  |
| `src/run/launch_env.rs:1132` | `arm_parent_death_continue` | `call:libc-syscall-prctl:unknown` | product parent-death signal arm (PR_SET_PDEATHSIG, SIGCONT) | - | OUT |  |
| `src/run/launch_exec.rs:53` | `resolve` | `call:unresolved:unknown` | product launch/resolve opens | - | OUT | File::open via `use super::*`; single-file extractor, fail-closed |
| `src/run/launch_exec.rs:72` | `resolve` | `call:unresolved:unknown` | product launch/resolve opens | - | OUT | File::open via `use super::*`; single-file extractor, fail-closed |
| `src/run/launch_exec.rs:121` | `unchanged` | `call:metadata:unknown` | product unchanged check | - | OUT |  |
| `src/run/launch_exec.rs:123` | `unchanged` | `call:metadata:unknown` | product unchanged check | - | OUT |  |
| `src/run/launch_exec.rs:150` | `resolve_program_in_path` | `call:canonicalize:unknown` | product PATH resolve | - | OUT |  |
| `src/run/launch_exec.rs:155` | `resolve_program_in_path` | `call:metadata:unknown` | product PATH resolve | - | OUT |  |
| `src/run/launch_exec.rs:159` | `resolve_program_in_path` | `call:is_file:unknown` | product launch PATH search (pure Metadata predicate, no I/O) | - | OUT |  |
| `src/run/launch_exec.rs:166` | `resolve_program_in_path` | `call:canonicalize:unknown` | product PATH resolve | - | OUT |  |
| `src/run/launch_exec.rs:221` | `classify_launch_file` | `call:is_file:unknown` | product launch-file checks (pure Metadata predicate, no I/O) | - | OUT |  |
| `src/run/launch_exec.rs:277` | `launch_path_check` | `call:libc-stat:unknown` | product launch path stat | - | OUT |  |
| `src/run/launch_exec.rs:314` | `snap_path_candidate_is_runnable` | `call:metadata:unknown` | product runnable checks | - | OUT |  |
| `src/run/launch_exec.rs:315` | `snap_path_candidate_is_runnable` | `call:is_file:unknown` | product snap-path runnable check (pure Metadata predicate, no I/O) | - | OUT |  |
| `src/run/launch_exec.rs:588` | `check_owned_target_runnable` | `call:symlink_metadata:unknown` | product runnable checks | - | OUT |  |
| `src/run/launch_exec.rs:590` | `check_owned_target_runnable` | `call:canonicalize:unknown` | product runnable checks | - | OUT |  |
| `src/run/launch_exec.rs:618` | `check_owned_target_runnable_with` | `call:unresolved:unknown` | product launch/resolve opens | - | OUT | File::open via `use super::*`; single-file extractor, fail-closed |
| `src/run/launch_run.rs:75` | `capture_with_host` | `call:unresolved:unknown` | product process-view opener | - | OUT | glob-imported ProcessView::open root (unresolved, rowed fail-closed); view open stays, no port |
| `src/run/launch_run.rs:120` | `capture_with_host` | `call:unresolved:unknown` | product output-sink opener | - | OUT | glob-imported OutputSink::open root (unresolved, rowed fail-closed); sink open stays, no port |
| `src/run/launch_run.rs:750` | `run_owned_inner_with_host` | `call:unresolved:unknown` | product process-view opener | - | OUT | glob-imported ProcessView::open root (unresolved, rowed fail-closed); view open stays, no port |
| `src/run/launch_run.rs:811` | `run_owned_inner_with_host` | `call:unresolved:unknown` | product process-view opener | - | OUT | glob-imported ProcessView::open root (unresolved, rowed fail-closed); view open stays, no port |
| `src/run/launch_run.rs:826` | `run_owned_inner_with_host` | `call:unresolved:unknown` | product output-sink opener | - | OUT | glob-imported OutputSink::open root (unresolved, rowed fail-closed); sink open stays, no port |
| `src/run/launch_signals.rs:237` | `current_disposition` | `call:libc-sigaction:unknown` | product signal disposition install, no file contact | - | OUT |  |
| `src/run/root_fence_runtime.rs:33` | `ready` | `call:libc-poll:unknown` | product fence-readiness poll | - | OUT |  |
| `src/run/root_fence_runtime.rs:117` | `accept_owned` | `call:libc-getsockopt:unknown` | product peer-credential query (SO_PEERCRED) | - | OUT |  |
| `src/run/root_fence_runtime.rs:178` | `document` | `call:unresolved:unknown` | product in-memory metrics read | - | OUT | module-path metrics::read (unresolved root, rowed fail-closed); reads session metrics, never files |
| `src/run/root_fence_runtime.rs:245` | `document` | `call:read_to_string:literal` | product kernel-facts reads; hostenv candidacy | - | OUT |  |
| `src/run/root_fence_runtime.rs:333` | `scenario` | `call:unresolved:unknown` | product process-view opener | - | OUT | glob-imported ProcessView::open root (unresolved, rowed fail-closed); view open stays, no port |
| `src/run/seal.rs:601` | `report_trace_loss_with` | `call:unresolved:unknown` | product trace-loss evidence seam | - | OUT | injected `read` FnOnce param (unresolved, rowed fail-closed); evidence struct, no /proc at this site |
| `src/scope.rs:128` | `place` | `call:read_to_string:literal` | cgroup cgroup read for placement; cgroup lane (uses extraction) | - | OUT |  |
| `src/scope.rs:146` | `survivors_excluding` | `call:read_to_string:unknown` | cgroup cgroup.procs member read; cgroup lane | - | OUT |  |
| `src/scope.rs:172` | `retention_notice` | `call:read_to_string:unknown` | cgroup cgroup.procs member read; cgroup lane | - | OUT |  |
| `src/scope.rs:218` | `run_cgroup_name` | `call:libc-getrandom:unknown` | product randomness, no file contact | - | OUT |  |
| `src/scope.rs:265` | `observer_run_cgroup_base` | `call:read_to_string:literal` | cgroup self-cgroup read; cgroup lane (uses extraction) | - | OUT |  |
| `src/scope.rs:284` | `scope_names_child` | `call:read_to_string:literal` | cgroup cgroup.procs read; cgroup lane | - | OUT |  |
| `src/scope.rs:328` | `filesystem_magic` | `call:libc-fstatfs:unknown` | cgroup scope fs-magic check; cgroup lane (held dirfd) | - | OUT |  |
| `src/scope.rs:354` | `label` | `call:metadata:unknown` | product label checks | - | OUT |  |
| `src/scope.rs:369` | `label` | `call:read_dir:unknown` | product label checks | - | OUT |  |
| `src/scope.rs:371` | `label` | `call:is_dir:unknown` | cgroup scope label dir walk; cgroup lane (pure FileType predicate, no I/O) | - | OUT |  |
| `src/scope.rs:418` | `openat2_nofollow_dir` | `call:libc-syscall-openat2:unknown` | cgroup scope dir open; cgroup lane | - | OUT |  |
| `src/scope.rs:443` | `open_dir_nofollow_walk` | `call:libc-open:unknown` | product dir walk | - | OUT |  |
| `src/scope.rs:463` | `open_dir_nofollow_walk` | `call:libc-openat:unknown` | product dir walk | - | OUT |  |
| `src/scope.rs:571` | `reader_timens_skews_boottime` | `call:read_to_string:literal` | product timens clock read; no crate equivalent | - | OUT |  |
| `src/scope/inventory_cgroup.rs:439` | `peek` | `call:libc-read:unknown` | cgroup peek read on held file | - | OUT |  |
| `src/scope/inventory_cgroup.rs:566` | `open_relative` | `call:libc-syscall-openat2:unknown` | cgroup cgroup-tree walker open; cgroup lane | - | OUT |  |
| `src/scope/inventory_cgroup.rs:594` | `locator` | `call:is_dir:unknown` | cgroup member-locator dir check; cgroup lane (pure Metadata predicate, no I/O) | - | OUT |  |
| `src/scope/inventory_cgroup.rs:643` | `open_members` | `call:libc-syscall-openat2:unknown` | cgroup cgroup.procs member open; cgroup lane | - | OUT |  |
| `src/scope/inventory_cgroup.rs:662` | `open_members` | `call:is_file:unknown` | cgroup member-file regularity check; cgroup lane (pure Metadata predicate, no I/O) | - | OUT |  |
| `src/scope/inventory_cgroup.rs:829` | `walk_inner` | `call:libc-syscall-getdents64:unknown` | cgroup tree-dir enumeration; cgroup lane (held dirfd) | - | OUT |  |
| `src/scope/inventory_cgroup.rs:891` | `walk_inner` | `call:libc-fstatat:unknown` | cgroup walker fstatat; cgroup lane | - | OUT |  |
| `src/semantic_capture.rs:2381` | `current_uptime_ticks` | `call:read_to_string:literal` | product clock fact | - | OUT |  |
| `src/semantic_capture.rs:2384` | `current_uptime_ticks` | `call:libc-sysconf:unknown` | product system configuration query, no file contact | - | OUT |  |
| `src/sink.rs:130` | `write` | `call:libc-send:unknown` | product nonblocking socket write (MSG_DONTWAIT\|NOSIGNAL) | - | OUT |  |
| `src/sink.rs:462` | `proc_self_fd_reopen` | `call:open:literal` | product fd-path reopen is output/sink mechanism | - | OUT |  |
| `src/sink.rs:500` | `private_description` | `call:libc-fstat:unknown` | product fd identity check is output/sink mechanism (held fd) | - | OUT |  |
| `src/sink.rs:508` | `private_description` | `call:open:literal` | product fd-path open is output/sink mechanism | - | OUT |  |
| `src/sink.rs:512` | `private_description` | `call:libc-fstat:bound` | product fd re-verify is output/sink mechanism (held fd) | - | OUT |  |
| `src/sink.rs:582` | `preserved_stdio_clone` | `call:libc-fstat:unknown` | product stdio-clone identity check is output/sink mechanism | - | OUT |  |
| `src/sink.rs:606` | `stdout_transport_with_reopen` | `call:libc-fstat:unknown` | product transport reopen check is output/sink mechanism | - | OUT |  |
| `src/sink.rs:662` | `dup_cloexec` | `call:libc-fcntl:unknown` | product fd duplication with cloexec (F_DUPFD_CLOEXEC) | - | OUT |  |
| `src/sink.rs:703` | `borrowed_diagnostic_transport` | `call:libc-fstat:unknown` | product diagnostic transport check is output/sink mechanism | - | OUT |  |
| `src/sink.rs:734` | `preserved_stdio_borrowed_fd` | `call:libc-fstat:unknown` | product borrowed-fd identity check is output/sink mechanism | - | OUT |  |
| `src/sink.rs:746` | `fd_is_nonblocking` | `call:libc-fcntl:unknown` | product nonblocking query on held fd (F_GETFL) | - | OUT |  |
| `src/sink.rs:762` | `write_borrowed_diagnostic` | `call:libc-write:unknown` | product diagnostic write to borrowed fd | - | OUT |  |
| `src/sink.rs:773` | `write_borrowed_diagnostic` | `call:libc-send:unknown` | product nonblocking diagnostic write (MSG_DONTWAIT\|NOSIGNAL) | - | OUT |  |
| `src/sink.rs:835` | `write` | `call:libc-send:unknown` | product nonblocking socket write (MSG_DONTWAIT\|NOSIGNAL) | - | OUT |  |
| `src/sink.rs:850` | `write` | `call:libc-write:unknown` | product sink write to held fd | - | OUT |  |
| `src/sink.rs:874` | `new` | `call:libc-fcntl:unknown` | product flag read on sink fd (F_GETFL) | - | OUT |  |
| `src/sink.rs:879` | `new` | `call:libc-fcntl:unknown` | product flag set on sink fd (F_SETFL) | - | OUT |  |
| `src/sink.rs:1047` | `flush_bounded` | `call:libc-poll:unknown` | product flush-readiness poll on held fd | - | OUT |  |
| `src/timing.rs:523` | `read_proc_file` | `call:read_to_string:unknown` | product inner read of staying wrapper read_proc_file | - | OUT |  |
| `src/timing.rs:537` | `read_resource_sample` | `call:libc-sysconf:unknown` | product system configuration query, no file contact | - | OUT |  |
| `src/timing.rs:543` | `read_resource_sample` | `call:libc-sysconf:unknown` | product system configuration query, no file contact | - | OUT |  |
| `src/timing.rs:545` | `read_resource_sample` | `call:read_proc_file:literal` | product statm path for local read via staying wrapper; parse switches (exact row same line) | - | OUT |  |
| `src/timing.rs:549` | `read_resource_sample` | `call:read_proc_file:literal` | product stat path for local read via staying wrapper; parse switches (exact row same line) | - | OUT |  |
| `src/timing.rs:552` | `read_resource_sample` | `call:read_proc_file:literal` | product io path for local read via staying wrapper; parse switches (own line) | - | OUT |  |
| `src/timing.rs:578` | `read_peak_rss_kb` | `call:read_proc_file:literal` | product status path for local read via staying wrapper; parse switches (exact row same line) | - | OUT |  |
| `src/uretprobe_hazard.rs:134` | `current` | `call:read_to_string:literal` | product shared status read stays; cap/seccomp/filters parses switch (own rows) | - | OUT |  |
| `src/uretprobe_hazard.rs:138` | `current` | `call:libc-geteuid:unknown` | product euid identity query, no file contact | - | OUT |  |
| `src/uretprobe_hazard.rs:140` | `current` | `call:libc-getegid:unknown` | product egid identity query, no file contact | - | OUT |  |
| `src/uretprobe_hazard.rs:144` | `current` | `call:read_link:literal` | product user-ns link read stays (hazard policy; parse served) | - | OUT |  |
| `src/uretprobe_hazard.rs:439` | `target_seccomp_mode` | `call:read_to_string:literal` | product status read stays; Seccomp parse switches (exact row) | - | OUT |  |
| `src/uretprobe_hazard.rs:461` | `classify_probe_child` | `call:libc-WIFSIGNALED:unknown` | product wait-status decode, no syscall | - | OUT |  |
| `src/uretprobe_hazard.rs:462` | `classify_probe_child` | `call:libc-WTERMSIG:unknown` | product wait-status decode, no syscall | - | OUT |  |
| `src/uretprobe_hazard.rs:473` | `classify_probe_child` | `call:libc-WIFEXITED:unknown` | product wait-status decode, no syscall | - | OUT |  |
| `src/uretprobe_hazard.rs:474` | `classify_probe_child` | `call:libc-WEXITSTATUS:unknown` | product wait-status decode, no syscall | - | OUT |  |
| `src/uretprobe_hazard.rs:614` | `current` | `call:libc-geteuid:unknown` | product euid identity query, no file contact | - | OUT |  |
| `src/uretprobe_hazard.rs:615` | `current` | `call:read_to_string:literal` | product status read stays; CapEff parse switches (exact row) | - | OUT |  |
| `src/uretprobe_hazard.rs:621` | `current` | `call:read_link:literal` | product user-ns link read stays (hazard policy; parse served) | - | OUT |  |
| `src/uretprobe_hazard.rs:623` | `current` | `call:read_to_string:literal` | product paranoid knob reads; hazard verdicts stay | - | OUT |  |
| `src/uretprobe_hazard.rs:800` | `probe_kernel_inner` | `call:libc-fork:unknown` | product process spawn, no file contact | - | OUT |  |
| `src/uretprobe_hazard.rs:809` | `probe_kernel_inner` | `call:libc-close:unknown` | product ready-pipe read-end close (probe handshake) | - | OUT |  |
| `src/uretprobe_hazard.rs:810` | `probe_kernel_inner` | `call:libc-close:unknown` | product release-pipe write-end close (probe handshake) | - | OUT |  |
| `src/uretprobe_hazard.rs:812` | `probe_kernel_inner` | `call:libc-_exit:unknown` | product process termination, no file contact | - | OUT |  |
| `src/uretprobe_hazard.rs:815` | `probe_kernel_inner` | `call:libc-write:unknown` | product probe handshake byte write to held fd | - | OUT |  |
| `src/uretprobe_hazard.rs:816` | `probe_kernel_inner` | `call:libc-_exit:unknown` | product process termination, no file contact | - | OUT |  |
| `src/uretprobe_hazard.rs:820` | `probe_kernel_inner` | `call:libc-read:unknown` | product release-pipe byte read (probe handshake) | - | OUT |  |
| `src/uretprobe_hazard.rs:827` | `probe_kernel_inner` | `call:libc-_exit:unknown` | product process termination, no file contact | - | OUT |  |
| `src/uretprobe_hazard.rs:834` | `probe_kernel_inner` | `call:libc-_exit:unknown` | product process termination, no file contact | - | OUT |  |
| `src/uretprobe_hazard.rs:845` | `probe_kernel_inner` | `call:libc-kill:unknown` | product signal delivery to pid, no file contact | - | OUT |  |
| `src/uretprobe_hazard.rs:861` | `probe_parent` | `call:libc-read:unknown` | product ready-pipe byte read (probe handshake) | - | OUT |  |
| `src/uretprobe_hazard.rs:908` | `pipe_pair` | `call:libc-pipe2:unknown` | product pipe fd plumbing, no path operand | - | OUT |  |
| `src/uretprobe_hazard.rs:928` | `reap` | `call:libc-waitpid:unknown` | product child reap by pid, no file contact | - | OUT |  |
| `src/uretprobe_hazard.rs:940` | `reap` | `call:libc-kill:unknown` | product signal delivery to pid, no file contact | - | OUT |  |
| `src/uretprobe_hazard.rs:943` | `reap` | `call:libc-waitpid:unknown` | product child reap by pid, no file contact | - | OUT |  |
| `src/uretprobe_hazard.rs:955` | `own_text_file_offset` | `call:read:literal` | product maps read stays; parse switches (exact row) | - | OUT |  |
| `src/uretprobe_hazard.rs:1010` | `arm_deny_uretprobe` | `call:libc-prctl:unknown` | product no-new-privs set before seccomp (PR_SET_NO_NEW_PRIVS) | - | OUT |  |
| `src/uretprobe_hazard.rs:1013` | `arm_deny_uretprobe` | `call:libc-syscall-seccomp:unknown` | product seccomp filter install (SECCOMP_SET_MODE_FILTER) | - | OUT |  |
| `src/userns.rs:118` | `read_own_userns_link` | `call:read_link:literal` | product ns link read stays; parse switches (exact row) | - | OUT |  |

| `crates/manifest/src/elf_snapshot.rs:327` | `read_bounded` | `call:read_retained:wrapper` | elf bounded-retention entry over the held file; elf lane composition stays | - | OUT | ElfSnapshot retained-bytes entry, not the process read_retained wrapper |
| `crates/manifest/src/elf_snapshot.rs:344` | `read_retained` | `call:is_file:unknown` | elf retained-read regularity gate (pure FileType predicate on held metadata, no I/O) | - | OUT |  |
| `crates/manifest/src/elf_tables.rs:923` | `entry_file_offset` | `call:read_retained:wrapper` | elf entry-offset snapshot over the held file; elf lane composition stays | - | OUT |  |
| `crates/manifest/src/identity.rs:968` | `read_object_bytes_capped_inner` | `call:is_file:unknown` | product object regularity gate (pure FileType predicate on held metadata, no I/O) | - | OUT |  |
| `crates/manifest/src/identity.rs:1103` | `read_object_bytes_with_inner` | `call:is_file:unknown` | product object regularity gate (pure FileType predicate on held metadata, no I/O) | - | OUT |  |
| `crates/manifest/src/ranged.rs:323` | `open` | `call:is_file:unknown` | elf ranged-open regularity gate (pure FileType predicate on held metadata, no I/O) | - | OUT |  |
| `crates/shared/scopekit-heldfile/src/open.rs:103` | `open_regular` | `call:open:unknown` | heldfile pinned open of the caller path; heldfile lane | - | OUT | beside-port opener body (O_PATH pin) |
| `crates/shared/scopekit-heldfile/src/open.rs:112` | `open_regular` | `call:is_file:unknown` | heldfile regularity check inside heldfile-lane opener (pure FileType predicate, no I/O) | - | OUT |  |
| `crates/shared/scopekit-heldfile/src/open.rs:130` | `reopen_pinned` | `call:open:literal` | heldfile reopen of the pinned inode via /proc/self/fd; heldfile lane | - | OUT |  |
| `crates/shared/scopekit-heldfile/src/open.rs:138` | `open_object` | `call:open_regular:unknown` | heldfile object open delegating to its regular open; heldfile lane | - | OUT |  |
| `crates/shared/scopekit-heldfile/src/read.rs:174` | `read_object_bytes_with_inner` | `call:is_file:unknown` | heldfile regularity gate (pure FileType predicate on held metadata, no I/O) | - | OUT |  |
| `crates/shared/scopekit-heldfile/src/rooted.rs:324` | `pin_rooted_regular` | `call:libc-syscall-openat2:unknown` | heldfile rooted pin openat2 under the held root; heldfile lane | - | OUT |  |
| `crates/shared/scopekit-heldfile/src/rooted.rs:351` | `pin_rooted_regular` | `call:is_file:unknown` | heldfile regularity check of the rooted pin (pure FileType predicate, no I/O) | - | OUT |  |
| `crates/shared/scopekit-heldfile/src/rooted.rs:416` | `open_host_regular` | `call:libc-syscall-openat2:unknown` | heldfile host openat2 under the observer root; heldfile lane | - | OUT |  |
| `crates/shared/scopekit-heldfile/src/rooted.rs:439` | `open_host_regular` | `call:is_file:unknown` | heldfile regularity check of the host pin (pure FileType predicate, no I/O) | - | OUT |  |
| `crates/shared/scopekit-identity/src/dev.rs:114` | `decode` | `call:libc-major:unknown` | identity device-major decode; pure conversion, no I/O | - | OUT |  |
| `crates/shared/scopekit-identity/src/dev.rs:115` | `decode` | `call:libc-minor:unknown` | identity device-minor decode; pure conversion, no I/O | - | OUT |  |
| `crates/shared/scopekit-identity/src/dev.rs:146` | `to_stat` | `call:libc-makedev:unknown` | identity device encoding; pure conversion, no I/O | - | OUT |  |
| `crates/shared/scopekit-identity/src/file/change.rs:69` | `pin_of_fd` | `call:libc-fstat:unknown` | identity identity pin from held fd; identity lane (crate copy of pins_table.rs) | - | OUT |  |
| `crates/shared/scopekit-identity/src/file/map_files.rs:79` | `map_files_identity` | `call:map_files_entry_identity:literal` | identity map_files entry identity via crate wrapper (crate copy) | - | OUT | literal /proc/{pid}/map_files path |
| `crates/shared/scopekit-identity/src/file/map_files.rs:99` | `open` | `call:open:literal` | identity map_files dir open; identity lane (crate copy) | - | OUT | OpenOptions O_DIRECTORY |
| `crates/shared/scopekit-identity/src/file/map_files.rs:123` | `identity` | `call:libc-fstatat:unknown` | identity map_files entry stat relative to the held dir; identity lane (crate copy) | - | OUT |  |
| `crates/shared/scopekit-identity/src/file/map_files.rs:176` | `map_files_entry_identity` | `call:metadata:unknown` | identity map_files entry identity metadata (crate copy) | - | OUT |  |
| `crates/shared/scopekit-identity/src/file/map_files.rs:185` | `map_files_entry_file` | `call:map_files_entry_identity:unknown` | identity map_files entry identity via crate wrapper (crate copy) | - | OUT |  |
| `crates/shared/scopekit-identity/src/file/map_files.rs:189` | `map_files_entry_file` | `call:libc-statfs:unknown` | identity map_files fs-magic stat; identity lane (crate copy) | - | OUT |  |
| `crates/shared/scopekit-identity/src/file/map_files.rs:227` | `self_mapped_file` | `call:libc-sysconf:unknown` | identity system configuration query, no file contact; identity lane (crate copy) | - | OUT |  |
| `crates/shared/scopekit-identity/src/file/map_files.rs:232` | `self_mapped_file` | `call:libc-mmap:unknown` | identity private self-mapping off held fd; identity lane (crate copy) | - | OUT |  |
| `crates/shared/scopekit-identity/src/file/map_files.rs:255` | `self_mapped_file` | `call:read_to_string:literal` | identity probe-policy maps read; identity lane (crate copy) | - | OUT | literal /proc/self/maps |
| `crates/shared/scopekit-identity/src/file/map_files.rs:320` | `drop` | `call:libc-munmap:unknown` | identity memory unmapping, no file contact; identity lane (crate copy) | - | OUT |  |
| `crates/shared/scopekit-identity/src/file/probe.rs:36` | `<top>` | `exact:maps-budget-types-def` | `maps_read::ProbeBudget` | - | IN | probe budget trait (identity crate copy) |
| `crates/shared/scopekit-identity/src/file/probe.rs:51` | `<top>` | `exact:maps-budget-types-def` | `maps_read::UnboundedProbeBudget` | - | IN | unbounded probe budget (identity crate copy) |
| `crates/shared/scopekit-identity/src/file/probe.rs:138` | `fd_fstatfs_type` | `call:libc-fstatfs:unknown` | identity overlay fstype check; identity lane (crate copy) | - | OUT | fail-closed overlay question via the held fd |
| `crates/shared/scopekit-identity/src/file/probe.rs:182` | `kernel_maps_key_for` | `call:libc-sysconf:unknown` | identity system configuration query, no file contact; identity lane (crate copy) | - | OUT |  |
| `crates/shared/scopekit-identity/src/file/probe.rs:187` | `kernel_maps_key_for` | `call:libc-mmap:unknown` | identity maps-key file mapping (MAP_PRIVATE off held fd); identity lane (crate copy) | - | OUT |  |
| `crates/shared/scopekit-identity/src/file/probe.rs:200` | `kernel_maps_key_for` | `exact:read_self_maps_key_for` | `maps_read::read_self_maps_key_for` | - | IN | key read via the ported reader (identity crate copy) |
| `crates/shared/scopekit-identity/src/file/probe.rs:206` | `read_self_maps_key_for` | `exact:read_self_maps_key_for` | `maps_read::read_self_maps_key_for` | - | IN | stop-at-match key read over own maps (identity crate copy) |
| `crates/shared/scopekit-identity/src/file/probe.rs:207` | `read_self_maps_key_for` | `call:File-open:literal` | `maps_read::read_self_maps_key_for` | - | IN | part of the port (crate copy opens its own maps) |
| `crates/shared/scopekit-identity/src/file/probe.rs:208` | `read_self_maps_key_for` | `exact:read_self_maps_key_for_reader` | `maps_read::read_self_maps_key_for_reader` | - | IN | delegate to the reader core (part of the port) |
| `crates/shared/scopekit-identity/src/file/probe.rs:222` | `read_self_maps_key_for_reader` | `exact:read_self_maps_key_for_reader` | `maps_read::read_self_maps_key_for_reader` | - | IN | stop-at-match key read (4 KiB chunks, 1 MiB line cap) |
| `crates/shared/scopekit-identity/src/file/probe.rs:266` | `read_self_maps_key_for_reader` | `exact:parse_probed_maps_line` | `maps_read::read_self_maps_key_for_reader` | - | IN | private probe-line parse; consolidated into the reader core |
| `crates/shared/scopekit-identity/src/file/probe.rs:274` | `read_self_maps_key_for_reader` | `exact:parse_probed_maps_line` | `maps_read::read_self_maps_key_for_reader` | - | IN | private probe-line parse; consolidated into the reader core |
| `crates/shared/scopekit-identity/src/file/probe.rs:364` | `fstatfs_failed` | `call:libc-fstatfs:unknown` | identity btrfs fstype check; identity lane (crate copy) | - | OUT |  |
| `crates/shared/scopekit-identity/src/file/probe.rs:440` | `parse_probed_maps_line` | `exact:parse_probed_maps_line` | `maps_read::read_self_maps_key_for_reader` | - | IN | lenient probe line parse + addr containment |
| `crates/shared/scopekit-uprobe-multi/src/lib.rs:91` | `bpf` | `call:libc-syscall-bpf:unknown` | uprobe-multi BPF syscall dispatch (bpf-multi mirror copy); uprobe lane | - | OUT |  |
| `crates/shared/scopekit-uprobe-multi/src/lib.rs:567` | `own_function_offset` | `call:read_to_string:literal` | uprobe-multi own-maps probe over its literal maps path; uprobe lane (bpf-multi mirror) | - | OUT |  |
| `crates/shared/scopekit-uprobe-multi/src/lib.rs:568` | `own_function_offset` | `call:read_link:literal` | uprobe-multi own-exe probe over its literal exe link; uprobe lane (bpf-multi mirror) | - | OUT |  |
| `crates/shared/scopekit-uprobe-multi/src/lib.rs:706` | `probe_pid_filter_with` | `call:libc-fork:unknown` | uprobe-multi probe child fork; no file contact, uprobe lane | - | OUT |  |
| `crates/shared/scopekit-uprobe-multi/src/lib.rs:716` | `probe_pid_filter_with` | `call:libc-write:unknown` | uprobe-multi probe handshake write to its pipe; uprobe lane | - | OUT |  |
| `crates/shared/scopekit-uprobe-multi/src/lib.rs:717` | `probe_pid_filter_with` | `call:libc-_exit:unknown` | uprobe-multi probe child exit; no file contact, uprobe lane | - | OUT |  |
| `crates/shared/scopekit-uprobe-multi/src/lib.rs:725` | `probe_pid_filter_with` | `call:libc-waitpid:unknown` | uprobe-multi probe child reap; no file contact, uprobe lane | - | OUT |  |
| `crates/shared/scopekit-uprobe-multi/src/lib.rs:742` | `probe_pid_filter_with` | `call:libc-WEXITSTATUS:unknown` | uprobe-multi probe status decode; pure conversion, no I/O | - | OUT |  |
| `crates/shared/scopekit-uprobe-multi/src/lib.rs:742` | `probe_pid_filter_with` | `call:libc-WIFEXITED:unknown` | uprobe-multi probe status decode; pure conversion, no I/O | - | OUT |  |
| `crates/shared/scopekit-uprobe-multi/src/lib.rs:759` | `cloexec_pipe` | `call:libc-pipe2:unknown` | uprobe-multi probe handshake pipe; no file contact, uprobe lane | - | OUT |  |
| `crates/shared/scopekit-uprobe-multi/src/lib.rs:772` | `read_handshake` | `call:libc-read:unknown` | uprobe-multi probe handshake read on its held pipe; uprobe lane | - | OUT |  |
| `crates/shared/scopekit-elf/oracle/src/oracle_elf_needed.rs:12` | `emit` | `call:File-open:unknown` | elf oracle harness opens its corpus fixture path from argv (not a /proc read); elf lane | - | OUT |  |
| `crates/shared/scopekit-elf/oracle/src/oracle_engine_elf.rs:16` | `emit_interp` | `call:File-open:unknown` | elf oracle harness opens its corpus fixture path from argv (not a /proc read); elf lane | - | OUT |  |
| `crates/shared/scopekit-elf/oracle/src/oracle_engine_elf.rs:138` | `emit_loader_state` | `call:File-open:unknown` | elf oracle harness opens its corpus fixture path from argv (not a /proc read); elf lane | - | OUT |  |
| `crates/shared/scopekit-elf/oracle/src/oracle_engine_elf.rs:139` | `emit_loader_state` | `call:unresolved:unknown` | elf oracle harness snapshots its held fixture file (ElfSnapshot::read, no /proc contact); elf lane | - | OUT |  |
| `crates/shared/scopekit-elf/oracle/src/oracle_engine_layout.rs:22` | `emit` | `call:read:literal` | elf oracle harness reads its own /proc/{pid}/exe fixture image to capture the layout oracle; elf lane | - | OUT |  |
| `crates/shared/scopekit-elf/oracle/src/oracle_fanotify_elf.rs:15` | `emit` | `call:File-open:unknown` | elf oracle harness opens its corpus fixture path from argv (not a /proc read); elf lane | - | OUT |  |
| `crates/shared/scopekit-elf/oracle/src/oracle_run_elf.rs:12` | `emit` | `call:File-open:unknown` | elf oracle harness opens its corpus fixture path from argv (not a /proc read); elf lane | - | OUT |  |
| `crates/shared/scopekit-elf/src/owner/elf_rawscan.rs:142` | `raw_scan_facts_from_bytes_with_names` | `call:opaque:unknown` | elf ELF metadata template over parsed bytes (vendored byte-equal copy of the manifest owner (scopekit-elf src/owner, VENDORED.toml); elf lane) | - | OUT | macro_rules template; `metadata` is an in-memory binding, never fs::metadata (as the manifest row) |
| `crates/shared/scopekit-elf/src/owner/elf_snapshot.rs:329` | `read_bounded` | `call:read_retained:wrapper` | elf bounded-retention entry over the held file (vendored byte-equal copy of the manifest owner (scopekit-elf src/owner, VENDORED.toml); elf lane) | - | OUT | ElfSnapshot retained-bytes entry, not the process read_retained wrapper |
| `crates/shared/scopekit-elf/src/owner/elf_snapshot.rs:346` | `read_retained` | `call:is_file:unknown` | elf retained-read regularity gate, pure FileType predicate on held metadata (vendored byte-equal copy of the manifest owner (scopekit-elf src/owner, VENDORED.toml); elf lane) | - | OUT |  |
| `crates/shared/scopekit-elf/src/owner/elf_tables.rs:925` | `entry_file_offset` | `call:read_retained:wrapper` | elf entry-offset snapshot over the held file (vendored byte-equal copy of the manifest owner (scopekit-elf src/owner, VENDORED.toml); elf lane) | - | OUT |  |
| `crates/shared/scopekit-elf/src/owner/identity.rs:127` | `read_object_bytes_capped_inner` | `call:is_file:unknown` | elf object regularity gate, pure FileType predicate on held metadata (vendored byte-equal copy of the manifest owner (scopekit-elf src/owner, VENDORED.toml); elf lane) | - | OUT |  |
| `crates/shared/scopekit-elf/src/owner/identity.rs:234` | `read_object_bytes_with_inner` | `call:is_file:unknown` | elf object regularity gate, pure FileType predicate on held metadata (vendored byte-equal copy of the manifest owner (scopekit-elf src/owner, VENDORED.toml); elf lane) | - | OUT |  |
| `crates/shared/scopekit-elf/src/owner/ranged.rs:325` | `open` | `call:is_file:unknown` | elf ranged-open regularity gate, pure FileType predicate on held metadata (vendored byte-equal copy of the manifest owner (scopekit-elf src/owner, VENDORED.toml); elf lane) | - | OUT |  |
## 10. What the crate API covers (for the switch-over)

IN scope (new code): `stat` (incl. `parse_stat`/`StatFields` +
`num_threads`), `status` (incl. `status_cap_eff`,
`status_seccomp_value`, `status_seccomp_filters`, `status_threads`,
`status_rss_hwm_kb`), `maps` + `maps_read`, `mountinfo`, `metered`,
`fdinfo` (incl. `fdinfo_pid`), `cgroup` (incl.
`cgroup_v2_relative`), `ns`, `proc_dir`, `error`. IN rows name the
exact crate function + any adapter (field mapping, expect policy,
strictness delta) in §1–§9; §9 also records the per-call-site
adapter shape (SERVED same-shape opens/reads vs OUT seams) that the
switch-over needs, including the `proc_root`-joined engine reads.
