<!-- SPDX-License-Identifier: GPL-3.0-or-later -->
<!-- SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com> -->
# Caller inventory for `scopekit-procfs`

Base: `85a4fb307` (v0.7.2 code). Line numbers are at that revision.

## Method

Machine-checked by `scripts/check-callers.py` (run in the crate's
`tests/callers_closure.rs`): every row carries one machine site marker
`` `path:line` `` and the script requires strict closure both ways.
Sections 1–8 hold the inventory; §9 is prose.

Layers: **exact** — `grep -E` over `src/`, `crates/`, `tests/` for
every in-tree function, type, const and inline idiom the crate
replaces (107 patterns: same-name ports, renamed pairs like
`parse_cgroup_v2_relative`→`cgroup_v2_relative`, stat-framing idioms);
every production hit must be cited, and every
PORTED/SERVED/SHAPE marker must ground in an exact or coverage hit.
**Coverage** — every production line that names a `/proc`-/`/sys`-
domain object (quoted literal, format string, or `proc_*` identifier;
message prose and `#[path]` mappings excluded) must share its
enclosing function with a cited marker (one anchor row per function).
STAYS/OUT/NOT markers must anchor to a function containing a hit, so
no row is vacuous. **Test blanket** — test files and `#[cfg(test)]`
spans are covered by whole-file globs plus an inline-span exemption
with reported counts. Test lines are classified by a tokenizer-based
`FileModel` (test paths, `mod tests`, `#[test]`/`#[cfg(test)]` spans).
The worktree outside the lane must be clean (base-pinned line
numbers); the script greps the worktree, never git history.

Dispositions: **PORTED** (the item, or the exact inline logic, lives
in this crate now — including lines inside a ported function, which
move with the port); **SERVED** (external call site; calls the crate
at switch-over); **SHAPE** (same job, restructured API — renamed
function, split read+parse, dissolved dispatch — the crate item is
named); **STAYS** (stays in place, with reason: product-budget
drivers, verdicts, validation, seams, knob reads); **OUT**
(another lane owns it: `mem`, BTF/ebpf); **NOT** (names a domain
token but is not a read: source tags); **TEST** (test-only).

Rules applied throughout: pure verdicts over already-parsed data
with no direct `/proc` contact get no row (they are classified in the
fix-2 report instead); unqualifiable method calls (`.resolve`,
`MeteredFile::read`) are covered transitively via their tracked
constructors plus function coverage; `crates/ebpf` and
`crates/ebpf-common` have no `/proc` use.

Deliberate behaviour deltas (all else is bit-parity, pinned by the
differential tests in `tests/`):

| ID | What | Ruling |
|----|------|--------|
| D1 | `stat::parse_stat` frames on bytes, so a non-UTF-8 comm still yields the fields past it; the in-tree `read_stat_bytes` fails the whole line. | The section-2 defect the `/proc` lane fixes (design §14 behaviour-delta row). UTF-8 input is identical. |
| D2 | `fdinfo::fdinfo_mnt_id` requires the strict `mnt_id:\t` shape (2 of 4 sites); the fanotify and view_filesystem readers trim after `mnt_id:`. | Kernel text is always `mnt_id:\t<N>`, so live reads agree; strict is fail-closed. |
| D3 | `cgroup::read_cgroup_text` is bounded (64 KiB, the `app_hint` shape); the `caller_registry` reader is unbounded. | Real files are a few lines; the bounded shape is strictly safer. |
| D4 | `mountinfo::MountinfoStep::Stopped` carries `MountStopReason(&'static str)` instead of `String`. | All producers hand `&'static str`; the text is identical, the type is. |
| D5 | `maps::executable_keys` returns `ObjectKey` (device + inode); in-tree `executable_file_keys` returns `MappingFileKey` with `mount_id: 0`. | Same device/inode; the mount-unknown marker moves to the identity lane. |
| D6 | `fdinfo::fdinfo_pid` uses the first-line trim shape (2 of 3 sites); the workload reader takes the first whitespace token of the first parsing line. | Shapes differ only on non-kernel text (trailing garbage, repeated lines); kernel fdinfo carries one lone-token line. |

Findings (in-tree latent bugs, preserved bit-for-bit and pinned by tests;
the switch-over lane rules on each):

| ID | What |
|----|------|
| F1 | `mount_super_options` (`src/discovery/identity.rs:1313`, ported to `mountinfo.rs`): `(after.len() == 3).then_some(after[2])` indexes eagerly, so a mount-id-matching row with fewer than 3 post-separator fields panics instead of failing the row closed. Kernel tables always carry 3. Likely fix: `then` instead of `then_some`. |
| F2 | `unescape_mountinfo` (`src/fanotify.rs:702`, ported to `mountinfo::unescape_octal`): the octal value accumulates in `u8`, so any triplet at/above `\400` (e.g. `\777`) overflows — a debug-build panic, release wraparound. The kernel only emits `\040 \011 \012 \134`. |

## 1. `stat` readers and field parsers

| Site | Reads/parses | Disposition |
|------|--------------|-------------|

| `src/attach/detailed_identity.rs:2544` | stat-frame | stat::parse_stat (framing) | PORTED |
| `src/attach/inventory/capture.rs:1941` | stat-frame | stat::parse_stat (framing) | PORTED |
| `src/attach/inventory/capture.rs:1985` | PF_EXITING | stat::PF_EXITING | SHAPE |
| `src/attach/inventory/capture.rs:2019` | PF_EXITING | stat::PF_EXITING | SHAPE |
| `src/discovery/engine.rs:9759` | stat reads + `PF_KTHREAD` | STAYS (uses crate `stat_flags`) |
| `src/discovery/engine.rs:9771` | stat_flags_from_stat_text | stat::stat_flags_from_stat_text | SERVED |
| `src/discovery/engine.rs:9772` | PF_KTHREAD | stat::PF_KTHREAD | SERVED |
| `src/discovery/engine.rs:9869` | stat_flags_from_stat_text | stat::stat_flags_from_stat_text | SERVED |
| `src/discovery/engine.rs:9870` | PF_KTHREAD | stat::PF_KTHREAD | SERVED |
| `src/discovery/engine.rs:9934` | stat + `PF_KTHREAD` via ported fn | STAYS (uses crate `stat_flags`) |
| `src/discovery/engine.rs:9936` | stat_flags_from_stat_text | stat::stat_flags_from_stat_text | SERVED |
| `src/discovery/engine.rs:9937` | PF_KTHREAD | stat::PF_KTHREAD | SERVED |
| `src/discovery/engine.rs:10023` | stat_flags_from_stat_text | stat::stat_flags_from_stat_text | SERVED |
| `src/discovery/engine.rs:10024` | PF_KTHREAD | stat::PF_KTHREAD | SERVED |
| `src/discovery/engine.rs:10075` | zombie-vs-live-leader rule | PORTED (framing in `stat::parse_stat`; count via `StatFields::num_threads`, added + pinned) |
| `src/discovery/engine.rs:10081` | stat_state_is_dead | stat::stat_state_is_dead | SERVED |
| `src/discovery/pause.rs:3375` | task-dir census loops | STAYS (policy loops; use crate parsers) |
| `src/discovery/pause.rs:3390` | parse_task_state | stat::parse_task_state | SERVED |
| `src/discovery/pause.rs:3400` | byte-framed state (`close+1 == ' '`) | PORTED (`stat::parse_task_state`, same `&[u8]` shape) |
| `src/discovery/pause.rs:3401` | stat-frame | stat::parse_stat (framing) | PORTED |
| `src/discovery/pause.rs:3413` | task-dir census loops | STAYS (policy loops; use crate parsers) |
| `src/discovery/pause.rs:3428` | parse_task_state | stat::parse_task_state | SERVED |
| `src/discovery/pause.rs:3429` | parse_task_start | stat::parse_task_start | SERVED |
| `src/discovery/pause.rs:3522` | byte-framed field 22 | PORTED |
| `src/discovery/pause.rs:3523` | stat-frame | stat::parse_stat (framing) | PORTED |
| `src/discovery/retained_member.rs:590` | parse_stat | stat::parse_stat (byte-oriented StatFields; reshaped) | SHAPE |
| `src/discovery/retained_member.rs:591` | `(birth, state char)` via `nth(18)` | SHAPE (inside SHAPE `parse_stat`; byte framing via `stat::parse_stat`) |
| `src/discovery/retained_member.rs:598` | stat read + `parse_stat` | STAYS (compositions) |
| `src/discovery/retained_member.rs:601` | parse_stat | stat::parse_stat (byte-oriented StatFields; reshaped) | SHAPE |
| `src/discovery/retained_member.rs:604` | stat read + `parse_stat` | STAYS (compositions) |
| `src/discovery/retained_member.rs:610` | parse_stat | stat::parse_stat (byte-oriented StatFields; reshaped) | SHAPE |
| `src/discovery/scan.rs:9022` | `ScanIo` seam default (live read) | STAYS (seam default) |
| `src/discovery/scan.rs:9841` | stat_flags_from_stat_text | stat::stat_flags_from_stat_text | SERVED |
| `src/discovery/scan.rs:9848` | start_time_from_stat | stat::start_time_from_stat | SERVED |
| `src/discovery/scan.rs:9853` | PF_KTHREAD | stat::PF_KTHREAD | SERVED |
| `src/inspect_system/inventory_cgroup.rs:1139` | sweep selection reads | STAYS (closure; read via stat readers) |
| `src/process.rs:1359` | start_time_from_stat | stat::start_time_from_stat (part of the port) | PORTED |
| `src/process.rs:1373` | `GenerationProof` verdict | STAYS (identity verdict → identity lane) |
| `src/process.rs:1584` | read_stat_bytes | inside SHAPE ProcPin::open_proc_dir (rewritten as ProcDir::open) | SHAPE |
| `src/process.rs:1586` | start_time_from_stat | inside SHAPE ProcPin::open_proc_dir (rewritten as ProcDir::open) | SHAPE |
| `src/process.rs:2248` | status read + `Tgid`/`u32` (4th identical site) | STAYS (composition; uses `status_tgid`) |
| `src/process.rs:2471` | birth + state + `PF_EXITING` check | STAYS (verdict over ported fns) |
| `src/process.rs:2478` | start_time_from_stat | stat::start_time_from_stat | SERVED |
| `src/process.rs:2484` | stat-frame | stat::parse_stat (framing) | PORTED |
| `src/process.rs:2489` | stat_state_is_dead | stat::stat_state_is_dead | SERVED |
| `src/process.rs:2492` | PF_EXITING | stat::PF_EXITING | SERVED |
| `src/process.rs:2503` | read_stat_bytes | stat::read_stat_bytes | SERVED |
| `src/process.rs:2508` | 4 KiB first read, `Interrupted` retry, overflow via `read_to_end`, `InvalidData("stat utf8")` | PORTED (`stat::read_stat_bytes`) |
| `src/process.rs:2543` | zombie verdict | STAYS (liveness verdict; uses crate parse) |
| `src/process.rs:2547` | stat-frame | stat::parse_stat (framing) | PORTED |
| `src/process.rs:2559` | kthread verdict | STAYS (verdict) |
| `src/process.rs:2562` | stat_flags_from_stat_text | stat::stat_flags_from_stat_text | SERVED |
| `src/process.rs:2563` | PF_KTHREAD | stat::PF_KTHREAD | SERVED |
| `src/process.rs:2569` | `Z`/`X`/`x` word test | PORTED |
| `src/process.rs:2580` | affirmative live verdict | STAYS (verdict) |
| `src/process.rs:2584` | stat_state_live_word | stat::stat_state_live_word | SERVED |
| `src/process.rs:2593` | framed single-letter live test | PORTED (public) |
| `src/process.rs:2594` | stat-frame | stat::parse_stat (framing) | PORTED |
| `src/process.rs:2602` | stat_state_is_dead | stat::stat_state_is_dead (part of the port) | PORTED |
| `src/process.rs:2611` | dead verdict incl. `NotFound` | STAYS (verdict) |
| `src/process.rs:2616` | stat-frame | stat::parse_stat (framing) | PORTED |
| `src/process.rs:2622` | stat_state_is_dead | stat::stat_state_is_dead | SERVED |
| `src/process.rs:2639` | read + parse compositions | STAYS (thin compositions) |
| `src/process.rs:2641` | start_time_from_stat | stat::start_time_from_stat | SERVED |
| `src/process.rs:2650` | `(start_time, ppid)`, fieldwise independent | PORTED |
| `src/process.rs:2651` | stat-frame | stat::parse_stat (framing) | PORTED |
| `src/process.rs:2667` | start time or `InvalidData("stat starttime")` | PORTED |
| `src/process.rs:2668` | stat_pair_from_stat | stat::stat_pair_from_stat (part of the port) | PORTED |
| `src/process.rs:2678` | read + parse compositions | STAYS (thin compositions) |
| `src/process.rs:2682` | stat_pair_from_stat | stat::stat_pair_from_stat | SERVED |
| `src/process.rs:2687` | `0x0020_0000` | PORTED |
| `src/process.rs:2692` | flags `u32` past last `)` | PORTED |
| `src/process.rs:2693` | stat-frame | stat::parse_stat (framing) | PORTED |
| `src/process/leader_exit.rs:9` | PF_EXITING | stat::PF_EXITING (canonical in-tree const; ported) | PORTED |
| `src/process/leader_exit.rs:71` | PF_EXITING | stat::PF_EXITING | SERVED |
| `src/process/leader_exit.rs:196` | stat-frame | stat::parse_stat (framing) | PORTED |
| `src/process/leader_exit.rs:198` | start_time_from_stat | stat::start_time_from_stat | SERVED |
| `src/process/leader_exit.rs:205` | stat_flags_from_stat_text | stat::stat_flags_from_stat_text | SERVED |
| `src/process/leader_exit.rs:320` | PF_EXITING | stat::PF_EXITING | SERVED |
| `src/process/leader_exit.rs:566` | same triple for the exit proof | PORTED (framing in `stat::parse_stat`; triple mapping stays with caller) |
| `src/process/leader_exit.rs:569` | start_time_from_stat | stat::start_time_from_stat | SERVED |
| `src/process/leader_exit.rs:576` | stat_flags_from_stat_text | stat::stat_flags_from_stat_text | SERVED |
| `src/process/view_filesystem.rs:15` | PF_EXITING | stat::PF_EXITING (same value+type; consolidate) | PORTED |
| `src/process/view_filesystem.rs:60` | advisory zombie read | STAYS (verdict) |
| `src/process/view_filesystem.rs:71` | stat-frame | stat::parse_stat (framing) | PORTED |
| `src/process/view_filesystem.rs:109` | PF_EXITING | stat::PF_EXITING | SERVED |
| `src/process/view_filesystem.rs:213` | stat-frame | stat::parse_stat (framing) | PORTED |
| `src/process/view_filesystem.rs:216` | start_time_from_stat | stat::start_time_from_stat | SERVED |
| `src/process/view_filesystem.rs:223` | stat_flags_from_stat_text | stat::stat_flags_from_stat_text | SERVED |
| `src/process/view_filesystem.rs:230` | `read_record` + lossy + `task_from_stat` | STAYS (composition) |
| `src/timing.rs:473` | statm field 2 × page kB | PORTED |
| `src/timing.rs:481` | utime/stime ticks → ms | PORTED |
| `src/timing.rs:485` | stat-frame | stat::parse_stat (framing) | PORTED |
| `src/timing.rs:522` | sample compositions | STAYS (compositions) |
| `src/timing.rs:528` | sample compositions | STAYS (compositions) |
| `src/timing.rs:545` | parse_statm_rss_kb | stat::parse_statm_rss_kb | SERVED |
| `src/timing.rs:549` | parse_stat_cpu_ms | stat::parse_stat_cpu_ms | SERVED |
| `src/timing.rs:571` | sample compositions | STAYS (compositions) |
## 2. Held-dir opens and bounded entry reads

| Site | Reads/parses | Disposition |
|------|--------------|-------------|

| `crates/discover/src/discover.rs:408` | unbounded `std::fs::read` of own maps | SHAPE (bounded crate read + `maps::parse_maps`) |
| `crates/discover/src/discover.rs:847` | `/proc/self/mem` open | OUT (mem mechanism; mem lane) |
| `crates/manifest/src/identity.rs:152` | unbounded `read_to_string` of own mountinfo | SHAPE (`mountinfo::read_mountinfo` + lookup) |
| `src/attach.rs:4667` | fd-path validation length const | STAYS (validation arithmetic) |
| `src/attach.rs:4673` | fd-path prefix check | STAYS (validation, not a read) |
| `src/attach/image_query.rs:168` | open_proc_dir | proc_dir::ProcDir::open/open_at_root | SHAPE |
| `src/attach/image_query.rs:500` | open_proc_dir | proc_dir::ProcDir::open/open_at_root | SHAPE |
| `src/attach/image_query.rs:542` | open_proc_dir | proc_dir::ProcDir::open/open_at_root | SHAPE |
| `src/attach/member_stop.rs:454` | open_proc_dir | proc_dir::ProcDir::open/open_at_root | SHAPE |
| `src/attach/native_retirement.rs:1159` | fd-path prefix check | STAYS (validation, not a read) |
| `src/attach/selected_detailed.rs:1068` | open_proc_dir | proc_dir::ProcDir::open/open_at_root | SHAPE |
| `src/attach/selected_detailed.rs:499` | open_proc_dir | proc_dir::ProcDir::open/open_at_root | SHAPE |
| `src/attach/selected_detailed.rs:688` | open_proc_dir | proc_dir::ProcDir::open/open_at_root | SHAPE |
| `src/attach/selected_detailed.rs:751` | open_proc_dir | proc_dir::ProcDir::open/open_at_root | SHAPE |
| `src/attach/selected_detailed.rs:895` | open_proc_dir | proc_dir::ProcDir::open/open_at_root | SHAPE |
| `src/attach/selected_detailed/baseline.rs:214` | open_proc_dir | proc_dir::ProcDir::open/open_at_root | SHAPE |
| `src/attach/selected_detailed/baseline.rs:409` | open_proc_dir | proc_dir::ProcDir::open/open_at_root | SHAPE |
| `src/attach/selected_detailed/baseline.rs:514` | open_proc_dir | proc_dir::ProcDir::open/open_at_root | SHAPE |
| `src/caller_metadata/runtime/job.rs:408` | open_proc_dir | proc_dir::ProcDir::open/open_at_root | SHAPE |
| `src/discovery/confirm_shards.rs:346` | open_maps | ShardableIo seam decl (stays); impls switch to ProcDir::open_entry | STAYS |
| `src/discovery/confirm_shards.rs:613` | open_maps | ShardableIo seam use (stays) | STAYS |
| `src/discovery/engine.rs:10474` | open_maps | proc_dir::ProcDir::open_entry(c"maps") | SHAPE |
| `src/discovery/engine.rs:16149` | default `proc_root` `/proc` | STAYS (`PathBuf` default; `ProcRoot` has no borrowed accessor) |
| `src/discovery/engine.rs:19502` | open_maps | proc_dir::ProcDir::open_entry(c"maps") | SHAPE |
| `src/discovery/engine.rs:28467` | `read_link` of own fd for ` (deleted)` check | STAYS (unmetered one-shot; `readlink_once` needs an admission policy) |
| `src/discovery/identity.rs:13764` | open_maps | proc_dir::ProcDir::open_entry(c"maps") | SHAPE |
| `src/discovery/identity.rs:2925` | fd-path display construction | STAYS (diagnostic rendering) |
| `src/discovery/member_stop.rs:1725` | open_proc_dir | proc_dir::ProcDir::open/open_at_root | SHAPE |
| `src/discovery/member_stop.rs:685` | `ProcPin::read_mountinfo` | STAYS (via `read_retained`) |
| `src/discovery/member_stop.rs:882` | open_proc_dir | proc_dir::ProcDir::open/open_at_root | SHAPE |
| `src/discovery/retained_member.rs:155` | open_proc_dir | proc_dir::ProcDir::open/open_at_root | SHAPE |
| `src/discovery/retained_member.rs:329` | open_follow_relative | proc_dir::ProcDir::open_entry_follow | SHAPE |
| `src/discovery/retained_member.rs:344` | `open_relative(member_dir, "maps")` | SHAPE (restructured onto `proc_dir::ProcDir::open_entry(c"maps")`) |
| `src/discovery/retained_member.rs:351` | open_relative | proc_dir::ProcDir::open_entry/open_entry_dir | SHAPE |
| `src/discovery/retained_member.rs:366` | open_proc_dir | proc_dir::ProcDir::open/open_at_root | SHAPE |
| `src/discovery/retained_member.rs:401` | open_relative | proc_dir::ProcDir::open_entry/open_entry_dir | SHAPE |
| `src/discovery/retained_member.rs:411` | open_proc_dir | proc_dir::ProcDir::open/open_at_root | SHAPE |
| `src/discovery/retained_member.rs:492` | `/proc/{tgid}/task/{tid}` builder | SERVED (`ProcRoot::pid_entry` joins the same spelling) |
| `src/discovery/retained_member.rs:496` | `/proc/{tgid}/task/{tid}/stat` builder | SERVED (`ProcRoot::pid_entry` joins the same spelling) |
| `src/discovery/retained_member.rs:500` | `/proc/{tid}` builder | SERVED (`ProcRoot::pid_dir`) |
| `src/discovery/retained_member.rs:504` | `open(O_RDONLY\|O_DIRECTORY\|O_CLOEXEC\|O_NOFOLLOW)` | SHAPE (restructured onto `proc_dir::ProcDir::open`; `String` errors → `ProcError`) |
| `src/discovery/retained_member.rs:527` | `openat` nofollow + optional `O_DIRECTORY` | SHAPE (restructured onto `open_entry`/`open_entry_dir`; `bool` flag → separate fns) |
| `src/discovery/retained_member.rs:547` | `openat` following (for `exe`) | SHAPE (restructured onto `proc_dir::ProcDir::open_entry_follow`) |
| `src/discovery/retained_member.rs:606` | open_relative | proc_dir::ProcDir::open_entry/open_entry_dir | SHAPE |
| `src/discovery/retained_member.rs:615` | open_relative | proc_dir::ProcDir::open_entry/open_entry_dir | SHAPE |
| `src/discovery/scan.rs:8955` | open_maps | ScanIo seam decl (stays); impls switch to ProcDir::open_entry | STAYS |
| `src/discovery/scan.rs:9221` | open_maps | ProcScanIo seam impl (stays); inner opens switch | STAYS |
| `src/discovery/scan.rs:9229` | open_maps | proc_dir::ProcDir::open_entry(c"maps") | SHAPE |
| `src/discovery/scan.rs:9231` | open_maps | proc_dir::ProcDir::open_entry(c"maps") | SHAPE |
| `src/discovery/scan.rs:9713` | open_maps | ScanIo seam use (stays) | STAYS |
| `src/discovery/scan.rs:9793` | open_maps | ScanIo seam use (stays) | STAYS |
| `src/discovery/sweep_attribution.rs:1348` | `read_dir(/proc/self/fd)` census | STAYS (fd census; no crate API) |
| `src/discovery/sweep_attribution.rs:2387` | open_maps | ShardableIo seam use (stays) | STAYS |
| `src/discovery/sweep_attribution.rs:2559` | open_maps | OsConfirmIo seam impl (stays); inner opens switch | STAYS |
| `src/discovery/sweep_attribution.rs:2563` | open_maps | proc_dir::ProcDir::open_entry(c"maps") | SHAPE |
| `src/discovery/unbound_exe.rs:110` | `/proc/<pid>/exe` spelling validation | STAYS (shape check, not a read) |
| `src/discovery/unbound_exe.rs:170` | unbounded `read_to_string` of own maps | SHAPE (bounded crate read + parse) |
| `src/doctor.rs:1504` | `read` of own maps for the self probe | SHAPE (read + `maps::parse_maps`) |
| `src/metrics/selected_detail_driver.rs:182` | open_proc_dir | proc_dir::ProcDir::open/open_at_root | SHAPE |
| `src/pidns.rs:250` | view classification via `read_proc_view_at` | STAYS (product verdict over the read) |
| `src/process.rs:1536` | `openat(O_RDONLY\ | O_CLOEXEC\ | O_NOFOLLOW)` | PORTED (`ProcDir::open_entry`) |
| `src/process.rs:1556` | generation-checked dir acquisition | SHAPE (pin stays in identity lane; raw open restructured onto `proc_dir::ProcDir::open`) |
| `src/process.rs:1583` | relative_proc_open | proc_dir::ProcDir::open_entry family | SHAPE |
| `src/process.rs:1620` | deadline/liveness-checked 8 KiB-chunk read to EOF with byte bound | STAYS (policy wrapper; loop core is `read_bounded_to_end`) |
| `src/process.rs:1637` | deadline/liveness-checked 8 KiB-chunk read to EOF with byte bound | STAYS (policy wrapper; loop core is `read_bounded_to_end`) |
| `src/process.rs:1649` | relative_proc_open | proc_dir::ProcDir::open_entry family | SHAPE |
| `src/process/cgroup_context.rs:74` | relative_proc_open | proc_dir::ProcDir::open_entry family | SHAPE |
| `src/process/leader_exit.rs:177` | read_relative | metered::read_limited_text (bounded-reader mechanism ported) | SHAPE |
| `src/process/leader_exit.rs:182` | relative_proc_open | proc_dir::ProcDir::open_entry family | SHAPE |
| `src/process/leader_exit.rs:195` | read_relative | metered::read_limited_text (bounded-reader mechanism ported) | SHAPE |
| `src/process/leader_exit.rs:236` | `read_dir` of `/proc/self/fd/N/task` | STAYS (fd-relative task census; no crate API) |
| `src/process/leader_exit.rs:243` | relative `task/{tid}/stat` construction | STAYS (relative path; the open switches via `stat_at`) |
| `src/process/leader_exit.rs:248` | relative_proc_open | proc_dir::ProcDir::open_entry family | SHAPE |
| `src/process/leader_exit.rs:254` | read_relative | metered::read_limited_text (bounded-reader mechanism ported) | SHAPE |
| `src/process/leader_exit.rs:287` | open_proc_dir | proc_dir::ProcDir::open/open_at_root | SHAPE |
| `src/process/leader_exit.rs:518` | read_relative_io | metered::read_limited_text (bounded-reader mechanism ported) | SHAPE |
| `src/process/leader_exit.rs:595` | read_relative_io | metered::read_limited_text (bounded-reader mechanism ported) | SHAPE |
| `src/process/leader_exit.rs:605` | read_relative_io | metered::read_limited_text (bounded-reader mechanism ported) | SHAPE |
| `src/process/leader_exit.rs:609` | read_relative_io | metered::read_limited_text (bounded-reader mechanism ported) | SHAPE |
| `src/process/leader_exit.rs:637` | open_proc_dir | proc_dir::ProcDir::open/open_at_root | SHAPE |
| `src/process/view_filesystem.rs:160` | `/proc/self/fd/N/suffix` path building | STAYS (internal helper; subsumed by held fds at switch) |
| `src/process/view_filesystem.rs:189` | spend + openat + `read_bounded` | STAYS (budget wrapper; mechanism via `read_limited_text`) |
| `src/process/view_filesystem.rs:197` | relative_proc_open | proc_dir::ProcDir::open_entry family | SHAPE |
| `src/process/view_filesystem.rs:816` | open_proc_dir | proc_dir::ProcDir::open/open_at_root | SHAPE |
| `src/process/view_filesystem.rs:839` | relative_proc_open | proc_dir::ProcDir::open_entry family | SHAPE |
| `src/process/view_filesystem.rs:889` | cold-fd vs numeric path builds + `File::open` | STAYS (view path policy; numeric side via `ProcRoot`; `mem`/`exe` content are other lanes) |
| `src/process/view_filesystem.rs:893` | open_maps | proc_dir::ProcDir::open_entry(c"maps") | SHAPE |
| `src/process/view_filesystem.rs:905` | cold-fd vs numeric path builds + `File::open` | STAYS (view path policy; numeric side via `ProcRoot`; `mem`/`exe` content are other lanes) |
| `src/run.rs:1694` | `/proc/self/fd` path const for enumeration | STAYS (raw getdents loop stays) |
| `src/scope/inventory_cgroup.rs:1072` | open_relative | cgroup-tree walker (different function; not replaced) | STAYS |
| `src/scope/inventory_cgroup.rs:593` | open_relative | cgroup-tree walker open_relative (different function; not replaced) | STAYS |
| `src/scope/inventory_cgroup.rs:662` | open_relative | cgroup-tree walker (different function; not replaced) | STAYS |
| `src/scope/inventory_cgroup.rs:776` | open_relative | cgroup-tree walker (different function; not replaced) | STAYS |
| `src/scope/inventory_cgroup.rs:994` | open_relative | cgroup-tree walker (different function; not replaced) | STAYS |
## 3. `status`/`io` fields

| Site | Reads/parses | Disposition |
|------|--------------|-------------|
| `src/discovery/d4_zombie_cells.rs` | `State:` scan, test liveness poll | TEST (blanket) |

| `crates/discover/src/isolation.rs:876` | trim + `u32` | PORTED (`status_threads`) |
| `crates/discover/src/main.rs:26` | 4-prefix OR over all lines, `seen == 4`, fail-open `MAX` | STAYS (discover fail-open policy; per-field acceptance matches `status_cap_eff`) |
| `src/caps.rs:328` | `CapEff:` + trim + hex `u64` | PORTED (`status_cap_eff`) |
| `src/discovery/caller_registry.rs:601` | nspid_is_container_init | status::nspid_is_container_init | SERVED |
| `src/discovery/caller_registry.rs:658` | nspid_is_container_init | status::nspid_is_container_init | SERVED |
| `src/discovery/caller_registry.rs:762` | status read + `parse_nspid` | STAYS (composition) |
| `src/discovery/caller_registry.rs:764` | parse_nspid | status::parse_nspid | SERVED |
| `src/discovery/inventory_workload.rs:719` | `VmHWM` via `starts_with` + `expect`s | STAYS (test-supporting; callers only in tests) |
| `src/discovery/retained_member.rs:620` | same acceptance | PORTED (same) |
| `src/doctor.rs:777` | identical acceptance, own error wrap | PORTED (same) |
| `src/memory_counters.rs:685` | self_rss_hwm_kb | read /proc/self/status + status::status_rss_hwm_kb | SHAPE |
| `src/memory_counters.rs:877` | self_rss_hwm_kb | read /proc/self/status + status::status_rss_hwm_kb | SHAPE |
| `src/memory_counters.rs:908` | self_rss_hwm_kb | read /proc/self/status + status::status_rss_hwm_kb | SHAPE |
| `src/pidns.rs:142` | proc-view classification (+ root param) | STAYS (policy; `ProcRoot` + `parse_nspid`) |
| `src/pidns.rs:162` | nspid_field | needs raw NSpid text; crate serves parsed Vec<u32> (consider pub nspid_field) | STAYS |
| `src/pidns.rs:178` | raw `NSpid:` line finder | PORTED (inside `parse_nspid`) |
| `src/pidns.rs:185` | all-or-nothing `Vec<u32>`, nonempty | PORTED |
| `src/pidns.rs:186` | nspid_field | status::nspid_field (private) (part of the port) | PORTED |
| `src/pidns.rs:197` | init predicate over parsed values | PORTED |
| `src/pidns.rs:202` | proc-view classification (+ root param) | STAYS (policy; `ProcRoot` + `parse_nspid`) |
| `src/process.rs:2248` | same acceptance | SERVED (`status_tgid` at switch) |
| `src/process/leader_exit.rs:256` | same acceptance (two read shapes) | PORTED (same) |
| `src/process/leader_exit.rs:611` | Tgid-strip | status::status_tgid | PORTED |
| `src/process/view_filesystem.rs:680` | Tgid-strip | status::status_tgid | PORTED |
| `src/process/view_filesystem.rs:932` | Tgid-strip | status::status_tgid | PORTED |
| `src/run.rs:9022` | self_rss_hwm_kb | read /proc/self/status + status::status_rss_hwm_kb | SHAPE |
| `src/timing.rs:499` | `VmHWM:` first token kB | PORTED |
| `src/timing.rs:508` | `/proc/self/io`, coloned-lines-all rule | PORTED |
| `src/timing.rs:554` | parse_io_bytes | status::parse_io_bytes | SERVED |
| `src/timing.rs:578` | parse_status_hwm_kb | status::parse_status_hwm_kb | SERVED |
| `src/uretprobe_hazard.rs:149` | trim + `u64` | PORTED (`status_seccomp_filters`) |
| `src/uretprobe_hazard.rs:446` | `Seccomp:` trimmed value → 0/1/2/unknown-`Filter` enum | SHAPE (value PORTED as `status_seccomp_value`; enum + fail-closed default stay) |
| `src/uretprobe_hazard.rs:652` | CapEff-strip | status::status_cap_eff | PORTED |
## 4. `maps` parse and snapshot reads

| Site | Reads/parses | Disposition |
|------|--------------|-------------|

| `crates/bpf-multi/src/lib.rs:567` | str 5-field split, skip-malformed, exe-link path | OUT → uprobe-multi lane (attach-path leniency) |
| `crates/bpf-multi/src/lib.rs:568` | str 5-field split, skip-malformed, exe-link path | OUT → uprobe-multi lane (attach-path leniency) |
| `crates/discover/src/discover.rs:255` | ObjectKey::of | maps::ObjectKey::of | SERVED |
| `crates/discover/src/discover.rs:293` | ObjectKey::of | maps::ObjectKey::of | SERVED |
| `crates/discover/src/discover.rs:299` | ObjectKey::of | maps::ObjectKey::of | SERVED |
| `crates/discover/src/discover.rs:416` | torn-snapshot retry + parse + index | STAYS (caller; served; retry stays) |
| `crates/discover/src/discover.rs:417` | parse_maps | maps::parse_maps | SERVED |
| `crates/discover/src/discover.rs:418` | MapIndex::new | maps::MapIndex::new | SERVED |
| `crates/discover/src/discover.rs:427` | MapIndex::new | maps::MapIndex::new | SERVED |
| `crates/discover/src/discover.rs:458` | ObjectKey::of | maps::ObjectKey::of | SERVED |
| `crates/discover/src/discover.rs:486` | ObjectKey::of | maps::ObjectKey::of | SERVED |
| `crates/discover/src/discover.rs:1423` | index comparisons | STAYS (callers; served) |
| `crates/discover/src/discover.rs:1426` | MapIndex::new | maps::MapIndex::new | SERVED |
| `crates/discover/src/discover.rs:1914` | ObjectKey::of | maps::ObjectKey::of | SERVED |
| `crates/discover/src/discover.rs:1924` | ObjectKey::of | maps::ObjectKey::of | SERVED |
| `crates/discover/src/maps.rs:7` | re-export of manifest maps | STAYS (re-export re-points) |
| `crates/manifest/src/identity.rs:449` | probe budget trait | PORTED (same names) |
| `crates/manifest/src/identity.rs:465` | maps-budget-types-def | maps_read::* (same item) | PORTED |
| `crates/manifest/src/identity.rs:599` | read_self_maps_key_for | maps::read_self_maps_key_for | SERVED |
| `crates/manifest/src/identity.rs:625` | read_self_maps_key_for | maps::read_self_maps_key_for | PORTED |
| `crates/manifest/src/identity.rs:627` | read_self_maps_key_for_reader | maps::read_self_maps_key_for_reader (part of the port) | PORTED |
| `crates/manifest/src/identity.rs:635` | stop-at-match key read (4 KiB chunks, 1 MiB line cap) | PORTED (`maps_read`) |
| `crates/manifest/src/identity.rs:665` | parse_probed_maps_line | maps::parse_probed_maps_line (part of the port) | PORTED |
| `crates/manifest/src/identity.rs:673` | parse_probed_maps_line | maps::parse_probed_maps_line (part of the port) | PORTED |
| `crates/manifest/src/identity.rs:803` | lenient probe line parse + addr containment | PORTED (stays private; in-module differential) |
| `crates/manifest/src/maps.rs:11` | maps-types-def | maps::* (same item) | PORTED |
| `crates/manifest/src/maps.rs:55` | maps-types-def | maps::* (same item) | PORTED |
| `crates/manifest/src/maps.rs:70` | maps-types-def | maps::* (same item) | PORTED |
| `crates/manifest/src/maps.rs:82` | parse_maps | maps::parse_maps | PORTED |
| `crates/manifest/src/maps.rs:95` | executable_file_keys | maps::executable_keys (renamed, ObjectKey elements) | SHAPE |
| `crates/manifest/src/maps.rs:190` | maps-types-def | maps::* (same item) | PORTED |
| `crates/manifest/src/maps.rs:196` | maps-types-def | maps::* (same item) | PORTED |
| `crates/manifest/src/maps.rs:210` | maps-types-def | maps::* (same item) | PORTED |
| `crates/manifest/src/maps.rs:241` | maps-types-def | maps::* (same item) | PORTED |
| `crates/manifest/src/maps.rs:293` | mapped_path | maps::mapped_path | PORTED |
| `crates/manifest/src/maps.rs:324` | mapped_path | maps::mapped_path (part of the port) | PORTED |
| `crates/manifest/src/maps.rs:337` | maps-resolve | maps::resolve | PORTED |
| `crates/manifest/src/maps.rs:338` | MapIndex::new | maps::MapIndex::new (part of the port) | PORTED |
| `src/attach/image_query.rs:691` | maps parse | STAYS (callers; served) |
| `src/attach/image_query.rs:711` | parse_maps | maps::parse_maps | SERVED |
| `src/discovery/confirm_shards.rs:151` | ObjectKey::of | maps::ObjectKey::of | SERVED |
| `src/discovery/elf_needed.rs:136` | Device::from_kdev | maps::Device::from_kdev | SERVED |
| `src/discovery/engine.rs:3093` | index comparisons | STAYS (callers; served) |
| `src/discovery/engine.rs:3097` | MapIndex::new | maps::MapIndex::new | SERVED |
| `src/discovery/engine.rs:9435` | ObjectKey::of | maps::ObjectKey::of | SERVED |
| `src/discovery/engine.rs:9481` | ObjectKey::of | maps::ObjectKey::of | SERVED |
| `src/discovery/engine.rs:10168` | ObjectKey::of | maps::ObjectKey::of | SERVED |
| `src/discovery/engine.rs:10240` | ObjectKey::of | maps::ObjectKey::of | SERVED |
| `src/discovery/engine.rs:10417` | maps open closures | STAYS (openers; paths via `ProcRoot`) |
| `src/discovery/engine.rs:10475` | cold/live/sweep snapshots | STAYS (callers; re-point) |
| `src/discovery/engine.rs:14867` | ObjectKey::of | maps::ObjectKey::of | SERVED |
| `src/discovery/engine.rs:14889` | ObjectKey::of | maps::ObjectKey::of | SERVED |
| `src/discovery/engine.rs:15746` | ObjectKey::of | maps::ObjectKey::of | SERVED |
| `src/discovery/engine.rs:15921` | ObjectKey::of | maps::ObjectKey::of | SERVED |
| `src/discovery/engine.rs:19503` | read_maps_or_refuse | maps_read::read_maps_or_refuse | SERVED |
| `src/discovery/engine.rs:25270` | ObjectKey::of | maps::ObjectKey::of | SERVED |
| `src/discovery/engine.rs:29129` | ObjectKey::of | maps::ObjectKey::of | SERVED |
| `src/discovery/engine.rs:29846` | ObjectKey::of | maps::ObjectKey::of | SERVED |
| `src/discovery/engine.rs:30804` | ObjectKey::of | maps::ObjectKey::of | SERVED |
| `src/discovery/engine.rs:38175` | maps open closures | STAYS (openers; paths via `ProcRoot`) |
| `src/discovery/engine.rs:38178` | read_maps_or_refuse_with_buffers | maps_read::read_maps_or_refuse_with_buffers | SERVED |
| `src/discovery/identity.rs:325` | test-injection wrapper | STAYS (test seam) |
| `src/discovery/identity.rs:1781` | raw `/proc/self/maps` reads for probes | STAYS (probe policy → identity lane) |
| `src/discovery/identity.rs:13584` | ObjectKey::of | maps::ObjectKey::of | SERVED |
| `src/discovery/identity.rs:13601` | ObjectKey::of | maps::ObjectKey::of | SERVED |
| `src/discovery/identity.rs:13768` | read_maps_or_refuse | maps_read::read_maps_or_refuse | SERVED |
| `src/discovery/kernel_identity.rs:804` | ObjectKey::of | maps::ObjectKey::of | SERVED |
| `src/discovery/kernel_identity.rs:823` | ObjectKey::of | maps::ObjectKey::of | SERVED |
| `src/discovery/kernel_identity.rs:1245` | ObjectKey::of | maps::ObjectKey::of | SERVED |
| `src/discovery/scan.rs:74` | bounds + ceiling texts | PORTED (same names/texts) |
| `src/discovery/scan.rs:75` | maps-consts-def | maps_read::* (same const) | PORTED |
| `src/discovery/scan.rs:233` | maps-consts-def | maps_read::* (same const) | PORTED |
| `src/discovery/scan.rs:235` | maps-consts-def | maps_read::* (same const) | PORTED |
| `src/discovery/scan.rs:6285` | 1-byte emptiness probe, `NotFound`→true | STAYS (exit-proof verdict) |
| `src/discovery/scan.rs:6468` | ObjectKey::of | maps::ObjectKey::of | SERVED |
| `src/discovery/scan.rs:8443` | maps-budget-types-def | maps_read::* (same item) | PORTED |
| `src/discovery/scan.rs:8486` | trimmed bytes + reasons | PORTED (now public; `MapsStop`) |
| `src/discovery/scan.rs:8495` | read_maps_bytes_with_buffers | maps_read::read_maps_with_limits core (private) (part of the port) | PORTED |
| `src/discovery/scan.rs:8507` | chunked read + ceiling/entry/io/deadline trim rules | PORTED (same core, kept private) |
| `src/discovery/scan.rs:8605` | refuse-whole live snapshot | PORTED (same names; `MapsReadError`) |
| `src/discovery/scan.rs:8611` | read_maps_or_refuse_with_buffers | maps_read::read_maps_or_refuse_with_buffers (part of the port) | PORTED |
| `src/discovery/scan.rs:8616` | read_maps_or_refuse_with_buffers | maps_read::read_maps_or_refuse_with_buffers | PORTED |
| `src/discovery/scan.rs:8622` | read_maps_checked | maps_read::read_maps_checked (part of the port) | PORTED |
| `src/discovery/scan.rs:8623` | parse_maps | maps::parse_maps (part of the port) | PORTED |
| `src/discovery/scan.rs:8630` | limits/buffers/budget trait | PORTED (same names; + `UnboundedMapsBudget`) |
| `src/discovery/scan.rs:8649` | read_maps_checked | maps_read::read_maps_checked | PORTED |
| `src/discovery/scan.rs:8663` | read_maps_bytes_with_buffers | maps_read::read_maps_with_limits core (private) (part of the port) | PORTED |
| `src/discovery/scan.rs:8683` | maps-budget-types-def | maps_read::* (same item) | PORTED |
| `src/discovery/scan.rs:8862` | lookup | STAYS (caller; served) |
| `src/discovery/scan.rs:9725` | trimmed read + refuse/empty/trailing-newline rules | STAYS (scan-path policy wrapper) |
| `src/discovery/scan.rs:9730` | read_maps_with_limits | maps_read::read_maps_with_limits | SERVED |
| `src/discovery/scan.rs:9759` | parse_maps | maps::parse_maps | SERVED |
| `src/discovery/scan.rs:10160` | ObjectKey::of | maps::ObjectKey::of | SERVED |
| `src/discovery/sweep_attribution.rs:1149` | ObjectKey::of | maps::ObjectKey::of | SERVED |
| `src/discovery/sweep_attribution.rs:1161` | ObjectKey::of | maps::ObjectKey::of | SERVED |
| `src/discovery/sweep_attribution.rs:1176` | mapped_path | maps::mapped_path | SERVED |
| `src/discovery/sweep_attribution.rs:2388` | read_maps_or_refuse | maps_read::read_maps_or_refuse | SERVED |
| `src/discovery/sweep_attribution.rs:2565` | member-maps delegation | STAYS (opener) |
| `src/discovery/sweep_shards.rs:217` | read_maps_checked | maps_read::read_maps_checked | SERVED |
| `src/discovery/sweep_shards.rs:218` | sharded parse sites | STAYS (callers; served) |
| `src/discovery/sweep_shards.rs:363` | read_maps_checked | maps_read::read_maps_checked | SERVED |
| `src/discovery/sweep_shards.rs:376` | parse_maps | maps::parse_maps | SERVED |
| `src/discovery/sweep_shards.rs:481` | read_maps_checked | maps_read::read_maps_checked | SERVED |
| `src/discovery/sweep_shards.rs:504` | parse_maps | maps::parse_maps | SERVED |
| `src/doctor.rs:1470` | own/target maps reads | STAYS (diagnostics; served) |
| `src/doctor.rs:1480` | maps reads + parse + index | STAYS (callers; served) |
| `src/doctor.rs:1519` | parse_maps | maps::parse_maps | SERVED |
| `src/doctor.rs:1546` | own/target maps reads | STAYS (diagnostics; served) |
| `src/doctor.rs:1550` | parse_maps | maps::parse_maps | SERVED |
| `src/doctor.rs:1551` | MapIndex::new | maps::MapIndex::new | SERVED |
| `src/doctor.rs:1667` | maps open probe | STAYS (diagnostic probe) |
| `src/inspect_system.rs:889` | ObjectKey::of | maps::ObjectKey::of | SERVED |
| `src/inspect_system.rs:2610` | ObjectKey::of | maps::ObjectKey::of | SERVED |
| `src/inspect_system/inventory_cgroup.rs:1124` | sweep opener | STAYS (closure) |
| `src/inventory/mod.rs:11568` | Device::from_kdev | maps::Device::from_kdev | SERVED |
| `src/inventory/present.rs:4341` | Device::from_kdev | maps::Device::from_kdev | SERVED |
| `src/inventory/present.rs:5879` | Device::from_kdev | maps::Device::from_kdev | SERVED |
| `src/process_access.rs:151` | 1-byte content probe | STAYS (detection policy) |
| `src/uretprobe_hazard.rs:961` | maps parse | STAYS (caller; served) |
## 5. `mountinfo` lookups, overlay and table reads

| Site | Reads/parses | Disposition |
|------|--------------|-------------|

| `crates/manifest/src/identity.rs:163` | fdinfo mnt_id text (strict) | PORTED (`fdinfo::fdinfo_mnt_id_text`) |
| `crates/manifest/src/identity.rs:179` | mount-resolved key + classifier | OUT → identity lane |
| `src/attach/image_bank_proof.rs:336` | BPF-map accounting read | STAYS (BPF-map policy) |
| `src/attach/member_stop/watchdog.rs:292` | hidepid super-opt scan for the cap shed | STAYS (caller + cap-shed policy parse) |
| `src/attach/member_stop/watchdog.rs:366` | hidepid super-opt scan for the cap shed | STAYS (caller + cap-shed policy parse) |
| `src/attach/prearm_witness.rs:680` | upper_rooted_candidate_from_mountinfo | mountinfo::upper_rooted_candidate_from_mountinfo | SERVED |
| `src/attach/prearm_witness.rs:691` | lower_rooted_candidates_from_mountinfo | mountinfo::lower_rooted_candidates_from_mountinfo | SERVED |
| `src/attach/prearm_witness.rs:904` | cached open + `read_mountinfo` | STAYS (caller; served) |
| `src/attach/prearm_witness.rs:906` | read_mountinfo | mountinfo::read_mountinfo | SERVED |
| `src/discovery/d4_*` mountinfo | fixtures | TEST (blanket) |
| `src/discovery/identity.rs:10270` | `File::open(/proc/self/mountinfo)` + `read_mountinfo` | STAYS (callers; served) |
| `src/discovery/identity.rs:10272` | read_mountinfo | mountinfo::read_mountinfo | SERVED |
| `src/discovery/identity.rs:10375` | `File::open(/proc/self/mountinfo)` + `read_mountinfo` | STAYS (callers; served) |
| `src/discovery/identity.rs:10377` | read_mountinfo | mountinfo::read_mountinfo | SERVED |
| `src/discovery/identity.rs:10736` | pin's mountinfo open + read | STAYS (caller; served) |
| `src/discovery/identity.rs:10738` | read_mountinfo | mountinfo::read_mountinfo | SERVED |
| `src/discovery/identity.rs:11256` | `File::open(/proc/self/mountinfo)` + `read_mountinfo` | STAYS (callers; served) |
| `src/discovery/identity.rs:11258` | read_mountinfo | mountinfo::read_mountinfo | SERVED |
| `src/discovery/identity.rs:11814` | `File::open(/proc/self/mountinfo)` + `read_mountinfo` | STAYS (callers; served) |
| `src/discovery/identity.rs:1269` | mount_super_options_for_tmpfs_device | mountinfo::mount_super_options_for_tmpfs_device | PORTED |
| `src/discovery/identity.rs:1276` | tmpfs_row_super_options_for_device | mountinfo::mount_super_options_for_tmpfs_device (consolidated) (part of the port) | PORTED |
| `src/discovery/identity.rs:1283` | tmpfs_row_super_options_for_device | mountinfo::mount_super_options_for_tmpfs_device (consolidated) | PORTED |
| `src/discovery/identity.rs:1301` | super-options by mount id | PORTED (F1 preserved) |
| `src/discovery/identity.rs:1326` | fdinfo mnt_id + super-options proof | STAYS (proof policy) |
| `src/discovery/identity.rs:1361` | mount_super_options | mountinfo::mount_super_options | SERVED |
| `src/discovery/identity.rs:1388` | mount_super_options_for_tmpfs_device | mountinfo::mount_super_options_for_tmpfs_device | SERVED |
| `src/discovery/identity.rs:14028` | lower_candidates_from_mountinfo | mountinfo::lower_candidates_from_mountinfo | SERVED |
| `src/discovery/identity.rs:334` | read_mountinfo | mountinfo::read_mountinfo | SERVED |
| `src/discovery/identity.rs:336` | read_mountinfo | mountinfo::read_mountinfo | SERVED |
| `src/discovery/identity.rs:9930` | `File::open(/proc/self/mountinfo)` + `read_mountinfo` | STAYS (callers; served) |
| `src/discovery/identity.rs:9932` | read_mountinfo | mountinfo::read_mountinfo | SERVED |
| `src/discovery/scan.rs:1026` | MountinfoStep-variant | mountinfo::MountinfoStep (inside STAYS read_mountinfo_pass) | STAYS |
| `src/discovery/scan.rs:1042` | scan_mountinfo_segment | segment call inside STAYS read_mountinfo_pass | STAYS |
| `src/discovery/scan.rs:1046` | drain_mountinfo_segment | segment call inside STAYS read_mountinfo_pass | STAYS |
| `src/discovery/scan.rs:105` | mountinfo-consts-def | mountinfo::* (same const) | PORTED |
| `src/discovery/scan.rs:111` | mountinfo-consts-def | mountinfo::* (same const) | PORTED |
| `src/discovery/scan.rs:1662` | ns/root sameness gates | OUT → identity lane (numbering) |
| `src/discovery/scan.rs:1694` | ns/root sameness gates | OUT → identity lane (numbering) |
| `src/discovery/scan.rs:237` | mountinfo-consts-def | mountinfo::* (same const) | PORTED |
| `src/discovery/scan.rs:239` | mountinfo-consts-def | mountinfo::* (same const) | PORTED |
| `src/discovery/scan.rs:30709` | — | TEST (verified inside `mod tests`) |
| `src/discovery/scan.rs:481` | Mountinfo-types-def | local UTF-8 helper type (stays) | STAYS |
| `src/discovery/scan.rs:523` | one-shot + resumable table reads | PORTED (`mountinfo`; `MountTableBudget`; `MountReadError`) |
| `src/discovery/scan.rs:527` | read_mountinfo_with | mountinfo::read_mountinfo_with (part of the port) | PORTED |
| `src/discovery/scan.rs:535` | read_mountinfo_with | mountinfo::read_mountinfo_with | PORTED |
| `src/discovery/scan.rs:541` | MountinfoProgress-use | mountinfo::MountinfoProgress (part of the port) | PORTED |
| `src/discovery/scan.rs:542` | read_mountinfo_pass | driver call consolidated into ported mountinfo::read_mountinfo_with | PORTED |
| `src/discovery/scan.rs:550` | MountinfoStep-variant | mountinfo::MountinfoStep (part of the port) | PORTED |
| `src/discovery/scan.rs:552` | MountinfoStep-variant | mountinfo::MountinfoStep (part of the port) | PORTED |
| `src/discovery/scan.rs:554` | MountinfoStep-variant | mountinfo::MountinfoStep (part of the port) | PORTED |
| `src/discovery/scan.rs:562` | read_mountinfo_resumable | mountinfo::read_mountinfo_resumable | PORTED |
| `src/discovery/scan.rs:567` | read_mountinfo_resumable_with | mountinfo::read_mountinfo_resumable_with (part of the port) | PORTED |
| `src/discovery/scan.rs:576` | read_mountinfo_resumable_with | mountinfo::read_mountinfo_resumable_with | PORTED |
| `src/discovery/scan.rs:583` | read_mountinfo_pass | driver call consolidated into ported mountinfo::read_mountinfo_resumable_with | PORTED |
| `src/discovery/scan.rs:597` | progress/step/validator/park rule | PORTED (same visibility; D4) |
| `src/discovery/scan.rs:640` | Mountinfo-types-def | mountinfo::* (same item) | PORTED |
| `src/discovery/scan.rs:657` | Mountinfo-types-def | pass-bound selector (stays) | STAYS |
| `src/discovery/scan.rs:673` | mountinfo_stop_parks | product budget-stop classifier (ruling N4) | STAYS |
| `src/discovery/scan.rs:689` | scan_mountinfo_segment | mountinfo::read_mountinfo_resumable_with (consolidated) | PORTED |
| `src/discovery/scan.rs:7191` | 4-sequence string unescape | PORTED (`unescape_field`, public) |
| `src/discovery/scan.rs:7207` | covering-row + layer stack parse | PORTED (stay private) |
| `src/discovery/scan.rs:7222` | unescape_mountinfo_field | mountinfo::unescape_field (part of the port) | PORTED |
| `src/discovery/scan.rs:7277` | layer path resolution | PORTED (same names) |
| `src/discovery/scan.rs:7281` | lower_rooted_candidates_from_mountinfo | mountinfo::lower_rooted_candidates_from_mountinfo (part of the port) | PORTED |
| `src/discovery/scan.rs:7292` | lower_rooted_candidates_from_mountinfo | mountinfo::lower_rooted_candidates_from_mountinfo | PORTED |
| `src/discovery/scan.rs:7296` | overlay_row_for | mountinfo::upper/lower_rooted_candidate_from_mountinfo (consolidated) (part of the port) | PORTED |
| `src/discovery/scan.rs:7299` | overlay_lowerdirs | mountinfo::lower_rooted_candidates_from_mountinfo (consolidated) (part of the port) | PORTED |
| `src/discovery/scan.rs:7321` | overlay_upperdir | mountinfo::upper_rooted_candidate_from_mountinfo (consolidated) | PORTED |
| `src/discovery/scan.rs:7326` | unescape_mountinfo_field | mountinfo::unescape_field (part of the port) | PORTED |
| `src/discovery/scan.rs:7333` | overlay_lowerdirs | mountinfo::lower_rooted_candidates_from_mountinfo (consolidated) | PORTED |
| `src/discovery/scan.rs:7359` | unescape_mountinfo_field | mountinfo::unescape_field (part of the port) | PORTED |
| `src/discovery/scan.rs:7365` | unescape_mountinfo_field | mountinfo::unescape_field (part of the port) | PORTED |
| `src/discovery/scan.rs:7395` | upper_rooted_candidate_from_mountinfo | mountinfo::upper_rooted_candidate_from_mountinfo | PORTED |
| `src/discovery/scan.rs:7399` | overlay_row_for | mountinfo::upper/lower_rooted_candidate_from_mountinfo (consolidated) (part of the port) | PORTED |
| `src/discovery/scan.rs:7400` | overlay_upperdir | mountinfo::upper_rooted_candidate_from_mountinfo (consolidated) (part of the port) | PORTED |
| `src/discovery/scan.rs:76` | bounds, strides, ceiling texts | PORTED (same) |
| `src/discovery/scan.rs:77` | mountinfo-consts-def | mountinfo::* (same const) | PORTED |
| `src/discovery/scan.rs:792` | drain_mountinfo_segment | mountinfo::read_mountinfo_resumable_with (consolidated) | PORTED |
| `src/discovery/scan.rs:894` | MountinfoStep-variant | mountinfo::MountinfoStep (part of the port) | PORTED |
| `src/discovery/scan.rs:899` | stride-charged pass core | PORTED (kept private) |
| `src/discovery/scan.rs:927` | mountinfo_stop_parks | product budget-stop classifier (ruling N4) (inside STAYS read_mountinfo_pass) | STAYS |
| `src/discovery/scan.rs:928` | MountinfoStep-variant | mountinfo::MountinfoStep (inside STAYS read_mountinfo_pass) | STAYS |
| `src/discovery/scan.rs:941` | scan_mountinfo_segment | segment call inside STAYS read_mountinfo_pass | STAYS |
| `src/discovery/scan.rs:9418` | lower_candidates_from_mountinfo | mountinfo::lower_candidates_from_mountinfo | SERVED |
| `src/discovery/scan.rs:945` | drain_mountinfo_segment | segment call inside STAYS read_mountinfo_pass | STAYS |
| `src/fanotify.rs:1053` | own-mountinfo path const | STAYS (path const; the read switches separately) |
| `src/fanotify.rs:1634` | fdinfo mnt_id (trim) + snapshot join + fstat fallback | STAYS (join policy; D2) |
| `src/fanotify.rs:2221` | own-mountinfo path const | STAYS (path const; the read switches separately) |
| `src/fanotify.rs:625` | mark-locator policy (pseudo skip, overmount index) | STAYS (mark policy) |
| `src/fanotify.rs:646` | unescape_mountinfo | mountinfo::unescape_octal (renamed) | SHAPE |
| `src/fanotify.rs:668` | parse_mount_identity | mountinfo::mount_identity_pair (renamed, MountIdDev) | SHAPE |
| `src/fanotify.rs:680` | `(mount id, major:minor)` pair | PORTED (`mount_identity_pair`, public) |
| `src/fanotify.rs:690` | generic octal byte-exact unescape | PORTED (`unescape_octal`, public; F2) |
| `src/process.rs:1620` | read_mountinfo | mountinfo::read_mountinfo | PORTED |
| `src/process.rs:559` | MountinfoProgress-use | mountinfo::MountinfoProgress | SERVED |
| `src/process.rs:588` | MountinfoProgress-use | mountinfo::MountinfoProgress | SERVED |
| `src/process.rs:604` | parked-slot + generation + cache policy | STAYS (tier-O policy) |
| `src/process.rs:635` | MountinfoProgress-use | mountinfo::MountinfoProgress | SERVED |
| `src/process.rs:638` | read_mountinfo_resumable | mountinfo::read_mountinfo_resumable | SERVED |
| `src/process.rs:639` | MountinfoStep-variant | mountinfo::MountinfoStep | SERVED |
| `src/process.rs:651` | MountinfoStep-variant | mountinfo::MountinfoStep | SERVED |
| `src/process.rs:654` | MountinfoProgress-use | mountinfo::MountinfoProgress | SERVED |
| `src/process.rs:662` | MountinfoStep-variant | mountinfo::MountinfoStep | SERVED |
| `src/process.rs:684` | parked-slot + generation + cache policy | STAYS (tier-O policy) |
| `src/process.rs:692` | read_mountinfo | mountinfo::read_mountinfo | SERVED |
| `src/process.rs:806` | read_mountinfo | callback parameter; callers pass crate-backed closures | STAYS |
| `src/process.rs:811` | read_mountinfo | mountinfo::read_mountinfo | SERVED |
## 6. Metered primitives

| Site | Reads/parses | Disposition |
|------|--------------|-------------|

| `src/discovery/caller_registry.rs:891` | `read_dir` + parse + retain + sort | STAYS (mint policy) |
| `src/discovery/caller_registry.rs:938` | `read_dir` + parse + retain + sort | STAYS (mint policy) |
| `src/discovery/identity.rs:1330` | `fstatfs`/`fstat`/`find_line` via `admit` | STAYS (callers; re-point) |
| `src/discovery/identity.rs:1378` | metered-fstat | metered::fstat | SERVED |
| `src/discovery/identity.rs:1410` | find_line | metered::find_line | SERVED |
| `src/discovery/pause.rs:3375` | `read_dir` + stat reads | STAYS (policy loops) |
| `src/discovery/pause.rs:3413` | `read_dir` + stat reads | STAYS (policy loops) |
| `src/discovery/scan.rs:7672` | metered-fstat | metered::fstat | SERVED |
| `src/discovery/scan.rs:7752` | LinkRead-variant | metered::LinkRead | SERVED |
| `src/discovery/scan.rs:7753` | LinkRead-variant | metered::LinkRead | SERVED |
| `src/discovery/scan.rs:8934` | pread_once | metered::pread_once | SERVED |
| `src/discovery/scan.rs:9038` | metered `readlink_once` of `/proc/{pid}/exe` | STAYS (caller) |
| `src/discovery/sweep_attribution.rs:2115` | `read_dir` + tid parse | STAYS (attribution policy) |
| `src/fanotify.rs:1540` | MeteredFile-open | metered::MeteredFile::open/directory | SERVED |
| `src/process.rs:1084` | metered ns stat | STAYS (identity consumer) |
| `src/process.rs:1090` | Unproven-routing | error::ProcError::entry_absent/denied | SERVED |
| `src/process.rs:1092` | Unproven-routing | error::ProcError::entry_absent/denied | SERVED |
| `src/process.rs:1349` | metered_start_time | metered::metered_start_time | PORTED |
| `src/process.rs:1357` | `read_record` for the start-time proof | PORTED (`metered::metered_start_time`) |
| `src/process.rs:1360` | Unproven-ctor | metered::Unproven::new/invalid (part of the port) | PORTED |
| `src/process.rs:1378` | metered_start_time | metered::metered_start_time | SERVED |
| `src/process.rs:1381` | pid_absent | metered::pid_absent | SERVED |
| `src/process.rs:2067` | poll_ready_once | metered::poll_ready_once | SERVED |
| `src/process/metered_io.rs:144` | metered-native | errno core inlined per primitive; recording via metered::syscall_test::issue | SHAPE |
| `src/process/metered_io.rs:147` | NativeOp-variant | inside SHAPE native() (dissolved into per-primitive handling) | SHAPE |
| `src/process/metered_io.rs:162` | c_path-def | metered::c_path (private) | PORTED |
| `src/process/metered_io.rs:163` | Unproven-ctor | metered::Unproven::new/invalid (part of the port) | PORTED |
| `src/process/metered_io.rs:188` | NativeOp-variant | metered::NativeOp (part of the port) | PORTED |
| `src/process/metered_io.rs:209` | NativeOp-variant | metered::NativeOp (part of the port) | PORTED |
| `src/process/metered_io.rs:229` | NativeOp-variant | metered::NativeOp (part of the port) | PORTED |
| `src/process/metered_io.rs:246` | NativeOp-variant | metered::NativeOp (part of the port) | PORTED |
| `src/process/metered_io.rs:259` | NativeOp-variant | metered::NativeOp (part of the port) | PORTED |
| `src/process/metered_io.rs:264` | MAX_ROW_BYTES-def | metered::MAX_ROW_BYTES | PORTED |
| `src/process/metered_io.rs:274` | find_line | metered::find_line | PORTED |
| `src/process/metered_io.rs:279` | MeteredFile-open | metered::MeteredFile::open/directory (part of the port) | PORTED |
| `src/process/metered_io.rs:303` | Unproven-ctor | metered::Unproven::new/invalid (part of the port) | PORTED |
| `src/process/metered_io.rs:310` | Unproven-ctor | metered::Unproven::new/invalid (part of the port) | PORTED |
| `src/process/metered_io.rs:326` | Unproven-ctor | metered::Unproven::new/invalid (part of the port) | PORTED |
| `src/process/metered_io.rs:336` | read_record | metered::read_record | PORTED |
| `src/process/metered_io.rs:341` | MeteredFile-open | metered::MeteredFile::open/directory (part of the port) | PORTED |
| `src/process/metered_io.rs:356` | Unproven-ctor | metered::Unproven::new/invalid (part of the port) | PORTED |
| `src/process/metered_io.rs:374` | readlink_once | metered::readlink_once | PORTED |
| `src/process/metered_io.rs:376` | LinkRead-variant | metered::LinkRead (part of the port) | PORTED |
| `src/process/metered_io.rs:385` | NativeOp-variant | metered::NativeOp (part of the port) | PORTED |
| `src/process/metered_io.rs:389` | LinkRead-variant | metered::LinkRead (part of the port) | PORTED |
| `src/process/metered_io.rs:393` | LinkRead-variant | metered::LinkRead (part of the port) | PORTED |
| `src/process/metered_io.rs:396` | LinkRead-variant | metered::LinkRead (part of the port) | PORTED |
| `src/process/metered_io.rs:402` | poll_ready_once | metered::poll_ready_once | PORTED |
| `src/process/metered_io.rs:416` | NativeOp-variant | metered::NativeOp (part of the port) | PORTED |
| `src/process/metered_io.rs:429` | metered-fstat | metered::fstat | PORTED |
| `src/process/metered_io.rs:435` | `#[cfg(test)]` provider-metadata hooks | TEST (app-test instrumentation lines; `syscall_test` covers the calls) |
| `src/process/metered_io.rs:438` | NativeOp-variant | metered::NativeOp (part of the port) | PORTED |
| `src/process/metered_io.rs:450` | pread_once | metered::pread_once | PORTED |
| `src/process/metered_io.rs:457` | Unproven-ctor | metered::Unproven::new/invalid (part of the port) | PORTED |
| `src/process/metered_io.rs:467` | NativeOp-variant | metered::NativeOp (part of the port) | PORTED |
| `src/process/metered_io.rs:474` | fstatfs | metered::fstatfs | PORTED |
| `src/process/metered_io.rs:480` | `#[cfg(test)]` provider-metadata hooks | TEST (app-test instrumentation lines; `syscall_test` covers the calls) |
| `src/process/metered_io.rs:483` | NativeOp-variant | metered::NativeOp (part of the port) | PORTED |
| `src/process/metered_io.rs:494` | stat_path | metered::stat_path | PORTED |
| `src/process/metered_io.rs:505` | NativeOp-variant | metered::NativeOp (part of the port) | PORTED |
| `src/process/metered_io.rs:529` | Statx-def | metered::Statx | PORTED |
| `src/process/metered_io.rs:555` | statx_path | metered::statx_path | PORTED |
| `src/process/metered_io.rs:568` | NativeOp-variant | metered::NativeOp (part of the port) | PORTED |
| `src/process/metered_io.rs:587` | dirent_names | metered::dirent_names | PORTED |
| `src/process/metered_io.rs:613` | pid_absent | metered::pid_absent | PORTED |
| `src/process/metered_io.rs:618` | Unproven-ctor | metered::Unproven::new/invalid (part of the port) | PORTED |
| `src/process/metered_io.rs:624` | NativeOp-variant | metered::NativeOp (part of the port) | PORTED |
| `src/process/view_filesystem.rs:230` | `read_record`, `MeteredFile::directory`+`getdents`+`dirent_names` | STAYS (callers) |
| `src/process/view_filesystem.rs:239` | task censuses (metered/getdents vs `read_dir`, 128 cap) | STAYS (census policy) |
| `src/process/view_filesystem.rs:241` | MeteredFile-open | metered::MeteredFile::open/directory | SERVED |
| `src/process/view_filesystem.rs:270` | dirent_names | metered::dirent_names | SERVED |
| `src/process/view_filesystem.rs:300` | `read_record` of `/proc/{pid}/stat` | STAYS (caller) |
| `src/process/view_filesystem.rs:379` | stat_path | metered::stat_path | SERVED |
| `src/process/view_filesystem.rs:393` | statx_path | metered::statx_path | SERVED |
## 7. `cgroup` file, namespace links, `fdinfo` pid

| Site | Reads/parses | Disposition |
|------|--------------|-------------|

| `crates/manifest/src/identity.rs:170` | fdinfo-mntid-strict | fdinfo::fdinfo_mnt_id_text | PORTED |
| `crates/manifest/src/identity.rs:188` | fd_mount_id | read fdinfo + fdinfo::fdinfo_mnt_id_text | SHAPE |
| `src/app_hint.rs:574` | first `0::` line, verbatim | PORTED (`cgroup_v2_path`) |
| `src/app_hint.rs:762` | `take(65536)` bounded text | PORTED (`cgroup::read_cgroup_text`) |
| `src/app_hint.rs:862` | read_cgroup_text | cgroup::read_cgroup_text | SERVED |
| `src/attach/detailed_identity.rs:2554` | `metadata(/proc/…/ns/mnt)` dev/ino | STAYS (identity numbering) |
| `src/attach/member_stop.rs:68` | run-cgroup membership proof | OUT → cgroup lane |
| `src/attach/member_stop.rs:70` | parse_cgroup_v2_relative | cgroup::cgroup_v2_relative (renamed) | SHAPE |
| `src/attach/pid_continuity.rs:878` | `read_link` compare of `ns/time` links + `timens_offsets` reads | STAYS (clock-comparability policy) |
| `src/attach/pid_continuity.rs:921` | `read_link` compare of `ns/time` links + `timens_offsets` reads | STAYS (clock-comparability policy) |
| `src/attach/prearm_witness.rs:1569` | `ftrace_enabled` knob read | STAYS (tracer-knob verdict read) |
| `src/caller_metadata.rs:688` | cgroup-0sep | synthetic input to product membership parser (stays) | STAYS |
| `src/caller_metadata.rs:777` | cgroup-0sep | synthetic input to product unit parser (stays) | STAYS |
| `src/discovery/caller_registry.rs:501` | unbounded text | PORTED (bounded shape, D3) |
| `src/discovery/caller_registry.rs:758` | read_cgroup_text | cgroup::read_cgroup_text | SERVED |
| `src/discovery/identity.rs:10071` | fd_mount_id | read fdinfo + fdinfo::fdinfo_mnt_id_text | SHAPE |
| `src/discovery/identity.rs:1351` | fdinfo-mntid-strict | fdinfo::fdinfo_mnt_id_text | PORTED |
| `src/discovery/inventory_workload.rs:472` | first-token (split) shape | SHAPE (D6: trim canonical, kernel-equivalent) |
| `src/discovery/inventory_workload.rs:586` | identical trim shape | PORTED (same; test-supporting context) |
| `src/discovery/loader.rs:223` | `read_link` compare of `ns/time` links + `timens_offsets` reads | STAYS (clock-comparability policy) |
| `src/discovery/scan.rs:1665` | `metadata(/proc/…/ns/mnt)` dev/ino | STAYS (identity numbering) |
| `src/doctor.rs:1694` | controllers metadata + `0::/` starts-with | STAYS (diagnostics; distinct `0::/` question) |
| `src/doctor.rs:1697` | cgroup-0sep | distinct 0::/ membership predicate (stays) | STAYS |
| `src/doctor.rs:1719` | controllers metadata + `0::/` starts-with | STAYS (diagnostics; distinct `0::/` question) |
| `src/doctor.rs:244` | controllers metadata + `0::/` starts-with | STAYS (diagnostics; distinct `0::/` question) |
| `src/doctor.rs:590` | BTF path const | STAYS (doctor verdict read) |
| `src/doctor.rs:610` | lockdown path const | STAYS (doctor verdict read) |
| `src/fanotify.rs:1637` | fdinfo-mntid-trim | fdinfo::fdinfo_mnt_id_text (strict; agrees on kernel text, delta D2) | SHAPE |
| `src/fanotify.rs:202` | `read_link` of `/proc/self/ns/mnt` + `/proc/1/ns/mnt`, text compare | STAYS (mark-scope policy; no parse; link reads via metered at switch) |
| `src/fanotify.rs:2234` | fdinfo `Pid:` trim + `u32` (`-1` refuses) | PORTED (`fdinfo_pid`) |
| `src/pidns.rs:236` | pidns classification + `/proc` census | STAYS (numbering policy → identity lane) |
| `src/pidns.rs:240` | pidns classification + `/proc` census | STAYS (numbering policy → identity lane) |
| `src/pidns.rs:558` | pidns classification + `/proc` census | STAYS (numbering policy → identity lane) |
| `src/pidns.rs:67` | pidns classification + `/proc` census | STAYS (numbering policy → identity lane) |
| `src/pidns.rs:72` | parse_pid_ns_link | ns::parse_pid_ns_link | SERVED |
| `src/pidns.rs:83` | `pid:[ino]` strict parse | PORTED (via `ns::parse_pid_ns_link`) |
| `src/pidns.rs:93` | pidns classification + `/proc` census | STAYS (numbering policy → identity lane) |
| `src/process.rs:408` | `metadata(/proc/…/ns/mnt)` dev/ino | STAYS (identity numbering) |
| `src/process/view_filesystem.rs:483` | fdinfo-mntid-trim | fdinfo::fdinfo_mnt_id_text (strict; agrees on kernel text, delta D2) | SHAPE |
| `src/process/view_filesystem.rs:625` | `metadata(/proc/…/ns/mnt)` dev/ino | STAYS (identity numbering) |
| `src/render.rs:6475` | live cgroup root for labels | STAYS (render root) |
| `src/render.rs:6534` | live cgroup root for labels | STAYS (render root) |
| `src/run.rs:11464` | `osrelease` kernel-fact read | STAYS (kernel facts; hostenv candidacy) |
| `src/run.rs:6852` | host cgroup root | STAYS (host root) |
| `src/run.rs:9931` | label cgroup root | STAYS (label root) |
| `src/scope.rs:128` | cgroup placement/base via the relative parse | OUT → cgroup lane (uses extraction) |
| `src/scope.rs:130` | parse_cgroup_v2_relative | cgroup::cgroup_v2_relative (renamed) | SHAPE |
| `src/scope.rs:238` | first `0::` line, one `/` stripped | PORTED (`cgroup_v2_relative`) |
| `src/scope.rs:240` | cgroup-0sep | cgroup::cgroup_v2_path | PORTED |
| `src/scope.rs:254` | parse_cgroup_v2_relative | cgroup::cgroup_v2_relative (renamed) | SHAPE |
| `src/scope.rs:265` | cgroup placement/base via the relative parse | OUT → cgroup lane (uses extraction) |
| `src/scope.rs:284` | scope membership parse | OUT → cgroup lane |
| `src/scope.rs:570` | boottime-line any-nonzero rule | STAYS (same policy) |
| `src/scope.rs:67` | production cgroup root | STAYS (production root) |
| `src/scope/inventory_cgroup.rs`, `src/process/cgroup_context.rs` | cgroupfs walks | OUT → cgroup lane |
| `src/uretprobe_hazard.rs:142` | link → `parse_user_ns_link` | STAYS (hazard policy; parse served) |
| `src/uretprobe_hazard.rs:144` | parse_user_ns_link | ns::parse_ns_link + kind == user check | SHAPE |
| `src/uretprobe_hazard.rs:619` | link → `parse_user_ns_link` | STAYS (hazard policy; parse served) |
| `src/userns.rs:107` | parse_user_ns_link | ns::parse_ns_link + kind == user check | SHAPE |
| `src/userns.rs:117` | userns classification | STAYS (same) |
| `src/userns.rs:96` | parse_user_ns_link | ns::parse_ns_link + kind == user check | SHAPE |
## 8. Exe links, fd census, fd paths, mem, map_files, root, sys, misc

| Site | Reads/parses | Disposition |
|------|--------------|-------------|

| `*_tests.rs`, `*_tests/*`, `*/tests/*`, `*/tests.rs`, `tests/*`, `*_test_support.rs`, `*test_subject.rs`, `d4_*_cells.rs` | fixtures, polls, oracles in whole-test files; inline `mod tests` spans exempt with counts reported | TEST (blanket; every test-hit file must match) |
| `crates/bpf-multi/src/lib.rs:568` | magic-link path for attach resolution | OUT → uprobe-multi lane |
| `crates/discover/src/discover.rs:345` | `/proc/.../mem` opens/paths | OUT (mem mechanism, stays per owner) |
| `crates/discover/src/isolation.rs:668` | held-dir listing for sandbox checks | STAYS (sandbox fs policy) |
| `crates/discover/src/main.rs:264` | `opendir`/`readdir`/`dirfd`/`closedir` census of `/proc/self/fd` | STAYS (discover-private descriptor hygiene; fd mechanism, not procfs text) |
| `crates/discover/src/main.rs:322` | self re-exec | STAYS (spawn mechanism, not a procfs read) |
| `crates/discover/src/main.rs:341` | `File::open("/proc/self/mem")` post-privilege-drop | OUT (mem mechanism, discover-private) |
| `crates/manifest/src/identity.rs:259` | same for manifest objects | OUT → heldfile lane |
| `src/app_hint.rs:725` | `comm` read for select interpreters | NOT PORTED (hint policy; stays) |
| `src/app_hint.rs:734` | argv capture | NOT PORTED (privacy: no argv reader by design) |
| `src/attach/counter_banks.rs:1116` | `/proc/self/fd` counts | OUT → hostenv lane (copies collapse there) |
| `src/attach/detailed_identity.rs:2500` | trace-proof exe identity + bounded link read | OUT → identity lane (mechanism via metered) |
| `src/attach/detailed_identity.rs:2510` | NUL-safe path build for the raw link read | OUT → identity lane (same) |
| `src/attach/detailed_identity.rs:2513` | trace-proof exe identity + bounded link read | OUT → identity lane (mechanism via metered) |
| `src/attach/identity_iter.rs:1417` | BTF path const | OUT (BTF object loading; ebpf lane) |
| `src/attach/identity_iter.rs:1909` | fixture dir + exclusive create | OUT (same; not /proc reads) |
| `src/attach/identity_iter.rs:1938` | probe-fixture dir canonicalization | OUT (probe fixture plumbing) |
| `src/attach/identity_iter.rs:1946` | fixture dir + exclusive create | OUT (same; not /proc reads) |
| `src/attach/identity_iter.rs:2799` | probe-child maps read | SHAPE (bounded crate read + parse) |
| `src/attach/image_bank_proof.rs:678` | `/proc/sys/kernel/osrelease` reads | STAYS (kernel-facts reads; hostenv candidacy) |
| `src/attach/instance.rs:1352` | map_files calibration path | STAYS (calibration path; identity via `map_file_identity`) |
| `src/attach/instance.rs:487` | `/proc/sys/kernel/osrelease` reads | STAYS (kernel-facts reads; hostenv candidacy) |
| `src/attach/instance.rs:503` | BTF/config probing inputs | STAYS (kernel-facts probing) |
| `src/attach/instance.rs:633` | `ftrace_enabled` reads | STAYS (same) |
| `src/attach/instance.rs:701` | `ftrace_enabled` reads | STAYS (same) |
| `src/attach/instance.rs:742` | `ftrace_enabled` reads | STAYS (same) |
| `src/attach/inventory/capture.rs:274` | `/proc/self/fd` counts | OUT → hostenv lane (copies collapse there) |
| `src/attach/member_stop/watchdog.rs:109` | self re-exec | STAYS (spawn mechanism, not a procfs read) |
| `src/attach/prearm_witness.rs:538` | `ftrace_enabled` reads | STAYS (same) |
| `src/attach/prearm_witness.rs:589` | `map_files` opens/stats | OUT → identity lane (bridge) |
| `src/capacity.rs:691` | `MemTotal` from meminfo | STAYS (capacity sizing policy) |
| `src/caps.rs:321` | own-status read for caps | SHAPE (read + `status::status_cap_eff`) |
| `src/discovery/caller_registry.rs:419` | exe link + metadata (+ maps domain) | OUT → identity lane (exe identity) |
| `src/discovery/caller_registry.rs:446` | exe link + metadata (+ maps domain) | OUT → identity lane (exe identity) |
| `src/discovery/elf_needed.rs:155` | exe link + target metadata + cache key | OUT → elf lane (loader facts) |
| `src/discovery/engine.rs:10665` | census over `/proc` | STAYS (same) |
| `src/discovery/engine.rs:10698` | census over `/proc` | STAYS (same) |
| `src/discovery/engine.rs:10711` | census over `/proc` | STAYS (same) |
| `src/discovery/engine.rs:28533` | fd paths (cgroup dir, deleted check, attach paths) | STAYS (owner policies; fd mechanism) |
| `src/discovery/engine.rs:31471` | exe-link `NotFound` verdict | STAYS (loader verdict) |
| `src/discovery/engine.rs:8325` | `read_dir("/proc")` census | STAYS (discovery census policy) |
| `src/discovery/engine.rs:8362` | fd paths (cgroup dir, deleted check, attach paths) | STAYS (owner policies; fd mechanism) |
| `src/discovery/identity.rs:1026` | fd paths (cgroup dir, deleted check, attach paths) | STAYS (owner policies; fd mechanism) |
| `src/discovery/identity.rs:10600` | locator spelling validation | STAYS (validation, not a read) |
| `src/discovery/identity.rs:11750` | `/proc/{pid}/root` paths/opens | STAYS (target-fs access per owner) |
| `src/discovery/identity.rs:1352` | `map_files` opens/stats | OUT → identity lane (bridge) |
| `src/discovery/identity.rs:13776` | `map_files` opens/stats | OUT → identity lane (bridge) |
| `src/discovery/identity.rs:1620` | `map_files` opens/stats | OUT → identity lane (bridge) |
| `src/discovery/identity.rs:1638` | map_files opens + metadata | OUT → identity lane (bridge) |
| `src/discovery/identity.rs:1639` | `map_files` opens/stats | OUT → identity lane (bridge) |
| `src/discovery/identity.rs:1776` | `map_files` opens/stats | OUT → identity lane (bridge) |
| `src/discovery/identity.rs:1792` | `map_files` opens/stats | OUT → identity lane (bridge) |
| `src/discovery/identity.rs:3837` | `"mountinfo"` source tag | NOT (tag, not a read) |
| `src/discovery/identity.rs:5184` | `"mountinfo"` source tag | NOT (tag, not a read) |
| `src/discovery/identity.rs:535` | `"mountinfo"` source tag | NOT (tag, not a read) |
| `src/discovery/inventory_workload.rs:424` | descriptor census for workload stats | STAYS (test-supporting; callers only in tests) |
| `src/discovery/inventory_workload.rs:431` | own-statm read | SHAPE (read + `stat::parse_statm_rss_kb`) |
| `src/discovery/inventory_workload.rs:455` | descriptor census for workload stats | STAYS (test-supporting; callers only in tests) |
| `src/discovery/inventory_workload.rs:560` | descriptor census for workload stats | STAYS (test-supporting; callers only in tests) |
| `src/discovery/member_stop.rs:366` | `symlink_metadata` `NotFound` verdict | STAYS (exit verdict) |
| `src/discovery/member_stop.rs:561` | `/proc/{pid}/root` paths/opens | STAYS (target-fs access per owner) |
| `src/discovery/noise.rs:98` | `/proc/<pid>` scrubbing | STAYS (privacy scrubber; must keep matching paths) |
| `src/discovery/refresh_queue.rs:394` | `Path::exists()` liveness probes | STAYS (verdicts) |
| `src/discovery/refresh_queue.rs:408` | `Path::exists()` liveness probes | STAYS (verdicts) |
| `src/discovery/scan.rs:58` | chunk-size const consumed by the ported pass loop | PORTED (def-anchored; uses share the cited functions) |
| `src/discovery/scan.rs:9004` | `map_files` opens/stats | OUT → identity lane (bridge) |
| `src/discovery/scan.rs:9029` | `ScanIo` seam default (live link) | STAYS (seam default) |
| `src/discovery/sweep_attribution.rs:1293` | `/proc/self/fd` counts | OUT → hostenv lane (copies collapse there) |
| `src/doctor.rs:1348` | `/proc/{pid}/exe` path vec for loader facts | STAYS (diagnostics; ELF lane facts) |
| `src/doctor.rs:1544` | `/proc/{pid}/root` paths/opens | STAYS (target-fs access per owner) |
| `src/doctor.rs:1553` | `/proc/.../mem` opens/paths | OUT (mem mechanism, stays per owner) |
| `src/doctor.rs:1679` | `/proc/.../mem` opens/paths | OUT (mem mechanism, stays per owner) |
| `src/doctor.rs:1786` | scan-row classifier | STAYS (row classifier, not a read) |
| `src/doctor.rs:1812` | pid-suffix parser | STAYS (parser over names, not a read) |
| `src/doctor.rs:577` | `/proc/sys/kernel/osrelease` reads | STAYS (kernel-facts reads; hostenv candidacy) |
| `src/doctor.rs:692` | `perf_event_paranoid` reads | STAYS (same) |
| `src/fanotify.rs:1776` | probe fd paths | STAYS (fanotify probe policy) |
| `src/fanotify.rs:2848` | probe fd paths | STAYS (fanotify probe policy) |
| `src/fanotify.rs:489` | fd/exe link reads for display/naming | STAYS (identity-adjacent naming) |
| `src/fanotify.rs:502` | fd/exe link reads for display/naming | STAYS (identity-adjacent naming) |
| `src/fd_budget.rs:251` | fd count via `/proc/self/fd` + rlimit | OUT → hostenv lane (THE fd owner) |
| `src/inspect.rs:183` | `/proc/.../mem` opens/paths | OUT (mem mechanism, stays per owner) |
| `src/inspect_system.rs:2385` | `/proc/` prefix check | STAYS (validation, not a read) |
| `src/inspect_system.rs:801` | census roots | STAYS (same) |
| `src/inspect_system.rs:820` | census roots | STAYS (same) |
| `src/inspect_system/inventory_cgroup.rs:1106` | `pid_is_user_process` over `/proc` | STAYS (same) |
| `src/inventory/dashboard.rs:2124` | `/proc/self/fd/N` re-opens/paths for stdio + linkat | OUT (output/sink mechanisms) |
| `src/memory_counters.rs:868` | `Path::exists()` liveness probes | STAYS (verdicts) |
| `src/memory_counters.rs:889` | smaps_rollup `Private_Dirty` first token | STAYS (memory-counters policy) |
| `src/output.rs:1677` | `/proc/self/fd/N` re-opens/paths for stdio + linkat | OUT (output/sink mechanisms) |
| `src/pidns.rs:242` | numbering/census roots | STAYS (numbering policy) |
| `src/pidns.rs:558` | numbering/census roots | STAYS (numbering policy) |
| `src/process.rs:1898` | `pid_max` read + trim | STAYS (same) |
| `src/process/view_filesystem.rs:1089` | held-regular-file re-opens | OUT → heldfile lane |
| `src/process/view_filesystem.rs:1225` | held-regular-file re-opens | OUT → heldfile lane |
| `src/process_access.rs:163` | `/proc/.../mem` opens/paths | OUT (mem mechanism, stays per owner) |
| `src/process_access.rs:75` | security label reads | OUT → hostenv lane (label) |
| `src/run.rs:2264` | fd-exec path + exe observation | STAYS (run/fd mechanisms) |
| `src/run.rs:2652` | O_PATH open + link + identity observation | STAYS (run policy; identity-shaped) |
| `src/run.rs:5788` | `/proc/sys/kernel/osrelease` reads | STAYS (kernel-facts reads; hostenv candidacy) |
| `src/run.rs:9158` | O_PATH open + link + identity observation | STAYS (run policy; identity-shaped) |
| `src/run.rs:9179` | fd-exec path + exe observation | STAYS (run/fd mechanisms) |
| `src/run.rs:9242` | O_PATH open + link + identity observation | STAYS (run policy; identity-shaped) |
| `src/run/root_fence_runtime.rs:245` | `/proc/sys/kernel/osrelease` reads | STAYS (kernel-facts reads; hostenv candidacy) |
| `src/semantic_capture.rs:2175` | uptime → ticks | STAYS (clock fact) |
| `src/sink.rs:462` | `/proc/self/fd/N` re-opens/paths for stdio + linkat | OUT (output/sink mechanisms) |
| `src/sink.rs:508` | `/proc/self/fd/N` re-opens/paths for stdio + linkat | OUT (output/sink mechanisms) |
| `src/timing.rs:535` | tick/page/boot clocks | OUT (hostenv/clock facts) |
| `src/timing.rs:537` | tick/page/boot clocks | OUT (hostenv/clock facts) |
| `src/uretprobe_hazard.rs:437` | target-status read for seccomp | SHAPE (read + `status::status_seccomp_value`) |
| `src/uretprobe_hazard.rs:621` | `perf_event_paranoid` reads | STAYS (same) |
| `src/uretprobe_hazard.rs:892` | attach-group path argument (not a read) | OUT (attach use, no read) |
## 9. What the crate API covers (for the switch-over)

PORTED (new code): `stat` (incl. `parse_stat`/`StatFields` + `num_threads`),
`status` (incl. `status_cap_eff`, `status_seccomp_value`,
`status_seccomp_filters`, `status_threads`, `status_rss_hwm_kb`),
`maps` + `maps_read`, `mountinfo`, `metered`, `fdinfo` (incl. `fdinfo_pid`),
`cgroup` (incl. `cgroup_v2_relative`), `ns`, `proc_dir`, `error`.
SERVED-via rows name the exact crate function + any adapter (field
mapping, expect policy, strictness delta) in §1–§8.
