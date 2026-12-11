<!-- SPDX-License-Identifier: GPL-3.0-or-later -->
<!-- SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com> -->
# Caller inventory for `scopekit-procfs`

Base: `85a4fb307` (v0.7.2 code). Line numbers are at that revision.

## Method

Generated mechanically, then classified by reading every site. Battery
(full commands in the fix-1 report): `/proc` mentions across `src/` and
`crates/`, split into production vs test by a tokenizer-based
classifier (test files, `mod tests`, `#[cfg(test)]`/`#[test]` spans —
spot-verified both ways); production matches split into I/O lines vs
path-building lines; plus field-name batteries (`CapEff`, `Seccomp`,
`Threads:`, `Tgid:`, `NSpid:`, `VmHWM/VmRSS`, `mnt_id:`, `Pid:`,
`0::`, `user:[`, `pid:[`) and mechanism batteries (`openat`,
`O_NOFOLLOW`, `getdents`, `statx`, `pidfd_open`, `rfind(')')`,
`parse_maps`, `MapIndex`, `mountinfo`, `read_link`, `metadata`,
`/task/`, `/mem`, `map_files`, `/root`, `/proc/sys`, `meminfo`,
`smaps_rollup`, `timens_offsets`, `statm`, `/proc/self/fd`).

Dispositions: **PORTED** (lives in this crate now); **SERVED**
(stays in place, calls the crate at switch-over); **SHAPE** (needs a
different shape — named); **STAYS** (policy/verdict with reason);
**OUT → lane** (another lane owns it); **TEST** (test-only).

Rules applied throughout: pure consumers of an inventoried helper are
covered by the helper's row (not re-listed); doc comments, message
strings and gap texts are not readers; `libc::read` on pipes/BPF maps,
`kill`, `poll` and `/sys` reads are not `/proc` readers and get no
row; test files share one blanket row each. `crates/ebpf` and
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
| `src/process.rs:2501` `read_proc_stat` | `File::open(/proc/{pid}/stat)` + whole-record read | SERVED (`stat::read_stat_bytes` + open) |
| `src/process.rs:2508` `read_stat_bytes` | 4 KiB first read, `Interrupted` retry, overflow via `read_to_end`, `InvalidData("stat utf8")` | PORTED (`stat::read_stat_bytes`) |
| `src/process.rs:2650` `stat_pair_from_stat` | `(start_time, ppid)`, fieldwise independent | PORTED |
| `src/process.rs:2667` `start_time_from_stat` | start time or `InvalidData("stat starttime")` | PORTED |
| `src/process.rs:2692` `stat_flags_from_stat_text` | flags `u32` past last `)` | PORTED |
| `src/process.rs:2569` `stat_state_is_dead` | `Z`/`X`/`x` word test | PORTED |
| `src/process.rs:2593` `stat_state_live_word` | framed single-letter live test | PORTED (public) |
| `src/process.rs:2687` `PF_KTHREAD` | `0x0020_0000` | PORTED |
| `src/process.rs:1355` `metered_start_time` | `read_record` + lossy + `start_time_from_stat` | PORTED (`metered::metered_start_time`) |
| `src/process.rs:2543` `process_is_zombie` | zombie verdict | STAYS (liveness verdict; uses crate parse) |
| `src/process.rs:2559` `process_is_kthread` | kthread verdict | STAYS (verdict) |
| `src/process.rs:2580` `leader_stat_live` | affirmative live verdict | STAYS (verdict) |
| `src/process.rs:2611` `generation_dead` | dead verdict incl. `NotFound` | STAYS (verdict) |
| `src/process.rs:2631` `scan_failure_gone` | skip verdict | STAYS (verdict) |
| `src/process.rs:2639` `process_start_time`, `:2678` `process_stat_pair` | read + parse compositions | STAYS (thin compositions) |
| `src/process.rs:1373` `metered_pid_generation` | `GenerationProof` verdict | STAYS (identity verdict → identity lane) |
| `src/process.rs:2471` `leader_exiting_not_zombie` | birth + state + `PF_EXITING` check | STAYS (verdict over ported fns) |
| `src/process.rs:2248` `tgid_of` | status read + `Tgid`/`u32` (4th identical site) | STAYS (composition; uses `status_tgid`) |
| `src/discovery/pause.rs:3400` `parse_task_state` | byte-framed state (`close+1 == ' '`) | PORTED (different shape, kept) |
| `src/discovery/pause.rs:3522` `parse_task_start` | byte-framed field 22 | PORTED |
| `src/discovery/pause.rs:3375` `read_task_states`, `:3413` `read_task_samples` | task-dir census loops | STAYS (policy loops; use crate parsers) |
| `src/timing.rs:481` `parse_stat_cpu_ms` | utime/stime ticks → ms | PORTED |
| `src/timing.rs:473` `parse_statm_rss_kb` | statm field 2 × page kB | PORTED |
| `src/timing.rs:522` `read_proc_file`, `:528` `read_resource_sample`, `:571` `read_peak_rss_kb` | sample compositions | STAYS (compositions) |
| `src/process/leader_exit.rs:194` `stat_at` | `TaskStat{birth, state, flags}` all-or-nothing | SERVED (`parse_stat` + mapping, pinned) |
| `src/process/leader_exit.rs:566` `parse_exiting_task` | same triple for the exit proof | SERVED (same mapping) |
| `src/process/view_filesystem.rs:211` `task_from_stat` | `Task{birth, state, flags}` all-or-nothing | SERVED (same mapping) |
| `src/process/view_filesystem.rs:60` `snapshot_leader_is_zombie` | advisory zombie read | STAYS (verdict) |
| `src/process/view_filesystem.rs:230` `metered_task` | `read_record` + lossy + `task_from_stat` | STAYS (composition) |
| `src/process/view_filesystem.rs:98` `Task::live`, `leader_exit.rs:67` `live_nonexiting` | live predicates over parsed fields | STAYS (predicates) |
| `src/attach/inventory/capture.rs:1938` `read_leader_stat` | state char + flags `u64` + start, all-or-nothing | SERVED (`parse_stat` + mapping, pinned) |
| `src/discovery/retained_member.rs:591` `parse_stat` | `(birth, state char)` via `nth(18)` | SERVED (`parse_stat` + mapping, pinned) |
| `src/discovery/retained_member.rs:598` `read_task_stat`, `:604` `read_relative_stat` | stat read + `parse_stat` | STAYS (compositions) |
| `src/discovery/engine.rs:10075` dead word + field-20 `num_threads` | zombie-vs-live-leader rule | SERVED (`parse_stat.num_threads`, added + pinned) |
| `src/discovery/engine.rs:9934` `pid_is_user_process` | stat + `PF_KTHREAD` via ported fn | STAYS (uses crate `stat_flags`) |
| `src/discovery/engine.rs:9759` `kernel_thread_exclusions_with` | stat reads + `PF_KTHREAD` | STAYS (uses crate `stat_flags`) |
| `src/attach/detailed_identity.rs:2526` `birth()` | ticket-charged 4097-byte loop, `Budget` at cap, field 22 | SHAPE (charged loop + bound stay; field via `start_time_from_stat`) |
| `src/discovery/scan.rs:9022` `stat_text` | `ScanIo` seam default (live read) | STAYS (seam default) |
| `src/fixture_guard.rs:187` `start_time` | `rsplit_once(") ")` + `nth(19)` as string | TEST-supporting (fixture liveness; distinct `") "` shape) |
| `src/discovery/inventory_cgroup.rs:1139` stat closure | sweep selection reads | STAYS (closure; read via stat readers) |
| `*_tests.rs`, `d4_*`, `engine_tests`, `lifecycle_tests`, `prearm_witness_tests` stat reads | test fixtures/polls | TEST (blanket) |

## 2. Held-dir opens and bounded entry reads

| Site | Reads/parses | Disposition |
|------|--------------|-------------|
| `src/discovery/retained_member.rs:504` `open_proc_dir` | `open(O_RDONLY\|O_DIRECTORY\|O_CLOEXEC\|O_NOFOLLOW)` | PORTED (`ProcDir::open`) |
| `src/process.rs:1560` dir open inside `open_proc_dir` | same flags on `/proc/{pid}` | PORTED (same) |
| `src/process/view_filesystem.rs:945` `OpenOptions` dir open | `O_DIRECTORY\|O_NOFOLLOW\|O_CLOEXEC` on `/proc/{tid}` | SERVED (`ProcDir::open` at switch) |
| `src/process.rs:1536` `relative_proc_open` | `openat(O_RDONLY\|O_CLOEXEC\|O_NOFOLLOW)` | PORTED (`ProcDir::open_entry`) |
| `src/discovery/retained_member.rs:527` `open_relative` | `openat` nofollow + optional `O_DIRECTORY` | PORTED (`open_entry`/`open_entry_dir`) |
| `src/discovery/retained_member.rs:547` `open_follow_relative` | `openat` following (for `exe`) | PORTED (`open_entry_follow`) |
| `src/discovery/retained_member.rs:344` `open_maps` | `open_relative(member_dir, "maps")` | SERVED (via `open_entry`) |
| `src/discovery/retained_member.rs:492`–`:500` task path builders | `/proc/{tgid}/task/{tid}[/stat]`, `/proc/{tid}` | SERVED (path via `ProcRoot`; opens via `ProcDir`) |
| `src/process/leader_exit.rs:177` `read_relative`, `:518` `read_relative_io` | openat + `take(limit+1)` + UTF-8 | PORTED (`read_limited_text`; typed error, same acceptance) |
| `src/process/view_filesystem.rs:189` `text_at` | spend + openat + `read_bounded` | STAYS (budget wrapper; mechanism via `read_limited_text`) |
| `src/process/view_filesystem.rs:163` `read_bounded` | budget-charged `take` + truncate/UTF-8 rules | STAYS (budget wrapper; same core) |
| `src/process.rs:1637` `read_retained` (+`:1610` `read_maps`, `:1620` `read_mountinfo`) | deadline/liveness-checked 8 KiB-chunk read to EOF with byte bound | STAYS (policy wrapper; loop core is `read_bounded_to_end`) |
| `src/discovery/member_stop.rs:685` | `ProcPin::read_mountinfo` | STAYS (via `read_retained`) |
| `src/process/view_filesystem.rs:160` `fd_path` | `/proc/self/fd/N/suffix` path building | STAYS (internal helper; subsumed by held fds at switch) |
| `src/process/view_filesystem.rs:889` `owned_path` (+`:893` `open_maps`, `:897` `open_memory`, `:901` `open_executable`, `:905` `open_mountinfo`) | cold-fd vs numeric path builds + `File::open` | STAYS (view path policy; numeric side via `ProcRoot`; `mem`/`exe` content are other lanes) |
| `src/process.rs:1556` `PidPin::open_proc_dir`, `acquire_proc_dir_with`, `ProcPin` | generation-checked dir acquisition | OUT → identity lane (pins; raw open via `ProcDir::open`) |

## 3. `status`/`io` fields

| Site | Reads/parses | Disposition |
|------|--------------|-------------|
| `src/process/view_filesystem.rs:671`, `:929` | `Tgid:` + trim + `u32` | PORTED (`status_tgid`) |
| `src/discovery/retained_member.rs:620` | same acceptance | PORTED (same) |
| `src/process/leader_exit.rs:256`, `:609` | same acceptance (two read shapes) | PORTED (same) |
| `src/process.rs:2248` `tgid_of` | same acceptance | SERVED (`status_tgid` at switch) |
| `src/pidns.rs:178` `nspid_field` | raw `NSpid:` line finder | PORTED (inside `parse_nspid`) |
| `src/pidns.rs:185` `parse_nspid` | all-or-nothing `Vec<u32>`, nonempty | PORTED |
| `src/pidns.rs:197` `nspid_is_container_init` | init predicate over parsed values | PORTED |
| `src/pidns.rs:142` `classify_proc_view` + `:202` `read_proc_view_at` | proc-view classification (+ root param) | STAYS (policy; `ProcRoot` + `parse_nspid`) |
| `src/discovery/caller_registry.rs:762` `status_nspid` | status read + `parse_nspid` | STAYS (composition) |
| `src/timing.rs:499` `parse_status_hwm_kb` | `VmHWM:` first token kB | PORTED |
| `src/timing.rs:508` `parse_io_bytes` | `/proc/self/io`, coloned-lines-all rule | PORTED |
| `src/memory_counters.rs:909` `self_rss_hwm_kb` | `VmRSS`/`VmHWM` last-wins pair, both required | PORTED (`status_rss_hwm_kb`) |
| `src/caps.rs:328` `parse_cap_eff` | `CapEff:` + trim + hex `u64` | PORTED (`status_cap_eff`) |
| `src/doctor.rs:777` CapEff read | identical acceptance, own error wrap | PORTED (same) |
| `src/uretprobe_hazard.rs:649` `parse_cap_eff` | identical acceptance (3rd copy) | PORTED (same) |
| `src/uretprobe_hazard.rs:446` `parse_seccomp_mode` | `Seccomp:` trimmed value → 0/1/2/unknown-`Filter` enum | SHAPE (value PORTED as `status_seccomp_value`; enum + fail-closed default stay) |
| `src/uretprobe_hazard.rs:149` `Seccomp_filters:` | trim + `u64` | PORTED (`status_seccomp_filters`) |
| `crates/discover/src/isolation.rs:876` `Threads:` | trim + `u32` | PORTED (`status_threads`) |
| `crates/discover/src/main.rs:26` `active_caps` | 4-prefix OR over all lines, `seen == 4`, fail-open `MAX` | STAYS (discover fail-open policy; per-field acceptance matches `status_cap_eff`) |
| `src/discovery/inventory_workload.rs:719` `peak_rss_bytes` | `VmHWM` via `starts_with` + `expect`s | TEST-supporting (callers only in tests) |
| `src/discovery/d4_zombie_cells.rs` `State:` scan | test liveness poll | TEST (blanket) |

## 4. `maps` parse and snapshot reads

| Site | Reads/parses | Disposition |
|------|--------------|-------------|
| `crates/manifest/src/maps.rs` (whole module) | `Device`+kdev codec, `ObjectKey`, `MapEntry`, `parse_maps`, `executable_file_keys`, `MapIndex`, `Resolved`, `mapped_path`, `resolve` | PORTED (`maps`; typed errors; `executable_keys`, D5) |
| `crates/discover/src/maps.rs` | re-export of manifest maps | STAYS (re-export re-points) |
| `src/discovery/scan.rs:8507` `read_maps_bytes_with_buffers` | chunked read + ceiling/entry/io/deadline trim rules | PORTED (same core, kept private) |
| `src/discovery/scan.rs:8486` `read_maps_with_limits` | trimmed bytes + reasons | PORTED (now public; `MapsStop`) |
| `src/discovery/scan.rs:8605` `read_maps_or_refuse`, `:8616` `..._with_buffers`, `:8649` `read_maps_checked` | refuse-whole live snapshot | PORTED (same names; `MapsReadError`) |
| `src/discovery/scan.rs:8630` `MapsReadLimits` + `LIVE`, `:8443` `MapsReadBuffers`, `:8683` `MapsReadBudget` | limits/buffers/budget trait | PORTED (same names; + `UnboundedMapsBudget`) |
| `src/discovery/scan.rs:74`–`:75`, `:233`–`:235` | bounds + ceiling texts | PORTED (same names/texts) |
| `src/discovery/scan.rs:9725` `read_and_parse_maps` | trimmed read + refuse/empty/trailing-newline rules | STAYS (scan-path policy wrapper) |
| `src/discovery/engine.rs:10475`, `:19503`, `:38178` | cold/live/sweep snapshots | STAYS (callers; re-point) |
| `src/discovery/engine.rs:10417`, `:38175` | maps open closures | STAYS (openers; paths via `ProcRoot`) |
| `src/discovery/engine.rs:3093`,`:3097` `MapIndex` | index comparisons | STAYS (callers; served) |
| `src/discovery/sweep_shards.rs:218`,`:376`,`:504` | sharded parse sites | STAYS (callers; served) |
| `src/discovery/scan.rs:8862` `MapIndex` | lookup | STAYS (caller; served) |
| `src/doctor.rs:1480`,`:1519`,`:1550` | maps reads + parse + index | STAYS (callers; served) |
| `src/doctor.rs:1470`,`:1546` | own/target maps reads | STAYS (diagnostics; served) |
| `src/doctor.rs:1667` `proc_maps_check` | maps open probe | STAYS (diagnostic probe) |
| `src/uretprobe_hazard.rs:961` | maps parse | STAYS (caller; served) |
| `src/attach/image_query.rs:691`,`:711` | maps parse | STAYS (callers; served) |
| `crates/discover/src/discover.rs:416`–`:427` | torn-snapshot retry + parse + index | STAYS (caller; served; retry stays) |
| `crates/discover/src/discover.rs:1423`,`:1426` | index comparisons | STAYS (callers; served) |
| `src/attach/identity_iter.rs:2799` maps + `:2691` `find_exec_range` | per-line skip + path-suffix + x-bit + exactly-one range | SHAPE (probe policy; servable via `parse_maps` + filter at switch) |
| `src/discovery/unbound_exe.rs:170` + `maps_identity_at` | lenient str scan for addr → `(kdev, ino)` | SHAPE (lenient skip; switch decides strict-vs-lenient) |
| `src/discovery/member_stop.rs:429` `exec_rows` | byte-level x-rows with path, skip-malformed | SHAPE (clearance filter; stays) |
| `src/discovery/member_stop.rs:422` `kernel_dev` | `(major << 20) \| minor` | SERVED (`Device::to_kdev`, identical) |
| `crates/bpf-multi/src/lib.rs:546` `split_maps_line`, `:567` maps + `:568` exe | str 5-field split, skip-malformed, exe-link path | OUT → uprobe-multi lane (attach-path leniency) |
| `src/discovery/identity.rs:472`,`:1781` | raw `/proc/self/maps` reads for probes | STAYS (probe policy → identity lane) |
| `src/discovery/identity.rs:13555`,`:13560` deleted-marker helpers | `ends_with(" (deleted)")` over app types | STAYS (3-line helpers) |
| `src/discovery/identity.rs:325` `read_mountinfo_for_prearm` | test-injection wrapper | STAYS (test seam) |
| `src/discovery/scan.rs:8720` `MapsShadowBudget` | shard sweep policy | STAYS (implements `MapsReadBudget`) |
| `src/discovery/scan.rs:6501` `duplicate_exec_*` | decode policy over entry groups | STAYS (decode policy) |
| `src/discovery/scan.rs:6285` `target_maps_now_empty` | 1-byte emptiness probe, `NotFound`→true | STAYS (exit-proof verdict) |
| `src/process_access.rs:151` `live_has_maps` | 1-byte content probe | STAYS (detection policy) |
| `src/discovery/sweep_attribution.rs:2565` maps open | member-maps delegation | STAYS (opener) |
| `src/discovery/inventory_cgroup.rs:1124` maps closure | sweep opener | STAYS (closure) |
| `crates/manifest/src/identity.rs:635` `read_self_maps_key_for_reader`, `:625` `read_self_maps_key_for` | stop-at-match key read (4 KiB chunks, 1 MiB line cap) | PORTED (`maps_read`) |
| `crates/manifest/src/identity.rs:803` `parse_probed_maps_line` | lenient probe line parse + addr containment | PORTED (stays private; in-module differential) |
| `crates/manifest/src/identity.rs:449` `ProbeBudget`, `:465` `UnboundedProbeBudget` | probe budget trait | PORTED (same names) |
| `*_tests.rs`, `d4_*`, `engine_tests`, `cold_view_tests` maps reads | fixtures/polls | TEST (blanket) |

## 5. `mountinfo` lookups, overlay and table reads

| Site | Reads/parses | Disposition |
|------|--------------|-------------|
| `src/discovery/scan.rs:523`–`:591` `read_mountinfo[_with]`, `read_mountinfo_resumable[_with]` | one-shot + resumable table reads | PORTED (`mountinfo`; `MountTableBudget`; `MountReadError`) |
| `src/discovery/scan.rs:899` pass, `:689` scan, `:792` drain | stride-charged pass core | PORTED (kept private) |
| `src/discovery/scan.rs:597` `MountinfoProgress`, `:640` `MountinfoStep`, `:469` `MountinfoUtf8`, `:673` `mountinfo_stop_parks` | progress/step/validator/park rule | PORTED (same visibility; D4) |
| `src/discovery/scan.rs:76`–`:77`, `:105`, `:111`, `:237`–`:239` | bounds, strides, ceiling texts | PORTED (same) |
| `src/discovery/scan.rs:7191` `unescape_mountinfo_field` | 4-sequence string unescape | PORTED (`unescape_field`, public) |
| `src/fanotify.rs:690` `unescape_mountinfo` | generic octal byte-exact unescape | PORTED (`unescape_octal`, public; F2) |
| `src/discovery/scan.rs:7207` `overlay_row_for`, `:7321` `overlay_upperdir`, `:7333` `overlay_lowerdirs` | covering-row + layer stack parse | PORTED (stay private) |
| `src/discovery/scan.rs:7277`–`:7404` lower/upper (rooted) candidates | layer path resolution | PORTED (same names) |
| `src/discovery/identity.rs:1301` `mount_super_options` | super-options by mount id | PORTED (F1 preserved) |
| `src/discovery/identity.rs:1270`–`:1296` tmpfs-device super-options | super-options by tmpfs device | PORTED (row helper private) |
| `src/fanotify.rs:680` `parse_mount_identity` | `(mount id, major:minor)` pair | PORTED (`mount_identity_pair`, public) |
| `src/process.rs:604` `read_view_mountinfo_resumable`, `:684` `read_view_mountinfo`, `:742` `MountTableCache` | parked-slot + generation + cache policy | STAYS (tier-O policy) |
| `src/process.rs:701` `mount_table_changed` | POLLPRI change witness | OUT → identity lane (`mount` witness) |
| `src/discovery/scan.rs:9498` `mount_table_read_reason`, `:9503` parse | reason vocabulary round-trip | STAYS (records vocabulary) |
| `src/discovery/identity.rs:1405` `metered_find_line` | `find_line` + string error | SERVED (via `metered::find_line`) |
| `src/discovery/identity.rs:1326` `filesystem_without_unique_inodes_metered`, `:1421` `file_inodes_are_unique[_metered]` | fdinfo mnt_id + super-options proof | STAYS (proof policy) |
| `src/discovery/identity.rs:9930`,`:10270`,`:10375`,`:11256`,`:11814` | `File::open(/proc/self/mountinfo)` + `read_mountinfo` | STAYS (callers; served) |
| `src/discovery/identity.rs:10736` | pin's mountinfo open + read | STAYS (caller; served) |
| `src/fanotify.rs:625` `mounts_for_marks` | mark-locator policy (pseudo skip, overmount index) | STAYS (mark policy) |
| `src/fanotify.rs:1634` `mount_identity_of_fd` | fdinfo mnt_id (trim) + snapshot join + fstat fallback | STAYS (join policy; D2) |
| `src/process/view_filesystem.rs:478` fdinfo mnt_id | trim shape (`strip_prefix("mnt_id:")` + trim) | SHAPE (D2: strict canonical at switch) |
| `src/attach/member_stop/watchdog.rs:366` mountinfo + `:292` `proc_hides_pids` | hidepid super-opt scan for the cap shed | STAYS (caller + cap-shed policy parse) |
| `src/attach/prearm_witness.rs:904` mountinfo | cached open + `read_mountinfo` | STAYS (caller; served) |
| `src/discovery/member_stop.rs:321` `mount_types`, `:341` `fuse_devices`, `:355` `overlay_devices` | byte-level fstype→kdev scans | STAYS (member-stop policy scans) |
| `crates/manifest/src/identity.rs:163` `fd_mount_id` | fdinfo mnt_id text (strict) | PORTED (`fdinfo::fdinfo_mnt_id_text`) |
| `crates/manifest/src/identity.rs:179` `mapping_file_key_in_mountinfo`, `:222` `is_missing_mount_id_error`, `:37` `MappingFileKey` | mount-resolved key + classifier | OUT → identity lane |
| `src/discovery/scan.rs:1662` `preopen_same_mount_ns`, `:1694` `preopen_same_root` | ns/root sameness gates | OUT → identity lane (numbering) |
| `src/attach/image_bank_proof.rs:336` fdinfo `memlock` | BPF-map accounting read | STAYS (BPF-map policy) |
| `src/discovery/scan.rs:30709` mountinfo + fdinfo | — | TEST (verified inside `mod tests`) |
| `src/discovery/d4_*` mountinfo | fixtures | TEST (blanket) |

## 6. Metered primitives

| Site | Reads/parses | Disposition |
|------|--------------|-------------|
| `src/process/metered_io.rs` (whole module) | `Unproven`, `Native`, `NativeOp`, `native`, `MeteredFile`, `MAX_ROW_BYTES`, `find_line`, `read_record`, `LinkRead`, `readlink_once`, `poll_ready_once`, `fstat`, `pread_once`, `fstatfs`, `stat_path`, `Statx`, `statx_path`, `dirent_names`, `pid_absent`, `syscall_test` | PORTED (`metered`; only the two `#[cfg(test)]` app-test hooks dropped) |
| `src/process.rs:1357` (via `metered_start_time`) | `read_record` for the start-time proof | PORTED (`metered::metered_start_time`) |
| `src/discovery/identity.rs:1330`,`:1378`,`:1410` | `fstatfs`/`fstat`/`find_line` via `admit` | STAYS (callers; re-point) |
| `src/process/view_filesystem.rs:230`,`:241` | `read_record`, `MeteredFile::directory`+`getdents`+`dirent_names` | STAYS (callers) |
| `src/process.rs:1084` `stat_path` on `/proc/{pid}/ns/mnt` | metered ns stat | STAYS (identity consumer) |
| `src/process/view_filesystem.rs:300` `metered_task` | `read_record` of `/proc/{pid}/stat` | STAYS (caller) |
| `src/discovery/scan.rs:9038` `exe_link` | metered `readlink_once` of `/proc/{pid}/exe` | STAYS (caller) |
| `src/process/view_filesystem.rs:239` `metered_task_ids`, `:423` `task_ids` | task censuses (metered/getdents vs `read_dir`, 128 cap) | STAYS (census policy) |
| `src/discovery/pause.rs:3375`,`:3413` task loops | `read_dir` + stat reads | STAYS (policy loops) |
| `src/discovery/caller_registry.rs:891`,`:938` `live_survivor_tids` | `read_dir` + parse + retain + sort | STAYS (mint policy) |
| `src/discovery/sweep_attribution.rs:2115` task census | `read_dir` + tid parse | STAYS (attribution policy) |
| `src/process/metered_io.rs:435`,`:480` | `#[cfg(test)]` provider-metadata hooks | Dropped (app-test instrumentation; `syscall_test` covers the calls) |

## 7. `cgroup` file, namespace links, `fdinfo` pid

| Site | Reads/parses | Disposition |
|------|--------------|-------------|
| `src/app_hint.rs:762` `read_cgroup_text` | `take(65536)` bounded text | PORTED (`cgroup::read_cgroup_text`) |
| `src/discovery/caller_registry.rs:501` `read_cgroup_text` | unbounded text | PORTED (bounded shape, D3) |
| `src/app_hint.rs:574` | first `0::` line, verbatim | PORTED (`cgroup_v2_path`) |
| `src/scope.rs:238` `parse_cgroup_v2_relative` | first `0::` line, one `/` stripped | PORTED (`cgroup_v2_relative`) |
| `src/scope.rs:128` `place`, `:265` `observer_run_cgroup_base`, `:254` `observer_run_cgroup_base_from_text` | cgroup placement/base via the relative parse | OUT → cgroup lane (uses extraction) |
| `src/attach/member_stop.rs:68` cgroup read + `:70` relative parse | run-cgroup membership proof | OUT → cgroup lane |
| `src/scope.rs:284` `cgroup.procs` + `u32` lines | scope membership parse | OUT → cgroup lane |
| `src/caller_metadata.rs:283` `unified_cgroup_path` | `0:` + split + ` (deleted)` cut + `/../` refuse + length bound | STAYS (systemd-label policy core) |
| `src/caller_metadata.rs:393` `systemd_unit_from_cgroup_text`, `:414` `is_user_manager_cgroup_text` | unit derivation over the unified path | STAYS (label policy) |
| `src/doctor.rs:1694` `unified_hierarchy`, `:244`,`:1719` checks | controllers metadata + `0::/` starts-with | STAYS (diagnostics; distinct `0::/` question) |
| `src/scope/inventory_cgroup.rs`, `src/process/cgroup_context.rs` | cgroupfs walks | OUT → cgroup lane |
| `src/pidns.rs:83` `parse_pid_ns_link` | `pid:[ino]` strict parse | PORTED (via `ns::parse_pid_ns_link`) |
| `src/userns.rs:106` `parse_user_ns_link` | `user:[ino]`, identical shape | SERVED (`ns::parse_ns_link` kind `user`, pinned) |
| `src/pidns.rs:67` `classify`, `:93` `read_own_pidns_link`, `:236` `observer`, `:240` numbering, `:510` `visible_pids_at`, `:558` warning | pidns classification + `/proc` census | STAYS (numbering policy → identity lane) |
| `src/userns.rs:90` classify, `:117` link read, `:123` observer | userns classification | STAYS (same) |
| `src/attach/pid_continuity.rs:878`,`:921`, `src/discovery/loader.rs:223` | `read_link` compare of `ns/time` links + `timens_offsets` reads | STAYS (clock-comparability policy) |
| `src/attach/pid_continuity.rs:896` monotonic-offset parse | exactly-2-fields zero check | STAYS (same policy) |
| `src/scope.rs:551` `timens_boottime_offset`, `:570` skew verdict | boottime-line any-nonzero rule | STAYS (same policy) |
| `src/process/view_filesystem.rs:625` `observer_mount_namespace`, `src/process.rs:408` `mount_namespace_id_io`, `src/discovery/scan.rs:1665`, `src/attach/detailed_identity.rs:2554` | `metadata(/proc/…/ns/mnt)` dev/ino | STAYS (identity numbering) |
| `src/uretprobe_hazard.rs:142`,`:619` ns/user link reads | link → `parse_user_ns_link` | STAYS (hazard policy; parse served) |
| `src/fanotify.rs:2234` `pid_of_pidfd` | fdinfo `Pid:` trim + `u32` (`-1` refuses) | PORTED (`fdinfo_pid`) |
| `src/discovery/inventory_workload.rs:586` fdinfo `Pid:` | identical trim shape | PORTED (same; test-supporting context) |
| `src/discovery/inventory_workload.rs:472` fdinfo `Pid:` | first-token (split) shape | SHAPE (D6: trim canonical, kernel-equivalent) |

## 8. Exe links, fd census, fd paths, mem, map_files, root, sys, misc

| Site | Reads/parses | Disposition |
|------|--------------|-------------|
| `src/discovery/elf_needed.rs:155` `learn_view_exe` | exe link + target metadata + cache key | OUT → elf lane (loader facts) |
| `src/discovery/caller_registry.rs:419` `read_exe_maps_identity[_with]`, `:446` `read_exe_identity` | exe link + metadata (+ maps domain) | OUT → identity lane (exe identity) |
| `src/run.rs:9158` `read_exe_observation[_with]`, `:9242` injected `read_exe`, `:2652` exe metadata | O_PATH open + link + identity observation | STAYS (run policy; identity-shaped) |
| `src/fanotify.rs:489` `display_path_for`, `:502` `resolve_loader_exe` | fd/exe link reads for display/naming | STAYS (identity-adjacent naming) |
| `src/discovery/engine.rs:31471` `loader_exe_is_gone` | exe-link `NotFound` verdict | STAYS (loader verdict) |
| `src/discovery/scan.rs:9029` `exe_target` | `ScanIo` seam default (live link) | STAYS (seam default) |
| `src/attach/detailed_identity.rs:2500` exe metadata, `:2513` raw `readlink` | trace-proof exe identity + bounded link read | OUT → identity lane (mechanism via metered) |
| `src/attach/detailed_identity.rs:2510` exe CString | NUL-safe path build for the raw link read | OUT → identity lane (same) |
| `src/doctor.rs:1348` `loader_sample_exes` | `/proc/{pid}/exe` path vec for loader facts | STAYS (diagnostics; ELF lane facts) |
| `crates/bpf-multi/src/lib.rs:568` exe link | magic-link path for attach resolution | OUT → uprobe-multi lane |
| `src/uretprobe_hazard.rs:892` `/proc/self/exe` path | attach-group path argument (not a read) | OUT (attach use, no read) |
| `src/fd_budget.rs:251` `sample_in` | fd count via `/proc/self/fd` + rlimit | OUT → hostenv lane (THE fd owner) |
| `src/attach/counter_banks.rs:1116`, `src/attach/inventory/capture.rs:274`, `src/discovery/sweep_attribution.rs:1293`,`:1348` | `/proc/self/fd` counts | OUT → hostenv lane (copies collapse there) |
| `src/discovery/inventory_workload.rs:424`,`:455`,`:560` fd census + fdinfo scan | descriptor census for workload stats | TEST-supporting (callers only in tests) |
| `src/sink.rs:462`,`:508`, `src/inventory/dashboard.rs:2124`, `src/output.rs:1677` | `/proc/self/fd/N` re-opens/paths for stdio + linkat | OUT (output/sink mechanisms) |
| `src/discovery/engine.rs:8362`,`:28533`, `src/discovery/identity.rs:1026`,`:2925` | fd paths (cgroup dir, deleted check, attach paths) | STAYS (owner policies; fd mechanism) |
| `src/discovery/identity.rs:122` fstat, `:1154` fstatfs, `:1727` statfs | fd/path metadata + magic checks | OUT → identity lane |
| `src/discovery/identity.rs:1638` O_DIRECTORY open, `:1655` stat, `:1725` statfs | map_files opens + metadata | OUT → identity lane (bridge) |
| `src/discovery/retained_member.rs:122` fstat | member fd check | OUT → identity lane |
| `src/process/view_filesystem.rs:1089`,`:1225` pinned fd re-opens | held-regular-file re-opens | OUT → heldfile lane |
| `crates/manifest/src/identity.rs:259` pinned fd re-open | same for manifest objects | OUT → heldfile lane |
| `src/run.rs:2264` launch fd path, `:9179` fd link | fd-exec path + exe observation | STAYS (run/fd mechanisms) |
| `src/fanotify.rs:1776`,`:2848` fd paths | probe fd paths | STAYS (fanotify probe policy) |
| `src/attach/identity_iter.rs:1938` fd link | probe-fixture dir canonicalization | OUT (probe fixture plumbing) |
| `src/attach/identity_iter.rs:1909` dir open, `:1946` openat create | fixture dir + exclusive create | OUT (same; not /proc reads) |
| `crates/discover/src/isolation.rs:668` fd listing | held-dir listing for sandbox checks | STAYS (sandbox fs policy) |
| `src/process/view_filesystem.rs:897` `open_memory`, `:901` `open_executable` | `mem`/`exe` opens by owned path | OUT (mem mechanism / identity) |
| `src/doctor.rs:1553`,`:1679`, `src/inspect.rs:183`, `src/process_access.rs:163`, `crates/discover/src/discover.rs:345`,`:847`,`:849` | `/proc/.../mem` opens/paths | OUT (mem mechanism, stays per owner) |
| `src/discovery/identity.rs:1620`,`:1639`,`:1776`,`:1792`, `:13776`, `src/discovery/scan.rs:9004`, `src/attach/prearm_witness.rs:589`,`:1352` instance map_files | `map_files` opens/stats | OUT → identity lane (bridge) |
| `src/discovery/identity.rs:11750`, `src/discovery/member_stop.rs:561`, `src/doctor.rs:1544` | `/proc/{pid}/root` paths/opens | STAYS (target-fs access per owner) |
| `src/attach/instance.rs:487`, `src/doctor.rs:577`, `src/run.rs:5788`,`:11464`, `src/run/root_fence_runtime.rs:245`, `src/attach/image_bank_proof.rs:678` | `/proc/sys/kernel/osrelease` reads | STAYS (kernel-facts reads; hostenv candidacy) |
| `src/attach/instance.rs:633`,`:701`,`:742`, `src/attach/prearm_witness.rs:538`,`:1569` | `ftrace_enabled` reads | STAYS (same) |
| `src/doctor.rs:692`, `src/uretprobe_hazard.rs:621` | `perf_event_paranoid` reads | STAYS (same) |
| `src/process.rs:1898` `max_pid` | `pid_max` read + trim | STAYS (same) |
| `src/attach/instance.rs:503` `config.gz` + boot/module paths | BTF/config probing inputs | STAYS (kernel-facts probing) |
| `src/capacity.rs:691` `mem_total_bytes` | `MemTotal` from meminfo | STAYS (capacity sizing policy) |
| `src/semantic_capture.rs:2175` `current_uptime_ticks` | uptime → ticks | STAYS (clock fact) |
| `src/memory_counters.rs:889` `self_private_dirty_kb` | smaps_rollup `Private_Dirty` first token | STAYS (memory-counters policy) |
| `src/process_access.rs:75` apparmor attr reads | security label reads | OUT → hostenv lane (label) |
| `src/discovery/engine.rs:8325` `scope_pids` | `read_dir("/proc")` census | STAYS (discovery census policy) |
| `src/discovery/engine.rs:10665` `user_process_pids`, `:10698`,`:10711` census roots | census over `/proc` | STAYS (same) |
| `src/inspect_system.rs:801`,`:820` | census roots | STAYS (same) |
| `src/discovery/inventory_cgroup.rs:1106` census closure | `pid_is_user_process` over `/proc` | STAYS (same) |
| `src/pidns.rs:242`,`:558` | numbering/census roots | STAYS (numbering policy) |
| `src/discovery/member_stop.rs:366` `process_gone` | `symlink_metadata` `NotFound` verdict | STAYS (exit verdict) |
| `src/discovery/refresh_queue.rs:394`,`:408`, `src/memory_counters.rs:868` | `Path::exists()` liveness probes | STAYS (verdicts) |
| `src/app_hint.rs:725` `read_comm` | `comm` read for select interpreters | NOT PORTED (hint policy; stays) |
| `src/app_hint.rs:734`,`:747`,`:756` cmdline prefix reads | argv capture | NOT PORTED (privacy: no argv reader by design) |
| `src/timing.rs:535` sysconf, `src/discovery/pause.rs:3535`,`:3550` clocks | tick/page/boot clocks | OUT (hostenv/clock facts) |
| `src/discovery/identity.rs:555` `pin_from_stat` | constructor over `&libc::stat` | No row (not a reader) |
| `crates/ebpf`, `crates/ebpf-common` | — | No `/proc` use (verified by sweep) |
| `src/fixture_guard.rs:187` `start_time` | `rsplit_once(") ")` + `nth(19)` as string | TEST-supporting (fixture liveness) |
| `src/discovery/inventory_workload.rs` (whole module) | fd/statm/fdinfo/status reads above | TEST-supporting (all callers in tests; ungated `pub mod`) |
| `*_tests.rs`, `*/tests/*`, `d4_*_cells.rs`, `cold_view_tests.rs`, `instance_tests.rs`, `lifecycle_tests.rs`, `engine_tests.rs`, `sweep_attribution_tests.rs`, `async_global_tests.rs`, `prearm_witness_tests.rs`, `scan.rs` test regions (e.g. `:30709`), `environ`/`syscall`/`loadavg`/`cmdline` test reads | fixtures, polls, oracles | TEST (blanket; verified by classifier + spot reads) |

## 9. What the crate API covers (for the switch-over)

PORTED (new code): `stat` (incl. `parse_stat`/`StatFields` + `num_threads`),
`status` (incl. `status_cap_eff`, `status_seccomp_value`,
`status_seccomp_filters`, `status_threads`, `status_rss_hwm_kb`),
`maps` + `maps_read`, `mountinfo`, `metered`, `fdinfo` (incl. `fdinfo_pid`),
`cgroup` (incl. `cgroup_v2_relative`), `ns`, `proc_dir`, `error`.
SERVED-via rows name the exact crate function + any adapter (field
mapping, expect policy, strictness delta) in §1–§8.
