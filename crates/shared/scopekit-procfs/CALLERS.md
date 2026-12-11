<!-- SPDX-License-Identifier: GPL-3.0-or-later -->
<!-- SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com> -->
# Caller inventory for `scopekit-procfs`

Base: `85a4fb307` (v0.7.2 code). Line numbers are at that revision.

Every place in `src/` and `crates/` that opens or reads a `/proc` entry,
or parses `maps`, `stat`, `status`, `mountinfo`, `fdinfo`, `cgroup` or
namespace-link text today. The `scopekit-procfs` API serves each
**port** row without a second copy; **stays** rows keep their code
(policy, verdicts, or another lane's mechanism) and only re-point their
`/proc` plumbing at the switch-over; **absent** rows are deliberately
not offered by this crate.

Deliberate behaviour deltas (all else is bit-parity, pinned by the
differential tests in `tests/`):

| ID | What | Ruling |
|----|------|--------|
| D1 | `stat::parse_stat` frames on bytes, so a non-UTF-8 comm still yields the fields past it; the in-tree `read_stat_bytes` fails the whole line. | The section-2 defect the `/proc` lane fixes (design §14 behaviour-delta row). UTF-8 input is identical. |
| D2 | `fdinfo::fdinfo_mnt_id` requires the strict `mnt_id:\t` shape (2 of 3 sites); the fanotify reader trims after `mnt_id:`. | Kernel text is always `mnt_id:\t<N>`, so live reads agree; the leniency differs only on non-kernel text. |
| D3 | `cgroup::read_cgroup_text` is bounded (64 KiB, the `app_hint` shape); the `caller_registry` reader is unbounded. | Real files are a few lines; the bounded shape is strictly safer. |
| D4 | `mountinfo::MountinfoStep::Stopped` carries `MountStopReason(&'static str)` instead of `String`. | All producers hand `&'static str`; the text is identical, the type is. |
| D5 | `maps::executable_keys` returns `ObjectKey` (device + inode); in-tree `executable_file_keys` returns `MappingFileKey` with `mount_id: 0`. | Same device/inode; the mount-unknown marker moves to the identity lane. |

Findings (in-tree latent bugs, preserved bit-for-bit and pinned by tests;
the switch-over lane rules on each):

| ID | What |
|----|------|
| F1 | `mount_super_options` (`src/discovery/identity.rs:1313`, ported to `mountinfo.rs`): `(after.len() == 3).then_some(after[2])` indexes eagerly, so a mount-id-matching row with fewer than 3 post-separator fields panics instead of failing the row closed. Kernel tables always carry 3. Likely fix: `then` instead of `then_some`. |
| F2 | `unescape_mountinfo` (`src/fanotify.rs:702`, ported to `mountinfo::unescape_octal`): the octal value accumulates in `u8`, so any triplet at/above `\400` (e.g. `\777`) overflows — a debug-build panic, release wraparound. The kernel only emits `\040 \011 \012 \134`. |

## 1. `stat` readers and field parsers → `stat`, `proc_dir`

| Site | What it needs | Disposition |
|------|---------------|-------------|
| `src/process.rs:2501` `read_proc_stat` | `File::open(/proc/{pid}/stat)` + whole-record read | port: `stat::read_stat_bytes` + path open (or `ProcDir::read_limited`) |
| `src/process.rs:2508` `read_stat_bytes` | 4 KiB first read, `Interrupted` retry, overflow via `read_to_end`, `InvalidData("stat utf8")` | port: `stat::read_stat_bytes`, verbatim |
| `src/process.rs:2650` `stat_pair_from_stat` | `(start_time, ppid)`, fieldwise independent | port: `stat::stat_pair_from_stat`, verbatim |
| `src/process.rs:2667` `start_time_from_stat` | start time or `InvalidData("stat starttime")` | port: `stat::start_time_from_stat`, verbatim |
| `src/process.rs:2692` `stat_flags_from_stat_text` | flags `u32` past last `)` | port: `stat::stat_flags_from_stat_text`, verbatim |
| `src/process.rs:2569` `stat_state_is_dead` | `Z`/`X`/`x` word test | port: `stat::stat_state_is_dead`, verbatim |
| `src/process.rs:2593` `stat_state_live_word` (private) | framed single-letter live test | port: `stat::stat_state_live_word` (now public) |
| `src/process.rs:2687` `PF_KTHREAD` | `0x0020_0000` | port: `stat::PF_KTHREAD` |
| `src/process.rs:1355` `metered_start_time` | `read_record` + lossy + `start_time_from_stat` | port: `metered::metered_start_time` |
| `src/discovery/pause.rs:3400` `parse_task_state` (private) | byte-framed state (`close+1 == ' '`, byte at `close+2`) | port: `stat::parse_task_state`, verbatim (different shape, kept) |
| `src/discovery/pause.rs:3522` `parse_task_start` (private) | byte-framed field 22 | port: `stat::parse_task_start`, verbatim |
| `src/timing.rs:481` `parse_stat_cpu_ms` | utime/stime ticks → ms via `split_ascii_whitespace` | port: `stat::parse_stat_cpu_ms`, verbatim |
| `src/timing.rs:473` `parse_statm_rss_kb` | statm field 2 × page kB | port: `stat::parse_statm_rss_kb`, verbatim |
| `src/process/leader_exit.rs:194` `stat_at` | `TaskStat{birth, state, flags}` all-or-nothing | served by `stat::parse_stat` + field mapping (differential-pinned) |
| `src/process/view_filesystem.rs:211` `task_from_stat` | `Task{birth, state, flags}` all-or-nothing | served by `stat::parse_stat` + field mapping (differential-pinned) |
| `src/attach/inventory/capture.rs:1938` `read_leader_stat` | state char + flags `u64` + start, all-or-nothing `InvalidData("stat fields")` | served by `stat::parse_stat` + field mapping (differential-pinned) |
| `src/process.rs:2543` `process_is_zombie` | zombie verdict | stays (liveness verdict; uses crate parse at switch) |
| `src/process.rs:2559` `process_is_kthread` | kthread verdict | stays (verdict) |
| `src/process.rs:2580` `leader_stat_live` | affirmative live verdict | stays (verdict) |
| `src/process.rs:2611` `generation_dead` | dead verdict incl. `NotFound` | stays (verdict) |
| `src/process.rs:2631` `scan_failure_gone` | skip verdict | stays (verdict) |
| `src/process.rs:2639` `process_start_time`, `:2678` `process_stat_pair` | read + parse compositions | stays (thin compositions; inline crate calls at switch) |
| `src/process.rs:1373` `metered_pid_generation` | `GenerationProof` verdict | stays (identity verdict → identity lane) |
| `src/process/view_filesystem.rs:60` `snapshot_leader_is_zombie` | advisory zombie read | stays (verdict; uses crate parse at switch) |
| `src/discovery/pause.rs:3375` `read_task_states`, `:3413` `read_task_samples` | task-dir census loops | stays (policy loops; use crate parsers at switch) |
| `src/process/view_filesystem.rs:98` `Task::live`, `leader_exit.rs:67` `live_nonexiting` | live predicates over parsed fields | stays (predicates; same field mapping) |
| `src/discovery/scan.rs:6285` `target_maps_now_empty` | 1-byte maps probe, `NotFound`→true | stays (exit-proof verdict; open+read via `ProcDir` at switch) |

## 2. Held-dir opens and bounded entry reads → `proc_dir`

| Site | What it needs | Disposition |
|------|---------------|-------------|
| `src/discovery/retained_member.rs:504` `open_proc_dir` | `open(O_RDONLY\|O_DIRECTORY\|O_CLOEXEC\|O_NOFOLLOW)` on a `/proc` dir | port: `ProcDir::open` / `open_at_root` |
| `src/process.rs:1560`–`:1589` dir open inside `open_proc_dir` | same flags on `/proc/{pid}` | port: same (`ProcDir::open`) |
| `src/process.rs:1536` `relative_proc_open` | `openat(O_RDONLY\|O_CLOEXEC\|O_NOFOLLOW)` | port: `ProcDir::open_entry` |
| `src/discovery/retained_member.rs:527` `open_relative` | `openat` nofollow + optional `O_DIRECTORY` | port: `ProcDir::open_entry` / `open_entry_dir` |
| `src/discovery/retained_member.rs:547` `open_follow_relative` | `openat` following (for `exe`) | port: `ProcDir::open_entry_follow` |
| `src/discovery/retained_member.rs:344` `open_maps` | `open_relative(member_dir, "maps")` | port: via `open_entry` |
| `src/process/leader_exit.rs:177` `read_relative` | openat + `take(limit+1)` + UTF-8, `()` error | port: `ProcDir::read_limited` + `read_limited_text` (typed error, same acceptance) |
| `src/process/leader_exit.rs:518` `read_relative_io` | same with `io::Result` | port: same |
| `src/process/view_filesystem.rs:189` `text_at` | spend + openat + `read_bounded` | stays (budget wrapper; mechanism via `read_limited_text` at switch) |
| `src/process/view_filesystem.rs:163` `read_bounded` | budget-charged `take(allowed)` + truncate/UTF-8 rules | stays (budget wrapper; core is `read_limited_text`) |
| `src/process.rs:1637` `read_retained` (+`:1610` `read_maps`, `:1620` `read_mountinfo`) | deadline/liveness-checked 8 KiB-chunk read to EOF with byte bound | stays (policy wrapper; loop core is `read_bounded_to_end`) |
| `src/discovery/member_stop.rs:685` | `ProcPin::read_mountinfo` | stays (via `read_retained` above) |
| `src/process/view_filesystem.rs:893`–`:905` `open_maps`/`open_memory`/`open_executable`/`open_mountinfo` | `File::open` by owned path | stays (path-built opens; `ProcRoot::pid_entry` builds the paths at switch; `mem`/`exe` content mechanisms are other lanes) |
| `src/process.rs:1556` `PidPin::open_proc_dir`, `acquire_proc_dir_with`, `ProcPin` | generation-checked dir acquisition | stays (pins → identity lane; raw open via `ProcDir::open`) |

## 3. `status` fields → `status`

| Site | What it needs | Disposition |
|------|---------------|-------------|
| `src/process/view_filesystem.rs:671`, `:929` | `Tgid:` + trim + `u32` (proof fails on `None`) | port: `status::status_tgid` |
| `src/discovery/retained_member.rs:618`–`:622` | same acceptance | port: same |
| `src/process/leader_exit.rs:254`, `:609` | same acceptance (two read shapes) | port: same |
| `src/pidns.rs:178` `nspid_field` (private) | raw `NSpid:` line finder | port: inside `status::parse_nspid` (kept private) |
| `src/pidns.rs:185` `parse_nspid` | all-or-nothing `Vec<u32>`, nonempty | port: `status::parse_nspid`, verbatim |
| `src/pidns.rs:197` `nspid_is_container_init` | init predicate over parsed values | port: `status::nspid_is_container_init`, verbatim |
| `src/pidns.rs:142` `classify_proc_view` + `read_proc_view_at` (`:202`, takes a `proc_root`) | proc-view classification | stays (policy; `ProcRoot` serves the root param, `parse_nspid` the parse) |
| `src/timing.rs:499` `parse_status_hwm_kb` | `VmHWM:` first token kB | port: `status::parse_status_hwm_kb`, verbatim |
| `src/timing.rs:508` `parse_io_bytes` | `/proc/self/io` `read_bytes`+`write_bytes`, coloned-lines-all rule | port: `status::parse_io_bytes`, verbatim |
| `src/timing.rs:522` `read_proc_file`, `:528` `read_resource_sample`, `:571` `read_peak_rss_kb` | sample compositions | stays (compositions; inline crate parsers at switch) |

## 4. `maps` parse and snapshot reads → `maps`, `maps_read`

| Site | What it needs | Disposition |
|------|---------------|-------------|
| `crates/manifest/src/maps.rs` (whole module) | `Device`+kdev codec, `ObjectKey`, `MapEntry`, `parse_maps`, `executable_file_keys`, `MapIndex`, `Resolved`, `mapped_path`, `resolve` | port: `maps` (typed errors; `executable_keys`, see D5) |
| `crates/discover/src/maps.rs` | re-export of manifest maps | stays (re-export re-points at switch) |
| `src/discovery/scan.rs:8507` `read_maps_bytes_with_buffers` (private) | chunked read + ceiling/entry/io/deadline trim rules | port: same core against `MapsReadBudget` (kept private; behaviour surfaces via the public readers) |
| `src/discovery/scan.rs:8486` `read_maps_with_limits` (private) | trimmed bytes + reasons | port: `maps_read::read_maps_with_limits` (now public; `MapsStop` reasons) |
| `src/discovery/scan.rs:8605` `read_maps_or_refuse`, `:8616` `..._with_buffers`, `:8649` `read_maps_checked` | refuse-whole live snapshot | port: `maps_read` (same names; `MapsReadError`) |
| `src/discovery/scan.rs:8630` `MapsReadLimits` + `LIVE`, `:8443` `MapsReadBuffers`, `:8683` `MapsReadBudget` | limits/buffers/budget trait | port: `maps_read` (same names; + `UnboundedMapsBudget` for one-shot paths) |
| `src/discovery/scan.rs:74`–`:75`, `:233`–`:235` | `MAX_MAPS_BYTES`, `MAX_MAP_ENTRIES`, ceiling texts | port: same names/texts |
| `src/discovery/engine.rs:10475`, `:19503` | `read_maps_or_refuse` (cold + live snapshots) | stays (callers; re-point at switch) |
| `src/discovery/engine.rs:38178` | `read_maps_or_refuse_with_buffers` (sweep) | stays (caller) |
| `src/discovery/identity.rs:325` `read_mountinfo_for_prearm` | test-injection wrapper | stays (test seam) |
| `crates/manifest/src/identity.rs:635` `read_self_maps_key_for_reader`, `:625` `read_self_maps_key_for` | stop-at-match key read (4 KiB chunks, 1 MiB line cap) | port: `maps_read` (same names modulo `self_maps`) |
| `crates/manifest/src/identity.rs:803` `parse_probed_maps_line` (private) | lenient probe line parse + addr containment | port: `maps_read` (stays private; different shape from `parse_maps`, kept; line-level differential lives in-module) |
| `crates/manifest/src/identity.rs:449` `ProbeBudget`, `:465` `UnboundedProbeBudget` | probe budget trait | port: `maps_read` (same names) |
| `src/discovery/identity.rs:472`, `:1781` | raw `/proc/self/maps` reads for the self-mapping probes | stays (probe policy → identity lane; stop-at-match read via `maps_read` at switch) |
| `src/discovery/identity.rs:13555`, `:13560` deleted-marker helpers | `ends_with(" (deleted)")` over app types | stays (3-line helpers over app record types) |
| `src/attach/identity_iter.rs:8399` | `#[cfg(test)]` own-maps shape helper | stays (test-only) |
| `src/discovery/scan.rs:8720` `MapsShadowBudget` | shard sweep policy | stays (sweep policy; implements `MapsReadBudget` at switch) |
| `src/discovery/scan.rs:6501` `duplicate_exec_coverage` etc. | decode policy over `MapEntry` groups | stays (decode policy) |

## 5. `mountinfo` lookups, overlay and table reads → `mountinfo`, `fdinfo`

| Site | What it needs | Disposition |
|------|---------------|-------------|
| `src/discovery/scan.rs:523`–`:591` `read_mountinfo[_with]`, `read_mountinfo_resumable[_with]` | one-shot + resumable table reads | port: `mountinfo` (same names; `MountTableBudget`; `MountReadError`) |
| `src/discovery/scan.rs:899` `read_mountinfo_pass`, `:689` scan, `:792` drain (all private) | stride-charged pass core | port: same core (kept private; behaviour surfaces via the public readers) |
| `src/discovery/scan.rs:597` `MountinfoProgress`, `:640` `MountinfoStep`, `:469` `MountinfoUtf8`, `:673` `mountinfo_stop_parks` | progress/step/validator/park rule | port: same names and visibility (`Stopped` carries `MountStopReason`, see D4) |
| `src/discovery/scan.rs:76`–`:77`, `:105`, `:111`, `:237`–`:239` | byte/entry bounds, 64-line + 8 KiB strides, ceiling texts | port: same names/texts |
| `src/discovery/scan.rs:7191` `unescape_mountinfo_field` (private) | 4-sequence string unescape | port: `mountinfo::unescape_field` (now public) |
| `src/fanotify.rs:690` `unescape_mountinfo` (private) | generic octal byte-exact unescape | port: `mountinfo::unescape_octal` (now public; different shape, kept) |
| `src/discovery/scan.rs:7207` `overlay_row_for`, `:7321` `overlay_upperdir`, `:7333` `overlay_lowerdirs` (private) | covering-row + layer stack parse | port: same names (stay private; exercised via the candidate fns) |
| `src/discovery/scan.rs:7277`–`:7404` lower/upper (rooted) candidates | layer path resolution | port: same names |
| `src/discovery/identity.rs:1301` `mount_super_options` | super-options by mount id | port: `mountinfo::mount_super_options`, verbatim |
| `src/discovery/identity.rs:1270`–`:1296` tmpfs-device super-options | super-options by tmpfs device | port: `mountinfo::mount_super_options_for_tmpfs_device` (row helper stays private, as in-tree) |
| `src/fanotify.rs:680` `parse_mount_identity` (private) | `(mount id, major:minor)` pair | port: `mountinfo::mount_identity_pair` (now public) |
| `src/process.rs:604` `read_view_mountinfo_resumable`, `:684` `read_view_mountinfo`, `:742` `MountTableCache` | parked-slot + generation + cache policy | stays (tier-O policy; pass loop via `mountinfo` at switch) |
| `src/process.rs:701` `mount_table_changed` | POLLPRI change witness | stays (→ identity lane `mount` witness) |
| `src/discovery/scan.rs:9498` `mount_table_read_reason`, `:9503` parse | reason vocabulary round-trip | stays (records vocabulary) |
| `src/discovery/identity.rs:1405` `metered_find_line` | `find_line` + string error | port: via `metered::find_line` (the wrapper inlines at switch) |
| `src/discovery/identity.rs:1326` `filesystem_without_unique_inodes_metered`, `:1421` `file_inodes_are_unique[_metered]` | fdinfo mnt_id + mountinfo super-options proof | stays (proof policy; primitives via `metered`+`mountinfo` at switch) |
| `src/discovery/identity.rs:9930` | `File::open(/proc/self/mountinfo)` + `read_mountinfo` | stays (caller; re-points at switch) |
| `src/fanotify.rs:625` `mounts_for_marks` | mark-locator policy (pseudo skip, overmount index) | stays (mark policy; row parse via `mount_identity_pair` at switch) |
| `src/fanotify.rs:1634` `mount_identity_of_fd` | fdinfo mnt_id (trim shape) + snapshot join + fstat fallback | stays (join policy; strict parse via `fdinfo::fdinfo_mnt_id`, see D2) |
| `crates/manifest/src/identity.rs:163` `fd_mount_id` | fdinfo mnt_id text (strict shape) | port: `fdinfo::fdinfo_mnt_id_text` (I/O stays caller-side) |
| `crates/manifest/src/identity.rs:179` `mapping_file_key_in_mountinfo`, `:222` `is_missing_mount_id_error`, `:37` `MappingFileKey` | mount-resolved key + classifier | stays (→ identity lane) |
| `src/discovery/scan.rs:1662` `preopen_same_mount_ns` | `metadata(/proc/self/ns/mnt)` compare | stays (→ identity lane numbering) |
| `src/attach/image_bank_proof.rs:336` | fdinfo `memlock` line | stays (BPF-map accounting policy) |

## 6. Metered primitives → `metered`

| Site | What it needs | Disposition |
|------|---------------|-------------|
| `src/process/metered_io.rs` (whole module) | `Unproven`, `Native`, `NativeOp`, `native`, `MeteredFile`, `MAX_ROW_BYTES`, `find_line`, `read_record`, `LinkRead`, `readlink_once`, `poll_ready_once`, `fstat`, `pread_once`, `fstatfs`, `stat_path`, `Statx`, `statx_path`, `dirent_names`, `pid_absent`, `syscall_test` | port: `metered` (verbatim; only the two `#[cfg(test)]` app-test hooks are dropped — see below) |
| `src/discovery/identity.rs:1330`, `:1378`, `:1410` | `fstatfs`/`fstat`/`find_line` via `admit` | stays (callers; re-point at switch) |
| `src/process/view_filesystem.rs:230`, `:241` | `read_record`, `MeteredFile::directory`+`getdents`+`dirent_names` | stays (callers) |
| `src/process.rs:1357` | `read_record` for `metered_start_time` | port: `metered::metered_start_time` |
| `src/process/view_filesystem.rs:239` `metered_task_ids`, `:423` `task_ids` | task censuses (metered/getdents vs `read_dir`, 128 cap) | stays (census policy; primitives via `metered` at switch) |
| `src/process/metered_io.rs:435`, `:480` | `#[cfg(test)]` `provider_metadata_read_test::metadata_read()` hooks | dropped (app-test instrumentation; the crate's own `syscall_test` counters cover the same calls) |

## 7. `cgroup` file, namespace links → `cgroup`, `ns`

| Site | What it needs | Disposition |
|------|---------------|-------------|
| `src/app_hint.rs:762` `read_cgroup_text` | `take(65536)` bounded text | port: `cgroup::read_cgroup_text` + `CGROUP_TEXT_LIMIT` |
| `src/discovery/caller_registry.rs:501` `read_cgroup_text` | unbounded text | port: same bounded shape (see D3) |
| `src/app_hint.rs:574` | first `0::` line extraction | port: `cgroup::cgroup_v2_path` |
| `src/scope/inventory_cgroup.rs`, `src/process/cgroup_context.rs` | cgroupfs walks | stays (→ cgroup lane) |
| `src/pidns.rs:83` `parse_pid_ns_link` (private) | `pid:[ino]` strict parse | port: `ns::parse_pid_ns_link` (now public; via generalized `parse_ns_link`) |
| `src/pidns.rs:67` `classify`, `:93` `read_own_pidns_link` | pidns classification | stays (→ identity lane numbering; parse via `ns` at switch) |
| `src/process/view_filesystem.rs:625`, `src/discovery/scan.rs:1665`, `src/attach/detailed_identity.rs:2554` | `metadata(/proc/.../ns/mnt)` dev/ino | stays (→ identity lane; no text parse exists) |
| `src/attach/pid_continuity.rs:878`, `src/discovery/loader.rs:223`, `src/discovery/inventory_coordinator.rs:43356` | `read_link` compare of `ns/time` links | stays (link compare via `metered::readlink_once` at switch; no text parse exists) |

## 8. Deliberately not ported

| Site | Why |
|------|-----|
| `src/app_hint.rs:724` `read_comm` | Hint policy reads `comm` only for select interpreters; no other caller. Stays app-side. |
| `src/app_hint.rs:732`, `:747`, `:756` cmdline prefix reads | argv capture is an app-side privacy decision. This crate offers no `cmdline` reader by design (privacy allowlist). |
| `src/timing.rs:535`–`:543` sysconf tick/page reads | Host environment facts → hostenv lane. |
| `src/discovery/pause.rs:3535` `clock_tick_ns`, `:3550` `boot_ns` | Clock domain facts → hostenv/credit-adjacent. Stays. |
| exe-link opens (`open_follow_relative` consumers, `open_executable`) | The open mechanism ports (`open_entry_follow`); exe *identity* verdicts → identity lane. |
| `/proc/.../mem`, `/proc/.../map_files` opens | Memory/map-file mechanisms → identity lane (`map_files` bridge) and scan policy. |
