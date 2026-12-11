<!-- SPDX-License-Identifier: GPL-3.0-or-later -->
<!-- SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com> -->
# Caller inventory for `scopekit-procfs`

Base: `85a4fb307` (v0.7.2 code). Line numbers are at that revision.
## Method

Line-exact machine-checked inventory. `scripts/check-callers.py` (run
by `tests/callers_closure.rs`) greps every in-tree production `/proc`
reader/parser line and emits one record per match:
`(path, line, enclosing-symbol, kind)` with kind `exact:<label>` (108
replaced-symbol/ported-idiom patterns) or `cover:<token>` /
`cover:ident:<name>` (quoted `/proc`-/`/sys`-domain literals and
`proc_*` identifiers; message prose excluded). Sections 1–8 hold one
row per record with the same tuple plus classification; the checker
asserts set equality both ways on the full tuple, so a second read on
a new line in an already-inventoried function fails without its own
row. There is no function-granular shortcut.

Row grammar (strict, 6 cells):
`| \`path:line\` | \`symbol\` | \`kind\` | target | DISP[ reason] | notes |`.
The checker recomputes the enclosing symbol for the cited line and
requires equality; the kind must equal a record kind for that line;
PORTED/SERVED/SHAPE rows must name a real public item of this crate
(`mod::Item[::Assoc]`, verified against the crate sources, test-only
items excluded); STAYS/OUT/NOT rows use `-` target with a non-empty
reason. Test files and `#[cfg(test)]` spans are covered by TEST
blanket globs (whole-file) with an inline-span exemption and reported
counts; TEST site rows are rejected. The worktree outside the lane
must be clean (base-pinned line numbers); the script greps the
worktree, never git history.

Dispositions: **PORTED** — the item, or the exact inline logic, lives
in this crate now: ported defs, lines inside ported functions (which
move with the port), inline idioms with identical logic (strips,
frames), and consolidated machinery with the absorbing crate item
named. PORTED tolerates the ruled D1–D6 deltas. **SERVED** — external
call site of a same-shape crate item. **SHAPE** — same job,
restructured API: renamed functions, split read+parse, dissolved
dispatch, pid-based→reader-based. **STAYS** — stays in place, with
reason: product-budget drivers, verdicts, validation, seams, knob
reads, probe/diagnostic policy, test-support. **OUT** — another lane
owns it (`mem`, BTF/ebpf, identity, hostenv, heldfile, cgroup,
uprobe-multi, elf). **NOT** — names a domain token but is not
`/proc` work: source tags, placeholder spellings, scrubbers over
arbitrary text. **TEST** — blanket only.

Scope rules: pure verdicts over already-parsed data with no direct
`/proc` contact get no row; unqualifiable method calls (`.resolve`)
and private-parse internals without tracked idioms (match arms,
inline splits) are covered transitively via their tracked boundary
(def/call/read rows); enum-variant uses are tracked only for the read
protocol enums (`NativeOp`, `LinkRead`, `MountinfoStep`,
`MountinfoBound`) — matches on data enums are downstream consumers;
`crates/ebpf` and `crates/ebpf-common` have no `/proc` use.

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

| Site | Symbol | Kind | Target | Disposition | Notes |
|------|--------|------|--------|-------------|-------|

| `src/attach/detailed_identity.rs:2526` | `birth` | `cover:stat` | - | STAYS charged open loop stays; field framed at :2544 row | charged open loop stays; field via start_time_from_stat |
| `src/attach/detailed_identity.rs:2544` | `birth` | `exact:stat-frame` | `stat::parse_stat` | PORTED | stat-frame \| stat::parse_stat (framing) |
| `src/attach/inventory/capture.rs:1939` | `read_leader_stat` | `cover:stat` | - | STAYS read stays std; state+flags+start parsed at :1941 row | read stays std; state+flags+start via parse_stat |
| `src/attach/inventory/capture.rs:1941` | `read_leader_stat` | `exact:stat-frame` | `stat::parse_stat` | PORTED | stat-frame \| stat::parse_stat (framing) |
| `src/attach/inventory/capture.rs:1985` | `poll_custody_with` | `exact:PF_EXITING` | `stat::PF_EXITING` | SHAPE | PF_EXITING \| stat::PF_EXITING |
| `src/attach/inventory/capture.rs:2019` | `<top>` | `exact:PF_EXITING` | `stat::PF_EXITING` | SHAPE | PF_EXITING \| stat::PF_EXITING |
| `src/discovery/engine.rs:10023` | `pid_is_kernel_thread` | `exact:stat_flags_from_stat_text` | `stat::stat_flags_from_stat_text` | SERVED | stat_flags_from_stat_text \| stat::stat_flags_from_stat_text |
| `src/discovery/engine.rs:10024` | `pid_is_kernel_thread` | `exact:PF_KTHREAD` | `stat::PF_KTHREAD` | SERVED | PF_KTHREAD \| stat::PF_KTHREAD |
| `src/discovery/engine.rs:10075` | `newcomer_arrival_possible` | `exact:stat-frame` | `stat::parse_stat` | PORTED | zombie-vs-live-leader rule |
| `src/discovery/engine.rs:10081` | `newcomer_arrival_possible` | `exact:stat_state_is_dead` | `stat::stat_state_is_dead` | SERVED | stat_state_is_dead \| stat::stat_state_is_dead |
| `src/discovery/engine.rs:9771` | `kernel_thread_exclusions_with` | `exact:stat_flags_from_stat_text` | `stat::stat_flags_from_stat_text` | SERVED | stat_flags_from_stat_text \| stat::stat_flags_from_stat_text |
| `src/discovery/engine.rs:9772` | `kernel_thread_exclusions_with` | `exact:PF_KTHREAD` | `stat::PF_KTHREAD` | SERVED | PF_KTHREAD \| stat::PF_KTHREAD |
| `src/discovery/engine.rs:9869` | `cached_user_process_pids` | `exact:stat_flags_from_stat_text` | `stat::stat_flags_from_stat_text` | SERVED | stat_flags_from_stat_text \| stat::stat_flags_from_stat_text |
| `src/discovery/engine.rs:9870` | `cached_user_process_pids` | `exact:PF_KTHREAD` | `stat::PF_KTHREAD` | SERVED | PF_KTHREAD \| stat::PF_KTHREAD |
| `src/discovery/engine.rs:9936` | `pid_is_user_process` | `exact:stat_flags_from_stat_text` | `stat::stat_flags_from_stat_text` | SERVED | stat_flags_from_stat_text \| stat::stat_flags_from_stat_text |
| `src/discovery/engine.rs:9937` | `pid_is_user_process` | `exact:PF_KTHREAD` | `stat::PF_KTHREAD` | SERVED | PF_KTHREAD \| stat::PF_KTHREAD |
| `src/discovery/pause.rs:3390` | `read_task_states` | `exact:parse_task_state` | `stat::parse_task_state` | SERVED | parse_task_state \| stat::parse_task_state |
| `src/discovery/pause.rs:3400` | `parse_task_state` | `exact:parse_task_state` | `stat::parse_task_state` | PORTED | byte-framed state (`close+1 == ' '`) |
| `src/discovery/pause.rs:3401` | `parse_task_state` | `exact:stat-frame` | `stat::parse_stat` | PORTED | stat-frame \| stat::parse_stat (framing) |
| `src/discovery/pause.rs:3428` | `read_task_samples` | `exact:parse_task_state` | `stat::parse_task_state` | SERVED | parse_task_state \| stat::parse_task_state |
| `src/discovery/pause.rs:3429` | `read_task_samples` | `exact:parse_task_start` | `stat::parse_task_start` | SERVED | parse_task_start \| stat::parse_task_start |
| `src/discovery/pause.rs:3522` | `parse_task_start` | `exact:parse_task_start` | `stat::parse_task_start` | PORTED | byte-framed field 22 |
| `src/discovery/pause.rs:3523` | `parse_task_start` | `exact:stat-frame` | `stat::parse_stat` | PORTED | stat-frame \| stat::parse_stat (framing) |
| `src/discovery/retained_member.rs:590` | `parse_stat` | `exact:parse_stat` | `stat::parse_stat` | SHAPE | parse_stat \| stat::parse_stat (byte-oriented StatFields; reshaped) |
| `src/discovery/retained_member.rs:591` | `parse_stat` | `exact:stat-frame` | `stat::parse_stat` | PORTED | byte framing; exact logic in parse_stat |
| `src/discovery/retained_member.rs:601` | `read_task_stat` | `exact:parse_stat` | `stat::parse_stat` | SHAPE | parse_stat \| stat::parse_stat (byte-oriented StatFields; reshaped) |
| `src/discovery/retained_member.rs:610` | `read_relative_stat` | `exact:parse_stat` | `stat::parse_stat` | SHAPE | parse_stat \| stat::parse_stat (byte-oriented StatFields; reshaped) |
| `src/discovery/scan.rs:9022` | `stat_text` | `cover:stat` | - | STAYS (seam default) | `ScanIo` seam default (live read) |
| `src/discovery/scan.rs:9841` | `classify_empty_maps_snapshot` | `exact:stat_flags_from_stat_text` | `stat::stat_flags_from_stat_text` | SERVED | stat_flags_from_stat_text \| stat::stat_flags_from_stat_text |
| `src/discovery/scan.rs:9848` | `classify_empty_maps_snapshot` | `exact:start_time_from_stat` | `stat::start_time_from_stat` | SERVED | start_time_from_stat \| stat::start_time_from_stat |
| `src/discovery/scan.rs:9853` | `classify_empty_maps_snapshot` | `exact:PF_KTHREAD` | `stat::PF_KTHREAD` | SERVED | PF_KTHREAD \| stat::PF_KTHREAD |
| `src/inspect_system/inventory_cgroup.rs:1139` | `collect_with` | `cover:stat` | - | STAYS (closure; read via stat readers) | sweep selection reads |
| `src/process.rs:1359` | `metered_start_time` | `exact:start_time_from_stat` | `stat::start_time_from_stat` | PORTED | start_time_from_stat \| stat::start_time_from_stat (part of the port) |
| `src/process.rs:1584` | `open_proc_dir` | `exact:read_stat_bytes` | `stat::read_stat_bytes` | SHAPE | read_stat_bytes \| inside SHAPE ProcPin::open_proc_dir (rewritten as ProcDir::open) |
| `src/process.rs:1586` | `open_proc_dir` | `exact:start_time_from_stat` | `stat::start_time_from_stat` | SHAPE | start_time_from_stat \| inside SHAPE ProcPin::open_proc_dir (rewritten as ProcDir::open) |
| `src/process.rs:2248` | `tgid_of` | `exact:Tgid-strip` | `status::status_tgid` | SERVED | status read + `Tgid`/`u32` (4th identical site) |
| `src/process.rs:2478` | `leader_exiting_not_zombie` | `exact:start_time_from_stat` | `stat::start_time_from_stat` | SERVED | start_time_from_stat \| stat::start_time_from_stat |
| `src/process.rs:2484` | `leader_exiting_not_zombie` | `exact:stat-frame` | `stat::parse_stat` | PORTED | stat-frame \| stat::parse_stat (framing) |
| `src/process.rs:2489` | `leader_exiting_not_zombie` | `exact:stat_state_is_dead` | `stat::stat_state_is_dead` | SERVED | stat_state_is_dead \| stat::stat_state_is_dead |
| `src/process.rs:2492` | `leader_exiting_not_zombie` | `exact:PF_EXITING` | `stat::PF_EXITING` | SERVED | PF_EXITING \| stat::PF_EXITING |
| `src/process.rs:2492` | `leader_exiting_not_zombie` | `exact:stat_flags_from_stat_text` | `stat::stat_flags_from_stat_text` | SERVED | flags word feeding the PF_EXITING test |
| `src/process.rs:2502` | `read_proc_stat` | `cover:stat` | - | STAYS plain File::open feeding read_stat_bytes; open stays std | |
| `src/process.rs:2503` | `read_proc_stat` | `exact:read_stat_bytes` | `stat::read_stat_bytes` | SERVED | read_stat_bytes \| stat::read_stat_bytes |
| `src/process.rs:2508` | `read_stat_bytes` | `exact:read_stat_bytes` | `stat::read_stat_bytes` | PORTED | 4 KiB first read, `Interrupted` retry, overflow via `read_to_end`, `InvalidData("stat utf8")` |
| `src/process.rs:2547` | `process_is_zombie` | `exact:stat-frame` | `stat::parse_stat` | PORTED | stat-frame \| stat::parse_stat (framing) |
| `src/process.rs:2562` | `process_is_kthread` | `exact:stat_flags_from_stat_text` | `stat::stat_flags_from_stat_text` | SERVED | stat_flags_from_stat_text \| stat::stat_flags_from_stat_text |
| `src/process.rs:2563` | `process_is_kthread` | `exact:PF_KTHREAD` | `stat::PF_KTHREAD` | SERVED | PF_KTHREAD \| stat::PF_KTHREAD |
| `src/process.rs:2569` | `stat_state_is_dead` | `exact:stat_state_is_dead` | `stat::stat_state_is_dead` | PORTED | `Z`/`X`/`x` word test |
| `src/process.rs:2584` | `leader_stat_live` | `exact:stat_state_live_word` | `stat::stat_state_live_word` | SERVED | stat_state_live_word \| stat::stat_state_live_word |
| `src/process.rs:2593` | `stat_state_live_word` | `exact:stat_state_live_word` | `stat::stat_state_live_word` | PORTED | framed single-letter live test |
| `src/process.rs:2594` | `stat_state_live_word` | `exact:stat-frame` | `stat::parse_stat` | PORTED | stat-frame \| stat::parse_stat (framing) |
| `src/process.rs:2602` | `stat_state_live_word` | `exact:stat_state_is_dead` | `stat::stat_state_is_dead` | PORTED | stat_state_is_dead \| stat::stat_state_is_dead (part of the port) |
| `src/process.rs:2616` | `generation_dead` | `exact:stat-frame` | `stat::parse_stat` | PORTED | stat-frame \| stat::parse_stat (framing) |
| `src/process.rs:2622` | `generation_dead` | `exact:stat_state_is_dead` | `stat::stat_state_is_dead` | SERVED | stat_state_is_dead \| stat::stat_state_is_dead |
| `src/process.rs:2641` | `process_start_time` | `exact:start_time_from_stat` | `stat::start_time_from_stat` | SERVED | start_time_from_stat \| stat::start_time_from_stat |
| `src/process.rs:2650` | `stat_pair_from_stat` | `exact:stat_pair_from_stat` | `stat::stat_pair_from_stat` | PORTED | `(start_time, ppid)`, fieldwise independent |
| `src/process.rs:2651` | `stat_pair_from_stat` | `exact:stat-frame` | `stat::parse_stat` | PORTED | stat-frame \| stat::parse_stat (framing) |
| `src/process.rs:2667` | `start_time_from_stat` | `exact:start_time_from_stat` | `stat::start_time_from_stat` | PORTED | start time or `InvalidData("stat starttime")` |
| `src/process.rs:2668` | `start_time_from_stat` | `exact:stat_pair_from_stat` | `stat::stat_pair_from_stat` | PORTED | stat_pair_from_stat \| stat::stat_pair_from_stat (part of the port) |
| `src/process.rs:2682` | `process_stat_pair` | `exact:stat_pair_from_stat` | `stat::stat_pair_from_stat` | SERVED | stat_pair_from_stat \| stat::stat_pair_from_stat |
| `src/process.rs:2687` | `<top>` | `exact:PF_KTHREAD` | `stat::PF_KTHREAD` | PORTED | `0x0020_0000` |
| `src/process.rs:2692` | `stat_flags_from_stat_text` | `exact:stat_flags_from_stat_text` | `stat::stat_flags_from_stat_text` | PORTED | flags `u32` past last `)` |
| `src/process.rs:2693` | `stat_flags_from_stat_text` | `exact:stat-frame` | `stat::parse_stat` | PORTED | stat-frame \| stat::parse_stat (framing) |
| `src/process/leader_exit.rs:196` | `stat_at` | `exact:stat-frame` | `stat::parse_stat` | PORTED | stat-frame \| stat::parse_stat (framing) |
| `src/process/leader_exit.rs:198` | `stat_at` | `exact:start_time_from_stat` | `stat::start_time_from_stat` | SERVED | start_time_from_stat \| stat::start_time_from_stat |
| `src/process/leader_exit.rs:205` | `stat_at` | `exact:stat_flags_from_stat_text` | `stat::stat_flags_from_stat_text` | SERVED | stat_flags_from_stat_text \| stat::stat_flags_from_stat_text |
| `src/process/leader_exit.rs:320` | `past_user_mode` | `exact:PF_EXITING` | `stat::PF_EXITING` | SERVED | PF_EXITING \| stat::PF_EXITING |
| `src/process/leader_exit.rs:566` | `parse_exiting_task` | `exact:stat-frame` | `stat::parse_stat` | PORTED | same triple for the exit proof |
| `src/process/leader_exit.rs:569` | `parse_exiting_task` | `exact:start_time_from_stat` | `stat::start_time_from_stat` | SERVED | start_time_from_stat \| stat::start_time_from_stat |
| `src/process/leader_exit.rs:576` | `parse_exiting_task` | `exact:stat_flags_from_stat_text` | `stat::stat_flags_from_stat_text` | SERVED | stat_flags_from_stat_text \| stat::stat_flags_from_stat_text |
| `src/process/leader_exit.rs:71` | `live_nonexiting` | `exact:PF_EXITING` | `stat::PF_EXITING` | SERVED | PF_EXITING \| stat::PF_EXITING |
| `src/process/leader_exit.rs:9` | `<top>` | `exact:PF_EXITING` | `stat::PF_EXITING` | PORTED | PF_EXITING \| stat::PF_EXITING (canonical in-tree const; ported) |
| `src/process/view_filesystem.rs:109` | `live` | `exact:PF_EXITING` | `stat::PF_EXITING` | SERVED | PF_EXITING \| stat::PF_EXITING |
| `src/process/view_filesystem.rs:15` | `<top>` | `exact:PF_EXITING` | `stat::PF_EXITING` | PORTED | PF_EXITING \| stat::PF_EXITING (same value+type; consolidate) |
| `src/process/view_filesystem.rs:213` | `task_from_stat` | `exact:stat-frame` | `stat::parse_stat` | PORTED | stat-frame \| stat::parse_stat (framing) |
| `src/process/view_filesystem.rs:216` | `task_from_stat` | `exact:start_time_from_stat` | `stat::start_time_from_stat` | SERVED | start_time_from_stat \| stat::start_time_from_stat |
| `src/process/view_filesystem.rs:223` | `task_from_stat` | `exact:stat_flags_from_stat_text` | `stat::stat_flags_from_stat_text` | SERVED | stat_flags_from_stat_text \| stat::stat_flags_from_stat_text |
| `src/process/view_filesystem.rs:230` | `metered_task` | `exact:read_record` | `metered::read_record` | SERVED | read_record + lossy + task_from_stat |
| `src/process/view_filesystem.rs:371` | `metered_cold_closing_proof` | `cover:stat` | - | STAYS stat path spelling for metered_task; open path switches separately | |
| `src/process/view_filesystem.rs:406` | `metered_cold_closing_proof` | `cover:stat` | - | STAYS stat path spelling for metered_task; open path switches separately | |
| `src/process/view_filesystem.rs:67` | `snapshot_leader_is_zombie` | `cover:stat` | - | STAYS advisory open+read; framing switches at :71 row | advisory open+read; framing switches to parse_stat |
| `src/process/view_filesystem.rs:71` | `snapshot_leader_is_zombie` | `exact:stat-frame` | `stat::parse_stat` | PORTED | stat-frame \| stat::parse_stat (framing) |
| `src/process/view_filesystem.rs:829` | `open_before_with_namespace` | `cover:stat` | - | STAYS relative task/stat path spelling; open switches via stat_at | |
| `src/timing.rs:473` | `parse_statm_rss_kb` | `exact:parse_statm_rss_kb` | `stat::parse_statm_rss_kb` | PORTED | statm field 2 × page kB |
| `src/timing.rs:481` | `parse_stat_cpu_ms` | `exact:parse_stat_cpu_ms` | `stat::parse_stat_cpu_ms` | PORTED | utime/stime ticks → ms |
| `src/timing.rs:485` | `parse_stat_cpu_ms` | `exact:stat-frame` | `stat::parse_stat` | PORTED | stat-frame \| stat::parse_stat (framing) |
| `src/timing.rs:522` | `read_proc_file` | `cover:ident:read_proc_file` | - | STAYS (compositions) | sample compositions |
| `src/timing.rs:545` | `read_resource_sample` | `cover:ident:read_proc_file` | - | STAYS local read_to_string wrapper; read stays std | |
| `src/timing.rs:545` | `read_resource_sample` | `cover:self-stat` | - | STAYS statm path for local read; parse switches at exact row on this line | statm path for local read; field parse switches |
| `src/timing.rs:545` | `read_resource_sample` | `exact:parse_statm_rss_kb` | `stat::parse_statm_rss_kb` | SERVED | parse_statm_rss_kb \| stat::parse_statm_rss_kb |
| `src/timing.rs:549` | `read_resource_sample` | `cover:ident:read_proc_file` | - | STAYS local read_to_string wrapper; read stays std | |
| `src/timing.rs:549` | `read_resource_sample` | `cover:self-stat` | - | STAYS stat path for local read; parse switches at exact row on this line | stat path for local read; field parse switches |
| `src/timing.rs:549` | `read_resource_sample` | `exact:parse_stat_cpu_ms` | `stat::parse_stat_cpu_ms` | SERVED | parse_stat_cpu_ms \| stat::parse_stat_cpu_ms |

## 2. Held-dir opens and bounded entry reads

| Site | Symbol | Kind | Target | Disposition | Notes |
|------|--------|------|--------|-------------|-------|

| `crates/discover/src/discover.rs:408` | `read_self_maps` | `cover:self-maps` | - | STAYS read closure; callee parse switches (exact parse_maps rows) | unbounded `std::fs::read` of own maps; switch to bounded read + parse |
| `crates/discover/src/discover.rs:847` | `open` | `cover:proc` | - | OUT (mem mechanism; mem lane) | `/proc/self/mem` open |
| `crates/manifest/src/identity.rs:152` | `mapping_file_key` | `cover:self-mountinfo` | `mountinfo::read_mountinfo` | SHAPE | unbounded `read_to_string` of own mountinfo; switch to bounded table read |
| `src/attach.rs:4667` | `<top>` | `cover:proc` | - | STAYS (validation arithmetic) | fd-path validation length const |
| `src/attach.rs:4673` | `counter_attach_path_is_valid` | `cover:proc` | - | STAYS (validation, not a read) | fd-path prefix check |
| `src/attach/image_query.rs:168` | `query` | `exact:open_proc_dir` | `proc_dir::ProcDir::open` | SHAPE | open_proc_dir \| proc_dir::ProcDir::open/open_at_root |
| `src/attach/image_query.rs:500` | `scan_image` | `exact:open_proc_dir` | `proc_dir::ProcDir::open` | SHAPE | open_proc_dir \| proc_dir::ProcDir::open/open_at_root |
| `src/attach/image_query.rs:542` | `prove_image_absence` | `exact:open_proc_dir` | `proc_dir::ProcDir::open` | SHAPE | open_proc_dir \| proc_dir::ProcDir::open/open_at_root |
| `src/attach/member_stop.rs:454` | `release_pending` | `exact:open_proc_dir` | `proc_dir::ProcDir::open` | SHAPE | open_proc_dir \| proc_dir::ProcDir::open/open_at_root |
| `src/attach/native_retirement.rs:1159` | `held_target_valid_without_copy` | `cover:proc` | - | STAYS (validation, not a read) | fd-path prefix check |
| `src/attach/selected_detailed.rs:1068` | `select_selected_backend` | `exact:open_proc_dir` | `proc_dir::ProcDir::open` | SHAPE | open_proc_dir \| proc_dir::ProcDir::open/open_at_root |
| `src/attach/selected_detailed.rs:499` | `publish` | `exact:open_proc_dir` | `proc_dir::ProcDir::open` | SHAPE | open_proc_dir \| proc_dir::ProcDir::open/open_at_root |
| `src/attach/selected_detailed.rs:688` | `bootstrap` | `exact:open_proc_dir` | `proc_dir::ProcDir::open` | SHAPE | open_proc_dir \| proc_dir::ProcDir::open/open_at_root |
| `src/attach/selected_detailed.rs:751` | `bootstrap` | `exact:open_proc_dir` | `proc_dir::ProcDir::open` | SHAPE | open_proc_dir \| proc_dir::ProcDir::open/open_at_root |
| `src/attach/selected_detailed.rs:895` | `validate` | `exact:open_proc_dir` | `proc_dir::ProcDir::open` | SHAPE | open_proc_dir \| proc_dir::ProcDir::open/open_at_root |
| `src/attach/selected_detailed/baseline.rs:214` | `for_request` | `exact:open_proc_dir` | `proc_dir::ProcDir::open` | SHAPE | open_proc_dir \| proc_dir::ProcDir::open/open_at_root |
| `src/attach/selected_detailed/baseline.rs:409` | `query_native` | `exact:open_proc_dir` | `proc_dir::ProcDir::open` | SHAPE | open_proc_dir \| proc_dir::ProcDir::open/open_at_root |
| `src/attach/selected_detailed/baseline.rs:514` | `query_native` | `exact:open_proc_dir` | `proc_dir::ProcDir::open` | SHAPE | open_proc_dir \| proc_dir::ProcDir::open/open_at_root |
| `src/caller_metadata/runtime/job.rs:408` | `sample_original` | `exact:open_proc_dir` | `proc_dir::ProcDir::open` | SHAPE | open_proc_dir \| proc_dir::ProcDir::open/open_at_root |
| `src/discovery/confirm_shards.rs:346` | `open_maps` | `exact:open_maps` | - | STAYS ShardableIo seam decl (stays); impls switch to ProcDir::open_entry | open_maps \| ShardableIo seam decl (stays); impls switch to ProcDir::open_entry |
| `src/discovery/confirm_shards.rs:613` | `record` | `exact:open_maps` | - | STAYS ShardableIo seam use (stays) | open_maps \| ShardableIo seam use (stays) |
| `src/discovery/engine.rs:10474` | `read_cold_maps_snapshot` | `exact:open_maps` | `proc_dir::ProcDir::open_entry` | SHAPE | open_maps \| proc_dir::ProcDir::open_entry(c"maps") |
| `src/discovery/engine.rs:16149` | `empty` | `cover:proc` | - | STAYS (`PathBuf` default; `ProcRoot` has no borrowed accessor) | default `proc_root` `/proc` |
| `src/discovery/engine.rs:19502` | `read_maps` | `exact:open_maps` | `proc_dir::ProcDir::open_entry` | SHAPE | open_maps \| proc_dir::ProcDir::open_entry(c"maps") |
| `src/discovery/engine.rs:28467` | `learned_held_dentry_unlinked` | `cover:proc` | - | STAYS (unmetered one-shot; `readlink_once` needs an admission policy) | `read_link` of own fd for ` (deleted)` check |
| `src/discovery/identity.rs:13764` | `pin_map_files_fallback` | `exact:open_maps` | `proc_dir::ProcDir::open_entry` | SHAPE | open_maps \| proc_dir::ProcDir::open_entry(c"maps") |
| `src/discovery/identity.rs:2925` | `attach_path_for` | `cover:proc` | - | STAYS (diagnostic rendering) | fd-path display construction |
| `src/discovery/member_stop.rs:1725` | `settle_member` | `exact:open_proc_dir` | `proc_dir::ProcDir::open` | SHAPE | open_proc_dir \| proc_dir::ProcDir::open/open_at_root |
| `src/discovery/member_stop.rs:685` | `member_mount_devices` | `exact:read_mountinfo` | - | STAYS (via `read_retained`) | `ProcPin::read_mountinfo` |
| `src/discovery/member_stop.rs:882` | `intake_member_stop` | `exact:open_proc_dir` | `proc_dir::ProcDir::open` | SHAPE | open_proc_dir \| proc_dir::ProcDir::open/open_at_root |
| `src/discovery/retained_member.rs:155` | `acquire` | `exact:open_proc_dir` | `proc_dir::ProcDir::open` | SHAPE | open_proc_dir \| proc_dir::ProcDir::open/open_at_root |
| `src/discovery/retained_member.rs:329` | `read_exe_identity` | `exact:open_follow_relative` | `proc_dir::ProcDir::open_entry_follow` | SHAPE | open_follow_relative \| proc_dir::ProcDir::open_entry_follow |
| `src/discovery/retained_member.rs:344` | `open_maps` | `exact:open_maps` | `proc_dir::ProcDir::open_entry` | SHAPE | `open_relative(member_dir, "maps")` |
| `src/discovery/retained_member.rs:351` | `open_maps` | `exact:open_relative` | `proc_dir::ProcDir::open_entry` | SHAPE | open_relative \| proc_dir::ProcDir::open_entry/open_entry_dir |
| `src/discovery/retained_member.rs:366` | `open_map_files_dir` | `exact:open_proc_dir` | `proc_dir::ProcDir::open` | SHAPE | open_proc_dir \| proc_dir::ProcDir::open/open_at_root |
| `src/discovery/retained_member.rs:401` | `open_map_files_dir_with_opener` | `exact:open_relative` | `proc_dir::ProcDir::open_entry` | SHAPE | open_relative \| proc_dir::ProcDir::open_entry/open_entry_dir |
| `src/discovery/retained_member.rs:411` | `stat_map_file` | `exact:open_proc_dir` | `proc_dir::ProcDir::open` | SHAPE | open_proc_dir \| proc_dir::ProcDir::open/open_at_root |
| `src/discovery/retained_member.rs:492` | `member_path` | `cover:task` | `proc_dir::ProcRoot::pid_entry` | SERVED | root/pid join via `pid_entry`; task suffix stays inline |
| `src/discovery/retained_member.rs:496` | `member_stat_path` | `cover:task` | `proc_dir::ProcRoot::pid_entry` | SERVED | root/pid join via `pid_entry`; task suffix stays inline |
| `src/discovery/retained_member.rs:500` | `tid_proc_path` | `cover:proc` | `proc_dir::ProcRoot::pid_dir` | SERVED | `/proc/{tid}` builder |
| `src/discovery/retained_member.rs:504` | `open_proc_dir` | `exact:open_proc_dir` | `proc_dir::ProcDir::open` | SHAPE | `open(O_RDONLY\ \| O_DIRECTORY\ \| O_CLOEXEC\ \| O_NOFOLLOW)` |
| `src/discovery/retained_member.rs:527` | `open_relative` | `exact:open_relative` | `proc_dir::ProcDir::open_entry` | SHAPE | `openat` nofollow + optional `O_DIRECTORY` |
| `src/discovery/retained_member.rs:547` | `open_follow_relative` | `exact:open_follow_relative` | `proc_dir::ProcDir::open_entry_follow` | SHAPE | `openat` following (for `exe`) |
| `src/discovery/retained_member.rs:606` | `read_relative_stat` | `exact:open_relative` | `proc_dir::ProcDir::open_entry` | SHAPE | open_relative \| proc_dir::ProcDir::open_entry/open_entry_dir |
| `src/discovery/retained_member.rs:615` | `read_relative_tgid` | `exact:open_relative` | `proc_dir::ProcDir::open_entry` | SHAPE | open_relative \| proc_dir::ProcDir::open_entry/open_entry_dir |
| `src/discovery/scan.rs:8955` | `open_maps` | `exact:open_maps` | - | STAYS ScanIo seam decl (stays); impls switch to ProcDir::open_entry | open_maps \| ScanIo seam decl (stays); impls switch to ProcDir::open_entry |
| `src/discovery/scan.rs:9221` | `open_maps` | `exact:open_maps` | - | STAYS ProcScanIo seam impl (stays); inner opens switch | open_maps \| ProcScanIo seam impl (stays); inner opens switch |
| `src/discovery/scan.rs:9229` | `open_maps` | `exact:open_maps` | `proc_dir::ProcDir::open_entry` | SHAPE | open_maps \| proc_dir::ProcDir::open_entry(c"maps") |
| `src/discovery/scan.rs:9231` | `open_maps` | `exact:open_maps` | `proc_dir::ProcDir::open_entry` | SHAPE | open_maps \| proc_dir::ProcDir::open_entry(c"maps") |
| `src/discovery/scan.rs:9713` | `acquire_scan_maps` | `exact:open_maps` | - | STAYS ScanIo seam use (stays) | open_maps \| ScanIo seam use (stays) |
| `src/discovery/scan.rs:9793` | `acquire_cold_survivor_maps` | `exact:open_maps` | - | STAYS ScanIo seam use (stays) | open_maps \| ScanIo seam use (stays) |
| `src/discovery/sweep_attribution.rs:1348` | `allowance` | `cover:proc` | - | STAYS (fd census; no crate API) | `read_dir(/proc/self/fd)` census |
| `src/discovery/sweep_attribution.rs:2387` | `maps` | `exact:open_maps` | - | STAYS ShardableIo seam use (stays) | open_maps \| ShardableIo seam use (stays) |
| `src/discovery/sweep_attribution.rs:2559` | `open_maps` | `exact:open_maps` | - | STAYS OsConfirmIo seam impl (stays); inner opens switch | open_maps \| OsConfirmIo seam impl (stays); inner opens switch |
| `src/discovery/sweep_attribution.rs:2563` | `open_maps` | `exact:open_maps` | `proc_dir::ProcDir::open_entry` | SHAPE | open_maps \| proc_dir::ProcDir::open_entry(c"maps") |
| `src/discovery/unbound_exe.rs:110` | `open_proc_exe_link` | `cover:exe` | - | STAYS (shape check, not a read) | `/proc/<pid>/exe` spelling validation |
| `src/discovery/unbound_exe.rs:110` | `open_proc_exe_link` | `cover:proc` | - | STAYS (shape check, not a read) | `/proc/<pid>/exe` spelling validation |
| `src/discovery/unbound_exe.rs:170` | `maps_identity_of_open_file` | `cover:self-maps` | `maps::parse_maps` | SHAPE | unbounded `read_to_string` of own maps; switch to bounded read + parse |
| `src/doctor.rs:1504` | `self_probe_anchor` | `cover:self-maps` | - | STAYS maps read; parse switches at :1519 row | `read` of own maps for the self probe; parse switches |
| `src/metrics/selected_detail_driver.rs:182` | `resolve_selection` | `exact:open_proc_dir` | `proc_dir::ProcDir::open` | SHAPE | open_proc_dir \| proc_dir::ProcDir::open/open_at_root |
| `src/pidns.rs:250` | `numbering_from` | `cover:ident:read_proc_view_at` | - | STAYS (product verdict over the read) | view classification via `read_proc_view_at` |
| `src/process.rs:1536` | `relative_proc_open` | `exact:relative_proc_open` | `proc_dir::ProcDir::open_entry` | SHAPE | restructured onto ProcDir::open_entry (receiver + error type differ) |
| `src/process.rs:1556` | `open_proc_dir` | `exact:open_proc_dir` | `proc_dir::ProcDir::open` | SHAPE | generation-checked dir acquisition |
| `src/process.rs:1583` | `open_proc_dir` | `exact:relative_proc_open` | `proc_dir::ProcDir::open_entry` | SHAPE | relative_proc_open \| proc_dir::ProcDir::open_entry family |
| `src/process.rs:1620` | `read_mountinfo` | `exact:read_mountinfo` | - | STAYS deadline/liveness-checked policy wrapper; core open switches | deadline/liveness-checked 8 KiB-chunk read to EOF with byte bound |
| `src/process.rs:1649` | `read_retained` | `exact:relative_proc_open` | `proc_dir::ProcDir::open_entry` | SHAPE | relative_proc_open \| proc_dir::ProcDir::open_entry family |
| `src/process/cgroup_context.rs:74` | `open_membership` | `exact:relative_proc_open` | `proc_dir::ProcDir::open_entry` | SHAPE | relative_proc_open \| proc_dir::ProcDir::open_entry family |
| `src/process/leader_exit.rs:177` | `read_relative` | `exact:read_relative` | `proc_dir::read_limited_text` | SHAPE | read_relative \| proc_dir::read_limited_text (bounded-reader mechanism ported) |
| `src/process/leader_exit.rs:182` | `read_relative` | `exact:relative_proc_open` | `proc_dir::ProcDir::open_entry` | SHAPE | relative_proc_open \| proc_dir::ProcDir::open_entry family |
| `src/process/leader_exit.rs:195` | `stat_at` | `exact:read_relative` | `proc_dir::read_limited_text` | SHAPE | read_relative \| proc_dir::read_limited_text (bounded-reader mechanism ported) |
| `src/process/leader_exit.rs:236` | `tasks` | `cover:proc` | - | STAYS (fd-relative task census; no crate API) | `read_dir` of `/proc/self/fd/N/task` |
| `src/process/leader_exit.rs:243` | `hinted_member` | `cover:stat` | - | STAYS (relative path; the open switches via `stat_at`) | relative `task/{tid}/stat` construction |
| `src/process/leader_exit.rs:248` | `open_member` | `exact:relative_proc_open` | `proc_dir::ProcDir::open_entry` | SHAPE | relative_proc_open \| proc_dir::ProcDir::open_entry family |
| `src/process/leader_exit.rs:254` | `member_tgid` | `exact:read_relative` | `proc_dir::read_limited_text` | SHAPE | read_relative \| proc_dir::read_limited_text (bounded-reader mechanism ported) |
| `src/process/leader_exit.rs:287` | `leader_exit_observation` | `exact:open_proc_dir` | `proc_dir::ProcDir::open` | SHAPE | open_proc_dir \| proc_dir::ProcDir::open/open_at_root |
| `src/process/leader_exit.rs:518` | `read_relative_io` | `exact:read_relative_io` | `proc_dir::read_limited_text` | SHAPE | read_relative_io \| proc_dir::read_limited_text (bounded-reader mechanism ported) |
| `src/process/leader_exit.rs:595` | `leader` | `exact:read_relative_io` | `proc_dir::read_limited_text` | SHAPE | read_relative_io \| proc_dir::read_limited_text (bounded-reader mechanism ported) |
| `src/process/leader_exit.rs:605` | `member` | `exact:read_relative_io` | `proc_dir::read_limited_text` | SHAPE | read_relative_io \| proc_dir::read_limited_text (bounded-reader mechanism ported) |
| `src/process/leader_exit.rs:609` | `task_tgid` | `exact:read_relative_io` | `proc_dir::read_limited_text` | SHAPE | read_relative_io \| proc_dir::read_limited_text (bounded-reader mechanism ported) |
| `src/process/leader_exit.rs:637` | `final_exit_in_progress` | `exact:open_proc_dir` | `proc_dir::ProcDir::open` | SHAPE | open_proc_dir \| proc_dir::ProcDir::open/open_at_root |
| `src/process/view_filesystem.rs:160` | `fd_path` | `cover:proc` | - | STAYS (internal helper; subsumed by held fds at switch) | `/proc/self/fd/N/suffix` path building |
| `src/process/view_filesystem.rs:197` | `text_at` | `exact:relative_proc_open` | `proc_dir::ProcDir::open_entry` | SHAPE | relative_proc_open \| proc_dir::ProcDir::open_entry family |
| `src/process/view_filesystem.rs:816` | `open_before_with_namespace` | `exact:open_proc_dir` | `proc_dir::ProcDir::open` | SHAPE | open_proc_dir \| proc_dir::ProcDir::open/open_at_root |
| `src/process/view_filesystem.rs:839` | `open_before_with_namespace` | `exact:relative_proc_open` | `proc_dir::ProcDir::open_entry` | SHAPE | relative_proc_open \| proc_dir::ProcDir::open_entry family |
| `src/process/view_filesystem.rs:889` | `owned_path` | `cover:proc` | - | STAYS (view path policy; numeric side via `ProcRoot`; `mem`/`exe` content are other lanes) | cold-fd vs numeric path builds + `File::open` |
| `src/process/view_filesystem.rs:893` | `open_maps` | `exact:open_maps` | `proc_dir::ProcDir::open_entry` | SHAPE | open_maps \| proc_dir::ProcDir::open_entry(c"maps") |
| `src/run.rs:1694` | `open_own_fd_enumeration` | `cover:proc` | - | STAYS (raw getdents loop stays) | `/proc/self/fd` path const for enumeration |
| `src/scope/inventory_cgroup.rs:1072` | `sample_inner` | `exact:open_relative` | - | STAYS cgroup-tree walker (different function; not replaced) | open_relative \| cgroup-tree walker (different function; not replaced) |
| `src/scope/inventory_cgroup.rs:593` | `open_relative` | `exact:open_relative` | - | STAYS cgroup-tree walker open_relative (different function; not replaced) | open_relative \| cgroup-tree walker open_relative (different function; not replaced) |
| `src/scope/inventory_cgroup.rs:662` | `validate` | `exact:open_relative` | - | STAYS cgroup-tree walker (different function; not replaced) | open_relative \| cgroup-tree walker (different function; not replaced) |
| `src/scope/inventory_cgroup.rs:776` | `walk_inner` | `exact:open_relative` | - | STAYS cgroup-tree walker (different function; not replaced) | open_relative \| cgroup-tree walker (different function; not replaced) |
| `src/scope/inventory_cgroup.rs:994` | `walk_inner` | `exact:open_relative` | - | STAYS cgroup-tree walker (different function; not replaced) | open_relative \| cgroup-tree walker (different function; not replaced) |

## 3. `status`/`io` fields

| Site | Symbol | Kind | Target | Disposition | Notes |
|------|--------|------|--------|-------------|-------|

| `crates/discover/src/isolation.rs:872` | `read_fence_context` | `cover:self-status` | - | STAYS status read; Threads parse switches at :876 row | status read; Threads parse switches |
| `crates/discover/src/isolation.rs:876` | `read_fence_context` | `exact:Threads-strip` | `status::status_threads` | PORTED | trim + `u32` |
| `crates/discover/src/main.rs:26` | `active_caps` | `cover:self-status` | - | STAYS (discover fail-open policy; per-field acceptance matches `status_cap_eff`) | 4-prefix OR over all lines, `seen == 4`, fail-open `MAX` |
| `src/caps.rs:328` | `parse_cap_eff` | `exact:CapEff-strip` | `status::status_cap_eff` | PORTED | `CapEff:` + trim + hex `u64` |
| `src/discovery/caller_registry.rs:601` | `capture_launcher_chain` | `exact:nspid_is_container_init` | `status::nspid_is_container_init` | SERVED | nspid_is_container_init \| status::nspid_is_container_init |
| `src/discovery/caller_registry.rs:658` | `capture_launcher_chain` | `exact:nspid_is_container_init` | `status::nspid_is_container_init` | SERVED | nspid_is_container_init \| status::nspid_is_container_init |
| `src/discovery/caller_registry.rs:762` | `status_nspid` | `cover:status` | - | STAYS (composition) | status read + `parse_nspid` |
| `src/discovery/caller_registry.rs:764` | `status_nspid` | `exact:parse_nspid` | `status::parse_nspid` | SERVED | parse_nspid \| status::parse_nspid |
| `src/discovery/inventory_workload.rs:719` | `peak_rss_bytes` | `cover:self-status` | - | STAYS (test-supporting; callers only in tests) | `VmHWM` via `starts_with` + `expect`s |
| `src/discovery/retained_member.rs:620` | `read_relative_tgid` | `exact:Tgid-strip` | `status::status_tgid` | PORTED | same acceptance |
| `src/doctor.rs:773` | `read_cap_eff` | `cover:self-status` | - | STAYS status read; CapEff parse switches at :777 row | status read; CapEff parse switches |
| `src/doctor.rs:777` | `read_cap_eff` | `exact:CapEff-strip` | `status::status_cap_eff` | PORTED | identical acceptance, own error wrap |
| `src/memory_counters.rs:685` | `for_inventory` | `exact:self_rss_hwm_kb` | `status::status_rss_hwm_kb` | SHAPE | self_rss_hwm_kb \| read /proc/self/status + status::status_rss_hwm_kb |
| `src/memory_counters.rs:877` | `baseline_rss_if_diagnostics` | `exact:self_rss_hwm_kb` | `status::status_rss_hwm_kb` | SHAPE | self_rss_hwm_kb \| read /proc/self/status + status::status_rss_hwm_kb |
| `src/memory_counters.rs:908` | `self_rss_hwm_kb` | `exact:self_rss_hwm_kb` | `status::status_rss_hwm_kb` | SHAPE | self_rss_hwm_kb \| read /proc/self/status + status::status_rss_hwm_kb |
| `src/memory_counters.rs:909` | `self_rss_hwm_kb` | `cover:self-status` | `status::status_rss_hwm_kb` | SHAPE | status read; rss/hwm parse switches |
| `src/pidns.rs:162` | `classify_proc_view` | `exact:nspid_field` | - | STAYS needs raw NSpid text; crate serves parsed Vec<u32> (consider pub nspid_field) | nspid_field \| needs raw NSpid text; crate serves parsed Vec<u32> (consider pub nspid_field) |
| `src/pidns.rs:178` | `nspid_field` | `exact:nspid_field` | `status::parse_nspid` | PORTED | raw `NSpid:` line finder |
| `src/pidns.rs:185` | `parse_nspid` | `exact:parse_nspid` | `status::parse_nspid` | PORTED | all-or-nothing `Vec<u32>`, nonempty |
| `src/pidns.rs:186` | `parse_nspid` | `exact:nspid_field` | `status::parse_nspid` | PORTED | nspid_field \| status::nspid_field (private) (part of the port) |
| `src/pidns.rs:197` | `nspid_is_container_init` | `exact:nspid_is_container_init` | `status::nspid_is_container_init` | PORTED | init predicate over parsed values |
| `src/pidns.rs:202` | `read_proc_view_at` | `cover:ident:read_proc_view_at` | - | STAYS (policy; `ProcRoot` + `parse_nspid`) | proc-view classification (+ root param) |
| `src/process.rs:2245` | `tgid_of` | `cover:status` | - | STAYS status read; Tgid parse switches at :2248 row | status read; Tgid parse switches |
| `src/process/leader_exit.rs:256` | `member_tgid` | `exact:Tgid-strip` | `status::status_tgid` | PORTED | same acceptance (two read shapes) |
| `src/process/leader_exit.rs:611` | `task_tgid` | `exact:Tgid-strip` | `status::status_tgid` | PORTED | Tgid-strip \| status::status_tgid |
| `src/process/view_filesystem.rs:680` | `validate_with` | `exact:Tgid-strip` | `status::status_tgid` | PORTED | Tgid-strip \| status::status_tgid |
| `src/process/view_filesystem.rs:932` | `mapped_file_metadata` | `exact:Tgid-strip` | `status::status_tgid` | PORTED | Tgid-strip \| status::status_tgid |
| `src/run.rs:9022` | `capture_memory_lens` | `exact:self_rss_hwm_kb` | `status::status_rss_hwm_kb` | SHAPE | self_rss_hwm_kb \| read /proc/self/status + status::status_rss_hwm_kb |
| `src/timing.rs:499` | `parse_status_hwm_kb` | `exact:parse_status_hwm_kb` | `status::parse_status_hwm_kb` | PORTED | `VmHWM:` first token kB |
| `src/timing.rs:508` | `parse_io_bytes` | `exact:parse_io_bytes` | `status::parse_io_bytes` | PORTED | `/proc/self/io`, coloned-lines-all rule |
| `src/timing.rs:554` | `read_resource_sample` | `exact:parse_io_bytes` | `status::parse_io_bytes` | SERVED | parse_io_bytes \| status::parse_io_bytes |
| `src/timing.rs:578` | `read_peak_rss_kb` | `cover:ident:read_proc_file` | - | STAYS local read_to_string wrapper; read stays std | |
| `src/timing.rs:578` | `read_peak_rss_kb` | `cover:self-status` | - | STAYS status path for local read; parse switches at exact row on this line | status path for local read; field parse switches |
| `src/timing.rs:578` | `read_peak_rss_kb` | `exact:parse_status_hwm_kb` | `status::parse_status_hwm_kb` | SERVED | parse_status_hwm_kb \| status::parse_status_hwm_kb |
| `src/uretprobe_hazard.rs:134` | `current` | `cover:self-status` | - | STAYS shared read; cap/seccomp/filters parses switch at own rows | shared read; cap/seccomp/filters parses switch at own rows |
| `src/uretprobe_hazard.rs:149` | `current` | `exact:Seccomp_filters-strip` | `status::status_seccomp_filters` | PORTED | trim + `u64` |
| `src/uretprobe_hazard.rs:446` | `parse_seccomp_mode` | `exact:Seccomp-strip` | `status::status_seccomp_value` | SHAPE | `Seccomp:` trimmed value → 0/1/2/unknown-`Filter` enum |
| `src/uretprobe_hazard.rs:613` | `current` | `cover:self-status` | - | STAYS status read; CapEff parse switches at :652 row | status read; CapEff parse switches |
| `src/uretprobe_hazard.rs:652` | `parse_cap_eff` | `exact:CapEff-strip` | `status::status_cap_eff` | PORTED | CapEff-strip \| status::status_cap_eff |
| `src/discovery/d4_zombie_cells.rs` | `State:` scan, test liveness poll | TEST (blanket) |

## 4. `maps` parse and snapshot reads

| Site | Symbol | Kind | Target | Disposition | Notes |
|------|--------|------|--------|-------------|-------|

| `crates/bpf-multi/src/lib.rs:567` | `own_function_offset` | `cover:self-maps` | - | OUT → uprobe-multi lane (attach-path leniency) | str 5-field split, skip-malformed, exe-link path |
| `crates/bpf-multi/src/lib.rs:568` | `own_function_offset` | `cover:proc` | - | OUT → uprobe-multi lane (attach-path leniency) | str 5-field split, skip-malformed, exe-link path |
| `crates/discover/src/discover.rs:1423` | `selection_bracket` | `exact:MapIndex::new` | `maps::MapIndex::new` | SERVED | index comparisons |
| `crates/discover/src/discover.rs:1426` | `selection_bracket` | `exact:MapIndex::new` | `maps::MapIndex::new` | SERVED | MapIndex::new \| maps::MapIndex::new |
| `crates/discover/src/discover.rs:1914` | `stable_selection_maps_with_probe` | `exact:ObjectKey::of` | `maps::ObjectKey::of` | SERVED | ObjectKey::of \| maps::ObjectKey::of |
| `crates/discover/src/discover.rs:1924` | `stable_selection_maps_with_probe` | `exact:ObjectKey::of` | `maps::ObjectKey::of` | SERVED | ObjectKey::of \| maps::ObjectKey::of |
| `crates/discover/src/discover.rs:255` | `discover_with_budget` | `exact:ObjectKey::of` | `maps::ObjectKey::of` | SERVED | ObjectKey::of \| maps::ObjectKey::of |
| `crates/discover/src/discover.rs:293` | `discover_with_budget` | `exact:ObjectKey::of` | `maps::ObjectKey::of` | SERVED | ObjectKey::of \| maps::ObjectKey::of |
| `crates/discover/src/discover.rs:299` | `discover_with_budget` | `exact:ObjectKey::of` | `maps::ObjectKey::of` | SERVED | ObjectKey::of \| maps::ObjectKey::of |
| `crates/discover/src/discover.rs:364` | `discover_with_budget` | `cover:self-maps` | - | STAYS read closure; callee parse switches (exact rows) | |
| `crates/discover/src/discover.rs:417` | `read_self_maps_with` | `exact:parse_maps` | `maps::parse_maps` | SERVED | parse_maps \| maps::parse_maps |
| `crates/discover/src/discover.rs:418` | `read_self_maps_with` | `exact:MapIndex::new` | `maps::MapIndex::new` | SERVED | MapIndex::new \| maps::MapIndex::new |
| `crates/discover/src/discover.rs:427` | `validated_map_index` | `exact:MapIndex::new` | `maps::MapIndex::new` | SERVED | MapIndex::new \| maps::MapIndex::new |
| `crates/discover/src/discover.rs:458` | `provenance_objects` | `exact:ObjectKey::of` | `maps::ObjectKey::of` | SERVED | ObjectKey::of \| maps::ObjectKey::of |
| `crates/discover/src/discover.rs:486` | `provenance_objects` | `exact:ObjectKey::of` | `maps::ObjectKey::of` | SERVED | ObjectKey::of \| maps::ObjectKey::of |
| `crates/discover/src/maps.rs:7` | `<top>` | `exact:maps-reexport` | - | STAYS (re-export re-points) | re-export of manifest maps |
| `crates/manifest/src/identity.rs:449` | `<top>` | `exact:maps-budget-types-def` | `maps_read::ProbeBudget` | PORTED | probe budget trait |
| `crates/manifest/src/identity.rs:465` | `<top>` | `exact:maps-budget-types-def` | `maps_read::UnboundedProbeBudget` | PORTED | maps-budget-types-def \| maps_read::* (same item) |
| `crates/manifest/src/identity.rs:599` | `kernel_maps_key_for` | `exact:read_self_maps_key_for` | `maps_read::read_self_maps_key_for` | SERVED | key read via the ported reader |
| `crates/manifest/src/identity.rs:625` | `read_self_maps_key_for` | `exact:read_self_maps_key_for` | `maps_read::read_self_maps_key_for` | PORTED | stop-at-match key read over own maps |
| `crates/manifest/src/identity.rs:626` | `read_self_maps_key_for` | `cover:self-maps` | `maps_read::read_self_maps_key_for` | PORTED | open identical in the port (part of the port) |
| `crates/manifest/src/identity.rs:627` | `read_self_maps_key_for` | `exact:read_self_maps_key_for_reader` | `maps_read::read_self_maps_key_for_reader` | PORTED | delegate to the reader core (part of the port) |
| `crates/manifest/src/identity.rs:635` | `read_self_maps_key_for_reader` | `exact:read_self_maps_key_for_reader` | `maps_read::read_self_maps_key_for_reader` | PORTED | stop-at-match key read (4 KiB chunks, 1 MiB line cap) |
| `crates/manifest/src/identity.rs:665` | `read_self_maps_key_for_reader` | `exact:parse_probed_maps_line` | `maps_read::read_self_maps_key_for_reader` | PORTED | private probe-line parse; consolidated into the reader core |
| `crates/manifest/src/identity.rs:673` | `read_self_maps_key_for_reader` | `exact:parse_probed_maps_line` | `maps_read::read_self_maps_key_for_reader` | PORTED | private probe-line parse; consolidated into the reader core |
| `crates/manifest/src/identity.rs:803` | `parse_probed_maps_line` | `exact:parse_probed_maps_line` | `maps_read::read_self_maps_key_for_reader` | PORTED | lenient probe line parse + addr containment |
| `crates/manifest/src/maps.rs:11` | `<top>` | `exact:maps-types-def` | `maps::Device` | PORTED | maps-types-def \| maps::* (same item) |
| `crates/manifest/src/maps.rs:190` | `<top>` | `exact:maps-types-def` | `maps::MappedPath` | PORTED | maps-types-def \| maps::* (same item) |
| `crates/manifest/src/maps.rs:196` | `<top>` | `exact:maps-types-def` | `maps::Resolved` | PORTED | maps-types-def \| maps::* (same item) |
| `crates/manifest/src/maps.rs:210` | `<top>` | `exact:maps-types-def` | `maps::InvalidMapSnapshot` | PORTED | maps-types-def \| maps::* (same item) |
| `crates/manifest/src/maps.rs:241` | `<top>` | `exact:maps-types-def` | `maps::MapIndex` | PORTED | maps-types-def \| maps::* (same item) |
| `crates/manifest/src/maps.rs:293` | `mapped_path` | `exact:mapped_path` | `maps::mapped_path` | PORTED | mapped_path \| maps::mapped_path |
| `crates/manifest/src/maps.rs:324` | `resolved_for` | `exact:mapped_path` | `maps::mapped_path` | PORTED | mapped_path \| maps::mapped_path (part of the port) |
| `crates/manifest/src/maps.rs:337` | `resolve` | `exact:maps-resolve` | `maps::resolve` | PORTED | maps-resolve \| maps::resolve |
| `crates/manifest/src/maps.rs:338` | `resolve` | `exact:MapIndex::new` | `maps::MapIndex::new` | PORTED | MapIndex::new \| maps::MapIndex::new (part of the port) |
| `crates/manifest/src/maps.rs:55` | `<top>` | `exact:maps-types-def` | `maps::ObjectKey` | PORTED | maps-types-def \| maps::* (same item) |
| `crates/manifest/src/maps.rs:70` | `<top>` | `exact:maps-types-def` | `maps::MapEntry` | PORTED | maps-types-def \| maps::* (same item) |
| `crates/manifest/src/maps.rs:82` | `parse_maps` | `exact:parse_maps` | `maps::parse_maps` | PORTED | parse_maps \| maps::parse_maps |
| `crates/manifest/src/maps.rs:95` | `executable_file_keys` | `exact:executable_file_keys` | `maps::executable_keys` | SHAPE | executable_file_keys \| maps::executable_keys (renamed, ObjectKey elements) |
| `src/attach/image_query.rs:691` | `parse_absence_maps` | `exact:parse_maps` | `maps::parse_maps` | SERVED | maps parse |
| `src/attach/image_query.rs:711` | `read_parsed_maps_with` | `exact:parse_maps` | `maps::parse_maps` | SERVED | parse_maps \| maps::parse_maps |
| `src/discovery/confirm_shards.rs:151` | `witness_overlay_refused` | `exact:ObjectKey::of` | `maps::ObjectKey::of` | SERVED | ObjectKey::of \| maps::ObjectKey::of |
| `src/discovery/elf_needed.rs:136` | `kdev_key` | `exact:Device::from_kdev` | `maps::Device::from_kdev` | SERVED | Device::from_kdev \| maps::Device::from_kdev |
| `src/discovery/engine.rs:10168` | `select_rotation_candidates` | `exact:ObjectKey::of` | `maps::ObjectKey::of` | SERVED | ObjectKey::of \| maps::ObjectKey::of |
| `src/discovery/engine.rs:10240` | `select_fresh_first_candidates` | `exact:ObjectKey::of` | `maps::ObjectKey::of` | SERVED | ObjectKey::of \| maps::ObjectKey::of |
| `src/discovery/engine.rs:10417` | `sweep_process_maps` | `cover:maps` | - | STAYS (openers; paths via `ProcRoot`) | maps open closures |
| `src/discovery/engine.rs:10475` | `read_cold_maps_snapshot` | `exact:read_maps_or_refuse` | `maps_read::read_maps_or_refuse` | SERVED | cold/live/sweep snapshots |
| `src/discovery/engine.rs:14867` | `executable_map_snapshot` | `exact:ObjectKey::of` | `maps::ObjectKey::of` | SERVED | ObjectKey::of \| maps::ObjectKey::of |
| `src/discovery/engine.rs:14889` | `loader_map_snapshot` | `exact:ObjectKey::of` | `maps::ObjectKey::of` | SERVED | ObjectKey::of \| maps::ObjectKey::of |
| `src/discovery/engine.rs:15746` | `same_object_remapped` | `exact:ObjectKey::of` | `maps::ObjectKey::of` | SERVED | ObjectKey::of \| maps::ObjectKey::of |
| `src/discovery/engine.rs:15921` | `mapped_object` | `exact:ObjectKey::of` | `maps::ObjectKey::of` | SERVED | ObjectKey::of \| maps::ObjectKey::of |
| `src/discovery/engine.rs:19503` | `read_maps` | `exact:read_maps_or_refuse` | `maps_read::read_maps_or_refuse` | SERVED | read_maps_or_refuse \| maps_read::read_maps_or_refuse |
| `src/discovery/engine.rs:25270` | `loader_arm_scan_authority` | `exact:ObjectKey::of` | `maps::ObjectKey::of` | SERVED | ObjectKey::of \| maps::ObjectKey::of |
| `src/discovery/engine.rs:29129` | `process_loader_record` | `exact:ObjectKey::of` | `maps::ObjectKey::of` | SERVED | ObjectKey::of \| maps::ObjectKey::of |
| `src/discovery/engine.rs:29846` | `process_selection_record_inner` | `exact:ObjectKey::of` | `maps::ObjectKey::of` | SERVED | ObjectKey::of \| maps::ObjectKey::of |
| `src/discovery/engine.rs:30804` | `manifest_getter_sites` | `exact:ObjectKey::of` | `maps::ObjectKey::of` | SERVED | ObjectKey::of \| maps::ObjectKey::of |
| `src/discovery/engine.rs:3093` | `selection_mapping_bracket` | `exact:MapIndex::new` | `maps::MapIndex::new` | SERVED | index comparisons |
| `src/discovery/engine.rs:3097` | `selection_mapping_bracket` | `exact:MapIndex::new` | `maps::MapIndex::new` | SERVED | MapIndex::new \| maps::MapIndex::new |
| `src/discovery/engine.rs:38175` | `reconcile_slice` | `cover:maps` | - | STAYS (openers; paths via `ProcRoot`) | maps open closures |
| `src/discovery/engine.rs:38178` | `reconcile_slice` | `exact:read_maps_or_refuse_with_buffers` | `maps_read::read_maps_or_refuse_with_buffers` | SERVED | read_maps_or_refuse_with_buffers \| maps_read::read_maps_or_refuse_with_buffers |
| `src/discovery/engine.rs:9435` | `select_deep_scan_candidates` | `exact:ObjectKey::of` | `maps::ObjectKey::of` | SERVED | ObjectKey::of \| maps::ObjectKey::of |
| `src/discovery/engine.rs:9481` | `shape_key` | `exact:ObjectKey::of` | `maps::ObjectKey::of` | SERVED | ObjectKey::of \| maps::ObjectKey::of |
| `src/discovery/identity.rs:13584` | `pin_fallback_ranges` | `exact:ObjectKey::of` | `maps::ObjectKey::of` | SERVED | ObjectKey::of \| maps::ObjectKey::of |
| `src/discovery/identity.rs:13601` | `pin_proof_ranges` | `exact:ObjectKey::of` | `maps::ObjectKey::of` | SERVED | ObjectKey::of \| maps::ObjectKey::of |
| `src/discovery/identity.rs:13768` | `pin_map_files_fallback` | `exact:read_maps_or_refuse` | `maps_read::read_maps_or_refuse` | SERVED | read_maps_or_refuse \| maps_read::read_maps_or_refuse |
| `src/discovery/identity.rs:1781` | `self_mapped_file` | `cover:self-maps` | - | STAYS (probe policy → identity lane) | raw `/proc/self/maps` reads for probes |
| `src/discovery/kernel_identity.rs:1245` | `prove` | `exact:ObjectKey::of` | `maps::ObjectKey::of` | SERVED | ObjectKey::of \| maps::ObjectKey::of |
| `src/discovery/kernel_identity.rs:804` | `request_keys` | `exact:ObjectKey::of` | `maps::ObjectKey::of` | SERVED | ObjectKey::of \| maps::ObjectKey::of |
| `src/discovery/kernel_identity.rs:823` | `overlay_refused_ranges` | `exact:ObjectKey::of` | `maps::ObjectKey::of` | SERVED | ObjectKey::of \| maps::ObjectKey::of |
| `src/discovery/scan.rs:10160` | `scan_view_examined_mode` | `exact:ObjectKey::of` | `maps::ObjectKey::of` | SERVED | ObjectKey::of \| maps::ObjectKey::of |
| `src/discovery/scan.rs:233` | `<top>` | `exact:maps-consts-def` | `maps_read::MAPS_CEILING_REASON` | PORTED | maps-consts-def \| maps_read::* (same const) |
| `src/discovery/scan.rs:235` | `<top>` | `exact:maps-consts-def` | `maps_read::MAPS_ENTRY_CEILING_REASON` | PORTED | maps-consts-def \| maps_read::* (same const) |
| `src/discovery/scan.rs:6287` | `target_maps_now_empty` | `cover:maps` | - | STAYS one-byte emptiness probe; no crate equivalent | |
| `src/discovery/scan.rs:6468` | `candidate_groups` | `exact:ObjectKey::of` | `maps::ObjectKey::of` | SERVED | ObjectKey::of \| maps::ObjectKey::of |
| `src/discovery/scan.rs:74` | `<top>` | `exact:maps-consts-def` | `maps_read::MAX_MAPS_BYTES` | PORTED | bounds + ceiling texts |
| `src/discovery/scan.rs:75` | `<top>` | `exact:maps-consts-def` | `maps_read::MAX_MAP_ENTRIES` | PORTED | maps-consts-def \| maps_read::* (same const) |
| `src/discovery/scan.rs:8443` | `<top>` | `exact:maps-budget-types-def` | `maps_read::MapsReadBuffers` | PORTED | maps-budget-types-def \| maps_read::* (same item) |
| `src/discovery/scan.rs:8486` | `read_maps_with_limits` | `exact:read_maps_with_limits` | `maps_read::read_maps_with_limits` | PORTED | trimmed bytes + reasons |
| `src/discovery/scan.rs:8495` | `read_maps_with_limits` | `exact:read_maps_bytes_with_buffers` | `maps_read::read_maps_with_limits` | PORTED | read_maps_bytes_with_buffers \| maps_read::read_maps_with_limits core (private) (part of the port) |
| `src/discovery/scan.rs:8507` | `read_maps_bytes_with_buffers` | `exact:read_maps_bytes_with_buffers` | `maps_read::read_maps_with_limits` | PORTED | chunked read + ceiling/entry/io/deadline trim rules |
| `src/discovery/scan.rs:8605` | `read_maps_or_refuse` | `exact:read_maps_or_refuse` | `maps_read::read_maps_or_refuse` | PORTED | refuse-whole live snapshot |
| `src/discovery/scan.rs:8611` | `read_maps_or_refuse` | `exact:read_maps_or_refuse_with_buffers` | `maps_read::read_maps_or_refuse_with_buffers` | PORTED | read_maps_or_refuse_with_buffers \| maps_read::read_maps_or_refuse_with_buffers (part of the port) |
| `src/discovery/scan.rs:8616` | `read_maps_or_refuse_with_buffers` | `exact:read_maps_or_refuse_with_buffers` | `maps_read::read_maps_or_refuse_with_buffers` | PORTED | read_maps_or_refuse_with_buffers \| maps_read::read_maps_or_refuse_with_buffers |
| `src/discovery/scan.rs:8622` | `read_maps_or_refuse_with_buffers` | `exact:read_maps_checked` | `maps_read::read_maps_checked` | PORTED | read_maps_checked \| maps_read::read_maps_checked (part of the port) |
| `src/discovery/scan.rs:8623` | `read_maps_or_refuse_with_buffers` | `exact:parse_maps` | `maps::parse_maps` | PORTED | parse_maps \| maps::parse_maps (part of the port) |
| `src/discovery/scan.rs:8630` | `<top>` | `exact:maps-budget-types-def` | `maps_read::MapsReadLimits` | PORTED | limits/buffers/budget trait |
| `src/discovery/scan.rs:8649` | `read_maps_checked` | `exact:read_maps_checked` | `maps_read::read_maps_checked` | PORTED | read_maps_checked \| maps_read::read_maps_checked |
| `src/discovery/scan.rs:8663` | `read_maps_checked` | `exact:read_maps_bytes_with_buffers` | `maps_read::read_maps_with_limits` | PORTED | read_maps_bytes_with_buffers \| maps_read::read_maps_with_limits core (private) (part of the port) |
| `src/discovery/scan.rs:8683` | `<top>` | `exact:maps-budget-types-def` | `maps_read::MapsReadBudget` | PORTED | maps-budget-types-def \| maps_read::* (same item) |
| `src/discovery/scan.rs:8862` | `index_maps_or_refuse` | `exact:MapIndex::new` | `maps::MapIndex::new` | SERVED | lookup |
| `src/discovery/scan.rs:9730` | `read_and_parse_maps` | `exact:read_maps_with_limits` | `maps_read::read_maps_with_limits` | SERVED | read_maps_with_limits \| maps_read::read_maps_with_limits |
| `src/discovery/scan.rs:9759` | `read_and_parse_maps` | `exact:parse_maps` | `maps::parse_maps` | SERVED | parse_maps \| maps::parse_maps |
| `src/discovery/sweep_attribution.rs:1149` | `provider_groups` | `exact:ObjectKey::of` | `maps::ObjectKey::of` | SERVED | ObjectKey::of \| maps::ObjectKey::of |
| `src/discovery/sweep_attribution.rs:1161` | `proof_ranges` | `exact:ObjectKey::of` | `maps::ObjectKey::of` | SERVED | ObjectKey::of \| maps::ObjectKey::of |
| `src/discovery/sweep_attribution.rs:1176` | `usable_path` | `exact:mapped_path` | `maps::mapped_path` | SERVED | mapped_path \| maps::mapped_path |
| `src/discovery/sweep_attribution.rs:2388` | `maps` | `exact:read_maps_or_refuse` | `maps_read::read_maps_or_refuse` | SERVED | read_maps_or_refuse \| maps_read::read_maps_or_refuse |
| `src/discovery/sweep_attribution.rs:2565` | `open_maps` | `cover:maps` | - | STAYS (opener) | member-maps delegation |
| `src/discovery/sweep_shards.rs:217` | `sweep_maps_serial` | `exact:read_maps_checked` | `maps_read::read_maps_checked` | SERVED | read_maps_checked \| maps_read::read_maps_checked |
| `src/discovery/sweep_shards.rs:218` | `sweep_maps_serial` | `exact:parse_maps` | `maps::parse_maps` | SERVED | sharded parse sites |
| `src/discovery/sweep_shards.rs:363` | `record_read` | `exact:read_maps_checked` | `maps_read::read_maps_checked` | SERVED | read_maps_checked \| maps_read::read_maps_checked |
| `src/discovery/sweep_shards.rs:376` | `record_read` | `exact:parse_maps` | `maps::parse_maps` | SERVED | parse_maps \| maps::parse_maps |
| `src/discovery/sweep_shards.rs:481` | `replay_one` | `exact:read_maps_checked` | `maps_read::read_maps_checked` | SERVED | read_maps_checked \| maps_read::read_maps_checked |
| `src/discovery/sweep_shards.rs:504` | `replay_one` | `exact:parse_maps` | `maps::parse_maps` | SERVED | parse_maps \| maps::parse_maps |
| `src/doctor.rs:1470` | `own_libc_path` | `cover:self-maps` | - | STAYS own-maps read; parse switches at :1480 row | |
| `src/doctor.rs:1480` | `libc_path_in_maps` | `exact:parse_maps` | `maps::parse_maps` | SERVED | maps reads + parse + index |
| `src/doctor.rs:1519` | `static_probe_anchor` | `exact:parse_maps` | `maps::parse_maps` | SERVED | parse_maps \| maps::parse_maps |
| `src/doctor.rs:1546` | `assess_target_readability` | `cover:maps` | - | STAYS (diagnostics; served) | own/target maps reads |
| `src/doctor.rs:1550` | `assess_target_readability` | `exact:parse_maps` | `maps::parse_maps` | SERVED | parse_maps \| maps::parse_maps |
| `src/doctor.rs:1551` | `assess_target_readability` | `exact:MapIndex::new` | `maps::MapIndex::new` | SERVED | MapIndex::new \| maps::MapIndex::new |
| `src/doctor.rs:1667` | `proc_maps_check` | `cover:maps` | - | STAYS (diagnostic probe) | maps open probe |
| `src/doctor.rs:238` | `probe_with_host` | `cover:maps` | - | NOT placeholder spelling in diagnostic, not a read | |
| `src/inspect_system.rs:2610` | `retain_refused_to_unselected` | `exact:ObjectKey::of` | `maps::ObjectKey::of` | SERVED | ObjectKey::of \| maps::ObjectKey::of |
| `src/inspect_system.rs:889` | `collect_members_identity` | `exact:ObjectKey::of` | `maps::ObjectKey::of` | SERVED | ObjectKey::of \| maps::ObjectKey::of |
| `src/inspect_system/inventory_cgroup.rs:1124` | `collect_with` | `cover:maps` | - | STAYS (closure) | sweep opener |
| `src/inventory/mod.rs:11568` | `module_json` | `exact:Device::from_kdev` | `maps::Device::from_kdev` | SERVED | Device::from_kdev \| maps::Device::from_kdev |
| `src/inventory/present.rs:4341` | `unknown_exe_label` | `exact:Device::from_kdev` | `maps::Device::from_kdev` | SERVED | Device::from_kdev \| maps::Device::from_kdev |
| `src/inventory/present.rs:5879` | `render_snapshot_inner` | `exact:Device::from_kdev` | `maps::Device::from_kdev` | SERVED | Device::from_kdev \| maps::Device::from_kdev |
| `src/process_access.rs:151` | `live_has_maps` | `cover:maps` | - | STAYS (detection policy) | 1-byte content probe |
| `src/uretprobe_hazard.rs:960` | `own_text_file_offset` | `cover:self-maps` | - | STAYS maps read; parse switches at :961 row | |
| `src/uretprobe_hazard.rs:961` | `own_text_file_offset` | `exact:parse_maps` | `maps::parse_maps` | SERVED | maps parse |

## 5. `mountinfo` lookups, overlay and table reads

| Site | Symbol | Kind | Target | Disposition | Notes |
|------|--------|------|--------|-------------|-------|


| `crates/manifest/src/identity.rs:163` | `fd_mount_id` | `exact:fd_mount_id` | `fdinfo::fdinfo_mnt_id_text` | SHAPE | fdinfo mnt_id text (strict) |
| `src/attach/image_bank_proof.rs:336` | `map_memlock` | `cover:fdinfo` | - | STAYS (BPF-map policy) | BPF-map accounting read |
| `src/attach/member_stop/watchdog.rs:366` | `watchdog_main` | `cover:self-mountinfo` | - | STAYS (caller + cap-shed policy parse) | hidepid super-opt scan for the cap shed |
| `src/attach/prearm_witness.rs:680` | `calibration_backing_accepted_with` | `exact:upper_rooted_candidate_from_mountinfo` | `mountinfo::upper_rooted_candidate_from_mountinfo` | SERVED | upper_rooted_candidate_from_mountinfo \| mountinfo::upper_rooted_candidate_from_mountinfo |
| `src/attach/prearm_witness.rs:691` | `calibration_backing_accepted_with` | `exact:lower_rooted_candidates_from_mountinfo` | `mountinfo::lower_rooted_candidates_from_mountinfo` | SERVED | lower_rooted_candidates_from_mountinfo \| mountinfo::lower_rooted_candidates_from_mountinfo |
| `src/attach/prearm_witness.rs:904` | `start_with` | `cover:self-mountinfo` | - | STAYS (caller; served) | cached open + `read_mountinfo` |
| `src/attach/prearm_witness.rs:906` | `start_with` | `exact:read_mountinfo` | `mountinfo::read_mountinfo` | SERVED | read_mountinfo \| mountinfo::read_mountinfo |
| `src/discovery/identity.rs:10270` | `identity_in_cached_table` | `cover:self-mountinfo` | - | STAYS (callers; served) | `File::open(/proc/self/mountinfo)` + `read_mountinfo` |
| `src/discovery/identity.rs:10272` | `identity_in_cached_table` | `exact:read_mountinfo` | `mountinfo::read_mountinfo` | SERVED | read_mountinfo \| mountinfo::read_mountinfo |
| `src/discovery/identity.rs:10375` | `learned_retry_maps_key` | `cover:self-mountinfo` | - | STAYS (callers; served) | `File::open(/proc/self/mountinfo)` + `read_mountinfo` |
| `src/discovery/identity.rs:10377` | `learned_retry_maps_key` | `exact:read_mountinfo` | `mountinfo::read_mountinfo` | SERVED | read_mountinfo \| mountinfo::read_mountinfo |
| `src/discovery/identity.rs:10736` | `identity_of_in_loader_table_with_verifier` | `cover:mountinfo` | - | STAYS (caller; served) | pin's mountinfo open + read |
| `src/discovery/identity.rs:10738` | `identity_of_in_loader_table_with_verifier` | `exact:read_mountinfo` | `mountinfo::read_mountinfo` | SERVED | read_mountinfo \| mountinfo::read_mountinfo |
| `src/discovery/identity.rs:11256` | `pin_manifest_objects_with_read_policy` | `cover:self-mountinfo` | - | STAYS (callers; served) | `File::open(/proc/self/mountinfo)` + `read_mountinfo` |
| `src/discovery/identity.rs:11258` | `pin_manifest_objects_with_read_policy` | `exact:read_mountinfo` | `mountinfo::read_mountinfo` | SERVED | read_mountinfo \| mountinfo::read_mountinfo |
| `src/discovery/identity.rs:11814` | `prove_prearm_requests_in_views` | `cover:self-mountinfo` | - | STAYS (callers; served) | `File::open(/proc/self/mountinfo)` + `read_mountinfo` |
| `src/discovery/identity.rs:1269` | `mount_super_options_for_tmpfs_device` | `exact:mount_super_options_for_tmpfs_device` | `mountinfo::mount_super_options_for_tmpfs_device` | PORTED | mount_super_options_for_tmpfs_device \| mountinfo::mount_super_options_for_tmpfs_device |
| `src/discovery/identity.rs:1276` | `mount_super_options_for_tmpfs_device` | `exact:tmpfs_row_super_options_for_device` | `mountinfo::mount_super_options_for_tmpfs_device` | PORTED | tmpfs_row_super_options_for_device \| mountinfo::mount_super_options_for_tmpfs_device (consolidated) (part of the port) |
| `src/discovery/identity.rs:1283` | `tmpfs_row_super_options_for_device` | `exact:tmpfs_row_super_options_for_device` | `mountinfo::mount_super_options_for_tmpfs_device` | PORTED | tmpfs_row_super_options_for_device \| mountinfo::mount_super_options_for_tmpfs_device (consolidated) |
| `src/discovery/identity.rs:1301` | `mount_super_options` | `exact:mount_super_options` | `mountinfo::mount_super_options` | PORTED | super-options by mount id |
| `src/discovery/identity.rs:1360` | `filesystem_without_unique_inodes_metered` | `cover:self-mountinfo` | - | STAYS mountinfo path for admit-policy find; wrapper stays product-side | |
| `src/discovery/identity.rs:1361` | `filesystem_without_unique_inodes_metered` | `exact:mount_super_options` | `mountinfo::mount_super_options` | SERVED | mount_super_options \| mountinfo::mount_super_options |
| `src/discovery/identity.rs:1387` | `filesystem_without_unique_inodes_metered` | `cover:self-mountinfo` | - | STAYS mountinfo path for admit-policy find; wrapper stays product-side | |
| `src/discovery/identity.rs:1388` | `filesystem_without_unique_inodes_metered` | `exact:mount_super_options_for_tmpfs_device` | `mountinfo::mount_super_options_for_tmpfs_device` | SERVED | mount_super_options_for_tmpfs_device \| mountinfo::mount_super_options_for_tmpfs_device |
| `src/discovery/identity.rs:14028` | `pin_scanned_object_inner` | `exact:lower_candidates_from_mountinfo` | `mountinfo::lower_candidates_from_mountinfo` | SERVED | lower_candidates_from_mountinfo \| mountinfo::lower_candidates_from_mountinfo |
| `src/discovery/identity.rs:334` | `read_mountinfo_for_prearm` | `exact:read_mountinfo` | `mountinfo::read_mountinfo` | SERVED | read_mountinfo \| mountinfo::read_mountinfo |
| `src/discovery/identity.rs:336` | `read_mountinfo_for_prearm` | `exact:read_mountinfo` | `mountinfo::read_mountinfo` | SERVED | read_mountinfo \| mountinfo::read_mountinfo |
| `src/discovery/identity.rs:9930` | `identity_of` | `cover:self-mountinfo` | - | STAYS (callers; served) | `File::open(/proc/self/mountinfo)` + `read_mountinfo` |
| `src/discovery/identity.rs:9932` | `identity_of` | `exact:read_mountinfo` | `mountinfo::read_mountinfo` | SERVED | read_mountinfo \| mountinfo::read_mountinfo |
| `src/discovery/scan.rs:1026` | `read_mountinfo_pass` | `exact:MountinfoStep-variant` | `mountinfo::MountinfoStep` | PORTED | superseded with the in-tree pass |
| `src/discovery/scan.rs:1042` | `read_mountinfo_pass` | `exact:scan_mountinfo_segment` | `mountinfo::read_mountinfo_resumable_with` | PORTED | superseded with the in-tree pass |
| `src/discovery/scan.rs:1046` | `read_mountinfo_pass` | `exact:drain_mountinfo_segment` | `mountinfo::read_mountinfo_resumable_with` | PORTED | superseded with the in-tree pass |
| `src/discovery/scan.rs:105` | `<top>` | `exact:mountinfo-consts-def` | `mountinfo::MOUNTINFO_STRIDE` | PORTED | mountinfo-consts-def \| mountinfo::* (same const) |
| `src/discovery/scan.rs:111` | `<top>` | `exact:mountinfo-consts-def` | `mountinfo::MOUNTINFO_BYTE_STRIDE` | PORTED | mountinfo-consts-def \| mountinfo::* (same const) |
| `src/discovery/scan.rs:1694` | `preopen_same_root` | `cover:proc` | - | OUT → identity lane (numbering) | ns/root sameness gates |
| `src/discovery/scan.rs:237` | `<top>` | `exact:mountinfo-consts-def` | `mountinfo::MOUNTINFO_CEILING_REASON` | PORTED | mountinfo-consts-def \| mountinfo::* (same const) |
| `src/discovery/scan.rs:239` | `<top>` | `exact:mountinfo-consts-def` | `mountinfo::MOUNTINFO_ENTRY_CEILING_REASON` | PORTED | mountinfo-consts-def \| mountinfo::* (same const) |
| `src/discovery/scan.rs:481` | `<top>` | `exact:Mountinfo-types-def` | `mountinfo::read_mountinfo_resumable_with` | PORTED | incremental UTF-8 validator consolidated |
| `src/discovery/scan.rs:523` | `read_mountinfo` | `exact:read_mountinfo` | `mountinfo::read_mountinfo` | PORTED | one-shot + resumable table reads |
| `src/discovery/scan.rs:527` | `read_mountinfo` | `exact:read_mountinfo_with` | `mountinfo::read_mountinfo_with` | PORTED | read_mountinfo_with \| mountinfo::read_mountinfo_with (part of the port) |
| `src/discovery/scan.rs:535` | `read_mountinfo_with` | `exact:read_mountinfo_with` | `mountinfo::read_mountinfo_with` | PORTED | read_mountinfo_with \| mountinfo::read_mountinfo_with |
| `src/discovery/scan.rs:541` | `read_mountinfo_with` | `exact:MountinfoProgress-use` | `mountinfo::MountinfoProgress` | PORTED | MountinfoProgress-use \| mountinfo::MountinfoProgress (part of the port) |
| `src/discovery/scan.rs:542` | `read_mountinfo_with` | `exact:read_mountinfo_pass` | `mountinfo::read_mountinfo_with` | PORTED | read_mountinfo_pass \| driver call consolidated into ported mountinfo::read_mountinfo_with |
| `src/discovery/scan.rs:548` | `read_mountinfo_with` | `exact:MountinfoBound-variant` | `mountinfo::read_mountinfo_with` | PORTED | bound arg (part of the port) |
| `src/discovery/scan.rs:550` | `read_mountinfo_with` | `exact:MountinfoStep-variant` | `mountinfo::MountinfoStep` | PORTED | MountinfoStep-variant \| mountinfo::MountinfoStep (part of the port) |
| `src/discovery/scan.rs:552` | `read_mountinfo_with` | `exact:MountinfoStep-variant` | `mountinfo::MountinfoStep` | PORTED | MountinfoStep-variant \| mountinfo::MountinfoStep (part of the port) |
| `src/discovery/scan.rs:554` | `read_mountinfo_with` | `exact:MountinfoStep-variant` | `mountinfo::MountinfoStep` | PORTED | MountinfoStep-variant \| mountinfo::MountinfoStep (part of the port) |
| `src/discovery/scan.rs:562` | `read_mountinfo_resumable` | `exact:read_mountinfo_resumable` | `mountinfo::read_mountinfo_resumable` | PORTED | read_mountinfo_resumable \| mountinfo::read_mountinfo_resumable |
| `src/discovery/scan.rs:567` | `read_mountinfo_resumable` | `exact:read_mountinfo_resumable_with` | `mountinfo::read_mountinfo_resumable_with` | PORTED | read_mountinfo_resumable_with \| mountinfo::read_mountinfo_resumable_with (part of the port) |
| `src/discovery/scan.rs:576` | `read_mountinfo_resumable_with` | `exact:read_mountinfo_resumable_with` | `mountinfo::read_mountinfo_resumable_with` | PORTED | read_mountinfo_resumable_with \| mountinfo::read_mountinfo_resumable_with |
| `src/discovery/scan.rs:583` | `read_mountinfo_resumable_with` | `exact:read_mountinfo_pass` | `mountinfo::read_mountinfo_resumable_with` | PORTED | read_mountinfo_pass \| driver call consolidated into ported mountinfo::read_mountinfo_resumable_with |
| `src/discovery/scan.rs:589` | `read_mountinfo_resumable_with` | `exact:MountinfoBound-variant` | `mountinfo::read_mountinfo_resumable_with` | PORTED | bound arg (part of the port) |
| `src/discovery/scan.rs:597` | `<top>` | `exact:Mountinfo-types-def` | `mountinfo::MountinfoProgress` | PORTED | progress/step/validator/park rule |
| `src/discovery/scan.rs:640` | `<top>` | `exact:Mountinfo-types-def` | `mountinfo::MountinfoStep` | PORTED | Mountinfo-types-def \| mountinfo::* (same item) |
| `src/discovery/scan.rs:657` | `<top>` | `exact:Mountinfo-types-def` | `mountinfo::read_mountinfo_resumable_with` | PORTED | bound selection consolidated into one-shot/resumable split |
| `src/discovery/scan.rs:673` | `mountinfo_stop_parks` | `exact:mountinfo_stop_parks` | `mountinfo::read_mountinfo_resumable_with` | PORTED | stop classifier consolidated |
| `src/discovery/scan.rs:689` | `scan_mountinfo_segment` | `exact:scan_mountinfo_segment` | `mountinfo::read_mountinfo_resumable_with` | PORTED | scan_mountinfo_segment \| mountinfo::read_mountinfo_resumable_with (consolidated) |
| `src/discovery/scan.rs:7191` | `unescape_mountinfo_field` | `exact:unescape_mountinfo_field` | `mountinfo::unescape_field` | PORTED | 4-sequence string unescape |
| `src/discovery/scan.rs:7207` | `overlay_row_for` | `exact:overlay_row_for` | `mountinfo::upper_rooted_candidate_from_mountinfo` | PORTED (row selection consolidated into upper+lower rooted fns) | covering-row + layer stack parse |
| `src/discovery/scan.rs:7222` | `overlay_row_for` | `exact:unescape_mountinfo_field` | `mountinfo::unescape_field` | PORTED | unescape_mountinfo_field \| mountinfo::unescape_field (part of the port) |
| `src/discovery/scan.rs:7277` | `lower_candidates_from_mountinfo` | `exact:lower_candidates_from_mountinfo` | `mountinfo::lower_candidates_from_mountinfo` | PORTED | layer path resolution |
| `src/discovery/scan.rs:7281` | `lower_candidates_from_mountinfo` | `exact:lower_rooted_candidates_from_mountinfo` | `mountinfo::lower_rooted_candidates_from_mountinfo` | PORTED | lower_rooted_candidates_from_mountinfo \| mountinfo::lower_rooted_candidates_from_mountinfo (part of the port) |
| `src/discovery/scan.rs:7292` | `lower_rooted_candidates_from_mountinfo` | `exact:lower_rooted_candidates_from_mountinfo` | `mountinfo::lower_rooted_candidates_from_mountinfo` | PORTED | lower_rooted_candidates_from_mountinfo \| mountinfo::lower_rooted_candidates_from_mountinfo |
| `src/discovery/scan.rs:7296` | `lower_rooted_candidates_from_mountinfo` | `exact:overlay_row_for` | `mountinfo::lower_rooted_candidates_from_mountinfo` | PORTED | overlay_row_for \| mountinfo::upper/lower_rooted_candidate_from_mountinfo (consolidated) (part of the port) |
| `src/discovery/scan.rs:7299` | `lower_rooted_candidates_from_mountinfo` | `exact:overlay_lowerdirs` | `mountinfo::lower_rooted_candidates_from_mountinfo` | PORTED | overlay_lowerdirs \| mountinfo::lower_rooted_candidates_from_mountinfo (consolidated) (part of the port) |
| `src/discovery/scan.rs:7321` | `overlay_upperdir` | `exact:overlay_upperdir` | `mountinfo::upper_rooted_candidate_from_mountinfo` | PORTED | overlay_upperdir \| mountinfo::upper_rooted_candidate_from_mountinfo (consolidated) |
| `src/discovery/scan.rs:7326` | `overlay_upperdir` | `exact:unescape_mountinfo_field` | `mountinfo::unescape_field` | PORTED | unescape_mountinfo_field \| mountinfo::unescape_field (part of the port) |
| `src/discovery/scan.rs:7333` | `overlay_lowerdirs` | `exact:overlay_lowerdirs` | `mountinfo::lower_rooted_candidates_from_mountinfo` | PORTED | overlay_lowerdirs \| mountinfo::lower_rooted_candidates_from_mountinfo (consolidated) |
| `src/discovery/scan.rs:7359` | `overlay_lowerdirs` | `exact:unescape_mountinfo_field` | `mountinfo::unescape_field` | PORTED | unescape_mountinfo_field \| mountinfo::unescape_field (part of the port) |
| `src/discovery/scan.rs:7365` | `overlay_lowerdirs` | `exact:unescape_mountinfo_field` | `mountinfo::unescape_field` | PORTED | unescape_mountinfo_field \| mountinfo::unescape_field (part of the port) |
| `src/discovery/scan.rs:7395` | `upper_rooted_candidate_from_mountinfo` | `exact:upper_rooted_candidate_from_mountinfo` | `mountinfo::upper_rooted_candidate_from_mountinfo` | PORTED | upper_rooted_candidate_from_mountinfo \| mountinfo::upper_rooted_candidate_from_mountinfo |
| `src/discovery/scan.rs:7399` | `upper_rooted_candidate_from_mountinfo` | `exact:overlay_row_for` | `mountinfo::upper_rooted_candidate_from_mountinfo` | PORTED | overlay_row_for \| mountinfo::upper/lower_rooted_candidate_from_mountinfo (consolidated) (part of the port) |
| `src/discovery/scan.rs:7400` | `upper_rooted_candidate_from_mountinfo` | `exact:overlay_upperdir` | `mountinfo::upper_rooted_candidate_from_mountinfo` | PORTED | overlay_upperdir \| mountinfo::upper_rooted_candidate_from_mountinfo (consolidated) (part of the port) |
| `src/discovery/scan.rs:76` | `<top>` | `exact:mountinfo-consts-def` | `mountinfo::MAX_MOUNTINFO_BYTES` | PORTED | bounds, strides, ceiling texts |
| `src/discovery/scan.rs:77` | `<top>` | `exact:mountinfo-consts-def` | `mountinfo::MAX_MOUNTINFO_ENTRIES` | PORTED | mountinfo-consts-def \| mountinfo::* (same const) |
| `src/discovery/scan.rs:792` | `drain_mountinfo_segment` | `exact:drain_mountinfo_segment` | `mountinfo::read_mountinfo_resumable_with` | PORTED | drain_mountinfo_segment \| mountinfo::read_mountinfo_resumable_with (consolidated) |
| `src/discovery/scan.rs:889` | `drain_mountinfo_segment` | `exact:MountinfoBound-variant` | `mountinfo::read_mountinfo_resumable_with` | PORTED | bound check (superseded with the in-tree pass) |
| `src/discovery/scan.rs:894` | `drain_mountinfo_segment` | `exact:MountinfoStep-variant` | `mountinfo::MountinfoStep` | PORTED | MountinfoStep-variant \| mountinfo::MountinfoStep (part of the port) |
| `src/discovery/scan.rs:899` | `read_mountinfo_pass` | `exact:read_mountinfo_pass` | `mountinfo::read_mountinfo_resumable_with` | PORTED | stride-charged pass core; consolidated into resumable_with; orphaned when ported callers switch |
| `src/discovery/scan.rs:917` | `read_mountinfo_pass` | `exact:MountinfoBound-variant` | `mountinfo::read_mountinfo_resumable_with` | PORTED | bound match (superseded with the in-tree pass) |
| `src/discovery/scan.rs:918` | `read_mountinfo_pass` | `exact:MountinfoBound-variant` | `mountinfo::read_mountinfo_resumable_with` | PORTED | bound match (superseded with the in-tree pass) |
| `src/discovery/scan.rs:926` | `read_mountinfo_pass` | `exact:MountinfoBound-variant` | `mountinfo::read_mountinfo_resumable_with` | PORTED | bound match (superseded with the in-tree pass) |
| `src/discovery/scan.rs:927` | `read_mountinfo_pass` | `exact:mountinfo_stop_parks` | `mountinfo::read_mountinfo_resumable_with` | PORTED | superseded with the in-tree pass |
| `src/discovery/scan.rs:927` | `read_mountinfo_pass` | `exact:MountinfoBound-variant` | `mountinfo::read_mountinfo_resumable_with` | PORTED | bound match (superseded with the in-tree pass) |
| `src/discovery/scan.rs:928` | `read_mountinfo_pass` | `exact:MountinfoStep-variant` | `mountinfo::MountinfoStep` | PORTED | superseded with the in-tree pass |
| `src/discovery/scan.rs:930` | `read_mountinfo_pass` | `exact:MountinfoBound-variant` | `mountinfo::read_mountinfo_resumable_with` | PORTED | bound match (superseded with the in-tree pass) |
| `src/discovery/scan.rs:941` | `read_mountinfo_pass` | `exact:scan_mountinfo_segment` | `mountinfo::read_mountinfo_resumable_with` | PORTED | superseded with the in-tree pass |
| `src/discovery/scan.rs:9418` | `lower_candidates` | `exact:lower_candidates_from_mountinfo` | `mountinfo::lower_candidates_from_mountinfo` | SERVED | lower_candidates_from_mountinfo \| mountinfo::lower_candidates_from_mountinfo |
| `src/discovery/scan.rs:945` | `read_mountinfo_pass` | `exact:drain_mountinfo_segment` | `mountinfo::read_mountinfo_resumable_with` | PORTED | superseded with the in-tree pass |
| `src/discovery/scan.rs:970` | `read_mountinfo_pass` | `exact:MountinfoBound-variant` | `mountinfo::read_mountinfo_resumable_with` | PORTED | bound check (superseded with the in-tree pass) |
| `src/fanotify.rs:1053` | `production_mountinfo_path` | `cover:self-mountinfo` | - | STAYS (path const; the read switches separately) | own-mountinfo path const |
| `src/fanotify.rs:2221` | `production_drain_deps` | `cover:self-mountinfo` | - | STAYS (path const; the read switches separately) | own-mountinfo path const |
| `src/fanotify.rs:646` | `mounts_for_marks` | `exact:unescape_mountinfo` | `mountinfo::unescape_octal` | SHAPE | unescape_mountinfo \| mountinfo::unescape_octal (renamed) |
| `src/fanotify.rs:668` | `mounts_for_marks` | `exact:parse_mount_identity` | `mountinfo::mount_identity_pair` | SHAPE | parse_mount_identity \| mountinfo::mount_identity_pair (renamed, MountIdDev) |
| `src/fanotify.rs:680` | `parse_mount_identity` | `exact:parse_mount_identity` | `mountinfo::mount_identity_pair` | SHAPE | `(mount id, major:minor)` pair |
| `src/fanotify.rs:690` | `unescape_mountinfo` | `exact:unescape_mountinfo` | `mountinfo::unescape_octal` | SHAPE | generic octal byte-exact unescape (renamed) |
| `src/process.rs:1625` | `read_mountinfo` | `cover:mountinfo` | - | STAYS entry name for budget-charged retained read | |
| `src/process.rs:559` | `parked_mount_table_charge` | `exact:MountinfoProgress-use` | `mountinfo::MountinfoProgress` | SERVED | MountinfoProgress-use \| mountinfo::MountinfoProgress |
| `src/process.rs:588` | `park_mount_table` | `exact:MountinfoProgress-use` | `mountinfo::MountinfoProgress` | SERVED | MountinfoProgress-use \| mountinfo::MountinfoProgress |
| `src/process.rs:635` | `read_view_mountinfo_resumable` | `exact:MountinfoProgress-use` | `mountinfo::MountinfoProgress` | SERVED | MountinfoProgress-use \| mountinfo::MountinfoProgress |
| `src/process.rs:638` | `read_view_mountinfo_resumable` | `exact:read_mountinfo_resumable` | `mountinfo::read_mountinfo_resumable` | SERVED | read_mountinfo_resumable \| mountinfo::read_mountinfo_resumable |
| `src/process.rs:639` | `read_view_mountinfo_resumable` | `exact:MountinfoStep-variant` | `mountinfo::MountinfoStep` | SERVED | MountinfoStep-variant \| mountinfo::MountinfoStep |
| `src/process.rs:651` | `read_view_mountinfo_resumable` | `exact:MountinfoStep-variant` | `mountinfo::MountinfoStep` | SERVED | MountinfoStep-variant \| mountinfo::MountinfoStep |
| `src/process.rs:654` | `read_view_mountinfo_resumable` | `exact:MountinfoProgress-use` | `mountinfo::MountinfoProgress` | SERVED | MountinfoProgress-use \| mountinfo::MountinfoProgress |
| `src/process.rs:662` | `read_view_mountinfo_resumable` | `exact:MountinfoStep-variant` | `mountinfo::MountinfoStep` | SERVED | MountinfoStep-variant \| mountinfo::MountinfoStep |
| `src/process.rs:692` | `read_view_mountinfo` | `exact:read_mountinfo` | `mountinfo::read_mountinfo` | SERVED | read_mountinfo \| mountinfo::read_mountinfo |
| `src/process.rs:806` | `open_then_mountinfo_checked` | `exact:read_mountinfo` | - | STAYS callback parameter; callers pass crate-backed closures | read_mountinfo \| callback parameter; callers pass crate-backed closures |
| `src/process.rs:811` | `open_then_mountinfo_checked` | `exact:read_mountinfo` | `mountinfo::read_mountinfo` | SERVED | read_mountinfo \| mountinfo::read_mountinfo |
| `src/process/view_filesystem.rs:910` | `open_mountinfo` | `cover:mountinfo` | - | STAYS entry name for owned-path open | |
| `src/discovery/d4_*` mountinfo | fixtures | TEST (blanket) |
## 6. Metered primitives

| Site | Symbol | Kind | Target | Disposition | Notes |
|------|--------|------|--------|-------------|-------|

| `src/discovery/caller_registry.rs:891` | `live_survivor_tids` | `cover:proc` | - | STAYS (mint policy) | `read_dir` + parse + retain + sort |
| `src/discovery/caller_registry.rs:938` | `cold_admit_member_with_relist` | `cover:proc` | - | STAYS (mint policy) | `read_dir` + parse + retain + sort |
| `src/discovery/identity.rs:1330` | `filesystem_without_unique_inodes_metered` | `exact:fstatfs` | `metered::fstatfs` | SERVED | metered fstatfs via admit |
| `src/discovery/identity.rs:1378` | `filesystem_without_unique_inodes_metered` | `exact:metered-fstat` | `metered::fstat` | SERVED | metered-fstat \| metered::fstat |
| `src/discovery/identity.rs:1410` | `metered_find_line` | `exact:find_line` | `metered::find_line` | SERVED | find_line \| metered::find_line |
| `src/discovery/scan.rs:7672` | `cursor_file_key_for` | `exact:metered-fstat` | `metered::fstat` | SERVED | metered-fstat \| metered::fstat |
| `src/discovery/scan.rs:7752` | `resume_view_exec` | `exact:LinkRead-variant` | `metered::LinkRead` | SERVED | LinkRead-variant \| metered::LinkRead |
| `src/discovery/scan.rs:7753` | `resume_view_exec` | `exact:LinkRead-variant` | `metered::LinkRead` | SERVED | LinkRead-variant \| metered::LinkRead |
| `src/discovery/scan.rs:8934` | `replay_read_at` | `exact:pread_once` | `metered::pread_once` | SERVED | pread_once \| metered::pread_once |
| `src/discovery/scan.rs:9038` | `exe_link` | `cover:proc` | - | STAYS exe path spelling for readlink_once; call switches | |
| `src/discovery/scan.rs:9038` | `exe_link` | `exact:readlink_once` | `metered::readlink_once` | SERVED | metered readlink_once of exe link |
| `src/discovery/sweep_attribution.rs:2115` | `lone_survivor_tid` | `cover:proc` | - | STAYS (attribution policy) | `read_dir` + tid parse |
| `src/fanotify.rs:1540` | `read_mount_table` | `exact:MeteredFile-open` | `metered::MeteredFile::open` | SERVED | MeteredFile-open \| metered::MeteredFile::open/directory |
| `src/process.rs:1084` | `metered_closing_proof` | `cover:ident:stat_path` | `metered::stat_path` | SERVED | same metered stat call as exact row |
| `src/process.rs:1084` | `metered_closing_proof` | `cover:proc` | - | STAYS ns path spelling; stat call switches | |
| `src/process.rs:1084` | `metered_closing_proof` | `exact:stat_path` | `metered::stat_path` | SERVED | metered ns stat |
| `src/process.rs:1090` | `metered_closing_proof` | `exact:Unproven-routing` | `metered::Unproven::entry_absent` | SERVED | Unproven-routing \| error::ProcError::entry_absent/denied |
| `src/process.rs:1092` | `metered_closing_proof` | `exact:Unproven-routing` | `metered::Unproven::denied` | SERVED | Unproven-routing \| error::ProcError::entry_absent/denied |
| `src/process.rs:1349` | `metered_start_time` | `exact:metered_start_time` | `metered::metered_start_time` | PORTED | metered_start_time \| metered::metered_start_time |
| `src/process.rs:1357` | `metered_start_time` | `cover:stat` | - | STAYS stat path spelling; read switches | |
| `src/process.rs:1357` | `metered_start_time` | `exact:read_record` | `metered::read_record` | PORTED | `read_record` for the start-time proof |
| `src/process.rs:1360` | `metered_start_time` | `exact:Unproven-ctor` | `metered::Unproven::new` | PORTED | Unproven-ctor \| metered::Unproven::new/invalid (part of the port) |
| `src/process.rs:1378` | `metered_pid_generation` | `exact:metered_start_time` | `metered::metered_start_time` | SERVED | metered_start_time \| metered::metered_start_time |
| `src/process.rs:1381` | `metered_pid_generation` | `exact:pid_absent` | `metered::pid_absent` | SERVED | pid_absent \| metered::pid_absent |
| `src/process.rs:2067` | `metered_generation` | `exact:poll_ready_once` | `metered::poll_ready_once` | SERVED | poll_ready_once \| metered::poll_ready_once |
| `src/process/metered_io.rs:144` | `native` | `exact:metered-native` | - | STAYS dispatch dissolved into per-primitive errno handling; recording moves to cfg(test) hooks — no single replacement item | metered-native \| errno core inlined per primitive; recording via metered::syscall_test::issue |
| `src/process/metered_io.rs:147` | `native` | `exact:NativeOp-variant` | - | STAYS Close check inside dissolved native(); inlines per primitive at switch-over | |
| `src/process/metered_io.rs:162` | `c_path` | `exact:c_path-def` | - | STAYS private helper mirrored by the crate's private copy; not a switch-over site | c_path-def \| metered::c_path (private) |
| `src/process/metered_io.rs:163` | `c_path` | `exact:Unproven-ctor` | `metered::Unproven` | PORTED | Unproven::invalid construction (part of the port) |
| `src/process/metered_io.rs:188` | `open` | `exact:NativeOp-variant` | `metered::NativeOp` | PORTED | NativeOp-variant \| metered::NativeOp (part of the port) |
| `src/process/metered_io.rs:188` | `open` | `exact:metered-native` | `metered::MeteredFile::open` | PORTED | dispatch part of the ported open |
| `src/process/metered_io.rs:209` | `directory` | `exact:NativeOp-variant` | `metered::NativeOp` | PORTED | NativeOp-variant \| metered::NativeOp (part of the port) |
| `src/process/metered_io.rs:209` | `directory` | `exact:metered-native` | `metered::MeteredFile::directory` | PORTED | dispatch part of the ported directory open |
| `src/process/metered_io.rs:229` | `getdents` | `exact:NativeOp-variant` | `metered::NativeOp` | PORTED | NativeOp-variant \| metered::NativeOp (part of the port) |
| `src/process/metered_io.rs:229` | `getdents` | `exact:metered-native` | `metered::MeteredFile::getdents` | PORTED | dispatch part of the ported getdents |
| `src/process/metered_io.rs:246` | `read` | `exact:NativeOp-variant` | `metered::NativeOp` | PORTED | NativeOp-variant \| metered::NativeOp (part of the port) |
| `src/process/metered_io.rs:246` | `read` | `exact:metered-native` | `metered::MeteredFile::read` | PORTED | dispatch part of the ported read |
| `src/process/metered_io.rs:259` | `drop` | `exact:NativeOp-variant` | `metered::NativeOp` | PORTED | NativeOp-variant \| metered::NativeOp (part of the port) |
| `src/process/metered_io.rs:259` | `drop` | `exact:metered-native` | `metered::MeteredFile` | PORTED | close-on-drop part of the ported type |
| `src/process/metered_io.rs:264` | `<top>` | `exact:MAX_ROW_BYTES-def` | `metered::MAX_ROW_BYTES` | PORTED | MAX_ROW_BYTES-def \| metered::MAX_ROW_BYTES |
| `src/process/metered_io.rs:274` | `find_line` | `exact:find_line` | `metered::find_line` | PORTED | find_line \| metered::find_line |
| `src/process/metered_io.rs:279` | `find_line` | `exact:MeteredFile-open` | `metered::MeteredFile::open` | PORTED | MeteredFile-open \| metered::MeteredFile::open/directory (part of the port) |
| `src/process/metered_io.rs:303` | `find_line` | `exact:Unproven-ctor` | `metered::Unproven` | PORTED | Unproven::invalid construction (part of the port) |
| `src/process/metered_io.rs:310` | `find_line` | `exact:Unproven-ctor` | `metered::Unproven` | PORTED | Unproven::invalid construction (part of the port) |
| `src/process/metered_io.rs:326` | `find_line` | `exact:Unproven-ctor` | `metered::Unproven` | PORTED | Unproven::invalid construction (part of the port) |
| `src/process/metered_io.rs:336` | `read_record` | `exact:read_record` | `metered::read_record` | PORTED | read_record \| metered::read_record |
| `src/process/metered_io.rs:341` | `read_record` | `exact:MeteredFile-open` | `metered::MeteredFile::open` | PORTED | MeteredFile-open \| metered::MeteredFile::open/directory (part of the port) |
| `src/process/metered_io.rs:356` | `read_record` | `exact:Unproven-ctor` | `metered::Unproven` | PORTED | Unproven::invalid construction (part of the port) |
| `src/process/metered_io.rs:374` | `readlink_once` | `exact:readlink_once` | `metered::readlink_once` | PORTED | readlink_once \| metered::readlink_once |
| `src/process/metered_io.rs:376` | `readlink_once` | `exact:LinkRead-variant` | `metered::LinkRead` | PORTED | LinkRead-variant \| metered::LinkRead (part of the port) |
| `src/process/metered_io.rs:385` | `readlink_once` | `exact:NativeOp-variant` | `metered::NativeOp` | PORTED | NativeOp-variant \| metered::NativeOp (part of the port) |
| `src/process/metered_io.rs:385` | `readlink_once` | `exact:metered-native` | `metered::readlink_once` | PORTED | dispatch part of the port |
| `src/process/metered_io.rs:389` | `readlink_once` | `exact:LinkRead-variant` | `metered::LinkRead` | PORTED | LinkRead-variant \| metered::LinkRead (part of the port) |
| `src/process/metered_io.rs:393` | `readlink_once` | `exact:LinkRead-variant` | `metered::LinkRead` | PORTED | LinkRead-variant \| metered::LinkRead (part of the port) |
| `src/process/metered_io.rs:396` | `readlink_once` | `exact:LinkRead-variant` | `metered::LinkRead` | PORTED | LinkRead-variant \| metered::LinkRead (part of the port) |
| `src/process/metered_io.rs:402` | `poll_ready_once` | `exact:poll_ready_once` | `metered::poll_ready_once` | PORTED | poll_ready_once \| metered::poll_ready_once |
| `src/process/metered_io.rs:416` | `poll_ready_once` | `exact:NativeOp-variant` | `metered::NativeOp` | PORTED | NativeOp-variant \| metered::NativeOp (part of the port) |
| `src/process/metered_io.rs:416` | `poll_ready_once` | `exact:metered-native` | `metered::poll_ready_once` | PORTED | dispatch part of the port |
| `src/process/metered_io.rs:429` | `fstat` | `exact:metered-fstat` | `metered::fstat` | PORTED | metered-fstat \| metered::fstat |
| `src/process/metered_io.rs:438` | `fstat` | `exact:NativeOp-variant` | `metered::NativeOp` | PORTED | NativeOp-variant \| metered::NativeOp (part of the port) |
| `src/process/metered_io.rs:438` | `fstat` | `exact:metered-native` | `metered::fstat` | PORTED | dispatch part of the port |
| `src/process/metered_io.rs:450` | `pread_once` | `exact:pread_once` | `metered::pread_once` | PORTED | pread_once \| metered::pread_once |
| `src/process/metered_io.rs:457` | `pread_once` | `exact:Unproven-ctor` | `metered::Unproven` | PORTED | Unproven::invalid construction (part of the port) |
| `src/process/metered_io.rs:467` | `pread_once` | `exact:NativeOp-variant` | `metered::NativeOp` | PORTED | NativeOp-variant \| metered::NativeOp (part of the port) |
| `src/process/metered_io.rs:467` | `pread_once` | `exact:metered-native` | `metered::pread_once` | PORTED | dispatch part of the port |
| `src/process/metered_io.rs:474` | `fstatfs` | `exact:fstatfs` | `metered::fstatfs` | PORTED | fstatfs \| metered::fstatfs |
| `src/process/metered_io.rs:483` | `fstatfs` | `exact:NativeOp-variant` | `metered::NativeOp` | PORTED | NativeOp-variant \| metered::NativeOp (part of the port) |
| `src/process/metered_io.rs:483` | `fstatfs` | `exact:metered-native` | `metered::fstatfs` | PORTED | dispatch part of the port |
| `src/process/metered_io.rs:494` | `stat_path` | `cover:ident:stat_path` | `metered::stat_path` | PORTED | the ported def itself |
| `src/process/metered_io.rs:494` | `stat_path` | `exact:stat_path` | `metered::stat_path` | PORTED | stat_path \| metered::stat_path |
| `src/process/metered_io.rs:505` | `stat_path` | `exact:NativeOp-variant` | `metered::NativeOp` | PORTED | NativeOp-variant \| metered::NativeOp (part of the port) |
| `src/process/metered_io.rs:505` | `stat_path` | `exact:metered-native` | `metered::stat_path` | PORTED | dispatch part of the port |
| `src/process/metered_io.rs:529` | `<top>` | `exact:Statx-def` | `metered::Statx` | PORTED | Statx-def \| metered::Statx |
| `src/process/metered_io.rs:555` | `statx_path` | `exact:statx_path` | `metered::statx_path` | PORTED | statx_path \| metered::statx_path |
| `src/process/metered_io.rs:568` | `statx_path` | `exact:NativeOp-variant` | `metered::NativeOp` | PORTED | NativeOp-variant \| metered::NativeOp (part of the port) |
| `src/process/metered_io.rs:568` | `statx_path` | `exact:metered-native` | `metered::statx_path` | PORTED | dispatch part of the port |
| `src/process/metered_io.rs:587` | `dirent_names` | `exact:dirent_names` | `metered::dirent_names` | PORTED | dirent_names \| metered::dirent_names |
| `src/process/metered_io.rs:613` | `pid_absent` | `exact:pid_absent` | `metered::pid_absent` | PORTED | pid_absent \| metered::pid_absent |
| `src/process/metered_io.rs:618` | `pid_absent` | `exact:Unproven-ctor` | `metered::Unproven` | PORTED | Unproven::invalid construction (part of the port) |
| `src/process/metered_io.rs:624` | `pid_absent` | `exact:NativeOp-variant` | `metered::NativeOp` | PORTED | NativeOp-variant \| metered::NativeOp (part of the port) |
| `src/process/metered_io.rs:624` | `pid_absent` | `exact:metered-native` | `metered::pid_absent` | PORTED | dispatch part of the port |
| `src/process/view_filesystem.rs:241` | `metered_task_ids` | `cover:proc` | - | STAYS task path spelling; open switches | |
| `src/process/view_filesystem.rs:241` | `metered_task_ids` | `exact:MeteredFile-open` | `metered::MeteredFile::directory` | SERVED | MeteredFile::directory of task dir |
| `src/process/view_filesystem.rs:270` | `metered_task_ids` | `exact:dirent_names` | `metered::dirent_names` | SERVED | dirent_names \| metered::dirent_names |
| `src/process/view_filesystem.rs:300` | `metered_leader_at_z` | `cover:stat` | - | STAYS stat path for read_record call via metered_task; wrapper stays | |
| `src/process/view_filesystem.rs:379` | `metered_cold_closing_proof` | `cover:ident:stat_path` | `metered::stat_path` | SERVED | same metered stat call as exact row |
| `src/process/view_filesystem.rs:379` | `metered_cold_closing_proof` | `exact:stat_path` | `metered::stat_path` | SERVED | stat_path \| metered::stat_path |
| `src/process/view_filesystem.rs:393` | `metered_cold_closing_proof` | `exact:statx_path` | `metered::statx_path` | SERVED | statx_path \| metered::statx_path |

## 7. `cgroup` file, namespace links, `fdinfo` pid

| Site | Symbol | Kind | Target | Disposition | Notes |
|------|--------|------|--------|-------------|-------|

| `crates/manifest/src/identity.rs:166` | `fd_mount_id` | `cover:fdinfo` | - | STAYS fdinfo read; strict parse switches at :170 row | read stays std; strict mnt_id parse switches |
| `crates/manifest/src/identity.rs:170` | `fd_mount_id` | `exact:fdinfo-mntid-strict` | `fdinfo::fdinfo_mnt_id_text` | PORTED | fdinfo-mntid-strict \| fdinfo::fdinfo_mnt_id_text |
| `crates/manifest/src/identity.rs:188` | `mapping_file_key_in_mountinfo` | `exact:fd_mount_id` | `fdinfo::fdinfo_mnt_id_text` | SHAPE | fd_mount_id \| read fdinfo + fdinfo::fdinfo_mnt_id_text |
| `src/app_hint.rs:574` | `cgroup_hint` | `exact:cgroup-0sep` | `cgroup::cgroup_v2_path` | PORTED | first `0::` line, verbatim |
| `src/app_hint.rs:762` | `read_cgroup_text` | `exact:read_cgroup_text` | `cgroup::read_cgroup_text` | SHAPE | `take(65536)` bounded text; restructured pid-based to reader-based |
| `src/app_hint.rs:764` | `read_cgroup_text` | `cover:cgroup` | `cgroup::read_cgroup_text` | SHAPE | open rewritten as caller-provided reader |
| `src/app_hint.rs:862` | `sample_for_pid_with_proc_hook` | `exact:read_cgroup_text` | `cgroup::read_cgroup_text` | SHAPE | call restructured to open + reader-based read |
| `src/attach/detailed_identity.rs:2554` | `namespace` | `cover:proc` | - | STAYS (identity numbering) | `metadata(/proc/…/ns/mnt)` dev/ino |
| `src/attach/member_stop.rs:68` | `contains` | `cover:cgroup` | - | OUT → cgroup lane | run-cgroup membership proof |
| `src/attach/member_stop.rs:70` | `contains` | `exact:parse_cgroup_v2_relative` | `cgroup::cgroup_v2_relative` | SHAPE | parse_cgroup_v2_relative \| cgroup::cgroup_v2_relative (renamed) |
| `src/attach/pid_continuity.rs:878` | `clock_origins_comparable` | `cover:proc` | - | STAYS (clock-comparability policy) | `read_link` compare of `ns/time` links + `timens_offsets` reads |
| `src/attach/pid_continuity.rs:921` | `clock_origins_incomparable_reason` | `cover:proc` | - | STAYS (clock-comparability policy) | `read_link` compare of `ns/time` links + `timens_offsets` reads |
| `src/attach/prearm_witness.rs:1569` | `start` | `cover:proc` | - | STAYS (tracer-knob verdict read) | `ftrace_enabled` knob read |
| `src/caller_metadata.rs:688` | `workload_label_for_cgroup_path` | `exact:cgroup-0sep` | - | STAYS synthetic input to product membership parser (stays) | cgroup-0sep \| synthetic input to product membership parser (stays) |
| `src/caller_metadata.rs:777` | `systemd_unit_from_relative_path` | `exact:cgroup-0sep` | - | STAYS synthetic input to product unit parser (stays) | cgroup-0sep \| synthetic input to product unit parser (stays) |
| `src/discovery/caller_registry.rs:501` | `read_cgroup_text` | `exact:read_cgroup_text` | `cgroup::read_cgroup_text` | SHAPE | unbounded text; adopts bounded reader-based shape (D3) |
| `src/discovery/caller_registry.rs:502` | `read_cgroup_text` | `cover:cgroup` | `cgroup::read_cgroup_text` | SHAPE | unbounded read adopts the bounded shape (D3) |
| `src/discovery/caller_registry.rs:758` | `cgroup_text` | `exact:read_cgroup_text` | `cgroup::read_cgroup_text` | SHAPE | call restructured to open + bounded reader-based read (D3) |
| `src/discovery/identity.rs:10071` | `mapping_file_key_in_mountinfo_metered_with` | `exact:fd_mount_id` | `fdinfo::fdinfo_mnt_id_text` | SHAPE | fd_mount_id \| read fdinfo + fdinfo::fdinfo_mnt_id_text |
| `src/discovery/identity.rs:1350` | `filesystem_without_unique_inodes_metered` | `cover:fdinfo` | - | STAYS fdinfo path for admit-policy find; wrapper stays product-side | |
| `src/discovery/identity.rs:1351` | `filesystem_without_unique_inodes_metered` | `exact:fdinfo-mntid-strict` | `fdinfo::fdinfo_mnt_id_text` | PORTED | fdinfo-mntid-strict \| fdinfo::fdinfo_mnt_id_text |
| `src/discovery/inventory_workload.rs:468` | `count_owned_pidfds` | `cover:fdinfo` | - | STAYS fdinfo read; Pid parse switches at :472 row | fdinfo read; Pid parse switches |
| `src/discovery/inventory_workload.rs:472` | `count_owned_pidfds` | `exact:fdinfo-Pid` | `fdinfo::fdinfo_pid` | SHAPE | first-token (split) shape |
| `src/discovery/inventory_workload.rs:579` | `fd_resources_attempt` | `cover:fdinfo` | - | STAYS fdinfo read; Pid parse switches at :586 row | fdinfo read; Pid parse switches |
| `src/discovery/inventory_workload.rs:586` | `fd_resources_attempt` | `exact:fdinfo-Pid` | `fdinfo::fdinfo_pid` | PORTED | identical trim shape |
| `src/discovery/loader.rs:223` | `host_monotonic_ns` | `cover:proc` | - | STAYS (clock-comparability policy) | `read_link` compare of `ns/time` links + `timens_offsets` reads |
| `src/discovery/scan.rs:1665` | `preopen_same_mount_ns` | `cover:proc` | - | STAYS (identity numbering) | `metadata(/proc/…/ns/mnt)` dev/ino |
| `src/doctor.rs:1697` | `unified_hierarchy` | `exact:cgroup-0sep` | - | STAYS distinct 0::/ membership predicate (stays) | cgroup-0sep \| distinct 0::/ membership predicate (stays) |
| `src/doctor.rs:1719` | `cgroup_check` | `cover:cgroup` | - | STAYS (diagnostics; distinct `0::/` question) | controllers metadata + `0::/` starts-with |
| `src/doctor.rs:1720` | `cgroup_check` | `cover:cgroup` | - | STAYS probe path const | |
| `src/doctor.rs:245` | `probe_with_host` | `cover:cgroup` | - | STAYS probe path const | |
| `src/doctor.rs:246` | `probe_with_host` | `cover:cgroup` | - | STAYS probe path const | |
| `src/doctor.rs:590` | `btf_check` | `cover:sys` | - | STAYS (doctor verdict read) | BTF path const |
| `src/doctor.rs:610` | `lockdown_check` | `cover:sys` | - | STAYS (doctor verdict read) | lockdown path const |
| `src/fanotify.rs:1635` | `mount_identity_of_fd` | `cover:fdinfo` | - | STAYS fdinfo read; strict parse switches at :1637 row | fdinfo read; strict mnt_id parse switches (D2) |
| `src/fanotify.rs:1637` | `mount_identity_of_fd` | `exact:fdinfo-mntid-trim` | `fdinfo::fdinfo_mnt_id_text` | SHAPE | fdinfo-mntid-trim \| fdinfo::fdinfo_mnt_id_text (strict; agrees on kernel text, delta D2) |
| `src/fanotify.rs:2232` | `pid_of_pidfd` | `cover:fdinfo` | - | STAYS fdinfo read; Pid parse switches at :2234 row | fdinfo read; Pid parse switches |
| `src/fanotify.rs:2234` | `pid_of_pidfd` | `exact:fdinfo-Pid` | `fdinfo::fdinfo_pid` | PORTED | fdinfo `Pid:` trim + `u32` (`-1` refuses) |
| `src/pidns.rs:558` | `container_only_warning_live` | `cover:proc` | - | STAYS (numbering policy → identity lane) | pidns classification + `/proc` census |
| `src/pidns.rs:72` | `classify` | `exact:parse_pid_ns_link` | `ns::parse_pid_ns_link` | SERVED | parse_pid_ns_link \| ns::parse_pid_ns_link |
| `src/pidns.rs:83` | `parse_pid_ns_link` | `exact:parse_pid_ns_link` | `ns::parse_pid_ns_link` | PORTED | `pid:[ino]` strict parse |
| `src/process.rs:408` | `mount_namespace_id_io` | `cover:proc` | - | STAYS (identity numbering) | `metadata(/proc/…/ns/mnt)` dev/ino |
| `src/process/view_filesystem.rs:478` | `filesystem_at` | `cover:fdinfo` | - | STAYS fdinfo open; strict parse switches at :483 row | fdinfo open; strict mnt_id parse switches (D2) |
| `src/process/view_filesystem.rs:483` | `filesystem_at` | `exact:fdinfo-mntid-trim` | `fdinfo::fdinfo_mnt_id_text` | SHAPE | fdinfo-mntid-trim \| fdinfo::fdinfo_mnt_id_text (strict; agrees on kernel text, delta D2) |
| `src/render.rs:6475` | `cgroups_out` | `cover:cgroup` | - | STAYS (render root) | live cgroup root for labels |
| `src/render.rs:6534` | `cgroup_verbose_section` | `cover:cgroup` | - | STAYS (render root) | live cgroup root for labels |
| `src/run.rs:11464` | `run_terminal` | `cover:proc` | - | STAYS (kernel facts; hostenv candidacy) | `osrelease` kernel-fact read |
| `src/run.rs:5480` | `seal_owned_handoff_profile` | `cover:cgroup` | - | STAYS label root const | |
| `src/run.rs:6852` | `run_owned_inner_with_host` | `cover:cgroup` | - | STAYS (host root) | host cgroup root |
| `src/run.rs:9931` | `capture_profile` | `cover:cgroup` | - | STAYS (label root) | label cgroup root |
| `src/scope.rs:128` | `place` | `cover:cgroup` | - | OUT → cgroup lane (uses extraction) | cgroup placement/base via the relative parse |
| `src/scope.rs:130` | `place` | `exact:parse_cgroup_v2_relative` | `cgroup::cgroup_v2_relative` | SHAPE | parse_cgroup_v2_relative \| cgroup::cgroup_v2_relative (renamed) |
| `src/scope.rs:238` | `parse_cgroup_v2_relative` | `exact:parse_cgroup_v2_relative` | `cgroup::cgroup_v2_relative` | SHAPE | first `0::` line, one `/` stripped (renamed) |
| `src/scope.rs:240` | `parse_cgroup_v2_relative` | `exact:cgroup-0sep` | `cgroup::cgroup_v2_path` | PORTED | cgroup-0sep \| cgroup::cgroup_v2_path |
| `src/scope.rs:254` | `observer_run_cgroup_base_from_text` | `exact:parse_cgroup_v2_relative` | `cgroup::cgroup_v2_relative` | SHAPE | parse_cgroup_v2_relative \| cgroup::cgroup_v2_relative (renamed) |
| `src/scope.rs:265` | `observer_run_cgroup_base` | `cover:cgroup` | - | OUT → cgroup lane (uses extraction) | cgroup placement/base via the relative parse |
| `src/scope.rs:284` | `scope_names_child` | `cover:cgroup` | - | OUT → cgroup lane | scope membership parse |
| `src/scope.rs:67` | `create` | `cover:cgroup` | - | STAYS (production root) | production cgroup root |
| `src/uretprobe_hazard.rs:142` | `current` | `cover:proc` | - | STAYS (hazard policy; parse served) | link → `parse_user_ns_link` |
| `src/uretprobe_hazard.rs:144` | `current` | `exact:parse_user_ns_link` | `ns::parse_ns_link` | SHAPE | parse_user_ns_link \| ns::parse_ns_link + kind == user check |
| `src/uretprobe_hazard.rs:619` | `current` | `cover:proc` | - | STAYS (hazard policy; parse served) | link → `parse_user_ns_link` |
| `src/userns.rs:107` | `parse_user_ns_link` | `exact:parse_user_ns_link` | `ns::parse_ns_link` | SHAPE | parse_user_ns_link \| ns::parse_ns_link + kind == user check |
| `src/userns.rs:96` | `classify` | `exact:parse_user_ns_link` | `ns::parse_ns_link` | SHAPE | parse_user_ns_link \| ns::parse_ns_link + kind == user check |

## 8. Exe links, fd census, fd paths, mem, map_files, root, sys, misc

| Site | Symbol | Kind | Target | Disposition | Notes |
|------|--------|------|--------|-------------|-------|

| `crates/bpf-multi/src/lib.rs:588` | `own_function_offset` | `cover:proc` | - | OUT exe path in uprobe attach; uprobe-multi lane | |
| `crates/discover/src/isolation.rs:668` | `open_output_dir` | `cover:proc` | - | STAYS (sandbox fs policy) | held-dir listing for sandbox checks |
| `crates/discover/src/main.rs:264` | `close_inherited_descriptors` | `cover:proc` | - | STAYS (discover-private descriptor hygiene; fd mechanism, not procfs text) | `opendir`/`readdir`/`dirfd`/`closedir` census of `/proc/self/fd` |
| `crates/discover/src/main.rs:322` | `ensure_loader_env_sanitized` | `cover:proc` | - | STAYS (spawn mechanism, not a procfs read) | self re-exec |
| `crates/discover/src/main.rs:345` | `drop_privileges_and_open_self_memory` | `cover:proc` | - | OUT mem open post-privilege-drop; discover-private | |
| `crates/manifest/src/identity.rs:259` | `open_regular_errno` | `cover:proc` | - | OUT → heldfile lane | same for manifest objects |
| `src/app_hint.rs:725` | `read_comm` | `cover:comm` | - | NOT PORTED (hint policy; stays) | `comm` read for select interpreters |
| `src/app_hint.rs:734` | `read_cmdline_once` | `cover:cmdline` | - | NOT PORTED (privacy: no argv reader by design) | argv capture |
| `src/attach/counter_banks.rs:1116` | `read_fd_snapshot` | `cover:proc` | - | OUT → hostenv lane (copies collapse there) | `/proc/self/fd` counts |
| `src/attach/detailed_identity.rs:2500` | `stat` | `cover:proc` | - | OUT → identity lane (mechanism via metered) | trace-proof exe identity + bounded link read |
| `src/attach/detailed_identity.rs:2510` | `link` | `cover:proc` | - | OUT → identity lane (same) | NUL-safe path build for the raw link read |
| `src/attach/identity_iter.rs:1417` | `<top>` | `cover:sys` | - | OUT (BTF object loading; ebpf lane) | BTF path const |
| `src/attach/identity_iter.rs:1938` | `write_probe_fixture` | `cover:proc` | - | STAYS probe-fixture fd resolution; stays with probes | |
| `src/attach/identity_iter.rs:2799` | `run_functional_probe` | `cover:maps` | - | STAYS probe-child maps read feeding probe-local parse (find_exec_range stays) | probe-child maps read; switch to bounded read + parse |
| `src/attach/image_bank_proof.rs:678` | `kernel_release` | `cover:proc` | - | STAYS (kernel-facts reads; hostenv candidacy) | `/proc/sys/kernel/osrelease` reads |
| `src/attach/instance.rs:1352` | `calibrate` | `cover:proc` | - | STAYS (calibration path; identity via `map_file_identity`) | map_files calibration path |
| `src/attach/instance.rs:487` | `lto_refusal` | `cover:proc` | - | STAYS (kernel-facts reads; hostenv candidacy) | `/proc/sys/kernel/osrelease` reads |
| `src/attach/instance.rs:503` | `lto_refusal` | `cover:proc` | - | STAYS (kernel-facts probing) | BTF/config probing inputs |
| `src/attach/instance.rs:633` | `start_with_failure_ownership` | `cover:proc` | - | STAYS (same) | `ftrace_enabled` reads |
| `src/attach/instance.rs:701` | `audit` | `cover:proc` | - | STAYS (same) | `ftrace_enabled` reads |
| `src/attach/instance.rs:742` | `audit_step` | `cover:proc` | - | STAYS (same) | `ftrace_enabled` reads |
| `src/attach/inventory/capture.rs:274` | `fds_in_use` | `cover:proc` | - | OUT → hostenv lane (copies collapse there) | `/proc/self/fd` counts |
| `src/attach/member_stop/watchdog.rs:109` | `start` | `cover:proc` | - | STAYS (spawn mechanism, not a procfs read) | self re-exec |
| `src/attach/member_stop/watchdog.rs:303` | `proc_hides_pids` | `cover:proc` | - | STAYS mount-point spelling check driving hidepid verdict | |
| `src/attach/pid_continuity.rs:879` | `clock_origins_comparable` | `cover:proc` | - | STAYS time-namespace clock reads; no crate equivalent | |
| `src/attach/pid_continuity.rs:880` | `clock_origins_comparable` | `cover:proc` | - | STAYS timens_offsets clock read; no crate equivalent | |
| `src/attach/pid_continuity.rs:922` | `clock_origins_incomparable_reason` | `cover:proc` | - | STAYS time-namespace clock reads; no crate equivalent | |
| `src/attach/pid_continuity.rs:923` | `clock_origins_incomparable_reason` | `cover:proc` | - | STAYS timens_offsets clock read; no crate equivalent | |
| `src/attach/prearm_witness.rs:538` | `finalize` | `cover:proc` | - | STAYS (same) | `ftrace_enabled` reads |
| `src/attach/prearm_witness.rs:589` | `map_file_identity` | `cover:proc` | - | OUT → identity lane (bridge) | `map_files` opens/stats |
| `src/capacity.rs:691` | `mem_total_bytes` | `cover:meminfo` | - | STAYS (capacity sizing policy) | `MemTotal` from meminfo |
| `src/caps.rs:321` | `read_effective` | `cover:self-status` | - | STAYS status read; CapEff parse switches at :328 row | own-status read; field parse switches |
| `src/discovery/caller_registry.rs:419` | `read_exe_maps_identity_with` | `cover:proc` | - | OUT → identity lane (exe identity) | exe link + metadata (+ maps domain) |
| `src/discovery/caller_registry.rs:446` | `read_exe_identity` | `cover:proc` | - | OUT → identity lane (exe identity) | exe link + metadata (+ maps domain) |
| `src/discovery/elf_needed.rs:155` | `learn_view_exe` | `cover:proc` | - | OUT → elf lane (loader facts) | exe link + target metadata + cache key |
| `src/discovery/engine.rs:10665` | `discover_plan` | `cover:proc` | - | STAYS (same) | census over `/proc` |
| `src/discovery/engine.rs:10698` | `discover_plan` | `cover:proc` | - | STAYS (same) | census over `/proc` |
| `src/discovery/engine.rs:10711` | `discover_plan` | `cover:proc` | - | STAYS (same) | census over `/proc` |
| `src/discovery/engine.rs:28533` | `stage_learned_candidate` | `cover:proc` | - | STAYS (owner policies; fd mechanism) | fd paths (cgroup dir, deleted check, attach paths) |
| `src/discovery/engine.rs:31471` | `loader_exe_is_gone` | `cover:proc` | - | STAYS (loader verdict) | exe-link `NotFound` verdict |
| `src/discovery/engine.rs:8325` | `scope_pids` | `cover:proc` | - | STAYS (discovery census policy) | `read_dir("/proc")` census |
| `src/discovery/engine.rs:8362` | `scope_pids` | `cover:proc` | - | STAYS (owner policies; fd mechanism) | fd paths (cgroup dir, deleted check, attach paths) |
| `src/discovery/identity.rs:1026` | `attach_path` | `cover:proc` | - | STAYS (owner policies; fd mechanism) | fd paths (cgroup dir, deleted check, attach paths) |
| `src/discovery/identity.rs:10600` | `retained_view_for_manifest_locator` | `cover:ident:proc_path` | - | STAYS (validation, not a read) | locator spelling validation |
| `src/discovery/identity.rs:10600` | `retained_view_for_manifest_locator` | `cover:proc` | - | STAYS (validation, not a read) | locator spelling validation |
| `src/discovery/identity.rs:10607` | `retained_view_for_manifest_locator` | `cover:ident:proc_path` | - | STAYS locator path splitting; validation stays | |
| `src/discovery/identity.rs:11750` | `prove_prearm_requests_in_views` | `cover:proc` | - | STAYS (target-fs access per owner) | `/proc/{pid}/root` paths/opens |
| `src/discovery/identity.rs:13776` | `pin_map_files_fallback` | `cover:proc` | - | OUT → identity lane (bridge) | `map_files` opens/stats |
| `src/discovery/identity.rs:1620` | `map_files_identity` | `cover:proc` | - | OUT → identity lane (bridge) | `map_files` opens/stats |
| `src/discovery/identity.rs:1639` | `open` | `cover:proc` | - | OUT → identity lane (bridge) | `map_files` opens/stats |
| `src/discovery/identity.rs:1776` | `self_mapped_file` | `cover:proc` | - | OUT → identity lane (bridge) | `map_files` opens/stats |
| `src/discovery/identity.rs:1792` | `self_mapped_file` | `cover:proc` | - | OUT → identity lane (bridge) | `map_files` opens/stats |
| `src/discovery/identity.rs:3837` | `pinned` | `cover:mountinfo` | - | NOT (tag, not a read) | `"mountinfo"` source tag |
| `src/discovery/identity.rs:5184` | `summary` | `cover:mountinfo` | - | NOT (tag, not a read) | `"mountinfo"` source tag |
| `src/discovery/identity.rs:535` | `learned_pin_stage` | `cover:mountinfo` | - | NOT (tag, not a read) | `"mountinfo"` source tag |
| `src/discovery/inventory_workload.rs:424` | `count_fds` | `cover:proc` | - | STAYS (test-supporting; callers only in tests) | descriptor census for workload stats |
| `src/discovery/inventory_workload.rs:431` | `rss_bytes` | `cover:self-stat` | `stat::parse_statm_rss_kb` | SHAPE | own-statm read; field parse switches |
| `src/discovery/inventory_workload.rs:455` | `count_owned_pidfds` | `cover:proc` | - | STAYS (test-supporting; callers only in tests) | descriptor census for workload stats |
| `src/discovery/inventory_workload.rs:521` | `fd_resources_attempt` | `cover:proc` | - | STAYS raw fd-census opendir; no crate equivalent | |
| `src/discovery/inventory_workload.rs:567` | `fd_resources_attempt` | `cover:proc` | - | STAYS fd path spelling for census | |
| `src/discovery/loader.rs:224` | `host_monotonic_ns` | `cover:proc` | - | STAYS time-namespace clock reads; no crate equivalent | |
| `src/discovery/loader.rs:225` | `host_monotonic_ns` | `cover:proc` | - | STAYS timens_offsets clock read; no crate equivalent | |
| `src/discovery/member_stop.rs:366` | `process_gone` | `cover:proc` | - | STAYS (exit verdict) | `symlink_metadata` `NotFound` verdict |
| `src/discovery/member_stop.rs:561` | `open_exec_row` | `cover:proc` | - | STAYS (target-fs access per owner) | `/proc/{pid}/root` paths/opens |
| `src/discovery/noise.rs:103` | `scrub_discovery_noise_text` | `cover:proc` | - | NOT privacy scrubber text matching, not a read | |
| `src/discovery/noise.rs:104` | `scrub_discovery_noise_text` | `cover:proc` | - | NOT privacy scrubber text matching, not a read | |
| `src/discovery/noise.rs:98` | `scrub_discovery_noise_text` | `cover:proc` | - | NOT privacy scrubber text matching, not a read | |
| `src/discovery/noise.rs:99` | `scrub_discovery_noise_text` | `cover:proc` | - | NOT privacy scrubber text matching, not a read | |
| `src/discovery/pause.rs:3376` | `read_task_states` | `cover:proc` | - | STAYS task-dir census via read_dir; no crate census API | |
| `src/discovery/pause.rs:3414` | `read_task_samples` | `cover:proc` | - | STAYS task-dir census via read_dir; no crate census API | |
| `src/discovery/refresh_queue.rs:394` | `relieve_one` | `cover:proc` | - | STAYS (verdicts) | `Path::exists()` liveness probes |
| `src/discovery/refresh_queue.rs:408` | `relieve_one` | `cover:proc` | - | STAYS (verdicts) | `Path::exists()` liveness probes |
| `src/discovery/scan.rs:10219` | `scan_view_examined_mode` | `cover:proc` | - | NOT mem path in skip label, not a read | |
| `src/discovery/scan.rs:1695` | `preopen_same_root` | `cover:proc` | - | STAYS per-pid root path for preopen scoping | |
| `src/discovery/scan.rs:58` | `<top>` | `exact:mountinfo-consts-def` | - | STAYS scan-local chunk const shared by several readers; the ported pass carries its own bound | chunk-size const consumed by the ported pass loop |
| `src/discovery/scan.rs:9004` | `open_map_files` | `cover:proc` | - | OUT → identity lane (bridge) | `map_files` opens/stats |
| `src/discovery/scan.rs:9029` | `exe_target` | `cover:proc` | - | STAYS (seam default) | `ScanIo` seam default (live link) |
| `src/discovery/sweep_attribution.rs:1293` | `try_snapshot` | `cover:proc` | - | OUT → hostenv lane (copies collapse there) | `/proc/self/fd` counts |
| `src/doctor.rs:1348` | `loader_sample_exes` | `cover:proc` | - | STAYS (diagnostics; ELF lane facts) | `/proc/{pid}/exe` path vec for loader facts |
| `src/doctor.rs:1527` | `static_probe_anchor` | `cover:proc` | - | STAYS self-exe anchor path; probe stays doctor-side | |
| `src/doctor.rs:1544` | `assess_target_readability` | `cover:proc` | - | STAYS (target-fs access per owner) | `/proc/{pid}/root` paths/opens |
| `src/doctor.rs:1553` | `assess_target_readability` | `cover:proc` | - | OUT (mem mechanism, stays per owner) | `/proc/.../mem` opens/paths |
| `src/doctor.rs:1679` | `proc_mem_check` | `cover:proc` | - | OUT (mem mechanism, stays per owner) | `/proc/.../mem` opens/paths |
| `src/doctor.rs:1786` | `is_scan_row` | `cover:proc` | - | STAYS (row classifier, not a read) | scan-row classifier |
| `src/doctor.rs:1812` | `scan_pid_suffix` | `cover:proc` | - | STAYS (parser over names, not a read) | pid-suffix parser |
| `src/doctor.rs:192` | `probe_with_host` | `cover:proc` | - | STAYS probe path const | |
| `src/doctor.rs:242` | `probe_with_host` | `cover:proc` | - | NOT placeholder spelling in diagnostic, not a read | |
| `src/doctor.rs:577` | `kernel_release_check` | `cover:proc` | - | STAYS (kernel-facts reads; hostenv candidacy) | `/proc/sys/kernel/osrelease` reads |
| `src/doctor.rs:692` | `paranoid_check` | `cover:proc` | - | STAYS (same) | `perf_event_paranoid` reads |
| `src/doctor.rs:693` | `paranoid_check` | `cover:proc` | - | STAYS probe path const | |
| `src/fanotify.rs:1776` | `open_file_for_mark_impl` | `cover:proc` | - | STAYS (fanotify probe policy) | probe fd paths |
| `src/fanotify.rs:209` | `observer_mount_namespace_differs_from_init` | `cover:proc` | - | STAYS mnt link texts compared directly; no inode parse | |
| `src/fanotify.rs:210` | `observer_mount_namespace_differs_from_init` | `cover:proc` | - | STAYS mnt link texts compared directly; no inode parse | |
| `src/fanotify.rs:2848` | `measure_fionread_unit` | `cover:proc` | - | STAYS (fanotify probe policy) | probe fd paths |
| `src/fanotify.rs:489` | `display_path_for` | `cover:proc` | - | STAYS (identity-adjacent naming) | fd/exe link reads for display/naming |
| `src/fanotify.rs:502` | `resolve_loader_exe` | `cover:proc` | - | STAYS (identity-adjacent naming) | fd/exe link reads for display/naming |
| `src/fd_budget.rs:251` | `sample` | `cover:proc` | - | OUT → hostenv lane (THE fd owner) | fd count via `/proc/self/fd` + rlimit |
| `src/inspect.rs:183` | `render_text_with_application` | `cover:proc` | - | OUT (mem mechanism, stays per owner) | `/proc/.../mem` opens/paths |
| `src/inspect_system.rs:2385` | `prepare_count_manifests` | `cover:proc` | - | STAYS (validation, not a read) | `/proc/` prefix check |
| `src/inspect_system.rs:801` | `collect_members_identity` | `cover:proc` | - | STAYS census roots stay; discovery policy | |
| `src/inspect_system.rs:820` | `collect_members_identity` | `cover:proc` | - | STAYS census roots stay; discovery policy | |
| `src/inspect_system/inventory_cgroup.rs:1106` | `collect_with` | `cover:proc` | - | STAYS pid_is_user_process census over /proc stays; discovery policy | |
| `src/inventory/dashboard.rs:2124` | `open` | `cover:proc` | - | OUT (output/sink mechanisms) | `/proc/self/fd/N` re-opens/paths for stdio + linkat |
| `src/memory_counters.rs:868` | `proc_pid_live` | `cover:proc` | - | STAYS (verdicts) | `Path::exists()` liveness probes |
| `src/memory_counters.rs:889` | `self_private_dirty_kb` | `cover:proc` | - | STAYS (memory-counters policy) | smaps_rollup `Private_Dirty` first token |
| `src/output.rs:1677` | `unnamed_link_source` | `cover:proc` | - | OUT (output/sink mechanisms) | `/proc/self/fd/N` re-opens/paths for stdio + linkat |
| `src/pidns.rs:242` | `numbering` | `cover:proc` | - | STAYS (numbering policy) | numbering/census roots |
| `src/pidns.rs:94` | `read_own_pidns_link` | `cover:proc` | - | STAYS link read; parse switches at :72 row | link read stays; inode parse switches |
| `src/process.rs:1560` | `open_proc_dir` | `cover:proc` | `proc_dir::ProcDir::open` | SHAPE | path construction rewritten as ProcDir::open |
| `src/process.rs:1898` | `max_pid` | `cover:proc` | - | STAYS pid_max knob read; stays (no crate knob API) | |
| `src/process.rs:2475` | `leader_exiting_not_zombie` | `cover:ident:read_proc_stat` | `stat::read_stat_bytes` | SHAPE | call switches to open + read_stat_bytes |
| `src/process.rs:2501` | `read_proc_stat` | `cover:ident:read_proc_stat` | `stat::read_stat_bytes` | SHAPE | open+read composition; switch to open + read_stat_bytes |
| `src/process.rs:2544` | `process_is_zombie` | `cover:ident:read_proc_stat` | `stat::read_stat_bytes` | SHAPE | call switches to open + read_stat_bytes |
| `src/process.rs:2560` | `process_is_kthread` | `cover:ident:read_proc_stat` | `stat::read_stat_bytes` | SHAPE | call switches to open + read_stat_bytes |
| `src/process.rs:2581` | `leader_stat_live` | `cover:ident:read_proc_stat` | `stat::read_stat_bytes` | SHAPE | call switches to open + read_stat_bytes |
| `src/process.rs:2612` | `generation_dead` | `cover:ident:read_proc_stat` | `stat::read_stat_bytes` | SHAPE | call switches to open + read_stat_bytes |
| `src/process.rs:2640` | `process_start_time` | `cover:ident:read_proc_stat` | `stat::read_stat_bytes` | SHAPE | call switches to open + read_stat_bytes |
| `src/process.rs:2679` | `process_stat_pair` | `cover:ident:read_proc_stat` | `stat::read_stat_bytes` | SHAPE | call switches to open + read_stat_bytes |
| `src/process/view_filesystem.rs:1089` | `open_host_regular` | `cover:proc` | - | OUT → heldfile lane | held-regular-file re-opens |
| `src/process/view_filesystem.rs:1225` | `open_pinned_regular` | `cover:proc` | - | OUT → heldfile lane | held-regular-file re-opens |
| `src/process/view_filesystem.rs:370` | `metered_cold_closing_proof` | `cover:task` | - | STAYS task-dir base spelling; opens switch separately | |
| `src/process/view_filesystem.rs:626` | `observer_mount_namespace` | `cover:proc` | - | STAYS namespace identity via metadata (identity numbering) | |
| `src/process/view_filesystem.rs:945` | `mapped_file_metadata` | `cover:proc` | `proc_dir::ProcDir::open` | SHAPE | dir open restructured onto ProcDir::open |
| `src/process_access.rs:163` | `live_open_mem` | `cover:proc` | - | OUT (mem mechanism, stays per owner) | `/proc/.../mem` opens/paths |
| `src/process_access.rs:75` | `own_label` | `cover:proc` | - | OUT → hostenv lane (label) | security label reads |
| `src/process_access.rs:76` | `own_label` | `cover:proc` | - | STAYS LSM label fallback read; no crate equivalent | |
| `src/run.rs:2264` | `spawn_prepared` | `cover:proc` | - | STAYS (run/fd mechanisms) | fd-exec path + exe observation |
| `src/run.rs:2652` | `revalidate_after_exec` | `cover:proc` | - | STAYS (run policy; identity-shaped) | O_PATH open + link + identity observation |
| `src/run.rs:5788` | `seal_owned_handoff_profile` | `cover:proc` | - | STAYS (kernel-facts reads; hostenv candidacy) | `/proc/sys/kernel/osrelease` reads |
| `src/run.rs:9179` | `read_exe_observation_with` | `cover:proc` | - | STAYS (run/fd mechanisms) | fd-exec path + exe observation |
| `src/run.rs:9255` | `resolve_pid_caller_with` | `cover:proc` | - | OUT exe path for caller resolution; identity lane | |
| `src/run/root_fence_runtime.rs:245` | `document` | `cover:proc` | - | STAYS (kernel-facts reads; hostenv candidacy) | `/proc/sys/kernel/osrelease` reads |
| `src/scope.rs:571` | `reader_timens_skews_boottime` | `cover:proc` | - | STAYS timens_offsets clock read; no crate equivalent | |
| `src/semantic_capture.rs:2175` | `current_uptime_ticks` | `cover:proc` | - | STAYS (clock fact) | uptime → ticks |
| `src/sink.rs:462` | `proc_self_fd_reopen` | `cover:proc` | - | OUT (output/sink mechanisms) | `/proc/self/fd/N` re-opens/paths for stdio + linkat |
| `src/sink.rs:508` | `private_description` | `cover:proc` | - | OUT (output/sink mechanisms) | `/proc/self/fd/N` re-opens/paths for stdio + linkat |
| `src/timing.rs:552` | `read_resource_sample` | `cover:ident:read_proc_file` | - | STAYS local read_to_string wrapper; read stays std | |
| `src/timing.rs:552` | `read_resource_sample` | `cover:proc` | - | STAYS io path for local read; parse switches at its own line | |
| `src/uretprobe_hazard.rs:437` | `target_seccomp_mode` | `cover:status` | - | STAYS status read; Seccomp parse switches at :446 row | target-status read; field parse switches |
| `src/uretprobe_hazard.rs:621` | `current` | `cover:proc` | - | STAYS paranoid knob reads; hazard verdicts stay | |
| `src/uretprobe_hazard.rs:892` | `probe_parent` | `cover:proc` | - | OUT (attach use, no read) | attach-group path argument (not a read) |
| `src/userns.rs:118` | `read_own_userns_link` | `cover:proc` | - | STAYS link read; parse switches at :96 row | link read stays; kind+inode parse switches |
| `*_tests.rs`, `*_tests/*`, `*/tests/*`, `*/tests.rs`, `tests/*`, `*_test_support.rs`, `*test_subject.rs`, `d4_*_cells.rs` | fixtures, polls, oracles in whole-test files; inline `mod tests` spans exempt with counts reported | TEST (blanket; every test-hit file must match) |

## 9. What the crate API covers (for the switch-over)

PORTED (new code): `stat` (incl. `parse_stat`/`StatFields` + `num_threads`),
`status` (incl. `status_cap_eff`, `status_seccomp_value`,
`status_seccomp_filters`, `status_threads`, `status_rss_hwm_kb`),
`maps` + `maps_read`, `mountinfo`, `metered`, `fdinfo` (incl. `fdinfo_pid`),
`cgroup` (incl. `cgroup_v2_relative`), `ns`, `proc_dir`, `error`.
SERVED-via rows name the exact crate function + any adapter (field
mapping, expect policy, strictness delta) in §1–§8.
