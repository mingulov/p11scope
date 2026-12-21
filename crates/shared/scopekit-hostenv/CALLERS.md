<!-- SPDX-License-Identifier: GPL-3.0-or-later -->
<!-- SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com> -->
# Caller inventory for `scopekit-hostenv`

Base: `0c3f38f79` (historical lane base; provenance for the
`--lane-base` hygiene mode of `scripts/check-callers.py` only. The
generated rows below are current-tree, regenerated mechanically.
`--lane-base` can only pass at that historical base revision -
its committed-delta check compares against it - so on this
integrated tree it fails by design; run the default content mode.)

## Method

Generated, not hand-validated. `scripts/callers_scan.py` greps `src/`
+ `crates/` (minus `crates/shared/` except
`crates/shared/scopekit-hostenv/` itself, whose mechanism is live
production code since the hostenv swap; each remaining shared
crate carries its own caller inventory, so their rows live there)
for the hostenv battery: fd-limit and lease
symbols (`FdLease`, `ReservationOwner`, `IoResources`, `ReservedPin`,
lease method calls, refusal strings), every
rlimit/capset/capget/prlimit/close-range/mallopt call token, the
`EMFILE`/`ENFILE` vocabulary, and the domain literals (bare
`/proc/self/fd`, `CapEff:`/`CapPrm:`/`CapInh:`/`CapAmb:`, `/ns/user`,
`user:[`, `/proc/self/attr/`). Comments and `use` lines are excluded
up front; production and test hits are classified by the scanner's
own spans, never by a hand-written claim.

The generated table below (between the `generated:begin/end`
markers) has one row per attributed hit line, sorted by (path,
line): site, call text, battery labels, scanner class
(production/test). `scripts/generate-callers.py` regenerates it
after any source change; `scripts/check-callers.py` (run by
`tests/callers_closure.rs`) requires the committed mechanical cells
to equal the regeneration exactly and prints a unified diff on any
drift. The trailing Notes column is hand-written prose (former
disposition text); the gate does not parse it, and regeneration
carries it forward by site, then by call text, then by enclosing
function. Do not edit the mechanical columns by hand - regenerate.

Deliberately not battery hits (each is classified by another layer
or owned elsewhere): generic directory verbs (`read_dir`,
`getdents`, `openat`, `File::open`, `metadata`, `read_link`) are
shared with other lanes' readers - hostenv's census sites co-occur
with the bare-fd-path literal, `libc::dirfd`, or fn-name hits;
syntax tokens are matched in code only (string/comment contents
blanked, format captures kept), so a token appearing only as
message text rows nothing - the literal patterns (domain paths,
`CapEff:` lines, env-var names, errno/refusal vocabulary) are the
deliberate exception, matched as text by design; `crates/ebpf` and
`crates/ebpf-common` have no hostenv use. `tests/` is out of scope by brief (guards
and fixtures there touch hostenv vocabulary - e.g.
`tests/architecture_guards.rs` pins the `setrlimit` sites,
`tests/capture_stderr_delivery.rs` and
`tests/t7_adaptive_capacity.rs` use rlimit/EMFILE fixtures; the
universe exclusion is by brief regardless).

Ownership handoff (plan section 2.8 rule 2): `/proc` text parsers
have one owner, `scopekit-procfs`. Hostenv keeps the status read at
`caps::read_effective` and calls that crate's `CapEff` parser.
Capability decisions and task identity still belong to their callers.

Out-of-battery handoffs (prose, not generated rows):
The live CapEff consumers use the procfs parser. `parse_user_ns_link` in
`src/userns.rs` and its thread-self use in `src/uretprobe_hazard.rs`
(procfs owns ns-link parsing); the `Threads:` status read in
`crates/discover/src/isolation.rs` (procfs owns status parsing, not
the hostenv job); message-only cap-name mentions with no mechanism
get no row.

## Serving shapes (no behaviour deltas)

Behaviour is identical everywhere; the crate differs from the in-tree
code in nine serving shapes only, each pinned by a differential test:

| ID | What | Where the value lives |
|----|------|------------------------|
| S1 | `RaiseNofileOutcome.error` and the `raise_nofile_soft_with` closures carry `std::io::Error` instead of `String`. | `Display` text is byte-identical to the stored `String` (the in-tree code stored `io::Error::to_string()`); `nofile_startup_line` keeps formatting it in the app. |
| S2 | `FdReserveTick::breached`, `reserve_defers` and `reserve_defers_next_open` take `reserve: u64` as a parameter. | Reserves stay named constants in the app (design 6.5); the differential tests run the judgments at `FD_RESERVE = 128`. |
| S3 | `is_handle_exhaustion_error(&io::Error)` serves the two sites that hold an `io::Error` (`sink`, `bpf-multi`) over the one errno classifier. | Same match, same errnos; the recorded `HEXHAUST` corpus replays every errno through both shapes (`recorded_predicates_match`), plus a no-errno case. |
| S4 | `FdReserveTick::opened()` exposes the same-tick debit count. | Serves two app test assertions (`engine_tests.rs:62397,62464`); the in-tree `#[cfg(test)] opened_for_test` cannot serve downstream tests. |
| S5 | `read_nofile_limits()` factors the one `getrlimit` owner behind the raise and the census readers. | Same syscall, same order; serves the SHAPE census sites. |
| S6 | Lease judgments take `LeasePolicy { headroom, workers, retained, immediate_fds }` instead of the census `SegmentPolicy`. | Reserves stay app-side (design 6.5): the app passes `IMMEDIATE_FDS`; the envelope floor is derived from behavior (`ENVELOPE flip=3`), not transcribed. Sound for `immediate_fds >= 3` (max immediate spend); below, the ledger invariant fires fail-closed (see `lease.rs`, `immediate_envelope_below_floor_fires_invariant`). |
| S7 | `ReservationOwner::snapshot()` supersedes the `cfg(test)` tuple readers (`state_for_test`, `examined_for_test`). | One typed snapshot (14 fields) serves differential replay and future app tests; same lock semantics as `state_for_test` (panics on poison). |
| S8 | `FdLease::is_immediate_io()` exposes the routing flag. | Serves the staying `ProofPools::for_lease`; pinned by a construction-matrix unit test plus the byte-diff (the flag is module-private in-tree). |
| S9 | `userns::classify_outcome` takes the parsed inode outcome plus the escaped link text instead of reading, parsing and escaping. | Grammar (procfs) and escaper (`render`) stay out; the verdict construction and evidence formats move exactly (`recorded_classify_matches`). |

## Generated caller table

<!-- generated:begin -->
| Site | Call | Battery labels | Class | Notes |
|------|------|---------------|-------|-------|
| `crates/bpf-multi/src/lib.rs:297` | fn is_exhaustion_err(e: &io::Error) -> bool { | fd-is-exhaustion-multi | prod | SERVED (use site calls the crate at switch-over; helper deletes, killing the sync comment) |
| `crates/bpf-multi/src/lib.rs:299` | .is_some_and(\|errno\| errno == libc::EMFILE \|\| errno == libc::ENFILE) | fd-emfile,fd-enfile | prod | SERVED (use site calls the crate at switch-over; helper deletes, killing the sync comment) |
| `crates/bpf-multi/src/lib.rs:444` | Err(error) if is_exhaustion_err(&error) => { | fd-is-exhaustion-multi | prod | SERVED (use site calls the crate at switch-over; helper deletes, killing the sync comment) |
| `crates/bpf-multi/src/lib.rs:842` | for errno in [0, libc::EINVAL, libc::EPERM, libc::EACCES, libc::EMFILE] { | fd-emfile | test |  |
| `crates/bpf-multi/src/lib.rs:962` | Err::<Vec<(u64, u64)>, _>(os_error(libc::EMFILE)) | fd-emfile | test |  |
| `crates/bpf-multi/src/lib.rs:1004` | return Err(os_error(libc::EMFILE)); | fd-emfile | test |  |
| `crates/discover/src/isolation.rs:1779` | fn prlimit64_on_other_pids_evaluates_to_eacces() { | rlimit-prlimit | test |  |
| `crates/discover/src/isolation.rs:1787` | libc::SYS_prlimit64 as u32, | rlimit-prlimit | test |  |
| `crates/discover/src/main.rs:25` | fn active_caps() -> u64 { | cap-active | prod | STAYS (drop-verification policy: 4-set OR + fail-open differs from the observer's effective-set read) |
| `crates/discover/src/main.rs:32` | let value = ["CapInh:", "CapPrm:", "CapEff:", "CapAmb:"] | cap-amb-line,cap-eff-line,cap-inh-line,cap-prm-line | prod | STAYS (drop-verification policy: 4-set OR + fail-open differs from the observer's effective-set read) |
| `crates/discover/src/main.rs:103` | struct CapHeader { | cap-header | prod | STAYS (acknowledged: helper-local FFI layout) |
| `crates/discover/src/main.rs:110` | struct CapData { | cap-data | prod | STAYS (acknowledged: helper-local FFI layout) |
| `crates/discover/src/main.rs:116` | fn clear_capabilities() -> Result<(), String> { | cap-clear | prod | STAYS (helper drop with helper errors; no capget, unlike `drop_to_keep`) |
| `crates/discover/src/main.rs:117` | let mut header = CapHeader { | cap-header | prod | STAYS (acknowledged: helper-local FFI layout) |
| `crates/discover/src/main.rs:121` | let data = [CapData { | cap-data | prod | STAYS (acknowledged: helper-local FFI layout) |
| `crates/discover/src/main.rs:126` | if unsafe { libc::syscall(libc::SYS_capset, &mut header, data.as_ptr()) } != 0 | cap-sys-set | prod | STAYS (helper drop with helper errors; no capget, unlike `drop_to_keep`) |
| `crates/discover/src/main.rs:129` | libc::PR_CAP_AMBIENT, | cap-ambient | prod | STAYS (helper drop with helper errors; no capget, unlike `drop_to_keep`) |
| `crates/discover/src/main.rs:130` | libc::PR_CAP_AMBIENT_CLEAR_ALL, | cap-ambient-clear | prod | STAYS (helper drop with helper errors; no capget, unlike `drop_to_keep`) |
| `crates/discover/src/main.rs:158` | fn close_range_syscall() -> io::Result<()> { | close-range-syscall | prod | STAYS (helper-private close path) |
| `crates/discover/src/main.rs:159` | if unsafe { libc::syscall(libc::SYS_close_range, 3u32, u32::MAX, 0) } == 0 { | close-sys | prod | STAYS (helper-private close path) |
| `crates/discover/src/main.rs:166` | fn close_fd(fd: RawFd) -> io::Result<()> { | close-fd | prod | STAYS (helper-private close path) |
| `crates/discover/src/main.rs:174` | fn collect_proc_fd_snapshot(path: &std::path::Path) -> io::Result<(RawFd, Vec<RawFd>)> { | close-collect | prod | STAYS (helper-private snapshot for closing, not census) |
| `crates/discover/src/main.rs:177` | let directory = unsafe { libc::opendir(path.as_ptr()) }; | close-opendir | prod | STAYS (helper-private snapshot for closing, not census) |
| `crates/discover/src/main.rs:182` | let enumeration_fd = unsafe { libc::dirfd(directory) }; | close-dirfd | prod | STAYS (helper-private snapshot for closing, not census) |
| `crates/discover/src/main.rs:189` | let entry = unsafe { libc::readdir(directory) }; | close-readdir | prod | STAYS (helper-private snapshot for closing, not census) |
| `crates/discover/src/main.rs:213` | let close = if unsafe { libc::closedir(directory) } == 0 { | close-closedir | prod | STAYS (helper-private snapshot for closing, not census) |
| `crates/discover/src/main.rs:225` | fn close_inherited_descriptors_with<R, S, C>( | close-inherited-with | prod | STAYS (helper-private close path) |
| `crates/discover/src/main.rs:246` | "incomplete /proc/self/fd snapshot omitted its enumeration descriptor", | fd-self-fd | prod | STAYS (helper-private close path) |
| `crates/discover/src/main.rs:261` | fn close_inherited_descriptors() -> io::Result<()> { | close-inherited | prod | STAYS (helper-private close path) |
| `crates/discover/src/main.rs:262` | close_inherited_descriptors_with( | close-inherited-with | prod | STAYS (helper-private close path) |
| `crates/discover/src/main.rs:263` | close_range_syscall, | close-range-syscall | prod | STAYS (helper-private close path) |
| `crates/discover/src/main.rs:264` | \|\| collect_proc_fd_snapshot(std::path::Path::new("/proc/self/fd")), | close-collect,fd-self-fd | prod | STAYS (helper-private close path) |
| `crates/discover/src/main.rs:265` | close_fd, | close-fd | prod | STAYS (helper-private close path) |
| `crates/discover/src/main.rs:290` | "MALLOC_ARENA_MAX", | alloc-max | prod | STAYS (helper env-scrub policy) |
| `crates/discover/src/main.rs:291` | "MALLOC_ARENA_TEST", | alloc-test-var | prod | STAYS (helper env-scrub policy) |
| `crates/discover/src/main.rs:334` | close_inherited_descriptors() | close-inherited | prod | STAYS (helper-private close path) |
| `crates/discover/src/main.rs:365` | clear_capabilities()?; | cap-clear | prod | STAYS (helper drop with helper errors; no capget, unlike `drop_to_keep`) |
| `crates/discover/src/main.rs:385` | \|\| active_caps() != 0 | cap-active | prod | STAYS (drop-verification policy: 4-set OR + fail-open differs from the observer's effective-set read) |
| `crates/discover/src/main.rs:1335` | let error = collect_proc_fd_snapshot(&directory).unwrap_err(); | close-collect | test |  |
| `crates/discover/src/main.rs:1337` | let leaked = std::fs::read_dir("/proc/self/fd") | fd-self-fd | test |  |
| `crates/discover/src/main.rs:1387` | let result = close_inherited_descriptors_with( | close-inherited-with | test |  |
| `crates/discover/src/main.rs:1414` | let result = close_inherited_descriptors_with( | close-inherited-with | test |  |
| `crates/discover/src/main.rs:1435` | let result = close_inherited_descriptors_with( | close-inherited-with | test |  |
| `crates/shared/scopekit-hostenv/src/allocator.rs:36` | pub const MALLOC_ARENA_CAP: i32 = 2; | alloc-cap | prod | SERVED (`scopekit_hostenv::allocator::MALLOC_ARENA_CAP`) |
| `crates/shared/scopekit-hostenv/src/allocator.rs:39` | pub const MALLOC_ARENA_ENV: &str = "MALLOC_ARENA_MAX"; | alloc-env,alloc-max | prod | SERVED (`scopekit_hostenv::allocator::MALLOC_ARENA_ENV`) |
| `crates/shared/scopekit-hostenv/src/allocator.rs:43` | pub enum AllocatorTuning { | alloc-tuning | prod | SERVED (`scopekit_hostenv::allocator::AllocatorTuning`) |
| `crates/shared/scopekit-hostenv/src/allocator.rs:61` | pub fn decide_arena_cap(env: Option<&OsStr>) -> Option<i32> { | alloc-decide | prod | SERVED (`scopekit_hostenv::allocator::decide_arena_cap`) |
| `crates/shared/scopekit-hostenv/src/allocator.rs:65` | Some(MALLOC_ARENA_CAP) | alloc-cap | prod | SERVED (`scopekit_hostenv::allocator::decide_arena_cap`) |
| `crates/shared/scopekit-hostenv/src/allocator.rs:72` | fn set_arena_max(arenas: i32) -> bool { | alloc-set | prod | SERVED (`scopekit_hostenv::allocator::set_arena_max`) |
| `crates/shared/scopekit-hostenv/src/allocator.rs:79` | unsafe { libc::mallopt(libc::M_ARENA_MAX, arenas as libc::c_int) != 0 } | alloc-m-arena,alloc-mallopt | prod | SERVED (`scopekit_hostenv::allocator::set_arena_max`) |
| `crates/shared/scopekit-hostenv/src/allocator.rs:89` | fn arenas_supported() -> bool { | alloc-supported | prod | SERVED (`scopekit_hostenv::allocator::arenas_supported`) |
| `crates/shared/scopekit-hostenv/src/allocator.rs:97` | fn map_set_result(ok: bool, arenas: i32) -> AllocatorTuning { | alloc-map,alloc-tuning | prod | SERVED (`scopekit_hostenv::allocator::map_set_result`) |
| `crates/shared/scopekit-hostenv/src/allocator.rs:99` | AllocatorTuning::Applied { arenas } | alloc-tuning | prod | SERVED (`scopekit_hostenv::allocator::map_set_result`) |
| `crates/shared/scopekit-hostenv/src/allocator.rs:101` | AllocatorTuning::Failed | alloc-tuning | prod | SERVED (`scopekit_hostenv::allocator::map_set_result`) |
| `crates/shared/scopekit-hostenv/src/allocator.rs:114` | pub fn map_set_result(ok: bool, arenas: i32) -> super::AllocatorTuning { | alloc-map,alloc-tuning | test |  |
| `crates/shared/scopekit-hostenv/src/allocator.rs:115` | super::map_set_result(ok, arenas) | alloc-map | test |  |
| `crates/shared/scopekit-hostenv/src/allocator.rs:121` | pub fn apply_allocator_tuning_for_env(env: Option<&OsStr>) -> AllocatorTuning { | alloc-apply-env,alloc-tuning | prod | SERVED (`scopekit_hostenv::allocator::apply_allocator_tuning_for_env`) |
| `crates/shared/scopekit-hostenv/src/allocator.rs:122` | let Some(arenas) = decide_arena_cap(env) else { | alloc-decide | prod | SERVED (`scopekit_hostenv::allocator::apply_allocator_tuning_for_env`) |
| `crates/shared/scopekit-hostenv/src/allocator.rs:123` | return AllocatorTuning::SkippedEnvVar; | alloc-tuning | prod | SERVED (`scopekit_hostenv::allocator::apply_allocator_tuning_for_env`) |
| `crates/shared/scopekit-hostenv/src/allocator.rs:125` | if !arenas_supported() { | alloc-supported | prod | SERVED (`scopekit_hostenv::allocator::apply_allocator_tuning_for_env`) |
| `crates/shared/scopekit-hostenv/src/allocator.rs:126` | return AllocatorTuning::Unsupported; | alloc-tuning | prod | SERVED (`scopekit_hostenv::allocator::apply_allocator_tuning_for_env`) |
| `crates/shared/scopekit-hostenv/src/allocator.rs:128` | map_set_result(set_arena_max(arenas), arenas) | alloc-map,alloc-set | prod | SERVED (`scopekit_hostenv::allocator::apply_allocator_tuning_for_env`) |
| `crates/shared/scopekit-hostenv/src/allocator.rs:135` | pub fn apply_allocator_tuning() -> AllocatorTuning { | alloc-apply,alloc-tuning | prod | SERVED (`scopekit_hostenv::allocator::apply_allocator_tuning`) |
| `crates/shared/scopekit-hostenv/src/allocator.rs:136` | apply_allocator_tuning_for_env(std::env::var_os(MALLOC_ARENA_ENV).as_deref()) | alloc-apply-env,alloc-env | prod | SERVED (`scopekit_hostenv::allocator::apply_allocator_tuning`) |
| `crates/shared/scopekit-hostenv/src/allocator.rs:145` | assert_eq!(decide_arena_cap(None), Some(MALLOC_ARENA_CAP)); | alloc-cap,alloc-decide | test |  |
| `crates/shared/scopekit-hostenv/src/allocator.rs:146` | assert_eq!(MALLOC_ARENA_CAP, 2); | alloc-cap | test |  |
| `crates/shared/scopekit-hostenv/src/allocator.rs:153` | decide_arena_cap(Some(OsStr::new(value))), | alloc-decide | test |  |
| `crates/shared/scopekit-hostenv/src/allocator.rs:155` | "explicit MALLOC_ARENA_MAX={value:?} must win" | alloc-max | test |  |
| `crates/shared/scopekit-hostenv/src/allocator.rs:163` | apply_allocator_tuning_for_env(Some(OsStr::new("8"))), | alloc-apply-env | test |  |
| `crates/shared/scopekit-hostenv/src/allocator.rs:164` | AllocatorTuning::SkippedEnvVar | alloc-tuning | test |  |
| `crates/shared/scopekit-hostenv/src/allocator.rs:171` | map_set_result(true, 2), | alloc-map | test |  |
| `crates/shared/scopekit-hostenv/src/allocator.rs:172` | AllocatorTuning::Applied { arenas: 2 } | alloc-tuning | test |  |
| `crates/shared/scopekit-hostenv/src/allocator.rs:174` | assert_eq!(map_set_result(false, 2), AllocatorTuning::Failed); | alloc-map,alloc-tuning | test |  |
| `crates/shared/scopekit-hostenv/src/allocator.rs:191` | apply_allocator_tuning_for_env(None), | alloc-apply-env | test |  |
| `crates/shared/scopekit-hostenv/src/allocator.rs:192` | AllocatorTuning::Applied { arenas: 2 } | alloc-tuning | test |  |
| `crates/shared/scopekit-hostenv/src/allocator.rs:198` | std::env::set_var(MALLOC_ARENA_ENV, "8"); | alloc-env | test |  |
| `crates/shared/scopekit-hostenv/src/allocator.rs:200` | assert_eq!(apply_allocator_tuning(), AllocatorTuning::SkippedEnvVar); | alloc-apply,alloc-tuning | test |  |
| `crates/shared/scopekit-hostenv/src/allocator.rs:202` | std::env::remove_var(MALLOC_ARENA_ENV); | alloc-env | test |  |
| `crates/shared/scopekit-hostenv/src/allocator.rs:205` | apply_allocator_tuning(), | alloc-apply | test |  |
| `crates/shared/scopekit-hostenv/src/allocator.rs:206` | AllocatorTuning::Applied { arenas: 2 } | alloc-tuning | test |  |
| `crates/shared/scopekit-hostenv/src/allocator.rs:214` | apply_allocator_tuning_for_env(None), | alloc-apply-env | test |  |
| `crates/shared/scopekit-hostenv/src/allocator.rs:215` | AllocatorTuning::Unsupported | alloc-tuning | test |  |
| `crates/shared/scopekit-hostenv/src/caps.rs:19` | pub const CAP_CHOWN_BIT: u32 = 0; | cap-bit | prod | SERVED (`scopekit_hostenv::caps::CAP_*_BIT`) |
| `crates/shared/scopekit-hostenv/src/caps.rs:22` | pub const CAP_DAC_OVERRIDE_BIT: u32 = 1; | cap-bit | prod | SERVED (`scopekit_hostenv::caps::CAP_*_BIT`) |
| `crates/shared/scopekit-hostenv/src/caps.rs:25` | pub const CAP_DAC_READ_SEARCH_BIT: u32 = 2; | cap-bit | prod | SERVED (`scopekit_hostenv::caps::CAP_*_BIT`) |
| `crates/shared/scopekit-hostenv/src/caps.rs:28` | pub const CAP_FOWNER_BIT: u32 = 3; | cap-bit | prod | SERVED (`scopekit_hostenv::caps::CAP_*_BIT`) |
| `crates/shared/scopekit-hostenv/src/caps.rs:31` | pub const CAP_KILL_BIT: u32 = 5; | cap-bit | prod | SERVED (`scopekit_hostenv::caps::CAP_*_BIT`) |
| `crates/shared/scopekit-hostenv/src/caps.rs:35` | pub const CAP_SETGID_BIT: u32 = 6; | cap-bit | prod | SERVED (`scopekit_hostenv::caps::CAP_*_BIT`) |
| `crates/shared/scopekit-hostenv/src/caps.rs:36` | pub const CAP_SETUID_BIT: u32 = 7; | cap-bit | prod | SERVED (`scopekit_hostenv::caps::CAP_*_BIT`) |
| `crates/shared/scopekit-hostenv/src/caps.rs:39` | pub const CAP_SYS_PTRACE_BIT: u32 = 19; | cap-bit | prod | SERVED (`scopekit_hostenv::caps::CAP_*_BIT`) |
| `crates/shared/scopekit-hostenv/src/caps.rs:42` | pub const CAP_SYS_ADMIN_BIT: u32 = 21; | cap-bit | prod | SERVED (`scopekit_hostenv::caps::CAP_*_BIT`) |
| `crates/shared/scopekit-hostenv/src/caps.rs:44` | pub const CAP_PERFMON_BIT: u32 = 38; | cap-bit | prod | SERVED (`scopekit_hostenv::caps::CAP_*_BIT`) |
| `crates/shared/scopekit-hostenv/src/caps.rs:46` | pub const CAP_BPF_BIT: u32 = 39; | cap-bit | prod | SERVED (`scopekit_hostenv::caps::CAP_*_BIT`) |
| `crates/shared/scopekit-hostenv/src/caps.rs:49` | pub const CAP_CHECKPOINT_RESTORE_BIT: u32 = 40; | cap-bit | prod | SERVED (`scopekit_hostenv::caps::CAP_*_BIT`) |
| `crates/shared/scopekit-hostenv/src/caps.rs:54` | pub struct CapSets { | cap-sets | prod | SERVED (`scopekit_hostenv::caps::CapSets`) |
| `crates/shared/scopekit-hostenv/src/caps.rs:63` | pub fn read_sets_via_capget() -> io::Result<CapSets> { | cap-read-capget,cap-sets | prod | SERVED (`scopekit_hostenv::caps::read_sets_via_capget`) |
| `crates/shared/scopekit-hostenv/src/caps.rs:64` | let mut header = CapHeader { | cap-header | prod | SERVED (`scopekit_hostenv::caps::read_sets_via_capget`) |
| `crates/shared/scopekit-hostenv/src/caps.rs:68` | let mut data = [CapData { | cap-data | prod | SERVED (`scopekit_hostenv::caps::read_sets_via_capget`) |
| `crates/shared/scopekit-hostenv/src/caps.rs:75` | if unsafe { libc::syscall(libc::SYS_capget, &mut header, data.as_mut_ptr()) } != 0 { | cap-sys-get | prod | SERVED (`scopekit_hostenv::caps::read_sets_via_capget`) |
| `crates/shared/scopekit-hostenv/src/caps.rs:78` | Ok(CapSets { | cap-sets | prod | SERVED (`scopekit_hostenv::caps::read_sets_via_capget`) |
| `crates/shared/scopekit-hostenv/src/caps.rs:93` | pub fn read_effective() -> Option<u64> { | cap-read-eff | prod | SERVED (`scopekit_hostenv::caps::read_effective`) |
| `crates/shared/scopekit-hostenv/src/caps.rs:100` | struct CapHeader { | cap-header | prod | SERVED (`scopekit_hostenv::caps::CapHeader`) |
| `crates/shared/scopekit-hostenv/src/caps.rs:108` | struct CapData { | cap-data | prod | SERVED (`scopekit_hostenv::caps::CapData`) |
| `crates/shared/scopekit-hostenv/src/caps.rs:116` | fn mask_cap_half(word: CapData, keep: u64, shift: u32) -> CapData { | cap-data | prod | SERVED (`scopekit_hostenv::caps::mask_cap_half`) |
| `crates/shared/scopekit-hostenv/src/caps.rs:119` | CapData { | cap-data | prod | SERVED (`scopekit_hostenv::caps::mask_cap_half`) |
| `crates/shared/scopekit-hostenv/src/caps.rs:132` | pub fn drop_to_keep(keep: u64) -> io::Result<()> { | cap-drop | prod | SERVED (`scopekit_hostenv::caps::drop_to_keep`) |
| `crates/shared/scopekit-hostenv/src/caps.rs:133` | let mut header = CapHeader { | cap-header | prod | SERVED (`scopekit_hostenv::caps::drop_to_keep`) |
| `crates/shared/scopekit-hostenv/src/caps.rs:137` | let mut current = [CapData { | cap-data | prod | SERVED (`scopekit_hostenv::caps::drop_to_keep`) |
| `crates/shared/scopekit-hostenv/src/caps.rs:144` | if unsafe { libc::syscall(libc::SYS_capget, &mut header, current.as_mut_ptr()) } != 0 { | cap-sys-get | prod | SERVED (`scopekit_hostenv::caps::drop_to_keep`) |
| `crates/shared/scopekit-hostenv/src/caps.rs:154` | if unsafe { libc::syscall(libc::SYS_capset, &mut header, masked.as_ptr()) } != 0 { | cap-sys-set | prod | SERVED (`scopekit_hostenv::caps::drop_to_keep`) |
| `crates/shared/scopekit-hostenv/src/caps.rs:161` | libc::PR_CAP_AMBIENT, | cap-ambient | prod | SERVED (`scopekit_hostenv::caps::drop_to_keep`) |
| `crates/shared/scopekit-hostenv/src/caps.rs:162` | libc::PR_CAP_AMBIENT_CLEAR_ALL, | cap-ambient-clear | prod | SERVED (`scopekit_hostenv::caps::drop_to_keep`) |
| `crates/shared/scopekit-hostenv/src/caps.rs:180` | assert_eq!(CAP_CHOWN_BIT, 0); | cap-bit | test |  |
| `crates/shared/scopekit-hostenv/src/caps.rs:181` | assert_eq!(CAP_DAC_OVERRIDE_BIT, 1); | cap-bit | test |  |
| `crates/shared/scopekit-hostenv/src/caps.rs:182` | assert_eq!(CAP_DAC_READ_SEARCH_BIT, 2); | cap-bit | test |  |
| `crates/shared/scopekit-hostenv/src/caps.rs:183` | assert_eq!(CAP_FOWNER_BIT, 3); | cap-bit | test |  |
| `crates/shared/scopekit-hostenv/src/caps.rs:184` | assert_eq!(CAP_KILL_BIT, 5); | cap-bit | test |  |
| `crates/shared/scopekit-hostenv/src/caps.rs:185` | assert_eq!(CAP_SETGID_BIT, 6); | cap-bit | test |  |
| `crates/shared/scopekit-hostenv/src/caps.rs:186` | assert_eq!(CAP_SETUID_BIT, 7); | cap-bit | test |  |
| `crates/shared/scopekit-hostenv/src/caps.rs:187` | assert_eq!(CAP_SYS_PTRACE_BIT, 19); | cap-bit | test |  |
| `crates/shared/scopekit-hostenv/src/caps.rs:188` | assert_eq!(CAP_SYS_ADMIN_BIT, 21); | cap-bit | test |  |
| `crates/shared/scopekit-hostenv/src/caps.rs:189` | assert_eq!(CAP_PERFMON_BIT, 38); | cap-bit | test |  |
| `crates/shared/scopekit-hostenv/src/caps.rs:190` | assert_eq!(CAP_BPF_BIT, 39); | cap-bit | test |  |
| `crates/shared/scopekit-hostenv/src/caps.rs:191` | assert_eq!(CAP_CHECKPOINT_RESTORE_BIT, 40); | cap-bit | test |  |
| `crates/shared/scopekit-hostenv/src/caps.rs:199` | .find_map(\|line\| line.strip_prefix("CapEff:")) | cap-eff-line | test |  |
| `crates/shared/scopekit-hostenv/src/caps.rs:201` | assert_eq!(read_effective(), expected); | cap-read-eff | test |  |
| `crates/shared/scopekit-hostenv/src/caps.rs:222` | let word = CapData { | cap-data | test |  |
| `crates/shared/scopekit-hostenv/src/caps.rs:230` | CapData { | cap-data | test |  |
| `crates/shared/scopekit-hostenv/src/caps.rs:239` | CapData { | cap-data | test |  |
| `crates/shared/scopekit-hostenv/src/caps.rs:248` | CapData { | cap-data | test |  |
| `crates/shared/scopekit-hostenv/src/caps.rs:256` | let outside = CapData { | cap-data | test |  |
| `crates/shared/scopekit-hostenv/src/caps.rs:263` | CapData { | cap-data | test |  |
| `crates/shared/scopekit-hostenv/src/caps.rs:270` | let empty = CapData { | cap-data | test |  |
| `crates/shared/scopekit-hostenv/src/caps.rs:285` | read_sets_via_capget().map(\|sets\| sets.effective).ok(), | cap-read-capget | test |  |
| `crates/shared/scopekit-hostenv/src/caps.rs:286` | read_effective(), | cap-read-eff | test |  |
| `crates/shared/scopekit-hostenv/src/caps.rs:332` | observed = (at("CapEff:"), at("CapPrm:"), at("CapInh:"), at("CapAmb:")); | cap-amb-line,cap-eff-line,cap-inh-line,cap-prm-line | test |  |
| `crates/shared/scopekit-hostenv/src/caps.rs:361` | let parent_before = read_effective(); | cap-read-eff | test |  |
| `crates/shared/scopekit-hostenv/src/caps.rs:362` | let observed = child_cap_sets_after((0, 0, 0, 0), \|\| drop_to_keep(0)); | cap-drop | test |  |
| `crates/shared/scopekit-hostenv/src/caps.rs:368` | assert_eq!(read_effective(), parent_before, "the parent keeps its sets"); | cap-read-eff | test |  |
| `crates/shared/scopekit-hostenv/src/caps.rs:375` | let parent_before = read_effective(); | cap-read-eff | test |  |
| `crates/shared/scopekit-hostenv/src/caps.rs:376` | let child = read_sets_via_capget().expect("capget succeeds"); | cap-read-capget | test |  |
| `crates/shared/scopekit-hostenv/src/caps.rs:379` | \|\| drop_to_keep(u64::MAX), | cap-drop | test |  |
| `crates/shared/scopekit-hostenv/src/caps.rs:391` | assert_eq!(read_effective(), parent_before, "the parent keeps its sets"); | cap-read-eff | test |  |
| `crates/shared/scopekit-hostenv/src/fd.rs:23` | pub fn library_handle_budget_exhausted(held: usize, cap: usize) -> bool { | fd-handle-exhausted | prod | SERVED (`scopekit_hostenv::fd::library_handle_budget_exhausted`) |
| `crates/shared/scopekit-hostenv/src/fd.rs:32` | pub fn library_handle_budget_defers_next_new(held: usize, scan_new: usize, cap: usize) -> bool { | fd-handle-defers | prod | SERVED (`scopekit_hostenv::fd::library_handle_budget_defers_next_new`) |
| `crates/shared/scopekit-hostenv/src/fd.rs:39` | pub fn is_handle_exhaustion_errno(errno: i32) -> bool { | fd-is-exhaustion-errno | prod | SERVED (`scopekit_hostenv::fd::is_handle_exhaustion_errno`) |
| `crates/shared/scopekit-hostenv/src/fd.rs:40` | errno == libc::EMFILE \|\| errno == libc::ENFILE | fd-emfile,fd-enfile | prod | SERVED (`scopekit_hostenv::fd::is_handle_exhaustion_errno`) |
| `crates/shared/scopekit-hostenv/src/fd.rs:50` | error.raw_os_error().is_some_and(is_handle_exhaustion_errno) | fd-is-exhaustion-errno | prod | SERVED (`scopekit_hostenv::fd::is_handle_exhaustion_error`) |
| `crates/shared/scopekit-hostenv/src/fd.rs:56` | pub fn nofile_soft_target(soft: u64, hard: u64) -> u64 { | fd-soft-target | prod | SERVED (`scopekit_hostenv::fd::nofile_soft_target`) |
| `crates/shared/scopekit-hostenv/src/fd.rs:63` | pub struct RaiseNofileOutcome { | fd-raise-outcome | prod | SERVED (`scopekit_hostenv::fd::RaiseNofileOutcome`) |
| `crates/shared/scopekit-hostenv/src/fd.rs:75` | pub fn raise_nofile_soft_with( | fd-raise-with | prod | SERVED (`scopekit_hostenv::fd::raise_nofile_soft_with`) |
| `crates/shared/scopekit-hostenv/src/fd.rs:78` | ) -> RaiseNofileOutcome { | fd-raise-outcome | prod | SERVED (`scopekit_hostenv::fd::raise_nofile_soft_with`) |
| `crates/shared/scopekit-hostenv/src/fd.rs:82` | return RaiseNofileOutcome { | fd-raise-outcome | prod | SERVED (`scopekit_hostenv::fd::raise_nofile_soft_with`) |
| `crates/shared/scopekit-hostenv/src/fd.rs:91` | let target = nofile_soft_target(soft, hard); | fd-soft-target | prod | SERVED (`scopekit_hostenv::fd::raise_nofile_soft_with`) |
| `crates/shared/scopekit-hostenv/src/fd.rs:93` | return RaiseNofileOutcome { | fd-raise-outcome | prod | SERVED (`scopekit_hostenv::fd::raise_nofile_soft_with`) |
| `crates/shared/scopekit-hostenv/src/fd.rs:102` | Ok(()) => RaiseNofileOutcome { | fd-raise-outcome | prod | SERVED (`scopekit_hostenv::fd::raise_nofile_soft_with`) |
| `crates/shared/scopekit-hostenv/src/fd.rs:109` | Err(error) => RaiseNofileOutcome { | fd-raise-outcome | prod | SERVED (`scopekit_hostenv::fd::raise_nofile_soft_with`) |
| `crates/shared/scopekit-hostenv/src/fd.rs:123` | rlim_cur: 0, | rlimit-cur | prod | SERVED (`scopekit_hostenv::fd::read_nofile_limits`) |
| `crates/shared/scopekit-hostenv/src/fd.rs:124` | rlim_max: 0, | rlimit-max | prod | SERVED (`scopekit_hostenv::fd::read_nofile_limits`) |
| `crates/shared/scopekit-hostenv/src/fd.rs:127` | if unsafe { libc::getrlimit(libc::RLIMIT_NOFILE, &mut current) } != 0 { | rlimit-get,rlimit-nofile | prod | SERVED (`scopekit_hostenv::fd::read_nofile_limits`) |
| `crates/shared/scopekit-hostenv/src/fd.rs:130` | Ok((current.rlim_cur, current.rlim_max)) | rlimit-cur,rlimit-max | prod | SERVED (`scopekit_hostenv::fd::read_nofile_limits`) |
| `crates/shared/scopekit-hostenv/src/fd.rs:137` | pub fn raise_nofile_soft_to_hard() -> RaiseNofileOutcome { | fd-raise-hard,fd-raise-outcome | prod | SERVED (`scopekit_hostenv::fd::raise_nofile_soft_to_hard`) |
| `crates/shared/scopekit-hostenv/src/fd.rs:140` | Err(error) => return raise_nofile_soft_with(\|\| Err(error), \|_\| Ok(())), | fd-raise-with | prod | SERVED (`scopekit_hostenv::fd::raise_nofile_soft_to_hard`) |
| `crates/shared/scopekit-hostenv/src/fd.rs:142` | raise_nofile_soft_with( | fd-raise-with | prod | SERVED (`scopekit_hostenv::fd::raise_nofile_soft_to_hard`) |
| `crates/shared/scopekit-hostenv/src/fd.rs:146` | rlim_cur: target, | rlimit-cur | prod | SERVED (`scopekit_hostenv::fd::raise_nofile_soft_to_hard`) |
| `crates/shared/scopekit-hostenv/src/fd.rs:147` | rlim_max: hard, | rlimit-max | prod | SERVED (`scopekit_hostenv::fd::raise_nofile_soft_to_hard`) |
| `crates/shared/scopekit-hostenv/src/fd.rs:152` | if unsafe { libc::setrlimit(libc::RLIMIT_NOFILE, &next) } != 0 { | rlimit-nofile,rlimit-set | prod | SERVED (`scopekit_hostenv::fd::raise_nofile_soft_to_hard`) |
| `crates/shared/scopekit-hostenv/src/fd.rs:165` | pub fn raise_nofile() -> io::Result<usize> { | fd-raise | prod | SERVED (`scopekit_hostenv::fd::raise_nofile`) |
| `crates/shared/scopekit-hostenv/src/fd.rs:168` | rlim_cur: hard, | rlimit-cur | prod | SERVED (`scopekit_hostenv::fd::raise_nofile`) |
| `crates/shared/scopekit-hostenv/src/fd.rs:169` | rlim_max: hard, | rlimit-max | prod | SERVED (`scopekit_hostenv::fd::raise_nofile`) |
| `crates/shared/scopekit-hostenv/src/fd.rs:176` | if unsafe { libc::setrlimit(libc::RLIMIT_NOFILE, &raised) } == 0 { | rlimit-nofile,rlimit-set | prod | SERVED (`scopekit_hostenv::fd::raise_nofile`) |
| `crates/shared/scopekit-hostenv/src/fd.rs:186` | pub fn fd_reserve_breached(open_fds: u64, soft_limit: u64, reserve: u64) -> bool { | fd-breach | prod | SERVED (`scopekit_hostenv::fd::fd_reserve_breached`) |
| `crates/shared/scopekit-hostenv/src/fd.rs:194` | pub fn open_fd_count_in(dir: &Path) -> Option<usize> { | fd-count | prod | SERVED (`scopekit_hostenv::fd::open_fd_count_in`) |
| `crates/shared/scopekit-hostenv/src/fd.rs:213` | pub struct FdReserveTick { | fd-tick | prod | SERVED (`scopekit_hostenv::fd::FdReserveTick`) |
| `crates/shared/scopekit-hostenv/src/fd.rs:219` | impl FdReserveTick { | fd-tick | prod | SERVED (`scopekit_hostenv::fd::FdReserveTick`) |
| `crates/shared/scopekit-hostenv/src/fd.rs:221` | pub fn from_counts(open: u64, soft: u64) -> Self { | fd-tick-from | prod | SERVED (`scopekit_hostenv::fd::from_counts`) |
| `crates/shared/scopekit-hostenv/src/fd.rs:234` | Self::sample_in(Path::new("/proc/self/fd")) | fd-self-fd,fd-tick-sample-in | prod | SERVED (`scopekit_hostenv::fd::sample`) |
| `crates/shared/scopekit-hostenv/src/fd.rs:238` | pub fn sample_in(fd_dir: &Path) -> Option<Self> { | fd-tick-sample-in | prod | SERVED (`scopekit_hostenv::fd::sample_in`) |
| `crates/shared/scopekit-hostenv/src/fd.rs:240` | let open = u64::try_from(open_fd_count_in(fd_dir)?).ok()?; | fd-count | prod | SERVED (`scopekit_hostenv::fd::sample_in`) |
| `crates/shared/scopekit-hostenv/src/fd.rs:241` | Some(Self::from_counts(open, soft)) | fd-tick-from | prod | SERVED (`scopekit_hostenv::fd::sample_in`) |
| `crates/shared/scopekit-hostenv/src/fd.rs:247` | pub fn breached(&self, reserve: u64) -> bool { | fd-tick-breached | prod | SERVED (`scopekit_hostenv::fd::breached`) |
| `crates/shared/scopekit-hostenv/src/fd.rs:248` | fd_reserve_breached(self.open.saturating_add(self.opened), self.soft, reserve) | fd-breach | prod | SERVED (`scopekit_hostenv::fd::breached`) |
| `crates/shared/scopekit-hostenv/src/fd.rs:255` | pub fn note_opened(&mut self) { | fd-tick-note | prod | SERVED (`scopekit_hostenv::fd::note_opened`) |
| `crates/shared/scopekit-hostenv/src/fd.rs:263` | pub fn note_opened_n(&mut self, count: u64) { | fd-tick-note-n | prod | SERVED (`scopekit_hostenv::fd::note_opened_n`) |
| `crates/shared/scopekit-hostenv/src/fd.rs:272` | pub fn note_mount_table_park(&mut self, parked_before: bool, parked_after: bool) { | fd-tick-park | prod | SERVED (`scopekit_hostenv::fd::note_mount_table_park`) |
| `crates/shared/scopekit-hostenv/src/fd.rs:274` | self.note_opened(); | fd-tick-note | prod | SERVED (`scopekit_hostenv::fd::note_mount_table_park`) |
| `crates/shared/scopekit-hostenv/src/fd.rs:299` | pub fn reserve_defers(sample: Option<&FdReserveTick>, reserve: u64) -> bool { | fd-defers,fd-tick | prod | SERVED (`scopekit_hostenv::fd::reserve_defers`) |
| `crates/shared/scopekit-hostenv/src/fd.rs:300` | sample.is_some_and(\|tick\| tick.breached(reserve)) | fd-tick-breached | prod | SERVED (`scopekit_hostenv::fd::reserve_defers`) |
| `crates/shared/scopekit-hostenv/src/fd.rs:308` | pub fn reserve_defers_next_open( | fd-defers-next | prod | SERVED (`scopekit_hostenv::fd::reserve_defers_next_open`) |
| `crates/shared/scopekit-hostenv/src/fd.rs:309` | sample: Option<&FdReserveTick>, | fd-tick | prod | SERVED (`scopekit_hostenv::fd::reserve_defers_next_open`) |
| `crates/shared/scopekit-hostenv/src/fd.rs:314` | fd_reserve_breached( | fd-breach | prod | SERVED (`scopekit_hostenv::fd::reserve_defers_next_open`) |
| `crates/shared/scopekit-hostenv/src/fd.rs:329` | pub fn claim_unreadable_report(slot: &AtomicBool) -> bool { | fd-claim | prod | SERVED (`scopekit_hostenv::fd::claim_unreadable_report`) |
| `crates/shared/scopekit-hostenv/src/fd.rs:344` | assert!(!library_handle_budget_exhausted(999, 1000)); | fd-handle-exhausted | test |  |
| `crates/shared/scopekit-hostenv/src/fd.rs:345` | assert!(library_handle_budget_exhausted(1000, 1000)); | fd-handle-exhausted | test |  |
| `crates/shared/scopekit-hostenv/src/fd.rs:346` | assert!(library_handle_budget_exhausted(1001, 1000)); | fd-handle-exhausted | test |  |
| `crates/shared/scopekit-hostenv/src/fd.rs:347` | assert!(!library_handle_budget_exhausted(0, 2)); | fd-handle-exhausted | test |  |
| `crates/shared/scopekit-hostenv/src/fd.rs:348` | assert!(!library_handle_budget_exhausted(1, 2)); | fd-handle-exhausted | test |  |
| `crates/shared/scopekit-hostenv/src/fd.rs:349` | assert!(library_handle_budget_exhausted(2, 2)); | fd-handle-exhausted | test |  |
| `crates/shared/scopekit-hostenv/src/fd.rs:354` | assert!(!library_handle_budget_defers_next_new(999, 0, 1000)); | fd-handle-defers | test |  |
| `crates/shared/scopekit-hostenv/src/fd.rs:355` | assert!(library_handle_budget_defers_next_new(999, 1, 1000)); | fd-handle-defers | test |  |
| `crates/shared/scopekit-hostenv/src/fd.rs:356` | assert!(library_handle_budget_defers_next_new(1000, 0, 1000)); | fd-handle-defers | test |  |
| `crates/shared/scopekit-hostenv/src/fd.rs:357` | assert!(library_handle_budget_defers_next_new(0, 0, 0)); | fd-handle-defers | test |  |
| `crates/shared/scopekit-hostenv/src/fd.rs:358` | assert!(library_handle_budget_defers_next_new(usize::MAX, 0, 1000)); | fd-handle-defers | test |  |
| `crates/shared/scopekit-hostenv/src/fd.rs:359` | assert!(library_handle_budget_defers_next_new(0, usize::MAX, 1000)); | fd-handle-defers | test |  |
| `crates/shared/scopekit-hostenv/src/fd.rs:360` | assert!(library_handle_budget_defers_next_new( | fd-handle-defers | test |  |
| `crates/shared/scopekit-hostenv/src/fd.rs:369` | assert!(is_handle_exhaustion_errno(libc::EMFILE)); | fd-emfile,fd-is-exhaustion-errno | test |  |
| `crates/shared/scopekit-hostenv/src/fd.rs:370` | assert!(is_handle_exhaustion_errno(libc::ENFILE)); | fd-enfile,fd-is-exhaustion-errno | test |  |
| `crates/shared/scopekit-hostenv/src/fd.rs:378` | libc::EMFILE + libc::ENFILE, | fd-emfile,fd-enfile | test |  |
| `crates/shared/scopekit-hostenv/src/fd.rs:383` | assert!(!is_handle_exhaustion_errno(errno), "errno {errno}"); | fd-is-exhaustion-errno | test |  |
| `crates/shared/scopekit-hostenv/src/fd.rs:389` | for errno in [libc::EMFILE, libc::ENFILE] { | fd-emfile,fd-enfile | test |  |
| `crates/shared/scopekit-hostenv/src/fd.rs:402` | assert_eq!(nofile_soft_target(1024, 524288), 524288); | fd-soft-target | test |  |
| `crates/shared/scopekit-hostenv/src/fd.rs:403` | assert_eq!(nofile_soft_target(524288, 524288), 524288); | fd-soft-target | test |  |
| `crates/shared/scopekit-hostenv/src/fd.rs:405` | nofile_soft_target(1024, libc::RLIM_INFINITY), | fd-soft-target,rlimit-infty | test |  |
| `crates/shared/scopekit-hostenv/src/fd.rs:406` | libc::RLIM_INFINITY | rlimit-infty | test |  |
| `crates/shared/scopekit-hostenv/src/fd.rs:409` | assert_eq!(nofile_soft_target(524288, 1024), 524288); | fd-soft-target | test |  |
| `crates/shared/scopekit-hostenv/src/fd.rs:414` | let outcome = raise_nofile_soft_with( | fd-raise-with | test |  |
| `crates/shared/scopekit-hostenv/src/fd.rs:430` | let outcome = raise_nofile_soft_with( | fd-raise-with | test |  |
| `crates/shared/scopekit-hostenv/src/fd.rs:441` | let outcome = raise_nofile_soft_with( | fd-raise-with | test |  |
| `crates/shared/scopekit-hostenv/src/fd.rs:457` | let outcome = raise_nofile_soft_with( | fd-raise-with | test |  |
| `crates/shared/scopekit-hostenv/src/fd.rs:472` | assert!(hard >= soft \|\| hard == libc::RLIM_INFINITY); | rlimit-infty | test |  |
| `crates/shared/scopekit-hostenv/src/fd.rs:478` | let outcome = raise_nofile_soft_to_hard(); | fd-raise-hard | test |  |
| `crates/shared/scopekit-hostenv/src/fd.rs:496` | let budget = raise_nofile().expect("raise reports a budget"); | fd-raise | test |  |
| `crates/shared/scopekit-hostenv/src/fd.rs:517` | rlim_cur: target, | rlimit-cur | test |  |
| `crates/shared/scopekit-hostenv/src/fd.rs:518` | rlim_max: hard, | rlimit-max | test |  |
| `crates/shared/scopekit-hostenv/src/fd.rs:521` | unsafe { libc::setrlimit(libc::RLIMIT_NOFILE, &next) == 0 } | rlimit-nofile,rlimit-set | test |  |
| `crates/shared/scopekit-hostenv/src/fd.rs:536` | let budget = match raise_nofile() { | fd-raise | test |  |
| `crates/shared/scopekit-hostenv/src/fd.rs:548` | let outcome = raise_nofile_soft_to_hard(); | fd-raise-hard | test |  |
| `crates/shared/scopekit-hostenv/src/fd.rs:595` | assert!(FdReserveTick::sample().is_some()); | fd-tick | test |  |
| `crates/shared/scopekit-hostenv/src/fd.rs:600` | assert!(!fd_reserve_breached(500, 524288, RESERVE)); | fd-breach | test |  |
| `crates/shared/scopekit-hostenv/src/fd.rs:601` | assert!(!fd_reserve_breached(0, 1024, RESERVE)); | fd-breach | test |  |
| `crates/shared/scopekit-hostenv/src/fd.rs:602` | assert!(!fd_reserve_breached(1024 - RESERVE, 1024, RESERVE)); | fd-breach | test |  |
| `crates/shared/scopekit-hostenv/src/fd.rs:603` | assert!(fd_reserve_breached(1024 - RESERVE + 1, 1024, RESERVE)); | fd-breach | test |  |
| `crates/shared/scopekit-hostenv/src/fd.rs:604` | assert!(fd_reserve_breached(1024, 1024, RESERVE)); | fd-breach | test |  |
| `crates/shared/scopekit-hostenv/src/fd.rs:605` | assert!(fd_reserve_breached(u64::MAX, u64::MAX, RESERVE)); | fd-breach | test |  |
| `crates/shared/scopekit-hostenv/src/fd.rs:606` | assert!(!fd_reserve_breached(0, u64::MAX, RESERVE)); | fd-breach | test |  |
| `crates/shared/scopekit-hostenv/src/fd.rs:607` | assert!(!fd_reserve_breached(0, 1024, 0)); | fd-breach | test |  |
| `crates/shared/scopekit-hostenv/src/fd.rs:643` | assert_eq!(open_fd_count_in(&dir.path), Some(3)); | fd-count | test |  |
| `crates/shared/scopekit-hostenv/src/fd.rs:645` | assert_eq!(open_fd_count_in(&empty.path), Some(0)); | fd-count | test |  |
| `crates/shared/scopekit-hostenv/src/fd.rs:658` | assert_eq!(open_fd_count_in(&missing), None); | fd-count | test |  |
| `crates/shared/scopekit-hostenv/src/fd.rs:664` | let breached = FdReserveTick::from_counts(soft - RESERVE + 1, soft); | fd-tick,fd-tick-breached,fd-tick-from | test |  |
| `crates/shared/scopekit-hostenv/src/fd.rs:665` | assert!(breached.breached(RESERVE)); | fd-tick-breached | test |  |
| `crates/shared/scopekit-hostenv/src/fd.rs:666` | assert!(!breached.breached(RESERVE - 1)); | fd-tick-breached | test |  |
| `crates/shared/scopekit-hostenv/src/fd.rs:667` | let admitted = FdReserveTick::from_counts(soft - RESERVE, soft); | fd-tick,fd-tick-from | test |  |
| `crates/shared/scopekit-hostenv/src/fd.rs:668` | assert!(!admitted.breached(RESERVE)); | fd-tick-breached | test |  |
| `crates/shared/scopekit-hostenv/src/fd.rs:669` | assert!(reserve_defers(Some(&breached), RESERVE)); | fd-defers,fd-tick-breached | test |  |
| `crates/shared/scopekit-hostenv/src/fd.rs:670` | assert!(!reserve_defers(Some(&admitted), RESERVE)); | fd-defers | test |  |
| `crates/shared/scopekit-hostenv/src/fd.rs:671` | assert!(!reserve_defers(None, RESERVE)); | fd-defers | test |  |
| `crates/shared/scopekit-hostenv/src/fd.rs:672` | assert!(!reserve_defers(None, 0)); | fd-defers | test |  |
| `crates/shared/scopekit-hostenv/src/fd.rs:678` | let tick = FdReserveTick::sample_in(&dir.path).expect("a readable dir snapshots"); | fd-tick,fd-tick-sample-in | test |  |
| `crates/shared/scopekit-hostenv/src/fd.rs:681` | tick.breached(RESERVE), | fd-tick-breached | test |  |
| `crates/shared/scopekit-hostenv/src/fd.rs:682` | fd_reserve_breached(3, tick.soft, RESERVE) | fd-breach | test |  |
| `crates/shared/scopekit-hostenv/src/fd.rs:696` | assert!(FdReserveTick::sample_in(&missing).is_none()); | fd-tick,fd-tick-sample-in | test |  |
| `crates/shared/scopekit-hostenv/src/fd.rs:702` | let mut tick = FdReserveTick::from_counts(soft - RESERVE, soft); | fd-tick,fd-tick-from | test |  |
| `crates/shared/scopekit-hostenv/src/fd.rs:703` | assert!(!tick.breached(RESERVE)); | fd-tick-breached | test |  |
| `crates/shared/scopekit-hostenv/src/fd.rs:704` | tick.note_opened(); | fd-tick-note | test |  |
| `crates/shared/scopekit-hostenv/src/fd.rs:706` | assert!(tick.breached(RESERVE)); | fd-tick-breached | test |  |
| `crates/shared/scopekit-hostenv/src/fd.rs:707` | tick.note_opened_n(2); | fd-tick-note-n | test |  |
| `crates/shared/scopekit-hostenv/src/fd.rs:713` | let mut tick = FdReserveTick::from_counts(u64::MAX, u64::MAX); | fd-tick,fd-tick-from | test |  |
| `crates/shared/scopekit-hostenv/src/fd.rs:714` | assert!(tick.breached(RESERVE)); | fd-tick-breached | test |  |
| `crates/shared/scopekit-hostenv/src/fd.rs:715` | tick.note_opened(); | fd-tick-note | test |  |
| `crates/shared/scopekit-hostenv/src/fd.rs:716` | assert!(tick.breached(RESERVE)); | fd-tick-breached | test |  |
| `crates/shared/scopekit-hostenv/src/fd.rs:717` | let mut tick = FdReserveTick::from_counts(0, 1000); | fd-tick,fd-tick-from | test |  |
| `crates/shared/scopekit-hostenv/src/fd.rs:718` | tick.note_opened_n(u64::MAX); | fd-tick-note-n | test |  |
| `crates/shared/scopekit-hostenv/src/fd.rs:720` | assert!(tick.breached(RESERVE)); | fd-tick-breached | test |  |
| `crates/shared/scopekit-hostenv/src/fd.rs:731` | let mut tick = FdReserveTick::from_counts(100, 1024); | fd-tick,fd-tick-from | test |  |
| `crates/shared/scopekit-hostenv/src/fd.rs:732` | tick.note_mount_table_park(before, after); | fd-tick-park | test |  |
| `crates/shared/scopekit-hostenv/src/fd.rs:740` | let tick = FdReserveTick::from_counts(350, soft); | fd-tick,fd-tick-from | test |  |
| `crates/shared/scopekit-hostenv/src/fd.rs:741` | assert!(!reserve_defers(Some(&tick), RESERVE)); | fd-defers | test |  |
| `crates/shared/scopekit-hostenv/src/fd.rs:743` | assert!(!reserve_defers_next_open(Some(&tick), 0, RESERVE)); | fd-defers-next | test |  |
| `crates/shared/scopekit-hostenv/src/fd.rs:745` | assert!(!reserve_defers_next_open(Some(&tick), 33, RESERVE)); | fd-defers-next | test |  |
| `crates/shared/scopekit-hostenv/src/fd.rs:747` | assert!(reserve_defers_next_open(Some(&tick), 34, RESERVE)); | fd-defers-next | test |  |
| `crates/shared/scopekit-hostenv/src/fd.rs:749` | tick.note_opened(); | fd-tick-note | test |  |
| `crates/shared/scopekit-hostenv/src/fd.rs:750` | assert!(reserve_defers_next_open(Some(&tick), 33, RESERVE)); | fd-defers-next | test |  |
| `crates/shared/scopekit-hostenv/src/fd.rs:751` | assert!(!reserve_defers_next_open(Some(&tick), 32, RESERVE)); | fd-defers-next | test |  |
| `crates/shared/scopekit-hostenv/src/fd.rs:756` | let absurd = FdReserveTick::from_counts(u64::MAX, u64::MAX); | fd-tick,fd-tick-from | test |  |
| `crates/shared/scopekit-hostenv/src/fd.rs:757` | assert!(reserve_defers_next_open(Some(&absurd), 0, RESERVE)); | fd-defers-next | test |  |
| `crates/shared/scopekit-hostenv/src/fd.rs:758` | let mut tick = FdReserveTick::from_counts(0, 1000); | fd-tick,fd-tick-from | test |  |
| `crates/shared/scopekit-hostenv/src/fd.rs:759` | tick.note_opened_n(u64::MAX); | fd-tick-note-n | test |  |
| `crates/shared/scopekit-hostenv/src/fd.rs:760` | assert!(reserve_defers_next_open(Some(&tick), 0, RESERVE)); | fd-defers-next | test |  |
| `crates/shared/scopekit-hostenv/src/fd.rs:761` | assert!(!reserve_defers_next_open(None, 0, RESERVE)); | fd-defers-next | test |  |
| `crates/shared/scopekit-hostenv/src/fd.rs:762` | assert!(!reserve_defers_next_open(None, u64::MAX, RESERVE)); | fd-defers-next | test |  |
| `crates/shared/scopekit-hostenv/src/fd.rs:768` | assert!(claim_unreadable_report(&slot)); | fd-claim | test |  |
| `crates/shared/scopekit-hostenv/src/fd.rs:769` | assert!(!claim_unreadable_report(&slot)); | fd-claim | test |  |
| `crates/shared/scopekit-hostenv/src/fd.rs:770` | assert!(!claim_unreadable_report(&slot)); | fd-claim | test |  |
| `crates/shared/scopekit-hostenv/src/fd.rs:772` | assert!(!claim_unreadable_report(&taken)); | fd-claim | test |  |
| `crates/shared/scopekit-hostenv/src/label.rs:17` | pub fn parse_label(text: &str) -> Option<String> { | label-parse | prod | SERVED (`scopekit_hostenv::label::parse_label`) |
| `crates/shared/scopekit-hostenv/src/label.rs:28` | pub fn is_unconfined(label: &str) -> bool { | label-unconfined | prod | SERVED (`scopekit_hostenv::label::is_unconfined`) |
| `crates/shared/scopekit-hostenv/src/label.rs:34` | pub fn own_label() -> Option<String> { | label-own | prod | SERVED (`scopekit_hostenv::label::own_label`) |
| `crates/shared/scopekit-hostenv/src/label.rs:35` | let text = std::fs::read_to_string("/proc/self/attr/apparmor/current") | label-attr | prod | SERVED (`scopekit_hostenv::label::own_label`) |
| `crates/shared/scopekit-hostenv/src/label.rs:36` | .or_else(\|_\| std::fs::read_to_string("/proc/self/attr/current")) | label-attr | prod | SERVED (`scopekit_hostenv::label::own_label`) |
| `crates/shared/scopekit-hostenv/src/label.rs:38` | parse_label(&text) | label-parse | prod | SERVED (`scopekit_hostenv::label::own_label`) |
| `crates/shared/scopekit-hostenv/src/label.rs:48` | parse_label("docker-default (enforce)\\n"), | label-parse | test |  |
| `crates/shared/scopekit-hostenv/src/label.rs:52` | parse_label("p11scope-observer (enforce)"), | label-parse | test |  |
| `crates/shared/scopekit-hostenv/src/label.rs:55` | assert_eq!(parse_label("unconfined\\n"), Some("unconfined".to_string())); | label-parse | test |  |
| `crates/shared/scopekit-hostenv/src/label.rs:58` | parse_label("  docker-default\\t(enforce)"), | label-parse | test |  |
| `crates/shared/scopekit-hostenv/src/label.rs:65` | assert_eq!(parse_label(""), None); | label-parse | test |  |
| `crates/shared/scopekit-hostenv/src/label.rs:66` | assert_eq!(parse_label("   \\n"), None); | label-parse | test |  |
| `crates/shared/scopekit-hostenv/src/label.rs:67` | assert_eq!(parse_label("\\t\\n "), None); | label-parse | test |  |
| `crates/shared/scopekit-hostenv/src/label.rs:70` | parse_label("unconfined_u:unconfined_r:unconfined_t:s0"), | label-parse | test |  |
| `crates/shared/scopekit-hostenv/src/label.rs:75` | assert_eq!(parse_label("docker-default:foo (enforce)"), None); | label-parse | test |  |
| `crates/shared/scopekit-hostenv/src/label.rs:78` | parse_label("docker-default note:with:colons"), | label-parse | test |  |
| `crates/shared/scopekit-hostenv/src/label.rs:85` | assert!(is_unconfined("unconfined")); | label-unconfined | test |  |
| `crates/shared/scopekit-hostenv/src/label.rs:86` | assert!(!is_unconfined("docker-default")); | label-unconfined | test |  |
| `crates/shared/scopekit-hostenv/src/label.rs:87` | assert!(!is_unconfined("unconfined-docker")); | label-unconfined | test |  |
| `crates/shared/scopekit-hostenv/src/label.rs:88` | assert!(!is_unconfined("Unconfined")); | label-unconfined | test |  |
| `crates/shared/scopekit-hostenv/src/label.rs:89` | assert!(!is_unconfined("")); | label-unconfined | test |  |
| `crates/shared/scopekit-hostenv/src/label.rs:90` | assert!(!is_unconfined("unconfined\\n")); | label-unconfined | test |  |
| `crates/shared/scopekit-hostenv/src/label.rs:95` | let direct = std::fs::read_to_string("/proc/self/attr/apparmor/current") | label-attr | test |  |
| `crates/shared/scopekit-hostenv/src/label.rs:96` | .or_else(\|_\| std::fs::read_to_string("/proc/self/attr/current")) | label-attr | test |  |
| `crates/shared/scopekit-hostenv/src/label.rs:98` | .and_then(\|text\| parse_label(&text)); | label-parse | test |  |
| `crates/shared/scopekit-hostenv/src/label.rs:99` | assert_eq!(own_label(), direct); | label-own | test |  |
| `crates/shared/scopekit-hostenv/src/lease.rs:83` | enum LeaseClass { | fd-lease-class | prod | SERVED (crate-native lease; no consumer yet) |
| `crates/shared/scopekit-hostenv/src/lease.rs:91` | struct ReservationState { | fd-reservation-state | prod | SERVED (crate-native lease; no consumer yet) |
| `crates/shared/scopekit-hostenv/src/lease.rs:121` | pub struct ReservationOwner { | fd-reservation | prod | SERVED (crate-native lease; no consumer yet) |
| `crates/shared/scopekit-hostenv/src/lease.rs:122` | state: Arc<Mutex<ReservationState>>, | fd-reservation-state | prod | SERVED (crate-native lease; no consumer yet) |
| `crates/shared/scopekit-hostenv/src/lease.rs:125` | impl ReservationOwner { | fd-reservation | prod | SERVED (crate-native lease; no consumer yet) |
| `crates/shared/scopekit-hostenv/src/lease.rs:129` | state: Arc::new(Mutex::new(ReservationState { | fd-reservation-state | prod | SERVED (crate-native lease; no consumer yet) |
| `crates/shared/scopekit-hostenv/src/lease.rs:145` | pub fn for_examined(policy: LeasePolicy, cap: usize) -> Self { | fd-for-examined | prod | SERVED (crate-native lease; no consumer yet) |
| `crates/shared/scopekit-hostenv/src/lease.rs:164` | pub fn examined(&self) -> Result<FdLease, LeaseError> { | fd-lease | prod | SERVED (crate-native lease; no consumer yet) |
| `crates/shared/scopekit-hostenv/src/lease.rs:175` | Ok(FdLease { | fd-lease | prod | SERVED (crate-native lease; no consumer yet) |
| `crates/shared/scopekit-hostenv/src/lease.rs:201` | fn reserve(&self, class: LeaseClass, count: usize) -> Result<FdLease, LeaseError> { | fd-lease,fd-lease-class | prod | SERVED (crate-native lease; no consumer yet) |
| `crates/shared/scopekit-hostenv/src/lease.rs:205` | LeaseClass::Retained => (0, policy.retained), | fd-lease-class | prod | SERVED (crate-native lease; no consumer yet) |
| `crates/shared/scopekit-hostenv/src/lease.rs:206` | LeaseClass::Worker => (1, 2 * policy.workers), | fd-lease-class | prod | SERVED (crate-native lease; no consumer yet) |
| `crates/shared/scopekit-hostenv/src/lease.rs:207` | LeaseClass::ImmediatePin => (2, usize::from(policy.headroom >= policy.immediate_fds)), | fd-lease-class | prod | SERVED (crate-native lease; no consumer yet) |
| `crates/shared/scopekit-hostenv/src/lease.rs:208` | LeaseClass::ImmediateIo => { | fd-lease-class | prod | SERVED (crate-native lease; no consumer yet) |
| `crates/shared/scopekit-hostenv/src/lease.rs:227` | Ok(FdLease { | fd-lease | prod | SERVED (crate-native lease; no consumer yet) |
| `crates/shared/scopekit-hostenv/src/lease.rs:231` | immediate_io: matches!(class, LeaseClass::ImmediateIo), | fd-lease-class | prod | SERVED (crate-native lease; no consumer yet) |
| `crates/shared/scopekit-hostenv/src/lease.rs:235` | pub fn batch(&self) -> IoResources { | fd-io-resources | prod | SERVED (crate-native lease; no consumer yet) |
| `crates/shared/scopekit-hostenv/src/lease.rs:236` | IoResources { | fd-io-resources | prod | SERVED (crate-native lease; no consumer yet) |
| `crates/shared/scopekit-hostenv/src/lease.rs:242` | pub fn immediate(&self) -> IoResources { | fd-io-resources | prod | SERVED (crate-native lease; no consumer yet) |
| `crates/shared/scopekit-hostenv/src/lease.rs:243` | IoResources { | fd-io-resources | prod | SERVED (crate-native lease; no consumer yet) |
| `crates/shared/scopekit-hostenv/src/lease.rs:268` | pub struct FdLease { | fd-lease | prod | SERVED (crate-native lease; no consumer yet) |
| `crates/shared/scopekit-hostenv/src/lease.rs:269` | owner: ReservationOwner, | fd-reservation | prod | SERVED (crate-native lease; no consumer yet) |
| `crates/shared/scopekit-hostenv/src/lease.rs:275` | impl FdLease { | fd-lease | prod | SERVED (crate-native lease; no consumer yet) |
| `crates/shared/scopekit-hostenv/src/lease.rs:283` | impl Drop for FdLease { | fd-lease | prod | SERVED (crate-native lease; no consumer yet) |
| `crates/shared/scopekit-hostenv/src/lease.rs:302` | pub struct IoResources { | fd-io-resources | prod | SERVED (crate-native lease; no consumer yet) |
| `crates/shared/scopekit-hostenv/src/lease.rs:303` | owner: ReservationOwner, | fd-reservation | prod | SERVED (crate-native lease; no consumer yet) |
| `crates/shared/scopekit-hostenv/src/lease.rs:307` | impl IoResources { | fd-io-resources | prod | SERVED (crate-native lease; no consumer yet) |
| `crates/shared/scopekit-hostenv/src/lease.rs:308` | pub fn same_owner(&self, owner: &ReservationOwner) -> bool { | fd-reservation | prod | SERVED (crate-native lease; no consumer yet) |
| `crates/shared/scopekit-hostenv/src/lease.rs:312` | pub fn pin(&self) -> Result<FdLease, LeaseError> { | fd-lease | prod | SERVED (crate-native lease; no consumer yet) |
| `crates/shared/scopekit-hostenv/src/lease.rs:315` | LeaseClass::ImmediatePin | fd-lease-class | prod | SERVED (crate-native lease; no consumer yet) |
| `crates/shared/scopekit-hostenv/src/lease.rs:317` | LeaseClass::Retained | fd-lease-class | prod | SERVED (crate-native lease; no consumer yet) |
| `crates/shared/scopekit-hostenv/src/lease.rs:323` | pub fn transient(&self) -> Result<FdLease, LeaseError> { | fd-lease | prod | SERVED (crate-native lease; no consumer yet) |
| `crates/shared/scopekit-hostenv/src/lease.rs:326` | LeaseClass::ImmediateIo | fd-lease-class | prod | SERVED (crate-native lease; no consumer yet) |
| `crates/shared/scopekit-hostenv/src/lease.rs:328` | LeaseClass::Worker | fd-lease-class | prod | SERVED (crate-native lease; no consumer yet) |
| `crates/shared/scopekit-hostenv/src/lease.rs:350` | fn assert_refused(result: Result<FdLease, LeaseError>, want: LeaseError) { | fd-lease | test |  |
| `crates/shared/scopekit-hostenv/src/lease.rs:379` | let owner = ReservationOwner::new(sized); | fd-new,fd-reservation | test |  |
| `crates/shared/scopekit-hostenv/src/lease.rs:393` | let gated = ReservationOwner::new(floor); | fd-new,fd-reservation | test |  |
| `crates/shared/scopekit-hostenv/src/lease.rs:408` | let owner = ReservationOwner::new(LeasePolicy { | fd-new,fd-reservation | test |  |
| `crates/shared/scopekit-hostenv/src/lease.rs:419` | let owner = ReservationOwner::new(policy(64, 4, 10)); | fd-new,fd-reservation | test |  |
| `crates/shared/scopekit-hostenv/src/lease.rs:429` | let _ = ReservationOwner::new(policy(4, 4, 10)); | fd-new,fd-reservation | test |  |
| `crates/shared/scopekit-hostenv/src/lease.rs:434` | let owner = ReservationOwner::new(policy(64, 2, 3)); | fd-new,fd-reservation | test |  |
| `crates/shared/scopekit-hostenv/src/lease.rs:463` | let owner = ReservationOwner::new(policy(64, 0, 0)); | fd-new,fd-reservation | test |  |
| `crates/shared/scopekit-hostenv/src/lease.rs:477` | let poor = ReservationOwner::new(policy(2, 0, 0)); | fd-new,fd-reservation | test |  |
| `crates/shared/scopekit-hostenv/src/lease.rs:487` | let exam = ReservationOwner::for_examined(policy(64, 0, 0), 4); | fd-for-examined,fd-reservation | test |  |
| `crates/shared/scopekit-hostenv/src/lease.rs:488` | assert!(!exam.examined().expect("ex").is_immediate_io()); | fd-examined-call | test |  |
| `crates/shared/scopekit-hostenv/src/lease.rs:491` | let owner = ReservationOwner::new(policy(64, 2, 2)); | fd-new,fd-reservation | test |  |
| `crates/shared/scopekit-hostenv/src/lease.rs:498` | let owner = ReservationOwner::new(policy(64, 1, 1)); | fd-new,fd-reservation | test |  |
| `crates/shared/scopekit-hostenv/src/lease.rs:499` | let other = ReservationOwner::new(policy(64, 1, 1)); | fd-new,fd-reservation | test |  |
| `crates/shared/scopekit-hostenv/src/lease.rs:500` | assert!(owner.batch().same_owner(&owner)); | fd-same-owner-call | test |  |
| `crates/shared/scopekit-hostenv/src/lease.rs:501` | assert!(owner.immediate().same_owner(&owner)); | fd-same-owner-call | test |  |
| `crates/shared/scopekit-hostenv/src/lease.rs:502` | assert!(!owner.batch().same_owner(&other)); | fd-same-owner-call | test |  |
| `crates/shared/scopekit-hostenv/src/lease.rs:503` | assert!(!other.immediate().same_owner(&owner)); | fd-same-owner-call | test |  |
| `crates/shared/scopekit-hostenv/src/lease.rs:508` | let owner = ReservationOwner::for_examined(policy(64, 0, 0), 2); | fd-for-examined,fd-reservation | test |  |
| `crates/shared/scopekit-hostenv/src/lease.rs:509` | assert_eq!(owner.examined_capacity(), 2); | fd-capacity-call | test |  |
| `crates/shared/scopekit-hostenv/src/lease.rs:510` | let a = owner.examined().expect("first examined"); | fd-examined-call | test |  |
| `crates/shared/scopekit-hostenv/src/lease.rs:511` | let b = owner.examined().expect("second examined"); | fd-examined-call | test |  |
| `crates/shared/scopekit-hostenv/src/lease.rs:512` | assert_refused(owner.examined(), LeaseError::NoHeadroom); | fd-examined-call | test |  |
| `crates/shared/scopekit-hostenv/src/lease.rs:526` | let owner = ReservationOwner::for_examined(policy(10, 0, 0), 100); | fd-for-examined,fd-reservation | test |  |
| `crates/shared/scopekit-hostenv/src/lease.rs:528` | assert_eq!(owner.examined_capacity(), 7); | fd-capacity-call | test |  |
| `crates/shared/scopekit-hostenv/src/lease.rs:535` | let _ = ReservationOwner::for_examined(policy(64, 1, 0), 2); | fd-for-examined,fd-reservation | test |  |
| `crates/shared/scopekit-hostenv/src/lease.rs:540` | let owner = ReservationOwner::for_examined(policy(64, 0, 0), 4); | fd-for-examined,fd-reservation | test |  |
| `crates/shared/scopekit-hostenv/src/lease.rs:541` | let lease = owner.examined().expect("examined before reconcile"); | fd-examined-call | test |  |
| `crates/shared/scopekit-hostenv/src/lease.rs:549` | assert_eq!(owner.examined_capacity(), 0); | fd-capacity-call | test |  |
| `crates/shared/scopekit-hostenv/src/lease.rs:550` | assert_refused(owner.examined(), LeaseError::NoHeadroom); | fd-examined-call | test |  |
| `crates/shared/scopekit-hostenv/src/lease.rs:560` | let owner = ReservationOwner::new(policy(64, 2, 2)); | fd-new,fd-reservation | test |  |
| `crates/shared/scopekit-hostenv/src/lease.rs:574` | let fresh = ReservationOwner::new(policy(64, 0, 0)); | fd-new,fd-reservation | test |  |
| `crates/shared/scopekit-hostenv/src/lease.rs:585` | let owner = ReservationOwner::for_examined(policy(64, 0, 0), 4); | fd-for-examined,fd-reservation | test |  |
| `crates/shared/scopekit-hostenv/src/lease.rs:586` | let _lease = owner.examined().expect("examined"); | fd-examined-call | test |  |
| `crates/shared/scopekit-hostenv/src/lease.rs:610` | fn poisoned_owner() -> ReservationOwner { | fd-reservation | test |  |
| `crates/shared/scopekit-hostenv/src/lease.rs:612` | let owner = ReservationOwner::new(policy(64, 1, 1)); | fd-new,fd-reservation | test |  |
| `crates/shared/scopekit-hostenv/src/lease.rs:630` | let lease = owner.examined(); | fd-examined-call | test |  |
| `crates/shared/scopekit-hostenv/src/lease.rs:638` | let owner = ReservationOwner::new(policy(64, 1, 1)); | fd-new,fd-reservation | test |  |
| `crates/shared/scopekit-hostenv/src/lease.rs:664` | owner.examined_capacity() | fd-capacity-call | test |  |
| `crates/shared/scopekit-hostenv/src/userns.rs:17` | pub const INIT_USER_NS_INODE: u64 = 0xEFFF_FFFD; | userns-inode | prod | SERVED (`scopekit_hostenv::userns::INIT_USER_NS_INODE`) |
| `crates/shared/scopekit-hostenv/src/userns.rs:22` | pub enum ObserverUserNs { | userns-enum | prod | SERVED (`scopekit_hostenv::userns::ObserverUserNs`) |
| `crates/shared/scopekit-hostenv/src/userns.rs:32` | impl ObserverUserNs { | userns-enum | prod | SERVED (`scopekit_hostenv::userns::ObserverUserNs`) |
| `crates/shared/scopekit-hostenv/src/userns.rs:34` | pub fn label(&self) -> &'static str { | userns-label-def | prod | SERVED (`scopekit_hostenv::userns::label`) |
| `crates/shared/scopekit-hostenv/src/userns.rs:44` | pub fn as_bool(&self) -> Option<bool> { | userns-asbool-def | prod | SERVED (`scopekit_hostenv::userns::as_bool`) |
| `crates/shared/scopekit-hostenv/src/userns.rs:54` | pub fn is_nested_proven(&self) -> bool { | userns-nested-def | prod | SERVED (`scopekit_hostenv::userns::is_nested_proven`) |
| `crates/shared/scopekit-hostenv/src/userns.rs:85` | pub fn classify_outcome(outcome: UserNsLinkOutcome<'_>) -> ObserverUserNs { | userns-enum | prod | SERVED (`scopekit_hostenv::userns::classify_outcome`) |
| `crates/shared/scopekit-hostenv/src/userns.rs:87` | UserNsLinkOutcome::Parsed(INIT_USER_NS_INODE) => ObserverUserNs::Initial, | userns-enum,userns-inode | prod | SERVED (`scopekit_hostenv::userns::classify_outcome`) |
| `crates/shared/scopekit-hostenv/src/userns.rs:88` | UserNsLinkOutcome::Parsed(_) => ObserverUserNs::Nested, | userns-enum | prod | SERVED (`scopekit_hostenv::userns::classify_outcome`) |
| `crates/shared/scopekit-hostenv/src/userns.rs:89` | UserNsLinkOutcome::Malformed { escaped_link } => ObserverUserNs::Unknown(format!( | userns-enum | prod | SERVED (`scopekit_hostenv::userns::classify_outcome`) |
| `crates/shared/scopekit-hostenv/src/userns.rs:90` | "/proc/self/ns/user: unexpected link {escaped_link:?}" | userns-link | prod | SERVED (`scopekit_hostenv::userns::classify_outcome`) |
| `crates/shared/scopekit-hostenv/src/userns.rs:93` | ObserverUserNs::Unknown(format!("/proc/self/ns/user: {error}")) | userns-enum,userns-link | prod | SERVED (`scopekit_hostenv::userns::classify_outcome`) |
| `crates/shared/scopekit-hostenv/src/userns.rs:100` | pub fn read_own_userns_link() -> std::io::Result<String> { | userns-read-own | prod | SERVED (`scopekit_hostenv::userns::read_own_userns_link`) |
| `crates/shared/scopekit-hostenv/src/userns.rs:101` | std::fs::read_link("/proc/self/ns/user").map(\|link\| link.to_string_lossy().into_owned()) | userns-link | prod | SERVED (`scopekit_hostenv::userns::read_own_userns_link`) |
| `crates/shared/scopekit-hostenv/src/userns.rs:110` | assert_eq!(INIT_USER_NS_INODE, 0xEFFF_FFFD); | userns-inode | test |  |
| `crates/shared/scopekit-hostenv/src/userns.rs:111` | assert_eq!(INIT_USER_NS_INODE, 4026531837); | userns-inode | test |  |
| `crates/shared/scopekit-hostenv/src/userns.rs:116` | assert_eq!(ObserverUserNs::Initial.label(), "initial"); | userns-enum | test |  |
| `crates/shared/scopekit-hostenv/src/userns.rs:117` | assert_eq!(ObserverUserNs::Nested.label(), "non-initial"); | userns-enum | test |  |
| `crates/shared/scopekit-hostenv/src/userns.rs:118` | assert_eq!(ObserverUserNs::Unknown("x".to_string()).label(), "unknown"); | userns-enum | test |  |
| `crates/shared/scopekit-hostenv/src/userns.rs:119` | assert_eq!(ObserverUserNs::Initial.as_bool(), Some(true)); | userns-enum | test |  |
| `crates/shared/scopekit-hostenv/src/userns.rs:120` | assert_eq!(ObserverUserNs::Nested.as_bool(), Some(false)); | userns-enum | test |  |
| `crates/shared/scopekit-hostenv/src/userns.rs:121` | assert_eq!(ObserverUserNs::Unknown("x".to_string()).as_bool(), None); | userns-enum | test |  |
| `crates/shared/scopekit-hostenv/src/userns.rs:122` | assert!(!ObserverUserNs::Initial.is_nested_proven()); | userns-enum | test |  |
| `crates/shared/scopekit-hostenv/src/userns.rs:123` | assert!(ObserverUserNs::Nested.is_nested_proven()); | userns-enum | test |  |
| `crates/shared/scopekit-hostenv/src/userns.rs:124` | assert!(!ObserverUserNs::Unknown("x".to_string()).is_nested_proven()); | userns-enum | test |  |
| `crates/shared/scopekit-hostenv/src/userns.rs:132` | let link = read_own_userns_link().expect("/proc/self/ns/user reads"); | userns-link,userns-read-own | test |  |
| `crates/shared/scopekit-hostenv/src/userns.rs:134` | link.starts_with("user:[") && link.ends_with(']'), | userns-shape | test |  |
| `crates/shared/scopekit-hostenv/src/userns.rs:143` | classify_outcome(Outcome::Parsed(INIT_USER_NS_INODE)), | userns-inode | test |  |
| `crates/shared/scopekit-hostenv/src/userns.rs:144` | ObserverUserNs::Initial | userns-enum | test |  |
| `crates/shared/scopekit-hostenv/src/userns.rs:150` | INIT_USER_NS_INODE - 1, | userns-inode | test |  |
| `crates/shared/scopekit-hostenv/src/userns.rs:151` | INIT_USER_NS_INODE + 1, | userns-inode | test |  |
| `crates/shared/scopekit-hostenv/src/userns.rs:156` | ObserverUserNs::Nested, | userns-enum | test |  |
| `crates/shared/scopekit-hostenv/src/userns.rs:165` | ObserverUserNs::Unknown( | userns-enum | test |  |
| `crates/shared/scopekit-hostenv/src/userns.rs:166` | "/proc/self/ns/user: unexpected link \\"pid:[4026531837]\\"".to_string() | userns-link | test |  |
| `crates/shared/scopekit-hostenv/src/userns.rs:174` | ObserverUserNs::Unknown( | userns-enum | test |  |
| `crates/shared/scopekit-hostenv/src/userns.rs:175` | "/proc/self/ns/user: unexpected link \\"a\\\\\\\\nb\\\\\\"q\\"".to_string() | userns-link | test |  |
| `crates/shared/scopekit-hostenv/src/userns.rs:182` | ObserverUserNs::Unknown(format!( | userns-enum | test |  |
| `crates/shared/scopekit-hostenv/src/userns.rs:183` | "/proc/self/ns/user: {}", | userns-link | test |  |
| `crates/shared/scopekit-hostenv/src/userns.rs:195` | escaped_link: "user:[1]", | userns-shape | test |  |
| `crates/shared/scopekit-hostenv/tests/checker_controls.rs:705` | fn h() { let _ = std::fs::read_dir(\\"/proc/self/fd\\"); }\\n", | fd-self-fd | test |  |
| `crates/shared/scopekit-hostenv/tests/checker_controls.rs:726` | "the /proc/self/fd literal must row as prod, got:\\n{committed}" | fd-self-fd | test |  |
| `crates/shared/scopekit-hostenv/tests/differential_caps.rs:35` | "CAP_CHOWN_BIT" => port::CAP_CHOWN_BIT, | cap-bit | test |  |
| `crates/shared/scopekit-hostenv/tests/differential_caps.rs:36` | "CAP_DAC_OVERRIDE_BIT" => port::CAP_DAC_OVERRIDE_BIT, | cap-bit | test |  |
| `crates/shared/scopekit-hostenv/tests/differential_caps.rs:37` | "CAP_DAC_READ_SEARCH_BIT" => port::CAP_DAC_READ_SEARCH_BIT, | cap-bit | test |  |
| `crates/shared/scopekit-hostenv/tests/differential_caps.rs:38` | "CAP_FOWNER_BIT" => port::CAP_FOWNER_BIT, | cap-bit | test |  |
| `crates/shared/scopekit-hostenv/tests/differential_caps.rs:39` | "CAP_KILL_BIT" => port::CAP_KILL_BIT, | cap-bit | test |  |
| `crates/shared/scopekit-hostenv/tests/differential_caps.rs:40` | "CAP_SETGID_BIT" => port::CAP_SETGID_BIT, | cap-bit | test |  |
| `crates/shared/scopekit-hostenv/tests/differential_caps.rs:41` | "CAP_SETUID_BIT" => port::CAP_SETUID_BIT, | cap-bit | test |  |
| `crates/shared/scopekit-hostenv/tests/differential_caps.rs:42` | "CAP_SYS_PTRACE_BIT" => port::CAP_SYS_PTRACE_BIT, | cap-bit | test |  |
| `crates/shared/scopekit-hostenv/tests/differential_caps.rs:43` | "CAP_SYS_ADMIN_BIT" => port::CAP_SYS_ADMIN_BIT, | cap-bit | test |  |
| `crates/shared/scopekit-hostenv/tests/differential_caps.rs:44` | "CAP_PERFMON_BIT" => port::CAP_PERFMON_BIT, | cap-bit | test |  |
| `crates/shared/scopekit-hostenv/tests/differential_caps.rs:45` | "CAP_BPF_BIT" => port::CAP_BPF_BIT, | cap-bit | test |  |
| `crates/shared/scopekit-hostenv/tests/differential_caps.rs:46` | "CAP_CHECKPOINT_RESTORE_BIT" => port::CAP_CHECKPOINT_RESTORE_BIT, | cap-bit | test |  |
| `crates/shared/scopekit-hostenv/tests/differential_caps.rs:63` | at("CapEff:")?, | cap-eff-line | test |  |
| `crates/shared/scopekit-hostenv/tests/differential_caps.rs:64` | at("CapPrm:")?, | cap-prm-line | test |  |
| `crates/shared/scopekit-hostenv/tests/differential_caps.rs:65` | at("CapInh:")?, | cap-inh-line | test |  |
| `crates/shared/scopekit-hostenv/tests/differential_caps.rs:66` | at("CapAmb:")?, | cap-amb-line | test |  |
| `crates/shared/scopekit-hostenv/tests/differential_caps.rs:97` | let outcome = port::drop_to_keep(keep); | cap-drop | test |  |
| `crates/shared/scopekit-hostenv/tests/differential_caps.rs:121` | observed = (at("CapEff:"), at("CapPrm:"), at("CapInh:"), at("CapAmb:")); | cap-amb-line,cap-eff-line,cap-inh-line,cap-prm-line | test |  |
| `crates/shared/scopekit-hostenv/tests/differential_caps.rs:221` | let live = port::read_sets_via_capget().expect("capget succeeds"); | cap-read-capget | test |  |
| `crates/shared/scopekit-hostenv/tests/differential_caps.rs:224` | port::read_effective(), | cap-read-eff | test |  |
| `crates/shared/scopekit-hostenv/tests/differential_fd.rs:76` | rlim_cur: 0, | rlimit-cur | test |  |
| `crates/shared/scopekit-hostenv/tests/differential_fd.rs:77` | rlim_max: 0, | rlimit-max | test |  |
| `crates/shared/scopekit-hostenv/tests/differential_fd.rs:81` | unsafe { libc::getrlimit(libc::RLIMIT_NOFILE, &mut limit) }, | rlimit-get,rlimit-nofile | test |  |
| `crates/shared/scopekit-hostenv/tests/differential_fd.rs:85` | (limit.rlim_cur, limit.rlim_max) | rlimit-cur,rlimit-max | test |  |
| `crates/shared/scopekit-hostenv/tests/differential_fd.rs:108` | port::is_handle_exhaustion_errno(errno), | fd-is-exhaustion-errno | test |  |
| `crates/shared/scopekit-hostenv/tests/differential_fd.rs:125` | port::nofile_soft_target(soft, hard), | fd-soft-target | test |  |
| `crates/shared/scopekit-hostenv/tests/differential_fd.rs:135` | port::library_handle_budget_exhausted(held, cap), | fd-handle-exhausted | test |  |
| `crates/shared/scopekit-hostenv/tests/differential_fd.rs:149` | port::library_handle_budget_defers_next_new(held, new, cap), | fd-handle-defers | test |  |
| `crates/shared/scopekit-hostenv/tests/differential_fd.rs:163` | port::fd_reserve_breached(open, soft, reserve), | fd-breach | test |  |
| `crates/shared/scopekit-hostenv/tests/differential_fd.rs:175` | port::claim_unreadable_report(&slot), | fd-claim | test |  |
| `crates/shared/scopekit-hostenv/tests/differential_fd.rs:220` | assert_eq!(port::open_fd_count_in(&missing), None); | fd-count | test |  |
| `crates/shared/scopekit-hostenv/tests/differential_fd.rs:224` | assert_eq!(port::open_fd_count_in(&dir.path.join("0")), None); | fd-count | test |  |
| `crates/shared/scopekit-hostenv/tests/differential_fd.rs:239` | port::open_fd_count_in(&dir.path), | fd-count | test |  |
| `crates/shared/scopekit-hostenv/tests/differential_fd.rs:249` | port::open_fd_count_in(Path::new("/proc/self/fd")).is_some_and(\|count\| count >= 3), | fd-count,fd-self-fd | test |  |
| `crates/shared/scopekit-hostenv/tests/differential_fd.rs:279` | let outcome = port::raise_nofile_soft_with( | fd-raise-with | test |  |
| `crates/shared/scopekit-hostenv/tests/differential_fd.rs:381` | let mut tick = port::FdReserveTick::from_counts(open, soft); | fd-tick,fd-tick-from | test |  |
| `crates/shared/scopekit-hostenv/tests/differential_fd.rs:386` | tick.note_opened_n(parse_u64(count)); | fd-tick-note-n | test |  |
| `crates/shared/scopekit-hostenv/tests/differential_fd.rs:389` | tick.note_mount_table_park( | fd-tick-park | test |  |
| `crates/shared/scopekit-hostenv/tests/differential_fd.rs:394` | tick.note_opened(); | fd-tick-note | test |  |
| `crates/shared/scopekit-hostenv/tests/differential_fd.rs:403` | tick.breached(RECORDED_RESERVE), | fd-tick-breached | test |  |
| `crates/shared/scopekit-hostenv/tests/differential_fd.rs:408` | port::reserve_defers(Some(&tick), RECORDED_RESERVE), | fd-defers | test |  |
| `crates/shared/scopekit-hostenv/tests/differential_fd.rs:413` | port::reserve_defers_next_open(Some(&tick), *scan, RECORDED_RESERVE), | fd-defers-next | test |  |
| `crates/shared/scopekit-hostenv/tests/differential_fd.rs:421` | assert!(!port::reserve_defers(None, RECORDED_RESERVE)); | fd-defers | test |  |
| `crates/shared/scopekit-hostenv/tests/differential_fd.rs:422` | assert!(!port::reserve_defers_next_open(None, 0, RECORDED_RESERVE)); | fd-defers-next | test |  |
| `crates/shared/scopekit-hostenv/tests/differential_fd.rs:423` | assert!(!port::reserve_defers_next_open( | fd-defers-next | test |  |
| `crates/shared/scopekit-hostenv/tests/differential_fd.rs:444` | let outcome = port::raise_nofile_soft_to_hard(); | fd-raise-hard | test |  |
| `crates/shared/scopekit-hostenv/tests/differential_fd.rs:464` | let budget = port::raise_nofile().expect("budget raise succeeds"); | fd-raise | test |  |
| `crates/shared/scopekit-hostenv/tests/differential_fd.rs:474` | let tick = port::FdReserveTick::sample_in(&dir.path).expect("port snapshots"); | fd-tick,fd-tick-sample-in | test |  |
| `crates/shared/scopekit-hostenv/tests/differential_fd.rs:495` | let expected = port::fd_reserve_breached(3, soft, reserve); | fd-breach | test |  |
| `crates/shared/scopekit-hostenv/tests/differential_fd.rs:496` | assert_eq!(tick.breached(reserve), expected, "reserve={reserve}"); | fd-tick-breached | test |  |
| `crates/shared/scopekit-hostenv/tests/differential_fd.rs:498` | port::reserve_defers(Some(&tick), reserve), | fd-defers | test |  |
| `crates/shared/scopekit-hostenv/tests/differential_fd.rs:504` | port::reserve_defers_next_open(Some(&tick), scan_opens, reserve), | fd-defers-next | test |  |
| `crates/shared/scopekit-hostenv/tests/differential_fd.rs:505` | port::fd_reserve_breached( | fd-breach | test |  |
| `crates/shared/scopekit-hostenv/tests/differential_fd.rs:518` | assert!(port::FdReserveTick::sample_in(&missing).is_none()); | fd-tick,fd-tick-sample-in | test |  |
| `crates/shared/scopekit-hostenv/tests/differential_label.rs:32` | assert_eq!(port::parse_label(&text), expected, "text={text:?}"); | label-parse | test |  |
| `crates/shared/scopekit-hostenv/tests/differential_label.rs:48` | port::is_unconfined(&label), | label-unconfined | test |  |
| `crates/shared/scopekit-hostenv/tests/differential_label.rs:61` | let direct = std::fs::read_to_string("/proc/self/attr/apparmor/current") | label-attr | test |  |
| `crates/shared/scopekit-hostenv/tests/differential_label.rs:62` | .or_else(\|_\| std::fs::read_to_string("/proc/self/attr/current")) | label-attr | test |  |
| `crates/shared/scopekit-hostenv/tests/differential_label.rs:64` | .and_then(\|text\| port::parse_label(&text)); | label-parse | test |  |
| `crates/shared/scopekit-hostenv/tests/differential_label.rs:65` | assert_eq!(port::own_label(), direct); | label-own | test |  |
| `crates/shared/scopekit-hostenv/tests/differential_label.rs:68` | let apparmor = std::fs::read_to_string("/proc/self/attr/apparmor/current") | label-attr | test |  |
| `crates/shared/scopekit-hostenv/tests/differential_label.rs:70` | .and_then(\|text\| port::parse_label(&text)); | label-parse | test |  |
| `crates/shared/scopekit-hostenv/tests/differential_label.rs:72` | assert_eq!(port::own_label(), apparmor); | label-own | test |  |
| `crates/shared/scopekit-hostenv/tests/differential_lease.rs:90` | let owner = port::ReservationOwner::new(policy(headroom, 0, 0, recorded)); | fd-new,fd-reservation | test |  |
| `crates/shared/scopekit-hostenv/tests/differential_lease.rs:118` | let mut owner = port::ReservationOwner::new(blank); | fd-new,fd-reservation | test |  |
| `crates/shared/scopekit-hostenv/tests/differential_lease.rs:119` | let other = port::ReservationOwner::new(blank); | fd-new,fd-reservation | test |  |
| `crates/shared/scopekit-hostenv/tests/differential_lease.rs:120` | let mut leases: Vec<Option<port::FdLease>> = Vec::new(); | fd-lease | test |  |
| `crates/shared/scopekit-hostenv/tests/differential_lease.rs:132` | owner = port::ReservationOwner::new(policy(h, w, r, imm)); | fd-new,fd-reservation | test |  |
| `crates/shared/scopekit-hostenv/tests/differential_lease.rs:146` | owner = port::ReservationOwner::for_examined( | fd-for-examined,fd-reservation | test |  |
| `crates/shared/scopekit-hostenv/tests/differential_lease.rs:153` | match owner.examined() { | fd-examined-call | test |  |
| `crates/shared/scopekit-hostenv/tests/differential_lease.rs:205` | format!("val:{}", owner.examined_capacity()) | fd-capacity-call | test |  |
| `crates/shared/scopekit-hostenv/tests/differential_lease.rs:215` | format!("val:{}", left.same_owner(right) as u8) | fd-same-owner-call | test |  |
| `crates/shared/scopekit-hostenv/tests/differential_userns.rs:30` | fn replay(parsed: Option<u64>, escaped: &str) -> port::ObserverUserNs { | userns-enum | test |  |
| `src/allocator.rs:56` | assert_eq!(decide_arena_cap(None), Some(MALLOC_ARENA_CAP)); | alloc-cap,alloc-decide | test |  |
| `src/allocator.rs:57` | assert_eq!(MALLOC_ARENA_CAP, 2); | alloc-cap | test |  |
| `src/allocator.rs:64` | decide_arena_cap(Some(OsStr::new(value))), | alloc-decide | test |  |
| `src/allocator.rs:66` | "explicit MALLOC_ARENA_MAX={value:?} must win" | alloc-max | test |  |
| `src/allocator.rs:74` | apply_allocator_tuning_for_env(Some(OsStr::new("8"))), | alloc-apply-env | test |  |
| `src/allocator.rs:75` | AllocatorTuning::SkippedEnvVar | alloc-tuning | test |  |
| `src/allocator.rs:83` | map_set_result(true, 2), | alloc-map | test |  |
| `src/allocator.rs:84` | AllocatorTuning::Applied { arenas: 2 } | alloc-tuning | test |  |
| `src/allocator.rs:86` | assert_eq!(map_set_result(false, 2), AllocatorTuning::Failed); | alloc-map,alloc-tuning | test |  |
| `src/allocator.rs:103` | apply_allocator_tuning_for_env(None), | alloc-apply-env | test |  |
| `src/allocator.rs:104` | AllocatorTuning::Applied { arenas: 2 } | alloc-tuning | test |  |
| `src/allocator.rs:110` | std::env::set_var(MALLOC_ARENA_ENV, "8"); | alloc-env | test |  |
| `src/allocator.rs:112` | assert_eq!(apply_allocator_tuning(), AllocatorTuning::SkippedEnvVar); | alloc-apply,alloc-tuning | test |  |
| `src/allocator.rs:114` | std::env::remove_var(MALLOC_ARENA_ENV); | alloc-env | test |  |
| `src/allocator.rs:117` | apply_allocator_tuning(), | alloc-apply | test |  |
| `src/allocator.rs:118` | AllocatorTuning::Applied { arenas: 2 } | alloc-tuning | test |  |
| `src/allocator.rs:126` | apply_allocator_tuning_for_env(None), | alloc-apply-env | test |  |
| `src/allocator.rs:127` | AllocatorTuning::Unsupported | alloc-tuning | test |  |
| `src/attach/cleanup_worker.rs:733` | Arc::new(crate::caps::drop_to_keep), | cap-drop,caps-path | prod | SERVED (path swap) |
| `src/attach/counter_banks.rs:206` | let soft = match read_fd_snapshot()?.soft_limit { | fd-read-snapshot | prod | SERVED (through the reshaped reader) |
| `src/attach/counter_banks.rs:207` | FdLimit::Finite(limit) => Some(limit), | fd-limit-type | prod | SERVED (through the reshaped reader) |
| `src/attach/counter_banks.rs:208` | FdLimit::Unlimited => None, | fd-limit-type | prod | SERVED (through the reshaped reader) |
| `src/attach/counter_banks/budgets.rs:482` | pub(super) enum FdLimit { | fd-limit-type | prod | SHAPE (shell stays for `BankRefusal`; reads via `read_nofile_limits` + `open_fd_count_in`, S5; the `RLIM_INFINITY` rule stays; overflow→`Budget` vs `None` noted in round-0 report) |
| `src/attach/counter_banks/budgets.rs:488` | pub(super) struct FdSnapshot { | fd-snapshot-type | prod | SHAPE (shell stays for `BankRefusal`; reads via `read_nofile_limits` + `open_fd_count_in`, S5; the `RLIM_INFINITY` rule stays; overflow→`Budget` vs `None` noted in round-0 report) |
| `src/attach/counter_banks/budgets.rs:489` | pub(super) soft_limit: FdLimit, | fd-limit-type | prod | SHAPE (shell stays for `BankRefusal`; reads via `read_nofile_limits` + `open_fd_count_in`, S5; the `RLIM_INFINITY` rule stays; overflow→`Budget` vs `None` noted in round-0 report) |
| `src/attach/counter_banks/budgets.rs:493` | pub(super) fn check_fd_headroom_with( | fd-check-headroom | prod | SHAPE (shell stays for `BankRefusal`; reads via `read_nofile_limits` + `open_fd_count_in`, S5; the `RLIM_INFINITY` rule stays; overflow→`Budget` vs `None` noted in round-0 report) |
| `src/attach/counter_banks/budgets.rs:495` | read: impl FnOnce() -> Result<FdSnapshot, BankRefusal>, | fd-snapshot-type | prod | SHAPE (shell stays for `BankRefusal`; reads via `read_nofile_limits` + `open_fd_count_in`, S5; the `RLIM_INFINITY` rule stays; overflow→`Budget` vs `None` noted in round-0 report) |
| `src/attach/counter_banks/budgets.rs:507` | FdLimit::Finite(limit) if total > limit => Err(BankRefusal::BudgetExhausted { | fd-limit-type | prod | SHAPE (shell stays for `BankRefusal`; reads via `read_nofile_limits` + `open_fd_count_in`, S5; the `RLIM_INFINITY` rule stays; overflow→`Budget` vs `None` noted in round-0 report) |
| `src/attach/counter_banks/budgets.rs:516` | pub(super) fn read_fd_snapshot() -> Result<FdSnapshot, BankRefusal> { | fd-read-snapshot,fd-snapshot-type | prod | SHAPE (shell stays for `BankRefusal`; reads via `read_nofile_limits` + `open_fd_count_in`, S5; the `RLIM_INFINITY` rule stays; overflow→`Budget` vs `None` noted in round-0 report) |
| `src/attach/counter_banks/budgets.rs:518` | rlim_cur: 0, | rlimit-cur | prod |  |
| `src/attach/counter_banks/budgets.rs:519` | rlim_max: 0, | rlimit-max | prod |  |
| `src/attach/counter_banks/budgets.rs:522` | if unsafe { libc::getrlimit(libc::RLIMIT_NOFILE, &mut limit) } != 0 { | rlimit-get,rlimit-nofile | prod | SHAPE (shell stays for `BankRefusal`; reads via `read_nofile_limits` + `open_fd_count_in`, S5; the `RLIM_INFINITY` rule stays; overflow→`Budget` vs `None` noted in round-0 report) |
| `src/attach/counter_banks/budgets.rs:525` | let soft_limit = if limit.rlim_cur == libc::RLIM_INFINITY { | rlimit-cur,rlimit-infty | prod | SHAPE (shell stays for `BankRefusal`; reads via `read_nofile_limits` + `open_fd_count_in`, S5; the `RLIM_INFINITY` rule stays; overflow→`Budget` vs `None` noted in round-0 report) |
| `src/attach/counter_banks/budgets.rs:526` | FdLimit::Unlimited | fd-limit-type | prod | SHAPE (shell stays for `BankRefusal`; reads via `read_nofile_limits` + `open_fd_count_in`, S5; the `RLIM_INFINITY` rule stays; overflow→`Budget` vs `None` noted in round-0 report) |
| `src/attach/counter_banks/budgets.rs:528` | FdLimit::Finite(limit.rlim_cur) | fd-limit-type,rlimit-cur | prod | SHAPE (shell stays for `BankRefusal`; reads via `read_nofile_limits` + `open_fd_count_in`, S5; the `RLIM_INFINITY` rule stays; overflow→`Budget` vs `None` noted in round-0 report) |
| `src/attach/counter_banks/budgets.rs:530` | let entries = std::fs::read_dir("/proc/self/fd").map_err(\|_\| BankRefusal::Native)?; | fd-self-fd | prod | SHAPE (shell stays for `BankRefusal`; reads via `read_nofile_limits` + `open_fd_count_in`, S5; the `RLIM_INFINITY` rule stays; overflow→`Budget` vs `None` noted in round-0 report) |
| `src/attach/counter_banks/budgets.rs:537` | Ok(FdSnapshot { | fd-snapshot-type | prod | SHAPE (shell stays for `BankRefusal`; reads via `read_nofile_limits` + `open_fd_count_in`, S5; the `RLIM_INFINITY` rule stays; overflow→`Budget` vs `None` noted in round-0 report) |
| `src/attach/counter_banks/budgets.rs:866` | impl FdSnapshot { | fd-snapshot-type | prod | SHAPE (same primitives; `DetailToggleRefusal` mapping stays) |
| `src/attach/counter_banks/budgets.rs:870` | soft_limit: FdLimit::Finite(soft), | fd-limit-type | test |  |
| `src/attach/counter_banks/budgets.rs:878` | soft_limit: FdLimit::Unlimited, | fd-limit-type | test |  |
| `src/attach/counter_banks/budgets.rs:886` | pub(super) fn admit_detail_child_fds( | fd-admit-child | prod | SHAPE (same primitives; `DetailToggleRefusal` mapping stays) |
| `src/attach/counter_banks/budgets.rs:888` | read: impl FnOnce() -> Result<FdSnapshot, BankRefusal>, | fd-snapshot-type | prod |  |
| `src/attach/counter_banks/budgets.rs:890` | check_fd_headroom_with(file_descriptors, read).map_err(\|_\| DetailToggleRefusal::Budget) | fd-check-headroom | prod | SHAPE (same primitives; `DetailToggleRefusal` mapping stays) |
| `src/attach/counter_banks/collect.rs:834` | admit_detail_child_fds(fds, read_fd_snapshot)?; | fd-admit-child,fd-read-snapshot | prod | SERVED (through the reshaped reader) |
| `src/attach/counter_banks/collect.rs:1056` | admit_detail_child_fds(envelope.file_descriptors, read_fd_snapshot)?; | fd-admit-child,fd-read-snapshot | prod | SERVED (through the reshaped reader) |
| `src/attach/counter_banks/io.rs:890` | check_fd_headroom_with(fds, read_fd_snapshot).map_err(\|refusal\| (refusal, None))?; | fd-check-headroom,fd-read-snapshot | prod | SERVED (through the reshaped reader) |
| `src/attach/counter_banks/tests.rs:82` | fd_preflight: Option<(usize, Result<FdSnapshot, BankRefusal>)>, | fd-preflight,fd-snapshot-type | test |  |
| `src/attach/counter_banks/tests.rs:83` | fd_stage_snapshot: Option<Result<FdSnapshot, BankRefusal>>, | fd-snapshot-type | test |  |
| `src/attach/counter_banks/tests.rs:148` | if let Some((required, snapshot)) = self.fd_preflight.take() { | fd-preflight | test |  |
| `src/attach/counter_banks/tests.rs:149` | check_fd_headroom_with(required, \|\| { | fd-check-headroom | test |  |
| `src/attach/counter_banks/tests.rs:171` | check_fd_headroom_with(required, \|\| { | fd-check-headroom | test |  |
| `src/attach/counter_banks/tests.rs:3212` | Ok(FdSnapshot { | fd-snapshot-type | test |  |
| `src/attach/counter_banks/tests.rs:3213` | soft_limit: FdLimit::Finite(124), | fd-limit-type | test |  |
| `src/attach/counter_banks/tests.rs:3221` | Ok(FdSnapshot { | fd-snapshot-type | test |  |
| `src/attach/counter_banks/tests.rs:3222` | soft_limit: FdLimit::Finite(123), | fd-limit-type | test |  |
| `src/attach/counter_banks/tests.rs:3240` | Ok(FdSnapshot { | fd-snapshot-type | test |  |
| `src/attach/counter_banks/tests.rs:3241` | soft_limit: FdLimit::Finite(u64::MAX), | fd-limit-type | test |  |
| `src/attach/counter_banks/tests.rs:3249` | Ok(FdSnapshot { | fd-snapshot-type | test |  |
| `src/attach/counter_banks/tests.rs:3250` | soft_limit: FdLimit::Unlimited, | fd-limit-type | test |  |
| `src/attach/counter_banks/tests.rs:3258` | Ok(FdSnapshot { | fd-snapshot-type | test |  |
| `src/attach/counter_banks/tests.rs:3259` | soft_limit: FdLimit::Unlimited, | fd-limit-type | test |  |
| `src/attach/counter_banks/tests.rs:3267` | Ok(FdSnapshot { | fd-snapshot-type | test |  |
| `src/attach/counter_banks/tests.rs:3268` | soft_limit: FdLimit::Unlimited, | fd-limit-type | test |  |
| `src/attach/counter_banks/tests.rs:3295` | io.fd_preflight = Some((required, snapshot)); | fd-preflight | test |  |
| `src/attach/counter_banks/tests.rs:3380` | io.fd_stage_snapshot = Some(Ok(FdSnapshot { | fd-snapshot-type | test |  |
| `src/attach/counter_banks/tests.rs:3381` | soft_limit: FdLimit::Finite(65_536), | fd-limit-type | test |  |
| `src/attach/counter_banks/tests.rs:3507` | Ok(FdSnapshot { | fd-snapshot-type | test |  |
| `src/attach/counter_banks/tests.rs:3508` | soft_limit: FdLimit::Finite(103), | fd-limit-type | test |  |
| `src/attach/counter_banks/tests.rs:3516` | Ok(FdSnapshot { | fd-snapshot-type | test |  |
| `src/attach/counter_banks/tests.rs:3517` | soft_limit: FdLimit::Finite(103), | fd-limit-type | test |  |
| `src/attach/counter_banks/tests.rs:3525` | Ok(FdSnapshot { | fd-snapshot-type | test |  |
| `src/attach/counter_banks/tests.rs:3526` | soft_limit: FdLimit::Finite(103), | fd-limit-type | test |  |
| `src/attach/counter_banks/tests.rs:3534` | Ok(FdSnapshot { | fd-snapshot-type | test |  |
| `src/attach/counter_banks/tests.rs:3535` | soft_limit: FdLimit::Finite(102), | fd-limit-type | test |  |
| `src/attach/counter_banks/tests.rs:3553` | Ok(FdSnapshot { | fd-snapshot-type | test |  |
| `src/attach/counter_banks/tests.rs:3554` | soft_limit: FdLimit::Finite(u64::MAX), | fd-limit-type | test |  |
| `src/attach/counter_banks/tests.rs:3562` | Ok(FdSnapshot { | fd-snapshot-type | test |  |
| `src/attach/counter_banks/tests.rs:3563` | soft_limit: FdLimit::Unlimited, | fd-limit-type | test |  |
| `src/attach/counter_banks/tests.rs:3571` | Ok(FdSnapshot { | fd-snapshot-type | test |  |
| `src/attach/counter_banks/tests.rs:3572` | soft_limit: FdLimit::Unlimited, | fd-limit-type | test |  |
| `src/attach/counter_banks/tests.rs:3720` | io.fd_preflight = Some(( | fd-preflight | test |  |
| `src/attach/counter_banks/tests.rs:3722` | Ok(FdSnapshot { | fd-snapshot-type | test |  |
| `src/attach/counter_banks/tests.rs:3723` | soft_limit: FdLimit::Finite(1024), | fd-limit-type | test |  |
| `src/attach/counter_banks/tests.rs:4179` | rlim_cur: 0, | rlimit-cur | test |  |
| `src/attach/counter_banks/tests.rs:4180` | rlim_max: 0, | rlimit-max | test |  |
| `src/attach/counter_banks/tests.rs:4183` | unsafe { libc::getrlimit(libc::RLIMIT_NOFILE, &mut limit) }, | rlimit-get,rlimit-nofile | test | TEST (stays) |
| `src/attach/counter_banks/tests.rs:4186` | if limit.rlim_cur == libc::RLIM_INFINITY { | rlimit-cur,rlimit-infty | test |  |
| `src/attach/counter_banks/tests.rs:4189` | assert_eq!(budgets.fd.soft, Some(limit.rlim_cur)); | rlimit-cur | test |  |
| `src/attach/counter_banks/tests.rs:6986` | super::admit_detail_child_fds(fds, \|\| Ok(super::FdSnapshot::scripted(fds as u64, 0))) | fd-admit-child,fd-snapshot-type | test |  |
| `src/attach/counter_banks/tests.rs:6990` | super::admit_detail_child_fds(fds, \|\| Ok(super::FdSnapshot::scripted(fds as u64 - 1, 0))) | fd-admit-child,fd-snapshot-type | test |  |
| `src/attach/counter_banks/tests.rs:6995` | super::admit_detail_child_fds(fds, \|\| Ok(super::FdSnapshot::scripted_unlimited( | fd-admit-child,fd-snapshot-type | test |  |
| `src/attach/counter_banks/tests.rs:7003` | super::admit_detail_child_fds(fds, \|\| Ok(super::FdSnapshot::scripted_unlimited(u64::MAX))) | fd-admit-child,fd-snapshot-type | test |  |
| `src/attach/counter_banks/tests.rs:7008` | super::admit_detail_child_fds(fds, \|\| Err(super::BankRefusal::Native)).unwrap_err(), | fd-admit-child | test |  |
| `src/attach/counter_banks/tests/envelope_tests.rs:135` | rlim_cur: 0, | rlimit-cur | test |  |
| `src/attach/counter_banks/tests/envelope_tests.rs:136` | rlim_max: 0, | rlimit-max | test |  |
| `src/attach/counter_banks/tests/envelope_tests.rs:140` | unsafe { libc::getrlimit(libc::RLIMIT_NOFILE, &mut limit) }, | rlimit-get,rlimit-nofile | test | TEST (stays) |
| `src/attach/counter_banks/tests/envelope_tests.rs:145` | (limit.rlim_cur != libc::RLIM_INFINITY).then_some(limit.rlim_cur) | rlimit-cur,rlimit-infty | test |  |
| `src/attach/identity_iter/tests.rs:4628` | libc::EMFILE | fd-emfile | test |  |
| `src/attach/instance_tests.rs:2599` | ReservationOwner::for_examined(SegmentPolicy::from_headroom(128, 0, 0), 0), | fd-for-examined,fd-from-headroom,fd-reservation,fd-segment-policy | test |  |
| `src/attach/instance_tests.rs:2667` | ReservationOwner::for_examined(SegmentPolicy::from_headroom(128, 0, 0), 1), | fd-for-examined,fd-from-headroom,fd-reservation,fd-segment-policy | test |  |
| `src/attach/inventory/activation/privileged_tests.rs:1588` | let count = std::fs::read_dir("/proc/self/fd")? | fd-self-fd | test |  |
| `src/attach/inventory/activation/privileged_tests.rs:1593` | ensure!(unsafe { libc::getrlimit(libc::RLIMIT_NOFILE, &mut limit) } == 0); | rlimit-get,rlimit-nofile | test | TEST (stays) |
| `src/attach/inventory/activation/privileged_tests.rs:1599` | "soft":limit.rlim_cur,"hard":limit.rlim_max | rlimit-cur,rlimit-max | test |  |
| `src/attach/inventory/activation/privileged_tests.rs:1603` | limit.rlim_cur, limit.rlim_max | rlimit-cur,rlimit-max | test |  |
| `src/attach/inventory/activation/privileged_tests.rs:1653` | "count_semantics":"/proc/self/fd enumeration includes its own fd; sampled occupancy, not attach peak", | fd-self-fd | test |  |
| `src/attach/inventory/activation/privileged_tests.rs:1801` | let soft = sample["soft"].as_u64().context("RLIMIT_NOFILE soft")?; | rlimit-nofile | test |  |
| `src/attach/inventory/activation/privileged_tests.rs:1802` | let hard = sample["hard"].as_u64().context("RLIMIT_NOFILE hard")?; | rlimit-nofile | test |  |
| `src/attach/inventory/activation/privileged_tests.rs:5733` | let open_fds = std::fs::read_dir("/proc/self/fd")? | fd-self-fd | test |  |
| `src/attach/inventory/activation/privileged_tests.rs:5738` | ensure!(unsafe { libc::getrlimit(libc::RLIMIT_NOFILE, &mut limit) } == 0); | rlimit-get,rlimit-nofile | test | TEST (stays) |
| `src/attach/inventory/activation/privileged_tests.rs:5740` | crate::capacity::t7_boundary_preflight(u64::from(n), limit.rlim_cur, open_fds) | fd-t7-preflight,rlimit-cur | test |  |
| `src/attach/inventory/activation/privileged_tests.rs:5749` | if crate::capacity::t7_is_envelope_exhaustion(&message) { | fd-t7-exhaustion | test |  |
| `src/attach/inventory/activation/privileged_tests.rs:5828` | std::fs::read_dir("/proc/self/fd").map_or(0, Iterator::count) | fd-self-fd | test |  |
| `src/attach/inventory/capture.rs:122` | pub(crate) const FD_RESERVE: u64 = 64; | fd-reserve-const | prod | STAYS (reserve constant) |
| `src/attach/inventory/capture.rs:207` | pub(crate) const FD_RESOURCE: &str = "fds"; | fd-resource | prod | STAYS (attach preflight policy + text; inputs served) |
| `src/attach/inventory/capture.rs:211` | pub(crate) struct CaptureCapacityLimited { | fd-cap-limited | prod | STAYS (attach preflight policy + text; inputs served) |
| `src/attach/inventory/capture.rs:216` | impl fmt::Display for CaptureCapacityLimited { | fd-cap-limited | prod | STAYS (attach preflight policy + text; inputs served) |
| `src/attach/inventory/capture.rs:222` | impl std::error::Error for CaptureCapacityLimited {} | fd-cap-limited | prod | STAYS (attach preflight policy + text; inputs served) |
| `src/attach/inventory/capture.rs:243` | fn fd_preflight( | fd-preflight | prod | STAYS (attach preflight policy + text; inputs served) |
| `src/attach/inventory/capture.rs:248` | ) -> std::result::Result<(), CaptureCapacityLimited> { | fd-cap-limited | prod | STAYS (attach preflight policy + text; inputs served) |
| `src/attach/inventory/capture.rs:250` | let needed = links.saturating_add(3).saturating_add(FD_RESERVE); | fd-reserve-const | prod | STAYS (attach preflight policy + text; inputs served) |
| `src/attach/inventory/capture.rs:255` | "N={endpoint_limit} entries need {needed} descriptors (N + 3 + {FD_RESERVE} reserve)" | fd-reserve-const | prod | STAYS (attach preflight policy + text; inputs served) |
| `src/attach/inventory/capture.rs:258` | "N={endpoint_limit} entries in up to {links} attach-group links need {needed} descriptors ({links} + 3 + {FD_RESERVE} reserve)" | fd-reserve-const | prod | STAYS (attach preflight policy + text; inputs served) |
| `src/attach/inventory/capture.rs:261` | return Err(CaptureCapacityLimited { | fd-cap-limited | prod | STAYS (attach preflight policy + text; inputs served) |
| `src/attach/inventory/capture.rs:262` | resource: FD_RESOURCE, | fd-resource | prod | STAYS (attach preflight policy + text; inputs served) |
| `src/attach/inventory/capture.rs:264` | "{what} but RLIMIT_NOFILE {soft_limit} leaves {free} free ({in_use} in use)" | rlimit-nofile | prod | STAYS (attach preflight policy + text; inputs served) |
| `src/attach/inventory/capture.rs:273` | fn fds_in_use() -> Result<u64> { | fd-fds-in-use | prod | SHAPE (crate count + app-side minus-one: its convention differs from the conservative count) |
| `src/attach/inventory/capture.rs:274` | let count = std::fs::read_dir("/proc/self/fd") | fd-self-fd | prod | SHAPE (crate count + app-side minus-one: its convention differs from the conservative count) |
| `src/attach/inventory/capture.rs:275` | .context("listing /proc/self/fd")? | fd-self-fd | prod | SHAPE (crate count + app-side minus-one: its convention differs from the conservative count) |
| `src/attach/inventory/capture.rs:825` | pub fd_exhausted: bool, | fd-exhausted-flag | prod | STAYS (capture policy flag) |
| `src/attach/inventory/capture.rs:2207` | Err(error) if !retained && crate::attach::is_fd_exhaustion(&error) => { | fd-is-exhaustion | prod | SERVED (through the staying attach classifier) |
| `src/attach/inventory/capture.rs:2763` | Err(error) if !retained && crate::attach::is_fd_exhaustion(&error) => { | fd-is-exhaustion | prod | SERVED (through the staying attach classifier) |
| `src/attach/inventory/capture.rs:2828` | Err(error) if !retained && crate::attach::is_fd_exhaustion(&error) => { | fd-is-exhaustion | prod | SERVED (through the staying attach classifier) |
| `src/attach/inventory/capture.rs:2831` | receipt.fd_exhausted = true; | fd-exhausted-flag | prod | STAYS (capture policy flag) |
| `src/attach/inventory/capture.rs:3265` | receipt.fd_exhausted = true; | fd-exhausted-flag | prod | STAYS (capture policy flag) |
| `src/attach/inventory/capture.rs:3478` | let soft_limit = crate::process::raise_nofile().context("reading RLIMIT_NOFILE")?; | fd-raise,rlimit-nofile | prod | SERVED (same) |
| `src/attach/inventory/capture.rs:3479` | fd_preflight( | fd-preflight | prod | SERVED (through the reshaped reader) |
| `src/attach/inventory/capture.rs:3483` | fds_in_use()?, | fd-fds-in-use | prod | SERVED (through the reshaped reader) |
| `src/attach/inventory/capture/privileged_tests.rs:115` | std::fs::read_dir("/proc/self/fd").map_or(0, Iterator::count) | fd-self-fd | test |  |
| `src/attach/inventory/capture/privileged_tests.rs:1622` | super::super::activation::with_info_open_fault("EMFILE at ring duplicate", \|\| { | fd-emfile | test |  |
| `src/attach/inventory/capture/tests.rs:190` | anyhow::Error::new(std::io::Error::from_raw_os_error(libc::EMFILE)) | fd-emfile | test |  |
| `src/attach/inventory/capture/tests.rs:196` | anyhow::Error::new(std::io::Error::from_raw_os_error(libc::EMFILE)) | fd-emfile | test |  |
| `src/attach/inventory/capture/tests.rs:344` | libc::EMFILE, | fd-emfile | test |  |
| `src/attach/inventory/capture/tests.rs:402` | libc::EMFILE, | fd-emfile | test |  |
| `src/attach/inventory/capture/tests.rs:1578` | assert!(receipt.fd_exhausted); | fd-exhausted-flag | test |  |
| `src/attach/inventory/capture/tests.rs:1585` | "the window stopped at EMFILE" | fd-emfile | test |  |
| `src/attach/inventory/capture/tests.rs:1589` | assert!(!retry.fd_exhausted && retry.failed.is_empty(), "{retry:?}"); | fd-exhausted-flag | test |  |
| `src/attach/inventory/capture/tests.rs:1605` | let need = 128 + 3 + FD_RESERVE; | fd-reserve-const | test |  |
| `src/attach/inventory/capture/tests.rs:1606` | assert!(fd_preflight(AttachBackend::Singles, 128, need + 10, 10).is_ok()); | fd-preflight | test |  |
| `src/attach/inventory/capture/tests.rs:1607` | let refused = fd_preflight(AttachBackend::Singles, 128, need + 10, 11).unwrap_err(); | fd-preflight | test |  |
| `src/attach/inventory/capture/tests.rs:1608` | assert_eq!(refused.resource, FD_RESOURCE); | fd-resource | test |  |
| `src/attach/inventory/capture/tests.rs:1615` | error.downcast_ref::<CaptureCapacityLimited>(), | fd-cap-limited | test |  |
| `src/attach/inventory/capture/tests.rs:1619` | fd_preflight(AttachBackend::Singles, u64::MAX, 1 << 20, 0).is_err(), | fd-preflight | test |  |
| `src/attach/inventory/capture/tests.rs:1622` | assert!(fds_in_use().unwrap() > 2); | fd-fds-in-use | test |  |
| `src/attach/inventory/capture/tests.rs:2658` | assert!(receipt.fd_exhausted); | fd-exhausted-flag | test |  |
| `src/attach/inventory/capture/tests.rs:2951` | assert!(receipt.fd_exhausted); | fd-exhausted-flag | test |  |
| `src/attach/inventory/capture/tests.rs:2984` | assert!(receipt.attached.is_empty() && !receipt.fd_exhausted); | fd-exhausted-flag | test |  |
| `src/attach/inventory/capture/tests.rs:3140` | let singles = n + 3 + FD_RESERVE; | fd-reserve-const | test |  |
| `src/attach/inventory/capture/tests.rs:3141` | let multi = MULTI_LINK_BOUND + 3 + FD_RESERVE; | fd-reserve-const | test |  |
| `src/attach/inventory/capture/tests.rs:3142` | assert!(fd_preflight(AttachBackend::Singles, n, singles, 0).is_ok()); | fd-preflight | test |  |
| `src/attach/inventory/capture/tests.rs:3143` | assert!(fd_preflight(AttachBackend::Singles, n, singles - 1, 0).is_err()); | fd-preflight | test |  |
| `src/attach/inventory/capture/tests.rs:3144` | assert!(fd_preflight(AttachBackend::Multi, n, singles - 1, 0).is_ok()); | fd-preflight | test |  |
| `src/attach/inventory/capture/tests.rs:3145` | assert!(fd_preflight(AttachBackend::Multi, n, multi, 0).is_ok()); | fd-preflight | test |  |
| `src/attach/inventory/capture/tests.rs:3146` | let refused = fd_preflight(AttachBackend::Multi, n, multi - 1, 0).unwrap_err(); | fd-preflight | test |  |
| `src/attach/inventory/capture/tests.rs:3156` | assert!(fd_preflight(backend, n, needed + 10, 10).is_ok()); | fd-preflight | test |  |
| `src/attach/inventory/capture/tests.rs:3157` | assert!(fd_preflight(backend, n, needed + 10, 11).is_err()); | fd-preflight | test |  |
| `src/attach/inventory/capture/tests.rs:3162` | (8192 + 3 + FD_RESERVE, MULTI_LINK_BOUND + 3 + FD_RESERVE) | fd-reserve-const | test |  |
| `src/attach/inventory/capture/tests.rs:4223` | let need = links + 3 + FD_RESERVE; | fd-reserve-const | test |  |
| `src/attach/inventory/capture/tests.rs:4225` | fd_preflight(backend, 4096, need + 100, 100).is_ok(), | fd-preflight | test |  |
| `src/attach/inventory/capture/tests.rs:4229` | fd_preflight(backend, 4096, need - 1 + 100, 100).is_err(), | fd-preflight | test |  |
| `src/attach/inventory/capture/tests.rs:4416` | assert!(!receipt.fd_exhausted, "the capture never stops"); | fd-exhausted-flag | test |  |
| `src/attach/inventory/capture/tests.rs:5581` | "the EMFILE group requeues instead of dropping" | fd-emfile | test |  |
| `src/attach/inventory/capture/tests.rs:5589` | assert_eq!(sites_len, 32, "every site survives the EMFILE"); | fd-emfile | test |  |
| `src/attach/inventory/capture/tests.rs:5593` | "the EMFILE keeps the original site storage instead of a survivors-only copy" | fd-emfile | test |  |
| `src/attach/inventory/capture/tests.rs:5600` | "no return group links on EMFILE: {:?}", | fd-emfile | test |  |
| `src/attach/inventory/privileged_tests.rs:130` | std::fs::read_dir("/proc/self/fd").unwrap().count() | fd-self-fd | test |  |
| `src/attach/links.rs:274` | pub(super) fn exhaustion_remedy(enfile: bool) -> &'static str { | fd-remedy | prod | STAYS (attach message text, byte-pinned) |
| `src/attach/links.rs:276` | "the system file table is full (ENFILE)" | fd-enfile | prod | STAYS (attach message text, byte-pinned) |
| `src/attach/links.rs:278` | "raise RLIMIT_NOFILE (ulimit -n) and retry" | rlimit-nofile | prod | STAYS (attach message text, byte-pinned) |
| `src/attach/links.rs:285` | pub(super) fn unfinished_after_exhaustion(slot: u32, enfile: bool) -> (u32, String) { | fd-unfinished | prod | STAYS (attach message text, byte-pinned) |
| `src/attach/links.rs:290` | exhaustion_remedy(enfile) | fd-remedy | prod | STAYS (attach message text, byte-pinned) |
| `src/attach/links.rs:305` | exhaustion_remedy(enfile) | fd-remedy | prod | STAYS (attach message text, byte-pinned) |
| `src/attach/links.rs:313` | pub(crate) fn is_fd_exhaustion(error: &anyhow::Error) -> bool { | fd-is-exhaustion | prod | STAYS (`anyhow` is forbidden in the crate; errno core is shared) |
| `src/attach/links.rs:320` | .is_some_and(crate::fd_budget::is_handle_exhaustion_errno) | fd-is-exhaustion-errno,fd-path | prod | STAYS (`anyhow` is forbidden in the crate; errno core is shared) |
| `src/attach/links.rs:329` | pub(super) fn attach_chain_errno(error: &anyhow::Error) -> Option<i32> { | fd-chain-errno | prod | STAYS (anyhow shape) |
| `src/attach/member_stop/watchdog.rs:45` | const CAP_KILL: u32 = 5; | cap-kill-wd | prod | SHAPE (numbers re-point to the crate consts; the keep set stays) |
| `src/attach/member_stop/watchdog.rs:48` | const CAP_SYS_PTRACE: u32 = 19; | cap-ptrace-wd | prod | SHAPE (numbers re-point to the crate consts; the keep set stays) |
| `src/attach/member_stop/watchdog.rs:389` | fn watchdog_keep_set(proc_hides_pids: bool) -> u64 { | cap-wd-keep | prod | SHAPE (numbers re-point to the crate consts; the keep set stays) |
| `src/attach/member_stop/watchdog.rs:391` | 1u64 << CAP_SYS_PTRACE | cap-ptrace-wd | prod | SHAPE (numbers re-point to the crate consts; the keep set stays) |
| `src/attach/member_stop/watchdog.rs:395` | (1u64 << CAP_KILL) \| ptrace | cap-kill-wd | prod | SHAPE (numbers re-point to the crate consts; the keep set stays) |
| `src/attach/member_stop/watchdog.rs:449` | if let Err(error) = crate::caps::drop_to_keep(watchdog_keep_set(hides)) { | cap-drop,cap-wd-keep,caps-path | prod | SERVED (path swap; keep set stays) |
| `src/attach/member_stop/watchdog.rs:651` | assert_eq!(watchdog_keep_set(false), 1u64 << CAP_KILL); | cap-kill-wd,cap-wd-keep | test |  |
| `src/attach/member_stop/watchdog.rs:653` | watchdog_keep_set(true), | cap-wd-keep | test |  |
| `src/attach/member_stop/watchdog.rs:654` | (1u64 << CAP_KILL) \| (1u64 << CAP_SYS_PTRACE) | cap-kill-wd,cap-ptrace-wd | test |  |
| `src/attach/member_stop/watchdog.rs:835` | let effective = u64::from_str_radix(&field(status, "CapEff:"), 16).unwrap(); | cap-eff-line | test |  |
| `src/attach/member_stop/watchdog.rs:837` | effective & !(1u64 << CAP_KILL), | cap-kill-wd | test |  |
| `src/attach/member_stop/watchdog.rs:839` | "CapEff {effective:x} beyond CAP_KILL" | cap-kill-wd | test |  |
| `src/attach/multi_host.rs:170` | crate::userns::CAUSE_LINE | userns-cause-line,userns-path | prod | STAYS (message text) |
| `src/attach/multi_host.rs:173` | let missing = crate::caps::missing_in(effective, &crate::caps::LOAD_BITS); | cap-load-bits,cap-missing-in,caps-path | prod | STAYS (multi-host refusals; the `read_effective` input is SERVED per §5) |
| `src/attach/multi_host.rs:181` | } else if effective & (1u64 << crate::caps::CAP_SYS_ADMIN_BIT) != 0 { | cap-bit,caps-path | prod | STAYS (multi-host refusals; the `read_effective` input is SERVED per §5) |
| `src/attach/multi_host.rs:191` | .map(\|cap\| crate::caps::needs_line(cap)) | cap-needs,caps-path | prod | STAYS (multi-host refusals; the `read_effective` input is SERVED per §5) |
| `src/attach/multi_host.rs:197` | crate::caps::setcap_command(binary) | cap-setcap,caps-path | prod | STAYS (multi-host refusals; the `read_effective` input is SERVED per §5) |
| `src/attach/multi_host.rs:215` | let effective = crate::caps::read_effective().unwrap_or(0); | cap-read-eff,caps-path | prod | SERVED (path swap) |
| `src/attach/multi_host.rs:223` | &crate::caps::current_binary(), | cap-current-bin,caps-path | prod | STAYS (multi-host refusals; the `read_effective` input is SERVED per §5) |
| `src/attach/multi_host.rs:224` | crate::userns::in_init_user_ns() | userns-init,userns-path | prod | SERVED (live shared verdict through the app singleton) |
| `src/attach/multi_host.rs:366` | libc::EMFILE, | fd-emfile | test |  |
| `src/attach/multi_host.rs:514` | let full = caps::minimal_live_mask(); | cap-minimal-mask,caps-path | test |  |
| `src/attach/multi_host.rs:516` | let recipe = caps::setcap_command(binary); | cap-setcap,caps-path | test |  |
| `src/attach/multi_host.rs:519` | caps::CAP_BPF_BIT, | cap-bit,caps-path | test |  |
| `src/attach/multi_host.rs:523` | caps::CAP_PERFMON_BIT, | cap-bit,caps-path | test |  |
| `src/attach/multi_host.rs:573` | let sys_admin = 1u64 << caps::CAP_SYS_ADMIN_BIT; | cap-bit,caps-path | test |  |
| `src/attach/multi_host.rs:576` | sys_admin \| (1u64 << caps::CAP_BPF_BIT), | cap-bit,caps-path | test |  |
| `src/attach/multi_host.rs:577` | sys_admin \| (1u64 << caps::CAP_PERFMON_BIT), | cap-bit,caps-path | test |  |
| `src/attach/multi_host.rs:612` | assert!(line.contains(crate::userns::CAUSE_LINE), "{line}"); | userns-cause-line,userns-path | test | TEST (stays) |
| `src/attach/multi_host.rs:614` | line.contains(crate::userns::CAUSE_CODE), | userns-cause-code,userns-path | test | TEST (stays) |
| `src/attach/multi_host.rs:638` | !line.contains(crate::userns::CAUSE_CODE), | userns-cause-code,userns-path | test | TEST (stays) |
| `src/attach/multi_host.rs:656` | (MultiHostStage::SelfLink, Some(libc::EMFILE)), | fd-emfile | test |  |
| `src/attach/multi_host.rs:709` | (MultiHostStage::ProgramLoad, Some(libc::EMFILE), false), | fd-emfile | test |  |
| `src/attach/multi_host.rs:711` | (MultiHostStage::SelfLink, Some(libc::EMFILE), false), | fd-emfile | test |  |
| `src/attach/multi_host.rs:744` | (MultiHostStage::SelfLink, Some(libc::EMFILE), false), | fd-emfile | test |  |
| `src/attach/post_setup_shed_tests.rs:20` | let sets = crate::caps::read_sets_via_capget().expect("capget succeeds"); | cap-read-capget,caps-path | test |  |
| `src/attach/post_setup_shed_tests.rs:21` | let keep = crate::caps::post_setup_keep(true, true, false, sets.effective); | cap-post-keep,caps-path | test |  |
| `src/attach/post_setup_shed_tests.rs:22` | let needed = crate::caps::post_setup_shed_needed(keep, sets); | cap-post-needed,caps-path | test |  |
| `src/attach/probes_multi.rs:232` | pub(super) exhausted_enfile: bool, | fd-enfile-flag | prod | STAYS (attach message text, byte-pinned) |
| `src/attach/probes_multi.rs:531` | let enfile = outcome.exhausted_enfile; | fd-enfile-flag | prod | STAYS (attach message text, byte-pinned) |
| `src/attach/probes_multi.rs:536` | .push(unfinished_after_exhaustion(member.slot.index, enfile)); | fd-unfinished | prod | STAYS (attach message text, byte-pinned) |
| `src/attach/probes_multi.rs:583` | let enfile = error.raw_os_error() == Some(libc::ENFILE); | fd-enfile | prod | STAYS (attach summary policy: which table to name) |
| `src/attach/probes_multi.rs:599` | exhausted_enfile: enfile, | fd-enfile-flag | prod | STAYS (attach message text, byte-pinned) |
| `src/attach/probes_multi.rs:658` | let enfile = error.raw_os_error() == Some(libc::ENFILE); | fd-enfile | prod | STAYS (attach summary policy: which table to name) |
| `src/attach/probes_multi.rs:674` | exhausted_enfile: enfile, | fd-enfile-flag | prod | STAYS (attach message text, byte-pinned) |
| `src/attach/probes_multi.rs:718` | exhausted_enfile: false, | fd-enfile-flag | prod | STAYS (attach message text, byte-pinned) |
| `src/attach/probes_multi.rs:769` | let mut exhausted_enfile = false; | fd-enfile-flag | prod | STAYS (attach message text, byte-pinned) |
| `src/attach/probes_multi.rs:809` | exhausted_enfile, | fd-enfile-flag | prod | STAYS (attach message text, byte-pinned) |
| `src/attach/probes_multi.rs:820` | exhausted_enfile = outcome.exhausted_enfile; | fd-enfile-flag | prod | STAYS (attach message text, byte-pinned) |
| `src/attach/probes_multi.rs:833` | let reason = if exhausted_enfile { | fd-enfile-flag | prod | STAYS (attach message text, byte-pinned) |
| `src/attach/probes_multi.rs:834` | "fd table exhausted; the system file table is full (ENFILE)" | fd-enfile | prod | STAYS (attach message text, byte-pinned) |
| `src/attach/probes_multi.rs:836` | "fd table exhausted; raise RLIMIT_NOFILE (ulimit -n) and retry" | rlimit-nofile | prod | STAYS (attach message text, byte-pinned) |
| `src/attach/probes_multi.rs:849` | exhausted_enfile, | fd-enfile-flag | prod | STAYS (attach message text, byte-pinned) |
| `src/attach/probes_multi.rs:897` | exhausted_enfile, | fd-enfile-flag | prod | STAYS (attach message text, byte-pinned) |
| `src/attach/probes_single.rs:345` | let enfile = attach_chain_errno(error) == Some(libc::ENFILE); | fd-chain-errno,fd-enfile | prod | STAYS (attach summary policy: which table to name) |
| `src/attach/probes_single.rs:352` | exhaustion_remedy(enfile) | fd-remedy | prod | STAYS (attach message text, byte-pinned) |
| `src/attach/probes_single.rs:368` | failures.push(unfinished_after_exhaustion(slot.index, enfile)); | fd-unfinished | prod | STAYS (attach message text, byte-pinned) |
| `src/attach/probes_single.rs:393` | if is_fd_exhaustion(&error) { | fd-is-exhaustion | prod | STAYS (through the staying attach classifier) |
| `src/attach/probes_single.rs:394` | let enfile = attach_chain_errno(&error) == Some(libc::ENFILE); | fd-chain-errno,fd-enfile | prod | STAYS (attach summary policy: which table to name) |
| `src/attach/probes_single.rs:405` | exhausted_enfile: enfile, | fd-enfile-flag | prod | STAYS (attach message text, byte-pinned) |
| `src/attach/probes_single.rs:462` | if is_fd_exhaustion(&error) { | fd-is-exhaustion | prod | STAYS (through the staying attach classifier) |
| `src/attach/probes_single.rs:463` | let enfile = attach_chain_errno(&error) == Some(libc::ENFILE); | fd-chain-errno,fd-enfile | prod | STAYS (attach summary policy: which table to name) |
| `src/attach/probes_single.rs:474` | exhausted_enfile: enfile, | fd-enfile-flag | prod | STAYS (attach message text, byte-pinned) |
| `src/attach/probes_single.rs:489` | exhausted_enfile: false, | fd-enfile-flag | prod | STAYS (attach message text, byte-pinned) |
| `src/attach/probes_single.rs:963` | exhausted_enfile: _, | fd-enfile-flag | prod | STAYS (attach message text, byte-pinned) |
| `src/attach/retire.rs:1482` | exhausted_enfile: _, | fd-enfile-flag | prod | STAYS (attach message text, byte-pinned) |
| `src/attach/selected_detailed.rs:1089` | let _ = crate::process::raise_nofile(); | fd-raise | prod | SERVED (same) |
| `src/attach/selected_detailed/multi.rs:19` | for errno in [libc::EOPNOTSUPP, libc::EMFILE] { | fd-emfile | test |  |
| `src/attach/session.rs:872` | let sets = crate::caps::read_sets_via_capget()?; | cap-read-capget,caps-path | prod | SERVED (path swap) |
| `src/attach/session.rs:873` | let keep = crate::caps::post_setup_keep(multi, dynamic_multi, owned, sets.effective); | cap-post-keep,caps-path | prod | STAYS (profile; the read/drop are SERVED per §5) |
| `src/attach/session.rs:874` | if !crate::caps::post_setup_shed_needed(keep, sets) { | cap-post-needed,caps-path | prod | STAYS (profile; the read/drop are SERVED per §5) |
| `src/attach/session.rs:878` | crate::caps::drop_to_keep(keep)?; | cap-drop,caps-path | prod | SERVED (path swap) |
| `src/attach/session.rs:1159` | let _ = crate::process::raise_nofile(); | fd-raise | prod | SERVED (same) |
| `src/attach/tests.rs:6762` | Some(io::Error::from_raw_os_error(libc::EMFILE)) | fd-emfile | test |  |
| `src/attach/tests.rs:6784` | raise RLIMIT_NOFILE (ulimit -n) and retry" | rlimit-nofile | test |  |
| `src/attach/tests.rs:6814` | .then(\|\| io::Error::from_raw_os_error(libc::EMFILE)) | fd-emfile | test |  |
| `src/attach/tests.rs:6855` | for errno in [i32::MIN, libc::EMFILE, i32::MAX] { | fd-emfile | test |  |
| `src/attach/tests.rs:6882` | unfinished_after_exhaustion(u32::MAX, false), | fd-unfinished | test |  |
| `src/attach/tests.rs:6883` | unfinished_after_exhaustion(u32::MAX, true), | fd-unfinished | test |  |
| `src/attach/tests.rs:7160` | for refusal in [None, Some(libc::EOPNOTSUPP), Some(libc::EMFILE)] { | fd-emfile | test |  |
| `src/attach/tests.rs:7308` | Some(libc::EMFILE) => { | fd-emfile | test |  |
| `src/attach/tests.rs:7894` | Some(io::Error::from_raw_os_error(libc::EMFILE)) | fd-emfile | test |  |
| `src/attach/tests.rs:8393` | for error in [libc::EMFILE, libc::ENOTSUP] { | fd-emfile | test |  |
| `src/attach/tests.rs:8418` | assert_eq!(outcome.exhausted, error == libc::EMFILE); | fd-emfile | test |  |
| `src/attach/tests.rs:8961` | let exhausted = std::io::Error::from_raw_os_error(libc::EMFILE); | fd-emfile | test |  |
| `src/attach/tests.rs:9009` | for errno in [libc::EMFILE, libc::ENFILE] { | fd-emfile,fd-enfile | test |  |
| `src/attach/tests.rs:9013` | is_fd_exhaustion(&error), | fd-is-exhaustion | test |  |
| `src/attach/tests.rs:9021` | !is_fd_exhaustion(&error), | fd-is-exhaustion | test |  |
| `src/attach/tests.rs:9033` | (libc::EMFILE, "raise RLIMIT_NOFILE (ulimit -n) and retry"), | fd-emfile,rlimit-nofile | test |  |
| `src/attach/tests.rs:9034` | (libc::ENFILE, "the system file table is full (ENFILE)"), | fd-enfile | test |  |
| `src/attach/tests.rs:9075` | for errno in [libc::EMFILE, libc::ENFILE] { | fd-emfile,fd-enfile | test |  |
| `src/attach/tests.rs:9123` | let exhausted = std::io::Error::from_raw_os_error(libc::EMFILE); | fd-emfile | test |  |
| `src/attach/tests.rs:9151` | for errno in [libc::EMFILE, libc::ENFILE] { | fd-emfile,fd-enfile | test |  |
| `src/attach/tests.rs:9209` | (path == "/b.so" && !is_return).then(\|\| io::Error::from_raw_os_error(libc::EMFILE)) | fd-emfile | test |  |
| `src/attach/tests.rs:9273` | let error = static_attach_error("p11_return", &test_slot(2), aya_attach_errno(libc::EMFILE)); | fd-emfile | test |  |
| `src/attach/tests.rs:9275` | is_fd_exhaustion(&error), | fd-is-exhaustion | test |  |
| `src/attach/tests.rs:9276` | "Aya's typed EMFILE must survive: {error:#}" | fd-emfile | test |  |
| `src/attach/tests.rs:9307` | aya_attach_errno(libc::EMFILE), | fd-emfile | test |  |
| `src/attach/tests.rs:9321` | "{failed_program} must stop after typed Aya EMFILE" | fd-emfile | test |  |
| `src/attach/tests.rs:9427` | aya_attach_errno(libc::EMFILE), | fd-emfile | test |  |
| `src/attach/tests.rs:9495` | bail!("diagnostic mentions EMFILE, but has no errno cause"); | fd-emfile | test |  |
| `src/capacity.rs:466` | occupancy_source: "history Registry limit (runtime RLIMIT_NOFILE-derived, capped)", | rlimit-nofile | prod | STAYS (message text; not a limit read) |
| `src/capacity.rs:2729` | pub const T7_ENVELOPE_RESERVE_FDS: u64 = 64; | fd-t7-reserve | prod | STAYS (test-cell policy; takes served values) |
| `src/capacity.rs:2746` | pub fn t7_boundary_preflight( | fd-t7-preflight | prod | STAYS (test-cell policy; takes served values) |
| `src/capacity.rs:2752` | let required_fds = required_links.saturating_add(T7_ENVELOPE_RESERVE_FDS); | fd-t7-reserve | prod | STAYS (test-cell policy; takes served values) |
| `src/capacity.rs:2757` | ({required_fds} FDs lower bound with {T7_ENVELOPE_RESERVE_FDS} reserve) but only \\ | fd-t7-reserve | prod | STAYS (test-cell policy; takes served values) |
| `src/capacity.rs:2758` | {available_fds} FDs fit under RLIMIT_NOFILE soft={rlimit_soft} with {open_fds} open" | rlimit-nofile | prod | STAYS (test-cell policy; takes served values) |
| `src/capacity.rs:2773` | pub fn t7_is_envelope_exhaustion(message: &str) -> bool { | fd-t7-exhaustion | prod | STAYS (test-cell text matcher) |
| `src/capacity.rs:2776` | \|\| message.contains("EMFILE") | fd-emfile | prod | STAYS (test-cell text matcher) |
| `src/capacity.rs:2777` | \|\| message.contains("ENFILE") | fd-enfile | prod | STAYS (test-cell text matcher) |
| `src/caps.rs:40` | pub(crate) const MINIMAL_LIVE: [KnownCap; 5] = [ | cap-minimal | prod | STAYS (profile) |
| `src/caps.rs:42` | bit: CAP_BPF_BIT, | cap-bit | prod | STAYS (profile) |
| `src/caps.rs:47` | bit: CAP_CHECKPOINT_RESTORE_BIT, | cap-bit | prod | STAYS (profile) |
| `src/caps.rs:52` | bit: CAP_DAC_READ_SEARCH_BIT, | cap-bit | prod | STAYS (profile) |
| `src/caps.rs:57` | bit: CAP_PERFMON_BIT, | cap-bit | prod |  |
| `src/caps.rs:62` | bit: CAP_SYS_PTRACE_BIT, | cap-bit | prod | STAYS (profile) |
| `src/caps.rs:69` | pub(crate) fn minimal_live_mask() -> u64 { | cap-minimal-mask | prod | STAYS (profile) |
| `src/caps.rs:70` | MINIMAL_LIVE | cap-minimal | prod | STAYS (profile) |
| `src/caps.rs:77` | pub(crate) fn missing_for_live(effective: u64) -> Vec<&'static KnownCap> { | cap-missing-live | prod | STAYS (profile) |
| `src/caps.rs:78` | MINIMAL_LIVE | cap-minimal | prod | STAYS (profile) |
| `src/caps.rs:85` | pub(crate) fn needs_line(cap: &KnownCap) -> String { | cap-needs | prod | STAYS (profile) |
| `src/caps.rs:92` | fn setcap_spec() -> String { | cap-setcap-spec | prod | STAYS (message text) |
| `src/caps.rs:93` | let names: Vec<String> = MINIMAL_LIVE | cap-minimal | prod | STAYS (message text) |
| `src/caps.rs:103` | fn quote_binary(binary: &str) -> String { | cap-quote | prod | STAYS (message text) |
| `src/caps.rs:117` | pub(crate) fn setcap_command(binary: &str) -> String { | cap-setcap | prod | STAYS (message text) |
| `src/caps.rs:118` | format!("sudo setcap '{}' {}", setcap_spec(), quote_binary(binary)) | cap-quote,cap-setcap-spec | prod | STAYS (message text) |
| `src/caps.rs:123` | pub(crate) const LOAD_BITS: [u32; 2] = [CAP_BPF_BIT, CAP_PERFMON_BIT]; | cap-bit,cap-load-bits | prod | STAYS (profile) |
| `src/caps.rs:127` | pub(crate) const TARGET_READ_BITS: [u32; 2] = [CAP_DAC_READ_SEARCH_BIT, CAP_SYS_PTRACE_BIT]; | cap-bit,cap-target-bits | prod | STAYS (profile) |
| `src/caps.rs:130` | pub(crate) const MAP_FILES_BITS: [u32; 1] = [CAP_CHECKPOINT_RESTORE_BIT]; | cap-bit,cap-map-bits | prod | STAYS (profile) |
| `src/caps.rs:134` | pub(crate) fn missing_in(effective: u64, bits: &[u32]) -> Vec<&'static KnownCap> { | cap-missing-in | prod | STAYS (profile) |
| `src/caps.rs:135` | MINIMAL_LIVE | cap-minimal | prod | STAYS (profile) |
| `src/caps.rs:143` | pub(crate) fn current_binary() -> String { | cap-current-bin | prod | STAYS (message text) |
| `src/caps.rs:152` | pub(crate) fn lacking_line(missing: &[&KnownCap], binary: &str) -> String { | cap-lacking-line | prod | STAYS (message text) |
| `src/caps.rs:153` | let needs: Vec<String> = missing.iter().map(\|cap\| needs_line(cap)).collect(); | cap-needs | prod | STAYS (message text) |
| `src/caps.rs:157` | setcap_command(binary) | cap-setcap | prod |  |
| `src/caps.rs:166` | pub(crate) fn lacking_note( | cap-lacking-note | prod | STAYS (message text + policy) |
| `src/caps.rs:174` | Some(lacking_line(missing, binary)) | cap-lacking-line | prod | STAYS (message text) |
| `src/caps.rs:182` | pub(crate) fn note_lacking(bits: &[u32]) { | cap-note-lacking | prod | STAYS (app glue) |
| `src/caps.rs:184` | static NOTED: AtomicU64 = AtomicU64::new(0); | cap-noted | prod | STAYS (app glue) |
| `src/caps.rs:185` | let Some(effective) = read_effective() else { | cap-read-eff | prod | STAYS (message text) |
| `src/caps.rs:189` | for cap in missing_in(effective, bits) { | cap-missing-in | prod | STAYS (app glue) |
| `src/caps.rs:191` | if NOTED.fetch_or(bit, Ordering::Relaxed) & bit == 0 { | cap-noted | prod | STAYS (app glue) |
| `src/caps.rs:197` | lacking_note(&newly, &current_binary(), crate::userns::in_init_user_ns()) | cap-current-bin,cap-lacking-note,userns-init,userns-path | prod | SERVED (live shared verdict through the app singleton) |
| `src/caps.rs:220` | pub(crate) fn post_setup_keep( | cap-post-keep | prod |  |
| `src/caps.rs:230` | (1u64 << CAP_BPF_BIT) \| (1u64 << CAP_PERFMON_BIT) \| (1u64 << CAP_CHECKPOINT_RESTORE_BIT); | cap-bit | prod | STAYS (profile) |
| `src/caps.rs:232` | effective & !(1u64 << CAP_SYS_ADMIN_BIT) | cap-bit | prod | STAYS (profile) |
| `src/caps.rs:248` | pub(crate) fn post_setup_shed_needed(keep: u64, sets: CapSets) -> bool { | cap-post-needed,cap-sets | prod | STAYS (profile) |
| `src/caps.rs:258` | static INVOKING_EFFECTIVE: AtomicU64 = AtomicU64::new(0); | cap-invoking-static | prod | STAYS (profile) |
| `src/caps.rs:259` | static INVOKING_SET: AtomicBool = AtomicBool::new(false); | cap-invoking-static | prod | STAYS (app state) |
| `src/caps.rs:262` | pub fn set_invoking_effective(mask: u64) { | cap-set-invoking | prod | STAYS (app state) |
| `src/caps.rs:263` | INVOKING_EFFECTIVE.store(mask, Ordering::Relaxed); | cap-invoking-static | prod | STAYS (app state) |
| `src/caps.rs:264` | INVOKING_SET.store(true, Ordering::Relaxed); | cap-invoking-static | prod | STAYS (app state) |
| `src/caps.rs:268` | pub(crate) fn invoking_effective() -> Option<u64> { | cap-invoking | prod |  |
| `src/caps.rs:269` | if INVOKING_SET.load(Ordering::Relaxed) { | cap-invoking-static | prod | STAYS (app state) |
| `src/caps.rs:270` | Some(INVOKING_EFFECTIVE.load(Ordering::Relaxed)) | cap-invoking-static | prod | STAYS (app state) |
| `src/caps.rs:281` | pub(crate) fn snapshot_test_guard() -> std::sync::MutexGuard<'static, ()> { | cap-snapshot-guard | test | TEST (stays) |
| `src/caps.rs:289` | pub(crate) fn clear_invoking_effective_for_test() { | cap-clear-invoking | test |  |
| `src/caps.rs:290` | INVOKING_SET.store(false, Ordering::Relaxed); | cap-invoking-static | test |  |
| `src/caps.rs:311` | pub(crate) fn keep_mask_for_command(command: &crate::cli::Command) -> u64 { | cap-keep-cmd | prod | STAYS (profile) |
| `src/caps.rs:313` | let live = minimal_live_mask(); | cap-minimal-mask | prod |  |
| `src/caps.rs:314` | let sys_admin = 1u64 << CAP_SYS_ADMIN_BIT; | cap-bit | prod | STAYS (profile) |
| `src/caps.rs:317` | (1u64 << CAP_CHOWN_BIT) \| (1u64 << CAP_DAC_OVERRIDE_BIT) \| (1u64 << CAP_FOWNER_BIT) | cap-bit | prod | STAYS (profile) |
| `src/caps.rs:338` | let ids = (1u64 << CAP_SETUID_BIT) \| (1u64 << CAP_SETGID_BIT) \| (1u64 << CAP_KILL_BIT); | cap-bit | prod | STAYS (app state) |
| `src/caps.rs:354` | 1u64 << CAP_DAC_READ_SEARCH_BIT | cap-bit | prod | STAYS (profile) |
| `src/caps.rs:365` | 1u64 << CAP_DAC_READ_SEARCH_BIT | cap-bit | prod | STAYS (profile) |
| `src/caps.rs:383` | fn sys_admin_fallback_bits(command: &crate::cli::Command) -> u64 { | cap-fallback-bits | prod | STAYS (profile) |
| `src/caps.rs:386` | (1u64 << CAP_BPF_BIT) \| (1u64 << CAP_PERFMON_BIT) \| (1u64 << CAP_CHECKPOINT_RESTORE_BIT); | cap-bit | prod | STAYS (profile) |
| `src/caps.rs:408` | pub(crate) fn keep_mask_for_command_in(effective: u64, command: &crate::cli::Command) -> u64 { | cap-keep-cmd-in | prod | STAYS (profile) |
| `src/caps.rs:409` | let base = keep_mask_for_command(command); | cap-keep-cmd | prod | STAYS (profile) |
| `src/caps.rs:410` | let needs = sys_admin_fallback_bits(command); | cap-fallback-bits | prod | STAYS (profile) |
| `src/caps.rs:412` | base \| (1u64 << CAP_SYS_ADMIN_BIT) | cap-bit | prod | STAYS (profile) |
| `src/caps.rs:422` | pub fn drop_unneeded_for_command(command: &crate::cli::Command) -> io::Result<u64> { | cap-drop-cmd | prod |  |
| `src/caps.rs:423` | let effective = read_effective().unwrap_or(0); | cap-read-eff | prod | STAYS (app startup wiring) |
| `src/caps.rs:424` | let keep = keep_mask_for_command_in(effective, command); | cap-keep-cmd-in | prod | STAYS (app startup wiring) |
| `src/caps.rs:425` | drop_to_keep(keep)?; | cap-drop | prod | STAYS (app startup wiring) |
| `src/caps.rs:436` | let names: Vec<&str> = MINIMAL_LIVE.iter().map(\|cap\| cap.name).collect(); | cap-minimal | test |  |
| `src/caps.rs:448` | minimal_live_mask(), | cap-minimal-mask | test |  |
| `src/caps.rs:449` | (1u64 << CAP_BPF_BIT) | cap-bit | test |  |
| `src/caps.rs:450` | \| (1u64 << CAP_CHECKPOINT_RESTORE_BIT) | cap-bit | test |  |
| `src/caps.rs:451` | \| (1u64 << CAP_DAC_READ_SEARCH_BIT) | cap-bit | test | STAYS (profile) |
| `src/caps.rs:452` | \| (1u64 << CAP_PERFMON_BIT) | cap-bit | test |  |
| `src/caps.rs:453` | \| (1u64 << CAP_SYS_PTRACE_BIT) | cap-bit | test | STAYS (profile) |
| `src/caps.rs:465` | let full = minimal_live_mask(); | cap-minimal-mask | test |  |
| `src/caps.rs:466` | assert!(missing_for_live(full).is_empty()); | cap-missing-live | test |  |
| `src/caps.rs:467` | assert!(missing_for_live(u64::MAX).is_empty()); | cap-missing-live | test |  |
| `src/caps.rs:468` | for cap in &MINIMAL_LIVE { | cap-minimal | test |  |
| `src/caps.rs:470` | missing_for_live(full) | cap-missing-live | test |  |
| `src/caps.rs:476` | let missing = missing_for_live(full & !(1u64 << cap.bit)); | cap-missing-live | test |  |
| `src/caps.rs:479` | needs_line(cap), | cap-needs | test |  |
| `src/caps.rs:485` | let all_missing = missing_for_live(0); | cap-missing-live | test |  |
| `src/caps.rs:486` | assert_eq!(all_missing.len(), MINIMAL_LIVE.len()); | cap-minimal | test |  |
| `src/caps.rs:492` | setcap_command("/usr/local/bin/p11scope"), | cap-setcap | test |  |
| `src/caps.rs:495` | assert_eq!(setcap_command("/usr/local/bin/p11scope").lines().count(), 1); | cap-setcap | test |  |
| `src/caps.rs:500` | let line = setcap_command("/tmp/evil dir/p11scope;id"); | cap-setcap | test |  |
| `src/caps.rs:513` | let full = minimal_live_mask(); | cap-minimal-mask | test |  |
| `src/caps.rs:514` | assert!(missing_in(full, &LOAD_BITS).is_empty()); | cap-load-bits,cap-missing-in | test |  |
| `src/caps.rs:515` | assert!(missing_in(u64::MAX, &LOAD_BITS).is_empty()); | cap-load-bits,cap-missing-in | test |  |
| `src/caps.rs:520` | names(missing_in(full & !(1u64 << CAP_BPF_BIT), &LOAD_BITS)), | cap-bit,cap-load-bits,cap-missing-in | test |  |
| `src/caps.rs:524` | names(missing_in(full & !(1u64 << CAP_PERFMON_BIT), &LOAD_BITS)), | cap-bit,cap-load-bits,cap-missing-in | test |  |
| `src/caps.rs:528` | assert!(missing_in(full & !(1u64 << CAP_CHECKPOINT_RESTORE_BIT), &LOAD_BITS).is_empty()); | cap-bit,cap-load-bits,cap-missing-in | test |  |
| `src/caps.rs:529` | assert!(missing_in(full & !(1u64 << CAP_BPF_BIT), &MAP_FILES_BITS).is_empty()); | cap-bit,cap-map-bits,cap-missing-in | test |  |
| `src/caps.rs:532` | names(missing_in(0, &TARGET_READ_BITS)), | cap-missing-in,cap-target-bits | test |  |
| `src/caps.rs:542` | let line = lacking_line(&missing_in(0, &LOAD_BITS), binary); | cap-lacking-line,cap-load-bits,cap-missing-in | test |  |
| `src/caps.rs:560` | let missing = missing_in(0, &TARGET_READ_BITS); | cap-missing-in,cap-target-bits | test |  |
| `src/caps.rs:562` | lacking_note(&missing, binary, Some(false)), | cap-lacking-note | test | STAYS (app startup wiring) |
| `src/caps.rs:566` | let old = lacking_line(&missing, binary); | cap-lacking-line | test |  |
| `src/caps.rs:571` | lacking_note(&missing, binary, init_user_ns), | cap-lacking-note | test |  |
| `src/caps.rs:592` | let sys_admin = 1u64 << CAP_SYS_ADMIN_BIT; | cap-bit | test |  |
| `src/caps.rs:593` | let live = minimal_live_mask(); | cap-minimal-mask | test |  |
| `src/caps.rs:594` | assert_eq!(post_setup_keep(true, true, false, live \| sys_admin), live); | cap-post-keep | test |  |
| `src/caps.rs:595` | assert_eq!(post_setup_keep(true, true, false, live), live); | cap-post-keep | test |  |
| `src/caps.rs:596` | assert_eq!(post_setup_keep(true, true, false, u64::MAX), !sys_admin); | cap-post-keep | test |  |
| `src/caps.rs:598` | post_setup_keep(false, false, false, live \| sys_admin), | cap-post-keep | test |  |
| `src/caps.rs:601` | assert_eq!(post_setup_keep(false, false, false, live), live); | cap-post-keep | test |  |
| `src/caps.rs:605` | post_setup_keep(true, false, false, live \| sys_admin), | cap-post-keep | test |  |
| `src/caps.rs:608` | assert_eq!(post_setup_keep(true, false, false, u64::MAX), u64::MAX); | cap-post-keep | test |  |
| `src/caps.rs:611` | post_setup_keep(true, true, true, live \| sys_admin), | cap-post-keep | test |  |
| `src/caps.rs:616` | post_setup_keep(true, true, true, u64::MAX), | cap-post-keep | test |  |
| `src/caps.rs:630` | let sys_admin = 1u64 << CAP_SYS_ADMIN_BIT; | cap-bit | test |  |
| `src/caps.rs:631` | let live = minimal_live_mask(); | cap-minimal-mask | test |  |
| `src/caps.rs:634` | for bit in [CAP_BPF_BIT, CAP_PERFMON_BIT, CAP_CHECKPOINT_RESTORE_BIT] { | cap-bit | test |  |
| `src/caps.rs:637` | post_setup_keep(true, true, false, without), | cap-post-keep | test |  |
| `src/caps.rs:643` | assert_eq!(post_setup_keep(true, true, false, live \| sys_admin), live); | cap-post-keep | test |  |
| `src/caps.rs:645` | sys_admin \| (1u64 << CAP_SYS_PTRACE_BIT) \| (1u64 << CAP_DAC_READ_SEARCH_BIT); | cap-bit | test |  |
| `src/caps.rs:646` | assert_eq!(post_setup_keep(true, true, false, daemonset), daemonset); | cap-post-keep | test |  |
| `src/caps.rs:649` | post_setup_keep(true, true, true, live \| sys_admin), | cap-post-keep | test |  |
| `src/caps.rs:662` | let sys_admin = 1u64 << CAP_SYS_ADMIN_BIT; | cap-bit | test |  |
| `src/caps.rs:663` | let live = minimal_live_mask(); | cap-minimal-mask | test |  |
| `src/caps.rs:664` | let sets = \|effective: u64, permitted: u64, inheritable: u64\| CapSets { | cap-sets | test |  |
| `src/caps.rs:670` | assert!(post_setup_shed_needed( | cap-post-needed | test |  |
| `src/caps.rs:675` | assert!(!post_setup_shed_needed(live, sets(live, live, 0))); | cap-post-needed | test |  |
| `src/caps.rs:676` | assert!(!post_setup_shed_needed(0, sets(0, 0, 0))); | cap-post-needed | test |  |
| `src/caps.rs:678` | sys_admin \| (1u64 << CAP_SYS_PTRACE_BIT) \| (1u64 << CAP_DAC_READ_SEARCH_BIT); | cap-bit | test |  |
| `src/caps.rs:679` | assert!(!post_setup_shed_needed( | cap-post-needed | test |  |
| `src/caps.rs:685` | assert!(post_setup_shed_needed( | cap-post-needed | test |  |
| `src/caps.rs:689` | assert!(post_setup_shed_needed(live, sets(live, live, sys_admin))); | cap-post-needed | test |  |
| `src/caps.rs:690` | assert!(post_setup_shed_needed(0, sets(0, live, 0))); | cap-post-needed | test |  |
| `src/caps.rs:692` | assert!(post_setup_shed_needed( | cap-post-needed | test |  |
| `src/caps.rs:694` | sets(live, 1u64 << CAP_BPF_BIT, 0) | cap-bit | test |  |
| `src/caps.rs:718` | let live = minimal_live_mask(); | cap-minimal-mask | test |  |
| `src/caps.rs:720` | for cap in &MINIMAL_LIVE { | cap-minimal | test |  |
| `src/caps.rs:727` | (1u64 << CAP_CHOWN_BIT) \| (1u64 << CAP_DAC_OVERRIDE_BIT) \| (1u64 << CAP_FOWNER_BIT); | cap-bit | test |  |
| `src/caps.rs:728` | let sys_admin = 1u64 << CAP_SYS_ADMIN_BIT; | cap-bit | test |  |
| `src/caps.rs:729` | let set_ids = (1u64 << CAP_SETUID_BIT) \| (1u64 << CAP_SETGID_BIT); | cap-bit | test |  |
| `src/caps.rs:730` | let kill = 1u64 << CAP_KILL_BIT; | cap-bit | test |  |
| `src/caps.rs:739` | keep_mask_for_command(&parse(&argv)), | cap-keep-cmd | test |  |
| `src/caps.rs:750` | assert_eq!(keep_mask_for_command(&parse(&argv)), run_keep, "{argv:?}"); | cap-keep-cmd | test |  |
| `src/caps.rs:759` | keep_mask_for_command(&parse(&argv)), | cap-keep-cmd | test |  |
| `src/caps.rs:777` | keep_mask_for_command(&parse(&argv)), | cap-keep-cmd | test |  |
| `src/caps.rs:807` | keep_mask_for_command(&parse(&argv)), | cap-keep-cmd | test |  |
| `src/caps.rs:842` | keep_mask_for_command(&parse(&argv)), | cap-keep-cmd | test |  |
| `src/caps.rs:851` | let mask = keep_mask_for_command(&parse(&argv)); | cap-keep-cmd | test |  |
| `src/caps.rs:854` | mask & (1u64 << CAP_BPF_BIT), | cap-bit | test |  |
| `src/caps.rs:859` | mask & (1u64 << CAP_PERFMON_BIT), | cap-bit | test |  |
| `src/caps.rs:866` | assert_eq!(keep_mask_for_command(&parse(&["doctor"])), live); | cap-keep-cmd | test |  |
| `src/caps.rs:870` | 1u64 << CAP_DAC_READ_SEARCH_BIT | cap-bit | test | STAYS (profile) |
| `src/caps.rs:875` | keep_mask_for_command(&parse(&["inventory", "diff", "a.json", "b.json"])), | cap-keep-cmd | test |  |
| `src/caps.rs:879` | keep_mask_for_command(&parse(&[ | cap-keep-cmd | test |  |
| `src/caps.rs:889` | assert_eq!(keep_mask_for_command(&parse(&["--version"])), 0); | cap-keep-cmd | test |  |
| `src/caps.rs:902` | let live = minimal_live_mask(); | cap-minimal-mask | test |  |
| `src/caps.rs:904` | (1u64 << CAP_CHOWN_BIT) \| (1u64 << CAP_DAC_OVERRIDE_BIT) \| (1u64 << CAP_FOWNER_BIT); | cap-bit | test |  |
| `src/caps.rs:905` | let sys_admin = 1u64 << CAP_SYS_ADMIN_BIT; | cap-bit | test |  |
| `src/caps.rs:918` | let mask = keep_mask_for_command(&parse(&argv)); | cap-keep-cmd | test |  |
| `src/caps.rs:921` | mask & (1u64 << CAP_BPF_BIT), | cap-bit | test |  |
| `src/caps.rs:926` | mask & (1u64 << CAP_PERFMON_BIT), | cap-bit | test |  |
| `src/caps.rs:938` | keep_mask_for_command(&parse(&[ | cap-keep-cmd | test |  |
| `src/caps.rs:955` | keep_mask_for_command(&parse(&argv)), | cap-keep-cmd | test |  |
| `src/caps.rs:967` | .find_map(\|line\| line.strip_prefix("CapEff:")) | cap-eff-line | test |  |
| `src/caps.rs:969` | assert_eq!(read_effective(), expected); | cap-read-eff | test |  |
| `src/caps.rs:979` | .find_map(\|line\| line.strip_prefix("CapEff:")) | cap-eff-line | test |  |
| `src/caps.rs:1011` | if read_effective() != Some(raw) { | cap-read-eff | test |  |
| `src/caps.rs:1013` | } else if drop_to_keep(keep).is_err() { | cap-drop | test |  |
| `src/caps.rs:1017` | } else if read_effective() != Some(keep) { | cap-read-eff | test |  |
| `src/caps.rs:1086` | observed = (at("CapEff:"), at("CapAmb:")); | cap-amb-line,cap-eff-line | test |  |
| `src/caps.rs:1107` | let parent_before = read_effective(); | cap-read-eff | test |  |
| `src/caps.rs:1108` | let observed = child_cap_sets_after((0, 0), \|\| drop_to_keep(0).map(\|()\| 0)); | cap-drop | test |  |
| `src/caps.rs:1114` | assert_eq!(read_effective(), parent_before, "the parent keeps its sets"); | cap-read-eff | test |  |
| `src/caps.rs:1123` | let parent_before = read_effective(); | cap-read-eff | test |  |
| `src/caps.rs:1125` | let keep = keep_mask_for_command(&command); | cap-keep-cmd | test |  |
| `src/caps.rs:1127` | let observed = child_cap_sets_after((expected, 0), \|\| drop_unneeded_for_command(&command)); | cap-drop-cmd | test |  |
| `src/caps.rs:1133` | assert_eq!(read_effective(), parent_before, "the parent keeps its sets"); | cap-read-eff | test |  |
| `src/caps.rs:1142` | let daemonset = (1u64 << CAP_SYS_ADMIN_BIT) | cap-bit | test |  |
| `src/caps.rs:1143` | \| (1u64 << CAP_SYS_PTRACE_BIT) | cap-bit | test |  |
| `src/caps.rs:1144` | \| (1u64 << CAP_DAC_READ_SEARCH_BIT); | cap-bit | test |  |
| `src/caps.rs:1145` | let sys_admin = 1u64 << CAP_SYS_ADMIN_BIT; | cap-bit | test |  |
| `src/caps.rs:1146` | let live = minimal_live_mask(); | cap-minimal-mask | test |  |
| `src/caps.rs:1151` | keep_mask_for_command_in(daemonset, &doctor) & sys_admin, | cap-keep-cmd-in | test |  |
| `src/caps.rs:1156` | keep_mask_for_command_in(live, &doctor) & sys_admin, | cap-keep-cmd-in | test |  |
| `src/caps.rs:1168` | keep_mask_for_command_in(daemonset, &command) & sys_admin, | cap-keep-cmd-in | test |  |
| `src/caps.rs:1173` | keep_mask_for_command_in(live, &command) & sys_admin, | cap-keep-cmd-in | test |  |
| `src/caps.rs:1189` | keep_mask_for_command_in(daemonset, &command) & sys_admin, | cap-keep-cmd-in | test |  |
| `src/caps.rs:1194` | keep_mask_for_command_in(live, &command) & sys_admin, | cap-keep-cmd-in | test |  |
| `src/caps.rs:1204` | let no_bpf = live & !(1u64 << CAP_BPF_BIT); | cap-bit | test |  |
| `src/caps.rs:1213` | keep_mask_for_command_in(no_bpf, &command) & sys_admin, | cap-keep-cmd-in | test |  |
| `src/caps.rs:1226` | keep_mask_for_command_in(daemonset, &command) & sys_admin, | cap-keep-cmd-in | test |  |
| `src/caps.rs:1235` | post_setup_keep(true, true, false, daemonset), | cap-post-keep | test |  |
| `src/caps.rs:1240` | post_setup_keep(true, true, false, live \| sys_admin), | cap-post-keep | test |  |
| `src/caps.rs:1245` | post_setup_keep(true, true, true, live \| sys_admin), | cap-post-keep | test |  |
| `src/caps.rs:1252` | read_sets_via_capget().map(\|sets\| sets.effective).ok(), | cap-read-capget | test |  |
| `src/caps.rs:1253` | read_effective(), | cap-read-eff | test |  |
| `src/caps.rs:1264` | let _guard = snapshot_test_guard(); | cap-snapshot-guard | test |  |
| `src/caps.rs:1265` | clear_invoking_effective_for_test(); | cap-clear-invoking | test |  |
| `src/caps.rs:1266` | assert_eq!(invoking_effective(), None); | cap-invoking | test |  |
| `src/caps.rs:1267` | set_invoking_effective(0x1234); | cap-set-invoking | test |  |
| `src/caps.rs:1268` | assert_eq!(invoking_effective(), Some(0x1234)); | cap-invoking | test |  |
| `src/caps.rs:1269` | clear_invoking_effective_for_test(); | cap-clear-invoking | test |  |
| `src/caps.rs:1270` | assert_eq!(invoking_effective(), None); | cap-invoking | test |  |
| `src/discovery/caller_registry/cold_admission.rs:32` | pub(crate) fn cold_member_owner() -> ReservationOwner { | fd-reservation | prod | SERVED (type re-point) |
| `src/discovery/caller_registry/cold_admission.rs:33` | ReservationOwner::new(SegmentPolicy { | fd-new,fd-reservation,fd-segment-policy | prod | SHAPE (build `LeasePolicy` from the policy fields; census derivation + `IMMEDIATE_FDS` stay app-side per S6) |
| `src/discovery/confirm_shards.rs:97` | resources: &IoResources, | fd-io-resources | prod | STAYS (confirmation policy) |
| `src/discovery/confirm_shards.rs:228` | resources: &IoResources, | fd-io-resources | prod | STAYS (confirmation policy) |
| `src/discovery/confirm_shards.rs:257` | resources: &IoResources, | fd-io-resources | prod | STAYS (confirmation policy) |
| `src/discovery/confirm_shards.rs:493` | _lease: FdLease, | fd-lease | prod | STAYS (confirmation policy) |
| `src/discovery/confirm_shards.rs:513` | pin: ReservedPin<Io::Pin>, | fd-reserved-pin | prod | STAYS (holder stays; the inner lease re-points per the `FdLease` rows) |
| `src/discovery/confirm_shards.rs:569` | resources: &IoResources, | fd-io-resources | prod | STAYS (confirmation policy) |
| `src/discovery/confirm_shards.rs:590` | let transient = resources.transient().map_err(\|error\| { | fd-transient-call | prod | STAYS (confirmation policy) |
| `src/discovery/confirm_shards.rs:593` | let lease = resources.pin().map_err(\|error\| { | fd-pin-call | prod | STAYS (confirmation policy) |
| `src/discovery/confirm_shards.rs:598` | .map(\|pin\| ReservedPin { | fd-reserved-pin | prod | STAYS (holder stays; the inner lease re-points per the `FdLease` rows) |
| `src/discovery/confirm_shards.rs:668` | resources: &IoResources, | fd-io-resources | prod | STAYS (confirmation policy) |
| `src/discovery/confirm_shards.rs:713` | match resources.transient() { | fd-transient-call | prod | STAYS (confirmation policy) |
| `src/discovery/confirm_shards.rs:773` | policy: SegmentPolicy, | fd-segment-policy | prod | STAYS (confirmation policy) |
| `src/discovery/confirm_shards.rs:774` | resources: &IoResources, | fd-io-resources | prod | STAYS (confirmation policy) |
| `src/discovery/confirm_shards.rs:998` | resources: &IoResources, | fd-io-resources | prod | STAYS (confirmation policy) |
| `src/discovery/confirm_shards.rs:1122` | resources: &IoResources, | fd-io-resources | prod | STAYS (confirmation policy) |
| `src/discovery/confirm_shards.rs:1346` | policy: SegmentPolicy, | fd-segment-policy | prod | STAYS (confirmation policy) |
| `src/discovery/confirm_shards.rs:1347` | owner: &ReservationOwner, | fd-reservation | prod | STAYS (confirmation policy) |
| `src/discovery/confirm_shards.rs:1389` | policy: SegmentPolicy, | fd-segment-policy | prod | STAYS (confirmation policy) |
| `src/discovery/confirm_shards.rs:1390` | owner: &ReservationOwner, | fd-reservation | prod | STAYS (confirmation policy) |
| `src/discovery/confirm_shards.rs:1437` | policy: SegmentPolicy, | fd-segment-policy | prod | STAYS (confirmation policy) |
| `src/discovery/confirm_shards.rs:1438` | owner: &ReservationOwner, | fd-reservation | prod | STAYS (confirmation policy) |
| `src/discovery/confirm_shards.rs:1485` | policy: SegmentPolicy, | fd-segment-policy | prod | STAYS (confirmation policy) |
| `src/discovery/confirm_shards.rs:1486` | owner: &ReservationOwner, | fd-reservation | prod | STAYS (confirmation policy) |
| `src/discovery/confirm_shards.rs:1546` | policy: SegmentPolicy, | fd-segment-policy | prod | STAYS (confirmation policy) |
| `src/discovery/confirm_shards.rs:1547` | owner: &ReservationOwner, | fd-reservation | prod | STAYS (confirmation policy) |
| `src/discovery/confirm_shards.rs:1581` | policy: SegmentPolicy, | fd-segment-policy | prod | STAYS (confirmation policy) |
| `src/discovery/confirm_shards.rs:1582` | owner: &ReservationOwner, | fd-reservation | prod | STAYS (confirmation policy) |
| `src/discovery/confirm_shards.rs:1605` | let batch = owner.batch(); | fd-batch-call | prod | STAYS (confirmation policy) |
| `src/discovery/confirm_shards.rs:1606` | let immediate = owner.immediate(); | fd-immediate-call | prod | STAYS (confirmation policy) |
| `src/discovery/confirm_shards.rs:1614` | FD_RESOURCE_REASON | fd-resource-reason | prod | STAYS (confirmation policy) |
| `src/discovery/confirm_shards.rs:1933` | resources: &IoResources, | fd-io-resources | prod | STAYS (confirmation policy) |
| `src/discovery/confirm_shards.rs:2107` | let policy = SegmentPolicy::snapshot( | fd-segment-policy | test |  |
| `src/discovery/confirm_shards.rs:2111` | let owner = ReservationOwner::new(policy); | fd-new,fd-reservation | test |  |
| `src/discovery/confirm_shards.rs:2367` | _resources: &crate::discovery::sweep_attribution::IoResources, | fd-io-resources | test |  |
| `src/discovery/confirm_shards.rs:2413` | let policy = SegmentPolicy::from_headroom(16, 1, sweep.len()); | fd-from-headroom,fd-segment-policy | test | TEST (test hooks) |
| `src/discovery/confirm_shards.rs:2414` | let owner = ReservationOwner::new(policy); | fd-new,fd-reservation | test |  |
| `src/discovery/confirm_shards.rs:2490` | let policy = SegmentPolicy::from_headroom(5, 1, sweep.len()); | fd-from-headroom,fd-segment-policy | test | TEST (test hooks) |
| `src/discovery/confirm_shards.rs:2492` | let owner = ReservationOwner::new(policy); | fd-new,fd-reservation | test |  |
| `src/discovery/confirm_shards_tests.rs:270` | let policy = SegmentPolicy::from_headroom(64, 4, sweep.len()); | fd-from-headroom,fd-segment-policy | test |  |
| `src/discovery/confirm_shards_tests.rs:271` | let owner = ReservationOwner::new(policy); | fd-new,fd-reservation | test |  |
| `src/discovery/confirm_shards_tests.rs:467` | SegmentPolicy::from_headroom(12, 2, 60), | fd-from-headroom,fd-segment-policy | test |  |
| `src/discovery/confirm_shards_tests.rs:468` | SegmentPolicy::from_headroom(4, 1, 60), | fd-from-headroom,fd-segment-policy | test |  |
| `src/discovery/confirm_shards_tests.rs:474` | fn collection_stop_counts_the_tail(policy: SegmentPolicy) { | fd-segment-policy | test |  |
| `src/discovery/confirm_shards_tests.rs:522` | let owner = ReservationOwner::new(policy); | fd-new,fd-reservation | test |  |
| `src/discovery/confirm_shards_tests.rs:762` | let policy = SegmentPolicy::from_headroom(2, 1, sweep.len()); | fd-from-headroom,fd-segment-policy | test |  |
| `src/discovery/confirm_shards_tests.rs:764` | let owner = ReservationOwner::new(policy); | fd-new,fd-reservation | test |  |
| `src/discovery/confirm_shards_tests.rs:794` | *loss == AttributionLoss::ConfirmUnreadable && reason == FD_RESOURCE_REASON | fd-resource-reason | test |  |
| `src/discovery/confirm_shards_tests.rs:1559` | policy: SegmentPolicy, | fd-segment-policy | test |  |
| `src/discovery/confirm_shards_tests.rs:1569` | ReservationOwner, | fd-reservation | test |  |
| `src/discovery/confirm_shards_tests.rs:1587` | let owner = ReservationOwner::new(policy); | fd-new,fd-reservation | test |  |
| `src/discovery/confirm_shards_tests.rs:1619` | let policy = SegmentPolicy::from_headroom(headroom, 4, world.len()); | fd-from-headroom,fd-segment-policy | test |  |
| `src/discovery/confirm_shards_tests.rs:1660` | let policy = SegmentPolicy::from_headroom(20, 4, world.len()); | fd-from-headroom,fd-segment-policy | test |  |
| `src/discovery/confirm_shards_tests.rs:1707` | let policy = SegmentPolicy::from_headroom(0, 4, world.len()); | fd-from-headroom,fd-segment-policy | test |  |
| `src/discovery/confirm_shards_tests.rs:1708` | let owner = ReservationOwner::new(policy); | fd-new,fd-reservation | test |  |
| `src/discovery/confirm_shards_tests.rs:1750` | let mut policy = SegmentPolicy::from_headroom(64, 4, world.len()); | fd-from-headroom,fd-segment-policy | test |  |
| `src/discovery/confirm_shards_tests.rs:1801` | let policy = SegmentPolicy::from_headroom(7, 4, world.len()); // fixed prefix of two PIDs | fd-from-headroom,fd-segment-policy | test |  |
| `src/discovery/confirm_shards_tests.rs:1851` | let mut policy = SegmentPolicy::from_headroom(64, 4, world.len()); | fd-from-headroom,fd-segment-policy | test |  |
| `src/discovery/confirm_shards_tests.rs:1889` | let policy = SegmentPolicy::from_headroom(headroom, 4, world.len()); | fd-from-headroom,fd-segment-policy | test |  |
| `src/discovery/confirm_shards_tests.rs:1915` | let policy = SegmentPolicy::from_headroom(9, 4, world.len()); // W=P=2 | fd-from-headroom,fd-segment-policy | test |  |
| `src/discovery/confirm_shards_tests.rs:2081` | let policy = SegmentPolicy::from_headroom(14, 2, world.len()); | fd-from-headroom,fd-segment-policy | test |  |
| `src/discovery/confirm_shards_tests.rs:2100` | let owner = ReservationOwner::new(policy); | fd-new,fd-reservation | test |  |
| `src/discovery/confirm_shards_tests.rs:2165` | let policy = SegmentPolicy::from_headroom(3, 4, world.len()); | fd-from-headroom,fd-segment-policy | test |  |
| `src/discovery/confirm_shards_tests.rs:2175` | let owner = ReservationOwner::new(policy); | fd-new,fd-reservation | test |  |
| `src/discovery/confirm_shards_tests.rs:2212` | let owner = ReservationOwner::new(policy); | fd-new,fd-reservation | test |  |
| `src/discovery/confirm_shards_tests.rs:2242` | let policy = SegmentPolicy::from_headroom(6, 4, world.len()); | fd-from-headroom,fd-segment-policy | test |  |
| `src/discovery/confirm_shards_tests.rs:2272` | let policy = SegmentPolicy::from_headroom(19, 4, world.len()); | fd-from-headroom,fd-segment-policy | test |  |
| `src/discovery/confirm_shards_tests.rs:2274` | let owner = ReservationOwner::new(policy); | fd-new,fd-reservation | test |  |
| `src/discovery/confirm_shards_tests.rs:2337` | let policy = SegmentPolicy::from_headroom(12, 3, world.len()); | fd-from-headroom,fd-segment-policy | test |  |
| `src/discovery/confirm_shards_tests.rs:2338` | let owner = ReservationOwner::new(policy); | fd-new,fd-reservation | test |  |
| `src/discovery/confirm_shards_tests.rs:2530` | let policy = SegmentPolicy::from_headroom(64, 4, sweep.len()); | fd-from-headroom,fd-segment-policy | test |  |
| `src/discovery/confirm_shards_tests.rs:2531` | let owner = ReservationOwner::new(policy); | fd-new,fd-reservation | test |  |
| `src/discovery/d4_ext4_cells.rs:687` | let owner = ReservationOwner::for_examined(SegmentPolicy::from_headroom(10, 0, 0), 0); | fd-for-examined,fd-from-headroom,fd-reservation,fd-segment-policy | test |  |
| `src/discovery/d4_ext4_cells.rs:690` | .reconcile(SegmentPolicy::from_headroom(6, 1, 1)) | fd-from-headroom,fd-segment-policy | test |  |
| `src/discovery/d4_ext4_cells.rs:787` | let owner = ReservationOwner::for_examined(SegmentPolicy::from_headroom(10, 0, 0), 0); | fd-for-examined,fd-from-headroom,fd-reservation,fd-segment-policy | test |  |
| `src/discovery/d4_ext4_cells.rs:790` | .reconcile(SegmentPolicy::from_headroom(6, 1, 1)) | fd-from-headroom,fd-segment-policy | test |  |
| `src/discovery/d4_ext4_cells.rs:880` | let owner = ReservationOwner::for_examined(SegmentPolicy::from_headroom(10, 0, 0), 0); | fd-for-examined,fd-from-headroom,fd-reservation,fd-segment-policy | test |  |
| `src/discovery/d4_ext4_cells.rs:883` | .reconcile(SegmentPolicy::from_headroom(6, 1, 1)) | fd-from-headroom,fd-segment-policy | test |  |
| `src/discovery/d4_overlay_cells.rs:1023` | let owner = ReservationOwner::for_examined(SegmentPolicy::from_headroom(10, 0, 0), 0); | fd-for-examined,fd-from-headroom,fd-reservation,fd-segment-policy | test |  |
| `src/discovery/d4_overlay_cells.rs:1026` | .reconcile(SegmentPolicy::from_headroom(6, 1, 1)) | fd-from-headroom,fd-segment-policy | test |  |
| `src/discovery/d4_overlay_cells.rs:1108` | let owner = ReservationOwner::for_examined(SegmentPolicy::from_headroom(10, 0, 0), 0); | fd-for-examined,fd-from-headroom,fd-reservation,fd-segment-policy | test |  |
| `src/discovery/d4_overlay_cells.rs:1111` | .reconcile(SegmentPolicy::from_headroom(6, 1, 1)) | fd-from-headroom,fd-segment-policy | test |  |
| `src/discovery/d4_overlay_cells.rs:1195` | let owner = ReservationOwner::for_examined(SegmentPolicy::from_headroom(10, 0, 0), 0); | fd-for-examined,fd-from-headroom,fd-reservation,fd-segment-policy | test |  |
| `src/discovery/d4_overlay_cells.rs:1198` | .reconcile(SegmentPolicy::from_headroom(6, 1, 1)) | fd-from-headroom,fd-segment-policy | test |  |
| `src/discovery/d4_overlay_cells.rs:3827` | let owner = ReservationOwner::for_examined(SegmentPolicy::from_headroom(10, 0, 0), 0); | fd-for-examined,fd-from-headroom,fd-reservation,fd-segment-policy | test |  |
| `src/discovery/d4_overlay_cells.rs:3830` | .reconcile(SegmentPolicy::from_headroom(6, 1, 1)) | fd-from-headroom,fd-segment-policy | test |  |
| `src/discovery/d4_overlay_cells.rs:3879` | let policy = SegmentPolicy::from_headroom(16, 1, 1); | fd-from-headroom,fd-segment-policy | test |  |
| `src/discovery/d4_overlay_cells.rs:4098` | let owner = ReservationOwner::for_examined(SegmentPolicy::from_headroom(10, 0, 0), 0); | fd-for-examined,fd-from-headroom,fd-reservation,fd-segment-policy | test |  |
| `src/discovery/d4_overlay_cells.rs:4102` | .reconcile(SegmentPolicy::from_headroom(6, 1, 1)) | fd-from-headroom,fd-segment-policy | test |  |
| `src/discovery/d4_overlay_cells.rs:4118` | let policy = SegmentPolicy::from_headroom(16, 1, 1); | fd-from-headroom,fd-segment-policy | test |  |
| `src/discovery/d4_overlay_cells.rs:4353` | let owner = ReservationOwner::for_examined(SegmentPolicy::from_headroom(10, 0, 0), 0); | fd-for-examined,fd-from-headroom,fd-reservation,fd-segment-policy | test |  |
| `src/discovery/d4_overlay_cells.rs:4357` | .reconcile(SegmentPolicy::from_headroom(6, 1, 1)) | fd-from-headroom,fd-segment-policy | test |  |
| `src/discovery/d4_overlay_cells.rs:4373` | let policy = SegmentPolicy::from_headroom(16, 1, 1); | fd-from-headroom,fd-segment-policy | test |  |
| `src/discovery/d4_population_cells.rs:222` | let owner = ReservationOwner::for_examined(SegmentPolicy::from_headroom(10, 0, 0), 1); | fd-for-examined,fd-from-headroom,fd-reservation,fd-segment-policy | test |  |
| `src/discovery/d4_population_cells.rs:251` | .reconcile(SegmentPolicy::from_headroom(6, 1, 1)) | fd-from-headroom,fd-segment-policy | test |  |
| `src/discovery/d4_population_cells.rs:368` | let owner = ReservationOwner::for_examined(SegmentPolicy::from_headroom(10, 0, 0), 0); | fd-for-examined,fd-from-headroom,fd-reservation,fd-segment-policy | test |  |
| `src/discovery/d4_population_cells.rs:371` | .reconcile(SegmentPolicy::from_headroom(6, 1, 1)) | fd-from-headroom,fd-segment-policy | test |  |
| `src/discovery/d4_zombie_cells.rs:1008` | let policy = SegmentPolicy::from_headroom(6, 1, 1); | fd-from-headroom,fd-segment-policy | test |  |
| `src/discovery/d4_zombie_cells.rs:1009` | let owner = ReservationOwner::new(policy); | fd-new,fd-reservation | test |  |
| `src/discovery/d4_zombie_cells.rs:1229` | let owner = ReservationOwner::for_examined(SegmentPolicy::from_headroom(10, 0, 0), 0); | fd-for-examined,fd-from-headroom,fd-reservation,fd-segment-policy | test |  |
| `src/discovery/d4_zombie_cells.rs:1232` | .reconcile(SegmentPolicy::from_headroom(6, 1, 1)) | fd-from-headroom,fd-segment-policy | test |  |
| `src/discovery/d4_zombie_cells.rs:1480` | member_owner: ReservationOwner, | fd-reservation | test |  |
| `src/discovery/d4_zombie_cells.rs:1482` | minter: Option<ReservedPin<std::sync::Arc<crate::process::PidPin>>>, | fd-reserved-pin | test |  |
| `src/discovery/d4_zombie_cells.rs:1499` | member_owner: ReservationOwner::new(SegmentPolicy::from_headroom(64, 1, 2)), | fd-from-headroom,fd-new,fd-reservation,fd-segment-policy | test |  |
| `src/discovery/d4_zombie_cells.rs:1603` | self.minter = Some(ReservedPin { | fd-reserved-pin | test |  |
| `src/discovery/d4_zombie_cells.rs:1744` | _resources: &IoResources, | fd-io-resources | test |  |
| `src/discovery/d4_zombie_cells.rs:1765` | let policy = SegmentPolicy::from_headroom(16, 1, 1); | fd-from-headroom,fd-segment-policy | test |  |
| `src/discovery/d4_zombie_cells.rs:1766` | let owner = ReservationOwner::new(policy); | fd-new,fd-reservation | test |  |
| `src/discovery/engine/initial.rs:66` | handle_table: HandleTable::new(crate::fd_budget::MAX_CONCURRENT_LIBRARY_HANDLES), | fd-max-handles,fd-path | prod | STAYS (reserve constant) |
| `src/discovery/engine/initial_plan.rs:87` | if let Some(block) = crate::process_access::detect(&pids) { | label-path | prod | SERVED (through the staying diagnosis) |
| `src/discovery/engine/initial_plan.rs:88` | crate::process_access::warn_once(&block); | label-path | prod | SERVED (through the staying diagnosis) |
| `src/discovery/engine/initial_plan.rs:90` | subject: crate::process_access::CHECK_NAME.into(), | label-check-name,label-path | prod | SERVED (through the staying diagnosis) |
| `src/discovery/engine/initial_plan.rs:91` | reason: crate::process_access::gap_reason(&block, None), | label-path | prod | SERVED (through the staying diagnosis) |
| `src/discovery/engine/initial_plan.rs:200` | let mut reserve_tick = crate::fd_budget::FdReserveTick::sample(); | fd-path,fd-reserve-tick-var,fd-tick | prod | SERVED (path swap) |
| `src/discovery/engine/initial_plan.rs:201` | if reserve_tick.is_none() && crate::fd_budget::note_unreadable_reported() { | fd-noted,fd-path,fd-reserve-tick-var | prod | SERVED (path swap; gap text stays) |
| `src/discovery/engine/initial_plan.rs:203` | subject: crate::fd_budget::UNREADABLE_SUBJECT.into(), | fd-path,fd-unreadable-subject | prod | STAYS (message text) |
| `src/discovery/engine/initial_plan.rs:204` | reason: crate::fd_budget::UNREADABLE_REASON.into(), | fd-path,fd-unreadable-reason | prod | STAYS (message text) |
| `src/discovery/engine/initial_plan.rs:232` | if crate::fd_budget::reserve_defers(reserve_tick.as_ref()) { | fd-defers,fd-path,fd-reserve-tick-var | prod | SHAPE (pass `FD_RESERVE`, S2) |
| `src/discovery/engine/initial_plan.rs:253` | if crate::fd_budget::library_handle_budget_exhausted( | fd-handle-exhausted,fd-path | prod | SERVED (path swap) |
| `src/discovery/engine/initial_plan.rs:263` | subject: crate::fd_budget::LIBRARY_HANDLE_BUDGET_SUBJECT.into(), | fd-budget-subject,fd-path | prod | STAYS (message text) |
| `src/discovery/engine/initial_plan.rs:264` | reason: crate::fd_budget::LIBRARY_HANDLE_BUDGET_REASON_INITIAL.into(), | fd-budget-reason,fd-path | prod | STAYS (message text) |
| `src/discovery/engine/initial_plan.rs:341` | if let Some(tick) = reserve_tick.as_mut() { | fd-reserve-tick-var | prod | SERVED (path swap) |
| `src/discovery/engine/initial_plan.rs:342` | tick.note_opened(); | fd-tick-note | prod | SERVED (path swap) |
| `src/discovery/engine/initial_plan.rs:387` | reserve_tick.as_mut(), | fd-reserve-tick-var | prod | SERVED (path swap) |
| `src/discovery/engine/initial_plan.rs:461` | crate::fd_budget::LIBRARY_HANDLE_BUDGET_REASON_INITIAL.into() | fd-budget-reason,fd-path | prod | STAYS (message text) |
| `src/discovery/engine/initial_plan.rs:476` | crate::fd_budget::LIBRARY_HANDLE_BUDGET_REASON_INITIAL.into() | fd-budget-reason,fd-path | prod | STAYS (message text) |
| `src/discovery/engine/initial_plan.rs:524` | if let Some(tick) = reserve_tick.as_mut() { | fd-reserve-tick-var | prod | SERVED (path swap) |
| `src/discovery/engine/initial_plan.rs:525` | tick.note_opened_n(discovered.handle_table.stats().admits - admits_before); | fd-tick-note-n | prod | SERVED (path swap) |
| `src/discovery/engine/initial_plan.rs:1615` | mut reserve: Option<&mut crate::fd_budget::FdReserveTick>, | fd-path,fd-tick | prod | SERVED (type re-point) |
| `src/discovery/engine/initial_plan.rs:1849` | tick.note_mount_table_park(mount_parked_before, view.has_parked_mount_table()); | fd-tick-park | prod | SERVED (path swap) |
| `src/discovery/engine/learn.rs:1760` | .any(\|skip\| skip.reason == crate::fd_budget::LIBRARY_HANDLE_BUDGET_REASON_LEARNED); | fd-budget-reason,fd-path | prod | STAYS (message text) |
| `src/discovery/engine/scan_orch.rs:85` | reserve: Option<&mut crate::fd_budget::FdReserveTick>, | fd-path,fd-tick | prod | SERVED (type re-point) |
| `src/discovery/engine/scan_orch.rs:1652` | reserve: Option<&mut crate::fd_budget::FdReserveTick>, | fd-path,fd-tick | prod | SERVED (type re-point) |
| `src/discovery/engine/telemetry.rs:833` | subject: crate::fd_budget::LIBRARY_HANDLE_BUDGET_SUBJECT.into(), | fd-budget-subject,fd-path | prod | STAYS (message text) |
| `src/discovery/engine/telemetry.rs:834` | reason: crate::fd_budget::LIBRARY_HANDLE_BUDGET_REASON_LIVE.into(), | fd-budget-reason,fd-path | prod | STAYS (message text) |
| `src/discovery/engine/views.rs:2315` | let mut reserve_tick = crate::fd_budget::FdReserveTick::sample(); | fd-path,fd-reserve-tick-var,fd-tick | prod | SERVED (path swap) |
| `src/discovery/engine/views.rs:2316` | if reserve_tick.is_none() && crate::fd_budget::note_unreadable_reported() { | fd-noted,fd-path,fd-reserve-tick-var | prod | SERVED (path swap; gap text stays) |
| `src/discovery/engine/views.rs:2318` | subject: crate::fd_budget::UNREADABLE_SUBJECT.into(), | fd-path,fd-unreadable-subject | prod | STAYS (message text) |
| `src/discovery/engine/views.rs:2319` | reason: crate::fd_budget::UNREADABLE_REASON.into(), | fd-path,fd-unreadable-reason | prod | STAYS (message text) |
| `src/discovery/engine/views.rs:2379` | if crate::fd_budget::reserve_defers(reserve_tick.as_ref()) { | fd-defers,fd-path,fd-reserve-tick-var | prod | SHAPE (pass `FD_RESERVE`, S2) |
| `src/discovery/engine/views.rs:2398` | if crate::fd_budget::library_handle_budget_exhausted( | fd-handle-exhausted,fd-path | prod | SERVED (path swap) |
| `src/discovery/engine/views.rs:2410` | subject: crate::fd_budget::LIBRARY_HANDLE_BUDGET_SUBJECT.into(), | fd-budget-subject,fd-path | prod | STAYS (message text) |
| `src/discovery/engine/views.rs:2411` | reason: crate::fd_budget::LIBRARY_HANDLE_BUDGET_REASON_LIVE.into(), | fd-budget-reason,fd-path | prod | STAYS (message text) |
| `src/discovery/engine/views.rs:2542` | if let Some(tick) = reserve_tick.as_mut() { | fd-reserve-tick-var | prod | SERVED (path swap) |
| `src/discovery/engine/views.rs:2543` | tick.note_opened(); | fd-tick-note | prod | SERVED (path swap) |
| `src/discovery/engine/views.rs:2570` | reserve_tick.as_mut(), | fd-reserve-tick-var | prod | SERVED (path swap) |
| `src/discovery/engine/views.rs:2629` | crate::fd_budget::LIBRARY_HANDLE_BUDGET_REASON_LIVE.into() | fd-budget-reason,fd-path | prod | STAYS (message text) |
| `src/discovery/engine/views.rs:2644` | crate::fd_budget::LIBRARY_HANDLE_BUDGET_REASON_LIVE.into() | fd-budget-reason,fd-path | prod | STAYS (message text) |
| `src/discovery/engine/views.rs:2663` | if let Some(tick) = reserve_tick.as_mut() { | fd-reserve-tick-var | prod | SERVED (path swap) |
| `src/discovery/engine/views.rs:2664` | tick.note_opened_n(self.handle_table.stats().admits - admits_before); | fd-tick-note-n | prod | SERVED (path swap) |
| `src/discovery/engine_tests.rs:50620` | current.rlim_max >= SOFT, | rlimit-max | test |  |
| `src/discovery/engine_tests.rs:50629` | let target_open = SOFT - crate::fd_budget::FD_RESERVE - 1; | fd-path,fd-reserve-const | test |  |
| `src/discovery/engine_tests.rs:50632` | let open = crate::fd_budget::open_fd_count_in(std::path::Path::new("/proc/self/fd")) | fd-count,fd-path,fd-self-fd | test |  |
| `src/discovery/engine_tests.rs:50804` | current.rlim_max >= SOFT, | rlimit-max | test |  |
| `src/discovery/engine_tests.rs:50810` | let target_open = SOFT - crate::fd_budget::FD_RESERVE + 1; | fd-path,fd-reserve-const | test |  |
| `src/discovery/engine_tests.rs:50813` | let open = crate::fd_budget::open_fd_count_in(std::path::Path::new("/proc/self/fd")) | fd-count,fd-path,fd-self-fd | test |  |
| `src/discovery/engine_tests.rs:53714` | assert!(!format!("{lost:?}").contains("/proc/self/fd")); | fd-self-fd | test |  |
| `src/discovery/engine_tests.rs:65425` | let mut tick = crate::fd_budget::FdReserveTick::sample().expect("a readable snapshot"); | fd-path,fd-tick | test |  |
| `src/discovery/engine_tests.rs:65449` | tick.opened_for_test(), | fd-opened-test | test |  |
| `src/discovery/engine_tests.rs:65497` | let mut tick = crate::fd_budget::FdReserveTick::sample().expect("a readable snapshot"); | fd-path,fd-tick | test |  |
| `src/discovery/engine_tests.rs:65516` | tick.opened_for_test(), | fd-opened-test | test |  |
| `src/discovery/engine_tests.rs:65958` | current.rlim_max >= SOFT, | rlimit-max | test |  |
| `src/discovery/engine_tests.rs:65968` | let target_open = SOFT - crate::fd_budget::FD_RESERVE - 1; | fd-path,fd-reserve-const | test |  |
| `src/discovery/engine_tests.rs:65971` | let open = crate::fd_budget::open_fd_count_in(std::path::Path::new("/proc/self/fd")) | fd-count,fd-path,fd-self-fd | test |  |
| `src/discovery/engine_tests.rs:66027` | "no EMFILE: the stop came first: {skipped:?}" | fd-emfile | test |  |
| `src/discovery/engine_tests.rs:89229` | crate::test_support::isolation::FdLimitGuard::current().rlim_cur >= 32768, | rlimit-cur | test |  |
| `src/discovery/engine_tests.rs:104221` | .filter(\|skip\| skip.reason == crate::fd_budget::LIBRARY_HANDLE_BUDGET_REASON_LIVE) | fd-budget-reason,fd-path | test |  |
| `src/discovery/engine_tests.rs:104239` | .filter(\|skip\| skip.reason == crate::fd_budget::LIBRARY_HANDLE_BUDGET_REASON_LIVE) | fd-budget-reason,fd-path | test |  |
| `src/discovery/engine_tests.rs:104289` | .any(\|skip\| { skip.reason == crate::fd_budget::LIBRARY_HANDLE_BUDGET_REASON_LEARNED }), | fd-budget-reason,fd-path | test |  |
| `src/discovery/engine_tests.rs:104320` | skip.subject == crate::fd_budget::LIBRARY_HANDLE_BUDGET_SUBJECT | fd-budget-subject,fd-path | test |  |
| `src/discovery/engine_tests.rs:104321` | && skip.reason == crate::fd_budget::LIBRARY_HANDLE_BUDGET_REASON_LIVE | fd-budget-reason,fd-path | test |  |
| `src/discovery/engine_tests.rs:104524` | crate::fd_budget::LIBRARY_HANDLE_BUDGET_REASON_LEARNED, | fd-budget-reason,fd-path | test |  |
| `src/discovery/engine_tests.rs:104591` | crate::fd_budget::LIBRARY_HANDLE_BUDGET_REASON_LEARNED, | fd-budget-reason,fd-path | test |  |
| `src/discovery/engine_tests.rs:104745` | .any(\|skip\| { skip.reason == crate::fd_budget::LIBRARY_HANDLE_BUDGET_REASON_LEARNED }), | fd-budget-reason,fd-path | test |  |
| `src/discovery/handle_table.rs:292` | if crate::fd_budget::library_handle_budget_exhausted(self.len(), limit) { | fd-handle-exhausted,fd-path | prod | SERVED (path swap) |
| `src/discovery/handle_table.rs:294` | if crate::fd_budget::library_handle_budget_exhausted(self.len(), limit) { | fd-handle-exhausted,fd-path | prod | SERVED (path swap) |
| `src/discovery/handle_table.rs:452` | && crate::fd_budget::library_handle_budget_defers_next_new( | fd-handle-defers,fd-path | prod | SERVED (path swap) |
| `src/discovery/handle_table.rs:486` | if !crate::fd_budget::library_handle_budget_exhausted(self.len(), self.scan_cap()) { | fd-handle-exhausted,fd-path | prod | SERVED (path swap) |
| `src/discovery/handle_table.rs:490` | if !crate::fd_budget::library_handle_budget_exhausted(self.len(), self.scan_cap()) { | fd-handle-exhausted,fd-path | prod | SERVED (path swap) |
| `src/discovery/identity.rs:1035` | reserve: Option<&crate::fd_budget::FdReserveTick>, | fd-path,fd-tick | test |  |
| `src/discovery/identity.rs:20528` | current.rlim_max >= 64, | rlimit-max | test |  |
| `src/discovery/identity.rs:20590` | let tick = crate::fd_budget::FdReserveTick::sample().expect("a readable snapshot"); | fd-path,fd-tick | test |  |
| `src/discovery/identity.rs:20629` | current.rlim_max >= SOFT, | rlimit-max | test |  |
| `src/discovery/identity.rs:20636` | let target_open = SOFT - crate::fd_budget::FD_RESERVE - HEADROOM as u64; | fd-path,fd-reserve-const | test |  |
| `src/discovery/identity.rs:20639` | let open = crate::fd_budget::open_fd_count_in(std::path::Path::new("/proc/self/fd")) | fd-count,fd-path,fd-self-fd | test |  |
| `src/discovery/identity.rs:20652` | let tick = crate::fd_budget::FdReserveTick::sample().expect("a readable snapshot"); | fd-path,fd-tick | test |  |
| `src/discovery/identity.rs:20654` | !crate::fd_budget::reserve_defers(Some(&tick)), | fd-defers,fd-path | test |  |
| `src/discovery/identity.rs:20689` | "no EMFILE: the stop came first: {skipped:?}" | fd-emfile | test |  |
| `src/discovery/identity.rs:20711` | let tick = crate::fd_budget::FdReserveTick::sample().expect("a readable snapshot"); | fd-path,fd-tick | test |  |
| `src/discovery/identity.rs:20754` | current.rlim_max >= SOFT, | rlimit-max | test |  |
| `src/discovery/identity.rs:20760` | let target_open = SOFT - crate::fd_budget::FD_RESERVE - 1; | fd-path,fd-reserve-const | test |  |
| `src/discovery/identity.rs:20763` | let open = crate::fd_budget::open_fd_count_in(std::path::Path::new("/proc/self/fd")) | fd-count,fd-path,fd-self-fd | test |  |
| `src/discovery/identity.rs:20776` | let tick = crate::fd_budget::FdReserveTick::sample().expect("a readable snapshot"); | fd-path,fd-tick | test |  |
| `src/discovery/identity.rs:20778` | !crate::fd_budget::reserve_defers(Some(&tick)), | fd-defers,fd-path | test |  |
| `src/discovery/identity.rs:20837` | current.rlim_max >= SOFT, | rlimit-max | test |  |
| `src/discovery/identity.rs:20841` | let target_open = SOFT - crate::fd_budget::FD_RESERVE - 2; | fd-path,fd-reserve-const | test |  |
| `src/discovery/identity.rs:20844` | let open = crate::fd_budget::open_fd_count_in(std::path::Path::new("/proc/self/fd")) | fd-count,fd-path,fd-self-fd | test |  |
| `src/discovery/identity.rs:20857` | let tick = crate::fd_budget::FdReserveTick::sample().expect("a readable snapshot"); | fd-path,fd-tick | test |  |
| `src/discovery/identity.rs:20909` | current.rlim_max >= SOFT, | rlimit-max | test |  |
| `src/discovery/identity.rs:20918` | let open = crate::fd_budget::open_fd_count_in(std::path::Path::new("/proc/self/fd")) | fd-count,fd-path,fd-self-fd | test |  |
| `src/discovery/identity.rs:20931` | let tick = crate::fd_budget::FdReserveTick::sample().expect("a readable snapshot"); | fd-path,fd-tick | test |  |
| `src/discovery/identity.rs:20933` | !crate::fd_budget::reserve_defers(Some(&tick)), | fd-defers,fd-path | test |  |
| `src/discovery/identity.rs:20970` | "no EMFILE: the stop came first: {skipped:?}" | fd-emfile | test |  |
| `src/discovery/identity.rs:20981` | let tick = crate::fd_budget::FdReserveTick::sample().expect("a readable snapshot"); | fd-path,fd-tick | test |  |
| `src/discovery/identity.rs:21012` | current.rlim_max >= 2048, | rlimit-max | test |  |
| `src/discovery/identity.rs:21017` | let tick = crate::fd_budget::FdReserveTick::sample().expect("a readable snapshot"); | fd-path,fd-tick | test |  |
| `src/discovery/identity.rs:21019` | !crate::fd_budget::reserve_defers(Some(&tick)), | fd-defers,fd-path | test |  |
| `src/discovery/identity.rs:21022` | let mut table = HandleTable::new(crate::fd_budget::MAX_CONCURRENT_LIBRARY_HANDLES); | fd-max-handles,fd-path | test |  |
| `src/discovery/identity.rs:21034` | crate::fd_budget::MAX_CONCURRENT_LIBRARY_HANDLES, | fd-max-handles,fd-path | test |  |
| `src/discovery/identity.rs:21039` | crate::fd_budget::MAX_CONCURRENT_LIBRARY_HANDLES, | fd-max-handles,fd-path | test |  |
| `src/discovery/identity.rs:21048` | PINS - crate::fd_budget::MAX_CONCURRENT_LIBRARY_HANDLES, | fd-max-handles,fd-path | test |  |
| `src/discovery/identity.rs:21069` | crate::fd_budget::MAX_CONCURRENT_LIBRARY_HANDLES as u64, | fd-max-handles,fd-path | test |  |
| `src/discovery/identity.rs:21344` | current.rlim_max >= 2048, | rlimit-max | test |  |
| `src/discovery/identity.rs:21348` | let mut table = HandleTable::new(crate::fd_budget::MAX_CONCURRENT_LIBRARY_HANDLES); | fd-max-handles,fd-path | test |  |
| `src/discovery/identity.rs:21403` | crate::fd_budget::MAX_CONCURRENT_LIBRARY_HANDLES | fd-max-handles,fd-path | test |  |
| `src/discovery/identity.rs:21421` | crate::fd_budget::MAX_CONCURRENT_LIBRARY_HANDLES | fd-max-handles,fd-path | test |  |
| `src/discovery/identity.rs:21425` | crate::fd_budget::MAX_CONCURRENT_LIBRARY_HANDLES as u64 | fd-max-handles,fd-path | test |  |
| `src/discovery/identity.rs:21679` | crate::fd_budget::LIBRARY_HANDLE_BUDGET_REASON_TRUSTED, | fd-budget-reason,fd-path | test |  |
| `src/discovery/identity.rs:21953` | for errno in [libc::EMFILE, libc::ENFILE] { | fd-emfile,fd-enfile | test |  |
| `src/discovery/identity.rs:21989` | PinOutcome::for_open_object_error(&live, object(Some(libc::EMFILE))), | fd-emfile | test |  |
| `src/discovery/identity/file_proofs_keys.rs:88` | pub _lease: crate::discovery::sweep_attribution::FdLease, | fd-lease | prod | STAYS (lease holder) |
| `src/discovery/identity/file_proofs_keys.rs:370` | crate::caps::note_lacking(&crate::caps::MAP_FILES_BITS); | cap-map-bits,cap-note-lacking,caps-path | prod | STAYS (app glue) |
| `src/discovery/identity/file_proofs_keys.rs:720` | .is_some_and(crate::fd_budget::is_handle_exhaustion_errno) | fd-is-exhaustion-errno,fd-path | prod | SERVED (shared errno core) |
| `src/discovery/identity/manifest_pin.rs:313` | DeferredReason::Trusted => crate::fd_budget::LIBRARY_HANDLE_BUDGET_REASON_TRUSTED, | fd-budget-reason,fd-path | prod | STAYS (message text) |
| `src/discovery/identity/manifest_pin.rs:314` | DeferredReason::Learned => crate::fd_budget::LIBRARY_HANDLE_BUDGET_REASON_LEARNED, | fd-budget-reason,fd-path | prod | STAYS (message text) |
| `src/discovery/identity/manifest_pin.rs:316` | crate::fd_budget::LIBRARY_HANDLE_BUDGET_REASON_COUNT_MANIFEST | fd-budget-reason,fd-path | prod | STAYS (message text) |
| `src/discovery/identity/manifest_pin.rs:319` | crate::fd_budget::LIBRARY_HANDLE_BUDGET_REASON_COUNT_MANIFEST_ONESHOT | fd-budget-reason,fd-path | prod | STAYS (message text) |
| `src/discovery/identity/manifest_pin.rs:326` | crate::fd_budget::LIBRARY_HANDLE_BUDGET_REASON_TRUSTED | fd-budget-reason,fd-path | prod | STAYS (message text) |
| `src/discovery/identity/scanned_bind.rs:57` | reserve: Option<&crate::fd_budget::FdReserveTick>, | fd-path,fd-tick | prod | SERVED (type re-point) |
| `src/discovery/identity/scanned_bind.rs:82` | reserve: Option<&crate::fd_budget::FdReserveTick>, | fd-path,fd-tick | prod | SERVED (type re-point) |
| `src/discovery/identity/scanned_bind.rs:114` | reserve: Option<&crate::fd_budget::FdReserveTick>, | fd-path,fd-tick | prod | SERVED (type re-point) |
| `src/discovery/identity/scanned_bind.rs:211` | if crate::fd_budget::reserve_defers_next_open( | fd-defers-next,fd-path | prod | SHAPE (pass `FD_RESERVE`, S2) |
| `src/discovery/identity/scanned_bind.rs:526` | .is_some_and(crate::fd_budget::is_handle_exhaustion_errno) | fd-is-exhaustion-errno,fd-path | prod | SERVED (shared errno core) |
| `src/discovery/identity/scanned_bind.rs:591` | .is_some_and(crate::fd_budget::is_handle_exhaustion_errno) | fd-is-exhaustion-errno,fd-path | prod | SERVED (shared errno core) |
| `src/discovery/inventory_coordinator.rs:14633` | current.rlim_cur >= 48, | rlimit-cur | test |  |
| `src/discovery/inventory_coordinator.rs:14636` | let marker = current.rlim_cur.saturating_sub(8).min(512) as libc::c_int; | rlimit-cur | test |  |
| `src/discovery/inventory_coordinator.rs:15207` | crate::inspect_system::demotion_retirement_producer_tests::OwnedStoppedChild::harden_spawn( | close-harden-spawn | test |  |
| `src/discovery/inventory_workload.rs:424` | std::fs::read_dir("/proc/self/fd") | fd-self-fd | prod | STAYS (test-support census, production-compiled; leak-delta shape differs from the reserve count) |
| `src/discovery/inventory_workload.rs:425` | .expect("/proc/self/fd is readable") | fd-self-fd | prod | STAYS (test-support census, production-compiled; leak-delta shape differs from the reserve count) |
| `src/discovery/inventory_workload.rs:455` | for entry in std::fs::read_dir("/proc/self/fd") | fd-self-fd | prod | STAYS (test-support census, production-compiled; leak-delta shape differs from the reserve count) |
| `src/discovery/inventory_workload.rs:456` | .expect("/proc/self/fd is readable") | fd-self-fd | prod | STAYS (test-support census, production-compiled; leak-delta shape differs from the reserve count) |
| `src/discovery/inventory_workload.rs:517` | unsafe { libc::closedir(self.0) }; | close-closedir | prod | STAYS (test-support census, production-compiled; leak-delta shape differs from the reserve count) |
| `src/discovery/inventory_workload.rs:521` | let raw = unsafe { libc::opendir(c"/proc/self/fd".as_ptr()) }; | close-opendir,fd-self-fd | prod | STAYS (test-support census, production-compiled; leak-delta shape differs from the reserve count) |
| `src/discovery/inventory_workload.rs:527` | let census_fd = unsafe { libc::dirfd(directory.0) }; | close-dirfd | prod | STAYS (test-support census, production-compiled; leak-delta shape differs from the reserve count) |
| `src/discovery/inventory_workload.rs:537` | libc::readdir(directory.0) | close-readdir | prod | STAYS (test-support census, production-compiled; leak-delta shape differs from the reserve count) |
| `src/discovery/inventory_workload.rs:555` | .ok_or_else(\|\| std::io::Error::other("non-descriptor in /proc/self/fd"))?; | fd-self-fd | prod | STAYS (test-support census, production-compiled; leak-delta shape differs from the reserve count) |
| `src/discovery/inventory_workload_tests.rs:189` | let owned_directory = std::fs::File::open("/proc/self/fd").unwrap(); | fd-self-fd | test |  |
| `src/discovery/kernel_identity.rs:138` | pub(crate) owner: ReservationOwner, | fd-reservation | prod | STAYS (confirmation policy) |
| `src/discovery/kernel_identity.rs:155` | pub(crate) fn new(owner: ReservationOwner, callers: BTreeMap<ObjectKey, usize>) -> Self { | fd-reservation | prod | STAYS (confirmation policy) |
| `src/discovery/kernel_identity.rs:156` | let cap = owner.examined_capacity().min(EXAMINED_ANCHOR_CAP); | fd-capacity-call | prod | STAYS (confirmation policy) |
| `src/discovery/kernel_identity.rs:190` | SegmentPolicy::try_snapshot_typed(0, 0) | fd-segment-policy | prod |  |
| `src/discovery/kernel_identity.rs:250` | census: impl FnOnce() -> Result<SegmentPolicy, CensusError>, | fd-segment-policy | prod |  |
| `src/discovery/kernel_identity.rs:252` | if self.failed \|\| self.owner.examined_capacity() == 0 { | fd-capacity-call | prod | STAYS (confirmation policy) |
| `src/discovery/kernel_identity.rs:322` | let lease = match self.owner.examined() { | fd-examined-call | prod | STAYS (confirmation policy) |
| `src/discovery/kernel_identity.rs:376` | Ok(SegmentPolicy::from_headroom(16, 0, 0)) | fd-from-headroom,fd-segment-policy | test | TEST (test hook) |
| `src/discovery/kernel_identity.rs:380` | pub(crate) fn reconcile(&mut self, policy: SegmentPolicy) -> Result<(), String> { | fd-segment-policy | prod | STAYS (confirmation policy) |
| `src/discovery/kernel_identity.rs:381` | if let Err(error) = self.owner.reconcile(policy) { | fd-reconcile-call | prod | STAYS (confirmation policy) |
| `src/discovery/kernel_identity.rs:390` | census: Result<SegmentPolicy, String>, | fd-segment-policy | prod | STAYS (confirmation policy) |
| `src/discovery/kernel_identity.rs:396` | Err(super::sweep_attribution::FD_CENSUS_REASON.into()) | fd-census-reason | prod | STAYS (confirmation policy) |
| `src/discovery/kernel_identity.rs:436` | reservations: ReservationOwner, | fd-reservation | prod | STAYS (confirmation policy) |
| `src/discovery/kernel_identity.rs:495` | .immediate() | fd-immediate-call | prod | STAYS (confirmation policy) |
| `src/discovery/kernel_identity.rs:496` | .transient() | fd-transient-call | prod | STAYS (confirmation policy) |
| `src/discovery/kernel_identity.rs:514` | .immediate() | fd-immediate-call | prod | STAYS (confirmation policy) |
| `src/discovery/kernel_identity.rs:515` | .transient() | fd-transient-call | prod | STAYS (confirmation policy) |
| `src/discovery/kernel_identity.rs:883` | _resources: &IoResources, | fd-io-resources | prod | STAYS (confirmation policy) |
| `src/discovery/kernel_identity.rs:1013` | resources: IoResources, | fd-io-resources | prod | STAYS (confirmation policy) |
| `src/discovery/kernel_identity.rs:1155` | resources: &IoResources, | fd-io-resources | prod | STAYS (confirmation policy) |
| `src/discovery/kernel_identity.rs:1165` | resources.same_owner(&pass.reservations), | fd-same-owner-call | prod | STAYS (confirmation policy) |
| `src/discovery/kernel_identity.rs:1634` | .immediate(); | fd-immediate-call | prod | STAYS (confirmation policy) |
| `src/discovery/kernel_identity.rs:2500` | .immediate() | fd-immediate-call | prod | STAYS (confirmation policy) |
| `src/discovery/kernel_identity.rs:2501` | .pin() | fd-pin-call | prod | STAYS (confirmation policy) |
| `src/discovery/kernel_identity.rs:2507` | .immediate() | fd-immediate-call | prod | STAYS (confirmation policy) |
| `src/discovery/kernel_identity.rs:2508` | .transient() | fd-transient-call | prod | STAYS (confirmation policy) |
| `src/discovery/kernel_identity_tests.rs:50` | ReservationOwner::for_examined(SegmentPolicy::from_headroom(64, 0, 0), cap), | fd-for-examined,fd-from-headroom,fd-reservation,fd-segment-policy | test |  |
| `src/discovery/kernel_identity_tests.rs:557` | custody.offer_with_census(scan, examined, file, \|\| Ok(SegmentPolicy::from_headroom( | fd-from-headroom,fd-segment-policy | test |  |
| `src/discovery/kernel_identity_tests.rs:563` | !custody.offer_with_census(scan, other, file, \|\| Ok(SegmentPolicy::from_headroom( | fd-from-headroom,fd-segment-policy | test |  |
| `src/discovery/kernel_identity_tests.rs:615` | custody.offer_with_census(scan, examined, file, \|\| Ok(SegmentPolicy::from_headroom( | fd-from-headroom,fd-segment-policy | test |  |
| `src/discovery/kernel_identity_tests.rs:642` | custody.offer_with_census(scan, later, file, \|\| Ok(SegmentPolicy::from_headroom( | fd-from-headroom,fd-segment-policy | test |  |
| `src/discovery/kernel_identity_tests.rs:920` | .reconcile(SegmentPolicy::from_headroom(6, 1, 1)) | fd-from-headroom,fd-segment-policy | test |  |
| `src/discovery/kernel_identity_tests.rs:1337` | let owner = ReservationOwner::for_examined(SegmentPolicy::from_headroom(16, 0, 0), 1); | fd-for-examined,fd-from-headroom,fd-reservation,fd-segment-policy | test |  |
| `src/discovery/kernel_identity_tests.rs:2028` | owner: ReservationOwner, | fd-reservation | test |  |
| `src/discovery/kernel_identity_tests.rs:2148` | owner: ReservationOwner::for_examined(SegmentPolicy::from_headroom(16, 0, 0), 0), | fd-for-examined,fd-from-headroom,fd-reservation,fd-segment-policy | test |  |
| `src/discovery/kernel_identity_tests.rs:2197` | resources: &IoResources, | fd-io-resources | test |  |
| `src/discovery/kernel_identity_tests.rs:2270` | let policy = SegmentPolicy::from_headroom(headroom, 2, pids.len()); | fd-from-headroom,fd-segment-policy | test |  |
| `src/discovery/kernel_identity_tests.rs:2271` | let owner = ReservationOwner::for_examined(SegmentPolicy::from_headroom(16, 0, 0), 1); | fd-for-examined,fd-from-headroom,fd-reservation,fd-segment-policy | test |  |
| `src/discovery/kernel_identity_tests.rs:2291` | custody.reconcile(policy).unwrap(); | fd-reconcile-call | test |  |
| `src/discovery/kernel_identity_tests.rs:2768` | fn d3c_policy(headroom: usize, candidates: usize) -> SegmentPolicy { | fd-segment-policy | test |  |
| `src/discovery/kernel_identity_tests.rs:2769` | SegmentPolicy::from_headroom(headroom, 2, candidates) | fd-from-headroom,fd-segment-policy | test |  |
| `src/discovery/kernel_identity_tests.rs:2773` | owner: ReservationOwner, | fd-reservation | test |  |
| `src/discovery/kernel_identity_tests.rs:2813` | let owner = ReservationOwner::for_examined(SegmentPolicy::from_headroom(16, 0, 0), 1); | fd-for-examined,fd-from-headroom,fd-reservation,fd-segment-policy | test |  |
| `src/discovery/kernel_identity_tests.rs:2818` | custody.reconcile(d3c_policy(headroom, candidates)).unwrap(); | fd-reconcile-call | test |  |
| `src/discovery/kernel_identity_tests.rs:2917` | owner: &ReservationOwner, | fd-reservation | test |  |
| `src/discovery/kernel_identity_tests.rs:2918` | resources: &IoResources, | fd-io-resources | test |  |
| `src/discovery/kernel_identity_tests.rs:2952` | owner: &ReservationOwner, | fd-reservation | test |  |
| `src/discovery/kernel_identity_tests.rs:3282` | let foreign = ReservationOwner::new(SegmentPolicy::from_headroom(16, 2, 1)); | fd-from-headroom,fd-new,fd-reservation,fd-segment-policy | test |  |
| `src/discovery/kernel_identity_tests.rs:4444` | let foreign = ReservationOwner::new(SegmentPolicy::from_headroom(16, 2, 1)); | fd-from-headroom,fd-new,fd-reservation,fd-segment-policy | test |  |
| `src/discovery/kernel_identity_tests.rs:4878` | let owner = ReservationOwner::for_examined(SegmentPolicy::from_headroom(16, 0, 0), 1); | fd-for-examined,fd-from-headroom,fd-reservation,fd-segment-policy | test |  |
| `src/discovery/kernel_identity_tests.rs:4883` | custody.reconcile(d3c_policy(16, 1)).unwrap(); | fd-reconcile-call | test |  |
| `src/discovery/kernel_identity_tests.rs:4973` | member_owner: ReservationOwner, | fd-reservation | test |  |
| `src/discovery/kernel_identity_tests.rs:4975` | minter: Option<super::super::sweep_attribution::ReservedPin<Arc<PidPin>>>, | fd-reserved-pin | test |  |
| `src/discovery/kernel_identity_tests.rs:4999` | member_owner: ReservationOwner::new(SegmentPolicy::from_headroom(64, 1, 2)), | fd-from-headroom,fd-new,fd-reservation,fd-segment-policy | test |  |
| `src/discovery/kernel_identity_tests.rs:5088` | self.minter = Some(super::super::sweep_attribution::ReservedPin { | fd-reserved-pin | test |  |
| `src/discovery/kernel_identity_tests.rs:5217` | let owner = ReservationOwner::for_examined(SegmentPolicy::from_headroom(16, 0, 0), 1); | fd-for-examined,fd-from-headroom,fd-reservation,fd-segment-policy | test |  |
| `src/discovery/kernel_identity_tests.rs:5236` | .reconcile(SegmentPolicy::from_headroom(64, 2, spec.mint.len())) | fd-from-headroom,fd-segment-policy | test |  |
| `src/discovery/kernel_identity_tests.rs:6332` | crate::discovery::sweep_attribution::FD_CENSUS_REASON, | fd-census-reason | test |  |
| `src/discovery/kernel_identity_tests.rs:6389` | crate::discovery::sweep_attribution::FD_CENSUS_REASON, | fd-census-reason | test |  |
| `src/discovery/kernel_identity_tests.rs:6435` | Ok(SegmentPolicy::from_headroom(10_000, 0, 0)) | fd-from-headroom,fd-segment-policy | test |  |
| `src/discovery/kernel_identity_tests.rs:6457` | Ok(SegmentPolicy::from_headroom(64, 0, 0)) | fd-from-headroom,fd-segment-policy | test |  |
| `src/discovery/kernel_identity_tests.rs:6459` | Ok(SegmentPolicy::from_headroom(2, 0, 0)) | fd-from-headroom,fd-segment-policy | test |  |
| `src/discovery/kernel_identity_tests.rs:6496` | Ok(SegmentPolicy::from_headroom(64, 0, 0)) | fd-from-headroom,fd-segment-policy | test |  |
| `src/discovery/kernel_identity_tests.rs:6556` | Ok(SegmentPolicy::from_headroom(10_000, 0, 0)) | fd-from-headroom,fd-segment-policy | test |  |
| `src/discovery/kernel_identity_tests.rs:6587` | Ok(SegmentPolicy::from_headroom(64, 0, 0)) | fd-from-headroom,fd-segment-policy | test |  |
| `src/discovery/kernel_identity_tests.rs:6601` | Ok(SegmentPolicy::from_headroom(64, 0, 0)) | fd-from-headroom,fd-segment-policy | test |  |
| `src/discovery/kernel_identity_tests.rs:6614` | Ok(SegmentPolicy::from_headroom(64, 0, 0)) | fd-from-headroom,fd-segment-policy | test |  |
| `src/discovery/kernel_identity_tests.rs:6623` | Ok(SegmentPolicy::from_headroom(64, 0, 0)) | fd-from-headroom,fd-segment-policy | test |  |
| `src/discovery/kernel_identity_tests.rs:6645` | std::fs::read_dir("/proc/self/fd").unwrap().count() | fd-self-fd | test |  |
| `src/discovery/kernel_identity_tests.rs:6666` | crate::discovery::sweep_attribution::FD_CENSUS_REASON, | fd-census-reason | test |  |
| `src/discovery/kernel_identity_tests.rs:6710` | crate::discovery::sweep_attribution::FD_CENSUS_REASON, | fd-census-reason | test |  |
| `src/discovery/kernel_identity_tests.rs:6762` | crate::discovery::sweep_attribution::FD_CENSUS_REASON, | fd-census-reason | test |  |
| `src/discovery/kernel_identity_tests.rs:6834` | crate::discovery::sweep_attribution::FD_CENSUS_REASON, | fd-census-reason | test |  |
| `src/discovery/kernel_identity_tests.rs:6839` | assert_eq!(custody.owner.examined_capacity(), 0); | fd-capacity-call | test |  |
| `src/discovery/kernel_identity_tests.rs:6895` | crate::discovery::sweep_attribution::FD_CENSUS_REASON, | fd-census-reason | test |  |
| `src/discovery/kernel_identity_tests.rs:6899` | assert_eq!(custody.owner.examined_capacity(), 0); | fd-capacity-call | test |  |
| `src/discovery/kernel_identity_tests.rs:6929` | let cap = custody.owner.examined_capacity(); | fd-capacity-call | test |  |
| `src/discovery/kernel_identity_tests.rs:6968` | crate::discovery::sweep_attribution::FD_CENSUS_REASON, | fd-census-reason | test |  |
| `src/discovery/kernel_identity_tests.rs:7066` | let policy = SegmentPolicy::from_headroom(64, 4, 100); | fd-from-headroom,fd-segment-policy | test |  |
| `src/discovery/kernel_identity_tests.rs:7079` | Ok(SegmentPolicy::from_headroom(10_000, 0, 0)) | fd-from-headroom,fd-segment-policy | test |  |
| `src/discovery/kernel_identity_tests.rs:7100` | let drain = \|owner: &ReservationOwner\| { | fd-reservation | test |  |
| `src/discovery/kernel_identity_tests.rs:7160` | Ok(SegmentPolicy::from_headroom(10_000, 0, 0)) | fd-from-headroom,fd-segment-policy | test |  |
| `src/discovery/kernel_identity_tests.rs:7282` | _resources: &IoResources, | fd-io-resources | test |  |
| `src/discovery/kernel_identity_tests.rs:7307` | _resources: &IoResources, | fd-io-resources | test |  |
| `src/discovery/kernel_identity_tests.rs:7424` | pin: crate::discovery::sweep_attribution::ReservedPin { pin, _lease: None }, | fd-reserved-pin | test |  |
| `src/discovery/kernel_identity_tests.rs:7439` | let policy = SegmentPolicy::from_headroom(16, 1, 1); | fd-from-headroom,fd-segment-policy | test |  |
| `src/discovery/kernel_identity_tests.rs:7440` | let owner = ReservationOwner::new(policy); | fd-new,fd-reservation | test |  |
| `src/discovery/kernel_identity_tests.rs:7478` | let policy = SegmentPolicy::from_headroom(16, 1, sweep.len()); | fd-from-headroom,fd-segment-policy | test |  |
| `src/discovery/kernel_identity_tests.rs:7479` | let owner = ReservationOwner::new(policy); | fd-new,fd-reservation | test |  |
| `src/discovery/kernel_identity_tests.rs:7519` | pin: crate::discovery::sweep_attribution::ReservedPin { pin, _lease: None }, | fd-reserved-pin | test |  |
| `src/discovery/kernel_identity_tests.rs:7534` | let policy = SegmentPolicy::from_headroom(16, 1, 1); | fd-from-headroom,fd-segment-policy | test |  |
| `src/discovery/kernel_identity_tests.rs:7535` | let owner = ReservationOwner::new(policy); | fd-new,fd-reservation | test |  |
| `src/discovery/kernel_identity_tests.rs:7564` | let policy = SegmentPolicy::from_headroom(16, 1, sweep.len()); | fd-from-headroom,fd-segment-policy | test |  |
| `src/discovery/kernel_identity_tests.rs:7565` | let owner = ReservationOwner::new(policy); | fd-new,fd-reservation | test |  |
| `src/discovery/kernel_identity_tests.rs:7711` | _resources: &crate::discovery::sweep_attribution::IoResources, | fd-io-resources | test |  |
| `src/discovery/kernel_identity_tests.rs:7738` | _resources: &crate::discovery::sweep_attribution::IoResources, | fd-io-resources | test |  |
| `src/discovery/kernel_identity_tests.rs:7766` | _resources: &crate::discovery::sweep_attribution::IoResources, | fd-io-resources | test |  |
| `src/discovery/kernel_identity_tests.rs:8035` | let policy = SegmentPolicy::from_headroom(16, 1, sweep.len()); | fd-from-headroom,fd-segment-policy | test |  |
| `src/discovery/kernel_identity_tests.rs:8036` | let owner = ReservationOwner::new(policy); | fd-new,fd-reservation | test |  |
| `src/discovery/kernel_identity_tests.rs:8095` | let policy = SegmentPolicy::from_headroom(headroom, 1, sweep.len()); | fd-from-headroom,fd-segment-policy | test |  |
| `src/discovery/kernel_identity_tests.rs:8096` | let owner = ReservationOwner::new(policy); | fd-new,fd-reservation | test |  |
| `src/discovery/kernel_identity_tests.rs:8172` | policy: SegmentPolicy, | fd-segment-policy | test |  |
| `src/discovery/kernel_identity_tests.rs:8180` | let owner = ReservationOwner::new(policy); | fd-new,fd-reservation | test |  |
| `src/discovery/kernel_identity_tests.rs:8209` | let owner = ReservationOwner::for_examined(SegmentPolicy::from_headroom(16, 0, 0), 1); | fd-for-examined,fd-from-headroom,fd-reservation,fd-segment-policy | test |  |
| `src/discovery/kernel_identity_tests.rs:8250` | let policy = SegmentPolicy::from_headroom(3, 0, sweep.len()); | fd-from-headroom,fd-segment-policy | test |  |
| `src/discovery/kernel_identity_tests.rs:8387` | let policy = SegmentPolicy::from_headroom(16, 1, sweep.len()); | fd-from-headroom,fd-segment-policy | test |  |
| `src/discovery/kernel_identity_tests.rs:8388` | let owner = ReservationOwner::new(policy); | fd-new,fd-reservation | test |  |
| `src/discovery/kernel_identity_tests.rs:8420` | let policy = SegmentPolicy::from_headroom(16, 1, sweep.len()); | fd-from-headroom,fd-segment-policy | test |  |
| `src/discovery/kernel_identity_tests.rs:8421` | let owner = ReservationOwner::new(policy); | fd-new,fd-reservation | test |  |
| `src/discovery/kernel_identity_tests.rs:8453` | let policy = SegmentPolicy::from_headroom(16, 1, sweep.len()); | fd-from-headroom,fd-segment-policy | test |  |
| `src/discovery/kernel_identity_tests.rs:8454` | let owner = ReservationOwner::new(policy); | fd-new,fd-reservation | test |  |
| `src/discovery/kernel_identity_tests.rs:8660` | let policy = SegmentPolicy::from_headroom(16, 1, sweep.len()); | fd-from-headroom,fd-segment-policy | test |  |
| `src/discovery/kernel_identity_tests.rs:8661` | let owner = ReservationOwner::new(policy); | fd-new,fd-reservation | test |  |
| `src/discovery/kernel_identity_tests.rs:8739` | let policy = SegmentPolicy::from_headroom(16, 1, sweep.len()); | fd-from-headroom,fd-segment-policy | test |  |
| `src/discovery/kernel_identity_tests.rs:8740` | let owner = ReservationOwner::new(policy); | fd-new,fd-reservation | test |  |
| `src/discovery/loader_outcome.rs:140` | const OBSERVER_RESOURCE_MARKERS: &[&str] = &[ | fd-observer-markers | prod | STAYS (helper-protocol fatal markers) |
| `src/discovery/loader_outcome.rs:251` | if OBSERVER_RESOURCE_MARKERS | fd-observer-markers | prod | STAYS (helper-protocol fatal markers) |
| `src/discovery/o2c_deferral_tests.rs:68` | skip.subject == crate::fd_budget::LIBRARY_HANDLE_BUDGET_SUBJECT | fd-budget-subject,fd-path | test |  |
| `src/discovery/o2c_deferral_tests.rs:69` | && skip.reason == crate::fd_budget::LIBRARY_HANDLE_BUDGET_REASON_LIVE | fd-budget-reason,fd-path | test |  |
| `src/discovery/overlay_witness.rs:751` | let owner = match SegmentPolicy::try_snapshot_typed(0, 0) { | fd-segment-policy | prod |  |
| `src/discovery/overlay_witness.rs:752` | Ok(policy) => ReservationOwner::for_examined(policy, 1), | fd-for-examined,fd-reservation | prod | SHAPE (build `LeasePolicy` from the policy fields; census derivation + `IMMEDIATE_FDS` stay app-side per S6) |
| `src/discovery/overlay_witness.rs:771` | let policy = match SegmentPolicy::try_snapshot_typed(1, 1) { | fd-segment-policy | prod |  |
| `src/discovery/overlay_witness.rs:781` | if custody.reconcile(policy).is_err() { | fd-reconcile-call | prod |  |
| `src/discovery/pressure_native_tests.rs:780` | std::fs::read_dir("/proc/self/fd") | fd-self-fd | test |  |
| `src/discovery/pressure_native_tests.rs:792` | let entries = match std::fs::read_dir("/proc/self/fd") { | fd-self-fd | test |  |
| `src/discovery/proof_stats.rs:29` | pub(crate) const MAX_PROOF_STAT_THREADS: usize = 4; | fd-max-proof-threads | prod | OUT (generic worker pool shared by lease-gated stat and inspect; not fd mechanism, no lane owns it yet) |
| `src/discovery/proof_stats.rs:42` | pub(crate) type StatResult = Result<FileIdentity, String>; | fd-stat-result | prod | OUT (generic worker pool shared by lease-gated stat and inspect; not fd mechanism, no lane owns it yet) |
| `src/discovery/proof_stats.rs:46` | pub(crate) trait RangeStat: Send + Sync { | fd-range-stat | prod | OUT (generic worker pool shared by lease-gated stat and inspect; not fd mechanism, no lane owns it yet) |
| `src/discovery/proof_stats.rs:47` | fn stat(&self, start: u64, end: u64) -> StatResult; | fd-stat-result | prod | OUT (generic worker pool shared by lease-gated stat and inspect; not fd mechanism, no lane owns it yet) |
| `src/discovery/proof_stats.rs:63` | let default = crate::discovery::sweep_shards::default_threads(MAX_PROOF_STAT_THREADS); | fd-max-proof-threads | prod | OUT (generic worker pool shared by lease-gated stat and inspect; not fd mechanism, no lane owns it yet) |
| `src/discovery/proof_stats.rs:87` | MAX_PROOF_STAT_THREADS, | fd-max-proof-threads | prod | OUT (generic worker pool shared by lease-gated stat and inspect; not fd mechanism, no lane owns it yet) |
| `src/discovery/proof_stats.rs:98` | crate::discovery::sweep_shards::parse_thread_knob(env, MAX_PROOF_STAT_THREADS) | fd-max-proof-threads | test |  |
| `src/discovery/proof_stats.rs:108` | type Chunk = (usize, Vec<StatResult>); | fd-stat-result | prod | OUT (generic worker pool shared by lease-gated stat and inspect; not fd mechanism, no lane owns it yet) |
| `src/discovery/proof_stats.rs:111` | source: Arc<dyn RangeStat>, | fd-range-stat | prod | OUT (generic worker pool shared by lease-gated stat and inspect; not fd mechanism, no lane owns it yet) |
| `src/discovery/proof_stats.rs:118` | pub(crate) struct ProofStatPool { | fd-proof-pool | prod | OUT (generic worker pool shared by lease-gated stat and inspect; not fd mechanism, no lane owns it yet) |
| `src/discovery/proof_stats.rs:122` | impl ProofStatPool { | fd-proof-pool | prod | OUT (generic worker pool shared by lease-gated stat and inspect; not fd mechanism, no lane owns it yet) |
| `src/discovery/proof_stats.rs:126` | pub(crate) fn scoped<R>(threads: usize, body: impl FnOnce(Option<&ProofStatPool>) -> R) -> R { | fd-proof-pool | prod | OUT (generic worker pool shared by lease-gated stat and inspect; not fd mechanism, no lane owns it yet) |
| `src/discovery/proof_stats.rs:129` | for n in 1..threads.min(MAX_PROOF_STAT_THREADS) { | fd-max-proof-threads | prod | OUT (generic worker pool shared by lease-gated stat and inspect; not fd mechanism, no lane owns it yet) |
| `src/discovery/proof_stats.rs:140` | let pool = ProofStatPool { workers }; | fd-proof-pool | prod | OUT (generic worker pool shared by lease-gated stat and inspect; not fd mechanism, no lane owns it yet) |
| `src/discovery/proof_stats.rs:182` | pub(crate) fn stat_batch( | fd-stat-batch | prod | OUT (generic worker pool shared by lease-gated stat and inspect; not fd mechanism, no lane owns it yet) |
| `src/discovery/proof_stats.rs:183` | pool: Option<&ProofStatPool>, | fd-proof-pool | prod | OUT (generic worker pool shared by lease-gated stat and inspect; not fd mechanism, no lane owns it yet) |
| `src/discovery/proof_stats.rs:184` | source: Arc<dyn RangeStat>, | fd-range-stat | prod | OUT (generic worker pool shared by lease-gated stat and inspect; not fd mechanism, no lane owns it yet) |
| `src/discovery/proof_stats.rs:186` | ) -> Vec<StatResult> { | fd-stat-result | prod | OUT (generic worker pool shared by lease-gated stat and inspect; not fd mechanism, no lane owns it yet) |
| `src/discovery/proof_stats.rs:208` | let mut results: Vec<Option<Vec<StatResult>>> = vec![None; chunks.len()]; | fd-stat-result | prod | OUT (generic worker pool shared by lease-gated stat and inspect; not fd mechanism, no lane owns it yet) |
| `src/discovery/proof_stats.rs:246` | impl RangeStat for Fake { | fd-range-stat | test |  |
| `src/discovery/proof_stats.rs:247` | fn stat(&self, start: u64, end: u64) -> StatResult { | fd-stat-result | test |  |
| `src/discovery/proof_stats.rs:270` | fn serial(source: &Fake, ranges: &[(u64, u64)]) -> Vec<StatResult> { | fd-stat-result | test |  |
| `src/discovery/proof_stats.rs:280` | for threads in 1..=MAX_PROOF_STAT_THREADS + 2 { | fd-max-proof-threads | test |  |
| `src/discovery/proof_stats.rs:281` | ProofStatPool::scoped(threads, \|pool\| { | fd-proof-pool | test |  |
| `src/discovery/proof_stats.rs:282` | let expected_workers = threads.min(MAX_PROOF_STAT_THREADS).saturating_sub(1); | fd-max-proof-threads | test |  |
| `src/discovery/proof_stats.rs:283` | assert_eq!(pool.map_or(0, ProofStatPool::workers), expected_workers); | fd-proof-pool | test |  |
| `src/discovery/proof_stats.rs:298` | let got = stat_batch(pool, fake.clone(), &input); | fd-stat-batch | test |  |
| `src/discovery/proof_stats.rs:315` | ProofStatPool::scoped(MAX_PROOF_STAT_THREADS, \|pool\| { | fd-max-proof-threads,fd-proof-pool | test |  |
| `src/discovery/proof_stats.rs:317` | stat_batch(pool, fake.clone(), &ranges(192)); | fd-stat-batch | test |  |
| `src/discovery/proof_stats.rs:335` | MAX_PROOF_STAT_THREADS | fd-max-proof-threads | test |  |
| `src/discovery/proof_stats.rs:353` | Some(MAX_PROOF_STAT_THREADS) | fd-max-proof-threads | test |  |
| `src/discovery/proof_stats.rs:417` | impl RangeStat for Flaky { | fd-range-stat | test |  |
| `src/discovery/proof_stats.rs:418` | fn stat(&self, start: u64, end: u64) -> StatResult { | fd-stat-result | test |  |
| `src/discovery/proof_stats.rs:425` | ProofStatPool::scoped(MAX_PROOF_STAT_THREADS, \|pool\| { | fd-max-proof-threads,fd-proof-pool | test |  |
| `src/discovery/proof_stats.rs:431` | let got = stat_batch(pool, flaky, &input); | fd-stat-batch | test |  |
| `src/discovery/retained_member.rs:54` | _retained: FdLease, | fd-lease | prod | STAYS (confirmation-lease holders) |
| `src/discovery/retained_member.rs:55` | fd_owner: ReservationOwner, | fd-reservation | prod | STAYS (confirmation-lease holders) |
| `src/discovery/retained_member.rs:116` | _lease: FdLease, | fd-lease | prod | STAYS (confirmation-lease holders) |
| `src/discovery/retained_member.rs:151` | fd_owner: &ReservationOwner, | fd-reservation | prod | STAYS (confirmation-lease holders) |
| `src/discovery/retained_member.rs:164` | fd_owner: &ReservationOwner, | fd-reservation | prod | STAYS (confirmation-lease holders) |
| `src/discovery/retained_member.rs:177` | let resources = fd_owner.batch(); | fd-batch-call | prod | STAYS (confirmation-lease holders) |
| `src/discovery/retained_member.rs:178` | let retained = resources.pin()?; | fd-pin-call | prod | STAYS (confirmation-lease holders) |
| `src/discovery/retained_member.rs:179` | let transient = resources.transient()?; | fd-transient-call | prod | STAYS (confirmation-lease holders) |
| `src/discovery/retained_member.rs:272` | let _transient = self.fd_owner.batch().transient()?; | fd-batch-call,fd-transient-call | prod | STAYS (confirmation-lease holders) |
| `src/discovery/retained_member.rs:318` | let _transient = self.fd_owner.batch().transient()?; | fd-batch-call,fd-transient-call | prod | STAYS (confirmation-lease holders) |
| `src/discovery/retained_member.rs:327` | let _transient = self.fd_owner.batch().transient().ok()?; | fd-batch-call,fd-transient-call | prod | STAYS (confirmation-lease holders) |
| `src/discovery/retained_member.rs:347` | .batch() | fd-batch-call | prod | STAYS (confirmation-lease holders) |
| `src/discovery/retained_member.rs:348` | .transient() | fd-transient-call | prod | STAYS (confirmation-lease holders) |
| `src/discovery/retained_member.rs:376` | let lease = self.fd_owner.batch().transient()?; | fd-batch-call,fd-transient-call | prod | STAYS (confirmation-lease holders) |
| `src/discovery/retained_member_tests.rs:20` | fn test_owner() -> ReservationOwner { | fd-reservation | test |  |
| `src/discovery/retained_member_tests.rs:21` | ReservationOwner::new(SegmentPolicy::from_headroom(1024, 4, 16)) | fd-from-headroom,fd-new,fd-reservation,fd-segment-policy | test |  |
| `src/discovery/retained_member_tests.rs:33` | std::fs::read_dir("/proc/self/fd").map_or(usize::MAX, Iterator::count) | fd-self-fd | test |  |
| `src/discovery/retained_member_tests.rs:1003` | let bare = ReservationOwner::new(SegmentPolicy::from_headroom(0, 0, 0)); | fd-from-headroom,fd-new,fd-reservation,fd-segment-policy | test |  |
| `src/discovery/retained_member_tests.rs:1008` | assert_eq!(err, FD_RESOURCE_REASON); | fd-resource-reason | test |  |
| `src/discovery/retained_member_tests.rs:1028` | let tight = ReservationOwner::new(SegmentPolicy::from_headroom(9, 1, 1)); | fd-from-headroom,fd-new,fd-reservation,fd-segment-policy | test |  |
| `src/discovery/retained_member_tests.rs:1036` | assert_eq!(err, FD_RESOURCE_REASON); | fd-resource-reason | test |  |
| `src/discovery/retained_member_tests.rs:1045` | assert_eq!(err, FD_RESOURCE_REASON); | fd-resource-reason | test |  |
| `src/discovery/retained_member_tests.rs:1062` | assert_eq!(maps_err, FD_RESOURCE_REASON); | fd-resource-reason | test |  |
| `src/discovery/retained_member_tests.rs:1074` | assert_eq!(err, FD_RESOURCE_REASON); | fd-resource-reason | test |  |
| `src/discovery/retained_member_tests.rs:1329` | let tight = ReservationOwner::new(SegmentPolicy::from_headroom(9, 1, 1)); | fd-from-headroom,fd-new,fd-reservation,fd-segment-policy | test |  |
| `src/discovery/retained_member_tests.rs:1340` | assert_eq!(err, FD_RESOURCE_REASON); | fd-resource-reason | test |  |
| `src/discovery/scan/bracket.rs:940` | crate::caps::note_lacking(&crate::caps::TARGET_READ_BITS); | cap-note-lacking,cap-target-bits,caps-path | prod | STAYS (app glue) |
| `src/discovery/scan/tests.rs:494` | let owner = ReservationOwner::for_examined(SegmentPolicy::from_headroom(16, 0, 0), 2); | fd-for-examined,fd-from-headroom,fd-reservation,fd-segment-policy | test |  |
| `src/discovery/scan/tests.rs:14741` | let owner = ReservationOwner::for_examined(SegmentPolicy::from_headroom(64, 0, 0), 64); | fd-for-examined,fd-from-headroom,fd-reservation,fd-segment-policy | test |  |
| `src/discovery/scan/witness.rs:885` | crate::caps::note_lacking(&crate::caps::MAP_FILES_BITS); | cap-map-bits,cap-note-lacking,caps-path | prod | STAYS (app glue) |
| `src/discovery/sweep_attribution.rs:1206` | pub(crate) struct SegmentPolicy { | fd-segment-policy | prod | STAYS (sweep policy) |
| `src/discovery/sweep_attribution.rs:1213` | const FD_RESERVE: usize = 64; | fd-reserve-const | prod | STAYS (reserve/policy constants and message text; the app maps `LeaseError` to the reason and passes `IMMEDIATE_FDS` into `LeasePolicy`) |
| `src/discovery/sweep_attribution.rs:1214` | const IMMEDIATE_FDS: usize = 3; | fd-immediate | prod | STAYS (reserve/policy constants and message text; the app maps `LeaseError` to the reason and passes `IMMEDIATE_FDS` into `LeasePolicy`) |
| `src/discovery/sweep_attribution.rs:1215` | pub(crate) const FD_RESOURCE_REASON: &str = "confirmation file-descriptor headroom is unavailable"; | fd-resource-reason | prod | STAYS (reserve/policy constants and message text; the app maps `LeaseError` to the reason and passes `IMMEDIATE_FDS` into `LeasePolicy`) |
| `src/discovery/sweep_attribution.rs:1216` | pub(crate) const FD_CENSUS_REASON: &str = "identity file-descriptor census is unavailable"; | fd-census-reason | prod | STAYS (reserve/policy constants and message text; the app maps `LeaseError` to the reason and passes `IMMEDIATE_FDS` into `LeasePolicy`) |
| `src/discovery/sweep_attribution.rs:1217` | const FD_CENSUS_ENTRIES: usize = 65_536; | fd-census-entries | prod | STAYS (reserve/policy constants and message text; the app maps `LeaseError` to the reason and passes `IMMEDIATE_FDS` into `LeasePolicy`) |
| `src/discovery/sweep_attribution.rs:1240` | Self::Timeout => f.write_str(FD_CENSUS_REASON), | fd-census-reason | prod |  |
| `src/discovery/sweep_attribution.rs:1295` | .ok_or_else(\|\| CensusError::Unavailable(FD_CENSUS_REASON.into()))?; | fd-census-reason | prod |  |
| `src/discovery/sweep_attribution.rs:1296` | return Ok(soft.saturating_sub(open).saturating_sub(FD_RESERVE)); | fd-reserve-const | prod | STAYS (sweep policy) |
| `src/discovery/sweep_attribution.rs:1298` | Some(Err(_)) => return Err(CensusError::Unavailable(FD_CENSUS_REASON.into())), | fd-census-reason | prod |  |
| `src/discovery/sweep_attribution.rs:1302` | Err(CensusError::Unavailable(FD_CENSUS_REASON.into())) | fd-census-reason | prod |  |
| `src/discovery/sweep_attribution.rs:1310` | fn census_allowance<E>( | fd-census-allowance | test | STAYS (sweep policy) |
| `src/discovery/sweep_attribution.rs:1319` | impl SegmentPolicy { | fd-segment-policy | prod | SHAPE (limit+count via S5 primitives; minus-one, reserve, policy math stay) |
| `src/discovery/sweep_attribution.rs:1334` | if unsafe { libc::getrlimit(libc::RLIMIT_NOFILE, limit.as_mut_ptr()) } != 0 { | rlimit-get,rlimit-nofile | prod | SHAPE (limit+count via S5 primitives; minus-one, reserve, policy math stay) |
| `src/discovery/sweep_attribution.rs:1335` | return Err(CensusError::Unavailable(FD_CENSUS_REASON.into())); | fd-census-reason | prod |  |
| `src/discovery/sweep_attribution.rs:1338` | let soft = usize::try_from(unsafe { limit.assume_init() }.rlim_cur) | rlimit-cur | prod |  |
| `src/discovery/sweep_attribution.rs:1339` | .map_err(\|_\| CensusError::Unavailable(FD_CENSUS_REASON.into()))?; | fd-census-reason | prod |  |
| `src/discovery/sweep_attribution.rs:1340` | let census = std::fs::read_dir("/proc/self/fd") | fd-self-fd | prod |  |
| `src/discovery/sweep_attribution.rs:1341` | .map_err(\|_\| CensusError::Unavailable(FD_CENSUS_REASON.into()))?; | fd-census-reason | prod |  |
| `src/discovery/sweep_attribution.rs:1345` | FD_CENSUS_ENTRIES, | fd-census-entries | prod | SHAPE (limit+count via S5 primitives; minus-one, reserve, policy math stay) |
| `src/discovery/sweep_attribution.rs:1354` | Ok(Self::from_headroom(headroom, max_workers, candidates)) | fd-from-headroom | prod | STAYS (sweep policy) |
| `src/discovery/sweep_attribution.rs:1360` | pub(crate) fn try_snapshot(max_workers: usize, candidates: usize) -> Result<Self, String> { | fd-try-snapshot | prod | SHAPE (limit+count via S5 primitives; minus-one, reserve, policy math stay) |
| `src/discovery/sweep_attribution.rs:1364` | pub(crate) fn from_headroom(headroom: usize, max_workers: usize, candidates: usize) -> Self { | fd-from-headroom | prod | STAYS (sweep policy) |
| `src/discovery/sweep_attribution.rs:1365` | let workers = (headroom.saturating_sub(IMMEDIATE_FDS) / 3) | fd-immediate | prod | STAYS (sweep policy) |
| `src/discovery/sweep_attribution.rs:1372` | .saturating_sub(IMMEDIATE_FDS + 2 * workers) | fd-immediate | prod | STAYS (sweep policy) |
| `src/discovery/sweep_attribution.rs:1388` | pub(crate) fn fallback_proving() -> Self { | fd-fallback-proving | prod | STAYS (sweep policy) |
| `src/discovery/sweep_attribution.rs:1389` | Self::from_headroom(3, 0, 0) | fd-from-headroom | prod | STAYS (sweep policy) |
| `src/discovery/sweep_attribution.rs:1394` | pub(crate) fn snapshot(max_workers: usize, candidates: usize) -> Self { | fd-snapshot-def | prod | SHAPE (same) |
| `src/discovery/sweep_attribution.rs:1400` | if unsafe { libc::getrlimit(libc::RLIMIT_NOFILE, limit.as_mut_ptr()) } != 0 { | rlimit-get,rlimit-nofile | prod | SHAPE (same) |
| `src/discovery/sweep_attribution.rs:1404` | let soft = usize::try_from(unsafe { limit.assume_init() }.rlim_cur).ok()?; | rlimit-cur | prod |  |
| `src/discovery/sweep_attribution.rs:1405` | let mut census = std::fs::read_dir("/proc/self/fd").ok()?; | fd-self-fd | prod | PORTED (`lease::ReservationOwner::new`) |
| `src/discovery/sweep_attribution.rs:1415` | .and_then(\|left\| left.checked_sub(FD_RESERVE)) | fd-reserve-const | prod | SHAPE (same) |
| `src/discovery/sweep_attribution.rs:1420` | Some(headroom) => Self::from_headroom(headroom, max_workers, candidates), | fd-from-headroom | prod | STAYS (sweep policy) |
| `src/discovery/sweep_attribution.rs:1423` | None => Self::from_headroom(IMMEDIATE_FDS, 0, candidates), | fd-from-headroom,fd-immediate | prod | PORTED (`lease::ReservationOwner::for_examined`) |
| `src/discovery/sweep_attribution.rs:1427` | fn reserved(self) -> usize { | fd-reserved | prod | SHAPE (delegates to `LeasePolicy::reserved` at switch-over; the crate owns the formula) |
| `src/discovery/sweep_attribution.rs:1428` | usize::from(self.headroom >= IMMEDIATE_FDS) * IMMEDIATE_FDS | fd-immediate | prod | STAYS (sweep policy) |
| `src/discovery/sweep_attribution.rs:1435` | enum LeaseClass { | fd-lease-class | prod | PORTED (`lease` private enum, same order/cells) |
| `src/discovery/sweep_attribution.rs:1443` | struct ReservationState { | fd-reservation-state | prod | PORTED (`lease` private struct; policy field becomes `LeasePolicy`) |
| `src/discovery/sweep_attribution.rs:1444` | policy: SegmentPolicy, | fd-segment-policy | prod | PORTED (`lease` private struct; policy field becomes `LeasePolicy`) |
| `src/discovery/sweep_attribution.rs:1458` | pub(crate) struct ReservationOwner { | fd-reservation | prod | PORTED (`lease::ReservationOwner::new`) |
| `src/discovery/sweep_attribution.rs:1459` | state: Arc<Mutex<ReservationState>>, | fd-reservation-state | prod | PORTED (`lease::ReservationOwner::new`) |
| `src/discovery/sweep_attribution.rs:1462` | impl ReservationOwner { | fd-reservation | prod | PORTED (same name; `BoundaryNotQuiescent`/`NoHeadroom`) |
| `src/discovery/sweep_attribution.rs:1463` | pub(crate) fn new(policy: SegmentPolicy) -> Self { | fd-segment-policy | prod | PORTED (same name; `BoundaryNotQuiescent`/`NoHeadroom`) |
| `src/discovery/sweep_attribution.rs:1464` | assert!(policy.reserved() <= policy.headroom); | fd-reserved | prod | PORTED (`lease::ReservationOwner::new`) |
| `src/discovery/sweep_attribution.rs:1466` | state: Arc::new(Mutex::new(ReservationState { | fd-reservation-state | prod | PORTED (same name; `BoundaryNotQuiescent`/`NoHeadroom`) |
| `src/discovery/sweep_attribution.rs:1468` | peak_allowance: policy.reserved(), | fd-reserved | prod | PORTED (same name; `BoundaryNotQuiescent`/`NoHeadroom`) |
| `src/discovery/sweep_attribution.rs:1469` | ..ReservationState::default() | fd-reservation-state | prod | PORTED (`lease::ReservationOwner::new`) |
| `src/discovery/sweep_attribution.rs:1476` | pub(crate) fn for_examined(policy: SegmentPolicy, cap: usize) -> Self { | fd-for-examined,fd-lease-methods,fd-segment-policy | prod | PORTED (`lease::ReservationOwner::for_examined`) |
| `src/discovery/sweep_attribution.rs:1480` | state.examined_limit = cap.min(policy.headroom.saturating_sub(policy.reserved())); | fd-reserved | prod |  |
| `src/discovery/sweep_attribution.rs:1481` | state.peak_allowance = policy.reserved() + state.examined_limit; | fd-reserved | prod | PORTED (private; same name) |
| `src/discovery/sweep_attribution.rs:1486` | pub(crate) fn examined_capacity(&self) -> usize { | fd-lease-methods | prod | PORTED (private; same name) |
| `src/discovery/sweep_attribution.rs:1495` | pub(crate) fn examined(&self) -> Result<FdLease, String> { | fd-lease,fd-lease-methods | prod | PORTED (same name; `NoHeadroom` for the reason) |
| `src/discovery/sweep_attribution.rs:1498` | return Err(FD_RESOURCE_REASON.into()); | fd-resource-reason | prod | PORTED (same name; `NoHeadroom` for the reason) |
| `src/discovery/sweep_attribution.rs:1506` | Ok(FdLease { | fd-lease | prod | PORTED (same name; `NoHeadroom` for the reason) |
| `src/discovery/sweep_attribution.rs:1517` | pub(crate) fn reconcile(&self, policy: SegmentPolicy) -> Result<(), String> { | fd-lease-methods,fd-segment-policy | prod | PORTED (same name; `BoundaryNotQuiescent`/`NoHeadroom`) |
| `src/discovery/sweep_attribution.rs:1519` | if state.census_complete \|\| state.used != [0; 4] \|\| policy.reserved() > policy.headroom { | fd-reserved | prod | PORTED (same names) |
| `src/discovery/sweep_attribution.rs:1520` | return Err("identity FD census requires a quiescent collection boundary".into()); | fd-boundary-message | prod | PORTED (same names) |
| `src/discovery/sweep_attribution.rs:1523` | .reserved() | fd-reserved | prod |  |
| `src/discovery/sweep_attribution.rs:1525` | .ok_or_else(\|\| FD_RESOURCE_REASON.to_string())?; | fd-resource-reason | prod | PORTED (private; same name) |
| `src/discovery/sweep_attribution.rs:1538` | fn reserve(&self, class: LeaseClass, count: usize) -> Result<FdLease, String> { | fd-lease,fd-lease-class,fd-lease-methods | prod |  |
| `src/discovery/sweep_attribution.rs:1542` | LeaseClass::Retained => (0, policy.retained), | fd-lease-class | prod | PORTED (private; same name) |
| `src/discovery/sweep_attribution.rs:1543` | LeaseClass::Worker => (1, 2 * policy.workers), | fd-lease-class | prod |  |
| `src/discovery/sweep_attribution.rs:1544` | LeaseClass::ImmediatePin => (2, usize::from(policy.headroom >= IMMEDIATE_FDS)), | fd-immediate,fd-lease-class | prod | PORTED (private; same name) |
| `src/discovery/sweep_attribution.rs:1545` | LeaseClass::ImmediateIo => (3, usize::from(policy.headroom >= IMMEDIATE_FDS) * 2), | fd-immediate,fd-lease-class | prod | PORTED (private; same name) |
| `src/discovery/sweep_attribution.rs:1550` | .ok_or_else(\|\| FD_RESOURCE_REASON.to_string())?; | fd-resource-reason | prod |  |
| `src/discovery/sweep_attribution.rs:1560` | assert!(total <= policy.reserved() + custody); | fd-reserved | prod | PORTED (private; same name) |
| `src/discovery/sweep_attribution.rs:1562` | Ok(FdLease { | fd-lease | prod | PORTED (`lease::FdLease`; same expect text) |
| `src/discovery/sweep_attribution.rs:1566` | immediate_io: matches!(class, LeaseClass::ImmediateIo), | fd-lease-class | prod | PORTED (private; same name) |
| `src/discovery/sweep_attribution.rs:1570` | pub(crate) fn batch(&self) -> IoResources { | fd-io-resources,fd-lease-methods | prod | PORTED (same names) |
| `src/discovery/sweep_attribution.rs:1571` | IoResources { | fd-io-resources | prod | PORTED (same names) |
| `src/discovery/sweep_attribution.rs:1576` | pub(crate) fn immediate(&self) -> IoResources { | fd-io-resources,fd-lease-methods | prod |  |
| `src/discovery/sweep_attribution.rs:1577` | IoResources { | fd-io-resources | prod |  |
| `src/discovery/sweep_attribution.rs:1596` | pub(crate) struct FdLease { | fd-lease | prod | PORTED (`lease::FdLease`; same expect text) |
| `src/discovery/sweep_attribution.rs:1597` | owner: ReservationOwner, | fd-reservation | prod | PORTED (`lease::FdLease`; same expect text) |
| `src/discovery/sweep_attribution.rs:1604` | pub(crate) struct ProofPools<'p> { | fd-proof-pools | prod | STAYS (pool routing stays; reads the flag via `is_immediate_io()`) |
| `src/discovery/sweep_attribution.rs:1605` | pub batch: Option<&'p ProofStatPool>, | fd-proof-pool | prod | PORTED (`lease::IoResources::*`) |
| `src/discovery/sweep_attribution.rs:1606` | pub immediate: Option<&'p ProofStatPool>, | fd-proof-pool | prod | STAYS (pool routing stays; reads the flag via `is_immediate_io()`) |
| `src/discovery/sweep_attribution.rs:1609` | impl<'p> ProofPools<'p> { | fd-proof-pools | prod | STAYS (pool routing stays; reads the flag via `is_immediate_io()`) |
| `src/discovery/sweep_attribution.rs:1610` | fn for_lease(self, lease: Option<&FdLease>) -> Option<&'p ProofStatPool> { | fd-lease,fd-lease-for,fd-lease-ident,fd-proof-pool | prod | STAYS (pool routing stays; reads the flag via `is_immediate_io()`) |
| `src/discovery/sweep_attribution.rs:1611` | if lease.is_some_and(\|lease\| lease.immediate_io) { | fd-lease-ident | prod | STAYS (pool routing stays; reads the flag via `is_immediate_io()`) |
| `src/discovery/sweep_attribution.rs:1619` | impl Drop for FdLease { | fd-lease | prod |  |
| `src/discovery/sweep_attribution.rs:1638` | pub(crate) struct IoResources { | fd-io-resources | prod | PORTED (`lease::IoResources::*`) |
| `src/discovery/sweep_attribution.rs:1639` | owner: ReservationOwner, | fd-reservation | prod | PORTED (`lease::IoResources::*`) |
| `src/discovery/sweep_attribution.rs:1643` | impl IoResources { | fd-io-resources | prod | PORTED (`lease::IoResources::*`) |
| `src/discovery/sweep_attribution.rs:1644` | pub(crate) fn same_owner(&self, owner: &ReservationOwner) -> bool { | fd-lease-methods,fd-reservation | prod | PORTED (`lease::IoResources::*`) |
| `src/discovery/sweep_attribution.rs:1647` | pub(crate) fn pin(&self) -> Result<FdLease, String> { | fd-lease,fd-lease-methods | prod | PORTED (`lease::IoResources::*`) |
| `src/discovery/sweep_attribution.rs:1650` | LeaseClass::ImmediatePin | fd-lease-class | prod | PORTED (`lease::IoResources::*`) |
| `src/discovery/sweep_attribution.rs:1652` | LeaseClass::Retained | fd-lease-class | prod | PORTED (`lease::IoResources::*`) |
| `src/discovery/sweep_attribution.rs:1657` | pub(crate) fn transient(&self) -> Result<FdLease, String> { | fd-lease,fd-lease-methods | prod | PORTED (`lease::IoResources::*`) |
| `src/discovery/sweep_attribution.rs:1660` | LeaseClass::ImmediateIo | fd-lease-class | prod | SERVED (type re-point; calls unchanged) |
| `src/discovery/sweep_attribution.rs:1662` | LeaseClass::Worker | fd-lease-class | prod |  |
| `src/discovery/sweep_attribution.rs:1670` | pub(crate) struct ReservedPin<P> { | fd-reserved-pin | prod | STAYS (holder stays; the inner lease re-points per the `FdLease` rows) |
| `src/discovery/sweep_attribution.rs:1672` | pub _lease: Option<FdLease>, | fd-lease | prod | SERVED (type re-point; calls unchanged) |
| `src/discovery/sweep_attribution.rs:1678` | pub pin: ReservedPin<P>, | fd-reserved-pin | prod | STAYS (holder stays; the inner lease re-points per the `FdLease` rows) |
| `src/discovery/sweep_attribution.rs:1717` | lease: Option<FdLease>, | fd-lease,fd-lease-ident | prod | SERVED (type re-point; calls unchanged) |
| `src/discovery/sweep_attribution.rs:1720` | drop(lease); | fd-lease-ident | prod | SERVED (type re-point; calls unchanged) |
| `src/discovery/sweep_attribution.rs:1768` | resources: Option<&IoResources>, | fd-io-resources | prod | SERVED (type re-point; calls unchanged) |
| `src/discovery/sweep_attribution.rs:1773` | let lease = match resources.map(IoResources::transient).transpose() { | fd-io-resources,fd-lease-ident | prod | SERVED (type re-point; calls unchanged) |
| `src/discovery/sweep_attribution.rs:1774` | Ok(lease) => lease, | fd-lease-ident | prod | SERVED (type re-point; calls unchanged) |
| `src/discovery/sweep_attribution.rs:1786` | io.mapped_files_reserved(pid, ranges, lease) | fd-lease-ident | prod | SERVED (type re-point; calls unchanged) |
| `src/discovery/sweep_attribution.rs:1843` | resources: &IoResources, | fd-io-resources | prod |  |
| `src/discovery/sweep_attribution.rs:1894` | resources: Option<&IoResources>, | fd-io-resources | prod | SERVED (type re-point; calls unchanged) |
| `src/discovery/sweep_attribution.rs:1901` | .map(IoResources::transient) | fd-io-resources | prod | SERVED (type re-point; calls unchanged) |
| `src/discovery/sweep_attribution.rs:1904` | let lease = resources | fd-lease-ident | prod | SERVED (type re-point; calls unchanged) |
| `src/discovery/sweep_attribution.rs:1905` | .map(IoResources::pin) | fd-io-resources | prod | SERVED (type re-point; calls unchanged) |
| `src/discovery/sweep_attribution.rs:1910` | .map(\|pin\| ReservedPin { pin, _lease: lease }) | fd-lease-ident,fd-reserved-pin | prod | SERVED (type re-point; calls unchanged) |
| `src/discovery/sweep_attribution.rs:1968` | resources: Option<&IoResources>, | fd-io-resources | prod | SERVED (type re-point; calls unchanged) |
| `src/discovery/sweep_attribution.rs:1975` | let _transient = match resources.map(IoResources::transient).transpose() { | fd-io-resources | prod | SERVED (type re-point; calls unchanged) |
| `src/discovery/sweep_attribution.rs:1976` | Ok(lease) => lease, | fd-lease-ident | prod | SERVED (type re-point; calls unchanged) |
| `src/discovery/sweep_attribution.rs:2039` | resources: Option<&IoResources>, | fd-io-resources | prod | SERVED (type re-point; calls unchanged) |
| `src/discovery/sweep_attribution.rs:2101` | pools: ProofPools<'p>, | fd-proof-pools | prod | STAYS (pool routing stays; reads the flag via `is_immediate_io()`) |
| `src/discovery/sweep_attribution.rs:2112` | minter: Option<ReservedPin<Arc<crate::process::PidPin>>>, | fd-reserved-pin | prod | STAYS (holder stays; the inner lease re-points per the `FdLease` rows) |
| `src/discovery/sweep_attribution.rs:2119` | handed_minter: Option<ReservedPin<Arc<crate::process::PidPin>>>, | fd-reserved-pin | prod | STAYS (holder stays; the inner lease re-points per the `FdLease` rows) |
| `src/discovery/sweep_attribution.rs:2125` | member_owner: ReservationOwner, | fd-reservation | prod | SERVED (type re-point) |
| `src/discovery/sweep_attribution.rs:2139` | fn member_owner() -> ReservationOwner { | fd-reservation | prod | SERVED (type re-point) |
| `src/discovery/sweep_attribution.rs:2144` | ReservationOwner::new(SegmentPolicy { | fd-new,fd-reservation,fd-segment-policy | prod | SHAPE (build `LeasePolicy` from the fields + `IMMEDIATE_FDS`) |
| `src/discovery/sweep_attribution.rs:2219` | lease: Option<FdLease>, | fd-lease,fd-lease-ident | prod | SERVED (type re-point; calls unchanged) |
| `src/discovery/sweep_attribution.rs:2230` | drop(self.lease.take()); | fd-lease-ident | prod | SERVED (type re-point; calls unchanged) |
| `src/discovery/sweep_attribution.rs:2239` | impl RangeStat for HeldMapFiles { | fd-range-stat | prod | STAYS (lease-gated stat path) |
| `src/discovery/sweep_attribution.rs:2262` | fn held(&mut self, pid: u32, lease: Option<FdLease>) -> Result<Arc<HeldMapFiles>, String> { | fd-lease,fd-lease-ident | prod | SERVED (type re-point; calls unchanged) |
| `src/discovery/sweep_attribution.rs:2272` | lease, | fd-lease-ident | prod | SERVED (type re-point; calls unchanged) |
| `src/discovery/sweep_attribution.rs:2304` | pub(crate) fn with_pool(pool: Option<&ProofStatPool>) -> OsConfirmIo<'_> { | fd-proof-pool | prod | STAYS (pool routing stays; reads the flag via `is_immediate_io()`) |
| `src/discovery/sweep_attribution.rs:2305` | Self::with_pools(ProofPools { | fd-proof-pools | prod | STAYS (pool routing stays; reads the flag via `is_immediate_io()`) |
| `src/discovery/sweep_attribution.rs:2311` | pub(crate) fn with_pools(pools: ProofPools<'_>) -> OsConfirmIo<'_> { | fd-proof-pools | prod | STAYS (pool routing stays; reads the flag via `is_immediate_io()`) |
| `src/discovery/sweep_attribution.rs:2334` | self.handed_minter = Some(ReservedPin { | fd-reserved-pin | prod | STAYS (holder stays; the inner lease re-points per the `FdLease` rows) |
| `src/discovery/sweep_attribution.rs:2394` | lease: Option<FdLease>, | fd-lease,fd-lease-ident | prod | SERVED (type re-point; calls unchanged) |
| `src/discovery/sweep_attribution.rs:2402` | drop(lease); | fd-lease-ident | prod | SERVED (type re-point; calls unchanged) |
| `src/discovery/sweep_attribution.rs:2408` | let pool = self.pools.for_lease(lease.as_ref()); | fd-lease-for,fd-lease-ident | prod | STAYS (pool routing) |
| `src/discovery/sweep_attribution.rs:2409` | let result = match self.held(pid, lease) { | fd-lease-ident | prod | SERVED (type re-point; calls unchanged) |
| `src/discovery/sweep_attribution.rs:2410` | Ok(dir) => stat_batch(pool, dir, ranges), | fd-stat-batch | prod | STAYS (lease-gated stat path) |
| `src/discovery/sweep_attribution.rs:2500` | let lease = match self.member_owner.batch().pin() { | fd-batch-call,fd-lease-ident,fd-pin-call | prod | SERVED (type re-point; calls unchanged) |
| `src/discovery/sweep_attribution.rs:2501` | Ok(lease) => lease, | fd-lease-ident | prod |  |
| `src/discovery/sweep_attribution.rs:2512` | self.minter = Some(ReservedPin { | fd-reserved-pin | prod | STAYS (holder stays; the inner lease re-points per the `FdLease` rows) |
| `src/discovery/sweep_attribution.rs:2514` | _lease: Some(lease), | fd-lease-ident | prod | SERVED (type re-point; calls unchanged) |
| `src/discovery/sweep_attribution.rs:2633` | pub pool: Option<&'p ProofStatPool>, | fd-proof-pool | prod | STAYS (pool routing stays; reads the flag via `is_immediate_io()`) |
| `src/discovery/sweep_attribution_tests.rs:2716` | for threads in 1..=MAX_PROOF_STAT_THREADS { | fd-max-proof-threads | test |  |
| `src/discovery/sweep_attribution_tests.rs:2717` | ProofStatPool::scoped(threads, \|pool\| { | fd-proof-pool | test |  |
| `src/discovery/sweep_attribution_tests.rs:2719` | crate::discovery::proof_stats::stat_batch(pool, source.clone(), &ranges), | fd-stat-batch | test |  |
| `src/discovery/sweep_attribution_tests.rs:2871` | impl RangeStat for SeamStat { | fd-range-stat | test |  |
| `src/discovery/sweep_attribution_tests.rs:2891` | pool: Option<&'p ProofStatPool>, | fd-proof-pool | test |  |
| `src/discovery/sweep_attribution_tests.rs:2903` | crate::discovery::proof_stats::stat_batch(self.pool, self.source.clone(), ranges) | fd-stat-batch | test |  |
| `src/discovery/sweep_attribution_tests.rs:3008` | let run = \|pool: Option<&ProofStatPool>, ceiling: u64\| { | fd-proof-pool | test |  |
| `src/discovery/sweep_attribution_tests.rs:3046` | for threads in 1..=MAX_PROOF_STAT_THREADS { | fd-max-proof-threads | test |  |
| `src/discovery/sweep_attribution_tests.rs:3047` | ProofStatPool::scoped(threads, \|pool\| { | fd-proof-pool | test |  |
| `src/discovery/sweep_attribution_tests.rs:3061` | pool: Option<&'p ProofStatPool>, | fd-proof-pool | test |  |
| `src/discovery/sweep_attribution_tests.rs:3119` | let pass = \|pool: Option<&ProofStatPool>, ceiling: u64\| { | fd-proof-pool | test |  |
| `src/discovery/sweep_attribution_tests.rs:3150` | for threads in 1..=MAX_PROOF_STAT_THREADS { | fd-max-proof-threads | test |  |
| `src/discovery/sweep_attribution_tests.rs:3151` | ProofStatPool::scoped(threads, \|pool\| { | fd-proof-pool | test |  |
| `src/discovery/sweep_attribution_tests.rs:3768` | let owner = ReservationOwner::for_examined(SegmentPolicy::from_headroom(10, 0, 0), 0); | fd-for-examined,fd-from-headroom,fd-reservation,fd-segment-policy | test |  |
| `src/discovery/sweep_attribution_tests.rs:3771` | .reconcile(SegmentPolicy::from_headroom(6, 1, 1)) | fd-from-headroom,fd-segment-policy | test |  |
| `src/discovery/sweep_attribution_tests.rs:4377` | let owner = ReservationOwner::for_examined(SegmentPolicy::from_headroom(10, 0, 0), 0); | fd-for-examined,fd-from-headroom,fd-reservation,fd-segment-policy | test |  |
| `src/discovery/sweep_attribution_tests.rs:4380` | .reconcile(SegmentPolicy::from_headroom(6, 1, 1)) | fd-from-headroom,fd-segment-policy | test |  |
| `src/discovery/sweep_attribution_tests.rs:8295` | let policy = SegmentPolicy::from_headroom(3, 4, 1); | fd-from-headroom,fd-segment-policy | test |  |
| `src/discovery/sweep_attribution_tests.rs:8296` | let owner = ReservationOwner::new(policy); | fd-new,fd-reservation | test |  |
| `src/discovery/sweep_attribution_tests.rs:8437` | let policy = SegmentPolicy::from_headroom(headroom, 4, 100); | fd-from-headroom,fd-segment-policy | test |  |
| `src/discovery/sweep_attribution_tests.rs:8439` | let owner = ReservationOwner::new(policy); | fd-new,fd-reservation | test |  |
| `src/discovery/sweep_attribution_tests.rs:8462` | let policy = SegmentPolicy::from_headroom(usize::MAX, usize::MAX, 2); | fd-from-headroom,fd-segment-policy | test |  |
| `src/discovery/sweep_attribution_tests.rs:8464` | assert_eq!(ReservationOwner::new(policy).state_for_test().3, 9); | fd-new,fd-reservation | test |  |
| `src/discovery/sweep_attribution_tests.rs:8469` | let policy = SegmentPolicy::from_headroom(10, 0, 0); | fd-from-headroom,fd-segment-policy | test |  |
| `src/discovery/sweep_attribution_tests.rs:8470` | let owner = ReservationOwner::for_examined(policy, 2); | fd-for-examined,fd-reservation | test |  |
| `src/discovery/sweep_attribution_tests.rs:8471` | assert_eq!(owner.examined_capacity(), 2); | fd-capacity-call | test |  |
| `src/discovery/sweep_attribution_tests.rs:8472` | let first = owner.examined().unwrap(); | fd-examined-call | test |  |
| `src/discovery/sweep_attribution_tests.rs:8475` | let second = sibling.examined().unwrap(); | fd-examined-call | test |  |
| `src/discovery/sweep_attribution_tests.rs:8477` | assert!(owner.examined().is_err(), "cap multiplied by owner clones"); | fd-examined-call | test |  |
| `src/discovery/sweep_attribution_tests.rs:8494` | assert_eq!(census_allowance(100, entries(), 4, \|\| true).unwrap(), 34); | fd-census-allowance | test |  |
| `src/discovery/sweep_attribution_tests.rs:8495` | assert_eq!(census_allowance(64, entries(), 4, \|\| true).unwrap(), 0); | fd-census-allowance | test |  |
| `src/discovery/sweep_attribution_tests.rs:8497` | census_allowance(100, entries(), 3, \|\| true).unwrap_err(), | fd-census-allowance | test |  |
| `src/discovery/sweep_attribution_tests.rs:8498` | FD_CENSUS_REASON | fd-census-reason | test |  |
| `src/discovery/sweep_attribution_tests.rs:8501` | census_allowance(100, [Ok(()), Err(())].into_iter(), 4, \|\| true).unwrap_err(), | fd-census-allowance | test |  |
| `src/discovery/sweep_attribution_tests.rs:8502` | FD_CENSUS_REASON | fd-census-reason | test |  |
| `src/discovery/sweep_attribution_tests.rs:8506` | census_allowance(100, entries(), 4, \|\| { | fd-census-allowance | test |  |
| `src/discovery/sweep_attribution_tests.rs:8514` | census_allowance(100, entries(), 4, \|\| false).is_err(), | fd-census-allowance | test |  |
| `src/discovery/sweep_attribution_tests.rs:8517` | assert!(census_allowance(100, std::iter::empty::<Result<(), ()>>(), 4, \|\| true).is_err()); | fd-census-allowance | test |  |
| `src/discovery/sweep_attribution_tests.rs:8520` | match SegmentPolicy::try_snapshot(0, 0) { | fd-segment-policy | test |  |
| `src/discovery/sweep_attribution_tests.rs:8522` | Err(reason) => assert_eq!(reason, FD_CENSUS_REASON), | fd-census-reason | test |  |
| `src/discovery/sweep_attribution_tests.rs:8554` | assert_eq!(CensusError::Timeout.to_string(), FD_CENSUS_REASON); | fd-census-reason | test |  |
| `src/discovery/sweep_attribution_tests.rs:8569` | let owner = ReservationOwner::for_examined(SegmentPolicy::from_headroom(10, 0, 0), 2); | fd-for-examined,fd-from-headroom,fd-reservation,fd-segment-policy | test |  |
| `src/discovery/sweep_attribution_tests.rs:8570` | let hold = owner.examined().unwrap(); | fd-examined-call | test |  |
| `src/discovery/sweep_attribution_tests.rs:8574` | let fresh = SegmentPolicy::from_headroom(6, 1, 1); | fd-from-headroom,fd-segment-policy | test |  |
| `src/discovery/sweep_attribution_tests.rs:8588` | owner.examined().is_err(), | fd-examined-call | test |  |
| `src/discovery/sweep_attribution_tests.rs:8609` | let policy = SegmentPolicy::from_headroom(3, 4, 2); | fd-from-headroom,fd-segment-policy | test |  |
| `src/discovery/sweep_attribution_tests.rs:8610` | let owner = ReservationOwner::new(policy); | fd-new,fd-reservation | test |  |
| `src/doctor.rs:153` | const CAP_SYS_PTRACE_BIT: u32 = 19; | cap-bit | prod | SHAPE (numbers re-point to the crate consts; the diagnosis table stays) |
| `src/doctor.rs:154` | const CAP_SYS_ADMIN_BIT: u32 = 21; | cap-bit | prod | SHAPE (numbers re-point to the crate consts; the diagnosis table stays) |
| `src/doctor.rs:157` | const CAP_BITS: [(u32, &str); 6] = [ | cap-bits-table | prod | SHAPE (numbers re-point to the crate consts; the diagnosis table stays) |
| `src/doctor.rs:159` | (CAP_SYS_PTRACE_BIT, "CAP_SYS_PTRACE"), | cap-bit,cap-ptrace-wd | prod | SHAPE (numbers re-point to the crate consts; the diagnosis table stays) |
| `src/doctor.rs:160` | (CAP_SYS_ADMIN_BIT, "CAP_SYS_ADMIN"), | cap-admin-doc,cap-bit | prod | SHAPE (numbers re-point to the crate consts; the diagnosis table stays) |
| `src/doctor.rs:184` | let held = \|bit: u32\| read_cap_eff().is_ok_and(\|mask\| mask & (1u64 << bit) != 0); | cap-read-doctor | prod | STAYS (doctor glue) |
| `src/doctor.rs:189` | paranoid_check(held(CAP_SYS_ADMIN_BIT), host.is_ok()), | cap-bit | prod | STAYS (doctor glue) |
| `src/doctor.rs:194` | "same-uid non-descendants need CAP_SYS_PTRACE", | cap-ptrace-wd | prod | STAYS (doctor glue) |
| `src/doctor.rs:197` | capability: "CAP_SYS_PTRACE", | cap-ptrace-wd | prod | STAYS (doctor glue) |
| `src/doctor.rs:199` | held: held(CAP_SYS_PTRACE_BIT), | cap-bit | prod | STAYS (doctor glue) |
| `src/doctor.rs:206` | user_namespace_check(crate::userns::observer()), | userns-path | prod | SERVED (type re-point; cause text stays) |
| `src/doctor.rs:529` | fn user_namespace_check(numbering: &crate::userns::ObserverUserNs) -> Check { | userns-enum,userns-path | prod | SERVED (type re-point; cause text stays) |
| `src/doctor.rs:532` | ObserverUserNs::Initial => { | userns-enum | prod | SERVED (type re-point; cause text stays) |
| `src/doctor.rs:535` | ObserverUserNs::Nested => Status::Fail(crate::userns::CAUSE_LINE.to_string()), | userns-cause-line,userns-enum,userns-path | prod | SERVED (type re-point; cause text stays) |
| `src/doctor.rs:536` | ObserverUserNs::Unknown(reason) => Status::Warn(format!( | userns-enum | prod | SERVED (type re-point; cause text stays) |
| `src/doctor.rs:717` | "uprobes need CAP_SYS_ADMIN on this host", | cap-admin-doc | prod | STAYS (message text) |
| `src/doctor.rs:720` | capability: "CAP_SYS_ADMIN", | cap-admin-doc | prod | STAYS (message text) |
| `src/doctor.rs:734` | CAP_SYS_ADMIN for the singles fallback" | cap-admin-doc | prod | STAYS (message text) |
| `src/doctor.rs:738` | "{v} - refuses perf_event_open without CAP_SYS_ADMIN (CAP_PERFMON does \\ | cap-admin-doc | prod | STAYS (message text) |
| `src/doctor.rs:759` | fn decode_caps(mask: u64) -> Vec<&'static str> { | cap-decode | prod | STAYS (diagnosis vocabulary) |
| `src/doctor.rs:760` | let mut names: Vec<&'static str> = CAP_BITS | cap-bits-table | prod | STAYS (diagnosis vocabulary) |
| `src/doctor.rs:769` | fn read_cap_eff() -> Result<u64, String> { | cap-read-doctor | prod | STAYS (snapshot + `String` shell stay; parse core OUT→procfs) |
| `src/doctor.rs:770` | if let Some(mask) = crate::caps::invoking_effective() { | cap-invoking,caps-path | prod | STAYS (snapshot + `String` shell stay; parse core OUT→procfs) |
| `src/doctor.rs:941` | status: capabilities_status(read_cap_eff(), crate::userns::in_init_user_ns()), | cap-read-doctor,userns-init,userns-path | prod | STAYS (doctor rows) |
| `src/doctor.rs:966` | if init_user_ns == Some(false) \|\| mask & (1u64 << CAP_SYS_ADMIN_BIT) == 0 { | cap-bit | prod | STAYS (diagnosis vocabulary) |
| `src/doctor.rs:969` | mask \| (1u64 << CAP_BPF_BIT) \| (1u64 << CAP_PERFMON_BIT) \| (1u64 << CAP_CHECKPOINT_RESTORE_BIT) | cap-bit | prod | STAYS (doctor glue) |
| `src/doctor.rs:980` | && mask & (1u64 << CAP_SYS_ADMIN_BIT) != 0 | cap-bit | prod | STAYS (diagnosis vocabulary) |
| `src/doctor.rs:981` | && [CAP_BPF_BIT, CAP_PERFMON_BIT, CAP_CHECKPOINT_RESTORE_BIT] | cap-bit | prod | STAYS (doctor glue) |
| `src/doctor.rs:989` | crate::process_access::probe_check() | label-path | prod | STAYS (doctor/gap vocabulary) |
| `src/doctor.rs:1005` | let recipe = crate::caps::setcap_command(binary); | cap-setcap,caps-path | prod | STAYS (doctor rows) |
| `src/doctor.rs:1007` | crate::caps::missing_for_live(live_mask_with_admin_cover(mask, init_user_ns)); | cap-missing-live,caps-path | prod | STAYS (doctor rows) |
| `src/doctor.rs:1020` | let read = read_cap_eff(); | cap-read-doctor | prod | STAYS (doctor rows) |
| `src/doctor.rs:1021` | let init_user_ns = crate::userns::in_init_user_ns(); | userns-init,userns-path | prod | STAYS (doctor rows) |
| `src/doctor.rs:1025` | setcap_status(read, &crate::caps::current_binary(), init_user_ns) | cap-current-bin,caps-path | prod | STAYS (doctor rows) |
| `src/doctor.rs:1079` | crate::userns::NEXT_STEP | userns-next,userns-path | prod | STAYS (message text) |
| `src/doctor.rs:1083` | crate::caps::missing_for_live(live_mask_with_admin_cover(mask, init_user_ns)); | cap-missing-live,caps-path | prod | STAYS (doctor rows) |
| `src/doctor.rs:1109` | const FILE_LEARNING_NEEDS_ADMIN: &str = "needs CAP_SYS_ADMIN"; | cap-admin-doc | prod | STAYS (message text) |
| `src/doctor.rs:1114` | status: file_learning_status(read_cap_eff(), crate::userns::in_init_user_ns()), | cap-read-doctor,userns-init,userns-path | prod | STAYS (doctor rows) |
| `src/doctor.rs:1127` | Ok(mask) if mask & (1u64 << CAP_SYS_ADMIN_BIT) != 0 => { | cap-bit | prod | STAYS (diagnosis vocabulary) |
| `src/doctor.rs:1154` | let names = decode_caps(mask); | cap-decode | prod | STAYS (diagnosis vocabulary) |
| `src/doctor.rs:1156` | crate::caps::missing_for_live(live_mask_with_admin_cover(mask, init_user_ns)); | cap-missing-live,caps-path | prod | STAYS (doctor rows) |
| `src/doctor.rs:1161` | " (sufficient: CAP_SYS_ADMIN covers BPF, perf and checkpoint/restore; \\ | cap-admin-doc | prod | STAYS (message text) |
| `src/doctor.rs:1174` | .map(\|cap\| crate::caps::needs_line(cap)) | cap-needs,caps-path | prod | STAYS (doctor rows) |
| `src/doctor.rs:1293` | &crate::caps::current_binary(), | cap-current-bin,caps-path | prod | STAYS (doctor rows) |
| `src/doctor.rs:1861` | name == crate::process_access::CHECK_NAME | label-check-name,label-path | prod | STAYS (doctor/gap vocabulary) |
| `src/doctor.rs:2098` | crate::render::escape_controls(&crate::caps::current_binary()), | cap-current-bin,caps-path | prod | STAYS (doctor rows) |
| `src/doctor.rs:2206` | crate::userns::NEXT_STEP.to_string() | userns-next,userns-path | prod | STAYS (message text) |
| `src/doctor.rs:2285` | return crate::process_access::FIX.into(); | label-fix,label-path | prod | STAYS (doctor/gap vocabulary) |
| `src/doctor.rs:2394` | let _ = writeln!(out, "cause: {}", crate::userns::CAUSE_LINE); | userns-cause-line,userns-path | prod | STAYS (message text) |
| `src/doctor/tests.rs:34` | crate::caps::read_effective().unwrap_or(0), | cap-read-eff,caps-path | test |  |
| `src/doctor/tests.rs:35` | &crate::caps::current_binary(), | cap-current-bin,caps-path | test |  |
| `src/doctor/tests.rs:36` | crate::userns::in_init_user_ns(), | userns-init,userns-path | test |  |
| `src/doctor/tests/lanes.rs:127` | std::fs::read_dir("/proc/self/fd") | fd-self-fd | test |  |
| `src/doctor/tests/output.rs:352` | detected.push(user_namespace_check(&ObserverUserNs::Nested)); | userns-enum | test |  |
| `src/doctor/tests/output.rs:354` | let cause = format!("cause: {}", crate::userns::CAUSE_LINE); | userns-cause-line,userns-path | test |  |
| `src/doctor/tests/output.rs:372` | next.contains(crate::userns::NEXT_STEP), | userns-next,userns-path | test |  |
| `src/doctor/tests/output.rs:385` | assert!(verbose.contains(crate::userns::CAUSE_LINE), "{verbose}"); | userns-cause-line,userns-path | test |  |
| `src/doctor/tests/output.rs:391` | (ObserverUserNs::Initial, false), | userns-enum | test |  |
| `src/doctor/tests/output.rs:392` | (ObserverUserNs::Unknown("probe withheld".to_string()), true), | userns-enum | test |  |
| `src/doctor/tests/output.rs:417` | let checks = vec![user_namespace_check(&ObserverUserNs::Nested)]; | userns-enum | test |  |
| `src/doctor/tests/output.rs:420` | text.contains(&format!("cause: {}", crate::userns::CAUSE_LINE)), | userns-cause-line,userns-path | test |  |
| `src/doctor/tests/output.rs:428` | assert!(next.contains(crate::userns::NEXT_STEP), "{text}"); | userns-next,userns-path | test |  |
| `src/doctor/tests/output.rs:438` | for cap in &crate::caps::MINIMAL_LIVE { | cap-minimal,caps-path | test |  |
| `src/doctor/tests/output.rs:439` | assert!(detail.contains(&crate::caps::needs_line(cap)), "{detail}"); | cap-needs,caps-path | test |  |
| `src/doctor/tests/output.rs:460` | let mask = (1u64 << caps::CAP_SYS_ADMIN_BIT) | cap-bit,caps-path | test |  |
| `src/doctor/tests/output.rs:461` | \| (1u64 << caps::CAP_DAC_READ_SEARCH_BIT) | cap-bit,caps-path | test |  |
| `src/doctor/tests/output.rs:462` | \| (1u64 << caps::CAP_SYS_PTRACE_BIT); | cap-bit,caps-path | test |  |
| `src/doctor/tests/output.rs:477` | let cap = caps::MINIMAL_LIVE | cap-minimal,caps-path | test |  |
| `src/doctor/tests/output.rs:481` | caps::needs_line(cap) | cap-needs,caps-path | test |  |
| `src/doctor/tests/output.rs:483` | let Status::Warn(detail) = capabilities_status(Ok(1u64 << caps::CAP_SYS_ADMIN_BIT), Some(true)) | cap-bit,caps-path | test |  |
| `src/doctor/tests/output.rs:488` | detail.contains(&needs(caps::CAP_DAC_READ_SEARCH_BIT)), | cap-bit,caps-path | test |  |
| `src/doctor/tests/output.rs:492` | detail.contains(&needs(caps::CAP_SYS_PTRACE_BIT)), | cap-bit,caps-path | test |  |
| `src/doctor/tests/output.rs:504` | let full = caps::minimal_live_mask(); | cap-minimal-mask,caps-path | test |  |
| `src/doctor/tests/output.rs:513` | for cap in &caps::MINIMAL_LIVE { | cap-minimal,caps-path | test |  |
| `src/doctor/tests/output.rs:518` | assert!(detail.contains(&caps::needs_line(cap)), "{detail}"); | cap-needs,caps-path | test |  |
| `src/doctor/tests/output.rs:519` | for other in &caps::MINIMAL_LIVE { | cap-minimal,caps-path | test |  |
| `src/doctor/tests/output.rs:521` | assert!(!detail.contains(&caps::needs_line(other)), "{detail}"); | cap-needs,caps-path | test |  |
| `src/doctor/tests/output.rs:532` | let recipe = caps::setcap_command(binary); | cap-setcap,caps-path | test |  |
| `src/doctor/tests/output.rs:534` | setcap_status(Ok(caps::minimal_live_mask()), binary, Some(true)), | cap-minimal-mask,caps-path | test |  |
| `src/doctor/tests/output.rs:544` | for cap in &caps::MINIMAL_LIVE { | cap-minimal,caps-path | test |  |
| `src/doctor/tests/output.rs:560` | let mask = (1u64 << caps::CAP_SYS_ADMIN_BIT) | cap-bit,caps-path | test |  |
| `src/doctor/tests/output.rs:561` | \| (1u64 << caps::CAP_DAC_READ_SEARCH_BIT) | cap-bit,caps-path | test |  |
| `src/doctor/tests/output.rs:562` | \| (1u64 << caps::CAP_SYS_PTRACE_BIT); | cap-bit,caps-path | test |  |
| `src/doctor/tests/output.rs:565` | Status::Ok(caps::setcap_command(binary)) | cap-setcap,caps-path | test |  |
| `src/doctor/tests/output.rs:568` | setcap_status(Ok(1u64 << caps::CAP_SYS_ADMIN_BIT), binary, Some(true)) | cap-bit,caps-path | test |  |
| `src/doctor/tests/output.rs:595` | container_flags_status(Ok(crate::caps::minimal_live_mask()), Some(true)) | cap-minimal-mask,caps-path | test |  |
| `src/doctor/tests/output.rs:602` | let admin = (1u64 << crate::caps::CAP_SYS_ADMIN_BIT) | cap-bit,caps-path | test |  |
| `src/doctor/tests/output.rs:603` | \| (1u64 << crate::caps::CAP_DAC_READ_SEARCH_BIT) | cap-bit,caps-path | test |  |
| `src/doctor/tests/output.rs:604` | \| (1u64 << crate::caps::CAP_SYS_PTRACE_BIT); | cap-bit,caps-path | test |  |
| `src/doctor/tests/output.rs:616` | container_flags_status(Ok(crate::caps::minimal_live_mask()), Some(true)) | cap-minimal-mask,caps-path | test |  |
| `src/doctor/tests/output.rs:662` | file_learning_status(Ok(1u64 << caps::CAP_SYS_ADMIN_BIT), Some(true)), | cap-bit,caps-path | test |  |
| `src/doctor/tests/output.rs:666` | file_learning_status(Ok(caps::minimal_live_mask()), Some(true)), | cap-minimal-mask,caps-path | test |  |
| `src/doctor/tests/output.rs:682` | let covered = (1u64 << caps::CAP_SYS_ADMIN_BIT) | cap-bit,caps-path | test |  |
| `src/doctor/tests/output.rs:683` | \| (1u64 << caps::CAP_DAC_READ_SEARCH_BIT) | cap-bit,caps-path | test |  |
| `src/doctor/tests/output.rs:684` | \| (1u64 << caps::CAP_SYS_PTRACE_BIT); | cap-bit,caps-path | test |  |
| `src/doctor/tests/output.rs:716` | for mask in [0, crate::caps::minimal_live_mask(), u64::MAX] { | cap-minimal-mask,caps-path | test |  |
| `src/doctor/tests/output.rs:721` | assert!(detail.contains(crate::userns::NEXT_STEP), "{detail}"); | userns-next,userns-path | test |  |
| `src/doctor/tests/output.rs:738` | file_learning_status(Ok(1u64 << caps::CAP_SYS_ADMIN_BIT), Some(false)), | cap-bit,caps-path | test |  |
| `src/doctor/tests/output.rs:742` | file_learning_status(Ok(caps::minimal_live_mask()), Some(false)), | cap-minimal-mask,caps-path | test |  |
| `src/doctor/tests/output.rs:746` | file_learning_status(Ok(1u64 << caps::CAP_SYS_ADMIN_BIT), None), | cap-bit,caps-path | test |  |
| `src/doctor/tests/output.rs:772` | status: Status::Fail(crate::userns::CAUSE_LINE.to_string()), | userns-cause-line,userns-path | test |  |
| `src/doctor/tests/output.rs:884` | let _guard = crate::caps::snapshot_test_guard(); | cap-snapshot-guard,caps-path | test |  |
| `src/doctor/tests/output.rs:885` | crate::caps::clear_invoking_effective_for_test(); | cap-clear-invoking,caps-path | test |  |
| `src/doctor/tests/output.rs:886` | crate::caps::set_invoking_effective(0xdeadbeef); | cap-set-invoking,caps-path | test |  |
| `src/doctor/tests/output.rs:887` | assert_eq!(read_cap_eff(), Ok(0xdeadbeef)); | cap-read-doctor | test |  |
| `src/doctor/tests/output.rs:888` | crate::caps::clear_invoking_effective_for_test(); | cap-clear-invoking,caps-path | test |  |
| `src/doctor/tests/output.rs:889` | assert_ne!(read_cap_eff().ok(), Some(0xdeadbeef)); | cap-read-doctor | test |  |
| `src/doctor/tests/report.rs:355` | Some(libc::EMFILE), | fd-emfile | test |  |
| `src/doctor/tests/report.rs:838` | decode_caps(mask), | cap-decode | test |  |
| `src/doctor/tests/report.rs:841` | assert!(CAP_BITS.contains(&(2, "CAP_DAC_READ_SEARCH"))); | cap-bits-table | test |  |
| `src/doctor/tests/report.rs:842` | assert!(!CAP_BITS.iter().any(\|(_, name)\| *name == "CAP_SYS_RESOURCE")); | cap-bits-table | test |  |
| `src/doctor/tests/report.rs:843` | assert!(decode_caps(0).is_empty()); | cap-decode | test |  |
| `src/doctor/tests/report.rs:845` | assert!(decode_caps(1u64 << 12).is_empty()); | cap-decode | test |  |
| `src/fanotify/tests.rs:200` | if let Ok(entries) = std::fs::read_dir("/proc/self/fd") { | fd-self-fd | test |  |
| `src/fanotify/tests.rs:262` | rlim_cur: 0, | rlimit-cur | test |  |
| `src/fanotify/tests.rs:263` | rlim_max: 0, | rlimit-max | test |  |
| `src/fanotify/tests.rs:266` | let floor: libc::c_int = if unsafe { libc::getrlimit(libc::RLIMIT_NOFILE, &mut lim) } == 0 { | rlimit-get,rlimit-nofile | test |  |
| `src/fanotify/tests.rs:269` | 1024u64.min(lim.rlim_cur.saturating_sub(16)) as libc::c_int | rlimit-cur | test |  |
| `src/fanotify/tests/drain.rs:859` | libc::EMFILE, | fd-emfile | test |  |
| `src/fanotify/tests/drain.rs:864` | libc::ENFILE, | fd-enfile | test |  |
| `src/fd_budget.rs:18` | pub(crate) const FD_RESERVE: u64 = 128; | fd-reserve-const | prod | STAYS (reserve constant in the app) |
| `src/fd_budget.rs:28` | pub(crate) const MAX_CONCURRENT_LIBRARY_HANDLES: usize = 1000; | fd-max-handles | prod | STAYS (reserve constant) |
| `src/fd_budget.rs:47` | pub(crate) const LIBRARY_HANDLE_BUDGET_SUBJECT: &str = "library handles"; | fd-budget-subject | prod | STAYS (message text) |
| `src/fd_budget.rs:51` | pub(crate) const LIBRARY_HANDLE_BUDGET_REASON_INITIAL: &str = "capture library-handle budget exhausted (1000 concurrent handles); remaining processes deferred to the next tick"; | fd-budget-reason | prod |  |
| `src/fd_budget.rs:52` | pub(crate) const LIBRARY_HANDLE_BUDGET_REASON_LIVE: &str = "capture library-handle budget exhausted (1000 concurrent handles); remaining new processes deferred to the next tick"; | fd-budget-reason | prod | STAYS (message text) |
| `src/fd_budget.rs:56` | pub(crate) const LIBRARY_HANDLE_BUDGET_REASON_TRUSTED: &str = "capture library-handle budget exhausted (1000 concurrent handles); trusted input object skipped permanently"; | fd-budget-reason | prod | STAYS (message text) |
| `src/fd_budget.rs:59` | pub(crate) const LIBRARY_HANDLE_BUDGET_REASON_LEARNED: &str = "capture library-handle budget exhausted (1000 concurrent handles); learned candidate deferred to the next tick"; | fd-budget-reason | prod | STAYS (message text) |
| `src/fd_budget.rs:63` | pub(crate) const LIBRARY_HANDLE_BUDGET_REASON_COUNT_MANIFEST: &str = "capture library-handle budget exhausted (1000 concurrent handles); count manifest object deferred to the next pass"; | fd-budget-reason | prod | STAYS (message text) |
| `src/fd_budget.rs:67` | pub(crate) const LIBRARY_HANDLE_BUDGET_REASON_COUNT_MANIFEST_ONESHOT: &str = "capture library-handle budget exhausted (1000 concurrent handles); count manifest object skipped: the run does not retry"; | fd-budget-reason | prod | STAYS (message text) |
| `src/fd_budget.rs:99` | pub(crate) fn nofile_startup_line(outcome: &RaiseNofileOutcome) -> String { | fd-raise-outcome,fd-startup-line | prod | STAYS (message text; takes the crate outcome) |
| `src/fd_budget.rs:135` | pub(crate) struct FdReserveTick(scopekit_hostenv::fd::FdReserveTick); | fd-tick | prod |  |
| `src/fd_budget.rs:137` | impl FdReserveTick { | fd-tick | prod | PORTED (`fd::FdReserveTick`; judgments take reserve, S2; `opened()` getter, S4) |
| `src/fd_budget.rs:140` | pub(crate) fn from_counts(open: u64, soft: u64) -> Self { | fd-tick-from | test | PORTED (`fd::FdReserveTick`; judgments take reserve, S2; `opened()` getter, S4) |
| `src/fd_budget.rs:141` | Self(scopekit_hostenv::fd::FdReserveTick::from_counts(open, soft)) | fd-tick,fd-tick-from | test |  |
| `src/fd_budget.rs:149` | pub(crate) fn sample() -> Option<Self> { | fd-tick-sample-def | prod | PORTED (`fd::FdReserveTick::sample`, `sample_in`) |
| `src/fd_budget.rs:150` | Self::sample_in(Path::new("/proc/self/fd")) | fd-self-fd,fd-tick-sample-in | prod | PORTED (`fd::FdReserveTick::sample`, `sample_in`) |
| `src/fd_budget.rs:154` | pub(crate) fn sample_in(fd_dir: &Path) -> Option<Self> { | fd-tick-sample-in | prod | PORTED (`fd::FdReserveTick::sample`, `sample_in`) |
| `src/fd_budget.rs:155` | scopekit_hostenv::fd::FdReserveTick::sample_in(fd_dir).map(Self) | fd-tick,fd-tick-sample-in | prod |  |
| `src/fd_budget.rs:161` | pub(crate) fn breached(&self) -> bool { | fd-tick-breached | prod | PORTED (`fd::FdReserveTick::breached`, S2) |
| `src/fd_budget.rs:162` | self.0.breached(FD_RESERVE) | fd-reserve-const,fd-tick-breached | prod |  |
| `src/fd_budget.rs:169` | pub(crate) fn note_opened(&mut self) { | fd-tick-note | prod | PORTED (same names) |
| `src/fd_budget.rs:170` | self.0.note_opened(); | fd-tick-note | prod |  |
| `src/fd_budget.rs:177` | pub(crate) fn note_opened_n(&mut self, count: u64) { | fd-tick-note-n | prod | PORTED (same names) |
| `src/fd_budget.rs:178` | self.0.note_opened_n(count); | fd-tick-note-n | prod |  |
| `src/fd_budget.rs:186` | pub(crate) fn note_mount_table_park(&mut self, parked_before: bool, parked_after: bool) { | fd-tick-park | prod | PORTED (same name) |
| `src/fd_budget.rs:187` | self.0.note_mount_table_park(parked_before, parked_after); | fd-tick-park | prod |  |
| `src/fd_budget.rs:192` | pub(crate) fn opened_for_test(&self) -> u64 { | fd-opened-test | test |  |
| `src/fd_budget.rs:212` | pub(crate) fn reserve_defers(sample: Option<&FdReserveTick>) -> bool { | fd-defers,fd-tick | prod | PORTED (`fd::reserve_defers`, S2) |
| `src/fd_budget.rs:213` | sample.is_some_and(FdReserveTick::breached) | fd-tick,fd-tick-breached | prod | PORTED (`fd::reserve_defers`, S2) |
| `src/fd_budget.rs:224` | pub(crate) fn reserve_defers_next_open(sample: Option<&FdReserveTick>, scan_opens: u64) -> bool { | fd-defers-next,fd-tick | prod | PORTED (`fd::reserve_defers_next_open`, S2) |
| `src/fd_budget.rs:225` | scopekit_hostenv::fd::reserve_defers_next_open( | fd-defers-next | prod | PORTED (`fd::reserve_defers_next_open`, S2) |
| `src/fd_budget.rs:228` | FD_RESERVE, | fd-reserve-const | prod |  |
| `src/fd_budget.rs:234` | pub(crate) const UNREADABLE_SUBJECT: &str = "capture file-descriptor reserve"; | fd-unreadable-subject | prod |  |
| `src/fd_budget.rs:238` | pub(crate) const UNREADABLE_REASON: &str = "the capture's open file count could not be read (/proc/self/fd), so the file-descriptor reserve guard is blind; views proceed without it"; | fd-self-fd,fd-unreadable-reason | prod |  |
| `src/fd_budget.rs:242` | static UNREADABLE_REPORTED: AtomicBool = AtomicBool::new(false); | fd-noted-flag | prod |  |
| `src/fd_budget.rs:250` | pub(crate) fn note_unreadable_reported() -> bool { | fd-noted | prod | STAYS (3-line wrapper over the crate claim + app text) |
| `src/fd_budget.rs:251` | claim_unreadable_report(&UNREADABLE_REPORTED) | fd-claim,fd-noted-flag | prod |  |
| `src/fd_budget.rs:262` | assert_eq!(nofile_soft_target(1024, 524288), 524288); | fd-soft-target | test |  |
| `src/fd_budget.rs:268` | assert_eq!(nofile_soft_target(524288, 524288), 524288); | fd-soft-target | test |  |
| `src/fd_budget.rs:278` | nofile_soft_target(1024, libc::RLIM_INFINITY), | fd-soft-target,rlimit-infty | test |  |
| `src/fd_budget.rs:279` | libc::RLIM_INFINITY | rlimit-infty | test |  |
| `src/fd_budget.rs:286` | let outcome = raise_nofile_soft_with( | fd-raise-with | test |  |
| `src/fd_budget.rs:303` | let outcome = raise_nofile_soft_with( | fd-raise-with | test |  |
| `src/fd_budget.rs:320` | assert!(!fd_reserve_breached(500, 524288, FD_RESERVE)); | fd-breach,fd-reserve-const | test |  |
| `src/fd_budget.rs:321` | assert!(!fd_reserve_breached(0, 1024, FD_RESERVE)); | fd-breach,fd-reserve-const | test |  |
| `src/fd_budget.rs:328` | assert!(fd_reserve_breached(1024, 1024, FD_RESERVE)); | fd-breach,fd-reserve-const | test |  |
| `src/fd_budget.rs:329` | assert!(fd_reserve_breached(1024 - FD_RESERVE + 1, 1024, FD_RESERVE)); | fd-breach,fd-reserve-const | test |  |
| `src/fd_budget.rs:330` | assert!(!fd_reserve_breached(1024 - FD_RESERVE, 1024, FD_RESERVE)); | fd-breach,fd-reserve-const | test |  |
| `src/fd_budget.rs:342` | assert_eq!(open_fd_count_in(&dir), Some(3)); | fd-count | test |  |
| `src/fd_budget.rs:359` | assert_eq!(open_fd_count_in(&dir), None); | fd-count | test |  |
| `src/fd_budget.rs:367` | let breached = FdReserveTick::from_counts(soft - FD_RESERVE + 1, soft); | fd-reserve-const,fd-tick,fd-tick-breached,fd-tick-from | test |  |
| `src/fd_budget.rs:368` | assert!(reserve_defers(Some(&breached))); | fd-defers,fd-tick-breached | test |  |
| `src/fd_budget.rs:369` | let admitted = FdReserveTick::from_counts(soft - FD_RESERVE, soft); | fd-reserve-const,fd-tick,fd-tick-from | test |  |
| `src/fd_budget.rs:370` | assert!(!reserve_defers(Some(&admitted))); | fd-defers | test |  |
| `src/fd_budget.rs:378` | assert!(!reserve_defers(None)); | fd-defers | test |  |
| `src/fd_budget.rs:391` | let mut tick = FdReserveTick::from_counts(100, 1024); | fd-tick,fd-tick-from | test |  |
| `src/fd_budget.rs:392` | tick.note_mount_table_park(before, after); | fd-tick-park | test |  |
| `src/fd_budget.rs:394` | tick.opened_for_test(), | fd-opened-test | test |  |
| `src/fd_budget.rs:411` | let tick = FdReserveTick::sample_in(&dir).expect("a readable dir snapshots"); | fd-tick,fd-tick-sample-in | test |  |
| `src/fd_budget.rs:414` | tick.breached(), | fd-tick-breached | test |  |
| `src/fd_budget.rs:415` | fd_reserve_breached(3, tick.soft_for_test(), FD_RESERVE) | fd-breach,fd-reserve-const | test |  |
| `src/fd_budget.rs:432` | assert!(FdReserveTick::sample_in(&dir).is_none()); | fd-tick,fd-tick-sample-in | test |  |
| `src/fd_budget.rs:440` | let mut tick = FdReserveTick::from_counts(soft - FD_RESERVE, soft); | fd-reserve-const,fd-tick,fd-tick-from | test |  |
| `src/fd_budget.rs:441` | assert!(!tick.breached()); | fd-tick-breached | test |  |
| `src/fd_budget.rs:442` | tick.note_opened(); | fd-tick-note | test |  |
| `src/fd_budget.rs:443` | assert_eq!(tick.opened_for_test(), 1); | fd-opened-test | test |  |
| `src/fd_budget.rs:444` | assert!(tick.breached()); | fd-tick-breached | test |  |
| `src/fd_budget.rs:451` | let mut tick = FdReserveTick::from_counts(u64::MAX, u64::MAX); | fd-tick,fd-tick-from | test |  |
| `src/fd_budget.rs:452` | assert!(tick.breached()); | fd-tick-breached | test |  |
| `src/fd_budget.rs:453` | tick.note_opened(); | fd-tick-note | test |  |
| `src/fd_budget.rs:454` | assert!(tick.breached()); | fd-tick-breached | test |  |
| `src/fd_budget.rs:463` | let mut tick = FdReserveTick::from_counts(soft - FD_RESERVE, soft); | fd-reserve-const,fd-tick,fd-tick-from | test |  |
| `src/fd_budget.rs:464` | assert!(!tick.breached()); | fd-tick-breached | test |  |
| `src/fd_budget.rs:465` | tick.note_opened(); | fd-tick-note | test |  |
| `src/fd_budget.rs:466` | tick.note_opened_n(2); | fd-tick-note-n | test |  |
| `src/fd_budget.rs:467` | assert_eq!(tick.opened_for_test(), 3); | fd-opened-test | test |  |
| `src/fd_budget.rs:468` | assert!(tick.breached()); | fd-tick-breached | test |  |
| `src/fd_budget.rs:475` | let mut tick = FdReserveTick::from_counts(0, 1000); | fd-tick,fd-tick-from | test |  |
| `src/fd_budget.rs:476` | tick.note_opened_n(u64::MAX); | fd-tick-note-n | test |  |
| `src/fd_budget.rs:477` | assert_eq!(tick.opened_for_test(), u64::MAX); | fd-opened-test | test |  |
| `src/fd_budget.rs:478` | assert!(tick.breached()); | fd-tick-breached | test |  |
| `src/fd_budget.rs:498` | current.rlim_max >= 512, | rlimit-max | test |  |
| `src/fd_budget.rs:502` | let mut tick = FdReserveTick::sample().expect("a readable snapshot under 512"); | fd-tick | test |  |
| `src/fd_budget.rs:506` | crate::discovery::handle_table::HandleTable::new(MAX_CONCURRENT_LIBRARY_HANDLES); | fd-max-handles | test |  |
| `src/fd_budget.rs:511` | if reserve_defers(Some(&tick)) { | fd-defers | test |  |
| `src/fd_budget.rs:523` | tick.note_opened(); | fd-tick-note | test |  |
| `src/fd_budget.rs:538` | tick.note_opened_n(table.stats().admits - admits_before); | fd-tick-note-n | test |  |
| `src/fd_budget.rs:544` | let open = open_fd_count_in(std::path::Path::new("/proc/self/fd")) | fd-count,fd-self-fd | test |  |
| `src/fd_budget.rs:547` | open as u64 + FD_RESERVE <= 512 + 4, | fd-reserve-const | test |  |
| `src/fd_budget.rs:548` | "held {open} fds against soft 512 with reserve {FD_RESERVE}: the estimate undercounted" | fd-reserve-const | test |  |
| `src/fd_budget.rs:565` | current.rlim_max >= 512, | rlimit-max | test |  |
| `src/fd_budget.rs:569` | let mut tick = FdReserveTick::sample().expect("a readable snapshot under 512"); | fd-tick | test |  |
| `src/fd_budget.rs:574` | if reserve_defers(Some(&tick)) { | fd-defers | test |  |
| `src/fd_budget.rs:580` | tick.note_opened(); | fd-tick-note | test |  |
| `src/fd_budget.rs:586` | let open = open_fd_count_in(std::path::Path::new("/proc/self/fd")) | fd-count,fd-self-fd | test |  |
| `src/fd_budget.rs:589` | open as u64 + FD_RESERVE <= 512 + 4, | fd-reserve-const | test |  |
| `src/fd_budget.rs:590` | "held {open} fds against soft 512 with reserve {FD_RESERVE}" | fd-reserve-const | test |  |
| `src/fd_budget.rs:597` | assert_eq!(UNREADABLE_SUBJECT, "capture file-descriptor reserve"); | fd-unreadable-subject | test |  |
| `src/fd_budget.rs:599` | UNREADABLE_REASON, | fd-unreadable-reason | test |  |
| `src/fd_budget.rs:600` | "the capture's open file count could not be read (/proc/self/fd), so the \\ | fd-self-fd | test |  |
| `src/fd_budget.rs:605` | claim_unreadable_report(&slot), | fd-claim | test |  |
| `src/fd_budget.rs:615` | assert!(claim_unreadable_report(&slot)); | fd-claim | test |  |
| `src/fd_budget.rs:616` | assert!(!claim_unreadable_report(&slot)); | fd-claim | test |  |
| `src/fd_budget.rs:617` | assert!(!claim_unreadable_report(&slot)); | fd-claim | test |  |
| `src/fd_budget.rs:625` | assert_eq!(MAX_CONCURRENT_LIBRARY_HANDLES, 1000); | fd-max-handles | test |  |
| `src/fd_budget.rs:626` | assert!(!library_handle_budget_exhausted( | fd-handle-exhausted | test |  |
| `src/fd_budget.rs:628` | MAX_CONCURRENT_LIBRARY_HANDLES | fd-max-handles | test |  |
| `src/fd_budget.rs:630` | assert!(library_handle_budget_exhausted( | fd-handle-exhausted | test |  |
| `src/fd_budget.rs:632` | MAX_CONCURRENT_LIBRARY_HANDLES | fd-max-handles | test |  |
| `src/fd_budget.rs:634` | assert!(library_handle_budget_exhausted( | fd-handle-exhausted | test |  |
| `src/fd_budget.rs:636` | MAX_CONCURRENT_LIBRARY_HANDLES | fd-max-handles | test |  |
| `src/fd_budget.rs:644` | assert!(!library_handle_budget_exhausted(0, 2)); | fd-handle-exhausted | test |  |
| `src/fd_budget.rs:645` | assert!(!library_handle_budget_exhausted(1, 2)); | fd-handle-exhausted | test |  |
| `src/fd_budget.rs:646` | assert!(library_handle_budget_exhausted(2, 2)); | fd-handle-exhausted | test |  |
| `src/fd_budget.rs:647` | assert!(library_handle_budget_exhausted(3, 2)); | fd-handle-exhausted | test |  |
| `src/fd_budget.rs:658` | let tick = FdReserveTick::from_counts(350, soft); | fd-tick,fd-tick-from | test |  |
| `src/fd_budget.rs:659` | assert!(!reserve_defers(Some(&tick))); | fd-defers | test |  |
| `src/fd_budget.rs:661` | assert!(!reserve_defers_next_open(Some(&tick), 0)); | fd-defers-next | test |  |
| `src/fd_budget.rs:663` | assert!(!reserve_defers_next_open(Some(&tick), 33)); | fd-defers-next | test |  |
| `src/fd_budget.rs:671` | let tick = FdReserveTick::from_counts(350, soft); | fd-tick,fd-tick-from | test |  |
| `src/fd_budget.rs:673` | assert!(reserve_defers_next_open(Some(&tick), 34)); | fd-defers-next | test |  |
| `src/fd_budget.rs:676` | tick.note_opened(); | fd-tick-note | test |  |
| `src/fd_budget.rs:677` | assert!(reserve_defers_next_open(Some(&tick), 33)); | fd-defers-next | test |  |
| `src/fd_budget.rs:678` | assert!(!reserve_defers_next_open(Some(&tick), 32)); | fd-defers-next | test |  |
| `src/fd_budget.rs:686` | let absurd = FdReserveTick::from_counts(u64::MAX, u64::MAX); | fd-tick,fd-tick-from | test |  |
| `src/fd_budget.rs:687` | assert!(reserve_defers_next_open(Some(&absurd), 0)); | fd-defers-next | test |  |
| `src/fd_budget.rs:688` | let mut tick = FdReserveTick::from_counts(0, 1000); | fd-tick,fd-tick-from | test |  |
| `src/fd_budget.rs:689` | tick.note_opened_n(u64::MAX); | fd-tick-note-n | test |  |
| `src/fd_budget.rs:690` | assert!(reserve_defers_next_open(Some(&tick), 0)); | fd-defers-next | test |  |
| `src/fd_budget.rs:691` | assert!(!reserve_defers_next_open(None, 0)); | fd-defers-next | test |  |
| `src/fd_budget.rs:692` | assert!(!reserve_defers_next_open(None, u64::MAX)); | fd-defers-next | test |  |
| `src/fd_budget.rs:701` | assert!(!library_handle_budget_defers_next_new( | fd-handle-defers | test |  |
| `src/fd_budget.rs:704` | MAX_CONCURRENT_LIBRARY_HANDLES | fd-max-handles | test |  |
| `src/fd_budget.rs:707` | assert!(!library_handle_budget_defers_next_new( | fd-handle-defers | test |  |
| `src/fd_budget.rs:710` | MAX_CONCURRENT_LIBRARY_HANDLES | fd-max-handles | test |  |
| `src/fd_budget.rs:713` | assert!(!library_handle_budget_defers_next_new(0, 0, 2)); | fd-handle-defers | test |  |
| `src/fd_budget.rs:714` | assert!(!library_handle_budget_defers_next_new(1, 0, 2)); | fd-handle-defers | test |  |
| `src/fd_budget.rs:715` | assert!(!library_handle_budget_defers_next_new(0, 1, 2)); | fd-handle-defers | test |  |
| `src/fd_budget.rs:723` | assert!(library_handle_budget_defers_next_new( | fd-handle-defers | test |  |
| `src/fd_budget.rs:726` | MAX_CONCURRENT_LIBRARY_HANDLES | fd-max-handles | test |  |
| `src/fd_budget.rs:728` | assert!(library_handle_budget_defers_next_new( | fd-handle-defers | test |  |
| `src/fd_budget.rs:731` | MAX_CONCURRENT_LIBRARY_HANDLES | fd-max-handles | test |  |
| `src/fd_budget.rs:733` | assert!(library_handle_budget_defers_next_new(1, 1, 2)); | fd-handle-defers | test |  |
| `src/fd_budget.rs:734` | assert!(library_handle_budget_defers_next_new(0, 2, 2)); | fd-handle-defers | test |  |
| `src/fd_budget.rs:736` | assert!(library_handle_budget_defers_next_new(0, 0, 0)); | fd-handle-defers | test |  |
| `src/fd_budget.rs:745` | LIBRARY_HANDLE_BUDGET_REASON_TRUSTED, | fd-budget-reason | test |  |
| `src/fd_budget.rs:749` | LIBRARY_HANDLE_BUDGET_REASON_LEARNED, | fd-budget-reason | test |  |
| `src/fd_budget.rs:758` | assert!(library_handle_budget_defers_next_new( | fd-handle-defers | test |  |
| `src/fd_budget.rs:761` | MAX_CONCURRENT_LIBRARY_HANDLES | fd-max-handles | test |  |
| `src/fd_budget.rs:763` | assert!(library_handle_budget_defers_next_new( | fd-handle-defers | test |  |
| `src/fd_budget.rs:766` | MAX_CONCURRENT_LIBRARY_HANDLES | fd-max-handles | test |  |
| `src/fd_budget.rs:768` | assert!(library_handle_budget_defers_next_new( | fd-handle-defers | test |  |
| `src/inspect.rs:737` | let mut handles = HandleTable::new(crate::fd_budget::MAX_CONCURRENT_LIBRARY_HANDLES); | fd-max-handles,fd-path | prod | STAYS (reserve constant) |
| `src/inspect_system.rs:173` | census: Result<SegmentPolicy, String>, | fd-segment-policy | test |  |
| `src/inspect_system.rs:174` | ) -> Result<SegmentPolicy, String> { | fd-segment-policy | test |  |
| `src/inspect_system.rs:578` | subject: crate::process_access::CHECK_NAME.into(), | label-check-name,label-path | test | TEST (test fixture) |
| `src/inspect_system.rs:688` | crate::fd_budget::MAX_CONCURRENT_LIBRARY_HANDLES, | fd-max-handles,fd-path | test |  |
| `src/inspect_system.rs:701` | crate::fd_budget::MAX_CONCURRENT_LIBRARY_HANDLES - 1, | fd-max-handles,fd-path | test |  |
| `src/inspect_system.rs:735` | .contains(crate::fd_budget::LIBRARY_HANDLE_BUDGET_REASON_COUNT_MANIFEST), | fd-budget-reason,fd-path | test |  |
| `src/inspect_system.rs:765` | .contains(crate::fd_budget::LIBRARY_HANDLE_BUDGET_REASON_COUNT_MANIFEST_ONESHOT), | fd-budget-reason,fd-path | test |  |
| `src/inspect_system.rs:1544` | let owner = ReservationOwner::for_examined(SegmentPolicy::from_headroom(16, 0, 0), 2); | fd-for-examined,fd-from-headroom,fd-reservation,fd-segment-policy | test |  |
| `src/inspect_system.rs:1781` | ReservationOwner::for_examined(SegmentPolicy::from_headroom(16, 0, 0), 0), | fd-for-examined,fd-from-headroom,fd-reservation,fd-segment-policy | test |  |
| `src/inspect_system.rs:1993` | let policy = crate::discovery::sweep_attribution::SegmentPolicy::from_headroom(16, 1, 1); | fd-from-headroom,fd-segment-policy | test |  |
| `src/inspect_system.rs:1994` | let reservations = crate::discovery::sweep_attribution::ReservationOwner::new(policy); | fd-new,fd-reservation | test |  |
| `src/inspect_system.rs:2008` | crate::discovery::sweep_attribution::ProofPools { | fd-proof-pools | test |  |
| `src/inspect_system.rs:2149` | let owner = ReservationOwner::for_examined(SegmentPolicy::from_headroom(16, 0, 0), 2); | fd-for-examined,fd-from-headroom,fd-reservation,fd-segment-policy | test |  |
| `src/inspect_system.rs:2195` | assert_eq!(owner.examined_capacity(), 0); | fd-capacity-call | test |  |
| `src/inspect_system.rs:2196` | assert!(owner.examined().is_err()); | fd-examined-call | test |  |
| `src/inspect_system.rs:4525` | let policy = SegmentPolicy::from_headroom(12, 2, sweep.len()); | fd-from-headroom,fd-segment-policy | test |  |
| `src/inspect_system.rs:4526` | let owner = ReservationOwner::new(policy); | fd-new,fd-reservation | test |  |
| `src/inspect_system.rs:6267` | pub(crate) fn harden_spawn(command: &mut Command) { | close-harden-spawn | test |  |
| `src/inspect_system.rs:6299` | libc::SYS_close_range, | close-sys | test |  |
| `src/inspect_system.rs:6302` | libc::CLOSE_RANGE_CLOEXEC, | close-cloexec-flag | test |  |
| `src/inspect_system.rs:6324` | Self::harden_spawn(command); | close-harden-spawn | test |  |
| `src/inspect_system.rs:6606` | owner: ReservationOwner, | fd-reservation | test |  |
| `src/inspect_system.rs:6618` | lease: Option<FdLease>, | fd-lease | test |  |
| `src/inspect_system.rs:6737` | let mut policy = SegmentPolicy::from_headroom(headroom, 4, sweep.len()); | fd-from-headroom,fd-segment-policy | test |  |
| `src/inspect_system.rs:6746` | let owner = ReservationOwner::new(policy); | fd-new,fd-reservation | test |  |
| `src/inspect_system.rs:7977` | held.owner.examined_capacity(), | fd-capacity-call | test |  |
| `src/inspect_system/assemble.rs:1343` | .any(\|gap\| gap.subject == crate::process_access::CHECK_NAME) | label-check-name,label-path | prod | STAYS (gap vocabulary) |
| `src/inspect_system/assemble.rs:1706` | .any(\|gap\| gap.subject == crate::process_access::CHECK_NAME) | label-check-name,label-path | prod | STAYS (gap vocabulary) |
| `src/inspect_system/assemble.rs:1711` | crate::process_access::FIX | label-fix,label-path | prod | STAYS (gap vocabulary) |
| `src/inspect_system/collect.rs:577` | match SegmentPolicy::try_snapshot(0, 0) { | fd-segment-policy | prod | STAYS (inspect confirmation policy) |
| `src/inspect_system/collect.rs:578` | Ok(policy) => ExaminedCustody::new(ReservationOwner::for_examined(policy, cap), callers), | fd-for-examined,fd-reservation | prod | SHAPE (build `LeasePolicy` from the policy fields; census derivation + `IMMEDIATE_FDS` stay app-side per S6) |
| `src/inspect_system/collect.rs:581` | ReservationOwner::for_examined(SegmentPolicy::from_headroom(0, 0, 0), 0), | fd-for-examined,fd-from-headroom,fd-reservation,fd-segment-policy | prod | SHAPE (build `LeasePolicy` from the policy fields; census derivation + `IMMEDIATE_FDS` stay app-side per S6) |
| `src/inspect_system/collect.rs:625` | let access_block = crate::process_access::detect(&pids); | label-path | prod | SERVED (through the staying diagnosis) |
| `src/inspect_system/collect.rs:627` | crate::process_access::warn_once(block); | label-path | prod | SERVED (through the staying diagnosis) |
| `src/inspect_system/collect.rs:812` | subject: crate::process_access::CHECK_NAME.into(), | label-check-name,label-path | prod | STAYS (gap vocabulary) |
| `src/inspect_system/collect.rs:813` | reason: crate::process_access::gap_reason(block, Some(unreadable)), | label-path | prod | STAYS (gap vocabulary) |
| `src/inspect_system/collect.rs:1450` | let mut handles = HandleTable::new(crate::fd_budget::MAX_CONCURRENT_LIBRARY_HANDLES); | fd-max-handles,fd-path | prod | STAYS (reserve constant) |
| `src/inspect_system/identity.rs:25` | let mut handles = HandleTable::new(crate::fd_budget::MAX_CONCURRENT_LIBRARY_HANDLES); | fd-max-handles,fd-path | prod | STAYS (reserve constant) |
| `src/inspect_system/identity.rs:90` | let census = SegmentPolicy::try_snapshot(shard_threads(), collection.sweep.len()); | fd-segment-policy | prod | STAYS (inspect confirmation policy) |
| `src/inspect_system/identity.rs:94` | Err(crate::discovery::sweep_attribution::FD_CENSUS_REASON.into()) | fd-census-reason | prod | STAYS (inspect confirmation policy) |
| `src/inspect_system/identity.rs:99` | Err(crate::discovery::sweep_attribution::FD_CENSUS_REASON.into()) | fd-census-reason | prod | STAYS (inspect confirmation policy) |
| `src/inspect_system/identity.rs:105` | let policy = SegmentPolicy::snapshot(shard_threads(), collection.sweep.len()); | fd-segment-policy | prod | STAYS (inspect confirmation policy) |
| `src/inspect_system/identity.rs:106` | (policy, ReservationOwner::new(policy)) | fd-new,fd-reservation | prod | SHAPE (build `LeasePolicy` from the policy fields; census derivation + `IMMEDIATE_FDS` stay app-side per S6) |
| `src/inspect_system/identity.rs:108` | let attribute = \|pools: ProofPools<'_>\| { | fd-proof-pools | prod | STAYS (inspect confirmation policy) |
| `src/inspect_system/identity.rs:174` | census: Result<SegmentPolicy, String>, | fd-segment-policy | prod | STAYS (inspect confirmation policy) |
| `src/inspect_system/identity.rs:175` | ) -> Result<SegmentPolicy, String> { | fd-segment-policy | prod | STAYS (inspect confirmation policy) |
| `src/inspect_system/identity.rs:187` | crate::discovery::sweep_attribution::FD_CENSUS_REASON | fd-census-reason | prod | STAYS (inspect confirmation policy) |
| `src/inspect_system/identity.rs:189` | let policy = SegmentPolicy::fallback_proving(); | fd-fallback-proving,fd-segment-policy | prod | STAYS (inspect confirmation policy) |
| `src/inspect_system/identity.rs:190` | held.owner.reconcile(policy)?; | fd-reconcile-call | prod | STAYS (inspect confirmation policy) |
| `src/inspect_system/identity.rs:199` | policy: SegmentPolicy, | fd-segment-policy | prod | STAYS (inspect confirmation policy) |
| `src/inspect_system/identity.rs:201` | body: impl FnOnce(ProofPools<'_>) -> R, | fd-proof-pools | prod | STAYS (inspect confirmation policy) |
| `src/inspect_system/identity.rs:203` | ProofStatPool::scoped(threads, \|pool\| { | fd-proof-pool | prod | STAYS (inspect confirmation policy) |
| `src/inspect_system/identity.rs:204` | body(ProofPools { | fd-proof-pools | prod | STAYS (inspect confirmation policy) |
| `src/inspect_system/identity.rs:364` | SegmentPolicy::try_snapshot(0, 0).map(\|policy\| policy.headroom) | fd-segment-policy | prod | STAYS (inspect confirmation policy) |
| `src/inspect_system/identity.rs:911` | resources: &IoResources, | fd-io-resources | prod | STAYS (inspect confirmation policy) |
| `src/inspect_system/identity.rs:972` | let mut handles = HandleTable::new(crate::fd_budget::MAX_CONCURRENT_LIBRARY_HANDLES); | fd-max-handles,fd-path | prod | STAYS (reserve constant) |
| `src/inspect_system/identity.rs:1037` | let census = SegmentPolicy::try_snapshot(shard_threads(), collection.sweep.len()); | fd-segment-policy | prod | STAYS (inspect confirmation policy) |
| `src/inspect_system/identity.rs:1040` | Err(crate::discovery::sweep_attribution::FD_CENSUS_REASON.into()) | fd-census-reason | prod | STAYS (inspect confirmation policy) |
| `src/inspect_system/identity.rs:1045` | Err(crate::discovery::sweep_attribution::FD_CENSUS_REASON.into()) | fd-census-reason | prod | STAYS (inspect confirmation policy) |
| `src/inspect_system/identity.rs:1359` | segment_policy: SegmentPolicy, | fd-segment-policy | prod | STAYS (inspect confirmation policy) |
| `src/inspect_system/identity.rs:1360` | reservations: &ReservationOwner, | fd-reservation | prod | STAYS (inspect confirmation policy) |
| `src/inspect_system/identity.rs:1362` | pools: ProofPools<'_>, | fd-proof-pools | prod | STAYS (inspect confirmation policy) |
| `src/inspect_system/identity.rs:1557` | policy: SegmentPolicy, | fd-segment-policy | prod | STAYS (inspect confirmation policy) |
| `src/inspect_system/identity.rs:1558` | owner: &ReservationOwner, | fd-reservation | prod | STAYS (inspect confirmation policy) |
| `src/inspect_system/inventory_cgroup.rs:1155` | let mut handles = HandleTable::new(crate::fd_budget::MAX_CONCURRENT_LIBRARY_HANDLES); | fd-max-handles,fd-path | prod | STAYS (reserve constant) |
| `src/inventory/capture.rs:939` | fd_exhausted, | fd-exhausted-flag | prod | STAYS (capture policy flag) |
| `src/inventory/capture.rs:975` | buffer.fd_exhausted \|= fd_exhausted; | fd-exhausted-flag | prod | STAYS (capture policy flag) |
| `src/inventory/capture.rs:1019` | fd_exhausted: _fd_exhausted, | fd-exhausted-flag | prod | STAYS (capture policy flag) |
| `src/inventory/capture.rs:1094` | tick_fd_exhausted: bool, | fd-tick-exhausted-flag | prod | STAYS (capture policy flag) |
| `src/inventory/capture.rs:1174` | tick_fd_exhausted: false, | fd-tick-exhausted-flag | prod | STAYS (capture policy flag) |
| `src/inventory/capture.rs:1262` | self.tick_fd_exhausted = receipt.fd_exhausted; | fd-exhausted-flag,fd-tick-exhausted-flag | prod | STAYS (capture policy flag) |
| `src/inventory/capture.rs:1389` | &mut self.tick_fd_exhausted, | fd-tick-exhausted-flag | prod | STAYS (capture policy flag) |
| `src/inventory/capture.rs:1411` | &mut self.tick_fd_exhausted, | fd-tick-exhausted-flag | prod | STAYS (capture policy flag) |
| `src/inventory/capture.rs:1470` | if receipt.fd_exhausted { | fd-exhausted-flag | prod | STAYS (capture policy flag) |
| `src/inventory/capture_tests.rs:833` | receipt.fd_exhausted = true; | fd-exhausted-flag | test |  |
| `src/inventory/capture_tests.rs:3246` | fd_exhausted: true, | fd-exhausted-flag | test |  |
| `src/inventory/capture_tests.rs:3291` | assert!(buffer.fd_exhausted); | fd-exhausted-flag | test |  |
| `src/inventory/capture_tests.rs:3331` | receipt.fd_exhausted = true; | fd-exhausted-flag | test |  |
| `src/inventory/dashboard_run.rs:551` | trim_pass_heap(); | alloc-trim-pass | prod | STAYS (same) |
| `src/inventory/dashboard_run.rs:594` | trim_pass_heap(); | alloc-trim-pass | prod | STAYS (same) |
| `src/inventory/output_tests.rs:865` | let count = \|\| std::fs::read_dir("/proc/self/fd").unwrap().count(); | fd-self-fd | test |  |
| `src/inventory/pass.rs:29` | pub(crate) fn reclaim_pass_heap() { | alloc-reclaim | prod | STAYS (pass-boundary heap release is not the startup arena cap; single site, nothing to dedup) |
| `src/inventory/pass.rs:32` | trim_pass_heap(); | alloc-trim-pass | prod | STAYS (pass-boundary heap release is not the startup arena cap; single site, nothing to dedup) |
| `src/inventory/pass.rs:37` | pub(crate) fn trim_pass_heap() { | alloc-trim-pass | prod | STAYS (pass-boundary heap release is not the startup arena cap; single site, nothing to dedup) |
| `src/inventory/pass.rs:42` | libc::malloc_trim(0); | alloc-trim | prod | STAYS (pass-boundary heap release is not the startup arena cap; single site, nothing to dedup) |
| `src/inventory/setup.rs:1955` | !crate::caps::missing_for_live(crate::caps::read_effective().unwrap_or(0)) | cap-missing-live,cap-read-eff,caps-path | prod | SERVED for the read (profile stays) |
| `src/inventory/setup.rs:1960` | crate::userns::in_init_user_ns(), | userns-init,userns-path | prod | STAYS (profile; the reads/drop are SERVED per §5) |
| `src/inventory/setup.rs:1999` | let sets = crate::caps::read_sets_via_capget() | cap-read-capget,caps-path | prod | SERVED (path swap) |
| `src/inventory/setup.rs:2002` | let keep = crate::caps::post_setup_keep(multi, true, false, sets.effective); | cap-post-keep,caps-path | prod | STAYS (profile; the reads/drop are SERVED per §5) |
| `src/inventory/setup.rs:2003` | if crate::caps::post_setup_shed_needed(keep, sets) { | cap-post-needed,caps-path | prod | STAYS (profile; the reads/drop are SERVED per §5) |
| `src/inventory/setup.rs:2004` | crate::caps::drop_to_keep(keep) | cap-drop,caps-path | prod | SERVED (path swap) |
| `src/inventory/terminal.rs:563` | reclaim_pass_heap(); | alloc-reclaim | prod | STAYS (same) |
| `src/inventory/tests.rs:1354` | reason.contains(crate::userns::CAUSE_CODE), | userns-cause-code,userns-path | test | TEST (stays) |
| `src/main.rs:23` | let _ = p11scope::allocator::apply_allocator_tuning(); | alloc-apply,alloc-path | prod | SERVED (path swap) |
| `src/main.rs:128` | && let Some(effective) = p11scope::caps::read_effective() | cap-read-eff,caps-path | prod | SERVED (path swap) |
| `src/main.rs:130` | p11scope::caps::set_invoking_effective(effective); | cap-set-invoking,caps-path | prod | STAYS (app startup wiring) |
| `src/main.rs:137` | p11scope::caps::drop_unneeded_for_command(command) | cap-drop-cmd,caps-path | prod | STAYS (app startup wiring) |
| `src/metrics/counter_reader.rs:5973` | crate::test_support::isolation::FdLimitGuard::current().rlim_cur as u64 | rlimit-cur | test |  |
| `src/metrics/counter_reader.rs:5978` | crate::test_support::isolation::FdLimitGuard::current().rlim_max as u64 | rlimit-max | test |  |
| `src/metrics/counter_reader.rs:6163` | #[ignore = "requires LP64 counter-bank-growth fixtures, authorized native Multi staging as root, and a high hard RLIMIT_NOFILE: soft-1024 start raises through the Engine path"] | rlimit-nofile | test |  |
| `src/output.rs:1696` | trace -o links its file through /proc/self/fd, so mount a procfs of this \\ | fd-self-fd | prod | STAYS (message text) |
| `src/process.rs:37` | const RESERVED_FDS: usize = 64; | fd-reserved-test | test | TEST (stays with its constructor) |
| `src/process.rs:94` | let limit = raise_nofile().unwrap_or(RESERVED_FDS); | fd-raise,fd-reserved-test | test | TEST (only `#[cfg(test)]` constructor; same path swap) |
| `src/process.rs:96` | limit.saturating_sub(RESERVED_FDS).min(MAX_TRACKED), | fd-reserved-test | test |  |
| `src/process.rs:120` | let _ = raise_nofile(); | fd-raise | prod | SERVED (path swap to `fd::raise_nofile`) |
| `src/process.rs:409` | crate::caps::note_lacking(&crate::caps::TARGET_READ_BITS); | cap-note-lacking,cap-target-bits,caps-path | prod | STAYS (app glue) |
| `src/process.rs:1157` | crate::caps::note_lacking(&crate::caps::TARGET_READ_BITS); | cap-note-lacking,cap-target-bits,caps-path | prod | STAYS (app glue) |
| `src/process.rs:2239` | pub(crate) fn raise_nofile() -> io::Result<usize> { | fd-raise | prod | PORTED (`fd::raise_nofile`, own entry point: the insane-case branch differs) |
| `src/process.rs:2240` | scopekit_hostenv::fd::raise_nofile() | fd-raise | prod |  |
| `src/process.rs:3499` | rlim_cur: 0, | rlimit-cur | test |  |
| `src/process.rs:3500` | rlim_max: 0, | rlimit-max | test |  |
| `src/process.rs:3504` | unsafe { libc::getrlimit(libc::RLIMIT_NOFILE, &mut limit) }, | rlimit-get,rlimit-nofile | test | TEST (stays) |
| `src/process.rs:3507` | limit.rlim_cur | rlimit-cur | test |  |
| `src/process.rs:3510` | let budget = raise_nofile().expect("raise reports a budget"); | fd-raise | test |  |
| `src/process.rs:3516` | budget >= RESERVED_FDS, | fd-reserved-test | test |  |
| `src/process/view_filesystem.rs:809` | crate::caps::note_lacking(&crate::caps::TARGET_READ_BITS); | cap-note-lacking,cap-target-bits,caps-path | prod | STAYS (app glue) |
| `src/process/view_filesystem.rs:1587` | Some(libc::EMFILE) | fd-emfile | test |  |
| `src/process/view_filesystem.rs:1634` | crate::test_support::isolation::FdLimitGuard::current().rlim_cur | rlimit-cur | test |  |
| `src/process/view_filesystem.rs:1645` | assert_eq!(error.raw_os_error(), Some(libc::EMFILE)); | fd-emfile | test |  |
| `src/process/view_filesystem.rs:1658` | Some(libc::EMFILE) | fd-emfile | test |  |
| `src/process/view_filesystem.rs:1679` | refusal.contains(&io::Error::from_raw_os_error(libc::EMFILE).to_string()), | fd-emfile | test |  |
| `src/process_access.rs:22` | pub(crate) const CHECK_NAME: &str = "process access"; | label-check-name | prod | STAYS (policy + text) |
| `src/process_access.rs:24` | pub(crate) const SAMPLE_ATTEMPTS: usize = 32; | label-sample-n | prod | STAYS (policy + text) |
| `src/process_access.rs:28` | pub(crate) const SAMPLE_CANDIDATES: usize = 64; | label-cand-n | prod | STAYS (policy + text) |
| `src/process_access.rs:32` | pub(crate) const MIN_ATTEMPTED: usize = 3; | label-min | prod | STAYS (policy + text) |
| `src/process_access.rs:35` | pub(crate) const FIX: &str = "re-run with `--security-opt apparmor=unconfined`; for the hardened option load deploy/apparmor-p11scope with `apparmor_parser -r deploy/apparmor-p11scope` and re-run with `--security-opt apparmor=p11scope-observer` (which cannot read snap-confined apps)"; | label-fix | prod | STAYS (policy + text) |
| `src/process_access.rs:40` | pub(crate) struct AccessSample { | label-sample-type | prod | STAYS (with their policy) |
| `src/process_access.rs:47` | pub(crate) struct AccessBlock { | label-block-type | prod | STAYS (with their policy) |
| `src/process_access.rs:59` | pub(crate) fn ptrace_held() -> bool { | label-fns-def | prod | STAYS (3-line glue over the shared read) |
| `src/process_access.rs:60` | crate::caps::read_effective() | cap-read-eff,caps-path | prod | STAYS (3-line glue over the shared read) |
| `src/process_access.rs:61` | .is_some_and(\|mask\| mask & (1u64 << crate::caps::CAP_SYS_PTRACE_BIT) != 0) | cap-bit,caps-path | prod |  |
| `src/process_access.rs:68` | pub(crate) fn sample<M, R>(candidates: &[u32], has_maps: &M, open_mem: &R) -> AccessSample | label-fns-def,label-sample-type | prod | STAYS (confinement diagnosis policy) |
| `src/process_access.rs:76` | let step = (candidates.len() / SAMPLE_CANDIDATES).max(1); | label-cand-n | prod | STAYS (confinement diagnosis policy) |
| `src/process_access.rs:77` | for &pid in candidates.iter().step_by(step).take(SAMPLE_CANDIDATES) { | label-cand-n | prod | STAYS (confinement diagnosis policy) |
| `src/process_access.rs:78` | if attempted >= SAMPLE_ATTEMPTS { | label-sample-n | prod |  |
| `src/process_access.rs:92` | AccessSample { attempted, denied } | label-sample-type | prod | STAYS (confinement diagnosis policy) |
| `src/process_access.rs:98` | pub(crate) fn assess( | label-fns-def | prod | STAYS (confinement diagnosis policy) |
| `src/process_access.rs:100` | sample: &AccessSample, | label-sample-type | prod | STAYS (confinement diagnosis policy) |
| `src/process_access.rs:102` | ) -> Option<AccessBlock> { | label-block-type | prod | STAYS (confinement diagnosis policy) |
| `src/process_access.rs:104` | if is_unconfined(label) \|\| !ptrace_held { | label-unconfined | prod |  |
| `src/process_access.rs:107` | if sample.attempted < MIN_ATTEMPTED { | label-min | prod | STAYS (confinement diagnosis policy) |
| `src/process_access.rs:114` | Some(AccessBlock { | label-block-type | prod | STAYS (confinement diagnosis policy) |
| `src/process_access.rs:125` | fn live_has_maps(pid: u32) -> bool { | label-fns-def | prod | STAYS (sampling helper) |
| `src/process_access.rs:138` | fn live_open_mem(pid: u32) -> std::io::Result<()> { | label-fns-def | prod | STAYS (sampling helper) |
| `src/process_access.rs:144` | pub(crate) fn detect(candidates: &[u32]) -> Option<AccessBlock> { | label-block-type,label-fns-def | prod | STAYS (confinement diagnosis policy) |
| `src/process_access.rs:145` | let label = own_label(); | label-own | prod |  |
| `src/process_access.rs:147` | Some(label) if !is_unconfined(label) => {} | label-unconfined | prod |  |
| `src/process_access.rs:161` | pub(crate) fn warn_once(block: &AccessBlock) -> bool { | label-block-type,label-fns-def | prod | STAYS (process flag + message text) |
| `src/process_access.rs:171` | pub(crate) fn stderr_line(block: &AccessBlock) -> String { | label-block-type,label-fns-def | prod | STAYS (confinement diagnosis policy) |
| `src/process_access.rs:173` | "p11scope: AppArmor label `{}` blocks reading other processes although CAP_SYS_PTRACE is held ({} of {} sampled processes unreadable); discovery will see almost nothing - {FIX}", | label-fix | prod |  |
| `src/process_access.rs:180` | pub(crate) fn gap_reason(block: &AccessBlock, unreadable_selected: Option<usize>) -> String { | label-block-type,label-fns-def | prod | STAYS (message text) |
| `src/process_access.rs:190` | reason.push_str(&format!("); discovery sees almost nothing - {FIX}")); | label-fix | prod | STAYS (message text) |
| `src/process_access.rs:196` | pub(crate) fn check_row( | label-fns-def | prod | STAYS (doctor vocabulary) |
| `src/process_access.rs:198` | sample: &AccessSample, | label-sample-type | prod |  |
| `src/process_access.rs:212` | "AppArmor label `{}` blocks reading other processes although CAP_SYS_PTRACE is held ({} of {} sampled processes unreadable) - {FIX}", | label-fix | prod | STAYS (doctor vocabulary) |
| `src/process_access.rs:215` | None if is_unconfined(label) => Status::Ok(format!( | label-unconfined | prod | STAYS (doctor vocabulary) |
| `src/process_access.rs:228` | name: CHECK_NAME.to_string(), | label-check-name | prod | STAYS (doctor vocabulary) |
| `src/process_access.rs:234` | pub(crate) fn probe_check() -> crate::doctor::Check { | label-fns-def | prod | STAYS (doctor vocabulary) |
| `src/process_access.rs:235` | let empty = AccessSample { | label-sample-type | prod | STAYS (doctor vocabulary) |
| `src/process_access.rs:239` | let Some(label) = own_label() else { | label-own | prod | STAYS (doctor vocabulary) |
| `src/process_access.rs:266` | parse_label("docker-default (enforce)\\n"), | label-parse | test |  |
| `src/process_access.rs:270` | parse_label("p11scope-observer (enforce)"), | label-parse | test |  |
| `src/process_access.rs:273` | assert_eq!(parse_label("unconfined\\n"), Some("unconfined".to_string())); | label-parse | test |  |
| `src/process_access.rs:278` | assert_eq!(parse_label(""), None); | label-parse | test |  |
| `src/process_access.rs:279` | assert_eq!(parse_label("   \\n"), None); | label-parse | test |  |
| `src/process_access.rs:282` | parse_label("unconfined_u:unconfined_r:unconfined_t:s0"), | label-parse | test |  |
| `src/process_access.rs:289` | assert!(is_unconfined("unconfined")); | label-unconfined | test |  |
| `src/process_access.rs:290` | assert!(!is_unconfined("docker-default")); | label-unconfined | test |  |
| `src/process_access.rs:291` | assert!(!is_unconfined("unconfined-docker")); | label-unconfined | test |  |
| `src/process_access.rs:296` | let sample = AccessSample { | label-sample-type | test |  |
| `src/process_access.rs:307` | let blocked = AccessSample { | label-sample-type | test |  |
| `src/process_access.rs:330` | let sample = AccessSample { attempted, denied }; | label-sample-type | test |  |
| `src/process_access.rs:354` | AccessSample { | label-sample-type | test |  |
| `src/process_access.rs:370` | AccessSample { | label-sample-type | test |  |
| `src/process_access.rs:386` | assert_eq!(sample.attempted, SAMPLE_ATTEMPTS); | label-sample-n | test |  |
| `src/process_access.rs:400` | assert_eq!(sample.attempted, SAMPLE_ATTEMPTS); | label-sample-n | test |  |
| `src/process_access.rs:401` | assert_eq!(*probed.lock().unwrap(), SAMPLE_ATTEMPTS); | label-sample-n | test |  |
| `src/process_access.rs:406` | let sample = AccessSample { | label-sample-type | test |  |
| `src/process_access.rs:411` | assert_eq!(check.name, CHECK_NAME); | label-check-name | test |  |
| `src/process_access.rs:427` | let readable = AccessSample { | label-sample-type | test |  |
| `src/process_access.rs:435` | let blocked = AccessSample { | label-sample-type | test |  |
| `src/process_access.rs:445` | &AccessSample { | label-sample-type | test |  |
| `src/process_access.rs:456` | let block = AccessBlock { | label-block-type | test |  |
| `src/process_access.rs:500` | unconfined_first(FIX, "FIX"); | label-fix | test |  |
| `src/process_access.rs:501` | let sample = AccessSample { | label-sample-type | test |  |
| `src/process_access.rs:510` | let block = AccessBlock { | label-block-type | test |  |
| `src/run/capture_profile.rs:610` | crate::inventory::reclaim_pass_heap, | alloc-reclaim | prod | STAYS (same) |
| `src/run/child.rs:237` | if let Err(errno) = close_inherited_descriptors( | close-inherited | prod | STAYS (same path) |
| `src/run/child.rs:250` | if let Err(errno) = harden_owned_child(&identity) { | close-harden | prod | STAYS (same path) |
| `src/run/launch_env.rs:644` | pub(super) struct CapHeader { | cap-header | prod | STAYS (acknowledged: FFI layout local to the signal-safe child path; unifying it buys no logic dedup) |
| `src/run/launch_env.rs:651` | pub(super) struct CapData { | cap-data | prod | STAYS (acknowledged: FFI layout local to the signal-safe child path; unifying it buys no logic dedup) |
| `src/run/launch_env.rs:675` | pub(super) unsafe fn close_inherited_descriptors<const N: usize>( | close-inherited | prod | STAYS (signal-safe child close path) |
| `src/run/launch_env.rs:751` | if unsafe { libc::syscall(libc::SYS_close_range, first, last, 0u32) } == 0 { | close-sys | prod | STAYS (signal-safe child close path) |
| `src/run/launch_env.rs:761` | self.enum_dir = unsafe { open_own_fd_enumeration(keep) }; | close-enum | prod | STAYS (same path) |
| `src/run/launch_env.rs:763` | if unsafe { close_enumerated_range(first, last, self.enum_dir) } { | close-range-fn | prod | STAYS (same path) |
| `src/run/launch_env.rs:766` | unsafe { close_sweep_range(first, last) } | close-sweep | prod | STAYS (same path) |
| `src/run/launch_env.rs:779` | pub(super) unsafe fn open_own_fd_enumeration(keep: &[i32]) -> i32 { | close-enum | prod | STAYS (signal-safe child close path; deliberate EMFILE-only check, see §4) |
| `src/run/launch_env.rs:781` | const SELF_FD: &[u8; 14] = b"/proc/self/fd\\0"; | fd-self-fd | prod | STAYS (signal-safe child close path; deliberate EMFILE-only check, see §4) |
| `src/run/launch_env.rs:789` | if unsafe { last_errno() } != libc::EMFILE { | fd-emfile | prod | STAYS (signal-safe child close path; deliberate EMFILE-only check, see §4) |
| `src/run/launch_env.rs:793` | rlim_cur: 0, | rlimit-cur | prod |  |
| `src/run/launch_env.rs:794` | rlim_max: 0, | rlimit-max | prod |  |
| `src/run/launch_env.rs:798` | libc::SYS_prlimit64, | rlimit-prlimit | prod | STAYS (signal-safe child close path; deliberate EMFILE-only check, see §4) |
| `src/run/launch_env.rs:800` | libc::RLIMIT_NOFILE, | rlimit-nofile | prod | STAYS (signal-safe child close path; deliberate EMFILE-only check, see §4) |
| `src/run/launch_env.rs:811` | let soft = limit.rlim_cur.min(1 << 20) as u32; | rlimit-cur | prod |  |
| `src/run/launch_env.rs:841` | pub(super) unsafe fn close_enumerated_range(first: u32, last: u32, enum_dir: i32) -> bool { | close-range-fn | prod | STAYS (same path) |
| `src/run/launch_env.rs:936` | pub(super) unsafe fn close_sweep_range(first: u32, last: u32) -> std::result::Result<(), i32> { | close-sweep | prod | STAYS (same path) |
| `src/run/launch_env.rs:938` | rlim_cur: 0, | rlimit-cur | prod |  |
| `src/run/launch_env.rs:939` | rlim_max: 0, | rlimit-max | prod |  |
| `src/run/launch_env.rs:943` | libc::SYS_prlimit64, | rlimit-prlimit | prod | STAYS (same path) |
| `src/run/launch_env.rs:945` | libc::RLIMIT_NOFILE, | rlimit-nofile | prod | STAYS (same path) |
| `src/run/launch_env.rs:953` | let end = limit.rlim_max.min(1 << 20) as u32; | rlimit-max | prod |  |
| `src/run/launch_env.rs:963` | pub(super) unsafe fn harden_owned_child(identity: &ChildIdentity) -> std::result::Result<(), i32> { | close-harden | prod | STAYS (verified child zeroing is not the keep-set shed; errno returns, no allocation) |
| `src/run/launch_env.rs:968` | libc::PR_CAP_AMBIENT, | cap-ambient | prod | STAYS (verified child zeroing is not the keep-set shed; errno returns, no allocation) |
| `src/run/launch_env.rs:969` | libc::PR_CAP_AMBIENT_CLEAR_ALL, | cap-ambient-clear | prod | STAYS (verified child zeroing is not the keep-set shed; errno returns, no allocation) |
| `src/run/launch_env.rs:1007` | let mut header = CapHeader { | cap-header | prod | STAYS (verified child zeroing is not the keep-set shed; errno returns, no allocation) |
| `src/run/launch_env.rs:1011` | let data = [CapData { | cap-data | prod | STAYS (verified child zeroing is not the keep-set shed; errno returns, no allocation) |
| `src/run/launch_env.rs:1016` | if unsafe { libc::syscall(libc::SYS_capset, &mut header, data.as_ptr()) } != 0 | cap-sys-set | prod | STAYS (verified child zeroing is not the keep-set shed; errno returns, no allocation) |
| `src/run/launch_env.rs:1020` | libc::PR_CAP_AMBIENT, | cap-ambient | prod | STAYS (verified child zeroing is not the keep-set shed; errno returns, no allocation) |
| `src/run/launch_env.rs:1021` | libc::PR_CAP_AMBIENT_CLEAR_ALL, | cap-ambient-clear | prod | STAYS (verified child zeroing is not the keep-set shed; errno returns, no allocation) |
| `src/run/launch_env.rs:1032` | let mut actual_caps = [CapData { | cap-data | prod | STAYS (verified child zeroing is not the keep-set shed; errno returns, no allocation) |
| `src/run/launch_env.rs:1053` | \|\| unsafe { libc::syscall(libc::SYS_capget, &mut header, actual_caps.as_mut_ptr()) } != 0 | cap-sys-get | prod | STAYS (verified child zeroing is not the keep-set shed; errno returns, no allocation) |
| `src/run/launch_run.rs:128` | let nofile = crate::fd_budget::raise_nofile_soft_to_hard(); | fd-path,fd-raise-hard | prod | STAYS (message text) |
| `src/run/launch_run.rs:130` | emit_capture_diagnostic(&crate::fd_budget::nofile_startup_line(&nofile)); | fd-path,fd-startup-line | prod |  |
| `src/run/tests.rs:2828` | .any(\|line\| line == "CapEff:\\t0000000000000000"), | cap-eff-line | test |  |
| `src/run/tests.rs:3021` | let code = match close_inherited_descriptors(keep, use_close_range) { | close-inherited | test |  |
| `src/run/tests.rs:3085` | "placing a descriptor at or above {at}: {} (the soft RLIMIT_NOFILE must exceed it)", | rlimit-nofile | test |  |
| `src/run/tests.rs:3118` | rlim_cur: 0, | rlimit-cur | test |  |
| `src/run/tests.rs:3119` | rlim_max: 0, | rlimit-max | test |  |
| `src/run/tests.rs:3124` | libc::SYS_prlimit64, | rlimit-prlimit | test |  |
| `src/run/tests.rs:3126` | libc::RLIMIT_NOFILE, | rlimit-nofile | test |  |
| `src/run/tests.rs:3134` | "reading RLIMIT_NOFILE: {}", | rlimit-nofile | test |  |
| `src/run/tests.rs:3138` | current.rlim_cur > highest, | rlimit-cur | test |  |
| `src/run/tests.rs:3140` | current.rlim_cur | rlimit-cur | test |  |
| `src/run/tests.rs:3142` | let hard_target = hard.unwrap_or(current.rlim_max); | rlimit-max | test |  |
| `src/run/tests.rs:3155` | rlim_cur: soft, | rlimit-cur | test |  |
| `src/run/tests.rs:3156` | rlim_max: hard_target, | rlimit-max | test |  |
| `src/run/tests.rs:3159` | libc::SYS_prlimit64, | rlimit-prlimit | test |  |
| `src/run/tests.rs:3161` | libc::RLIMIT_NOFILE, | rlimit-nofile | test |  |
| `src/run/tests.rs:3169` | let code = match close_inherited_descriptors(keep, false) { | close-inherited | test |  |
| `src/run/tests.rs:3248` | rlim_cur: 0, | rlimit-cur | test |  |
| `src/run/tests.rs:3249` | rlim_max: 0, | rlimit-max | test |  |
| `src/run/tests.rs:3254` | libc::SYS_prlimit64, | rlimit-prlimit | test |  |
| `src/run/tests.rs:3256` | libc::RLIMIT_NOFILE, | rlimit-nofile | test |  |
| `src/run/tests.rs:3264` | "reading RLIMIT_NOFILE: {}", | rlimit-nofile | test |  |
| `src/run/tests.rs:3269` | let hard = current.rlim_max.min(4096); | rlimit-max | test |  |
| `src/run/tests.rs:3281` | rlim_cur: 512, | rlimit-cur | test |  |
| `src/run/tests.rs:3282` | rlim_max: hard, | rlimit-max | test |  |
| `src/run/tests.rs:3285` | libc::SYS_prlimit64, | rlimit-prlimit | test |  |
| `src/run/tests.rs:3287` | libc::RLIMIT_NOFILE, | rlimit-nofile | test |  |
| `src/run/tests.rs:3296` | let code = match close_sweep_range(target as u32, target as u32) { | close-sweep | test |  |
| `src/run/tests.rs:3366` | rlim_cur: u64::from(edge), | rlimit-cur | test |  |
| `src/run/tests.rs:3367` | rlim_max: u64::from(edge), | rlimit-max | test |  |
| `src/run/tests.rs:3370` | libc::SYS_prlimit64, | rlimit-prlimit | test |  |
| `src/run/tests.rs:3372` | libc::RLIMIT_NOFILE, | rlimit-nofile | test |  |
| `src/run/tests.rs:3381` | const SELF_FD: &[u8; 14] = b"/proc/self/fd\\0"; | fd-self-fd | test |  |
| `src/run/tests.rs:3386` | let dense = i32::from(probe < 0 && last_errno() == libc::EMFILE); | fd-emfile | test |  |
| `src/run/tests.rs:3398` | code = match close_inherited_descriptors(keep, false) { | close-inherited | test |  |
| `src/run/tests.rs:3517` | k: libc::SYS_close_range as u32, | close-sys | test |  |
| `src/run/tests.rs:3563` | report[1] = match close_inherited_descriptors(keep, true) { | close-inherited | test |  |
| `src/run/tests.rs:17943` | if let Err(errno) = unsafe { close_inherited_descriptors([writer.as_raw_fd()], true) } { | close-inherited | test |  |
| `src/scope/inventory_cgroup.rs:183` | return Err(incomplete(CgroupIncomplete::FdLimit)); | fd-limit-type | prod | OUT (cgroup lane owns the variant; shared fd-limit vocabulary) |
| `src/scope/inventory_cgroup.rs:232` | FdLimit, | fd-limit-type | prod | OUT (cgroup lane owns the variant; shared fd-limit vocabulary) |
| `src/scope/inventory_cgroup.rs:907` | Some(CgroupIncomplete::FdLimit) | fd-limit-type | prod | OUT (cgroup lane owns the variant; shared fd-limit vocabulary) |
| `src/scope/inventory_cgroup.rs:1080` | \| CgroupIncomplete::FdLimit, | fd-limit-type | prod | OUT (cgroup lane owns the variant; shared fd-limit vocabulary) |
| `src/scope/inventory_cgroup.rs:1301` | let entry = fs::read_dir("/proc/self/fd") | fd-self-fd | test | TEST (stays) |
| `src/scope/inventory_cgroup.rs:1505` | let owned = fs::read_dir("/proc/self/fd") | fd-self-fd | test | TEST (stays) |
| `src/scope/inventory_cgroup.rs:1686` | let has_membership_stream = fs::read_dir("/proc/self/fd") | fd-self-fd | test | TEST (stays) |
| `src/scope/inventory_cgroup.rs:1716` | fs::read_dir("/proc/self/fd") | fd-self-fd | test |  |
| `src/scope/inventory_cgroup.rs:1761` | MembershipOutcome::Unknown(CgroupIncomplete::FdLimit) | fd-limit-type | test |  |
| `src/scope/inventory_cgroup.rs:1778` | let owned = fs::read_dir("/proc/self/fd") | fd-self-fd | test |  |
| `src/scope/inventory_cgroup.rs:1827` | MembershipOutcome::Unknown(CgroupIncomplete::FdLimit) | fd-limit-type | test |  |
| `src/scope/inventory_cgroup.rs:2013` | CgroupIncomplete::FdLimit, | fd-limit-type | test |  |
| `src/sink.rs:251` | Err(error) if is_fd_exhaustion(&error) => match borrowed_diagnostic_transport(fd) { | fd-is-exhaustion | prod | SERVED (helper body re-points to `fd::is_handle_exhaustion_error`; use sites unchanged) |
| `src/sink.rs:418` | Err(error) if is_fd_exhaustion(&error) => match borrowed_diagnostic_transport(fd) { | fd-is-exhaustion | prod | SERVED (helper body re-points to `fd::is_handle_exhaustion_error`; use sites unchanged) |
| `src/sink.rs:625` | PreservedClone::CloneFailed(error) if is_fd_exhaustion(&error) => { | fd-is-exhaustion | prod | SERVED (helper body re-points to `fd::is_handle_exhaustion_error`; use sites unchanged) |
| `src/sink.rs:673` | fn is_fd_exhaustion(error: &io::Error) -> bool { | fd-is-exhaustion | prod | SERVED (helper body re-points to `fd::is_handle_exhaustion_error`; use sites unchanged) |
| `src/sink.rs:676` | Some(code) if code == libc::EMFILE \|\| code == libc::ENFILE | fd-emfile,fd-enfile | prod | SERVED (helper body re-points to `fd::is_handle_exhaustion_error`; use sites unchanged) |
| `src/test_support/isolation.rs:150` | rlim_cur: 0, | rlimit-cur | test |  |
| `src/test_support/isolation.rs:151` | rlim_max: 0, | rlimit-max | test |  |
| `src/test_support/isolation.rs:155` | unsafe { libc::getrlimit(libc::RLIMIT_NOFILE, &mut current) }, | rlimit-get,rlimit-nofile | test |  |
| `src/test_support/isolation.rs:175` | rlim_cur: soft, | rlimit-cur | test |  |
| `src/test_support/isolation.rs:176` | rlim_max: hard, | rlimit-max | test |  |
| `src/test_support/isolation.rs:180` | assert_eq!(unsafe { libc::setrlimit(libc::RLIMIT_NOFILE, &next) }, 0); | rlimit-nofile,rlimit-set | test |  |
| `src/test_support/isolation.rs:191` | Self::guarded(\|saved\| (saved.rlim_max, saved.rlim_max)) | rlimit-max | test |  |
| `src/test_support/isolation.rs:198` | saved.rlim_max >= need, | rlimit-max | test |  |
| `src/test_support/isolation.rs:201` | (saved.rlim_cur.max(need), saved.rlim_max) | rlimit-cur,rlimit-max | test |  |
| `src/test_support/isolation.rs:209` | saved.rlim_cur > soft, | rlimit-cur | test |  |
| `src/test_support/isolation.rs:212` | (soft, saved.rlim_max) | rlimit-max | test |  |
| `src/test_support/isolation.rs:218` | Self::guarded(\|saved\| (saved.rlim_cur.min(max), saved.rlim_max)) | rlimit-cur,rlimit-max | test |  |
| `src/test_support/isolation.rs:225` | soft <= saved.rlim_max, | rlimit-max | test |  |
| `src/test_support/isolation.rs:228` | (soft, saved.rlim_max) | rlimit-max | test |  |
| `src/test_support/isolation.rs:237` | saved.rlim_max >= soft, | rlimit-max | test |  |
| `src/test_support/isolation.rs:251` | unsafe { libc::setrlimit(libc::RLIMIT_NOFILE, &self.saved) }, | rlimit-nofile,rlimit-set | test |  |
| `src/test_support/isolation.rs:265` | let status = unsafe { libc::setrlimit(libc::RLIMIT_NOFILE, &self.saved) }; | rlimit-nofile,rlimit-set | test |  |
| `src/test_support/isolation.rs:301` | let mut guard = FdLimitGuard::set_soft(before.rlim_cur); | rlimit-cur | test |  |
| `src/test_support/isolation.rs:304` | assert_eq!(after.rlim_cur, before.rlim_cur); | rlimit-cur | test |  |
| `src/test_support/isolation.rs:305` | assert_eq!(after.rlim_max, before.rlim_max); | rlimit-max | test |  |
| `src/uretprobe_hazard.rs:144` | user_namespace: std::fs::read_link("/proc/thread-self/ns/user") | userns-link | prod | STAYS (rekey context policy; CapEff parse via procfs) |
| `src/uretprobe_hazard.rs:146` | .and_then(\|path\| crate::userns::parse_user_ns_link(&path.to_string_lossy())), | userns-path | prod | STAYS (app-kept pinned grammar alongside the procfs owner) |
| `src/uretprobe_hazard.rs:376` | &crate::caps::current_binary() | cap-current-bin,caps-path | prod | STAYS (refusal text) |
| `src/uretprobe_hazard.rs:621` | std::fs::read_link("/proc/self/ns/user") | userns-link | prod | STAYS (assessment policy; CapEff parse via procfs) |
| `src/uretprobe_hazard.rs:636` | sys_admin: cap_eff.map(\|mask\| mask & (1u64 << CAP_SYS_ADMIN_BIT) != 0), | cap-bit | prod | STAYS (assessment policy; CapEff parse via procfs) |
| `src/uretprobe_hazard.rs:637` | init_user_ns: crate::userns::classify(user_ns).as_bool(), | userns-path | prod | SHAPE (live shared classification via the pinned app adapter) |
| `src/uretprobe_hazard.rs:713` | let missing_load = crate::caps::missing_in(mask, &crate::caps::LOAD_BITS); | cap-load-bits,cap-missing-in,caps-path | prod | STAYS (refusal text) |
| `src/uretprobe_hazard.rs:718` | crate::caps::lacking_line(&missing_load, binary) | cap-lacking-line,caps-path | prod | STAYS (refusal text) |
| `src/uretprobe_hazard.rs:1807` | sys_admin: cap_eff.map(\|mask\| mask & (1u64 << CAP_SYS_ADMIN_BIT) != 0), | cap-bit | test |  |
| `src/uretprobe_hazard.rs:1861` | crate::userns::parse_user_ns_link("user:[4026531837]"), | userns-path,userns-shape | test |  |
| `src/uretprobe_hazard.rs:1862` | Some(crate::userns::INIT_USER_NS_INODE) | userns-inode,userns-path | test |  |
| `src/uretprobe_hazard.rs:1865` | crate::userns::parse_user_ns_link("user:[4026532001]"), | userns-path,userns-shape | test |  |
| `src/uretprobe_hazard.rs:1868` | assert_eq!(crate::userns::parse_user_ns_link("pid:[4026531837]"), None); | userns-path | test |  |
| `src/uretprobe_hazard.rs:1869` | assert_eq!(crate::userns::parse_user_ns_link(""), None); | userns-path | test |  |
| `src/uretprobe_hazard.rs:1970` | let recipe = caps::setcap_command(binary); | cap-setcap,caps-path | test |  |
| `src/uretprobe_hazard.rs:1971` | let full = caps::minimal_live_mask(); | cap-minimal-mask,caps-path | test |  |
| `src/uretprobe_hazard.rs:1974` | caps::CAP_BPF_BIT, | cap-bit,caps-path | test |  |
| `src/uretprobe_hazard.rs:1978` | caps::CAP_PERFMON_BIT, | cap-bit,caps-path | test |  |
| `src/uretprobe_hazard.rs:2006` | facts(false, Some(1u64 << CAP_SYS_ADMIN_BIT), Some(2)), | cap-bit | test |  |
| `src/uretprobe_hazard.rs:2073` | let status = "Name:\\tx\\nCapEff:\\t0000000000200000\\n"; | cap-eff-line | test |  |
| `src/uretprobe_hazard.rs:2075` | assert_eq!(status_cap_eff("CapEff:\\tzz\\n"), None); | cap-eff-line | test |  |
| `src/uretprobe_hazard.rs:2080` | Ok("user:[4026531837]".into()), | userns-shape | test |  |
| `src/uretprobe_hazard.rs:2096` | Ok("user:[4026532001]".into()), | userns-shape | test |  |
| `src/uretprobe_hazard.rs:2511` | let sets = crate::caps::read_sets_via_capget().expect("capget succeeds"); | cap-read-capget,caps-path | test |  |
| `src/uretprobe_hazard.rs:2512` | let keep = crate::caps::post_setup_keep(true, true, false, sets.effective); | cap-post-keep,caps-path | test |  |
| `src/uretprobe_hazard.rs:2513` | let needed = crate::caps::post_setup_shed_needed(keep, sets); | cap-post-needed,caps-path | test |  |
| `src/uretprobe_hazard.rs:2533` | let post_sets = crate::caps::read_sets_via_capget().expect("capget succeeds"); | cap-read-capget,caps-path | test |  |
| `src/uretprobe_hazard.rs:2594` | let sets = crate::caps::read_sets_via_capget().expect("capget succeeds"); | cap-read-capget,caps-path | test |  |
| `src/uretprobe_hazard.rs:2595` | let keep = crate::caps::post_setup_keep(true, true, false, sets.effective); | cap-post-keep,caps-path | test |  |
| `src/uretprobe_hazard.rs:2596` | let needed = crate::caps::post_setup_shed_needed(keep, sets); | cap-post-needed,caps-path | test |  |
| `src/uretprobe_hazard.rs:2619` | let post_sets = crate::caps::read_sets_via_capget().expect("capget succeeds"); | cap-read-capget,caps-path | test |  |
| `src/userns.rs:29` | pub const CAUSE_CODE: &str = "user-namespace-without-host-capabilities"; | userns-cause-code | prod | STAYS (app-owned, unchanged message text) |
| `src/userns.rs:37` | pub const CAUSE_LINE: &str = "capture is unavailable here because BPF and uprobes need \\ | userns-cause-line | prod | STAYS (app-owned, unchanged message text) |
| `src/userns.rs:43` | pub const NEXT_STEP: &str = | userns-next | prod | STAYS (app-owned, unchanged message text) |
| `src/userns.rs:51` | pub fn classify(link: std::io::Result<String>) -> ObserverUserNs { | userns-classify-def,userns-enum | prod | SHAPE (live adapter: pinned grammar, app escaper, shared verdict) |
| `src/userns.rs:69` | let digits = link.strip_prefix("user:[")?.strip_suffix(']')?; | userns-shape | prod | OUT (procfs owns ns-link parsing; hostenv keeps no copy) |
| `src/userns.rs:78` | pub fn observer() -> &'static ObserverUserNs { | userns-enum,userns-observer-def | prod | SHAPE (live shared reader, app-owned cache) |
| `src/userns.rs:79` | static OBSERVER: OnceLock<ObserverUserNs> = OnceLock::new(); | userns-enum | prod | SHAPE (live shared reader, app-owned cache) |
| `src/userns.rs:80` | OBSERVER.get_or_init(\|\| classify(read_own_userns_link())) | userns-read-own | prod | SHAPE (live shared reader, app-owned cache) |
| `src/userns.rs:85` | pub fn in_init_user_ns() -> Option<bool> { | userns-init | prod | SHAPE (live accessor to the app singleton) |
| `src/userns.rs:96` | classify(Ok("user:[4026531837]".to_string())), | userns-shape | test |  |
| `src/userns.rs:97` | ObserverUserNs::Initial | userns-enum | test |  |
| `src/userns.rs:100` | classify(Ok("user:[4026532001]".to_string())), | userns-shape | test |  |
| `src/userns.rs:101` | ObserverUserNs::Nested | userns-enum | test |  |
| `src/userns.rs:105` | ObserverUserNs::Unknown(_) | userns-enum | test |  |
| `src/userns.rs:109` | ObserverUserNs::Unknown(_) | userns-enum | test |  |
| `src/userns.rs:112` | parse_user_ns_link("user:[4026531837]"), | userns-shape | test |  |
| `src/userns.rs:113` | Some(INIT_USER_NS_INODE) | userns-inode | test |  |
| `src/userns.rs:119` | assert_eq!(CAUSE_LINE.lines().count(), 1); | userns-cause-line | test |  |
| `src/userns.rs:120` | assert!(CAUSE_LINE.contains(CAUSE_CODE), "{CAUSE_LINE}"); | userns-cause-code,userns-cause-line | test |  |
| `src/userns.rs:122` | CAUSE_LINE.starts_with("capture is unavailable here because BPF and uprobes need"), | userns-cause-line | test |  |
| `src/userns.rs:123` | "{CAUSE_LINE}" | userns-cause-line | test |  |
| `src/userns.rs:125` | assert!(CAUSE_LINE.contains("deploy/README.md"), "{CAUSE_LINE}"); | userns-cause-line | test |  |
| `src/userns.rs:126` | assert!(CAUSE_LINE.len() < 1024, "{CAUSE_LINE}"); | userns-cause-line | test |  |
| `src/userns.rs:127` | assert!(NEXT_STEP.len() < 256, "{NEXT_STEP}"); | userns-next | test |  |
<!-- generated:end -->
