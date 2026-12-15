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
+ `crates/` (minus `crates/shared/`, whose beside-built crates reuse
the same symbol names) for the hostenv battery: fd-limit and lease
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
message-text contents are covered by their matcher's row (decision
points are all matched); `crates/ebpf` and `crates/ebpf-common`
have no hostenv use. `tests/` is out of scope by brief (guards
and fixtures there touch hostenv vocabulary - e.g.
`tests/architecture_guards.rs` pins the `setrlimit` sites,
`tests/capture_stderr_delivery.rs` and
`tests/t7_adaptive_capacity.rs` use rlimit/EMFILE fixtures; the
universe exclusion is by brief regardless).

Ownership handoff (plan section 2.8 rule 2): `/proc` text parsers
have one owner, `scopekit-procfs`. Hostenv keeps no copy of the
`CapEff` or `user:[N]` grammars; its one inline `CapEff` read
(inside `caps::read_effective`) is marked `TODO(wave3-step0)` and
the needed `hostenv -> procfs` edge is recorded in the fix-1
report.

Out-of-battery handoffs (prose, not generated rows):
`parse_cap_eff` in `src/uretprobe_hazard.rs` and in `src/caps.rs`
(procfs owns CapEff parsing); `parse_user_ns_link` in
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
| `crates/devtools/regroup/tests/common/mod.rs:38` | for entry in std::fs::read_dir(&dir).expect("readdir") { | close-readdir | test |  |
| `crates/devtools/regroup/tests/roundtrip.rs:23` | for entry in std::fs::read_dir(&dir).expect("readdir") { | close-readdir | test |  |
| `crates/discover/src/isolation.rs:1779` | fn prlimit64_on_other_pids_evaluates_to_eacces() { | rlimit-prlimit | test |  |
| `crates/discover/src/isolation.rs:1787` | libc::SYS_prlimit64 as u32, | rlimit-prlimit | test |  |
| `crates/discover/src/isolation.rs:1788` | "wrong number for prlimit64" | rlimit-prlimit | test |  |
| `crates/discover/src/isolation.rs:1793` | "prlimit64 on self must stay allowed" | rlimit-prlimit | test |  |
| `crates/discover/src/isolation.rs:1799` | "prlimit64 on pid {pid} escapes the fence" | rlimit-prlimit | test |  |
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
| `src/allocator.rs:48` | pub const MALLOC_ARENA_CAP: i32 = 2; | alloc-cap | prod | PORTED (`allocator::*`, verbatim) |
| `src/allocator.rs:51` | pub const MALLOC_ARENA_ENV: &str = "MALLOC_ARENA_MAX"; | alloc-env,alloc-max | prod | PORTED (`allocator::*`, verbatim) |
| `src/allocator.rs:55` | pub enum AllocatorTuning { | alloc-tuning | prod | PORTED (`allocator::AllocatorTuning`) |
| `src/allocator.rs:73` | pub fn decide_arena_cap(env: Option<&OsStr>) -> Option<i32> { | alloc-decide | prod | PORTED (`allocator::decide_arena_cap`) |
| `src/allocator.rs:77` | Some(MALLOC_ARENA_CAP) | alloc-cap | prod | PORTED (`allocator::decide_arena_cap`) |
| `src/allocator.rs:84` | fn set_arena_max(arenas: i32) -> bool { | alloc-set | prod | PORTED (private helper) |
| `src/allocator.rs:91` | unsafe { libc::mallopt(libc::M_ARENA_MAX, arenas as libc::c_int) != 0 } | alloc-m-arena,alloc-mallopt | prod | PORTED (private helper) |
| `src/allocator.rs:101` | fn arenas_supported() -> bool { | alloc-supported | prod | PORTED (private helper) |
| `src/allocator.rs:109` | fn map_set_result(ok: bool, arenas: i32) -> AllocatorTuning { | alloc-map,alloc-tuning | prod | PORTED (`allocator::AllocatorTuning`) |
| `src/allocator.rs:111` | AllocatorTuning::Applied { arenas } | alloc-tuning | prod | PORTED (`allocator::AllocatorTuning`) |
| `src/allocator.rs:113` | AllocatorTuning::Failed | alloc-tuning | prod | PORTED (`allocator::AllocatorTuning`) |
| `src/allocator.rs:119` | pub fn apply_allocator_tuning_for_env(env: Option<&OsStr>) -> AllocatorTuning { | alloc-apply-env,alloc-tuning | prod | PORTED (`allocator::AllocatorTuning`) |
| `src/allocator.rs:120` | let Some(arenas) = decide_arena_cap(env) else { | alloc-decide | prod | PORTED (`allocator::decide_arena_cap`) |
| `src/allocator.rs:121` | return AllocatorTuning::SkippedEnvVar; | alloc-tuning | prod | PORTED (`allocator::AllocatorTuning`) |
| `src/allocator.rs:123` | if !arenas_supported() { | alloc-supported | prod | PORTED (private helper) |
| `src/allocator.rs:124` | return AllocatorTuning::Unsupported; | alloc-tuning | prod | PORTED (`allocator::AllocatorTuning`) |
| `src/allocator.rs:126` | map_set_result(set_arena_max(arenas), arenas) | alloc-map,alloc-set | prod | PORTED (`allocator::apply_allocator_tuning_for_env`) |
| `src/allocator.rs:133` | pub fn apply_allocator_tuning() -> AllocatorTuning { | alloc-apply,alloc-tuning | prod | PORTED (`allocator::AllocatorTuning`) |
| `src/allocator.rs:134` | apply_allocator_tuning_for_env(std::env::var_os(MALLOC_ARENA_ENV).as_deref()) | alloc-apply-env,alloc-env | prod | PORTED (`allocator::apply_allocator_tuning`) |
| `src/allocator.rs:143` | assert_eq!(decide_arena_cap(None), Some(MALLOC_ARENA_CAP)); | alloc-cap,alloc-decide | test |  |
| `src/allocator.rs:144` | assert_eq!(MALLOC_ARENA_CAP, 2); | alloc-cap | test |  |
| `src/allocator.rs:151` | decide_arena_cap(Some(OsStr::new(value))), | alloc-decide | test |  |
| `src/allocator.rs:153` | "explicit MALLOC_ARENA_MAX={value:?} must win" | alloc-max | test |  |
| `src/allocator.rs:161` | apply_allocator_tuning_for_env(Some(OsStr::new("8"))), | alloc-apply-env | test |  |
| `src/allocator.rs:162` | AllocatorTuning::SkippedEnvVar | alloc-tuning | test |  |
| `src/allocator.rs:169` | map_set_result(true, 2), | alloc-map | test |  |
| `src/allocator.rs:170` | AllocatorTuning::Applied { arenas: 2 } | alloc-tuning | test |  |
| `src/allocator.rs:172` | assert_eq!(map_set_result(false, 2), AllocatorTuning::Failed); | alloc-map,alloc-tuning | test |  |
| `src/allocator.rs:189` | apply_allocator_tuning_for_env(None), | alloc-apply-env | test |  |
| `src/allocator.rs:190` | AllocatorTuning::Applied { arenas: 2 } | alloc-tuning | test |  |
| `src/allocator.rs:196` | std::env::set_var(MALLOC_ARENA_ENV, "8"); | alloc-env | test |  |
| `src/allocator.rs:198` | assert_eq!(apply_allocator_tuning(), AllocatorTuning::SkippedEnvVar); | alloc-apply,alloc-tuning | test |  |
| `src/allocator.rs:200` | std::env::remove_var(MALLOC_ARENA_ENV); | alloc-env | test |  |
| `src/allocator.rs:203` | apply_allocator_tuning(), | alloc-apply | test |  |
| `src/allocator.rs:204` | AllocatorTuning::Applied { arenas: 2 } | alloc-tuning | test |  |
| `src/allocator.rs:212` | apply_allocator_tuning_for_env(None), | alloc-apply-env | test |  |
| `src/allocator.rs:213` | AllocatorTuning::Unsupported | alloc-tuning | test |  |
| `src/attach/cleanup_worker.rs:733` | Arc::new(crate::caps::drop_to_keep), | cap-drop,caps-path | prod | SERVED (path swap) |
| `src/attach/counter_banks.rs:206` | let soft = match read_fd_snapshot()?.soft_limit { | fd-read-snapshot | prod | SERVED (through the reshaped reader) |
| `src/attach/counter_banks.rs:207` | FdLimit::Finite(limit) => Some(limit), | fd-limit-type | prod | SERVED (through the reshaped reader) |
| `src/attach/counter_banks.rs:208` | FdLimit::Unlimited => None, | fd-limit-type | prod | SERVED (through the reshaped reader) |
| `src/attach/counter_banks/budgets.rs:460` | pub(super) enum FdLimit { | fd-limit-type | prod | SHAPE (shell stays for `BankRefusal`; reads via `read_nofile_limits` + `open_fd_count_in`, S5; the `RLIM_INFINITY` rule stays; overflow→`Budget` vs `None` noted in round-0 report) |
| `src/attach/counter_banks/budgets.rs:466` | pub(super) struct FdSnapshot { | fd-snapshot-type | prod | SHAPE (shell stays for `BankRefusal`; reads via `read_nofile_limits` + `open_fd_count_in`, S5; the `RLIM_INFINITY` rule stays; overflow→`Budget` vs `None` noted in round-0 report) |
| `src/attach/counter_banks/budgets.rs:467` | pub(super) soft_limit: FdLimit, | fd-limit-type | prod | SHAPE (shell stays for `BankRefusal`; reads via `read_nofile_limits` + `open_fd_count_in`, S5; the `RLIM_INFINITY` rule stays; overflow→`Budget` vs `None` noted in round-0 report) |
| `src/attach/counter_banks/budgets.rs:471` | pub(super) fn check_fd_headroom_with( | fd-check-headroom | prod | SHAPE (shell stays for `BankRefusal`; reads via `read_nofile_limits` + `open_fd_count_in`, S5; the `RLIM_INFINITY` rule stays; overflow→`Budget` vs `None` noted in round-0 report) |
| `src/attach/counter_banks/budgets.rs:473` | read: impl FnOnce() -> Result<FdSnapshot, BankRefusal>, | fd-snapshot-type | prod | SHAPE (shell stays for `BankRefusal`; reads via `read_nofile_limits` + `open_fd_count_in`, S5; the `RLIM_INFINITY` rule stays; overflow→`Budget` vs `None` noted in round-0 report) |
| `src/attach/counter_banks/budgets.rs:485` | FdLimit::Finite(limit) if total > limit => Err(BankRefusal::BudgetExhausted { | fd-limit-type | prod | SHAPE (shell stays for `BankRefusal`; reads via `read_nofile_limits` + `open_fd_count_in`, S5; the `RLIM_INFINITY` rule stays; overflow→`Budget` vs `None` noted in round-0 report) |
| `src/attach/counter_banks/budgets.rs:494` | pub(super) fn read_fd_snapshot() -> Result<FdSnapshot, BankRefusal> { | fd-read-snapshot,fd-snapshot-type | prod | SHAPE (shell stays for `BankRefusal`; reads via `read_nofile_limits` + `open_fd_count_in`, S5; the `RLIM_INFINITY` rule stays; overflow→`Budget` vs `None` noted in round-0 report) |
| `src/attach/counter_banks/budgets.rs:496` | rlim_cur: 0, | rlimit-cur | prod |  |
| `src/attach/counter_banks/budgets.rs:497` | rlim_max: 0, | rlimit-max | prod |  |
| `src/attach/counter_banks/budgets.rs:500` | if unsafe { libc::getrlimit(libc::RLIMIT_NOFILE, &mut limit) } != 0 { | rlimit-get,rlimit-nofile | prod | SHAPE (shell stays for `BankRefusal`; reads via `read_nofile_limits` + `open_fd_count_in`, S5; the `RLIM_INFINITY` rule stays; overflow→`Budget` vs `None` noted in round-0 report) |
| `src/attach/counter_banks/budgets.rs:503` | let soft_limit = if limit.rlim_cur == libc::RLIM_INFINITY { | rlimit-cur,rlimit-infty | prod | SHAPE (shell stays for `BankRefusal`; reads via `read_nofile_limits` + `open_fd_count_in`, S5; the `RLIM_INFINITY` rule stays; overflow→`Budget` vs `None` noted in round-0 report) |
| `src/attach/counter_banks/budgets.rs:504` | FdLimit::Unlimited | fd-limit-type | prod | SHAPE (shell stays for `BankRefusal`; reads via `read_nofile_limits` + `open_fd_count_in`, S5; the `RLIM_INFINITY` rule stays; overflow→`Budget` vs `None` noted in round-0 report) |
| `src/attach/counter_banks/budgets.rs:506` | FdLimit::Finite(limit.rlim_cur) | fd-limit-type,rlimit-cur | prod | SHAPE (shell stays for `BankRefusal`; reads via `read_nofile_limits` + `open_fd_count_in`, S5; the `RLIM_INFINITY` rule stays; overflow→`Budget` vs `None` noted in round-0 report) |
| `src/attach/counter_banks/budgets.rs:508` | let entries = std::fs::read_dir("/proc/self/fd").map_err(\|_\| BankRefusal::Native)?; | fd-self-fd | prod | SHAPE (shell stays for `BankRefusal`; reads via `read_nofile_limits` + `open_fd_count_in`, S5; the `RLIM_INFINITY` rule stays; overflow→`Budget` vs `None` noted in round-0 report) |
| `src/attach/counter_banks/budgets.rs:515` | Ok(FdSnapshot { | fd-snapshot-type | prod | SHAPE (shell stays for `BankRefusal`; reads via `read_nofile_limits` + `open_fd_count_in`, S5; the `RLIM_INFINITY` rule stays; overflow→`Budget` vs `None` noted in round-0 report) |
| `src/attach/counter_banks/budgets.rs:844` | impl FdSnapshot { | fd-snapshot-type | prod | SHAPE (same primitives; `DetailToggleRefusal` mapping stays) |
| `src/attach/counter_banks/budgets.rs:848` | soft_limit: FdLimit::Finite(soft), | fd-limit-type | test |  |
| `src/attach/counter_banks/budgets.rs:856` | soft_limit: FdLimit::Unlimited, | fd-limit-type | test |  |
| `src/attach/counter_banks/budgets.rs:864` | pub(super) fn admit_detail_child_fds( | fd-admit-child | prod | SHAPE (same primitives; `DetailToggleRefusal` mapping stays) |
| `src/attach/counter_banks/budgets.rs:866` | read: impl FnOnce() -> Result<FdSnapshot, BankRefusal>, | fd-snapshot-type | prod | SHAPE (same primitives; `DetailToggleRefusal` mapping stays) |
| `src/attach/counter_banks/budgets.rs:868` | check_fd_headroom_with(file_descriptors, read).map_err(\|_\| DetailToggleRefusal::Budget) | fd-check-headroom | prod | SHAPE (same primitives; `DetailToggleRefusal` mapping stays) |
| `src/attach/counter_banks/collect.rs:834` | admit_detail_child_fds(fds, read_fd_snapshot)?; | fd-admit-child,fd-read-snapshot | prod | SERVED (through the reshaped reader) |
| `src/attach/counter_banks/collect.rs:1056` | admit_detail_child_fds(envelope.file_descriptors, read_fd_snapshot)?; | fd-admit-child,fd-read-snapshot | prod | SERVED (through the reshaped reader) |
| `src/attach/counter_banks/io.rs:890` | check_fd_headroom_with(fds, read_fd_snapshot).map_err(\|refusal\| (refusal, None))?; | fd-check-headroom,fd-read-snapshot | prod | SERVED (through the reshaped reader) |
| `src/attach/counter_banks/tests.rs:81` | fd_preflight: Option<(usize, Result<FdSnapshot, BankRefusal>)>, | fd-preflight,fd-snapshot-type | test |  |
| `src/attach/counter_banks/tests.rs:82` | fd_stage_snapshot: Option<Result<FdSnapshot, BankRefusal>>, | fd-snapshot-type | test |  |
| `src/attach/counter_banks/tests.rs:147` | if let Some((required, snapshot)) = self.fd_preflight.take() { | fd-preflight | test |  |
| `src/attach/counter_banks/tests.rs:148` | check_fd_headroom_with(required, \|\| { | fd-check-headroom | test |  |
| `src/attach/counter_banks/tests.rs:170` | check_fd_headroom_with(required, \|\| { | fd-check-headroom | test |  |
| `src/attach/counter_banks/tests.rs:3226` | Ok(FdSnapshot { | fd-snapshot-type | test |  |
| `src/attach/counter_banks/tests.rs:3227` | soft_limit: FdLimit::Finite(124), | fd-limit-type | test |  |
| `src/attach/counter_banks/tests.rs:3235` | Ok(FdSnapshot { | fd-snapshot-type | test |  |
| `src/attach/counter_banks/tests.rs:3236` | soft_limit: FdLimit::Finite(123), | fd-limit-type | test |  |
| `src/attach/counter_banks/tests.rs:3254` | Ok(FdSnapshot { | fd-snapshot-type | test |  |
| `src/attach/counter_banks/tests.rs:3255` | soft_limit: FdLimit::Finite(u64::MAX), | fd-limit-type | test |  |
| `src/attach/counter_banks/tests.rs:3263` | Ok(FdSnapshot { | fd-snapshot-type | test |  |
| `src/attach/counter_banks/tests.rs:3264` | soft_limit: FdLimit::Unlimited, | fd-limit-type | test |  |
| `src/attach/counter_banks/tests.rs:3272` | Ok(FdSnapshot { | fd-snapshot-type | test |  |
| `src/attach/counter_banks/tests.rs:3273` | soft_limit: FdLimit::Unlimited, | fd-limit-type | test |  |
| `src/attach/counter_banks/tests.rs:3281` | Ok(FdSnapshot { | fd-snapshot-type | test |  |
| `src/attach/counter_banks/tests.rs:3282` | soft_limit: FdLimit::Unlimited, | fd-limit-type | test |  |
| `src/attach/counter_banks/tests.rs:3309` | io.fd_preflight = Some((required, snapshot)); | fd-preflight | test |  |
| `src/attach/counter_banks/tests.rs:3394` | io.fd_stage_snapshot = Some(Ok(FdSnapshot { | fd-snapshot-type | test |  |
| `src/attach/counter_banks/tests.rs:3395` | soft_limit: FdLimit::Finite(65_536), | fd-limit-type | test |  |
| `src/attach/counter_banks/tests.rs:3521` | Ok(FdSnapshot { | fd-snapshot-type | test |  |
| `src/attach/counter_banks/tests.rs:3522` | soft_limit: FdLimit::Finite(103), | fd-limit-type | test |  |
| `src/attach/counter_banks/tests.rs:3530` | Ok(FdSnapshot { | fd-snapshot-type | test |  |
| `src/attach/counter_banks/tests.rs:3531` | soft_limit: FdLimit::Finite(103), | fd-limit-type | test |  |
| `src/attach/counter_banks/tests.rs:3539` | Ok(FdSnapshot { | fd-snapshot-type | test |  |
| `src/attach/counter_banks/tests.rs:3540` | soft_limit: FdLimit::Finite(103), | fd-limit-type | test |  |
| `src/attach/counter_banks/tests.rs:3548` | Ok(FdSnapshot { | fd-snapshot-type | test |  |
| `src/attach/counter_banks/tests.rs:3549` | soft_limit: FdLimit::Finite(102), | fd-limit-type | test |  |
| `src/attach/counter_banks/tests.rs:3567` | Ok(FdSnapshot { | fd-snapshot-type | test |  |
| `src/attach/counter_banks/tests.rs:3568` | soft_limit: FdLimit::Finite(u64::MAX), | fd-limit-type | test |  |
| `src/attach/counter_banks/tests.rs:3576` | Ok(FdSnapshot { | fd-snapshot-type | test |  |
| `src/attach/counter_banks/tests.rs:3577` | soft_limit: FdLimit::Unlimited, | fd-limit-type | test |  |
| `src/attach/counter_banks/tests.rs:3585` | Ok(FdSnapshot { | fd-snapshot-type | test |  |
| `src/attach/counter_banks/tests.rs:3586` | soft_limit: FdLimit::Unlimited, | fd-limit-type | test |  |
| `src/attach/counter_banks/tests.rs:3734` | io.fd_preflight = Some(( | fd-preflight | test |  |
| `src/attach/counter_banks/tests.rs:3736` | Ok(FdSnapshot { | fd-snapshot-type | test |  |
| `src/attach/counter_banks/tests.rs:3737` | soft_limit: FdLimit::Finite(1024), | fd-limit-type | test |  |
| `src/attach/counter_banks/tests.rs:4186` | rlim_cur: 0, | rlimit-cur | test |  |
| `src/attach/counter_banks/tests.rs:4187` | rlim_max: 0, | rlimit-max | test |  |
| `src/attach/counter_banks/tests.rs:4190` | unsafe { libc::getrlimit(libc::RLIMIT_NOFILE, &mut limit) }, | rlimit-get,rlimit-nofile | test | TEST (stays) |
| `src/attach/counter_banks/tests.rs:4193` | if limit.rlim_cur == libc::RLIM_INFINITY { | rlimit-cur,rlimit-infty | test |  |
| `src/attach/counter_banks/tests.rs:4196` | assert_eq!(budgets.fd.soft, Some(limit.rlim_cur)); | rlimit-cur | test |  |
| `src/attach/counter_banks/tests.rs:6991` | super::admit_detail_child_fds(fds, \|\| Ok(super::FdSnapshot::scripted(fds as u64, 0))) | fd-admit-child,fd-snapshot-type | test |  |
| `src/attach/counter_banks/tests.rs:6995` | super::admit_detail_child_fds(fds, \|\| Ok(super::FdSnapshot::scripted(fds as u64 - 1, 0))) | fd-admit-child,fd-snapshot-type | test |  |
| `src/attach/counter_banks/tests.rs:7000` | super::admit_detail_child_fds(fds, \|\| Ok(super::FdSnapshot::scripted_unlimited( | fd-admit-child,fd-snapshot-type | test |  |
| `src/attach/counter_banks/tests.rs:7008` | super::admit_detail_child_fds(fds, \|\| Ok(super::FdSnapshot::scripted_unlimited(u64::MAX))) | fd-admit-child,fd-snapshot-type | test |  |
| `src/attach/counter_banks/tests.rs:7013` | super::admit_detail_child_fds(fds, \|\| Err(super::BankRefusal::Native)).unwrap_err(), | fd-admit-child | test |  |
| `src/attach/counter_banks/tests/envelope_tests.rs:135` | rlim_cur: 0, | rlimit-cur | test |  |
| `src/attach/counter_banks/tests/envelope_tests.rs:136` | rlim_max: 0, | rlimit-max | test |  |
| `src/attach/counter_banks/tests/envelope_tests.rs:140` | unsafe { libc::getrlimit(libc::RLIMIT_NOFILE, &mut limit) }, | rlimit-get,rlimit-nofile | test | TEST (stays) |
| `src/attach/counter_banks/tests/envelope_tests.rs:145` | (limit.rlim_cur != libc::RLIM_INFINITY).then_some(limit.rlim_cur) | rlimit-cur,rlimit-infty | test |  |
| `src/attach/identity_iter/tests.rs:4628` | libc::EMFILE | fd-emfile | test |  |
| `src/attach/instance_tests.rs:2599` | ReservationOwner::for_examined(SegmentPolicy::from_headroom(128, 0, 0), 0), | fd-for-examined,fd-from-headroom,fd-reservation,fd-segment-policy | test |  |
| `src/attach/instance_tests.rs:2666` | ReservationOwner::for_examined(SegmentPolicy::from_headroom(128, 0, 0), 1), | fd-for-examined,fd-from-headroom,fd-reservation,fd-segment-policy | test |  |
| `src/attach/inventory/activation/privileged_tests.rs:1915` | let count = std::fs::read_dir("/proc/self/fd")? | fd-self-fd | test |  |
| `src/attach/inventory/activation/privileged_tests.rs:1920` | ensure!(unsafe { libc::getrlimit(libc::RLIMIT_NOFILE, &mut limit) } == 0); | rlimit-get,rlimit-nofile | test | TEST (stays) |
| `src/attach/inventory/activation/privileged_tests.rs:1926` | "soft":limit.rlim_cur,"hard":limit.rlim_max | rlimit-cur,rlimit-max | test |  |
| `src/attach/inventory/activation/privileged_tests.rs:1930` | limit.rlim_cur, limit.rlim_max | rlimit-cur,rlimit-max | test |  |
| `src/attach/inventory/activation/privileged_tests.rs:1980` | "count_semantics":"/proc/self/fd enumeration includes its own fd; sampled occupancy, not attach peak", | fd-self-fd | test |  |
| `src/attach/inventory/activation/privileged_tests.rs:2128` | let soft = sample["soft"].as_u64().context("RLIMIT_NOFILE soft")?; | rlimit-nofile | test |  |
| `src/attach/inventory/activation/privileged_tests.rs:2129` | let hard = sample["hard"].as_u64().context("RLIMIT_NOFILE hard")?; | rlimit-nofile | test |  |
| `src/attach/inventory/activation/privileged_tests.rs:6060` | let open_fds = std::fs::read_dir("/proc/self/fd")? | fd-self-fd | test |  |
| `src/attach/inventory/activation/privileged_tests.rs:6065` | ensure!(unsafe { libc::getrlimit(libc::RLIMIT_NOFILE, &mut limit) } == 0); | rlimit-get,rlimit-nofile | test | TEST (stays) |
| `src/attach/inventory/activation/privileged_tests.rs:6067` | crate::capacity::t7_boundary_preflight(u64::from(n), limit.rlim_cur, open_fds) | fd-t7-preflight,rlimit-cur | test |  |
| `src/attach/inventory/activation/privileged_tests.rs:6076` | if crate::capacity::t7_is_envelope_exhaustion(&message) { | fd-t7-exhaustion | test |  |
| `src/attach/inventory/activation/privileged_tests.rs:6155` | std::fs::read_dir("/proc/self/fd").map_or(0, Iterator::count) | fd-self-fd | test |  |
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
| `src/attach/inventory/capture/tests.rs:1626` | assert!(receipt.fd_exhausted); | fd-exhausted-flag | test |  |
| `src/attach/inventory/capture/tests.rs:1633` | "the window stopped at EMFILE" | fd-emfile | test |  |
| `src/attach/inventory/capture/tests.rs:1637` | assert!(!retry.fd_exhausted && retry.failed.is_empty(), "{retry:?}"); | fd-exhausted-flag | test |  |
| `src/attach/inventory/capture/tests.rs:1653` | let need = 128 + 3 + FD_RESERVE; | fd-reserve-const | test |  |
| `src/attach/inventory/capture/tests.rs:1654` | assert!(fd_preflight(AttachBackend::Singles, 128, need + 10, 10).is_ok()); | fd-preflight | test |  |
| `src/attach/inventory/capture/tests.rs:1655` | let refused = fd_preflight(AttachBackend::Singles, 128, need + 10, 11).unwrap_err(); | fd-preflight | test |  |
| `src/attach/inventory/capture/tests.rs:1656` | assert_eq!(refused.resource, FD_RESOURCE); | fd-resource | test |  |
| `src/attach/inventory/capture/tests.rs:1663` | error.downcast_ref::<CaptureCapacityLimited>(), | fd-cap-limited | test |  |
| `src/attach/inventory/capture/tests.rs:1667` | fd_preflight(AttachBackend::Singles, u64::MAX, 1 << 20, 0).is_err(), | fd-preflight | test |  |
| `src/attach/inventory/capture/tests.rs:1670` | assert!(fds_in_use().unwrap() > 2); | fd-fds-in-use | test |  |
| `src/attach/inventory/capture/tests.rs:2706` | assert!(receipt.fd_exhausted); | fd-exhausted-flag | test |  |
| `src/attach/inventory/capture/tests.rs:2999` | assert!(receipt.fd_exhausted); | fd-exhausted-flag | test |  |
| `src/attach/inventory/capture/tests.rs:3032` | assert!(receipt.attached.is_empty() && !receipt.fd_exhausted); | fd-exhausted-flag | test |  |
| `src/attach/inventory/capture/tests.rs:3188` | let singles = n + 3 + FD_RESERVE; | fd-reserve-const | test |  |
| `src/attach/inventory/capture/tests.rs:3189` | let multi = MULTI_LINK_BOUND + 3 + FD_RESERVE; | fd-reserve-const | test |  |
| `src/attach/inventory/capture/tests.rs:3190` | assert!(fd_preflight(AttachBackend::Singles, n, singles, 0).is_ok()); | fd-preflight | test |  |
| `src/attach/inventory/capture/tests.rs:3191` | assert!(fd_preflight(AttachBackend::Singles, n, singles - 1, 0).is_err()); | fd-preflight | test |  |
| `src/attach/inventory/capture/tests.rs:3192` | assert!(fd_preflight(AttachBackend::Multi, n, singles - 1, 0).is_ok()); | fd-preflight | test |  |
| `src/attach/inventory/capture/tests.rs:3193` | assert!(fd_preflight(AttachBackend::Multi, n, multi, 0).is_ok()); | fd-preflight | test |  |
| `src/attach/inventory/capture/tests.rs:3194` | let refused = fd_preflight(AttachBackend::Multi, n, multi - 1, 0).unwrap_err(); | fd-preflight | test |  |
| `src/attach/inventory/capture/tests.rs:3204` | assert!(fd_preflight(backend, n, needed + 10, 10).is_ok()); | fd-preflight | test |  |
| `src/attach/inventory/capture/tests.rs:3205` | assert!(fd_preflight(backend, n, needed + 10, 11).is_err()); | fd-preflight | test |  |
| `src/attach/inventory/capture/tests.rs:3210` | (8192 + 3 + FD_RESERVE, MULTI_LINK_BOUND + 3 + FD_RESERVE) | fd-reserve-const | test |  |
| `src/attach/inventory/capture/tests.rs:4037` | let need = links + 3 + FD_RESERVE; | fd-reserve-const | test |  |
| `src/attach/inventory/capture/tests.rs:4039` | fd_preflight(backend, 4096, need + 100, 100).is_ok(), | fd-preflight | test |  |
| `src/attach/inventory/capture/tests.rs:4043` | fd_preflight(backend, 4096, need - 1 + 100, 100).is_err(), | fd-preflight | test |  |
| `src/attach/inventory/capture/tests.rs:4230` | assert!(!receipt.fd_exhausted, "the capture never stops"); | fd-exhausted-flag | test |  |
| `src/attach/inventory/capture/tests.rs:5395` | "the EMFILE group requeues instead of dropping" | fd-emfile | test |  |
| `src/attach/inventory/capture/tests.rs:5403` | assert_eq!(sites_len, 32, "every site survives the EMFILE"); | fd-emfile | test |  |
| `src/attach/inventory/capture/tests.rs:5407` | "the EMFILE keeps the original site storage instead of a survivors-only copy" | fd-emfile | test |  |
| `src/attach/inventory/capture/tests.rs:5414` | "no return group links on EMFILE: {:?}", | fd-emfile | test |  |
| `src/attach/inventory/privileged_tests.rs:130` | std::fs::read_dir("/proc/self/fd").unwrap().count() | fd-self-fd | test |  |
| `src/attach/links.rs:274` | pub(super) fn exhaustion_remedy(enfile: bool) -> &'static str { | fd-remedy | prod | STAYS (attach message text, byte-pinned) |
| `src/attach/links.rs:276` | "the system file table is full (ENFILE)" | fd-enfile | prod | STAYS (attach message text, byte-pinned) |
| `src/attach/links.rs:278` | "raise RLIMIT_NOFILE (ulimit -n) and retry" | rlimit-nofile | prod | STAYS (attach message text, byte-pinned) |
| `src/attach/links.rs:285` | pub(super) fn unfinished_after_exhaustion(slot: u32, enfile: bool) -> (u32, String) { | fd-unfinished | prod | STAYS (attach message text, byte-pinned) |
| `src/attach/links.rs:290` | exhaustion_remedy(enfile) | fd-remedy | prod | STAYS (attach message text, byte-pinned) |
| `src/attach/links.rs:305` | exhaustion_remedy(enfile) | fd-remedy | prod | STAYS (attach message text, byte-pinned) |
| `src/attach/links.rs:313` | pub(crate) fn is_fd_exhaustion(error: &anyhow::Error) -> bool { | fd-is-exhaustion | prod | STAYS (`anyhow` is forbidden in the crate; errno core re-points at switch-over) |
| `src/attach/links.rs:320` | .is_some_and(crate::fd_budget::is_handle_exhaustion_errno) | fd-is-exhaustion-errno,fd-path | prod | STAYS (`anyhow` is forbidden in the crate; errno core re-points at switch-over) |
| `src/attach/links.rs:329` | pub(super) fn attach_chain_errno(error: &anyhow::Error) -> Option<i32> { | fd-chain-errno | prod | STAYS (anyhow shape) |
| `src/attach/member_stop/watchdog.rs:45` | const CAP_KILL: u32 = 5; | cap-kill-wd | prod | SHAPE (numbers re-point to the crate consts; the keep set stays) |
| `src/attach/member_stop/watchdog.rs:48` | const CAP_SYS_PTRACE: u32 = 19; | cap-ptrace-wd | prod | SHAPE (numbers re-point to the crate consts; the keep set stays) |
| `src/attach/member_stop/watchdog.rs:313` | fn watchdog_keep_set(proc_hides_pids: bool) -> u64 { | cap-wd-keep | prod | SHAPE (numbers re-point to the crate consts; the keep set stays) |
| `src/attach/member_stop/watchdog.rs:315` | 1u64 << CAP_SYS_PTRACE | cap-ptrace-wd | prod | SHAPE (numbers re-point to the crate consts; the keep set stays) |
| `src/attach/member_stop/watchdog.rs:319` | (1u64 << CAP_KILL) \| ptrace | cap-kill-wd | prod | SHAPE (numbers re-point to the crate consts; the keep set stays) |
| `src/attach/member_stop/watchdog.rs:373` | if let Err(error) = crate::caps::drop_to_keep(watchdog_keep_set(hides)) { | cap-drop,cap-wd-keep,caps-path | prod | SERVED (path swap; keep set stays) |
| `src/attach/member_stop/watchdog.rs:575` | assert_eq!(watchdog_keep_set(false), 1u64 << CAP_KILL); | cap-kill-wd,cap-wd-keep | test |  |
| `src/attach/member_stop/watchdog.rs:577` | watchdog_keep_set(true), | cap-wd-keep | test |  |
| `src/attach/member_stop/watchdog.rs:578` | (1u64 << CAP_KILL) \| (1u64 << CAP_SYS_PTRACE) | cap-kill-wd,cap-ptrace-wd | test |  |
| `src/attach/member_stop/watchdog.rs:759` | let effective = u64::from_str_radix(&field(status, "CapEff:"), 16).unwrap(); | cap-eff-line | test |  |
| `src/attach/member_stop/watchdog.rs:761` | effective & !(1u64 << CAP_KILL), | cap-kill-wd | test |  |
| `src/attach/member_stop/watchdog.rs:763` | "CapEff {effective:x} beyond CAP_KILL" | cap-kill-wd | test |  |
| `src/attach/multi_host.rs:170` | crate::userns::CAUSE_LINE | userns-cause-line,userns-path | prod | STAYS (message text) |
| `src/attach/multi_host.rs:173` | let missing = crate::caps::missing_in(effective, &crate::caps::LOAD_BITS); | cap-load-bits,cap-missing-in,caps-path | prod | STAYS (multi-host refusals; the `read_effective` input is SERVED per §5) |
| `src/attach/multi_host.rs:181` | } else if effective & (1u64 << crate::caps::CAP_SYS_ADMIN_BIT) != 0 { | cap-bit,caps-path | prod | STAYS (multi-host refusals; the `read_effective` input is SERVED per §5) |
| `src/attach/multi_host.rs:191` | .map(\|cap\| crate::caps::needs_line(cap)) | cap-needs,caps-path | prod | STAYS (multi-host refusals; the `read_effective` input is SERVED per §5) |
| `src/attach/multi_host.rs:197` | crate::caps::setcap_command(binary) | cap-setcap,caps-path | prod | STAYS (multi-host refusals; the `read_effective` input is SERVED per §5) |
| `src/attach/multi_host.rs:215` | let effective = crate::caps::read_effective().unwrap_or(0); | cap-read-eff,caps-path | prod | SERVED (path swap) |
| `src/attach/multi_host.rs:223` | &crate::caps::current_binary(), | cap-current-bin,caps-path | prod | STAYS (multi-host refusals; the `read_effective` input is SERVED per §5) |
| `src/attach/multi_host.rs:224` | crate::userns::in_init_user_ns() | userns-init,userns-path | prod | SERVED (through the singleton; singleton moves at wave 3) |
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
| `src/attach/post_setup_shed_tests.rs:20` | let sets = crate::caps::read_sets_via_capget().expect("capget succeeds"); | cap-read-capget,caps-path | test | TEST (stays; the guard must learn the crate path at switch-over) |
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
| `src/attach/probes_single.rs:351` | let enfile = attach_chain_errno(error) == Some(libc::ENFILE); | fd-chain-errno,fd-enfile | prod | STAYS (attach summary policy: which table to name) |
| `src/attach/probes_single.rs:358` | exhaustion_remedy(enfile) | fd-remedy | prod | STAYS (attach message text, byte-pinned) |
| `src/attach/probes_single.rs:374` | failures.push(unfinished_after_exhaustion(slot.index, enfile)); | fd-unfinished | prod | STAYS (attach message text, byte-pinned) |
| `src/attach/probes_single.rs:399` | if is_fd_exhaustion(&error) { | fd-is-exhaustion | prod | STAYS (through the staying attach classifier) |
| `src/attach/probes_single.rs:400` | let enfile = attach_chain_errno(&error) == Some(libc::ENFILE); | fd-chain-errno,fd-enfile | prod | STAYS (attach summary policy: which table to name) |
| `src/attach/probes_single.rs:411` | exhausted_enfile: enfile, | fd-enfile-flag | prod | STAYS (attach message text, byte-pinned) |
| `src/attach/probes_single.rs:468` | if is_fd_exhaustion(&error) { | fd-is-exhaustion | prod | STAYS (through the staying attach classifier) |
| `src/attach/probes_single.rs:469` | let enfile = attach_chain_errno(&error) == Some(libc::ENFILE); | fd-chain-errno,fd-enfile | prod | STAYS (attach summary policy: which table to name) |
| `src/attach/probes_single.rs:480` | exhausted_enfile: enfile, | fd-enfile-flag | prod | STAYS (attach message text, byte-pinned) |
| `src/attach/probes_single.rs:495` | exhausted_enfile: false, | fd-enfile-flag | prod | STAYS (attach message text, byte-pinned) |
| `src/attach/probes_single.rs:964` | exhausted_enfile: _, | fd-enfile-flag | prod | STAYS (attach message text, byte-pinned) |
| `src/attach/retire.rs:1491` | exhausted_enfile: _, | fd-enfile-flag | prod | STAYS (attach message text, byte-pinned) |
| `src/attach/selected_detailed.rs:1089` | let _ = crate::process::raise_nofile(); | fd-raise | prod | SERVED (same) |
| `src/attach/selected_detailed/multi.rs:19` | for errno in [libc::EOPNOTSUPP, libc::EMFILE] { | fd-emfile | test |  |
| `src/attach/session.rs:872` | let sets = crate::caps::read_sets_via_capget()?; | cap-read-capget,caps-path | prod | SERVED (path swap) |
| `src/attach/session.rs:873` | let keep = crate::caps::post_setup_keep(multi, dynamic_multi, owned, sets.effective); | cap-post-keep,caps-path | prod | STAYS (profile; the read/drop are SERVED per §5) |
| `src/attach/session.rs:874` | if !crate::caps::post_setup_shed_needed(keep, sets) { | cap-post-needed,caps-path | prod | STAYS (profile; the read/drop are SERVED per §5) |
| `src/attach/session.rs:878` | crate::caps::drop_to_keep(keep)?; | cap-drop,caps-path | prod | SERVED (path swap) |
| `src/attach/session.rs:1159` | let _ = crate::process::raise_nofile(); | fd-raise | prod | SERVED (same) |
| `src/attach/tests.rs:6801` | Some(io::Error::from_raw_os_error(libc::EMFILE)) | fd-emfile | test |  |
| `src/attach/tests.rs:6823` | raise RLIMIT_NOFILE (ulimit -n) and retry" | rlimit-nofile | test |  |
| `src/attach/tests.rs:6853` | .then(\|\| io::Error::from_raw_os_error(libc::EMFILE)) | fd-emfile | test |  |
| `src/attach/tests.rs:6894` | for errno in [i32::MIN, libc::EMFILE, i32::MAX] { | fd-emfile | test |  |
| `src/attach/tests.rs:6921` | unfinished_after_exhaustion(u32::MAX, false), | fd-unfinished | test |  |
| `src/attach/tests.rs:6922` | unfinished_after_exhaustion(u32::MAX, true), | fd-unfinished | test |  |
| `src/attach/tests.rs:7199` | for refusal in [None, Some(libc::EOPNOTSUPP), Some(libc::EMFILE)] { | fd-emfile | test |  |
| `src/attach/tests.rs:7347` | Some(libc::EMFILE) => { | fd-emfile | test |  |
| `src/attach/tests.rs:7933` | Some(io::Error::from_raw_os_error(libc::EMFILE)) | fd-emfile | test |  |
| `src/attach/tests.rs:8432` | for error in [libc::EMFILE, libc::ENOTSUP] { | fd-emfile | test |  |
| `src/attach/tests.rs:8457` | assert_eq!(outcome.exhausted, error == libc::EMFILE); | fd-emfile | test |  |
| `src/attach/tests.rs:9000` | let exhausted = std::io::Error::from_raw_os_error(libc::EMFILE); | fd-emfile | test |  |
| `src/attach/tests.rs:9048` | for errno in [libc::EMFILE, libc::ENFILE] { | fd-emfile,fd-enfile | test |  |
| `src/attach/tests.rs:9052` | is_fd_exhaustion(&error), | fd-is-exhaustion | test |  |
| `src/attach/tests.rs:9060` | !is_fd_exhaustion(&error), | fd-is-exhaustion | test |  |
| `src/attach/tests.rs:9072` | (libc::EMFILE, "raise RLIMIT_NOFILE (ulimit -n) and retry"), | fd-emfile,rlimit-nofile | test |  |
| `src/attach/tests.rs:9073` | (libc::ENFILE, "the system file table is full (ENFILE)"), | fd-enfile | test |  |
| `src/attach/tests.rs:9114` | for errno in [libc::EMFILE, libc::ENFILE] { | fd-emfile,fd-enfile | test |  |
| `src/attach/tests.rs:9162` | let exhausted = std::io::Error::from_raw_os_error(libc::EMFILE); | fd-emfile | test |  |
| `src/attach/tests.rs:9190` | for errno in [libc::EMFILE, libc::ENFILE] { | fd-emfile,fd-enfile | test |  |
| `src/attach/tests.rs:9248` | (path == "/b.so" && !is_return).then(\|\| io::Error::from_raw_os_error(libc::EMFILE)) | fd-emfile | test |  |
| `src/attach/tests.rs:9312` | let error = static_attach_error("p11_return", &test_slot(2), aya_attach_errno(libc::EMFILE)); | fd-emfile | test |  |
| `src/attach/tests.rs:9314` | is_fd_exhaustion(&error), | fd-is-exhaustion | test |  |
| `src/attach/tests.rs:9315` | "Aya's typed EMFILE must survive: {error:#}" | fd-emfile | test |  |
| `src/attach/tests.rs:9346` | aya_attach_errno(libc::EMFILE), | fd-emfile | test |  |
| `src/attach/tests.rs:9360` | "{failed_program} must stop after typed Aya EMFILE" | fd-emfile | test |  |
| `src/attach/tests.rs:9466` | aya_attach_errno(libc::EMFILE), | fd-emfile | test |  |
| `src/attach/tests.rs:9534` | bail!("diagnostic mentions EMFILE, but has no errno cause"); | fd-emfile | test |  |
| `src/attach/tests.rs:10476` | let raise = chain.find("raise_nofile()").expect("raise site"); | fd-raise | test |  |
| `src/capacity.rs:466` | occupancy_source: "history Registry limit (runtime RLIMIT_NOFILE-derived, capped)", | rlimit-nofile | prod | STAYS (message text; not a limit read) |
| `src/capacity.rs:2729` | pub const T7_ENVELOPE_RESERVE_FDS: u64 = 64; | fd-t7-reserve | prod | STAYS (test-cell policy; takes served values) |
| `src/capacity.rs:2746` | pub fn t7_boundary_preflight( | fd-t7-preflight | prod | STAYS (test-cell policy; takes served values) |
| `src/capacity.rs:2752` | let required_fds = required_links.saturating_add(T7_ENVELOPE_RESERVE_FDS); | fd-t7-reserve | prod | STAYS (test-cell policy; takes served values) |
| `src/capacity.rs:2757` | ({required_fds} FDs lower bound with {T7_ENVELOPE_RESERVE_FDS} reserve) but only \\ | fd-t7-reserve | prod | STAYS (test-cell policy; takes served values) |
| `src/capacity.rs:2758` | {available_fds} FDs fit under RLIMIT_NOFILE soft={rlimit_soft} with {open_fds} open" | rlimit-nofile | prod | STAYS (test-cell policy; takes served values) |
| `src/capacity.rs:2773` | pub fn t7_is_envelope_exhaustion(message: &str) -> bool { | fd-t7-exhaustion | prod | STAYS (test-cell text matcher) |
| `src/capacity.rs:2776` | \|\| message.contains("EMFILE") | fd-emfile | prod | STAYS (test-cell text matcher) |
| `src/capacity.rs:2777` | \|\| message.contains("ENFILE") | fd-enfile | prod | STAYS (test-cell text matcher) |
| `src/caps.rs:17` | pub(crate) const CAP_CHOWN_BIT: u32 = 0; | cap-bit | prod | PORTED (`caps::CAP_*_BIT`) |
| `src/caps.rs:20` | pub(crate) const CAP_DAC_OVERRIDE_BIT: u32 = 1; | cap-bit | prod | PORTED (`caps::CAP_*_BIT`) |
| `src/caps.rs:23` | pub(crate) const CAP_DAC_READ_SEARCH_BIT: u32 = 2; | cap-bit | prod | PORTED (`caps::CAP_*_BIT`) |
| `src/caps.rs:26` | pub(crate) const CAP_FOWNER_BIT: u32 = 3; | cap-bit | prod | PORTED (`caps::CAP_*_BIT`) |
| `src/caps.rs:29` | pub(crate) const CAP_KILL_BIT: u32 = 5; | cap-bit | prod | PORTED (`caps::CAP_*_BIT`) |
| `src/caps.rs:33` | pub(crate) const CAP_SETGID_BIT: u32 = 6; | cap-bit | prod | PORTED (`caps::CAP_*_BIT`) |
| `src/caps.rs:34` | pub(crate) const CAP_SETUID_BIT: u32 = 7; | cap-bit | prod | PORTED (`caps::CAP_*_BIT`) |
| `src/caps.rs:37` | pub(crate) const CAP_SYS_PTRACE_BIT: u32 = 19; | cap-bit | prod | PORTED (`caps::CAP_*_BIT`) |
| `src/caps.rs:42` | pub(crate) const CAP_SYS_ADMIN_BIT: u32 = 21; | cap-bit | prod | PORTED (`caps::CAP_*_BIT`) |
| `src/caps.rs:44` | pub(crate) const CAP_PERFMON_BIT: u32 = 38; | cap-bit | prod | PORTED (`caps::CAP_*_BIT`) |
| `src/caps.rs:46` | pub(crate) const CAP_BPF_BIT: u32 = 39; | cap-bit | prod | PORTED (`caps::CAP_*_BIT`) |
| `src/caps.rs:49` | pub(crate) const CAP_CHECKPOINT_RESTORE_BIT: u32 = 40; | cap-bit | prod | PORTED (`caps::CAP_*_BIT`) |
| `src/caps.rs:68` | pub(crate) const MINIMAL_LIVE: [KnownCap; 5] = [ | cap-minimal | prod | STAYS (profile) |
| `src/caps.rs:70` | bit: CAP_BPF_BIT, | cap-bit | prod | STAYS (profile) |
| `src/caps.rs:75` | bit: CAP_CHECKPOINT_RESTORE_BIT, | cap-bit | prod | STAYS (profile) |
| `src/caps.rs:80` | bit: CAP_DAC_READ_SEARCH_BIT, | cap-bit | prod | STAYS (profile) |
| `src/caps.rs:85` | bit: CAP_PERFMON_BIT, | cap-bit | prod | STAYS (profile) |
| `src/caps.rs:90` | bit: CAP_SYS_PTRACE_BIT, | cap-bit | prod | STAYS (profile) |
| `src/caps.rs:97` | pub(crate) fn minimal_live_mask() -> u64 { | cap-minimal-mask | prod | STAYS (profile) |
| `src/caps.rs:98` | MINIMAL_LIVE | cap-minimal | prod | STAYS (profile) |
| `src/caps.rs:105` | pub(crate) fn missing_for_live(effective: u64) -> Vec<&'static KnownCap> { | cap-missing-live | prod | STAYS (profile) |
| `src/caps.rs:106` | MINIMAL_LIVE | cap-minimal | prod | STAYS (profile) |
| `src/caps.rs:113` | pub(crate) fn needs_line(cap: &KnownCap) -> String { | cap-needs | prod | STAYS (message text) |
| `src/caps.rs:120` | fn setcap_spec() -> String { | cap-setcap-spec | prod | STAYS (message text) |
| `src/caps.rs:121` | let names: Vec<String> = MINIMAL_LIVE | cap-minimal | prod | STAYS (message text) |
| `src/caps.rs:131` | fn quote_binary(binary: &str) -> String { | cap-quote | prod | STAYS (message text) |
| `src/caps.rs:145` | pub(crate) fn setcap_command(binary: &str) -> String { | cap-setcap | prod | STAYS (message text) |
| `src/caps.rs:146` | format!("sudo setcap '{}' {}", setcap_spec(), quote_binary(binary)) | cap-quote,cap-setcap-spec | prod | STAYS (message text) |
| `src/caps.rs:151` | pub(crate) const LOAD_BITS: [u32; 2] = [CAP_BPF_BIT, CAP_PERFMON_BIT]; | cap-bit,cap-load-bits | prod | STAYS (profile) |
| `src/caps.rs:155` | pub(crate) const TARGET_READ_BITS: [u32; 2] = [CAP_DAC_READ_SEARCH_BIT, CAP_SYS_PTRACE_BIT]; | cap-bit,cap-target-bits | prod | STAYS (profile) |
| `src/caps.rs:158` | pub(crate) const MAP_FILES_BITS: [u32; 1] = [CAP_CHECKPOINT_RESTORE_BIT]; | cap-bit,cap-map-bits | prod | STAYS (profile) |
| `src/caps.rs:162` | pub(crate) fn missing_in(effective: u64, bits: &[u32]) -> Vec<&'static KnownCap> { | cap-missing-in | prod | STAYS (profile) |
| `src/caps.rs:163` | MINIMAL_LIVE | cap-minimal | prod | STAYS (profile) |
| `src/caps.rs:171` | pub(crate) fn current_binary() -> String { | cap-current-bin | prod | STAYS (message text) |
| `src/caps.rs:180` | pub(crate) fn lacking_line(missing: &[&KnownCap], binary: &str) -> String { | cap-lacking-line | prod | STAYS (message text) |
| `src/caps.rs:181` | let needs: Vec<String> = missing.iter().map(\|cap\| needs_line(cap)).collect(); | cap-needs | prod | STAYS (message text) |
| `src/caps.rs:185` | setcap_command(binary) | cap-setcap | prod | STAYS (message text) |
| `src/caps.rs:194` | pub(crate) fn lacking_note( | cap-lacking-note | prod | STAYS (message text + policy) |
| `src/caps.rs:202` | Some(lacking_line(missing, binary)) | cap-lacking-line | prod | STAYS (message text) |
| `src/caps.rs:210` | pub(crate) fn note_lacking(bits: &[u32]) { | cap-note-lacking | prod | STAYS (app glue) |
| `src/caps.rs:212` | static NOTED: AtomicU64 = AtomicU64::new(0); | cap-noted | prod | STAYS (app glue) |
| `src/caps.rs:213` | let Some(effective) = read_effective() else { | cap-read-eff | prod | STAYS (app glue) |
| `src/caps.rs:217` | for cap in missing_in(effective, bits) { | cap-missing-in | prod | STAYS (app glue) |
| `src/caps.rs:219` | if NOTED.fetch_or(bit, Ordering::Relaxed) & bit == 0 { | cap-noted | prod | STAYS (app glue) |
| `src/caps.rs:225` | lacking_note(&newly, &current_binary(), crate::userns::in_init_user_ns()) | cap-current-bin,cap-lacking-note,userns-init,userns-path | prod | SERVED (through the singleton; singleton moves at wave 3) |
| `src/caps.rs:248` | pub(crate) fn post_setup_keep( | cap-post-keep | prod | STAYS (profile) |
| `src/caps.rs:258` | (1u64 << CAP_BPF_BIT) \| (1u64 << CAP_PERFMON_BIT) \| (1u64 << CAP_CHECKPOINT_RESTORE_BIT); | cap-bit | prod | STAYS (profile) |
| `src/caps.rs:260` | effective & !(1u64 << CAP_SYS_ADMIN_BIT) | cap-bit | prod | STAYS (profile) |
| `src/caps.rs:269` | pub(crate) struct CapSets { | cap-sets | prod | PORTED (`caps::CapSets`) |
| `src/caps.rs:278` | pub(crate) fn read_sets_via_capget() -> io::Result<CapSets> { | cap-read-capget,cap-sets | prod | PORTED (`caps::read_sets_via_capget`) |
| `src/caps.rs:279` | let mut header = CapHeader { | cap-header | prod | PORTED (`caps::read_sets_via_capget`) |
| `src/caps.rs:283` | let mut data = [CapData { | cap-data | prod | PORTED (`caps::read_sets_via_capget`) |
| `src/caps.rs:290` | if unsafe { libc::syscall(libc::SYS_capget, &mut header, data.as_mut_ptr()) } != 0 { | cap-sys-get | prod | PORTED (`caps::read_sets_via_capget`) |
| `src/caps.rs:294` | Ok(CapSets { | cap-sets | prod | PORTED (`caps::CapSets`) |
| `src/caps.rs:311` | pub(crate) fn post_setup_shed_needed(keep: u64, sets: CapSets) -> bool { | cap-post-needed,cap-sets | prod | STAYS (profile) |
| `src/caps.rs:320` | pub fn read_effective() -> Option<u64> { | cap-read-eff | prod | PORTED (`caps::read_effective`) |
| `src/caps.rs:328` | .find_map(\|line\| line.strip_prefix("CapEff:"))?; | cap-eff-line | prod | OUT (procfs owns the grammar; the helper deletes when the caller re-points at wave 3 step 0) |
| `src/caps.rs:335` | static INVOKING_EFFECTIVE: AtomicU64 = AtomicU64::new(0); | cap-invoking-static | prod | STAYS (app state) |
| `src/caps.rs:336` | static INVOKING_SET: AtomicBool = AtomicBool::new(false); | cap-invoking-static | prod | STAYS (app state) |
| `src/caps.rs:339` | pub fn set_invoking_effective(mask: u64) { | cap-set-invoking | prod | STAYS (app state) |
| `src/caps.rs:340` | INVOKING_EFFECTIVE.store(mask, Ordering::Relaxed); | cap-invoking-static | prod | STAYS (app state) |
| `src/caps.rs:341` | INVOKING_SET.store(true, Ordering::Relaxed); | cap-invoking-static | prod | STAYS (app state) |
| `src/caps.rs:345` | pub(crate) fn invoking_effective() -> Option<u64> { | cap-invoking | prod | STAYS (app state) |
| `src/caps.rs:346` | if INVOKING_SET.load(Ordering::Relaxed) { | cap-invoking-static | prod | STAYS (app state) |
| `src/caps.rs:347` | Some(INVOKING_EFFECTIVE.load(Ordering::Relaxed)) | cap-invoking-static | prod | STAYS (app state) |
| `src/caps.rs:358` | pub(crate) fn snapshot_test_guard() -> std::sync::MutexGuard<'static, ()> { | cap-snapshot-guard | test | TEST (stays) |
| `src/caps.rs:366` | pub(crate) fn clear_invoking_effective_for_test() { | cap-clear-invoking | test |  |
| `src/caps.rs:367` | INVOKING_SET.store(false, Ordering::Relaxed); | cap-invoking-static | test |  |
| `src/caps.rs:372` | struct CapHeader { | cap-header | prod | PORTED (private impl detail) |
| `src/caps.rs:380` | struct CapData { | cap-data | prod | PORTED (private impl detail) |
| `src/caps.rs:392` | pub(crate) fn drop_to_keep(keep: u64) -> io::Result<()> { | cap-drop | prod | PORTED (`caps::drop_to_keep`) |
| `src/caps.rs:393` | let mut header = CapHeader { | cap-header | prod | PORTED (`caps::drop_to_keep`) |
| `src/caps.rs:397` | let mut current = [CapData { | cap-data | prod | PORTED (`caps::drop_to_keep`) |
| `src/caps.rs:404` | if unsafe { libc::syscall(libc::SYS_capget, &mut header, current.as_mut_ptr()) } != 0 { | cap-sys-get | prod | PORTED (`caps::drop_to_keep`) |
| `src/caps.rs:409` | let half = \|word: CapData, shift: u32\| { | cap-data | prod | PORTED (`caps::drop_to_keep`) |
| `src/caps.rs:412` | CapData { | cap-data | prod | PORTED (`caps::drop_to_keep`) |
| `src/caps.rs:420` | if unsafe { libc::syscall(libc::SYS_capset, &mut header, masked.as_ptr()) } != 0 { | cap-sys-set | prod | PORTED (`caps::drop_to_keep`) |
| `src/caps.rs:427` | libc::PR_CAP_AMBIENT, | cap-ambient | prod | PORTED (`caps::drop_to_keep`) |
| `src/caps.rs:428` | libc::PR_CAP_AMBIENT_CLEAR_ALL, | cap-ambient-clear | prod | PORTED (`caps::drop_to_keep`) |
| `src/caps.rs:458` | pub(crate) fn keep_mask_for_command(command: &crate::cli::Command) -> u64 { | cap-keep-cmd | prod | STAYS (profile) |
| `src/caps.rs:460` | let live = minimal_live_mask(); | cap-minimal-mask | prod | STAYS (profile) |
| `src/caps.rs:461` | let sys_admin = 1u64 << CAP_SYS_ADMIN_BIT; | cap-bit | prod | STAYS (profile) |
| `src/caps.rs:464` | (1u64 << CAP_CHOWN_BIT) \| (1u64 << CAP_DAC_OVERRIDE_BIT) \| (1u64 << CAP_FOWNER_BIT) | cap-bit | prod | STAYS (profile) |
| `src/caps.rs:485` | let ids = (1u64 << CAP_SETUID_BIT) \| (1u64 << CAP_SETGID_BIT) \| (1u64 << CAP_KILL_BIT); | cap-bit | prod | STAYS (profile) |
| `src/caps.rs:501` | 1u64 << CAP_DAC_READ_SEARCH_BIT | cap-bit | prod | STAYS (profile) |
| `src/caps.rs:512` | 1u64 << CAP_DAC_READ_SEARCH_BIT | cap-bit | prod | STAYS (profile) |
| `src/caps.rs:530` | fn sys_admin_fallback_bits(command: &crate::cli::Command) -> u64 { | cap-fallback-bits | prod | STAYS (profile) |
| `src/caps.rs:533` | (1u64 << CAP_BPF_BIT) \| (1u64 << CAP_PERFMON_BIT) \| (1u64 << CAP_CHECKPOINT_RESTORE_BIT); | cap-bit | prod | STAYS (profile) |
| `src/caps.rs:555` | pub(crate) fn keep_mask_for_command_in(effective: u64, command: &crate::cli::Command) -> u64 { | cap-keep-cmd-in | prod | STAYS (profile) |
| `src/caps.rs:556` | let base = keep_mask_for_command(command); | cap-keep-cmd | prod | STAYS (profile) |
| `src/caps.rs:557` | let needs = sys_admin_fallback_bits(command); | cap-fallback-bits | prod | STAYS (profile) |
| `src/caps.rs:559` | base \| (1u64 << CAP_SYS_ADMIN_BIT) | cap-bit | prod | STAYS (profile) |
| `src/caps.rs:569` | pub fn drop_unneeded_for_command(command: &crate::cli::Command) -> io::Result<u64> { | cap-drop-cmd | prod | STAYS (app startup wiring) |
| `src/caps.rs:570` | let effective = read_effective().unwrap_or(0); | cap-read-eff | prod | STAYS (app startup wiring) |
| `src/caps.rs:571` | let keep = keep_mask_for_command_in(effective, command); | cap-keep-cmd-in | prod | STAYS (app startup wiring) |
| `src/caps.rs:572` | drop_to_keep(keep)?; | cap-drop | prod | STAYS (app startup wiring) |
| `src/caps.rs:583` | let names: Vec<&str> = MINIMAL_LIVE.iter().map(\|cap\| cap.name).collect(); | cap-minimal | test |  |
| `src/caps.rs:595` | minimal_live_mask(), | cap-minimal-mask | test |  |
| `src/caps.rs:596` | (1u64 << CAP_BPF_BIT) | cap-bit | test |  |
| `src/caps.rs:597` | \| (1u64 << CAP_CHECKPOINT_RESTORE_BIT) | cap-bit | test |  |
| `src/caps.rs:598` | \| (1u64 << CAP_DAC_READ_SEARCH_BIT) | cap-bit | test |  |
| `src/caps.rs:599` | \| (1u64 << CAP_PERFMON_BIT) | cap-bit | test |  |
| `src/caps.rs:600` | \| (1u64 << CAP_SYS_PTRACE_BIT) | cap-bit | test |  |
| `src/caps.rs:612` | let full = minimal_live_mask(); | cap-minimal-mask | test |  |
| `src/caps.rs:613` | assert!(missing_for_live(full).is_empty()); | cap-missing-live | test |  |
| `src/caps.rs:614` | assert!(missing_for_live(u64::MAX).is_empty()); | cap-missing-live | test |  |
| `src/caps.rs:615` | for cap in &MINIMAL_LIVE { | cap-minimal | test |  |
| `src/caps.rs:617` | missing_for_live(full) | cap-missing-live | test |  |
| `src/caps.rs:623` | let missing = missing_for_live(full & !(1u64 << cap.bit)); | cap-missing-live | test |  |
| `src/caps.rs:626` | needs_line(cap), | cap-needs | test |  |
| `src/caps.rs:632` | let all_missing = missing_for_live(0); | cap-missing-live | test |  |
| `src/caps.rs:633` | assert_eq!(all_missing.len(), MINIMAL_LIVE.len()); | cap-minimal | test |  |
| `src/caps.rs:639` | setcap_command("/usr/local/bin/p11scope"), | cap-setcap | test |  |
| `src/caps.rs:642` | assert_eq!(setcap_command("/usr/local/bin/p11scope").lines().count(), 1); | cap-setcap | test |  |
| `src/caps.rs:647` | let line = setcap_command("/tmp/evil dir/p11scope;id"); | cap-setcap | test |  |
| `src/caps.rs:660` | let full = minimal_live_mask(); | cap-minimal-mask | test |  |
| `src/caps.rs:661` | assert!(missing_in(full, &LOAD_BITS).is_empty()); | cap-load-bits,cap-missing-in | test |  |
| `src/caps.rs:662` | assert!(missing_in(u64::MAX, &LOAD_BITS).is_empty()); | cap-load-bits,cap-missing-in | test |  |
| `src/caps.rs:667` | names(missing_in(full & !(1u64 << CAP_BPF_BIT), &LOAD_BITS)), | cap-bit,cap-load-bits,cap-missing-in | test |  |
| `src/caps.rs:671` | names(missing_in(full & !(1u64 << CAP_PERFMON_BIT), &LOAD_BITS)), | cap-bit,cap-load-bits,cap-missing-in | test |  |
| `src/caps.rs:675` | assert!(missing_in(full & !(1u64 << CAP_CHECKPOINT_RESTORE_BIT), &LOAD_BITS).is_empty()); | cap-bit,cap-load-bits,cap-missing-in | test |  |
| `src/caps.rs:676` | assert!(missing_in(full & !(1u64 << CAP_BPF_BIT), &MAP_FILES_BITS).is_empty()); | cap-bit,cap-map-bits,cap-missing-in | test |  |
| `src/caps.rs:679` | names(missing_in(0, &TARGET_READ_BITS)), | cap-missing-in,cap-target-bits | test |  |
| `src/caps.rs:689` | let line = lacking_line(&missing_in(0, &LOAD_BITS), binary); | cap-lacking-line,cap-load-bits,cap-missing-in | test |  |
| `src/caps.rs:707` | let missing = missing_in(0, &TARGET_READ_BITS); | cap-missing-in,cap-target-bits | test |  |
| `src/caps.rs:709` | lacking_note(&missing, binary, Some(false)), | cap-lacking-note | test |  |
| `src/caps.rs:713` | let old = lacking_line(&missing, binary); | cap-lacking-line | test |  |
| `src/caps.rs:718` | lacking_note(&missing, binary, init_user_ns), | cap-lacking-note | test |  |
| `src/caps.rs:739` | let sys_admin = 1u64 << CAP_SYS_ADMIN_BIT; | cap-bit | test |  |
| `src/caps.rs:740` | let live = minimal_live_mask(); | cap-minimal-mask | test |  |
| `src/caps.rs:741` | assert_eq!(post_setup_keep(true, true, false, live \| sys_admin), live); | cap-post-keep | test |  |
| `src/caps.rs:742` | assert_eq!(post_setup_keep(true, true, false, live), live); | cap-post-keep | test |  |
| `src/caps.rs:743` | assert_eq!(post_setup_keep(true, true, false, u64::MAX), !sys_admin); | cap-post-keep | test |  |
| `src/caps.rs:745` | post_setup_keep(false, false, false, live \| sys_admin), | cap-post-keep | test |  |
| `src/caps.rs:748` | assert_eq!(post_setup_keep(false, false, false, live), live); | cap-post-keep | test |  |
| `src/caps.rs:752` | post_setup_keep(true, false, false, live \| sys_admin), | cap-post-keep | test |  |
| `src/caps.rs:755` | assert_eq!(post_setup_keep(true, false, false, u64::MAX), u64::MAX); | cap-post-keep | test |  |
| `src/caps.rs:758` | post_setup_keep(true, true, true, live \| sys_admin), | cap-post-keep | test |  |
| `src/caps.rs:763` | post_setup_keep(true, true, true, u64::MAX), | cap-post-keep | test |  |
| `src/caps.rs:777` | let sys_admin = 1u64 << CAP_SYS_ADMIN_BIT; | cap-bit | test |  |
| `src/caps.rs:778` | let live = minimal_live_mask(); | cap-minimal-mask | test |  |
| `src/caps.rs:781` | for bit in [CAP_BPF_BIT, CAP_PERFMON_BIT, CAP_CHECKPOINT_RESTORE_BIT] { | cap-bit | test |  |
| `src/caps.rs:784` | post_setup_keep(true, true, false, without), | cap-post-keep | test |  |
| `src/caps.rs:790` | assert_eq!(post_setup_keep(true, true, false, live \| sys_admin), live); | cap-post-keep | test |  |
| `src/caps.rs:792` | sys_admin \| (1u64 << CAP_SYS_PTRACE_BIT) \| (1u64 << CAP_DAC_READ_SEARCH_BIT); | cap-bit | test |  |
| `src/caps.rs:793` | assert_eq!(post_setup_keep(true, true, false, daemonset), daemonset); | cap-post-keep | test |  |
| `src/caps.rs:796` | post_setup_keep(true, true, true, live \| sys_admin), | cap-post-keep | test |  |
| `src/caps.rs:809` | let sys_admin = 1u64 << CAP_SYS_ADMIN_BIT; | cap-bit | test |  |
| `src/caps.rs:810` | let live = minimal_live_mask(); | cap-minimal-mask | test |  |
| `src/caps.rs:811` | let sets = \|effective: u64, permitted: u64, inheritable: u64\| CapSets { | cap-sets | test |  |
| `src/caps.rs:817` | assert!(post_setup_shed_needed( | cap-post-needed | test |  |
| `src/caps.rs:822` | assert!(!post_setup_shed_needed(live, sets(live, live, 0))); | cap-post-needed | test |  |
| `src/caps.rs:823` | assert!(!post_setup_shed_needed(0, sets(0, 0, 0))); | cap-post-needed | test |  |
| `src/caps.rs:825` | sys_admin \| (1u64 << CAP_SYS_PTRACE_BIT) \| (1u64 << CAP_DAC_READ_SEARCH_BIT); | cap-bit | test |  |
| `src/caps.rs:826` | assert!(!post_setup_shed_needed( | cap-post-needed | test |  |
| `src/caps.rs:832` | assert!(post_setup_shed_needed( | cap-post-needed | test |  |
| `src/caps.rs:836` | assert!(post_setup_shed_needed(live, sets(live, live, sys_admin))); | cap-post-needed | test |  |
| `src/caps.rs:837` | assert!(post_setup_shed_needed(0, sets(0, live, 0))); | cap-post-needed | test |  |
| `src/caps.rs:839` | assert!(post_setup_shed_needed( | cap-post-needed | test |  |
| `src/caps.rs:841` | sets(live, 1u64 << CAP_BPF_BIT, 0) | cap-bit | test |  |
| `src/caps.rs:865` | let live = minimal_live_mask(); | cap-minimal-mask | test |  |
| `src/caps.rs:867` | for cap in &MINIMAL_LIVE { | cap-minimal | test |  |
| `src/caps.rs:874` | (1u64 << CAP_CHOWN_BIT) \| (1u64 << CAP_DAC_OVERRIDE_BIT) \| (1u64 << CAP_FOWNER_BIT); | cap-bit | test |  |
| `src/caps.rs:875` | let sys_admin = 1u64 << CAP_SYS_ADMIN_BIT; | cap-bit | test |  |
| `src/caps.rs:876` | let set_ids = (1u64 << CAP_SETUID_BIT) \| (1u64 << CAP_SETGID_BIT); | cap-bit | test |  |
| `src/caps.rs:877` | let kill = 1u64 << CAP_KILL_BIT; | cap-bit | test |  |
| `src/caps.rs:886` | keep_mask_for_command(&parse(&argv)), | cap-keep-cmd | test |  |
| `src/caps.rs:897` | assert_eq!(keep_mask_for_command(&parse(&argv)), run_keep, "{argv:?}"); | cap-keep-cmd | test |  |
| `src/caps.rs:906` | keep_mask_for_command(&parse(&argv)), | cap-keep-cmd | test |  |
| `src/caps.rs:924` | keep_mask_for_command(&parse(&argv)), | cap-keep-cmd | test |  |
| `src/caps.rs:954` | keep_mask_for_command(&parse(&argv)), | cap-keep-cmd | test |  |
| `src/caps.rs:989` | keep_mask_for_command(&parse(&argv)), | cap-keep-cmd | test |  |
| `src/caps.rs:998` | let mask = keep_mask_for_command(&parse(&argv)); | cap-keep-cmd | test |  |
| `src/caps.rs:1001` | mask & (1u64 << CAP_BPF_BIT), | cap-bit | test |  |
| `src/caps.rs:1006` | mask & (1u64 << CAP_PERFMON_BIT), | cap-bit | test |  |
| `src/caps.rs:1013` | assert_eq!(keep_mask_for_command(&parse(&["doctor"])), live); | cap-keep-cmd | test |  |
| `src/caps.rs:1017` | 1u64 << CAP_DAC_READ_SEARCH_BIT | cap-bit | test |  |
| `src/caps.rs:1022` | keep_mask_for_command(&parse(&["inventory", "diff", "a.json", "b.json"])), | cap-keep-cmd | test |  |
| `src/caps.rs:1026` | keep_mask_for_command(&parse(&[ | cap-keep-cmd | test |  |
| `src/caps.rs:1036` | assert_eq!(keep_mask_for_command(&parse(&["--version"])), 0); | cap-keep-cmd | test |  |
| `src/caps.rs:1049` | let live = minimal_live_mask(); | cap-minimal-mask | test |  |
| `src/caps.rs:1051` | (1u64 << CAP_CHOWN_BIT) \| (1u64 << CAP_DAC_OVERRIDE_BIT) \| (1u64 << CAP_FOWNER_BIT); | cap-bit | test |  |
| `src/caps.rs:1052` | let sys_admin = 1u64 << CAP_SYS_ADMIN_BIT; | cap-bit | test |  |
| `src/caps.rs:1065` | let mask = keep_mask_for_command(&parse(&argv)); | cap-keep-cmd | test |  |
| `src/caps.rs:1068` | mask & (1u64 << CAP_BPF_BIT), | cap-bit | test |  |
| `src/caps.rs:1073` | mask & (1u64 << CAP_PERFMON_BIT), | cap-bit | test |  |
| `src/caps.rs:1085` | keep_mask_for_command(&parse(&[ | cap-keep-cmd | test |  |
| `src/caps.rs:1102` | keep_mask_for_command(&parse(&argv)), | cap-keep-cmd | test |  |
| `src/caps.rs:1114` | .find_map(\|line\| line.strip_prefix("CapEff:")) | cap-eff-line | test | TEST (stays; the guard must learn the crate path at switch-over) |
| `src/caps.rs:1116` | assert_eq!(read_effective(), expected); | cap-read-eff | test | TEST (stays; the guard must learn the crate path at switch-over) |
| `src/caps.rs:1159` | observed = (at("CapEff:"), at("CapAmb:")); | cap-amb-line,cap-eff-line | test |  |
| `src/caps.rs:1180` | let parent_before = read_effective(); | cap-read-eff | test | TEST (stays; the guard must learn the crate path at switch-over) |
| `src/caps.rs:1181` | let observed = child_cap_sets_after((0, 0), \|\| drop_to_keep(0).map(\|()\| 0)); | cap-drop | test |  |
| `src/caps.rs:1187` | assert_eq!(read_effective(), parent_before, "the parent keeps its sets"); | cap-read-eff | test | TEST (stays; the guard must learn the crate path at switch-over) |
| `src/caps.rs:1196` | let parent_before = read_effective(); | cap-read-eff | test | TEST (stays; the guard must learn the crate path at switch-over) |
| `src/caps.rs:1198` | let keep = keep_mask_for_command(&command); | cap-keep-cmd | test |  |
| `src/caps.rs:1200` | let observed = child_cap_sets_after((expected, 0), \|\| drop_unneeded_for_command(&command)); | cap-drop-cmd | test |  |
| `src/caps.rs:1206` | assert_eq!(read_effective(), parent_before, "the parent keeps its sets"); | cap-read-eff | test | TEST (stays; the guard must learn the crate path at switch-over) |
| `src/caps.rs:1215` | let daemonset = (1u64 << CAP_SYS_ADMIN_BIT) | cap-bit | test |  |
| `src/caps.rs:1216` | \| (1u64 << CAP_SYS_PTRACE_BIT) | cap-bit | test |  |
| `src/caps.rs:1217` | \| (1u64 << CAP_DAC_READ_SEARCH_BIT); | cap-bit | test |  |
| `src/caps.rs:1218` | let sys_admin = 1u64 << CAP_SYS_ADMIN_BIT; | cap-bit | test |  |
| `src/caps.rs:1219` | let live = minimal_live_mask(); | cap-minimal-mask | test |  |
| `src/caps.rs:1224` | keep_mask_for_command_in(daemonset, &doctor) & sys_admin, | cap-keep-cmd-in | test |  |
| `src/caps.rs:1229` | keep_mask_for_command_in(live, &doctor) & sys_admin, | cap-keep-cmd-in | test |  |
| `src/caps.rs:1241` | keep_mask_for_command_in(daemonset, &command) & sys_admin, | cap-keep-cmd-in | test |  |
| `src/caps.rs:1246` | keep_mask_for_command_in(live, &command) & sys_admin, | cap-keep-cmd-in | test |  |
| `src/caps.rs:1262` | keep_mask_for_command_in(daemonset, &command) & sys_admin, | cap-keep-cmd-in | test |  |
| `src/caps.rs:1267` | keep_mask_for_command_in(live, &command) & sys_admin, | cap-keep-cmd-in | test |  |
| `src/caps.rs:1277` | let no_bpf = live & !(1u64 << CAP_BPF_BIT); | cap-bit | test |  |
| `src/caps.rs:1286` | keep_mask_for_command_in(no_bpf, &command) & sys_admin, | cap-keep-cmd-in | test |  |
| `src/caps.rs:1299` | keep_mask_for_command_in(daemonset, &command) & sys_admin, | cap-keep-cmd-in | test |  |
| `src/caps.rs:1308` | post_setup_keep(true, true, false, daemonset), | cap-post-keep | test |  |
| `src/caps.rs:1313` | post_setup_keep(true, true, false, live \| sys_admin), | cap-post-keep | test |  |
| `src/caps.rs:1318` | post_setup_keep(true, true, true, live \| sys_admin), | cap-post-keep | test |  |
| `src/caps.rs:1325` | read_sets_via_capget().map(\|sets\| sets.effective).ok(), | cap-read-capget | test |  |
| `src/caps.rs:1326` | read_effective(), | cap-read-eff | test | TEST (stays; the guard must learn the crate path at switch-over) |
| `src/caps.rs:1337` | let _guard = snapshot_test_guard(); | cap-snapshot-guard | test |  |
| `src/caps.rs:1338` | clear_invoking_effective_for_test(); | cap-clear-invoking | test |  |
| `src/caps.rs:1339` | assert_eq!(invoking_effective(), None); | cap-invoking | test |  |
| `src/caps.rs:1340` | set_invoking_effective(0x1234); | cap-set-invoking | test |  |
| `src/caps.rs:1341` | assert_eq!(invoking_effective(), Some(0x1234)); | cap-invoking | test |  |
| `src/caps.rs:1342` | clear_invoking_effective_for_test(); | cap-clear-invoking | test |  |
| `src/caps.rs:1343` | assert_eq!(invoking_effective(), None); | cap-invoking | test |  |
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
| `src/discovery/confirm_shards_tests.rs:436` | SegmentPolicy::from_headroom(12, 2, 60), | fd-from-headroom,fd-segment-policy | test |  |
| `src/discovery/confirm_shards_tests.rs:437` | SegmentPolicy::from_headroom(4, 1, 60), | fd-from-headroom,fd-segment-policy | test |  |
| `src/discovery/confirm_shards_tests.rs:443` | fn collection_stop_counts_the_tail(policy: SegmentPolicy) { | fd-segment-policy | test |  |
| `src/discovery/confirm_shards_tests.rs:491` | let owner = ReservationOwner::new(policy); | fd-new,fd-reservation | test |  |
| `src/discovery/confirm_shards_tests.rs:731` | let policy = SegmentPolicy::from_headroom(2, 1, sweep.len()); | fd-from-headroom,fd-segment-policy | test |  |
| `src/discovery/confirm_shards_tests.rs:733` | let owner = ReservationOwner::new(policy); | fd-new,fd-reservation | test |  |
| `src/discovery/confirm_shards_tests.rs:763` | *loss == AttributionLoss::ConfirmUnreadable && reason == FD_RESOURCE_REASON | fd-resource-reason | test |  |
| `src/discovery/confirm_shards_tests.rs:1528` | policy: SegmentPolicy, | fd-segment-policy | test |  |
| `src/discovery/confirm_shards_tests.rs:1538` | ReservationOwner, | fd-reservation | test |  |
| `src/discovery/confirm_shards_tests.rs:1556` | let owner = ReservationOwner::new(policy); | fd-new,fd-reservation | test |  |
| `src/discovery/confirm_shards_tests.rs:1588` | let policy = SegmentPolicy::from_headroom(headroom, 4, world.len()); | fd-from-headroom,fd-segment-policy | test |  |
| `src/discovery/confirm_shards_tests.rs:1629` | let policy = SegmentPolicy::from_headroom(20, 4, world.len()); | fd-from-headroom,fd-segment-policy | test |  |
| `src/discovery/confirm_shards_tests.rs:1676` | let policy = SegmentPolicy::from_headroom(0, 4, world.len()); | fd-from-headroom,fd-segment-policy | test |  |
| `src/discovery/confirm_shards_tests.rs:1677` | let owner = ReservationOwner::new(policy); | fd-new,fd-reservation | test |  |
| `src/discovery/confirm_shards_tests.rs:1719` | let mut policy = SegmentPolicy::from_headroom(64, 4, world.len()); | fd-from-headroom,fd-segment-policy | test |  |
| `src/discovery/confirm_shards_tests.rs:1770` | let policy = SegmentPolicy::from_headroom(7, 4, world.len()); // fixed prefix of two PIDs | fd-from-headroom,fd-segment-policy | test |  |
| `src/discovery/confirm_shards_tests.rs:1820` | let mut policy = SegmentPolicy::from_headroom(64, 4, world.len()); | fd-from-headroom,fd-segment-policy | test |  |
| `src/discovery/confirm_shards_tests.rs:1858` | let policy = SegmentPolicy::from_headroom(headroom, 4, world.len()); | fd-from-headroom,fd-segment-policy | test |  |
| `src/discovery/confirm_shards_tests.rs:1884` | let policy = SegmentPolicy::from_headroom(9, 4, world.len()); // W=P=2 | fd-from-headroom,fd-segment-policy | test |  |
| `src/discovery/confirm_shards_tests.rs:2050` | let policy = SegmentPolicy::from_headroom(14, 2, world.len()); | fd-from-headroom,fd-segment-policy | test |  |
| `src/discovery/confirm_shards_tests.rs:2069` | let owner = ReservationOwner::new(policy); | fd-new,fd-reservation | test |  |
| `src/discovery/confirm_shards_tests.rs:2134` | let policy = SegmentPolicy::from_headroom(3, 4, world.len()); | fd-from-headroom,fd-segment-policy | test |  |
| `src/discovery/confirm_shards_tests.rs:2144` | let owner = ReservationOwner::new(policy); | fd-new,fd-reservation | test |  |
| `src/discovery/confirm_shards_tests.rs:2181` | let owner = ReservationOwner::new(policy); | fd-new,fd-reservation | test |  |
| `src/discovery/confirm_shards_tests.rs:2211` | let policy = SegmentPolicy::from_headroom(6, 4, world.len()); | fd-from-headroom,fd-segment-policy | test |  |
| `src/discovery/confirm_shards_tests.rs:2241` | let policy = SegmentPolicy::from_headroom(19, 4, world.len()); | fd-from-headroom,fd-segment-policy | test |  |
| `src/discovery/confirm_shards_tests.rs:2243` | let owner = ReservationOwner::new(policy); | fd-new,fd-reservation | test |  |
| `src/discovery/confirm_shards_tests.rs:2306` | let policy = SegmentPolicy::from_headroom(12, 3, world.len()); | fd-from-headroom,fd-segment-policy | test |  |
| `src/discovery/confirm_shards_tests.rs:2307` | let owner = ReservationOwner::new(policy); | fd-new,fd-reservation | test |  |
| `src/discovery/confirm_shards_tests.rs:2499` | let policy = SegmentPolicy::from_headroom(64, 4, sweep.len()); | fd-from-headroom,fd-segment-policy | test |  |
| `src/discovery/confirm_shards_tests.rs:2500` | let owner = ReservationOwner::new(policy); | fd-new,fd-reservation | test |  |
| `src/discovery/d4_ext4_cells.rs:687` | let owner = ReservationOwner::for_examined( | fd-for-examined,fd-reservation | test |  |
| `src/discovery/d4_ext4_cells.rs:688` | SegmentPolicy::try_snapshot(0, 0).expect("actual FD census"), | fd-segment-policy | test |  |
| `src/discovery/d4_ext4_cells.rs:693` | .reconcile(SegmentPolicy::try_snapshot(1, 1).expect("actual confirmation FD census")) | fd-segment-policy | test |  |
| `src/discovery/d4_ext4_cells.rs:790` | let owner = ReservationOwner::for_examined( | fd-for-examined,fd-reservation | test |  |
| `src/discovery/d4_ext4_cells.rs:791` | SegmentPolicy::try_snapshot(0, 0).expect("actual FD census"), | fd-segment-policy | test |  |
| `src/discovery/d4_ext4_cells.rs:796` | .reconcile(SegmentPolicy::try_snapshot(1, 1).expect("actual confirmation FD census")) | fd-segment-policy | test |  |
| `src/discovery/d4_ext4_cells.rs:886` | let owner = ReservationOwner::for_examined( | fd-for-examined,fd-reservation | test |  |
| `src/discovery/d4_ext4_cells.rs:887` | SegmentPolicy::try_snapshot(0, 0).expect("actual FD census"), | fd-segment-policy | test |  |
| `src/discovery/d4_ext4_cells.rs:892` | .reconcile(SegmentPolicy::try_snapshot(1, 1).expect("actual confirmation FD census")) | fd-segment-policy | test |  |
| `src/discovery/d4_overlay_cells.rs:1023` | let owner = ReservationOwner::for_examined( | fd-for-examined,fd-reservation | test |  |
| `src/discovery/d4_overlay_cells.rs:1024` | SegmentPolicy::try_snapshot(0, 0).expect("actual FD census"), | fd-segment-policy | test |  |
| `src/discovery/d4_overlay_cells.rs:1029` | .reconcile(SegmentPolicy::try_snapshot(1, 1).expect("actual confirmation FD census")) | fd-segment-policy | test |  |
| `src/discovery/d4_overlay_cells.rs:1111` | let owner = ReservationOwner::for_examined( | fd-for-examined,fd-reservation | test |  |
| `src/discovery/d4_overlay_cells.rs:1112` | SegmentPolicy::try_snapshot(0, 0).expect("actual FD census"), | fd-segment-policy | test |  |
| `src/discovery/d4_overlay_cells.rs:1117` | .reconcile(SegmentPolicy::try_snapshot(1, 1).expect("actual confirmation FD census")) | fd-segment-policy | test |  |
| `src/discovery/d4_overlay_cells.rs:1201` | let owner = ReservationOwner::for_examined( | fd-for-examined,fd-reservation | test |  |
| `src/discovery/d4_overlay_cells.rs:1202` | SegmentPolicy::try_snapshot(0, 0).expect("actual FD census"), | fd-segment-policy | test |  |
| `src/discovery/d4_overlay_cells.rs:1207` | .reconcile(SegmentPolicy::try_snapshot(1, 1).expect("actual confirmation FD census")) | fd-segment-policy | test |  |
| `src/discovery/d4_overlay_cells.rs:3836` | let owner = ReservationOwner::for_examined( | fd-for-examined,fd-reservation | test |  |
| `src/discovery/d4_overlay_cells.rs:3837` | SegmentPolicy::try_snapshot(0, 0).map_err(\|error\| format!("k1 witness census: {error}"))?, | fd-segment-policy | test |  |
| `src/discovery/d4_overlay_cells.rs:3843` | SegmentPolicy::try_snapshot(1, 1) | fd-segment-policy | test |  |
| `src/discovery/d4_overlay_cells.rs:3894` | let policy = SegmentPolicy::from_headroom(16, 1, 1); | fd-from-headroom,fd-segment-policy | test |  |
| `src/discovery/d4_overlay_cells.rs:4113` | let owner = ReservationOwner::for_examined( | fd-for-examined,fd-reservation | test |  |
| `src/discovery/d4_overlay_cells.rs:4114` | SegmentPolicy::try_snapshot(0, 0) | fd-segment-policy | test |  |
| `src/discovery/d4_overlay_cells.rs:4122` | SegmentPolicy::try_snapshot(1, 1) | fd-segment-policy | test |  |
| `src/discovery/d4_overlay_cells.rs:4140` | let policy = SegmentPolicy::from_headroom(16, 1, 1); | fd-from-headroom,fd-segment-policy | test |  |
| `src/discovery/d4_overlay_cells.rs:4375` | let owner = ReservationOwner::for_examined( | fd-for-examined,fd-reservation | test |  |
| `src/discovery/d4_overlay_cells.rs:4376` | SegmentPolicy::try_snapshot(0, 0) | fd-segment-policy | test |  |
| `src/discovery/d4_overlay_cells.rs:4384` | SegmentPolicy::try_snapshot(1, 1) | fd-segment-policy | test |  |
| `src/discovery/d4_overlay_cells.rs:4402` | let policy = SegmentPolicy::from_headroom(16, 1, 1); | fd-from-headroom,fd-segment-policy | test |  |
| `src/discovery/d4_population_cells.rs:222` | let owner = ReservationOwner::for_examined( | fd-for-examined,fd-reservation | test |  |
| `src/discovery/d4_population_cells.rs:223` | SegmentPolicy::try_snapshot(0, 0).expect("actual FD census"), | fd-segment-policy | test |  |
| `src/discovery/d4_population_cells.rs:254` | .reconcile(SegmentPolicy::try_snapshot(1, 1).expect("actual confirmation FD census")) | fd-segment-policy | test |  |
| `src/discovery/d4_population_cells.rs:371` | let owner = ReservationOwner::for_examined( | fd-for-examined,fd-reservation | test |  |
| `src/discovery/d4_population_cells.rs:372` | SegmentPolicy::try_snapshot(0, 0).expect("actual FD census"), | fd-segment-policy | test |  |
| `src/discovery/d4_population_cells.rs:377` | .reconcile(SegmentPolicy::try_snapshot(1, 1).expect("actual confirmation FD census")) | fd-segment-policy | test |  |
| `src/discovery/d4_zombie_cells.rs:1008` | let policy = SegmentPolicy::try_snapshot(1, 1).expect("actual FD census"); | fd-segment-policy | test |  |
| `src/discovery/d4_zombie_cells.rs:1009` | let owner = ReservationOwner::new(policy); | fd-new,fd-reservation | test |  |
| `src/discovery/d4_zombie_cells.rs:1229` | let owner = ReservationOwner::for_examined( | fd-for-examined,fd-reservation | test |  |
| `src/discovery/d4_zombie_cells.rs:1230` | SegmentPolicy::try_snapshot(0, 0).expect("actual FD census"), | fd-segment-policy | test |  |
| `src/discovery/d4_zombie_cells.rs:1235` | .reconcile(SegmentPolicy::try_snapshot(1, 1).expect("actual confirmation FD census")) | fd-segment-policy | test |  |
| `src/discovery/d4_zombie_cells.rs:1483` | member_owner: ReservationOwner, | fd-reservation | test |  |
| `src/discovery/d4_zombie_cells.rs:1485` | minter: Option<ReservedPin<std::sync::Arc<crate::process::PidPin>>>, | fd-reserved-pin | test |  |
| `src/discovery/d4_zombie_cells.rs:1502` | member_owner: ReservationOwner::new(SegmentPolicy::from_headroom(64, 1, 2)), | fd-from-headroom,fd-new,fd-reservation,fd-segment-policy | test |  |
| `src/discovery/d4_zombie_cells.rs:1606` | self.minter = Some(ReservedPin { | fd-reserved-pin | test |  |
| `src/discovery/d4_zombie_cells.rs:1747` | _resources: &IoResources, | fd-io-resources | test |  |
| `src/discovery/d4_zombie_cells.rs:1768` | let policy = SegmentPolicy::from_headroom(16, 1, 1); | fd-from-headroom,fd-segment-policy | test |  |
| `src/discovery/d4_zombie_cells.rs:1769` | let owner = ReservationOwner::new(policy); | fd-new,fd-reservation | test |  |
| `src/discovery/engine/initial.rs:91` | handle_table: HandleTable::new(crate::fd_budget::MAX_CONCURRENT_LIBRARY_HANDLES), | fd-max-handles,fd-path | prod | STAYS (reserve constant) |
| `src/discovery/engine/initial_plan.rs:75` | if let Some(block) = crate::process_access::detect(&pids) { | label-path | prod | SERVED (through the staying diagnosis) |
| `src/discovery/engine/initial_plan.rs:76` | crate::process_access::warn_once(&block); | label-path | prod | SERVED (through the staying diagnosis) |
| `src/discovery/engine/initial_plan.rs:78` | subject: crate::process_access::CHECK_NAME.into(), | label-check-name,label-path | prod | SERVED (through the staying diagnosis) |
| `src/discovery/engine/initial_plan.rs:79` | reason: crate::process_access::gap_reason(&block, None), | label-path | prod | SERVED (through the staying diagnosis) |
| `src/discovery/engine/initial_plan.rs:189` | let mut reserve_tick = crate::fd_budget::FdReserveTick::sample(); | fd-path,fd-reserve-tick-var,fd-tick | prod | SERVED (path swap) |
| `src/discovery/engine/initial_plan.rs:190` | if reserve_tick.is_none() && crate::fd_budget::note_unreadable_reported() { | fd-noted,fd-path,fd-reserve-tick-var | prod | SERVED (path swap; gap text stays) |
| `src/discovery/engine/initial_plan.rs:192` | subject: crate::fd_budget::UNREADABLE_SUBJECT.into(), | fd-path,fd-unreadable-subject | prod | STAYS (message text) |
| `src/discovery/engine/initial_plan.rs:193` | reason: crate::fd_budget::UNREADABLE_REASON.into(), | fd-path,fd-unreadable-reason | prod | STAYS (message text) |
| `src/discovery/engine/initial_plan.rs:221` | if crate::fd_budget::reserve_defers(reserve_tick.as_ref()) { | fd-defers,fd-path,fd-reserve-tick-var | prod | SHAPE (pass `FD_RESERVE`, S2) |
| `src/discovery/engine/initial_plan.rs:242` | if crate::fd_budget::library_handle_budget_exhausted( | fd-handle-exhausted,fd-path | prod | SERVED (path swap) |
| `src/discovery/engine/initial_plan.rs:252` | subject: crate::fd_budget::LIBRARY_HANDLE_BUDGET_SUBJECT.into(), | fd-budget-subject,fd-path | prod | STAYS (message text) |
| `src/discovery/engine/initial_plan.rs:253` | reason: crate::fd_budget::LIBRARY_HANDLE_BUDGET_REASON_INITIAL.into(), | fd-budget-reason,fd-path | prod | STAYS (message text) |
| `src/discovery/engine/initial_plan.rs:330` | if let Some(tick) = reserve_tick.as_mut() { | fd-reserve-tick-var | prod | SERVED (path swap) |
| `src/discovery/engine/initial_plan.rs:331` | tick.note_opened(); | fd-tick-note | prod | SERVED (path swap) |
| `src/discovery/engine/initial_plan.rs:376` | reserve_tick.as_mut(), | fd-reserve-tick-var | prod | SERVED (path swap) |
| `src/discovery/engine/initial_plan.rs:450` | crate::fd_budget::LIBRARY_HANDLE_BUDGET_REASON_INITIAL.into() | fd-budget-reason,fd-path | prod | STAYS (message text) |
| `src/discovery/engine/initial_plan.rs:465` | crate::fd_budget::LIBRARY_HANDLE_BUDGET_REASON_INITIAL.into() | fd-budget-reason,fd-path | prod | STAYS (message text) |
| `src/discovery/engine/initial_plan.rs:513` | if let Some(tick) = reserve_tick.as_mut() { | fd-reserve-tick-var | prod | SERVED (path swap) |
| `src/discovery/engine/initial_plan.rs:514` | tick.note_opened_n(discovered.handle_table.stats().admits - admits_before); | fd-tick-note-n | prod | SERVED (path swap) |
| `src/discovery/engine/initial_plan.rs:1639` | mut reserve: Option<&mut crate::fd_budget::FdReserveTick>, | fd-path,fd-tick | prod | SERVED (type re-point) |
| `src/discovery/engine/initial_plan.rs:1873` | tick.note_mount_table_park(mount_parked_before, view.has_parked_mount_table()); | fd-tick-park | prod | SERVED (path swap) |
| `src/discovery/engine/learn.rs:1728` | .any(\|skip\| skip.reason == crate::fd_budget::LIBRARY_HANDLE_BUDGET_REASON_LEARNED); | fd-budget-reason,fd-path | prod | STAYS (message text) |
| `src/discovery/engine/scan_orch.rs:80` | reserve: Option<&mut crate::fd_budget::FdReserveTick>, | fd-path,fd-tick | prod | SERVED (type re-point) |
| `src/discovery/engine/scan_orch.rs:1698` | reserve: Option<&mut crate::fd_budget::FdReserveTick>, | fd-path,fd-tick | prod | SERVED (type re-point) |
| `src/discovery/engine/telemetry.rs:839` | subject: crate::fd_budget::LIBRARY_HANDLE_BUDGET_SUBJECT.into(), | fd-budget-subject,fd-path | prod | STAYS (message text) |
| `src/discovery/engine/telemetry.rs:840` | reason: crate::fd_budget::LIBRARY_HANDLE_BUDGET_REASON_LIVE.into(), | fd-budget-reason,fd-path | prod | STAYS (message text) |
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
| `src/discovery/engine_tests.rs:49891` | current.rlim_max >= SOFT, | rlimit-max | test |  |
| `src/discovery/engine_tests.rs:49900` | let target_open = SOFT - crate::fd_budget::FD_RESERVE - 1; | fd-path,fd-reserve-const | test |  |
| `src/discovery/engine_tests.rs:49903` | let open = crate::fd_budget::open_fd_count_in(std::path::Path::new("/proc/self/fd")) | fd-count,fd-path,fd-self-fd | test |  |
| `src/discovery/engine_tests.rs:50073` | current.rlim_max >= SOFT, | rlimit-max | test |  |
| `src/discovery/engine_tests.rs:50079` | let target_open = SOFT - crate::fd_budget::FD_RESERVE + 1; | fd-path,fd-reserve-const | test |  |
| `src/discovery/engine_tests.rs:50082` | let open = crate::fd_budget::open_fd_count_in(std::path::Path::new("/proc/self/fd")) | fd-count,fd-path,fd-self-fd | test |  |
| `src/discovery/engine_tests.rs:52689` | assert!(!format!("{lost:?}").contains("/proc/self/fd")); | fd-self-fd | test |  |
| `src/discovery/engine_tests.rs:64308` | let mut tick = crate::fd_budget::FdReserveTick::sample().expect("a readable snapshot"); | fd-path,fd-tick | test |  |
| `src/discovery/engine_tests.rs:64332` | tick.opened_for_test(), | fd-opened-test | test |  |
| `src/discovery/engine_tests.rs:64380` | let mut tick = crate::fd_budget::FdReserveTick::sample().expect("a readable snapshot"); | fd-path,fd-tick | test |  |
| `src/discovery/engine_tests.rs:64399` | tick.opened_for_test(), | fd-opened-test | test |  |
| `src/discovery/engine_tests.rs:64841` | current.rlim_max >= SOFT, | rlimit-max | test |  |
| `src/discovery/engine_tests.rs:64851` | let target_open = SOFT - crate::fd_budget::FD_RESERVE - 1; | fd-path,fd-reserve-const | test |  |
| `src/discovery/engine_tests.rs:64854` | let open = crate::fd_budget::open_fd_count_in(std::path::Path::new("/proc/self/fd")) | fd-count,fd-path,fd-self-fd | test |  |
| `src/discovery/engine_tests.rs:64910` | "no EMFILE: the stop came first: {skipped:?}" | fd-emfile | test |  |
| `src/discovery/engine_tests.rs:88112` | crate::test_support::isolation::FdLimitGuard::current().rlim_cur >= 32768, | rlimit-cur | test |  |
| `src/discovery/engine_tests.rs:102936` | skip.subject == crate::fd_budget::LIBRARY_HANDLE_BUDGET_SUBJECT | fd-budget-subject,fd-path | test |  |
| `src/discovery/engine_tests.rs:102937` | && skip.reason == crate::fd_budget::LIBRARY_HANDLE_BUDGET_REASON_LIVE | fd-budget-reason,fd-path | test |  |
| `src/discovery/engine_tests.rs:103032` | .filter(\|skip\| skip.reason == crate::fd_budget::LIBRARY_HANDLE_BUDGET_REASON_LIVE) | fd-budget-reason,fd-path | test |  |
| `src/discovery/engine_tests.rs:103050` | .filter(\|skip\| skip.reason == crate::fd_budget::LIBRARY_HANDLE_BUDGET_REASON_LIVE) | fd-budget-reason,fd-path | test |  |
| `src/discovery/engine_tests.rs:103100` | .any(\|skip\| { skip.reason == crate::fd_budget::LIBRARY_HANDLE_BUDGET_REASON_LEARNED }), | fd-budget-reason,fd-path | test |  |
| `src/discovery/engine_tests.rs:103131` | skip.subject == crate::fd_budget::LIBRARY_HANDLE_BUDGET_SUBJECT | fd-budget-subject,fd-path | test |  |
| `src/discovery/engine_tests.rs:103132` | && skip.reason == crate::fd_budget::LIBRARY_HANDLE_BUDGET_REASON_LIVE | fd-budget-reason,fd-path | test |  |
| `src/discovery/engine_tests.rs:103335` | crate::fd_budget::LIBRARY_HANDLE_BUDGET_REASON_LEARNED, | fd-budget-reason,fd-path | test |  |
| `src/discovery/engine_tests.rs:103402` | crate::fd_budget::LIBRARY_HANDLE_BUDGET_REASON_LEARNED, | fd-budget-reason,fd-path | test |  |
| `src/discovery/engine_tests.rs:103556` | .any(\|skip\| { skip.reason == crate::fd_budget::LIBRARY_HANDLE_BUDGET_REASON_LEARNED }), | fd-budget-reason,fd-path | test |  |
| `src/discovery/handle_table.rs:292` | if crate::fd_budget::library_handle_budget_exhausted(self.len(), limit) { | fd-handle-exhausted,fd-path | prod | SERVED (path swap) |
| `src/discovery/handle_table.rs:294` | if crate::fd_budget::library_handle_budget_exhausted(self.len(), limit) { | fd-handle-exhausted,fd-path | prod | SERVED (path swap) |
| `src/discovery/handle_table.rs:452` | && crate::fd_budget::library_handle_budget_defers_next_new( | fd-handle-defers,fd-path | prod | SERVED (path swap) |
| `src/discovery/handle_table.rs:486` | if !crate::fd_budget::library_handle_budget_exhausted(self.len(), self.scan_cap()) { | fd-handle-exhausted,fd-path | prod | SERVED (path swap) |
| `src/discovery/handle_table.rs:490` | if !crate::fd_budget::library_handle_budget_exhausted(self.len(), self.scan_cap()) { | fd-handle-exhausted,fd-path | prod | SERVED (path swap) |
| `src/discovery/identity.rs:1035` | reserve: Option<&crate::fd_budget::FdReserveTick>, | fd-path,fd-tick | test |  |
| `src/discovery/identity.rs:20460` | current.rlim_max >= 64, | rlimit-max | test |  |
| `src/discovery/identity.rs:20522` | let tick = crate::fd_budget::FdReserveTick::sample().expect("a readable snapshot"); | fd-path,fd-tick | test |  |
| `src/discovery/identity.rs:20561` | current.rlim_max >= SOFT, | rlimit-max | test |  |
| `src/discovery/identity.rs:20568` | let target_open = SOFT - crate::fd_budget::FD_RESERVE - HEADROOM as u64; | fd-path,fd-reserve-const | test |  |
| `src/discovery/identity.rs:20571` | let open = crate::fd_budget::open_fd_count_in(std::path::Path::new("/proc/self/fd")) | fd-count,fd-path,fd-self-fd | test |  |
| `src/discovery/identity.rs:20584` | let tick = crate::fd_budget::FdReserveTick::sample().expect("a readable snapshot"); | fd-path,fd-tick | test |  |
| `src/discovery/identity.rs:20586` | !crate::fd_budget::reserve_defers(Some(&tick)), | fd-defers,fd-path | test |  |
| `src/discovery/identity.rs:20621` | "no EMFILE: the stop came first: {skipped:?}" | fd-emfile | test |  |
| `src/discovery/identity.rs:20643` | let tick = crate::fd_budget::FdReserveTick::sample().expect("a readable snapshot"); | fd-path,fd-tick | test |  |
| `src/discovery/identity.rs:20686` | current.rlim_max >= SOFT, | rlimit-max | test |  |
| `src/discovery/identity.rs:20692` | let target_open = SOFT - crate::fd_budget::FD_RESERVE - 1; | fd-path,fd-reserve-const | test |  |
| `src/discovery/identity.rs:20695` | let open = crate::fd_budget::open_fd_count_in(std::path::Path::new("/proc/self/fd")) | fd-count,fd-path,fd-self-fd | test |  |
| `src/discovery/identity.rs:20708` | let tick = crate::fd_budget::FdReserveTick::sample().expect("a readable snapshot"); | fd-path,fd-tick | test |  |
| `src/discovery/identity.rs:20710` | !crate::fd_budget::reserve_defers(Some(&tick)), | fd-defers,fd-path | test |  |
| `src/discovery/identity.rs:20769` | current.rlim_max >= SOFT, | rlimit-max | test |  |
| `src/discovery/identity.rs:20773` | let target_open = SOFT - crate::fd_budget::FD_RESERVE - 2; | fd-path,fd-reserve-const | test |  |
| `src/discovery/identity.rs:20776` | let open = crate::fd_budget::open_fd_count_in(std::path::Path::new("/proc/self/fd")) | fd-count,fd-path,fd-self-fd | test |  |
| `src/discovery/identity.rs:20789` | let tick = crate::fd_budget::FdReserveTick::sample().expect("a readable snapshot"); | fd-path,fd-tick | test |  |
| `src/discovery/identity.rs:20841` | current.rlim_max >= SOFT, | rlimit-max | test |  |
| `src/discovery/identity.rs:20850` | let open = crate::fd_budget::open_fd_count_in(std::path::Path::new("/proc/self/fd")) | fd-count,fd-path,fd-self-fd | test |  |
| `src/discovery/identity.rs:20863` | let tick = crate::fd_budget::FdReserveTick::sample().expect("a readable snapshot"); | fd-path,fd-tick | test |  |
| `src/discovery/identity.rs:20865` | !crate::fd_budget::reserve_defers(Some(&tick)), | fd-defers,fd-path | test |  |
| `src/discovery/identity.rs:20902` | "no EMFILE: the stop came first: {skipped:?}" | fd-emfile | test |  |
| `src/discovery/identity.rs:20913` | let tick = crate::fd_budget::FdReserveTick::sample().expect("a readable snapshot"); | fd-path,fd-tick | test |  |
| `src/discovery/identity.rs:20944` | current.rlim_max >= 2048, | rlimit-max | test |  |
| `src/discovery/identity.rs:20949` | let tick = crate::fd_budget::FdReserveTick::sample().expect("a readable snapshot"); | fd-path,fd-tick | test |  |
| `src/discovery/identity.rs:20951` | !crate::fd_budget::reserve_defers(Some(&tick)), | fd-defers,fd-path | test |  |
| `src/discovery/identity.rs:20954` | let mut table = HandleTable::new(crate::fd_budget::MAX_CONCURRENT_LIBRARY_HANDLES); | fd-max-handles,fd-path | test |  |
| `src/discovery/identity.rs:20966` | crate::fd_budget::MAX_CONCURRENT_LIBRARY_HANDLES, | fd-max-handles,fd-path | test |  |
| `src/discovery/identity.rs:20971` | crate::fd_budget::MAX_CONCURRENT_LIBRARY_HANDLES, | fd-max-handles,fd-path | test |  |
| `src/discovery/identity.rs:20980` | PINS - crate::fd_budget::MAX_CONCURRENT_LIBRARY_HANDLES, | fd-max-handles,fd-path | test |  |
| `src/discovery/identity.rs:21001` | crate::fd_budget::MAX_CONCURRENT_LIBRARY_HANDLES as u64, | fd-max-handles,fd-path | test |  |
| `src/discovery/identity.rs:21276` | current.rlim_max >= 2048, | rlimit-max | test |  |
| `src/discovery/identity.rs:21280` | let mut table = HandleTable::new(crate::fd_budget::MAX_CONCURRENT_LIBRARY_HANDLES); | fd-max-handles,fd-path | test |  |
| `src/discovery/identity.rs:21335` | crate::fd_budget::MAX_CONCURRENT_LIBRARY_HANDLES | fd-max-handles,fd-path | test |  |
| `src/discovery/identity.rs:21353` | crate::fd_budget::MAX_CONCURRENT_LIBRARY_HANDLES | fd-max-handles,fd-path | test |  |
| `src/discovery/identity.rs:21357` | crate::fd_budget::MAX_CONCURRENT_LIBRARY_HANDLES as u64 | fd-max-handles,fd-path | test |  |
| `src/discovery/identity.rs:21611` | crate::fd_budget::LIBRARY_HANDLE_BUDGET_REASON_TRUSTED, | fd-budget-reason,fd-path | test |  |
| `src/discovery/identity.rs:21885` | for errno in [libc::EMFILE, libc::ENFILE] { | fd-emfile,fd-enfile | test |  |
| `src/discovery/identity.rs:21921` | PinOutcome::for_open_object_error(&live, object(Some(libc::EMFILE))), | fd-emfile | test |  |
| `src/discovery/identity/file_proofs_keys.rs:88` | pub _lease: crate::discovery::sweep_attribution::FdLease, | fd-lease | prod | STAYS (lease holder) |
| `src/discovery/identity/file_proofs_keys.rs:370` | crate::caps::note_lacking(&crate::caps::MAP_FILES_BITS); | cap-map-bits,cap-note-lacking,caps-path | prod | STAYS (app glue) |
| `src/discovery/identity/file_proofs_keys.rs:720` | .is_some_and(crate::fd_budget::is_handle_exhaustion_errno) | fd-is-exhaustion-errno,fd-path | prod | SERVED (errno core re-points at switch-over) |
| `src/discovery/identity/manifest_pin.rs:313` | DeferredReason::Trusted => crate::fd_budget::LIBRARY_HANDLE_BUDGET_REASON_TRUSTED, | fd-budget-reason,fd-path | prod | STAYS (message text) |
| `src/discovery/identity/manifest_pin.rs:314` | DeferredReason::Learned => crate::fd_budget::LIBRARY_HANDLE_BUDGET_REASON_LEARNED, | fd-budget-reason,fd-path | prod | STAYS (message text) |
| `src/discovery/identity/manifest_pin.rs:316` | crate::fd_budget::LIBRARY_HANDLE_BUDGET_REASON_COUNT_MANIFEST | fd-budget-reason,fd-path | prod | STAYS (message text) |
| `src/discovery/identity/manifest_pin.rs:319` | crate::fd_budget::LIBRARY_HANDLE_BUDGET_REASON_COUNT_MANIFEST_ONESHOT | fd-budget-reason,fd-path | prod | STAYS (message text) |
| `src/discovery/identity/manifest_pin.rs:326` | crate::fd_budget::LIBRARY_HANDLE_BUDGET_REASON_TRUSTED | fd-budget-reason,fd-path | prod | STAYS (message text) |
| `src/discovery/identity/scanned_bind.rs:57` | reserve: Option<&crate::fd_budget::FdReserveTick>, | fd-path,fd-tick | prod | SERVED (type re-point) |
| `src/discovery/identity/scanned_bind.rs:82` | reserve: Option<&crate::fd_budget::FdReserveTick>, | fd-path,fd-tick | prod | SERVED (type re-point) |
| `src/discovery/identity/scanned_bind.rs:114` | reserve: Option<&crate::fd_budget::FdReserveTick>, | fd-path,fd-tick | prod | SERVED (type re-point) |
| `src/discovery/identity/scanned_bind.rs:211` | if crate::fd_budget::reserve_defers_next_open( | fd-defers-next,fd-path | prod | SHAPE (pass `FD_RESERVE`, S2) |
| `src/discovery/identity/scanned_bind.rs:526` | .is_some_and(crate::fd_budget::is_handle_exhaustion_errno) | fd-is-exhaustion-errno,fd-path | prod | SERVED (errno core re-points at switch-over) |
| `src/discovery/identity/scanned_bind.rs:591` | .is_some_and(crate::fd_budget::is_handle_exhaustion_errno) | fd-is-exhaustion-errno,fd-path | prod | SERVED (errno core re-points at switch-over) |
| `src/discovery/inventory_coordinator.rs:14416` | current.rlim_cur >= 48, | rlimit-cur | test |  |
| `src/discovery/inventory_coordinator.rs:14419` | let marker = current.rlim_cur.saturating_sub(8).min(512) as libc::c_int; | rlimit-cur | test |  |
| `src/discovery/inventory_coordinator.rs:14990` | crate::inspect_system::demotion_retirement_producer_tests::OwnedStoppedChild::harden_spawn( | close-harden-spawn | test |  |
| `src/discovery/inventory_workload.rs:424` | std::fs::read_dir("/proc/self/fd") | fd-self-fd | prod | STAYS (test-support census, production-compiled; leak-delta shape differs from the reserve count) |
| `src/discovery/inventory_workload.rs:425` | .expect("/proc/self/fd is readable") | fd-self-fd | prod | STAYS (test-support census, production-compiled; leak-delta shape differs from the reserve count) |
| `src/discovery/inventory_workload.rs:455` | for entry in std::fs::read_dir("/proc/self/fd") | fd-self-fd | prod | STAYS (test-support census, production-compiled; leak-delta shape differs from the reserve count) |
| `src/discovery/inventory_workload.rs:456` | .expect("/proc/self/fd is readable") | fd-self-fd | prod | STAYS (test-support census, production-compiled; leak-delta shape differs from the reserve count) |
| `src/discovery/inventory_workload.rs:517` | unsafe { libc::closedir(self.0) }; | close-closedir | prod | STAYS (test-support census, production-compiled; leak-delta shape differs from the reserve count) |
| `src/discovery/inventory_workload.rs:521` | let raw = unsafe { libc::opendir(c"/proc/self/fd".as_ptr()) }; | close-opendir,fd-self-fd | prod | STAYS (test-support census, production-compiled; leak-delta shape differs from the reserve count) |
| `src/discovery/inventory_workload.rs:527` | let census_fd = unsafe { libc::dirfd(directory.0) }; | close-dirfd | prod | STAYS (test-support census, production-compiled; leak-delta shape differs from the reserve count) |
| `src/discovery/inventory_workload.rs:537` | libc::readdir(directory.0) | close-readdir | prod | STAYS (test-support census, production-compiled; leak-delta shape differs from the reserve count) |
| `src/discovery/inventory_workload.rs:555` | .ok_or_else(\|\| std::io::Error::other("non-descriptor in /proc/self/fd"))?; | fd-self-fd | prod | STAYS (test-support census, production-compiled; leak-delta shape differs from the reserve count) |
| `src/discovery/inventory_workload_tests.rs:187` | let owned_directory = std::fs::File::open("/proc/self/fd").unwrap(); | fd-self-fd | test |  |
| `src/discovery/kernel_identity.rs:133` | pub(crate) owner: ReservationOwner, | fd-reservation | prod | STAYS (confirmation policy) |
| `src/discovery/kernel_identity.rs:150` | pub(crate) fn new(owner: ReservationOwner, callers: BTreeMap<ObjectKey, usize>) -> Self { | fd-reservation | prod | STAYS (confirmation policy) |
| `src/discovery/kernel_identity.rs:151` | let cap = owner.examined_capacity().min(EXAMINED_ANCHOR_CAP); | fd-capacity-call | prod | STAYS (confirmation policy) |
| `src/discovery/kernel_identity.rs:184` | self.offer_with_census(scan, examined, file, \|\| SegmentPolicy::try_snapshot(0, 0)) | fd-segment-policy | prod | STAYS (confirmation policy) |
| `src/discovery/kernel_identity.rs:236` | census: impl FnOnce() -> Result<SegmentPolicy, String>, | fd-segment-policy | prod | STAYS (confirmation policy) |
| `src/discovery/kernel_identity.rs:238` | if self.failed \|\| self.owner.examined_capacity() == 0 { | fd-capacity-call | prod | STAYS (confirmation policy) |
| `src/discovery/kernel_identity.rs:299` | let lease = match self.owner.examined() { | fd-examined-call | prod | STAYS (confirmation policy) |
| `src/discovery/kernel_identity.rs:353` | Ok(SegmentPolicy::from_headroom(16, 0, 0)) | fd-from-headroom,fd-segment-policy | test | TEST (test hook) |
| `src/discovery/kernel_identity.rs:357` | pub(crate) fn reconcile(&mut self, policy: SegmentPolicy) -> Result<(), String> { | fd-segment-policy | prod | STAYS (confirmation policy) |
| `src/discovery/kernel_identity.rs:358` | if let Err(error) = self.owner.reconcile(policy) { | fd-reconcile-call | prod | STAYS (confirmation policy) |
| `src/discovery/kernel_identity.rs:367` | census: Result<SegmentPolicy, String>, | fd-segment-policy | prod | STAYS (confirmation policy) |
| `src/discovery/kernel_identity.rs:373` | Err(super::sweep_attribution::FD_CENSUS_REASON.into()) | fd-census-reason | prod | STAYS (confirmation policy) |
| `src/discovery/kernel_identity.rs:413` | reservations: ReservationOwner, | fd-reservation | prod | STAYS (confirmation policy) |
| `src/discovery/kernel_identity.rs:472` | .immediate() | fd-immediate-call | prod | STAYS (confirmation policy) |
| `src/discovery/kernel_identity.rs:473` | .transient() | fd-transient-call | prod | STAYS (confirmation policy) |
| `src/discovery/kernel_identity.rs:491` | .immediate() | fd-immediate-call | prod | STAYS (confirmation policy) |
| `src/discovery/kernel_identity.rs:492` | .transient() | fd-transient-call | prod | STAYS (confirmation policy) |
| `src/discovery/kernel_identity.rs:860` | _resources: &IoResources, | fd-io-resources | prod | STAYS (confirmation policy) |
| `src/discovery/kernel_identity.rs:990` | resources: IoResources, | fd-io-resources | prod | STAYS (confirmation policy) |
| `src/discovery/kernel_identity.rs:1132` | resources: &IoResources, | fd-io-resources | prod | STAYS (confirmation policy) |
| `src/discovery/kernel_identity.rs:1142` | resources.same_owner(&pass.reservations), | fd-same-owner-call | prod | STAYS (confirmation policy) |
| `src/discovery/kernel_identity.rs:1611` | .immediate(); | fd-immediate-call | prod | STAYS (confirmation policy) |
| `src/discovery/kernel_identity.rs:2477` | .immediate() | fd-immediate-call | prod | STAYS (confirmation policy) |
| `src/discovery/kernel_identity.rs:2478` | .pin() | fd-pin-call | prod | STAYS (confirmation policy) |
| `src/discovery/kernel_identity.rs:2484` | .immediate() | fd-immediate-call | prod | STAYS (confirmation policy) |
| `src/discovery/kernel_identity.rs:2485` | .transient() | fd-transient-call | prod | STAYS (confirmation policy) |
| `src/discovery/kernel_identity_tests.rs:50` | ReservationOwner::for_examined(SegmentPolicy::from_headroom(64, 0, 0), cap), | fd-for-examined,fd-from-headroom,fd-reservation,fd-segment-policy | test |  |
| `src/discovery/kernel_identity_tests.rs:557` | custody.offer_with_census(scan, examined, file, \|\| Ok(SegmentPolicy::from_headroom( | fd-from-headroom,fd-segment-policy | test |  |
| `src/discovery/kernel_identity_tests.rs:563` | !custody.offer_with_census(scan, other, file, \|\| Ok(SegmentPolicy::from_headroom( | fd-from-headroom,fd-segment-policy | test |  |
| `src/discovery/kernel_identity_tests.rs:872` | .reconcile(SegmentPolicy::from_headroom(6, 1, 1)) | fd-from-headroom,fd-segment-policy | test |  |
| `src/discovery/kernel_identity_tests.rs:1289` | let owner = ReservationOwner::for_examined(SegmentPolicy::from_headroom(16, 0, 0), 1); | fd-for-examined,fd-from-headroom,fd-reservation,fd-segment-policy | test |  |
| `src/discovery/kernel_identity_tests.rs:1980` | owner: ReservationOwner, | fd-reservation | test |  |
| `src/discovery/kernel_identity_tests.rs:2100` | owner: ReservationOwner::for_examined(SegmentPolicy::from_headroom(16, 0, 0), 0), | fd-for-examined,fd-from-headroom,fd-reservation,fd-segment-policy | test |  |
| `src/discovery/kernel_identity_tests.rs:2149` | resources: &IoResources, | fd-io-resources | test |  |
| `src/discovery/kernel_identity_tests.rs:2222` | let policy = SegmentPolicy::from_headroom(headroom, 2, pids.len()); | fd-from-headroom,fd-segment-policy | test |  |
| `src/discovery/kernel_identity_tests.rs:2223` | let owner = ReservationOwner::for_examined(SegmentPolicy::from_headroom(16, 0, 0), 1); | fd-for-examined,fd-from-headroom,fd-reservation,fd-segment-policy | test |  |
| `src/discovery/kernel_identity_tests.rs:2243` | custody.reconcile(policy).unwrap(); | fd-reconcile-call | test |  |
| `src/discovery/kernel_identity_tests.rs:2720` | fn d3c_policy(headroom: usize, candidates: usize) -> SegmentPolicy { | fd-segment-policy | test |  |
| `src/discovery/kernel_identity_tests.rs:2721` | SegmentPolicy::from_headroom(headroom, 2, candidates) | fd-from-headroom,fd-segment-policy | test |  |
| `src/discovery/kernel_identity_tests.rs:2725` | owner: ReservationOwner, | fd-reservation | test |  |
| `src/discovery/kernel_identity_tests.rs:2765` | let owner = ReservationOwner::for_examined(SegmentPolicy::from_headroom(16, 0, 0), 1); | fd-for-examined,fd-from-headroom,fd-reservation,fd-segment-policy | test |  |
| `src/discovery/kernel_identity_tests.rs:2770` | custody.reconcile(d3c_policy(headroom, candidates)).unwrap(); | fd-reconcile-call | test |  |
| `src/discovery/kernel_identity_tests.rs:2869` | owner: &ReservationOwner, | fd-reservation | test |  |
| `src/discovery/kernel_identity_tests.rs:2870` | resources: &IoResources, | fd-io-resources | test |  |
| `src/discovery/kernel_identity_tests.rs:2904` | owner: &ReservationOwner, | fd-reservation | test |  |
| `src/discovery/kernel_identity_tests.rs:3234` | let foreign = ReservationOwner::new(SegmentPolicy::from_headroom(16, 2, 1)); | fd-from-headroom,fd-new,fd-reservation,fd-segment-policy | test |  |
| `src/discovery/kernel_identity_tests.rs:4396` | let foreign = ReservationOwner::new(SegmentPolicy::from_headroom(16, 2, 1)); | fd-from-headroom,fd-new,fd-reservation,fd-segment-policy | test |  |
| `src/discovery/kernel_identity_tests.rs:4830` | let owner = ReservationOwner::for_examined(SegmentPolicy::from_headroom(16, 0, 0), 1); | fd-for-examined,fd-from-headroom,fd-reservation,fd-segment-policy | test |  |
| `src/discovery/kernel_identity_tests.rs:4835` | custody.reconcile(d3c_policy(16, 1)).unwrap(); | fd-reconcile-call | test |  |
| `src/discovery/kernel_identity_tests.rs:4925` | member_owner: ReservationOwner, | fd-reservation | test |  |
| `src/discovery/kernel_identity_tests.rs:4927` | minter: Option<super::super::sweep_attribution::ReservedPin<Arc<PidPin>>>, | fd-reserved-pin | test |  |
| `src/discovery/kernel_identity_tests.rs:4951` | member_owner: ReservationOwner::new(SegmentPolicy::from_headroom(64, 1, 2)), | fd-from-headroom,fd-new,fd-reservation,fd-segment-policy | test |  |
| `src/discovery/kernel_identity_tests.rs:5040` | self.minter = Some(super::super::sweep_attribution::ReservedPin { | fd-reserved-pin | test |  |
| `src/discovery/kernel_identity_tests.rs:5169` | let owner = ReservationOwner::for_examined(SegmentPolicy::from_headroom(16, 0, 0), 1); | fd-for-examined,fd-from-headroom,fd-reservation,fd-segment-policy | test |  |
| `src/discovery/kernel_identity_tests.rs:5188` | .reconcile(SegmentPolicy::from_headroom(64, 2, spec.mint.len())) | fd-from-headroom,fd-segment-policy | test |  |
| `src/discovery/kernel_identity_tests.rs:6323` | Ok(SegmentPolicy::from_headroom(10_000, 0, 0)) | fd-from-headroom,fd-segment-policy | test |  |
| `src/discovery/kernel_identity_tests.rs:6345` | Ok(SegmentPolicy::from_headroom(64, 0, 0)) | fd-from-headroom,fd-segment-policy | test |  |
| `src/discovery/kernel_identity_tests.rs:6347` | Ok(SegmentPolicy::from_headroom(2, 0, 0)) | fd-from-headroom,fd-segment-policy | test |  |
| `src/discovery/kernel_identity_tests.rs:6384` | Ok(SegmentPolicy::from_headroom(64, 0, 0)) | fd-from-headroom,fd-segment-policy | test |  |
| `src/discovery/kernel_identity_tests.rs:6444` | Ok(SegmentPolicy::from_headroom(10_000, 0, 0)) | fd-from-headroom,fd-segment-policy | test |  |
| `src/discovery/kernel_identity_tests.rs:6475` | Ok(SegmentPolicy::from_headroom(64, 0, 0)) | fd-from-headroom,fd-segment-policy | test |  |
| `src/discovery/kernel_identity_tests.rs:6489` | Ok(SegmentPolicy::from_headroom(64, 0, 0)) | fd-from-headroom,fd-segment-policy | test |  |
| `src/discovery/kernel_identity_tests.rs:6502` | Ok(SegmentPolicy::from_headroom(64, 0, 0)) | fd-from-headroom,fd-segment-policy | test |  |
| `src/discovery/kernel_identity_tests.rs:6511` | Ok(SegmentPolicy::from_headroom(64, 0, 0)) | fd-from-headroom,fd-segment-policy | test |  |
| `src/discovery/kernel_identity_tests.rs:6533` | std::fs::read_dir("/proc/self/fd").unwrap().count() | fd-self-fd | test |  |
| `src/discovery/kernel_identity_tests.rs:6615` | assert_eq!(custody.owner.examined_capacity(), 0); | fd-capacity-call | test |  |
| `src/discovery/kernel_identity_tests.rs:6667` | crate::discovery::sweep_attribution::FD_CENSUS_REASON, | fd-census-reason | test |  |
| `src/discovery/kernel_identity_tests.rs:6671` | assert_eq!(custody.owner.examined_capacity(), 0); | fd-capacity-call | test |  |
| `src/discovery/kernel_identity_tests.rs:6701` | let cap = custody.owner.examined_capacity(); | fd-capacity-call | test |  |
| `src/discovery/kernel_identity_tests.rs:6740` | crate::discovery::sweep_attribution::FD_CENSUS_REASON, | fd-census-reason | test |  |
| `src/discovery/kernel_identity_tests.rs:6794` | let policy = SegmentPolicy::from_headroom(64, 4, 100); | fd-from-headroom,fd-segment-policy | test |  |
| `src/discovery/kernel_identity_tests.rs:6813` | let drain = \|owner: &ReservationOwner\| { | fd-reservation | test |  |
| `src/discovery/kernel_identity_tests.rs:6873` | Ok(SegmentPolicy::from_headroom(10_000, 0, 0)) | fd-from-headroom,fd-segment-policy | test |  |
| `src/discovery/kernel_identity_tests.rs:6995` | _resources: &IoResources, | fd-io-resources | test |  |
| `src/discovery/kernel_identity_tests.rs:7020` | _resources: &IoResources, | fd-io-resources | test |  |
| `src/discovery/kernel_identity_tests.rs:7137` | pin: crate::discovery::sweep_attribution::ReservedPin { pin, _lease: None }, | fd-reserved-pin | test |  |
| `src/discovery/kernel_identity_tests.rs:7152` | let policy = SegmentPolicy::from_headroom(16, 1, 1); | fd-from-headroom,fd-segment-policy | test |  |
| `src/discovery/kernel_identity_tests.rs:7153` | let owner = ReservationOwner::new(policy); | fd-new,fd-reservation | test |  |
| `src/discovery/kernel_identity_tests.rs:7191` | let policy = SegmentPolicy::from_headroom(16, 1, sweep.len()); | fd-from-headroom,fd-segment-policy | test |  |
| `src/discovery/kernel_identity_tests.rs:7192` | let owner = ReservationOwner::new(policy); | fd-new,fd-reservation | test |  |
| `src/discovery/kernel_identity_tests.rs:7232` | pin: crate::discovery::sweep_attribution::ReservedPin { pin, _lease: None }, | fd-reserved-pin | test |  |
| `src/discovery/kernel_identity_tests.rs:7247` | let policy = SegmentPolicy::from_headroom(16, 1, 1); | fd-from-headroom,fd-segment-policy | test |  |
| `src/discovery/kernel_identity_tests.rs:7248` | let owner = ReservationOwner::new(policy); | fd-new,fd-reservation | test |  |
| `src/discovery/kernel_identity_tests.rs:7277` | let policy = SegmentPolicy::from_headroom(16, 1, sweep.len()); | fd-from-headroom,fd-segment-policy | test |  |
| `src/discovery/kernel_identity_tests.rs:7278` | let owner = ReservationOwner::new(policy); | fd-new,fd-reservation | test |  |
| `src/discovery/kernel_identity_tests.rs:7424` | _resources: &crate::discovery::sweep_attribution::IoResources, | fd-io-resources | test |  |
| `src/discovery/kernel_identity_tests.rs:7451` | _resources: &crate::discovery::sweep_attribution::IoResources, | fd-io-resources | test |  |
| `src/discovery/kernel_identity_tests.rs:7479` | _resources: &crate::discovery::sweep_attribution::IoResources, | fd-io-resources | test |  |
| `src/discovery/kernel_identity_tests.rs:7748` | let policy = SegmentPolicy::from_headroom(16, 1, sweep.len()); | fd-from-headroom,fd-segment-policy | test |  |
| `src/discovery/kernel_identity_tests.rs:7749` | let owner = ReservationOwner::new(policy); | fd-new,fd-reservation | test |  |
| `src/discovery/kernel_identity_tests.rs:7808` | let policy = SegmentPolicy::from_headroom(headroom, 1, sweep.len()); | fd-from-headroom,fd-segment-policy | test |  |
| `src/discovery/kernel_identity_tests.rs:7809` | let owner = ReservationOwner::new(policy); | fd-new,fd-reservation | test |  |
| `src/discovery/kernel_identity_tests.rs:7885` | policy: SegmentPolicy, | fd-segment-policy | test |  |
| `src/discovery/kernel_identity_tests.rs:7893` | let owner = ReservationOwner::new(policy); | fd-new,fd-reservation | test |  |
| `src/discovery/kernel_identity_tests.rs:7922` | let owner = ReservationOwner::for_examined(SegmentPolicy::from_headroom(16, 0, 0), 1); | fd-for-examined,fd-from-headroom,fd-reservation,fd-segment-policy | test |  |
| `src/discovery/kernel_identity_tests.rs:7963` | let policy = SegmentPolicy::from_headroom(3, 0, sweep.len()); | fd-from-headroom,fd-segment-policy | test |  |
| `src/discovery/kernel_identity_tests.rs:8100` | let policy = SegmentPolicy::from_headroom(16, 1, sweep.len()); | fd-from-headroom,fd-segment-policy | test |  |
| `src/discovery/kernel_identity_tests.rs:8101` | let owner = ReservationOwner::new(policy); | fd-new,fd-reservation | test |  |
| `src/discovery/kernel_identity_tests.rs:8133` | let policy = SegmentPolicy::from_headroom(16, 1, sweep.len()); | fd-from-headroom,fd-segment-policy | test |  |
| `src/discovery/kernel_identity_tests.rs:8134` | let owner = ReservationOwner::new(policy); | fd-new,fd-reservation | test |  |
| `src/discovery/kernel_identity_tests.rs:8166` | let policy = SegmentPolicy::from_headroom(16, 1, sweep.len()); | fd-from-headroom,fd-segment-policy | test |  |
| `src/discovery/kernel_identity_tests.rs:8167` | let owner = ReservationOwner::new(policy); | fd-new,fd-reservation | test |  |
| `src/discovery/kernel_identity_tests.rs:8373` | let policy = SegmentPolicy::from_headroom(16, 1, sweep.len()); | fd-from-headroom,fd-segment-policy | test |  |
| `src/discovery/kernel_identity_tests.rs:8374` | let owner = ReservationOwner::new(policy); | fd-new,fd-reservation | test |  |
| `src/discovery/kernel_identity_tests.rs:8452` | let policy = SegmentPolicy::from_headroom(16, 1, sweep.len()); | fd-from-headroom,fd-segment-policy | test |  |
| `src/discovery/kernel_identity_tests.rs:8453` | let owner = ReservationOwner::new(policy); | fd-new,fd-reservation | test |  |
| `src/discovery/loader_outcome.rs:140` | const OBSERVER_RESOURCE_MARKERS: &[&str] = &[ | fd-observer-markers | prod | STAYS (helper-protocol fatal markers) |
| `src/discovery/loader_outcome.rs:251` | if OBSERVER_RESOURCE_MARKERS | fd-observer-markers | prod | STAYS (helper-protocol fatal markers) |
| `src/discovery/overlay_witness.rs:704` | let owner = match SegmentPolicy::try_snapshot(0, 0) { | fd-segment-policy | prod | STAYS (witness confirmation policy) |
| `src/discovery/overlay_witness.rs:705` | Ok(policy) => ReservationOwner::for_examined(policy, 1), | fd-for-examined,fd-reservation | prod | SHAPE (build `LeasePolicy` from the policy fields; census derivation + `IMMEDIATE_FDS` stay app-side per S6) |
| `src/discovery/overlay_witness.rs:719` | let policy = SegmentPolicy::try_snapshot(1, 1).ok()?; | fd-segment-policy | prod | STAYS (witness confirmation policy) |
| `src/discovery/overlay_witness.rs:720` | custody.reconcile(policy).ok() | fd-reconcile-call | prod | STAYS (witness confirmation policy) |
| `src/discovery/pressure_native_tests.rs:783` | std::fs::read_dir("/proc/self/fd") | fd-self-fd | test |  |
| `src/discovery/pressure_native_tests.rs:795` | let entries = match std::fs::read_dir("/proc/self/fd") { | fd-self-fd | test |  |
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
| `src/discovery/scan/bracket.rs:955` | crate::caps::note_lacking(&crate::caps::TARGET_READ_BITS); | cap-note-lacking,cap-target-bits,caps-path | prod | STAYS (app glue) |
| `src/discovery/scan/tests.rs:478` | let owner = ReservationOwner::for_examined(SegmentPolicy::from_headroom(16, 0, 0), 2); | fd-for-examined,fd-from-headroom,fd-reservation,fd-segment-policy | test |  |
| `src/discovery/scan/tests.rs:14740` | let owner = ReservationOwner::for_examined(SegmentPolicy::from_headroom(64, 0, 0), 64); | fd-for-examined,fd-from-headroom,fd-reservation,fd-segment-policy | test |  |
| `src/discovery/scan/witness.rs:885` | crate::caps::note_lacking(&crate::caps::MAP_FILES_BITS); | cap-map-bits,cap-note-lacking,caps-path | prod | STAYS (app glue) |
| `src/discovery/sweep_attribution.rs:1206` | pub(crate) struct SegmentPolicy { | fd-segment-policy | prod | STAYS (sweep policy) |
| `src/discovery/sweep_attribution.rs:1213` | const FD_RESERVE: usize = 64; | fd-reserve-const | prod | STAYS (reserve/policy constants and message text; the app maps `LeaseError` to the reason and passes `IMMEDIATE_FDS` into `LeasePolicy`) |
| `src/discovery/sweep_attribution.rs:1214` | const IMMEDIATE_FDS: usize = 3; | fd-immediate | prod | STAYS (reserve/policy constants and message text; the app maps `LeaseError` to the reason and passes `IMMEDIATE_FDS` into `LeasePolicy`) |
| `src/discovery/sweep_attribution.rs:1215` | pub(crate) const FD_RESOURCE_REASON: &str = "confirmation file-descriptor headroom is unavailable"; | fd-resource-reason | prod | STAYS (reserve/policy constants and message text; the app maps `LeaseError` to the reason and passes `IMMEDIATE_FDS` into `LeasePolicy`) |
| `src/discovery/sweep_attribution.rs:1216` | pub(crate) const FD_CENSUS_REASON: &str = "identity file-descriptor census is unavailable"; | fd-census-reason | prod | STAYS (reserve/policy constants and message text; the app maps `LeaseError` to the reason and passes `IMMEDIATE_FDS` into `LeasePolicy`) |
| `src/discovery/sweep_attribution.rs:1217` | const FD_CENSUS_ENTRIES: usize = 65_536; | fd-census-entries | prod | STAYS (reserve/policy constants and message text; the app maps `LeaseError` to the reason and passes `IMMEDIATE_FDS` into `LeasePolicy`) |
| `src/discovery/sweep_attribution.rs:1246` | fn census_allowance<E>( | fd-census-allowance | prod | STAYS (sweep policy) |
| `src/discovery/sweep_attribution.rs:1255` | return Err(FD_CENSUS_REASON.into()); | fd-census-reason | prod | STAYS (sweep policy) |
| `src/discovery/sweep_attribution.rs:1259` | return Err(FD_CENSUS_REASON.into()); | fd-census-reason | prod | STAYS (sweep policy) |
| `src/discovery/sweep_attribution.rs:1266` | .ok_or_else(\|\| FD_CENSUS_REASON.to_string())?; | fd-census-reason | prod | STAYS (sweep policy) |
| `src/discovery/sweep_attribution.rs:1267` | return Ok(soft.saturating_sub(open).saturating_sub(FD_RESERVE)); | fd-reserve-const | prod | STAYS (sweep policy) |
| `src/discovery/sweep_attribution.rs:1269` | Some(Err(_)) => return Err(FD_CENSUS_REASON.into()), | fd-census-reason | prod | STAYS (sweep policy) |
| `src/discovery/sweep_attribution.rs:1273` | Err(FD_CENSUS_REASON.into()) | fd-census-reason | prod | STAYS (sweep policy) |
| `src/discovery/sweep_attribution.rs:1276` | impl SegmentPolicy { | fd-segment-policy | prod | SHAPE (limit+count via S5 primitives; minus-one, reserve, policy math stay) |
| `src/discovery/sweep_attribution.rs:1280` | pub(crate) fn try_snapshot(max_workers: usize, candidates: usize) -> Result<Self, String> { | fd-try-snapshot | prod | SHAPE (limit+count via S5 primitives; minus-one, reserve, policy math stay) |
| `src/discovery/sweep_attribution.rs:1286` | if unsafe { libc::getrlimit(libc::RLIMIT_NOFILE, limit.as_mut_ptr()) } != 0 { | rlimit-get,rlimit-nofile | prod | SHAPE (limit+count via S5 primitives; minus-one, reserve, policy math stay) |
| `src/discovery/sweep_attribution.rs:1287` | return Err(FD_CENSUS_REASON.into()); | fd-census-reason | prod | SHAPE (limit+count via S5 primitives; minus-one, reserve, policy math stay) |
| `src/discovery/sweep_attribution.rs:1290` | let soft = usize::try_from(unsafe { limit.assume_init() }.rlim_cur) | rlimit-cur | prod |  |
| `src/discovery/sweep_attribution.rs:1291` | .map_err(\|_\| FD_CENSUS_REASON.to_string())?; | fd-census-reason | prod | SHAPE (limit+count via S5 primitives; minus-one, reserve, policy math stay) |
| `src/discovery/sweep_attribution.rs:1293` | std::fs::read_dir("/proc/self/fd").map_err(\|_\| FD_CENSUS_REASON.to_string())?; | fd-census-reason,fd-self-fd | prod | SHAPE (limit+count via S5 primitives; minus-one, reserve, policy math stay) |
| `src/discovery/sweep_attribution.rs:1294` | let headroom = census_allowance( | fd-census-allowance | prod | SHAPE (limit+count via S5 primitives; minus-one, reserve, policy math stay) |
| `src/discovery/sweep_attribution.rs:1297` | FD_CENSUS_ENTRIES, | fd-census-entries | prod | SHAPE (limit+count via S5 primitives; minus-one, reserve, policy math stay) |
| `src/discovery/sweep_attribution.rs:1304` | Ok(Self::from_headroom(headroom, max_workers, candidates)) | fd-from-headroom | prod | STAYS (sweep policy) |
| `src/discovery/sweep_attribution.rs:1307` | pub(crate) fn from_headroom(headroom: usize, max_workers: usize, candidates: usize) -> Self { | fd-from-headroom | prod | STAYS (sweep policy) |
| `src/discovery/sweep_attribution.rs:1308` | let workers = (headroom.saturating_sub(IMMEDIATE_FDS) / 3) | fd-immediate | prod | STAYS (sweep policy) |
| `src/discovery/sweep_attribution.rs:1315` | .saturating_sub(IMMEDIATE_FDS + 2 * workers) | fd-immediate | prod | STAYS (sweep policy) |
| `src/discovery/sweep_attribution.rs:1331` | pub(crate) fn fallback_proving() -> Self { | fd-fallback-proving | prod | STAYS (sweep policy) |
| `src/discovery/sweep_attribution.rs:1332` | Self::from_headroom(3, 0, 0) | fd-from-headroom | prod | STAYS (sweep policy) |
| `src/discovery/sweep_attribution.rs:1337` | pub(crate) fn snapshot(max_workers: usize, candidates: usize) -> Self { | fd-snapshot-def | prod | SHAPE (same) |
| `src/discovery/sweep_attribution.rs:1343` | if unsafe { libc::getrlimit(libc::RLIMIT_NOFILE, limit.as_mut_ptr()) } != 0 { | rlimit-get,rlimit-nofile | prod | SHAPE (same) |
| `src/discovery/sweep_attribution.rs:1347` | let soft = usize::try_from(unsafe { limit.assume_init() }.rlim_cur).ok()?; | rlimit-cur | prod |  |
| `src/discovery/sweep_attribution.rs:1348` | let mut census = std::fs::read_dir("/proc/self/fd").ok()?; | fd-self-fd | prod | SHAPE (same) |
| `src/discovery/sweep_attribution.rs:1358` | .and_then(\|left\| left.checked_sub(FD_RESERVE)) | fd-reserve-const | prod | SHAPE (same) |
| `src/discovery/sweep_attribution.rs:1363` | Some(headroom) => Self::from_headroom(headroom, max_workers, candidates), | fd-from-headroom | prod | STAYS (sweep policy) |
| `src/discovery/sweep_attribution.rs:1366` | None => Self::from_headroom(IMMEDIATE_FDS, 0, candidates), | fd-from-headroom,fd-immediate | prod | STAYS (sweep policy) |
| `src/discovery/sweep_attribution.rs:1370` | fn reserved(self) -> usize { | fd-reserved | prod | SHAPE (delegates to `LeasePolicy::reserved` at switch-over; the crate owns the formula) |
| `src/discovery/sweep_attribution.rs:1371` | usize::from(self.headroom >= IMMEDIATE_FDS) * IMMEDIATE_FDS | fd-immediate | prod | STAYS (sweep policy) |
| `src/discovery/sweep_attribution.rs:1378` | enum LeaseClass { | fd-lease-class | prod | PORTED (`lease` private enum, same order/cells) |
| `src/discovery/sweep_attribution.rs:1386` | struct ReservationState { | fd-reservation-state | prod | PORTED (`lease` private struct; policy field becomes `LeasePolicy`) |
| `src/discovery/sweep_attribution.rs:1387` | policy: SegmentPolicy, | fd-segment-policy | prod | PORTED (`lease` private struct; policy field becomes `LeasePolicy`) |
| `src/discovery/sweep_attribution.rs:1401` | pub(crate) struct ReservationOwner { | fd-reservation | prod | PORTED (`lease::ReservationOwner::new`) |
| `src/discovery/sweep_attribution.rs:1402` | state: Arc<Mutex<ReservationState>>, | fd-reservation-state | prod | PORTED (`lease::ReservationOwner::new`) |
| `src/discovery/sweep_attribution.rs:1405` | impl ReservationOwner { | fd-reservation | prod | PORTED (`lease::ReservationOwner::new`) |
| `src/discovery/sweep_attribution.rs:1406` | pub(crate) fn new(policy: SegmentPolicy) -> Self { | fd-segment-policy | prod | PORTED (`lease::ReservationOwner::new`) |
| `src/discovery/sweep_attribution.rs:1407` | assert!(policy.reserved() <= policy.headroom); | fd-reserved | prod | PORTED (`lease::ReservationOwner::new`) |
| `src/discovery/sweep_attribution.rs:1409` | state: Arc::new(Mutex::new(ReservationState { | fd-reservation-state | prod | PORTED (`lease::ReservationOwner::new`) |
| `src/discovery/sweep_attribution.rs:1411` | peak_allowance: policy.reserved(), | fd-reserved | prod | PORTED (`lease::ReservationOwner::new`) |
| `src/discovery/sweep_attribution.rs:1412` | ..ReservationState::default() | fd-reservation-state | prod | PORTED (`lease::ReservationOwner::new`) |
| `src/discovery/sweep_attribution.rs:1419` | pub(crate) fn for_examined(policy: SegmentPolicy, cap: usize) -> Self { | fd-for-examined,fd-lease-methods,fd-segment-policy | prod | PORTED (`lease::ReservationOwner::for_examined`) |
| `src/discovery/sweep_attribution.rs:1423` | state.examined_limit = cap.min(policy.headroom.saturating_sub(policy.reserved())); | fd-reserved | prod | PORTED (`lease::ReservationOwner::for_examined`) |
| `src/discovery/sweep_attribution.rs:1424` | state.peak_allowance = policy.reserved() + state.examined_limit; | fd-reserved | prod | PORTED (`lease::ReservationOwner::for_examined`) |
| `src/discovery/sweep_attribution.rs:1429` | pub(crate) fn examined_capacity(&self) -> usize { | fd-lease-methods | prod | PORTED (same name) |
| `src/discovery/sweep_attribution.rs:1438` | pub(crate) fn examined(&self) -> Result<FdLease, String> { | fd-lease,fd-lease-methods | prod | PORTED (same name; `NoHeadroom` for the reason) |
| `src/discovery/sweep_attribution.rs:1441` | return Err(FD_RESOURCE_REASON.into()); | fd-resource-reason | prod | PORTED (same name; `NoHeadroom` for the reason) |
| `src/discovery/sweep_attribution.rs:1449` | Ok(FdLease { | fd-lease | prod | PORTED (same name; `NoHeadroom` for the reason) |
| `src/discovery/sweep_attribution.rs:1460` | pub(crate) fn reconcile(&self, policy: SegmentPolicy) -> Result<(), String> { | fd-lease-methods,fd-segment-policy | prod | PORTED (same name; `BoundaryNotQuiescent`/`NoHeadroom`) |
| `src/discovery/sweep_attribution.rs:1462` | if state.census_complete \|\| state.used != [0; 4] \|\| policy.reserved() > policy.headroom { | fd-reserved | prod | PORTED (same name; `BoundaryNotQuiescent`/`NoHeadroom`) |
| `src/discovery/sweep_attribution.rs:1463` | return Err("identity FD census requires a quiescent collection boundary".into()); | fd-boundary-message | prod | PORTED (same name; `BoundaryNotQuiescent`/`NoHeadroom`) |
| `src/discovery/sweep_attribution.rs:1466` | .reserved() | fd-reserved | prod | PORTED (same name; `BoundaryNotQuiescent`/`NoHeadroom`) |
| `src/discovery/sweep_attribution.rs:1468` | .ok_or_else(\|\| FD_RESOURCE_REASON.to_string())?; | fd-resource-reason | prod | PORTED (same name; `BoundaryNotQuiescent`/`NoHeadroom`) |
| `src/discovery/sweep_attribution.rs:1481` | fn reserve(&self, class: LeaseClass, count: usize) -> Result<FdLease, String> { | fd-lease,fd-lease-class,fd-lease-methods | prod | PORTED (private; same name) |
| `src/discovery/sweep_attribution.rs:1485` | LeaseClass::Retained => (0, policy.retained), | fd-lease-class | prod | PORTED (private; same name) |
| `src/discovery/sweep_attribution.rs:1486` | LeaseClass::Worker => (1, 2 * policy.workers), | fd-lease-class | prod | PORTED (private; same name) |
| `src/discovery/sweep_attribution.rs:1487` | LeaseClass::ImmediatePin => (2, usize::from(policy.headroom >= IMMEDIATE_FDS)), | fd-immediate,fd-lease-class | prod | PORTED (private; same name) |
| `src/discovery/sweep_attribution.rs:1488` | LeaseClass::ImmediateIo => (3, usize::from(policy.headroom >= IMMEDIATE_FDS) * 2), | fd-immediate,fd-lease-class | prod | PORTED (private; same name) |
| `src/discovery/sweep_attribution.rs:1493` | .ok_or_else(\|\| FD_RESOURCE_REASON.to_string())?; | fd-resource-reason | prod | PORTED (private; same name) |
| `src/discovery/sweep_attribution.rs:1503` | assert!(total <= policy.reserved() + custody); | fd-reserved | prod | PORTED (private; same name) |
| `src/discovery/sweep_attribution.rs:1505` | Ok(FdLease { | fd-lease | prod | PORTED (private; same name) |
| `src/discovery/sweep_attribution.rs:1509` | immediate_io: matches!(class, LeaseClass::ImmediateIo), | fd-lease-class | prod | PORTED (private; same name) |
| `src/discovery/sweep_attribution.rs:1513` | pub(crate) fn batch(&self) -> IoResources { | fd-io-resources,fd-lease-methods | prod | PORTED (same names) |
| `src/discovery/sweep_attribution.rs:1514` | IoResources { | fd-io-resources | prod | PORTED (same names) |
| `src/discovery/sweep_attribution.rs:1519` | pub(crate) fn immediate(&self) -> IoResources { | fd-io-resources,fd-lease-methods | prod | PORTED (same names) |
| `src/discovery/sweep_attribution.rs:1520` | IoResources { | fd-io-resources | prod | PORTED (same names) |
| `src/discovery/sweep_attribution.rs:1539` | pub(crate) struct FdLease { | fd-lease | prod | PORTED (`lease::FdLease`; same expect text) |
| `src/discovery/sweep_attribution.rs:1540` | owner: ReservationOwner, | fd-reservation | prod | PORTED (`lease::FdLease`; same expect text) |
| `src/discovery/sweep_attribution.rs:1547` | pub(crate) struct ProofPools<'p> { | fd-proof-pools | prod | STAYS (pool routing stays; reads the flag via `is_immediate_io()`) |
| `src/discovery/sweep_attribution.rs:1548` | pub batch: Option<&'p ProofStatPool>, | fd-proof-pool | prod | STAYS (pool routing stays; reads the flag via `is_immediate_io()`) |
| `src/discovery/sweep_attribution.rs:1549` | pub immediate: Option<&'p ProofStatPool>, | fd-proof-pool | prod | STAYS (pool routing stays; reads the flag via `is_immediate_io()`) |
| `src/discovery/sweep_attribution.rs:1552` | impl<'p> ProofPools<'p> { | fd-proof-pools | prod | STAYS (pool routing stays; reads the flag via `is_immediate_io()`) |
| `src/discovery/sweep_attribution.rs:1553` | fn for_lease(self, lease: Option<&FdLease>) -> Option<&'p ProofStatPool> { | fd-lease,fd-lease-for,fd-lease-ident,fd-proof-pool | prod | STAYS (pool routing stays; reads the flag via `is_immediate_io()`) |
| `src/discovery/sweep_attribution.rs:1554` | if lease.is_some_and(\|lease\| lease.immediate_io) { | fd-lease-ident | prod | STAYS (pool routing stays; reads the flag via `is_immediate_io()`) |
| `src/discovery/sweep_attribution.rs:1562` | impl Drop for FdLease { | fd-lease | prod | PORTED (`lease::FdLease`; same expect text) |
| `src/discovery/sweep_attribution.rs:1576` | .expect("a physical lease is returned once"); | fd-lease-ident | prod | PORTED (`lease::FdLease`; same expect text) |
| `src/discovery/sweep_attribution.rs:1581` | pub(crate) struct IoResources { | fd-io-resources | prod | PORTED (`lease::IoResources::*`) |
| `src/discovery/sweep_attribution.rs:1582` | owner: ReservationOwner, | fd-reservation | prod | PORTED (`lease::IoResources::*`) |
| `src/discovery/sweep_attribution.rs:1586` | impl IoResources { | fd-io-resources | prod | PORTED (`lease::IoResources::*`) |
| `src/discovery/sweep_attribution.rs:1587` | pub(crate) fn same_owner(&self, owner: &ReservationOwner) -> bool { | fd-lease-methods,fd-reservation | prod | PORTED (`lease::IoResources::*`) |
| `src/discovery/sweep_attribution.rs:1590` | pub(crate) fn pin(&self) -> Result<FdLease, String> { | fd-lease,fd-lease-methods | prod | PORTED (`lease::IoResources::*`) |
| `src/discovery/sweep_attribution.rs:1593` | LeaseClass::ImmediatePin | fd-lease-class | prod | PORTED (`lease::IoResources::*`) |
| `src/discovery/sweep_attribution.rs:1595` | LeaseClass::Retained | fd-lease-class | prod | PORTED (`lease::IoResources::*`) |
| `src/discovery/sweep_attribution.rs:1600` | pub(crate) fn transient(&self) -> Result<FdLease, String> { | fd-lease,fd-lease-methods | prod | PORTED (`lease::IoResources::*`) |
| `src/discovery/sweep_attribution.rs:1603` | LeaseClass::ImmediateIo | fd-lease-class | prod | PORTED (`lease::IoResources::*`) |
| `src/discovery/sweep_attribution.rs:1605` | LeaseClass::Worker | fd-lease-class | prod | PORTED (`lease::IoResources::*`) |
| `src/discovery/sweep_attribution.rs:1613` | pub(crate) struct ReservedPin<P> { | fd-reserved-pin | prod | STAYS (holder stays; the inner lease re-points per the `FdLease` rows) |
| `src/discovery/sweep_attribution.rs:1615` | pub _lease: Option<FdLease>, | fd-lease | prod | SERVED (type re-point; calls unchanged) |
| `src/discovery/sweep_attribution.rs:1621` | pub pin: ReservedPin<P>, | fd-reserved-pin | prod | STAYS (holder stays; the inner lease re-points per the `FdLease` rows) |
| `src/discovery/sweep_attribution.rs:1660` | lease: Option<FdLease>, | fd-lease,fd-lease-ident | prod | SERVED (type re-point; calls unchanged) |
| `src/discovery/sweep_attribution.rs:1663` | drop(lease); | fd-lease-ident | prod | SERVED (type re-point; calls unchanged) |
| `src/discovery/sweep_attribution.rs:1711` | resources: Option<&IoResources>, | fd-io-resources | prod | SERVED (type re-point; calls unchanged) |
| `src/discovery/sweep_attribution.rs:1716` | let lease = match resources.map(IoResources::transient).transpose() { | fd-io-resources,fd-lease-ident | prod | SERVED (type re-point; calls unchanged) |
| `src/discovery/sweep_attribution.rs:1717` | Ok(lease) => lease, | fd-lease-ident | prod | SERVED (type re-point; calls unchanged) |
| `src/discovery/sweep_attribution.rs:1729` | io.mapped_files_reserved(pid, ranges, lease) | fd-lease-ident | prod | SERVED (type re-point; calls unchanged) |
| `src/discovery/sweep_attribution.rs:1786` | resources: &IoResources, | fd-io-resources | prod | SERVED (type re-point; calls unchanged) |
| `src/discovery/sweep_attribution.rs:1837` | resources: Option<&IoResources>, | fd-io-resources | prod | SERVED (type re-point; calls unchanged) |
| `src/discovery/sweep_attribution.rs:1844` | .map(IoResources::transient) | fd-io-resources | prod | SERVED (type re-point; calls unchanged) |
| `src/discovery/sweep_attribution.rs:1847` | let lease = resources | fd-lease-ident | prod | SERVED (type re-point; calls unchanged) |
| `src/discovery/sweep_attribution.rs:1848` | .map(IoResources::pin) | fd-io-resources | prod | SERVED (type re-point; calls unchanged) |
| `src/discovery/sweep_attribution.rs:1853` | .map(\|pin\| ReservedPin { pin, _lease: lease }) | fd-lease-ident,fd-reserved-pin | prod | SERVED (type re-point; calls unchanged) |
| `src/discovery/sweep_attribution.rs:1911` | resources: Option<&IoResources>, | fd-io-resources | prod | SERVED (type re-point; calls unchanged) |
| `src/discovery/sweep_attribution.rs:1918` | let _transient = match resources.map(IoResources::transient).transpose() { | fd-io-resources | prod | SERVED (type re-point; calls unchanged) |
| `src/discovery/sweep_attribution.rs:1919` | Ok(lease) => lease, | fd-lease-ident | prod | SERVED (type re-point; calls unchanged) |
| `src/discovery/sweep_attribution.rs:1982` | resources: Option<&IoResources>, | fd-io-resources | prod | SERVED (type re-point; calls unchanged) |
| `src/discovery/sweep_attribution.rs:2044` | pools: ProofPools<'p>, | fd-proof-pools | prod | STAYS (pool routing stays; reads the flag via `is_immediate_io()`) |
| `src/discovery/sweep_attribution.rs:2055` | minter: Option<ReservedPin<Arc<crate::process::PidPin>>>, | fd-reserved-pin | prod | STAYS (holder stays; the inner lease re-points per the `FdLease` rows) |
| `src/discovery/sweep_attribution.rs:2062` | handed_minter: Option<ReservedPin<Arc<crate::process::PidPin>>>, | fd-reserved-pin | prod | STAYS (holder stays; the inner lease re-points per the `FdLease` rows) |
| `src/discovery/sweep_attribution.rs:2068` | member_owner: ReservationOwner, | fd-reservation | prod | SERVED (type re-point) |
| `src/discovery/sweep_attribution.rs:2082` | fn member_owner() -> ReservationOwner { | fd-reservation | prod | SERVED (type re-point) |
| `src/discovery/sweep_attribution.rs:2087` | ReservationOwner::new(SegmentPolicy { | fd-new,fd-reservation,fd-segment-policy | prod | SHAPE (build `LeasePolicy` from the fields + `IMMEDIATE_FDS`) |
| `src/discovery/sweep_attribution.rs:2162` | lease: Option<FdLease>, | fd-lease,fd-lease-ident | prod | SERVED (type re-point; calls unchanged) |
| `src/discovery/sweep_attribution.rs:2173` | drop(self.lease.take()); | fd-lease-ident | prod | SERVED (type re-point; calls unchanged) |
| `src/discovery/sweep_attribution.rs:2182` | impl RangeStat for HeldMapFiles { | fd-range-stat | prod | STAYS (lease-gated stat path) |
| `src/discovery/sweep_attribution.rs:2205` | fn held(&mut self, pid: u32, lease: Option<FdLease>) -> Result<Arc<HeldMapFiles>, String> { | fd-lease,fd-lease-ident | prod | SERVED (type re-point; calls unchanged) |
| `src/discovery/sweep_attribution.rs:2215` | lease, | fd-lease-ident | prod | SERVED (type re-point; calls unchanged) |
| `src/discovery/sweep_attribution.rs:2247` | pub(crate) fn with_pool(pool: Option<&ProofStatPool>) -> OsConfirmIo<'_> { | fd-proof-pool | prod | STAYS (pool routing stays; reads the flag via `is_immediate_io()`) |
| `src/discovery/sweep_attribution.rs:2248` | Self::with_pools(ProofPools { | fd-proof-pools | prod | STAYS (pool routing stays; reads the flag via `is_immediate_io()`) |
| `src/discovery/sweep_attribution.rs:2254` | pub(crate) fn with_pools(pools: ProofPools<'_>) -> OsConfirmIo<'_> { | fd-proof-pools | prod | STAYS (pool routing stays; reads the flag via `is_immediate_io()`) |
| `src/discovery/sweep_attribution.rs:2277` | self.handed_minter = Some(ReservedPin { | fd-reserved-pin | prod | STAYS (holder stays; the inner lease re-points per the `FdLease` rows) |
| `src/discovery/sweep_attribution.rs:2337` | lease: Option<FdLease>, | fd-lease,fd-lease-ident | prod | SERVED (type re-point; calls unchanged) |
| `src/discovery/sweep_attribution.rs:2345` | drop(lease); | fd-lease-ident | prod | SERVED (type re-point; calls unchanged) |
| `src/discovery/sweep_attribution.rs:2351` | let pool = self.pools.for_lease(lease.as_ref()); | fd-lease-for,fd-lease-ident | prod | STAYS (pool routing) |
| `src/discovery/sweep_attribution.rs:2352` | let result = match self.held(pid, lease) { | fd-lease-ident | prod | SERVED (type re-point; calls unchanged) |
| `src/discovery/sweep_attribution.rs:2353` | Ok(dir) => stat_batch(pool, dir, ranges), | fd-stat-batch | prod | STAYS (lease-gated stat path) |
| `src/discovery/sweep_attribution.rs:2443` | let lease = match self.member_owner.batch().pin() { | fd-batch-call,fd-lease-ident,fd-pin-call | prod | SERVED (type re-point; calls unchanged) |
| `src/discovery/sweep_attribution.rs:2444` | Ok(lease) => lease, | fd-lease-ident | prod | SERVED (type re-point; calls unchanged) |
| `src/discovery/sweep_attribution.rs:2455` | self.minter = Some(ReservedPin { | fd-reserved-pin | prod | STAYS (holder stays; the inner lease re-points per the `FdLease` rows) |
| `src/discovery/sweep_attribution.rs:2457` | _lease: Some(lease), | fd-lease-ident | prod | SERVED (type re-point; calls unchanged) |
| `src/discovery/sweep_attribution.rs:2576` | pub pool: Option<&'p ProofStatPool>, | fd-proof-pool | prod | STAYS (pool routing stays; reads the flag via `is_immediate_io()`) |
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
| `src/discovery/sweep_attribution_tests.rs:3768` | let owner = ReservationOwner::for_examined( | fd-for-examined,fd-reservation | test |  |
| `src/discovery/sweep_attribution_tests.rs:3769` | SegmentPolicy::try_snapshot(0, 0).expect("actual FD census"), | fd-segment-policy | test |  |
| `src/discovery/sweep_attribution_tests.rs:3774` | .reconcile(SegmentPolicy::try_snapshot(1, 1).expect("actual confirmation FD census")) | fd-segment-policy | test |  |
| `src/discovery/sweep_attribution_tests.rs:4380` | let owner = ReservationOwner::for_examined( | fd-for-examined,fd-reservation | test |  |
| `src/discovery/sweep_attribution_tests.rs:4381` | SegmentPolicy::try_snapshot(0, 0).expect("actual FD census"), | fd-segment-policy | test |  |
| `src/discovery/sweep_attribution_tests.rs:4386` | .reconcile(SegmentPolicy::try_snapshot(1, 1).expect("actual confirmation FD census")) | fd-segment-policy | test |  |
| `src/discovery/sweep_attribution_tests.rs:8301` | let policy = SegmentPolicy::from_headroom(3, 4, 1); | fd-from-headroom,fd-segment-policy | test |  |
| `src/discovery/sweep_attribution_tests.rs:8302` | let owner = ReservationOwner::new(policy); | fd-new,fd-reservation | test |  |
| `src/discovery/sweep_attribution_tests.rs:8443` | let policy = SegmentPolicy::from_headroom(headroom, 4, 100); | fd-from-headroom,fd-segment-policy | test |  |
| `src/discovery/sweep_attribution_tests.rs:8445` | let owner = ReservationOwner::new(policy); | fd-new,fd-reservation | test |  |
| `src/discovery/sweep_attribution_tests.rs:8468` | let policy = SegmentPolicy::from_headroom(usize::MAX, usize::MAX, 2); | fd-from-headroom,fd-segment-policy | test |  |
| `src/discovery/sweep_attribution_tests.rs:8470` | assert_eq!(ReservationOwner::new(policy).state_for_test().3, 9); | fd-new,fd-reservation | test |  |
| `src/discovery/sweep_attribution_tests.rs:8475` | let policy = SegmentPolicy::from_headroom(10, 0, 0); | fd-from-headroom,fd-segment-policy | test |  |
| `src/discovery/sweep_attribution_tests.rs:8476` | let owner = ReservationOwner::for_examined(policy, 2); | fd-for-examined,fd-reservation | test |  |
| `src/discovery/sweep_attribution_tests.rs:8477` | assert_eq!(owner.examined_capacity(), 2); | fd-capacity-call | test |  |
| `src/discovery/sweep_attribution_tests.rs:8478` | let first = owner.examined().unwrap(); | fd-examined-call | test |  |
| `src/discovery/sweep_attribution_tests.rs:8481` | let second = sibling.examined().unwrap(); | fd-examined-call | test |  |
| `src/discovery/sweep_attribution_tests.rs:8483` | assert!(owner.examined().is_err(), "cap multiplied by owner clones"); | fd-examined-call | test |  |
| `src/discovery/sweep_attribution_tests.rs:8500` | assert_eq!(census_allowance(100, entries(), 4, \|\| true).unwrap(), 34); | fd-census-allowance | test |  |
| `src/discovery/sweep_attribution_tests.rs:8501` | assert_eq!(census_allowance(64, entries(), 4, \|\| true).unwrap(), 0); | fd-census-allowance | test |  |
| `src/discovery/sweep_attribution_tests.rs:8503` | census_allowance(100, entries(), 3, \|\| true).unwrap_err(), | fd-census-allowance | test |  |
| `src/discovery/sweep_attribution_tests.rs:8504` | FD_CENSUS_REASON | fd-census-reason | test |  |
| `src/discovery/sweep_attribution_tests.rs:8507` | census_allowance(100, [Ok(()), Err(())].into_iter(), 4, \|\| true).unwrap_err(), | fd-census-allowance | test |  |
| `src/discovery/sweep_attribution_tests.rs:8508` | FD_CENSUS_REASON | fd-census-reason | test |  |
| `src/discovery/sweep_attribution_tests.rs:8512` | census_allowance(100, entries(), 4, \|\| { | fd-census-allowance | test |  |
| `src/discovery/sweep_attribution_tests.rs:8520` | census_allowance(100, entries(), 4, \|\| false).is_err(), | fd-census-allowance | test |  |
| `src/discovery/sweep_attribution_tests.rs:8523` | assert!(census_allowance(100, std::iter::empty::<Result<(), ()>>(), 4, \|\| true).is_err()); | fd-census-allowance | test |  |
| `src/discovery/sweep_attribution_tests.rs:8526` | match SegmentPolicy::try_snapshot(0, 0) { | fd-segment-policy | test |  |
| `src/discovery/sweep_attribution_tests.rs:8528` | Err(reason) => assert_eq!(reason, FD_CENSUS_REASON), | fd-census-reason | test |  |
| `src/discovery/sweep_attribution_tests.rs:8534` | let owner = ReservationOwner::for_examined(SegmentPolicy::from_headroom(10, 0, 0), 2); | fd-for-examined,fd-from-headroom,fd-reservation,fd-segment-policy | test |  |
| `src/discovery/sweep_attribution_tests.rs:8535` | let hold = owner.examined().unwrap(); | fd-examined-call | test |  |
| `src/discovery/sweep_attribution_tests.rs:8539` | let fresh = SegmentPolicy::from_headroom(6, 1, 1); | fd-from-headroom,fd-segment-policy | test |  |
| `src/discovery/sweep_attribution_tests.rs:8553` | owner.examined().is_err(), | fd-examined-call | test |  |
| `src/discovery/sweep_attribution_tests.rs:8574` | let policy = SegmentPolicy::from_headroom(3, 4, 2); | fd-from-headroom,fd-segment-policy | test |  |
| `src/discovery/sweep_attribution_tests.rs:8575` | let owner = ReservationOwner::new(policy); | fd-new,fd-reservation | test |  |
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
| `src/doctor.rs:777` | .find_map(\|line\| line.strip_prefix("CapEff:")) | cap-eff-line | prod | STAYS (snapshot + `String` shell stay; parse core OUT→procfs) |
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
| `src/doctor.rs:1808` | name == crate::process_access::CHECK_NAME | label-check-name,label-path | prod | STAYS (doctor/gap vocabulary) |
| `src/doctor.rs:2045` | crate::render::escape_controls(&crate::caps::current_binary()), | cap-current-bin,caps-path | prod | STAYS (doctor rows) |
| `src/doctor.rs:2153` | crate::userns::NEXT_STEP.to_string() | userns-next,userns-path | prod | STAYS (message text) |
| `src/doctor.rs:2232` | return crate::process_access::FIX.into(); | label-fix,label-path | prod | STAYS (doctor/gap vocabulary) |
| `src/doctor.rs:2341` | let _ = writeln!(out, "cause: {}", crate::userns::CAUSE_LINE); | userns-cause-line,userns-path | prod | STAYS (message text) |
| `src/doctor.rs:3046` | crate::caps::read_effective().unwrap_or(0), | cap-read-eff,caps-path | test | TEST (expected-detail helper in doctor tests) |
| `src/doctor.rs:3047` | &crate::caps::current_binary(), | cap-current-bin,caps-path | test | TEST (expected-detail helper in doctor tests) |
| `src/doctor.rs:3048` | crate::userns::in_init_user_ns(), | userns-init,userns-path | test | TEST (expected-detail helper in doctor tests) |
| `src/doctor.rs:3122` | Some(libc::EMFILE), | fd-emfile | test |  |
| `src/doctor.rs:3385` | status: Status::Warn("4 - uprobes need CAP_SYS_ADMIN".into()), | cap-admin-doc | test |  |
| `src/doctor.rs:3621` | decode_caps(mask), | cap-decode | test |  |
| `src/doctor.rs:3622` | vec!["CAP_BPF", "CAP_DAC_READ_SEARCH", "CAP_SYS_PTRACE"] | cap-ptrace-wd | test |  |
| `src/doctor.rs:3624` | assert!(CAP_BITS.contains(&(2, "CAP_DAC_READ_SEARCH"))); | cap-bits-table | test |  |
| `src/doctor.rs:3625` | assert!(!CAP_BITS.iter().any(\|(_, name)\| *name == "CAP_SYS_RESOURCE")); | cap-bits-table | test |  |
| `src/doctor.rs:3626` | assert!(decode_caps(0).is_empty()); | cap-decode | test |  |
| `src/doctor.rs:3628` | assert!(decode_caps(1u64 << 12).is_empty()); | cap-decode | test |  |
| `src/doctor.rs:4683` | status: Status::NotApplicable("needs CAP_SYS_ADMIN".into()), | cap-admin-doc | test |  |
| `src/doctor.rs:4691` | line.contains("file learning unavailable (needs CAP_SYS_ADMIN)"), | cap-admin-doc | test |  |
| `src/doctor.rs:4699` | status: Status::Ok("CAP_SYS_ADMIN held".into()), | cap-admin-doc | test |  |
| `src/doctor.rs:4716` | status: Status::NotApplicable("needs CAP_SYS_ADMIN".into()), | cap-admin-doc | test |  |
| `src/doctor.rs:4795` | std::fs::read_dir("/proc/self/fd") | fd-self-fd | test | TEST (stays) |
| `src/doctor.rs:5053` | "CAP_SYS_ADMIN lifts perf_event_paranoid: {:?}", | cap-admin-doc | test |  |
| `src/doctor.rs:5059` | detail.contains("this process has CAP_SYS_ADMIN"), | cap-admin-doc | test |  |
| `src/doctor.rs:5069` | "same-uid non-descendants need CAP_SYS_PTRACE", | cap-ptrace-wd | test |  |
| `src/doctor.rs:5071` | capability: "CAP_SYS_PTRACE", | cap-ptrace-wd | test |  |
| `src/doctor.rs:5102` | "paranoid {value:?} without CAP_SYS_ADMIN must warn: {:?}", | cap-admin-doc | test |  |
| `src/doctor.rs:5117` | "CAP_SYS_ADMIN lifts paranoid {value:?}: {:?}", | cap-admin-doc | test |  |
| `src/doctor.rs:5121` | assert!(detail.contains("CAP_SYS_ADMIN"), "{detail}"); | cap-admin-doc | test |  |
| `src/doctor.rs:5258` | detail.contains("uprobes need CAP_SYS_ADMIN on this host"), | cap-admin-doc | test |  |
| `src/doctor.rs:5271` | "CAP_SYS_ADMIN still lifts paranoid below 6.9" | cap-admin-doc | test |  |
| `src/doctor.rs:5581` | status: Status::Warn("1 - needs CAP_SYS_PTRACE".into()), | cap-ptrace-wd | test |  |
| `src/doctor.rs:5762` | detected.push(user_namespace_check(&ObserverUserNs::Nested)); | userns-enum | test |  |
| `src/doctor.rs:5764` | let cause = format!("cause: {}", crate::userns::CAUSE_LINE); | userns-cause-line,userns-path | test |  |
| `src/doctor.rs:5782` | next.contains(crate::userns::NEXT_STEP), | userns-next,userns-path | test |  |
| `src/doctor.rs:5795` | assert!(verbose.contains(crate::userns::CAUSE_LINE), "{verbose}"); | userns-cause-line,userns-path | test |  |
| `src/doctor.rs:5801` | (ObserverUserNs::Initial, false), | userns-enum | test |  |
| `src/doctor.rs:5802` | (ObserverUserNs::Unknown("probe withheld".to_string()), true), | userns-enum | test |  |
| `src/doctor.rs:5828` | let checks = vec![user_namespace_check(&ObserverUserNs::Nested)]; | userns-enum | test |  |
| `src/doctor.rs:5831` | text.contains(&format!("cause: {}", crate::userns::CAUSE_LINE)), | userns-cause-line,userns-path | test |  |
| `src/doctor.rs:5839` | assert!(next.contains(crate::userns::NEXT_STEP), "{text}"); | userns-next,userns-path | test |  |
| `src/doctor.rs:5850` | for cap in &crate::caps::MINIMAL_LIVE { | cap-minimal,caps-path | test |  |
| `src/doctor.rs:5851` | assert!(detail.contains(&crate::caps::needs_line(cap)), "{detail}"); | cap-needs,caps-path | test |  |
| `src/doctor.rs:5873` | let mask = (1u64 << caps::CAP_SYS_ADMIN_BIT) | cap-bit,caps-path | test |  |
| `src/doctor.rs:5874` | \| (1u64 << caps::CAP_DAC_READ_SEARCH_BIT) | cap-bit,caps-path | test |  |
| `src/doctor.rs:5875` | \| (1u64 << caps::CAP_SYS_PTRACE_BIT); | cap-bit,caps-path | test |  |
| `src/doctor.rs:5891` | let cap = caps::MINIMAL_LIVE | cap-minimal,caps-path | test |  |
| `src/doctor.rs:5895` | caps::needs_line(cap) | cap-needs,caps-path | test |  |
| `src/doctor.rs:5898` | capabilities_status(Ok(1u64 << caps::CAP_SYS_ADMIN_BIT), Some(true)) | cap-bit,caps-path | test |  |
| `src/doctor.rs:5903` | detail.contains(&needs(caps::CAP_DAC_READ_SEARCH_BIT)), | cap-bit,caps-path | test |  |
| `src/doctor.rs:5907` | detail.contains(&needs(caps::CAP_SYS_PTRACE_BIT)), | cap-bit,caps-path | test |  |
| `src/doctor.rs:5920` | let full = caps::minimal_live_mask(); | cap-minimal-mask,caps-path | test |  |
| `src/doctor.rs:5929` | for cap in &caps::MINIMAL_LIVE { | cap-minimal,caps-path | test |  |
| `src/doctor.rs:5935` | assert!(detail.contains(&caps::needs_line(cap)), "{detail}"); | cap-needs,caps-path | test |  |
| `src/doctor.rs:5936` | for other in &caps::MINIMAL_LIVE { | cap-minimal,caps-path | test |  |
| `src/doctor.rs:5938` | assert!(!detail.contains(&caps::needs_line(other)), "{detail}"); | cap-needs,caps-path | test |  |
| `src/doctor.rs:5950` | let recipe = caps::setcap_command(binary); | cap-setcap,caps-path | test |  |
| `src/doctor.rs:5952` | setcap_status(Ok(caps::minimal_live_mask()), binary, Some(true)), | cap-minimal-mask,caps-path | test |  |
| `src/doctor.rs:5962` | for cap in &caps::MINIMAL_LIVE { | cap-minimal,caps-path | test |  |
| `src/doctor.rs:5979` | let mask = (1u64 << caps::CAP_SYS_ADMIN_BIT) | cap-bit,caps-path | test |  |
| `src/doctor.rs:5980` | \| (1u64 << caps::CAP_DAC_READ_SEARCH_BIT) | cap-bit,caps-path | test |  |
| `src/doctor.rs:5981` | \| (1u64 << caps::CAP_SYS_PTRACE_BIT); | cap-bit,caps-path | test |  |
| `src/doctor.rs:5984` | Status::Ok(caps::setcap_command(binary)) | cap-setcap,caps-path | test |  |
| `src/doctor.rs:5987` | setcap_status(Ok(1u64 << caps::CAP_SYS_ADMIN_BIT), binary, Some(true)) | cap-bit,caps-path | test |  |
| `src/doctor.rs:5992` | detail.contains("CAP_DAC_READ_SEARCH, CAP_SYS_PTRACE"), | cap-ptrace-wd | test |  |
| `src/doctor.rs:6015` | container_flags_status(Ok(crate::caps::minimal_live_mask()), Some(true)) | cap-minimal-mask,caps-path | test |  |
| `src/doctor.rs:6022` | let admin = (1u64 << crate::caps::CAP_SYS_ADMIN_BIT) | cap-bit,caps-path | test |  |
| `src/doctor.rs:6023` | \| (1u64 << crate::caps::CAP_DAC_READ_SEARCH_BIT) | cap-bit,caps-path | test |  |
| `src/doctor.rs:6024` | \| (1u64 << crate::caps::CAP_SYS_PTRACE_BIT); | cap-bit,caps-path | test |  |
| `src/doctor.rs:6037` | container_flags_status(Ok(crate::caps::minimal_live_mask()), Some(true)) | cap-minimal-mask,caps-path | test |  |
| `src/doctor.rs:6086` | file_learning_status(Ok(1u64 << caps::CAP_SYS_ADMIN_BIT), Some(true)), | cap-bit,caps-path | test |  |
| `src/doctor.rs:6090` | file_learning_status(Ok(caps::minimal_live_mask()), Some(true)), | cap-minimal-mask,caps-path | test |  |
| `src/doctor.rs:6091` | Status::NotApplicable("needs CAP_SYS_ADMIN".into()) | cap-admin-doc | test |  |
| `src/doctor.rs:6107` | let covered = (1u64 << caps::CAP_SYS_ADMIN_BIT) | cap-bit,caps-path | test |  |
| `src/doctor.rs:6108` | \| (1u64 << caps::CAP_DAC_READ_SEARCH_BIT) | cap-bit,caps-path | test |  |
| `src/doctor.rs:6109` | \| (1u64 << caps::CAP_SYS_PTRACE_BIT); | cap-bit,caps-path | test |  |
| `src/doctor.rs:6142` | for mask in [0, crate::caps::minimal_live_mask(), u64::MAX] { | cap-minimal-mask,caps-path | test |  |
| `src/doctor.rs:6148` | assert!(detail.contains(crate::userns::NEXT_STEP), "{detail}"); | userns-next,userns-path | test | TEST (stays) |
| `src/doctor.rs:6166` | file_learning_status(Ok(1u64 << caps::CAP_SYS_ADMIN_BIT), Some(false)), | cap-bit,caps-path | test |  |
| `src/doctor.rs:6170` | file_learning_status(Ok(caps::minimal_live_mask()), Some(false)), | cap-minimal-mask,caps-path | test |  |
| `src/doctor.rs:6171` | Status::NotApplicable("needs CAP_SYS_ADMIN".into()) | cap-admin-doc | test |  |
| `src/doctor.rs:6174` | file_learning_status(Ok(1u64 << caps::CAP_SYS_ADMIN_BIT), None), | cap-bit,caps-path | test |  |
| `src/doctor.rs:6191` | status: Status::NotApplicable("needs CAP_SYS_ADMIN".into()), | cap-admin-doc | test |  |
| `src/doctor.rs:6201` | status: Status::Fail(crate::userns::CAUSE_LINE.to_string()), | userns-cause-line,userns-path | test | TEST (stays) |
| `src/doctor.rs:6317` | let _guard = crate::caps::snapshot_test_guard(); | cap-snapshot-guard,caps-path | test |  |
| `src/doctor.rs:6318` | crate::caps::clear_invoking_effective_for_test(); | cap-clear-invoking,caps-path | test |  |
| `src/doctor.rs:6319` | crate::caps::set_invoking_effective(0xdeadbeef); | cap-set-invoking,caps-path | test |  |
| `src/doctor.rs:6320` | assert_eq!(read_cap_eff(), Ok(0xdeadbeef)); | cap-read-doctor | test |  |
| `src/doctor.rs:6321` | crate::caps::clear_invoking_effective_for_test(); | cap-clear-invoking,caps-path | test |  |
| `src/doctor.rs:6322` | assert_ne!(read_cap_eff().ok(), Some(0xdeadbeef)); | cap-read-doctor | test |  |
| `src/fanotify.rs:7076` | if let Ok(entries) = std::fs::read_dir("/proc/self/fd") { | fd-self-fd | test | TEST (stays) |
| `src/fanotify.rs:7405` | libc::EMFILE, | fd-emfile | test | TEST (row in a test table) |
| `src/fanotify.rs:7410` | libc::ENFILE, | fd-enfile | test |  |
| `src/fanotify.rs:9104` | rlim_cur: 0, | rlimit-cur | test | TEST (stays) |
| `src/fanotify.rs:9105` | rlim_max: 0, | rlimit-max | test | TEST (inline spans) |
| `src/fanotify.rs:9108` | let floor: libc::c_int = if unsafe { libc::getrlimit(libc::RLIMIT_NOFILE, &mut lim) } == 0 { | rlimit-get,rlimit-nofile | test |  |
| `src/fanotify.rs:9111` | 1024u64.min(lim.rlim_cur.saturating_sub(16)) as libc::c_int | rlimit-cur | test |  |
| `src/fd_budget.rs:18` | pub(crate) const FD_RESERVE: u64 = 128; | fd-reserve-const | prod | STAYS (reserve constant in the app) |
| `src/fd_budget.rs:28` | pub(crate) const MAX_CONCURRENT_LIBRARY_HANDLES: usize = 1000; | fd-max-handles | prod | STAYS (reserve constant) |
| `src/fd_budget.rs:33` | pub(crate) fn library_handle_budget_exhausted(held: usize, cap: usize) -> bool { | fd-handle-exhausted | prod | PORTED (`fd::library_handle_budget_exhausted`) |
| `src/fd_budget.rs:45` | pub(crate) fn library_handle_budget_defers_next_new( | fd-handle-defers | prod | PORTED (`fd::library_handle_budget_defers_next_new`) |
| `src/fd_budget.rs:55` | pub(crate) const LIBRARY_HANDLE_BUDGET_SUBJECT: &str = "library handles"; | fd-budget-subject | prod | STAYS (message text) |
| `src/fd_budget.rs:59` | pub(crate) const LIBRARY_HANDLE_BUDGET_REASON_INITIAL: &str = "capture library-handle budget exhausted (1000 concurrent handles); remaining processes deferred to the next tick"; | fd-budget-reason | prod | STAYS (message text) |
| `src/fd_budget.rs:60` | pub(crate) const LIBRARY_HANDLE_BUDGET_REASON_LIVE: &str = "capture library-handle budget exhausted (1000 concurrent handles); remaining new processes deferred to the next tick"; | fd-budget-reason | prod | STAYS (message text) |
| `src/fd_budget.rs:64` | pub(crate) const LIBRARY_HANDLE_BUDGET_REASON_TRUSTED: &str = "capture library-handle budget exhausted (1000 concurrent handles); trusted input object skipped permanently"; | fd-budget-reason | prod | STAYS (message text) |
| `src/fd_budget.rs:67` | pub(crate) const LIBRARY_HANDLE_BUDGET_REASON_LEARNED: &str = "capture library-handle budget exhausted (1000 concurrent handles); learned candidate deferred to the next tick"; | fd-budget-reason | prod | STAYS (message text) |
| `src/fd_budget.rs:71` | pub(crate) const LIBRARY_HANDLE_BUDGET_REASON_COUNT_MANIFEST: &str = "capture library-handle budget exhausted (1000 concurrent handles); count manifest object deferred to the next pass"; | fd-budget-reason | prod | STAYS (message text) |
| `src/fd_budget.rs:75` | pub(crate) const LIBRARY_HANDLE_BUDGET_REASON_COUNT_MANIFEST_ONESHOT: &str = "capture library-handle budget exhausted (1000 concurrent handles); count manifest object skipped: the run does not retry"; | fd-budget-reason | prod | STAYS (message text) |
| `src/fd_budget.rs:82` | pub(crate) fn is_handle_exhaustion_errno(errno: i32) -> bool { | fd-is-exhaustion-errno | prod | PORTED (`fd::is_handle_exhaustion_errno`) |
| `src/fd_budget.rs:83` | errno == libc::EMFILE \|\| errno == libc::ENFILE | fd-emfile,fd-enfile | prod | PORTED (`fd::is_handle_exhaustion_errno`) |
| `src/fd_budget.rs:89` | pub(crate) fn nofile_soft_target(soft: u64, hard: u64) -> u64 { | fd-soft-target | prod | PORTED (`fd::nofile_soft_target`) |
| `src/fd_budget.rs:96` | pub(crate) struct RaiseNofileOutcome { | fd-raise-outcome | prod | PORTED (`fd::RaiseNofileOutcome`, S1) |
| `src/fd_budget.rs:105` | pub(crate) fn raise_nofile_soft_with( | fd-raise-with | prod | PORTED (`fd::raise_nofile_soft_with`, S1) |
| `src/fd_budget.rs:108` | ) -> RaiseNofileOutcome { | fd-raise-outcome | prod | PORTED (`fd::RaiseNofileOutcome`, S1) |
| `src/fd_budget.rs:112` | return RaiseNofileOutcome { | fd-raise-outcome | prod | PORTED (`fd::RaiseNofileOutcome`, S1) |
| `src/fd_budget.rs:121` | let target = nofile_soft_target(soft, hard); | fd-soft-target | prod | PORTED (`fd::raise_nofile_soft_with`, S1) |
| `src/fd_budget.rs:123` | return RaiseNofileOutcome { | fd-raise-outcome | prod | PORTED (`fd::RaiseNofileOutcome`, S1) |
| `src/fd_budget.rs:132` | Ok(()) => RaiseNofileOutcome { | fd-raise-outcome | prod | PORTED (`fd::RaiseNofileOutcome`, S1) |
| `src/fd_budget.rs:139` | Err(error) => RaiseNofileOutcome { | fd-raise-outcome | prod | PORTED (`fd::RaiseNofileOutcome`, S1) |
| `src/fd_budget.rs:154` | pub(crate) fn raise_nofile_soft_to_hard() -> RaiseNofileOutcome { | fd-raise-hard,fd-raise-outcome | prod | PORTED (`fd::raise_nofile_soft_to_hard`) |
| `src/fd_budget.rs:156` | rlim_cur: 0, | rlimit-cur | prod |  |
| `src/fd_budget.rs:157` | rlim_max: 0, | rlimit-max | prod |  |
| `src/fd_budget.rs:160` | if unsafe { libc::getrlimit(libc::RLIMIT_NOFILE, &mut current) } != 0 { | rlimit-get,rlimit-nofile | prod | PORTED (`fd::raise_nofile_soft_to_hard`) |
| `src/fd_budget.rs:162` | return raise_nofile_soft_with(\|\| Err(error), \|_\| Ok(())); | fd-raise-with | prod | PORTED (`fd::raise_nofile_soft_to_hard`) |
| `src/fd_budget.rs:164` | let soft = current.rlim_cur; | rlimit-cur | prod |  |
| `src/fd_budget.rs:165` | let hard = current.rlim_max; | rlimit-max | prod |  |
| `src/fd_budget.rs:166` | raise_nofile_soft_with( | fd-raise-with | prod | PORTED (`fd::raise_nofile_soft_to_hard`) |
| `src/fd_budget.rs:170` | rlim_cur: target, | rlimit-cur | prod |  |
| `src/fd_budget.rs:171` | rlim_max: hard, | rlimit-max | prod |  |
| `src/fd_budget.rs:176` | if unsafe { libc::setrlimit(libc::RLIMIT_NOFILE, &next) } != 0 { | rlimit-nofile,rlimit-set | prod | PORTED (`fd::raise_nofile_soft_to_hard`) |
| `src/fd_budget.rs:186` | pub(crate) fn nofile_startup_line(outcome: &RaiseNofileOutcome) -> String { | fd-raise-outcome,fd-startup-line | prod | STAYS (message text; takes the crate outcome at switch-over) |
| `src/fd_budget.rs:208` | pub(crate) fn fd_reserve_breached(open_fds: u64, soft_limit: u64, reserve: u64) -> bool { | fd-breach | prod | PORTED (`fd::fd_reserve_breached`) |
| `src/fd_budget.rs:215` | pub(crate) fn open_fd_count_in(dir: &Path) -> Option<usize> { | fd-count | prod | PORTED (`fd::open_fd_count_in`) |
| `src/fd_budget.rs:229` | pub(crate) struct FdReserveTick { | fd-tick | prod | PORTED (`fd::FdReserveTick`; judgments take reserve, S2; `opened()` getter, S4) |
| `src/fd_budget.rs:235` | impl FdReserveTick { | fd-tick | prod | PORTED (`fd::FdReserveTick`; judgments take reserve, S2; `opened()` getter, S4) |
| `src/fd_budget.rs:237` | pub(crate) fn from_counts(open: u64, soft: u64) -> Self { | fd-tick-from | prod | PORTED (`fd::FdReserveTick`; judgments take reserve, S2; `opened()` getter, S4) |
| `src/fd_budget.rs:250` | pub(crate) fn sample() -> Option<Self> { | fd-tick-sample-def | prod | PORTED (`fd::FdReserveTick::sample`, `sample_in`) |
| `src/fd_budget.rs:251` | Self::sample_in(Path::new("/proc/self/fd")) | fd-self-fd,fd-tick-sample-in | prod | PORTED (`fd::FdReserveTick::sample`, `sample_in`) |
| `src/fd_budget.rs:255` | pub(crate) fn sample_in(fd_dir: &Path) -> Option<Self> { | fd-tick-sample-in | prod | PORTED (`fd::FdReserveTick::sample`, `sample_in`) |
| `src/fd_budget.rs:257` | rlim_cur: 0, | rlimit-cur | prod |  |
| `src/fd_budget.rs:258` | rlim_max: 0, | rlimit-max | prod |  |
| `src/fd_budget.rs:261` | if unsafe { libc::getrlimit(libc::RLIMIT_NOFILE, &mut limit) } != 0 { | rlimit-get,rlimit-nofile | prod | PORTED (`fd::FdReserveTick::sample`, `sample_in`) |
| `src/fd_budget.rs:264` | let open = u64::try_from(open_fd_count_in(fd_dir)?).ok()?; | fd-count | prod | PORTED (`fd::FdReserveTick::sample`, `sample_in`) |
| `src/fd_budget.rs:265` | Some(Self::from_counts(open, limit.rlim_cur)) | fd-tick-from,rlimit-cur | prod | PORTED (`fd::FdReserveTick::sample`, `sample_in`) |
| `src/fd_budget.rs:271` | pub(crate) fn breached(&self) -> bool { | fd-tick-breached | prod | PORTED (`fd::FdReserveTick::breached`, S2) |
| `src/fd_budget.rs:272` | fd_reserve_breached(self.open.saturating_add(self.opened), self.soft, FD_RESERVE) | fd-breach,fd-reserve-const | prod | PORTED (`fd::FdReserveTick::breached`, S2) |
| `src/fd_budget.rs:279` | pub(crate) fn note_opened(&mut self) { | fd-tick-note | prod | PORTED (same names) |
| `src/fd_budget.rs:287` | pub(crate) fn note_opened_n(&mut self, count: u64) { | fd-tick-note-n | prod | PORTED (same names) |
| `src/fd_budget.rs:296` | pub(crate) fn note_mount_table_park(&mut self, parked_before: bool, parked_after: bool) { | fd-tick-park | prod | PORTED (same name) |
| `src/fd_budget.rs:298` | self.note_opened(); | fd-tick-note | prod | PORTED (same name) |
| `src/fd_budget.rs:304` | pub(crate) fn opened_for_test(&self) -> u64 { | fd-opened-test | test |  |
| `src/fd_budget.rs:312` | pub(crate) fn reserve_defers(sample: Option<&FdReserveTick>) -> bool { | fd-defers,fd-tick | prod | PORTED (`fd::reserve_defers`, S2) |
| `src/fd_budget.rs:313` | sample.is_some_and(FdReserveTick::breached) | fd-tick,fd-tick-breached | prod | PORTED (`fd::reserve_defers`, S2) |
| `src/fd_budget.rs:324` | pub(crate) fn reserve_defers_next_open(sample: Option<&FdReserveTick>, scan_opens: u64) -> bool { | fd-defers-next,fd-tick | prod | PORTED (`fd::reserve_defers_next_open`, S2) |
| `src/fd_budget.rs:326` | fd_reserve_breached( | fd-breach | prod | PORTED (`fd::reserve_defers_next_open`, S2) |
| `src/fd_budget.rs:332` | FD_RESERVE, | fd-reserve-const | prod | PORTED (`fd::reserve_defers_next_open`, S2) |
| `src/fd_budget.rs:339` | pub(crate) const UNREADABLE_SUBJECT: &str = "capture file-descriptor reserve"; | fd-unreadable-subject | prod | STAYS (message text) |
| `src/fd_budget.rs:343` | pub(crate) const UNREADABLE_REASON: &str = "the capture's open file count could not be read (/proc/self/fd), so the file-descriptor reserve guard is blind; views proceed without it"; | fd-self-fd,fd-unreadable-reason | prod | STAYS (message text) |
| `src/fd_budget.rs:347` | static UNREADABLE_REPORTED: AtomicBool = AtomicBool::new(false); | fd-noted-flag | prod | STAYS (3-line wrapper over the crate claim + app text) |
| `src/fd_budget.rs:352` | pub(crate) fn claim_unreadable_report(slot: &AtomicBool) -> bool { | fd-claim | prod | PORTED (`fd::claim_unreadable_report`) |
| `src/fd_budget.rs:357` | pub(crate) fn note_unreadable_reported() -> bool { | fd-noted | prod | STAYS (3-line wrapper over the crate claim + app text) |
| `src/fd_budget.rs:358` | claim_unreadable_report(&UNREADABLE_REPORTED) | fd-claim,fd-noted-flag | prod | STAYS (3-line wrapper over the crate claim + app text) |
| `src/fd_budget.rs:369` | assert_eq!(nofile_soft_target(1024, 524288), 524288); | fd-soft-target | test |  |
| `src/fd_budget.rs:375` | assert_eq!(nofile_soft_target(524288, 524288), 524288); | fd-soft-target | test |  |
| `src/fd_budget.rs:385` | nofile_soft_target(1024, libc::RLIM_INFINITY), | fd-soft-target,rlimit-infty | test |  |
| `src/fd_budget.rs:386` | libc::RLIM_INFINITY | rlimit-infty | test |  |
| `src/fd_budget.rs:393` | let outcome = raise_nofile_soft_with( | fd-raise-with | test |  |
| `src/fd_budget.rs:410` | let outcome = raise_nofile_soft_with( | fd-raise-with | test |  |
| `src/fd_budget.rs:422` | assert!(!fd_reserve_breached(500, 524288, FD_RESERVE)); | fd-breach,fd-reserve-const | test |  |
| `src/fd_budget.rs:423` | assert!(!fd_reserve_breached(0, 1024, FD_RESERVE)); | fd-breach,fd-reserve-const | test |  |
| `src/fd_budget.rs:430` | assert!(fd_reserve_breached(1024, 1024, FD_RESERVE)); | fd-breach,fd-reserve-const | test |  |
| `src/fd_budget.rs:431` | assert!(fd_reserve_breached(1024 - FD_RESERVE + 1, 1024, FD_RESERVE)); | fd-breach,fd-reserve-const | test |  |
| `src/fd_budget.rs:432` | assert!(!fd_reserve_breached(1024 - FD_RESERVE, 1024, FD_RESERVE)); | fd-breach,fd-reserve-const | test |  |
| `src/fd_budget.rs:444` | assert_eq!(open_fd_count_in(&dir), Some(3)); | fd-count | test |  |
| `src/fd_budget.rs:461` | assert_eq!(open_fd_count_in(&dir), None); | fd-count | test |  |
| `src/fd_budget.rs:469` | let breached = FdReserveTick::from_counts(soft - FD_RESERVE + 1, soft); | fd-reserve-const,fd-tick,fd-tick-breached,fd-tick-from | test |  |
| `src/fd_budget.rs:470` | assert!(reserve_defers(Some(&breached))); | fd-defers,fd-tick-breached | test |  |
| `src/fd_budget.rs:471` | let admitted = FdReserveTick::from_counts(soft - FD_RESERVE, soft); | fd-reserve-const,fd-tick,fd-tick-from | test |  |
| `src/fd_budget.rs:472` | assert!(!reserve_defers(Some(&admitted))); | fd-defers | test |  |
| `src/fd_budget.rs:480` | assert!(!reserve_defers(None)); | fd-defers | test |  |
| `src/fd_budget.rs:493` | let mut tick = FdReserveTick::from_counts(100, 1024); | fd-tick,fd-tick-from | test |  |
| `src/fd_budget.rs:494` | tick.note_mount_table_park(before, after); | fd-tick-park | test |  |
| `src/fd_budget.rs:512` | let tick = FdReserveTick::sample_in(&dir).expect("a readable dir snapshots"); | fd-tick,fd-tick-sample-in | test |  |
| `src/fd_budget.rs:515` | tick.breached(), | fd-tick-breached | test |  |
| `src/fd_budget.rs:516` | fd_reserve_breached(3, tick.soft, FD_RESERVE) | fd-breach,fd-reserve-const | test |  |
| `src/fd_budget.rs:533` | assert!(FdReserveTick::sample_in(&dir).is_none()); | fd-tick,fd-tick-sample-in | test |  |
| `src/fd_budget.rs:541` | let mut tick = FdReserveTick::from_counts(soft - FD_RESERVE, soft); | fd-reserve-const,fd-tick,fd-tick-from | test |  |
| `src/fd_budget.rs:542` | assert!(!tick.breached()); | fd-tick-breached | test |  |
| `src/fd_budget.rs:543` | tick.note_opened(); | fd-tick-note | test |  |
| `src/fd_budget.rs:545` | assert!(tick.breached()); | fd-tick-breached | test |  |
| `src/fd_budget.rs:552` | let mut tick = FdReserveTick::from_counts(u64::MAX, u64::MAX); | fd-tick,fd-tick-from | test |  |
| `src/fd_budget.rs:553` | assert!(tick.breached()); | fd-tick-breached | test |  |
| `src/fd_budget.rs:554` | tick.note_opened(); | fd-tick-note | test |  |
| `src/fd_budget.rs:555` | assert!(tick.breached()); | fd-tick-breached | test |  |
| `src/fd_budget.rs:564` | let mut tick = FdReserveTick::from_counts(soft - FD_RESERVE, soft); | fd-reserve-const,fd-tick,fd-tick-from | test |  |
| `src/fd_budget.rs:565` | assert!(!tick.breached()); | fd-tick-breached | test |  |
| `src/fd_budget.rs:566` | tick.note_opened(); | fd-tick-note | test |  |
| `src/fd_budget.rs:567` | tick.note_opened_n(2); | fd-tick-note-n | test |  |
| `src/fd_budget.rs:569` | assert!(tick.breached()); | fd-tick-breached | test |  |
| `src/fd_budget.rs:576` | let mut tick = FdReserveTick::from_counts(0, 1000); | fd-tick,fd-tick-from | test |  |
| `src/fd_budget.rs:577` | tick.note_opened_n(u64::MAX); | fd-tick-note-n | test |  |
| `src/fd_budget.rs:579` | assert!(tick.breached()); | fd-tick-breached | test |  |
| `src/fd_budget.rs:593` | const TEST: &str = "fd_budget::tests::handle_table_inserted_rows_debit_the_fd_reserve"; | fd-path | test |  |
| `src/fd_budget.rs:599` | current.rlim_max >= 512, | rlimit-max | test |  |
| `src/fd_budget.rs:603` | let mut tick = FdReserveTick::sample().expect("a readable snapshot under 512"); | fd-tick | test |  |
| `src/fd_budget.rs:607` | crate::discovery::handle_table::HandleTable::new(MAX_CONCURRENT_LIBRARY_HANDLES); | fd-max-handles | test |  |
| `src/fd_budget.rs:612` | if reserve_defers(Some(&tick)) { | fd-defers | test |  |
| `src/fd_budget.rs:624` | tick.note_opened(); | fd-tick-note | test |  |
| `src/fd_budget.rs:639` | tick.note_opened_n(table.stats().admits - admits_before); | fd-tick-note-n | test |  |
| `src/fd_budget.rs:645` | let open = open_fd_count_in(std::path::Path::new("/proc/self/fd")) | fd-count,fd-self-fd | test |  |
| `src/fd_budget.rs:648` | open as u64 + FD_RESERVE <= 512 + 4, | fd-reserve-const | test |  |
| `src/fd_budget.rs:649` | "held {open} fds against soft 512 with reserve {FD_RESERVE}: the estimate undercounted" | fd-reserve-const | test |  |
| `src/fd_budget.rs:660` | const TEST: &str = "fd_budget::tests::reviewed_fd_snapshot_pidfd_only_views_hold_reserve"; | fd-path | test |  |
| `src/fd_budget.rs:666` | current.rlim_max >= 512, | rlimit-max | test |  |
| `src/fd_budget.rs:670` | let mut tick = FdReserveTick::sample().expect("a readable snapshot under 512"); | fd-tick | test |  |
| `src/fd_budget.rs:675` | if reserve_defers(Some(&tick)) { | fd-defers | test |  |
| `src/fd_budget.rs:681` | tick.note_opened(); | fd-tick-note | test |  |
| `src/fd_budget.rs:687` | let open = open_fd_count_in(std::path::Path::new("/proc/self/fd")) | fd-count,fd-self-fd | test |  |
| `src/fd_budget.rs:690` | open as u64 + FD_RESERVE <= 512 + 4, | fd-reserve-const | test |  |
| `src/fd_budget.rs:691` | "held {open} fds against soft 512 with reserve {FD_RESERVE}" | fd-reserve-const | test |  |
| `src/fd_budget.rs:698` | assert_eq!(UNREADABLE_SUBJECT, "capture file-descriptor reserve"); | fd-unreadable-subject | test |  |
| `src/fd_budget.rs:700` | UNREADABLE_REASON, | fd-unreadable-reason | test |  |
| `src/fd_budget.rs:701` | "the capture's open file count could not be read (/proc/self/fd), so the \\ | fd-self-fd | test |  |
| `src/fd_budget.rs:706` | claim_unreadable_report(&slot), | fd-claim | test |  |
| `src/fd_budget.rs:716` | assert!(claim_unreadable_report(&slot)); | fd-claim | test |  |
| `src/fd_budget.rs:717` | assert!(!claim_unreadable_report(&slot)); | fd-claim | test |  |
| `src/fd_budget.rs:718` | assert!(!claim_unreadable_report(&slot)); | fd-claim | test |  |
| `src/fd_budget.rs:726` | assert_eq!(MAX_CONCURRENT_LIBRARY_HANDLES, 1000); | fd-max-handles | test |  |
| `src/fd_budget.rs:727` | assert!(!library_handle_budget_exhausted( | fd-handle-exhausted | test |  |
| `src/fd_budget.rs:729` | MAX_CONCURRENT_LIBRARY_HANDLES | fd-max-handles | test |  |
| `src/fd_budget.rs:731` | assert!(library_handle_budget_exhausted( | fd-handle-exhausted | test |  |
| `src/fd_budget.rs:733` | MAX_CONCURRENT_LIBRARY_HANDLES | fd-max-handles | test |  |
| `src/fd_budget.rs:735` | assert!(library_handle_budget_exhausted( | fd-handle-exhausted | test |  |
| `src/fd_budget.rs:737` | MAX_CONCURRENT_LIBRARY_HANDLES | fd-max-handles | test |  |
| `src/fd_budget.rs:745` | assert!(!library_handle_budget_exhausted(0, 2)); | fd-handle-exhausted | test |  |
| `src/fd_budget.rs:746` | assert!(!library_handle_budget_exhausted(1, 2)); | fd-handle-exhausted | test |  |
| `src/fd_budget.rs:747` | assert!(library_handle_budget_exhausted(2, 2)); | fd-handle-exhausted | test |  |
| `src/fd_budget.rs:748` | assert!(library_handle_budget_exhausted(3, 2)); | fd-handle-exhausted | test |  |
| `src/fd_budget.rs:759` | let tick = FdReserveTick::from_counts(350, soft); | fd-tick,fd-tick-from | test |  |
| `src/fd_budget.rs:760` | assert!(!reserve_defers(Some(&tick))); | fd-defers | test |  |
| `src/fd_budget.rs:762` | assert!(!reserve_defers_next_open(Some(&tick), 0)); | fd-defers-next | test |  |
| `src/fd_budget.rs:764` | assert!(!reserve_defers_next_open(Some(&tick), 33)); | fd-defers-next | test |  |
| `src/fd_budget.rs:772` | let tick = FdReserveTick::from_counts(350, soft); | fd-tick,fd-tick-from | test |  |
| `src/fd_budget.rs:774` | assert!(reserve_defers_next_open(Some(&tick), 34)); | fd-defers-next | test |  |
| `src/fd_budget.rs:777` | tick.note_opened(); | fd-tick-note | test |  |
| `src/fd_budget.rs:778` | assert!(reserve_defers_next_open(Some(&tick), 33)); | fd-defers-next | test |  |
| `src/fd_budget.rs:779` | assert!(!reserve_defers_next_open(Some(&tick), 32)); | fd-defers-next | test |  |
| `src/fd_budget.rs:787` | let absurd = FdReserveTick::from_counts(u64::MAX, u64::MAX); | fd-tick,fd-tick-from | test |  |
| `src/fd_budget.rs:788` | assert!(reserve_defers_next_open(Some(&absurd), 0)); | fd-defers-next | test |  |
| `src/fd_budget.rs:789` | let mut tick = FdReserveTick::from_counts(0, 1000); | fd-tick,fd-tick-from | test |  |
| `src/fd_budget.rs:790` | tick.note_opened_n(u64::MAX); | fd-tick-note-n | test |  |
| `src/fd_budget.rs:791` | assert!(reserve_defers_next_open(Some(&tick), 0)); | fd-defers-next | test |  |
| `src/fd_budget.rs:792` | assert!(!reserve_defers_next_open(None, 0)); | fd-defers-next | test |  |
| `src/fd_budget.rs:793` | assert!(!reserve_defers_next_open(None, u64::MAX)); | fd-defers-next | test |  |
| `src/fd_budget.rs:802` | assert!(!library_handle_budget_defers_next_new( | fd-handle-defers | test |  |
| `src/fd_budget.rs:805` | MAX_CONCURRENT_LIBRARY_HANDLES | fd-max-handles | test |  |
| `src/fd_budget.rs:808` | assert!(!library_handle_budget_defers_next_new( | fd-handle-defers | test |  |
| `src/fd_budget.rs:811` | MAX_CONCURRENT_LIBRARY_HANDLES | fd-max-handles | test |  |
| `src/fd_budget.rs:814` | assert!(!library_handle_budget_defers_next_new(0, 0, 2)); | fd-handle-defers | test |  |
| `src/fd_budget.rs:815` | assert!(!library_handle_budget_defers_next_new(1, 0, 2)); | fd-handle-defers | test |  |
| `src/fd_budget.rs:816` | assert!(!library_handle_budget_defers_next_new(0, 1, 2)); | fd-handle-defers | test |  |
| `src/fd_budget.rs:824` | assert!(library_handle_budget_defers_next_new( | fd-handle-defers | test |  |
| `src/fd_budget.rs:827` | MAX_CONCURRENT_LIBRARY_HANDLES | fd-max-handles | test |  |
| `src/fd_budget.rs:829` | assert!(library_handle_budget_defers_next_new( | fd-handle-defers | test |  |
| `src/fd_budget.rs:832` | MAX_CONCURRENT_LIBRARY_HANDLES | fd-max-handles | test |  |
| `src/fd_budget.rs:834` | assert!(library_handle_budget_defers_next_new(1, 1, 2)); | fd-handle-defers | test |  |
| `src/fd_budget.rs:835` | assert!(library_handle_budget_defers_next_new(0, 2, 2)); | fd-handle-defers | test |  |
| `src/fd_budget.rs:837` | assert!(library_handle_budget_defers_next_new(0, 0, 0)); | fd-handle-defers | test |  |
| `src/fd_budget.rs:846` | LIBRARY_HANDLE_BUDGET_REASON_TRUSTED, | fd-budget-reason | test |  |
| `src/fd_budget.rs:850` | LIBRARY_HANDLE_BUDGET_REASON_LEARNED, | fd-budget-reason | test |  |
| `src/fd_budget.rs:859` | assert!(library_handle_budget_defers_next_new( | fd-handle-defers | test |  |
| `src/fd_budget.rs:862` | MAX_CONCURRENT_LIBRARY_HANDLES | fd-max-handles | test |  |
| `src/fd_budget.rs:864` | assert!(library_handle_budget_defers_next_new( | fd-handle-defers | test |  |
| `src/fd_budget.rs:867` | MAX_CONCURRENT_LIBRARY_HANDLES | fd-max-handles | test |  |
| `src/fd_budget.rs:869` | assert!(library_handle_budget_defers_next_new( | fd-handle-defers | test |  |
| `src/inspect.rs:736` | let mut handles = HandleTable::new(crate::fd_budget::MAX_CONCURRENT_LIBRARY_HANDLES); | fd-max-handles,fd-path | prod | STAYS (reserve constant) |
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
| `src/inspect_system.rs:4506` | let policy = SegmentPolicy::from_headroom(12, 2, sweep.len()); | fd-from-headroom,fd-segment-policy | test |  |
| `src/inspect_system.rs:4507` | let owner = ReservationOwner::new(policy); | fd-new,fd-reservation | test |  |
| `src/inspect_system.rs:6248` | pub(crate) fn harden_spawn(command: &mut Command) { | close-harden-spawn | test |  |
| `src/inspect_system.rs:6280` | libc::SYS_close_range, | close-sys | test |  |
| `src/inspect_system.rs:6283` | libc::CLOSE_RANGE_CLOEXEC, | close-cloexec-flag | test |  |
| `src/inspect_system.rs:6305` | Self::harden_spawn(command); | close-harden-spawn | test |  |
| `src/inspect_system.rs:6587` | owner: ReservationOwner, | fd-reservation | test |  |
| `src/inspect_system.rs:6599` | lease: Option<FdLease>, | fd-lease | test |  |
| `src/inspect_system.rs:6718` | let mut policy = SegmentPolicy::from_headroom(headroom, 4, sweep.len()); | fd-from-headroom,fd-segment-policy | test |  |
| `src/inspect_system.rs:6727` | let owner = ReservationOwner::new(policy); | fd-new,fd-reservation | test |  |
| `src/inspect_system.rs:7579` | held.owner.examined_capacity(), | fd-capacity-call | test |  |
| `src/inspect_system/assemble.rs:1338` | .any(\|gap\| gap.subject == crate::process_access::CHECK_NAME) | label-check-name,label-path | prod | STAYS (gap vocabulary) |
| `src/inspect_system/assemble.rs:1700` | .any(\|gap\| gap.subject == crate::process_access::CHECK_NAME) | label-check-name,label-path | prod | STAYS (gap vocabulary) |
| `src/inspect_system/assemble.rs:1705` | crate::process_access::FIX | label-fix,label-path | prod | STAYS (gap vocabulary) |
| `src/inspect_system/collect.rs:566` | match SegmentPolicy::try_snapshot(0, 0) { | fd-segment-policy | prod | STAYS (inspect confirmation policy) |
| `src/inspect_system/collect.rs:567` | Ok(policy) => ExaminedCustody::new(ReservationOwner::for_examined(policy, cap), callers), | fd-for-examined,fd-reservation | prod | SHAPE (build `LeasePolicy` from the policy fields; census derivation + `IMMEDIATE_FDS` stay app-side per S6) |
| `src/inspect_system/collect.rs:570` | ReservationOwner::for_examined(SegmentPolicy::from_headroom(0, 0, 0), 0), | fd-for-examined,fd-from-headroom,fd-reservation,fd-segment-policy | prod | SHAPE (build `LeasePolicy` from the policy fields; census derivation + `IMMEDIATE_FDS` stay app-side per S6) |
| `src/inspect_system/collect.rs:614` | let access_block = crate::process_access::detect(&pids); | label-path | prod | SERVED (through the staying diagnosis) |
| `src/inspect_system/collect.rs:616` | crate::process_access::warn_once(block); | label-path | prod | SERVED (through the staying diagnosis) |
| `src/inspect_system/collect.rs:792` | subject: crate::process_access::CHECK_NAME.into(), | label-check-name,label-path | prod | STAYS (gap vocabulary) |
| `src/inspect_system/collect.rs:793` | reason: crate::process_access::gap_reason(block, Some(unreadable)), | label-path | prod | STAYS (gap vocabulary) |
| `src/inspect_system/collect.rs:1430` | let mut handles = HandleTable::new(crate::fd_budget::MAX_CONCURRENT_LIBRARY_HANDLES); | fd-max-handles,fd-path | prod | STAYS (reserve constant) |
| `src/inspect_system/identity.rs:25` | let mut handles = HandleTable::new(crate::fd_budget::MAX_CONCURRENT_LIBRARY_HANDLES); | fd-max-handles,fd-path | prod | STAYS (reserve constant) |
| `src/inspect_system/identity.rs:85` | let census = SegmentPolicy::try_snapshot(shard_threads(), collection.sweep.len()); | fd-segment-policy | prod | STAYS (inspect confirmation policy) |
| `src/inspect_system/identity.rs:89` | Err(crate::discovery::sweep_attribution::FD_CENSUS_REASON.into()) | fd-census-reason | prod | STAYS (inspect confirmation policy) |
| `src/inspect_system/identity.rs:94` | Err(crate::discovery::sweep_attribution::FD_CENSUS_REASON.into()) | fd-census-reason | prod | STAYS (inspect confirmation policy) |
| `src/inspect_system/identity.rs:100` | let policy = SegmentPolicy::snapshot(shard_threads(), collection.sweep.len()); | fd-segment-policy | prod | STAYS (inspect confirmation policy) |
| `src/inspect_system/identity.rs:101` | (policy, ReservationOwner::new(policy)) | fd-new,fd-reservation | prod | SHAPE (build `LeasePolicy` from the policy fields; census derivation + `IMMEDIATE_FDS` stay app-side per S6) |
| `src/inspect_system/identity.rs:103` | let attribute = \|pools: ProofPools<'_>\| { | fd-proof-pools | prod | STAYS (inspect confirmation policy) |
| `src/inspect_system/identity.rs:167` | census: Result<SegmentPolicy, String>, | fd-segment-policy | prod | STAYS (inspect confirmation policy) |
| `src/inspect_system/identity.rs:168` | ) -> Result<SegmentPolicy, String> { | fd-segment-policy | prod | STAYS (inspect confirmation policy) |
| `src/inspect_system/identity.rs:180` | crate::discovery::sweep_attribution::FD_CENSUS_REASON | fd-census-reason | prod | STAYS (inspect confirmation policy) |
| `src/inspect_system/identity.rs:182` | let policy = SegmentPolicy::fallback_proving(); | fd-fallback-proving,fd-segment-policy | prod | STAYS (inspect confirmation policy) |
| `src/inspect_system/identity.rs:183` | held.owner.reconcile(policy)?; | fd-reconcile-call | prod | STAYS (inspect confirmation policy) |
| `src/inspect_system/identity.rs:192` | policy: SegmentPolicy, | fd-segment-policy | prod | STAYS (inspect confirmation policy) |
| `src/inspect_system/identity.rs:194` | body: impl FnOnce(ProofPools<'_>) -> R, | fd-proof-pools | prod | STAYS (inspect confirmation policy) |
| `src/inspect_system/identity.rs:196` | ProofStatPool::scoped(threads, \|pool\| { | fd-proof-pool | prod | STAYS (inspect confirmation policy) |
| `src/inspect_system/identity.rs:197` | body(ProofPools { | fd-proof-pools | prod | STAYS (inspect confirmation policy) |
| `src/inspect_system/identity.rs:357` | SegmentPolicy::try_snapshot(0, 0).map(\|policy\| policy.headroom) | fd-segment-policy | prod | STAYS (inspect confirmation policy) |
| `src/inspect_system/identity.rs:890` | resources: &IoResources, | fd-io-resources | prod | STAYS (inspect confirmation policy) |
| `src/inspect_system/identity.rs:951` | let mut handles = HandleTable::new(crate::fd_budget::MAX_CONCURRENT_LIBRARY_HANDLES); | fd-max-handles,fd-path | prod | STAYS (reserve constant) |
| `src/inspect_system/identity.rs:1011` | let census = SegmentPolicy::try_snapshot(shard_threads(), collection.sweep.len()); | fd-segment-policy | prod | STAYS (inspect confirmation policy) |
| `src/inspect_system/identity.rs:1014` | Err(crate::discovery::sweep_attribution::FD_CENSUS_REASON.into()) | fd-census-reason | prod | STAYS (inspect confirmation policy) |
| `src/inspect_system/identity.rs:1019` | Err(crate::discovery::sweep_attribution::FD_CENSUS_REASON.into()) | fd-census-reason | prod | STAYS (inspect confirmation policy) |
| `src/inspect_system/identity.rs:1331` | segment_policy: SegmentPolicy, | fd-segment-policy | prod | STAYS (inspect confirmation policy) |
| `src/inspect_system/identity.rs:1332` | reservations: &ReservationOwner, | fd-reservation | prod | STAYS (inspect confirmation policy) |
| `src/inspect_system/identity.rs:1334` | pools: ProofPools<'_>, | fd-proof-pools | prod | STAYS (inspect confirmation policy) |
| `src/inspect_system/identity.rs:1529` | policy: SegmentPolicy, | fd-segment-policy | prod | STAYS (inspect confirmation policy) |
| `src/inspect_system/identity.rs:1530` | owner: &ReservationOwner, | fd-reservation | prod | STAYS (inspect confirmation policy) |
| `src/inspect_system/inventory_cgroup.rs:1150` | let mut handles = HandleTable::new(crate::fd_budget::MAX_CONCURRENT_LIBRARY_HANDLES); | fd-max-handles,fd-path | prod | STAYS (reserve constant) |
| `src/inventory/capture.rs:939` | fd_exhausted, | fd-exhausted-flag | prod | STAYS (capture policy flag) |
| `src/inventory/capture.rs:975` | buffer.fd_exhausted \|= fd_exhausted; | fd-exhausted-flag | prod | STAYS (capture policy flag) |
| `src/inventory/capture.rs:1019` | fd_exhausted: _fd_exhausted, | fd-exhausted-flag | prod | STAYS (capture policy flag) |
| `src/inventory/capture.rs:1094` | tick_fd_exhausted: bool, | fd-tick-exhausted-flag | prod | STAYS (capture policy flag) |
| `src/inventory/capture.rs:1174` | tick_fd_exhausted: false, | fd-tick-exhausted-flag | prod | STAYS (capture policy flag) |
| `src/inventory/capture.rs:1262` | self.tick_fd_exhausted = receipt.fd_exhausted; | fd-exhausted-flag,fd-tick-exhausted-flag | prod | STAYS (capture policy flag) |
| `src/inventory/capture.rs:1389` | &mut self.tick_fd_exhausted, | fd-tick-exhausted-flag | prod | STAYS (capture policy flag) |
| `src/inventory/capture.rs:1411` | &mut self.tick_fd_exhausted, | fd-tick-exhausted-flag | prod | STAYS (capture policy flag) |
| `src/inventory/capture.rs:1470` | if receipt.fd_exhausted { | fd-exhausted-flag | prod | STAYS (capture policy flag) |
| `src/inventory/capture_tests.rs:826` | receipt.fd_exhausted = true; | fd-exhausted-flag | test |  |
| `src/inventory/capture_tests.rs:3224` | fd_exhausted: true, | fd-exhausted-flag | test |  |
| `src/inventory/capture_tests.rs:3269` | assert!(buffer.fd_exhausted); | fd-exhausted-flag | test |  |
| `src/inventory/capture_tests.rs:3309` | receipt.fd_exhausted = true; | fd-exhausted-flag | test |  |
| `src/inventory/dashboard_run.rs:549` | trim_pass_heap(); | alloc-trim-pass | prod | STAYS (same) |
| `src/inventory/dashboard_run.rs:592` | trim_pass_heap(); | alloc-trim-pass | prod | STAYS (same) |
| `src/inventory/output_tests.rs:865` | let count = \|\| std::fs::read_dir("/proc/self/fd").unwrap().count(); | fd-self-fd | test |  |
| `src/inventory/pass.rs:29` | pub(crate) fn reclaim_pass_heap() { | alloc-reclaim | prod | STAYS (pass-boundary heap release is not the startup arena cap; single site, nothing to dedup) |
| `src/inventory/pass.rs:32` | trim_pass_heap(); | alloc-trim-pass | prod | STAYS (pass-boundary heap release is not the startup arena cap; single site, nothing to dedup) |
| `src/inventory/pass.rs:37` | pub(crate) fn trim_pass_heap() { | alloc-trim-pass | prod | STAYS (pass-boundary heap release is not the startup arena cap; single site, nothing to dedup) |
| `src/inventory/pass.rs:42` | libc::malloc_trim(0); | alloc-trim | prod | STAYS (pass-boundary heap release is not the startup arena cap; single site, nothing to dedup) |
| `src/inventory/setup.rs:1802` | !crate::caps::missing_for_live(crate::caps::read_effective().unwrap_or(0)) | cap-missing-live,cap-read-eff,caps-path | prod | SERVED for the read (profile stays) |
| `src/inventory/setup.rs:1807` | crate::userns::in_init_user_ns(), | userns-init,userns-path | prod | STAYS (profile; the reads/drop are SERVED per §5) |
| `src/inventory/setup.rs:1846` | let sets = crate::caps::read_sets_via_capget() | cap-read-capget,caps-path | prod | SERVED (path swap) |
| `src/inventory/setup.rs:1849` | let keep = crate::caps::post_setup_keep(multi, true, false, sets.effective); | cap-post-keep,caps-path | prod | STAYS (profile; the reads/drop are SERVED per §5) |
| `src/inventory/setup.rs:1850` | if crate::caps::post_setup_shed_needed(keep, sets) { | cap-post-needed,caps-path | prod | STAYS (profile; the reads/drop are SERVED per §5) |
| `src/inventory/setup.rs:1851` | crate::caps::drop_to_keep(keep) | cap-drop,caps-path | prod | SERVED (path swap) |
| `src/inventory/terminal.rs:558` | reclaim_pass_heap(); | alloc-reclaim | prod | STAYS (same) |
| `src/inventory/tests.rs:1347` | reason.contains(crate::userns::CAUSE_CODE), | userns-cause-code,userns-path | test | TEST (stays) |
| `src/inventory/tests.rs:1678` | body.contains("post_setup_keep"), | cap-post-keep | test | TEST (stays; the guard must learn the crate path at switch-over) |
| `src/inventory/tests.rs:1679` | "the native lane must shed via post_setup_keep after attach" | cap-post-keep | test | TEST (stays; the guard must learn the crate path at switch-over) |
| `src/inventory/tests.rs:1682` | body.contains("drop_to_keep"), | cap-drop | test |  |
| `src/inventory/tests.rs:1683` | "the shed must drop via drop_to_keep" | cap-drop | test |  |
| `src/inventory/tests.rs:1703` | body.contains("post_setup_shed_needed"), | cap-post-needed | test |  |
| `src/main.rs:23` | let _ = p11scope::allocator::apply_allocator_tuning(); | alloc-apply,alloc-path | prod | SERVED (path swap) |
| `src/main.rs:128` | && let Some(effective) = p11scope::caps::read_effective() | cap-read-eff,caps-path | prod | SERVED (path swap) |
| `src/main.rs:130` | p11scope::caps::set_invoking_effective(effective); | cap-set-invoking,caps-path | prod | STAYS (app startup wiring) |
| `src/main.rs:137` | p11scope::caps::drop_unneeded_for_command(command) | cap-drop-cmd,caps-path | prod | STAYS (app startup wiring) |
| `src/metrics/counter_reader.rs:5950` | crate::test_support::isolation::FdLimitGuard::current().rlim_cur as u64 | rlimit-cur | test |  |
| `src/metrics/counter_reader.rs:5955` | crate::test_support::isolation::FdLimitGuard::current().rlim_max as u64 | rlimit-max | test |  |
| `src/metrics/counter_reader.rs:6140` | #[ignore = "requires LP64 counter-bank-growth fixtures, authorized native Multi staging as root, and a high hard RLIMIT_NOFILE: soft-1024 start raises through the Engine path"] | rlimit-nofile | test |  |
| `src/output.rs:1696` | trace -o links its file through /proc/self/fd, so mount a procfs of this \\ | fd-self-fd | prod | STAYS (message text) |
| `src/process.rs:37` | const RESERVED_FDS: usize = 64; | fd-reserved-test | test | TEST (stays with its constructor) |
| `src/process.rs:94` | let limit = raise_nofile().unwrap_or(RESERVED_FDS); | fd-raise,fd-reserved-test | test | TEST (only `#[cfg(test)]` constructor; same path swap) |
| `src/process.rs:96` | limit.saturating_sub(RESERVED_FDS).min(MAX_TRACKED), | fd-reserved-test | test |  |
| `src/process.rs:120` | let _ = raise_nofile(); | fd-raise | prod | SERVED (path swap to `fd::raise_nofile`) |
| `src/process.rs:409` | crate::caps::note_lacking(&crate::caps::TARGET_READ_BITS); | cap-note-lacking,cap-target-bits,caps-path | prod | STAYS (app glue) |
| `src/process.rs:1145` | crate::caps::note_lacking(&crate::caps::TARGET_READ_BITS); | cap-note-lacking,cap-target-bits,caps-path | prod | STAYS (app glue) |
| `src/process.rs:2271` | pub(crate) fn raise_nofile() -> io::Result<usize> { | fd-raise | prod | PORTED (`fd::raise_nofile`, own entry point: the insane-case branch differs) |
| `src/process.rs:2273` | rlim_cur: 0, | rlimit-cur | prod |  |
| `src/process.rs:2274` | rlim_max: 0, | rlimit-max | prod |  |
| `src/process.rs:2277` | if unsafe { libc::getrlimit(libc::RLIMIT_NOFILE, &mut limit) } != 0 { | rlimit-get,rlimit-nofile | prod | PORTED (`fd::raise_nofile`, own entry point: the insane-case branch differs) |
| `src/process.rs:2281` | rlim_cur: limit.rlim_max, | rlimit-cur,rlimit-max | prod |  |
| `src/process.rs:2282` | rlim_max: limit.rlim_max, | rlimit-max | prod |  |
| `src/process.rs:2286` | if unsafe { libc::setrlimit(libc::RLIMIT_NOFILE, &raised) } == 0 { | rlimit-nofile,rlimit-set | prod | PORTED (`fd::raise_nofile`, own entry point: the insane-case branch differs) |
| `src/process.rs:2287` | Ok(limit.rlim_max.min(usize::MAX as libc::rlim_t) as usize) | rlimit-max | prod |  |
| `src/process.rs:2289` | Ok(limit.rlim_cur.min(usize::MAX as libc::rlim_t) as usize) | rlimit-cur | prod |  |
| `src/process.rs:3549` | rlim_cur: 0, | rlimit-cur | test |  |
| `src/process.rs:3550` | rlim_max: 0, | rlimit-max | test |  |
| `src/process.rs:3554` | unsafe { libc::getrlimit(libc::RLIMIT_NOFILE, &mut limit) }, | rlimit-get,rlimit-nofile | test | TEST (stays) |
| `src/process.rs:3557` | limit.rlim_cur | rlimit-cur | test |  |
| `src/process.rs:3560` | let budget = raise_nofile().expect("raise reports a budget"); | fd-raise | test |  |
| `src/process.rs:3566` | budget >= RESERVED_FDS, | fd-reserved-test | test |  |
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
| `src/process_access.rs:57` | pub(crate) fn parse_label(text: &str) -> Option<String> { | label-parse | prod | PORTED (`label::parse_label`) |
| `src/process_access.rs:68` | pub(crate) fn is_unconfined(label: &str) -> bool { | label-unconfined | prod | PORTED (`label::is_unconfined`) |
| `src/process_access.rs:74` | pub(crate) fn own_label() -> Option<String> { | label-own | prod | PORTED (`label::own_label`) |
| `src/process_access.rs:75` | let text = std::fs::read_to_string("/proc/self/attr/apparmor/current") | label-attr | prod | PORTED (`label::own_label`) |
| `src/process_access.rs:76` | .or_else(\|_\| std::fs::read_to_string("/proc/self/attr/current")) | label-attr | prod | PORTED (`label::own_label`) |
| `src/process_access.rs:78` | parse_label(&text) | label-parse | prod | PORTED (`label::own_label`) |
| `src/process_access.rs:83` | pub(crate) fn ptrace_held() -> bool { | label-fns-def | prod | STAYS (3-line glue; re-points to the crate read at switch-over) |
| `src/process_access.rs:84` | crate::caps::read_effective() | cap-read-eff,caps-path | prod | STAYS (3-line glue; re-points to the crate read at switch-over) |
| `src/process_access.rs:85` | .is_some_and(\|mask\| mask & (1u64 << crate::caps::CAP_SYS_PTRACE_BIT) != 0) | cap-bit,caps-path | prod | STAYS (3-line glue; re-points to the crate read at switch-over) |
| `src/process_access.rs:92` | pub(crate) fn sample<M, R>(candidates: &[u32], has_maps: &M, open_mem: &R) -> AccessSample | label-fns-def,label-sample-type | prod | STAYS (confinement diagnosis policy) |
| `src/process_access.rs:100` | let step = (candidates.len() / SAMPLE_CANDIDATES).max(1); | label-cand-n | prod | STAYS (confinement diagnosis policy) |
| `src/process_access.rs:101` | for &pid in candidates.iter().step_by(step).take(SAMPLE_CANDIDATES) { | label-cand-n | prod | STAYS (confinement diagnosis policy) |
| `src/process_access.rs:102` | if attempted >= SAMPLE_ATTEMPTS { | label-sample-n | prod | STAYS (confinement diagnosis policy) |
| `src/process_access.rs:116` | AccessSample { attempted, denied } | label-sample-type | prod | STAYS (confinement diagnosis policy) |
| `src/process_access.rs:122` | pub(crate) fn assess( | label-fns-def | prod | STAYS (confinement diagnosis policy) |
| `src/process_access.rs:124` | sample: &AccessSample, | label-sample-type | prod | STAYS (confinement diagnosis policy) |
| `src/process_access.rs:126` | ) -> Option<AccessBlock> { | label-block-type | prod | STAYS (confinement diagnosis policy) |
| `src/process_access.rs:128` | if is_unconfined(label) \|\| !ptrace_held { | label-unconfined | prod | STAYS (confinement diagnosis policy) |
| `src/process_access.rs:131` | if sample.attempted < MIN_ATTEMPTED { | label-min | prod | STAYS (confinement diagnosis policy) |
| `src/process_access.rs:138` | Some(AccessBlock { | label-block-type | prod | STAYS (confinement diagnosis policy) |
| `src/process_access.rs:149` | fn live_has_maps(pid: u32) -> bool { | label-fns-def | prod | STAYS (sampling helper) |
| `src/process_access.rs:162` | fn live_open_mem(pid: u32) -> std::io::Result<()> { | label-fns-def | prod | STAYS (sampling helper) |
| `src/process_access.rs:168` | pub(crate) fn detect(candidates: &[u32]) -> Option<AccessBlock> { | label-block-type,label-fns-def | prod | STAYS (confinement diagnosis policy) |
| `src/process_access.rs:169` | let label = own_label(); | label-own | prod | STAYS (confinement diagnosis policy) |
| `src/process_access.rs:171` | Some(label) if !is_unconfined(label) => {} | label-unconfined | prod | STAYS (confinement diagnosis policy) |
| `src/process_access.rs:185` | pub(crate) fn warn_once(block: &AccessBlock) -> bool { | label-block-type,label-fns-def | prod | STAYS (process flag + message text) |
| `src/process_access.rs:195` | pub(crate) fn stderr_line(block: &AccessBlock) -> String { | label-block-type,label-fns-def | prod | STAYS (message text) |
| `src/process_access.rs:197` | "p11scope: AppArmor label `{}` blocks reading other processes although CAP_SYS_PTRACE is held ({} of {} sampled processes unreadable); discovery will see almost nothing - {FIX}", | label-fix | prod | STAYS (message text) |
| `src/process_access.rs:204` | pub(crate) fn gap_reason(block: &AccessBlock, unreadable_selected: Option<usize>) -> String { | label-block-type,label-fns-def | prod | STAYS (message text) |
| `src/process_access.rs:214` | reason.push_str(&format!("); discovery sees almost nothing - {FIX}")); | label-fix | prod | STAYS (message text) |
| `src/process_access.rs:220` | pub(crate) fn check_row( | label-fns-def | prod | STAYS (doctor vocabulary) |
| `src/process_access.rs:222` | sample: &AccessSample, | label-sample-type | prod | STAYS (doctor vocabulary) |
| `src/process_access.rs:236` | "AppArmor label `{}` blocks reading other processes although CAP_SYS_PTRACE is held ({} of {} sampled processes unreadable) - {FIX}", | label-fix | prod | STAYS (doctor vocabulary) |
| `src/process_access.rs:239` | None if is_unconfined(label) => Status::Ok(format!( | label-unconfined | prod | STAYS (doctor vocabulary) |
| `src/process_access.rs:252` | name: CHECK_NAME.to_string(), | label-check-name | prod | STAYS (doctor vocabulary) |
| `src/process_access.rs:258` | pub(crate) fn probe_check() -> crate::doctor::Check { | label-fns-def | prod | STAYS (doctor vocabulary) |
| `src/process_access.rs:259` | let empty = AccessSample { | label-sample-type | prod | STAYS (doctor vocabulary) |
| `src/process_access.rs:263` | let Some(label) = own_label() else { | label-own | prod | STAYS (doctor vocabulary) |
| `src/process_access.rs:290` | parse_label("docker-default (enforce)\\n"), | label-parse | test |  |
| `src/process_access.rs:294` | parse_label("p11scope-observer (enforce)"), | label-parse | test |  |
| `src/process_access.rs:297` | assert_eq!(parse_label("unconfined\\n"), Some("unconfined".to_string())); | label-parse | test |  |
| `src/process_access.rs:302` | assert_eq!(parse_label(""), None); | label-parse | test |  |
| `src/process_access.rs:303` | assert_eq!(parse_label("   \\n"), None); | label-parse | test |  |
| `src/process_access.rs:306` | parse_label("unconfined_u:unconfined_r:unconfined_t:s0"), | label-parse | test |  |
| `src/process_access.rs:313` | assert!(is_unconfined("unconfined")); | label-unconfined | test |  |
| `src/process_access.rs:314` | assert!(!is_unconfined("docker-default")); | label-unconfined | test |  |
| `src/process_access.rs:315` | assert!(!is_unconfined("unconfined-docker")); | label-unconfined | test |  |
| `src/process_access.rs:320` | let sample = AccessSample { | label-sample-type | test |  |
| `src/process_access.rs:331` | let blocked = AccessSample { | label-sample-type | test |  |
| `src/process_access.rs:354` | let sample = AccessSample { attempted, denied }; | label-sample-type | test |  |
| `src/process_access.rs:378` | AccessSample { | label-sample-type | test |  |
| `src/process_access.rs:394` | AccessSample { | label-sample-type | test |  |
| `src/process_access.rs:410` | assert_eq!(sample.attempted, SAMPLE_ATTEMPTS); | label-sample-n | test |  |
| `src/process_access.rs:424` | assert_eq!(sample.attempted, SAMPLE_ATTEMPTS); | label-sample-n | test |  |
| `src/process_access.rs:425` | assert_eq!(*probed.lock().unwrap(), SAMPLE_ATTEMPTS); | label-sample-n | test |  |
| `src/process_access.rs:430` | let sample = AccessSample { | label-sample-type | test |  |
| `src/process_access.rs:435` | assert_eq!(check.name, CHECK_NAME); | label-check-name | test |  |
| `src/process_access.rs:451` | let readable = AccessSample { | label-sample-type | test |  |
| `src/process_access.rs:459` | let blocked = AccessSample { | label-sample-type | test |  |
| `src/process_access.rs:469` | &AccessSample { | label-sample-type | test |  |
| `src/process_access.rs:480` | let block = AccessBlock { | label-block-type | test |  |
| `src/process_access.rs:524` | unconfined_first(FIX, "FIX"); | label-fix | test |  |
| `src/process_access.rs:525` | let sample = AccessSample { | label-sample-type | test |  |
| `src/process_access.rs:534` | let block = AccessBlock { | label-block-type | test |  |
| `src/run/capture_profile.rs:606` | crate::inventory::reclaim_pass_heap, | alloc-reclaim | prod | STAYS (same) |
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
| `src/run/launch_run.rs:128` | let nofile = crate::fd_budget::raise_nofile_soft_to_hard(); | fd-path,fd-raise-hard | prod | SERVED (path swap) |
| `src/run/launch_run.rs:130` | emit_capture_diagnostic(&crate::fd_budget::nofile_startup_line(&nofile)); | fd-path,fd-startup-line | prod | STAYS (message text) |
| `src/run/tests.rs:2865` | .any(\|line\| line == "CapEff:\\t0000000000000000"), | cap-eff-line | test |  |
| `src/run/tests.rs:3058` | let code = match close_inherited_descriptors(keep, use_close_range) { | close-inherited | test |  |
| `src/run/tests.rs:3122` | "placing a descriptor at or above {at}: {} (the soft RLIMIT_NOFILE must exceed it)", | rlimit-nofile | test |  |
| `src/run/tests.rs:3155` | rlim_cur: 0, | rlimit-cur | test |  |
| `src/run/tests.rs:3156` | rlim_max: 0, | rlimit-max | test |  |
| `src/run/tests.rs:3161` | libc::SYS_prlimit64, | rlimit-prlimit | test |  |
| `src/run/tests.rs:3163` | libc::RLIMIT_NOFILE, | rlimit-nofile | test |  |
| `src/run/tests.rs:3171` | "reading RLIMIT_NOFILE: {}", | rlimit-nofile | test |  |
| `src/run/tests.rs:3175` | current.rlim_cur > highest, | rlimit-cur | test |  |
| `src/run/tests.rs:3177` | current.rlim_cur | rlimit-cur | test |  |
| `src/run/tests.rs:3179` | let hard_target = hard.unwrap_or(current.rlim_max); | rlimit-max | test |  |
| `src/run/tests.rs:3192` | rlim_cur: soft, | rlimit-cur | test |  |
| `src/run/tests.rs:3193` | rlim_max: hard_target, | rlimit-max | test |  |
| `src/run/tests.rs:3196` | libc::SYS_prlimit64, | rlimit-prlimit | test |  |
| `src/run/tests.rs:3198` | libc::RLIMIT_NOFILE, | rlimit-nofile | test |  |
| `src/run/tests.rs:3206` | let code = match close_inherited_descriptors(keep, false) { | close-inherited | test |  |
| `src/run/tests.rs:3233` | "closer failed above the lowered limit: status {status:#x} (120 pins the child's own setrlimit)" | rlimit-set | test |  |
| `src/run/tests.rs:3285` | rlim_cur: 0, | rlimit-cur | test |  |
| `src/run/tests.rs:3286` | rlim_max: 0, | rlimit-max | test |  |
| `src/run/tests.rs:3291` | libc::SYS_prlimit64, | rlimit-prlimit | test |  |
| `src/run/tests.rs:3293` | libc::RLIMIT_NOFILE, | rlimit-nofile | test |  |
| `src/run/tests.rs:3301` | "reading RLIMIT_NOFILE: {}", | rlimit-nofile | test |  |
| `src/run/tests.rs:3306` | let hard = current.rlim_max.min(4096); | rlimit-max | test |  |
| `src/run/tests.rs:3318` | rlim_cur: 512, | rlimit-cur | test |  |
| `src/run/tests.rs:3319` | rlim_max: hard, | rlimit-max | test |  |
| `src/run/tests.rs:3322` | libc::SYS_prlimit64, | rlimit-prlimit | test |  |
| `src/run/tests.rs:3324` | libc::RLIMIT_NOFILE, | rlimit-nofile | test |  |
| `src/run/tests.rs:3333` | let code = match close_sweep_range(target as u32, target as u32) { | close-sweep | test |  |
| `src/run/tests.rs:3354` | "sweep failed: status {status:#x} (120 pins the child's own setrlimit)" | rlimit-set | test |  |
| `src/run/tests.rs:3403` | rlim_cur: u64::from(edge), | rlimit-cur | test |  |
| `src/run/tests.rs:3404` | rlim_max: u64::from(edge), | rlimit-max | test |  |
| `src/run/tests.rs:3407` | libc::SYS_prlimit64, | rlimit-prlimit | test |  |
| `src/run/tests.rs:3409` | libc::RLIMIT_NOFILE, | rlimit-nofile | test |  |
| `src/run/tests.rs:3418` | const SELF_FD: &[u8; 14] = b"/proc/self/fd\\0"; | fd-self-fd | test |  |
| `src/run/tests.rs:3423` | let dense = i32::from(probe < 0 && last_errno() == libc::EMFILE); | fd-emfile | test |  |
| `src/run/tests.rs:3435` | code = match close_inherited_descriptors(keep, false) { | close-inherited | test |  |
| `src/run/tests.rs:3461` | "closer failed in a dense table: status {status:#x} (120 pins the child's own setrlimit)" | rlimit-set | test |  |
| `src/run/tests.rs:3554` | k: libc::SYS_close_range as u32, | close-sys | test |  |
| `src/run/tests.rs:3600` | report[1] = match close_inherited_descriptors(keep, true) { | close-inherited | test |  |
| `src/run/tests.rs:13870` | code.matches("crate::inventory::reclaim_pass_heap").count(), | alloc-reclaim | test |  |
| `src/run/tests.rs:17875` | if let Err(errno) = unsafe { close_inherited_descriptors([writer.as_raw_fd()], true) } { | close-inherited | test |  |
| `src/scope/inventory_cgroup.rs:255` | return Err(incomplete(CgroupIncomplete::FdLimit)); | fd-limit-type | prod | OUT (cgroup lane owns the variant; shared fd-limit vocabulary) |
| `src/scope/inventory_cgroup.rs:304` | FdLimit, | fd-limit-type | prod | OUT (cgroup lane owns the variant; shared fd-limit vocabulary) |
| `src/scope/inventory_cgroup.rs:979` | Some(CgroupIncomplete::FdLimit) | fd-limit-type | prod | OUT (cgroup lane owns the variant; shared fd-limit vocabulary) |
| `src/scope/inventory_cgroup.rs:1152` | \| CgroupIncomplete::FdLimit, | fd-limit-type | prod | OUT (cgroup lane owns the variant; shared fd-limit vocabulary) |
| `src/scope/inventory_cgroup.rs:1355` | let entry = fs::read_dir("/proc/self/fd") | fd-self-fd | test | TEST (stays) |
| `src/scope/inventory_cgroup.rs:1559` | let owned = fs::read_dir("/proc/self/fd") | fd-self-fd | test | TEST (stays) |
| `src/scope/inventory_cgroup.rs:1740` | let has_membership_stream = fs::read_dir("/proc/self/fd") | fd-self-fd | test | TEST (stays) |
| `src/scope/inventory_cgroup.rs:1770` | fs::read_dir("/proc/self/fd") | fd-self-fd | test |  |
| `src/scope/inventory_cgroup.rs:1815` | MembershipOutcome::Unknown(CgroupIncomplete::FdLimit) | fd-limit-type | test |  |
| `src/scope/inventory_cgroup.rs:1832` | let owned = fs::read_dir("/proc/self/fd") | fd-self-fd | test |  |
| `src/scope/inventory_cgroup.rs:1881` | MembershipOutcome::Unknown(CgroupIncomplete::FdLimit) | fd-limit-type | test |  |
| `src/scope/inventory_cgroup.rs:2067` | CgroupIncomplete::FdLimit, | fd-limit-type | test |  |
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
| `src/uretprobe_hazard.rs:142` | user_namespace: std::fs::read_link("/proc/thread-self/ns/user") | userns-link | prod | STAYS (rekey context policy; CapEff parse via procfs at switch-over) |
| `src/uretprobe_hazard.rs:144` | .and_then(\|path\| crate::userns::parse_user_ns_link(&path.to_string_lossy())), | userns-path | prod | OUT (procfs serves the parse at switch-over) |
| `src/uretprobe_hazard.rs:374` | &crate::caps::current_binary() | cap-current-bin,caps-path | prod | STAYS (refusal text) |
| `src/uretprobe_hazard.rs:619` | std::fs::read_link("/proc/self/ns/user") | userns-link | prod | STAYS (assessment policy; CapEff parse via procfs at switch-over) |
| `src/uretprobe_hazard.rs:634` | sys_admin: cap_eff.map(\|mask\| mask & (1u64 << CAP_SYS_ADMIN_BIT) != 0), | cap-bit | prod | STAYS (assessment policy; CapEff parse via procfs at switch-over) |
| `src/uretprobe_hazard.rs:635` | init_user_ns: crate::userns::classify(user_ns).as_bool(), | userns-path | prod | SHAPE (composes `classify_outcome` + procfs parse at switch-over) |
| `src/uretprobe_hazard.rs:652` | .find_map(\|line\| line.strip_prefix("CapEff:"))?; | cap-eff-line | prod | OUT (procfs owns `CapEff` parsing; both duplicates delete at switch-over) |
| `src/uretprobe_hazard.rs:718` | let missing_load = crate::caps::missing_in(mask, &crate::caps::LOAD_BITS); | cap-load-bits,cap-missing-in,caps-path | prod | STAYS (refusal text) |
| `src/uretprobe_hazard.rs:723` | crate::caps::lacking_line(&missing_load, binary) | cap-lacking-line,caps-path | prod | STAYS (refusal text) |
| `src/uretprobe_hazard.rs:1812` | sys_admin: cap_eff.map(\|mask\| mask & (1u64 << CAP_SYS_ADMIN_BIT) != 0), | cap-bit | test |  |
| `src/uretprobe_hazard.rs:1866` | crate::userns::parse_user_ns_link("user:[4026531837]"), | userns-path,userns-shape | test |  |
| `src/uretprobe_hazard.rs:1867` | Some(crate::userns::INIT_USER_NS_INODE) | userns-inode,userns-path | test |  |
| `src/uretprobe_hazard.rs:1870` | crate::userns::parse_user_ns_link("user:[4026532001]"), | userns-path,userns-shape | test |  |
| `src/uretprobe_hazard.rs:1873` | assert_eq!(crate::userns::parse_user_ns_link("pid:[4026531837]"), None); | userns-path | test |  |
| `src/uretprobe_hazard.rs:1874` | assert_eq!(crate::userns::parse_user_ns_link(""), None); | userns-path | test |  |
| `src/uretprobe_hazard.rs:1975` | let recipe = caps::setcap_command(binary); | cap-setcap,caps-path | test |  |
| `src/uretprobe_hazard.rs:1976` | let full = caps::minimal_live_mask(); | cap-minimal-mask,caps-path | test |  |
| `src/uretprobe_hazard.rs:1979` | caps::CAP_BPF_BIT, | cap-bit,caps-path | test |  |
| `src/uretprobe_hazard.rs:1983` | caps::CAP_PERFMON_BIT, | cap-bit,caps-path | test |  |
| `src/uretprobe_hazard.rs:2011` | facts(false, Some(1u64 << CAP_SYS_ADMIN_BIT), Some(2)), | cap-bit | test |  |
| `src/uretprobe_hazard.rs:2077` | let status = "Name:\\tx\\nCapEff:\\t0000000000200000\\n"; | cap-eff-line | test |  |
| `src/uretprobe_hazard.rs:2079` | assert_eq!(parse_cap_eff("CapEff:\\tzz\\n"), None); | cap-eff-line | test |  |
| `src/uretprobe_hazard.rs:2084` | Ok("user:[4026531837]".into()), | userns-shape | test |  |
| `src/uretprobe_hazard.rs:2100` | Ok("user:[4026532001]".into()), | userns-shape | test |  |
| `src/uretprobe_hazard.rs:2515` | let sets = crate::caps::read_sets_via_capget().expect("capget succeeds"); | cap-read-capget,caps-path | test | TEST (stays; the guard must learn the crate path at switch-over) |
| `src/uretprobe_hazard.rs:2516` | let keep = crate::caps::post_setup_keep(true, true, false, sets.effective); | cap-post-keep,caps-path | test |  |
| `src/uretprobe_hazard.rs:2517` | let needed = crate::caps::post_setup_shed_needed(keep, sets); | cap-post-needed,caps-path | test |  |
| `src/uretprobe_hazard.rs:2537` | let post_sets = crate::caps::read_sets_via_capget().expect("capget succeeds"); | cap-read-capget,caps-path | test | TEST (stays; the guard must learn the crate path at switch-over) |
| `src/uretprobe_hazard.rs:2598` | let sets = crate::caps::read_sets_via_capget().expect("capget succeeds"); | cap-read-capget,caps-path | test | TEST (stays; the guard must learn the crate path at switch-over) |
| `src/uretprobe_hazard.rs:2599` | let keep = crate::caps::post_setup_keep(true, true, false, sets.effective); | cap-post-keep,caps-path | test |  |
| `src/uretprobe_hazard.rs:2600` | let needed = crate::caps::post_setup_shed_needed(keep, sets); | cap-post-needed,caps-path | test |  |
| `src/uretprobe_hazard.rs:2623` | let post_sets = crate::caps::read_sets_via_capget().expect("capget succeeds"); | cap-read-capget,caps-path | test | TEST (stays; the guard must learn the crate path at switch-over) |
| `src/userns.rs:25` | pub const INIT_USER_NS_INODE: u64 = 0xEFFF_FFFD; | userns-inode | prod | PORTED (`userns::INIT_USER_NS_INODE`) |
| `src/userns.rs:29` | pub const CAUSE_CODE: &str = "user-namespace-without-host-capabilities"; | userns-cause-code | prod | STAYS (message text; moves app-side with the cause vocabulary when `src/userns.rs` is replaced whole) |
| `src/userns.rs:37` | pub const CAUSE_LINE: &str = "capture is unavailable here because BPF and uprobes need \\ | userns-cause-line | prod | STAYS (message text; moves app-side with the cause vocabulary when `src/userns.rs` is replaced whole) |
| `src/userns.rs:43` | pub const NEXT_STEP: &str = | userns-next | prod | STAYS (message text; moves app-side with the cause vocabulary when `src/userns.rs` is replaced whole) |
| `src/userns.rs:49` | pub enum ObserverUserNs { | userns-enum | prod | PORTED (`userns::ObserverUserNs`; `label`/`is_nested_proven` have no production callers today and stay as the type's contract) |
| `src/userns.rs:59` | impl ObserverUserNs { | userns-enum | prod | PORTED (`userns::ObserverUserNs`; `label`/`is_nested_proven` have no production callers today and stay as the type's contract) |
| `src/userns.rs:61` | pub fn label(&self) -> &'static str { | userns-label-def | prod | PORTED (`userns::ObserverUserNs`; `label`/`is_nested_proven` have no production callers today and stay as the type's contract) |
| `src/userns.rs:71` | pub fn as_bool(&self) -> Option<bool> { | userns-asbool-def | prod | PORTED (`userns::ObserverUserNs`; `label`/`is_nested_proven` have no production callers today and stay as the type's contract) |
| `src/userns.rs:81` | pub fn is_nested_proven(&self) -> bool { | userns-nested-def | prod | PORTED (`userns::ObserverUserNs`; `label`/`is_nested_proven` have no production callers today and stay as the type's contract) |
| `src/userns.rs:91` | pub fn classify(link: std::io::Result<String>) -> ObserverUserNs { | userns-classify-def,userns-enum | prod | SHAPE (composer until wave 3; parse re-points to procfs, decision calls the crate) |
| `src/userns.rs:94` | Err(error) => return ObserverUserNs::Unknown(format!("/proc/self/ns/user: {error}")), | userns-enum,userns-link | prod | PORTED (`userns::classify_outcome`; escaper stays app-side, passed in) |
| `src/userns.rs:97` | Some(INIT_USER_NS_INODE) => ObserverUserNs::Initial, | userns-enum,userns-inode | prod | PORTED (`userns::classify_outcome`; escaper stays app-side, passed in) |
| `src/userns.rs:98` | Some(_) => ObserverUserNs::Nested, | userns-enum | prod | PORTED (`userns::classify_outcome`; escaper stays app-side, passed in) |
| `src/userns.rs:99` | None => ObserverUserNs::Unknown(format!( | userns-enum | prod | PORTED (`userns::classify_outcome`; escaper stays app-side, passed in) |
| `src/userns.rs:100` | "/proc/self/ns/user: unexpected link {:?}", | userns-link | prod | PORTED (`userns::classify_outcome`; escaper stays app-side, passed in) |
| `src/userns.rs:108` | let digits = link.strip_prefix("user:[")?.strip_suffix(']')?; | userns-shape | prod | OUT (procfs owns ns-link parsing; hostenv keeps no copy) |
| `src/userns.rs:117` | fn read_own_userns_link() -> std::io::Result<String> { | userns-read-own | prod | PORTED (`userns::read_own_userns_link`) |
| `src/userns.rs:118` | std::fs::read_link("/proc/self/ns/user").map(\|link\| link.to_string_lossy().into_owned()) | userns-link | prod | PORTED (`userns::read_own_userns_link`) |
| `src/userns.rs:123` | pub fn observer() -> &'static ObserverUserNs { | userns-enum,userns-observer-def | prod | SHAPE (singleton + cache move at wave 3 step 0 with the procfs edge; app-side only until then) |
| `src/userns.rs:124` | static OBSERVER: OnceLock<ObserverUserNs> = OnceLock::new(); | userns-enum | prod | SHAPE (singleton + cache move at wave 3 step 0 with the procfs edge; app-side only until then) |
| `src/userns.rs:125` | OBSERVER.get_or_init(\|\| classify(read_own_userns_link())) | userns-read-own | prod | SHAPE (singleton + cache move at wave 3 step 0 with the procfs edge; app-side only until then) |
| `src/userns.rs:130` | pub fn in_init_user_ns() -> Option<bool> { | userns-init | prod | SHAPE (moves with the singleton at wave 3 step 0) |
| `src/userns.rs:141` | classify(Ok("user:[4026531837]".to_string())), | userns-shape | test |  |
| `src/userns.rs:142` | ObserverUserNs::Initial | userns-enum | test |  |
| `src/userns.rs:145` | classify(Ok("user:[4026532001]".to_string())), | userns-shape | test |  |
| `src/userns.rs:146` | ObserverUserNs::Nested | userns-enum | test |  |
| `src/userns.rs:150` | ObserverUserNs::Unknown(_) | userns-enum | test |  |
| `src/userns.rs:154` | ObserverUserNs::Unknown(_) | userns-enum | test |  |
| `src/userns.rs:157` | parse_user_ns_link("user:[4026531837]"), | userns-shape | test |  |
| `src/userns.rs:158` | Some(INIT_USER_NS_INODE) | userns-inode | test |  |
| `src/userns.rs:164` | assert_eq!(CAUSE_LINE.lines().count(), 1); | userns-cause-line | test |  |
| `src/userns.rs:165` | assert!(CAUSE_LINE.contains(CAUSE_CODE), "{CAUSE_LINE}"); | userns-cause-code,userns-cause-line | test |  |
| `src/userns.rs:167` | CAUSE_LINE.starts_with("capture is unavailable here because BPF and uprobes need"), | userns-cause-line | test |  |
| `src/userns.rs:168` | "{CAUSE_LINE}" | userns-cause-line | test |  |
| `src/userns.rs:170` | assert!(CAUSE_LINE.contains("deploy/README.md"), "{CAUSE_LINE}"); | userns-cause-line | test |  |
| `src/userns.rs:171` | assert!(CAUSE_LINE.len() < 1024, "{CAUSE_LINE}"); | userns-cause-line | test |  |
| `src/userns.rs:172` | assert!(NEXT_STEP.len() < 256, "{NEXT_STEP}"); | userns-next | test |  |
<!-- generated:end -->
