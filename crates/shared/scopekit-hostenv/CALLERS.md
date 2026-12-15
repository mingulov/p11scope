<!-- SPDX-License-Identifier: GPL-3.0-or-later -->
<!-- SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com> -->
# Caller inventory for `scopekit-hostenv`

Base: `0c3f38f79` (reds tip after the canary trace-spelling fix; markers re-recorded at HEAD). Line numbers are at that revision.

## Method

Machine-checked, strict both ways. `scripts/check-callers.py` (run by
`tests/callers_closure.rs`) greps `src/` + `crates/` (minus
`crates/shared/`, whose beside-built crates reuse the same symbol
names) for the hostenv battery: fd-limit and lease symbols (`FdLease`,
`ReservationOwner`, `IoResources`, `ReservedPin`, lease method calls,
refusal strings), every rlimit/capset/capget/prlimit/close-range/mallopt
call token, the `EMFILE`/`ENFILE` vocabulary, and the domain literals (bare
`/proc/self/fd`, `CapEff:`/`CapPrm:`/`CapInh:`/`CapAmb:`, `/ns/user`,
`user:[`, `/proc/self/attr/`). Comments, `use` lines and test spans
are excluded up front. The check then asserts: (1) every production
hit is cited by a non-TEST row; (2) every PORTED/SERVED/SHAPE marker
grounds in a machine hit; (3) every `rlim_cur`/`rlim_max` adjunct line
shares its function with a marker; (4) STAYS/NOT markers anchor to a
hit-bearing function; (5) every file with test hits matches a TEST
blanket row (inline spans in prod-path files exempt, reported).
`tests/` is out of scope by brief (only guards and fixtures touch
hostenv vocabulary there: `tests/architecture_guards.rs` pins the
`setrlimit` sites, `tests/capture_stderr_delivery.rs` and
`tests/t7_adaptive_capacity.rs` use rlimit/EMFILE fixtures).

Dispositions: **PORTED** (lives in this crate now); **SERVED** (stays
in place, calls the crate at switch-over); **SHAPE** (served through
a different shape — named); **STAYS** (app policy, profile, verdict
or message text, with reason); **OUT → lane** (another lane owns it;
anchor-exempt, existence-checked); **TEST** (test-only); **NOT**
(reviewed, not this job).

Rules applied throughout: pure consumers of an inventoried helper are
cited on the helper's row (markers, not re-listed rows); doc comments
get no markers; generic directory verbs (`read_dir`, `getdents`,
`openat`, `File::open`, `metadata`, `read_link`) are shared with other
lanes' readers and stay out of the battery — hostenv's census sites
co-occur with the bare-fd-path literal, `libc::dirfd`, or fn-name
hits; `crates/ebpf` and `crates/ebpf-common` have no hostenv use.
Message strings are cited only where they carry a battery token (errno
or capability vocabulary); message-only cap-name mentions without
mechanism (`attach.rs:7580`, `uretprobe_hazard.rs:691`) get no row.

Ownership handoff (plan §2.8 rule 2): `/proc` text parsers have one
owner, `scopekit-procfs`. Hostenv keeps no copy of the `CapEff` or
`user:[N]` grammars; its one inline `CapEff` read (inside
`caps::read_effective`) is marked `TODO(wave3-step0)` and the needed
`hostenv -> procfs` edge is recorded in the fix-1 report. Parse sites
below are OUT rows.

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

## 1. `RLIMIT_NOFILE` raise

| Site | Reads/parses | Disposition |
|------|--------------|-------------|
| `src/fd_budget.rs:89` `nofile_soft_target` | hard literally, `max` guards insane `soft > hard` | PORTED (`fd::nofile_soft_target`) |
| `src/fd_budget.rs:96` `src/fd_budget.rs:108` `src/fd_budget.rs:112` `src/fd_budget.rs:123` `src/fd_budget.rs:132` `src/fd_budget.rs:139` `RaiseNofileOutcome` | outcome struct + every construction | PORTED (`fd::RaiseNofileOutcome`, S1) |
| `src/fd_budget.rs:105` `src/fd_budget.rs:121` `raise_nofile_soft_with` | injected get/set raise + target computation | PORTED (`fd::raise_nofile_soft_with`, S1) |
| `src/fd_budget.rs:154` `src/fd_budget.rs:160` `src/fd_budget.rs:162` `src/fd_budget.rs:166` `src/fd_budget.rs:176` `raise_nofile_soft_to_hard` | the startup raise: getrlimit, injected compose, setrlimit | PORTED (`fd::raise_nofile_soft_to_hard`) |
| `src/process.rs:2271` `src/process.rs:2277` `src/process.rs:2286` `raise_nofile` | best-effort raise, `usize` budget, no max guard, ia32 clamp | PORTED (`fd::raise_nofile`, own entry point: the insane-case branch differs) |
| `src/fd_budget.rs:186` `nofile_startup_line` | the `-v` line over the outcome | STAYS (message text; takes the crate outcome at switch-over) |
| `src/run/launch_run.rs:128` startup raise | `raise_nofile_soft_to_hard()` before the scan | SERVED (path swap) |
| `src/run/launch_run.rs:130` `nofile_startup_line` | the `-v` line over the outcome | STAYS (message text) |
| `src/process.rs:120` `Tracker::for_producer` | `let _ = raise_nofile()` before links burn fds | SERVED (path swap to `fd::raise_nofile`) |
| `src/attach/session.rs:1159` `Session::start` | `let _ = raise_nofile()` before the first link | SERVED (same) |
| `src/attach/selected_detailed.rs:1089` | `let _ = raise_nofile()` in selected prep | SERVED (same) |
| `src/attach/inventory/capture.rs:3478` | `raise_nofile()` feeds `fd_preflight` | SERVED (same) |
| `src/process.rs:94` `Tracker::new` | `raise_nofile().unwrap_or(RESERVED_FDS)` | TEST (only `#[cfg(test)]` constructor; same path swap) |
| `src/process.rs:37` `RESERVED_FDS = 64` | test-only pidfd reserve | TEST (stays with its constructor) |
| `src/metrics/counter_reader.rs:3354` `growth_fd_soft_floor` | test-cell soft floor arithmetic | TEST (stays) |
| `src/metrics/counter_reader.rs:3361` `ensure_fd_budget_with` | test-cell injected raise-if-short | TEST (stays) |
| `src/test_support/isolation.rs` `src/test_support/isolation.rs:137` `FdLimitGuard` | test-only guarded limit changes | TEST (stays; raw syscalls are fine in test support) |
| `src/attach/inventory/activation/privileged_tests.rs:1920` `src/attach/inventory/activation/privileged_tests.rs:6065` | privileged cells read limits directly | TEST (stays) |
| `src/attach/counter_banks/tests.rs:4190` `src/attach/counter_banks/tests/envelope_tests.rs:140` | tests read limits directly | TEST (stays) |
| `src/process.rs:3554` test `soft_limit()` | test-local getrlimit | TEST (stays) |
| `src/fanotify.rs:9114` test floor read | test-local getrlimit | TEST (stays) |

## 2. Own-table fd census and headroom

| Site | Reads/parses | Disposition |
|------|--------------|-------------|
| `src/fd_budget.rs:208` `fd_reserve_breached` | `soft - open < reserve`, saturating | PORTED (`fd::fd_reserve_breached`) |
| `src/fd_budget.rs:215` `open_fd_count_in` | count a dir, `None` on failure, conservative (enum fd listed) | PORTED (`fd::open_fd_count_in`) |
| `src/fd_budget.rs:229` `src/fd_budget.rs:235` `src/fd_budget.rs:237` `FdReserveTick` | struct, impl, `from_counts` | PORTED (`fd::FdReserveTick`; judgments take reserve, S2; `opened()` getter, S4) |
| `src/fd_budget.rs:250` `src/fd_budget.rs:251` `src/fd_budget.rs:255` `src/fd_budget.rs:261` `src/fd_budget.rs:264` `src/fd_budget.rs:265` `sample`, `sample_in` | live soft limit + conservative fd count; `None` when unreadable | PORTED (`fd::FdReserveTick::sample`, `sample_in`) |
| `src/fd_budget.rs:271` `src/fd_budget.rs:272` `breached` | saturating tick judgment | PORTED (`fd::FdReserveTick::breached`, S2) |
| `src/fd_budget.rs:279` `src/fd_budget.rs:287` `note_opened`, `note_opened_n` | saturating same-tick debits | PORTED (same names) |
| `src/fd_budget.rs:296` `src/fd_budget.rs:298` `note_mount_table_park` | debits only a newly parked fd | PORTED (same name) |
| `src/fd_budget.rs:312` `src/fd_budget.rs:313` `reserve_defers` | fail-open breach judgment | PORTED (`fd::reserve_defers`, S2) |
| `src/fd_budget.rs:324` `src/fd_budget.rs:326` `src/fd_budget.rs:332` `reserve_defers_next_open` | per-open projection, saturating, fail-open | PORTED (`fd::reserve_defers_next_open`, S2) |
| `src/fd_budget.rs:352` `claim_unreadable_report` | once-only claim over a caller slot | PORTED (`fd::claim_unreadable_report`) |
| `src/fd_budget.rs:18` `FD_RESERVE = 128` | the capture reserve | STAYS (reserve constant in the app) |
| `src/fd_budget.rs:347` `src/fd_budget.rs:357` `src/fd_budget.rs:358` `UNREADABLE_REPORTED` + `note_unreadable_reported` | the process-wide once flag | STAYS (3-line wrapper over the crate claim + app text) |
| `src/fd_budget.rs:339` `src/fd_budget.rs:343` `UNREADABLE_SUBJECT`, `UNREADABLE_REASON` | the blind-guard report text | STAYS (message text) |
| `src/discovery/engine/initial_plan.rs:189` `src/discovery/engine/views.rs:2315` | sample the tick per pass | SERVED (path swap) |
| `src/discovery/engine/initial_plan.rs:190` `src/discovery/engine/views.rs:2316` | file the unreadable gap once | SERVED (path swap; gap text stays) |
| `src/discovery/engine/initial_plan.rs:192` `src/discovery/engine/initial_plan.rs:193` `src/discovery/engine/views.rs:2318` `src/discovery/engine/views.rs:2319` | unreadable-gap subject/reason uses | STAYS (message text) |
| `src/discovery/engine/initial_plan.rs:221` `src/discovery/engine/views.rs:2379` | `reserve_defers` per-tick gate | SHAPE (pass `FD_RESERVE`, S2) |
| `src/discovery/engine/initial_plan.rs:330` `src/discovery/engine/initial_plan.rs:331` `src/discovery/engine/initial_plan.rs:376` `src/discovery/engine/initial_plan.rs:513` `src/discovery/engine/initial_plan.rs:514` `src/discovery/engine/views.rs:2542` `src/discovery/engine/views.rs:2543` `src/discovery/engine/views.rs:2570` `src/discovery/engine/views.rs:2663` `src/discovery/engine/views.rs:2664` | `note_opened`/`note_opened_n` debits through the tick borrow | SERVED (path swap) |
| `src/discovery/engine/initial_plan.rs:1873` | `note_mount_table_park` debit | SERVED (path swap) |
| `src/discovery/engine/scan_orch.rs:1698` `src/discovery/engine/initial_plan.rs:1639` `src/discovery/engine/scan_orch.rs:80` | `Option<&mut FdReserveTick>` plumbing | SERVED (type re-point) |
| `src/discovery/identity/scanned_bind.rs:57` `src/discovery/identity/scanned_bind.rs:82` `src/discovery/identity/scanned_bind.rs:114` | `Option<&FdReserveTick>` params | SERVED (type re-point) |
| `src/discovery/identity.rs:12230` `src/discovery/identity.rs:12234` `pin_scanned_view_objects_with_reserve` | test-only reserve-plumbed pin wrapper | TEST (explicitly test-only; production files through `_with_table`) |
| `src/discovery/identity/scanned_bind.rs:211` | `reserve_defers_next_open` per-open stop | SHAPE (pass `FD_RESERVE`, S2) |
| `src/attach/counter_banks/budgets.rs:460` `src/attach/counter_banks/budgets.rs:466` `src/attach/counter_banks/budgets.rs:467` `src/attach/counter_banks/budgets.rs:471` `src/attach/counter_banks/budgets.rs:473` `src/attach/counter_banks/budgets.rs:485` `src/attach/counter_banks/budgets.rs:494` `src/attach/counter_banks/budgets.rs:500` `src/attach/counter_banks/budgets.rs:503` `src/attach/counter_banks/budgets.rs:504` `src/attach/counter_banks/budgets.rs:506` `src/attach/counter_banks/budgets.rs:508` `src/attach/counter_banks/budgets.rs:515` `FdLimit`, `FdSnapshot`, `check_fd_headroom_with`, `read_fd_snapshot` | bank-local snapshot (Finite/Unlimited + observed open) and headroom refusal | SHAPE (shell stays for `BankRefusal`; reads via `read_nofile_limits` + `open_fd_count_in`, S5; the `RLIM_INFINITY` rule stays; overflow→`Budget` vs `None` noted in round-0 report) |
| `src/attach/counter_banks/io.rs:890` `src/attach/counter_banks.rs:206` `src/attach/counter_banks.rs:207` `src/attach/counter_banks.rs:208` `src/attach/counter_banks/collect.rs:834` `src/attach/counter_banks/collect.rs:1056` | snapshot/headroom consumers | SERVED (through the reshaped reader) |
| `src/attach/counter_banks/budgets.rs:844` `src/attach/counter_banks/budgets.rs:864` `src/attach/counter_banks/budgets.rs:866` `src/attach/counter_banks/budgets.rs:868` `admit_detail_child_fds` + scripted ctors | child-fd admission against one snapshot | SHAPE (same primitives; `DetailToggleRefusal` mapping stays) |
| `src/attach/inventory/capture.rs:273` `src/attach/inventory/capture.rs:274` `src/attach/inventory/capture.rs:275` `fds_in_use` | read_dir count minus the listing fd | SHAPE (crate count + app-side minus-one: its convention differs from the conservative count) |
| `src/attach/inventory/capture.rs:122` `FD_RESERVE = 64` | the attach preflight reserve | STAYS (reserve constant) |
| `src/attach/inventory/capture.rs:207` `src/attach/inventory/capture.rs:211` `src/attach/inventory/capture.rs:216` `src/attach/inventory/capture.rs:222` `src/attach/inventory/capture.rs:243` `src/attach/inventory/capture.rs:248` `src/attach/inventory/capture.rs:250` `src/attach/inventory/capture.rs:255` `src/attach/inventory/capture.rs:258` `src/attach/inventory/capture.rs:261` `src/attach/inventory/capture.rs:262` `src/attach/inventory/capture.rs:264` `fd_preflight`, `CaptureCapacityLimited`, `FD_RESOURCE` | links+3+reserve vs free, named refusal | STAYS (attach preflight policy + text; inputs served) |
| `src/attach/inventory/capture.rs:3479` `src/attach/inventory/capture.rs:3483` | preflight + `fds_in_use` call sites | SERVED (through the reshaped reader) |
| `src/discovery/sweep_attribution.rs:1213` `src/discovery/sweep_attribution.rs:1214` `src/discovery/sweep_attribution.rs:1216` `src/discovery/sweep_attribution.rs:1217` `src/discovery/sweep_attribution.rs:1215` `FD_RESERVE = 64`, `IMMEDIATE_FDS`, `FD_CENSUS_*`, `FD_RESOURCE_REASON` | sweep census constants + lease message text | STAYS (reserve/policy constants and message text; the app maps `LeaseError` to the reason and passes `IMMEDIATE_FDS` into `LeasePolicy`) |
| `src/discovery/sweep_attribution.rs:1246` `src/discovery/sweep_attribution.rs:1255` `src/discovery/sweep_attribution.rs:1259` `src/discovery/sweep_attribution.rs:1266` `CensusError` display + census counter helpers `src/discovery/sweep_attribution.rs:1240` | census refusal text and test-counter helpers | STAYS (sweep policy) |
| `census_allowance_typed` `src/discovery/sweep_attribution.rs:1295` `src/discovery/sweep_attribution.rs:1296` `src/discovery/sweep_attribution.rs:1298` `src/discovery/sweep_attribution.rs:1302` | bounded census (time + 64k entries) | SHAPE (limit+count via S5 primitives; minus-one, reserve, policy math stay) |
| `src/discovery/sweep_attribution.rs:1394` `src/discovery/sweep_attribution.rs:1400` `src/discovery/sweep_attribution.rs:1415` `SegmentPolicy::try_snapshot_typed` + `try_snapshot` / `snapshot` `src/discovery/sweep_attribution.rs:1334` `src/discovery/sweep_attribution.rs:1335` `src/discovery/sweep_attribution.rs:1339` `src/discovery/sweep_attribution.rs:1340` `src/discovery/sweep_attribution.rs:1341` `src/discovery/sweep_attribution.rs:1345` `src/discovery/sweep_attribution.rs:1354` `src/discovery/sweep_attribution.rs:1360` `src/discovery/sweep_attribution.rs:1405` `src/discovery/sweep_attribution.rs:1420` | quiescent census, minus-one, checked_sub | SHAPE (same) |
| `src/discovery/sweep_attribution.rs:1206` `src/discovery/sweep_attribution.rs:1331` `src/discovery/sweep_attribution.rs:1332` `src/discovery/sweep_attribution.rs:1366` `src/discovery/sweep_attribution.rs:1371` `SegmentPolicy` struct, `from_headroom`, `fallback_proving`, `reserved` uses `src/discovery/sweep_attribution.rs:1319` `src/discovery/sweep_attribution.rs:1364` `src/discovery/sweep_attribution.rs:1365` `src/discovery/sweep_attribution.rs:1372` `src/discovery/sweep_attribution.rs:1388` `src/discovery/sweep_attribution.rs:1389` | policy type, constructors + reservation math | STAYS (sweep policy) |
| `src/discovery/sweep_attribution.rs:1427` `SegmentPolicy::reserved` `src/discovery/sweep_attribution.rs:1428` | envelope + retained + workers formula | SHAPE (delegates to `LeasePolicy::reserved` at switch-over; the crate owns the formula) |
| `src/discovery/sweep_attribution.rs:1435` `LeaseClass` | retained/worker/immediate-pin/immediate-io classes | PORTED (`lease` private enum, same order/cells) |
| `src/discovery/sweep_attribution.rs:1443` `src/discovery/sweep_attribution.rs:1444` `ReservationState` | ledger: policy, per-cell used/peak, peaks, examined triple, census flag, peak allowance | PORTED (`lease` private struct; policy field becomes `LeasePolicy`) |
| `src/discovery/sweep_attribution.rs:1458` `src/discovery/sweep_attribution.rs:1459` `src/discovery/sweep_attribution.rs:1464` `src/discovery/sweep_attribution.rs:1469` `ReservationOwner` struct + `new` | cloneable `Arc<Mutex<...>>` owner; asserts reserve within headroom | PORTED (`lease::ReservationOwner::new`) |
| `src/discovery/sweep_attribution.rs:1476` `src/discovery/sweep_attribution.rs:1423` `for_examined` `src/discovery/sweep_attribution.rs:1480` | deep-scan custody reserve; asserts zero workers/retained | PORTED (`lease::ReservationOwner::for_examined`) |
| `examined_capacity` `src/discovery/sweep_attribution.rs:1486` | 0 past the census, else the limit | PORTED (same name) |
| `src/discovery/sweep_attribution.rs:1495` `src/discovery/sweep_attribution.rs:1498` `src/discovery/sweep_attribution.rs:1506` `examined` | budgeted custody lease (cell 4); peaks | PORTED (same name; `NoHeadroom` for the reason) |
| `src/discovery/sweep_attribution.rs:1517` `src/discovery/sweep_attribution.rs:1462` `src/discovery/sweep_attribution.rs:1463` `src/discovery/sweep_attribution.rs:1466` `src/discovery/sweep_attribution.rs:1468` `reconcile` `src/discovery/sweep_attribution.rs:1523` `src/discovery/sweep_attribution.rs:1525` | quiescent-boundary policy swap; checked allowance add | PORTED (same name; `BoundaryNotQuiescent`/`NoHeadroom`) |
| `src/discovery/sweep_attribution.rs:1481` `src/discovery/sweep_attribution.rs:1542` `src/discovery/sweep_attribution.rs:1544` `src/discovery/sweep_attribution.rs:1545` `src/discovery/sweep_attribution.rs:1550` `src/discovery/sweep_attribution.rs:1560` `src/discovery/sweep_attribution.rs:1566` `reserve` `src/discovery/sweep_attribution.rs:1538` `src/discovery/sweep_attribution.rs:1543` | per-class checked allowance, peaks, total invariant | PORTED (private; same name) |
| `src/discovery/sweep_attribution.rs:1570` `src/discovery/sweep_attribution.rs:1571` `src/discovery/sweep_attribution.rs:1519` `src/discovery/sweep_attribution.rs:1520` `batch`, `immediate` `src/discovery/sweep_attribution.rs:1577` | resource bundles | PORTED (same names) |
| `src/discovery/sweep_attribution.rs:1596` `src/discovery/sweep_attribution.rs:1597` `src/discovery/sweep_attribution.rs:1562` `src/discovery/sweep_attribution.rs:1576` `FdLease` + `Drop` `src/discovery/sweep_attribution.rs:1619` `src/discovery/sweep_attribution.rs:1633` | guard with no handle; returns count once, expect on double-return | PORTED (`lease::FdLease`; same expect text) |
| `src/discovery/sweep_attribution.rs:1613` `src/discovery/confirm_shards.rs:513` `src/discovery/confirm_shards.rs:598` `src/discovery/sweep_attribution.rs:1621` `src/discovery/sweep_attribution.rs:2055` `src/discovery/sweep_attribution.rs:2062` `src/discovery/sweep_attribution.rs:2277` `ReservedPin` `src/discovery/sweep_attribution.rs:1670` `src/discovery/sweep_attribution.rs:1678` `src/discovery/sweep_attribution.rs:2112` `src/discovery/sweep_attribution.rs:2119` `src/discovery/sweep_attribution.rs:2334` `src/discovery/sweep_attribution.rs:2512` | generic confirmed-pin holder carrying an optional lease | STAYS (holder stays; the inner lease re-points per the `FdLease` rows) |
| `src/discovery/sweep_attribution.rs:1638` `src/discovery/sweep_attribution.rs:1639` `src/discovery/sweep_attribution.rs:1643` `src/discovery/sweep_attribution.rs:1644` `src/discovery/sweep_attribution.rs:1647` `src/discovery/sweep_attribution.rs:1650` `src/discovery/sweep_attribution.rs:1652` `src/discovery/sweep_attribution.rs:1657` `IoResources` + `same_owner`, `pin`, `transient` `src/discovery/sweep_attribution.rs:1662` | pin (1) / transient (2) over batch/immediate classes | PORTED (`lease::IoResources::*`) |
| `examined_for_test`, `state_for_test` `src/discovery/sweep_attribution.rs:1533` `src/discovery/sweep_attribution.rs:1584` | tuple readers for app tests | TEST (superseded by `snapshot()` at switch-over) |
| `src/discovery/sweep_attribution.rs:1547` `src/discovery/sweep_attribution.rs:1548` `src/discovery/sweep_attribution.rs:1549` `src/discovery/sweep_attribution.rs:1552` `src/discovery/sweep_attribution.rs:1553` `src/discovery/sweep_attribution.rs:1554` `src/discovery/sweep_attribution.rs:2044` `ProofPools`, `for_lease` + pool plumbing `src/discovery/sweep_attribution.rs:1604` `src/discovery/sweep_attribution.rs:1605` `src/discovery/sweep_attribution.rs:1606` `src/discovery/sweep_attribution.rs:1609` `src/discovery/sweep_attribution.rs:1610` `src/discovery/sweep_attribution.rs:1611` `src/discovery/sweep_attribution.rs:2101` `src/discovery/sweep_attribution.rs:2304` `src/discovery/sweep_attribution.rs:2305` `src/discovery/sweep_attribution.rs:2311` `src/discovery/sweep_attribution.rs:2633` | immediate-vs-batch pool routing | STAYS (pool routing stays; reads the flag via `is_immediate_io()`) |
| `src/discovery/sweep_attribution.rs:1672` `src/discovery/sweep_attribution.rs:1660` `src/discovery/sweep_attribution.rs:1720` `src/discovery/sweep_attribution.rs:1768` `src/discovery/sweep_attribution.rs:1773` `src/discovery/sweep_attribution.rs:1717` `src/discovery/sweep_attribution.rs:1786` `src/discovery/sweep_attribution.rs:1894` `src/discovery/sweep_attribution.rs:1901` `src/discovery/sweep_attribution.rs:1904` `src/discovery/sweep_attribution.rs:1905` `src/discovery/sweep_attribution.rs:1910` `src/discovery/sweep_attribution.rs:1968` `src/discovery/sweep_attribution.rs:1975` `src/discovery/sweep_attribution.rs:1976` `src/discovery/sweep_attribution.rs:2039` `src/discovery/sweep_attribution.rs:2219` `src/discovery/sweep_attribution.rs:2230` `src/discovery/sweep_attribution.rs:2262` `src/discovery/sweep_attribution.rs:2272` `src/discovery/sweep_attribution.rs:2394` `src/discovery/sweep_attribution.rs:2402` `src/discovery/sweep_attribution.rs:2409` `src/discovery/sweep_attribution.rs:2500` `src/discovery/sweep_attribution.rs:2501` `src/discovery/sweep_attribution.rs:2514` `src/discovery/sweep_attribution.rs:1774` `src/discovery/sweep_attribution.rs:1843` | lease-typed params/fields/drops/calls in sweep drivers | SERVED (type re-point; calls unchanged) |
| `src/discovery/sweep_attribution.rs:2125` `src/discovery/sweep_attribution.rs:2139` member-owner plumbing | `ReservationOwner` field + constructor signature | SERVED (type re-point) |
| `src/discovery/sweep_attribution.rs:2144` `member_owner` body | constructs the owner over a literal policy | SHAPE (build `LeasePolicy` from the fields + `IMMEDIATE_FDS`) |
| `src/discovery/caller_registry/cold_admission.rs:33` `src/discovery/overlay_witness.rs:752` owner constructions over `SegmentPolicy` `src/inspect_system/collect.rs:577` `src/inspect_system/collect.rs:578` `src/inspect_system/collect.rs:581` `src/inspect_system/identity.rs:106` `src/discovery/overlay_witness.rs:751` `src/discovery/overlay_witness.rs:771` `src/discovery/overlay_witness.rs:781` | cold-mint, witness and inspect owners | SHAPE (build `LeasePolicy` from the policy fields; census derivation + `IMMEDIATE_FDS` stay app-side per S6) |
| `for_lease` call `src/discovery/sweep_attribution.rs:2408` | pool selection by lease flag | STAYS (pool routing) |
| `src/discovery/confirm_shards.rs:97` `src/discovery/confirm_shards.rs:228` `src/discovery/confirm_shards.rs:257` `src/discovery/confirm_shards.rs:493` `src/discovery/confirm_shards.rs:569` `src/discovery/confirm_shards.rs:590` `src/discovery/confirm_shards.rs:593` `src/discovery/confirm_shards.rs:668` `src/discovery/confirm_shards.rs:713` `src/discovery/confirm_shards.rs:773` `src/discovery/confirm_shards.rs:774` `src/discovery/confirm_shards.rs:998` `src/discovery/confirm_shards.rs:1122` `src/discovery/confirm_shards.rs:1346` `src/discovery/confirm_shards.rs:1347` `src/discovery/confirm_shards.rs:1389` `src/discovery/confirm_shards.rs:1390` `src/discovery/confirm_shards.rs:1437` `src/discovery/confirm_shards.rs:1438` `src/discovery/confirm_shards.rs:1485` `src/discovery/confirm_shards.rs:1486` `src/discovery/confirm_shards.rs:1546` `src/discovery/confirm_shards.rs:1547` `src/discovery/confirm_shards.rs:1581` `src/discovery/confirm_shards.rs:1582` `src/discovery/confirm_shards.rs:1605` `src/discovery/confirm_shards.rs:1606` `src/discovery/confirm_shards.rs:1614` `src/discovery/confirm_shards.rs:1933` | shard confirmation lease/policy plumbing | STAYS (confirmation policy) |
| `src/discovery/confirm_shards.rs:2413` `src/discovery/confirm_shards.rs:2490` | `from_headroom` uses in promotion test hooks | TEST (test hooks) |
| `src/discovery/kernel_identity.rs:133` `src/discovery/kernel_identity.rs:150` `src/discovery/kernel_identity.rs:151` `src/discovery/kernel_identity.rs:299` `src/discovery/kernel_identity.rs:491` `src/discovery/kernel_identity.rs:492` `src/discovery/kernel_identity.rs:1611` `src/discovery/kernel_identity.rs:2477` `src/discovery/kernel_identity.rs:2478` `src/discovery/kernel_identity.rs:2484` `src/discovery/kernel_identity.rs:2485` `src/discovery/kernel_identity.rs:138` `src/discovery/kernel_identity.rs:155` `src/discovery/kernel_identity.rs:156` `src/discovery/kernel_identity.rs:190` `src/discovery/kernel_identity.rs:250` `src/discovery/kernel_identity.rs:252` `src/discovery/kernel_identity.rs:322` `src/discovery/kernel_identity.rs:380` `src/discovery/kernel_identity.rs:381` `src/discovery/kernel_identity.rs:390` `src/discovery/kernel_identity.rs:396` `src/discovery/kernel_identity.rs:436` `src/discovery/kernel_identity.rs:495` `src/discovery/kernel_identity.rs:496` `src/discovery/kernel_identity.rs:514` `src/discovery/kernel_identity.rs:515` `src/discovery/kernel_identity.rs:883` `src/discovery/kernel_identity.rs:1013` `src/discovery/kernel_identity.rs:1155` `src/discovery/kernel_identity.rs:1165` `src/discovery/kernel_identity.rs:1634` `src/discovery/kernel_identity.rs:2500` `src/discovery/kernel_identity.rs:2501` `src/discovery/kernel_identity.rs:2507` `src/discovery/kernel_identity.rs:2508` | kernel-identity confirmation lease/policy plumbing | STAYS (confirmation policy) |
| `src/discovery/kernel_identity.rs:376` | `from_headroom` use in `offer_for_test` | TEST (test hook) |
| `src/discovery/caller_registry/cold_admission.rs:32` `cold_member_owner` signature | returns the mint-local owner | SERVED (type re-point) |
| `src/discovery/overlay_witness.rs:719` `src/discovery/overlay_witness.rs:720` | witness examined-custody census + reconcile | STAYS (witness confirmation policy) |
| `src/discovery/retained_member.rs:54` `src/discovery/retained_member.rs:55` `src/discovery/retained_member.rs:116` `src/discovery/retained_member.rs:151` `src/discovery/retained_member.rs:164` `src/discovery/retained_member.rs:177` `src/discovery/retained_member.rs:178` `src/discovery/retained_member.rs:179` `src/discovery/retained_member.rs:272` `src/discovery/retained_member.rs:318` `src/discovery/retained_member.rs:327` `src/discovery/retained_member.rs:347` `src/discovery/retained_member.rs:348` `src/discovery/retained_member.rs:376` | retained-member lease holders + acquire params | STAYS (confirmation-lease holders) |
| `src/discovery/identity/file_proofs_keys.rs:88` `HeldExaminedObject._lease` | scanner-opened file holds its physical lease | STAYS (lease holder) |
| `src/inspect_system/identity.rs:85` `src/inspect_system/identity.rs:89` `src/inspect_system/identity.rs:94` `src/inspect_system/identity.rs:100` `src/inspect_system/identity.rs:103` `src/inspect_system/identity.rs:167` `src/inspect_system/identity.rs:168` `src/inspect_system/identity.rs:180` `src/inspect_system/identity.rs:182` `src/inspect_system/identity.rs:183` `src/inspect_system/identity.rs:192` `src/inspect_system/identity.rs:194` `src/inspect_system/identity.rs:196` `src/inspect_system/identity.rs:197` `src/inspect_system/identity.rs:1011` `src/inspect_system/identity.rs:1014` `src/inspect_system/identity.rs:1019` `src/inspect_system/identity.rs:1529` `src/inspect_system/identity.rs:1530` `src/inspect_system/identity.rs:90` `src/inspect_system/identity.rs:99` `src/inspect_system/identity.rs:105` `src/inspect_system/identity.rs:108` `src/inspect_system/identity.rs:174` `src/inspect_system/identity.rs:175` `src/inspect_system/identity.rs:187` `src/inspect_system/identity.rs:189` `src/inspect_system/identity.rs:190` `src/inspect_system/identity.rs:199` `src/inspect_system/identity.rs:201` `src/inspect_system/identity.rs:203` `src/inspect_system/identity.rs:204` `src/inspect_system/identity.rs:364` `src/inspect_system/identity.rs:911` `src/inspect_system/identity.rs:1037` `src/inspect_system/identity.rs:1040` `src/inspect_system/identity.rs:1045` `src/inspect_system/identity.rs:1359` `src/inspect_system/identity.rs:1360` `src/inspect_system/identity.rs:1362` `src/inspect_system/identity.rs:1557` `src/inspect_system/identity.rs:1558` | inspect census/policy/lease/pool plumbing | STAYS (inspect confirmation policy) |
| `src/discovery/proof_stats.rs:29` `src/discovery/proof_stats.rs:42` `src/discovery/proof_stats.rs:46` `src/discovery/proof_stats.rs:47` `src/discovery/proof_stats.rs:63` `src/discovery/proof_stats.rs:87` `src/discovery/proof_stats.rs:108` `src/discovery/proof_stats.rs:111` `src/discovery/proof_stats.rs:118` `src/discovery/proof_stats.rs:122` `src/discovery/proof_stats.rs:126` `src/discovery/proof_stats.rs:129` `src/discovery/proof_stats.rs:140` `src/discovery/proof_stats.rs:182` `src/discovery/proof_stats.rs:183` `src/discovery/proof_stats.rs:184` `src/discovery/proof_stats.rs:186` `src/discovery/proof_stats.rs:208` `ProofStatPool`, `RangeStat`, `StatResult`, `stat_batch` | worker pool for parallel stat batches | OUT (generic worker pool shared by lease-gated stat and inspect; not fd mechanism, no lane owns it yet) |
| `src/discovery/sweep_attribution.rs:2239` `src/discovery/sweep_attribution.rs:2410` | `RangeStat` impl for `HeldMapFiles`; lease-gated `stat_batch` call | STAYS (lease-gated stat path) |
| `src/discovery/inventory_workload.rs:424` `src/discovery/inventory_workload.rs:425` `src/discovery/inventory_workload.rs:455` `src/discovery/inventory_workload.rs:456` `src/discovery/inventory_workload.rs:517` `src/discovery/inventory_workload.rs:521` `src/discovery/inventory_workload.rs:527` `src/discovery/inventory_workload.rs:537` `src/discovery/inventory_workload.rs:555` `count_fds`, `count_owned_pidfds`, opendir census | harness leak deltas | STAYS (test-support census, production-compiled; leak-delta shape differs from the reserve count) |
| `src/run/launch_env.rs:675` `src/run/launch_env.rs:751` `close_inherited_descriptors`, close_range sweep in `close` | owned-child fd closing with close_range fast path | STAYS (signal-safe child close path) |
| `src/run/launch_env.rs:761` `src/run/launch_env.rs:763` `src/run/launch_env.rs:766` | enum/range/sweep call sites in the child closer | STAYS (same path) |
| `src/run/launch_env.rs:779` `src/run/launch_env.rs:781` `src/run/launch_env.rs:789` `src/run/launch_env.rs:798` `src/run/launch_env.rs:800` `open_own_fd_enumeration` | child-side fd enum, sacrificial close on dense EMFILE, prlimit64 | STAYS (signal-safe child close path; deliberate EMFILE-only check, see §4) |
| `src/run/launch_env.rs:841` `close_enumerated_range` | getdents close range | STAYS (same path) |
| `src/run/launch_env.rs:936` `src/run/launch_env.rs:943` `src/run/launch_env.rs:945` `close_sweep_range` | prlimit64-bounded close sweep | STAYS (same path) |
| `src/run/child.rs:237` `src/run/child.rs:250` | closer + harden call sites | STAYS (same path) |
| `src/output.rs:1696` | trace `-o` help text names `/proc/self/fd` linking | STAYS (message text) |
| `src/capacity.rs:2729` `src/capacity.rs:2746` `src/capacity.rs:2750` `src/capacity.rs:2752` `src/capacity.rs:2757` `src/capacity.rs:2758` `T7_ENVELOPE_RESERVE_FDS`, `t7_boundary_preflight` | boundary-cell envelope preflight | STAYS (test-cell policy; takes served values) |
| `src/capacity.rs:466` history label text | mentions `RLIMIT_NOFILE` in a registry-limit label | STAYS (message text; not a limit read) |
| `src/scope/inventory_cgroup.rs:255` `CgroupIncomplete::FdLimit` `src/scope/inventory_cgroup.rs:303` `src/scope/inventory_cgroup.rs:352` `src/scope/inventory_cgroup.rs:1027` `src/scope/inventory_cgroup.rs:1200` | cgroup-membership incomplete variant for fd limits | OUT (cgroup lane owns the variant; shared fd-limit vocabulary) |
| `src/doctor.rs:4795` | bpf-fd leak counter | TEST (stays) |
| `src/fanotify.rs:7082` | fanotify-fd leak counter | TEST (stays) |
| `src/scope/inventory_cgroup.rs:1355` `src/scope/inventory_cgroup.rs:1559` `src/scope/inventory_cgroup.rs:1740` | owned-fd leak counters | TEST (stays) |

## 3. Library-handle budget predicates

| Site | Reads/parses | Disposition |
|------|--------------|-------------|
| `src/fd_budget.rs:33` `library_handle_budget_exhausted` | `held >= cap` | PORTED (`fd::library_handle_budget_exhausted`) |
| `src/fd_budget.rs:45` `library_handle_budget_defers_next_new` | saturating tick+scan vs cap | PORTED (`fd::library_handle_budget_defers_next_new`) |
| `src/fd_budget.rs:28` `MAX_CONCURRENT_LIBRARY_HANDLES = 1000` | the concurrent cap | STAYS (reserve constant) |
| `src/fd_budget.rs:55` `src/fd_budget.rs:59` `src/fd_budget.rs:60` `src/fd_budget.rs:64` `src/fd_budget.rs:67` `src/fd_budget.rs:71` `src/fd_budget.rs:75` subject + 6 reason strings | deferral gap vocabulary | STAYS (message text) |
| `src/discovery/handle_table.rs:292` `src/discovery/handle_table.rs:294` `src/discovery/handle_table.rs:452` `src/discovery/handle_table.rs:486` `src/discovery/handle_table.rs:490` | gates on `exhausted(len, limit)` / `defers_next_new` | SERVED (path swap) |
| `src/discovery/engine/initial_plan.rs:242` `src/discovery/engine/views.rs:2398` | admission gates | SERVED (path swap) |
| `src/discovery/engine/initial.rs:91` `src/inspect_system/identity.rs:25` `src/inspect_system/identity.rs:951` `src/inspect.rs:737` `src/inspect_system/inventory_cgroup.rs:1155` `src/inspect_system/collect.rs:1450` `src/inspect_system/identity.rs:972` | `HandleTable::new(MAX_…)` cap uses | STAYS (reserve constant) |
| `src/discovery/engine/initial_plan.rs:252` `src/discovery/engine/initial_plan.rs:253` `src/discovery/engine/initial_plan.rs:450` `src/discovery/engine/initial_plan.rs:465` `src/discovery/engine/learn.rs:1728` `src/discovery/engine/telemetry.rs:839` `src/discovery/engine/telemetry.rs:840` `src/discovery/engine/views.rs:2410` `src/discovery/engine/views.rs:2411` `src/discovery/engine/views.rs:2629` `src/discovery/engine/views.rs:2644` | gap subject/reason uses and matches | STAYS (message text) |
| `src/discovery/identity/manifest_pin.rs:313` `src/discovery/identity/manifest_pin.rs:314` `src/discovery/identity/manifest_pin.rs:316` `src/discovery/identity/manifest_pin.rs:319` `src/discovery/identity/manifest_pin.rs:326` | deferred-reason mapping | STAYS (message text) |

## 4. Handle-exhaustion classifier and remedy text

| Site | Reads/parses | Disposition |
|------|--------------|-------------|
| `src/fd_budget.rs:82` `src/fd_budget.rs:83` `is_handle_exhaustion_errno` | `EMFILE` or `ENFILE` | PORTED (`fd::is_handle_exhaustion_errno`) |
| `src/sink.rs:673` `src/sink.rs:676` `src/sink.rs:251` `src/sink.rs:418` `src/sink.rs:625` `is_fd_exhaustion(&io::Error)` + 3 use sites | same match over `raw_os_error`; borrow/reopen guards | SERVED (helper body re-points to `fd::is_handle_exhaustion_error`; use sites unchanged) |
| `crates/bpf-multi/src/lib.rs:297` `crates/bpf-multi/src/lib.rs:299` `crates/bpf-multi/src/lib.rs:444` `is_exhaustion_err(&io::Error)` + use site | same match ("keep the two in sync") | SERVED (use site calls the crate at switch-over; helper deletes, killing the sync comment) |
| `src/attach/links.rs:313` `src/attach/links.rs:320` `is_fd_exhaustion(&anyhow::Error)` | anyhow-chain bottom-out test | STAYS (`anyhow` is forbidden in the crate; errno core re-points at switch-over) |
| `src/attach/links.rs:329` `attach_chain_errno` | first io errno in the chain | STAYS (anyhow shape) |
| `src/attach/probes_multi.rs:583` `src/attach/probes_multi.rs:658` `src/attach/probes_single.rs:351` `src/attach/probes_single.rs:400` `src/attach/probes_single.rs:469` | `ENFILE` table-naming splits | STAYS (attach summary policy: which table to name) |
| `src/attach/probes_multi.rs:232` `src/attach/links.rs:274` `src/attach/links.rs:276` `src/attach/links.rs:278` `src/attach/links.rs:285` `src/attach/links.rs:290` `src/attach/links.rs:305` `src/attach/probes_multi.rs:531` `src/attach/probes_multi.rs:536` `src/attach/probes_multi.rs:599` `src/attach/probes_multi.rs:674` `src/attach/probes_multi.rs:718` `src/attach/probes_multi.rs:769` `src/attach/probes_multi.rs:809` `src/attach/probes_multi.rs:820` `src/attach/probes_multi.rs:833` `src/attach/probes_multi.rs:834` `src/attach/probes_multi.rs:836` `src/attach/probes_multi.rs:849` `src/attach/probes_multi.rs:897` `src/attach/probes_single.rs:358` `src/attach/probes_single.rs:374` `src/attach/probes_single.rs:411` `src/attach/probes_single.rs:480` `src/attach/probes_single.rs:495` `src/attach/probes_single.rs:964` `src/attach/retire.rs:1491` `exhaustion_remedy`, `unfinished_after_exhaustion`, `exhausted_enfile` field + plumbing, summaries | EMFILE→ulimit remedy, ENFILE→system-table note, per-slot failures | STAYS (attach message text, byte-pinned) |
| `src/attach/probes_single.rs:399` `src/attach/probes_single.rs:468` | `is_fd_exhaustion` use sites | STAYS (through the staying attach classifier) |
| `src/attach/session.rs:873` `src/attach/session.rs:874` | `post_setup_keep`/`post_setup_shed_needed` calls in the session shed | STAYS (profile; the read/drop are SERVED per §5) |
| `src/attach/inventory/capture.rs:2207` `src/attach/inventory/capture.rs:2763` `src/attach/inventory/capture.rs:2828` | `is_fd_exhaustion` deferral arms | SERVED (through the staying attach classifier) |
| `src/attach/inventory/capture.rs:825` `src/attach/inventory/capture.rs:2831` `src/attach/inventory/capture.rs:3265` `fd_exhausted` | capture flag plumbing | STAYS (capture policy flag) |
| `src/inventory/capture.rs:939` `src/inventory/capture.rs:975` `src/inventory/capture.rs:1019` `src/inventory/capture.rs:1094` `src/inventory/capture.rs:1174` `src/inventory/capture.rs:1262` `src/inventory/capture.rs:1389` `src/inventory/capture.rs:1411` `src/inventory/capture.rs:1470` `tick_fd_exhausted` | tick flag plumbing | STAYS (capture policy flag) |
| `src/run/launch_env.rs:789` `last_errno() != EMFILE` | child enum fails unless EMFILE-shaped | STAYS (deliberate EMFILE-only check in the signal-safe child path; the crate's EMFILE-or-ENFILE classifier would change it) |
| `src/capacity.rs:2773` `src/capacity.rs:2776` `src/capacity.rs:2777` `t7_is_envelope_exhaustion` | message-text matcher | STAYS (test-cell text matcher) |
| `src/discovery/loader_outcome.rs:140` `src/discovery/loader_outcome.rs:251` `OBSERVER_RESOURCE_MARKERS` | `(os error 23/24)` + text markers | STAYS (helper-protocol fatal markers) |
| `src/fanotify.rs:7416` group-read errno table | EMFILE/ENFILE → `Failed` | TEST (row in a test table) |
| `src/discovery/identity/scanned_bind.rs:526` `src/discovery/identity/scanned_bind.rs:591` `src/discovery/identity/file_proofs_keys.rs:720` | open-failure exhaustion checks | SERVED (errno core re-points at switch-over) |

## 5. Capability bits: read and drop

| Site | Reads/parses | Disposition |
|------|--------------|-------------|
| `src/caps.rs:17` `src/caps.rs:20` `src/caps.rs:23` `src/caps.rs:26` `src/caps.rs:29` `src/caps.rs:33` `src/caps.rs:34` `src/caps.rs:37` `src/caps.rs:42` `src/caps.rs:44` `src/caps.rs:46` `src/caps.rs:49` 12 `CAP_*_BIT` consts | `linux/capability.h` bit numbers | PORTED (`caps::CAP_*_BIT`) |
| `src/caps.rs:269` `src/caps.rs:294` `CapSets` | effective/permitted/inheritable | PORTED (`caps::CapSets`) |
| `src/caps.rs:278` `src/caps.rs:279` `src/caps.rs:283` `src/caps.rs:290` `read_sets_via_capget` | thread sets via `capget`, fail-closed | PORTED (`caps::read_sets_via_capget`) |
| `src/caps.rs:320` `read_effective` | `/proc/self/status` effective set | PORTED (`caps::read_effective`) |
| `src/caps.rs:392` `src/caps.rs:393` `src/caps.rs:397` `src/caps.rs:404` `src/caps.rs:409` `src/caps.rs:412` `src/caps.rs:420` `src/caps.rs:427` `src/caps.rs:428` `drop_to_keep` | capget→mask→capset→ambient-clear, removes only | PORTED (`caps::drop_to_keep`) |
| `src/caps.rs:372` `src/caps.rs:380` `CapHeader`, `CapData` | `linux/capability.h` v3 layout | PORTED (private impl detail) |
| `src/uretprobe_hazard.rs:649` `src/uretprobe_hazard.rs:652` `parse_cap_eff` | byte-identical duplicate parser | OUT (procfs owns `CapEff` parsing; both duplicates delete at switch-over) |
| `src/caps.rs:325` `src/caps.rs:328` `parse_cap_eff` | private parse helper of `read_effective` | OUT (procfs owns the grammar; the helper deletes when the caller re-points at wave 3 step 0) |
| `src/attach/session.rs:872` post-setup shed read | `read_sets_via_capget()?` | SERVED (path swap) |
| `src/attach/session.rs:878` post-setup shed drop | `drop_to_keep(keep)?` | SERVED (path swap) |
| native-lane shed `src/inventory/setup.rs:1999` `src/inventory/setup.rs:2002` `src/inventory/setup.rs:2003` `src/inventory/setup.rs:2004` | capget read + conditional drop | SERVED (path swap) |
| `src/attach/member_stop/watchdog.rs:449` | `drop_to_keep(watchdog_keep_set(hides))` | SERVED (path swap; keep set stays) |
| `src/attach/cleanup_worker.rs:733` | `Arc::new(drop_to_keep)` shed hook | SERVED (path swap) |
| `src/attach/multi_host.rs:215` | `read_effective().unwrap_or(0)` for the denied line | SERVED (path swap) |
| `src/process_access.rs:83` `src/process_access.rs:84` `src/process_access.rs:85` `ptrace_held` | `CAP_SYS_PTRACE` in the live set | STAYS (3-line glue; re-points to the crate read at switch-over) |
| `src/main.rs:128` invoking snapshot | `read_effective()` before the startup drop | SERVED (path swap) |
| `src/doctor.rs:3046` `src/doctor.rs:3047` `src/doctor.rs:3048` denied-line expected detail | `read_effective`, binary, userns reads in the test mirror | TEST (expected-detail helper in doctor tests) |
| live-set check `src/inventory/setup.rs:1955` | `missing_for_live(read_effective()…)` | SERVED for the read (profile stays) |
| `src/doctor.rs:769` `src/doctor.rs:770` `src/doctor.rs:777` `read_cap_eff` | invoking snapshot, else `/proc` with `String` errors | STAYS (snapshot + `String` shell stay; parse core OUT→procfs) |
| `src/doctor.rs:153` `src/doctor.rs:154` `src/doctor.rs:157` `src/doctor.rs:159` `src/doctor.rs:160` local `CAP_SYS_*_BIT` + `CAP_BITS` table | duplicate bit numbers for `decode_caps` | SHAPE (numbers re-point to the crate consts; the diagnosis table stays) |
| `src/attach/member_stop/watchdog.rs:45` `src/attach/member_stop/watchdog.rs:48` `src/attach/member_stop/watchdog.rs:389` `src/attach/member_stop/watchdog.rs:391` `src/attach/member_stop/watchdog.rs:395` local `CAP_KILL`, `CAP_SYS_PTRACE` + keep set | duplicate bit numbers for the keep set | SHAPE (numbers re-point to the crate consts; the keep set stays) |
| `src/doctor.rs:759` `src/doctor.rs:760` `src/doctor.rs:966` `src/doctor.rs:980` `src/doctor.rs:1127` `src/doctor.rs:1154` `decode_caps` + admin-cover bit tests | mask → names; DaemonSet-cover masks | STAYS (diagnosis vocabulary) |
| `src/uretprobe_hazard.rs:610` `src/uretprobe_hazard.rs:618` `src/uretprobe_hazard.rs:619` `src/uretprobe_hazard.rs:634` `PrivilegeFacts::current` | status + ns-link + paranoid composition | STAYS (assessment policy; CapEff parse via procfs at switch-over) |
| `src/uretprobe_hazard.rs:133` `src/uretprobe_hazard.rs:142` `AssessmentContext::current` | thread-self status + ns-link composition | STAYS (rekey context policy; CapEff parse via procfs at switch-over) |
| `src/run/launch_env.rs:963` `src/run/launch_env.rs:968` `src/run/launch_env.rs:969` `src/run/launch_env.rs:1007` `src/run/launch_env.rs:1011` `src/run/launch_env.rs:1016` `src/run/launch_env.rs:1020` `src/run/launch_env.rs:1021` `src/run/launch_env.rs:1032` `src/run/launch_env.rs:1053` `harden_owned_child` | signal-safe child: no-new-privs, id drop, capset-zero, capget/getresuid verify | STAYS (verified child zeroing is not the keep-set shed; errno returns, no allocation) |
| `src/run/launch_env.rs:644` `src/run/launch_env.rs:651` `CapHeader`, `CapData` | second copy of the v3 layout | STAYS (acknowledged: FFI layout local to the signal-safe child path; unifying it buys no logic dedup) |
| `src/attach/post_setup_shed_tests.rs:20` `src/uretprobe_hazard.rs:2515` `src/uretprobe_hazard.rs:2537` `src/uretprobe_hazard.rs:2598` `src/uretprobe_hazard.rs:2623` `src/caps.rs:1110` `src/caps.rs:1116` `src/caps.rs:1180` `src/caps.rs:1187` `src/caps.rs:1196` `src/caps.rs:1206` `src/caps.rs:1326` `src/inventory/tests.rs:1678` `src/inventory/tests.rs:1679` | shed/rekey tests + the source-text guard pinning `drop_to_keep` | TEST (stays; the guard must learn the crate path at switch-over) |

## 6. Capability profiles and refusal text (all stay)

| Site | Reads/parses | Disposition |
|------|--------------|-------------|
| `src/caps.rs:68` `src/caps.rs:70` `src/caps.rs:75` `src/caps.rs:80` `src/caps.rs:85` `src/caps.rs:90` `MINIMAL_LIVE` | the minimal live set | STAYS (profile) |
| `src/caps.rs:97` `src/caps.rs:98` `minimal_live_mask` | the set as a mask | STAYS (profile) |
| `src/caps.rs:105` `src/caps.rs:106` `missing_for_live` | missing-set query | STAYS (profile) |
| `src/caps.rs:151` `src/caps.rs:155` `src/caps.rs:158` `LOAD_BITS`, `TARGET_READ_BITS`, `MAP_FILES_BITS` | per-operation bit groups | STAYS (profile) |
| `src/caps.rs:162` `src/caps.rs:163` `missing_in` | scoped missing query | STAYS (profile) |
| `src/caps.rs:113` `src/caps.rs:181` `needs_line` + use | per-capability remediation line | STAYS (message text) |
| `src/caps.rs:145` `src/caps.rs:146` `src/caps.rs:185` `setcap_command` + uses | the one-line `setcap` recipe | STAYS (message text) |
| `src/caps.rs:120` `src/caps.rs:121` `setcap_spec` | the capability list | STAYS (message text) |
| `src/caps.rs:131` `quote_binary` | shell-quote for the recipe | STAYS (message text) |
| `src/caps.rs:180` `src/caps.rs:202` `lacking_line` + use | the refusal clause | STAYS (message text) |
| `src/caps.rs:194` `lacking_note` | the stderr note, suppressed in child userns | STAYS (message text + policy) |
| `src/caps.rs:171` `current_binary` | recipe binary path | STAYS (message text) |
| `src/caps.rs:210` `src/caps.rs:212` `src/caps.rs:213` `src/caps.rs:217` `src/caps.rs:219` `note_lacking` | once-per-cap stderr note (+ `userns` + stderr glue) | STAYS (app glue) |
| `src/discovery/identity/file_proofs_keys.rs:370` `src/discovery/scan/witness.rs:885` `src/discovery/scan/bracket.rs:955` `src/process.rs:409` `src/process.rs:1145` `src/process/view_filesystem.rs:809` | `note_lacking` call sites | STAYS (app glue) |
| `src/caps.rs:248` `src/caps.rs:258` `src/caps.rs:260` `post_setup_keep` | shed-profile policy (pure bits; takes the crate `CapSets` at switch-over) | STAYS (profile) |
| `src/caps.rs:311` `post_setup_shed_needed` | shed-needed policy | STAYS (profile) |
| `src/caps.rs:458` `src/caps.rs:460` `src/caps.rs:461` `src/caps.rs:464` `src/caps.rs:485` `src/caps.rs:501` `src/caps.rs:512` `keep_mask_for_command` | `cli::Command`-coupled keep profiles | STAYS (profile) |
| `src/caps.rs:485` `run` ids line | `SETUID`/`SETGID`/`KILL` keep | STAYS (profile) |
| `src/caps.rs:530` `src/caps.rs:533` `sys_admin_fallback_bits` | narrow-grant fallback bits | STAYS (profile) |
| `src/caps.rs:555` `src/caps.rs:556` `src/caps.rs:557` `src/caps.rs:559` `keep_mask_for_command_in` | keep plus fallback | STAYS (profile) |
| `src/caps.rs:569` `src/caps.rs:570` `src/caps.rs:571` `src/caps.rs:572` `drop_unneeded_for_command` | startup drop entry | STAYS (app startup wiring) |
| `src/caps.rs:335` `src/caps.rs:336` `src/caps.rs:339` `src/caps.rs:340` `src/caps.rs:341` `src/caps.rs:345` `src/caps.rs:346` `src/caps.rs:347` invoking snapshot | doctor's pre-drop snapshot state | STAYS (app state) |
| `src/caps.rs:358` `src/caps.rs:365` snapshot test guard | test-only guard + clearer | TEST (stays) |
| `src/doctor.rs:184` `held` closure | `read_cap_eff` bit test | STAYS (doctor glue) |
| `src/doctor.rs:189` `src/doctor.rs:194` `src/doctor.rs:197` `src/doctor.rs:199` `held` bit-test uses | paranoid/yama held checks | STAYS (doctor glue) |
| `src/doctor.rs:717` `src/doctor.rs:720` `src/doctor.rs:734` `src/doctor.rs:738` paranoid texts | `CAP_SYS_ADMIN` message vocabulary | STAYS (message text) |
| `src/doctor.rs:1109` `src/doctor.rs:1161` file-learning texts | `CAP_SYS_ADMIN`/BPF mask message vocabulary | STAYS (message text) |
| `src/doctor.rs:941` `src/doctor.rs:1114` capabilities/file-learning rows | `read_cap_eff` + userns compositions | STAYS (doctor rows) |
| `src/doctor.rs:963` `src/doctor.rs:978` bit imports | `use crate::caps::{…_BIT}` | STAYS (imports of ported consts; no behavior) |
| `src/doctor.rs:969` `src/doctor.rs:981` mask expressions | admin-cover masks | STAYS (doctor glue) |
| `src/doctor.rs:1005` `src/doctor.rs:1007` `src/doctor.rs:1020` `src/doctor.rs:1021` `src/doctor.rs:1025` `src/doctor.rs:1083` `src/doctor.rs:1156` `src/doctor.rs:1174` `src/doctor.rs:1293` `src/doctor.rs:2045` | missing/setcap/recipe/needs consumers | STAYS (doctor rows) |
| `src/attach/multi_host.rs:173` `src/attach/multi_host.rs:181` `src/attach/multi_host.rs:191` `src/attach/multi_host.rs:197` `src/attach/multi_host.rs:215` `src/attach/multi_host.rs:223` | missing/needs/recipe/binary consumers + denied mask | STAYS (multi-host refusals; the `read_effective` input is SERVED per §5) |
| `src/uretprobe_hazard.rs:374` `src/uretprobe_hazard.rs:718` `src/uretprobe_hazard.rs:723` | load-refusal blame + recipe | STAYS (refusal text) |
| `src/inventory/setup.rs:1880` `src/inventory/setup.rs:1881` `src/inventory/setup.rs:1955` `src/inventory/setup.rs:2002` | live-set check + shed keep/needed | STAYS (profile; the reads/drop are SERVED per §5) |
| `src/main.rs:137` startup drop | `drop_unneeded_for_command(command)` | STAYS (app startup wiring) |
| `src/main.rs:130` invoking snapshot store | `set_invoking_effective(effective)` | STAYS (app startup wiring) |

## 7. User namespace

| Site | Reads/parses | Disposition |
|------|--------------|-------------|
| `src/userns.rs:25` `INIT_USER_NS_INODE` | `PROC_USER_INIT_INO` | PORTED (`userns::INIT_USER_NS_INODE`) |
| `src/userns.rs:49` `src/userns.rs:59` `src/userns.rs:61` `src/userns.rs:71` `src/userns.rs:81` `ObserverUserNs` + `label`, `as_bool`, `is_nested_proven` | the verdict type | PORTED (`userns::ObserverUserNs`; `label`/`is_nested_proven` have no production callers today and stay as the type's contract) |
| `src/userns.rs:107` `src/userns.rs:108` `parse_user_ns_link` | `user:[N]` grammar | OUT (procfs owns ns-link parsing; hostenv keeps no copy) |
| `src/userns.rs:94` `src/userns.rs:97` `src/userns.rs:98` `src/userns.rs:99` `src/userns.rs:100` `classify` decision arms | verdict from read/parse outcome | PORTED (`userns::classify_outcome`; escaper stays app-side, passed in) |
| `src/userns.rs:91` `classify` signature | composer over read + procfs parse + ported decision | SHAPE (composer until wave 3; parse re-points to procfs, decision calls the crate) |
| `src/userns.rs:117` `src/userns.rs:118` `read_own_userns_link` | reads `/proc/self/ns/user` | PORTED (`userns::read_own_userns_link`) |
| `src/userns.rs:123` `src/userns.rs:124` `src/userns.rs:125` `observer` | the process singleton | SHAPE (singleton + cache move at wave 3 step 0 with the procfs edge; app-side only until then) |
| `src/userns.rs:130` `in_init_user_ns` | `Option<bool>` query (one-line body delegates to the singleton) | SHAPE (moves with the singleton at wave 3 step 0) |
| `src/userns.rs:29` `src/userns.rs:37` `src/userns.rs:43` `CAUSE_CODE`, `CAUSE_LINE`, `NEXT_STEP` | the cause vocabulary | STAYS (message text; moves app-side with the cause vocabulary when `src/userns.rs` is replaced whole) |
| `src/uretprobe_hazard.rs:142` `src/uretprobe_hazard.rs:144` | `parse_user_ns_link` on the thread-self link | OUT (procfs serves the parse at switch-over) |
| `src/uretprobe_hazard.rs:635` | `classify(user_ns).as_bool()` in `PrivilegeFacts` | SHAPE (composes `classify_outcome` + procfs parse at switch-over) |
| `src/doctor.rs:206` `src/doctor.rs:529` `src/doctor.rs:532` `src/doctor.rs:535` `src/doctor.rs:536` `user_namespace_check` | row over `&ObserverUserNs` | SERVED (type re-point; cause text stays) |
| `src/doctor.rs:941` `src/doctor.rs:1021` `src/doctor.rs:1114` `src/caps.rs:225` `src/attach/multi_host.rs:224` `src/inventory/setup.rs:1960` | `in_init_user_ns()` consumers | SERVED (through the singleton; singleton moves at wave 3) |
| `src/doctor.rs:1079` `src/doctor.rs:2153` `src/doctor.rs:2341` `src/attach/multi_host.rs:170` | `CAUSE_*` consumers | STAYS (message text) |
| `src/doctor.rs:6148` `src/doctor.rs:6201` `src/attach/multi_host.rs:612` `src/attach/multi_host.rs:614` `src/attach/multi_host.rs:638` `src/inventory/tests.rs:1347` | cause-code assertions in tests | TEST (stays) |

## 8. `p11scope-discover` helper

| Site | Reads/parses | Disposition |
|------|--------------|-------------|
| `crates/discover/src/main.rs:25` `crates/discover/src/main.rs:32` `crates/discover/src/main.rs:385` `active_caps` + use | OR of Inh/Prm/Eff/Amb, fail-open `u64::MAX` | STAYS (drop-verification policy: 4-set OR + fail-open differs from the observer's effective-set read) |
| `crates/discover/src/main.rs:116` `crates/discover/src/main.rs:126` `crates/discover/src/main.rs:129` `crates/discover/src/main.rs:130` `crates/discover/src/main.rs:365` `clear_capabilities` + use | capset-zero + prctl ambient clear, `String` errors | STAYS (helper drop with helper errors; no capget, unlike `drop_to_keep`) |
| `crates/discover/src/main.rs:103` `crates/discover/src/main.rs:110` `crates/discover/src/main.rs:117` `crates/discover/src/main.rs:121` `CapHeader`, `CapData` | third copy of the v3 layout | STAYS (acknowledged: helper-local FFI layout) |
| `crates/discover/src/main.rs:158` `crates/discover/src/main.rs:159` `close_range_syscall` | close_range fast path | STAYS (helper-private close path) |
| `crates/discover/src/main.rs:166` `close_fd` | one-fd close with EBADF tolerance at use | STAYS (helper-private close path) |
| `crates/discover/src/main.rs:174` `crates/discover/src/main.rs:177` `crates/discover/src/main.rs:182` `crates/discover/src/main.rs:189` `crates/discover/src/main.rs:213` `collect_proc_fd_snapshot` | opendir/readdir fd enumeration with enumeration-fd completeness | STAYS (helper-private snapshot for closing, not census) |
| `crates/discover/src/main.rs:225` `crates/discover/src/main.rs:246` `close_inherited_descriptors_with` | close_range with snapshot fallback over injected seams | STAYS (helper-private close path) |
| `crates/discover/src/main.rs:261` `crates/discover/src/main.rs:262` `crates/discover/src/main.rs:263` `crates/discover/src/main.rs:264` `crates/discover/src/main.rs:265` `close_inherited_descriptors` | production wiring over `/proc/self/fd` | STAYS (helper-private close path) |
| `crates/discover/src/main.rs:334` | close call in the privilege drop | STAYS (helper-private close path) |
| `crates/discover/src/main.rs:290` `crates/discover/src/main.rs:291` env scrub list | `MALLOC_ARENA_MAX` etc. scrubbed | STAYS (helper env-scrub policy) |
| `crates/discover/src/isolation.rs:872` | `Threads:` from `/proc/self/status` | OUT (non-`Cap` status field; procfs lane owns status parsing, not the hostenv job) |

## 9. Security label

| Site | Reads/parses | Disposition |
|------|--------------|-------------|
| `src/process_access.rs:57` `parse_label` | first token; `:` disqualifies (SELinux) | PORTED (`label::parse_label`) |
| `src/process_access.rs:68` `is_unconfined` | `== "unconfined"` | PORTED (`label::is_unconfined`) |
| `src/process_access.rs:74` `src/process_access.rs:75` `src/process_access.rs:76` `src/process_access.rs:78` `own_label` | AppArmor attr file, generic behind it | PORTED (`label::own_label`) |
| `src/process_access.rs:92` `src/process_access.rs:100` `src/process_access.rs:101` `src/process_access.rs:102` `src/process_access.rs:116` `sample` | mem-probe sampling over injected readers | STAYS (confinement diagnosis policy) |
| `src/process_access.rs:122` `src/process_access.rs:124` `src/process_access.rs:126` `src/process_access.rs:128` `src/process_access.rs:131` `src/process_access.rs:138` `assess` | confinement verdict over one sample | STAYS (confinement diagnosis policy) |
| `src/process_access.rs:149` `live_has_maps` | maps-content gate | STAYS (sampling helper) |
| `src/process_access.rs:162` `live_open_mem` | mem-probe helper | STAYS (sampling helper) |
| `src/process_access.rs:168` `src/process_access.rs:169` `src/process_access.rs:171` `detect` | label + capability fast paths, then sample + assess | STAYS (confinement diagnosis policy) |
| `src/process_access.rs:40` `src/process_access.rs:47` `AccessSample`, `AccessBlock` | diagnosis types | STAYS (with their policy) |
| `src/process_access.rs:218` `src/process_access.rs:220` `src/process_access.rs:222` `src/process_access.rs:236` `src/process_access.rs:239` `src/process_access.rs:252` `check_row` | doctor rows (`doctor::Check`) | STAYS (doctor vocabulary) |
| `src/process_access.rs:257` `src/process_access.rs:258` `src/process_access.rs:259` `src/process_access.rs:263` `probe_check` | the live doctor probe | STAYS (doctor vocabulary) |
| `src/process_access.rs:185` `warn_once` | once-flag + stderr write | STAYS (process flag + message text) |
| `src/process_access.rs:195` `src/process_access.rs:197` `stderr_line` | the stderr line text | STAYS (message text) |
| `src/process_access.rs:204` `src/process_access.rs:214` `gap_reason` | the report gap text | STAYS (message text) |
| `src/process_access.rs:22` `src/process_access.rs:24` `src/process_access.rs:28` `src/process_access.rs:32` `src/process_access.rs:35` `CHECK_NAME`, `SAMPLE_*`, `MIN_ATTEMPTED`, `FIX` | bounds and fix text | STAYS (policy + text) |
| `src/discovery/engine/initial_plan.rs:75` `src/discovery/engine/initial_plan.rs:76` `src/discovery/engine/initial_plan.rs:78` `src/discovery/engine/initial_plan.rs:79` | `detect` + `warn_once` + gap consumers | SERVED (through the staying diagnosis) |
| `src/inspect_system/collect.rs:625` `src/inspect_system/collect.rs:627` | `detect` + `warn_once` | SERVED (through the staying diagnosis) |
| `src/inspect_system/collect.rs:792` `src/inspect_system/collect.rs:793` `src/inspect_system/collect.rs:812` `src/inspect_system/collect.rs:813` | gap subject/reason | STAYS (gap vocabulary) |
| `src/doctor.rs:989` `src/doctor.rs:1808` `src/doctor.rs:2232` | check/CHECK_NAME/FIX consumers | STAYS (doctor/gap vocabulary) |
| `src/inspect_system/assemble.rs:1343` `src/inspect_system/assemble.rs:1706` `src/inspect_system/assemble.rs:1711` | gap matchers + FIX use | STAYS (gap vocabulary) |
| `src/inspect_system.rs:578` | `CHECK_NAME` use in a gap-collection test fixture | TEST (test fixture) |

## 10. Allocator tuning

| Site | Reads/parses | Disposition |
|------|--------------|-------------|
| `src/allocator.rs:48` `src/allocator.rs:51` `MALLOC_ARENA_CAP`, `MALLOC_ARENA_ENV` | cap value + env override name | PORTED (`allocator::*`, verbatim) |
| `src/allocator.rs:55` `src/allocator.rs:109` `src/allocator.rs:111` `src/allocator.rs:113` `src/allocator.rs:119` `src/allocator.rs:121` `src/allocator.rs:124` `src/allocator.rs:133` `AllocatorTuning` | tuning verdict enum + constructions | PORTED (`allocator::AllocatorTuning`) |
| `src/allocator.rs:73` `src/allocator.rs:77` `src/allocator.rs:120` `decide_arena_cap` | pure apply/skip decision | PORTED (`allocator::decide_arena_cap`) |
| `src/allocator.rs:84` `src/allocator.rs:91` `set_arena_max` | `mallopt` on glibc | PORTED (private helper) |
| `src/allocator.rs:101` `src/allocator.rs:123` `arenas_supported` | glibc probe | PORTED (private helper) |
| `src/allocator.rs:109` `map_set_result` | fail-open mapping | PORTED (private helper) |
| `src/allocator.rs:119` `src/allocator.rs:126` `apply_allocator_tuning_for_env` | injected-env entry | PORTED (`allocator::apply_allocator_tuning_for_env`) |
| `src/allocator.rs:133` `src/allocator.rs:134` `apply_allocator_tuning` | real-env entry | PORTED (`allocator::apply_allocator_tuning`) |
| `src/main.rs:23` | `apply_allocator_tuning()` first in `main` | SERVED (path swap) |
| `src/inventory/pass.rs:29` `src/inventory/pass.rs:32` `src/inventory/pass.rs:37` `src/inventory/pass.rs:42` `reclaim_pass_heap`, `trim_pass_heap` | per-pass `malloc_trim` (glibc only) | STAYS (pass-boundary heap release is not the startup arena cap; single site, nothing to dedup) |
| `src/run/capture_profile.rs:606` `src/inventory/terminal.rs:563` `src/inventory/dashboard_run.rs:551` `src/inventory/dashboard_run.rs:594` | reclaim/trim call sites | STAYS (same) |

## 11. Test files (blanket)

Every test-only user below keeps working against the in-tree code until
the switch-over lane re-points it; none blocks this crate. Files group
by area; each bare path is a TEST blanket row for the checker's layer 5.

| Site | Reads/parses | Disposition |
|------|--------------|-------------|
| `src/fd_budget.rs` `src/caps.rs` `src/userns.rs` `src/process_access.rs` `src/allocator.rs` | inline unit tests incl. raise/count/tick/predicate twins and 512/512 children | TEST (inline spans; the 512/512 children need app `HandleTable` + fixtures and stay in-tree) |
| `src/process.rs:3554` `src/fanotify.rs:9114` | test-local getrlimit reads | TEST (inline spans) |
| `src/attach/counter_banks/tests.rs` `src/attach/counter_banks/tests/envelope_tests.rs` | M1.10 tests-out child: limit reads | TEST (blanket) |
| `src/metrics/counter_reader.rs:3354` `growth_fd_soft_floor` `src/metrics/counter_reader.rs:3361` `ensure_fd_budget_with` | test-cell floor + injected raise-if-short | TEST (inline spans) |
| `src/test_support/isolation.rs` | `FdLimitGuard` + isolation runner | TEST (whole file is `#[cfg(test)]`) |
| `src/attach/inventory/activation/privileged_tests.rs` | privileged cells read limits directly | TEST (blanket) |
| `src/discovery/engine_tests.rs` `src/discovery/identity.rs` | reserve twins, `opened_for_test` uses, handle-cap twins, rlimit children | TEST (blanket + inline spans; `opened_for_test` is served by `opened()`, S4) |
| `src/attach/inventory/capture/tests.rs` `src/attach/inventory/capture/privileged_tests.rs` | exhaustion receipt matrices | TEST (blanket) |
| `src/run.rs` `src/run/tests.rs` | rlimit children, EMFILE probes, cap assertions in tests | TEST (inline spans) |
| `src/doctor.rs` `src/uretprobe_hazard.rs` | setcap/profile twins, rekey twins, refusal matrices | TEST (inline spans) |
| `src/discovery/sweep_attribution_tests.rs` `src/discovery/inventory_workload_tests.rs` `src/discovery/confirm_shards_tests.rs` `src/discovery/kernel_identity_tests.rs` `src/discovery/retained_member_tests.rs` `src/discovery/pressure_native_tests.rs` `src/discovery/inventory_claims_tests.rs` `src/discovery/inventory_owner_tests.rs` `src/discovery/inventory_diagnostics_tests.rs` `src/discovery/cgroup_native_owner_tests.rs` `src/discovery/d4_ext4_cells.rs` `src/discovery/d4_overlay_cells.rs` `src/discovery/d4_population_cells.rs` `src/discovery/d4_zombie_cells.rs` `src/discovery/trace_system_seed_tests.rs` `src/discovery/carried_fix3_tests.rs` `src/discovery/native_binding_tests.rs` `src/discovery/publication_tests.rs` | discovery test cells touching fd/cap vocabulary | TEST (blanket) |
| `src/attach/instance_tests.rs` `src/attach/lifecycle_tests.rs` `src/attach/native_retirement_tests.rs` `src/attach/native_completion_tests.rs` `src/attach/joint_cells_native_tests.rs` `src/attach/cleanup_worker_concurrency_tests.rs` `src/attach/inventory/activation/tests.rs` `src/attach/inventory/activation/retirement_concurrency_tests.rs` `src/attach/inventory/privileged_tests.rs` `src/attach/selected_detailed/baseline_tests.rs` | attach test cells touching fd/cap vocabulary | TEST (blanket) |
| `src/inventory/capture_tests.rs` `src/inventory/output_tests.rs` `src/inventory/manifest_e2e_tests.rs` `src/inventory/semantics_tests.rs` `src/inventory/dashboard_tests.rs` `src/inventory/diff/compare_tests.rs` `src/inventory/diff/render_tests.rs` `src/inventory/edge_stream_tests.rs` `src/inventory/present_key_ops_tests.rs` | inventory test cells touching fd/cap vocabulary | TEST (blanket) |
| `src/scope/inventory_tests.rs` `src/caller_metadata/runtime_tests.rs` `src/history_tests.rs` `src/key_operation_tests.rs` `src/s1_tests.rs` `src/s1_tests/resource_probe.rs` `src/run/capture_loop_tests.rs` | misc test cells touching fd/cap vocabulary | TEST (blanket) |
| `src/semantic_capture/tests.rs` `src/semantic_capture/tests/custody_chain_tests/joint_audit_fanout.rs` `src/semantic_capture/tests/custody_chain_tests/joint_handoff.rs` `src/semantic_capture/tests/custody_chain_tests/owner_admission.rs` `src/semantic_capture/tests/custody_chain_tests/owner_admission/provider_bindings.rs` `src/semantics_objects/journal/root_proof_tests.rs` `src/semantics_objects/tests/raw_disposition_tests.rs` | semantics test cells touching fd/cap vocabulary | TEST (blanket) |
| `crates/discover/tests/cli.rs` `crates/ebpf-common/src/inventory_callers/entry/tests.rs` `crates/ebpf-common/src/object_capture/tests.rs` `crates/ebpf-common/src/object_wire/tests.rs` `crates/manifest/tests/elf.rs` | helper-crate test cells touching fd/cap vocabulary | TEST (blanket) |
| `crates/devtools/regroup/tests/common/mod.rs` `crates/devtools/regroup/tests/roundtrip.rs` | fixture-dir `read_dir` walks (generic directory verb, no fd semantics) | TEST (blanket) |
| `src/attach/identity_iter/tests.rs` | M1.1b tests-out child: probe-fd fixtures | TEST (blanket) |
| `src/attach/tests.rs` | M1.5 tests-out child: attach session tests | TEST (blanket) |
| `src/attach/post_setup_shed_tests.rs` | M1.5 tests-out child: post-setup shed tests | TEST (blanket) |
| `src/discovery/scan/tests.rs` | M1.9 tests-out child: scan tests | TEST (blanket) |
| `src/inventory/tests.rs` | M1.11 tests-out child: inventory tests | TEST (blanket) |
