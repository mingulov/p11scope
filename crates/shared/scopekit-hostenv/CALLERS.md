<!-- SPDX-License-Identifier: GPL-3.0-or-later -->
<!-- SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com> -->
# Caller inventory for `scopekit-hostenv`

Base: `85a4fb307` (v0.7.2 code). Line numbers are at that revision.

## Method

Generated mechanically, then classified by reading every site. Battery
(full commands in the lane report): `fd_budget::`, `raise_nofile`,
`EMFILE`/`ENFILE` (then narrowed to errno comparisons, excluding
`from_raw_os_error` test inputs), `caps::`, `CapEff`, `drop_to_keep`,
`read_effective`, `capget`/`capset`/`PR_CAP_AMBIENT`, `userns::`,
`process_access::`, `allocator::`, `open_fd_count`, `/proc/self/fd`,
`apparmor`, `attr/current`, `MALLOC_ARENA`, `mallopt`, `ns/user`,
`RLIMIT_NOFILE`/`rlimit`, `getrlimit`, `setrlimit`, `prlimit`,
`RLIM_INFINITY`, `M_ARENA_MAX`/`M_TRIM`/`malloc_trim`, plus follow-up
reads of every definition found (`FdSnapshot`, `SegmentPolicy`,
`PrivilegeFacts`, `read_cap_eff`, `active_caps`, `LeaseClass`, …).

Dispositions: **PORTED** (lives in this crate now); **SERVED** (stays in
place, calls the crate at switch-over — usually a one-line re-point);
**SHAPE** (served through a different shape — named); **STAYS** (app
policy, profile, verdict or message text, with reason); **OUT → lane**
(another lane owns it); **TEST** (test-only).

Rules applied throughout: pure consumers of an inventoried helper are
covered by the helper's row (not re-listed); doc comments, message
strings and gap texts get no row; uid/gid reads (`geteuid`,
`getresuid`, `setfsuid`, `getgroups`, dumpable), seccomp/paranoid/yama
reads and non-`Cap` status fields (`Threads:`, `VmHWM:`, `SigIgn:`)
are not capability-bit reads and get no row;
`/proc/self/fd/<N>` object paths and target-fd/proc-dir uses are not
own-table census and get no row; `crates/ebpf` and
`crates/ebpf-common` have no hostenv use. Test files share one blanket
row each.

## Serving shapes (no behaviour deltas)

Behaviour is identical everywhere; the crate differs from the in-tree
code in five serving shapes only, each pinned by a differential test:

| ID | What | Where the value lives |
|----|------|------------------------|
| S1 | `RaiseNofileOutcome.error` and the `raise_nofile_soft_with` closures carry `std::io::Error` instead of `String`. | `Display` text is byte-identical to the stored `String` (the in-tree code stored `io::Error::to_string()`); `nofile_startup_line` keeps formatting it in the app. |
| S2 | `FdReserveTick::breached`, `reserve_defers` and `reserve_defers_next_open` take `reserve: u64` as a parameter. | Reserves stay named constants in the app (design 6.5); the differential tests run the judgments at `FD_RESERVE = 128`. |
| S3 | `is_handle_exhaustion_error(&io::Error)` serves the two sites that hold an `io::Error` (`sink`, `bpf-multi`) over the one errno classifier. | Same match, same errnos; differential against both verbatim oracles. |
| S4 | `FdReserveTick::opened()` exposes the same-tick debit count. | Serves two app test assertions (`engine_tests.rs:62397,62464`); the in-tree `#[cfg(test)] opened_for_test` cannot serve downstream tests. |
| S5 | `read_nofile_limits()` factors the one `getrlimit` owner behind the raise and the census readers. | Same syscall, same order; serves the SHAPE census sites. |

No latent behaviour bugs were found in the ported logic; there is no
findings table. Two near-miss observations for the switch-over lane
(see the rows): the `process::raise_nofile` shape has no insane
`soft > hard` guard (kept verbatim as its own entry point), and
`counter_banks` maps an unrepresentable count overflow to `Budget`
while `open_fd_count_in` folds it into `None` (2⁶⁴ entries).

## 1. `RLIMIT_NOFILE` raise

| Site | Does | Disposition |
|------|------|-------------|
| `src/fd_budget.rs:89` `nofile_soft_target` | hard literally, `max` guards insane `soft > hard` | PORTED (`fd::nofile_soft_target`) |
| `src/fd_budget.rs:96` `RaiseNofileOutcome` | raised/previous/effective/hard/error | PORTED (`fd::RaiseNofileOutcome`, S1) |
| `src/fd_budget.rs:105` `raise_nofile_soft_with` | injected get/set raise | PORTED (`fd::raise_nofile_soft_with`, S1) |
| `src/fd_budget.rs:154` `raise_nofile_soft_to_hard` | the startup raise | PORTED (`fd::raise_nofile_soft_to_hard`) |
| `src/process.rs:2219` `raise_nofile` | best-effort raise, `usize` budget, no max guard, ia32 clamp | PORTED (`fd::raise_nofile`, own entry point: the insane-case branch differs) |
| `src/run.rs:3826` startup raise | `raise_nofile_soft_to_hard()` before the scan | SERVED (path swap) |
| `src/run.rs:3828` `nofile_startup_line` | the `-v` line over the outcome | STAYS (message text; takes the crate outcome at switch-over) |
| `src/process.rs:120` `Tracker::for_producer` | `let _ = raise_nofile()` before links burn fds | SERVED (path swap to `fd::raise_nofile`) |
| `src/attach.rs:7968` `Session::start` | `let _ = raise_nofile()` before the first link | SERVED (same) |
| `src/attach/selected_detailed.rs:1074` | `let _ = raise_nofile()` in selected prep | SERVED (same) |
| `src/attach/inventory/capture.rs:3478` | `raise_nofile()` feeds `fd_preflight` | SERVED (same) |
| `src/process.rs:94` `Tracker::new` | `raise_nofile().unwrap_or(RESERVED_FDS)` | TEST (only `#[cfg(test)]` constructor; same path swap) |
| `src/process.rs:37` `RESERVED_FDS = 64` | test-only pidfd reserve | TEST (stays with its constructor) |
| `src/metrics/counter_reader.rs:3301` `growth_fd_soft_floor` | test-cell soft floor arithmetic | TEST (stays) |
| `src/metrics/counter_reader.rs:3308` `ensure_fd_budget_with` | test-cell injected raise-if-short | TEST (stays) |
| `src/test_support/isolation.rs:137` `FdLimitGuard` | test-only guarded limit changes | TEST (stays; raw syscalls are fine in test support) |
| `src/attach/inventory/activation/privileged_tests.rs:1918,6063` | privileged cells read limits directly | TEST (stays) |
| `src/attach/counter_banks.rs:9451,11692` | tests read limits directly | TEST (stays) |
| `src/process.rs:3459` test `soft_limit()` | test-local getrlimit | TEST (stays) |
| `src/fanotify.rs:9113` test floor read | test-local getrlimit | TEST (stays) |

## 2. Own-table fd census and headroom

| Site | Does | Disposition |
|------|------|-------------|
| `src/fd_budget.rs:208` `fd_reserve_breached` | `soft - open < reserve`, saturating | PORTED (`fd::fd_reserve_breached`) |
| `src/fd_budget.rs:215` `open_fd_count_in` | count a dir, `None` on failure, conservative (enum fd listed) | PORTED (`fd::open_fd_count_in`) |
| `src/fd_budget.rs:229` `FdReserveTick` | from_counts/sample/sample_in/note_opened/note_opened_n/note_mount_table_park | PORTED (`fd::FdReserveTick`; judgments take reserve, S2; `opened()` getter, S4) |
| `src/fd_budget.rs:312` `reserve_defers` | fail-open breach judgment | PORTED (`fd::reserve_defers`, S2) |
| `src/fd_budget.rs:324` `reserve_defers_next_open` | per-open projection, saturating, fail-open | PORTED (`fd::reserve_defers_next_open`, S2) |
| `src/fd_budget.rs:352` `claim_unreadable_report` | once-only claim over a caller slot | PORTED (`fd::claim_unreadable_report`) |
| `src/fd_budget.rs:18` `FD_RESERVE = 128` | the capture reserve | STAYS (reserve constant in the app) |
| `src/fd_budget.rs:347,357` `UNREADABLE_REPORTED` + `note_unreadable_reported` | the process-wide once flag | STAYS (3-line wrapper over the crate claim + app text) |
| `src/fd_budget.rs:339,343` `UNREADABLE_SUBJECT/REASON` | the blind-guard report text | STAYS (message text) |
| `src/discovery/engine.rs:10748,38551` | sample the tick, file the unreadable gap once | SERVED (path swap; gap text stays) |
| `src/discovery/engine.rs:10780,38615` | `reserve_defers` per-tick gate | SHAPE (pass `FD_RESERVE`, S2) |
| `src/discovery/engine.rs:10890,11073,38779,38900` | `note_opened`/`note_opened_n` debits | SERVED (path swap) |
| `src/discovery/engine.rs:9088` | `note_mount_table_park` debit | SERVED (path swap) |
| `src/discovery/engine.rs:8605,8905,19733` | `Option<&mut FdReserveTick>` plumbing | SERVED (type re-point) |
| `src/discovery/identity.rs:12148,12170,12195,12227` | `Option<&FdReserveTick>` params | SERVED (type re-point) |
| `src/discovery/identity.rs:12324` | `reserve_defers_next_open` per-open stop | SHAPE (pass `FD_RESERVE`, S2) |
| `src/attach/counter_banks.rs:1068` `FdLimit`/`FdSnapshot` | Finite/Unlimited + observed open | SHAPE (shell stays for `BankRefusal`; reads via `read_nofile_limits` + `open_fd_count_in`, S5; overflow→`Budget` vs `None` note above) |
| `src/attach/counter_banks.rs:1079` `check_fd_headroom_with` | required+observed vs soft → `BudgetExhausted{resource, needed, available}` | STAYS (bank refusal policy over the served snapshot) |
| `src/attach/counter_banks.rs:1102` `read_fd_snapshot` | getrlimit + `/proc/self/fd` count, `RLIM_INFINITY` → Unlimited | SHAPE (as above; the `RLIM_INFINITY` rule stays) |
| `src/attach/counter_banks.rs:3899,3012,4919,5141` | snapshot/headroom consumers | SERVED (through the reshaped reader) |
| `src/attach/inventory/capture.rs:273` `fds_in_use` | read_dir count minus the listing fd | SHAPE (crate count + app-side minus-one: its convention differs from the conservative count) |
| `src/attach/inventory/capture.rs:122` `FD_RESERVE = 64` | the attach preflight reserve | STAYS (reserve constant) |
| `src/attach/inventory/capture.rs:243` `fd_preflight` | links+3+reserve vs free, `CaptureCapacityLimited("fds")` | STAYS (attach preflight policy + text; inputs served) |
| `src/discovery/sweep_attribution.rs:1280` `SegmentPolicy::try_snapshot` | bounded census (time + 64k entries) | SHAPE (limit+count via S5 primitives; minus-one, `FD_RESERVE = 64`, `FD_CENSUS_*`, `IMMEDIATE_FDS`, policy math stay) |
| `src/discovery/sweep_attribution.rs:1337` `SegmentPolicy::snapshot` | quiescent census, minus-one, checked_sub | SHAPE (same) |
| `src/discovery/sweep_attribution.rs:1246` `census_allowance` | pure bounded-count math | STAYS (sweep policy) |
| `src/discovery/sweep_attribution.rs:1377` `LeaseClass`/`ReservationOwner`/`FdLease`/`IoResources` | sweep confirmation leases | STAYS (observer confirmation policy, not the fd-reserve job) |
| `src/capacity.rs:2729` `T7_ENVELOPE_RESERVE_FDS = 64` | boundary-cell reserve | STAYS (test-cell reserve) |
| `src/capacity.rs:2746` `t7_boundary_preflight` | pure arithmetic gate over soft/open params | STAYS (test-cell policy; takes served values) |
| `src/run.rs:1692` `open_own_fd_enumeration` | child-side fd enum, sacrificial close on dense EMFILE, prlimit64 | STAYS (signal-safe child close path; deliberate EMFILE-only check, see §4) |
| `src/run.rs:1849` `close_sweep_range` | prlimit64-bounded close sweep | STAYS (same path) |
| `src/run.rs:1754` `close_enumerated_range` | getdents close range | STAYS (same path) |
| `src/discovery/inventory_workload.rs:423,454,521` `count_fds`/`count_owned_pidfds`/opendir census | harness leak deltas | TEST (stays) |
| `src/doctor.rs:4795`, `src/fanotify.rs:7082`, `src/scope/inventory_cgroup.rs:1355,1559,1740` | bpf/fanotify/owned-fd leak counters | TEST (stays) |
| `*_tests.rs`, `engine_tests.rs`, `identity.rs` 33xxx-34xxx fd tests | reserve twins, 512/512 children, FD arithmetic | TEST (blanket; keep running in-tree until switch-over) |

## 3. Library-handle budget predicates

| Site | Does | Disposition |
|------|------|-------------|
| `src/fd_budget.rs:33` `library_handle_budget_exhausted` | `held >= cap` | PORTED (`fd::library_handle_budget_exhausted`) |
| `src/fd_budget.rs:45` `library_handle_budget_defers_next_new` | saturating tick+scan vs cap | PORTED (`fd::library_handle_budget_defers_next_new`) |
| `src/fd_budget.rs:28` `MAX_CONCURRENT_LIBRARY_HANDLES = 1000` | the concurrent cap | STAYS (reserve constant) |
| `src/fd_budget.rs:55,59,60,64,67,69,75` subject + 6 reason strings | deferral gap vocabulary | STAYS (message text) |
| `src/discovery/handle_table.rs:292,294,486,490` | gate on `exhausted(len, limit)` | SERVED (path swap) |
| `src/discovery/handle_table.rs:452` | gate on `defers_next_new` | SERVED (path swap) |
| `src/discovery/engine.rs:10801,38634` | admission gates | SERVED (path swap) |
| `src/discovery/engine.rs:15984` | `HandleTable::new(MAX_…)` | STAYS (reserve constant) |
| `src/discovery/engine.rs:10811,11009,11024,28645,35851,38554,38646,38865,38880` + `src/discovery/identity.rs:10802` | gap subject/reason uses and matches | STAYS (message text) |

## 4. Handle-exhaustion classifier and remedy text

| Site | Does | Disposition |
|------|------|-------------|
| `src/fd_budget.rs:82` `is_handle_exhaustion_errno` | `EMFILE \|\| ENFILE` | PORTED (`fd::is_handle_exhaustion_errno`) |
| `src/sink.rs:673` `is_fd_exhaustion(&io::Error)` | same match over `raw_os_error` | PORTED via `fd::is_handle_exhaustion_error` (S3) |
| `crates/bpf-multi/src/lib.rs:298` `is_exhaustion_err(&io::Error)` | same match ("keep the two in sync") | PORTED via `fd::is_handle_exhaustion_error` (S3; kills the sync comment) |
| `src/attach.rs:5513` `is_fd_exhaustion(&anyhow::Error)` | anyhow-chain bottom-out test | STAYS (`anyhow` is forbidden in the crate; errno core re-points at switch-over) |
| `src/attach.rs:5529` `attach_chain_errno` | first io errno in the chain | STAYS (anyhow shape) |
| `src/attach.rs:5079,5154,5732,5781,5850` | `== Some(ENFILE)` table-naming splits | STAYS (attach summary policy: which table to name) |
| `src/attach.rs:4957,4962,5360` `exhaustion_remedy` + summaries | EMFILE→ulimit remedy, ENFILE→system-table note | STAYS (attach message text, byte-pinned) |
| `src/attach.rs:4967` `unfinished_after_exhaustion` | per-slot exhaustion failure | STAYS (attach text) |
| `src/attach/inventory/capture.rs:2207,2763,2828` | `is_fd_exhaustion` deferral arms | SERVED (through the staying attach classifier) |
| `src/attach/inventory/capture.rs:825` + `src/inventory/capture.rs:1091` | `fd_exhausted` flag plumbing | STAYS (capture policy flag) |
| `src/run.rs:1702` `last_errno() != EMFILE` | child enum fails unless EMFILE-shaped | STAYS (deliberate EMFILE-only check in the signal-safe child path; the crate's EMFILE\|ENFILE classifier would change it) |
| `src/capacity.rs:2773` `t7_is_envelope_exhaustion` | message-text matcher | STAYS (test-cell text matcher) |
| `src/discovery/loader_outcome.rs:141` `OBSERVER_RESOURCE_MARKERS` | `(os error 23/24)` + text markers | STAYS (helper-protocol fatal markers) |
| `src/fanotify.rs:7416` group-read errno table | EMFILE/ENFILE → `Failed` | STAYS (fanotify outcome policy; row in a test table) |
| `src/attach/multi_host.rs`, `src/attach/identity_iter.rs:7650`, `src/process/view_filesystem.rs:1587`, `src/doctor.rs:3122`, `src/discovery/identity.rs:34947`, `*_tests.rs` EMFILE rows | refusal-matrix/test inputs | TEST (blanket) |

## 5. Capability bits: read and drop

| Site | Does | Disposition |
|------|------|-------------|
| `src/caps.rs:17-49` 13 `CAP_*_BIT` consts | `linux/capability.h` bit numbers | PORTED (`caps::CAP_*_BIT`) |
| `src/caps.rs:268` `CapSets` | effective/permitted/inheritable | PORTED (`caps::CapSets`) |
| `src/caps.rs:278` `read_sets_via_capget` | thread sets via `capget`, fail-closed | PORTED (`caps::read_sets_via_capget`) |
| `src/caps.rs:325` `parse_cap_eff` | first `CapEff:` hex value | PORTED (`caps::parse_cap_eff`, now public) |
| `src/caps.rs:320` `read_effective` | `/proc/self/status` effective set | PORTED (`caps::read_effective`) |
| `src/caps.rs:392` `drop_to_keep` | capget→mask→capset→ambient-clear, removes only | PORTED (`caps::drop_to_keep`) |
| `src/caps.rs:372,380` `CapHeader`/`CapData` | `linux/capability.h` v3 layout | PORTED (private impl detail) |
| `src/uretprobe_hazard.rs:649` `parse_cap_eff` | byte-identical duplicate parser | PORTED (served by `caps::parse_cap_eff`; the duplicate deletes at switch-over) |
| `src/attach.rs:12733` post-setup shed read | `read_sets_via_capget()?` | SERVED (path swap) |
| `src/attach.rs:12739` post-setup shed drop | `drop_to_keep(keep)?` | SERVED (path swap) |
| `src/inventory/mod.rs:9336,9341` native-lane shed | capget read + conditional drop | SERVED (path swap) |
| `src/attach/member_stop/watchdog.rs:373` | `drop_to_keep(watchdog_keep_set(hides))` | SERVED (path swap; keep set stays) |
| `src/attach/cleanup_worker.rs:733` | `Arc::new(drop_to_keep)` shed hook | SERVED (path swap) |
| `src/attach/multi_host.rs:215` | `read_effective().unwrap_or(0)` for the denied line | SERVED (path swap) |
| `src/process_access.rs:84` `ptrace_held` | `CAP_SYS_PTRACE` in the live set | STAYS (3-line glue; re-points to the crate read at switch-over) |
| `src/main.rs:128` invoking snapshot | `read_effective()` before the startup drop | SERVED (path swap) |
| `src/doctor.rs:3046` denied-line mask | `read_effective().unwrap_or(0)` | SERVED (path swap) |
| `src/inventory/mod.rs:9292` live-set check | `missing_for_live(read_effective()…)` | SERVED for the read (profile stays) |
| `src/doctor.rs:769` `read_cap_eff` | invoking snapshot, else `/proc` with `String` errors | SHAPE (snapshot + `String` errors stay; parse core via `caps::parse_cap_eff`) |
| `src/doctor.rs:153,154` local `CAP_SYS_*_BIT` + `:157` `CAP_BITS` table | duplicate bit numbers for `decode_caps` | SHAPE (numbers re-point to the crate consts; the diagnosis table stays) |
| `src/attach/member_stop/watchdog.rs:45,48` local `CAP_KILL`/`CAP_SYS_PTRACE` | duplicate bit numbers for the keep set | SHAPE (numbers re-point to the crate consts; the keep set stays) |
| `src/doctor.rs:760` `decode_caps` | mask → names over `CAP_BITS` | STAYS (diagnosis vocabulary) |
| `src/uretprobe_hazard.rs:610` `PrivilegeFacts::current` | status + ns-link + paranoid composition | STAYS (assessment policy; parse via the crate) |
| `src/uretprobe_hazard.rs:133` `AssessmentContext::current` | thread-self status + ns-link composition | STAYS (rekey context policy; parse via the crate) |
| `src/run.rs:1876` `harden_owned_child` | signal-safe child: no-new-privs, id drop, capset-zero, capget/getresuid verify | STAYS (verified child zeroing ≠ keep-set shed; errno returns, no allocation) |
| `src/run.rs:1557,1564` `CapHeader`/`CapData` | second copy of the v3 layout | STAYS (acknowledged: FFI layout local to the signal-safe child path; unifying it buys no logic dedup) |
| `crates/discover` — see §8 | helper drop + verification | STAYS/SHAPE (see §8) |
| `src/attach.rs:12764`, `src/uretprobe_hazard.rs:2515,2537,2598,2623`, `src/caps.rs` fork tests, `src/inventory/mod.rs:14060` shed guard | shed/rekey tests + the source-text guard pinning `drop_to_keep` | TEST (stays; the guard must learn the crate path at switch-over) |

## 6. Capability profiles and refusal text (all stay)

| Site | Does |
|------|------|
| `src/caps.rs:68` `MINIMAL_LIVE` + `:97` `minimal_live_mask` + `:105` `missing_for_live` + `:162` `missing_in` | the minimal live set and its missing-queries |
| `src/caps.rs:151,155,158` `LOAD_BITS`/`TARGET_READ_BITS`/`MAP_FILES_BITS` | per-operation bit groups |
| `src/caps.rs:113,145,180,194` `needs_line`/`setcap_command`/`lacking_line`/`lacking_note` (+ private `setcap_spec`, `quote_binary`) | refusal lines and the setcap recipe |
| `src/caps.rs:171` `current_binary` | recipe binary path |
| `src/caps.rs:210` `note_lacking` | once-per-cap stderr note (+ `userns` + stderr glue) |
| `src/caps.rs:248,311` `post_setup_keep`/`post_setup_shed_needed` | shed-profile policy (pure bits; takes the crate `CapSets` at switch-over) |
| `src/caps.rs:458,530,555,569` `keep_mask_for_command*`/`sys_admin_fallback_bits`/`drop_unneeded_for_command` | `cli::Command`-coupled keep profiles |
| `src/caps.rs:335,339,345,358,365` invoking snapshot + test guard | doctor's pre-drop snapshot state |
| `src/doctor.rs:184,770,941,963,1005,1025,1072,1083,1114,1156,1174,1293,2045` + `src/attach/multi_host.rs:170,181,191,197,223` + `src/uretprobe_hazard.rs:374,718,723` + `src/inventory/mod.rs:9297,9339` | profile/text consumers (doctor rows, multi-host refusals, load-refusal blame, inventory shed) |
| `src/attach.rs:7580` `UNSUPPORTED_ENV_HINT` | minimal-set name list in hint text |

## 7. User namespace

| Site | Does | Disposition |
|------|------|-------------|
| `src/userns.rs:25` `INIT_USER_NS_INODE` | `PROC_USER_INIT_INO` | PORTED (`userns::INIT_USER_NS_INODE`) |
| `src/userns.rs:107` `parse_user_ns_link` | `user:[N]` grammar | PORTED (`userns::parse_user_ns_link`) |
| `src/userns.rs:49` `ObserverUserNs` + `label`/`as_bool`/`is_nested_proven` | the verdict type | PORTED (`userns::ObserverUserNs`; `label`/`is_nested_proven` have no production callers today and stay as the type's contract) |
| `src/userns.rs:91` `classify` | verdict + evidence strings via `render::escape_controls` | STAYS (evidence formatting is message text; parse call re-points at switch-over) |
| `src/userns.rs:117,123,132` `read_own_userns_link`/`observer`/`in_init_user_ns` | the process singleton | STAYS (observer singleton over the staying `classify`) |
| `src/userns.rs:29,37,43` `CAUSE_CODE`/`CAUSE_LINE`/`NEXT_STEP` | the cause vocabulary | STAYS (message text) |
| `src/uretprobe_hazard.rs:142` | `parse_user_ns_link` on the thread-self link | SERVED (path swap) |
| `src/uretprobe_hazard.rs:635` | `classify(user_ns).as_bool()` in `PrivilegeFacts` | SERVED (through the staying `classify`) |
| `src/doctor.rs:206,529` `user_namespace_check` | row over `&ObserverUserNs` | SERVED (type re-point; cause text stays) |
| `src/doctor.rs:941,1021,1114,3048` + `src/caps.rs:225` + `src/attach/multi_host.rs:224` + `src/inventory/mod.rs:9297` | `in_init_user_ns()` consumers | SERVED (through the staying singleton) |
| `src/doctor.rs:1079,2153,2341`, `src/attach/multi_host.rs:170`, tests | `CAUSE_*` consumers | STAYS (message text) |

## 8. `p11scope-discover` helper

| Site | Does | Disposition |
|------|------|-------------|
| `crates/discover/src/main.rs:25` `active_caps` | OR of Inh/Prm/Eff/Amb, fail-open `u64::MAX` | STAYS (drop-verification policy: 4-set OR + fail-open differs from the observer's effective-set read) |
| `crates/discover/src/main.rs:116` `clear_capabilities` | capset-zero + prctl ambient clear, `String` errors | STAYS (helper drop with helper errors; no capget, unlike `drop_to_keep`) |
| `crates/discover/src/main.rs:103,110` `CapHeader`/`CapData` | third copy of the v3 layout | STAYS (acknowledged: helper-local FFI layout) |
| `crates/discover/src/main.rs:290` env scrub list | `MALLOC_ARENA_MAX` etc. scrubbed | STAYS (helper env-scrub policy) |
| `crates/discover/src/isolation.rs:872` | `Threads:` from `/proc/self/status` | OUT → procfs (non-`Cap` status field, not the hostenv job) |

## 9. Security label

| Site | Does | Disposition |
|------|------|-------------|
| `src/process_access.rs:57` `parse_label` | first token; `:` disqualifies (SELinux) | PORTED (`label::parse_label`) |
| `src/process_access.rs:68` `is_unconfined` | `== "unconfined"` | PORTED (`label::is_unconfined`) |
| `src/process_access.rs:74` `own_label` | AppArmor attr file, generic behind it | PORTED (`label::own_label`) |
| `src/process_access.rs:92,122,168` `sample`/`assess`/`detect` (+ private `live_has_maps`, `live_open_mem`) | mem-probe sampling and the confinement verdict | STAYS (confinement diagnosis policy) |
| `src/process_access.rs:39,46` `AccessSample`/`AccessBlock` | diagnosis types | STAYS (with their policy) |
| `src/process_access.rs:218,257` `check_row`/`probe_check` | doctor rows (`doctor::Check`) | STAYS (doctor vocabulary) |
| `src/process_access.rs:185,195,204` `warn_once`/`stderr_line`/`gap_reason` | once-flag + report texts | STAYS (message text + process flag) |
| `src/process_access.rs:22,24,28,32,35` `CHECK_NAME`/`SAMPLE_*`/`MIN_ATTEMPTED`/`FIX` | bounds and fix text | STAYS (policy + text) |
| `src/discovery/engine.rs:10634` + `src/inspect_system.rs:780` | `detect` + `warn_once` + gap consumers | SERVED (through the staying diagnosis) |
| `src/doctor.rs:989,1808,2232`, `src/inspect_system.rs:958,3250,3608,3613,6288` | check/CHECK_NAME/FIX consumers | STAYS (doctor/gap vocabulary) |

## 10. Allocator tuning

| Site | Does | Disposition |
|------|------|-------------|
| `src/allocator.rs` (whole file) | `MALLOC_ARENA_CAP`/`MALLOC_ARENA_ENV`, `AllocatorTuning`, `decide_arena_cap`, `set_arena_max`, `arenas_supported`, `map_set_result`, `apply_allocator_tuning_for_env`, `apply_allocator_tuning` | PORTED (`allocator::*`, verbatim incl. private helpers) |
| `src/main.rs:23` | `apply_allocator_tuning()` first in `main` | SERVED (path swap) |
| `src/inventory/mod.rs:1473,1480` `reclaim_pass_heap`/`trim_pass_heap` | per-pass `malloc_trim` (glibc only) | STAYS (pass-boundary heap release ≠ startup arena cap; single site, nothing to dedup) |

## 11. Test files (blanket)

Every test-only user below keeps working against the in-tree code until
the switch-over lane re-points it; none blocks this crate.

| File | Uses |
|------|------|
| `src/fd_budget.rs` inline tests | raise/count/tick/predicate twins; 512/512 children need app `HandleTable` + fixtures (not portable; mechanics covered here) |
| `src/caps.rs` inline tests | profile twins, fork-drop twins, snapshot twins |
| `src/userns.rs`, `src/process_access.rs`, `src/allocator.rs` inline tests | corpus vectors transcribed into `tests/differential_*` |
| `src/discovery/engine_tests.rs` (fd, caps refs) | reserve twins, `opened_for_test` ×2 (served by `opened()`, S4), handle-cap twins |
| `src/discovery/identity.rs` 33xxx–34xxx + `src/run.rs` 18xxx + `src/attach/*tests*` + `src/doctor.rs` 3xxx–6xxx + `src/uretprobe_hazard.rs` 18xx–26xx | rlimit children, EMFILE matrices, setcap/profile twins, rekey twins |
| `crates/bpf-multi` tests | exhaustion bisect vectors (served by S3 at switch-over) |
