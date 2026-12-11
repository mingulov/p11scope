<!-- SPDX-License-Identifier: GPL-3.0-or-later -->
<!-- SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com> -->
# scopekit-credit callers

Every place in `src/` and `crates/` at base `656260c35` (post-M1 tree)
that does this crate's job today: work allowances, the 64-unit stride,
permit-gated I/O, and whole-table walks. Line numbers are from that
base; the application keeps using its current code until the later
switch-over. Differential corpora are backed by the independent
in-tree oracle (see `ORACLE.md`); every guard maps to a killing test
(see `MUTATION.md`). Every file below names the module that holds the
item at this base (`anchors.tsv` + `scripts/check_anchors.py` fail when
a row names a file without its item).

Reading guide: §1–§4 are served directly (pre-debit, post-debit,
stride, permit). §5 lists the future metered-table families the
wave-3 census will sort. §6 needs a different shape (the crate must
not serve these). §7 lists uncharged-today sites for `Credit::debt`.
§8 proves every public item has a caller. §9 records the deliberate
deltas from in-tree check orders.

Conventions: "allowance" is the site's own number (kept at
switch-over); "verdicts identical" means the ported call reaches the
same admit/refuse on every input.

## 1. Pre-debit allowances → `Credit::try_unit` / `try_units`

| # | In-tree site | What it needs | Maps to |
|---|---|---|---|
| 1.1 | `src/semantics_objects/journal/reservations.rs:246` `LeafBudget { remaining, spent }`: `new(budget)` (`:252`), `try_charge` (`:262`, false past zero, no charge), `try_charge_n` (`:279`, all-or-nothing), `spent`/`remaining` (`:288-294`) | The model pre-debit gate: charge before the read; a refusal means yield without loading. `usize` units, no deadline | `Credit::units` / `try_unit` / `try_units` / `spent` / `remaining`, verdicts identical. Differential D1 |
| 1.2 | `src/semantics_objects/credit.rs:32` `Credit::slice(cap, budget)` + `pay() -> Option<Paid>` (`:68`): dual-debits the slice (`cap.min(*budget)`) and the caller's `&mut usize` service budget, saturating; sealed one-unit `Paid` tokens consumed by leaf accessors; test-only `spent_here` | Slice cap plus service-budget lockstep; unpayable reads must not compile. Name clash noted: this `Credit` is recovered-slice credit, not the work credit | `Credit::units(min(cap, budget))` per slice; the caller harvests `spent()` back into its service budget (`saturating_sub`), which reproduces the lockstep. `Paid` becomes `IoPermit`. Differential D2; corpus includes the `budget=3/cap=64` and `budget=100/cap=2` unit vectors |
| 1.3 | `src/semantics_objects/journal/taint.rs:507` `drain_taint_overflow_slice(budget: &mut usize)` and `src/semantics_objects/journal/settle.rs:1847` `recover_scoped_slice(..., budget: &mut usize)`: `Credit::slice(SCOPED_RECOVERY_SLICE, budget)` (`SCOPED_RECOVERY_SLICE = 64`, `journal/ingest.rs:724`), `let Some(paid) = credit.pay() else { harvest; return false }` | 64-unit recovery slices drawn from the service budget; test harvest of every debited unit | Same as 1.2; the harvest reads `spent()`. Recovery cursors (`recovery_cursor.rs`, `journal/leaves.rs`, `state/leaves.rs`) take `&mut Credit` instead of `&mut Credit<'_>` and `IoPermit` instead of `Paid` |
| 1.4 | `src/discovery/caller_registry/instance_input/staged_disposal.rs:290` `poll_staged_disposal(ledger, budget: usize) -> (bool, usize)` (`:305` `LeafBudget::new(budget)`, `:307-310` remaining-gated yield returning `(false, spent)`, `:315`/`:373` `try_charge`) | By-value budget wrapped in a gate; returns units spent (`spent <= budget`) | Same as 1.1; `spent()` feeds the return. Called from `inventory_coordinator.rs:3857` |
| 1.5 | `src/semantics_edge.rs:2498` `poll_invalidation_step(budget: &mut LeafBudget)`, `:2790` `poll_retire_step`, `:3505` `poll_pending_admission_step`; `try_charge_n(2)` atomic pairs (`:2507`, `:2866`, `:3693`, `:3742`); `remaining() == 0` yield polls (`:2543` + 9 more) | Pass-down gate shared across invalidation/retire/admission cursors; atomic 2-unit regions (visit+terminal); zero-remaining polls | `&mut Credit` pass-down; `try_units(2)`; `remaining()`. `EdgeInvalidationCursor` (`:1097`), `EdgeRetireCursor` (`:1176`), `PendingAdmissionCursor` (`:1261`) keep their resume state |
| 1.6 | `src/semantics_objects/journal/ledger.rs:873` `gate.try_charge_n(COMMIT_LINK_LEAVES)` (`COMMIT_LINK_LEAVES = 2`, `ledger.rs:38`); `src/semantics_key_use.rs:5622` `gate.try_charge_n(HEAD_OBSERVE_RESERVE)` (`HEAD_WORST = 56`, `HEAD_OBSERVE_RESERVE = 55`, `semantics_key_use.rs:5319-5323`) | Atomic-region reserves with pinned worst cases | `try_units(2)` / `try_units(55)`; the worst-case pins stay at the sites |
| 1.7 | `src/attach/inventory/capture.rs:2067` `InfoRetryBudget { remaining, deadline, now: &mut dyn FnMut() -> Instant }`: `new` (`:2074`, `remaining = INFO_RETURN_RETRY_PER_EXTEND = 64`); `poll` (`:2084`, always samples, `now < deadline && remaining > 0`); `charge` (`:2088`, post-gate `-= 1`); `visit` (`:2096`, units-first, skips the sample once spent); `window_open` (`:2110`, clock only); `spent` (`:2115`) | Injected clock; two deliberate gate orders (table-pinned); visit allowance separate from the window check for native work | `Credit::units_on(64, clock).with_deadline(..)`; `poll` → `available()` (ONE sample-count delta: time-first vs canonical units-first, §9); `charge` → `spend_after(1)`; `visit` → `try_unit()` (identical incl. samples); `window_open` → `within_deadline()`; `spent()` identical. Differential D3. User: `retry_info_returns` (`:2128`) |
| 1.8 | `src/attach/inventory/activation.rs:623` `ScrubBudget { ops_remaining: u64, deadline, now: F }`: `per_poll` (`:631`, `INFO_SCRUB_OPS_PER_POLL = 257`); `expired` (`:639`, `now >= deadline`); call pattern `if ops == 0 \|\| expired() { yield }` then `-= 1` (`:738-932`, 6 sites); `INFO_SCRUB_BATCH = 64` rows per step (`:606`) | Injected clock; units-first short-circuit; u64 op count; 64-row batch | `Credit::units_on(257, clock).with_deadline(..)` + `try_unit()` (identical incl. samples); rows via `STRIDE`. Differential D4 |
| 1.9 | `src/process/leader_exit.rs:22` `LeaderExitReadBudget { remaining: u32, deadline }`: `spend(units) -> bool` (`:45`, `now >= deadline \|\| units > remaining` refuses); `for_commit` (`:28`, 128 units + 2 ms); `for_final_exit_proof` (`:34`, 1024 + 20 ms); `for_test` (`:54`) | Above-64 allowances kept (128, 1024); u32 units | `Credit::units(128/1024).with_deadline(..)` + `try_units(n)`: verdicts identical; ONE sample-order delta (time-first vs canonical units-first, §9). Users: `observe_with` (`:87`), coordinator `note_leader_exits` (`inventory_coordinator/notes.rs:1222`), engine final-exit proofs (`engine/retire.rs:832/:878/:1071/:1117`, `engine/views.rs:1630`, 5 sites). Differential D5 |
| 1.10 | `src/discovery/inventory_count_eligibility.rs:141` `RecoveryWorkBudget { visited, queries, limit = 128 }`: `remaining` (`:154`), `visit`/`spend` (`:157-170`, `checked_add` + `<= limit`), `limit_visits` (`:171`, clamps to `min(limit, 128)`), `query` (`:174`, max 4) | Lowerable visit cap with 16-slice protocol (`(visited+16).min(total)`, `:1010-1252`); separate 4-query cap | Keeps its struct (policy: lowerable cap, slicing, query cap) holding two `Credit`s (visits, queries); `spend` → `try_units`, `remaining()` → `remaining`, `query` → second credit's `try_unit`. Differential D6 (incl. the `spend(0)`-after-lowered-limit edge, uncalled in-tree, §9) |
| 1.11 | `src/inventory/provider_info.rs:632` `InfoJoin::fold_step(bound: usize) -> bool`: local `remaining = bound; while remaining > 0 { ...; remaining -= took.max(1); }`; callers pass `INFO_FOLD_ROWS_PER_CALL = 64` (`provider_info.rs:31,2313-2575`, `inventory_coordinator/fold.rs:949`) | By-value bound consumed in slices through the resumable `InfoFoldCursor` (`:534`); returns more-pending | Takes `&mut Credit` (`Credit::units(64)` at the callers); `took.max(1)` charged via `try_units`. Differential D15 (scripted take-sequences) |
| 1.12 | `src/semantic_capture.rs:2647-3191` cadence refresh debits: `if *budget == 0 \|\| io.now() >= service_deadline` (`:2733`), `*budget -= 1` ×10 (`:2745-3155`), `*budget -= cost` (`:3191`, `cost = units.div_ceil(REFRESH_STRIDE).max(1)`, refused past `REFRESH_ACCEPT_CREDITS = 512`, `:3182-3186`) | Injected service clock; units-first; up-front join costing in stride credits | `Credit` with injected clock + `try_unit`/`try_units(cost)`; the div-ceiling cost rule and the 512 cap stay at the site (stride-credit policy). Differential D13 |
| 1.13 | `src/inventory/semantics.rs:2890` `service_take_refresh_sweep(budget: &mut usize, service_deadline)`: `if *budget == 0 \|\| now >= deadline { return false }` (`:2899`); caller gates on `budget.available()` and passes `&mut budget.remaining_actions` (`machine.rs:5212-5216`) | Debit-before-work on a passed-down counter with a separate deadline | `try_unit()` on the passed `&mut Credit`; the joint caller's `available()` gate stays. Folded into D11 |
| 1.14 | `src/inventory/diff/input.rs:623` `ParseBudget { limits, nodes }`: `node()` (`:628`, refuses past `limits.nodes`, else `+= 1`) | One-shot parse cap (not main-loop pacing) | `Credit::units(limits.nodes)` + `try_unit()` (count-down vs count-up, verdicts identical). Differential D20. `string()` (`:635`) is a byte limit, not credit (§6) |
| 1.15 | `src/discovery/scan_pass.rs:2270` `ScanPassOwner::charge_work(units) -> ChargeOutcome` (`Admitted` / `Stopped { reason, terminal }`, `:52`), `charge` (`:2347`), `spend` (`:2352`): sticky stop latch, collection checkpoint, window-vs-ceiling policy, `checked_add` vs `work_ceiling` (`DEFAULT_WORK_CEILING = 16 Mi`, `scan/budget.rs:33`); `CaptureWorkBudget::spend` delegates (`scan/budget.rs:473`); spent surfaces: `ConfirmMark.work_units` (`scan/budget.rs:1461`), `BudgetConsumption` (`:1411`) | Multi-limit policy owner; u64 counters; terminal-vs-renewable stops; cloneable for the confirm shadow (`shard_shadow`, `scan/budget.rs:1429`) | Keeps its struct and policy; the work counter becomes a `Credit` field (`try_units`, verdicts identical on the Detailed path); `snapshot()` serves `shard_shadow` (`scan/budget.rs:1429`). `ChargeOutcome` stays (typed outcome; `Exhausted` maps into it). Differential D14 (counter core; windows/stops/decode stay) |
| 1.16 | `src/scope/inventory_cgroup.rs:193` `CgroupWalkBudget::charge_work(control, units)`: `checkpoint` (stop/deadline, `:323`), work-units limit, discovery-slice cap; `charge()` helper (`:282`, `amount > limit - used` refuses); `CgroupIncomplete` typed reasons (`:296`); limits (`CgroupWalkLimits`, 8 limits incl. `work_units = 1<<20`, `:118-147`) | Multi-limit policy; count-up pre-debit; typed incompletes | Keeps its struct; the work counter becomes a `Credit` field (`try_units`, verdicts identical). Differential D12. `CgroupIncomplete` stays |
| 1.17 | `src/inspect_system/inventory_cgroup.rs:195` `SharedCollectionWork::try_charge(&self, units) -> bool` (control + fence + stopped latch + mutex'd budget); user: cgroup decode-prune `try_charge(extent.div_ceil(64)+1)` and the admit closure `&mut \|\| work.try_charge(1)` (`inventory_coordinator/exec_stash.rs:243-279`) | Shared (`&self`) metered charging across worker threads | Keeps its struct; inner counter becomes a `Credit` field. The admit-closure shape becomes `io()` at the metered-I/O switch-over (§4) |
| 1.18 | `src/discovery/inventory_coordinator.rs:1692` `HolderScanBudget` (`Cell` counters): pool limit `RESIGHT_VISITS_PER_PASS(1024) × HOLDER_SCAN_UNITS_PER_VISIT(64) = 65536` (`native_binding.rs:651-658`); `try_charge` (pool minus reservation, `:1740`), `try_charge_front` (`:1747`), deferral accounting (`:1737-1756`); users `:2103`, `notes.rs:300-311`, `notes.rs:1194-1218` | Interior mutability (`&self`); held-front reservation policy; saturating adds | Keeps its struct (reservation + deferral policy); the spent counter becomes a `Credit` field. Call sites move from `&` to `&mut` at switch-over. Differential D7 |
| 1.19 | Bare `work: usize` / `budget: usize` allowances (representative patterns; full list below): `if work == 0 { yield }` + `for _ in 0..work` reclaim (`plan/conservative_drain.rs:44`, `identity/conservative_copy/cursor_reclaim.rs:262`, `identity/conservative_copy/scanned_rebind/rebind_reclaim.rs:10/94`); `if work == 0` + `quantum = work.min(GRAPH_STRIDE)` slicing (`inventory_coordinator.rs:2934/3089`); `work` + `deadline: Instant` pairs (`semantics.rs:4486` `service_linked_live_discovery`, `semantic_capture.rs:2291/2303`); `ensure!(work <= QUANTUM)` pre-sized quanta (`semantic_capture.rs:2311`); `budget: usize` pass-down (`process.rs:193` → `history.rs:632` `retire_exits_due`); `poll_staged_disposal(budget: usize)` (`coordinator:3857` → 1.4) | By-value allowances; zero-means-yield; quantum slicing; deadline pairs | `Credit::units(work)` at the owner + `&mut Credit` pass-down; `remaining() == 0` replaces `work == 0`; `remaining().min(Q)` replaces `work.min(Q)`; `with_deadline` replaces the `deadline` param. Differential D29 |
| 1.20 | `remaining: &mut usize` / `budget: &mut usize` pass-down: joint commit `remaining` (`inventory_coordinator/semantics/joint.rs:247/272/298` ← `&mut budget.remaining_actions`, `machine.rs:4931/4938/5214`), consumed as `while *remaining != 0` with no-progress detection (`inventory_coordinator/semantics/joint.rs:463-499`); seal batch `remaining` (`instance_input.rs:177` → `apply_seal_batch`, `instance_input/joint_delivery.rs:18` → `apply_failure_batch`, `semantics_key_use.rs:1624`), consumed as `if *remaining == 0 { yield }; *remaining -= 1` (`:1636-1876`, 5 sites) | Mutable pass-down counters; manual pre-debit; before/after progress comparison | `&mut Credit` pass-down; `try_unit()` replaces the check-and-decrement; `remaining()` replaces before/after reads. Differential D11/D29 |

Full production `work: usize` / `budget` / `remaining` parameter list (base `656260c35`):

- `src/attach/retire.rs:1039/1098/1157/1201/1222` collected-retirement fns (`if work == 0 { yielded }`).
- `src/attach/native_retirement.rs:1223/1387/1532/1704/1907` collected retirement (same).
- `src/attach/native_retirement_fixture.rs:197/232/272/328/355/468/541/564/596/739` fixture mirrors of the same surface (test-support fakes in a production file).
- `src/discovery/engine/retire.rs:2231/2242/2252/2262/2271` collected-static-retirement fns; `src/discovery/engine/graph.rs:84` cfg(test)-only service fn; `:380` `service_collected_finish_records_with` (`if work == 0` + backlog outcome); `src/discovery/engine.rs:5889-5947` scripted-leaf mirror (5 fns, test-only `session_fixture`).
- `src/discovery/identity/conservative_copy/cursor_reclaim.rs:262/327` reclaim fns; `src/discovery/identity/conservative_copy/retire.rs:106` `poll_conservative_copy`; `src/discovery/identity/conservative_copy/scanned_rebind/rebind_drains.rs:12` `poll_scanned_rebind`; `src/discovery/identity/conservative_copy/scanned_rebind/rebind_reclaim.rs:10` `reclaim`; `:94` `reclaim_installed` (`GraphStep` pattern).
- `src/discovery/inventory_coordinator.rs:2934` collect-at-Q (`:2947` stride quantum, cfg(test)), `:3089` finish session (`:3104` stride quantum).
- `src/discovery/inventory_coordinator/semantics/joint.rs:247/272/298` (§1.20).
- `src/discovery/caller_registry/instance_input.rs:177` (§1.20 seal), `src/discovery/caller_registry/instance_input/joint_delivery.rs:18` (§1.20 failure), `src/discovery/caller_registry/instance_input/staged_disposal.rs:293` (§1.4).
- `src/inventory/semantics.rs:2892` (§1.13), `:4514` pump (`if work == 0 || now >= deadline { Ok(0) }`, returns records drained for post-debit).
- `src/inventory/semantics/joint/machine.rs:550/557` `JointMachineIo::collect_raw/continue_raw` trait surface; `:5422-5619` Session impl (6 `work` params).
- `src/plan/plan_conservative.rs:12` `poll_conservative_rebuild` (`if work == 0 { Yielded }` + cursor), `src/plan/conservative_drain.rs:44` (§1.19).
- `src/process.rs:193`, `src/history.rs:632` (§1.19).
- `src/semantic_capture.rs:2291/2303` (§1.19), `:2647/2697/2911` `budget: &mut usize` refresh sweeps (§1.12).
- `src/semantics_key_use.rs:1624` (§1.20).
- `src/inventory/semantics/joint/machine.rs:1938` `park_for_test` (test-only).

## 2. Post-debit allowances → `available` / `spend_after` / `remaining`

| # | In-tree site | What it needs | Maps to |
|---|---|---|---|
| 2.1 | `src/inventory/semantics/joint/machine.rs:334` `JointWorkBudget { remaining_actions, deadline }`: `available` (`:339`, `remaining != 0 && now < deadline`); `spend` (`:342`, `saturating_sub`); 34 post-debit `budget.spend(..)` sites (`:2530-5279`); `remaining_actions.min(64/256/1024/4096)` quanta sizing (`:3010/3056/3943/4013/4198`); `remaining - 1` reservation (`:3007/3055`); no-progress forced spend (`:4914-4948`); `&mut remaining_actions` pass-down (`:4931/4938/5214` → §1.20) | Post-debit with saturating spend; remaining reads for quanta and progress; deadline pass-down. Production allowances: 1024 + 10 ms (finish paths, `inventory/driver.rs:1320/1892/2167`), 8192 + 120 ms (`RUNNING_HOOK_ACTIONS/DEADLINE`, `inventory/setup.rs:20-21`, user `inventory/pass.rs:697-698`) | `Credit::units(n).with_deadline(..)`; `available()` identical; `spend(n)` → `spend_after(n, PostDebitSite::JointMachine)`; `remaining()` for quanta/progress; `deadline()` for pass-down. Differential D10 |
| 2.2 | `src/inventory/capture.rs:3199` `RetainedWorkBudget { remaining_actions, deadline }`; `poll_retained_classic` (`:3618`): `while remaining > 0 { if now >= deadline { break }; -= 1; ... }` (`:3633-3638`) with the injected `LoopClock`; production 1024 + 10 ms (`inventory/terminal.rs:1271`) | Pre-debit loop with injected clock (listed here for its joint twin, but it pre-debits) | `Credit::units_on(1024, clock).with_deadline(..)` + `try_unit()` loop, identical. Differential D11 |
| 2.3 | `src/inventory/terminal.rs:1332-1348` linked-discovery pump (`service_linked_joint_hook`, `:1309`): `if remaining > 1 && now < deadline`, `(remaining - 1).min(LIVE_DISCOVERY_DRAIN_QUANTUM)`, `saturating_sub(records)` on success, `-= work` on refusal (safe by the `-1` reservation) | Post-debit with a one-action reservation for the machine below | `available()` + `remaining()` sizing + `spend_after(records/work)`. Note: the in-tree `-=` would wrap in release if the invariant ever broke; `spend_after` saturates (§9) |
| 2.4 | `src/run/account_tick.rs:668` `ReadyBudget { max_records, wall, start }`: `exhausted(taken)` (`:692`, `taken >= max \|\| elapsed >= wall`); `tick()` (`:675`, `DRAIN_TICK_MAX_RECORDS = 16384` + `DRAIN_TICK_WALL = 50 ms`, `run/account_display.rs:450-452`); user `poll_ready` (`:702`, first poll always runs) | Post-hoc exhaustion predicate over externally counted takes | The site spends per quantum (`spend_after(records)`) and checks `!available()`; `spent()` replaces `taken`. Differential D22 |
| 2.5 | `src/attach/inventory/capture.rs:2088` `InfoRetryBudget::charge` (`remaining -= 1` after `poll`) | Post-gate spend, always preceded by its gate | `spend_after(1)`. Covered by D3 |

## 3. Stride counting → `STRIDE` / `Stride`

`STRIDE: u32 = 64` is the only definition. Every site keeps its own
allowance numbers; only the step merges.

| # | In-tree site | What it needs | Maps to |
|---|---|---|---|
| 3.1 | `src/discovery/engine.rs:3013` `GRAPH_STRIDE: usize = 64`; cursor-phase quanta in `src/discovery/engine/tick.rs`: `from.saturating_add(GRAPH_STRIDE)` slices (`:715-2462`, 15 sites), `.take(GRAPH_STRIDE)` (`:1451-1853`, 10 sites), `while leaves/units < GRAPH_STRIDE` (12 sites; one more in `engine/learn.rs:359`), `reclaim(GRAPH_STRIDE)` (`:2854`), `for _ in 0..GRAPH_STRIDE` close strides (`:2941-3153`, 15 sites) | Per-credit leaf budgets and cursor slices across graph phases | `STRIDE`; cursor slices become `Metered::walk` (§5); close strides become `Stride`-paced loops |
| 3.2 | `src/discovery/inventory_coordinator.rs:2269` `FoldStride { used: u64 }`: `spend_within(budget)` (`:2281`, counts while `used < budget`); `unit(stop)` (`:2291`, `saturating_add`, test-hook fire, `is_multiple_of(FOLD_PLAN_STRIDE) && stop()`); `FOLD_PLAN_STRIDE: u64 = 64` (`:2264`) | Bounded counting (`drain_close_queue`, `window.rs:831`, `credits.max(1)` as u64) and stop polling (`retire_inner`, `fold.rs:970`) | `Stride::spend_within` / `Stride::unit`, identical incl. saturation, lap-only polling and hook firing. Differential D8 |
| 3.3 | `src/inventory/dashboard_run.rs:603` `cert_unit(units, stop)`: external-counter twin of `FoldStride::unit` over the same `FOLD_PLAN_STRIDE`, firing the same hook (`:606`) | The streaming certification stride paces against the same INV-2 stride | `Stride::unit` (this is the second copy the design kills). Differential D9 |
| 3.4 | `src/discovery/scan/acquire.rs:21` `MOUNTINFO_STRIDE = 64` lines and `:28` `MOUNTINFO_BYTE_STRIDE = 8 KiB`: `budget.spend(64)` per 64 lines, `spend(1)` per 8 KiB (`:308-320`); the same pair in `identity/file_proofs_mounts.rs:123/133` | Line-stride and byte-stride charging of the resumable mount-table reader | Line stride → `STRIDE` + `try_units(64)`; byte stride stays a byte count (§6, it is not the 64-step) |
| 3.5 | `src/attach/inventory/activation.rs:606` `INFO_SCRUB_BATCH = 64` rows per scrub step (`:778`); `INFO_SCRUB_OPS_PER_POLL = 257` (`:615`, 1 + 64×4) | 64-row table batch within the scrub poll's op allowance | `STRIDE` for the batch; the op allowance is §1.8 |
| 3.6 | `src/inventory/provider_info.rs:31` `INFO_FOLD_ROWS_PER_CALL = 64` (§1.11) | Bounded fold slices | `STRIDE` at the callers of `fold_step` |
| 3.7 | `src/discovery/member_stop.rs:80` `MEMBER_STOP_INTAKE_PER_PASS = 64` + `:82` `MEMBER_STOP_PASS_BUDGET = 100 ms`: `.take(64)` oldest-first intake with a pass-deadline break (`:764-790`, test overrides `:769-782`) | Bounded intake per pass within a pass window | `.take(STRIDE as usize)` + `within_deadline()` break. Differential D26. The preprocessing at `:764-768` (filter + collect + sort over up to `MEMBER_STOP_ENTRIES = 1024` pending rows, `ebpf-common/src/lib.rs:953`) runs BEFORE the cap and is a debt candidate (§7), as is the uncharged held-tgid scan (`resolve_member_holds`, `:1609-1616`, twice per tick over a map capped at 8192 staged) |
| 3.8 | `src/semantic_capture.rs:1434` `REFRESH_STRIDE = GRAPH_STRIDE` (alias) and `:1440` `REFRESH_ACCEPT_CREDITS = 512`; cost rule `:3182` (§1.12) | Stride-credit costing for cadence joins | `STRIDE`; the alias collapses, the 512 cap and cost rule stay |
| 3.9 | `src/attach/inventory/capture.rs:2055` `INFO_RETURN_RETRY_PER_EXTEND = 64` (§1.7) | Per-extend visit allowance | `Credit::units(64)` (allowance, not the step, but numerically the stride) |
| 3.10 | `src/semantics_objects/journal/ingest.rs:724` `SCOPED_RECOVERY_SLICE = 64` (§1.3) | Recovery slice cap | `Credit::units(64)` slices |
| 3.11 | `src/discovery/scan_pass.rs:66` `HASH_RESUME_CAP = 64` in-progress whole-file hashes | Carry cap across passes | `STRIDE` (cardinality cap, numerically the stride) |
| 3.12 | `src/discovery/native_binding.rs:658` `HOLDER_SCAN_UNITS_PER_VISIT = 64` (§1.18) | Pool sizing factor | `STRIDE` in the pool-limit product |
| 3.13 | `src/process/metered_io.rs:306` `if rows.is_multiple_of(64) && !admit()` in `find_line` | Admit every 64 examined rows | `Stride::unit` + `io()` (D16) |
| 3.14 | `test_visit_hook` (`inventory_coordinator.rs:2308`, fired `:2294` and `inventory/dashboard_run.rs:606`; twins `:20619/:20721`, `edge_stream_tests.rs:2202`) | Thread-local RAII visit hook proving the production stop wiring | `test_hook::{hold, fire, VisitHookGuard}` (`test-hook` feature); `Stride::unit` fires it. Zero cost without the feature |

## 4. Permit-gated I/O → `Credit::io` / `IoPermit`

| # | In-tree site | What it needs | Maps to |
|---|---|---|---|
| 4.1 | `src/process/metered_io.rs` primitives, each taking `admit: &mut dyn FnMut() -> bool` and returning `None` when refused: `MeteredFile::open/directory` (`:175/:196`, buys open AND close), `getdents` (`:218`), `read` (`:236`), `find_line` (`:274`, per-chunk + per-64-rows admits), `read_record` (`:336`), `readlink_once` (`:374`), `poll_ready_once` (`:402`), `fstat` (`:429`), `pread_once` (`:450`), `fstatfs` (`:474`), `stat_path` (`:494`), `statx_path` (`:555`), `pid_absent` (`:613`); errno table: every errno is `Unproven`, only `kill(pid,0)=ESRCH` proves absence; source guard `resume_io_sites_admit_every_syscall` (`scan/tests.rs:17365`) | One admitted unit immediately before each native call; `None` refuses the read | The primitives move to `scopekit-procfs` taking `IoPermit` (consumed, one per call) instead of `admit`. The admit-closure builders close over `Credit::io()`. The errno table and guard move with the primitives (procfs lane) |
| 4.2 | Admit-closure builders (production): `identity/file_proofs_identity.rs:111` (`fstatfs`), `:159` (`fstat`), `:191` (`find_line`); `inventory_coordinator/exec_stash.rs:276-279` (`metered_pid_generation` closure over holder `try_charge`); `scan/cache.rs:1484` (`fstat`), `scan/acquire.rs:1099` (`pread_once`), `:1203` (`readlink_once`; test twin in `scan/tests.rs:751`); `scan_pass.rs:1329` (over `admit_resume_syscall`); `fanotify.rs:1540` (`MeteredFile::open`); `process.rs:1136` (`stat_path`), `:1409` (`read_record`), `:1425-1437` (`metered_pid_generation` over `pid_absent`), `:2119` (`poll_ready_once`) | Each buys its syscalls from its owner's counter through a `|| -> bool` closure | Each becomes `credit.io()` at the call: `Ok(permit)` buys the call, `Err(Exhausted)` refuses it. Differential D16 covers the debit pattern |
| 4.3 | `src/discovery/scan_pass.rs:1307` `admit_resume_syscall`: `stopped_now().is_none() && collection_checkpoint(1)` — every resume/cursor-key/closing-bracket syscall is bought here first | Stop-latched single-unit admission | `try_unit()` on the pass credit behind the owner's stop latch (the latch stays policy) |
| 4.4 | `semantics_objects::credit::Paid` (§1.2): sealed, `#[must_use]`, neither `Clone` nor `Copy`, consumed by leaf accessors | Unpayable reads must not compile | `IoPermit`: sealed, `#[must_use]`, neither `Clone` nor `Copy`, zero-sized, borrow-tied to its credit. Differential D2 |
| 4.5 | `crates/manifest/src/identity.rs:449` `ProbeBudget` (`probe_expired`, `probe_allowed_io`, `probe_spend`, `probe_record_io`) + `:465` `UnboundedProbeBudget` (never expires, always spends); observer `BudgetAdapter` (`identity/file_proofs_identity.rs:318`, 1:1 delegation to `check_deadline_now` / `allowed_io` / `spend(1)` / `record_io`); test doubles `CountingBudget` (`:1050`), `RefusingBudget` (`:1071`, test-only) | Cross-crate probe accounting: expiry, byte allowance, unit spend, byte recording | `probe_spend` → `try_unit()`; `probe_expired` → `!within_deadline()`; `UnboundedProbeBudget` → `Credit::unpaced(UnpacedReason::BudgetlessProbe)` (D17). `probe_allowed_io` / `probe_record_io` are byte limits (§6, `ReadLimits` in the procfs lane, not credit). Reconcile: `scopekit_credit::probe` owns the trait text verbatim (seeded from manifest `identity.rs:443-482`); the heldfile/procfs twins re-export it at their swaps |

## 5. Metered tables → `Metered` (wave-3 families)

No in-tree table is metered today; these are the families the field
census will sort into `Metered<C>`, index/counter conversions, or the
debt list. Representative fields and their containers:

| # | Family | Representative tables | Container today | Needs |
|---|---|---|---|---|
| 5.1 | Caller registry | `caller_registry.rs:278-287` module/caller/edge tables; `instance_input/instance_state.rs:115` staged disposal cursor (`StagedDisposalCursor`); `joint_keyuse`, `assoc_fallback` reducers (`caller_registry.rs:493-498`) | `HashMap`/`BTreeMap` | `scan`/`scan_mut` for visits, `walk` for ordered resumable folds, cursor `retain` for departures (ordered tables; hash tables convert — unordered resume is impossible, §9.11) |
| 5.2 | Inventory coordinator | fold queue + pending sets (`provider_info.rs:510-517` pulls its queues through `InfoJoin`); close queue (`drain_close_queue`, `coordinator/window.rs:831`); holder pool | `VecDeque`, `BTreeSet`, `Cell` pool | `scan` for drains; `BTreeMap::walk` for key-ordered folds |
| 5.3 | Engine views | retired free-list scan (`engine/views.rs:133`, uncharged today → debt row, not a wrapper); cursor-phase slices (§3.1) | `Vec`/index maps | `walk` for the cursor phases; the free-list scan keeps its maintained held set (§7) |
| 5.4 | Journal / ledger / reservations | `ReservationTable` slots + intrusive chains (`reservations.rs:382`); `StagingLedger` (`journal/ledger.rs:76`); staged-disposal feeds | `Vec` + intrusive index | `scan` for sweeps (leaf units already charged via `LeafBudget`); bulk frees via `clear_memory_only` once items prove `MemoryOnly` |
| 5.5 | Info join | `InfoJoin { providers, tokens, mechanisms }` (`provider_info.rs:498-504`); `BTreeMap` ranges with `after` cursors (`InfoFoldCursor`, `:534`) | `BTreeMap` | `walk` (the `after`-cursor pattern is exactly `Cursor<K>`) |
| 5.6 | Capture budget caches | `CaptureWorkBudget` file-fact maps (`scan.rs:402-437`: `inspected_files`, `elf_export_facts`, `table_cap_refusals`, `loader_elf_facts`, `preopen_file_facts`, touched sets) with entry/byte ceilings (`CAPTURE_*`, `scan/cache.rs:922-926`) | `HashMap`/`BTreeMap`/`BTreeSet` | `scan` for eviction scans; point ops stay free for the hot consult path |
| 5.7 | Cgroup walk | `CgroupWalkBudget.file_reads` (`BTreeMap<(u64,u64), usize>`) and `candidate_pids` (`BTreeSet<u32>`, `inventory_cgroup.rs:177-178`) | `BTreeMap`/`BTreeSet` | `scan` for bounded traversals |
| 5.8 | Joint machine / cadence | refresh queues, H0 staging, birth funnels (`machine.rs`, `semantic_capture.rs`) | `VecDeque`/`BTreeMap` | `scan` for service sweeps; `Cursor` for the cadence `HeldRefresh` stages |
| 5.9 | Seal / key-use / edge | feed queues, preserved reducers, association fallbacks (`semantics_key_use.rs`, `semantics_edge.rs`) | `VecDeque`/maps | `scan` for disposal/poll sweeps |
| 5.10 | Exit-rescan ledger (new since `85a4fb307`) | `ExitRescanLedger` tables (`exit_rescan.rs:200-213`: `records` ≤ 4096, `tallies` ≤ 16384, `witnesses` ≤ 4096); per-event walks (`hold` find `:229`, `note_tallies` `:275/:290`, `settle_retired` `:305`, `settle_coverage` `:367`, `forget_counts` `:385`, `release_view` `:392`, `settle_unretired` `:402`, `latches` `:419`, `owed` + sort `:426-431`) | `Vec`/`VecDeque`/`BTreeSet` | `scan` for the settle sweeps; the `hold` find is an index candidate at the census; the one-listing sort in `take_first_read` (`:335`) stays a bounded one-shot |

`Metered` deliberately has no `iter`/`values`/`keys`/`drain`/`Clone`
without a credit, and its `Debug` prints only the entry count
(formatting entries would scan them for free). `clear_memory_only`
requires `MemoryOnly` items. Tables at or below 64 entries,
index-only tables, and memory-only tables get census exemption rows
instead of wrappers.

## 6. Different shape (the crate must NOT serve these)

| # | Site | Why it stays out | Switch-over handling |
|---|---|---|---|
| 6.1 | `src/events.rs:134` `LIVE_POLL_QUANTUM = 4096`, `:145` `TERMINAL_DRAIN_BOUND = 65536`, `:151` `poll_quantum()` | Hot path (H3): the per-event path is not charged per event; the terminal bound is schema-pinned | Untouched. Joint sizes its quanta against `remaining().min(..)` but the quanta themselves stay |
| 6.2 | `src/discovery/engine.rs:4823` `LIVE_DISCOVERY_DRAIN_QUANTUM = 256`, `src/discovery/engine/tick.rs:3801` `LIVE_DISCOVERY_FRAME_QUANTA = 16` (16 × 256 = 4096 = one live poll), `src/discovery/engine.rs:4832` `DISCOVERY_HELD_CAP`; `src/inventory/semantics.rs:5377` `TERMINAL_DRAIN_QUANTUM = 1024`; `src/semantic_capture.rs:1771` `LIVE_DISCOVERY_QUANTUM = 16`; `src/discovery/identity/conservative_copy/selection.rs:7` `TEXT_QUANTUM = 4096` | Fixed slice sizes, not allowances | Untouched; callers size slices with `remaining().min(Q)` |
| 6.3 | `src/attach/identity_iter/records.rs:40` `ANCHOR_STRIDE: u64 = 8192`; `src/discovery/scan/acquire.rs:28` `MOUNTINFO_BYTE_STRIDE = 8 KiB` | Byte geometry, not the 64-unit step (design §9 exemption table) | Untouched |
| 6.4 | Byte allowances: `ScanLimits` (`scan.rs:153`), `InventoryWindowLimits.io_bytes` (`:159-160`), `PROOF_PER_OPERATION_IO_BYTES` (`scan/budget.rs:14`), `CAPTURE_*_CACHE` ceilings (`scan/cache.rs:922-926`), `MAX_MOUNTINFO_BYTES/ENTRIES` (`scan/acquire.rs:13-15`), `MAX_MAPS_BYTES` (`:9`), `MAX_MAP_ENTRIES` (`:11`), `MAX_DECODE_CURSORS = 8192` (`scan_pass.rs:85`), `MAX_DECODED_TABLE_ENTRIES` (`scan/decode.rs:26`), `ReadWindow` (`capture.rs:3604`), `EncodedBudget` (`inventory/event_identity.rs:201`), `ParseBudget::string` (`diff/input.rs:635`), `ProbeBudget::probe_allowed_io/record_io` (§4.5) | Read limits are size caps, not credits, and stay separate values at the reader | Procfs/heldfile lanes own `ReadLimits`; credit never carries bytes |
| 6.5 | `src/discovery/scan_pass.rs:2461` `admit_table_decode` / `:2491` `admit_interface_decode` → `DecodeVerdict`; decode cursors (`DecodeCursor`, `:226`, `DecodeCursorStore`, `:685`, `MAX_INTERFACE_RECORDS = 512`, `scan/decode.rs:28`) | Cardinality ceilings with verdicts, not unit allowances | Stay in the scan owner |
| 6.6 | `src/capacity.rs` planning budgets (`CounterBudget` `:222`, `InventoryBudget` `:284`, `CallerBudget` `:349`, `DetailedBudget` `:632`, `RamBudget` `:2160`, `HistoryBudget` `:2208`, `DiskBudget` `:2256` + `BudgetError`): validated ceilings with acquire/release and peak tracking | Capacity planning with two-way accounting (a credit never releases) | Untouched |
| 6.7 | `src/caller_metadata/runtime.rs:65` `MemoryBudget` + `MemoryCharge` (atomic reservation vs `CALLER_METADATA_TABLE_CEILING`) | Concurrent reservation needs atomics; `Credit` is single-owner `&mut` | Untouched |
| 6.8 | `crates/discover/src/discover.rs:209` `IdentifyBudget` (`Rc`-shared `Cell<u64>` bytes vs `MAX_TOTAL_OBJECT_BYTES = 512 MiB`, `:25`, + charged-key set, debit `:757-767`) | Byte allowance, interior mutability, per-key policy, in the helper process | Untouched (discover lane, if ever) |
| 6.9 | `src/discovery/engine.rs:3951` `TeardownDeferralBudget` (`Duration` remaining, `consume(elapsed)` saturating, `:3974`, 1 s window, `:3955`) | Pure time allowance with no unit counter | Keeps its struct; pairs with a deadline-bearing `Credit` where both apply |
| 6.10 | `src/inventory/semantics.rs:1156` `JOINT_FINISH_NO_PROGRESS_LIMIT = 600` polls + `JOINT_FINISH_NO_PROGRESS_TIMEOUT` (6 s) / `JOINT_FINISH_SETTLE_TIMEOUT` (`machine.rs:313-324`) | Wedge bounds (poll-count + wall-time), not allowances | Untouched |
| 6.11 | `src/discovery/scan/budget.rs:105` `CollectionWork(Arc<dyn Fn(u64) -> bool>)` + `collection_checkpoint` (`scan_pass.rs:2059`, sticky refusal) | Externally owned shared stop hook | Untouched; owners check it beside their credit |
| 6.12 | `src/discovery/scan/acquire.rs:968` `MapsReadBudget` trait + `:1005` `MapsShadowBudget`, `src/discovery/scan/budget.rs:1461` `ConfirmMark`, `src/discovery/scan.rs:1007` `MapsSweepBudgetState`, `src/discovery/confirm_shards.rs:414` `BudgetJournal` | Sharded-sweep shadow/confirm protocol state (snapshots, journals, coverage proofs), not counters | The preview-copy half uses `Credit::snapshot` (§1.15); the protocol stays |
| 6.13 | Views, snapshots and tallies (never counters): `CounterBudgets` (`attach/counter_banks/budgets.rs:321`), `ObsBudgets` (`key_operation_projection.rs:886`), `BudgetView` (`inventory/present/snapshot.rs:505`), `BudgetConsumption` (`scan/budget.rs:1411`), `BudgetRetainedCounts` (`scan.rs:513`), `BudgetRefusal` (`caller_registry/gaps_retirement.rs:56`), `CollectedBudgets` (pure alloc calc, `machine.rs:885`), `TakeRefreshCounts` (`semantic_capture.rs:1531`), `CleanupProgress` (`attach/cleanup_worker.rs:123`), `CertificationReport` (`inventory/dashboard_run.rs:616`), `ExitCallTally` + take/note plumbing (`history.rs:106/442-466`, new since `85a4fb307`) | Output/evidence shapes | Untouched (some read `spent()`/`remaining()` at switch-over) |
| 6.14 | Render/terminal row budgets: `BlockBudget` (`inventory/dashboard.rs:1128`), `inventory/dashboard.rs:1316/1824/1930/2027` `budget: usize` params, `inventory/present/render_index.rs:183` `remaining` | Presentation slicing, not paced work | Untouched |
| 6.15 | Drain progress, not allowances: `OwnedRootTail.remaining` (ring distance, `events.rs:854-1050`), `OriginalRootDrain::{Cancelled, DeadlineAbandoned}.remaining` (records left, `run/handoff_seal.rs:911-926`) | Progress accounting on the drain path | Untouched |
| 6.16 | `src/plan/refusal_admission.rs:119` `GroupBudget` (`checked_required` admission check) | One-shot validation, not a paced counter | Untouched |
| 6.17 | Test-only doubles and aliases: `RecordingProbeBudget` (`identity.rs:345`), `CountingBudget`/`RefusingBudget` (manifest `identity.rs:1050/1071`), `WriteBudgetGuard` (`output.rs:3172`), `park_for_test` (`machine.rs:1938`), `REFRESH_STRIDE` alias (§3.8), `stamp_stride_for_test` (`engine.rs:1506`, stride override replaced by `Credit::units(n)` in tests) | Test-only or alias | No production mapping |
| 6.18 | Cardinality caps that are not the stride: `LEARNED_FILES_PER_CAPTURE_CAP = 32` (`fanotify.rs:23`), `MAX_PENDING = 1024` H0 bound (`instances.rs:82`, used `machine.rs:3943/4198`), `MAX_INSTANCES`, `EXIT_TAP_QUEUE_LIMIT`, `RUNNING_HOOK_ACTIONS = 8192` (allowance, §2.1); exit-rescan caps (new since `85a4fb307`): `EXIT_RESCAN_LIMIT = 4096` (`exit_rescan.rs:45`), `LOADER_WITNESS_LIMIT = 4096` (`:49`), `EXIT_TALLY_LIMIT` (`:54`), `UNADMITTED_CALL_PIDS_LIMIT = 4096` (`history.rs:115`) | Their own numbers, kept | Untouched |
| 6.19 | Typed outcomes (already typed; `Exhausted` maps into them at the mech adapter, never through strings): `ChargeOutcome` (`scan_pass.rs:52`), `CgroupIncomplete` (`inventory_cgroup.rs:296`), `GraphStep::{Yielded, Advanced, Ready}` + `GraphRefusal` (`identity/conservative_copy/selection.rs:12-19`), `FreePopOutcome` (`reservations.rs:323`), `InfoScrubOutcome` (`activation.rs:698`), `SealBatchProgress`, `RetirementProgress`, `JointCommitProgress`, `CollectionOutcome`, `DecodeVerdict` | Decisions already | Untouched; adapters map `Exhausted` into them |

## 7. Uncharged today → `Credit::debt` candidates

Main-loop signatures that take an allowance and ignore it. At
switch-over each takes `Credit::debt()` and a row in
`architecture/pacing-debt.toml` (file, function, table, worst-case
population, bug id) unless the census sorts it into §6 or a
counter/index conversion:

- `src/discovery/engine/retire.rs:1936/1944/1952/1960/1969` collected-retirement trait defaults (`_work: usize`, unused).
- `src/inventory/semantics.rs:1041` `service_take_refresh_sweep` trait default (`_budget: &mut usize`, returns false) vs the real impl (§1.13).
- `src/inventory/semantics/joint/machine.rs:375/410/421/431` `JointMachineIo` trait defaults (`_work: usize`, refuse) vs the Session impl (§1.19).
- `src/discovery/engine/views.rs:133` retired free-list scan (`retired_view_ids.iter().rposition(...)` against the maintained `held_view_ids` set, no charge; the set exists, the scan needs pacing, not a wrapper).
- `src/discovery/member_stop.rs:764-768` pending-stop preprocessing: filter + collect + `sort_by_key` over up to 1024 pending rows before `.take(64)` — uncharged O(P log P) per tick on the run-tree path.
- `src/discovery/member_stop.rs:1609-1616` held-member resolution: full `held` key collect + per-member state probe, twice per tick, over up to 8192 staged members — uncharged O(H) per call.
- Audited neighbors that need no row: `service_learned_files_inner` (`engine/learn.rs:1347`) walks all of `pending_learned` per tick, but the queue is capped at `LEARNED_FILES_PER_CAPTURE_CAP = 32` (exempt: bounded ≤ 64); `drain_deferred_hooks` (`inventory_coordinator/window.rs:1265`) charges every step through the holder pool.
- Any further site the census or the permit rule finds.

## 8. API coverage: every public item has a caller

| Public item | Callers (this file) |
|---|---|
| `STRIDE` | §3.1–§3.13 (the 64-unit step everywhere) |
| `Credit::units` / `units_on` | §1.1–§1.20 (every allowance; `units_on` for the injected-clock sites §1.7/§1.8/§1.12/§2.2) |
| `Credit::with_deadline` | §1.7/§1.8/§1.9/§1.12/§1.13/§2.1/§2.2/§3.7 (every deadline-bearing gate) |
| `Credit::try_unit` | Pre-debit-one sites: §1.1/§1.4/§1.5 (charge), §1.7 visit, §1.8/§1.12/§1.13/§1.20 loops, §1.14, §4.3, §5 scans |
| `Credit::try_units` | Atomic regions: §1.1/§1.5/§1.6 (`try_charge_n`), §1.9 spend, §1.10 spend, §1.11/§1.12 slices, §1.15/§1.16/§1.17/§1.18 charges, §5 retains |
| `Credit::io` | §4.1–§4.2 (every metered-I/O call), §1.2 `pay` |
| `Credit::available` | §2.1/§2.3 gates, §1.7 poll, §1.13/§4.2 pre-checks |
| `Credit::within_deadline` | §1.7 window_open, §1.8 expired, §2.4 wall, §3.7 pass deadline, §4.5 probe_expired |
| `Credit::spend_after` + `PostDebitSite` | §2.1 (34 sites → `JointMachine`), §2.3 (`LinkedDiscoveryPump`), §2.4 (`ReadyTick`), §2.5 (`InfoRetryCharge`) |
| `Credit::spent` | §1.1/§1.4 (`spent <= budget`), §1.2 harvest, §1.7 spent, §1.18 spent, §2.4 taken, §6.13 tallies |
| `Credit::remaining` | §1.1/§1.5/§1.10 zero-polls, §1.19/§2.1 quanta sizing, §1.20/§2.1 progress comparison (`u32::MAX` sentinel on unbounded credits) |
| `Credit::deadline` | §2.1 pass-down (`service_linked_live_discovery`, take-refresh sweep) |
| `Credit::snapshot` | §1.15 `shard_shadow` (the only duplication) |
| `Credit::unpaced` + `UnpacedReason` | §4.5 unbounded budget (`BudgetlessProbe`); design one-shot paths (`Startup`, `Doctor`, `Inspect`, `Test`) |
| `Credit::debt` + `DebtSite` | §7 debt rows (one variant per listed site) |
| `Exhausted` | Every refusal above; maps into §6.19 outcomes |
| `IoPermit` | §4.1–§4.4 (consumed by one I/O call each) |
| `Clock` / `Monotonic` / `ManualClock` | Default clock / real clock / injected clocks (§1.7/§1.8/§1.12/§2.2) |
| `Stride::new` / `used` / `spend_within` / `unit` | §3.2 (`FoldStride`), §3.3 (`cert_unit`), §3.7 intake, §3.13 row admits |
| `test_hook::{hold, fire, VisitHookGuard}` | §3.14 twins |
| `Metered::{new, scan, scan_mut, clear_memory_only}` | §5.1–§5.9 walks, sweeps, bulk frees |
| `Metered::{get, get_mut, insert, remove, entry, contains, len, is_empty, first, pop_first, ...}` | §5 point operations (free, forwarded unchanged) |
| `Metered::<BTreeMap>::walk` + `Cursor` | §5.3/§5.5 ordered resumable walks (§3.1 slices, `InfoFoldCursor`) |
| ordered `retain` + `Cursor`/`IndexCursor` | §5.1/§5.5/§5.9 departure sweeps that outgrow one allowance (resumable, moves charged, `MemoryOnly` drops; hash tables convert, §9.8/§9.11) |
| `Metered` bounded `Debug`, no `Clone` | §5 diagnostics without entry scans; whole-table copies go through charged walks |
| `Step` / `Walk` | §5 walk control and outcomes |
| `Table` | §5.1–§5.9 (the six sealed containers) |
| `MemoryOnly` | §5.4 bulk frees (`clear_memory_only` bounds) |

## 9. Deliberate deltas from in-tree check orders

All verdicts are identical; these differ only in instrumented-clock
sample counts, integer width, or mechanical call shape, and each is
pinned by a differential test:

1. **Units-first canonical order.** `try_unit`/`available` check units
   before the deadline. In-tree `LeaderExitReadBudget::spend`
   (`leader_exit.rs:45`) and `InfoRetryBudget::poll`
   (`capture.rs:2084`) sample the clock first. Same admit/refuse on
   every input; a counting clock observes fewer samples once spent
   (D3, D5 record both counts).
2. **`u32` allowances.** In-tree widths are `usize`/`u64`/`u32`; the
   largest single allowance anywhere is `DEFAULT_WORK_CEILING = 16 Mi`
   (§1.15), far below `u32::MAX`. No site changes its number; widths
   convert at the boundary. `spent()` is `u64`, matching the widest
   in-tree spent counter.
3. **`spend_after` saturates.** The in-tree joint `spend` saturates
   too; the linked-pump `-=` (`terminal.rs:1344/1348`) relies on its `-1`
   reservation and would wrap in release if the invariant ever broke.
   `spend_after` saturates instead (D10; identical under the invariant).
4. **`RecoveryWorkBudget::spend(0)` past a lowered limit.** In-tree
   refuses (`checked_add` then `<= limit`, `:160-170`); a naive
   `count > limit - visited` form would admit. Uncalled in-tree (all
   call sites pass ≥ 1); D6 pins the in-tree verdict and the adapter
   reproduces it by checking through the credit.
5. **`&mut` instead of `Cell`.** `HolderScanBudget` charges through
   `&self`; credit holders take `&mut Credit`. Call sites change borrow
   shape at switch-over (no verdict change). `SharedCollectionWork`
   keeps its mutex.
6. **Site tokens present; checked-in tables wave-3.** `spend_after`,
   `unpaced` and `debt` take `PostDebitSite` / `UnpacedReason` /
   `DebtSite` tokens whose initial variants are the rows of §2, §4.5
   and §7. The checked-in tables that may only shrink (exact call-site
   rows with census evidence) arrive with the wave-3 census; the enums
   are non-exhaustive so rows can be refined.
7. **Snapshot is explicit.** `shard_shadow` clones its budget today
   (`scan/budget.rs:1429`); the ported owner calls `snapshot()`, the only
   duplication point, so previews stay greppable.
8. **`retain` resumes from a cursor and charges every move.** Ordered
   tables (`BTreeMap`, `BTreeSet`) retain by key cursor, index tables
   (`Vec`, `VecDeque`) by a read/write compaction cursor; every pass
   consumes at least one undecided entry or owed move per unit spent,
   so a table larger than one allowance finishes over passes. Paid
   entries are always decided in their own pass, so none is
   double-charged, and decided moves are never re-decided. One unit
   per visit plus, per placed element, two units per swap (both
   entries relocate) — no pass hides a whole-tail shift. Index sweeps
   hold mid-compaction state between passes (appending is safe; any
   other use or abandonment is a logic error) and truncate only at
   completion. All four retains require [`MemoryOnly`] values, since
   drops free in place: tables holding descriptors close them through
   explicit permit-charged loops instead.
9. **Sets have shared `ItemMut`.** Set elements cannot be mutably
   borrowed; `scan_mut` over a set visits shared references (the
   `&mut self` still proves exclusive table access for callers that
   split visit and mutate phases).
10. **Unbounded is structural.** `unpaced()` and `debt()` carry no
    unit counter (not `u32::MAX`), so no amount of spending exhausts
    them; `remaining()` reports `u32::MAX` as a readout sentinel and
    `spent()` still counts. Attaching a deadline to an unbounded
    credit contradicts its contract and panics in debug builds; no
    caller needs that combination.
11. **No hash `retain`.** `HashMap`/`HashSet` offer no `retain`:
    without an order there is no bounded resume position (a retry
    re-collects the same prefix; distinguishing decided entries needs
    unbounded state or reordering), and an all-or-nothing retain
    starves any table larger than one allowance. Departure-swept
    hash tables convert to an ordered container or an index at the
    census instead of wrapping a starving API.

