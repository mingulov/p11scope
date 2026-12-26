
/// Pre-latched stop twin: a stop latched before the scan skips the teardown
/// wait (its proof still runs once, unproven while the window holds) and the
/// scan stays loud (no silence on a cancelled wait). The window-hit helper
/// owns setup retries; the scan itself is single-shot, with no sleeper
/// thread. The mid-wait break has no behavioral twin (it would need a
/// wait-start hook in production test gates). Residual window
/// (brief-accepted, no retry by design): a zombie landing between the
/// helper return and the scan-start check still silences; the premise
/// assert converts that into a clear message.
#[test]
fn teardown_pre_latched_stop_skips_wait_and_stays_loud() {
    use std::sync::atomic::AtomicBool;
    use std::time::{Duration, Instant};
    let refusal = Skipped {
        subject: "capture discovery".into(),
        reason: "memory scan refused: initial mapping validation unavailable: empty or truncated /proc maps snapshot".into(),
    };
    let (mut holder, pid, view) = teardown_spawn_until_window_hit(ProcessViewId::for_test(9105));
    // Deterministic stop: latched before the scan, so the teardown wait
    // always observes the stop instead of racing the zombie against a
    // 10 ms sleeper thread.
    let cancel = AtomicBool::new(true);
    // The helper selected this attempt on the window shape; re-assert it
    // here so the test fails, not the helper, if the shape regresses.
    assert!(
        view.main_thread_is_leaving() && !matches!(view.life_within(None), crate::process::Life::Ended(_)),
        "the scan starts in the teardown window"
    );
    let mut counters = DiscoveryCounters::default();
    let mut stage = crate::timing::StageTimings::default();
    let mut teardown = TeardownDeferralBudget::new();
    let start = Instant::now();
    let result = scan_and_pin_with(
        &view,
        &[],
        &HookRegistry::builtin(),
        &mut CaptureWorkBudget::default(),
        &mut counters,
        false,
        &mut stage,
        &mut teardown,
        Some(&cancel),
        |_, _, _| {
            Ok::<_, String>(ScanOutcome::Scanned {
                modules: Vec::new(),
                skipped: vec![refusal.clone()],
                scan_ms: 0,
            })
        },
        None,
        crate::discovery::handle_table::Filing::Untracked,
    );
    let elapsed = start.elapsed();
    if let Err(error) = &result {
        assert!(
            error.to_string().contains("process generation exited")
                || error.to_string().contains("pinning process view"),
            "a teardown pin fails only on the proven exit: {error:?}"
        );
    }
    teardown_wait_zombie(pid);
    holder.child.inner_mut().wait().unwrap();
    let loud = counters.object_skips.iter().any(|skip| skip == &refusal);
    assert!(
        elapsed < Duration::from_millis(500),
        "a pre-latched stop skips the wait promptly, without running the 1 s budget: {elapsed:?}"
    );
    assert!(
        loud,
        "a pre-latched stop stays loud: {:?}",
        counters.object_skips
    );
    assert_eq!(
        counters.ending_suppressed_skips, 0,
        "a pre-latched stop suppresses nothing: {counters:?}"
    );
}

/// Needle: `discover_plan` builds its teardown budget once per pass and
/// passes that same object to every scan. The scripted shared twin proves
/// the shared mechanics (cap + loud); this pins the threading so a
/// per-scan fresh budget (a relocated `new()` or a pass-by-value) fails
/// here. No behavioral pass-level twin: post-kill real scans return Err
/// before the gate (the exe link is gone in <1 ms, measured on 7.0.0-43),
/// so a real scan never reaches the wait on demand.
#[test]
fn discover_plan_shares_one_teardown_budget_across_its_scans() {
    let source = crate::test_support::split_sources::read("src/discovery/engine.rs");
    let plan = source
        .split_once("fn discover_plan(")
        .unwrap()
        .1
        .split_once("fn build_current_plan(")
        .unwrap()
        .0;
    assert_eq!(
        plan.matches("TeardownDeferralBudget::new()").count(),
        1,
        "one pass budget construction per discover_plan, never per scan"
    );
    let reset = plan
        .find("discovered.teardown_deferral = TeardownDeferralBudget::new();")
        .expect("the pass budget reset");
    let scan_loop = plan
        .find("for (index, pid) in selected.iter().enumerate()")
        .expect("the pass scan loop");
    let shared = plan
        .find("&mut discovered.teardown_deferral,")
        .expect("the shared pass budget passed to each scan");
    assert!(
        reset < scan_loop && scan_loop < shared,
        "reset once before the loop, share the field inside it"
    );
}

/// Needle: the operator stop flag reaches the teardown wait through
/// `discover_with_cancel` (`Some`) and the `discover_plan` scan site (the
/// `cancel` param, not `None`). The pre-latched stop twin proves the
/// pre-set skip honors the flag behaviorally (the mid-wait break has no
/// behavioral twin) and M-1 pins the `run.rs` call site; this pins the
/// two threading joints between them so a dropped flag fails here. No
/// behavioral `discover_with_cancel` twin: like the pass budget, it would
/// need a real scan to reach the wait on demand (see above).
#[test]
fn discover_with_cancel_threads_the_stop_flag_to_the_teardown_wait() {
    let source = crate::test_support::split_sources::read("src/discovery/engine.rs");
    let with_cancel = source
        .split_once("fn discover_with_cancel(")
        .unwrap()
        .1
        .split_once("}")
        .unwrap()
        .0;
    assert!(
        with_cancel.contains("Some(cancel)"),
        "discover_with_cancel must pass Some(cancel), never None"
    );
    let plan = source
        .split_once("fn discover_plan(")
        .unwrap()
        .1
        .split_once("fn build_current_plan(")
        .unwrap()
        .0;
    assert!(
        plan.contains("&mut discovered.teardown_deferral,\n            cancel,"),
        "the discover_plan scan site must pass the cancel param, not None"
    );
}

#[test]
fn live_candidate_refuses_uncorroborated_entries_without_function_proof() {
    // Pins the live-site wiring: `live_candidate_with_pending` binds
    // through the strict variant, so an uncorroborated table's entries
    // without a function-entry proof refuse with named skips instead of
    // becoming attach slots. Reverting the call site to the default
    // bind must fail this test.
    const DANGLING_OFFSET: u64 = 0x20;
    let provider = overlay_key(60);
    let dependency = overlay_key(61);
    let mut module = overlay_module(provider);
    module.tables[0].entries.push(ScannedEntry {
        name: "C_Sign",
        object: dependency,
        object_path: OVERLAY_PATH.into(),
        file_offset: DANGLING_OFFSET,
    });
    let mut pins = overlay_pins(&[(provider, OVERLAY_SHA, 1)]);
    let dependency_module = overlay_module(dependency);
    let mut dependency_pins = overlay_view_pin(&dependency_module, 2, OVERLAY_SHA, 1, false);
    own_all_raws(&mut pins);
    own_all_raws(&mut dependency_pins);
    assert!(pins.absorb(dependency_pins).is_empty());
    let mut engine = Engine::empty();
    let candidate = engine
        .live_candidate_with_pending(
            pins,
            vec![module],
            Vec::new(),
            None,
            &BTreeSet::new(),
            &BTreeSet::new(),
            &BTreeSet::new(),
            None,
        )
        .expect("a live candidate builds over the refused table");
    assert_eq!(candidate.modules.len(), 1);
    let entries = &candidate.modules[0].scanned.tables[0].entries;
    assert!(
        entries.is_empty(),
        "unproven live entries never bind: {entries:?}"
    );
    let skips = &engine.publish.counters.object_skips;
    assert_eq!(skips.len(), 2, "both unproven entries refuse: {skips:?}");
    for skip in skips {
        assert!(
            skip.reason.contains("not attached"),
            "the refusal names the outcome: {}",
            skip.reason
        );
    }
    assert!(
        candidate.plan.slots.is_empty(),
        "no attach slot for refused entries: {:?}",
        candidate.plan.slots
    );
}

#[test]
fn rebuild_discovered_refuses_uncorroborated_entries_in_every_scope() {
    // Pins the rebuild-site wiring in every scope: `rebuild_discovered`
    // binds through the strict variant for pid, cgroup and system
    // scopes alike (target safety is absolute), so uncorroborated
    // entries without a function-entry proof refuse everywhere.
    // Reverting the call site to the default bind must fail this test.
    const DANGLING_OFFSET: u64 = 0x20;
    let scopes: Vec<(&str, Scope)> = vec![
        ("pid", Scope::Pid(std::process::id())),
        (
            "cgroup",
            Scope::Cgroup {
                id: 1,
                path: PathBuf::from("/sys/fs/cgroup/test"),
                dir: std::sync::Arc::new(std::fs::File::open("/dev/null").unwrap()),
            },
        ),
        ("system", Scope::System),
    ];
    for (label, scope) in scopes {
        let provider = overlay_key(62);
        let dependency = overlay_key(63);
        let mut module = overlay_module(provider);
        module.tables[0].entries.push(ScannedEntry {
            name: "C_Sign",
            object: dependency,
            object_path: OVERLAY_PATH.into(),
            file_offset: DANGLING_OFFSET,
        });
        let mut pins = overlay_pins(&[(provider, OVERLAY_SHA, 1)]);
        let dependency_module = overlay_module(dependency);
        let mut dependency_pins = overlay_view_pin(&dependency_module, 2, OVERLAY_SHA, 1, false);
        own_all_raws(&mut pins);
        own_all_raws(&mut dependency_pins);
        assert!(pins.absorb(dependency_pins).is_empty());
        let view = ProcessView::open(module.view, std::process::id()).unwrap();
        let mut discovered = lifecycle_discovered(vec![view]);
        discovered.inputs.scope = scope;
        discovered.view_table.scan_inputs.insert(
            module.view,
            ScanInput {
                modules: vec![module],
                pins,
                counters: DiscoveryCounters::default(),
            },
        );
        rebuild_discovered(&mut discovered).unwrap();
        let skips = &discovered.publish.counters.object_skips;
        assert_eq!(
            skips.len(),
            2,
            "both unproven entries refuse in {label} scope: {skips:?}"
        );
        for skip in skips {
            assert!(
                skip.reason.contains("not attached"),
                "the {label} refusal names the outcome: {}",
                skip.reason
            );
        }
        assert!(
            !discovered
                .publish.plan
                .slots
                .iter()
                .any(|slot| slot.file_offset == DANGLING_OFFSET || slot.file_offset == 0x1000),
            "no {label} attach slot for refused entries: {:?}",
            discovered.publish.plan.slots
        );
    }
}

/// Needle: the teardown-deferral budget has one owner. Every write of the
/// `teardown_deferral` field stays exactly the pass-entry owner
/// (`begin_teardown_pass`), the needle-pinned `discover_plan` inline reset
/// above, and the constructor init — and no coordinator or inventory file
/// writes the field directly. A future entry that assigns the field
/// instead of calling the owner fails here and gets routed through it.
#[test]
fn teardown_budget_writes_stay_with_the_single_owner() {
    let source = crate::test_support::split_sources::read("src/discovery/engine.rs");
    let resets: Vec<&str> = source
        .lines()
        .filter(|line| line.contains("teardown_deferral =") && !line.contains("=="))
        .collect();
    assert_eq!(
        resets.len(),
        2,
        "exactly two field resets: the owner and the discover inline one, got: {resets:?}"
    );
    assert!(
        resets
            .iter()
            .any(|line| line.trim() == "self.teardown_deferral = TeardownDeferralBudget::new();"),
        "the pass-entry owner keeps its reset: {resets:?}"
    );
    assert!(
        resets
            .iter()
            .any(|line| line.trim()
                == "discovered.teardown_deferral = TeardownDeferralBudget::new();"),
        "the discover inline reset stays needle-pinned: {resets:?}"
    );
    let inits: Vec<&str> = source
        .lines()
        .filter(|line| line.trim_start().starts_with("teardown_deferral:"))
        .collect();
    assert_eq!(
        inits.len(),
        2,
        "the field declaration plus the constructor init only, got: {inits:?}"
    );
    assert!(
        inits
            .iter()
            .any(|line| line.trim() == "teardown_deferral: TeardownDeferralBudget::new(),"),
        "the constructor init stays: {inits:?}"
    );
    for (name, source) in [
        (
            "inventory.rs",
            crate::test_support::split_sources::read("src/discovery/inventory.rs"),
        ),
        (
            "inventory_coordinator.rs",
            crate::test_support::split_sources::read("src/discovery/inventory_coordinator.rs"),
        ),
        (
            "cgroup_native_owner_tests.rs",
            crate::test_support::split_sources::read("src/discovery/cgroup_native_owner_tests.rs"),
        ),
    ] {
        // Test twins spend the budget through the `#[cfg(test)]` helper,
        // on the same line or the next; production has no such shape (it
        // cannot call it), so anything else assigning the field here
        // bypasses the owner.
        let lines: Vec<&str> = source.lines().collect();
        let mut writes = Vec::new();
        for (index, line) in lines.iter().enumerate() {
            if !line.contains("teardown_deferral =") || line.contains("==") {
                continue;
            }
            let continued = lines
                .get(index + 1)
                .is_some_and(|next| next.contains("with_remaining"));
            if !line.contains("with_remaining") && !continued {
                writes.push(*line);
            }
        }
        assert!(
            writes.is_empty(),
            "{name} never writes the budget field directly; entries call the owner: {writes:?}"
        );
    }
}

/// A loader scan in a new batch gets a fresh teardown-deferral budget
/// even when the previous tick spent it: the batch entry resets before
/// the loader phase, not only the inventory tick after it. The probe
/// snapshots what the loader-arm catch-up scan saw; the fixture child
/// stays alive, so no real teardown wait runs and the snapshot is exact.
#[test]
fn loader_scan_after_spent_tick_gets_fresh_teardown_budget() {
    use std::time::Duration;
    let (_fixture, mut engine, mut session, _key) = loader_arm_catchup_route();
    // Simulate the previous tick's spent budget.
    engine.teardown_deferral = TeardownDeferralBudget::with_remaining(Duration::ZERO);
    let before = engine.loader.loader_memory_scan_attempts;
    engine.loader.loader_arm_scan_after_scan = Some(|engine| {
        engine.loader.loader_arm_scan_teardown_remaining_for_test =
            Some(engine.teardown_deferral.remaining());
    });
    engine
        .with_live_frame(|engine| apply_ordinary_batch(engine, &mut session, Vec::new()))
        .unwrap();
    assert_eq!(
        engine.loader.loader_memory_scan_attempts,
        before + 1,
        "the batch ran the loader-arm catch-up scan"
    );
    let seen = engine
        .loader.loader_arm_scan_teardown_remaining_for_test
        .expect("the probe ran at the loader scan");
    assert_eq!(
        seen,
        TeardownDeferralBudget::new().remaining(),
        "the loader scan sees a fresh budget, not the spent tick's"
    );
}

/// A loader scan in a backlog quantum gets a fresh teardown-deferral
/// budget even when the previous tick spent it: the backlog entry owns
/// its pass budget exactly like the batch entry. The record-path probe
/// snapshots what the dispatched loader scan saw; the fixture child
/// stays alive, so no real teardown wait runs and the snapshot is exact.
#[test]
fn loader_scan_after_spent_tick_gets_fresh_teardown_budget_on_backlog() {
    use std::time::Duration;
    let (_fixture, mut engine, _context, record, mut session) = armed_seed_route(1);
    // Simulate the previous tick's spent budget.
    engine.teardown_deferral = TeardownDeferralBudget::with_remaining(Duration::ZERO);
    let scans_before = engine.turnover.deep_scans;
    let attempts_before = engine.loader.loader_memory_scan_attempts;
    engine.loader.loader_record_scan_after_scan = Some(|engine| {
        engine.loader.loader_record_scan_teardown_remaining_for_test =
            Some(engine.teardown_deferral.remaining());
    });
    engine
        .intake.pending_discovery_records
        .push(QueuedDiscoveryRecord {
            record,
            terminal_owner: None,
            terminal_exports: Vec::new(),
        });
    engine
        .service_backlog_quantum(&mut session)
        .expect("the backlog quantum dispatches the loader record");
    assert_eq!(
        engine.loader.loader_memory_scan_attempts,
        attempts_before + 1,
        "the quantum ran the record-path loader scan"
    );
    assert_eq!(engine.turnover.deep_scans, scans_before + 1, "exactly that scan ran");
    let seen = engine
        .loader.loader_record_scan_teardown_remaining_for_test
        .expect("the probe ran at the loader scan");
    assert_eq!(
        seen,
        TeardownDeferralBudget::new().remaining(),
        "the loader scan sees a fresh budget, not the spent tick's"
    );
}

/// A loader scan in a collected-finish pass gets a fresh teardown-deferral
/// budget even when the previous tick spent it: the finish entry owns its
/// pass budget exactly like the batch entry. The record-path probe
/// snapshots what the dispatched loader scan saw; the fixture child
/// stays alive, so no real teardown wait runs and the snapshot is exact.
#[test]
fn loader_scan_after_spent_tick_gets_fresh_teardown_budget_on_collected_finish() {
    use std::time::Duration;
    let (_fixture, mut engine, _context, record, mut session) = armed_seed_route(1);
    // Simulate the previous tick's spent budget.
    engine.teardown_deferral = TeardownDeferralBudget::with_remaining(Duration::ZERO);
    let scans_before = engine.turnover.deep_scans;
    let attempts_before = engine.loader.loader_memory_scan_attempts;
    engine.loader.loader_record_scan_after_scan = Some(|engine| {
        engine.loader.loader_record_scan_teardown_remaining_for_test =
            Some(engine.teardown_deferral.remaining());
    });
    engine
        .service_collected_finish_records(&mut session, vec![record], 0, 1)
        .expect("finish dispatches the loader record");
    assert_eq!(
        engine.loader.loader_memory_scan_attempts,
        attempts_before + 1,
        "finish ran the record-path loader scan"
    );
    assert_eq!(engine.turnover.deep_scans, scans_before + 1, "exactly that scan ran");
    let seen = engine
        .loader.loader_record_scan_teardown_remaining_for_test
        .expect("the probe ran at the loader scan");
    assert_eq!(
        seen,
        TeardownDeferralBudget::new().remaining(),
        "the loader scan sees a fresh budget, not the spent tick's"
    );
}

/// A loader scan in a finish terminal-batch drain gets a fresh
/// teardown-deferral budget even when the previous tick spent it: the
/// finish entry owns its pass budget on the terminal-drain branch too.
/// The record-path probe snapshots what the drained loader scan saw; the
/// fixture child stays alive, so no real teardown wait runs and the
/// snapshot is exact.
#[test]
fn loader_scan_after_spent_tick_gets_fresh_teardown_budget_on_finish_drain() {
    use std::time::Duration;
    let (_fixture, mut engine, context, record, mut session) = armed_seed_route(1);
    engine
        .begin_terminal_drain(context, Vec::new(), || Ok::<(), anyhow::Error>(()))
        .expect("the terminal drain opens")
        .expect("the drain body runs");
    engine
        .retain_terminal_batch([record], true, 0)
        .expect("the loader record joins the complete batch");
    // Simulate the previous tick's spent budget.
    engine.teardown_deferral = TeardownDeferralBudget::with_remaining(Duration::ZERO);
    let scans_before = engine.turnover.deep_scans;
    let attempts_before = engine.loader.loader_memory_scan_attempts;
    engine.loader.loader_record_scan_after_scan = Some(|engine| {
        engine.loader.loader_record_scan_teardown_remaining_for_test =
            Some(engine.teardown_deferral.remaining());
    });
    engine
        .service_collected_finish_records(&mut session, Vec::new(), 0, 1)
        .expect("finish drains the terminal batch");
    assert_eq!(
        engine.loader.loader_memory_scan_attempts,
        attempts_before + 1,
        "finish drained the terminal loader scan"
    );
    assert_eq!(engine.turnover.deep_scans, scans_before + 1, "exactly that scan ran");
    let seen = engine
        .loader.loader_record_scan_teardown_remaining_for_test
        .expect("the probe ran at the loader scan");
    assert_eq!(
        seen,
        TeardownDeferralBudget::new().remaining(),
        "the loader scan sees a fresh budget, not the spent tick's"
    );
}

// ============================================================================
// Merge-ownership table: the internal merge-ownership spec, §9. One case
// per entry point × invariant cell; shared builders and oracle bundles
// below keep the cells uniform. Base expectations (production code at
// `55be66b9e`): RED where the base violates the model, GREEN where the base
// already holds it (non-vacuity for those via the guard-disabled mutant run,
// recorded in the lane report). Pre-existing twins cover two cells and are
// cited, not duplicated. E8/E9 rows live in `inventory_claims_tests.rs`
// (native inventory harness); E5-merge and E2/E3/E6/E7/E8-merge are N/A (no
// controllable merge seam — the shared `merge_scanned_module` mechanism is
// covered at Direct/E1/E4/E9); E10–E12 ride the ungated fresh-scan binder,
// covered by the existing binder tests as authority-all controls.
//
// Ownership cells (retired R claimless, live owners intact, pins resolvable):
//   E1 inventory × shared-pin      → merge_ownership_e1_inventory_shared_pin_stays_claimless (RED)
//   E1 inventory × view-id reuse   → merge_ownership_e1_reused_view_id_releases_while_carried_row_rides (GREEN)
//   E1 inventory × shared decay    → merge_ownership_e1_inventory_shared_pin_empty_preserve_ends_carry (GREEN guard)
//   E1 inventory × carried         → generational_removal_carry_stays_claimless_across_unrelated_refresh (pre-existing, GREEN)
//   E2 conservative × shared-pin   → merge_ownership_e2_conservative_shared_pin_stays_claimless (RED)
//   E2 conservative × carried      → owned_run_conservative_replay_keeps_carried_pins_claimless (pre-existing, GREEN)
//   E3 loader × shared-pin/carried → merge_ownership_e3_loader_* (GREEN)
//   E4 lowering × shared-pin/carried → merge_ownership_e4_lowering_* (GREEN, choke-direct)
//   E5 loader scan × shared-pin/carried → merge_ownership_e5_loader_scan_* (GREEN, choke-direct)
//   E6 learned × shared-pin/carried → merge_ownership_e6_learned_staging_* (GREEN, choke-direct)
//   E7 selection × shared-pin/carried → merge_ownership_e7_selection_* (GREEN, choke-direct)
// D2 guards (applies refuse R-riding candidates; Step 2 preserves this):
//   merge_ownership_e4_lowering_refuses_with_r_riding (GREEN)
//   merge_ownership_e5_loader_scan_refuses_with_r_riding (GREEN)
//   merge_ownership_e6_learned_staging_refuses_with_r_riding (GREEN)
// Entry-outcome case table (each cell through its production entry):
//   merge_ownership_entry_outcomes_follow_the_case_table (GREEN, 13
//   cells: E1/E2/E4/E5/E6/E7 carried→refused with a witnessed cause,
//   healthy→committed; E7 cells are that entry's first full-entry
//   coverage; E3/E8/E9 named inside)
// Fresh-scan authority-all controls: E10 `rebuild_discovered`
// (`scan_and_prearm_for_one_split_file_build_one_provider` plus
// siblings), E11 `scan_reconciled_snapshot`
// (`merge_ownership_e11_snapshot_binds_fresh_views_with_claims`), E12
// `bind_collection` (`privileged_k1_no_route_collect_system_witness`
// ignored privileged + `staged_count_manifest_defers_to_the_next_pass`).
// (E4/E5/E6/E7 are choke-direct: the full entries refuse R-riding
// candidates at live admission, so the ownership seam is each entry's
// exact choke call with its tick events, mirrored argument-for-argument.
// E8 commits without a generation check, so it drives the real entry.)
// Merge cells (links bound to one mapping; history coalesced):
//   Direct × addr-change  → merge_ownership_direct_multi_row_link_drops_on_superseded_mapping (RED)
//   Direct × repeat-remap → merge_ownership_direct_repeated_remap_coalesces_unlinked_history (RED)
//   Direct × planner      → merge_ownership_direct_multi_row_union_grants_no_linkage (RED)
//   E1 × addr-change/repeat → merge_ownership_e1_refresh_* (RED)
//   E4 × addr-change/repeat → merge_ownership_e4_lowered_* (RED)
//
// View ids 90/91/92/93 belong to this section's fixtures: R retires (never
// listed), L co-owns R's pin while listed live, B is an unrelated live view.

const MO_VIEW_R: u32 = 90;
const MO_VIEW_L: u32 = 91;
const MO_VIEW_B: u32 = 92;
const MO_VIEW_FRESH: u32 = 93;

fn mo_mount_namespace(id: u32) -> crate::process::MountNamespaceId {
    crate::process::MountNamespaceId {
        device: 1,
        inode: u64::from(id),
    }
}

struct MoSharedPin {
    module_r: ScannedModule,
    module_l: ScannedModule,
    pins: PinnedObjects,
    object: PinnedObjectId,
}

/// Two views, one canonical pin: R and L map the same file (same maps key,
/// pin and digest), so absorb merges their pins into one id with two raw
/// aliases — the production same-open-file shape, with no overlay
/// uncertainty. L's raw ownership is recorded (production pins record it);
/// R's never is (R retires before the entry under test runs).
fn mo_shared_pin_parts() -> MoSharedPin {
    let key = overlay_key(u64::from(MO_VIEW_R));
    let module_r = overlay_module(key);
    assert_eq!(module_r.view, ProcessViewId::for_test(MO_VIEW_R));
    let mut module_l = overlay_module(key);
    module_l.view = ProcessViewId::for_test(MO_VIEW_L);
    module_l.mount_namespace = mo_mount_namespace(MO_VIEW_L);
    let mut pins = overlay_view_pin(&module_l, 1000, OVERLAY_SHA, 1, false);
    record_scan_ownership(&mut pins, module_l.view, key, &module_l.path);
    let skips = pins.absorb(overlay_view_pin(&module_r, 999, OVERLAY_SHA, 1, false));
    assert!(
        skips.is_empty(),
        "exact same-file pins merge cleanly: {skips:?}"
    );
    let object_r = pins.id_for_scanned(&module_r, key, &module_r.path);
    let object_l = pins.id_for_scanned(&module_l, key, &module_l.path);
    assert_eq!(object_r, object_l, "both views resolve one canonical pin");
    let object = object_r.expect("the shared pin resolves");
    // Strict-bind evidence: the synthetic entries use fake offsets no
    // real ELF proves, so backfill function-start proof for the rebuild
    // choke (which binds strictly); claim authority is unaffected.
    pins.prove_scanned_entries_for_test(&[module_r.clone(), module_l.clone()]);
    MoSharedPin {
        module_r,
        module_l,
        pins,
        object,
    }
}

struct MoSolePin {
    module_r: ScannedModule,
    module_b: ScannedModule,
    pins: PinnedObjects,
    object_r: PinnedObjectId,
    object_b: PinnedObjectId,
}

/// R alone on its pin plus an unrelated live view B: the sole-carry shape.
fn mo_sole_pin_parts() -> MoSolePin {
    let module_r = overlay_module(overlay_key(u64::from(MO_VIEW_R)));
    let module_b = overlay_module(overlay_key(u64::from(MO_VIEW_B)));
    let mut pins = overlay_view_pin(&module_r, 999, OVERLAY_SHA, 1, false);
    // Two files with the same bytes.
    let dir = tempfile::tempdir().unwrap();
    let mut other = overlay_view_pin(&module_b, 1001, OVERLAY_SHA, 2, false);
    crate::discovery::identity::test_fixture::reback(&mut other, &crate::discovery::identity::test_fixture::backing_file(&dir, "other.so"));
    let skips = pins.absorb(other);
    assert!(skips.is_empty(), "{skips:?}");
    record_scan_ownership(&mut pins, module_b.view, module_b.key, &module_b.path);
    let object_r = pins
        .id_for_scanned(&module_r, module_r.key, &module_r.path)
        .expect("R's pin resolves");
    let object_b = pins
        .id_for_scanned(&module_b, module_b.key, &module_b.path)
        .expect("B's pin resolves");
    assert_ne!(object_r, object_b, "sole pins stay distinct objects");
    // Strict-bind evidence, as in the shared-pin parts above.
    pins.prove_scanned_entries_for_test(&[module_r.clone(), module_b.clone()]);
    MoSolePin {
        module_r,
        module_b,
        pins,
        object_r,
        object_b,
    }
}

/// Bind fixture modules and shape R as carried: R's module stays bound
/// (exact attached targets ride) but R owns no claims — the exact shape a
/// removal carry plus its claimless rebind leave behind.
fn mo_bind_and_carry(pins: &mut PinnedObjects, modules: &[ScannedModule]) -> Vec<ReconciledModule> {
    let (bound, skipped) = bind_scanned_modules(modules, pins);
    assert!(skipped.is_empty(), "{skipped:?}");
    assert_eq!(bound.len(), modules.len(), "every fixture module binds");
    pins.drop_view_claims(ProcessViewId::for_test(MO_VIEW_R));
    assert!(
        pins.view_claims(ProcessViewId::for_test(MO_VIEW_R)).is_none(),
        "the fixture starts with R carried"
    );
    bound
}

/// How many currency-check refusals the engine recorded: a carried-riding
/// candidate refused at the generation check records the loud `live
/// discovery generation` marker. An entry that returns early records
/// nothing, and a refusal for any other cause records a different
/// marker — so the count proves the entry attempted the apply and
/// refused for that specific cause.
fn mo_generation_markers(engine: &Engine) -> usize {
    engine
        .publish.counters
        .object_skips
        .iter()
        .filter(|skip| {
            skip.subject == "live discovery generation"
                && skip.reason
                    == "candidate generation changed before mutation; canonical identity, plan, and links were unchanged"
        })
        .count()
}

/// The retired view owns no claims — the terminal-retirement oracle.
fn mo_assert_retired_claimless(pinned: &PinnedObjects, what: &str) {
    assert!(
        pinned.view_claims(ProcessViewId::for_test(MO_VIEW_R)).is_none(),
        "the retired view owns no claims ({what})"
    );
}

/// A live owner keeps its claims, its pin stays resolvable, its module
/// binds, and its slot stays attached.
fn mo_assert_live_owner(
    pinned: &PinnedObjects,
    modules: &[ReconciledModule],
    plan: &plan::AttachPlan,
    view: ProcessViewId,
    object: PinnedObjectId,
    what: &str,
) {
    let claims = pinned
        .view_claims(view)
        .unwrap_or_else(|| panic!("the live view keeps its claims ({what})"));
    assert!(
        claims.pins.contains(&object)
            || claims.tables.contains(&object)
            || claims.targets.iter().any(|(id, _)| *id == object),
        "the live view's claims still name its object ({what})"
    );
    assert!(
        pinned.summary(object).is_some(),
        "the live pin stays resolvable ({what})"
    );
    assert!(
        modules.iter().any(|module| module.object == object),
        "the live module still binds ({what})"
    );
    assert!(
        plan.slots
            .iter()
            .any(|slot| plan.is_active(slot.index) && slot.object == object),
        "the live slot stays attached ({what})"
    );
}

/// The exact fresh grant for one bound row: tables name the row's object
/// once per table, targets pair each kept entry's object with its file
/// offset, and pins append the module object plus each kept entry's
/// object after the caller-supplied scan layer. A denied row files none
/// of it, so every conjunct fails under a deny-all mutation.
fn mo_assert_exact_row_claims(
    pinned: &PinnedObjects,
    module: &ReconciledModule,
    scan_prefix: &[PinnedObjectId],
    what: &str,
) {
    let view = module.scanned.view;
    let claims = pinned
        .view_claims(view)
        .unwrap_or_else(|| panic!("the live view owns its row claims ({what})"));
    assert_eq!(
        claims.tables,
        vec![module.object; module.scanned.tables.len()],
        "the row grant names its object once per table ({what})"
    );
    let expected_targets: Vec<(PinnedObjectId, u64)> = module
        .scanned
        .tables
        .iter()
        .zip(&module.entry_objects)
        .flat_map(|(table, ids)| {
            table
                .entries
                .iter()
                .zip(ids)
                .map(|(entry, id)| (*id, entry.file_offset))
        })
        .collect();
    assert_eq!(
        claims.targets, expected_targets,
        "the row grant pairs each kept entry with its offset ({what})"
    );
    let mut expected_pins = scan_prefix.to_vec();
    expected_pins.push(module.object);
    expected_pins.extend(module.entry_objects.iter().flatten().copied());
    assert_eq!(
        claims.pins, expected_pins,
        "the row grant appends its pins after the scan layer ({what})"
    );
}

/// The captured pre-mutation candidate riding the carried view: every
/// carried-cell driver arms the apply seam, so a missing capture means
/// the entry never attempted its apply.
fn mo_captured_carried_candidate(engine: &Engine) -> &CapturedCandidateForTest {
    assert!(
        !engine.apply_knobs.captured_candidates_for_test.is_empty(),
        "the refused entry attempted its apply"
    );
    engine
        .apply_knobs.captured_candidates_for_test
        .iter()
        .find(|captured| {
            captured
                .modules
                .iter()
                .any(|module| module.scanned.view == ProcessViewId::for_test(MO_VIEW_R))
        })
        .expect("one captured candidate rides the carried row")
}

/// One view's candidate scan layer: what the choke's reset leaves for
/// the view's recorded scan pins, computed from observed pins through
/// the production reset. Callers snapshot the candidate's input pins
/// before the entry runs.
fn mo_scan_layer(pinned: &PinnedObjects, view: ProcessViewId) -> Vec<PinnedObjectId> {
    let mut snapshot = pinned.clone();
    snapshot.reset_derived_claims();
    snapshot.reset_scan_pin_claims();
    snapshot
        .view_claims(view)
        .map(|claims| claims.pins.clone())
        .unwrap_or_default()
}

/// The discarded candidate's ownership: the carried view owns nothing,
/// exactly the expected owners hold entries, and every non-carried
/// row's grant is exact over its scan layer. `scans` overrides the
/// default scan layer (the row's own object: one recorded scan pin for
/// the row's key and path) for views with a richer recorded layer;
/// rowless owners hold no grant and the driver pins their exact shape
/// beside this call.
fn mo_assert_discarded_candidate_ownership(
    captured: &CapturedCandidateForTest,
    owners: &BTreeSet<ProcessViewId>,
    scans: &BTreeMap<ProcessViewId, Vec<PinnedObjectId>>,
    what: &str,
) {
    mo_assert_retired_claimless(&captured.pinned, what);
    assert_eq!(
        captured
            .pinned
            .ownership_views_for_test()
            .into_iter()
            .collect::<BTreeSet<_>>(),
        *owners,
        "exactly the expected owners hold discarded-candidate claims ({what})"
    );
    for module in &captured.modules {
        if module.scanned.view == ProcessViewId::for_test(MO_VIEW_R) {
            continue;
        }
        assert!(
            owners.contains(&module.scanned.view),
            "every discarded live row is expected ({what}): {:?}",
            module.scanned.view
        );
        let scan = scans
            .get(&module.scanned.view)
            .cloned()
            .unwrap_or_else(|| vec![module.object]);
        mo_assert_exact_row_claims(&captured.pinned, module, &scan, what);
    }
}

/// A carried pin stays resolvable. A sole-carried pin reads as carried
/// coverage; a live-co-owned pin is owned, never carried — the object
/// predicate and the per-view retirement it must not stand in for.
fn mo_assert_carried_pin(
    pinned: &PinnedObjects,
    modules: &[ReconciledModule],
    plan: &plan::AttachPlan,
    object: PinnedObjectId,
    sole: bool,
    what: &str,
) {
    assert!(
        pinned.summary(object).is_some(),
        "the carried pin stays resolvable ({what})"
    );
    assert!(
        modules.iter().any(|module| module.object == object),
        "the carried module still binds ({what})"
    );
    assert!(
        plan.slots
            .iter()
            .any(|slot| plan.is_active(slot.index) && slot.object == object),
        "the carried slot stays attached ({what})"
    );
    if sole {
        assert!(
            pinned.carried_ids().contains(&object),
            "the sole-carried pin reads as carried coverage ({what})"
        );
    } else {
        assert!(
            !pinned.carried_ids().contains(&object),
            "a live-co-owned pin is owned, not carried ({what})"
        );
    }
}
