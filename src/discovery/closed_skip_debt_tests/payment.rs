//! SPDX-License-Identifier: GPL-3.0-or-later
//! SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
//! What pays an owed hook: exactly that hook, attached.

use super::*;

/// F2 probe (a), permanent: an exact static re-attach pays at commit,
/// before the export payment point — so when the spent frame skips
/// the export loop, capture end still files no row. The inventory
/// apply is not frame-gated while the export payment point is; without
/// post-commit reconciliation the settled debt would file a false
/// "never attached again" row.
#[test]
fn frame_skipped_export_after_exact_static_reattach_files_no_row() {
    let (_fixture, mut engine, record, mut session, view, _pid) = closed_loader_record_route();
    let _ = apply_closed_batch(&mut engine, &mut session, vec![record]);
    assert!(
        engine.attach_debt.closed_skip_debt.contains_key(&view),
        "the closed scan owes its skip"
    );
    // Static-only debt: the open refreshed wrapper attempts dynamic
    // work (paying that half) but cannot settle blocked statics.
    let mut additions = true;
    engine.attach_refreshed_exports(view, &mut session, &mut additions);
    let debt = engine
        .attach_debt
        .closed_skip_debt
        .get(&view)
        .cloned()
        .expect("static debt survives the open wrapper");
    assert!(
        !debt.exports.is_owed() && !debt.getters.is_owed(),
        "static-only before the tick: {debt:?}"
    );
    assert!(
        !debt.static_targets.is_empty() || !debt.static_seeds.is_empty(),
        "static work is owed: {debt:?}"
    );
    // The tick with the frame already spent: the inventory apply
    // commits, the export payment point defers.
    engine.frame.frame_deadline_ns = Some(0);
    let dynamic_before = session.dynamic_attach_calls.len();
    refresh_inventory_with(&mut engine, &mut session);
    assert!(
        engine.frame.frame_deferred,
        "the spent frame explicitly deferred export work"
    );
    assert_eq!(
        session.dynamic_attach_calls.len(),
        dynamic_before,
        "no export attach ran after the re-attach"
    );
    for target in &debt.static_targets {
        assert!(
            engine.publish.plan.slots.iter().any(|slot| {
                engine.publish.plan.is_active(slot.index)
                    && slot.object == target.hook.object
                    && slot.file_offset == target.hook.file_offset
            }),
            "every owed target exact-active: {target:?}"
        );
    }
    for seed in &debt.static_seeds {
        assert!(
            engine.publish.plan.slots.iter().any(|slot| {
                engine.publish.plan.is_active(slot.index)
                    && slot.object == seed.object
                    && slot.file_offset == seed.file_offset
            }),
            "every owed seed exact-active: {seed:?}"
        );
    }
    assert!(
        !view_debt_unpaid(&engine, view),
        "the committed re-attach settled the debt before the skipped export: {:?}",
        engine.attach_debt.closed_skip_debt
    );
    engine.frame.frame_deadline_ns = None;
    engine.settle_frame_deferrals_at_capture_end();
    assert_eq!(
        unretried_skip_rows(&engine),
        0,
        "no false loss is named for re-attached hooks"
    );
}

/// F2 probe (b), permanent: an exact static re-attach pays at commit,
/// before any same-tick release can observe the debt. The batch's
/// inventory apply commits the owed hooks (the export wrapper never
/// runs inside a batch); the production release that follows — the
/// same call the tick's record pass makes — then files no row.
#[test]
fn release_after_exact_static_reattach_files_no_row() {
    let (_fixture, mut engine, record, mut session, view, _pid) = closed_loader_record_route();
    let _ = apply_closed_batch(&mut engine, &mut session, vec![record]);
    assert!(
        engine.attach_debt.closed_skip_debt.contains_key(&view),
        "the closed scan owes its skip"
    );
    let mut additions = true;
    engine.attach_refreshed_exports(view, &mut session, &mut additions);
    let debt = engine
        .attach_debt
        .closed_skip_debt
        .get(&view)
        .cloned()
        .expect("static debt survives the open wrapper");
    assert!(
        !debt.exports.is_owed() && !debt.getters.is_owed(),
        "static-only before the re-attach: {debt:?}"
    );
    apply_ordinary_batch(&mut engine, &mut session, Vec::new()).unwrap();
    for target in &debt.static_targets {
        assert!(
            engine.publish.plan.slots.iter().any(|slot| {
                engine.publish.plan.is_active(slot.index)
                    && slot.object == target.hook.object
                    && slot.file_offset == target.hook.file_offset
            }),
            "every owed target exact-active: {target:?}"
        );
    }
    assert!(
        !view_debt_unpaid(&engine, view),
        "the committed re-attach settled the debt inside the batch: {:?}",
        engine.attach_debt.closed_skip_debt
    );
    engine.release_view_id(view);
    engine.settle_frame_deferrals_at_capture_end();
    assert_eq!(
        unretried_skip_rows(&engine),
        0,
        "no false loss is named for re-attached hooks"
    );
}

/// A later loader record for the same view in an open batch
/// re-scans the provider; its apply re-derives the first scan's
/// blocked static slots when the modules are still mapped.
#[test]
fn later_loader_record_rederives_blocked_static_slots() {
    let (_fixture, mut engine, record, mut session, view, _pid) = closed_loader_record_route();
    let _ = apply_closed_batch(&mut engine, &mut session, vec![record]);
    assert!(
        engine.attach_debt.closed_skip_debt.contains_key(&view),
        "the closed scan owes its skip"
    );
    let closed_static: usize = session.attached_requests.iter().map(Vec::len).sum();
    session.counters.loader_hits = 2;
    apply_ordinary_batch(&mut engine, &mut session, vec![record]).unwrap();
    let open_static: usize = session.attached_requests.iter().map(Vec::len).sum();
    assert!(
        open_static > closed_static,
        "the loader re-scan re-attempts the blocked static slots: closed={closed_static} open={open_static} debt={:?}",
        engine.attach_debt.closed_skip_debt,
    );
}

/// Only an attach that runs pays the debt: a refreshed attach that
/// skips again while additions are still closed keeps it, so capture
/// end still names the work.
#[test]
fn refreshed_attach_skipped_again_keeps_the_debt() {
    let (_fixture, mut engine, record, mut session, view, _pid) = closed_loader_record_route();
    let _ = apply_closed_batch(&mut engine, &mut session, vec![record]);
    assert!(engine.attach_debt.closed_skip_debt.contains_key(&view));
    let attached = session.dynamic_attach_calls.len();
    let mut additions = false;
    let outcome = engine.attach_refreshed_exports(view, &mut session, &mut additions);
    assert!(outcome.2, "the closed refreshed attach skipped again");
    assert_eq!(session.dynamic_attach_calls.len(), attached);
    assert!(
        engine.attach_debt.closed_skip_debt.contains_key(&view),
        "still owed"
    );
    engine.settle_frame_deferrals_at_capture_end();
    assert_eq!(unretried_skip_rows(&engine), 1);
}

/// The refreshed wrapper owes the dynamic skip it makes itself. The
/// fixture above cannot pin that: its loader-owed debt survives the
/// refresh either way, so `wrapper-owe-dynamic-off` survived the
/// mutation sweep on it. Production reaches this state without a
/// loader-owed debt: a startup later-view skipped after a mid-attach
/// closure (`getter.rs`, the startup attach loop) was never loader
/// owed, so without the wrapper's own owe its skip would stay unnamed.
/// Dropping the loader's debt here isolates exactly that owe.
#[test]
fn refreshed_attach_owes_the_dynamic_skip_it_makes() {
    let (_fixture, mut engine, record, mut session, view, _pid) = closed_loader_record_route();
    let _ = apply_closed_batch(&mut engine, &mut session, vec![record]);
    assert!(
        engine.attach_debt.closed_skip_debt.contains_key(&view),
        "the closed scan owes its skip"
    );
    engine.attach_debt.closed_skip_debt.clear();
    assert!(
        engine
            .publish
            .modules
            .iter()
            .any(|module| module.scanned.view == view),
        "vacuous unless the provider module stays scanned"
    );
    let attached = session.dynamic_attach_calls.len();
    let mut additions = false;
    let outcome = engine.attach_refreshed_exports(view, &mut session, &mut additions);
    assert!(outcome.2, "the closed refreshed attach skipped again");
    assert_eq!(
        session.dynamic_attach_calls.len(),
        attached,
        "closed additions attach no export hook"
    );
    let owed = engine.attach_debt.closed_skip_debt[&view].clone();
    assert!(
        !owed.exports.hooks.is_empty(),
        "owed by exact hook: {owed:?}"
    );
    assert_eq!(
        ClosedSkipDebt {
            exports: OwedExports::default(),
            ..owed
        },
        ClosedSkipDebt::default(),
        "the wrapper owes exactly the module exports it listed and skipped"
    );
    engine.settle_frame_deferrals_at_capture_end();
    assert_eq!(unretried_skip_rows(&engine), 1);
}

/// Blocker 2: a loader re-scan pays the dynamic and static work it
/// re-attached, with no tick involved, so capture end names no false
/// loss. The record path has no frame gate: even with the frame
/// deadline crossed, the re-scan attaches (a future frame check there
/// would silently strand the debt it no longer pays). Before, the
/// re-attach left the debt and capture end filed a loss row for
/// recovered hooks.
#[test]
fn loader_rescan_pays_dynamic_and_static_without_a_tick() {
    let (_fixture, mut engine, record, mut session, view, _pid) = closed_loader_record_route();
    let _ = apply_closed_batch(&mut engine, &mut session, vec![record]);
    assert!(
        engine.attach_debt.closed_skip_debt.contains_key(&view),
        "the closed scan owes its skip"
    );
    engine.frame.frame_deadline_ns = Some(0);
    let context = engine.loader_registry.ids_for_view(view)[0];
    let dynamic_before = session.dynamic_attach_calls.len();
    let static_before: usize = session.attached_requests.iter().map(Vec::len).sum();
    let mut additions = true;
    engine
        .process_validated_loader_scan(
            0,
            context,
            Some(1_000_000),
            None,
            None,
            &[],
            LoaderScanMode::Memory,
            &mut session,
            &mut additions,
            &mut PendingViewRetirements::new(),
            None,
        )
        .expect("a live loader rescan applies");
    assert!(
        session.dynamic_attach_calls.len() > dynamic_before,
        "the re-scan attached dynamic exports despite the crossed frame"
    );
    let static_after: usize = session.attached_requests.iter().map(Vec::len).sum();
    assert!(
        static_after > static_before,
        "the re-scan re-derived static slots despite the crossed frame"
    );
    assert!(
        engine.attach_debt.closed_skip_debt.is_empty(),
        "the re-scan pays its own debt: {:?}",
        engine.attach_debt.closed_skip_debt
    );
    engine.frame.frame_deadline_ns = None;
    engine.settle_frame_deferrals_at_capture_end();
    assert_eq!(
        unretried_skip_rows(&engine),
        0,
        "no false loss is named for recovered hooks"
    );
}

/// Blocker 2, no overpay: the loader re-scan pays dynamic and static
/// work but never manifest getters, which it does not attempt. A
/// getter debt survives the re-scan and is honestly named at capture
/// end, with no false dynamic/static loss beside it.
#[test]
fn loader_rescan_keeps_getter_debt_it_does_not_attempt() {
    let (_fixture, mut engine, record, mut session, view, _pid) = closed_loader_record_route();
    let _ = apply_closed_batch(&mut engine, &mut session, vec![record]);
    assert!(
        engine.attach_debt.closed_skip_debt.contains_key(&view),
        "the closed scan owes its skip"
    );
    owe_skip_work(
        &mut engine,
        view,
        false,
        false,
        true,
        BTreeSet::new(),
        Vec::new(),
    );
    let context = engine.loader_registry.ids_for_view(view)[0];
    let dynamic_before = session.dynamic_attach_calls.len();
    let static_before: usize = session.attached_requests.iter().map(Vec::len).sum();
    let mut additions = true;
    engine
        .process_validated_loader_scan(
            0,
            context,
            Some(1_000_000),
            None,
            None,
            &[],
            LoaderScanMode::Memory,
            &mut session,
            &mut additions,
            &mut PendingViewRetirements::new(),
            None,
        )
        .expect("a live loader rescan applies");
    assert!(
        session.dynamic_attach_calls.len() > dynamic_before,
        "the re-scan attached dynamic exports"
    );
    let static_after: usize = session.attached_requests.iter().map(Vec::len).sum();
    assert!(
        static_after > static_before,
        "the re-scan re-derived static slots"
    );
    assert_eq!(
        engine.attach_debt.closed_skip_debt.get(&view),
        Some(&owed_debt(false, false, true)),
        "getter kept, dynamic and static paid: {:?}",
        engine.attach_debt.closed_skip_debt
    );
    engine.settle_frame_deferrals_at_capture_end();
    assert_eq!(
        unretried_skip_rows(&engine),
        1,
        "the unattempted getter loss is named"
    );
}

/// Blocker 2, getter half: the owed getter pass pays the getter debt
/// it attempts, so a recovered getter retry names no false loss.
/// Before, the pass attached through `attach_manifest_getters` without
/// paying, and capture end filed a loss row for attached hooks.
#[test]
fn owed_getter_pass_pays_getter_debt() {
    use crate::discovery::engine::resume_arm::REFUSE_GETTER_MAPS_READ_FOR_TEST;
    use scopekit_elf::SymbolFact;

    let fixture = ScanManifestFixture::new();
    let (view, modules, pins, mut input) = same_object_scan_and_manifest(&fixture, 0x40);
    input.manifest = with_getters(input.manifest, &[("C_GetFunctionList", 0, 0x80)]);
    let id = view.id();
    let mut engine = discovered_from_inputs(vec![view], modules, pins, vec![input]);
    let loader = engine.publish.modules[0].object;
    let prepared = engine
        .loader_registry
        .preflight(LoaderContextSpec {
            view: id,
            loader,
            mapping: None,
            hook: SymbolFact {
                virtual_address: 0x70,
                file_offset: 0x70,
            },
            state_address: None,
        })
        .expect("preflight a test context");
    let context = engine.loader_registry.prepare(prepared).expect("prepare");
    engine
        .loader_registry
        .mark_attached(context)
        .expect("mark attached");
    engine.getter.startup_arms_attempted.insert(id);
    REFUSE_GETTER_MAPS_READ_FOR_TEST.with(|flag| flag.set(true));
    let mut session = ScriptedSession::default();
    let mut additions = false;
    engine.attach_initial_exports(
        &mut session,
        &mut additions,
        &mut PendingViewRetirements::new(),
        &mut PauseClosure::new(true),
    );
    assert!(!REFUSE_GETTER_MAPS_READ_FOR_TEST.with(std::cell::Cell::get));
    assert_eq!(
        engine.attach_debt.closed_skip_debt.get(&id),
        Some(&owed_debt(false, false, true)),
        "the closed startup owes its getter skip"
    );
    engine.getter.getter_pass_owed.insert(id);
    let mut additions = true;
    engine.run_owed_getter_passes(
        &mut session,
        &mut additions,
        &mut PendingViewRetirements::new(),
        &mut PauseClosure::new(true),
        &mut BTreeSet::new(),
    );
    assert!(
        engine.getter.getter_sites_settled.contains(&id),
        "the pass attached the getters"
    );
    assert!(
        engine.attach_debt.closed_skip_debt.is_empty(),
        "the pass pays getter debt: {:?}",
        engine.attach_debt.closed_skip_debt
    );
    engine.settle_frame_deferrals_at_capture_end();
    assert_eq!(
        unretried_skip_rows(&engine),
        0,
        "no false loss is named for attached getters"
    );
}

/// Final exit is not an excuse either: any number of debtors in
/// their final exit still name the loss, exactly once. No exit proof
/// is consulted, so no budget can suppress or stall naming.
#[test]
fn capture_end_names_final_exit_debtors_once() {
    for debtors in [1u32, 1025u32] {
        let mut engine = Engine::empty();
        for n in 0..debtors {
            let view = ProcessViewId::for_test(n);
            owe_skip_work(
                &mut engine,
                view,
                false,
                true,
                false,
                BTreeSet::new(),
                Vec::new(),
            );
            engine.retire.final_exit_views_for_test.insert(view);
        }
        engine.settle_frame_deferrals_at_capture_end();
        assert_eq!(unretried_skip_rows(&engine), 1, "debtors={debtors}");
        assert!(
            engine.attach_debt.closed_skip_debt.is_empty(),
            "capture end settles all"
        );
    }
}

/// Blocker 4: a capacity-stopped terminal drain still names an unpaid
/// skip debt at settlement, and the published plan carries the row.
/// A clean drain followed by settlement names exactly once.
#[test]
fn capacity_backlog_terminal_drain_still_names_unpaid_skip() {
    let (_fixture, mut engine, record, mut session, view, _pid) = closed_loader_record_route();
    let _ = apply_closed_batch(&mut engine, &mut session, vec![record]);
    assert!(
        engine.attach_debt.closed_skip_debt.contains_key(&view),
        "the closed scan owes its skip"
    );
    for _ in 0..DISCOVERY_HELD_CAP {
        engine
            .intake
            .pending_discovery_records
            .push(QueuedDiscoveryRecord {
                record,
                terminal_owner: None,
                terminal_exports: Vec::new(),
            });
    }
    let mut drain_session = ScriptedSession::default();
    engine
        .drain_discovery_terminal_from(&mut drain_session)
        .unwrap();
    assert_eq!(
        engine.terminal_capacity_backlog_for_test(),
        1,
        "the drain stopped at capacity"
    );
    assert!(
        engine.attach_debt.closed_skip_debt.contains_key(&view),
        "the closed drain keeps the debt"
    );
    assert_eq!(unretried_skip_rows(&engine), 0, "nothing named mid-drain");
    engine.settle_terminal_drain();
    assert_eq!(
        unretried_skip_rows(&engine),
        1,
        "the backlog drain names the debt at settlement"
    );
    assert!(
        engine.publish.plan.skipped.iter().any(|skip| {
            skip.subject == UNPAID_SKIP_SUBJECT && skip.reason == UNPAID_SKIP_REASON
        }),
        "the published plan carries the row"
    );

    // Idempotent: a clean drain followed by settlement names once.
    let (_fixture, mut engine, record, mut session, _view, _pid) = closed_loader_record_route();
    let _ = apply_closed_batch(&mut engine, &mut session, vec![record]);
    let mut drain_session = ScriptedSession::default();
    engine
        .drain_discovery_terminal_from(&mut drain_session)
        .unwrap();
    assert_eq!(
        engine.terminal_capacity_backlog_for_test(),
        0,
        "the drain completed"
    );
    assert_eq!(unretried_skip_rows(&engine), 1, "the clean drain names it");
    engine.settle_terminal_drain();
    assert_eq!(
        unretried_skip_rows(&engine),
        1,
        "settlement does not double-name"
    );
}

/// Static payment, exact-target arm: a targets-only debt (no stored
/// seeds, as a closed tick apply owes) is paid once an open loader
/// re-scan attaches the exact blocked hook sites. The map surgery
/// below only isolates the targets-only shape; the owe, the re-scan
/// and the payment check are production.
#[test]
fn settled_module_without_stored_seeds_pays_static() {
    let (_fixture, mut engine, record, mut session, view, _pid) = closed_loader_record_route();
    let _ = apply_closed_batch(&mut engine, &mut session, vec![record]);
    let targets = engine
        .attach_debt
        .closed_skip_debt
        .get(&view)
        .expect("the closed scan owes its skip")
        .static_targets
        .clone();
    assert!(
        !targets.is_empty(),
        "the closed scan owes exact targets: {:?}",
        engine.attach_debt.closed_skip_debt
    );
    engine.attach_debt.closed_skip_debt.clear();
    owe_skip_work(&mut engine, view, false, false, false, targets, Vec::new());
    session.counters.loader_hits = 2;
    apply_ordinary_batch(&mut engine, &mut session, vec![record]).unwrap();
    assert!(
        engine.attach_debt.closed_skip_debt.is_empty(),
        "the re-attached hook sites pay targets-only debt: {:?}",
        engine.attach_debt.closed_skip_debt
    );
    engine.settle_frame_deferrals_at_capture_end();
    assert_eq!(unretried_skip_rows(&engine), 0);
}

/// F2 probe (a), permanent: an already-active sibling slot does not
/// pay a blocked growth target for the same module. The open batch
/// attaches the seed slot; the owed growth site was never attempted,
/// so one payment check keeps it and capture end names it. Before,
/// the module-level check paid on the sibling and the loss vanished.
#[test]
fn partial_static_growth_is_not_paid_by_sibling_slot() {
    let (_fixture, mut engine, record, mut session, view, _pid) = closed_loader_record_route();
    apply_ordinary_batch(&mut engine, &mut session, vec![record]).unwrap();
    assert!(
        engine.attach_debt.closed_skip_debt.is_empty(),
        "control: the open batch owes nothing"
    );
    let module = engine.publish.modules[0].clone();
    let key = engine
        .publish
        .pinned
        .owned_timing_key(module.object)
        .expect("the committed module has a timing key");
    let active: BTreeSet<u64> = engine
        .publish
        .plan
        .slots
        .iter()
        .filter(|slot| engine.publish.plan.is_active(slot.index) && slot.object == module.object)
        .map(|slot| slot.file_offset)
        .collect();
    assert!(
        !active.is_empty(),
        "control: the seed slot is active for the module"
    );
    let growth_offset = active.iter().max().expect("active offsets") + 0x1000;
    let growth = static_target(Some(key), module.object, growth_offset);
    let _ = skipped_export_requests();
    engine.owe_tick_blocked_static(&BTreeSet::from([growth]));
    assert!(
        engine.attach_debt.closed_skip_debt.contains_key(&view),
        "the tick owe books the growth target"
    );
    engine.settle_attach_debt(&ScriptedSession::default(), None);
    assert!(
        engine.attach_debt.closed_skip_debt.contains_key(&view),
        "the sibling slot pays nothing: {:?}",
        engine.attach_debt.closed_skip_debt
    );
    engine.settle_frame_deferrals_at_capture_end();
    assert_eq!(unretried_skip_rows(&engine), 1);
}
