//! SPDX-License-Identifier: GPL-3.0-or-later
//! SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
//! Hook work skipped while additions are closed (KI-54): the
//! loader-record scan's skip is requested by the batch tail and
//! re-attached by the next open tick, and a skip still unattached at
//! capture end is one typed partial row, never silent
//! (`getter/skipped_exports.rs`).

use super::{
    DiscoveryBatchOutcome, DiscoveryRecord, Engine, LoadedSeedProvider, LoaderContextSpec,
    PauseClosure, PendingViewRetirements, PinProbeAnswer, ProcessView, ProcessViewId,
    ScanManifestFixture, ScriptedSession, SettledChild, SkipOrigin, apply_ordinary_batch,
    armed_seed_route, discovered_from_inputs, same_object_scan_and_manifest, with_getters,
};
use crate::discovery::engine::attach_debt::SKIPPED_EXPORT_REQUESTS_FOR_TEST;
use crate::discovery::engine::{UNPAID_SKIP_REASON, UNPAID_SKIP_SUBJECT};
use std::collections::BTreeMap;

/// The typed row a skip still owed at capture end files. The literal
/// pins the internal wording; the constants pin the producer.
fn unretried_skip_rows(engine: &Engine) -> usize {
    assert_eq!(UNPAID_SKIP_SUBJECT, "live export hook");
    assert_eq!(
        UNPAID_SKIP_REASON,
        "export hooks skipped while additions were closed were not attached again before capture end"
    );
    engine
        .counters
        .object_skips
        .iter()
        .filter(|skip| skip.subject == UNPAID_SKIP_SUBJECT && skip.reason == UNPAID_SKIP_REASON)
        .count()
}

/// Drains this thread's typed skipped-export request records.
fn skipped_export_requests() -> Vec<(ProcessViewId, SkipOrigin)> {
    SKIPPED_EXPORT_REQUESTS_FOR_TEST.with(|log| std::mem::take(&mut *log.borrow_mut()))
}

/// The armed seed route with its provider forgotten, so the record's
/// memory scan rediscovers it and owes its export and seed hooks;
/// returns the record, the view and its pid.
fn closed_loader_record_route() -> (
    LoadedSeedProvider,
    Engine,
    DiscoveryRecord,
    ScriptedSession,
    ProcessViewId,
    u32,
) {
    let (fixture, mut engine, _context, mut record, session) = armed_seed_route(1);
    engine.modules.clear();
    record.announced_count = 0;
    let (view, pid) = (engine.views[0].id(), engine.views[0].pid());
    engine.refresh_queue.clear_for_test();
    let _ = skipped_export_requests();
    (fixture, engine, record, session, view, pid)
}

/// One batch with additions closed from the start: the pause
/// controller's cleanup batch, which closes the search for new code.
fn apply_closed_batch(
    engine: &mut Engine,
    session: &mut ScriptedSession,
    records: Vec<DiscoveryRecord>,
) -> DiscoveryBatchOutcome {
    let mut collect = Engine::collect_discovery_records;
    engine
        .apply_discovery_batch_with(session, records, 0, false, false, &mut collect, None)
        .unwrap()
}

/// KI-54, request half: a loader record whose scan finds a provider
/// while additions are closed skips its hooks. The batch tail requests
/// the view, so the next open tick rescans it and attaches them, which
/// pays the debt. Before, nothing requested it and a process that
/// loaded no further library kept them unhooked for the rest of the
/// capture.
#[test]
fn closed_batch_loader_record_skip_is_requested_and_reattached() {
    let (_fixture, mut engine, record, mut session, view, pid) = closed_loader_record_route();
    let dynamic_before = session.dynamic_attach_calls.len();
    let outcome = apply_closed_batch(&mut engine, &mut session, vec![record]);
    assert_eq!(
        engine.loader.loader_records_accepted, 1,
        "the record dispatched"
    );
    assert!(
        engine
            .modules
            .iter()
            .any(|module| module.scanned.view == view),
        "vacuous unless the record scan rediscovered the provider"
    );
    assert_eq!(
        session.dynamic_attach_calls.len(),
        dynamic_before,
        "closed additions attach no export hook"
    );
    assert!(!outcome.required_complete, "the skip fails the closure");
    assert_eq!(
        skipped_export_requests(),
        vec![(view, SkipOrigin::BatchTailClosed)],
        "requested once, by the batch tail"
    );
    assert!(
        engine.refresh_queue.contains_key(&pid),
        "the batch tail requests the skipped view"
    );
    assert_eq!(
        engine.attach_debt.closed_skip_debt,
        BTreeMap::from([(view, false)]),
        "owed until attempted; the request is spent"
    );
    apply_ordinary_batch(&mut engine, &mut session, Vec::new()).unwrap();
    assert!(
        session.dynamic_attach_calls.len() > dynamic_before,
        "the next open tick re-attaches the skipped export hooks: {:?}",
        session.dynamic_attach_calls
    );
    assert!(
        engine.attach_debt.closed_skip_debt.is_empty(),
        "the attempt pays it"
    );
    engine.settle_frame_deferrals_at_capture_end();
    assert_eq!(
        unretried_skip_rows(&engine),
        0,
        "a retried skip files no row"
    );
}

/// KI-54, loss half: when no open tick runs before the capture ends,
/// the retry cannot run, so the skip is named once at capture end.
/// Twin: a view whose process is in its final exit can make no further
/// call through the hooks, so its skip stays silent.
#[test]
fn closed_batch_loader_record_skip_unretried_is_named_at_capture_end() {
    for ending in [false, true] {
        let (_fixture, mut engine, record, mut session, view, _pid) = closed_loader_record_route();
        let _ = apply_closed_batch(&mut engine, &mut session, vec![record]);
        assert_eq!(engine.loader.loader_records_accepted, 1, "ending={ending}");
        assert_eq!(unretried_skip_rows(&engine), 0, "nothing named mid-capture");
        assert!(
            engine.attach_debt.closed_skip_debt.contains_key(&view),
            "ending={ending}"
        );
        if ending {
            engine.retire.final_exit_views_for_test.insert(view);
        }
        engine.settle_frame_deferrals_at_capture_end();
        assert_eq!(
            unretried_skip_rows(&engine),
            usize::from(!ending),
            "ending={ending}: {:?}",
            engine.counters.object_skips
        );
        assert!(
            engine.attach_debt.closed_skip_debt.is_empty(),
            "capture end settles all"
        );
    }
}

/// The export-hook half of the loader-site guard alone: an open batch
/// attaches the seed's static slots while its export attach fails
/// (attempted, with its own row), so the closed batch's apply has no
/// static slot to block and only the export hook is skipped.
#[test]
fn closed_loader_record_export_only_skip_is_owed() {
    let (_fixture, mut engine, record, mut session, view, pid) = closed_loader_record_route();
    session.fail_dynamic_attach_for(pid);
    apply_ordinary_batch(&mut engine, &mut session, vec![record]).unwrap();
    session.clear_dynamic_attach_failures();
    assert!(
        session.dynamic_attach_calls.is_empty(),
        "the open attach failed"
    );
    assert!(
        engine.attach_debt.closed_skip_debt.is_empty(),
        "an open failure owes nothing"
    );
    engine.refresh_queue.clear_for_test();
    let _ = skipped_export_requests();
    session.counters.loader_hits = 2;
    let requests_before = session.attached_requests.len();
    let _ = apply_closed_batch(&mut engine, &mut session, vec![record]);
    assert_eq!(
        session.attached_requests.len(),
        requests_before,
        "no static attach was due"
    );
    assert_eq!(
        skipped_export_requests(),
        vec![(view, SkipOrigin::BatchTailClosed)]
    );
    assert!(engine.refresh_queue.contains_key(&pid));
}

/// The static half of the loader-site guard alone: an open batch
/// attaches the export hook while every static target fails, so the
/// closed batch's export work is already attached and only the
/// blocked static slots are left undone.
#[test]
fn closed_loader_record_static_only_skip_is_owed() {
    let (_fixture, mut engine, record, mut session, view, pid) = closed_loader_record_route();
    session.fail_target_slots(0..4096);
    apply_ordinary_batch(&mut engine, &mut session, vec![record]).unwrap();
    session.fail_target_slots(std::iter::empty());
    let attached = session.dynamic_attach_calls.len();
    assert!(attached > 0, "the open batch attached the export hook");
    assert!(
        engine.attach_debt.closed_skip_debt.is_empty(),
        "an open failure owes nothing"
    );
    engine.refresh_queue.clear_for_test();
    let _ = skipped_export_requests();
    session.counters.loader_hits = 2;
    let _ = apply_closed_batch(&mut engine, &mut session, vec![record]);
    assert_eq!(
        session.dynamic_attach_calls.len(),
        attached,
        "no export hook was due"
    );
    assert_eq!(
        skipped_export_requests(),
        vec![(view, SkipOrigin::BatchTailClosed)]
    );
    assert!(engine.refresh_queue.contains_key(&pid));
}

/// An open loader-record batch owes nothing: its attach ran, so a
/// request or a capture-end row would be wrong.
#[test]
fn open_loader_record_batch_owes_no_skip() {
    let (_fixture, mut engine, record, mut session, _view, _pid) = closed_loader_record_route();
    apply_ordinary_batch(&mut engine, &mut session, vec![record]).unwrap();
    assert!(!session.dynamic_attach_calls.is_empty(), "it attached");
    assert!(engine.attach_debt.closed_skip_debt.is_empty());
    assert!(
        !skipped_export_requests().contains(&(engine.views[0].id(), SkipOrigin::BatchTailClosed))
    );
    engine.settle_frame_deferrals_at_capture_end();
    assert_eq!(unretried_skip_rows(&engine), 0);
}

/// The batch tail requests only what it owes, only for a view still
/// readable as the same generation, and nothing during the collected
/// finish (no service pass follows it): those debts stay for capture
/// end. A debt the site's owner already requested is not requested
/// again. The ended view's debt is silent at capture end.
#[test]
fn batch_tail_requests_only_owed_live_views() {
    let live = SettledChild::spawn();
    let mut ended = SettledChild::spawn();
    let mut engine = Engine::empty();
    let (live_view, ended_view, owner_view) =
        (ProcessViewId(0), ProcessViewId(1), ProcessViewId(2));
    let owner = SettledChild::spawn();
    for (view, pid) in [
        (live_view, live.pid()),
        (ended_view, ended.pid()),
        (owner_view, owner.pid()),
    ] {
        engine.views.push(ProcessView::open(view, pid).unwrap());
    }
    engine.view_ids.next_view_id = 3;
    ended.kill().unwrap();
    ended.wait().unwrap();
    engine.owe_skipped_exports(live_view, true);
    engine.owe_skipped_exports(ended_view, true);
    engine.owe_skipped_exports(owner_view, false);
    // A later owner booking never withdraws the owed tail request.
    engine.owe_skipped_exports(live_view, false);
    let _ = skipped_export_requests();

    engine.graph.collected_finish_actions = Some(1);
    engine.request_batch_tail_skips();
    assert!(
        engine.refresh_queue.is_empty(),
        "collected finish requests nothing"
    );
    assert!(skipped_export_requests().is_empty());
    engine.graph.collected_finish_actions = None;

    engine.request_batch_tail_skips();
    assert_eq!(
        skipped_export_requests(),
        vec![(live_view, SkipOrigin::BatchTailClosed)]
    );
    assert_eq!(
        engine.refresh_queue.keys().copied().collect::<Vec<_>>(),
        vec![live.pid()]
    );
    assert_eq!(
        engine.attach_debt.closed_skip_debt,
        BTreeMap::from([(live_view, false), (ended_view, true), (owner_view, false)])
    );
    // Requested once: a second tail requests nothing more.
    engine.request_batch_tail_skips();
    assert!(skipped_export_requests().is_empty());

    // Capture end: an ended process is silent; any live debt names the
    // one row, beside an ended one too.
    engine.clear_skip_debt(live_view);
    engine.clear_skip_debt(owner_view);
    engine.settle_frame_deferrals_at_capture_end();
    assert_eq!(
        unretried_skip_rows(&engine),
        0,
        "an ended process is silent"
    );
    assert!(engine.attach_debt.closed_skip_debt.is_empty());
    engine.owe_skipped_exports(ended_view, true);
    engine.owe_skipped_exports(owner_view, false);
    engine.settle_frame_deferrals_at_capture_end();
    assert_eq!(
        unretried_skip_rows(&engine),
        1,
        "a live owner-requested debt is named"
    );
    drop((live, owner));
}

/// Releasing a view settles its debt: the released generation runs no
/// further code through the hooks it skipped, and the id may recycle.
#[test]
fn released_view_drops_its_skip_debt() {
    let child = SettledChild::spawn();
    let mut engine = Engine::empty();
    let view = ProcessViewId(0);
    engine
        .views
        .push(ProcessView::open(view, child.pid()).unwrap());
    engine.view_ids.next_view_id = 1;
    engine.owe_skipped_exports(view, true);
    engine.release_view_id(view);
    assert!(engine.attach_debt.closed_skip_debt.is_empty());
    engine.settle_frame_deferrals_at_capture_end();
    assert_eq!(unretried_skip_rows(&engine), 0);
}

/// The shared booking helper owes a skip only while additions are
/// closed: the startup attach with its getter maps read refused skips
/// the getter hooks either way, but the open attach requests them for
/// its own pass (`AttachOpen`), so only the closed one owes a debt, and
/// with no open tick before capture end that debt is the typed row.
#[test]
fn closed_startup_skip_is_owed_and_named_open_is_not() {
    use crate::discovery::engine::resume_arm::REFUSE_GETTER_MAPS_READ_FOR_TEST;
    use scopekit_elf::SymbolFact;

    for additions_open in [true, false] {
        let fixture = ScanManifestFixture::new();
        let (view, modules, pins, mut input) = same_object_scan_and_manifest(&fixture, 0x40);
        input.manifest = with_getters(input.manifest, &[("C_GetFunctionList", 0, 0x80)]);
        let id = view.id();
        let mut engine = discovered_from_inputs(vec![view], modules, pins, vec![input]);
        let loader = engine.modules[0].object;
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
        let _ = skipped_export_requests();

        let mut session = ScriptedSession::default();
        let mut additions = additions_open;
        engine.attach_initial_exports(
            &mut session,
            &mut additions,
            &mut PendingViewRetirements::new(),
            &mut PauseClosure::new(true),
        );
        assert!(!REFUSE_GETTER_MAPS_READ_FOR_TEST.with(std::cell::Cell::get));
        assert!(!engine.getter.getter_sites_settled.contains(&id));
        let want = if additions_open {
            BTreeMap::new()
        } else {
            BTreeMap::from([(id, false)])
        };
        assert_eq!(
            engine.attach_debt.closed_skip_debt, want,
            "additions_open={additions_open}"
        );
        engine.settle_frame_deferrals_at_capture_end();
        assert_eq!(
            unretried_skip_rows(&engine),
            usize::from(!additions_open),
            "additions_open={additions_open}"
        );
        assert!(engine.attach_debt.closed_skip_debt.is_empty());
    }
}

/// A view whose original exit is proven makes no further call through
/// the hooks it skipped, even before its final exit is read, so its
/// debt stays silent at capture end.
#[test]
fn proven_exit_skip_debt_is_silent_at_capture_end() {
    let (_fixture, mut engine, record, mut session, view, _pid) = closed_loader_record_route();
    let _ = apply_closed_batch(&mut engine, &mut session, vec![record]);
    assert!(engine.attach_debt.closed_skip_debt.contains_key(&view));
    assert!(!engine.original_ending(view), "the process is still live");
    engine
        .loader
        .pin_probe_script
        .borrow_mut()
        .push_back(PinProbeAnswer::Exited(Ok(true)));
    engine.name_unpaid_skip_debt_at_capture_end();
    assert!(
        engine.loader.pin_probe_script.borrow().is_empty(),
        "the capture-end check consumed the exit proof"
    );
    assert_eq!(unretried_skip_rows(&engine), 0);
    assert!(engine.attach_debt.closed_skip_debt.is_empty());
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
