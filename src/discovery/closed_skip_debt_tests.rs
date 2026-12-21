//! SPDX-License-Identifier: GPL-3.0-or-later
//! SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
//! Hook work skipped while additions are closed (KI-54): the
//! loader-record scan's skip is requested by the batch tail and
//! re-attached by the next open tick, and a skip still unattached at
//! capture end is one typed partial row, never silent
//! (`getter/skipped_exports.rs`).

use super::{
    DISCOVERY_HELD_CAP, DiscoveryBatchOutcome, DiscoveryRecord, Engine, LoadedSeedProvider,
    LoaderContextSpec, LoaderScanMode, PauseClosure, PendingViewRetirements, PinProbeAnswer,
    ProcessView, ProcessViewId, QueuedDiscoveryRecord, ScanManifestFixture, ScriptedSession,
    SettledChild, SkipOrigin, apply_ordinary_batch, armed_seed_route, discovered_from_inputs,
    initial_export_route, same_object_scan_and_manifest, with_getters,
};
use crate::discovery::engine::getter::skipped_exports::{
    ClosedSkipDebt, SKIPPED_EXPORT_REQUESTS_FOR_TEST, StoredSeed,
};
use crate::discovery::engine::{UNPAID_SKIP_REASON, UNPAID_SKIP_SUBJECT};
use std::collections::{BTreeMap, BTreeSet};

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

/// A synthetic debt with dynamic work owed (no static): the batch tail
/// and capture-end tests below owe kinds directly.
fn owed_debt(tail: bool, dynamic: bool, getter: bool) -> ClosedSkipDebt {
    ClosedSkipDebt {
        tail_request_owed: tail,
        dynamic_owed: dynamic,
        getter_owed: getter,
        static_modules: BTreeSet::new(),
        static_seeds: Vec::new(),
    }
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
    assert_eq!(engine.loader_records_accepted, 1, "the record dispatched");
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
    // The typed debt: dynamic hooks skipped, the provider module and its
    // count-only seed blocked, the tail request spent.
    let module = engine
        .modules
        .iter()
        .find(|module| module.scanned.view == view)
        .expect("the record scan rediscovered the provider module");
    let module_key = engine
        .pinned
        .owned_timing_key(module.object)
        .expect("the committed module has a timing key");
    let module_object = module.object;
    let owed = engine
        .closed_skip_debt
        .get(&view)
        .cloned()
        .expect("the closed scan owes its skip");
    assert!(
        !owed.tail_request_owed && owed.dynamic_owed && !owed.getter_owed,
        "owed until attempted; the request is spent: {owed:?}"
    );
    assert_eq!(owed.static_modules, BTreeSet::from([module_key.clone()]));
    assert_eq!(owed.static_seeds.len(), 1, "the seed is stored: {owed:?}");
    assert_eq!(owed.static_seeds[0].key, Some(module_key));
    assert_eq!(owed.static_seeds[0].object, module_object);
    let seed_fo = owed.static_seeds[0].file_offset;
    let attach_calls_before = session.attached_requests.len();
    apply_ordinary_batch(&mut engine, &mut session, Vec::new()).unwrap();
    assert!(
        session.dynamic_attach_calls.len() > dynamic_before,
        "the next open tick re-attaches the skipped export hooks: {:?}",
        session.dynamic_attach_calls
    );
    let tick_fos: Vec<u64> = session.attached_requests[attach_calls_before..]
        .iter()
        .flatten()
        .map(|(_, _, fo)| *fo)
        .collect();
    assert!(
        tick_fos.contains(&seed_fo),
        "the open tick replays the stored seed offset {seed_fo}: {tick_fos:?}"
    );
    assert!(engine.closed_skip_debt.is_empty(), "the attempt pays it");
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
        assert_eq!(engine.loader_records_accepted, 1, "ending={ending}");
        assert_eq!(unretried_skip_rows(&engine), 0, "nothing named mid-capture");
        assert!(
            engine.closed_skip_debt.contains_key(&view),
            "ending={ending}"
        );
        if ending {
            engine.final_exit_views_for_test.insert(view);
        }
        engine.settle_frame_deferrals_at_capture_end();
        assert_eq!(
            unretried_skip_rows(&engine),
            usize::from(!ending),
            "ending={ending}: {:?}",
            engine.counters.object_skips
        );
        assert!(
            engine.closed_skip_debt.is_empty(),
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
        engine.closed_skip_debt.is_empty(),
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
        engine.closed_skip_debt.is_empty(),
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
    assert!(engine.closed_skip_debt.is_empty());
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
    engine.next_view_id = 3;
    ended.kill().unwrap();
    ended.wait().unwrap();
    engine.owe_skip_work(live_view, true, true, false, BTreeSet::new(), Vec::new());
    engine.owe_skip_work(ended_view, true, true, false, BTreeSet::new(), Vec::new());
    engine.owe_skip_work(owner_view, false, true, false, BTreeSet::new(), Vec::new());
    // A later owner booking never withdraws the owed tail request, and
    // bookings union kinds.
    engine.owe_skip_work(live_view, false, false, false, BTreeSet::new(), Vec::new());
    engine.owe_skip_work(owner_view, false, false, true, BTreeSet::new(), Vec::new());
    assert_eq!(
        engine.closed_skip_debt.get(&owner_view),
        Some(&owed_debt(false, true, true)),
        "bookings union"
    );
    // A later booking that omits a kind never clears it.
    engine.owe_skip_work(owner_view, false, true, false, BTreeSet::new(), Vec::new());
    assert_eq!(
        engine.closed_skip_debt.get(&owner_view),
        Some(&owed_debt(false, true, true)),
        "union keeps the omitted getter"
    );
    let _ = skipped_export_requests();

    engine.collected_finish_actions = Some(1);
    engine.request_batch_tail_skips();
    assert!(
        engine.refresh_queue.is_empty(),
        "collected finish requests nothing"
    );
    assert!(skipped_export_requests().is_empty());
    engine.collected_finish_actions = None;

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
        engine.closed_skip_debt,
        BTreeMap::from([
            (live_view, owed_debt(false, true, false)),
            (ended_view, owed_debt(true, true, false)),
            (owner_view, owed_debt(false, true, true)),
        ])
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
    assert!(engine.closed_skip_debt.is_empty());
    engine.owe_skip_work(ended_view, true, true, false, BTreeSet::new(), Vec::new());
    engine.owe_skip_work(owner_view, false, true, false, BTreeSet::new(), Vec::new());
    engine.settle_frame_deferrals_at_capture_end();
    assert_eq!(
        unretried_skip_rows(&engine),
        1,
        "a live owner-requested debt is named"
    );
    // A tail-only booking is moot: nothing to retry, so no entry.
    engine.owe_skip_work(
        ProcessViewId(99),
        true,
        false,
        false,
        BTreeSet::new(),
        Vec::new(),
    );
    assert!(
        !engine.closed_skip_debt.contains_key(&ProcessViewId(99)),
        "workless bookings create no entry"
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
    engine.next_view_id = 1;
    engine.owe_skip_work(view, true, true, false, BTreeSet::new(), Vec::new());
    engine.release_view_id(view);
    assert!(engine.closed_skip_debt.is_empty());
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
    use p11scope_manifest::elf::SymbolFact;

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
        engine.startup_arms_attempted.insert(id);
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
        assert!(!engine.getter_sites_settled.contains(&id));
        let want = if additions_open {
            BTreeMap::new()
        } else {
            BTreeMap::from([(id, owed_debt(false, false, true))])
        };
        assert_eq!(
            engine.closed_skip_debt, want,
            "additions_open={additions_open}"
        );
        engine.settle_frame_deferrals_at_capture_end();
        assert_eq!(
            unretried_skip_rows(&engine),
            usize::from(!additions_open),
            "additions_open={additions_open}"
        );
        assert!(engine.closed_skip_debt.is_empty());
    }
}

/// A view whose original exit is proven makes no further call through
/// the hooks it skipped, even before its final exit is read, so its
/// debt stays silent at capture end.
#[test]
fn proven_exit_skip_debt_is_silent_at_capture_end() {
    let (_fixture, mut engine, record, mut session, view, _pid) = closed_loader_record_route();
    let _ = apply_closed_batch(&mut engine, &mut session, vec![record]);
    assert!(engine.closed_skip_debt.contains_key(&view));
    assert!(!engine.original_ending(view), "the process is still live");
    engine
        .pin_probe_script
        .borrow_mut()
        .push_back(PinProbeAnswer::Exited(Ok(true)));
    engine.name_unpaid_skip_debt_at_capture_end();
    assert!(
        engine.pin_probe_script.borrow().is_empty(),
        "the capture-end check consumed the exit proof"
    );
    assert_eq!(unretried_skip_rows(&engine), 0);
    assert!(engine.closed_skip_debt.is_empty());
}

/// Blocker 1: after a closed first-discovery, the next open tick
/// replays the blocked count-only seed and settles the whole debt,
/// not just the dynamic exports. Before, the refresh attached dynamic
/// hooks, cleared the debt, and the seed was never attempted again.
#[test]
fn open_tick_replays_blocked_seed_and_settles_the_debt() {
    // Control: an open first-discovery attaches static slots.
    let (_fixture, mut engine, record, mut session, _view, _pid) = closed_loader_record_route();
    apply_ordinary_batch(&mut engine, &mut session, vec![record]).unwrap();
    let open_static: usize = session.attached_requests.iter().map(Vec::len).sum();
    let open_dynamic = session.dynamic_attach_calls.len();
    assert!(
        open_static > 0,
        "control: an open first-discovery attaches static slots"
    );
    assert!(open_dynamic > 0, "control: it attaches dynamic exports");
    drop((engine, session));
    // Closed first-discovery, then the batch-tail retry on an open tick.
    let (_fixture, mut engine, record, mut session, view, _pid) = closed_loader_record_route();
    let _ = apply_closed_batch(&mut engine, &mut session, vec![record]);
    assert!(
        engine.closed_skip_debt.contains_key(&view),
        "the closed scan owes its skip"
    );
    let closed_static: usize = session.attached_requests.iter().map(Vec::len).sum();
    let dynamic_before = session.dynamic_attach_calls.len();
    apply_ordinary_batch(&mut engine, &mut session, Vec::new()).unwrap();
    let open_static: usize = session.attached_requests.iter().map(Vec::len).sum();
    assert!(
        session.dynamic_attach_calls.len() > dynamic_before,
        "control: the open tick re-attaches dynamic exports"
    );
    assert!(
        open_static > closed_static,
        "the open tick re-attempts the blocked static slots: closed={closed_static} open={open_static} debt={:?}",
        engine.closed_skip_debt,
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
        engine.closed_skip_debt.contains_key(&view),
        "the closed scan owes its skip"
    );
    let closed_static: usize = session.attached_requests.iter().map(Vec::len).sum();
    session.counters.loader_hits = 2;
    apply_ordinary_batch(&mut engine, &mut session, vec![record]).unwrap();
    let open_static: usize = session.attached_requests.iter().map(Vec::len).sum();
    assert!(
        open_static > closed_static,
        "the loader re-scan re-attempts the blocked static slots: closed={closed_static} open={open_static} debt={:?}",
        engine.closed_skip_debt,
    );
}

/// Only an attach that runs pays the debt: a refreshed attach that
/// skips again while additions are still closed keeps it, so capture
/// end still names the work.
#[test]
fn refreshed_attach_skipped_again_keeps_the_debt() {
    let (_fixture, mut engine, record, mut session, view, _pid) = closed_loader_record_route();
    let _ = apply_closed_batch(&mut engine, &mut session, vec![record]);
    assert!(engine.closed_skip_debt.contains_key(&view));
    let attached = session.dynamic_attach_calls.len();
    let mut additions = false;
    let outcome = engine.attach_refreshed_exports(view, &mut session, &mut additions);
    assert!(outcome.2, "the closed refreshed attach skipped again");
    assert_eq!(session.dynamic_attach_calls.len(), attached);
    assert!(engine.closed_skip_debt.contains_key(&view), "still owed");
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
        engine.closed_skip_debt.contains_key(&view),
        "the closed scan owes its skip"
    );
    engine.closed_skip_debt.clear();
    assert!(
        engine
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
    assert_eq!(
        engine.closed_skip_debt.get(&view).cloned(),
        Some(owed_debt(false, true, false)),
        "the wrapper owes exactly the dynamic half it skipped"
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
        engine.closed_skip_debt.contains_key(&view),
        "the closed scan owes its skip"
    );
    engine.frame_deadline_ns = Some(0);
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
        engine.closed_skip_debt.is_empty(),
        "the re-scan pays its own debt: {:?}",
        engine.closed_skip_debt
    );
    engine.frame_deadline_ns = None;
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
        engine.closed_skip_debt.contains_key(&view),
        "the closed scan owes its skip"
    );
    engine.owe_skip_work(view, false, false, true, BTreeSet::new(), Vec::new());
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
        engine.closed_skip_debt.get(&view),
        Some(&owed_debt(false, false, true)),
        "getter kept, dynamic and static paid: {:?}",
        engine.closed_skip_debt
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
    use p11scope_manifest::elf::SymbolFact;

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
    engine.startup_arms_attempted.insert(id);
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
        engine.closed_skip_debt.get(&id),
        Some(&owed_debt(false, false, true)),
        "the closed startup owes its getter skip"
    );
    engine.getter_pass_owed.insert(id);
    let mut additions = true;
    engine.run_owed_getter_passes(
        &mut session,
        &mut additions,
        &mut PendingViewRetirements::new(),
        &mut PauseClosure::new(true),
        &mut BTreeSet::new(),
    );
    assert!(
        engine.getter_sites_settled.contains(&id),
        "the pass attached the getters"
    );
    assert!(
        engine.closed_skip_debt.is_empty(),
        "the pass pays getter debt: {:?}",
        engine.closed_skip_debt
    );
    engine.settle_frame_deferrals_at_capture_end();
    assert_eq!(
        unretried_skip_rows(&engine),
        0,
        "no false loss is named for attached getters"
    );
}

/// Blocker 3: capture-end final-exit proofs share one 1024-unit
/// budget across all debtors instead of minting one per view. The
/// boundary is exact: 1024 scripted-ending debtors prove silent, the
/// 1025th exhausts the budget and its loss is conservatively named.
/// Before, every debtor got a fresh budget and any number stayed
/// silent, multiplying serial proof work without bound.
#[test]
fn capture_end_exit_proofs_share_one_budget() {
    for (debtors, rows) in [(1024u32, 0), (1025u32, 1)] {
        let mut engine = Engine::empty();
        for n in 0..debtors {
            let view = ProcessViewId(n);
            engine.owe_skip_work(view, false, true, false, BTreeSet::new(), Vec::new());
            engine.final_exit_views_for_test.insert(view);
        }
        engine.settle_frame_deferrals_at_capture_end();
        assert_eq!(unretried_skip_rows(&engine), rows, "debtors={debtors}");
        assert!(
            engine.closed_skip_debt.is_empty(),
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
        engine.closed_skip_debt.contains_key(&view),
        "the closed scan owes its skip"
    );
    for _ in 0..DISCOVERY_HELD_CAP {
        engine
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
        engine.closed_skip_debt.contains_key(&view),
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
        engine.plan.skipped.iter().any(|skip| {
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

/// Static payment, module arm: a modules-only debt (no stored seeds,
/// as a closed tick apply owes for a seedless module) is paid once an
/// open loader re-scan attaches the module's slots. The map surgery
/// below only isolates the modules-only shape; the re-scan and the
/// payment check are production.
#[test]
fn settled_module_without_stored_seeds_pays_static() {
    let (_fixture, mut engine, record, mut session, view, _pid) = closed_loader_record_route();
    let _ = apply_closed_batch(&mut engine, &mut session, vec![record]);
    let module = engine
        .modules
        .iter()
        .find(|module| module.scanned.view == view)
        .expect("the record scan rediscovered the provider module");
    let key = engine
        .pinned
        .owned_timing_key(module.object)
        .expect("the committed module has a timing key");
    engine.closed_skip_debt.clear();
    engine.owe_skip_work(view, false, false, false, BTreeSet::from([key]), Vec::new());
    session.counters.loader_hits = 2;
    apply_ordinary_batch(&mut engine, &mut session, vec![record]).unwrap();
    assert!(
        engine.closed_skip_debt.is_empty(),
        "the re-attached module pays modules-only debt: {:?}",
        engine.closed_skip_debt
    );
    engine.settle_frame_deferrals_at_capture_end();
    assert_eq!(unretried_skip_rows(&engine), 0);
}

/// Static payment matrix: seeds pay by exact slot, by module timing
/// key across re-pins, or by the owe-time object id when no key
/// resolved; anything else is kept. The open batch below attaches the
/// seed slot through production; each case then owes one synthetic
/// seed against that exact committed state.
#[test]
fn static_payment_matches_exact_slots_and_keys() {
    use crate::discovery::identity::PinnedObjectId;

    let (_fixture, mut engine, record, mut session, view, _pid) = closed_loader_record_route();
    apply_ordinary_batch(&mut engine, &mut session, vec![record]).unwrap();
    assert!(
        engine.closed_skip_debt.is_empty(),
        "control: the open batch owes nothing"
    );
    let (object, file_offset) = session
        .attached_requests
        .iter()
        .flatten()
        .map(|(_, object, fo)| (*object, *fo))
        .next()
        .expect("control: the open batch attached a static slot");
    let key = engine
        .pinned
        .owned_timing_key(object)
        .expect("control: the attached object has a timing key");
    assert_ne!(object, PinnedObjectId(u32::MAX));

    // Exact seed: paid.
    engine.owe_skip_work(
        view,
        false,
        false,
        false,
        BTreeSet::new(),
        vec![StoredSeed {
            key: Some(key.clone()),
            object,
            file_offset,
        }],
    );
    engine.pay_settled_static_skip(view);
    assert!(engine.closed_skip_debt.is_empty(), "exact seed paid");

    // Wrong offset: kept.
    engine.owe_skip_work(
        view,
        false,
        false,
        false,
        BTreeSet::new(),
        vec![StoredSeed {
            key: Some(key.clone()),
            object,
            file_offset: file_offset + 1,
        }],
    );
    engine.pay_settled_static_skip(view);
    assert!(
        engine.closed_skip_debt.contains_key(&view),
        "wrong offset kept"
    );
    engine.closed_skip_debt.clear();

    // Key-only match with a stale object id (the re-pin path): paid.
    engine.owe_skip_work(
        view,
        false,
        false,
        false,
        BTreeSet::new(),
        vec![StoredSeed {
            key: Some(key.clone()),
            object: PinnedObjectId(u32::MAX),
            file_offset,
        }],
    );
    engine.pay_settled_static_skip(view);
    assert!(
        engine.closed_skip_debt.is_empty(),
        "key match pays across re-pins"
    );

    // Keyless with a numeric match: paid by the fallback.
    engine.owe_skip_work(
        view,
        false,
        false,
        false,
        BTreeSet::new(),
        vec![StoredSeed {
            key: None,
            object,
            file_offset,
        }],
    );
    engine.pay_settled_static_skip(view);
    assert!(
        engine.closed_skip_debt.is_empty(),
        "keyless numeric match paid"
    );

    // Keyless without a numeric match: kept.
    engine.owe_skip_work(
        view,
        false,
        false,
        false,
        BTreeSet::new(),
        vec![StoredSeed {
            key: None,
            object,
            file_offset: file_offset + 1,
        }],
    );
    engine.pay_settled_static_skip(view);
    assert!(
        engine.closed_skip_debt.contains_key(&view),
        "keyless mismatch kept"
    );
    engine.closed_skip_debt.clear();

    // Modules: a settled module is paid, an unmatched key is kept.
    engine.owe_skip_work(view, false, false, false, BTreeSet::from([key]), Vec::new());
    engine.pay_settled_static_skip(view);
    assert!(engine.closed_skip_debt.is_empty(), "settled module paid");
    let (_other_fixture, other_engine, _other_session) = initial_export_route();
    let other_module = other_engine.modules[0].clone();
    let other_key = other_engine
        .pinned
        .owned_timing_key(other_module.object)
        .expect("the other module has a timing key");
    engine.owe_skip_work(
        view,
        false,
        false,
        false,
        BTreeSet::from([other_key]),
        Vec::new(),
    );
    engine.pay_settled_static_skip(view);
    assert!(
        engine.closed_skip_debt.contains_key(&view),
        "unmatched module kept"
    );
    engine.closed_skip_debt.clear();
}

/// A second closed batch re-owes without duplicating stored seeds,
/// and its tail requests the fresh skip again.
#[test]
fn second_closed_batch_reowes_without_duplicating_seeds() {
    let (_fixture, mut engine, record, mut session, view, pid) = closed_loader_record_route();
    let _ = apply_closed_batch(&mut engine, &mut session, vec![record]);
    assert_eq!(
        skipped_export_requests(),
        vec![(view, SkipOrigin::BatchTailClosed)]
    );
    assert_eq!(
        engine.owe_tick_blocked_static_calls_for_test, 0,
        "the first closed batch runs no tick apply"
    );
    session.counters.loader_hits = 2;
    let _ = apply_closed_batch(&mut engine, &mut session, vec![record]);
    assert_eq!(
        engine.owe_tick_blocked_static_calls_for_test, 1,
        "the second closed batch re-owes its blocked static"
    );
    let owed = engine
        .closed_skip_debt
        .get(&view)
        .expect("the second closed scan owes again");
    assert!(
        !owed.tail_request_owed && owed.dynamic_owed,
        "re-owed, request spent: {owed:?}"
    );
    assert_eq!(owed.static_seeds.len(), 1, "seeds dedup: {owed:?}");
    assert_eq!(
        skipped_export_requests(),
        vec![(view, SkipOrigin::BatchTailClosed)],
        "the fresh skip is requested again"
    );
    assert!(engine.refresh_queue.contains_key(&pid));
    engine.settle_frame_deferrals_at_capture_end();
    assert_eq!(unretried_skip_rows(&engine), 1);
}

/// The tick static owe maps blocked module keys to their exact
/// views, with no tail request (the tick's own tail requested the
/// retry), and owes nothing for a key no committed module carries.
#[test]
fn tick_blocked_static_owes_exact_views() {
    let (_fixture, mut engine, _session) = initial_export_route();
    let view = engine.views[0].id();
    let module = engine.modules[0].clone();
    let key = engine
        .pinned
        .owned_timing_key(module.object)
        .expect("the committed module has a timing key");
    engine.owe_tick_blocked_static(&BTreeSet::from([key.clone()]));
    assert_eq!(
        engine.closed_skip_debt.get(&view),
        Some(&ClosedSkipDebt {
            tail_request_owed: false,
            dynamic_owed: false,
            getter_owed: false,
            static_modules: BTreeSet::from([key.clone()]),
            static_seeds: Vec::new(),
        }),
        "exact view, no tail request: {:?}",
        engine.closed_skip_debt
    );
    engine.settle_frame_deferrals_at_capture_end();
    assert_eq!(
        unretried_skip_rows(&engine),
        1,
        "modules-only debt is named"
    );
    assert!(engine.closed_skip_debt.is_empty());
    // A key from another engine's file matches no committed module.
    let (_other_fixture, other_engine, _other_session) = initial_export_route();
    let other_module = other_engine.modules[0].clone();
    let other_key = other_engine
        .pinned
        .owned_timing_key(other_module.object)
        .expect("the other module has a timing key");
    engine.owe_tick_blocked_static(&BTreeSet::from([other_key]));
    assert!(
        engine.closed_skip_debt.is_empty(),
        "unmatched keys owe nothing: {:?}",
        engine.closed_skip_debt
    );
    // Direct bookings union module sets across calls.
    engine.owe_skip_work(
        view,
        false,
        false,
        false,
        BTreeSet::from([key.clone()]),
        Vec::new(),
    );
    let (_third_fixture, third_engine, _third_session) = initial_export_route();
    let third_key = third_engine
        .pinned
        .owned_timing_key(third_engine.modules[0].object)
        .expect("the third module has a timing key");
    engine.owe_skip_work(
        view,
        false,
        false,
        false,
        BTreeSet::from([third_key.clone()]),
        Vec::new(),
    );
    assert_eq!(
        engine
            .closed_skip_debt
            .get(&view)
            .map(|debt| &debt.static_modules),
        Some(&BTreeSet::from([key, third_key])),
        "module bookings union"
    );
}

/// The refreshed wrapper pays the getter half it attempts: a getter
/// debt recovered by an open refreshed attach names no false loss.
#[test]
fn refreshed_attach_pays_getter_debt() {
    use crate::discovery::engine::resume_arm::REFUSE_GETTER_MAPS_READ_FOR_TEST;
    use p11scope_manifest::elf::SymbolFact;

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
    engine.startup_arms_attempted.insert(id);
    REFUSE_GETTER_MAPS_READ_FOR_TEST.with(|flag| flag.set(true));
    let mut session = ScriptedSession::default();
    let mut additions = false;
    engine.attach_initial_exports(
        &mut session,
        &mut additions,
        &mut PendingViewRetirements::new(),
        &mut PauseClosure::new(true),
    );
    assert_eq!(
        engine.closed_skip_debt.get(&id),
        Some(&owed_debt(false, false, true)),
        "the closed startup owes its getter skip"
    );
    let mut additions = true;
    let outcome = engine.attach_refreshed_exports(id, &mut session, &mut additions);
    assert!(
        !outcome.2,
        "the open refreshed attach attempted both halves"
    );
    assert!(
        engine.closed_skip_debt.is_empty(),
        "the wrapper pays getter debt: {:?}",
        engine.closed_skip_debt
    );
    engine.settle_frame_deferrals_at_capture_end();
    assert_eq!(unretried_skip_rows(&engine), 0);
}

/// A closed owed getter pass owes the getter skip it leaves undone.
#[test]
fn closed_owed_getter_pass_owes_getter_skip() {
    use crate::discovery::engine::resume_arm::REFUSE_GETTER_MAPS_READ_FOR_TEST;
    use p11scope_manifest::elf::SymbolFact;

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
    assert!(
        !engine.getter_sites_settled.contains(&id),
        "control: the getter sites are unsettled, so the pass reads maps"
    );
    REFUSE_GETTER_MAPS_READ_FOR_TEST.with(|flag| flag.set(true));
    engine.getter_pass_owed.insert(id);
    let mut session = ScriptedSession::default();
    let mut additions = false;
    engine.run_owed_getter_passes(
        &mut session,
        &mut additions,
        &mut PendingViewRetirements::new(),
        &mut PauseClosure::new(true),
        &mut BTreeSet::new(),
    );
    assert!(!REFUSE_GETTER_MAPS_READ_FOR_TEST.with(std::cell::Cell::get));
    assert_eq!(
        engine.closed_skip_debt.get(&id),
        Some(&owed_debt(false, false, true)),
        "the closed owed pass owes its getter skip"
    );
    engine.settle_frame_deferrals_at_capture_end();
    assert_eq!(unretried_skip_rows(&engine), 1);
}

/// Seed replay places stored seeds into the tick candidate for live
/// views with their module owner, and stays silent otherwise: a
/// stale view gets no replay, and a dropped module owner files no
/// row (the debt keeps for a later tick or the capture-end row).
#[test]
fn replay_places_seeds_only_for_live_owned_modules() {
    let (mut fixture, mut engine, record, mut session, view, _pid) = closed_loader_record_route();
    let _ = apply_closed_batch(&mut engine, &mut session, vec![record]);
    let seed_fo = engine
        .closed_skip_debt
        .get(&view)
        .expect("the closed scan owes its skip")
        .static_seeds[0]
        .file_offset;
    let modules: Vec<_> = engine
        .modules
        .iter()
        .map(|module| module.scanned.clone())
        .collect();
    let pins = engine.pinned.clone();
    // Live: the seed is replayed into the candidate.
    let candidate = engine
        .inventory_candidate(
            &BTreeSet::new(),
            &[(view, modules.clone(), pins.clone())],
            &[],
            Vec::new(),
            &BTreeSet::new(),
        )
        .unwrap();
    assert_eq!(
        candidate
            .delta
            .new
            .iter()
            .map(|slot| slot.file_offset)
            .collect::<Vec<_>>(),
        vec![seed_fo],
        "exactly the stored seed is replayed"
    );
    // Stale: no replay, silently.
    fixture.child.kill().expect("kill the fixture child");
    fixture.child.wait().expect("reap the fixture child");
    assert!(
        !engine.views[0].still_the_same(),
        "non-vacuous: the view is stale"
    );
    let skips_before = engine.counters.object_skips.len();
    let candidate = engine
        .inventory_candidate(
            &BTreeSet::new(),
            &[(view, modules, pins.clone())],
            &[],
            Vec::new(),
            &BTreeSet::new(),
        )
        .unwrap();
    assert!(
        candidate.delta.new.is_empty(),
        "no replay for a stale view: {:?}",
        candidate.delta.new
    );
    assert_eq!(
        engine.counters.object_skips.len(),
        skips_before,
        "the stale skip files no row"
    );
    // Dropped module owner: silent (the debt keeps).
    engine
        .inventory_candidate(
            &BTreeSet::new(),
            &[(view, Vec::new(), pins)],
            &[],
            Vec::new(),
            &BTreeSet::new(),
        )
        .unwrap();
    assert_eq!(
        engine.counters.object_skips.len(),
        skips_before,
        "a dropped owner files no row"
    );
    assert!(
        engine.closed_skip_debt.contains_key(&view),
        "the debt keeps for a later tick or capture end"
    );
}

/// An open re-attempt that fails keeps the static debt: the failure's
/// own row names the cause, and the capture-end row names the
/// persistence. Both rows are true; paying on attempt would drop the
/// second.
#[test]
fn failed_seed_reattach_keeps_static_debt() {
    let (_fixture, mut engine, record, mut session, view, _pid) = closed_loader_record_route();
    let _ = apply_closed_batch(&mut engine, &mut session, vec![record]);
    let owed = engine
        .closed_skip_debt
        .get(&view)
        .cloned()
        .expect("the closed scan owes its skip");
    assert_eq!(owed.static_seeds.len(), 1);
    let seed_fo = owed.static_seeds[0].file_offset;
    session.fail_target_slots([0]);
    let attach_calls_before = session.attached_requests.len();
    apply_ordinary_batch(&mut engine, &mut session, Vec::new()).unwrap();
    let tick_fos: Vec<u64> = session.attached_requests[attach_calls_before..]
        .iter()
        .flatten()
        .map(|(_, _, fo)| *fo)
        .collect();
    assert!(
        tick_fos.contains(&seed_fo),
        "the failing re-attempt ran: {tick_fos:?}"
    );
    let owed = engine
        .closed_skip_debt
        .get(&view)
        .expect("the failed re-attempt keeps the debt");
    assert!(
        !owed.static_seeds.is_empty(),
        "the seed stays owed: {owed:?}"
    );
    assert_eq!(
        engine.owe_tick_blocked_static_calls_for_test, 0,
        "open applies never tick-owe, even when slots fail"
    );
    session.fail_target_slots([]);
    engine.settle_frame_deferrals_at_capture_end();
    assert_eq!(
        unretried_skip_rows(&engine),
        1,
        "the persistence is named beside the failure's own row"
    );
}
