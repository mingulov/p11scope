//! SPDX-License-Identifier: GPL-3.0-or-later
//! SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
//! Hook work skipped while additions are closed (KI-54): the
//! loader-record scan's skip is requested by the batch tail and
//! re-attached by the next open tick, and a skip still unattached at
//! capture end is one typed partial row, never silent
//! (`engine/attach_debt.rs`).

use super::{
    DISCOVERY_HELD_CAP, DiscoveryBatchOutcome, DiscoveryRecord, Engine, LoadedSeedProvider,
    LoaderContextSpec, LoaderScanMode, PauseClosure, PendingViewRetirements, PinProbeAnswer,
    ProcessView, ProcessViewId, QueuedDiscoveryRecord, ScanManifestFixture, ScriptedSession,
    SettledChild, SkipOrigin, apply_ordinary_batch, armed_seed_route, discovered_from_inputs,
    initial_export_route, refresh_inventory_with, same_object_scan_and_manifest, with_getters,
};
use crate::discovery::engine::attach_debt::{
    BlockedHookIdentity, BlockedPublisherIdentity, BlockedStaticTarget, ClosedSkipDebt,
    OwedExports, SKIPPED_EXPORT_REQUESTS_FOR_TEST, StoredSeed,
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
        .publish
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

/// An ordinary-shape blocked target: hook and publisher share the
/// object and key. Dependency-shape tests build the halves separately.
fn static_target(
    key: Option<crate::discovery::identity::PinnedTimingKey>,
    object: crate::discovery::identity::PinnedObjectId,
    file_offset: u64,
) -> BlockedStaticTarget {
    BlockedStaticTarget {
        publisher: BlockedPublisherIdentity {
            key: key.clone(),
            object,
        },
        hook: BlockedHookIdentity {
            key,
            object,
            file_offset,
        },
    }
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
    engine.publish.modules.clear();
    record.announced_count = 0;
    let (view, pid) = (
        engine.view_table.views[0].id(),
        engine.view_table.views[0].pid(),
    );
    engine.refresh_queue.clear_for_test();
    let _ = skipped_export_requests();
    (fixture, engine, record, session, view, pid)
}

/// A synthetic debt with dynamic work owed (no static): the batch tail
/// and capture-end tests below owe kinds directly.
fn owed_debt(tail: bool, dynamic: bool, getter: bool) -> ClosedSkipDebt {
    ClosedSkipDebt {
        tail_request_owed: tail,
        exports: unlisted(dynamic),
        getters: unlisted(getter),
        ..ClosedSkipDebt::default()
    }
}

/// Export hooks owed before their pass could list them.
fn unlisted(owed: bool) -> OwedExports {
    OwedExports {
        unlisted: owed,
        hooks: BTreeSet::new(),
    }
}

/// Owes `view` synthetic work of the given kinds.
fn owe_skip_work(
    engine: &mut Engine,
    view: ProcessViewId,
    tail: bool,
    dynamic: bool,
    getter: bool,
    static_targets: BTreeSet<BlockedStaticTarget>,
    static_seeds: Vec<StoredSeed>,
) {
    engine.attach_debt.owe_for_test(
        view,
        ClosedSkipDebt {
            static_targets,
            static_seeds,
            ..owed_debt(tail, dynamic, getter)
        },
    );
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
            .publish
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
        .publish
        .modules
        .iter()
        .find(|module| module.scanned.view == view)
        .expect("the record scan rediscovered the provider module");
    let module_key = engine
        .publish
        .pinned
        .owned_timing_key(module.object)
        .expect("the committed module has a timing key");
    let module_object = module.object;
    let owed = engine
        .attach_debt
        .closed_skip_debt
        .get(&view)
        .cloned()
        .expect("the closed scan owes its skip");
    assert!(
        !owed.tail_request_owed && owed.exports.is_owed() && !owed.getters.is_owed(),
        "owed until attempted; the request is spent: {owed:?}"
    );
    assert!(
        !owed.static_targets.is_empty(),
        "the closed scan owes exact targets: {owed:?}"
    );
    assert!(
        owed.static_targets
            .iter()
            .all(|target| target.publisher.key.as_ref() == Some(&module_key)
                && target.publisher.object == module_object),
        "every target names the rediscovered module: {owed:?}"
    );
    assert!(
        owed.static_targets
            .iter()
            .all(|target| target.hook.object == module_object
                && target.hook.key.as_ref() == Some(&module_key)),
        "provider-owned hooks carry the hook identity too: {owed:?}"
    );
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
/// Twin: a view whose process is in its final exit names it too —
/// the skipped window was live.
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
            1,
            "ending={ending}: a final exit excuses nothing: {:?}",
            engine.publish.counters.object_skips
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
        !skipped_export_requests()
            .contains(&(engine.view_table.views[0].id(), SkipOrigin::BatchTailClosed))
    );
    engine.settle_frame_deferrals_at_capture_end();
    assert_eq!(unretried_skip_rows(&engine), 0);
}

/// The batch tail requests only what it owes, only for a view still
/// readable as the same generation, and nothing during the collected
/// finish (no service pass follows it): those debts stay for capture
/// end. A debt the site's owner already requested is not requested
/// again. The ended view's debt names the same row at capture end.
#[test]
fn batch_tail_requests_only_owed_live_views() {
    let live = SettledChild::spawn();
    let mut ended = SettledChild::spawn();
    let mut engine = Engine::empty();
    let (live_view, ended_view, owner_view) = (
        ProcessViewId::for_test(0),
        ProcessViewId::for_test(1),
        ProcessViewId::for_test(2),
    );
    let owner = SettledChild::spawn();
    for (view, pid) in [
        (live_view, live.pid()),
        (ended_view, ended.pid()),
        (owner_view, owner.pid()),
    ] {
        engine
            .view_table
            .views
            .push(ProcessView::open(view, pid).unwrap());
    }
    engine.view_table.ids.set_next(3);
    ended.kill().unwrap();
    ended.wait().unwrap();
    owe_skip_work(
        &mut engine,
        live_view,
        true,
        true,
        false,
        BTreeSet::new(),
        Vec::new(),
    );
    owe_skip_work(
        &mut engine,
        ended_view,
        true,
        true,
        false,
        BTreeSet::new(),
        Vec::new(),
    );
    owe_skip_work(
        &mut engine,
        owner_view,
        false,
        true,
        false,
        BTreeSet::new(),
        Vec::new(),
    );
    // A later owner booking never withdraws the owed tail request, and
    // bookings union kinds.
    owe_skip_work(
        &mut engine,
        live_view,
        false,
        false,
        false,
        BTreeSet::new(),
        Vec::new(),
    );
    owe_skip_work(
        &mut engine,
        owner_view,
        false,
        false,
        true,
        BTreeSet::new(),
        Vec::new(),
    );
    assert_eq!(
        engine.attach_debt.closed_skip_debt.get(&owner_view),
        Some(&owed_debt(false, true, true)),
        "bookings union"
    );
    // A later booking that omits a kind never clears it.
    owe_skip_work(
        &mut engine,
        owner_view,
        false,
        true,
        false,
        BTreeSet::new(),
        Vec::new(),
    );
    assert_eq!(
        engine.attach_debt.closed_skip_debt.get(&owner_view),
        Some(&owed_debt(false, true, true)),
        "union keeps the omitted getter"
    );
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
        BTreeMap::from([
            (live_view, owed_debt(false, true, false)),
            (ended_view, owed_debt(true, true, false)),
            (owner_view, owed_debt(false, true, true)),
        ])
    );
    // Requested once: a second tail requests nothing more.
    engine.request_batch_tail_skips();
    assert!(skipped_export_requests().is_empty());

    // Capture end: release files at once and the ended process names
    // too; all three collapse to the one row.
    engine.release_skip_debt(live_view);
    assert_eq!(
        unretried_skip_rows(&engine),
        1,
        "release files live debt at once"
    );
    engine.release_skip_debt(owner_view);
    engine.settle_frame_deferrals_at_capture_end();
    assert_eq!(
        unretried_skip_rows(&engine),
        1,
        "the ended process names the same row"
    );
    assert!(engine.attach_debt.closed_skip_debt.is_empty());
    owe_skip_work(
        &mut engine,
        ended_view,
        true,
        true,
        false,
        BTreeSet::new(),
        Vec::new(),
    );
    owe_skip_work(
        &mut engine,
        owner_view,
        false,
        true,
        false,
        BTreeSet::new(),
        Vec::new(),
    );
    engine.settle_frame_deferrals_at_capture_end();
    assert_eq!(
        unretried_skip_rows(&engine),
        1,
        "a live owner-requested debt is named"
    );
    // A tail-only booking is moot: nothing to retry, so no entry.
    owe_skip_work(
        &mut engine,
        ProcessViewId::for_test(99),
        true,
        false,
        false,
        BTreeSet::new(),
        Vec::new(),
    );
    assert!(
        !engine
            .attach_debt
            .closed_skip_debt
            .contains_key(&ProcessViewId::for_test(99)),
        "workless bookings create no entry"
    );
    drop((live, owner));
}

/// Releasing a view files its unpaid debt at once: the skip already
/// left a live window unhooked, and the release is not a re-attempt.
/// Capture end then finds no debt and files nothing more (one row).
#[test]
fn released_view_files_its_unpaid_skip_debt() {
    let child = SettledChild::spawn();
    let mut engine = Engine::empty();
    let view = ProcessViewId::for_test(0);
    engine
        .view_table
        .views
        .push(ProcessView::open(view, child.pid()).unwrap());
    engine.view_table.ids.set_next(1);
    owe_skip_work(
        &mut engine,
        view,
        true,
        true,
        false,
        BTreeSet::new(),
        Vec::new(),
    );
    engine.release_view_id(view);
    assert!(engine.attach_debt.closed_skip_debt.is_empty());
    assert_eq!(unretried_skip_rows(&engine), 1);
    engine.settle_frame_deferrals_at_capture_end();
    assert_eq!(unretried_skip_rows(&engine), 1);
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
            BTreeMap::from([(id, owed_debt(false, false, true))])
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

/// A view whose original exit is proven still names its unpaid debt
/// at capture end: the skip left a live window unhooked before the
/// exit, and the row claims no missed-call count. Naming consults no
/// exit proof, so the scripted proof stays unconsumed.
#[test]
fn proven_exit_skip_debt_is_named_at_capture_end() {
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
    assert_eq!(
        engine.loader.pin_probe_script.borrow().len(),
        1,
        "naming consults no exit proof"
    );
    assert_eq!(unretried_skip_rows(&engine), 1);
    assert!(engine.attach_debt.closed_skip_debt.is_empty());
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
        engine.attach_debt.closed_skip_debt.contains_key(&view),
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
        engine.attach_debt.closed_skip_debt,
    );
    assert!(
        engine.attach_debt.closed_skip_debt.is_empty(),
        "the open tick settles the debt, not just re-attempts it: {:?}",
        engine.attach_debt.closed_skip_debt
    );
    engine.settle_frame_deferrals_at_capture_end();
    assert_eq!(
        unretried_skip_rows(&engine),
        0,
        "no false loss is named for recovered hooks"
    );
}

/// Whether `view` still owes skip work: a missing entry and an entry
/// with no unpaid halves both mean settled.
fn view_debt_unpaid(engine: &Engine, view: ProcessViewId) -> bool {
    engine
        .attach_debt
        .closed_skip_debt
        .get(&view)
        .is_some_and(|debt| {
            debt.exports.is_owed()
                || debt.getters.is_owed()
                || !debt.static_targets.is_empty()
                || !debt.static_seeds.is_empty()
        })
}

#[path = "closed_skip_debt_tests/payment.rs"]
mod payment;

#[path = "closed_skip_debt_tests/retry.rs"]
mod retry;

#[path = "closed_skip_debt_tests/exact_sites.rs"]
mod exact_sites;
