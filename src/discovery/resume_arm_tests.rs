//! SPDX-License-Identifier: GPL-3.0-or-later
//! SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
//! Deferred-arm resume (option 1) and interleaved arm strides (option 2):
//! a frame-deferred arm resumes next pass without a forced rescan, keyed
//! to the view's identity, admission generation and module set; every
//! pass serves a bounded stride before scans continue, and the unserved
//! remainder keeps its rotation place. Drops on any change; the owed arm
//! is never lost and never double-scheduled.

use super::*;

/// A retained view on a settled live sleeper, for resume tests that arm
/// for real. The guard must outlive the engine's uses of the pid.
fn retained_sleeper_view(engine: &mut Engine, id: u32) -> (SettledChild, ProcessViewId) {
    let child = SettledChild::spawn();
    let view = ProcessViewId(id);
    engine
        .views
        .push(ProcessView::open(view, child.id()).unwrap());
    (child, view)
}

/// One retained provider module for `view`, the way a scanned admission
/// leaves it: the resume tripwire fingerprints exactly this set.
fn retain_provider_module_for(view: ProcessViewId, engine: &mut Engine, path: &str) {
    let (_fixture, _seed_view, scanned, _pins) = loaded_seed_provider();
    let mut owned = scanned;
    owned.view = view;
    owned.path = path.into();
    engine.modules.push(ReconciledModule {
        scanned: owned,
        object: PinnedObjectId(7),
        entry_objects: Vec::new(),
        forward_verified: Vec::new(),
        exports: std::sync::Arc::from([]),
        getter_present: false,
        witness_fault: false,
    });
}

fn serve_up_to(engine: &mut Engine, bound: usize) -> bool {
    let mut session = ScriptedSession::default();
    let mut additions = true;
    let mut pending = PendingViewRetirements::new();
    let mut closure = PauseClosure::new(true);
    let mut incomplete = BTreeSet::new();
    engine
        .serve_resume_arm_up_to(
            &mut session,
            &mut additions,
            &mut pending,
            &mut closure,
            &mut incomplete,
            bound,
        )
        .unwrap()
}

/// Option 1, unchanged twin: a recorded intent arms next pass with no
/// rescan — no refresh request queued, no deep scan spent.
#[test]
fn resume_arms_without_rescan_when_nothing_changed() {
    let (_dir, mut engine) = owned_run_incomplete_scan_engine(true);
    let (_child, view) = retained_sleeper_view(&mut engine, 9);
    let pid = engine.views[0].pid();
    retain_provider_module_for(view, &mut engine, "/opt/p.so");
    engine.record_resume_arm(view);
    assert_eq!(engine.resume_arms.queue.len(), 1);
    assert!(
        !engine.refresh_queue.contains_key(&pid),
        "recording queues no refresh"
    );

    let arms_before = engine.loader_arms();
    let scans_before = engine.deep_scans();
    assert!(serve_up_to(&mut engine, GRAPH_STRIDE));

    assert_eq!(engine.loader_arms(), arms_before + 1, "one arm attempted");
    assert_eq!(engine.deep_scans(), scans_before, "no rescan spent");
    assert!(engine.resume_arms.queue.is_empty(), "intent consumed");
    assert!(
        !engine.refresh_queue.contains_key(&pid),
        "serving queues no refresh"
    );
    assert!(
        engine.startup_arms_attempted.contains(&view),
        "a resumed arm presents like a late-phase arm"
    );
}

/// Option 1, generation kill: a recycled view id (new admission
/// allocation) drops its intent silently — no arm, no rescan of a
/// stranger generation.
#[test]
fn resume_after_recycled_view_id_drops_silently_without_rerequest() {
    let (_dir, mut engine) = owned_run_incomplete_scan_engine(true);
    let (_child, view) = retained_sleeper_view(&mut engine, 9);
    let first_pid = engine.views[0].pid();
    engine.record_resume_arm(view);
    assert_eq!(engine.resume_arms.queue.len(), 1);

    // The id is recycled by a new generation: same id, new admission.
    let recycler = SettledChild::spawn();
    engine.views[0] = ProcessView::open(view, recycler.id()).unwrap();

    let arms_before = engine.loader_arms();
    serve_up_to(&mut engine, GRAPH_STRIDE);

    assert_eq!(engine.loader_arms(), arms_before, "no arm attempted");
    assert!(engine.resume_arms.queue.is_empty(), "intent dropped");
    assert!(
        !engine.refresh_queue.contains_key(&first_pid),
        "the dead generation schedules nothing"
    );
    assert!(
        !engine.refresh_queue.contains_key(&recycler.id()),
        "the new generation owns its own scheduling"
    );
}

/// Option 1, release kill: a view gone before its pass drops its intent
/// silently instead of arming a stranger id.
#[test]
fn resume_after_view_release_drops_silently() {
    let (_dir, mut engine) = owned_run_incomplete_scan_engine(true);
    let (child, view) = retained_sleeper_view(&mut engine, 9);
    let pid = child.id();
    engine.record_resume_arm(view);
    engine.views.clear();

    let arms_before = engine.loader_arms();
    serve_up_to(&mut engine, GRAPH_STRIDE);

    assert_eq!(engine.loader_arms(), arms_before, "no arm attempted");
    assert!(engine.resume_arms.queue.is_empty(), "intent dropped");
    assert!(
        !engine.refresh_queue.contains_key(&pid),
        "a released view schedules nothing"
    );
}

/// Option 1, module-set kill: any change in the retained modules retires
/// the intent and re-requests — the changed image rescans before it arms.
#[test]
fn resume_after_module_set_change_drops_and_rerequests() {
    let (_dir, mut engine) = owned_run_incomplete_scan_engine(true);
    let (_child, view) = retained_sleeper_view(&mut engine, 9);
    let pid = engine.views[0].pid();
    retain_provider_module_for(view, &mut engine, "/opt/p.so");
    engine.record_resume_arm(view);

    // The image changes under the intent: a second module appears.
    retain_provider_module_for(view, &mut engine, "/opt/q.so");

    let arms_before = engine.loader_arms();
    serve_up_to(&mut engine, GRAPH_STRIDE);

    assert_eq!(engine.loader_arms(), arms_before, "no arm attempted");
    assert!(engine.resume_arms.queue.is_empty(), "intent dropped");
    assert!(
        engine.refresh_queue.contains_key(&pid),
        "the changed image re-requests its rescan"
    );
}

/// Option 1, single scheduler: a pending refresh request already owns
/// the view's next observation, so the intent yields instead of
/// double-scheduling an arm beside the refresh flow's own.
#[test]
fn resume_yields_to_a_pending_refresh_without_double_arm() {
    let (_dir, mut engine) = owned_run_incomplete_scan_engine(true);
    let (_child, view) = retained_sleeper_view(&mut engine, 9);
    let pid = engine.views[0].pid();
    engine.record_resume_arm(view);
    assert!(engine.request_refresh(pid, crate::attach::monotonic_ns()));

    let arms_before = engine.loader_arms();
    serve_up_to(&mut engine, GRAPH_STRIDE);

    assert_eq!(engine.loader_arms(), arms_before, "no arm attempted");
    assert!(engine.resume_arms.queue.is_empty(), "intent yielded");
    assert!(
        engine.refresh_queue.contains_key(&pid),
        "the refresh request still owns the view"
    );
}

/// Option 1, freshness: re-recording after a rescan replaces the stale
/// intent instead of queueing a duplicate, and the fresh one arms.
#[test]
fn rerecording_after_a_rescan_replaces_the_intent() {
    let (_dir, mut engine) = owned_run_incomplete_scan_engine(true);
    let (_child, view) = retained_sleeper_view(&mut engine, 9);
    retain_provider_module_for(view, &mut engine, "/opt/p.so");
    engine.record_resume_arm(view);
    retain_provider_module_for(view, &mut engine, "/opt/q.so");
    engine.record_resume_arm(view);

    assert_eq!(engine.resume_arms.queue.len(), 1, "no duplicate intent");
    let arms_before = engine.loader_arms();
    serve_up_to(&mut engine, GRAPH_STRIDE);
    assert_eq!(
        engine.loader_arms(),
        arms_before + 1,
        "the fresh intent arms against the new set"
    );
    assert!(engine.resume_arms.queue.is_empty());
}

/// Option 2, fairness: a capped stride serves in rotation order, parks
/// the remainder, and the next pass resumes where it stopped — every
/// intent arms within a bounded number of passes.
#[test]
fn stride_cap_parks_the_remainder_for_the_next_pass() {
    let (_dir, mut engine) = owned_run_incomplete_scan_engine(true);
    let (_first, _) = retained_sleeper_view(&mut engine, 1);
    let (_second, _) = retained_sleeper_view(&mut engine, 2);
    let (_third, _) = retained_sleeper_view(&mut engine, 3);
    engine.record_resume_arm(ProcessViewId(1));
    engine.record_resume_arm(ProcessViewId(2));
    engine.record_resume_arm(ProcessViewId(3));

    let arms_before = engine.loader_arms();
    serve_up_to(&mut engine, 2);

    assert_eq!(engine.loader_arms(), arms_before + 2, "two attempts");
    assert_eq!(engine.resume_arms.queue.len(), 1, "one intent parked");
    assert_eq!(engine.resume_arms.cursor, Some(ProcessViewId(2)));
    let order: Vec<ProcessViewId> = engine
        .arm_outcomes()
        .iter()
        .map(|record| record.view)
        .collect();
    assert_eq!(
        order,
        vec![ProcessViewId(1), ProcessViewId(2)],
        "rotation order from the start"
    );

    serve_up_to(&mut engine, 2);
    assert_eq!(engine.loader_arms(), arms_before + 3, "remainder served");
    assert!(engine.resume_arms.queue.is_empty());
    assert_eq!(engine.resume_arms.cursor, None, "drained rotation resets");
}

/// Option 2, closed tick: closed additions serve nothing and move no
/// cursor — the intents wait for an open pass.
#[test]
fn closed_additions_serve_nothing_and_keep_intents() {
    let (_dir, mut engine) = owned_run_incomplete_scan_engine(true);
    let (_child, view) = retained_sleeper_view(&mut engine, 9);
    engine.record_resume_arm(view);

    let mut session = ScriptedSession::default();
    let mut additions = false;
    let mut pending = PendingViewRetirements::new();
    let mut closure = PauseClosure::new(true);
    let mut incomplete = BTreeSet::new();
    let arms_before = engine.loader_arms();
    let changed = engine
        .serve_resume_arm_up_to(
            &mut session,
            &mut additions,
            &mut pending,
            &mut closure,
            &mut incomplete,
            GRAPH_STRIDE,
        )
        .unwrap();

    assert!(!changed);
    assert_eq!(engine.loader_arms(), arms_before, "no arm attempted");
    assert_eq!(engine.resume_arms.queue.len(), 1, "intent kept");
    assert_eq!(engine.resume_arms.cursor, None, "cursor unmoved");
}

/// Option 2, spent frame: the stride stops at the first unservable view,
/// books the frame's deferral once, and parks the cursor so the stopped
/// view is first next pass.
#[test]
fn spent_frame_stops_the_stride_and_parks_the_cursor() {
    let (_dir, mut engine) = owned_run_incomplete_scan_engine(true);
    let (_first, _) = retained_sleeper_view(&mut engine, 1);
    let (_second, _) = retained_sleeper_view(&mut engine, 2);
    engine.record_resume_arm(ProcessViewId(1));
    engine.record_resume_arm(ProcessViewId(2));

    engine.frame_work_budget_ns = 0;
    let mut session = ScriptedSession::default();
    let mut additions = true;
    let mut pending = PendingViewRetirements::new();
    let mut closure = PauseClosure::new(true);
    let mut incomplete = BTreeSet::new();
    let deferrals_before = engine.discovery_deferrals();
    let arms_before = engine.loader_arms();
    let changed = engine
        .with_live_frame(|live| {
            live.serve_resume_arm_up_to(
                &mut session,
                &mut additions,
                &mut pending,
                &mut closure,
                &mut incomplete,
                GRAPH_STRIDE,
            )
        })
        .unwrap();

    assert!(!changed);
    assert_eq!(engine.loader_arms(), arms_before, "no arm attempted");
    assert_eq!(engine.resume_arms.queue.len(), 2, "both intents kept");
    assert_eq!(engine.resume_arms.cursor, None, "nothing examined");
    assert_eq!(
        engine.discovery_deferrals(),
        deferrals_before + 1,
        "the stop books the frame's deferral once (latch)"
    );

    // A fresh frame resumes at the stopped view.
    engine.frame_work_budget_ns = LIVE_FRAME_WORK_BUDGET_NS;
    let mut session = ScriptedSession::default();
    let mut additions = true;
    let mut pending = PendingViewRetirements::new();
    let mut closure = PauseClosure::new(true);
    let mut incomplete = BTreeSet::new();
    engine
        .with_live_frame(|live| {
            live.serve_resume_arm_up_to(
                &mut session,
                &mut additions,
                &mut pending,
                &mut closure,
                &mut incomplete,
                1,
            )
        })
        .unwrap();
    assert_eq!(engine.loader_arms(), arms_before + 1);
    assert_eq!(engine.resume_arms.queue.len(), 1);
    assert_eq!(engine.resume_arms.cursor, Some(ProcessViewId(1)));
}

/// End to end: a tick whose frame expires in the arm phase records an
/// intent and completes the view's refresh request; the next pass arms
/// it with no rescan — the arms-only pass.
#[test]
fn h1_skip_records_an_intent_and_the_next_pass_arms_without_rescan() {
    let child = ParkedSleep::spawn_unparked(std::process::Command::new("sleep").arg("600"));

    wait_sleep_child_settled(child.pid());
    let pid = child.pid();
    let mut engine = Engine::empty();
    engine.scope = Scope::Pid(pid);
    engine
        .views
        .push(ProcessView::open(ProcessViewId(0), pid).expect("sleeper view opens"));
    engine.next_view_id = 1;
    assert!(engine.request_refresh(pid, crate::attach::monotonic_ns()));

    let mut session = ScriptedSession::with_records([], 0);
    let mut collect: Box<DiscoveryCollector<'_>> = Box::new(Engine::collect_discovery_records);
    let mut tick_now = crate::attach::monotonic_ns;
    let mut additions = true;
    engine.frame_work_budget_ns = 0;
    let arms_before = engine.loader_arms();
    engine
        .with_live_frame(|live| {
            live.refresh_inventory(
                &mut session,
                &mut additions,
                &mut Vec::new(),
                &mut PendingViewRetirements::new(),
                &mut *collect,
                &mut PauseClosure::new(true),
                &mut tick_now,
            )
        })
        .unwrap();
    assert_eq!(
        engine.loader_arms(),
        arms_before,
        "the spent frame attempts no arm"
    );
    assert_eq!(
        engine.resume_arms.queue.len(),
        1,
        "the skipped arm records an intent"
    );
    assert!(
        !engine.refresh_queue.contains_key(&pid),
        "the serviced scan completes; no re-request"
    );
    assert!(
        engine
            .loader_registry
            .ids_for_view(ProcessViewId(0))
            .is_empty(),
        "tick 1 binds nothing"
    );

    // The next pass, unbounded: the stride attempts the intent, and the
    // pass runs no scan at all. The attempt's changed flag stays
    // environment-sensitive (binding a scanned view revalidates pins,
    // which needs caps lib tests lack), so the test pins the attempt
    // itself — kind Changed, past gating — not the binding.
    let mut session = ScriptedSession::with_records([], 0);
    let mut collect: Box<DiscoveryCollector<'_>> = Box::new(Engine::collect_discovery_records);
    let mut tick_now = crate::attach::monotonic_ns;
    let mut additions = true;
    let scans_before = engine.deep_scans();
    let _outcome = engine
        .refresh_inventory(
            &mut session,
            &mut additions,
            &mut Vec::new(),
            &mut PendingViewRetirements::new(),
            &mut *collect,
            &mut PauseClosure::new(true),
            &mut tick_now,
        )
        .unwrap();
    assert_eq!(
        engine.loader_arms(),
        arms_before + 1,
        "exactly one arm attempted: queue={:?} outcomes={:?}",
        engine.resume_arms.queue.keys().collect::<Vec<_>>(),
        engine.arm_outcomes(),
    );
    assert_eq!(
        engine.arm_outcomes(),
        &[ArmOutcomeRecord {
            ordinal: 1,
            view: ProcessViewId(0),
            pid: Some(pid),
            kind: ArmOutcomeKind::Changed,
        }],
        "the attempt ran past gating to revalidation",
    );
    assert_eq!(engine.deep_scans(), scans_before, "no rescan spent");
    assert!(engine.resume_arms.queue.is_empty(), "intent consumed");
    assert!(
        !engine.refresh_queue.contains_key(&pid),
        "still no re-request"
    );
    child.close();
}
