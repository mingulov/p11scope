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
/// leaves it: the resume snapshot records exactly this set.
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

    // A fresh frame resumes at the stopped view. The frame never
    // expires (deadline saturates at u64::MAX), so the post-arm
    // spent-frame leg cannot fire on a slow host: one arm, one export
    // attach, one intent left — independent of wall-clock timing.
    engine.frame_work_budget_ns = u64::MAX;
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

/// Devin 1, pid recycle: a dead pid fails the start-time proof, so the
/// intent drops and a fresh arm re-requests — the arm never runs. True
/// pid reuse shares this exact proof leg (Changed either way, pidfd or
/// fallback); a reaped death is its deterministic stand-in.
#[test]
fn resume_after_pid_death_drops_and_rerequests() {
    let (_dir, mut engine) = owned_run_incomplete_scan_engine(true);
    let (mut child, view) = retained_sleeper_view(&mut engine, 41);
    let pid = child.pid();
    engine.record_resume_arm(view);
    child.kill().unwrap();
    child.wait().unwrap();
    let arms = engine.loader_arms();
    serve_up_to(&mut engine, GRAPH_STRIDE);
    assert_eq!(engine.loader_arms(), arms, "no arm on a dead pid");
    assert!(engine.resume_arms.queue.is_empty(), "intent dropped");
    assert!(
        engine.refresh_queue.contains_key(&pid),
        "fresh arm re-requested"
    );
}

/// Devin 1, exec: an exec keeps the pid and its start time, so the
/// generation proof still passes — only the live executable identity
/// retires the intent. A gated `sh` blocks on a file the test creates,
/// then execs `sleep`; the test polls the exe link (bounded) so the
/// flip is observed, not slept for.
#[test]
fn resume_after_exec_drops_and_rerequests() {
    let dir = tempfile::tempdir().expect("exec gate dir");
    let gate = dir.path().join("go");
    let mut cmd = std::process::Command::new("sh");
    cmd.arg("-c")
        .arg("while [ ! -e \"$0\" ]; do sleep 0.05; done; exec sleep 600")
        .arg(&gate);
    let child = ParkedSleep::spawn_unparked(&mut cmd);
    let pid = child.pid();
    wait_sleep_child_settled(pid);
    let (_edir, mut engine) = owned_run_incomplete_scan_engine(true);
    let view = ProcessViewId(42);
    engine.views.push(ProcessView::open(view, pid).unwrap());
    engine.record_resume_arm(view);
    std::fs::write(&gate, b"go").unwrap();
    let before = std::fs::read_link(format!("/proc/{pid}/exe")).unwrap();
    let deadline = std::time::Instant::now() + std::time::Duration::from_secs(30);
    loop {
        let now = std::fs::read_link(format!("/proc/{pid}/exe")).unwrap();
        if now != before {
            break;
        }
        assert!(
            std::time::Instant::now() < deadline,
            "exec gate never flipped"
        );
        std::thread::sleep(std::time::Duration::from_millis(10));
    }
    let position = engine
        .views
        .iter()
        .position(|candidate| candidate.id() == view)
        .unwrap();
    assert!(
        engine.views[position].still_the_same(),
        "exec keeps the generation proof: only the exe leg may fire"
    );
    let arms = engine.loader_arms();
    serve_up_to(&mut engine, GRAPH_STRIDE);
    assert_eq!(engine.loader_arms(), arms, "no arm on an exec'd image");
    assert!(engine.resume_arms.queue.is_empty(), "intent dropped");
    assert!(
        engine.refresh_queue.contains_key(&pid),
        "fresh arm re-requested"
    );
}

/// Devin 1, file replaced at the same path: the rescan that observes
/// the new file retires the stale intent — the maps device, the maps
/// inode and the proof identity each fire alone — while the unchanged
/// twin still arms exactly once.
#[test]
fn resume_after_file_replacement_drops_and_rerequests() {
    let (_dir, mut engine) = owned_run_incomplete_scan_engine(true);
    let (child_dev, view_dev) = retained_sleeper_view(&mut engine, 43);
    let (child_ino, view_ino) = retained_sleeper_view(&mut engine, 44);
    let (child_map, view_map) = retained_sleeper_view(&mut engine, 45);
    let (child_same, view_same) = retained_sleeper_view(&mut engine, 46);
    retain_provider_module_for(view_dev, &mut engine, "/run/dev.so");
    retain_provider_module_for(view_ino, &mut engine, "/run/ino.so");
    retain_provider_module_for(view_map, &mut engine, "/run/map.so");
    retain_provider_module_for(view_same, &mut engine, "/run/same.so");
    for view in [view_dev, view_ino, view_map, view_same] {
        engine.record_resume_arm(view);
    }
    // Simulate the rescans observing each replacement: same path, new file.
    let module = engine
        .modules
        .iter_mut()
        .find(|module| module.scanned.view == view_dev)
        .unwrap();
    module.scanned.key.device.major = module.scanned.key.device.major.wrapping_add(1);
    let module = engine
        .modules
        .iter_mut()
        .find(|module| module.scanned.view == view_ino)
        .unwrap();
    module.scanned.key.inode = module.scanned.key.inode.wrapping_add(1);
    let module = engine
        .modules
        .iter_mut()
        .find(|module| module.scanned.view == view_map)
        .unwrap();
    let mapped = module
        .scanned
        .mapped_identity
        .get_or_insert(crate::discovery::identity::FileIdentity { dev: 0, ino: 0 });
    mapped.ino = mapped.ino.wrapping_add(1);
    let arms = engine.loader_arms();
    serve_up_to(&mut engine, GRAPH_STRIDE);
    assert_eq!(
        engine.loader_arms(),
        arms + 1,
        "only the unchanged twin arms"
    );
    assert!(
        engine.resume_arms.queue.is_empty(),
        "changed intents dropped"
    );
    for pid in [child_dev.pid(), child_ino.pid(), child_map.pid()] {
        assert!(
            engine.refresh_queue.contains_key(&pid),
            "replaced file re-requests a fresh arm"
        );
    }
    assert!(
        !engine.refresh_queue.contains_key(&child_same.pid()),
        "unchanged twin needs no rescan"
    );
}

/// Devin 2 + spark F1, armed leg: the arm ran and a live context is
/// bound when the frame dies — the intent is re-recorded (no refresh),
/// and the view rides the tick's incomplete set to the tested tail.
/// The preflighted context makes the bound postcheck deterministic
/// without caps: the arm itself no-ops on the bound view.
#[test]
fn post_arm_frame_exhaustion_with_live_context_rerecords_without_refresh() {
    use p11scope_manifest::elf::SymbolFact;

    let (_dir, mut engine) = owned_run_incomplete_scan_engine(true);
    let (_child, view) = retained_sleeper_view(&mut engine, 47);
    let pid = _child.pid();
    let prepared = engine
        .loader_registry
        .preflight(LoaderContextSpec {
            view,
            loader: PinnedObjectId(10),
            mapping: None,
            hook: SymbolFact {
                virtual_address: 0x70,
                file_offset: 0x70,
            },
            state_address: None,
        })
        .expect("preflight a test context");
    let id = engine
        .loader_registry
        .prepare(prepared)
        .expect("prepare it");
    engine
        .loader_registry
        .mark_attached(id)
        .expect("mark attached");
    assert!(engine.loader_view_has_live_context(view));
    engine.record_resume_arm(view);
    engine.lose_frame_after_arm_for_test = true;
    let arms = engine.loader_arms();
    let mut session = ScriptedSession::default();
    let mut additions = true;
    let mut pending = PendingViewRetirements::new();
    let mut closure = PauseClosure::new(true);
    let mut incomplete = BTreeSet::new();
    let strided = engine
        .serve_resume_arm_up_to(
            &mut session,
            &mut additions,
            &mut pending,
            &mut closure,
            &mut incomplete,
            GRAPH_STRIDE,
        )
        .unwrap();
    assert_eq!(engine.loader_arms(), arms + 1, "the attempt ran");
    assert!(!strided, "a bound no-op reports no change");
    assert_eq!(
        engine.resume_arms.queue.len(),
        1,
        "armed leg re-records the intent"
    );
    assert!(
        !engine.refresh_queue.contains_key(&pid),
        "no refresh on the armed leg"
    );
    assert!(
        incomplete.contains(&view),
        "armed leg rides the tick incomplete set"
    );
    assert!(
        !engine.lose_frame_after_arm_for_test,
        "exhaustion hook consumed"
    );
}

/// Devin 2 + spark F1, unarmed leg: no live context is bound when the
/// frame dies — the intent drops and a refresh is queued, and the view
/// rides the tick's incomplete set. The forced locate failure keeps the
/// arm unbound deterministically with or without caps.
#[test]
fn post_arm_frame_exhaustion_without_context_queues_refresh() {
    let (_dir, mut engine) = owned_run_incomplete_scan_engine(true);
    let (_child, view) = retained_sleeper_view(&mut engine, 48);
    let pid = _child.pid();
    engine.record_resume_arm(view);
    engine.fail_next_loader_locate_for_test = true;
    engine.lose_frame_after_arm_for_test = true;
    let arms = engine.loader_arms();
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
            GRAPH_STRIDE,
        )
        .unwrap();
    assert_eq!(engine.loader_arms(), arms + 1, "the attempt ran");
    assert!(
        engine.resume_arms.queue.is_empty(),
        "unarmed leg drops the intent"
    );
    assert!(
        engine.refresh_queue.contains_key(&pid),
        "unarmed leg queues a fresh arm"
    );
    assert!(
        incomplete.contains(&view),
        "unarmed leg rides the tick incomplete set"
    );
}

/// Devin 3, transaction leg: the stride never runs inside a
/// pressure-service transaction — no arms, intents kept, cursor
/// unmoved — so stride arms cannot pollute the transaction's
/// attempted accounting or mutate its unselected views.
#[test]
fn stride_skips_pressure_service_transaction_and_keeps_intents() {
    let (_dir, mut engine) = owned_run_incomplete_scan_engine(true);
    let (_child, view) = retained_sleeper_view(&mut engine, 49);
    engine.record_resume_arm(view);
    engine.pressure_service_active = true;
    // No shield covers this view: only the transaction gate may stop
    // the stride (a block-all shield would mask a removed gate).
    engine.pressure_protection = PressureProtection {
        pids: BTreeSet::new(),
        block_all: false,
    };
    let arms = engine.loader_arms();
    let mut session = ScriptedSession::default();
    let mut additions = true;
    let mut pending = PendingViewRetirements::new();
    let mut closure = PauseClosure::new(true);
    let mut incomplete = BTreeSet::new();
    let strided = engine
        .serve_resume_arm_stride(
            &mut session,
            &mut additions,
            &mut pending,
            &mut closure,
            &mut incomplete,
        )
        .unwrap();
    assert!(!strided, "transaction serves no stride");
    assert_eq!(engine.loader_arms(), arms, "no arms inside a transaction");
    assert_eq!(
        engine.resume_arms.queue.len(),
        1,
        "intent waits for the normal pass"
    );
    assert_eq!(engine.resume_arms.cursor, None, "cursor unmoved");
}

/// Devin 3, shield leg: with the service flag down but a rotation
/// pending, shielded views are skipped without consuming the stride
/// while the unshielded twin serves — the shield is transient, the
/// owed arm waits it out.
#[test]
fn stride_skips_shielded_views_but_serves_the_rest() {
    let (_dir, mut engine) = owned_run_incomplete_scan_engine(true);
    let (shielded_child, shielded) = retained_sleeper_view(&mut engine, 50);
    let (_twin, twin) = retained_sleeper_view(&mut engine, 51);
    engine.record_resume_arm(shielded);
    engine.record_resume_arm(twin);
    engine.pressure_service_active = false;
    engine.pressure_rotation_pending = true;
    engine.pressure_protection = PressureProtection {
        pids: BTreeSet::from([shielded_child.pid()]),
        block_all: false,
    };
    let arms = engine.loader_arms();
    let mut session = ScriptedSession::default();
    let mut additions = true;
    let mut pending = PendingViewRetirements::new();
    let mut closure = PauseClosure::new(true);
    let mut incomplete = BTreeSet::new();
    engine
        .serve_resume_arm_stride(
            &mut session,
            &mut additions,
            &mut pending,
            &mut closure,
            &mut incomplete,
        )
        .unwrap();
    assert_eq!(engine.loader_arms(), arms + 1, "only the twin arms");
    assert_eq!(engine.resume_arms.queue.len(), 1, "shielded intent kept");
    assert!(
        engine.resume_arms.queue.contains_key(&shielded),
        "the kept intent is the shielded one"
    );
}

/// Devin 4: exploratory eviction never strands the sole owner of
/// deferred arm work — the intent-covered view survives while its
/// otherwise-identical twin evicts, and the intent stays queued.
#[test]
fn intent_covered_view_is_never_evicted_and_twin_evicts() {
    let (_dir, mut engine) = owned_run_incomplete_scan_engine(true);
    let (_owner_child, owner) = retained_sleeper_view(&mut engine, 52);
    let (_sibling_child, sibling) = retained_sleeper_view(&mut engine, 53);
    assert!(
        engine.exploratory_evictable(owner),
        "bare owner starts evictable"
    );
    assert!(
        engine.exploratory_evictable(sibling),
        "bare sibling starts evictable"
    );
    engine.record_resume_arm(owner);
    assert!(
        !engine.exploratory_evictable(owner),
        "intent-covered view is not ballast"
    );
    assert!(
        engine.exploratory_evictable(sibling),
        "sibling without an intent stays evictable"
    );
    engine.evict_exploratory_views(&BTreeSet::from([owner, sibling]));
    assert!(
        engine.views.iter().any(|view| view.id() == owner),
        "owner survives eviction"
    );
    assert!(
        !engine.views.iter().any(|view| view.id() == sibling),
        "twin evicts"
    );
    assert!(
        engine.resume_arms.queue.contains_key(&owner),
        "owed arm not stranded"
    );
}

/// Site 6 refusal leg (spark F2): a changed image at a full refresh
/// queue keeps the intent — the owed arm waits for capacity instead of
/// dropping work the queue could not accept. Relief is staged to zero
/// so even the live waiter is refused deterministically.
#[test]
fn changed_image_at_a_full_queue_keeps_the_intent() {
    let (_dir, mut engine) = owned_run_incomplete_scan_engine(true);
    let (_child, view) = retained_sleeper_view(&mut engine, 54);
    let pid = _child.pid();
    retain_provider_module_for(view, &mut engine, "/run/refused.so");
    engine.record_resume_arm(view);
    // Hermetic fill: impossible pids no relief pass can reach.
    let mut pending = PendingViewRetirements::new();
    for pid in FAKE_PID_FLOOR..=(FAKE_PID_FLOOR + MAX_PENDING_REFRESH as u32 + 43) {
        engine.dispatch_lifecycle_record(
            &mut ScriptedSession::default(),
            &exec_record_for(pid),
            &mut pending,
        );
    }
    assert_eq!(engine.refresh_queue.len(), MAX_PENDING_REFRESH);
    assert!(
        !engine.refresh_queue.contains_key(&pid),
        "the fill must not queue our pid: site 7 would keep the intent vacuously"
    );
    engine.refresh_queue.set_relief_allowance_for_test(0);
    // The rescan observes a changed module set: same path, new file.
    let module = engine
        .modules
        .iter_mut()
        .find(|module| module.scanned.view == view)
        .unwrap();
    module.scanned.key.inode = module.scanned.key.inode.wrapping_add(1);
    let arms = engine.loader_arms();
    serve_up_to(&mut engine, GRAPH_STRIDE);
    assert_eq!(engine.loader_arms(), arms, "no arm on a changed image");
    assert!(
        engine.resume_arms.queue.contains_key(&view),
        "refused re-request keeps the intent"
    );
}

/// Site 1, zero-bound leg: a zero bound serves nothing and keeps every
/// intent — dropping work the pass never attempted would lose arms.
#[test]
fn zero_bound_serves_nothing_and_keeps_intents() {
    let (_dir, mut engine) = owned_run_incomplete_scan_engine(true);
    let (_child, view) = retained_sleeper_view(&mut engine, 57);
    engine.record_resume_arm(view);
    let arms = engine.loader_arms();
    assert!(!serve_up_to(&mut engine, 0), "zero bound changes nothing");
    assert_eq!(engine.loader_arms(), arms, "no arms on a zero bound");
    assert_eq!(engine.resume_arms.queue.len(), 1, "intent kept");
    assert_eq!(engine.resume_arms.cursor, None, "cursor unmoved");
}

/// Devin 1, pid reuse: the generation leg's isolated killer. Same live
/// pid, same executable file, wrong incarnation — the arm must never
/// attach to the new incarnation. The staged pin reads Changed while
/// the pid stays alive, so only the generation leg can fire.
#[test]
fn resume_after_pid_reuse_drops_and_rerequests() {
    let (_dir, mut engine) = owned_run_incomplete_scan_engine(true);
    let (child, view) = retained_sleeper_view(&mut engine, 55);
    let pid = child.pid();
    engine.record_resume_arm(view);
    let live = crate::process::process_start_time(pid).expect("live pid start");
    let position = engine
        .views
        .iter()
        .position(|candidate| candidate.id() == view)
        .unwrap();
    engine.views[position].restage_start_time_for_test(live.wrapping_add(1));
    assert!(
        !engine.views[position].still_the_same(),
        "staged reuse reads Changed on a live pid"
    );
    let arms = engine.loader_arms();
    serve_up_to(&mut engine, GRAPH_STRIDE);
    assert_eq!(engine.loader_arms(), arms, "no arm on a reused pid");
    assert!(engine.resume_arms.queue.is_empty(), "intent dropped");
    assert!(
        engine.refresh_queue.contains_key(&pid),
        "fresh arm re-requested"
    );
}

/// Spark F3 wiring: an arm error re-drives the popped intent as a
/// refresh and still propagates — the late phase retains and retries,
/// so the stride must not lose its own. The hook injects the error at
/// the call boundary after the attempt runs; the handoff is the real
/// code.
#[test]
fn stride_arm_error_rerequests_and_propagates() {
    let (_dir, mut engine) = owned_run_incomplete_scan_engine(true);
    let (_child, view) = retained_sleeper_view(&mut engine, 56);
    let pid = _child.pid();
    engine.record_resume_arm(view);
    engine.fail_stride_arm_for_test = true;
    let arms = engine.loader_arms();
    let mut session = ScriptedSession::default();
    let mut additions = true;
    let mut pending = PendingViewRetirements::new();
    let mut closure = PauseClosure::new(true);
    let mut incomplete = BTreeSet::new();
    let result = engine.serve_resume_arm_up_to(
        &mut session,
        &mut additions,
        &mut pending,
        &mut closure,
        &mut incomplete,
        GRAPH_STRIDE,
    );
    assert!(result.is_err(), "the error still aborts the pass");
    assert_eq!(engine.loader_arms(), arms + 1, "the attempt ran");
    assert!(
        engine.refresh_queue.contains_key(&pid),
        "popped intent re-driven as a refresh"
    );
    assert!(
        engine.resume_arms.queue.is_empty(),
        "the refresh owns the retry now, not a duplicate intent"
    );
    assert!(!engine.fail_stride_arm_for_test, "injection hook consumed");
}

/// Quiet multi-process scope, idle leg: a recorded intent (or an owed
/// getter pass) needs no refresh request, so it must keep the frame
/// awake itself. Before this, the shallow drain skipped every quiet
/// frame and a frame-spent arm waited for the run loop's forced full
/// frame (up to 5 drain intervals). Twin: with nothing owed the same
/// engine stays idle and the drain arms nothing.
#[test]
fn queued_intent_keeps_a_quiet_scope_frame_awake_and_the_stride_arms_it() {
    // The sleeper is a scope member, so the full pass keeps its view.
    let child = SettledChild::spawn();
    let (mut engine, _dir) = engine_over_cgroup_naming(&[child.id()]);
    let view = ProcessViewId(0);
    engine
        .views
        .push(ProcessView::open(view, child.id()).unwrap());
    engine.next_view_id = 1;
    // A provider-owning view: multi-process scopes gate provider-free
    // views before the arm counts, so the attempt below is observable.
    retain_provider_module_for(view, &mut engine, "/opt/p.so");
    assert!(engine.discovery_shallow_idle(), "nothing owed: idle");
    let arms_before = engine.loader_arms();
    let mut session = ScriptedSession::default();
    assert!(
        !engine
            .drain_discovery_shallow_from(&mut session, false)
            .unwrap()
    );
    assert_eq!(
        engine.loader_arms(),
        arms_before,
        "twin: an idle frame arms nothing"
    );

    engine.getter_pass_owed.insert(view);
    assert!(
        !engine.discovery_shallow_idle(),
        "an owed getter pass keeps the frame awake"
    );
    engine.getter_pass_owed.clear();

    engine.record_resume_arm(view);
    assert!(
        engine.refresh_queue.is_empty(),
        "the intent queues no refresh"
    );
    assert!(
        !engine.discovery_shallow_idle(),
        "a queued intent keeps the frame awake"
    );
    let mut session = ScriptedSession::default();
    let _ = engine
        .drain_discovery_shallow_from(&mut session, false)
        .unwrap();
    assert_eq!(
        engine.loader_arms(),
        arms_before + 1,
        "the next non-forced frame runs the stride: outcomes={:?}",
        engine.arm_outcomes(),
    );
    assert!(
        engine
            .arm_outcomes()
            .iter()
            .any(|outcome| outcome.view == view),
        "the queued view was the one attempted: {:?}",
        engine.arm_outcomes(),
    );
    assert!(engine.resume_arms.queue.is_empty(), "intent consumed");
    assert!(
        engine.startup_arms_attempted.contains(&view),
        "served by the stride, not by a rescan"
    );
}

/// A stride export skipped because additions closed (a failed detach)
/// is requested even when the pass takes an early return: a named-pid
/// pass with no request returns before the tail's closed-tick retry.
/// Without the request the bound view is never revisited and its
/// remaining dynamic exports stay unattached.
#[test]
fn stride_export_skipped_by_closed_additions_is_requested_on_an_early_return() {
    use p11scope_manifest::elf::SymbolFact;

    let child = ParkedSleep::spawn_unparked(std::process::Command::new("sleep").arg("600"));
    wait_sleep_child_settled(child.pid());
    let pid = child.pid();
    let mut engine = Engine::empty();
    engine.scope = Scope::Pid(pid);
    let view = ProcessViewId(0);
    engine
        .views
        .push(ProcessView::open(view, pid).expect("sleeper view opens"));
    engine.next_view_id = 1;
    let prepared = engine
        .loader_registry
        .preflight(LoaderContextSpec {
            view,
            loader: PinnedObjectId(10),
            mapping: None,
            hook: SymbolFact {
                virtual_address: 0x70,
                file_offset: 0x70,
            },
            state_address: None,
        })
        .expect("preflight a test context");
    let id = engine
        .loader_registry
        .prepare(prepared)
        .expect("prepare it");
    engine
        .loader_registry
        .mark_attached(id)
        .expect("mark attached");
    engine.record_resume_arm(view);
    engine.skip_stride_exports_for_test = true;
    assert!(engine.refresh_queue.is_empty());

    let mut session = ScriptedSession::with_records([], 0);
    let mut collect: Box<DiscoveryCollector<'_>> = Box::new(Engine::collect_discovery_records);
    let mut tick_now = crate::attach::monotonic_ns;
    let mut additions = true;
    let arms_before = engine.loader_arms();
    engine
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
        "the stride attempted it"
    );
    assert!(
        !engine.skip_stride_exports_for_test,
        "injection hook consumed"
    );
    assert!(!additions, "the skipped export closed additions");
    assert!(
        engine.refresh_queue.contains_key(&pid),
        "the skipped bound view is requested for the next open tick"
    );
    child.close();
}
