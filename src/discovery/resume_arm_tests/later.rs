//! SPDX-License-Identifier: GPL-3.0-or-later
//! SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
//! Further resume cases.

use super::*;

/// A live loader context for `view`, without an arm.
fn attach_test_context(engine: &mut Engine, view: ProcessViewId) {
    use scopekit_elf::SymbolFact;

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
}

fn owed_arm_rows(engine: &Engine) -> usize {
    engine
        .publish
        .counters
        .object_skips
        .iter()
        .filter(|skip| skip.reason.contains("put off for a process"))
        .count()
}

/// A process without a provider in a shared scope is never armed. A frame
/// that ends before its turn leaves nothing owed, and the report no row.
#[test]
fn a_process_that_is_not_to_be_armed_is_owed_nothing_at_the_end() {
    let child = SettledChild::spawn();
    let (mut engine, _dir) = engine_over_cgroup_naming(&[child.id()]);
    let view = ProcessViewId(0);
    engine
        .view_table
        .views
        .push(ProcessView::open(view, child.id()).unwrap());
    engine.view_table.ids.set_next(1);
    assert!(engine.loader_arming_gated(view));
    assert!(engine.request_refresh(child.id(), crate::attach::monotonic_ns()));
    engine.frame.frame_work_budget_ns = 0;
    let deferrals = engine.frame.frame_deferrals;
    engine
        .with_live_frame(|live| {
            refresh_inventory_once(live);
            Ok(())
        })
        .unwrap();
    assert!(
        engine.frame.frame_deferrals > deferrals,
        "its turn was put off"
    );
    assert!(engine.view_table.views.iter().any(|held| held.id() == view));
    assert!(
        !engine.refresh_queue.contains_key(&child.id()),
        "the finished scan is not asked for again"
    );
    engine.settle_frame_deferrals_at_capture_end();
    assert_eq!(owed_arm_rows(&engine), 0);
}

/// A member of a run tree is armed without a provider. Queued for the hooks
/// after its arm it waits for none, so the report has no row. With a provider
/// whose exports are to be hooked it has one.
#[test]
fn an_armed_run_member_is_owed_hooks_only_with_a_provider() {
    for provider in [false, true] {
        let (_dir, mut engine) = owned_run_incomplete_scan_engine(true);
        let (_child, view) = retained_sleeper_view(&mut engine, 47);
        attach_test_context(&mut engine, view);
        if provider {
            retain_provider_module_for(view, &mut engine, "/opt/p.so");
            assert!(!engine.publish.modules[0].scanned.exports.is_empty());
        }
        engine.record_resume_arm(view);
        engine.settle_frame_deferrals_at_capture_end();
        assert_eq!(owed_arm_rows(&engine), usize::from(provider));
    }
}

/// Devin 2 + spark F1, armed leg: the arm ran and a live context is
/// bound when the frame dies — the intent is re-recorded (no refresh),
/// and the view rides the tick's incomplete set to the tested tail.
/// The preflighted context makes the bound postcheck deterministic
/// without caps: the arm itself no-ops on the bound view.
#[test]
fn post_arm_frame_exhaustion_with_live_context_rerecords_without_refresh() {
    let (_dir, mut engine) = owned_run_incomplete_scan_engine(true);
    let (_child, view) = retained_sleeper_view(&mut engine, 47);
    let pid = _child.pid();
    attach_test_context(&mut engine, view);
    assert!(engine.loader_view_has_live_context(view));
    engine.record_resume_arm(view);
    engine.resume_arm.lose_frame_after_arm_for_test = true;
    let arms = engine.arm_outcomes().len();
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
    assert_eq!(engine.arm_outcomes().len(), arms + 1, "the attempt ran");
    assert!(!strided, "a bound no-op reports no change");
    assert_eq!(
        engine.resume_arm.resume_arms.queue.len(),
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
        !engine.resume_arm.lose_frame_after_arm_for_test,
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
    engine.loader.fail_next_loader_locate_for_test = true;
    engine.resume_arm.lose_frame_after_arm_for_test = true;
    let arms = engine.arm_outcomes().len();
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
    assert_eq!(engine.arm_outcomes().len(), arms + 1, "the attempt ran");
    assert!(
        engine.resume_arm.resume_arms.queue.is_empty(),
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
    engine.pressure.pressure_service_active = true;
    // No shield covers this view: only the transaction gate may stop
    // the stride (a block-all shield would mask a removed gate).
    engine.pressure.pressure_protection = PressureProtection {
        pids: BTreeSet::new(),
        block_all: false,
    };
    let arms = engine.arm_outcomes().len();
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
    assert_eq!(
        engine.arm_outcomes().len(),
        arms,
        "no arms inside a transaction"
    );
    assert_eq!(
        engine.resume_arm.resume_arms.queue.len(),
        1,
        "intent waits for the normal pass"
    );
    assert_eq!(engine.resume_arm.resume_arms.cursor, None, "cursor unmoved");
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
    engine.pressure.pressure_service_active = false;
    engine.pressure.pressure_rotation_pending = true;
    engine.pressure.pressure_protection = PressureProtection {
        pids: BTreeSet::from([shielded_child.pid()]),
        block_all: false,
    };
    let arms = engine.arm_outcomes().len();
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
    assert_eq!(engine.arm_outcomes().len(), arms + 1, "only the twin arms");
    assert_eq!(
        engine.resume_arm.resume_arms.queue.len(),
        1,
        "shielded intent kept"
    );
    assert!(
        engine.resume_arm.resume_arms.queue.contains_key(&shielded),
        "the kept intent is the shielded one"
    );
}

/// The forced tick of a starved frame shields every process that a waiting
/// record names. While records keep waiting that is every such tick, so a
/// view without a loader context is armed all the same; one with a context,
/// also one that is being retired, waits, as in an episode.
#[test]
fn a_starved_tick_arms_a_view_whose_records_wait() {
    let (_dir, mut engine) = owned_run_incomplete_scan_engine(true);
    let (child, view) = retained_sleeper_view(&mut engine, 54);
    engine.pressure.pressure_protection = PressureProtection {
        pids: BTreeSet::from([child.pid()]),
        block_all: false,
    };
    for (with_context, retired) in [(false, false), (true, false), (true, true)] {
        if retired {
            let id = engine.loader_registry.ids_for_view(view)[0];
            engine.loader_registry.tombstone(id).expect("retire it");
        } else if with_context {
            let prepared = engine
                .loader_registry
                .preflight(LoaderContextSpec {
                    view,
                    loader: PinnedObjectId(9),
                    mapping: None,
                    hook: scopekit_elf::SymbolFact {
                        virtual_address: 0x2100,
                        file_offset: 0x2100,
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
        }
        engine.record_resume_arm(view);
        let before = engine.arm_outcomes().len();
        let deadline = engine.frame.begin_starvation_tick();
        engine
            .serve_resume_arm_stride(
                &mut ScriptedSession::default(),
                &mut true,
                &mut PendingViewRetirements::new(),
                &mut PauseClosure::new(true),
                &mut BTreeSet::new(),
            )
            .unwrap();
        engine.frame.end_starvation_tick(deadline);
        let served = engine.arm_outcomes().len() - before;
        assert_eq!(
            served > 0,
            !with_context,
            "with a context: {with_context}, retired: {retired}"
        );
        assert_eq!(engine.resume_arm.is_queued(view), with_context);
    }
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
        engine
            .view_table
            .views
            .iter()
            .any(|view| view.id() == owner),
        "owner survives eviction"
    );
    assert!(
        !engine
            .view_table
            .views
            .iter()
            .any(|view| view.id() == sibling),
        "twin evicts"
    );
    assert!(
        engine.resume_arm.resume_arms.queue.contains_key(&owner),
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
        .publish
        .modules
        .iter_mut()
        .find(|module| module.scanned.view == view)
        .unwrap();
    module.scanned.key.inode = module.scanned.key.inode.wrapping_add(1);
    let arms = engine.arm_outcomes().len();
    serve_up_to(&mut engine, GRAPH_STRIDE);
    assert_eq!(
        engine.arm_outcomes().len(),
        arms,
        "no arm on a changed image"
    );
    assert!(
        engine.resume_arm.resume_arms.queue.contains_key(&view),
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
    let arms = engine.arm_outcomes().len();
    assert!(!serve_up_to(&mut engine, 0), "zero bound changes nothing");
    assert_eq!(engine.arm_outcomes().len(), arms, "no arms on a zero bound");
    assert_eq!(engine.resume_arm.resume_arms.queue.len(), 1, "intent kept");
    assert_eq!(engine.resume_arm.resume_arms.cursor, None, "cursor unmoved");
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
        .view_table
        .views
        .iter()
        .position(|candidate| candidate.id() == view)
        .unwrap();
    engine.view_table.views[position].restage_start_time_for_test(live.wrapping_add(1));
    assert!(
        !engine.view_table.views[position].still_the_same(),
        "staged reuse reads Changed on a live pid"
    );
    let arms = engine.arm_outcomes().len();
    serve_up_to(&mut engine, GRAPH_STRIDE);
    assert_eq!(engine.arm_outcomes().len(), arms, "no arm on a reused pid");
    assert!(
        engine.resume_arm.resume_arms.queue.is_empty(),
        "intent dropped"
    );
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
    engine.resume_arm.fail_stride_arm_for_test = true;
    let arms = engine.arm_outcomes().len();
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
    assert_eq!(engine.arm_outcomes().len(), arms + 1, "the attempt ran");
    assert!(
        engine.refresh_queue.contains_key(&pid),
        "popped intent re-driven as a refresh"
    );
    assert!(
        engine.resume_arm.resume_arms.queue.is_empty(),
        "the refresh owns the retry now, not a duplicate intent"
    );
    assert!(
        !engine.resume_arm.fail_stride_arm_for_test,
        "injection hook consumed"
    );
}
