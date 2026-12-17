//! SPDX-License-Identifier: GPL-3.0-or-later
//! SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
//! Deferred-arm resume across frames: a queued intent keeps a quiet
//! multi-process frame awake, and a stride export skipped after
//! additions closed is requested on the tick's early returns.

use super::*;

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
    crate::discovery::engine::resume_arm::SKIP_STRIDE_EXPORTS_FOR_TEST.with(|flag| flag.set(true));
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
        !crate::discovery::engine::resume_arm::SKIP_STRIDE_EXPORTS_FOR_TEST
            .with(std::cell::Cell::get),
        "injection hook consumed"
    );
    assert!(!additions, "the skipped export closed additions");
    assert!(
        engine.refresh_queue.contains_key(&pid),
        "the skipped bound view is requested for the next open tick"
    );
    child.close();
}

/// Dropped-tick early return: the tick's candidate build fails with no
/// newcomer to isolate, `note_dropped_tick` closes additions and the
/// pass returns before the tail's closed-tick retry, so a stride
/// export skipped this tick is requested only by this site. View A
/// carries the refresh whose candidate fails; view B is the bound view
/// whose stride export was skipped. Without the request B is never
/// revisited (A's own request is the dropped pass's business).
#[test]
fn stride_export_skipped_is_requested_when_the_tick_drops() {
    use p11scope_manifest::elf::SymbolFact;

    let a = SettledChild::spawn();
    let b = SettledChild::spawn();
    let (mut engine, _dir) = engine_over_cgroup_naming(&[a.id(), b.id()]);
    let (view_a, view_b) = (ProcessViewId(0), ProcessViewId(1));
    engine
        .views
        .push(ProcessView::open(view_a, a.id()).unwrap());
    engine
        .views
        .push(ProcessView::open(view_b, b.id()).unwrap());
    engine.next_view_id = 2;
    retain_provider_module_for(view_b, &mut engine, "/opt/p.so");
    let prepared = engine
        .loader_registry
        .preflight(LoaderContextSpec {
            view: view_b,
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
    engine.record_resume_arm(view_b);
    crate::discovery::engine::resume_arm::SKIP_STRIDE_EXPORTS_FOR_TEST.with(|flag| flag.set(true));
    assert!(engine.request_refresh(a.id(), None));
    engine.fail_inventory_candidate_call_for_test =
        Some(engine.inventory_candidate_calls_for_test + 1);

    let mut session = ScriptedSession::with_records([], 0);
    let mut collect: Box<DiscoveryCollector<'_>> = Box::new(Engine::collect_discovery_records);
    let tick_start = crate::attach::monotonic_ns().expect("monotonic clock");
    let mut tick_now = || Some(tick_start);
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
        .expect("a dropped pass still returns Ok");
    assert_eq!(
        engine.loader_arms(),
        arms_before + 1,
        "the stride attempted B"
    );
    assert!(
        !crate::discovery::engine::resume_arm::SKIP_STRIDE_EXPORTS_FOR_TEST
            .with(std::cell::Cell::get),
        "injection hook consumed"
    );
    assert!(!additions, "the dropped tick closed additions");
    assert!(
        engine.counters.object_skips.iter().any(|skip| {
            skip.reason.contains("dropped") && skip.reason.contains("test-forced candidate")
        }),
        "the pass took the dropped-tick return: {:?}",
        engine.counters.object_skips
    );
    assert!(
        engine.refresh_queue.contains_key(&b.id()),
        "the skipped bound view is requested for the next open tick"
    );
}

/// Binds `view` to one attached loader context and records its resume
/// intent with the stride's export work forced skipped: the stride arms
/// it, the skipped export closes additions and books it incomplete.
fn bind_view_with_skipped_stride_export(
    engine: &mut Engine,
    view: ProcessViewId,
    loader: PinnedObjectId,
) {
    use p11scope_manifest::elf::SymbolFact;

    retain_provider_module_for(view, engine, "/opt/p.so");
    let prepared = engine
        .loader_registry
        .preflight(LoaderContextSpec {
            view,
            loader,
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
    crate::discovery::engine::resume_arm::SKIP_STRIDE_EXPORTS_FOR_TEST.with(|flag| flag.set(true));
}

/// One tick with a frozen clock; returns the additions flag after it.
fn tick_with_skipped_stride_export(engine: &mut Engine, session: &mut ScriptedSession) -> bool {
    let mut collect: Box<DiscoveryCollector<'_>> = Box::new(Engine::collect_discovery_records);
    let tick_start = crate::attach::monotonic_ns().expect("monotonic clock");
    let mut tick_now = || Some(tick_start);
    let mut additions = true;
    let arms_before = engine.loader_arms();
    engine
        .refresh_inventory(
            session,
            &mut additions,
            &mut Vec::new(),
            &mut PendingViewRetirements::new(),
            &mut *collect,
            &mut PauseClosure::new(true),
            &mut tick_now,
        )
        .expect("the early return is Ok");
    assert_eq!(engine.loader_arms(), arms_before + 1, "the stride armed");
    assert!(
        !crate::discovery::engine::resume_arm::SKIP_STRIDE_EXPORTS_FOR_TEST
            .with(std::cell::Cell::get),
        "injection hook consumed"
    );
    additions
}

/// Target-preflight refusal return: a newcomer's candidate is refused
/// at its first preflight and the pass returns before the tail. The
/// stride already served (and removed) the bound view's intent, so only
/// the single post-tick retry in `refresh_inventory` requests it.
#[test]
fn stride_export_skipped_is_requested_when_the_target_preflight_refuses() {
    let newcomer = spawn_execed_sleep();
    let bound = SettledChild::spawn();
    let (mut engine, _dir) = engine_over_cgroup_naming(&[newcomer.pid(), bound.id()]);
    engine.scheduler.set_tick_quantum_ns_for_test(u64::MAX);
    let view = ProcessViewId(0);
    engine
        .views
        .push(ProcessView::open(view, bound.id()).unwrap());
    engine.next_view_id = 1;
    // The loader object is pinned, so the candidate misses no loader
    // context and the refusal takes the first-preflight return.
    let (_seed, _seed_view, _scanned, pins) = loaded_seed_provider();
    let loader = pins.pinned().next().expect("the seed pins one file").id;
    engine.pinned = pins;
    bind_view_with_skipped_stride_export(&mut engine, view, loader);
    let mut session = ScriptedSession::refusing_preflight();
    let additions = tick_with_skipped_stride_export(&mut engine, &mut session);
    assert!(!additions, "the skipped export closed additions");
    assert!(
        engine.views.iter().all(|v| v.pid() != newcomer.pid()),
        "refused: not admitted"
    );
    assert!(
        engine.counters.object_skips.iter().any(|skip| skip.reason
            == "candidate preflight failed; canonical identity, plan, and links were unchanged"
            && skip.subject == "live inventory transaction"),
        "the pass took the refusal return: {:?}",
        engine.counters.object_skips
    );
    assert!(
        engine.resume_arms.queue.is_empty(),
        "the stride served the intent"
    );
    assert!(
        engine.refresh_queue.contains_key(&bound.id()),
        "the skipped bound view is requested for the next open tick"
    );
    newcomer.close();
}

/// Stale-newcomer return: the newcomer's generation ends inside the
/// first preflight, the pass re-requests it and returns before the
/// tail. The bound view is requested by the post-tick retry alone.
#[test]
fn stride_export_skipped_is_requested_when_a_newcomer_goes_stale() {
    let newcomer = spawn_execed_sleep();
    let bound = SettledChild::spawn();
    let (mut engine, _dir) = engine_over_cgroup_naming(&[newcomer.pid(), bound.id()]);
    engine.scheduler.set_tick_quantum_ns_for_test(u64::MAX);
    let view = ProcessViewId(0);
    engine
        .views
        .push(ProcessView::open(view, bound.id()).unwrap());
    engine.next_view_id = 1;
    bind_view_with_skipped_stride_export(&mut engine, view, PinnedObjectId(10));
    let mut session = ScriptedSession::default();
    session.lose_generations_at_preflight([Some(newcomer.pid())]);
    let additions = tick_with_skipped_stride_export(&mut engine, &mut session);
    assert!(!additions, "the skipped export closed additions");
    assert!(
        engine
            .counters
            .object_skips
            .iter()
            .any(|skip| skip.subject == "live inventory generation"),
        "the pass took the stale-newcomer return: {:?}",
        engine.counters.object_skips
    );
    assert!(
        engine.resume_arms.queue.is_empty(),
        "the stride served the intent"
    );
    assert!(
        engine.refresh_queue.contains_key(&bound.id()),
        "the skipped bound view is requested for the next open tick"
    );
}

/// Mechanical guard for the single post-tick retry: the helper has one
/// caller, `refresh_inventory`, gated on the tail flag; the inner tick
/// sets the flag once, right where the tail's closed-tick retry begins.
/// A per-site call creeping back, or the flag moving, fails here.
#[test]
fn stride_export_retry_has_one_caller_gated_on_the_tail() {
    fn walk(dir: &std::path::Path, needle: &str, calls: &mut Vec<String>) {
        for entry in std::fs::read_dir(dir).unwrap() {
            let path = entry.unwrap().path();
            if path.is_dir() {
                walk(&path, needle, calls);
            } else if path.extension().is_some_and(|ext| ext == "rs") {
                let text = std::fs::read_to_string(&path).unwrap();
                let n = text.matches(needle).count();
                calls.extend(std::iter::repeat_n(path.display().to_string(), n));
            }
        }
    }
    let root = std::path::Path::new(env!("CARGO_MANIFEST_DIR"));
    let mut calls = Vec::new();
    // Built at run time so this guard does not count itself.
    let needle = format!(".{}(", "request_stride_skipped_exports");
    walk(&root.join("src"), &needle, &mut calls);
    assert_eq!(
        calls,
        vec![
            root.join("src/discovery/engine/refresh.rs")
                .display()
                .to_string()
        ],
        "exactly one call site"
    );
    let outer = crate::test_support::split_sources::item_body(
        "src/discovery/engine.rs",
        "Engine::refresh_inventory",
    );
    let gated = format!(
        "if !tail_settled {{\n            self{needle}*additions_allowed, &export_incomplete);\n        }}"
    );
    assert!(outer.contains(&gated), "the call is gated on the tail flag");
    let inner = crate::test_support::split_sources::item_body(
        "src/discovery/engine.rs",
        "Engine::refresh_inventory_inner",
    );
    assert_eq!(inner.matches("*tail_settled = true;").count(), 1);
    assert!(inner.contains("*tail_settled = true;\n        if !*additions_allowed {\n"));
    assert!(!inner.contains("request_stride_skipped_exports"));
}
