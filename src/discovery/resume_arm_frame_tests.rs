//! SPDX-License-Identifier: GPL-3.0-or-later
//! SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
//! Deferred-arm resume across frames: a queued intent keeps a quiet
//! multi-process frame awake, a stride export skipped after additions
//! closed is requested on the tick's early returns, and one skipped
//! while they stay open is requested by the attach itself, on the
//! stride and at startup (`getter/skipped_exports.rs`).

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
    let view = ProcessViewId::for_test(0);
    engine
        .view_table
        .views
        .push(ProcessView::open(view, child.id()).unwrap());
    engine.view_table.ids.set_next(1);
    // A provider-owning view: multi-process scopes gate provider-free
    // views before the arm counts, so the attempt below is observable.
    retain_provider_module_for(view, &mut engine, "/opt/p.so");
    assert!(engine.discovery_shallow_idle(), "nothing owed: idle");
    let arms_before = engine.arm_outcomes().len();
    let mut session = ScriptedSession::default();
    assert!(
        !engine
            .drain_discovery_shallow_from(&mut session, false)
            .unwrap()
    );
    assert_eq!(
        engine.arm_outcomes().len(),
        arms_before,
        "twin: an idle frame arms nothing"
    );

    engine.getter.getter_pass_owed.insert(view);
    assert!(
        !engine.discovery_shallow_idle(),
        "an owed getter pass keeps the frame awake"
    );
    engine.getter.getter_pass_owed.clear();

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
        engine.arm_outcomes().len(),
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
    assert!(
        engine.resume_arm.resume_arms.queue.is_empty(),
        "intent consumed"
    );
    assert!(
        engine.getter.startup_arms_attempted.contains(&view),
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
    use scopekit_elf::SymbolFact;

    let child = ParkedSleep::spawn_unparked(std::process::Command::new("sleep").arg("600"));
    wait_sleep_child_settled(child.pid());
    let pid = child.pid();
    let mut engine = Engine::empty();
    engine.inputs.scope = Scope::Pid(pid);
    let view = ProcessViewId::for_test(0);
    engine
        .view_table
        .views
        .push(ProcessView::open(view, pid).expect("sleeper view opens"));
    engine.view_table.ids.set_next(1);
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
    let arms_before = engine.arm_outcomes().len();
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
        engine.arm_outcomes().len(),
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
    // The closed half of the rule: the exit requests it, the attach does
    // not (its open-additions request is gated off once additions close).
    assert_eq!(
        skipped_export_requests(),
        vec![(view, SkipOrigin::StrideExitClosed)]
    );
    child.close();
}

/// Drains this thread's typed skipped-export request records.
fn skipped_export_requests() -> Vec<(ProcessViewId, SkipOrigin)> {
    use crate::discovery::engine::attach_debt::SKIPPED_EXPORT_REQUESTS_FOR_TEST;
    SKIPPED_EXPORT_REQUESTS_FOR_TEST.with(|log| std::mem::take(&mut *log.borrow_mut()))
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
    use scopekit_elf::SymbolFact;

    let a = SettledChild::spawn();
    let b = SettledChild::spawn();
    let (mut engine, _dir) = engine_over_cgroup_naming(&[a.id(), b.id()]);
    let (view_a, view_b) = (ProcessViewId::for_test(0), ProcessViewId::for_test(1));
    engine
        .view_table
        .views
        .push(ProcessView::open(view_a, a.id()).unwrap());
    engine
        .view_table
        .views
        .push(ProcessView::open(view_b, b.id()).unwrap());
    engine.view_table.ids.set_next(2);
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
    engine.apply_knobs.fail_inventory_candidate_call_for_test =
        Some(engine.apply_knobs.inventory_candidate_calls_for_test + 1);

    let mut session = ScriptedSession::with_records([], 0);
    let mut collect: Box<DiscoveryCollector<'_>> = Box::new(Engine::collect_discovery_records);
    let tick_start = crate::attach::monotonic_ns().expect("monotonic clock");
    let mut tick_now = || Some(tick_start);
    let mut additions = true;
    let arms_before = engine.arm_outcomes().len();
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
        engine.arm_outcomes().len(),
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
        engine.publish.counters.object_skips.iter().any(|skip| {
            skip.reason.contains("dropped") && skip.reason.contains("test-forced candidate")
        }),
        "the pass took the dropped-tick return: {:?}",
        engine.publish.counters.object_skips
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
    use scopekit_elf::SymbolFact;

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
    let arms_before = engine.arm_outcomes().len();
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
    assert_eq!(
        engine.arm_outcomes().len(),
        arms_before + 1,
        "the stride armed"
    );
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
    let view = ProcessViewId::for_test(0);
    engine
        .view_table
        .views
        .push(ProcessView::open(view, bound.id()).unwrap());
    engine.view_table.ids.set_next(1);
    // The loader object is pinned, so the candidate misses no loader
    // context and the refusal takes the first-preflight return.
    let (_seed, _seed_view, _scanned, pins) = loaded_seed_provider();
    let loader = pins.pinned().next().expect("the seed pins one file").id;
    engine.publish.pinned = pins;
    bind_view_with_skipped_stride_export(&mut engine, view, loader);
    let mut session = ScriptedSession::refusing_preflight();
    let additions = tick_with_skipped_stride_export(&mut engine, &mut session);
    assert!(!additions, "the skipped export closed additions");
    assert!(
        engine
            .view_table
            .views
            .iter()
            .all(|v| v.pid() != newcomer.pid()),
        "refused: not admitted"
    );
    assert!(
        engine
            .publish
            .counters
            .object_skips
            .iter()
            .any(|skip| skip.reason
                == "candidate preflight failed; canonical identity, plan, and links were unchanged"
                && skip.subject == "live inventory transaction"),
        "the pass took the refusal return: {:?}",
        engine.publish.counters.object_skips
    );
    assert!(
        engine.resume_arm.resume_arms.queue.is_empty(),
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
    let view = ProcessViewId::for_test(0);
    engine
        .view_table
        .views
        .push(ProcessView::open(view, bound.id()).unwrap());
    engine.view_table.ids.set_next(1);
    bind_view_with_skipped_stride_export(&mut engine, view, PinnedObjectId(10));
    let mut session = ScriptedSession::default();
    session.lose_generations_at_preflight([Some(newcomer.pid())]);
    let additions = tick_with_skipped_stride_export(&mut engine, &mut session);
    assert!(!additions, "the skipped export closed additions");
    // Only the stale-newcomer return asks for the lost newcomer again.
    assert!(
        engine.refresh_queue.contains_key(&newcomer.pid()),
        "the pass took the stale-newcomer return: {:?}",
        engine.publish.counters.object_skips
    );
    // It ended without a provider, so no call of it can be missing.
    assert!(
        !engine
            .publish
            .counters
            .object_skips
            .iter()
            .any(|skip| skip.subject == "live inventory generation"),
        "an unmissed end is no gap: {:?}",
        engine.publish.counters.object_skips
    );
    assert!(
        engine.resume_arm.resume_arms.queue.is_empty(),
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
    // Built at run time so this guard does not count itself.
    let needle = format!(".{}(", "request_stride_skipped_exports");
    let home = "src/discovery/engine/refresh.rs";
    let mut calls = Vec::new();
    for (path, text) in crate::test_support::split_sources::source_files("src") {
        let owner = crate::test_support::split_sources::named_owner(&path, &[home]);
        calls.extend(std::iter::repeat_n(owner, text.matches(&needle).count()));
    }
    assert_eq!(calls, vec![home], "exactly one call site");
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
        "Engine::arm_tick_views",
    );
    assert_eq!(inner.matches("*tail_settled = true;").count(), 1);
    assert!(inner.contains("*tail_settled = true;\n        if !*additions_allowed {\n"));
    assert!(!inner.contains("request_stride_skipped_exports"));
}

/// A stride export skipped while additions stay open — a manifest
/// getter's maps read refused — is requested by the stride itself: the
/// post-tick retry and the tail act only on closed or frame-deferred
/// ticks, and a stride-served view holds no request to keep. Without it
/// the getter hooks stay unattached for the whole capture. Exactly one
/// request; the retry it drives finds the getter site and settles.
#[test]
fn stride_getter_maps_refusal_with_additions_open_is_requested_and_retried() {
    use crate::discovery::engine::resume_arm::REFUSE_GETTER_MAPS_READ_FOR_TEST;
    use scopekit_elf::SymbolFact;
    use std::os::fd::AsRawFd as _;

    let fixture = ScanManifestFixture::new();
    let (view, modules, pins, mut input) = same_object_scan_and_manifest(&fixture, 0x40);
    input.manifest = with_getters(input.manifest, &[("C_GetFunctionList", 0, 0x80)]);
    let (id, pid) = (view.id(), view.pid());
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
    engine.record_resume_arm(id);
    REFUSE_GETTER_MAPS_READ_FOR_TEST.with(|flag| flag.set(true));
    assert!(engine.refresh_queue.is_empty());

    let mut session = ScriptedSession::default();
    let mut additions = true;
    let mut incomplete = BTreeSet::new();
    let arms_before = engine.arm_outcomes().len();
    engine
        .serve_resume_arm_stride(
            &mut session,
            &mut additions,
            &mut PendingViewRetirements::new(),
            &mut PauseClosure::new(true),
            &mut incomplete,
        )
        .expect("the stride serves the intent");
    assert_eq!(
        engine.arm_outcomes().len(),
        arms_before + 1,
        "the stride armed"
    );
    assert!(!REFUSE_GETTER_MAPS_READ_FOR_TEST.with(std::cell::Cell::get));
    assert!(
        engine
            .publish
            .counters
            .object_skips
            .iter()
            .any(|skip| skip.subject == "live manifest getter hook"
                && skip.reason == "maps read refused (test-forced)"),
        "the getter maps read was refused: {:?}",
        engine.publish.counters.object_skips
    );
    assert!(additions, "a refused maps read leaves additions open");
    assert!(incomplete.contains(&id), "booked incomplete");
    assert!(!engine.getter.getter_sites_settled.contains(&id));
    assert!(
        engine.resume_arm.resume_arms.queue.is_empty(),
        "intent served"
    );
    assert!(
        engine.refresh_queue.contains_key(&pid),
        "the stride requests the skipped view"
    );
    assert_eq!(engine.refresh_queue.len(), 1);
    assert_eq!(
        skipped_export_requests(),
        vec![(id, SkipOrigin::AttachOpen)],
        "the open half of the rule requested it, at the attach"
    );
    // No double request: the post-tick retry and the tail act only on
    // closed additions (still open here), and a repeat request of the
    // same view is idempotent.
    engine.request_skipped_export_views(SkipOrigin::TailClosed, &incomplete);
    assert_eq!(engine.refresh_queue.len(), 1, "still one request");

    // The retry the request drives: the refresh re-runs the view's
    // export attach, whose getter pass now reads the maps, hooks the
    // mapped getter site and settles. This half calls the attach
    // directly. In a live tick the refresh the request drives can be
    // serviced in the same tick as the stride and re-arm the view (the
    // exec-refresh re-arm): correct and bounded (one request per view,
    // idempotent per pid), only extra work, so this pins the outcome,
    // not the arm count.
    // SAFETY: a private read-execute mapping of the held fixture file,
    // unmapped below before the fixture drops.
    let mapping = unsafe {
        libc::mmap(
            std::ptr::null_mut(),
            fixture.length,
            libc::PROT_READ | libc::PROT_EXEC,
            libc::MAP_PRIVATE,
            fixture.file.as_raw_fd(),
            0,
        )
    };
    assert_ne!(mapping, libc::MAP_FAILED);
    assert!(
        session.dynamic_attach_calls.is_empty(),
        "nothing hooked yet"
    );
    let outcome = engine.attach_refreshed_exports(id, &mut session, &mut additions);
    // SAFETY: the successful mapping above, released once.
    assert_eq!(unsafe { libc::munmap(mapping, fixture.length) }, 0);
    assert_eq!(outcome, (false, true, false, false), "the retry completes");
    let hooked: Vec<_> = session
        .dynamic_attach_calls
        .iter()
        .map(|call| (call.object, call.file_offset))
        .collect();
    assert_eq!(hooked, vec![(loader, 0x80)], "the getter site is hooked");
    assert!(
        engine.getter.getter_sites_settled.contains(&id),
        "and settles"
    );
}

/// Startup twin of the stride retry: a manifest getter maps read refused
/// during `attach_initial_exports` with additions still open used to be
/// booked into a local set that only a closed attach requested, so the
/// getter hooks stayed unattached for the whole capture. The attach now
/// requests it (`AttachOpen`); with additions closed from the start the
/// same view is requested once, by the closed startup batch, and never
/// by the attach, so the gate holds in both directions.
#[test]
fn startup_getter_maps_refusal_is_requested_open_and_closed() {
    use crate::discovery::engine::resume_arm::REFUSE_GETTER_MAPS_READ_FOR_TEST;
    use scopekit_elf::SymbolFact;

    for additions_open in [true, false] {
        let fixture = ScanManifestFixture::new();
        let (view, modules, pins, mut input) = same_object_scan_and_manifest(&fixture, 0x40);
        input.manifest = with_getters(input.manifest, &[("C_GetFunctionList", 0, 0x80)]);
        let (id, pid) = (view.id(), view.pid());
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
        // The arm phase presented it: no deferred-arm stamp.
        engine.getter.startup_arms_attempted.insert(id);
        REFUSE_GETTER_MAPS_READ_FOR_TEST.with(|flag| flag.set(true));
        let _ = skipped_export_requests();
        assert!(engine.refresh_queue.is_empty());

        let mut session = ScriptedSession::default();
        let mut additions = additions_open;
        engine.attach_initial_exports(
            &mut session,
            &mut additions,
            &mut PendingViewRetirements::new(),
            &mut PauseClosure::new(true),
        );
        assert!(!REFUSE_GETTER_MAPS_READ_FOR_TEST.with(std::cell::Cell::get));
        assert_eq!(
            additions, additions_open,
            "the attach leaves additions as they were"
        );
        assert!(
            !engine.getter.getter_sites_settled.contains(&id),
            "the getter sites stay unsettled (additions_open={additions_open})"
        );
        let origin = if additions_open {
            SkipOrigin::AttachOpen
        } else {
            SkipOrigin::StartupClosed
        };
        assert_eq!(
            skipped_export_requests(),
            vec![(id, origin)],
            "additions_open={additions_open}"
        );
        assert!(
            engine.refresh_queue.contains_key(&pid),
            "the skipped view is requested (additions_open={additions_open})"
        );
        assert_eq!(engine.refresh_queue.len(), 1);
    }
}

/// One sleep under a cgroup scope, inventoried once, with a getter
/// manifest accepted on its executable and the getter maps read forced
/// refused: returns its view and pid with the queue and records empty.
fn refused_getter_scope(
    sleeps: &[SystemScopeChildGuard],
) -> (Engine, tempfile::TempDir, ProcessViewId, u32) {
    let pids: Vec<u32> = sleeps.iter().map(|sleep| sleep.pid()).collect();
    let (mut engine, scope) = engine_over_cgroup_naming(&pids);
    engine.scheduler.set_tick_quantum_ns_for_test(u64::MAX);
    refresh_inventory_once(&mut engine);
    let (view, pid) = (
        engine.view_table.views[0].id(),
        engine.view_table.views[0].pid(),
    );
    engine.refresh_queue.clear_for_test();
    // A getter manifest on the sleep's own executable mapping, pinned
    // and with its source ordinal, so the tick's candidate merges it.
    let (path, offset) = executable_file_mapping(pid);
    let (manifest, pins) = manifest_and_pins_for(&path);
    let mut manifest = with_getters(manifest, &[("C_GetFunctionList", 0, offset + 0x10)]);
    manifest.surfaces.clear();
    let _ = engine.publish.pinned.absorb(pins);
    engine.inputs.manifests = vec![manifest];
    engine.inputs.manifest_ordinals = vec![0];
    assert!(engine.getter.getter_pass_owed.is_empty());
    assert!(!engine.getter.getter_sites_settled.contains(&view));
    let _ = skipped_export_requests();
    crate::discovery::engine::resume_arm::REFUSE_GETTER_MAPS_READ_FOR_TEST
        .with(|flag| flag.set(true));
    (engine, scope, view, pid)
}

/// A process without a provider is not to be armed, but a manifest names
/// getters in its file. The report names them when the capture ends before
/// they were looked up, and not once that is done.
#[test]
fn manifest_getters_still_put_off_at_the_end_of_a_capture_are_named() {
    let sleeps = e06_spawn_sleeps(1);
    let (mut engine, _scope, view, _) = refused_getter_scope(&sleeps);
    assert!(engine.loader_arming_gated(view));
    for settled in [true, false] {
        if settled {
            engine.getter.getter_sites_settled.insert(view);
        } else {
            engine.getter.getter_sites_settled.remove(&view);
        }
        engine.record_resume_arm(view);
        engine.settle_frame_deferrals_at_capture_end();
        assert_eq!(owed_arm_rows(&engine), usize::from(!settled));
    }
}

/// Tick export loop twin of the stride retry: a refreshed view whose
/// getter maps read is refused with additions open is requested by the
/// attach itself (`AttachOpen`), so the request outlives the tick's
/// completion of the serviced one. The tail requests nothing on an
/// open, undeferred tick, so without the attach's request the view
/// would never be revisited.
#[test]
fn tick_export_getter_maps_refusal_with_additions_open_stays_requested() {
    let sleeps = e06_spawn_sleeps(1);
    let (mut engine, _scope, view, pid) = refused_getter_scope(&sleeps);
    assert!(engine.request_refresh(pid, None));
    refresh_inventory_once(&mut engine);
    assert!(
        !crate::discovery::engine::resume_arm::REFUSE_GETTER_MAPS_READ_FOR_TEST
            .with(std::cell::Cell::get),
        "the tick's export attach read the maps"
    );
    assert_eq!(
        engine.view_table.views[0].id(),
        view,
        "the refresh kept the view"
    );
    assert!(!engine.getter.getter_sites_settled.contains(&view));
    assert_eq!(
        skipped_export_requests(),
        vec![(view, SkipOrigin::AttachOpen)]
    );
    assert!(
        engine.refresh_queue.contains_key(&pid),
        "still queued after the tick completed its serviced request"
    );
}

/// Owed getter pass twin: the head-of-tick pass books a refused maps
/// read through the same helper, so the attach requests the view with
/// additions open, ahead of the pass's own request of its incomplete
/// set. The record pins both, in that order.
#[test]
fn owed_getter_pass_maps_refusal_with_additions_open_is_requested() {
    let sleeps = e06_spawn_sleeps(1);
    let (mut engine, _scope, view, pid) = refused_getter_scope(&sleeps);
    engine.getter.getter_pass_owed.insert(view);
    refresh_inventory_once(&mut engine);
    assert!(
        engine.getter.getter_pass_owed.is_empty(),
        "the debt was paid"
    );
    assert!(
        !crate::discovery::engine::resume_arm::REFUSE_GETTER_MAPS_READ_FOR_TEST
            .with(std::cell::Cell::get),
        "the owed pass read the maps"
    );
    // The same tick then services the request; its export loop books
    // its own outcome after these two, so only the pass's pair is pinned.
    let records = skipped_export_requests();
    assert_eq!(
        records[..2],
        [
            (view, SkipOrigin::AttachOpen),
            (view, SkipOrigin::OwedGetterPass)
        ],
        "{records:?}"
    );
    assert!(engine.refresh_queue.contains_key(&pid));
}

/// Mechanical guard for the skipped-export site table
/// (`attach_debt.rs`): every export attach outcome is booked
/// through `book_export_attach`, the one helper holding the open half of
/// the rule, and the attach entry points keep exactly the call sites the
/// table names. A new attach site, or one booking around the helper,
/// fails here until the table and its test cover it.
#[test]
fn export_attach_outcomes_book_through_one_helper() {
    use crate::test_support::split_sources;
    // Production sources only: test files quote these names.
    let sources: Vec<(String, String)> = split_sources::source_files("src")
        .into_iter()
        .filter(|(file, _)| split_sources::shipped_files().contains(file))
        .collect();
    // The files the tables below name.
    let named = [
        "src/discovery/engine/getter.rs",
        "src/discovery/engine/attach_debt.rs",
        "src/discovery/engine/loader/loader_arm.rs",
        "src/discovery/engine/records.rs",
        "src/discovery/engine/refresh.rs",
        "src/discovery/engine/resume_arm.rs",
        "src/discovery/engine/frame.rs",
        "src/discovery/engine/view_table.rs",
    ];
    let table = |name: &str| {
        // Built at run time so this guard does not count itself.
        let needle = format!("self.{name}(");
        let mut out = std::collections::BTreeMap::new();
        for (file, text) in &sources {
            let n = text.matches(&needle).count();
            if n > 0 {
                *out.entry(split_sources::named_owner(file, &named))
                    .or_insert(0) += n;
            }
        }
        out.into_iter().collect::<Vec<(String, usize)>>()
    };
    let owned = |rows: &[(&str, usize)]| -> Vec<(String, usize)> {
        rows.iter()
            .map(|(path, n)| (path.to_string(), *n))
            .collect()
    };
    assert_eq!(
        table("note_export_attach_outcome"),
        owned(&[("src/discovery/engine/attach_debt.rs", 1)]),
        "outcomes are booked only inside the helper"
    );
    assert_eq!(
        table("book_export_attach"),
        owned(&[
            ("src/discovery/engine/getter.rs", 2),
            ("src/discovery/engine/refresh.rs", 1),
            ("src/discovery/engine/resume_arm.rs", 1),
        ]),
        "startup, owed getter pass, tick loop, stride"
    );
    assert_eq!(
        table("attach_refreshed_exports"),
        owned(&[
            ("src/discovery/engine/getter.rs", 1),
            ("src/discovery/engine/refresh.rs", 1),
            ("src/discovery/engine/resume_arm.rs", 1),
        ]),
        "startup, tick loop, stride"
    );
    assert_eq!(
        table("attach_manifest_getters"),
        owned(&[("src/discovery/engine/getter.rs", 2)]),
        "the refreshed-export wrapper and the owed getter pass"
    );
    // The two halves under `attach_refreshed_exports` and
    // `attach_manifest_getters`: no attach books around the helper
    // through them.
    assert_eq!(
        table("attach_refreshed_module_exports"),
        owned(&[("src/discovery/engine/getter.rs", 1)]),
    );
    assert_eq!(
        table("attach_manifest_getters_unsettled"),
        owned(&[("src/discovery/engine/getter.rs", 1)]),
    );
    // The inner attach: the two wrappers above, plus the loader-record
    // scan, whose skip arises only with additions closed: it owes the
    // batch tail its request (`engine/attach_debt.rs`).
    assert_eq!(
        table("attach_export_work"),
        owned(&[
            ("src/discovery/engine/getter.rs", 2),
            ("src/discovery/engine/loader/loader_arm.rs", 1),
        ]),
    );
    // Who owes and who pays skipped hook work is the attach-debt owner's
    // private state (`engine/attach_debt.rs`). What is left to pin is when
    // it is requested again and when it is named.
    assert_eq!(
        table("request_batch_tail_skips"),
        owned(&[("src/discovery/engine/records.rs", 1)]),
        "publish_batch_tail"
    );
    assert_eq!(
        table("name_unpaid_skip_debt_at_capture_end"),
        owned(&[
            ("src/discovery/engine/frame.rs", 1),
            ("src/discovery/engine/leader_exit.rs", 1),
        ]),
        "settle_frame_deferrals_at_capture_end and settle_terminal_drain"
    );
}
