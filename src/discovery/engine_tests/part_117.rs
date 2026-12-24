
/// The no-newcomer baseline takes the same full rebuild the trials take:
/// when every full rebuild fails for a reason unrelated to newcomers,
/// nobody is held back and the pass drops with its gap, instead of the
/// unchanged-tick fast path vouching for a rebuild the trials cannot make.
#[test]
fn isolation_baseline_uses_the_full_rebuild() {
    let kept = sleeping_child();
    let provider_dir = tempfile::tempdir().unwrap();
    // Only a newcomer with a provider needs a full rebuild of its own; the
    // plan without it is unchanged, so the fast path would vouch for it.
    let library = build_full_provider(provider_dir.path(), "newcomer", Some(|_| false));
    let mut healthy = LazyLoader::spawn(provider_dir.path(), &library);
    healthy.send(b'L');
    healthy.wait_for(b"P11SCOPE_LAZY loaded\n");
    let (kept_pid, healthy_pid) = (kept.pid(), healthy.pid());
    let (mut engine, dir, mut session) = settled_engine_over(kept_pid);
    write_procs(&dir, &[kept_pid, healthy_pid]);
    engine.apply_knobs.fail_full_candidate_rebuild_for_test = true;
    let mut dropped = false;
    for _round in 0..12 {
        apply_ordinary_batch(&mut engine, &mut session, vec![]).unwrap();
        assert_eq!(
            engine.held_back_count_for_test(),
            0,
            "a newcomer is never held for a failure that is not its own: {:?}",
            engine.publish.plan.skipped
        );
        if !published_inventory_pass_gaps(&engine).is_empty() {
            dropped = true;
            break;
        }
    }
    assert!(dropped, "the pass drops with its gap");
    assert!(
        admission_gaps(&engine).is_empty(),
        "{:?}",
        engine.publish.plan.skipped
    );
    engine.apply_knobs.fail_full_candidate_rebuild_for_test = false;
}

/// Isolation trials are charged to the pass time budget: once it is
/// spent, the untried newcomers are deferred under the pending-newcomer
/// gap (never held), and later passes resolve them.
#[test]
fn isolation_trials_stop_when_the_pass_budget_is_spent() {
    let kept = sleeping_child();
    let first = sleeping_child();
    let second = sleeping_child();
    let poison = sleeping_child();
    let (kept_pid, poison_pid) = (kept.pid(), poison.pid());
    let healthy = [first.pid(), second.pid()];
    let (mut engine, dir, mut session) = settled_engine_over(kept_pid);
    engine.apply_knobs.fail_candidate_with_pid_for_test = Some(poison_pid);
    engine.newcomer.isolation_trial_budget_for_test = Some(1);
    write_procs(&dir, &[kept_pid, healthy[0], healthy[1], poison_pid]);
    apply_ordinary_batch(&mut engine, &mut session, vec![]).unwrap();
    let after_one = view_pids(&engine);
    let resolved = healthy.iter().filter(|pid| after_one.contains(pid)).count()
        + usize::from(engine.held_back_strikes_for_test(poison_pid).is_some());
    assert_eq!(
        resolved, 1,
        "one trial resolves one newcomer; the rest wait: {after_one:?} {:?}",
        engine.publish.plan.skipped
    );
    assert!(
        engine
            .publish.plan
            .skipped
            .iter()
            .any(|skip| skip.subject == "live discovery tick" && skip.reason.contains("pending")),
        "untried newcomers are deferred under the pending-newcomer gap: {:?}",
        engine.publish.plan.skipped
    );
    for _round in 0..12 {
        apply_ordinary_batch(&mut engine, &mut session, vec![]).unwrap();
        let pids = view_pids(&engine);
        if healthy.iter().all(|pid| pids.contains(pid))
            && engine.held_back_strikes_for_test(poison_pid).is_some()
        {
            break;
        }
    }
    let pids = view_pids(&engine);
    assert!(healthy.iter().all(|pid| pids.contains(pid)), "{pids:?}");
    assert!(!pids.contains(&poison_pid), "{pids:?}");
    assert!(engine.held_back_strikes_for_test(poison_pid).is_some());
}

/// A hold belongs to one process generation: a hold whose recorded start
/// time no longer matches the pid (PID reuse) is dropped on a complete
/// enumeration.
#[test]
fn held_back_pid_reuse_does_not_inherit_the_hold() {
    let kept = sleeping_child();
    let poison = sleeping_child();
    let (kept_pid, poison_pid) = (kept.pid(), poison.pid());
    let (mut engine, dir, mut session) = settled_engine_over(kept_pid);
    engine.apply_knobs.fail_candidate_with_pid_for_test = Some(poison_pid);
    write_procs(&dir, &[kept_pid, poison_pid]);
    apply_ordinary_batch(&mut engine, &mut session, vec![]).unwrap();
    assert_eq!(engine.held_back_strikes_for_test(poison_pid), Some(1));
    engine.apply_knobs.fail_candidate_with_pid_for_test = None;
    engine.age_held_back_start_for_test(poison_pid);
    apply_ordinary_batch(&mut engine, &mut session, vec![]).unwrap();
    assert!(
        view_pids(&engine).contains(&poison_pid),
        "a different generation on the pid is admitted at once: {:?}",
        engine.publish.plan.skipped
    );
    assert_eq!(engine.held_back_count_for_test(), 0);
}

/// Above the view cap the process walk still reads every scope member,
/// so a hold whose pid now belongs to another generation is dropped
/// there too, not only under the cap.
#[test]
fn held_back_pid_reuse_is_detected_above_the_view_cap() {
    let kept = sleeping_child();
    let poison = sleeping_child();
    let (kept_pid, poison_pid) = (kept.pid(), poison.pid());
    let (mut engine, dir, mut session) = settled_engine_over(kept_pid);
    engine.apply_knobs.fail_candidate_with_pid_for_test = Some(poison_pid);
    write_procs(&dir, &[kept_pid, poison_pid]);
    apply_ordinary_batch(&mut engine, &mut session, vec![]).unwrap();
    assert_eq!(engine.held_back_strikes_for_test(poison_pid), Some(1));
    engine.apply_knobs.fail_candidate_with_pid_for_test = None;
    engine.turnover.max_scan_pids = 1; // Two members in scope, one view slot: over the cap.
    engine.age_held_back_start_for_test(poison_pid);
    apply_ordinary_batch(&mut engine, &mut session, vec![]).unwrap();
    assert_eq!(
        engine.held_back_count_for_test(),
        0,
        "a reused pid drops its hold above the cap as well: {:?}",
        engine.publish.plan.skipped
    );
}

/// Measurement (reported, not asserted): one full candidate rebuild over
/// a 256-view system-like scope with real provider mappings, the unit an
/// isolation trial costs.
#[test]
fn full_candidate_rebuild_at_256_views_is_measured() {
    let dir = tempfile::tempdir().expect("a fixture directory");
    let provider_a = system_scope_build_fixture(dir.path(), "measure-a");
    let provider_c = system_scope_build_fixture_variant(dir.path(), "measure-c");
    let driver = system_scope_build_driver(dir.path());
    let hints = vec![provider_a.clone(), provider_c.clone()];
    let providers: Vec<SystemScopeChildGuard> =
        [&provider_a, &provider_a, &provider_c, &provider_c]
            .into_iter()
            .map(|provider| system_scope_spawn_loaded(&driver, provider))
            .collect();
    let guards = e06_spawn_sleeps(252);
    let mut pids: Vec<u32> = providers.iter().map(|guard| guard.pid()).collect();
    pids.extend(guards.iter().map(|guard| guard.pid()));
    let scope_dir = tempfile::tempdir().expect("a scope directory");
    e06_write_listing(scope_dir.path(), &pids);
    let scope = crate::scope::cgroup(scope_dir.path()).expect("open scope directory");
    let args = e06_cgroup_args(scope_dir.path(), hints, None);
    let mut engine = Engine::discover(&args, &scope, None).expect("the capture starts");
    assert_eq!(engine.view_table.views.len(), 256);
    engine.set_disable_empty_tick_fast_path_for_test(true);
    let none = BTreeSet::new();
    let mut samples = Vec::new();
    for _ in 0..5 {
        let start = std::time::Instant::now();
        engine
            .inventory_candidate(&none, &[], &[], Vec::new(), &none)
            .expect("the full rebuild succeeds at scale");
        samples.push(start.elapsed());
    }
    samples.sort();
    eprintln!(
        "full candidate rebuild at {} views / {} modules / {} active slots: median {:?} (min {:?}, max {:?})",
        engine.view_table.views.len(),
        engine.publish.modules.len(),
        engine.publish.plan.active_slot_count(),
        samples[2],
        samples[0],
        samples[4]
    );
}

/// When the broken process leaves, its hold is released and the gap
/// stays as history.
#[test]
fn held_back_process_is_forgotten_when_it_exits() {
    let kept = ParkedSleep::spawn_parked(std::process::Command::new("sleep").arg("600"));

    let kept_pid = kept.pid();
    let (mut engine, dir) = engine_over_cgroup_naming(&[kept_pid]);
    let mut session = ScriptedSession::with_records([], 0);
    apply_ordinary_batch(&mut engine, &mut session, vec![]).unwrap();
    engine.scheduler.set_tick_quantum_ns_for_test(u64::MAX);
    let poison = ParkedSleep::spawn_unparked(std::process::Command::new("sleep").arg("600"));
    wait_sleep_child_parked(poison.pid());

    let poison_pid = poison.pid();
    std::fs::write(
        dir.path().join("cgroup.procs"),
        format!("{kept_pid}\n{poison_pid}\n"),
    )
    .unwrap();
    engine.apply_knobs.fail_candidate_with_pid_for_test = Some(poison_pid);
    let mut held = false;
    for _round in 0..12 {
        apply_ordinary_batch(&mut engine, &mut session, vec![]).unwrap();
        if engine.held_back_count_for_test() > 0 {
            held = true;
            break;
        }
    }
    assert!(held, "the broken newcomer is held back");
    poison.close();

    std::fs::write(dir.path().join("cgroup.procs"), format!("{kept_pid}\n")).unwrap();
    for _round in 0..3 {
        apply_ordinary_batch(&mut engine, &mut session, vec![]).unwrap();
    }
    assert_eq!(
        engine.held_back_count_for_test(),
        0,
        "the exited hold is released"
    );
    assert_eq!(admission_gaps(&engine).len(), 1, "the gap stays as history");
}

/// The first two consecutive drops retain serviced requests for retry
/// (transient recovery); the third completes them so a persistently
/// poisoned tick stops blocking all later discovery. The loop keys
/// off the drop count and completion: with one error text, fewer than
/// three drops cannot have completed anything, and an incidental
/// healthy round under load only costs extra iterations.
#[test]
fn third_consecutive_drop_completes_serviced_requests() {
    let child = ParkedSleep::spawn_parked(std::process::Command::new("sleep").arg("600"));

    let pid = child.pid();
    let (mut engine, _dir) = engine_over_cgroup_naming(&[pid]);
    let mut session = ScriptedSession::with_records([], 0);
    apply_ordinary_batch(&mut engine, &mut session, vec![]).unwrap();
    assert_eq!(engine.view_table.views.len(), 1);
    engine.scheduler.set_tick_quantum_ns_for_test(u64::MAX);
    let mut completed = false;
    for _round in 0..12 {
        assert!(engine.request_refresh(pid, None));
        engine.apply_knobs.fail_next_apply_for_test = true;
        apply_ordinary_batch(&mut engine, &mut session, vec![])
            .expect("a dropped pass still returns Ok");
        if engine.dropped_pass_count_for_test("test-forced apply failure") < 3 {
            assert!(
                engine.refresh_queue.contains_key(&pid),
                "fewer than three drops retain the serviced request for retry"
            );
        }
        if !engine.refresh_queue.contains_key(&pid) {
            completed = true;
            break;
        }
    }
    assert!(
        completed,
        "three consecutive drops complete the serviced request within twelve rounds"
    );
    assert!(
        engine.dropped_pass_count_for_test("test-forced apply failure") >= 3,
        "completion needs at least three drops"
    );
    apply_ordinary_batch(&mut engine, &mut session, vec![])
        .expect("the capture continues after the escalation drop");
    assert_eq!(engine.view_table.views.len(), 1);
    child.close();
}

/// A process whose data persistently breaks the tick candidate stops
/// blocking other discovery: after the escalation drop completes its
/// request, a later tick builds a candidate without its poisoned
/// inputs and admits a newcomer. The loop keys off completion: the
/// poisoned request can only complete through escalation, and an
/// incidental healthy round under load only costs extra iterations.
#[test]
fn persistently_poisoned_tick_stops_blocking_newcomers() {
    let poison = ParkedSleep::spawn_parked(std::process::Command::new("sleep").arg("600"));

    let poison_pid = poison.pid();
    let (mut engine, dir) = engine_over_cgroup_naming(&[poison_pid]);
    let mut session = ScriptedSession::with_records([], 0);
    apply_ordinary_batch(&mut engine, &mut session, vec![]).unwrap();
    assert_eq!(engine.view_table.views.len(), 1);
    engine.scheduler.set_tick_quantum_ns_for_test(u64::MAX);
    let newcomer = ParkedSleep::spawn_unparked(std::process::Command::new("sleep").arg("600"));
    wait_sleep_child_parked(newcomer.pid());

    let newcomer_pid = newcomer.pid();
    std::fs::write(
        dir.path().join("cgroup.procs"),
        format!("{poison_pid}\n{newcomer_pid}\n"),
    )
    .unwrap();
    engine.apply_knobs.fail_candidate_with_pid_for_test = Some(poison_pid);
    let mut completed = false;
    for _round in 0..12 {
        assert!(engine.request_refresh(poison_pid, None));
        apply_ordinary_batch(&mut engine, &mut session, vec![])
            .expect("poisoned passes drop, never abort");
        if !engine.refresh_queue.contains_key(&poison_pid) {
            completed = true;
            break;
        }
    }
    assert!(
        completed,
        "escalation completes the poisoned request within twelve rounds"
    );
    assert!(
        engine.dropped_pass_count_for_test("test-forced poisoned candidate failure") >= 3,
        "completion needs at least three drops"
    );
    apply_ordinary_batch(&mut engine, &mut session, vec![]).expect("the capture continues");
    let pids: Vec<_> = engine.view_table.views.iter().map(ProcessView::pid).collect();
    assert_eq!(
        engine.view_table.views.len(),
        2,
        "a later tick admits the newcomer without poisoned inputs: {pids:?}"
    );
    assert!(
        pids.contains(&poison_pid),
        "the poisoned view stays retained: {pids:?}"
    );
    assert!(
        pids.contains(&newcomer_pid),
        "the newcomer is admitted: {pids:?}"
    );
}

/// A dropped batch tail keeps committed provider modules, plan
/// slots and discovery modules (with their counts): the earlier-data
/// proof for modules, plan and counts, over the publication fixture.
#[test]
fn dropped_tail_keeps_committed_provider_modules_plan_and_counts() {
    let (mut engine, _raw) = retained_publication_engine(213, 1);
    engine.publish_batch_tail(false).unwrap();
    assert!(
        !engine.publish.modules.is_empty(),
        "the fixture must commit a provider module"
    );
    let modules = engine.publish.modules.clone();
    let slots = engine.publish.plan.active_slot_count();
    let entries_seen = engine.publish.plan.entries_seen;
    let discovery_modules = serde_json::to_value(&engine.publish.discovery.modules).unwrap();
    let public_revision = engine.publish.published_facts_revision;
    engine.inputs.manifest_ordinals.push(0); // No parallel manifest: the real merge refuses.
    engine.note_facts_mutated(); // Force the merge attempt the drop needs.
    engine
        .publish_batch_tail(false)
        .expect("a dropped tail still returns Ok");
    assert_eq!(
        engine.publish.modules, modules,
        "committed modules survive the dropped tail"
    );
    assert_eq!(
        engine.publish.plan.active_slot_count(),
        slots,
        "committed plan slots survive the dropped tail"
    );
    assert_eq!(
        engine.publish.plan.entries_seen, entries_seen,
        "committed plan entries survive the dropped tail"
    );
    assert_eq!(
        serde_json::to_value(&engine.publish.discovery.modules).unwrap(),
        discovery_modules,
        "discovery modules and their counts survive the dropped tail"
    );
    assert_eq!(
        engine.publish.published_facts_revision, public_revision,
        "the dropped tail publishes nothing partial"
    );
    assert!(
        engine.publish.counters.object_skips.iter().any(|skip| {
            skip.subject == "live inventory pass" && skip.reason.contains("dropped")
        }),
        "a counted named gap records the dropped tail: {:?}",
        engine.publish.counters.object_skips
    );
}

/// End to end at the publication seam: after a dropped tail the next
/// tail still publishes, and the serialized report carries the earlier
/// provider data plus the dropped-pass gap.
#[test]
fn report_after_dropped_tail_carries_earlier_data_and_gap() {
    let (mut engine, _raw) = retained_publication_engine(213, 1);
    engine.publish_batch_tail(false).unwrap();
    assert!(
        !engine.publish.modules.is_empty(),
        "the fixture must commit a provider module"
    );
    engine.inputs.manifest_ordinals.push(0); // No parallel manifest: the real merge refuses.
    engine.note_facts_mutated(); // Force the merge attempt the drop needs.
    engine
        .publish_batch_tail(false)
        .expect("a dropped tail still returns Ok");
    engine.inputs.manifest_ordinals.clear();
    engine.note_facts_mutated();
    engine
        .publish_batch_tail(false)
        .expect("the tail still publishes after a dropped tail");
    assert!(
        !engine.publish.discovery.modules.is_empty(),
        "the published report keeps the earlier provider"
    );
    serde_json::to_string(&engine.publish.discovery).expect("the report still serializes");
    assert!(
        engine.publish.plan.skipped.iter().any(|skip| {
            skip.subject == "live inventory pass" && skip.reason.contains("dropped")
        }),
        "the published plan carries the dropped-pass gap: {:?}",
        engine.publish.plan.skipped
    );
}

/// A live newcomer held behind exhausted view capacity with no evictable
/// view anywhere waits in the queue instead of admitting — and that wait
/// must never be silent. The retaining tick records the named capacity gap
/// while the newcomer stays queued for a real view (fail-closed: the same
/// stay-queued contract
/// `probationary_probe_keeps_provider_bearing_newcomer_queued_at_capacity`
/// pins). Pending still counts it every tick, so the stall is named and its
/// wait is counted; a freed slot still admits it later.
#[test]
fn capacity_exhaustion_without_evictable_view_gaps_waiting_live_newcomer() {
    let (mut fixture, mut engine, _armed, _record, _session) = armed_seed_route(1);
    engine.frame.frame_work_budget_ns = u64::MAX;
    engine.scheduler.set_tick_quantum_ns_for_test(u64::MAX);
    engine.turnover.max_scan_pids = 2;
    // Dirty-state surgery for the cap filler (see the stay-queued twin):
    // the seed view holds a loader context and the filler holds scan
    // evidence, so no evictable view exists anywhere.
    let filler = fixture.spawn_peer();
    engine
        .view_table.views
        .push(ProcessView::open(ProcessViewId::for_test(1), filler).unwrap());
    engine.view_table.ids.set_next(2);
    engine.turnover.exploratory_dirty.insert(ProcessViewId::for_test(1));
    let seed_pid = engine.view_table.views[0].pid();
    let provider = fixture.spawn_peer();
    wait_peer_mapped(provider, "seed-provider.so");
    let dir = tempfile::tempdir().expect("a scope directory");
    let listing = format!("{seed_pid}\n{filler}\n{provider}\n");
    std::fs::write(dir.path().join("cgroup.procs"), listing).expect("a cgroup.procs");
    engine.inputs.scope = crate::scope::cgroup(dir.path()).expect("open scope directory");
    engine.inputs.module_hints = vec![fixture._dir.path().join("seed-provider.so")];
    assert_eq!(engine.view_table.views.len(), engine.turnover.max_scan_pids);
    assert!(
        engine.exploratory_evictable_views().is_empty(),
        "no evictable view exists anywhere"
    );
    assert!(engine.request_refresh_consumed(provider, Some(1_200)));
    refresh_inventory_once(&mut engine);
    refresh_inventory_once(&mut engine);
    assert!(
        engine.refresh_queue.contains_key(&provider),
        "the provider-bearing newcomer stays queued for a real view"
    );
    let stats = engine.newcomer_stats(crate::attach::monotonic_ns());
    assert_eq!(stats.pending, 1, "the waiter is counted pending");
    assert!(
        stats.oldest_pending_age_ms.is_some(),
        "the wait ages: {stats:?}"
    );
    assert!(
        engine.publish.counters.object_skips.iter().any(|skip| {
            skip.subject == "live process admission"
                && skip.reason
                    == "capture process-view capacity was exhausted with no evictable view; a live newcomer waited for admission"
        }),
        "the stall records its named capacity gap: {:?}",
        engine.publish.counters.object_skips
    );
    assert_eq!(
        engine.turnover.probationary_completions, 0,
        "a provider found never completes viewlessly"
    );
    assert_eq!(engine.intake.discovery_truncated, 0, "queued is not loss");
    assert_eq!(engine.view_table.views.len(), 2, "no view admitted, none removed");
}

/// Exited half of the stale-pending question: a marked, requested newcomer
/// that departs before admission prunes from pending on the next pass and
/// counts one short-lived gap — it never sits pending.
#[test]
fn departed_newcomer_prunes_from_pending_and_counts_short_lived_gap() {
    let child = ParkedSleep::spawn_unparked(std::process::Command::new("sleep").arg("600"));

    let live = child.pid();
    let (mut engine, dir) = engine_over_cgroup_naming(&[live]);
    engine.frame.frame_work_budget_ns = u64::MAX;
    engine.scheduler.set_tick_quantum_ns_for_test(u64::MAX);
    let departed = FAKE_PID_FLOOR + 11;
    // Present-then-gone: listed (marked and requested) on the first pass.
    e06_write_listing(dir.path(), &[live, departed]);
    engine.request_refresh(departed, crate::attach::monotonic_ns());
    refresh_inventory_once(&mut engine);
    assert!(
        engine.newcomer.newcomer_first_seen.contains_key(&departed),
        "the listed newcomer marks on its first pass"
    );
    let waiting = engine.newcomer_stats(crate::attach::monotonic_ns());
    assert_eq!(waiting.pending, 1, "the waiter is counted pending");
    let gaps_before = engine.pid_descendant_gaps();
    // Absent on the next pass: pruned, not pending, counted once.
    e06_write_listing(dir.path(), &[live]);
    refresh_inventory_once(&mut engine);
    assert!(
        !engine.newcomer.newcomer_first_seen.contains_key(&departed),
        "the departed mark prunes"
    );
    assert!(
        !engine.refresh_queue.contains_key(&departed),
        "the departed request settles"
    );
    let stats = engine.newcomer_stats(crate::attach::monotonic_ns());
    assert_eq!(stats.pending, 0, "nothing waits anymore");
    assert_eq!(
        engine.pid_descendant_gaps(),
        gaps_before + 1,
        "the departed birth counts one short-lived gap"
    );
    child.close();
}

/// Healthy twin: with an evictable view in the full cap, the next reconcile
/// pass frees a slot and the waiting live newcomer admits — pending drains
/// and no capacity gap records (relief, not a stall).
#[test]
fn capacity_with_evictable_view_admits_waiter_without_capacity_gap() {
    let a = ParkedSleep::spawn_parked(std::process::Command::new("sleep").arg("600"));
    let b = ParkedSleep::spawn_parked(std::process::Command::new("sleep").arg("600"));
    let c = ParkedSleep::spawn_parked(std::process::Command::new("sleep").arg("600"));
    let (mut engine, dir) = engine_over_cgroup_naming(&[a.pid(), b.pid()]);
    engine.turnover.max_scan_pids = 2;
    engine.frame.frame_work_budget_ns = u64::MAX;
    engine.scheduler.set_tick_quantum_ns_for_test(u64::MAX);
    engine.scheduler.set_quantum_ns_for_test(u64::MAX);
    refresh_inventory_once(&mut engine);
    assert_eq!(engine.view_table.views.len(), 2, "the cap fills first");
    assert!(
        !engine.exploratory_evictable_views().is_empty(),
        "relief exists: a retained view is evictable"
    );
    e06_write_listing(dir.path(), &[a.pid(), b.pid(), c.pid()]);
    engine.request_refresh(c.pid(), crate::attach::monotonic_ns());
    for _ in 0..4 {
        refresh_inventory_once(&mut engine);
    }
    assert!(
        engine.view_table.views.iter().any(|view| view.pid() == c.pid()),
        "the waiter admits through the freed slot: {:?}",
        engine
            .view_table.views
            .iter()
            .map(|view| view.pid())
            .collect::<Vec<_>>()
    );
    let stats = engine.newcomer_stats(crate::attach::monotonic_ns());
    assert_eq!(stats.pending, 0, "nothing waits anymore");
    assert!(
        !engine.publish.counters.object_skips.iter().any(|skip| {
            skip.subject == "live process admission"
                && skip.reason
                    == "capture process-view capacity was exhausted with no evictable view; a live newcomer waited for admission"
        }),
        "relief records no capacity gap: {:?}",
        engine.publish.counters.object_skips
    );
    a.close();
    b.close();
    c.close();
}

/// Startup T1: the segment marker names the segment and its milliseconds,
/// or `n/a` when the clock read failed.
#[test]
fn startup_segment_line_names_the_segment_and_ms() {
    assert_eq!(
        Engine::startup_segment_line("initial_stage", Some(45)),
        "p11scope: timing: startup initial_stage=45ms"
    );
    assert_eq!(
        Engine::startup_segment_line("initial_backlog", None),
        "p11scope: timing: startup initial_backlog=n/a"
    );
}

/// Startup T1: the arming marker names the per-arm aggregate counts; the
/// zero-view case prints zeros, never panics.
#[test]
fn startup_arming_line_names_counts_and_zero_views() {
    assert_eq!(
        Engine::startup_arming_line(Some(12210), 28, 0, 28, 27),
        "p11scope: timing: startup loader_arming=12210ms views=28 gated=0 attempted=28 attached=27"
    );
    assert_eq!(
        Engine::startup_arming_line(Some(0), 0, 0, 0, 0),
        "p11scope: timing: startup loader_arming=0ms views=0 gated=0 attempted=0 attached=0"
    );
    assert_eq!(
        Engine::startup_arming_line(None, 1, 0, 1, 0),
        "p11scope: timing: startup loader_arming=n/a views=1 gated=0 attempted=1 attached=0"
    );
}

/// Startup T3 retarget of `start_session_with_brackets_every_startup_segment_with_a_marker`:
/// the ready-line split moves the arming, exports and backlog segments (and
/// their markers) into `complete_initial_arming`, while the initial stage
/// and prearm finalization stay in `start_session_with`. Each region keeps
/// its markers in emission order; the completion publishes without `?`
/// (failures degrade to PARTIAL), so its marker is the bare call.
#[test]
fn startup_split_brackets_every_segment_with_a_marker() {
    let source = crate::test_support::split_sources::read("src/discovery/engine.rs");
    let start = source
        .split_once("fn start_session_with(")
        .expect("start_session_with exists")
        .1
        .split_once("fn complete_initial_arming(")
        .expect("completion bounds the start")
        .0;
    let completion = crate::test_support::split_sources::item_body(
        "src/discovery/engine.rs",
        "Engine::complete_initial_arming",
    );
    // The marker call and its segment name are separate markers: rustfmt
    // may split the call across lines.
    let start_markers = [
        "start_retained_with(self",
        "\"session_start\"",
        "session.stage_discovery(LIVE_DISCOVERY_DRAIN_QUANTUM, held)?;",
        "startup_segment_line(",
        "\"initial_stage\"",
        "finalize_prearm_witness(",
        "startup_segment_line(",
        "\"finalize_prearm\"",
    ];
    let mut pos = 0;
    for marker in start_markers {
        let at = start[pos..]
            .find(marker)
            .unwrap_or_else(|| panic!("start lacks {marker}"));
        pos += at + marker.len();
    }
    let completion_markers = [
        "arm_initial_views(",
        "startup_arming_line(",
        "attach_initial_exports(",
        "startup_segment_line(",
        "\"initial_exports\"",
        "publish_current_capture_facts()",
        "startup_segment_line(",
        "\"initial_backlog\"",
    ];
    pos = 0;
    for marker in completion_markers {
        let at = completion[pos..]
            .find(marker)
            .unwrap_or_else(|| panic!("completion lacks {marker}"));
        pos += at + marker.len();
    }
}

/// The session-start wall (dominated by BPF program loading) is named by
/// the `-v` segment marker only: staging it as an Attach leaf span would
/// charge load time to the discovery-batch stage totals and pin
/// `longest_op` on every run.
#[test]
fn session_start_is_a_marker_not_a_stage_span() {
    let source = crate::test_support::split_sources::read("src/discovery/engine.rs");
    let start = source
        .split_once("fn start_session_with(")
        .expect("start_session_with exists")
        .1
        .split_once("fn complete_initial_arming(")
        .expect("completion bounds the start")
        .0;
    let session_start = start
        .split_once("start_retained_with(self")
        .expect("the retained start exists")
        .1
        .split_once("session.stage_discovery(LIVE_DISCOVERY_DRAIN_QUANTUM, held)?;")
        .expect("the initial stage bounds session start")
        .0;
    assert!(
        session_start.contains("startup_segment_line("),
        "session start emits its segment marker"
    );
    assert!(
        session_start.contains("\"session_start\""),
        "the marker names the session_start segment"
    );
    assert!(
        !session_start.contains("stage_timings.span("),
        "session-start wall is never charged to a stage span"
    );
}

/// Startup T3 twin 1a: a non-owned `start_session_with` returns with loader
/// arming pending instead of arming. The start needs a live session, so the
/// deferral is pinned statically: no arm call remains in the start, and the
/// pending flag is set on the non-owned early return only. The live
/// acceptance proves the behavior end to end (zero arms at ready time).
#[test]
fn non_owned_start_defers_loader_arming_past_session_return() {
    let source = crate::test_support::split_sources::read("src/discovery/engine.rs");
    let route = source
        .split_once("fn start_session_with(")
        .expect("start_session_with exists")
        .1
        .split_once("fn complete_initial_arming(")
        .expect("completion bounds the start")
        .0;
    assert!(
        !route.contains("self.arm_initial_views("),
        "no loader arm runs inside the start"
    );
    let gate = route
        .find("owned_child.is_none()")
        .expect("the non-owned early return exists");
    let pend = route
        .find("self.loader.defer_initial_arming()")
        .expect("the start pends initial arming");
    let prearm = route
        .find("self.arm_owned_loader_before_release(")
        .expect("the owned pre-arm stays in the start");
    assert!(
        gate < pend && pend < prearm,
        "only the non-owned early return pends arming"
    );
}

/// Startup T3 twin 4: an owned start never pends initial arming — the whole
/// pre-exec arming block stays inside the start behind the barrier. Owned
/// neighbours (`arm_owned_loader_before_release` direct twins, the owned
/// prearm order test) keep their signatures and stay green untouched.
#[test]
fn owned_start_never_pends_initial_arming() {
    let source = crate::test_support::split_sources::read("src/discovery/engine.rs");
    let route = source
        .split_once("fn start_session_with(")
        .expect("start_session_with exists")
        .1
        .split_once("fn complete_initial_arming(")
        .expect("completion bounds the start")
        .0;
    // Exactly one pending set, on the non-owned early return above the
    // owned block: the owned path reaches its pre-arm with no flag set.
    assert_eq!(
        route.matches("self.loader.defer_initial_arming()").count(),
        1,
        "one pending set in the start"
    );
    let pend = route.find("self.loader.defer_initial_arming()").unwrap();
    let prearm = route
        .find("self.arm_owned_loader_before_release(")
        .expect("the owned pre-arm stays in the start");
    let early_return = route[pend..]
        .find("return Ok(session)")
        .expect("the pending set returns before the owned block");
    assert!(
        pend + early_return < prearm,
        "the owned block runs with arming unpended"
    );
}

/// Startup T3 twin 1b: the completion arms every scripted view exactly once
/// (dynamic loader attach calls recorded by the fixture) and clears the
/// pending flag; a second completion is a no-op. The flag itself is set by
/// the non-owned start (pinned statically above and proven live); the test
/// sets it directly to drive the completion half.
#[test]
fn complete_initial_arming_arms_the_scripted_views() {
    let views: Vec<_> = (0..3)
        .map(|id| ProcessView::open(ProcessViewId::for_test(id), std::process::id()).unwrap())
        .collect();
    let mut engine = lifecycle_discovered(views);
    engine.inputs.scope = Scope::Pid(std::process::id());
    engine.loader.initial_arming_pending = true;
    let mut session = ScriptedSession::default();
    assert_eq!(engine.loader_arms(), 0, "no arm runs before the completion");
    engine
        .complete_initial_arming(&mut session, &|| false)
        .expect("healthy completion runs");
    assert_eq!(engine.loader_arms(), 3, "one arm attempt per view");
    assert_eq!(
        session.dynamic_loader_attach_calls, 3,
        "one loader attach per view"
    );
    assert!(
        !engine.loader.initial_arming_pending,
        "the completion clears the pending flag"
    );
    engine
        .complete_initial_arming(&mut session, &|| false)
        .expect("a second completion is a no-op");
    assert_eq!(engine.loader_arms(), 3, "nothing re-arms");
    assert_eq!(session.dynamic_loader_attach_calls, 3, "no further attach");
}

/// Startup T3 twin 2: an invariant-class dynamic-loader attach failure
/// during the completion degrades to PARTIAL with the "initial loader
/// arming" reason instead of failing the start, and the session stays
/// usable for scripted ticks. On the pre-split code the same failure
/// makes the start return `Err`.
#[test]
fn complete_initial_arming_degrades_fatal_arm_failure_to_partial() {
    let views = vec![ProcessView::open(ProcessViewId::for_test(0), std::process::id()).unwrap()];
    let mut engine = lifecycle_discovered(views);
    engine.inputs.scope = Scope::Pid(std::process::id());
    engine.loader.initial_arming_pending = true;
    let mut session = ScriptedSession::default();
    // Fail the dynamic-loader attach invariant-class: a recorded detach
    // failure refuses every later attachment (Registry), exactly like
    // production after a detach bookkeeping failure. The loader-only
    // candidate carries no static targets, so preflight and static attach
    // stay admitted and the failure lands exactly on the loader attach.
    session.detach_failed = true;
    let _ = session.detach_dynamic_context(LoaderContextId::from_case_id(0));
    engine
        .complete_initial_arming(&mut session, &|| false)
        .expect("a fatal arm degrades, never fails the capture");
    let gap = engine
        .publish.counters
        .object_skips
        .iter()
        .find(|skip| skip.subject == "initial loader arming")
        .expect("the fatal arm names its PARTIAL gap");
    assert!(
        gap.reason
            .contains("dynamic loader attachment invariant failed"),
        "the gap names the invariant class: {}",
        gap.reason
    );
    engine
        .service_backlog_quantum(&mut session)
        .expect("the session stays usable for scripted ticks");
}

/// Startup T3 twin 3: a stop arriving during the completion arms no further
/// view and marks the unvisited remainder as a named gap by aggregate
/// count, without an error. The stop flips after the first view's loader
/// attach, so one of three views arms and two stay unarmed.
#[test]
fn complete_initial_arming_stops_between_views_with_a_named_gap() {
    let views: Vec<_> = (0..3)
        .map(|id| ProcessView::open(ProcessViewId::for_test(id), std::process::id()).unwrap())
        .collect();
    let mut engine = lifecycle_discovered(views);
    engine.inputs.scope = Scope::Pid(std::process::id());
    engine.loader.initial_arming_pending = true;
    let mut session = ScriptedSession::default();
    let stop = std::rc::Rc::new(Cell::new(false));
    session.before_dynamic_loader_attach = Some(Box::new({
        let stop = std::rc::Rc::clone(&stop);
        move || stop.set(true)
    }));
    engine
        .complete_initial_arming(&mut session, &|| stop.get())
        .expect("a stop during arming is not an error");
    assert_eq!(
        session.dynamic_loader_attach_calls, 1,
        "the in-flight first attach completes"
    );
    assert_eq!(engine.loader_arms(), 1, "no further arm is attempted");
    assert!(
        engine
            .loader_registry
            .ids_for_view(ProcessViewId::for_test(1))
            .is_empty(),
        "the second view stays unarmed"
    );
    assert!(
        engine
            .loader_registry
            .ids_for_view(ProcessViewId::for_test(2))
            .is_empty(),
        "the third view stays unarmed"
    );
    let gap = engine
        .publish.counters
        .object_skips
        .iter()
        .find(|skip| skip.subject == "initial loader arming")
        .expect("the stop names its gap");
    assert!(
        gap.reason.contains("after 1 of 3 views") && gap.reason.contains("2 views not visited"),
        "the gap counts the unarmed remainder: {}",
        gap.reason
    );
}
