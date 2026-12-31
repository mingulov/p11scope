
/// Scarce owed debt is repaid by a pending-backlog attempt: at a full
/// view cap with no evictable view, one fresh and two pending-backlog
/// pids, one attempt per truncated tick. Tick 1 serves the fresh pid
/// (higher pid, so pid order alone would serve it last); tick 2, with a
/// second fresh request, serves the pending backlog first (the owed
/// lead); tick 3 serves the waiting fresh pid first (the debt was
/// repaid, so the lead returns to newcomers). Two backlogs keep one
/// remaining on tick 3 to observe the cleared debt — with one backlog,
/// tick 3 would have no backlog and the routing would be unobservable.
/// Recording the tick-2 backlog attempt bare (M24) leaves the debt set,
/// so tick 3 would serve backlog first instead of fresh.
#[test]
fn scarce_backlog_attempt_repays_owed_debt() {
    let dir = tempfile::tempdir().expect("a fixture directory");
    let provider = system_scope_build_fixture(dir.path(), "scarce-owed");
    let driver = system_scope_build_driver(dir.path());
    let loaded = system_scope_spawn_loaded(&driver, &provider);
    let owner_pid = loaded.pid();
    let mut sleeps = e06_spawn_sleeps(4);
    sleeps.sort_by_key(SystemScopeChildGuard::pid);
    let (backlog1, backlog2, fresh1, fresh2) = (
        sleeps[0].pid(),
        sleeps[1].pid(),
        sleeps[2].pid(),
        sleeps[3].pid(),
    );
    let scope_dir = tempfile::tempdir().expect("a scope directory");
    e06_write_listing(scope_dir.path(), &[owner_pid]);
    let scope = crate::scope::cgroup(scope_dir.path()).expect("open scope directory");
    let args = e06_cgroup_args(scope_dir.path(), vec![provider], Some(1));
    let mut engine = Engine::discover(&args, &scope, None).expect("a capped cgroup captures");
    assert_eq!(engine.view_table.views.len(), 1);
    engine.scheduler.set_tick_quantum_ns_for_test(1_000);
    assert!(
        engine.find_evictable_victim_for_selected(fresh1).is_none(),
        "no victim: the retained view owns its provider"
    );
    let mut listing = vec![owner_pid, backlog1, backlog2, fresh1];
    listing.sort_unstable();
    e06_write_listing(scope_dir.path(), &listing);
    assert!(engine.request_refresh(backlog1, Some(100)));
    assert!(engine.request_refresh(backlog2, Some(110)));
    assert!(engine.request_refresh(fresh1, Some(200)));
    engine.scheduler.begin_deep_scan_tick(Some(150));
    opus_probe_refresh_with_permits(&mut engine, 1);
    assert!(
        !engine.refresh_queue.contains_key(&fresh1),
        "tick 1 serves the fresh pid first"
    );
    assert!(
        engine.refresh_queue.contains_key(&backlog1)
            && engine.refresh_queue.contains_key(&backlog2),
        "both backlogs wait another tick"
    );
    assert_eq!(engine.turnover.probationary_completions, 1);
    listing.push(fresh2);
    listing.sort_unstable();
    e06_write_listing(scope_dir.path(), &listing);
    assert!(engine.request_refresh(fresh2, Some(2_000_000)));
    opus_probe_refresh_with_permits(&mut engine, 1);
    assert!(
        !engine.refresh_queue.contains_key(&backlog1),
        "tick 2 serves the pending backlog first (the owed lead)"
    );
    assert!(
        engine.refresh_queue.contains_key(&backlog2) && engine.refresh_queue.contains_key(&fresh2),
        "the second backlog and the second fresh wait"
    );
    assert_eq!(engine.turnover.probationary_completions, 2);
    opus_probe_refresh_with_permits(&mut engine, 1);
    assert!(
        !engine.refresh_queue.contains_key(&fresh2),
        "tick 3 serves the waiting fresh pid first (the debt was repaid)"
    );
    assert!(
        engine.refresh_queue.contains_key(&backlog2),
        "the remaining backlog waits"
    );
    assert_eq!(engine.turnover.probationary_completions, 3);
    opus_probe_refresh_with_permits(&mut engine, 1);
    assert!(
        !engine.refresh_queue.contains_key(&backlog2),
        "the remaining backlog completes last"
    );
    assert_eq!(engine.turnover.probationary_completions, 4);
}

/// Scarce owed debt repaid through an eviction-freed slot: the same
/// one-fresh-plus-two-backlog choreography as
/// `scarce_backlog_attempt_repays_owed_debt`, but every serving pass
/// reconciles one exploratory view away first, so the attempt records
/// through the free-slot path instead of the viewless probe path. Odd
/// passes serve nothing (full cap, and the probe skips past the
/// evictable view); even passes evict and serve one pid each: fresh,
/// then backlog (the owed lead), then fresh (the debt repaid), then
/// the remaining backlog. Recording the freed-slot backlog attempt
/// bare leaves the debt set, so the third serving pass would lead
/// backlog instead of fresh; recording the fresh attempt bare never
/// raises the debt, so the second serving pass would lead fresh.
/// Zero viewless completions throughout prove the probe path never ran.
#[test]
fn scarce_backlog_attempt_repays_owed_debt_with_eviction_freed_slot() {
    let dir = tempfile::tempdir().expect("a fixture directory");
    let provider = system_scope_build_fixture(dir.path(), "scarce-owed-slot");
    let driver = system_scope_build_driver(dir.path());
    let loaded = system_scope_spawn_loaded(&driver, &provider);
    let owner_pid = loaded.pid();
    // The evictable sleeper spawns before the choreography pids, so the
    // discovery cursor parks below them and every window rotation starts
    // at the lowest choreography pid.
    let parked = e06_spawn_sleeps(1);
    let parked_pid = parked[0].pid();
    let mut sleeps = e06_spawn_sleeps(4);
    sleeps.sort_by_key(SystemScopeChildGuard::pid);
    let (backlog1, backlog2, fresh1, fresh2) = (
        sleeps[0].pid(),
        sleeps[1].pid(),
        sleeps[2].pid(),
        sleeps[3].pid(),
    );
    let scope_dir = tempfile::tempdir().expect("a scope directory");
    e06_write_listing(scope_dir.path(), &[owner_pid, parked_pid]);
    let scope = crate::scope::cgroup(scope_dir.path()).expect("open scope directory");
    let args = e06_cgroup_args(scope_dir.path(), vec![provider], Some(2));
    let mut engine = Engine::discover(&args, &scope, None).expect("a capped cgroup captures");
    assert_eq!(engine.view_table.views.len(), 2);
    engine.scheduler.set_quantum_ns_for_test(u64::MAX);
    engine.scheduler.set_tick_quantum_ns_for_test(1_000);
    engine.scheduler.set_max_evictions_for_test(1);
    assert!(
        engine.find_evictable_victim_for_selected(fresh1).is_some(),
        "the parked sleeper view is the evictable victim"
    );
    // Pass 1 (ordinary): only the two backlogs wait, so the single-class
    // window leads the lowest — which defers at the full cap instead of
    // probing, because the parked view is evictable.
    let mut listing = vec![owner_pid, parked_pid, backlog1, backlog2, fresh1];
    listing.sort_unstable();
    e06_write_listing(scope_dir.path(), &listing);
    assert!(engine.request_refresh(backlog1, Some(100)));
    assert!(engine.request_refresh(backlog2, Some(110)));
    engine.scheduler.begin_deep_scan_tick(Some(150));
    opus_probe_refresh_with_permits(&mut engine, 1);
    assert!(
        engine.refresh_queue.contains_key(&backlog1)
            && engine.refresh_queue.contains_key(&backlog2),
        "pass 1 defers both backlogs past the evictable view"
    );
    assert_eq!(engine.view_table.views.len(), 2);
    assert_eq!(engine.turnover.probationary_completions, 0);
    // Both fresh pids request after the ordinary pass, newer than any
    // working tick, so every later pass classifies them as newcomers.
    listing.push(fresh2);
    listing.sort_unstable();
    e06_write_listing(scope_dir.path(), &listing);
    assert!(engine.request_refresh(fresh1, Some(2_000_000)));
    assert!(engine.request_refresh(fresh2, Some(2_000_000)));
    // Pass 2 (reconcile): evicts the parked view and serves the fresh
    // pid first through the freed slot.
    opus_probe_refresh_with_permits(&mut engine, 1);
    let viewed = opus_probe_view_pids(&engine);
    assert!(
        !viewed.contains(&parked_pid),
        "pass 2 evicted the parked view"
    );
    assert!(
        !engine.refresh_queue.contains_key(&fresh1) && viewed.contains(&fresh1),
        "pass 2 serves the fresh pid first through the freed slot"
    );
    assert!(
        engine.refresh_queue.contains_key(&backlog1)
            && engine.refresh_queue.contains_key(&backlog2)
            && engine.refresh_queue.contains_key(&fresh2),
        "the backlogs and the second fresh wait"
    );
    assert_eq!(engine.turnover.probationary_completions, 0);
    // Pass 3 (ordinary): the owed window leads backlog, which defers at
    // the full cap; the debt survives the zero-attempt pass.
    opus_probe_refresh_with_permits(&mut engine, 1);
    assert!(
        engine.refresh_queue.contains_key(&backlog1)
            && engine.refresh_queue.contains_key(&backlog2)
            && engine.refresh_queue.contains_key(&fresh2),
        "pass 3 defers everything past the evictable fresh view"
    );
    assert_eq!(engine.turnover.probationary_completions, 0);
    // Pass 4 (reconcile): evicts the fresh view and serves the pending
    // backlog first — the owed lead, recorded through the freed slot.
    opus_probe_refresh_with_permits(&mut engine, 1);
    let viewed = opus_probe_view_pids(&engine);
    assert!(
        !engine.refresh_queue.contains_key(&backlog1) && viewed.contains(&backlog1),
        "pass 4 serves the pending backlog first (the owed lead)"
    );
    assert!(
        engine.refresh_queue.contains_key(&backlog2) && engine.refresh_queue.contains_key(&fresh2),
        "the second backlog and the second fresh wait"
    );
    assert_eq!(engine.turnover.probationary_completions, 0);
    // Pass 5 (ordinary): the repaid window leads fresh, which defers at
    // the full cap.
    opus_probe_refresh_with_permits(&mut engine, 1);
    assert!(
        engine.refresh_queue.contains_key(&backlog2) && engine.refresh_queue.contains_key(&fresh2),
        "pass 5 defers the backlog and the fresh past the evictable view"
    );
    assert_eq!(engine.turnover.probationary_completions, 0);
    // Pass 6 (reconcile): evicts the backlog view and serves the waiting
    // fresh pid first — the debt was repaid, so the lead is newcomer.
    opus_probe_refresh_with_permits(&mut engine, 1);
    let viewed = opus_probe_view_pids(&engine);
    assert!(
        !engine.refresh_queue.contains_key(&fresh2) && viewed.contains(&fresh2),
        "pass 6 serves the waiting fresh pid first (the debt was repaid)"
    );
    assert!(
        engine.refresh_queue.contains_key(&backlog2),
        "the remaining backlog waits"
    );
    assert_eq!(engine.turnover.probationary_completions, 0);
    // Pass 7 (ordinary): the lone backlog defers at the full cap.
    opus_probe_refresh_with_permits(&mut engine, 1);
    assert!(
        engine.refresh_queue.contains_key(&backlog2),
        "pass 7 defers the lone backlog past the evictable view"
    );
    assert_eq!(engine.turnover.probationary_completions, 0);
    // Pass 8 (reconcile): the remaining backlog completes last, owing
    // one prompt re-verify; pass 9 services it, and then no request
    // survives the choreography.
    opus_probe_refresh_with_permits(&mut engine, 1);
    let viewed = opus_probe_view_pids(&engine);
    assert!(
        engine.refresh_queue.contains_key(&backlog2) && viewed.contains(&backlog2),
        "the remaining backlog completes last, owing its re-verify"
    );
    assert_eq!(engine.turnover.probationary_completions, 0);
    opus_probe_refresh_with_permits(&mut engine, 1);
    assert!(engine.refresh_queue.is_empty());
    assert_eq!(engine.turnover.probationary_completions, 0);
}

/// A failed scarce rotation attempt through an eviction-freed slot
/// records bare: the rotation pid never enters the failed-newcomer
/// list, so the next free-slots window does not sink it behind untried
/// backlog. Recording the rotation attempt classified would rotate it
/// into the sink at that window instead.
#[test]
fn failed_scarce_rotation_attempt_skips_failed_newcomer_sink() {
    let dir = tempfile::tempdir().expect("a fixture directory");
    let provider = system_scope_build_fixture(dir.path(), "scarce-rot-sink");
    let driver = system_scope_build_driver(dir.path());
    let loaded = system_scope_spawn_loaded(&driver, &provider);
    let owner_pid = loaded.pid();
    let parked = e06_spawn_sleeps(1);
    let parked_pid = parked[0].pid();
    let mut doomed = e06_spawn_sleeps(1);
    let rotation_pid = doomed[0].pid();
    doomed[0].reap().expect("reap the rotation candidate");
    let scope_dir = tempfile::tempdir().expect("a scope directory");
    e06_write_listing(scope_dir.path(), &[owner_pid, parked_pid]);
    let scope = crate::scope::cgroup(scope_dir.path()).expect("open scope directory");
    let args = e06_cgroup_args(scope_dir.path(), vec![provider], Some(2));
    let mut engine = Engine::discover(&args, &scope, None).expect("a capped cgroup captures");
    assert_eq!(engine.view_table.views.len(), 2);
    engine.scheduler.set_quantum_ns_for_test(u64::MAX);
    engine.scheduler.set_tick_quantum_ns_for_test(1_000);
    engine.scheduler.set_max_evictions_for_test(1);
    // Pass 1 (ordinary): the dead pid holds no request and no free
    // rotation slot exists, so the pass desires nothing new and opens no
    // window.
    let mut listing = vec![owner_pid, parked_pid, rotation_pid];
    listing.sort_unstable();
    e06_write_listing(scope_dir.path(), &listing);
    opus_probe_refresh_with_permits(&mut engine, 1);
    assert_eq!(engine.view_table.views.len(), 2);
    // Pass 2 (reconcile): evicts the parked view, selects the dead pid
    // as the only rotation candidate, and attempts it through the freed
    // slot; the open fails and no view is added.
    opus_probe_refresh_with_permits(&mut engine, 1);
    assert_eq!(engine.view_table.views.len(), 1, "the failed open adds no view");
    assert_eq!(
        engine.scheduler.new_view_cursor_for_test(),
        Some(rotation_pid),
        "the rotation pid was attempted through the freed slot"
    );
    assert_eq!(engine.turnover.probationary_completions, 0);
    // Pass 3 (ordinary): one view under a cap of two with no eviction,
    // so a free-slots window opens — and the failed rotation pid is not
    // in the failed-newcomer sink it settles.
    opus_probe_refresh_with_permits(&mut engine, 1);
    assert!(
        !engine
            .scheduler
            .last_newcomer_attempts_for_test()
            .contains(&rotation_pid),
        "the failed rotation attempt never entered the failed-newcomer list"
    );
}

/// P1-5: one bad pass must not abort the whole capture. Fault-inject
/// `apply_candidate` failing in the second pass: the batch still
/// returns Ok, earlier committed views survive, and a counted named
/// gap records the dropped pass.
#[test]
fn dropped_apply_keeps_earlier_data_and_names_gap() {
    let child = ParkedSleep::spawn_parked(std::process::Command::new("sleep").arg("600"));

    let pid = child.pid();
    let (mut engine, _dir) = engine_over_cgroup_naming(&[pid]);
    let mut session = ScriptedSession::with_records([], 0);
    apply_ordinary_batch(&mut engine, &mut session, vec![]).unwrap();
    assert_eq!(engine.view_table.views.len(), 1, "first pass admits the live member");
    assert!(engine.request_refresh(pid, None));
    engine.apply_knobs.fail_next_apply_for_test = true;
    let outcome = apply_ordinary_batch(&mut engine, &mut session, vec![])
        .expect("a dropped pass still returns Ok");
    assert!(
        !outcome.required_complete,
        "a dropped pass never confirms completeness"
    );
    assert_eq!(
        engine.view_table.views.len(),
        1,
        "earlier committed view survives the dropped pass"
    );
    assert_eq!(engine.view_table.views[0].pid(), pid);
    assert!(
        engine.publish.counters.object_skips.iter().any(|skip| {
            skip.reason.contains("dropped") && skip.reason.contains("test-forced apply")
        }),
        "a counted named gap records the dropped pass: {:?}",
        engine.publish.counters.object_skips
    );
    child.close();
}

/// P1-5 first-candidate site: the tick's First `inventory_candidate`
/// failing drops that pass with a gap, keeping earlier state.
#[test]
fn dropped_first_candidate_keeps_earlier_data() {
    let child = ParkedSleep::spawn_parked(std::process::Command::new("sleep").arg("600"));

    let pid = child.pid();
    let (mut engine, _dir) = engine_over_cgroup_naming(&[pid]);
    let mut session = ScriptedSession::with_records([], 0);
    apply_ordinary_batch(&mut engine, &mut session, vec![]).unwrap();
    assert_eq!(engine.view_table.views.len(), 1);
    // First tick built candidates 1 (First) and 2 (Final); the second
    // tick's First is call 3.
    assert_eq!(engine.apply_knobs.inventory_candidate_calls_for_test, 2);
    assert!(engine.request_refresh(pid, None));
    engine.apply_knobs.fail_inventory_candidate_call_for_test = Some(3);
    let outcome = apply_ordinary_batch(&mut engine, &mut session, vec![])
        .expect("a dropped pass still returns Ok");
    assert!(!outcome.required_complete);
    assert_eq!(engine.view_table.views.len(), 1);
    assert_eq!(engine.view_table.views[0].pid(), pid);
    assert!(
        engine.publish.counters.object_skips.iter().any(|skip| {
            skip.reason.contains("dropped") && skip.reason.contains("test-forced candidate")
        }),
        "a counted named gap records the dropped pass: {:?}",
        engine.publish.counters.object_skips
    );
    child.close();
}

/// P1-5 final-candidate site: the tick's Final `inventory_candidate`
/// failing drops that pass with a gap, keeping earlier state.
#[test]
fn dropped_final_candidate_keeps_earlier_data() {
    let child = ParkedSleep::spawn_parked(std::process::Command::new("sleep").arg("600"));

    let pid = child.pid();
    let (mut engine, _dir) = engine_over_cgroup_naming(&[pid]);
    let mut session = ScriptedSession::with_records([], 0);
    apply_ordinary_batch(&mut engine, &mut session, vec![]).unwrap();
    assert_eq!(engine.view_table.views.len(), 1);
    assert_eq!(engine.apply_knobs.inventory_candidate_calls_for_test, 2);
    assert!(engine.request_refresh(pid, None));
    engine.apply_knobs.fail_inventory_candidate_call_for_test = Some(4);
    let outcome = apply_ordinary_batch(&mut engine, &mut session, vec![])
        .expect("a dropped pass still returns Ok");
    assert!(!outcome.required_complete);
    assert_eq!(engine.view_table.views.len(), 1);
    assert_eq!(engine.view_table.views[0].pid(), pid);
    assert!(
        engine.publish.counters.object_skips.iter().any(|skip| {
            skip.reason.contains("dropped") && skip.reason.contains("test-forced candidate")
        }),
        "a counted named gap records the dropped pass: {:?}",
        engine.publish.counters.object_skips
    );
    child.close();
}

/// P1-5 healthy twin: two healthy passes admit and refresh with no
/// dropped-pass gap. Must pass both before and after containment.
#[test]
fn healthy_twin_has_no_dropped_pass_gap() {
    let child = ParkedSleep::spawn_parked(std::process::Command::new("sleep").arg("600"));

    let pid = child.pid();
    let (mut engine, _dir) = engine_over_cgroup_naming(&[pid]);
    let mut session = ScriptedSession::with_records([], 0);
    apply_ordinary_batch(&mut engine, &mut session, vec![]).unwrap();
    assert_eq!(engine.view_table.views.len(), 1);
    assert!(engine.request_refresh(pid, None));
    apply_ordinary_batch(&mut engine, &mut session, vec![]).unwrap();
    assert_eq!(engine.view_table.views.len(), 1);
    assert_eq!(engine.view_table.views[0].pid(), pid);
    assert!(
        !engine
            .publish.counters
            .object_skips
            .iter()
            .any(|skip| skip.reason.contains("dropped")),
        "a healthy twin emits no dropped-pass gap: {:?}",
        engine.publish.counters.object_skips
    );
    child.close();
}

/// A `sleep` child parked before return: every caller scans it through
/// engine ticks with exact assertions, so it must hold a stable shape.
fn spawn_sleep() -> ParkedSleep {
    ParkedSleep::spawn_parked(std::process::Command::new("sleep").arg("600"))
}

/// With candidate reuse enabled, a refresh whose post-retirement rescan
/// reproduces the First build's inputs exactly spends one candidate
/// build per tick instead of two, and commits byte-identical state to
/// the full-rebuild twin run beside it.
#[test]
fn stable_refresh_reuses_the_first_candidate_and_matches_the_full_twin() {
    let child = spawn_sleep();
    let pid = child.pid();
    let (mut reused, _dir_a) = engine_over_cgroup_naming(&[pid]);
    let (mut full, _dir_b) = engine_over_cgroup_naming(&[pid]);
    reused.set_enable_candidate_reuse_for_test(true);
    full.set_enable_candidate_reuse_for_test(false);
    // Deterministic admission under load, like the other tick twins.
    reused.scheduler.set_tick_quantum_ns_for_test(u64::MAX);
    full.scheduler.set_tick_quantum_ns_for_test(u64::MAX);
    let mut session_a = ScriptedSession::with_records([], 0);
    let mut session_b = ScriptedSession::with_records([], 0);
    apply_ordinary_batch(&mut reused, &mut session_a, vec![]).unwrap();
    apply_ordinary_batch(&mut full, &mut session_b, vec![]).unwrap();
    assert_eq!(reused.view_table.views.len(), 1);
    assert_eq!(full.view_table.views.len(), 1);

    let reused_calls = reused.apply_knobs.inventory_candidate_calls_for_test;
    let full_calls = full.apply_knobs.inventory_candidate_calls_for_test;
    assert!(reused.request_refresh(pid, None));
    assert!(full.request_refresh(pid, None));
    let outcome_a = apply_ordinary_batch(&mut reused, &mut session_a, vec![]).unwrap();
    let outcome_b = apply_ordinary_batch(&mut full, &mut session_b, vec![]).unwrap();
    assert_eq!(outcome_a.required_complete, outcome_b.required_complete);
    assert_eq!(
        reused.apply_knobs.inventory_candidate_calls_for_test - reused_calls,
        1,
        "a stable refresh builds only the First candidate"
    );
    assert_eq!(
        full.apply_knobs.inventory_candidate_calls_for_test - full_calls,
        2,
        "the full twin still builds First and Final"
    );
    assert_eq!(reused.publish.plan, full.publish.plan, "reuse commits the identical plan");
    assert_eq!(
        reused.publish.modules, full.publish.modules,
        "reuse commits identical modules"
    );
    assert_eq!(
        reused.publish.counters.object_skips, full.publish.counters.object_skips,
        "reuse records identical skips"
    );
    assert_eq!(reused.view_table.views.len(), full.view_table.views.len());
    child.close();
}

/// A tick whose inputs move between the First build and the Final build
/// (here: the named process exits, so the rescan/removed sets differ)
/// must not reuse: both builds run, exactly as without the feature.
#[test]
fn changed_inputs_between_builds_disable_candidate_reuse() {
    let child = spawn_sleep();
    let pid = child.pid();
    let (mut engine, _dir) = engine_over_cgroup_naming(&[pid]);
    // Pin the wall tick quantum like the other tick twins: the call counts
    // below measure rebuild logic, not scheduler wall time under load.
    engine.scheduler.set_tick_quantum_ns_for_test(u64::MAX);
    engine.set_enable_candidate_reuse_for_test(true);
    let mut session = ScriptedSession::with_records([], 0);
    apply_ordinary_batch(&mut engine, &mut session, vec![]).unwrap();
    assert_eq!(engine.view_table.views.len(), 1);
    let calls = engine.apply_knobs.inventory_candidate_calls_for_test;
    child.close();

    apply_ordinary_batch(&mut engine, &mut session, vec![]).unwrap();
    assert_eq!(engine.view_table.views.len(), 0, "the departed view is removed");
    assert_eq!(
        engine.apply_knobs.inventory_candidate_calls_for_test - calls,
        2,
        "a departing view rebuilds First and Final"
    );
}

/// A `check_unchanged` latch staged between the First build and the
/// Final build (a between-builds check seeing a changed provider file
/// while the tick is otherwise stable) must disable reuse: the First
/// candidate cloned clean pins, so reusing it would drop the latch and
/// commit clean pins on unproven identity. Both twins latch
/// identically; the reuse engine must take the full path and commit
/// the same latched pins as the full twin.
#[test]
fn between_builds_pinned_latch_disables_candidate_reuse() {
    let child = spawn_sleep();
    let pid = child.pid();
    let (mut reused, _dir_a) = engine_over_cgroup_naming(&[pid]);
    let (mut full, _dir_b) = engine_over_cgroup_naming(&[pid]);
    reused.set_enable_candidate_reuse_for_test(true);
    full.set_enable_candidate_reuse_for_test(false);
    reused.scheduler.set_tick_quantum_ns_for_test(u64::MAX);
    full.scheduler.set_tick_quantum_ns_for_test(u64::MAX);
    let mut session_a = ScriptedSession::with_records([], 0);
    let mut session_b = ScriptedSession::with_records([], 0);
    apply_ordinary_batch(&mut reused, &mut session_a, vec![]).unwrap();
    apply_ordinary_batch(&mut full, &mut session_b, vec![]).unwrap();
    assert_eq!(reused.view_table.views.len(), 1);
    assert_eq!(full.view_table.views.len(), 1);
    assert!(
        !reused.publish.pinned.provider_changed() && !full.publish.pinned.provider_changed(),
        "the first tick commits clean pins"
    );

    // Stage an identical between-builds latch on both engines: the next
    // tick's First build clones clean pins, then the latch fires before
    // the Final build, exactly as a between-builds detection would.
    reused.set_latch_pinned_changed_between_builds_for_test(true);
    full.set_latch_pinned_changed_between_builds_for_test(true);
    let reused_calls = reused.apply_knobs.inventory_candidate_calls_for_test;
    let full_calls = full.apply_knobs.inventory_candidate_calls_for_test;
    assert!(reused.request_refresh(pid, None));
    assert!(full.request_refresh(pid, None));
    apply_ordinary_batch(&mut reused, &mut session_a, vec![]).unwrap();
    apply_ordinary_batch(&mut full, &mut session_b, vec![]).unwrap();
    assert_eq!(
        reused.apply_knobs.inventory_candidate_calls_for_test - reused_calls,
        2,
        "a between-builds latch rebuilds First and Final"
    );
    assert_eq!(
        full.apply_knobs.inventory_candidate_calls_for_test - full_calls,
        2,
        "the full twin still builds First and Final"
    );
    assert!(
        reused.publish.pinned.provider_changed(),
        "reuse commits the latched pins, not the clean First clone"
    );
    assert!(
        full.publish.pinned.provider_changed(),
        "the full twin commits the latched pins"
    );
    child.close();
}

/// Property twin (oracle = full rebuild): twin engines driven through
/// the same seeded random delta sequence — spawn a sleeper, kill one,
/// refresh a live pid, empty tick — must commit identical plans,
/// modules and skips after every batch, while the reuse engine never
/// builds more candidates than the full engine. The generator is a
/// fixed-seed xorshift; each seed runs the same ops on both engines.
#[test]
fn candidate_reuse_matches_full_rebuild_over_random_delta_sequences() {
    fn xorshift(state: &mut u64) -> u64 {
        let mut x = *state;
        x ^= x << 13;
        x ^= x >> 7;
        x ^= x << 17;
        *state = x;
        x
    }
    for seed in [0x1234_5678_9abc_def1u64, 0x0fed_cba9_8765_4321, 7] {
        let mut state = seed;
        // Four in-scope sleepers up front: the first batch admits all of
        // them, later steps refresh or remove them in random order.
        let mut children: Vec<ParkedSleep> = (0..4).map(|_| spawn_sleep()).collect();
        let pids: Vec<u32> = children.iter().map(|child| child.pid()).collect();
        let (mut reused, _dir_a) = engine_over_cgroup_naming(&pids);
        let (mut full, _dir_b) = engine_over_cgroup_naming(&pids);
        reused.set_enable_candidate_reuse_for_test(true);
        full.set_enable_candidate_reuse_for_test(false);
        reused.scheduler.set_tick_quantum_ns_for_test(u64::MAX);
        full.scheduler.set_tick_quantum_ns_for_test(u64::MAX);
        let mut session_a = ScriptedSession::with_records([], 0);
        let mut session_b = ScriptedSession::with_records([], 0);
        apply_ordinary_batch(&mut reused, &mut session_a, vec![]).unwrap();
        apply_ordinary_batch(&mut full, &mut session_b, vec![]).unwrap();
        assert_eq!(reused.view_table.views.len(), full.view_table.views.len());
        for step in 0..10 {
            match xorshift(&mut state) % 3 {
                0 if children.len() > 1 => {
                    let index = 1 + (xorshift(&mut state) as usize) % (children.len() - 1);
                    children.remove(index).close();
                }
                1 => {
                    let pid = children[(xorshift(&mut state) as usize) % children.len()].pid();
                    reused.request_refresh(pid, None);
                    full.request_refresh(pid, None);
                }
                _ => {}
            }
            apply_ordinary_batch(&mut reused, &mut session_a, vec![]).unwrap();
            apply_ordinary_batch(&mut full, &mut session_b, vec![]).unwrap();
            assert_eq!(
                reused.publish.plan, full.publish.plan,
                "seed {seed:#x} step {step}: plans diverge"
            );
            assert_eq!(
                reused.publish.modules, full.publish.modules,
                "seed {seed:#x} step {step}: modules diverge"
            );
            assert_eq!(
                reused.publish.counters.object_skips, full.publish.counters.object_skips,
                "seed {seed:#x} step {step}: skips diverge"
            );
            assert_eq!(
                reused.view_table.views.len(),
                full.view_table.views.len(),
                "seed {seed:#x} step {step}: views diverge"
            );
            assert!(
                reused.apply_knobs.inventory_candidate_calls_for_test
                    <= full.apply_knobs.inventory_candidate_calls_for_test,
                "seed {seed:#x} step {step}: reuse built more candidates than full"
            );
        }
        for child in children {
            child.close();
        }
    }
}

/// P1-5 real-bail twin: a genuine `resolve_merge_inputs` invariant
/// (manifest history lost its ordinals) drops the pass with a gap
/// instead of aborting, keeping earlier data.
#[test]
fn real_merge_ordinal_mismatch_drops_pass_with_gap() {
    let child = ParkedSleep::spawn_parked(std::process::Command::new("sleep").arg("600"));

    let pid = child.pid();
    let (mut engine, _dir) = engine_over_cgroup_naming(&[pid]);
    let mut session = ScriptedSession::with_records([], 0);
    apply_ordinary_batch(&mut engine, &mut session, vec![]).unwrap();
    assert_eq!(engine.view_table.views.len(), 1);
    engine.inputs.manifest_ordinals.push(999);
    assert!(engine.request_refresh(pid, None));
    let outcome = apply_ordinary_batch(&mut engine, &mut session, vec![])
        .expect("a real invariant still returns Ok");
    assert!(!outcome.required_complete);
    assert_eq!(engine.view_table.views.len(), 1);
    assert_eq!(engine.view_table.views[0].pid(), pid);
    assert!(
        engine.publish.counters.object_skips.iter().any(|skip| {
            skip.reason.contains("dropped")
                && (skip.reason.contains("ordinals") || skip.reason.contains("manifest history"))
        }),
        "a counted named gap records the real dropped pass: {:?}",
        engine.publish.counters.object_skips
    );
    child.close();
}

/// A planned-module pin lost on committed state degrades only that
/// module: each tail still publishes the other modules plus one
/// named gap for the missing rows. The publication revision advances
/// on both tails — nothing freezes while the pin is gone. Fails while
/// a pin loss drops the whole tail.
#[test]
fn tails_with_missing_module_pin_publish_others_plus_gap() {
    // Two providers stay distinct objects through one shared pin set.
    let raw_a = overlay_module(overlay_key(86));
    let raw_b = overlay_module(overlay_key(87));
    let dir = tempfile::tempdir().expect("backing dir");
    let mut pins = overlay_pins(&[(raw_a.key, OVERLAY_SHA, 1)]);
    overlay_reback(&mut pins, &overlay_backing_file(&dir, "a.so"));
    let mut pins_b = overlay_pins(&[(raw_b.key, OVERLAY_SHA, 2)]);
    overlay_reback(&mut pins_b, &overlay_backing_file(&dir, "b.so"));
    assert!(pins.absorb(pins_b).is_empty());
    pins.prove_scanned_entries_for_test(&[raw_a.clone(), raw_b.clone()]);
    let (modules, skipped) = bind_scanned_modules(&[raw_a, raw_b], &mut pins);
    assert!(skipped.is_empty(), "{skipped:?}");
    assert_eq!(modules.len(), 2, "both providers reconcile");
    let mut engine = Engine::empty();
    engine.publish.plan = plan::build_from_reconciled_modules(&modules);
    engine.publish.pinned = pins;
    engine.publish.modules = modules;
    engine
        .publish.capture_facts
        .bind_plan_module_ids(&mut engine.publish.plan, &engine.publish.modules, &[], &engine.publish.pinned)
        .unwrap();
    engine.publish_current_capture_facts().unwrap();
    assert_eq!(engine.publish.plan.modules.len(), 2, "both modules planned");
    let victim = engine.publish.plan.modules[0].clone();
    let healthy = engine.publish.plan.modules[1].clone();
    assert_ne!(victim.object, healthy.object, "distinct plan objects");
    // The victim stays planned but unreconciled this batch (a batch
    // with no fresh scan for it): reconciled modules carry fresh pins
    // and still refuse wholesale, which is a separate admission site.
    engine.publish.pinned.remove_pin_for_test(victim.object);
    engine.publish.modules.clear();
    for tail in 1..=2 {
        engine.mark_partial("degraded tail dirties", "a new input must publish");
        let published_before = engine.publish.published_facts_revision;
        engine.publish_batch_tail(false).unwrap();
        assert!(
            engine.publish.published_facts_revision > published_before,
            "tail {tail}: the publication advances instead of freezing"
        );
        let ids: Vec<_> = engine
            .publish.discovery
            .modules
            .iter()
            .map(|module| module.id)
            .collect();
        assert!(
            ids.contains(&healthy.id),
            "tail {tail}: the healthy module publishes: {ids:?}"
        );
        assert!(
            ids.contains(&victim.id),
            "tail {tail}: the pinless module keeps its last-known rows, gapped: {ids:?}"
        );
        let expected = format!(
            "planned object '{}' lost its comparable pin before evidence rendered; its calls are unattributed",
            victim.path
        );
        let gaps: Vec<(&str, &str)> = engine
            .publish.capture_facts
            .history
            .losses
            .values()
            .filter(|loss| {
                loss.reason.contains(&victim.path)
                    && loss.reason.contains("lost its comparable pin")
            })
            .map(|loss| (loss.subject.as_str(), loss.reason.as_str()))
            .collect();
        assert_eq!(
            gaps,
            vec![("planned provider object", expected.as_str())],
            "tail {tail}: one named gap for the missing rows"
        );
    }
}

/// Two providers committed and published with live views; the first
/// one's pin is then lost on committed state while nothing rescans
/// it this batch. Returns the engine plus victim and healthy plan
/// objects and the victim's reconciled module.
fn committed_two_provider_engine_with_pin_loss()
-> (Engine, PinnedObjectId, PinnedObjectId, ReconciledModule) {
    let raw_a = overlay_module(overlay_key(86));
    let raw_b = overlay_module(overlay_key(87));
    let view_a = raw_a.view;
    let view_b = raw_b.view;
    let dir = tempfile::tempdir().expect("backing dir");
    let backing_a = overlay_backing_file(&dir, "a.so");
    let backing_b = overlay_backing_file(&dir, "b.so");
    let mut pins = overlay_pins(&[(raw_a.key, OVERLAY_SHA, 1)]);
    overlay_reback(&mut pins, &backing_a);
    let mut pins_b = overlay_pins(&[(raw_b.key, OVERLAY_SHA, 2)]);
    overlay_reback(&mut pins_b, &backing_b);
    record_scan_ownership(&mut pins, view_a, raw_a.key, OVERLAY_PATH);
    record_scan_ownership(&mut pins_b, view_b, raw_b.key, OVERLAY_PATH);
    assert!(pins.absorb(pins_b).is_empty());
    pins.prove_scanned_entries_for_test(&[raw_a.clone(), raw_b.clone()]);
    let (modules, skipped) = bind_scanned_modules(&[raw_a, raw_b], &mut pins);
    assert!(skipped.is_empty(), "{skipped:?}");
    assert_eq!(modules.len(), 2, "both providers reconcile");
    let mut engine = Engine::empty();
    engine
        .view_table.views
        .push(ProcessView::open(view_a, std::process::id()).unwrap());
    engine
        .view_table.views
        .push(ProcessView::open(view_b, std::process::id()).unwrap());
    engine.publish.plan = plan::build_from_reconciled_modules(&modules);
    engine.publish.pinned = pins;
    engine.publish.modules = modules;
    engine
        .publish.capture_facts
        .bind_plan_module_ids(&mut engine.publish.plan, &engine.publish.modules, &[], &engine.publish.pinned)
        .unwrap();
    engine.publish_current_capture_facts().unwrap();
    assert_eq!(engine.publish.plan.modules.len(), 2, "both modules planned");
    let victim = engine.publish.plan.modules[0].object;
    let healthy = engine.publish.plan.modules[1].object;
    assert_ne!(victim, healthy, "distinct plan objects");
    let victim_reconciled = engine.publish.modules[0].clone();
    engine.publish.pinned.remove_pin_for_test(victim);
    engine.publish.modules.clear();
    (engine, victim, healthy, victim_reconciled)
}

/// Candidate construction with a pinless committed-plan module
/// builds instead of bailing: the victim leaves the candidate plan
/// with one exact omission gap while nothing fresh is unproven.
/// Fails while construction refuses the whole candidate on plan
/// staleness.
#[test]
fn candidate_build_succeeds_with_pinless_plan_module() {
    let (mut engine, victim, healthy, _) = committed_two_provider_engine_with_pin_loss();
    // The healthy provider rescans fresh; the victim stays committed
    // but unscanned with its pin lost.
    let raw_b = overlay_module(overlay_key(87));
    let candidate = engine
        .live_candidate(engine.publish.pinned.clone(), vec![raw_b], Vec::new())
        .expect("construction admits the degraded candidate");
    assert!(
        candidate.pinned.summary(victim).is_none(),
        "the victim stays pinless in the candidate"
    );
    assert!(
        candidate.pinned.summary(healthy).is_some(),
        "the healthy pin stays"
    );
    assert!(
        !candidate.plan.modules.iter().any(|m| m.object == victim),
        "the victim leaves the candidate plan"
    );
    assert!(
        candidate.plan.modules.iter().any(|m| m.object == healthy),
        "the healthy module stays planned"
    );
    for op in candidate
        .delta
        .new
        .iter()
        .chain(candidate.delta.replace.iter())
    {
        assert!(
            candidate.pinned.summary(op.object).is_some(),
            "every mutation op carries an exact pin"
        );
    }
    let victim_module = engine
        .publish.plan
        .modules
        .iter()
        .find(|m| m.object == victim)
        .expect("the victim stays planned");
    assert!(
        !candidate
            .pinned
            .raw_owner_views(&victim_module.key)
            .is_empty(),
        "pin loss keeps the raw view link for the live owner"
    );
    let victim_path = engine.publish.plan.modules[0].path.clone();
    let expected = format!(
        "planned object '{}' lost its comparable pin before evidence rendered; its calls are unattributed",
        victim_path
    );
    let gaps: Vec<(&str, &str)> = engine
        .publish.capture_facts
        .history
        .losses
        .values()
        .filter(|loss| loss.reason.contains("lost its comparable pin"))
        .map(|loss| (loss.subject.as_str(), loss.reason.as_str()))
        .collect();
    assert_eq!(
        gaps,
        vec![("planned provider object", expected.as_str())],
        "one exact gap names the omitted victim"
    );
}
