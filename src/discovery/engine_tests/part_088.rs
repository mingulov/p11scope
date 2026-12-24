
/// H5 rotation: one bounded snapshot rotation per held head. Two low-ID
/// live selections fail honestly (real rescan attempts, retained with
/// serials and ages), an absent snapshot entry is skipped without an
/// attempt, and a higher real provider then completes with a genuine
/// rescan, rearm and publication. Every real attempt advances once; the
/// absent scheduler cursor stays absent and H1 fairness accounting is
/// untouched throughout. A consumed renewal after the older completion
/// keeps its newer serial while retries renew nothing.
#[test]
fn pressure_attempt_rotation_is_finite_and_keeps_serials() {
    let (mut fixture, mut engine, _armed, _record, mut session) = armed_seed_route(1);
    engine.frame.frame_work_budget_ns = u64::MAX;
    let pid = engine.view_table.views[0].pid();
    // Four live provider views with no loader contexts. Roles follow sorted
    // pid order, so the test never assumes how the host allocates pids.
    let mut peers: Vec<u32> = (0..4).map(|_| fixture.spawn_peer()).collect();
    peers.sort_unstable();
    let (fail_a, fail_b, absent, success) = (peers[0], peers[1], peers[2], peers[3]);
    for (index, peer) in peers.iter().enumerate() {
        engine
            .view_table.views
            .push(ProcessView::open(ProcessViewId::for_test(1 + index as u32), *peer).unwrap());
    }
    engine.view_table.ids.set_next(5);
    assert!(engine.request_refresh_consumed(pid, Some(1_000)));
    assert!(engine.request_refresh_consumed(fail_a, Some(1_100)));
    assert!(engine.request_refresh_consumed(fail_b, Some(1_200)));
    assert!(engine.request_refresh_consumed(absent, Some(1_300)));
    assert!(engine.request_refresh_consumed(success, Some(1_400)));
    for offset in 0..251u32 {
        assert!(
            engine
                .request_refresh_consumed(FAKE_PID_FLOOR + offset, Some(2_000 + u64::from(offset)))
        );
    }
    assert_eq!(engine.refresh_queue.len(), MAX_PENDING_REFRESH);
    let fail_a_before = engine.refresh_queue[&fail_a].clone();
    let fail_b_before = engine.refresh_queue[&fail_b].clone();
    let pid_before = engine.refresh_queue[&pid].clone();
    let success_serial_before = engine.refresh_queue[&success].serial;
    // Absent cursor: no ordinary tick ever ran, so H1 fairness starts
    // untouched; the episode must neither need nor move it.
    assert_eq!(engine.scheduler.cursor_for_test(), None);
    let under_cap_before = engine.scheduler.under_cap_ticks_for_test();
    let over_cap_before = engine.scheduler.over_cap_passes();
    let new_order_before = engine.scheduler.new_view_order(&[3, 5, 7]);
    let retained_order_before = engine.scheduler.retained_view_order(&[3, 5, 7]);
    let alternation_before = engine.scheduler.newcomers_first(true, true);
    let scans_before = engine.turnover.deep_scans;
    let arms_before = engine.loader_arms();
    let head_pid = 6_000_000u32;
    let mut records: Vec<QueuedDiscoveryRecord> = std::iter::once(head_pid)
        .chain((0..251u32).map(|offset| FAKE_PID_FLOOR + offset))
        .map(refresh_exec)
        .collect();
    let mut collect = Engine::collect_discovery_records;
    let fairness_untouched = |engine: &Engine| {
        assert_eq!(engine.scheduler.cursor_for_test(), None);
        assert_eq!(
            engine.scheduler.under_cap_ticks_for_test(),
            under_cap_before,
            "rotation consumes no under-cap tick"
        );
        assert_eq!(
            engine.scheduler.over_cap_passes(),
            over_cap_before,
            "rotation consumes no over-cap pass"
        );
        assert_eq!(
            engine.scheduler.new_view_order(&[3, 5, 7]),
            new_order_before
        );
        assert_eq!(
            engine.scheduler.retained_view_order(&[3, 5, 7]),
            retained_order_before
        );
        assert_eq!(
            engine.scheduler.newcomers_first(true, true),
            alternation_before,
            "rotation preserves the H1 scan-class alternation"
        );
    };
    // First opportunity: the lowest live selection rescans honestly, then
    // its candidate preflight refuses and the request is retained.
    session.refuse_preflights([true]);
    engine
        .process_discovery_records(
            &mut session,
            &mut records,
            &mut PendingViewRetirements::new(),
            &mut true,
            &mut collect,
            &mut PauseClosure::new(true),
        )
        .expect("pressure service keeps the batch alive");
    assert!(records.is_empty(), "the first opportunity parks everything");
    assert_eq!(engine.pressure.pressure_service_passes, 1);
    assert_eq!(
        engine.pressure.pressure_attempts, 1,
        "the failed low-ID rescan is a real attempt"
    );
    assert_eq!(
        engine.turnover.deep_scans,
        scans_before + 1,
        "exactly the selected rescan ran"
    );
    assert_eq!(engine.intake.discovery_truncated, 0, "rotation refuses nothing");
    assert!(
        !engine.refresh_queue.contains_key(&head_pid),
        "the head waits parked while rotation continues"
    );
    assert_eq!(
        engine.refresh_queue.get(&fail_a),
        Some(&fail_a_before),
        "the failed selection keeps its serial and age"
    );
    assert_eq!(
        engine
            .pressure.pressure_episode
            .as_ref()
            .map(|episode| episode.ruled_out.clone()),
        Some(BTreeSet::from([fail_a])),
        "one rotation rules out exactly the failed entry"
    );
    fairness_untouched(&engine);
    // Between opportunities the absent entry's request settles elsewhere
    // (a pause-owned batch, which never runs service passes) while a
    // concurrent arrival refills the map: the episode must skip the absent
    // snapshot entry without an attempt and must never select the arrival,
    // which is not in its snapshot.
    engine.refresh_queue.remove_for_test(&absent);
    let newcomer = 7_000_000u32;
    assert!(engine.request_refresh_consumed(newcomer, Some(5_000)));
    let newcomer_before = engine.refresh_queue[&newcomer].clone();
    assert_eq!(engine.refresh_queue.len(), MAX_PENDING_REFRESH);
    // Second opportunity: the absent entry is skipped and the next low-ID
    // selection fails the same honest way. No indefinite retry of the
    // first failure: it is never reselected.
    let mut records = std::mem::take(&mut engine.intake.pending_discovery_records);
    session.refuse_preflights([true]);
    engine
        .process_discovery_records(
            &mut session,
            &mut records,
            &mut PendingViewRetirements::new(),
            &mut true,
            &mut collect,
            &mut PauseClosure::new(true),
        )
        .expect("the next opportunity continues the rotation");
    assert_eq!(engine.pressure.pressure_service_passes, 2);
    assert_eq!(
        engine.pressure.pressure_attempts, 2,
        "the absent entry advances no attempt"
    );
    assert_eq!(
        engine.turnover.deep_scans,
        scans_before + 2,
        "exactly one rescan per opportunity"
    );
    assert_eq!(
        engine
            .pressure.pressure_episode
            .as_ref()
            .map(|episode| episode.ruled_out.clone()),
        Some(BTreeSet::from([fail_a, fail_b])),
        "rotation never reselects a ruled-out entry"
    );
    assert_eq!(
        engine.refresh_queue.get(&fail_b),
        Some(&fail_b_before),
        "the second failure keeps its serial and age"
    );
    assert!(
        !engine.refresh_queue.contains_key(&head_pid),
        "the head still waits for the successful provider"
    );
    fairness_untouched(&engine);
    // Third opportunity: the higher real provider completes with a genuine
    // rescan, rearm and publication, and the head resumes into the slot.
    let mut records = std::mem::take(&mut engine.intake.pending_discovery_records);
    session.refuse_preflights([false, false]);
    engine
        .process_discovery_records(
            &mut session,
            &mut records,
            &mut PendingViewRetirements::new(),
            &mut true,
            &mut collect,
            &mut PauseClosure::new(true),
        )
        .expect("the successful provider frees the head");
    assert_eq!(engine.pressure.pressure_service_passes, 3);
    assert_eq!(
        engine.pressure.pressure_attempts, 3,
        "the successful completion is a real attempt"
    );
    assert_eq!(engine.intake.discovery_truncated, 0, "rotation loses nothing");
    assert!(
        engine.refresh_queue.contains_key(&head_pid),
        "the original head dispatched into the freed slot"
    );
    assert!(
        !engine.refresh_queue.contains_key(&success),
        "the successful provider completed"
    );
    assert!(
        !engine
            .loader_registry
            .ids_for_view(ProcessViewId::for_test(4))
            .is_empty(),
        "the successful provider really rearmed"
    );
    assert!(
        !session.attached_slots.is_empty(),
        "the successful provider really published"
    );
    assert!(
        engine.loader_arms() > arms_before,
        "the successful completion armed its loader"
    );
    assert_eq!(
        engine.refresh_queue.get(&fail_a),
        Some(&fail_a_before),
        "the first failure still keeps its serial and age"
    );
    assert_eq!(
        engine.refresh_queue.get(&fail_b),
        Some(&fail_b_before),
        "the second failure still keeps its serial and age"
    );
    assert_eq!(
        engine.refresh_queue.get(&pid),
        Some(&pid_before),
        "the armed request was never selected"
    );
    assert_eq!(
        engine.refresh_queue.get(&newcomer),
        Some(&newcomer_before),
        "the arrival is not in the snapshot and is never selected"
    );
    assert!(
        engine.intake.pending_discovery_records.is_empty(),
        "the parked prefix fully dispatched"
    );
    assert!(
        engine.pressure.pressure_episode.is_none(),
        "the settled head discards its episode"
    );
    assert!(
        !engine.pressure.pressure_rotation_pending,
        "no rotation outlives its head"
    );
    let mut previous = 0u64;
    for offset in 0..251u32 {
        let request = &engine.refresh_queue[&(FAKE_PID_FLOOR + offset)].clone();
        assert_eq!(
            request.first_seen_ns,
            Some(2_000 + u64::from(offset)),
            "suffix renewals keep their original ages"
        );
        assert!(
            request.serial > previous,
            "suffix renewal serials advance in exact order"
        );
        previous = request.serial;
    }
    fairness_untouched(&engine);
    // Renewal survival: after the episode a later ordinary tick settles
    // stale entries, and then internal retries cannot renew the completed
    // request, while a genuine newer consumed record keeps its newer
    // serial and original age.
    refresh_inventory_once(&mut engine);
    assert_eq!(
        engine.intake.discovery_truncated, 0,
        "the settling tick refuses nothing"
    );
    assert!(engine.request_refresh(success, Some(9_000)));
    let retry_serial = engine.refresh_queue[&success].serial;
    assert!(engine.request_refresh(success, Some(9_001)));
    assert_eq!(
        engine.refresh_queue[&success].serial, retry_serial,
        "a retry of the live request renews nothing"
    );
    let mut renewal = vec![refresh_exec(success)];
    engine
        .process_discovery_records(
            &mut session,
            &mut renewal,
            &mut PendingViewRetirements::new(),
            &mut true,
            &mut collect,
            &mut PauseClosure::new(true),
        )
        .expect("the renewal dispatch keeps the batch alive");
    let renewed = engine.refresh_queue[&success].clone();
    assert!(
        renewed.serial > retry_serial && renewed.serial > success_serial_before,
        "the consumed renewal keeps a newer serial than every older entry"
    );
    assert_eq!(
        renewed.first_seen_ns,
        Some(9_000),
        "the renewal keeps its original age"
    );
    let (mut blocked, _dir) = engine_over_cgroup_naming(&[]);
    blocked.frame.frame_work_budget_ns = u64::MAX;
    for offset in 0..MAX_PENDING_REFRESH as u32 {
        assert!(
            blocked
                .request_refresh_consumed(FAKE_PID_FLOOR + offset, Some(1_000 + u64::from(offset)))
        );
    }
    let mut records: Vec<QueuedDiscoveryRecord> = [6_000_000u32, 6_000_001u32]
        .into_iter()
        .chain((0..MAX_PENDING_REFRESH as u32).map(|offset| FAKE_PID_FLOOR + offset))
        .map(refresh_exec)
        .collect();
    let mut session = ScriptedSession::with_records([], 0);
    let mut collect = Engine::collect_discovery_records;
    blocked
        .process_discovery_records(
            &mut session,
            &mut records,
            &mut PendingViewRetirements::new(),
            &mut true,
            &mut collect,
            &mut PauseClosure::new(true),
        )
        .expect("the all-blocked batch still advances");
    assert_eq!(
        blocked.pressure.pressure_service_passes, 0,
        "all-blocked heads run zero service passes"
    );
    assert_eq!(
        blocked.pressure.pressure_attempts, 0,
        "all-blocked heads attempt nothing"
    );
    assert_eq!(blocked.intake.discovery_truncated, 2);
    assert_eq!(
        blocked
            .publish.counters
            .object_skips
            .iter()
            .filter(|skip| skip.subject == "live discovery refresh"
                && skip.reason == super::REFRESH_QUEUE_DROPPED_REASON)
            .count(),
        1,
        "both all-blocked heads refuse into one deduped dropped row"
    );
}

/// Lane-A capacity (live256 stall), healthy twin: a pressure service pass
/// for a viewless selected pid at a full view cap evicts exactly one
/// exploratory view — never a pending-refresh, shielded, selected, or owner
/// view — admits the selected pid, and completes its request with a genuine
/// rescan, rearm and publication. Without the eviction the pass fails at
/// view allocation and the episode rules every entry out without an attempt
/// while the pending rotation suppresses the reconcile that could free a
/// slot.
#[test]
fn pressure_service_pass_evicts_exploratory_view_to_admit_selected_at_capacity() {
    let (mut fixture, mut engine, _armed, _record, mut session) = armed_seed_route(1);
    engine.frame.frame_work_budget_ns = u64::MAX;
    engine.turnover.max_scan_pids = 2;
    let seed_pid = engine.view_table.views[0].pid();
    let seed_view = engine.view_table.views[0].id();
    let selected = fixture.spawn_peer();
    wait_peer_mapped(selected, "seed-provider.so");
    assert!(
        selected < FAKE_PID_FLOOR && selected != seed_pid,
        "pid-order selection needs the live peer below the fake range"
    );
    // Retarget the pid scope at the viewless selected pid: the selected
    // transaction serves it only when the scope enumerates it.
    engine.inputs.scope = Scope::Pid(selected);
    // The cap filler: a provider-free sleeper, exploratory by construction.
    let sleeper = ParkedSleep::spawn_unparked(std::process::Command::new("sleep").arg("600"));

    wait_sleep_child_settled(sleeper.pid());
    let ambient = sleeper.pid();
    engine
        .view_table.views
        .push(ProcessView::open(ProcessViewId::for_test(1), ambient).unwrap());
    engine.view_table.ids.set_next(2);
    assert_eq!(engine.view_table.views.len(), engine.turnover.max_scan_pids);
    assert!(
        engine.exploratory_evictable(ProcessViewId::for_test(1)),
        "the sleeper starts evictable"
    );
    // Full request map: the live selected request plus fabricated fillers
    // above every real pid.
    assert!(engine.request_refresh_consumed(selected, Some(1_200)));
    for offset in 0..255u32 {
        assert!(
            engine
                .request_refresh_consumed(FAKE_PID_FLOOR + offset, Some(2_000 + u64::from(offset)))
        );
    }
    assert_eq!(engine.refresh_queue.len(), MAX_PENDING_REFRESH);
    // Park a fresh head at the full map: one opportunity must serve the
    // selected request through eviction, admission, rescan and rearm.
    session.refuse_preflights([false, false]);
    let scans_before = engine.turnover.deep_scans;
    let arms_before = engine.loader_arms();
    let mut records = vec![refresh_exec(6_000_000u32)];
    let mut collect = Engine::collect_discovery_records;
    engine
        .process_discovery_records(
            &mut session,
            &mut records,
            &mut PendingViewRetirements::new(),
            &mut true,
            &mut collect,
            &mut PauseClosure::new(true),
        )
        .expect("the pass keeps the batch alive");
    assert!(
        records.is_empty(),
        "the head waits parked while the pass serves"
    );
    assert_eq!(
        engine.pressure.pressure_service_passes, 1,
        "exactly one service pass ran"
    );
    assert_eq!(
        engine.pressure.pressure_attempts, 1,
        "the pass ran a real attempt instead of ruling the viewless selection out"
    );
    assert!(
        !engine.refresh_queue.contains_key(&selected),
        "the pass completes the selected request"
    );
    assert_eq!(
        engine.turnover.exploratory_evictions, 1,
        "the pass evicted exactly one exploratory view"
    );
    assert!(
        !engine.view_table.views.iter().any(|view| view.pid() == ambient),
        "the sleeper view is gone"
    );
    let selected_view = engine
        .view_table.views
        .iter()
        .find(|view| view.pid() == selected)
        .expect("the selected pid is admitted")
        .id();
    assert!(
        !engine
            .loader_registry
            .ids_for_view(selected_view)
            .is_empty(),
        "the completion really rearmed"
    );
    assert!(
        !session.attached_slots.is_empty(),
        "the completion really published"
    );
    assert!(
        engine.turnover.deep_scans > scans_before,
        "the completion really rescanned"
    );
    assert!(
        engine.loader_arms() > arms_before,
        "the completion really armed"
    );
    // The seed obligation survives identical: the eviction touched only the
    // explorer.
    let seed_live = engine
        .view_table.views
        .iter()
        .find(|view| view.id() == seed_view)
        .expect("the seed view survives");
    assert!(seed_live.still_the_same(), "the seed stays live");
    assert!(
        !engine.loader_registry.ids_for_view(seed_view).is_empty(),
        "the seed context survives"
    );
    // The freed slot dispatches the parked head with zero loss.
    assert!(
        engine.intake.pending_discovery_records.is_empty(),
        "no re-park: the slot freed"
    );
    assert!(
        engine.pressure.pressure_episode.is_none(),
        "the episode ends with the freed slot"
    );
    assert!(
        !engine.pressure.pressure_rotation_pending,
        "no rotation outlives the freed slot"
    );
    assert!(
        engine.refresh_queue.contains_key(&6_000_000u32),
        "the head dispatches into the freed slot"
    );
    assert_eq!(
        engine.intake.discovery_truncated, 0,
        "zero loss: no refusal anywhere"
    );
}

/// Lane-A fail-closed twin: with no evictable view at a full cap, the
/// service pass runs only its refusing probationary probe — the probe scan
/// counts as the pass's attempt — then rules the viewless selection out,
/// evicts nothing, and leaves every request, serial, view and arm untouched
/// while the head waits parked. The capacity fix must preserve this when no
/// clean victim exists.
#[test]
fn pressure_service_pass_without_evictable_view_rules_out_after_refusing_probe() {
    let (mut fixture, mut engine, _armed, _record, mut session) = armed_seed_route(1);
    engine.frame.frame_work_budget_ns = u64::MAX;
    // The pass under test must not end because a loaded machine used up the
    // tick's time.
    engine.scheduler.set_tick_quantum_ns_for_test(u64::MAX);
    engine.turnover.max_scan_pids = 2;
    let seed_view = engine.view_table.views[0].id();
    let selected = fixture.spawn_peer();
    wait_peer_mapped(selected, "seed-provider.so");
    assert!(selected < FAKE_PID_FLOOR);
    engine.inputs.scope = Scope::Pid(selected);
    // The cap filler carries scan evidence (dirty), so the classifier never
    // offers it: no victim exists anywhere. Dirty-state surgery, not a
    // helper-attached context: a context that bypassed the candidate
    // pipeline would be healed mid-pass (missing-context rescan and rearm),
    // which is exactly the ambient noise this twin excludes.
    let sleeper = ParkedSleep::spawn_unparked(std::process::Command::new("sleep").arg("600"));

    wait_sleep_child_settled(sleeper.pid());
    let filler = sleeper.pid();
    engine
        .view_table.views
        .push(ProcessView::open(ProcessViewId::for_test(1), filler).unwrap());
    engine.view_table.ids.set_next(2);
    engine.turnover.exploratory_dirty.insert(ProcessViewId::for_test(1));
    assert_eq!(engine.view_table.views.len(), engine.turnover.max_scan_pids);
    assert!(
        !engine.exploratory_evictable(ProcessViewId::for_test(1)),
        "the evidence-holding filler is not evictable"
    );
    assert!(engine.request_refresh_consumed(selected, Some(1_200)));
    for offset in 0..255u32 {
        assert!(
            engine
                .request_refresh_consumed(FAKE_PID_FLOOR + offset, Some(2_000 + u64::from(offset)))
        );
    }
    assert_eq!(engine.refresh_queue.len(), MAX_PENDING_REFRESH);
    let serial_before = engine.refresh_queue[&selected].serial;
    let scans_before = engine.turnover.deep_scans;
    let arms_before = engine.loader_arms();
    session.refuse_preflights([false, false]);
    let mut records = vec![refresh_exec(6_000_000u32)];
    let mut collect = Engine::collect_discovery_records;
    engine
        .process_discovery_records(
            &mut session,
            &mut records,
            &mut PendingViewRetirements::new(),
            &mut true,
            &mut collect,
            &mut PauseClosure::new(true),
        )
        .expect("the ruled-out pass keeps the batch alive");
    assert!(records.is_empty(), "the head waits parked");
    assert_eq!(engine.pressure.pressure_service_passes, 1, "one pass ran");
    assert_eq!(
        engine.pressure.pressure_attempts, 1,
        "the refusing probe scan is the pass's attempt"
    );
    assert_eq!(
        engine.turnover.probationary_completions, 0,
        "a provider found never completes viewlessly"
    );
    assert_eq!(engine.turnover.exploratory_evictions, 0, "nothing evicted");
    assert_eq!(engine.view_table.views.len(), 2, "no view admitted, none removed");
    for view in &engine.view_table.views {
        assert!(view.still_the_same(), "every view stays live");
    }
    assert!(
        !engine.loader_registry.ids_for_view(seed_view).is_empty(),
        "the seed context survives"
    );
    assert_eq!(
        engine.refresh_queue[&selected].serial, serial_before,
        "the ruled-out request keeps its serial"
    );
    assert!(
        engine
            .pressure.pressure_episode
            .as_ref()
            .is_some_and(|episode| episode.ruled_out.contains(&selected)),
        "the unserviceable selection is ruled out"
    );
    assert_eq!(
        engine.turnover.deep_scans,
        scans_before + 1,
        "exactly the refusing probe scanned"
    );
    assert_eq!(engine.loader_arms(), arms_before, "no arm ran");
    assert_eq!(
        engine.intake.pending_discovery_records.len(),
        1,
        "the head re-parks"
    );
    assert!(engine.pressure.pressure_rotation_pending, "rotation continues");
    assert_eq!(engine.intake.discovery_truncated, 0, "ruled out is not refused");
}

/// Lane-A shield twin: the classifier alone would evict the parked head's
/// exploratory view, but the parked-prefix shield forbids it, so a pass with
/// no other victim runs only its refusing probe and evicts nothing.
#[test]
fn pressure_service_pass_never_evicts_parked_head_view() {
    let (mut fixture, mut engine, _armed, _record, mut session) = armed_seed_route(1);
    engine.frame.frame_work_budget_ns = u64::MAX;
    engine.turnover.max_scan_pids = 2;
    let selected = fixture.spawn_peer();
    wait_peer_mapped(selected, "seed-provider.so");
    assert!(selected < FAKE_PID_FLOOR);
    engine.inputs.scope = Scope::Pid(selected);
    // The cap filler is exploratory AND the parked head's own view: only the
    // shield stands between it and eviction.
    let headpeer = ParkedSleep::spawn_unparked(std::process::Command::new("sleep").arg("600"));

    wait_sleep_child_settled(headpeer.pid());
    let head_pid = headpeer.pid();
    assert!(head_pid != selected);
    engine
        .view_table.views
        .push(ProcessView::open(ProcessViewId::for_test(1), head_pid).unwrap());
    engine.view_table.ids.set_next(2);
    assert!(
        engine.exploratory_evictable(ProcessViewId::for_test(1)),
        "the classifier alone would evict the head view"
    );
    assert!(engine.request_refresh_consumed(selected, Some(1_200)));
    for offset in 0..255u32 {
        assert!(
            engine
                .request_refresh_consumed(FAKE_PID_FLOOR + offset, Some(2_000 + u64::from(offset)))
        );
    }
    assert_eq!(engine.refresh_queue.len(), MAX_PENDING_REFRESH);
    // The parked prefix protects the head pid: the shield covers exactly
    // the in-pass window where the classifier is blind to the parked record
    // (it sits in the pass-local prefix, not the pending queue).
    let setup_protection = engine.pressure_protection_for(&[refresh_exec(head_pid)], &[]);
    assert!(
        setup_protection.pids.contains(&head_pid),
        "the parked head is protected"
    );
    session.refuse_preflights([false, false]);
    let mut records = vec![refresh_exec(head_pid)];
    let mut collect = Engine::collect_discovery_records;
    engine
        .process_discovery_records(
            &mut session,
            &mut records,
            &mut PendingViewRetirements::new(),
            &mut true,
            &mut collect,
            &mut PauseClosure::new(true),
        )
        .expect("the shielded pass keeps the batch alive");
    assert_eq!(
        engine.pressure.pressure_service_passes, 1,
        "the matched head parked and ran one pass"
    );
    assert_eq!(
        engine.pressure.pressure_attempts, 1,
        "the shield blocks eviction; the refusing probe is the attempt"
    );
    assert_eq!(
        engine.turnover.probationary_completions, 0,
        "a provider found never completes viewlessly"
    );
    assert_eq!(
        engine.turnover.exploratory_evictions, 0,
        "the shielded view survives"
    );
    // No post-pass classifier check: the re-parked head record sits in the
    // pending queue now, so the queued-record exclusion covers the view in
    // this window by design. The shield covered the in-pass window, where
    // the record was pass-local and the classifier was blind to it.
    let head_live = engine
        .view_table.views
        .iter()
        .find(|view| view.pid() == head_pid)
        .expect("the head view survives");
    assert!(head_live.still_the_same(), "the head stays live");
    assert!(
        engine.refresh_queue.contains_key(&selected),
        "the ruled-out request is retained"
    );
    assert_eq!(
        engine.intake.pending_discovery_records.len(),
        1,
        "the head re-parks"
    );
    assert_eq!(engine.intake.discovery_truncated, 0, "ruled out is not refused");
}

/// Lane-A P3, healthy twin: at a full view cap with no evictable view, an
/// ordinary tick completes a pending provider-free newcomer without
/// admitting any view — a generation-pinned probationary scan proves
/// provider-freedom — instead of deferring it forever. Views, tickets and
/// obligations are untouched; the scan is charged.
#[test]
fn probationary_probe_completes_provider_free_newcomer_at_capacity() {
    let (mut fixture, mut engine, _armed, _record, _session) = armed_seed_route(1);
    engine.frame.frame_work_budget_ns = u64::MAX;
    engine.turnover.max_scan_pids = 2;
    // Dirty-state surgery for the cap filler (see the fail-closed twin):
    // evidence-holding and never evictable, with no helper-attached
    // context that the tick would heal with its own scan.
    let filler = fixture.spawn_peer();
    engine
        .view_table.views
        .push(ProcessView::open(ProcessViewId::for_test(1), filler).unwrap());
    engine.view_table.ids.set_next(2);
    engine.turnover.exploratory_dirty.insert(ProcessViewId::for_test(1));
    let seed_pid = engine.view_table.views[0].pid();
    // Pin the wall tick quantum: the probe pins below measure admission
    // logic, not scheduler wall time under parallel load.
    engine.scheduler.set_tick_quantum_ns_for_test(u64::MAX);
    let head = ParkedSleep::spawn_parked(std::process::Command::new("sleep").arg("600"));
    let head_pid = head.pid();
    // Cgroup scope naming exactly the retained pids plus the viewless
    // newcomer: hermetic enumeration, over-cap ticks, no retirements.
    let dir = tempfile::tempdir().expect("a scope directory");
    let listing = format!("{seed_pid}\n{filler}\n{head_pid}\n");
    std::fs::write(dir.path().join("cgroup.procs"), listing).expect("a cgroup.procs");
    engine.inputs.scope = crate::scope::cgroup(dir.path()).expect("open scope directory");
    engine.inputs.module_hints = vec![fixture._dir.path().join("seed-provider.so")];
    assert_eq!(engine.view_table.views.len(), engine.turnover.max_scan_pids);
    assert!(
        !engine.exploratory_evictable(ProcessViewId::for_test(1)),
        "no victim: the seed is armed, the filler holds evidence"
    );
    assert!(engine.request_refresh_consumed(head_pid, Some(1_200)));
    let scans_before = engine.turnover.deep_scans;
    refresh_inventory_once(&mut engine);
    assert!(
        !engine.refresh_queue.contains_key(&head_pid),
        "the provider-free newcomer completes without a view"
    );
    assert_eq!(engine.view_table.views.len(), 2, "no view admitted, none removed");
    for view in &engine.view_table.views {
        assert!(view.still_the_same(), "every view stays live");
    }
    assert!(
        engine.turnover.deep_scans > scans_before,
        "the probationary scan is charged"
    );
    assert_eq!(
        engine.turnover.probationary_completions, 1,
        "exactly one viewless completion"
    );
    assert_eq!(engine.turnover.exploratory_evictions, 0, "nothing evicted");
    assert_eq!(engine.intake.discovery_truncated, 0, "completion is not loss");
}

/// Lane-A P3, fail-closed twin: the same tick must NOT viewless-complete a
/// pending newcomer whose probationary scan finds a provider — it stays
/// queued for a real view and arm. The probe ran (charged scan) and refused.
#[test]
fn probationary_probe_keeps_provider_bearing_newcomer_queued_at_capacity() {
    let (mut fixture, mut engine, _armed, _record, _session) = armed_seed_route(1);
    engine.frame.frame_work_budget_ns = u64::MAX;
    engine.turnover.max_scan_pids = 2;
    // Pin the wall tick quantum: the probe pins below measure admission
    // logic, not scheduler wall time under parallel load.
    engine.scheduler.set_tick_quantum_ns_for_test(u64::MAX);
    // Dirty-state surgery for the cap filler (see the fail-closed twin).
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
    assert!(engine.request_refresh_consumed(provider, Some(1_200)));
    let scans_before = engine.turnover.deep_scans;
    refresh_inventory_once(&mut engine);
    assert!(
        engine.refresh_queue.contains_key(&provider),
        "the provider-bearing newcomer stays queued for a real view"
    );
    assert!(
        engine.turnover.deep_scans > scans_before,
        "the probe ran and found the provider"
    );
    assert_eq!(
        engine.turnover.probationary_completions, 0,
        "a provider found never completes viewlessly"
    );
    assert_eq!(engine.view_table.views.len(), 2, "no view admitted, none removed");
    assert_eq!(engine.intake.discovery_truncated, 0, "queued is not loss");
}

/// Lane-A P3, cancellation twin: a refused scan proves nothing. With an
/// expired budget the probationary constructor refuses, and the pending
/// provider-free newcomer stays queued for relief. Fail-closed under
/// cancellation: only a complete scan completes viewlessly.
#[test]
fn probationary_probe_refuses_without_a_complete_scan() {
    let (mut fixture, mut engine, _armed, _record, _session) = armed_seed_route(1);
    engine.frame.frame_work_budget_ns = u64::MAX;
    engine.turnover.max_scan_pids = 2;
    // Dirty-state surgery for the cap filler (see the fail-closed twin).
    let filler = fixture.spawn_peer();
    engine
        .view_table.views
        .push(ProcessView::open(ProcessViewId::for_test(1), filler).unwrap());
    engine.view_table.ids.set_next(2);
    engine.turnover.exploratory_dirty.insert(ProcessViewId::for_test(1));
    let seed_pid = engine.view_table.views[0].pid();
    // Pin the wall tick quantum: the probe pins below measure admission
    // logic, not scheduler wall time under parallel load.
    engine.scheduler.set_tick_quantum_ns_for_test(u64::MAX);
    let head = SystemScopeChildGuard::new(
        std::process::Command::new("sleep")
            .arg("600")
            .die_with_parent()
            .spawn()
            .expect("spawn provider-free newcomer"),
    );
    let head_pid = head.pid();
    wait_sleep_child_parked(head_pid);
    let dir = tempfile::tempdir().expect("a scope directory");
    let listing = format!("{seed_pid}\n{filler}\n{head_pid}\n");
    std::fs::write(dir.path().join("cgroup.procs"), listing).expect("a cgroup.procs");
    engine.inputs.scope = crate::scope::cgroup(dir.path()).expect("open scope directory");
    engine.inputs.module_hints = vec![fixture._dir.path().join("seed-provider.so")];
    assert_eq!(engine.view_table.views.len(), engine.turnover.max_scan_pids);
    engine.budget.set_deadline(Some(0));
    assert!(engine.request_refresh_consumed(head_pid, Some(1_200)));
    let scans_before = engine.turnover.deep_scans;
    let io_before = engine.budget.attempted_io_bytes();
    refresh_inventory_once(&mut engine);
    eprintln!(
        "R56 probationary refusal: scans_before={scans_before}, scans_after={}, io={}, stop={:?}, request_retained={}, completions={}",
        engine.turnover.deep_scans,
        engine.budget.attempted_io_bytes(),
        engine.budget.stopped_reason(),
        engine.refresh_queue.contains_key(&head_pid),
        engine.turnover.probationary_completions,
    );
    assert!(
        engine.refresh_queue.contains_key(&head_pid),
        "a refused probe retains the request"
    );
    assert_eq!(
        engine.turnover.deep_scans, scans_before,
        "constructor refusal never reaches the actual deep scan"
    );
    assert_eq!(engine.budget.attempted_io_bytes(), io_before);
    assert_eq!(engine.budget.stopped_reason(), Some(SCAN_DEADLINE_REASON));
    assert_eq!(
        engine.turnover.probationary_completions, 0,
        "refusal never completes viewlessly"
    );
    assert_eq!(engine.view_table.views.len(), 2, "no view admitted, none removed");
}
