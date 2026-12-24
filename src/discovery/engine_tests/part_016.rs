
#[test]
fn mixed_refresh_batch_does_not_settle_new_leader_until_next_outer_batch() {
    let view = ProcessView::open(ProcessViewId::for_test(30), std::process::id()).unwrap();
    let mut leader: DiscoveryRecord = unsafe { std::mem::zeroed() };
    leader.kind = DISCOVERY_KIND_LEADER_EXIT;
    leader.pid_tgid = u64::from(view.pid()) << 32;
    leader.hook_ts_ns = view.admitted_ns();
    let mut exec = leader;
    exec.kind = DISCOVERY_KIND_EXEC;
    let mut engine = Engine::empty();
    engine.view_table.views.push(view);
    let mut session = ScriptedSession::default();

    apply_ordinary_batch(&mut engine, &mut session, vec![leader, exec])
        .expect("mixed refresh batch remains processable");
    assert_eq!(engine.leader_exit.task_uprobe_link_losses, 0);
    assert!(
        engine
            .leader_exit.pending_leader_exit_views
            .contains(&ProcessViewId::for_test(30))
    );

    apply_ordinary_batch(&mut engine, &mut session, Vec::new())
        .expect("the next outer batch settles the retained assessment");
    assert_eq!(engine.leader_exit.task_uprobe_link_losses, 1);
    assert!(engine.leader_exit.pending_leader_exit_views.is_empty());
}

#[test]
fn named_pid_link_loss_continues_with_retained_view_and_partial_evidence() {
    let view = ProcessView::open(ProcessViewId::for_test(28), std::process::id()).unwrap();
    let mut record: DiscoveryRecord = unsafe { std::mem::zeroed() };
    record.kind = DISCOVERY_KIND_LEADER_EXIT;
    record.pid_tgid = u64::from(view.pid()) << 32;
    record.hook_ts_ns = view.admitted_ns();
    let mut engine = Engine::empty();
    engine.inputs.scope = Scope::Pid(view.pid());
    engine.view_table.views.push(view);
    let mut session = ScriptedSession::default();

    apply_ordinary_batch(&mut engine, &mut session, vec![record])
        .expect("a named PID link loss remains a successful batch");
    let outcome = apply_ordinary_batch(&mut engine, &mut session, Vec::new())
        .expect("confirmed link loss does not produce a named-PID fatal error");

    assert!(!outcome.required_complete);
    assert_eq!(engine.capture_facts().task_uprobe_link_losses(), 1);
    assert!(
        engine
            .view_table.views
            .iter()
            .any(|candidate| candidate.id() == ProcessViewId::for_test(28))
    );
    assert!(engine.leader_exit.pending_leader_exit_views.is_empty());
}

#[test]
fn retirement_cause_merge_never_downgrades_real_loss() {
    assert_eq!(
        RetirementCause::ExecRefresh.merge(RetirementCause::ExpectedRemoval),
        RetirementCause::ExpectedRemoval
    );
    assert_eq!(
        RetirementCause::ExpectedRemoval.merge(RetirementCause::GenerationLost),
        RetirementCause::GenerationLost
    );
    assert_eq!(
        RetirementCause::GenerationLost.merge(RetirementCause::ExecRefresh),
        RetirementCause::GenerationLost
    );
}

#[test]
fn batch_exit_dominates_exec_before_dead_pin_promotion() {
    let record = |kind, pid, hook_ts_ns| {
        let mut record: DiscoveryRecord = unsafe { std::mem::zeroed() };
        record.kind = kind;
        record.pid_tgid = u64::from(pid) << 32;
        record.hook_ts_ns = hook_ts_ns;
        record
    };
    let child1 = ParkedSleep::spawn_unparked(std::process::Command::new("sleep").arg("600"));

    wait_sleep_child_settled(child1.pid());
    let view = ProcessView::open(ProcessViewId::for_test(18), child1.pid()).unwrap();
    let hook_ts_ns = view.admitted_ns();
    let mut engine = Engine::empty();
    engine.view_table.views.push(view);
    let pid = child1.pid();
    child1.close();

    let mut pending = PendingViewRetirements::new();

    for record in [
        record(DISCOVERY_KIND_EXEC, pid, hook_ts_ns),
        record(DISCOVERY_KIND_LEADER_EXIT, pid, hook_ts_ns),
    ] {
        engine.dispatch_lifecycle_record(&mut ScriptedSession::default(), &record, &mut pending);
    }
    engine.promote_stale_execs(&mut pending);

    assert_eq!(
        pending.get(&ProcessViewId::for_test(18)),
        Some(&RetirementCause::ExpectedRemoval)
    );
    assert!(!engine.refresh_queue.contains_key(&pid));
    assert!(
        engine
            .publish.counters
            .object_skips
            .iter()
            .all(|skip| skip.subject != "live discovery generation")
    );

    // An exec with no exit *record* still gets its matching exit from the
    // stronger authority: the retained original pin. Task 9.2 defect B —
    // the exit record is still in the ring while the pidfd is already
    // readable, and calling that proven exit a lost generation failed
    // `p11scope run` on every short-lived child.
    let child2 = ParkedSleep::spawn_unparked(std::process::Command::new("sleep").arg("600"));

    wait_sleep_child_settled(child2.pid());
    let view = ProcessView::open(ProcessViewId::for_test(19), child2.pid()).unwrap();
    let exec = record(DISCOVERY_KIND_EXEC, child2.pid(), view.admitted_ns());
    let mut engine = Engine::empty();
    engine.view_table.views.push(view);
    child2.close();

    let mut pending = PendingViewRetirements::new();
    engine.dispatch_lifecycle_record(&mut ScriptedSession::default(), &exec, &mut pending);
    engine.promote_stale_execs(&mut pending);
    assert_eq!(
        pending.get(&ProcessViewId::for_test(19)),
        Some(&RetirementCause::ExpectedRemoval),
        "a pin that proves the original exited names the leader-exit transition"
    );
    assert!(
        engine
            .publish.counters
            .object_skips
            .iter()
            .all(|skip| skip.subject != "live discovery generation"),
        "a proven exit is not a loss"
    );

    // E17 midfinal correction: a stale report for a generation that is
    // still running is declined — the pin re-reads Current, so there is no
    // positive evidence of change to record as loss. The deferral is marked
    // and the next pass re-checks.
    let child3 = ParkedSleep::spawn_unparked(std::process::Command::new("sleep").arg("600"));

    wait_sleep_child_settled(child3.pid());
    let view = ProcessView::open(ProcessViewId::for_test(20), child3.pid()).unwrap();
    let mut engine = Engine::empty();
    engine.view_table.views.push(view);
    let mut pending = PendingViewRetirements::new();
    engine.queue_stale_views(&[ProcessViewId::for_test(20)].into_iter().collect(), &mut pending);
    child3.close();

    assert!(
        pending.is_empty(),
        "a contradicted report queues nothing: {pending:?}"
    );
    assert!(
        engine
            .publish.counters
            .object_skips
            .iter()
            .any(|skip| skip.subject == "live discovery generation"
                && skip.reason.contains("contradicted or unprovable")),
        "the deferral is marked PARTIAL: {:?}",
        engine.publish.counters.object_skips
    );
}

/// Task 9.2 defect B, through the real batch route. A named target that
/// exits while live discovery is working on it is an expected removal —
/// the retained pin proves it — and the capture ends the ordinary way.
/// Only the `LEADER_EXIT` record used to say so, and it is still in the
/// ring when the pidfd is already readable, so `p11scope run` on a
/// short-lived child failed with a false `the named process generation
/// changed during live discovery` and discarded the whole capture.
#[test]
fn a_named_target_that_provably_exited_ends_the_capture_rather_than_failing_it() {
    let mut record: DiscoveryRecord = unsafe { std::mem::zeroed() };
    let child = ParkedSleep::spawn_unparked(std::process::Command::new("sleep").arg("600"));

    wait_sleep_child_settled(child.pid());
    let view = ProcessView::open(ProcessViewId::for_test(0), child.pid()).unwrap();
    record.kind = DISCOVERY_KIND_EXEC;
    record.pid_tgid = u64::from(child.pid()) << 32;
    record.hook_ts_ns = view.admitted_ns();
    let mut engine = Engine::empty();
    engine.inputs.scope = Scope::Pid(child.pid());
    engine.view_table.views.push(view);
    child.close();

    let mut session = ScriptedSession::default();
    apply_ordinary_batch(&mut engine, &mut session, vec![record])
        .expect("a named target's provable exit is not a live-discovery failure");

    assert!(
        engine.expected_target_exit(),
        "the capture ends the ordinary way: {:?}",
        engine.publish.counters.object_skips
    );
    assert!(engine.view_table.views.is_empty());
    assert!(
        engine
            .publish.counters
            .object_skips
            .iter()
            .all(|skip| skip.subject != "live discovery generation"),
        "a proven exit is not a lost generation: {:?}",
        engine.publish.counters.object_skips
    );
}

/// run-short: the quiesce batch after a short-lived `run` child exits.
/// The named target's expected removal settled (exit proven, arm set)
/// while its attached loader context was still draining, so the latch
/// has not run. The empty view set is the expected end, not a vanished
/// generation: the batch succeeds, and the latch completes once the
/// loader context drains.
#[test]
fn armed_expected_exit_without_views_is_not_a_lost_generation() {
    let (mut engine, context) = Engine::retiring_loader_context(std::process::id());
    let view = ProcessViewId::for_test(0);
    // Settle the ExpectedRemoval the way process_discovery_records does:
    // the view is gone and its intent consumed, the arm records the
    // proven exit — but the loader ids are still draining.
    engine.view_table.views.clear();
    engine.release_view_id(view);
    engine.retire.retirement_intents.clear();
    engine.view_table.scan_inputs.remove(&view);
    engine.expected_exit.expected_target_exit_pending = Some(view);
    assert!(!engine.expected_target_exit());
    assert!(
        !engine.loader_registry.ids_for_view(view).is_empty(),
        "the latch must still be blocked for this repro"
    );
    let mut session = ScriptedSession::default();
    engine
        .apply_quiesced_discovery(&mut session, Vec::new(), 0)
        .expect("a settled named exit is the expected end, not a lost generation");
    assert!(
        !engine.expected_target_exit(),
        "the latch still waits on the loader ids"
    );
    engine
        .loader_registry
        .tombstone(context)
        .expect("tombstoning the drained loader context");
    engine
        .loader_registry
        .remove(context)
        .expect("draining the loader context");
    engine
        .apply_quiesced_discovery(&mut session, Vec::new(), 0)
        .expect("the draining batch succeeds");
    assert!(
        engine.expected_target_exit(),
        "the latch completes once drainage finishes"
    );
    assert!(engine.view_table.views.is_empty());
}

/// `profile --pid` without `--duration` ends after its target exits even
/// when a retirement cleanup stays queued: once the armed wait runs past
/// the no-progress bound, the latch trips with a named PARTIAL reason and
/// keeps everything collected so far.
#[test]
fn stuck_cleanup_after_target_exit_ends_with_named_partial() {
    let (mut engine, _context) = Engine::retiring_loader_context(std::process::id());
    let view = ProcessViewId::for_test(0);
    // Settle the ExpectedRemoval the way process_discovery_records does:
    // the view is gone and its intent consumed, the arm records the
    // proven exit — but the loader ids stay queued past the bound.
    engine.view_table.views.clear();
    engine.release_view_id(view);
    engine.retire.retirement_intents.clear();
    engine.view_table.scan_inputs.remove(&view);
    engine.arm_expected_target_exit(view);
    assert_eq!(
        engine.expected_exit.expected_target_exit_pending,
        Some(view),
        "the arm records the proven exit behind the Pid-scope gate"
    );
    assert!(
        engine.expected_exit.expected_target_exit_since.is_some(),
        "the arm stamps the no-progress clock"
    );
    engine.expected_exit.expected_target_exit_since = Some(
        std::time::Instant::now()
            - EXPECTED_TARGET_EXIT_NO_PROGRESS_TIMEOUT
            - std::time::Duration::from_secs(1),
    );
    assert!(!engine.expected_target_exit());
    assert!(
        !engine.loader_registry.ids_for_view(view).is_empty(),
        "the latch must still be blocked for this repro"
    );
    let skips_before = engine.publish.counters.object_skips.clone();
    let mut session = ScriptedSession::default();
    engine
        .apply_quiesced_discovery(&mut session, Vec::new(), 0)
        .expect("the trip tick succeeds");
    assert!(
        engine.expected_target_exit(),
        "the profile pass ends once the bound expires: {:?}",
        engine.publish.counters.object_skips
    );
    // The trip adds exactly one named PARTIAL reason and drops nothing.
    assert_eq!(
        engine.publish.counters.object_skips.len(),
        skips_before.len() + 1,
        "one trip reason, nothing dropped or invented: {:?}",
        engine.publish.counters.object_skips
    );
    assert_eq!(
        engine.publish.counters.object_skips[..skips_before.len()],
        skips_before[..],
        "collected skips are kept: {:?}",
        engine.publish.counters.object_skips
    );
    let trip = engine
        .publish.counters
        .object_skips
        .last()
        .expect("the trip reason");
    assert_eq!(trip.subject, "live discovery transaction");
    assert!(
        trip.reason.contains("cleanup was still pending"),
        "the reason names the pending cleanup: {:?}",
        trip.reason
    );
    assert!(
        trip.reason
            .contains("the capture ends with the calls collected so far"),
        "the reason keeps the collected calls: {:?}",
        trip.reason
    );
    // The trip disarms the wait it ends.
    assert!(
        engine.expected_exit.expected_target_exit_pending.is_none(),
        "the trip disarms the wait"
    );
    // The trip projects through the generic skip pipeline to text/JSON.
    let public = render::capture_skipped_out(trip);
    assert_eq!(
        (public.name.as_str(), public.reason.as_str()),
        ("discovery subject", "discovery unavailable"),
        "the trip projects through the generic skip pipeline"
    );
    // Ending the wait neither drains nor forgets the queued cleanup.
    assert!(
        !engine.loader_registry.ids_for_view(view).is_empty(),
        "the queued cleanup is untouched by the trip"
    );
}

/// Twin: a cleanup that keeps draining past the 6 s horizon finishes
/// COMPLETE. Every draining tick resets the no-progress clock, so the
/// bound only trips on a stall with no progress at all — never on a
/// slow drain that is still moving.
#[test]
fn cleanup_that_keeps_progress_past_the_bound_finishes_complete() {
    use scopekit_elf::SymbolFact;

    let (mut engine, first) = Engine::retiring_loader_context(std::process::id());
    let view = ProcessViewId::for_test(0);
    // A second attached loader context on the same view: two drain steps,
    // so one tick can make progress while the wait stays blocked.
    let prepared = engine
        .loader_registry
        .preflight(LoaderContextSpec {
            view,
            loader: PinnedObjectId(10),
            mapping: None,
            hook: SymbolFact {
                virtual_address: 0x2200,
                file_offset: 0x2200,
            },
            state_address: None,
        })
        .expect("a preflighted second loader context");
    let second = engine
        .loader_registry
        .prepare(prepared)
        .expect("a prepared second loader context");
    engine
        .loader_registry
        .mark_attached(second)
        .expect("an attached second loader context");
    assert_eq!(
        engine.loader_registry.ids_for_view(view).len(),
        2,
        "two queued loader ids block the latch"
    );
    engine.view_table.views.clear();
    engine.release_view_id(view);
    engine.retire.retirement_intents.clear();
    engine.view_table.scan_inputs.remove(&view);
    engine.arm_expected_target_exit(view);
    assert_eq!(engine.expected_exit.expected_target_exit_pending, Some(view));
    let mut session = ScriptedSession::default();
    // A full bound window passes, then one loader id clears: progress
    // resets the clock instead of tripping, and the wait stays armed.
    engine.expected_exit.expected_target_exit_since = Some(
        std::time::Instant::now()
            - EXPECTED_TARGET_EXIT_NO_PROGRESS_TIMEOUT
            - std::time::Duration::from_secs(1),
    );
    engine
        .loader_registry
        .tombstone(first)
        .expect("tombstoning the first drained loader context");
    engine
        .loader_registry
        .remove(first)
        .expect("draining the first loader context");
    engine
        .apply_quiesced_discovery(&mut session, Vec::new(), 0)
        .expect("a progressing drain keeps the pass open");
    assert!(
        !engine.expected_target_exit(),
        "a draining tick past the horizon does not trip the bound"
    );
    assert!(
        engine.expected_exit.expected_target_exit_pending.is_some(),
        "the wait stays armed while the drain is still blocked"
    );
    assert!(
        engine
            .expected_exit.expected_target_exit_since
            .expect("the clock stays armed while the wait is pending")
            .elapsed()
            < EXPECTED_TARGET_EXIT_NO_PROGRESS_TIMEOUT,
        "the draining tick reset the no-progress clock"
    );
    // A second full window passes and the last id clears: the ordinary
    // all-clear latches with no trip reason.
    engine.expected_exit.expected_target_exit_since = Some(
        std::time::Instant::now()
            - EXPECTED_TARGET_EXIT_NO_PROGRESS_TIMEOUT
            - std::time::Duration::from_secs(1),
    );
    engine
        .loader_registry
        .tombstone(second)
        .expect("tombstoning the last drained loader context");
    engine
        .loader_registry
        .remove(second)
        .expect("draining the last loader context");
    engine
        .apply_quiesced_discovery(&mut session, Vec::new(), 0)
        .expect("the draining batch succeeds");
    assert!(
        engine.expected_target_exit(),
        "the latch completes once drainage finishes"
    );
    assert!(
        engine
            .publish.counters
            .object_skips
            .iter()
            .all(|skip| !skip.reason.contains("cleanup was still pending")),
        "no trip reason on a drain that kept progressing: {:?}",
        engine.publish.counters.object_skips
    );
}

/// Twin: a cleanup that drains before the bound ends the ordinary way,
/// with no PARTIAL mark.
#[test]
fn cleanup_that_clears_in_time_ends_without_partial() {
    let (mut engine, context) = Engine::retiring_loader_context(std::process::id());
    let view = ProcessViewId::for_test(0);
    engine.view_table.views.clear();
    engine.release_view_id(view);
    engine.retire.retirement_intents.clear();
    engine.view_table.scan_inputs.remove(&view);
    engine.expected_exit.expected_target_exit_pending = Some(view);
    engine.expected_exit.expected_target_exit_since = Some(std::time::Instant::now());
    assert!(!engine.expected_target_exit());
    let mut session = ScriptedSession::default();
    engine
        .apply_quiesced_discovery(&mut session, Vec::new(), 0)
        .expect("a settled named exit is the expected end, not a lost generation");
    assert!(
        !engine.expected_target_exit(),
        "a fresh wait does not trip the bound"
    );
    engine
        .loader_registry
        .tombstone(context)
        .expect("tombstoning the drained loader context");
    engine
        .loader_registry
        .remove(context)
        .expect("draining the loader context");
    engine
        .apply_quiesced_discovery(&mut session, Vec::new(), 0)
        .expect("the draining batch succeeds");
    assert!(
        engine.expected_target_exit(),
        "the latch completes once drainage finishes"
    );
    assert!(
        engine
            .publish.counters
            .object_skips
            .iter()
            .all(|skip| !skip.reason.contains("cleanup was still pending")),
        "no trip reason on the ordinary path: {:?}",
        engine.publish.counters.object_skips
    );
}

/// Twin: the owned `run` settlement latches at once despite stuck pending
/// state, with no trip reason — the bound never marks the `run` path.
#[test]
fn owned_target_reaped_latches_despite_stuck_cleanup() {
    let (mut engine, _context) = Engine::retiring_loader_context(std::process::id());
    let view = ProcessViewId::for_test(0);
    engine.view_table.views.clear();
    engine.release_view_id(view);
    engine.retire.retirement_intents.clear();
    engine.view_table.scan_inputs.remove(&view);
    engine.expected_exit.expected_target_exit_pending = Some(view);
    engine.expected_exit.expected_target_exit_since = Some(
        std::time::Instant::now()
            - EXPECTED_TARGET_EXIT_NO_PROGRESS_TIMEOUT
            - std::time::Duration::from_secs(1),
    );
    engine.note_owned_target_reaped();
    assert!(
        engine.expected_target_exit(),
        "settlement latches without waiting on the drain"
    );
    let mut session = ScriptedSession::default();
    engine
        .apply_quiesced_discovery(&mut session, Vec::new(), 0)
        .expect("the post-settlement tick succeeds");
    assert!(engine.expected_target_exit());
    assert!(
        engine
            .publish.counters
            .object_skips
            .iter()
            .all(|skip| !skip.reason.contains("cleanup was still pending")),
        "the bound never marks the owned path: {:?}",
        engine.publish.counters.object_skips
    );
}

/// Twin: a target that has not exited never arms the wait, so the bound
/// can never end its capture — not even with a stale clock behind it.
#[test]
fn unarmed_target_alive_is_never_ended_by_the_bound() {
    let (mut engine, _owner) = Engine::retiring_loader_context(std::process::id());
    assert!(engine.expected_exit.expected_target_exit_pending.is_none());
    engine.expected_exit.expected_target_exit_since = Some(
        std::time::Instant::now()
            - EXPECTED_TARGET_EXIT_NO_PROGRESS_TIMEOUT
            - std::time::Duration::from_secs(1),
    );
    let mut session = ScriptedSession::default();
    engine
        .apply_quiesced_discovery(&mut session, Vec::new(), 0)
        .expect("ticks succeed while the target lives");
    assert!(
        !engine.expected_target_exit(),
        "no arm, no latch: the live target is untouched"
    );
    assert!(
        engine
            .publish.counters
            .object_skips
            .iter()
            .all(|skip| !skip.reason.contains("cleanup was still pending")),
        "no trip reason without the arm: {:?}",
        engine.publish.counters.object_skips
    );
}

/// Twin: a cleanup that makes one drain step and then stalls still trips.
/// The first draining tick resets the clock; the next stale tick with no
/// further drain ends the wait with the named PARTIAL reason. Kills the
/// deleted-baseline-refresh mutant, which would keep comparing against the
/// stale arm snapshot and reset the clock on every later tick.
#[test]
fn cleanup_that_progresses_then_stalls_still_trips() {
    use scopekit_elf::SymbolFact;

    let (mut engine, first) = Engine::retiring_loader_context(std::process::id());
    let view = ProcessViewId::for_test(0);
    // A second attached loader context on the same view: two drain steps,
    // so one tick can make progress while the wait stays blocked.
    let prepared = engine
        .loader_registry
        .preflight(LoaderContextSpec {
            view,
            loader: PinnedObjectId(10),
            mapping: None,
            hook: SymbolFact {
                virtual_address: 0x2200,
                file_offset: 0x2200,
            },
            state_address: None,
        })
        .expect("a preflighted second loader context");
    let second = engine
        .loader_registry
        .prepare(prepared)
        .expect("a prepared second loader context");
    engine
        .loader_registry
        .mark_attached(second)
        .expect("an attached second loader context");
    assert_eq!(
        engine.loader_registry.ids_for_view(view).len(),
        2,
        "two queued loader ids block the latch"
    );
    engine.view_table.views.clear();
    engine.release_view_id(view);
    engine.retire.retirement_intents.clear();
    engine.view_table.scan_inputs.remove(&view);
    engine.arm_expected_target_exit(view);
    assert_eq!(engine.expected_exit.expected_target_exit_pending, Some(view));
    let skips_before = engine.publish.counters.object_skips.clone();
    let mut session = ScriptedSession::default();
    // One loader id clears: progress resets the clock, the wait stays armed.
    engine
        .loader_registry
        .tombstone(first)
        .expect("tombstoning the first drained loader context");
    engine
        .loader_registry
        .remove(first)
        .expect("draining the first loader context");
    engine
        .apply_quiesced_discovery(&mut session, Vec::new(), 0)
        .expect("a progressing drain keeps the pass open");
    assert!(
        !engine.expected_target_exit(),
        "a draining tick does not trip the bound"
    );
    assert!(
        engine.expected_exit.expected_target_exit_pending.is_some(),
        "the wait stays armed while the drain is still blocked"
    );
    assert!(
        engine
            .expected_exit.expected_target_exit_since
            .expect("the clock stays armed while the wait is pending")
            .elapsed()
            < EXPECTED_TARGET_EXIT_NO_PROGRESS_TIMEOUT,
        "the draining tick reset the no-progress clock"
    );
    // An equal tick with no further drain resets nothing: backdate by a
    // fresh second so a spurious reset would be visible as a forward jump.
    engine.expected_exit.expected_target_exit_since =
        Some(std::time::Instant::now() - std::time::Duration::from_secs(1));
    let since_before_equal = engine
        .expected_exit.expected_target_exit_since
        .expect("the clock stays armed while the wait is pending");
    engine
        .apply_quiesced_discovery(&mut session, Vec::new(), 0)
        .expect("an equal tick keeps the pass open");
    assert!(
        !engine.expected_target_exit(),
        "a fresh equal tick does not trip the bound"
    );
    assert_eq!(
        engine.expected_exit.expected_target_exit_since,
        Some(since_before_equal),
        "an equal tick does not reset the no-progress clock"
    );
    // A full bound window passes with no further drain: the stall trips.
    engine.expected_exit.expected_target_exit_since = Some(
        std::time::Instant::now()
            - EXPECTED_TARGET_EXIT_NO_PROGRESS_TIMEOUT
            - std::time::Duration::from_secs(1),
    );
    engine
        .apply_quiesced_discovery(&mut session, Vec::new(), 0)
        .expect("the trip tick succeeds");
    assert!(
        engine.expected_target_exit(),
        "progress then stall still trips: {:?}",
        engine.publish.counters.object_skips
    );
    assert!(
        engine.expected_exit.expected_target_exit_pending.is_none(),
        "the trip disarms the wait"
    );
    assert_eq!(
        engine.publish.counters.object_skips.len(),
        skips_before.len() + 1,
        "one trip reason, nothing dropped or invented: {:?}",
        engine.publish.counters.object_skips
    );
    let trip = engine
        .publish.counters
        .object_skips
        .last()
        .expect("the trip reason");
    assert_eq!(trip.subject, "live discovery transaction");
    assert!(
        trip.reason.contains("cleanup was still pending"),
        "the reason names the pending cleanup: {:?}",
        trip.reason
    );
    assert!(
        trip.reason
            .contains("the capture ends with the calls collected so far"),
        "the reason keeps the collected calls: {:?}",
        trip.reason
    );
    assert!(
        !engine.loader_registry.ids_for_view(view).is_empty(),
        "the queued cleanup is untouched by the trip"
    );
}

/// Twin: an out-and-back cycle with no net drain still trips. Growth to B
/// is not progress; the return to A only reaches the low-water mark, so it
/// is not progress either. The stale return leg trips instead of resetting
/// the clock once per cycle.
#[test]
fn cleanup_cycle_without_net_drain_still_trips() {
    use scopekit_elf::SymbolFact;

    let (mut engine, _first) = Engine::retiring_loader_context(std::process::id());
    let view = ProcessViewId::for_test(0);
    assert_eq!(
        engine.loader_registry.ids_for_view(view).len(),
        1,
        "one queued loader id blocks the latch"
    );
    engine.view_table.views.clear();
    engine.release_view_id(view);
    engine.retire.retirement_intents.clear();
    engine.view_table.scan_inputs.remove(&view);
    engine.arm_expected_target_exit(view);
    assert_eq!(engine.expected_exit.expected_target_exit_pending, Some(view));
    let arm_since = engine
        .expected_exit.expected_target_exit_since
        .expect("the arm stamps the no-progress clock");
    let skips_before = engine.publish.counters.object_skips.clone();
    let mut session = ScriptedSession::default();
    // Grow to B: a second attached loader context. Growth alone is not
    // progress and resets nothing.
    let prepared = engine
        .loader_registry
        .preflight(LoaderContextSpec {
            view,
            loader: PinnedObjectId(10),
            mapping: None,
            hook: SymbolFact {
                virtual_address: 0x2200,
                file_offset: 0x2200,
            },
            state_address: None,
        })
        .expect("a preflighted second loader context");
    let second = engine
        .loader_registry
        .prepare(prepared)
        .expect("a prepared second loader context");
    engine
        .loader_registry
        .mark_attached(second)
        .expect("an attached second loader context");
    assert_eq!(
        engine.loader_registry.ids_for_view(view).len(),
        2,
        "growth to two queued loader ids"
    );
    engine
        .apply_quiesced_discovery(&mut session, Vec::new(), 0)
        .expect("a growth tick keeps the pass open");
    assert!(
        !engine.expected_target_exit(),
        "growth alone does not trip the bound"
    );
    assert_eq!(
        engine.expected_exit.expected_target_exit_since,
        Some(arm_since),
        "growth alone does not reset the no-progress clock"
    );
    // Backdate past the bound, then return to A. The return only reaches
    // the low-water mark, so the stale tick trips.
    engine.expected_exit.expected_target_exit_since = Some(
        std::time::Instant::now()
            - EXPECTED_TARGET_EXIT_NO_PROGRESS_TIMEOUT
            - std::time::Duration::from_secs(1),
    );
    engine
        .loader_registry
        .tombstone(second)
        .expect("tombstoning the returned loader context");
    engine
        .loader_registry
        .remove(second)
        .expect("returning to one queued loader id");
    engine
        .apply_quiesced_discovery(&mut session, Vec::new(), 0)
        .expect("the trip tick succeeds");
    assert!(
        engine.expected_target_exit(),
        "a cycle with no net drain still trips: {:?}",
        engine.publish.counters.object_skips
    );
    assert!(
        engine.expected_exit.expected_target_exit_pending.is_none(),
        "the trip disarms the wait"
    );
    assert_eq!(
        engine.publish.counters.object_skips.len(),
        skips_before.len() + 1,
        "one trip reason, nothing dropped or invented: {:?}",
        engine.publish.counters.object_skips
    );
    let trip = engine
        .publish.counters
        .object_skips
        .last()
        .expect("the trip reason");
    assert_eq!(trip.subject, "live discovery transaction");
    assert!(
        trip.reason.contains("cleanup was still pending"),
        "the reason names the pending cleanup: {:?}",
        trip.reason
    );
    assert!(
        !engine.loader_registry.ids_for_view(view).is_empty(),
        "the queued cleanup is untouched by the trip"
    );
}
