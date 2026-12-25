#[test]
fn held_requeue_ignores_never_bound_keys() {
    let mut io = ScriptIo::new(NativeDomainId::mint());
    let mut capture = capture(&io);
    capture.retention.attach_boot_ns = Some(0);
    // A never-bound task's burst holds pin-less.
    io.targets_absent = true;
    io.call(1, 0);
    let held = capture.tick_with(&mut io).unwrap();
    assert!(held.calls().next().is_none());
    assert_eq!(capture.router.pending_len(), 1);
    // The pin arrives, but no binding proves the pin-to-task link (pid
    // reuse, exec): the burst stays held, never scanned under it.
    io.targets_absent = false;
    let unbound = capture.tick_with(&mut io).unwrap();
    assert!(
        unbound.calls().next().is_none(),
        "a never-bound burst is never scanned under a late pin"
    );
    assert_eq!(capture.router.pending_len(), 1);
    assert!(
        capture.work.jobs.is_empty(),
        "no scan job is queued for a never-bound held key"
    );
}
#[test]
fn held_requeue_advances_past_unbound_dud_to_bound_tail() {
    let mut io = ScriptIo::new(NativeDomainId::mint());
    let mut capture = capture(&io);
    capture.retention.attach_boot_ns = Some(0);
    capture.limits.scans = 1;
    prime(&mut capture, &mut io);
    // A never-bound dud (lower token) plus a bound tail (higher token)
    // hold pin-less.
    io.targets_absent = true;
    io.call(99, 0);
    io.semantic_call("C_Sign", 1, 0);
    let held = capture.tick_with(&mut io).unwrap();
    assert!(held.calls().next().is_none());
    assert_eq!(capture.router.pending_len(), 2);
    assert!(capture.work.jobs.is_empty());
    assert_eq!(held.held_requeue_skips[HELD_REQUEUE_SKIP_UNBOUND], 1);
    // Pins still absent: the pass resumes past the dud and names the
    // tail's pin-less wait. The transient wait does not advance the
    // cursor, so the next pass retries the tail.
    let absent = capture.tick_with(&mut io).unwrap();
    assert!(absent.calls().next().is_none());
    assert_eq!(absent.held_requeue_skips[HELD_REQUEUE_SKIP_NO_PIN], 1);
    assert_eq!(absent.held_requeue_skips[HELD_REQUEUE_SKIP_UNBOUND], 0);
    // First pass with pins: the tail (retried past the dud) joins.
    io.targets_absent = false;
    let first = capture.tick_with(&mut io).unwrap();
    let joined: Vec<_> = first.calls().collect();
    assert_eq!(joined.len(), 1);
    assert!(
        matches!(joined[0].route(), Route::Joined(_)),
        "a serviceable tail behind a dud joins once its pin arrives"
    );
    assert_eq!(capture.router.pending_len(), 1);
    assert_eq!(first.held_requeue_skips[HELD_REQUEUE_SKIP_UNBOUND], 0);
    // The dud is still skipped by name on later passes.
    let second = capture.tick_with(&mut io).unwrap();
    assert!(second.calls().next().is_none());
    assert_eq!(capture.router.pending_len(), 1);
    assert_eq!(second.held_requeue_skips[HELD_REQUEUE_SKIP_UNBOUND], 1);
}
#[test]
fn held_requeue_serves_victim_behind_four_duds_at_default_bound() {
    let mut io = ScriptIo::new(NativeDomainId::mint());
    let mut capture = capture(&io);
    capture.retention.attach_boot_ns = Some(0);
    assert_eq!(capture.limits.scans, 4);
    prime(&mut capture, &mut io);
    // Four never-bound duds (lower tokens) plus a bound victim hold
    // pin-less. The cursor is reset to the pass start so the first
    // pass meets the duds before the victim (the adversarial order).
    io.targets_absent = true;
    io.call(10, 0);
    io.call(11, 0);
    io.call(12, 0);
    io.call(13, 0);
    io.semantic_call("C_Sign", 1, 0);
    let held = capture.tick_with(&mut io).unwrap();
    assert!(held.calls().next().is_none());
    assert_eq!(capture.router.pending_len(), 5);
    capture.work.held_requeue_cursor = 0;
    io.targets_absent = false;
    // First pass spends its whole budget on duds; the victim waits.
    let first = capture.tick_with(&mut io).unwrap();
    assert!(first.calls().next().is_none());
    assert_eq!(capture.router.pending_len(), 5);
    assert_eq!(first.held_requeue_skips[HELD_REQUEUE_SKIP_UNBOUND], 4);
    // Second pass resumes past the duds: the victim joins.
    let second = capture.tick_with(&mut io).unwrap();
    let joined: Vec<_> = second.calls().collect();
    assert_eq!(joined.len(), 1);
    assert!(
        matches!(joined[0].route(), Route::Joined(_)),
        "a victim behind a full bound of duds joins on the resume pass"
    );
    assert_eq!(capture.router.pending_len(), 4);
}
#[test]
fn held_requeue_skips_retired_rebound_exec_and_admits_live() {
    let mut io = ScriptIo::new(NativeDomainId::mint());
    let mut capture = capture(&io);
    capture.retention.attach_boot_ns = Some(0);
    // Bind two tasks under distinct pins.
    let pin_a = io.pin.clone();
    let pin_c = Arc::new(PidPin::open(std::process::id()).unwrap());
    io.pin = pin_a.clone();
    io.call(1, 0);
    let primed = capture.tick_with(&mut io).unwrap();
    assert!(matches!(
        primed.calls().next().unwrap().route(),
        Route::Joined(_)
    ));
    io.pin = pin_c.clone();
    io.call(3, 0);
    let primed = capture.tick_with(&mut io).unwrap();
    assert!(matches!(
        primed.calls().next().unwrap().route(),
        Route::Joined(_)
    ));
    assert_eq!(capture.tasks.bindings.len(), 2);
    // A second key of each task holds pin-less, jobless.
    io.targets_absent = true;
    io.semantic_call("C_Sign", 1, 0);
    call_file(&mut io, 3, 1);
    let held = capture.tick_with(&mut io).unwrap();
    assert!(held.calls().next().is_none());
    assert_eq!(capture.router.pending_len(), 2);
    assert!(capture.work.jobs.is_empty());
    // Task 1 exec-rebinds away from its held key: the router retires
    // the old exec image (the held key is never-observed, so it stays
    // pending under the hold) while the cookie stays bound under the
    // successor. This is the accept path's rebind outcome
    // (`retire_image` plus a successor binding); set up directly so the
    // held key stays jobless, isolating the gate's case (a key queued
    // before retirement would skip as already-queued instead).
    let old = ImageIdentity {
        task_cookie: 1,
        exec_id: 1,
    };
    let shed = capture.router.retire_image(old);
    assert!(shed.is_empty(), "never-observed held calls stay pending");
    capture.tasks.bindings.get_mut(&1).expect("primed binding").image = ImageIdentity {
        task_cookie: 1,
        exec_id: 2,
    };
    assert!(
        capture.router.is_image_retired(old),
        "the old exec is retired while its cookie stays bound"
    );
    assert!(capture.tasks.bindings.contains_key(&1));
    assert_eq!(capture.router.pending_len(), 2);
    // Final pass with pins: the retired old-exec key gets no job while
    // the live key joins; only the live key scans.
    io.targets_absent = false;
    io.pin = pin_c.clone();
    let admitted = capture.tick_with(&mut io).unwrap();
    assert!(
        admitted
            .calls()
            .any(|call| call.image().task_cookie == 3 && matches!(call.route(), Route::Joined(_))),
        "the live held key joins"
    );
    assert_eq!(
        admitted.scans, 1,
        "only the live key scans (no slot waste on the retired key)"
    );
    assert_eq!(
        admitted.held_requeue_skips[HELD_REQUEUE_SKIP_RETIRED], 1,
        "the retired rebound key is counted by name"
    );
    assert!(
        capture.work.jobs.is_empty(),
        "no scan job is queued for a retired rebound key"
    );
}
#[test]
fn held_requeue_counts_key_with_queued_job() {
    let mut io = ScriptIo::new(NativeDomainId::mint());
    let mut capture = capture(&io);
    capture.retention.attach_boot_ns = Some(0);
    prime(&mut capture, &mut io);
    // A new key queues its job while the scan bound is zero, so the
    // job waits unscanned.
    capture.limits.scans = 0;
    io.semantic_call("C_Sign", 1, 0);
    let queued = capture.tick_with(&mut io).unwrap();
    assert!(queued.calls().next().is_none());
    assert_eq!(capture.router.pending_len(), 1);
    assert_eq!(capture.work.jobs.len(), 1);
    // Next pass the requeue names the already-queued key and the sweep
    // scans it.
    capture.limits.scans = 4;
    let scanned = capture.tick_with(&mut io).unwrap();
    assert_eq!(
        scanned.held_requeue_skips[HELD_REQUEUE_SKIP_HAS_JOB], 1,
        "an already-queued key is counted by name, not requeued"
    );
    assert!(
        scanned
            .calls()
            .any(|call| matches!(call.route(), Route::Joined(_))),
        "the queued key joins on the next sweep"
    );
    assert_eq!(capture.router.pending_len(), 0);
}
#[test]
fn held_requeue_skips_endpointless_key_and_serves_next() {
    let mut io = ScriptIo::new(NativeDomainId::mint());
    let mut capture = capture(&io);
    capture.retention.attach_boot_ns = Some(0);
    capture.limits.scans = 1;
    prime(&mut capture, &mut io);
    // A bound tail holds pin-less.
    io.targets_absent = true;
    io.semantic_call("C_Sign", 1, 0);
    let held = capture.tick_with(&mut io).unwrap();
    assert!(held.calls().next().is_none());
    assert_eq!(capture.router.pending_len(), 1);
    // Seed an endpoint-less dud ahead of the tail in token order (a
    // defensive path: collection sheds endpoint-less calls, so only a
    // directly seeded entry reaches the requeue without one).
    let tail_token = *capture.work.awaiting.keys().next().unwrap();
    assert!(tail_token > 0);
    io.call(99, 0);
    let record = io.records.pop_back().expect("scripted call");
    capture.work.awaiting.insert(
        tail_token - 1,
        Awaiting {
            record,
            endpoint: None,
            collected_origin: None,
        },
    );
    io.targets_absent = false;
    // First pass names the endpoint-less dud; the tail waits.
    let first = capture.tick_with(&mut io).unwrap();
    assert!(first.calls().next().is_none());
    assert_eq!(first.held_requeue_skips[HELD_REQUEUE_SKIP_NO_ENDPOINT], 1);
    // Second pass resumes past it: the tail joins.
    let second = capture.tick_with(&mut io).unwrap();
    let joined: Vec<_> = second.calls().collect();
    assert_eq!(joined.len(), 1);
    assert!(matches!(joined[0].route(), Route::Joined(_)));
}
#[test]
fn pump_miss_invalidates_before_next_semantic_join_even_when_raise_fails() {
    let mut io = ScriptIo::new(NativeDomainId::mint());
    let mut capture = capture(&io);
    prime(&mut capture, &mut io);
    io.raise_fails = true;
    io.health.push_back(Err(scripted_health_error()));
    io.call(1, 0);
    let report = capture.tick_with(&mut io).unwrap();
    assert_eq!(
        report.calls().next().unwrap().route(),
        Route::Unknown(UnknownReason::CoverageFault)
    );
    assert_eq!(io.raises, 1);
    io.last_health.fault = 1;
    io.call(1, 1);
    assert_eq!(
        capture
            .tick_with(&mut io)
            .unwrap()
            .calls()
            .next()
            .unwrap()
            .route(),
        Route::Unknown(UnknownReason::CoverageFault)
    );
}
#[test]
fn postscan_fault_rejects_original_fence_then_fresh_call_succeeds() {
    let mut io = ScriptIo::new(NativeDomainId::mint());
    let mut capture = capture(&io);
    io.health.extend([
        Ok(Health {
            fault: 0,
            sticky: 0,
        }),
        Ok(Health {
            fault: 1,
            sticky: 0,
        }),
    ]);
    io.call(1, 0);
    let report = capture.tick_with(&mut io).unwrap();
    assert_eq!(
        report.calls().next().unwrap().route(),
        Route::Unknown(UnknownReason::FaultEra)
    );
    assert_eq!(capture.router.instances_minted(), 0);
    io.call(1, 1);
    let report = capture.tick_with(&mut io).unwrap();
    assert!(matches!(
        report.calls().next().unwrap().route(),
        Route::Joined(_)
    ));
}
#[test]
fn unstable_job_cannot_starve_a_healthy_peer() {
    let mut io = ScriptIo::new(NativeDomainId::mint());
    let mut capture = capture(&io);
    io.fail_cookie = Some(1);
    io.call(1, 0);
    io.call(2, 0);
    let report = capture.tick_with(&mut io).unwrap();
    assert!(
        report
            .calls()
            .any(|r| r.image().task_cookie == 2 && matches!(r.route(), Route::Joined(_)))
    );
    assert_eq!(
        io.attempts.iter().map(|a| a.0).collect::<Vec<_>>(),
        vec![1, 2]
    );
}
#[test]
fn original_deadline_expires_on_empty_batch_once() {
    let mut io = ScriptIo::new(NativeDomainId::mint());
    let mut capture = capture(&io);
    io.fail_cookie = Some(1);
    io.call(1, 0);
    assert!(capture.tick_with(&mut io).unwrap().calls().next().is_none());
    let deadline = capture.work.jobs[0].deadline;
    io.now = deadline;
    let report = capture.tick_with(&mut io).unwrap();
    assert_eq!(report.calls().count(), 1);
    assert_eq!(
        report.calls().next().unwrap().route(),
        Route::Unknown(UnknownReason::Unobserved)
    );
    assert!(capture.tick_with(&mut io).unwrap().calls().next().is_none());
    assert_eq!(capture.router.pending_len(), 0);
}
#[test]
fn token_exhaustion_refuses_without_wrap_or_duplicate_outcome() {
    let mut io = ScriptIo::new(NativeDomainId::mint());
    let mut capture = capture(&io);
    capture.positions.next_token = u64::MAX;
    io.call(1, 0);
    io.call(2, 0);
    let report = capture.tick_with(&mut io).unwrap();
    assert_eq!(report.calls().count(), 2);
    assert!(
        report
            .calls()
            .all(|r| r.route() == Route::Unknown(UnknownReason::AuthorityExhausted))
    );
    assert_eq!(capture.positions.next_token, u64::MAX);
    assert_eq!(capture.router.instances_minted(), 0);
}
#[test]
fn deadline_overflow_is_ordinary_permanent_refusal() {
    let mut io = ScriptIo::new(NativeDomainId::mint());
    let mut capture = capture(&io);
    capture.limits.pending_for = Duration::MAX;
    io.call(1, 0);
    let report = capture.tick_with(&mut io).unwrap();
    assert_eq!(
        report.calls().next().unwrap().route(),
        Route::Unknown(UnknownReason::AuthorityExhausted)
    );
    assert_eq!(capture.router.instances_minted(), 0);
}
#[test]
fn stop_drains_pending_once_without_late_authority() {
    let mut io = ScriptIo::new(NativeDomainId::mint());
    let mut capture = capture(&io);
    io.fail_cookie = Some(1);
    io.call(1, 0);
    assert!(capture.tick_with(&mut io).unwrap().calls().next().is_none());
    let stopped = capture.stop();
    assert_eq!(stopped.calls().count(), 1);
    assert_eq!(
        stopped.calls().next().unwrap().route(),
        Route::Unknown(UnknownReason::Unobserved)
    );
    assert!(capture.stop().calls().next().is_none());
}
#[test]
fn foreign_session_refuses_before_collection_or_state_mutation() {
    let mut io = ScriptIo::new(NativeDomainId::mint());
    let mut capture = capture(&io);
    io.domain = NativeDomainId::mint();
    io.call(1, 0);
    assert!(capture.tick_with(&mut io).is_err());
    assert_eq!(io.records.len(), 1);
    assert_eq!(capture.positions.next_token, 1);
    assert_eq!(capture.router.instances_minted(), 0);
}
#[test]
fn refresh_checks_owning_session_and_endpoint_before_scan() {
    let mut io = ScriptIo::new(NativeDomainId::mint());
    let mut capture = capture(&io);
    let pin = io.pin.clone();
    let owner = io.domain;
    io.domain = NativeDomainId::mint();
    assert!(capture.refresh_with(&mut io, pin.clone(), 0).is_err());
    assert!(io.attempts.is_empty());
    io.domain = owner;
    let refused = capture.refresh_with(&mut io, pin.clone(), 99).unwrap();
    assert_eq!(refused.scan_refusals, vec![ImageQueryRefusal::Coverage]);
    assert!(io.attempts.is_empty());
    let healthy = capture.refresh_with(&mut io, pin, 0).unwrap();
    assert_eq!(healthy.observations, vec![ObserveOutcome::New]);
    assert_eq!(capture.router.instances_minted(), 1);
    assert_eq!(capture.router.ranges_retained(), 2);
    assert!(healthy.outcomes().is_empty());
}
#[test]
fn refresh_requires_pre_and_post_health_and_original_fence() {
    for before in [true, false] {
        let mut io = ScriptIo::new(NativeDomainId::mint());
        let mut capture = capture(&io);
        let pin = io.pin.clone();
        if before {
            io.health.push_back(Err(scripted_health_error()));
        } else {
            io.health.extend([
                Ok(io.last_health),
                Ok(Health {
                    fault: 1,
                    sticky: 0,
                }),
            ]);
        }
        let report = capture.refresh_with(&mut io, pin.clone(), 0).unwrap();
        assert_eq!(report.scans, usize::from(!before));
        assert!(report.observations.is_empty());
        assert!(capture.tasks.bindings.is_empty());
        assert_eq!(capture.router.instances_minted(), 0);
        assert!(
            report
                .outcomes()
                .iter()
                .any(|o| matches!(o, TickOutcome::Invalidation(_)))
        );
        if !before {
            let fresh = capture.refresh_with(&mut io, pin, 0).unwrap();
            assert_eq!(fresh.observations, vec![ObserveOutcome::New]);
            assert_eq!(capture.router.ranges_retained(), 2);
        }
    }
}
#[test]
fn admission_deferral_refusals_clear_when_the_retry_mints_a_receipt() {
    use crate::inventory_semantics::AdmissionRefusalLedger;

    let mut io = ScriptIo::new(NativeDomainId::mint());
    let mut capture = capture(&io);
    let pin = io.pin.clone();
    let mut ledger = AdmissionRefusalLedger::default();
    let mut total = 0u64;
    let mut counts = [0u64; 12];
    // Pass 1: the session has not learned the slot's endpoint yet, so
    // no scan runs and no receipt is minted (the ordering miss).
    io.endpoints = Some(std::collections::BTreeMap::new());
    let missed = capture.refresh_with(&mut io, pin.clone(), 0).unwrap();
    assert_eq!(missed.scans, 0);
    assert_eq!(missed.scan_refusals, vec![ImageQueryRefusal::Coverage]);
    assert!(
        missed.current().is_empty(),
        "no receipt, so admission defers"
    );
    ledger.count_refresh(&pin, 0, &missed, &mut total, &mut counts);
    assert_eq!(total, 1, "an unsettled deferral still counts mid-run");
    // Pass 2: the endpoint is learned but the scan itself refuses
    // (the live pre-cookie shape), still with no receipt.
    io.endpoints.as_mut().unwrap().insert(
        0,
        Endpoint {
            object: PinnedObjectId(0),
            file_slot: 0,
            offset: 0x1200,
        },
    );
    io.fail_file = Some(0);
    let refused = capture.refresh_with(&mut io, pin.clone(), 0).unwrap();
    assert_eq!(refused.scans, 1);
    assert_eq!(refused.scan_refusals, vec![ImageQueryRefusal::Unstable]);
    assert!(
        refused.current().is_empty(),
        "no receipt, so admission defers"
    );
    ledger.count_refresh(&pin, 0, &refused, &mut total, &mut counts);
    assert_eq!(total, 2, "both unsettled deferrals count mid-run");
    // Pass 3: the retry mints the receipt, so the endpoint is admitted
    // and neither transient refusal stays a refused endpoint.
    io.fail_file = None;
    let admitted = capture.refresh_with(&mut io, pin.clone(), 0).unwrap();
    assert_eq!(admitted.observations, vec![ObserveOutcome::New]);
    assert_eq!(admitted.current().len(), 1, "the retry mints the receipt");
    ledger.count_refresh(&pin, 0, &admitted, &mut total, &mut counts);
    assert_eq!(
        total, 0,
        "a minted receipt settles every earlier deferral refusal for the endpoint"
    );
    assert_eq!(counts, [0; 12], "per-reason counts settle with the total");
}
#[test]
fn admission_deferral_refusals_stay_counted_and_named_without_a_receipt() {
    use crate::inventory_semantics::{AdmissionRefusalLedger, scan_refusals_gap_reason};

    let mut io = ScriptIo::new(NativeDomainId::mint());
    let mut capture = capture(&io);
    let pin = io.pin.clone();
    let mut ledger = AdmissionRefusalLedger::default();
    let mut total = 0u64;
    let mut counts = [0u64; 12];
    // One ordering miss (slot 99 is never learned) and one scan-ran
    // refusal (slot 0), with no successful retry for either endpoint.
    let missed = capture.refresh_with(&mut io, pin.clone(), 99).unwrap();
    assert_eq!(missed.scans, 0);
    assert_eq!(missed.scan_refusals, vec![ImageQueryRefusal::Coverage]);
    ledger.count_refresh(&pin, 99, &missed, &mut total, &mut counts);
    io.fail_file = Some(0);
    let refused = capture.refresh_with(&mut io, pin.clone(), 0).unwrap();
    assert_eq!(refused.scans, 1);
    assert_eq!(refused.scan_refusals, vec![ImageQueryRefusal::Unstable]);
    ledger.count_refresh(&pin, 0, &refused, &mut total, &mut counts);
    assert_eq!(total, 2, "never-admitted endpoints stay refused");
    assert_eq!(
        scan_refusals_gap_reason(&counts),
        Some("2 scan refusals (coverage=1 unstable=1)".to_string()),
        "the refusals stay named per reason"
    );
    // A later receipt for slot 0 settles only slot 0: the never-learned
    // slot 99 stays counted and named.
    io.fail_file = None;
    let admitted = capture.refresh_with(&mut io, pin, 0).unwrap();
    assert_eq!(admitted.current().len(), 1);
    ledger.count_refresh(
        &admitted.current()[0].original_pin().clone(),
        0,
        &admitted,
        &mut total,
        &mut counts,
    );
    assert_eq!(total, 1, "only the admitted endpoint settles");
    assert_eq!(
        scan_refusals_gap_reason(&counts),
        Some("1 scan refusals (coverage=1)".to_string()),
        "the never-admitted endpoint stays named"
    );
}
#[test]
fn scan_refusal_gap_reason_names_unsettled_ledger_overflow() {
    use crate::inventory_semantics::{count_scan_refusals, scan_refusals_gap_reason_with_overflow};

    // Failure twin: a run that hit the settle-ledger cap names its
    // unsettled share on the stop scan-refusal gap.
    let mut counts = [0u64; 12];
    count_scan_refusals(
        &mut counts,
        &[ImageQueryRefusal::Coverage, ImageQueryRefusal::Unstable],
    );
    assert_eq!(
        scan_refusals_gap_reason_with_overflow(&counts, 3),
        Some("2 scan refusals (coverage=1 unstable=1) (3 not settled: ledger full)".to_string()),
        "hitting the ledger cap stays visible on the stop gap"
    );
}
#[test]
fn scan_refusal_gap_reason_unchanged_without_ledger_overflow() {
    use crate::inventory_semantics::{
        count_scan_refusals, scan_refusals_gap_reason, scan_refusals_gap_reason_with_overflow,
    };

    // Healthy twin: no overflow means the historical reason, byte
    // for byte.
    let mut counts = [0u64; 12];
    count_scan_refusals(
        &mut counts,
        &[ImageQueryRefusal::Coverage, ImageQueryRefusal::Unstable],
    );
    assert_eq!(
        scan_refusals_gap_reason_with_overflow(&counts, 0),
        scan_refusals_gap_reason(&counts),
        "zero overflow keeps the historical reason"
    );
    assert_eq!(
        scan_refusals_gap_reason_with_overflow(&counts, 0),
        Some("2 scan refusals (coverage=1 unstable=1)".to_string()),
        "zero overflow carries no suffix"
    );
}
#[test]
fn admission_deferral_refusals_never_settle_without_a_start_time() {
    use crate::inventory_semantics::AdmissionRefusalLedger;

    let mut io = ScriptIo::new(NativeDomainId::mint());
    let mut capture = capture(&io);
    // Pidfd custody whose `/proc` start time was unreadable at open:
    // the pin is valid custody, but its generation is unprovable, so
    // its refusals must stay counted rather than settle against a
    // same-pid mint that may belong to another generation.
    let pin = Arc::new(PidPin::test_pidfd_only(std::process::id()));
    assert_eq!(pin.start_time(), None, "the pin carries no start time");
    let mut ledger = AdmissionRefusalLedger::default();
    let mut total = 0u64;
    let mut counts = [0u64; 12];
    io.fail_file = Some(0);
    let refused = capture.refresh_with(&mut io, pin.clone(), 0).unwrap();
    assert_eq!(refused.scan_refusals, vec![ImageQueryRefusal::Unstable]);
    assert!(refused.current().is_empty());
    ledger.count_refresh(&pin, 0, &refused, &mut total, &mut counts);
    assert_eq!(total, 1);
    io.fail_file = None;
    let admitted = capture.refresh_with(&mut io, pin.clone(), 0).unwrap();
    assert_eq!(admitted.current().len(), 1, "the retry mints the receipt");
    ledger.count_refresh(&pin, 0, &admitted, &mut total, &mut counts);
    assert_eq!(
        total, 1,
        "a mint under an unprovable generation never settles: the refusal stays counted"
    );
}
#[test]
fn admission_deferral_mint_never_settles_another_tasks_refusals() {
    use crate::inventory_semantics::AdmissionRefusalLedger;

    let mut io = ScriptIo::new(NativeDomainId::mint());
    let mut capture = capture(&io);
    let pin = io.pin.clone();
    let other = Arc::new(PidPin::test_proc_only(999_999));
    let mut ledger = AdmissionRefusalLedger::default();
    let mut total = 0u64;
    let mut counts = [0u64; 12];
    // The other task's slot-0 scan refuses; this task then mints its
    // own slot-0 receipt. Only a same-task mint may settle.
    io.fail_file = Some(0);
    let refused = capture.refresh_with(&mut io, other.clone(), 0).unwrap();
    assert_eq!(refused.scan_refusals, vec![ImageQueryRefusal::Unstable]);
    ledger.count_refresh(&other, 0, &refused, &mut total, &mut counts);
    assert_eq!(total, 1);
    io.fail_file = None;
    let admitted = capture.refresh_with(&mut io, pin.clone(), 0).unwrap();
    assert_eq!(admitted.current().len(), 1);
    ledger.count_refresh(&pin, 0, &admitted, &mut total, &mut counts);
    assert_eq!(
        total, 1,
        "one task's mint leaves the other task's same-slot refusals counted"
    );
}
#[test]
fn admission_deferral_refusals_settle_through_an_adopted_custody_arc() {
    use crate::inventory_semantics::AdmissionRefusalLedger;

    let mut io = ScriptIo::new(NativeDomainId::mint());
    let mut capture = capture(&io);
    let pin = io.pin.clone();
    let mut ledger = AdmissionRefusalLedger::default();
    let mut total = 0u64;
    let mut counts = [0u64; 12];
    io.fail_file = Some(0);
    let refused = capture.refresh_with(&mut io, pin.clone(), 0).unwrap();
    assert_eq!(refused.scan_refusals, vec![ImageQueryRefusal::Unstable]);
    ledger.count_refresh(&pin, 0, &refused, &mut total, &mut counts);
    assert_eq!(total, 1);
    io.fail_file = None;
    let admitted = capture.refresh_with(&mut io, pin.clone(), 0).unwrap();
    assert_eq!(admitted.current().len(), 1);
    // The live retry counts the mint through the custody Arc H0
    // retained, not necessarily the Arc the refusals were counted
    // under: a fresh pin for the same task must still settle.
    let adopted = Arc::new(PidPin::open(pin.pid()).unwrap());
    assert!(
        !Arc::ptr_eq(&adopted, &pin),
        "the mint is counted through a different custody Arc"
    );
    ledger.count_refresh(&adopted, 0, &admitted, &mut total, &mut counts);
    assert_eq!(total, 0, "same task identity settles across custody Arcs");
    assert_eq!(counts, [0; 12]);
}
#[test]
fn admission_deferral_refusals_count_fresh_after_a_settle_and_remint() {
    use crate::inventory_semantics::AdmissionRefusalLedger;

    let mut io = ScriptIo::new(NativeDomainId::mint());
    let mut capture = capture(&io);
    let pin = io.pin.clone();
    let mut ledger = AdmissionRefusalLedger::default();
    let mut total = 0u64;
    let mut counts = [0u64; 12];
    io.fail_file = Some(0);
    let refused = capture.refresh_with(&mut io, pin.clone(), 0).unwrap();
    ledger.count_refresh(&pin, 0, &refused, &mut total, &mut counts);
    io.fail_file = None;
    let admitted = capture.refresh_with(&mut io, pin.clone(), 0).unwrap();
    assert_eq!(admitted.current().len(), 1);
    ledger.count_refresh(&pin, 0, &admitted, &mut total, &mut counts);
    assert_eq!(total, 0, "the first mint settles");
    // Evicted and refreshed again: a fresh refusal counts fresh, and
    // a remint settles it in turn.
    io.fail_file = Some(0);
    let refused = capture.refresh_with(&mut io, pin.clone(), 0).unwrap();
    assert_eq!(refused.scan_refusals, vec![ImageQueryRefusal::Unstable]);
    ledger.count_refresh(&pin, 0, &refused, &mut total, &mut counts);
    assert_eq!(total, 1, "post-settle refusals count fresh");
    io.fail_file = None;
    let readmitted = capture.refresh_with(&mut io, pin.clone(), 0).unwrap();
    assert_eq!(readmitted.current().len(), 1);
    ledger.count_refresh(&pin, 0, &readmitted, &mut total, &mut counts);
    assert_eq!(total, 0, "the remint settles the fresh refusal");
    assert_eq!(counts, [0; 12]);
}
#[test]
fn admission_deferral_ledger_forgets_exited_tasks_without_unsettling_counts() {
    use crate::inventory_semantics::AdmissionRefusalLedger;

    let mut io = ScriptIo::new(NativeDomainId::mint());
    let mut capture = capture(&io);
    let pin = io.pin.clone();
    let other = Arc::new(PidPin::test_proc_only(999_999));
    let mut ledger = AdmissionRefusalLedger::default();
    let mut total = 0u64;
    let mut counts = [0u64; 12];
    // Two unsettled endpoints for this task (slots 0 and 99) and one
    // for the other task, counted from refusal reports.
    let refused_report = |ledger: &mut AdmissionRefusalLedger,
                          pin: &PidPin,
                          slot: u32,
                          total: &mut u64,
                          counts: &mut [u64; 12]| {
        let mut report = TickReport::default();
        report.scan_refusals.push(ImageQueryRefusal::Unstable);
        ledger.count_refresh(pin, slot, &report, total, counts);
    };
    refused_report(&mut ledger, &pin, 0, &mut total, &mut counts);
    refused_report(&mut ledger, &pin, 99, &mut total, &mut counts);
    refused_report(&mut ledger, &other, 0, &mut total, &mut counts);
    assert_eq!(total, 3);
    assert_eq!(ledger.tracked_endpoints(), 3);
    // A start-less pin names no provable generation: forgetting
    // through it must not drop another generation's entries.
    ledger.forget_task(&PidPin::test_pidfd_only(pin.pid()));
    assert_eq!(ledger.tracked_endpoints(), 3);
    // The task exits before ever minting: its entries are pruned so
    // churned tasks cannot grow the ledger, but its refusals stay
    // counted — it was never admitted.
    ledger.forget_task(&pin);
    assert_eq!(ledger.tracked_endpoints(), 1, "only the other task stays");
    assert_eq!(total, 3, "pruning never un-counts a refusal");
    // Even a later same-pid mint cannot settle the pruned share.
    let admitted = capture.refresh_with(&mut io, pin.clone(), 0).unwrap();
    assert_eq!(admitted.current().len(), 1);
    ledger.count_refresh(&pin, 0, &admitted, &mut total, &mut counts);
    assert_eq!(total, 3, "pruned entries stay counted, never hidden");
}
#[test]
fn admission_deferral_ledger_is_capped_with_counted_overflow() {
    use crate::inventory_semantics::{AdmissionRefusalLedger, MAX_UNSETTLED_ADMISSION_ENDPOINTS};

    assert_eq!(MAX_UNSETTLED_ADMISSION_ENDPOINTS, 16_448);
    let mut io = ScriptIo::new(NativeDomainId::mint());
    let mut capture = capture(&io);
    let pin = io.pin.clone();
    let mut ledger = AdmissionRefusalLedger::default();
    let mut total = 0u64;
    let mut counts = [0u64; 12];
    let refuse = |ledger: &mut AdmissionRefusalLedger,
                  pin: &PidPin,
                  total: &mut u64,
                  counts: &mut [u64; 12]| {
        let mut report = TickReport::default();
        report.scan_refusals.push(ImageQueryRefusal::Unstable);
        ledger.count_refresh(pin, 0, &report, total, counts);
    };
    // One tracked endpoint for the real task, then churned tasks up
    // to the cap.
    refuse(&mut ledger, &pin, &mut total, &mut counts);
    for index in 0..MAX_UNSETTLED_ADMISSION_ENDPOINTS - 1 {
        let churned = PidPin::test_proc_only(1_000_000 + index as u32);
        refuse(&mut ledger, &churned, &mut total, &mut counts);
    }
    assert_eq!(
        ledger.tracked_endpoints(),
        MAX_UNSETTLED_ADMISSION_ENDPOINTS
    );
    assert_eq!(ledger.overflow_refusals(), 0);
    assert_eq!(total, MAX_UNSETTLED_ADMISSION_ENDPOINTS as u64);
    // Past the cap, a new endpoint's refusals still count (and stay
    // named per reason) but are not tracked for settling: the named,
    // counted overflow degrades to over-counting, never hiding.
    let past_cap = PidPin::test_proc_only(2_000_000);
    refuse(&mut ledger, &past_cap, &mut total, &mut counts);
    assert_eq!(
        ledger.tracked_endpoints(),
        MAX_UNSETTLED_ADMISSION_ENDPOINTS
    );
    assert_eq!(ledger.overflow_refusals(), 1);
    assert_eq!(total, MAX_UNSETTLED_ADMISSION_ENDPOINTS as u64 + 1);
    // Refusals for an already-tracked endpoint keep tracking at the
    // cap, and a mint for a tracked endpoint still settles and frees
    // its slot for a new endpoint.
    refuse(&mut ledger, &pin, &mut total, &mut counts);
    assert_eq!(ledger.overflow_refusals(), 1);
    let admitted = capture.refresh_with(&mut io, pin.clone(), 0).unwrap();
    assert_eq!(admitted.current().len(), 1);
    ledger.count_refresh(&pin, 0, &admitted, &mut total, &mut counts);
    assert_eq!(
        total, MAX_UNSETTLED_ADMISSION_ENDPOINTS as u64,
        "the tracked endpoint's two refusals settle; the overflow one stays"
    );
    assert_eq!(
        ledger.tracked_endpoints(),
        MAX_UNSETTLED_ADMISSION_ENDPOINTS - 1
    );
    let fresh = PidPin::test_proc_only(2_000_001);
    refuse(&mut ledger, &fresh, &mut total, &mut counts);
    assert_eq!(
        ledger.tracked_endpoints(),
        MAX_UNSETTLED_ADMISSION_ENDPOINTS
    );
    assert_eq!(ledger.overflow_refusals(), 1, "the freed slot tracks again");
}
fn decoded_prefix_survives_failure(status: CollectionStatus) {
    let mut io = ScriptIo::new(NativeDomainId::mint());
    let mut capture = capture(&io);
    prime(&mut capture, &mut io);
    io.call(1, 0);
    io.records.push_back(DecodedEventRecord {
        joint_resource: None,
        base: EventRecord {
            event: p11scope_ebpf_common::Event {
                event_type: u32::MAX,
                session: 0xfeed_1234_5678_9abc,
                ..Default::default()
            },
            ..Default::default()
        },
        object: None,
    });
    io.collection_status = status;
    let report = capture.tick_with(&mut io).unwrap();
    assert_eq!(report.collected_calls, 1);
    assert_eq!(report.calls().count(), 1);
    let call = report.calls().next().unwrap();
    assert_eq!(call.route(), Route::Unknown(UnknownReason::CoverageFault));
    assert_eq!(call.position(), Some(2));
    let other = report
        .outcomes()
        .iter()
        .find_map(|o| match o {
            TickOutcome::Other(other) => Some(other),
            _ => None,
        })
        .unwrap();
    assert_eq!(other.position(), Some(3));
    assert_eq!(other.record().event.session, 0xfeed_1234_5678_9abc);
    let loss = report
        .outcomes()
        .iter()
        .find_map(|o| match o {
            TickOutcome::Invalidation(loss) => Some(loss),
            _ => None,
        })
        .unwrap();
    assert!(matches!(loss.scope(), InvalidationScope::CoverageFailed));
    assert_eq!(loss.domain(), io.domain);
    assert_eq!(loss.position(), Some(4));
    assert!(matches!(report.outcomes()[0], TickOutcome::Invalidation(_)));
    assert_eq!(report.scans, 0);
    assert_eq!(capture.router.instances_minted(), 1);
    assert!(capture.tick_with(&mut io).unwrap().outcomes().is_empty());
    io.last_health.fault = 1;
    io.call(1, 1);
    let later = capture.tick_with(&mut io).unwrap();
    assert_eq!(later.calls().count(), 1);
    assert_eq!(
        later.calls().next().unwrap().route(),
        Route::Unknown(UnknownReason::CoverageFault)
    );
    assert_eq!(later.scans, 0);
    assert_eq!(capture.router.instances_minted(), 1);
}
#[test]
fn malformed_collection_preserves_decoded_calls_and_other_once() {
    decoded_prefix_survives_failure(CollectionStatus::Malformed);
}
#[test]
fn partial_read_error_preserves_decoded_calls_and_other_once() {
    // Session currently fails to obtain its cursor before reading any
    // prefix. This I/O seam also preserves prefixes of future read errors.
    decoded_prefix_survives_failure(CollectionStatus::ReadError);
}
