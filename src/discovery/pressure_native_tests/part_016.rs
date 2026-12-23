
impl BlockedTwin {
    /// Every provider keeps its view; the head took no loader slot.
    fn assert_capacity_is_kept(&mut self, before: &BeforeSuffix, latch: &HeadLatch) {
        const WHAT: &str = TWIN;
        let Self { engine, owned2, head_pid, .. } = self;
        let head_pid = *head_pid;
        // At-capacity wait (negative control, part 2): all 256 owned
        // views stay resident (every owned child lives). Resident views
        // are not refresh-queue slots: ordinary service may complete
        // requests mid-suffix (Shape C), in which case the head's §5.2
        // retry legitimately admits below capacity and the latch above
        // carries it — the per-tick latch already judged every such
        // admission, so this boundary only pins the surviving end-state.
        // The P3 probationary probe gates on a queued request; with none
        // (or an accounted one) it files no completion: no ticket, no
        // loss. No arm-count pin here: suffix arming is owned-only rearm
        // through recycled slots (see
        // `loader_registry_reuses_freed_slots_and_retires_contexts`), pinned
        // per tick by the ledger verdicts above (every rearmed context
        // proven by a successful prepare onto a retired owned slot), so the
        // cumulative count legitimately grows past 256.
        assert_eq!(
            suffix_tick_snapshot(engine, Some(head_pid)).views,
            before.views.views,
            "{WHAT}: the exact 256 resident views survive the suffix"
        );
        // The deferred head may hold a tracking view (ruling: tracking
        // is legitimate observer behaviour), but no ticketed or armed
        // service: unarmed, ticketless, with no loader delta and no arm
        // attempt; every head view stays arming-gated. A head request
        // admitted pre-kill is governed by the latch (intake occupancy
        // plus serviced-completion lineage), already judged every tick
        // above.
        println!("t8: {WHAT}: head latch at suffix end: {latch:?}");
        let head_service = head_service_state(engine, head_pid, 0);
        assert_eq!(
            head_service.contexts, 0,
            "{WHAT}: the deferred head holds no loader context at capacity"
        );
        assert_eq!(
            head_service.arm_attempts, 0,
            "{WHAT}: no arm attempt targeted the deferred head at capacity"
        );
        assert!(
            head_service.all_gated,
            "{WHAT}: every head view stays arming-gated at capacity"
        );
        assert_eq!(
            engine.turnover.probationary_completions, before.probation,
            "{WHAT}: no probationary completion without a queued request"
        );
        assert_no_ambient_arms(engine, owned2, WHAT);
        for view in &engine.view_table.views {
            if owned2.contains(&view.pid()) {
                assert!(
                    view.still_the_same(),
                    "{WHAT}: serviced pid {} stays live",
                    view.pid()
                );
            }
        }
    }

    /// Burst 2 stays complete per provider; its drain is judged like a tick.
    fn drain_after_the_second_burst(&mut self, latch: &mut HeadLatch) {
        const WHAT: &str = TWIN;
        let Self { engine, session, population, head_pid, .. } = self;
        let head_pid = *head_pid;
        // Burst 2 ledgers post-admission independent calls; both bursts stay
        // complete and honest per child. No convergence settle follows: the
        // refilled map is not pinned empty (see the suffix above), so the
        // post drain only pulls ring leftovers before the ledger join.
        // The drain is production service, so it is one censused quantum:
        // the latch observes admission, completion and removal across it
        // exactly like a suffix tick. No uncensored window remains
        // between the last suffix tick and kill start.
        // Hooks sit in the provider file, so a call is counted when it is made
        // and not when the reports before it are worked off.
        let waiting = engine.intake.pending().len();
        let mut reported = vec![reported_calls(session)];
        population.release2_and_wait_ledgers(WHAT);
        reported.push(reported_calls(session));
        for (burst, reported) in reported.iter().enumerate() {
            let mut short = Vec::new();
            for child in population.children.iter().filter(|child| child.role != "head") {
                let ledgers = parse_provider_ledgers(&child.log_text(), WHAT);
                let made: u64 = ledgers[burst].functions.iter().map(|(_, calls, _)| *calls).sum();
                let seen = reported.get(&child.pid()).copied().unwrap_or(0);
                if seen != made {
                    short.push((child.pid(), made, seen));
                }
            }
            println!(
                "t8: {WHAT}: burst {}: {} calls counted; {} processes differ (pid, made, counted): {:?}",
                burst + 1,
                reported.values().sum::<u64>(),
                short.len(),
                short.iter().take(8).collect::<Vec<_>>()
            );
        }
        println!("t8: {WHAT}: {waiting} records waited at the second burst");
        let gap_floor = engine.refresh_queue.refresh_ledger().len();
        engine
            .drain_discovery(session)
            .expect("post-admission drain");
        let gap_out = gap_quantum_post(engine, head_pid, gap_floor, latch);
        *latch = gap_out.latch;
        if let Some(violation) = gap_out.violation {
            match violation {
                ServiceQuantumViolation::Latch(v) => {
                    panic!("{WHAT}: post-suffix drain: {}", v.reason())
                }
                ServiceQuantumViolation::Rows(reason) => {
                    panic!("{WHAT}: post-suffix drain: {reason}")
                }
            }
        }
        println!("t8: {WHAT}: head latch after post-suffix drain: {latch:?}");
        assert!(
            dropped_pass_total(engine) == 0 && engine.newcomer.dropped_pass_gap.is_none(),
            "{WHAT}: the post-suffix drain files no dropped pass"
        );
        for child in &population.children {
            if child.role == "head" {
                continue;
            }
            let ledgers = parse_provider_ledgers(&child.log_text(), WHAT);
            assert_eq!(
                ledgers.len(),
                2,
                "{WHAT}: {} emits both bursts",
                child.pid()
            );
            assert!(
                ledgers.iter().all(|ledger| ledger.complete),
                "{WHAT}: {} ledgers complete",
                child.pid()
            );
        }
    }

    /// Ends one provider, which frees one map slot.
    fn end_one_provider(&mut self) -> BeforeKill {
        const WHAT: &str = TWIN;
        let Self { engine, population, head_pid, .. } = self;
        let head_pid = *head_pid;
        // Eventual admission (the defer-not-drop liveness half): free one
        // map slot and the deferred head's request admits through the
        // ordinary newcomer window — proving the deferral was a wait, not
        // a drop. (Tracking views are not service: the head may already
        // hold one; admission here means its first request.) Runs after
        // the ledgers so the sacrificed child emitted both bursts; it is
        // removed from the population so the final teardown neither reaps
        // it twice nor waits on its gate.
        let before = BeforeKill {
            truncated: engine.intake.discovery_truncated,
            exit_ended: engine.loader.exit_ended_truncations,
        };
        assert_ne!(
            population.children[0].role, "head",
            "{WHAT}: the sacrificed child is an owned provider, never the head"
        );
        let sacrificed = population.children[0].pid();
        assert_ne!(sacrificed, head_pid);
        let sacrifice_code = population.children[0].terminate(WHAT);
        assert_eq!(
            sacrifice_code, 0,
            "{WHAT}: sacrificed child {sacrificed} exits clean"
        );
        assert!(
            proc_reaped(sacrificed),
            "{WHAT}: sacrificed child {sacrificed} must reap"
        );
        population.children.remove(0);
        before
    }

    /// Serves until the head is admitted, within both clocks.
    fn wait_for_the_head(&mut self, before: &BeforeKill, latch: &mut HeadLatch) {
        const WHAT: &str = TWIN;
        let Self { engine, session, head_pid, .. } = self;
        let head_pid = *head_pid;
        // Two-clock bound: only ticks where a worker batch is genuinely
        // pending on a running worker are exempt from the engine budget;
        // every other tick — including queued retirements or rejected keys
        // without a pending batch — counts against ONE 30-tick budget from
        // the kill, never reset. A refused batch fails at once. The
        // worker-pending wait is bounded in wall time derived from the
        // batch's own link total, not by an arbitrary constant. Each tick
        // still services the retained refilled requests, and the head's
        // newcomer window only survives the tick quantum once that service
        // lightens (service may also rearm retired owned views through
        // recycled slots, which legitimately grows the arm count past 256 —
        // only the head's own deferral is pinned below). The loop exits
        // at first admission sighting normally, or at proven service
        // when pre-admitted (budget end carrying the sticky row); every
        // other exit is a bound failure.
        //
        // A tick that starts behind an in-flight global native retirement
        // does no engine work by design: the pending batch owns the whole
        // candidate boundary until the worker has actually closed its links.
        // Such a tick returns in microseconds while the kernel detach takes
        // hundreds of milliseconds, so it is not an admission opportunity:
        // each counted tick first waits out the actual close, within the
        // same settle deadline the episode settles use.
        let kill_instant = Instant::now();
        let dropped_before_kill = engine.newcomer.newcomer_ages.dropped_unknown;
        let probation_before_kill = engine.turnover.probationary_completions;
        // Admission is head SERVICE (first request), not view appearance:
        // a tracking view for the deferred head is legitimate observer
        // behaviour (ruling). The latch carried through suffix and gap
        // already judged every pre-kill quantum, so this leg starts from
        // its state (no gap: child termination runs no engine service).
        let pre_kill_admitted = !matches!(latch, HeadLatch::Unadmitted);
        if pre_kill_admitted {
            println!("t8: {WHAT}: head request admitted pre-kill; the leg pins post-admission service");
        }
        let mut admitted_tick = None;
        let mut engine_ticks = 0u32;
        let mut worker_pending_ticks = 0u32;
        let mut link_total = 0usize;
        let mut waits = RetirementWaits::default();
        let mut kill_floor = engine.refresh_queue.refresh_ledger().len();
        for tick in 0u32.. {
            // Sampled before the wait: the wait drains the ticket, so a
            // post-wait sample is always false and the freed-slot input
            // below would be dead.
            let ticket_before = engine.retire.pending_global_retirement.is_some();
            let tick_wait =
                wait_for_global_retirement(engine, session, &mut waits, tick, WHAT);
            engine
                .drain_discovery_shallow(session, true)
                .unwrap_or_else(|error| panic!("{WHAT}: admission drain {tick} failed: {error:#}"));
            engine
                .service_backlog_quantum(session)
                .unwrap_or_else(|error| panic!("{WHAT}: admission service {tick} failed: {error:#}"));
            // The provider-free head never arms (gated views attempt
            // nothing): any loader context on it, on any tick, is a
            // ticket spent where none is owed; any attributed arm record
            // is an ungated attempt, whatever its outcome kind.
            let head_service = head_service_state(engine, head_pid, 0);
            assert_eq!(
                head_service.contexts, 0,
                "{WHAT}: the head holds no loader context at tick {tick}"
            );
            assert_eq!(
                head_service.arm_attempts, 0,
                "{WHAT}: no arm attempt targeted the head at tick {tick}"
            );
            assert!(
                head_service.all_gated,
                "{WHAT}: every head view stays arming-gated at tick {tick}"
            );
            // Admission and service through the shared post function
            // (same one the scripted tests drive): intake occupancy
            // judges admission, serviced-completion lineage judges
            // service.
            let freed_slot =
                slot_freed_this_tick(ticket_before, engine.retire.pending_global_retirement.is_some());
            let kill_out = kill_quantum_post(engine, head_pid, kill_floor, latch, freed_slot);
            *latch = kill_out.latch;
            if let Some(violation) = kill_out.violation {
                match violation {
                    ServiceQuantumViolation::Latch(v) => {
                        panic!("{WHAT}: kill tick {tick}: {}", v.reason())
                    }
                    ServiceQuantumViolation::Rows(reason) => {
                        panic!("{WHAT}: kill tick {tick}: {reason}")
                    }
                }
            }
            kill_floor = engine.refresh_queue.refresh_ledger().len();
            let ticket = engine.retire.pending_global_retirement.as_ref();
            if link_total == 0
                && let Some(total) = ticket.and_then(|ticket| ticket.link_total_for_test())
            {
                link_total = total;
            }
            let phase = freed_slot_wait_phase(FreedSlotWaitState {
                ticket_present: ticket.is_some(),
                batch: ticket.and_then(|ticket| ticket.batch_status_for_test()),
                worker_running: session.cleanup_worker_running_for_test(),
                retirements_queued: !engine.retire.pending_retirements.is_empty(),
                rejected_keys_queued: !engine.retire.pending_rejected_keys.is_empty(),
            });
            let elapsed_ms = u64::try_from(kill_instant.elapsed().as_millis()).unwrap_or(u64::MAX);
            println!(
                "t8: {WHAT}: admission tick {tick}: map={} views={} head_req={} freed={} phase={phase:?} engine={engine_ticks} worker_pending={worker_pending_ticks} links={link_total} close_ms={elapsed_ms} minted={} truncated={} scans={} dropped_passes={} close_wait={tick_wait:?} close_waits_total={:?}",
                engine.refresh_queue.len(),
                engine.view_table.views.len(),
                engine.refresh_queue.contains_key(&head_pid),
                freed_slot,
                minted_ids(engine).len(),
                engine.intake.discovery_truncated,
                engine.turnover.deep_scans,
                engine.newcomer.consecutive_dropped_passes,
                waits,
            );
            match phase {
                FreedSlotWaitPhase::Refused => {
                    // Let the engine poll once more so its barrier files the
                    // quarantine row for this refusal, then fail on it.
                    engine
                        .service_backlog_quantum(session)
                        .unwrap_or_else(|error| panic!("{WHAT}: refusal service failed: {error:#}"));
                    assert!(
                        engine.publish.counters.object_skips.iter().any(|skip| skip.subject
                            == "global native retirement"
                            && skip.reason
                                == "original static ownership remains uncertain; replacement admission is blocked"),
                        "{WHAT}: a refused batch files its quarantine row"
                    );
                    panic!("{WHAT}: the freed slot's batch refused at tick {tick}");
                }
                FreedSlotWaitPhase::WorkerPending => {
                    worker_pending_ticks += 1;
                    // Behind the barrier the engine runs no service, so no
                    // probationary completion can happen (a tracking view
                    // may legitimately exist; arming is pinned every tick
                    // above).
                    assert_eq!(
                        engine.turnover.probationary_completions, probation_before_kill,
                        "{WHAT}: no probationary completion while the worker is pending"
                    );
                    assert_eq!(
                        engine.newcomer.newcomer_ages.dropped_unknown, dropped_before_kill,
                        "{WHAT}: no age is dropped while the worker is pending"
                    );
                    assert!(
                        engine
                            .intake.discovery_truncated
                            .saturating_sub(engine.loader.exit_ended_truncations)
                            <= before.truncated.saturating_sub(before.exit_ended),
                        "{WHAT}: worker-pending truncation growth stays exit-explained"
                    );
                    let bound_ms = u64::try_from(link_total)
                        .unwrap_or(u64::MAX)
                        .saturating_mul(SINGLE_LINK_CLOSE_MS)
                        .saturating_mul(FREED_SLOT_CLOSE_MARGIN)
                        .max(FREED_SLOT_CLOSE_FLOOR_MS);
                    assert!(
                        elapsed_ms < bound_ms,
                        "{WHAT}: the worker close exceeded its derived bound (links={link_total} close_ms={elapsed_ms} bound_ms={bound_ms})"
                    );
                }
                FreedSlotWaitPhase::Engine => {
                    engine_ticks += 1;
                    assert!(
                        engine_ticks <= 30,
                        "{WHAT}: the deferred head's request admits within 30 engine ticks of the freed slot"
                    );
                }
            }
            // Exit at first sight normally (admission observed); when
            // pre-admitted, at service completion (request drained) or at
            // budget end carrying the sticky row (controller ruling).
            // Exit at first admission sighting normally; when
            // pre-admitted, at proven service — or at budget end carrying
            // the sticky row (the final pin below re-checks it).
            if kill_should_exit(latch, pre_kill_admitted) {
                admitted_tick = Some(tick);
                break;
            }
            if kill_budget_exit(pre_kill_admitted, engine_ticks) {
                admitted_tick = Some(tick);
                break;
            }
        }
        if pre_kill_admitted {
            println!(
                "t8: {WHAT}: head request admitted pre-kill; kill leg observed {engine_ticks} engine and {worker_pending_ticks} worker-pending ticks ({link_total} links)"
            );
        } else {
            println!(
                "t8: {WHAT}: head request admitted after {engine_ticks} engine and {worker_pending_ticks} worker-pending ticks ({link_total} links)"
            );
        }
        println!("t8: {WHAT}: final head latch: {latch:?}");
        // The leg exits only on observed admission (sight, service, or
        // carried pre-admission): an Unadmitted latch here means the
        // exit fired before any admission was ever witnessed.
        assert!(
            !matches!(latch, HeadLatch::Unadmitted),
            "{WHAT}: the kill leg exits only after head admission"
        );
        assert!(
            admitted_tick.is_some(),
            "{WHAT}: the head request admits in the suffix or the kill leg"
        );
    }

    /// The head was admitted without a loader slot, a loss or a dropped pass.
    fn assert_the_head_only_waited(&mut self, before: &BeforeKill, arming_skips: usize) {
        const WHAT: &str = TWIN;
        let Self { engine, owned2, head_pid, .. } = self;
        let head_pid = *head_pid;
        assert!(
            dropped_pass_total(engine) == 0 && engine.newcomer.dropped_pass_gap.is_none(),
            "{WHAT}: the kill leg files no dropped pass"
        );
        let head_service = head_service_state(engine, head_pid, 0);
        assert_eq!(
            head_service.contexts, 0,
            "{WHAT}: the admitted head holds no loader context"
        );
        assert_eq!(
            head_service.arm_attempts, 0,
            "{WHAT}: no arm attempt targeted the admitted head"
        );
        assert!(
            head_service.all_gated,
            "{WHAT}: every admitted head view stays arming-gated"
        );
        // No cumulative arm-count pin here: servicing the retained
        // refilled requests may rearm retired owned views through recycled
        // slots (3c), so the cumulative arm count legitimately grows past
        // 256. The head-service pins above (no ticket, no attributed arm
        // record, every view gated) prove the head itself took no
        // ticketed or armed service — its queued request is the
        // accounted admission above; the no-ambient-arms check below
        // proves no one else did.
        assert_eq!(
            engine.newcomer.newcomer_ages.dropped_unknown, 0,
            "{WHAT}: the kill leg drops no age"
        );
        assert_eq!(
            engine.intake.discovery_truncated - before.truncated,
            engine.loader.exit_ended_truncations - before.exit_ended,
            "{WHAT}: any kill-leg truncation growth is exit-explained"
        );
        assert_eq!(
            engine
                .publish.counters
                .object_skips
                .iter()
                .filter(|skip| skip.subject == "live discovery refresh"
                    && skip.reason
                        == "refresh requests exceeded the bounded pending queue; work remains unfinished")
                .count(),
            1,
            "{WHAT}: the one unfinished row persists across the kill leg"
        );
        assert_eq!(
            engine
                .publish.counters
                .object_skips
                .iter()
                .filter(|skip| skip.subject == "live loader arming")
                .count(),
            arming_skips,
            "{WHAT}: the kill leg files no loader arming loss"
        );
        assert_no_ambient_arms(engine, owned2, WHAT);
    }
}
