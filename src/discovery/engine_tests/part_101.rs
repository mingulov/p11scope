
#[test]
fn collected_finish_services_matched_leader_exit_assessments() {
    let mut children = e06_spawn_sleeps(2);
    let originals: Vec<_> = children
        .iter()
        .enumerate()
        .map(|(index, child)| ProcessView::open(ProcessViewId::for_test(index as u32), child.pid()).unwrap())
        .collect();
    let admissions: Vec<_> = originals.iter().map(ProcessView::view_admission).collect();
    let views: Vec<_> = originals.iter().map(ProcessView::id).collect();
    let mut engine = lifecycle_discovered(originals);
    engine.inputs.scope = Scope::System;
    let mut session = ScriptedSession::default();
    engine.update_counter_snapshot(&session).unwrap();
    for child in &children {
        let record = collected_finish_leader_exit(child.pid());
        engine.dispatch_lifecycle_record(&mut session, &record, &mut PendingViewRetirements::new());
    }
    assert_eq!(engine.leader_exit.pending_leader_exit_views.len(), 2);
    assert!(
        engine
            .view_table.views
            .iter()
            .all(|view| view.original_exited() == Ok(false))
    );
    assert_eq!(engine.leader_exit.task_uprobe_link_losses, 0);
    assert!(engine.retire.retirement_intents.is_empty());

    // Keep the SAME actual view locally while the Engine cannot obtain it.
    // An unavailable assessment is not a proved exit or an empty queue.
    let retained = std::mem::take(&mut engine.view_table.views);
    let counters = session.counter_reads();
    let zero = engine
        .service_collected_finish_records(&mut session, Vec::new(), 0, 0)
        .unwrap();
    assert!(zero.pending && !zero.progressed);
    assert_eq!(session.counter_reads(), counters);
    session.fail_counter_reads([true]);
    assert!(
        engine
            .service_collected_finish_records(&mut session, Vec::new(), 0, 1)
            .is_err()
    );
    for _ in 0..2 {
        let pending = engine
            .service_collected_finish_records(&mut session, Vec::new(), 0, 1)
            .unwrap();
        assert!(pending.pending);
        assert_eq!(engine.leader_exit.pending_leader_exit_views.len(), 2);
        assert_eq!(engine.leader_exit.task_uprobe_link_losses, 0);
    }
    engine.view_table.views = retained;
    assert!(
        engine
            .view_table.views
            .iter()
            .zip(&admissions)
            .all(|(view, admission)| view.view_admission().same_allocation(admission))
    );
    for child in &mut children {
        child.reap().unwrap();
    }
    assert!(
        engine
            .view_table.views
            .iter()
            .all(|view| view.original_exited() == Ok(true))
    );
    let scans = engine.turnover.deep_scans;
    let mut completed = false;
    for _ in 0..32 {
        let assessments = engine.leader_exit.pending_leader_exit_views.len();
        let progress = engine
            .service_collected_finish_records(&mut session, Vec::new(), 0, 1)
            .unwrap();
        assert!(
            assessments.saturating_sub(engine.leader_exit.pending_leader_exit_views.len()) <= 1,
            "one action cannot settle every retained assessment"
        );
        if !progress.pending {
            completed = true;
            break;
        }
    }
    assert!(
        completed,
        "a matched assessment must be serviced after the actual original group exits"
    );
    assert!(engine.leader_exit.pending_leader_exit_views.is_empty());
    assert!(engine.leader_exit.pending_leader_exit_order.is_empty());
    assert!(
        engine
            .view_table.views
            .iter()
            .all(|owner| !views.contains(&owner.id()))
    );
    assert!(
        !engine.expected_target_exit(),
        "System scope does not become a named-target exit"
    );
    assert_eq!(
        engine.leader_exit.task_uprobe_link_losses, 0,
        "proved exit is not invented link loss"
    );
    assert_eq!(engine.turnover.deep_scans, scans);
    assert!(session.attached_slots.is_empty() && session.dynamic_attach_calls.is_empty());
    let quiet = engine
        .service_collected_finish_records(&mut session, Vec::new(), 0, 1)
        .unwrap();
    assert!(!quiet.pending && !quiet.progressed);
    assert_eq!(engine.leader_exit.task_uprobe_link_losses, 0);
}

/// Create the debt through actual lifecycle dispatch, one-shot native detach,
/// and a real partial collector result. No ready/complete/journal field is set.
fn collected_finish_incomplete_terminal_route() -> (Engine, ScriptedSession, LoaderContextId) {
    let pid = std::process::id();
    let mut engine = Engine::empty();
    engine.inputs.scope = Scope::Pid(pid);
    let (view, owner) = attach_live_loader_context(&mut engine, pid);
    let mut session = ScriptedSession::with_records([], 16);
    session.detach_exports = vec![terminal_export()];
    let mut pending = PendingViewRetirements::new();
    assert_eq!(
        engine.dispatch_lifecycle_record(&mut session, &exec_record_for(pid), &mut pending),
        Some(view)
    );
    assert_eq!(
        engine.retire.retirement_intents.get(&view),
        Some(&RetirementCause::ExecRefresh)
    );
    let mut a = loader_record_for(owner, pid);
    a.hook_ts_ns = 101;
    let mut b = loader_record_for(LoaderContextId::from_case_id(9), pid);
    b.hook_ts_ns = 102;
    session.dequeues.extend([
        Ok(Some(crate::events::DiscoveryItem::Record(a))),
        Ok(Some(crate::events::DiscoveryItem::Record(b))),
        Err(anyhow!("owned post-detach collector refusal")),
    ]);
    let mut collect = Engine::collect_discovery_records;
    let (_, complete) = engine
        .retire_loader_contexts(
            view,
            &mut TerminalSelectionHandoffs::new(),
            &mut session,
            &mut false,
            &mut pending,
            &mut collect,
            &mut PauseClosure::new(false),
        )
        .unwrap();
    assert!(!complete);
    assert_eq!(session.detached, [owner]);
    let batch = engine.terminal.terminal_batch.as_ref().unwrap();
    assert_eq!(
        (
            batch.authority.owner,
            batch.record_count(),
            batch.complete()
        ),
        (owner, 2, false)
    );
    assert_eq!(batch.tagged_owners(), [Some(owner), None]);
    assert_eq!(engine.loader.loader_records_accepted, 0);
    assert_eq!(
        engine.terminal_journal_for_test(),
        Some((owner, false, false))
    );
    assert!(engine.loader_registry.is_tombstoned(owner));
    (engine, session, owner)
}

#[test]
fn collected_finish_continues_original_terminal_journal() {
    // Healthy existing continuation first: its actual collector can consume
    // the suffix and settle the original authority without a fresh frame.
    let (mut ordinary, mut source, owner) = collected_finish_incomplete_terminal_route();
    let mut suffix = loader_record_for(owner, std::process::id());
    suffix.hook_ts_ns = 103;
    source
        .dequeues
        .push_back(Ok(Some(crate::events::DiscoveryItem::Record(suffix))));
    let mut collect = Engine::collect_discovery_records;
    ordinary
        .continue_terminal_batch(
            &mut source,
            &mut false,
            &mut PendingViewRetirements::new(),
            &mut collect,
            &mut PauseClosure::new(false),
        )
        .unwrap();
    assert_eq!(ordinary.loader.loader_records_accepted, 3);
    assert!(ordinary.terminal.terminal_batch.is_none() && ordinary.terminal.terminal_journal.is_none());

    let (mut engine, mut session, owner) = collected_finish_incomplete_terminal_route();
    let original = collected_finish_terminal_originals(&engine);
    let mut suffix = loader_record_for(owner, std::process::id());
    suffix.hook_ts_ns = 103;
    session
        .dequeues
        .push_back(Ok(Some(crate::events::DiscoveryItem::Record(suffix))));
    session
        .stage_discovery(1, engine.discovery_held_len())
        .unwrap();
    assert_eq!(session.staged_discovery_len(), 1);
    assert!(session.dequeues.is_empty());
    let reads = session.counter_reads();
    let zero = engine
        .service_collected_finish_records(&mut session, Vec::new(), 0, 0)
        .unwrap();
    assert!(zero.pending && !zero.progressed);
    assert_eq!(session.counter_reads(), reads);
    assert_eq!(collected_finish_terminal_originals(&engine), original);
    session.fail_counter_reads([true]);
    assert!(
        engine
            .service_collected_finish_records(&mut session, Vec::new(), 0, 1)
            .is_err()
    );
    assert_eq!(collected_finish_terminal_originals(&engine), original);
    assert_eq!(session.staged_discovery_len(), 1);
    let scans = engine.turnover.deep_scans;
    let mut settled = false;
    for _ in 0..32 {
        let before = engine.loader.loader_records_accepted;
        let progress = engine
            .service_collected_finish_records(&mut session, Vec::new(), 0, 1)
            .unwrap();
        assert!(
            engine.loader.loader_records_accepted - before <= 1,
            "one action cannot replay a whole prefix"
        );
        if engine.terminal.terminal_journal.is_none() {
            settled = true;
            break;
        }
        assert!(progress.pending);
    }
    assert!(
        settled,
        "the original terminal journal must reach its retained FIFO suffix instead of starving it"
    );
    assert_eq!(engine.loader.loader_records_accepted, 3);
    assert_eq!(session.staged_discovery_len(), 0);
    assert!(engine.terminal.terminal_batch.is_none());
    assert!(engine.loader_registry.context(owner).is_none());
    assert_eq!(
        session.detached,
        [owner],
        "the native close is never repeated"
    );
    assert_eq!(engine.turnover.deep_scans, scans);
    assert!(session.attached_slots.is_empty() && session.dynamic_attach_calls.is_empty());
}

#[test]
fn collected_finish_terminal_batch_respects_one_action() {
    let (mut engine, mut session, owner) = collected_finish_incomplete_terminal_route();
    let mut suffix = loader_record_for(owner, std::process::id());
    suffix.hook_ts_ns = 103;
    session
        .dequeues
        .push_back(Ok(Some(crate::events::DiscoveryItem::Record(suffix))));
    let mut collect = Engine::collect_discovery_records;
    engine
        .collect_terminal_batch(&mut session, &mut collect)
        .unwrap()
        .unwrap();
    let original = collected_finish_terminal_originals(&engine);
    assert_eq!(
        original.iter().map(|record| record.at).collect::<Vec<_>>(),
        [101, 102, 103]
    );
    assert!(engine.terminal.terminal_batch.as_ref().unwrap().complete());
    assert_eq!(
        engine.terminal_journal_for_test(),
        Some((owner, false, false))
    );
    let reads = session.counter_reads();
    assert!(
        engine
            .service_collected_finish_records(&mut session, Vec::new(), 0, 0)
            .unwrap()
            .pending
    );
    assert_eq!(session.counter_reads(), reads);
    assert_eq!(collected_finish_terminal_originals(&engine), original);
    session.fail_counter_reads([true]);
    assert!(
        engine
            .service_collected_finish_records(&mut session, Vec::new(), 0, 1)
            .is_err()
    );
    assert_eq!(collected_finish_terminal_originals(&engine), original);
    assert_eq!(engine.loader.loader_records_accepted, 0);
    let scans = engine.turnover.deep_scans;
    let mut settled = false;
    for _ in 0..32 {
        let before = engine.loader.loader_records_accepted;
        engine
            .service_collected_finish_records(&mut session, Vec::new(), 0, 1)
            .unwrap();
        let applied = engine.loader.loader_records_accepted - before;
        assert!(
            applied <= 1,
            "one terminal action dispatched {applied} originals from its retained batch"
        );
        let remaining = collected_finish_terminal_originals(&engine);
        assert!(engine.loader.loader_records_accepted <= 3);
        assert_eq!(
            remaining,
            original[engine.loader.loader_records_accepted as usize..],
            "only the exact undispatched originals remain; an accepted prefix cannot remain replayable"
        );
        if engine.terminal.terminal_journal.is_none() {
            settled = true;
            break;
        }
    }
    assert!(
        settled,
        "bounded dispatch and original registry cleanup must complete"
    );
    assert_eq!(engine.loader.loader_records_accepted, 3);
    assert_eq!(session.detached, [owner]);
    assert_eq!(engine.turnover.deep_scans, scans);
    assert!(session.attached_slots.is_empty() && session.dynamic_attach_calls.is_empty());
    let before = engine.loader.loader_records_accepted;
    engine
        .service_collected_finish_records(&mut session, Vec::new(), 0, 1)
        .unwrap();
    assert_eq!(
        engine.loader.loader_records_accepted, before,
        "no terminal original is replayed twice"
    );
}

struct CollectedFinishRetirementCase {
    _child: SystemScopeChildGuard,
    engine: Engine,
    session: ScriptedSession,
    release: std::sync::Arc<(std::sync::Mutex<bool>, std::sync::Condvar)>,
    returned: std::sync::mpsc::Receiver<()>,
}

impl CollectedFinishRetirementCase {
    fn new(fail_return: bool, leader_debt: bool) -> Self {
        let (child, mut engine, modules) = engine_with_one_accepted_provider();
        let child = SystemScopeChildGuard::new(child.into_inner());
        engine.inputs.scope = Scope::System;
        let release =
            std::sync::Arc::new((std::sync::Mutex::new(false), std::sync::Condvar::new()));
        let gate = std::sync::Arc::clone(&release);
        let (entered_sender, entered) = std::sync::mpsc::channel();
        let (returned_sender, returned) = std::sync::mpsc::channel();
        let retirement = crate::attach::RetirementFixture::new(
            &engine.publish.plan.slots,
            &engine.publish.pinned,
            Box::new(move |owned, producer| {
                if producer == crate::attach::ProducerProgram::UProbe("p11_return") {
                    entered_sender.send(()).map_err(|error| error.to_string())?;
                    let (lock, changed) = &*gate;
                    let released = changed
                        .wait_timeout_while(
                            lock.lock().unwrap(),
                            std::time::Duration::from_secs(5),
                            |ready| !*ready,
                        )
                        .map_err(|error| error.to_string())?;
                    if !*released.0 {
                        return Err("owned retirement release deadline".into());
                    }
                    returned_sender
                        .send(())
                        .map_err(|error| error.to_string())?;
                    if fail_return {
                        return Err("actual final native closer refused".into());
                    }
                }
                drop(owned);
                Ok(())
            }),
        );
        let mut session = ScriptedSession::default();
        session.global_retirement = Some(std::cell::RefCell::new(retirement));
        if leader_debt {
            let record = collected_finish_leader_exit(child.pid());
            engine.dispatch_lifecycle_record(
                &mut session,
                &record,
                &mut PendingViewRetirements::new(),
            );
            assert!(
                engine
                    .leader_exit.pending_leader_exit_views
                    .contains(&engine.view_table.views[0].id())
            );
        }
        let mut case = Self {
            _child: child,
            engine,
            session,
            release,
            returned,
        };
        // Install the release guard before any actual close can block. Only
        // apply_candidate/native handoff may mint and retain its ticket.
        let mut candidate = peer_candidate(&mut case.engine, &modules);
        candidate
            .delta
            .retire
            .push(case.engine.publish.plan.slots[0].clone());
        candidate.plan.deactivate(0);
        let outcome = case
            .engine
            .apply_candidate(&mut case.session, candidate, &mut true, false, &[])
            .unwrap();
        assert_eq!(outcome.disposition, ApplyDisposition::Deferred);
        assert!(case.engine.retire.pending_global_retirement.is_some());
        entered
            .recv_timeout(std::time::Duration::from_secs(2))
            .unwrap();
        case
    }

    fn release(&self) {
        *self.release.0.lock().unwrap() = true;
        self.release.1.notify_all();
    }
}

impl Drop for CollectedFinishRetirementCase {
    fn drop(&mut self) {
        self.release();
    }
}

#[test]
fn collected_finish_failed_ordinary_barrier_is_terminal_without_releasing_quarantine() {
    for fail_return in [false, true] {
        let mut case = CollectedFinishRetirementCase::new(fail_return, false);
        let mut original = collected_finish_leader_exit(case._child.pid());
        original.hook_ts_ns = 551;
        let held = case
            .engine
            .service_collected_finish_records(&mut case.session, vec![original], 0, 1)
            .unwrap();
        assert!(held.pending && !held.progressed);
        case.release();
        case.returned
            .recv_timeout(std::time::Duration::from_secs(2))
            .unwrap();
        let deadline = std::time::Instant::now() + std::time::Duration::from_secs(2);
        let terminal = loop {
            let result =
                case.engine
                    .service_collected_finish_records(&mut case.session, Vec::new(), 0, 1);
            if result.is_err()
                || case.engine.retire.pending_global_retirement.is_none()
                || case
                    .engine
                    .publish.counters
                    .object_skips
                    .iter()
                    .any(|skip| skip.subject == "global native retirement")
            {
                break result;
            }
            assert!(
                std::time::Instant::now() < deadline,
                "actual worker verdict"
            );
            std::thread::yield_now();
        };
        assert_eq!(case.engine.intake.pending_discovery_records.len(), 1);
        assert_eq!(
            case.engine.intake.pending_discovery_records[0].record.hook_ts_ns,
            551
        );
        if fail_return {
            assert!(
                terminal.is_err(),
                "a failed native barrier must end Finish, not wait for a second stop"
            );
            assert!(
                terminal
                    .unwrap_err()
                    .to_string()
                    .contains("ordinary native retirement failed")
            );
            let ticket = case.engine.retire.pending_global_retirement.as_ref().unwrap();
            let mut native = case
                .session
                .global_retirement
                .as_ref()
                .unwrap()
                .borrow_mut();
            assert!(native.blocking(), "failure retains original native custody");
            assert_eq!(native.poll(ticket), RetirementPoll::Refused);
            assert!(
                native.begin(&case.engine.publish.plan.slots).is_err(),
                "replacement stays blocked"
            );
            drop(native);
            assert!(case.engine.collected_finish_backlog_pending(0));
            let live = case
                .engine
                .service_backlog_quantum(&mut case.session)
                .unwrap();
            assert!(
                live.pending && !live.progressed,
                "ordinary live quarantine is unchanged"
            );
        } else {
            assert!(terminal.is_ok());
            assert!(case.engine.retire.pending_global_retirement.is_none());
            assert!(
                !case
                    .session
                    .global_retirement
                    .as_ref()
                    .unwrap()
                    .borrow()
                    .blocking()
            );
        }
        assert!(case.session.attached_slots.is_empty());
        assert!(case.session.replaced_slot_indices.is_empty());
    }
}

#[test]
fn collected_finish_disposes_settled_retirement_frame_without_admission() {
    // Native failure is never converted to terminal readiness. A successful
    // native receipt also cannot hide a different retained Engine assessment.
    for fail_return in [true, false] {
        let mut case = CollectedFinishRetirementCase::new(fail_return, true);
        let view = case.engine.view_table.views[0].id();
        let native = crate::attach::PidSessionFixture::new(&case.engine.view_table.views[0]);
        native.terminal(); // Existing native continuity leaf refuses new mutations.
        case.session.pid_continuity = Some(std::cell::RefCell::new(native));
        assert!(case.session.mutation_stopped());
        let initial = case
            .session
            .global_retirement
            .as_ref()
            .unwrap()
            .borrow()
            .polls;
        let counters = case.session.counter_reads();
        assert!(
            case.engine
                .service_collected_finish_records(&mut case.session, Vec::new(), 0, 0)
                .unwrap()
                .pending
        );
        assert_eq!(case.session.counter_reads(), counters);
        assert_eq!(
            case.session
                .global_retirement
                .as_ref()
                .unwrap()
                .borrow()
                .polls,
            initial
        );
        case.session.fail_counter_reads([true]);
        assert!(
            case.engine
                .service_collected_finish_records(&mut case.session, Vec::new(), 0, 1)
                .is_err()
        );
        assert!(case.engine.retire.pending_global_retirement.is_some());
        let held = case
            .engine
            .service_collected_finish_records(&mut case.session, Vec::new(), 0, 1)
            .unwrap();
        assert!(held.pending && !held.progressed);
        assert!(case.engine.leader_exit.pending_leader_exit_views.contains(&view));
        let scans = case.engine.turnover.deep_scans;
        case.release();
        case.returned
            .recv_timeout(std::time::Duration::from_secs(2))
            .unwrap();
        let deadline = std::time::Instant::now() + std::time::Duration::from_secs(2);
        loop {
            let result =
                case.engine
                    .service_collected_finish_records(&mut case.session, Vec::new(), 0, 1);
            if fail_return && let Err(error) = &result {
                assert!(
                    error
                        .to_string()
                        .contains("ordinary native retirement failed")
                );
                assert!(case.engine.retire.pending_global_retirement.is_some());
                assert!(case.engine.collected_finish_backlog_pending(0));
                assert!(case.engine.leader_exit.pending_leader_exit_views.contains(&view));
                assert!(
                    case.engine
                        .publish.counters
                        .object_skips
                        .iter()
                        .any(|skip| skip.subject == "global native retirement"
                            && skip.reason == "original static ownership remains uncertain; replacement admission is blocked")
                );
                break;
            }
            let progress = result.unwrap();
            if !case.engine.leader_exit.pending_leader_exit_views.is_empty() {
                assert!(
                    progress.pending,
                    "a settled native ticket cannot hide the still-owned matched assessment"
                );
            }
            if !fail_return && case.engine.retire.pending_global_retirement.is_none() {
                break;
            }
            assert!(
                std::time::Instant::now() < deadline,
                "actual native handoff did not reach its terminal verdict"
            );
            std::thread::yield_now();
        }
        assert_eq!(case.engine.turnover.deep_scans, scans);
        assert!(
            case.session.attached_slots.is_empty() && case.session.replaced_slot_indices.is_empty()
        );
        assert!(case.session.dynamic_attach_calls.is_empty());
    }

    // An ordinary successful ticket poll legitimately owes an ordinary frame.
    // Finish must discharge that retained debt conservatively, without running
    // a fresh admission frame or silently deleting the scheduling flag.
    let mut case = CollectedFinishRetirementCase::new(false, false);
    case.release();
    case.returned
        .recv_timeout(std::time::Duration::from_secs(2))
        .unwrap();
    let deadline = std::time::Instant::now() + std::time::Duration::from_secs(2);
    while case.engine.retire.pending_global_retirement.is_some() {
        case.engine
            .service_backlog_quantum(&mut case.session)
            .unwrap();
        assert!(std::time::Instant::now() < deadline);
        std::thread::yield_now();
    }
    assert!(case.engine.retire.global_retirement_frame_owed);
    assert!(case.engine.leader_exit.immediate_exec_recovery_frame);
    assert!(
        !case
            .session
            .global_retirement
            .as_ref()
            .unwrap()
            .borrow()
            .blocking()
    );
    // A different real retained subject supplies other counted Finish debt.
    // It must survive the hint-only action; the original retired owner's
    // refresh request must not be cleared by this independent assessment.
    let mut sibling = e06_spawn_sleeps(1).pop().unwrap();
    let sibling_id = case.engine.allocate_view_id().unwrap();
    let sibling_view = ProcessView::open(sibling_id, sibling.pid()).unwrap();
    let sibling_admission = sibling_view.view_admission();
    case.engine.view_table.views.push(sibling_view);
    let exit = collected_finish_leader_exit(sibling.pid());
    case.engine.dispatch_lifecycle_record(
        &mut case.session,
        &exit,
        &mut PendingViewRetirements::new(),
    );
    assert_eq!(
        case.engine.leader_exit.pending_leader_exit_views,
        BTreeSet::from([sibling_id])
    );
    assert_eq!(
        case.engine.leader_exit.pending_leader_exit_order[&sibling_id],
        Some(exit.hook_ts_ns)
    );
    let assessments = case.engine.leader_exit.pending_leader_exit_views.clone();
    let assessment_order = case.engine.leader_exit.pending_leader_exit_order.clone();
    let scans = case.engine.turnover.deep_scans;
    let slots = case.engine.publish.plan.slots.len();
    let pinned = case.engine.publish.pinned.pinned().count();
    let requests = case.engine.refresh_queue.snapshot_map_for_test();
    assert!(
        !requests.is_empty(),
        "the real retired owner still has unserved recovery work"
    );
    assert!(
        requests
            .iter()
            .all(|(pid, request)| request.owner.is_some_and(|owner| case
                .engine
                .view_table.views
                .iter()
                .any(|view| view.id() == owner && view.pid() == *pid)))
    );
    let unserved = case.engine.newcomer_stats(None);
    assert!(unserved.pending >= requests.len() as u64);
    let begins = case
        .session
        .global_retirement
        .as_ref()
        .unwrap()
        .borrow()
        .begins;
    let mut completed = false;
    let reads = case.session.counter_reads();
    let zero = case
        .engine
        .service_collected_finish_records(&mut case.session, Vec::new(), 0, 0)
        .unwrap();
    assert!(zero.pending && !zero.progressed);
    assert_eq!(case.session.counter_reads(), reads);
    assert!(case.engine.retire.global_retirement_frame_owed && case.engine.leader_exit.immediate_exec_recovery_frame);
    assert_eq!(case.engine.refresh_queue.snapshot_map_for_test(), requests);
    assert_eq!(case.engine.leader_exit.pending_leader_exit_views, assessments);
    assert_eq!(case.engine.leader_exit.pending_leader_exit_order, assessment_order);
    let hint = case
        .engine
        .service_collected_finish_records(&mut case.session, Vec::new(), 0, 1)
        .unwrap();
    assert!(
        hint.progressed && hint.pending,
        "the actual owed hint is disposed, but the unchanged matched assessment still prevents Finish readiness"
    );
    assert!(!case.engine.retire.global_retirement_frame_owed);
    assert!(!case.engine.leader_exit.immediate_exec_recovery_frame);
    assert_eq!(case.engine.leader_exit.pending_leader_exit_views, assessments);
    assert_eq!(case.engine.leader_exit.pending_leader_exit_order, assessment_order);
    assert_eq!(case.engine.refresh_queue.snapshot_map_for_test(), requests);
    assert!(
        case.engine
            .view_table.views
            .iter()
            .find(|view| view.id() == sibling_id)
            .unwrap()
            .view_admission()
            .same_allocation(&sibling_admission)
    );
    let mut dispositions = usize::from(hint.progressed);
    sibling.reap().unwrap();
    assert_eq!(
        case.engine
            .view_table.views
            .iter()
            .find(|view| view.id() == sibling_id)
            .unwrap()
            .original_exited(),
        Ok(true)
    );
    for _ in 1..32 {
        let owed = case.engine.retire.global_retirement_frame_owed;
        let progress = case
            .engine
            .service_collected_finish_records(&mut case.session, Vec::new(), 0, 1)
            .unwrap();
        if owed && !case.engine.retire.global_retirement_frame_owed {
            assert!(progress.progressed);
            dispositions += 1;
        }
        if !progress.pending {
            completed = true;
            break;
        }
    }
    assert!(
        completed,
        "an actual settled ticket's frame debt cannot wait forever for forbidden fresh admission"
    );
    assert!(!case.engine.retire.global_retirement_frame_owed);
    assert!(!case.engine.leader_exit.immediate_exec_recovery_frame);
    assert_eq!(
        dispositions, 1,
        "one bounded terminal-hint disposition reports actual progress"
    );
    assert_eq!(
        case.engine.refresh_queue.snapshot_map_for_test(),
        requests,
        "the same original pid/serial/owner/binding stays disclosed as unserved, not credited as a new frame"
    );
    let after = case.engine.newcomer_stats(None);
    assert_eq!(
        (
            after.pending,
            after.admitted,
            after.admitted_unknown,
            after.dropped,
            after.dropped_unknown
        ),
        (
            unserved.pending,
            unserved.admitted,
            unserved.admitted_unknown,
            unserved.dropped,
            unserved.dropped_unknown
        )
    );
    assert_eq!(case.engine.turnover.deep_scans, scans);
    assert_eq!(case.engine.publish.plan.slots.len(), slots);
    assert_eq!(case.engine.publish.pinned.pinned().count(), pinned);
    assert_eq!(
        case.session
            .global_retirement
            .as_ref()
            .unwrap()
            .borrow()
            .begins,
        begins
    );
    assert!(
        case.session.attached_slots.is_empty() && case.session.replaced_slot_indices.is_empty()
    );
    assert!(case.session.dynamic_attach_calls.is_empty());
}

#[test]
fn collected_finish_pending_graph_retains_actual_view_and_id() {
    let (child, mut engine, _) = engine_with_one_accepted_provider();
    let mut child = SystemScopeChildGuard::new(child.into_inner());
    engine.inputs.scope = Scope::System;
    let view = engine.view_table.views[0].id();
    let admission = engine.view_table.views[0].view_admission();
    let provider = engine.publish.plan.slots[0].object;
    assert!(engine.publish.pinned.view_claims(view).is_some());
    assert!(
        engine
            .publish.modules
            .iter()
            .any(|module| module.scanned.view == view)
    );
    assert!(engine.publish.pinned.summary(provider).is_some());
    child.reap().unwrap();
    assert_eq!(engine.view_table.views[0].original_exited(), Ok(true));
    let mut session = ScriptedSession::default();
    engine.update_counter_snapshot(&session).unwrap();
    engine.dispatch_lifecycle_record(
        &mut session,
        &collected_finish_leader_exit(child.pid()),
        &mut PendingViewRetirements::new(),
    );
    assert!(engine.leader_exit.pending_leader_exit_views.contains(&view));
    let reads = session.counter_reads();
    let zero = engine
        .service_collected_finish_records(&mut session, Vec::new(), 0, 0)
        .unwrap();
    assert!(zero.pending && !zero.progressed);
    assert_eq!(session.counter_reads(), reads);
    assert!(engine.view_table.views[0].view_admission().same_allocation(&admission));

    let mut observed_graph = false;
    for _ in 0..32 {
        let progress = engine
            .service_collected_finish_records(&mut session, Vec::new(), 0, 1)
            .unwrap();
        let graph_retained = engine
            .publish.modules
            .iter()
            .any(|module| module.scanned.view == view)
            || engine.publish.pinned.view_claims(view).is_some()
            || engine.retire.pending_retirements.contains(&view);
        if graph_retained {
            observed_graph = true;
            let actual_view_retained = engine.view_table.views.iter().any(|owner| {
                owner.id() == view && owner.view_admission().same_allocation(&admission)
            });
            // Exercise the actual allocator, not merely a numeric debt set.
            let probe = engine.allocate_view_id().unwrap();
            let original_id_reusable = probe == view;
            engine.release_view_id(probe);
            assert!(
                progress.pending && actual_view_retained && !original_id_reusable,
                "graph custody is still required: pending={} actual_view={} id_reusable={}",
                progress.pending,
                actual_view_retained,
                original_id_reusable,
            );
        }
        if !progress.pending {
            break;
        }
    }
    assert!(
        observed_graph,
        "the control must reach actual retained graph inputs"
    );
    assert_eq!(engine.turnover.deep_scans, 0);
    assert!(session.attached_slots.is_empty() && session.dynamic_attach_calls.is_empty());
}
