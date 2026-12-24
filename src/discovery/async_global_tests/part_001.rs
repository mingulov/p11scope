
struct Case {
    // ParkedSleep owns kill+wait on drop; push the guard, never release.
    child: ParkedSleep,
    engine: Engine,
    session: ScriptedSession,
    modules: Vec<ScannedModule>,
    release: Arc<(Mutex<bool>, Condvar)>,
    entered: mpsc::Receiver<()>,
}

impl Case {
    fn new() -> Self {
        Self::with_close_failure(false)
    }

    fn with_close_failure(fail_return: bool) -> Self {
        let (child, mut engine, modules) = engine_with_one_accepted_provider();
        // The ParkedSleep stays intact through all fallible fixture
        // setup below, then moves into the `Self` under construction
        // (whose ParkedSleep field owns kill+wait on drop), so no
        // panic can intervene before an owner exists.
        engine.inputs.scope = Scope::System;
        let release = Arc::new((Mutex::new(false), Condvar::new()));
        let gate = Arc::clone(&release);
        let (sender, entered) = mpsc::channel();
        let fixture = RetirementFixture::new(
            &engine.publish.plan.slots,
            &engine.publish.pinned,
            Box::new(move |owned: OwnedLink, producer| {
                if producer == ProducerProgram::UProbe("p11_return") {
                    sender.send(()).map_err(|error| error.to_string())?;
                    let (lock, changed) = &*gate;
                    let ready = changed
                        .wait_timeout_while(
                            lock.lock().unwrap(),
                            Duration::from_secs(5),
                            |released| !*released,
                        )
                        .map_err(|error| error.to_string())?;
                    if !*ready.0 {
                        return Err("owned test release deadline".into());
                    }
                    if fail_return {
                        return Err("actual closer refused the final owned link".into());
                    }
                }
                drop(owned);
                Ok(())
            }),
        );
        let mut session = ScriptedSession::default();
        session.global_retirement = Some(RefCell::new(fixture));
        Self {
            child,
            engine,
            session,
            modules,
            release,
            entered,
        }
    }

    fn candidate(&mut self) -> LiveCandidate {
        let mut candidate = peer_candidate(&mut self.engine, &self.modules);
        candidate
            .delta
            .retire
            .push(self.engine.publish.plan.slots[0].clone());
        candidate.plan.deactivate(0);
        candidate
    }

    fn hold_pending(&mut self) {
        let ticket = self
            .session
            .begin_global_static_retirement(&self.engine.publish.plan.slots)
            .unwrap()
            .unwrap();
        for index in ticket.retired_slots() {
            self.engine.publish.plan.deactivate(*index);
        }
        self.engine.retire.pending_global_retirement = Some(ticket);
        self.entered.recv_timeout(Duration::from_secs(2)).unwrap();
    }

    fn release(&self) {
        *self.release.0.lock().unwrap() = true;
        self.release.1.notify_all();
    }

    fn bounded_scope(&mut self) -> tempfile::TempDir {
        let (bounded, directory) = engine_over_cgroup_naming(&[self.child.pid()]);
        self.engine.inputs.scope = bounded.inputs.scope;
        self.engine.frame.frame_work_budget_ns = u64::MAX;
        directory
    }

    fn full_requests(&mut self) {
        self.engine
            .request_refresh_consumed(self.child.pid(), Some(11));
        for offset in 0..MAX_PENDING_REFRESH - 1 {
            assert!(
                self.engine
                    .request_refresh(FAKE_PID_FLOOR + offset as u32, Some(20 + offset as u64))
            );
        }
        assert_eq!(self.engine.refresh_queue.len(), MAX_PENDING_REFRESH);
    }

    fn scan_context(
        &mut self,
        view: ProcessViewId,
        mapping: Option<MapEntry>,
    ) -> PendingLoaderScanKey {
        let object = self.engine.publish.plan.slots[0].object;
        let offset = mapping
            .as_ref()
            .map_or(0x1000, |mapping| mapping.file_offset + 1);
        let prepared = self
            .engine
            .loader_registry
            .preflight(LoaderContextSpec {
                view,
                loader: object,
                mapping,
                hook: scopekit_elf::SymbolFact {
                    virtual_address: offset,
                    file_offset: offset,
                },
                state_address: None,
            })
            .unwrap();
        let context = self.engine.loader_registry.prepare(prepared).unwrap();
        self.engine.loader_registry.mark_attached(context).unwrap();
        PendingLoaderScanKey { view, context }
    }
}

impl Drop for Case {
    fn drop(&mut self) {
        self.release();
        // child field drops itself (kill+wait) after release.
    }
}

fn wait_for(mut predicate: impl FnMut() -> bool) {
    let deadline = Instant::now() + Duration::from_secs(2);
    while !predicate() {
        assert!(
            Instant::now() < deadline,
            "actual worker close did not settle"
        );
        std::thread::sleep(Duration::from_millis(1));
    }
}

#[test]
fn async_global_cgroup_departure_defers_conservative_replay_until_actual_close() {
    let (fixture, mut engine, mut session, scope) = exec_rearm_cgroup_twin_route();
    engine.frame.frame_work_budget_ns = u64::MAX;
    let pid = fixture.child.id();
    let peer = fixture.peers[0].id();
    let original = engine.view_table.views[0].id();
    let original_admission = engine.view_table.views[0].view_admission();
    let sibling = engine.view_table.views[1].view_admission();
    let slots = engine.publish.plan.slots.len();
    let attachments = session.attached_slots.iter().sum::<usize>();
    let detaches = session.detached_slot_indices.len();
    let held = engine.publish.pinned.pinned().count();
    let release = Arc::new((Mutex::new(false), Condvar::new()));
    struct ReleaseOnDrop(Arc<(Mutex<bool>, Condvar)>);
    impl Drop for ReleaseOnDrop {
        fn drop(&mut self) {
            *self.0.0.lock().unwrap() = true;
            self.0.1.notify_all();
        }
    }
    let release_guard = ReleaseOnDrop(Arc::clone(&release));
    let gate = Arc::clone(&release);
    let (sender, entered) = mpsc::channel();
    session.global_retirement = Some(RefCell::new(RetirementFixture::new(
        &engine.publish.plan.slots,
        &engine.publish.pinned,
        Box::new(move |owned, producer| {
            if producer == ProducerProgram::UProbe("p11_return") {
                sender.send(()).map_err(|error| error.to_string())?;
                let (lock, changed) = &*gate;
                let released = changed
                    .wait_timeout_while(lock.lock().unwrap(), Duration::from_secs(5), |ready| {
                        !*ready
                    })
                    .map_err(|error| error.to_string())?;
                if !*released.0 {
                    return Err("owned Cgroup retirement release deadline".into());
                }
            }
            drop(owned);
            Ok(())
        }),
    )));
    // A complete actual scope listing proves departure while the original
    // process stays alive. No EXIT hint or forged pending ticket is supplied.
    e06_write_listing(scope.path(), &[peer]);
    let outcome = apply_ordinary_batch(&mut engine, &mut session, Vec::new()).unwrap();
    assert!(
        session.detached_slot_indices[detaches..]
            .iter()
            .all(Vec::is_empty),
        "conservative retirement cannot synchronously close static links before its handoff"
    );
    assert!(
        engine.retire.pending_global_retirement.is_some(),
        "authoritative departure must defer its conservative native retirement"
    );
    assert!(!outcome.required_complete);
    entered.recv_timeout(Duration::from_secs(2)).unwrap();
    assert!(engine.retire.pending_retirements.contains(&original));
    assert_eq!(engine.publish.pinned.pinned().count(), held);
    assert_eq!(session.attached_slots.iter().sum::<usize>(), attachments);
    assert!(
        engine
            .view_table.views
            .iter()
            .any(|view| view.view_admission().same_allocation(&sibling))
    );
    let replay = engine.replay_pending_conservative(
        &mut session,
        &mut true,
        &mut PendingViewRetirements::new(),
    );
    assert_eq!(replay.disposition, ApplyDisposition::Deferred);
    let scans = engine.turnover.deep_scans;
    e06_write_listing(scope.path(), &[pid, peer]);
    for _ in 0..3 {
        apply_ordinary_batch(&mut engine, &mut session, Vec::new()).unwrap();
        assert!(engine.retire.pending_retirements.contains(&original));
        assert_eq!(engine.turnover.deep_scans, scans);
        assert_eq!(engine.publish.plan.slots.len(), slots);
        assert_eq!(session.attached_slots.iter().sum::<usize>(), attachments);
    }
    drop(release_guard);
    wait_for(|| {
        engine.service_backlog_quantum(&mut session).unwrap();
        engine.retire.pending_global_retirement.is_none()
    });
    assert!(engine.take_immediate_exec_recovery_frame());
    apply_ordinary_batch(&mut engine, &mut session, Vec::new()).unwrap();
    let admitted = engine.view_table.views.iter().find(|view| view.pid() == pid).unwrap();
    assert!(
        !admitted
            .view_admission()
            .same_allocation(&original_admission)
    );
    assert!(!engine.retire.pending_retirements.contains(&original));
    assert!(session.attached_slots.iter().sum::<usize>() > attachments);
    assert!(engine.turnover.deep_scans > scans);
    assert!(!engine.retire.global_retirement_frame_owed);
}

#[test]
fn async_global_owned_only_retire_detaches_synchronously_without_ticket() {
    // An owned-run ExecRefresh retires only the owned child's own stale
    // entry slots: they detach synchronously (exactly as an exact-PID
    // capture always did) instead of parking an async global ticket, so
    // the refresh tick completes inside the pause deadline.
    let mut case = Case::new();
    case.engine.owned_run.owned_run_pid = Some(case.child.pid());
    let candidate = case.candidate();
    let outcome = case
        .engine
        .apply_candidate(&mut case.session, candidate, &mut true, false, &[])
        .unwrap();
    assert_eq!(outcome.disposition, ApplyDisposition::Accepted);
    assert!(
        case.engine.retire.pending_global_retirement.is_none(),
        "owned-only retirement must not park an async global ticket"
    );
    assert_eq!(
        case.session
            .global_retirement
            .as_ref()
            .unwrap()
            .borrow()
            .begins,
        0,
        "owned-only retirement never begins the async worker"
    );
    assert!(
        case.session
            .detached_slot_indices
            .iter()
            .any(|slots| !slots.is_empty()),
        "owned-only retirement detaches synchronously like an exact-PID capture"
    );
}

#[test]
fn async_global_owned_only_retire_covers_split_identity_prearm_pin() {
    use crate::discovery::identity::test_fixture::{
        module as fixture_module, own_all_raws, real_scan_pin,
    };
    // Lane-A (pre-6.8 overlay) split twin of the owned-only sync retire:
    // the retiring static slot hangs off the pre-arm pin — a distinct pin
    // over identical bytes — while the owned-view module's entry objects
    // name the scanned identity. Same file, same run capture: the retire
    // must still detach synchronously inside the pause tick instead of
    // parking an async global ticket (on 6.6 the ticket parked the tick
    // incomplete, the pause went partial, and first-burst calls raced).
    let mut case = Case::new();
    case.engine.owned_run.owned_run_pid = Some(case.child.pid());
    let slot_object = case.engine.publish.plan.slots[0].object;
    let summary = case.engine.publish.pinned.summary(slot_object).unwrap();
    let (path, sha) = (summary.path.to_string(), summary.sha256.to_string());
    assert!(!sha.is_empty(), "the accepted pin carries a digest");
    assert!(
        case.engine.publish.modules[0]
            .entry_objects
            .iter()
            .flatten()
            .any(|id| *id == slot_object),
        "entry objects name the scanned identity"
    );
    // The pre-arm-side pin: the same bytes seen through the overlay's
    // other device (lane A renders the backing identity in maps while the
    // pin holds the overlay one).
    let mut split_key = summary.key;
    split_key.device.minor = split_key.device.minor.wrapping_add(1);
    let mut split = real_scan_pin(std::path::Path::new(&path), Some(split_key), 2, &sha);
    own_all_raws(&mut split);
    let skips = case.engine.publish.pinned.absorb(split);
    assert!(skips.is_empty(), "{skips:?}");
    let split_pin = case
        .engine
        .publish.pinned
        .id_for_scanned(&fixture_module(split_key), split_key, &path)
        .unwrap();
    assert_ne!(split_pin, slot_object, "the split mints a distinct pin");
    let mut candidate = case.candidate();
    // The retire delta carries the pre-arm pin identity, the way a live
    // static→exact transition retires its static slots on the lane-A
    // split; the committed plan keeps its scanned identity and stays
    // attach-index valid.
    assert_eq!(
        candidate.delta.retire.len(),
        1,
        "the only retirement is the accepted slot"
    );
    candidate.delta.retire[0].object = split_pin;
    let outcome = case
        .engine
        .apply_candidate(&mut case.session, candidate, &mut true, false, &[])
        .unwrap();
    assert_eq!(outcome.disposition, ApplyDisposition::Accepted);
    assert!(
        case.engine.retire.pending_global_retirement.is_none(),
        "split-identity owned retirement must not park an async global ticket"
    );
    assert_eq!(
        case.session
            .global_retirement
            .as_ref()
            .unwrap()
            .borrow()
            .begins,
        0,
        "split-identity owned retirement never begins the async worker"
    );
    assert!(
        case.session
            .detached_slot_indices
            .iter()
            .any(|slots| !slots.is_empty()),
        "split-identity owned retirement detaches synchronously like an exact-PID capture"
    );
}

#[test]
fn async_global_owned_only_retire_covers_module_first_seen_in_candidate() {
    // Pre-arm on a split-identity (pre-6.8 overlay) file: the static
    // pre-arm slots are live before any module is committed, and the
    // first scan's candidate both introduces the owned child's module and
    // retires those static slots (static -> exact transition). Ownership
    // must be judged against the candidate's modules too; otherwise the
    // retire parks an async global ticket, the pause tick stays
    // incomplete and the owned child is released before attach.
    let mut case = Case::new();
    case.engine.owned_run.owned_run_pid = Some(case.child.pid());
    let candidate = case.candidate();
    assert!(
        candidate.modules.iter().any(|module| {
            module
                .entry_objects
                .iter()
                .flatten()
                .any(|id| *id == candidate.delta.retire[0].object)
        }),
        "the candidate's module names the retiring slot's object"
    );
    case.engine.publish.modules.clear();
    let outcome = case
        .engine
        .apply_candidate(&mut case.session, candidate, &mut true, false, &[])
        .unwrap();
    assert_eq!(outcome.disposition, ApplyDisposition::Accepted);
    assert!(
        case.engine.retire.pending_global_retirement.is_none(),
        "a module first seen in the candidate still owns the retire"
    );
    assert_eq!(
        case.session
            .global_retirement
            .as_ref()
            .unwrap()
            .borrow()
            .begins,
        0
    );
    assert!(
        case.session
            .detached_slot_indices
            .iter()
            .any(|slots| !slots.is_empty()),
        "the retire detaches synchronously inside the tick"
    );
}

#[test]
fn async_global_owned_only_retire_covers_candidate_module_without_entry_objects() {
    // The live pre-6.8 shape: the transition candidate's module has no
    // table entry objects bound yet, so only the module's own object ties
    // the retiring static slot (on that same file) to the owned child.
    let mut case = Case::new();
    case.engine.owned_run.owned_run_pid = Some(case.child.pid());
    let mut candidate = case.candidate();
    let retiring = candidate.delta.retire[0].object;
    assert!(
        candidate
            .modules
            .iter()
            .any(|module| module.object == retiring),
        "the retiring slot sits on a candidate module's own file"
    );
    for module in &mut candidate.modules {
        module.scanned.tables.clear();
        module.entry_objects.clear();
    }
    case.engine.publish.modules.clear();
    let outcome = case
        .engine
        .apply_candidate(&mut case.session, candidate, &mut true, false, &[])
        .unwrap();
    assert!(
        case.engine.retire.pending_global_retirement.is_none(),
        "the module's own object still owns the retire"
    );
    assert_eq!(
        case.session
            .global_retirement
            .as_ref()
            .unwrap()
            .borrow()
            .begins,
        0
    );
    assert!(
        case.session
            .detached_slot_indices
            .iter()
            .any(|slots| !slots.is_empty()),
        "the retire detaches synchronously inside the tick"
    );
    assert_ne!(outcome.disposition, ApplyDisposition::Deferred);
}

#[test]
fn async_global_candidate_module_of_unowned_view_keeps_async_ticket() {
    // Guard twin: the candidate's module belongs to a view that is not
    // the owned run child, so the same module-first-seen retire keeps
    // the ordinary async global path.
    let mut case = Case::new();
    case.engine.owned_run.owned_run_pid = Some(case.child.pid().wrapping_add(1_000_000));
    let candidate = case.candidate();
    case.engine.publish.modules.clear();
    let outcome = case
        .engine
        .apply_candidate(&mut case.session, candidate, &mut true, false, &[])
        .unwrap();
    assert_eq!(outcome.disposition, ApplyDisposition::Deferred);
    assert!(case.engine.retire.pending_global_retirement.is_some());
    assert_eq!(
        case.session
            .global_retirement
            .as_ref()
            .unwrap()
            .borrow()
            .begins,
        1
    );
}

#[test]
fn async_global_unowned_retire_keeps_async_ticket() {
    // Guard twin: without an owned run child, the same candidate keeps
    // the ordinary async global path.
    let mut case = Case::new();
    let candidate = case.candidate();
    let outcome = case
        .engine
        .apply_candidate(&mut case.session, candidate, &mut true, false, &[])
        .unwrap();
    assert_eq!(outcome.disposition, ApplyDisposition::Deferred);
    assert!(case.engine.retire.pending_global_retirement.is_some());
    assert_eq!(
        case.session
            .global_retirement
            .as_ref()
            .unwrap()
            .borrow()
            .begins,
        1
    );
}

#[test]
fn async_global_candidate_handoff_keeps_only_actual_historical_retired_prefix() {
    let mut case = Case::new();
    let prior_pins = case.engine.publish.pinned.pinned().count();
    let prior_modules = case.engine.publish.modules.clone();
    let peers = e06_spawn_sleeps(1);
    let peer = peers[0].pid();
    let view = ProcessView::open(ProcessViewId::for_test(4), peer).unwrap();
    let module = child_provider_modules(&view)[1].clone();
    case.engine.newcomer.newcomer_first_seen.insert(peer, Some(17));
    assert!(case.engine.request_refresh(peer, Some(23)));
    let original = case.engine.refresh_queue[&peer].clone();
    let mut pins = case.engine.publish.pinned.clone();
    let skipped = pins.absorb(pin_test_modules(&view, std::slice::from_ref(&module)));
    let mut candidate = case
        .engine
        .live_candidate(pins, vec![case.modules[0].clone(), module], skipped)
        .unwrap();
    candidate
        .delta
        .retire
        .push(case.engine.publish.plan.slots[0].clone());
    candidate.plan.deactivate(0);
    let outcome = case
        .engine
        .apply_candidate(&mut case.session, candidate, &mut true, false, &[&view])
        .unwrap();
    assert_eq!(outcome.disposition, ApplyDisposition::Deferred);
    case.entered.recv_timeout(Duration::from_secs(2)).unwrap();
    assert_eq!(case.engine.publish.plan.slots.len(), 1);
    assert!(!case.engine.publish.plan.is_active(0));
    assert_eq!(case.engine.publish.pinned.pinned().count(), prior_pins);
    assert_eq!(case.engine.publish.modules, prior_modules);
    assert!(
        case.session.attached_slots.is_empty() && case.session.replaced_slot_indices.is_empty()
    );
    assert!(outcome.static_failures.is_empty() && outcome.static_completions.is_empty());
    assert!(!outcome.accepted() && !outcome.required_complete() && !outcome.detach_failed);
    assert!(case.engine.retire.pending_global_retirement.is_some());
    assert!(outcome.unpublished_views.contains(&view.id()));
    assert_eq!(case.engine.view_table.views.len(), 1);
    assert_eq!(case.engine.refresh_queue[&peer], original);
    assert_eq!(case.engine.newcomer.newcomer_first_seen[&peer], Some(17));
}

#[test]
fn async_global_replacement_only_candidate_defers_without_new_target_failure() {
    let mut case = Case::new();
    let mut candidate = case
        .engine
        .live_candidate(
            case.engine.publish.pinned.clone(),
            vec![case.modules[0].clone()],
            vec![],
        )
        .unwrap();
    assert!(candidate.delta.new.is_empty());
    candidate
        .delta
        .replace
        .push(candidate.plan.slots[0].clone());
    let outcome = case
        .engine
        .apply_candidate(&mut case.session, candidate, &mut true, false, &[])
        .unwrap();
    assert_eq!(outcome.disposition, ApplyDisposition::Deferred);
    case.entered.recv_timeout(Duration::from_secs(2)).unwrap();
    assert!(!case.engine.publish.plan.is_active(0));
    assert!(case.session.replaced_slot_indices.is_empty());
    assert!(outcome.static_failures.is_empty());
}

#[test]
fn async_global_pending_candidate_cannot_allocate_or_admit_a_repeated_prefix() {
    let mut case = Case::new();
    case.hold_pending();
    let prior_len = case.engine.publish.plan.slots.len();
    for _ in 0..3 {
        let candidate = case
            .engine
            .live_candidate(case.engine.publish.pinned.clone(), case.modules.clone(), vec![])
            .unwrap();
        let outcome = case
            .engine
            .apply_candidate(&mut case.session, candidate, &mut true, false, &[])
            .unwrap();
        assert_eq!(outcome.disposition, ApplyDisposition::Deferred);
        assert_eq!(case.engine.publish.plan.slots.len(), prior_len);
        assert!(outcome.static_failures.is_empty() && !outcome.detach_failed);
        assert!(
            case.session.attached_slots.is_empty() && case.session.detached_slot_indices.is_empty()
        );
    }
    assert_eq!(
        case.session
            .global_retirement
            .as_ref()
            .unwrap()
            .borrow()
            .begins,
        1
    );
}

#[test]
fn async_global_empty_queue_poll_keeps_pending_without_progress_or_scan() {
    let mut case = Case::new();
    case.hold_pending();
    let scans = case.engine.turnover.deep_scans;
    let counters = case.session.counter_reads();
    assert!(case.engine.discovery_backlog_pending(0));
    let outcome = case
        .engine
        .service_backlog_quantum(&mut case.session)
        .unwrap();
    assert!(outcome.pending && !outcome.progressed && !outcome.changed);
    assert_eq!(case.engine.turnover.deep_scans, scans);
    assert_eq!(
        case.session.counter_reads(),
        counters + 1,
        "read-only loss evidence remains fresh while mutation waits"
    );
    assert!(
        case.session
            .global_retirement
            .as_ref()
            .unwrap()
            .borrow()
            .polls
            > 0
    );
}

#[test]
fn async_global_settlement_requests_one_fresh_frame_and_keeps_original_intent() {
    let mut case = Case::new();
    let pid = case.child.pid();
    case.engine.request_refresh(pid, Some(123));
    let original = case.engine.refresh_queue[&pid].clone();
    case.hold_pending();
    case.release();
    wait_for(|| {
        case.session
            .global_retirement
            .as_ref()
            .unwrap()
            .borrow()
            .released()
            == 2
    });
    let outcome = case
        .engine
        .service_backlog_quantum(&mut case.session)
        .unwrap();
    assert!(outcome.progressed);
    assert!(case.engine.retire.pending_global_retirement.is_none());
    assert_eq!(case.engine.refresh_queue[&pid].serial, original.serial);
    assert_eq!(case.engine.refresh_queue[&pid].owner, original.owner);
    assert_eq!(
        case.engine.refresh_queue[&pid].first_seen_ns,
        original.first_seen_ns
    );
    assert!(case.engine.take_immediate_exec_recovery_frame());
    assert!(!case.engine.take_immediate_exec_recovery_frame());
    assert!(case.session.attached_slots.is_empty());
}

#[test]
fn async_global_deferred_apply_does_not_settle_original_exec_markers() {
    let mut case = Case::new();
    let view = case.engine.view_table.views[0].id();
    let pid = case.child.pid();
    case.engine.request_refresh(pid, Some(456));
    let serial = case.engine.refresh_queue[&pid].serial;
    case.engine.view_table.exec_rearm_views.insert(view, Some(serial));
    let outcome = ApplyOutcome {
        disposition: ApplyDisposition::Deferred,
        ..ApplyOutcome::default()
    };
    case.engine
        .settle_applied_exec_rearms([(view, serial)], &BTreeSet::new(), &outcome);
    assert_eq!(case.engine.view_table.exec_rearm_views.get(&view), Some(&Some(serial)));
    assert_eq!(case.engine.refresh_queue[&pid].serial, serial);
}

#[test]
fn async_global_h5_handoff_keeps_selected_request_and_whole_head() {
    let mut case = Case::new();
    let _scope = case.bounded_scope();
    case.full_requests();
    let original = case.engine.refresh_queue.snapshot_map_for_test();
    let mut records = vec![refresh_exec(9_000_000), refresh_exec(FAKE_PID_FLOOR)];
    let mut collect = |_: &mut dyn EngineSession| Ok((Vec::new(), 0));
    case.engine
        .process_discovery_records(
            &mut case.session,
            &mut records,
            &mut PendingViewRetirements::new(),
            &mut true,
            &mut collect,
            &mut PauseClosure::new(true),
        )
        .unwrap();
    assert!(
        case.engine.retire.pending_global_retirement.is_some(),
        "the actual inventory scan retired the accepted original pair"
    );
    case.entered.recv_timeout(Duration::from_secs(2)).unwrap();
    assert!(
        case.engine
            .pressure.pressure_episode
            .as_ref()
            .unwrap()
            .ruled_out
            .is_empty(),
        "a deferred selected request has not been ruled out"
    );
    assert_eq!(case.engine.refresh_queue.snapshot_map_for_test(), original);
    assert_eq!(case.engine.intake.pending_discovery_records.len(), 2);
    assert_eq!(
        case.engine.intake.pending_discovery_records[0].record.pid_tgid >> 32,
        9_000_000
    );
    assert_eq!(case.engine.pressure.pressure_service_passes, 1);
    let scans = case.engine.turnover.deep_scans;
    for _ in 0..3 {
        let outcome = case
            .engine
            .service_backlog_quantum(&mut case.session)
            .unwrap();
        assert!(outcome.pending && !outcome.progressed);
    }
    assert_eq!(case.engine.turnover.deep_scans, scans);
    assert_eq!(case.engine.intake.discovery_truncated, 0);
    assert_eq!(case.engine.pressure.pressure_service_passes, 1);
}

#[test]
fn async_global_mid_batch_handoff_preserves_due_fallback_instead_of_scanning() {
    let mut case = Case::new();
    let _scope = case.bounded_scope();
    case.full_requests();
    let peers = e06_spawn_sleeps(1);
    let other = ProcessView::open(ProcessViewId::for_test(4), peers[0].pid()).unwrap();
    let other_id = other.id();
    case.engine.view_table.views.push(other);
    // This other held view is outside the selected pressure transaction. Its
    // deferred scan can outlive a context, but must wait behind the boundary.
    let due = PendingLoaderScanKey {
        view: other_id,
        context: LoaderContextId::from_case_id(9),
    };
    case.engine.loader.pending_loader_scans.insert(due, (77, 1));
    let outcome = case
        .engine
        .apply_discovery_batch(&mut case.session, vec![refresh_exec(9_000_000).record], 0)
        .unwrap();
    assert!(outcome, "the actual retired historical prefix changed");
    assert!(case.engine.retire.pending_global_retirement.is_some());
    case.entered.recv_timeout(Duration::from_secs(2)).unwrap();
    assert_eq!(
        case.engine.loader.pending_loader_scans.get(&due),
        Some(&(77, 1)),
        "fallback must retain its original queued intent until a fresh scoped frame"
    );
    assert_eq!(case.engine.intake.discovery_truncated, 0);
    assert!(case.session.attached_slots.is_empty());
}

#[test]
fn async_global_pending_frames_preserve_scope_and_all_original_ages() {
    let mut case = Case::new();
    let scope = case.bounded_scope();
    let pid = case.child.pid();
    case.engine.request_refresh_consumed(pid, Some(123));
    case.engine.newcomer.newcomer_first_seen.insert(9_000_000, Some(321));
    let requests = case.engine.refresh_queue.snapshot_map_for_test();
    let newcomers = case.engine.newcomer.newcomer_first_seen.clone();
    let scans = case.engine.turnover.deep_scans;
    case.hold_pending();
    // Enumeration now sees a different population. Pending must not prune the
    // original request/arrival population or manufacture another candidate.
    e06_write_listing(scope.path(), &[]);
    for _ in 0..3 {
        refresh_inventory_with(&mut case.engine, &mut case.session);
    }
    assert_eq!(case.engine.refresh_queue.snapshot_map_for_test(), requests);
    assert_eq!(case.engine.newcomer.newcomer_first_seen, newcomers);
    assert_eq!(case.engine.turnover.deep_scans, scans);
    assert_eq!(case.engine.publish.plan.slots.len(), 1);
    assert!(case.session.attached_slots.is_empty());
}

#[test]
fn async_global_close_refusal_keeps_quarantine_without_recovery_credit() {
    let mut case = Case::with_close_failure(true);
    case.hold_pending();
    case.release();
    wait_for(|| {
        case.session
            .global_retirement
            .as_ref()
            .unwrap()
            .borrow_mut()
            .poll(case.engine.retire.pending_global_retirement.as_ref().unwrap())
            == crate::attach::RetirementPoll::Refused
    });
    for _ in 0..3 {
        let outcome = case
            .engine
            .service_backlog_quantum(&mut case.session)
            .unwrap();
        assert!(outcome.pending && !outcome.progressed && !outcome.changed);
        assert!(!case.engine.take_immediate_exec_recovery_frame());
    }
    assert!(
        case.session
            .global_retirement
            .as_ref()
            .unwrap()
            .borrow()
            .blocking()
    );
    assert!(case.session.attached_slots.is_empty());
    assert_eq!(case.engine.publish.plan.slots.len(), 1);
}

#[test]
fn async_global_stop_after_handoff_never_requests_recovery() {
    let mut case = Case::new();
    case.hold_pending();
    case.engine
        .set_cancel_flag(crate::run::mint_test_stop_token(true));
    case.release();
    wait_for(|| {
        case.session
            .global_retirement
            .as_ref()
            .unwrap()
            .borrow()
            .released()
            == 2
    });
    case.engine
        .service_backlog_quantum(&mut case.session)
        .unwrap();
    assert!(!case.engine.take_immediate_exec_recovery_frame());
    let candidate = case
        .engine
        .live_candidate(case.engine.publish.pinned.clone(), case.modules.clone(), vec![])
        .unwrap();
    let outcome = case
        .engine
        .apply_candidate(&mut case.session, candidate, &mut true, false, &[])
        .unwrap();
    assert!(outcome.refused());
    assert!(case.session.attached_slots.is_empty());
}
