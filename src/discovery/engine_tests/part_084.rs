
/// Real held providers, exact retained generations and the normal inventory
/// transaction; only the kernel-link adapter is scripted.
struct RefreshFairnessFixture {
    _dir: tempfile::TempDir,
    listing: tempfile::TempDir,
    providers: Vec<PathBuf>,
    children: Vec<SystemScopeChildGuard>,
    engine: Engine,
}

impl RefreshFairnessFixture {
    fn new() -> Self {
        let dir = tempfile::tempdir().unwrap();
        let providers = vec![
            system_scope_build_fixture(dir.path(), "refresh-retained"),
            system_scope_build_fixture(dir.path(), "refresh-newcomer"),
        ];
        let driver = system_scope_build_driver(dir.path());
        let children: Vec<_> = providers
            .iter()
            .map(|provider| system_scope_spawn_loaded(&driver, provider))
            .collect();
        let listing = tempfile::tempdir().unwrap();
        e06_write_listing(listing.path(), &[children[0].pid()]);
        let scope = crate::scope::cgroup(listing.path()).unwrap();
        let args = e06_cgroup_args(listing.path(), providers.clone(), Some(4));
        let mut engine = Engine::discover(&args, &scope, None).unwrap();
        assert!(!engine.publish.plan.slots.is_empty(), "a real initial provider");
        assert!(
            engine
                .publish.modules
                .iter()
                .any(|module| { module.scanned.path == providers[0].display().to_string() })
        );
        engine.scheduler.set_tick_quantum_ns_for_test(u64::MAX);
        Self {
            _dir: dir,
            listing,
            providers,
            children,
            engine,
        }
    }

    fn include_newcomer(&self) {
        e06_write_listing(
            self.listing.path(),
            &[self.children[0].pid(), self.children[1].pid()],
        );
    }

    fn run(&mut self, mut records: Vec<QueuedDiscoveryRecord>, clock: &mut TickClock<'_>) {
        let mut session = ScriptedSession::default();
        self.engine
            .refresh_inventory(
                &mut session,
                &mut true,
                &mut records,
                &mut PendingViewRetirements::new(),
                &mut Engine::collect_discovery_records,
                &mut PauseClosure::new(true),
                clock,
            )
            .unwrap();
        assert!(
            !session.attached_slots.is_empty(),
            "the candidate was applied"
        );
    }
}

fn refresh_exec(pid: u32) -> QueuedDiscoveryRecord {
    let mut record = exec_record_for(pid);
    // Later than either exact admission: this models a fresh record held
    // across the transaction, rather than a delayed old EXEC.
    record.hook_ts_ns = u64::MAX;
    QueuedDiscoveryRecord {
        record,
        terminal_owner: None,
        terminal_exports: Vec::new(),
    }
}

fn refresh_completion_interleaving(same_pid: bool) {
    let mut fixture = RefreshFairnessFixture::new();
    fixture.include_newcomer();
    let retained_pid = fixture.children[0].pid();
    let newcomer_pid = fixture.children[1].pid();
    fixture.engine.request_refresh(retained_pid, Some(10));
    if same_pid {
        fixture.engine.request_refresh(newcomer_pid, Some(20));
    }
    let scans_before = fixture.engine.turnover.deep_scans;
    fixture.run(vec![refresh_exec(newcomer_pid)], &mut || Some(0));
    assert!(fixture.engine.turnover.deep_scans > scans_before);
    assert!(
        fixture
            .engine
            .view_table.views
            .iter()
            .any(|view| view.pid() == newcomer_pid)
    );
    assert!(
        fixture
            .engine
            .publish.modules
            .iter()
            .any(|module| { module.scanned.path == fixture.providers[1].display().to_string() }),
        "the newcomer really published its distinct physical provider"
    );
    assert!(
        !fixture.engine.refresh_queue.contains_key(&retained_pid),
        "older serviced work completes"
    );
    assert!(
        fixture.engine.refresh_queue.contains_key(&newcomer_pid),
        "post-apply EXEC was not serviced by the older inventory pass"
    );
    if same_pid {
        assert_eq!(
            fixture.engine.refresh_queue[&newcomer_pid].first_seen_ns,
            Some(20)
        );
    }
}

/// H-1 starvation bound: a host whose record inflow outruns every live
/// frame's budget defers each frame, and a deferring frame skips its
/// inventory tick. Without a bound the tick never runs again, so a
/// process that loads a provider after capture start is never admitted
/// or armed (a churned busy host: 0 calls for a late provider). After two
/// consecutive deferring frames the third runs its tick to completion:
/// the late provider is admitted and armed, while the deferred records
/// stay queued in ring order for the next frame.
#[test]
fn deferring_frames_still_admit_a_late_provider_within_the_bound() {
    let mut fixture = RefreshFairnessFixture::new();
    let retained = fixture.children[0].pid();
    let newcomer = fixture.children[1].pid();
    e06_write_listing(fixture.listing.path(), &[retained, newcomer]);
    fixture.engine.frame.frame_work_budget_ns = 0;
    let slots_before = fixture.engine.publish.plan.slots.len();
    let late_provider = fixture.providers[1].display().to_string();
    let admitted = |engine: &Engine| {
        engine.view_table.views.iter().any(|view| view.pid() == newcomer)
            && engine
                .publish.modules
                .iter()
                .any(|module| module.scanned.path == late_provider)
    };
    let frame = |engine: &mut Engine, offset: u32| {
        let mut session = ScriptedSession::default();
        session.dequeues = [Ok(Some(crate::events::DiscoveryItem::Record(
            exec_record_for(FAKE_PID_FLOOR + 300 + offset),
        )))]
        .into();
        engine.drain_discovery_from(&mut session).unwrap();
    };
    frame(&mut fixture.engine, 0);
    frame(&mut fixture.engine, 1);
    assert!(
        !admitted(&fixture.engine),
        "within the bound a deferring frame still skips its tick (H-1)"
    );
    assert_eq!(fixture.engine.discovery_deferrals(), 2);
    frame(&mut fixture.engine, 2);
    assert!(
        admitted(&fixture.engine),
        "the third consecutive deferring frame runs its tick: the late provider is admitted"
    );
    assert!(
        fixture.engine.publish.plan.slots.len() > slots_before,
        "the late provider is planned for attach in the same tick"
    );
    assert!(
        fixture.engine.pending_discovery_records_for_test() >= 3,
        "deferred records stay queued for the next frame, none dropped"
    );
    assert_eq!(fixture.engine.intake.discovery_truncated, 0);
    fixture.engine.frame.frame_work_budget_ns = u64::MAX;
    frame(&mut fixture.engine, 3);
    assert_eq!(
        fixture.engine.pending_discovery_records_for_test(),
        0,
        "a frame with budget dispatches the deferred records in order"
    );
    assert!(admitted(&fixture.engine), "the admitted provider stays");
}

/// The arm of a process uses up its frame, so its other hooks have to wait.
/// They follow in the next frame: the process is armed once and its loader
/// hook is never taken away while it runs.
#[test]
fn hooks_put_off_after_an_arm_leave_its_context_in_place() {
    let mut fixture = RefreshFairnessFixture::new();
    let pid = fixture.children[0].pid();
    let engine = &mut fixture.engine;
    let view = engine.view_table.views[0].id();
    assert!(engine.request_refresh(pid, crate::attach::monotonic_ns()));
    engine.resume_arm.lose_frame_after_arm_for_test = true;
    let mut session = ScriptedSession::default();
    engine.drain_discovery_from(&mut session).unwrap();
    assert!(!engine.resume_arm.lose_frame_after_arm_for_test, "the frame ended");
    let armed = engine.loader_registry.ids_for_view(view);
    assert_eq!(armed.len(), 1, "the arm ran before");
    assert!(session.dynamic_export_links.is_empty(), "the other hooks wait");
    assert!(engine.resume_arm.is_queued(view));

    for _ in 0..3 {
        engine.drain_discovery_from(&mut session).unwrap();
        assert_eq!(engine.loader_registry.ids_for_view(view), armed, "the same context");
    }
    assert!(!session.dynamic_export_links.is_empty(), "the other hooks are set");
    assert!(!engine.resume_arm.is_queued(view), "nothing is owed");
    assert_eq!(engine.loader.loader_arms, 1);
}

/// The capture ends while hooks of a process are still put off. The report
/// says so, unless the process has ended as well.
#[test]
fn hooks_still_put_off_at_the_end_of_a_capture_are_named() {
    for ended in [false, true] {
        let mut fixture = RefreshFairnessFixture::new();
        let pid = fixture.children[0].pid();
        let engine = &mut fixture.engine;
        assert!(engine.request_refresh(pid, crate::attach::monotonic_ns()));
        engine.resume_arm.lose_frame_after_arm_for_test = true;
        let mut session = ScriptedSession::default();
        engine.drain_discovery_from(&mut session).unwrap();
        assert!(engine.resume_arm.is_queued(engine.view_table.views[0].id()));
        if ended {
            fixture.children[0].reap().unwrap();
        }
        let engine = &mut fixture.engine;
        engine.settle_frame_deferrals_at_capture_end();
        let rows = engine
            .publish
            .counters
            .object_skips
            .iter()
            .filter(|skip| skip.reason.contains("put off for a process"))
            .count();
        assert_eq!(rows, usize::from(!ended), "ended: {ended}");
    }
}

/// A process without a loader context is armed by the forced tick although
/// its own records wait. The arm takes none of them: they keep their order,
/// the next frame with time applies each once, and the process has one
/// context and one hook for each function.
#[test]
fn records_that_wait_during_an_early_arm_are_applied_after_it_in_order() {
    let mut fixture = RefreshFairnessFixture::new();
    let pid = fixture.children[0].pid();
    let engine = &mut fixture.engine;
    let view = engine.view_table.views[0].id();
    assert!(engine.loader_registry.ids_for_view(view).is_empty());
    engine.record_resume_arm(view);
    engine.frame.frame_work_budget_ns = 0;
    let first_ns = crate::attach::monotonic_ns().unwrap();
    // The function list of the provider, returned again and again.
    let table = engine.publish.modules[0].scanned.tables[0].address;
    let mut session = ScriptedSession::default();
    for frame in 0..3 {
        let mut record = exec_record_for(pid);
        record.kind = DISCOVERY_KIND_FUNCTION_LIST_RETURN;
        record.symbol_id = engine.inputs.hooks().id("C_GetFunctionList").unwrap();
        record.table_ptr = table;
        record.hook_ts_ns = first_ns + frame;
        session.dequeues = [Ok(Some(crate::events::DiscoveryItem::Record(record)))].into();
        engine.drain_discovery_from(&mut session).unwrap();
        let armed = engine.loader_registry.ids_for_view(view).len();
        assert_eq!(armed, usize::from(frame == 2), "only the forced tick arms");
    }
    let waiting: Vec<_> = engine
        .intake
        .pending()
        .iter()
        .filter(|queued| queued.record.kind == DISCOVERY_KIND_FUNCTION_LIST_RETURN)
        .map(|queued| queued.record.hook_ts_ns)
        .collect();
    assert_eq!(waiting, [first_ns, first_ns + 1, first_ns + 2]);

    engine.frame.frame_work_budget_ns = u64::MAX;
    engine.drain_discovery_from(&mut session).unwrap();
    assert_eq!(engine.pending_discovery_records_for_test(), 0);
    let applied: Vec<_> = engine
        .apply_knobs
        .dispatched_for_test
        .iter()
        .filter(|(kind, _)| *kind == DISCOVERY_KIND_FUNCTION_LIST_RETURN)
        .map(|(_, ts)| *ts)
        .collect();
    assert_eq!(applied, waiting, "each record once and in order");
    assert_eq!(engine.loader_registry.ids_for_view(view).len(), 1);
    let plan = &engine.publish.plan;
    let targets: BTreeSet<_> = plan
        .slots
        .iter()
        .filter(|slot| plan.is_active(slot.index))
        .map(|slot| (slot.object_path.clone(), slot.file_offset))
        .collect();
    let active = plan.slots.iter().filter(|slot| plan.is_active(slot.index));
    assert_eq!(active.count(), targets.len(), "no function is hooked twice");
}

/// Clean-tail starvation accounting: a live frame whose inventory tick is
/// blocked by a parked pressure head counts toward the starvation bound
/// even when the frame's tail record pass dispatches cleanly — a deferred
/// leader exit — and resets the pressure flag. Without the block the frame
/// actually suffered, every such frame resets the counter and the bound
/// never fires, so a late provider waits unboundedly; with it, two blocked
/// frames accrue debt and the third runs its tick to completion: the late
/// provider is admitted while the parked head keeps its place and the
/// refused requests keep their serials.
#[test]
fn blocked_tick_with_clean_tail_still_counts_toward_starvation() {
    let mut fixture = RefreshFairnessFixture::new();
    let retained = fixture.children[0].pid();
    let newcomer = fixture.children[1].pid();
    fixture.engine.frame.frame_work_budget_ns = u64::MAX;
    // Room for the retained view, the pushed peers and the late provider:
    // the fixture cap of 4 would refuse the newcomer admission outright.
    fixture.engine.turnover.max_scan_pids = 16;
    let exit_for = |pid: u32| {
        let mut exit = exec_record_for(pid);
        exit.kind = DISCOVERY_KIND_LEADER_EXIT;
        exit
    };
    // Healthy control first: an unblocked frame runs its tick and accrues
    // no debt.
    let mut session = ScriptedSession::default();
    session.dequeues = [Ok(Some(crate::events::DiscoveryItem::Record(exit_for(
        FAKE_PID_FLOOR + 400,
    ))))]
    .into();
    fixture.engine.drain_discovery_from(&mut session).unwrap();
    assert!(
        fixture.engine.newcomer.inventory_passes >= 1,
        "the healthy frame ran its tick"
    );
    assert_eq!(
        fixture.engine.frame.deferred_live_frames, 0,
        "a healthy frame accrues no starvation debt"
    );
    assert_eq!(
        fixture.engine.frame.starvation_ticks, 0,
        "a healthy frame runs no starvation tick"
    );
    // The late provider is listed but not yet admitted; live peers fill the
    // refresh queue together with fake entries so every frame's head parks.
    // The peers stay listed so the starvation tick refreshes them instead of
    // retiring them ahead of the newcomer admission.
    let driver = system_scope_build_driver(fixture._dir.path());
    let mut peers = Vec::new();
    for _ in 0..4 {
        let child = system_scope_spawn_loaded(&driver, &fixture.providers[0]);
        peers.push(child.pid());
        fixture.children.push(child);
    }
    let mut listed = vec![retained, newcomer];
    listed.extend(peers.iter().copied());
    e06_write_listing(fixture.listing.path(), &listed);
    let mut next_id = fixture.engine.view_table.ids.next();
    for peer in &peers {
        fixture
            .engine
            .view_table.views
            .push(ProcessView::open(ProcessViewId::for_test(next_id), *peer).unwrap());
        next_id += 1;
    }
    fixture.engine.view_table.ids.set_next(next_id);
    for peer in &peers {
        assert!(fixture.engine.request_refresh_consumed(*peer, Some(1_000)));
    }
    for offset in 0..(MAX_PENDING_REFRESH - peers.len()) as u32 {
        assert!(
            fixture
                .engine
                .request_refresh_consumed(FAKE_PID_FLOOR + offset, Some(2_000 + u64::from(offset)))
        );
    }
    assert_eq!(
        fixture.engine.refresh_queue.len(),
        MAX_PENDING_REFRESH,
        "the refresh queue is full, so the head parks every frame"
    );
    let serials_before = fixture.engine.refresh_queue.snapshot_map_for_test();
    let late_provider = fixture.providers[1].display().to_string();
    let admitted = |engine: &Engine| {
        engine.view_table.views.iter().any(|view| view.pid() == newcomer)
            && engine
                .publish.modules
                .iter()
                .any(|module| module.scanned.path == late_provider)
    };
    let head_pid = 6_000_000u32;
    let head_first = |engine: &Engine| {
        engine
            .intake.pending_discovery_records
            .first()
            .is_some_and(|queued| (queued.record.pid_tgid >> 32) as u32 == head_pid)
    };
    let frame = |engine: &mut Engine, records: Vec<DiscoveryRecord>| {
        let mut session = ScriptedSession::default();
        session.refuse_preflights([true]);
        session.dequeues = records
            .into_iter()
            .map(|record| Ok(Some(crate::events::DiscoveryItem::Record(record))))
            .collect();
        engine.drain_discovery_from(&mut session).unwrap();
    };
    // First blocked frame: the head parks (the tick is skipped) and the
    // tail dispatches the deferred exit cleanly, resetting the flag.
    frame(
        &mut fixture.engine,
        vec![exec_record_for(head_pid), exit_for(FAKE_PID_FLOOR + 401)],
    );
    assert!(
        !admitted(&fixture.engine),
        "a blocked first frame still skips its tick"
    );
    assert!(
        !fixture.engine.frame.frame_deferred && !fixture.engine.pressure.pressure_rotation_pending,
        "the clean tail reset the transient flags"
    );
    assert!(
        head_first(&fixture.engine),
        "the parked head keeps its place past the clean tail"
    );
    assert_eq!(
        fixture.engine.frame.deferred_live_frames, 1,
        "the blocked first frame counts toward starvation despite the clean tail"
    );
    // Second blocked frame: the re-parked head blocks the tick again.
    frame(&mut fixture.engine, vec![exit_for(FAKE_PID_FLOOR + 402)]);
    assert!(
        !admitted(&fixture.engine),
        "a blocked second frame still skips its tick"
    );
    assert_eq!(
        fixture.engine.frame.deferred_live_frames, 2,
        "two consecutive blocked frames accrue two of debt"
    );
    assert!(
        head_first(&fixture.engine),
        "the parked head keeps its place across blocked frames"
    );
    for pid in fixture
        .engine
        .pressure.pressure_episode
        .as_ref()
        .map(|episode| episode.ruled_out.clone())
        .unwrap_or_default()
    {
        assert_eq!(
            fixture.engine.refresh_queue.get(&pid),
            serials_before.get(&pid),
            "a refused selection keeps its serial and age"
        );
    }
    // Third frame: the bound fires, the tick runs to completion, and the
    // late provider is admitted; the parked head still waits first.
    frame(&mut fixture.engine, vec![exit_for(FAKE_PID_FLOOR + 403)]);
    assert_eq!(
        fixture.engine.frame.starvation_ticks, 1,
        "the third consecutive blocked frame runs the starvation tick"
    );
    assert!(
        admitted(&fixture.engine),
        "the starvation tick admits the late provider"
    );
    assert_eq!(
        fixture.engine.frame.deferred_live_frames, 0,
        "the starvation tick clears the debt"
    );
    assert!(
        head_first(&fixture.engine),
        "the starvation tick leaves the parked head queued first"
    );
    assert_eq!(
        fixture.engine.intake.discovery_truncated, 0,
        "no record was refused along the way"
    );
}

#[test]
fn refresh_retry_preserves_newer_serial_and_first_seen() {
    let mut engine = Engine::empty();
    assert!(engine.request_refresh_consumed(42, Some(10)));
    let first = engine.refresh_queue[&42].clone();
    assert!(engine.request_refresh_consumed(42, Some(20)));
    let newer = engine.refresh_queue[&42].clone();
    assert!(newer.serial > first.serial);
    assert_eq!(newer.first_seen_ns, Some(10));
    assert!(engine.request_refresh(42, Some(30)));
    assert!(engine.request_refresh(42, None));
    assert_eq!(engine.refresh_queue[&42].clone(), newer);
    engine.complete_refresh_requests(&BTreeMap::from([(42, first.serial)]), &BTreeSet::new());
    assert_eq!(engine.refresh_queue[&42].clone(), newer);
    assert!(engine.request_refresh_consumed(43, None));
    assert!(engine.request_refresh_consumed(43, Some(40)));
    assert_eq!(engine.refresh_queue[&43].first_seen_ns, None);

    // A refused setup retry has a live owner and original loader authority.
    // Reuse the existing bounded retirement-intent replay, which cannot
    // overtake the already-collected old-context record.
    let (_fixture, mut engine, context, record, mut session) = armed_seed_route(1);
    // The retry asserts an in-frame re-arm: hold the tick quantum's wall
    // clock like RefreshFairnessFixture does, so a loaded runner cannot
    // defer the post-retirement rescan past the 200ms default and skip
    // the arm while the (retained) request waits for the next frame.
    engine.scheduler.set_tick_quantum_ns_for_test(u64::MAX);
    let pid = engine.view_table.views[0].pid();
    let view = engine.view_table.views[0].id();
    let mut pending = PendingViewRetirements::new();
    for offset in 0..MAX_PENDING_REFRESH as u32 {
        engine.dispatch_lifecycle_record(
            &mut ScriptedSession::default(),
            &exec_record_for(FAKE_PID_FLOOR + offset),
            &mut pending,
        );
    }
    // Pinned pressure: the pending-refresh relief evicts only ownerless
    // departed entries, so pin every filled request to a foreign owner no
    // view carries. The live retry below must still be refused by a
    // genuinely full queue; departed-fill admission is pinned separately
    // by late_holder_refresh_queues_past_departed_pending.
    for offset in 0..MAX_PENDING_REFRESH as u32 {
        if let Some(request) = engine.refresh_queue.get_mut(&(FAKE_PID_FLOOR + offset)) {
            request.owner = Some(ProcessViewId::for_test(u32::MAX));
        }
    }
    let requested = engine.refresh_queue.snapshot_map_for_test();
    for _ in 0..2 {
        assert!(!engine.request_refresh(pid, Some(50)));
        assert_eq!(engine.refresh_queue.snapshot_map_for_test(), requested);
        assert_eq!(engine.retire.retirement_intents.len(), 1);
        assert_eq!(
            engine.retire.retirement_intents.get(&view),
            Some(&RetirementCause::ExecRefresh)
        );
    }
    assert_eq!(engine.intake.discovery_truncated, 0);
    engine.frame.frame_work_budget_ns = 0;
    session.dequeues = [Ok(Some(crate::events::DiscoveryItem::Record(record)))].into();
    engine.drain_discovery_from(&mut session).unwrap();
    assert_eq!(engine.intake.pending_discovery_records.len(), 1);
    assert!(engine.loader_registry.context(context).is_some());
    assert!(
        session.detached.is_empty(),
        "owed setup cannot retire ahead of the collected record"
    );
    assert_eq!(engine.loader.loader_records_accepted, 0);
    engine.refresh_queue.remove_for_test(&FAKE_PID_FLOOR);
    engine.frame.frame_work_budget_ns = u64::MAX;
    engine.drain_discovery_from(&mut session).unwrap();
    assert!(engine.intake.pending_discovery_records.is_empty());
    assert_eq!(engine.loader.loader_records_accepted, 1);
    assert!(!engine.retire.retirement_intents.contains_key(&view));
    assert_eq!(
        session.detached.iter().filter(|id| **id == context).count(),
        1
    );
    assert_eq!(engine.intake.discovery_truncated, 0);
    let armed = engine.loader_registry.ids_for_view(view);
    assert_eq!(armed.len(), 1);
    assert_ne!(armed[0], context);
    assert_eq!(
        engine.loader.pending_loader_arm_scans,
        BTreeSet::from([PendingLoaderScanKey {
            view,
            context: armed[0],
        }]),
        "the completed retry owes one catch-up for its newly armed context"
    );
    assert!(!engine.refresh_queue.contains_key(&pid));
    let scans = engine.turnover.deep_scans;
    let memory_scans = engine.loader.loader_memory_scan_attempts;
    let detached = session.detached.clone();
    let attached = session.attached_slots.iter().sum::<usize>();
    let exports = session.dynamic_attach_calls.clone();
    let loader_attaches = session.dynamic_loader_attach_calls;
    engine.drain_discovery_from(&mut session).unwrap();
    assert_eq!(engine.turnover.deep_scans, scans + 1);
    assert_eq!(engine.loader.loader_memory_scan_attempts, memory_scans + 1);
    assert!(engine.loader.pending_loader_arm_scans.is_empty());
    assert_eq!(engine.loader_registry.ids_for_view(view), armed);
    assert_eq!(session.detached, detached);
    assert_eq!(session.attached_slots.iter().sum::<usize>(), attached);
    assert_eq!(session.dynamic_attach_calls, exports);
    assert_eq!(session.dynamic_loader_attach_calls, loader_attaches);
    assert!(!engine.refresh_queue.contains_key(&pid));
    assert!(!engine.retire.retirement_intents.contains_key(&view));
    assert_eq!(engine.loader.loader_records_accepted, 1);
    assert_eq!(engine.intake.discovery_truncated, 0);

    let settled_scans = engine.turnover.deep_scans;
    let settled_memory_scans = engine.loader.loader_memory_scan_attempts;
    engine.drain_discovery_from(&mut session).unwrap();
    assert_eq!(
        engine.turnover.deep_scans, settled_scans,
        "completed retry does not perpetuate itself"
    );
    assert_eq!(engine.loader.loader_memory_scan_attempts, settled_memory_scans);
    assert!(engine.loader.pending_loader_arm_scans.is_empty());
    assert_eq!(engine.loader_registry.ids_for_view(view), armed);
    assert_eq!(session.detached, detached);
    assert_eq!(session.attached_slots.iter().sum::<usize>(), attached);
    assert_eq!(session.dynamic_attach_calls, exports);
    assert_eq!(session.dynamic_loader_attach_calls, loader_attaches);
    assert!(!engine.refresh_queue.contains_key(&pid));
    assert!(!engine.retire.retirement_intents.contains_key(&view));

    // A normal shallow cgroup frame frees the absent requests while the
    // retained owner's retry is still waiting. That intent must itself
    // force the next quiet frame to perform the actual rescan/setup.
    let mut fixture = RefreshFairnessFixture::new();
    let mut session = ScriptedSession::default();
    let engine = &mut fixture.engine;
    let pid = engine.view_table.views[0].pid();
    let view = engine.view_table.views[0].id();
    engine
        .arm_loader_or_partial(
            0,
            &mut session,
            &mut true,
            &mut PendingViewRetirements::new(),
        )
        .unwrap();
    let context = engine.loader_registry.ids_for_view(view)[0];
    engine.frame.frame_work_budget_ns = u64::MAX;
    engine.scheduler.set_tick_quantum_ns_for_test(u64::MAX);
    assert!(!engine.publish.plan.slots.is_empty());
    for offset in 0..MAX_PENDING_REFRESH as u32 {
        engine.dispatch_lifecycle_record(
            &mut ScriptedSession::default(),
            &exec_record_for(FAKE_PID_FLOOR + offset),
            &mut pending,
        );
    }
    // Pinned pressure: the pending-refresh relief evicts only ownerless
    // departed entries, so pin every filled request to a foreign owner no
    // view carries. The live retry below must still be refused by a
    // genuinely full queue; departed-fill admission is pinned separately
    // by late_holder_refresh_queues_past_departed_pending.
    for offset in 0..MAX_PENDING_REFRESH as u32 {
        if let Some(request) = engine.refresh_queue.get_mut(&(FAKE_PID_FLOOR + offset)) {
            request.owner = Some(ProcessViewId::for_test(u32::MAX));
        }
    }
    assert!(!engine.request_refresh(pid, Some(50)));
    let before = engine.turnover.deep_scans;
    engine
        .drain_discovery_shallow_from(&mut session, false)
        .unwrap();
    assert!(engine.refresh_queue.is_empty());
    assert_eq!(
        engine.retire.retirement_intents.get(&view),
        Some(&RetirementCause::ExecRefresh)
    );
    assert!(engine.loader_registry.context(context).is_none());
    assert_eq!(
        engine.turnover.deep_scans, before,
        "the full-queue pass did not scan its refused retry"
    );
    engine
        .drain_discovery_shallow_from(&mut session, false)
        .unwrap();
    assert!(
        engine.turnover.deep_scans > before,
        "an owed retry upgrades the next quiet shallow frame"
    );
    assert!(!engine.retire.retirement_intents.contains_key(&view));
    assert!(!engine.refresh_queue.contains_key(&pid));
    assert!(!engine.loader_registry.ids_for_view(view).is_empty());
    assert!(!engine.publish.plan.slots.is_empty());
    assert_eq!(engine.intake.discovery_truncated, 0);
    // The new hook owes one look; the first quiet drain settles the
    // staged join, and after it a quiet frame is idle again.
    assert_eq!(engine.loader.pending_loader_arm_scans.len(), 1);
    let after = engine.turnover.deep_scans + 1;
    let detached = session.detached.len();
    assert!(
        engine
            .drain_discovery_shallow_from(&mut session, false)
            .unwrap(),
        "the first quiet drain settles the staged join"
    );
    assert_eq!(engine.turnover.deep_scans, after);
    for _ in 0..2 {
        assert!(
            !engine
                .drain_discovery_shallow_from(&mut session, false)
                .unwrap()
        );
        assert_eq!(engine.turnover.deep_scans, after);
    }
    assert_eq!(session.detached.len(), detached);
}

/// Twin of the retry re-arm under a starved tick quantum: with a zero
/// quantum the post-retirement rescan defers (explicit skip, request
/// retained, no new arm); opening the quantum lets the same drain re-arm
/// with its owed catch-up.
#[test]
fn refresh_retry_rearm_defers_under_zero_tick_quantum_then_arms() {
    let (_fixture, mut engine, context, record, mut session) = armed_seed_route(1);
    let pid = engine.view_table.views[0].pid();
    let view = engine.view_table.views[0].id();
    let mut pending = PendingViewRetirements::new();
    for offset in 0..MAX_PENDING_REFRESH as u32 {
        engine.dispatch_lifecycle_record(
            &mut ScriptedSession::default(),
            &exec_record_for(FAKE_PID_FLOOR + offset),
            &mut pending,
        );
    }
    // Pinned pressure: the pending-refresh relief evicts only ownerless
    // departed entries, so pin every filled request to a foreign owner no
    // view carries. The live retry below must still be refused by a
    // genuinely full queue; departed-fill admission is pinned separately
    // by late_holder_refresh_queues_past_departed_pending.
    for offset in 0..MAX_PENDING_REFRESH as u32 {
        if let Some(request) = engine.refresh_queue.get_mut(&(FAKE_PID_FLOOR + offset)) {
            request.owner = Some(ProcessViewId::for_test(u32::MAX));
        }
    }
    assert!(!engine.request_refresh(pid, Some(50)));
    assert_eq!(
        engine.retire.retirement_intents.get(&view),
        Some(&RetirementCause::ExecRefresh)
    );
    engine.frame.frame_work_budget_ns = 0;
    session.dequeues = [Ok(Some(crate::events::DiscoveryItem::Record(record)))].into();
    engine.drain_discovery_from(&mut session).unwrap();
    assert_eq!(engine.intake.pending_discovery_records.len(), 1);
    engine.refresh_queue.remove_for_test(&FAKE_PID_FLOOR);
    engine.frame.frame_work_budget_ns = u64::MAX;

    // Starved: the rescan defers, the request is retained, no new arm.
    engine.scheduler.set_tick_quantum_ns_for_test(0);
    engine.drain_discovery_from(&mut session).unwrap();
    assert!(
        engine
            .publish.counters
            .object_skips
            .iter()
            .any(|skip| skip.reason.contains("tick deep-scan quantum exhausted")),
        "the deferral publishes explicit evidence: {:?}",
        engine.publish.counters.object_skips
    );
    assert!(
        engine.refresh_queue.contains_key(&pid),
        "the deferred refresh request stays queued"
    );
    let stalled = engine.loader_registry.ids_for_view(view);
    // The starved drain retires the old context without arming a
    // replacement, so the stalled view holds no arm at all.
    assert!(
        stalled.is_empty(),
        "no new arm while the rescan defers: {stalled:?}"
    );
    assert!(
        engine.loader.pending_loader_arm_scans.is_empty(),
        "no catch-up without a new arm: {:?}",
        engine.loader.pending_loader_arm_scans
    );

    // Opened: the same drain re-arms with its owed catch-up.
    engine.scheduler.set_tick_quantum_ns_for_test(u64::MAX);
    engine.drain_discovery_from(&mut session).unwrap();
    let armed = engine.loader_registry.ids_for_view(view);
    assert_eq!(armed.len(), 1);
    assert_ne!(armed[0], context);
    assert_eq!(
        engine.loader.pending_loader_arm_scans,
        BTreeSet::from([PendingLoaderScanKey {
            view,
            context: armed[0],
        }]),
        "the completed retry owes one catch-up for its newly armed context"
    );
    assert!(!engine.refresh_queue.contains_key(&pid));
}

#[test]
fn refresh_serial_exhaustion_refuses_without_reuse() {
    let mut engine = Engine::empty();
    engine.refresh_queue.set_last_serial_for_test(u64::MAX - 1);
    assert!(engine.request_refresh_consumed(42, Some(10_000_000)));
    let last = engine.refresh_queue[&42].clone();
    assert_eq!(last.serial, u64::MAX);
    assert!(!engine.request_refresh_consumed(42, Some(20_000_000)));
    assert!(!engine.request_refresh_consumed(43, Some(30_000_000)));
    assert_eq!(engine.refresh_queue.last_serial_for_test(), u64::MAX);
    assert_eq!(
        engine.refresh_queue.snapshot_map_for_test(),
        BTreeMap::from([(42, last.clone())])
    );
    assert_eq!(engine.intake.discovery_truncated, 2);
    assert_eq!(engine.newcomer.newcomer_ages.dropped, 1);
    assert_eq!(engine.newcomer.newcomer_ages.max_dropped_age_ms, Some(10));
    assert_eq!(engine.newcomer.newcomer_ages.dropped_unknown, 1);
    assert!(engine.request_refresh(42, Some(40)));
    assert!(!engine.request_refresh(43, Some(40)));
    assert_eq!(
        engine.refresh_queue.snapshot_map_for_test(),
        BTreeMap::from([(42, last.clone())])
    );
    assert_eq!(
        engine.intake.discovery_truncated, 2,
        "a retry is not another consumed record"
    );
    assert!(
        engine
            .publish.counters
            .object_skips
            .iter()
            .any(|skip| { skip.reason.contains("serials were exhausted") })
    );
}

#[test]
fn refresh_completion_clears_only_serviced_stale_requests() {
    let mut engine = Engine::empty();
    for pid in 40..44 {
        assert!(engine.request_refresh_consumed(pid, Some(10)));
    }
    let serviced = engine.refresh_request_snapshot();
    assert!(engine.request_refresh_consumed(41, Some(20)));
    assert!(engine.request_refresh_consumed(44, Some(20)));
    engine.complete_refresh_requests(&serviced, &BTreeSet::from([42]));
    assert_eq!(
        engine.refresh_queue.keys().copied().collect::<Vec<_>>(),
        [41, 42, 44]
    );
    assert_eq!(engine.refresh_queue[&41].first_seen_ns, Some(10));

    // Expected-exit/link-loss cleanup is owned by its exact retained view,
    // and cannot clear an unmatched replacement request for the same PID.
    let (selection_fixture, mut engine, mut session, binding) = attached_selection_route();
    let pid = selection_fixture.child.id();
    let view = binding.view;
    assert!(binding.attached);
    assert_eq!(binding.abi, HookAbi::Interface);
    assert!(!engine.publish.modules.is_empty());
    assert!(engine.request_refresh_consumed(pid, Some(30)));
    assert_eq!(engine.refresh_queue[&pid].owner, Some(view));
    engine.clear_refresh_for_view(view, pid);
    assert!(!engine.refresh_queue.contains_key(&pid));
    // The actual lowering route refuses to join the fresh record to the
    // retained old generation. A later timestamp alone cannot establish
    // this distinction for an EXEC already matched by lifecycle_retirement.
    engine.view_table.views = vec![crate::process::reused_process_view_for_test(view, pid).unwrap()];
    assert!(matches!(
        engine.view_table.views[0].life(),
        crate::process::Life::Ended(proof) if proof.number_taken_again()
    ));
    let mut selection = successful_selection_record(pid, binding.id, 0);
    selection.hook_ts_ns = crate::attach::monotonic_ns().unwrap();
    assert!(selection.hook_ts_ns >= engine.view_table.views[0].admitted_ns());
    let outcome = engine
        .process_selection_lowering(
            &selection,
            &mut session,
            &mut true,
            &mut PendingViewRetirements::new(),
        )
        .unwrap();
    assert!(matches!(
        outcome,
        DiscoveryRecordOutcome::Rejected(RecordRejection::SelectionUnattributed)
    ));
    let replacement = engine.refresh_queue[&pid].clone();
    assert_eq!(replacement.owner, None);
    engine.queue_retirement(
        view,
        RetirementCause::ExpectedRemoval,
        &mut PendingViewRetirements::new(),
    );
    assert_eq!(engine.refresh_queue[&pid].clone(), replacement);
    assert!(
        engine.publish.counters.object_skips.iter().any(|skip| {
            skip.subject == "live interface selection"
                && skip.reason.contains("no retained process generation")
        }),
        "the unprovable selection still publishes its original loss"
    );

    // Exercise the actual empty inventory path on a populated provider plan.
    let mut fixture = RefreshFairnessFixture::new();
    fixture
        .engine
        .request_refresh_consumed(FAKE_PID_FLOOR, Some(10));
    let scans = fixture.engine.turnover.deep_scans;
    let mut session = ScriptedSession::default();
    assert!(
        !fixture
            .engine
            .refresh_inventory(
                &mut session,
                &mut true,
                &mut Vec::new(),
                &mut PendingViewRetirements::new(),
                &mut Engine::collect_discovery_records,
                &mut PauseClosure::new(true),
                &mut || Some(0),
            )
            .unwrap()
    );
    assert!(fixture.engine.refresh_queue.is_empty());
    assert_eq!(fixture.engine.turnover.deep_scans, scans);
    assert!(!fixture.engine.publish.plan.slots.is_empty());
}

#[test]
fn matched_lifecycle_refresh_keeps_owner_for_proven_exit() {
    let mut fixture = RefreshFairnessFixture::new();
    let pid = fixture.children[0].pid();
    let view = fixture.engine.view_table.views[0].id();
    fixture.engine.inputs.scope = Scope::Pid(pid);
    assert!(!fixture.engine.publish.plan.slots.is_empty());
    assert!(fixture.engine.request_refresh(pid, Some(10_000_000)));
    let first = fixture.engine.refresh_queue[&pid].clone();
    let mut pending = PendingViewRetirements::new();
    fixture.engine.dispatch_lifecycle_record(
        &mut ScriptedSession::default(),
        &exec_record_for(pid),
        &mut pending,
    );
    let renewed = fixture.engine.refresh_queue[&pid].clone();
    assert_eq!(renewed.owner, Some(view));
    assert!(renewed.serial > first.serial);
    assert_eq!(renewed.first_seen_ns, first.first_seen_ns);
    fixture.children[0].reap().unwrap();
    assert_eq!(fixture.engine.view_table.views[0].original_exited(), Ok(true));
    fixture.engine.dispatch_lifecycle_record(
        &mut ScriptedSession::default(),
        &exec_record_for(pid),
        &mut pending,
    );
    fixture.engine.promote_stale_execs(&mut pending);
    assert_eq!(pending.get(&view), Some(&RetirementCause::ExpectedRemoval));
    assert!(
        !fixture.engine.refresh_queue.contains_key(&pid),
        "a matched late EXEC belongs to the proven-ended retained group"
    );
    assert!(
        fixture
            .engine
            .publish.counters
            .object_skips
            .iter()
            .all(|skip| { skip.subject != "live discovery generation" })
    );
}

#[test]
fn refresh_completion_preserves_new_pid_exec_during_apply() {
    refresh_completion_interleaving(false);
}

#[test]
fn refresh_completion_preserves_same_pid_exec_during_apply() {
    refresh_completion_interleaving(true);
}

#[test]
fn retained_refresh_failures_rotate_with_one_scan_quantum() {
    let mut fixture = RefreshFairnessFixture::new();
    let mut failing = e06_spawn_sleeps(1);
    let failed_view = ProcessView::open(ProcessViewId::for_test(0), failing[0].pid()).unwrap();
    failing[0].reap().unwrap();
    let successful_view = ProcessView::open(ProcessViewId::for_test(1), fixture.children[0].pid()).unwrap();
    fixture.engine.view_table.views = vec![failed_view, successful_view];
    fixture.engine.scheduler.set_tick_quantum_ns_for_test(1);
    let views = BTreeSet::from([ProcessViewId::for_test(0), ProcessViewId::for_test(1)]);
    let mut successful = Vec::new();
    let mut failures = BTreeSet::new();
    for _ in 0..2 {
        fixture.engine.scheduler.begin_deep_scan_tick(Some(0));
        let mut polls = 0;
        let (scans, failed, _, _) =
            fixture
                .engine
                .scan_inventory_views(&views, "scripted retained failure", &mut || {
                    polls += 1;
                    Some(u64::from(polls > 1))
                });
        successful.extend(scans);
        failures.extend(failed);
    }
    assert!(
        failures.contains(&failing[0].pid()),
        "lower-ID scan genuinely failed"
    );
    assert!(
        successful.iter().any(|(view, modules, pins)| {
            *view == ProcessViewId::for_test(1)
                && modules.iter().any(|module| !module.tables.is_empty())
                && pins.pinned().next().is_some()
        }),
        "a failing low view cannot consume every finite scan turn"
    );
}
