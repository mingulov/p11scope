
#[test]
fn busy_retained_refreshes_share_one_scan_ticks_with_newcomers() {
    let mut fixture = RefreshFairnessFixture::new();
    fixture.include_newcomer();
    let retained_pid = fixture.children[0].pid();
    let newcomer_pid = fixture.children[1].pid();
    fixture.engine.scheduler.set_tick_quantum_ns_for_test(1);
    fixture.engine.scheduler.set_max_new_views_for_test(1);
    fixture.engine.request_refresh(retained_pid, Some(10));
    fixture.engine.request_refresh(newcomer_pid, Some(20));
    // Admissions keep their own tick quantum after refreshed rescans
    // (desk-late), so when the retained rescan leads, both classes can
    // finish in the first pass and the second is a correct no-op tick
    // with nothing left to attach. The fairness contract is the bound
    // below — a real newcomer attempt within two passes and no class
    // left queued — not an attach in every pass, so this test runs the
    // passes directly instead of through `fixture.run`'s per-pass
    // attach assertion.
    //
    // The queue-empty check alone cannot prove the retained class was
    // serviced: completing a request also empties the queue. The
    // retained cursor below is the independent witness — newcomer
    // admissions never touch it (`note_retained_view_attempt` runs only
    // in `scan_inventory_views`), so rotation proves the retained view
    // itself rescanned within the two passes.
    let retained_view = fixture
        .engine
        .view_table.views
        .iter()
        .find(|view| view.pid() == retained_pid)
        .expect("the retained view is present before the passes")
        .id()
        .get();
    let probe = if retained_view == u32::MAX {
        vec![retained_view - 1, retained_view]
    } else {
        vec![retained_view, retained_view + 1]
    };
    assert_eq!(
        fixture.engine.scheduler.retained_view_order(&probe),
        probe,
        "no retained rescan ran before the measured passes"
    );
    let scans_before = fixture.engine.turnover.deep_scans;
    let mut attached_any = false;
    for _ in 0..2 {
        let mut polls = 0;
        let mut session = ScriptedSession::default();
        fixture
            .engine
            .refresh_inventory(
                &mut session,
                &mut true,
                &mut Vec::new(),
                &mut PendingViewRetirements::new(),
                &mut Engine::collect_discovery_records,
                &mut PauseClosure::new(true),
                &mut || {
                    polls += 1;
                    Some(u64::from(polls > 2))
                },
            )
            .unwrap();
        attached_any |= !session.attached_slots.is_empty();
    }
    assert!(attached_any, "a candidate was applied within two passes");
    assert_eq!(
        fixture.engine.scheduler.retained_view_order(&probe),
        vec![probe[1], probe[0]],
        "the retained refresh rescanned within the two passes, not just the newcomer"
    );
    assert!(
        fixture.engine.turnover.deep_scans >= scans_before + 2,
        "the retained rescan plus the newcomer admission scanned within two passes"
    );
    assert!(
        fixture.engine.refresh_queue.is_empty(),
        "neither the retained refresh nor the newcomer stayed queued"
    );
    assert!(
        fixture
            .engine
            .view_table.views
            .iter()
            .any(|view| view.pid() == newcomer_pid),
        "a ready newcomer gets a real attempt within two one-scan service passes"
    );
    assert!(
        fixture
            .engine
            .publish.modules
            .iter()
            .any(|module| { module.scanned.path == fixture.providers[1].display().to_string() }),
        "the newcomer published its independently held provider"
    );
    assert_eq!(fixture.engine.intake.discovery_truncated, 0);
}

#[test]
fn zero_or_failed_clock_keeps_refresh_order_and_requests() {
    let mut fixture = RefreshFairnessFixture::new();
    let view = fixture.engine.view_table.views[0].id();
    let pid = fixture.children[0].pid();
    fixture.engine.request_refresh(pid, Some(10));
    let requested = fixture.engine.refresh_queue.snapshot_map_for_test();
    let scans_before = fixture.engine.turnover.deep_scans;
    fixture.engine.scheduler.set_tick_quantum_ns_for_test(0);
    fixture.engine.scheduler.begin_deep_scan_tick(Some(0));
    let (scans, _, deferred, _) =
        fixture
            .engine
            .scan_inventory_views(&BTreeSet::from([view]), "zero quantum", &mut || Some(0));
    assert!(scans.is_empty());
    assert!(deferred.contains(&pid));
    fixture.engine.scheduler.begin_deep_scan_tick(None);
    let (scans, _, deferred, _) =
        fixture
            .engine
            .scan_inventory_views(&BTreeSet::from([view]), "failed clock", &mut || None);
    assert!(scans.is_empty());
    assert!(deferred.contains(&pid));
    assert_eq!(fixture.engine.turnover.deep_scans, scans_before);
    assert_eq!(
        fixture.engine.refresh_queue.snapshot_map_for_test(),
        requested
    );
    fixture.engine.scheduler.set_tick_quantum_ns_for_test(1);
    fixture.engine.scheduler.begin_deep_scan_tick(Some(0));
    let (scans, _, _, _) = fixture.engine.scan_inventory_views(
        &BTreeSet::from([view]),
        "retry after clock deferral",
        &mut || Some(0),
    );
    assert!(
        scans
            .iter()
            .any(|(id, modules, _)| *id == view && !modules.is_empty())
    );
}

/// H5 pressure mechanics: a fresh EXEC head parked at a full request map
/// waits while an unprotected queued request is serviced, then dispatches
/// into the freed slot with zero loss and exact FIFO order. The protected
/// suffix keeps its original first-seen ages across the service pass (it is
/// retained, not completed and re-added) and its renewal serials prove the
/// head dispatched first and the suffix followed in ring order.
#[test]
fn pressure_parked_head_waits_for_unprotected_service() {
    let (mut engine, _dir) = engine_over_cgroup_naming(&[]);
    engine.frame.frame_work_budget_ns = u64::MAX;
    for offset in 0..255u32 {
        assert!(
            engine
                .request_refresh_consumed(FAKE_PID_FLOOR + offset, Some(1_000 + u64::from(offset)))
        );
    }
    assert!(engine.request_refresh_consumed(FAKE_PID_FLOOR + 255, Some(2_000)));
    assert_eq!(engine.refresh_queue.len(), MAX_PENDING_REFRESH);
    let head_pid = 6_000_000u32;
    let mut records: Vec<QueuedDiscoveryRecord> = std::iter::once(head_pid)
        .chain((0..255u32).map(|offset| FAKE_PID_FLOOR + offset))
        .map(refresh_exec)
        .collect();
    let mut session = ScriptedSession::with_records([], 0);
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
        .expect("pressure service keeps the batch alive");
    assert!(
        records.is_empty(),
        "every parked record dispatched in order"
    );
    assert!(engine.intake.pending_discovery_records.is_empty());
    assert_eq!(
        engine.intake.discovery_truncated, 0,
        "the parked head was serviced, not dropped"
    );
    assert!(
        !engine.refresh_queue.contains_key(&(FAKE_PID_FLOOR + 255)),
        "the unprotected request was serviced"
    );
    let head = engine
        .refresh_queue
        .get(&head_pid)
        .expect("the original head dispatched into the freed slot");
    let mut previous = head.serial;
    for offset in 0..255u32 {
        let request = &engine.refresh_queue[&(FAKE_PID_FLOOR + offset)].clone();
        assert_eq!(
            request.first_seen_ns,
            Some(1_000 + u64::from(offset)),
            "protected suffix keeps its original age across service"
        );
        assert!(
            request.serial > previous,
            "suffix renewal serials follow the head in order"
        );
        previous = request.serial;
    }
    assert_eq!(engine.turnover.deep_scans, 0, "stale-only service scans nothing");
    assert!(
        session.attached_slots.is_empty(),
        "stale-only service attaches nothing"
    );
}

/// H5 Decision 3 (I7 pressure population): a backlog opportunity over a
/// full request map runs exactly one selected pressure transaction, then
/// yields — even when another entry stays selectable. First opportunity:
/// the lowest live entry rescans honestly, its preflight refuses, and the
/// whole prefix re-parks in order with the next entry waiting for the
/// next opportunity instead of running a second transaction in this one.
/// Second opportunity: the next live entry completes with a genuine
/// rescan, rearm and publication, the head dispatches into the freed
/// slot, and the suffix renews in order. No truncation and no second
/// transaction per opportunity; every skipped entry keeps its serial and
/// age throughout. (A stale-only population cannot show this yield: a
/// stale entry needs no scan, so it completes under any quantum and the
/// head settles in the same opportunity. Rotation-into-pending itself is
/// pinned by the rotation test; this test starts from populated pending.)
#[test]
fn backlog_quantum_runs_one_pressure_transaction_then_yields() {
    let (mut fixture, mut engine, _armed, _record, mut session) = armed_seed_route(1);
    engine.frame.frame_work_budget_ns = u64::MAX;
    let pid = engine.view_table.views[0].pid();
    let mut peers: Vec<u32> = (0..2).map(|_| fixture.spawn_peer()).collect();
    peers.sort_unstable();
    let (decoy, unprotected) = (peers[0], peers[1]);
    assert!(
        unprotected < FAKE_PID_FLOOR,
        "pid-order selection needs both live peers below the fake range"
    );
    for (index, peer) in peers.iter().enumerate() {
        engine
            .view_table.views
            .push(ProcessView::open(ProcessViewId::for_test(1 + index as u32), *peer).unwrap());
    }
    engine.view_table.ids.set_next(3);
    let unprotected_view = ProcessViewId::for_test(2);
    assert!(engine.request_refresh_consumed(pid, Some(1_000)));
    assert!(engine.request_refresh_consumed(decoy, Some(1_100)));
    assert!(engine.request_refresh_consumed(unprotected, Some(1_200)));
    for offset in 0..253u32 {
        assert!(
            engine
                .request_refresh_consumed(FAKE_PID_FLOOR + offset, Some(2_000 + u64::from(offset)))
        );
    }
    assert_eq!(engine.refresh_queue.len(), MAX_PENDING_REFRESH);
    let pid_before = engine.refresh_queue[&pid].clone();
    let decoy_before = engine.refresh_queue[&decoy].clone();
    let unprotected_before = engine.refresh_queue[&unprotected].clone();
    // The suffix names every fake, so pid-order selection serves the
    // decoy first and the unprotected request second.
    let head_pid = 6_000_000u32;
    let pending: Vec<QueuedDiscoveryRecord> = std::iter::once(head_pid)
        .chain((0..253u32).map(|offset| FAKE_PID_FLOOR + offset))
        .map(refresh_exec)
        .collect();
    assert_eq!(pending.len(), 254);
    engine.intake.pending_discovery_records.extend(pending);
    assert!(
        engine.discovery_backlog_pending(session.staged_discovery_len()),
        "populated pending is schedulable backlog"
    );
    let scans_before = engine.turnover.deep_scans;
    let arms_before = engine.loader_arms();
    // First opportunity: the decoy rescans honestly, then its candidate
    // preflight refuses and the request is retained. Exactly one
    // transaction runs; the selectable unprotected entry waits for the
    // next opportunity instead of running second in this one.
    session.refuse_preflights([true]);
    let serial_before = engine.refresh_queue.last_serial_for_test();
    let passes_before = engine.pressure.pressure_service_passes;
    let outcome = engine
        .service_backlog_quantum(&mut session)
        .expect("the ruled-out yield keeps the quantum alive");
    assert_eq!(
        engine.pressure.pressure_service_passes,
        passes_before + 1,
        "one transaction per backlog opportunity"
    );
    assert_eq!(
        engine.pressure.pressure_attempts, 1,
        "the refused rescan is a real attempt"
    );
    assert_eq!(
        engine.turnover.deep_scans,
        scans_before + 1,
        "exactly the selected rescan ran"
    );
    assert_eq!(engine.intake.discovery_truncated, 0, "the yield refuses nothing");
    assert!(
        engine.pressure.pressure_rotation_pending,
        "rotation continues past the ruled-out entry"
    );
    assert_eq!(
        engine
            .pressure.pressure_episode
            .as_ref()
            .map(|episode| episode.ruled_out.clone()),
        Some(BTreeSet::from([decoy])),
        "one rotation rules out exactly the refused entry"
    );
    assert_eq!(
        engine.intake.pending_discovery_records.len(),
        254,
        "the whole prefix re-parks"
    );
    assert_eq!(
        (engine.intake.pending_discovery_records[0].record.pid_tgid >> 32) as u32,
        head_pid,
        "the re-parked prefix keeps the head first"
    );
    assert_eq!(
        engine.refresh_queue.get(&decoy),
        Some(&decoy_before),
        "the refused entry keeps its serial and age"
    );
    assert_eq!(
        engine.refresh_queue.get(&unprotected),
        Some(&unprotected_before),
        "the next entry waits untouched for its own opportunity"
    );
    assert_eq!(
        engine.refresh_queue.get(&pid),
        Some(&pid_before),
        "the armed request was never selected"
    );
    assert!(
        !engine.refresh_queue.contains_key(&head_pid),
        "the head waits parked while rotation continues"
    );
    assert_eq!(
        engine.refresh_queue.last_serial_for_test(),
        serial_before,
        "the refused attempt mints no serial"
    );
    assert!(outcome.progressed, "the ruled-out rotation moves work");
    assert!(outcome.pending, "the re-parked prefix stays pending");
    // Second opportunity: the unprotected provider completes with a
    // genuine rescan, rearm and publication, the head dispatches into
    // the freed slot, and the suffix renews in order. Exactly one more
    // transaction runs.
    session.refuse_preflights([false, false]);
    let serial_before = engine.refresh_queue.last_serial_for_test();
    let passes_before = engine.pressure.pressure_service_passes;
    let outcome = engine
        .service_backlog_quantum(&mut session)
        .expect("the completing yield keeps the quantum alive");
    assert_eq!(
        engine.pressure.pressure_service_passes,
        passes_before + 1,
        "one transaction per backlog opportunity"
    );
    assert_eq!(
        engine.pressure.pressure_attempts, 2,
        "the successful completion is a real attempt"
    );
    assert_eq!(
        engine.turnover.deep_scans,
        scans_before + 3,
        "one refused rescan plus the ordinary two-scan completion"
    );
    assert_eq!(engine.intake.discovery_truncated, 0, "service loses nothing");
    assert!(
        !engine.refresh_queue.contains_key(&unprotected),
        "the selected entry completed"
    );
    assert!(
        !engine
            .loader_registry
            .ids_for_view(unprotected_view)
            .is_empty(),
        "the backlog transaction rearmed the serviced view"
    );
    assert!(
        !session.attached_slots.is_empty(),
        "the backlog transaction published the real provider"
    );
    assert!(
        engine.loader_arms() > arms_before,
        "the successful completion armed its loader"
    );
    let head = engine
        .refresh_queue
        .get(&head_pid)
        .expect("the original head dispatched into the freed slot");
    assert_eq!(
        head.serial,
        serial_before + 1,
        "exactly one accepted serial for the original head"
    );
    assert_eq!(
        engine.refresh_queue.last_serial_for_test(),
        serial_before + 1 + 253,
        "one serial per renewal after the head, none extra"
    );
    let mut previous = serial_before + 1;
    for offset in 0..253u32 {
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
    assert_eq!(
        engine.refresh_queue.get(&decoy),
        Some(&decoy_before),
        "the ruled-out entry still keeps its serial and age"
    );
    assert_eq!(
        engine.refresh_queue.get(&pid),
        Some(&pid_before),
        "the armed request was never selected"
    );
    assert!(
        engine.intake.pending_discovery_records.is_empty(),
        "the backlog fully settled"
    );
    assert!(
        engine.pressure.pressure_episode.is_none(),
        "the settled head discards its episode"
    );
    assert!(
        !engine.pressure.pressure_rotation_pending,
        "no rotation outlives its head"
    );
    assert!(outcome.progressed, "the completing pass moves work");
    assert!(!outcome.pending, "nothing stays pending after settle");
    // The quiet end: a settled backlog is silent.
    let quiet = engine.service_backlog_quantum(&mut session).unwrap();
    assert_eq!(
        (quiet.changed, quiet.progressed, quiet.pending),
        (false, false, false)
    );
    assert_eq!(
        engine.pressure.pressure_service_passes,
        passes_before + 1,
        "the quiet end runs no transaction"
    );
}

/// H5 all-blocked FIFO over live obligations: 256 requests whose owners
/// each hold a live loader context, every one naming a later undispatched
/// old-context record, so no queued completion is safe; the original head
/// is refused exactly once with explicit loss, and the suffix advances in
/// order with original ages kept. No protected context is retired before
/// its record. A strict lossless verdict must fail on this batch, and a
/// later tick still services the old requests.
#[test]
fn pressure_all_blocked_fifo_refuses_once_then_advances() {
    // All-blocked over LIVE obligations: 256 spawned peers, each with a
    // retained view, an attached loader context and a consumed request,
    // plus a later old-context record (the suffix) for each.
    let (mut provider, _seed_view, _module, _pins) = loaded_seed_provider();
    let (mut engine, _dir) = engine_over_cgroup_naming(&[]);
    engine.frame.frame_work_budget_ns = u64::MAX;
    let mut pids = Vec::with_capacity(MAX_PENDING_REFRESH);
    let mut contexts = Vec::with_capacity(MAX_PENDING_REFRESH);
    for _ in 0..MAX_PENDING_REFRESH {
        let peer = provider.spawn_peer();
        let (_view, context) = attach_live_loader_context(&mut engine, peer);
        pids.push(peer);
        contexts.push(context);
    }
    for (offset, pid) in pids.iter().enumerate() {
        assert!(
            engine.request_refresh_consumed(*pid, Some(1_000 + offset as u64)),
            "request {offset} consumes"
        );
    }
    assert_eq!(engine.refresh_queue.len(), MAX_PENDING_REFRESH);
    // Every context is live against a live view before the pass.
    assert_eq!(engine.view_table.views.len(), MAX_PENDING_REFRESH);
    for (pid, view) in pids.iter().zip(engine.view_table.views.iter()) {
        assert_eq!(view.pid(), *pid);
        assert!(view.still_the_same(), "pid {pid} stays live");
    }
    let contexts_before: Vec<Vec<LoaderContextId>> = engine
        .view_table.views
        .iter()
        .map(|view| engine.loader_registry.ids_for_view(view.id()))
        .collect();
    assert!(
        contexts_before.iter().all(|ids| ids.len() == 1),
        "one live obligation per request"
    );
    let head_pid = 6_000_000u32;
    let mut records: Vec<QueuedDiscoveryRecord> = std::iter::once(head_pid)
        .chain(pids.iter().copied())
        .map(refresh_exec)
        .collect();
    let mut session = ScriptedSession::with_records([], 0);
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
        .expect("the all-blocked batch still advances");
    assert!(
        records.is_empty(),
        "the suffix dispatched after the refusal"
    );
    assert_eq!(engine.intake.discovery_truncated, 1);
    assert_eq!(
        engine
            .publish.counters
            .object_skips
            .iter()
            .filter(|skip| skip.subject == "live discovery refresh"
                && skip.reason == super::REFRESH_QUEUE_DROPPED_REASON)
            .count(),
        1,
        "the all-blocked head refuses into one dropped row"
    );
    assert!(
        !engine.refresh_queue.contains_key(&head_pid),
        "a refused head leaves no request behind"
    );
    assert_eq!(
        engine.newcomer.newcomer_ages.dropped_unknown, 1,
        "the refused gone head drops its unknown age"
    );
    assert!(
        engine
            .publish.counters
            .object_skips
            .iter()
            .any(|skip| skip.subject == "live discovery refresh"
                && skip.reason.contains("exceeded the bounded pending queue")),
        "the refusal publishes explicit loss: {:?}",
        engine.publish.counters.object_skips
    );
    let mut previous = 0u64;
    for (offset, pid) in pids.iter().enumerate() {
        let request = &engine.refresh_queue[pid];
        assert_eq!(
            request.first_seen_ns,
            Some(1_000 + offset as u64),
            "suffix renewals keep their original ages"
        );
        assert!(
            request.serial > previous,
            "suffix renewal serials advance in exact order"
        );
        previous = request.serial;
    }
    assert_eq!(
        engine.turnover.deep_scans, 0,
        "the all-blocked case runs zero safe scans"
    );
    assert_eq!(
        engine.pressure.pressure_attempts, 0,
        "no selection was ever attempted"
    );
    // No protected context is retired before its record: every obligation
    // survives identical, every view stays live, and no retirement intent
    // was queued anywhere.
    let contexts_after: Vec<Vec<LoaderContextId>> = engine
        .view_table.views
        .iter()
        .map(|view| engine.loader_registry.ids_for_view(view.id()))
        .collect();
    assert_eq!(
        contexts_after, contexts_before,
        "all 256 live contexts survive the refusal"
    );
    assert_eq!(
        contexts,
        contexts_after.into_iter().flatten().collect::<Vec<_>>()
    );
    assert_eq!(engine.view_table.views.len(), MAX_PENDING_REFRESH);
    for (pid, view) in pids.iter().zip(engine.view_table.views.iter()) {
        assert!(view.still_the_same(), "pid {pid} stays live");
    }
    assert!(
        engine.retire.retirement_intents.is_empty(),
        "the blocked pass queues no retirements"
    );
    engine
        .process_discovery_records(
            &mut session,
            &mut Vec::new(),
            &mut PendingViewRetirements::new(),
            &mut true,
            &mut collect,
            &mut PauseClosure::new(true),
        )
        .expect("an empty follow-up pass is a no-op");
    assert_eq!(
        engine.intake.discovery_truncated, 1,
        "no further refusal without a new head"
    );
    // Pin the wall tick quantum: the serial/age pins below measure queue
    // logic, not scheduler wall time under parallel load.
    engine.scheduler.set_tick_quantum_ns_for_test(u64::MAX);
    refresh_inventory_once(&mut engine);
    assert!(
        engine.refresh_queue.is_empty(),
        "a later tick still services the old requests"
    );
    assert_eq!(
        engine.intake.discovery_truncated, 1,
        "later service never erases the dropped row"
    );
    assert!(
        engine
            .publish.counters
            .object_skips
            .iter()
            .any(|skip| skip.subject == "live discovery refresh"
                && skip.reason == super::REFRESH_QUEUE_DROPPED_REASON),
        "the dropped row persists across later service"
    );
}

/// Seed-runner peers report no readiness; a scan that beats their dlopen
/// charges a degenerate path instead of an honest rescan. Wait (bounded)
/// until the owned peer maps `soname`.
fn wait_peer_mapped(pid: u32, soname: &str) {
    let deadline = std::time::Instant::now() + std::time::Duration::from_secs(10);
    loop {
        let maps = std::fs::read_to_string(format!("/proc/{pid}/maps"))
            .unwrap_or_else(|_| panic!("owned peer {pid} must stay alive"));
        if maps.lines().any(|line| line.ends_with(soname)) {
            return;
        }
        assert!(
            std::time::Instant::now() < deadline,
            "owned peer {pid} never mapped {soname}"
        );
        std::thread::sleep(std::time::Duration::from_millis(1));
    }
}

/// Normalized `/proc/<pid>/maps` census of one seed peer: one
/// `(permissions, path, path length)` entry per maps line, sorted.
/// Addresses and fixture tempdir names are ignored (file paths reduce to
/// their final component); every line counts, because a deep scan charges
/// work per maps line in several places, so two peers whose censuses
/// differ by one line cannot charge identical scan work.
type PeerMapsCensus = Vec<(String, String, usize)>;

fn maps_census_of_text(maps: &str) -> PeerMapsCensus {
    let mut census: PeerMapsCensus = maps
        .lines()
        .map(|line| {
            let mut fields = line.split_whitespace();
            let _address = fields.next();
            let permissions = fields.next().unwrap_or_default().to_string();
            let _offset = fields.next();
            let _device = fields.next();
            let _inode = fields.next();
            let raw_path = fields.collect::<Vec<_>>().join(" ");
            let normalized = if raw_path.starts_with('/') {
                raw_path.rsplit('/').next().unwrap_or(&raw_path).to_string()
            } else {
                raw_path.clone()
            };
            (permissions, normalized, raw_path.len())
        })
        .collect();
    census.sort();
    census
}

fn peer_maps_census(pid: u32) -> PeerMapsCensus {
    let maps = std::fs::read_to_string(format!("/proc/{pid}/maps"))
        .unwrap_or_else(|_| panic!("owned peer {pid} must stay alive"));
    maps_census_of_text(&maps)
}

/// Respawn fixture peers until every peer's maps census equals the target
/// census (`expected`, or the first peer's census when none is given), and
/// return that census. Peers are only replaced before any view is opened
/// on them. The settle wait in `spawn_peer` proves a peer's maps hold
/// still; it does not prove two peers settled on the same census, because
/// the loader occasionally merges one anonymous mapping in one peer.
fn align_peer_census(
    fixture: &mut LoadedSeedProvider,
    peers: &mut [u32],
    expected: Option<&PeerMapsCensus>,
) -> PeerMapsCensus {
    assert!(!peers.is_empty(), "census alignment needs a peer");
    let deadline = std::time::Instant::now() + std::time::Duration::from_secs(10);
    let mut target: Option<PeerMapsCensus> = expected.cloned();
    // Censuses produced by peers that missed a freely chosen target,
    // counted as they are observed. If one alternative keeps recurring,
    // the anchor peer is the odd one out and the target re-anchors to it
    // instead of respawning every other peer looking for a rare census.
    let mut misses: BTreeMap<PeerMapsCensus, usize> = BTreeMap::new();
    loop {
        let censuses: Vec<PeerMapsCensus> =
            peers.iter().map(|pid| peer_maps_census(*pid)).collect();
        let target = target.get_or_insert_with(|| censuses[0].clone());
        if censuses.iter().all(|census| census == target) {
            return target.clone();
        }
        assert!(
            std::time::Instant::now() < deadline,
            "peer maps censuses never aligned to {target:?}: {censuses:?}"
        );
        if expected.is_none()
            && let Some((alternative, count)) = misses
                .iter()
                .filter(|(census, _)| *census != target)
                .max_by_key(|(_, count)| *count)
            && *count >= 4
        {
            let alternative = alternative.clone();
            target.clone_from(&alternative);
            continue;
        }
        let mismatched = censuses
            .iter()
            .position(|census| census != target)
            .expect("a mismatch was just observed");
        if expected.is_none() {
            *misses.entry(censuses[mismatched].clone()).or_default() += 1;
        }
        let target = target.clone();
        peers[mismatched] = fixture.respawn_peer(peers[mismatched]);
        if expected.is_none() {
            let fresh = peer_maps_census(peers[mismatched]);
            if fresh != target {
                *misses.entry(fresh).or_default() += 1;
            }
        }
    }
}

#[test]
fn peer_maps_census_normalizes_addresses_but_counts_every_line() {
    let one = "00001000-00002000 r-xp 00001000 00:23 10 /var/tmp/aaaa/seed-provider.so\n\
               00002000-00003000 rw-p 00000000 00:00 0\n\
               00003000-00004000 rw-p 00000000 00:00 0 [heap]\n";
    let same = "0000a000-0000b000 r-xp 00001000 00:23 99 /var/tmp/bbbb/seed-provider.so\n\
                0000c000-0000d000 rw-p 00000000 00:00 0\n\
                0000e000-0000f000 rw-p 00000000 00:00 0 [heap]\n";
    assert_eq!(
        maps_census_of_text(one),
        maps_census_of_text(same),
        "addresses, inodes and tempdir names do not charge scan work"
    );
    let one_more_line = format!("{one}00005000-00006000 rw-p 00000000 00:00 0\n");
    assert_ne!(
        maps_census_of_text(one),
        maps_census_of_text(&one_more_line),
        "one more maps line charges scan work and must change the census"
    );
    let longer_path = one.replace("aaaa", "aaaaa");
    assert_ne!(
        maps_census_of_text(one),
        maps_census_of_text(&longer_path),
        "dependency validation charges per path byte"
    );
    let reversed = one.lines().rev().collect::<Vec<_>>().join("\n") + "\n";
    assert_eq!(
        maps_census_of_text(one),
        maps_census_of_text(&reversed),
        "line order must not change the census"
    );
}

#[test]
fn peer_census_alignment_respawns_a_mismatched_peer() {
    let (mut fixture, _view, _module, _pins) = loaded_seed_provider();
    let good = fixture.spawn_peer();
    let expected = peer_maps_census(good);
    // A foreign owned child is a peer with a proven different census.
    // Spawned directly into the peer table the census respawn manages
    // (nothing fallible between spawn and push); the fixture `Drop`
    // owns kill/reap from here.
    fixture.peers.push(
        std::process::Command::new("sleep")
            .arg("600")
            .die_with_parent()
            .spawn()
            .expect("spawn alien peer"),
    );
    let alien_pid = fixture.peers.last().expect("just-pushed peer").id();
    // Park before the census: image-plus-loader rows land before the
    // loader finishes mapping the rest, so only a parked peer has the
    // proven-different stable census this test needs.
    wait_sleep_child_parked(alien_pid);
    assert_ne!(
        peer_maps_census(alien_pid),
        expected,
        "the injected peer must start mismatched"
    );
    let mut peers = [good, alien_pid];
    let aligned = align_peer_census(&mut fixture, &mut peers, Some(&expected));
    assert_eq!(aligned, expected);
    assert_eq!(peers[0], good, "the matching peer is left alone");
    assert_ne!(peers[1], alien_pid, "the mismatched peer was respawned");
    assert_eq!(peer_maps_census(peers[1]), expected);
    // Healthy control: aligning an already aligned pair respawns nothing.
    let settled = peers;
    let again = align_peer_census(&mut fixture, &mut peers, Some(&expected));
    assert_eq!(again, expected);
    assert_eq!(peers, settled, "aligned peers are never respawned");
}
