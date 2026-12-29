
#[test]
#[ignore = "root-owned live BPF lane; partial caller activation retains binding, pair, IDs and pin"]
fn privileged_inventory_caller_partial_activation_lp64() -> Result<()> {
    let mut fixture = OwnedFixture::build(false)?;
    let object = fixture.plan.slots[0].object;
    let mut caller = fixture.spawn()?;
    let targets = fixture.targets()?;
    assert_retained_pin(&targets, object)?;
    let retained = targets
        .pins
        .get(&object)
        .context("retained target")?
        .attach_path();
    fixture.pins = PinnedObjects::empty();
    ensure!(std::fs::metadata(&retained).is_ok());
    let prepared = PreparedInventory::prepare_callers(
        Scope::System,
        budget(),
        caller_budget(2),
        AttachBackend::Singles,
        true,
    )?;
    let mut ids = OwnedIds::prepared(&prepared)?;
    let mut ordinal = 0;
    let result = prepared.activate_inner(targets, |_| {
        let current = ordinal;
        ordinal += 1;
        if current == 3 {
            ids.observe_open_owned_links()?;
            ensure!(
                ids.links.len() == 3,
                "partial caller activation lost link custody"
            );
            eprintln!("I2C_CALLER_PARTIAL_IDS phase=held ids={ids:?}");
            ensure!(
                std::fs::metadata(&retained).is_ok(),
                "retained pin closed before fault"
            );
            caller.calls(0, 2)?;
            bail!("owned caller second-entry attachment failure");
        }
        Ok(())
    });
    let failure = match result {
        Ok(_) => bail!("caller partial activation fault skipped"),
        Err(failure) => failure,
    };
    ensure!(
        format!("{:#}", failure.error).contains("owned caller second-entry attachment failure")
    );
    assert_retained_pin(
        &failure
            .retiring
            .state
            .as_ref()
            .context("retiring state")?
            .targets,
        object,
    )?;
    let mut retired = finish_owned_retirement(*failure.retiring)?;
    ensure!(retired.cleanup.closed == 3 && retired.cleanup.failures.is_empty());
    let rows = caller_pair_set(&retired.state.prepared.ebpf, object)?;
    ensure!(
        rows.len() == 1
            && rows[0].1.host_tgid == caller.child.id()
            && rows[0].1.witness_endpoint == 0,
        "partial caller positive pair lost {rows:?}"
    );
    let snapshot = retired.usage_snapshot(window());
    assert_caller_health(&snapshot, [0; 4])?;
    ensure!(snapshot.usage.positive_count == 1 && snapshot.terminal_unsettled);
    ensure!(retired.state.targets.allocated.len() == 576);
    assert_retained_pin(&retired.state.targets, object)?;
    eprintln!(
        "I2C_CALLER_PARTIAL pid={} rows=1 allocated={} maps={} links={}",
        caller.child.id(),
        retired.state.targets.allocated.len(),
        ids.maps.len(),
        ids.links.len()
    );
    caller.finish()?;
    drop(retired);
    ids.released()
}

fn monotonic_ns() -> Result<u64> {
    // SAFETY: initialized writable timespec; CLOCK_MONOTONIC shares the BPF
    // hook timestamp's clock domain. This is private test evidence only.
    let mut time: libc::timespec = unsafe { std::mem::zeroed() };
    ensure!(unsafe { libc::clock_gettime(libc::CLOCK_MONOTONIC, &mut time) } == 0);
    Ok(u64::try_from(time.tv_sec)? * 1_000_000_000 + u64::try_from(time.tv_nsec)?)
}

fn lifecycle_receipt(record: &DiscoveryRecord) {
    eprintln!(
        "I3A_LIFECYCLE kind={} pid_tgid={} hook_ts_ns={}",
        record.kind, record.pid_tgid, record.hook_ts_ns
    );
}

/// Root-owned test control only; no environment branch exists in product code.
struct RetirementBarrier {
    directory: PathBuf,
    nonce: String,
}

impl RetirementBarrier {
    fn new(directory: PathBuf, nonce: String) -> Result<Self> {
        use std::os::unix::fs::MetadataExt as _;
        let info = std::fs::symlink_metadata(&directory)?;
        ensure!(directory.is_absolute() && info.is_dir());
        // SAFETY: geteuid has no arguments or memory side effects.
        ensure!(info.uid() == unsafe { libc::geteuid() } && info.mode() & 0o077 == 0);
        ensure!(
            !nonce.is_empty()
                && nonce.len() <= 128
                && nonce
                    .bytes()
                    .all(|byte| byte.is_ascii_alphanumeric() || b"_-".contains(&byte)),
            "invalid retirement control nonce"
        );
        for marker in ["entered", "release"] {
            match std::fs::symlink_metadata(directory.join(marker)) {
                Err(error) if error.kind() == std::io::ErrorKind::NotFound => {}
                _ => bail!("retirement control marker already exists: {marker}"),
            }
        }
        Ok(Self { directory, nonce })
    }

    fn wait(&self, timeout: Duration) -> Result<()> {
        use std::os::unix::fs::OpenOptionsExt as _;
        let entered = monotonic_ns()?;
        let mut marker = std::fs::OpenOptions::new()
            .write(true)
            .create_new(true)
            .mode(0o600)
            .custom_flags(libc::O_NOFOLLOW)
            .open(self.directory.join("entered"))?;
        write!(marker, "nonce={}\nmonotonic_ns={entered}\n", self.nonce)?;
        marker.flush()?;
        eprintln!(
            "I3A_BARRIER phase=entered nonce={} monotonic_ns={entered}",
            self.nonce
        );
        let deadline = Instant::now() + timeout;
        loop {
            ensure!(
                Instant::now() < deadline,
                "owned retirement barrier deadline"
            );
            match std::fs::OpenOptions::new()
                .read(true)
                .custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK)
                .open(self.directory.join("release"))
            {
                Ok(file) => {
                    ensure!(file.metadata()?.is_file(), "release must be a regular file");
                    let mut content = String::new();
                    file.take(130).read_to_string(&mut content)?;
                    ensure!(
                        content == format!("{}\n", self.nonce),
                        "retirement release nonce mismatch"
                    );
                    eprintln!(
                        "I3A_BARRIER phase=released nonce={} monotonic_ns={}",
                        self.nonce,
                        monotonic_ns()?
                    );
                    return Ok(());
                }
                Err(error) if error.kind() == std::io::ErrorKind::NotFound => {}
                Err(error) => return Err(error.into()),
            }
            std::thread::sleep(Duration::from_millis(2));
        }
    }
}

#[test]
fn owned_retirement_barrier_checks_nonce_and_bounds_unreleased_wait() -> Result<()> {
    use std::os::unix::fs::PermissionsExt as _;
    for expected in ["success", "wrong_nonce", "deadline"] {
        let directory = tempfile::tempdir()?;
        std::fs::set_permissions(directory.path(), std::fs::Permissions::from_mode(0o700))?;
        let barrier = RetirementBarrier::new(directory.path().to_owned(), "owned_nonce".into())?;
        let path = directory.path().to_owned();
        let timeout = if expected == "deadline" {
            Duration::from_millis(20)
        } else {
            Duration::from_secs(2)
        };
        let worker = std::thread::spawn(move || barrier.wait(timeout));
        let deadline = Instant::now() + Duration::from_secs(2);
        let entered = loop {
            if let Ok(entered) = std::fs::read_to_string(path.join("entered"))
                && entered.lines().count() == 2
            {
                break entered;
            }
            ensure!(Instant::now() < deadline, "fixture barrier not entered");
            std::thread::sleep(Duration::from_millis(1));
        };
        ensure!(entered.starts_with("nonce=owned_nonce\nmonotonic_ns="));
        if expected != "deadline" {
            std::fs::write(
                path.join("publish"),
                if expected == "success" {
                    "owned_nonce\n"
                } else {
                    "different_nonce\n"
                },
            )?;
            std::fs::rename(path.join("publish"), path.join("release"))?;
        }
        let result = worker
            .join()
            .map_err(|_| anyhow::anyhow!("barrier worker panicked"))?;
        match expected {
            "success" => result?,
            "wrong_nonce" => ensure!(result.unwrap_err().to_string().contains("nonce mismatch")),
            "deadline" => ensure!(result.unwrap_err().to_string().contains("barrier deadline")),
            _ => unreachable!(),
        }
    }
    Ok(())
}

#[test]
#[ignore = "root-owned BPF lane and external lifecycle ledger; explicit controlled worker/synchronous comparison"]
fn privileged_inventory_retirement_controlled_churn() -> Result<()> {
    use aya::programs::links::Link as _;

    let mode = std::env::var("P11SCOPE_I3A_RETIREMENT_MODE")?;
    ensure!(
        mode == "worker" || mode == "synchronous",
        "invalid retirement mode"
    );
    let barrier = RetirementBarrier::new(
        std::env::var("P11SCOPE_I3A_RETIREMENT_CONTROL_DIR")?.into(),
        std::env::var("P11SCOPE_I3A_RETIREMENT_NONCE")?,
    )?;
    let fixture = OwnedFixture::build(false)?;
    let prepared =
        PreparedInventory::prepare(Scope::System, budget(), AttachBackend::Singles, true)?;
    let mut ids = OwnedIds::prepared(&prepared)?;
    let mut active = prepared
        .activate(fixture.targets()?)
        .map_err(|error| anyhow::anyhow!("{error}"))?;
    eprintln!(
        "I3A_HEALTH phase=after_activate {:?}",
        read_inventory_health(
            &active.state.prepared.ebpf,
            Instant::now() + Duration::from_secs(3)
        )
    );
    ids.inspect_links(&active.state, 576)?;
    let mut caller = fixture.spawn()?;
    await_lifecycle(&mut active, caller.child.id(), DISCOVERY_KIND_EXEC)?;
    caller.calls(575, 11)?;
    caller.finish()?;
    await_lifecycle(&mut active, caller.child.id(), DISCOVERY_KIND_LEADER_EXIT)?;
    let before = active.usage_snapshot(window());
    assert_health(&before)?;
    ensure!(before.usage.positive_count == 1);
    eprintln!(
        "I3A_CONTROLLED_BEFORE mode={mode} counters={:?}",
        before.health.discovery_counters
    );
    // Gate the actual entry575 fd after its close returns. Other entry closes
    // may overlap, while both roots remain behind the ordinary-link barrier.
    ensure!(active.state.links.last().unwrap().target == InventoryLinkIdentity::Entry(575));
    let KernelInventoryLink::Fds(controlled_fds) = &active.state.links.last().unwrap().handle
    else {
        anyhow::bail!("controlled entry575 does not own fd links");
    };
    ensure!(controlled_fds.len() == 1);
    let id_of = |hook: &Hook| {
        let id = |link: &crate::attach::links::SingleLink| link.as_one().map(|link| link.id());
        hook.ask(id).flatten()
    };
    let controlled_fd = id_of(&controlled_fds[0]);
    ensure!(controlled_fd.is_some(), "controlled entry575 has no single fd link");
    let mut close = move |fds: &mut Vec<Hook>| {
        let controlled = fds
            .iter()
            .any(|hook| id_of(hook) == controlled_fd);
        close_inventory_fds(fds)?;
        if controlled {
            barrier.wait(Duration::from_secs(30))?;
        }
        Ok(())
    };
    let mut retiring = if mode == "worker" {
        RetiringInventory::begin_with_close(active.state, close)
    } else {
        // Permanent actual-kernel negative control: the same closes/barrier,
        // but the sole reader cannot run while synchronous cleanup is blocked.
        let mut state = active.state;
        let mut work = state.take_retirement_work();
        work.run(&mut close);
        let cleanup = state.collect_retirement_work(work);
        RetiringInventory {
            state: Some(state),
            job: None,
            unstarted: None,
            empty_worker: None,
            cleanup: Some(cleanup),
            control_error: None,
            #[cfg(not(feature = "stub-object-attributes"))]
            scrub: InfoScrubPhase::default(),
            #[cfg(not(feature = "stub-object-attributes"))]
            scrub_live: InfoScrubPhase::default(),
        }
    };
    finish_owned_retirement_inner(&mut retiring, true, Duration::from_secs(100))?;
    let mut retired = retiring
        .try_finish(Instant::now() + Duration::from_secs(60))
        .map_err(|_| anyhow::anyhow!("controlled retirement remains pending"))?;
    let after = retired.usage_snapshot(window());
    let counters = after
        .health
        .discovery_counters
        .context("controlled discovery counters unavailable")?;
    eprintln!(
        "I3A_CONTROLLED_RESULT mode={mode} counters={counters:?} closed={} failures={} terminal_unsettled={}",
        retired.cleanup.closed,
        retired.cleanup.failures.len(),
        after.terminal_unsettled
    );
    let qualified = (|| -> Result<()> {
        ensure!(retired.cleanup.closed == 578 && retired.cleanup.failures.is_empty());
        ensure!(!retired.cleanup.callback_quiescence_proven && after.terminal_unsettled);
        ensure!(after.usage.positive_count == 1);
        if mode == "worker" {
            assert_health(&after)?;
        } else {
            assert_non_loss_health(&after)?;
            ensure!(
                counters[0] > 0 && counters[1..] == [0; 4],
                "negative control did not show isolated ring loss: {counters:?}"
            );
        }
        Ok(())
    })();
    drop(retired);
    ids.released()?;
    qualified
}

#[test]
#[ignore = "parent-owned BPF lane; bounded owned calls overlap producer stop, no quiescence claim"]
fn privileged_inventory_activation_stop_with_owned_calls_in_progress() -> Result<()> {
    let fixture = OwnedFixture::build(false)?;
    let prepared =
        PreparedInventory::prepare(Scope::System, budget(), AttachBackend::Singles, true)?;
    let mut ids = OwnedIds::prepared(&prepared)?;
    let mut active = prepared
        .activate(fixture.targets()?)
        .map_err(|error| anyhow::anyhow!("{error}"))?;
    ids.inspect_links(&active.state, 576)?;
    let mut caller = fixture.spawn()?;
    // BODY is emitted from inside owned_575, which cannot return until resume.
    // This proves a userspace call overlaps stop, not that a BPF callback does.
    caller.hold_call_in_body(575, 23)?;
    ensure!(active.usage_snapshot(window()).usage.newly_positive == [575]);
    let mut retired = finish_owned_retirement(active.begin_stop())?;
    caller.assert_body_held()?;
    caller.resume_body(575)?;
    caller.finish_calls(575, 23)?;
    ensure!(retired.cleanup.closed == 578 && retired.cleanup.failures.is_empty());
    let snapshot = retired.usage_snapshot(window());
    assert_health(&snapshot)?;
    ensure!(snapshot.usage.positive_count == 1 && snapshot.terminal_unsettled);
    ensure!(!retired.cleanup.callback_quiescence_proven);
    caller.finish()?;
    drop(retired);
    ids.released()
}

struct OwnedCgroup {
    path: PathBuf,
}
impl OwnedCgroup {
    fn create() -> Result<Self> {
        let path = PathBuf::from(format!(
            "/sys/fs/cgroup/p11scope-i3a-{}",
            std::process::id()
        ));
        std::fs::create_dir(&path).context("creating exclusively owned I3a cgroup")?;
        Ok(Self { path })
    }
    fn move_in(&self, caller: &OwnedCaller) -> Result<()> {
        std::fs::write(
            self.path.join("cgroup.procs"),
            caller.child.id().to_string(),
        )?;
        Ok(())
    }
}
impl Drop for OwnedCgroup {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir(&self.path);
    }
}

#[test]
#[ignore = "parent-owned BPF/cgroup lane; owned in/out callers and retained cgroup descriptor"]
fn privileged_inventory_activation_cgroup_separates_owned_callers() -> Result<()> {
    let fixture = OwnedFixture::build(false)?;
    let group = OwnedCgroup::create()?;
    let mut inside = fixture.spawn()?;
    let mut outside = fixture.spawn()?;
    group.move_in(&inside)?;
    let mut scope = crate::scope::cgroup(&group.path)?;
    if let Scope::Cgroup { path, .. } = &mut scope {
        path.push("must-not-reopen");
    }
    let prepared = PreparedInventory::prepare(scope, budget(), AttachBackend::Singles, true)?;
    let mut ids = OwnedIds::prepared(&prepared)?;
    let mut active = prepared
        .activate(fixture.targets()?)
        .map_err(|error| anyhow::anyhow!("{error}"))?;
    ids.inspect_links(&active.state, 576)?;
    outside.calls(575, 13)?;
    let excluded = active.usage_snapshot(window());
    assert_health(&excluded)?;
    ensure!(
        excluded.usage.positive_count == 0,
        "out-of-cgroup owned call set a usage cell"
    );
    inside.calls(575, 19)?;
    let included = active.usage_snapshot(window());
    assert_health(&included)?;
    ensure!(included.usage.newly_positive == [575] && included.usage.positive_count == 1);
    inside.finish()?;
    outside.finish()?;
    let retired = finish_owned_retirement(active.begin_stop())?;
    ensure!(retired.cleanup.failures.is_empty());
    drop(retired);
    ids.released()?;
    drop(inside);
    drop(outside);
    std::fs::remove_dir(&group.path).context("owned cgroup cleanup")?;
    Ok(())
}

#[test]
#[ignore = "parent-owned BPF lane; real partial activation and preserved positive failure evidence"]
fn privileged_inventory_activation_failure_preserves_usage_and_releases_resources() -> Result<()> {
    let fixture = OwnedFixture::build(false)?;
    let mut caller = fixture.spawn()?;
    let prepared =
        PreparedInventory::prepare(Scope::System, budget(), AttachBackend::Singles, true)?;
    let mut ids = OwnedIds::prepared(&prepared)?;
    let mut ordinal = 0;
    let result = prepared.activate_inner(fixture.targets()?, |_| {
        let current = ordinal;
        ordinal += 1;
        if current == 3 {
            ids.observe_open_owned_links()?;
            ensure!(
                ids.links.len() == 3,
                "partial activation must own two roots and one entry"
            );
            caller.calls(0, 23)?;
            bail!("owned injected second-entry failure");
        }
        Ok(())
    });
    let failure = match result {
        Ok(_) => bail!("fault injection did not fail activation"),
        Err(failure) => failure,
    };
    ensure!(format!("{:#}", failure.error).contains("owned injected second-entry failure"));
    let mut retired = finish_owned_retirement(*failure.retiring)?;
    ensure!(retired.cleanup.closed == 3 && retired.cleanup.failures.is_empty());
    eprintln!("OWNED_FAILED_ACTIVATION {ids:?}");
    let snapshot = retired.usage_snapshot(window());
    assert_health(&snapshot)?;
    ensure!(
        snapshot.usage.newly_positive == [0]
            && snapshot.usage.positive_count == 1
            && snapshot.terminal_unsettled
    );
    caller.finish()?;
    drop(retired);
    ids.released()
}

// Task 6 (stop gate) Step 1: privileged live selectors. The controller owns
// Steps 2-3 (privileged runs + overhead); these only compile here.

/// Byte-level capture-state snapshot for the stop-gate freeze assertions:
/// per-CPU STATS rows, per-CPU RV_COUNTS rows, full START rows, and both
/// ring producer positions.
/// One per-CPU STATS row: entered, returned, errors, total_ns, max_ns,
/// and the latency buckets.
type StopGateStatsRow = (u64, u64, u64, u64, u64, Vec<u64>);

#[derive(Debug, PartialEq, Eq)]
struct StopGateCaptureState {
    stats: Vec<Vec<StopGateStatsRow>>,
    rvs: BTreeMap<(u32, u64), Vec<u64>>,
    starts: BTreeMap<(u64, u32), StopGateStartRow>,
    events_producer: usize,
    discovery_producer: usize,
}

#[derive(Debug, PartialEq, Eq)]
struct StopGateStartRow {
    ts_ns: u64,
    session: u64,
    slot_id: u64,
    mechanism: u64,
    mechanism_ptr: u64,
    flags: u64,
    out_ptr: u64,
    user_type: u32,
    shape: u32,
    p0: u64,
    p1: u64,
    p2: u64,
    async_value: u64,
    attr_types: Vec<u64>,
    attr_count: u32,
    attr_total: u32,
    attr_bools: u32,
    attr_bools_seen: u32,
    attr_types1: Vec<u64>,
    attr_count1: u32,
    attr_total1: u32,
    attr_bools1: u32,
    attr_bools_seen1: u32,
    capture: u32,
    target_function: u32,
    task_cookie: u64,
    exec_id: u64,
}

fn snapshot_stop_gate_state(
    session: &mut crate::attach::Session,
    endpoints: u32,
) -> Result<StopGateCaptureState> {
    let stats_map: PerCpuArray<_, SlotStats> =
        PerCpuArray::try_from(session.ebpf.map_for_test("STATS").context("STATS")?)?;
    let mut stats = Vec::with_capacity(endpoints as usize);
    for slot in 0..endpoints {
        let mut cpus = Vec::new();
        for cpu in stats_map.get(&slot, 0)?.iter() {
            cpus.push((
                cpu.entered,
                cpu.returned,
                cpu.errors,
                cpu.total_ns,
                cpu.max_ns,
                cpu.buckets.to_vec(),
            ));
        }
        stats.push(cpus);
    }
    let rv_map: PerCpuHashMap<_, RvKey, u64> =
        PerCpuHashMap::try_from(session.ebpf.map_for_test("RV_COUNTS").context("RV_COUNTS")?)?;
    let mut rvs = BTreeMap::new();
    for entry in rv_map.iter() {
        let (key, counts) = entry?;
        ensure!(
            key.slot < endpoints && key._pad == 0,
            "foreign Detailed RV key in stop-gate snapshot"
        );
        ensure!(
            rvs.insert((key.slot, key.rv), counts.iter().copied().collect())
                .is_none(),
            "duplicate Detailed RV key in stop-gate snapshot"
        );
    }
    let start_map: HashMap<_, StartKey, CallStart> =
        HashMap::try_from(session.ebpf.map_for_test("START").context("START")?)?;
    let mut starts = BTreeMap::new();
    for entry in start_map.iter() {
        let (key, start) = entry?;
        ensure!(
            key.slot < endpoints && key._pad == 0,
            "foreign Detailed START key in stop-gate snapshot"
        );
        let row = StopGateStartRow {
            ts_ns: start.ts_ns,
            session: start.session,
            slot_id: start.slot_id,
            mechanism: start.mechanism,
            mechanism_ptr: start.mechanism_ptr,
            flags: start.flags,
            out_ptr: start.out_ptr,
            user_type: start.user_type.code(),
            shape: start.shape,
            p0: start.p0,
            p1: start.p1,
            p2: start.p2,
            async_value: start.async_value,
            attr_types: start.attr_types.to_vec(),
            attr_count: start.attr_count,
            attr_total: start.attr_total,
            attr_bools: start.attr_bools,
            attr_bools_seen: start.attr_bools_seen,
            attr_types1: start.attr_types1.to_vec(),
            attr_count1: start.attr_count1,
            attr_total1: start.attr_total1,
            attr_bools1: start.attr_bools1,
            attr_bools_seen1: start.attr_bools_seen1,
            capture: start.capture,
            target_function: start.target_function,
            task_cookie: start.image.task_cookie,
            exec_id: start.image.exec_id,
        };
        ensure!(
            starts.insert((key.pid_tgid, key.slot), row).is_none(),
            "duplicate Detailed START key in stop-gate snapshot"
        );
    }
    let events_producer = session.event_drain_positions()?.producer;
    let discovery_producer = session.discovery_positions()?.producer;
    Ok(StopGateCaptureState {
        stats,
        rvs,
        starts,
        events_producer,
        discovery_producer,
    })
}

/// Request the stop, then poll for Q under the owner budget while servicing
/// both drains, exactly like the production terminal path.
fn stop_gate_request_and_quiesce(
    session: &mut crate::attach::Session,
    events: &mut Vec<Event>,
) -> Result<crate::run::StopState> {
    session.stop_gate().request_stop();
    let mut discovery_malformed = 0u64;
    let state = session.quiesce_terminal(
        crate::run::STOP_QUIESCE_BUDGET,
        Some(|drain: &mut crate::events::OwnedDrain| {
            drain.poll(Some(256), |event| {
                events.push(event);
                ControlFlow::Continue(())
            });
        }),
        |discovery: &mut crate::events::OwnedDiscoveryDrain| {
            while let Some(item) = discovery.dequeue() {
                if matches!(item, crate::events::DiscoveryItem::Malformed) {
                    discovery_malformed += 1;
                }
            }
        },
        Instant::now,
    )?;
    ensure!(
        discovery_malformed == 0,
        "stop-gate quiesce serviced malformed discovery"
    );
    Ok(state)
}

fn stop_gate_start_session(
    plan: &AttachPlan,
    caller: &OwnedCaller,
    pins: &PinnedObjects,
) -> Result<crate::attach::Session> {
    crate::attach::Session::start(
        plan,
        &Scope::Pid(caller.child.id()),
        pins,
        crate::attach::CapturePolicy::Allowlisted,
        None,
        None,
        None,
        crate::attach::BackendSelection::Singles,
    )
}

#[test]
#[ignore = "root-owned BPF lane; Detailed stop gate freezes capture state after quiescence"]
fn privileged_stop_gate_freezes_capture_state_after_quiescence() -> Result<()> {
    const ENDPOINTS: u32 = 8;
    let fixture = OwnedFixture::build_n(false, ENDPOINTS)?;
    let plan =
        AttachPlan::from_slots_with_policy(fixture.plan.slots.clone(), AdmissionPolicy::detailed())
            .map_err(anyhow::Error::msg)?;
    let mut caller = fixture.spawn_gated()?;
    let mut session = stop_gate_start_session(&plan, &caller, &fixture.pins)?;
    ensure!(
        session.attach_failures().is_empty() && session.attached_probes() == 2 * ENDPOINTS as usize,
        "stop-gate fixture did not retain every paired static probe"
    );
    let ids = OwnedIds::detailed(&session)?;
    let mut events = Vec::new();
    drain_task4_detailed(&mut session, &mut events)?;
    ensure!(events.is_empty(), "Detailed events preceded GO");
    caller.go()?;
    for id in 0..ENDPOINTS {
        caller.call_exact(id, 0)?;
        caller.call_exact(id, 5)?;
    }
    drain_task4_detailed(&mut session, &mut events)?;
    ensure!(
        events.len() == 2 * ENDPOINTS as usize,
        "stop-gate fixture completed-call count differs"
    );
    let stop_state = stop_gate_request_and_quiesce(&mut session, &mut events)?;
    ensure!(
        matches!(stop_state, crate::run::StopState::Quiesced { .. }),
        "stop gate did not reach Q: {stop_state:?}"
    );
    let frozen = snapshot_stop_gate_state(&mut session, ENDPOINTS)?;
    let deadline = Instant::now() + Duration::from_secs(2);
    loop {
        caller.calls(0, 1_000)?;
        let current = snapshot_stop_gate_state(&mut session, ENDPOINTS)?;
        ensure!(
            current == frozen,
            "capture state moved after Q while calls continued"
        );
        ensure!(
            session.stop_gate().in_flight() == 0,
            "stop gate shows bodies in flight after Q"
        );
        if Instant::now() >= deadline {
            break;
        }
    }
    drain_task4_detailed(&mut session, &mut events)?;
    ensure!(
        events.len() == 2 * ENDPOINTS as usize,
        "post-Q calls emitted Detailed events"
    );
    let detached = session.detach_producers();
    let clean_detach = session.detach_failures().is_empty();
    drop(session);
    ids.released_with_budget(Duration::from_secs(60))?;
    caller.finish()?;
    detached?;
    ensure!(clean_detach, "stop-gate detach retained failures");
    Ok(())
}

#[cfg(feature = "wide-detailed-2112")]
#[test]
#[ignore = "root-owned BPF lane; 2112-slot Detailed stop publishes before cleanup"]
fn privileged_detailed_2112_stop_publishes_before_cleanup() -> Result<()> {
    const ENDPOINTS: u32 = 2_112;
    let origin = Instant::now();
    let fixture = OwnedFixture::build_n(false, ENDPOINTS)?;
    let plan =
        AttachPlan::from_slots_with_policy(fixture.plan.slots.clone(), AdmissionPolicy::detailed())
            .map_err(anyhow::Error::msg)?;
    let mut caller = fixture.spawn_gated()?;
    let mut session = stop_gate_start_session(&plan, &caller, &fixture.pins)?;
    ensure!(
        session.attach_failures().is_empty() && session.attached_probes() == 2 * ENDPOINTS as usize,
        "stop-gate fixture did not retain every paired static probe"
    );
    let ids = OwnedIds::detailed(&session)?;
    let mut events = Vec::with_capacity(2 * ENDPOINTS as usize);
    drain_task4_detailed(&mut session, &mut events)?;
    ensure!(events.is_empty(), "Detailed events preceded GO");
    caller.go()?;
    for id in 0..ENDPOINTS {
        caller.call_exact(id, 0)?;
        caller.call_exact(id, 5)?;
        if id % 32 == 31 {
            drain_task4_detailed(&mut session, &mut events)?;
        }
    }
    drain_task4_detailed(&mut session, &mut events)?;
    let ack_start = Instant::now();
    session.stop_gate().request_stop();
    eprintln!("p11scope: stopping (stop-gate timing selector requested the stop)");
    let ack_ms = ack_start.elapsed().as_millis();
    let q_start = Instant::now();
    let mut discovery_malformed = 0u64;
    let stop_state = session.quiesce_terminal(
        crate::run::STOP_QUIESCE_BUDGET,
        Some(|drain: &mut crate::events::OwnedDrain| {
            drain.poll(Some(256), |event| {
                events.push(event);
                ControlFlow::Continue(())
            });
        }),
        |discovery: &mut crate::events::OwnedDiscoveryDrain| {
            while let Some(item) = discovery.dequeue() {
                if matches!(item, crate::events::DiscoveryItem::Malformed) {
                    discovery_malformed += 1;
                }
            }
        },
        Instant::now,
    )?;
    let q_ms = q_start.elapsed().as_millis();
    ensure!(
        matches!(stop_state, crate::run::StopState::Quiesced { .. }),
        "stop gate did not reach Q: {stop_state:?}"
    );
    ensure!(
        discovery_malformed == 0,
        "stop-gate quiesce serviced malformed discovery"
    );
    let publish_start = Instant::now();
    let events_q = session.event_drain_positions()?.producer;
    let discovery_q = session.discovery_positions()?.producer;
    drain_task4_detailed(&mut session, &mut events)?;
    ensure!(
        events.len() == 2 * ENDPOINTS as usize,
        "terminal drain missed pre-Q Detailed events"
    );
    assert_task4_detailed_maps(&session, true, ENDPOINTS)?;
    ensure!(
        session.event_drain_positions()?.producer == events_q
            && session.discovery_positions()?.producer == discovery_q,
        "rings moved between Q and the terminal drain"
    );
    let publish_ms = publish_start.elapsed().as_millis();
    let cleanup_start = Instant::now();
    let detached = session.detach_producers();
    let cleanup_ms = cleanup_start.elapsed().as_millis();
    let clean_detach = session.detach_failures().is_empty();
    drop(session);
    ids.released_with_budget(Duration::from_secs(60))?;
    caller.finish()?;
    detached?;
    ensure!(clean_detach, "stop-gate detach retained failures");
    ensure!(
        ack_ms <= 500,
        "stop acknowledgement exceeded the 500 ms owner budget: {ack_ms} ms"
    );
    ensure!(
        q_ms <= 5_000,
        "quiescence wait exceeded the 5 s owner budget: {q_ms} ms"
    );
    ensure!(
        ack_ms + q_ms + publish_ms <= 10_000,
        "stop report exceeded the 10 s owner budget"
    );
    ensure!(
        publish_ms * 4 < cleanup_ms,
        "publish {publish_ms} ms is not well below cleanup {cleanup_ms} ms"
    );
    eprintln!(
        "STOPGATE_TIMING links={} ack_ms={ack_ms} q_ms={q_ms} publish_ms={publish_ms} cleanup_ms={cleanup_ms} elapsed_ms={}",
        ids.links.len(),
        origin.elapsed().as_millis()
    );
    Ok(())
}
