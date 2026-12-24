
/// The target leader's PROC_EPOCH row, if the kernel created one.
fn proc_record_of(harness: &Harness, target: &Target) -> Result<Option<InstanceRecord>> {
    harness.session.instance_maps().record(target.pin.pidfd()?)
}

/// The row's marker word, or 0 when no row exists. `InstanceRecord` has no
/// Debug impl, so cells format rows through this and [`marker_summary`].
fn marker_word_of(record: &Option<InstanceRecord>) -> u64 {
    record.map(|record| record.journal_bootstrap).unwrap_or(0)
}

fn marker_summary(record: &Option<InstanceRecord>) -> String {
    match record {
        None => "no row".to_string(),
        Some(record) => format!(
            "word {:#x} gen {}",
            record.journal_bootstrap, record.exec_attach_gen
        ),
    }
}

/// The session's marker admission row, read directly through the session's
/// instance maps.
fn admission_of(harness: &Harness) -> Result<JournalAdmissionControl> {
    harness.session.instance_maps().journal_admission_control()
}

/// The READY exec ID of a row that must already be published, or a loud
/// refusal naming the actual word.
fn ready_exec_of(record: &Option<InstanceRecord>, what: &str) -> Result<u64> {
    let word = marker_word_of(record);
    match journal_marker::read_word(word) {
        journal_marker::MarkerRead::Ready(exec) => Ok(exec),
        other => bail!(
            "{what} must publish READY, got {other:?} ({})",
            marker_summary(record),
        ),
    }
}

/// 6.05 step 2 R52 retention/live readback wiring (unprivileged): the
/// same helpers the nine privileged retention/live cells use to read
/// back marker rows — wired here over fixture rows so the readback
/// contract stays GREEN without a quiet window. No row infers no flag
/// (word 0, never DIRTY/READY); READY flips to its exec; every other
/// shape refuses loudly.
#[test]
fn r52_marker_readback_helpers_wire_retention_over_fixture_rows() -> Result<()> {
    let row = |word: u64, generation: u64| {
        Some(InstanceRecord {
            journal_bootstrap: word,
            exec_attach_gen: generation,
            ..Default::default()
        })
    };
    // No row: no flag. The empty map reads as word 0 and summarizes
    // as absent; READY extraction refuses.
    assert_eq!(marker_word_of(&None), 0);
    assert_eq!(marker_summary(&None), "no row");
    assert!(ready_exec_of(&None, "the absent row").is_err());
    // Unpublished, DIRTY and corrupt shapes refuse with the word named.
    for (word, generation, what) in [
        (journal_marker::MARKER_UNPUBLISHED, 7, "unpublished"),
        (journal_marker::MARKER_DIRTY, 7, "DIRTY"),
        (3, 7, "low bits 11"),
        (4, 7, "low bits 00 with high bits"),
        (7, 7, "low bits 11 with high bit"),
        (u64::MAX, 7, "all bits"),
    ] {
        let record = row(word, generation);
        assert_eq!(marker_word_of(&record), word);
        assert_eq!(
            marker_summary(&record),
            format!("word {word:#x} gen {generation}")
        );
        let refusal = ready_exec_of(&record, what).expect_err("must refuse");
        let text = format!("{refusal:?}");
        assert!(text.contains("must publish READY"), "{what}: {text}");
    }
    // READY flips to its exec and retains it across rereads.
    for exec in [0, 1, 7, (1 << 62) - 1] {
        let record = row(journal_marker::ready_word(exec), 7);
        assert_eq!(marker_word_of(&record), journal_marker::ready_word(exec));
        assert_eq!(ready_exec_of(&record, "the READY row")?, exec);
        assert_eq!(ready_exec_of(&record, "the retained row")?, exec);
    }
    Ok(())
}

/// Pumps `rounds` ticks and returns whatever routed. For pins where the
/// expected outcome is silence (an out-of-scope return emits no call).
fn pump_rounds(harness: &mut Harness, target: &Target, rounds: u32) -> Result<Vec<Routed>> {
    for _ in 0..rounds {
        harness.pump(target)?;
        std::thread::sleep(Duration::from_millis(20));
    }
    Ok(harness.take_routed())
}

/// The process's current cgroup v2 directory: parses the `0::` line of
/// `/proc/<pid>/cgroup` under the v2 mount.
fn current_cgroup(pid: u32) -> Result<PathBuf> {
    let text = std::fs::read_to_string(format!("/proc/{pid}/cgroup"))?;
    for line in text.lines() {
        if let Some(relative) = line.strip_prefix("0::") {
            return Ok(PathBuf::from("/sys/fs/cgroup").join(relative.trim_start_matches('/')));
        }
    }
    bail!("no cgroup v2 entry for process {pid}: {text:?}")
}

/// Moves the whole process to `cgroup` and proves the move landed: a
/// misplaced process would flip every later scope assertion, so a silent
/// miss must fail here instead.
fn move_process_to(pid: u32, cgroup: &Path) -> Result<()> {
    std::fs::write(cgroup.join("cgroup.procs"), pid.to_string())
        .with_context(|| format!("moving {pid} to {}", cgroup.display()))?;
    let placed = current_cgroup(pid)?;
    ensure!(
        placed == cgroup,
        "process {pid} did not land in {} (in {})",
        cgroup.display(),
        placed.display()
    );
    Ok(())
}

/// One privately owned cgroup v2 child for the marker scope cells. The cell
/// moves its target back out and removes the directory explicitly; Drop
/// only best-effort retries the removal.
struct MarkerCgroup {
    path: PathBuf,
}

impl MarkerCgroup {
    fn create(tag: &str) -> Result<Self> {
        let path = PathBuf::from(format!(
            "/sys/fs/cgroup/p11scope-marker-{}-{tag}",
            std::process::id()
        ));
        std::fs::create_dir(&path).with_context(|| format!("creating {}", path.display()))?;
        Ok(Self { path })
    }

    fn move_in(&self, pid: u32) -> Result<()> {
        move_process_to(pid, &self.path)
    }
}

impl Drop for MarkerCgroup {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir(&self.path);
    }
}

/// Timeout-only reads of the owned fixture's actual capture path.
fn native_image_call_diagnostics(session: &Session, target: &Target) -> Result<String> {
    use p11scope_ebpf_common::{CallStart, EVIDENCE_CELLS, SlotStats, StartKey};

    let stats: PerCpuArray<_, SlotStats> =
        PerCpuArray::try_from(session.ebpf.map_for_test("STATS").context("STATS")?)?;
    let (entered, returned, errors) =
        stats
            .get(&0, 0)?
            .iter()
            .fold((0u64, 0u64, 0u64), |(entered, returned, errors), value| {
                (
                    entered.saturating_add(value.entered),
                    returned.saturating_add(value.returned),
                    errors.saturating_add(value.errors),
                )
            });
    let evidence: PerCpuArray<_, u64> =
        PerCpuArray::try_from(session.ebpf.map_for_test("EVIDENCE").context("EVIDENCE")?)?;
    let evidence = (0..EVIDENCE_CELLS)
        .map(|index| {
            Ok(evidence
                .get(&index, 0)?
                .iter()
                .copied()
                .fold(0u64, u64::saturating_add))
        })
        .collect::<Result<Vec<_>>>()?;
    let cookie: Array<_, ImageIdentityControl> =
        Array::try_from(session.ebpf.map_for_test("COOKIE_CTL").context("COOKIE_CTL")?)?;
    let owner: Array<_, ThreadOwnerControl> =
        Array::try_from(session.ebpf.map_for_test("OWNER_CTL").context("OWNER_CTL")?)?;
    let pid_filter: HashMap<_, u32, u64> =
        HashMap::try_from(session.ebpf.map_for_test("PID_FILTER").context("PID_FILTER")?)?;
    let start: HashMap<_, StartKey, CallStart> =
        HashMap::try_from(session.ebpf.map_for_test("START").context("START")?)?;
    let key = StartKey {
        pid_tgid: (u64::from(target.pid()) << 32) | u64::from(target.pid()),
        slot: 0,
        _pad: 0,
    };
    let start_present = match start.get(&key, 0) {
        Ok(_) => true,
        Err(aya::maps::MapError::KeyNotFound) => false,
        Err(error) => return Err(error).context("diagnostic START lookup"),
    };
    let array = |name: &str, index: u32| -> Result<u64> {
        let map: Array<_, u64> =
            Array::try_from(session.ebpf.map_for_test(name).with_context(|| name.to_string())?)?;
        Ok(map.get(&index, 0)?)
    };
    let maps = session.instance_maps();
    Ok(format!(
        "slot0 entered={entered} returned={returned} errors={errors} START={start_present}; \
         EVIDENCE[ring,start,unmatched,rv,cgroup,semantic,template,mechanism,abi]={evidence:?}; \
         cookie={:?}; owner={:?}; pid_filter={:?}; CONFIG={} STOP_GATE={}; fault={} sticky={}",
        cookie.get(&0, 0)?,
        owner.get(&0, 0)?,
        pid_filter.get(&target.pid(), 0),
        array("CONFIG", 0)?,
        array("STOP_GATE", 0)?,
        maps.fault()?,
        maps.sticky()?,
    ))
}

/// A real endpoint call and its private continuity record, collected without
/// the legacy cookie-only router harness.
fn native_image_call(session: &mut Session, target: &mut Target) -> Result<EventRecord> {
    let reply = target.command(b'c')?;
    ensure!(reply.starts_with("CALL "), "owned call ledger: {reply}");
    let deadline = Instant::now() + Duration::from_secs(5);
    loop {
        let drain = session.event_drain()?;
        let mut calls = Vec::new();
        let _ = drain.poll_records(Some(1 << 20), |record| {
            if record.event.event_type == event_type::CALL {
                calls.push(record);
            }
            ControlFlow::Continue(())
        });
        ensure!(drain.malformed() == 0, "malformed native call record");
        if !calls.is_empty() {
            ensure!(calls.len() == 1, "one owned call must produce one record");
            let record = calls.pop().unwrap();
            ensure!(record.event.slot_id == TAG_MAIN);
            ensure!(record.continuity.entry_stamp.flags == instance::STAMP_VALID);
            ensure!(record.continuity.return_stamp.flags == instance::STAMP_VALID);
            return Ok(record);
        }
        if Instant::now() >= deadline {
            let diagnostics = native_image_call_diagnostics(session, target)
                .unwrap_or_else(|error| format!("diagnostic read failed: {error:#}"));
            bail!("owned native call record timed out; {diagnostics}");
        }
        std::thread::sleep(Duration::from_millis(5));
    }
}

fn native_image_retained_kernel_ids(session: &Session) -> Result<BTreeMap<String, u32>> {
    let mut ids = BTreeMap::new();
    for (name, map) in session.ebpf.maps_for_test() {
        let data = match map {
            Map::Array(data)
            | Map::CgroupArray(data)
            | Map::HashMap(data)
            | Map::LruHashMap(data)
            | Map::PerCpuArray(data)
            | Map::PerCpuHashMap(data)
            | Map::ProgramArray(data)
            | Map::RingBuf(data)
            | Map::Unsupported(data) => data,
            _ => bail!("unexpected full-image fixture map {name}"),
        };
        let id = data.info()?.id();
        ensure!(id != 0);
        ids.insert(format!("map:{name}"), id);
    }
    let pause = session
        .pause_cell
        .as_ref()
        .and_then(|cell| cell.map_id())
        .context("PAUSE_PIDS map ID")?;
    ids.insert("map:PAUSE_PIDS".into(), pause);
    for (name, program) in session.ebpf.programs() {
        match program.info() {
            Ok(info) => {
                ensure!(info.id() != 0);
                ids.insert(format!("program:{name}"), info.id());
            }
            Err(aya::programs::ProgramError::NotLoaded) => {}
            Err(error) => return Err(error.into()),
        }
    }
    Ok(ids)
}

/// Production tick integration, including explicit endpoint rebind after
/// de_thread. This qualifies routing within one retained proof domain; it
/// does not claim automatic recovery of fixed PID-scoped Multi links.
#[test]
#[ignore = "privileged: loads BPF, attaches fentry hooks and uprobes"]
fn privileged_semantic_capture_multi_reload_and_rebound_successor() -> Result<()> {
    let CmdSetup {
        _directory,
        provider,
        mut target,
    } = spawn_cmd_target()?;
    let pid = target.pid();
    let (_view, pins, plan, _key) = pin_and_plan(pid, &provider, &["C_GetSlotInfo"])?;
    let mut harness = Harness::start_with_backend(&plan, pid, &pins, BackendSelection::Multi)?;
    ensure!(
        harness.session.static_multi_attached() && harness.session.backend_fallback().is_none()
    );
    let domain = harness
        .session
        .native_domain()
        .context("retained native domain")?;
    let ids = native_image_retained_kernel_ids(&harness.session)?;
    let hooks = harness
        .session
        .instance_hook_stats()?
        .into_iter()
        .map(|(name, stats)| (name, stats.program_id))
        .collect::<BTreeMap<_, _>>();
    let window = || capture::ReadWindow::new(1, Instant::now() + Duration::from_secs(3));
    ensure!(matches!(
        harness.session.query_images(&[&target.pin], window()?),
        Err(image_query::ImageQueryRefusal::Unknown)
    ));
    target.command(b'c')?;
    let first = single_join(&pump_until(&mut harness, &target, 1)?)?;
    ensure!(harness.retired_instances.is_empty() && harness.retired_images.is_empty());
    ensure!(harness.capture.router().ranges_retained() > 0);
    eprintln!("semantic tick: first nonempty join verified");
    let reload = target.command(b'r')?;
    let fields: Vec<_> = reload.split_whitespace().collect();
    ensure!(
        fields.len() == 4 && fields[2] == fields[3],
        "not same-address reload: {reload}"
    );
    target.command(b'c')?;
    let reloaded = single_join(&pump_until(&mut harness, &target, 1)?)?;
    ensure!(reloaded != first && harness.retired_instances.contains(&first));
    target.command(b'e')?;
    ensure!(matches!(
        harness.session.query_images(&[&target.pin], window()?),
        Err(image_query::ImageQueryRefusal::Unknown)
    ));
    target.command(b'c')?;
    let leader = single_join(&pump_until(&mut harness, &target, 1)?)?;
    ensure!(leader != reloaded && harness.retired_images.len() == 1);
    eprintln!("semantic tick: same-address reload and leader successor verified");
    target.command(b'E')?;
    ensure!(
        target.pid() == pid
            && matches!(
                harness.session.query_images(&[&target.pin], window()?),
                Err(image_query::ImageQueryRefusal::Unknown)
            )
    );
    harness.session.detach_slots(&plan.slots)?;
    ensure!(harness.session.detach_failures().is_empty() && !harness.session.has_slot_link(0));
    let (failed, completed) =
        harness
            .session
            .attach_targets(&plan.slots, &pins, &std::collections::BTreeSet::new())?;
    ensure!(failed.is_empty() && completed.len() == 1 && completed[0].0 == 0);
    let owned_sides = harness
        .session
        .book
        .links
        .iter()
        .filter(|link| link.slots().contains(&0))
        .map(|link| match link {
            RegisteredLink::MultiUProbe {
                program,
                slots,
                fds,
                ..
            } => {
                ensure!(slots == &[0] && fds.len() == 1);
                Ok(*program)
            }
            _ => bail!("successor endpoint is not owned Multi"),
        })
        .collect::<Result<Vec<_>>>()?;
    ensure!(
        owned_sides.len() == 2
            && BTreeSet::from_iter(owned_sides)
                == BTreeSet::from([
                    entry_program(
                        &plan.slots[0].semantics,
                        CapturePolicy::Allowlisted,
                        false,
                        ElfAbi::Lp64
                    ),
                    "p11_return"
                ])
    );
    ensure!(
        harness.session.native_domain() == Some(domain)
            && harness.session.backend_fallback().is_none()
    );
    ensure!(native_image_retained_kernel_ids(&harness.session)? == ids);
    ensure!(harness.session.instance_tracking().hook_link_count() == 4);
    ensure!(
        harness
            .session
            .instance_hook_stats()?
            .into_iter()
            .map(|(name, stats)| (name, stats.program_id))
            .collect::<BTreeMap<_, _>>()
            == hooks
    );
    ensure!(matches!(
        harness.session.query_images(&[&target.pin], window()?),
        Err(image_query::ImageQueryRefusal::Unknown)
    ));
    target.command(b'c')?;
    let successor = single_join(&pump_until(&mut harness, &target, 1)?)?;
    ensure!(
        successor != leader
            && harness.retired_images.len() == 2
            && harness.retired_tasks.is_empty()
    );
    ensure!(
        harness.capture.router().ranges_retained() > 0
            && harness.capture.router().pending_len() == 0
    );
    eprintln!("semantic tick: rebound nonleader successor in same proof domain verified");
    // An actual ordinary fault rejects a collected old-era call; a genuine
    // later entry and fresh proof recover without restarting the owner.
    target.command(b'c')?;
    harness.session.instance_maps().raise_fault()?;
    let old = pump_until(&mut harness, &target, 1)?;
    ensure!(old.len() == 1 && old[0].route == Route::Unknown(UnknownReason::FaultEra));
    target.command(b'c')?;
    single_join(&pump_until(&mut harness, &target, 1)?)?;
    ensure!(harness.false_joins().is_empty());
    eprintln!("semantic tick: old-fault refusal and fresh-entry recovery verified");
    Ok(())
}

// Fixed PID-scoped Multi links retain the original leader task/mm and do not
// follow de_thread. Rebind only the endpoints for the successor positive;
// the same Session/domain/maps/four hooks stay retained throughout. Classic
// Singles' separate detachment/refusal gate remains unchanged.
fn native_full_image_multi_query_and_scan(abi: ElfAbi) -> Result<()> {
    let directory = tempfile::tempdir()?;
    let provider = compile_for_abi(directory.path(), true, abi)?;
    let driver = compile_for_abi(directory.path(), false, abi)?;
    let mut target = Target::spawn(&driver, &["cmd".as_ref(), provider.as_os_str()], &[])?;
    ensure!(target.line(Duration::from_secs(10))?.starts_with("READY"));
    let (_view, pins, plan, _key) =
        pin_and_plan_for_abi(target.pid(), &provider, &["C_GetSlotInfo"], abi)?;
    let mut session = Session::start(
        &plan,
        &Scope::Pid(target.pid()),
        &pins,
        CapturePolicy::Allowlisted,
        None,
        None,
        None,
        BackendSelection::Multi,
    )?;
    ensure!(
        session.static_multi_attached() && session.backend_fallback().is_none(),
        "full-image successor positive requires attached Multi with no fallback"
    );
    ensure!(session.attach_failures().is_empty());
    ensure!(
        session.instance_tracking().refused().is_none(),
        "full-image native startup refused: {:?}",
        session.instance_tracking().refused()
    );
    let window = || capture::ReadWindow::new(1, Instant::now() + Duration::from_secs(3));
    // Neither a fresh query nor process admission may manufacture Ready.
    ensure!(matches!(
        session.query_images(&[&target.pin], window()?),
        Err(image_query::ImageQueryRefusal::Unknown)
    ));
    eprintln!("full-image {abi:?}: native startup and initial Unknown query verified");
    let first = native_image_call(&mut session, &mut target).context("first owned native call")?;
    let domain = session.native_domain().context("retained native domain")?;
    let retained_ids = native_image_retained_kernel_ids(&session)?;
    let hook_ids = session
        .instance_hook_stats()?
        .into_iter()
        .map(|(name, stats)| (name, stats.program_id))
        .collect::<BTreeMap<_, _>>();
    ensure!(hook_ids.len() == 4 && session.instance_tracking().hook_link_count() == 4);
    let router = InstanceRouter::new(
        session.native_domain().context("native router domain")?,
        RouterLimits::default(),
    );
    let fence = router.fence();
    let scan = session
        .scan_image(&target.pin, plan.slots[0].object, window()?, fence, || {
            router.fence()
        })
        .map_err(|refusal| anyhow::anyhow!("full-image native scan refused: {refusal:?}"))?;
    ensure!(scan.domain() == domain && scan.image() == first.event.image);
    ensure!(
        !scan.ranges().is_empty(),
        "full-image positive must contain ranges"
    );
    ensure!(scan.file_slot() + 1 == u32::from(first.continuity.entry_stamp.file_slot_plus1));
    ensure!(scan.fence() == router.fence());
    eprintln!("full-image {abi:?}: first owned call and nonempty full-image scan verified");
    let ready = target.command(b'e')?;
    ensure!(ready.starts_with("READY"), "owned exec ledger: {ready}");
    // Poison is not repaired by a query. The real post-exec entry must renew.
    ensure!(matches!(
        session.query_images(&[&target.pin], window()?),
        Err(image_query::ImageQueryRefusal::Unknown)
    ));
    let renewed = native_image_call(&mut session, &mut target)
        .context("owned native call after leader exec")?;
    ensure!(renewed.event.image.task_cookie == first.event.image.task_cookie);
    ensure!(renewed.event.image.exec_id > first.event.image.exec_id);
    let scan = session
        .scan_image(&target.pin, plan.slots[0].object, window()?, fence, || {
            router.fence()
        })
        .map_err(|refusal| anyhow::anyhow!("renewed full-image scan refused: {refusal:?}"))?;
    ensure!(scan.domain() == domain && scan.image() == renewed.event.image);
    ensure!(!scan.ranges().is_empty());
    eprintln!("full-image {abi:?}: leader exec, renewed call and nonempty scan verified");
    let original_birth = target.pin.start_time();
    let original_pid = target.pid();
    let ready = target.command(b'E')?;
    ensure!(ready.starts_with("READY") && target.pid() == original_pid);
    // de_thread transfers leader birth time/PID custody. It must not be
    // mistaken for unchanged full image identity by the scan owner.
    ensure!(crate::process::process_start_time(original_pid).ok() == original_birth);
    ensure!(matches!(
        session.query_images(&[&target.pin], window()?),
        Err(image_query::ImageQueryRefusal::Unknown)
    ));
    eprintln!("full-image {abi:?}: nonleader exec custody and pre-entry Unknown verified");
    // The original fixed PID-Multi link cannot install a breakpoint in the
    // successor mm. This fixture rebinds endpoint links, without restarting
    // the proof owner or manufacturing continuity through a fresh Session.
    session
        .audit_image_continuity()
        .map_err(|refusal| anyhow::anyhow!("pre-rebind full-image audit refused: {refusal:?}"))?;
    session.detach_slots(&plan.slots)?;
    ensure!(session.detach_failures().is_empty() && !session.has_slot_link(plan.slots[0].index));
    let (failed, completed) =
        session.attach_targets(&plan.slots, &pins, &std::collections::BTreeSet::new())?;
    ensure!(failed.is_empty() && session.attach_failures().is_empty());
    ensure!(completed.len() == 1 && completed[0].0 == plan.slots[0].index);
    let owned_sides: Vec<_> = session
        .book
        .links
        .iter()
        .filter(|link| link.slots().contains(&plan.slots[0].index))
        .map(|link| match link {
            RegisteredLink::MultiUProbe {
                program,
                slots,
                fds,
                ..
            } => {
                ensure!(slots == &[plan.slots[0].index] && fds.len() == 1);
                Ok(*program)
            }
            _ => bail!("successor fixture endpoint is not owned Multi"),
        })
        .collect::<Result<Vec<_>>>()?;
    let expected_entry = entry_program(
        &plan.slots[0].semantics,
        CapturePolicy::Allowlisted,
        false,
        abi,
    );
    ensure!(
        owned_sides.len() == 2
            && BTreeSet::from_iter(owned_sides) == BTreeSet::from([expected_entry, "p11_return"])
    );
    ensure!(session.backend_fallback().is_none() && session.native_domain() == Some(domain));
    ensure!(native_image_retained_kernel_ids(&session)? == retained_ids);
    ensure!(session.instance_tracking().hook_link_count() == 4);
    ensure!(
        session
            .instance_hook_stats()?
            .into_iter()
            .map(|(name, stats)| (name, stats.program_id))
            .collect::<BTreeMap<_, _>>()
            == hook_ids
    );
    session
        .audit_image_continuity()
        .map_err(|refusal| anyhow::anyhow!("post-rebind full-image audit refused: {refusal:?}"))?;
    ensure!(matches!(
        session.query_images(&[&target.pin], window()?),
        Err(image_query::ImageQueryRefusal::Unknown)
    ));
    eprintln!(
        "full-image {abi:?}: successor endpoints rebound; same domain/maps/programs/hooks and Unknown verified"
    );
    let successor = native_image_call(&mut session, &mut target)
        .context("owned native call after nonleader exec")?;
    ensure!(successor.event.image.task_cookie != renewed.event.image.task_cookie);
    let scan = session
        .scan_image(&target.pin, plan.slots[0].object, window()?, fence, || {
            router.fence()
        })
        .map_err(|refusal| {
            anyhow::anyhow!("nonleader successor full-image scan refused: {refusal:?}")
        })?;
    ensure!(scan.domain() == domain && scan.image() == successor.event.image);
    ensure!(!scan.ranges().is_empty());
    eprintln!("full-image {abi:?}: nonleader successor call and nonempty scan verified");
    session
        .audit_image_continuity()
        .map_err(|refusal| anyhow::anyhow!("final full-image audit refused: {refusal:?}"))?;
    let retired = target.pin.try_clone().map_err(anyhow::Error::msg)?;
    drop(target);
    // Real original-pin retirement control; numeric PID reuse is a separate
    // kernel fixture, not inferred from this newly exited original.
    ensure!(matches!(
        session.query_images(&[&retired], window()?),
        Err(image_query::ImageQueryRefusal::Custody)
    ));
    Ok(())
}

#[test]
#[ignore = "privileged: explicit Multi, same-object iterator and nonempty LP64 successor proof"]
fn privileged_full_image_native_multi_query_and_scan_lp64() -> Result<()> {
    native_full_image_multi_query_and_scan(ElfAbi::Lp64)
}

#[test]
#[ignore = "privileged: explicit Multi, same-object iterator and nonempty ia32 successor proof"]
fn privileged_full_image_native_multi_query_and_scan_ia32() -> Result<()> {
    native_full_image_multi_query_and_scan(ElfAbi::Ilp32)
}

/// Pins one `C_GetSlotInfo` slot per provider, in order; slot 0 is the
/// scanned and called file, so callers put their file first. Pins match
/// providers by maps key (distinct files, distinct inodes).
fn pin_and_plan_multi(
    pid: u32,
    providers: &[PathBuf],
) -> Result<(ProcessView, PinnedObjects, AttachPlan)> {
    let view = ProcessView::open(ProcessViewId::for_test(0), pid).map_err(anyhow::Error::msg)?;
    let mut modules = Vec::new();
    let mut keyed = Vec::new();
    for provider in providers {
        let file = open_object(provider).map_err(anyhow::Error::msg)?;
        let mapping = mapping_file_key(&file).map_err(anyhow::Error::msg)?;
        let elf = ElfSnapshot::read(&file).map_err(anyhow::Error::msg)?;
        ensure!(elf.abi() == ElfAbi::Lp64);
        let key = ObjectKey {
            device: Device {
                major: mapping.device_major,
                minor: mapping.device_minor,
            },
            inode: mapping.inode,
        };
        keyed.push((key, elf));
        modules.push(ScannedModule {
            table_decode_attempted: false,
            key_is_identity: false,
            module_hint: None,
            mapped_identity: None,
            double_loaded: false,
            same_file_loads: 1,
            pre_copy_up: None,
            view: view.id(),
            mount_namespace: view.mount_namespace(),
            key,
            path: provider.display().to_string(),
            tables_scan_finished: false,
            tables_decode_stopped: false,
            decoder_abi: None,
            exports: vec![],
            tables: vec![],
            interfaces: vec![],
        });
    }
    let (pins, skipped) =
        pin_scanned_view_objects(&view, &modules, &mut CaptureWorkBudget::default())
            .map_err(anyhow::Error::msg)?;
    ensure!(skipped.is_empty(), "owned pins refused: {skipped:?}");
    let mut slots = Vec::new();
    for (index, ((key, elf), provider)) in keyed.iter().zip(providers).enumerate() {
        let pinned = pins
            .pinned()
            .find(|pinned| pinned.key == *key)
            .with_context(|| format!("no pin for {}", provider.display()))?;
        let offset = elf
            .defined_symbol("C_GetSlotInfo")
            .map_err(anyhow::Error::msg)?
            .with_context(|| format!("{} defines C_GetSlotInfo", provider.display()))?
            .file_offset;
        ensure!(elf.is_executable_offset(offset));
        let names = vec!["C_GetSlotInfo".to_string()];
        let (descriptor_index, ambiguous) = crate::kinds::descriptor_index(&names);
        ensure!(!ambiguous);
        slots.push(Slot {
            index: index as u32,
            descriptor_index,
            object: pinned.id,
            object_path: provider.display().to_string(),
            file_offset: offset,
            names,
            aliased: false,
            semantics: crate::kinds::DESCRIPTORS[descriptor_index as usize],
            semantic_authorized: true,
            semantic_ambiguous: false,
            fork_safe: false,
            module_ids: vec![],
        });
    }
    Ok((view, pins, AttachPlan::from_slots(slots)))
}

/// Parses a `LOOPCOUNT n` / `LOOPED n` fixture reply.
fn loop_iterations(reply: &str) -> Result<u64> {
    reply
        .split_whitespace()
        .nth(1)
        .context("loop reply shape")?
        .parse()
        .context("loop iteration count")
}

/// Whether `dir` lives on btrfs (statfs magic), for the fs-gated cells.
fn dir_is_btrfs(dir: &Path) -> Result<bool> {
    use std::os::unix::ffi::OsStrExt as _;
    const BTRFS_SUPER_MAGIC: u64 = 0x9123_683e;
    let path = std::ffi::CString::new(dir.as_os_str().as_bytes())?;
    let mut stat = std::mem::MaybeUninit::<libc::statfs>::zeroed();
    // SAFETY: statfs writes the whole struct on success.
    let rc = unsafe { libc::statfs(path.as_ptr(), stat.as_mut_ptr()) };
    ensure!(
        rc == 0,
        "statfs {}: {}",
        dir.display(),
        std::io::Error::last_os_error()
    );
    // SAFETY: success above initialized it.
    let stat = unsafe { stat.assume_init() };
    // `f_type` is signed on glibc and unsigned on musl; the magic fits both.
    #[allow(clippy::unnecessary_cast)]
    Ok(stat.f_type as u64 == BTRFS_SUPER_MAGIC)
}
