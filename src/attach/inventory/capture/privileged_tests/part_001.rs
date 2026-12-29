
fn budget(n: u64) -> InventoryBudget {
    InventoryBudget::new(n, n * 8).unwrap()
}

const N: u64 = 128;

fn prepare(scope: CaptureScope) -> Result<InventoryCapture> {
    prepare_on(scope, AttachBackend::Singles)
}

fn prepare_on(scope: CaptureScope, backend: AttachBackend) -> Result<InventoryCapture> {
    InventoryCapture::prepare(
        scope,
        budget(N),
        caller_budget(budget(N), 64)?,
        backend,
        true,
    )
}

fn read_window() -> ReadWindow {
    ReadWindow::new(4096, Instant::now() + Duration::from_secs(3)).unwrap()
}

fn extend_window() -> ExtendWindow {
    ExtendWindow::new(4096, Instant::now() + Duration::from_secs(30)).unwrap()
}

/// One attach-set pass over `fixtures`, each a module whose table targets
/// its own `owned_k` symbols: the real absorb path the coordinator runs.
fn absorb(set: &mut InventoryAttachSet, fixtures: &[&OwnedFixture]) -> TargetDelta {
    let files: Vec<(&std::path::Path, &str)> = fixtures
        .iter()
        .map(|fixture| (fixture.path.as_path(), fixture.expected_sha256.as_str()))
        .collect();
    let pins = fx::pass_pins(&files);
    let modules: Vec<_> = fixtures
        .iter()
        .map(|fixture| {
            let offsets: Vec<u64> = fixture
                .plan
                .slots
                .iter()
                .map(|slot| slot.file_offset)
                .collect();
            fx::module(&pins, &fixture.path, &offsets)
        })
        .collect();
    let plan = fx::lower_named(&modules, &pins, AdmissionPolicy::Inventory(set.budget()));
    set.absorb(&plan, &pins).delta
}

/// The endpoint the set holds for `fixture`'s `owned_k`.
fn endpoint_of(
    set: &InventoryAttachSet,
    fixture: &OwnedFixture,
    k: usize,
) -> Result<AttachEndpoint> {
    let offset = fixture.plan.slots[k].file_offset;
    let path = fixture.path.to_str().context("fixture path")?;
    set.endpoints()
        .find(|endpoint| {
            endpoint.file_offset == offset
                && set
                    .target(endpoint.object)
                    .is_some_and(|target| target.path() == path)
        })
        .copied()
        .context("fixture endpoint absent from the attach set")
}

/// Reads until one full CALLER_USE sweep completes. Asserts clean health
/// and no integrity row on the way.
fn read_sweep(
    read: &mut dyn FnMut(ReadWindow) -> WitnessBatch,
) -> Result<(Vec<WitnessRow>, WitnessBatch)> {
    let mut rows = Vec::new();
    for _ in 0..64 {
        let batch = read(read_window());
        ensure!(
            batch.integrity.is_empty(),
            "integrity rows: {:?}",
            batch.integrity
        );
        ensure!(batch.read_failures.is_empty(), "{:?}", batch.read_failures);
        ensure!(
            batch.phase == CapturePhase::Prepared || batch.health.failures.is_empty(),
            "{:?}",
            batch.health
        );
        rows.extend(batch.rows.iter().cloned());
        if batch.sweep_completed {
            return Ok((rows, batch));
        }
    }
    bail!("no CALLER_USE sweep completed in 64 quanta")
}

fn fd_count() -> usize {
    std::fs::read_dir("/proc/self/fd").map_or(0, Iterator::count)
}

fn report_cost(cell: &str, receipt: &ExtendReceipt, fds_before: usize, fds_after: usize) {
    let attached = receipt.attached.len().max(1) as u64;
    eprintln!(
        "C3_COST cell={cell} attached={} failed={} attach_ns_total={} attach_ns_max={} \
         attach_ns_mean={} fds_before={fds_before} fds_after={fds_after}",
        receipt.attached.len(),
        receipt.failed.len(),
        receipt.attach_ns_total,
        receipt.attach_ns_max,
        receipt.attach_ns_total / attached,
    );
}

/// Bounded stop: service lifecycle records while retirement runs, then
/// take the retired capture.
fn stop(capture: InventoryCapture) -> Result<RetiredCapture> {
    let mut retiring = capture.begin_stop();
    let deadline = Instant::now() + Duration::from_secs(60);
    loop {
        let service = retiring.service_discovery(read_window());
        ensure!(service.failure.is_none(), "{service:?}");
        if retiring.poll_completion(deadline)? {
            break;
        }
        ensure!(Instant::now() < deadline, "capture retirement deadline");
        std::thread::sleep(Duration::from_millis(1));
    }
    retiring
        .try_finish(Instant::now() + Duration::from_secs(60))
        .map_err(|_| anyhow::anyhow!("completed retirement did not transfer"))
}

fn rows_of(rows: &[WitnessRow], pid: u32) -> Vec<&WitnessRow> {
    rows.iter().filter(|row| row.host_tgid == pid).collect()
}

/// Maps the page of `file` that has the code at `offset`, as a program does
/// that uses it. The closure says whether that code is now not the one of the
/// file: a hook. The page stays mapped until the test process ends.
fn mapped_code(file: &std::path::Path, offset: u64) -> Result<impl Fn() -> bool> {
    use std::os::fd::AsRawFd as _;
    use std::os::unix::fs::FileExt as _;
    const PAGE: u64 = 4096;
    let file = std::fs::File::open(file)?;
    let mut in_file = [0];
    file.read_exact_at(&mut in_file, offset)?;
    // SAFETY: a new private mapping at an address that the kernel chooses.
    let page = unsafe {
        libc::mmap(
            std::ptr::null_mut(),
            PAGE as usize,
            libc::PROT_READ | libc::PROT_EXEC,
            libc::MAP_PRIVATE,
            file.as_raw_fd(),
            (offset / PAGE * PAGE).try_into()?,
        )
    };
    ensure!(
        page != libc::MAP_FAILED,
        "{}",
        std::io::Error::last_os_error()
    );
    let page = page.cast::<u8>();
    Ok(move || {
        // SAFETY: the byte is in the page mapped above, which is never unmapped,
        // and the file does not become shorter.
        let now = unsafe { page.add((offset % PAGE) as usize).read_volatile() };
        now != in_file[0]
    })
}

/// The thread that answers writers keeps the two rights that it needs.
fn ensure_guard_has_few_rights() -> Result<()> {
    use scopekit_hostenv::caps::{CAP_DAC_READ_SEARCH_BIT, CAP_LEASE_BIT};
    let needed = (1u64 << CAP_DAC_READ_SEARCH_BIT) | (1 << CAP_LEASE_BIT);
    for task in std::fs::read_dir("/proc/self/task")? {
        let task = task?.path();
        if std::fs::read_to_string(task.join("comm"))?.trim() != "p11scope-lease" {
            continue;
        }
        let status = std::fs::read_to_string(task.join("status"))?;
        let rights = status.lines().find_map(|line| line.strip_prefix("CapEff:"));
        let rights = u64::from_str_radix(rights.context("no CapEff")?.trim(), 16)?;
        ensure!(rights == needed, "the guard has the rights {rights:x}");
        return Ok(());
    }
    bail!("no thread guards the files")
}

#[test]
#[ignore = "root-owned live BPF lane; a provider extended after activation is witnessed only after extend"]
fn privileged_inventory_capture_extend_late_provider_lp64() -> Result<()> {
    p11scope_providers::guard::set_up(true, |_| {});
    let a = OwnedFixture::build_n(false, 64)?;
    let b = OwnedFixture::build_n(false, 4)?;
    let mut set = InventoryAttachSet::new(budget(N));
    let first = absorb(&mut set, &[&a]);
    ensure!(first.endpoints.len() == 64, "{first:?}");
    let mut capture = prepare(CaptureScope::System)?;
    ensure!(capture.phase() == CapturePhase::Prepared);
    let fds_before = fd_count();
    let receipt = capture.extend(first, &set, extend_window());
    let fds_after = fd_count();
    report_cost("system-64", &receipt, fds_before, fds_after);
    ensure!(
        receipt.activated_roots
            && receipt.attached.len() == 64
            && receipt.failed.is_empty()
            && receipt.refused.is_none()
            && receipt.custody == Some(ScopeCustody::System),
        "{receipt:?}"
    );
    // One FD per entry plus two roots (and the activation's DISCOVERY
    // reader); retained objects are shared clones, never new FDs.
    ensure!(
        (66..=68).contains(&(fds_after - fds_before)),
        "activation FDs: {fds_before} -> {fds_after}"
    );

    let mut caller_a = a.spawn()?;
    let mut caller_b = b.spawn()?;
    caller_a.calls(1, 3)?;
    // B is not in the attach set yet: its call must leave no witness.
    caller_b.calls(0, 2)?;
    let (rows, batch) = read_sweep(&mut |window| capture.read_witnesses(window))?;
    ensure!(
        batch.health_regression.is_none(),
        "{:?}",
        batch.health_regression
    );
    let a1 = endpoint_of(&set, &a, 1)?;
    ensure!(
        rows.len() == 1
            && rows[0].host_tgid == caller_a.child.id()
            && rows[0].endpoint == a1.id
            && rows[0].object == a1.object
            && rows[0].domain == capture.domain(),
        "before extend: {rows:?}"
    );
    ensure!(rows_of(&rows, caller_b.child.id()).is_empty());
    eprintln!(
        "C3_LATE before_extend rows=1 a_pid={} b_pid={}",
        caller_a.child.id(),
        caller_b.child.id()
    );

    let second = absorb(&mut set, &[&a, &b]);
    ensure!(
        second.endpoints.iter().map(|e| e.id.0).collect::<Vec<_>>() == (64..68).collect::<Vec<_>>(),
        "only B's endpoints are new: {second:?}"
    );
    let fds_before = fd_count();
    let receipt = capture.extend(second, &set, extend_window());
    let fds_after = fd_count();
    report_cost("system-late-4", &receipt, fds_before, fds_after);
    ensure!(
        !receipt.activated_roots && receipt.attached.len() == 4 && receipt.failed.is_empty(),
        "{receipt:?}"
    );
    ensure!(fds_after - fds_before == 4, "{fds_before} -> {fds_after}");
    caller_b.calls(2, 1)?;
    let (rows, batch) = read_sweep(&mut |window| capture.read_witnesses(window))?;
    ensure!(
        batch.health_regression.is_none(),
        "{:?}",
        batch.health_regression
    );
    let b2 = endpoint_of(&set, &b, 2)?;
    ensure!(
        rows.len() == 1
            && rows[0].host_tgid == caller_b.child.id()
            && rows[0].endpoint == b2.id
            && rows[0].object == b2.object
            && b2.object != a1.object,
        "after extend, B's first witness is its post-extend call: {rows:?}"
    );
    ensure!(batch.seen_rows == 2, "{batch:?}");
    eprintln!(
        "C3_LATE after_extend rows=2 b_endpoint={} b_object={}",
        b2.id.0,
        b2.object.index()
    );
    caller_a.finish()?;
    // A running program cannot be written to, so B ends first.
    caller_b.finish()?;
    // M8: B's provider modified in place after it was attached: the next
    // read's bounded pin recheck reports its object, once. Its hooks leave
    // before the writer gets the file.
    {
        use std::io::Write as _;
        let has_hook = mapped_code(&b.path, b2.file_offset)?;
        ensure!(has_hook(), "no hook in the mapped code");
        ensure_guard_has_few_rights()?;
        let mut writer = std::fs::OpenOptions::new().append(true).open(&b.path)?;
        ensure!(!has_hook(), "the writer goes on while a hook is set");
        writer.write_all(b"modified in place")?;
    }
    let changed = capture.read_witnesses(read_window());
    ensure!(
        changed.changed_objects == [b2.object],
        "pin recheck missed the in-place change: {:?}",
        changed.changed_objects
    );
    let again = capture.read_witnesses(read_window());
    ensure!(
        again.changed_objects.is_empty(),
        "{:?}",
        again.changed_objects
    );
    eprintln!("C3_PIN_RECHECK changed_object={}", b2.object.index());
    // The 64 of A and two roots: the 4 of B have left for the writer.
    let retired = stop(capture)?;
    ensure!(
        retired.cleanup().closed == 66 && retired.cleanup().failures.is_empty(),
        "{:?}",
        retired.cleanup()
    );
    Ok(())
}

#[test]
#[ignore = "root-owned live BPF lane; PID scope excludes a foreign caller and a reused-PID process"]
fn privileged_inventory_capture_pid_scope_excludes_foreign_and_reused_pid_lp64() -> Result<()> {
    pid_scope_excludes_foreign_and_reused_pid(AttachBackend::Singles)
}

/// C5.11 security review: the same cell with the entries in one
/// uprobe-multi group named by the target's PID (the proven kernel pid
/// filter) plus the in-BPF PID_FILTER guard. A foreign process calling the
/// same provider meanwhile, and a later process that reuses the target's
/// PID, leave no row, no integrity row and no cookie.
///
/// On a kernel whose pid filter the probe does not prove (no uprobe-multi
/// at all on 5.15, or a filter that misses threads or other processes),
/// the property is the refusal instead: a PID-scoped Multi preparation
/// fails naming the kernel pid filter, so `auto` lands on Singles.
#[test]
#[ignore = "root-owned live BPF lane; PID-scoped uprobe-multi excludes a foreign caller and a reused-PID process"]
fn privileged_inventory_capture_multi_pid_scope_excludes_foreign_and_reused_pid_lp64() -> Result<()>
{
    if multi_pid_refused_where_unproven("C3_PID_SCOPE")? {
        return Ok(());
    }
    pid_scope_excludes_foreign_and_reused_pid(AttachBackend::Multi)
}

/// Where the kernel pid filter is not proven, asserts that a PID-scoped
/// Multi preparation is refused naming it, prints `<tag> backend=Multi
/// refused=…` and returns true; returns false where it is proven.
fn multi_pid_refused_where_unproven(tag: &str) -> Result<bool> {
    let Err(reason) = crate::attach::kernel_multi_pid_filter() else {
        // The positive twin of `pid_filter_refused`: the campaign fails a
        // run that shows neither.
        eprintln!("P11SCOPE_CELL_BRANCH=multi");
        return Ok(false);
    };
    let mut target = std::process::Command::new("sleep")
        .arg("30")
        .die_with_parent()
        .spawn()?;
    let pin = PidPin::open(target.id()).map_err(anyhow::Error::msg);
    let refused = pin.map(|pin| prepare_on(CaptureScope::Pid(pin), AttachBackend::Multi));
    let _ = target.kill();
    let _ = target.wait();
    let refused = match refused? {
        Ok(_) => bail!("PID-scoped Multi prepared without a proven pid filter ({reason})"),
        Err(error) => format!("{error:#}"),
    };
    ensure!(
        refused.contains("kernel pid filter") && refused.contains(&reason),
        "{refused}"
    );
    eprintln!("{tag} backend=Multi refused={refused:?}");
    eprintln!("P11SCOPE_CELL_BRANCH=pid_filter_refused");
    Ok(true)
}

fn pid_scope_excludes_foreign_and_reused_pid(backend: AttachBackend) -> Result<()> {
    let a = OwnedFixture::build_n(false, 4)?;
    let mut set = InventoryAttachSet::new(budget(N));
    let delta = absorb(&mut set, &[&a]);
    let mut target = a.spawn()?;
    let mut foreign = a.spawn()?;
    let pid = target.child.id();
    let pin = PidPin::open(pid).map_err(anyhow::Error::msg)?;
    let mut capture = prepare_on(CaptureScope::Pid(pin), backend)?;
    ensure!(capture.backend() == backend);
    let fds_before = fd_count();
    let receipt = capture.extend(delta, &set, extend_window());
    report_cost("pid-4", &receipt, fds_before, fd_count());
    ensure!(
        receipt.attached.len() == 4 && receipt.custody == Some(ScopeCustody::PidHeld),
        "{receipt:?}"
    );
    ensure!(
        (backend == AttachBackend::Multi) == (receipt.groups.len() == 1),
        "{:?}",
        receipt.groups
    );
    // Interleaved: both processes stay live with the probes attached.
    foreign.calls(0, 2)?;
    target.calls(0, 2)?;
    foreign.calls(1, 2)?;
    foreign.calls(0, 2)?;
    let (rows, batch) = read_sweep(&mut |window| capture.read_witnesses(window))?;
    ensure!(
        batch.health_regression.is_none(),
        "{:?}",
        batch.health_regression
    );
    let a0 = endpoint_of(&set, &a, 0)?;
    ensure!(
        rows.len() == 1 && rows[0].host_tgid == pid && rows[0].endpoint == a0.id,
        "PID scope admitted a foreign caller: {rows:?}"
    );
    let CookieQuery::Cookie(cookie) =
        capture.query_cookie(target.pin.as_ref().context("target pin")?)
    else {
        bail!("the PID target holds no cookie after its witnessed call");
    };
    ensure!(cookie == rows[0].cookie() && cookie.domain() == capture.domain());
    ensure!(
        capture.query_cookie(foreign.pin.as_ref().context("foreign pin")?) == CookieQuery::NoCookie,
        "the foreign caller entered an instrumented endpoint"
    );
    ensure!(
        batch.integrity_total == 0,
        "integrity rows: {:?}",
        batch.integrity
    );
    eprintln!(
        "C3_PID_SCOPE backend={backend:?} target={pid} foreign={} rows=1",
        foreign.child.id()
    );

    target.finish()?;
    let mut reused = spawn_with_pid(&a, pid)?;
    reused.calls(2, 2)?;
    reused.calls(0, 1)?;
    let (rows, batch) = read_sweep(&mut |window| capture.read_witnesses(window))?;
    ensure!(
        rows.is_empty() && batch.integrity_total == 0,
        "a reused PID reached the PID-scoped capture: {rows:?}"
    );
    ensure!(
        capture.query_cookie(reused.pin.as_ref().context("reused pin")?) == CookieQuery::NoCookie,
        "the reused-PID process entered an instrumented endpoint"
    );
    // The original is gone: the capture refuses to extend and fails.
    let refused = capture.extend(TargetDelta::default(), &set, extend_window());
    ensure!(
        refused
            .refused
            .as_deref()
            .is_some_and(|reason| reason.contains("custody")),
        "{refused:?}"
    );
    ensure!(matches!(
        capture.custody(),
        ScopeCustody::PidLost { .. } | ScopeCustody::PidExited { .. }
    ));
    ensure!(capture.failure().is_some() && capture.phase() == CapturePhase::Retiring);
    eprintln!("C3_PID_REUSE_EXCLUDED backend={backend:?} pid={pid} rows=0 custody=lost");
    reused.finish()?;
    foreign.finish()?;
    let retired = stop(capture)?;
    ensure!(
        retired.cleanup().failures.is_empty(),
        "{:?}",
        retired.cleanup()
    );
    ensure!(
        retired
            .failure()
            .is_some_and(|reason| reason.contains("custody"))
    );
    Ok(())
}

/// A ticket retained from an actual drained EXEC, never from a later query.
#[derive(Debug, Clone, Copy)]
struct QueuedExec {
    pid: u32,
    hook_ns: u64,
    ticket: DomainCookie,
}

/// Every requested exec already completed its owned READY barrier. Drain in
/// dequeue order through an empty quantum, so duplicate or foreign records
/// cannot stand in for the exact per-target positive counts.
fn queued_execs(
    capture: &mut InventoryCapture,
    expected: &[(u32, usize)],
) -> Result<Vec<QueuedExec>> {
    for (index, &(pid, count)) in expected.iter().enumerate() {
        ensure!(pid != 0 && count != 0);
        ensure!(!expected[..index].iter().any(|&(other, _)| other == pid));
    }
    let mut records = Vec::new();
    for _ in 0..64 {
        let batch = capture.service_discovery(read_window());
        ensure!(batch.domain == capture.domain());
        ensure!(batch.failure.is_none(), "{batch:?}");
        ensure!(batch.started_ns != u64::MAX && batch.finished_ns >= batch.started_ns);
        for record in &batch.records {
            let pid = (record.pid_tgid >> 32) as u32;
            if record.kind != p11scope_ebpf_common::DISCOVERY_KIND_EXEC
                || !expected.iter().any(|&(wanted, _)| wanted == pid)
            {
                continue;
            }
            ensure!(
                (1..=p11scope_ebpf_common::IMAGE_IDENTITY_TICKET_LIMIT)
                    .contains(&record.binding_id),
                "owned EXEC pid={pid} has unavailable/out-of-range ticket {}",
                record.binding_id
            );
            ensure!(
                record.hook_ts_ns != 0 && record.hook_ts_ns <= batch.started_ns,
                "owned EXEC was not queued before this drain: pid={pid} hook={} drain={}",
                record.hook_ts_ns,
                batch.started_ns
            );
            let actual = QueuedExec {
                pid,
                hook_ns: record.hook_ts_ns,
                ticket: DomainCookie::new(batch.domain, record.binding_id),
            };
            eprintln!("C3_EXEC_RECORD backend={:?} {actual:?}", capture.backend());
            records.push(actual);
        }
        if batch.drained() {
            for &(pid, count) in expected {
                ensure!(
                    records.iter().filter(|record| record.pid == pid).count() == count,
                    "wrong queued EXEC count for pid={pid}, want {count}: {records:?}"
                );
            }
            return Ok(records);
        }
    }
    bail!("owned EXEC lifecycle drain did not complete in 64 quanta")
}

/// Check each quantum before its rows enter the accumulated positive.
fn validate_exec_quantum(
    batch: &WitnessBatch,
    domain: NativeDomainId,
    phase: CapturePhase,
) -> Result<()> {
    ensure!(batch.domain == domain && batch.phase == phase, "{batch:?}");
    ensure!(batch.integrity.is_empty(), "{batch:?}");
    ensure!(batch.read_failures.is_empty(), "{batch:?}");
    ensure!(batch.health.failures.is_empty(), "{batch:?}");
    ensure!(batch.health_regression.is_none(), "{batch:?}");
    ensure!(batch.health_unproven.is_none(), "{batch:?}");
    ensure!(batch.lifecycle_loss.is_none(), "{batch:?}");
    ensure!(batch.health.malformed_discovery == 0, "{batch:?}");
    let counters = batch
        .health
        .discovery_counters
        .context("EXEC control requires actual lifecycle loss counters")?;
    ensure!(counters[0] == 0, "lifecycle ring loss: {counters:?}");
    Ok(())
}

fn exec_witness_sweep(
    read: &mut dyn FnMut(ReadWindow) -> WitnessBatch,
    domain: NativeDomainId,
    phase: CapturePhase,
) -> Result<(Vec<WitnessRow>, WitnessBatch)> {
    let mut rows = Vec::new();
    for _ in 0..64 {
        let batch = read(read_window());
        validate_exec_quantum(&batch, domain, phase)?;
        rows.extend(batch.rows.iter().cloned());
        if batch.sweep_completed {
            return Ok((rows, batch));
        }
    }
    bail!("EXEC control CALLER_USE sweep did not complete in 64 quanta")
}

fn exec_witnesses(capture: &mut InventoryCapture) -> Result<Vec<WitnessRow>> {
    let domain = capture.domain();
    let (rows, _) = exec_witness_sweep(
        &mut |window| capture.read_witnesses(window),
        domain,
        CapturePhase::Active,
    )?;
    ensure!(capture.failure().is_none(), "{:?}", capture.failure());
    Ok(rows)
}

fn drain_exec_terminal(
    read: &mut dyn FnMut(ReadWindow) -> DiscoveryBatch,
    domain: NativeDomainId,
) -> Result<()> {
    for _ in 0..64 {
        let batch = read(read_window());
        ensure!(batch.domain == domain, "{batch:?}");
        ensure!(batch.failure.is_none(), "{batch:?}");
        if batch.drained() {
            return Ok(());
        }
    }
    bail!("terminal EXEC lifecycle drain did not complete in 64 quanta")
}

fn finish_exec_capture(capture: InventoryCapture) -> Result<()> {
    let mut retired = stop(capture)?;
    let domain = retired.domain();
    drain_exec_terminal(&mut |window| retired.service_discovery(window), domain)?;
    let (rows, terminal) = exec_witness_sweep(
        &mut |window| retired.read_witnesses(window),
        domain,
        CapturePhase::Retired,
    )?;
    ensure!(
        terminal.unsettled,
        "retired read claimed settlement: {terminal:?}"
    );
    ensure!(rows.is_empty(), "unread terminal provider rows: {rows:?}");
    ensure!(retired.failure().is_none(), "{:?}", retired.failure());
    ensure!(
        retired.cleanup().failures.is_empty() && retired.cleanup().retained_links == 0,
        "{:?}",
        retired.cleanup()
    );
    Ok(())
}

/// Actual production batch construction without native state, followed by
/// explicit scripted health for the pure EXEC validation controls below.
fn scripted_exec_quantum(
    book: &mut CaptureBook,
    phase: CapturePhase,
    complete: bool,
) -> WitnessBatch {
    let mut batch = read_witnesses_from(None, book, phase, read_window());
    batch.health_unproven = None;
    batch.health.discovery_counters = Some([0; 5]);
    batch.sweep_completed = complete;
    batch.unsettled = phase == CapturePhase::Retired;
    batch
}

#[test]
fn exec_control_sweep_rejects_an_earlier_bad_quantum_despite_healthy_final() -> Result<()> {
    for phase in [CapturePhase::Active, CapturePhase::Retired] {
        for failure in [
            "read",
            "health",
            "regression",
            "unproven",
            "lifecycle",
            "decode",
            "ring",
        ] {
            let mut book = CaptureBook::new(budget(N), 64, None, 100);
            let domain = book.domain;
            let mut first = scripted_exec_quantum(&mut book, phase, false);
            match failure {
                "read" => first.read_failures.push("earlier read failure".into()),
                "health" => first.health.failures.push("earlier health failure".into()),
                "regression" => first.health_regression = Some("earlier counter rise".into()),
                "unproven" => first.health_unproven = Some("earlier unproven health".into()),
                "lifecycle" => {
                    first.lifecycle_loss = Some(LifecycleLoss {
                        at_ns: 100,
                        reason: "earlier lifecycle loss".into(),
                    })
                }
                "decode" => first.health.malformed_discovery = 1,
                "ring" => first.health.discovery_counters = Some([1, 0, 0, 0, 0]),
                _ => unreachable!(),
            }
            let final_batch = scripted_exec_quantum(&mut book, phase, true);
            let mut sequence = std::collections::VecDeque::from([first, final_batch]);
            let mut reads = 0;
            let result = exec_witness_sweep(
                &mut |_| {
                    reads += 1;
                    sequence
                        .pop_front()
                        .expect("only the actual supplied quanta may be read")
                },
                domain,
                phase,
            );
            ensure!(
                result.is_err(),
                "earlier {failure} was hidden in phase {phase:?}"
            );
            ensure!(
                reads == 1 && sequence.len() == 1,
                "healthy final masked {failure}"
            );
        }
        let mut book = CaptureBook::new(budget(N), 64, None, 100);
        let domain = book.domain;
        let mut healthy = std::collections::VecDeque::from([
            scripted_exec_quantum(&mut book, phase, false),
            scripted_exec_quantum(&mut book, phase, true),
        ]);
        let (rows, terminal) =
            exec_witness_sweep(&mut |_| healthy.pop_front().unwrap(), domain, phase)?;
        ensure!(healthy.is_empty() && rows.is_empty() && terminal.sweep_completed);
    }
    Ok(())
}

#[test]
fn exec_control_terminal_drain_checks_failure_and_requires_actual_drained() -> Result<()> {
    let domain = NativeDomainId::try_mint()?;
    for failure in ["decode", "domain"] {
        let mut first = DiscoveryBatch::scripted(domain, Vec::new(), 100);
        if failure == "decode" {
            first.failure = Some("terminal decode failure".into());
        } else {
            first.domain = NativeDomainId::try_mint()?;
        }
        let healthy = DiscoveryBatch::scripted(domain, Vec::new(), 101);
        let mut sequence = std::collections::VecDeque::from([first, healthy]);
        let result = drain_exec_terminal(&mut |_| sequence.pop_front().unwrap(), domain);
        ensure!(
            result.is_err() && sequence.len() == 1,
            "terminal {failure} was hidden"
        );
    }
    let mut bounded = DiscoveryBatch::scripted(domain, Vec::new(), 100);
    bounded.record_bound_reached = true;
    let mut pending = DiscoveryBatch::scripted(domain, Vec::new(), 101);
    pending.head_pending = true;
    let drained = DiscoveryBatch::scripted(domain, Vec::new(), 102);
    let mut sequence = std::collections::VecDeque::from([bounded, pending, drained]);
    drain_exec_terminal(&mut |_| sequence.pop_front().unwrap(), domain)?;
    ensure!(
        sequence.is_empty(),
        "terminal drain stopped at a bound or pending head"
    );
    Ok(())
}

#[test]
#[ignore = "root-owned live BPF lane; pidfd TASK_COOKIE answer equals the row and changes on nonleader exec"]
fn privileged_inventory_capture_cookie_query_matches_row_and_changes_on_nonleader_exec_lp64()
-> Result<()> {
    cookie_query_matches_actual_nonleader_exec(AttachBackend::Singles)
}

#[test]
#[ignore = "root-owned live BPF lane; Multi EXEC record ticket equals the original pidfd before provider use"]
fn privileged_inventory_capture_multi_cookie_query_matches_row_and_changes_on_nonleader_exec_lp64()
-> Result<()> {
    cookie_query_matches_actual_nonleader_exec(AttachBackend::Multi)
}

fn cookie_query_matches_actual_nonleader_exec(backend: AttachBackend) -> Result<()> {
    let a = OwnedFixture::build_n(false, 4)?;
    let mut set = InventoryAttachSet::new(budget(N));
    let delta = absorb(&mut set, &[&a]);
    let mut capture = prepare_on(CaptureScope::System, backend)?;
    let mut target = a.spawn()?;
    let pin_view = PidPin::open(target.child.id()).map_err(anyhow::Error::msg)?;
    // The spawn happened while Prepared, before any lifecycle or entry hook.
    ensure!(capture.phase() == CapturePhase::Prepared);
    ensure!(
        capture.query_cookie(&pin_view) == CookieQuery::NoCookie,
        "a cookie before activation or any instrumented call"
    );
    let receipt = capture.extend(delta, &set, extend_window());
    ensure!(
        capture.backend() == backend
            && capture.phase() == CapturePhase::Active
            && receipt.activated_roots
            && receipt.attached.len() == 4
            && receipt.failed.is_empty()
            && receipt.refused.is_none(),
        "{receipt:?}"
    );
    target.calls(0, 1)?;
    let rows = exec_witnesses(&mut capture)?;
    ensure!(rows.len() == 1, "{rows:?}");
    let first = rows[0].clone();
    ensure!(first.host_tgid == target.child.id());
    ensure!(
        capture.query_cookie(&pin_view) == CookieQuery::Cookie(first.cookie()),
        "cookie query differs from the original witness row"
    );
    target.start_held_worker("NONLEADER_EXEC", 1)?;
    target.release_held_worker_exec()?;
    ensure!(
        !pin_view.original_exited().map_err(anyhow::Error::msg)?,
        "the process survives its nonleader exec"
    );
    // The EXEC hook itself issues the successor's ticket. Its actual queued
    // record supplies the expectation before any successor provider call.
    let execs = queued_execs(&mut capture, &[(target.child.id(), 1)])?;
    let actual = execs[0];
    ensure!(
        actual.ticket != first.cookie(),
        "old leader ticket reused: {actual:?}"
    );
    ensure!(
        capture.query_cookie(&pin_view) == CookieQuery::Cookie(actual.ticket),
        "original retained pidfd differs from the actual nonleader EXEC record: {actual:?}"
    );
    target.calls(0, 1)?;
    let rows = exec_witnesses(&mut capture)?;
    ensure!(rows.len() == 1, "{rows:?}");
    let second = rows[0].clone();
    ensure!(
        second.host_tgid == first.host_tgid
            && second.cookie() == actual.ticket
            && second.cookie() != first.cookie()
            && second.exec_id() != first.exec_id(),
        "successor physical history differs from its original EXEC: {first:?} {second:?} {actual:?}"
    );
    ensure!(capture.query_cookie(&pin_view) == CookieQuery::Cookie(second.cookie()));
    eprintln!(
        "C3_COOKIE backend={backend:?} pid={} first={:?} actual_exec={actual:?} second={:?} exec {}->{}",
        first.host_tgid,
        first.cookie(),
        second.cookie(),
        first.exec_id(),
        second.exec_id()
    );
    target.finish()?;
    ensure!(capture.query_cookie(&pin_view) == CookieQuery::Exited);
    finish_exec_capture(capture)
}

#[test]
#[ignore = "root-owned live BPF lane; leader EXEC tickets survive queued delayed drain and match the original pidfd"]
fn privileged_inventory_capture_leader_exec_ticket_and_delayed_drain_lp64() -> Result<()> {
    leader_exec_ticket_and_delayed_drain(AttachBackend::Singles)
}

#[test]
#[ignore = "root-owned live BPF lane; Multi leader EXEC tickets survive queued delayed drain and match the original pidfd"]
fn privileged_inventory_capture_multi_leader_exec_ticket_and_delayed_drain_lp64() -> Result<()> {
    leader_exec_ticket_and_delayed_drain(AttachBackend::Multi)
}

fn leader_exec_ticket_and_delayed_drain(backend: AttachBackend) -> Result<()> {
    let fixture = OwnedFixture::build_n(false, 4)?;
    let mut set = InventoryAttachSet::new(budget(N));
    let delta = absorb(&mut set, &[&fixture]);
    let mut capture = prepare_on(CaptureScope::System, backend)?;
    let mut target = fixture.spawn()?;
    let pin = PidPin::open(target.child.id()).map_err(anyhow::Error::msg)?;
    ensure!(capture.phase() == CapturePhase::Prepared);
    ensure!(capture.query_cookie(&pin) == CookieQuery::NoCookie);
    let receipt = capture.extend(delta, &set, extend_window());
    ensure!(
        capture.backend() == backend
            && receipt.activated_roots
            && receipt.attached.len() == 4
            && receipt.failed.is_empty()
            && receipt.refused.is_none(),
        "{receipt:?}"
    );
    target.calls(0, 1)?;
    let rows = exec_witnesses(&mut capture)?;
    ensure!(
        rows.len() == 1 && rows[0].host_tgid == target.child.id(),
        "{rows:?}"
    );
    let original = rows[0].clone();
    ensure!(capture.query_cookie(&pin) == CookieQuery::Cookie(original.cookie()));
    let mut previous_image = original.exec_id();
    let mut previous_hook = 0;
    // First one completed leader exec; then two completed execs with no
    // intervening drain or provider call. Each original record must survive.
    for queued in [1, 2] {
        for _ in 0..queued {
            target.exec_self()?;
        }
        ensure!(!pin.original_exited().map_err(anyhow::Error::msg)?);
        let execs = queued_execs(&mut capture, &[(target.child.id(), queued)])?;
        for actual in &execs {
            ensure!(
                actual.hook_ns > previous_hook,
                "EXEC dequeue order: {execs:?}"
            );
            ensure!(
                actual.ticket == original.cookie(),
                "leader ticket changed: {actual:?}"
            );
            previous_hook = actual.hook_ns;
        }
        ensure!(capture.query_cookie(&pin) == CookieQuery::Cookie(execs[0].ticket));
        target.calls(0, 1)?;
        let rows = exec_witnesses(&mut capture)?;
        ensure!(
            rows.len() == 1
                && rows[0].host_tgid == target.child.id()
                && rows[0].cookie() == execs[0].ticket
                && rows[0].exec_id() != previous_image,
            "first post-EXEC call differs from its queued record: {rows:?} {execs:?}"
        );
        previous_image = rows[0].exec_id();
    }
    eprintln!(
        "C3_EXEC_LEADER backend={backend:?} pid={} actual_records=3 delayed_records=2 provider_rows=3 ticket={:?}",
        target.child.id(),
        original.cookie()
    );
    target.finish()?;
    ensure!(capture.query_cookie(&pin) == CookieQuery::Exited);
    finish_exec_capture(capture)
}

#[test]
#[ignore = "root-owned live BPF lane; post-activation EXEC allocates distinct owned tickets without any provider call"]
fn privileged_inventory_capture_active_spawn_exec_ticket_without_provider_call_lp64() -> Result<()>
{
    active_spawn_exec_ticket_without_provider_call(AttachBackend::Singles)
}

#[test]
#[ignore = "root-owned live BPF lane; Multi post-activation EXEC allocates distinct owned tickets without any provider call"]
fn privileged_inventory_capture_multi_active_spawn_exec_ticket_without_provider_call_lp64()
-> Result<()> {
    active_spawn_exec_ticket_without_provider_call(AttachBackend::Multi)
}
