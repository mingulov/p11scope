
#[test]
#[ignore = "root-owned BPF lane; Detailed stop keeps in-flight calls as residual evidence"]
fn privileged_stop_gate_keeps_calls_in_flight_as_residual() -> Result<()> {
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
    caller.hold_call_in_body(0, 23)?;
    let stop_state = stop_gate_request_and_quiesce(&mut session, &mut events)?;
    ensure!(
        matches!(stop_state, crate::run::StopState::Quiesced { .. }),
        "stop gate did not reach Q with a call held in the provider body: {stop_state:?}"
    );
    ensure!(
        events.is_empty(),
        "held Detailed entry emitted a completed CALL"
    );
    let at_q = snapshot_stop_gate_state(&mut session, ENDPOINTS)?;
    ensure!(
        at_q.starts.len() == 1,
        "held Detailed call left no sole START residual"
    );
    let leader = u64::from(caller.child.id()) << 32 | u64::from(caller.child.id());
    let ((pid_tgid, slot), row) = at_q.starts.iter().next().context("sole START row")?;
    ensure!(
        (*pid_tgid, *slot) == (leader, 0) && row.ts_ns != 0,
        "START residual is not the held owned call"
    );
    for (slot, cpus) in at_q.stats.iter().enumerate() {
        let mut entered = 0u64;
        let mut returned = 0u64;
        for cpu in cpus {
            entered += cpu.0;
            returned += cpu.1;
        }
        ensure!(
            (entered, returned) == if slot == 0 { (1, 0) } else { (0, 0) },
            "slot {slot} counted a completion for the held call"
        );
    }
    ensure!(
        at_q.rvs.is_empty(),
        "held Detailed call fabricated an RV row"
    );
    caller.assert_body_held()?;
    caller.resume_body(0)?;
    caller.finish_calls(0, 23)?;
    let after_release = snapshot_stop_gate_state(&mut session, ENDPOINTS)?;
    ensure!(
        after_release == at_q,
        "releasing the held call changed post-Q capture state"
    );
    drain_task4_detailed(&mut session, &mut events)?;
    ensure!(
        events.is_empty(),
        "post-Q completions emitted Detailed events"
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

/// A process holding `pid`: the kernel's next PID is set through
/// `ns_last_pid` (the CRIU technique) and the spawn retried, since other
/// host processes may take the number first.
pub(in crate::attach::inventory) fn spawn_with_pid(
    fixture: &OwnedFixture,
    pid: u32,
) -> Result<OwnedCaller> {
    for attempt in 0..64 {
        std::fs::write("/proc/sys/kernel/ns_last_pid", format!("{}", pid - 1))
            .context("writing ns_last_pid (needs CONFIG_CHECKPOINT_RESTORE and root)")?;
        let caller = fixture.spawn()?;
        if caller.child.id() == pid {
            eprintln!("C3_PID_REUSE pid={pid} attempt={attempt}");
            return Ok(caller);
        }
        drop(caller);
    }
    bail!("could not reuse pid {pid} in 64 attempts")
}

/// Kernel-side runs of the session's uprobe programs (static endpoint
/// twins and any live-discovery uprobes), from the BPF run statistics.
/// Counts only while a `BPF_ENABLE_STATS` descriptor is held.
fn uprobe_runs(session: &crate::attach::Session) -> Result<u64> {
    let mut runs = 0u64;
    for (_, program) in session.ebpf.programs() {
        if let aya::programs::Program::UProbe(probe) = program {
            runs = runs.saturating_add(probe.info()?.run_count());
        }
    }
    Ok(runs)
}

/// Calls the session's slot reports count, summed.
fn classic_calls(session: &crate::attach::Session, plan: &AttachPlan) -> Result<u64> {
    let (reports, gaps) = crate::metrics::read(session, plan)?;
    ensure!(gaps == Default::default(), "{gaps:?}");
    Ok(reports.iter().map(|report| report.calls).sum())
}

/// Times `calls` calls of endpoint 0 in `caller`, in ns per call
/// (including one command round trip, amortized).
fn ns_per_call(caller: &mut OwnedCaller, calls: u32) -> Result<f64> {
    let started = Instant::now();
    caller.calls(0, calls)?;
    Ok(started.elapsed().as_nanos() as f64 / f64::from(calls))
}

/// DR-CLASSIC-PID0: the classic profile/trace session under `--pid`. The
/// static probes must never reach another process mapping the provider:
/// not a foreign process calling it meanwhile, and not a later process
/// that reuses the target's PID. Proven at the kernel boundary (the BPF
/// run statistics of every uprobe program stay flat while they call, so no
/// breakpoint traps there) and in the published counts and call events
/// (only the target's calls). Where the kernel pid filter is proven, `auto`
/// and forced `multi` attach uprobe-multi links naming the target
/// (`kernel-pid+bpf`); elsewhere `auto` runs per-offset links bound to the
/// target (`perf-task+bpf`) with the probe's reason, and forced `multi` is
/// refused naming the pid filter. A link naming pid 0 (the old classic
/// behaviour) traps in both and fails here.
fn classic_pid_scope_lane(selection: crate::attach::BackendSelection, label: &str) -> Result<()> {
    use crate::attach::{BackendSelection, CapturePolicy, Session};
    const CALLS: u32 = 1_000;
    const TIMED: u32 = 200_000;
    let proven = crate::attach::kernel_multi_pid_filter();
    let fixture = OwnedFixture::build_n(false, 1)?;
    let plan =
        AttachPlan::from_slots_with_policy(fixture.plan.slots.clone(), AdmissionPolicy::detailed())
            .map_err(anyhow::Error::msg)?;
    let mut target = fixture.spawn()?;
    let mut foreign = fixture.spawn()?;
    let pid = target.child.id();
    let baseline_ns = ns_per_call(&mut foreign, TIMED)?;
    let _stats =
        aya::sys::enable_stats(aya::sys::Stats::RunTime).context("enabling BPF run statistics")?;
    let started = Session::start(
        &plan,
        &Scope::Pid(pid),
        &fixture.pins,
        CapturePolicy::Allowlisted,
        None,
        None,
        None,
        selection,
    );
    if selection == BackendSelection::Multi
        && let Err(reason) = &proven
    {
        let refused = match started {
            Ok(_) => bail!("forced multi under --pid started without a proven pid filter"),
            Err(error) => format!("{error:#}"),
        };
        ensure!(
            refused.contains("pid filter") && refused.contains(reason.as_str()),
            "{refused}"
        );
        eprintln!("CLASSIC_PID_SCOPE selection={label} refused={refused:?}");
        target.finish()?;
        foreign.finish()?;
        return Ok(());
    }
    let mut session = started.with_context(|| format!("classic {label} PID session"))?;
    ensure!(
        session.attach_failures().is_empty() && session.attached_probes() == 2,
        "classic {label} PID session did not attach its paired static probe"
    );
    let evidence = session.attach_backend_evidence();
    let multi = session.static_multi_attached();
    match (selection, &proven) {
        (BackendSelection::Singles, _) => {
            ensure!(!multi && evidence.fallback.is_none(), "{evidence:?}");
            ensure!(
                evidence.scope_filter == Some("perf-task+bpf"),
                "{evidence:?}"
            );
        }
        (_, Ok(())) => {
            ensure!(multi && evidence.fallback.is_none(), "{evidence:?}");
            ensure!(
                evidence.scope_filter == Some("kernel-pid+bpf"),
                "{evidence:?}"
            );
        }
        (_, Err(reason)) => {
            ensure!(!multi, "{evidence:?}");
            ensure!(
                evidence.scope_filter == Some("perf-task+bpf"),
                "{evidence:?}"
            );
            ensure!(
                evidence
                    .fallback
                    .as_deref()
                    .is_some_and(|fallback| fallback.contains("pid filter")
                        && fallback.contains(reason.as_str())),
                "{evidence:?}"
            );
        }
    }

    // The target: counted, and its probes run in the kernel.
    let runs = uprobe_runs(&session)?;
    target.calls(0, CALLS)?;
    let target_runs = uprobe_runs(&session)? - runs;
    ensure!(
        classic_calls(&session, &plan)? == u64::from(CALLS),
        "the target's calls were not all counted"
    );
    ensure!(
        target_runs >= u64::from(CALLS),
        "the target's calls did not run the probes: {target_runs}"
    );

    // A foreign process mapping the same provider: no trap, no count.
    let runs = uprobe_runs(&session)?;
    let session_ns = ns_per_call(&mut foreign, TIMED)?;
    foreign.calls(0, CALLS)?;
    let foreign_runs = uprobe_runs(&session)? - runs;
    // Printed before the verdict so a failing run still reports its cost.
    eprintln!(
        "CLASSIC_PID_FOREIGN selection={label} multi={multi} foreign_runs={foreign_runs} \
         foreign_ns_per_call_before={baseline_ns:.1} foreign_ns_per_call_during={session_ns:.1}"
    );
    ensure!(
        classic_calls(&session, &plan)? == u64::from(CALLS),
        "PID scope counted a foreign caller"
    );
    ensure!(
        foreign_runs == 0,
        "a foreign process ran the PID-scoped probes {foreign_runs} times"
    );

    // Every call event is the target's.
    let mut events = Vec::new();
    let drain = session.event_drain()?;
    let more = drain.poll(Some(4 * CALLS as usize), |event| {
        events.push(event);
        ControlFlow::Continue(())
    });
    ensure!(
        !more && drain.malformed() == 0,
        "event backlog or malformed records"
    );
    let calls: Vec<&Event> = events
        .iter()
        .filter(|event| event.event_type == event_type::CALL)
        .collect();
    ensure!(
        calls.len() == CALLS as usize
            && calls
                .iter()
                .all(|event| (event.pid_tgid >> 32) as u32 == pid),
        "call events: {} (want {CALLS}, all from {pid})",
        calls.len()
    );

    // A later process reusing the target's PID: no trap, no count.
    target.finish()?;
    let mut reused = spawn_with_pid(&fixture, pid)?;
    let runs = uprobe_runs(&session)?;
    reused.calls(0, CALLS)?;
    let reused_runs = uprobe_runs(&session)? - runs;
    ensure!(
        classic_calls(&session, &plan)? == u64::from(CALLS),
        "PID scope counted a process reusing the target's PID"
    );
    ensure!(
        reused_runs == 0,
        "a process reusing the target's PID ran the probes {reused_runs} times"
    );
    eprintln!(
        "CLASSIC_PID_SCOPE selection={label} multi={multi} scope_filter={:?} fallback={:?} \
         target={pid} target_runs={target_runs} foreign_runs={foreign_runs} \
         reused_runs={reused_runs} foreign_ns_per_call_before={baseline_ns:.1} \
         foreign_ns_per_call_during={session_ns:.1}",
        evidence.scope_filter, evidence.fallback
    );
    reused.finish()?;
    foreign.finish()?;
    let detached = session.detach_producers();
    let clean = session.detach_failures().is_empty();
    drop(session);
    detached?;
    ensure!(
        clean,
        "classic {label} PID session detach retained failures"
    );
    Ok(())
}

#[test]
#[ignore = "root-owned BPF lane; classic --pid auto keeps foreign and reused-PID processes out at the kernel"]
fn privileged_classic_pid_scope_auto_excludes_foreign_and_reused_pid_lp64() -> Result<()> {
    classic_pid_scope_lane(crate::attach::BackendSelection::Auto, "auto")
}

#[test]
#[ignore = "root-owned BPF lane; classic --pid singles keeps foreign and reused-PID processes out at the kernel"]
fn privileged_classic_pid_scope_singles_excludes_foreign_and_reused_pid_lp64() -> Result<()> {
    classic_pid_scope_lane(crate::attach::BackendSelection::Singles, "singles")
}

#[test]
#[ignore = "root-owned BPF lane; classic --pid forced multi names the target or is refused"]
fn privileged_classic_pid_scope_forced_multi_names_the_target_or_refuses_lp64() -> Result<()> {
    classic_pid_scope_lane(crate::attach::BackendSelection::Multi, "multi")
}

/// Keymeta Task 7 teardown scrub (spec §17.4, fix8 I2): the stop
/// scrub phase zero-verify-removes every `INFO_START` row on the
/// real loaded Inventory object and leaves the map empty, like the
/// `EVIDENCE_START` precedent. P0 objects carry no `INFO_START`
/// map, so this runs on FULL flavors only.
#[test]
#[cfg(not(feature = "stub-object-attributes"))]
#[ignore = "root-owned BPF lane; real INFO_START rows scrubbed on the loaded Inventory object"]
fn info_stop_scrubs_real_info_start_and_leaves_the_map_empty() -> Result<()> {
    let mut prepared =
        PreparedInventory::prepare(Scope::System, budget(), AttachBackend::Singles, true)?;
    {
        let mut table: HashMap<_, [u8; 16], [u8; 32]> =
            HashMap::try_from(prepared.ebpf.map_mut_for_test("INFO_START").context("INFO_START")?)?;
        table.insert([0x11; 16], [0xa5; 32], 0)?;
        table.insert([0x22; 16], [0x5a; 32], 0)?;
    }
    let mut phase = super::InfoScrubPhase::default();
    let mut budget =
        super::ScrubBudget::per_poll(Instant::now() + Duration::from_secs(60), Instant::now);
    let directive = phase.poll(false, |cleared, pending| {
        super::info_scrub_step::scrub_info_map_step_on(
            &mut prepared.ebpf,
            crate::bpf_maps::map_key!("INFO_START"),
            cleared,
            pending,
            &mut budget,
        )
        .map_err(|error| format!("{error:#}"))
    });
    assert_eq!(
        directive,
        super::InfoScrubDirective::Transfer { unproven: false }
    );
    assert_eq!(phase.cleared, 2);
    let table: HashMap<_, [u8; 16], [u8; 32]> =
        HashMap::try_from(prepared.ebpf.map_mut_for_test("INFO_START").context("INFO_START")?)?;
    assert_eq!(table.keys().count(), 0, "the stash scrubs empty");
    Ok(())
}

/// The `INFO_LIVE` live sets retire beside the stash rows: the same
/// scrub phase zero-verify-removes every live-set row on the real
/// loaded Inventory object and leaves the map empty. FULL flavors
/// only.
#[test]
#[cfg(not(feature = "stub-object-attributes"))]
#[ignore = "root-owned BPF lane; real INFO_LIVE rows scrubbed on the loaded Inventory object"]
fn info_stop_scrubs_real_info_live_and_leaves_the_map_empty() -> Result<()> {
    let mut prepared =
        PreparedInventory::prepare(Scope::System, budget(), AttachBackend::Singles, true)?;
    {
        let mut table: HashMap<_, [u8; 16], [u8; 32]> =
            HashMap::try_from(prepared.ebpf.map_mut_for_test("INFO_LIVE").context("INFO_LIVE")?)?;
        table.insert([0x33; 16], [0xc7; 32], 0)?;
        table.insert([0x44; 16], [0xe8; 32], 0)?;
    }
    let mut phase = super::InfoScrubPhase::default();
    let mut budget =
        super::ScrubBudget::per_poll(Instant::now() + Duration::from_secs(60), Instant::now);
    let directive = phase.poll(false, |cleared, pending| {
        super::info_scrub_step::scrub_info_map_step_on(
            &mut prepared.ebpf,
            crate::bpf_maps::map_key!("INFO_LIVE"),
            cleared,
            pending,
            &mut budget,
        )
        .map_err(|error| format!("{error:#}"))
    });
    assert_eq!(
        directive,
        super::InfoScrubDirective::Transfer { unproven: false }
    );
    assert_eq!(phase.cleared, 2);
    let table: HashMap<_, [u8; 16], [u8; 32]> =
        HashMap::try_from(prepared.ebpf.map_mut_for_test("INFO_LIVE").context("INFO_LIVE")?)?;
    assert_eq!(table.keys().count(), 0, "the live sets scrub empty");
    Ok(())
}

/// The map image of a `StartKey`: the struct is `#[repr(C)]`
/// without padding, so the transmute follows its layout instead of
/// freezing a byte pattern that could drift.
#[cfg_attr(feature = "stub-object-attributes", expect(dead_code, reason = "the P0 build has no info lane"))]
fn start_key_bytes(pid_tgid: u64, slot: u32) -> [u8; 16] {
    const _: () = assert!(core::mem::size_of::<StartKey>() == 16);
    let key = StartKey {
        pid_tgid,
        slot,
        _pad: 0,
    };
    // SAFETY: `StartKey` is 16 bytes with no padding and any byte
    // pattern is a valid key image.
    unsafe { core::mem::transmute::<StartKey, [u8; 16]>(key) }
}

/// The map image of an `InfoLiveSet`: same layout-following
/// transmute as the keys.
#[cfg_attr(feature = "stub-object-attributes", expect(dead_code, reason = "the P0 build has no info lane"))]
fn live_set_bytes(set: &InfoLiveSet) -> [u8; 32] {
    const _: () = assert!(core::mem::size_of::<InfoLiveSet>() == 32);
    // SAFETY: `InfoLiveSet` is 32 bytes with no padding and any byte
    // pattern is a valid row image.
    unsafe { core::mem::transmute::<InfoLiveSet, [u8; 32]>(*set) }
}

/// Rows of `map` owned by one thread: keys whose `pid_tgid` leg
/// matches, so a keyed drain and a map wipe are distinguishable.
#[cfg_attr(feature = "stub-object-attributes", expect(dead_code, reason = "the P0 build has no info lane"))]
fn info_thread_rows(ebpf: &mut crate::bpf_maps::Ebpf, map: &'static str, thread: u64) -> Result<usize> {
    let table: HashMap<_, [u8; 16], [u8; 32]> = HashMap::try_from(ebpf.map_mut_for_test(map).context(map)?)?;
    let leg = thread.to_ne_bytes();
    Ok(table
        .keys()
        .collect::<Result<Vec<_>, _>>()?
        .iter()
        .filter(|key| key[0..8] == leg)
        .count())
}

/// The abandoned in-flight call count now: the production group
/// read, so the cell observes the same sample the quanta carry.
#[cfg_attr(feature = "stub-object-attributes", expect(dead_code, reason = "the P0 build has no info lane"))]
fn read_abandoned_calls(ebpf: &crate::bpf_maps::Ebpf) -> Result<u64> {
    use p11scope_ebpf_common::INFO_EVIDENCE_ABANDONED_CALLS;
    let read = super::read_info_evidence(
        ebpf,
        Instant::now() + Duration::from_secs(60),
        &mut Instant::now,
    );
    let super::InfoEvidenceRead::Done(Ok(cells)) = read else {
        anyhow::bail!("the abandoned-call sample failed to read");
    };
    Ok(cells[INFO_EVIDENCE_ABANDONED_CALLS as usize])
}

/// The BPF exit root drains a thread's in-flight info rows: with an
/// `INFO_START` pair and its `INFO_LIVE` set planted for a live
/// helper thread, the thread's exit runs the real `scrub_info_exit`
/// replay on the loaded Inventory object and retires every row the
/// thread owns, while a control thread's rows survive. The planted
/// set carries a third, rowless slot, and the drain must count
/// exactly the two present rows as abandoned in-flight calls.
/// Kills a dead drain, a wrong-key replay and a wrong-slot replay:
/// each leaves a planted row behind. FULL flavors only.
#[test]
#[cfg(not(feature = "stub-object-attributes"))]
#[ignore = "root-owned BPF lane; a helper thread exits with planted INFO rows on the loaded Inventory object"]
fn info_exit_drains_real_thread_rows_and_leaves_no_thread_state() -> Result<()> {
    let mut prepared =
        PreparedInventory::prepare(Scope::System, budget(), AttachBackend::Singles, true)?;
    // The exit root alone: preparation loads it, and the link fires
    // it for every exiting thread until it drops.
    let exit_link = {
        let probe: &mut RawTracePoint = prepared
            .ebpf
            .program_mut("sched_process_exit")
            .context("sched_process_exit")?
            .try_into()?;
        let id = probe.attach("sched_process_exit")?;
        probe.take_link(id)?
    };
    let pid = std::process::id();
    let (tid_sender, tid_receiver) = std::sync::mpsc::channel();
    let (release, hold) = std::sync::mpsc::channel::<()>();
    let worker = std::thread::spawn(move || {
        // SAFETY: gettid has no arguments and cannot fail.
        let _ = tid_sender.send(unsafe { libc::syscall(libc::SYS_gettid) } as u32);
        let _ = hold.recv();
    });
    let tid = tid_receiver.recv()?;
    let pid_tgid = ((pid as u64) << 32) | u64::from(tid);
    // A control thread id no task can carry: its rows must survive
    // the drain, proving the replay deletes by key, not by wipe.
    let control = 0xc0ff_ee11_c0ff_ee22u64;
    let mut slots = [0u32; INFO_LIVE_DEPTH];
    slots[0] = 5;
    slots[1] = 9;
    // A rowless tracked slot: its return deleted the row while the
    // slot stayed live. The replay deletes by key (no row, no-op)
    // and counts no abandonment for it.
    slots[2] = 13;
    let live = InfoLiveSet { len: 3, slots };
    for thread in [pid_tgid, control] {
        let mut table: HashMap<_, [u8; 16], [u8; 32]> =
            HashMap::try_from(prepared.ebpf.map_mut_for_test("INFO_LIVE").context("INFO_LIVE")?)?;
        table.insert(start_key_bytes(thread, 0), live_set_bytes(&live), 0)?;
        let mut table: HashMap<_, [u8; 16], [u8; 32]> =
            HashMap::try_from(prepared.ebpf.map_mut_for_test("INFO_START").context("INFO_START")?)?;
        for endpoint in [5u32, 9u32] {
            table.insert(start_key_bytes(thread, endpoint), [0u8; 32], 0)?;
        }
    }
    // The plant is real before the exit: without this the post-join
    // absence below would also pass on rows that never landed.
    for (map, thread, expect) in [
        ("INFO_START", pid_tgid, 2usize),
        ("INFO_LIVE", pid_tgid, 1usize),
        ("INFO_START", control, 2usize),
        ("INFO_LIVE", control, 1usize),
    ] {
        let found = info_thread_rows(&mut prepared.ebpf, map, thread)?;
        ensure!(
            found == expect,
            "planted {map} keeps {found} rows for thread {thread:#x}, want {expect}"
        );
    }
    let abandoned_before = read_abandoned_calls(&prepared.ebpf)?;
    release.send(())?;
    worker.join().expect("drain worker thread");
    // The exit tracepoint runs inside `do_exit`, so the join already
    // waited out the drain: no polling, no sleep.
    for (map, thread, expect) in [
        ("INFO_START", pid_tgid, 0usize),
        ("INFO_LIVE", pid_tgid, 0usize),
        ("INFO_START", control, 2usize),
        ("INFO_LIVE", control, 1usize),
    ] {
        let found = info_thread_rows(&mut prepared.ebpf, map, thread)?;
        ensure!(
            found == expect,
            "{map} keeps {found} rows for thread {thread:#x} after the exit, want {expect}"
        );
    }
    // Exactly the two present rows count as abandoned in-flight
    // calls: the rowless slot replays a delete but counts nothing,
    // and no other thread owned rows. A delta (not an absolute)
    // because preparation may have counted before the plant.
    let abandoned_after = read_abandoned_calls(&prepared.ebpf)?;
    ensure!(
        abandoned_after == abandoned_before + 2,
        "abandoned in-flight calls went {abandoned_before} -> {abandoned_after}, want +2"
    );
    drop(exit_link);
    Ok(())
}
