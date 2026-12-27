
fn same_cpu_preemption_lane(selection: crate::attach::BackendSelection, label: &str) -> Result<()> {
    const THREADS: u32 = 4;
    const PERCALLS: u32 = 300_000;
    let fixture = OwnedFixture::build_n(false, 1)?;
    let plan =
        AttachPlan::from_slots_with_policy(fixture.plan.slots.clone(), AdmissionPolicy::detailed())
            .map_err(anyhow::Error::msg)?;
    let mut caller = fixture.spawn_gated()?;
    let mut session = crate::attach::Session::start(
        &plan,
        &Scope::Pid(caller.child.id()),
        &fixture.pins,
        crate::attach::CapturePolicy::Allowlisted,
        None,
        None,
        None,
        selection,
    )
    .with_context(|| format!("same-CPU {label} Detailed session"))?;
    // DR-CLASSIC-PID0: a PID-scoped auto session takes uprobe-multi only
    // where the pid-filter probe proves the kernel filter.
    let multi_expected = selection == crate::attach::BackendSelection::Auto
        && crate::attach::kernel_multi_pid_filter().is_ok();
    ensure!(
        session.attach_failures().is_empty() && session.attached_probes() == 2,
        "same-CPU {label} Detailed did not retain its paired static probe"
    );
    ensure!(
        session.static_multi_attached() == multi_expected,
        "same-CPU {label} Detailed attached multi={} but the kernel policy names multi={multi_expected}",
        session.static_multi_attached()
    );
    let ids = OwnedIds::detailed(&session)?;
    caller.go()?;
    caller.hammer_shared_calls(THREADS, PERCALLS, 0, true)?;
    let (reports, gaps) = crate::metrics::read(&session, &plan)?;
    ensure!(gaps == Default::default(), "{gaps:?}");
    let kernel = crate::metrics::kernel_evidence(&session)?;
    let calls: u64 = reports.iter().map(|report| report.calls).sum();
    let in_flight: u64 = reports.iter().map(|report| report.in_flight).sum();
    let rv_total: u64 = reports
        .iter()
        .flat_map(|report| report.rv_counts.values())
        .sum();
    let expected = u64::from(THREADS) * u64::from(PERCALLS);
    eprintln!(
        "SAME_CPU_PREEMPTION backend={label} multi={multi_expected} threads={THREADS} \
         percalls={PERCALLS} expected={expected} calls={calls} in_flight={in_flight} \
         rv_total={rv_total} control={:?} kernel={kernel:?}",
        kernel.control.evidence()
    );
    ensure!(
        kernel.control == crate::metrics::KernelControl::default(),
        "same-CPU {label} preemption poisoned or refused the native owner: {:?}",
        kernel.control.evidence()
    );
    ensure!(
        crate::metrics::KernelEvidence {
            ring_loss: 0,
            ..kernel
        } == crate::metrics::KernelEvidence::default(),
        "same-CPU {label} preemption lost pairing (ring loss excluded: undrained by design): {kernel:?}"
    );
    ensure!(
        calls == expected && in_flight == 0 && rv_total == calls,
        "captured calls differ from the independent ledger"
    );
    let detached = session.detach_producers();
    let clean_detach = session.detach_failures().is_empty();
    drop(session);
    ids.released_with_budget(Duration::from_secs(60))?;
    caller.finish()?;
    detached?;
    ensure!(
        clean_detach,
        "same-CPU {label} Detailed detach retained failures"
    );
    Ok(())
}

/// D1 disclosure end to end: a poisoned native owner (seeded before freeze)
/// halts every probe at its scope gate, userspace reads OWNER_CTL, and the
/// published evidence names the halt and is a concrete-gap PARTIAL, instead
/// of a quiet zero-call capture.
///
/// PID scope reads the owner through its continuity baseline before the
/// first static link, and terminal poison refuses static attachment there
/// (12a6c3568: explicit stop, terminal or detach state never permits
/// attachment), so a PID-scoped start with the seeded poison must refuse
/// before it returns a session. A healthy twin without the seed starts
/// first, pinning the refusal to the poison latch rather than the shared
/// message alone. The disclosure body runs under an owned
/// cgroup scope: its probes are process-wide and gated in BPF only, so the
/// session starts and the halt reaches the read path.
#[test]
#[ignore = "root-owned BPF lane; a poisoned native owner halts capture and is disclosed"]
fn privileged_detailed_owner_poison_is_disclosed() -> Result<()> {
    const CALLS: u32 = 1_000;
    let fixture = OwnedFixture::build_n(false, 1)?;
    let plan =
        AttachPlan::from_slots_with_policy(fixture.plan.slots.clone(), AdmissionPolicy::detailed())
            .map_err(anyhow::Error::msg)?;
    // Created before the caller, so an early failure drops (kills) the
    // caller first and the cgroup can still be removed.
    let group = OwnedCgroup::create()?;
    let mut caller = fixture.spawn_gated()?;
    let poisoned_start = |scope: &Scope| {
        crate::attach::TEST_OWNER_POISON
            .with(|seed| seed.set(p11scope_ebpf_common::OWNER_CLASSIFIER_FAILED));
        let started = crate::attach::Session::start(
            &plan,
            scope,
            &fixture.pins,
            crate::attach::CapturePolicy::AggregateOnly,
            None,
            None,
            None,
            crate::attach::BackendSelection::Singles,
        );
        crate::attach::TEST_OWNER_POISON.with(|seed| seed.set(0));
        started
    };
    // Healthy twin: without the seeded poison the same PID-scoped start
    // attaches, proving the refusal below tracks the poison latch and not
    // the scope or the fixture (the refusal message is shared by the stop,
    // poison and detach causes of a terminal baseline).
    crate::attach::TEST_OWNER_POISON.with(|seed| seed.set(0));
    {
        let mut healthy = crate::attach::Session::start(
            &plan,
            &Scope::Pid(caller.child.id()),
            &fixture.pins,
            crate::attach::CapturePolicy::AggregateOnly,
            None,
            None,
            None,
            crate::attach::BackendSelection::Singles,
        )?;
        let detached = healthy.detach_producers();
        let clean = healthy.detach_failures().is_empty();
        drop(healthy);
        detached?;
        ensure!(clean, "healthy PID-scoped twin detach retained failures");
    }
    eprintln!("OWNER_POISON_PID_TWIN started without poison");
    let refused = match poisoned_start(&Scope::Pid(caller.child.id())) {
        Ok(_) => bail!("a PID-scoped start attached static probes under terminal owner poison"),
        Err(error) => format!("{error:#}"),
    };
    ensure!(
        refused.contains("static attachment refused while Session is stopping or detached"),
        "the poisoned PID-scoped start failed for another reason: {refused}"
    );
    eprintln!("OWNER_POISON_PID_START refused={refused:?}");
    group.move_in(&caller)?;
    let mut session = poisoned_start(&crate::scope::cgroup(&group.path)?)?;
    let ids = OwnedIds::detailed(&session)?;
    caller.go()?;
    caller.calls(0, CALLS)?;
    let (reports, gaps) = crate::metrics::read(&session, &plan)?;
    ensure!(gaps == Default::default(), "{gaps:?}");
    let kernel = crate::metrics::kernel_evidence(&session)?;
    let calls: u64 = reports.iter().map(|report| report.calls).sum();
    let mut evidence = crate::render::tests::evidence();
    evidence.kernel_control = kernel.control.evidence();
    evidence.verdict();
    eprintln!(
        "OWNER_POISON_DISCLOSURE calls={calls} control={:?} verdict={}/{}",
        evidence.kernel_control, evidence.completeness, evidence.verdict_detail
    );
    ensure!(
        kernel.control.owner_poison == p11scope_ebpf_common::OWNER_CLASSIFIER_FAILED,
        "userspace did not read the sticky owner poison"
    );
    ensure!(calls == 0, "a halted owner still counted calls");
    ensure!(
        evidence.kernel_control.capture_halted
            && evidence.kernel_control.owner_poison == ["classifier_failed"]
            && evidence.completeness == "PARTIAL"
            && evidence.verdict_detail == crate::render::VERDICT_CONCRETE_GAP,
        "a halted capture was not disclosed as a named concrete gap"
    );
    let detached = session.detach_producers();
    let clean_detach = session.detach_failures().is_empty();
    drop(session);
    ids.released_with_budget(Duration::from_secs(60))?;
    caller.finish()?;
    detached?;
    ensure!(clean_detach, "poisoned Detailed detach retained failures");
    std::fs::remove_dir(&group.path).context("owner poison cgroup cleanup")?;
    Ok(())
}

#[cfg(feature = "wide-detailed-2112")]
#[test]
#[ignore = "root-owned BPF lane; 2112 distinct physical Detailed slots, 4224 CALL events and exact raw RV rows"]
fn privileged_task4_detailed_2112_lp64() -> Result<()> {
    wide_detailed_gate()
}

macro_rules! detailed_sweep_test {
    ($name:ident, $n:literal, $cell:literal) => {
        #[test]
        #[ignore = "root-owned BPF lane; bounded physical Detailed sweep"]
        fn $name() -> Result<()> {
            detailed_sweep_gate($n, Some($cell))
        }
    };
}
#[cfg(feature = "wide-detailed-2112")]
detailed_sweep_test!(
    privileged_task4_detailed_n511_lp64,
    511,
    "detailed-wide-n511"
);
#[cfg(feature = "wide-detailed-2112")]
detailed_sweep_test!(
    privileged_task4_detailed_n512_lp64,
    512,
    "detailed-wide-n512"
);
#[cfg(feature = "wide-detailed-2112")]
detailed_sweep_test!(
    privileged_task4_detailed_n513_lp64,
    513,
    "detailed-wide-n513"
);
#[cfg(feature = "wide-detailed-2112")]
detailed_sweep_test!(
    privileged_task4_detailed_n2048_lp64,
    2048,
    "detailed-wide-n2048"
);
#[cfg(feature = "wide-detailed-2112")]
detailed_sweep_test!(
    privileged_task4_detailed_n2049_lp64,
    2049,
    "detailed-wide-n2049"
);
#[cfg(not(feature = "wide-detailed-2112"))]
detailed_sweep_test!(
    privileged_task4_detailed_n512_lp64,
    512,
    "detailed-default-n512"
);

// T7 (finish plan box 6): controller-owned live probe for a new RV key on an
// already-hot endpoint. Slot 0 heats with RVs {0,5} while old slots 1..8
// each take one call, then slot 0 takes a third RV. Profile-independent:
// the exact key/STAT/event assertions hold under both RV map sizes.
#[test]
#[ignore = "root-owned BPF lane; third RV key on a hot Detailed slot with exact per-plane rows"]
fn privileged_t7_detailed_hot_slot_third_rv_lp64() -> Result<()> {
    const N: u32 = 8;
    const HOT: u32 = 0;
    eprintln!(
        "TASK4_PROFILE name={} detailed_slots={} rv_keys={} hot_slot={HOT}",
        if cfg!(feature = "wide-detailed-2112") {
            "wide-detailed-2112"
        } else {
            "default"
        },
        p11scope_ebpf_common::MAX_SLOTS,
        p11scope_ebpf_common::RV_ENTRIES
    );
    let fixture = OwnedFixture::build_n(false, N)?;
    verify_task4_physical_slots(&fixture.plan.slots, N as usize)?;
    task4_fixture_receipt(&fixture)?;
    let plan =
        AttachPlan::from_slots_with_policy(fixture.plan.slots.clone(), AdmissionPolicy::detailed())
            .map_err(anyhow::Error::msg)?;
    let mut caller = fixture.spawn_gated()?;
    let mut session = crate::attach::Session::start(
        &plan,
        &Scope::Pid(caller.child.id()),
        &fixture.pins,
        crate::attach::CapturePolicy::Allowlisted,
        None,
        None,
        None,
        crate::attach::BackendSelection::Singles,
    )?;
    ensure!(
        session.attach_failures().is_empty() && session.attached_probes() == 2 * N as usize,
        "hot-RV Detailed did not retain every paired static probe"
    );
    let map_max = |name| -> Result<u32> {
        let map = session
            .ebpf
            .map_for_test(name)
            .with_context(|| format!("{name} map"))?;
        Ok(crate::attach::read_map_metadata(name, detailed_map_data(map)?)?.max_entries)
    };
    ensure!(
        map_max("STATS")? == p11scope_ebpf_common::MAX_SLOTS
            && map_max("RV_COUNTS")? == p11scope_ebpf_common::RV_ENTRIES
            && map_max("START")? == 16_384,
        "wrong loaded Detailed map bounds"
    );
    let ids = OwnedIds::detailed(&session)?;
    let mut events = Vec::new();
    drain_task4_detailed(&mut session, &mut events)?;
    ensure!(events.is_empty(), "Detailed events preceded GO");
    caller.go()?;
    caller.call_exact(HOT, 0)?;
    caller.call_exact(HOT, 5)?;
    for id in 1..N {
        caller.call_exact(id, 0)?;
    }
    caller.call_exact(HOT, 7)?;
    drain_task4_detailed(&mut session, &mut events)?;
    ensure!(
        events.len() == (N + 2) as usize,
        "hot-RV event count differs from the owned ledger"
    );
    let mut event_keys = BTreeMap::new();
    for event in &events {
        ensure!(event.slot < N, "foreign Detailed event");
        *event_keys.entry((event.slot, event.rv)).or_insert(0u32) += 1;
    }
    for rv in [0u64, 5, 7] {
        ensure!(
            event_keys.get(&(HOT, rv)) == Some(&1),
            "missing or doubled hot CALL slot {HOT} rv {rv}"
        );
    }
    for id in 1..N {
        ensure!(
            event_keys.get(&(id, 0)) == Some(&1),
            "missing or doubled old-cell CALL slot {id}"
        );
    }
    let stats: PerCpuArray<_, SlotStats> =
        PerCpuArray::try_from(session.ebpf.map_for_test("STATS").context("STATS")?)?;
    let slot_total = |id: u32| -> Result<(u64, u64, u64)> {
        let mut total = (0, 0, 0);
        for cpu in stats.get(&id, 0)?.iter() {
            total.0 += cpu.entered;
            total.1 += cpu.returned;
            total.2 += cpu.errors;
        }
        Ok(total)
    };
    ensure!(
        slot_total(HOT)? == (3, 3, 2),
        "hot slot raw STATS mismatch: {:?}",
        slot_total(HOT)?
    );
    for id in 1..N {
        ensure!(
            slot_total(id)? == (1, 1, 0),
            "old-cell slot {id} raw STATS mismatch: {:?}",
            slot_total(id)?
        );
    }
    let rvs: PerCpuHashMap<_, RvKey, u64> =
        PerCpuHashMap::try_from(session.ebpf.map_for_test("RV_COUNTS").context("RV_COUNTS")?)?;
    let mut seen = BTreeMap::new();
    for entry in rvs.iter() {
        let (key, counts) = entry?;
        ensure!(
            key.slot < N && key._pad == 0,
            "foreign or malformed Detailed RV key"
        );
        ensure!(
            seen.insert((key.slot, key.rv), counts.iter().sum::<u64>())
                .is_none(),
            "duplicate Detailed RV key"
        );
    }
    ensure!(
        seen.len() == (N + 2) as usize,
        "hot-RV key cardinality differs: {}",
        seen.len()
    );
    for rv in [0u64, 5, 7] {
        ensure!(
            seen.get(&(HOT, rv)) == Some(&1),
            "hot slot RV key (0,{rv}) is not exactly once"
        );
    }
    let starts: HashMap<_, StartKey, CallStart> =
        HashMap::try_from(session.ebpf.map_for_test("START").context("START")?)?;
    ensure!(
        starts.iter().next().is_none(),
        "Detailed START debt remains"
    );
    let owner: Array<_, ThreadOwnerControl> =
        Array::try_from(session.ebpf.map_for_test("OWNER_CTL").context("OWNER_CTL")?)?;
    ensure!(
        crate::attach::owner_control_fields(owner.get(&0, 0)?)
            == [THREAD_OWNER_LIMIT, 0, 0, 0, 0, 0, 0],
        "Detailed owner debt or failure"
    );
    let terminal_evidence = crate::metrics::kernel_evidence(&session)?;
    ensure!(
        terminal_evidence == crate::metrics::KernelEvidence::default(),
        "terminal Detailed kernel evidence changed: {terminal_evidence:?}"
    );
    let terminal_counters = session.counter_snapshot()?;
    ensure!(
        terminal_counters == crate::attach::CounterSnapshot::default(),
        "terminal Detailed discovery loss changed"
    );
    let detached = session.detach_producers();
    let clean_detach = session.detach_failures().is_empty();
    drop(session);
    ids.released_with_budget(Duration::from_secs(60))?;
    caller.finish()?;
    detached?;
    ensure!(clean_detach, "Detailed detach retained failures");
    eprintln!("T7_HOT_RV hot_slot={HOT} rvs=0,5,7 old_cells=1..{N} exact=true");
    Ok(())
}

fn task4_writer_evidence(endpoints: usize) -> Result<(tempfile::TempDir, [Task4Rows; 3])> {
    let directory = tempfile::tempdir()?;
    let rows = |name| Task4Rows::create(directory.path(), 0, name, "jsonl", "inventory", endpoints);
    let writers = [rows("raw")?, rows("ledger")?, rows("links")?];
    Ok((directory, writers))
}

fn task4_assert_complete_writer_sweep(
    endpoints: usize,
    raw_rows: usize,
    ledger_rows: usize,
    link_rows: usize,
) -> Result<()> {
    let (_directory, [mut raw, mut ledger, mut links]) = task4_writer_evidence(endpoints)?;
    for (writer, rows) in [
        (&mut raw, raw_rows),
        (&mut ledger, ledger_rows),
        (&mut links, link_rows),
    ] {
        for position in 0..rows {
            writer.json(serde_json::json!({
                "kind": if position + 1 == rows { "terminal" } else { "sample" },
                "position": position,
            }))?;
        }
        let bytes = writer.contents()?;
        let lines: Vec<_> = bytes
            .split(|byte| *byte == b'\n')
            .filter(|row| !row.is_empty())
            .collect();
        ensure!(lines.len() == rows, "writer omitted an evidence row");
        let terminal: serde_json::Value = serde_json::from_slice(lines[rows - 1])?;
        ensure!(terminal["kind"] == "terminal" && terminal["position"] == rows - 1);
        ensure!(
            bytes.last() == Some(&b'\n'),
            "writer lost the final delimiter"
        );
    }
    Ok(())
}

// Counts are hand-derived from the live sweep's four map snapshots, per-entry
// transition rows and phase/terminal records, not from the writer's budget.
// This catches a fixed cap that truncates a valid sweep before its terminal row.
#[test]
fn task4_evidence_preserves_n4097_sweep() -> Result<()> {
    task4_assert_complete_writer_sweep(4_097, 20_490, 4_107, 4_099)
}

#[test]
fn task4_evidence_preserves_n6530_sweep() -> Result<()> {
    task4_assert_complete_writer_sweep(6_530, 32_655, 6_540, 6_532)
}

#[test]
fn task4_evidence_preserves_n8192_sweep() -> Result<()> {
    task4_assert_complete_writer_sweep(8_192, 40_965, 8_202, 8_194)
}

#[test]
fn task4_evidence_refuses_runaway_rows_without_writing() -> Result<()> {
    let (_directory, [mut raw, mut ledger, mut links]) = task4_writer_evidence(8_192)?;
    for (writer, runaway_rows) in [
        (&mut raw, 409_650),
        (&mut ledger, 82_020),
        (&mut links, 81_940),
    ] {
        let mut refused = false;
        for written in 0..runaway_rows {
            if let Err(error) = writer.write(b"{}\n") {
                ensure!(
                    format!("{error:#}").contains("row limit"),
                    "wrong refusal: {error:#}"
                );
                let before = writer.contents()?;
                ensure!(before.len() == written * 3, "failed row was partly written");
                ensure!(writer.write(b"unexpected\n").is_err());
                ensure!(
                    writer.contents()? == before,
                    "refusal changed existing evidence"
                );
                refused = true;
                break;
            }
        }
        ensure!(refused, "writer admitted a tenfold runaway");
    }
    Ok(())
}

#[test]
fn task4_evidence_byte_limit_preserves_existing_bytes() -> Result<()> {
    let (_directory, [mut raw, _, _]) = task4_writer_evidence(1)?;
    let at_limit = vec![b'x'; 16 * 1024 * 1024];
    raw.write(&at_limit)?;
    let error = raw.write(b"x").expect_err("oversize file admitted");
    ensure!(format!("{error:#}").contains("16 MiB"));
    ensure!(raw.contents()? == at_limit, "failed write changed evidence");
    Ok(())
}

// T7 fix round 2: the owned fixture must admit every owned live selector N
// (L-T7-3 4097, L-T7-4 6530, L-T7-5 8192 boundary). Live L-T7-3/4 failed
// instantly with `unsupported owned fixture size`; this gate proves the
// fixture (compile + ELF + distinct physical offsets + Inventory plan)
// builds at each selector size without BPF. Anything larger stays refused.
#[test]
fn task4_owned_fixture_admits_t7_live_selector_sizes() -> Result<()> {
    for endpoints in [4_097u32, 6_530, 8_192] {
        let fixture = OwnedFixture::build_n(false, endpoints)?;
        verify_task4_physical_slots(&fixture.plan.slots, endpoints as usize)?;
    }
    let error = match OwnedFixture::build_n(false, 8_193) {
        Ok(_) => bail!("fixture admitted past 8192"),
        Err(error) => error,
    };
    ensure!(
        format!("{error:?}").contains("unsupported owned fixture size"),
        "wrong oversize fixture refusal: {error:?}"
    );
    Ok(())
}

#[test]
fn task4_detailed_physical_capacity_refusal() -> Result<()> {
    for endpoints in [p11scope_ebpf_common::MAX_SLOTS + 1, 2_113] {
        let fixture = OwnedFixture::build_n(false, endpoints)?;
        verify_task4_physical_slots(&fixture.plan.slots, endpoints as usize)?;
        let error = AttachPlan::from_slots_with_policy(
            fixture.plan.slots.clone(),
            AdmissionPolicy::detailed(),
        )
        .expect_err("Detailed plan admitted physical capacity overflow");
        ensure!(
            error.contains(&format!("requires {endpoints}"))
                && error.contains(&format!("only {}", p11scope_ebpf_common::MAX_SLOTS)),
            "wrong physical capacity refusal: {error}"
        );
    }
    Ok(())
}
