
fn task4_identity_session_snapshot(
    session: &mut crate::attach::Session,
    witness: Task4SessionWitness,
    view_role: &str,
    calls_seen: usize,
) -> Result<serde_json::Value> {
    let starts: HashMap<_, StartKey, CallStart> =
        HashMap::try_from(session.ebpf.map("START").context("identity START")?)?;
    let start_rows = starts
        .iter()
        .collect::<std::result::Result<Vec<_>, _>>()?
        .len();
    let owner: Array<_, ThreadOwnerControl> = Array::try_from(
        session
            .ebpf
            .map("OWNER_CTL")
            .context("identity OWNER_CTL")?,
    )?;
    let control = owner.get(&0, 0)?;
    let stats: PerCpuArray<_, SlotStats> =
        PerCpuArray::try_from(session.ebpf.map("STATS").context("identity STATS")?)?;
    let mut stats_rows = Vec::with_capacity(2);
    for slot in 0..2 {
        let mut total = SlotStats::ZERO;
        for cpu in stats.get(&slot, 0)?.iter() {
            total.entered += cpu.entered;
            total.returned += cpu.returned;
            total.errors += cpu.errors;
        }
        stats_rows.push(serde_json::json!({
            "slot":slot,"entered":total.entered,"returned":total.returned,
            "errors":total.errors,
            "in_flight":total.entered.saturating_sub(total.returned)
        }));
    }
    let rv_map: PerCpuHashMap<_, RvKey, u64> = PerCpuHashMap::try_from(
        session
            .ebpf
            .map("RV_COUNTS")
            .context("identity RV_COUNTS")?,
    )?;
    let mut rv_rows = BTreeMap::new();
    for entry in rv_map.iter() {
        let (key, values) = entry?;
        ensure!(key.slot < 2 && key._pad == 0 && [0, 5].contains(&key.rv));
        ensure!(
            rv_rows
                .insert((key.slot, key.rv), values.iter().sum::<u64>())
                .is_none()
        );
    }
    let rv_rows: Vec<_> = rv_rows
        .into_iter()
        .map(|((slot, rv), count)| serde_json::json!({"slot":slot,"rv":rv,"count":count}))
        .collect();
    let kernel = crate::metrics::kernel_evidence(session)?;
    Ok(serde_json::json!({
        "session_generation":witness.session_generation,
        "stats_map_id":witness.stats_map_id,"scope_pid":witness.scope_pid,
        "view_role":view_role,"start_rows":start_rows,
        "owner_outstanding":control.outstanding,
        "ring_malformed":session.event_drain()?.malformed(),
        "ring_loss":kernel.ring_loss,"calls_seen":calls_seen,
        "stats":stats_rows,"rv":rv_rows
    }))
}

fn task4_identity_held_start(
    session: &crate::attach::Session,
    slot: u32,
    pid: u32,
) -> Result<(ImageIdentity, u64)> {
    let starts: HashMap<_, StartKey, CallStart> =
        HashMap::try_from(session.ebpf.map("START").context("held identity START")?)?;
    let held = starts.iter().collect::<std::result::Result<Vec<_>, _>>()?;
    let pid_tgid = u64::from(pid) << 32 | u64::from(pid);
    ensure!(
        held.len() == 1
            && held[0].0.slot == slot
            && held[0].0.pid_tgid == pid_tgid
            && held[0].1.ts_ns != 0
            && held[0].1.image.task_cookie != 0
    );
    let stats: PerCpuArray<_, SlotStats> =
        PerCpuArray::try_from(session.ebpf.map("STATS").context("held identity STATS")?)?;
    let mut entered = 0;
    let mut returned = 0;
    for cpu in stats.get(&slot, 0)?.iter() {
        entered += cpu.entered;
        returned += cpu.returned;
    }
    ensure!((entered, returned) == (1, 0));
    Ok((held[0].1.image, held[0].1.ts_ns))
}

fn task4_identity_assert_snapshot(row: &serde_json::Value, own_slot: Option<u32>) -> Result<()> {
    ensure!(
        row["start_rows"] == 0
            && row["owner_outstanding"] == 0
            && row["ring_malformed"] == 0
            && row["ring_loss"] == 0
    );
    let expected_calls = if own_slot.is_some() { 2 } else { 0 };
    ensure!(row["calls_seen"] == expected_calls);
    for slot in 0..2_u32 {
        let stats = &row["stats"][slot as usize];
        let own = own_slot == Some(slot);
        ensure!(
            stats
                == &serde_json::json!({
                    "slot":slot,"entered":if own {2} else {0},
                    "returned":if own {2} else {0},
                    "errors":if own {1} else {0},"in_flight":0
                }),
            "identity Session STATS contains foreign traffic"
        );
    }
    let rv = if let Some(slot) = own_slot {
        serde_json::json!([
            {"slot":slot,"rv":0,"count":1},
            {"slot":slot,"rv":5,"count":1}
        ])
    } else {
        serde_json::json!([])
    };
    ensure!(
        row["rv"] == rv,
        "identity Session RV contains foreign traffic"
    );
    Ok(())
}

fn task4_identity_foreign_at_hold(row: &serde_json::Value) -> serde_json::Value {
    serde_json::json!({
        "session_generation":row["session_generation"],
        "stats_map_id":row["stats_map_id"],
        "start_rows":row["start_rows"],"calls_seen":row["calls_seen"],
        "stats":row["stats"],"rv":row["rv"]
    })
}

fn task4_identity_terminal_session(
    session: &mut crate::attach::Session,
    witness: Task4SessionWitness,
    view_role: &str,
    raw_calls: usize,
) -> Result<serde_json::Value> {
    let starts: HashMap<_, StartKey, CallStart> =
        HashMap::try_from(session.ebpf.map("START").context("terminal START")?)?;
    let start_rows = starts
        .iter()
        .collect::<std::result::Result<Vec<_>, _>>()?
        .len();
    let owner: Array<_, ThreadOwnerControl> = Array::try_from(
        session
            .ebpf
            .map("OWNER_CTL")
            .context("terminal OWNER_CTL")?,
    )?;
    let control = owner.get(&0, 0)?;
    let kernel = crate::metrics::kernel_evidence(session)?;
    let discovery = session.counter_snapshot()?;
    let malformed = session.event_drain()?.malformed();
    ensure!(start_rows == 0 && malformed == 0 && raw_calls == 2);
    ensure!(crate::attach::owner_control_fields(control) == [THREAD_OWNER_LIMIT, 0, 0, 0, 0, 0, 0]);
    ensure!(
        kernel == crate::metrics::KernelEvidence::default()
            && discovery == crate::attach::CounterSnapshot::default()
    );
    Ok(serde_json::json!({
        "session_generation":witness.session_generation,
        "stats_map_id":witness.stats_map_id,"scope_pid":witness.scope_pid,
        "view_role":view_role,"start_rows":start_rows,"raw_calls":raw_calls,
        "ring_malformed":malformed,
        "owner":{"limit":control.limit,"outstanding":control.outstanding,
            "poison":control.poison,"admission_failures":control.admission_failures,
            "reclamation_failures":control.reclamation_failures,
            "abandoned_start":control.abandoned_start,
            "abandoned_discovery":control.abandoned_discovery},
        "kernel":{"ring_loss":kernel.ring_loss,
            "start_insert_failures":kernel.start_insert_failures,
            "unmatched_returns":kernel.unmatched_returns,
            "rv_update_failures":kernel.rv_update_failures,
            "cgroup_scope_failures":kernel.cgroup_scope_failures,
            "semantic_capture_failures":kernel.semantic_capture_failures,
            "template_tail_failures":kernel.template_tail_failures,
            "unregistered_mechanisms":kernel.unregistered_mechanisms,
            "abi_refusals":kernel.abi_refusals},
        "discovery":{"ring_loss":discovery.ring_loss,
            "export_state_failures":discovery.export_state_failures,
            "export_bounded_read_failures":discovery.export_bounded_read_failures,
            "loader_hits":discovery.loader_hits,
            "loader_state_read_failures":discovery.loader_state_read_failures,
            "abi_refusals":discovery.abi_refusals}
    }))
}

#[cfg(feature = "wide-detailed-2112")]
fn wide_detailed_gate() -> Result<()> {
    detailed_sweep_gate(2_112, None)
}

fn detailed_sweep_gate(n: u32, cell: Option<&'static str>) -> Result<()> {
    ensure!(
        n <= p11scope_ebpf_common::MAX_SLOTS,
        "Detailed sweep exceeds profile cap"
    );
    let origin = Instant::now();
    eprintln!(
        "TASK4_PROFILE name={} detailed_slots={} rv_keys={} inventory_budget=2112",
        if cfg!(feature = "wide-detailed-2112") {
            "wide-detailed-2112"
        } else {
            "default"
        },
        p11scope_ebpf_common::MAX_SLOTS,
        p11scope_ebpf_common::RV_ENTRIES
    );
    let fixture = OwnedFixture::build_n(false, n)?;
    verify_task4_physical_slots(&fixture.plan.slots, n as usize)?;
    task4_fixture_receipt(&fixture)?;
    let profile = if cfg!(feature = "wide-detailed-2112") {
        "wide-detailed-2112"
    } else {
        "default"
    };
    let mut evidence = Task4Evidence::new_control(
        "detailed",
        profile,
        &fixture,
        crate::EBPF_OBJECT,
        cell.map(|name| (name, "complete", "single_unique_offsets", "detailed.elf")),
    )?;
    evidence.fd_sample("baseline")?;
    let plan =
        AttachPlan::from_slots_with_policy(fixture.plan.slots.clone(), AdmissionPolicy::detailed())
            .map_err(anyhow::Error::msg)?;
    let mut caller = fixture.spawn_gated()?;
    let attach_start = Instant::now();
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
    let attach_ms = attach_start.elapsed().as_millis();
    ensure!(
        session.attach_failures().is_empty() && session.attached_probes() == 2 * n as usize,
        "wide Detailed did not retain every paired static probe"
    );
    ensure!(
        session.lifecycle_tracking_unavailable().is_none()
            && session.process_creation_tracking_unavailable().is_none()
    );
    let map_max = |name| -> Result<u32> {
        let map = session
            .ebpf
            .map(name)
            .with_context(|| format!("{name} map"))?;
        Ok(crate::attach::read_map_metadata(name, detailed_map_data(map)?)?.max_entries)
    };
    ensure!(
        map_max("STATS")? == p11scope_ebpf_common::MAX_SLOTS
            && map_max("RV_COUNTS")? == p11scope_ebpf_common::RV_ENTRIES
            && map_max("START")? == 16_384,
        "wrong loaded Detailed map bounds"
    );
    let events_capacity = map_max("EVENTS")?;
    ensure!(events_capacity >= 4_096, "Detailed EVENTS ring too small");
    eprintln!(
        "TASK4_LOADED_OBJECT kind=detailed.elf sha256={}",
        task4_hash(crate::EBPF_OBJECT)
    );
    eprintln!(
        "TASK4_LOADED_MAPS STATS={} RV_COUNTS={} START=16384 EVENTS={events_capacity}",
        p11scope_ebpf_common::MAX_SLOTS,
        p11scope_ebpf_common::RV_ENTRIES
    );
    let registry_start = Instant::now();
    let ids = OwnedIds::detailed(&session)?;
    let registry_ms = registry_start.elapsed().as_millis();
    ensure!(
        ids.links.len() >= 2 * n as usize,
        "Detailed retained fewer links than paired probes"
    );
    if cell.is_some() {
        let witness = task4_session_witness(&session, &ids, 1, caller.child.id())?;
        task4_record_registration(
            &session,
            &ids,
            &fixture.plan.slots,
            &fixture.pins,
            witness,
            &mut evidence,
            "attached",
        )?;
        task4_ids_phase("attached", &ids);
    }
    task4_ids_receipt(&ids);
    evidence.fd_sample("post_attach")?;
    eprintln!(
        "TASK4_PHASE attach_ms={attach_ms} registry_ms={registry_ms} probes={}",
        2 * n
    );
    assert_task4_detailed_maps(&session, false, n)?;
    let mut events = Vec::with_capacity(2 * n as usize);
    drain_task4_detailed(&mut session, &mut events)?;
    ensure!(events.is_empty(), "Detailed events preceded GO");
    caller.go()?;
    evidence.caller(&mut caller, "after_go")?;
    caller.hold_exact_return_in_body(0, 0)?;
    evidence.caller(&mut caller, "after_go")?;
    let starts: HashMap<_, StartKey, CallStart> =
        HashMap::try_from(session.ebpf.map("START").context("held first START")?)?;
    let held = starts.iter().collect::<std::result::Result<Vec<_>, _>>()?;
    ensure!(held.len() == 1, "Detailed held first call lacks sole START");
    let (start_key, start) = held[0];
    let leader = u64::from(caller.child.id()) << 32 | u64::from(caller.child.id());
    ensure!(
        start_key.slot == 0
            && start_key._pad == 0
            && start_key.pid_tgid == leader
            && start.ts_ns != 0
            && start.image.task_cookie != 0,
        "Detailed held START is not the owned first call"
    );
    let witness_image = start.image;
    let witness_ts_ns = start.ts_ns;
    let stats: PerCpuArray<_, SlotStats> =
        PerCpuArray::try_from(session.ebpf.map("STATS").context("held first STATS")?)?;
    let mut held_stats = SlotStats::ZERO;
    for cpu in stats.get(&0, 0)?.iter() {
        held_stats.entered += cpu.entered;
        held_stats.returned += cpu.returned;
    }
    ensure!(
        (held_stats.entered, held_stats.returned) == (1, 0),
        "Detailed first call was not held before return"
    );
    drain_task4_detailed(&mut session, &mut events)?;
    ensure!(
        events.is_empty(),
        "held Detailed entry emitted completed CALL"
    );
    evidence.raw_row(serde_json::json!({
        "kind":"image_witness","phase":"held_first_call","position":0,"slot":0,
        "pid_tgid":start_key.pid_tgid,"ts_ns":witness_ts_ns,
        "image":{"task_cookie":witness_image.task_cookie,"exec_id":witness_image.exec_id}
    }))?;
    caller.resume_exact_return(0, 0)?;
    evidence.caller(&mut caller, "after_go")?;
    for id in 0..n {
        if id != 0 {
            caller.call_exact(id, 0)?;
        }
        caller.call_exact(id, 5)?;
        if id % 32 == 31 {
            evidence.caller(&mut caller, "after_go")?;
            drain_task4_detailed(&mut session, &mut events)?;
        }
    }
    evidence.caller(&mut caller, "after_go")?;
    drain_task4_detailed(&mut session, &mut events)?;
    eprintln!(
        "TASK4_LEDGER phase=after_go physical_ids={n} completed_calls={} rv0={n} rv5={n} first=0 tail={}",
        2 * n,
        n - 1
    );
    assert_task4_detailed_maps(&session, true, n)?;
    task4_detailed_rows(&session, &mut evidence, n)?;
    ensure!(
        events.len() == 2 * n as usize,
        "Detailed trace event count differs from fixture ledger"
    );
    let mut event_keys = BTreeMap::new();
    let mut sequence = Vec::with_capacity(2 * n as usize);
    let mut tracer = crate::trace::Tracer::new(&plan);
    let mut state =
        crate::semantics::State::with_policy(&plan, crate::attach::CapturePolicy::Allowlisted);
    let mut rendered_hash = Sha256::new();
    let mut rendered_count = 0u64;
    for (position, event) in events.iter().enumerate() {
        ensure!(
            event.slot < n && [0, 5].contains(&event.rv),
            "foreign Detailed event"
        );
        verify_task4_event_identity(event, caller.child.id(), Some(witness_image))?;
        if position == 0 {
            ensure!(
                event.ts_ns.checked_sub(event.duration_ns) == Some(witness_ts_ns),
                "first Detailed CALL is not the held START frame"
            );
        }
        *event_keys.entry((event.slot, event.rv)).or_insert(0u32) += 1;
        sequence.push((event.slot, event.rv));
        evidence.event(event, &fixture, "after_go")?;
        tracer.count_raw_call(event);
        let rendered = tracer.on_event(event, &mut state);
        let rv_label = pkcs11_types::CkRv(event.rv).to_string();
        let rv_label = rv_label.split(" (").next().unwrap_or(&rv_label);
        ensure!(
            rendered.contains(&format!("owned_{} -> {rv_label} ", event.slot)),
            "Tracer failed to render exact fixture slot and RV without authority: {rendered}"
        );
        rendered_hash.update(rendered.as_bytes());
        rendered_hash.update(b"\n");
        evidence.render(&rendered)?;
        rendered_count += 1;
    }
    verify_task4_call_sequence_n(&sequence, n as usize)?;
    ensure!(
        tracer.raw_calls() == u64::from(2 * n)
            && rendered_count == u64::from(2 * n)
            && event_keys.len() == 2 * n as usize,
        "Tracer raw count or distinct event keys differ"
    );
    ensure!(
        state.semantic_evidence() == crate::semantics::SemanticEvidence::default()
            && state.pending_at_end() == 0
            && state.orphan_ops() == 0
            && state.unmatched_closes() == 0,
        "count-only Detailed fixture left reducer debt or semantic loss"
    );
    eprintln!(
        "TASK4_REDUCER raw_calls={} rendered={} pending=0 semantic_evidence=zero orphan_ops=0 unmatched_closes=0",
        2 * n,
        2 * n
    );
    for id in 0..n {
        for rv in [0, 5] {
            ensure!(
                event_keys.get(&(id, rv)) == Some(&1),
                "missing or doubled completed CALL slot {id} rv {rv}"
            );
        }
    }
    eprintln!(
        "TASK4_RAW_MAPS phase=after_go stats_entered={} stats_returned={} stats_errors={n} rv_keys={} start=0 owner_outstanding=0",
        2 * n,
        2 * n,
        2 * n
    );
    let rendered_digest = task4_digest_hex(rendered_hash.finalize());
    ensure!(
        task4_hash(&evidence.rendered.contents()?) == rendered_digest,
        "rendered stream and retained bytes differ"
    );
    eprintln!(
        "TASK4_TRACE phase=after_go calls={} rendered={} distinct_slot_rv={} ordered_ledger=true ring_malformed=0 rendered_sha256={rendered_digest}",
        2 * n,
        2 * n,
        2 * n
    );
    evidence.fd_sample("pre_detach")?;
    let stop_start = Instant::now();
    let detached = session.detach_producers();
    let stop_ms = stop_start.elapsed().as_millis();
    let clean_detach = session.detach_failures().is_empty();
    drain_task4_detailed(&mut session, &mut events)?;
    ensure!(
        events.len() == 2 * n as usize,
        "terminal drain found unaccounted Detailed events"
    );
    assert_task4_detailed_maps(&session, true, n)?;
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
    evidence.raw_row(serde_json::json!({
        "kind":"terminal","phase":"terminal","ring_loss":terminal_evidence.ring_loss,
        "raw_calls":tracer.raw_calls(),"rendered":rendered_count,
        "pending":state.pending_at_end(),"orphan_ops":state.orphan_ops(),
        "unmatched_closes":state.unmatched_closes(),
        "kernel":{
            "ring_loss":terminal_evidence.ring_loss,
            "start_insert_failures":terminal_evidence.start_insert_failures,
            "unmatched_returns":terminal_evidence.unmatched_returns,
            "rv_update_failures":terminal_evidence.rv_update_failures,
            "cgroup_scope_failures":terminal_evidence.cgroup_scope_failures,
            "semantic_capture_failures":terminal_evidence.semantic_capture_failures,
            "template_tail_failures":terminal_evidence.template_tail_failures,
            "unregistered_mechanisms":terminal_evidence.unregistered_mechanisms,
            "abi_refusals":terminal_evidence.abi_refusals
        },
        "discovery":{
            "ring_loss":terminal_counters.ring_loss,
            "export_state_failures":terminal_counters.export_state_failures,
            "export_bounded_read_failures":terminal_counters.export_bounded_read_failures,
            "loader_hits":terminal_counters.loader_hits,
            "loader_state_read_failures":terminal_counters.loader_state_read_failures,
            "abi_refusals":terminal_counters.abi_refusals
        }
    }))?;
    eprintln!(
        "TASK4_RAW_SUMMARY phase=terminal stats_entered={} stats_returned={} rv_keys={} raw_calls={} rendered={} ordered_ledger=true",
        2 * n,
        2 * n,
        2 * n,
        2 * n,
        2 * n
    );
    drop(session);
    let release_start = Instant::now();
    ids.released_with_budget(Duration::from_secs(60))?;
    let release_ms = release_start.elapsed().as_millis();
    caller.finish()?;
    evidence.caller(&mut caller, "terminal")?;
    detached?;
    ensure!(clean_detach, "Detailed detach retained failures");
    eprintln!(
        "TASK4_LOSS ring={} discovery=0 owner=0 output_rendered={rendered_count}",
        terminal_evidence.ring_loss
    );
    evidence.finish()?;
    eprintln!(
        "TASK4_TIMING links={} attach_ms={attach_ms} stop_ms={stop_ms} registry_ms={registry_ms} release_ms={release_ms} elapsed_ms={}",
        ids.links.len(),
        origin.elapsed().as_millis()
    );
    eprintln!("TASK4_CLEANUP owned_ids_released=true terminal_unsettled=true");
    Ok(())
}

#[test]
#[ignore = "root-owned BPF lane; Detailed per-call overhead bench, timed 1-thread CALL and 8-thread FANOUT batches"]
fn privileged_bench_overhead_detailed_calls() -> Result<()> {
    const ENDPOINTS: u32 = 8;
    const BATCH_1T: u32 = 4000;
    const WORKERS_8T: u32 = 8;
    const PERCALLS_8T: u32 = 500;
    const BATCH_8T: u32 = WORKERS_8T * PERCALLS_8T;
    const REPS: u32 = 25;
    const WARMUP: u32 = 2;
    const SLOT_1T: u32 = 0;

    let fixture = OwnedFixture::build_n(false, ENDPOINTS)?;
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
        session.attach_failures().is_empty() && session.attached_probes() == 2 * ENDPOINTS as usize,
        "bench Detailed did not retain every paired static probe"
    );
    let ids = OwnedIds::detailed(&session)?;
    eprintln!(
        "BENCH_OVERHEAD_OBJECT kind=detailed.elf sha256={}",
        task4_hash(crate::EBPF_OBJECT)
    );
    caller.go()?;
    for _ in 0..WARMUP {
        caller.calls(SLOT_1T, BATCH_1T)?;
        let mut warmed = Vec::new();
        drain_task4_detailed(&mut session, &mut warmed)?;
        ensure!(
            warmed.len() == BATCH_1T as usize,
            "warmup 1-thread event count differs from ledger"
        );
        caller.fanout_calls(WORKERS_8T, PERCALLS_8T)?;
        let mut warmed8 = Vec::new();
        drain_task4_detailed(&mut session, &mut warmed8)?;
        ensure!(
            warmed8.len() == BATCH_8T as usize,
            "warmup 8-thread event count differs from ledger"
        );
    }
    let mut wall_1t = Duration::new(0, 0);
    for _ in 0..REPS {
        caller.start_calls(SLOT_1T, BATCH_1T)?;
        let start = Instant::now();
        caller.finish_calls(SLOT_1T, BATCH_1T)?;
        wall_1t += start.elapsed();
        let mut events = Vec::new();
        drain_task4_detailed(&mut session, &mut events)?;
        ensure!(
            events.len() == BATCH_1T as usize,
            "timed 1-thread event count differs from ledger"
        );
    }
    let mut wall_8t = Duration::new(0, 0);
    for _ in 0..REPS {
        caller.start_fanout(WORKERS_8T, PERCALLS_8T)?;
        let start = Instant::now();
        caller.finish_fanout(WORKERS_8T, PERCALLS_8T)?;
        wall_8t += start.elapsed();
        let mut events = Vec::new();
        drain_task4_detailed(&mut session, &mut events)?;
        ensure!(
            events.len() == BATCH_8T as usize,
            "timed 8-thread event count differs from ledger"
        );
    }
    let calls_1t = u64::from(BATCH_1T) * u64::from(REPS);
    let calls_8t = u64::from(BATCH_8T) * u64::from(REPS);
    let wall_1t_ns = wall_1t.as_nanos();
    let wall_8t_ns = wall_8t.as_nanos();
    eprintln!(
        "BENCH_OVERHEAD threads=1 reps={REPS} batch={BATCH_1T} calls={calls_1t} wall_ns={wall_1t_ns} calls_per_s={:.0} ns_per_call={:.1}",
        calls_1t as f64 / wall_1t.as_secs_f64(),
        wall_1t_ns as f64 / calls_1t as f64
    );
    eprintln!(
        "BENCH_OVERHEAD threads=8 reps={REPS} workers={WORKERS_8T} percalls={PERCALLS_8T} calls={calls_8t} wall_ns={wall_8t_ns} calls_per_s={:.0} ns_per_call={:.1}",
        calls_8t as f64 / wall_8t.as_secs_f64(),
        wall_8t_ns as f64 / calls_8t as f64
    );
    let detached = session.detach_producers();
    let clean_detach = session.detach_failures().is_empty();
    let mut terminal = Vec::new();
    drain_task4_detailed(&mut session, &mut terminal)?;
    ensure!(
        terminal.is_empty(),
        "terminal drain found unaccounted Detailed events"
    );
    drop(session);
    ids.released_with_budget(Duration::from_secs(60))?;
    caller.finish()?;
    detached?;
    ensure!(clean_detach, "bench Detailed detach retained failures");
    Ok(())
}

/// D1/D5 regression (live repro: 12 SoftHSM threads froze capture within
/// ~10 ms). Every call reserves and refunds the one shared native owner
/// count; many threads on many CPUs must never poison it, never refuse an
/// admission, and every counter must be exact: STATS calls, RV_COUNTS rows
/// and errors equal the fixture's independent ledger, nothing in flight.
#[test]
#[ignore = "root-owned BPF lane; multi-thread owner accounting never poisons and counts exactly"]
fn privileged_detailed_multithread_owner_accounting_exact() -> Result<()> {
    let threads = std::thread::available_parallelism()
        .map(|cpus| u32::try_from(cpus.get()).unwrap_or(64))
        .unwrap_or(4)
        .clamp(4, 32);
    const PERCALLS: u32 = 200_000;
    let fixture = OwnedFixture::build_n(false, threads)?;
    let plan =
        AttachPlan::from_slots_with_policy(fixture.plan.slots.clone(), AdmissionPolicy::detailed())
            .map_err(anyhow::Error::msg)?;
    let mut caller = fixture.spawn_gated()?;
    // Aggregate policy still pairs every call through the native owner
    // (reserve at entry, refund at return) but emits no events, so ring
    // capacity cannot mask or excuse a counting defect.
    let session = crate::attach::Session::start(
        &plan,
        &Scope::Pid(caller.child.id()),
        &fixture.pins,
        crate::attach::CapturePolicy::AggregateOnly,
        None,
        None,
        None,
        crate::attach::BackendSelection::Singles,
    )?;
    ensure!(
        session.attach_failures().is_empty() && session.attached_probes() == 2 * threads as usize,
        "multithread Detailed did not retain every paired static probe"
    );
    let ids = OwnedIds::detailed(&session)?;
    caller.go()?;
    caller.hammer_calls(threads, PERCALLS)?;
    let reports = crate::metrics::read(&session, &plan)?;
    let kernel = crate::metrics::kernel_evidence(&session)?;
    let calls: u64 = reports.iter().map(|report| report.calls).sum();
    let in_flight: u64 = reports.iter().map(|report| report.in_flight).sum();
    let rv_total: u64 = reports
        .iter()
        .flat_map(|report| report.rv_counts.values())
        .sum();
    eprintln!(
        "MULTITHREAD_OWNER threads={threads} percalls={PERCALLS} expected={} calls={calls} \
         in_flight={in_flight} rv_total={rv_total} control={:?} kernel={kernel:?}",
        u64::from(threads) * u64::from(PERCALLS),
        kernel.control.evidence()
    );
    ensure!(
        kernel.control == crate::metrics::KernelControl::default(),
        "native owner poisoned or refused under multi-thread load: {:?}",
        kernel.control.evidence()
    );
    ensure!(
        kernel == crate::metrics::KernelEvidence::default(),
        "kernel evidence reports loss under multi-thread load: {kernel:?}"
    );
    ensure!(
        calls == u64::from(threads) * u64::from(PERCALLS) && in_flight == 0,
        "captured calls differ from the independent ledger"
    );
    ensure!(
        rv_total == calls,
        "RV_COUNTS rows disagree with STATS calls"
    );
    ensure!(
        reports.len() == plan.slots.len(),
        "one report per planned slot"
    );
    for (slot, report) in plan.slots.iter().zip(&reports) {
        // Thread t calls endpoint t with input 0, and endpoint t returns t.
        let rv = u64::from(slot.index);
        ensure!(
            report.calls == u64::from(PERCALLS)
                && report.rv_counts == BTreeMap::from([(rv, u64::from(PERCALLS))])
                && report.errors
                    == if rv == 0 || rv == 0x204 {
                        0
                    } else {
                        u64::from(PERCALLS)
                    },
            "per-slot counts differ from the ledger: {:?}",
            (
                report.names.clone(),
                report.calls,
                &report.rv_counts,
                report.errors
            )
        );
    }
    let mut session = session;
    let detached = session.detach_producers();
    let clean_detach = session.detach_failures().is_empty();
    drop(session);
    ids.released_with_budget(Duration::from_secs(60))?;
    caller.finish()?;
    detached?;
    ensure!(
        clean_detach,
        "multithread Detailed detach retained failures"
    );
    Ok(())
}

/// The product shape of the live mt-exact failure: a provider-like contended
/// body (one shared lock plus a spin, as SoftHSM's session lock), every thread
/// on the SAME endpoint, and the Allowlisted policy `profile` uses (identity,
/// semantic capture and CALL events, not the aggregate path). Owner leases,
/// START pairing and counters must stay exact: no poison of any kind (the live
/// run halted with `bookkeeping_failed`), no refused admission, every call
/// completed and paired. Events are not drained, so only ring loss may occur.
#[test]
#[ignore = "root-owned BPF lane; one-slot contended multi-thread Allowlisted capture stays exact"]
fn privileged_detailed_multithread_same_slot_allowlisted_exact() -> Result<()> {
    let threads = std::thread::available_parallelism()
        .map(|cpus| u32::try_from(cpus.get()).unwrap_or(64))
        .unwrap_or(4)
        .clamp(4, 32);
    const PERCALLS: u32 = 100_000;
    const SPIN: u32 = 200;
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
        crate::attach::BackendSelection::Singles,
    )?;
    ensure!(
        session.attach_failures().is_empty() && session.attached_probes() == 2,
        "shared-slot Detailed did not retain its paired static probe"
    );
    let ids = OwnedIds::detailed(&session)?;
    caller.go()?;
    caller.hammer_shared_calls(threads, PERCALLS, SPIN, false)?;
    let reports = crate::metrics::read(&session, &plan)?;
    let kernel = crate::metrics::kernel_evidence(&session)?;
    let calls: u64 = reports.iter().map(|report| report.calls).sum();
    let in_flight: u64 = reports.iter().map(|report| report.in_flight).sum();
    let rv_total: u64 = reports
        .iter()
        .flat_map(|report| report.rv_counts.values())
        .sum();
    let expected = u64::from(threads) * u64::from(PERCALLS);
    eprintln!(
        "MULTITHREAD_SAME_SLOT threads={threads} percalls={PERCALLS} spin={SPIN} expected={expected} \
         calls={calls} in_flight={in_flight} rv_total={rv_total} control={:?} kernel={kernel:?}",
        kernel.control.evidence()
    );
    ensure!(
        kernel.control == crate::metrics::KernelControl::default(),
        "native owner poisoned or refused under one-slot contended load: {:?}",
        kernel.control.evidence()
    );
    // EVENTS is deliberately not drained here (a 4 MiB ring holds ~12.7k CALL
    // events against 10^6 calls), so ring loss is expected and excluded: it
    // is disclosed evidence, not a pairing or accounting failure. Every other
    // kernel counter must be zero.
    ensure!(
        crate::metrics::KernelEvidence {
            ring_loss: 0,
            ..kernel
        } == crate::metrics::KernelEvidence::default(),
        "kernel evidence (ring loss excluded: undrained by design) reports loss under one-slot contended load: {kernel:?}"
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
        "shared-slot Detailed detach retained failures"
    );
    Ok(())
}

/// Live 7.0 product halt `start_key_mismatch`: Linux 6.13+ runs a uprobe
/// program with a >= 64-byte frame on a per-CPU private stack, but such
/// programs are preemptible, so another task running the same program on the
/// same CPU overwrites a preempted invocation's frame (a return probe then
/// read another thread's START key). Pinning every worker to CPU 0 makes
/// same-CPU preemption inside the probes routine. Every program must keep the
/// task's kernel stack: no poison, no refused or mismatched pairing, exact
/// counts. Events are not drained (ring loss excluded, as above).
#[test]
#[ignore = "root-owned BPF lane; same-CPU preempted probe invocations keep their own frames"]
fn privileged_detailed_same_cpu_preemption_keeps_frames() -> Result<()> {
    same_cpu_preemption_lane(crate::attach::BackendSelection::Singles, "singles")
}

/// The product's own backend choice (Auto: uprobe-multi from 6.9, singles
/// below) under the same-CPU preemption lane. Under multi the static endpoint
/// programs load with `expected_attach_type = BPF_TRACE_UPROBE_MULTI`, and
/// since CVE-2025-40123 a program array accepts one expected attach type, so
/// a kernel-stack opt-out shared with the plainly loaded programs makes the
/// whole session fail to load. The session must load, pick the backend the
/// kernel policy names (no silent fallback), and keep exact counts.
#[test]
#[ignore = "root-owned BPF lane; the Auto backend loads and keeps frames under same-CPU preemption"]
fn privileged_detailed_auto_backend_same_cpu_preemption_keeps_frames() -> Result<()> {
    same_cpu_preemption_lane(crate::attach::BackendSelection::Auto, "auto")
}
