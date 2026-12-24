
fn caller_rows(
    ebpf: &Ebpf,
    expected_object: PinnedObjectId,
) -> Result<Vec<(CallerObjectKey, CallerObjectUse)>> {
    let map: HashMap<_, CallerObjectKey, CallerObjectUse> =
        HashMap::try_from(ebpf.map_for_test("CALLER_USE").context("CALLER_USE map")?)?;
    let endpoints: Array<_, EndpointObject> =
        Array::try_from(ebpf.map_for_test("ENDPOINT_OBJECT").context("ENDPOINT_OBJECT map")?)?;
    let rows = map.iter().collect::<Result<Vec<_>, _>>()?;
    for (key, value) in &rows {
        ensure!(
            key.is_valid() && key.object_id == expected_object.0,
            "foreign or malformed caller key {key:?}"
        );
        ensure!(value.is_valid(576), "malformed caller witness {value:?}");
        let binding = endpoints.get(&value.witness_endpoint, 0)?;
        ensure!(
            binding.committed_object_id() == Some(key.object_id),
            "witness lacks physical binding"
        );
    }
    Ok(rows)
}

fn caller_pair_set(
    ebpf: &Ebpf,
    expected_object: PinnedObjectId,
) -> Result<Vec<(CallerObjectKey, CallerObjectUse)>> {
    let mut rows = caller_rows(ebpf, expected_object)?;
    rows.sort_by_key(|(key, _)| {
        (
            key.image.task_cookie,
            key.image.exec_id,
            key.object_id,
            key.reserved,
        )
    });
    Ok(rows)
}

fn caller_usage(ebpf: &Ebpf, endpoint: u32) -> Result<u64> {
    let map: Array<_, u64> = Array::try_from(ebpf.map_for_test("USAGE").context("USAGE map")?)?;
    Ok(map.get(&endpoint, 0)?)
}

/// One caller/object identity row: the key plus the insert-immutable
/// value fields. BPF publishes rows with BPF_NOEXIST and afterwards
/// only advances `entry_count`, so identity compares across counting
/// eras while counts are asserted separately, per era.
fn caller_identity_row(
    row: &(CallerObjectKey, CallerObjectUse),
) -> (CallerObjectKey, CallerObjectUse) {
    let (key, mut value) = *row;
    value.entry_count = 0;
    (key, value)
}

fn caller_identity_set(
    rows: &[(CallerObjectKey, CallerObjectUse)],
) -> Vec<(CallerObjectKey, CallerObjectUse)> {
    rows.iter().map(caller_identity_row).collect()
}

/// The counting-era stability assertion: two era-fresh reads carry the
/// same identity rows (keys + insert-immutable fields).
fn ensure_identity_same(
    before: &[(CallerObjectKey, CallerObjectUse)],
    after: &[(CallerObjectKey, CallerObjectUse)],
    era: &str,
) -> Result<()> {
    ensure!(
        caller_identity_set(before) == caller_identity_set(after),
        "{era}: identity rows changed: {before:?} vs {after:?}"
    );
    Ok(())
}

/// The counting-era growth assertion: `key`'s row advanced by exactly
/// `delta` between two era-fresh reads, while every other row's count
/// stood still.
fn ensure_count_delta(
    before: &[(CallerObjectKey, CallerObjectUse)],
    after: &[(CallerObjectKey, CallerObjectUse)],
    key: &CallerObjectKey,
    delta: u64,
    era: &str,
) -> Result<()> {
    let count_of = |rows: &[(CallerObjectKey, CallerObjectUse)]| {
        rows.iter()
            .find(|(candidate, _)| candidate == key)
            .map(|(_, value)| value.entry_count)
    };
    let (before_count, after_count) = match (count_of(before), count_of(after)) {
        (Some(before_count), Some(after_count)) => (before_count, after_count),
        _ => bail!("{era}: row {key:?} missing from an era read"),
    };
    ensure!(
        after_count == before_count + delta,
        "{era}: row {key:?} grew {before_count}->{after_count}, want +{delta}"
    );
    for (candidate, value) in before {
        if candidate == key {
            continue;
        }
        let after_count = after
            .iter()
            .find(|(after_key, _)| after_key == candidate)
            .map(|(_, after_value)| after_value.entry_count);
        ensure!(
            after_count == Some(value.entry_count),
            "{era}: idle row {candidate:?} moved while {key:?} grew: {before:?} vs {after:?}"
        );
    }
    for (candidate, _) in after {
        ensure!(
            before.iter().any(|(before_key, _)| before_key == candidate),
            "{era}: row {candidate:?} is new, want only {key:?} active: {after:?}"
        );
    }
    Ok(())
}

/// The counting-era stillness assertion: two era-fresh reads carry
/// identical counts on every row (no entries happened between them).
fn ensure_counts_static(
    before: &[(CallerObjectKey, CallerObjectUse)],
    after: &[(CallerObjectKey, CallerObjectUse)],
    era: &str,
) -> Result<()> {
    ensure!(
        before.len() == after.len(),
        "{era}: row count changed without entries: {before:?} vs {after:?}"
    );
    for (key, value) in before {
        let after_count = after
            .iter()
            .find(|(candidate, _)| candidate == key)
            .map(|(_, after_value)| after_value.entry_count);
        ensure!(
            after_count == Some(value.entry_count),
            "{era}: row {key:?} moved without entries: {before:?} vs {after:?}"
        );
    }
    Ok(())
}

/// One idle row's stillness across eras with different row sets (a new
/// row appeared elsewhere): `key`'s count is identical in both reads.
fn ensure_row_static(
    before: &[(CallerObjectKey, CallerObjectUse)],
    after: &[(CallerObjectKey, CallerObjectUse)],
    key: &CallerObjectKey,
    era: &str,
) -> Result<()> {
    let count_of = |rows: &[(CallerObjectKey, CallerObjectUse)]| {
        rows.iter()
            .find(|(candidate, _)| candidate == key)
            .map(|(_, value)| value.entry_count)
    };
    ensure!(
        count_of(before) == count_of(after) && count_of(before).is_some(),
        "{era}: idle row {key:?} moved: {before:?} vs {after:?}"
    );
    Ok(())
}

fn assert_retained_pin(targets: &InventoryTargets, object: PinnedObjectId) -> Result<()> {
    let target = targets
        .pins
        .get(&object)
        .context("retained physical target")?;
    ensure!(target.check_unchanged().map_err(anyhow::Error::msg)?);
    ensure!(
        std::fs::metadata(target.attach_path()).is_ok(),
        "retained physical target descriptor closed"
    );
    Ok(())
}

fn assert_caller_health(snapshot: &InventoryUsageSnapshot, evidence: [u64; 4]) -> Result<()> {
    assert_non_loss_health(snapshot)?;
    ensure!(
        snapshot.health.caller_evidence == Some(evidence),
        "caller evidence {snapshot:?}"
    );
    let control = snapshot
        .health
        .caller_control
        .context("caller native control is unknown")?;
    ensure!(
        control.limit == 262_144 && control.next_ticket > 0,
        "caller native control {control:?}"
    );
    Ok(())
}

/// Waits for the owned process's lifecycle record. Under
/// `P11SCOPE_PRIV_LIFECYCLE_LOSS=report` (see [`assert_health`]) a record
/// that never arrives is accepted when the health read reports any
/// DISCOVERY ring loss: the honest reason it can be missing, though the
/// loss is not shown to include this record.
fn await_lifecycle(active: &mut ActiveInventory, pid: u32, kind: u8) -> Result<()> {
    let Err(error) = await_lifecycle_record(active, pid, kind) else {
        return Ok(());
    };
    if std::env::var(LIFECYCLE_LOSS_ENV).ok().as_deref() != Some("report") {
        return Err(error);
    }
    let health = active.state.health(Instant::now() + Duration::from_secs(1));
    let ring_loss = health.discovery_counters.map_or(0, |counters| counters[0]);
    ensure!(ring_loss > 0, "{error:#} with no ring loss reported");
    eprintln!(
        "LIFECYCLE_LOSS_REPORTED ring_loss={ring_loss} missing=kind{kind}/pid{pid} ({error:#}) mode=report"
    );
    Ok(())
}

fn await_lifecycle_record(active: &mut ActiveInventory, pid: u32, kind: u8) -> Result<()> {
    // Only the deadline bounds the wait: the ring also carries every other
    // process on the machine, and a long attach leaves thousands queued.
    let deadline = Instant::now() + Duration::from_secs(3);
    loop {
        ensure!(
            Instant::now() < deadline,
            "owned lifecycle deadline kind={kind} pid={pid}"
        );
        if let Some(record) = active.discovery_dequeue()? {
            if (record.pid_tgid >> 32) as u32 == pid && record.kind == kind {
                return Ok(());
            }
        } else {
            std::thread::sleep(Duration::from_millis(2));
        }
    }
}

fn finish_owned_retirement(mut retiring: RetiringInventory) -> Result<RetiredInventory> {
    finish_owned_retirement_inner(&mut retiring, false, Duration::from_secs(100))?;
    retiring
        .try_finish(Instant::now() + Duration::from_secs(60))
        .map_err(|_| anyhow::anyhow!("completed retirement did not retain its result"))
}

fn finish_owned_retirement_inner(
    retiring: &mut RetiringInventory,
    receipts: bool,
    budget: Duration,
) -> Result<()> {
    let deadline = Instant::now() + budget;
    let mut execs = 0u64;
    let mut exits = 0u64;
    loop {
        // The fixture consumer accounts for each typed lifecycle record in
        // constant space. Product callers supply their own actual dispatcher.
        let (service, _) = retiring.service_discovery(256, deadline, |record| {
            if receipts {
                lifecycle_receipt(&record);
            }
            match record.kind {
                DISCOVERY_KIND_EXEC => execs += 1,
                DISCOVERY_KIND_LEADER_EXIT => exits += 1,
                other => bail!("unexpected Inventory lifecycle kind {other}"),
            }
            Ok(())
        });
        let service =
            service.map_err(|failure| anyhow::anyhow!("retirement dispatch: {failure:?}"))?;
        if retiring.poll_completion(deadline)? {
            // A bounded final quantum, still without a quiescence claim.
            retiring
                .service_discovery(256, Instant::now() + Duration::from_secs(1), |record| {
                    if receipts {
                        lifecycle_receipt(&record);
                    }
                    match record.kind {
                        DISCOVERY_KIND_EXEC => execs += 1,
                        DISCOVERY_KIND_LEADER_EXIT => exits += 1,
                        other => bail!("unexpected terminal lifecycle kind {other}"),
                    }
                    Ok(())
                })
                .0
                .map_err(|failure| anyhow::anyhow!("terminal dispatch: {failure:?}"))?;
            eprintln!("OWNED_RETIREMENT_DISPATCH execs={execs} exits={exits}");
            return Ok(());
        }
        // The root's outer pidfd deadline still bounds a failed fixture. An
        // abandoned capability may perform blocking fallback reclamation.
        ensure!(Instant::now() < deadline, "owned retirement wait deadline");
        if !service.record_bound_reached {
            std::thread::sleep(Duration::from_millis(1));
        }
    }
}

fn system_gate(ia32: bool) -> Result<()> {
    let origin = Instant::now();
    let phase = |name: &str, start: Instant| {
        eprintln!(
            "I3A_PHASE name={name} start_us={} elapsed_us={} total_us={}",
            start.duration_since(origin).as_micros(),
            start.elapsed().as_micros(),
            origin.elapsed().as_micros()
        );
    };
    let started = Instant::now();
    let mut fixture = OwnedFixture::build(ia32)?;
    phase("fixture", started);
    let started = Instant::now();
    let targets = fixture.targets()?;
    let retained = fixture
        .pins
        .attach_path_for(fixture.plan.slots[0].object)
        .map_err(anyhow::Error::msg)?;
    phase("targets", started);
    let started = Instant::now();
    let prepared =
        PreparedInventory::prepare(Scope::System, budget(), AttachBackend::Singles, true)?;
    phase("prepare", started);
    let started = Instant::now();
    let mut ids = OwnedIds::prepared(&prepared)?;
    phase("prepared_ids", started);
    let started = Instant::now();
    let mut active = prepared
        .activate(targets)
        .map_err(|error| anyhow::anyhow!("{error}"))?;
    phase("activate", started);
    eprintln!(
        "I3A_HEALTH phase=after_activate {:?}",
        read_inventory_health(
            &active.state.prepared.ebpf,
            Instant::now() + Duration::from_secs(3)
        )
    );
    let started = Instant::now();
    ids.inspect_links(&active.state, 576)?;
    phase("inspect_links", started);
    ensure!(
        active.state.discovery.as_ref().unwrap().domain_id()
            == active.state.prepared.discovery_domain.id()
    );
    fixture.pins = PinnedObjects::empty();
    ensure!(
        std::fs::metadata(retained).is_ok(),
        "activation lost the physical pin"
    );
    let started = Instant::now();
    let zero = active.usage_snapshot(window());
    phase("zero_snapshot", started);
    assert_health(&zero)?;
    ensure!(zero.usage.positive_count == 0);
    let started = Instant::now();
    let mut caller = fixture.spawn()?;
    phase("caller_spawn", started);
    let started = Instant::now();
    await_lifecycle(&mut active, caller.child.id(), DISCOVERY_KIND_EXEC)?;
    phase("await_exec", started);
    let started = Instant::now();
    caller.calls(575, 11)?;
    phase("calls_11", started);
    let started = Instant::now();
    let first = active.usage_snapshot(window());
    phase("first_snapshot", started);
    assert_health(&first)?;
    ensure!(first.usage.newly_positive == [575] && first.usage.positive_count == 1);
    let started = Instant::now();
    caller.calls(575, 17)?;
    phase("calls_17", started);
    let started = Instant::now();
    let repeated = active.usage_snapshot(window());
    phase("repeated_snapshot", started);
    assert_health(&repeated)?;
    ensure!(repeated.usage.newly_positive.is_empty() && repeated.usage.positive_count == 1);
    let started = Instant::now();
    caller.finish()?;
    phase("caller_finish", started);
    let started = Instant::now();
    await_lifecycle(&mut active, caller.child.id(), DISCOVERY_KIND_LEADER_EXIT)?;
    phase("await_exit", started);
    let started = Instant::now();
    let before_stop = active.usage_snapshot(window());
    phase("before_stop_snapshot", started);
    eprintln!("I3A_HEALTH phase=before_stop {before_stop:?}");
    let started = Instant::now();
    let mut retired = finish_owned_retirement(active.begin_stop())?;
    phase("stop", started);
    ensure!(retired.cleanup.closed == 578 && retired.cleanup.failures.is_empty());
    ensure!(!retired.cleanup.callback_quiescence_proven);
    let started = Instant::now();
    let last = retired.usage_snapshot(window());
    phase("after_stop_snapshot", started);
    eprintln!("I3A_HEALTH phase=after_stop {last:?}");
    assert_health(&last)?;
    ensure!(last.usage.positive_count == 1 && last.terminal_unsettled);
    drop(retired);
    ids.released()
}

#[test]
fn owned_inventory_fixture_has_physical_targets_and_independent_call_ledger() -> Result<()> {
    let fixture = OwnedFixture::build(false)?;
    let targets = fixture.targets()?;
    ensure!(targets.entries.len() == 576 && targets.entries[575].id == 575);
    let mut caller = fixture.spawn()?;
    caller.calls(575, 11)?;
    caller.calls(0, 23)?;
    caller.finish()
}

#[test]
fn owned_fixture_2112_has_distinct_physical_offsets_and_callable_999() -> Result<()> {
    let fixture = OwnedFixture::build_n(false, 2_112)?;
    ensure!(
        fixture.plan.slots.len() == 2_112,
        "fixture truncated its physical targets"
    );
    let offsets: BTreeSet<_> = fixture
        .plan
        .slots
        .iter()
        .map(|slot| slot.file_offset)
        .collect();
    ensure!(
        offsets.len() == 2_112,
        "fixture aliased at least one physical offset"
    );
    let mut caller = fixture.spawn()?;
    caller.calls(999, 1)?;
    caller.calls(2_111, 1)?;
    caller.finish()
}

#[test]
fn owned_fixture_go_barrier_and_exact_return_receipts() -> Result<()> {
    let fixture = OwnedFixture::build_n(false, 2_112)?;
    let mut caller = fixture.spawn_gated()?;
    caller.go()?;
    caller.hold_exact_return_in_body(0, 0)?;
    caller.resume_exact_return(0, 0)?;
    for id in [0_u32, 511, 512, 999, 2_047, 2_048, 2_111] {
        for rv in [0_u64, 5] {
            if id == 0 && rv == 0 {
                continue;
            }
            caller.call_exact(id, rv)?;
        }
    }
    caller.finish()
}

#[test]
fn owned_inventory_fixture_holds_entered_call_until_resume_and_reaps_held_child() -> Result<()> {
    let fixture = OwnedFixture::build(false)?;
    let mut caller = fixture.spawn()?;
    caller.hold_call_in_body(575, 23)?;
    caller.assert_body_held()?;
    caller.resume_body(575)?;
    caller.finish_calls(575, 23)?;
    caller.finish()?;

    let mut abandoned = fixture.spawn()?;
    abandoned.hold_call_in_body(575, 23)?;
    let pid = abandoned.child.id() as libc::pid_t;
    let started = Instant::now();
    drop(abandoned);
    ensure!(started.elapsed() < Duration::from_secs(3));
    let mut status = 0;
    // SAFETY: this probes only the previously owned child and does not block.
    ensure!(unsafe { libc::waitpid(pid, &mut status, libc::WNOHANG) } == -1);
    ensure!(std::io::Error::last_os_error().raw_os_error() == Some(libc::ECHILD));
    Ok(())
}

#[test]
fn owned_inventory_fixture_text_protocol_threads_and_same_pid_exec_have_bounded_receipts()
-> Result<()> {
    let fixture = OwnedFixture::build(false)?;
    let mut caller = fixture.spawn()?;
    let pid = caller.child.id();
    caller.calls(0, 2)?;
    let first_tid = caller.thread_calls(575, 3)?;
    let second_tid = caller.thread_calls(575, 2)?;
    ensure!(
        first_tid != 0
            && second_tid != 0
            && first_tid != second_tid
            && first_tid != pid
            && second_tid != pid,
        "fixture did not prove two distinct nonleader physical threads"
    );
    caller.exec_self()?;
    ensure!(caller.child.id() == pid, "exec changed owned PID");
    caller.calls(575, 5)?;
    caller.finish()
}

#[test]
fn owned_inventory_fixture_ia32_thread_and_exec_receipts_are_physical() -> Result<()> {
    let fixture = OwnedFixture::build(true)?;
    let mut caller = fixture.spawn()?;
    let pid = caller.child.id();
    let tid = caller.thread_calls(575, 1)?;
    ensure!(tid != pid, "ia32 thread receipt named the leader");
    caller.exec_self()?;
    ensure!(caller.child.id() == pid, "ia32 exec changed owned PID");
    caller.calls(575, 2)?;
    caller.finish()
}

#[test]
#[ignore = "parent-owned privileged BPF lane; actual links, physical owned GO ledger and cleanup"]
fn privileged_inventory_activation_system_lp64() -> Result<()> {
    system_gate(false)
}

#[test]
#[ignore = "parent-owned privileged BPF lane plus cc -m32; actual IA32 entry links and workload"]
fn privileged_inventory_activation_system_ia32() -> Result<()> {
    system_gate(true)
}

fn caller_system_gate(ia32: bool) -> Result<()> {
    let mut fixture = OwnedFixture::build(ia32)?;
    let object = fixture.plan.slots[0].object;
    let prepared = PreparedInventory::prepare_callers(
        Scope::System,
        budget(),
        caller_budget(3),
        AttachBackend::Singles,
        true,
    )?;
    let mut ids = OwnedIds::prepared(&prepared)?;
    let mut active = prepared
        .activate(fixture.targets()?)
        .map_err(|error| anyhow::anyhow!("{error}"))?;
    ids.inspect_links(&active.state, 576)?;
    fixture.pins = PinnedObjects::empty();
    assert_retained_pin(&active.state.targets, object)?;
    ensure!(caller_pair_set(&active.state.prepared.ebpf, object)?.is_empty());
    ensure!(caller_usage(&active.state.prepared.ebpf, 575)? == 0);
    eprintln!(
        "I2C_CALLER_READY abi={:?} maps={} programs={} links={}",
        fixture.expected_abi,
        ids.maps.len(),
        ids.programs.len(),
        ids.links.len()
    );

    let mut a = fixture.spawn()?;
    await_lifecycle(&mut active, a.child.id(), DISCOVERY_KIND_EXEC)?;
    a.calls(575, 1)?;
    let first = caller_pair_set(&active.state.prepared.ebpf, object)?;
    ensure!(
        first.len() == 1
            && first[0].0.object_id == object.0
            && first[0].1.host_tgid == a.child.id()
            && first[0].1.witness_endpoint == 575
            && first[0].1.entry_count == 1,
        "A first leader call did not create exact endpoint-575 pair: {first:?}"
    );
    let a_key = first[0].0;
    ensure!(caller_usage(&active.state.prepared.ebpf, 575)? == 1);
    assert_caller_health(&active.usage_snapshot(window()), [0; 4])?;
    eprintln!(
        "I2C_CALLER_A_FIRST abi={:?} pid={} rows=1 witness=575 usage575=1",
        fixture.expected_abi,
        a.child.id()
    );
    // Counting eras: every read below is era-fresh (the live map keeps
    // counting between reads, so only the previous era's read is a valid
    // baseline). Identity rows compare exact; counts assert per era.
    a.calls(575, 2)?;
    let era_repeat = caller_pair_set(&active.state.prepared.ebpf, object)?;
    ensure_identity_same(&first, &era_repeat, "A repeat leader calls")?;
    ensure_count_delta(&first, &era_repeat, &a_key, 2, "A repeat leader calls")?;
    ensure!(caller_usage(&active.state.prepared.ebpf, 575)? == 1);
    eprintln!(
        "I2C_CALLER_A_REPEAT abi={:?} rows=1 witness=575",
        fixture.expected_abi
    );
    let thread_1 = a.thread_calls(575, 1)?;
    ensure!(thread_1 != a.child.id(), "first A worker was the leader");
    let era_thread_1 = caller_pair_set(&active.state.prepared.ebpf, object)?;
    ensure_identity_same(&era_repeat, &era_thread_1, "A first worker thread")?;
    ensure_count_delta(
        &era_repeat,
        &era_thread_1,
        &a_key,
        1,
        "A first worker thread",
    )?;
    eprintln!(
        "I2C_CALLER_A_THREAD abi={:?} ordinal=1 tid={thread_1} rows=1",
        fixture.expected_abi
    );
    let thread_2 = a.thread_calls(575, 2)?;
    ensure!(
        thread_1 != thread_2 && thread_1 != a.child.id() && thread_2 != a.child.id(),
        "two A physical thread identities were not proven"
    );
    let era_thread_2 = caller_pair_set(&active.state.prepared.ebpf, object)?;
    ensure_identity_same(&era_thread_1, &era_thread_2, "A second worker thread")?;
    ensure_count_delta(
        &era_thread_1,
        &era_thread_2,
        &a_key,
        2,
        "A second worker thread",
    )?;
    ensure!(caller_usage(&active.state.prepared.ebpf, 575)? == 1);
    eprintln!(
        "I2C_CALLER_A_THREAD abi={:?} ordinal=2 tid={thread_2} rows=1",
        fixture.expected_abi
    );
    assert_caller_health(&active.usage_snapshot(window()), [0; 4])?;

    let mut b = fixture.spawn()?;
    await_lifecycle(&mut active, b.child.id(), DISCOVERY_KIND_EXEC)?;
    b.calls(575, 3)?;
    b.finish()?;
    await_lifecycle(&mut active, b.child.id(), DISCOVERY_KIND_LEADER_EXIT)?;
    let after_b = caller_pair_set(&active.state.prepared.ebpf, object)?;
    let a_identity = caller_identity_row(&era_thread_2[0]);
    let b_row = after_b.iter().find(|(key, value)| {
        value.host_tgid == b.child.id()
            && value.witness_endpoint == 575
            && key.image.task_cookie != first[0].0.image.task_cookie
            && key.object_id == object.0
    });
    ensure!(
        after_b.len() == 2
            && caller_identity_set(&after_b).contains(&a_identity)
            && b_row.is_some_and(|(_, value)| value.entry_count == 3),
        "B after USAGE=1 or exit history absent: {after_b:?}"
    );
    let b_key = b_row.map(|(key, _)| *key).expect("B row present");
    // A made no entries while B ran: its row stands exactly still.
    ensure_row_static(&era_thread_2, &after_b, &a_key, "B era")?;
    ensure!(caller_usage(&active.state.prepared.ebpf, 575)? == 1);
    assert_caller_health(&active.usage_snapshot(window()), [0; 4])?;
    eprintln!(
        "I2C_CALLER_B_AFTER_GLOBAL abi={:?} pid={} rows=2",
        fixture.expected_abi,
        b.child.id()
    );

    a.exec_self()?;
    await_lifecycle(&mut active, a.child.id(), DISCOVERY_KIND_EXEC)?;
    a.calls(575, 4)?;
    let after_exec = caller_pair_set(&active.state.prepared.ebpf, object)?;
    let after_b_identities = caller_identity_set(&after_b);
    let exec_row = after_exec.iter().find(|(key, value)| {
        value.host_tgid == a.child.id()
            && value.witness_endpoint == 575
            && key.object_id == object.0
            && key.image.task_cookie == first[0].0.image.task_cookie
            && key.image.exec_id != first[0].0.image.exec_id
    });
    ensure!(
        after_exec.len() == 3
            && after_b_identities
                .iter()
                .all(|row| caller_identity_set(&after_exec).contains(row))
            && exec_row.is_some_and(|(_, value)| value.entry_count == 4),
        "same-PID exec did not retain old pairs and create new image pair: {after_exec:?}"
    );
    let exec_key = exec_row.map(|(key, _)| *key).expect("exec row present");
    // Neither old row moved while the exec image ran its 4 calls.
    ensure_row_static(&after_b, &after_exec, &a_key, "exec era")?;
    ensure_row_static(&after_b, &after_exec, &b_key, "exec era")?;
    ensure!(caller_usage(&active.state.prepared.ebpf, 575)? == 1);
    assert_caller_health(&active.usage_snapshot(window()), [0; 4])?;
    eprintln!(
        "I2C_CALLER_EXEC abi={:?} pid={} rows=3",
        fixture.expected_abi,
        a.child.id()
    );

    let mut c = fixture.spawn()?;
    let before_c = active.usage_snapshot(window());
    assert_caller_health(&before_c, [0; 4])?;
    c.calls(575, 5)?;
    c.finish()?;
    let exhausted = active.usage_snapshot(window());
    let evidence = exhausted
        .health
        .caller_evidence
        .context("caller evidence after P exhaustion")?;
    ensure!(
        evidence[2] > 0 && evidence[0] == 0 && evidence[1] == 0 && evidence[3] == 0,
        "P exhaustion evidence {evidence:?}"
    );
    let prior_evidence = before_c
        .health
        .caller_evidence
        .context("pre-C caller evidence")?;
    ensure!(
        evidence[2] > prior_evidence[2]
            && evidence[0] == prior_evidence[0]
            && evidence[1] == prior_evidence[1]
            && evidence[3] == prior_evidence[3],
        "C did not raise only pair-insert failure: before={prior_evidence:?} after={evidence:?}"
    );
    // P exhaustion replaced no existing pair: identities and counts
    // stand exactly still across C's failed inserts.
    let era_exhausted = caller_pair_set(&active.state.prepared.ebpf, object)?;
    ensure_identity_same(&after_exec, &era_exhausted, "P exhaustion")?;
    ensure_counts_static(&after_exec, &era_exhausted, "P exhaustion")?;
    ensure!(
        !after_exec
            .iter()
            .any(|(_, value)| value.host_tgid == c.child.id()),
        "C acquired a positive pair at capacity"
    );
    ensure!(caller_usage(&active.state.prepared.ebpf, 575)? == 1);
    ensure!(
        exhausted.usage.positive_count == 1,
        "global use lost after P exhaustion"
    );
    eprintln!(
        "I2C_CALLER_P_EXHAUST abi={:?} rows=3 evidence={evidence:?}",
        fixture.expected_abi
    );
    a.calls(575, 6)?;
    let era_post_exec_repeat = caller_pair_set(&active.state.prepared.ebpf, object)?;
    ensure_identity_same(
        &era_exhausted,
        &era_post_exec_repeat,
        "post-exec repeat calls",
    )?;
    ensure_count_delta(
        &era_exhausted,
        &era_post_exec_repeat,
        &exec_key,
        6,
        "post-exec repeat calls",
    )?;
    let after_repeat = active.usage_snapshot(window());
    assert_caller_health(&after_repeat, evidence)?;
    a.finish()?;
    let retiring = active.begin_stop();
    assert_retained_pin(
        &retiring.state.as_ref().context("retiring state")?.targets,
        object,
    )?;
    let mut retired = finish_owned_retirement(retiring)?;
    ensure!(retired.cleanup.closed == 578 && retired.cleanup.failures.is_empty());
    let last = retired.usage_snapshot(window());
    ensure!(last.terminal_unsettled && last.health.caller_evidence == Some(evidence));
    let era_retired = caller_pair_set(&retired.state.prepared.ebpf, object)?;
    ensure_identity_same(&era_post_exec_repeat, &era_retired, "retirement")?;
    ensure_counts_static(&era_post_exec_repeat, &era_retired, "retirement")?;
    assert_retained_pin(&retired.state.targets, object)?;
    eprintln!(
        "I2C_CALLER_RETAINED abi={:?} rows=3 maps={}",
        fixture.expected_abi,
        ids.maps.len()
    );
    drop(retired);
    ids.released()?;
    eprintln!("I2C_CALLER_RELEASED abi={:?}", fixture.expected_abi);
    Ok(())
}

#[test]
#[ignore = "root-owned live BPF lane; exact LP64 caller images, pair exhaustion and release"]
fn privileged_inventory_caller_system_lp64() -> Result<()> {
    caller_system_gate(false)
}

#[test]
#[ignore = "root-owned live BPF lane; exact IA32 caller images, pair exhaustion and release"]
fn privileged_inventory_caller_system_ia32() -> Result<()> {
    caller_system_gate(true)
}

#[test]
#[ignore = "root-owned live BPF/cgroup lane; included/excluded image pairs and release"]
fn privileged_inventory_caller_cgroup_lp64() -> Result<()> {
    let mut fixture = OwnedFixture::build(false)?;
    let object = fixture.plan.slots[0].object;
    let group = OwnedCgroup::create()?;
    let mut inside = fixture.spawn()?;
    let mut outside = fixture.spawn()?;
    group.move_in(&inside)?;
    let scope = crate::scope::cgroup(&group.path)?;
    let prepared = PreparedInventory::prepare_callers(
        scope,
        budget(),
        caller_budget(2),
        AttachBackend::Singles,
        true,
    )?;
    let mut ids = OwnedIds::prepared(&prepared)?;
    let mut active = prepared
        .activate(fixture.targets()?)
        .map_err(|error| anyhow::anyhow!("{error}"))?;
    ids.inspect_links(&active.state, 576)?;
    fixture.pins = PinnedObjects::empty();
    assert_retained_pin(&active.state.targets, object)?;
    outside.calls(575, 1)?;
    ensure!(
        caller_pair_set(&active.state.prepared.ebpf, object)?.is_empty(),
        "excluded caller acquired pair"
    );
    ensure!(caller_usage(&active.state.prepared.ebpf, 575)? == 0);
    let excluded = active.usage_snapshot(window());
    assert_non_loss_health(&excluded)?;
    ensure!(excluded.health.caller_evidence == Some([0; 4]));
    let excluded_control = excluded
        .health
        .caller_control
        .context("caller native control after excluded call is unknown")?;
    ensure!(
        excluded_control.limit == 262_144
            && excluded_control.next_ticket == 0
            && excluded_control.unavailable == 0
            && excluded_control.create_failures == 0
            && excluded_control.retry_exhausted == 0,
        "excluded caller changed native control: {excluded_control:?}"
    );
    ensure!(
        excluded.usage.positive_count == 0 && excluded.usage.newly_positive.is_empty(),
        "excluded caller set global usage: {excluded:?}"
    );
    eprintln!(
        "I2C_CALLER_CGROUP_EXCLUDED pid={} rows=0 usage575=0 evidence=[0,0,0,0]",
        outside.child.id()
    );
    inside.calls(575, 2)?;
    let rows = caller_pair_set(&active.state.prepared.ebpf, object)?;
    ensure!(
        rows.len() == 1
            && rows[0].1.host_tgid == inside.child.id()
            && rows[0].1.witness_endpoint == 575
            && rows[0].0.object_id == object.0,
        "cgroup physical caller rows {rows:?}"
    );
    ensure!(caller_usage(&active.state.prepared.ebpf, 575)? == 1);
    let snapshot = active.usage_snapshot(window());
    assert_caller_health(&snapshot, [0; 4])?;
    ensure!(snapshot.usage.newly_positive == [575] && snapshot.usage.positive_count == 1);
    eprintln!(
        "I2C_CALLER_CGROUP path={} included={} excluded={} rows=1",
        group.path.display(),
        inside.child.id(),
        outside.child.id()
    );
    inside.finish()?;
    outside.finish()?;
    let retiring = active.begin_stop();
    assert_retained_pin(
        &retiring.state.as_ref().context("retiring state")?.targets,
        object,
    )?;
    let retired = finish_owned_retirement(retiring)?;
    ensure!(retired.cleanup.failures.is_empty());
    assert_retained_pin(&retired.state.targets, object)?;
    ensure!(caller_pair_set(&retired.state.prepared.ebpf, object)? == rows);
    drop(retired);
    ids.released()?;
    drop(inside);
    drop(outside);
    std::fs::remove_dir(&group.path).context("caller cgroup cleanup")?;
    Ok(())
}
