
/// One prefix case: the population above, attached on Multi through the
/// capture facade, every admitted endpoint called and witnessed, the
/// refused endpoint (when present) proven absent from kernel state, and a
/// bounded stop that releases every link and map.
fn inventory_multi_prefix_case(with_over_budget: bool) -> Result<()> {
    let total_start = Instant::now();
    let cell = if with_over_budget { "n8193" } else { "n8192" };
    let mut population = multi_prefix_population(with_over_budget)?;
    let budget = population.set.budget();
    let fds_before = multi_prefix_fd_count();
    let prepare_start = Instant::now();
    let mut capture = InventoryCapture::prepare(
        CaptureScope::System,
        budget,
        crate::attach::inventory::capture::caller_budget(budget, MULTI_PREFIX_PAIRS)?,
        AttachBackend::Multi,
        true,
    )?;
    ensure!(
        capture.backend() == AttachBackend::Multi,
        "the capture did not stay Multi"
    );
    let receipt = capture.extend(
        std::mem::take(&mut population.outcome.delta),
        &population.set,
        ExtendWindow::new(8192, Instant::now() + Duration::from_secs(300)).unwrap(),
    );
    ensure!(
        receipt.activated_roots,
        "the first extend did not activate: {receipt:?}"
    );
    ensure!(
        receipt.refused.is_none(),
        "the 8192 prefix extend refused: {:?}",
        receipt.refused
    );
    ensure!(
        receipt.failed.is_empty(),
        "prefix attach failures: {} (first: {:?})",
        receipt.failed.len(),
        receipt.failed.iter().take(3).collect::<Vec<_>>()
    );
    ensure!(
        receipt.attached.len() == 8192,
        "attached {} endpoints, not the 8192 prefix",
        receipt.attached.len()
    );
    // Multi links are adaptive, 8..=96 sites each, so one provider object
    // attaches as several immutable groups at 8,192 endpoints. The groups
    // must partition the attached prefix: every attached endpoint in
    // exactly one group, one link per group (no bisect: every site is a
    // real executable offset), every group on provider A's object.
    ensure!(
        !receipt.groups.is_empty(),
        "Multi attached no group for the 8192 prefix"
    );
    let group_object = receipt.groups[0].object;
    let mut grouped: Vec<u32> = Vec::new();
    let mut group_links = 0usize;
    let mut smallest = usize::MAX;
    let mut largest = 0usize;
    for group in &receipt.groups {
        ensure!(
            group.links == 1,
            "group {} split into {} links around refused sites",
            group.serial,
            group.links
        );
        ensure!(
            group.object == group_object,
            "the groups span more than one provider object"
        );
        ensure!(
            (MULTI_LINK_MIN_SITES..=MULTI_LINK_MAX_SITES).contains(&group.members.len()),
            "group {} carries {} sites, outside 8..=96",
            group.serial,
            group.members.len()
        );
        group_links += group.links;
        smallest = smallest.min(group.members.len());
        largest = largest.max(group.members.len());
        grouped.extend(group.members.iter().map(|id| id.0));
    }
    grouped.sort_unstable();
    let mut attached_ids: Vec<u32> = receipt
        .attached
        .iter()
        .map(|endpoint| endpoint.id.0)
        .collect();
    attached_ids.sort_unstable();
    ensure!(
        grouped == attached_ids && attached_ids.len() == 8192,
        "the {} Multi groups do not partition the attached 8192 ({} members)",
        receipt.groups.len(),
        grouped.len()
    );
    ensure!(
        receipt.custody == Some(ScopeCustody::System),
        "wrong scope custody: {:?}",
        receipt.custody
    );
    ensure!(
        capture.live_links() == 2 + group_links,
        "two roots plus {} group links, not {} live links",
        group_links,
        capture.live_links()
    );
    eprintln!(
        "MULTI_PREFIX_ATTACH cell={cell} attached=8192 groups={} group_sites={smallest}..={largest} links={} fds={}->{} prepare_ms={} attach_ns_total={} attach_ns_max={}",
        receipt.groups.len(),
        2 + group_links,
        fds_before,
        multi_prefix_fd_count(),
        prepare_start.elapsed().as_millis(),
        receipt.attach_ns_total,
        receipt.attach_ns_max,
    );
    // The admitted prefix intact through real BPF: call every owned
    // endpoint once. Witness rows are per (caller image, object) pair, so
    // one caller on provider A is exactly one row — and its saturating
    // entry count is the exact prefix total: 8,192 probe firings, no
    // fewer (a silent drop), no more. Zeroed BPF evidence beside it proves
    // no firing was dropped on the floor (bad cookie, failed insert).
    let call_start = Instant::now();
    let mut caller_a = population.a.spawn()?;
    for id in 0..8192u32 {
        caller_a.calls(id, 1)?;
    }
    let call_ms = call_start.elapsed().as_millis();
    let read_start = Instant::now();
    let (rows, batch) = multi_prefix_read_sweep(&mut capture)?;
    let read_ms = read_start.elapsed().as_millis();
    ensure!(
        rows.len() == 1 && batch.seen_rows == 1,
        "witnessed {} rows (seen {}), not the one (caller, provider A) row",
        rows.len(),
        batch.seen_rows
    );
    let row = &rows[0];
    ensure!(
        row.host_tgid == caller_a.child.id(),
        "the witness row names another process"
    );
    ensure!(
        row.domain == capture.domain(),
        "the witness row carries another domain"
    );
    ensure!(
        row.entry_count == 8192,
        "the witness row counted {} entries, not the exact 8192 prefix",
        row.entry_count
    );
    ensure!(
        batch.counts.is_empty(),
        "no count refresh is owed on first sight: {:?}",
        batch.counts
    );
    ensure!(
        batch
            .health
            .caller_evidence
            .is_none_or(|cells| cells == [0, 0, 0, 0]),
        "caller evidence is dirty: {:?}",
        batch.health.caller_evidence
    );
    ensure!(
        batch
            .health
            .usage_evidence
            .is_none_or(|cells| cells == [0, 0, 0]),
        "usage evidence is dirty: {:?}",
        batch.health.usage_evidence
    );
    eprintln!(
        "MULTI_PREFIX_WITNESS cell={cell} rows=1 entry_count=8192 call_ms={call_ms} read_ms={read_ms}"
    );
    // The 8,193rd endpoint is not attached anywhere: calling it opens no
    // second row, advances no count, and dirties no evidence. The pair
    // budget above is loose on purpose, so a wrongly attached provider B
    // could land its row — this absence is non-arrival, not incapacity.
    if let Some(b) = &population.b {
        let mut caller_b = b.spawn()?;
        caller_b.calls(0, 1)?;
        let (extra_rows, extra_batch) = multi_prefix_read_sweep(&mut capture)?;
        ensure!(
            extra_rows.is_empty() && extra_batch.seen_rows == 1,
            "the refused endpoint leaked {} witness rows",
            extra_rows.len()
        );
        ensure!(
            extra_batch.counts.is_empty(),
            "the refused call advanced entry counts: {:?}",
            extra_batch.counts
        );
        ensure!(
            extra_batch
                .health
                .caller_evidence
                .is_none_or(|cells| cells == [0, 0, 0, 0]),
            "caller evidence is dirty after the refused call: {:?}",
            extra_batch.health.caller_evidence
        );
        caller_b.finish()?;
        eprintln!("MULTI_PREFIX_ABSENT cell={cell} refused_witness_rows=0");
    }
    caller_a.finish()?;
    // The caller handles (child pipes, pidfd) are harness fds, not product
    // kernel state: drop them before the stop so the release check below
    // measures only what the capture held. (caller_b already dropped at
    // its block end.)
    drop(caller_a);
    let live_before_stop = capture.live_links();
    let stop_start = Instant::now();
    let retired = multi_prefix_stop(capture)?;
    let stop_ms = stop_start.elapsed().as_millis();
    let cleanup = retired.cleanup();
    ensure!(
        cleanup.failures.is_empty() && cleanup.retained_links == 0,
        "dirty stop: {cleanup:?}"
    );
    ensure!(
        cleanup.closed == live_before_stop,
        "the stop closed {} links, not the {} live ones",
        cleanup.closed,
        live_before_stop
    );
    let closed = cleanup.closed;
    drop(retired);
    let fds_after = multi_prefix_fd_count();
    ensure!(
        fds_after == fds_before,
        "the stop leaked descriptors: {fds_before} -> {fds_after}"
    );
    let total_ms = total_start.elapsed().as_millis();
    eprintln!(
        "MULTI_PREFIX_STOP cell={cell} closed={closed} fds={fds_before}->{fds_after} stop_ms={stop_ms} total_ms={total_ms}"
    );
    ensure!(
        total_start.elapsed() < MULTI_PREFIX_TOTAL_BUDGET,
        "the cell overran its finite-time backstop"
    );
    Ok(())
}

/// Default-budget scale cell: five owned providers of 4,096 endpoints
/// each (20,480 endpoints, the several-p11-kit-copies host shape) merge
/// whole under the DEFAULT Inventory budget — no `--max-endpoints`
/// selection — attach on Multi, every endpoint fires exactly once, and
/// the stop releases every link. This is the cell that covers the
/// LIM-1 default of 32,768; on the old 4,096 default the merge refuses
/// every provider past the first whole.
#[test]
#[ignore = "root-owned BPF lane; 20480-endpoint default-budget Multi population admits every endpoint with no refusal"]
fn privileged_inventory_multi_n20480_default_lp64() -> Result<()> {
    let total_start = Instant::now();
    let budget = crate::capacity::inventory_endpoint_budget(None).map_err(anyhow::Error::msg)?;
    ensure!(
        budget.endpoint_limit() == 32_768,
        "the default budget is {}, not 32768",
        budget.endpoint_limit()
    );
    const PROVIDERS: u32 = 5;
    const PER_PROVIDER: u32 = 4_096;
    const TOTAL: u32 = PROVIDERS * PER_PROVIDER;
    let fixture_start = Instant::now();
    let mut fixtures = Vec::new();
    for _ in 0..PROVIDERS {
        let fixture = OwnedFixture::build_n(false, PER_PROVIDER)?;
        ensure!(
            fixture.plan.slots.len() == PER_PROVIDER as usize,
            "provider carries {} endpoints, not {PER_PROVIDER}",
            fixture.plan.slots.len()
        );
        fixtures.push(fixture);
    }
    eprintln!(
        "MULTI_DEFAULT_FIXTURE providers={PROVIDERS} endpoints={TOTAL} ms={}",
        fixture_start.elapsed().as_millis()
    );
    let files: Vec<(&Path, &str)> = fixtures
        .iter()
        .map(|fixture| (fixture.path.as_path(), fixture.expected_sha256.as_str()))
        .collect();
    let pins = inventory_fx::pass_pins(&files);
    let mut modules = Vec::new();
    for fixture in &fixtures {
        let offsets: Vec<u64> = fixture
            .plan
            .slots
            .iter()
            .map(|slot| slot.file_offset)
            .collect();
        let mut module = inventory_fx::module(&pins, &fixture.path, &offsets);
        module.scanned.interfaces.push(ScannedInterface {
            index: 0,
            name_class: "exact_standard",
            name_lossy: None,
            name_private: None,
            flags: 0,
            table: Some(0),
        });
        modules.push(module);
    }
    let plan_start = Instant::now();
    let plan = crate::plan::build_from_sources_for_policy_scoped(
        &modules,
        &[],
        &pins,
        AdmissionPolicy::Inventory(budget),
        AdmissionScope::Shared,
    );
    ensure!(
        plan.slots.len() == TOTAL as usize,
        "the default-budget merge admitted {} slots, not {TOTAL}",
        plan.slots.len()
    );
    ensure!(
        plan.modules_skipped.is_empty(),
        "the default-budget merge refused {:?}",
        plan.modules_skipped
    );
    let mut set = InventoryAttachSet::new(budget);
    let mut outcome = set.absorb(&plan, &pins);
    ensure!(
        outcome.delta.endpoints.len() == TOTAL as usize && set.len() == TOTAL as usize,
        "the attach set holds {} endpoints, not {TOTAL}",
        set.len()
    );
    ensure!(outcome.gaps.is_empty(), "absorb gaps: {:?}", outcome.gaps);
    let fds_before = multi_prefix_fd_count();
    let prepare_start = Instant::now();
    let mut capture = InventoryCapture::prepare(
        CaptureScope::System,
        budget,
        crate::attach::inventory::capture::caller_budget(budget, MULTI_PREFIX_PAIRS)?,
        AttachBackend::Multi,
        true,
    )?;
    ensure!(
        capture.backend() == AttachBackend::Multi,
        "the capture did not stay Multi"
    );
    let receipt = capture.extend(
        std::mem::take(&mut outcome.delta),
        &set,
        ExtendWindow::new(TOTAL as usize, Instant::now() + Duration::from_secs(600)).unwrap(),
    );
    ensure!(receipt.activated_roots, "roots inactive: {receipt:?}");
    ensure!(
        receipt.refused.is_none(),
        "extend refused: {:?}",
        receipt.refused
    );
    ensure!(
        receipt.failed.is_empty(),
        "attach failures: {} (first: {:?})",
        receipt.failed.len(),
        receipt.failed.iter().take(3).collect::<Vec<_>>()
    );
    ensure!(
        receipt.attached.len() == TOTAL as usize,
        "attached {} endpoints, not {TOTAL}",
        receipt.attached.len()
    );
    let mut grouped: Vec<u32> = Vec::new();
    let mut group_links = 0usize;
    for group in &receipt.groups {
        ensure!(group.links == 1, "group {} split", group.serial);
        group_links += group.links;
        grouped.extend(group.members.iter().map(|id| id.0));
    }
    grouped.sort_unstable();
    ensure!(
        grouped.len() == TOTAL as usize,
        "the {} groups carry {} members, not {TOTAL}",
        receipt.groups.len(),
        grouped.len()
    );
    eprintln!(
        "MULTI_DEFAULT_ATTACH attached={TOTAL} groups={} links={} ms={} attach_ns_total={} attach_ns_max={}",
        receipt.groups.len(),
        2 + group_links,
        prepare_start.elapsed().as_millis(),
        receipt.attach_ns_total,
        receipt.attach_ns_max,
    );
    eprintln!("MULTI_DEFAULT_PLAN ms={}", plan_start.elapsed().as_millis());
    let call_start = Instant::now();
    let mut callers = Vec::new();
    for fixture in &fixtures {
        callers.push(fixture.spawn()?);
    }
    for caller in &mut callers {
        for id in 0..PER_PROVIDER {
            caller.calls(id, 1)?;
        }
    }
    let call_ms = call_start.elapsed().as_millis();
    let (rows, batch) = multi_prefix_read_sweep(&mut capture)?;
    ensure!(
        rows.len() == PROVIDERS as usize && batch.seen_rows == PROVIDERS as usize,
        "witnessed {} rows (seen {}), not {PROVIDERS}",
        rows.len(),
        batch.seen_rows
    );
    let mut tgids: Vec<u32> = rows.iter().map(|row| row.host_tgid).collect();
    tgids.sort_unstable();
    let mut caller_pids: Vec<u32> = callers.iter().map(|caller| caller.child.id()).collect();
    caller_pids.sort_unstable();
    ensure!(tgids == caller_pids, "witness rows name other processes");
    for row in &rows {
        ensure!(
            row.entry_count == u64::from(PER_PROVIDER),
            "a witness row counted {}, not {PER_PROVIDER}",
            row.entry_count
        );
    }
    ensure!(
        batch
            .health
            .caller_evidence
            .is_none_or(|cells| cells == [0, 0, 0, 0]),
        "caller evidence is dirty: {:?}",
        batch.health.caller_evidence
    );
    ensure!(
        batch
            .health
            .usage_evidence
            .is_none_or(|cells| cells == [0, 0, 0]),
        "usage evidence is dirty: {:?}",
        batch.health.usage_evidence
    );
    eprintln!("MULTI_DEFAULT_WITNESS rows={PROVIDERS} call_ms={call_ms}");
    for mut caller in callers {
        caller.finish()?;
    }
    let live_before_stop = capture.live_links();
    let stop_start = Instant::now();
    let retired = multi_prefix_stop(capture)?;
    let stop_ms = stop_start.elapsed().as_millis();
    let cleanup = retired.cleanup();
    ensure!(
        cleanup.failures.is_empty() && cleanup.retained_links == 0,
        "dirty stop: {cleanup:?}"
    );
    ensure!(
        cleanup.closed == live_before_stop,
        "the stop closed {} links, not {}",
        cleanup.closed,
        live_before_stop
    );
    let closed = cleanup.closed;
    drop(retired);
    let fds_after = multi_prefix_fd_count();
    ensure!(
        fds_after == fds_before,
        "the stop leaked descriptors: {fds_before} -> {fds_after}"
    );
    eprintln!(
        "MULTI_DEFAULT_STOP closed={closed} stop_ms={stop_ms} total_ms={}",
        total_start.elapsed().as_millis()
    );
    ensure!(
        total_start.elapsed() < MULTI_PREFIX_TOTAL_BUDGET,
        "the cell overran its finite-time backstop"
    );
    Ok(())
}

#[cfg(feature = "wide-detailed-2112")]
#[cfg(feature = "wide-detailed-2112")]
#[test]
#[ignore = "root-owned BPF lane; real aliased symbol and same-byte distinct-inode Inventory targets"]
fn privileged_task4_inventory_physical_identity_controls() -> Result<()> {
    let budget = InventoryBudget::new(2, 16).map_err(anyhow::Error::msg)?;
    let mut identity = Task4IdentityFixture::build(AdmissionPolicy::Inventory(budget))?;
    task4_identity_fixture_receipt(&identity)?;
    let (original, copy) = identity.take_callers()?;
    let fixture = &identity.fixture;
    let mut evidence = Task4Evidence::new_control(
        "inventory-identity",
        "default",
        fixture,
        crate::EBPF_INVENTORY_OBJECT,
        Some((
            "inventory-physical-identity",
            "complete-identity",
            "alias_equal_bytes_distinct_inode",
            "inventory-global.elf",
        )),
    )?;
    evidence.fd_sample("baseline")?;
    eprintln!("TASK4_PROFILE name=default detailed_slots=512 rv_keys=4096 inventory_budget=2");
    let prepared = PreparedInventory::prepare(Scope::System, budget, AttachBackend::Singles, true)?;
    let usage = prepared.ebpf.map_for_test("USAGE").context("USAGE")?;
    let usage_meta = super::super::inventory_shape("USAGE", usage)?.1.metadata("USAGE")?;
    ensure!(usage_meta.max_entries == 2 && usage_meta.value_size == 8);
    for absent in ["START", "RV_COUNTS", "EVENTS"] {
        ensure!(prepared.ebpf.map_for_test(absent).is_none());
    }
    eprintln!(
        "TASK4_LOADED_OBJECT kind=inventory-global.elf sha256={}",
        task4_hash(crate::EBPF_INVENTORY_OBJECT)
    );
    eprintln!("TASK4_LOADED_MAPS USAGE=2 START=absent RV_COUNTS=absent EVENTS=absent");
    let mut ids = OwnedIds::prepared(&prepared)?;
    let mut active = prepared
        .activate(fixture.targets()?)
        .map_err(|error| anyhow::anyhow!("{error}"))?;
    for mut row in ids.inspect_links(&active.state, 2)? {
        if row["role"] == "entry" {
            row["kernel_perf_availability"] = task4_perf_availability(&row["kernel_perf_detail"])?;
        }
        evidence.link_row(row)?;
    }
    ensure!(ids.links.len() == 4);
    task4_ids_phase("attached", &ids);
    task4_ids_receipt(&ids);
    evidence.fd_sample("post_attach")?;
    let window = || InventoryReadWindow::new(2, Instant::now() + Duration::from_secs(30)).unwrap();
    let zero = active.usage_snapshot(window());
    assert_health(&zero)?;
    ensure!(zero.usage.cells_read == 2 && zero.usage.positive_count == 0);
    evidence.inventory_snapshot("pre_go", &zero)?;
    task4_inventory_usage(&mut evidence, &active.state.prepared.ebpf, "pre_go", 2)?;
    fixture.assert_caller_identity(&original)?;
    identity.assert_copy_caller(&copy)?;
    let mut callers = vec![
        (identity.original_slot, original),
        (identity.copy_slot, copy),
    ];
    callers.sort_by_key(|(slot, _)| *slot);
    for (slot, caller) in &mut callers {
        let object = fixture.plan.slots[*slot as usize].object.0;
        evidence.identity_caller(caller, "pre_go", *slot, object)?;
        // No EXEC lifecycle record is awaited here: these callers were
        // spawned by Task4IdentityFixture::build, before the lifecycle
        // tracepoints were attached, and an exec that predates attach is
        // unobservable on every kernel. Their initial state comes from the
        // scan and pins checked above; post-attach EXEC delivery is covered
        // by the sibling lanes that spawn or exec after attach.
    }
    identity.check_views(1, &[&callers[0].1, &callers[1].1])?;
    for (slot, caller) in &mut callers {
        let object = fixture.plan.slots[*slot as usize].object.0;
        caller.go()?;
        evidence.identity_caller(caller, "after_go", *slot, object)?;
    }
    let usage: Array<_, u64> = Array::try_from(
        active
            .state
            .prepared
            .ebpf
            .map_for_test("USAGE")
            .context("identity USAGE")?,
    )?;
    let mut step_position = 0;
    for (slot, caller) in &mut callers {
        let object = fixture.plan.slots[*slot as usize].object.0;
        let before = usage.get(slot, 0)?;
        ensure!(before == 0);
        caller.call_exact(0, 0)?;
        evidence.identity_caller(caller, "after_go", *slot, object)?;
        let after = usage.get(slot, 0)?;
        ensure!(after == 1);
        evidence.raw_row(serde_json::json!({
            "kind":"usage_step","phase":"after_go","position":step_position,
            "slot":slot,"before":before,"after":after
        }))?;
        step_position += 1;
        if *slot == identity.original_slot {
            caller.call_alias_exact(0)?;
            evidence.identity_caller(caller, "after_go", *slot, object)?;
            let repeat = usage.get(slot, 0)?;
            ensure!(repeat == 1);
            evidence.raw_row(serde_json::json!({
                "kind":"usage_step","phase":"after_go","position":step_position,
                "slot":slot,"before":after,"after":repeat
            }))?;
            step_position += 1;
        }
    }
    ensure!(step_position == 3);
    eprintln!("TASK4_LEDGER phase=after_go physical_ids=2 completed_calls=3 first=0 tail=1");
    let positive = active.usage_snapshot(window());
    assert_health(&positive)?;
    ensure!(
        positive.usage.cells_read == 2
            && positive.usage.positive_count == 2
            && positive.usage.newly_positive == vec![0, 1]
    );
    evidence.inventory_snapshot("after_go", &positive)?;
    task4_inventory_usage(&mut evidence, &active.state.prepared.ebpf, "after_go", 2)?;
    identity.check_views(2, &[&callers[0].1, &callers[1].1])?;
    task4_identity_seal_receipt(&identity)?;
    for (slot, caller) in &mut callers {
        caller.finish()?;
        let object = fixture.plan.slots[*slot as usize].object.0;
        evidence.identity_caller(caller, "terminal", *slot, object)?;
        await_lifecycle(&mut active, caller.child.id(), DISCOVERY_KIND_LEADER_EXIT)?;
    }
    evidence.fd_sample("pre_detach")?;
    let mut retiring = active.begin_stop();
    finish_owned_retirement_inner(&mut retiring, true, Duration::from_secs(60))?;
    let mut retired = retiring
        .try_finish(Instant::now() + Duration::from_secs(60))
        .map_err(|_| anyhow::anyhow!("identity retirement unfinished"))?;
    ensure!(retired.cleanup.closed == 4 && retired.cleanup.failures.is_empty());
    let terminal = retired.usage_snapshot(window());
    assert_health(&terminal)?;
    ensure!(terminal.usage.positive_count == 2 && terminal.usage.newly_positive.is_empty());
    evidence.inventory_snapshot("terminal", &terminal)?;
    task4_inventory_usage(&mut evidence, &retired.state.prepared.ebpf, "terminal", 2)?;
    evidence.raw_row(serde_json::json!({
        "kind":"terminal","phase":"terminal","usage_positive":2,
        "terminal_unsettled":terminal.terminal_unsettled,
        "usage_integrity_failures":terminal.usage_integrity_failures,
        "usage_read_failures":terminal.usage_read_failures,
        "health":format!("{:?}",terminal.health)
    }))?;
    eprintln!(
        "TASK4_RAW_SUMMARY phase=terminal inventory_positive=2 exact_physical_ids=true ordinary_return_maps=absent"
    );
    drop(retired);
    ids.released_with_budget(Duration::from_secs(60))?;
    eprintln!("TASK4_LOSS ring=0 usage=0 owner=0");
    evidence.finish()?;
    eprintln!("TASK4_CLEANUP owned_ids_released=true terminal_unsettled=true");
    Ok(())
}

fn drain_task4_detailed(
    session: &mut crate::attach::Session,
    events: &mut Vec<Event>,
) -> Result<()> {
    let drain = session.event_drain()?;
    for _ in 0..64 {
        let more = drain.poll(Some(256), |event| {
            events.push(event);
            ControlFlow::Continue(())
        });
        ensure!(
            events.len() <= 4_224,
            "unexpected extra Detailed CALL record"
        );
        if !more {
            ensure!(drain.malformed() == 0, "malformed Detailed event");
            return Ok(());
        }
    }
    bail!("Detailed ring did not empty within bounded drain")
}

fn verify_task4_call_sequence(rows: &[(u32, u64)]) -> Result<()> {
    verify_task4_call_sequence_n(rows, 2_112)
}

fn verify_task4_call_sequence_n(rows: &[(u32, u64)], endpoints: usize) -> Result<()> {
    ensure!(
        rows.len() == endpoints * 2,
        "Detailed CALL sequence length differs from owned ledger"
    );
    for (position, &(slot, rv)) in rows.iter().enumerate() {
        let expected = (position / 2) as u32;
        let expected_rv = if position % 2 == 0 { 0 } else { 5 };
        ensure!(
            (slot, rv) == (expected, expected_rv),
            "Detailed completed CALL at position {position} disagrees with independent command/return ledger: slot={slot} rv={rv}, expected slot={expected} rv={expected_rv}"
        );
    }
    Ok(())
}

#[test]
fn task4_detailed_n512_sequence_is_exact() {
    let mut rows: Vec<_> = (0..512).flat_map(|slot| [(slot, 0), (slot, 5)]).collect();
    assert!(verify_task4_call_sequence_n(&rows, 512).is_ok());
    rows.swap(0, 2);
    rows.swap(1, 3);
    assert!(verify_task4_call_sequence_n(&rows, 512).is_err());
}

fn verify_task4_event_identity(
    event: &Event,
    pid: u32,
    image: Option<ImageIdentity>,
) -> Result<ImageIdentity> {
    ensure!(
        event.event_type == event_type::CALL,
        "non-CALL event in owned trace"
    );
    ensure!(
        event.pid_tgid == (u64::from(pid) << 32 | u64::from(pid)),
        "foreign process or worker event in owned trace"
    );
    ensure!(
        event.image.task_cookie != 0,
        "owned event lacks image provenance"
    );
    if let Some(expected) = image {
        ensure!(
            event.image == expected,
            "owned event has stale or changed image identity"
        );
    }
    Ok(event.image)
}

#[test]
fn task4_event_identity_rejects_foreign_traffic_and_stale_image() {
    let mut event = Event {
        event_type: event_type::CALL,
        pid_tgid: (77u64 << 32) | 77,
        image: ImageIdentity {
            task_cookie: 1,
            ..ImageIdentity::default()
        },
        ..Event::default()
    };
    assert!(verify_task4_event_identity(&event, 77, None).is_ok());
    assert!(verify_task4_event_identity(&event, 78, None).is_err());
    event.pid_tgid = (77u64 << 32) | 78;
    assert!(verify_task4_event_identity(&event, 77, None).is_err());
    event.pid_tgid = (77u64 << 32) | 77;
    let old_image = event.image;
    event.image.task_cookie = 2;
    assert!(verify_task4_event_identity(&event, 77, Some(old_image)).is_err());
    event.image.task_cookie = 0;
    assert!(verify_task4_event_identity(&event, 77, None).is_err());
}

#[test]
fn task4_call_sequence_rejects_swapped_physical_cookie_even_with_equal_aggregate_rvs() {
    let mut rows: Vec<_> = (0..2_112).flat_map(|slot| [(slot, 0), (slot, 5)]).collect();
    assert!(verify_task4_call_sequence(&rows).is_ok());
    rows.swap(0, 2);
    rows.swap(1, 3);
    assert!(verify_task4_call_sequence(&rows).is_err());
    let mut rows: Vec<_> = (0..2_112).flat_map(|slot| [(slot, 0), (slot, 5)]).collect();
    rows.pop();
    assert!(verify_task4_call_sequence(&rows).is_err());
    rows.push((2_110, 5));
    assert!(verify_task4_call_sequence(&rows).is_err());
    rows[0] = (2_111, 0);
    assert!(verify_task4_call_sequence(&rows).is_err());
    rows[0] = (0, 5);
    assert!(verify_task4_call_sequence(&rows).is_err());
}

fn assert_task4_detailed_maps(
    session: &crate::attach::Session,
    completed: bool,
    endpoints: u32,
) -> Result<()> {
    let expected = if completed { 2 } else { 0 };
    let stats: PerCpuArray<_, SlotStats> =
        PerCpuArray::try_from(session.ebpf.map_for_test("STATS").context("STATS")?)?;
    for id in 0..endpoints {
        let mut total = SlotStats::ZERO;
        for cpu in stats.get(&id, 0)?.iter() {
            total.entered += cpu.entered;
            total.returned += cpu.returned;
            total.errors += cpu.errors;
        }
        ensure!(
            (total.entered, total.returned, total.errors) == (expected, expected, expected / 2),
            "slot {id} raw STATS mismatch: entered={} returned={} errors={}",
            total.entered,
            total.returned,
            total.errors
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
    let control = owner.get(&0, 0)?;
    ensure!(
        crate::attach::owner_control_fields(control) == [THREAD_OWNER_LIMIT, 0, 0, 0, 0, 0, 0],
        "Detailed owner debt or failure: {control:?}"
    );
    let rvs: PerCpuHashMap<_, RvKey, u64> =
        PerCpuHashMap::try_from(session.ebpf.map_for_test("RV_COUNTS").context("RV_COUNTS")?)?;
    let mut seen = BTreeMap::new();
    for entry in rvs.iter() {
        let (key, counts) = entry?;
        ensure!(
            key.slot < endpoints && key._pad == 0 && [0, 5].contains(&key.rv),
            "foreign or malformed Detailed RV key: slot={} rv={} pad={}",
            key.slot,
            key.rv,
            key._pad
        );
        ensure!(
            seen.insert((key.slot, key.rv), counts.iter().sum::<u64>())
                .is_none(),
            "duplicate Detailed RV key"
        );
    }
    ensure!(
        seen.len() == if completed { 2 * endpoints as usize } else { 0 },
        "Detailed RV key cardinality"
    );
    for id in 0..endpoints {
        for rv in [0, 5] {
            ensure!(
                seen.get(&(id, rv)).copied().unwrap_or(0) == u64::from(completed),
                "missing or doubled raw RV row for slot {id} rv {rv}"
            );
        }
    }
    let evidence: PerCpuArray<_, u64> =
        PerCpuArray::try_from(session.ebpf.map_for_test("EVIDENCE").context("EVIDENCE")?)?;
    for index in 0..EVIDENCE_CELLS {
        ensure!(
            evidence.get(&index, 0)?.iter().sum::<u64>() == 0,
            "Detailed EVIDENCE[{index}] was nonzero"
        );
    }
    ensure!(
        session.counter_snapshot()? == crate::attach::CounterSnapshot::default(),
        "Detailed discovery or identity loss"
    );
    Ok(())
}

fn task4_detailed_rows(
    session: &crate::attach::Session,
    evidence: &mut Task4Evidence,
    endpoints: u32,
) -> Result<()> {
    let stats: PerCpuArray<_, SlotStats> =
        PerCpuArray::try_from(session.ebpf.map_for_test("STATS").context("STATS")?)?;
    for slot in 0..endpoints {
        let mut entered = 0_u64;
        let mut returned = 0_u64;
        let mut errors = 0_u64;
        for cpu in stats.get(&slot, 0)?.iter() {
            entered += cpu.entered;
            returned += cpu.returned;
            errors += cpu.errors;
        }
        evidence.raw_row(serde_json::json!({
            "kind":"stats","phase":"after_go","slot":slot,
            "entered":entered,"returned":returned,"errors":errors,
            "in_flight":entered.saturating_sub(returned)
        }))?;
    }
    let rvs: PerCpuHashMap<_, RvKey, u64> =
        PerCpuHashMap::try_from(session.ebpf.map_for_test("RV_COUNTS").context("RV_COUNTS")?)?;
    let mut rows = BTreeMap::new();
    for entry in rvs.iter() {
        let (key, values) = entry?;
        ensure!(
            rows.insert((key.slot, key.rv), values.iter().sum::<u64>())
                .is_none()
        );
    }
    for ((slot, rv), count) in rows {
        evidence.raw_row(serde_json::json!({
            "kind":"rv","phase":"after_go","slot":slot,"rv":rv,"count":count
        }))?;
    }
    Ok(())
}
