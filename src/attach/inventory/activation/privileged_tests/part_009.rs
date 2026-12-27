
fn inventory_sweep_gate(n: u32, cell: Option<&'static str>) -> Result<()> {
    let repeats = task4_inventory_repeats(n as usize);
    let origin = Instant::now();
    eprintln!(
        "TASK4_PROFILE name={} detailed_slots={} rv_keys={} inventory_budget={n}",
        if cfg!(feature = "wide-detailed-2112") {
            "wide-detailed-2112"
        } else {
            "default"
        },
        p11scope_ebpf_common::MAX_SLOTS,
        p11scope_ebpf_common::RV_ENTRIES
    );
    let mut fixture = OwnedFixture::build_n(false, n)?;
    verify_task4_physical_slots(&fixture.plan.slots, n as usize)?;
    task4_fixture_receipt(&fixture)?;
    let profile = if cfg!(feature = "wide-detailed-2112") {
        "wide-detailed-2112"
    } else {
        "default"
    };
    let mut evidence = Task4Evidence::new_control(
        "inventory",
        profile,
        &fixture,
        crate::EBPF_INVENTORY_OBJECT,
        cell.map(|name| {
            (
                name,
                "complete",
                "single_unique_offsets",
                "inventory-global.elf",
            )
        }),
    )?;
    evidence.fd_sample("baseline")?;
    let targets = fixture.targets()?;
    let budget =
        InventoryBudget::new(u64::from(n), 8 * u64::from(n)).map_err(anyhow::Error::msg)?;
    let prepare_start = Instant::now();
    let prepared = PreparedInventory::prepare(Scope::System, budget, AttachBackend::Singles, true)?;
    let prepare_ms = prepare_start.elapsed().as_millis();
    let usage =
        super::super::inventory_shape("USAGE", prepared.ebpf.map_for_test("USAGE").context("USAGE")?)?.1;
    let usage_meta = usage.metadata("USAGE")?;
    ensure!(
        usage_meta.max_entries == n && usage_meta.value_size == 8,
        "wrong loaded USAGE map"
    );
    for absent in ["START", "RV_COUNTS", "EVENTS"] {
        ensure!(
            prepared.ebpf.map_for_test(absent).is_none(),
            "Inventory loaded {absent}"
        );
    }
    eprintln!(
        "TASK4_LOADED_OBJECT kind=inventory-global.elf sha256={}",
        task4_hash(crate::EBPF_INVENTORY_OBJECT)
    );
    eprintln!("TASK4_LOADED_MAPS USAGE={n} START=absent RV_COUNTS=absent EVENTS=absent");
    let registry_start = Instant::now();
    let mut ids = OwnedIds::prepared(&prepared)?;
    let registry_ms = registry_start.elapsed().as_millis();
    let attach_start = Instant::now();
    let mut active = prepared
        .activate(targets)
        .map_err(|error| anyhow::anyhow!("{error}"))?;
    let attach_ms = attach_start.elapsed().as_millis();
    for mut row in ids.inspect_links(&active.state, n as usize)? {
        if cell.is_some() && row["role"] == "entry" {
            row["kernel_perf_availability"] = task4_perf_availability(&row["kernel_perf_detail"])?;
        }
        evidence.link_row(row)?;
    }
    ensure!(
        ids.links.len() == n as usize + 2,
        "incomplete Inventory link set"
    );
    if cell.is_some() {
        task4_ids_phase("attached", &ids);
    }
    task4_ids_receipt(&ids);
    evidence.fd_sample("post_attach")?;
    eprintln!(
        "TASK4_PHASE prepare_ms={prepare_ms} attach_ms={attach_ms} registry_ms={registry_ms} probes={n}"
    );
    fixture.pins = PinnedObjects::empty();
    let window =
        || InventoryReadWindow::new(n as usize, Instant::now() + Duration::from_secs(60)).unwrap();
    let zero = active.usage_snapshot(window());
    assert_health(&zero)?;
    ensure!(
        zero.usage.cells_read == n as usize && zero.usage.positive_count == 0,
        "Inventory was positive before GO or missed initial cells"
    );
    evidence.inventory_snapshot("pre_go", &zero)?;
    task4_inventory_usage(&mut evidence, &active.state.prepared.ebpf, "pre_go", n)?;
    let mut caller = fixture.spawn_gated()?;
    evidence.caller(&mut caller, "pre_go")?;
    await_lifecycle(&mut active, caller.child.id(), DISCOVERY_KIND_EXEC)?;
    caller.go()?;
    evidence.caller(&mut caller, "after_go")?;
    let usage: Array<_, u64> = Array::try_from(
        active
            .state
            .prepared
            .ebpf
            .map_for_test("USAGE")
            .context("serial Inventory USAGE evidence map")?,
    )?;
    for id in 0..n {
        let before = usage.get(&id, 0)?;
        ensure!(
            before == 0,
            "Inventory USAGE[{id}] positive before its first call"
        );
        caller.call_exact(id, 0)?;
        let after = usage.get(&id, 0)?;
        ensure!(
            after == 1,
            "Inventory USAGE[{id}] did not latch its first call"
        );
        evidence.raw_row(serde_json::json!({
            "kind":"usage_step","phase":"after_go","position":id,
            "slot":id,"before":before,"after":after
        }))?;
        if id % 64 == 63 {
            evidence.caller(&mut caller, "after_go")?;
        }
    }
    evidence.caller(&mut caller, "after_go")?;
    eprintln!(
        "TASK4_LEDGER phase=after_go physical_ids={n} completed_calls={n} first=0 tail={}",
        n - 1
    );
    let positive = active.usage_snapshot(window());
    assert_health(&positive)?;
    ensure!(
        positive.usage.cells_read == n as usize && positive.usage.positive_count == n as usize,
        "Inventory did not read every cell positive"
    );
    ensure!(
        positive.usage.newly_positive == (0..n).collect::<Vec<_>>(),
        "Inventory per-ID set differs from owned workload ledger"
    );
    evidence.inventory_snapshot("after_go", &positive)?;
    task4_inventory_usage(&mut evidence, &active.state.prepared.ebpf, "after_go", n)?;
    eprintln!(
        "TASK4_RAW_MAPS phase=after_go usage_positive={n} exact_ids=0..{}",
        n - 1
    );
    for &id in &repeats {
        caller.call_exact(id, 0)?;
        evidence.caller(&mut caller, "after_repeat")?;
    }
    let repeated = active.usage_snapshot(window());
    assert_health(&repeated)?;
    ensure!(
        repeated.usage.cells_read == n as usize
            && repeated.usage.positive_count == n as usize
            && repeated.usage.newly_positive.is_empty(),
        "Inventory repeated calls changed the latched all-ID set"
    );
    evidence.inventory_snapshot("after_repeat", &repeated)?;
    task4_inventory_usage(
        &mut evidence,
        &active.state.prepared.ebpf,
        "after_repeat",
        n,
    )?;
    eprintln!(
        "TASK4_REPEAT ids={} completed_calls={} newly_positive=0",
        repeats
            .iter()
            .map(u32::to_string)
            .collect::<Vec<_>>()
            .join(","),
        repeats.len()
    );
    caller.finish()?;
    evidence.caller(&mut caller, "after_repeat")?;
    await_lifecycle(&mut active, caller.child.id(), DISCOVERY_KIND_LEADER_EXIT)?;
    evidence.fd_sample("pre_detach")?;
    let stop_start = Instant::now();
    let mut retiring = active.begin_stop();
    // r2 measured 39.236 s / 578 links and 72.265 s / 1026 links.
    // Serial detach therefore projects beyond the old 420 s budget at
    // N=6530. Budget bounded owned work at >2x the measured per-link cost;
    // this is a harness deadline, not a product stop-latency acceptance.
    let stop_budget = Duration::from_millis((u64::from(n) + 2) * 150).max(Duration::from_secs(420));
    eprintln!(
        "TASK4_RETIRE_BUDGET links={} budget_ms={}",
        n + 2,
        stop_budget.as_millis()
    );
    finish_owned_retirement_inner(&mut retiring, true, stop_budget)?;
    let stop_ms = stop_start.elapsed().as_millis();
    let mut retired = retiring
        .try_finish(Instant::now() + Duration::from_secs(60))
        .map_err(|_| anyhow::anyhow!("wide retirement did not finish"))?;
    ensure!(
        retired.cleanup.closed == n as usize + 2 && retired.cleanup.failures.is_empty(),
        "Inventory retirement omitted owned links"
    );
    let terminal = retired.usage_snapshot(window());
    assert_health(&terminal)?;
    ensure!(
        terminal.usage.cells_read == n as usize
            && terminal.usage.positive_count == n as usize
            && terminal.usage.newly_positive.is_empty(),
        "terminal Inventory map/health differs from all-ID positive ledger"
    );
    evidence.inventory_snapshot("terminal", &terminal)?;
    task4_inventory_usage(&mut evidence, &retired.state.prepared.ebpf, "terminal", n)?;
    evidence.raw_row(serde_json::json!({
        "kind":"terminal","phase":"terminal",
        "usage_positive":terminal.usage.positive_count,
        "terminal_unsettled":terminal.terminal_unsettled,
        "usage_integrity_failures":terminal.usage_integrity_failures,
        "usage_read_failures":terminal.usage_read_failures,
        "health":format!("{:?}",terminal.health)
    }))?;
    eprintln!(
        "TASK4_RAW_SUMMARY phase=terminal inventory_positive={n} exact_physical_ids=true ordinary_return_maps=absent"
    );
    drop(retired);
    let release_start = Instant::now();
    ids.released_with_budget(Duration::from_secs(60))?;
    let release_ms = release_start.elapsed().as_millis();
    eprintln!("TASK4_LOSS ring=0 usage=0 owner=0");
    evidence.finish()?;
    eprintln!(
        "TASK4_TIMING links={} prepare_ms={prepare_ms} attach_ms={attach_ms} stop_ms={stop_ms} registry_ms={registry_ms} release_ms={release_ms} elapsed_ms={}",
        n + 2,
        origin.elapsed().as_millis()
    );
    eprintln!("TASK4_CLEANUP owned_ids_released=true terminal_unsettled=true");
    Ok(())
}

#[test]
#[ignore = "root-owned BPF lane; 2112 distinct physical Inventory entry probes and exact all-ID ledger"]
fn privileged_task4_inventory_2112_lp64() -> Result<()> {
    wide_inventory_gate()
}

#[cfg(feature = "wide-detailed-2112")]
macro_rules! inventory_sweep_test {
    ($name:ident, $n:literal, $cell:literal) => {
        #[test]
        #[ignore = "root-owned BPF lane; bounded physical Inventory sweep"]
        fn $name() -> Result<()> {
            inventory_sweep_gate($n, Some($cell))
        }
    };
}
#[cfg(feature = "wide-detailed-2112")]
inventory_sweep_test!(
    privileged_task4_inventory_n511_lp64,
    511,
    "inventory-default-n511"
);
#[cfg(feature = "wide-detailed-2112")]
inventory_sweep_test!(
    privileged_task4_inventory_n512_lp64,
    512,
    "inventory-default-n512"
);
#[cfg(feature = "wide-detailed-2112")]
inventory_sweep_test!(
    privileged_task4_inventory_n513_lp64,
    513,
    "inventory-default-n513"
);
#[cfg(feature = "wide-detailed-2112")]
inventory_sweep_test!(
    privileged_task4_inventory_n2048_lp64,
    2048,
    "inventory-default-n2048"
);
#[cfg(feature = "wide-detailed-2112")]
inventory_sweep_test!(
    privileged_task4_inventory_n2049_lp64,
    2049,
    "inventory-default-n2049"
);
// T7 (finish plan box 6): live coverage at 576/1024 and the 8192
// within-budget boundary below, which covers every size between. Inventory
// N is profile-independent, so these run on the default profile only. Each
// cell calls every admitted ID and requires the exact all-ID positive set;
// the controller checks the FD/link preflight (ordinary T7 math test) first.
#[cfg(feature = "wide-detailed-2112")]
inventory_sweep_test!(privileged_t7_inventory_n576_lp64, 576, "inventory-t7-n576");
#[cfg(feature = "wide-detailed-2112")]
inventory_sweep_test!(
    privileged_t7_inventory_n1024_lp64,
    1024,
    "inventory-t7-n1024"
);
/// An envelope refusal means nothing at this size was attached or called, so
/// it fails the cell unless the runner says its host is meant to refuse.
#[cfg(feature = "wide-detailed-2112")]
fn envelope_refusal(cell: &str, n: u32, phase: &str, verdict: &str) -> Result<()> {
    eprintln!("T7_ENVELOPE_REFUSAL cell={cell} n={n} phase={phase} verdict=\"{verdict}\"");
    ensure!(
        std::env::var_os("P11SCOPE_T7_ACCEPT_REFUSAL").is_some_and(|value| value == "1"),
        "{cell}: the {n} endpoints were never covered ({phase}: {verdict}); only a run \
         that sets P11SCOPE_T7_ACCEPT_REFUSAL=1 accepts that"
    );
    Ok(())
}

/// T7 L-T7-5 boundary cell: the sweep plus an explicit out-of-envelope
/// refusal branch. The preflight gate samples live FD occupancy against
/// `RLIMIT_NOFILE` before attaching; the post-failure classifier converts an
/// FD-exhaustion failure into the same refusal verdict. Both emit
/// `T7_ENVELOPE_REFUSAL`, which [`envelope_refusal`] judges. Any other error
/// still fails.
#[cfg(feature = "wide-detailed-2112")]
fn t7_boundary_cell_gate(n: u32, cell: &'static str) -> Result<()> {
    // Session start raises the soft limit to the hard one: judge the limit
    // the attach will really have, not a shell's soft 1024.
    let _ = crate::fd_budget::raise_nofile_soft_to_hard();
    let open_fds = std::fs::read_dir("/proc/self/fd")?
        .collect::<std::io::Result<Vec<_>>>()?
        .len() as u64;
    let mut limit: libc::rlimit = unsafe { std::mem::zeroed() };
    // SAFETY: getrlimit writes a complete rlimit value to valid storage.
    ensure!(unsafe { libc::getrlimit(libc::RLIMIT_NOFILE, &mut limit) } == 0);
    if let Err(verdict) =
        crate::capacity::t7_boundary_preflight(u64::from(n), limit.rlim_cur, open_fds)
    {
        return envelope_refusal(cell, n, "preflight", &verdict.to_string());
    }
    match inventory_sweep_gate(n, Some(cell)) {
        Ok(()) => Ok(()),
        Err(error) => {
            let message = format!("{error:?}");
            if crate::capacity::t7_is_envelope_exhaustion(&message) {
                envelope_refusal(cell, n, "post_failure_classification", &message)
            } else {
                Err(error)
            }
        }
    }
}

#[cfg(feature = "wide-detailed-2112")]
#[test]
#[ignore = "root-owned BPF lane; bounded physical Inventory sweep with envelope refusal branch"]
fn privileged_t7_inventory_n8192_boundary_lp64() -> Result<()> {
    t7_boundary_cell_gate(8192, "inventory-t7-n8192-boundary")
}

/// N+1 inventory refusal on Multi (V5-20 scale cell): a real 8,193-endpoint
/// system population — one 8,192-endpoint provider plus one 1-endpoint
/// provider, both owned binaries with real symbols at distinct executable
/// offsets — lowers through the production Shared-scope Inventory merge at
/// the 8,192 policy budget. The merge admits the first provider whole and
/// refuses the second whole with the named over-budget reason; the capture
/// facade then attaches exactly the admitted 8,192 across uprobe-multi
/// groups that partition the prefix, every one fires, the refused endpoint
/// leaves no witness, and the stop releases every link and map.
/// Profile-independent (Inventory N), so unlike the T7 sweep cells this
/// runs on both profiles.
#[test]
#[ignore = "root-owned BPF lane; 8193-endpoint Multi population refuses the 8193rd whole and keeps the 8192 prefix"]
fn privileged_inventory_multi_n8193_refuses_lp64() -> Result<()> {
    inventory_multi_prefix_case(true)
}

/// Healthy twin of the N+1 cell: the same 8,192 endpoints on Multi with no
/// over-budget module — nothing refused, every endpoint admitted and
/// attached, all 8,192 entries witnessed, clean stop. The T7 n8192 sweep
/// cell runs Singles through the global flavor and carries an
/// envelope-refusal branch, so it asserts none of these Multi
/// capture-facade facts.
#[test]
#[ignore = "root-owned BPF lane; 8192-endpoint Multi population admits every endpoint with no refusal"]
fn privileged_inventory_multi_n8192_prefix_lp64() -> Result<()> {
    inventory_multi_prefix_case(false)
}

/// The 8,192 Inventory policy budget both prefix cells run under: the real,
/// tested system-scale limit (`MAX_INVENTORY_ENDPOINT_LIMIT`), never a
/// lowered stand-in.
const MULTI_PREFIX_BUDGET: u64 = 8192;

/// Caller-pair budget for the prefix cells. Witness rows are per
/// (caller image, object) pair — one caller on one provider object is one
/// row — so the expected population is 1-2 rows. The budget stays loose at
/// 8,192 on purpose: a tight budget would refuse a wrongly attached
/// provider B's row with PairInsertFailure, and the B-absence proof below
/// would pass by incapacity instead of by non-arrival.
const MULTI_PREFIX_PAIRS: u64 = 8192;

/// Backstop for the whole cell: every phase already carries its own
/// deadline (extend/read windows, bounded read loop, bounded stop, 5 s
/// caller line reads), so this only catches a hung phase, never a slow one.
const MULTI_PREFIX_TOTAL_BUDGET: Duration = Duration::from_secs(1800);

/// A prefix-cell population: the owned fixtures (kept alive: their
/// tempdirs own the binaries the pins and links point at), the lowering
/// pins, the merged plan, and the absorbed attach set with its outcome.
struct MultiPrefixPopulation {
    a: OwnedFixture,
    b: Option<OwnedFixture>,
    #[expect(dead_code, reason = "held for the life of the fixture")]
    pins: PinnedObjects,
    #[expect(dead_code, reason = "held for the life of the fixture")]
    plan: AttachPlan,
    set: InventoryAttachSet,
    outcome: AbsorbOutcome,
}

fn multi_prefix_fd_count() -> usize {
    std::fs::read_dir("/proc/self/fd").map_or(0, Iterator::count)
}

/// Reads until one full CALLER_USE sweep completes: clean health, no
/// integrity row, no read failure, no unrecorded row, no sweep gap.
fn multi_prefix_read_sweep(
    capture: &mut InventoryCapture,
) -> Result<(Vec<WitnessRow>, WitnessBatch)> {
    let mut rows = Vec::new();
    for _ in 0..64 {
        let batch = capture.read_witnesses(
            ReadWindow::new(16_384, Instant::now() + Duration::from_secs(120)).unwrap(),
        );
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
        ensure!(
            batch.health_regression.is_none(),
            "{:?}",
            batch.health_regression
        );
        ensure!(
            batch.unrecorded_rows == 0 && !batch.sweep_gaps,
            "sweep dropped rows: {batch:?}"
        );
        rows.extend(batch.rows.iter().cloned());
        if batch.sweep_completed {
            return Ok((rows, batch));
        }
    }
    bail!("no CALLER_USE sweep completed in 64 quanta")
}

/// Bounded stop: service lifecycle records while retirement runs, then
/// take the retired capture. Past 60 s this fails, never hangs.
fn multi_prefix_stop(capture: InventoryCapture) -> Result<RetiredCapture> {
    let mut retiring = capture.begin_stop();
    let deadline = Instant::now() + Duration::from_secs(60);
    loop {
        let window = ReadWindow::new(16_384, Instant::now() + Duration::from_secs(120)).unwrap();
        let service = retiring.service_discovery(window);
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

/// Builds the real population (8,192 owned endpoints, plus one more owned
/// endpoint when `with_over_budget`), lowers it through the production
/// Shared-scope Inventory merge at the 8,192 budget, and absorbs it into a
/// fresh attach set. Asserts the admission contract: with the extra module
/// the plan holds exactly 8,192 slots and refuses the 1-endpoint module
/// whole with the exact named reason; without it nothing is refused.
fn multi_prefix_population(with_over_budget: bool) -> Result<MultiPrefixPopulation> {
    let fixture_start = Instant::now();
    let a = OwnedFixture::build_n(false, 8192)?;
    ensure!(
        a.plan.slots.len() == 8192,
        "fixture A carries {} endpoints, not 8192",
        a.plan.slots.len()
    );
    let b = with_over_budget
        .then(|| OwnedFixture::build_n(false, 1))
        .transpose()?;
    if let Some(b) = &b {
        ensure!(
            b.plan.slots.len() == 1,
            "fixture B carries {} endpoints, not 1",
            b.plan.slots.len()
        );
    }
    eprintln!(
        "MULTI_PREFIX_FIXTURE endpoints={} ms={}",
        8192 + usize::from(with_over_budget),
        fixture_start.elapsed().as_millis()
    );
    let mut files = vec![(a.path.as_path(), a.expected_sha256.as_str())];
    if let Some(b) = &b {
        files.push((b.path.as_path(), b.expected_sha256.as_str()));
    }
    let pins = inventory_fx::pass_pins(&files);
    // The production lowering shape: Shared scope, scan evidence only. A is
    // corroborated the way a real --system provider is — its scan decoded
    // an exact-standard interface triple naming its table — so the GT-5
    // value order admits it before the heuristic 1-endpoint module,
    // deterministically (AdmissionClass order, not inode order).
    let mut modules = Vec::new();
    let a_offsets: Vec<u64> = a.plan.slots.iter().map(|slot| slot.file_offset).collect();
    let mut a_module = inventory_fx::module(&pins, &a.path, &a_offsets);
    a_module.scanned.interfaces.push(ScannedInterface {
        index: 0,
        name_class: "exact_standard",
        name_lossy: None,
        name_private: None,
        flags: 0,
        table: Some(0),
    });
    modules.push(a_module);
    if let Some(b) = &b {
        let b_offsets: Vec<u64> = b.plan.slots.iter().map(|slot| slot.file_offset).collect();
        modules.push(inventory_fx::module(&pins, &b.path, &b_offsets));
    }
    let budget = InventoryBudget::new(MULTI_PREFIX_BUDGET, 8 * MULTI_PREFIX_BUDGET)
        .map_err(anyhow::Error::msg)?;
    let plan_start = Instant::now();
    let plan = crate::plan::build_from_sources_for_policy_scoped(
        &modules,
        &[],
        &pins,
        AdmissionPolicy::Inventory(budget),
        AdmissionScope::Shared,
    );
    ensure!(
        plan.slots.len() == 8192,
        "the merge admitted {} slots, not the 8192 prefix",
        plan.slots.len()
    );
    ensure!(
        plan.modules.len() == 1 && plan.modules[0].path == a.path.to_str().unwrap(),
        "the merge admitted {:?}, not provider A whole",
        plan.modules
            .iter()
            .map(|module| &module.path)
            .collect::<Vec<_>>()
    );
    ensure!(
        plan.slots
            .iter()
            .all(|slot| slot.semantics == SlotSemantics::COUNT_ONLY),
        "Inventory admits count-only"
    );
    let mut set = InventoryAttachSet::new(budget);
    let outcome = set.absorb(&plan, &pins);
    ensure!(
        outcome.delta.endpoints.len() == 8192 && set.len() == 8192,
        "the attach set holds {} endpoints, not the 8192 prefix",
        set.len()
    );
    ensure!(
        outcome.gaps.is_empty(),
        "refusals live in module verdicts, not gaps: {:?}",
        outcome.gaps
    );
    let verdict_of = |sha256: &str| {
        outcome
            .verdicts
            .iter()
            .find(|(key, _)| key.sha256 == sha256)
            .map(|(_, verdict)| verdict)
    };
    match verdict_of(&a.expected_sha256) {
        Some(AttachVerdict::Admitted { endpoints, reasons }) => {
            ensure!(
                *endpoints == 8192 && reasons.is_empty(),
                "provider A verdict is not a clean 8192 admission: {endpoints} endpoints, {reasons:?}"
            );
        }
        other => bail!("provider A has no clean admission verdict: {other:?}"),
    }
    if let Some(b) = &b {
        ensure!(
            plan.modules_skipped.len() == 1,
            "the merge skipped {:?}, not exactly the 1-endpoint module",
            plan.modules_skipped
        );
        let skipped = &plan.modules_skipped[0];
        ensure!(
            skipped.subject == b.path.to_str().unwrap(),
            "the refused module is {}, not provider B",
            skipped.subject
        );
        // The named over-budget reason the user sees: the Shared-scope
        // whole-module refusal (plan::CapacityRefusal), verbatim. It flows
        // into inventory JSON `modules[].admission.reasons[]` and profile
        // JSON `evidence.modules_skipped[].reason`, with the text surfaces
        // reading the refusal state and counts beside it.
        let expected_reason = format!(
            "module needs 1 more; only 8192 attach slots are available; 8192 are in use \
             (8192 active, 0 retired; held by {} 8192); 2048 are reserved for providers \
             with a corroborated function table - refusing to attach a prefix; to \
             capture one provider, name it with --module <path>; to free slots, exclude \
             an unneeded module with --exclude-module <name>",
            a.path.to_str().unwrap(),
        );
        ensure!(
            skipped.reason == expected_reason,
            "wrong over-budget reason:\n got: {}\nwant: {}",
            skipped.reason,
            expected_reason
        );
        ensure!(
            !crate::plan::is_growth_omission(&skipped.reason),
            "a refused-whole module is not a growth omission"
        );
        ensure!(
            crate::plan::whole_refusal_needed_count(&skipped.reason) == Some(1),
            "the whole-refusal count does not parse as 1"
        );
        // The reason survives both user surfaces: no control byte can break
        // a text line, and it JSON-round-trips byte-exact.
        ensure!(
            skipped
                .reason
                .bytes()
                .all(|byte| byte >= 0x20 || byte == b'\n' || byte == b'\t'),
            "the reason carries a control byte that breaks text rendering"
        );
        let json = serde_json::to_value(&skipped.reason).unwrap();
        ensure!(
            json.as_str() == Some(skipped.reason.as_str()),
            "the reason does not JSON-round-trip"
        );
        match verdict_of(&b.expected_sha256) {
            Some(AttachVerdict::Refused { reason }) => {
                ensure!(
                    *reason == expected_reason,
                    "the attach-set verdict does not carry the named reason: {reason}"
                );
            }
            other => bail!("provider B has no refusal verdict: {other:?}"),
        }
    } else {
        ensure!(
            plan.modules_skipped.is_empty(),
            "the healthy twin refused {:?}",
            plan.modules_skipped
        );
        ensure!(
            outcome.verdicts.len() == 1,
            "the healthy twin judged {:?}",
            outcome.verdicts.keys().collect::<Vec<_>>()
        );
    }
    eprintln!(
        "MULTI_PREFIX_PLAN slots=8192 skipped={} ms={}",
        plan.modules_skipped.len(),
        plan_start.elapsed().as_millis()
    );
    Ok(MultiPrefixPopulation {
        a,
        b,
        pins,
        plan,
        set,
        outcome,
    })
}
