
/// Validate the small probe's actual dispositions independently of its progress
/// predicates: 32 genuinely distinct pairs, each advancing one unit per
/// round on its own A module, with exactly `k` fenced pairs withholding
/// round 2.
fn check_startup_probe_records(
    records: &[serde_json::Value],
    public_counts: &[u64],
    pid: u32,
    modules: &BTreeSet<String>,
    calls: &[(u64, u64)],
    k: u64,
) -> Result<serde_json::Value> {
    ensure!(calls.len() == 3);
    ensure!(
        modules.len() == TARGETS as usize,
        "probe needs all32 A module ids, got {}",
        modules.len()
    );
    ensure!(
        public_counts.len() == TARGETS as usize,
        "probe needs all32 public A counts, got {}",
        public_counts.len()
    );
    ensure!(
        k == 0 || k == TARGETS,
        "probe disposition is all pairs or none: k={k}"
    );
    let header = records.first().context("startup diagnostics header")?;
    let footer = records.last().context("startup diagnostics footer")?;
    ensure!(
        header["kind"] == "header"
            && header["scope"] == "pid"
            && header["mode"] == "native"
            && header["pid_filter"] == pid
    );
    ensure!(
        header["limits"]["ordinary_records"] == 24576
            && header["limits"]["exceptional_records"] == 8192
    );
    ensure!(
        footer["kind"] == "footer"
            && footer["diagnostics_complete"] == true
            && footer["counter_overflow"] == false
            && footer["sequence_exhausted"] == false
            && footer["oversized_records"] == 0
            && footer["records_written"] == records.len() as u64 - 2
    );
    let kinds = footer["kinds"]
        .as_array()
        .context("startup kind counters")?;
    ensure!(
        kinds.len() == 5
            && kinds
                .iter()
                .all(|kind| kind["evicted"] == 0 && kind["filtered"] == 0 && kind["omitted"] == 0)
    );
    let names = [
        "count_observation",
        "ownership_transition",
        "count_decision",
        "publication",
        "capture_health",
    ];
    let mut observed = [0u64; 5];
    let mut previous = 0;
    for row in &records[1..records.len() - 1] {
        let index = names
            .iter()
            .position(|name| row["kind"] == *name)
            .context("unknown short-probe record kind")?;
        observed[index] += 1;
        let sequence = row["seq"].as_u64().context("probe record sequence")?;
        ensure!(sequence > previous);
        previous = sequence;
    }
    for (kind, retained) in kinds.iter().zip(observed) {
        let keys: BTreeSet<_> = kind
            .as_object()
            .context("probe kind counters object")?
            .keys()
            .map(String::as_str)
            .collect();
        ensure!(keys == BTreeSet::from(["produced", "retained", "evicted", "filtered", "omitted"]));
        ensure!(
            kind["retained"] == retained && kind["produced"] == retained,
            "short-probe footer must reconcile to each actual kind"
        );
    }
    let observations: Vec<_> = records
        .iter()
        .filter(|row| {
            row["kind"] == "count_observation" && row["absolute"].as_u64().is_some_and(|n| n > 0)
        })
        .collect();
    ensure!(
        observations.len() == 96,
        "probe needs exactly three changing native observations per pair"
    );
    let mut by_pair: BTreeMap<String, BTreeMap<u64, &serde_json::Value>> = BTreeMap::new();
    for row in &observations {
        ensure!(row["pid"] == pid);
        let pair = row["pair"].as_str().context("probe pair")?.to_owned();
        let absolute = row["absolute"].as_u64().context("probe absolute")?;
        ensure!(
            by_pair
                .entry(pair)
                .or_default()
                .insert(absolute, row)
                .is_none(),
            "duplicate changing observation for one pair and absolute"
        );
    }
    ensure!(by_pair.len() == 32, "probe needs exactly32 physical pairs");
    let mut seq_by_pair_absolute = BTreeMap::new();
    for (pair, absolutes) in &by_pair {
        ensure!(
            absolutes.keys().copied().collect::<Vec<_>>() == vec![1, 2, 3],
            "pair {pair} needs exactly absolutes 1, 2, 3"
        );
        for (absolute, row) in absolutes {
            let index = (*absolute - 1) as usize;
            let pre = row["pre"].as_u64().context("actual read PRE")?;
            let post = row["post"].as_u64().context("actual read POST")?;
            ensure!(
                calls[index].1 <= pre && pre <= post,
                "the quiescent native round must finish before the actual read PRE"
            );
            if index + 1 < calls.len() {
                ensure!(
                    post < calls[index + 1].0,
                    "next issued round must follow actual prior read"
                );
            }
            seq_by_pair_absolute.insert(
                (pair.clone(), *absolute),
                row["seq"].as_u64().context("probe observation seq")?,
            );
        }
    }
    let pairs: BTreeSet<_> = records
        .iter()
        .filter_map(|row| row["pair"].as_str())
        .collect();
    ensure!(
        pairs == by_pair.keys().map(String::as_str).collect::<BTreeSet<_>>(),
        "every diagnostic pair must be one of the32 observed physical pairs"
    );
    let placed = |pair: &str, absolute: u64, base: u64| -> Vec<&serde_json::Value> {
        records
            .iter()
            .filter(|row| {
                row["kind"] == "publication"
                    && row["decision"] == "placed"
                    && row["pair"] == pair
                    && row["module_id"]
                        .as_str()
                        .is_some_and(|module| modules.contains(module))
                    && row["absolute"] == absolute
                    && row["base"] == base
                    && row["staged"] == 1
                    && row["reason"] == "sole_owner"
                    && row["observation_ref"]["seq"]
                        == seq_by_pair_absolute[&(pair.to_owned(), absolute)]
                    && row["observation_ref"]["status"] == "retained"
            })
            .collect()
    };
    // Exact pair/module correspondence: each pair's publications sit on
    // exactly one A module, and the 32 pairs span all 32 A modules.
    let mut pair_modules: BTreeMap<&str, BTreeSet<&str>> = BTreeMap::new();
    for row in records.iter().filter(|row| {
        row["kind"] == "publication"
            && row["decision"] == "placed"
            && row["module_id"]
                .as_str()
                .is_some_and(|module| modules.contains(module))
    }) {
        let pair = row["pair"].as_str().context("probe publication pair")?;
        let module = row["module_id"]
            .as_str()
            .context("probe publication module")?;
        pair_modules.entry(pair).or_default().insert(module);
    }
    ensure!(
        pair_modules.len() == TARGETS as usize && pair_modules.values().all(|ids| ids.len() == 1),
        "each probe pair publishes on exactly one A module: {pair_modules:?}"
    );
    let used: BTreeSet<&str> = pair_modules.values().flatten().copied().collect();
    ensure!(
        used == modules.iter().map(String::as_str).collect::<BTreeSet<_>>(),
        "probe pairs must span all32 A modules exactly once"
    );
    for pair in pairs.iter() {
        ensure!(
            placed(pair, 1, 0).len() == 1,
            "first unit must remain actual published history on {pair}"
        );
    }
    // Only the startup-fence disposition counts toward k: shutdown-frozen
    // third units (withheld/capture_stopped) are stop residue, asserted
    // absent below, never fence evidence.
    let fences: Vec<_> = records
        .iter()
        .filter(|row| {
            row["kind"] == "count_decision"
                && row["decision"] == "withheld"
                && row["reason"] == "awaiting_fence"
        })
        .collect();
    ensure!(
        fences.len() as u64 == k,
        "probe needs exactly the k validated startup fences"
    );
    let fenced_pairs: BTreeSet<_> = fences
        .iter()
        .filter_map(|row| row["pair"].as_str())
        .collect();
    ensure!(
        fenced_pairs.len() as u64 == k,
        "startup fences must sit on distinct pairs"
    );
    for fence in &fences {
        let pair = fence["pair"].as_str().context("fence pair")?;
        ensure!(
            fence["reason"] == "awaiting_fence"
                && fence["after"] == 1
                && fence["through"] == 2
                && fence["absolute"] == 2
                && fence["observation_ref"]["seq"] == seq_by_pair_absolute[&(pair.to_owned(), 2)]
                && fence["observation_ref"]["status"] == "retained",
            "the second unit requires an explicit actual startup fence disposition on {pair}"
        );
        ensure!(
            placed(pair, 2, 1).is_empty(),
            "withheld second round cannot also be placed on {pair}"
        );
        let recovered = placed(pair, 3, 2);
        ensure!(
            recovered.len() == 1,
            "fenced {pair} must recover its third unit"
        );
        ensure!(
            recovered[0]["baseline_pre"] == by_pair[pair][&2]["pre"]
                && recovered[0]["baseline_post"] == by_pair[pair][&2]["post"],
            "recovery must retain the genuine second-read fence window on {pair}"
        );
    }
    // Ordinary growth commits through the shared two-shape rule: unit 1
    // resolves the pending queue to per-pair `placed`, while confirmed-Bound
    // units stage `sole_owner` and commit via null-pair registry summaries.
    // The rule is owned by `check_a_count_lineage`; this probe only supplies
    // the declared three-round schedule and the caller derived from the typed
    // records. The fenced disposition keeps its pending-queue recovery shape.
    if k == 0 {
        // Pair/module correspondence needs no restating here: the placed
        // check above already spans all 32 pairs over all 32 A modules, and
        // the lineage call below keeps each module on its own pair.
        let by_seq: BTreeMap<u64, &serde_json::Value> = records
            .iter()
            .filter_map(|row| row["seq"].as_u64().map(|seq| (seq, row)))
            .collect();
        let mut callers = BTreeSet::new();
        for row in records.iter().filter(|row| {
            row["kind"] == "count_decision"
                && row["decision"] == "staged"
                && row["module_id"]
                    .as_str()
                    .is_some_and(|module| modules.contains(module))
        }) {
            callers.insert(row["caller"].as_str().context("ordinary staged caller")?);
        }
        ensure!(
            callers.len() == 1,
            "ordinary growth needs one typed caller, got {callers:?}"
        );
        let caller = callers.into_iter().next().context("ordinary caller")?;
        let issued = [1u64, 2, 3];
        let milestones = [
            (1u64, expected_a(1, 0)),
            (2, expected_a(2, 0)),
            (3, expected_a(3, 0)),
        ];
        for module in modules {
            check_a_count_lineage(records, &by_seq, caller, module, &issued, &milestones)?;
        }
    }
    let frozen: Vec<_> = records
        .iter()
        .filter(|row| {
            row["kind"] == "count_decision" && row["decision"] == "withheld" && row["absolute"] == 3
        })
        .collect();
    ensure!(
        frozen.is_empty(),
        "stop incomplete: {} third units still withheld at stop",
        frozen.len()
    );
    // Terminal projection per path: ordinary edges read 3 (unit 1 placed
    // from the pending queue plus confirmed-Bound staged growth for units 2-3
    // committed via registry summaries); fenced edges read 2 (units 1 and 3
    // placed, unit 2 permanently withheld by the startup fence). There is no
    // drain: each pair's growth installs on its own edge only, so no later
    // publication carries one pair's edge past another's installs.
    let terminal = if k == 0 { 3 } else { 2 };
    ensure!(
        public_counts.iter().all(|count| *count == terminal),
        "only the exact terminal probe projection ({terminal} on every edge) is qualified"
    );
    let path = if k == 0 { "ordinary" } else { "startup_fence" };
    Ok(
        serde_json::json!({"path":path,"physical_pairs":32,"calls":96,
        "published":terminal,"withheld":k,"fenced_pairs":k,
        "observations":observations,"fences":fences}),
    )
}

/// Short actual native control before any revised long wrap schedule. The two
/// accepted paths are distinguished by real dispositions, never by elapsed sleep.
/// Terminals are per-path (ordinary 3, fenced 2 on every edge): the milestone
/// gate already waits for all 32 unanimous edges, so round 3 validated is
/// terminal — no drain follows.
#[test]
#[ignore = "root-owned BPF lane; source-matched prebuilt3-round probe, bounded90s"]
fn privileged_native_lane_pid_diagnostics_three_round_startup_probe_lp64() -> Result<()> {
    let mut workload = WrapWorkload::spawn_profile(true)?;
    workload.check_providers('A')?;
    workload.check_commons()?;
    let pid = workload.process.pid();
    let events = workload.dir.path().join("probe-events.jsonl");
    let diagnostics = workload.dir.path().join("probe-diagnostics.jsonl");
    let started = Instant::now();
    let state = Cell::new(0u8);
    let fence_k = Cell::new(0u64);
    let first_mapping = Cell::new(0u64);
    let view = RefCell::new(PassView::default());
    let failure = RefCell::new(None::<anyhow::Error>);
    let gate = RefCell::new(StartupGate::new());
    let stop = || {
        let advance = || -> Result<bool> {
            if failure.borrow().is_some() {
                return Ok(true);
            }
            if started.elapsed() >= Duration::from_secs(90) {
                let view = view.borrow();
                let caller = view.caller_id.clone().unwrap_or_default();
                bail!(
                    "startup probe exceeded90s at phase{} A={:?} k_now={} gate_traj={:?}",
                    state.get(),
                    PassView::side_summary(&view.a),
                    startup_fence_repeats(&view.evidence, &caller),
                    gate.borrow().trajectory,
                );
            }
            if state.get() == 5 {
                return Ok(true);
            }
            let mut view = view.borrow_mut();
            if !view.refresh(&events, pid)? {
                return Ok(false);
            }
            let caller = view.caller_id.clone().unwrap_or_default();
            match state.get() {
                0 if PassView::side_armed(&view.a) => {
                    workload.command("ready", "ready", 0)?;
                    workload.command("count", "a-done", 1)?;
                    state.set(1);
                }
                awaiting @ 1..=3 => {
                    let round = u64::from(awaiting);
                    let Some(counts) = view.a_counts() else {
                        return Ok(false);
                    };
                    let k_now = startup_fence_repeats(&view.evidence, &caller);
                    let prev = if round == 1 {
                        0
                    } else {
                        expected_a(round - 1, fence_k.get())
                    };
                    let ready = if round == 2 {
                        let stale =
                            counts.iter().all(|count| *count == prev) && k_now == fence_k.get();
                        !stale
                            && startup_round_ready(&gate, round, &counts, &view.evidence, &caller)?
                    } else {
                        let target = expected_a(round, fence_k.get());
                        if !counts.iter().all(|count| *count == target) {
                            ensure!(
                                counts
                                    .iter()
                                    .all(|count| *count == prev || *count == target),
                                "probe A edge left the issued rounds at round-{round}: {counts:?}"
                            );
                            if round == 1 {
                                ensure!(k_now == 0, "probe round 1 fenced: k_now={k_now}");
                            } else {
                                ensure!(
                                    k_now == fence_k.get(),
                                    "probe disposition changed mid-run: k_now={k_now}"
                                );
                            }
                            return Ok(false);
                        }
                        true
                    };
                    if ready {
                        let prior = if round == 1 {
                            None
                        } else {
                            Some(fence_k.get())
                        };
                        let k =
                            check_startup_round(round, &counts, &view.evidence, &caller, prior)?;
                        fence_k.set(k);
                        if round == 1 {
                            first_mapping.set(
                                view.a
                                    .get(&0)
                                    .and_then(|edge| edge["mapping"]["last_seen_ns"].as_u64())
                                    .context("first published mapping clock")?,
                            );
                        }
                        eprintln!(
                            "G21_STARTUP_PROBE_ROUND round={round} A={} k={k} caller={caller}",
                            counts[0]
                        );
                        if round < 3 {
                            workload.command("count", "a-done", round + 1)?;
                            state.set(awaiting + 1);
                        } else {
                            // Round 3 validated on all 32 unanimous edges is
                            // terminal (ordinary 3, fenced 2): the milestone
                            // gate already waited out every pair's installs.
                            state.set(5);
                        }
                    }
                }
                _ => {}
            }
            Ok(state.get() == 5)
        };
        match advance() {
            Ok(done) => done,
            Err(error) => {
                if failure.borrow().is_none() {
                    *failure.borrow_mut() = Some(error);
                }
                true
            }
        }
    };
    let mut stdout = Vec::new();
    let code = run_with_terminal_diagnostics(
        InspectScope::Pid(pid),
        &[],
        &HookRegistry::builtin(),
        true,
        None,
        None,
        Some(Duration::from_secs(90)),
        None,
        false,
        Some(&events),
        None,
        None,
        None,
        CaptureMode::Native,
        crate::attach::BackendSelection::Auto,
        None,
        &stop,
        &|| false,
        false,
        &mut WriterStdout(&mut stdout),
        &DashboardIo::stdio(),
        DiagnosticRequest {
            path: Some(&diagnostics),
            pid_filter: Some(pid),
            second_signal: &|| false,
        },
        None,
    )?;
    if let Some(error) = failure.into_inner() {
        return Err(error);
    }
    ensure!(
        code == 0 && state.get() == 5,
        "short probe failed without complete actual milestones"
    );
    workload.command("stop", "done", 0)?;
    ensure!(workload.process.child.wait()?.success());
    check_native_schedule(&workload, &[("a", 3)])?;
    let ledger = jsonl_records(&workload.dir.path().join("calls.jsonl"))?;
    let mut intervals = Vec::new();
    for round in 1..=3 {
        let calls: Vec<_> = ledger
            .iter()
            .filter(|row| row["kind"] == "call" && row["phase"] == "a" && row["round"] == round)
            .collect();
        ensure!(calls.len() == 32);
        intervals.push((
            calls[0]["before_call_ns"].as_u64().context("first entry")?,
            calls[31]["after_return_ns"]
                .as_u64()
                .context("last return")?,
        ));
    }
    let document: serde_json::Value = serde_json::from_slice(&stdout)?;
    let observation = &document["observation"];
    ensure!(
        observation["lane"] == "native"
            && observation["retirement"] == "closed"
            && observation["settlement"] == "unsettled"
            && !ab_lifecycle_loss_detected(&document)
    );
    for field in ["ring_loss", "malformed", "failed_quanta"] {
        ensure!(observation["lifecycle"][field] == 0);
    }
    ensure!(observation["native_witnesses"]["integrity"] == 0);
    let edges = doc_edges(&document, pid);
    if edges.len() != TARGETS as usize
        || edges
            .iter()
            .any(|edge| edge["mapping"]["state"] != "mapped")
    {
        // The private fixture directory is removed on return. Keep bounded
        // actual output in the failing test log before rejecting its shape;
        // these diagnostics never replace the acceptance predicate below.
        let mut diagnostic_bytes = Vec::new();
        std::fs::File::open(&diagnostics)?
            .take(128 * 1024 + 1)
            .read_to_end(&mut diagnostic_bytes)?;
        eprintln!(
            "G21_STARTUP_PROBE_REJECTED cadence_ms={} elapsed_ms={} phase={} k={} first_public_mapping_last_seen_ns={} intervals={intervals:?} document_bytes={} diagnostics_bytes={}",
            inventory_test_poll_interval().as_millis(),
            started.elapsed().as_millis(),
            state.get(),
            fence_k.get(),
            first_mapping.get(),
            stdout.len(),
            diagnostic_bytes.len(),
        );
        if stdout.len() <= 128 * 1024 {
            eprintln!("G21_STARTUP_PROBE_ACTUAL_DOCUMENT={document}");
        }
        if diagnostic_bytes.len() <= 128 * 1024 {
            eprintln!(
                "G21_STARTUP_PROBE_ACTUAL_DIAGNOSTICS={}",
                std::str::from_utf8(&diagnostic_bytes)?
            );
        }
    }
    ensure!(
        edges.len() == TARGETS as usize
            && edges
                .iter()
                .all(|edge| edge["mapping"]["state"] == "mapped"),
        "actual final caller edge shape differs from the probe's 32 mapped providers"
    );
    let modules: BTreeSet<String> = edges
        .iter()
        .filter_map(|edge| edge["module"].as_str().map(str::to_owned))
        .collect();
    ensure!(
        modules.len() == TARGETS as usize,
        "probe needs 32 distinct A modules"
    );
    let mut public = Vec::new();
    for edge in &edges {
        public.push(edge["entries"]["count"].as_u64().context("final A count")?);
    }
    let mut bytes = Vec::new();
    std::fs::File::open(&diagnostics)?
        .take(64 * 1024 * 1024 + 1)
        .read_to_end(&mut bytes)?;
    ensure!(bytes.len() <= 64 * 1024 * 1024);
    let records = bytes
        .split(|b| *b == b'\n')
        .filter(|line| !line.is_empty())
        .map(serde_json::from_slice)
        .collect::<std::result::Result<Vec<_>, _>>()?;
    let k = fence_k.get();
    let facts = check_startup_probe_records(&records, &public, pid, &modules, &intervals, k)?;
    ensure!(
        (facts["path"] == "startup_fence") == (k == TARGETS) && facts["fenced_pairs"] == k,
        "live gate k={k} contradicts diagnostic dispositions: {facts}"
    );
    eprintln!(
        "G21_STARTUP_PROBE cadence_ms={} elapsed_ms={} passes={} k={k} first_public_mapping_last_seen_ns={} actual_kind_totals={} facts={facts}",
        inventory_test_poll_interval().as_millis(),
        started.elapsed().as_millis(),
        observation["passes"],
        first_mapping.get(),
        records.last().context("actual probe footer")?["kinds"],
    );
    Ok(())
}

fn startup_probe_validator_fixture(fenced: bool) -> Vec<serde_json::Value> {
    let mut rows = vec![
        serde_json::json!({"kind":"header","scope":"pid","mode":"native",
        "pid_filter":123,"limits":{"ordinary_records":24576,"exceptional_records":8192}}),
    ];
    let mut seq = 0u64;
    for round in 1..=3u64 {
        for pair in 0..32 {
            let name = format!("p{pair}");
            let module = format!("mA-{pair:02}");
            seq += 1;
            let obs_seq = seq;
            let pre = round * 40 + 70;
            let post = round * 40 + 80;
            rows.push(
                serde_json::json!({"kind":"count_observation","pid":123,"pair":name,
                "seq":obs_seq,"absolute":round,"pre":pre,"post":post}),
            );
            seq += 1;
            if fenced && round == 2 {
                rows.push(
                    serde_json::json!({"kind":"count_decision","decision":"withheld",
                    "pair":name,"seq":seq,"reason":"awaiting_fence","after":1,
                    "through":2,"absolute":2,
                    "observation_ref":{"seq":obs_seq,"status":"retained"}}),
                );
            } else if fenced {
                rows.push(
                    serde_json::json!({"kind":"publication","decision":"placed","reason":"sole_owner",
                    "pair":name,"seq":seq,"module_id":module,"absolute":round,"base":round-1,
                    "staged":1,"observation_ref":{"seq":obs_seq,"status":"retained"},
                    "baseline_pre":150,"baseline_post":160}),
                );
            } else if round == 1 {
                // Pending-queue resolution: the staged pending half plus its
                // per-pair placed commit, exactly as captured live.
                let pending = format!("h{}", pair + 1);
                rows.push(
                    serde_json::json!({"kind":"count_decision","decision":"staged",
                    "reason":"pending_publication","pair":name,"module_id":module,
                    "seq":seq,"caller":"c0","absolute":1,"base":0,"staged":1,
                    "after":0,"through":1,"pending":pending,"pre":pre,"post":post,
                    "observation_ref":{"seq":obs_seq,"status":"retained"}}),
                );
                seq += 1;
                rows.push(
                    serde_json::json!({"kind":"publication","decision":"placed","reason":"sole_owner",
                    "pair":name,"seq":seq,"module_id":module,"caller":"c0",
                    "absolute":1,"base":0,"staged":1,"edge_total":1,
                    "after":0,"through":1,"pending":pending,"pre":pre,"post":post,
                    "observation_ref":{"seq":obs_seq,"status":"retained"}}),
                );
            } else {
                // Confirmed-Bound growth: staged sole_owner plus the null-pair
                // registry commit summary, exactly as captured live.
                rows.push(
                    serde_json::json!({"kind":"count_decision","decision":"staged",
                    "reason":"sole_owner","pair":name,"module_id":module,
                    "seq":seq,"caller":"c0","absolute":round,"base":round-1,"staged":1,
                    "after":round-1,"through":round,"pre":pre,"post":post,
                    "observation_ref":{"seq":obs_seq,"status":"retained"}}),
                );
                seq += 1;
                rows.push(
                    serde_json::json!({"kind":"publication","reason":"context_unavailable",
                    "context_unavailable":true,"seq":seq,"module_id":module,"caller":"c0",
                    "base":round-1,"staged":1,"edge_total":round}),
                );
            }
        }
    }
    let names = [
        "count_observation",
        "ownership_transition",
        "count_decision",
        "publication",
        "capture_health",
    ];
    let kinds: Vec<_> = names.iter().map(|name| {
        let count = rows.iter().filter(|row| row["kind"] == *name).count();
        serde_json::json!({"produced":count,"retained":count,"evicted":0,"filtered":0,"omitted":0})
    }).collect();
    let written = rows.len() as u64 - 1;
    rows.push(
        serde_json::json!({"kind":"footer","diagnostics_complete":true,
        "counter_overflow":false,"sequence_exhausted":false,"oversized_records":0,
        "records_written":written,"kinds":kinds}),
    );
    rows
}

/// Twin helper: the 32 indexed probe A module ids `mA-00..31`.
fn twin_probe_modules() -> BTreeSet<String> {
    (0..32).map(|index| format!("mA-{index:02}")).collect()
}

#[test]
fn operator_diagnostics_three_round_probe_checks_fence_and_physical_pair() -> Result<()> {
    let calls = [(90, 110), (130, 150), (170, 190)];
    let modules = twin_probe_modules();
    let ordinary = startup_probe_validator_fixture(false);
    let fenced = startup_probe_validator_fixture(true);
    let terminal_ordinary = vec![3u64; 32];
    let terminal_fenced = vec![2u64; 32];
    let ordinary_facts =
        check_startup_probe_records(&ordinary, &terminal_ordinary, 123, &modules, &calls, 0)?;
    ensure!(ordinary_facts["path"] == "ordinary" && ordinary_facts["fenced_pairs"] == 0);
    ensure!(ordinary_facts["published"] == 3);
    let fenced_facts =
        check_startup_probe_records(&fenced, &terminal_fenced, 123, &modules, &calls, 32)?;
    ensure!(fenced_facts["path"] == "startup_fence" && fenced_facts["fenced_pairs"] == 32);
    ensure!(fenced_facts["published"] == 2);
    // Crossed terminals fail: ordinary never reads 2, fenced never reads 3.
    let mut ordinary_short = terminal_ordinary.clone();
    ordinary_short[11] = 2;
    ensure!(
        check_startup_probe_records(&ordinary, &ordinary_short, 123, &modules, &calls, 0).is_err()
    );
    // Round-grouped layout: header 0; round 1 rows 1..64 (p0 obs/pub at
    // 1/2, p1 pub at 4); round 2 rows 65..128 (first fence at 66); round 3
    // rows 129..192 (first recovery at 130); footer 193.
    for change in [
        "second_pair",
        "wrong_absolute",
        "false_fence_reason",
        "false_fence_range",
        "missing_recovery",
        "wrong_baseline",
        "wrong_reference",
        "wrong_primary",
        "wrong_k",
        "raw_before_call",
        "kind_counter_lie",
        "read_starts_before_return",
        "fence_reason_stopped",
        "shared_module",
        "foreign_module",
    ] {
        let mut changed = fenced.clone();
        let mut primary = vec![2u64; 32];
        let mut k = 32;
        match change {
            "second_pair" => changed[1]["pair"] = "p32".into(),
            "wrong_absolute" => changed[1]["absolute"] = 99.into(),
            "false_fence_reason" => changed[66]["reason"] = "identity_changed".into(),
            "false_fence_range" => changed[66]["after"] = 0.into(),
            "missing_recovery" => changed[130]["decision"] = "staged".into(),
            "wrong_baseline" => changed[130]["baseline_post"] = 159.into(),
            "wrong_reference" => changed[66]["observation_ref"]["seq"] = 1.into(),
            "wrong_primary" => primary[7] = 3,
            "wrong_k" => k = 0,
            "raw_before_call" => changed[65]["post"] = 180.into(),
            "read_starts_before_return" => changed[1]["pre"] = 109.into(),
            "fence_reason_stopped" => changed[66]["reason"] = "capture_stopped".into(),
            "shared_module" => changed[4]["module_id"] = "mA-00".into(),
            "foreign_module" => changed[2]["module_id"] = "mX".into(),
            "kind_counter_lie" => changed[193]["kinds"][0]["retained"] = 95.into(),
            _ => panic!("twin has no mutation for {change}"),
        }
        ensure!(
            check_startup_probe_records(&changed, &primary, 123, &modules, &calls, k).is_err(),
            "false startup-fence evidence accepted: {change}"
        );
    }
    Ok(())
}

/// Twin helper: refresh the probe footer counters after adding or removing a
/// body row, so a negative fails on its shape clause rather than the footer.
fn rebuild_probe_footer(rows: &mut [serde_json::Value]) {
    let names = [
        "count_observation",
        "ownership_transition",
        "count_decision",
        "publication",
        "capture_health",
    ];
    let kinds: Vec<_> = names
        .iter()
        .map(|name| {
            let count = rows[1..rows.len() - 1]
                .iter()
                .filter(|row| row["kind"] == *name)
                .count();
            serde_json::json!({"produced":count,"retained":count,"evicted":0,"filtered":0,"omitted":0})
        })
        .collect();
    let last = rows.len() - 1;
    rows[last]["kinds"] = serde_json::Value::Array(kinds);
    rows[last]["records_written"] = serde_json::json!(rows.len() as u64 - 2);
}
