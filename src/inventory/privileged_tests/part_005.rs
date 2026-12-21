
/// C5.1 cell 4: `--system`, production path. A-then-B: the caller maps and
/// uses provider A from the start (admitted), performs one A call after
/// the observer published A as attached for it (the post-gate1 eager
/// call, caching the caller), then maps provider B — a second provider
/// instance — strictly after capture starts. B sits mapped-but-idle
/// through a quarantine that ends once the stream shows B watched but
/// unused and A's first count published, publishes exactly one counted
/// call (`C_Initialize`), stays idle until the stream shows that count
/// held across an idle commit, then runs the rest. All three gates open
/// on these published readiness witnesses, never on a fixed delay. The
/// stream
/// must show B discovered after its gate with A
/// already counted (P3's cached-caller sequence), B's first counted record
/// (published before gate2) at exactly that one call, an unchanged counted
/// observation across a distinct idle commit, growth after release, and
/// ledger-exact final counts for both edges. Lifecycle loss voids the
/// cell (it fails) instead of passing vacuously.
#[test]
#[ignore = "root-owned live BPF lane; native lane --system counts a late second module's first call exactly"]
fn privileged_native_lane_system_ab_first_count_lp64() -> Result<()> {
    let workload = Workload::build()?;
    // B is a second copy of the provider: a distinct (path, ino) module.
    let b_path = workload.path("b-provider.so");
    std::fs::copy(softhsm(), &b_path)?;
    let gate = workload.path("gate");
    let gate2 = workload.path("gate2");
    let pre_init = workload.path("pre-init");
    let gate_arg = gate.to_str().context("gate path")?.to_string();
    let gate2_arg = gate2.to_str().context("gate2 path")?.to_string();
    let pre_init_arg = pre_init.to_str().context("pre-init gate path")?.to_string();
    let b_arg = b_path.to_str().context("B path")?.to_string();
    let ab = workload.spawn(
        "AB",
        &[
            "mech",
            "--cell",
            "AB",
            "--module",
            softhsm(),
            "--module",
            &b_arg,
            "--iters",
            "2",
            "--late-from",
            "1",
            "--gate",
            &gate_arg,
            "--single-call",
            "1",
            "--pre-init-gate",
            &pre_init_arg,
            "--gate2",
            &gate2_arg,
            "--hold",
        ],
    )?;
    let ab_out = workload.path("AB.out");
    let ab_text = || std::fs::read_to_string(&ab_out).unwrap_or_default();
    ensure!(
        !ab_text()
            .lines()
            .any(|line| line.starts_with("MAPPED ") && line.contains("b-provider.so")),
        "B mapped before its gate"
    );
    use std::os::unix::fs::MetadataExt;
    let a_inode = std::fs::metadata(softhsm())?.ino();
    let b_inode = std::fs::metadata(&b_path)?.ino();
    let ab_pid = ab.pid();
    let started = Instant::now();
    let started_ns = monotonic_ns();
    let gate1_ns = Cell::new(0u64);
    let pre_init_ns = Cell::new(0u64);
    let gate2_ns = Cell::new(0u64);
    let done_at = RefCell::new(None::<Instant>);
    let events = workload.path("system.jsonl");
    let stop = || {
        // Readiness witnesses instead of fixed delays (polled every
        // service tick: no sleep). Gate1 opens only once the observer
        // published this caller's A edge as attached: the eager call
        // then runs after A's attach, so it is counted. B's quarantine
        // ends only once the stream shows B watched but unused and A's
        // first count published: B's `C_Initialize` is then counted, and
        // A-before-B is structural. Gate2 opens only once the stream
        // shows B's first count held unchanged across a distinct idle
        // commit.
        if gate1_ns.get() == 0 || gate2_ns.get() == 0 {
            let lines = ab_gate_lines(&events);
            if gate1_ns.get() == 0 && ab_edge_armed(&lines, ab_pid, a_inode) {
                let _ = std::fs::write(&gate, b"");
                gate1_ns.set(monotonic_ns());
            }
            if gate1_ns.get() != 0
                && pre_init_ns.get() == 0
                && ab_pre_init_ready(&lines, ab_pid, a_inode, b_inode)
            {
                let _ = std::fs::write(&pre_init, b"");
                pre_init_ns.set(monotonic_ns());
            }
            if pre_init_ns.get() != 0
                && gate2_ns.get() == 0
                && ab_first_count_held_idle(&lines, ab_pid, b_inode)
            {
                let _ = std::fs::write(&gate2, b"");
                gate2_ns.set(monotonic_ns());
            }
        }
        if done_at.borrow().is_none() && ab.has("DONE ") {
            *done_at.borrow_mut() = Some(Instant::now());
        }
        done_at
            .borrow()
            .is_some_and(|at| at.elapsed() > Duration::from_secs(3))
            || started.elapsed() > Duration::from_secs(120)
    };
    let modules = vec![PathBuf::from(softhsm()), b_path.clone()];
    let (document, stream) = run_product_modules(InspectScope::System, &modules, &events, &stop)?;
    ensure!(gate1_ns.get() != 0, "gate1 never opened");
    ensure!(pre_init_ns.get() != 0, "B's pre-init gate never opened");
    ensure!(gate2_ns.get() != 0, "gate2 never opened");
    ensure!(done_at.borrow().is_some(), "the AB ledger never finished");
    ensure!(
        document["observation"]["lane"] == "native",
        "{}",
        document["observation"]
    );
    ensure!(document["observation"]["settlement"] == "unsettled");
    // R-C51-4 bounds the pre-report detach wait to 10 s; a system scope's
    // detach (136 endpoints here) can outlast it on a loaded host. Then
    // the report must say so: retirement unsettled with its gap.
    let retirement = &document["observation"]["retirement"];
    ensure!(
        retirement == "closed"
            || (retirement == "unsettled"
                && document["gaps"].as_array().is_some_and(|gaps| {
                    gaps.iter()
                        .any(|gap| gap["subject"] == "native capture retirement unsettled")
                })),
        "{}",
        document["observation"]
    );

    // The workload's ground truth: every call rv==0, B's Initialize alone.
    let ledger = parse_ledger(&ab_text());
    ensure!(
        ledger.iter().all(|entry| entry.bad == 0),
        "workload calls failed"
    );
    let sum = |module: &str, want: &dyn Fn(&LedgerEntry) -> bool| -> u64 {
        ledger
            .iter()
            .filter(|entry| entry.module.ends_with(module) && want(entry))
            .map(|entry| entry.n)
            .sum()
    };
    let always = |_: &LedgerEntry| true;
    let a_total = sum("libsofthsm2.so", &always);
    let a_setup = sum("libsofthsm2.so", &|entry| entry.phase == "setup");
    let b_total = sum("b-provider.so", &always);
    let b_gfl = sum("b-provider.so", &|entry| entry.func == "C_GetFunctionList");
    let b_init = sum("b-provider.so", &|entry| {
        entry.func == "C_Initialize" && entry.phase == "setup"
    });
    ensure!(a_total > a_setup, "A ledger has no main-phase calls");
    ensure!(b_init == 1, "B ledger Initialize count: {b_init}");
    ensure!(b_total > b_gfl + b_init, "B ledger has no post-gate2 calls");
    ensure!(
        ab_text()
            .lines()
            .filter(|line| line.starts_with("MAPPED "))
            .count()
            == 2,
        "expected A and B mappings"
    );

    // Two distinct module instances, one caller, two edges. Same-file
    // instances are distinct (another host process may map the provider
    // too), so our modules resolve through our caller's edges — never by
    // a bare path match — with the instance inode cross-checked.
    let callers = document["callers"].as_array().context("callers")?;
    let caller_id = callers
        .iter()
        .find(|caller| caller["pid"] == ab.pid())
        .and_then(|caller| caller["id"].as_str())
        .context("AB caller missing")?;
    let doc_modules = document["modules"].as_array().context("modules")?;
    let edges = doc_edges(&document, ab.pid());
    ensure!(edges.len() == 2, "AB edges: {edges:?}");
    let (mut edge_a, mut edge_b) = (None, None);
    for edge in &edges {
        let module = doc_modules
            .iter()
            .find(|module| module["id"] == edge["module"])
            .context(format!("edge module missing: {edge}"))?;
        let paths = module["paths"].as_array().context("module paths")?;
        let is = |suffix: &str| {
            paths
                .iter()
                .any(|path| path.as_str().is_some_and(|p| p.ends_with(suffix)))
        };
        if is("b-provider.so") {
            edge_b = Some((*edge, module));
        } else if is("libsofthsm2.so") {
            edge_a = Some((*edge, module));
        }
    }
    let (edge_a, module_a) = edge_a.context(format!("A edge missing in {edges:?}"))?;
    let (edge_b, module_b) = edge_b.context(format!("B edge missing in {edges:?}"))?;
    ensure!(module_a["id"] != module_b["id"], "A and B share one module");
    ensure!(
        module_a["identity"]["inode"] == a_inode,
        "A module inode: {}",
        module_a["identity"]
    );
    ensure!(
        module_b["identity"]["inode"] == b_inode,
        "B module inode: {}",
        module_b["identity"]
    );
    let mod_a = edge_a["module"].as_str().context("A edge module id")?;
    let mod_b = edge_b["module"].as_str().context("B edge module id")?;

    let lines: Vec<serde_json::Value> = stream
        .lines()
        .filter_map(|line| serde_json::from_str(line).ok())
        .collect();
    let admitted_index = lines
        .iter()
        .position(|line| {
            line["kind"] == "caller_event"
                && line["event"]["event"] == "admitted"
                && line["event"]["caller"] == caller_id
        })
        .context("AB caller never admitted")?;
    let admitted = AbOrderPoint {
        seq: lines[admitted_index]["seq"]
            .as_u64()
            .context("the admission line carries no seq")?,
        at_ns: lines[admitted_index]["at_ns"]
            .as_u64()
            .context("the admission line carries no stamp")?,
        commit: ab_commit_index(&lines, admitted_index),
    };
    let (series_a, malformed_a) = edge_series(&lines, caller_id, mod_a);
    let (series_b, malformed_b) = edge_series(&lines, caller_id, mod_b);
    ensure!(
        malformed_a == 0 && malformed_b == 0,
        "malformed edge records"
    );
    ensure!(!series_b.is_empty(), "B never observed");

    // Host exec churn can still overflow the DISCOVERY ring in a window
    // the lane does not service: then the edge is honestly counted, or
    // unknown with reason `loss` — never a watch (the C5.2 demotion).
    let witnesses = &document["observation"]["native_witnesses"];
    ab_lifecycle_loss_verdict(
        ab_lifecycle_loss_detected(&document),
        edge_a,
        edge_b,
        witnesses,
    )?;

    // P3's sequence: the caller was admitted before B was ever observed,
    // judged by `seq` (one commit's lines share the commit's stamp), and
    // B was observed strictly after its gate opened. Commit stamps never
    // run backwards across the stream.
    let b_first_index = lines
        .iter()
        .position(|line| line["seq"].as_u64() == Some(series_b[0].seq))
        .context("B's first observation is not in the stream")?;
    ab_admission_precedes_b(
        &admitted,
        &AbOrderPoint {
            seq: series_b[0].seq,
            at_ns: series_b[0].at_ns,
            commit: ab_commit_index(&lines, b_first_index),
        },
    )?;
    ab_commit_stamps_nondecreasing(&lines)?;
    ensure!(
        series_b[0].at_ns > gate1_ns.get(),
        "B first observed at {}, gate1 opened at {}",
        series_b[0].at_ns,
        gate1_ns.get()
    );
    // B mapped-but-idle through the quarantine, then exactly one call:
    // every record before the first counted one carries no calls (the
    // lane's idle vocabulary — unknown, watched_no_use, quiet — is its
    // own business), and nothing is ever dropped in this run.
    let render = |series: &[EdgeRecord]| {
        series
            .iter()
            .map(|record| {
                format!(
                    "+{}ms:{}:{}",
                    record.at_ns.saturating_sub(gate1_ns.get()) / 1_000_000,
                    record.state,
                    record.count
                )
            })
            .collect::<Vec<_>>()
            .join(" ")
    };
    let first_counted = series_b
        .iter()
        .find(|record| record.state == "counted")
        .context(format!("B never counted in {}", render(&series_b)))?;
    // Round 2 (F5/S7): the first count must publish before the idle
    // window ends — otherwise the idle hold below is vacuous.
    ensure!(
        first_counted.at_ns < gate2_ns.get(),
        "B first counted at {}, gate2 opened at {}: the first count must publish before the idle window ends",
        first_counted.at_ns,
        gate2_ns.get()
    );
    ensure!(
        series_b
            .iter()
            .take_while(|record| record.state != "counted")
            .all(|record| record.count == 0 && record.state != "dropped"),
        "B claimed calls before its first use in {}",
        render(&series_b)
    );
    ensure!(
        series_a
            .iter()
            .chain(series_b.iter())
            .all(|record| record.state != "dropped"),
        "a count was dropped"
    );
    ensure!(
        first_counted.count == b_init,
        "B first count {} != ledger Initialize {b_init}",
        first_counted.count
    );
    // No increment across the idle passes: nothing above the first count
    // before gate2 opened — plus a nonvacuous hold (round 2, F5/S7):
    // an unchanged counted observation across a distinct idle commit
    // before the release — then growth after the release.
    ensure!(
        series_b
            .iter()
            .filter(|record| record.at_ns < gate2_ns.get())
            .all(|record| record.count <= first_counted.count),
        "B incremented before gate2"
    );
    ensure!(
        ab_idle_hold_across_commits(&lines, caller_id, mod_b, first_counted, gate2_ns.get()),
        "B's first count never held still across an idle commit before gate2 in {}",
        render(&series_b)
    );
    ensure!(
        series_b
            .iter()
            .any(|record| record.at_ns > gate2_ns.get() && record.count > first_counted.count),
        "B never grew after gate2"
    );
    ensure!(
        series_b
            .windows(2)
            .all(|pair| pair[0].count <= pair[1].count),
        "B counts went backwards"
    );
    // P3's cached-caller premise (round 2, F5): the workload performs
    // an A call after A's attach (the post-gate1 eager call: gate1
    // waits for the observer to publish this caller's A edge as
    // attached, before B maps), so A counts strictly before B's first
    // counted record — the caller is cached before B is ever observed.
    // (A's main phase runs after the release too.)
    let a_first_counted = series_a
        .iter()
        .find(|record| record.state == "counted")
        .context(format!("A never counted in {}", render(&series_a)))?;
    ensure!(
        a_first_counted.at_ns > gate1_ns.get(),
        "A first counted at {}, gate1 opened at {}: the premise call must run after capture starts",
        a_first_counted.at_ns,
        gate1_ns.get()
    );
    // The quarantine's own premise, re-checked from the stream: A's
    // first count was published before B's pre-init gate opened, and B
    // first counted only after it.
    ensure!(
        a_first_counted.at_ns < pre_init_ns.get() && pre_init_ns.get() < first_counted.at_ns,
        "A first counted at {}, B's pre-init gate opened at {}, B first counted at {}",
        a_first_counted.at_ns,
        pre_init_ns.get(),
        first_counted.at_ns
    );
    ensure!(
        a_first_counted.at_ns < first_counted.at_ns,
        "A first counted at {}, B first counted at {}: the cached-caller premise needs A first \
         (A {}; B {})",
        a_first_counted.at_ns,
        first_counted.at_ns,
        render(&series_a),
        render(&series_b)
    );
    // Ledger-exact finals: B missed nothing (its only pre-attach call is
    // the uncounted dlsym acquisition); A missed exactly its pre-capture
    // setup.
    ensure!(
        edge_b["entries"]["coverage"]["state"] == "counted",
        "B final edge: {edge_b}"
    );
    ensure!(
        edge_b["entries"]["count"] == b_total - b_gfl,
        "B final count {} != ledger {}",
        edge_b["entries"]["count"],
        b_total - b_gfl
    );
    ensure!(
        edge_a["entries"]["coverage"]["state"] == "counted",
        "A final edge: {edge_a}"
    );
    ensure!(
        edge_a["entries"]["count"] == a_total - a_setup,
        "A final count {} != ledger {}",
        edge_a["entries"]["count"],
        a_total - a_setup
    );
    ensure!(
        witnesses["unbound_reasons"]
            .get("exec_coverage_gap")
            .is_none(),
        "{witnesses}"
    );
    ensure!(stream_ended(&stream), "the stream did not end");
    eprintln!(
        "C51_AB pid={} passes={} gate1_after_start_ms={} pre_init_after_gate1_ms={} \
         gate2_after_pre_init_ms={} a_final={} b_first={} b_final={} witnesses={witnesses}",
        ab.pid(),
        document["observation"]["passes"],
        gate1_ns.get().saturating_sub(started_ns) / 1_000_000,
        pre_init_ns.get().saturating_sub(gate1_ns.get()) / 1_000_000,
        gate2_ns.get().saturating_sub(pre_init_ns.get()) / 1_000_000,
        edge_a["entries"]["count"],
        first_counted.count,
        edge_b["entries"]["count"],
    );
    Ok(())
}

/// Readiness witness for the held-call gate: the observer's event log
/// holds a published pass (`pass_committed`), so the activating extend —
/// the provider endpoints' attach — completed before the gate opens. A
/// polled file read (the run loop polls `stop` every service tick): no
/// sleep, no timeout change.
fn observer_published_a_pass(events: &Path) -> bool {
    std::fs::read_to_string(events).is_ok_and(|text| {
        text.lines().any(|line| {
            serde_json::from_str::<serde_json::Value>(line)
                .is_ok_and(|record| record["kind"] == "pass_committed")
        })
    })
}

/// The witness twin: a missing log, an empty log and a log with only
/// `started` and `caller_event` records hold the gate; a `pass_committed`
/// record opens it. Dropping the `kind` match turns this red. A bare
/// substring check for `pass_committed` would still pass these inputs.
#[test]
fn held_gate_witness_opens_only_on_a_published_pass() -> Result<()> {
    let dir = tempfile::tempdir()?;
    let events = dir.path().join("stop.jsonl");
    assert!(!observer_published_a_pass(&events));
    std::fs::write(&events, "")?;
    assert!(!observer_published_a_pass(&events));
    std::fs::write(
        &events,
        "{\"kind\": \"started\", \"event\": {}}\n{\"kind\": \"caller_event\", \"event\": {}}\n",
    )?;
    assert!(!observer_published_a_pass(&events));
    std::fs::write(
        &events,
        "{\"kind\": \"started\", \"event\": {}}\n{\"kind\": \"pass_committed\", \"event\": {}}\n",
    )?;
    assert!(observer_published_a_pass(&events));
    Ok(())
}

/// C5.1 cell 3: a call held in the provider across the stop. Retirement still
/// closes within its budget (detach does not wait for the call), the run
/// reads `settlement: unsettled`, the held call's entry is witnessed, and
/// the call returns only after the harness releases it.
#[test]
#[ignore = "root-owned live BPF lane; native lane stop with a held call reads unsettled"]
fn privileged_native_lane_stop_held_call_unsettled_lp64() -> Result<()> {
    let workload = Workload::build()?;
    let release = workload.path("release");
    let fifo = std::ffi::CString::new(release.to_str().context("release path")?)?;
    // SAFETY: a valid NUL-terminated path.
    ensure!(unsafe { libc::mkfifo(fifo.as_ptr(), 0o600) } == 0, "mkfifo");
    let gate = workload.path("gate6");
    let gate_arg = gate.to_str().context("gate path")?.to_string();
    let held_arg = workload.held.to_str().context("held path")?.to_string();
    let held = workload.spawn(
        "held",
        &[
            "held", "--cell", "P6", "--module", &held_arg, "--gate", &gate_arg,
        ],
    )?;
    let started = Instant::now();
    let held_at = RefCell::new(None::<Instant>);
    let events = workload.path("stop.jsonl");
    let gate_opened_at = Cell::new(None::<Duration>);
    let stop = || {
        // Readiness witness instead of a fixed delay: the gate opens only
        // after the observer publishes a pass, which proves the activating
        // extend — the provider endpoints' attach — completed. Until then
        // the held call waits; the 60 s bound below still ends a run whose
        // observer never publishes. Polled every service tick: no sleep.
        if !gate.exists() && observer_published_a_pass(&events) {
            let _ = std::fs::write(&gate, b"");
            gate_opened_at.set(Some(started.elapsed()));
        }
        if held_at.borrow().is_none() && held.has("HELD ") {
            *held_at.borrow_mut() = Some(Instant::now());
        }
        held_at
            .borrow()
            .is_some_and(|at| at.elapsed() > Duration::from_secs(3))
            || started.elapsed() > Duration::from_secs(60)
    };
    let stop_began = Cell::new(None::<Instant>);
    let observed = || {
        let stopping = stop();
        if stopping && stop_began.get().is_none() {
            stop_began.set(Some(Instant::now()));
        }
        stopping
    };
    let (document, stream) = run_product(
        InspectScope::Pid(held.pid()),
        &workload.held,
        &events,
        &observed,
    )?;
    let stop_latency = stop_began.get().map(|at| at.elapsed());
    ensure!(held_at.borrow().is_some(), "the call was never held");
    ensure!(
        !held.has("RETURNED "),
        "the held call returned before release"
    );
    ensure!(document["observation"]["settlement"] == "unsettled");
    ensure!(
        document["observation"]["retirement"] == "closed",
        "{}",
        document["observation"]
    );
    let edges = doc_edges(&document, held.pid());
    ensure!(
        edges.len() == 1
            && edges[0]["entries"]["coverage"]["state"] == "counted"
            && edges[0]["entries"]["count"]
                .as_u64()
                .is_some_and(|count| count >= 1),
        "held-call edge: {edges:?}"
    );
    ensure!(stream_ended(&stream), "the stream did not end");
    // Only now may the held call return.
    let file = std::fs::OpenOptions::new().write(true).open(&release)?;
    drop(file);
    held.wait_for("RETURNED ", Duration::from_secs(10))?;
    eprintln!(
        "C51_HELD pid={} gate_opened_at={:?} stop_to_exit={stop_latency:?} witnesses={}",
        held.pid(),
        gate_opened_at.get(),
        document["observation"]["native_witnesses"]
    );
    Ok(())
}

/// C5.1 cell 4: SIGINT arrives during the activating extend (the real signal
/// through the production stop flag). The F9 latch runs zero passes, stages
/// the zero-pass gap, publishes the stop report, and retires cleanly.
#[test]
#[ignore = "root-owned live BPF lane; SIGINT during activation runs zero passes and reports the F9 stop"]
fn privileged_native_lane_sigint_during_extend_lp64() -> Result<()> {
    let workload = Workload::build()?;
    let target = workload.spawn(
        "target",
        &[
            "mech",
            "--cell",
            "S",
            "--module",
            softhsm(),
            "--iters",
            "2",
            "--hold",
        ],
    )?;
    target.wait_for("DONE ", Duration::from_secs(30))?;
    let mut coordinator = pid_coordinator(target.pid(), Path::new(softhsm()))?;
    let mut probe = pid_probe(target.pid(), &coordinator)?;
    probe.raise_sigint_on_activation = true;
    let flag = StopFlag::install()?;
    let lane = NativeLane::start(probe, &mut coordinator, LaneWindows::PROVISIONAL, None)
        .map_err(|(_, reason)| anyhow::anyhow!("{reason}"))?;
    ensure!(
        flag.stopped(),
        "SIGINT during activation did not reach the stop flag"
    );
    let inventory_scope = InventoryScope::Pid(target.pid());
    let deadline = Some(Instant::now() + Duration::from_secs(120));
    let mut driver = ClassicDriver {
        coordinator: &mut coordinator,
        inventory_scope: Some(inventory_scope),
        scope: InspectScope::Pid(target.pid()).into(),
        seal_scope: Scope::Pid(target.pid()),
        cgroup: None,
        max_scan_pids: None,
        guard: UnavailableImageGuard,
        deadline,
        attach_backend: crate::attach::BackendSelection::Auto,
        display: None,
        semantic: None,
        scan_seal_pending: false,
        scan_seal_settle: super::ScanSealSettle::default(),
        semantic_staged: false,
        seated_summary: None,
        second_signal: None,
        lifecycle: crate::inventory_promotion::lifecycle::SelectedLifecycleService::new(),
        completion_source: None,
        pending_install: None,
        installed_promotion: None,
        retiring: None,
        identity: None,
        joint_finish: JointFinishDriver::NotBegun,
        stop_requested: false,
        prearm_stop_probe: None,
        prearm_probe_stop: None,
        joint_first_error: None,
        suspended: false,
        joint_commit_pending: false,
        joint_tick_refusal: None,
        joint_commit_retries: 0,
        #[cfg(test)]
        terminal_seq_calls: 0,
        #[cfg(test)]
        reclaim_calls: Vec::new(),
        #[cfg(test)]
        joint_begin_calls: 0,
        #[cfg(test)]
        joint_step_calls: 0,
        #[cfg(test)]
        joint_commit_polls: 0,
        #[cfg(test)]
        take_promotion_work_calls: 0,
        #[cfg(test)]
        drive_pending_install_calls: 0,
        #[cfg(test)]
        service_caller_metadata_calls: 0,
        #[cfg(test)]
        commit_calls: 0,
    };
    let stop = || flag.stopped();
    let clock = LoopClock {
        deadline,
        stop: &stop,
        now: &Instant::now,
        interval: POLL_INTERVAL,
        tick: SERVICE_TICK,
        collection_tick: SERVICE_TICK,
    };
    let began = Instant::now();
    let mut pass_publications = 0;
    let mut stop_publications = 0;
    let mut retiring_publications = 0;
    let stopped = run_classic(&mut driver, Some(lane), &clock, &mut |_, point| {
        match point {
            Publish::Pass { .. } => pass_publications += 1,
            Publish::Stop { .. } => stop_publications += 1,
            Publish::Retiring { .. } => retiring_publications += 1,
        }
        Ok(())
    })
    .map_err(|outcome| {
        assert!(
            outcome.retained.is_none(),
            "this semantic:None test driver is synchronous: {outcome:?}"
        );
        outcome
            .error
            .expect("a synchronous loop failure has its error")
    })?
    .context("a native run stops its lane")?;
    // The run is over: end the driver's coordinator borrow before the
    // direct coordinator reads below (its Drop would extend it).
    drop(driver);
    let elapsed = began.elapsed();
    // F9: the stop landed in the activating extend, so the loop gates the
    // host and runs zero passes — no collection, no apply, no pass commit.
    ensure!(stopped.summary.passes == 0, "{:?}", stopped.summary);
    ensure!(coordinator.passes() == 0);
    // The F9 outcome is reported: the named zero-pass gap reached the
    // published gaps (so the stop's terminal commit ran), and the stop
    // report published with no pass publication.
    let gaps: Vec<(String, String)> = coordinator
        .registry()
        .gaps()
        .iter()
        .map(|gap| (gap.subject.clone(), gap.reason.clone()))
        .collect();
    ensure!(
        gaps.iter()
            .any(|(subject, reason)| subject == ZERO_PASS_GAP_SUBJECT
                && reason == "operator stop requested before pass 0 started; no collection ran"),
        "the F9 zero-pass gap is missing: {gaps:?}"
    );
    ensure!(
        pass_publications == 0,
        "no pass was published: {pass_publications}"
    );
    ensure!(
        stop_publications == 1,
        "the stop still publishes: {stop_publications}"
    );
    ensure!(
        retiring_publications == 1,
        "retirement is announced once: {retiring_publications}"
    );
    // Cleanup completed: every attached link closed within the budget, and
    // the owned stop drain ran (begin-stop through a retired poll).
    let Retirement::Closed(cleanup) = &stopped.summary.retirement else {
        bail!("{:?}", stopped.summary);
    };
    ensure!(
        cleanup.closed > 0 && cleanup.attempted == cleanup.closed,
        "every attached link closed: {cleanup:?}"
    );
    ensure!(
        cleanup.failures.is_empty() && cleanup.retained_links == 0,
        "clean close: {cleanup:?}"
    );
    let probe = &stopped.capture;
    ensure!(
        probe.stop_began.is_some() && probe.retired_after.is_some(),
        "the owned stop drain ran: began={:?} retired_after={:?}",
        probe.stop_began,
        probe.retired_after
    );
    // Terminal read, last read — and no pass read, since no pass ran.
    ensure!(probe.reads.len() == 2, "{:?}", probe.reads);
    // F9: no pass ran, so no pass admitted the caller or mapped an edge
    // (admission happens in pass apply; the terminal sweep stages rows
    // but admits nothing).
    let admitted: Vec<_> = coordinator
        .adapter()
        .records()
        .filter(|record| record.pid == target.pid())
        .map(|record| record.id)
        .collect();
    ensure!(
        admitted.is_empty(),
        "no pass admits the caller: {admitted:?}"
    );
    let edges: Vec<_> = coordinator.registry().edges().collect();
    ensure!(edges.is_empty(), "no pass maps an edge: {edges:?}");
    eprintln!(
        "C51_SIGINT pid={} loop_ms={} gaps={gaps:?} reads={} passes={} pass_pubs={pass_publications} stop_pubs={stop_publications}",
        target.pid(),
        elapsed.as_millis(),
        probe.reads.len(),
        stopped.summary.passes,
    );
    Ok(())
}

/// One `exec_churn` run's SUMMARY fields.
fn churn_summary(ledger: &Path) -> Result<BTreeMap<String, f64>> {
    let text = std::fs::read_to_string(ledger)?;
    let line = text
        .lines()
        .find(|line| line.starts_with("SUMMARY "))
        .context("exec_churn wrote no SUMMARY")?;
    Ok(line
        .split_whitespace()
        .skip(1)
        .filter_map(|field| field.split_once('='))
        .filter_map(|(key, value)| Some((key.to_string(), value.parse().ok()?)))
        .collect())
}

/// One churn phase: a production `--system` native run while `exec_churn`
/// forks `rate` /bin/true execs per second (unrelated to any provider) for
/// `seconds`, beside an idle process that maps SoftHSM2 and never calls it
/// (a watch to demote). Returns the document and the churn's SUMMARY.
fn churn_phase(
    workload: &Workload,
    churn: &Path,
    rate: u32,
    seconds: u32,
) -> Result<(serde_json::Value, BTreeMap<String, f64>, u32)> {
    let mut mapper = Command::new("sleep")
        .arg("600")
        .env("LD_PRELOAD", softhsm())
        .env("SOFTHSM2_CONF", &workload.conf)
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .die_with_parent()
        .spawn()
        .context("spawning the idle mapper")?;
    let mapper_pid = mapper.id();
    let ledger = workload.path(&format!("churn-{rate}.ledger"));
    let child = RefCell::new(None::<Child>);
    let ended = Cell::new(None::<Instant>);
    let started = Instant::now();
    let stop = || {
        // Churn from the first service tick on (the capture is active).
        if child.borrow().is_none() && ended.get().is_none() {
            match Command::new(churn)
                .args([rate.to_string(), seconds.to_string(), "0".into()])
                .arg(&ledger)
                .stdin(Stdio::null())
                .stdout(Stdio::null())
                .die_with_parent()
                .spawn()
            {
                Ok(spawned) => *child.borrow_mut() = Some(spawned),
                Err(_) => ended.set(Some(Instant::now())),
            }
        }
        if ended.get().is_none()
            && let Some(running) = child.borrow_mut().as_mut()
            && !matches!(running.try_wait(), Ok(None))
        {
            ended.set(Some(Instant::now()));
        }
        // Two more seconds of passes after the churn, then stop.
        ended
            .get()
            .is_some_and(|at| at.elapsed() > Duration::from_secs(2))
            || started.elapsed() > Duration::from_secs(u64::from(seconds) + 60)
    };
    let events = workload.path(&format!("churn-{rate}.jsonl"));
    let result = run_product(InspectScope::System, Path::new(softhsm()), &events, &stop);
    if let Some(mut running) = child.borrow_mut().take() {
        let _ = running.kill();
        let _ = running.wait();
    }
    let _ = mapper.kill();
    let _ = mapper.wait();
    let (document, stream) = result?;
    ensure!(stream_ended(&stream), "the stream did not end");
    Ok((document, churn_summary(&ledger)?, mapper_pid))
}

/// The host's 1-minute load average.
fn load1() -> f64 {
    std::fs::read_to_string("/proc/loadavg")
        .ok()
        .and_then(|text| text.split_whitespace().next()?.parse().ok())
        .unwrap_or(f64::INFINITY)
}

/// What one churn phase showed: its loss (ring loss, malformed records and
/// failed quanta together), whether the loss gap was recorded, and the
/// idle mapper's edges as `state/reason`.
struct ChurnOutcome {
    achieved: f64,
    loss: u64,
    records: u64,
    lost_gap: bool,
    mapper: Vec<(String, String)>,
    load1: f64,
    line: String,
}
