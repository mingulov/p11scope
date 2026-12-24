
/// Drive one owned `run --select-endpoint C_Sign` over a `mech` child
/// doing four clean C_Sign calls, and return the `-o` report. The
/// child is gated unless the shape is `Gateless`; `pause` overrides
/// the observer's `--pause` policy for the gate-less probe only.
fn k0_owned_run(
    workload: &K0Workload,
    module: &str,
    observer: &Path,
    tag: &str,
    shape: OwnedChild,
    pause: Option<&str>,
) -> Result<serde_json::Value> {
    let out = workload.path(&format!("{tag}.json"));
    let log = workload.path(&format!("{tag}.observer.log"));
    let gate = workload.path(&format!("{tag}.gate"));
    if shape != OwnedChild::Gateless {
        ensure!(!gate.exists(), "gate {} pre-exists", gate.display());
    }
    // Four main-phase iterations, one clean C_Sign each; setup and
    // teardown never call C_Sign, so the window count is exactly 4.
    // The owned child maps its provider after the observer attaches,
    // so the observer pre-arms the file with --prearm-module (and
    // narrows with --module); the child's own startup exec precedes
    // the window and must not void it.
    // The owned child drops to the invoking user when the observer
    // runs as root via sudo; hand the workload tree to that user so
    // the child can read its ledger, config, token and gate (the
    // workload sits under a test-owned 0711 base, `build_owned`).
    if let (Ok(uid), Ok(gid)) = (std::env::var("SUDO_UID"), std::env::var("SUDO_GID")) {
        ensure!(
            workload.base.is_some(),
            "owned-run workload under sudo needs its test-owned base"
        );
        let status = std::process::Command::new("chown")
            .args([
                "-R",
                &format!("{uid}:{gid}"),
                workload.dir.path().to_str().context("workload path")?,
            ])
            .status()
            .context("chown workload to invoking user")?;
        ensure!(status.success(), "chown workload to {uid}:{gid}");
    }
    let delay;
    let child_tail: Vec<&str> = match shape {
        OwnedChild::Held => vec!["--hold"],
        OwnedChild::ExitsAfter { delay_ms } => {
            delay = delay_ms.to_string();
            vec!["--delay-ms", &delay]
        }
        OwnedChild::Gateless => vec![],
    };
    // The ledger takes `--gate -` for no gate; the gate-less child
    // runs at release without any test synchronization.
    let spawn_gate: &Path = if shape == OwnedChild::Gateless {
        Path::new("-")
    } else {
        &gate
    };
    // A gated child binds (its C_GetFunctionList) as soon as the gate
    // opens, while the observer may still be attaching the provider's
    // dynamic export hooks for its load: the return hook goes live
    // first, so a call that enters between the two attaches returns
    // with no entry state and counts a discovery state failure
    // (traced: return hook live, the call, then the entry hook). `--pause always` holds the child at
    // its provider load until those hooks are live, so its binding is
    // always observed whole. The gate-less probe keeps its own policy
    // (environment, else `never`).
    let pause = match shape {
        OwnedChild::Gateless => pause,
        OwnedChild::Held | OwnedChild::ExitsAfter { .. } => pause.or(Some("always")),
    };
    let mut child = spawn_run_observer(
        observer,
        module,
        60,
        &out,
        &log,
        &workload.ledger,
        &workload.conf,
        spawn_gate,
        pause,
        &child_tail,
    )?;
    wait_for_observer_row(
        &log,
        CAPTURE_READY_NEEDLE,
        &mut child,
        &out,
        Duration::from_secs(120),
    )?;
    require_attached_probes(&log, &out)?;
    if shape != OwnedChild::Gateless {
        std::fs::write(&gate, b"open\n")?;
    }
    wait_for_observer_row(&log, "DONE ", &mut child, &out, Duration::from_secs(60))?;
    let status = wait_for_observer_stop(&mut child, &log, &out, Duration::from_secs(180))?;
    // A held child stays alive past the observer's duration handoff;
    // reap it by the handoff PID the observer names. A child that
    // exited on its own ended the capture and names no handoff.
    let handoff = std::fs::read_to_string(&log).ok().and_then(|text| {
        text.lines().find_map(|line| {
            line.strip_prefix(
                "p11scope: duration expired without --kill-on-timeout; handed back live child pid ",
            )?
            .split_whitespace()
            .next()?
            .parse::<i32>()
            .ok()
        })
    });
    if let Some(pid) = handoff {
        unsafe {
            libc::kill(pid, libc::SIGKILL);
        }
        let mut status = 0;
        unsafe {
            libc::waitpid(pid, &mut status, 0);
        }
    }
    ensure!(
        status.success(),
        "observer exited {status}: {}",
        observer_evidence(&log, &out, &format!("exited {status}"))
    );
    let document: serde_json::Value =
        serde_json::from_str(&std::fs::read_to_string(&out).context("reading -o JSON")?)?;
    if shape != OwnedChild::Held {
        // The exit lands inside the window: the capture ended on the
        // child's own exit, before the duration, with no handoff.
        // Owned runs never print the non-owned `capture ended: target
        // exited` stderr marker (they name the child's status instead),
        // so the report is the channel: `loop_end_reason` pins the
        // target-exit end, `child_still_running: false` with no
        // `handoff_child_pid` pins the reaped child.
        let reason = document["evidence"]["scheduling"]["phase_mono_ns"]["loop_end_reason"]
            .as_str()
            .unwrap_or("?");
        let still_running = document["evidence"]["child_still_running"].as_bool();
        let handoff_pid = document["evidence"]["handoff_child_pid"].as_u64();
        ensure!(
            handoff.is_none()
                && reason == crate::render::LOOP_END_TARGET_EXIT
                && still_running == Some(false)
                && handoff_pid.is_none(),
            "the unheld child must exit inside the window and end the capture \
             (loop_end_reason={reason:?}, child_still_running={still_running:?}, \
             handoff_child_pid={handoff_pid:?}): {}",
            observer_evidence(&log, &out, "no target-exit end")
        );
    }
    let (entered, bad) = ledger_main_counts(&log, "C_Sign")?;
    ensure!(entered == 4 && bad == 0, "workload did 4 clean signs");
    Ok(document)
}

/// The rendered positive: the selection names C_Sign without a refusal,
/// the detail carries exactly the selected slot with the ledger's four
/// clean calls, and equals the window aggregate's row for that slot.
fn require_four_sign_detail(document: &serde_json::Value) -> Result<()> {
    let selected = &document["evidence"]["selected_detail"];
    let record = &selected["selection"];
    ensure!(
        record["endpoint"] == serde_json::json!("C_Sign"),
        "selection names C_Sign: {record}"
    );
    let slot = record["slot"].as_u64().context("selection slot")?;
    ensure!(
        record.get("refusal").is_none(),
        "the window succeeds: {record}"
    );
    let detail = selected.get("detail").context("detail renders")?;
    let rows = detail["rows"].as_array().context("detail rows")?;
    ensure!(rows.len() == 1, "Detail carries only the selected slot");
    ensure!(rows[0]["slot"] == serde_json::json!(slot), "detail slot");
    ensure!(rows[0]["entered"] == serde_json::json!(4), "detail entered");
    ensure!(
        rows[0]["returned"] == serde_json::json!(4),
        "Detail returned"
    );
    ensure!(rows[0]["errors"] == serde_json::json!(0), "detail errors");
    let aggregate = selected.get("aggregate").context("aggregate renders")?;
    let aggregate_rows = aggregate["rows"].as_array().context("aggregate rows")?;
    let sibling = aggregate_rows
        .iter()
        .find(|row| row["slot"] == serde_json::json!(slot))
        .context("aggregate carries the selected slot")?;
    ensure!(
        rows[0] == *sibling,
        "live detail equals the aggregate cells for the slot"
    );
    Ok(())
}

/// What an exit of the watched process inside the window does to the
/// detail: the documented outcome every exit cell pins. The counter
/// bank's probes are bound to the original task, so the exit ends the
/// window cleanly and the detail renders the four calls made before it
/// (K0-4).
fn require_exit_outcome(document: &serde_json::Value) -> Result<()> {
    require_four_sign_detail(document)
}

#[test]
#[ignore = "privileged K0 cell (root with gcc, softhsm2-util, SoftHSM2 and an observer binary): run --select-endpoint counts whose owned child does four C_Sign calls and exits inside the window"]
fn k0_live_run_exit_in_window_counts_lp64() -> Result<()> {
    if env!("P11SCOPE_COUNTER_OBJECTS_ENABLED") != "1" {
        crate::attach::counter_banks::assert_counter_build_omitted_twin(
            "metrics::k0_live_cells::k0_live_run_exit_in_window_counts_lp64",
        );
        return Ok(());
    }
    let module = softhsm_path()?;
    let observer = observer_binary()?;
    let workload = K0Workload::build_owned(&module)?;
    // The delayed-exit shape: the child waits for the gate before its
    // own setup (so no provider call races the selection-time read),
    // then waits three seconds after setup so the observer's ~1 s
    // discovery frames process its provider-load records while it
    // still runs; then it signs four times and exits inside the
    // window. An immediate exit would race loader-hit processing
    // against view retirement and void intermittently (see the
    // `ExitsAfter` docs), so the delay pins the exit-cleanly contract
    // deterministically.
    let outcome = k0_owned_run(
        &workload,
        &module,
        &observer,
        "k0re",
        OwnedChild::ExitsAfter { delay_ms: 3000 },
        None,
    )
    .and_then(|document| require_exit_outcome(&document));
    keep_workload_on_failure(workload, outcome, "K0RE")
}

#[test]
#[ignore = "privileged K0 cell (root with gcc, softhsm2-util, SoftHSM2 and an observer binary): run --select-endpoint counts on a gate-less short owned child that signs four times and exits at once"]
fn k0_live_run_gateless_exit_matches_main_counts_lp64() -> Result<()> {
    if env!("P11SCOPE_COUNTER_OBJECTS_ENABLED") != "1" {
        crate::attach::counter_banks::assert_counter_build_omitted_twin(
            "metrics::k0_live_cells::k0_live_run_gateless_exit_matches_main_counts_lp64",
        );
        return Ok(());
    }
    let module = softhsm_path()?;
    let observer = observer_binary()?;
    let workload = K0Workload::build_owned(&module)?;
    // P11SCOPE_K0_PAUSE=always probes the pause hypothesis (the child
    // pauses at its load until the observer processes it); the
    // default campaign leaves it unset, which runs explicit `--pause never`.
    let pause = std::env::var("P11SCOPE_K0_PAUSE").ok();
    let outcome = k0_owned_run(
        &workload,
        &module,
        &observer,
        "k0g",
        OwnedChild::Gateless,
        pause.as_deref(),
    )
    .and_then(|document| {
        let log = std::fs::read_to_string(workload.path("k0g.observer.log"))
            .context("reading the gateless observer log")?;
        require_detail_matches_main_counts(&document, &log)
    });
    keep_workload_on_failure(workload, outcome, "K0G")
}

/// One parsed `k0-debug` line (T-2): selection-time comparable losses
/// plus close-time truncation, exit-only total and per-route exit-only
/// counts, and comparable losses.
struct K0DebugCounts {
    before_comparable: [u64; 2],
    after_truncated: u64,
    after_exit: u64,
    after_exit_routes: [u64; 3],
    after_comparable: [u64; 2],
}

/// The opening reading's counts for the selected function and whether the
/// window was withheld as torn, from the `k0-window:` line (fail closed).
fn parse_k0_window_line(log: &str) -> Result<(u64, u64, bool)> {
    let line = log
        .lines()
        .find_map(|line| line.strip_prefix("k0-window: opened="))
        .context("the observer logged its k0-window line")?;
    let (opened, torn) = line.split_once(" torn=").context("k0-window parts")?;
    let (entered, returned) = opened.split_once('/').context("k0-window counts")?;
    let torn = match torn.trim() {
        "0" => false,
        "1" => true,
        other => bail!("k0-window torn={other:?}"),
    };
    Ok((entered.parse()?, returned.parse()?, torn))
}

/// Parses the observer's `k0-debug` line from its log. Required: the
/// cell fails closed when the line is missing or malformed.
fn parse_k0_debug_counts(log: &str) -> Result<K0DebugCounts> {
    let line = log
        .lines()
        .find(|line| line.starts_with("k0-debug:"))
        .context("the observer logged its k0-debug line")?;
    let rest = line.strip_prefix("k0-debug:").unwrap().trim();
    let mut before_comparable = None;
    let mut after_truncated = None;
    let mut after_exit = None;
    let mut after_exit_routes = None;
    let mut after_comparable = None;
    for part in rest.split_whitespace() {
        let (key, value) = part.split_once('=').context("k0-debug part")?;
        match key {
            "before_comparable" => before_comparable = Some(parse_loss_array(value)?),
            "after_truncated" => after_truncated = Some(value.parse::<u64>()?),
            "after_exit" => after_exit = Some(value.parse::<u64>()?),
            "after_exit_routes" => after_exit_routes = Some(parse_route_array(value)?),
            "after_comparable" => after_comparable = Some(parse_loss_array(value)?),
            _ => bail!("unknown k0-debug key {key:?}"),
        }
    }
    Ok(K0DebugCounts {
        before_comparable: before_comparable.context("k0-debug before_comparable")?,
        after_truncated: after_truncated.context("k0-debug after_truncated")?,
        after_exit: after_exit.context("k0-debug after_exit")?,
        after_exit_routes: after_exit_routes.context("k0-debug after_exit_routes")?,
        after_comparable: after_comparable.context("k0-debug after_comparable")?,
    })
}

fn parse_loss_array(text: &str) -> Result<[u64; 2]> {
    let inner = text
        .strip_prefix('[')
        .and_then(|text| text.strip_suffix(']'))
        .context("loss array brackets")?;
    let mut parts = inner.split(',');
    let mut out = [0u64; 2];
    for slot in &mut out {
        *slot = parts
            .next()
            .context("loss array arity")?
            .trim()
            .parse::<u64>()?;
    }
    ensure!(parts.next().is_none(), "loss array arity");
    Ok(out)
}

fn parse_route_array(text: &str) -> Result<[u64; 3]> {
    let inner = text
        .strip_prefix('[')
        .and_then(|text| text.strip_suffix(']'))
        .context("route array brackets")?;
    let mut parts = inner.split(',');
    let mut out = [0u64; 3];
    for slot in &mut out {
        *slot = parts
            .next()
            .context("route array arity")?
            .trim()
            .parse::<u64>()?;
    }
    ensure!(parts.next().is_none(), "route array arity");
    Ok(out)
}

/// The gate-less short-run shape: the selection names C_Sign, and the
/// run either renders exactly — the detail's entered/returned counts
/// and what the opening reading already held add up to the main report's
/// C_Sign calls, so no call the aggregate saw is lost (the child starts
/// before that reading, and a slow observer takes it after first calls) —
/// or fails closed: as `broad_stopping` with the truncation in the same
/// report (loader records that arrive after the view retires reject as
/// real truncation; same constraint as the exec cell), or as
/// `broad_plan_topology` for a torn window, which a child that calls
/// while the opening reading is taken causes. The ledger count (four clean signs, already ensured by
/// the driver) and the aggregate count (also four: the uprobes attach
/// before the child is released) keep the render comparison
/// non-vacuous. T-2 prints truncation plus comparable/exit-only
/// counts on both paths and gates renders on comparable losses
/// standing still, so a regression of the exit-only split fails.
fn require_detail_matches_main_counts(document: &serde_json::Value, log: &str) -> Result<()> {
    let selected = &document["evidence"]["selected_detail"];
    let record = &selected["selection"];
    ensure!(
        record["endpoint"] == serde_json::json!("C_Sign"),
        "selection names C_Sign: {record}"
    );
    let debug = parse_k0_debug_counts(log)?;
    let (opened_entered, opened_returned, torn) = parse_k0_window_line(log)?;
    // The main report has all four calls, whatever became of the detail: a
    // refused or torn window must not hide a call the product lost.
    let functions = document["functions"]
        .as_array()
        .context("functions array")?;
    let row = functions
        .iter()
        .find(|function| {
            function["names"]
                .as_array()
                .is_some_and(|names| names.iter().any(|name| name == "C_Sign"))
        })
        .context("main report carries C_Sign")?;
    let main_calls = row["calls"].as_u64().context("main C_Sign calls")?;
    let main_errors = row["errors"].as_u64().context("main C_Sign errors")?;
    ensure!(
        main_calls == 4 && main_errors == 0,
        "the aggregate saw all four ledger calls: {row}"
    );
    if record.get("refusal").is_some() {
        let reason = record["refusal"].as_str().context("void reason")?;
        let truncated = document["evidence"]["discovery_truncated"]
            .as_u64()
            .context("the report carries its truncation count")?;
        ensure!(
            debug.after_truncated == truncated,
            "debug and report truncation agree: {} vs {truncated}",
            debug.after_truncated,
        );
        eprintln!(
            "k0-live-gateless-cell: void reason = {reason} (discovery_truncated={truncated} exit={} routes={:?} comparable={:?}->{:?})",
            debug.after_exit,
            debug.after_exit_routes,
            debug.before_comparable,
            debug.after_comparable,
        );
        ensure!(
            (reason == "broad_stopping" && truncated >= 1)
                || (reason == "broad_plan_topology" && torn),
            "the short run fails closed with evidence: {record} torn={torn}"
        );
        ensure!(selected.get("detail").is_none(), "no detail on a void");
        ensure!(
            selected.get("aggregate").is_none(),
            "no aggregate on a void"
        );
        ensure!(selected.get("lineage").is_none(), "no lineage on a void");
        return Ok(());
    }
    let slot = record["slot"].as_u64().context("selection slot")?;
    let detail = selected.get("detail").context("detail renders")?;
    let rows = detail["rows"].as_array().context("detail rows")?;
    ensure!(rows.len() == 1, "Detail carries only the selected slot");
    ensure!(rows[0]["slot"] == serde_json::json!(slot), "detail slot");
    let entered = rows[0]["entered"].as_u64().context("detail entered")?;
    let returned = rows[0]["returned"].as_u64().context("detail returned")?;
    let errors = rows[0]["errors"].as_u64().context("detail errors")?;
    // Torn-read check: every counted return adds exactly one
    // return-value count, so a rendered row's `rv_counts` sum equals
    // its `returned` delta; anything else fails the cell instead of
    // passing a disagreeing row.
    let rv_counts = rows[0]["rv_counts"]
        .as_object()
        .context("detail rv_counts")?;
    let mut rv_sum = 0u128;
    for (rv, count) in rv_counts {
        rv_sum += u128::from(count.as_u64().with_context(|| format!("rv_counts[{rv}]"))?);
    }
    ensure!(
        rv_sum == u128::from(returned),
        "detail rv_counts sum equals returned: {rv_sum} vs {returned}"
    );
    let truncated = document["evidence"]["discovery_truncated"]
        .as_u64()
        .context("the report carries its truncation count")?;
    ensure!(
        debug.after_truncated == truncated,
        "debug and report truncation agree: {} vs {truncated}",
        debug.after_truncated,
    );
    eprintln!(
        "k0-live-gateless-cell: main={main_calls}/{main_errors} detail={entered}/{returned}/{errors} opened={opened_entered}/{opened_returned} (discovery_truncated={truncated} exit={} routes={:?} comparable={:?}->{:?})",
        debug.after_exit, debug.after_exit_routes, debug.before_comparable, debug.after_comparable,
    );
    ensure!(
        entered + opened_entered == main_calls
            && returned + opened_returned == main_calls
            && errors == 0,
        "detail equals the main report past the opening reading: \
         detail={entered}/{returned}/{errors} opened={opened_entered}/{opened_returned} \
         main={main_calls}"
    );
    ensure!(
        debug.after_comparable == debug.before_comparable,
        "a render grows no comparable loss: {:?} -> {:?}",
        debug.before_comparable,
        debug.after_comparable,
    );
    Ok(())
}

#[test]
#[ignore = "privileged K0 cell (root with gcc, softhsm2-util, SoftHSM2 and an observer binary): profile --pid --select-endpoint counts whose target does four C_Sign calls and exits before the duration ends"]
fn k0_live_pid_exit_in_window_counts_lp64() -> Result<()> {
    if env!("P11SCOPE_COUNTER_OBJECTS_ENABLED") != "1" {
        crate::attach::counter_banks::assert_counter_build_omitted_twin(
            "metrics::k0_live_cells::k0_live_pid_exit_in_window_counts_lp64",
        );
        return Ok(());
    }
    let module = softhsm_path()?;
    let observer = observer_binary()?;
    let workload = K0Workload::build(&module)?;
    let outcome = k0_pid_exit_inner(&workload, &module, &observer);
    keep_workload_on_failure(workload, outcome, "K0PE")
}

fn k0_pid_exit_inner(workload: &K0Workload, module: &str, observer: &Path) -> Result<()> {
    let out = workload.path("k0pe.json");
    let log = workload.path("k0pe.observer.log");
    let gate = workload.path("k0pe.gate");
    let ledger_out = workload.path("k0pe.ledger.out");
    // Four main-phase iterations, one clean C_Sign each, then the
    // target exits (no --hold) while the observer's duration still
    // runs: the exit lands strictly inside the window.
    let mut target = workload.spawn_mech(&ledger_out, module, &gate, 4, false)?;
    target.wait_for("READY ", Duration::from_secs(60))?;
    let pid = target.child.id();
    let mut child = spawn_observer(observer, pid, 60, &out, &log)?;
    wait_for_observer_row(
        &log,
        CAPTURE_READY_NEEDLE,
        &mut child,
        &out,
        Duration::from_secs(120),
    )?;
    require_attached_probes(&log, &out)?;
    std::fs::write(&gate, b"open\n")?;
    target.wait_for("DONE ", Duration::from_secs(60))?;
    let exited = target.child.wait().context("reaping the target")?;
    ensure!(exited.success(), "the target exited {exited}");
    let status = wait_for_observer_stop(&mut child, &log, &out, Duration::from_secs(180))?;
    ensure!(
        status.success(),
        "observer exited {status}: {}",
        observer_evidence(&log, &out, &format!("exited {status}"))
    );
    let (entered, bad) = ledger_main_counts(&ledger_out, "C_Sign")?;
    ensure!(entered == 4 && bad == 0, "workload did 4 clean signs");
    let document: serde_json::Value =
        serde_json::from_str(&std::fs::read_to_string(&out).context("reading -o JSON")?)?;
    require_exit_outcome(&document)
}

fn k0_exec_inner(workload: &K0Workload, module: &str, observer: &Path) -> Result<()> {
    let out = workload.path("k0x.json");
    let log = workload.path("k0x.observer.log");
    let gate = workload.path("k0x.gate");
    let gates = workload.path("k0x.gates");
    let ledger_out = workload.path("k0x.ledger.out");
    // Generation 0 runs 2 iterations, execs the same ledger binary,
    // and generation 1 runs 4: every image's count is distinct, and
    // the same provider maps on both sides of the exec.
    let mut target = workload.spawn_chain(&ledger_out, module, &gate, &gates, 2)?;
    target.wait_for_line(
        &["WATCH_READY", "gen=0", "phase=go"],
        "gen0 go",
        Duration::from_secs(60),
    )?;
    std::fs::write(c8_gate(&gates, 0, "go"), b"open\n")?;
    target.wait_for("READY ", Duration::from_secs(60))?;
    let pid = target.child.id();
    let mut child = spawn_observer(observer, pid, 150, &out, &log)?;
    wait_for_observer_row(
        &log,
        CAPTURE_READY_NEEDLE,
        &mut child,
        &out,
        Duration::from_secs(120),
    )?;
    require_attached_probes(&log, &out)?;
    std::fs::write(&gate, b"open\n")?;
    target.wait_for_line(&["DONE", "gen=0"], "gen0 done", Duration::from_secs(60))?;
    std::fs::write(c8_gate(&gates, 0, "next"), b"open\n")?;
    target.wait_for_line(
        &["WATCH_READY", "gen=1", "phase=go"],
        "gen1 go",
        Duration::from_secs(60),
    )?;
    std::fs::write(c8_gate(&gates, 1, "go"), b"open\n")?;
    target.wait_for_line(&["DONE", "gen=1"], "gen1 done", Duration::from_secs(60))?;
    std::fs::write(c8_gate(&gates, 1, "next"), b"open\n")?;
    // The exec lands strictly inside the window: after the
    // selection-time read (first frame precedes the gate) and before
    // the close read (DONE gen=1 precedes observer stop).
    let status = wait_for_observer_stop(&mut child, &log, &out, Duration::from_secs(240))?;
    target.ensure_alive("at observer stop")?;
    target.kill();
    ensure!(
        status.success(),
        "observer exited {status}: {}",
        observer_evidence(&log, &out, &format!("exited {status}"))
    );
    let text = std::fs::read_to_string(&ledger_out)?;
    ensure!(
        text.lines()
            .any(|line| line.starts_with("EXEC ") && line.contains("gen=0")),
        "gen0 execed mid-window"
    );
    let document: serde_json::Value =
        serde_json::from_str(&std::fs::read_to_string(&out).context("reading -o JSON")?)?;
    let selected = &document["evidence"]["selected_detail"];
    let record = &selected["selection"];
    ensure!(
        record["endpoint"] == serde_json::json!("C_Sign"),
        "selection names C_Sign: {record}"
    );
    // The exec voids the detail, but the refusal word depends on load:
    // the contract checks truncation growth (step 1) before the exec
    // witness (step 3), and the post-exec loader rescan under load
    // leaves exec-caused truncation behind, which voids as
    // `broad_stopping`. That arm is only accepted with the truncation
    // in the same report, so a lost exec witness cannot hide behind
    // it: quiet runs still take the caller-changed path. Only that path
    // shows that the exec itself was seen.
    let reason = record["refusal"]
        .as_str()
        .context("the exec voids the detail")?;
    let truncated = document["evidence"]["discovery_truncated"]
        .as_u64()
        .context("the report carries its truncation count")?;
    eprintln!("k0-live-exec-cell: void reason = {reason} (discovery_truncated={truncated})");
    ensure!(
        reason == "promotion_caller_changed" || (reason == "broad_stopping" && truncated >= 1),
        "the exec voids the detail: {record}"
    );
    ensure!(selected.get("detail").is_none(), "no detail on a void");
    ensure!(
        selected.get("aggregate").is_none(),
        "no window aggregate on a void"
    );
    ensure!(selected.get("lineage").is_none(), "no lineage on a void");
    // The void is attribution, not loss: the pre-exec calls stay in
    // the main report's aggregate (post-exec calls may add more once
    // the links re-fire).
    let functions = document["functions"]
        .as_array()
        .context("functions array")?;
    let row = functions
        .iter()
        .find(|function| {
            function["names"]
                .as_array()
                .is_some_and(|names| names.iter().any(|name| name == "C_Sign"))
        })
        .context("main report carries C_Sign")?;
    ensure!(
        row["calls"].as_u64().unwrap_or(0) >= 2,
        "pre-exec calls stay aggregated: {row}"
    );
    Ok(())
}
