
/// One instrumented full-transition leg under an explicit schedule (PID
/// cell, diagnostics always enabled). The A phase is strict: unanimous
/// milestones, the pinned per-edge trajectory and the startup gate, exactly
/// as in `run_wrap_cell`, plus per-round/pass timestamps and
/// stop-calls-per-pass counts. Shared, fence and proof phases keep strict
/// count facts (withholding, attribution bounds) and retain bounded deviation
/// detail before the caller fails qualification. The recorder footer is read and logged
/// on every exit path before any error returns.
fn run_transition_pilot(schedule: &WrapSchedule) -> Result<PilotReport> {
    let counted = schedule.counted;
    let shared = schedule.shared;
    let mut workload = WrapWorkload::spawn_schedule(schedule)?;
    workload.check_providers('A')?;
    workload.check_commons()?;
    let events = workload.dir.path().join("events.jsonl");
    let diagnostics = workload.dir.path().join("diagnostics.jsonl");
    let pid = workload.process.pid();
    let start = Instant::now();
    let state = Cell::new((0u8, 0u64));
    let fence_k = Cell::new(0u64);
    let view = RefCell::new(PassView::default());
    let failure = RefCell::new(None::<anyhow::Error>);
    let outcome = RefCell::new(None::<PilotOutcome>);
    let gate = RefCell::new(StartupGate::new());
    let stop_calls = Cell::new(0u64);
    let last_sample_turns = Cell::new(0u64);
    let pass_samples = RefCell::new(Vec::<PilotPassSample>::new());
    let round_samples = RefCell::new(Vec::<PilotRoundSample>::new());
    let a_milestones = RefCell::new(Vec::new());
    let phase_enter_pass = Cell::new(0u64);
    let stop = || {
        let advance = || -> Result<bool> {
            stop_calls.set(stop_calls.get() + 1);
            if failure.borrow().is_some() {
                return Ok(true);
            }
            if outcome.borrow().is_some() {
                return Ok(true);
            }
            if start.elapsed() >= Duration::from_secs(schedule.run_seconds) {
                let view = view.borrow();
                let rounds = round_samples.borrow();
                bail!(
                    "G21 pilot exceeded{}s, phase={:?} k={} A={:?} B={:?} passes={} stop_calls={} gate_traj={:?} rounds_validated={} evidence={:?}",
                    schedule.run_seconds,
                    state.get(),
                    fence_k.get(),
                    PassView::side_summary(&view.a),
                    PassView::side_summary(&view.b),
                    view.commits,
                    stop_calls.get(),
                    gate.borrow().trajectory,
                    rounds.len(),
                    view.evidence,
                );
            }
            if state.get().0 == 7 {
                return Ok(true);
            }
            let mut view = view.borrow_mut();
            let commits_before = view.commits;
            let advanced = view.refresh(&events, pid)?;
            let new_commits = view.commits - commits_before;
            if new_commits > 0 {
                let calls = stop_calls.get();
                let turns = calls - last_sample_turns.get();
                last_sample_turns.set(calls);
                let elapsed_ms = start.elapsed().as_millis();
                eprintln!(
                    "G21_PILOT_PASS passes={} elapsed_ms={elapsed_ms} turns_since_last={turns} batch={new_commits}",
                    view.commits
                );
                pass_samples.borrow_mut().push(PilotPassSample {
                    passes: view.commits,
                    elapsed_ms,
                    stop_calls: turns,
                    batch: new_commits,
                });
            }
            if !advanced {
                return Ok(false);
            }
            let caller = view.caller_id.clone().unwrap_or_default();
            let passes = view.commits;
            let calls = stop_calls.get();
            match state.get() {
                (0, _) => {
                    // Wait for all 32 A edges armed, then issue round 1.
                    if !PassView::side_armed(&view.a) {
                        return Ok(false);
                    }
                    workload.command("ready", "ready", 0)?;
                    workload.command("count", "a-done", 1)?;
                    pilot_note_round(&round_samples, "a-issued", 1, &start, passes, calls);
                    state.set((1, 1));
                }
                (1, round) => {
                    // Strict A milestones, as in the gate: unanimous edges,
                    // pinned per-edge trajectory, stable fence disposition.
                    let Some(counts) = view.a_counts() else {
                        return Ok(false);
                    };
                    let k_now = startup_fence_repeats(&view.evidence, &caller);
                    let prev = if round == 1 {
                        0
                    } else {
                        expected_a(round - 1, fence_k.get())
                    };
                    if round == 2 {
                        let stale =
                            counts.iter().all(|count| *count == prev) && k_now == fence_k.get();
                        if stale
                            || !startup_round_ready(&gate, round, &counts, &view.evidence, &caller)?
                        {
                            return Ok(false);
                        }
                        let k = check_startup_round_as(
                            round,
                            &counts,
                            &view.evidence,
                            &caller,
                            Some(fence_k.get()),
                            counted,
                        )?;
                        fence_k.set(k);
                        a_milestones.borrow_mut().push((round, counts.clone()));
                        pilot_note_round(&round_samples, "a-validated", 2, &start, passes, calls);
                        workload.command("count", "a-done", 3)?;
                        pilot_note_round(&round_samples, "a-issued", 3, &start, passes, calls);
                        state.set((1, 3));
                    } else {
                        let target = expected_a(round, fence_k.get());
                        if !counts.iter().all(|count| *count == target) {
                            ensure!(
                                counts
                                    .iter()
                                    .all(|count| *count == prev || *count == target),
                                "pilot A edge left the issued rounds at round-{round}: {counts:?} k_now={k_now}"
                            );
                            if round == 1 {
                                ensure!(k_now == 0, "pilot round 1 fenced: k_now={k_now}");
                            } else {
                                ensure!(
                                    k_now == fence_k.get(),
                                    "pilot startup disposition changed mid-run: k_now={k_now} validated={}",
                                    fence_k.get()
                                );
                            }
                            return Ok(false);
                        }
                        let prior = if round == 1 {
                            None
                        } else {
                            Some(fence_k.get())
                        };
                        let k = check_startup_round_as(
                            round,
                            &counts,
                            &view.evidence,
                            &caller,
                            prior,
                            counted,
                        )?;
                        fence_k.set(k);
                        a_milestones.borrow_mut().push((round, counts.clone()));
                        pilot_note_round(
                            &round_samples,
                            "a-validated",
                            round,
                            &start,
                            passes,
                            calls,
                        );
                        if round < counted {
                            workload.command("count", "a-done", round + 1)?;
                            pilot_note_round(
                                &round_samples,
                                "a-issued",
                                round + 1,
                                &start,
                                passes,
                                calls,
                            );
                            state.set((1, round + 1));
                        } else {
                            workload.command("load-b", "b-ready", 0)?;
                            workload.check_providers('B')?;
                            phase_enter_pass.set(passes);
                            state.set((2, 0));
                        }
                    }
                }
                (2, _) if PassView::side_armed(&view.b) => {
                    workload.command("shared", "shared-done", 1)?;
                    pilot_note_round(&round_samples, "shared-issued", 1, &start, passes, calls);
                    phase_enter_pass.set(passes);
                    state.set((3, 1));
                }
                // Each issued unit waits for exactly32 caller/range
                // disclosures. Per-pair identity and retained original
                // reads are checked on the complete bounded final export.
                (3, round) => {
                    let k = fence_k.get();
                    let a_counts = view
                        .a_counts()
                        .context("pilot A edges missing in shared phase")?;
                    let b_counts = view
                        .b_counts()
                        .context("pilot B edges missing in shared phase")?;
                    ensure!(
                        a_counts
                            .iter()
                            .all(|count| *count == expected_a(counted, k))
                            && b_counts.iter().all(|count| *count == 0),
                        "pilot shared calls escaped withholding: A={a_counts:?} B={b_counts:?} k={k}"
                    );
                    let modules_a = view.modules_a().context("pilot A module ids missing")?;
                    let modules_b = view.modules_b().context("pilot B module ids missing")?;
                    let checkpoint =
                        check_retirement_shared_checkpoint(&view.evidence, &caller, counted, round);
                    let checkpoint_text = match &checkpoint {
                        Ok(()) => "ok".to_owned(),
                        Err(error) => format!("err {error:#}"),
                    };
                    if checkpoint.is_ok() {
                        pilot_note_round(
                            &round_samples,
                            "shared-validated",
                            round,
                            &start,
                            passes,
                            calls,
                        );
                        if round < shared {
                            workload.command("shared", "shared-done", round + 1)?;
                            pilot_note_round(
                                &round_samples,
                                "shared-issued",
                                round + 1,
                                &start,
                                passes,
                                calls,
                            );
                            phase_enter_pass.set(passes);
                            state.set((3, round + 1));
                        } else {
                            workload.command("unload-a", "a-unmapped", 0)?;
                            phase_enter_pass.set(passes);
                            state.set((4, 0));
                        }
                    } else if passes - phase_enter_pass.get() > PILOT_SHARED_ROUND_PASS_BOUND {
                        let detail = describe_shared_evidence(
                            &view.evidence,
                            &modules_a,
                            &modules_b,
                            round,
                            &caller,
                            counted,
                        );
                        eprintln!(
                            "G21_PILOT_SHARED_DEVIATION round={round} elapsed_ms={} passes={passes} checkpoint={checkpoint_text} {detail}",
                            start.elapsed().as_millis(),
                        );
                        *outcome.borrow_mut() =
                            Some(PilotOutcome::SharedOracleDeviation { round, detail });
                        state.set((7, 0));
                    }
                }
                (4, _)
                    if view.a.len() == TARGETS as usize
                        && view.a.values().all(|edge| edge["presence"] == "unloaded") =>
                {
                    workload.command("fence", "fence-done", 1)?;
                    pilot_note_round(&round_samples, "fence-issued", 1, &start, passes, calls);
                    phase_enter_pass.set(passes);
                    state.set((5, 0));
                }
                (5, _) => {
                    // The fence must not be attributed (strict count fact);
                    // its gap evidence shape characterizes on deviation.
                    let b_counts = view
                        .b_counts()
                        .context("pilot B edges missing in fence phase")?;
                    ensure!(
                        b_counts.iter().all(|count| *count == 0),
                        "pilot fence was attributed: B={b_counts:?}"
                    );
                    if fence_gap_repeats_as(&view.evidence, &caller, counted, shared) == TARGETS {
                        pilot_note_round(
                            &round_samples,
                            "fence-validated",
                            1,
                            &start,
                            passes,
                            calls,
                        );
                        workload.command("proof", "final-calls", 1)?;
                        pilot_note_round(&round_samples, "proof-issued", 1, &start, passes, calls);
                        phase_enter_pass.set(passes);
                        state.set((6, 0));
                    } else if passes - phase_enter_pass.get() > PILOT_FENCE_PASS_BOUND {
                        let detail = describe_gap_evidence(&view.evidence);
                        eprintln!(
                            "G21_PILOT_FENCE_DEVIATION elapsed_ms={} passes={passes} {detail}",
                            start.elapsed().as_millis()
                        );
                        *outcome.borrow_mut() = Some(PilotOutcome::FenceOracleDeviation { detail });
                        state.set((7, 0));
                    }
                }
                (6, _) => {
                    let k = fence_k.get();
                    let a_counts = view
                        .a_counts()
                        .context("pilot A edges missing in proof phase")?;
                    let b_counts = view
                        .b_counts()
                        .context("pilot B edges missing in proof phase")?;
                    ensure!(
                        a_counts
                            .iter()
                            .all(|count| *count == expected_a(counted, k)),
                        "pilot A history changed during proof: A={a_counts:?} k={k}"
                    );
                    if b_counts.iter().all(|count| *count == 1) {
                        pilot_note_round(
                            &round_samples,
                            "proof-validated",
                            1,
                            &start,
                            passes,
                            calls,
                        );
                        *outcome.borrow_mut() = Some(PilotOutcome::ProofReached);
                        state.set((7, 0));
                    } else {
                        ensure!(
                            b_counts.iter().all(|count| *count <= 1),
                            "pilot B recovered the wrong count: B={b_counts:?}"
                        );
                        if passes - phase_enter_pass.get() > PILOT_PROOF_PASS_BOUND {
                            let detail =
                                format!("B={b_counts:?} {}", describe_gap_evidence(&view.evidence));
                            eprintln!(
                                "G21_PILOT_PROOF_UNREACHED elapsed_ms={} passes={passes} {detail}",
                                start.elapsed().as_millis()
                            );
                            *outcome.borrow_mut() = Some(PilotOutcome::ProofUnreached { detail });
                            state.set((7, 0));
                        }
                    }
                }
                _ => {}
            }
            Ok(state.get().0 == 7)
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
        Some(Duration::from_secs(schedule.run_seconds)),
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
    // The footer exports on every exit path: read and log it before any
    // error below returns.
    let (records, footer_note, parsed_complete) = read_pilot_records(&diagnostics);
    let footer = records
        .last()
        .cloned()
        .filter(|row| row["kind"] == "footer");
    eprintln!(
        "G21_PILOT_FOOTER exit={code} records={} footer={} note={footer_note}",
        records.len(),
        footer
            .as_ref()
            .map(std::string::ToString::to_string)
            .unwrap_or_else(|| "none".to_owned()),
    );
    let engine_passes = serde_json::from_slice::<serde_json::Value>(&stdout)
        .ok()
        .and_then(|document| document["observation"]["passes"].as_u64());
    let build_report = |outcome: PilotOutcome, ledger_summary: String| PilotReport {
        outcome,
        k: fence_k.get(),
        passes: view.borrow().commits,
        stop_calls: stop_calls.get(),
        elapsed_ms: start.elapsed().as_millis(),
        rounds: round_samples.borrow().clone(),
        pass_samples: pass_samples.borrow().clone(),
        footer: footer.clone(),
        ledger_summary,
        engine_passes,
    };
    if let Some(error) = failure.borrow_mut().take() {
        let cancel = pilot_cancel_workload(&mut workload);
        let ledger_summary = read_pilot_ledger_summary(&workload);
        let report = build_report(
            PilotOutcome::ProofUnreached {
                detail: format!("pilot failed: {error:#}"),
            },
            ledger_summary,
        );
        eprintln!(
            "G21_PILOT_REPORT outcome=failed k={} passes={} stop_calls={} elapsed_ms={} engine_passes={:?} stats=[{}] workload=[{cancel}] ledger=[{}]",
            report.k,
            report.passes,
            report.stop_calls,
            report.elapsed_ms,
            report.engine_passes,
            pilot_summary_stats(&report),
            report.ledger_summary,
        );
        return Err(error);
    }
    ensure!(
        code == 0 && state.get().0 == 7,
        "G21 pilot phase incomplete: exit={code}, phase={:?}",
        state.get()
    );
    match outcome.borrow_mut().take() {
        Some(PilotOutcome::ProofReached) => {
            workload.command("stop", "done", 0)?;
            ensure!(workload.process.child.wait()?.success());
            check_native_ledger_schedule(&workload, counted, shared)?;
            // The `ended` row is the run's last write, so it always sits
            // in the live file (rotations only move earlier rows aside).
            let mut from_start = 0;
            let terminal_events = new_lines(&events, &mut from_start)?;
            ensure!(
                terminal_events
                    .last()
                    .is_some_and(|row| row["kind"] == "ended"),
                "pilot public event stream lacks terminal end"
            );
            let k = fence_k.get();
            verify_final_view_gaps(&mut view.borrow_mut(), &events, pid, k, counted, shared)?;
            {
                let view = view.borrow();
                let caller = view.caller_id.as_deref().context("pilot caller missing")?;
                let modules_a = view.modules_a().context("pilot A module ids missing")?;
                let modules_b = view.modules_b().context("pilot B module ids missing")?;
                ensure!(
                    parsed_complete,
                    "pilot diagnostic parsing incomplete: {footer_note}"
                );
                let length = std::fs::metadata(&diagnostics)?.len();
                check_bounded_pilot_export(&records, length, pid)?;
                check_shared_pair_dispositions(
                    &records,
                    caller,
                    &modules_a,
                    &modules_b,
                    counted,
                    shared,
                    &ACommittedMilestones {
                        k,
                        rounds: a_milestones.borrow().clone(),
                    },
                )?;
                let document: serde_json::Value = serde_json::from_slice(&stdout)?;
                let primary_caller = primary_pid_caller(&document, pid)?;
                ensure!(
                    primary_caller["id"] == caller,
                    "pilot primary caller changed"
                );
                primary_facts_core_schedule(&document, pid, k, primary_caller, counted)?;
                let b_modules = wrap_b_modules(&document, pid)?;
                ensure!(
                    b_modules == modules_b.into_iter().collect(),
                    "pilot final B module ids differ from live indexed identities"
                );
            }
            let ledger_summary = read_pilot_ledger_summary(&workload);
            let report = build_report(PilotOutcome::ProofReached, ledger_summary);
            eprintln!(
                "G21_PILOT_REPORT outcome=proof-reached k={} passes={} stop_calls={} elapsed_ms={} engine_passes={:?} stats=[{}] ledger=[{}]",
                report.k,
                report.passes,
                report.stop_calls,
                report.elapsed_ms,
                report.engine_passes,
                pilot_summary_stats(&report),
                report.ledger_summary,
            );
            Ok(report)
        }
        Some(outcome) => {
            let tag = outcome.tag().to_owned();
            let cancel = pilot_cancel_workload(&mut workload);
            let ledger_summary = read_pilot_ledger_summary(&workload);
            let report = build_report(outcome, ledger_summary);
            eprintln!(
                "G21_PILOT_REPORT outcome={tag} k={} passes={} stop_calls={} elapsed_ms={} engine_passes={:?} stats=[{}] workload=[{cancel}] ledger=[{}]",
                report.k,
                report.passes,
                report.stop_calls,
                report.elapsed_ms,
                report.engine_passes,
                pilot_summary_stats(&report),
                report.ledger_summary,
            );
            Ok(report)
        }
        None => bail!(
            "G21 pilot finished without an outcome at phase {:?}",
            state.get()
        ),
    }
}

/// A complete short pilot uses the default capacities without any evicted,
/// filtered or omitted history. This does not substitute for the full wrap
/// contract, which separately requires both rings to have actually evicted.
fn check_bounded_pilot_export(records: &[serde_json::Value], bytes: u64, pid: u32) -> Result<()> {
    let header = records.first().context("pilot header missing")?;
    let footer = records.last().context("pilot footer missing")?;
    ensure!(
        header["kind"] == "header"
            && header["scope"] == "pid"
            && header["mode"] == "native"
            && header["pid_filter"] == pid
            && header["limits"]["ordinary_records"] == 24576
            && header["limits"]["exceptional_records"] == 8192
            && header["limits"]["heap_bytes"]
                .as_u64()
                .is_some_and(|heap| heap <= 16 * 1024 * 1024 - 8192),
        "pilot must use the bounded default native PID recorder"
    );
    ensure!(
        records.len() >= 2
            && bytes <= 64 * 1024 * 1024
            && footer["kind"] == "footer"
            && footer["diagnostics_complete"] == true
            && footer["counter_overflow"] == false
            && footer["sequence_exhausted"] == false
            && footer["oversized_records"] == 0
            && footer["records_written"] == records.len() as u64 - 2
            && footer["bytes_written"] == bytes,
        "pilot diagnostic export is incomplete"
    );
    let names = [
        "count_observation",
        "ownership_transition",
        "count_decision",
        "publication",
        "capture_health",
    ];
    let mut observed = [0u64; 5];
    for (index, row) in records[1..records.len() - 1].iter().enumerate() {
        ensure!(
            row["seq"] == index as u64 + 1,
            "pilot diagnostic history has a sequence hole"
        );
        let kind = names
            .iter()
            .position(|name| row["kind"] == *name)
            .context("unknown pilot record kind")?;
        observed[kind] += 1;
    }
    let kinds = footer["kinds"].as_array().context("pilot kind counters")?;
    ensure!(kinds.len() == names.len(), "pilot kind counters missing");
    for (kind, retained) in kinds.iter().zip(observed) {
        let keys: BTreeSet<_> = kind
            .as_object()
            .context("pilot kind counters object")?
            .keys()
            .map(String::as_str)
            .collect();
        ensure!(
            keys == BTreeSet::from(["produced", "retained", "evicted", "filtered", "omitted"])
                && kind["produced"] == retained
                && kind["retained"] == retained
                && kind["evicted"] == 0
                && kind["filtered"] == 0
                && kind["omitted"] == 0,
            "complete bounded pilot requires all actual kind history: {kind}"
        );
    }
    Ok(())
}

/// Read the pilot diagnostics export tolerantly: every parseable line is
/// kept, unparseable lines only count into the note. The pilot export is
/// small (no wrap), so a full read is cheap on every exit path. The boolean
/// prevents the tolerant failure report from qualifying a malformed export.
fn read_pilot_records(path: &Path) -> (Vec<serde_json::Value>, String, bool) {
    let file = match std::fs::File::open(path) {
        Ok(file) => file,
        Err(error) => return (Vec::new(), format!("open failed: {error}"), false),
    };
    let mut bytes = Vec::new();
    if file
        .take(64 * 1024 * 1024 + 1)
        .read_to_end(&mut bytes)
        .is_err()
    {
        return (Vec::new(), "read failed".to_owned(), false);
    }
    if bytes.len() > 64 * 1024 * 1024 {
        return (
            Vec::new(),
            format!("{} bytes exceed 64MiB", bytes.len()),
            false,
        );
    }
    let mut records = Vec::new();
    let mut skipped = 0u64;
    for line in bytes
        .split(|byte| *byte == b'\n')
        .filter(|line| !line.is_empty())
    {
        match serde_json::from_slice(line) {
            Ok(row) => records.push(row),
            Err(_) => skipped += 1,
        }
    }
    (
        records,
        format!("bytes={} skipped_lines={skipped}", bytes.len()),
        skipped == 0,
    )
}

/// Native ledger summary for the pilot's workload tempdir, tolerating a
/// cancelled (partial) ledger: only complete lines are read, so a torn
/// tail row cannot fail the summary.
fn read_pilot_ledger_summary(workload: &WrapWorkload) -> String {
    let mut offset = 0;
    let calls =
        new_lines(&workload.dir.path().join("calls.jsonl"), &mut offset).unwrap_or_default();
    let mut offset = 0;
    let acks = new_lines(&workload.process.out, &mut offset).unwrap_or_default();
    pilot_ledger_summary(&calls, &acks)
}

/// Cancel a mid-schedule pilot workload: SIGTERM first so the fixture's
/// `wait_command` fails through its normal cancel path (writing the
/// `complete:false` terminal row), SIGKILL only if it does not exit.
fn pilot_cancel_workload(workload: &mut WrapWorkload) -> String {
    let pid = workload.process.pid();
    // SAFETY: kill sends a signal to the owned workload PID only; the
    // return code is recorded, and exit is always reaped below.
    let term = unsafe { libc::kill(pid as libc::pid_t, libc::SIGTERM) };
    let mut waited = None;
    for _ in 0..100 {
        match workload.process.child.try_wait() {
            Ok(Some(status)) => {
                waited = Some(format!("{status}"));
                break;
            }
            Ok(None) => std::thread::sleep(Duration::from_millis(100)),
            Err(error) => {
                waited = Some(format!("wait-error {error}"));
                break;
            }
        }
    }
    if waited.is_none() {
        let _ = workload.process.child.kill();
        waited = Some(format!(
            "SIGKILL fallback: {:?}",
            workload.process.child.wait()
        ));
    }
    format!(
        "sigterm_rc={term} exit={}",
        waited.unwrap_or_else(|| "unknown".to_owned())
    )
}

/// Pilot cadence summary from the round/pass samples: A-round pass costs
/// overall and steady-state (rounds 4..=counted, past startup transients),
/// mean seconds/pass and stop-calls/pass, and the worst A round. Pure so
/// unit tests pin the arithmetic without a live run.
fn pilot_summary_stats(report: &PilotReport) -> String {
    let validated: Vec<&PilotRoundSample> = report
        .rounds
        .iter()
        .filter(|sample| sample.phase == "a-validated")
        .collect();
    let mut pass_deltas = Vec::new();
    let mut steady_passes = 0u64;
    let mut steady_ms = 0u128;
    let mut steady_turns = 0u64;
    let mut steady_rounds = 0u64;
    let mut worst = (0u64, 0u64);
    for pair in validated.windows(2) {
        let passes = pair[1].passes - pair[0].passes;
        let ms = pair[1].elapsed_ms - pair[0].elapsed_ms;
        pass_deltas.push(passes);
        if passes > worst.0 {
            worst = (passes, pair[1].round);
        }
        if pair[1].round >= 4 {
            steady_passes += passes;
            steady_ms += ms;
            steady_turns += pair[1].stop_calls - pair[0].stop_calls;
            steady_rounds += 1;
        }
    }
    let mean = |total: u64, count: usize| {
        if count == 0 {
            "none".to_owned()
        } else {
            format!("{:.2}", total as f64 / count as f64)
        }
    };
    let (sec_per_pass, turns_per_pass) =
        match (report.pass_samples.first(), report.pass_samples.last()) {
            (Some(first), Some(last)) if last.passes > first.passes => {
                let passes = last.passes - first.passes;
                let sec = (last.elapsed_ms - first.elapsed_ms) as f64 / 1000.0 / passes as f64;
                let turns: u64 = report
                    .pass_samples
                    .iter()
                    .map(|sample| sample.stop_calls)
                    .sum();
                let batches: u64 = report.pass_samples.iter().map(|sample| sample.batch).sum();
                (
                    format!("{sec:.3}"),
                    if batches == 0 {
                        "none".to_owned()
                    } else {
                        format!("{:.1}", turns as f64 / batches as f64)
                    },
                )
            }
            _ => ("none".to_owned(), "none".to_owned()),
        };
    format!(
        "a_rounds={} passes_per_round_all={} steady_rounds={steady_rounds} passes_per_round_steady={} sec_per_round_steady={} sec_per_pass={sec_per_pass} turns_per_pass={turns_per_pass} turns_per_round_steady={} worst_round={}@{}passes",
        validated.len(),
        mean(pass_deltas.iter().sum(), pass_deltas.len()),
        mean(steady_passes, steady_rounds as usize),
        if steady_rounds == 0 {
            "none".to_owned()
        } else {
            format!("{:.2}", steady_ms as f64 / 1000.0 / steady_rounds as f64)
        },
        mean(steady_turns, steady_rounds as usize),
        worst.1,
        worst.0,
    )
}

/// Footer per-kind counters for the final pilot line (the full footer is
/// already logged by `G21_PILOT_FOOTER` on every exit path).
fn pilot_footer_kinds(footer: &Option<serde_json::Value>) -> String {
    footer
        .as_ref()
        .and_then(|row| row.get("kinds"))
        .map(std::string::ToString::to_string)
        .unwrap_or_else(|| "none".to_owned())
}

/// Short full-transition pilot (C=32/S=4, PID cell, diagnostics enabled):
/// measures current-tip settling (passes/round, sec/pass, stop-calls per
/// pass), strict retirement/per-pair conservation, and footer production at
/// default cadence and default diagnostic capacities. Makes no wrap claim;
/// a deviation retains its bounded report and fails qualification.
#[test]
#[ignore = "root-owned BPF lane; parameterized C=32/S=4 full-transition pilot at default cadence, bounded540s"]
fn privileged_native_lane_pid_diagnostics_transition_pilot_lp64() -> Result<()> {
    let report = run_transition_pilot(&PILOT_SCHEDULE)?;
    eprintln!(
        "G21_PILOT_FINAL outcome={} k={} passes={} stop_calls={} elapsed_ms={} engine_passes={:?} stats=[{}] footer_kinds={} ledger=[{}]",
        report.outcome.tag(),
        report.k,
        report.passes,
        report.stop_calls,
        report.elapsed_ms,
        report.engine_passes,
        pilot_summary_stats(&report),
        pilot_footer_kinds(&report.footer),
        report.ledger_summary,
    );
    match &report.outcome {
        PilotOutcome::SharedOracleDeviation { round, detail } => {
            eprintln!("G21_PILOT_FINAL_SHARED round={round} {detail}");
        }
        PilotOutcome::FenceOracleDeviation { detail } | PilotOutcome::ProofUnreached { detail } => {
            eprintln!("G21_PILOT_FINAL_DETAIL {detail}");
        }
        PilotOutcome::ProofReached => {}
    }
    ensure!(
        matches!(&report.outcome, PilotOutcome::ProofReached),
        "G21 short transition did not qualify: {}",
        report.outcome.tag()
    );
    Ok(())
}

#[test]
fn operator_diagnostics_wrap_twin_pilot_shared_floor() -> Result<()> {
    let gaps_at = |rounds: u64| -> Vec<GapEvidence> {
        (1..=rounds)
            .map(|round| twin_range_gap("c0", 32 + round - 1, 32 + round, TARGETS))
            .collect()
    };
    ensure!(shared_round_floor(1, &gaps_at(1), "c0", 32));
    ensure!(shared_round_floor(3, &gaps_at(3), "c0", 32));
    ensure!(!shared_round_floor(2, &gaps_at(1), "c0", 32));
    let mut short = gaps_at(4);
    short[3].repeats = 16;
    ensure!(!shared_round_floor(4, &short, "c0", 32));
    ensure!(!shared_round_floor(4, &gaps_at(4), "foreign", 32));
    Ok(())
}

#[test]
fn operator_diagnostics_wrap_twin_pilot_describe_shared() -> Result<()> {
    let modules_a: Vec<String> = (0..32).map(|index| format!("mA-{index:02}")).collect();
    let modules_b: Vec<String> = (0..32).map(|index| format!("mB-{index:02}")).collect();
    // A partial caller/range repeat must stay visible alongside ordinary
    // module fanout, which cannot complete the retirement unit.
    let mut gaps = vec![twin_range_gap("c0", 32, 33, 4)];
    gaps.extend(
        modules_a
            .iter()
            .chain(modules_b.iter())
            .map(|module| twin_ambiguity_gap(module, 0)),
    );
    let detail = describe_shared_evidence(&gaps, &modules_a, &modules_b, 1, "c0", 32);
    ensure!(
        detail.contains("expected caller=c0 shared_ranges=(32,33] repeats_per_range=32")
            && detail.contains("module_ambiguity=")
            && detail.contains("c0:(32, 33]")
            && detail.contains("evidence_total=65"),
        "mismatch characterization lost its shapes: {detail}"
    );
    // The ordinary module histogram remains diagnostic context.
    let mut matched: Vec<GapEvidence> = modules_a
        .iter()
        .chain(modules_b.iter())
        .map(|module| twin_ambiguity_gap(module, 4))
        .collect();
    matched.push(twin_range_gap("c0", 32, 33, 32));
    let detail = describe_shared_evidence(&matched, &modules_a, &modules_b, 4, "c0", 32);
    ensure!(
        detail.contains("4: 64")
            && detail.contains("c0:(32, 33]")
            && detail.contains("shared_ranges=(32,36]"),
        "matching round misdescribed: {detail}"
    );
    // A module-bound rejected gap with a non-ambiguity reason is neither
    // histogram evidence nor a caller range: it must stay visible.
    let mut foreign = matched.clone();
    foreign.push(GapEvidence {
        caller: None,
        module: Some("mA-00".to_owned()),
        subject: "rejected demoted count".to_owned(),
        reason: "some other module-level refusal".to_owned(),
        repeats: 2,
    });
    let detail = describe_shared_evidence(&foreign, &modules_a, &modules_b, 4, "c0", 32);
    ensure!(
        detail.contains("some other module-level refusal"),
        "non-ambiguity module gap hidden: {detail}"
    );
    Ok(())
}
