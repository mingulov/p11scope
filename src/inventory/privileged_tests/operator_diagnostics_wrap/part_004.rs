
impl WrapScope {
    /// Select the validated wrap scope for one capture leg. The owned
    /// workload PID anchors both shapes: a PID leg must filter to exactly
    /// it, and a system leg must carry no filter at all. Anything else —
    /// a PID-shaped filter on a system leg, a missing/mismatched filter
    /// on a PID leg, or a zero owner — is refused, never normalized.
    fn select(scope: InspectScope, pid_filter: Option<u32>, owned_pid: u32) -> Result<Self> {
        ensure!(owned_pid != 0, "the wrap owner must be a real process");
        match (scope, pid_filter) {
            (InspectScope::Pid(pid), Some(filter)) if pid == filter && pid == owned_pid => {
                Ok(WrapScope::Pid { pid })
            }
            (InspectScope::System, None) => Ok(WrapScope::System { owned_pid }),
            (InspectScope::System, Some(_)) => {
                bail!("system wrap is unfiltered: a PID-shaped filter changes the cell")
            }
            (InspectScope::Pid(_), _) => {
                bail!("PID wrap must filter to exactly the owned workload")
            }
        }
    }

    fn owned_pid(&self) -> u32 {
        match *self {
            WrapScope::Pid { pid } => pid,
            WrapScope::System { owned_pid } => owned_pid,
        }
    }

    fn inspect_scope(&self) -> InspectScope {
        match *self {
            WrapScope::Pid { pid } => InspectScope::Pid(pid),
            WrapScope::System { .. } => InspectScope::System,
        }
    }

    fn diagnostics_pid_filter(&self) -> Option<u32> {
        match *self {
            WrapScope::Pid { pid } => Some(pid),
            WrapScope::System { .. } => None,
        }
    }
}

impl WrapCell {
    /// Resolve this cell to its validated capture scope for the owned
    /// workload PID. The PID cell filters diagnostics to the owner; the
    /// system cell captures unfiltered.
    fn scope(&self, owned_pid: u32) -> Result<WrapScope> {
        match self {
            WrapCell::Pid => {
                WrapScope::select(InspectScope::Pid(owned_pid), Some(owned_pid), owned_pid)
            }
            WrapCell::System => WrapScope::select(InspectScope::System, None, owned_pid),
        }
    }
}

fn run_wrap(enabled: bool) -> Result<(serde_json::Value, u64)> {
    run_wrap_cell(enabled, WrapCell::Pid, &WRAP_SCHEDULE)
}

fn run_wrap_system(enabled: bool) -> Result<(serde_json::Value, u64)> {
    run_wrap_cell(enabled, WrapCell::System, &WRAP_SCHEDULE)
}

/// One wrap leg under the given cell and schedule: the identical issued
/// schedule, milestone driver and owned-population checks; only the capture
/// scope (PID-filtered vs unfiltered system) and its validators differ.
fn run_wrap_cell(
    enabled: bool,
    cell: WrapCell,
    schedule: &WrapSchedule,
) -> Result<(serde_json::Value, u64)> {
    let counted = schedule.counted;
    let shared = schedule.shared;
    let mut workload = WrapWorkload::spawn_schedule(schedule)?;
    workload.check_providers('A')?;
    workload.check_commons()?;
    let events = workload.dir.path().join("events.jsonl");
    let diagnostics = workload.dir.path().join("diagnostics.jsonl");
    let pid = workload.process.pid();
    let scope = cell.scope(pid)?;
    let start = Instant::now();
    let state = Cell::new((0u8, 0u64));
    let fence_k = Cell::new(0u64);
    let view = RefCell::new(PassView::default());
    let failure = RefCell::new(None::<anyhow::Error>);
    let gate = RefCell::new(StartupGate::new());
    let stop = || {
        let advance = || -> Result<bool> {
            if failure.borrow().is_some() {
                return Ok(true);
            }
            if start.elapsed() >= Duration::from_secs(schedule.run_seconds) {
                let view = view.borrow();
                bail!(
                    "G21 wrap exceeded{}s, phase={:?} k={} A={:?} B={:?} gate_traj={:?} evidence={:?}",
                    schedule.run_seconds,
                    state.get(),
                    fence_k.get(),
                    PassView::side_summary(&view.a),
                    PassView::side_summary(&view.b),
                    gate.borrow().trajectory,
                    view.evidence,
                );
            }
            if state.get().0 == 7 {
                return Ok(true);
            }
            let mut view = view.borrow_mut();
            if !view.refresh(&events, pid)? {
                return Ok(false);
            }
            let caller = view.caller_id.clone().unwrap_or_default();
            match state.get() {
                (0, _) => {
                    // Wait for all 32 A edges armed, then issue round 1.
                    // Both startup dispositions are greenable under per-edge
                    // arithmetic, so no settle dodges any fence.
                    if !PassView::side_armed(&view.a) {
                        return Ok(false);
                    }
                    workload.command("ready", "ready", 0)?;
                    workload.command("count", "a-done", 1)?;
                    eprintln!(
                        "G21_WRAP_ROUND enabled={enabled} phase=a round=1 issued caller={caller}"
                    );
                    state.set((1, 1));
                }
                (1, round) => {
                    // Wait for all 32 A edges at each milestone; apply the
                    // ordinary/fenced arithmetic per edge. Stale batches
                    // still show the prior milestone on some edges with no
                    // new gap evidence: wait. Anything outside the prior and
                    // target milestones fails here, never stalls into the
                    // timeout.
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
                        eprintln!(
                            "G21_WRAP_ROUND enabled={enabled} phase=a round=2 A={} k={k}",
                            counts[0]
                        );
                        workload.command("count", "a-done", 3)?;
                        state.set((1, 3));
                    } else {
                        let target = expected_a(round, fence_k.get());
                        if !counts.iter().all(|count| *count == target) {
                            ensure!(
                                counts
                                    .iter()
                                    .all(|count| *count == prev || *count == target),
                                "A edge left the issued rounds at round-{round}: {counts:?} k_now={k_now}"
                            );
                            if round == 1 {
                                ensure!(k_now == 0, "round 1 fenced: k_now={k_now}");
                            } else {
                                ensure!(
                                    k_now == fence_k.get(),
                                    "startup disposition changed mid-run: k_now={k_now} validated={}",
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
                        if round <= 3 || round % 50 == 0 || round == counted {
                            eprintln!(
                                "G21_WRAP_ROUND enabled={enabled} phase=a round={round} A={target} k={k}"
                            );
                        }
                        if round < counted {
                            workload.command("count", "a-done", round + 1)?;
                            state.set((1, round + 1));
                        } else {
                            workload.command("load-b", "b-ready", 0)?;
                            workload.check_providers('B')?;
                            eprintln!(
                                "G21_WRAP_ROUND enabled={enabled} phase=a done A={target} k={k}"
                            );
                            state.set((2, 0));
                        }
                    }
                }
                (2, _) if PassView::side_armed(&view.b) => {
                    workload.command("shared", "shared-done", 1)?;
                    eprintln!(
                        "G21_WRAP_ROUND enabled={enabled} phase=shared round=1 issued k={}",
                        fence_k.get()
                    );
                    state.set((3, 1));
                }
                // The 32 pairs fold into one caller/range identity for each
                // issued unit. Wait for its repeat32 checkpoint before the
                // next round; module ambiguity gaps cannot replace it.
                (3, round) => {
                    let k = fence_k.get();
                    let a_counts = view.a_counts().context("A edges missing in shared phase")?;
                    let b_counts = view.b_counts().context("B edges missing in shared phase")?;
                    ensure!(
                        a_counts
                            .iter()
                            .all(|count| *count == expected_a(counted, k))
                            && b_counts.iter().all(|count| *count == 0),
                        "shared calls escaped withholding: A={a_counts:?} B={b_counts:?} k={k}"
                    );
                    if !shared_round_floor(round, &view.evidence, &caller, counted) {
                        return Ok(false);
                    }
                    if round < shared {
                        workload.command("shared", "shared-done", round + 1)?;
                        state.set((3, round + 1));
                    } else {
                        workload.command("unload-a", "a-unmapped", 0)?;
                        eprintln!(
                            "G21_WRAP_ROUND enabled={enabled} phase=shared done rounds={shared} k={k}"
                        );
                        state.set((4, 0));
                    }
                }
                (4, _)
                    if view.a.len() == TARGETS as usize
                        && view.a.values().all(|edge| edge["presence"] == "unloaded") =>
                {
                    workload.command("fence", "fence-done", 1)?;
                    eprintln!("G21_WRAP_ROUND enabled={enabled} phase=fence issued");
                    state.set((5, 0));
                }
                (5, _) => {
                    let b_counts = view.b_counts().context("B edges missing in fence phase")?;
                    ensure!(
                        b_counts.iter().all(|count| *count == 0),
                        "the fence was attributed: B={b_counts:?}"
                    );
                    if fence_gap_repeats_as(&view.evidence, &caller, counted, shared) == TARGETS {
                        workload.command("proof", "final-calls", 1)?;
                        eprintln!("G21_WRAP_ROUND enabled={enabled} phase=proof issued");
                        state.set((6, 0));
                    }
                }
                (6, _) => {
                    let k = fence_k.get();
                    let a_counts = view.a_counts().context("A edges missing in proof phase")?;
                    let b_counts = view.b_counts().context("B edges missing in proof phase")?;
                    ensure!(
                        a_counts
                            .iter()
                            .all(|count| *count == expected_a(counted, k)),
                        "A history changed during proof: A={a_counts:?} k={k}"
                    );
                    // Each B edge reaches exactly 1 on its own pair's proof,
                    // independently: edges arrive as their pair recovers, so
                    // mixed 0/1 batches wait out. No batching premise — the
                    // terminal validator pins one proof per B module instead.
                    if b_counts.iter().all(|count| *count == 1) {
                        eprintln!("G21_WRAP_ROUND enabled={enabled} phase=proof done B=1x32 k={k}");
                        state.set((7, 0));
                    } else {
                        ensure!(
                            b_counts.iter().all(|count| *count <= 1),
                            "B recovered the wrong count: B={b_counts:?}"
                        );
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
        scope.inspect_scope(),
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
            path: enabled.then_some(diagnostics.as_path()),
            pid_filter: scope.diagnostics_pid_filter(),
            second_signal: &|| false,
        },
        None,
    )?;
    if let Some(error) = failure.into_inner() {
        return Err(error);
    }
    ensure!(
        code == 0 && state.get().0 == 7,
        "G21 phase incomplete: exit={code}, phase={:?}",
        state.get()
    );
    workload.command("stop", "done", 0)?;
    ensure!(workload.process.child.wait()?.success());
    check_native_ledger_schedule(&workload, counted, shared)?;
    // The `ended` row is the run's last write, so it always sits in the
    // live file (rotations only move earlier rows aside).
    let mut from_start = 0;
    let terminal_events = new_lines(&events, &mut from_start)?;
    ensure!(
        terminal_events
            .last()
            .is_some_and(|row| row["kind"] == "ended"),
        "public event stream lacks terminal end"
    );
    let k = fence_k.get();
    verify_final_view_gaps(&mut view.borrow_mut(), &events, pid, k, counted, shared)?;
    let document: serde_json::Value = serde_json::from_slice(&stdout)?;
    let facts = match scope {
        WrapScope::Pid { pid } => primary_facts_schedule(&document, pid, k, counted)?,
        WrapScope::System { owned_pid } => {
            primary_facts_system_schedule(&document, owned_pid, k, counted)?
        }
    };
    if enabled {
        let b_modules = wrap_b_modules(&document, pid)?;
        let length = std::fs::metadata(&diagnostics)?.len();
        let mut bytes = Vec::new();
        std::fs::File::open(&diagnostics)?
            .take(64 * 1024 * 1024 + 1)
            .read_to_end(&mut bytes)?;
        ensure!(bytes.len() <= 64 * 1024 * 1024 && bytes.len() as u64 == length);
        let records = bytes
            .split(|byte| *byte == b'\n')
            .filter(|line| !line.is_empty())
            .map(serde_json::from_slice)
            .collect::<std::result::Result<Vec<_>, _>>()?;
        let owned_caller = view
            .borrow()
            .caller_id
            .clone()
            .context("owned caller id never observed")?;
        match scope {
            WrapScope::Pid { pid } => check_wrap_records_schedule(
                &records,
                length,
                &b_modules,
                pid,
                &owned_caller,
                counted,
                shared,
            )?,
            WrapScope::System { owned_pid } => check_wrap_records_system_schedule(
                &records,
                length,
                &b_modules,
                owned_pid,
                &owned_caller,
                counted,
                shared,
            )?,
        }
    } else {
        ensure!(!diagnostics.exists());
    }
    eprintln!(
        "G21_PAIRED enabled={enabled} elapsed_ms={} calls={} A_total={} B_total={} k={k} eligible_a={} withheld={} stdout_bytes={}",
        start.elapsed().as_millis(),
        (counted + shared + 2) * TARGETS,
        TARGETS * expected_a(counted, k),
        TARGETS,
        counted * TARGETS - k,
        (shared + 1) * TARGETS + k,
        stdout.len()
    );
    Ok((facts, k))
}

// ---------------------------------------------------------------------------
// Short full-transition pilot (C=32/S=4): a bounded transition gate. It
// runs A -> Shared -> fence -> B proof at default cadence with default
// diagnostic capacities, retaining the native ledger and unanimity checks,
// and timestamps every round and pass. It makes no wrap claim. Retirement
// range, per-pair, fence and proof deviations fail qualification; the leg
// stops with a bounded report. The recorder footer is
// exported (read and logged) on every exit path, including phase failures.
// ---------------------------------------------------------------------------

/// Readiness for the next issued round. Each unit's 32 repetitions reaches
/// an exact power-of-two checkpoint even when the round ordinal is not a
/// power of two. Missing/partial evidence waits; final verification is strict.
fn shared_round_floor(round: u64, gaps: &[GapEvidence], caller: &str, counted: u64) -> bool {
    check_retirement_shared_checkpoint(gaps, caller, counted, round).is_ok()
}
