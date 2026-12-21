
/// C5.3 cell: the native lane under the interactive dashboard on a
/// terminal that is never read for 20 s. The ledger calls the provider
/// during the stall. The capture must not notice the terminal: the longest
/// gap between service ticks stays under 100 ms, passes keep their 1 s
/// cadence, the calls are witnessed, no lifecycle record is lost (idle
/// host), and the frames the terminal did not take are shed and counted.
/// After the stop the terminal reads again: the screen is restored and the
/// report is written before any detach (R-C51-4).
#[test]
#[ignore = "root-owned live BPF lane; native lane under the dashboard on a stalled pty"]
fn privileged_native_lane_dashboard_slow_pty_lp64() -> Result<()> {
    use std::io::Read as _;
    use std::os::fd::AsRawFd as _;
    let workload = Workload::build()?;
    let gate = workload.path("gate");
    let gate_arg = gate.to_str().context("gate path")?.to_string();
    let target = workload.spawn(
        "target",
        &[
            "mech",
            "--cell",
            "D",
            "--module",
            softhsm(),
            "--iters",
            "4",
            "--gate",
            &gate_arg,
            "--hold",
        ],
    )?;
    let (master, slave) = open_pty(200, 60)?;
    let stall = Duration::from_secs(20);
    let started = Instant::now();
    let stop_at = RefCell::new(None::<Instant>);
    let drainer = RefCell::new(None::<std::thread::JoinHandle<Vec<u8>>>);
    let master = RefCell::new(Some(master));
    let events = workload.path("dashboard.jsonl");
    // The window is anchored at the lane's first committed pass (review
    // point 6), not at the test start: scan, prepare and activation (about
    // 7.5 s in a vng guest) are not the lane's cadence. The terminal is
    // never read until the stop either way.
    let anchor = Cell::new(None::<Instant>);
    let stop = || {
        if anchor.get().is_none() {
            if std::fs::read_to_string(&events)
                .is_ok_and(|text| text.contains("\"kind\":\"pass_committed\""))
            {
                anchor.set(Some(Instant::now()));
            } else if started.elapsed() < Duration::from_secs(90) {
                return false;
            }
        }
        let active = anchor.get().map_or(stall, |at| at.elapsed());
        // The ledger calls in the middle of the stall.
        if active > Duration::from_secs(8) && !gate.exists() {
            let _ = std::fs::write(&gate, b"");
        }
        if active < stall {
            return false;
        }
        if stop_at.borrow().is_none() {
            *stop_at.borrow_mut() = Some(Instant::now());
            // The terminal reads again from the stop on.
            if let Some(mut master) = master.borrow_mut().take() {
                *drainer.borrow_mut() = Some(std::thread::spawn(move || {
                    let mut seen = Vec::new();
                    let mut chunk = [0u8; 65536];
                    while let Ok(read) = master.read(&mut chunk) {
                        if read == 0 {
                            break;
                        }
                        seen.extend_from_slice(&chunk[..read]);
                    }
                    seen
                }));
            }
        }
        true
    };
    let account = std::rc::Rc::new(Cell::new(None::<DisplayAccount>));
    let terminal = DashboardIo {
        output: slave.as_raw_fd(),
        input: None,
        account: Some(std::rc::Rc::clone(&account)),
        stderr_fd: 2,
        stderr: StderrRoute::Capture,
    };
    let reported = Cell::new(None::<Instant>);
    let mut stdout = Vec::new();
    let code = run_with_terminal(
        InspectScope::Pid(target.pid()),
        &[PathBuf::from(softhsm())],
        &HookRegistry::builtin(),
        true,
        None,
        None,
        Some(Duration::from_secs(120)),
        None,
        true,
        Some(&events),
        Some(1 << 30),
        None,
        None,
        CaptureMode::Native,
        crate::attach::BackendSelection::Auto,
        &stop,
        &|| {
            reported.set(Some(Instant::now()));
            false
        },
        true,
        &mut crate::inventory_output::WriterStdout(&mut stdout),
        &terminal,
    )?;
    drop(slave);
    let seen = drainer
        .borrow_mut()
        .take()
        .context("the stop never started the drainer")?
        .join()
        .map_err(|_| anyhow::anyhow!("the drainer panicked"))?;
    ensure!(code == 0, "exit code {code}");
    let stop_at = stop_at.borrow().context("never stopped")?;
    let to_report = reported.get().context("no report")? - stop_at;
    let account = account.get().context("no display account")?;
    let document: serde_json::Value = serde_json::from_slice(&stdout)?;
    let stream = std::fs::read_to_string(&events)?;
    ensure!(target.has("DONE "), "the ledger never finished");
    ensure!(
        account.terminal.frames_shed > 0,
        "the stall never bit: {account:?}"
    );
    // A loaded host declares its slowness through P11SCOPE_TEST_TIME_SCALE
    // (default 1: the literal bounds); it scales the tick-gap bound and
    // the pass floor below, nothing else.
    let scale = test_time_scale()?;
    let tick_bound = Duration::from_millis(100).mul_f64(scale);
    ensure!(
        account.longest_gap < tick_bound,
        "a service tick waited on the terminal (bound {tick_bound:?}, time scale {scale}): \
         {account:?}"
    );
    // Across a pass the gap also carries the pass's own work (the first
    // pass attaches every endpoint, within its 250 ms extend window).
    ensure!(
        account.longest_pass_gap < Duration::from_secs(1),
        "a pass lost its cadence: {account:?}"
    );
    ensure!(
        account.terminal.restored,
        "screen not restored: {account:?}"
    );
    let restore = b"\x1b[?25h\x1b[?1049l";
    ensure!(
        seen.windows(restore.len()).any(|window| window == restore),
        "the restore never reached the terminal"
    );
    // The cadence proper is the pass-gap (< 1 s) and tick-gap (< 100 ms)
    // checks above; the count only catches a stalled loop: three quarters
    // of the active seconds, at least 12 (15 for the nominal 20 s).
    let anchor = anchor.get().context("the lane never committed a pass")?;
    let active_secs = stop_at.saturating_duration_since(anchor).as_secs_f64();
    let required = ((12.0 / scale).floor() as u64).max((0.75 * active_secs / scale).floor() as u64);
    let passes = document["observation"]["passes"].as_u64().unwrap_or(0);
    ensure!(
        passes >= required,
        "passes kept no cadence: {passes} in {active_secs:.1} s active (need {required})"
    );
    ensure!(document["observation"]["lane"] == "native");
    ensure!(
        document["observation"]["retirement"] == "closed",
        "{}",
        document["observation"]
    );
    // R-C51-4: the report within the 10 s pre-output bound of the stop.
    ensure!(
        to_report < Duration::from_secs(12),
        "stop to report took {to_report:?}"
    );
    let edges = doc_edges(&document, target.pid());
    ensure!(
        edges.len() == 1
            && edges[0]["entries"]["coverage"]["state"] == "counted"
            && edges[0]["entries"]["count"]
                .as_u64()
                .is_some_and(|count| count >= 1),
        "the calls during the stall were not counted: {edges:?}"
    );
    let witnesses = &document["observation"]["native_witnesses"];
    ensure!(
        witnesses["unbound_reasons"].get("lifecycle_loss").is_none()
            && !document["gaps"].as_array().is_some_and(|gaps| {
                gaps.iter()
                    .any(|gap| gap["subject"] == "native capture lifecycle evidence lost")
            }),
        "lifecycle evidence lost on an idle host: {witnesses}"
    );
    ensure!(stream_ended(&stream), "the stream did not end");
    eprintln!(
        "C53_SLOW_PTY pid={} passes={passes} required={required} active_s={active_secs:.1} \
         time_scale={scale} \
         startup_ms={} ticks={} longest_gap_ms={} written={} shed={} \
         cut={} shed_bytes={} stall_ms={} restored={} stop_to_report_ms={} \
         longest_pass_gap_ms={} witnesses={witnesses}",
        target.pid(),
        anchor.saturating_duration_since(started).as_millis(),
        account.ticks,
        account.longest_gap.as_millis(),
        account.terminal.frames_written,
        account.terminal.frames_shed,
        account.terminal.frames_cut,
        account.terminal.bytes_shed,
        account.terminal.stall_ms,
        account.terminal.restored,
        to_report.as_millis(),
        account.longest_pass_gap.as_millis(),
    );
    Ok(())
}

/// `P11SCOPE_TEST_TIME_SCALE` (default 1, from 1 to 4 here): how much
/// slower than nominal a loaded host declares itself, the same variable
/// the Python harnesses and `tests/artifact_contracts.rs` read. Cells that
/// scale a bound by it say which; with the default every bound is literal.
fn test_time_scale() -> Result<f64> {
    parse_time_scale(std::env::var("P11SCOPE_TEST_TIME_SCALE").ok().as_deref())
}

fn parse_time_scale(raw: Option<&str>) -> Result<f64> {
    let scale = match raw.map(str::trim) {
        Some(raw) if !raw.is_empty() => raw.parse::<f64>().unwrap_or(f64::NAN),
        _ => 1.0,
    };
    // A cap keeps the knob a load allowance, never a way to pass a
    // regressed dashboard (4 x 100 ms ticks, a quarter of the passes).
    ensure!(
        scale.is_finite() && (1.0..=4.0).contains(&scale),
        "P11SCOPE_TEST_TIME_SCALE must be a number from 1 to 4"
    );
    Ok(scale)
}

/// Review (runner opt-ins): the time scale defaults to 1 and is refused
/// outside 1..=4 rather than clamped.
#[test]
fn the_test_time_scale_is_refused_outside_one_to_four() {
    assert_eq!(parse_time_scale(None).unwrap(), 1.0);
    assert_eq!(parse_time_scale(Some(" ")).unwrap(), 1.0);
    assert_eq!(parse_time_scale(Some("2.5")).unwrap(), 2.5);
    assert_eq!(parse_time_scale(Some("4")).unwrap(), 4.0);
    for refused in ["4.01", "0.5", "abc", "inf", "NaN"] {
        assert!(parse_time_scale(Some(refused)).is_err(), "{refused}");
    }
}

/// One production run through `run_with_writer` with `--json` and an event
/// log; `stop` is polled every service tick.
fn run_product(
    scope: InspectScope,
    module: &Path,
    events: &Path,
    stop: &dyn Fn() -> bool,
) -> Result<(serde_json::Value, String)> {
    run_product_modules(scope, &[module.to_path_buf()], events, stop)
}

/// `run_product` over several provider hints (the A-then-B cell attaches
/// two provider instances).
fn run_product_modules(
    scope: InspectScope,
    modules: &[PathBuf],
    events: &Path,
    stop: &dyn Fn() -> bool,
) -> Result<(serde_json::Value, String)> {
    let mut stdout = Vec::new();
    let reported = std::cell::Cell::new(None::<Instant>);
    let code = run_with_writer(
        scope,
        modules,
        &HookRegistry::builtin(),
        true,
        None,
        None,
        Some(Duration::from_secs(120)),
        None,
        false,
        Some(events),
        Some(1 << 30),
        None,
        None,
        CaptureMode::Native,
        crate::attach::BackendSelection::Auto,
        stop,
        &|| {
            reported.set(Some(Instant::now()));
            false
        },
        false,
        &mut crate::inventory_output::WriterStdout(&mut stdout),
    )?;
    // Evidence for DR-C51-DETACH: the blocking detach after the report.
    if let Some(at) = reported.get() {
        eprintln!(
            "p11scope-cell: blocking detach after the report took {} ms",
            at.elapsed().as_millis()
        );
    }
    ensure!(code == 0, "exit code {code}");
    let document: serde_json::Value = serde_json::from_slice(&stdout)?;
    Ok((document, std::fs::read_to_string(events)?))
}

/// The edges of every caller of `pid`, with their coverage objects.
fn doc_edges(document: &serde_json::Value, pid: u32) -> Vec<&serde_json::Value> {
    let ids: Vec<&str> = document["callers"]
        .as_array()
        .into_iter()
        .flatten()
        .filter(|caller| caller["pid"] == pid)
        .filter_map(|caller| caller["id"].as_str())
        .collect();
    document["edges"]
        .as_array()
        .into_iter()
        .flatten()
        .filter(|edge| edge["caller"].as_str().is_some_and(|id| ids.contains(&id)))
        .collect()
}

fn stream_ended(stream: &str) -> bool {
    stream
        .lines()
        .last()
        .and_then(|line| serde_json::from_str::<serde_json::Value>(line).ok())
        .is_some_and(|line| line["kind"] == "ended")
}

/// Builds the existing owned retirement fixture: two distinct provider tables
/// point at one physical Initialize body. Its ledger counts actual calls only.
struct DemotionWorkload {
    process: LedgerProcess,
    control: std::fs::File,
    dir: tempfile::TempDir,
}
