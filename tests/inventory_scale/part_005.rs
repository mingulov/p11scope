
// ---------------------------------------------------------------------------
// C1: SIGKILL mid-run leaves no partial report.
// ---------------------------------------------------------------------------

#[test]
fn sigkill_mid_run_leaves_no_partial_report() {
    let _guard = serial_guard();
    // The test parent must not leak across the kill: the scope opens
    // before the spawn and asserts a zero delta after the reap.
    //
    // No observer-RSS bound exists for this cell, by construction: the
    // observed process is dead, so there is no peak to sample — and no
    // document to settle. Atomicity-by-absence (no report file at the
    // destination) is the oracle, alongside the parent-side FD delta.
    let fd_scope = FdScope::open("sigkill command run");
    let dir = tmp("inventory-sigkill-e2");
    // `-o` needs a trusted directory; the target dir does not qualify.
    let out_dir = tempfile::tempdir().unwrap();
    std::fs::set_permissions(out_dir.path(), std::fs::Permissions::from_mode(0o700)).unwrap();
    let file = out_dir.path().join("killed.json");
    let ready = dir.join("kill.ready");
    let driver = gcc(
        &dir,
        "driver",
        &fixture_source("catalog-driver.c"),
        &["-O2", "-Wall", "-Wextra", "-Werror"],
        &["-ldl"],
    );
    let prov = gcc(
        &dir,
        "is-kill.so",
        &matrix_source(),
        &["-shared", "-fPIC", "-DLEGACY_MINOR=40"],
        &[],
    );
    let stderr_log = dir.join("stderr.log");
    let mut child = Command::new("sh")
        .arg(fixture_source("inventory-observe-pid.sh"))
        .args(["--json", "--capture", "scan", "--duration", "25s", "-o"])
        .arg(&file)
        .env("INV_DRIVER", &driver)
        .env("INV_MODE", "plain")
        .env("INV_PROV", &prov)
        .env("INV_READY", &ready)
        .env("INV_OUT", dir.join("kill.json"))
        .env("P11SCOPE_BIN", env!("CARGO_BIN_EXE_p11scope"))
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(std::fs::File::create(&stderr_log).unwrap())
        .die_with_parent()
        .spawn()
        .unwrap();
    // Passes tick every second; at 4s the run is mid-observation with
    // progress on stderr and nothing committed to `-o` yet.
    std::thread::sleep(Duration::from_secs(4));
    assert!(
        child.try_wait().unwrap().is_none(),
        "the 25s run is still observing at 4s"
    );
    unsafe {
        libc::kill(child.id() as i32, libc::SIGKILL);
    }
    let output = child.wait_with_output().unwrap();
    use std::os::unix::process::ExitStatusExt as _;
    assert_eq!(
        output.status.signal(),
        Some(libc::SIGKILL),
        "the run died by our SIGKILL"
    );
    let stderr = std::fs::read_to_string(&stderr_log).unwrap();
    assert!(
        stderr.contains("pass 0:"),
        "progress before death stays: {stderr:?}"
    );
    // Atomic `-o`: the destination holds no partial report.
    assert!(
        std::fs::metadata(&file).is_err(),
        "SIGKILL leaves no report at the destination"
    );
    let pid: u32 = ready_pid(&ready);
    let _guard = FixtureGuard { pids: vec![pid] };
    drop(_guard);
    fd_scope.assert_delta(0);
}

// ---------------------------------------------------------------------------
// E2: a partial run names its gaps on stderr, exactly.
// ---------------------------------------------------------------------------

#[test]
fn scan_cap_overflow_reports_exact_gap_line_on_stderr() {
    let _guard = serial_guard();
    let fd_scope = FdScope::open("scan-cap command run");
    let dir = tmp("inventory-gapline-e2");
    // `-o` needs a trusted directory; the target dir does not qualify.
    let out_dir = tempfile::tempdir().unwrap();
    std::fs::set_permissions(out_dir.path(), std::fs::Permissions::from_mode(0o700)).unwrap();
    let file = out_dir.path().join("partial.json");
    let stderr_log = dir.join("stderr.log");
    // One small budget, overflowed on purpose: the machine always holds
    // more than one process (the test, its shell, the observer), so a
    // scan cap of 1 always truncates and the run is always partial.
    // `cmd` drops with the block: the parent's copy of the child's
    // stderr file must not outlive the spawn (the FD scope below
    // counts it otherwise).
    let (output, peak) = {
        let mut cmd = Command::new(env!("CARGO_BIN_EXE_p11scope"));
        // The per-pass gap line is verbose-only since CLI-1 (the concise
        // head carries the PARTIAL coverage); full detail for the pin.
        cmd.args([
            "inventory",
            "--system",
            "--json",
            "--capture",
            "scan",
            "--identity-backend",
            "userspace",
            "--max-scan-pids",
            "1",
            "-v",
            "-o",
        ])
        .arg(&file)
        .stdin(Stdio::null())
        .stdout(Stdio::piped());
        spawn_with_peak(&mut cmd, &stderr_log)
    };
    let stderr = std::fs::read_to_string(&stderr_log).unwrap();
    assert!(
        output.status.success(),
        "capped observe exits 0: {:?} {stderr}",
        output.status,
    );
    // Both sinks carry the same bytes: the `-o` file and stdout agree.
    // Piped: `spawn_with_peak` drains stdout mid-run, so the 64 KiB
    // pipe never deadlocks; a file stdout would panic its contract.
    assert_eq!(
        output.stdout,
        std::fs::read(&file).unwrap(),
        "stdout and the -o report agree byte for byte"
    );
    assert_stderr_honest(&stderr);
    assert!(
        peak < OBSERVER_RSS_BOUND_BYTES,
        "observer peak RSS {peak} stays within {OBSERVER_RSS_BOUND_BYTES}"
    );
    let body = std::fs::read_to_string(&file).unwrap();
    let doc: Value = serde_json::from_str(&body).unwrap();
    assert_eq!(doc["schema"], "p11scope/inventory/v1");
    // The run is genuinely partial: the discovery-capped record made the
    // document (one deep scan cannot examine every process's objects).
    let gaps = doc["gaps"].as_array().unwrap();
    assert!(
        gaps.iter().any(|gap| gap["subject"] == "discovery capped"
            && gap["reason"]
                .as_str()
                .unwrap()
                .contains("deep-scanned by provider rarity (limit 1)")),
        "the truncation gap names the overflowed budget: {}",
        doc["gaps"]
    );
    // The stderr honesty line names exactly what the document carries.
    // The per-pass line is progress (it predates the terminal disclosures),
    // so only its presence is pinned; the final line carries the exact pin.
    assert!(
        stderr
            .lines()
            .any(|line| line.starts_with("p11scope: pass 0: ") && line.contains("budget refusal")),
        "pass 0 progress gap line present: {stderr:?}"
    );
    let refusals = gaps.iter().filter(|gap| !gap["budget"].is_null()).count();
    let suppressed = doc["gaps_suppressed"].as_u64().unwrap();
    assert_final_gap_line(&stderr, gaps.len(), refusals, suppressed);
    assert_settled_consistent(&doc);
    fd_scope.assert_delta(0);
}

/// The dashboard twin of [`assert_final_gap_line`]: the typescript holds
/// dashboard frames (ANSI) plus the post-restore closing lines, so the
/// search tolerates a line prefix and parses from the `p11scope: final: `
/// marker. Pins the same three counts against the caller's exact values.
fn assert_dashboard_final_gap_line(output: &str, gaps: usize, refusals: usize, suppressed: u64) {
    let marker = "p11scope: final: ";
    let line = output
        .lines()
        .find(|line| line.contains(marker) && line.contains("budget refusal"))
        .unwrap_or_else(|| panic!("final gap/refusal/suppressed line present: {output:?}"));
    let rest = line.split_once(marker).unwrap().1;
    let (seen_gaps, rest) = rest.split_once(' ').unwrap();
    let seen_gaps: usize = seen_gaps.parse().unwrap();
    let inner = rest.split('(').nth(1).unwrap().strip_suffix(')').unwrap();
    let mut parts = inner.split(", ");
    let seen_refusals: usize = parts
        .next()
        .unwrap()
        .split_whitespace()
        .next()
        .unwrap()
        .parse()
        .unwrap();
    let seen_suppressed: u64 = parts
        .next()
        .unwrap()
        .split_whitespace()
        .next()
        .unwrap()
        .parse()
        .unwrap();
    assert_eq!(
        (seen_gaps, seen_refusals, seen_suppressed),
        (gaps, refusals, suppressed),
        "dashboard gap line agrees with the document: {line:?}"
    );
}

/// Dashboard honesty at default verbosity: the interactive tail shows
/// per-pass gap progress always, so its terminal correction must also
/// appear there — from the same snapshot as the JSON document — or the
/// user sees only the stale number. Runs the real dashboard on a pty
/// (`script`) with an overflowed scan cap, no `-v`, the JSON in `-o`.
#[test]
fn dashboard_final_gap_line_at_default_verbosity_agrees_with_document() {
    let _guard = serial_guard();
    let dir = tmp("inventory-dashboard-gapline-e2");
    // `-o` needs a trusted directory; the target dir does not qualify.
    let out_dir = tempfile::tempdir().unwrap();
    std::fs::set_permissions(out_dir.path(), std::fs::Permissions::from_mode(0o700)).unwrap();
    let report = out_dir.path().join("dashboard-partial.json");
    let typescript = dir.join("typescript");
    // One small budget, overflowed on purpose (as in the scan-cap cell):
    // a scan cap of 1 always truncates, so the run is always partial.
    // No `-v`, no `--json`: default-verbosity dashboard frames on the pty,
    // the JSON document in `-o`, closing lines replayed after the restore.
    let command = format!(
        "{} inventory --system --capture scan --identity-backend userspace --max-scan-pids 1 --dashboard --duration 4s -o {}",
        env!("CARGO_BIN_EXE_p11scope"),
        report.display(),
    );
    let status = Command::new("timeout")
        .args(["60", "script", "-qec", &command])
        .arg(&typescript)
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .status()
        .expect("timeout runs the script dashboard session");
    assert!(
        status.success(),
        "the script dashboard session exits 0: {status}"
    );
    let output = std::fs::read(&typescript).expect("script wrote the typescript");
    // The interactive path ran, not the degraded classic fallback.
    assert!(
        output
            .windows(b"\x1b[?1049h".len())
            .any(|bytes| bytes == b"\x1b[?1049h"),
        "the dashboard took the alternate screen"
    );
    let text = String::from_utf8_lossy(&output);
    assert!(
        !text.contains("degraded to"),
        "dashboard did not degrade to the classic path"
    );
    let body = std::fs::read_to_string(&report).unwrap();
    let doc: Value = serde_json::from_str(&body).unwrap();
    assert_eq!(doc["schema"], "p11scope/inventory/v1");
    let gaps = doc["gaps"].as_array().unwrap();
    assert!(
        gaps.iter().any(|gap| gap["subject"] == "discovery capped"
            && gap["reason"]
                .as_str()
                .unwrap()
                .contains("deep-scanned by provider rarity (limit 1)")),
        "the truncation gap names the overflowed budget: {}",
        doc["gaps"]
    );
    // Default verbosity still shows the per-pass gap progress (stale
    // number): the replay after the restore carries it.
    assert!(
        text.lines()
            .any(|line| line.contains("p11scope: pass") && line.contains("budget refusal")),
        "per-pass gap line visible at default verbosity"
    );
    // ... so the terminal correction must also appear there, agreeing
    // with the document it was rendered from.
    let refusals = gaps.iter().filter(|gap| !gap["budget"].is_null()).count();
    let suppressed = doc["gaps_suppressed"].as_u64().unwrap();
    assert_dashboard_final_gap_line(&text, gaps.len(), refusals, suppressed);
}
