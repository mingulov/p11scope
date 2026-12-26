/// The BPF maps the process holds: they grow when it loads a program set.
fn bpf_maps_of(pid: u32) -> usize {
    let Ok(entries) = std::fs::read_dir(format!("/proc/{pid}/fd")) else {
        return 0;
    };
    entries
        .flatten()
        .filter_map(|entry| std::fs::read_link(entry.path()).ok())
        .filter(|target| target.to_string_lossy().contains("bpf-map"))
        .count()
}

/// Waits until key tracking loads its programs: all libraries were chosen, and
/// no hook of it is set yet.
fn wait_for_key_tracking_load(observer: &mut Child, log: &Path) -> Result<()> {
    let deadline = Instant::now() + Duration::from_secs(80);
    let pid = observer.id();
    let mut waiting_lines = 0;
    let mut before = usize::MAX;
    loop {
        let text = std::fs::read_to_string(log).unwrap_or_default();
        let lines = text.matches("waiting for stable scans").count();
        let maps = bpf_maps_of(pid);
        if lines != waiting_lines {
            (waiting_lines, before) = (lines, maps);
        }
        if text.contains("stable scans 7/8") && maps >= before.saturating_add(3) {
            return Ok(());
        }
        ensure!(
            !text.contains("semantic lane ready") && Instant::now() < deadline,
            "the start of key tracking was not seen: {text}"
        );
        if let Some(status) = observer.try_wait()? {
            anyhow::bail!("the observer exited with {status}: {text}");
        }
        std::thread::sleep(Duration::from_millis(1));
    }
}

/// Three libraries in use. While key tracking starts, one file gets other bytes
/// and one is deleted. The untouched and the deleted one are tracked in full,
/// with sizes; the rewritten one is named once, and none of its calls is in the
/// key rows, so no hook of key tracking is in it.
#[test]
#[ignore = "privileged: a library is rewritten and another deleted while key tracking starts"]
fn privileged_inventory_key_tracking_starts_without_a_library_rewritten_meanwhile() -> Result<()> {
    let module = softhsm_path()?;
    let observer = observer_binary()?;
    let workload = E2eWorkload::build_with(&module, &mt_sign_source(), "mt_sign", "rewritten")?;
    let outcome = library_rewritten_at_start(&workload, &module, &observer);
    keep_workload_on_failure(workload, outcome, "KEYOPS_REWRITTEN")
}

fn library_rewritten_at_start(workload: &E2eWorkload, module: &str, observer: &Path) -> Result<()> {
    use std::io::Write as _;
    let names = ["untouched", "deleted", "rewritten"];
    let library = |name: &str| workload.path(&format!("{name}.so"));
    let gate = |name: &str| workload.path(&format!("{name}.gate"));
    let transcript = |name: &str| workload.path(&format!("{name}.out"));
    let mut programs = Vec::new();
    for name in names {
        std::fs::copy(module, library(name))?;
        let path = library(name);
        let path = path.to_str().context("library path")?;
        let mut program = workload.spawn_mt_sign(&transcript(name), path, &gate(name), 1, 3)?;
        program.wait_for("READY ", Duration::from_secs(30))?;
        programs.push(program);
    }
    let (out, log) = (workload.path("inv.json"), workload.path("observer.out"));
    let events = workload.path("events.jsonl");
    let log_file = std::fs::File::create(&log)?;
    let mut child = Command::new(observer)
        .args(["inventory", "--system", "--key-operations", "--key-sizes"])
        .args(["--duration", "90", "--json", "-o"])
        .arg(&out)
        .arg("--event-log")
        .arg(&events)
        .stdin(Stdio::null())
        .stdout(log_file.try_clone()?)
        .stderr(log_file)
        .die_with_parent()
        .spawn()
        .context("spawning the observer")?;
    wait_for_key_tracking_load(&mut child, &log)?;
    std::fs::OpenOptions::new()
        .append(true)
        .open(library("rewritten"))?
        .write_all(b"other bytes")?;
    std::fs::remove_file(library("deleted"))?;

    let deadline = Instant::now() + Duration::from_secs(60);
    let ready = "recorded from now on (key operations: recorded)";
    while !std::fs::read_to_string(&log)?.contains(ready) {
        ensure!(
            child.try_wait()?.is_none() && Instant::now() < deadline,
            "key tracking did not start: {}",
            observer_evidence(&log, &out, "after the change")
        );
        std::thread::sleep(Duration::from_millis(50));
    }
    for (name, program) in names.iter().zip(&programs).take(2) {
        let text = std::fs::read_to_string(transcript(name))?;
        mt_key_wait_matched(&events, &text, program.child.id()).with_context(|| *name)?;
    }
    let mut signs = 0;
    for (name, program) in names.iter().zip(&mut programs) {
        std::fs::write(gate(name), b"open\n")?;
        program.wait_for("LEDGER ", Duration::from_secs(60))?;
        let made = mt_sign_ledger_signs(&std::fs::read_to_string(transcript(name))?)?;
        ensure!(made > 0, "{name} signed nothing");
        if *name != "rewritten" {
            signs += made;
        }
    }
    let status = child.wait()?;
    let evidence = observer_evidence(&log, &out, &format!("exited {status}"));
    ensure!(status.success(), "{evidence}");
    let text = std::fs::read_to_string(&log)?;
    for refused in [
        "start refused",
        "key sizes unavailable",
        "key operations unavailable",
    ] {
        ensure!(!text.contains(refused), "{refused}: {evidence}");
    }
    let report: serde_json::Value = serde_json::from_str(&std::fs::read_to_string(&out)?)?;
    let gaps = report["gaps"].as_array().context("gaps")?;
    let rows = |name: &str| -> Vec<&str> {
        let path = library(name).display().to_string();
        gaps.iter()
            .filter(|gap| gap["subject"] == crate::inventory::SCAN_SEAL_PENDING_SUBJECT)
            .filter_map(|gap| gap["reason"].as_str())
            .filter(|reason| reason.starts_with(&path))
            .collect()
    };
    let named = rows("rewritten");
    ensure!(
        matches!(named[..], [row] if row.contains(": changed before per-key tracking started")),
        "the rewritten library: {named:?}"
    );
    for name in ["untouched", "deleted"] {
        ensure!(rows(name).is_empty(), "{name}: {:?}", rows(name));
    }
    let observations = report.get("object_observations").context("observations")?;
    let verdict = judge_key_sizes_observations(observations, signs).context(evidence)?;
    println!("KEYOPS_REWRITTEN {verdict} ledger={signs}; {}", named[0]);
    Ok(())
}
