
const SHORT_TOOLS: usize = 40;
const SIGNER_SIGNS: u32 = 500;

/// A program signs all the time while short tools use the same provider. A
/// tool ends some 10 ms after its first call, before its key history can
/// begin: its lost calls are its own and must leave the signer's one key row
/// whole. About one tool in ten is known but not yet followed when its calls
/// are lost, so the cell runs forty.
#[test]
#[ignore = "privileged: short tools beside a signer that runs all the time, --system key rows"]
fn privileged_inventory_system_short_tools_leave_the_signers_key_row_whole() -> Result<()> {
    let module = softhsm_path()?;
    let observer = observer_binary()?;
    let signer = E2eWorkload::build_with(&module, &mt_sign_source(), "mt_sign", "signer")?;
    let tool = E2eWorkload::build(&module)?;
    let outcome = short_tools_inner(&signer, &tool, &module, &observer);
    keep_workload_on_failure(signer, outcome, "SHORT_TOOLS")
}

fn short_tools_inner(
    signer: &E2eWorkload,
    tool: &E2eWorkload,
    module: &str,
    observer: &Path,
) -> Result<()> {
    let out = signer.path("inv.json");
    let event_log = signer.path("events.jsonl");
    let gate = signer.path("gate");
    let signer_out = signer.path("mt_sign.out");
    let observer_out = signer.path("observer.out");
    let mut target = signer.spawn_paced_signer(&signer_out, module, &gate)?;
    target.wait_for("READY ", Duration::from_secs(30))?;
    let pid = target.child.id();
    let observer_log = std::fs::File::create(&observer_out)?;
    let mut child = Command::new(observer)
        .args(["inventory", "--system", "--key-operations", "--event-log"])
        .arg(&event_log)
        .args(["--duration", "90", "--json", "-o"])
        .arg(&out)
        .stdin(Stdio::null())
        .stdout(observer_log.try_clone()?)
        .stderr(observer_log)
        .die_with_parent()
        .spawn()
        .context("spawning the observer")?;
    let ready_deadline = Instant::now() + Duration::from_secs(60);
    while !std::fs::read_to_string(&observer_out)?.contains("(key operations: recorded)") {
        ensure!(
            child.try_wait()?.is_none() && Instant::now() < ready_deadline,
            "key tracking never started: {}",
            observer_evidence(&observer_out, &out, "before key tracking")
        );
        std::thread::sleep(Duration::from_millis(50));
    }
    mt_key_wait_matched(&event_log, &std::fs::read_to_string(&signer_out)?, pid)?;
    std::fs::write(&gate, b"open\n")?;
    for _ in 0..SHORT_TOOLS {
        std::thread::sleep(Duration::from_millis(250));
        let status = Command::new(&tool.ledger)
            .args(["mech", "--cell", "T", "--module", module, "--iters", "1"])
            .env("SOFTHSM2_CONF", &tool.conf)
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .status()
            .context("running a short tool")?;
        ensure!(status.success(), "a short tool failed: {status}");
    }
    ensure!(
        !target.has("LEDGER "),
        "the signer ended before the last short tool"
    );
    target.wait_for("LEDGER ", Duration::from_secs(60))?;
    let signed = mt_sign_ledger_signs(&std::fs::read_to_string(&signer_out)?)?;
    ensure!(signed == u64::from(SIGNER_SIGNS));
    ensure!(
        child.try_wait()?.is_none(),
        "the observer ended before the signer was done"
    );
    let status = child.wait()?;
    ensure!(status.success(), "the observer exited with {status}");
    let report: serde_json::Value = serde_json::from_str(&std::fs::read_to_string(&out)?)?;
    let observations = &report["object_observations"];
    let rows: Vec<(u64, u64)> = observations["key_operations"]
        .as_array()
        .context("key rows")?
        .iter()
        .filter(|row| {
            row["category"] == "sign" && row["inferred_family"]["value"] == "rsa"
        })
        .map(|row| {
            (
                row["started"].as_u64().unwrap_or(0),
                row["completed"].as_u64().unwrap_or(0),
            )
        })
        .collect();
    let log = std::fs::read_to_string(&observer_out)?;
    let hooks_ran = log.contains("hook misses 0, eras 0");
    println!(
        "SHORT_TOOLS hooks_ran={hooks_ran} rows={rows:?} gaps={}",
        observations["gaps"]
    );
    if !hooks_ran {
        // The kernel skipped some of our hooks. That ends the histories of
        // every process, by design: each signature is still counted, with
        // its key or as one whose key is not known.
        println!(
            "SHORT_TOOLS {}",
            judge_mt_key_observations(observations, signed)?
        );
        return Ok(());
    }
    ensure!(
        rows.contains(&(signed, signed)),
        "the signer's {signed} signatures are not in one key row: {rows:?}; gaps {}",
        observations["gaps"]
    );
    ensure!(
        observations["gaps"]["rows"] == serde_json::json!([]),
        "key tracking lost something: {}",
        observations["gaps"]
    );
    Ok(())
}
