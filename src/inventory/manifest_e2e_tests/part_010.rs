const SHORT_TOOLS: usize = 40;
const SIGNER_SIGNS: u32 = 500;
/// How much work a tool does, in turn: how long p11scope knows a program before
/// it follows its keys depends on the machine.
const TOOL_WORK: [&str; 4] = ["1", "8", "40", "160"];
/// At most so many runs to meet a tool that loses calls while it is known.
const SHORT_TOOLS_RUNS: usize = 5;

/// A program signs all the time while short tools use the same provider. A
/// short tool ends some 10 ms after its first call, before its key history can
/// begin: its lost calls are its own and must leave the signer's one key row
/// whole. Only some tools are known but not yet followed when their calls are
/// lost, so the cell runs forty of four lengths, and again when none was. On
/// some machines no run has one; then the signer's row was whole each time and
/// nothing was lost, and `a_lost_call_ends_all_keys_of_its_process_at_the_last_record_read`
/// has the rule. A run says nothing when the kernel skipped some of our hooks or
/// when all key histories began again beside the short tools (KI-62).
#[test]
#[ignore = "privileged: short tools beside a signer that runs all the time, --system key rows"]
fn privileged_inventory_system_short_tools_leave_the_signers_key_row_whole() -> Result<()> {
    let module = softhsm_path()?;
    let observer = observer_binary()?;
    let signer = E2eWorkload::build_with(&module, &mt_sign_source(), "mt_sign", "signer")?;
    let tool = E2eWorkload::build(&module)?;
    let outcome = (|| {
        let mut whole = 0;
        for run in 1..=SHORT_TOOLS_RUNS {
            match short_tools_run(run, &signer, &tool, &module, &observer)? {
                ShortTools::Tested => return Ok(()),
                ShortTools::NoToolHit => whole += 1,
                ShortTools::HistoriesEnded => {}
            }
        }
        ensure!(
            whole > 0,
            "all key histories ended in each of {SHORT_TOOLS_RUNS} runs"
        );
        Ok(())
    })();
    keep_workload_on_failure(signer, outcome, "SHORT_TOOLS")
}

/// The refusals of a call's input that end its program's history, as the
/// report words them. "slot" is left out: the report gives that word also to a
/// setup call that ends nothing.
const HISTORY_ENDING_REFUSALS: [&str; 5] = ["custody", "coverage", "domain", "module", "position"];

/// Calls of known processes that were lost: those of tools, as the signer's
/// row is whole. A report names them as calls that found no route, as calls
/// whose input was refused, or as calls past the outcome limit.
fn calls_lost_while_known(report: &serde_json::Value) -> Result<u64> {
    let gaps = report["gaps"].as_array().context("gaps")?;
    let mut lost = 0;
    for gap in gaps {
        let reason = gap["reason"].as_str().unwrap_or_default();
        let named_first = || {
            let calls = reason.split(' ').next().unwrap_or_default();
            let calls = calls.parse::<u64>();
            calls.with_context(|| format!("lost calls in {reason:?}"))
        };
        lost += match gap["subject"].as_str() {
            Some("semantic calls unrouted") if !reason.ends_with("with 0 bindings") => {
                named_first()?
            }
            Some("semantic call outcome capacity") => named_first()?,
            Some("semantic input refused") if HISTORY_ENDING_REFUSALS.contains(&reason) => {
                gap["repeats"].as_u64().context("repeats of a refusal")?
            }
            _ => 0,
        };
    }
    Ok(lost)
}

/// Whether key tracking lost nothing but what the report names: each lost
/// result of an operation needs a lost call of a known process beside it.
fn every_loss_is_named(tracking_gaps: &[serde_json::Value], lost: u64) -> bool {
    let own_loss = serde_json::json!("outcome_lost");
    tracking_gaps.is_empty()
        || lost > 0 && tracking_gaps.iter().all(|gap| gap["reason"] == own_loss)
}

#[test]
fn a_refused_call_of_a_known_process_names_a_lost_result() -> Result<()> {
    let row = |subject: &str, reason: &str, repeats: u64| {
        serde_json::json!({ "subject": subject, "reason": reason, "repeats": repeats })
    };
    let lost = |rows: Vec<serde_json::Value>| {
        calls_lost_while_known(&serde_json::json!({ "gaps": rows }))
    };
    let slot = row("semantic input refused", "slot", 2);
    let unrouted = "semantic calls unrouted";
    let others = "semantic calls unrouted from other callers";
    let shed = "10823 calls shed without a route (unobserved=10823)";
    assert_eq!(
        lost(vec![
            slot.clone(),
            row("semantic input refused", "custody", 128),
            slot.clone(),
            row(others, shed, 1),
        ])?,
        128
    );
    assert_eq!(
        lost(vec![
            row("semantic call outcome capacity", "7 calls refused at the limit", 1),
            row(unrouted, "5 calls shed from 2 bindings", 1),
            row(unrouted, "9 calls shed with 0 bindings", 1),
            row("semantic input refused", "position", 3),
        ])?,
        15
    );
    let tracking = [serde_json::json!({ "reason": "outcome_lost", "subject": "model" })];
    assert!(!every_loss_is_named(&tracking, lost(vec![slot])?));
    assert!(every_loss_is_named(&tracking, 128));
    assert!(!every_loss_is_named(&[row("model", "other", 1)], 128));
    assert!(every_loss_is_named(&[], 0));
    Ok(())
}

/// What a run says about the rule, when nothing in it was wrong.
enum ShortTools {
    Tested,
    NoToolHit,
    HistoriesEnded,
}

/// All key histories ended and began again. Each signature is then in a key row,
/// is one whose key is not known, or is one of the calls that the report names as
/// not in key tracking (two calls each).
fn judge_ended_histories(
    observations: &serde_json::Value,
    signed: u64,
    rows: &[(u64, u64)],
) -> Result<String> {
    const CKM_SHA256_RSA_PKCS: u64 = 0x40;
    let list = |field: &str| observations[field].as_array().context(field.to_string());
    let in_rows: u64 = rows.iter().map(|(_, completed)| completed).sum();
    let without_key: u64 = list("unknown_key_operations")?
        .iter()
        .filter(|bucket| bucket["category"] == "sign")
        .filter_map(|bucket| bucket["mechanisms"].as_array())
        .flatten()
        .filter(|mechanism| mechanism["mechanism"] == CKM_SHA256_RSA_PKCS)
        .filter_map(|mechanism| mechanism["terminals"].as_u64())
        .sum();
    let calls_named: u64 = list("unattributed")?
        .iter()
        .filter_map(|row| row["count"].as_u64())
        .sum();
    let told = in_rows + without_key;
    ensure!(
        in_rows > 0 && told <= signed && 2 * (signed - told) <= calls_named,
        "signed {signed}: {in_rows} in key rows, {without_key} without a key, and the report names \
         {calls_named} calls outside key tracking"
    );
    Ok(format!("rows={in_rows} without_key={without_key} calls_named={calls_named}"))
}

fn short_tools_run(
    run: usize,
    signer: &E2eWorkload,
    tool: &E2eWorkload,
    module: &str,
    observer: &Path,
) -> Result<ShortTools> {
    let out = signer.path(&format!("inv-{run}.json"));
    let event_log = signer.path(&format!("events-{run}.jsonl"));
    let gate = signer.path(&format!("gate-{run}"));
    let signer_out = signer.path(&format!("mt_sign-{run}.out"));
    let observer_out = signer.path(&format!("observer-{run}.out"));
    let mut target = signer.spawn_paced_signer(&signer_out, module, &gate)?;
    target.wait_for("READY ", Duration::from_secs(30))?;
    let pid = target.child.id();
    let observer_log = std::fs::File::create(&observer_out)?;
    let mut child = Command::new(observer)
        .args(["inventory", "--system", "--key-operations", "--event-log"])
        .arg(&event_log)
        .args(["--duration", "240", "--json", "-o"])
        .arg(&out)
        .stdin(Stdio::null())
        .stdout(observer_log.try_clone()?)
        .stderr(observer_log)
        .die_with_parent()
        .spawn()
        .context("spawning the observer")?;
    // Eight stable scans and the wait for late providers take 45 s and more.
    let ready_deadline = Instant::now() + Duration::from_secs(110);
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
    for tool_work in TOOL_WORK.into_iter().cycle().take(SHORT_TOOLS) {
        std::thread::sleep(Duration::from_millis(250));
        let status = Command::new(&tool.ledger)
            .args(["mech", "--cell", "T", "--module", module, "--iters", tool_work])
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
    std::thread::sleep(Duration::from_secs(3));
    // SAFETY: SIGTERM to the owned, unreaped observer child: a clean stop.
    ensure!(unsafe { libc::kill(child.id() as libc::pid_t, libc::SIGTERM) } == 0);
    let stop_deadline = Instant::now() + Duration::from_secs(60);
    let status = loop {
        match child.try_wait()? {
            Some(status) => break status,
            None => ensure!(Instant::now() < stop_deadline, "the observer did not stop"),
        }
        std::thread::sleep(Duration::from_millis(50));
    };
    ensure!(status.success(), "the observer exited with {status}");
    let report: serde_json::Value = serde_json::from_str(&std::fs::read_to_string(&out)?)?;
    let observations = &report["object_observations"];
    // The short tools sign too, with a secret key of their own.
    let of_the_signer = |row: &serde_json::Value| row["inferred_family"]["value"] == "rsa";
    let rows: Vec<(u64, u64)> = observations["key_operations"]
        .as_array()
        .context("key rows")?
        .iter()
        .filter(|row| row["category"] == "sign" && of_the_signer(row))
        .map(|row| {
            (
                row["started"].as_u64().unwrap_or(0),
                row["completed"].as_u64().unwrap_or(0),
            )
        })
        .collect();
    let log = std::fs::read_to_string(&observer_out)?;
    let hooks_ran = log.contains("hook misses 0, eras 0");
    let lost = calls_lost_while_known(&report)?;
    println!(
        "SHORT_TOOLS run={run} hooks_ran={hooks_ran} lost_while_known={lost} rows={rows:?} gaps={}",
        observations["gaps"]
    );
    let gaps = report["gaps"].as_array().context("gaps")?;
    let stall = gaps
        .iter()
        .find(|gap| gap["subject"] == "joint audit made no progress");
    ensure!(stall.is_none(), "key tracking stood still: {stall:?}");
    let whole = rows.contains(&(signed, signed));
    if !hooks_ran || !whole && observations["reason"] == "proof_refused_fallback" {
        // The kernel skipped some of our hooks, or a refused proof about a tool
        // ended the histories of every process (KI-62; mostly it ends only the
        // tool's own). After the last call no history begins again: the view is
        // then partial, and says so.
        println!(
            "SHORT_TOOLS status={} reason={} {}",
            observations["status"],
            observations["reason"],
            judge_ended_histories(observations, signed, &rows)?
        );
        return Ok(ShortTools::HistoriesEnded);
    }
    ensure!(
        whole,
        "the signer's {signed} signatures are not in one key row: {rows:?}; gaps {}; report gaps {}",
        observations["gaps"],
        report["gaps"]
    );
    // A longer tool can be followed already when its calls are lost: its own
    // history ends then, and the report says so. The signer's row is whole.
    let gap_rows = observations["gaps"]["rows"].as_array().context("gap rows")?;
    ensure!(
        every_loss_is_named(gap_rows, lost),
        "key tracking lost something: {}; report gaps {}",
        observations["gaps"],
        report["gaps"]
    );
    Ok(match lost {
        0 => ShortTools::NoToolHit,
        _ => ShortTools::Tested,
    })
}
