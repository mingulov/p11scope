//! SPDX-License-Identifier: GPL-3.0-or-later
//! SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
//! split-from: src/inventory/manifest_e2e_tests.rs

use super::*;

/// Copies of the churn cell's report, observer log, event stream and
/// workload transcript exported to the runner's per-test evidence dir
/// when the cell fails, so a CI red arrives root-caused. Armed at
/// spawn time, disarmed on success; any early `ensure!` bail drops
/// the guard and copies whatever exists. A missing file or an unset
/// dir is silent: local runs without the runner keep only the
/// workload dir.
pub(super) struct ChurnFailureEvidence {
    inv: PathBuf,
    observer: PathBuf,
    events: PathBuf,
    transcript: PathBuf,
    done: bool,
}

impl ChurnFailureEvidence {
    pub(super) fn arm(inv: &Path, observer: &Path, events: &Path, transcript: &Path) -> Self {
        Self {
            inv: inv.to_path_buf(),
            observer: observer.to_path_buf(),
            events: events.to_path_buf(),
            transcript: transcript.to_path_buf(),
            done: false,
        }
    }

    pub(super) fn disarm(&mut self) {
        self.done = true;
    }
}

impl Drop for ChurnFailureEvidence {
    fn drop(&mut self) {
        if self.done {
            return;
        }
        let Some(dir) = std::env::var_os("P11SCOPE_TASK4_EVIDENCE_DIR") else {
            return;
        };
        let dir = PathBuf::from(dir);
        for (src, name) in [
            (&self.inv, "churn-inv.json"),
            (&self.observer, "churn-observer.out"),
            (&self.events, "churn-events.jsonl"),
            (&self.transcript, "churn-mt_sign.out"),
        ] {
            if std::fs::copy(src, dir.join(name)).is_ok() {
                println!("KEYOPS_CHURN evidence kept {name}");
            }
        }
    }
}

/// Short-lived provider loaders on fresh file copies until `stop`; each
/// copy is deleted as soon as its loader dies. Returns (spawned, deleted
/// while churn ran).
pub(super) fn spawn_provider_churn(
    workload: &E2eWorkload,
    module: &str,
    stop: std::sync::Arc<std::sync::atomic::AtomicBool>,
) -> std::thread::JoinHandle<Result<(u32, u32)>> {
    use std::sync::atomic::Ordering;
    let ledger = workload.ledger.clone();
    let conf = workload.conf.clone();
    let dir = workload.path("churn");
    let module = module.to_owned();
    std::thread::spawn(move || -> Result<(u32, u32)> {
        std::fs::create_dir_all(&dir)?;
        let mut alive: std::collections::VecDeque<(Child, Instant, PathBuf)> =
            std::collections::VecDeque::new();
        let mut spawned = 0_u32;
        let mut deleted = 0_u32;
        let mut next = Instant::now();
        while !stop.load(Ordering::SeqCst) {
            if Instant::now() >= next {
                // A fresh copy per loader: a new inode, so a new provider.
                let copy = dir.join(format!("churn-{spawned}.so"));
                std::fs::copy(&module, &copy)?;
                let gate = dir.join(format!("gate-{spawned}"));
                let child = Command::new(&ledger)
                    .args([
                        copy.to_str().context("churn copy path")?,
                        "1",
                        "1",
                        gate.to_str().context("churn gate path")?,
                        "1234",
                        "mt-churn-key",
                    ])
                    .env("SOFTHSM2_CONF", &conf)
                    .stdin(Stdio::null())
                    .stdout(Stdio::null())
                    .stderr(Stdio::null())
                    .die_with_parent()
                    .spawn()
                    .context("spawning a churn loader")?;
                alive.push_back((child, Instant::now(), copy));
                spawned += 1;
                next = Instant::now() + CHURN_SPAWN_INTERVAL;
            }
            while alive
                .front()
                .is_some_and(|(_, born, _)| born.elapsed() >= CHURN_LOADER_LIFETIME)
            {
                let (mut child, _, copy) = alive.pop_front().expect("front checked");
                let _ = child.kill();
                let _ = child.wait();
                // Delete the unadmitted copy now, while the seal may be
                // seating or attaching: only an admitted provider is
                // pinned, so this must never refuse the start.
                std::fs::remove_file(&copy)
                    .with_context(|| format!("deleting churn copy {}", copy.display()))?;
                deleted += 1;
            }
            std::thread::sleep(Duration::from_millis(50));
        }
        for (mut child, _, copy) in alive {
            let _ = child.kill();
            let _ = child.wait();
            std::fs::remove_file(&copy)
                .with_context(|| format!("deleting churn copy {}", copy.display()))?;
        }
        Ok((spawned, deleted))
    })
}

/// The waiting lines' provider changes (`+arrived -departed`), summed.
pub(super) fn churn_waiting_changes(observer_text: &str) -> (usize, usize) {
    let prefix = "p11scope: key tracking: waiting for stable scans ";
    let mut lines = 0;
    let mut changes = 0;
    for line in observer_text.lines() {
        let Some(rest) = line.strip_prefix(prefix) else {
            continue;
        };
        lines += 1;
        let counts = rest
            .split_once("(providers changing: ")
            .and_then(|(_, tail)| tail.strip_suffix(')'))
            .unwrap_or_default();
        for part in counts.split_whitespace() {
            changes += part
                .trim_start_matches(['+', '-'])
                .parse::<usize>()
                .unwrap_or(0);
        }
    }
    (lines, changes)
}

/// Distinct churn provider paths in an observer event stream: the
/// `edge_observed` records whose module path names a churn copy (the
/// same `/churn/churn-` predicate the report assertion uses). The
/// typed precondition the churn cell waits on before it opens the
/// workload gate: modules are cumulative, so observed copies stay
/// listed in the final report.
fn churn_modules_in_stream(text: &str) -> std::collections::BTreeSet<String> {
    let mut seen = std::collections::BTreeSet::new();
    for line in text.lines() {
        let record: serde_json::Value = match serde_json::from_str(line) {
            Ok(record) => record,
            Err(_) => continue,
        };
        if record.get("kind").and_then(serde_json::Value::as_str) != Some("edge_observed") {
            continue;
        }
        let path = record
            .pointer("/event/identity_context/module/path")
            .and_then(serde_json::Value::as_str)
            .unwrap_or("");
        if path.contains("/churn/churn-") {
            seen.insert(path.to_string());
        }
    }
    seen
}

#[test]
fn churn_modules_in_stream_collects_distinct_churn_paths() {
    let stream = concat!(
        "{\"kind\":\"started\",\"at_ns\":1,\"event\":{}}\n",
        "{\"kind\":\"edge_observed\",\"at_ns\":2,\"event\":{\"identity_context\":",
        "{\"caller\":{\"pid\":11},\"module\":{\"path\":\"/tmp/x/churn/churn-1.so\"}}}}\n",
        "{\"kind\":\"edge_observed\",\"at_ns\":3,\"event\":{\"identity_context\":",
        "{\"caller\":{\"pid\":12},\"module\":{\"path\":\"/usr/lib64/pkcs11/libsofthsm2.so\"}}}}\n",
        "{\"kind\":\"caller_event\",\"at_ns\":4,\"event\":{\"event\":\"admitted\"}}\n",
        "{\"kind\":\"edge_observed\",\"at_ns\":5,\"event\":{\"identity_context\":",
        "{\"caller\":{\"pid\":13},\"module\":{\"path\":\"/tmp/x/churn/churn-2.so\"}}}}\n",
        "{\"kind\":\"edge_observed\",\"at_ns\":6,\"event\":{\"identity_context\":",
        "{\"caller\":{\"pid\":13},\"module\":{\"path\":\"/tmp/x/churn/churn-2.so\"}}}}\n",
        "{\"kind\":\"edge_observed\",\"at_ns\":7,\"event\":{\"identity_context\":",
        "{\"caller\":{\"pid\":14},\"module\":{\"path\":\"/tmp/x/churn/churn-9.so\"}}}}\n",
    );
    let got = churn_modules_in_stream(stream);
    let want: std::collections::BTreeSet<String> = [
        "/tmp/x/churn/churn-1.so",
        "/tmp/x/churn/churn-2.so",
        "/tmp/x/churn/churn-9.so",
    ]
    .into_iter()
    .map(str::to_string)
    .collect();
    assert_eq!(got, want);
}

#[test]
fn churn_modules_in_stream_skips_malformed_and_pathless_records() {
    let stream = concat!(
        "not json\n",
        "{\"kind\":\"edge_observed\",\"at_ns\":2}\n",
        "{\"kind\":\"edge_observed\",\"at_ns\":3,\"event\":{\"identity_context\":{}}}\n",
        "{\"kind\":\"edge_observed\",\"at_ns\":4,\"event\":{\"identity_context\":",
        "{\"caller\":{\"pid\":11},\"module\":{\"path\":null}}}}\n",
        "{\"kind\":\"edge_observed\",\"at_ns\":5,\"event\":{\"identity_context\":",
        "{\"caller\":{\"pid\":12},\"module\":{}}}}\n",
        "{\"kind\":\"gap_recorded\",\"at_ns\":6,\"event\":{\"subject\":\"key tracking pending\",",
        "\"reason\":\"/tmp/x/churn/churn-3.so: arrived after the seal\"}}\n",
        "{\"kind\":\"pass_committed\",\"at_ns\":7,\"event\":{\"pass\":0}}\n",
        // Only edge_observed counts, even if another kind ever carries
        // a module path: the kind gate is load-bearing, not defensive.
        "{\"kind\":\"caller_event\",\"at_ns\":8,\"event\":{\"identity_context\":",
        "{\"module\":{\"path\":\"/tmp/x/churn/churn-4.so\"}}}}\n",
        "\n",
    );
    assert!(churn_modules_in_stream(stream).is_empty());
    assert!(churn_modules_in_stream("").is_empty());
}

/// The churn-module wait's three arms, over synthetic inputs: a log
/// that already shows three copies returns at once, an exited
/// observer fails naming the count it saw, and an empty log with a
/// live observer fails on the budget. `true`/`sleep` stand in for
/// the observer child; no privilege needed.
#[test]
fn key_ops_churn_wait_modules_arms() -> Result<()> {
    use std::io::Write as _;
    let dir = tempfile::tempdir()?;
    let log = dir.path().join("events.jsonl");
    let observer_out = dir.path().join("observer.out");
    let out = dir.path().join("inv.json");
    // Ready: three distinct churn edges already in the log.
    {
        let mut file = std::fs::File::create(&log)?;
        for (n, copy) in ["churn-1.so", "churn-2.so", "churn-9.so"]
            .iter()
            .enumerate()
        {
            writeln!(
                file,
                "{{\"kind\":\"edge_observed\",\"at_ns\":{},\"event\":{{\"identity_context\":{{\"module\":{{\"path\":\"/tmp/x/churn/{copy}\"}}}}}}}}",
                n + 1
            )?;
        }
        drop(file);
        let mut observer = Command::new("sleep").arg("30").spawn()?;
        let seen = key_ops_churn_wait_modules(
            &log,
            &mut observer,
            &observer_out,
            &out,
            CHURN_OBSERVED_MODULES,
            Duration::from_secs(5),
        )?;
        assert_eq!(seen.len(), 3);
        let _ = observer.kill();
        let _ = observer.wait();
    }
    // Exited observer: fails at once naming the count it saw.
    {
        std::fs::write(&log, "")?;
        let mut observer = Command::new("true").spawn()?;
        observer.wait()?;
        let error = key_ops_churn_wait_modules(
            &log,
            &mut observer,
            &observer_out,
            &out,
            CHURN_OBSERVED_MODULES,
            Duration::from_secs(5),
        )
        .unwrap_err();
        let text = format!("{error:#}");
        assert!(
            text.contains("observer exited") && text.contains("0 of 3"),
            "unexpected exit-arm error: {text}"
        );
    }
    // Live observer, empty log: fails on the budget.
    {
        let mut observer = Command::new("sleep").arg("30").spawn()?;
        let error = key_ops_churn_wait_modules(
            &log,
            &mut observer,
            &observer_out,
            &out,
            CHURN_OBSERVED_MODULES,
            Duration::from_millis(100),
        )
        .unwrap_err();
        let text = format!("{error:#}");
        assert!(
            text.contains("saw only 0 of 3"),
            "unexpected budget-arm error: {text}"
        );
        let _ = observer.kill();
        let _ = observer.wait();
    }
    Ok(())
}

/// Churn copies the observer must show in its event stream before the
/// cell opens the workload gate: the report lists every observed copy
/// (modules are cumulative), so the wait is the typed precondition
/// for the cell's `churn_modules >= 3` assertion.
pub(super) const CHURN_OBSERVED_MODULES: usize = 3;

/// How long one churn loader stays mapped before the churn thread
/// kills it and deletes its copy: comfortably above a slow pass
/// (~3-5s on a quiet host), so each copy spans about two reconcile
/// points and admission is the norm, not a lucky straddle. The spawn
/// cadence slows to match (one death every 4s), so the concurrency
/// stays at the proven two or three alive; deletions still race the
/// settle, the seat and the attach on every run.
const CHURN_LOADER_LIFETIME: Duration = Duration::from_secs(10);

/// A fresh churn loader every 4s (two or three alive at a time with
/// a ten-second lifetime: the proven pre-fix concurrency, so the
/// extra identical providers never crowd the stable provider out of
/// the scan subset's rivalry budget and the seat still comes).
const CHURN_SPAWN_INTERVAL: Duration = Duration::from_millis(4000);

/// Wait until the observer's event stream shows `want` distinct churn
/// copies as `edge_observed` records (see [`churn_modules_in_stream`]):
/// the typed precondition for the report's churn-modules assertion.
/// Fails after `budget`, or when the observer exits first, naming how
/// many copies the observer saw, so a product-side observation gap
/// fails honestly instead of racing the report.
pub(super) fn key_ops_churn_wait_modules(
    event_log: &Path,
    child: &mut Child,
    observer_out: &Path,
    out: &Path,
    want: usize,
    budget: Duration,
) -> Result<std::collections::BTreeSet<String>> {
    let deadline = Instant::now() + budget;
    loop {
        let text = std::fs::read_to_string(event_log).unwrap_or_default();
        let seen = churn_modules_in_stream(&text);
        if seen.len() >= want {
            return Ok(seen);
        }
        if let Some(status) = child.try_wait()? {
            anyhow::bail!(
                "the observer exited with {status} after observing {} of {want} churn copies: {}",
                seen.len(),
                observer_evidence(observer_out, out, &format!("exited {status}"))
            );
        }
        ensure!(
            Instant::now() < deadline,
            "the observer saw only {} of {want} churn copies: {}",
            seen.len(),
            observer_evidence(observer_out, out, "still running")
        );
        std::thread::sleep(Duration::from_millis(100));
    }
}
