//! SPDX-License-Identifier: GPL-3.0-or-later
//! SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
//! split-from: src/inventory/manifest_e2e_tests.rs

use super::*;

/// Copies of the churn cell's report, observer log, event stream,
/// workload transcript, readiness journal and per-copy loader output
/// exported to the runner's per-test evidence dir when the cell fails,
/// so a CI red arrives root-caused. Armed at spawn time, disarmed on
/// success; any early `ensure!` bail drops the guard and copies
/// whatever exists. A missing file or an unset dir is silent: local
/// runs without the runner keep only the workload dir.
pub(super) struct ChurnFailureEvidence {
    inv: PathBuf,
    observer: PathBuf,
    events: PathBuf,
    transcript: PathBuf,
    churn_dir: PathBuf,
    done: bool,
}

impl ChurnFailureEvidence {
    pub(super) fn arm(
        inv: &Path,
        observer: &Path,
        events: &Path,
        transcript: &Path,
        churn_dir: &Path,
    ) -> Self {
        Self {
            inv: inv.to_path_buf(),
            observer: observer.to_path_buf(),
            events: events.to_path_buf(),
            transcript: transcript.to_path_buf(),
            churn_dir: churn_dir.to_path_buf(),
            done: false,
        }
    }

    pub(super) fn disarm(&mut self) {
        self.done = true;
    }
}

/// One best-effort evidence copy: a missing source stays silent.
fn copy_evidence_file(src: &Path, dir: &Path, name: &str) {
    if std::fs::copy(src, dir.join(name)).is_ok() {
        println!("KEYOPS_CHURN evidence kept {name}");
    }
}

/// Export name for a churn-dir entry, if it is evidence: per-copy
/// loader stdout/stderr keep their names, the readiness journal takes
/// the same `churn-readiness.jsonl` name the live run writes to the
/// evidence dir. Gate files and leftover copies are not evidence.
fn churn_evidence_export_name(name: &str) -> Option<&str> {
    if name == "readiness.jsonl" {
        Some("churn-readiness.jsonl")
    } else if name.starts_with("churn-") && (name.ends_with(".out") || name.ends_with(".err")) {
        Some(name)
    } else {
        None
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
            copy_evidence_file(src, &dir, name);
        }
        let entries = match std::fs::read_dir(&self.churn_dir) {
            Ok(entries) => entries,
            Err(_) => return,
        };
        for entry in entries.flatten() {
            let name = entry.file_name();
            let Some(name) = name.to_str() else {
                continue;
            };
            if let Some(export) = churn_evidence_export_name(name) {
                copy_evidence_file(&entry.path(), &dir, export);
            }
        }
    }
}

/// Correlation inputs for green runs: the readiness journal already
/// lands in the evidence dir during the run (see [`readiness_path`]),
/// so a passing cell only needs its report and event stream beside it
/// for the per-copy analysis. Best-effort like the guard.
pub(super) fn export_churn_success_files(out: &Path, event_log: &Path) {
    let Some(dir) = std::env::var_os("P11SCOPE_TASK4_EVIDENCE_DIR") else {
        return;
    };
    let dir = PathBuf::from(dir);
    copy_evidence_file(out, &dir, "churn-inv.json");
    copy_evidence_file(event_log, &dir, "churn-events.jsonl");
}

/// One loader's fixture-side timeline: its copy name, pid, and
/// CLOCK_MONOTONIC timestamps (the observer's `at_ns` basis, see
/// `CLOCK_BASIS`) for spawn, first READY line, kill and deletion.
/// `ready_ns` is `None` when the loader never initialized;
/// `exit_code` is `None` when killed by signal.
struct ChurnReadiness {
    copy: String,
    pid: u32,
    spawned_ns: u64,
    ready_ns: Option<u64>,
    killed_ns: u64,
    deleted_ns: u64,
    exit_code: Option<i32>,
}

/// One JSONL line for a [`ChurnReadiness`]: the contract the
/// per-copy analysis consumes.
fn format_readiness_record(rec: &ChurnReadiness) -> String {
    format!(
        "{}\n",
        serde_json::json!({
            "copy": rec.copy,
            "pid": rec.pid,
            "spawned_ns": rec.spawned_ns,
            "ready_ns": rec.ready_ns,
            "killed_ns": rec.killed_ns,
            "deleted_ns": rec.deleted_ns,
            "exit_code": rec.exit_code,
        })
    )
}

/// The loader pid from a `READY pid=<pid>` line in captured loader
/// output (`mt_sign` prints it after dlopen + C_GetFunctionList +
/// C_Initialize + C_GetSlotList); `None` when no line matches
/// exactly.
fn ready_pid_in_output(text: &str) -> Option<u32> {
    text.lines()
        .find_map(|line| line.strip_prefix("READY pid=")?.parse::<u32>().ok())
}

/// Stamp `ready` once, the first poll that sees a READY line in the
/// loader's captured stdout; later polls keep the first stamp.
fn poll_loader_ready(out: &Path, ready: &mut Option<u64>, now: u64) {
    if ready.is_some() {
        return;
    }
    let text = std::fs::read_to_string(out).unwrap_or_default();
    if ready_pid_in_output(&text).is_some() {
        *ready = Some(now);
    }
}

/// Where the churn thread appends readiness records: beside the other
/// per-test evidence when the runner provides an evidence dir (so
/// green runs keep theirs too), else beside the copies in the
/// workload churn dir for the failure guard to export.
fn readiness_path(evdir: Option<&std::ffi::OsStr>, churn_dir: &Path) -> PathBuf {
    match evdir {
        Some(dir) => PathBuf::from(dir).join("churn-readiness.jsonl"),
        None => churn_dir.join("readiness.jsonl"),
    }
}

/// One live churn loader: the child, its copy, and its fixture-side
/// timeline-in-progress.
struct ChurnLoader {
    child: Child,
    born: Instant,
    copy: PathBuf,
    name: String,
    pid: u32,
    spawned_ns: u64,
    ready_ns: Option<u64>,
    out: PathBuf,
}

/// Retire one loader: kill, reap, stamp, delete its copy, and append
/// its readiness record. Shared by the mid-run reap and the final
/// drain so every spawned copy leaves exactly one record.
fn retire_churn_loader(loader: ChurnLoader, readiness: &mut std::fs::File) -> Result<()> {
    use std::io::Write as _;
    let ChurnLoader {
        mut child,
        born: _,
        copy,
        name,
        pid,
        spawned_ns,
        ready_ns,
        out: _,
    } = loader;
    let _ = child.kill();
    let exit_code = child.wait().ok().and_then(|status| status.code());
    let killed_ns = crate::discovery::caller_registry::now_ns();
    // Delete the unadmitted copy now, while the seal may be
    // seating or attaching: only an admitted provider is
    // pinned, so this must never refuse the start.
    std::fs::remove_file(&copy)
        .with_context(|| format!("deleting churn copy {}", copy.display()))?;
    let deleted_ns = crate::discovery::caller_registry::now_ns();
    let line = format_readiness_record(&ChurnReadiness {
        copy: name,
        pid,
        spawned_ns,
        ready_ns,
        killed_ns,
        deleted_ns,
        exit_code,
    });
    readiness.write_all(line.as_bytes())?;
    Ok(())
}

/// Short-lived provider loaders on fresh file copies until `stop`; each
/// copy is deleted as soon as its loader dies. Every loader's stdout
/// and stderr are captured per copy, and every copy appends one
/// readiness record (see [`ChurnReadiness`]). Returns (spawned, deleted
/// while churn ran).
pub(super) fn spawn_provider_churn(
    workload: &E2eWorkload,
    module: &str,
    stop: std::sync::Arc<std::sync::atomic::AtomicBool>,
) -> std::thread::JoinHandle<Result<(u32, u32)>> {
    use crate::discovery::caller_registry::now_ns;
    use std::sync::atomic::Ordering;
    let ledger = workload.ledger.clone();
    let conf = workload.conf.clone();
    let dir = workload.path("churn");
    let module = module.to_owned();
    std::thread::spawn(move || -> Result<(u32, u32)> {
        std::fs::create_dir_all(&dir)?;
        let journal = readiness_path(
            std::env::var_os("P11SCOPE_TASK4_EVIDENCE_DIR").as_deref(),
            &dir,
        );
        let mut readiness =
            std::fs::File::create(&journal).context("creating the readiness journal")?;
        let mut alive: std::collections::VecDeque<ChurnLoader> = std::collections::VecDeque::new();
        let mut spawned = 0_u32;
        let mut deleted = 0_u32;
        let mut next = Instant::now();
        while !stop.load(Ordering::SeqCst) {
            if Instant::now() >= next {
                // A fresh copy per loader: a new inode, so a new provider.
                let name = format!("churn-{spawned}.so");
                let copy = dir.join(&name);
                std::fs::copy(&module, &copy)?;
                let gate = dir.join(format!("gate-{spawned}"));
                let out = dir.join(format!("churn-{spawned}.out"));
                let err = dir.join(format!("churn-{spawned}.err"));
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
                    .stdout(std::fs::File::create(&out).context("churn loader stdout")?)
                    .stderr(std::fs::File::create(&err).context("churn loader stderr")?)
                    .die_with_parent()
                    .spawn()
                    .context("spawning a churn loader")?;
                let pid = child.id();
                alive.push_back(ChurnLoader {
                    child,
                    born: Instant::now(),
                    copy,
                    name,
                    pid,
                    spawned_ns: now_ns(),
                    ready_ns: None,
                    out,
                });
                spawned += 1;
                next = Instant::now() + CHURN_SPAWN_INTERVAL;
            }
            for loader in alive.iter_mut() {
                poll_loader_ready(&loader.out, &mut loader.ready_ns, now_ns());
            }
            while alive
                .front()
                .is_some_and(|loader| loader.born.elapsed() >= CHURN_LOADER_LIFETIME)
            {
                let loader = alive.pop_front().expect("front checked");
                retire_churn_loader(loader, &mut readiness)?;
                deleted += 1;
            }
            std::thread::sleep(Duration::from_millis(50));
        }
        for loader in alive {
            retire_churn_loader(loader, &mut readiness)?;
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

/// The churn-module wait's arms, over synthetic inputs: a log that
/// already shows three copies returns at once, an exited observer
/// fails naming the count it saw (zero and nonzero), and a log
/// below threshold with a live observer fails on the budget (zero
/// and nonzero). `true`/`sleep` stand in for the observer child; no
/// privilege needed.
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
    // Nonzero seen: a partial log names its count on both arms, so a
    // rendering that dropped the count (or hardcoded zero) fails here.
    {
        let mut file = std::fs::File::create(&log)?;
        for (n, copy) in ["churn-1.so", "churn-2.so"].iter().enumerate() {
            writeln!(
                file,
                "{{\"kind\":\"edge_observed\",\"at_ns\":{},\"event\":{{\"identity_context\":{{\"module\":{{\"path\":\"/tmp/x/churn/{copy}\"}}}}}}}}",
                n + 1
            )?;
        }
        drop(file);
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
            text.contains("observer exited") && text.contains("2 of 3"),
            "unexpected nonzero exit-arm error: {text}"
        );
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
            text.contains("saw only 2 of 3"),
            "unexpected nonzero budget-arm error: {text}"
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
/// settle, the seat and the attach on every run. Relaxed from 3 s:
/// the short loaders raced the snapshot+reconcile while the product
/// named every miss as a typed gap (CHURN VERDICT = HARNESS,
/// tmp/controller/v080-tasks.md:4477; lane ACCEPTED at 34c8adc0a).
const CHURN_LOADER_LIFETIME: Duration = Duration::from_secs(10);

/// A fresh churn loader every 4s (two or three alive at a time with
/// a ten-second lifetime: the proven pre-fix concurrency, so the
/// extra identical providers never crowd the stable provider out of
/// the scan subset's rivalry budget and the seat still comes).
/// Slowed from 1.2 s to match the ten-second lifetime (same verdict).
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

#[test]
fn ready_pid_in_output_parses_ready_and_rejects_noise() {
    assert_eq!(ready_pid_in_output("READY pid=1234\n"), Some(1234));
    assert_eq!(ready_pid_in_output("MAPPED x\nREADY pid=99\n"), Some(99));
    assert_eq!(ready_pid_in_output(""), None);
    assert_eq!(ready_pid_in_output("mt_sign: C_Initialize: rv=0x3\n"), None);
    assert_eq!(ready_pid_in_output("READY pid=abc\n"), None);
    assert_eq!(ready_pid_in_output("READY pid=\n"), None);
    assert_eq!(ready_pid_in_output("READY pid=12x\n"), None);
    assert_eq!(ready_pid_in_output("READY pid=0\n"), Some(0));
}

#[test]
fn poll_loader_ready_stamps_first_ready_only() -> Result<()> {
    let dir = tempfile::tempdir()?;
    let out = dir.path().join("churn-0.out");
    std::fs::write(&out, "")?;
    let mut ready: Option<u64> = None;
    poll_loader_ready(&out, &mut ready, 100);
    assert_eq!(ready, None);
    std::fs::write(&out, "READY pid=4242\n")?;
    poll_loader_ready(&out, &mut ready, 200);
    assert_eq!(ready, Some(200));
    poll_loader_ready(&out, &mut ready, 300);
    assert_eq!(ready, Some(200));
    std::fs::remove_file(&out)?;
    let mut gone: Option<u64> = None;
    poll_loader_ready(&out, &mut gone, 400);
    assert_eq!(gone, None);
    Ok(())
}

#[test]
fn format_readiness_record_roundtrips() {
    let line = format_readiness_record(&ChurnReadiness {
        copy: "churn-7.so".to_owned(),
        pid: 4242,
        spawned_ns: 1000,
        ready_ns: Some(1100),
        killed_ns: 9000,
        deleted_ns: 9050,
        exit_code: None,
    });
    assert!(line.ends_with('\n'), "one JSONL line: {line:?}");
    assert_eq!(line.trim_end().lines().count(), 1);
    let v: serde_json::Value = serde_json::from_str(&line).expect("valid json");
    assert_eq!(v["copy"], "churn-7.so");
    assert_eq!(v["pid"], 4242);
    assert_eq!(v["spawned_ns"], 1000);
    assert_eq!(v["ready_ns"], 1100);
    assert_eq!(v["killed_ns"], 9000);
    assert_eq!(v["deleted_ns"], 9050);
    assert!(v["exit_code"].is_null());
    let line = format_readiness_record(&ChurnReadiness {
        copy: "churn-8.so".to_owned(),
        pid: 4243,
        spawned_ns: 1000,
        ready_ns: None,
        killed_ns: 9000,
        deleted_ns: 9050,
        exit_code: Some(1),
    });
    let v: serde_json::Value = serde_json::from_str(&line).expect("valid json");
    assert!(v["ready_ns"].is_null());
    assert_eq!(v["exit_code"], 1);
}

#[test]
fn retire_churn_loader_records_and_deletes() -> Result<()> {
    let dir = tempfile::tempdir()?;
    let copy = dir.path().join("churn-0.so");
    std::fs::write(&copy, "fake")?;
    let out = dir.path().join("churn-0.out");
    std::fs::write(&out, "READY pid=1\n")?;
    let journal = dir.path().join("readiness.jsonl");
    let mut readiness = std::fs::File::create(&journal)?;
    let child = Command::new("sleep").arg("30").spawn()?;
    let pid = child.id();
    let loader = ChurnLoader {
        child,
        born: Instant::now(),
        copy,
        name: "churn-0.so".to_owned(),
        pid,
        spawned_ns: 100,
        ready_ns: Some(200),
        out,
    };
    let started = Instant::now();
    retire_churn_loader(loader, &mut readiness)?;
    assert!(
        started.elapsed() < Duration::from_secs(5),
        "retire must kill, not wait out the loader"
    );
    drop(readiness);
    assert!(!dir.path().join("churn-0.so").exists());
    let text = std::fs::read_to_string(&journal)?;
    let v: serde_json::Value = serde_json::from_str(&text).expect("valid json");
    assert_eq!(v["copy"], "churn-0.so");
    assert_eq!(v["pid"], pid);
    assert_eq!(v["spawned_ns"], 100);
    assert_eq!(v["ready_ns"], 200);
    assert!(v["killed_ns"].as_u64().is_some_and(|ns| ns > 0));
    assert!(v["deleted_ns"].as_u64().is_some_and(|ns| ns > 0));
    assert!(v["exit_code"].is_null(), "SIGKILL has no code");
    Ok(())
}

#[test]
fn readiness_path_prefers_evidence_dir() {
    let churn = Path::new("/tmp/w/churn");
    assert_eq!(
        readiness_path(Some(std::ffi::OsStr::new("/tmp/e")), churn),
        PathBuf::from("/tmp/e/churn-readiness.jsonl")
    );
    assert_eq!(
        readiness_path(None, churn),
        PathBuf::from("/tmp/w/churn/readiness.jsonl")
    );
}

#[test]
fn churn_evidence_dir_gates_all_exports() -> Result<()> {
    // One test mutates this variable (both export paths, both var
    // states, sequentially below); only ignored privileged cells read
    // it, so no parallel unit test observes the swap. Mutation window
    // is local fs copies only, restored before return.
    let dir = tempfile::tempdir()?;
    let evdir = dir.path().join("ev");
    std::fs::create_dir(&evdir)?;
    let work = dir.path().join("work");
    let churn = work.join("churn");
    std::fs::create_dir_all(&churn)?;
    let inv = work.join("inv.json");
    let observer = work.join("observer.out");
    let events = work.join("events.jsonl");
    let transcript = work.join("mt_sign.out");
    std::fs::write(&inv, "{}")?;
    std::fs::write(&observer, "o")?;
    std::fs::write(&events, "e")?;
    // Transcript deliberately absent: a missing source stays silent.
    std::fs::write(churn.join("readiness.jsonl"), "{}\n")?;
    std::fs::write(churn.join("churn-0.out"), "READY pid=1\n")?;
    std::fs::write(churn.join("churn-0.err"), "")?;
    std::fs::write(churn.join("gate-0"), "")?;
    let prior = std::env::var_os("P11SCOPE_TASK4_EVIDENCE_DIR");
    // SAFETY: single mutator of this variable (see above); restored below.
    unsafe {
        std::env::set_var("P11SCOPE_TASK4_EVIDENCE_DIR", &evdir);
    }
    {
        let _guard = ChurnFailureEvidence::arm(&inv, &observer, &events, &transcript, &churn);
    }
    for name in [
        "churn-inv.json",
        "churn-observer.out",
        "churn-events.jsonl",
        "churn-readiness.jsonl",
        "churn-0.out",
        "churn-0.err",
    ] {
        assert!(evdir.join(name).is_file(), "missing export {name}");
    }
    assert!(
        !evdir.join("churn-mt_sign.out").exists(),
        "absent source must stay silent"
    );
    assert!(
        !evdir.join("gate-0").exists(),
        "gate files are not evidence"
    );
    for name in ["churn-inv.json", "churn-events.jsonl"] {
        let _ = std::fs::remove_file(evdir.join(name));
    }
    export_churn_success_files(&inv, &events);
    assert!(evdir.join("churn-inv.json").is_file());
    assert!(evdir.join("churn-events.jsonl").is_file());
    // SAFETY: same single-mutator scope; unset state asserts silence.
    unsafe {
        std::env::remove_var("P11SCOPE_TASK4_EVIDENCE_DIR");
    }
    for name in ["churn-inv.json", "churn-events.jsonl"] {
        let _ = std::fs::remove_file(evdir.join(name));
    }
    {
        let _guard = ChurnFailureEvidence::arm(&inv, &observer, &events, &transcript, &churn);
    }
    export_churn_success_files(&inv, &events);
    assert!(
        !evdir.join("churn-inv.json").exists() && !evdir.join("churn-events.jsonl").exists(),
        "unset dir must export nothing"
    );
    // SAFETY: same single-mutator scope; re-arm for the last phases.
    unsafe {
        std::env::set_var("P11SCOPE_TASK4_EVIDENCE_DIR", &evdir);
    }
    {
        // Missing churn dir: the fixed files still arrive, no panic.
        for name in ["churn-inv.json", "churn-observer.out", "churn-events.jsonl"] {
            let _ = std::fs::remove_file(evdir.join(name));
        }
        let missing = work.join("no-churn");
        let _guard = ChurnFailureEvidence::arm(&inv, &observer, &events, &transcript, &missing);
    }
    assert!(evdir.join("churn-inv.json").is_file());
    {
        // Non-UTF8 churn names are skipped, the rest still arrive.
        use std::os::unix::ffi::OsStringExt as _;
        let weird = churn.join(std::ffi::OsString::from_vec(vec![0xff, 0xfe]));
        std::fs::write(&weird, "x")?;
        let _ = std::fs::remove_file(evdir.join("churn-0.out"));
        let _guard = ChurnFailureEvidence::arm(&inv, &observer, &events, &transcript, &churn);
    }
    assert!(evdir.join("churn-0.out").is_file());
    // SAFETY: restore the pre-test state before return.
    unsafe {
        match prior {
            Some(v) => std::env::set_var("P11SCOPE_TASK4_EVIDENCE_DIR", v),
            None => std::env::remove_var("P11SCOPE_TASK4_EVIDENCE_DIR"),
        }
    }
    Ok(())
}
