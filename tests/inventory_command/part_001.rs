use serde_json::Value;
use std::collections::BTreeMap;
use std::os::unix::fs::PermissionsExt as _;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::sync::{Mutex, MutexGuard, OnceLock, PoisonError};
use std::time::{Duration, Instant};
use support::DieWithParent as _;

fn serial_guard() -> MutexGuard<'static, ()> {
    static GUARD: OnceLock<Mutex<()>> = OnceLock::new();
    GUARD
        .get_or_init(|| Mutex::new(()))
        .lock()
        .unwrap_or_else(PoisonError::into_inner)
}

fn tmp(name: &str) -> PathBuf {
    let d = PathBuf::from(env!("CARGO_TARGET_TMPDIR")).join(name);
    let _ = std::fs::remove_dir_all(&d);
    std::fs::create_dir_all(&d).unwrap();
    d
}

fn gcc(dir: &Path, out: &str, source: &Path, args: &[&str], libs: &[&str]) -> PathBuf {
    let bin = dir.join(out);
    let mut cmd = Command::new("gcc");
    // `-I tests/fixtures` serves the shared `pkcs11-types.h` the catalog
    // fixtures include.
    cmd.args(args);
    cmd.arg("-I")
        .arg(Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/fixtures"));
    cmd.arg("-o").arg(&bin).arg(source).args(libs);
    assert!(
        cmd.status().unwrap().success(),
        "gcc failed for {out}: {cmd:?}"
    );
    bin
}

fn fixture_source(rel: &str) -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("tests/fixtures")
        .join(rel)
}

#[test]
fn native_semantic_scan_manifest_rejects_before_sinks() {
    let dir = tempfile::tempdir().unwrap();
    let report = dir.path().join("report.json");
    let events = dir.path().join("events.jsonl");
    let diagnostics = dir.path().join("diagnostics.jsonl");
    let marker = b"owned-sink-must-not-change\n";
    for path in [&report, &events, &diagnostics] {
        std::fs::write(path, marker).unwrap();
    }
    // The missing input must never be opened: this is an argument conflict.
    let output = Command::new(env!("CARGO_BIN_EXE_p11scope"))
        .args(["inventory", "--pid", "1", "--capture", "scan", "--manifest"])
        .arg(dir.path().join("missing-manifest.json"))
        .arg("-o")
        .arg(&report)
        .arg("--event-log")
        .arg(&events)
        .arg("--diagnostics")
        .arg(&diagnostics)
        .output()
        .unwrap();
    assert_eq!(output.status.code(), Some(2), "{output:?}");
    assert!(output.stdout.is_empty());
    let refusal = String::from_utf8(output.stderr).unwrap();
    assert!(
        refusal.contains("--manifest requires --capture auto or native"),
        "{refusal}"
    );
    for path in [&report, &events, &diagnostics] {
        assert_eq!(std::fs::read(path).unwrap(), marker);
    }
    assert_eq!(std::fs::read_dir(dir.path()).unwrap().count(), 3);
}

fn matrix_source() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR")).join("crates/discover/tests/fixture/version_matrix.c")
}

/// Kills owned fixture pids on drop, so a failed assert cannot leak
/// sleepers.
struct FixtureGuard {
    pids: Vec<u32>,
}

impl FixtureGuard {
    fn pid_is_gone(pid: u32) -> bool {
        std::fs::metadata(format!("/proc/{pid}")).is_err()
    }
}

impl Drop for FixtureGuard {
    fn drop(&mut self) {
        for &pid in &self.pids {
            unsafe {
                libc::kill(pid as i32, libc::SIGTERM);
            }
        }
        let deadline = Instant::now() + Duration::from_secs(10);
        for &pid in &self.pids {
            while !Self::pid_is_gone(pid) && Instant::now() < deadline {
                std::thread::sleep(Duration::from_millis(50));
            }
        }
    }
}

fn caller_for(doc: &Value, pid: u64) -> Vec<&Value> {
    doc["callers"]
        .as_array()
        .unwrap()
        .iter()
        .filter(|caller| caller["pid"] == pid)
        .collect()
}

fn module_for<'a>(doc: &'a Value, so_name: &str) -> &'a Value {
    let found: Vec<&Value> = doc["modules"]
        .as_array()
        .unwrap()
        .iter()
        .filter(|module| {
            module["paths"]
                .as_array()
                .unwrap()
                .iter()
                .any(|path| path.as_str().unwrap().rsplit('/').next().unwrap() == so_name)
        })
        .collect();
    assert_eq!(
        found.len(),
        1,
        "expected exactly one module observing {so_name}"
    );
    found[0]
}

fn edges_for<'a>(doc: &'a Value, caller_id: &str, module_id: &str) -> Vec<&'a Value> {
    doc["edges"]
        .as_array()
        .unwrap()
        .iter()
        .filter(|edge| edge["caller"] == caller_id && edge["module"] == module_id)
        .collect()
}

// ---------------------------------------------------------------------------
// E1: multi-caller, multi-module, multi-provider, multi-user.
// ---------------------------------------------------------------------------

struct E1Dance {
    doc: Value,
    pids: BTreeMap<String, u32>,
    guard: Option<FixtureGuard>,
}

fn e1_dance(dir: &Path) -> E1Dance {
    let ready = dir.join("ready");
    let _ = std::fs::remove_dir_all(&ready);
    std::fs::create_dir_all(&ready).unwrap();
    let driver = gcc(
        dir,
        "driver",
        &fixture_source("catalog-driver.c"),
        &["-O2", "-Wall", "-Wextra", "-Werror"],
        &["-ldl"],
    );
    let matrix = matrix_source();
    let p1 = gcc(
        dir,
        "ic-p1.so",
        &matrix,
        &["-shared", "-fPIC", "-DLEGACY_MINOR=40"],
        &[],
    );
    let p2 = gcc(
        dir,
        "ic-p2.so",
        &matrix,
        &["-shared", "-fPIC", "-DLEGACY_MINOR=41"],
        &[],
    );
    let out = dir.join("out.json");
    let _ = std::fs::remove_file(&out);
    let output = Command::new("sh")
        .arg(fixture_source("inventory-observe.sh"))
        .arg("--system")
        .args(["--capture", "scan", "--json", "--max-scan-pids", "4096"])
        .env("INV_DRIVER", &driver)
        .env("INV_SET", "e1")
        .env("INV_P1", &p1)
        .env("INV_P2", &p2)
        .env("INV_READY", &ready)
        .env("INV_OUT", &out)
        .env("P11SCOPE_BIN", env!("CARGO_BIN_EXE_p11scope"))
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap()
        .wait_with_output()
        .unwrap();
    assert!(
        output.status.success(),
        "e1 observe failed: {output:?} {}",
        String::from_utf8_lossy(&output.stderr)
    );
    assert!(output.stdout.is_empty());
    let mut pids = BTreeMap::new();
    for name in ["A", "B", "C"] {
        let text = std::fs::read_to_string(ready.join(format!("{name}.ready"))).unwrap();
        let pid: u32 = text.split_whitespace().nth(1).unwrap().parse().unwrap();
        pids.insert(name.to_owned(), pid);
    }
    let guard = FixtureGuard {
        pids: pids.values().copied().collect(),
    };
    let body = std::fs::read_to_string(&out).unwrap();
    let doc: Value = serde_json::from_str(&body).unwrap();
    E1Dance {
        doc,
        pids,
        guard: Some(guard),
    }
}

#[test]
fn e1_multi_caller_multi_module_edges() {
    let _guard = serial_guard();
    let dir = tmp("inventory-command-e1");
    let mut dance = e1_dance(&dir);
    let doc = &dance.doc;
    assert_eq!(doc["schema"], "p11scope/inventory/v1");

    // Multi-caller: A and B share P1. Multi-module: C maps P1 and P2.
    // Multi-provider (P1, P2) and multi-user (A, B, C) in one document.
    let p1 = module_for(doc, "ic-p1.so");
    let p2 = module_for(doc, "ic-p2.so");
    assert_ne!(p1["id"], p2["id"]);
    assert_ne!(p1["identity"]["sha256"], p2["identity"]["sha256"]);
    let mut pairs = BTreeMap::new();
    for (name, so_names) in [
        ("A", vec!["ic-p1.so"]),
        ("B", vec!["ic-p1.so"]),
        ("C", vec!["ic-p1.so", "ic-p2.so"]),
    ] {
        let pid = u64::from(*dance.pids.get(name).unwrap());
        let callers = caller_for(doc, pid);
        assert_eq!(callers.len(), 1, "one incarnation for {name}");
        let caller_id = callers[0]["id"].as_str().unwrap();
        for so_name in so_names {
            let module = if so_name == "ic-p1.so" { p1 } else { p2 };
            let module_id = module["id"].as_str().unwrap();
            let found = edges_for(doc, caller_id, module_id);
            assert_eq!(found.len(), 1, "expected edge {name} -> {so_name}");
            assert_eq!(found[0]["mapping"]["state"], "mapped");
            assert_eq!(found[0]["entries"]["count"], 0);
            assert_scan_only_entries(found[0], &format!("{name} -> {so_name}"));
            pairs.insert((name, so_name), (caller_id, module_id));
        }
    }
    // Exactly the four expected edges among our callers — no more.
    let our_callers: Vec<&str> = pairs.values().map(|(caller, _)| *caller).collect();
    let our_edges: Vec<&Value> = doc["edges"]
        .as_array()
        .unwrap()
        .iter()
        .filter(|edge| our_callers.contains(&edge["caller"].as_str().unwrap()))
        .collect();
    assert_eq!(our_edges.len(), 4);
    drop(dance.guard.take());
}

// ---------------------------------------------------------------------------
// --pid dances: exec, unload/reload, SIGKILL, -o identity.
// ---------------------------------------------------------------------------

struct PidDance {
    doc: Value,
    pid: u32,
    guard: Option<FixtureGuard>,
}

/// Run the pid observer: `mode` selects the fixture driver, `observer`
/// holds the observer args after `--pid`, `prov` the provider basename.
fn pid_dance(
    dir: &Path,
    name: &str,
    driver_source: &str,
    driver_out: &str,
    mode: &str,
    prov_name: &str,
    observer: &[&str],
) -> PidDance {
    let ready = dir.join(format!("{name}.ready"));
    let _ = std::fs::remove_file(&ready);
    let driver = gcc(
        dir,
        driver_out,
        &fixture_source(driver_source),
        &["-O2", "-Wall", "-Wextra", "-Werror"],
        &["-ldl"],
    );
    let prov = gcc(
        dir,
        prov_name,
        &matrix_source(),
        &["-shared", "-fPIC", "-DLEGACY_MINOR=40"],
        &[],
    );
    let out = dir.join(format!("{name}.json"));
    let _ = std::fs::remove_file(&out);
    let mut cmd = Command::new("sh");
    cmd.arg(fixture_source("inventory-observe-pid.sh"))
        .args(["--capture", "scan"])
        .env("INV_DRIVER", &driver)
        .env("INV_MODE", mode)
        .env("INV_PROV", &prov)
        .env("INV_READY", &ready)
        .env("INV_OUT", &out)
        .env("P11SCOPE_BIN", env!("CARGO_BIN_EXE_p11scope"))
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped());
    for arg in observer {
        cmd.arg(arg);
    }
    let output = cmd.spawn().unwrap().wait_with_output().unwrap();
    assert!(
        output.status.success(),
        "{name} observe failed: {output:?} {}",
        String::from_utf8_lossy(&output.stderr)
    );
    assert!(output.stdout.is_empty());
    let text = std::fs::read_to_string(&ready).unwrap();
    let pid: u32 = text.split_whitespace().nth(1).unwrap().parse().unwrap();
    let guard = FixtureGuard { pids: vec![pid] };
    let body = std::fs::read_to_string(&out).unwrap();
    let doc: Value = serde_json::from_str(&body).unwrap();
    PidDance {
        doc,
        pid,
        guard: Some(guard),
    }
}

#[test]
fn e2_exec_retires_and_admits_incarnations() {
    let _guard = serial_guard();
    let dir = tmp("inventory-command-exec");
    let mut dance = pid_dance(
        &dir,
        "exec",
        "inventory-exec-driver.c",
        "exec-driver",
        "exec",
        "ic-exec.so",
        &["--json", "--duration", "10s"],
    );
    let doc = &dance.doc;
    assert_eq!(doc["schema"], "p11scope/inventory/v1");
    assert_eq!(doc["scope"], format!("pid:{}", dance.pid));
    assert!(doc["observation"]["passes"].as_u64().unwrap() >= 2);

    // Two incarnations, one pid: the pre-exec driver (retired, folded
    // into departed_use after rendering) and post-exec sleep (live).
    let callers = caller_for(doc, u64::from(dance.pid));
    assert_eq!(callers.len(), 1, "exec must split incarnations");
    let new = callers[0];
    assert_eq!(new["incarnation"], 1);
    assert_eq!(new["lifecycle"], "mapped");
    assert_eq!(new["retired"], false);
    assert!(
        new["image"]["exe"]["path"]
            .as_str()
            .unwrap()
            .contains("sleep"),
        "new exe: {}",
        new["image"]["exe"]["path"]
    );
    // The retired pre-exec incarnation folds into the module's
    // departed_use aggregate with its identity preserved.
    let module = module_for(doc, "ic-exec.so");
    let departed = module["departed_use"].as_object().expect("departed_use");
    assert_eq!(departed["callers"], 1);
    let identities = departed["identities"].as_array().expect("identities");
    let old: Vec<&serde_json::Value> = identities
        .iter()
        .filter(|ident| ident["pid"] == u64::from(dance.pid))
        .collect();
    assert_eq!(old.len(), 1, "folded exec incarnation");
    assert_eq!(old[0]["incarnation"], 0);
    assert_eq!(old[0]["lifecycle"], "exec_retired");
    assert!(
        old[0]["exe"]["path"]
            .as_str()
            .unwrap()
            .ends_with("exec-driver"),
        "old exe: {}",
        old[0]["exe"]
    );
    assert_eq!(doc["budgets"]["callers"]["retired"], 1);

    // The old incarnation's edge folds with it: the live document
    // carries no edge for either incarnation, and the module is
    // unknown (no unload was proven — the new image simply never
    // mapped it).
    assert!(
        edges_for(
            doc,
            new["id"].as_str().unwrap(),
            module["id"].as_str().unwrap()
        )
        .is_empty()
    );
    assert_eq!(departed["edges"], 1);
    assert_eq!(module["lifecycle"], "unknown");
    assert_eq!(module["unloaded_observed"], false);
    drop(dance.guard.take());
}

#[test]
fn e2_unload_reload_observed_with_history() {
    let _guard = serial_guard();
    let dir = tmp("inventory-command-reload");
    let mut dance = pid_dance(
        &dir,
        "reload",
        "inventory-reload-driver.c",
        "reload-driver",
        "reload",
        "ic-reload.so",
        &["--json", "--duration", "14s"],
    );
    let doc = &dance.doc;
    assert_eq!(doc["schema"], "p11scope/inventory/v1");

    let callers = caller_for(doc, u64::from(dance.pid));
    assert_eq!(callers.len(), 1);
    assert_eq!(callers[0]["lifecycle"], "mapped");
    let module = module_for(doc, "ic-reload.so");
    let edge = edges_for(
        doc,
        callers[0]["id"].as_str().unwrap(),
        module["id"].as_str().unwrap(),
    );
    assert_eq!(edge.len(), 1);
    // Reloaded: mapped now, with exactly one observed interruption and
    // the unload retained in history.
    assert_eq!(edge[0]["mapping"]["state"], "mapped");
    assert_eq!(edge[0]["mapping"]["interruptions"], 1);
    assert_eq!(module["lifecycle"], "mapped");
    assert_eq!(module["unloaded_observed"], true);
    drop(dance.guard.take());
}

/// DR-C5-EDGE through the real `run_with_writer` stream: one multi-pass
/// reload run read by three consumers — the `-o` JSON document, the
/// `--event-log` JSONL stream and the stdout text snapshot. The last
/// `edge_observed` per edge equals the document's edge after checking
/// its compact identity context separately, every edge has one, the
/// derived states equal the text snapshot's, the mid-run
/// unload/reload streamed its own records, and the records are accounted
/// by the pass markers plus `ended`.
#[test]
fn edge_observed_replay_equals_the_snapshot_edges_over_a_reload_run() {
    let _guard = serial_guard();
    let dir = tmp("inventory-command-edge-stream");
    let ready = dir.join("edges.ready");
    let driver = gcc(
        &dir,
        "edges-reload-driver",
        &fixture_source("inventory-reload-driver.c"),
        &["-O2", "-Wall", "-Wextra", "-Werror"],
        &["-ldl"],
    );
    let prov = gcc(
        &dir,
        "ic-edges.so",
        &matrix_source(),
        &["-shared", "-fPIC", "-DLEGACY_MINOR=40"],
        &[],
    );
    let private = private_dir();
    let document_path = private.path().join("edges.json");
    // B1: the stream needs a trusted parent like `-o`, so it lives in
    // the private dir too — `target/tmp` inherits the checkout's
    // ancestors, which may be group-writable.
    let stream_path = private.path().join("edges.jsonl");
    let text_path = dir.join("edges.txt");
    let output = Command::new("sh")
        .arg(fixture_source("inventory-observe-pid.sh"))
        .args(["--capture", "scan", "-v"])
        .env("INV_DRIVER", &driver)
        .env("INV_MODE", "reload")
        .env("INV_PROV", &prov)
        .env("INV_READY", &ready)
        .env("INV_OUT", &text_path)
        .env("P11SCOPE_BIN", env!("CARGO_BIN_EXE_p11scope"))
        .args(["--duration", "14s", "-o"])
        .arg(&document_path)
        .arg("--event-log")
        .arg(&stream_path)
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .output()
        .unwrap();
    let text = std::fs::read_to_string(&ready).unwrap();
    let pid: u32 = text.split_whitespace().nth(1).unwrap().parse().unwrap();
    let _fixture = FixtureGuard { pids: vec![pid] };
    assert!(
        output.status.success(),
        "observe failed: {}",
        String::from_utf8_lossy(&output.stderr)
    );
    let doc: Value =
        serde_json::from_str(&std::fs::read_to_string(&document_path).unwrap()).unwrap();
    let text = std::fs::read_to_string(&text_path).unwrap();
    let lines: Vec<Value> = std::fs::read_to_string(&stream_path)
        .unwrap()
        .lines()
        .map(|line| serde_json::from_str(line).unwrap())
        .collect();
    assert_eq!(lines.last().unwrap()["kind"], "ended");
    assert!(doc["observation"]["passes"].as_u64().unwrap() >= 5);
    let records: Vec<&Value> = lines
        .iter()
        .filter(|line| line["kind"] == "edge_observed")
        .map(|line| &line["event"])
        .collect();
    let mut last: BTreeMap<(String, String), &Value> = BTreeMap::new();
    let mut per_edge: BTreeMap<(String, String), usize> = BTreeMap::new();
    for record in &records {
        let context = &record["identity_context"];
        assert_eq!(context["version"], 1);
        assert_eq!(context["caller"]["id"], record["caller"]);
        assert_eq!(context["caller"]["pid"], pid);
        assert_eq!(
            context["caller"]["executable"]["path"],
            driver.to_str().unwrap()
        );
        assert_eq!(context["module"]["id"], record["module"]);
        assert_eq!(context["module"]["path"], prov.to_str().unwrap());
        let key = (
            record["caller"].as_str().unwrap().to_string(),
            record["module"].as_str().unwrap().to_string(),
        );
        *per_edge.entry(key.clone()).or_default() += 1;
        last.insert(key, record);
    }
    let edges = doc["edges"].as_array().unwrap();
    assert!(!edges.is_empty());
    assert_eq!(last.len(), edges.len(), "one replayed record per edge");
    for edge in edges {
        let key = (
            edge["caller"].as_str().unwrap().to_string(),
            edge["module"].as_str().unwrap().to_string(),
        );
        let record = last[&key];
        let mut replayed = record.clone();
        for field in ["presence", "capture", "activity", "identity_context"] {
            replayed.as_object_mut().unwrap().remove(field);
        }
        assert_eq!(&replayed, edge, "JSONL replay == JSON for {key:?}");
        let line = text
            .lines()
            .find(|line| line.starts_with(&format!("edge {} -> {} ", key.0, key.1)))
            .unwrap_or_else(|| panic!("no text line for {key:?}: {text}"));
        let states = format!(
            "presence {} capture {} activity {} ",
            record["presence"].as_str().unwrap(),
            record["capture"].as_str().unwrap(),
            record["activity"].as_str().unwrap()
        );
        assert!(line.contains(&states), "text {line:?} vs JSONL {states:?}");
    }
    // The reloaded edge streamed mapped, unloaded and mapped again mid-run.
    let module = module_for(&doc, "ic-edges.so");
    let caller = &caller_for(&doc, u64::from(pid))[0];
    let key = (
        caller["id"].as_str().unwrap().to_string(),
        module["id"].as_str().unwrap().to_string(),
    );
    assert_eq!(last[&key]["mapping"]["interruptions"], 1);
    assert!(
        per_edge[&key] >= 3,
        "records for the reloaded edge: {per_edge:?}"
    );
    let presences: Vec<&str> = records
        .iter()
        .filter(|record| record["caller"] == key.0.as_str() && record["module"] == key.1.as_str())
        .map(|record| record["presence"].as_str().unwrap())
        .collect();
    assert!(presences.contains(&"unloaded"), "{presences:?}");
    // Accounting: pass markers plus the final sweep cover every record.
    let passes: u64 = lines
        .iter()
        .filter(|line| line["kind"] == "pass_committed")
        .map(|line| line["event"]["edge_events"].as_u64().unwrap())
        .sum();
    let swept = lines.last().unwrap()["event"]["edge_events"]
        .as_u64()
        .unwrap();
    assert_eq!(passes + swept, records.len() as u64);
    // ...commit by commit, and nothing was left unretained.
    let mut since = 0u64;
    for line in &lines {
        match line["kind"].as_str().unwrap() {
            "edge_observed" => since += 1,
            "pass_committed" | "ended" => {
                assert_eq!(line["event"]["edge_events"], since, "{line}");
                since = 0;
            }
            _ => {}
        }
    }
    assert_eq!(lines.last().unwrap()["event"]["edges_unretained"], 0);
}

#[test]
fn b3_sigkill_freezes_evidence_with_exit_state() {
    let _guard = serial_guard();
    let dir = tmp("inventory-command-suicide");
    // `-o` needs a trusted directory (no group-writable ancestors); the
    // worktree target dir does not qualify, so the report goes to TMPDIR.
    let out_dir = tempfile::tempdir().unwrap();
    std::fs::set_permissions(out_dir.path(), std::fs::Permissions::from_mode(0o700)).unwrap();
    let file = out_dir.path().join("suicide.json");
    let mut dance = pid_dance(
        &dir,
        "suicide",
        "inventory-suicide-driver.c",
        "suicide-driver",
        "suicide",
        "ic-suicide.so",
        &["--json", "--duration", "10s", "-o", file.to_str().unwrap()],
    );
    assert_eq!(dance.doc["schema"], "p11scope/inventory/v1");
    // The run survived its target's mid-observation death: exit 0 above. The
    // report says what that end can cost, wherever between two looks it falls.
    assert!(
        dance.doc["gaps"]
            .as_array()
            .unwrap()
            .iter()
            .any(|gap| gap["subject"]
                == "programs that ended, libraries loaded last may be missing"),
        "the end of the program is named: {}",
        dance.doc["gaps"]
    );
    // The suicided caller retires and folds: no live row, one folded
    // identity with exit state frozen in departed_use.
    let callers = caller_for(&dance.doc, u64::from(dance.pid));
    assert!(callers.is_empty());
    assert_eq!(dance.doc["budgets"]["callers"]["retired"], 1);
    let module = module_for(&dance.doc, "ic-suicide.so");
    let departed = module["departed_use"].as_object().expect("departed_use");
    assert_eq!(departed["callers"], 1);
    assert_eq!(departed["edges"], 1);
    let identities = departed["identities"].as_array().expect("identities");
    let folded: Vec<&Value> = identities
        .iter()
        .filter(|ident| ident["pid"] == u64::from(dance.pid))
        .collect();
    assert_eq!(folded.len(), 1);
    assert_eq!(folded[0]["lifecycle"], "exited");
    // Frozen: zero entries, and the module is unknown (a dead caller's
    // absence proves no unload).
    assert_eq!(departed["entries"]["count"], 0);
    assert_eq!(module["lifecycle"], "unknown");
    assert_eq!(module["unloaded_observed"], false);
    // `-o` holds the same document stdout carried.
    let file_body = std::fs::read_to_string(&file).unwrap();
    let file_doc: Value = serde_json::from_str(&file_body).unwrap();
    assert_eq!(file_doc, dance.doc);
    drop(dance.guard.take());
}

#[test]
fn inventory_snapshot_names_the_observed_executable_and_module() {
    let _guard = serial_guard();
    let dir = tmp("inventory-command-app-first");
    let private = private_dir();
    let file = private.path().join("snapshot.json");
    let ready = dir.join("app-first.ready");
    let driver = gcc(
        &dir,
        "app-first-driver",
        &fixture_source("catalog-driver.c"),
        &["-O2", "-Wall", "-Wextra", "-Werror"],
        &["-ldl"],
    );
    let provider = gcc(
        &dir,
        "app-first-provider.so",
        &matrix_source(),
        &["-shared", "-fPIC", "-DLEGACY_MINOR=40"],
        &[],
    );
    let text_file = dir.join("snapshot.txt");
    // Like the JSON parity journey below, the shell becomes the observer,
    // preserving parent custody of its single owned fixture under Yama.
    let output = Command::new("sh")
        .arg(fixture_source("inventory-observe-pid.sh"))
        .args(["--capture", "scan", "-v", "--duration", "2s", "-o"])
        .arg(&file)
        .env("INV_DRIVER", &driver)
        .env("INV_MODE", "plain")
        .env("INV_PROV", &provider)
        .env("INV_READY", &ready)
        .env("INV_OUT", &text_file)
        .env("P11SCOPE_BIN", env!("CARGO_BIN_EXE_p11scope"))
        .stdin(Stdio::null())
        .output()
        .unwrap();
    let ready_text = std::fs::read_to_string(&ready).unwrap();
    let pid: u32 = ready_text
        .split_whitespace()
        .nth(1)
        .unwrap()
        .parse()
        .unwrap();
    let _driver_guard = FixtureGuard { pids: vec![pid] };
    assert!(output.status.success(), "{output:?}");
    let text = std::fs::read_to_string(&text_file).unwrap();
    assert!(!text.contains('\u{1b}'), "snapshot contains ANSI: {text}");
    let doc: Value = serde_json::from_slice(&std::fs::read(&file).unwrap()).unwrap();
    assert_eq!(doc["schema"], "p11scope/inventory/v1");
    assert_eq!(doc["scope"], format!("pid:{pid}"));
    let callers = doc["callers"].as_array().unwrap();
    assert_eq!(
        callers.len(),
        1,
        "single-PID scope retains no unrelated caller"
    );
    let caller = &callers[0];
    assert_eq!(caller["pid"], pid);
    let exe = caller["image"]["exe"]["path"].as_str().unwrap();
    assert_eq!(exe, driver.to_str().unwrap());
    let module = module_for(&doc, "app-first-provider.so");
    let path = module["paths"][0].as_str().unwrap();
    assert_eq!(path, provider.to_str().unwrap());
    let caller_id = caller["id"].as_str().unwrap();
    let module_id = module["id"].as_str().unwrap();
    let edges = edges_for(&doc, caller_id, module_id);
    assert_eq!(edges.len(), 1);
    assert_scan_only_entries(edges[0], "app-first owned mapping");
    // Provider heads name the full retained path (text-polish 3cac05e06),
    // so the joined overview carries the whole module path; the
    // application side keeps its executable basename.
    let overview = format!(
        "application {} [{caller_id} pid {pid} incarnation {}] -> module {} [{module_id}]: Module mapped; activity not captured",
        Path::new(exe).file_name().unwrap().to_str().unwrap(),
        caller["incarnation"].as_u64().unwrap(),
        path,
    );
    assert!(
        text.lines().any(|line| line.starts_with(&overview)),
        "{text}"
    );
    assert_eq!(
        text.lines()
            .filter(|line| line.starts_with("application "))
            .count(),
        1
    );
    assert!(
        text.lines()
            .any(|line| line.starts_with("caller ") && line.contains(exe)),
        "full executable detail: {text}"
    );
    assert!(
        text.lines()
            .any(|line| line.starts_with("module ") && line.contains(path)),
        "full module detail: {text}"
    );
    assert!(text.contains("coverage unknown (scan only)"), "{text}");
}

#[test]
fn out_file_matches_stdout_document() {
    let _guard = serial_guard();
    let dir = tmp("inventory-command-outfile");
    let out_dir = tempfile::tempdir().unwrap();
    std::fs::set_permissions(out_dir.path(), std::fs::Permissions::from_mode(0o700)).unwrap();
    let file = out_dir.path().join("snapshot.json");
    // One snapshot pass, both sinks: byte-identical documents.
    let ready = dir.join("plain.ready");
    let _ = std::fs::remove_file(&ready);
    let driver = gcc(
        &dir,
        "driver",
        &fixture_source("catalog-driver.c"),
        &["-O2", "-Wall", "-Wextra", "-Werror"],
        &["-ldl"],
    );
    let prov = gcc(
        &dir,
        "ic-plain.so",
        &matrix_source(),
        &["-shared", "-fPIC", "-DLEGACY_MINOR=40"],
        &[],
    );
    let out = dir.join("plain.json");
    let _ = std::fs::remove_file(&out);
    let output = Command::new("sh")
        .arg(fixture_source("inventory-observe-pid.sh"))
        .args(["--capture", "scan"])
        .arg("--json")
        .arg("-o")
        .arg(&file)
        .env("INV_DRIVER", &driver)
        .env("INV_MODE", "plain")
        .env("INV_PROV", &prov)
        .env("INV_READY", &ready)
        .env("INV_OUT", &out)
        .env("P11SCOPE_BIN", env!("CARGO_BIN_EXE_p11scope"))
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap()
        .wait_with_output()
        .unwrap();
    assert!(
        output.status.success(),
        "plain observe failed: {output:?} {}",
        String::from_utf8_lossy(&output.stderr)
    );
    let text = std::fs::read_to_string(&ready).unwrap();
    let pid: u32 = text.split_whitespace().nth(1).unwrap().parse().unwrap();
    let guard = FixtureGuard { pids: vec![pid] };
    let stdout_body = std::fs::read_to_string(&out).unwrap();
    let file_body = std::fs::read_to_string(&file).unwrap();
    assert_eq!(stdout_body, file_body, "-o and --json must agree");
    let doc: Value = serde_json::from_str(&stdout_body).unwrap();
    assert_eq!(doc["schema"], "p11scope/inventory/v1");
    assert_eq!(doc["observation"]["passes"], 1);
    drop(guard);
}
