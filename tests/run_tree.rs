//! SPDX-License-Identifier: GPL-3.0-or-later
//! SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
//! Run-tree CLI cells: `p11scope run` follows the command's process
//! tree (v0.7.0). Each cell runs a shell wrapper or a fork/daemonize
//! fixture under `run` against SoftHSM and asserts the descendants'
//! calls land in the profile with ledger-exact counts. The direct
//! child never maps the provider itself, so every observed provider
//! call proves a descendant was followed. Most cells pre-arm SoftHSM
//! and pin the deterministic ledger-exact shape; the unprearmed
//! shortlived cells instead prove the run learns the provider file
//! from its own short-lived descendants, judged by exact per-call
//! accounting: only a call that entered before or during its
//! function's first attach may be missed (the disclosed first-use
//! window); every later call is counted. Workloads are
//! runtime-generated C (P2-7 `TARGET_C` precedent), so no committed
//! fixtures and no license row.

use std::collections::{BTreeMap, BTreeSet};
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};
use std::time::{Duration, Instant};

const TIMEOUT: Duration = Duration::from_secs(120);

/// Probe SoftHSM (Debian then Fedora paths); panic loudly when absent —
/// these cells need the real provider, never a skip.
fn softhsm_path() -> PathBuf {
    for candidate in [
        "/usr/lib/x86_64-linux-gnu/softhsm/libsofthsm2.so",
        "/usr/lib64/pkcs11/libsofthsm2.so",
    ] {
        let path = PathBuf::from(candidate);
        if path.is_file() {
            return path;
        }
    }
    panic!("SoftHSM not installed (probed Debian and Fedora paths)");
}

/// Private token dir + config + one initialized token (P2-8
/// precedent); returns the config path. The caller exports it as
/// `SOFTHSM2_CONF` on the capture, which the command inherits.
fn init_token(dir: &Path) -> PathBuf {
    let tokens = dir.join("tokens");
    std::fs::create_dir_all(&tokens).expect("token dir");
    let conf = dir.join("softhsm2.conf");
    std::fs::write(
        &conf,
        format!(
            "directories.tokendir = {}\nobjectstore.backend = file\nlog.level = ERROR\nslots.removable = false\nslots.mechanisms = ALL\nlibrary.reset_on_fork = false\n",
            tokens.display()
        ),
    )
    .expect("token conf");
    let status = Command::new("softhsm2-util")
        .args([
            "--init-token",
            "--free",
            "--label",
            "rt",
            "--so-pin",
            "1234",
            "--pin",
            "1234",
        ])
        .env("SOFTHSM2_CONF", &conf)
        .status()
        .expect("spawn softhsm2-util");
    assert!(status.success(), "init one token");
    conf
}

/// A private output dir for the capture's `-o` report: the report
/// trust check refuses world-writable ancestors, so outputs stay out
/// of the opened cell dir. The tempdir is held to the cell's end.
fn out_dir() -> (tempfile::TempDir, PathBuf) {
    let dir = tempfile::tempdir().expect("output dir");
    let out = dir.path().join("out.json");
    (dir, out)
}

/// Opens the cell dir for the dropped command: the cell runs as root
/// but `run` drops its child to the invoker, so ledgers, pid files,
/// the token store and the fixtures must be usable by that user.
fn open_cell_dir(dir: &Path) {
    let status = Command::new("chmod")
        .args(["-R", "a+rwX"])
        .arg(dir)
        .status()
        .expect("chmod the cell dir");
    assert!(status.success(), "cell dir opens");
}

/// Compiles one runtime-generated workload with the system compiler.
fn build_c(dir: &Path, name: &str, source: &str) -> PathBuf {
    let src = dir.join(format!("{name}.c"));
    std::fs::write(&src, source).expect("write workload source");
    let out = dir.join(name);
    let compile = Command::new("gcc")
        .args(["-O2", "-o"])
        .arg(&out)
        .arg(&src)
        .arg("-ldl")
        .output()
        .expect("execute gcc for the workload");
    assert!(
        compile.status.success(),
        "workload compile failed: {}",
        String::from_utf8_lossy(&compile.stderr)
    );
    out
}

/// A child with kill-on-drop and bounded waits (never hangs, only
/// fails loudly).
struct GuardedChild {
    child: Child,
}

impl GuardedChild {
    fn wait_expect(&mut self, what: &str) -> std::process::ExitStatus {
        let deadline = Instant::now() + TIMEOUT;
        loop {
            if let Some(status) = self.child.try_wait().expect("try_wait") {
                return status;
            }
            assert!(
                Instant::now() < deadline,
                "{what} would not exit within {}s",
                TIMEOUT.as_secs()
            );
            std::thread::sleep(Duration::from_millis(50));
        }
    }
}

impl Drop for GuardedChild {
    fn drop(&mut self) {
        let _ = self.child.kill();
        let _ = self.child.wait();
    }
}

/// The observer under test: the `P11SCOPE_E2E_OBSERVER` override when the
/// runner stages a prebuilt binary elsewhere (Fedora delivery), else the
/// binary Cargo built beside this test target.
fn bin() -> PathBuf {
    PathBuf::from(
        std::env::var("P11SCOPE_E2E_OBSERVER")
            .unwrap_or_else(|_| env!("CARGO_BIN_EXE_p11scope").to_string()),
    )
}

/// Static guard: the staged-binary override `bin()` reads is the dedicated
/// `P11SCOPE_E2E_OBSERVER` variable. A stray matrix export must not silently
/// switch the binary in an ordinary `cargo test`, so `bin()` must not read
/// that variable. (The needle is spelled in two halves so this guard does
/// not match its own source.)
#[test]
fn observer_override_uses_the_dedicated_variable() {
    let path = format!("{}/tests/run_tree.rs", env!("CARGO_MANIFEST_DIR"));
    let source = std::fs::read_to_string(&path).unwrap();
    assert!(
        source.contains(r#"std::env::var("P11SCOPE_E2E_OBSERVER")"#),
        "bin() must read P11SCOPE_E2E_OBSERVER in {path}"
    );
    assert!(
        !source.contains(&["P11SCOPE", "BIN"].join("_")),
        "bin() must not read the matrix override variable in {path}"
    );
}

/// Spawns `p11scope run` with stderr inherited (diagnostics stay
/// visible) and returns the guarded capture.
fn spawn_run(args: &[String], conf: &Path) -> GuardedChild {
    let child = Command::new(bin())
        .args(args)
        .env("SOFTHSM2_CONF", conf)
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::inherit())
        .spawn()
        .expect("spawn run");
    GuardedChild { child }
}

/// Reads one `LEDGER name=count ...` file (written by a workload on
/// completion).
fn read_ledger_file(ledger: &Path) -> BTreeMap<String, u64> {
    let deadline = Instant::now() + TIMEOUT;
    loop {
        if let Ok(text) = std::fs::read_to_string(ledger)
            && let Some(line) = text.lines().find(|l| l.starts_with("LEDGER "))
        {
            return parse_ledger(line);
        }
        assert!(Instant::now() < deadline, "workload never wrote its ledger");
        std::thread::sleep(Duration::from_millis(50));
    }
}

/// Parses one `LEDGER name=count ...` line into per-function counts.
fn parse_ledger(line: &str) -> BTreeMap<String, u64> {
    let body = line
        .strip_prefix("LEDGER ")
        .unwrap_or_else(|| panic!("not a ledger line: {line:?}"));
    body.split_whitespace()
        .map(|pair| {
            let (name, count) = pair
                .split_once('=')
                .unwrap_or_else(|| panic!("bad ledger pair: {pair:?}"));
            (
                name.to_string(),
                count.parse::<u64>().expect("ledger count"),
            )
        })
        .collect()
}

/// Sums ledger files into per-function counts.
fn sum_ledgers(ledgers: &[PathBuf]) -> BTreeMap<String, u64> {
    let mut total = BTreeMap::new();
    for ledger in ledgers {
        for (name, count) in read_ledger_file(ledger) {
            *total.entry(name).or_insert(0) += count;
        }
    }
    total
}

/// Per-function completed-call counts for the module with `sha256` from
/// the profile's `functions` rows (P2-8 join: rows carry the module as
/// an identity object; `sha256` is stable across device domains). Each
/// row counts once, under its first name: a row's calls are one
/// function's completed calls however many aliases the row carries.
fn function_calls(profile: &serde_json::Value, sha256: &str) -> BTreeMap<String, u64> {
    let rows = profile
        .get("functions")
        .and_then(|functions| functions.as_array())
        .unwrap_or_else(|| {
            panic!(
                "no functions array; top-level keys: {:?}",
                profile
                    .as_object()
                    .map(|object| object.keys().collect::<Vec<_>>())
            )
        });
    let mut counts = BTreeMap::new();
    for row in rows {
        let row_sha = row
            .get("module")
            .and_then(|module| module.get("sha256"))
            .and_then(|sha| sha.as_str());
        if row_sha != Some(sha256) {
            continue;
        }
        let names = row
            .get("names")
            .and_then(|names| names.as_array())
            .expect("function names");
        let calls = row.get("calls").and_then(|c| c.as_u64()).unwrap_or(0);
        let Some(first) = names.first().and_then(|name| name.as_str()) else {
            continue;
        };
        *counts.entry(first.to_string()).or_insert(0) += calls;
    }
    counts
}

/// One workload call's `CLOCK_MONOTONIC` bounds from its ledger's
/// `CALL name start_ns end_ns` lines.
struct CallTime {
    name: String,
    start_ns: u64,
}

/// Every timed call of `ledgers` (the ledger line itself must exist: the
/// read waits for it like `sum_ledgers`).
fn read_call_times(ledgers: &[PathBuf]) -> Vec<CallTime> {
    let mut calls = Vec::new();
    for ledger in ledgers {
        read_ledger_file(ledger);
        let text = std::fs::read_to_string(ledger).expect("read ledger");
        for line in text.lines().filter(|line| line.starts_with("CALL ")) {
            let mut fields = line.split_whitespace().skip(1);
            let name = fields.next().expect("CALL name").to_string();
            let start_ns = fields
                .next()
                .and_then(|start| start.parse().ok())
                .expect("CALL start");
            calls.push(CallTime { name, start_ns });
        }
    }
    calls
}

/// The report's discovery records for `module` (by path).
fn module_records<'a>(profile: &'a serde_json::Value, module: &Path) -> Vec<&'a serde_json::Value> {
    let want = module.to_str().expect("utf8 module path");
    profile
        .get("evidence")
        .and_then(|evidence| evidence.get("discovery"))
        .and_then(|discovery| discovery.as_array())
        .expect("evidence.discovery")
        .iter()
        .filter(|record| record.get("path").and_then(|p| p.as_str()) == Some(want))
        .collect()
}

/// The module's first complete attach (`first_attached_at_ns`), which a
/// disclosed `pre_attach`/`late_discovery` unobserved window starting at
/// or before it must reach: the first-use gap is named, never silent.
/// Panics naming what is missing.
fn first_use_window_end(records: &[&serde_json::Value]) -> u64 {
    let first = records
        .iter()
        .filter_map(|record| record.get("first_attached_at_ns")?.as_u64())
        .min()
        .unwrap_or_else(|| panic!("no first_attached_at_ns: {records:?}"));
    let disclosed = records
        .iter()
        .filter_map(|record| record.get("unobserved_windows")?.as_array())
        .flatten()
        .any(|window| {
            matches!(
                window.get("reason").and_then(|r| r.as_str()),
                Some("pre_attach" | "late_discovery")
            ) && window.get("start_ns").and_then(|start| start.as_u64()) <= Some(first)
                && window.get("end_ns").and_then(|end| end.as_u64()) >= Some(first)
        });
    assert!(
        disclosed,
        "no disclosed first-use window covers the first attach {first}: {records:?}"
    );
    first
}

/// Each endpoint's first attach by file offset: (begin, completion).
fn first_attach_points(records: &[&serde_json::Value]) -> BTreeMap<u64, (Option<u64>, u64)> {
    let mut points = BTreeMap::new();
    for record in records {
        for point in record
            .get("first_attach_points")
            .and_then(|points| points.as_array())
            .into_iter()
            .flatten()
        {
            let offset = point
                .get("file_offset")
                .and_then(|o| o.as_u64())
                .expect("file_offset");
            let began = point.get("began_ns").and_then(|b| b.as_u64());
            let attached = point
                .get("attached_ns")
                .and_then(|a| a.as_u64())
                .expect("attached_ns");
            points
                .entry(offset)
                .and_modify(|known: &mut (Option<u64>, u64)| {
                    if attached < known.1 {
                        *known = (began, attached);
                    }
                })
                .or_insert((began, attached));
        }
    }
    points
}

/// Per function row of `sha256`: (first name, target file offset, calls).
fn function_rows_by_target(profile: &serde_json::Value, sha256: &str) -> Vec<(String, u64, u64)> {
    profile
        .get("functions")
        .and_then(|functions| functions.as_array())
        .expect("functions")
        .iter()
        .filter(|row| {
            row.get("module")
                .and_then(|module| module.get("sha256"))
                .and_then(|sha| sha.as_str())
                == Some(sha256)
        })
        .filter_map(|row| {
            let name = row.get("names")?.as_array()?.first()?.as_str()?.to_string();
            let offset = row.get("target")?.get("file_offset")?.as_u64()?;
            let calls = row.get("calls").and_then(|c| c.as_u64()).unwrap_or(0);
            Some((name, offset, calls))
        })
        .collect()
}

/// Exact accounting for a learned provider (owner ruling 2026-11-15: a
/// percentage floor is the wrong check), per call. Profile counts are
/// completed calls (entry and return both observed), and the report
/// publishes each function's first attach (`first_attach_points`: the
/// attach call's begin and completion, kept across replaced probes). So
/// every timed call is classified on its own: one that entered after its
/// function's first attach completed must be counted; one that entered
/// before the attach began cannot be; only one that entered while its
/// first attach ran is ambiguous (counted or not, reported). Per function
/// `must <= observed <= must + ambiguous`: a landed early call can never
/// offset a later miss, because no call outside the ambiguous set may
/// land. The module's first-use window must be disclosed. Any other miss,
/// however small, fails. It carries the undisclosed-miss text the run-tree
/// harness declares (PLAN-REPLACE-GAP) only with the report's replace
/// evidence for that endpoint (a second counter-slot row or a failed
/// replacement) and only within the calls that entered before the last
/// re-attach; any other partial loss is an unexplained miss. That witness
/// is necessary, not sufficient: the report does not yet time a replace
/// interval, so a different loss inside the same span (ring or counter
/// loss, a later worker's late first attach) is not told apart; the text
/// also says whether the physical static probe gap row is present. A function
/// that lost every counted call is named as probe loss, and overcounts or
/// invented functions fail on their own, never under the declared text.
/// Returns the calls that entered before or during their function's first
/// attach (`total - must` summed), the ones only a disclosed first-use gap
/// may account for.
fn assert_exact_first_use_accounting(
    profile: &serde_json::Value,
    module: &Path,
    ledgers: &[PathBuf],
) -> u64 {
    let sha = record_sha256(profile, module);
    let records = module_records(profile, module);
    let window_end = first_use_window_end(&records);
    let points = first_attach_points(&records);
    let rows = function_rows_by_target(profile, &sha);
    let calls = read_call_times(ledgers);
    let oracle = sum_ledgers(ledgers);
    assert_eq!(
        calls.len() as u64,
        oracle.values().sum::<u64>(),
        "every ledger call carries its time bounds"
    );
    // The last re-attach any replaced probe could have completed by: the
    // records' current attach (the max over current slots); a null one is a
    // failed replacement and bounds nothing.
    let replace_end = records
        .iter()
        .filter_map(|record| record.get("attached_at_ns"))
        .map(|current| current.as_u64().unwrap_or(u64::MAX))
        .max()
        .unwrap_or(0);
    let mut misses = Vec::new();
    let mut others = Vec::new();
    let mut summary = Vec::new();
    let mut early = 0u64;
    for (name, total) in &oracle {
        // Rows are per counter slot: a replaced or reclaimed probe adds a
        // row at the same offset, and the endpoint's count is their sum.
        let targets: Vec<_> = rows.iter().filter(|(row, _, _)| row == name).collect();
        let offsets: BTreeSet<u64> = targets.iter().map(|(_, offset, _)| *offset).collect();
        let [offset] = offsets.iter().collect::<Vec<_>>()[..] else {
            others.push(format!(
                "{name}: {} function rows at file offsets {offsets:x?}, want one endpoint",
                targets.len()
            ));
            continue;
        };
        let seen = &targets.iter().map(|(_, _, calls)| *calls).sum::<u64>();
        let Some((began, attached)) = points.get(offset).copied() else {
            others.push(format!(
                "{name}: the report discloses no first attach for offset {offset:#x}"
            ));
            continue;
        };
        let (mut must, mut ambiguous) = (0u64, 0u64);
        for call in calls.iter().filter(|call| &call.name == name) {
            if call.start_ns > attached {
                must += 1;
            } else if began.is_none_or(|began| call.start_ns >= began) {
                ambiguous += 1;
            }
        }
        early += total.saturating_sub(must);
        summary.push(format!(
            "{name}: observed {seen}, must {must}, ambiguous {ambiguous}, total {total}"
        ));
        if *seen > must + ambiguous {
            others.push(format!(
                "{name}: observed {seen} exceeds the {must} calls after its first attach plus {ambiguous} during it"
            ));
        } else if *seen == 0 && must > 0 {
            others.push(format!(
                "probe loss: {name} observed none of {must} calls after its first attach"
            ));
        } else if *seen < must {
            // The declared replace gap needs the report's own evidence: a
            // second counter-slot row for this endpoint (a replaced or
            // reclaimed probe) or a failed replacement (null current
            // attach), and the loss must fit in the calls that entered
            // between the first attach and the last re-attach.
            let missed = must - seen;
            let witness = if targets.len() >= 2 {
                Some(format!("{} slot rows", targets.len()))
            } else if replace_end == u64::MAX {
                Some("a failed replacement".to_string())
            } else {
                None
            };
            let gap_row = if has_physical_gap_row(profile) {
                "physical gap row present"
            } else {
                "no physical gap row"
            };
            let replaceable = calls
                .iter()
                .filter(|call| {
                    &call.name == name && call.start_ns > attached && call.start_ns <= replace_end
                })
                .count() as u64;
            match witness {
                Some(witness) if missed <= replaceable => misses.push(format!(
                    "undisclosed miss: {missed} calls after the pre-attach window ({name}: observed {seen} of {must} that entered after its first attach at {attached}; replace witness: {witness}, {replaceable} calls entered before the last re-attach, {gap_row})"
                )),
                Some(witness) => others.push(format!(
                    "unexplained miss: {name} lost {missed} calls after its first attach at {attached}, more than the {replaceable} that entered before the last re-attach at {replace_end} ({witness})"
                )),
                None => others.push(format!(
                    "unexplained miss: {name} lost {missed} calls after its first attach at {attached} with no replace witness (one slot row, attached)"
                )),
            }
        }
    }
    let invented: Vec<_> = rows
        .iter()
        .filter(|(name, _, calls)| *calls > 0 && !oracle.contains_key(name))
        .collect();
    if !invented.is_empty() {
        others.push(format!(
            "observed functions the workload never called: {invented:?}"
        ));
    }
    assert!(
        others.is_empty(),
        "exact accounting failed (not an undisclosed miss): {others:?}; misses {} ; window end {window_end}; {summary:?}",
        misses.len()
    );
    assert!(
        misses.is_empty(),
        "exact accounting failed: {misses:?}; window end {window_end}; {summary:?}"
    );
    eprintln!("exact accounting ok: window end {window_end}; {summary:?}");
    early
}

/// Whether the report files the `physical static probe gap` row (static
/// probes detached and reattached during the capture).
fn has_physical_gap_row(profile: &serde_json::Value) -> bool {
    profile
        .get("evidence")
        .and_then(|evidence| evidence.get("skipped"))
        .and_then(|skipped| skipped.as_array())
        .is_some_and(|skipped| {
            skipped.iter().any(|entry| {
                entry.get("name").and_then(|name| name.as_str())
                    == Some("physical static probe gap")
            })
        })
}

/// The `evidence.discovery[]` record's `sha256` for `module`.
fn record_sha256(profile: &serde_json::Value, module: &Path) -> String {
    let want = module.to_str().expect("utf8 module path");
    let modules = profile
        .get("evidence")
        .and_then(|evidence| evidence.get("discovery"))
        .and_then(|discovery| discovery.as_array())
        .expect("evidence.discovery");
    modules
        .iter()
        .find(|record| record.get("path").and_then(|p| p.as_str()) == Some(want))
        .unwrap_or_else(|| panic!("no module record for {want}"))
        .get("sha256")
        .and_then(|sha| sha.as_str())
        .expect("record sha256")
        .to_string()
}

/// Each profile row counts once, under its first name: a row's calls
/// are one function's completed calls however many aliases the row
/// carries, so per-alias crediting would multiply them.
#[test]
fn function_calls_counts_each_row_once_not_per_alias() {
    let profile = serde_json::json!({
        "functions": [
            {"module": {"sha256": "abc"}, "names": ["C_Sign"], "calls": 3},
            {"module": {"sha256": "abc"}, "names": ["C_Verify", "C_VerifyAlias"], "calls": 5},
            {"module": {"sha256": "other"}, "names": ["C_Sign"], "calls": 100},
        ]
    });
    let counts = function_calls(&profile, "abc");
    assert_eq!(counts.get("C_Sign"), Some(&3));
    assert_eq!(counts.get("C_Verify"), Some(&5));
    assert!(
        !counts.contains_key("C_VerifyAlias"),
        "an alias never double-counts its row: {counts:?}"
    );
    assert_eq!(
        counts.values().sum::<u64>(),
        8,
        "totals count calls, not aliases: {counts:?}"
    );
}

/// Exact accounting classifies each call against its own function's
/// first attach, never the module-wide one: a call that entered after
/// `C_GetInfo` attached (200 > 100) but before a later endpoint finished
/// the module's first complete attach (500) must land, so one observed
/// call of two is an undisclosed miss; a per-count check against the
/// module instant would let that early call offset the later miss. A call
/// that entered before the attach began cannot land, so observing it is
/// an overcount, never an undisclosed miss.
#[test]
fn exact_accounting_never_lets_an_early_call_offset_a_later_miss() {
    let dir = tempfile::tempdir().expect("ledger dir");
    let ledger = dir.path().join("l0");
    std::fs::write(
        &ledger,
        "LEDGER C_GetInfo=2\nCALL C_GetInfo 200 210\nCALL C_GetInfo 600 610\n",
    )
    .expect("write ledger");
    let module = Path::new("/opt/p11.so");
    // C_GetInfo's probe was replaced (a second, empty slot row; re-attached
    // by 700), so a partial miss here is the declared replace gap.
    let profile = |calls: u64, began: u64, attached: u64| {
        serde_json::json!({
            "evidence": {"discovery": [{
                "path": "/opt/p11.so",
                "sha256": "abc",
                "attached_at_ns": 700,
                "first_attached_at_ns": 500,
                "unobserved_windows": [{"start_ns": 10, "end_ns": 500, "reason": "late_discovery"}],
                "first_attach_points": [
                    {"file_offset": 16, "began_ns": began, "attached_ns": attached},
                    {"file_offset": 32, "began_ns": 450, "attached_ns": 500}
                ]
            }]},
            "functions": [
                {"module": {"sha256": "abc"}, "names": ["C_GetInfo"],
                 "target": {"file_offset": 16}, "calls": calls},
                {"module": {"sha256": "abc"}, "names": ["C_GetInfo"],
                 "target": {"file_offset": 16}, "calls": 0},
                {"module": {"sha256": "abc"}, "names": ["C_Finalize"],
                 "target": {"file_offset": 32}, "calls": 0}
            ]
        })
    };
    let failure = |profile: serde_json::Value| {
        let ledgers = vec![ledger.clone()];
        std::panic::catch_unwind(move || {
            assert_exact_first_use_accounting(&profile, module, &ledgers)
        })
        .err()
        .map(|panic| panic.downcast_ref::<String>().cloned().unwrap_or_default())
    };
    assert_eq!(failure(profile(2, 90, 100)), None, "both calls landed");
    // The 200 call entered while the attach ran (150..300): it may land.
    assert_eq!(
        failure(profile(2, 150, 300)),
        None,
        "an ambiguous call may land"
    );
    assert_eq!(failure(profile(1, 150, 300)), None, "or not");
    let miss = failure(profile(1, 90, 100)).expect("one landed call of two fails");
    assert!(
        miss.contains("undisclosed miss: 1 calls after the pre-attach window"),
        "{miss}"
    );
    // Attach began at 250: the 200 call cannot land, so 2 is an overcount.
    let over = failure(profile(2, 250, 300)).expect("an impossible landing fails");
    assert!(
        over.contains("not an undisclosed miss") && !over.contains("undisclosed miss:"),
        "{over}"
    );
    // Nothing landed after the attach: probe loss, not a declared miss.
    let lost = failure(profile(0, 90, 100)).expect("probe loss fails");
    assert!(
        lost.contains("probe loss") && !lost.contains("undisclosed miss:"),
        "{lost}"
    );
}

/// A partial miss is the declared replace gap only with the report's own
/// replace evidence for that endpoint (a second counter-slot row, or a
/// failed replacement's null `attached_at_ns`) and only within the calls
/// that entered before the last re-attach; any other partial loss fails
/// under its own text, never the declared undisclosed-miss signature.
#[test]
fn exact_accounting_ties_a_partial_miss_to_replace_evidence() {
    let dir = tempfile::tempdir().expect("ledger dir");
    let ledger = dir.path().join("l0");
    std::fs::write(
        &ledger,
        "LEDGER C_GetInfo=4\nCALL C_GetInfo 600 610\nCALL C_GetInfo 700 710\nCALL C_GetInfo 900 910\nCALL C_GetInfo 950 960\n",
    )
    .expect("write ledger");
    let module = Path::new("/opt/p11.so");
    // (counts per slot row, the record's current attach)
    let profile = |rows: &[u64], attached_at: serde_json::Value| {
        let functions: Vec<_> = rows
            .iter()
            .map(|calls| {
                serde_json::json!({"module": {"sha256": "abc"}, "names": ["C_GetInfo"],
                 "target": {"file_offset": 16}, "calls": calls})
            })
            .collect();
        serde_json::json!({
            "evidence": {"discovery": [{
                "path": "/opt/p11.so",
                "sha256": "abc",
                "attached_at_ns": attached_at,
                "first_attached_at_ns": 500,
                "unobserved_windows": [{"start_ns": 10, "end_ns": 500, "reason": "late_discovery"}],
                "first_attach_points": [
                    {"file_offset": 16, "began_ns": 450, "attached_ns": 500}
                ]
            }]},
            "functions": functions
        })
    };
    let failure = |profile: serde_json::Value| {
        let ledgers = vec![ledger.clone()];
        std::panic::catch_unwind(move || {
            assert_exact_first_use_accounting(&profile, module, &ledgers)
        })
        .err()
        .map(|panic| panic.downcast_ref::<String>().cloned().unwrap_or_default())
    };
    let declared = |text: &str| text.contains("undisclosed miss: ");
    // One slot, attached once: a lost call has no replace witness.
    let bare = failure(profile(&[3], serde_json::json!(500))).expect("a miss fails");
    assert!(
        bare.contains("unexplained miss") && !declared(&bare),
        "{bare}"
    );
    // A replacement re-attached at 800: the 600/700 calls may fall in its
    // gap, so one or two missed calls are the declared replace gap.
    let replaced = failure(profile(&[1, 2], serde_json::json!(800))).expect("a miss fails");
    assert!(declared(&replaced), "{replaced}");
    let two = failure(profile(&[1, 1], serde_json::json!(800))).expect("a miss fails");
    assert!(declared(&two), "{two}");
    // The 900 and 950 calls entered after the last re-attach: three missed
    // calls exceed the two that could fall in a replace gap.
    let beyond = failure(profile(&[1, 0], serde_json::json!(800)))
        .expect("a loss past the last re-attach fails");
    assert!(
        beyond.contains("unexplained miss") && !declared(&beyond),
        "{beyond}"
    );
    // A failed replacement (null current attach) bounds nothing after it.
    let failed = failure(profile(&[3], serde_json::Value::Null)).expect("a miss fails");
    assert!(declared(&failed), "{failed}");
}

/// Function rows are per counter slot: a replaced or reclaimed probe for
/// one endpoint publishes another row at the same file offset, and the
/// endpoint's count is their sum. Two offsets for one name stay a failure.
#[test]
fn exact_accounting_sums_one_endpoints_rows_across_slots() {
    let dir = tempfile::tempdir().expect("ledger dir");
    let ledger = dir.path().join("l0");
    std::fs::write(
        &ledger,
        "LEDGER C_GetInfo=2\nCALL C_GetInfo 600 610\nCALL C_GetInfo 700 710\n",
    )
    .expect("write ledger");
    let module = Path::new("/opt/p11.so");
    let profile = |second_offset: u64| {
        serde_json::json!({
            "evidence": {"discovery": [{
                "path": "/opt/p11.so",
                "sha256": "abc",
                "first_attached_at_ns": 500,
                "unobserved_windows": [{"start_ns": 10, "end_ns": 500, "reason": "late_discovery"}],
                "first_attach_points": [
                    {"file_offset": 16, "began_ns": 450, "attached_ns": 500}
                ]
            }]},
            "functions": [
                {"module": {"sha256": "abc"}, "names": ["C_GetInfo"],
                 "target": {"file_offset": 16}, "calls": 1},
                {"module": {"sha256": "abc"}, "names": ["C_GetInfo"],
                 "target": {"file_offset": second_offset}, "calls": 1}
            ]
        })
    };
    let failure = |profile: serde_json::Value| {
        let ledgers = vec![ledger.clone()];
        std::panic::catch_unwind(move || {
            assert_exact_first_use_accounting(&profile, module, &ledgers)
        })
        .err()
        .map(|panic| panic.downcast_ref::<String>().cloned().unwrap_or_default())
    };
    assert_eq!(
        failure(profile(16)),
        None,
        "two slot rows of one endpoint sum"
    );
    let split = failure(profile(48)).expect("two offsets for one name fail");
    assert!(
        split.contains("not an undisclosed miss") && split.contains("file offsets"),
        "{split}"
    );
}

/// Exact counts in both directions: every ledger function observed
/// exactly its count, and no calls outside the ledger at all.
fn assert_exact_counts(observed: &BTreeMap<String, u64>, ledger: &BTreeMap<String, u64>) {
    for (name, want) in ledger {
        assert_eq!(
            observed.get(name).copied().unwrap_or(0),
            *want,
            "exact count for {name}"
        );
    }
    let spurious: u64 = observed
        .iter()
        .filter(|(name, _)| !ledger.contains_key(*name))
        .map(|(_, calls)| calls)
        .sum();
    assert_eq!(spurious, 0, "no calls outside the ledger: {observed:?}");
}

/// Reads a finished capture's JSON profile.
fn read_profile(out: &Path) -> serde_json::Value {
    let text = std::fs::read_to_string(out).expect("read profile");
    serde_json::from_str(&text).expect("profile is JSON")
}

/// The profile's coverage verdict (`COMPLETE`/`PARTIAL`).
fn verdict(profile: &serde_json::Value) -> &str {
    profile
        .get("evidence")
        .and_then(|evidence| evidence.get("completeness"))
        .and_then(|completeness| completeness.as_str())
        .unwrap_or_else(|| panic!("no completeness verdict: {profile}"))
}

/// The honest run-tree verdict for descendants that retired between
/// admission passes: PARTIAL with exactly one descendant gap per
/// never-admitted generation, zero event loss, the run cgroup scope,
/// a measured zero handed back, and no run-scope refusal (no
/// `run process tree` gap entry).
fn assert_honest_tree_gaps(profile: &serde_json::Value, descendant_gaps: u64) {
    assert_eq!(verdict(profile), "PARTIAL", "{profile}");
    let evidence = profile.get("evidence").expect("evidence");
    assert_eq!(
        evidence.get("pid_descendant_gaps"),
        Some(&serde_json::Value::from(descendant_gaps)),
        "{profile}"
    );
    assert_eq!(
        evidence.get("run_tree_handed_back"),
        Some(&serde_json::Value::from(0)),
        "{profile}"
    );
    assert_eq!(
        evidence.get("event_loss"),
        Some(&serde_json::Value::from(0)),
        "{profile}"
    );
    assert_eq!(
        evidence.get("discovery_ring_loss"),
        Some(&serde_json::Value::from(0)),
        "{profile}"
    );
    assert_eq!(
        profile
            .get("capture")
            .and_then(|capture| capture.get("scope")),
        Some(&serde_json::Value::from("cgroup")),
        "{profile}"
    );
    let labels: Vec<&str> = profile
        .get("cgroups")
        .and_then(|cgroups| cgroups.as_array())
        .expect("cgroups")
        .iter()
        .filter_map(|cgroup| cgroup.get("label").and_then(|label| label.as_str()))
        .collect();
    assert!(
        labels
            .iter()
            .any(|label| { label.starts_with("p11scope-run-") && !label.contains('/') }),
        "the run cgroup scope is retained as its leaf name only, not degraded: {labels:?}"
    );
    let skipped = evidence
        .get("skipped")
        .and_then(|skipped| skipped.as_array())
        .expect("evidence.skipped");
    assert!(
        skipped.iter().all(|entry| {
            entry
                .get("name")
                .and_then(|name| name.as_str())
                .is_some_and(|name| name != "run process tree")
        }),
        "no run-scope refusal gap: {skipped:?}"
    );
}

/// SoftHSM call-sequence workload. Usage:
/// `workload MODULE LEDGER_FILE ITERATIONS [SLEEP_SECS]`.
/// Dlopens the module and issues the scripted sequence (P2-8 call
/// pattern), writes one `LEDGER name=count ...` line, checks its own
/// hot counts, then sleeps `SLEEP_SECS` when given (the outliving
/// leaf) and exits 0 (3 on any call-count drift or setup failure).
const WORKLOAD_C: &str = r#"
#define _POSIX_C_SOURCE 200809L
#include <dlfcn.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>

typedef unsigned long ck_ulong_t;
typedef ck_ulong_t ck_rv_t;
typedef ck_ulong_t ck_slot_id_t;
typedef ck_ulong_t ck_mechanism_type_t;

typedef ck_rv_t (*c_initialize_t)(void *);
typedef ck_rv_t (*c_finalize_t)(void *);
typedef ck_rv_t (*c_get_info_t)(unsigned char *);
typedef ck_rv_t (*c_get_slot_list_t)(unsigned char, ck_slot_id_t *, ck_ulong_t *);
typedef ck_rv_t (*c_get_slot_info_t)(ck_slot_id_t, unsigned char *);
typedef ck_rv_t (*c_get_token_info_t)(ck_slot_id_t, unsigned char *);

static void *need_symbol(void *handle, const char *name)
{
    dlerror();
    void *symbol = dlsym(handle, name);
    const char *error = dlerror();
    if (error != NULL || symbol == NULL) {
        fprintf(stderr, "workload: missing %s\n", name);
        exit(3);
    }
    return symbol;
}

int main(int argc, char **argv)
{
    if (sizeof(unsigned long) != 8 || sizeof(void *) != 8) {
        fprintf(stderr, "workload: LP64 only\n");
        return 3;
    }
    if (argc < 4 || argc > 5) {
        fprintf(stderr, "usage: %s MODULE LEDGER_FILE ITERATIONS [SLEEP_SECS]\n", argv[0]);
        return 2;
    }
    const char *module = argv[1];
    const char *ledger_file = argv[2];
    long iterations = strtol(argv[3], NULL, 10);
    long sleep_secs = argc == 5 ? strtol(argv[4], NULL, 10) : 0;
    if (iterations < 1 || iterations > 1000 || sleep_secs < 0 || sleep_secs > 300) {
        fprintf(stderr, "workload: bad counts\n");
        return 2;
    }
    void *handle = dlopen(module, RTLD_NOW | RTLD_LOCAL);
    if (handle == NULL) {
        fprintf(stderr, "workload: cannot open %s: %s\n", module, dlerror());
        return 3;
    }
    c_initialize_t c_initialize = need_symbol(handle, "C_Initialize");
    c_finalize_t c_finalize = need_symbol(handle, "C_Finalize");
    c_get_info_t c_get_info = need_symbol(handle, "C_GetInfo");
    c_get_slot_list_t c_get_slot_list = need_symbol(handle, "C_GetSlotList");
    c_get_slot_info_t c_get_slot_info = need_symbol(handle, "C_GetSlotInfo");
    c_get_token_info_t c_get_token_info = need_symbol(handle, "C_GetTokenInfo");
    ck_rv_t rv = c_initialize(NULL);
    if (rv != 0) {
        fprintf(stderr, "workload: C_Initialize failed: 0x%lx\n", rv);
        return 3;
    }
    unsigned char info[256];
    unsigned char slot_info[256];
    unsigned char token_info[512];
    ck_slot_id_t slots[64];
    long get_info = 0, get_slot_list = 0, get_slot_info = 0, get_token_info = 0;
    for (long i = 0; i < iterations; i++) {
        memset(info, 0, sizeof info);
        c_get_info(info);
        get_info++;
        ck_ulong_t count = 0;
        c_get_slot_list(0, NULL, &count);
        get_slot_list++;
        if (count > 64)
            count = 64;
        if (count > 0) {
            ck_ulong_t have = count;
            c_get_slot_list(0, slots, &have);
            get_slot_list++;
            if (have > count)
                have = count;
            for (ck_ulong_t s = 0; s < have; s++) {
                memset(slot_info, 0, sizeof slot_info);
                c_get_slot_info(slots[s], slot_info);
                get_slot_info++;
                memset(token_info, 0, sizeof token_info);
                c_get_token_info(slots[s], token_info);
                get_token_info++;
            }
        }
    }
    rv = c_finalize(NULL);
    if (rv != 0) {
        fprintf(stderr, "workload: C_Finalize failed: 0x%lx\n", rv);
        return 3;
    }
    FILE *ledger = fopen(ledger_file, "w");
    if (!ledger) {
        fprintf(stderr, "workload: cannot write ledger\n");
        return 3;
    }
    fprintf(ledger,
            "LEDGER C_Initialize=1 C_Finalize=1 C_GetInfo=%ld C_GetSlotList=%ld "
            "C_GetSlotInfo=%ld C_GetTokenInfo=%ld\n",
            get_info, get_slot_list, get_slot_info, get_token_info);
    fclose(ledger);
    if (get_info != iterations || get_slot_list < iterations) {
        fprintf(stderr, "workload: hot counts drifted\n");
        return 3;
    }
    if (sleep_secs > 0)
        sleep((unsigned)sleep_secs);
    return 0;
}
"#;

/// Twin-local short-lived workload: WORKLOAD_C with a millisecond
/// linger (`workload-ms MODULE LEDGER_FILE ITERATIONS [SLEEP_MS]`).
/// Same call pattern and ledger; the linger keeps the mapper alive
/// briefly after its calls so the observer can prove the file.
const TWIN_WORKLOAD_C: &str = r#"
#define _POSIX_C_SOURCE 200809L
#include <dlfcn.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>
#include <unistd.h>

typedef unsigned long ck_ulong_t;
typedef ck_ulong_t ck_rv_t;
typedef ck_ulong_t ck_slot_id_t;
typedef ck_ulong_t ck_mechanism_type_t;

typedef ck_rv_t (*c_initialize_t)(void *);
typedef ck_rv_t (*c_finalize_t)(void *);
typedef ck_rv_t (*c_get_info_t)(unsigned char *);
typedef ck_rv_t (*c_get_slot_list_t)(unsigned char, ck_slot_id_t *, ck_ulong_t *);
typedef ck_rv_t (*c_get_slot_info_t)(ck_slot_id_t, unsigned char *);
typedef ck_rv_t (*c_get_token_info_t)(ck_slot_id_t, unsigned char *);

/* Per-call CLOCK_MONOTONIC bounds, written after the LEDGER line as
   `CALL name start_ns end_ns` (exact accounting against the report's
   attach instants). */
struct call_time { const char *name; unsigned long long start, end; };
static struct call_time *calls;
static long ncalls, max_calls;

static unsigned long long mono_ns(void)
{
    struct timespec now;
    clock_gettime(CLOCK_MONOTONIC, &now);
    return (unsigned long long)now.tv_sec * 1000000000ULL + (unsigned long long)now.tv_nsec;
}

#define TIMED(label, expr) do { \
        unsigned long long t0_ = mono_ns(); \
        expr; \
        if (ncalls < max_calls) { \
            calls[ncalls].name = (label); calls[ncalls].start = t0_; \
            calls[ncalls].end = mono_ns(); ncalls++; \
        } \
    } while (0)

static void *need_symbol(void *handle, const char *name)
{
    dlerror();
    void *symbol = dlsym(handle, name);
    const char *error = dlerror();
    if (error != NULL || symbol == NULL) {
        fprintf(stderr, "workload: missing %s\n", name);
        exit(3);
    }
    return symbol;
}

int main(int argc, char **argv)
{
    if (sizeof(unsigned long) != 8 || sizeof(void *) != 8) {
        fprintf(stderr, "workload: LP64 only\n");
        return 3;
    }
    if (argc < 4 || argc > 5) {
        fprintf(stderr, "usage: %s MODULE LEDGER_FILE ITERATIONS [SLEEP_MS]\n", argv[0]);
        return 2;
    }
    const char *module = argv[1];
    const char *ledger_file = argv[2];
    long iterations = strtol(argv[3], NULL, 10);
    long sleep_ms = argc == 5 ? strtol(argv[4], NULL, 10) : 0;
    if (iterations < 1 || iterations > 1000 || sleep_ms < 0 || sleep_ms > 300000) {
        fprintf(stderr, "workload: bad counts\n");
        return 2;
    }
    max_calls = 2 + iterations * (3 + 2 * 64);
    calls = calloc((size_t)max_calls, sizeof *calls);
    if (calls == NULL) {
        fprintf(stderr, "workload: no memory for call times\n");
        return 3;
    }
    void *handle = dlopen(module, RTLD_NOW | RTLD_LOCAL);
    if (handle == NULL) {
        fprintf(stderr, "workload: cannot open %s: %s\n", module, dlerror());
        return 3;
    }
    c_initialize_t c_initialize = need_symbol(handle, "C_Initialize");
    c_finalize_t c_finalize = need_symbol(handle, "C_Finalize");
    c_get_info_t c_get_info = need_symbol(handle, "C_GetInfo");
    c_get_slot_list_t c_get_slot_list = need_symbol(handle, "C_GetSlotList");
    c_get_slot_info_t c_get_slot_info = need_symbol(handle, "C_GetSlotInfo");
    c_get_token_info_t c_get_token_info = need_symbol(handle, "C_GetTokenInfo");
    ck_rv_t rv;
    TIMED("C_Initialize", rv = c_initialize(NULL));
    if (rv != 0) {
        fprintf(stderr, "workload: C_Initialize failed: 0x%lx\n", rv);
        return 3;
    }
    unsigned char info[256];
    unsigned char slot_info[256];
    unsigned char token_info[512];
    ck_slot_id_t slots[64];
    long get_info = 0, get_slot_list = 0, get_slot_info = 0, get_token_info = 0;
    for (long i = 0; i < iterations; i++) {
        memset(info, 0, sizeof info);
        TIMED("C_GetInfo", c_get_info(info));
        get_info++;
        ck_ulong_t count = 0;
        TIMED("C_GetSlotList", c_get_slot_list(0, NULL, &count));
        get_slot_list++;
        if (count > 64)
            count = 64;
        if (count > 0) {
            ck_ulong_t have = count;
            TIMED("C_GetSlotList", c_get_slot_list(0, slots, &have));
            get_slot_list++;
            if (have > count)
                have = count;
            for (ck_ulong_t s = 0; s < have; s++) {
                memset(slot_info, 0, sizeof slot_info);
                TIMED("C_GetSlotInfo", c_get_slot_info(slots[s], slot_info));
                get_slot_info++;
                memset(token_info, 0, sizeof token_info);
                TIMED("C_GetTokenInfo", c_get_token_info(slots[s], token_info));
                get_token_info++;
            }
        }
    }
    TIMED("C_Finalize", rv = c_finalize(NULL));
    if (rv != 0) {
        fprintf(stderr, "workload: C_Finalize failed: 0x%lx\n", rv);
        return 3;
    }
    FILE *ledger = fopen(ledger_file, "w");
    if (!ledger) {
        fprintf(stderr, "workload: cannot write ledger\n");
        return 3;
    }
    fprintf(ledger,
            "LEDGER C_Initialize=1 C_Finalize=1 C_GetInfo=%ld C_GetSlotList=%ld "
            "C_GetSlotInfo=%ld C_GetTokenInfo=%ld\n",
            get_info, get_slot_list, get_slot_info, get_token_info);
    for (long c = 0; c < ncalls; c++)
        fprintf(ledger, "CALL %s %llu %llu\n", calls[c].name, calls[c].start, calls[c].end);
    fclose(ledger);
    if (get_info != iterations || get_slot_list < iterations) {
        fprintf(stderr, "workload: hot counts drifted\n");
        return 3;
    }
    if (sleep_ms > 0) {
        struct timespec req = { sleep_ms / 1000, (sleep_ms % 1000) * 1000000L };
        nanosleep(&req, NULL);
    }
    return 0;
}
"#;

/// Double-fork fixture. Usage:
/// `doublefork WORKLOAD MODULE LEDGER_FILE PID_FILE`.
/// The middle generation forks the leaf, records its pid, and exits
/// immediately, so the leaf reparents away from this tree and then
/// execs the workload (2 iterations). The direct child waits for the
/// middle, then for the LEDGER (the leaf's calls all happened), then
/// for the leaf pid to be gone, and exits 0. A PPID-walk follower
/// loses the reparented leaf; the run cgroup keeps it.
const DOUBLEFORK_C: &str = r#"
#define _POSIX_C_SOURCE 200809L
#include <errno.h>
#include <signal.h>
#include <stdio.h>
#include <stdlib.h>
#include <sys/types.h>
#include <sys/wait.h>
#include <time.h>
#include <unistd.h>

static void wait_for_file(const char *path)
{
    struct timespec wait50ms = { 0, 50000000 };
    for (int i = 0; i < 1200; i++) {
        if (access(path, F_OK) == 0)
            return;
        nanosleep(&wait50ms, NULL);
    }
    fprintf(stderr, "doublefork: timed out waiting for %s\n", path);
    exit(3);
}

static void wait_pid_gone(pid_t pid)
{
    struct timespec wait50ms = { 0, 50000000 };
    for (int i = 0; i < 1200; i++) {
        if (kill(pid, 0) != 0 && errno == ESRCH)
            return;
        nanosleep(&wait50ms, NULL);
    }
    fprintf(stderr, "doublefork: leaf %d never exited\n", (int)pid);
    exit(3);
}

int main(int argc, char **argv)
{
    if (argc != 5) {
        fprintf(stderr, "usage: %s WORKLOAD MODULE LEDGER_FILE PID_FILE\n", argv[0]);
        return 2;
    }
    pid_t mid = fork();
    if (mid < 0) {
        perror("doublefork: fork middle");
        return 3;
    }
    if (mid > 0) {
        int status = 0;
        if (waitpid(mid, &status, 0) < 0) {
            perror("doublefork: wait middle");
            return 3;
        }
        if (!WIFEXITED(status) || WEXITSTATUS(status) != 0) {
            fprintf(stderr, "doublefork: middle failed\n");
            return 3;
        }
        wait_for_file(argv[3]);
        FILE *pidfile = fopen(argv[4], "r");
        if (!pidfile) {
            perror("doublefork: pid file");
            return 3;
        }
        long leaf = 0;
        if (fscanf(pidfile, "%ld", &leaf) != 1 || leaf <= 0) {
            fprintf(stderr, "doublefork: bad leaf pid\n");
            return 3;
        }
        fclose(pidfile);
        wait_pid_gone((pid_t)leaf);
        return 0;
    }
    pid_t leaf = fork();
    if (leaf < 0) {
        perror("doublefork: fork leaf");
        _exit(3);
    }
    if (leaf > 0) {
        FILE *pidfile = fopen(argv[4], "w");
        if (!pidfile) {
            perror("doublefork: pid file");
            _exit(3);
        }
        fprintf(pidfile, "%d\n", (int)leaf);
        fclose(pidfile);
        _exit(0);
    }
    execl(argv[1], argv[1], argv[2], argv[3], "2", (char *)NULL);
    perror("doublefork: exec workload");
    _exit(3);
}
"#;

/// Outliving-child fixture. Usage:
/// `outlive WORKLOAD MODULE LEDGER_FILE PID_FILE SLEEP_SECS`.
/// Forks the leaf, which execs the workload (3 iterations, then
/// sleeps); writes the leaf pid to `PID_FILE` for the cell's cleanup;
/// waits for the LEDGER (the leaf's calls all happened), then exits 0
/// at once — while the leaf still sleeps. The run ends with this
/// process's status; the leaf is handed back and disclosed.
const OUTLIVE_C: &str = r#"
#define _POSIX_C_SOURCE 200809L
#include <stdio.h>
#include <stdlib.h>
#include <sys/types.h>
#include <time.h>
#include <unistd.h>

static void wait_for_file(const char *path)
{
    struct timespec wait50ms = { 0, 50000000 };
    for (int i = 0; i < 1200; i++) {
        if (access(path, F_OK) == 0)
            return;
        nanosleep(&wait50ms, NULL);
    }
    fprintf(stderr, "outlive: timed out waiting for %s\n", path);
    exit(3);
}

int main(int argc, char **argv)
{
    if (argc != 6) {
        fprintf(stderr, "usage: %s WORKLOAD MODULE LEDGER_FILE PID_FILE SLEEP_SECS\n", argv[0]);
        return 2;
    }
    pid_t leaf = fork();
    if (leaf < 0) {
        perror("outlive: fork");
        return 3;
    }
    if (leaf > 0) {
        FILE *pidfile = fopen(argv[4], "w");
        if (!pidfile) {
            perror("outlive: pid file");
            return 3;
        }
        fprintf(pidfile, "%d\n", (int)leaf);
        fclose(pidfile);
        wait_for_file(argv[3]);
        return 0;
    }
    execl(argv[1], argv[1], argv[2], argv[3], "3", argv[5], (char *)NULL);
    perror("outlive: exec workload");
    _exit(3);
}
"#;

/// The cgroup v2 path of `pid` relative to the cgroup root, from
/// `/proc/<pid>/cgroup` (empty for the root cgroup).
fn cgroup_v2_relative(pid: u32) -> String {
    let text = std::fs::read_to_string(format!("/proc/{pid}/cgroup"))
        .unwrap_or_else(|error| panic!("reading the cgroup of {pid}: {error}"));
    text.lines()
        .find_map(|line| line.strip_prefix("0::"))
        .map(|path| path.trim_start_matches('/').to_string())
        .unwrap_or_else(|| panic!("no cgroup v2 line for {pid}: {text:?}"))
}

/// Waits (bounded) for a fixture's pid file and parses it.
fn wait_for_pid_file(path: &Path) -> i32 {
    let deadline = Instant::now() + TIMEOUT;
    loop {
        if let Some(pid) = std::fs::read_to_string(path)
            .ok()
            .and_then(|text| text.trim().parse::<i32>().ok())
            .filter(|pid| *pid > 0)
        {
            return pid;
        }
        assert!(
            Instant::now() < deadline,
            "{} never named a pid",
            path.display()
        );
        std::thread::sleep(Duration::from_millis(20));
    }
}

/// Common `run` prefix: pre-armed SoftHSM, scan filter, JSON output.
fn run_prefix(module: &Path, out: &Path) -> Vec<String> {
    ["run"]
        .into_iter()
        .map(str::to_string)
        .chain(
            [
                "--module",
                module.to_str().expect("utf8 module"),
                "--prearm-module",
                module.to_str().expect("utf8 module"),
                "-o",
                out.to_str().expect("utf8 out"),
                "--",
            ]
            .into_iter()
            .map(str::to_string),
        )
        .collect()
}

/// Shell wrapper: `sh -c` runs the workload twice sequentially. The
/// shell never maps the provider, so every observed call is a
/// grandchild's; both grandchildren land ledger-exact. Both retire
/// between admission passes, so the verdict is honestly PARTIAL with
/// two descendant gaps and zero loss.
#[test]
#[ignore = "privileged: run-tree shell-wrapper cell (root BPF capture, runtime SoftHSM workload + token)"]
fn privileged_run_tree_shell_wrapper_shows_grandchild_calls() {
    let dir = tempfile::tempdir().expect("cell dir");
    let module = softhsm_path();
    let conf = init_token(dir.path());
    let workload = build_c(dir.path(), "rt-workload", WORKLOAD_C);
    open_cell_dir(dir.path());
    let (ledger1, ledger2) = (dir.path().join("l1"), dir.path().join("l2"));
    let (_outdir, out) = out_dir();
    // Drain settle: the shell holds the loop open two seconds after the
    // last grandchild so its exit record lands before the terminal drain
    // fixes its read position; without the settle the last exit strands
    // past it on some hosts (Fedora) and the gap counts via the
    // fail-closed sweep instead of the exit ledger.
    // `exec` keeps the direct-child PID: no new process, no new exit.
    let script = format!(
        "{} {} {} 3; {} {} {} 3; exec sleep 2",
        workload.display(),
        module.display(),
        ledger1.display(),
        workload.display(),
        module.display(),
        ledger2.display()
    );
    let mut args = run_prefix(&module, &out);
    args.extend(["sh".to_string(), "-c".to_string(), script]);
    let mut capture = spawn_run(&args, &conf);
    let status = capture.wait_expect("run");
    assert!(status.success(), "run exits with the shell's status");
    let profile = read_profile(&out);
    assert_honest_tree_gaps(&profile, 2);
    let want = sum_ledgers(&[ledger1, ledger2]);
    let sha = record_sha256(&profile, &module);
    assert_exact_counts(&function_calls(&profile, &sha), &want);
}

/// Double fork: the middle generation exits before the reparented
/// leaf issues its calls. The leaf's ledger lands exact; the middle
/// and the leaf both retire between admission passes (the direct
/// child waits for both and exits last), so two descendant gaps stay.
#[test]
#[ignore = "privileged: run-tree double-fork cell (root BPF capture, runtime SoftHSM workload + token)"]
fn privileged_run_tree_double_fork_shows_reparented_calls() {
    let dir = tempfile::tempdir().expect("cell dir");
    let module = softhsm_path();
    let conf = init_token(dir.path());
    let workload = build_c(dir.path(), "rt-workload", WORKLOAD_C);
    let doublefork = build_c(dir.path(), "rt-doublefork", DOUBLEFORK_C);
    open_cell_dir(dir.path());
    let (ledger, pidfile) = (dir.path().join("l"), dir.path().join("leaf.pid"));
    let (_outdir, out) = out_dir();
    let mut args = run_prefix(&module, &out);
    for arg in [&doublefork, &workload] {
        args.push(arg.to_str().expect("utf8 arg").to_string());
    }
    args.push(module.to_str().expect("utf8 module").to_string());
    args.push(ledger.to_str().expect("utf8 ledger").to_string());
    args.push(pidfile.to_str().expect("utf8 pidfile").to_string());
    let mut capture = spawn_run(&args, &conf);
    let status = capture.wait_expect("run");
    assert!(status.success(), "run exits with the fixture's status");
    let profile = read_profile(&out);
    assert_honest_tree_gaps(&profile, 2);
    let want = sum_ledgers(&[ledger]);
    let sha = record_sha256(&profile, &module);
    assert_exact_counts(&function_calls(&profile, &sha), &want);
}

/// Outliving child: the direct child exits while its leaf still
/// sleeps. The run ends with the direct child's status, the leaf's
/// pre-exit calls land exact, and the handed-back leaf is disclosed
/// by the named gap (PARTIAL). The cell reaps the leaf afterwards:
/// nothing it started may outlive it.
#[test]
#[ignore = "privileged: run-tree outliving-child cell (root BPF capture, runtime SoftHSM workload + token)"]
fn privileged_run_tree_outliving_child_is_disclosed() {
    let dir = tempfile::tempdir().expect("cell dir");
    let module = softhsm_path();
    let conf = init_token(dir.path());
    let workload = build_c(dir.path(), "rt-workload", WORKLOAD_C);
    let outlive = build_c(dir.path(), "rt-outlive", OUTLIVE_C);
    open_cell_dir(dir.path());
    let (ledger, pidfile) = (dir.path().join("l"), dir.path().join("leaf.pid"));
    let (_outdir, out) = out_dir();
    let mut args = run_prefix(&module, &out);
    for arg in [&outlive, &workload] {
        args.push(arg.to_str().expect("utf8 arg").to_string());
    }
    args.push(module.to_str().expect("utf8 module").to_string());
    args.push(ledger.to_str().expect("utf8 ledger").to_string());
    args.push(pidfile.to_str().expect("utf8 pidfile").to_string());
    args.push("60".to_string());
    let mut capture = spawn_run(&args, &conf);
    // Placement, from the outside while the command runs: the leaf's
    // cgroup is a `p11scope-run-*` directory directly under the
    // observer's own cgroup (the root only when the observer runs there).
    let observer_base = cgroup_v2_relative(capture.child.id());
    let leaf = wait_for_pid_file(&pidfile);
    let leaf_cgroup = PathBuf::from(cgroup_v2_relative(leaf as u32));
    let run_leaf = leaf_cgroup
        .file_name()
        .and_then(|name| name.to_str())
        .expect("the leaf cgroup has a name")
        .to_string();
    assert!(
        run_leaf.starts_with("p11scope-run-"),
        "the leaf runs in the run cgroup: {}",
        leaf_cgroup.display()
    );
    assert_eq!(
        leaf_cgroup.parent(),
        Some(Path::new(&observer_base)),
        "the run cgroup is directly under the observer's cgroup {observer_base:?}"
    );
    let base_dir = Path::new("/sys/fs/cgroup").join(&observer_base);
    let listed = std::fs::read_dir(&base_dir)
        .expect("the observer cgroup lists")
        .flatten()
        .any(|entry| entry.file_name().to_str() == Some(&run_leaf) && entry.path().is_dir());
    assert!(
        listed,
        "{run_leaf} is a directory under {}",
        base_dir.display()
    );
    let status = capture.wait_expect("run");
    assert!(status.success(), "run exits with the direct child's status");
    // The leaf must still be alive: it proves the run ended first.
    let alive = unsafe { libc::kill(leaf, 0) } == 0;
    assert!(alive, "the leaf outlives the run");
    let profile = read_profile(&out);
    let want = sum_ledgers(&[ledger]);
    let sha = record_sha256(&profile, &module);
    assert_exact_counts(&function_calls(&profile, &sha), &want);
    assert_eq!(verdict(&profile), "PARTIAL", "{profile}");
    let labels: Vec<&str> = profile
        .get("cgroups")
        .and_then(|cgroups| cgroups.as_array())
        .expect("cgroups")
        .iter()
        .filter_map(|cgroup| cgroup.get("label").and_then(|label| label.as_str()))
        .collect();
    assert!(
        labels.contains(&run_leaf.as_str()),
        "the published label is the run cgroup's leaf {run_leaf}: {labels:?}"
    );
    let evidence = profile.get("evidence").expect("evidence");
    assert_eq!(
        evidence.get("run_tree_handed_back"),
        Some(&serde_json::Value::from(1)),
        "{profile}"
    );
    let skipped = evidence
        .get("skipped")
        .and_then(|skipped| skipped.as_array())
        .expect("evidence.skipped");
    assert!(
        skipped.iter().any(|entry| entry
            .get("name")
            .and_then(|name| name.as_str())
            .is_some_and(|name| name == "run process tree")
            && entry
                .get("reason")
                .and_then(|reason| reason.as_str())
                .is_some_and(|reason| reason
                    == "process-tree members were still present when the command exited; \
                        their calls after the run end are out of scope")),
        "the handed-back leaf is disclosed: {skipped:?}"
    );
    // Cleanup: nothing this cell started may outlive it.
    assert_eq!(
        unsafe { libc::kill(leaf, libc::SIGKILL) },
        0,
        "kill the leaf"
    );
    let deadline = Instant::now() + Duration::from_secs(30);
    loop {
        let gone = unsafe { libc::kill(leaf, 0) } != 0;
        if gone {
            break;
        }
        assert!(Instant::now() < deadline, "the leaf would not die");
        std::thread::sleep(Duration::from_millis(50));
    }
}

/// Unprearmed short-lived descendants: 32 sequential grandchildren that
/// each dlopen SoftHSM, make a few calls, linger 150 ms and exit, with
/// NO `--module`/`--prearm-module` hint. The run owns the whole tree,
/// so the first live mapper must teach it the provider file: probes
/// attach by file identity and every later grandchild's calls land.
/// The run stops the first mapper at its first map of the provider and
/// holds it until the probes attach; if the hold ends unattached, its
/// earlier calls go unobserved only with the learned-provider-file
/// first-use row. Judged by exact accounting (owner ruling 2026-11-15):
/// every call after its function's first attach must land
/// (`assert_exact_first_use_accounting`), and calls before a first attach
/// require that row (PARTIAL also carries the descendant gaps). The
/// linger is load-bearing, not padding: at ~15 ms without it the debug
/// observer under test cannot complete a proof scan inside one lifetime,
/// so the cell would test build-profile speed instead of the fix; the
/// release-measured 50 ms operator shape and the smoke leg cover the
/// faster workers. Without the fix this cell sees 0 probes and 0.0
/// coverage (scan-only discovery never lands an attach for short-lived
/// mappers).
#[test]
#[ignore = "privileged: run-tree unprearmed shortlived cell (root BPF capture, runtime SoftHSM workload + token)"]
fn privileged_run_tree_unprearmed_shortlived_descendants_reach_high_coverage() {
    const CHILDREN: u32 = 32;
    let dir = tempfile::tempdir().expect("cell dir");
    let module = softhsm_path();
    let conf = init_token(dir.path());
    let workload = build_c(dir.path(), "rt-workload-ms", TWIN_WORKLOAD_C);
    open_cell_dir(dir.path());
    let (_outdir, out) = out_dir();
    let mut ledgers = Vec::new();
    let mut script = String::new();
    for i in 0..CHILDREN {
        let ledger = dir.path().join(format!("l{i}"));
        script.push_str(&format!(
            "{} {} {} 1 150; ",
            workload.display(),
            module.display(),
            ledger.display()
        ));
        ledgers.push(ledger);
    }
    // Drain settle (see the shell-wrapper cell): two seconds between the
    // last grandchild and loop end, same PID via `exec`.
    script.push_str("exec sleep 2");
    // No --module/--prearm-module: the run must learn the provider file
    // from its own short-lived descendants.
    let mut args = vec![
        "run".to_string(),
        "-o".to_string(),
        out.to_str().expect("utf8 out").to_string(),
        "--".to_string(),
    ];
    args.extend(["sh".to_string(), "-c".to_string(), script]);
    let mut capture = spawn_run(&args, &conf);
    let status = capture.wait_expect("run");
    assert!(status.success(), "run exits with the shell's status");
    let profile = read_profile(&out);
    let evidence = profile.get("evidence").expect("evidence");
    let probes = evidence
        .get("attached_probes")
        .and_then(|probes| probes.as_u64())
        .expect("attached_probes");
    assert!(probes > 0, "the run attached probes: {profile}");
    // Exact accounting: every call after its function's first attach
    // lands; the first mapper's earlier calls fall in the disclosed
    // first-use window.
    let early = assert_exact_first_use_accounting(&profile, &module, &ledgers);
    // The member-stop hook loads on every supported kernel (its own lib
    // cell runs on the host and in the vng guests), so here every first
    // mapper is held until its provider attaches: no call precedes a
    // first attach. A hook load refusal fails this cell, never passes it.
    assert_eq!(
        early, 0,
        "calls entered before their first attach with the member-stop hook armed: {profile}"
    );
    // The verdict stays PARTIAL: members that retired before admission
    // stay counted gaps (checked below).
    assert_eq!(verdict(&profile), "PARTIAL", "{profile}");
    let learned = evidence
        .get("learned_staged_files")
        .and_then(|learned| learned.as_u64())
        .expect("learned_staged_files");
    assert!(
        learned >= 1,
        "the run staged the learned provider file: {profile}"
    );
    let gaps = evidence
        .get("pid_descendant_gaps")
        .and_then(|gaps| gaps.as_u64())
        .expect("pid_descendant_gaps");
    assert!(
        gaps > 0,
        "members that retired before admission stay counted: {profile}"
    );
}

/// Pins the hold cell's mechanism and verdict shape on an already
/// exact-accounted profile: the first-map stop held a mapper until
/// attach (a fast attach that merely beat every mapper would leave it
/// zero), the verdict stays PARTIAL, and the learned file plus the
/// retired-member gaps stay counted. Each pin panics naming itself.
fn assert_hold_cell_pins(profile: &serde_json::Value) {
    let evidence = profile.get("evidence").expect("evidence");
    // The hold did it: at least the first mapper resumed attached.
    let held = evidence
        .get("member_stop_attached")
        .and_then(|held| held.as_u64())
        .expect("member_stop_attached");
    assert!(
        held >= 1,
        "the first-map stop held a mapper until attach: {profile}"
    );
    // The verdict stays PARTIAL: members that retired before admission
    // stay counted gaps (checked below).
    assert_eq!(verdict(profile), "PARTIAL", "{profile}");
    let learned = evidence
        .get("learned_staged_files")
        .and_then(|learned| learned.as_u64())
        .expect("learned_staged_files");
    assert!(
        learned >= 1,
        "the run staged the learned provider file: {profile}"
    );
    let gaps = evidence
        .get("pid_descendant_gaps")
        .and_then(|gaps| gaps.as_u64())
        .expect("pid_descendant_gaps");
    assert!(
        gaps > 0,
        "members that retired before admission stay counted: {profile}"
    );
}

/// Unprearmed short-lived descendants under `--pause never`: 32 sequential
/// grandchildren (each 1 iteration, 150 ms linger, the auto-pause twin's
/// shape) with NO prearm hint. The pause policy governs the owned child
/// only: run-tree descendants still stop at their first map of an
/// uncleared executable file until its provider attaches, so no call
/// enters before its first attach even though nothing is paused. Judged
/// by exact accounting (owner ruling 2026-11-15) plus the zero-early
/// pin: `member_stop_attached` proves the hold did it (a fast attach
/// that merely beat every mapper would leave it zero), and a hook load
/// refusal fails this cell, never passes it. The verdict stays PARTIAL:
/// members that retired before admission stay counted gaps (checked
/// below), exactly as in the auto-pause twin.
#[test]
#[ignore = "privileged: run-tree unprearmed shortlived never-pause hold cell (root BPF capture, runtime SoftHSM workload + token)"]
fn privileged_run_tree_unprearmed_shortlived_never_pause_holds_first_mappers() {
    const CHILDREN: u32 = 32;
    let dir = tempfile::tempdir().expect("cell dir");
    let module = softhsm_path();
    let conf = init_token(dir.path());
    let workload = build_c(dir.path(), "rt-workload-ms", TWIN_WORKLOAD_C);
    open_cell_dir(dir.path());
    let (_outdir, out) = out_dir();
    let mut ledgers = Vec::new();
    let mut script = String::new();
    for i in 0..CHILDREN {
        let ledger = dir.path().join(format!("l{i}"));
        script.push_str(&format!(
            "{} {} {} 1 150; ",
            workload.display(),
            module.display(),
            ledger.display()
        ));
        ledgers.push(ledger);
    }
    // Drain settle (see the shell-wrapper cell): two seconds between the
    // last grandchild and loop end, same PID via `exec`.
    script.push_str("exec sleep 2");
    // No --module/--prearm-module: the run must learn the provider file
    // from its own short-lived descendants. `--pause never` leaves the
    // owned shell unpaused; the first-map stop still holds the mappers.
    let mut args = vec![
        "run".to_string(),
        "--pause".to_string(),
        "never".to_string(),
        "-o".to_string(),
        out.to_str().expect("utf8 out").to_string(),
        "--".to_string(),
    ];
    args.extend(["sh".to_string(), "-c".to_string(), script]);
    let mut capture = spawn_run(&args, &conf);
    let status = capture.wait_expect("run");
    assert!(status.success(), "run exits with the shell's status");
    let profile = read_profile(&out);
    let evidence = profile.get("evidence").expect("evidence");
    let probes = evidence
        .get("attached_probes")
        .and_then(|probes| probes.as_u64())
        .expect("attached_probes");
    assert!(probes > 0, "the run attached probes: {profile}");
    // Exact accounting: every call after its function's first attach
    // lands; the return counts the calls that entered before one.
    let early = assert_exact_first_use_accounting(&profile, &module, &ledgers);
    assert_eq!(
        early, 0,
        "calls entered before their first attach with the first-map stop armed: {profile}"
    );
    assert_hold_cell_pins(&profile);
}

/// The hold pin fires on a zero held count with everything else green:
/// a fast attach that merely beat every mapper (PARTIAL, learned, gaps
/// all nominal) fails exactly at the hold assertion, never passes as a
/// held run. The live RED run fails earlier at zero-early, so this twin
/// is the pin's failure-branch proof.
#[test]
#[should_panic(expected = "the first-map stop held a mapper until attach")]
fn hold_cell_pins_reject_zero_held_count() {
    assert_hold_cell_pins(&serde_json::json!({
        "evidence": {
            "member_stop_attached": 0,
            "completeness": "PARTIAL",
            "learned_staged_files": 1,
            "pid_descendant_gaps": 3,
        }
    }));
}

/// The hold pins accept the healthy shape: held mappers, PARTIAL, the
/// learned file and counted retired-member gaps.
#[test]
fn hold_cell_pins_accept_held_mapper_shape() {
    assert_hold_cell_pins(&serde_json::json!({
        "evidence": {
            "member_stop_attached": 2,
            "completeness": "PARTIAL",
            "learned_staged_files": 1,
            "pid_descendant_gaps": 3,
        }
    }));
}

/// Unprearmed short-lived descendants under `--pause never`: 32 sequential
/// grandchildren (each 300 ms linger, twice the auto-pause twin's 150 ms)
/// with NO prearm hint. Frames admit (the pause never holds them back),
/// and the first-map stop normally stages the provider before any frame
/// admission commits the key, so the `run_learned` staging bypass rarely
/// triggers here: a bypass-removal mutant still passes this cell with
/// exact accounting fully ok (measured post-fix on sm1). The bypass
/// itself is pinned deterministically by the unit twin
/// (`learned_run_learned_scan_covered_file_still_stages`, which fails
/// the same mutant); this cell covers exact accounting under
/// never-pause admission instead. The 300 ms linger (vs 150 ms) is
/// load-bearing for stability: `--pause never` admits, scans and arms
/// every mapper (heavy under shared-host load), so 150 ms workers time
/// out before slow frames (measured 0.54 coverage in the 8-cell gate);
/// 300 ms survives and holds 1.0.
/// Judged by exact accounting (owner ruling 2026-11-15), not a floor:
/// every call that started after the report's disclosed pre-attach
/// window must be observed (`assert_exact_first_use_accounting`).
#[test]
#[ignore = "privileged: run-tree unprearmed shortlived never-pause cell (root BPF capture, runtime SoftHSM workload + token)"]
fn privileged_run_tree_unprearmed_shortlived_never_pause_still_learns() {
    const CHILDREN: u32 = 32;
    let dir = tempfile::tempdir().expect("cell dir");
    let module = softhsm_path();
    let conf = init_token(dir.path());
    let workload = build_c(dir.path(), "rt-workload-ms", TWIN_WORKLOAD_C);
    open_cell_dir(dir.path());
    let (_outdir, out) = out_dir();
    let mut ledgers = Vec::new();
    let mut script = String::new();
    for i in 0..CHILDREN {
        let ledger = dir.path().join(format!("l{i}"));
        script.push_str(&format!(
            "{} {} {} 1 300; ",
            workload.display(),
            module.display(),
            ledger.display()
        ));
        ledgers.push(ledger);
    }
    script.push_str("exec sleep 2");
    // No --module/--prearm-module, plus --pause never so frames admit.
    let mut args = vec![
        "run".to_string(),
        "--pause".to_string(),
        "never".to_string(),
        "-o".to_string(),
        out.to_str().expect("utf8 out").to_string(),
        "--".to_string(),
    ];
    args.extend(["sh".to_string(), "-c".to_string(), script]);
    let mut capture = spawn_run(&args, &conf);
    let status = capture.wait_expect("run");
    assert!(status.success(), "run exits with the shell's status");
    let profile = read_profile(&out);
    let evidence = profile.get("evidence").expect("evidence");
    let probes = evidence
        .get("attached_probes")
        .and_then(|probes| probes.as_u64())
        .expect("attached_probes");
    assert!(probes > 0, "the run attached probes: {profile}");
    assert_exact_first_use_accounting(&profile, &module, &ledgers);
    assert_eq!(verdict(&profile), "PARTIAL", "{profile}");
    let learned = evidence
        .get("learned_staged_files")
        .and_then(|learned| learned.as_u64())
        .expect("learned_staged_files");
    assert!(
        learned >= 1,
        "the run staged the learned provider file: {profile}"
    );
    let gaps = evidence
        .get("pid_descendant_gaps")
        .and_then(|gaps| gaps.as_u64())
        .expect("pid_descendant_gaps");
    assert!(
        gaps > 0,
        "members that retired before admission stay counted: {profile}"
    );
}

/// Unprearmed short-lived descendants in parallel waves under
/// `--pause never`: 6 waves of 8 concurrent grandchildren (each 1
/// iteration, 2000 ms linger, `wait` between waves) with NO prearm
/// hint. The sequential twin above cannot catch parallel-only
/// regressions (a fork burst that overwhelms admission while the
/// first file stages); this cell pins the parallel shape instead.
/// Judged by exact accounting (owner ruling 2026-11-15), not a floor:
/// wave-0 mappers may race the initial stage+attach, so their calls
/// inside the report's disclosed pre-attach window may be missed, and
/// every call that started after it must be observed
/// (`assert_exact_first_use_accounting`). The 2000 ms linger keeps the
/// mappers alive while admission and attach catch up under the burst
/// (measured waves-1+ floor bound 0.0 at 300 ms, 0.4 at 1000 ms, 0.8 at
/// 2000 ms under the old check).
#[test]
#[ignore = "privileged: run-tree unprearmed shortlived parallel never-pause cell (root BPF capture, runtime SoftHSM workload + token)"]
fn privileged_run_tree_unprearmed_shortlived_parallel_never_pause_covers_waves() {
    const WAVES: u32 = 6;
    const PER_WAVE: u32 = 8;
    const LINGER_MS: u32 = 2000;
    let dir = tempfile::tempdir().expect("cell dir");
    let module = softhsm_path();
    let conf = init_token(dir.path());
    let workload = build_c(dir.path(), "rt-workload-ms", TWIN_WORKLOAD_C);
    open_cell_dir(dir.path());
    let (_outdir, out) = out_dir();
    let mut ledgers = Vec::new();
    let mut script = String::new();
    for wave in 0..WAVES {
        for slot in 0..PER_WAVE {
            let ledger = dir.path().join(format!("w{wave}s{slot}"));
            script.push_str(&format!(
                "{} {} {} 1 {LINGER_MS} & ",
                workload.display(),
                module.display(),
                ledger.display()
            ));
            ledgers.push(ledger);
        }
        script.push_str("wait; ");
    }
    script.push_str("exec sleep 2");
    let mut args = vec![
        "run".to_string(),
        "--pause".to_string(),
        "never".to_string(),
        "-o".to_string(),
        out.to_str().expect("utf8 out").to_string(),
        "--".to_string(),
    ];
    args.extend(["sh".to_string(), "-c".to_string(), script]);
    let mut capture = spawn_run(&args, &conf);
    let status = capture.wait_expect("run");
    assert!(status.success(), "run exits with the shell's status");
    let profile = read_profile(&out);
    let evidence = profile.get("evidence").expect("evidence");
    let probes = evidence
        .get("attached_probes")
        .and_then(|probes| probes.as_u64())
        .expect("attached_probes");
    assert!(probes > 0, "the run attached probes: {profile}");
    assert_exact_first_use_accounting(&profile, &module, &ledgers);
    assert_eq!(verdict(&profile), "PARTIAL", "{profile}");
    let learned = evidence
        .get("learned_staged_files")
        .and_then(|learned| learned.as_u64())
        .expect("learned_staged_files");
    assert!(
        learned >= 1,
        "the run staged the learned provider file: {profile}"
    );
    let gaps = evidence
        .get("pid_descendant_gaps")
        .and_then(|gaps| gaps.as_u64())
        .expect("pid_descendant_gaps");
    assert!(
        gaps > 0,
        "members that retired before admission stay counted: {profile}"
    );
}

/// Arming-exhaustion run: 280 sleepers in 14 waves of 20, started 3 s
/// apart and living until a common death once the last wave's 50 s end,
/// so all of them are live together from the last start to the run's end;
/// then 32 sequential SoftHSM grandchildren (each 1
/// iteration, 150 ms linger) with NO prearm hint — all under `--pause
/// never`. Every owned member arms a loader context (E1, even
/// provider-free sleepers). Loader slots are recycled once their member
/// retires, so exhaustion is a count of LIVE contexts: the sleepers must
/// overlap for members to hold 248 at once. Admissions past the
/// 248-context reserve line then refuse: 8 stay held for the direct
/// child's exec chain while members name the reserve (`loader contexts
/// 249-256 are reserved for the run's own command; ...`) exactly once
/// (mark dedupes), the capture stays PARTIAL, yet the watch still stages
/// the provider by scan (staging needs no loader context) and the later
/// SoftHSM mappers' calls still land via the file-identity probes (exact
/// accounting like the twin cells: every call after the disclosed
/// pre-attach window is observed). Without the watch staging this cell
/// would see 0 probes; without the honest gap the exhaustion would be
/// silent. Small waves (20, not 30+) are load-bearing for admission:
/// 30-wide waves admit ~50 total regardless of count (frames miss
/// retirements under fork load). Sequential waves that each exited before
/// the next started (the shape before slot recycling) never hold more
/// than one wave of live contexts, so they can no longer reach the line.
/// The unit twin `loader_exhaustion_names_once_and_watch_still_stages`
/// pins the same once-naming + staging logic via direct registry fill.
#[test]
#[ignore = "privileged: run-tree arming-exhaustion cell (root BPF capture, runtime SoftHSM workload + token)"]
fn privileged_run_tree_arming_exhaustion_still_stages_and_counts() {
    const SLEEPER_WAVES: u32 = 14;
    const SLEEPERS_PER_WAVE: u32 = 20;
    const WAVE_GAP_SECS: u32 = 3;
    // Every wave dies with the last one (spawned ~3k s in, living
    // LAST_DEATH_SECS - 3k s): no member exits before the run's end, so
    // live loader contexts grow monotonically with completed arms and the
    // 248 line is hit iff 248 arms complete before the wait. Arm lag then
    // delays the crossing instead of losing it to mid-run deaths (a
    // loaded host arms too slowly for 50 s uniform lives: the line is
    // touched in one narrow window before the provider phase, and any
    // lag pushes the climb past it). The run still ends when the last
    // wave dies, so its length is unchanged.
    const LAST_DEATH_SECS: u32 = 89;
    const PROVIDER_WORKERS: u32 = 32;
    let dir = tempfile::tempdir().expect("cell dir");
    let module = softhsm_path();
    let conf = init_token(dir.path());
    let workload = build_c(dir.path(), "rt-workload-ms", TWIN_WORKLOAD_C);
    open_cell_dir(dir.path());
    let (_outdir, out) = out_dir();
    let mut script = String::new();
    // Phase 1: 280 overlapping sleepers to hold the member loader
    // contexts live at once. A member spends its context only once the
    // observer has scanned and armed it, so the per-member scan must stay
    // cheap: the cell's own sleeper maps only libc and ld.so (the system
    // `sleep` may be a multicall binary mapping a dozen libraries). Waves
    // start 3 s apart (admission keeps up with 20 per gap) and live until
    // the common death at LAST_DEATH_SECS, so every wave is still live
    // when the last one starts AND none exits mid-run; the provider phase
    // runs inside that window, and the run then waits for the sleepers so
    // no member outlives the command. The whole run stays inside this
    // file's 120 s harness bound.
    let sleeper = build_c(dir.path(), "rt-sleeper", SLEEPER_C);
    for wave in 0..SLEEPER_WAVES {
        let life = LAST_DEATH_SECS - wave * WAVE_GAP_SECS;
        for _ in 0..SLEEPERS_PER_WAVE {
            script.push_str(&format!("{} {life} & ", sleeper.display()));
        }
        script.push_str(&format!("sleep {WAVE_GAP_SECS}; "));
    }
    // Phase 2: 32 sequential provider workers AFTER exhaustion. The first
    // stages via the watch (no context needed); later ones land via the
    // file-identity probes.
    let mut ledgers = Vec::new();
    for i in 0..PROVIDER_WORKERS {
        let ledger = dir.path().join(format!("p{i}"));
        script.push_str(&format!(
            "{} {} {} 1 150; ",
            workload.display(),
            module.display(),
            ledger.display()
        ));
        ledgers.push(ledger);
    }
    script.push_str("wait; exec sleep 2");
    let mut args = vec![
        "run".to_string(),
        "--pause".to_string(),
        "never".to_string(),
        "-o".to_string(),
        out.to_str().expect("utf8 out").to_string(),
        "--".to_string(),
    ];
    args.extend(["sh".to_string(), "-c".to_string(), script]);
    let mut capture = spawn_run(&args, &conf);
    let status = capture.wait_expect("run");
    assert!(status.success(), "run exits with the shell's status");
    let profile = read_profile(&out);
    let evidence = profile.get("evidence").expect("evidence");
    // Exhaustion named exactly once (non-vacuous: admitted >= 256 proves
    // the member contexts were really spent past the reserve line, not
    // merely spawned).
    let admitted = evidence
        .get("scheduling")
        .and_then(|scheduling| scheduling.get("newcomer_queue"))
        .and_then(|queue| queue.get("admitted"))
        .and_then(|admitted| admitted.as_u64())
        .expect("newcomer_queue.admitted");
    assert!(
        admitted >= 256,
        "the run admitted 256+ members to spend the member contexts: admitted={admitted}"
    );
    let skipped = evidence
        .get("skipped")
        .and_then(|skipped| skipped.as_array())
        .expect("evidence.skipped");
    let exhaustion = skipped
        .iter()
        .filter(|entry| {
            entry
                .get("reason")
                .and_then(|reason| reason.as_str())
                .is_some_and(|reason| reason.contains("loader contexts 249-256 are reserved"))
        })
        .count();
    assert_eq!(
        exhaustion, 1,
        "the 248-context member reserve names itself once: {skipped:?}"
    );
    assert_eq!(verdict(&profile), "PARTIAL", "{profile}");
    // The watch still stages the provider despite exhaustion.
    let probes = evidence
        .get("attached_probes")
        .and_then(|probes| probes.as_u64())
        .expect("attached_probes");
    assert!(probes > 0, "the run attached probes: {profile}");
    let learned = evidence
        .get("learned_staged_files")
        .and_then(|learned| learned.as_u64())
        .expect("learned_staged_files");
    assert!(
        learned >= 1,
        "the run staged the learned provider file: {profile}"
    );
    // Every call after the disclosed pre-attach window lands
    // (file-identity probes need no loader context).
    assert_exact_first_use_accounting(&profile, &module, &ledgers);
}

/// Non-member privacy: a process outside the run cgroup opens a different
/// provider file (a copy of SoftHSM at another path) and the SAME provider
/// file (the owned module itself, same inode) while an owned run captures
/// its own prearmed SoftHSM grandchildren ledger-exact. The non-member's
/// files are never staged and its calls never land: fanotify never arms
/// for `run` (unit-pinned `start_file_learning` no-op), the watch scans
/// only owned-cgroup members, and the cgroup BPF filter drops non-member
/// hits even on the shared inode. The profile lists the owned provider
/// only, with owned counts exact.
#[test]
#[ignore = "privileged: run-tree non-member privacy cell (root BPF capture, runtime SoftHSM workload + token)"]
fn privileged_run_tree_non_member_provider_is_never_staged() {
    let dir = tempfile::tempdir().expect("cell dir");
    let module = softhsm_path();
    let conf = init_token(dir.path());
    let workload = build_c(dir.path(), "rt-workload", WORKLOAD_C);
    // A second provider file (same bytes, different inode): the
    // non-member's private copy. Same-device copy keeps the fixture fast.
    let copy = dir.path().join("copy-softhsm2.so");
    std::fs::copy(&module, &copy).expect("copy SoftHSM for the non-member");
    open_cell_dir(dir.path());
    let (_outdir, out) = out_dir();
    // Non-member script: loop opening the copy, then the owned module
    // itself (same inode as the owned grandchildren map), while the run
    // captures. Runs as the test (outside the run cgroup), proving both
    // files were opened concurrently yet never staged and never counted.
    let (nonmember_ledger, nonmember_done) =
        (dir.path().join("nm-ledger"), dir.path().join("nm-done"));
    let nonmember_same_ledger = dir.path().join("nm-same-ledger");
    // Both loops overlap the owned capture by construction: the
    // non-member starts only after the owned command marks itself
    // running (it runs inside the capture), and the owned command stays
    // alive until the non-member marks itself done. Each wait is
    // bounded (60 s); a timeout fails the cell on the missing marker.
    let owned_started = dir.path().join("owned-started");
    let nm_script = format!(
        "n=0; while [ ! -e {started} ] && [ $n -lt 1200 ]; do sleep 0.05; n=$((n+1)); done; \
         [ -e {started} ] || exit 3; \
         for i in 1 2 3 4 5 6 7 8; do {w} {copy} {nml} 1; sleep 0.25; done; \
         for i in 1 2 3 4; do {w} {module} {nms} 1; sleep 0.25; done; touch {done}",
        started = owned_started.display(),
        w = workload.display(),
        copy = copy.display(),
        nml = nonmember_ledger.display(),
        module = module.display(),
        nms = nonmember_same_ledger.display(),
        done = nonmember_done.display()
    );
    let mut nonmember = Command::new("sh")
        .arg("-c")
        .arg(&nm_script)
        .env("SOFTHSM2_CONF", &conf)
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .spawn()
        .expect("spawn non-member");
    // Owned run: two prearmed grandchildren, ledger-exact (shell-wrapper
    // shape, without the wrapper's settle comment duplication).
    let (ledger1, ledger2) = (dir.path().join("l1"), dir.path().join("l2"));
    let script = format!(
        "touch {started}; {w} {module} {l1} 3; {w} {module} {l2} 3; \
         n=0; while [ ! -e {done} ] && [ $n -lt 1200 ]; do sleep 0.05; n=$((n+1)); done; \
         [ -e {done} ] || exit 4; exec sleep 2",
        started = owned_started.display(),
        w = workload.display(),
        module = module.display(),
        l1 = ledger1.display(),
        l2 = ledger2.display(),
        done = nonmember_done.display()
    );
    let mut args = run_prefix(&module, &out);
    args.extend(["sh".to_string(), "-c".to_string(), script]);
    let mut capture = spawn_run(&args, &conf);
    let status = capture.wait_expect("run");
    assert!(
        status.success(),
        "run exits with the shell's status (4: the non-member never finished inside the capture)"
    );
    assert!(
        nonmember_done.is_file(),
        "the non-member finished while the owned capture still ran"
    );
    // Reap the non-member (bounded): it must have run to make this cell
    // non-vacuous.
    let deadline = Instant::now() + TIMEOUT;
    loop {
        if let Some(nm_status) = nonmember.try_wait().expect("try_wait non-member") {
            assert!(
                nm_status.success(),
                "the non-member workload exits 0 (it opened the copy)"
            );
            break;
        }
        assert!(
            Instant::now() < deadline,
            "the non-member would not exit within {}s",
            TIMEOUT.as_secs()
        );
        std::thread::sleep(Duration::from_millis(50));
    }
    assert!(
        nonmember_done.is_file(),
        "the non-member loop completed (its file was opened during the run)"
    );
    let nm_ledger = read_ledger_file(&nonmember_ledger);
    assert!(
        nm_ledger.values().sum::<u64>() > 0,
        "the non-member made calls through its copy: {nm_ledger:?}"
    );
    // Same-inode arm: the non-member also called through the owned
    // module itself (non-vacuous: its ledger is non-empty), so the
    // owned-exact assertion below covers the shared-inode BPF filter
    // path — any leaked hit would break exactness.
    let nm_same_ledger = read_ledger_file(&nonmember_same_ledger);
    assert!(
        nm_same_ledger.values().sum::<u64>() > 0,
        "the non-member made calls through the shared inode: {nm_same_ledger:?}"
    );
    // Owned calls land exact; the copy never appears.
    let profile = read_profile(&out);
    let want = sum_ledgers(&[ledger1, ledger2]);
    let sha = record_sha256(&profile, &module);
    assert_exact_counts(&function_calls(&profile, &sha), &want);
    let modules = profile
        .get("evidence")
        .and_then(|evidence| evidence.get("discovery"))
        .and_then(|discovery| discovery.as_array())
        .expect("evidence.discovery");
    let copy_str = copy.to_str().expect("utf8 copy path");
    assert!(
        modules
            .iter()
            .all(|record| { record.get("path").and_then(|p| p.as_str()) != Some(copy_str) }),
        "the non-member's file is never staged: {:?}",
        modules
            .iter()
            .filter_map(|record| record.get("path"))
            .collect::<Vec<_>>()
    );
    // Prearmed owned run stages nothing learned (and certainly not the copy).
    let evidence = profile.get("evidence").expect("evidence");
    let learned = evidence
        .get("learned_staged_files")
        .and_then(|learned| learned.as_u64())
        .expect("learned_staged_files");
    assert_eq!(
        learned, 0,
        "a prearmed run stages no learned files: {profile}"
    );
}

/// Many children: 32 sequential grandchildren through one shell loop
/// land ledger-exact in one profile, with one descendant gap each:
/// every grandchild retires between admission passes.
#[test]
#[ignore = "privileged: run-tree many-children cell (root BPF capture, runtime SoftHSM workload + token)"]
fn privileged_run_tree_many_children_land_exact() {
    const CHILDREN: u32 = 32;
    let dir = tempfile::tempdir().expect("cell dir");
    let module = softhsm_path();
    let conf = init_token(dir.path());
    let workload = build_c(dir.path(), "rt-workload", WORKLOAD_C);
    open_cell_dir(dir.path());
    let (_outdir, out) = out_dir();
    let mut ledgers = Vec::new();
    let mut script = String::new();
    for i in 0..CHILDREN {
        let ledger = dir.path().join(format!("l{i}"));
        script.push_str(&format!(
            "{} {} {} 1; ",
            workload.display(),
            module.display(),
            ledger.display()
        ));
        ledgers.push(ledger);
    }
    // Drain settle (see the shell-wrapper cell): two seconds between the
    // last grandchild and loop end, same PID via `exec`.
    script.push_str("exec sleep 2");
    let mut args = run_prefix(&module, &out);
    args.extend(["sh".to_string(), "-c".to_string(), script]);
    let mut capture = spawn_run(&args, &conf);
    let status = capture.wait_expect("run");
    assert!(status.success(), "run exits with the shell's status");
    let profile = read_profile(&out);
    assert_honest_tree_gaps(&profile, 32);
    let want = sum_ledgers(&ledgers);
    let sha = record_sha256(&profile, &module);
    assert_exact_counts(&function_calls(&profile, &sha), &want);
}

/// A minimal dynamically linked sleeper (libc and ld.so only): `rt-sleeper N`
/// sleeps N seconds.
const SLEEPER_C: &str = r#"
#include <stdlib.h>
#include <unistd.h>
int main(int argc, char **argv) {
    unsigned seconds = argc > 1 ? (unsigned)atoi(argv[1]) : 5;
    while (seconds) seconds = sleep(seconds);
    return 0;
}
"#;

/// Member crash: the direct child forks short-lived descendants that each
/// map SoftHSM, issue one call, then die by signal (alternating SIGABRT /
/// SIGSEGV) long before the next discovery drain; the parent reaps all
/// eight, sleeps through several drains and exits 0. The capture must survive
/// every crash (TargetExit, no handback): a member crash is a descendant
/// gap, never a capture failure (v072-capture-handback).
const CRASH_PARENT_C: &str = r#"
#define _POSIX_C_SOURCE 200809L
#include <dlfcn.h>
#include <signal.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/wait.h>
#include <unistd.h>

typedef unsigned long ck_rv_t;
typedef ck_rv_t (*c_initialize_t)(void *);
typedef ck_rv_t (*c_get_info_t)(unsigned char *);

static void run_crashing_child(const char *module, int mode) {
    void *handle = dlopen(module, RTLD_NOW | RTLD_LOCAL);
    if (handle == NULL) {
        fprintf(stderr, "child: dlopen %s: %s\n", module, dlerror());
        _exit(3);
    }
    c_initialize_t c_initialize = (c_initialize_t)dlsym(handle, "C_Initialize");
    c_get_info_t c_get_info = (c_get_info_t)dlsym(handle, "C_GetInfo");
    if (c_initialize == NULL || c_get_info == NULL) {
        fprintf(stderr, "child: missing symbols\n");
        _exit(3);
    }
    if (c_initialize(NULL) != 0) {
        fprintf(stderr, "child: C_Initialize failed\n");
        _exit(3);
    }
    unsigned char info[256];
    memset(info, 0, sizeof info);
    c_get_info(info);
    /* Die inside provider use, before any discovery drain can scan us. */
    if (mode == 0) {
        abort();
    } else {
        volatile char *p = (volatile char *)0;
        *p = 1;
    }
    _exit(3);
}

int main(int argc, char **argv) {
    if (argc != 2) {
        fprintf(stderr, "usage: %s MODULE\n", argv[0]);
        return 2;
    }
    const char *module = argv[1];
    for (int mode = 0; mode < 8; mode++) {
        pid_t pid = fork();
        if (pid < 0) {
            perror("fork");
            return 3;
        }
        if (pid == 0) {
            run_crashing_child(module, mode % 2);
            _exit(3);
        }
        int status = 0;
        if (waitpid(pid, &status, 0) < 0) {
            perror("waitpid");
            return 3;
        }
        if (!WIFSIGNALED(status)) {
            fprintf(stderr, "child %d did not die by signal (status %d)\n", mode, status);
            return 3;
        }
    }
    /* Stay alive through several discovery drains so the loader records
       for every crashed child are processed while the parent runs. */
    sleep(8);
    return 0;
}
"#;

/// Member crash survival: eight descendants map SoftHSM and die by
/// signal (SIGABRT / SIGSEGV alternating) before the next drain while
/// the parent sleeps through several drains and exits 0. The run must
/// exit with the parent's status and seal TargetExit with no handback;
/// the crashes are counted descendant gaps, never a capture failure.
#[test]
#[ignore = "privileged: run-tree member-crash cell (root BPF capture, runtime SoftHSM crash workload + token)"]
fn privileged_run_tree_member_crash_never_ends_capture() {
    let dir = tempfile::tempdir().expect("cell dir");
    let module = softhsm_path();
    let conf = init_token(dir.path());
    let crash = build_c(dir.path(), "rt-crash-parent", CRASH_PARENT_C);
    open_cell_dir(dir.path());
    let (_outdir, out) = out_dir();
    // Unprearmed like the crashing pkcs11-check leg: the run learns the
    // provider file from its own short-lived (here crashing) descendants.
    let mut args = vec![
        "run".to_string(),
        "-o".to_string(),
        out.to_str().expect("utf8 out").to_string(),
        "--".to_string(),
    ];
    args.push(crash.to_str().expect("utf8 fixture").to_string());
    args.push(module.to_str().expect("utf8 module").to_string());
    let mut capture = spawn_run(&args, &conf);
    let status = capture.wait_expect("run");
    assert!(
        status.success(),
        "run exits with the parent's status 0, not a capture failure"
    );
    let profile = read_profile(&out);
    let evidence = profile.get("evidence").expect("evidence");
    assert_eq!(
        evidence.get("child_still_running"),
        Some(&serde_json::Value::from(false)),
        "no handed-back child: {profile}"
    );
    assert!(
        evidence
            .get("handoff_child_pid")
            .is_none_or(|pid| pid.is_null()),
        "no handoff pid: {profile}"
    );
    let loop_end = profile
        .get("evidence")
        .and_then(|evidence| evidence.get("scheduling"))
        .and_then(|scheduling| scheduling.get("phase_mono_ns"))
        .and_then(|phase| phase.get("loop_end_reason"))
        .and_then(|reason| reason.as_str());
    assert_eq!(
        loop_end,
        Some("target_exit"),
        "the loop ends on the parent's exit, not on an error: {profile}"
    );
    // Non-vacuous: the crashes were tracked members (their loader
    // records were processed), so a pass without the fix would have
    // failed above instead of skipping the crashing path.
    let gaps = evidence
        .get("pid_descendant_gaps")
        .and_then(|gaps| gaps.as_u64())
        .expect("pid_descendant_gaps");
    assert!(
        gaps >= 8,
        "all eight crashed children stay counted descendant gaps: {profile}"
    );
    let skipped = evidence
        .get("skipped")
        .and_then(|skipped| skipped.as_array())
        .expect("evidence.skipped");
    assert!(
        skipped.iter().all(|entry| {
            entry
                .get("name")
                .and_then(|name| name.as_str())
                .is_some_and(|name| name != "capture loop")
        }),
        "no capture-loop failure gap: {skipped:?}"
    );
}
