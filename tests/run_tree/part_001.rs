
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

/// Spawns `p11scope run` with stderr inherited (diagnostics stay
/// visible) and returns the guarded capture.
fn spawn_run(args: &[String], conf: &Path) -> GuardedChild {
    spawn_run_to(args, conf, Stdio::null())
}

/// [`spawn_run`] with the short report kept where `stdout` says.
fn spawn_run_to(args: &[String], conf: &Path, stdout: Stdio) -> GuardedChild {
    let child = Command::new(bin())
        .args(args)
        .env("SOFTHSM2_CONF", conf)
        .stdin(Stdio::null())
        .stdout(stdout)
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
            let ledger = parse_ledger(line);
            assert!(
                ledger.values().sum::<u64>() > 0,
                "the workload's ledger names no calls: {line:?}"
            );
            return ledger;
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

/// A run that held every program is COMPLETE unless a stop ended partly
/// (`pause_partial`), which happens on some hosts and runs and not others.
/// The verdict follows that count exactly.
fn assert_verdict_follows_the_stops(profile: &serde_json::Value) {
    let partial = profile
        .get("evidence")
        .and_then(|evidence| evidence.get("pause_partial"))
        .and_then(|count| count.as_u64())
        .unwrap_or_else(|| panic!("no pause_partial: {profile}"));
    let want = if partial > 0 { "PARTIAL" } else { "COMPLETE" };
    assert_eq!(verdict(profile), want, "{profile}");
}

/// With `--pause auto` (the default) every new program is held until its
/// hooks are set: no descendant is missed, no stop is left without its
/// hooks, and no program ran unread.
fn assert_every_program_held(profile: &serde_json::Value) {
    let evidence = profile.get("evidence").expect("evidence");
    for (field, want) in [
        ("pid_descendant_gaps", serde_json::json!(0)),
        ("member_stop_unattached", serde_json::json!(0)),
        (
            "unseen_programs",
            serde_json::json!({
                "alive_at_end": 0,
                "alive_at_end_pids": [],
                "ended_unread": 0,
                "ended_unread_pids": [],
                "not_tracked": 0,
            }),
        ),
    ] {
        assert_eq!(evidence.get(field), Some(&want), "{field}: {profile}");
    }
}

/// The honest run-tree verdict under the default pause policy: PARTIAL,
/// every program held ([`assert_every_program_held`]), zero event loss,
/// the run cgroup scope, a measured zero handed back, and no run-scope
/// refusal (no `run process tree` gap entry).
fn assert_honest_tree(profile: &serde_json::Value) {
    assert_eq!(verdict(profile), "PARTIAL", "{profile}");
    assert_every_program_held(profile);
    let evidence = profile.get("evidence").expect("evidence");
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
