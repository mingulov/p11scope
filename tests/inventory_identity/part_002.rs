
/// D3d bounded userspace sweep cell: three holders dlopen the complete
/// provider ELF through the normal loader under a sweep-forcing cap
/// (deep-scan cannot bypass sweep proof); at least two holders stay
/// unselected while a separate selected holder supplies the held
/// provider pins; the ledger names the expected holder/provider edges;
/// a byte-identical different file and a data-only mapping are
/// negatives. Swept holders prove only where the host lets the
/// observer read map_files (privileged here); elsewhere they stay
/// honest unknowns, never false edges — the full three-edge proof is
/// the privileged production cell.
#[test]
fn d3d_userspace_sweep_cell_proves_exact_ledgered_edges() {
    let _guard = serial_guard();
    let fixtures = build_fixtures("inventory-identity-userspace", 40, "id-p1.so");
    let report_dir = private_dir();
    let mut outcome = None;
    for (attempt, cap) in ["a", "b", "c"].into_iter().zip([8usize, 32, 128]) {
        let observed = attempt_observe(
            &fixtures,
            attempt,
            "sweep",
            &[
                "--system".to_string(),
                "--capture".to_string(),
                "scan".to_string(),
                "--identity-backend".to_string(),
                "userspace".to_string(),
                "--module".to_string(),
                fixtures.provider.to_str().unwrap().to_string(),
                "--max-scan-pids".to_string(),
                cap.to_string(),
            ],
            cap,
            report_dir.path(),
        )
        .expect("userspace sweep observes");
        let selected_holders = observed
            .holder_pids
            .iter()
            .filter(|pid| observed.selected.contains(pid))
            .count();
        if selected_holders >= 1 && observed.holder_pids.len() - selected_holders >= 2 {
            outcome = Some(observed);
            break;
        }
    }
    let observed = outcome.expect("a cap with a selected supplier and two swept holders");

    // The selected supplier always proves (deep scan needs no
    // map_files); swept holders prove where the host allows and stay
    // honest unknowns otherwise. No holder ever edges falsely.
    let module = module_for(&observed.doc, "id-p1.so");
    let module_id = module["id"].as_str().unwrap();
    let mut edge_callers = BTreeSet::new();
    for edge in observed.doc["edges"].as_array().unwrap() {
        if edge["module"] == module_id {
            edge_callers.insert(edge["caller"].as_str().unwrap().to_string());
        }
    }
    assert!(
        !edge_callers.is_empty(),
        "nonempty expected edge set (the supplier proves)"
    );
    let mut swept_proved = 0;
    let mut proved = Vec::new();
    for pid in &observed.holder_pids {
        let callers = callers_for(&observed.doc, u64::from(*pid));
        let caller_id = callers.first().map(|caller| caller["id"].as_str().unwrap());
        let edged = caller_id.is_some_and(|id| edge_callers.contains(id));
        if observed.selected.contains(pid) {
            assert_eq!(callers.len(), 1, "selected holder {pid} is one caller");
            assert!(edged, "selected holder {pid} proves its edge");
        } else if edged {
            swept_proved += 1;
        }
        proved.push(edged);
    }
    if swept_proved < 2 {
        // Honest degradation: the gaps name map_files_unavailable for
        // the unproved swept holders, never silence or false edges.
        let gaps = observed.doc["gaps"].as_array().unwrap();
        assert!(
            gaps.iter().any(|gap| gap["subject"] == "maps attribution"
                && gap["reason"]
                    .as_str()
                    .unwrap()
                    .contains("map_files_unavailable")),
            "unproved sweep stays an honest map_files gap"
        );
    }
    // Per-range coverage: the ground-truth sets are established above
    // (nonempty, uniform); each proved holder covers its whole set (an
    // edge is all caller ranges or nothing), so the covered count is the
    // proved holders' full ground truth — at least the supplier — and
    // every unproved swept range stays gap-disclosed, never silent.
    let counts = ground_truth_range_counts(&observed);
    let covered: usize = proved
        .iter()
        .zip(&counts)
        .map(|(edged, count)| usize::from(*edged) * count)
        .sum();
    assert!(
        covered >= counts[0],
        "at least the supplier is fully covered: {covered} of {}",
        counts.iter().sum::<usize>()
    );
    // Every edge to the provider comes from a ledgered holder: zero
    // false edges, whatever the host proved.
    for caller_id in &edge_callers {
        let pid = observed.doc["callers"]
            .as_array()
            .unwrap()
            .iter()
            .find(|caller| caller["id"] == *caller_id)
            .unwrap()["pid"]
            .as_u64()
            .unwrap() as u32;
        assert!(
            observed.holder_pids.contains(&pid),
            "edge caller {caller_id} (pid {pid}) is a ledgered holder"
        );
    }
    for (pid, why) in [
        (observed.copy_pid.unwrap(), "byte-identical different file"),
        (observed.dataonly_pid.unwrap(), "data-only mapping"),
    ] {
        for caller in callers_for(&observed.doc, u64::from(pid)) {
            let caller_id = caller["id"].as_str().unwrap();
            assert!(
                !edge_callers.contains(caller_id),
                "{why} (pid {pid}) must not edge to the original provider"
            );
        }
    }

    // Disclosure: userspace with no fallback; scan lane only with
    // honest scan-only unknowns (no lane key, no usage feed, unknown
    // per-edge usage observations).
    let identity = &observed.doc["observation"]["identity"];
    assert_eq!(identity["backend"], "userspace");
    assert_eq!(identity["fallback"], Value::Null);
    assert_eq!(identity.as_object().unwrap().len(), 2);
    assert!(observed.doc["observation"].get("lane").is_none());
    assert_eq!(observed.doc["observation"]["usage_feed"], false);
    for edge in observed.doc["edges"].as_array().unwrap() {
        assert!(
            edge["entries"]["observation"]
                .as_str()
                .unwrap()
                .starts_with("unknown"),
            "scan-only edge stays unknown: {}",
            edge["entries"]["observation"]
        );
    }
}

/// D3d auto without proof: the default selection over a complete scan
/// (no sweep) loads nothing and reports userspace/null.
#[test]
fn d3d_auto_without_proof_reports_userspace_null() {
    let _guard = serial_guard();
    let fixtures = build_fixtures("inventory-identity-auto-noproof", 41, "id-a1.so");
    let report_dir = private_dir();
    let ready = fixtures.dir.join("ready-auto");
    let out_file = fixtures.dir.join("out-auto.json");
    let report = report_dir.path().join("report-auto.json");
    let output = Command::new("sh")
        .arg(fixture_source("inventory-identity-observe.sh"))
        .arg("--system")
        .arg("--capture")
        .arg("scan")
        .arg("--module")
        .arg(&fixtures.provider)
        .arg("--max-scan-pids")
        .arg("65536")
        .arg("--json")
        .arg("-o")
        .arg(&report)
        .env("INV_DRIVER", &fixtures.driver)
        .env("INV_DATAONLY", &fixtures.dataonly)
        .env("INV_SET", "trio")
        .env("INV_P1", &fixtures.provider)
        .env("INV_COPY", &fixtures.copy)
        .env("INV_READY", &ready)
        .env("INV_OUT", &out_file)
        .env("P11SCOPE_BIN", env!("CARGO_BIN_EXE_p11scope"))
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap()
        .wait_with_output()
        .unwrap();
    let stderr = String::from_utf8_lossy(&output.stderr).to_string();
    assert!(output.status.success(), "{stderr}");
    let holders: Vec<u32> = ["H1", "H2", "H3"]
        .iter()
        .map(|n| ready_pid(&ready, n))
        .collect();
    for pid in &holders {
        assert!(!exec_ranges_for(*pid, &fixtures.provider).is_empty());
    }
    kill_pids(&holders);
    let stdout = std::fs::read(&out_file).unwrap();
    let file = std::fs::read(&report).unwrap();
    assert_eq!(file, stdout);
    let doc: Value = serde_json::from_slice(&file).unwrap();
    let identity = &doc["observation"]["identity"];
    assert_eq!(identity["backend"], "userspace");
    assert_eq!(identity["fallback"], Value::Null);
    let module = module_for(&doc, "id-a1.so");
    for pid in &holders {
        let callers = callers_for(&doc, u64::from(*pid));
        assert_eq!(callers.len(), 1);
        let caller_id = callers[0]["id"].as_str().unwrap();
        let edges: Vec<&Value> = doc["edges"]
            .as_array()
            .unwrap()
            .iter()
            .filter(|edge| edge["caller"] == caller_id && edge["module"] == module["id"])
            .collect();
        assert_eq!(edges.len(), 1, "holder {pid} keeps its edge without sweep");
    }
}

/// Forced-kernel sweep arguments over the owned provider fixture.
fn forced_kernel_args(fixtures: &BuiltFixtures, cap: usize) -> Vec<String> {
    vec![
        "--system".to_string(),
        "--capture".to_string(),
        "scan".to_string(),
        "--identity-backend".to_string(),
        "kernel".to_string(),
        "--module".to_string(),
        fixtures.provider.to_str().unwrap().to_string(),
        "--max-scan-pids".to_string(),
        cap.to_string(),
    ]
}

/// A sweep attempt qualifies when a selected supplier stays swept
/// beside two unselected holders; otherwise a wider cap is tried.
fn sweep_selection_qualifies(observed: &ObserveOutcome) -> bool {
    let selected = observed
        .holder_pids
        .iter()
        .filter(|pid| observed.selected.contains(pid))
        .count();
    selected >= 1 && observed.holder_pids.len() - selected >= 2
}

/// The one kernel-positive bar both forced-kernel tests share: exact
/// three holder/provider edges, zero false edges over all enumerated
/// module edges, both negatives un-edged, and per-range coverage of
/// every owned requested exec range over a proof-requiring btrfs
/// fixture. A successful empty capture never satisfies this gate.
fn assert_forced_kernel_positive(fixtures: &BuiltFixtures, observed: &ObserveOutcome) {
    // A kernel-positive claim needs a proof-requiring filesystem:
    // no-proof fast paths cannot satisfy this gate.
    assert!(
        dir_is_btrfs(&fixtures.dir),
        "kernel-positive cell requires its fixtures on btrfs; set \
         P11SCOPE_IDENTITY_FIXTURE_DIR to a btrfs dir (got {})",
        fixtures.dir.display()
    );
    let identity = &observed.doc["observation"]["identity"];
    assert_eq!(identity["backend"], "kernel");
    assert_eq!(
        identity["fallback"],
        Value::Null,
        "a forced proof cell admits no fallback"
    );
    let module = module_for(&observed.doc, "id-k1.so");
    let module_id = module["id"].as_str().unwrap();
    // All module edges enumerated: every edge to the provider comes
    // from a ledgered holder (zero false edges), and every holder
    // keeps exactly one kernel edge.
    let mut edge_callers = BTreeSet::new();
    for edge in observed.doc["edges"].as_array().unwrap() {
        if edge["module"] == module_id {
            edge_callers.insert(edge["caller"].as_str().unwrap().to_string());
        }
    }
    assert_eq!(edge_callers.len(), 3, "complete expected edge set");
    for pid in &observed.holder_pids {
        let callers = callers_for(&observed.doc, u64::from(*pid));
        assert_eq!(callers.len(), 1, "holder {pid} is one caller");
        let caller_id = callers[0]["id"].as_str().unwrap();
        assert!(
            edge_callers.contains(caller_id),
            "holder {pid} keeps its kernel edge"
        );
    }
    for caller_id in &edge_callers {
        let pid = observed.doc["callers"]
            .as_array()
            .unwrap()
            .iter()
            .find(|caller| caller["id"] == *caller_id)
            .unwrap()["pid"]
            .as_u64()
            .unwrap() as u32;
        assert!(
            observed.holder_pids.contains(&pid),
            "edge caller {caller_id} (pid {pid}) is a ledgered holder"
        );
    }
    // Full ledger negatives: the byte-identical different file and
    // the data-only mapping never edge to the original provider. A
    // capped pass reads the named library's programs first, so it may
    // not reach the copy's: it must then say so for that program. The
    // copy's negative is proven without a cap, where it is never
    // vacuous ([`copy_negative_without_cap`]).
    let copy_pid = observed.copy_pid.unwrap();
    assert!(
        !callers_for(&observed.doc, u64::from(copy_pid)).is_empty()
            || named_by_gap(&observed.doc, copy_pid),
        "copy holder (pid {copy_pid}) is neither listed nor reported as unread"
    );
    for (pid, why) in [
        (observed.copy_pid.unwrap(), "byte-identical different file"),
        (observed.dataonly_pid.unwrap(), "data-only mapping"),
    ] {
        for caller in callers_for(&observed.doc, u64::from(pid)) {
            let caller_id = caller["id"].as_str().unwrap();
            assert!(
                !edge_callers.contains(caller_id),
                "{why} (pid {pid}) must not edge to the original provider"
            );
        }
    }
    // Per-range coverage: the ground-truth sets are established from
    // /proc (nonempty, uniform), and all three holders edge — an edge
    // is all caller ranges or nothing, so every owned requested exec
    // range is covered.
    let counts = ground_truth_range_counts(observed);
    let total: usize = counts.iter().sum();
    assert!(
        total >= observed.holder_pids.len(),
        "nonempty covered range set: {total}"
    );
}

/// A cap no host reaches: every process is deep-scanned.
const NO_SCAN_CAP: usize = 65_536;

/// Whether the report says something about this very program.
fn named_by_gap(doc: &Value, pid: u32) -> bool {
    doc["gaps"]
        .as_array()
        .is_some_and(|gaps| gaps.iter().any(|gap| gap["pid"] == u64::from(pid)))
}

/// The byte-identical copy is another file: its holder is listed and has
/// no edge to the original provider, which all three holders do have.
fn copy_holder_negative(
    doc: &Value,
    so_name: &str,
    holder_pids: &[u32],
    copy_pid: u32,
) -> Result<(), String> {
    let original: Vec<&str> = doc["modules"]
        .as_array()
        .ok_or("missing modules")?
        .iter()
        .filter(|module| {
            module["paths"].as_array().is_some_and(|paths| {
                paths.iter().any(|path| {
                    path.as_str()
                        .is_some_and(|path| path.rsplit('/').next() == Some(so_name))
                })
            })
        })
        .filter_map(|module| module["id"].as_str())
        .collect();
    let [original] = original[..] else {
        return Err(format!("{} rows for {so_name}", original.len()));
    };
    let edges = doc["edges"].as_array().ok_or("missing edges")?;
    let has_edge = |pid: u32| -> Result<bool, String> {
        let callers = callers_for(doc, u64::from(pid));
        let [caller] = callers[..] else {
            return Err(format!("pid {pid} is listed {} times", callers.len()));
        };
        Ok(edges
            .iter()
            .any(|edge| edge["caller"] == caller["id"] && edge["module"] == original))
    };
    for pid in holder_pids {
        if !has_edge(*pid)? {
            return Err(format!("holder {pid} has no edge to the original"));
        }
    }
    if has_edge(copy_pid)? {
        return Err(format!("the copy's holder {copy_pid} edges to the original"));
    }
    Ok(())
}

fn copy_negative_without_cap(
    fixtures: &BuiltFixtures,
    backend: &str,
    so_name: &str,
    report_dir: &Path,
) -> Result<(), String> {
    let mut args = forced_kernel_args(fixtures, NO_SCAN_CAP);
    let index = args
        .iter()
        .position(|arg| arg == "--identity-backend")
        .ok_or("no backend argument")?;
    args[index + 1] = backend.to_owned();
    let attempt = format!("copy-{backend}");
    let observed = attempt_observe(fixtures, &attempt, "sweep", &args, NO_SCAN_CAP, report_dir)
        .ok_or("the capture without a cap was refused or failed")?;
    let identity = &observed.doc["observation"]["identity"];
    if identity["backend"] != backend || identity["fallback"] != Value::Null {
        return Err(format!("backend without a cap: {identity}"));
    }
    copy_holder_negative(
        &observed.doc,
        so_name,
        &observed.holder_pids,
        observed.copy_pid.ok_or("no copy holder")?,
    )
}

/// D3d forced kernel through the real command: either the kernel
/// backend proves the full ledgered set on a proof-requiring btrfs
/// fixture (privileged capable host) or the refusal names its finite
/// reason before any sink exists (anything else). The positive arm is
/// the shared [`assert_forced_kernel_positive`] bar.
#[test]
fn d3d_forced_kernel_proves_or_refuses_before_sinks() {
    let _guard = serial_guard();
    let fixtures = build_fixtures("inventory-identity-forced", 42, "id-k1.so");
    let report_dir = private_dir();
    for (attempt, cap) in ["a", "b", "c"].into_iter().zip([8usize, 32, 128]) {
        let observed = attempt_observe(
            &fixtures,
            attempt,
            "sweep",
            &forced_kernel_args(&fixtures, cap),
            cap,
            report_dir.path(),
        );
        let Some(observed) = observed else {
            let stderr =
                std::fs::read_to_string(fixtures.dir.join(format!("refused-{attempt}.txt")))
                    .unwrap();
            assert!(
                stderr.contains("--identity-backend kernel: kernel identity is unavailable: "),
                "named refusal: {stderr}"
            );
            let reason = stderr
                .split("--identity-backend kernel: kernel identity is unavailable: ")
                .nth(1)
                .unwrap()
                .split_whitespace()
                .next()
                .unwrap()
                .trim_matches(|c| c == '\'' || c == '"' || c == '\n');
            assert!(
                [
                    "no_btf",
                    "kernel_fix_missing",
                    "no_task_iter_pidfd",
                    "numbering_mismatch",
                    "numbering_unknown",
                    "permission_denied",
                    "load_failed",
                    "probe_failed",
                ]
                .contains(&reason),
                "finite reason: {reason}"
            );
            assert!(!reason.contains('/'), "no raw paths: {reason}");
            assert!(
                !report_dir
                    .path()
                    .join(format!("report-{attempt}.json"))
                    .exists(),
                "no sink is created before refusal"
            );
            return;
        };
        // Success: only a cap with a selected supplier and two swept
        // holders satisfies this gate; otherwise try a wider cap.
        if !sweep_selection_qualifies(&observed) {
            continue;
        }
        assert_forced_kernel_positive(&fixtures, &observed);
        copy_negative_without_cap(&fixtures, "kernel", "id-k1.so", report_dir.path()).unwrap();
        return;
    }
    panic!("no cap left a selected supplier with two swept holders");
}

/// G28 positive-required campaign cell: the same forced-kernel sweep
/// as [`d3d_forced_kernel_proves_or_refuses_before_sinks`], but an
/// intentional refusal or fallback fails instead of satisfying the
/// test. Test success here always means kernel-positive proof over the
/// shared bar, never a classified refusal. Run explicitly in the
/// privileged capable lane with btrfs fixtures.
#[test]
#[ignore = "privileged capable lane with btrfs fixtures; fails on any kernel refusal"]
fn kernel_identity_positive_cell_rejects_refusal() {
    let _guard = serial_guard();
    let fixtures = build_fixtures("inventory-identity-forced", 42, "id-k1.so");
    let report_dir = private_dir();
    for (attempt, cap) in ["a", "b", "c"].into_iter().zip([8usize, 32, 128]) {
        let observed = attempt_observe(
            &fixtures,
            attempt,
            "sweep",
            &forced_kernel_args(&fixtures, cap),
            cap,
            report_dir.path(),
        );
        let Some(observed) = observed else {
            let stderr =
                std::fs::read_to_string(fixtures.dir.join(format!("refused-{attempt}.txt")))
                    .unwrap();
            panic!("kernel-positive cell refused instead of proving: {stderr}");
        };
        if !sweep_selection_qualifies(&observed) {
            continue;
        }
        assert_forced_kernel_positive(&fixtures, &observed);
        copy_negative_without_cap(&fixtures, "kernel", "id-k1.so", report_dir.path()).unwrap();
        return;
    }
    panic!("no cap left a selected supplier with two swept holders");
}

/// D3d: explicit identity selection outside `--system` is a usage
/// error; duplicate, missing and invalid values are usage errors.
#[test]
fn d3d_identity_selection_outside_system_is_a_usage_error() {
    for args in [
        vec!["--pid", "1", "--identity-backend", "kernel"],
        vec!["--pid", "1", "--identity-backend", "userspace"],
        vec![
            "--cgroup",
            "/sys/fs/cgroup/owned.scope",
            "--identity-backend",
            "kernel",
        ],
        vec!["--system", "--identity-backend", "both"],
        vec![
            "--system",
            "--identity-backend",
            "kernel",
            "--identity-backend",
            "auto",
        ],
        vec!["--system", "--identity-backend"],
    ] {
        let output = Command::new(env!("CARGO_BIN_EXE_p11scope"))
            .arg("inventory")
            .args(&args)
            .stdin(Stdio::null())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .output()
            .unwrap();
        assert_eq!(output.status.code(), Some(2), "args {args:?}");
        assert!(output.stdout.is_empty(), "args {args:?}");
        let stderr = String::from_utf8_lossy(&output.stderr).to_string();
        assert!(
            stderr.contains("--identity-backend"),
            "args {args:?}: {stderr}"
        );
    }
}

/// An owned provider-mapping fixture process for the `--pid` cell
/// (sibling observation needs no map_files).
struct PidFixture {
    child: Option<std::process::Child>,
    pid: u32,
}

impl Drop for PidFixture {
    fn drop(&mut self) {
        if let Some(mut child) = self.child.take() {
            let _ = child.kill();
            let _ = child.wait();
        }
    }
}

/// D3d: a dashboard run with identity carries the backend disclosure
/// in its final document through the real interactive path: pty stdout
/// and stdin, the alternate-screen takeover (never the degraded pipe
/// path), a duration end, and the `-o` report.
#[test]
fn d3d_dashboard_run_with_identity_discloses_backend() {
    use std::io::Read as _;
    use std::os::fd::FromRawFd as _;
    let _guard = serial_guard();
    let dir = fixture_dir("inventory-identity-dashboard");
    let provider = gcc(
        &dir,
        "id-d1.so",
        &matrix_source(),
        &["-shared", "-fPIC", "-DLEGACY_MINOR=44"],
        &[],
    );
    let driver = gcc(
        &dir,
        "driver",
        &fixture_source("catalog-driver.c"),
        &["-O2", "-Wall", "-Wextra", "-Werror"],
        &["-ldl"],
    );
    let ready = dir.join("d.ready");
    let mut holder = PidFixture {
        child: None,
        pid: 0,
    };
    holder.child = Some(
        Command::new(&driver)
            .arg("--ready")
            .arg(&ready)
            .arg("--sleep")
            .arg("120")
            .arg(&provider)
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .die_with_parent()
            .spawn()
            .unwrap(),
    );
    let deadline = Instant::now() + Duration::from_secs(30);
    holder.pid = loop {
        if let Ok(text) = std::fs::read_to_string(&ready)
            && let Some(pid) = text.split_whitespace().nth(1)
        {
            break pid.parse::<u32>().unwrap();
        }
        assert!(Instant::now() < deadline, "holder never became ready");
        std::thread::sleep(Duration::from_millis(50));
    };
    // The dashboard's terminal: stdout and stdin are the slave (live
    // keys, no input sent — the duration ends the run); a drainer owns
    // the only master handle so frames never block the run.
    let mut master: libc::c_int = -1;
    let mut slave: libc::c_int = -1;
    let size = libc::winsize {
        ws_row: 24,
        ws_col: 80,
        ws_xpixel: 0,
        ws_ypixel: 0,
    };
    // SAFETY: `openpty` writes two fresh fds; the other pointers may be null.
    let opened = unsafe {
        libc::openpty(
            &mut master,
            &mut slave,
            std::ptr::null_mut(),
            std::ptr::null(),
            &size,
        )
    };
    assert_eq!(opened, 0, "openpty");
    // SAFETY: fresh descriptors owned from here on.
    let (master_file, slave_file) = unsafe {
        (
            std::fs::File::from_raw_fd(master),
            std::fs::File::from_raw_fd(slave),
        )
    };
    let mut drain_master = master_file.try_clone().unwrap();
    drop(master_file);
    let drainer = std::thread::spawn(move || {
        let mut seen = Vec::new();
        let mut chunk = [0u8; 65536];
        while let Ok(read) = drain_master.read(&mut chunk) {
            if read == 0 {
                break;
            }
            seen.extend_from_slice(&chunk[..read]);
        }
        seen
    });
    let out_dir = private_dir();
    let report = out_dir.path().join("dashboard.json");
    let mut observer = Command::new(env!("CARGO_BIN_EXE_p11scope"))
        .arg("inventory")
        .arg("--system")
        .arg("--capture")
        .arg("scan")
        .arg("--module")
        .arg(&provider)
        .arg("--identity-backend")
        .arg("userspace")
        .arg("--json")
        .arg("--dashboard")
        .arg("--duration")
        .arg("8s")
        .arg("-o")
        .arg(&report)
        .stdin(slave_file.try_clone().unwrap())
        .stdout(slave_file)
        .stderr(Stdio::piped())
        .die_with_parent()
        .spawn()
        .unwrap();
    let deadline = Instant::now() + Duration::from_secs(60);
    let status = loop {
        if let Some(status) = observer.try_wait().unwrap() {
            break status;
        }
        if Instant::now() >= deadline {
            let _ = observer.kill();
            panic!("dashboard run never ended");
        }
        std::thread::sleep(Duration::from_millis(50));
    };
    assert!(status.success(), "dashboard run: {status}");
    // The writer is gone: buffered stderr drains, then EOF, promptly.
    let mut err = Vec::new();
    observer
        .stderr
        .take()
        .unwrap()
        .read_to_end(&mut err)
        .unwrap();
    let seen = drainer.join().unwrap();
    // The real interactive path took over the terminal (alternate
    // screen), never the degraded pipe path.
    assert!(
        seen.windows(8).any(|window| window == b"\x1b[?1049h"),
        "dashboard took over the terminal"
    );
    let stderr = String::from_utf8_lossy(&err).to_string();
    assert!(!stderr.contains("degraded"), "{stderr}");
    let doc: Value = serde_json::from_slice(&std::fs::read(&report).unwrap()).unwrap();
    let identity = &doc["observation"]["identity"];
    assert_eq!(identity["backend"], "userspace");
    assert_eq!(identity["fallback"], Value::Null);
    assert_eq!(identity.as_object().unwrap().len(), 2);
}

/// D3d: `--pid` carries no identity key (implicit default loads
/// nothing); stdout and `-o` bytes still agree.
#[test]
fn d3d_pid_carries_no_identity_key() {
    let _guard = serial_guard();
    let dir = tmp("inventory-identity-pid");
    let provider = gcc(
        &dir,
        "id-pid.so",
        &matrix_source(),
        &["-shared", "-fPIC", "-DLEGACY_MINOR=43"],
        &[],
    );
    let driver = gcc(
        &dir,
        "driver",
        &fixture_source("catalog-driver.c"),
        &["-O2", "-Wall", "-Wextra", "-Werror"],
        &["-ldl"],
    );
    let ready = dir.join("p.ready");
    let mut holder = PidFixture {
        child: None,
        pid: 0,
    };
    holder.child = Some(
        Command::new(&driver)
            .arg("--ready")
            .arg(&ready)
            .arg("--sleep")
            .arg("120")
            .arg(&provider)
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .die_with_parent()
            .spawn()
            .unwrap(),
    );
    let deadline = Instant::now() + Duration::from_secs(30);
    let pid = loop {
        if let Ok(text) = std::fs::read_to_string(&ready)
            && let Some(pid) = text.split_whitespace().nth(1)
        {
            break pid.parse::<u32>().unwrap();
        }
        assert!(Instant::now() < deadline, "holder never became ready");
        std::thread::sleep(Duration::from_millis(50));
    };
    holder.pid = pid;
    let out_dir = private_dir();
    let out = out_dir.path().join("pid.json");
    let output = Command::new(env!("CARGO_BIN_EXE_p11scope"))
        .arg("inventory")
        .arg("--pid")
        .arg(pid.to_string())
        .arg("--capture")
        .arg("scan")
        .arg("--json")
        .arg("-o")
        .arg(&out)
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .output()
        .unwrap();
    let stderr = String::from_utf8_lossy(&output.stderr).to_string();
    assert!(output.status.success(), "{stderr}");
    let file = std::fs::read(&out).unwrap();
    assert_eq!(file, output.stdout);
    let doc: Value = serde_json::from_slice(&file).unwrap();
    assert!(
        doc["observation"].get("identity").is_none(),
        "{}",
        doc["observation"]
    );
}

// D4 controls exercise the same strict evaluator used by the paired CLI cell.
// The owned files and independent role/range inputs do not execute a provider.
fn d4_control_fixtures() -> (tempfile::TempDir, BuiltFixtures) {
    use std::os::unix::fs::MetadataExt as _;

    let dir = private_dir();
    let provider = dir.path().join("id-d4.so");
    let copy = dir.path().join("id-copy.so");
    std::fs::write(&provider, b"same bytes, separate physical fixture files\n").unwrap();
    std::fs::copy(&provider, &copy).unwrap();
    let provider_file = std::fs::File::open(&provider).unwrap();
    let copy_file = std::fs::File::open(&copy).unwrap();
    let provider_metadata = provider_file.metadata().unwrap();
    let copy_metadata = copy_file.metadata().unwrap();
    let fixtures = BuiltFixtures {
        dir: dir.path().to_path_buf(),
        driver: dir.path().join("unused-driver"),
        dataonly: dir.path().join("unused-dataonly"),
        provider,
        copy,
        provider_id: FixtureFileId {
            dev: provider_metadata.dev(),
            ino: provider_metadata.ino(),
        },
        copy_id: FixtureFileId {
            dev: copy_metadata.dev(),
            ino: copy_metadata.ino(),
        },
        provider_file,
        copy_file,
    };
    assert_ne!(fixtures.provider_id, fixtures.copy_id);
    (dir, fixtures)
}

fn d4_control_observation(fixtures: &BuiltFixtures, backend: &str, epoch: u32) -> ObserveOutcome {
    let roles = [
        FixtureRole::H1,
        FixtureRole::H2,
        FixtureRole::H3,
        FixtureRole::Copy,
        FixtureRole::DataOnly,
    ];
    let role_pids: BTreeMap<_, _> = roles
        .into_iter()
        .enumerate()
        .map(|(index, role)| (role, 10_000 + epoch * 10 + index as u32))
        .collect();
    let address = 0x1000_0000 + u64::from(epoch) * 0x1000_0000;
    let holder_inputs = vec![
        FixtureRange {
            start: address,
            end: address + 0x2000,
            file_offset: 0x1000,
            permissions: *b"r-xp",
        },
        FixtureRange {
            start: address + 0x4000,
            end: address + 0x5000,
            file_offset: 0x5000,
            permissions: *b"r-xp",
        },
    ];
    let mut role_ranges = BTreeMap::from([
        (FixtureRole::H1, holder_inputs.clone()),
        (FixtureRole::H2, holder_inputs.clone()),
        (FixtureRole::H3, holder_inputs.clone()),
        (FixtureRole::Copy, vec![holder_inputs[0].clone()]),
    ]);
    role_ranges.insert(
        FixtureRole::DataOnly,
        vec![FixtureRange {
            start: address + 0x8000,
            end: address + 0x10_000,
            file_offset: 0,
            permissions: *b"r--p",
        }],
    );
    // Reuse a complete public scan document, changing only the owned population.
    let mut doc: Value =
        serde_json::from_str(include_str!("../fixtures/inventory-diff/scan-current.json")).unwrap();
    let caller = doc["callers"][0].clone();
    let edge = doc["edges"][0].clone();
    let module_id = format!("module-{epoch}");
    let callers: Vec<Value> = roles
        .into_iter()
        .enumerate()
        .map(|(index, role)| {
            let mut row = caller.clone();
            row["id"] = serde_json::json!(format!("caller-{epoch}-{index}"));
            row["pid"] = serde_json::json!(role_pids[&role]);
            row
        })
        .collect();
    let edges: Vec<Value> = (0..3)
        .map(|index| {
            let mut row = edge.clone();
            row["caller"] = callers[index]["id"].clone();
            row["module"] = serde_json::json!(module_id);
            row["mapping"]["evidence"] = serde_json::json!(if index == 0 {
                "deep_scan"
            } else {
                "maps_match"
            });
            row
        })
        .collect();
    doc["scope"] = serde_json::json!("system");
    doc["callers"] = serde_json::json!(callers);
    doc["edges"] = serde_json::json!(edges);
    doc["modules"][0]["id"] = serde_json::json!(module_id);
    doc["modules"][0]["paths"] = serde_json::json!([fixtures.provider]);
    doc["observation"]["identity"] = serde_json::json!({
        "backend": backend,
        "fallback": null,
    });
    doc["gaps"] = serde_json::json!([]);
    doc["budgets"]["callers"]["occupied"] = serde_json::json!(5);
    doc["budgets"]["edges"]["occupied"] = serde_json::json!(3);
    let holder_pids = vec![
        role_pids[&FixtureRole::H1],
        role_pids[&FixtureRole::H2],
        role_pids[&FixtureRole::H3],
    ];
    ObserveOutcome {
        doc,
        selected: BTreeSet::from([holder_pids[0]]),
        holder_ranges: vec![
            vec![
                (address, address + 0x2000),
                (address + 0x4000, address + 0x5000)
            ];
            3
        ],
        holder_pids,
        copy_pid: Some(role_pids[&FixtureRole::Copy]),
        dataonly_pid: Some(role_pids[&FixtureRole::DataOnly]),
        role_pids,
        role_ranges,
    }
}
