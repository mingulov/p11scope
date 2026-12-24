
const DEMOTION_PREBUILT_FILES: [&str; 4] = [
    "libdemotion-common.so",
    "provider-A.so",
    "provider-B.so",
    "workload",
];

/// Explicit test-only opt-in. A bad payload refuses; it never falls back to a
/// local build on a host whose selected test route requires prebuilt inputs.
fn copy_demotion_prebuilt(source: &Path, destination: &Path) -> Result<()> {
    use std::os::unix::fs::PermissionsExt;
    ensure!(
        source.is_absolute(),
        "prebuilt demotion directory must be absolute"
    );
    let mut inputs = Vec::new();
    for name in DEMOTION_PREBUILT_FILES {
        let path = source.join(name);
        let metadata = std::fs::symlink_metadata(&path)
            .with_context(|| format!("reading prebuilt demotion input {}", path.display()))?;
        ensure!(
            metadata.file_type().is_file(),
            "prebuilt demotion input must be a regular nonsymlink file: {}",
            path.display()
        );
        ensure!(
            name != "workload" || metadata.permissions().mode() & 0o111 != 0,
            "prebuilt demotion workload must be executable"
        );
        inputs.push((path, name, metadata.permissions()));
    }
    // Validate all four before making the test's private execution copies.
    for (path, name, permissions) in inputs {
        let target = destination.join(name);
        std::fs::copy(&path, &target)
            .with_context(|| format!("copying prebuilt demotion input {}", path.display()))?;
        std::fs::set_permissions(target, permissions)?;
    }
    Ok(())
}

#[test]
fn demotion_prebuilt_copies_exact_inputs_and_executable_permissions() -> Result<()> {
    use std::os::unix::fs::PermissionsExt;
    let source = tempfile::tempdir()?;
    let destination = tempfile::tempdir()?;
    for name in DEMOTION_PREBUILT_FILES {
        let path = source.path().join(name);
        std::fs::write(&path, name.as_bytes())?;
        let mode = if name == "workload" { 0o750 } else { 0o640 };
        std::fs::set_permissions(path, std::fs::Permissions::from_mode(mode))?;
    }
    copy_demotion_prebuilt(source.path(), destination.path())?;
    for name in DEMOTION_PREBUILT_FILES {
        let path = destination.path().join(name);
        ensure!(std::fs::read(&path)? == name.as_bytes());
        let mode = if name == "workload" { 0o750 } else { 0o640 };
        ensure!(std::fs::metadata(path)?.permissions().mode() & 0o777 == mode);
    }
    Ok(())
}

#[test]
fn demotion_prebuilt_refuses_relative_missing_symlink_and_nonregular_inputs() -> Result<()> {
    use std::os::unix::fs::{PermissionsExt, symlink};
    let source = tempfile::tempdir()?;
    let destination = tempfile::tempdir()?;
    ensure!(copy_demotion_prebuilt(Path::new("relative"), destination.path()).is_err());
    ensure!(copy_demotion_prebuilt(source.path(), destination.path()).is_err());
    for name in DEMOTION_PREBUILT_FILES {
        std::fs::write(source.path().join(name), name)?;
    }
    ensure!(copy_demotion_prebuilt(source.path(), destination.path()).is_err());
    let workload = source.path().join("workload");
    std::fs::set_permissions(&workload, std::fs::Permissions::from_mode(0o750))?;
    let provider = source.path().join("provider-A.so");
    std::fs::remove_file(&provider)?;
    symlink(source.path().join("provider-B.so"), &provider)?;
    ensure!(copy_demotion_prebuilt(source.path(), destination.path()).is_err());
    std::fs::remove_file(&provider)?;
    std::fs::create_dir(&provider)?;
    ensure!(copy_demotion_prebuilt(source.path(), destination.path()).is_err());
    ensure!(std::fs::read_dir(destination.path())?.next().is_none());
    Ok(())
}

impl DemotionWorkload {
    fn spawn() -> Result<Self> {
        use std::os::unix::fs::OpenOptionsExt;
        let dir = tempfile::tempdir()?;
        if let Some(prebuilt) = std::env::var_os("P11SCOPE_DEMOTION_PREBUILT_DIR") {
            copy_demotion_prebuilt(Path::new(&prebuilt), dir.path())?;
        } else {
            let source = Path::new(env!("CARGO_MANIFEST_DIR"))
                .join("tests/fixtures/public-cli/demotion-ledger.c");
            for (name, mode) in [
                ("libdemotion-common.so", Some("DEMOTION_COMMON")),
                ("provider-A.so", Some("DEMOTION_PROVIDER_A")),
                ("provider-B.so", Some("DEMOTION_PROVIDER_B")),
                ("workload", None),
            ] {
                let mut command = Command::new("cc");
                command.args(["-std=c11", "-O2", "-Wall", "-Wextra", "-Werror"]);
                if let Some(mode) = mode {
                    command.args(["-shared", "-fPIC"]).arg(format!("-D{mode}"));
                } else {
                    command.arg("-DDEMOTION_PHASED_LEDGER");
                }
                command.arg(&source).arg("-o").arg(dir.path().join(name));
                if mode.is_some_and(|mode| mode != "DEMOTION_COMMON") {
                    command.arg("-L").arg(dir.path()).args([
                        "-ldemotion-common",
                        "-Wl,-rpath,$ORIGIN",
                        "-Wl,-z,defs",
                    ]);
                } else if mode.is_none() {
                    command.arg("-ldl");
                }
                ensure!(command.status()?.success(), "building {name} failed");
            }
        }
        let fifo = dir.path().join("control");
        ensure!(
            Command::new("mkfifo")
                .arg("-m")
                .arg("600")
                .arg(&fifo)
                .status()?
                .success(),
            "creating the owned control FIFO failed"
        );
        let out = dir.path().join("workload.out");
        let child = Command::new(dir.path().join("workload"))
            .args([
                dir.path().join("provider-A.so"),
                dir.path().join("provider-B.so"),
                dir.path().join("libdemotion-common.so"),
                fifo.clone(),
                dir.path().join("calls.jsonl"),
            ])
            .args(["0123456789abcdef0123456789abcdef", "110000"])
            .stdin(Stdio::null())
            .stdout(std::fs::File::create(&out)?)
            .stderr(std::fs::File::create(dir.path().join("workload.err"))?)
            .die_with_parent()
            .spawn()?;
        let process = LedgerProcess { child, out };
        process.wait_for("{\"event\":\"prepared\"", Duration::from_secs(5))?;
        let control = std::fs::OpenOptions::new()
            .write(true)
            .custom_flags(libc::O_NONBLOCK | libc::O_CLOEXEC)
            .open(fifo)?;
        Ok(Self {
            dir,
            process,
            control,
        })
    }

    fn command(&self, command: &str, acknowledgement: &str) -> Result<()> {
        writeln!(&self.control, "{command}")?;
        self.process.wait_for(
            &format!("{{\"event\":\"{acknowledgement}\""),
            Duration::from_secs(5),
        )
    }

    fn calls(&self) -> Result<Vec<serde_json::Value>> {
        jsonl_records(&self.dir.path().join("calls.jsonl"))
    }

    /// Compare held and loaded files through their vm_file identities, never
    /// through fstat's device versus the device printed by /proc/maps.
    fn check_mapping(&self, name: &str) -> Result<()> {
        use scopekit_identity::file::map_files::map_files_identity;
        use std::os::unix::ffi::OsStrExt;
        let path = self.dir.path().join(name);
        let file = std::fs::File::open(&path)?;
        let held = self_mapped_file(&file).map(|mapped| mapped.identity).map_err(anyhow::Error::msg)?;
        let maps = scopekit_procfs::maps::parse_maps(&std::fs::read(format!(
            "/proc/{}/maps",
            self.process.pid()
        ))?)
        .map_err(anyhow::Error::msg)?;
        let loaded = maps
            .iter()
            .find(|entry| {
                entry.permissions[2] == b'x'
                    && entry.raw_path.as_deref() == Some(path.as_os_str().as_bytes())
            })
            .context(format!("{name} has no owned executable mapping"))?;
        let target = map_files_identity(self.process.pid(), loaded.start, loaded.end)?;
        ensure!(
            held == target,
            "held and loaded fixture file differ: {name}"
        );
        Ok(())
    }
}

fn jsonl_records(path: &Path) -> Result<Vec<serde_json::Value>> {
    std::fs::read_to_string(path)?
        .lines()
        .map(|line| serde_json::from_str(line).map_err(anyhow::Error::from))
        .collect()
}

fn phase_calls(ledger: &[serde_json::Value], phase: &str) -> u64 {
    ledger
        .iter()
        .filter(|row| row["kind"] == "call" && row["phase"] == phase)
        .count() as u64
}

fn check_demotion_ledger(ledger: &[serde_json::Value]) -> Result<()> {
    let calls: Vec<_> = ledger.iter().filter(|row| row["kind"] == "call").collect();
    for (index, call) in calls.iter().enumerate() {
        ensure!(
            call["sequence"] == index as u64 + 1,
            "call sequence: {call}"
        );
        ensure!(
            call["entered"] == true
                && call["completed"] == true
                && matches!((call["before_call_ns"].as_u64(), call["after_return_ns"].as_u64()),
                    (Some(before), Some(after)) if after > before),
            "incomplete call: {call}"
        );
        ensure!(
            matches!(call["return_status"].as_u64(), Some(0 | 7)),
            "return: {call}"
        );
    }
    for (phase, expected) in [("a", 5), ("shared", 2), ("fence", 1), ("proof", 2)] {
        ensure!(
            phase_calls(ledger, phase) == expected,
            "workload phase {phase} missing"
        );
    }
    ensure!(calls.len() == 10, "workload call total: {}", calls.len());
    let terminal = ledger.last().context("empty workload ledger")?;
    ensure!(
        terminal["kind"] == "complete"
            && terminal["complete"] == true
            && terminal["calls"] == calls.len() as u64,
        "workload terminal: {terminal}"
    );
    Ok(())
}

#[test]
fn demotion_fixture_records_phased_calls() -> Result<()> {
    let mut workload = DemotionWorkload::spawn()?;
    for (command, ack) in [
        ("ready", "a-done"),
        ("load-b", "b-ready"),
        ("shared", "shared-done"),
        ("unload-a", "a-unmapped"),
        ("fence", "fence-done"),
        ("proof", "final-calls"),
        ("stop", "done"),
    ] {
        workload.command(command, ack)?;
    }
    ensure!(
        workload.process.child.wait()?.success(),
        "workload exit failed"
    );
    let ledger = workload.calls()?;
    check_demotion_ledger(&ledger)?;
    let mut incomplete = ledger.clone();
    incomplete.last_mut().context("terminal row")?["complete"] = false.into();
    ensure!(
        check_demotion_ledger(&incomplete).is_err(),
        "accepted an incomplete workload"
    );
    let mut missing_phase = ledger;
    let call = missing_phase
        .iter_mut()
        .find(|row| row["phase"] == "shared")
        .context("shared call")?;
    call["phase"] = serde_json::Value::Null;
    ensure!(
        check_demotion_ledger(&missing_phase).is_err(),
        "accepted a missing shared call phase"
    );
    Ok(())
}

fn demotion_edge<'a>(
    stream: &'a [serde_json::Value],
    pid: u32,
    suffix: &str,
) -> Option<&'a serde_json::Value> {
    stream.iter().rev().find_map(|row| {
        let event = &row["event"];
        (row["kind"] == "edge_observed"
            && event["identity_context"]["caller"]["pid"] == pid
            && event["identity_context"]["module"]["path"]
                .as_str()
                .is_some_and(|path| path.ends_with(suffix)))
        .then_some(event)
    })
}

/// The real PID capture must preserve A's published history, withhold shared
/// calls and the first post-retirement read, then allocate only later B calls.
/// FIFO milestones use public capture state; the C call ledger is the oracle.
#[test]
#[ignore = "root-owned live BPF lane; real provider retirement recovers B and exports diagnostics"]
fn privileged_native_lane_pid_provider_retirement_diagnostics_lp64() -> Result<()> {
    use std::os::unix::fs::PermissionsExt;
    let mut workload = DemotionWorkload::spawn()?;
    let pid = workload.process.pid();
    workload.check_mapping("provider-A.so")?;
    workload.check_mapping("libdemotion-common.so")?;
    let root = workload.dir.path();
    let events = root.join("events.jsonl");
    let diagnostics = root.join("diagnostics.jsonl");
    let started = Instant::now();
    let stage = Cell::new(0u8);
    let failure = RefCell::new(None::<anyhow::Error>);
    let stop = || {
        let advance = || -> Result<bool> {
            ensure!(
                started.elapsed() < Duration::from_secs(95),
                "retirement workload did not reach capture milestone {}",
                stage.get()
            );
            if stage.get() == 7 {
                return Ok(true);
            }
            let stream = if events.exists() {
                jsonl_records(&events)?
            } else {
                Vec::new()
            };
            // A partial event publication is not a committed observer milestone.
            if !stream
                .last()
                .is_some_and(|row| row["kind"] == "pass_committed")
            {
                return Ok(false);
            }
            let a = demotion_edge(&stream, pid, "provider-A.so");
            let b = demotion_edge(&stream, pid, "provider-B.so");
            let ledger = workload.calls()?;
            let a_calls = phase_calls(&ledger, "a");
            let shared = phase_calls(&ledger, "shared");
            let has_gap = |text: &str| {
                stream.iter().any(|row| {
                    row["kind"] == "gap_recorded"
                        && row["event"]["subject"] == "rejected demoted count"
                        && row["event"]["reason"]
                            .as_str()
                            .is_some_and(|reason| reason.contains(text))
                })
            };
            match stage.get() {
                0 if a.is_some_and(|edge| {
                    edge["presence"] == "mapped" && edge["capture"] == "armed"
                }) =>
                {
                    workload.command("ready", "a-done")?;
                    stage.set(1);
                }
                1 if a_calls > 0 && a.is_some_and(|edge| edge["entries"]["count"] == a_calls) => {
                    // This stop callback quiesces the observer between passes;
                    // B's unselected acquisition call precedes its attachment.
                    workload.command("load-b", "b-ready")?;
                    workload.check_mapping("provider-B.so")?;
                    stage.set(2);
                }
                2 if b.is_some_and(|edge| {
                    edge["presence"] == "mapped" && edge["capture"] == "armed"
                }) =>
                {
                    workload.command("shared", "shared-done")?;
                    stage.set(3);
                }
                3 if shared > 0
                    && (has_gap(&format!(
                        "{shared} unattributed calls: their endpoint is shared by"
                    )) || has_gap(&format!(
                        "absolute count range ({a_calls}, {}]",
                        a_calls + shared
                    ))) =>
                {
                    ensure!(
                        a.is_some_and(|edge| edge["entries"]["count"] == a_calls)
                            && b.is_some_and(|edge| edge["entries"]["count"] == 0),
                        "shared calls escaped withholding: A={a:?}, B={b:?}"
                    );
                    workload.command("unload-a", "a-unmapped")?;
                    stage.set(4);
                }
                4 if a.is_some_and(|edge| edge["presence"] == "unloaded") => {
                    workload.command("fence", "fence-done")?;
                    stage.set(5);
                }
                5 if has_gap(&format!(
                    "absolute count range ({}, {}]",
                    a_calls + shared,
                    a_calls + shared + phase_calls(&ledger, "fence")
                )) =>
                {
                    ensure!(
                        b.is_some_and(|edge| edge["entries"]["count"] == 0),
                        "the fence was attributed: B={b:?}"
                    );
                    workload.command("proof", "final-calls")?;
                    stage.set(6);
                }
                6 if phase_calls(&ledger, "proof") > 0
                    && b.is_some_and(|edge| {
                        edge["entries"]["count"] == phase_calls(&ledger, "proof")
                    }) =>
                {
                    stage.set(7);
                    return Ok(true);
                }
                _ => {}
            }
            Ok(false)
        };
        match advance() {
            Ok(done) => done,
            Err(error) => {
                *failure.borrow_mut() = Some(error);
                true
            }
        }
    };
    let mut stdout = Vec::new();
    let code = run_with_terminal_diagnostics(
        InspectScope::Pid(pid),
        // Ownership retirement needs a complete inventory of this owned
        // caller. Explicit module hints deliberately cannot prove absence.
        &[],
        &HookRegistry::builtin(),
        true,
        None,
        None,
        Some(Duration::from_secs(100)),
        None,
        false,
        Some(&events),
        None,
        None,
        None,
        CaptureMode::Native,
        crate::attach::BackendSelection::Auto,
        None,
        &stop,
        &|| false,
        false,
        &mut WriterStdout(&mut stdout),
        &DashboardIo::stdio(),
        DiagnosticRequest {
            path: Some(&diagnostics),
            pid_filter: Some(pid),
            second_signal: &|| false,
        },
        None,
    )?;
    if let Some(error) = failure.into_inner() {
        eprintln!("RETIREMENT_FAILURE workload={:?}", workload.process.lines());
        let records = jsonl_records(&diagnostics).unwrap_or_default();
        for row in records.iter().rev().take(32).rev() {
            eprintln!("RETIREMENT_DIAGNOSTIC {row}");
        }
        return Err(error);
    }
    ensure!(
        code == 0 && stage.get() == 7,
        "exit={code}, capture milestone={}",
        stage.get()
    );
    workload.command("stop", "done")?;
    ensure!(
        workload.process.child.wait()?.success(),
        "workload exit failed"
    );
    let ledger = workload.calls()?;
    check_demotion_ledger(&ledger)?;
    let document: serde_json::Value = serde_json::from_slice(&stdout)?;
    let stream = std::fs::read_to_string(&events)?;
    ensure!(stream_ended(&stream), "event stream did not end");
    ensure!(
        document["observation"]["lane"] == "native"
            && document["observation"]["settlement"] == "unsettled",
        "{}",
        document["observation"]
    );
    ensure!(
        !ab_lifecycle_loss_detected(&document),
        "lifecycle loss invalidated retirement recovery"
    );
    let edges = doc_edges(&document, pid);
    ensure!(edges.len() == 2, "owned caller edges: {edges:?}");
    let doc_modules = document["modules"].as_array().context("modules")?;
    let edge_for = |suffix: &str| -> Result<&serde_json::Value> {
        edges
            .iter()
            .copied()
            .find(|edge| {
                doc_modules.iter().any(|module| {
                    module["id"] == edge["module"]
                        && module["paths"].as_array().is_some_and(|paths| {
                            paths.iter().any(|path| {
                                path.as_str().is_some_and(|path| path.ends_with(suffix))
                            })
                        })
                })
            })
            .context(format!("missing owned edge {suffix}"))
    };
    let a = edge_for("provider-A.so")?;
    let b = edge_for("provider-B.so")?;
    let a_calls = phase_calls(&ledger, "a");
    let shared = phase_calls(&ledger, "shared");
    let fence = phase_calls(&ledger, "fence");
    let proof = phase_calls(&ledger, "proof");
    ensure!(a["entries"]["count"] == a_calls, "A history changed: {a}");
    ensure!(
        b["entries"]["count"] == proof && b["entries"]["coverage"]["state"] == "counted",
        "B did not recover the independent proof calls: {b}"
    );
    let records = jsonl_records(&diagnostics)?;
    ensure!(
        std::fs::metadata(&diagnostics)?.permissions().mode() & 0o777 == 0o600,
        "diagnostic destination is not private"
    );
    ensure!(
        records.first().is_some_and(|row| row["kind"] == "header")
            && records.last().is_some_and(|row| row["kind"] == "footer"
                && row["capture_settlement"] == "unsettled"
                && row["diagnostics_complete"] == true),
        "diagnostic envelope incomplete"
    );
    let header = &records[0];
    let footer = records.last().expect("checked diagnostic footer");
    ensure!(
        header["pid_filter"] == pid && header["scope"] == "pid" && header["mode"] == "native",
        "focused diagnostic request changed: {header}"
    );
    ensure!(
        footer["records_written"] == records.len() as u64 - 2
            && footer["bytes_written"] == std::fs::metadata(&diagnostics)?.len()
            && footer["kinds"].as_array().is_some_and(|kinds| kinds
                .iter()
                .all(|kind| kind["evicted"] == 0 && kind["omitted"] == 0)),
        "diagnostic records missing: {footer}"
    );
    let recovered = records
        .iter()
        .find(|row| {
            row["decision"] == "placed"
                && row["module_id"] == b["module"]
                && row["edge_total"] == proof
                && row["staged"] == proof
        })
        .context("actual recovered-B placement missing")?;
    let pair = &recovered["pair"];
    ensure!(!pair.is_null(), "recovered placement has no pair");
    ensure!(
        records
            .iter()
            .any(|row| row["pair"] == *pair && row["new_eligibility"] == "shared_owner")
            && records.iter().any(|row| row["pair"] == *pair
                && row["new_eligibility"] == "sole_owner"
                && row["module_id"] == b["module"]),
        "actual shared-to-B ownership transition missing"
    );
    let fence_decision = records
        .iter()
        .find(|row| {
            row["pair"] == *pair
                && row["decision"] == "withheld"
                && row["reason"] == "awaiting_fence"
                && row["after"] == a_calls + shared
                && row["through"] == a_calls + shared + fence
        })
        .context("the fence prefix was not withheld")?;
    ensure!(
        fence_decision["observation_ref"]["status"] == "retained",
        "the selected fence read is not retained: {fence_decision}"
    );
    let observation_seq = fence_decision["observation_ref"]["seq"]
        .as_u64()
        .context("selected fence observation reference missing")?;
    let fence_read = records
        .iter()
        .find(|row| {
            row["seq"] == observation_seq
                && row["kind"] == "count_observation"
                && row["pair"] == *pair
                && row["absolute"] == a_calls + shared + fence
        })
        .context("actual selected fence observation missing")?;
    ensure!(
        (fence_read["origin"] == "initial" || fence_read["origin"] == "refresh")
            && fence_read["pre"]
                .as_u64()
                .is_some_and(|pre| fence_read["post"]
                    .as_u64()
                    .is_some_and(|post| pre > 0 && post > pre)),
        "the selected fence read lacks its actual origin/bracket: {fence_read}"
    );
    ensure!(
        recovered["base"] == a_calls + shared + fence
            && recovered["absolute"] == a_calls + shared + fence + proof
            && recovered["baseline_pre"] == fence_read["pre"]
            && recovered["baseline_post"] == fence_read["post"],
        "recovery lost actual fence context: {recovered}"
    );
    eprintln!(
        "RETIREMENT_LIVE pid={pid} passes={} a={a_calls} shared_withheld={shared} fence_withheld={fence} b={proof} diagnostics={} elapsed_ms={}",
        document["observation"]["passes"],
        records.len(),
        started.elapsed().as_millis()
    );
    Ok(())
}

/// C5.1 cell 2: `--system`, production path. A process that dlopens the
/// provider only after the capture started (late, past several passes) is
/// admitted, its provider absorbed and attached by a later extend, and its
/// calls witnessed against its own incarnation.
#[test]
#[ignore = "root-owned live BPF lane; native lane --system witnesses a late dlopen"]
fn privileged_native_lane_system_late_dlopen_lp64() -> Result<()> {
    let workload = Workload::build()?;
    let gate = workload.path("gate");
    let gate_arg = gate.to_str().context("gate path")?.to_string();
    let late = workload.spawn(
        "late",
        &[
            "mech",
            "--late",
            "--cell",
            "P7",
            "--module",
            softhsm(),
            "--iters",
            "2",
            "--gate",
            &gate_arg,
            "--delay-ms",
            "2500",
            "--hold",
        ],
    )?;
    ensure!(!late.has("MAPPED "), "the late cell mapped before its gate");
    let started = Instant::now();
    let done_at = RefCell::new(None::<Instant>);
    let stop = || {
        if started.elapsed() > Duration::from_secs(3) && !gate.exists() {
            let _ = std::fs::write(&gate, b"");
        }
        if done_at.borrow().is_none() && late.has("DONE ") {
            *done_at.borrow_mut() = Some(Instant::now());
        }
        done_at
            .borrow()
            .is_some_and(|at| at.elapsed() > Duration::from_secs(3))
            || started.elapsed() > Duration::from_secs(90)
    };
    let events = workload.path("system.jsonl");
    let (document, stream) =
        run_product(InspectScope::System, Path::new(softhsm()), &events, &stop)?;
    ensure!(done_at.borrow().is_some(), "the late ledger never finished");
    ensure!(
        document["observation"]["lane"] == "native",
        "{}",
        document["observation"]
    );
    ensure!(document["observation"]["settlement"] == "unsettled");
    // R-C51-4 bounds the pre-report detach wait to 10 s; a system scope's
    // detach (136 endpoints here) can outlast it on a loaded host. Then
    // the report must say so: retirement unsettled with its gap.
    let retirement = &document["observation"]["retirement"];
    ensure!(
        retirement == "closed"
            || (retirement == "unsettled"
                && document["gaps"].as_array().is_some_and(|gaps| {
                    gaps.iter()
                        .any(|gap| gap["subject"] == "native capture retirement unsettled")
                })),
        "{}",
        document["observation"]
    );
    let edges = doc_edges(&document, late.pid());
    let witnesses = &document["observation"]["native_witnesses"];
    ensure!(edges.len() == 1, "late dlopen edges: {edges:?}");
    let state = &edges[0]["entries"]["coverage"]["state"];
    // Host exec churn can still overflow the DISCOVERY ring in a window the
    // lane does not service (C5.7 services it while a pass collects, not
    // while the scan applies or the extend attaches): the late caller's row
    // is then honestly
    // `lifecycle_loss`, and its watch must not claim absence (the C5.2
    // demotion, gap `native capture lifecycle evidence lost`).
    let lifecycle_lost = witnesses["unbound_reasons"].get("lifecycle_loss").is_some()
        || document["gaps"].as_array().is_some_and(|gaps| {
            gaps.iter()
                .any(|gap| gap["subject"] == "native capture lifecycle evidence lost")
        });
    if lifecycle_lost {
        // R-C51-3: counted, or unknown with reason `loss` — never a
        // watch, never another unknown reason (review F6).
        let reason = &edges[0]["entries"]["coverage"]["reason"];
        ensure!(
            *state == "counted" || (*state == "unknown" && *reason == "loss"),
            "under lost lifecycle evidence the edge must read counted or unknown/loss: \
             {edges:?}; witnesses {witnesses}"
        );
        eprintln!("C51_LATE_LIFECYCLE_LOSS state={state} witnesses={witnesses}");
    } else {
        ensure!(
            *state == "counted",
            "late dlopen edge: {edges:?}; witnesses {witnesses}; ledger {:?}",
            late.lines()
        );
    }
    ensure!(
        witnesses["unbound_reasons"]
            .get("exec_coverage_gap")
            .is_none(),
        "{witnesses}"
    );
    ensure!(stream_ended(&stream), "the stream did not end");
    eprintln!(
        "C51_LATE pid={} passes={} witnesses={witnesses}",
        late.pid(),
        document["observation"]["passes"]
    );
    Ok(())
}

/// CLOCK_MONOTONIC in nanoseconds: the capture clock basis the stream's
/// `at_ns` stamps use (same host, same time namespace).
fn monotonic_ns() -> u64 {
    let mut stamp = libc::timespec {
        tv_sec: 0,
        tv_nsec: 0,
    };
    assert_eq!(
        unsafe { libc::clock_gettime(libc::CLOCK_MONOTONIC, &mut stamp) },
        0
    );
    stamp.tv_sec as u64 * 1_000_000_000 + stamp.tv_nsec as u64
}

/// One parsed `LEDGER` line: module path, function, phase, and counts.
struct LedgerEntry {
    module: String,
    func: String,
    phase: String,
    n: u64,
    bad: u64,
}

fn parse_ledger(text: &str) -> Vec<LedgerEntry> {
    text.lines()
        .filter(|line| line.starts_with("LEDGER "))
        .filter_map(|line| {
            let (mut module, mut func, mut phase) = (None, None, None);
            let (mut n, mut bad) = (None, None);
            for token in line.split_whitespace() {
                let Some((key, value)) = token.split_once('=') else {
                    continue;
                };
                match key {
                    "module" => module = Some(value.to_string()),
                    "fn" => func = Some(value.to_string()),
                    "phase" => phase = Some(value.to_string()),
                    "n" => n = value.parse().ok(),
                    "bad" => bad = value.parse().ok(),
                    _ => {}
                }
            }
            Some(LedgerEntry {
                module: module?,
                func: func?,
                phase: phase?,
                n: n?,
                bad: bad?,
            })
        })
        .collect()
}

/// One `edge_observed` record for a single edge, in stream order.
/// `seq` is the stream order (observations order by `seq`, never by a
/// bare stamp comparison across a commit boundary).
struct EdgeRecord {
    seq: u64,
    at_ns: u64,
    count: u64,
    state: String,
}

fn edge_series(
    lines: &[serde_json::Value],
    caller_id: &str,
    module_id: &str,
) -> (Vec<EdgeRecord>, usize) {
    let mut series = Vec::new();
    let mut malformed = 0;
    for line in lines.iter().filter(|line| {
        line["kind"] == "edge_observed"
            && line["event"]["caller"] == caller_id
            && line["event"]["module"] == module_id
    }) {
        match (
            line["seq"].as_u64(),
            line["at_ns"].as_u64(),
            line["event"]["entries"]
                .get("count")
                .and_then(serde_json::Value::as_u64),
            line["event"]["entries"]["coverage"]["state"].as_str(),
        ) {
            (Some(seq), Some(at_ns), Some(count), Some(state)) => series.push(EdgeRecord {
                seq,
                at_ns,
                count,
                state: state.to_string(),
            }),
            _ => malformed += 1,
        }
    }
    (series, malformed)
}

/// The A-then-B parsers over canned lines (no lane needed).
#[test]
fn ab_helpers_parse_a_canned_ledger_and_stream() {
    let ledger = parse_ledger(
        "IDENT cell=AB pid=7 start=1 gen=0 exe=/bin/ledger\n\
         MAPPED cell=AB pid=7 start=1 gen=0 exe=/bin/ledger module=/p/a.so ino=1\n\
         LEDGER cell=AB pid=7 start=1 gen=0 exe=/bin/ledger module=/p/a.so fn=C_Init mech=- n=2 bad=0 phase=setup t0=1 t1=2\n\
         LEDGER cell=AB pid=7 start=1 gen=0 exe=/bin/ledger module=/p/b.so fn=C_Init mech=- n=1 bad=0 phase=setup t0=3 t1=3\n",
    );
    assert_eq!(ledger.len(), 2);
    assert_eq!(ledger[0].module, "/p/a.so");
    assert_eq!(ledger[0].n, 2);
    assert_eq!(ledger[1].func, "C_Init");
    assert!(ledger.iter().all(|entry| entry.bad == 0));
    let lines: Vec<serde_json::Value> = [
        serde_json::json!({"kind": "edge_observed", "seq": 1, "at_ns": 10, "event": {
            "caller": "c0", "module": "m1",
            "entries": {"count": 0, "coverage": {"state": "quiet"}}}}),
        serde_json::json!({"kind": "edge_observed", "seq": 2, "at_ns": 20, "event": {
            "caller": "c0", "module": "m1",
            "entries": {"count": 1, "coverage": {"state": "counted"}}}}),
        serde_json::json!({"kind": "edge_observed", "seq": 3, "at_ns": 30, "event": {
            "caller": "c0", "module": "m1", "entries": {"coverage": {}}}}),
    ]
    .into_iter()
    .collect();
    let (series, malformed) = edge_series(&lines, "c0", "m1");
    assert_eq!(malformed, 1);
    assert_eq!(series.len(), 2);
    assert_eq!(series[0].seq, 1);
    assert_eq!(series[0].count, 0);
    assert_eq!(series[0].state, "quiet");
    assert_eq!(series[1].seq, 2);
    assert_eq!(series[1].count, 1);
}

/// Whether the edge's final state survives lifecycle loss honestly
/// (round 2, F6): counted, or unknown with reason `loss` — never a
/// watch, never another unknown reason.
fn ab_edge_survives_lifecycle_loss(edge: &serde_json::Value) -> bool {
    let state = edge["entries"]["coverage"]["state"].as_str();
    let reason = edge["entries"]["coverage"]["reason"].as_str();
    state == Some("counted") || (state == Some("unknown") && reason == Some("loss"))
}

/// Whether the AB run lost lifecycle evidence (round 3, F3-05): the
/// unbound `lifecycle_loss` reason, the `native capture lifecycle
/// evidence lost` gap, or a nonzero `observation.lifecycle.ring_loss`
/// (a DISCOVERY-ring window the lane never serviced overflows exactly
/// the lifecycle records the other two signals name).
fn ab_lifecycle_loss_detected(document: &serde_json::Value) -> bool {
    let witnesses = &document["observation"]["native_witnesses"];
    witnesses["unbound_reasons"].get("lifecycle_loss").is_some()
        || document["gaps"].as_array().is_some_and(|gaps| {
            gaps.iter()
                .any(|gap| gap["subject"] == "native capture lifecycle evidence lost")
        })
        || document["observation"]["lifecycle"]["ring_loss"]
            .as_u64()
            .is_some_and(|loss| loss > 0)
}
