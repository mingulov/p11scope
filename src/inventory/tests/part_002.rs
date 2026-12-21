
impl PrearmBarrier {
    fn start(driver: &std::path::Path, provider: &std::path::Path) -> Self {
        let mut child = std::process::Command::new(driver)
            .arg(provider)
            .env_clear()
            .stdin(std::process::Stdio::piped())
            .stdout(std::process::Stdio::piped())
            .spawn()
            .expect("start the owned loader behind its pre-load barrier");
        let pid = child.id();
        let stdout = child.stdout.take().unwrap();
        let mut barrier = Self { child, stdout, pid };
        assert_eq!(barrier.read_ack(), format!("READY {pid}\n"));
        barrier
    }

    fn read_ack(&mut self) -> String {
        use std::io::Read as _;
        use std::os::fd::AsRawFd as _;
        let mut ack = Vec::new();
        while !ack.ends_with(b"\n") {
            assert!(
                ack.len() < 256
                    && poll_fd_readable(
                        self.stdout.as_raw_fd(),
                        std::time::Duration::from_secs(10)
                    ),
                "bounded fixture acknowledgement: {ack:?}"
            );
            let mut byte = [0];
            assert_eq!(
                self.stdout.read(&mut byte).unwrap(),
                1,
                "fixture exited before acknowledgement: {ack:?}"
            );
            ack.push(byte[0]);
        }
        String::from_utf8(ack).unwrap()
    }

    fn load(&mut self) {
        use std::io::Write as _;
        self.child.stdin.as_mut().unwrap().write_all(b"L").unwrap();
        let ack = self.read_ack();
        assert!(
            ack.starts_with(&format!("LOADED {} ", self.pid)) && ack.ends_with(" 68\n"),
            "unexpected load acknowledgement: {ack:?}"
        );
    }

    fn shutdown(&mut self) {
        use std::io::Write as _;
        if let Some(stdin) = self.child.stdin.as_mut() {
            let _ = stdin.write_all(b"X");
        }
        let deadline = std::time::Instant::now() + std::time::Duration::from_secs(10);
        while std::time::Instant::now() < deadline {
            match self.child.try_wait() {
                Ok(Some(_)) | Err(_) => return,
                Ok(None) => std::thread::sleep(std::time::Duration::from_millis(5)),
            }
        }
        let _ = self.child.kill();
        let _ = self.child.wait();
    }
}

impl Drop for PrearmBarrier {
    fn drop(&mut self) {
        let _ = self.child.kill();
        let _ = self.child.wait();
    }
}

/// Inventory JSON twin: a mapped lifecycle provider pre-armed
/// before the run renders one `prearm[]` row with its file
/// identity, `mapped` and its terminal watch.
#[test]
fn inventory_prearm_mapped_renders_terminal_watch() {
    let lifecycle = compile_prearm_lifecycle();
    let mut barrier = PrearmBarrier::start(&lifecycle.driver, &lifecycle.provider);
    barrier.load();

    let (code, document) = inventory_prearm_run_json(
        barrier.pid,
        std::slice::from_ref(&lifecycle.provider),
        None,
        None,
    );
    assert_eq!(code, 0);
    assert_scan_fallback(&document);
    let rows = document["prearm"]
        .as_array()
        .expect("the unified prearm[] section");
    assert_eq!(rows.len(), 1);
    let row = &rows[0];

    // Exact row shape: any renamed, added or dropped key fails.
    assert_eq!(
        sorted_keys(row),
        ["attached_at_ns", "identity", "mapped", "path", "watch"],
        "the prearm[] row keys: {row}"
    );
    assert_eq!(
        sorted_keys(&row["identity"]),
        ["device", "inode", "sha256"],
        "the identity keys: {row}"
    );
    assert_eq!(
        sorted_keys(&row["identity"]["device"]),
        ["major", "minor"],
        "the device keys: {row}"
    );

    // Operator spelling plus the pinned file's identity (the
    // mapped-device key and an independently computed digest).
    assert_eq!(
        row["path"].as_str().unwrap(),
        lifecycle.provider.to_string_lossy()
    );
    let file = p11scope_manifest::identity::open_object(&lifecycle.provider).unwrap();
    let key = p11scope_manifest::identity::mapping_file_key(&file).unwrap();
    assert_eq!(
        row["identity"]["device"]["major"].as_u64(),
        Some(key.device_major)
    );
    assert_eq!(
        row["identity"]["device"]["minor"].as_u64(),
        Some(key.device_minor)
    );
    assert_eq!(row["identity"]["inode"].as_u64(), Some(key.inode));
    assert_eq!(
        row["identity"]["sha256"].as_str(),
        Some(sha256_of(&lifecycle.provider).as_str()),
        "the row carries the pinned file's whole-file digest: {row}"
    );
    assert_eq!(row["mapped"], true);
    // Every production row carries a watch; the scan lane never
    // arms it, so the terminal hook ends the unarmed wait.
    assert!(row["watch"].is_object(), "a watch interval: {row}");
    assert_eq!(
        sorted_keys(&row["watch"]),
        ["ended_by", "since_ns", "state", "until_ns"],
        "no change bracket on an unchanged watch: {row}"
    );
    assert_eq!(row["watch"]["state"], "ended");
    assert_eq!(row["watch"]["ended_by"], "scope_end");
    assert!(row["watch"]["until_ns"].as_u64().unwrap() > 0);
    assert!(row["watch"]["since_ns"].is_null());
    assert!(row["watch"].get("changed").is_none());
    assert!(row["attached_at_ns"].is_null());
    assert!(row.get("unobserved_windows").is_none());
    // The proved offsets occupy attach-set endpoints (lowering
    // precedes passes); scan may hold more beside them.
    assert!(
        document["budgets"]["inventory_endpoints"]["occupied"]
            .as_u64()
            .unwrap()
            >= 1,
        "the proved offsets occupy attach-set endpoints: {}",
        document["budgets"]["inventory_endpoints"]["occupied"]
    );
    barrier.shutdown();
}

/// Inventory JSON twin: pre-arm over a scope member that maps
/// nothing renders a bounded watch that ends at scope end — no
/// attach instant, no window (its watch speaks), no guessed
/// mapping.
#[test]
fn inventory_prearm_never_mapped_renders_bounded_watch() {
    let lifecycle = compile_prearm_lifecycle();
    let mut child = std::process::Command::new("sleep")
        .arg("60")
        .stdin(std::process::Stdio::null())
        .stdout(std::process::Stdio::null())
        .stderr(std::process::Stdio::null())
        .spawn()
        .unwrap();

    let (code, document) = inventory_prearm_run_json(
        child.id(),
        std::slice::from_ref(&lifecycle.provider),
        None,
        None,
    );
    assert_eq!(code, 0);
    assert_scan_fallback(&document);
    let rows = document["prearm"]
        .as_array()
        .expect("the unified prearm[] section");
    assert_eq!(rows.len(), 1);
    let row = &rows[0];

    assert_eq!(row["mapped"], false);
    assert_eq!(row["watch"]["state"], "ended");
    assert_eq!(row["watch"]["ended_by"], "scope_end");
    assert!(row["watch"]["until_ns"].as_u64().unwrap() > 0);
    assert!(row["watch"]["since_ns"].is_null());
    assert!(
        row.get("unobserved_windows").is_none(),
        "never-mapped pre-arm carries no window: {row}"
    );
    assert!(row["watch"].get("changed").is_none());
    assert!(row["attached_at_ns"].is_null());
    child.kill().unwrap();
    child.wait().unwrap();
}

/// Inventory JSON positive arm: when the engine discloses
/// unobserved windows, the `prearm[]` row carries each window with
/// its exact bounds and reason. (The scan-lane twins pin the
/// absent side; the engine seam pins the windows themselves; the
/// attaching lane that joins both needs live BPF.)
#[test]
fn inventory_prearm_json_carries_unobserved_windows_verbatim() {
    use crate::discovery::engine::inventory_coordinator::PrearmReportRow;
    let row = PrearmReportRow {
        path: "/tmp/libprearm.so".into(),
        dev: (8, 1),
        ino: 4242,
        sha256: Some("row-sha".into()),
        mapped: true,
        watch: None,
        attached_at_ns: Some(900),
        unobserved_windows: Some(vec![
            crate::render::UnobservedWindow {
                start_ns: 50,
                end_ns: 900,
                reason: crate::render::UnobservedReason::PreAttach,
            },
            crate::render::UnobservedWindow {
                start_ns: 900,
                end_ns: 950,
                reason: crate::render::UnobservedReason::MappedUnattached,
            },
        ]),
    };
    let value = prearm_json(&row);
    let windows = value["unobserved_windows"]
        .as_array()
        .expect("the windows array: {value}");
    assert_eq!(windows.len(), 2, "every window: {value}");
    assert_eq!(windows[0]["start_ns"], 50);
    assert_eq!(windows[0]["end_ns"], 900);
    assert_eq!(windows[0]["reason"], "pre_attach");
    assert_eq!(windows[1]["start_ns"], 900);
    assert_eq!(windows[1]["end_ns"], 950);
    assert_eq!(windows[1]["reason"], "mapped_unattached");
}

/// Inventory JSON twin: rename-over between pin and capture end
/// keeps the pinned inode and reports the change — the `changed`
/// uncertainty bracket, the `object_changed` end, and the
/// changed-identity gap. The replacement lands mid-run
/// (`--duration` + a rename past the run's startup, sequenced off
/// the event-log prologue the pin precedes).
#[test]
fn inventory_prearm_replacement_reports_change() {
    let lifecycle = compile_prearm_lifecycle();
    let mut child = std::process::Command::new("sleep")
        .arg("60")
        .stdin(std::process::Stdio::null())
        .stdout(std::process::Stdio::null())
        .stderr(std::process::Stdio::null())
        .spawn()
        .unwrap();
    let pid = child.id();
    let file = p11scope_manifest::identity::open_object(&lifecycle.provider).unwrap();
    let old_ino = p11scope_manifest::identity::mapping_file_key(&file)
        .unwrap()
        .inode;
    drop(file);
    let events = lifecycle._dir.path().join("events.jsonl");

    let provider = lifecycle.provider.clone();
    let events_for_run = events.clone();
    let run = std::thread::spawn(move || {
        inventory_prearm_run_json(
            pid,
            std::slice::from_ref(&provider),
            Some(std::time::Duration::from_secs(5)),
            Some(&events_for_run),
        )
    });
    // Pinning precedes the event-log prologue: the `started`
    // record proves the old inode is held before the rename lands.
    let deadline = std::time::Instant::now() + std::time::Duration::from_secs(30);
    loop {
        let log = std::fs::read_to_string(&events).unwrap_or_default();
        if log.contains("\"started\"") {
            break;
        }
        assert!(
            std::time::Instant::now() < deadline,
            "the inventory run never wrote its prologue"
        );
        std::thread::sleep(std::time::Duration::from_millis(20));
    }
    std::thread::sleep(std::time::Duration::from_millis(50)); // ctime granularity margin
    let src = lifecycle._dir.path().join("other.c");
    std::fs::write(&src, "int g(void){return 2;}\n").unwrap();
    let other = lifecycle._dir.path().join("other.so");
    assert!(
        std::process::Command::new("gcc")
            .args(["-shared", "-fPIC", "-o"])
            .arg(&other)
            .arg(&src)
            .status()
            .unwrap()
            .success()
    );
    std::fs::rename(&other, &lifecycle.provider).unwrap();

    let (code, document) = run.join().unwrap();
    assert_eq!(code, 0);
    assert_scan_fallback(&document);
    let rows = document["prearm"]
        .as_array()
        .expect("the unified prearm[] section");
    assert_eq!(rows.len(), 1);
    let row = &rows[0];

    assert_eq!(row["watch"]["state"], "ended");
    assert_eq!(row["watch"]["ended_by"], "object_changed");
    // Terminal clamping: the hook ends watches at the sampled stop
    // instant, and the refresh detects microseconds later, so until
    // (clamped to the first stop) precedes the detection instant.
    assert!(row["watch"]["until_ns"].as_u64().unwrap() > 0);
    assert!(
        row["watch"]["until_ns"].as_u64().unwrap()
            <= row["watch"]["changed"]["detected_ns"].as_u64().unwrap(),
        "until is clamped to the first stop: {row}"
    );
    assert_eq!(
        row["watch"]["changed"]["previous_ino"].as_u64(),
        Some(old_ino),
        "the bracket names the pinned inode: {row}"
    );
    assert!(row["watch"]["changed"]["last_ok_ns"].as_u64().unwrap() > 0);
    assert!(
        row["watch"]["changed"]["detected_ns"].as_u64().unwrap()
            >= row["watch"]["changed"]["last_ok_ns"].as_u64().unwrap(),
        "the bracket orders last-ok before detection: {row}"
    );
    let gaps = document["gaps"].as_array().cloned().unwrap_or_default();
    assert!(
        gaps.iter()
            .any(|gap| gap["subject"] == "inventory attach target changed identity"),
        "the changed-identity gap discloses the replacement: {gaps:?}"
    );
    child.kill().unwrap();
    child.wait().unwrap();
}

#[test]
fn genuine_inventory_scan_never_requests_live_host_admission() {
    let mut stdout = Vec::new();
    let code = run_with_terminal_budget(
        InspectScope::Pid(std::process::id()),
        &[],
        &[PathBuf::from("/missing/p11scope-provider")],
        &[],
        &[],
        &[],
        &HookRegistry::builtin(),
        true,
        Some(1),
        None,
        inventory_endpoint_budget(None).unwrap(),
        None,
        None,
        false,
        None,
        None,
        None,
        None,
        CaptureMode::Scan,
        crate::attach::BackendSelection::Singles,
        None,
        false,
        &|| false,
        &|| false,
        false,
        &mut WriterStdout(&mut stdout),
        &DashboardIo::stdio(),
        DiagnosticRequest::disabled(),
        None,
        &|| panic!("a genuine scan must not probe or load capture BPF"),
        None,
        None,
        false,
        false,
        false,
        None,
    )
    .unwrap();
    assert_eq!(code, 0);
    let document: serde_json::Value = serde_json::from_slice(&stdout).unwrap();
    assert_eq!(document["observation"]["passes"], 1);
}

#[test]
fn classic_pass_publication_reclaims_pass_heap() {
    // A `--system` pass pins hundreds of module files and buffers the
    // match; publication must hand the freed peak back to the kernel,
    // or glibc retains ~200 MiB and the soak's 256 MiB bound has no
    // margin under load. The counter is process-wide (other tests may
    // also publish), so this asserts at least one reclamation.
    reset_reclaim_pass_heap_calls();
    let mut stdout = Vec::new();
    let code = run_with_terminal_budget(
        InspectScope::Pid(std::process::id()),
        &[PathBuf::from("/missing/p11scope-provider")],
        &[],
        &[],
        &[],
        &[],
        &HookRegistry::builtin(),
        true,
        Some(1),
        None,
        inventory_endpoint_budget(None).unwrap(),
        None,
        None,
        false,
        None,
        None,
        None,
        None,
        CaptureMode::Scan,
        crate::attach::BackendSelection::Singles,
        None,
        false,
        &|| false,
        &|| false,
        false,
        &mut WriterStdout(&mut stdout),
        &DashboardIo::stdio(),
        DiagnosticRequest::disabled(),
        None,
        &|| panic!("a genuine scan must not probe or load capture BPF"),
        None,
        None,
        false,
        false,
        false,
        None,
    )
    .unwrap();
    assert_eq!(code, 0);
    assert!(
        reclaim_pass_heap_calls() >= 1,
        "a published pass reclaims its transient heap"
    );
}

#[test]
fn typed_multi_host_refusal_never_becomes_native_auto_scan_success() {
    use crate::attach::{BackendSelection, MultiHostRefusal, MultiHostStage};
    for mode in [CaptureMode::Auto, CaptureMode::Native] {
        let refusal = MultiHostRefusal::for_test(MultiHostStage::ProgramLoad, Some(libc::EACCES));
        let error = open_native_lane_with(
            mode,
            BackendSelection::Singles,
            Scope::System,
            &mut coordinator(),
            |_, _, _| Err(refusal.into()),
        )
        .err()
        .expect("host refusal must be fatal before automatic scan fallback");
        assert_eq!(
            error.downcast_ref::<MultiHostRefusal>(),
            Some(&refusal),
            "{error:#}"
        );
    }
}

/// Twins for the userns cause in the auto-PID fallback gap: detected
/// drops the grant advice (no grant inside that namespace counts for
/// BPF) while the summary carries the stable userns code into the
/// JSON `reason`; not detected keeps the grant advice when a
/// `Denied` refusal meets missing capabilities.
#[test]
fn pid_fallback_gap_names_the_userns_cause_without_grant_advice() {
    let summary = crate::attach::denied_line(
        "load p11scope's BPF programs",
        " (Operation not permitted)",
        0,
        "/usr/bin/p11scope",
        Some(false),
    );
    let reason = pid_fallback_gap_reason(true, true, Some(false), &summary);
    assert!(
        reason.contains(crate::userns::CAUSE_CODE),
        "the JSON reason carries the stable code: {reason}"
    );
    assert!(
        !reason.contains("grant the minimal capability set"),
        "no grant advice in a child userns: {reason}"
    );
    assert!(!reason.contains("sudo"), "{reason}");
    // The not-detected twin: initial and unreadable namespaces keep
    // the grant advice for a denied refusal with missing caps, and
    // keep the plain refusal otherwise.
    for init_user_ns in [Some(true), None] {
        let reason = pid_fallback_gap_reason(true, true, init_user_ns, "denied summary");
        assert!(
            reason.contains("grant the minimal capability set"),
            "{init_user_ns:?}: {reason}"
        );
        for (denied, lacking) in [(false, true), (true, false), (false, false)] {
            let reason = pid_fallback_gap_reason(denied, lacking, init_user_ns, "summary");
            assert!(
                !reason.contains("grant the minimal capability set"),
                "{init_user_ns:?} x {denied}/{lacking}: {reason}"
            );
            assert!(
                reason.contains("live capture refused (summary)"),
                "{reason}"
            );
        }
    }
}

#[test]
fn system_auto_falls_back_to_scan_on_old_kernel_host_refusal() {
    use crate::attach::{BackendSelection, MultiHostRefusal, MultiHostStage};
    for (stage, errno) in [
        (MultiHostStage::ProgramLoad, Some(libc::EOPNOTSUPP)),
        (MultiHostStage::SelfLink, Some(libc::EOPNOTSUPP)),
        (MultiHostStage::ProgramLoad, Some(libc::EINVAL)),
        (MultiHostStage::SelfLink, Some(libc::EINVAL)),
    ] {
        let mut coordinator = coordinator();
        let refusal = MultiHostRefusal::for_test(stage, errno);
        let lane = open_native_lane_with(
            CaptureMode::Auto,
            BackendSelection::Auto,
            Scope::System,
            &mut coordinator,
            |_, _, _| Err(refusal.into()),
        )
        .expect("system auto falls back to scan on old-kernel host refusal");
        assert!(lane.is_none(), "fallback leaves no native lane");
        coordinator.registry_mut().publish();
        let gaps: Vec<(String, String)> = coordinator
            .registry()
            .gaps()
            .iter()
            .map(|gap| (gap.subject.clone(), gap.reason.clone()))
            .collect();
        let (_, reason) = gaps
            .iter()
            .find(|(subject, _)| subject == "native usage feed unavailable")
            .expect("fallback records a named gap");
        assert!(
            reason.contains("call counts unavailable on this host"),
            "{reason}"
        );
    }
    for (mode, stage, errno) in [
        (
            CaptureMode::Auto,
            MultiHostStage::SelfLink,
            Some(libc::EPERM),
        ),
        (
            CaptureMode::Native,
            MultiHostStage::SelfLink,
            Some(libc::EOPNOTSUPP),
        ),
        (
            CaptureMode::Native,
            MultiHostStage::SelfLink,
            Some(libc::EINVAL),
        ),
    ] {
        let refusal = MultiHostRefusal::for_test(stage, errno);
        let error = open_native_lane_with(
            mode,
            BackendSelection::Auto,
            Scope::System,
            &mut coordinator(),
            |_, _, _| Err(refusal.into()),
        )
        .err()
        .expect("denied/native host refusal stays fatal");
        assert_eq!(
            error.downcast_ref::<MultiHostRefusal>(),
            Some(&refusal),
            "{error:#}"
        );
    }
}

#[test]
fn pid_auto_uses_counts_gap_on_old_kernel_host_refusal() {
    use crate::attach::{BackendSelection, MultiHostRefusal, MultiHostStage};
    // The old-kernel wording applies on PID scope too (the PID
    // fallback below it keeps the generic wording for other
    // causes, covered by the auto_pid tests).
    let mut coordinator = coordinator();
    let refusal = MultiHostRefusal::for_test(MultiHostStage::SelfLink, Some(libc::EINVAL));
    let lane = open_native_lane_with(
        CaptureMode::Auto,
        BackendSelection::Auto,
        Scope::Pid(std::process::id()),
        &mut coordinator,
        |_, _, _| Err(refusal.into()),
    )
    .expect("pid auto falls back to scan on old-kernel host refusal");
    assert!(lane.is_none(), "fallback leaves no native lane");
    coordinator.registry_mut().publish();
    let gaps: Vec<(String, String)> = coordinator
        .registry()
        .gaps()
        .iter()
        .map(|gap| (gap.subject.clone(), gap.reason.clone()))
        .collect();
    let (_, reason) = gaps
        .iter()
        .find(|(subject, _)| subject == "native usage feed unavailable")
        .expect("fallback records a named gap");
    assert!(
        reason.contains("call counts unavailable on this host"),
        "{reason}"
    );
}

#[test]
fn old_kernel_gap_names_the_host_without_scan_advice() {
    use crate::attach::{BackendSelection, MultiHostRefusal, MultiHostStage};
    // ENOSYS may be a seccomp mask rather than kernel age, so the
    // gap names the host; and a run that already fell back to scan
    // must not advise running the scan lane.
    for (stage, errno) in [
        (MultiHostStage::ProgramLoad, Some(libc::EOPNOTSUPP)),
        (MultiHostStage::ProgramLoad, Some(libc::ENOSYS)),
        (MultiHostStage::SelfLink, Some(libc::EINVAL)),
    ] {
        let mut coordinator = coordinator();
        let refusal = MultiHostRefusal::for_test(stage, errno);
        let lane = open_native_lane_with(
            CaptureMode::Auto,
            BackendSelection::Auto,
            Scope::System,
            &mut coordinator,
            |_, _, _| Err(refusal.into()),
        )
        .expect("system auto falls back to scan on old-kernel host refusal");
        assert!(lane.is_none(), "fallback leaves no native lane");
        coordinator.registry_mut().publish();
        let reason = coordinator
            .registry()
            .gaps()
            .iter()
            .find(|gap| gap.subject == "native usage feed unavailable")
            .map(|gap| gap.reason.clone())
            .expect("fallback records a named gap");
        assert!(
            reason.contains("call counts unavailable on this host:"),
            "{reason}"
        );
        assert!(
            !reason.contains("inventory --capture scan"),
            "a run that already fell back must not advise scan: {reason}"
        );
    }
}

#[test]
fn cgroup_auto_falls_back_to_scan_on_old_kernel_host_refusal() {
    use crate::attach::{BackendSelection, MultiHostRefusal, MultiHostStage};
    use std::sync::Arc;
    // The old-kernel fallback covers every scope: a cgroup auto
    // capture on a host without live support scans with the named
    // counts gap instead of refusing.
    let root = tempfile::tempdir().unwrap();
    let dir = Arc::new(std::fs::File::open(root.path()).unwrap());
    for (stage, errno) in [
        (MultiHostStage::ProgramLoad, Some(libc::EOPNOTSUPP)),
        (MultiHostStage::SelfLink, Some(libc::EINVAL)),
    ] {
        let mut coordinator = coordinator();
        let refusal = MultiHostRefusal::for_test(stage, errno);
        let scope = Scope::Cgroup {
            id: 0,
            path: root.path().to_path_buf(),
            dir: dir.clone(),
        };
        let lane = open_native_lane_with(
            CaptureMode::Auto,
            BackendSelection::Auto,
            scope,
            &mut coordinator,
            |_, _, _| Err(refusal.into()),
        )
        .expect("cgroup auto falls back to scan on old-kernel host refusal");
        assert!(lane.is_none(), "fallback leaves no native lane");
        coordinator.registry_mut().publish();
        let reason = coordinator
            .registry()
            .gaps()
            .iter()
            .find(|gap| gap.subject == "native usage feed unavailable")
            .map(|gap| gap.reason.clone())
            .expect("fallback records a named gap");
        assert!(
            reason.contains("call counts unavailable on this host:"),
            "{reason}"
        );
    }
    // A denied cgroup auto capture stays fatal: a capable but
    // confined host must refuse rather than silently degrade.
    let refusal = MultiHostRefusal::for_test(MultiHostStage::SelfLink, Some(libc::EPERM));
    let scope = Scope::Cgroup {
        id: 0,
        path: root.path().to_path_buf(),
        dir: dir.clone(),
    };
    let error = open_native_lane_with(
        CaptureMode::Auto,
        BackendSelection::Auto,
        scope,
        &mut coordinator(),
        |_, _, _| Err(refusal.into()),
    )
    .err()
    .expect("denied cgroup auto refusal stays fatal");
    assert_eq!(
        error.downcast_ref::<MultiHostRefusal>(),
        Some(&refusal),
        "{error:#}"
    );
}

#[test]
fn system_auto_run_falls_back_to_scan_on_unavailable_host() {
    use crate::attach::{BackendSelection, MultiHostRefusal, MultiHostStage};
    let refusal = MultiHostRefusal::for_test(MultiHostStage::SelfLink, Some(libc::EOPNOTSUPP));
    let mut stdout = Vec::new();
    let code = super::native_preparation_test::with(
        move |_, _, _, _| Err(refusal.into()),
        || {
            run_with_terminal_budget(
                InspectScope::System,
                &[],
                &[],
                &[],
                &[],
                &[],
                &HookRegistry::builtin(),
                true,
                Some(1),
                None,
                inventory_endpoint_budget(None).unwrap(),
                None,
                None,
                false,
                None,
                None,
                None,
                None,
                CaptureMode::Auto,
                BackendSelection::Singles,
                None,
                false,
                &|| false,
                &|| false,
                false,
                &mut WriterStdout(&mut stdout),
                &DashboardIo::stdio(),
                DiagnosticRequest::disabled(),
                None,
                &|| {
                    Err(MultiHostRefusal::for_test(
                        MultiHostStage::SelfLink,
                        Some(libc::EOPNOTSUPP),
                    ))
                },
                None,
                None,
                false,
                false,
                false,
                None,
            )
        },
    )
    .expect("system auto run falls back to scan on unavailable host");
    assert_eq!(code, 0);
    let document: serde_json::Value = serde_json::from_slice(&stdout).unwrap();
    assert_scan_fallback(&document);
    let gaps = document["gaps"].as_array().cloned().unwrap_or_default();
    let gap = gaps
        .iter()
        .find(|gap| gap["subject"] == "native usage feed unavailable")
        .expect("fallback records a named gap");
    assert!(
        gap["reason"]
            .as_str()
            .unwrap_or_default()
            .contains("call counts unavailable on this host"),
        "{}",
        gap["reason"]
    );
    assert!(document.get("modules").is_some());
    assert!(document.get("callers").is_some());
    assert!(document.get("edges").is_some());
}

/// The native lane sheds the transient startup grant once attach
/// completes, mirroring the profile/trace/run post-setup drop: a
/// multi lane drops `CAP_SYS_ADMIN`, a singles lane keeps it for
/// dynamic perf re-attach. Fails while the preparation success
/// path never drops.
#[test]
fn inventory_native_lane_sheds_transient_sys_admin_after_attach() {
    let body = pin_body(
        crate::test_support::split_sources::read("src/inventory/mod.rs"),
        "fn open_native_lane_with(",
        "\n}\n",
    )
    .expect("open_native_lane_with body");
    assert!(
        body.contains("post_setup_keep"),
        "the native lane must shed via post_setup_keep after attach"
    );
    assert!(
        body.contains("drop_to_keep"),
        "the shed must drop via drop_to_keep"
    );
    assert!(
        body.contains("AttachBackend::Multi") || body.contains("backend.backend"),
        "the shed must use the lane's actual backend (multi sheds, singles keeps)"
    );
}

/// The native lane skips its post-setup drop when the sets are
/// already at keep, like the session shed: a no-op shed must not
/// fire post-shed hooks for a capture that never shed.
#[test]
fn inventory_native_lane_skips_the_drop_when_sets_are_already_at_keep() {
    let body = pin_body(
        crate::test_support::split_sources::read("src/inventory/mod.rs"),
        "fn open_native_lane_with(",
        "\n}\n",
    )
    .expect("open_native_lane_with body");
    assert!(
        body.contains("post_setup_shed_needed"),
        "the native lane must skip a no-op post-setup shed"
    );
}
