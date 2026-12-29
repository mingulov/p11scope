
/// Terminal pipeline twin (fix6, strengthened fix7): an injected
/// terminal fatal after N captured calls still drains and publishes
/// the report with those N calls, then returns the fatal (nonzero
/// exit unchanged). Root drain, event drain, and publication all
/// run after the failed discovery phase.
///
/// Fix7 strengthens the discovery phase: the failing quantum
/// returns the COMMITTED plan (slot 0, gone from the new plan)
/// alongside the fatal, and the publish closure proves the wrapper
/// synchronized that plan first — the slot-0 aggregates are purged
/// before the report seals. Deleting the sync (or syncing a stale
/// plan) leaves the aggregates behind and fails here.
#[test]
fn terminal_fatal_drains_publishes_then_returns_fatal() {
    struct Ctx {
        calls: u64,
        order: Vec<&'static str>,
        published_calls: Option<u64>,
        synced_at_publish: Option<bool>,
        committed: crate::plan::AttachPlan,
    }
    let plan_v1 = crate::plan::AttachPlan::from_slots(vec![crate::plan::Slot {
        index: 0,
        descriptor_index: crate::kinds::function_id("C_OpenSession").unwrap() + 1,
        object: crate::plan::TEST_PINNED_OBJECT,
        object_path: "/opt/p11.so".into(),
        file_offset: 0x10,
        names: vec!["C_OpenSession".into()],
        aliased: false,
        semantics: crate::kinds::descriptor("C_OpenSession").unwrap(),
        semantic_authorized: true,
        semantic_ambiguous: false,
        fork_safe: true,
        module_ids: vec![crate::plan::ModuleId(0)],
    }]);
    // The committed plan: earlier quanta dropped slot 0.
    let plan_v2 = crate::plan::AttachPlan::from_slots(vec![]);
    let mut state = semantics::State::new(&plan_v1);
    let probe = p11scope_ebpf_common::Event {
        cgroup_id: 41,
        ..Default::default()
    };
    state.observe_process(semantics::ProcessKey::from_pid(100), &probe);
    assert!(
        state.cgroups().contains_key(&41),
        "setup: the aggregate exists before the terminal"
    );
    let domain = crate::events::EventsDomain::test_standin(1);
    let mut tracker = process::Tracker::for_producer(domain, process::PRODUCER_HISTORY_LIMIT);
    let mut malformed_records: u64 = 0;
    let mut scheduling = SchedulingAccumulator::default();
    let mut consumers = CaptureConsumers {
        state: &mut state,
        tracker: &mut tracker,
        tracer: None,
        malformed_records: &mut malformed_records,
        scheduling: &mut scheduling,
        stop_quiescence: render::StopQuiescence::default(),
    };
    let mut ctx = Ctx {
        calls: 7,
        order: Vec::new(),
        published_calls: None,
        synced_at_publish: None,
        committed: plan_v2,
    };
    let mut diagnostics: Vec<u8> = Vec::new();
    let result: Result<&'static str> = drain_capture_terminal_with(
        &mut ctx,
        &mut consumers,
        None,
        &mut diagnostics,
        |ctx, _consumers, _quiesced| {
            ctx.order.push("discovery");
            Ok(TerminalDiscoveryOutcome {
                plan_changed: true,
                plan: &ctx.committed,
                fatal: Some(ObserverFatal::for_test(
                    "injected terminal fatal".to_string(),
                )),
            })
        },
        |ctx, _consumers| {
            ctx.order.push("root");
            (Ok(OriginalRootDrain::Absent), None)
        },
        |_| panic!("no root gap on a clean root drain"),
        |ctx, _consumers| {
            ctx.order.push("drain");
            Ok(())
        },
        |_| panic!("no drain gap on a clean event drain"),
        |ctx, consumers| {
            ctx.order.push("publish");
            ctx.published_calls = Some(ctx.calls);
            ctx.synced_at_publish = Some(consumers.state.cgroups().is_empty());
            Ok("report")
        },
    );
    let error = match result {
        Ok(_) => panic!("the fatal returns after publication"),
        Err(error) => error,
    };
    assert!(
        error.is::<ObserverFatal>(),
        "the fatal exit status is preserved: {error:#}"
    );
    assert_eq!(
        ctx.order,
        ["discovery", "root", "drain", "publish"],
        "every terminal phase ran despite the fatal"
    );
    assert_eq!(
        ctx.published_calls,
        Some(7),
        "the report publishes with the N captured calls"
    );
    assert_eq!(
        ctx.synced_at_publish,
        Some(true),
        "the committed plan synchronized before publication"
    );
}

/// Healthy twin: the same committed-plan change without a fatal
/// syncs, publishes, and returns Ok. Guards the one-sequence
/// refactor against changing healthy behavior.
#[test]
fn terminal_healthy_plan_change_syncs_and_publishes() {
    let plan_v1 = crate::plan::AttachPlan::from_slots(vec![crate::plan::Slot {
        index: 0,
        descriptor_index: crate::kinds::function_id("C_OpenSession").unwrap() + 1,
        object: crate::plan::TEST_PINNED_OBJECT,
        object_path: "/opt/p11.so".into(),
        file_offset: 0x10,
        names: vec!["C_OpenSession".into()],
        aliased: false,
        semantics: crate::kinds::descriptor("C_OpenSession").unwrap(),
        semantic_authorized: true,
        semantic_ambiguous: false,
        fork_safe: true,
        module_ids: vec![crate::plan::ModuleId(0)],
    }]);
    let plan_v2 = crate::plan::AttachPlan::from_slots(vec![]);
    let mut state = semantics::State::new(&plan_v1);
    let probe = p11scope_ebpf_common::Event {
        cgroup_id: 41,
        ..Default::default()
    };
    state.observe_process(semantics::ProcessKey::from_pid(100), &probe);
    assert!(state.cgroups().contains_key(&41));
    let domain = crate::events::EventsDomain::test_standin(1);
    let mut tracker = process::Tracker::for_producer(domain, process::PRODUCER_HISTORY_LIMIT);
    let mut malformed_records: u64 = 0;
    let mut scheduling = SchedulingAccumulator::default();
    let mut consumers = CaptureConsumers {
        state: &mut state,
        tracker: &mut tracker,
        tracer: None,
        malformed_records: &mut malformed_records,
        scheduling: &mut scheduling,
        stop_quiescence: render::StopQuiescence::default(),
    };
    struct Ctx {
        order: Vec<&'static str>,
        committed: crate::plan::AttachPlan,
    }
    let mut ctx = Ctx {
        order: Vec::new(),
        committed: plan_v2,
    };
    let mut diagnostics: Vec<u8> = Vec::new();
    let result: Result<&'static str> = drain_capture_terminal_with(
        &mut ctx,
        &mut consumers,
        None,
        &mut diagnostics,
        |ctx, _consumers, _quiesced| {
            ctx.order.push("discovery");
            Ok(TerminalDiscoveryOutcome {
                plan_changed: true,
                plan: &ctx.committed,
                fatal: None,
            })
        },
        |ctx, _consumers| {
            ctx.order.push("root");
            (Ok(OriginalRootDrain::Absent), None)
        },
        |_| panic!("no root gap on a clean root drain"),
        |ctx, _consumers| {
            ctx.order.push("drain");
            Ok(())
        },
        |_| panic!("no drain gap on a clean event drain"),
        |ctx, consumers| {
            ctx.order.push("publish");
            assert!(
                consumers.state.cgroups().is_empty(),
                "the committed plan synchronized before publication"
            );
            Ok("report")
        },
    );
    assert_eq!(result.unwrap(), "report");
    assert_eq!(ctx.order, ["discovery", "root", "drain", "publish"]);
}

/// An exec failure names the errno in words, so a script the
/// target account cannot reach reads `Permission denied`.
#[test]
fn exec_failure_names_the_errno_text() {
    let failure = ExecFailure {
        errno: libc::EACCES,
        exit_code: 127,
    };
    assert_eq!(
        failure.to_string(),
        "exec failed with errno 13 (Permission denied) and exit status 127"
    );
}

#[test]
fn signal_observed_before_handoff_rejects_the_handoff_boundary() {
    let signals = SignalState::new();
    signals.observe(libc::SIGTERM);
    assert!(!signals.claim_handoff());
}

#[test]
fn path_absolute_shebang_retarget_and_exec_chain_prearm_classification_is_conservative() {
    let path = PreparedExecutable::resolve("sh".as_ref()).unwrap().unwrap();
    assert!(path.path().is_absolute());
    let _: &Path = path.interpreter();
    assert!(path.interpreter_file().metadata().is_ok());
    assert!(path.unchanged().unwrap());
    assert!(
        PreparedExecutable::resolve("/bin/sh".as_ref())
            .unwrap()
            .is_some()
    );

    let directory = tempfile::tempdir().unwrap();
    let script = directory.path().join("script");
    std::fs::write(&script, "#!/bin/sh\nexit 0\n").unwrap();
    let mut permissions = std::fs::metadata(&script).unwrap().permissions();
    permissions.set_mode(0o700);
    std::fs::set_permissions(&script, permissions).unwrap();
    assert!(
        PreparedExecutable::resolve(script.as_os_str())
            .unwrap()
            .is_none()
    );

    let target = directory.path().join("target");
    std::fs::copy("/bin/true", &target).unwrap();
    let pinned = PreparedExecutable::resolve(target.as_os_str())
        .unwrap()
        .unwrap();
    let replacement = directory.path().join("replacement");
    std::fs::copy("/bin/false", &replacement).unwrap();
    std::fs::rename(&replacement, &target).unwrap();
    assert!(
        !pinned.unchanged().unwrap(),
        "a retargeted path must not pre-arm"
    );

    let sleeper_dir = tempfile::tempdir().unwrap();
    let sleeper = build_sleeper(sleeper_dir.path());
    let sleeper = sleeper.to_str().unwrap();
    let mut direct = spawn(sleeper, &[]);
    direct.release().unwrap();
    assert!(direct.revalidate_after_exec().unwrap());
    direct.terminate_and_reap().unwrap();

    let mut chain = spawn("/bin/sh", &["-c", "exec /bin/sleep 1"]);
    chain.release().unwrap();
    let sleep_path = std::fs::canonicalize("/bin/sleep").unwrap();
    wait_until(
        || {
            std::fs::read_link(format!("/proc/{}/exe", chain.pid()))
                .is_ok_and(|path| path == sleep_path)
        },
        "the shell never completed its second exec",
    );
    assert!(!chain.revalidate_after_exec().unwrap());
    chain.terminate_and_reap().unwrap();
}

/// Launch reads are capped: a binary past the launch snapshot cap
/// declines preparation (ordinary live discovery runs instead)
/// rather than reading the whole file into memory.
#[test]
fn oversized_launch_binary_declines_preparation() {
    let directory = tempfile::tempdir().unwrap();
    let huge = directory.path().join("huge");
    std::fs::copy("/bin/true", &huge).unwrap();
    std::fs::OpenOptions::new()
        .write(true)
        .open(&huge)
        .unwrap()
        .set_len(300 * 1024 * 1024)
        .unwrap();
    assert!(
        PreparedExecutable::resolve(huge.as_os_str())
            .unwrap()
            .is_none(),
        "a 300 MiB launch file must fall back to ordinary discovery"
    );
}

/// The processor is judged the same on both sides of the snapshot cap: a
/// 32-bit file for x86-64 is no program that the readers take.
#[test]
fn an_oversized_file_for_the_wrong_processor_is_refused() {
    let directory = tempfile::tempdir().unwrap();
    let huge = directory.path().join("x32");
    let mut header = [0u8; 20];
    header[..6].copy_from_slice(b"\x7fELF\x01\x01");
    header[18] = 62;
    std::fs::write(&huge, header).unwrap();
    let file = std::fs::OpenOptions::new()
        .write(true)
        .open(&huge)
        .unwrap();
    file.set_len(300 * 1024 * 1024).unwrap();
    assert!(!is_elf_launch(&File::open(&huge).unwrap()));
}

/// Important-1: a spawned size decline records its cause for the
/// engine's truthful PARTIAL reason (not the generic non-ELF text).
/// Small targets record no size decline.
#[test]
fn oversized_launch_records_its_size_decline_for_the_engine() {
    let directory = tempfile::tempdir().unwrap();
    let huge = directory.path().join("huge");
    std::fs::copy("/bin/true", &huge).unwrap();
    std::fs::OpenOptions::new()
        .write(true)
        .open(&huge)
        .unwrap()
        .set_len(300 * 1024 * 1024)
        .unwrap();
    let mut child = spawn(huge.to_str().unwrap(), &[]);
    assert!(
        child.prepared_executable().is_none(),
        "a 300 MiB target declines preparation"
    );
    assert!(
        child.launch_exceeds_snapshot_cap(),
        "the size decline must be recorded for the engine's PARTIAL reason"
    );
    child.release().unwrap();
    child.terminate_and_reap().unwrap();
    let mut small = spawn("/bin/true", &[]);
    assert!(
        !small.launch_exceeds_snapshot_cap(),
        "a small target records no size decline"
    );
    small.release().unwrap();
    small.terminate_and_reap().unwrap();
}

/// The launch classifier verifies huge files from bounded sniffs,
/// never a whole read: valid magic classifies (the kernel decides
/// the rest at exec), garbage refuses fast.
#[test]
fn oversized_launch_file_classifies_from_bounded_sniffs() {
    use std::os::unix::fs::{FileExt as _, PermissionsExt as _};
    let directory = tempfile::tempdir().unwrap();
    let huge = directory.path().join("huge");
    std::fs::copy("/bin/true", &huge).unwrap();
    std::fs::OpenOptions::new()
        .write(true)
        .open(&huge)
        .unwrap()
        .set_len(300 * 1024 * 1024)
        .unwrap();
    let file = std::fs::File::open(&huge).unwrap();
    assert_eq!(
        classify_launch_file(&file).unwrap().0,
        LaunchKind::Elf,
        "a huge valid binary still launches"
    );
    // Valid ELF magic with garbage tables: the bounded sniff
    // classifies ELF (exec decides), where a whole read refuses.
    let garbage = directory.path().join("garbage");
    std::fs::copy("/bin/true", &garbage).unwrap();
    {
        let writer = std::fs::OpenOptions::new()
            .write(true)
            .open(&garbage)
            .unwrap();
        writer.set_len(300 * 1024 * 1024).unwrap();
        // e_phoff past the end: no full parse could validate this.
        writer.write_at(&u64::MAX.to_le_bytes(), 32).unwrap();
        let mut permissions = std::fs::metadata(&garbage).unwrap().permissions();
        permissions.set_mode(0o755);
        std::fs::set_permissions(&garbage, permissions).unwrap();
    }
    let file = std::fs::File::open(&garbage).unwrap();
    assert_eq!(
        classify_launch_file(&file).unwrap().0,
        LaunchKind::Elf,
        "magic-bearing huge files defer to exec"
    );
    // No magic at all still refuses fast.
    let text = directory.path().join("text");
    std::fs::write(&text, b"not an executable at all\n").unwrap();
    std::fs::OpenOptions::new()
        .write(true)
        .open(&text)
        .unwrap()
        .set_len(300 * 1024 * 1024)
        .unwrap();
    let mut permissions = std::fs::metadata(&text).unwrap().permissions();
    permissions.set_mode(0o755);
    std::fs::set_permissions(&text, permissions).unwrap();
    let file = std::fs::File::open(&text).unwrap();
    assert!(classify_launch_file(&file).is_err());
}

/// Growth between the launch gate and the read still declines: the
/// capped read enforces the cap at the read call, so a file the gate
/// saw small but the read finds huge falls back to ordinary
/// discovery instead of sizing a whole read from stat. Phased so the
/// small/huge outcomes are deterministic: main flips the phase and
/// waits for the size to land before resolving; the racing phase then
/// toggles under live resolves for liveness only.
#[test]
fn launch_resolve_survives_mid_read_growth() {
    use std::sync::Arc;
    use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
    const HUGE: u64 = 300 * 1024 * 1024;
    let directory = tempfile::tempdir().unwrap();
    let target = directory.path().join("target");
    std::fs::copy("/bin/true", &target).unwrap();
    let pristine = std::fs::metadata(&target).unwrap().len();
    // The writer never truncates below the pristine size, so the
    // bytes stay a valid ELF in every phase; only the length moves.
    let phase = Arc::new(AtomicU64::new(0));
    let done = Arc::new(AtomicBool::new(false));
    let writer = {
        let phase = Arc::clone(&phase);
        let done = Arc::clone(&done);
        let handle = std::fs::OpenOptions::new()
            .write(true)
            .open(&target)
            .unwrap();
        std::thread::spawn(move || {
            let mut toggle = false;
            while !done.load(Ordering::Relaxed) {
                let len = match phase.load(Ordering::Relaxed) {
                    0 => pristine,
                    1 => HUGE,
                    _ => {
                        toggle = !toggle;
                        if toggle { HUGE } else { pristine }
                    }
                };
                let _ = handle.set_len(len);
            }
        })
    };
    let await_size = |want: u64| {
        for _ in 0..10_000_000 {
            if std::fs::metadata(&target).unwrap().len() == want {
                return;
            }
            std::thread::yield_now();
        }
        panic!("the writer never served {want}");
    };
    // Small: resolves complete (whatever they decide for /bin/true).
    phase.store(0, Ordering::Relaxed);
    await_size(pristine);
    for _ in 0..3 {
        let _ = PreparedExecutable::resolve(target.as_os_str()).unwrap();
    }
    // Huge: every resolve declines to ordinary discovery.
    phase.store(1, Ordering::Relaxed);
    await_size(HUGE);
    for _ in 0..3 {
        assert!(
            PreparedExecutable::resolve(target.as_os_str())
                .unwrap()
                .is_none(),
            "a 300 MiB launch file declines preparation"
        );
    }
    // Racing: toggling under live resolves never hangs or errors;
    // each resolve either prepares or declines.
    phase.store(2, Ordering::Relaxed);
    for _ in 0..8 {
        let _ = PreparedExecutable::resolve(target.as_os_str()).unwrap();
    }
    done.store(true, Ordering::Relaxed);
    writer.join().unwrap();
}

/// fix3: a pandoc-shaped ELF (11.5 MB `.dynsym` / 43.7 MB `.dynstr`,
/// 55 MB sparse) classifies as ELF for launch: span size never
/// refuses an owned command.
#[test]
fn pandoc_shaped_elf_classifies_as_elf_for_launch() {
    use std::os::unix::fs::PermissionsExt as _;
    let directory = tempfile::tempdir().unwrap();
    let path = directory.path().join("pandoc-shaped");
    const DYNSYM_BYTES: u64 = 11_497_776;
    const DYNSTR_BYTES: u64 = 43_660_724;
    const DYNSYM_OFF: u64 = 4096;
    const DYNSTR_OFF: u64 = DYNSYM_OFF + DYNSYM_BYTES;
    let mut header = [0u8; 64];
    header[0..4].copy_from_slice(b"\x7fELF");
    header[4] = 2;
    header[5] = 1;
    header[6] = 1;
    header[16..18].copy_from_slice(&2u16.to_le_bytes());
    header[18..20].copy_from_slice(&62u16.to_le_bytes());
    header[20..24].copy_from_slice(&1u32.to_le_bytes());
    header[40..48].copy_from_slice(&64u64.to_le_bytes());
    header[52..54].copy_from_slice(&64u16.to_le_bytes());
    header[54..56].copy_from_slice(&56u16.to_le_bytes());
    header[58..60].copy_from_slice(&64u16.to_le_bytes());
    header[60..62].copy_from_slice(&4u16.to_le_bytes());
    header[62..64].copy_from_slice(&3u16.to_le_bytes());
    let mut shdr1 = [0u8; 64];
    shdr1[4..8].copy_from_slice(&11u32.to_le_bytes());
    shdr1[8..16].copy_from_slice(&2u64.to_le_bytes());
    shdr1[24..32].copy_from_slice(&DYNSYM_OFF.to_le_bytes());
    shdr1[32..40].copy_from_slice(&DYNSYM_BYTES.to_le_bytes());
    shdr1[40..44].copy_from_slice(&2u32.to_le_bytes());
    shdr1[48..56].copy_from_slice(&8u64.to_le_bytes());
    shdr1[56..64].copy_from_slice(&24u64.to_le_bytes());
    let mut shdr2 = [0u8; 64];
    shdr2[4..8].copy_from_slice(&3u32.to_le_bytes());
    shdr2[8..16].copy_from_slice(&2u64.to_le_bytes());
    shdr2[24..32].copy_from_slice(&DYNSTR_OFF.to_le_bytes());
    shdr2[32..40].copy_from_slice(&DYNSTR_BYTES.to_le_bytes());
    shdr2[48..56].copy_from_slice(&1u64.to_le_bytes());
    let mut shdr3 = [0u8; 64];
    shdr3[4..8].copy_from_slice(&3u32.to_le_bytes());
    shdr3[24..32].copy_from_slice(&320u64.to_le_bytes());
    shdr3[32..40].copy_from_slice(&11u64.to_le_bytes());
    shdr3[48..56].copy_from_slice(&1u64.to_le_bytes());
    let file = std::fs::File::create(&path).unwrap();
    use std::io::Write as _;
    let mut out = std::io::BufWriter::new(&file);
    out.write_all(&header).unwrap();
    out.write_all(&[0u8; 64]).unwrap();
    out.write_all(&shdr1).unwrap();
    out.write_all(&shdr2).unwrap();
    out.write_all(&shdr3).unwrap();
    out.write_all(b"\0.shstrtab\0").unwrap();
    out.flush().unwrap();
    drop(out);
    std::fs::OpenOptions::new()
        .write(true)
        .open(&path)
        .unwrap()
        .set_len(DYNSTR_OFF + DYNSTR_BYTES)
        .unwrap();
    let mut permissions = std::fs::metadata(&path).unwrap().permissions();
    permissions.set_mode(0o755);
    std::fs::set_permissions(&path, permissions).unwrap();
    let file = std::fs::File::open(&path).unwrap();
    assert_eq!(
        classify_launch_file(&file).unwrap().0,
        LaunchKind::Elf,
        "pandoc-sized spans must not refuse launch classification"
    );
}

/// Hermetic long-running child: this host's `/bin/sleep` is a uutils
/// multicall shim that dispatches on AT_EXECFN, which fd-pinned exec
/// (`execveat` + `AT_EMPTY_PATH`) leaves as an fd-based name — so it
/// exits 1 with "unknown program" under the harness while GNU sleep
/// elsewhere survives. Duration/settle tests need a child that simply
/// lives until signalled, independent of host coreutils.
fn build_sleeper(dir: &std::path::Path) -> std::path::PathBuf {
    build_sleeper_source(
        dir,
        "#include <unistd.h>\nint main(void) { for (;;) sleep(60); return 0; }\n",
    )
}

/// The same sleeper with a self-imposed lifetime: `alarm` ends it
/// after `seconds` even if every test-side cleanup was skipped (the
/// test binary itself SIGKILLed), so a probe that deliberately runs
/// without the test-death backstop leaves minutes, not days, of residue.
fn build_bounded_sleeper(dir: &std::path::Path, seconds: u32) -> std::path::PathBuf {
    build_sleeper_source(
        dir,
        &format!(
            "#include <unistd.h>\nint main(void) {{ alarm({seconds}); for (;;) sleep(60); return 0; }}\n"
        ),
    )
}

fn build_sleeper_source(dir: &std::path::Path, text: &str) -> std::path::PathBuf {
    let source = dir.join("sleeper.c");
    let binary = dir.join("sleeper");
    std::fs::write(&source, text).unwrap();
    assert!(
        std::process::Command::new("gcc")
            .args(["-O0", "-o"])
            .arg(&binary)
            .arg(&source)
            .status()
            .unwrap()
            .success()
    );
    binary
}

#[test]
fn duration_and_forwarded_signals_have_one_owned_cleanup_route() {
    let fixture_dir = tempfile::tempdir().unwrap();
    let sleeper = build_sleeper(fixture_dir.path());
    let sleeper = sleeper.to_str().unwrap();
    let mut running = spawn(sleeper, &[]);
    running.release().unwrap();
    assert_eq!(
        running
            .wait_for(Some(Duration::from_millis(10)), false)
            .unwrap(),
        ChildOutcome::TimedOutRunning
    );
    assert!(running.still_running());
    running
        .terminate_with_grace(Duration::from_millis(10))
        .unwrap();
    assert!(running.is_reaped());

    let directory = tempfile::tempdir().unwrap();
    let ready = directory.path().join("interrupt-ready");
    let mut interrupted = spawn(
        "/bin/sh",
        &[
            "-c",
            &format!(
                "trap '' INT; : > {}; while :; do sleep 1; done",
                ready.display()
            ),
        ],
    );
    interrupted.release().unwrap();
    wait_until(
        || ready.exists(),
        "the SIGINT fixture never installed its trap",
    );
    interrupted.forward_signal(libc::SIGINT).unwrap();
    interrupted.forward_signal(libc::SIGKILL).unwrap();
    assert_eq!(
        interrupted.wait_for(None, false).unwrap(),
        ChildOutcome::Exited(128 + libc::SIGKILL)
    );

    let mut terminated = spawn("/bin/sleep", &["10"]);
    terminated.release().unwrap();
    terminated.forward_signal(libc::SIGTERM).unwrap();
    assert_eq!(
        terminated.wait_for(None, false).unwrap(),
        ChildOutcome::Exited(128 + libc::SIGTERM)
    );

    let term_ready = directory.path().join("term-ready");
    let mut term_ignoring = spawn(
        "/bin/sh",
        &[
            "-c",
            &format!(
                "trap '' TERM; : > {}; while :; do sleep 1; done",
                term_ready.display()
            ),
        ],
    );
    term_ignoring.release().unwrap();
    wait_until(
        || term_ready.exists(),
        "the TERM fixture never installed its trap",
    );
    assert_eq!(
        term_ignoring
            .terminate_with_grace(Duration::from_millis(10))
            .unwrap(),
        128 + libc::SIGKILL
    );
}

#[test]
fn reap_only_after_escalated_signal_reaps_pidfd_ready_child() {
    let directory = tempfile::tempdir().unwrap();
    let ready = directory.path().join("ready");
    let mut child = spawn(
        "/bin/sh",
        &[
            "-c",
            &format!("trap '' INT; : > {}; while :; do :; done", ready.display()),
        ],
    );
    child.release().unwrap();
    wait_until(|| ready.exists(), "the SIGINT fixture never became ready");

    child.forward_signal(libc::SIGINT).unwrap();
    child.forward_signal(libc::SIGKILL).unwrap();
    wait_until(
        || child.pin.wait_ready(Some(Duration::ZERO)).unwrap(),
        "the escalated child pidfd never became ready",
    );

    assert_eq!(child.reap_after_escalation().unwrap(), 128 + libc::SIGKILL);
    assert!(child.is_reaped());
}

#[test]
fn signal_settlement_forwards_the_second_sigint_as_escalation() {
    let directory = tempfile::tempdir().unwrap();
    let ready = directory.path().join("ready");
    let first_signal = directory.path().join("first-signal");
    let mut child = spawn(
        "/bin/sh",
        &[
            "-c",
            &format!(
                "trap ': > {}' INT; : > {}; while :; do sleep 1; done",
                first_signal.display(),
                ready.display(),
            ),
        ],
    );
    child.release().unwrap();
    wait_until(|| ready.exists(), "the SIGINT fixture never became ready");

    let signals = Arc::new(SignalState::new());
    signals.observe(libc::SIGINT);
    let observed = Arc::clone(&signals);
    let sender = std::thread::spawn(move || {
        wait_until(
            || first_signal.exists(),
            "settlement never forwarded the first SIGINT",
        );
        observed.observe(libc::SIGINT);
    });
    assert_eq!(
        settle_after_signal(&mut child, &signals).unwrap(),
        ChildOutcome::Exited(128 + libc::SIGKILL)
    );
    sender.join().unwrap();
    assert!(
        !child.sent_kill,
        "the second stop ended the command, not the end of the waiting time"
    );
}

/// A service manager asks with SIGTERM; a second one means the same as a
/// second Ctrl-C: the command is not waited for any longer.
#[test]
fn a_second_sigterm_ends_the_command_like_a_second_ctrl_c() {
    let directory = tempfile::tempdir().unwrap();
    let ready = directory.path().join("ready");
    let mut child = spawn(
        "/bin/sh",
        &[
            "-c",
            &format!("trap '' TERM; : > {}; sleep 300", ready.display()),
        ],
    );
    child.release().unwrap();
    wait_until(|| ready.exists(), "the SIGTERM fixture never became ready");
    let signals = SignalState::new();
    signals.observe(libc::SIGTERM);
    signals.observe(libc::SIGTERM);
    assert_eq!(
        settle_after_signal_with_grace(&mut child, &signals, Duration::from_secs(60)).unwrap(),
        ChildOutcome::Exited(128 + libc::SIGKILL)
    );
    assert!(!child.sent_kill, "the command was waited for");
    assert!(child.is_reaped());
}

#[test]
fn signal_settlement_observes_second_sigint_during_fallback_term_grace() {
    let directory = tempfile::tempdir().unwrap();
    let ready = directory.path().join("ready");
    // `sleep` instead of a busy loop: no CPU burn, identical signal
    // behavior for this test (INT/TERM ignored; SIGKILL via group
    // escalation still lands; the group kill covers the extra process).
    let mut child = spawn(
        "/bin/sh",
        &[
            "-c",
            &format!("trap '' INT TERM; : > {}; sleep 300", ready.display(),),
        ],
    );
    // Generous setup-only budgets: handoff and ready-file latency prove
    // nothing about second-SIGINT settlement, so they must not be able
    // to fail the test. The settlement bounds below are untouched.
    child
        .release_until(Instant::now() + Duration::from_secs(60), || None)
        .unwrap();
    wait_until_with_timeout(
        || ready.exists(),
        Duration::from_secs(30),
        "the SIGINT fixture never became ready",
    );

    let signals = Arc::new(SignalState::new());
    signals.observe(libc::SIGINT);
    let observed = Arc::clone(&signals);
    let mut fallback_terms = 0;
    assert_eq!(
        settle_after_signal_with_grace_and(
            &mut child,
            &signals,
            Duration::from_millis(100),
            || {
                fallback_terms += 1;
                assert_eq!(
                    observed.stop_requests(),
                    1,
                    "the second SIGINT was recorded before fallback SIGTERM",
                );
                observed.observe(libc::SIGINT);
            },
        )
        .unwrap(),
        ChildOutcome::Exited(128 + libc::SIGKILL)
    );
    assert_eq!(
        fallback_terms, 1,
        "settlement did not enter fallback SIGTERM grace"
    );
    assert_eq!(signals.stop_requests(), 2);
    assert!(!child.sent_kill, "the second stop was not heard");
    assert!(child.is_reaped());
}

#[test]
fn always_wrap_reports_interruption_not_refusal_when_signalled() {
    let signals = SignalState::new();
    signals.observe(libc::SIGTERM);
    let text = format!(
        "{:#}",
        always_wrap(&signals, anyhow!("pause: pause coordination cancelled"))
    );
    assert!(
        text.contains("interrupted by SIGTERM"),
        "a signalled run must not claim refusal: {text}"
    );
    assert!(
        !text.contains("refused rather than capturing unpaused"),
        "refusal text on a signal exit is false: {text}"
    );
}

#[test]
fn always_wrap_keeps_refusal_text_without_signal() {
    let signals = SignalState::new();
    let text = format!(
        "{:#}",
        always_wrap(&signals, anyhow!("pause: something failed"))
    );
    assert!(
        text.contains("refused rather than capturing unpaused"),
        "genuine refusal text must be unchanged: {text}"
    );
}

#[test]
fn signal_settlement_forwards_the_retained_sigterm_identity() {
    let mut child = spawn("/bin/sleep", &["10"]);
    child.release().unwrap();
    let signals = SignalState::new();
    signals.observe(libc::SIGTERM);
    assert_eq!(
        settle_after_signal(&mut child, &signals).unwrap(),
        ChildOutcome::Exited(128 + libc::SIGTERM)
    );
}

#[test]
fn graceful_termination_resumes_a_stopped_child_before_sigterm() {
    let fixture_dir = tempfile::tempdir().unwrap();
    let sleeper = build_sleeper(fixture_dir.path());
    let sleeper = sleeper.to_str().unwrap();
    let mut child = spawn(sleeper, &[]);
    child.release().unwrap();
    unsafe { libc::kill(child.pid() as libc::pid_t, libc::SIGSTOP) };
    wait_until(
        || child_is_stopped(child.pid()),
        "the fixture child never entered the stopped state",
    );

    // A stopped child cannot observe SIGTERM: without a resume-first
    // it burns the whole grace window and dies by SIGKILL (137).
    assert_eq!(child.terminate_and_reap().unwrap(), 128 + libc::SIGTERM);
}
