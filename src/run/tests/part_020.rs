
/// The terminal-total fixpoint: the file record's own length feeds
/// back into the total it reports, settling across digit boundaries.
#[test]
fn resolve_terminal_sink_total_crosses_digit_boundaries() {
    // Record length = 90 fixed bytes + decimal digits of the total.
    fn fake_len(total: u64) -> usize {
        90 + total.to_string().len()
    }
    // No width change: the counted total stands.
    assert_eq!(resolve_terminal_sink_total(5, fake_len(5), fake_len), 5);
    assert_eq!(
        resolve_terminal_sink_total(100_005, fake_len(100_000), fake_len),
        100_005
    );
    // Terminal drops cross 99999 -> 100000: the file record grows one
    // byte, which is itself a missing byte.
    assert_eq!(
        resolve_terminal_sink_total(100_000, fake_len(99_999), fake_len),
        100_001
    );
    // Two widths up from the stdout copy: settles after two rounds.
    assert_eq!(
        resolve_terminal_sink_total(99_999, fake_len(9_999), fake_len),
        100_001
    );
}

#[test]
fn terminal_trace_stops_after_either_file_write_failure() {
    let (_, _, tracer) = trace_fixture();
    for allowed_lines in [0, 1] {
        let mut stdout = Vec::new();
        let mut stdout_open = true;
        let mut file = Some(FailAfterLines {
            allowed_lines,
            bytes: Vec::new(),
            attempts: Vec::new(),
        });
        assert!(
            emit_trace_terminal(
                &[],
                &tracer,
                "EVIDENCE {}",
                &mut stdout,
                &mut stdout_open,
                &mut file,
            )
            .is_err()
        );
        let file = file.unwrap();
        assert_eq!(
            file.bytes.iter().filter(|byte| **byte == b'\n').count(),
            allowed_lines
        );
        assert!(
            !String::from_utf8_lossy(&file.bytes)
                .lines()
                .any(|line| line == "EVIDENCE {}")
        );
        assert_eq!(
            file.attempts
                .iter()
                .any(|attempt| attempt.windows(11).any(|bytes| bytes == b"EVIDENCE {}")),
            allowed_lines == 1,
        );
    }
}

/// Both loops take their poll bound from the session — the quantum while
/// the producers are live, the explicit terminal bound once
/// `detach_producers` detached them all — so duration, signal and the
/// line limit are checked between quanta and the terminal drain reads
/// the detached ring within its explicit bound.
#[test]
fn every_events_poll_takes_its_bound_from_the_session() {
    use crate::events::{EventDrain, LIVE_POLL_QUANTUM, ScriptedRecords};
    for trace in [false, true] {
        let (mut state, mut tracker, mut tracer) = trace_fixture();
        let mut context = (
            false,
            EventDrain::over_test_domain(
                ScriptedRecords::events(
                    (0..LIVE_POLL_QUANTUM + 2).map(|_| call_event()),
                    usize::MAX,
                ),
                1,
            ),
        );
        let selected = std::cell::Cell::new(0);
        for (detached, want) in [(false, 2), (true, 0)] {
            context.0 = detached;
            select_and_drain_events(
                &mut context,
                |context| {
                    selected.set(selected.get() + 1);
                    crate::events::poll_quantum(context.0)
                },
                |context, quantum| {
                    assert_eq!(selected.get(), if detached { 2 } else { 1 });
                    if trace {
                        drain_trace_events_from_with_identities(
                            &mut context.1,
                            (
                                &mut None,
                                &mut state,
                                &mut tracker,
                                &Scope::Pid(7),
                                &mut tracer,
                            ),
                            None,
                            #[cfg(feature = "h6-reexec-diagnostic")]
                            None,
                            (&mut Vec::new(), &mut true, &mut None::<Vec<u8>>),
                            quantum,
                        )
                    } else {
                        drain_profile_events(
                            &mut context.1,
                            &mut state,
                            &mut tracker,
                            &Scope::Pid(7),
                            quantum,
                        )
                    }
                },
            )
            .unwrap();
            assert_eq!(context.1.source().remaining(), want);
        }
        assert_eq!(selected.get(), 2);
    }
}

/// I4: the operator-visible line for unproven quiescence names the
/// state with the budget it waited out and the calls still in flight,
/// so a leaked admission is a named line, not an unexplained 5 s stall.
#[test]
fn quiescence_unproven_line_names_waited_and_in_flight() {
    let line = quiescence_unproven_line(Duration::from_secs(5), 3);
    assert!(
        line.contains("quiescence unproven"),
        "the state must be named: {line}"
    );
    assert!(line.contains("5s"), "the waited budget: {line}");
    assert!(line.contains('3'), "the in-flight calls: {line}");
    assert!(
        line.starts_with("p11scope: "),
        "stop-path convention: {line}"
    );
}

#[test]
fn stdout_truncation_with_max_events_one_and_bounded_file_trace_is_cumulative() {
    let mut remaining = Some(1);
    let mut stdout = Vec::new();
    let mut stdout_open = true;
    let mut file = Some(Vec::new());

    let (emitted, error) = emit_bounded_trace_event(
        &mut remaining,
        || "event-1".to_string(),
        &mut stdout,
        &mut stdout_open,
        &mut file,
    );
    assert!(emitted);
    assert!(error.is_none());
    let (emitted, error) = emit_bounded_trace_event(
        &mut remaining,
        || "event-2".to_string(),
        &mut stdout,
        &mut stdout_open,
        &mut file,
    );
    assert!(!emitted);
    assert!(error.is_none());
    assert_eq!(remaining, Some(0));
    assert_eq!(stdout, b"event-1\n");
    assert_eq!(file.as_deref(), Some(&b"event-1\n"[..]));
}

/// build.rs must embed the real cross-compiled BPF object, never a
/// placeholder byte array — a stub would silently break every attach.
#[test]
fn ebpf_object_is_a_real_bpf_elf() {
    let obj = crate::EBPF_OBJECT;
    assert!(obj.len() > 1000, "expected a real BPF object, not a stub");
    assert_eq!(&obj[..4], b"\x7fELF", "embedded object is not an ELF file");
}

#[test]
fn fmt_rfc3339_matches_a_known_instant() {
    // 2024-01-01T00:00:00Z == 1704067200.
    assert_eq!(
        fmt_rfc3339(UNIX_EPOCH + Duration::from_secs(1_704_067_200)),
        "2024-01-01T00:00:00Z"
    );
    assert_eq!(fmt_rfc3339(UNIX_EPOCH), "1970-01-01T00:00:00Z");
}

/// M-10: the clear-screen redraw is for a terminal. Under systemd,
/// `nohup`, `> file` or a pipe, a long capture wrote one full ANSI
/// clear-screen frame per drain interval (86,400 a day); now nothing is
/// written per frame there, and the final frame is written once,
/// without the escape.
#[test]
fn live_frames_redraw_only_on_a_terminal() {
    let frame = "p11scope - 3 calls\n";
    let terminal = LiveDisplay { terminal: true };
    for final_frame in [false, true] {
        assert_eq!(
            terminal.frame_bytes(frame, final_frame).as_deref(),
            Some("\x1b[2J\x1b[Hp11scope - 3 calls\n")
        );
    }
    let piped = LiveDisplay { terminal: false };
    assert_eq!(piped.frame_bytes(frame, false), None);
    assert_eq!(piped.frame_bytes(frame, true).as_deref(), Some(frame));
}

#[test]
fn an_interruption_before_attach_is_refused_by_name() {
    let stop = SignalState::new();
    assert!(refuse_if_interrupted_before_attach(&stop).is_ok());
    stop.observe(libc::SIGTERM);
    let error = refuse_if_interrupted_before_attach(&stop).unwrap_err();
    let text = format!("{error:#}");
    assert!(text.contains("interrupted by SIGTERM"), "{text}");
    assert!(text.contains("no report was written"), "{text}");
}

/// Audit test 6: a stop at any slow startup stage before attach
/// ends with the named line and exit 1 — never a silent 130/143.
/// The error is not already-reported (so `main` prints the line)
/// and maps to exit 1 (so no signal code leaks).
#[test]
fn interruption_at_any_startup_stage_is_the_named_exit_1() {
    for stage in [
        StartupStage::Policy,
        StartupStage::Pidns,
        StartupStage::NamedView,
        StartupStage::HostProbe,
        StartupStage::UretprobePreflight,
        StartupStage::Discovery,
    ] {
        for (signal, name) in [(libc::SIGINT, "SIGINT"), (libc::SIGTERM, "SIGTERM")] {
            let stop = SignalState::new();
            assert!(
                refuse_if_interrupted_at_stage(&stop, stage).is_ok(),
                "{stage:?} without a stop"
            );
            stop.observe(signal);
            let error = refuse_if_interrupted_at_stage(&stop, stage).unwrap_err();
            let text = format!("{error:#}");
            assert!(
                text.contains(&format!("interrupted by {name}")),
                "{stage:?}: {text}"
            );
            assert!(text.contains("during startup"), "{stage:?}: {text}");
            assert!(text.contains("no report was written"), "{stage:?}: {text}");
            assert_eq!(failure_exit_code(&error), 1, "{stage:?}: {text}");
            assert!(
                !failure_already_reported(&error),
                "{stage:?}: the named line must print: {text}"
            );
        }
    }
}

/// Installing the stop flag replaces an inherited SIG_IGN (a
/// backgrounded launch ignores SIGINT): the disposition becomes
/// the observer's handler, and a delivery records. Runs in a
/// subprocess with a fresh signal-hook registry: in-process, an
/// earlier install's registry slot would skip the reinstall and
/// the test could not isolate this install. Deterministic: no
/// timing, the child raises SIGINT to itself.
#[test]
fn installing_the_stop_flag_overrides_inherited_ignore() {
    const TEST: &str = "run::tests::installing_the_stop_flag_overrides_inherited_ignore";
    if !crate::test_support::isolation::enter(TEST, "f11-ignore-override") {
        return;
    }
    // Fresh process, no contention, but the install contract
    // requires the guard all the same.
    let _signal_guard = ActualSignalTestGuard::hold();
    // SAFETY: `signal` with SIG_IGN installs no handler code;
    // `raise` delivers SIGINT to this thread, whose handler
    // the install below provides.
    unsafe {
        libc::signal(libc::SIGINT, libc::SIG_IGN);
    }
    assert_eq!(current_disposition(libc::SIGINT), libc::SIG_IGN);
    let state = install_stop_flag().expect("install succeeds");
    let installed = current_disposition(libc::SIGINT);
    assert_ne!(installed, libc::SIG_IGN, "ignore survives install");
    assert_ne!(installed, libc::SIG_DFL, "install leaves default");
    unsafe {
        libc::raise(libc::SIGINT);
    }
    assert_eq!(
        state.first_signal(),
        Some(libc::SIGINT),
        "a delivery records on the installed flag"
    );
    // The duplicate-stop window compares these stamps.
    assert_ne!(
        state
            .last_sigint_ns
            .load(std::sync::atomic::Ordering::SeqCst),
        0,
        "the installed handler stamps each delivery"
    );
}

/// Behavioural twin at the F-11 seam, in a subprocess: with
/// SIGINT inherited ignored, a stop landing in the host probe is
/// recorded (the install precedes it) and refused after
/// discovery with the typed startup interrupt, leaving no orphan
/// temp file. Moving the install below the probe loses the stop
/// and the child takes another path (NB2). Privileged: capture
/// startup runs the BPF self-probe for return-probe admission.
/// The duration bounds even a lost stop (NB3).
#[test]
#[ignore = "privileged: startup stop through real capture startup (needs BPF probe admission)"]
fn startup_stop_in_host_window_refuses_and_leaves_no_temp() {
    const TEST: &str = "run::tests::startup_stop_in_host_window_refuses_and_leaves_no_temp";
    if !crate::test_support::isolation::in_child(TEST, "f11-seam-stop") {
        crate::test_support::isolation::run_child_with_timeout(
            TEST,
            "f11-seam-stop",
            Duration::from_secs(120),
            |command| {
                command.arg("--ignored");
            },
        );
        return;
    }
    // Fresh process, no contention, but the install contract
    // requires the guard all the same.
    let _signal_guard = ActualSignalTestGuard::hold();
    // SAFETY: `signal` installs no handler code; `raise`
    // delivers SIGINT to this thread, whose handler the
    // install below provides.
    unsafe {
        libc::signal(libc::SIGINT, libc::SIG_IGN);
    }
    // Under /var/tmp (sticky): the sink refuses group-writable
    // ancestry, and the test TMPDIR may sit under some.
    let dir = tempfile::Builder::new()
        .prefix("p11scope-f11-seam")
        .tempdir_in("/var/tmp")
        .unwrap();
    let mut args = capture_args(ScopeArg::Pid(std::process::id()));
    args.out = Some(dir.path().join("report.json"));
    args.duration = Some(Duration::from_secs(1));
    let error = capture_with_host(&args, &|| {
        unsafe {
            libc::raise(libc::SIGINT);
        }
        Ok(crate::attach::MultiCapableHost::for_test())
    })
    .unwrap_err();
    assert_eq!(
        error.downcast_ref::<StartupInterrupted>(),
        Some(&StartupInterrupted {
            signal: libc::SIGINT
        }),
        "{error:#}"
    );
    let litter: Vec<String> = std::fs::read_dir(dir.path())
        .unwrap()
        .filter_map(|entry| {
            entry.ok().and_then(|entry| {
                entry
                    .file_name()
                    .into_string()
                    .ok()
                    .filter(|name| name.starts_with(".p11scope.") && name.ends_with(".tmp"))
            })
        })
        .collect();
    assert_eq!(litter, Vec::<String>::new(), "no orphan temp left");
}
