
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

/// Identity health (RED): both loops record the independent
/// control read result at loop end — success and failure — so an
/// unrelated EVIDENCE-cell failure cannot discard a readable spent
/// COOKIE_CTL and a failed final read cannot yield a stale clean.
/// The loops only run live, so the wiring is pinned statically
/// like the shared finish helpers below.
#[test]
fn both_capture_loops_sync_identity_health_from_the_control_read() {
    let profile = crate::test_support::split_sources::item_body("src/run.rs", "fn capture_profile");
    let trace = crate::test_support::split_sources::item_body("src/run.rs", "fn capture_trace");
    for (function, body) in [("capture_profile", profile), ("capture_trace", trace)] {
        assert_eq!(
            body.matches("metrics::kernel_control(session)").count(),
            1,
            "{function} must take its final identity sample from the control read"
        );
        assert!(
            body.contains("sync_identity_health_result(metrics::kernel_control(session))"),
            "{function} must record the final control read result (success and failure)"
        );
        assert!(
            !body.contains("sync_identity_health(&kernel.control)"),
            "{function} must not sync identity through the all-or-nothing evidence read"
        );
    }
}

/// Identity health (RED): both loops keep a last-good identity
/// sample on every tick — profile from its snapshot's readable
/// control, trace from an independent control read beside its loss
/// report — so a failed final read retains known findings instead
/// of reporting clean. Pinned statically like the final sync above.
#[test]
fn both_capture_loops_keep_a_last_good_identity_sample_per_tick() {
    let profile = crate::test_support::split_sources::item_body("src/run.rs", "fn capture_profile");
    let trace = crate::test_support::split_sources::item_body("src/run.rs", "fn capture_trace");
    assert_eq!(
        profile
            .matches("scheduling.sync_identity_evidence(&kernel_evidence)")
            .count(),
        1,
        "capture_profile must feed each tick snapshot's readable control to the detector"
    );
    let tick = trace
        .find("metrics::kernel_control(context.1)")
        .expect("capture_trace must read identity health on every tick");
    assert!(
        trace[tick..]
            .split_once("consumers.scheduling.add_phase(")
            .is_some_and(
                |(before, _)| before.contains("consumers.scheduling.sync_identity_health(")
            ),
        "capture_trace must sync its per-tick control read to the detector"
    );
}

#[test]
fn terminal_capture_modes_wire_shared_finish_and_drain_helpers() {
    let profile = crate::test_support::split_sources::item_body("src/run.rs", "fn capture_profile");
    let trace = crate::test_support::split_sources::item_body("src/run.rs", "fn capture_trace");
    for (function, body, consumer_mode) in [
        ("capture_profile", profile, "tracer: None,"),
        ("capture_trace", trace, "tracer: Some(&mut tracer),"),
    ] {
        assert_eq!(
            body.matches("finish_capture_with(").count(),
            1,
            "{function}"
        );
        assert_eq!(
            body.matches("finish_quiesce_error(").count(),
            1,
            "{function} must route quiesce-block failures through owned settlement"
        );
        assert_eq!(
            body.matches("drain_capture_terminal_with(").count(),
            1,
            "{function}"
        );
        let finish = body.find("finish_capture_with(").unwrap();
        let tail = &body[finish..];
        let detach = tail
            .find("detach_producers_driven(")
            .expect("shared detach callback");
        let terminal = tail
            .find("drain_capture_terminal_with(")
            .expect("shared terminal helper");
        assert!(
            tail[..detach].contains("finish_capture_loop("),
            "real finish callback for {function}"
        );
        assert!(
            tail[..detach].contains("|context| context.0.note_capture_loop_failure(),"),
            "{function}: a failed loop files its named gap before the seal"
        );
        // Supply order, not execution order: quiesce-then-publish runs
        // the terminal callback before detach (pinned at runtime by
        // `stop_requests_the_gate_before_any_detach`), while the shared
        // shape still supplies detach first.
        assert!(
            detach < terminal,
            "detach callback must be supplied before terminal callback for {function}"
        );
        assert!(
            tail[detach..terminal].contains(consumer_mode),
            "consumer mode for {function}"
        );
        let terminal = &tail[terminal..];
        let discovery = terminal
            .find("let outcome = match match quiesced {")
            .expect("quiescence-aware terminal discovery");
        let plan = terminal
            .find("Ok(TerminalDiscoveryOutcome {")
            .expect("actual engine plan handoff");
        let discovery = &terminal[discovery..plan];
        let (_, after_match) = discovery.split_once("match match quiesced {").unwrap();
        let (proven, after_none) = after_match.split_once("None =>").unwrap();
        assert!(proven.contains("Some(q) =>"));
        assert!(proven.contains("drain_discovery_terminal_to_position("));
        assert!(!proven.contains("drain_discovery_terminal(context.1)"));
        assert!(after_none.contains("context.0.drain_discovery_terminal(context.1)"));
        assert!(!after_none.contains("to_position"));
        assert!(discovery.contains("note_post_q_record("));
        assert!(discovery.contains("consumers.stop_quiescence.post_q_discovery"));
        // A signalled stop degrades a poisoned terminal batch to a
        // named gap instead of suppressing the report: every arm
        // routes through the shared degradation wrapper, and the
        // gap files unfinished terminal work.
        assert_eq!(
            discovery.matches("seal_terminal_discovery_or_gap(").count(),
            if function == "capture_profile" { 3 } else { 2 },
            "{function}: every terminal discovery arm degrades on a signalled stop"
        );
        // The degradation is unconditional (a signal, the child's own
        // exit and the duration all seal): no arm reads the stop flag,
        // and every arm files the gap through the shared flag. A
        // dropped `|| terminal_gap_due = true` would silently lose it.
        assert!(
            !discovery.contains("signalled_stop"),
            "{function}: the terminal degradation must not depend on a signal"
        );
        assert_eq!(
            discovery.matches("|| terminal_gap_due = true,").count(),
            if function == "capture_profile" { 3 } else { 2 },
            "{function}: every degraded arm files the named gap"
        );
        assert!(
            discovery.contains("if terminal_gap_due {"),
            "{function}: the gap flag reaches the engine"
        );
        assert!(
            discovery.contains("note_terminal_discovery_failure()"),
            "{function}: the gap files unfinished terminal work"
        );
        // A typed fatal takes the same gap path and is named before
        // it propagates: no arm may `?` past the shared consumer.
        assert!(
            discovery.contains("terminal_discovery_fatal_after_gap("),
            "{function}: the fatal arm routes through the shared naming consumer"
        );
        assert!(
            !discovery.contains(")?,"),
            "{function}: no arm propagates past the gap consumer"
        );
        // One sequence: the fatal arm marks the plan changed and
        // falls through to the shared accounting + outcome return
        // instead of returning early — otherwise post-quiescence
        // evidence, scheduling phases, and trace identity would be
        // skipped and the wrapper would sync a stale plan.
        assert!(
            discovery.contains("(true, Some(fatal))"),
            "{function}: the fatal arm marks the committed plan changed"
        );
        let named = discovery
            .find("terminal_discovery_fatal_after_gap(")
            .expect("fatal naming");
        let accounted = discovery
            .find("note_post_q_record(")
            .expect("shared accounting");
        assert!(
            named < accounted,
            "{function}: the fatal is named before shared accounting runs"
        );
        assert!(
            !discovery.contains("return "),
            "{function}: the discovery sequence must fall through to accounting, not return early"
        );
        // The single outcome return carries the computed flag, the
        // live plan, and the fatal: hardcoding any field would
        // silently drop the sync, the plan, or the exit status.
        // Window: 160 for the flat profile shape plus 8 spaces for
        // each of the two lines the trace-sink scoping closure adds
        // ahead of the fatal field; a missing field still fails.
        let returned: String = terminal[plan..].chars().take(176).collect();
        for field in ["plan_changed,", "plan: context.0.plan(),", "fatal,"] {
            assert!(
                returned.contains(field),
                "{function}: the outcome return carries {field:?}"
            );
        }
        // A failed loop behind a quiesce failure also seals, so it
        // must file the same named gap before its publication.
        let quiesce_head: String = body
            .split_once("finish_quiesce_error(")
            .unwrap()
            .1
            .chars()
            .take(300)
            .collect();
        assert!(
            quiesce_head.contains("|context| context.0.note_capture_loop_failure(),"),
            "{function}: a failed loop behind a quiesce failure files its named gap"
        );
    }
    // K0 never closes clean behind a failed capture loop.
    assert!(
        profile.contains("&& end != CaptureEnd::Error,"),
        "the K0 close must not claim a clean window behind an error end"
    );
}

/// Owned-handoff terminal-fatal shape: the seal takes a fatal into
/// `deferred_fatal` and returns it only from the post-publication
/// matches (file commit, then stdout frame). Restoring a `?` on the
/// seal call would reintroduce report suppression with no test
/// failing, so the shape is pinned here.
#[test]
fn owned_handoff_defers_terminal_fatal_past_publication() {
    let body = crate::test_support::split_sources::item_body(
        "src/run.rs",
        "fn seal_owned_handoff_profile",
    );
    let stored = body
        .find("deferred_fatal = Some(")
        .expect("the seal captures the fatal for deferral");
    let commit = body
        .find("match (commit, deferred_fatal)")
        .expect("the fatal returns after the file commit");
    assert!(
        stored < commit,
        "deferral is captured before, returned after publication"
    );
    assert!(
        body.contains("match (stdout_result, deferred_fatal)"),
        "the stdout frame also returns the deferred fatal"
    );
    assert_eq!(
        body.matches("deferred_fatal").count(),
        4,
        "let + store + file-commit match + stdout match, nothing else"
    );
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

/// I4: both quiesce blocks report `QuiescenceUnproven` with the
/// waited budget and the live in-flight count instead of discarding
/// them. The loops only run live, so the wiring is pinned statically
/// like the shared finish helpers above.
#[test]
fn quiesce_blocks_report_unproven_quiescence() {
    let profile = crate::test_support::split_sources::item_body("src/run.rs", "fn capture_profile");
    let trace = crate::test_support::split_sources::item_body("src/run.rs", "fn capture_trace");
    for (function, body) in [("capture_profile", profile), ("capture_trace", trace)] {
        assert_eq!(
            body.matches("report_quiescence_unproven(waited, session.stop_gate().in_flight())")
                .count(),
            1,
            "{function} must report QuiescenceUnproven with waited and in_flight"
        );
    }
}

/// SG-T7B (owner ruling B): both terminal paths publish the stop-gate
/// outcome from their own `StopState`, route both rings' post-Q flags
/// into it, and derive the latch from it before the seal. The loops
/// only run live, so the wiring is pinned statically like the
/// quiescence report above; the behaviour behind each call is covered
/// by `an_injected_post_q_write_keeps_the_terminal_document_partial`.
#[test]
fn terminal_paths_seal_the_verdict_from_the_stop_gate_outcome() {
    let profile = crate::test_support::split_sources::item_body("src/run.rs", "fn capture_profile");
    let trace = crate::test_support::split_sources::item_body("src/run.rs", "fn capture_trace");
    for (function, body) in [("capture_profile", profile), ("capture_trace", trace)] {
        // Indentation is the formatter's domain (the trace body
        // sits one scope deeper than the profile body): compare
        // structure, not leading whitespace.
        let flat: String = body
            .lines()
            .map(str::trim_start)
            .collect::<Vec<_>>()
            .join("\n");
        let body = flat.as_str();
        let derived = body
            .find("let stop_quiescence = stop_quiescence_for(stop_state);")
            .unwrap_or_else(|| panic!("{function} derives the outcome from its StopState"));
        let handed = body
            .find("stop_quiescence,\n};\nlet sealed = drain_capture_terminal_with(")
            .unwrap_or_else(|| panic!("{function} hands the outcome to the terminal consumers"));
        assert!(derived < handed, "{function}");
        for (field, ring) in [
            ("post_q_discovery", "\"DISCOVERY\""),
            ("post_q_events", "\"EVENTS\""),
        ] {
            let call = format!("&mut consumers.stop_quiescence.{field},");
            let at = body
                .find(&call)
                .unwrap_or_else(|| panic!("{function} routes {field}"));
            assert!(
                body[..at].ends_with("note_post_q_record(\n"),
                "{function}: {field} goes through note_post_q_record"
            );
            assert!(body[at..].starts_with(&format!("{call}\n")), "{function}");
            assert!(
                body[at..at + 200].contains(ring),
                "{function}: {field} names {ring}"
            );
        }
        assert_eq!(
            body.matches("report_post_q_record(").count(),
            0,
            "{function}: every post-Q report also sets its published flag"
        );
        let applied = body
            .find(".apply_stop_quiescence(consumers.stop_quiescence);")
            .unwrap_or_else(|| panic!("{function} derives the latch before the seal"));
        let sealed = body[applied..]
            .find(".settle_terminal(")
            .unwrap_or_else(|| panic!("{function} seals after deriving the latch"));
        assert!(
            !body[applied..applied + sealed].contains("mark_terminal_drain_unproven"),
            "{function}: no seal between the latch and settle_terminal"
        );
        assert!(
            !body.contains("drain_proven = true"),
            "{function}: the latch has one setter"
        );
    }
}

// DR-RETRO-C6-1: the trace terminal hands its truncation to the
// evidence before the seal, so a capped trace's verdict carries the
// `trace_truncated` cause and can never seal COMPLETE.
#[test]
fn the_trace_terminal_seals_its_truncation_into_the_verdict() {
    let trace = crate::test_support::split_sources::item_body("src/run.rs", "fn capture_trace");
    // Wrapping is the formatter's domain (the overlong
    // derivation wraps since the scope reindent): compare token
    // order, not line breaks.
    let flat: String = trace.split_whitespace().collect::<Vec<_>>().join(" ");
    let derived = flat
        .find("let trace_truncated = end == CaptureEnd::LimitReached || *context.3 == Some(0);")
        .expect("the trace terminal derives its truncation from the loop end");
    let handed = flat
        .find("evidence.trace_truncated = trace_truncated;")
        .expect("the truncation reaches the evidence");
    let sealed = flat[handed..]
        .find("evidence.settle_terminal(true);")
        .expect("the evidence is sealed after the truncation lands");
    assert!(derived < handed);
    assert!(!flat[handed..handed + sealed].contains("trace_truncated = false"));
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

/// All three profile frame sites (tick, terminal, owned-handoff
/// partial) go through `LiveDisplay`; nothing else in the capture
/// loops writes the clear-screen escape.
#[test]
fn every_profile_frame_goes_through_the_live_display() {
    let display =
        crate::test_support::split_sources::item_body("src/run.rs", "LiveDisplay::frame_bytes");
    assert_eq!(display.matches("\\x1b[2J").count(), 1);
    absent_elsewhere(
        "\\x1b[2J",
        &["LiveDisplay::frame_bytes"],
        "the clear-screen escape lives in the frame renderer",
    );
    let profile = crate::test_support::split_sources::item_body("src/run.rs", "fn capture_profile");
    assert_eq!(profile.matches("live_display.frame_bytes(").count(), 2);
    let seal = crate::test_support::split_sources::item_body(
        "src/run.rs",
        "fn seal_owned_handoff_profile",
    );
    assert_eq!(seal.matches("live_display.frame_bytes(").count(), 1);
    absent_elsewhere(
        "live_display.frame_bytes(",
        &["fn capture_profile", "fn seal_owned_handoff_profile"],
        "every profile frame goes through the live display",
    );
}

/// Sol-full F3: no production capture/discovery diagnostic may use a
/// blocking stderr write — a full pipe or stalled terminal would park
/// the capture thread while producers remain active. Every emission
/// routes through the bounded `emit_capture_diagnostic` helper, whose
/// transport the sink tests pin (shed-a-stalled-sink, closed-sink);
/// the delivery-independent exit status is covered end to end by
/// `tests/capture_stderr_delivery.rs`. The collection-spawn fallback
/// in `inventory/capture.rs` (whose tests live in another file and
/// cannot pin it) is pinned here too.
#[test]
fn capture_diagnostics_never_use_blocking_stderr_writes() {
    crate::test_support::split_sources::assert_absent_in_run(
        "eprintln!",
        "production run.rs still has blocking stderr writes",
    );
    for (region, item) in [
        ("capture", "fn capture_with_host"),
        ("run_tree_scope_or_exact", "fn run_tree_scope_or_exact"),
        (
            "preflight_uretprobe_hazard",
            "fn preflight_uretprobe_hazard",
        ),
        ("report_attach_failures", "fn report_attach_failures"),
        ("warn_unsafe_policy", "fn warn_unsafe_policy"),
        ("retire_pause_policy", "fn retire_pause_policy"),
        ("capture_profile", "fn capture_profile"),
        ("capture_trace", "fn capture_trace"),
    ] {
        let body = crate::test_support::split_sources::item_body("src/run.rs", item);
        assert!(
            body.contains("emit_capture_diagnostic("),
            "{region} lost its bounded diagnostic emission"
        );
    }
    let inventory = crate::test_support::split_sources::read("src/inventory/capture.rs");
    assert!(
        !inventory.contains("eprintln!"),
        "inventory/capture.rs still has a blocking stderr write"
    );
    // v070-stderr-stall: the shadow macros themselves are the bound —
    // every other production `eprintln!`/`eprint!` (discovery notes,
    // knob notes, fanotify) routes through the no-wait sink, so a
    // stalled stderr sheds instead of parking the capture thread.
    let macros = crate::test_support::split_sources::read("src/lib.rs");
    assert!(
        macros.contains("sink::try_stderr_line(&line)"),
        "the eprintln! shadow must stay on the bounded sink"
    );
    assert!(
        macros.contains("sink::try_stderr_text(&text)"),
        "the eprint! shadow must stay on the bounded sink"
    );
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

/// M-1: `capture` must own Ctrl-C/SIGTERM/SIGHUP on its first
/// line, before the policy checks, the host probe, the `-o` temp
/// file, and discovery (a default disposition there kills the
/// process and leaves `.p11scope.<pid>.*.tmp` behind), and must
/// look at the flag again before attaching. A stop landing
/// before the handler is installed is lost silently when SIGINT
/// is inherited ignored (a backgrounded launch), and the run
/// then runs on until `--duration` ends instead of exiting
/// promptly (without a duration it waits for a provider until
/// one arrives).
#[test]
fn capture_owns_stop_signals_before_output_and_discovery() {
    let body = crate::test_support::split_sources::item_body("src/run.rs", "fn capture_with_host");
    let at = |needle: &str| {
        assert_eq!(body.matches(needle).count(), 1, "{needle}");
        body.find(needle).unwrap()
    };
    let install = at("install_stop_flag()");
    let policy = at("capture_policy(");
    let host = at("let _host = host()?;");
    let open = at("OutputSink::open(");
    // The discovery pass threads the stop flag (fix1 F1.2), so the call
    // is `discover_with_cancel`; the M-1 ordering (install < policy <
    // host < open < discover < refuse < attach) is unchanged.
    let discover = at("Engine::discover_with_cancel(");
    let refuse = at("refuse_if_interrupted_before_attach(&stop)");
    let attach = at("start_session(");
    assert!(
        install < policy,
        "stop flag not first: only process start precedes it"
    );
    assert!(
        install < host,
        "stop flag after the host probe: an early stop is lost"
    );
    assert!(install < open, "stop flag after the output sink opened");
    assert!(
        open < discover,
        "output sink must stay a fail-fast preflight"
    );
    assert!(discover < refuse, "no interruption check after discovery");
    assert!(refuse < attach, "interruption checked only after attach");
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
