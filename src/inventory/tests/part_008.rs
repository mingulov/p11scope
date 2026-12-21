
// The healthy-install shape: mid-run passes carry the synthesized row
// while `bootstrap_unavailable`, then the feed installs with zero
// birth refusals, so the synthesized row vanishes with no replacement
// row. The retained rows must still stream at stable indexes.
#[test]
fn stream_synthetic_bootstrap_gap_vanishing_without_refusal_keeps_indexes() {
    let (mut view, _) = stream_identity_fixture(1);
    let report = stream_identity_report(Vec::new());
    let (mut writer, mut reader) = stream_identity_sink();
    let mut state = StreamState::new();
    view.gaps = vec![
        stream_gap_fixture_row("retained row", "first"),
        stream_gap_boot_synth(),
    ];
    emit_commit(&mut writer, &mut state, &report, &view, false, 2).unwrap();
    view.gaps = vec![
        stream_gap_fixture_row("retained row", "first"),
        stream_gap_fixture_row("retained row", "second"),
    ];
    emit_commit(&mut writer, &mut state, &report, &view, false, 3).unwrap();
    state.gaps.emit(&mut writer, &view.gaps, true, 4).unwrap();
    let records = stream_sink_records(&mut reader);
    let gaps = stream_gap_records(&records);
    assert!(
        gaps.iter()
            .all(|gap| gap["reason"] != "joint_birth_unoffered"),
        "the synthetic row must never stream mid-run: {gaps:?}"
    );
    let reasons: Vec<&str> = gaps
        .iter()
        .map(|gap| gap["reason"].as_str().unwrap())
        .collect();
    assert_eq!(reasons, ["first", "second"]);
    for (position, gap) in gaps.iter().enumerate() {
        assert_eq!(
            gap["index"].as_u64().unwrap(),
            position as u64,
            "stream indexes must match the final gaps[] order"
        );
    }
    let fresh: Vec<u64> = records
        .iter()
        .filter(|record| record["kind"] == "pass_committed")
        .map(|record| record["event"]["new_gaps"].as_u64().unwrap())
        .collect();
    assert_eq!(fresh, [1, 1]);
}

// Catches turnover contexts read from a later live PID instead of the
// exact old/new publication records, and a contextless native stop path.
#[test]
fn stream_exec_and_reuse_preserve_old_names() {
    let (mut view, _) = stream_identity_fixture(2);
    view.callers[0].exe.as_mut().unwrap().path = Some("/bin/old".into());
    view.callers[0].lifecycle = crate::discovery::caller_registry::CallerLifecycle::ExecRetired;
    view.callers[1].exe.as_mut().unwrap().path = Some("/bin/new".into());
    let old = view.callers[0].id;
    let new = view.callers[1].id;
    let (mut writer, mut reader) = stream_identity_sink();
    let mut state = StreamState::new();
    emit_commit(
        &mut writer,
        &mut state,
        &stream_identity_report(vec![CallerEvent::ExecRetired { old, new }]),
        &view,
        false,
        2,
    )
    .unwrap();
    emit_stop_events(
        &mut writer,
        &mut state,
        &[CallerEvent::Reused { old, new }],
        1,
        &view,
        3,
    )
    .unwrap();
    let records = stream_sink_records(&mut reader);
    let turnovers: Vec<_> = records
        .iter()
        .filter(|record| record["kind"] == "caller_event")
        .collect();
    assert_eq!(turnovers.len(), 2);
    for turnover in turnovers {
        let context = &turnover["event"]["identity_context"];
        assert_eq!(context.as_object().map(|object| object.len()), Some(3));
        assert_eq!(context["version"], 1);
        for reference in ["old", "new"] {
            let edge_context = serde_json::json!({
                "version": 1,
                "caller": context[reference],
                "module": {
                    "id": "m0", "device_major": 8, "device_minor": 1,
                    "inode": 100000, "path": "/scale/m0.so", "status": "observed",
                },
            });
            assert!(stream_inline_keys_are_allowed(&edge_context));
        }
        assert_eq!(
            turnover["event"]["identity_context"]["old"]["executable"]["path"],
            "/bin/old"
        );
        assert_eq!(
            turnover["event"]["identity_context"]["new"]["executable"]["path"],
            "/bin/new"
        );
        assert_eq!(
            turnover["event"]["identity_context"]["old"]["lifecycle"],
            "exec_retired"
        );
    }
}

#[test]
fn stream_identity_bytes_count_toward_retention() {
    let (mut view, _) = stream_identity_fixture(1);
    view.callers[0].exe.as_mut().unwrap().path = Some("\u{1}".repeat(4096));
    view.modules[0].paths = vec!["\u{2}".repeat(4096)];
    let (mut writer, mut reader) = stream_identity_sink();
    let mut state = StreamState::new();
    emit_commit(
        &mut writer,
        &mut state,
        &stream_identity_report(Vec::new()),
        &view,
        false,
        9,
    )
    .unwrap();
    let records = stream_sink_records(&mut reader);
    let edge = stream_edge_records(&records)[0];
    let context_bytes = edge["identity_context"].to_string().len();
    assert!((49152..=65536).contains(&context_bytes), "{context_bytes}");
    assert_eq!(writer.live_bytes(), reader.metadata().unwrap().len());
    assert!(writer.live_bytes() > context_bytes as u64);
    // Real finalization emits a metadata-only final change with wider clock
    // digits through the same sweep and ended reservation. Sequence-width
    // and actual rotation boundaries remain separate normal-host gates.
    view.callers[0].lifecycle = crate::discovery::caller_registry::CallerLifecycle::Exited;
    view.ended_ns = 10_000_000_000;
    let mut stream = EventLogState::new(Some(writer));
    let outcome = finish_output(
        None,
        &mut stream,
        &mut state,
        &view,
        false,
        true,
        &mut WriterStdout(&mut Vec::new()),
        None,
        None,
    );
    assert_eq!(outcome.exit_code(), 0);
    let records = stream_sink_records(&mut reader);
    let edges = stream_edge_records(&records);
    assert_eq!(edges.len(), 2);
    assert_eq!(
        edges[1]["identity_context"]["caller"]["lifecycle"],
        "exited"
    );
    assert!(stream_inline_keys_are_allowed(
        &edges[1]["identity_context"]
    ));
    assert_eq!(records.last().unwrap()["kind"], "ended");
    assert_eq!(records.last().unwrap()["event"]["edges_unretained"], 0);
}

// This is an actual protected filesystem/rotation gate. An environment
// refusal stays a failed gate, independent of anonymous-sink controls.
#[test]
fn stream_edge_names_survive_dictionary_eviction() {
    let (mut view, events) = stream_identity_fixture(1);
    let dir = private_tempdir();
    let path = dir.path().join("events.jsonl");
    let mut writer = EventWriter::create(&path, 8192, 1).unwrap();
    writer
        .append("started", started_payload("workload", 1, &view), 1)
        .unwrap();
    let mut state = StreamState::new();
    emit_commit(
        &mut writer,
        &mut state,
        &stream_identity_report(events),
        &view,
        false,
        2,
    )
    .unwrap();
    writer
        .append("probe", serde_json::json!({"pad": "x".repeat(9000)}), 3)
        .unwrap();
    view.callers[0].exe.as_mut().unwrap().path = Some("/bin/retained".into());
    emit_stop_events(&mut writer, &mut state, &[], 1, &view, 4).unwrap();
    let mut stream = EventLogState::new(Some(writer));
    assert_eq!(
        finish_output(
            None,
            &mut stream,
            &mut state,
            &view,
            false,
            true,
            &mut WriterStdout(&mut Vec::new()),
            None,
            None
        )
        .exit_code(),
        0
    );
    let records = event_records(&path);
    assert!(
        !records
            .iter()
            .any(|record| record["kind"] == "started" || record["kind"] == "caller_event")
    );
    assert!(
        records
            .iter()
            .any(|record| record["kind"] == "retention_evicted")
    );
    let edges = stream_edge_records(&records);
    assert!(!edges.is_empty());
    for edge in edges {
        assert_eq!(
            edge["identity_context"]["caller"]["executable"]["path"],
            "/bin/retained"
        );
        assert_eq!(edge["identity_context"]["module"]["path"], "/scale/m0.so");
        assert!(stream_inline_keys_are_allowed(&edge["identity_context"]));
    }
    assert_eq!(records.last().unwrap()["event"]["edges_unretained"], 0);
}

#[test]
fn stream_ended_rotation_counts_unretained_edges() {
    let (mut view, _) = stream_identity_fixture(12);
    for caller in &mut view.callers {
        caller.exe.as_mut().unwrap().path = Some("\u{1}".repeat(4096));
    }
    view.ended_ns = 10_000_000_000;
    let dir = private_tempdir();
    let path = dir.path().join("events.jsonl");
    let mut writer = EventWriter::create(&path, 1, 1).unwrap();
    let mut state = StreamState::new();
    emit_commit(
        &mut writer,
        &mut state,
        &stream_identity_report(Vec::new()),
        &view,
        false,
        9,
    )
    .unwrap();
    let mut stream = EventLogState::new(Some(writer));
    assert_eq!(
        finish_output(
            None,
            &mut stream,
            &mut state,
            &view,
            false,
            true,
            &mut WriterStdout(&mut Vec::new()),
            None,
            None
        )
        .exit_code(),
        0
    );
    let records = event_records(&path);
    assert!(stream_edge_records(&records).is_empty());
    let ended = records.last().unwrap();
    assert_eq!(ended["kind"], "ended");
    assert_eq!(ended["event"]["edges_unretained"], 12);
}

#[test]
fn stream_progress_missing_admission_is_unknown() {
    let coordinator = coordinator();
    let report = stream_identity_report(vec![CallerEvent::Admitted {
        id: crate::discovery::caller_registry::CallerId(999),
    }]);
    let lines = progress_lines(&coordinator, &report).join("\n");
    assert!(lines.contains("unknown"), "{lines}");
    assert!(!lines.contains("pid 0"), "{lines}");
}

#[test]
fn text_summary_names_callers_modules_edges_and_gaps() {
    let coordinator = coordinator();
    let text = render_text(&coordinator, "system", 90, 120, 2);
    assert!(
        text.starts_with("inventory system (2 passes, 0 callers, 0 provider files, 0 edges)"),
        "{text}"
    );
}

#[test]
fn gap_bound_defaults_to_8192_and_honors_the_override() {
    use crate::discovery::caller_registry::DEFAULT_MAX_GAPS;
    let absent = registry_limits(None);
    assert_eq!(absent, RegistryLimits::default_limits());
    assert_eq!(absent.max_gaps, DEFAULT_MAX_GAPS);
    assert_eq!(absent.max_gaps, 8192);
    // The override touches only the gap bound.
    let set = registry_limits(Some(3));
    assert_eq!(set.max_gaps, 3);
    assert_eq!(set.max_callers, absent.max_callers);
    assert_eq!(set.max_modules, absent.max_modules);
    assert_eq!(set.max_edges, absent.max_edges);
    assert_eq!(set.max_endpoints, absent.max_endpoints);
    assert_eq!(set.max_semantic_states, absent.max_semantic_states);
}

#[test]
fn the_high_water_suffix_names_bytes_and_ring_share() {
    let ring = u64::from(crate::attach::EXPECTED_INVENTORY_DISCOVERY_BYTES);
    assert_eq!(
        lifecycle_high_water_suffix(ring / 2),
        format!(
            "; lifecycle ring high-water: {} B (50% of {ring} B)",
            ring / 2
        )
    );
    assert_eq!(
        lifecycle_high_water_suffix(0),
        format!("; lifecycle ring high-water: 0 B (0% of {ring} B)")
    );
    // Past-full still renders (a torn sample never divides by zero).
    assert!(lifecycle_high_water_suffix(u64::MAX).starts_with("; lifecycle ring high-water: "));
}

#[test]
fn the_stop_line_carries_no_high_water_without_a_native_drain() {
    // With no native drain staged (high-water None) the stop line is
    // unchanged whatever the environment asks for: the suffix only
    // ever appends.
    let line = stop_line(&lane_summary(
        crate::inventory_capture::Retirement::Unsettled("budget passed".into()),
    ));
    assert!(!line.contains("high-water"), "{line}");
}

#[test]
fn progress_lines_escape_target_controlled_reasons() {
    use crate::discovery::engine::inventory_coordinator::PassReport;
    let coordinator = coordinator();
    let report = PassReport {
        pass: 3,
        scanned: 0,
        maps_matched: 0,
        native_callers: 0,
        scan_callers: 0,
        engine_changed: false,
        pending_refresh: Vec::new(),
        events: vec![
            CallerEvent::AdmitFailed {
                pid: 7,
                reason: "cannot pin /tmp/evil\u{1b}[2J\u{7}".into(),
                budget: None,
            },
            CallerEvent::Exited {
                id: crate::discovery::caller_registry::CallerId(4),
                reason: "gone\r\nfake".into(),
            },
        ],
        timings: crate::timing::StageTimings::new(),
    };
    let lines = progress_lines(&coordinator, &report);
    for line in &lines {
        assert!(!line.chars().any(char::is_control), "{line:?}");
    }
    assert!(
        lines
            .iter()
            .any(|line| line.ends_with("cannot pin /tmp/evil\\u{1b}[2J\\u{7}")),
        "{lines:?}"
    );
}

#[test]
fn progress_lines_render_attach_decision_notes() {
    use crate::discovery::engine::inventory_coordinator::PassReport;
    use crate::discovery::inventory_attach_set::{
        AttachDecisionNote, DecisionLog, PairLinkDirection,
    };
    use p11scope_manifest::maps::{Device, ObjectKey};
    let mut staged = coordinator();
    let mut decisions = DecisionLog::default();
    decisions.push(AttachDecisionNote {
        key: ObjectKey {
            device: Device {
                major: 0,
                minor: 81,
            },
            inode: 2299025,
        },
        path: "/usr/lib/softhsm/libsofthsm2.so".into(),
        branch: "copyup-pair-proof",
        retained: Some("sha-u".into()),
        incoming: "sha-l".into(),
        incoming_pre: true,
        direction: Some(PairLinkDirection::RetainedPlain),
        endpoints: None,
    });
    decisions.push(AttachDecisionNote {
        key: ObjectKey {
            device: Device {
                major: 0,
                minor: 81,
            },
            inode: 2299025,
        },
        path: "/tmp/evil\u{1b}[2J".into(),
        branch: "verdict-admitted",
        retained: None,
        incoming: "sha-l".into(),
        incoming_pre: true,
        direction: None,
        endpoints: Some(68),
    });
    decisions.dropped = 1;
    staged.stage_decisions_for_test(decisions);
    let report = PassReport {
        pass: 3,
        scanned: 254,
        maps_matched: 0,
        native_callers: 0,
        scan_callers: 254,
        engine_changed: false,
        pending_refresh: Vec::new(),
        events: Vec::new(),
        timings: crate::timing::StageTimings::new(),
    };
    let lines = progress_lines(&staged, &report);
    assert!(
            lines.iter().any(|line| line
                == "p11scope: pass 3: attach copyup-pair-proof /usr/lib/softhsm/libsofthsm2.so key=0:81:2299025 retained=sha-u incoming=sha-l pre=y dir=retained-plain"),
            "{lines:?}"
        );
    let escaped = lines
        .iter()
        .find(|line| line.contains("attach verdict-admitted"))
        .expect("a verdict line");
    assert!(
        escaped.ends_with("key=0:81:2299025 retained=none incoming=sha-l pre=y endpoints=68"),
        "{escaped}"
    );
    assert!(!escaped.chars().any(char::is_control), "{escaped}");
    assert!(
        lines
            .iter()
            .any(|line| line == "p11scope: pass 3: attach notes capped (1 dropped)"),
        "{lines:?}"
    );
    // The harness counts passes with `^p11scope: pass N: M scanned`:
    // no decision line may match it.
    for line in &lines {
        if line.contains("attach ") || line.contains("attach notes") {
            assert!(
                !line
                    .strip_prefix("p11scope: pass 3: ")
                    .is_some_and(|tail| tail
                        .chars()
                        .next()
                        .is_some_and(|first| first.is_ascii_digit())),
                "{line}"
            );
        }
    }
    // An empty stash renders nothing.
    let quiet = progress_lines(&coordinator(), &report);
    assert!(
        !quiet.iter().any(|line| line.contains("attach ")),
        "{quiet:?}"
    );
}

#[test]
fn dashboard_progress_hides_attach_notes_unless_verbose() {
    // The dashboard replays pass lines into a capped stderr
    // buffer: the attach-decision tail stays verbose-only there,
    // while the headline (and every non-attach line) always shows.
    use crate::discovery::engine::inventory_coordinator::PassReport;
    use crate::discovery::inventory_attach_set::{AttachDecisionNote, DecisionLog};
    use p11scope_manifest::maps::{Device, ObjectKey};
    let mut staged = coordinator();
    let mut decisions = DecisionLog::default();
    decisions.push(AttachDecisionNote {
        key: ObjectKey {
            device: Device {
                major: 0,
                minor: 84,
            },
            inode: 42,
        },
        path: "/upper/libsofthsm2.so".into(),
        branch: "blocked-no-companion",
        retained: Some("sha-s".into()),
        incoming: "sha-s".into(),
        incoming_pre: false,
        direction: None,
        endpoints: None,
    });
    decisions.push(AttachDecisionNote {
        key: ObjectKey {
            device: Device {
                major: 0,
                minor: 84,
            },
            inode: 42,
        },
        path: "/upper/libsofthsm2.so".into(),
        branch: "verdict-admitted",
        retained: None,
        incoming: "sha-s".into(),
        incoming_pre: true,
        direction: None,
        endpoints: Some(68),
    });
    decisions.dropped = 1;
    staged.stage_decisions_for_test(decisions);
    let report = PassReport {
        pass: 6,
        scanned: 128,
        maps_matched: 0,
        native_callers: 0,
        scan_callers: 128,
        engine_changed: false,
        pending_refresh: Vec::new(),
        events: Vec::new(),
        timings: crate::timing::StageTimings::new(),
    };
    let lines = progress_lines(&staged, &report);
    assert!(
        lines.iter().any(|line| line.contains(": attach ")),
        "the fixture must carry attach lines: {lines:?}"
    );
    let concise = dashboard_visible_lines(&lines, false);
    assert!(
        !concise.iter().any(|line| line.contains(": attach ")),
        "concise dashboard drops the attach tail: {concise:?}"
    );
    assert_eq!(
        concise.first().copied(),
        lines.first(),
        "the headline always shows"
    );
    let verbose = dashboard_visible_lines(&lines, true);
    assert_eq!(
        verbose.len(),
        lines.len(),
        "verbose dashboard keeps every line"
    );
}

#[test]
fn dashboard_attach_filter_matches_only_attach_shapes() {
    // The filter pins the `p11scope: pass N: ` prefix, so a
    // target-controlled reason mentioning attach notes stays
    // visible and cannot forge a note-shaped line.
    for line in [
        "p11scope: pass 6: attach blocked-no-companion /upper/libsofthsm2.so key=0:84:42 retained=sha-s incoming=sha-s pre=n",
        "p11scope: pass 6: attach verdict-admitted /upper/libsofthsm2.so key=0:84:42 retained=none incoming=sha-s pre=y endpoints=68",
        "p11scope: pass 6: attach notes capped (3 dropped)",
    ] {
        assert!(is_attach_progress_line(line), "{line}");
    }
    for line in [
        "p11scope: pass 6: 128 scanned (0 maps-matched; 0 native, 128 scan-pinned)",
        "p11scope: pass 6: 2 gaps (1 budget refusal, 0 suppressed)",
        "p11scope: pass 6: stage timings: scan 1 ms",
        "p11scope: pass 6: caller c1 exited: attach blocked-no-companion forged",
        "p11scope: pass 6: 1 caller admissions failed; first: pid 9: attach notes capped (1 dropped)",
        "p11scope: pass six: attach blocked-no-companion forged",
        "attach blocked-no-companion /upper/libsofthsm2.so key=0:84:42 retained=sha-s incoming=sha-s pre=n",
    ] {
        assert!(!is_attach_progress_line(line), "{line}");
    }
}

#[test]
fn dashboard_hides_the_handle_table_census_unless_verbose() {
    use crate::discovery::engine::inventory_coordinator::PassReport;
    let coordinator = coordinator();
    let report = PassReport {
        pass: 6,
        scanned: 128,
        maps_matched: 0,
        native_callers: 0,
        scan_callers: 128,
        engine_changed: false,
        pending_refresh: Vec::new(),
        events: Vec::new(),
        timings: crate::timing::StageTimings::new(),
    };
    let lines = progress_lines(&coordinator, &report);
    let is_census = |line: &&String| line.starts_with("p11scope: pass 6: handle table: ");
    assert_eq!(
        lines.iter().filter(is_census).count(),
        1,
        "the fixture must carry exactly one census line: {lines:?}"
    );
    let concise = dashboard_visible_lines(&lines, false);
    assert!(
        !concise.iter().any(is_census),
        "concise dashboard drops the routine census: {concise:?}"
    );
    assert_eq!(
        concise.first().copied(),
        lines.first(),
        "the headline always shows"
    );
    let verbose = dashboard_visible_lines(&lines, true);
    assert_eq!(
        verbose.len(),
        lines.len(),
        "verbose dashboard keeps every line"
    );
}

#[test]
fn dashboard_census_filter_matches_only_census_shapes() {
    // The filter pins the `p11scope: pass N: handle table: `
    // prefix, so the timings line keeps its suffix and a
    // target-controlled reason mentioning the census stays visible.
    assert!(is_handle_table_progress_line(
        "p11scope: pass 6: handle table: 4/1000 rows (admits 10, shares 3, defers 1, prunes 0)"
    ));
    for line in [
        "p11scope: pass 6: 128 scanned (0 maps-matched; 0 native, 128 scan-pinned)",
        "p11scope: pass 6: stage timings: scan 1 ms; handle table: 4/1000 rows (admits 10, shares 3, defers 1, prunes 0)",
        "p11scope: pass 6: 1 caller admissions failed; first: pid 9: handle table: forged",
        "p11scope: pass six: handle table: forged",
        "handle table: 4/1000 rows (admits 10, shares 3, defers 1, prunes 0)",
    ] {
        assert!(!is_handle_table_progress_line(line), "{line}");
    }
}

#[test]
fn progress_lines_names_the_coordinator_table() {
    // The per-pass census names its table: the collector table
    // prints its own labeled census beside this line, so an
    // unlabeled coordinator line would read as the whole.
    use crate::discovery::engine::inventory_coordinator::PassReport;
    let coordinator = coordinator();
    let report = PassReport {
        pass: 6,
        scanned: 128,
        maps_matched: 0,
        native_callers: 0,
        scan_callers: 128,
        engine_changed: false,
        pending_refresh: Vec::new(),
        events: Vec::new(),
        timings: crate::timing::StageTimings::new(),
    };
    let lines = progress_lines(&coordinator, &report);
    let census: Vec<_> = lines
        .iter()
        .filter(|line| line.starts_with("p11scope: pass 6: handle table: "))
        .collect();
    assert_eq!(census.len(), 1, "exactly one census line: {lines:?}");
    assert!(
        census[0].ends_with(" (coordinator)"),
        "the census names its table: {}",
        census[0]
    );
}

#[test]
fn progress_lines_groups_many_admissions_into_one_counted_line() {
    // A 210-admission pass renders one counted line, not 210
    // per-caller lines; the headline stays first.
    use crate::discovery::caller_registry::CallerId;
    use crate::discovery::engine::inventory_coordinator::PassReport;
    let coordinator = coordinator();
    let events: Vec<CallerEvent> = (0..210)
        .map(|id| CallerEvent::Admitted { id: CallerId(id) })
        .collect();
    let report = PassReport {
        pass: 2,
        scanned: 210,
        maps_matched: 0,
        native_callers: 0,
        scan_callers: 210,
        engine_changed: false,
        pending_refresh: Vec::new(),
        events,
        timings: crate::timing::StageTimings::new(),
    };
    let lines = progress_lines(&coordinator, &report);
    assert!(
        lines
            .iter()
            .any(|line| line == "p11scope: pass 2: 210 callers admitted"),
        "one counted admissions line: {lines:?}"
    );
    assert!(
        !lines.iter().any(|line| line.contains("caller c")),
        "no per-caller admission lines: {lines:?}"
    );
    assert!(
        lines[0].starts_with("p11scope: pass 2: 210 scanned"),
        "the headline stays first: {lines:?}"
    );
}

#[test]
fn progress_lines_keeps_few_admissions_individual() {
    // At most ADMITTED_EVENTS_SHOWN_PER_PASS admissions keep
    // today's per-caller lines; small passes stay fully detailed.
    use crate::discovery::caller_registry::CallerId;
    use crate::discovery::engine::inventory_coordinator::PassReport;
    let coordinator = coordinator();
    let events: Vec<CallerEvent> = (0..8)
        .map(|id| CallerEvent::Admitted { id: CallerId(id) })
        .collect();
    let report = PassReport {
        pass: 1,
        scanned: 8,
        maps_matched: 0,
        native_callers: 0,
        scan_callers: 8,
        engine_changed: false,
        pending_refresh: Vec::new(),
        events,
        timings: crate::timing::StageTimings::new(),
    };
    let lines = progress_lines(&coordinator, &report);
    assert_eq!(
        lines
            .iter()
            .filter(|line| line.contains("caller c"))
            .count(),
        8,
        "eight admissions keep eight lines: {lines:?}"
    );
    assert!(
        !lines.iter().any(|line| line.contains("callers admitted")),
        "no counted line at the boundary: {lines:?}"
    );
}

#[test]
fn progress_lines_admission_grouping_keeps_other_events() {
    // Past the grouping threshold the counted line replaces only
    // the admission lines: every other distinct event keeps its
    // own line.
    use crate::discovery::caller_registry::CallerId;
    use crate::discovery::engine::inventory_coordinator::PassReport;
    let coordinator = coordinator();
    let mut events: Vec<CallerEvent> = (0..10)
        .map(|id| CallerEvent::Admitted { id: CallerId(id) })
        .collect();
    events.push(CallerEvent::Exited {
        id: CallerId(11),
        reason: "process exited".into(),
    });
    events.push(CallerEvent::AdmitFailed {
        pid: 9,
        reason: "cannot pin pid 9".into(),
        budget: None,
    });
    let report = PassReport {
        pass: 4,
        scanned: 12,
        maps_matched: 0,
        native_callers: 0,
        scan_callers: 12,
        engine_changed: false,
        pending_refresh: Vec::new(),
        events,
        timings: crate::timing::StageTimings::new(),
    };
    let lines = progress_lines(&coordinator, &report);
    assert!(
        lines
            .iter()
            .any(|line| line == "p11scope: pass 4: 10 callers admitted"),
        "one counted admissions line: {lines:?}"
    );
    assert!(
        !lines
            .iter()
            .any(|line| line.contains("caller c") && !line.contains("exited")),
        "no per-caller admission lines: {lines:?}"
    );
    assert!(
        lines
            .iter()
            .any(|line| line == "p11scope: pass 4: caller c11 exited: process exited"),
        "the exit keeps its line: {lines:?}"
    );
    assert!(
        lines
            .iter()
            .any(|line| line
                == "p11scope: pass 4: caller admission failed for pid 9: cannot pin pid 9"),
        "the single failure keeps its line: {lines:?}"
    );
}

#[test]
fn final_gap_line_agrees_with_document_when_a_terminal_gap_lands_late() {
    // The scan-cap race, deterministically: the pass-0 stderr line is
    // computed at pass publication, then one terminal gap stages (post-pass
    // churn disclosed after the last pass, like
    // `disclose_scan_terminal_newcomers`) before the final document. The
    // pass line stays at its pass-time count while the document carries
    // one more; the final line, computed from the same snapshot as the
    // document, agrees with it.
    let mut coordinator = coordinator();
    coordinator.note_scope_gap("pass-time gap".into(), "visible at pass publication".into());
    coordinator.commit_batch(false).unwrap();
    let report = stream_identity_report(Vec::new());
    let pass_lines = progress_lines(&coordinator, &report);
    let pass_gap = pass_lines
        .iter()
        .find(|line| line.contains("budget refusal"))
        .expect("the pass carries its gap line");
    assert_eq!(
        pass_gap,
        "p11scope: pass 0: 1 gap (0 budget refusals, 0 suppressed)"
    );
    // Deterministic hook for the late terminal disclosure.
    coordinator.enter_terminal_phase();
    coordinator.note_scope_gap(
        "late terminal gap".into(),
        "staged after the pass line".into(),
    );
    coordinator.commit_batch(false).unwrap();
    let final_presentation = Presentation::capture(&coordinator, "system", 1, 2, 1);
    let document = render_json_from_presentation(&final_presentation);
    let gaps = document["gaps"].as_array().unwrap();
    assert_eq!(gaps.len(), 2, "the late gap reached the document");
    let refusals = gaps.iter().filter(|gap| !gap["budget"].is_null()).count();
    let suppressed = document["gaps_suppressed"].as_u64().unwrap();
    let final_line = final_gap_line(&final_presentation).expect("a final gap line when gaps exist");
    assert_eq!(
        final_line,
        format!(
            "p11scope: final: {} gaps ({} budget refusals, {} suppressed)",
            gaps.len(),
            refusals,
            suppressed
        )
    );
}

#[test]
fn final_gap_line_agrees_with_document_without_a_late_gap() {
    // Healthy twin: nothing stages after the pass line, so the pass
    // line, the final line, and the document all agree.
    let mut coordinator = coordinator();
    coordinator.note_scope_gap("pass-time gap".into(), "visible at pass publication".into());
    coordinator.commit_batch(false).unwrap();
    let report = stream_identity_report(Vec::new());
    let pass_lines = progress_lines(&coordinator, &report);
    let pass_gap = pass_lines
        .iter()
        .find(|line| line.contains("budget refusal"))
        .expect("the pass carries its gap line");
    assert_eq!(
        pass_gap,
        "p11scope: pass 0: 1 gap (0 budget refusals, 0 suppressed)"
    );
    let final_presentation = Presentation::capture(&coordinator, "system", 1, 2, 1);
    let document = render_json_from_presentation(&final_presentation);
    let gaps = document["gaps"].as_array().unwrap();
    assert_eq!(gaps.len(), 1, "no late gap, one documented gap");
    let final_line = final_gap_line(&final_presentation).expect("a final gap line when gaps exist");
    assert_eq!(
        final_line,
        "p11scope: final: 1 gap (0 budget refusals, 0 suppressed)"
    );
}
