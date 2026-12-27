
#[test]
fn gaps_page_exposes_multiframe_gap_at_80x14() {
    // F6d: a 600+ character gap reason exceeds the seven content
    // rows at 80x14 and pages within its record — repeated
    // production Down steps expose every line across frames (the
    // old whole-block fit rejected the record outright behind "no
    // gaps fit"), then reach the next record.
    let words: Vec<String> = (0..100).map(|index| format!("seg{index:03}")).collect();
    let reason = words.join(" ");
    assert!(
        reason.chars().count() >= 600,
        "the probe reason exceeds one frame: {} chars",
        reason.chars().count()
    );
    let mut harness = harness();
    let spec = ScaleSpec {
        name: "dash-tall-gap",
        callers: 1,
        modules: 1,
        edges_per_caller: 0,
        endpoints_per_module: 1,
        first_pid: 85_000,
    };
    harness.stage_scale(&spec);
    harness.commit();
    harness
        .coordinator_mut()
        .registry_mut()
        .record_gap(RegistryGap {
            caller: None,
            module: None,
            pid: None,
            subject: "tall probe gap".into(),
            reason: reason.clone(),
            budget: None,
            units: None,
        });
    harness
        .coordinator_mut()
        .registry_mut()
        .record_gap(RegistryGap {
            caller: None,
            module: None,
            pid: None,
            subject: "short trailer gap".into(),
            reason: "the record after the tall one".into(),
            budget: None,
            units: None,
        });
    harness.commit();
    let presentation = capture_presentation(&harness);
    assert_eq!(presentation.edges.len(), 0);
    assert_eq!(presentation.gaps.len(), 2);
    let frame = frame_for(&presentation);
    let viewport = Viewport {
        width: 80,
        height: 14,
    };
    // Walk the production Down handler to the bottom, one frame per
    // step; the walk must terminate (no paging stall).
    let mut state = DashboardState::new();
    state.next_detail();
    state.next_detail();
    assert_eq!(state.detail, DetailPage::Gaps);
    let mut frames = Vec::new();
    for _ in 0..64 {
        let text = frame_text(&render_frame(&frame, viewport, &state));
        assert_eq!(text.lines().count(), 14, "every frame fills 80x14");
        frames.push((state.scroll, state.gap_line, text));
        let before = (state.scroll, state.gap_line);
        state.scroll_gaps_down(&presentation, viewport.width);
        if (state.scroll, state.gap_line) == before {
            break;
        }
    }
    let last = frames.last().expect("at least one frame");
    assert_eq!(
        (last.0, last.1),
        (1, 0),
        "the walk ends on the last record's head"
    );
    assert!(frames.len() < 64, "the walk terminates far below the bound");
    // The tall record spans frames: more than one frame holds
    // scroll 0, and none of them hides behind "no gaps fit".
    let tall_frames: Vec<&(usize, usize, String)> =
        frames.iter().filter(|frame| frame.0 == 0).collect();
    assert!(
        tall_frames.len() >= 2,
        "the tall record spans frames: {} states",
        frames.len()
    );
    for (_, _, text) in &frames {
        assert!(!text.contains("no gaps fit"), "{text}");
    }
    // The first frame names the record and its continuation; a mid
    // frame names the lines above and the footer its offset.
    assert!(
        tall_frames[0].2.contains("gap 1/2 caller * module *"),
        "{}",
        tall_frames[0].2
    );
    assert!(
        tall_frames[0].2.contains("(continued: +"),
        "{}",
        tall_frames[0].2
    );
    assert!(
        tall_frames
            .iter()
            .any(|frame| frame.2.contains("lines above)")),
        "a mid frame names the skipped lines"
    );
    assert!(
        tall_frames.iter().any(|frame| frame.2.contains("line +")),
        "the footer names the within-record offset"
    );
    // Every word of the reason is readable in some frame.
    for word in &words {
        assert!(
            frames.iter().any(|frame| frame.2.contains(word)),
            "word {word} reachable across {} frames",
            frames.len()
        );
    }
    // Ranges stay honest while paging, and the trailer record
    // follows the tall one whole.
    for (scroll, _, text) in &frames {
        assert!(
            text.contains(&format!(
                "--- gaps {}-{} of 2 [gaps]",
                scroll + 1,
                scroll + 1
            )),
            "{text}"
        );
    }
    assert!(last.2.contains("gap 2/2 caller * module *"), "{}", last.2);
    assert!(
        last.2.contains("the record after the tall one"),
        "{}",
        last.2
    );
    assert!(!last.2.contains("(continued:"), "{}", last.2);
    // Up walks back to the first record's head, line by line.
    for _ in 0..64 {
        if (state.scroll, state.gap_line) == (0, 0) {
            break;
        }
        state.scroll_gaps_up();
    }
    assert_eq!((state.scroll, state.gap_line), (0, 0));
    let text = frame_text(&render_frame(&frame, viewport, &state));
    assert!(text.contains("gap 1/2 caller * module *"), "{text}");
}

#[test]
fn gap_continuation_offset_clamps_after_reflow_or_shrink() {
    // F6e: the footer names the EFFECTIVE within-record offset — the
    // stored offset clamped to the record's wrapped body at the live
    // width — so a stale offset (a wider reflow, or a rescan that
    // shrank the record) can never disagree with the continuation
    // head. The old footer printed the raw stored offset.
    /// Footer offset: the `line +N` in the `scroll …` footer, if any.
    fn footer_offset(text: &str) -> Option<usize> {
        let marker = "line +";
        let at = text.find(marker)?;
        text[at + marker.len()..]
            .chars()
            .take_while(|ch| ch.is_ascii_digit())
            .collect::<String>()
            .parse()
            .ok()
    }
    /// Continuation-head offset: the `(+N lines above)` head, if any.
    fn head_offset(text: &str) -> Option<usize> {
        let marker = "(+";
        let at = text.find(marker)?;
        let rest = &text[at + marker.len()..];
        let digits: String = rest.chars().take_while(|ch| ch.is_ascii_digit()).collect();
        assert!(
            rest[digits.len()..].starts_with(" lines above)"),
            "the `(+` marker always opens a continuation head: {text}"
        );
        digits.parse().ok()
    }
    fn record_reason(harness: &mut Harness, subject: &str, reason: &str) {
        harness
            .coordinator_mut()
            .registry_mut()
            .record_gap(RegistryGap {
                caller: None,
                module: None,
                pid: None,
                subject: subject.into(),
                reason: reason.into(),
                budget: None,
                units: None,
            });
    }
    let words: Vec<String> = (0..100).map(|index| format!("seg{index:03}")).collect();
    let tall_reason = words.join(" ");
    let mut tall_harness = harness();
    let spec = ScaleSpec {
        name: "dash-stale-offset",
        callers: 1,
        modules: 1,
        edges_per_caller: 0,
        endpoints_per_module: 1,
        first_pid: 86_000,
    };
    tall_harness.stage_scale(&spec);
    tall_harness.commit();
    record_reason(&mut tall_harness, "tall probe gap", &tall_reason);
    tall_harness.commit();
    let tall = capture_presentation(&tall_harness);
    assert_eq!(tall.gaps.len(), 1);
    // A rescan that shrank the record: same ledger position, a short
    // replacement reason.
    let mut rescan = harness();
    let rescan_spec = ScaleSpec {
        name: "dash-shrunk-offset",
        first_pid: 87_000,
        ..spec
    };
    rescan.stage_scale(&rescan_spec);
    rescan.commit();
    record_reason(
        &mut rescan,
        "shrunk probe gap",
        "the replacement record after the rescan is much shorter than the tall probe it replaced",
    );
    rescan.commit();
    let shrunk = capture_presentation(&rescan);
    assert_eq!(shrunk.gaps.len(), 1);
    let narrow = Viewport {
        width: 80,
        height: 14,
    };
    // Baseline: a production Down walk names the same offset in the
    // head and the footer (the fix must not disturb the sane path).
    let mut state = DashboardState::new();
    state.next_detail();
    state.next_detail();
    assert_eq!(state.detail, DetailPage::Gaps);
    for _ in 0..2 {
        state.scroll_gaps_down(&tall, narrow.width);
    }
    assert_eq!((state.scroll, state.gap_line), (0, 2));
    let text = frame_text(&render_frame(&frame_for(&tall), narrow, &state));
    assert_eq!(text.lines().count(), 14, "{text}");
    assert_eq!(head_offset(&text), Some(2), "{text}");
    assert_eq!(footer_offset(&text), Some(2), "{text}");
    // Reflow: the offset was valid at width 80 (the walk above keeps
    // stepping there), but the same stored offset overruns the
    // rewrapped body at width 200. Direct assignment simulates the
    // pre-resize navigation — the production handler can never
    // produce a stale offset by itself.
    state.gap_line = 6;
    let wide = Viewport {
        width: 200,
        height: 14,
    };
    let text = frame_text(&render_frame(&frame_for(&tall), wide, &state));
    assert_eq!(text.lines().count(), 14, "{text}");
    let head = head_offset(&text).expect("a continuation head names the offset");
    assert!(
        head < 6,
        "the reflow clamps the stale offset 6 to {head}: {text}"
    );
    assert_eq!(footer_offset(&text), Some(head), "{text}");
    assert!(!text.contains("line +6"), "{text}");
    // Shrink: the same stale offset against the rescanned short
    // record clamps to its body, head and footer agreeing.
    let text = frame_text(&render_frame(&frame_for(&shrunk), narrow, &state));
    assert_eq!(text.lines().count(), 14, "{text}");
    let head = head_offset(&text).expect("a continuation head names the offset");
    assert!(
        head < 6,
        "the shrinkage clamps the stale offset 6 to {head}: {text}"
    );
    assert_eq!(footer_offset(&text), Some(head), "{text}");
    assert!(!text.contains("line +6"), "{text}");
    // Clamp to zero: a one-body-line record leaves no offset to
    // name — the footer drops `line +` and the head is plain.
    let text = frame_text(&render_frame(&frame_for(&shrunk), wide, &state));
    assert_eq!(text.lines().count(), 14, "{text}");
    assert_eq!(head_offset(&text), None, "{text}");
    assert_eq!(footer_offset(&text), None, "{text}");
    assert!(!text.contains("lines above"), "{text}");
}

#[test]
fn each_detail_page_scrolls_its_own_items_with_clamped_ranges() {
    // Two edges, one gap: the edge pages scroll over two items, the
    // gaps page over one; switching pages clamps the scroll.
    let mut harness = harness();
    let spec = ScaleSpec {
        name: "dash-pages",
        callers: 2,
        modules: 1,
        edges_per_caller: 1,
        endpoints_per_module: 1,
        first_pid: 83_000,
    };
    harness.stage_scale(&spec);
    harness.commit();
    harness
        .coordinator_mut()
        .registry_mut()
        .record_gap(RegistryGap {
            caller: None,
            module: None,
            pid: None,
            subject: "detail probe gap".into(),
            reason: "one gap".into(),
            budget: None,
            units: None,
        });
    harness.commit();
    let presentation = capture_presentation(&harness);
    assert_eq!(presentation.edges.len(), 2);
    assert_eq!(presentation.gaps.len(), 1);
    let mut state = DashboardState::new();
    assert_eq!(state.items_total(&presentation), 2);
    state.scroll_down(2);
    state.scroll_down(2);
    assert_eq!(state.scroll, 1, "scroll clamps to the last edge");
    state.next_detail();
    assert_eq!(state.items_total(&presentation), 2);
    state.next_detail();
    assert_eq!(state.detail, DetailPage::Gaps);
    assert_eq!(state.items_total(&presentation), 1);
    state.clamp(state.items_total(&presentation));
    assert_eq!(state.scroll, 0, "page switches clamp the scroll");
    let frame = frame_for(&presentation);
    let text = frame_text(&render_frame(
        &frame,
        Viewport {
            width: 80,
            height: 14,
        },
        &state,
    ));
    assert!(text.contains("showing gaps 1-1 of 1"), "{text}");
}

#[test]
fn mixed_coverage_renders_identically_in_json_jsonl_and_dashboard() {
    // Task 6 C2: per-edge coverage — counted, witnessed, watched (and
    // a demoted watch), scan-only unknown, and not-admitted unknown —
    // renders from the ONE presentation into the JSON document, the
    // JSONL edge events, the pager snapshot, and dashboard frames.
    let mut harness = harness();
    let spec = ScaleSpec {
        name: "dash-coverage",
        callers: 1,
        modules: 5,
        edges_per_caller: 5,
        endpoints_per_module: 4,
        first_pid: 82_000,
    };
    harness.stage_scale(&spec);
    harness.commit();
    let caller = harness.coordinator().adapter().live_id(82_000).unwrap();
    let now = harness.now_ns();
    harness.coordinator_mut().registry_mut().note_mapping(
        caller,
        82_000,
        refused_module_info(1),
        now,
    );
    harness.commit();
    harness.advance(100);
    let at = harness.now_ns();
    let key = |index: u64| {
        let path = format!("/scale/m{index}.so");
        ModuleKey::physical(8, 1, 100_000 + index, Some(format!("sha{index:06}")), &path)
    };
    {
        let registry = harness.coordinator_mut().registry_mut();
        registry.note_coverage(caller, &key(0), CoverageNote::Counted { since_ns: at });
        registry.note_counted_use(None, caller, &key(0), 4, at, at, 0);
        registry.note_bound_witness(caller, vec![key(1)], at);
        registry.note_coverage(caller, &key(2), CoverageNote::Watched { since_ns: at });
        registry.note_coverage(caller, &key(3), CoverageNote::Watched { since_ns: at });
    }
    harness.commit();
    harness.advance(10);
    harness
        .coordinator_mut()
        .registry_mut()
        .note_health_regression("CALLER_EVIDENCE rose", at + 5, at + 5);
    harness.commit();
    harness.advance(10);
    let at2 = harness.now_ns();
    harness.coordinator_mut().registry_mut().note_coverage(
        caller,
        &key(2),
        CoverageNote::Watched { since_ns: at2 },
    );
    harness.coordinator_mut().registry_mut().note_coverage(
        caller,
        &key(4),
        CoverageNote::Watched { since_ns: at2 },
    );
    harness.commit();
    let presentation = capture_from_harness(&harness);
    let document = render_json_from_presentation_for(&presentation);
    let states: Vec<String> = presentation
        .edges
        .iter()
        .map(|edge| match &edge.coverage {
            crate::discovery::caller_registry::UseCoverage::Unknown(reason) => {
                format!("unknown/{}", reason.code())
            }
            other => other.state().to_string(),
        })
        .collect();
    assert_eq!(
        states,
        [
            "counted",
            "witnessed",
            "watched_no_use",
            "unknown/loss",
            "watched_no_use",
            "unknown/not_admitted",
        ],
        "every coverage shape in one fixture"
    );

    // JSONL: every edge event carries the JSON edge verbatim.
    let dir = tempfile::tempdir().unwrap();
    // The event writer only publishes under owner-writable ancestors;
    // `tempfile` honors the process umask, so pin the mode explicitly
    // and pass under any umask the gates run with.
    std::fs::set_permissions(
        dir.path(),
        std::os::unix::fs::PermissionsExt::from_mode(0o700),
    )
    .unwrap();
    let path = dir.path().join("events.jsonl");
    let mut writer = crate::inventory_events::EventWriter::create(&path, 1 << 20, 5).unwrap();
    crate::inventory_events::emit_snapshot_as_events(&mut writer, &presentation, 1).unwrap();
    drop(writer);
    let body = std::fs::read_to_string(&path).unwrap();
    let edge_events: Vec<serde_json::Value> = body
        .lines()
        .map(|line| serde_json::from_str::<serde_json::Value>(line).unwrap())
        .filter(|line| line["kind"] == "edge_observed")
        .map(|line| line["event"].clone())
        .collect();
    let edges_json = document["edges"].as_array().unwrap();
    assert_eq!(edge_events.len(), edges_json.len());

    let snapshot = crate::inventory_present::render_snapshot_with_verbosity(
        &presentation,
        crate::cli::TextVerbosity::Verbose,
    );
    let frame = frame_for(&presentation);
    let viewport = Viewport {
        width: 200,
        height: 120,
    };
    let summary = frame_text(&render_frame(&frame, viewport, &DashboardState::new()));
    let mut evidence_state = DashboardState::new();
    evidence_state.next_detail();
    assert_eq!(evidence_state.detail, DetailPage::Evidence);
    let evidence = frame_text(&render_frame(&frame, viewport, &evidence_state));
    for ((edge, edge_json), event) in presentation
        .edges
        .iter()
        .zip(edges_json.iter())
        .zip(edge_events.iter())
    {
        let name = format!("{}->{}", edge.caller.label(), edge.module.label());
        // JSONL == JSON, coverage included; the derived states agree.
        assert_eq!(event["entries"], edge_json["entries"], "{name}");
        assert_eq!(event["capture"], edge.capture.label(), "{name}");
        assert_eq!(event["activity"], edge.activity.label(), "{name}");
        let coverage = &edge_json["entries"]["coverage"];
        assert_eq!(coverage["state"], edge.coverage.state(), "{name}");
        // Snapshot and dashboard: one label, one compact count, one
        // activity — each derived from the same view.
        let label =
            crate::inventory_present::coverage_label_at(&edge.coverage, None, presentation.ended_ns);
        let line = snapshot
            .lines()
            .find(|line| {
                line.starts_with(&format!(
                    "edge {} -> {} ",
                    edge.caller.label(),
                    edge.module.label()
                ))
            })
            .unwrap();
        assert!(line.contains(&format!("coverage {label}")), "{line}");
        assert!(
            evidence.contains(&format!("coverage {label}")),
            "{name}: {evidence}"
        );
        // The edge's block: its identity line plus the indented item
        // lines under it.
        let lines: Vec<&str> = summary.lines().collect();
        let head = lines
            .iter()
            .position(|line| {
                line.contains(&format!("[{}]", edge.caller.label()))
                    && line.contains(&format!("[{}]", edge.module.label()))
            })
            .unwrap_or_else(|| panic!("{name} block: {summary}"));
        let block = lines[head..]
            .iter()
            .enumerate()
            .take_while(|(index, line)| *index == 0 || line.starts_with("  "))
            .map(|(_, line)| *line)
            .collect::<Vec<_>>()
            .join("\n");
        let display = crate::inventory_present::entries_display(edge);
        assert!(
            block.contains(&format!("entries {display}")),
            "{name}: {block}"
        );
        assert!(
            block.contains(&format!("activity {}", edge.activity.label())),
            "{name}: {block}"
        );
        assert!(
            block.contains(&format!("capture {}", edge.capture.label())),
            "{name}: {block}"
        );
        // Quiet only where it is a fact; armed only where covered.
        if edge.activity.label() == "quiet" {
            assert!(
                matches!(edge.coverage.state(), "watched_no_use" | "counted"),
                "{name}"
            );
        }
        if edge.capture.label() == "armed" {
            assert_ne!(edge.coverage.state(), "unknown", "{name}");
        }
        match edge.coverage.state() {
            "counted" => {
                assert_eq!(edge_json["entries"]["count"], 4);
                assert_eq!(display, "4");
                assert_eq!(coverage["since_ns"], at);
                assert_eq!(edge_json["entries"]["observation"], "observed");
            }
            "witnessed" => {
                assert_eq!(display, "?");
                assert_eq!(coverage["first_ns"], at);
                assert_eq!(edge.activity.label(), "used (recency unknown)");
            }
            "watched_no_use" => {
                assert_eq!(display, "0");
                assert_eq!(coverage["since_ns"], at2);
                assert_eq!(edge_json["entries"]["observation"], "observed");
            }
            _ => {
                assert_eq!(display, "?");
                assert_ne!(edge_json["entries"]["observation"], "observed");
                assert!(coverage["since_ns"].is_null() && coverage["first_ns"].is_null());
            }
        }
    }
    // The demotion keeps m3's interval unknown; m2's re-watch is a new
    // interval that starts after the regression, never inside it.
    assert_eq!(edges_json[3]["entries"]["coverage"]["reason"], "loss");
    assert_eq!(
        edges_json[3]["entries"]["coverage"]["detail"],
        "CALLER_EVIDENCE rose"
    );
    assert_eq!(edges_json[2]["entries"]["coverage"]["since_ns"], at2);
    assert!(edges_json[2]["entries"]["coverage"]["until_ns"].is_null());
}

fn app_first_presentation() -> Presentation {
    let mut presentation = varied_presentation();
    for caller in &mut presentation.callers {
        caller.exe.as_mut().unwrap().path = Some(format!(
            "/very/long/{}/retained/application/path/python3",
            "directory/".repeat(20)
        ));
    }
    for module in &mut presentation.modules {
        module.paths = vec!["/separate/physical/providers/provider.so".into()];
    }
    presentation
}

fn assert_bounded_frame(bytes: &[u8], viewport: Viewport) -> String {
    assert_own_escapes_only(bytes);
    let text = frame_text(bytes);
    assert_eq!(text.split('\n').count(), viewport.height.max(1));
    for line in text.lines() {
        assert!(
            unicode_width::UnicodeWidthStr::width(line) <= viewport.width.max(1),
            "{viewport:?}: overflow {line:?}"
        );
        assert!(
            !line.chars().any(|ch| ch.is_control()),
            "raw control: {line:?}"
        );
    }
    text
}

#[test]
fn dashboard_says_how_many_calls_had_a_mechanism_not_shown() {
    let mut presentation = app_first_presentation();
    presentation.notes.push(crate::inventory_present::NoteView {
        kind: crate::discovery::caller_registry::NoteKind::MechanismNotShown,
        caller: None,
        module: None,
        pid: None,
        subject: "mechanism".into(),
        reason: "not shown".into(),
        repeats: 3,
    });
    let frame = frame_for(&presentation);
    let line = crate::mechanism_names::hidden_mechanisms_line(3);
    for (width, height) in [(80, 24), (60, 8)] {
        let viewport = Viewport { width, height };
        let text = assert_bounded_frame(
            &render_frame(&frame, viewport, &DashboardState::new()),
            viewport,
        );
        assert!(text.contains(&line[..40]), "{width}x{height}: {text}");
    }
}

#[test]
fn app_first_dashboard_reserves_both_identity_labels() {
    let presentation = app_first_presentation();
    let frame = frame_for(&presentation);
    for (width, height) in [(80, 24), (80, 14), (60, 20), (40, 10), (80, 10)] {
        let viewport = Viewport { width, height };
        let text = assert_bounded_frame(
            &render_frame(&frame, viewport, &DashboardState::new()),
            viewport,
        );
        assert!(text.contains("python3"), "{text}");
        // The width-bounded dashboard keeps the provider tail, never a
        // truncated head: the file name stays visible at every size,
        // whole when it fits, behind a `.../` tail marker otherwise.
        assert!(text.contains("provider.so"), "{text}");
        assert!(
            text.contains("/separate/physical/providers/provider.so") || text.contains(".../"),
            "{text}"
        );
        let edge = &presentation.edges[0];
        assert!(
            text.contains(&format!("[{}]", edge.caller.label())),
            "{text}"
        );
        assert!(
            text.contains(&format!("[{}]", edge.module.label())),
            "{text}"
        );
    }
    let viewport = Viewport {
        width: 80,
        height: 24,
    };
    for index in [0, 1, presentation.edges.len() - 1] {
        let state = DashboardState {
            scroll: index,
            ..DashboardState::new()
        };
        let text = frame_text(&render_frame(&frame, viewport, &state));
        let edge = &presentation.edges[index];
        assert!(
            text.lines()
                .any(|line| line.contains(&format!("[{}]", edge.caller.label()))
                    && line.contains(&format!("[{}]", edge.module.label()))),
            "distinct pair {index}: {text}"
        );
    }
    let edge = &presentation.edges[0];
    let mut long = presentation.clone();
    long.callers[0].exe.as_mut().unwrap().path = Some(format!("/{}", "日本語ＷＩＤＥ".repeat(40)));
    long.modules[0].paths = vec![format!("/{}", "ＷＩＤＥ日本語".repeat(40))];
    let line = edge_identity_line(&long, edge, 40, false);
    assert!(
        line.contains(&format!("[{}]", edge.caller.label())),
        "{line}"
    );
    assert!(
        line.contains(&format!("[{}]", edge.module.label())),
        "{line}"
    );
    assert_eq!(
        line.matches("...").count(),
        2,
        "each label independently truncates: {line}"
    );
}

#[test]
fn compact_inventory_keeps_associations_scrollable() {
    let presentation = app_first_presentation();
    let mut frame = frame_for(&presentation);
    frame.log.dropped_lines = 7;
    frame.log.dropped_bytes = 99;
    let viewport = Viewport {
        width: 40,
        height: 10,
    };
    let mut state = DashboardState::new();
    let top = assert_bounded_frame(&render_frame(&frame, viewport, &state), viewport);
    for _ in 0..presentation.edges.len() {
        state.scroll_down(presentation.edges.len());
    }
    let bottom = assert_bounded_frame(&render_frame(&frame, viewport, &state), viewport);
    assert_eq!(
        top.lines().nth(1),
        bottom.lines().nth(1),
        "full capture totals"
    );
    let edge = presentation.edges.last().unwrap();
    assert!(
        bottom.contains(&format!("[{}]", edge.caller.label())),
        "{bottom}"
    );
    assert!(
        bottom.contains(&format!("[{}]", edge.module.label())),
        "{bottom}"
    );
    assert!(
        bottom.contains("python3") && bottom.contains(".../providers/provider.so"),
        "{bottom}"
    );
    let loss_row = bottom.lines().nth(2).expect("compact coverage/loss row");
    assert!(
        loss_row.contains("dropped 7L 99B"),
        "log loss remains visible on its row: {loss_row}"
    );
    state.next_detail();
    state.clamp_to_presentation(&presentation);
    assert_eq!(state.scroll, presentation.edges.len() - 1);
    state.next_detail();
    state.clamp_to_presentation(&presentation);
    assert_eq!(state.scroll, presentation.gaps.len().saturating_sub(1));
    let large = Viewport {
        width: 80,
        height: 24,
    };
    let text = assert_bounded_frame(&render_frame(&frame, large, &state), large);
    assert!(text.contains("[gaps]"), "{text}");
    for (width, height) in [(10, 5), (0, 0), (1, 1), (0, 1), (1, 0)] {
        let viewport = Viewport { width, height };
        let text = assert_bounded_frame(&render_frame(&frame, viewport, &state), viewport);
        assert!(
            !text.contains("1-1"),
            "tiny viewport claims no shown record: {text}"
        );
    }
}

#[test]
fn dashboard_widths_count_cells_without_losing_gap_pages() {
    assert_eq!(
        truncate_cell("日本語", 4),
        "...",
        "wide glyph overflow reproduced"
    );
    assert_eq!(truncate_cell("ＷＩＤＥ", 7), "ＷＩ...");
    assert_eq!(truncate_cell("日本語", 0), "");
    assert_eq!(truncate_cell("e\u{301}", 1), "e\u{301}");
    let mut presentation = app_first_presentation();
    for caller in &mut presentation.callers {
        caller.exe.as_mut().unwrap().path = Some(format!(
            "/日本語ＷＩＤＥe\u{301}😀\x1b[1m\x07{}",
            "日本語".repeat(30)
        ));
    }
    for module in &mut presentation.modules {
        module.paths = vec![format!(
            "/ＷＩＤＥ日本語e\u{301}😀\u{009b}\u{007f}{}",
            "ＷＩＤＥ".repeat(30)
        )];
    }
    presentation.gaps = observed_presentation().gaps;
    let reason = format!(
        "{} final-reason-ends-here",
        "日本語ＷＩＤＥe\u{301}😀\x1b[1m\x07 ".repeat(30)
    );
    presentation.gaps[0].reason = reason;
    let frame = frame_for(&presentation);
    for (width, height) in [
        (80, 24),
        (80, 14),
        (60, 20),
        (40, 10),
        (80, 10),
        (10, 5),
        (1, 1),
    ] {
        let viewport = Viewport { width, height };
        assert_bounded_frame(
            &render_frame(&frame, viewport, &DashboardState::new()),
            viewport,
        );
    }
    let viewport = Viewport {
        width: 40,
        height: 10,
    };
    let mut state = DashboardState {
        detail: DetailPage::Gaps,
        ..DashboardState::new()
    };
    let expected = gap_block_lines(&presentation.gaps[0], 0, presentation.gaps.len(), 40);
    // Splitting overlong Unicode words must retain every non-whitespace
    // character; matching renderer-generated chunks alone would miss loss.
    let retained: String = expected
        .iter()
        .skip(1)
        .flat_map(|line| line.chars())
        .filter(|ch| !ch.is_whitespace())
        .collect();
    let original: String = crate::inventory_present::gap_text_line(&presentation.gaps[0])
        .chars()
        .filter(|ch| !ch.is_whitespace())
        .collect();
    assert_eq!(
        retained, original,
        "full escaped gap text survives wrapping"
    );
    let mut exposed = BTreeSet::new();
    for _ in 0..expected.len() {
        let text = assert_bounded_frame(&render_frame(&frame, viewport, &state), viewport);
        for line in text.lines().filter(|line| line.starts_with("  ")) {
            exposed.insert(line.to_owned());
        }
        state.scroll_gaps_down(&presentation, 40);
    }
    for line in expected.iter().skip(1) {
        assert!(
            exposed.contains(line),
            "gap reason chunk unreachable: {line:?}"
        );
        assert!(
            !line.contains("..."),
            "retained reason must not truncate: {line:?}"
        );
    }
    assert!(
        exposed
            .iter()
            .any(|line| line.contains("final-reason-ends-here"))
    );
    state.gap_line = usize::MAX;
    let large = Viewport {
        width: 80,
        height: 24,
    };
    let text = assert_bounded_frame(&render_frame(&frame, large, &state), large);
    let offset = effective_gap_line(
        &presentation.gaps[state.scroll],
        state.scroll,
        presentation.gaps.len(),
        80,
        usize::MAX,
    );
    assert!(
        text.contains(&format!("line +{offset}")),
        "resize clamps the displayed offset: {text}"
    );
}

#[test]
fn compact_log_drop_accounting_survives_large_coverage_counters_at_30_columns() {
    assert_compact_log_drop_accounting_with_large_counters(30);
}

#[test]
fn compact_log_drop_accounting_survives_large_coverage_counters_at_40_columns() {
    assert_compact_log_drop_accounting_with_large_counters(40);
}
