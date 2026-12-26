use crate::discovery::caller_registry::{
    AdmissionState, BudgetRefusal, CallerId, CoverageNote, ImageAuthority, ModuleId, ModuleInfo,
    ModuleKey, RegistryGap, RegistryLimits,
};
use crate::discovery::inventory_workload::{ChurnSpec, Harness, ScaleSpec};
use crate::inventory_present::Presentation;
use crate::inventory_promotion::{
    CaptureId, Promoter, PromotionCancel, PromotionEnd, PromotionNote, PromotionOutcome,
    PromotionPair, PromotionRefusal, PromotionRequestError, PromotionState, PromotionStatusUpdate,
    PromotionUi, PromotionView, RequestId, ViewRevision,
};
use crate::semantics_edge::SemanticCall;
use std::collections::BTreeSet;
use std::fs::File;
use std::os::fd::{AsRawFd as _, FromRawFd as _, RawFd};
use std::time::{Duration, Instant};

fn harness() -> Harness {
    Harness::new(RegistryLimits::default_limits()).unwrap()
}

fn refused_module_info(index: usize) -> ModuleInfo {
    let path = format!("/dash/refused{index}.so");
    ModuleInfo {
        path: path.clone(),
        key: ModuleKey::physical(
            8,
            1,
            300_000 + index as u64,
            Some(format!("dsha{index:06}")),
            &path,
        ),
        double_loaded: false,
        build_id: None,
        identity_source: Some("workload".into()),
        admission: AdmissionState::Refused,
        admission_class: Some("refused".into()),
        admission_endpoints: None,
        admission_reasons: vec!["fixture refusal".into()],
    }
}

/// A workload with dashboard-visible variety: admitted + refused
/// edges, an exited caller, gaps, and several passes of history.
fn varied_presentation() -> Presentation {
    let mut harness = harness();
    let spec = ScaleSpec {
        name: "dash-varied",
        callers: 6,
        modules: 3,
        edges_per_caller: 2,
        endpoints_per_module: 4,
        first_pid: 80_000,
    };
    harness.stage_scale(&spec);
    harness.commit();
    harness.advance(10);
    let now = harness.now_ns();
    let live = harness.coordinator().adapter().live_id(80_000).unwrap();
    harness.coordinator_mut().registry_mut().note_mapping(
        live,
        80_000,
        refused_module_info(0),
        now,
    );
    harness.commit();
    harness.advance(10);
    harness.source().kill(80_001);
    let observed: BTreeSet<u32> = (80_000..80_006).filter(|pid| *pid != 80_001).collect();
    let now = harness.now_ns();
    let events = harness.coordinator_mut().adapter_mut().reconcile(
        &observed,
        &mut |_| ImageAuthority::ScanPinned,
        now,
    );
    harness
        .coordinator_mut()
        .apply_reconcile_events(&events, now);
    harness.commit();
    let document = harness.render();
    let started = document["observation"]["started_ns"].as_u64().unwrap();
    let ended = document["observation"]["ended_ns"].as_u64().unwrap();
    let passes = document["observation"]["passes"].as_u64().unwrap();
    Presentation::capture_dashboard(
        harness.coordinator(),
        "workload",
        started,
        ended,
        passes,
        ended,
        ended.saturating_sub(started),
    )
}

fn frame_for(presentation: &Presentation) -> DisplayFrame {
    let mut tail = LogTail::bounded();
    tail.push("p11scope: pass 0: 6 scanned (0 native, 6 scan-pinned)");
    DisplayFrame {
        presentation: Arc::new(presentation.clone()),
        log: tail.snapshot(),
    }
}

/// Strip our own framing (`\x1b[H` head, `\x1b[K` line ends) for
/// content assertions; anything else ESC-shaped fails separately.
fn frame_text(bytes: &[u8]) -> String {
    let text = String::from_utf8(bytes.to_vec()).expect("frames are valid UTF-8");
    assert!(text.starts_with("\x1b[H"), "frames home first");
    text.replace("\x1b[H", "").replace("\x1b[K", "")
}

/// Every ESC byte in a frame is one of ours (cursor-home / clear-line
/// only, monochrome): no injected or stray sequences, ever.
fn assert_own_escapes_only(bytes: &[u8]) {
    let mut index = 0;
    while index < bytes.len() {
        if bytes[index] == 0x1b {
            assert!(index + 2 < bytes.len(), "truncated escape at byte {index}");
            assert!(
                &bytes[index..index + 3] == b"\x1b[H" || &bytes[index..index + 3] == b"\x1b[K",
                "foreign escape at byte {index}"
            );
            index += 3;
        } else {
            index += 1;
        }
    }
}

#[test]
fn frame_bytes_are_deterministic_and_parseable() {
    let presentation = varied_presentation();
    let frame = frame_for(&presentation);
    let viewport = Viewport {
        width: 80,
        height: 24,
    };
    let state = DashboardState::new();
    let first = render_frame(&frame, viewport, &state);
    let second = render_frame(&frame, viewport, &state);
    assert_eq!(first, second, "same inputs render byte-identical");
    assert_own_escapes_only(&first);
    let text = frame_text(&first);
    let lines: Vec<&str> = text.split('\n').collect();
    assert_eq!(lines.len(), 24, "full frames fill the viewport");
}

#[test]
fn coverage_stays_prominent_and_totals_ignore_the_scroll() {
    let presentation = varied_presentation();
    let total_edges = presentation.edges.len();
    assert!(total_edges > 6, "varied fixture overflows one screen");
    let frame = frame_for(&presentation);
    let viewport = Viewport {
        width: 80,
        height: 24,
    };
    let top = render_frame(&frame, viewport, &DashboardState::new());
    let top_text = frame_text(&top);
    let top_lines: Vec<&str> = top_text.split('\n').collect();
    // B4: gap/refusal/suppressed counts visible without scrolling on
    // 80×24 — they are header lines 1-3, never in the scroll region.
    assert!(top_lines[0].contains("6 callers"), "{}", top_lines[0]);
    assert!(top_lines[1].contains("gaps"), "{}", top_lines[1]);
    assert!(top_lines[1].contains("refusals"), "{}", top_lines[1]);
    assert!(top_lines[1].contains("suppressed"), "{}", top_lines[1]);
    // Scroll to the bottom: the header totals are byte-identical (the
    // view narrowed, the totals never did).
    let mut scrolled = DashboardState::new();
    for _ in 0..total_edges {
        scrolled.scroll_down(total_edges);
    }
    let bottom = render_frame(&frame, viewport, &scrolled);
    let bottom_text = frame_text(&bottom);
    let bottom_lines: Vec<&str> = bottom_text.split('\n').collect();
    assert_eq!(bottom_lines[0], top_lines[0], "title totals ignore scroll");
    assert_eq!(bottom_lines[1], top_lines[1], "coverage ignores scroll");
    assert_eq!(bottom_lines[2], top_lines[2], "budgets ignore scroll");
    // ... while the window moved (markers both directions).
    assert!(bottom_text.contains("^ +"), "{bottom_text}");
    assert!(top_text.contains("v +"), "{top_text}");
    assert!(bottom_text.contains("scroll "), "{bottom_text}");
}

/// G2 render contract: a post-fold presentation shows one departed
/// line and folded totals in both dashboard headers — an exited
/// caller's calls stay on screen instead of dropping one pass after
/// the exit.
#[test]
fn departed_callers_and_calls_stay_in_both_dashboard_headers() {
    let mut presentation = varied_presentation();
    assert_eq!(presentation.budgets.callers_retired, 0);
    let live_callers = presentation.callers.len();
    let live_edges = presentation.edges.len();
    presentation.budgets.callers_retired = 2;
    // One retiree exited without attributed calls: the dashboard N
    // still counts it (a lifetime total), unlike the concise split.
    presentation.budgets.callers_retired_with_calls = 1;
    presentation.budgets.edges_folded = 4;
    presentation.budgets.edges_folded_entries = 27;
    let frame = frame_for(&presentation);
    let full = frame_text(&render_frame(
        &frame,
        Viewport {
            width: 80,
            height: 24,
        },
        &DashboardState::new(),
    ));
    let full_lines: Vec<&str> = full.split('\n').collect();
    assert!(
        full_lines[0].contains(&format!("{} callers", live_callers + 2)),
        "folded callers join the title total: {}",
        full_lines[0]
    );
    assert!(
        full_lines[0].contains(&format!("{} edges", live_edges + 4)),
        "folded edges join the title total: {}",
        full_lines[0]
    );
    assert!(
        full.contains("departed: 2 callers, 27 calls (folded)"),
        "{full}"
    );
    let minimal = frame_text(&render_frame(
        &frame,
        Viewport {
            width: 40,
            height: 10,
        },
        &DashboardState::new(),
    ));
    let minimal_lines: Vec<&str> = minimal.split('\n').collect();
    assert!(
        minimal_lines[1].contains(&format!("{} callers", live_callers + 2)),
        "folded callers join the minimal total: {}",
        minimal_lines[1]
    );
    assert!(
        minimal_lines[1].contains(&format!("{} edges", live_edges + 4)),
        "folded edges join the minimal total: {}",
        minimal_lines[1]
    );
    assert!(
        minimal.contains("departed: 2 callers, 27 calls (folded)"),
        "{minimal}"
    );
}

/// G2 end to end: a caller exits, the retire path folds it, and the
/// next frame still shows its calls — the departed line and the
/// folded totals carry the real fold counts.
#[test]
fn next_frame_still_shows_an_exited_callers_calls() {
    let mut harness = harness();
    let spec = ScaleSpec {
        name: "dash-fold",
        callers: 6,
        modules: 3,
        edges_per_caller: 2,
        endpoints_per_module: 4,
        first_pid: 80_000,
    };
    harness.stage_scale(&spec);
    harness.commit();
    harness.advance(10);
    let first = capture_from_harness(&harness);
    let live_callers = first.callers.len();
    let live_edges = first.edges.len();
    let before = frame_text(&render_frame(
        &frame_for(&first),
        Viewport {
            width: 80,
            height: 24,
        },
        &DashboardState::new(),
    ));
    assert!(!before.contains("departed:"), "{before}");
    let ids: Vec<CallerId> = first.callers.iter().map(|caller| caller.id).collect();
    harness.source().kill(80_001);
    let observed: BTreeSet<u32> = (80_000..80_006).filter(|pid| *pid != 80_001).collect();
    let now = harness.now_ns();
    let events = harness.coordinator_mut().adapter_mut().reconcile(
        &observed,
        &mut |_| ImageAuthority::ScanPinned,
        now,
    );
    harness
        .coordinator_mut()
        .apply_reconcile_events(&events, now);
    harness.commit();
    harness.coordinator_mut().note_rendered_callers(&ids);
    let retire_at = harness.now_ns();
    let receipt = harness
        .coordinator_mut()
        .retire_rendered_callers(retire_at, None);
    assert_eq!(receipt.retired, 1, "the exited caller retires");
    let second = capture_from_harness(&harness);
    let retired = second.budgets.callers_retired;
    let folded_edges = second.budgets.edges_folded;
    let folded_entries = second.budgets.edges_folded_entries;
    assert_eq!(retired, 1);
    assert!(
        second.callers.len() < live_callers,
        "the row left the live list"
    );
    let after = frame_text(&render_frame(
        &frame_for(&second),
        Viewport {
            width: 80,
            height: 24,
        },
        &DashboardState::new(),
    ));
    let expected = format!("departed: {retired} callers, {folded_entries} calls (folded)");
    assert!(after.contains(&expected), "{after}");
    let title = after.split('\n').next().unwrap();
    assert!(
        title.contains(&format!(
            "{} callers",
            second.callers.len() + retired as usize
        )),
        "title keeps the folded caller in its total: {title}"
    );
    assert!(
        title.contains(&format!(
            "{} edges",
            second.edges.len() + folded_edges as usize
        )),
        "title keeps the folded edges in its total: {title}"
    );
    assert_eq!(
        second.callers.len() + retired as usize,
        live_callers,
        "live plus folded callers still sum to the pre-exit total"
    );
    assert_eq!(
        second.edges.len() + folded_edges as usize,
        live_edges,
        "live plus folded edges still sum to the pre-exit total"
    );
}

/// A failed stop-handler registration fails startup with a named
/// error — never a silent drop that would leave the signal killing
/// the run with no report.
#[test]
fn stop_flag_install_names_a_failed_handler_registration() {
    let error = match StopFlag::install_for(&[-1]) {
        Ok(_) => panic!("installing a handler for an invalid signal must fail"),
        Err(error) => error,
    };
    let text = format!("{error:#}");
    assert!(text.contains("installing handler for signal -1"), "{text}");
}

/// The detach-abort decision table, exact: before the outputs no
/// signal exits and the count saturates at 2; after the outputs the
/// first signal is counted (never fatal) and any further one exits.
/// The exiting handler keeps its reserved slot.
#[test]
fn detach_stop_decision_matches_the_count_and_phase_table() {
    use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
    for (phase, start, exit, end) in [
        (false, 0, false, 1),
        (false, 1, false, 2),
        (false, 2, false, 2),
        (true, 0, false, 1),
        (true, 1, true, 2),
        (true, 2, true, 2),
    ] {
        let count = AtomicUsize::new(start);
        let attempted = AtomicBool::new(phase);
        assert_eq!(
            detach_on_stop_signal(&count, &attempted),
            exit,
            "phase={phase} start={start}"
        );
        assert_eq!(
            count.load(Ordering::SeqCst),
            end,
            "phase={phase} start={start}"
        );
    }
}

/// Two stop signals racing after the outputs — the interleaving a
/// split load-then-increment gets wrong: both handlers must not see
/// slot 0. Barrier-aligned (no sleeps, no timing): every round one
/// reserves slot 0 and the other exits on slot 1, whatever the
/// schedule, because the RMW linearizes the pair.
#[test]
fn detach_concurrent_stops_after_outputs_exit_exactly_once() {
    use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
    use std::sync::{Arc, Barrier};
    for _ in 0..1000 {
        let count = Arc::new(AtomicUsize::new(0));
        let attempted = Arc::new(AtomicBool::new(true));
        let gate = Arc::new(Barrier::new(2));
        let pair: Vec<bool> = std::thread::scope(|scope| {
            let first = scope.spawn(|| {
                gate.wait();
                detach_on_stop_signal(&count, &attempted)
            });
            let second = scope.spawn(|| {
                gate.wait();
                detach_on_stop_signal(&count, &attempted)
            });
            vec![first.join().unwrap(), second.join().unwrap()]
        });
        assert_eq!(
            pair.iter().filter(|exited| **exited).count(),
            1,
            "exactly one of the pair exits: {pair:?}"
        );
        assert_eq!(count.load(Ordering::SeqCst), 2, "both reserved a slot");
    }
}

/// Control: the same racing pair before the outputs counts twice
/// and never exits.
#[test]
fn detach_concurrent_stops_before_outputs_count_twice_without_exiting() {
    use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
    use std::sync::{Arc, Barrier};
    for _ in 0..200 {
        let count = Arc::new(AtomicUsize::new(0));
        let attempted = Arc::new(AtomicBool::new(false));
        let gate = Arc::new(Barrier::new(2));
        let pair: Vec<bool> = std::thread::scope(|scope| {
            let first = scope.spawn(|| {
                gate.wait();
                detach_on_stop_signal(&count, &attempted)
            });
            let second = scope.spawn(|| {
                gate.wait();
                detach_on_stop_signal(&count, &attempted)
            });
            vec![first.join().unwrap(), second.join().unwrap()]
        });
        assert_eq!(pair, [false, false]);
        assert_eq!(count.load(Ordering::SeqCst), 2, "both reserved a slot");
    }
}

/// Capture the harness's current registry state as a presentation
/// (same extraction the JSON path uses for its observation block).
fn capture_from_harness(harness: &Harness) -> Presentation {
    let document = harness.render();
    let started = document["observation"]["started_ns"].as_u64().unwrap();
    let ended = document["observation"]["ended_ns"].as_u64().unwrap();
    let passes = document["observation"]["passes"].as_u64().unwrap();
    Presentation::capture_dashboard(
        harness.coordinator(),
        "workload",
        started,
        ended,
        passes,
        ended,
        ended.saturating_sub(started),
    )
}

#[test]
fn dashboard_states_match_the_presentation_edge_for_edge() {
    // E2 (in-crate replay): the SAME scripted workload renders both
    // JSON and dashboard frames; every edge's states agree.
    let presentation = varied_presentation();
    assert_frame_matches_presentation(&presentation);
}

/// Render the dashboard coverage line after accumulating one
/// settled aggregate (never settling): the shared harness for the
/// pending-coverage dashboard twins below.
fn pending_coverage_line(accumulate: impl FnOnce(&mut Harness)) -> String {
    let mut harness = harness();
    let spec = ScaleSpec {
        name: "dash-pending",
        callers: 2,
        modules: 1,
        edges_per_caller: 1,
        endpoints_per_module: 2,
        first_pid: 83_000,
    };
    harness.stage_scale(&spec);
    harness.commit();
    accumulate(&mut harness);
    harness.commit();
    let presentation = capture_from_harness(&harness);
    assert_eq!(presentation.pending_aggregate_loss, 1);
    let frame = frame_for(&presentation);
    let text = frame_text(&render_frame(
        &frame,
        Viewport {
            width: 200,
            height: 24,
        },
        &DashboardState::new(),
    ));
    text.lines()
        .find(|line| line.starts_with("coverage:"))
        .expect("a coverage line renders")
        .to_string()
}

/// Pending unrouted sheds read on the dashboard coverage line.
#[test]
fn dashboard_coverage_shows_pending_unrouted() {
    let line = pending_coverage_line(|harness| {
        harness
            .coordinator_mut()
            .registry_mut()
            .record_aggregated_unrouted(
                "semantic calls unrouted".into(),
                5,
                vec![("NoFile".into(), 5)],
                0,
            );
    });
    assert!(line.contains("1 pending"), "{line}");
}

/// Pending exhaustion filings read on the dashboard coverage line.
#[test]
fn dashboard_coverage_shows_pending_exhaustion() {
    let line = pending_coverage_line(|harness| {
        harness
            .coordinator_mut()
            .registry_mut()
            .record_aggregated_exhaustion(2, 66_000, 65_536);
    });
    assert!(line.contains("1 pending"), "{line}");
}

/// Pending demoted placements read on the dashboard coverage line.
#[test]
fn dashboard_coverage_shows_pending_demoted() {
    let line = pending_coverage_line(|harness| {
        let live = harness.coordinator().adapter().live_id(83_000).unwrap();
        let key = ModuleKey::physical(8, 1, 830_001, Some("sha830001".into()), "/lib/md.so");
        harness.coordinator_mut().registry_mut().note_mapping(
            live,
            83_000,
            ModuleInfo {
                path: "/lib/md.so".into(),
                key: key.clone(),
                double_loaded: false,
                build_id: None,
                identity_source: Some("workload".into()),
                admission: AdmissionState::Admitted,
                admission_class: Some("exact".into()),
                admission_endpoints: Some(3),
                admission_reasons: Vec::new(),
            },
            10,
        );
        harness
            .coordinator_mut()
            .registry_mut()
            .note_counted_use(None, live, &key, 5, 110, 120, 3);
    });
    assert!(line.contains("1 pending"), "{line}");
}

/// A pending degraded INFO lane reads on the dashboard coverage line.
#[test]
fn dashboard_coverage_shows_pending_info_lane() {
    let line = pending_coverage_line(|harness| {
        harness
            .coordinator_mut()
            .registry_mut()
            .note_info_lane_receipt(Some("injected".into()), 3);
    });
    assert!(line.contains("1 pending"), "{line}");
}

#[test]
fn dashboard_agrees_with_json_on_canonical_churn_storm() {
    // E2 (verbatim Phase-4 replay): the canonical churn-storm spec
    // — 128 pids x 8 generations x 16 modules at first_pid 80_000,
    // the EXACT spec `run_churn_storm` pins — renders both JSON
    // and a dashboard frame with identical states.
    let mut harness = harness();
    let spec = ChurnSpec {
        pids: 128,
        generations: 8,
        modules: 16,
        first_pid: 80_000,
    };
    let (admitted, _events) = harness.run_churn(&spec);
    assert_eq!(admitted, 1024, "canonical storm admits every incarnation");
    let presentation = capture_from_harness(&harness);
    assert_eq!(presentation.edges.len(), 1024);
    assert_frame_matches_presentation(&presentation);
}

fn assert_frame_matches_presentation(presentation: &Presentation) {
    let document = render_json_from_presentation_for(presentation);
    assert_eq!(
        document["edges"].as_array().unwrap().len(),
        presentation.edges.len()
    );
    let frame = frame_for(presentation);
    // A viewport tall enough for every block (8 lines per edge
    // plus header room): the frame must name every edge's exact
    // states.
    let bytes = render_frame(
        &frame,
        Viewport {
            width: 200,
            height: presentation
                .edges
                .len()
                .saturating_mul(8)
                .saturating_add(40),
        },
        &DashboardState::new(),
    );
    let text = frame_text(&bytes);
    for edge in &presentation.edges {
        let caller = format!("[{}]", edge.caller.label());
        let module = format!("[{}]", edge.module.label());
        assert!(
            text.lines()
                .any(|line| line.contains(&caller) && line.contains(&module)),
            "edge identity: {caller} -> {module}"
        );
        assert!(
            text.contains(&format!("presence {}", edge.presence.label())),
            "presence for {}",
            edge.caller.label()
        );
        assert!(
            text.contains(&format!("capture {}", edge.capture.label())),
            "capture for {}",
            edge.caller.label()
        );
        assert!(
            text.contains(&format!("activity {}", edge.activity.label())),
            "activity for {}",
            edge.caller.label()
        );
        assert!(
            text.contains(&format!(
                "entries {}",
                crate::inventory_present::entries_display(edge)
            )),
            "entries for {}",
            edge.caller.label()
        );
    }
    // ... and the withheld semantic column on every block.
    assert!(
        text.contains("unknown (semantic capture withheld)"),
        "{text}"
    );
    // Header totals equal the JSON budgets (full coverage, not the
    // window).
    let first = text.lines().next().unwrap();
    assert!(
        first.contains(&format!("{} callers", presentation.callers.len())),
        "{first}"
    );
    assert!(
        first.contains(&format!("{} edges", presentation.edges.len())),
        "{first}"
    );
}

fn render_json_from_presentation_for(presentation: &Presentation) -> serde_json::Value {
    crate::inventory::render_json_from_presentation(presentation)
}

#[test]
fn handoff_is_bounded_latest_wins_and_never_backpressures() {
    assert_eq!(DisplayHandoff::capacity(), 1, "the enforced bound");
    let handoff = DisplayHandoff::new();
    assert!(handoff.take().is_none(), "empty takes yield nothing");
    let log = LogTail::bounded().snapshot();
    // A stalled terminal: three offers, no takes — the two obsolete
    // frames shed, the latest survives, and offering never blocks.
    for (index, scope) in ["one", "two", "three"].iter().enumerate() {
        let mut presentation = varied_presentation();
        presentation.scope_label = (*scope).to_string();
        presentation.passes = index as u64;
        handoff.offer(Arc::new(presentation), log.clone());
    }
    assert_eq!(handoff.offered(), 3);
    assert_eq!(handoff.dropped_frames(), 2, "shed frames are counted");
    assert_eq!(handoff.consumed(), 0);
    let frame = handoff.take().expect("the latest frame survives");
    assert_eq!(frame.presentation.scope_label, "three");
    assert_eq!(frame.presentation.passes, 2);
    assert_eq!(handoff.consumed(), 1);
    assert!(handoff.take().is_none(), "one take drains the slot");
    // Capture facts are unaffected by shed frames: the presentations
    // offered still exist (Arc-shared, immutable) wherever the
    // capturer retained them.
    assert_eq!(handoff.offered(), 3);
}

#[test]
fn log_tail_sanitizes_truncates_and_accounts() {
    // Line-count overflow drives eviction here (the byte budget fits a
    // truncated line, as in production).
    let mut tail = LogTail::new(4, 4096);
    tail.push("plain line");
    tail.push("\x1b[31mred\x1b[0m \x07bell\x00nul");
    let snapshot = tail.snapshot();
    assert_eq!(snapshot.lines.len(), 2);
    assert!(!snapshot.lines[1].contains('\x1b'), "{}", snapshot.lines[1]);
    assert!(!snapshot.lines[1].contains('\x07'), "{}", snapshot.lines[1]);
    assert!(
        snapshot.lines[1].contains("\\u{1b}"),
        "{}",
        snapshot.lines[1]
    );
    // Overflow evicts oldest-first with exact counts.
    for index in 0..10 {
        tail.push(&format!("overflow line {index}"));
    }
    assert_eq!(tail.snapshot().lines.len(), 4);
    assert!(tail.dropped_lines() > 0);
    assert!(tail.dropped_bytes() > 0);
    // A single overlong line truncates with the marker, bytes counted.
    let before = tail.dropped_bytes();
    tail.push(&"x".repeat(2000));
    assert!(tail.dropped_bytes() > before);
    assert!(
        tail.snapshot().lines.last().unwrap().ends_with("..."),
        "overlong lines truncate with ..."
    );
    // Frames surface the accounting (never silent) and carry no raw
    // control bytes from the tail.
    let presentation = varied_presentation();
    let frame = DisplayFrame {
        presentation: Arc::new(presentation),
        log: tail.snapshot(),
    };
    let bytes = render_frame(
        &frame,
        Viewport {
            width: 80,
            height: 24,
        },
        &DashboardState::new(),
    );
    let text = frame_text(&bytes);
    assert!(text.contains("dropped lines"), "{text}");
    assert!(text.contains("dropped bytes"), "{text}");
    for byte in bytes.iter() {
        if byte.is_ascii_control() {
            assert!(
                *byte == b'\n' || *byte == 0x1b,
                "raw control byte {byte:#x} in frame"
            );
        }
    }
}

#[test]
fn ansi_stays_on_the_terminal_never_in_json() {
    let presentation = varied_presentation();
    let document = render_json_from_presentation_for(&presentation);
    let pretty = serde_json::to_string_pretty(&document).unwrap();
    assert!(!pretty.contains('\x1b'), "no ANSI in JSON output");
    let snapshot = crate::inventory_present::render_snapshot(&presentation);
    assert!(!snapshot.contains('\x1b'), "no ANSI in snapshots");
    let frame = frame_for(&presentation);
    let bytes = render_frame(
        &frame,
        Viewport {
            width: 80,
            height: 24,
        },
        &DashboardState::new(),
    );
    assert!(bytes.contains(&0x1b), "frames are ANSI presentation");
}

#[test]
fn small_terminals_degrade_to_the_stated_minimal_layout() {
    let presentation = varied_presentation();
    let frame = frame_for(&presentation);
    for viewport in [
        Viewport {
            width: 60,
            height: 20,
        },
        Viewport {
            width: 80,
            height: 10,
        },
        Viewport {
            width: 40,
            height: 10,
        },
        Viewport {
            width: 10,
            height: 5,
        },
        Viewport {
            width: 79,
            height: 24,
        },
        Viewport {
            width: 80,
            height: 13,
        },
    ] {
        let bytes = render_frame(&frame, viewport, &DashboardState::new());
        let text = frame_text(&bytes);
        let lines: Vec<&str> = text.split('\n').collect();
        assert!(lines.len() <= viewport.height, "{viewport:?}: {text}");
        for line in &lines {
            assert!(
                unicode_width::UnicodeWidthStr::width(*line) <= viewport.width,
                "{viewport:?}: line overflows: {line:?}"
            );
        }
        // Below ~30 columns even the marker truncates; the layout is
        // still the minimal one (totals/coverage first, bounded).
        if viewport.width >= 30 {
            assert!(text.contains("minimal"), "{viewport:?}: {text}");
        }
        assert!(text.contains("totals:"), "{viewport:?}: {text}");
        if viewport.width >= 12 {
            assert!(text.contains("coverage:"), "{viewport:?}: {text}");
        } else {
            assert!(text.contains("coverag..."), "{viewport:?}: {text}");
        }
        if viewport.width >= 30 && viewport.height >= 8 {
            assert!(text.contains("application "), "{viewport:?}: {text}");
            assert!(text.contains("module "), "{viewport:?}: {text}");
        }
    }
    // Boundary: 80×14 is full, with the edge table.
    let bytes = render_frame(
        &frame,
        Viewport {
            width: 80,
            height: 14,
        },
        &DashboardState::new(),
    );
    let text = frame_text(&bytes);
    assert!(!text.contains("minimal"), "{text}");
    assert!(text.contains("--- edges"), "{text}");
}
