
fn assert_compact_log_drop_accounting_with_large_counters(width: usize) {
    let mut presentation = app_first_presentation();
    presentation.gaps = vec![observed_presentation().gaps[0].clone(); 1024];
    presentation.budgets.callers_refused = 10_000;
    presentation.budgets.modules_refused = 0;
    presentation.budgets.edges_refused = 0;
    presentation.budgets.endpoints_refused = 0;
    presentation.gaps_suppressed = 100_000;
    let mut frame = frame_for(&presentation);
    frame.log.dropped_lines = 7;
    frame.log.dropped_bytes = 99;
    let mut state = DashboardState::new();
    state.scroll = presentation.edges.len() - 1;
    for height in [8, 10] {
        let viewport = Viewport { width, height };
        let text = assert_bounded_frame(&render_frame(&frame, viewport, &state), viewport);
        let loss_row = text.lines().nth(2).expect("compact coverage/loss row");
        assert!(
            loss_row.contains("dropped 7L 99B"),
            "loss counters on their actual row at {width} columns: {loss_row:?}"
        );
        assert!(
            loss_row.contains("coverage:"),
            "coverage still identified: {loss_row:?}"
        );
        let edge = presentation.edges.last().unwrap();
        assert!(
            text.contains(&format!("application python3 [{}]", edge.caller.label())),
            "{text}"
        );
        assert!(text.contains("module .../"), "{text}");
        assert!(text.contains("provider.so"), "{text}");
        assert!(
            text.contains(&format!("[{}]", edge.module.label())),
            "{text}"
        );
        assert!(
            text.contains(&truncate_cell(
                &crate::inventory_present::observation_label_at(edge, presentation.ended_ns),
                width
            )),
            "complete observation row: {text}"
        );
    }
    // All full-capture coverage values remain reachable after enlargement,
    // independently of the compact truncation and last-edge scroll.
    let viewport = Viewport {
        width: 200,
        height: 24,
    };
    let text = assert_bounded_frame(&render_frame(&frame, viewport, &state), viewport);
    let coverage_row = text
        .lines()
        .find(|line| line.starts_with("coverage:"))
        .unwrap();
    assert!(
        coverage_row.contains("1024 gaps 10000 refusals 100000 suppressed"),
        "{coverage_row}"
    );
    let loss_row = text
        .lines()
        .find(|line| line.starts_with("--- observer log"))
        .unwrap();
    assert!(
        loss_row.contains("7 dropped lines") && loss_row.contains("99 dropped bytes"),
        "{loss_row}"
    );
    // Counters too wide to fit remain explicitly identified as loss, with
    // an omission marker; their complete values remain visible when enlarged.
    frame.log.dropped_lines = u64::MAX - 1;
    frame.log.dropped_bytes = u64::MAX;
    let compact = Viewport { width, height: 8 };
    let text = assert_bounded_frame(&render_frame(&frame, compact, &state), compact);
    let loss_row = text.lines().nth(2).expect("compact coverage/loss row");
    assert!(
        loss_row.contains("dropped"),
        "large log loss remains explicit: {loss_row}"
    );
    assert!(
        loss_row.ends_with(TRUNCATION_MARK),
        "oversized values visibly truncate: {loss_row}"
    );
    let text = assert_bounded_frame(&render_frame(&frame, viewport, &state), viewport);
    let loss_row = text
        .lines()
        .find(|line| line.starts_with("--- observer log"))
        .unwrap();
    assert!(
        loss_row.contains(&format!("{} dropped lines", u64::MAX - 1)),
        "{loss_row}"
    );
    assert!(
        loss_row.contains(&format!("{} dropped bytes", u64::MAX)),
        "{loss_row}"
    );
}

// ---------------------------------------------------------------------------
// DR37 promotion UI/request/state: exact-pair selection, one pending
// mailbox, bounded status and the staged driver surface.
// ---------------------------------------------------------------------------

#[test]
fn promotion_pair_helpers_resolve_by_identity() {
    let presentation = varied_presentation();
    assert!(presentation.edges.len() >= 3, "varied workload has edges");
    let edge = &presentation.edges[1];
    let pair = pair_at_scroll(&presentation, 1).expect("pair at row 1");
    assert_eq!(pair.caller(), edge.caller.0);
    assert_eq!(pair.provider(), edge.module.0);
    assert_eq!(index_of_pair(&presentation, pair), Some(1));
    assert_eq!(pair_at_scroll(&presentation, 10_000), None);
    assert_eq!(
        index_of_pair(&presentation, PromotionPair::new(999_999, 888_888)),
        None
    );
}

#[test]
fn promotion_pair_index_follows_reorder_not_row() {
    let presentation = varied_presentation();
    assert!(presentation.edges.len() > 3, "varied workload has edges");
    let pair = pair_at_scroll(&presentation, 1).expect("pair at row 1");
    let mut reordered = presentation.clone();
    reordered.edges.reverse();
    let moved = reordered.edges.len() - 2;
    assert_eq!(index_of_pair(&reordered, pair), Some(moved));
    assert_ne!(pair_at_scroll(&reordered, 1), Some(pair));
    let mut removed = presentation.clone();
    removed.edges.remove(1);
    assert_eq!(index_of_pair(&removed, pair), None);
}

fn enabled_promoter() -> Promoter {
    let mut promoter = Promoter::new();
    assert!(promoter.enable(CaptureId::new(11)));
    promoter
}

#[test]
fn promoter_verifies_exact_pair_in_immutable_view() {
    let presentation = varied_presentation();
    let edge = presentation.edges[0].clone();
    let mut promoter = enabled_promoter();
    let view = Arc::new(PromotionView::new(
        CaptureId::new(11),
        ViewRevision::new(3),
        Arc::new(presentation),
    ));
    let id = promoter
        .request(Arc::clone(&view), edge.caller, edge.module)
        .expect("exact pair queues");
    assert_eq!(id.get(), 1);
    // A module that never co-occurs with the caller is not in the view —
    // and the check runs before the busy gate, so the refused probe
    // leaves the queued request alone.
    assert_eq!(
        promoter.request(Arc::clone(&view), edge.caller, ModuleId(909_090)),
        Err(PromotionRequestError::PairNotInView)
    );
    let taken = promoter.take_request().expect("mailbox holds the first");
    assert_eq!(taken.id(), id);
    assert_eq!(taken.caller(), edge.caller);
    assert_eq!(taken.provider(), edge.module);
}

#[test]
fn promoter_rejects_foreign_capture_view() {
    let presentation = varied_presentation();
    let edge = presentation.edges[0].clone();
    let mut promoter = enabled_promoter();
    let foreign = Arc::new(PromotionView::new(
        CaptureId::new(12),
        ViewRevision::new(1),
        Arc::new(presentation),
    ));
    assert_eq!(
        promoter.request(foreign, edge.caller, edge.module),
        Err(PromotionRequestError::ForeignCapture)
    );
    assert!(promoter.take_request().is_none());
}

#[test]
fn promoter_mailbox_takes_once_and_second_request_is_busy() {
    let presentation = varied_presentation();
    let first = presentation.edges[0].clone();
    let second = presentation.edges[1].clone();
    let mut promoter = enabled_promoter();
    let view = Arc::new(PromotionView::new(
        CaptureId::new(11),
        ViewRevision::new(1),
        Arc::new(presentation),
    ));
    promoter
        .request(Arc::clone(&view), first.caller, first.module)
        .expect("first queues");
    assert_eq!(
        promoter.request(Arc::clone(&view), second.caller, second.module),
        Err(PromotionRequestError::Refused(PromotionRefusal::Busy))
    );
    promoter.take_request().expect("one take yields");
    assert!(promoter.take_request().is_none());
}

#[test]
fn promoter_retains_the_viewed_arc_without_cloning() {
    let presentation = varied_presentation();
    let edge = presentation.edges[0].clone();
    let mut promoter = enabled_promoter();
    let presented = Arc::new(presentation);
    let view = Arc::new(PromotionView::new(
        CaptureId::new(11),
        ViewRevision::new(1),
        Arc::clone(&presented),
    ));
    promoter
        .request(view, edge.caller, edge.module)
        .expect("exact pair queues");
    let taken = promoter.take_request().expect("mailbox holds it");
    assert!(Arc::ptr_eq(taken.viewed().presentation(), &presented));
}

#[test]
fn promoter_reports_active_only_from_runtime_and_holds_busy_after() {
    let presentation = varied_presentation();
    let edge = presentation.edges[0].clone();
    let other = presentation.edges[1].clone();
    let mut promoter = enabled_promoter();
    let view = Arc::new(PromotionView::new(
        CaptureId::new(11),
        ViewRevision::new(1),
        Arc::new(presentation),
    ));
    let id = promoter
        .request(Arc::clone(&view), edge.caller, edge.module)
        .expect("exact pair queues");
    promoter.take_request().expect("runtime takes it");
    assert_eq!(
        promoter.set_status(PromotionStatusUpdate::new(
            CaptureId::new(11),
            id,
            PromotionOutcome::Preparing
        )),
        Some(PromotionState::Preparing)
    );
    // A repeat of the in-flight pair is a duplicate, not a new request.
    assert_eq!(
        promoter.request(Arc::clone(&view), edge.caller, edge.module),
        Err(PromotionRequestError::Refused(PromotionRefusal::Duplicate))
    );
    assert_eq!(
        promoter.set_status(PromotionStatusUpdate::new(
            CaptureId::new(11),
            id,
            PromotionOutcome::Active {
                pair: PromotionPair::new(edge.caller.0, edge.module.0)
            }
        )),
        Some(PromotionState::Active)
    );
    assert_eq!(
        promoter.request(Arc::clone(&view), edge.caller, edge.module),
        Err(PromotionRequestError::Refused(
            PromotionRefusal::AlreadyDetailed
        ))
    );
    assert_eq!(
        promoter.request(Arc::clone(&view), other.caller, other.module),
        Err(PromotionRequestError::Refused(PromotionRefusal::Busy))
    );
    // Cancellation of an active lane asks the runtime to stop; a racing
    // activation then refuses and only the end lands.
    assert_eq!(promoter.cancel(), PromotionCancel::Stopping);
    assert_eq!(
        promoter.set_status(PromotionStatusUpdate::new(
            CaptureId::new(11),
            id,
            PromotionOutcome::Active {
                pair: PromotionPair::new(edge.caller.0, edge.module.0)
            }
        )),
        None
    );
    assert_eq!(
        promoter.set_status(PromotionStatusUpdate::new(
            CaptureId::new(11),
            id,
            PromotionOutcome::Ended {
                reason: PromotionEnd::Cancelled
            }
        )),
        Some(PromotionState::Ended(PromotionEnd::Cancelled))
    );
}

#[test]
fn promoter_rejects_foreign_capture_status_before_any_change() {
    // Two separately enabled captures issue the same numeric request
    // 1 for the same raw pair; only the bound capture's updates land.
    let presentation = varied_presentation();
    let edge = presentation.edges[0].clone();
    let raw = PromotionPair::new(edge.caller.0, edge.module.0);
    let mut ours = Promoter::new();
    assert!(ours.enable(CaptureId::new(2)));
    let view = Arc::new(PromotionView::new(
        CaptureId::new(2),
        ViewRevision::new(1),
        Arc::new(presentation),
    ));
    let id = ours
        .request(Arc::clone(&view), edge.caller, edge.module)
        .expect("request 1 queues");
    assert_eq!(id.get(), 1);
    let held = ours.take_request().expect("runtime takes it");
    // The held request builds correctly qualified updates.
    let own = held.status_update(PromotionOutcome::Preparing);
    assert_eq!(own.capture, CaptureId::new(2));
    assert_eq!(own.request, id);
    ours.set_note(Some(PromotionNote::Busy));
    for outcome in [
        PromotionOutcome::Preparing,
        PromotionOutcome::Active { pair: raw },
        PromotionOutcome::Refused {
            reason: PromotionRefusal::CallerRetired,
        },
        PromotionOutcome::Ended {
            reason: PromotionEnd::LaneClosed,
        },
    ] {
        let foreign = PromotionStatusUpdate::new(CaptureId::new(1), id, outcome);
        assert_eq!(ours.set_status(foreign), None, "{outcome:?}");
        assert_eq!(ours.state(), PromotionState::Queued);
        assert!(ours.take_request().is_none(), "mailbox stays consumed");
    }
    // The standing note survives foreign updates.
    assert_eq!(ours.snapshot(None).note, Some(PromotionNote::Busy));
    // Our own update (from the held request) still works.
    assert_eq!(
        ours.set_status(held.status_update(PromotionOutcome::Preparing)),
        Some(PromotionState::Preparing)
    );
}

#[test]
fn promoter_foreign_ended_after_cancel_neither_releases_nor_replaces() {
    let presentation = varied_presentation();
    let edge = presentation.edges[0].clone();
    let mut ours = Promoter::new();
    assert!(ours.enable(CaptureId::new(2)));
    let view = Arc::new(PromotionView::new(
        CaptureId::new(2),
        ViewRevision::new(1),
        Arc::new(presentation),
    ));
    let id = ours
        .request(Arc::clone(&view), edge.caller, edge.module)
        .expect("request 1 queues");
    let held = ours.take_request().expect("runtime takes it");
    assert_eq!(ours.cancel(), PromotionCancel::Stopping);
    assert_eq!(
        ours.set_status(PromotionStatusUpdate::new(
            CaptureId::new(1),
            id,
            PromotionOutcome::Ended {
                reason: PromotionEnd::LaneClosed
            }
        )),
        None
    );
    assert_eq!(ours.state(), PromotionState::Stopping);
    assert_eq!(
        ours.set_status(held.status_update(PromotionOutcome::Ended {
            reason: PromotionEnd::Cancelled
        })),
        Some(PromotionState::Ended(PromotionEnd::Cancelled))
    );
}

#[test]
fn promotion_status_lines_are_plain_and_exact() {
    let mut ui = PromotionUi::disabled();
    assert_eq!(ui.status_line(), None);
    ui.enabled = true;
    assert_eq!(
        ui.status_line().as_deref(),
        Some("promotion: idle; no pair selected")
    );
    ui.selected = Some(PromotionPair::new(3, 7));
    assert_eq!(
        ui.status_line().as_deref(),
        Some("promotion: idle; selected c3/m7")
    );
    ui.state = PromotionState::Queued;
    ui.request = Some(RequestId::new(4));
    ui.pair = Some(PromotionPair::new(3, 7));
    ui.view = Some(ViewRevision::new(12));
    assert_eq!(
        ui.status_line().as_deref(),
        Some("promotion: request 4 queued for c3/m7 (view 12)")
    );
    ui.state = PromotionState::Refused(PromotionRefusal::CallerRetired);
    ui.note = Some(PromotionNote::Busy);
    let refused = ui.status_line().expect("refused line shows");
    assert_eq!(
        refused,
        "promotion: request 4 refused for c3/m7: caller retired; last key: busy"
    );
    ui.state = PromotionState::Active;
    ui.note = None;
    assert_eq!(
        ui.status_line().as_deref(),
        Some("promotion: request 4 active: detailed capture on c3/m7")
    );
    ui.state = PromotionState::Ended(PromotionEnd::RunStopped);
    assert_eq!(
        ui.status_line().as_deref(),
        Some("promotion: request 4 ended for c3/m7: run stopped")
    );
    // Every rendered line is plain ASCII with no escape byte.
    for state in [
        PromotionState::Idle,
        PromotionState::Queued,
        PromotionState::Preparing,
        PromotionState::Validating,
        PromotionState::Active,
        PromotionState::Refused(PromotionRefusal::EndpointDependency),
        PromotionState::Stopping,
        PromotionState::Ended(PromotionEnd::LaneClosed),
    ] {
        ui.state = state;
        let line = ui.status_line().expect("enabled states render");
        assert!(!line.bytes().any(|byte| byte == 0x1b), "{line:?}");
        assert!(line.is_ascii(), "{line:?}");
    }
}

#[test]
fn enabled_selection_marks_exactly_the_selected_edge_row() {
    let presentation = varied_presentation();
    let frame = frame_for(&presentation);
    let edge = &presentation.edges[0];
    let viewport = Viewport {
        width: 100,
        height: 30,
    };
    let mut state = DashboardState::new();
    state.promotion.enabled = true;
    state.promotion.selected = Some(PromotionPair::new(edge.caller.0, edge.module.0));
    let bytes = render_frame(&frame, viewport, &state);
    assert_own_escapes_only(&bytes);
    let text = frame_text(&bytes);
    let marked: Vec<&str> = text.lines().filter(|line| line.starts_with("> ")).collect();
    assert_eq!(marked.len(), 1, "one cursor mark: {text}");
    assert!(
        marked[0].contains(&format!("[{}]", edge.caller.label()))
            && marked[0].contains(&format!("[{}]", edge.module.label())),
        "mark sits on the selected pair: {}",
        marked[0]
    );
    assert!(
        text.contains("promotion: idle; selected"),
        "status names the cursor: {text}"
    );
}

#[test]
fn disabled_dashboard_renders_default_bytes_despite_stale_cursor() {
    let presentation = varied_presentation();
    let frame = frame_for(&presentation);
    let viewport = Viewport {
        width: 100,
        height: 30,
    };
    let mut state = DashboardState::new();
    // A stale cursor with a disabled control must not leak into the
    // render: byte-identical to the pristine default state.
    state.promotion.selected = Some(PromotionPair::new(
        presentation.edges[0].caller.0,
        presentation.edges[0].module.0,
    ));
    let bytes = render_frame(&frame, viewport, &state);
    assert_eq!(
        bytes,
        render_frame(&frame, viewport, &DashboardState::new())
    );
    let text = frame_text(&bytes);
    // (Identity lines carry " -> ", so only a line-initial mark counts.)
    assert!(text.lines().all(|line| !line.starts_with("> ")));
    assert!(!text.contains("promotion:"));
    assert!(!text.contains("d promote"));
}

/// A live (drained) terminal plus an opened display for promotion tests.
struct PromoPty {
    display: Display,
    pty: Pty,
    _input: File,
}

impl PromoPty {
    fn open() -> Self {
        let pty = Pty::open();
        pty.set_winsize(100, 30);
        let output = pty.slave.as_raw_fd();
        let input = pty.slave.try_clone().unwrap();
        let input_fd = input.as_raw_fd();
        let io = DashboardIo {
            output,
            input: Some(input_fd),
            account: None,
            stderr_fd: 2,
            stderr: StderrRoute::Leave,
        };
        let mut display = Display::open(&io, "pid:1").unwrap();
        display.writer.frame_budget = Self::READ_TERMINAL_BUDGET;
        Self {
            display,
            pty,
            _input: input,
        }
    }

    /// What a frame may wait on a terminal that the test reads. The product's
    /// 10 ms can run out on a busy machine before the first byte.
    const READ_TERMINAL_BUDGET: Duration = Duration::from_secs(10);

    /// Fills the terminal, which now costs a frame the product's budget.
    fn stall(&mut self) {
        self.display.writer.frame_budget = FRAME_WRITE_BUDGET;
        fill(&self.pty);
    }

    /// Reads what the stalled terminal holds; frames wait for it again.
    fn resume(&mut self) {
        drain(&mut self.pty, Duration::from_millis(100));
        self.display.writer.frame_budget = Self::READ_TERMINAL_BUDGET;
    }

    /// Deliver key bytes, then run one service tick (keys redraw at once).
    fn key(&mut self, bytes: &[u8]) {
        use std::io::Write as _;
        self.pty.master.write_all(bytes).unwrap();
        self.display.tick();
    }

    /// Exercise a scheduled repaint without depending on elapsed wall time.
    fn repaint_now(&mut self) {
        self.display.next_redraw = std::time::Instant::now();
        self.display.tick();
    }

    /// Wait for a screen needle, draining the terminal.
    fn shown(&mut self, needle: &[u8]) {
        self.pty.read_until(needle, Duration::from_secs(5));
    }
}

#[test]
fn pty_promotion_d_requests_the_selected_displayed_pair() {
    let mut terminal = PromoPty::open();
    assert!(terminal.display.promotion_enable(CaptureId::new(5)));
    let presentation = varied_presentation();
    let edge = presentation.edges[0].clone();
    terminal.display.offer(presentation);
    terminal.display.tick();
    terminal.shown(b"promotion: idle; selected");
    assert_eq!(
        terminal.display.state.promotion.selected,
        Some(PromotionPair::new(edge.caller.0, edge.module.0))
    );
    terminal.key(b"d");
    terminal.shown(b"promotion: request 1 queued");
    let request = terminal
        .display
        .take_promotion_request()
        .expect("d queues one request");
    assert_eq!(request.caller(), edge.caller);
    assert_eq!(request.provider(), edge.module);
    assert_eq!(request.viewed().capture(), CaptureId::new(5));
    assert_eq!(request.viewed().revision().get(), 1);
    assert!(terminal.display.take_promotion_request().is_none());
    // Another pair while the first is outstanding reports busy and leaves
    // the accepted work alone.
    terminal.key(b"j");
    terminal.key(b"d");
    terminal.shown(b"last key: busy");
    assert!(terminal.display.take_promotion_request().is_none());
    terminal.display.restore();
}

#[test]
fn pty_promotion_d_pairs_baseline_with_viewed_frame() {
    let mut terminal = PromoPty::open();
    assert!(terminal.display.promotion_enable(CaptureId::new(5)));
    terminal.display.offer(varied_presentation());
    terminal.display.tick();
    terminal.shown(b"promotion: idle; selected");
    let (capture, frame, pair) = terminal
        .display
        .baseline_demand()
        .expect("the viewed pair lacks a batch");
    assert_eq!(capture, CaptureId::new(5));
    let batch = Arc::new(PromotionBaselineBatch::scripted_for_test(capture, frame));
    terminal
        .display
        .note_baseline_batch(Arc::clone(&batch), pair);
    assert!(
        terminal.display.baseline_demand().is_none(),
        "a staged batch suppresses its own demand"
    );
    // Only the repaint commits the staged batch with the draw's
    // revision; `d` pairs it from there.
    terminal.repaint_now();
    terminal.shown(b"promotion: idle");
    assert!(
        terminal.display.baseline_demand().is_none(),
        "the committed batch satisfies demand"
    );
    terminal.key(b"d");
    terminal.shown(b"promotion: request 1 queued");
    let request = terminal
        .display
        .take_promotion_request()
        .expect("d queues one request");
    assert_eq!(request.viewed().revision().get(), 1);
    assert!(
        request
            .viewed()
            .baseline()
            .is_some_and(|held| Arc::ptr_eq(held, &batch)),
        "d binds the draw-committed batch"
    );
    terminal.display.restore();
}

#[test]
fn pty_promotion_baseline_needs_a_draw_after_acquisition() {
    // P1: a batch acquired after the draw must not retrofit the
    // displayed revision — only a later draw commits it.
    let mut terminal = PromoPty::open();
    assert!(terminal.display.promotion_enable(CaptureId::new(5)));
    terminal.display.offer(varied_presentation());
    terminal.display.tick();
    terminal.shown(b"promotion: idle; selected");
    let (capture, frame, pair) = terminal
        .display
        .baseline_demand()
        .expect("the viewed pair lacks a batch");
    let batch = Arc::new(PromotionBaselineBatch::scripted_for_test(capture, frame));
    terminal
        .display
        .note_baseline_batch(Arc::clone(&batch), pair);
    assert!(
        terminal.display.baseline_demand().is_none(),
        "a staged batch suppresses its own demand"
    );
    // No repaint: `d` must not see the staged batch.
    terminal.key(b"d");
    terminal.shown(b"promotion: request 1 queued");
    let request = terminal
        .display
        .take_promotion_request()
        .expect("d queues one request");
    assert!(
        request.viewed().baseline().is_none(),
        "a batch acquired after the draw joins no displayed authority before a repaint commits it"
    );
    terminal.display.restore();
}

#[test]
fn pty_promotion_baseline_demand_requires_caller_coverage() {
    // P2: one caller's batch must not suppress acquisition for other
    // callers — demand is satisfied only with selected-caller
    // coverage.
    let mut terminal = PromoPty::open();
    assert!(terminal.display.promotion_enable(CaptureId::new(5)));
    terminal.display.offer(varied_presentation());
    terminal.display.tick();
    terminal.shown(b"promotion: idle; selected");
    let first = terminal
        .display
        .state
        .promotion
        .selected
        .expect("the first frame selects a pair");
    let (capture, frame, pair) = terminal
        .display
        .baseline_demand()
        .expect("the viewed pair lacks a batch");
    assert_eq!(pair, first);
    let batch_a = Arc::new(PromotionBaselineBatch::scripted_for_test(capture, frame));
    terminal
        .display
        .note_baseline_batch(Arc::clone(&batch_a), pair);
    terminal.repaint_now();
    terminal.shown(b"promotion: idle");
    assert!(terminal.display.baseline_demand().is_none());
    // Scroll to another caller on the same frame: demand re-arms,
    // the fresh batch commits, and `d` pairs it (not the old one).
    let mut second = first;
    for _ in 0..13 {
        if second.caller() != first.caller() {
            break;
        }
        terminal.key(b"j");
        second = terminal
            .display
            .state
            .promotion
            .selected
            .expect("the cursor survives scrolling");
    }
    assert_ne!(
        second.caller(),
        first.caller(),
        "the frame shows another caller"
    );
    let (capture_b, frame_b, pair_b) = terminal
        .display
        .baseline_demand()
        .expect("demand re-arms for the uncovered caller");
    assert_eq!(pair_b, second);
    let batch_b = Arc::new(PromotionBaselineBatch::scripted_for_test(
        capture_b, frame_b,
    ));
    terminal
        .display
        .note_baseline_batch(Arc::clone(&batch_b), pair_b);
    terminal.repaint_now();
    terminal.shown(b"promotion: idle");
    terminal.key(b"d");
    terminal.shown(b"promotion: request 1 queued");
    let request = terminal
        .display
        .take_promotion_request()
        .expect("d queues one request");
    assert!(
        request
            .viewed()
            .baseline()
            .is_some_and(|held| Arc::ptr_eq(held, &batch_b)),
        "d binds the newly covered caller's batch"
    );
    terminal.display.restore();
}

#[test]
fn pty_promotion_baseline_failures_stay_quiet_per_frame_caller() {
    // P2: failure bookkeeping is per-frame membership, not just the
    // latest pair — fail A, fail B, back to A stays quiet.
    let mut terminal = PromoPty::open();
    assert!(terminal.display.promotion_enable(CaptureId::new(5)));
    terminal.display.offer(varied_presentation());
    terminal.display.tick();
    terminal.shown(b"promotion: idle; selected");
    let first = terminal
        .display
        .state
        .promotion
        .selected
        .expect("the first frame selects a pair");
    let (_, _, pair_a) = terminal
        .display
        .baseline_demand()
        .expect("the viewed pair lacks a batch");
    assert_eq!(pair_a, first);
    terminal.display.note_baseline_failed(pair_a);
    assert!(
        terminal.display.baseline_demand().is_none(),
        "failed caller A stays quiet"
    );
    let mut second = first;
    for _ in 0..13 {
        if second.caller() != first.caller() {
            break;
        }
        terminal.key(b"j");
        second = terminal
            .display
            .state
            .promotion
            .selected
            .expect("the cursor survives scrolling");
    }
    assert_ne!(
        second.caller(),
        first.caller(),
        "the frame shows another caller"
    );
    let (_, _, pair_b) = terminal
        .display
        .baseline_demand()
        .expect("another caller still attempts after A's failure");
    assert_eq!(pair_b, second);
    terminal.display.note_baseline_failed(pair_b);
    assert!(
        terminal.display.baseline_demand().is_none(),
        "failed caller B stays quiet"
    );
    // Back to A within the same frame: still quiet (membership, not
    // latest-only).
    let mut back = second;
    for _ in 0..13 {
        if back == first {
            break;
        }
        terminal.key(b"k");
        back = terminal
            .display
            .state
            .promotion
            .selected
            .expect("the cursor survives scrolling");
    }
    assert_eq!(back, first, "the cursor returns to the first pair");
    assert!(
        terminal.display.baseline_demand().is_none(),
        "returning to failed caller A stays quiet within the frame"
    );
    // Boundedness: 30 more distinct failures keep A quiet (32
    // entries fit), the 31st evicts stalest-first so A re-arms
    // instead of growing the record without bound.
    for index in 0..30 {
        terminal
            .display
            .note_baseline_failed(PromotionPair::new(1000 + index, 0));
    }
    assert!(
        terminal.display.baseline_demand().is_none(),
        "32 failed callers still fit the per-frame record"
    );
    terminal
        .display
        .note_baseline_failed(PromotionPair::new(2000, 0));
    assert!(
        terminal.display.baseline_demand().is_some(),
        "past the bound the stalest caller re-arms"
    );
    terminal.display.restore();
}

#[test]
fn pty_promotion_baseline_failure_before_commit_stays_quiet_on_same_frame() {
    // P2b remainder: a failure recorded against the offered (not yet
    // drawn) frame must survive that frame's own committing draw —
    // the next service must not retry the same caller on it.
    let mut terminal = PromoPty::open();
    assert!(terminal.display.promotion_enable(CaptureId::new(5)));
    terminal.display.offer(varied_presentation());
    terminal.display.tick();
    terminal.shown(b"promotion: idle; selected");
    // A newer offer becomes the demand candidate while the old frame
    // is still viewed; its acquisition fails before the draw.
    terminal.display.offer(varied_presentation());
    let offered = terminal
        .display
        .handoff
        .peek_latest()
        .expect("the newer frame is offered");
    let (candidate, _) = terminal
        .display
        .baseline_candidate()
        .expect("demand targets a candidate");
    assert!(
        Arc::ptr_eq(&candidate, &offered),
        "demand targets the still-undrawn offered frame"
    );
    let (_, _, pair) = terminal
        .display
        .baseline_demand()
        .expect("the offered frame lacks a batch");
    terminal.display.note_baseline_failed(pair);
    assert!(
        terminal.display.baseline_demand().is_none(),
        "the failed caller stays quiet on the offered frame"
    );
    terminal.repaint_now();
    terminal.shown(b"promotion: idle");
    assert_eq!(
        terminal.display.viewed_revision.get(),
        2,
        "the offered frame committed"
    );
    assert!(
        terminal.display.baseline_demand().is_none(),
        "the committing draw preserves the frame's own failure"
    );
    terminal.display.restore();
}
