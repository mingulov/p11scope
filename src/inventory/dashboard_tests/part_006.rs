
#[test]
fn pty_promotion_baseline_failure_survives_shed_recovery_on_same_frame() {
    // P2b remainder: recovery after a shed/cut must not erase the
    // frame's failure membership — the repainted frame retries
    // nothing already failed on it.
    let mut terminal = PromoPty::open();
    assert!(terminal.display.promotion_enable(CaptureId::new(5)));
    terminal.display.offer(varied_presentation());
    terminal.display.tick();
    terminal.shown(b"promotion: idle; selected");
    let (_, _, pair) = terminal
        .display
        .baseline_demand()
        .expect("the viewed pair lacks a batch");
    terminal.display.note_baseline_failed(pair);
    assert!(
        terminal.display.baseline_demand().is_none(),
        "the failed caller stays quiet"
    );
    fill(&terminal.pty);
    terminal.repaint_now();
    assert!(
        terminal.display.viewed_presentation.is_none(),
        "the shed clears viewed authority"
    );
    drain(&mut terminal.pty, Duration::from_millis(100));
    terminal.repaint_now();
    terminal.shown(b"promotion: idle; selected");
    assert_eq!(
        terminal.display.viewed_revision.get(),
        1,
        "recovery repaints the same installed frame"
    );
    assert!(
        terminal.display.baseline_demand().is_none(),
        "shed recovery preserves the frame's failure membership"
    );
    terminal.display.restore();
}

#[test]
fn pty_promotion_committed_baseline_survives_shed_recovery() {
    // A draw-committed baseline is retained for its installed frame:
    // transient loss of viewed authority (shed/cut) must not
    // invalidate it — the repaint of the same frame keeps `d`
    // qualified without a new acquisition.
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
    terminal.repaint_now();
    terminal.shown(b"promotion: idle");
    assert!(
        terminal.display.baseline_demand().is_none(),
        "the committed batch satisfies demand"
    );
    fill(&terminal.pty);
    terminal.repaint_now();
    assert!(
        terminal.display.viewed_presentation.is_none(),
        "the shed clears viewed authority"
    );
    assert!(
        terminal.display.baseline_demand().is_none(),
        "before recovery the retained batch still suppresses acquisition"
    );
    drain(&mut terminal.pty, Duration::from_millis(100));
    terminal.repaint_now();
    terminal.shown(b"promotion: idle; selected");
    assert_eq!(
        terminal.display.viewed_revision.get(),
        1,
        "recovery repaints the same installed frame"
    );
    assert!(
        terminal.display.baseline_demand().is_none(),
        "the repainted frame needs no new acquisition"
    );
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
            .is_some_and(|held| Arc::ptr_eq(held, &batch)),
        "d stays qualified with the retained batch after recovery"
    );
    terminal.display.restore();
}

#[test]
fn pty_promotion_baseline_twins() {
    // No batch: the request stays unqualified (existing behavior), and
    // demand persists for the scheduler.
    let mut terminal = PromoPty::open();
    assert!(terminal.display.promotion_enable(CaptureId::new(5)));
    terminal.display.offer(varied_presentation());
    terminal.display.tick();
    terminal.shown(b"promotion: idle; selected");
    assert!(terminal.display.baseline_demand().is_some());
    terminal.key(b"d");
    terminal.shown(b"promotion: request 1 queued");
    let request = terminal
        .display
        .take_promotion_request()
        .expect("d queues one request");
    assert!(request.viewed().baseline().is_none());
    assert!(terminal.display.baseline_demand().is_some());
    terminal.display.restore();

    // A stale batch (another frame's) never pairs: the request falls
    // back to unqualified, and demand persists.
    let mut terminal = PromoPty::open();
    assert!(terminal.display.promotion_enable(CaptureId::new(5)));
    terminal.display.offer(varied_presentation());
    terminal.display.tick();
    terminal.shown(b"promotion: idle; selected");
    let (_, _, pair) = terminal
        .display
        .baseline_demand()
        .expect("the viewed pair lacks a batch");
    let stale = Arc::new(PromotionBaselineBatch::scripted_for_test(
        CaptureId::new(5),
        Arc::new(varied_presentation()),
    ));
    terminal.display.note_baseline_batch(stale, pair);
    assert!(terminal.display.baseline_demand().is_some());
    terminal.key(b"d");
    terminal.shown(b"promotion: request 1 queued");
    let request = terminal
        .display
        .take_promotion_request()
        .expect("d queues one request");
    assert!(request.viewed().baseline().is_none());
    // A repaint drops the stale staged batch instead of committing
    // it: demand still persists for a fresh attempt.
    terminal.repaint_now();
    terminal.shown(b"promotion: request 1 queued");
    assert!(terminal.display.baseline_demand().is_some());
    terminal.display.restore();

    // Demand gates: nothing while disabled, nothing before the first
    // frame, and a failed attempt stays quiet until a new frame.
    let mut terminal = PromoPty::open();
    terminal.display.offer(varied_presentation());
    terminal.display.tick();
    assert!(terminal.display.baseline_demand().is_none());
    assert!(terminal.display.promotion_enable(CaptureId::new(5)));
    terminal.display.restore();
    let mut terminal = PromoPty::open();
    assert!(terminal.display.promotion_enable(CaptureId::new(5)));
    assert!(terminal.display.baseline_demand().is_none());
    terminal.display.offer(varied_presentation());
    terminal.display.tick();
    terminal.shown(b"promotion: idle; selected");
    let (_, _, pair) = terminal
        .display
        .baseline_demand()
        .expect("the viewed pair lacks a batch");
    terminal.display.note_baseline_failed(pair);
    assert!(
        terminal.display.baseline_demand().is_none(),
        "a failed attempt stays quiet for its frame"
    );
    let mut newer = varied_presentation();
    newer.passes += 1;
    terminal.display.offer(newer);
    terminal.repaint_now();
    terminal.shown(b"promotion: idle");
    assert!(
        terminal.display.baseline_demand().is_some(),
        "a new frame retries after a failure"
    );
    terminal.display.restore();
}

#[test]
fn pty_promotion_gaps_page_never_requests() {
    let mut terminal = PromoPty::open();
    assert!(terminal.display.promotion_enable(CaptureId::new(5)));
    terminal.display.offer(varied_presentation());
    terminal.display.tick();
    terminal.shown(b"promotion: idle; selected");
    terminal.key(b"\t\t");
    assert_eq!(terminal.display.state.detail, DetailPage::Gaps);
    terminal.key(b"d");
    assert!(terminal.display.take_promotion_request().is_none());
    assert_eq!(terminal.display.promotion_state(), PromotionState::Idle);
    terminal.key(b"x");
    assert!(terminal.display.take_promotion_request().is_none());
    assert_eq!(terminal.display.promotion_state(), PromotionState::Idle);
    // The gaps excursion leaves the stored cursor alone for the return.
    assert!(terminal.display.state.promotion.selected.is_some());
    terminal.display.restore();
}

#[test]
fn pty_promotion_buffered_edge_switch_requires_a_viewed_edge_frame() {
    let mut terminal = PromoPty::open();
    assert!(terminal.display.promotion_enable(CaptureId::new(5)));
    terminal.display.offer(varied_presentation());
    terminal.display.tick();
    terminal.shown(b"promotion: idle; selected");
    terminal.key(b"\t\t");
    assert_eq!(terminal.display.state.detail, DetailPage::Gaps);
    assert!(terminal.display.writer.last_frame_written());

    let mut newer = varied_presentation();
    newer.passes += 1;
    let newer_passes = newer.passes;
    terminal.display.offer(newer);
    terminal.display.next_redraw = std::time::Instant::now();
    terminal.display.tick();
    assert_eq!(terminal.display.state.detail, DetailPage::Gaps);
    assert!(terminal.display.writer.last_frame_written());

    // The keys share one service turn: switching back to an edge page
    // has not painted it when the following promotion key is consumed.
    terminal.key(b"\td");
    assert_eq!(terminal.display.state.detail, DetailPage::Summary);
    assert!(
        terminal.display.take_promotion_request().is_none(),
        "the last wholly written Gaps frame contains no selected edge"
    );
    assert_eq!(terminal.display.promotion_state(), PromotionState::Idle);
    assert!(terminal.display.writer.last_frame_written());
    terminal.shown(b"q quit");

    // That turn has now painted the edge page in full; a later key can
    // request the exact pair the operator has actually been shown.
    terminal.key(b"d");
    terminal.shown(b"promotion: request 1 queued");
    let request = terminal.display.take_promotion_request().unwrap();
    assert_eq!(request.viewed().presentation().passes, newer_passes);
    assert_eq!(
        terminal.display.viewed_pair,
        Some(PromotionPair::new(request.caller().0, request.provider().0))
    );
    terminal.display.restore();
}

#[test]
fn pty_promotion_disabled_display_ignores_promotion_keys() {
    let mut terminal = PromoPty::open();
    terminal.display.offer(varied_presentation());
    terminal.display.tick();
    terminal.shown(b"q quit");
    terminal.key(b"d");
    assert!(terminal.display.take_promotion_request().is_none());
    assert_eq!(terminal.display.promotion_state(), PromotionState::Idle);
    assert_eq!(terminal.display.state.promotion.selected, None);
    terminal.key(b"x");
    assert!(terminal.display.take_promotion_request().is_none());
    terminal.display.restore();
}

#[test]
fn pty_promotion_cancel_reports_honest_outcomes() {
    let mut terminal = PromoPty::open();
    assert!(terminal.display.promotion_enable(CaptureId::new(5)));
    terminal.display.offer(varied_presentation());
    terminal.display.tick();
    terminal.shown(b"promotion: idle; selected");
    terminal.key(b"x");
    terminal.shown(b"last key: nothing to cancel");
    terminal.key(b"d");
    terminal.shown(b"promotion: request 1 queued");
    // Untaken work cancels synchronously: nothing reaches the runtime.
    terminal.key(b"x");
    terminal.shown(b"cancelled by operator");
    assert!(terminal.display.take_promotion_request().is_none());
    assert_eq!(
        terminal.display.promotion_state(),
        PromotionState::Ended(PromotionEnd::Cancelled)
    );
    terminal.display.restore();
}

#[test]
fn pty_promotion_selection_follows_identity_across_reorder() {
    let mut terminal = PromoPty::open();
    assert!(terminal.display.promotion_enable(CaptureId::new(5)));
    let first = varied_presentation();
    assert!(first.edges.len() >= 3, "varied workload has edges");
    let held = first.edges[1].clone();
    let held_pair = PromotionPair::new(held.caller.0, held.module.0);
    terminal.display.offer(first.clone());
    terminal.display.tick();
    terminal.shown(b"promotion: idle; selected");
    terminal.key(b"j");
    assert_eq!(terminal.display.state.promotion.selected, Some(held_pair));
    assert_eq!(terminal.display.state.scroll, 1);
    // Rotate the same ledger: the held pair moves from row 1 to row 0.
    let mut second = first;
    second.edges.rotate_left(1);
    terminal.display.offer(second);
    // Offers coalesce until the next scheduled redraw. Exercise the
    // new frame deliberately rather than relying on wall-clock delay.
    terminal.display.next_redraw = std::time::Instant::now();
    terminal.display.tick();
    terminal.shown(b"q quit");
    assert_eq!(
        terminal.display.state.promotion.selected,
        Some(held_pair),
        "cursor follows the pair by identity"
    );
    assert_eq!(terminal.display.state.scroll, 0, "view follows the pair");
    // The request names the held pair, not the row now at index 1.
    terminal.key(b"d");
    terminal.shown(b"promotion: request 1 queued");
    let request = terminal
        .display
        .take_promotion_request()
        .expect("d queues the held pair");
    assert_eq!(request.caller(), held.caller);
    assert_eq!(request.provider(), held.module);
    terminal.display.restore();
}

#[test]
fn pty_promotion_missing_pair_clears_without_replacement() {
    let mut terminal = PromoPty::open();
    assert!(terminal.display.promotion_enable(CaptureId::new(5)));
    let first = varied_presentation();
    terminal.display.offer(first.clone());
    terminal.display.tick();
    terminal.shown(b"promotion: idle; selected");
    assert!(terminal.display.state.promotion.selected.is_some());
    // Drop the selected row from the same ledger: the cursor clears
    // instead of landing on whatever row now sits at the old index.
    let mut second = first;
    second.edges.remove(0);
    terminal.display.offer(second);
    terminal.display.next_redraw = std::time::Instant::now();
    terminal.display.tick();
    terminal.shown(b"q quit");
    assert_eq!(terminal.display.state.promotion.selected, None);
    terminal.key(b"d");
    terminal.shown(b"last key: no pair selected");
    assert!(terminal.display.take_promotion_request().is_none());
    assert_eq!(terminal.display.promotion_state(), PromotionState::Idle);
    // Navigation reselects from the new ledger.
    terminal.key(b"j");
    let reselected = terminal.display.state.promotion.selected;
    assert_eq!(
        reselected,
        pair_at_scroll(
            &terminal
                .display
                .last_frame
                .as_ref()
                .expect("frame shown")
                .presentation,
            terminal.display.state.scroll
        )
    );
    assert!(reselected.is_some());
    terminal.display.restore();
}

#[test]
fn pty_promotion_status_and_request_survive_frame_coalescing() {
    let mut terminal = PromoPty::open();
    assert!(terminal.display.promotion_enable(CaptureId::new(5)));
    let first = varied_presentation();
    let edge = first.edges[0].clone();
    terminal.display.offer(first);
    terminal.display.tick();
    terminal.shown(b"promotion: idle; selected");
    terminal.key(b"d");
    terminal.shown(b"promotion: request 1 queued");
    // Two offers without a tick: the handoff sheds the older frame, but
    // display-side status and the retained viewed Arc survive.
    terminal.display.offer(varied_presentation());
    terminal.display.offer(varied_presentation());
    terminal.key(b"j");
    terminal.shown(b"promotion: request 1 queued");
    let request = terminal
        .display
        .take_promotion_request()
        .expect("request survives coalescing");
    assert_eq!(request.caller(), edge.caller);
    assert_eq!(request.provider(), edge.module);
    assert_eq!(request.viewed().revision().get(), 1);
    terminal.display.restore();
}

#[test]
fn pty_promotion_restore_untaken_ends_synchronously() {
    let mut terminal = PromoPty::open();
    assert!(terminal.display.promotion_enable(CaptureId::new(5)));
    terminal.display.offer(varied_presentation());
    terminal.display.tick();
    terminal.shown(b"promotion: idle; selected");
    terminal.key(b"d");
    terminal.shown(b"promotion: request 1 queued");
    // Untaken work ends with the run and never reaches the runtime.
    terminal.display.restore();
    assert_eq!(
        terminal.display.promotion_state(),
        PromotionState::Ended(PromotionEnd::RunStopped)
    );
    assert!(terminal.display.take_promotion_request().is_none());
    // The shutdown latch is irreversible.
    assert!(!terminal.display.promotion_enable(CaptureId::new(5)));
    assert!(!terminal.display.promotion_enable(CaptureId::new(6)));
}

#[test]
fn pty_promotion_restore_requests_stop_then_genuine_end() {
    // Driver-order contract: the real Inventory driver calls
    // `display.restore()` from its `Publish::Retiring` callback
    // (`src/inventory/mod.rs:2930`) BEFORE the native lane stops
    // (`src/inventory/capture.rs:1714`). Restore therefore requests
    // stop and latches shutdown; only the lane's own disposal ends
    // transferred work. A core-only test that blesses restore as
    // completion would certify the wrong hook.
    let mut terminal = PromoPty::open();
    assert!(terminal.display.promotion_enable(CaptureId::new(5)));
    terminal.display.offer(varied_presentation());
    terminal.display.tick();
    terminal.shown(b"promotion: idle; selected");
    terminal.key(b"d");
    terminal.shown(b"promotion: request 1 queued");
    let held = terminal
        .display
        .take_promotion_request()
        .expect("runtime takes it");
    // Retiring callback: terminal restore precedes native stop.
    terminal.display.restore();
    assert_eq!(
        terminal.display.promotion_state(),
        PromotionState::Stopping,
        "transferred work awaits its own disposal"
    );
    assert!(terminal.display.take_promotion_request().is_none());
    // Late Active cannot revive the stopped run.
    assert_eq!(
        terminal
            .display
            .set_promotion_status(held.status_update(PromotionOutcome::Active {
                pair: PromotionPair::new(held.caller().0, held.provider().0)
            })),
        None
    );
    assert_eq!(terminal.display.promotion_state(), PromotionState::Stopping);
    // Genuine matching disposal (the native stop) ends exactly once.
    assert_eq!(
        terminal
            .display
            .set_promotion_status(held.status_update(PromotionOutcome::Ended {
                reason: PromotionEnd::Cancelled
            })),
        Some(PromotionState::Ended(PromotionEnd::Cancelled))
    );
    assert_eq!(
        terminal
            .display
            .set_promotion_status(held.status_update(PromotionOutcome::Ended {
                reason: PromotionEnd::Cancelled
            })),
        None
    );
    // Future admission stays closed.
    assert!(!terminal.display.promotion_enable(CaptureId::new(5)));
    assert!(!terminal.display.promotion_enable(CaptureId::new(6)));
}

#[test]
fn pty_promotion_shed_frame_refuses_until_full_repaint() {
    // P2 twin: an initial wholly shed frame (real TerminalWriter
    // outcome on a stalled pty) never becomes the viewed frame, so `d`
    // refuses; the full repaint afterwards commits and requests.
    let mut terminal = PromoPty::open();
    assert!(terminal.display.promotion_enable(CaptureId::new(5)));
    fill(&terminal.pty);
    terminal.display.offer(varied_presentation());
    terminal.display.tick();
    let account = terminal.display.account().terminal;
    assert!(account.frames_shed >= 1, "{account:?}");
    assert_eq!(account.frames_written, 0, "{account:?}");
    assert!(
        terminal.display.viewed_presentation.is_none(),
        "shed candidate is not viewed"
    );
    terminal.key(b"d");
    assert!(terminal.display.take_promotion_request().is_none());
    assert_eq!(terminal.display.promotion_state(), PromotionState::Idle);
    // The repaint reaches the terminal whole and commits the viewed
    // triple; the retained cursor (never cleared by the shed) requests.
    drain(&mut terminal.pty, Duration::from_millis(100));
    terminal.repaint_now();
    terminal.shown(b"promotion: idle; selected");
    assert!(terminal.display.viewed_presentation.is_some());
    assert_eq!(terminal.display.viewed_revision.get(), 1);
    terminal.key(b"d");
    terminal.shown(b"promotion: request 1 queued");
    let request = terminal
        .display
        .take_promotion_request()
        .expect("repaint commits the viewed frame");
    assert_eq!(request.viewed().revision().get(), 1);
    assert!(Arc::ptr_eq(
        request.viewed().presentation(),
        terminal.display.viewed_presentation.as_ref().unwrap()
    ));
    terminal.display.restore();
}

#[test]
fn pty_promotion_shed_new_frame_never_binds_candidate() {
    // P2 twin: full A, then fully shed B. B never binds (conservative
    // no-view refusal); the full repaint of B binds B's exact Arc and
    // revision, never A.
    let mut terminal = PromoPty::open();
    assert!(terminal.display.promotion_enable(CaptureId::new(5)));
    terminal.display.offer(varied_presentation());
    terminal.display.tick();
    terminal.shown(b"promotion: idle; selected");
    assert_eq!(terminal.display.viewed_revision.get(), 1);
    fill(&terminal.pty);
    terminal.display.offer(varied_presentation());
    terminal.repaint_now();
    assert!(
        terminal.display.viewed_presentation.is_none(),
        "shed B clears viewed authority"
    );
    terminal.key(b"d");
    assert!(terminal.display.take_promotion_request().is_none());
    assert_eq!(terminal.display.promotion_state(), PromotionState::Idle);
    drain(&mut terminal.pty, Duration::from_millis(100));
    terminal.repaint_now();
    terminal.shown(b"promotion: idle; selected");
    assert_eq!(terminal.display.viewed_revision.get(), 2);
    terminal.key(b"d");
    terminal.shown(b"promotion: request 1 queued");
    let request = terminal
        .display
        .take_promotion_request()
        .expect("repaint binds the repainted frame");
    assert_eq!(request.viewed().revision().get(), 2);
    terminal.display.restore();
}

#[test]
fn pty_promotion_cut_frame_clears_until_repair() {
    // P2 twin: a frame the terminal took only in part (cut, torn)
    // clears viewed authority; no promotion until the repaired full
    // repaint. Real writer accounting proves the cut happened.
    let mut terminal = PromoPty::open();
    terminal.pty.set_winsize(200, 60);
    assert!(terminal.display.promotion_enable(CaptureId::new(5)));
    terminal.display.offer(varied_presentation());
    terminal.display.tick();
    terminal.shown(b"promotion: idle; selected");
    fill(&terminal.pty);
    // Free a little room, less than the large frame: the next write
    // lands partially (cut), not whole and not fully shed.
    let mut freed = 0;
    let mut chunk = [0u8; 512];
    let deadline = std::time::Instant::now() + Duration::from_secs(2);
    while freed < 1024 {
        use std::io::Read as _;
        assert!(std::time::Instant::now() < deadline, "pty drain stalled");
        match terminal.pty.master.read(&mut chunk) {
            Ok(n) => {
                assert_ne!(n, 0, "pty closed before the partial-frame control");
                freed += n;
            }
            Err(_) => std::thread::sleep(Duration::from_millis(5)),
        }
    }
    // The room that the reads made reaches the writing side only when a
    // worker of the kernel moved the bytes along, on a busy machine later
    // than a frame waits. Until then the frame would be shed whole.
    // A short look each time: a waiting poll is not woken by the reads.
    let slave = terminal.pty.slave.as_raw_fd();
    let takes_bytes = || {
        let mut room = libc::pollfd {
            fd: slave,
            events: libc::POLLOUT,
            revents: 0,
        };
        // SAFETY: one live pollfd.
        unsafe { libc::poll(&mut room, 1, 0) == 1 }
    };
    let deadline = std::time::Instant::now() + Duration::from_secs(60);
    while !takes_bytes() {
        assert!(std::time::Instant::now() < deadline, "the pty takes bytes again");
        std::thread::sleep(Duration::from_millis(5));
    }
    terminal.display.offer(varied_presentation());
    terminal.repaint_now();
    let account = terminal.display.account().terminal;
    assert_eq!(account.frames_cut, 1, "{account:?}");
    assert!(!terminal.display.writer.last_frame_written());
    assert!(terminal.display.viewed_presentation.is_none());
    terminal.key(b"d");
    assert!(terminal.display.take_promotion_request().is_none());
    assert_eq!(terminal.display.promotion_state(), PromotionState::Idle);
    // The repair (CAN prefix) plus full repaint recommits.
    drain(&mut terminal.pty, Duration::from_millis(100));
    terminal.repaint_now();
    terminal.shown(b"promotion: idle; selected");
    assert!(terminal.display.viewed_presentation.is_some());
    terminal.key(b"d");
    terminal.shown(b"promotion: request 1 queued");
    assert!(terminal.display.take_promotion_request().is_some());
    terminal.display.restore();
}

#[test]
fn pty_promotion_view_exhaustion_refuses_honestly() {
    // P2 twin: checked view serials never reuse a revision. Once the
    // counter reaches EXHAUSTED, installs close authority and `d`
    // refuses with Exhausted instead of minting a duplicate.
    let mut terminal = PromoPty::open();
    assert!(terminal.display.promotion_enable(CaptureId::new(5)));
    terminal.display.offer(varied_presentation());
    terminal.display.tick();
    terminal.shown(b"promotion: idle; selected");
    assert_eq!(terminal.display.viewed_revision.get(), 1);
    terminal.display.next_view_revision = ViewRevision::EXHAUSTED;
    terminal.display.offer(varied_presentation());
    terminal.repaint_now();
    assert!(terminal.display.view_exhausted);
    assert!(terminal.display.viewed_presentation.is_none());
    terminal.key(b"d");
    assert!(terminal.display.take_promotion_request().is_none());
    assert_eq!(terminal.display.promotion_state(), PromotionState::Idle);
    assert_eq!(
        terminal.display.state.promotion.note,
        Some(PromotionNote::Exhausted)
    );
    terminal.display.restore();
}

#[test]
fn pty_promotion_foreign_capture_status_rejected() {
    // P3 twin through the staged driver surface: capture 6's updates
    // for the same numeric request 1 leave capture 5 unchanged across
    // Preparing/Active/Refused/Ended; capture 5's own held-request
    // updates work.
    let mut terminal = PromoPty::open();
    assert!(terminal.display.promotion_enable(CaptureId::new(5)));
    terminal.display.offer(varied_presentation());
    terminal.display.tick();
    terminal.shown(b"promotion: idle; selected");
    terminal.key(b"d");
    terminal.shown(b"promotion: request 1 queued");
    let held = terminal
        .display
        .take_promotion_request()
        .expect("runtime takes it");
    let raw = PromotionPair::new(held.caller().0, held.provider().0);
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
        assert_eq!(
            terminal
                .display
                .set_promotion_status(PromotionStatusUpdate::new(
                    CaptureId::new(6),
                    held.id(),
                    outcome
                )),
            None,
            "{outcome:?}"
        );
        assert_eq!(terminal.display.promotion_state(), PromotionState::Queued);
    }
    assert_eq!(
        terminal
            .display
            .set_promotion_status(held.status_update(PromotionOutcome::Preparing)),
        Some(PromotionState::Preparing)
    );
    terminal.display.restore();
    // Restore requested stop for the transferred preparation; the
    // genuine end still lands exactly once.
    assert_eq!(terminal.display.promotion_state(), PromotionState::Stopping);
    assert_eq!(
        terminal
            .display
            .set_promotion_status(held.status_update(PromotionOutcome::Ended {
                reason: PromotionEnd::Cancelled
            })),
        Some(PromotionState::Ended(PromotionEnd::Cancelled))
    );
}

#[test]
fn enabled_footer_names_promotion_keys_on_edge_pages_only() {
    let presentation = varied_presentation();
    let frame = frame_for(&presentation);
    let viewport = Viewport {
        width: 100,
        height: 30,
    };
    for detail in [DetailPage::Summary, DetailPage::Evidence] {
        let mut state = DashboardState::new();
        state.detail = detail;
        state.promotion.enabled = true;
        let text = frame_text(&render_frame(&frame, viewport, &state));
        assert!(
            text.contains("d promote, x cancel"),
            "edge page names promotion keys: {text}"
        );
        assert!(text.contains("promotion: idle"), "{text}");
    }
    let mut state = DashboardState::new();
    state.detail = DetailPage::Gaps;
    state.promotion.enabled = true;
    let text = frame_text(&render_frame(&frame, viewport, &state));
    assert!(
        !text.contains("d promote"),
        "gaps page names no promotion key: {text}"
    );
    assert!(
        text.contains("promotion: idle"),
        "status stays visible on gaps: {text}"
    );
}

fn f7_render_fixture(edges: usize, children: usize) -> Presentation {
    use crate::discovery::caller_registry::instance_input::{
        InstanceLifecycle, RegistryInstanceId,
    };
    use crate::inventory_present::{EdgeSemanticsView, InstanceSemanticView, InstanceView};

    let mut harness = harness();
    harness.stage_scale(&ScaleSpec {
        name: "f7-dashboard-baseline",
        callers: edges,
        modules: edges,
        edges_per_caller: 1,
        endpoints_per_module: 1,
        first_pid: 110_000,
    });
    harness.commit();
    let mut presentation = Presentation::capture(harness.coordinator(), "f7", 100, 200, 1);
    for id in 0..children {
        let edge = &presentation.edges[(id * 17) % edges];
        let instance = RegistryInstanceId::from_raw(id as u32);
        presentation.instances.push(InstanceView {
            id: instance,
            caller: edge.caller,
            module: edge.module,
            state: InstanceLifecycle::Observed,
            reason: None,
            first_seen_ns: 100,
            last_seen_ns: 200,
        });
        presentation.semantic_edges.push(InstanceSemanticView {
            instance,
            caller: edge.caller,
            module: edge.module,
            api_returns: Some(1),
            saturated: false,
            historical_only_returns: 0,
            semantics: EdgeSemanticsView {
                label: "unknown (no operation evidence)",
                mechanisms: Vec::new(),
                operations: None,
            },
            lossy: false,
            reasons: Vec::new(),
        });
    }
    presentation.budgets.instances_occupied = children;
    presentation.budgets.instance_semantic_unknown_edges = children;
    presentation.render_index = crate::inventory_present::PresentationRenderIndex::build(
        &presentation.instances,
        &presentation.semantic_edges,
    );
    presentation
}

#[test]
fn f7_budget_header_does_not_render_hidden_inventory() {
    // Reconstructing a whole snapshot to obtain its budget line would read
    // this hidden path, allocate its bytes, and violate this consumer bound.
    let mut presentation = f7_render_fixture(1, 0);
    presentation.edges.clear();
    let frame = frame_for(&presentation);
    let viewport = Viewport {
        width: 80,
        height: 24,
    };
    let state = DashboardState::new();
    let (small, small_allocations, small_bytes) =
        crate::test_alloc::count_allocs_during(|| render_frame(&frame, viewport, &state));

    presentation.modules[0].paths = vec!["x".repeat(128 * 1024)];
    let large_frame = frame_for(&presentation);
    let (large, large_allocations, large_bytes) =
        crate::test_alloc::count_allocs_during(|| render_frame(&large_frame, viewport, &state));
    assert_eq!(large, small, "offscreen paths cannot change the frame");
    assert_eq!(large_allocations, small_allocations);
    assert_eq!(large_bytes, small_bytes);
    let text = frame_text(&large);
    assert!(text.lines().nth(2).unwrap().starts_with("budgets: "));
    assert!(text.lines().last().unwrap().contains("q quit"));
}

#[test]
fn f7_dashboard_allocation_baseline() {
    // Baseline only: the later index change must improve measured actual
    // redraw work. No wall-clock assertion or preselected speedup is hidden
    // in this test, and fixture construction is outside the allocator probe.
    for (edges, children) in [(4096, 4096), (1, 64), (1, 4096)] {
        let presentation = f7_render_fixture(edges, children);
        assert_eq!(presentation.edges.len(), edges);
        assert_eq!(presentation.instances.len(), children);
        assert_eq!(presentation.semantic_edges.len(), children);
        let frame = frame_for(&presentation);
        for height in [14, 24] {
            let viewport = Viewport { width: 80, height };
            let state = DashboardState::new();
            let (bytes, peak, allocations, requested_bytes) =
                crate::test_alloc::counted_peak_during(|| render_frame(&frame, viewport, &state));
            assert!(!peak.incomplete, "a partial probe is not a resource bound");
            assert_eq!(peak.failed_requests, 0);
            assert_eq!(peak.live_blocks, 1, "only the returned frame remains");
            assert_eq!(peak.live_bytes, bytes.capacity());
            assert!(allocations > 0);
            assert!(requested_bytes >= bytes.len());
            let text = frame_text(&bytes);
            assert_eq!(text.lines().count(), height);
            if edges == 1 {
                assert!(
                    text.contains("instances +"),
                    "hidden children remain explicit: {text}"
                );
                assert!(text.contains("hidden"));
            } else {
                assert!(
                    text.contains("4096 edges"),
                    "full totals remain visible: {text}"
                );
                assert!(text.contains("more below"));
            }
            eprintln!(
                "F7 frame baseline: edges={edges} children={children} viewport=80x{height} allocations={allocations} requested_bytes={requested_bytes} peak_bytes={} realloc_overlap_bytes={} output_bytes={}",
                peak.peak_bytes,
                peak.realloc_overlap_bytes,
                bytes.len(),
            );
        }
    }
}
