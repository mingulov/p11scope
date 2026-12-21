//! SPDX-License-Identifier: GPL-3.0-or-later
//! SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
//! split-from: src/inventory/dashboard.rs

use super::*;

impl Display {
    /// Takes over the terminal of `io`: the alternate screen (bounded),
    /// and raw key input when its input is a terminal.
    pub(crate) fn open(io: &DashboardIo, scope_label: &str) -> std::io::Result<Self> {
        // Before the capture: the closing lines go to the real stderr.
        let notices = Notices::on_fd(io.stderr_fd, NOTICE_BUDGET);
        let mirror = (io.stderr == StderrRoute::Mirror)
            .then(|| Notices::mirror_on_fd(io.stderr_fd, MIRROR_PASS_BUDGET));
        let mut writer = TerminalWriter::open(io.output)?;
        writer.enter()?;
        let keys = match io.input {
            Some(fd) => RawModeGuard::enter_fd(fd)?,
            None => None,
        };
        let stderr = if io.stderr == StderrRoute::Capture {
            Some(StderrCapture::begin(io.stderr_fd)?)
        } else {
            None
        };
        let mut tail = LogTail::bounded();
        tail.push(&format!(
            "p11scope inventory {scope_label}: dashboard started (rescan 1 Hz, redraw ~3 Hz{})",
            if keys.is_some() {
                ""
            } else {
                "; stdin is not a terminal, keys unavailable"
            }
        ));
        Ok(Self {
            writer,
            keys,
            stderr,
            notices,
            mirror,
            replay: VecDeque::new(),
            stderr_account: StderrAccount {
                route: io.stderr,
                ..StderrAccount::default()
            },
            handoff: DisplayHandoff::new(),
            tail,
            state: DashboardState::new(),
            promoter: Promoter::new(),
            next_view_revision: 1,
            last_view_revision: ViewRevision::new(0),
            last_frame: None,
            viewed_presentation: None,
            viewed_revision: ViewRevision::new(0),
            viewed_pair: None,
            pending_baseline: None,
            committed_baseline: None,
            baseline_missed: None,
            view_exhausted: false,
            last_viewport: Viewport {
                width: 80,
                height: 24,
            },
            next_redraw: std::time::Instant::now(),
            quit: std::rc::Rc::new(std::cell::Cell::new(false)),
            failure: None,
            restored: false,
            ticks: 0,
            // The first gap runs from the takeover (the first pass in it).
            last_tick: Some(std::time::Instant::now()),
            pass_since_tick: true,
            longest_gap: Duration::ZERO,
            longest_pass_gap: Duration::ZERO,
            shed_announced: 0,
        })
    }

    /// Set by `q`/ESC/Ctrl-C, or by a terminal transport error: the loop
    /// polls it with its stop signals.
    pub(crate) fn quit_flag(&self) -> std::rc::Rc<std::cell::Cell<bool>> {
        std::rc::Rc::clone(&self.quit)
    }

    /// One line for the log tail (sanitized there), mirrored to a stderr
    /// that is not the terminal: a progress line.
    pub(crate) fn log(&mut self, line: &str) {
        self.tail.push(line);
        if let Some(mirror) = self.mirror.as_mut() {
            mirror.line(&crate::render::escape_controls(line));
        }
    }

    /// A line that must outlive the screen (a pass warning, a caller
    /// event): logged, and kept for the replay when stderr is captured.
    /// After the restore it goes straight to the closing lines.
    pub(crate) fn warn(&mut self, line: &str) {
        if self.restored {
            self.notice(line);
            return;
        }
        self.log(line);
        if self.stderr.is_some() {
            self.keep(line.to_string());
        }
    }

    /// One closing line on the real stderr, within the shared notice
    /// budget (shed and counted past it).
    pub(crate) fn notice(&mut self, line: &str) {
        self.notices.line(line);
    }

    pub(super) fn keep(&mut self, line: String) {
        self.replay.push_back(line);
        while self.replay.len() > REPLAY_LINES_MAX {
            self.replay.pop_front();
            self.stderr_account.dropped += 1;
        }
    }

    /// Offers the pass's presentation (latest wins, never blocks), with
    /// the log tail including what stderr captured since the last pass.
    pub(crate) fn offer(&mut self, presentation: Presentation) {
        self.pass_since_tick = true;
        self.take_stderr();
        if let Some(mirror) = self.mirror.as_mut() {
            mirror.refill(MIRROR_PASS_BUDGET);
        }
        self.handoff
            .offer(Arc::new(presentation), self.tail.snapshot());
    }

    /// Moves the captured stderr lines into the log tail (sanitized there)
    /// and the replay.
    pub(super) fn take_stderr(&mut self) {
        let Some(capture) = self.stderr.as_ref() else {
            return;
        };
        let (lines, dropped) = capture.take();
        self.captured(lines, dropped);
    }

    pub(super) fn captured(&mut self, lines: Vec<String>, dropped: u64) {
        if dropped > 0 {
            self.stderr_account.dropped += dropped;
            self.tail.push(&format!(
                "p11scope: {dropped} stderr lines dropped before the log tail took them"
            ));
        }
        for line in lines {
            self.tail.push(&line);
            self.keep(line);
        }
    }

    /// One service tick: keys, then the frame when one is due. Never
    /// waits on the terminal past [`FRAME_WRITE_BUDGET`].
    pub(crate) fn tick(&mut self) {
        let now = std::time::Instant::now();
        self.note_gap(now);
        self.ticks += 1;
        if self.restored || self.quit.get() {
            return;
        }
        let mut redraw = now >= self.next_redraw;
        if let Some(fd) = self.keys.as_ref().map(RawModeGuard::fd) {
            for _ in 0..KEYS_PER_TICK {
                let Some(key) = poll_key_fd(fd) else {
                    break;
                };
                // Keys redraw at once (scrolling stays responsive inside
                // the coalesced cadence).
                redraw = true;
                match key {
                    Key::Quit => {
                        self.tail.push("p11scope: quit requested");
                        self.quit.set(true);
                        return;
                    }
                    Key::Up => {
                        if self.state.detail == DetailPage::Gaps {
                            self.state.scroll_gaps_up();
                        } else {
                            self.state.scroll_up();
                        }
                        self.select_from_scroll();
                    }
                    Key::Down => {
                        if let Some(frame) = self.last_frame.as_ref() {
                            if self.state.detail == DetailPage::Gaps {
                                // Within-record paging (F6d) wraps at the
                                // live viewport width, exactly like the
                                // renderer.
                                self.state.scroll_gaps_down(
                                    &frame.presentation,
                                    self.last_viewport.width,
                                );
                            } else {
                                let total = self.state.items_total(&frame.presentation);
                                self.state.scroll_down(total);
                            }
                        } else if self.state.detail != DetailPage::Gaps {
                            self.state.scroll_down(0);
                        }
                        self.select_from_scroll();
                    }
                    Key::Detail => {
                        self.state.next_detail();
                        if let Some(frame) = self.last_frame.as_ref() {
                            self.state.clamp_to_presentation(&frame.presentation);
                        }
                        self.reselect_on_edge_entry();
                    }
                    Key::Promote => {
                        // Edge pages only: the gaps page never requests,
                        // and the control stays inert until enabled.
                        if self.promoter.enabled() && self.state.detail != DetailPage::Gaps {
                            self.promotion_request_key();
                        }
                    }
                    Key::CancelPromotion => {
                        if self.promoter.enabled() && self.state.detail != DetailPage::Gaps {
                            self.promotion_cancel_key();
                        }
                    }
                }
            }
        }
        if redraw {
            self.next_redraw = now + REDRAW_INTERVAL;
            self.draw();
        }
    }

    pub(super) fn draw(&mut self) {
        if let Some(frame) = self.handoff.take() {
            let first = self.last_frame.is_none();
            self.last_frame = Some(frame);
            self.install_view_revision();
            self.reanchor_selection(first);
        }
        if self.last_frame.is_none() {
            return;
        }
        // Control status is display-side: sync it on every draw so it
        // survives latest-frame coalescing (frames may shed; this never
        // does).
        self.sync_promotion_snapshot();
        let Some(frame) = self.last_frame.as_ref() else {
            return;
        };
        self.state.clamp_to_presentation(&frame.presentation);
        let viewport = Viewport::from_fd(self.writer.fd()).unwrap_or(Viewport {
            width: 80,
            height: 24,
        });
        self.last_viewport = viewport;
        let bytes = render_frame(frame, viewport, &self.state);
        if let Err(error) = self.writer.frame(&bytes) {
            // A transport error (a hung-up terminal): stop drawing and end
            // the run through its stop path, so the report is written.
            self.failure = Some(error);
            self.quit.set(true);
            return;
        }
        // Only a wholly-written frame commits promotion authority. Any
        // shed or cut clears it until a full repaint: a candidate that
        // never reached the terminal is never the viewed frame.
        if self.writer.last_frame_written() {
            self.commit_viewed_frame();
        } else {
            self.clear_viewed_frame();
        }
        let account = self.writer.account();
        if account.frames_shed > self.shed_announced && self.writer.last_frame_written() {
            self.tail.push(&format!(
                "p11scope: the terminal did not keep up: {} frames shed so far ({} bytes); \
                 the capture was not delayed",
                account.frames_shed, account.bytes_shed
            ));
            self.shed_announced = account.frames_shed;
        }
    }

    /// Derive the promotion cursor from the scroll position on an
    /// edge page. No-ops on the gaps page, while disabled and before
    /// the first frame, so default behavior is untouched.
    pub(super) fn select_from_scroll(&mut self) {
        if self.state.detail == DetailPage::Gaps || !self.promoter.enabled() {
            return;
        }
        let Some(frame) = self.last_frame.as_ref() else {
            return;
        };
        let scroll = self
            .state
            .scroll
            .min(frame.presentation.edges.len().saturating_sub(1));
        self.state.promotion.selected = pair_at_scroll(&frame.presentation, scroll);
    }

    /// Entering an edge page: keep the cursor on its pair by identity
    /// when the pair is still displayed (the view follows it), else
    /// derive the cursor from the clamped scroll when there is none. A
    /// cursor pair that left the view clears — the row now sitting at
    /// the scroll index is never selected as a replacement.
    pub(super) fn reselect_on_edge_entry(&mut self) {
        if self.state.detail == DetailPage::Gaps || !self.promoter.enabled() {
            return;
        }
        let selected = self.state.promotion.selected;
        let anchored = self
            .last_frame
            .as_ref()
            .and_then(|frame| selected.and_then(|pair| index_of_pair(&frame.presentation, pair)));
        if let Some(index) = anchored {
            self.state.scroll = index;
        } else if selected.is_none() {
            self.select_from_scroll();
        } else {
            self.state.promotion.selected = None;
        }
    }

    /// Assign the next view revision to the just-installed
    /// candidate frame. Serials start at 1 (0 means no frame
    /// installed) and are checked: [`ViewRevision::EXHAUSTED`] is never
    /// issued. Once the counter reaches it, promotion authority closes
    /// honestly — the frame still renders, but requests refuse with
    /// `Exhausted` and no two frames ever share one supposedly unique
    /// revision.
    pub(super) fn install_view_revision(&mut self) {
        if self.view_exhausted {
            return;
        }
        if self.next_view_revision == ViewRevision::EXHAUSTED {
            self.view_exhausted = true;
            self.clear_viewed_frame();
            return;
        }
        self.last_view_revision = ViewRevision::new(self.next_view_revision);
        // Safe: `next_view_revision < EXHAUSTED == u64::MAX` here.
        self.next_view_revision += 1;
    }

    /// Commit the candidate as the viewed promotion authority after
    /// the terminal took the frame whole: the exact immutable `Arc`,
    /// its revision and the cursor shown on that frame. Never called
    /// for a shed or cut frame. This is also the ONLY join between
    /// an acquired baseline batch and displayed authority: a staged
    /// batch naming this exact frame AND covering the committing
    /// caller commits with this draw's revision. A frame-matching
    /// batch for another caller stays staged; a stale staged batch
    /// (another frame's, superseded before its draw) drops here and
    /// never pairs. A new revision closes the old frame's committed
    /// batch and attempt record — but the comparison is against the
    /// committing frame itself, not the transiently zeroed viewed
    /// authority: a shed/cut clears that authority, and the repaint
    /// of the same installed frame must keep the retained batch and
    /// failure membership the frame earned.
    pub(super) fn commit_viewed_frame(&mut self) {
        if self.view_exhausted {
            return;
        }
        let Some(frame) = self.last_frame.as_ref() else {
            return;
        };
        let revision = self.last_view_revision;
        let presentation = Arc::clone(&frame.presentation);
        let committing = if self.state.detail == DetailPage::Gaps {
            None
        } else {
            self.state.promotion.selected
        };
        let capture = self.promoter.capture();
        if revision != self.viewed_revision {
            // Same installed frame (its revision, committed before
            // the shed/cut zeroed viewed authority) with a batch
            // still naming it: keep it, so recovery needs no new
            // acquisition. Anything else is a superseded frame's.
            let same_frame_batch =
                self.committed_baseline
                    .as_ref()
                    .is_some_and(|(committed_revision, batch, _)| {
                        *committed_revision == revision
                            && capture
                                .is_some_and(|capture| batch.matches_view(capture, &presentation))
                    });
            if !same_frame_batch {
                self.committed_baseline = None;
            }
            // Same installed frame (an offered frame has no revision
            // yet, so identity, not the revision, keys this): a
            // failure recorded before the committing draw, or before
            // a shed/cut, survives onto the frame it belongs to.
            // Anything else is a superseded frame's record.
            let same_frame_missed = self
                .baseline_missed
                .as_ref()
                .is_some_and(|(missed, _)| Arc::ptr_eq(missed, &presentation));
            if !same_frame_missed {
                self.baseline_missed = None;
            }
        }
        // Promote the staged batch only when it names this frame AND
        // covers the committing caller. A frame-matching batch for
        // another caller stays staged (the cursor may return); any
        // other staged batch names a superseded frame and drops.
        match self.pending_baseline.take() {
            Some((batch, covered))
                if capture.is_some_and(|capture| batch.matches_view(capture, &presentation))
                    && committing.is_some_and(|pair| pair.caller() == covered.caller()) =>
            {
                self.committed_baseline = Some((revision, batch, covered));
            }
            Some((batch, covered))
                if capture.is_some_and(|capture| batch.matches_view(capture, &presentation)) =>
            {
                self.pending_baseline = Some((batch, covered));
            }
            _ => {}
        }
        self.viewed_presentation = Some(presentation);
        self.viewed_revision = revision;
        self.viewed_pair = committing;
    }

    /// Clear promotion authority after any shed or cut: the candidate
    /// never reached the terminal whole, so no request may bind it.
    /// The next full repaint recommits. The cursor selection itself is
    /// preserved for that repaint; only the authority clears.
    pub(super) fn clear_viewed_frame(&mut self) {
        self.viewed_presentation = None;
        self.viewed_revision = ViewRevision::new(0);
        self.viewed_pair = None;
    }

    /// Keep the promotion cursor on its pair by identity across a new
    /// frame: the scrolled view follows the pair to its new index. A
    /// pair that left the view clears the cursor — the row now sitting
    /// at the scroll index is never selected as a replacement. Only the
    /// first frame derives the cursor from the scroll position; later
    /// frames never auto-select. No-ops on the gaps page and while
    /// disabled.
    pub(super) fn reanchor_selection(&mut self, first_frame: bool) {
        if self.state.detail == DetailPage::Gaps || !self.promoter.enabled() {
            return;
        }
        let selected = self.state.promotion.selected;
        let anchored = self
            .last_frame
            .as_ref()
            .and_then(|frame| selected.and_then(|pair| index_of_pair(&frame.presentation, pair)));
        if let Some(index) = anchored {
            self.state.scroll = index;
        } else if selected.is_none() && first_frame {
            self.select_from_scroll();
        } else if selected.is_some() {
            self.state.promotion.selected = None;
        }
    }

    /// Refresh the rendered promotion snapshot from the control, keeping
    /// the cursor selection. Runs on every draw: control status is
    /// display-side and survives latest-frame coalescing.
    pub(super) fn sync_promotion_snapshot(&mut self) {
        let selected = self.state.promotion.selected;
        self.state.promotion = self.promoter.snapshot(selected);
    }

    /// `d` on an edge page: request Detailed capture for the pair
    /// of the last wholly-written frame. Only that immutable viewed
    /// triple (presentation `Arc`, revision, cursor) carries authority;
    /// a merely offered/coalesced candidate, a shed/cut frame or an
    /// exhausted view serial refuses honestly until a full repaint.
    /// No selection means `NoSelection`; a selection that raced a
    /// redraw clears instead of promoting another row. The request
    /// retains the viewed frame `Arc` plus capture/view serials —
    /// expected identities for the runtime, never authority.
    pub(super) fn promotion_request_key(&mut self) {
        if self.view_exhausted && self.promoter.enabled() {
            self.promoter.set_note(Some(PromotionNote::Exhausted));
            self.sync_promotion_snapshot();
            return;
        }
        let capture = self.promoter.capture();
        let displayed = self.viewed_presentation.as_ref().map(Arc::clone);
        let selected = self.viewed_pair;
        let (Some(selected), Some(capture), Some(presentation)) = (selected, capture, displayed)
        else {
            if self.promoter.enabled() {
                if self.viewed_presentation.is_some() && self.viewed_pair.is_none() {
                    self.promoter.set_note(Some(PromotionNote::NoSelection));
                } else if self.last_frame.is_some() {
                    // A candidate exists but no frame reached the
                    // terminal whole (shed/cut): the view is stale.
                    self.promoter.set_note(Some(PromotionNote::StaleSelection));
                }
                self.sync_promotion_snapshot();
            }
            return;
        };
        // Pair the draw-committed batch when (and only when) it was
        // committed with this exact viewed revision and covers the
        // viewed caller; otherwise the request stays unqualified and
        // the resolver refuses it as a stale view, honestly. A staged
        // batch never pairs here no matter how well it matches: only
        // a draw joins a batch to displayed authority.
        let view = Arc::new(match self.committed_baseline.clone() {
            Some((revision, batch, covered))
                if revision == self.viewed_revision
                    && covered.caller() == selected.caller()
                    && batch.matches_view(capture, &presentation) =>
            {
                let fallback = Arc::clone(&presentation);
                PromotionView::with_baseline(capture, self.viewed_revision, presentation, batch)
                    .unwrap_or_else(|| PromotionView::new(capture, self.viewed_revision, fallback))
            }
            _ => PromotionView::new(capture, self.viewed_revision, presentation),
        });
        let caller = CallerId(selected.caller());
        let provider = ModuleId(selected.provider());
        match self.promoter.request(view, caller, provider) {
            Ok(_) => self.sync_promotion_snapshot(),
            Err(PromotionRequestError::Refused(refusal)) => {
                if let Some(note) = PromotionNote::for_refusal(refusal) {
                    self.promoter.set_note(Some(note));
                }
                self.sync_promotion_snapshot();
            }
            Err(PromotionRequestError::PairNotInView | PromotionRequestError::ForeignCapture) => {
                self.state.promotion.selected = None;
                self.promoter.set_note(Some(PromotionNote::StaleSelection));
                self.sync_promotion_snapshot();
            }
        }
    }

    /// `x` on an edge page: cancel outstanding promotion work. Honest
    /// about all three outcomes: nothing to cancel, synchronously
    /// cancelled, or stopping to await the runtime.
    pub(super) fn promotion_cancel_key(&mut self) {
        if self.promoter.cancel() == PromotionCancel::NothingToCancel {
            self.promoter.set_note(Some(PromotionNote::NothingToCancel));
        }
        self.sync_promotion_snapshot();
    }

    pub(super) fn note_gap(&mut self, now: std::time::Instant) {
        if let Some(last) = self.last_tick.replace(now) {
            let gap = now.saturating_duration_since(last);
            if std::mem::take(&mut self.pass_since_tick) {
                self.longest_pass_gap = self.longest_pass_gap.max(gap);
            } else {
                self.longest_gap = self.longest_gap.max(gap);
            }
        }
    }

    /// Gives the terminal back: raw input off, cursor shown, alternate
    /// screen left (bounded by [`RESTORE_BUDGET`]), stderr restored, then
    /// what stderr captured and the pass warnings replayed on it (within
    /// the notice budget), so nothing the screen alone showed is lost
    /// with it. Idempotent; ticks after it draw nothing. The loop's last
    /// stretch (from its last tick to the stop) counts as a gap.
    pub(crate) fn restore(&mut self) {
        if std::mem::replace(&mut self.restored, true) {
            return;
        }
        // Terminal restore requests promotion stop and latches shutdown;
        // it never certifies runtime disposal. Untaken work ends here;
        // transferred work stays Stopping until its genuine matching
        // completion (the Retiring callback restores BEFORE native stop).
        self.promoter.note_run_stopped();
        self.note_gap(std::time::Instant::now());
        self.last_tick = None;
        drop(self.keys.take());
        self.writer.restore();
        let Some(capture) = self.stderr.take() else {
            return;
        };
        let end = capture.finish(CAPTURE_DRAIN_WAIT);
        self.captured(end.lines, end.dropped);
        self.stderr_account.undrained = !end.drained;
        if let Some(error) = end.restore_error {
            self.stderr_account.restore_failed = true;
            self.notice(&format!(
                "p11scope: could not put stderr back after the dashboard ({error}); \
                 later stderr lines are lost"
            ));
        }
        self.replay_kept();
    }

    /// Replays the kept lines on the real stderr, oldest first.
    pub(super) fn replay_kept(&mut self) {
        let dropped = self.stderr_account.dropped;
        if self.replay.is_empty() && dropped == 0 {
            return;
        }
        self.notice(&format!(
            "p11scope: stderr while the dashboard ran ({} lines{}):",
            self.replay.len(),
            if dropped > 0 {
                format!(", {dropped} older dropped")
            } else {
                String::new()
            }
        ));
        while let Some(line) = self.replay.pop_front() {
            self.notices.line(&crate::render::escape_controls(&line));
            self.stderr_account.replayed += 1;
        }
    }

    /// After a restore the terminal did not take whole (one still stalled
    /// at the stop, e.g. Ctrl-S then `q`): one more attempt, bounded by
    /// `budget`, after output attempts. Says how it went (on the
    /// closing lines) when it was needed; true when the terminal is
    /// restored.
    pub(crate) fn retry_restore(&mut self, budget: Duration) -> bool {
        let before = self.writer.account();
        let restored = self.writer.retry_restore(budget);
        if !before.restored && self.writer.account().restore_retried {
            self.notice(if restored {
                "p11scope: dashboard screen restored (the terminal read again)"
            } else {
                "p11scope: dashboard screen restore shed: the terminal did not read; run `reset`"
            });
        }
        restored
    }

    /// A terminal transport error that ended the run, once.
    pub(crate) fn take_failure(&mut self) -> Option<std::io::Error> {
        self.failure.take()
    }

    pub(crate) fn account(&self) -> DisplayAccount {
        DisplayAccount {
            offered: self.handoff.offered(),
            consumed: self.handoff.consumed(),
            superseded: self.handoff.dropped_frames(),
            terminal: self.writer.account(),
            ticks: self.ticks,
            longest_gap: self.longest_gap,
            longest_pass_gap: self.longest_pass_gap,
            stderr: StderrAccount {
                mirrored: self.mirror.as_ref().map_or(0, Notices::written),
                mirror_shed: self.mirror.as_ref().map_or(0, Notices::shed),
                ..self.stderr_account
            },
            notices_shed: self.notices.shed(),
        }
    }
}

impl Display {
    /// Whether the runtime bound the promotion control to this run's
    /// capture. Tests assert binding through this instead of the
    /// retained control.
    #[cfg(test)]
    pub(crate) fn promotion_enabled(&self) -> bool {
        self.promoter.enabled()
    }

    /// Enable the DR37 promotion control for one capture run, bound to
    /// the run's capture identity. Default dashboard behavior
    /// (read-only keys, no cursor, no status line) remains until the
    /// runtime/CLI calls this; repeating with the same capture is a
    /// no-op, and a different capture never silently rebinds. After
    /// the run stopped, every enable refuses. Returns whether the
    /// control is bound to `capture` afterwards.
    pub(crate) fn promotion_enable(&mut self, capture: CaptureId) -> bool {
        let bound = self.promoter.enable(capture);
        if bound && self.state.promotion.selected.is_none() {
            // Late enable with frames already flowing: derive the
            // cursor from the scroll position like the first frame does.
            self.select_from_scroll();
            self.sync_promotion_snapshot();
        }
        bound
    }

    /// Yield the pending promotion request at most once. A second poll
    /// (or a poll after the runtime already reported on the request)
    /// yields nothing; accepted work is never overwritten by a later
    /// keypress (that keypress reports busy instead).
    /// Tests-only request injection: the same promoter path the
    /// promotion key handler drives, minus UI selection.
    #[cfg(test)]
    pub(crate) fn queue_promotion_request_for_test(
        &mut self,
        view: Arc<PromotionView>,
        caller: CallerId,
        provider: ModuleId,
    ) -> Result<crate::inventory_promotion::RequestId, PromotionRequestError> {
        let id = self.promoter.request(view, caller, provider)?;
        self.sync_promotion_snapshot();
        Ok(id)
    }

    /// Tests-only cancel: the same promoter path the cancel key
    /// handler drives.
    #[cfg(test)]
    pub(crate) fn cancel_promotion_for_test(&mut self) -> PromotionCancel {
        let cancel = self.promoter.cancel();
        self.sync_promotion_snapshot();
        cancel
    }

    /// Tests-only repaint: the same draw the coalesced cadence runs,
    /// without waiting out the redraw interval.
    #[cfg(test)]
    pub(crate) fn repaint_for_test(&mut self) {
        self.next_redraw = std::time::Instant::now();
        self.tick();
    }

    pub(crate) fn take_promotion_request(&mut self) -> Option<PromotionRequest> {
        self.promoter.take_request()
    }

    /// Apply a capture-qualified runtime outcome for the outstanding
    /// request (built from the runtime's held request). Returns the new
    /// state, or `None` for a stale/foreign/illegal update (state
    /// unchanged). In particular `Active` is recorded only from a
    /// genuine runtime activation result, never from UI state. The
    /// driver must record each terminal transition it observes in the
    /// normal bounded event/report path; the screen status alone is not
    /// that record.
    pub(crate) fn set_promotion_status(
        &mut self,
        update: PromotionStatusUpdate,
    ) -> Option<PromotionState> {
        let applied = self.promoter.set_status(update);
        self.sync_promotion_snapshot();
        applied
    }

    /// Poll the visible promotion state — notably UI- or
    /// restore-requested `Stopping` the driver did not initiate, so
    /// the driver can wind down work it already took and confirm the
    /// genuine end.
    pub(crate) fn promotion_state(&self) -> PromotionState {
        self.promoter.state()
    }

    /// The newest frame the cursor can demand a pre-view baseline
    /// for, with its pair: the offered-but-undrawn frame when the
    /// cursor survives on it (so acquisition precedes the qualifying
    /// draw), else the installed frame. `None` on the gaps page
    /// (whose cursor is parked, not shown), before the first frame,
    /// and whenever the cursor names no row of the candidate.
    pub(super) fn baseline_candidate(&self) -> Option<(Arc<Presentation>, PromotionPair)> {
        if self.state.detail == DetailPage::Gaps {
            return None;
        }
        let selected = self.state.promotion.selected?;
        if let Some(offered) = self.handoff.peek_latest()
            && index_of_pair(&offered, selected).is_some()
        {
            return Some((offered, selected));
        }
        let installed = self.last_frame.as_ref()?;
        if index_of_pair(&installed.presentation, selected).is_some() {
            return Some((Arc::clone(&installed.presentation), selected));
        }
        None
    }

    /// The candidate frame plus cursor pair still needing a pre-view
    /// baseline, if any: `Some` only while enabled, a candidate
    /// carries the cursor, no staged or committed batch covers that
    /// frame AND the selected caller, and the last attempt for it
    /// did not fail. One caller's batch never satisfies another
    /// caller's demand. The driver acquires through the capture and
    /// stages the batch via [`Display::note_baseline_batch`] for the
    /// next draw to commit; a failed attempt is recorded via
    /// [`Display::note_baseline_failed`] so it retries only for a
    /// new frame/caller.
    pub(crate) fn baseline_demand(&self) -> Option<(CaptureId, Arc<Presentation>, PromotionPair)> {
        let capture = self.promoter.capture()?;
        let (frame, pair) = self.baseline_candidate()?;
        if self
            .pending_baseline
            .as_ref()
            .is_some_and(|(batch, covered)| {
                covered.caller() == pair.caller() && batch.matches_view(capture, &frame)
            })
        {
            return None;
        }
        if self
            .committed_baseline
            .as_ref()
            .is_some_and(|(_, batch, covered)| {
                covered.caller() == pair.caller() && batch.matches_view(capture, &frame)
            })
        {
            return None;
        }
        if self
            .baseline_missed
            .as_ref()
            .is_some_and(|(missed, callers)| {
                Arc::ptr_eq(missed, &frame) && callers.contains(&pair.caller())
            })
        {
            return None;
        }
        Some((capture, frame, pair))
    }

    /// Stage the latest acquired pre-view batch for the next draw to
    /// commit with its revision. Staging alone pairs nothing: `d`
    /// cannot see the batch until a draw commits it, so an arrival
    /// after a draw never retrofits the displayed revision. Records
    /// the demanded pair the batch was acquired for: the scheduler
    /// acquires a single target, so that caller is the batch's
    /// coverage for demand, commit and pairing (row truth itself is
    /// re-verified downstream before preparation). A stale staged
    /// batch (another frame's) drops at the next draw and never
    /// pairs; demand for the committing frame persists meanwhile.
    pub(crate) fn note_baseline_batch(
        &mut self,
        batch: Arc<PromotionBaselineBatch>,
        pair: PromotionPair,
    ) {
        self.pending_baseline = Some((batch, pair));
    }

    /// Record a failed acquisition attempt for the demanded caller
    /// on the current candidate frame: demand for it stays quiet
    /// until a new frame arrives, bounding retries to one attempt
    /// per frame/caller. Membership (not just the latest pair), so
    /// A→B→A within one frame never re-arms A; bounded to
    /// [`BASELINE_MISSED_CALLERS_MAX`] callers, stalest dropped
    /// first.
    pub(crate) fn note_baseline_failed(&mut self, pair: PromotionPair) {
        let Some((frame, _)) = self.baseline_candidate() else {
            return;
        };
        let fresh = self
            .baseline_missed
            .as_ref()
            .is_none_or(|(missed, _)| !Arc::ptr_eq(missed, &frame));
        if fresh {
            self.baseline_missed = Some((frame, VecDeque::new()));
        }
        let Some((_, callers)) = self.baseline_missed.as_mut() else {
            return;
        };
        if !callers.contains(&pair.caller()) {
            if callers.len() >= BASELINE_MISSED_CALLERS_MAX {
                callers.pop_front();
            }
            callers.push_back(pair.caller());
        }
    }
}

impl Drop for Display {
    fn drop(&mut self) {
        self.restore();
    }
}
