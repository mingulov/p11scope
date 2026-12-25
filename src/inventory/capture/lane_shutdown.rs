//! SPDX-License-Identifier: GPL-3.0-or-later
//! SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
//! split-from: src/inventory/capture.rs

use super::*;

impl<L> NativeLane<L> {
    /// What the stop will close (before `begin_stop`).
    pub(crate) fn retirement_load<Pin>(&self) -> RetirementLoad
    where
        L: CaptureLane<Pin>,
    {
        RetirementLoad {
            backend: self.capture.backend().backend,
            links: self.capture.live_links().unwrap_or(self.attached),
            endpoints: self.attached,
        }
    }

    /// Whether `disposition` may stop this lane: the read-only half of
    /// `into_finite_stop`, shared with retained-block disposal so both
    /// consult one admission rule.
    pub(super) fn finite_stop_admissible<Pin>(
        &self,
        disposition: NativeStopDisposition,
        control: Option<&CollectionControl>,
    ) -> bool
    where
        L: CaptureLane<Pin>,
    {
        match disposition {
            NativeStopDisposition::Error => true,
            NativeStopDisposition::Completed => self.passes > 0,
            NativeStopDisposition::CancelledScoped => {
                self.passes == 0
                    && matches!(self.capture.scope_coverage(), CaptureScopeCoverage::Cgroup)
                    && control.is_some_and(|control| control.check().is_err())
            }
            NativeStopDisposition::CancelledUnscoped => {
                self.passes == 0
                    && !matches!(self.capture.scope_coverage(), CaptureScopeCoverage::Cgroup)
            }
        }
    }

    /// Admit the same real stop paths as the blocking adapter while keeping
    /// zero-pass rejection owned. No assertion or fabricated pass substitutes
    /// for scoped cancellation, the F9 latch or an original run failure.
    #[allow(clippy::result_large_err)] // A rejected transition returns the original native owner.
    pub(super) fn into_finite_stop<Pin>(
        self,
        disposition: NativeStopDisposition,
        control: Option<&CollectionControl>,
    ) -> std::result::Result<NativeStop<L>, Self>
    where
        L: CaptureLane<Pin>,
    {
        if self.finite_stop_admissible(disposition, control) {
            Ok(NativeStop::new(self))
        } else {
            Err(self)
        }
    }

    /// The bounded stop (invariant 4). Needs one full pass after
    /// activation: the loop guarantees it before calling (a stop latched
    /// before the first pass completed takes
    /// `stop_cancelled_unscoped_startup` instead).
    pub(crate) fn stop<Pin, H>(self, host: &mut H, second_stop: &dyn Fn() -> bool) -> Stopped<L>
    where
        L: CaptureLane<Pin>,
        H: LaneHost<Pin> + ?Sized,
    {
        debug_assert!(self.passes > 0, "stop before any pass after activation");
        self.stop_after_error(host, second_stop)
    }

    /// A scoped startup stop retires the activated capture without
    /// collecting or inventing a pass. A latched PID/System startup stop
    /// takes the sibling unscoped path; errors use the separate failure
    /// path below.
    pub(super) fn stop_cancelled_scoped_startup<Pin, H>(
        self,
        host: &mut H,
        control: &CollectionControl,
        second_stop: &dyn Fn() -> bool,
    ) -> Stopped<L>
    where
        L: CaptureLane<Pin>,
        H: LaneHost<Pin> + ?Sized,
    {
        debug_assert_eq!(self.passes, 0);
        debug_assert!(matches!(
            self.capture.scope_coverage(),
            CaptureScopeCoverage::Cgroup
        ));
        debug_assert!(control.check().is_err(), "scoped startup must be cancelled");
        self.stop_after_error(host, second_stop)
    }

    /// A latched PID/System startup stop (F9) retires the activated
    /// capture without collecting or inventing a pass: like the scoped
    /// variant, a successful zero-pass stop, not a failure.
    pub(super) fn stop_cancelled_unscoped_startup<Pin, H>(
        self,
        host: &mut H,
        second_stop: &dyn Fn() -> bool,
    ) -> Stopped<L>
    where
        L: CaptureLane<Pin>,
        H: LaneHost<Pin> + ?Sized,
    {
        debug_assert_eq!(self.passes, 0);
        debug_assert!(!matches!(
            self.capture.scope_coverage(),
            CaptureScopeCoverage::Cgroup
        ));
        self.stop_after_error(host, second_stop)
    }

    /// An ordinary failure can precede the first completed pass. Retire
    /// through the same bounded terminal reads without repeating that pass.
    pub(super) fn stop_after_error<Pin, H>(
        mut self,
        host: &mut H,
        second_stop: &dyn Fn() -> bool,
    ) -> Stopped<L>
    where
        L: CaptureLane<Pin>,
        H: LaneHost<Pin> + ?Sized,
    {
        // Tick attach progress buffered before the stop forwards first
        // (evidence of links already held, not new work after the latch).
        self.flush_tick_progress(host);
        // Whatever is still deferred folds now, one credit per drain
        // call, before the coverage ends: no pass will extend it after
        // the latch.
        self.note_stop_backlog(host);
        while host.drain_stop_backlog() {}
        let mut events = std::mem::take(&mut self.pending_events);
        // Nothing is held after a pass; staged first all the same.
        // (The startup drain can hold INFO before the first pass; it
        // stages with the terminal cut below.)
        let (held_events, held_info) = self.stage_held(host);
        events.extend(held_events);
        terminal_sweep::sweep_terminal_lifecycle(&mut self, host, &mut events);
        // The terminal read's coverage half counts only before the end, and
        // only a completed sweep proves it clean: read on (bounded) until
        // one completes.
        let sweep_budget = self.windows.terminal_sweep_budget;
        let mut sweep_deadline = crate::clock::now() + sweep_budget;
        let mut file_wait = FileWait::default();
        loop {
            let terminal = self.read_at_end(second_stop());
            let swept = last_counts_read(&terminal);
            let now = crate::clock::now();
            sweep_deadline =
                file_wait.extend(sweep_deadline, terminal.files.waiting, now, sweep_budget);
            events.extend(
                host.stage_native(
                    NativeBatch::Witness(Box::new(terminal)),
                    &mut self.capture,
                    now_ns(),
                )
                .events,
            );
            if swept || crate::clock::now() >= sweep_deadline {
                break;
            }
        }
        while host.place_last_counts(&mut self.capture) && crate::clock::now() < sweep_deadline {}
        host.end_capture_coverage(now_ns());
        let counting_ended = crate::clock::now();
        self.capture.begin_stop();
        let budget = self.windows.retirement_budget(self.retirement_load());
        let deadline = crate::clock::now() + budget;
        let mut retired = false;
        let mut poll_error: Option<String> = None;
        loop {
            if !retired && poll_error.is_none() {
                match self.capture.poll_retirement(deadline) {
                    Ok(done) => retired = done,
                    Err(error) => poll_error = Some(format!("{error:#}")),
                }
            }
            let batch = self.drain_one();
            let drained = batch.drained();
            let failed = batch.failure.is_some();
            events.extend(
                host.stage_native(NativeBatch::Lifecycle(batch), &mut self.capture, now_ns())
                    .events,
            );
            let settled_poll = retired || poll_error.is_some();
            let expired = crate::clock::now() >= deadline;
            if (settled_poll && drained) || expired {
                if !drained && !failed {
                    host.note_scope_gap(
                        TERMINAL_DRAIN_CUT_SUBJECT.into(),
                        terminal_drain_cut_reason(budget),
                    );
                }
                break;
            }
            if drained {
                crate::clock::sleep(Duration::from_millis(1));
            }
        }
        // The terminal sweep: after stop began, keep reading (bounded)
        // until both traversals complete without gaps, so every row is
        // enrolled and every witnessed row's count gets its last word.
        // Still unsettled per D3: the reads happen after stop began, and
        // retirement may not have closed every link. The last read is the
        // health horizon for rows the terminal read reported. Both
        // traversals restarted at `begin_stop`, so a completed sweep is a
        // generation begun after the retirement boundary; when the budget
        // expires first, the incomplete sweep demotes the retained counts
        // to lower bounds (lossy, never a fresh terminal word) and is
        // reported, never silently exact.
        let refresh_budget = self.windows.terminal_sweep_budget;
        let mut refresh_deadline = crate::clock::now() + refresh_budget;
        let (witness_exact, refresh_exact) = loop {
            let terminal = self.read_at_end(second_stop());
            let exact = terminal_batch_exact(&terminal);
            let now = crate::clock::now();
            refresh_deadline = file_wait.extend(
                refresh_deadline,
                terminal.files.waiting,
                now,
                refresh_budget,
            );
            let witness_exact = terminal.sweep_completed && !terminal.sweep_gaps;
            let refresh_exact = terminal.refresh_sweep_completed
                && !terminal.refresh_sweep_gaps
                && !terminal.files.waiting;
            let receipt = host.stage_native(
                NativeBatch::Witness(Box::new(terminal)),
                &mut self.capture,
                now_ns(),
            );
            events.extend(receipt.events);
            // Owed continuation (re-sight attempts or held exit
            // decisions) keeps the terminal sweep reading within its
            // deadline even once a sweep lands exact: the finish files
            // only work the continuations actually attempted. Past the
            // deadline an exact sweep still finishes (never a
            // refresh-loss misreport); the remaining rows file
            // incomplete, as accounted.
            let owed = receipt.resight_owed || receipt.decision_owed;
            match terminal_refresh_step(exact, owed, crate::clock::now() >= refresh_deadline) {
                TerminalRefreshStep::ReadOn => {}
                TerminalRefreshStep::FinishExact | TerminalRefreshStep::RefreshLoss => {
                    break (witness_exact, refresh_exact);
                }
            }
        };
        if !terminal_pair_exact(witness_exact, refresh_exact) {
            // P1-5 terminal-first: the incomplete sweep is a loss
            // boundary, not a scope gap alone — the retained counts
            // demote to lower bounds (lossy), so the terminal
            // observation withholds quiet over them.
            host.note_refresh_loss(terminal_loss_message(
                witness_exact,
                refresh_exact,
                refresh_budget,
            ));
        }
        // Keymeta Task 7 (spec §17.4): the terminal INFO cut, before
        // the domain finishes. Bounded quanta drain while the stop
        // budget allows, each inside the retirement window; only the
        // last quantum over settled retirement marks terminal, and
        // it carries the settlement. Unsettled retirement, poll
        // errors and retained-link cleanups keep the cut provisional
        // — the retirement gap carries that outcome instead. The cut
        // reports its observed backlog, never certified loss: without
        // producer quiescence (D3 — FD retirement proves no callback
        // quiescence), exact loss is unproven. Every mid-run batch
        // stays provisional.
        // D1: INFO the ticks held stages ahead of the terminal
        // cut, in drain order.
        for info in held_info {
            events.extend(
                host.stage_native(NativeBatch::Info(info), &mut self.capture, now_ns())
                    .events,
            );
        }
        let cleanup = self.capture.cleanup();
        let settled = info_cut_settled(retired, &poll_error, cleanup.as_ref());
        loop {
            let mut info = self.capture.service_info(self.windows.info_stop(deadline));
            let progress = !info.records.is_empty();
            let last = info.complete || crate::clock::now() >= deadline;
            if last {
                info.terminal = settled;
                info.retired = settled;
            }
            events.extend(
                host.stage_native(NativeBatch::Info(info), &mut self.capture, now_ns())
                    .events,
            );
            if last {
                break;
            }
            if !progress {
                crate::clock::sleep(Duration::from_millis(1));
            }
        }
        let domain = self.capture.domain();
        events.extend(
            host.stage_native(NativeBatch::Finish { domain }, &mut self.capture, now_ns())
                .events,
        );
        let scrub = self.capture.info_teardown();
        let detach_done = self.capture.detach_completed();
        let retirement =
            classify_retirement(detach_done, retired, poll_error, cleanup, &scrub, budget);
        if let Retirement::Unsettled(reason) = &retirement {
            host.note_scope_gap(
                "native capture retirement unsettled".into(),
                format!("{reason}{}", retirement_gap_suffix(detach_done)),
            );
        }
        Stopped {
            events,
            summary: LaneSummary {
                retirement,
                backend: self.capture.backend(),
                passes: self.passes,
                attached: self.attached,
                failed: self.failed,
                lifecycle: self.tally,
                lifecycle_high_water_bytes: self.lifecycle_high_water_bytes,
                removal: crate::clock::elapsed(&counting_ended),
            },
            capture: self.capture,
        }
    }
}

/// Bounded retirement of a capture whose start was refused (the auto
/// fallback): close what activation left, then hand it back for drop.
pub(crate) fn retire_refused<Pin, L: CaptureLane<Pin>>(capture: &mut L, budget: Duration) {
    capture.begin_stop();
    let deadline = crate::clock::now() + budget;
    while crate::clock::now() < deadline {
        let discovery = ReadWindow::new(256, crate::clock::now() + Duration::from_millis(10))
            .expect("a positive discovery window");
        let _ = capture.service_discovery(discovery);
        match capture.poll_retirement(deadline) {
            Ok(false) => crate::clock::sleep(Duration::from_millis(1)),
            Ok(true) | Err(_) => break,
        }
    }
}
