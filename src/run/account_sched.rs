//! SPDX-License-Identifier: GPL-3.0-or-later
//! SPDX-FileCopyrightText: 2026 Denis Mingulov
//! split-from: src/run.rs

use super::*;

pub(crate) enum SchedulingPhase {
    Discovery,
    DiscoveryTerminal,
    Drain,
    Maps,
    Render,
    Detach,
}

/// Capture-lifetime consumer-scheduling counters. The loss splits are
/// sampled at loop end (capture phase) and at the terminal snapshot
/// (quiesce + terminal-drain window; the `detach_*` names are kept for
/// schema stability but the window ends before the post-publication
/// detach); everything else accumulates per tick.
#[derive(Debug)]
pub(crate) struct SchedulingAccumulator {
    pub(super) drain_repolls: u64,
    pub(super) drain_budget_exhaustions: u64,
    pub(super) last_backlog: bool,
    /// What the capture had taken off the EVENTS ring at the last wait.
    pub(super) taken_at_wait: Option<u64>,
    /// This tick's discovery-backlog pass both progressed and left more
    /// retained work: the tick sleeps nothing, like a drain backlog. Reset
    /// at every gate decision; only the tick's own backlog pass sets it.
    pub(super) last_discovery_backlog: bool,
    pub(super) last_drain_end: Option<Instant>,
    pub(super) loop_ended: bool,
    pub(super) max_inter_drain_gap_ms: u64,
    pub(super) discovery_deferrals: u64,
    pub(super) phase_discovery_ms: u64,
    pub(super) phase_discovery_terminal_ms: u64,
    pub(super) phase_drain_ms: u64,
    pub(super) phase_maps_ms: u64,
    pub(super) phase_render_ms: u64,
    pub(super) phase_detach_ms: u64,
    pub(super) capture_event_loss: u64,
    pub(super) detach_event_loss: u64,
    pub(super) capture_discovery_loss: u64,
    pub(super) detach_discovery_loss: u64,
    pub(super) terminal_drain_truncated: bool,
    pub(super) sink_stall_ms: u64,
    pub(super) sink_timeouts: u64,
    pub(super) sink_dropped_bytes: u64,
    pub(super) attach_mono_ns: Option<u64>,
    pub(super) loop_start_mono_ns: Option<u64>,
    pub(super) loop_end_mono_ns: Option<u64>,
    pub(super) loop_end_reason: &'static str,
    pub(super) longrun: crate::longrun::LongRunDetector,
    pub(super) longrun_first_loss_sampled: bool,
    pub(super) longrun_first_loss_unavailable: bool,
    /// Run-side stage spans (drain; the engine's scan..cleanup spans merge
    /// in at snapshot via [`SchedulingAccumulator::sync_engine_stages`]).
    pub(super) stage: crate::timing::StageTimings,
    /// Last-synced copy of the engine's stage totals (replaced, never
    /// merged: the engine's accumulator is cumulative).
    pub(super) engine_stage: crate::timing::StageTimings,
    /// Bounded inter-drain gap distribution, fed alongside the maximum.
    pub(super) gaps: crate::timing::GapHistogram,
    /// Capture-process resource timeline.
    pub(super) resource: crate::timing::ResourceTimeline,
    pub(super) ticks_since_resource_sample: u64,
    /// Last-synced newcomer queue-age evidence (replaced per snapshot).
    pub(super) newcomer: crate::timing::NewcomerStats,
    /// Last-synced batch-tail publication counters (replaced per snapshot).
    pub(super) tail_publishes: u64,
    pub(super) tail_skips: u64,
}

impl Default for SchedulingAccumulator {
    fn default() -> Self {
        Self {
            drain_repolls: 0,
            drain_budget_exhaustions: 0,
            last_backlog: false,
            taken_at_wait: None,
            last_discovery_backlog: false,
            last_drain_end: None,
            loop_ended: false,
            max_inter_drain_gap_ms: 0,
            discovery_deferrals: 0,
            phase_discovery_ms: 0,
            phase_discovery_terminal_ms: 0,
            phase_drain_ms: 0,
            phase_maps_ms: 0,
            phase_render_ms: 0,
            phase_detach_ms: 0,
            capture_event_loss: 0,
            detach_event_loss: 0,
            capture_discovery_loss: 0,
            detach_discovery_loss: 0,
            terminal_drain_truncated: false,
            sink_stall_ms: 0,
            sink_timeouts: 0,
            sink_dropped_bytes: 0,
            attach_mono_ns: None,
            loop_start_mono_ns: None,
            loop_end_mono_ns: None,
            loop_end_reason: crate::render::LOOP_END_UNSTARTED,
            longrun: crate::longrun::LongRunDetector::default(),
            longrun_first_loss_sampled: false,
            longrun_first_loss_unavailable: false,
            stage: crate::timing::StageTimings::new(),
            engine_stage: crate::timing::StageTimings::new(),
            gaps: crate::timing::GapHistogram::new(),
            resource: crate::timing::ResourceTimeline::new(),
            ticks_since_resource_sample: 0,
            newcomer: crate::timing::NewcomerStats::new(),
            tail_publishes: 0,
            tail_skips: 0,
        }
    }
}

impl SchedulingAccumulator {
    pub(super) fn note_longrun_tick(&mut self, tick: u64, elapsed: Duration) {
        if !self.loop_ended {
            // Round up for the diagnostic bound: 1895ms + 1ns is over it.
            let ms = elapsed
                .as_nanos()
                .div_ceil(1_000_000)
                .min(u128::from(u64::MAX)) as u64;
            self.longrun.note_tick(tick, ms);
        }
    }

    pub(super) fn note_longrun_first_loss(
        &mut self,
        event_loss: Option<u64>,
        discovery_loss: u64,
        expects_events: bool,
    ) {
        if self.loop_ended || self.longrun_first_loss_sampled {
            return;
        }
        self.longrun_first_loss_sampled = true;
        self.longrun_first_loss_unavailable = expects_events && event_loss.is_none();
        self.longrun
            .note_first_drain_loss(event_loss, discovery_loss);
    }

    pub(super) fn longrun_report(
        &self,
        end_loss_available: bool,
    ) -> Option<crate::longrun::LongRunReport> {
        if !self.loop_ended
            || !self.longrun_first_loss_sampled
            || self.longrun_first_loss_unavailable
            || !end_loss_available
        {
            return None;
        }
        let report = self
            .longrun
            .finish(self.capture_event_loss, self.capture_discovery_loss);
        (report.ticks_observed > 0).then_some(report)
    }

    pub(super) fn longrun_line(&self, end_loss_available: bool) -> String {
        self.longrun_report(end_loss_available).map_or_else(
            || "p11scope: longrun: unavailable (no completed tick or complete loss samples)".into(),
            |report| report.report_line(),
        )
    }

    /// True when the long-run detector has findings worth warning
    /// about. A clean or unavailable detector stays behind the
    /// diagnostics gate; findings always print.
    pub(super) fn longrun_has_findings(&self, end_loss_available: bool) -> bool {
        self.longrun_report(end_loss_available)
            .is_some_and(|report| !report.is_clean())
    }

    pub(crate) fn note_live_drain(&mut self, outcome: &ReadyOutcome) {
        self.drain_repolls = self.drain_repolls.saturating_add(outcome.repolls);
        if outcome.budget_exhausted {
            self.drain_budget_exhaustions = self.drain_budget_exhaustions.saturating_add(1);
        }
        self.last_backlog = outcome.may_remain;
    }

    pub(crate) fn note_terminal_drain(&mut self, may_remain: bool) {
        self.terminal_drain_truncated = may_remain;
        self.last_backlog = false;
    }

    /// Records this tick's discovery-backlog outcome for the idle wait:
    /// only a pass that both progressed and left retained work sleeps
    /// nothing, like a drain backlog. A stuck pass returns to the normal
    /// readiness wait.
    pub(crate) fn note_discovery_backlog(
        &mut self,
        outcome: &crate::discovery::engine::BacklogOutcome,
    ) {
        self.last_discovery_backlog = outcome.pending && outcome.progressed;
    }

    /// Starts a tick with no discovery backlog noted.
    pub(crate) fn clear_discovery_backlog(&mut self) {
        self.last_discovery_backlog = false;
    }

    #[cfg(test)]
    pub(crate) fn discovery_backlog_noted(&self) -> bool {
        self.last_discovery_backlog
    }

    /// Carries the engine's live-discovery frame-deferral count (F4) into
    /// the snapshot. Callers sync before every snapshot on an engine-owned
    /// capture path; captures with no engine keep the default 0.
    pub(crate) fn sync_discovery_deferrals(&mut self, engine: &Engine) {
        self.discovery_deferrals = engine.discovery_deferrals();
    }

    /// Carries the engine's cumulative stage totals into the snapshot
    /// (replaced, never merged). Callers sync before every snapshot on an
    /// engine-owned capture path, next to the deferral sync.
    pub(crate) fn sync_engine_stages(&mut self, engine: &Engine) {
        self.engine_stage = engine.stage_timings().clone();
    }

    /// Carries the engine's newcomer queue-age evidence into the snapshot,
    /// sampling pending ages at `now_ns` (the caller's clock poll).
    pub(crate) fn sync_newcomer_stats(&mut self, engine: &Engine, now_ns: Option<u64>) {
        self.note_newcomer_stats(engine.newcomer_stats(now_ns));
    }

    /// Records newcomer queue-age evidence from a sampled snapshot,
    /// for callers (and tests) that already hold the stats. The
    /// long-run detector keeps the latest point-in-time beside the
    /// snapshot copy, so a queue stalled at loop end warns.
    pub(crate) fn note_newcomer_stats(&mut self, stats: crate::timing::NewcomerStats) {
        self.newcomer = stats;
        self.longrun
            .note_newcomer(self.newcomer.pending, self.newcomer.oldest_pending_age_ms);
    }

    /// Carries the kernel identity health (COOKIE_CTL) into the
    /// long-run detector: a spent lifetime budget blinds the capture
    /// to new processes, so the loop-end line must name it. Per-tick
    /// callers skip the call when the read fails, so a failed tick
    /// keeps the last synced sample; loop-end callers must use
    /// [`Self::sync_identity_health_result`] instead so a failed final
    /// read marks the tail unread rather than yielding a stale clean.
    pub(crate) fn sync_identity_health(&mut self, control: &crate::metrics::KernelControl) {
        self.longrun.note_identity_budget(
            control.identity_budget_exhausted,
            control.identity_unavailable,
        );
    }

    /// One trace tick's own control read. A failed read keeps the last
    /// good sample; the loop end uses [`Self::sync_identity_health_result`].
    pub(crate) fn keep_identity_sample<E>(
        &mut self,
        read: Result<crate::metrics::KernelControl, E>,
    ) {
        if let Ok(control) = read {
            self.sync_identity_health(&control);
        }
    }

    /// Records one loop-end identity-health read result in the
    /// long-run detector: success refreshes the last-good sample,
    /// failure marks the tail unread while the counts stand, so a
    /// prior healthy sample cannot yield clean and a run that never
    /// sampled reports unknown. Both capture loops route their final
    /// independent control read through this helper.
    pub(crate) fn sync_identity_health_result<E>(
        &mut self,
        result: Result<crate::metrics::KernelControl, E>,
    ) {
        match result {
            Ok(control) => self.sync_identity_health(&control),
            Err(_) => self.longrun.note_identity_unread(),
        }
    }

    /// Carries one tick snapshot's identity health into the long-run
    /// detector, keeping the last good sample: a snapshot whose
    /// COOKIE_CTL cell read unknown contributes nothing, while
    /// unrelated unknown EVIDENCE cells never block a readable
    /// control.
    pub(crate) fn sync_identity_evidence(&mut self, kernel: &crate::metrics::KernelEvidence) {
        if kernel.unknown_cells & crate::metrics::LEGACY_UNKNOWN_COOKIE == 0 {
            self.sync_identity_health(&kernel.control);
        }
    }

    /// Carries the engine's batch-tail publication counters into the
    /// snapshot (executed vs skipped-as-redundant).
    pub(crate) fn sync_tail_stats(&mut self, engine: &Engine) {
        (self.tail_publishes, self.tail_skips) = engine.tail_stats();
    }

    /// Records one run-side stage span (drain; the terminal settle records
    /// cleanup). Injected clock, scheduler style.
    pub(crate) fn span_stage(
        &mut self,
        stage: crate::timing::StageKind,
        op: &'static str,
        start_ns: Option<u64>,
        end_ns: Option<u64>,
    ) {
        self.stage.span(stage, op, start_ns, end_ns);
    }

    /// Samples the capture-process resources at a defined point.
    pub(crate) fn sample_resource(&mut self, point: crate::timing::ResourcePoint) {
        self.note_resource(point, crate::timing::read_resource_sample());
    }

    /// Records a capture-process resource sample taken elsewhere (the start
    /// point is sampled before discovery, outside the loops).
    pub(crate) fn note_resource(
        &mut self,
        point: crate::timing::ResourcePoint,
        sample: crate::timing::ResourceSample,
    ) {
        self.resource.note(point, sample);
    }

    /// Samples the periodic resource point every
    /// [`crate::timing::RESOURCE_SAMPLE_EVERY_N_TICKS`] ticks. Callers pass
    /// each tick once, in order.
    pub(crate) fn maybe_sample_resource_periodic(&mut self) {
        self.ticks_since_resource_sample = self.ticks_since_resource_sample.saturating_add(1);
        if self.ticks_since_resource_sample >= crate::timing::RESOURCE_SAMPLE_EVERY_N_TICKS {
            self.ticks_since_resource_sample = 0;
            self.sample_resource(crate::timing::ResourcePoint::Periodic);
        }
    }

    pub(crate) fn note_sink_drops(&mut self, drops: &crate::sink::SinkDrops) {
        self.sink_stall_ms = self.sink_stall_ms.saturating_add(drops.stall_ms);
        self.sink_timeouts = self.sink_timeouts.saturating_add(drops.timeouts);
        self.sink_dropped_bytes = self.sink_dropped_bytes.saturating_add(drops.dropped_bytes);
    }

    pub(crate) fn note_drain_at(&mut self, now: Instant) {
        if self.loop_ended {
            return;
        }
        if let Some(last) = self.last_drain_end {
            let gap = now.saturating_duration_since(last);
            let gap_ms = gap.as_millis();
            self.longrun
                .note_gap(gap.as_nanos().div_ceil(1_000_000).min(u128::from(u64::MAX)) as u64);
            let gap_ms = gap_ms.min(u128::from(u64::MAX)) as u64;
            self.max_inter_drain_gap_ms = self.max_inter_drain_gap_ms.max(gap_ms);
            self.gaps.observe_ms(gap_ms);
        }
        self.last_drain_end = Some(now);
    }

    pub(crate) fn add_phase(&mut self, phase: SchedulingPhase, elapsed: Duration) {
        let ms = elapsed.as_millis().min(u128::from(u64::MAX)) as u64;
        let slot = match phase {
            SchedulingPhase::Discovery => &mut self.phase_discovery_ms,
            SchedulingPhase::DiscoveryTerminal => &mut self.phase_discovery_terminal_ms,
            SchedulingPhase::Drain => &mut self.phase_drain_ms,
            SchedulingPhase::Maps => &mut self.phase_maps_ms,
            SchedulingPhase::Render => &mut self.phase_render_ms,
            SchedulingPhase::Detach => &mut self.phase_detach_ms,
        };
        *slot = slot.saturating_add(ms);
    }

    /// Authoritative attach-completion stamp (T2, G-14): the session's
    /// attach timestamp, read once the session is fully attached.
    pub(crate) fn note_attach(&mut self, at_mono_ns: Option<u64>) {
        self.attach_mono_ns = at_mono_ns;
    }

    /// Authoritative capture-loop-start stamp (T2, G-14).
    pub(crate) fn note_loop_start(&mut self, at_mono_ns: Option<u64>) {
        self.loop_start_mono_ns = at_mono_ns;
    }

    pub(crate) fn note_loop_end(
        &mut self,
        event_loss: u64,
        discovery_loss: u64,
        at_mono_ns: Option<u64>,
        reason: &'static str,
    ) {
        self.capture_event_loss = event_loss;
        self.capture_discovery_loss = discovery_loss;
        self.loop_end_mono_ns = at_mono_ns;
        self.loop_end_reason = reason;
        self.loop_ended = true;
    }

    /// Records the terminal-snapshot loss readings as the post-loop-end
    /// share: the losses accrued after the capture loop ended through the
    /// terminal snapshot (the quiesce + terminal-drain window), excluding
    /// anything lost during or after the post-publication producer detach.
    pub(crate) fn note_terminal(&mut self, event_loss: u64, discovery_loss: u64) {
        self.detach_event_loss = event_loss.saturating_sub(self.capture_event_loss);
        self.detach_discovery_loss = discovery_loss.saturating_sub(self.capture_discovery_loss);
    }

    /// Whether the capture took anything off the EVENTS ring since the last
    /// wait, by the session's running total.
    pub(super) fn took_since_last_wait(&mut self, taken: Option<u64>) -> bool {
        std::mem::replace(&mut self.taken_at_wait, taken) != taken
    }

    pub(crate) fn last_drain_had_backlog(&self) -> bool {
        self.last_backlog
    }

    pub(crate) fn last_discovery_backlog(&self) -> bool {
        self.last_discovery_backlog
    }

    pub(crate) fn snapshot(&self, terminal_bound: u64) -> render::SchedulingEvidence {
        // The run-side spans (drain) plus the last-synced engine spans
        // (scan..cleanup): one merged view per snapshot.
        let mut merged_stages = self.stage.clone();
        merged_stages.merge(&self.engine_stage);
        render::SchedulingEvidence {
            drain_repolls: self.drain_repolls,
            drain_budget_exhaustions: self.drain_budget_exhaustions,
            capture_event_loss: self.capture_event_loss,
            detach_event_loss: self.detach_event_loss,
            capture_discovery_loss: self.capture_discovery_loss,
            detach_discovery_loss: self.detach_discovery_loss,
            terminal_drain_bound: terminal_bound,
            terminal_drain_truncated: self.terminal_drain_truncated,
            sink_policy: render::SINK_POLICY_BOUNDED_WAIT_DROP,
            sink_stall_ms: self.sink_stall_ms,
            sink_timeouts: self.sink_timeouts,
            sink_dropped_bytes: self.sink_dropped_bytes,
            phase_ms: render::SchedulingPhaseMs {
                discovery: self.phase_discovery_ms,
                discovery_terminal: self.phase_discovery_terminal_ms,
                drain: self.phase_drain_ms,
                maps: self.phase_maps_ms,
                render: self.phase_render_ms,
                detach: self.phase_detach_ms,
            },
            phase_mono_ns: render::PhaseMonoNs {
                attach_mono_ns: self.attach_mono_ns,
                loop_start_mono_ns: self.loop_start_mono_ns,
                loop_end_mono_ns: self.loop_end_mono_ns,
                loop_end_reason: self.loop_end_reason,
            },
            max_inter_drain_gap_ms: self.max_inter_drain_gap_ms,
            discovery_deferrals: self.discovery_deferrals,
            stage_ms: stage_ms_of(&merged_stages),
            stage_invocations: stage_invocations_of(&merged_stages),
            stage_unknown_clock: merged_stages.unknown_clock(),
            stage_untimed_ms: merged_stages.untimed_ns() / 1_000_000,
            longest_op: longest_op_of(&merged_stages),
            inter_drain_gap: render::InterDrainGapEvidence {
                samples: self.gaps.samples(),
                p50_ms: self.gaps.p50_ms(),
                p99_ms: self.gaps.p99_ms(),
                max_ms: self.gaps.max_ms(),
            },
            newcomer_queue: render::NewcomerQueueEvidence {
                admitted: self.newcomer.admitted,
                admitted_unknown: self.newcomer.admitted_unknown,
                max_admitted_age_ms: self.newcomer.max_admitted_age_ms,
                mean_admitted_age_ms: self.newcomer.mean_admitted_age_ms(),
                pending: self.newcomer.pending,
                oldest_pending_age_ms: self.newcomer.oldest_pending_age_ms,
                dropped: self.newcomer.dropped,
                dropped_unknown: self.newcomer.dropped_unknown,
                max_dropped_age_ms: self.newcomer.max_dropped_age_ms,
                marks_dropped: self.newcomer.marks_dropped,
            },
            resource: resource_evidence_of(&self.resource, crate::timing::read_peak_rss_kb()),
            tail_publishes: self.tail_publishes,
            tail_skips: self.tail_skips,
        }
    }
}
