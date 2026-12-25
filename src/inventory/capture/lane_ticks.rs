//! SPDX-License-Identifier: GPL-3.0-or-later
//! SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
//! split-from: src/inventory/capture.rs

use super::*;

impl<L> NativeLane<L> {
    /// Keymeta Task 7 (spec §17.4): one INFO quantum from the lane.
    pub(super) fn drain_info<Pin>(&mut self) -> InfoBatch
    where
        L: CaptureLane<Pin>,
    {
        self.capture.service_info(self.windows.discovery())
    }

    /// A tick INFO quantum worth holding (D1): records, malformed
    /// frames, a failure, evidence deltas or errors, a
    /// produced-counter error, or an incomplete drain. Empty complete
    /// quanta stay out of the held batches: their cumulative
    /// produced/consumed counters ride the next content quantum, so
    /// dropping them loses nothing and quiet captures hold no INFO
    /// shells at all.
    pub(super) fn info_quantum_holds(batch: &InfoBatch) -> bool {
        !batch.records.is_empty()
            || batch.malformed > 0
            || batch.failure.is_some()
            || batch.evidence_delta.iter().any(|delta| *delta > 0)
            || batch.evidence_error.is_some()
            || batch.produced_error.is_some()
            || !batch.complete
    }

    /// One service tick between passes (invariant 3): first one
    /// discovery quantum staged at once, then one bounded backlog
    /// extend (buffered for the next pass to forward, so ticks never
    /// flood gaps). Service runs first so a long attach — a Multi link
    /// past the tick's 10 ms admission — never delays the ring: the
    /// ring keeps its cadence and the attach only shifts this tick's
    /// own end. Skips the extend when the backlog is empty or refused.
    pub(crate) fn tick<Pin, H>(&mut self, host: &mut H)
    where
        L: CaptureLane<Pin>,
        H: LaneHost<Pin> + ?Sized,
    {
        let events = self.service(host, 1);
        self.pending_events.extend(events);
        self.tick_extend_backlog(host.capture_targets());
    }

    /// One service tick while the pass's collection runs on its worker
    /// (C5.7): drain up to `pass_quanta` quanta and hold them, in drain
    /// order, for `after_pass`, then — when `extend` — one bounded
    /// backlog extend (buffered for `after_pass` to forward). The caller
    /// passes `extend` false once a stop, deadline, or collection
    /// cancellation pends (F9: no NEW target extension starts after the
    /// stop); the drain still runs either way. Nothing reaches the host
    /// while the catalog is collected: the drain holds (no staging), and
    /// the extend uses only lane-owned backlog plus shared pins cloned
    /// at the last pass — no host method runs, no receipt is noted,
    /// nothing is staged — so the coordinator sees every call in the
    /// order it saw when the ring was serviced only between passes; only
    /// the ring empties sooner and the backlog drains sooner. At
    /// `held_records` records or `held_batches` batches the tick drains
    /// nothing more (the batch bound covers empty quanta, which charge
    /// zero records but still cost a shell); the backlog extend still
    /// runs when asked (it is bounded by its own tick window, not the
    /// held bounds). Ticks take the backlog's prefix without re-sorting;
    /// a cutoff inside a tick returns the prefix tail in facade order,
    /// so the order can drift within one prefix until the next pass
    /// re-sorts (`sort_drain_order` still decides every pass window).
    /// Then one bounded INFO quantum (D1) into held INFO batches,
    /// sharing both caps: its records count in `held_records`, its
    /// shell in `held_batches`. Empty complete quanta hold nothing
    /// (their cumulative counters ride the next content quantum), so
    /// quiet captures behave exactly as before.
    pub(crate) fn collecting_tick<Pin>(&mut self, extend: bool)
    where
        L: CaptureLane<Pin>,
    {
        for _ in 0..self.windows.pass_quanta {
            let room = self.windows.held_records.saturating_sub(self.held_records);
            if room == 0 || self.batches_held() >= self.windows.held_batches {
                break;
            }
            let batch = self.drain_within(self.windows.discovery_at_most(room));
            let more = batch.record_bound_reached || batch.deadline_reached;
            self.held_records += batch.records.len();
            self.held.push(batch);
            if !more {
                break;
            }
        }
        // D1: one bounded INFO quantum per tick into held INFO
        // batches, sharing the held caps with the lifecycle quanta
        // above: a provider-info burst during a slow collection would
        // otherwise overflow the 64 KiB INFO ring and be lost. The
        // pass stages the held batches after the witnesses. Past the
        // caps the tick drains nothing more (the ring keeps the rest,
        // and what it cannot hold is counted lost by the kernel,
        // never dropped here).
        let room = self.windows.held_records.saturating_sub(self.held_records);
        if room > 0 && self.batches_held() < self.windows.held_batches {
            let batch = self
                .capture
                .service_info(self.windows.discovery_at_most(room));
            self.held_records += batch.records.len();
            if Self::info_quantum_holds(&batch) {
                self.held_info.push(batch);
            }
        }
        if extend {
            self.tick_extend_cached();
        }
    }

    /// Lifecycle plus INFO batch shells held (D1): both share the
    /// held-batches cap.
    pub(super) fn batches_held(&self) -> usize {
        self.held.len() + self.held_info.len()
    }

    /// Stages the held quanta in drain order, never rebuilt. Takes
    /// the held INFO batches too — their records share
    /// `held_records`, so the bound resets once — and returns them
    /// for staging after the witnesses (D1).
    pub(super) fn stage_held<Pin, H>(&mut self, host: &mut H) -> (Vec<CallerEvent>, Vec<InfoBatch>)
    where
        L: CaptureLane<Pin>,
        H: LaneHost<Pin> + ?Sized,
    {
        let mut events = Vec::new();
        self.held_records = 0;
        for batch in std::mem::take(&mut self.held) {
            events.extend(
                host.stage_native(NativeBatch::Lifecycle(batch), &mut self.capture, now_ns())
                    .events,
            );
        }
        (events, std::mem::take(&mut self.held_info))
    }

    /// One discovery quantum, counted.
    pub(super) fn drain_one<Pin>(&mut self) -> DiscoveryBatch
    where
        L: CaptureLane<Pin>,
    {
        self.drain_within(self.windows.discovery())
    }

    /// One discovery quantum within `window`, counted.
    pub(super) fn drain_within<Pin>(&mut self, window: ReadWindow) -> DiscoveryBatch
    where
        L: CaptureLane<Pin>,
    {
        let batch = self.capture.service_discovery(window);
        self.loss_seen |= self.tally.note_quantum(&batch);
        self.lifecycle_high_water_bytes = self
            .lifecycle_high_water_bytes
            .max(batch.drain_high_water_bytes);
        batch
    }

    /// One witness read, its loss counters counted.
    pub(super) fn read<Pin>(&mut self) -> WitnessBatch
    where
        L: CaptureLane<Pin>,
    {
        self.read_in(self.windows.witness())
    }

    /// The same for the readings of a stop, which wait for files that are
    /// being read again until the user asks a second time to stop.
    pub(super) fn read_at_end<Pin>(&mut self, asked_twice: bool) -> WitnessBatch
    where
        L: CaptureLane<Pin>,
    {
        self.read_in(self.windows.witness().at_end(asked_twice))
    }

    fn read_in<Pin>(&mut self, window: ReadWindow) -> WitnessBatch
    where
        L: CaptureLane<Pin>,
    {
        let batch = self.capture.read_witnesses(window);
        self.loss_seen |= self.tally.note_health(&batch);
        batch
    }

    /// Whether the next pass starts at once (FB-R5): a lifecycle loss was
    /// found, so a catalog re-walk admits what the lost records would have
    /// announced without waiting out the interval. Bounded: a recovery
    /// rescan is never followed by another, so at most every second pass is
    /// early. The loss itself stays sticky (ruling D4). The rescan is
    /// counted only when its pass starts (`begin_recovery_rescan`).
    pub(crate) fn take_recovery_rescan(&mut self) -> bool {
        if std::mem::take(&mut self.rescanning) || !self.loss_seen {
            return false;
        }
        self.loss_seen = false;
        self.rescanning = true;
        true
    }

    /// A granted recovery rescan's pass starts now.
    pub(crate) fn begin_recovery_rescan(&mut self) {
        self.tally.recovery_rescans += 1;
    }

    /// Up to `quanta` discovery quanta, each staged as drained, in order.
    pub(super) fn service<Pin, H>(&mut self, host: &mut H, quanta: usize) -> Vec<CallerEvent>
    where
        L: CaptureLane<Pin>,
        H: LaneHost<Pin> + ?Sized,
    {
        let mut events = Vec::new();
        for _ in 0..quanta {
            let batch = self.drain_one();
            let more = batch.record_bound_reached || batch.deadline_reached;
            events.extend(
                host.stage_native(NativeBatch::Lifecycle(batch), &mut self.capture, now_ns())
                    .events,
            );
            if !more {
                break;
            }
        }
        events
    }
}
