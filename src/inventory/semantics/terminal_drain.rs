//! SPDX-License-Identifier: GPL-3.0-or-later
//! SPDX-FileCopyrightText: 2026 Denis Mingulov
//! split-from: src/inventory/semantics.rs

use super::*;

/// Bounded terminal drain quanta per owned cursor (H0's fair terminal
/// poll bound) and records per quantum (one H0 collection quantum).
pub(crate) const TERMINAL_DRAIN_QUANTA: usize = 16;
pub(crate) const TERMINAL_DRAIN_QUANTUM: usize = 1024;

/// Keep the complete original envelope on any unproved terminal result. This
/// is process-exit retention, never a fabricated native settlement receipt.
pub(super) fn release_terminal_owner<T>(
    owner: T,
    result: anyhow::Result<()>,
) -> anyhow::Result<()> {
    if result.is_ok() {
        drop(owner);
    } else {
        std::mem::forget(owner);
    }
    result
}

/// One bounded cursor drain's outcome: records consumed (routed calls
/// come back as batches through `on_batch`; the remainder counts as
/// unrouted), whether the producer moved past Q, whether work remains,
/// and whether the read itself failed.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub(crate) struct LaneDrainOutcome {
    pub records: u64,
    pub post_q: bool,
    pub backlog: bool,
    pub failed: bool,
}

/// The terminal sequence's outcome. `q` holds the proven producer
/// positions; `final_drain` is true only when quiescence was proven,
/// both owned cursors drained exactly to Q, no post-Q writer appeared
/// and no semantic loss was declared.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct SemanticStopSummary {
    pub quiesced: bool,
    pub waited: Duration,
    pub q: Option<TerminalQuiescence>,
    pub drain_batches: usize,
    pub quiesce_refusals: u64,
    pub post_q_events: bool,
    pub post_q_discovery: bool,
    pub unrouted_returns: u64,
    pub continuity_cuts: u64,
    pub semantic_loss: bool,
    pub final_drain: bool,
}

/// The terminal stash drain: quiet refresh evidence stashed since
/// the last tick merges into terminal quanta (a stop before the next
/// tick must not strand it), with receipt/outcome merge shed
/// disclosed through the lane's refusal counter. Disclosure shed
/// rides the report's carried counter to the ledger instead.
pub(super) struct LiveStashDrain<'a> {
    pub(super) stash: &'a mut RefreshReceiptStash,
    pub(super) scans: &'a mut ScanLedger,
}

/// The live terminal stop I/O: the lane's own Session and H0 driver.
/// DISCOVERY servicing and remainder drains touch only this lane's
/// cursors; nothing here stages Inventory-domain authority. The
/// [`LiveCommittingDrain`] backend and [`finish_semantic_stop`] drive
/// these operations directly.
pub(super) struct LiveStopIo<'a> {
    pub(super) session: &'a mut Session,
    pub(super) capture: &'a mut SemanticCapture,
    pub(super) pins: Vec<Arc<PidPin>>,
    pub(super) domain: NativeDomainId,
    pub(super) stash: Option<LiveStashDrain<'a>>,
}

impl LiveStopIo<'_> {
    fn request_stop(&self) {
        self.session.stop_gate().request_stop();
    }

    fn quiescent(&self) -> bool {
        self.session.stop_gate().quiescent()
    }

    pub(super) fn service_quantum(&mut self) -> Result<Option<SemanticBatch>, SemanticRefusal> {
        // H0 services this lane's bounded DISCOVERY and EVENTS prefixes through
        // the same retained readers during both live and terminal collection.
        let mut report = self
            .capture
            .tick(&mut *self.session, &self.pins)
            .map_err(|_| SemanticRefusal::Unavailable)?;
        // Quiet evidence stashed since the last tick joins this
        // terminal quantum behind its own: a stop before the next tick
        // still registers it. The merge runs before the emptiness
        // check, so stashed-only evidence still produces a batch.
        if let Some(drain) = self.stash.as_mut() {
            let shed = merge_stash_into_report(drain.stash, &mut report);
            drain.scans.note_shed(shed);
        }
        if report.is_quiet() {
            return Ok(None);
        }
        SemanticBatch::from_tick_report(self.domain, report, Vec::new(), now_ns()).map(Some)
    }

    fn positions(&mut self) -> Option<[(usize, usize); 2]> {
        let events = self.session.event_drain_positions().ok()?;
        let discovery = self.session.discovery_positions().ok()?;
        Some([
            (events.consumer, events.producer),
            (discovery.consumer, discovery.producer),
        ])
    }

    fn drain_events_to(&mut self, stop: usize, quantum: usize) -> LaneDrainOutcome {
        let mut records = 0;
        let drained = (|| -> anyhow::Result<(bool, bool)> {
            let (drain, table) = self.session.event_drain_with_object_table()?;
            // The stop-time drain counts through the same gate as live
            // collection: only the attested allowlisted lane decodes
            // 608-byte records (bare decode stays 368-only, so the plain
            // stop poll would strand them as malformed here).
            match table {
                Some(table) => crate::events::poll_object_records_to_position(
                    drain,
                    stop,
                    Some(quantum),
                    table,
                    |_| {
                        records += 1;
                        std::ops::ControlFlow::Continue(())
                    },
                ),
                None => crate::events::poll_records_to_position(drain, stop, Some(quantum), |_| {
                    records += 1;
                    std::ops::ControlFlow::Continue(())
                }),
            }
        })();
        match drained {
            Ok((post_q, backlog)) => LaneDrainOutcome {
                records,
                post_q,
                backlog,
                failed: false,
            },
            Err(_) => LaneDrainOutcome {
                records,
                post_q: false,
                backlog: true,
                failed: true,
            },
        }
    }

    fn drain_discovery_to(&mut self, stop: usize, quantum: usize) -> LaneDrainOutcome {
        match self.session.collect_discovery_to_position(stop, quantum) {
            Ok((records, _, post_q, backlog)) => LaneDrainOutcome {
                records: records.len() as u64,
                post_q,
                backlog,
                failed: false,
            },
            Err(_) => LaneDrainOutcome {
                records: 0,
                post_q: false,
                backlog: true,
                failed: true,
            },
        }
    }

    pub(super) fn finish_h0(&mut self) -> SemanticBatch {
        let report = self.capture.stop();
        SemanticBatch::from_tick_report(self.domain, report, Vec::new(), now_ns())
            .expect("H0 stop batches respect lane bounds")
    }
}

/// One terminal stop-io over the live lane's parts, built per quantum
/// so the lane borrows release for the commit between quanta.
pub(super) fn terminal_io_for<'a>(
    live: &'a mut LiveLane,
    domain: NativeDomainId,
    pins: &[Arc<PidPin>],
) -> LiveStopIo<'a> {
    LiveStopIo {
        session: &mut live.session,
        capture: &mut live.capture,
        pins: pins.to_vec(),
        domain,
        stash: Some(LiveStashDrain {
            stash: &mut live.stashed_refresh,
            scans: &mut live.scans,
        }),
    }
}

/// The production terminal-drain backend: servicing, committing and
/// cursor operations behind one interface, so the drain phases below
/// run identically over the live lane and (in tests) substituted H0
/// I/O. Only I/O is substituted; the phases and every commit are the
/// shared production path.
pub(crate) trait CommittingDrainBackend {
    /// Gate the producer immediately (idempotent).
    fn request_stop(&mut self);
    fn quiescent(&mut self) -> bool;
    /// Whether stashed evidence awaits a quantum: a stop before the
    /// next tick must not strand it, so the drain flushes one quantum
    /// first when this holds.
    fn has_pending_evidence(&mut self) -> bool;
    /// Service one bounded audited H0 quantum and commit its batch
    /// promptly through the running lane. `Ok(true)` is a committed
    /// batch, `Ok(false)` a quiet tick, `Err` a quiesce refusal (the
    /// wait continues).
    fn service_and_commit(&mut self) -> Result<bool, SemanticRefusal>;
    /// Current (consumer, producer) for the owned EVENTS and DISCOVERY
    /// cursors, in that order. `None` is an unreadable ring.
    fn positions(&mut self) -> Option<[(usize, usize); 2]>;
    /// Bounded EVENTS remainder drain to `stop`: records H0 never
    /// routed count as unrouted; post-Q movement is reported, never
    /// silently consumed.
    fn drain_events_to(&mut self, stop: usize, quantum: usize) -> LaneDrainOutcome;
    /// Bounded DISCOVERY drain to `stop`: cursor servicing only, the
    /// records feed no authority.
    fn drain_discovery_to(&mut self, stop: usize, quantum: usize) -> LaneDrainOutcome;
}

/// The production terminal drain phases over any
/// [`CommittingDrainBackend`]: gate immediately, run bounded audited
/// H0 work while waiting up to `budget` for Q, capture both producer
/// positions at proven Q and drain the same owned cursors to those
/// positions in bounded quanta: `quanta` of them, and more while `budget`
/// still has time. Every serviced batch commits
/// promptly — through the running lane, before the next quantum —
/// instead of buffering through the wait: a drained receipt
/// otherwise expires (2s pending window) inside a long quiescence
/// wait (5s budget) before validation. On unproven Q or a read
/// failure, positive history is preserved, semantic loss is declared,
/// and only one explicitly bounded poll drains each cursor.
pub(crate) fn run_committing_drain(
    backend: &mut impl CommittingDrainBackend,
    budget: Duration,
    quanta: usize,
    quantum: usize,
    mut now: impl FnMut() -> Instant,
) -> SemanticStopSummary {
    let mut summary = SemanticStopSummary {
        quiesced: false,
        waited: Duration::ZERO,
        q: None,
        drain_batches: 0,
        quiesce_refusals: 0,
        post_q_events: false,
        post_q_discovery: false,
        unrouted_returns: 0,
        continuity_cuts: 0,
        semantic_loss: false,
        final_drain: false,
    };
    backend.request_stop();
    // A stop before the next tick must not strand stashed quiet
    // evidence: flush it through one terminal quantum first, since
    // the quiesce wait below may service nothing on immediate Q.
    if backend.has_pending_evidence() {
        match backend.service_and_commit() {
            Ok(true) => summary.drain_batches += 1,
            Ok(false) => {}
            Err(_) => summary.quiesce_refusals += 1,
        }
    }
    let start = now();
    summary.quiesced = loop {
        if backend.quiescent() {
            break true;
        }
        if now().saturating_duration_since(start) >= budget {
            break false;
        }
        match backend.service_and_commit() {
            Ok(true) => summary.drain_batches += 1,
            Ok(false) => {}
            Err(_) => summary.quiesce_refusals += 1,
        }
    };
    summary.waited = now().saturating_duration_since(start);
    if summary.quiesced {
        match backend.positions() {
            Some(current) => {
                let q = TerminalQuiescence {
                    events_q: current[0].1,
                    discovery_q: current[1].1,
                };
                summary.q = Some(q);
                let mut reached = current[0].0 >= q.events_q && current[1].0 >= q.discovery_q;
                // A full ring takes more than `quanta` steps: they go on while
                // the stop has time and the reader gets further.
                let (mut steps, mut idle, mut at) = (0, 0, current);
                while !reached
                    && (steps < quanta
                        || (idle < quanta && now().saturating_duration_since(start) < budget))
                {
                    steps += 1;
                    match backend.service_and_commit() {
                        Ok(true) => summary.drain_batches += 1,
                        Ok(false) => {}
                        Err(_) => summary.quiesce_refusals += 1,
                    }
                    match backend.positions() {
                        Some(current) => {
                            idle = if current == at { idle + 1 } else { 0 };
                            at = current;
                            reached = current[0].0 >= q.events_q && current[1].0 >= q.discovery_q;
                        }
                        None => {
                            summary.semantic_loss = true;
                            break;
                        }
                    }
                }
                if !summary.semantic_loss {
                    let events = backend.drain_events_to(q.events_q, quantum);
                    let discovery = backend.drain_discovery_to(q.discovery_q, quantum);
                    summary.post_q_events = events.post_q;
                    summary.post_q_discovery = discovery.post_q;
                    summary.unrouted_returns =
                        summary.unrouted_returns.saturating_add(events.records);
                    if events.failed || discovery.failed {
                        summary.semantic_loss = true;
                    } else if reached
                        && !events.backlog
                        && !discovery.backlog
                        && !events.post_q
                        && !discovery.post_q
                    {
                        summary.final_drain = true;
                    }
                }
            }
            None => summary.semantic_loss = true,
        }
    }
    if !summary.quiesced || summary.semantic_loss {
        // Unproven Q or a read failure: preserve positive history,
        // declare semantic loss, and drain only one explicitly bounded
        // poll per cursor under the existing terminal bound.
        summary.semantic_loss = true;
        if let Some(current) = backend.positions() {
            let events = backend.drain_events_to(current[0].1, quantum);
            let _ = backend.drain_discovery_to(current[1].1, quantum);
            summary.unrouted_returns = summary.unrouted_returns.saturating_add(events.records);
        }
    }
    if summary.post_q_events {
        eprintln!(
            "p11scope: terminal semantic EVENTS drain: post-quiescence record past the Q \
             positions (ungated writer)"
        );
    }
    if summary.post_q_discovery {
        eprintln!(
            "p11scope: terminal semantic DISCOVERY drain: post-quiescence record past the Q \
             positions (ungated writer)"
        );
    }
    summary
}

/// The live lane the committing drain wrapper checked: liveness
/// cannot lapse mid-drain, since nothing here unsets it.
pub(super) fn expect_live_drain_lane(lane: &mut AttestedSemanticLane) -> &mut LiveLane {
    lane.live
        .as_mut()
        .expect("committing drain needs a live lane")
}

/// The live [`CommittingDrainBackend`]: the lane's own Session and H0
/// driver plus the committing coordinator. Servicing borrows the lane
/// per quantum and releases for the commit between quanta, so each
/// batch commits through the lane's validation authority; holding
/// one stop-io borrow across the whole drain cannot commit mid-drain.
pub(super) struct LiveCommittingDrain<'a> {
    pub(super) lane: &'a mut AttestedSemanticLane,
    pub(super) coordinator: &'a mut InventoryCoordinator<OsProcessSource>,
    pub(super) pins: &'a [Arc<PidPin>],
}

impl CommittingDrainBackend for LiveCommittingDrain<'_> {
    fn request_stop(&mut self) {
        let domain = self.lane.domain;
        let pins = self.pins;
        let live = expect_live_drain_lane(self.lane);
        terminal_io_for(&mut *live, domain, pins).request_stop();
        live.gate.close();
    }

    fn quiescent(&mut self) -> bool {
        let domain = self.lane.domain;
        let pins = self.pins;
        let live = expect_live_drain_lane(self.lane);
        terminal_io_for(&mut *live, domain, pins).quiescent()
    }

    fn has_pending_evidence(&mut self) -> bool {
        !expect_live_drain_lane(self.lane).stashed_refresh.is_empty()
    }

    fn service_and_commit(&mut self) -> Result<bool, SemanticRefusal> {
        self.lane
            .service_terminal_quantum_committing(&mut *self.coordinator, self.pins)
    }

    fn positions(&mut self) -> Option<[(usize, usize); 2]> {
        let domain = self.lane.domain;
        let pins = self.pins;
        let live = expect_live_drain_lane(self.lane);
        terminal_io_for(&mut *live, domain, pins).positions()
    }

    fn drain_events_to(&mut self, stop: usize, quantum: usize) -> LaneDrainOutcome {
        let domain = self.lane.domain;
        let pins = self.pins;
        let live = expect_live_drain_lane(self.lane);
        terminal_io_for(&mut *live, domain, pins).drain_events_to(stop, quantum)
    }

    fn drain_discovery_to(&mut self, stop: usize, quantum: usize) -> LaneDrainOutcome {
        let domain = self.lane.domain;
        let pins = self.pins;
        let live = expect_live_drain_lane(self.lane);
        terminal_io_for(&mut *live, domain, pins).drain_discovery_to(stop, quantum)
    }
}

/// Tests-only [`CommittingDrainBackend`] over substituted H0 I/O: the
/// lane services real quanta and commits through the production path.
/// Quiescence and cursor positions are scripted per test through the
/// installed I/O; servicing advances them.
#[cfg(test)]
pub(super) struct TestCommittingDrain<'a> {
    pub(super) lane: &'a mut AttestedSemanticLane,
    pub(super) coordinator: &'a mut InventoryCoordinator<OsProcessSource>,
}

#[cfg(test)]
impl TestCommittingDrain<'_> {
    pub(super) fn test_io(&mut self) -> &mut dyn LaneTestIo {
        self.lane
            .sub
            .test_io
            .as_mut()
            .expect("test drain needs substituted H0 I/O")
            .as_mut()
    }
}

#[cfg(test)]
impl CommittingDrainBackend for TestCommittingDrain<'_> {
    fn request_stop(&mut self) {
        self.lane.request_semantic_stop();
    }

    fn quiescent(&mut self) -> bool {
        self.test_io().quiescent()
    }

    fn has_pending_evidence(&mut self) -> bool {
        self.test_io().has_pending_evidence()
    }

    fn service_and_commit(&mut self) -> Result<bool, SemanticRefusal> {
        // Targets resolve through the substituted I/O; pins stay empty.
        self.lane
            .service_terminal_quantum_committing(&mut *self.coordinator, &[])
    }

    fn positions(&mut self) -> Option<[(usize, usize); 2]> {
        self.test_io().positions()
    }

    fn drain_events_to(&mut self, stop: usize, quantum: usize) -> LaneDrainOutcome {
        self.test_io().drain_events_to(stop, quantum)
    }

    fn drain_discovery_to(&mut self, stop: usize, quantum: usize) -> LaneDrainOutcome {
        self.test_io().drain_discovery_to(stop, quantum)
    }
}
