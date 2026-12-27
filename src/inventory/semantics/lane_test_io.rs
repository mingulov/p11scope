//! SPDX-License-Identifier: GPL-3.0-or-later
//! SPDX-FileCopyrightText: 2026 Denis Mingulov
//! split-from: src/inventory/semantics.rs

use super::*;
use crate::attach::JudgedFiles;

/// Counting parts of one substituted refresh: its scan refusals and
/// the (original pin, attachment slot) of each receipt it minted.
#[cfg(test)]
pub(crate) type RefreshCounts = (Vec<ImageQueryRefusal>, Vec<(Arc<PidPin>, u32)>);

/// Tests-only substituted H0 I/O behind the lane: the lane's tick,
/// refresh, receipt validation and stop servicing run the real H0
/// collect→audit→route decisions through this I/O instead of the live
/// Session. No live Session exists in tests, so production never
/// installs it; every batch it produces still funnels through the
/// production stash/merge/batch/finalize/commit path.
#[cfg(test)]
pub(crate) trait LaneTestIo {
    fn stash_pending_floor(&self) -> Option<u64> {
        None
    }
    /// The lane's cause cell, at install: a substitute that poses a latch
    /// writes it there, as the real capture does.
    fn adopt_coverage_cell(&mut self, _cell: crate::semantic_capture::CoverageCauseCell) {}
    /// The substituted H0's latched coverage-failure cause, if any.
    /// Owners with a real H0 forward its first-cause record; scripted
    /// owners pose it. The default (no H0) reports none.
    fn coverage_failure_cause(&self) -> Option<CoverageFailureCause> {
        None
    }
    /// Forward a borrow of the actual substituted H0/stash and the producers
    /// retained from its collected input. This scripts no pending fact.
    fn inspect_pending_h3(
        &self,
        _inspect: &mut dyn FnMut(
            &SemanticCapture,
            &RefreshReceiptStash,
            &crate::attach::SessionDrainProducers,
        ),
    ) {
    }
    /// Observe the real driver publication notification; grants no permission.
    fn semantic_published(&mut self) {}
    /// Substitute native terminal ownership I/O beneath the real driver/H0
    /// ordering. A real cleanup worker may own the injected close leaf.
    fn begin_terminal_cleanup(&mut self) -> anyhow::Result<()> {
        Ok(())
    }
    fn finish_terminal_cleanup(
        &mut self,
        _second_signal: &dyn Fn() -> bool,
        _out: &mut dyn std::io::Write,
    ) -> anyhow::Result<()> {
        Ok(())
    }
    /// Substitute owned-detach reap beneath the wound-down poll:
    /// scripted progress for lanes without a live Session. Pending
    /// keeps every original; only Complete advances to retired-file
    /// closing. An Unproved detach is an error the owner keeps.
    fn poll_terminal_detach(
        &mut self,
        _out: &mut dyn std::io::Write,
    ) -> anyhow::Result<ProducerDetachProgress> {
        Ok(ProducerDetachProgress::Pending)
    }
    /// The exact targets the production driver selected for this tick.
    fn tick_targets(&mut self, _pins: &[Arc<PidPin>]) {}
    /// Service only the owned Detailed DISCOVERY reader, without collecting EVENTS.
    fn service_live_discovery(&mut self) {}
    /// Scripted EVENTS ring-loss kernel counter (cumulative). None
    /// when the scripted lane models no readable counter.
    fn events_ring_loss(&mut self) -> Option<u64> {
        None
    }
    /// Scripted EVENTS ring-loss read failure (models a failed
    /// EVIDENCE counter read). False unless the script poses one;
    /// distinct from `events_ring_loss` returning None, which models
    /// no readable counter at all.
    fn events_ring_loss_fails(&mut self) -> bool {
        false
    }
    /// Scripted length-stash kernel counters (cumulative insert
    /// failures, stash mismatches). None when the scripted lane
    /// models no readable counter.
    fn length_stash_loss(&mut self) -> Option<(u64, u64)> {
        None
    }
    /// Scripted length-stash read failure (models a failed EVIDENCE
    /// counter read). False unless the script poses one; distinct
    /// from `length_stash_loss` returning None, which models no
    /// readable counter at all.
    fn length_stash_loss_fails(&mut self) -> bool {
        false
    }
    /// Scripted length-stash insert-failure counter (cumulative).
    /// None when the scripted lane models no readable counter. The
    /// machine polls insert and mismatch independently, one native
    /// lookup per budgeted action.
    fn length_stash_insert_loss(&mut self) -> Option<u64> {
        None
    }
    /// Scripted insert-counter read failure. False unless the script
    /// poses one; distinct from `length_stash_insert_loss`
    /// returning None.
    fn length_stash_insert_loss_fails(&mut self) -> bool {
        false
    }
    /// Scripted length-stash mismatch counter (cumulative). None
    /// when the scripted lane models no readable counter.
    fn length_stash_mismatch_loss(&mut self) -> Option<u64> {
        None
    }
    /// Scripted mismatch-counter read failure. False unless the
    /// script poses one; distinct from `length_stash_mismatch_loss`
    /// returning None.
    fn length_stash_mismatch_loss_fails(&mut self) -> bool {
        false
    }
    /// Scripted collection saturation: the scripted tick stopped at
    /// its record quantum with more possibly waiting.
    fn collection_saturated(&self) -> bool {
        false
    }
    /// First-drain stamp of a retained image, for registration
    /// backdating. Test owners without a real H0 retain nothing.
    fn retained_registration_ns(&self, _image: ImageIdentity) -> Option<u64> {
        None
    }
    /// Substitute Session attachment I/O, retaining the production subset
    /// matching and owner receipt checks around it.
    fn validate_attachment(
        &mut self,
        _subset: &AttestedSubset,
        _judged: JudgedFiles,
    ) -> Result<(), SemanticRefusal> {
        Err(SemanticRefusal::Unavailable)
    }
    fn take_refresh_receipt(
        &mut self,
        _pin: &Arc<PidPin>,
        _slot: u32,
    ) -> Option<CurrentPartitionReceipt> {
        None
    }
    /// Machine cadence: re-observe one take-raced key while a
    /// seal retry stalls. Test owners without a substituted H0
    /// stay a pure no-op; owners with one run the real budgeted
    /// step through their substituted I/O and stash.
    fn service_take_refresh_sweep(
        &mut self,
        _budget: &mut usize,
        _service_deadline: Instant,
    ) -> bool {
        false
    }
    fn stash_admission_evidence(
        &mut self,
        _receipts: Vec<CurrentPartitionReceipt>,
        _outcomes: Vec<TickOutcome>,
    ) {
        unreachable!("an admission-capable test owner must retain its evidence")
    }
    /// Optional real H0 cut servicing. A handler drains `gaps`; otherwise
    /// the existing shell cut seam retains them for its own assertions.
    fn physical_gaps(
        &mut self,
        _domain: NativeDomainId,
        _gaps: &mut Vec<PhysicalSemanticGap>,
    ) -> Option<Result<SemanticBatch, SemanticRefusal>> {
        None
    }
    /// Borrow the same actual H0 owner that routed this collected quantum.
    fn validate_collected_preparation(
        &self,
        _raw: &RawJointQuantum,
    ) -> Result<(), SemanticRefusal> {
        Err(SemanticRefusal::Unavailable)
    }
    fn physical_gaps_collected(
        &mut self,
        _domain: NativeDomainId,
        _gaps: &mut Vec<PhysicalSemanticGap>,
        _raw: &mut RawJointQuantum,
    ) -> Option<Result<SemanticBatch, SemanticRefusal>> {
        None
    }
    /// The real H0 collected tick through substituted I/O. The
    /// default refuses, like an unmodelled collected arm.
    fn tick_collected(
        &mut self,
        _domain: NativeDomainId,
        _raw: &mut RawJointQuantum,
    ) -> Result<SemanticBatch, SemanticRefusal> {
        Err(SemanticRefusal::Unavailable)
    }
    /// The real H0 receipt validation through substituted I/O.
    fn validate_current(
        &mut self,
        receipt: &CurrentPartitionReceipt,
        report: &mut TickReport,
    ) -> Result<(), CurrentReceiptRefusal>;
    /// The read budget of the capture behind this I/O, if it has one.
    fn begin_read_pass(&self) {}
    fn receipt_pass_over(&self) -> bool {
        true
    }
    /// The real H0 tick plus the production stash merge and batch
    /// construction.
    fn tick(&mut self, domain: NativeDomainId) -> Result<SemanticBatch, SemanticRefusal>;
    /// The real H0 refresh plus the production stash and custody
    /// derivation.
    fn refresh(
        &mut self,
        pin: Arc<PidPin>,
        slot: u32,
    ) -> Result<(Vec<ImageIdentity>, Arc<PidPin>), SemanticRefusal>;
    fn refresh_collected(
        &mut self,
        _pin: Arc<PidPin>,
        _slot: u32,
        _raw: &mut RawJointQuantum,
        _adapter: &JournalAdapter,
        _producers: &crate::attach::SessionDrainProducers,
    ) -> Result<(Vec<ImageIdentity>, Arc<PidPin>), SemanticRefusal> {
        Err(SemanticRefusal::Unavailable)
    }
    /// Counting parts of the last refresh this I/O drove: its scan
    /// refusals and the (original pin, attachment slot) of each
    /// receipt it minted, taken once. The lane counts them through
    /// the same admission counting entry the live site uses, into
    /// its tests-only counter mirror. `None` (the default) models an
    /// I/O whose refresh reports carry no counting surface.
    fn take_refresh_counts(&mut self) -> Option<RefreshCounts> {
        None
    }
    /// The calls left in the scripted ring at a forced end, and whether its
    /// end was reached.
    fn read_ring_to_end(&mut self) -> (u64, bool) {
        (0, true)
    }
    /// Whether stashed evidence awaits a tick (the stop pre-flush gate).
    fn has_pending_evidence(&self) -> bool;
    /// The real H0 stop plus the production Finish batch construction.
    fn finish(&mut self, domain: NativeDomainId) -> SemanticBatch;
    /// Whether the substituted producer is quiescent (scripted per
    /// test; servicing advances it).
    fn quiescent(&mut self) -> bool;
    /// Current (consumer, producer) for the owned EVENTS and DISCOVERY
    /// cursors, in that order. `None` is an unreadable ring.
    fn positions(&mut self) -> Option<[(usize, usize); 2]>;
    /// Bounded EVENTS remainder drain to `stop`.
    fn drain_events_to(&mut self, stop: usize, quantum: usize) -> LaneDrainOutcome;
    /// Bounded DISCOVERY drain to `stop`: cursor servicing only.
    fn drain_discovery_to(&mut self, stop: usize, quantum: usize) -> LaneDrainOutcome;
}
