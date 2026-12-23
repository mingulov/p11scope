//! SPDX-License-Identifier: GPL-3.0-or-later
//! SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
//! split-from: src/discovery/inventory_coordinator/counts.rs

use super::*;

pub(super) fn valid_retirement_refresh(batch: &WitnessBatch, count: u64) -> bool {
    batch.counts_read_ns > 0
        && batch.rows_read_ns >= batch.counts_read_ns
        && batch.rows_read_ns != u64::MAX
        && count < u64::MAX
        && batch.health_unproven.is_none()
        && batch.health_regression.is_none()
        && batch.read_failures.is_empty()
        && !batch.refresh_sweep_gaps
        && !batch.refresh_deadline_reached
}

/// Fixed-size recovery state per exact pair with successfully placed history.
/// Split withheld coverage at a same-carrier resolution: historical
/// reads order by anchor against the resolving scan's finish
/// (post-scan eligible, predating set the disclosed base). The held
/// cumulative read joins on mapping-stability alone (no anchor
/// check): it is current evidence (latest batch, complete when
/// usable), and the carrier guard already confined this path to the
/// unchanged mapping, so its attribution is timing-independent.
/// Returns the disclosed base, its anchor, and the top eligible read
/// if any growth resumes.
pub(in crate::discovery::engine::inventory_coordinator) fn split_withheld_growth(
    watermark: u64,
    base_since: u64,
    tags: &[PairCount],
    held: Option<PairCount>,
    finished_ns: u64,
) -> (u64, u64, Option<PairCount>) {
    let mut split_base = watermark;
    let mut split_since = base_since;
    let mut split_top: Option<PairCount> = None;
    for read in tags.iter().copied() {
        if read.count <= watermark || !read.retirement_usable {
            continue;
        }
        if read.anchor_ns > finished_ns {
            if read.count > split_top.map_or(0, |top| top.count) {
                split_top = Some(read);
            }
        } else if read.count > split_base {
            split_base = read.count;
            split_since = read.anchor_ns;
        }
    }
    if let Some(held_read) = held
        && held_read.count > watermark
        && held_read.retirement_usable
        && held_read.count > split_top.map_or(split_base, |top| top.count)
    {
        split_top = Some(held_read);
    }
    (split_base, split_since, split_top)
}

pub(in crate::discovery::engine::inventory_coordinator) struct PairRecovery {
    pub(in crate::discovery::engine::inventory_coordinator) caller: CallerId,
    pub(in crate::discovery::engine::inventory_coordinator) endpoint: EndpointId,
    pub(in crate::discovery::engine::inventory_coordinator) carrier: ModuleId,
    /// Frozen with this exact pair's original ordinary observation. Historical
    /// handles never refresh it; selected recovery has its independent epoch.
    pub(in crate::discovery::engine::inventory_coordinator) ordinary_checkpoint: u64,
    pub(in crate::discovery::engine::inventory_coordinator) epoch: Option<OwnershipEpoch>,
    pub(in crate::discovery::engine::inventory_coordinator) scan: Option<Arc<OwnershipScan>>,
    pub(in crate::discovery::engine::inventory_coordinator) sighting:
        Option<CurrentBindingSighting>,
    /// Ownership-selected original read. Retention is unproven: until a genuine
    /// sighting exists it causes no accounting, gap or allocation side effect.
    /// Only the subsequent Proven binding check permits new-owner allocation.
    pub(in crate::discovery::engine::inventory_coordinator) fence: Option<PairCount>,
    pub(in crate::discovery::engine::inventory_coordinator) pending_reads:
        [Option<TaggedCountRead>; 3],
    /// Actual saved obsolete reads can justify an unknown prefix after any
    /// historical generic predecessor finishes. At/below watermark it is only
    /// normalized storage: watermark may include an immutable staged request,
    /// not successful placement. Only its excess can be new unknown coverage.
    /// This never supplies a fence.
    pub(in crate::discovery::engine::inventory_coordinator) withheld_through: u64,
    /// Conditional actual detached reads: no known loss or read authority.
    /// Current logical-epoch classification precedes any historical conversion.
    pub(in crate::discovery::engine::inventory_coordinator) discarded_through: u64,
    pub(in crate::discovery::engine::inventory_coordinator) watermark: u64,
    /// The start of the last reading that was added before the pair waited.
    pub(in crate::discovery::engine::inventory_coordinator) counted_until_ns: u64,
    pub(in crate::discovery::engine::inventory_coordinator) blocked: bool,
    pub(in crate::discovery::engine::inventory_coordinator) recovered: bool,
    pub(in crate::discovery::engine::inventory_coordinator) deferred_count: bool,
    pub(in crate::discovery::engine::inventory_coordinator) receipt_refused: bool,
    /// Selected ownership may wait for original generic publication handles.
    /// Its placement generation and target are untouched until those finish.
    pub(in crate::discovery::engine::inventory_coordinator) epoch_pending: bool,
    pub(in crate::discovery::engine::inventory_coordinator) diagnostic: RecoveryDiagnostics,
}

impl PairRecovery {
    /// Test-only: one stalled recovery with no reads in flight.
    #[cfg(test)]
    pub(in crate::discovery::engine::inventory_coordinator) fn scripted(
        caller: CallerId,
        endpoint: u32,
        carrier: ModuleId,
    ) -> Self {
        Self {
            caller,
            endpoint: EndpointId(endpoint),
            carrier,
            ordinary_checkpoint: 0,
            epoch: None,
            scan: None,
            sighting: None,
            fence: None,
            pending_reads: [None, None, None],
            withheld_through: 0,
            discarded_through: 0,
            watermark: 0,
            counted_until_ns: 0,
            blocked: false,
            recovered: false,
            deferred_count: false,
            receipt_refused: false,
            epoch_pending: false,
            diagnostic: RecoveryDiagnostics::default(),
        }
    }
}

#[derive(Clone, Copy)]
pub(in crate::discovery::engine::inventory_coordinator) struct PendingDiagnostics {
    pub(in crate::discovery::engine::inventory_coordinator) base: u64,
    pub(in crate::discovery::engine::inventory_coordinator) staged: u64,
    pub(in crate::discovery::engine::inventory_coordinator) since: u64,
    pub(in crate::discovery::engine::inventory_coordinator) baseline_post: u64,
    pub(in crate::discovery::engine::inventory_coordinator) fence: u64,
    pub(in crate::discovery::engine::inventory_coordinator) transition_ref: u64,
}

#[derive(Default)]
pub(in crate::discovery::engine::inventory_coordinator) struct RecoveryDiagnostics {
    pub(in crate::discovery::engine::inventory_coordinator) ownership:
        Option<(Eligibility, Option<ModuleId>, Option<u64>, DiagnosticReason)>,
    pub(in crate::discovery::engine::inventory_coordinator) transition_ref: u64,
    pub(in crate::discovery::engine::inventory_coordinator) wait:
        Option<(DiagnosticReason, DiagnosticDecision, u64, u64, u64)>,
    pub(in crate::discovery::engine::inventory_coordinator) selection:
        Option<(Option<u64>, u64, bool)>,
}

pub(in crate::discovery::engine::inventory_coordinator) fn record_recovery_refusal<
    Source: ProcessSource,
>(
    recorder: &mut Recorder,
    adapter: &CallerAdapter<Source>,
    key: PairKey,
    recovery: &mut PairRecovery,
    reason: DiagnosticReason,
) {
    let mut record = DiagnosticRecord::new(DiagnosticKind::OwnershipTransition)
        .with_pair(key.diagnostic_key())
        .with_private_ids(None, recovery.epoch.map(|epoch| epoch.0), None);
    record.caller = Some(recovery.caller.0);
    if let Some(caller) = adapter.record(recovery.caller) {
        record.pid = Some(caller.pid);
        record.incarnation = Some(u64::from(caller.incarnation));
    }
    record.reason = Some(reason);
    record.new_eligibility = Some(Eligibility::Unknown);
    record.base = Some(recovery.watermark);
    record.transition_ref = nonzero_ref(recovery.diagnostic.transition_ref);
    record.context_unavailable = true;
    recovery.diagnostic.transition_ref = recorder.record(record).unwrap_or(0);
}

/// How `reconcile_count_eligibility` treats a refused current-binding sighting.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(in crate::discovery::engine::inventory_coordinator) enum RecoverySightingRefusal {
    /// The cookie is merely missing: keep the candidate pending.
    Wait,
    /// The refusal supplies no authority to wait for: cancel the candidate.
    Cancel,
}

/// Only a missing cookie waits for the cookie; every other refusal —
/// including an incomparable completion clock — cancels the retirement
/// candidate, since a failed completion clock also supplies no authority.
/// Exhaustive over `UnboundReason`: a new variant must pick a side here.
pub(in crate::discovery::engine::inventory_coordinator) fn classify_recovery_sighting_refusal(
    reason: UnboundReason,
) -> RecoverySightingRefusal {
    match reason {
        UnboundReason::CookieUnavailable => RecoverySightingRefusal::Wait,
        UnboundReason::NoLiveCaller
        | UnboundReason::CallerExited
        | UnboundReason::CookieMismatch
        | UnboundReason::BeforeAdmission
        | UnboundReason::ExecAfterAdmission
        | UnboundReason::LifecycleLoss
        | UnboundReason::ExecAmbiguous
        | UnboundReason::ExecTransition
        | UnboundReason::ExecCoverageGap
        | UnboundReason::ClocksIncomparable
        | UnboundReason::EvidenceIncomplete
        | UnboundReason::Capacity => RecoverySightingRefusal::Cancel,
    }
}

impl PairRecovery {
    pub(super) fn clear_reads(&mut self) {
        self.pending_reads = [None, None, None];
        self.withheld_through = self.watermark;
        self.discarded_through = self.watermark;
    }
    pub(in crate::discovery::engine::inventory_coordinator) fn withhold_reads(&mut self) {
        for slot in &mut self.pending_reads {
            if let Some(tag) = slot.take() {
                self.discarded_through = self.discarded_through.max(tag.read.count);
            }
        }
    }
    pub(in crate::discovery::engine::inventory_coordinator) fn normalize_reads(
        &mut self,
        view: &ReceiptView<'_>,
        continuing: bool,
        work: &mut ReceiptWork,
    ) {
        if continuing {
            // Only speculative D is resolved by proven current continuation.
            // Independently justified old H remains until predecessor settlement.
            self.discarded_through = self.watermark;
        }
        // Retention needs a pre-existing vacancy: keeping an occupied
        // slot never frees room, so retaining into a full set would
        // force a fourth-identity refusal that the base drop avoids.
        // With room, same-epoch reads stay without changing refusal
        // dynamics; without it they drop exactly as before.
        let may_retain = self.pending_reads.iter().any(|slot| slot.is_none());
        let mut retained = 0;
        for slot in &mut self.pending_reads {
            work.visit();
            let Some(tag) = slot else { continue };
            let disposition = view.disposition(&tag.scan, work);
            work.visit();
            let selected_equivalent = self
                .scan
                .as_ref()
                .is_some_and(|scan| tag.scan.equivalent(scan));
            if disposition == ReceiptDisposition::Retained
                && selected_equivalent
                && self.fence.is_some()
            {
                work.visit();
                if let Some(fence) = self.fence.as_mut()
                    && tag.read.count < fence.count
                {
                    if fence.count > self.watermark {
                        // Full read and brackets move together before first use.
                        *fence = tag.read;
                        if self
                            .scan
                            .as_ref()
                            .is_none_or(|scan| tag.scan.started_ns() < scan.started_ns())
                        {
                            self.scan = Some(tag.scan.clone());
                        }
                    } else {
                        self.receipt_refused = true;
                        self.deferred_count = true;
                    }
                }
                *slot = None;
                continue;
            }
            // Reads tagged under the recovery's own epoch stay eligible
            // even when churn evicted their receipt: the revision and
            // generation pin the epoch without needing an assigned
            // comparison id, so a resolving scan can still fence them
            // by anchor order. Anything else obsolete drops as before.
            let epoch_same = may_retain
                && self
                    .scan
                    .as_ref()
                    .is_some_and(|scan| tag.scan.same_epoch(scan));
            if tag.read.count <= self.watermark
                || (disposition == ReceiptDisposition::Obsolete && !epoch_same)
            {
                work.visit();
                if !continuing && tag.read.count > self.watermark {
                    self.discarded_through = self.discarded_through.max(tag.read.count);
                }
                *slot = None;
            } else {
                retained += 1;
            }
        }
        // The slot visits already established cardinality. Empty/singleton
        // sets have no pair comparison to perform. With the added continuity
        // guards, the full capture/service branch still fits 32 operations.
        if retained < 2 {
            return;
        }
        // Three constant comparisons, never a position-based overwrite.
        for (left, right) in [(0, 1), (0, 2), (1, 2)] {
            work.visit();
            let equal = match (&self.pending_reads[left], &self.pending_reads[right]) {
                (Some(left), Some(right)) => {
                    Arc::ptr_eq(&left.scan, &right.scan) || left.scan.equivalent(&right.scan)
                }
                _ => false,
            };
            if equal {
                work.visit();
                let right = self.pending_reads[right]
                    .take()
                    .expect("equal occupied tag");
                let left = self.pending_reads[left]
                    .as_mut()
                    .expect("equal occupied tag");
                if right.read.count < left.read.count {
                    left.read = right.read;
                }
                if right.scan.started_ns() < left.scan.started_ns() {
                    left.scan = right.scan;
                }
            }
        }
    }
    pub(super) fn take_read(
        &mut self,
        scan: &Arc<OwnershipScan>,
        work: &mut ReceiptWork,
    ) -> Option<TaggedCountRead> {
        let mut selected = None;
        for index in 0..3 {
            work.visit();
            if self.pending_reads[index]
                .as_ref()
                .is_some_and(|tag| tag.scan.equivalent(scan))
            {
                selected = Some(index);
            }
        }
        selected.and_then(|index| {
            work.visit();
            self.pending_reads[index].take()
        })
    }
}

impl<Source: ProcessSource> InventoryCoordinator<Source> {
    /// Remember the first count advance of the current ownership receipt.
    pub(in crate::discovery::engine::inventory_coordinator) fn remember_retirement_advance(
        &mut self,
        key: PairKey,
        count: PairCount,
        advanced: bool,
    ) {
        let Some(recovery) = self.recovery.of(&key) else {
            return;
        };
        let ownership = self
            .pairs
            .ownership()
            .ordinary_view(recovery.caller, key.object);
        let sole = match ownership.candidate {
            Some(CurrentCandidates::Sole { module, epoch, .. }) => Some((module, *epoch)),
            _ => None,
        };
        let deferred = self.pairs.ownership().deferred(recovery.caller, key.object);
        let changed = sole.is_some_and(|(module, _)| {
            self.registry.module_id_for(module) != Some(recovery.carrier)
        });
        let continuing = sole.is_some_and(|(_, epoch)| recovery.epoch == Some(epoch));
        let continuity = recovery.ordinary_checkpoint != 0
            && recovery.ordinary_checkpoint == ownership.sequence
            && (ownership.startup || sole.is_some() && !changed)
            && !deferred;
        let ordinary = !recovery.blocked
            && !recovery.recovered
            && continuity
            && (recovery.epoch.is_none() || recovery.epoch_pending && continuing);
        let view = self.pairs.ownership().receipt_view(recovery.caller);
        let scan = if continuing {
            recovery.scan.clone()
        } else {
            self.pairs.ownership().supporting_scan(recovery.caller)
        };
        let recovery = self
            .recovery
            .recoveries
            .get_mut(&key)
            .expect("checked exact pair");
        let mut work = ReceiptWork::new();
        // Candidate lookup already visits the caller, index and summary. Charge
        // the additional failure, checkpoint and publication-interlock guards.
        work.spend(3);
        recovery.deferred_count |= deferred || changed || !continuity;
        let was_refused = recovery.receipt_refused;
        recovery.normalize_reads(&view, continuing || ordinary, &mut work);
        if !was_refused && recovery.receipt_refused {
            if let Some(recorder) = self.diag.recorder() {
                record_recovery_refusal(
                    recorder,
                    &self.adapter,
                    key,
                    recovery,
                    DiagnosticReason::CountInvalid,
                );
            }
            self.registry.record_gap(RegistryGap {
                caller: Some(recovery.caller), module: None, pid: None,
                subject: "count retirement earlier read invariant refused".into(),
                reason: "a late earlier equivalent read contradicts a finalized boundary; history remains immutable and future retirement attribution is refused".into(), budget: None,
                units: None,
            });
        }
        if recovery.receipt_refused || ordinary {
            return;
        }
        let Some(scan) = scan else { return };
        // Historical Pending requests retain their observation and generation.
        // Deferral protects newer reads even when blocked=true and epoch=None.
        if (continuing && recovery.fence.is_some())
            || !advanced
            || !count.retirement_usable
            || count.count <= recovery.watermark
            || count.anchor_ns <= scan.finished_ns()
        {
            return;
        }
        let mut vacant = None;
        for index in 0..3 {
            work.visit();
            match &recovery.pending_reads[index] {
                Some(tag) if Arc::ptr_eq(&tag.scan, &scan) || tag.scan.equivalent(&scan) => return,
                None => vacant = Some(index),
                _ => {}
            }
        }
        work.visit();
        if let Some(index) = vacant {
            recovery.pending_reads[index] = Some(TaggedCountRead { scan, read: count });
        } else {
            // Three identities are the caller's entire retained receipt view.
            // A fourth after normalization is an invariant failure, not a spill
            // queue, an overwritten first read or a successful conservative path.
            recovery.receipt_refused = true;
            recovery.deferred_count = true;
            recovery.withhold_reads();
            recovery.discarded_through = recovery.discarded_through.max(count.count);
            if let Some(read) = recovery.fence.take() {
                recovery.withheld_through = recovery.withheld_through.max(read.count);
            }
            recovery.epoch = None;
            recovery.scan = None;
            recovery.sighting = None;
            if let Some(recorder) = self.diag.recorder() {
                record_recovery_refusal(
                    recorder,
                    &self.adapter,
                    key,
                    recovery,
                    DiagnosticReason::BudgetRefused,
                );
            }
            self.registry.record_gap(RegistryGap {
                caller: Some(recovery.caller), module: None, pid: None,
                subject: "count retirement receipt invariant refused".into(),
                reason: "a fourth unresolved current receipt remained after fixed-slot normalization; future retirement attribution is refused".into(),
                budget: Some(BudgetRefusal { resource: "inventory_count_retirements", limit: 3, requested: 4 }),
                units: None,
            });
        }
    }
}
