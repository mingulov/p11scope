//! SPDX-License-Identifier: GPL-3.0-or-later
//! SPDX-FileCopyrightText: 2026 Denis Mingulov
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

/// Fixed-size recovery state per exact pair with successfully placed history.
/// Its fields change only through the named steps below.
pub(in crate::discovery::engine::inventory_coordinator) struct PairRecovery {
    caller: CallerId,
    endpoint: EndpointId,
    carrier: ModuleId,
    /// Frozen with this exact pair's original ordinary observation. Historical
    /// handles never refresh it; selected recovery has its independent epoch.
    ordinary_checkpoint: u64,
    epoch: Option<OwnershipEpoch>,
    scan: Option<Arc<OwnershipScan>>,
    sighting: Option<CurrentBindingSighting>,
    /// Ownership-selected original read. Retention is unproven: until a genuine
    /// sighting exists it causes no accounting, gap or allocation side effect.
    /// Only the subsequent Proven binding check permits new-owner allocation.
    fence: Option<PairCount>,
    pending_reads: [Option<TaggedCountRead>; 3],
    /// Actual saved obsolete reads can justify an unknown prefix after any
    /// historical generic predecessor finishes. At/below watermark it is only
    /// normalized storage: watermark may include an immutable staged request,
    /// not successful placement. Only its excess can be new unknown coverage.
    /// This never supplies a fence.
    withheld_through: u64,
    /// Conditional actual detached reads: no known loss or read authority.
    /// Current logical-epoch classification precedes any historical conversion.
    discarded_through: u64,
    watermark: u64,
    /// The start of the last reading that was added before the pair waited.
    counted_until_ns: u64,
    blocked: bool,
    recovered: bool,
    deferred_count: bool,
    receipt_refused: bool,
    /// Selected ownership may wait for original generic publication handles.
    /// Its placement generation and target are untouched until those finish.
    epoch_pending: bool,
    /// Only the diagnostics write it; it decides nothing.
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
        Self::first_placed(caller, EndpointId(endpoint), carrier, 0, 0, 0)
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

/// What is known of the pair. Reading never changes it.
impl PairRecovery {
    pub(in crate::discovery::engine::inventory_coordinator) fn caller(&self) -> CallerId {
        self.caller
    }
    pub(in crate::discovery::engine::inventory_coordinator) fn endpoint(&self) -> EndpointId {
        self.endpoint
    }
    pub(in crate::discovery::engine::inventory_coordinator) fn carrier(&self) -> ModuleId {
        self.carrier
    }
    pub(in crate::discovery::engine::inventory_coordinator) fn ordinary_checkpoint(&self) -> u64 {
        self.ordinary_checkpoint
    }
    pub(in crate::discovery::engine::inventory_coordinator) fn epoch(
        &self,
    ) -> Option<OwnershipEpoch> {
        self.epoch
    }
    pub(in crate::discovery::engine::inventory_coordinator) fn scan(
        &self,
    ) -> Option<&Arc<OwnershipScan>> {
        self.scan.as_ref()
    }
    pub(in crate::discovery::engine::inventory_coordinator) fn sighting(
        &self,
    ) -> Option<&CurrentBindingSighting> {
        self.sighting.as_ref()
    }
    pub(in crate::discovery::engine::inventory_coordinator) fn fence(&self) -> Option<PairCount> {
        self.fence
    }
    pub(in crate::discovery::engine::inventory_coordinator) fn pending_reads(
        &self,
    ) -> &[Option<TaggedCountRead>; 3] {
        &self.pending_reads
    }
    pub(in crate::discovery::engine::inventory_coordinator) fn withheld_through(&self) -> u64 {
        self.withheld_through
    }
    #[cfg(test)]
    pub(in crate::discovery::engine::inventory_coordinator) fn discarded_through(&self) -> u64 {
        self.discarded_through
    }
    pub(in crate::discovery::engine::inventory_coordinator) fn watermark(&self) -> u64 {
        self.watermark
    }
    pub(in crate::discovery::engine::inventory_coordinator) fn counted_until_ns(&self) -> u64 {
        self.counted_until_ns
    }
    pub(in crate::discovery::engine::inventory_coordinator) fn blocked(&self) -> bool {
        self.blocked
    }
    pub(in crate::discovery::engine::inventory_coordinator) fn recovered(&self) -> bool {
        self.recovered
    }
    pub(in crate::discovery::engine::inventory_coordinator) fn deferred_count(&self) -> bool {
        self.deferred_count
    }
    pub(in crate::discovery::engine::inventory_coordinator) fn receipt_refused(&self) -> bool {
        self.receipt_refused
    }
    pub(in crate::discovery::engine::inventory_coordinator) fn epoch_pending(&self) -> bool {
        self.epoch_pending
    }

    /// Whether the retirement authority holds live state for this pair: an
    /// epoch (armed or pending), a fence, or a refused receipt. Sticky
    /// `deferred_count` alone is not arming, nor are tagged reads (saved
    /// advances stay inert until an epoch consumes them): in a lane whose
    /// ownership never resolves, every advance defers and tags, and that
    /// permanent deferral must not veto present-tense ordinary proof.
    pub(in crate::discovery::engine::inventory_coordinator) fn armed(&self) -> bool {
        self.epoch.is_some() || self.epoch_pending || self.fence.is_some() || self.receipt_refused
    }

    /// The epoch that later calls of this pair must be proven for.
    pub(in crate::discovery::engine::inventory_coordinator) fn proof_epoch(
        &self,
    ) -> Option<OwnershipEpoch> {
        self.epoch.filter(|_| self.blocked)
    }

    /// The marks that are there come from a second proof that succeeded, or
    /// from one that ordinary growth has passed, and its first reading is told.
    pub(in crate::discovery::engine::inventory_coordinator) fn proof_is_history(&self) -> bool {
        (self.recovered || !self.blocked && self.epoch.is_none())
            && !self.epoch_pending
            && !self.receipt_refused
            && self.fence.is_none_or(|fence| fence.count <= self.watermark)
            && self.withheld_through <= self.watermark
    }

    /// The end of the calls whose owner is unknown, as far as it was read.
    pub(in crate::discovery::engine::inventory_coordinator) fn unknown_through(&self) -> u64 {
        self.withheld_through.max(self.discarded_through)
    }
}

/// The steps. Each keeps the fields that belong together in one place.
impl PairRecovery {
    /// The first count of the pair stands in its row.
    pub(in crate::discovery::engine::inventory_coordinator) fn first_placed(
        caller: CallerId,
        endpoint: EndpointId,
        carrier: ModuleId,
        ordinary_checkpoint: u64,
        count: u64,
        counted_until_ns: u64,
    ) -> Self {
        Self {
            caller,
            endpoint,
            carrier,
            ordinary_checkpoint,
            epoch: None,
            scan: None,
            sighting: None,
            fence: None,
            pending_reads: [None, None, None],
            withheld_through: count,
            discarded_through: count,
            watermark: count,
            counted_until_ns,
            blocked: false,
            recovered: false,
            deferred_count: false,
            receipt_refused: false,
            epoch_pending: false,
            diagnostic: RecoveryDiagnostics::default(),
        }
    }

    /// The calls up to `count` are in a row, on the way there or in a gap.
    pub(in crate::discovery::engine::inventory_coordinator) fn tell(&mut self, count: u64) {
        self.watermark = self.watermark.max(count);
    }

    /// As `tell`, and no withheld calls remain below or above `count`.
    pub(in crate::discovery::engine::inventory_coordinator) fn tell_all(&mut self, count: u64) {
        self.watermark = count;
        self.withheld_through = count;
    }

    /// The withheld calls were named in a gap.
    pub(in crate::discovery::engine::inventory_coordinator) fn tell_withheld(&mut self) {
        self.tell(self.withheld_through);
        self.withheld_through = self.watermark;
    }

    /// The calls between the told ones and `through` wait for their gap.
    pub(in crate::discovery::engine::inventory_coordinator) fn withhold_through(
        &mut self,
        through: u64,
    ) {
        self.withheld_through = self.watermark.max(through);
        self.discarded_through = self.watermark;
    }

    /// Give up the first reading of a proof. Its calls stay withheld.
    fn withhold_fence(&mut self) {
        if let Some(read) = self.fence.take() {
            self.withheld_through = self.withheld_through.max(read.count);
        }
    }

    /// Give up all readings that wait for a proof. Their calls stay withheld.
    pub(in crate::discovery::engine::inventory_coordinator) fn withhold(&mut self) {
        self.withhold_reads();
        self.withhold_fence();
    }

    /// Drop the proof under way with its readings. The count stays deferred
    /// when an earlier count still waits for its row and a proof was needed.
    pub(in crate::discovery::engine::inventory_coordinator) fn cancel(
        &mut self,
        predecessor: bool,
    ) {
        let protected = self.deferred_count
            || self.epoch.is_some()
            || self.scan.is_some()
            || self.pending_reads.iter().any(Option::is_some);
        self.withhold();
        self.forget_proof();
        self.epoch_pending = false;
        self.deferred_count = predecessor && protected;
    }

    fn forget_proof(&mut self) {
        self.epoch = None;
        self.scan = None;
        self.sighting = None;
    }

    /// Refuse every later proof: a fourth reading `count` found no place.
    pub(in crate::discovery::engine::inventory_coordinator) fn refuse_fourth_read(
        &mut self,
        count: u64,
    ) {
        self.receipt_refused = true;
        self.deferred_count = true;
        self.withhold();
        self.discarded_through = self.discarded_through.max(count);
        self.forget_proof();
    }

    pub(in crate::discovery::engine::inventory_coordinator) fn defer_count(
        &mut self,
        deferred: bool,
    ) {
        self.deferred_count |= deferred;
    }

    /// Keep the first reading of a scan until its owner is known.
    pub(in crate::discovery::engine::inventory_coordinator) fn keep_read(
        &mut self,
        index: usize,
        read: TaggedCountRead,
    ) {
        self.pending_reads[index] = Some(read);
    }

    /// The owner is settled without a proof: a reading that is held covers
    /// all calls, so nothing stays withheld.
    pub(in crate::discovery::engine::inventory_coordinator) fn resume(&mut self) {
        self.clear_reads();
        self.forget_proof();
        self.fence = None;
        self.epoch_pending = false;
        self.deferred_count = false;
    }

    /// The owner was the same all the time: go on counting without a proof
    /// after `base`, where the calls up to it are told. A fence that was
    /// consumed stays as evidence of what was named; the discarded bound
    /// stays too.
    pub(in crate::discovery::engine::inventory_coordinator) fn resume_ordinary(
        &mut self,
        checkpoint: u64,
        base: u64,
    ) {
        self.ordinary_checkpoint = checkpoint;
        self.deferred_count = false;
        self.blocked = false;
        self.epoch = None;
        self.epoch_pending = false;
        self.sighting = None;
        self.pending_reads = [None, None, None];
        self.tell_all(base);
    }

    /// Start a proof for a new epoch, with the reading taken for its scan.
    pub(in crate::discovery::engine::inventory_coordinator) fn start_proof(
        &mut self,
        epoch: OwnershipEpoch,
        scan: &Arc<OwnershipScan>,
        selected: Option<TaggedCountRead>,
    ) {
        self.withhold_fence();
        self.epoch = Some(epoch);
        self.scan = Some(
            selected
                .as_ref()
                .map_or_else(|| scan.clone(), |tag| tag.scan.clone()),
        );
        self.fence = selected.map(|tag| tag.read);
        self.sighting = None;
        self.deferred_count = true;
        self.epoch_pending = true;
    }

    /// The first reading for the proof under way.
    pub(in crate::discovery::engine::inventory_coordinator) fn fence_with(
        &mut self,
        selected: TaggedCountRead,
    ) {
        self.fence = Some(selected.read);
        if self
            .scan
            .as_ref()
            .is_none_or(|old| selected.scan.started_ns() < old.started_ns())
        {
            self.scan = Some(selected.scan);
        }
    }

    /// No earlier count waits for its row any more: the proof may go on.
    pub(in crate::discovery::engine::inventory_coordinator) fn proof_goes_on(&mut self) {
        self.epoch_pending = false;
        self.deferred_count = false;
    }

    pub(in crate::discovery::engine::inventory_coordinator) fn sighted(
        &mut self,
        sighting: CurrentBindingSighting,
    ) {
        self.sighting = Some(sighting);
    }

    /// Decide what the discarded readings mean before the withheld calls are
    /// named. True when older unknown calls contradict the first reading of
    /// the proof, which is given up then.
    pub(in crate::discovery::engine::inventory_coordinator) fn classify_discarded(
        &mut self,
    ) -> bool {
        let Some(read) = self.fence else {
            // All conditional tags are detached from this new current
            // authority and no full surviving candidate claims their range.
            self.withheld_through = self.unknown_through();
            self.discarded_through = self.watermark;
            return false;
        };
        if self.discarded_through <= read.count {
            // This actually saved obsolete prefix precedes the full
            // source-validated boundary. H is independent old history.
            self.withheld_through = self.unknown_through();
        }
        // A qualifying full tag/selected epoch independently proves
        // current sampled continuation. D above it supplies no loss.
        self.discarded_through = self.watermark;
        if self.withheld_through <= read.count || self.withheld_through <= self.watermark {
            return false;
        }
        // Independently unknown H contradicts this candidate. All
        // affected future claims are revoked before true loss.
        self.withhold();
        self.withheld_through = self.unknown_through();
        self.discarded_through = self.watermark;
        true
    }

    /// A waiting count got its row, after a second proof or without one.
    /// Later calls of a living process count only through that proof.
    pub(in crate::discovery::engine::inventory_coordinator) fn place(
        &mut self,
        carrier: ModuleId,
        count: u64,
        proven_again: bool,
    ) {
        self.carrier = carrier;
        self.tell(count);
        self.recovered |= proven_again;
        self.blocked = proven_again;
    }

    /// The pair counts for nobody until a proof succeeds.
    pub(in crate::discovery::engine::inventory_coordinator) fn suspend(
        &mut self,
        counted_until_ns: Option<u64>,
    ) {
        self.blocked = true;
        self.recovered = false;
        if let Some(until_ns) = counted_until_ns {
            self.counted_until_ns = until_ns;
        }
    }

    /// The row has the calls of this reading too, although the pair waits.
    pub(in crate::discovery::engine::inventory_coordinator) fn counted_through(
        &mut self,
        read_ns: u64,
    ) {
        self.counted_until_ns = self.counted_until_ns.max(read_ns);
    }

    /// A count waits for its row; `shared` when more than one could own it.
    pub(in crate::discovery::engine::inventory_coordinator) fn wait_for_row(
        &mut self,
        shared: bool,
    ) {
        self.blocked = shared;
    }

    /// Test-only: the calls told, withheld and discarded so far.
    #[cfg(test)]
    pub(in crate::discovery::engine::inventory_coordinator) fn script_reads(
        &mut self,
        told: u64,
        withheld: u64,
        discarded: u64,
    ) {
        self.watermark = told;
        self.withheld_through = withheld;
        self.discarded_through = discarded;
    }

    /// Test-only: open one part of a proof that has succeeded.
    #[cfg(test)]
    pub(in crate::discovery::engine::inventory_coordinator) fn script_open(
        &mut self,
        part: OpenPart,
    ) {
        match part {
            OpenPart::FirstReading => {
                self.fence.as_mut().unwrap().count = self.watermark + 1;
            }
            OpenPart::NewProof => self.epoch_pending = true,
            OpenPart::Success => self.recovered = false,
            OpenPart::Contradicted => self.receipt_refused = true,
            OpenPart::Withheld => self.withheld_through += 1,
        }
    }

    /// Test-only: the last count was placed by a second proof.
    #[cfg(test)]
    pub(in crate::discovery::engine::inventory_coordinator) fn script_proven_again(&mut self) {
        self.blocked = true;
        self.recovered = true;
    }

    /// Test-only: ordinary growth has passed the proof.
    #[cfg(test)]
    pub(in crate::discovery::engine::inventory_coordinator) fn script_ordinary(&mut self) {
        self.blocked = false;
        self.recovered = false;
        self.epoch = None;
    }

    /// Nothing waits for a proof, and nothing is withheld.
    pub(super) fn clear_reads(&mut self) {
        self.pending_reads = [None, None, None];
        self.withheld_through = self.watermark;
        self.discarded_through = self.watermark;
    }
    fn withhold_reads(&mut self) {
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
        for (index, pending) in self.pending_reads.iter().enumerate() {
            work.visit();
            if pending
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

/// Test-only: what can be open about the tie of a pair.
#[cfg(test)]
#[derive(Clone, Copy, Debug)]
pub(in crate::discovery::engine::inventory_coordinator) enum OpenPart {
    FirstReading,
    NewProof,
    Success,
    Contradicted,
    Withheld,
}
