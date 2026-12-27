//! SPDX-License-Identifier: GPL-3.0-or-later
//! SPDX-FileCopyrightText: 2026 Denis Mingulov
//! split-from: src/inventory/semantics.rs

use super::*;

/// The actual attached provider, proved by the Detailed owner before scope's
/// final sample. Coordinates select the retained file; they never mint it.
pub(crate) struct SemanticProviderTarget {
    pub(super) module: ModuleKey,
    pub(super) endpoint: Endpoint,
    pub(super) _retained: RetainedInventoryTarget,
    pub(super) _storage: ResourceLease,
}

impl SemanticProviderTarget {
    pub(crate) fn module(&self) -> &ModuleKey {
        &self.module
    }
    pub(crate) fn matches(&self, endpoint: Endpoint) -> bool {
        self.endpoint.object == endpoint.object && self.endpoint.file_slot == endpoint.file_slot
    }

    pub(crate) fn has_file_slot(&self, file_slot: u32) -> bool {
        self.endpoint.file_slot == file_slot
    }

    pub(crate) fn same_association(&self, other: &Self) -> bool {
        self.module == other.module && self.matches(other.endpoint)
    }

    pub(crate) fn conflicts_with(&self, other: &Self) -> bool {
        self.endpoint.object == other.endpoint.object
            || self.endpoint.file_slot == other.endpoint.file_slot
    }

    /// Requested copies plus the final real inline type. The latter also
    /// conservatively covers the move-only prepared target before insertion;
    /// retained container capacity is reserved independently.
    pub(super) fn copy_charge(
        module: &ModuleKey,
        watched: &RetainedInventoryTarget,
    ) -> Option<usize> {
        let text = match module {
            ModuleKey::Physical { sha256, .. } => sha256.as_ref(),
            ModuleKey::Unidentified { path } => Some(path),
        };
        let module_bytes = match text.filter(|text| text.capacity() != 0) {
            Some(text) => text.capacity().checked_add(OWNED_ALLOCATION_PADDING)?,
            None => 0,
        };
        std::mem::size_of::<Self>()
            .checked_add(std::mem::size_of::<SemanticCallerBinding>())?
            .checked_add(watched.retained_copy_allocation_charge()?)?
            .checked_add(module_bytes)
    }
}

/// Borrowed coordinates checked against this lane's actual attachment. Only
/// the owner validator below can turn them into a retained provider; this
/// private stack value cannot move or replace the original Current/New.
pub(super) struct CurrentProviderSubject<'a> {
    pub(super) receipt: &'a CurrentPartitionReceipt,
    pub(super) module: &'a ModuleKey,
}

/// Move-only bootstrap evidence. The owner receipt is delivered exactly once
/// to normal finalization after consuming (or refusing) scoped admission.
pub(crate) struct PreparedSemanticAdmission {
    pub(super) receipt: CurrentPartitionReceipt,
    // Even a refused validation follows an accepted owner scan. Its original
    // receipt must reach the coordinator's refusal-only history exactly once.
    pub(super) provider: Result<SemanticProviderTarget, SemanticRefusal>,
}

impl PreparedSemanticAdmission {
    pub(crate) fn into_parts(
        self,
    ) -> (
        CurrentPartitionReceipt,
        Result<SemanticProviderTarget, SemanticRefusal>,
    ) {
        (self.receipt, self.provider)
    }
}

/// Lane-staged negative facts: the accompanying negatives one owned H0
/// outcome batch carries. The cut barrier ordinal is H0-timeline evidence
/// (allocated by H0's checked counter after all issued positions), never
/// caller-selected; tests script it exactly as H2 scripts positions.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum LaneNegative {
    /// One coalesced physical cut applied before every unpublished call.
    CutBarrier { ordinal: u64 },
    /// A refused collection, recorded through the audited path.
    #[cfg_attr(not(test), expect(dead_code, reason = "only the tests build it"))]
    CollectionRefused { reason: LaneCollectionRefusal },
}

/// Finite lane-collection refusal.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum LaneCollectionRefusal {
    #[cfg_attr(not(test), expect(dead_code, reason = "only the tests build it"))]
    Backpressure,
    #[cfg_attr(not(test), expect(dead_code, reason = "only the tests build it"))]
    CollectionFailed,
}

impl LaneCollectionRefusal {
    pub(crate) const fn code(self) -> &'static str {
        match self {
            Self::Backpressure => "backpressure",
            Self::CollectionFailed => "collection_failed",
        }
    }
}

/// One owned H0 outcome batch plus its current-partition receipts and
/// lane-staged negative facts. Move-only: private fields, no
/// Clone/Default/from_parts, redacted Debug. The lane alone constructs
/// it; the coordinator finalizer alone consumes it.
pub(crate) struct SemanticBatch {
    pub(super) domain: NativeDomainId,
    pub(super) outcomes: Vec<TickOutcome>,
    pub(super) current: Vec<CurrentPartitionReceipt>,
    pub(super) negatives: Vec<LaneNegative>,
    pub(super) observed_ns: u64,
    /// H3 disposition inputs carried from the tick report: the
    /// route-waiting floor, the merge-shed floor, and exhaustion.
    pub(super) awaiting_floor: Option<u64>,
    pub(super) shed_floor: Option<u64>,
    pub(super) exhausted: bool,
    /// Guard signals carried from the tick report: whether any scan was
    /// attempted for an awaited key, and whether any awaited job or hold
    /// is still pending. One byte each, so the pinned batch size is unchanged.
    pub(super) scans: AwaitedScans,
    pub(super) awaited_jobs_pending: bool,
    pub(super) awaited_hold_pending: bool,
    /// B17 W2 disclosure quadrant carried from the tick report: the
    /// drained per-identity reload qualifications plus the
    /// capture-monotonic router count snapshots at drain time.
    pub(super) reload_not_excluded: Vec<ReloadNotExcludedReport>,
    pub(super) continued_across_global: u64,
    pub(super) joined_across_global: u64,
    /// B17 carried disclosure-identity shed: identities shed past an
    /// accumulator cap upstream. Saturating u32, so the pinned batch
    /// size holds; the ledger folds it into its cumulative counter
    /// at stage time. Never a refused endpoint.
    pub(super) reload_shed: u32,
    /// Take-drain refused queued refresh interests, carried to the
    /// stage loss filing: requeue- or ingress-refused interests shed
    /// at the take boundary upstream. Saturating u32, so the pinned
    /// batch size holds; the stager folds it into the lane-wide
    /// aggregate loss accumulator, disclosed as one row at settle.
    /// Never a refused endpoint.
    pub(super) take_refresh_shed: u32,
    /// Take-drain stale queued refresh interests, carried to the
    /// stage note filing: stale, moved or custody-lost interests shed
    /// at the take boundary upstream. Saturating u32, so the pinned
    /// batch size holds; the stager folds it into the lane-wide
    /// aggregate note accumulator, disclosed as one row at settle.
    /// Never a refused endpoint.
    pub(super) take_refresh_stale: u32,
}

/// The scans of one tick for programs whose calls wait for them.
#[derive(Clone, Copy, PartialEq, Eq)]
pub(crate) enum AwaitedScans {
    None,
    Tried,
    /// A program still needs its scan in this same collection.
    Left,
}

/// Lane negatives per batch: one cut barrier plus bounded collection
/// refusals for the quantum. H0 outcomes and receipts keep H0's own
/// capacity; the lane re-checks them defensively below.
pub(crate) const MAX_LANE_NEGATIVES: usize = 64;

impl std::fmt::Debug for SemanticBatch {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("SemanticBatch")
            .field("outcomes", &self.outcomes.len())
            .field("current", &self.current.len())
            .field("negatives", &self.negatives.len())
            .field("reload_not_excluded", &self.reload_not_excluded.len())
            .finish_non_exhaustive()
    }
}

impl SemanticBatch {
    /// A final Stop may follow only an empty owned batch. Current receipts or
    /// calls must be prepared/validated/published while Capture is still live.
    pub(crate) fn permits_collected_stop(&self) -> bool {
        self.current.is_empty()
            && !self
                .outcomes
                .iter()
                .any(|outcome| matches!(outcome, TickOutcome::Call(_)))
    }

    pub(crate) fn reserve_collected_stop_union(&mut self) -> Result<(), SemanticRefusal> {
        if !self.permits_collected_stop()
            || self.outcomes.len() >= crate::discovery::instances::MAX_INSTANCES
            || self.outcomes.len() == self.outcomes.capacity()
        {
            return Err(SemanticRefusal::ProviderStorage);
        }
        // The original collected accumulator already paid/reserved its full
        // bounded outcome capacity before any H0 work. Transfer the Stop into
        // that same allocation; never grow an unpaid replacement after Stop.
        Ok(())
    }

    /// The machine holds both incoming/union capacities before actual Stop.
    /// Every refusal leaves the incoming report and this original untouched.
    /// The disclosure quadrant unions through the shared helper: past
    /// the cumulative cap the incoming tail sheds (counted on the
    /// carried shed) and the merge still succeeds — disclosures never
    /// refuse the semantic merge. Only the structural shape (stop
    /// permission, empty current, single outcome, outcome room) refuses.
    pub(crate) fn merge_collected_stop(
        &mut self,
        report: &mut TickReport,
    ) -> Result<(), SemanticRefusal> {
        if !self.permits_collected_stop()
            || !report.current().is_empty()
            || report.outcomes().len() != 1
            || self.outcomes.len() == self.outcomes.capacity()
        {
            return Err(SemanticRefusal::ProviderStorage);
        }
        self.awaiting_floor = report.awaiting_floor();
        self.shed_floor = match (self.shed_floor, report.shed_floor()) {
            (Some(a), Some(b)) => Some(a.min(b)),
            (a, b) => a.or(b),
        };
        self.exhausted |= report.exhausted();
        let shed = union_reload_disclosures(
            &mut self.reload_not_excluded,
            &mut self.continued_across_global,
            &mut self.joined_across_global,
            std::mem::take(&mut report.reload_not_excluded),
            report.continued_across_global,
            report.joined_across_global,
        );
        self.reload_shed = self
            .reload_shed
            .saturating_add(shed)
            .saturating_add(std::mem::take(&mut report.reload_shed));
        self.take_refresh_shed = self
            .take_refresh_shed
            .saturating_add(std::mem::take(&mut report.take_refresh_shed));
        self.take_refresh_stale = self
            .take_refresh_stale
            .saturating_add(std::mem::take(&mut report.take_refresh_stale));
        let report = std::mem::take(report);
        let (mut outcomes, current) = report.into_parts();
        self.outcomes.append(&mut outcomes);
        drop(outcomes);
        drop(current);
        Ok(())
    }
    /// The lane's batch constructor: bounds-checked before ownership.
    /// The disclosure quadrant travels with the batch: each drained
    /// identity names at least one minted ID, once per identity, so the
    /// disclosure count shares the outcomes/current mint bound.
    pub(crate) fn from_tick_report(
        domain: NativeDomainId,
        mut report: TickReport,
        negatives: Vec<LaneNegative>,
        observed_ns: u64,
    ) -> Result<Self, SemanticRefusal> {
        let awaiting_floor = report.awaiting_floor();
        let shed_floor = report.shed_floor();
        let exhausted = report.exhausted();
        let scans = if report.scans_left() {
            AwaitedScans::Left
        } else if report.pending_scans > 0 {
            AwaitedScans::Tried
        } else {
            AwaitedScans::None
        };
        let awaited_jobs_pending = report.awaited_jobs_pending;
        let awaited_hold_pending = report.awaited_hold_pending;
        let reload_not_excluded = std::mem::take(&mut report.reload_not_excluded);
        let continued_across_global = report.continued_across_global;
        let joined_across_global = report.joined_across_global;
        let reload_shed = std::mem::take(&mut report.reload_shed);
        let take_refresh_shed = std::mem::take(&mut report.take_refresh_shed);
        let take_refresh_stale = std::mem::take(&mut report.take_refresh_stale);
        let (outcomes, current) = report.into_parts();
        if outcomes.len() > crate::discovery::instances::MAX_INSTANCES
            || current.len() > crate::discovery::instances::MAX_INSTANCES
            || negatives.len() > MAX_LANE_NEGATIVES
            || reload_not_excluded.len() > crate::discovery::instances::MAX_INSTANCES
        {
            return Err(SemanticRefusal::Unavailable);
        }
        Ok(Self {
            domain,
            outcomes,
            current,
            negatives,
            observed_ns,
            awaiting_floor,
            shed_floor,
            exhausted,
            scans,
            awaited_jobs_pending,
            awaited_hold_pending,
            reload_not_excluded,
            continued_across_global,
            joined_across_global,
            reload_shed,
            take_refresh_shed,
            take_refresh_stale,
        })
    }

    #[cfg(test)]
    pub(crate) fn scripted(
        domain: NativeDomainId,
        negatives: Vec<LaneNegative>,
        observed_ns: u64,
    ) -> Self {
        Self::from_tick_report(domain, TickReport::default(), negatives, observed_ns)
            .expect("scripted batch respects lane bounds")
    }

    pub(crate) fn domain(&self) -> NativeDomainId {
        self.domain
    }

    pub(crate) fn observed_ns(&self) -> u64 {
        self.observed_ns
    }

    /// H3 disposition inputs for the finalizer derivation.
    pub(crate) fn awaiting_floor(&self) -> Option<u64> {
        self.awaiting_floor
    }
    pub(crate) fn shed_floor(&self) -> Option<u64> {
        self.shed_floor
    }
    pub(crate) fn exhausted(&self) -> bool {
        self.exhausted
    }

    /// Guard signals for the Joint no-progress tripwire.
    pub(crate) fn has_pending_scans(&self) -> bool {
        self.scans != AwaitedScans::None
    }
    pub(crate) fn scans_left(&self) -> bool {
        self.scans == AwaitedScans::Left
    }
    pub(crate) fn awaited_jobs_pending(&self) -> bool {
        self.awaited_jobs_pending
    }
    pub(crate) fn awaited_hold_pending(&self) -> bool {
        self.awaited_hold_pending
    }

    /// Minimum outcome position without consuming: the unpublished
    /// floor for a staged-but-unfinalized batch. An empty batch
    /// constrains nothing; an unpositioned outcome floors at zero
    /// (undisposed, never skipped).
    pub(crate) fn min_outcome_position(&self) -> Option<u64> {
        if self.outcomes.is_empty() {
            return None;
        }
        Some(
            self.outcomes
                .iter()
                .map(|outcome| outcome.position().unwrap_or(0))
                .min()
                .unwrap_or(0),
        )
    }

    /// Current receipts must reach validation promptly, preserving
    /// their original window even after time spent in the refresh stash.
    pub(crate) fn has_current_receipts(&self) -> bool {
        !self.current.is_empty()
    }

    /// Borrow the original accepted H0 receipts before physical adjudication.
    /// Presence records an observed image; current authority still revalidates.
    pub(crate) fn current_receipts(&self) -> &[CurrentPartitionReceipt] {
        &self.current
    }

    /// Borrow the batch outcomes for drop accounting: a refused batch
    /// sheds its unjoined calls without consuming the batch's negatives.
    pub(crate) fn outcomes(&self) -> &[TickOutcome] {
        &self.outcomes
    }

    /// Borrow the carried reload disclosures for the coordinator
    /// ledger: one entry per newly tainted identity, drained once.
    /// Tests only until a production reader joins the take path.
    #[cfg(test)]
    pub(crate) fn reload_not_excluded(&self) -> &[ReloadNotExcludedReport] {
        &self.reload_not_excluded
    }

    /// The carried router count snapshots at drain time:
    /// capture-monotonic and saturating. Tests only until a
    /// production reader joins the take path.
    #[cfg(test)]
    pub(crate) fn continued_across_global(&self) -> u64 {
        self.continued_across_global
    }
    #[cfg(test)]
    pub(crate) fn joined_across_global(&self) -> u64 {
        self.joined_across_global
    }

    /// The carried upstream disclosure-identity shed. Tests only
    /// until a production reader joins the take path.
    #[cfg(test)]
    pub(crate) fn reload_shed(&self) -> u32 {
        self.reload_shed
    }

    /// Move the disclosure quadrant into the coordinator ledger. The
    /// router drains each identity once, so the batch takes its copy
    /// out exactly once at staging (plus once more for a stop union
    /// appended after staging); later drop paths see nothing left
    /// to lose.
    pub(crate) fn take_reload_disclosures(
        &mut self,
    ) -> (Vec<ReloadNotExcludedReport>, u64, u64, u32) {
        (
            std::mem::take(&mut self.reload_not_excluded),
            std::mem::take(&mut self.continued_across_global),
            std::mem::take(&mut self.joined_across_global),
            std::mem::take(&mut self.reload_shed),
        )
    }

    /// Move the carried take-drain shed out exactly once at
    /// staging (plus once more for a stop union appended after
    /// staging); later drop paths see nothing left to lose.
    pub(crate) fn take_refresh_shed(&mut self) -> u32 {
        std::mem::take(&mut self.take_refresh_shed)
    }

    /// Move the carried take-drain stale count out exactly once at
    /// staging, beside the shed taker above.
    pub(crate) fn take_refresh_stale(&mut self) -> u32 {
        std::mem::take(&mut self.take_refresh_stale)
    }

    /// Whether the batch carries no outcomes, receipts, negatives,
    /// disclosures, count snapshots or carried shed: tests assert
    /// quiet ticks stage or commit nothing. A disclosure, a nonzero
    /// snapshot or a nonzero carried shed (refused or stale) is
    /// evidence, so a disclosure-only batch is not empty.
    #[cfg(test)]
    pub(crate) fn is_empty(&self) -> bool {
        self.outcomes.is_empty()
            && self.current.is_empty()
            && self.negatives.is_empty()
            && self.reload_not_excluded.is_empty()
            && self.continued_across_global == 0
            && self.joined_across_global == 0
            && self.reload_shed == 0
            && self.take_refresh_shed == 0
            && self.take_refresh_stale == 0
    }

    /// The batch's own cut fence, if any: the maximum cut-barrier
    /// ordinal the lane staged. The finalizer carries the cut's
    /// barrier into the queued ordinary quantum; tokens admitted by
    /// the finalization itself never feed it.
    pub(crate) fn cut_barrier(&self) -> Option<u64> {
        self.negatives
            .iter()
            .filter_map(|negative| match negative {
                LaneNegative::CutBarrier { ordinal } => Some(*ordinal),
                LaneNegative::CollectionRefused { .. } => None,
            })
            .max()
    }

    pub(crate) fn into_parts(
        self,
    ) -> (
        Vec<TickOutcome>,
        Vec<CurrentPartitionReceipt>,
        Vec<LaneNegative>,
    ) {
        // Staged batches are drained at stage-in and after every stop
        // union, so no carried shed may still be aboard here; the
        // ended/foreign arms take theirs before dropping.
        debug_assert_eq!(
            self.take_refresh_shed, 0,
            "staged batches never carry shed into parts"
        );
        debug_assert_eq!(
            self.take_refresh_stale, 0,
            "staged batches never carry stale into parts"
        );
        (self.outcomes, self.current, self.negatives)
    }
}

/// Validated current-partition coverage, decomposed from a receipt the
/// lane owner validated against current retained binding/router state.
/// The coverage is the conversion's registration and standing proof.
pub(crate) struct LaneCoverage {
    pub(super) domain: NativeDomainId,
    pub(super) image: ImageIdentity,
    pub(super) endpoint: Endpoint,
    pub(super) ids: Vec<crate::discovery::instances::InstanceId>,
}

impl std::fmt::Debug for LaneCoverage {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("LaneCoverage(<private>)")
    }
}

impl LaneCoverage {
    /// Decompose a receipt the lane owner just validated through H0
    /// into the conversion's registration and standing proof. The
    /// caller validated this exact receipt; the coverage carries its
    /// fields unchanged.
    pub(crate) fn from_validated_receipt(receipt: &CurrentPartitionReceipt) -> Self {
        Self {
            domain: receipt.domain(),
            image: receipt.image(),
            endpoint: receipt.endpoint(),
            ids: receipt.instances().to_vec(),
        }
    }

    #[cfg(test)]
    pub(crate) fn scripted(
        domain: NativeDomainId,
        image: ImageIdentity,
        endpoint: Endpoint,
        ids: Vec<crate::discovery::instances::InstanceId>,
    ) -> Self {
        Self {
            domain,
            image,
            endpoint,
            ids,
        }
    }

    pub(crate) fn domain(&self) -> NativeDomainId {
        self.domain
    }

    pub(crate) fn image(&self) -> ImageIdentity {
        self.image
    }

    pub(crate) fn endpoint(&self) -> Endpoint {
        self.endpoint
    }

    pub(crate) fn instances(&self) -> &[crate::discovery::instances::InstanceId] {
        &self.ids
    }
}
