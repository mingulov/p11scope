//! SPDX-License-Identifier: GPL-3.0-or-later
//! SPDX-FileCopyrightText: 2026 Denis Mingulov
//! split-from: src/semantic_capture.rs

use super::*;

/// Opaque result of the actual audited router; raw inputs never render.
/// Slice D carries the private validated object tail alongside the base
/// record through the same owned call; S1 keeps reading the base.
pub(crate) struct RoutedCall {
    pub(super) domain: NativeDomainId,
    pub(super) decoded: DecodedEventRecord,
    pub(super) route: Route,
    pub(super) endpoint: Option<Endpoint>,
    pub(super) token: Option<u64>,
    pub(super) collected_origin: Option<CollectedCallOrigin>,
}

impl RoutedCall {
    /// Tests-only call: finalizer and terminal tests script Joined calls
    /// with timeline tokens that only the audited router mints.
    /// Production construction stays move-only.
    #[cfg(test)]
    pub(crate) fn scripted(
        domain: NativeDomainId,
        decoded: DecodedEventRecord,
        route: Route,
        endpoint: Option<Endpoint>,
        token: Option<u64>,
    ) -> Self {
        Self {
            domain,
            decoded,
            route,
            endpoint,
            token,
            collected_origin: None,
        }
    }

    pub(crate) fn token(&self) -> Option<u64> {
        self.token
    }
    pub(crate) fn collected_origin(&self) -> Option<CollectedCallOrigin> {
        self.collected_origin
    }
    pub(crate) fn position(&self) -> Option<u64> {
        self.token
    }
    pub(crate) fn domain(&self) -> NativeDomainId {
        self.domain
    }
    pub(crate) fn record(&self) -> &EventRecord {
        &self.decoded.base
    }
    pub(crate) fn joint_resource(
        &self,
    ) -> Option<crate::semantics_objects::journal::joint_driver::JointResourceOrigin> {
        self.decoded
            .joint_resource
            .filter(|origin| origin.matches_native(self.domain))
    }
    /// Move-only tail handoff to the sole consuming runtime adapter
    /// (`CallEvidence::from_routed`): no borrower observes the tail.
    pub(crate) fn into_object_tail(self) -> Option<ValidatedObjectCall> {
        self.decoded.object
    }
    pub(crate) fn image(&self) -> ImageIdentity {
        self.decoded.base.event.image
    }
    pub(crate) fn route(&self) -> Route {
        self.route
    }
    pub(crate) fn endpoint(&self) -> Option<Endpoint> {
        self.endpoint
    }
}

/// Aggregate a dropped batch or report's unjoined calls by their finite
/// shed label: Unknown routes under their reason label, Pending routes
/// under `pending`. Joined calls are already counted in joined and are
/// not shed, so the stop-line identity holds across the drop.
pub(crate) fn unjoined_shed_counts(outcomes: &[TickOutcome]) -> BTreeMap<&'static str, u64> {
    let mut counts: BTreeMap<&'static str, u64> = BTreeMap::new();
    for outcome in outcomes {
        let TickOutcome::Call(call) = outcome else {
            continue;
        };
        let label = match call.route() {
            Route::Joined(_) => continue,
            Route::Unknown(reason) => reason.label(),
            Route::Pending => "pending",
        };
        *counts.entry(label).or_default() += 1;
    }
    counts
}

/// The shed calls that go with a dropped batch or report: by route label, and
/// by the program image that made them (zero when it is not known), so that
/// the drop can still name the process.
#[derive(Default)]
pub(crate) struct DroppedCalls {
    pub(crate) shed: BTreeMap<&'static str, u64>,
    pub(crate) shed_images: BTreeMap<(u64, u64), u64>,
}

impl DroppedCalls {
    pub(crate) fn of(outcomes: &[TickOutcome]) -> Self {
        let mut dropped = Self {
            shed: unjoined_shed_counts(outcomes),
            ..Self::default()
        };
        for outcome in outcomes {
            let TickOutcome::Call(call) = outcome else {
                continue;
            };
            if matches!(call.route(), Route::Joined(_)) {
                continue;
            }
            let image = call.image();
            *dropped
                .shed_images
                .entry((image.task_cookie, image.exec_id))
                .or_default() += 1;
        }
        dropped
    }

    pub(crate) fn is_empty(&self) -> bool {
        self.shed.is_empty()
    }

    pub(crate) fn add(&mut self, other: Self) {
        fn sum<K: Ord>(into: &mut BTreeMap<K, u64>, from: BTreeMap<K, u64>) {
            for (key, count) in from {
                let cell = into.entry(key).or_default();
                *cell = cell.saturating_add(count);
            }
        }
        sum(&mut self.shed, other.shed);
        sum(&mut self.shed_images, other.shed_images);
    }
}

impl fmt::Debug for RoutedCall {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("RoutedCall")
            .field("route", &self.route)
            .finish_non_exhaustive()
    }
}

/// Tests-only record: finalizer and terminal tests script Joined calls
/// with routing continuity that only the audited router mints. The helper
/// lives in the allowlisted router plumbing so non-allowed test fixtures
/// never name the private routing fields. Production construction stays
/// move-only.
#[cfg(test)]
pub(crate) fn event_record_with_routing(
    event: p11scope_ebpf_common::Event,
    stamp: p11scope_ebpf_common::InstanceStamp,
    ip: u64,
) -> EventRecord {
    EventRecord {
        event,
        continuity: p11scope_ebpf_common::InstanceContinuity {
            entry_stamp: stamp,
            return_stamp: stamp,
            entry_ip: ip,
        },
    }
}

pub(crate) enum InvalidationScope {
    CoverageFailed,
    AuthorityExhausted,
    FaultEra,
    ImageRetired(ImageIdentity),
    TaskRetired(u64),
    File {
        image: ImageIdentity,
        file_slot: u32,
    },
    InstancesRetired {
        image: ImageIdentity,
        file_slot: u32,
        ids: Vec<InstanceId>,
    },
    Stopped,
}

pub(crate) struct Invalidation {
    // Read by the tests.
    #[cfg_attr(not(test), allow(dead_code))]
    pub(super) domain: NativeDomainId,
    pub(super) scope: InvalidationScope,
    pub(super) position: Option<u64>,
}

impl Invalidation {
    pub(crate) fn position(&self) -> Option<u64> {
        self.position
    }
    #[cfg(test)]
    pub(crate) fn domain(&self) -> NativeDomainId {
        self.domain
    }
    pub(crate) fn scope(&self) -> &InvalidationScope {
        &self.scope
    }

    #[cfg(test)]
    pub(crate) fn scripted(
        domain: NativeDomainId,
        scope: InvalidationScope,
        position: Option<u64>,
    ) -> Self {
        Self {
            domain,
            scope,
            position,
        }
    }

    pub(crate) fn owned_storage_bytes(&self) -> Option<usize> {
        self.scope.owned_storage_bytes()
    }
}

impl InvalidationScope {
    /// Nested id-list bytes owned by this scope. Only `InstancesRetired`
    /// owns heap ids; every other scope is inline. The match stays
    /// exhaustive so a future id-carrying scope must account itself here.
    pub(crate) fn owned_storage_bytes(&self) -> Option<usize> {
        match self {
            InvalidationScope::InstancesRetired { ids, .. } => {
                let capacity = ids.capacity();
                capacity
                    .checked_mul(std::mem::size_of::<InstanceId>())?
                    .checked_add(if capacity == 0 {
                        0
                    } else {
                        crate::semantics_edge::resources::OWNED_ALLOCATION_PADDING
                    })
            }
            InvalidationScope::CoverageFailed
            | InvalidationScope::AuthorityExhausted
            | InvalidationScope::FaultEra
            | InvalidationScope::ImageRetired(_)
            | InvalidationScope::TaskRetired(_)
            | InvalidationScope::File { .. }
            | InvalidationScope::Stopped => Some(0),
        }
    }
}

impl fmt::Debug for Invalidation {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match &self.scope {
            InvalidationScope::CoverageFailed => "Invalidation(CoverageFailed)",
            InvalidationScope::AuthorityExhausted => "Invalidation(AuthorityExhausted)",
            InvalidationScope::FaultEra => "Invalidation(FaultEra)",
            InvalidationScope::ImageRetired(_) => "Invalidation(ImageRetired)",
            InvalidationScope::TaskRetired(_) => "Invalidation(TaskRetired)",
            InvalidationScope::File { .. } => "Invalidation(File)",
            InvalidationScope::InstancesRetired { .. } => "Invalidation(InstancesRetired)",
            InvalidationScope::Stopped => "Invalidation(Stopped)",
        })
    }
}

pub(crate) struct OtherRecord {
    // Read by the tests.
    #[cfg_attr(not(test), allow(dead_code))]
    pub(super) domain: NativeDomainId,
    #[cfg_attr(not(test), allow(dead_code))]
    pub(super) record: EventRecord,
    pub(super) position: Option<u64>,
}

impl OtherRecord {
    #[cfg(test)]
    pub(crate) fn domain(&self) -> NativeDomainId {
        self.domain
    }
    #[cfg(test)]
    pub(crate) fn record(&self) -> &EventRecord {
        &self.record
    }
    pub(crate) fn position(&self) -> Option<u64> {
        self.position
    }
}

impl fmt::Debug for OtherRecord {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("OtherRecord(<private>)")
    }
}

#[derive(Debug)]
#[allow(clippy::large_enum_variant)] // H7 slice D: Call is the common outcome and carries the 240 B validated object tail inline; outcomes stay allocation-free per tick.
pub(crate) enum TickOutcome {
    Call(RoutedCall),
    Invalidation(Invalidation),
    Other(OtherRecord),
}

impl TickOutcome {
    /// Whether this outcome is an H0 invalidation (a negative):
    /// bounded stashes and merges shed positives first so loss
    /// boundaries survive overflow.
    pub(crate) fn is_invalidation(&self) -> bool {
        matches!(self, TickOutcome::Invalidation(_))
    }

    /// This outcome's H0 position, when the allocator issued one. A
    /// missing position means allocator exhaustion, never a gap the
    /// finalizer may skip.
    pub(crate) fn position(&self) -> Option<u64> {
        match self {
            TickOutcome::Call(call) => call.token(),
            TickOutcome::Invalidation(invalidation) => invalidation.position(),
            TickOutcome::Other(other) => other.position(),
        }
    }

    /// Nested allocations owned by this outcome. Calls and other records
    /// are fully inline (their event records are `Copy`); only an
    /// invalidation may own a heap id list.
    pub(crate) fn owned_storage_bytes(&self) -> Option<usize> {
        match self {
            TickOutcome::Call(_) | TickOutcome::Other(_) => Some(0),
            TickOutcome::Invalidation(invalidation) => invalidation.owned_storage_bytes(),
        }
    }
}

/// One B17 reload-not-excluded disclosure in the semantic-capture report:
/// the finite label plus the affected identity, pushed once per identity
/// on its first tainted continuation. No epochs, ranges or addresses.
/// Redacted Debug: the private image never prints.
#[derive(Clone, PartialEq, Eq)]
pub(crate) struct ReloadNotExcludedReport {
    pub(crate) label: &'static str,
    pub(crate) image: ImageIdentity,
    pub(crate) file_slot: u32,
    pub(crate) ids: Vec<InstanceId>,
}

impl std::fmt::Debug for ReloadNotExcludedReport {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("ReloadNotExcludedReport")
            .field("label", &self.label)
            .field("image", &"<private>")
            .field("file_slot", &self.file_slot)
            .field("ids", &self.ids.len())
            .finish()
    }
}

#[derive(Default, Debug)]
pub(crate) struct TickReport {
    pub(super) outcomes: Vec<TickOutcome>,
    pub(super) current: Vec<CurrentPartitionReceipt>,
    pub(crate) scans: usize,
    pub(crate) observations: Vec<ObserveOutcome>,
    pub(crate) scan_refusals: Vec<ImageQueryRefusal>,
    /// B17 W1 disclosures drained from the router beside the observation
    /// losses: one entry per newly tainted identity, drained once.
    pub(crate) reload_not_excluded: Vec<ReloadNotExcludedReport>,
    /// B17 W1 router totals at drain time: observations that took the
    /// global-only continuation arm, and calls that joined through a
    /// tainted entry. Capture-monotonic and saturating, like the
    /// router counters they snapshot.
    pub(crate) continued_across_global: u64,
    pub(crate) joined_across_global: u64,
    /// B17 carried disclosure-identity shed: identities shed past an
    /// accumulator cap upstream (stash, collected union, stop union).
    /// Saturating u32, so the pinned report size holds; the ledger
    /// folds it into its cumulative counter at stage time. Never a
    /// refused endpoint.
    pub(crate) reload_shed: u32,
    /// Take-requested refresh interests refused by this tick:
    /// requeues refused on a full or contended queue, plus ingress
    /// refused at a dead end. Saturating u32; the batch files it to
    /// the typed loss accumulator at stage time, disclosed as one
    /// row at settle. Never silent loss.
    pub(crate) take_refresh_shed: u32,
    /// Take-requested refresh interests shed as stale by this tick:
    /// stale endpoints consumed, bindings moved or custody lost
    /// mid-cadence, and queued interests dropped at stop. Non-events,
    /// not loss: saturating u32; the batch files it to the typed
    /// note accumulator at stage time, disclosed as one row at
    /// settle. Never silent.
    pub(crate) take_refresh_stale: u32,
    /// Guard signals for the Joint no-progress tripwire: scans attempted
    /// for awaited keys this tick (joined-refresh scans excluded), whether
    /// any job for an awaited key still has a future deadline, and whether
    /// any retained hold for an awaited image is inside its horizon.
    pub(crate) pending_scans: usize,
    pub(crate) awaited_jobs_pending: bool,
    pub(crate) awaited_hold_pending: bool,
    /// H3 disposition inputs (H8): every position below the watermark
    /// was allocated by this tick or earlier; the awaiting floor is the
    /// minimum route-waiting position; the shed floor is the minimum
    /// merge-shed position; exhaustion marks a dead allocator.
    pub(super) allocated_below: u64,
    pub(super) awaiting_floor: Option<u64>,
    /// Programs that still need their scan in this same collection.
    pub(super) scans_left: usize,
    pub(super) shed_floor: Option<u64>,
    pub(super) exhausted: bool,
    /// This tick's collection stopped at its record quantum with more
    /// possibly waiting: the driver commits promptly so the next
    /// service drains again. Retained deliveries never set this.
    pub(crate) collection_saturated: bool,
    /// Held-admission requeue skips this tick, per named reason (see
    /// the `HELD_REQUEUE_SKIP_*` slots): keys evaluated but not queued.
    /// Deferred, never shed; counts only, no identities.
    pub(crate) held_requeue_skips: [u64; 5],
}

/// Slot in `TickReport::held_requeue_skips` for keys that already
/// have a scan job queued.
pub(crate) const HELD_REQUEUE_SKIP_HAS_JOB: usize = 0;

/// Slot for keys with no endpoint (defensive: collection sheds these).
pub(crate) const HELD_REQUEUE_SKIP_NO_ENDPOINT: usize = 1;

/// Slot for keys whose image is retired (exit or exec rebind).
pub(crate) const HELD_REQUEUE_SKIP_RETIRED: usize = 2;

/// Slot for keys whose task holds no semantic binding.
pub(crate) const HELD_REQUEUE_SKIP_UNBOUND: usize = 3;

/// Slot for keys with no live pin for their process this tick.
pub(crate) const HELD_REQUEUE_SKIP_NO_PIN: usize = 4;

pub(super) fn pending_q_array_bytes<T>(capacity: usize) -> Option<usize> {
    capacity
        .checked_mul(std::mem::size_of::<T>())?
        .checked_add(if capacity == 0 {
            0
        } else {
            crate::semantics_edge::resources::OWNED_ALLOCATION_PADDING
        })
}

/// Only this module constructs an owner from the nonrecycled Capture identity.
#[derive(Clone, Copy, PartialEq, Eq)]
pub(crate) struct CollectedH0Owner(pub(super) u64);

/// Move-only acknowledgement minted only after the real collected leaf ran
/// all H0 routing and stamped its actual allocation watermark. The retained
/// raw quantum checks the exact identity before applying any scalar.
pub(crate) struct CollectedH0Disposition {
    pub(super) quantum: crate::semantics_objects::journal::joint_driver::RawQuantumIdentity,
    pub(super) native: NativeDomainId,
    pub(super) owner: CollectedH0Owner,
    pub(super) allocated_below: u64,
    pub(super) pending: bool,
}

/// Constructed only after the Q-checked final Capture.stop below. Neither an
/// ordinary tick disposition nor a caller's completion word has this type.
pub(crate) struct CollectedH0FinishDisposition {
    pub(super) disposition: CollectedH0Disposition,
    pub(super) position: u64,
}

impl CollectedH0FinishDisposition {
    pub(crate) fn into_parts(self) -> (CollectedH0Disposition, u64) {
        (self.disposition, self.position)
    }
}

impl CollectedH0Disposition {
    pub(crate) fn for_quantum(
        self,
        quantum: crate::semantics_objects::journal::joint_driver::RawQuantumIdentity,
        native: NativeDomainId,
    ) -> Option<(CollectedH0Owner, u64, bool)> {
        (self.quantum == quantum && self.native == native && self.allocated_below != 0).then_some((
            self.owner,
            self.allocated_below,
            self.pending,
        ))
    }
}

/// One shared reload-disclosure union for every accumulator merge
/// (collected union, pending-Q union, collected stop union, stashed
/// merge): the incoming identities append behind the kept side under
/// one cumulative `MAX_INSTANCES` cap while the count snapshots
/// max-merge. Past the cap the incoming tail sheds (counted) and
/// the merge still succeeds: disclosures never refuse a semantic
/// merge. The union never exceeds the cap: the incoming side
/// truncates to the remaining room first, so a prepaid accumulator
/// absorbs it without reallocating. Returns shed identities.
pub(crate) fn union_reload_disclosures(
    kept: &mut Vec<ReloadNotExcludedReport>,
    kept_continued: &mut u64,
    kept_joined: &mut u64,
    mut incoming: Vec<ReloadNotExcludedReport>,
    incoming_continued: u64,
    incoming_joined: u64,
) -> u32 {
    let room = MAX_INSTANCES.saturating_sub(kept.len());
    let shed = incoming.len().saturating_sub(room);
    incoming.truncate(room);
    kept.append(&mut incoming);
    *kept_continued = (*kept_continued).max(incoming_continued);
    *kept_joined = (*kept_joined).max(incoming_joined);
    debug_assert!(kept.len() <= MAX_INSTANCES);
    u32::try_from(shed).unwrap_or(u32::MAX)
}

/// Birth-funnel counting helper: how many receipts carry a birth.
/// Every gate that drops receipts counts its birth-bearing ones
/// through this, so the funnel equation balances.
pub(crate) fn count_birth_receipts(receipts: &[CurrentPartitionReceipt]) -> u64 {
    receipts
        .iter()
        .filter(|receipt| receipt.birth_quantum().is_some())
        .count() as u64
}

impl TickReport {
    /// Tests-only report: finalizer and terminal tests script batches
    /// that only the audited collect→audit→route path mints. Production
    /// construction stays move-only.
    #[cfg(test)]
    pub(crate) fn scripted(
        outcomes: Vec<TickOutcome>,
        current: Vec<CurrentPartitionReceipt>,
    ) -> Self {
        Self {
            outcomes,
            current,
            ..Self::default()
        }
    }

    /// Drain this report's current-partition receipts (refresh stashing).
    pub(crate) fn take_current(&mut self) -> Vec<CurrentPartitionReceipt> {
        std::mem::take(&mut self.current)
    }

    /// Drain this report's outcomes (refresh stashing preserves
    /// invalidations beside the receipts).
    pub(crate) fn take_outcomes(&mut self) -> Vec<TickOutcome> {
        std::mem::take(&mut self.outcomes)
    }

    /// Merge lane-stashed refresh receipts behind this tick's own: fresh
    /// receipts first, stashed appended, truncated to batch capacity so
    /// the merged batch never refuses on bounds. Returns shed receipts.
    /// The truncation is defensive-only: a tick accepts at most
    /// MAX_PENDING scans and the stash holds at most MAX_PENDING
    /// receipts, so the merged length never exceeds twice MAX_PENDING,
    /// far below MAX_INSTANCES. Stash overflow itself counts on the
    /// stash's birth shed instead.
    pub(crate) fn merge_stashed_current(&mut self, stashed: Vec<CurrentPartitionReceipt>) -> u64 {
        self.current.extend(stashed);
        let shed = self.current.len().saturating_sub(MAX_INSTANCES);
        self.current.truncate(MAX_INSTANCES);
        debug_assert!(self.current.len() <= MAX_INSTANCES);
        shed as u64
    }

    /// Merge lane-stashed refresh outcomes behind this tick's own,
    /// truncated to batch capacity like the receipts. Returns shed
    /// outcomes. Truncation sheds positives first: a merged
    /// invalidation is H2's loss boundary, while a shed call is
    /// disclosed through the refusal count. Positions increase
    /// monotonically, so the oldest outcome still carries the minimum
    /// barrier when only invalidations remain. Sheds record their
    /// minimum position for H3 disposition; a shed outcome without a
    /// position records allocator exhaustion.
    pub(crate) fn merge_stashed_outcomes(&mut self, stashed: Vec<TickOutcome>) -> u64 {
        self.outcomes.extend(stashed);
        let mut shed = 0u64;
        while self.outcomes.len() > MAX_INSTANCES {
            let at = self
                .outcomes
                .iter()
                .position(|outcome| !outcome.is_invalidation())
                .unwrap_or(0);
            let dropped = self.outcomes.remove(at);
            match dropped.position() {
                Some(position) => {
                    self.shed_floor = Some(
                        self.shed_floor
                            .map_or(position, |floor| floor.min(position)),
                    );
                }
                None => self.exhausted = true,
            }
            shed += 1;
        }
        debug_assert!(self.outcomes.len() <= MAX_INSTANCES);
        shed
    }

    /// Merge lane-stashed reload disclosures behind this tick's own
    /// through the shared disclosure union: one cumulative batch
    /// cap, max-merged count snapshots, counted shed. Returns shed
    /// disclosures as u32 (the disclosure-shed vocabulary; receipt
    /// and outcome shed stays u64 beside the refused-endpoint
    /// total). Fresh disclosures stay ahead of stashed ones; the
    /// snapshots are capture-monotonic router totals, so the maximum
    /// wins and totals survive even when identities shed.
    pub(crate) fn merge_stashed_disclosures(
        &mut self,
        stashed: Vec<ReloadNotExcludedReport>,
        continued_across_global: u64,
        joined_across_global: u64,
    ) -> u32 {
        union_reload_disclosures(
            &mut self.reload_not_excluded,
            &mut self.continued_across_global,
            &mut self.joined_across_global,
            stashed,
            continued_across_global,
            joined_across_global,
        )
    }

    /// Whether the report carries nothing a batch must preserve:
    /// no outcomes, receipts, disclosures, count snapshots or
    /// carried shed. A disclosure, a nonzero snapshot or a nonzero
    /// carried shed (refused or stale) is evidence, never quiet:
    /// dropping a counts-only report would lose the router totals,
    /// and dropping a shed-only report would lose the disclosure
    /// itself.
    pub(crate) fn is_quiet(&self) -> bool {
        self.outcomes.is_empty()
            && self.current.is_empty()
            && self.reload_not_excluded.is_empty()
            && self.continued_across_global == 0
            && self.joined_across_global == 0
            && self.reload_shed == 0
            && self.take_refresh_shed == 0
            && self.take_refresh_stale == 0
    }

    /// H3 disposition inputs for the finalizer: the allocation
    /// watermark, route-waiting floor, shed floor, and exhaustion.
    pub(crate) fn allocated_below(&self) -> u64 {
        self.allocated_below
    }
    pub(crate) fn awaiting_floor(&self) -> Option<u64> {
        self.awaiting_floor
    }
    pub(crate) fn scans_left(&self) -> bool {
        self.scans_left != 0
    }
    /// Whether the collection needs another tick: a call waits for its
    /// route, or a program for its scan.
    pub(crate) fn needs_another_tick(&self) -> bool {
        self.awaiting_floor.is_some() || self.scans_left()
    }
    pub(crate) fn shed_floor(&self) -> Option<u64> {
        self.shed_floor
    }
    pub(crate) fn exhausted(&self) -> bool {
        self.exhausted
    }

    /// Absorb the lane stash's shed floor at merge time: shed positions
    /// from stash overflow join this batch's own merge sheds. The stash
    /// resets on handoff, so each shed reports exactly once.
    pub(crate) fn absorb_shed_floor(&mut self, floor: Option<u64>) {
        if let Some(floor) = floor {
            self.shed_floor = Some(self.shed_floor.map_or(floor, |at| at.min(floor)));
        }
    }

    #[cfg(test)]
    pub(crate) fn scripted_with_disposition(
        outcomes: Vec<TickOutcome>,
        current: Vec<CurrentPartitionReceipt>,
        awaiting_floor: Option<u64>,
        shed_floor: Option<u64>,
        exhausted: bool,
    ) -> Self {
        Self {
            outcomes,
            current,
            awaiting_floor,
            shed_floor,
            exhausted,
            ..Self::default()
        }
    }

    pub(crate) fn into_outcomes(self) -> Vec<TickOutcome> {
        self.outcomes
    }
    pub(crate) fn outcomes(&self) -> &[TickOutcome] {
        &self.outcomes
    }
    pub(crate) fn current(&self) -> &[CurrentPartitionReceipt] {
        &self.current
    }
    pub(crate) fn into_parts(self) -> (Vec<TickOutcome>, Vec<CurrentPartitionReceipt>) {
        (self.outcomes, self.current)
    }
    pub(crate) fn calls(&self) -> impl Iterator<Item = &RoutedCall> {
        self.outcomes.iter().filter_map(|item| match item {
            TickOutcome::Call(call) => Some(call),
            _ => None,
        })
    }
}
