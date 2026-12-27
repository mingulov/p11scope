//! SPDX-License-Identifier: GPL-3.0-or-later
//! SPDX-FileCopyrightText: 2026 Denis Mingulov
//! split-from: src/inventory/semantics/joint/machine.rs

use super::*;
use crate::discovery::caller_registry::REFUSED_LINK_LIMIT;

/// Scalar failure, H3 and active-result tags; no proof payload is copied.
#[cfg(test)]
pub(super) type JointAuditDiagnostic = (
    Option<crate::semantics_objects::journal::JournalGap>,
    &'static str,
    Option<u64>,
    Option<u64>,
    &'static str,
);

pub(super) struct Collected {
    pub(super) raw: RawJointQuantum,
    pub(super) attempted: usize,
    pub(super) poll: DispatchPoll,
    pub(super) reports: Option<CollectedReports>,
    /// A Requested demand already took its one fresh pull past a stale
    /// no-backlog poll, so the quiet case still binds after one pull.
    pub(super) request_pulled: bool,
    /// Consecutive true no-job stalls: incomplete merges that appended no
    /// outcome or receipt, attempted no scan for an awaited key, and saw
    /// no future-deadline job or in-horizon hold. Any progress, scan,
    /// future deadline or hold resets it; reaching the bound expires the
    /// stuck waiters as unobserved and publishes with joined outcomes kept.
    pub(super) h0_idle_passes: u32,
    /// The guard trip cause, set when the bound expires the stall and
    /// cleared by the next progressing merge.
    pub(super) h0_guard_trip: Option<&'static str>,
    /// First-poll timestamp of this quantum: the pre-grant extension
    /// bound starts here. `None` closes like an expired bound.
    pub(super) pregrant_first_poll: Option<Instant>,
}

impl Collected {
    pub(super) fn h0_accumulated(&self) -> Option<(usize, usize)> {
        self.reports.as_ref().and_then(|reports| {
            reports
                .batch
                .as_ref()
                .map(|batch| (batch.outcomes.len(), batch.current.len()))
        })
    }

    /// Count one incomplete merge toward the no-progress bound. Returns
    /// true when the bound trips a true no-job stall. Any newly
    /// accumulated outcome or receipt resets the count and clears a
    /// stale trip cause, as does any scan attempted for an awaited key
    /// (even if refused), any job for an awaited key with a future
    /// deadline, or any retained hold inside its horizon — so only a
    /// waiter set with no job, no hold, no deadline and no scan can
    /// trip, and the drive line never publishes a trip that expired
    /// nothing.
    pub(super) fn note_h0_merge(
        &mut self,
        before: Option<(usize, usize)>,
        has_pending_scans: bool,
        has_future_job: bool,
        has_hold: bool,
    ) -> bool {
        if self.h0_accumulated() != before {
            self.h0_idle_passes = 0;
            self.h0_guard_trip = None;
            return false;
        }
        if has_pending_scans || has_future_job || has_hold {
            self.h0_idle_passes = 0;
            self.h0_guard_trip = None;
            return false;
        }
        self.h0_idle_passes = self.h0_idle_passes.saturating_add(1);
        self.h0_idle_passes >= H0_NO_PROGRESS_BOUND
    }
}

pub(super) enum PendingQResolution {
    Attempted,
    Resolved,
}

/// One output slot beside the SAME Collected owner. Its state records whether
/// the actual Capture callback returned; neither state grants Q/H3 authority.
/// Buffers must drop before their original prepaid lease.
pub(super) struct PendingQReport {
    pub(super) report: TickReport,
    pub(super) resolution: PendingQResolution,
    pub(super) bytes: usize,
    pub(super) _storage: ResourceLease,
}

pub(super) enum FinishDiscovery {
    Pending,
    AtQ,
}
pub(super) struct FinishControl {
    pub(super) q: Option<Box<CollectedFinishQ>>,
    // Held only: the Q-box lease refunds when the Finish control drops.
    #[expect(dead_code, reason = "held: the Q box lease refunds when this drops")]
    pub(super) q_storage: Option<ResourceLease>,
    pub(super) discovery: FinishDiscovery,
}

#[allow(clippy::large_enum_variant)] // The complete bounded original stays inline in the paid machine.
pub(super) enum Phase {
    Idle,
    /// A started ingest-break void whose reservation sweep still owns
    /// work. Holds the machine here, deferring collection and
    /// publication, while the owner's fenced failure and prepaid lease
    /// wait unpublished until the sweep completes (at most 64 leaf
    /// units per credit, INV-2).
    Voiding,
    /// A completed sweep whose stranded staged disposal still owns
    /// work. Holds the machine here, retaining the published fenced
    /// failure and exact per-feed reduction state while deferring
    /// collection and gap disclosure until disposal completes (at most
    /// 64 leaf units per credit: one per feed visit, one per staged
    /// head plus each link walk on its release, INV-2).
    VoidingStaged,
    Collecting(Collected),
    Binding(Collected),
    AwaitH0(Collected),
    PendingQ {
        original: Collected,
        pending: PendingQReport,
    },
    Preparing(Collected),
    PreparationAttempted(Collected),
    FinishStopReady(Collected),
    FinishStopReport {
        original: Collected,
        pending: PendingQReport,
    },
    PreparingAdmissions(Collected),
    BindingKeys {
        original: Collected,
        cursor: usize,
    },
    Ingesting(Collected),
    StagingNegative(Collected),
    Claiming {
        original: IngestedRaw,
        identity: RawQuantumIdentity,
        base: u64,
    },
    InstallingClosure {
        original: IngestedRaw,
        identity: RawQuantumIdentity,
        base: u64,
    },
    Births {
        original: IngestedRaw,
        identity: RawQuantumIdentity,
        base: u64,
    },
    Staging {
        original: IngestedRaw,
        identity: RawQuantumIdentity,
        base: u64,
    },
    Auditing {
        original: IngestedRaw,
        identity: RawQuantumIdentity,
        base: u64,
    },
    Negative {
        original: RawDisposition,
        identity: RawQuantumIdentity,
        base: u64,
    },
    Audited {
        frame: Option<IngestedJointQuantum>,
        identity: RawQuantumIdentity,
        base: u64,
    },
    PublishedLossPoll {
        receipt: BatchReceipt,
        identity: RawQuantumIdentity,
        base: u64,
        final_original: bool,
        ring_polled: bool,
        stash_insert_polled: bool,
        stash_mismatch_polled: bool,
    },
}

/// One paid accumulator for the original collection's H0 reports. Incoming
/// reports move here before another retry. The extra inline slot preserves an
/// unmerged original on a bounds refusal; it is not another staging queue.
pub(super) struct CollectedReports {
    pub(super) batch: Option<SemanticBatch>,
    pub(super) refused: Option<SemanticBatch>,
    pub(super) receipt_limit: usize,
    pub(super) nested_per_receipt: usize,
    pub(super) nested_limit: usize,
    pub(super) nested_used: usize,
    pub(super) _storage: ResourceLease,
}

pub(super) fn array_bytes<T>(capacity: usize) -> Option<usize> {
    capacity
        .checked_mul(size_of::<T>())?
        .checked_add(if capacity == 0 {
            0
        } else {
            OWNED_ALLOCATION_PADDING
        })
}

/// Binding budgets computed from measured Binding inputs. A pure function
/// of its arguments so tests can exercise the exact production formula.
/// The queued take-requested refresh interests join the receipt limit:
/// every queued interest can mint one receipt when the tick drains it,
/// so a reservation that ignored them would latch a legitimate burst.
/// Interests created after the snapshot draw from a bounded per-pass
/// headroom instead (creation past it is refused with a typed gap),
/// so the reservation funds a closed total, never an open burst.
pub(super) struct CollectedBudgets {
    pub(super) receipt_limit: usize,
    pub(super) nested_per_receipt: usize,
    pub(super) nested_limit: usize,
    pub(super) bytes: usize,
}

pub(super) fn collected_budgets(
    partitions: usize,
    stashed_count: usize,
    stashed_nested: usize,
    watched_bound: usize,
    queued_refresh_interests: usize,
) -> Option<CollectedBudgets> {
    let receipt_limit = partitions
        .checked_add(stashed_count)?
        .checked_add(REFRESHES_PER_BIND)?
        .checked_add(queued_refresh_interests)?
        .checked_add(crate::semantic_capture::REFRESH_POST_SNAPSHOT_HEADROOM)?;
    let allocation_limit = receipt_limit.checked_next_power_of_two()?;
    // Beside its ids a receipt owns a watched-file copy and, for a program
    // whose file is refused, the text of its link.
    let copies_per_receipt =
        watched_bound.checked_add(REFUSED_LINK_LIMIT + OWNED_ALLOCATION_PADDING)?;
    let nested_per_receipt =
        array_bytes::<InstanceId>(MAX_INSTANCES)?.checked_add(copies_per_receipt)?;
    // Nested bytes are bounded globally, not per receipt times the
    // count: every pass receipt names its own partition's current
    // instances from the router's shared minted pool, so the distinct
    // keys together name at most MAX_INSTANCES ids. Each id list is
    // collected with capacity at most twice its length plus one
    // minimal allocation (pinned-toolchain growth law), plus its own
    // padding, one watched-file copy and one link text. The merge checks below
    // enforce this cumulative limit before taking any batch.
    let tick_nested = (|| {
        MAX_INSTANCES
            .checked_mul(2)?
            .checked_add(partitions.checked_mul(4)?)?
            .checked_mul(size_of::<InstanceId>())?
            .checked_add(partitions.checked_mul(OWNED_ALLOCATION_PADDING)?)?
            .checked_add(partitions.checked_mul(copies_per_receipt)?)
    })()?;
    // The binder runs after the reservation measured the stash and leaves
    // up to REFRESHES_PER_BIND receipts there, each within
    // nested_per_receipt by the merge-time per-receipt check. Reserve four
    // full per-receipt allowances so any four post-reservation receipts
    // fit regardless of id overlap with the tick scans.
    let binder_margin = REFRESHES_PER_BIND.checked_mul(nested_per_receipt)?;
    // Queued take-requested refresh interests each drain into one
    // refresh receipt that re-scans its bound pair, exactly like the
    // binder receipts above: overlap with tick keys is honest, so the
    // shared-pool argument cannot cover them and each needs a full
    // per-receipt allowance (ids plus padding plus its own watched
    // copy) regardless of overlap. Without this term the count fix
    // would admit a burst the byte check then latches. The headroom
    // funds post-snapshot creation, which the admission gate caps at
    // exactly this constant: the two cannot drift apart.
    let queued_margin = queued_refresh_interests
        .checked_add(crate::semantic_capture::REFRESH_POST_SNAPSHOT_HEADROOM)?
        .checked_mul(nested_per_receipt)?;
    // Outcome-owned invalidation id lists merge into the same accumulator
    // with no receipt of their own, so they need their own bounded term:
    // at most one id list per merged outcome (merged outcomes are capped
    // at MAX_INSTANCES by the count checks), the lists together name at
    // most MAX_INSTANCES distinct minted ids (observation losses name
    // evicted keys, prior-id invalidations name live keys, disjoint
    // within the mint budget), each collected with the pinned growth law.
    let outcome_nested = (|| {
        MAX_INSTANCES
            .checked_mul(2)?
            .checked_add(MAX_INSTANCES.checked_mul(4)?)?
            .checked_mul(size_of::<InstanceId>())?
            .checked_add(MAX_INSTANCES.checked_mul(OWNED_ALLOCATION_PADDING)?)
    })()?;
    // Disclosure-owned instance id lists merge into the accumulator
    // with the collected unions' disclosures: same shape as the
    // outcome lists (at most one list per disclosure, the union bound
    // caps the lists at MAX_INSTANCES, the lists together name
    // minted-pool ids, each collected with the pinned growth law).
    // Covered unconditionally: the shared union truncates the
    // incoming tail to the remaining room before appending, moving
    // the lists without growth, so no merge-time charge applies.
    let disclosure_nested = (|| {
        MAX_INSTANCES
            .checked_mul(2)?
            .checked_add(MAX_INSTANCES.checked_mul(4)?)?
            .checked_mul(size_of::<InstanceId>())?
            .checked_add(MAX_INSTANCES.checked_mul(OWNED_ALLOCATION_PADDING)?)
    })()?;
    let nested_limit = tick_nested
        .checked_add(stashed_nested)?
        .checked_add(binder_margin)?
        .checked_add(queued_margin)?
        .checked_add(outcome_nested)?
        .checked_add(disclosure_nested)?;
    // Both the accumulator and the current callback's original buffers
    // coexist. Each Current keeps its actual IDs/watched-file allocation.
    // Empty-input retries resolve those same jobs, never add interests.
    let bytes = (|| {
        size_of::<CollectedReports>()
            .checked_add(array_bytes::<TickOutcome>(MAX_INSTANCES)?.checked_mul(2)?)?
            .checked_add(array_bytes::<CurrentPartitionReceipt>(allocation_limit)?.checked_mul(2)?)?
            .checked_add(array_bytes::<LaneNegative>(MAX_LANE_NEGATIVES)?.checked_mul(2)?)?
            .checked_add(array_bytes::<ReloadNotExcludedReport>(MAX_INSTANCES)?.checked_mul(2)?)?
            .checked_add(nested_limit.checked_mul(2)?)
    })()?;
    Some(CollectedBudgets {
        receipt_limit,
        nested_per_receipt,
        nested_limit,
        bytes,
    })
}

impl CollectedReports {
    pub(super) fn new(
        lane: &AttestedSemanticLane,
        raw: &RawJointQuantum,
        reserve: &SemanticResourceReserver,
    ) -> Result<Self, SemanticRefusal> {
        // Receipts are minted per input partition, never per record: one
        // scan job per (caller image, provider slot) key, one accepted scan
        // per job per pass (an accepted scan resolves every waiting call of
        // its key, so the job is never requeued), plus whatever the refresh
        // stash still holds and the binder's at most four refresh receipts.
        // Count the distinct CALL partitions with an allocation-free scalar
        // scan, so counting itself needs no lease. Event slots over-approximate
        // attachment file slots (the slot-to-endpoint map is a function), and
        // non-call records mint no jobs, so this count still dominates.
        let records = raw
            .h0_input(lane.domain(), MAX_PENDING)
            .map_err(|_| SemanticRefusal::ProviderStorage)?
            .0;
        let mut partitions = 0usize;
        for (index, record) in records.iter().enumerate() {
            if record.base.event.event_type != event_type::CALL {
                continue;
            }
            let image = record.base.event.image;
            let key = (image.task_cookie, image.exec_id, record.base.event.slot);
            let seen = records[..index].iter().any(|prior| {
                prior.base.event.event_type == event_type::CALL
                    && prior.base.event.image.task_cookie == key.0
                    && prior.base.event.image.exec_id == key.1
                    && prior.base.event.slot == key.2
            });
            if !seen {
                partitions += 1;
            }
        }
        // Stashed refresh receipts drain into this same pass's first tick.
        // They already exist, so measure their exact nested bytes instead
        // of bounding them. An unmeasurable receipt cannot be covered.
        let mut stashed_count = 0usize;
        let mut stashed_nested = 0usize;
        if let Some(live) = lane.live.as_deref() {
            for receipt in live.stashed_refresh.stashed.iter() {
                stashed_count = stashed_count
                    .checked_add(1)
                    .ok_or(SemanticRefusal::ProviderStorage)?;
                stashed_nested = stashed_nested
                    .checked_add(
                        receipt
                            .owned_storage_bytes()
                            .ok_or(SemanticRefusal::ProviderStorage)?,
                    )
                    .ok_or(SemanticRefusal::ProviderStorage)?;
            }
        }
        let mut watched_bound = 0;
        for object in lane.subset().required().keys() {
            watched_bound = watched_bound.max(
                lane.subset()
                    .pins()
                    .retained_target_copy_allocation_charge(*object)
                    .ok_or(SemanticRefusal::ProviderStorage)?,
            );
        }
        // Queued take-requested refresh interests drain into this same
        // pass's ticks, one receipt each. The pass opens its interest
        // budget here (resetting the post-snapshot creation counter
        // and measuring the queue under one lock); later creates draw
        // from the funded headroom and refuse past it, so the pass
        // funds a closed total. Without a live lane there is no
        // capture to queue on, hence no interests to fund.
        let queued_refresh_interests = lane
            .live
            .as_deref()
            .map_or(0, |live| live.capture.begin_refresh_interest_pass());
        let budgets = collected_budgets(
            partitions,
            stashed_count,
            stashed_nested,
            watched_bound,
            queued_refresh_interests,
        )
        .ok_or(SemanticRefusal::ProviderStorage)?;
        let storage = reserve
            .reserve(budgets.bytes)
            .map_err(|_| SemanticRefusal::ProviderStorage)?;
        let mut outcomes = Vec::new();
        let mut current = Vec::new();
        let mut negatives = Vec::new();
        let mut reload_not_excluded = Vec::new();
        outcomes
            .try_reserve_exact(MAX_INSTANCES)
            .map_err(|_| SemanticRefusal::ProviderStorage)?;
        current
            .try_reserve_exact(budgets.receipt_limit)
            .map_err(|_| SemanticRefusal::ProviderStorage)?;
        negatives
            .try_reserve_exact(MAX_LANE_NEGATIVES)
            .map_err(|_| SemanticRefusal::ProviderStorage)?;
        reload_not_excluded
            .try_reserve_exact(MAX_INSTANCES)
            .map_err(|_| SemanticRefusal::ProviderStorage)?;
        if outcomes.capacity() != MAX_INSTANCES
            || current.capacity() != budgets.receipt_limit
            || negatives.capacity() != MAX_LANE_NEGATIVES
            || reload_not_excluded.capacity() != MAX_INSTANCES
        {
            return Err(SemanticRefusal::ProviderStorage);
        }
        Ok(Self {
            batch: Some(SemanticBatch {
                domain: lane.domain(),
                outcomes,
                current,
                negatives,
                observed_ns: 0,
                awaiting_floor: None,
                shed_floor: None,
                exhausted: false,
                scans: AwaitedScans::None,
                awaited_jobs_pending: false,
                awaited_hold_pending: false,
                reload_not_excluded,
                continued_across_global: 0,
                joined_across_global: 0,
                reload_shed: 0,
                take_refresh_shed: 0,
                take_refresh_stale: 0,
            }),
            refused: None,
            receipt_limit: budgets.receipt_limit,
            nested_per_receipt: budgets.nested_per_receipt,
            nested_limit: budgets.nested_limit,
            nested_used: 0,
            _storage: storage,
        })
    }

    #[cfg(test)]
    pub(super) fn for_test(
        domain: crate::attach::capture::NativeDomainId,
        budgets: CollectedBudgets,
        storage: ResourceLease,
    ) -> Result<Self, SemanticRefusal> {
        let mut outcomes = Vec::new();
        let mut current = Vec::new();
        let mut negatives = Vec::new();
        let mut reload_not_excluded = Vec::new();
        outcomes
            .try_reserve_exact(MAX_INSTANCES)
            .map_err(|_| SemanticRefusal::ProviderStorage)?;
        current
            .try_reserve_exact(budgets.receipt_limit)
            .map_err(|_| SemanticRefusal::ProviderStorage)?;
        negatives
            .try_reserve_exact(MAX_LANE_NEGATIVES)
            .map_err(|_| SemanticRefusal::ProviderStorage)?;
        reload_not_excluded
            .try_reserve_exact(MAX_INSTANCES)
            .map_err(|_| SemanticRefusal::ProviderStorage)?;
        if outcomes.capacity() != MAX_INSTANCES
            || current.capacity() != budgets.receipt_limit
            || negatives.capacity() != MAX_LANE_NEGATIVES
            || reload_not_excluded.capacity() != MAX_INSTANCES
        {
            return Err(SemanticRefusal::ProviderStorage);
        }
        Ok(Self {
            batch: Some(SemanticBatch {
                domain,
                outcomes,
                current,
                negatives,
                observed_ns: 0,
                awaiting_floor: None,
                shed_floor: None,
                exhausted: false,
                scans: AwaitedScans::None,
                awaited_jobs_pending: false,
                awaited_hold_pending: false,
                reload_not_excluded,
                continued_across_global: 0,
                joined_across_global: 0,
                reload_shed: 0,
                take_refresh_shed: 0,
                take_refresh_stale: 0,
            }),
            refused: None,
            receipt_limit: budgets.receipt_limit,
            nested_per_receipt: budgets.nested_per_receipt,
            nested_limit: budgets.nested_limit,
            nested_used: 0,
            _storage: storage,
        })
    }

    #[cfg(test)]
    pub(super) fn receipt_limit_for_test(&self) -> usize {
        self.receipt_limit
    }

    #[cfg(test)]
    pub(super) fn nested_per_receipt_for_test(&self) -> usize {
        self.nested_per_receipt
    }

    #[cfg(test)]
    pub(super) fn nested_limit_for_test(&self) -> usize {
        self.nested_limit
    }

    #[cfg(test)]
    pub(super) fn nested_used_for_test(&self) -> usize {
        self.nested_used
    }

    pub(super) fn merge(&mut self, mut incoming: SemanticBatch) -> Result<bool, SemanticRefusal> {
        let batch = self.batch.as_mut().expect("not staged until H0 finishes");
        // The cumulative nested check mirrors the count checks: measure the
        // incoming receipts' and outcomes' exact bytes first. An
        // unmeasurable entry, an overflowing sum, or a total past the
        // prepaid limit refuses before any field moves; the retained
        // incoming batch keeps its diagnosis.
        let incoming_nested: Option<usize> = incoming
            .current
            .iter()
            .try_fold(0usize, |sum, receipt| {
                sum.checked_add(receipt.owned_storage_bytes()?)
            })
            .and_then(|sum| {
                incoming.outcomes.iter().try_fold(sum, |sum, outcome| {
                    sum.checked_add(outcome.owned_storage_bytes()?)
                })
            });
        let nested_total = incoming_nested.and_then(|nested| self.nested_used.checked_add(nested));
        let fits = incoming.domain == batch.domain
            && batch
                .outcomes
                .len()
                .checked_add(incoming.outcomes.len())
                .is_some_and(|count| count <= MAX_INSTANCES)
            && batch
                .current
                .len()
                .checked_add(incoming.current.len())
                .is_some_and(|count| count <= self.receipt_limit)
            && batch
                .negatives
                .len()
                .checked_add(incoming.negatives.len())
                .is_some_and(|count| count <= MAX_LANE_NEGATIVES)
            && incoming.current.iter().all(|receipt| {
                receipt
                    .owned_storage_bytes()
                    .is_some_and(|bytes| bytes <= self.nested_per_receipt)
            })
            && nested_total.is_some_and(|total| total <= self.nested_limit);
        if !fits {
            self.refused = Some(incoming);
            return Err(SemanticRefusal::ProviderStorage);
        }
        self.nested_used = nested_total.expect("the fits check measured this same total");
        batch.outcomes.append(&mut incoming.outcomes);
        batch.current.append(&mut incoming.current);
        batch.negatives.append(&mut incoming.negatives);
        // The disclosure quadrant unions through the shared helper
        // under the same cumulative cap: past the cap the incoming
        // tail sheds (counted on the carried shed) and the merge
        // still succeeds — disclosures never refuse the merge. The
        // incoming batch is consumed, so its carried shed moves too.
        let shed = union_reload_disclosures(
            &mut batch.reload_not_excluded,
            &mut batch.continued_across_global,
            &mut batch.joined_across_global,
            std::mem::take(&mut incoming.reload_not_excluded),
            incoming.continued_across_global,
            incoming.joined_across_global,
        );
        batch.reload_shed = batch
            .reload_shed
            .saturating_add(shed)
            .saturating_add(std::mem::take(&mut incoming.reload_shed));
        batch.take_refresh_shed = batch
            .take_refresh_shed
            .saturating_add(std::mem::take(&mut incoming.take_refresh_shed));
        batch.take_refresh_stale = batch
            .take_refresh_stale
            .saturating_add(std::mem::take(&mut incoming.take_refresh_stale));
        batch.observed_ns = batch.observed_ns.max(incoming.observed_ns);
        // A resolved old floor must not strand its own collection forever.
        batch.awaiting_floor = incoming.awaiting_floor;
        batch.scans = incoming.scans;
        batch.shed_floor = batch
            .shed_floor
            .into_iter()
            .chain(incoming.shed_floor)
            .min();
        batch.exhausted |= incoming.exhausted;
        Ok(batch.awaiting_floor.is_none() && !batch.scans_left())
    }

    /// Refuse before taking any produced field. The accumulator's original
    /// capacities already cover the union, so this transfer cannot allocate.
    pub(super) fn merge_pending_q(
        &mut self,
        domain: crate::attach::capture::NativeDomainId,
        incoming: &mut TickReport,
    ) -> Result<bool, SemanticRefusal> {
        let batch = self.batch.as_mut().ok_or(SemanticRefusal::Unavailable)?;
        let outcomes = batch.outcomes.len().checked_add(incoming.outcomes().len());
        let current = batch.current.len().checked_add(incoming.current().len());
        let incoming_nested: Option<usize> = incoming
            .current()
            .iter()
            .try_fold(0usize, |sum, receipt| {
                sum.checked_add(receipt.owned_storage_bytes()?)
            })
            .and_then(|sum| {
                incoming.outcomes().iter().try_fold(sum, |sum, outcome| {
                    sum.checked_add(outcome.owned_storage_bytes()?)
                })
            });
        let nested_total = incoming_nested.and_then(|nested| self.nested_used.checked_add(nested));
        if self.refused.is_some()
            || domain != batch.domain
            || !outcomes
                .is_some_and(|count| count <= MAX_INSTANCES && count <= batch.outcomes.capacity())
            || !current.is_some_and(|count| {
                count <= self.receipt_limit && count <= batch.current.capacity()
            })
            || !incoming.current().iter().all(|receipt| {
                receipt
                    .owned_storage_bytes()
                    .is_some_and(|bytes| bytes <= self.nested_per_receipt)
            })
            || !nested_total.is_some_and(|total| total <= self.nested_limit)
        {
            return Err(SemanticRefusal::ProviderStorage);
        }
        self.nested_used = nested_total.expect("the merge checks measured this same total");
        batch.awaiting_floor = incoming.awaiting_floor();
        // The programs left are scanned by the ordinary tick at Q, next.
        batch.scans = if incoming.scans_left() {
            AwaitedScans::Left
        } else {
            AwaitedScans::None
        };
        batch.shed_floor = batch
            .shed_floor
            .into_iter()
            .chain(incoming.shed_floor())
            .min();
        batch.exhausted |= incoming.exhausted();
        batch.observed_ns = batch
            .observed_ns
            .max(crate::discovery::caller_registry::now_ns());
        // The pending report's disclosure quadrant joins the
        // accumulator through the shared helper, like `merge`: shed
        // instead of refuse past the cumulative cap, counts always
        // max-merged, and the report's carried shed moves too.
        let shed = union_reload_disclosures(
            &mut batch.reload_not_excluded,
            &mut batch.continued_across_global,
            &mut batch.joined_across_global,
            std::mem::take(&mut incoming.reload_not_excluded),
            incoming.continued_across_global,
            incoming.joined_across_global,
        );
        batch.reload_shed = batch
            .reload_shed
            .saturating_add(shed)
            .saturating_add(std::mem::take(&mut incoming.reload_shed));
        batch.take_refresh_shed = batch
            .take_refresh_shed
            .saturating_add(std::mem::take(&mut incoming.take_refresh_shed));
        batch.take_refresh_stale = batch
            .take_refresh_stale
            .saturating_add(std::mem::take(&mut incoming.take_refresh_stale));
        incoming.continued_across_global = 0;
        incoming.joined_across_global = 0;
        let mut outcomes = incoming.take_outcomes();
        let mut current = incoming.take_current();
        batch.outcomes.append(&mut outcomes);
        batch.current.append(&mut current);
        drop(outcomes);
        drop(current);
        Ok(batch.awaiting_floor.is_none() && !batch.scans_left())
    }
}
