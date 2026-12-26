//! SPDX-License-Identifier: GPL-3.0-or-later
//! SPDX-FileCopyrightText: 2026 Denis Mingulov
//! split-from: src/discovery/inventory_coordinator/counts.rs

use super::*;
use crate::attach::capture::CallsAfterChange;
use crate::discovery::caller_registry::CounterKey;

/// One CALLER_USE pair (C7 C4): the image that owns the row plus the
/// object it names. A row and its refresh counts join on this: the
/// cookie is domain-tagged (tickets are per-domain), the exec sequence
/// disambiguates the ticket's images, and the object is the map key's
/// (`u32`: `AttachObjectId` has no hash).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub(in crate::discovery::engine::inventory_coordinator) struct PairKey {
    pub(in crate::discovery::engine::inventory_coordinator) image: DomainCookie,
    pub(in crate::discovery::engine::inventory_coordinator) exec: u64,
    pub(in crate::discovery::engine::inventory_coordinator) object: u32,
}

impl PairKey {
    pub(in crate::discovery::engine::inventory_coordinator) fn of(row: &WitnessRow) -> Self {
        Self {
            image: row.cookie(),
            exec: row.exec_id(),
            object: row.object.index(),
        }
    }

    pub(in crate::discovery::engine::inventory_coordinator) fn diagnostic_key(
        self,
    ) -> NativePairKey {
        NativePairKey::new(self.image, self.exec, self.object)
    }

    /// The counter of the kernel that the counts of this pair come from.
    pub(super) fn counter(self) -> CounterKey {
        CounterKey {
            image: self.image,
            exec: self.exec,
            object: self.object,
        }
    }

    pub(super) fn of_update(domain: NativeDomainId, update: &CallerCountUpdate) -> Self {
        Self {
            image: DomainCookie::new(domain, update.image.task_cookie),
            exec: update.image.exec_id,
            object: update.object.index(),
        }
    }

    pub(super) fn of_changed(domain: NativeDomainId, calls: &CallsAfterChange) -> Self {
        Self {
            image: DomainCookie::new(domain, calls.image.task_cookie),
            exec: calls.image.exec_id,
            object: calls.object.index(),
        }
    }

    /// Test-only: one scripted pair identity.
    #[cfg(test)]
    pub(in crate::discovery::engine::inventory_coordinator) fn scripted(
        domain: NativeDomainId,
        ticket: u64,
        exec: u64,
        object: u32,
    ) -> Self {
        Self {
            image: DomainCookie::new(domain, ticket),
            exec,
            object,
        }
    }
}

/// The exact class of a pruned dropped pair: its native identity domain
/// and the object it names. Classes are bounded by the capture's
/// domains and attach objects, so their aggregate is small, while the
/// per-pair rows it replaces are per-ever.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub(in crate::discovery::engine::inventory_coordinator) struct PairKeyClass {
    pub(in crate::discovery::engine::inventory_coordinator) domain: NativeDomainId,
    pub(in crate::discovery::engine::inventory_coordinator) object: u32,
}

/// One pruned dropped pair's absolute base, its read anchor, the
/// pass it left the live map, and the host tgid that produced the
/// base: a late revival rebases past exactly this, so pruning never
/// double-counts. A tombstone past the keep window drains only for a
/// gone task whose base is past the window too; a live task's
/// tombstone stays until its task is gone (or the bound folds it,
/// counted), instead of living until domain stop.
#[derive(Debug, Clone, Copy)]
pub(in crate::discovery::engine::inventory_coordinator) struct PrunedPairBase {
    pub(in crate::discovery::engine::inventory_coordinator) base: u64,
    pub(in crate::discovery::engine::inventory_coordinator) base_since: u64,
    pub(in crate::discovery::engine::inventory_coordinator) pruned_since: u64,
    pub(in crate::discovery::engine::inventory_coordinator) pid: u32,
    /// The owning generation's admission start time (`None` when the
    /// drop could not name it): a live pid with another start time is
    /// a successor, so the owner is gone even though the pid lives.
    pub(in crate::discovery::engine::inventory_coordinator) owner_start: Option<u64>,
}

/// A cap-folded dropped pair remembered for its revival: the owning
/// host tgid and absolute base at fold time plus when it folded. A
/// revival past this entry files a disclosed gap for the window
/// past the folded base instead of re-crediting.
#[derive(Debug, Clone, Copy)]
pub(in crate::discovery::engine::inventory_coordinator) struct FoldedPair {
    pub(in crate::discovery::engine::inventory_coordinator) pid: u32,
    pub(in crate::discovery::engine::inventory_coordinator) folded_since: u64,
    pub(in crate::discovery::engine::inventory_coordinator) base: u64,
    /// The owning generation's admission start time (`None` when the
    /// drop could not name it): a live pid with another start time is
    /// a successor, so the owner is gone even though the pid lives.
    pub(in crate::discovery::engine::inventory_coordinator) owner_start: Option<u64>,
}

/// Exact aggregate of pruned dropped-pair bases for one class.
#[derive(Debug, Clone, Copy, Default)]
pub(in crate::discovery::engine::inventory_coordinator) struct DroppedPairTotal {
    pub(in crate::discovery::engine::inventory_coordinator) rows: u64,
    pub(in crate::discovery::engine::inventory_coordinator) base: u64,
}

/// The latest known count of one pair (C7 C4): an absolute saturating
/// lower bound since the pair's first record, with the read that
/// observed it. First-sight `entry_count` and refresh counts merge by
/// maximum, so any arrival order stages the same count.
#[derive(Debug, Clone, Copy)]
pub(in crate::discovery::engine::inventory_coordinator) struct PairCount {
    pub(in crate::discovery::engine::inventory_coordinator) count: u64,
    pub(in crate::discovery::engine::inventory_coordinator) first_ns: u64,
    /// Batch PRE lower bound on the lookup that observed this absolute.
    /// Kept separately from POST observation time when it becomes a base.
    pub(in crate::discovery::engine::inventory_coordinator) anchor_ns: u64,
    pub(in crate::discovery::engine::inventory_coordinator) last_ns: u64,
    /// The original strict advance had a valid, healthy observation bracket.
    pub(in crate::discovery::engine::inventory_coordinator) retirement_usable: bool,
    pub(in crate::discovery::engine::inventory_coordinator) diagnostic_observation: u64,
    pub(in crate::discovery::engine::inventory_coordinator) diagnostic_transition: u64,
}

/// The last count of a pair, and what the diagnostics said about it last.
/// Poll suppression belongs only to the mutable held entry, not immutable reads.
#[derive(Debug, Clone, Copy)]
pub(in crate::discovery::engine::inventory_coordinator) struct HeldPairCount {
    read: PairCount,
    diagnostic_last_raw: Option<u64>,
    diagnostic_refusal: Option<(DiagnosticReason, u64, u64)>,
}

impl HeldPairCount {
    pub(in crate::discovery::engine::inventory_coordinator) fn new(read: PairCount) -> Self {
        Self {
            read,
            diagnostic_last_raw: None,
            diagnostic_refusal: None,
        }
    }

    pub(in crate::discovery::engine::inventory_coordinator) fn read(&self) -> PairCount {
        self.read
    }

    /// The raw count a diagnostic record named last.
    pub(in crate::discovery::engine::inventory_coordinator) fn diagnosed_raw(&self) -> Option<u64> {
        self.diagnostic_last_raw
    }

    /// The refusal a diagnostic record named last.
    pub(in crate::discovery::engine::inventory_coordinator) fn diagnosed_refusal(
        &self,
    ) -> Option<(DiagnosticReason, u64, u64)> {
        self.diagnostic_refusal
    }

    /// The row sets its first record whatever arrived before: a refresh can
    /// only precede it in a scripted batch.
    pub(super) fn set_first_record(&mut self, first_ns: u64) {
        self.read.first_ns = first_ns;
    }

    /// Take a count with its reading when it is higher than the held one.
    pub(super) fn raise(
        &mut self,
        count: u64,
        (anchor_ns, last_ns): (u64, u64),
        retirement_usable: bool,
    ) -> bool {
        let higher = count > self.read.count;
        if higher {
            self.read.count = count;
            self.read.anchor_ns = anchor_ns;
            self.read.last_ns = last_ns;
            self.read.retirement_usable = retirement_usable;
        }
        higher
    }

    pub(super) fn note_diagnosed_count(&mut self, count: u64, observation: u64) {
        self.diagnostic_last_raw = Some(count);
        if count > self.read.count {
            self.read.diagnostic_observation = observation;
        }
    }

    pub(super) fn note_diagnosed_refusal(&mut self, refusal: (DiagnosticReason, u64, u64)) {
        self.diagnostic_refusal = Some(refusal);
    }

    pub(super) fn note_diagnosed_transition(&mut self, transition: u64) {
        self.read.diagnostic_transition = transition;
    }

    /// Test-only: a higher count, as a reading at `anchor_ns` brings it.
    #[cfg(test)]
    pub(in crate::discovery::engine::inventory_coordinator) fn script_count(
        &mut self,
        count: u64,
        anchor_ns: u64,
    ) {
        self.read.count = count;
        self.read.anchor_ns = anchor_ns;
    }
}

impl std::ops::Deref for HeldPairCount {
    type Target = PairCount;
    fn deref(&self) -> &Self::Target {
        &self.read
    }
}

/// Rebase one held absolute count past `base` (F3-03): what stages is
/// only growth past the accounted absolute. The first sight travels
/// with the base: an unbased count keeps the pair's first record,
/// while rebased growth starts at the observing read — a new owner
/// never inherits the pair's backdated history.
pub(super) fn rebased_count(count: PairCount, base: u64) -> PairCount {
    PairCount {
        count: count.count.saturating_sub(base),
        first_ns: if base == 0 {
            count.first_ns
        } else {
            count.last_ns
        },
        anchor_ns: count.anchor_ns,
        last_ns: count.last_ns,
        retirement_usable: count.retirement_usable,
        diagnostic_observation: count.diagnostic_observation,
        diagnostic_transition: count.diagnostic_transition,
    }
}

/// Where one decided pair's counts go (C7 C4).
#[derive(Debug, Clone)]
pub(in crate::discovery::engine::inventory_coordinator) enum PairTarget {
    /// The pair bound to `caller` and its witness resolved to exactly
    /// one edged module: counts stage there — after re-resolving the
    /// endpoint's placement (F7), since sharing that appeared after
    /// the pair bound makes further growth ambiguous. `base` is the
    /// absolute count accounted so far (placed or disclosed; folded
    /// from `staged` at every placement and every confirmed staging):
    /// only growth past it ever
    /// stages, so a re-resolved pair never duplicates history
    /// elsewhere (F3-03), and a re-place onto the history holder
    /// accumulates onto its edge instead of `max`ing growth against
    /// history (round 4, re-place). `staged` is the absolute count
    /// staged so far (including in-flight stagings this publication
    /// has not applied yet): demotion re-roots at it, so in-flight
    /// growth is never staged twice.
    Bound {
        caller: CallerId,
        module: ModuleKey,
        endpoint: EndpointId,
        base: u64,
        staged: u64,
        /// The PRE bound on the read that observed `staged`:
        /// demotion re-roots the base (and its anchor) here.
        staged_ns: u64,
        /// The PRE bound on the read that observed `base`:
        /// demoted growth stages with this as its coverage anchor, so
        /// the ledger window covers the segment the growth executed
        /// in. 0 only when `base` is 0 (nothing accounted yet).
        base_since: u64,
    },
    /// The pair bound to `caller` and waiting on its publication-time
    /// placement: counts stage pending and resolve at publication,
    /// together with the witness. `staged` is the absolute count
    /// staged so far, so only advances re-stage; `base` is the
    /// absolute count accounted so far (0 for a first-sight pair, the
    /// demoted total for a re-resolved one): only growth past it
    /// stages. The publication's decisions finalize it as
    /// [`Self::Bound`] (folding `staged` into the new base) or
    /// [`Self::Dropped`]; an unadmitted single stays pending and
    /// re-resolves on the next advance.
    Pending {
        caller: CallerId,
        modules: Vec<ModuleKey>,
        staged: u64,
        /// The PRE bound on the read that observed `staged`:
        /// finalization folds it into the new base's anchor.
        staged_ns: u64,
        endpoint: EndpointId,
        base: u64,
        /// The PRE bound on the read that observed `base`:
        /// demoted growth stages with this as its coverage anchor.
        /// The pair's first record while unbased.
        base_since: u64,
    },
    /// The pair never publishes from here: binder-unbound, no module
    /// at all, or a rejected publication. Held and later counts drop —
    /// but `base` remembers the absolute count through the drop
    /// (attributed or disclosed history), so a later witness row for
    /// the same pair rebinds past it instead of re-absorbing it (round
    /// 4, rebind). `base_since` is the PRE bound for the `base` read: a
    /// revival's growth windows from the drop. `pid` is the host tgid
    /// that produced the base, carried into the prune tombstone so the
    /// age drain keeps a live task's base (0 when the owning record
    /// was already gone; the drain treats unknown like gone).
    /// `owner_start` is the owning generation's admission start time
    /// (`None` when the drop could not name it): a live pid with
    /// another start time is a successor, so the owner is gone even
    /// though the pid lives.
    Dropped {
        base: u64,
        base_since: u64,
        pid: u32,
        owner_start: Option<u64>,
    },
    /// Exact, previously placed history remains; future ownership needs a fresh fence.
    Suspended {
        caller: CallerId,
        endpoint: EndpointId,
        base: u64,
        base_since: u64,
    },
}

impl PairTarget {
    /// All calls of this reading are in the pair's row.
    pub(super) fn tell_in_row(&mut self, read: PairCount) {
        if let Self::Bound {
            base,
            staged,
            staged_ns,
            base_since,
            ..
        } = self
        {
            (*base, *base_since) = (read.count, read.anchor_ns);
            (*staged, *staged_ns) = (read.count, read.anchor_ns);
        }
    }

    /// This reading is on its way to a row.
    pub(super) fn raise_staged(&mut self, read: PairCount) {
        if let Self::Bound {
            staged, staged_ns, ..
        }
        | Self::Pending {
            staged, staged_ns, ..
        } = self
        {
            *staged = read.count.max(*staged);
            *staged_ns = read.anchor_ns;
        }
    }

    /// A gap has the calls up to this reading: only later ones are added.
    pub(super) fn count_on_after(&mut self, read: PairCount) {
        if let Self::Bound {
            base, base_since, ..
        }
        | Self::Pending {
            base, base_since, ..
        }
        | Self::Suspended {
            base, base_since, ..
        } = self
        {
            (*base, *base_since) = (read.count, read.anchor_ns);
        }
    }

    /// As [`Self::count_on_after`], for a reading that is told late: later
    /// ones may be told already.
    pub(super) fn tell(&mut self, read: PairCount) {
        let told = match self {
            Self::Bound { base, .. }
            | Self::Pending { base, .. }
            | Self::Suspended { base, .. } => *base,
            Self::Dropped { .. } => return,
        };
        if read.count > told {
            self.count_on_after(read);
        }
        if let Self::Bound { staged, .. } | Self::Pending { staged, .. } = self
            && read.count > *staged
        {
            self.raise_staged(read);
        }
    }

    /// Test-only: one bound pair with an exact base.
    #[cfg(test)]
    pub(in crate::discovery::engine::inventory_coordinator) fn scripted_bound(
        caller: CallerId,
        module: ModuleKey,
        endpoint: u32,
        base: u64,
        staged: u64,
    ) -> Self {
        Self::Bound {
            caller,
            module,
            endpoint: EndpointId(endpoint),
            base,
            staged,
            staged_ns: 0,
            base_since: 0,
        }
    }
}
