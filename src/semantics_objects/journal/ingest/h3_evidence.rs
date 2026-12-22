//! SPDX-License-Identifier: GPL-3.0-or-later
//! SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
//! split-from: src/semantics_objects/journal/ingest.rs

use super::*;

// ---------------------------------------------------------------------------
// Audit and bootstrap receipts, the sealed prefix and the seal
// ---------------------------------------------------------------------------

/// H3's post-finalizer disposition, minted only by the actual
/// finalizer from its complete disposition state. All positions share
/// H0's one immutable position authority (its checked allocation
/// counter); the seal enforces coverage in that space against the
/// collection's allocation watermark, never against journal ordinals.
/// Private fields: only the finalizer derivation or the test script
/// builds one.
#[derive(Debug, Clone)]
pub(crate) enum H3DispositionEvidence {
    /// Every H0 position at or below the staged maximum is disposed,
    /// except positions at or above the pending floor (route-waiting,
    /// unpublished or lane-stashed). The maximum is monotone over
    /// previous evidence; the floor is always the current one.
    Clean {
        staged_max: u64,
        pending_floor: Option<u64>,
    },
    /// A loss barrier stands at the cut: staged negatives, shed
    /// positions or dropped batches. The seal voids once and forgives
    /// the barrier on re-presentation.
    StagedLoss { barrier: u64 },
    /// The H0 allocator is exhausted: no future position can certify.
    /// Permanent; the seal stops the adapter.
    Exhausted,
}

impl H3DispositionEvidence {
    /// Production derivation from the finalizer's complete disposition
    /// state: staged negatives, staged outcome positions (calls and
    /// invalidations alike), the route-waiting floor, the shed floor,
    /// the unpublished floor, and allocator exhaustion. Called from
    /// the actual `finalize_batch`; the coordinator stores the result
    /// as the seal's H3 evidence. `acked_below` is the seal's H3-loss
    /// acknowledgement: H0 positions below it were voided by a seal.
    #[allow(clippy::too_many_arguments)] // The finalizer's exact disposition facts plus the seal's ack.
    pub(crate) fn from_finalizer_batch(
        negatives: &[crate::inventory_semantics::LaneNegative],
        staged: &[Option<u64>],
        awaiting_floor: Option<u64>,
        shed_floor: Option<u64>,
        unpublished_floor: Option<u64>,
        exhausted: bool,
        previous: &Self,
        acked_below: u64,
    ) -> Self {
        use crate::inventory_semantics::LaneNegative;
        // Exhaustion sticks: an unpositioned outcome (or a dead
        // previous) means the allocator can never certify again.
        if matches!(previous, Self::Exhausted) || exhausted || staged.iter().any(Option::is_none) {
            return Self::Exhausted;
        }
        let mut barrier: Option<u64> = None;
        let mut narrow = |cut: u64| {
            barrier = Some(barrier.map_or(cut, |at: u64| at.min(cut)));
        };
        for negative in negatives {
            match negative {
                LaneNegative::CutBarrier { ordinal } => narrow(*ordinal),
                LaneNegative::CollectionRefused { .. } => narrow(0),
            }
        }
        if let Some(shed) = shed_floor {
            narrow(shed);
        }
        if let Some(barrier) = barrier {
            return Self::StagedLoss { barrier };
        }
        // An unacknowledged loss barrier persists: only the seal's
        // explicit void (positions below `acked_below`) releases the
        // next mint into Clean. A clean batch never overwrites a loss
        // the seal has not consumed.
        if let Self::StagedLoss { barrier } = previous
            && *barrier >= acked_below
        {
            return Self::StagedLoss { barrier: *barrier };
        }
        // The certified maximum is monotone over previous evidence; a
        // voided loss barrier restarts it through the seal's acknowledged
        // interval (those positions were disposed as loss, not success).
        // A quiet next batch need not issue a new position to cover that
        // already disposed interval. The pending floor
        // is the current minimum over route-waiting and unpublished
        // positions.
        let base = match previous {
            Self::Clean { staged_max, .. } => *staged_max,
            Self::StagedLoss { barrier } => (*barrier).max(acked_below.saturating_sub(1)),
            Self::Exhausted => return Self::Exhausted,
        };
        let mut staged_max = base;
        for position in staged.iter().flatten() {
            staged_max = staged_max.max(*position);
        }
        let pending_floor = awaiting_floor.into_iter().chain(unpublished_floor).min();
        Self::Clean {
            staged_max,
            pending_floor,
        }
    }

    /// Genesis evidence: nothing disposed, nothing lost, nothing pending.
    pub(crate) fn genesis() -> Self {
        Self::Clean {
            staged_max: 0,
            pending_floor: None,
        }
    }

    #[cfg(test)]
    pub(crate) fn scripted_clean(staged_max: u64) -> Self {
        Self::Clean {
            staged_max,
            pending_floor: None,
        }
    }

    #[cfg(test)]
    pub(crate) fn scripted_clean_pending(staged_max: u64, pending_floor: Option<u64>) -> Self {
        Self::Clean {
            staged_max,
            pending_floor,
        }
    }

    #[cfg(test)]
    pub(crate) fn scripted_loss(barrier: u64) -> Self {
        Self::StagedLoss { barrier }
    }

    #[cfg(test)]
    pub(crate) fn scripted_exhausted() -> Self {
        Self::Exhausted
    }
}

/// The seal's H3 evidence source: the actual H3 finalizer. The audit
/// constructor takes (consumes) the latest minted disposition through
/// this trait, so the seal never audits caller-supplied H3 evidence.
/// Loss barriers persist across takes until the seal voids them; the
/// joint tick forwards the seal's void report to the finalizer's
/// acknowledgement.
pub(crate) trait H3EvidenceSource {
    fn take_h3_disposition(&mut self) -> H3DispositionEvidence;
}

/// The joint tick's H3 finalizer: the actual finalizer takes (consumes)
/// dispositions and accepts the seal's void acknowledgements through
/// one port, so the acknowledgement flows to the finalizer through
/// production code. Production wires a borrow of the retained Session's
/// finalizer state and producer pair.
pub(crate) trait H3FinalizerPort: H3EvidenceSource {
    fn acknowledge_h3_void(&mut self, acknowledgement: H3VoidAcknowledgement);
}

/// One actual joint seal's void acknowledgement. Its private constructor is
/// used only by JointSealTick after a seal reports a void. The retained native
/// and EVENTS identity must match before its numeric H0 watermark is read.
/// Move-only: it cannot be cloned or synthesized from a supplied scalar.
pub(crate) struct H3VoidAcknowledgement {
    pub(in crate::semantics_objects::journal) producers: crate::attach::SessionDrainProducers,
    pub(in crate::semantics_objects::journal) voided_below: u64,
}

impl H3VoidAcknowledgement {
    pub(crate) fn for_producers(
        &self,
        producers: &crate::attach::SessionDrainProducers,
    ) -> Option<u64> {
        self.producers
            .same_producers(producers)
            .then_some(self.voided_below)
    }

    #[cfg(test)]
    pub(crate) fn for_legacy_test(&self) -> u64 {
        self.voided_below
    }
}

impl std::fmt::Debug for H3VoidAcknowledgement {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("H3VoidAcknowledgement(<retained>)")
    }
}

/// Where one seal stands in the consumed stream when it asks for birth
/// evidence.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct SealCut {
    /// The seal answers for records up to here.
    pub(crate) frontier: ConsumptionOrdinal,
    /// Every record up to here left the ring before this take.
    pub(crate) consumed: ConsumptionOrdinal,
}

#[cfg(test)]
impl SealCut {
    pub(crate) fn scripted(frontier: u64, consumed: u64) -> Self {
        Self {
            frontier: ConsumptionOrdinal(frontier),
            consumed: ConsumptionOrdinal(consumed),
        }
    }
}

/// Production birth-evidence source: the seal pulls one fresh
/// observation per seal through this, never receiving a reusable
/// evidence value. Each take re-runs the birth observation against
/// live native state; a failed take refuses the seal and the next
/// tick takes again. The one exception is a process that provably ended:
/// its source may answer from its own last live read, for the records
/// that read covers (see [`SealCut`]). Production wires the Session attach side (live
/// map reads, UNRUN); tests wire single-shot scripted evidence or
/// the real observation.
pub(crate) trait BirthEvidenceSource {
    fn take_birth_evidence(
        &mut self,
        cut: crate::semantics_objects::journal::SealCut,
    ) -> Result<SessionBirthEvidence, crate::attach::BirthObservationRefusal>;
}
