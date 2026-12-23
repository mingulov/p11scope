//! SPDX-License-Identifier: GPL-3.0-or-later
//! SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
//! split-from: src/semantics_objects/joint_driver.rs

use super::*;

pub(super) struct RawInvocation {
    pub(super) begin: ValidatedJournalBegin,
    pub(super) reservation: ExistingReservation,
    pub(super) terminal: bool,
    pub(super) poisoned: bool,
    pub(super) owns_raw: bool,
}

pub(super) type ResourceContext<'a> = (
    &'a mut StagingLedger,
    &'a BTreeMap<JournalNativeKey, OpenEntry>,
    &'a SessionDrainProducers,
    &'a BTreeSet<(u64, u64)>,
    &'a BTreeMap<((u64, u64), JournalNativeKey), u32>,
);

/// One bounded original poll. Neither the wire buffer nor its audit establishes
/// key, birth, drain-binding or H3 authority. The charge remains owned until the
/// complete quantum (including H0's physical ordinary copy) is disposed.
pub(super) struct RawCuts {
    pub(super) start: crate::events::EventsConsumptionCut,
    pub(super) end: Option<crate::events::EventsConsumptionCut>,
    pub(super) poll: Option<crate::events::DispatchPoll>,
    pub(super) birth: super::super::JournalBirthCut,
}

/// Fixed provenance moved from the one original raw allocation. Its collection
/// and cuts never acquire a scalar constructor or a second retained wire copy.
pub(in crate::semantics_objects::journal) struct RawProvenance {
    pub(super) identity: RawQuantumIdentity,
    pub(super) collection: JournalCollection,
    pub(super) producers: SessionDrainProducers,
    pub(super) ledger: LedgerGeneration,
    pub(super) cuts: Option<RawCuts>,
}

impl RawProvenance {
    pub(in crate::semantics_objects::journal) fn identity(&self) -> RawQuantumIdentity {
        self.identity
    }

    pub(in crate::semantics_objects::journal) fn matches_ledger(
        &self,
        ledger: &StagingLedger,
    ) -> bool {
        ledger.generation() == Some(self.ledger)
    }

    pub(in crate::semantics_objects::journal) fn collection(&self) -> &JournalCollection {
        &self.collection
    }

    pub(in crate::semantics_objects::journal) fn validate_owner(
        &self,
        adapter: &JournalAdapter,
        producers: &SessionDrainProducers,
    ) -> Result<(), RawQuantumRefusal> {
        if !self.producers.same_producers(producers)
            || !adapter
                .session
                .resource_producers
                .as_ref()
                .is_some_and(|own| own.same_producers(producers))
            || self.cuts.as_ref().is_some_and(|cuts| {
                !producers.matches_events(cuts.start.events())
                    || cuts
                        .end
                        .as_ref()
                        .is_some_and(|end| !producers.matches_events(end.events()))
            })
        {
            return Err(RawQuantumRefusal::ForeignCapture);
        }
        if adapter.ledger.generation() != Some(self.ledger) {
            return Err(RawQuantumRefusal::ForeignLedger);
        }
        Ok(())
    }
}

/// Actual original ingestion, before H3 is taken or an audit is constructed.
/// Move-only; the frontier remains the one observed at this ingest even after
/// the adapter consumes a later quantum.
pub(crate) struct IngestedRaw {
    pub(super) raw: RawProvenance,
    pub(super) frontier: ConsumptionOrdinal,
}

/// Present-state S1 bookkeeping for ONE exact immutable admission. This is
/// not an ingress receipt, a clean prefix, completion, or H3/object authority.
/// The adapter and decoded original (including RV) stay borrowed until its
/// immediate consumer verifies the actual stage-cursor row and consumes it.
pub(crate) struct S1OriginalDisposition<'adapter, 'input> {
    pub(super) original:
        &'input crate::discovery::caller_registry::instance_input::AdmittedInstanceCall,
    pub(super) adapter: &'adapter mut JournalAdapter,
    pub(super) kind: S1OriginalKind,
}

pub(super) enum S1OriginalKind {
    RetainedH8,
    ReleasedTainted,
}

impl S1OriginalDisposition<'_, '_> {
    /// Consume the disposition for its exact immutable input,
    /// reporting whether a real mark committed: `true` only on the
    /// strict retained path, which retains the S1 subject; a
    /// released-tainted disposition consumes without marking and
    /// reports `false`, so marks counters fed by this report count
    /// only real marks.
    pub(crate) fn consume_for(
        self,
        input: &crate::discovery::caller_registry::instance_input::AdmittedInstanceCall,
    ) -> Result<bool, RawQuantumRefusal> {
        if !std::ptr::eq(self.original, input) {
            return Err(RawQuantumRefusal::Admission);
        }
        match self.kind {
            S1OriginalKind::RetainedH8 => self
                .adapter
                .retain_s1only_subject(self.original)
                .map(|()| true),
            S1OriginalKind::ReleasedTainted => Ok(false),
        }
    }
}

#[cfg_attr(not(test), allow(dead_code))] // Prepared-claim/audit ports; the ordinary Joint lane remains inactive.
impl IngestedRaw {
    pub(crate) fn frontier(&self) -> ConsumptionOrdinal {
        self.frontier
    }

    pub(crate) fn matches_admission(
        &self,
        admitted: &crate::discovery::caller_registry::instance_input::AdmittedInstanceCall,
    ) -> bool {
        admitted.journal_binding().0 == self.raw.producers.native_domain()
            && admitted.collected_origin().is_some_and(|origin| {
                origin.quantum == self.raw.identity && origin.position == admitted.h0_ordinal()
            })
    }

    pub(crate) fn matches_retained_admission(
        &self,
        admitted: &crate::discovery::caller_registry::instance_input::AdmittedInstanceCall,
        adapter: &JournalAdapter,
    ) -> bool {
        // The current proof supplies only the already-validated owner/frontier.
        // The older allocation must still own this exact physical H8 entry.
        admitted.journal_binding().0 == self.raw.producers.native_domain()
            && adapter.matches_retained_admission(admitted)
    }

    /// Whether a void recorded wiping this admission's retained original
    /// before the claim: a same-domain collected admission whose exact H8
    /// invocation left `open` under the latest void wipe. The claim step
    /// sheds such admissions as plain S1 (never staging an orphan
    /// head a later seal could trip over).
    pub(crate) fn admission_voided(
        &self,
        admitted: &crate::discovery::caller_registry::instance_input::AdmittedInstanceCall,
        adapter: &JournalAdapter,
    ) -> bool {
        admitted.journal_binding().0 == self.raw.producers.native_domain()
            && adapter.admission_voided(admitted)
    }

    /// Dispose this admission's still-retained, unclaimed H8 original
    /// when the claim step classified it as `Unclaimable`. Only an
    /// admission this ingest can name (same native domain, collected
    /// from this quantum or an older one) reaches the adapter's exact
    /// checks; a stale caller-supplied ingest leaves a future quantum's
    /// original alone.
    pub(crate) fn dispose_unclaimable_original(
        &self,
        admitted: &crate::discovery::caller_registry::instance_input::AdmittedInstanceCall,
        adapter: &mut JournalAdapter,
    ) -> bool {
        if admitted.journal_binding().0 != self.raw.producers.native_domain() {
            return false;
        }
        let Some(origin) = admitted.collected_origin() else {
            return false;
        };
        if origin.newer_than(self.raw.identity) {
            return false;
        }
        adapter.dispose_unclaimable_original(admitted)
    }

    /// Classify an admission whose exact claim failed, so the claim step
    /// can retain it as plain S1 instead of stopping the lane. An
    /// admission from another native domain, an admission with no
    /// collected origin, or an admission collected in a newer quantum
    /// than this ingest (a caller-supplied stale ingest) cannot name a
    /// consistent original here, so each degrades under the
    /// cause-neutral `Unclaimable` cause. Otherwise the adapter names
    /// only what it can observe exactly.
    pub(crate) fn claim_refusal_cause(
        &self,
        admitted: &crate::discovery::caller_registry::instance_input::AdmittedInstanceCall,
        adapter: &JournalAdapter,
    ) -> crate::discovery::caller_registry::instance_input::PlainS1Cause {
        use crate::discovery::caller_registry::instance_input::PlainS1Cause;
        if admitted.journal_binding().0 != self.raw.producers.native_domain() {
            return PlainS1Cause::Unclaimable;
        }
        let Some(origin) = admitted.collected_origin() else {
            return PlainS1Cause::Unclaimable;
        };
        if origin.newer_than(self.raw.identity) {
            return PlainS1Cause::Unclaimable;
        }
        adapter.claim_refusal_cause(admitted)
    }

    pub(crate) fn disposition_s1only_original<'adapter, 'input>(
        &self,
        adapter: &'adapter mut JournalAdapter,
        producers: &SessionDrainProducers,
        admitted: &'input crate::discovery::caller_registry::instance_input::AdmittedInstanceCall,
    ) -> Result<S1OriginalDisposition<'adapter, 'input>, RawQuantumRefusal> {
        self.validate_owner(adapter, producers)?;
        let current_original = self.matches_admission(admitted);
        if !current_original && !self.matches_retained_admission(admitted, adapter) {
            return Err(RawQuantumRefusal::Admission);
        }
        // Always try the unchanged strict physical-H8 path FIRST. The
        // alternate predicate rejects ANY matching custody/claim/refusal,
        // so a failed retained-path check can never become a released proof.
        let kind = match adapter.preflight_s1only_subject(admitted) {
            Ok(_) => S1OriginalKind::RetainedH8,
            Err(reason) => {
                if !current_original || !adapter.released_tainted_s1_original(admitted, producers) {
                    return Err(reason);
                }
                S1OriginalKind::ReleasedTainted
            }
        };
        Ok(S1OriginalDisposition {
            original: admitted,
            adapter,
            kind,
        })
    }

    pub(crate) fn validate_owner(
        &self,
        adapter: &JournalAdapter,
        producers: &SessionDrainProducers,
    ) -> Result<(), RawQuantumRefusal> {
        self.raw.validate_owner(adapter, producers)?;
        if adapter.consumed_frontier() != self.frontier {
            return Err(RawQuantumRefusal::StaleFrontier);
        }
        Ok(())
    }

    // Only the existing journal-owned single-seal consumer can extract this
    // actual collection. Multi-domain audit ownership replaces that consumer
    // before ordinary activation; outside callers receive only this proof.
    #[cfg(test)]
    pub(in crate::semantics_objects::journal) fn into_collection(self) -> JournalCollection {
        self.raw.collection
    }

    pub(in crate::semantics_objects::journal) fn into_provenance(
        self,
    ) -> (RawProvenance, ConsumptionOrdinal) {
        (self.raw, self.frontier)
    }

    #[cfg(test)]
    pub(crate) fn into_collection_for_birth_test(self) -> JournalCollection {
        self.into_collection()
    }
}
