//! SPDX-License-Identifier: GPL-3.0-or-later
//! SPDX-FileCopyrightText: 2026 Denis Mingulov
//! split-from: src/discovery/inventory_coordinator/semantics/joint.rs

use super::*;

pub(crate) type PreparedClaim = (u64, Result<JournalDomainProof, AttestationRefusal>);

/// The existing single pending slot changes phase; preparation adds no queue.
pub(in crate::discovery::engine::inventory_coordinator::semantics) enum PendingSemanticBatch {
    Collected(SemanticBatch),
    Prepared(PreparedSemanticBatch),
}

impl From<SemanticBatch> for PendingSemanticBatch {
    fn from(batch: SemanticBatch) -> Self {
        Self::Collected(batch)
    }
}

impl PendingSemanticBatch {
    pub(in crate::discovery::engine::inventory_coordinator::semantics) fn min_outcome_position(
        &self,
    ) -> Option<u64> {
        match self {
            Self::Collected(batch) => batch.min_outcome_position(),
            Self::Prepared(batch) => batch
                .entries
                .get(batch.stage_cursor)
                .map(|entry| entry.token),
        }
    }

    pub(in crate::discovery::engine::inventory_coordinator::semantics) fn is_prepared(
        &self,
    ) -> bool {
        matches!(self, Self::Prepared(_))
    }
}

pub(in crate::discovery::engine::inventory_coordinator::semantics) struct PreparedAdmission {
    pub(super) caller: Option<CallerId>,
    pub(super) token: u64,
    pub(super) input: Option<Result<AdmittedInstanceCall, ConversionRefusal>>,
    pub(super) claim: Option<Result<JournalDomainProof, AttestationRefusal>>,
    /// A refused call whose loss reaches no key history of another process.
    pub(super) spares_others: bool,
}

impl PreparedAdmission {
    pub(in crate::discovery::engine::inventory_coordinator::semantics) fn new(
        (caller, token, input): (
            Option<CallerId>,
            u64,
            Result<AdmittedInstanceCall, ConversionRefusal>,
        ),
    ) -> Self {
        Self {
            caller,
            token,
            input: Some(input),
            claim: None,
            spares_others: false,
        }
    }

    pub(in crate::discovery::engine::inventory_coordinator::semantics) fn sparing_others(
        self,
        spares_others: bool,
    ) -> Self {
        Self {
            spares_others,
            ..self
        }
    }

    /// Whether this admission, as its binding's first in the batch,
    /// defers the image's birth. A call claimed on a dead predecessor
    /// while a later incarnation is live executed before the batch's
    /// quarantine-end proof: it is the predecessor's call (staging
    /// accounts it there as plain S1). Its dead proof must not bind the
    /// successor's birth, and no later admission may govern either:
    /// the registry admits a grant only for the key's first staged
    /// call. The birth defers instead; the binding's next batch starts
    /// on the live successor.
    pub(super) fn defers_birth(&self, adapter: &JournalAdapter) -> bool {
        matches!(&self.claim, Some(Ok(proof)) if adapter.predecessor_claimed(proof))
    }
}

/// One claim-scan step: the next claim. Admissions that cannot be
/// certified on this scan are marked plain S1 with their cause and
/// counted at reduction, never here.
pub(in crate::discovery::engine::inventory_coordinator::semantics) struct ClaimStep {
    pub(in crate::discovery::engine::inventory_coordinator::semantics) claim: Option<PreparedClaim>,
}

pub(in crate::discovery::engine::inventory_coordinator::semantics) struct PreparedH3 {
    pub(in crate::discovery::engine::inventory_coordinator::semantics) negatives: Vec<LaneNegative>,
    pub(in crate::discovery::engine::inventory_coordinator::semantics) staged_positions:
        Vec<Option<u64>>,
    pub(in crate::discovery::engine::inventory_coordinator::semantics) awaiting_floor: Option<u64>,
    pub(in crate::discovery::engine::inventory_coordinator::semantics) shed_floor: Option<u64>,
    pub(in crate::discovery::engine::inventory_coordinator::semantics) exhausted: bool,
    /// Bound processes with a call refused only while it was staged.
    pub(in crate::discovery::engine::inventory_coordinator::semantics) refused_late:
        BTreeSet<CallerId>,
}

/// Owns the original sorted inputs until each claim decision and staging move
/// completes. The cursor of one phase never acknowledges the other phase.
pub(crate) struct PreparedSemanticBatch {
    pub(super) domain: NativeDomainId,
    pub(super) entries: Vec<PreparedAdmission>,
    // Preserve actual H0 birth candidates for the later publication handoff.
    pub(super) current: Vec<crate::semantic_capture::CurrentPartitionReceipt>,
    pub(super) registrations:
        crate::discovery::caller_registry::instance_input::JointRegistrationWindow,
    pub(super) h3: PreparedH3,
    pub(super) claim_cursor: usize,
    pub(super) stage_cursor: usize,
    pub(super) births_decided: bool,
    /// The birth funnel counted this batch's offers at a batch-wide
    /// refusal or disposal. Decided batches need no flag (their
    /// `births_decided` covers them); disposal paths count only
    /// batches with neither set, so a refused batch recounts nothing
    /// at the hold's abandon.
    pub(super) birth_funnel_accounted: bool,
    // Buffers and nested owned payloads drop before their retained charge.
    pub(super) storage: Option<ResourceLease>,
    /// Test-only legacy switch: file fingerprint claims even without
    /// a journal feed, so the differential test can compare the old
    /// path against the feed-less skip on identical sequences.
    #[cfg(test)]
    pub(super) test_legacy_claims: bool,
}

pub(super) fn allocation_bytes<T>(capacity: usize) -> Option<usize> {
    capacity
        .checked_mul(std::mem::size_of::<T>())?
        .checked_add(if capacity == 0 {
            0
        } else {
            OWNED_ALLOCATION_PADDING
        })
}

impl PreparedSemanticBatch {
    pub(in crate::discovery::engine::inventory_coordinator::semantics) fn new(
        domain: NativeDomainId,
        entries: Vec<PreparedAdmission>,
        current: Vec<crate::semantic_capture::CurrentPartitionReceipt>,
        registrations: crate::discovery::caller_registry::instance_input::JointRegistrationWindow,
        h3: PreparedH3,
    ) -> Self {
        Self {
            domain,
            entries,
            current,
            registrations,
            h3,
            claim_cursor: 0,
            stage_cursor: 0,
            births_decided: false,
            birth_funnel_accounted: false,
            storage: None,
            #[cfg(test)]
            test_legacy_claims: false,
        }
    }

    pub(super) fn reserve_retention(&mut self, registry: &CallerRegistry) -> bool {
        // Synchronous S1 uses the same conversion temporaries as before.
        // Only the retained phase reserves their actual capacities, before
        // this owner enters the Session slot. Refusal drains direct S1 now.
        let bytes = (|| {
            let mut bytes = std::mem::size_of::<Self>()
                .checked_add(allocation_bytes::<PreparedAdmission>(
                    self.entries.capacity(),
                )?)?
                .checked_add(allocation_bytes::<
                    crate::semantic_capture::CurrentPartitionReceipt,
                >(self.current.capacity())?)?
                .checked_add(allocation_bytes::<LaneNegative>(
                    self.h3.negatives.capacity(),
                )?)?
                .checked_add(allocation_bytes::<Option<u64>>(
                    self.h3.staged_positions.capacity(),
                )?)?;
            for entry in &self.entries {
                if let Some(Ok(input)) = &entry.input {
                    bytes = bytes.checked_add(input.owned_storage_bytes()?)?;
                }
            }
            for receipt in &self.current {
                bytes = bytes.checked_add(receipt.owned_storage_bytes()?)?;
            }
            Some(bytes)
        })();
        self.storage = bytes.and_then(|bytes| registry.reserve_semantic_storage(bytes).ok());
        self.storage.is_some()
    }

    #[cfg(test)]
    pub(crate) fn admissions(&self) -> impl Iterator<Item = &AdmittedInstanceCall> {
        self.entries
            .iter()
            .filter_map(|entry| entry.input.as_ref()?.as_ref().ok())
    }

    /// Original paid entry positions, including conversion refusals. The
    /// machine advances this index once rather than rescanning a suffix.
    pub(crate) fn entry_count(&self) -> usize {
        self.entries.len()
    }

    pub(crate) fn admission_at(&self, at: usize) -> Option<&AdmittedInstanceCall> {
        self.entries.get(at)?.input.as_ref()?.as_ref().ok()
    }

    pub(crate) fn current_receipts(&self) -> &[crate::semantic_capture::CurrentPartitionReceipt] {
        &self.current
    }

    /// Whether the birth funnel already counted this batch's offers:
    /// births decided at the association, or drops counted at a
    /// batch-wide refusal or disposal.
    pub(crate) fn birth_funnel_decided(&self) -> bool {
        self.births_decided || self.birth_funnel_accounted
    }

    /// Tests-only: whether each claimed admission, as its binding's
    /// first in the batch, would defer the birth
    /// ([`PreparedAdmission::defers_birth`]), in batch order.
    #[cfg(test)]
    pub(crate) fn birth_deferrals_for_test(&self, adapter: &JournalAdapter) -> Vec<bool> {
        self.entries
            .iter()
            .filter(|entry| entry.claim.is_some())
            .map(|entry| entry.defers_birth(adapter))
            .collect()
    }

    #[cfg(test)]
    pub(crate) fn claims(
        &self,
    ) -> impl Iterator<Item = (u64, &Result<JournalDomainProof, AttestationRefusal>)> {
        self.entries
            .iter()
            .filter_map(|entry| Some((entry.token, entry.claim.as_ref()?)))
    }

    #[cfg(test)]
    pub(crate) fn next_admission(&self) -> Option<&AdmittedInstanceCall> {
        self.entries[self.stage_cursor..]
            .iter()
            .find_map(|entry| entry.input.as_ref()?.as_ref().ok())
    }

    /// The staged caller and admission at the stage cursor, when the
    /// next `stage_next` call would stage an admitted call. Mirrors
    /// the staging guard exactly, custody conversion included: the
    /// caller passes the same pending-exit verdict `stage_next` will
    /// use, so the pre-grant disclosure peeks only inputs that will
    /// actually stage as admitted calls — a custody-refused input
    /// stages its single refusal, never a disclosure pair.
    pub(in crate::discovery::engine::inventory_coordinator::semantics) fn stage_peek(
        &self,
        pending_exit: impl Fn(CallerId, u64) -> bool,
    ) -> Option<(Option<CallerId>, &AdmittedInstanceCall)> {
        if self.claim_cursor != self.entries.len() || self.stage_cursor >= self.claim_cursor {
            return None;
        }
        let entry = self.entries.get(self.stage_cursor)?;
        let input = entry.input.as_ref()?.as_ref().ok()?;
        if entry
            .caller
            .is_some_and(|caller| pending_exit(caller, input.s1_facts().ts_ns))
        {
            return None;
        }
        Some((entry.caller, input))
    }

    pub(in crate::discovery::engine::inventory_coordinator::semantics) fn claim_next(
        &mut self,
        adapter: &mut JournalAdapter,
        ingested: &IngestedRaw,
        journal_feed: bool,
    ) -> Result<ClaimStep, RawQuantumRefusal> {
        #[cfg(test)]
        let journal_feed = journal_feed || self.test_legacy_claims;
        let mut next = self.claim_cursor;
        while let Some(entry) = self.entries.get_mut(next) {
            // Conversion refusals need no journal claim. Their original
            // positions remain owned until the staging/refusal cursor moves.
            if let Some(Ok(input)) = &mut entry.input {
                // An already-retained admission has no claim to make; a
                // rescan must not re-decide or re-count it.
                if input.plain_s1() {
                    next += 1;
                    continue;
                }
                // A void recorded wiping this admission's exact H8
                // original (a terminal whose BEGIN a void released):
                // shed it as plain S1 under the Voided cause instead
                // of claiming and staging an orphan head no seal can
                // account for. Exact wipe evidence only; not-yet-
                // ingested admissions are unaffected. The gap is
                // counted once at reduction, where the caller is
                // known; no claim classification stops the lane.
                if ingested.admission_voided(input, adapter) {
                    input.retain_as_plain_s1(PlainS1Cause::Voided);
                    next += 1;
                    continue;
                }
                if !ingested.matches_admission(input)
                    && !ingested.matches_retained_admission(input, adapter)
                {
                    // A stashed admission may no longer certify its
                    // retained original (a void wiped it, a taint
                    // removed it, a replay/duplicate/foreign row owns
                    // the invocation, or the caller supplied a stale
                    // ingest with no consistent origin). Observed
                    // history still counts: retain the call as plain S1
                    // under a named cause and keep scanning instead of
                    // refusing the whole semantic lane. The gap is
                    // counted once at reduction, where the caller is
                    // known; no claim classification stops the lane.
                    let cause = ingested.claim_refusal_cause(input, adapter);
                    if cause == PlainS1Cause::Unclaimable {
                        // The exact original is still retained and
                        // unclaimed, but this call can never certify it.
                        // Dispose it with the call (the reduction's gap
                        // already counts the lost per-key detail) so the
                        // key's next seal cannot find it unmatched and
                        // end per-key tracking for the image.
                        ingested.dispose_unclaimable_original(input, adapter);
                    }
                    input.retain_as_plain_s1(cause);
                    next += 1;
                    continue;
                }
                // Without a journal BEGIN feed no fingerprint claim can
                // ever be consumed: the store would fill after 2048
                // modeled calls and every later claim would pay prune
                // work before refusing. Bind the key only, so the
                // recorded proof still passes the later admission
                // checks while the claim store stays empty.
                let claim = if journal_feed {
                    adapter.attest_key(input)
                } else {
                    adapter.bind_admitted_key(input)
                };
                assert!(
                    entry.claim.is_none(),
                    "each actual original claim is retained once"
                );
                entry.claim = Some(claim);
                let token = entry.token;
                self.claim_cursor = next + 1;
                let step = self.claim_step(Some((token, claim)));
                return Ok(step);
            }
            next += 1;
        }
        self.claim_cursor = next;
        Ok(self.claim_step(None))
    }

    /// The next claim-scan step. Admissions retained as plain S1 ride
    /// the call to reduction and are counted there, never here.
    fn claim_step(&mut self, claim: Option<PreparedClaim>) -> ClaimStep {
        ClaimStep { claim }
    }

    pub(in crate::discovery::engine::inventory_coordinator::semantics) fn dispose_claims_s1(
        &mut self,
    ) {
        // Direct S1 has no object-proof claim. This records that disposition,
        // without manufacturing a journal proof or invoking the adapter.
        self.claim_cursor = self.entries.len();
    }

    /// Test-only: leave the claim scan one step short of the batch end,
    /// so staging finds an incomplete batch at its completion check.
    #[cfg(test)]
    pub(in crate::discovery::engine::inventory_coordinator::semantics) fn pose_incomplete_claim_scan_for_test(
        &mut self,
    ) {
        self.claim_cursor = self.claim_cursor.saturating_sub(1);
    }

    /// Test-only: restart the claim scan over entries already decided, so
    /// a rescan twin actually reaches the retained-as-plain-S1 guard.
    #[cfg(test)]
    pub(in crate::discovery::engine::inventory_coordinator::semantics) fn rewind_claims_for_test(
        &mut self,
    ) {
        assert!(
            self.entries.iter().all(|entry| entry.claim.is_none()),
            "only claim-free entries may be rescanned"
        );
        self.claim_cursor = 0;
    }

    /// Test-only: move the next prepared admission's H0 ordinal so its
    /// retained original can no longer certify it. The claim scan then
    /// retains it as plain S1 while the admission stays in its own
    /// quantum, the shape the birth association must skip.
    #[cfg(test)]
    pub(in crate::discovery::engine::inventory_coordinator::semantics) fn misalign_next_admission_ordinal_for_test(
        &mut self,
    ) {
        let input = self
            .entries
            .iter_mut()
            .find_map(|entry| match &mut entry.input {
                Some(Ok(input)) => Some(input),
                _ => None,
            })
            .expect("a prepared admission is present");
        input.misalign_h0_ordinal_for_test();
    }

    pub(in crate::discovery::engine::inventory_coordinator::semantics) fn stage_next(
        &mut self,
        registry: &mut CallerRegistry,
        seal_admission: &mut Option<AdmittedInstanceCall>,
        pending_exit: impl Fn(CallerId, u64) -> bool,
        spares_others: impl Fn(CallerId) -> bool,
    ) -> bool {
        if self.claim_cursor != self.entries.len() || self.stage_cursor >= self.claim_cursor {
            return false;
        }
        let Some(entry) = self.entries.get_mut(self.stage_cursor) else {
            return false;
        };
        let input = entry
            .input
            .take()
            .expect("only the original staging cursor moves an input");
        let input = input.and_then(|input| {
            let withheld = entry
                .caller
                .is_some_and(|caller| pending_exit(caller, input.s1_facts().ts_ns));
            if withheld {
                entry.spares_others = entry.caller.is_some_and(&spares_others);
                self.h3
                    .refused_late
                    .extend(entry.caller.filter(|_| entry.spares_others));
                Err(ConversionRefusal::Custody)
            } else {
                Ok(input)
            }
        });
        match input {
            Ok(input) => {
                if seal_admission.is_none() {
                    *seal_admission = Some(input.clone());
                }
                registry.observe_instance_semantic(input);
            }
            Err(reason) => {
                // A proved-irrelevant count-only setup call is disposed:
                // its position is already among the staged positions, like
                // that of every call here. Another refusal is a loss: it
                // sheds its position as an H3 loss barrier, unless it
                // reaches no other process.
                if reason.disposes_h3_position() {
                    registry.note_call_refused_by_rule();
                } else {
                    if !entry.spares_others {
                        self.h3.shed_floor = Some(
                            self.h3
                                .shed_floor
                                .map_or(entry.token, |at| at.min(entry.token)),
                        );
                    }
                    // One with no caller was named by its image before.
                    if let Some(caller) = entry.caller {
                        let why = match reason {
                            ConversionRefusal::Slot => CallLoss::FunctionNotUsable,
                            _ => CallLoss::RecordRefused,
                        };
                        registry.count_lost_calls(caller, None, 1, why);
                    }
                }
                registry.record_gap(RegistryGap {
                    caller: entry.caller,
                    module: None,
                    pid: None,
                    subject: "semantic input refused".into(),
                    reason: reason.code().into(),
                    budget: None,
                    units: None,
                });
            }
        }
        self.stage_cursor += 1;
        true
    }

    pub(super) fn complete(&self) -> bool {
        self.claim_cursor == self.entries.len() && self.stage_cursor == self.entries.len()
    }

    pub(in crate::discovery::engine::inventory_coordinator::semantics) fn into_h3(
        self,
    ) -> PreparedH3 {
        assert!(self.complete(), "H3 requires every original disposition");
        self.h3
    }
}
