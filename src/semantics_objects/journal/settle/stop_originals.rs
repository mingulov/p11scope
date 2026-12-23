//! SPDX-License-Identifier: GPL-3.0-or-later
//! SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
//! split-from: src/semantics_objects/journal/settle.rs

use super::*;

impl JournalAdapter {
    /// Advance one physical namespace's return fence past a consumed
    /// proved return. The single consumption point for normal claim
    /// consumption and exact orphan release alike: a proved return
    /// that leaves the store must fence stale begins on its thread,
    /// across exec and native-ticket resets. False (fail closed, no
    /// write) when the namespace was never reserved: only callers
    /// holding proved returns call this. Takes the fence map, not the
    /// adapter, so claim consumption can advance mid-borrow.
    pub(in crate::semantics_objects::journal) fn advance_physical_return_floor(
        floors: &mut BTreeMap<u64, u64>,
        pid_tgid: u64,
        return_ns: u64,
    ) -> bool {
        let Some(floor) = floors.get_mut(&pid_tgid) else {
            return false;
        };
        *floor = (*floor).max(return_ns);
        true
    }

    /// Consume one queued admission for a converted (or refused)
    /// call, returning its H0 ordinal. Every conversion holds a claim
    /// (attribution requires it, and coverage is checked before
    /// conversion), so the store always has the ordinal; refused
    /// burns discard it. Returns `None` only on invariant break
    /// (callers refuse loudly, never minting from thin air).
    pub(in crate::semantics_objects::journal) fn consume_claim(
        &mut self,
        identity: &CallIdentity,
        key: JournalDomainKey,
    ) -> Option<AdmittedJournalClaim> {
        let mut vacated = false;
        let mut popped = None;
        if let Some(claimants) = self.claim_store.claims.edit().get_mut(identity) {
            if let Some(ordinals) = claimants.get_mut(&key) {
                popped = ordinals.pop_front();
                if let Some(claim) = popped {
                    self.claim_store.claim_counts -= 1;
                    assert!(
                        Self::advance_physical_return_floor(
                            &mut self.thread_order.physical_return_floors,
                            identity.pid_tgid,
                            claim.return_ns
                        ),
                        "physical namespace reserved before claim consumption"
                    );
                }
                if ordinals.is_empty() {
                    claimants.remove(&key);
                }
            }
            vacated = claimants.is_empty();
        }
        if popped.is_some() {
            self.unindex_claim(key);
        }
        if vacated {
            self.claim_store.claims.edit().remove(identity);
        }
        popped
    }

    /// The stop split, purely: map one entry's evidence to its
    /// disposition. `Err` is custody/binding only (a ledger or
    /// fingerprint mismatch; an image, shape or floor binding break);
    /// every attributable entry is a counted loss, never a refusal.
    /// Table-driven unit test below pins each predicate arm.
    pub(in crate::semantics_objects::journal) fn decide_stop_original(
        evidence: &StopOriginalEvidence,
    ) -> Result<StopOriginalOutcome, ()> {
        use StopOriginalOutcome as Outcome;
        if evidence.my_claims == 0 && evidence.claiming_keys == 0 {
            if evidence.end_present {
                return Ok(Outcome::Outside);
            }
            let clean = !evidence.owner_marked && !evidence.abandon;
            if !clean || !evidence.key_live || !evidence.image_ok || !evidence.me_bound {
                return Ok(Outcome::Outside);
            }
            // B2: only a sole-bound in-frame image counts under this
            // consumer; anything else is caller-less per-image loss.
            if evidence.bound_total == 1 && !evidence.begin_past_frontier {
                return Ok(Outcome::UnclaimedAttributed);
            }
            return Ok(Outcome::UnclaimedImage);
        }
        if evidence.my_claims == 0 {
            return Ok(Outcome::Outside);
        }
        if !evidence.image_ok {
            return Err(());
        }
        let ambiguous = evidence.my_claims != 1 || evidence.claiming_keys != 1;
        if evidence.staged.is_empty() {
            if evidence.owner_marked || evidence.abandon || !evidence.key_live {
                return Ok(Outcome::Skip);
            }
            if ambiguous {
                // Ambiguous claims never resolve here (the taint path
                // owns them): taking the shared open would steal a
                // sibling's staged entry and strand its claims, so
                // leave it for the sibling's counted loss.
                return Ok(Outcome::Skip);
            }
            return Ok(Outcome::Stale);
        }
        if ambiguous {
            // Ambiguity loses counted, but per-claim custody still
            // refuses: a known ledger or fingerprint break stays loud.
            for staged in &evidence.staged {
                if !staged.shape_ok || !staged.ledger_ok || !staged.fingerprint_ok {
                    return Err(());
                }
            }
            if evidence.end_present && !evidence.floors_ok {
                return Err(());
            }
            return Ok(Outcome::Loss {
                admissions: evidence
                    .staged
                    .iter()
                    .map(|staged| staged.admission)
                    .collect(),
                ambiguous: true,
            });
        }
        let Some(staged) = evidence.staged.first() else {
            // Unreachable: sole claim, sole key, staged non-empty.
            return Err(());
        };
        if !staged.shape_ok || !staged.ledger_ok {
            return Err(());
        }
        if !evidence.end_present {
            // No END to replay with: every staged END-less entry is a
            // counted loss once its binding holds (S0 uniform loss).
            return Ok(Outcome::Loss {
                admissions: vec![staged.admission],
                ambiguous: false,
            });
        }
        if !staged.fingerprint_ok || !evidence.floors_ok {
            return Err(());
        }
        if evidence.owner_marked
            || evidence.begin_past_frontier
            || evidence.end_past_frontier
            || evidence.abandon
            || evidence.corroborated
            || !evidence.raw_present
            || !evidence.origin_ok
            || !evidence.end_agrees
            || !evidence.ts_ok
            || !evidence.bounds_ok
        {
            return Ok(Outcome::Loss {
                admissions: vec![staged.admission],
                ambiguous: false,
            });
        }
        Ok(Outcome::Complete(staged.admission))
    }

    /// Gather one open entry's stop evidence and decide it (r4 B1).
    /// Pure classification: no journal mutation.
    #[allow(clippy::too_many_arguments)]
    pub(in crate::semantics_objects::journal) fn classify_stop_original(
        &self,
        entry: &OpenEntry,
        audit: &JournalAuditReceipt,
        key: JournalDomainKey,
        frontier: ConsumptionOrdinal,
        staged_max: u64,
        target: &crate::discovery::caller_registry::instance_input::JointFeedTarget,
        registry: &crate::discovery::caller_registry::CallerRegistry,
    ) -> Result<StopOriginalOutcome, joint_driver::RawQuantumRefusal> {
        use joint_driver::RawQuantumRefusal;
        let shape = shape_of_entry(entry);
        let claimants = self.claim_store.claims.get(&shape.identity);
        let my_claims = claimants
            .and_then(|claimants| claimants.get(&key))
            .map_or(0, |claims| claims.len());
        let claiming_keys = claimants.map_or(0, |claimants| {
            claimants
                .values()
                .filter(|claims| !claims.is_empty())
                .count()
        });
        let end_event = entry.end.map(|end| end.end.payload_base().event);
        let mut staged = Vec::new();
        if my_claims > 0
            && let Some(mine) = claimants.and_then(|claimants| claimants.get(&key))
        {
            for claim in mine.iter() {
                let Some(staged_resource) = registry.joint_staged_resource(target, claim.admission)
                else {
                    continue;
                };
                let shape_ok = claim_names_shape(&shape, claim);
                let ledger_ok = match entry.end {
                    Some(_) => self.ledger.matches_completed_staging(
                        entry.begin_ordinal,
                        key.domain_tag,
                        claim.admission,
                        staged_resource,
                    ),
                    // No END to stage against: the incomplete path
                    // checks no ledger (uniform counted loss).
                    None => true,
                };
                let fingerprint_ok = match &end_event {
                    Some(event) => fingerprint_matches_event(&claim.returned, event),
                    None => true,
                };
                staged.push(StopStagedAdmission {
                    admission: claim.admission,
                    shape_ok,
                    ledger_ok,
                    fingerprint_ok,
                });
            }
        }
        // Sole-claim END-derived linkage (ambiguous entries skip these:
        // already a loss; only custody still refuses).
        let sole = my_claims == 1 && claiming_keys == 1;
        let sole_claim = if sole {
            claimants
                .and_then(|claimants| claimants.get(&key))
                .and_then(|mine| mine.front())
        } else {
            None
        };
        let sole_admission = match (sole_claim, staged.first()) {
            (Some(claim), Some(first)) if first.admission == claim.admission => {
                Some(claim.admission)
            }
            _ => None,
        };
        let origin_ok = match (sole_admission, entry.collected_origin) {
            (Some(admission), Some(origin)) => origin.position() == admission,
            (Some(_), None) => true,
            _ => true,
        };
        let bounds_ok = sole_admission
            .is_none_or(|admission| admission <= staged_max && admission < audit.h0_below);
        let end_agrees = match entry.end {
            Some(end) => end_agrees_with_begin(&entry.begin, &end.end),
            None => true,
        };
        let ts_ok = match (entry.end, sole_claim, &end_event) {
            (Some(_), Some(claim), Some(event)) => event.ts_ns == claim.return_ns,
            _ => true,
        };
        let floors_ok = match entry.end {
            Some(_) => self
                .thread_order
                .physical_return_floors
                .contains_key(&shape.identity.pid_tgid),
            None => true,
        };
        let bound = self.domains.image_keys.get(&entry.image);
        let evidence = StopOriginalEvidence {
            my_claims,
            claiming_keys,
            staged,
            end_present: entry.end.is_some(),
            image_ok: entry.image == (key.cookie, key.exec),
            owner_marked: entry.converted_ticket.is_some()
                || entry.converted_for.is_some()
                || entry.call_key.is_some()
                || entry.end_converted
                || entry.s1only_subject.is_some(),
            abandon: entry.abandon.is_some(),
            corroborated: entry.corroborated_return.is_some(),
            raw_present: entry.raw_resource.is_some(),
            begin_past_frontier: entry.begin_ordinal > frontier.0,
            end_past_frontier: entry.end.is_some_and(|end| end.ordinal > frontier.0),
            end_agrees,
            ts_ok,
            floors_ok,
            origin_ok,
            bounds_ok,
            key_live: self.key_is_live(key),
            me_bound: bound.is_some_and(|keys| keys.contains(&key)),
            bound_total: bound.map_or(0, Vec::len),
        };
        Self::decide_stop_original(&evidence).map_err(|()| RawQuantumRefusal::DispositionMismatch)
    }

    /// Drain every claim under `key` for one identity, returning the
    /// drained admissions in pop order. Exact heads assert singleton
    /// equality; ambiguous heads drain whatever remains.
    pub(in crate::semantics_objects::journal) fn drain_my_claims(
        &mut self,
        identity: &CallIdentity,
        key: JournalDomainKey,
    ) -> Vec<u64> {
        let mut drained = Vec::new();
        while let Some(claim) = self.consume_claim(identity, key) {
            drained.push(claim.admission);
        }
        drained
    }

    /// Read one selected physical original. Counts are useful only after
    /// every matching original has passed this exact key/START/END/H9 check.
    /// Non-stop takes only (B3): maps the stop split back onto the
    /// pre-r3 contract (verified or outside; everything else refuses),
    /// so running-path behavior is byte-identical.
    #[allow(clippy::too_many_arguments)]
    pub(in crate::semantics_objects::journal) fn completed_fallback_original(
        &self,
        entry: &OpenEntry,
        audit: &JournalAuditReceipt,
        key: JournalDomainKey,
        frontier: ConsumptionOrdinal,
        staged_max: u64,
        target: &crate::discovery::caller_registry::instance_input::JointFeedTarget,
        registry: &crate::discovery::caller_registry::CallerRegistry,
    ) -> Result<Option<u64>, joint_driver::RawQuantumRefusal> {
        use joint_driver::RawQuantumRefusal;
        match self.classify_stop_original(entry, audit, key, frontier, staged_max, target, registry)
        {
            Ok(StopOriginalOutcome::Complete(admission)) => Ok(Some(admission)),
            Ok(
                StopOriginalOutcome::Outside
                | StopOriginalOutcome::UnclaimedAttributed
                | StopOriginalOutcome::UnclaimedImage,
            ) => Ok(None),
            Ok(_) | Err(_) => Err(RawQuantumRefusal::DispositionMismatch),
        }
    }
}
