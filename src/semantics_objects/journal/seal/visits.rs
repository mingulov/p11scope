//! SPDX-License-Identifier: GPL-3.0-or-later
//! SPDX-FileCopyrightText: 2026 Denis Mingulov
//! split-from: src/semantics_objects/journal/seal.rs

use super::*;

impl JournalAdapter {
    /// One paid open-row visit: every seal predicate on this row, with
    /// the constant indexed lookups (claims for its identity, key
    /// liveness, image binding) that decide it.
    pub(in crate::semantics_objects::journal) fn visit_seal_open(
        &self,
        scan: &mut SealScan,
        image: (u64, u64),
        native: JournalNativeKey,
        entry: &OpenEntry,
        audit: &JournalAuditReceipt,
    ) {
        let stamp = scan.stamp;
        let (key, frontier, birth_cut) = (stamp.key, stamp.frontier, stamp.birth_cut);
        let facts = &mut scan.facts;
        let unconverted = entry.converted_ticket.is_none();
        let within = entry.begin_ordinal <= frontier;
        if unconverted && within && !self.domains.image_keys().contains_key(&entry.image) {
            let terminated = entry.end.is_some_and(|end| end.ordinal <= frontier)
                || entry
                    .abandon
                    .is_some_and(|abandon| abandon.ordinal <= frontier);
            let before_all = Self::stands_before_all(entry.image);
            facts.barrier |= before_all;
            if !before_all {
                facts.left_over = facts.left_over.or(terminated.then_some(entry.image));
            } else if terminated {
                facts.barrier_settled = true;
            } else {
                facts.barrier_in_flight_min = Some(
                    facts
                        .barrier_in_flight_min
                        .map_or(entry.begin_ordinal, |min| min.min(entry.begin_ordinal)),
                );
            }
        }
        let shape = shape_of_entry(entry);
        let identity = shape.identity;
        if identity.image == image {
            scan.identities.entry(identity).or_default().total += 1;
        }
        if entry.image != image {
            return;
        }
        let attribution =
            self.attribute_call_by(key, &shape, |claimant| self.live_for_image(image, claimant));
        let converts = unconverted && attribution == CallAttribution::Mine;
        let ours = converts || entry.converted_for == Some(key);
        if stamp.mode == SealScanMode::Seal && entry.begin_ordinal <= birth_cut && ours {
            facts.birth_mismatch = true;
            // A call that began at or below the predecessor's fallback
            // fence and had not returned by it (no END, ABANDON or
            // corroborated ordinary return at or below it) straddles
            // that close:
            // named apart from a plain mismatch, still never attributed.
            if let Some(fence) = self.inherited_fallback_fence(key)
                && entry.begin_ordinal <= fence
                && !entry.end.is_some_and(|end| end.ordinal <= fence)
                && !entry
                    .abandon
                    .is_some_and(|abandon| abandon.ordinal <= fence)
                && !entry.corroborated_return.is_some_and(|at| at <= fence)
            {
                facts.straddler_begin = Some(entry.begin_ordinal);
            }
            return;
        }
        if unconverted && within {
            match attribution {
                CallAttribution::Mine => {
                    let slot = scan.identities.entry(identity).or_default();
                    slot.mine += 1;
                    slot.mine_open += 1;
                    match self.contradiction_evidence(native) {
                        None => slot.evidence_perm = true,
                        Some(at) => slot.evidence_max = slot.evidence_max.max(at),
                    }
                    slot.candidate_end = entry
                        .end
                        .filter(|end| end.ordinal <= frontier)
                        .map(|end| end.end.payload_base().event);
                }
                CallAttribution::Sibling => {}
                CallAttribution::Unclaimed => {
                    let claimed = self.identity_claimed(&identity);
                    if !claimed && ended_inside(entry, frontier) {
                        facts.ended_inside = true;
                    } else if claimed || admission_disposed_unclaimed(entry, audit) {
                        facts.note_unmatched(self.contradiction_evidence(native));
                    } else {
                        facts.attribution_pending = true;
                    }
                    if claimed
                        || entry.end.is_some()
                        || entry.abandon.is_some()
                        || entry.corroborated_return.is_some()
                    {
                        facts.terminal_blocked = true;
                    } else {
                        facts.terminal_waiting = true;
                    }
                }
            }
        }
        if converts && entry.begin_ordinal > birth_cut && within {
            facts.staged_history = true;
        }
        if within && ours {
            facts.history_through = true;
        }
        let bounded_lost = entry.abandon.is_some_and(|staged| {
            staged.ordinal <= frontier
                && staged.abandon.reason() == JOURNAL_REASON_SYNC_RETURN_RESULT_LOST
        });
        if ours
            && within
            && bounded_lost
            && let Some(at) = entry.corroborated_return
            && at <= frontier
        {
            facts.pending_bound = Some(facts.pending_bound.map_or(at, |kept| kept.max(at)));
        }
        if ours && !(bounded_lost && entry.corroborated_return.is_some_and(|at| at <= frontier)) {
            facts.held = Some(
                facts
                    .held
                    .map_or(entry.begin_ordinal, |kept| kept.min(entry.begin_ordinal)),
            );
        }
        if ours
            && within
            && let Some(staged) = entry.abandon.as_ref().filter(|staged| {
                staged.ordinal <= frontier
                    && abandon_disposition(staged.abandon.reason())
                        == Some(AbandonDisposition::UnboundedInvalidation)
            })
        {
            if self.abandonment_disposes_here(entry) {
                scan.disposable.insert(native);
            } else {
                facts.dooming = true;
                facts.doom_capable |= !Self::abandon_proves_frame_dead(staged.abandon.reason());
            }
        }
        if ours
            && within
            && bounded_lost
            && entry.corroborated_return.is_none_or(|at| at > frontier)
        {
            facts.abandon_unready = true;
        }
    }

    /// One paid refused-begin visit: every seal predicate on this row.
    pub(in crate::semantics_objects::journal) fn visit_seal_refused(
        &self,
        scan: &mut SealScan,
        image: (u64, u64),
        refused: &RefusedBegin,
    ) {
        let stamp = scan.stamp;
        let (key, frontier, birth_cut) = (stamp.key, stamp.frontier, stamp.birth_cut);
        let facts = &mut scan.facts;
        let within = refused.cut <= frontier;
        if within && Self::stands_before_all(refused.image) {
            facts.barrier = true;
            facts.barrier_settled = true;
        } else if within && !self.domains.image_keys().contains_key(&refused.image) {
            facts.left_over = facts.left_over.or(Some(refused.image));
        }
        let shape = refused.shape();
        let identity = shape.identity;
        if identity.image == image {
            scan.identities.entry(identity).or_default().total += 1;
        }
        if refused.image != image {
            return;
        }
        let attribution =
            self.attribute_call_by(key, &shape, |claimant| self.live_for_image(image, claimant));
        let converts = attribution == CallAttribution::Mine;
        if stamp.mode == SealScanMode::Seal && refused.cut <= birth_cut && converts {
            facts.birth_mismatch = true;
            // A paid refused BEGIN at or below the predecessor's
            // fallback fence is classified like an open row, with its
            // only retained terminal evidence (a corroborated ordinary
            // return; a refused row keeps no END or ABANDON): a return
            // after the fence straddles exactly, a return at or below
            // it does not, and no return leaves it unknown, so the
            // count becomes a lower bound instead of an exact zero.
            if let Some(fence) = self.inherited_fallback_fence(key)
                && refused.cut <= fence
            {
                match refused.corroborated_return {
                    Some(at) if at > fence => facts.straddler_begin = Some(refused.cut),
                    Some(_) => {}
                    None => facts.straddlers_unscanned = true,
                }
            }
            return;
        }
        if within {
            facts.terminal_blocked = true;
            match attribution {
                CallAttribution::Mine => {
                    let slot = scan.identities.entry(identity).or_default();
                    slot.mine += 1;
                    // Capacity artifacts carry no native key: a multiset
                    // collision on one evidences unknown effects.
                    slot.evidence_perm = true;
                }
                CallAttribution::Sibling => {}
                CallAttribution::Unclaimed => {
                    if self.identity_claimed(&identity) {
                        facts.note_unmatched(None);
                    } else {
                        facts.attribution_pending = true;
                    }
                }
            }
        }
        if converts && within {
            facts.history_through = true;
            if refused.cut > birth_cut {
                facts.staged_history = true;
            }
            match refused.corroborated_return {
                Some(at) if at <= frontier => {
                    facts.pending_bound = Some(facts.pending_bound.map_or(at, |kept| kept.max(at)));
                }
                _ => facts.refused_unready = true,
            }
        }
    }

    /// One paid identity visit: claim coverage for attribution and the
    /// terminal wait, and the first invocation-claim validation failure
    /// in identity order.
    pub(in crate::semantics_objects::journal) fn visit_seal_identity(
        &self,
        facts: &mut SealScanFacts,
        key: JournalDomainKey,
        identity: &CallIdentity,
        slot: &IdentityFacts,
        audit: &JournalAuditReceipt,
    ) {
        let claims = self
            .claim_store
            .claims()
            .get(identity)
            .and_then(|claimants| claimants.get(&key));
        let have = claims.map_or(0, VecDeque::len);
        if slot.mine > 0 && (have as u64) < slot.mine {
            if slot.mine > 1 {
                facts.note_unmatched((!slot.evidence_perm).then_some(slot.evidence_max));
            } else {
                facts.claims_cover = false;
            }
        }
        if slot.mine_open > 0 && have < slot.mine_open {
            facts.terminal_uncovered = true;
        }
        if facts.validation.is_some() || slot.mine == 0 {
            return;
        }
        // Two staged BEGINs sharing one entry-time identity are an
        // ambiguity whatever their other words: one claim never covers
        // both.
        let Some(claim) = claims
            .filter(|_| slot.total == 1 && have == 1)
            .and_then(VecDeque::front)
        else {
            facts.validation = Some(ClaimValidation::Ambiguous(identity.image));
            return;
        };
        // Only the loss-audited ordered prefix may make this physical
        // return irreversible. Zero H0 watermarks exist solely in the
        // explicitly scripted algorithm audit factory.
        let covered = match audit.h3 {
            H3DispositionEvidence::Clean {
                staged_max,
                pending_floor,
            } => {
                staged_max >= claim.admission
                    && pending_floor.is_none_or(|floor| floor > claim.admission)
                    && (audit.h0_below == 0 || claim.admission < audit.h0_below)
            }
            _ => false,
        };
        // The END corroborates the claim's full return-time fingerprint
        // exactly; only the BEGIN side is enrichment-aware.
        let end_mismatch = slot.candidate_end.is_some_and(|end| {
            end.duration_ns == 0
                || end.ts_ns.checked_sub(end.duration_ns) != Some(identity.entry_ns)
                || end.ts_ns != claim.return_ns
                || !fingerprint_matches_event(&claim.returned, &end)
        });
        if !covered || end_mismatch {
            facts.validation = Some(ClaimValidation::H3Pending);
        }
    }

    /// Pay `owed` units of a decided seal's own table work toward its
    /// prepaid balance, one unit per row it will visit, resuming across
    /// polls. True once fully paid.
    pub(in crate::semantics_objects::journal) fn prepay_seal_decision(
        &self,
        scan: &mut SealScan,
        owed: usize,
        budget: &mut usize,
    ) -> bool {
        while scan.prepaid < owed {
            if *budget == 0 {
                return false;
            }
            *budget -= 1;
            scan.prepaid += 1;
            #[cfg(test)]
            self.note_seal_scan_unit();
        }
        true
    }

    /// Clear pinned bootstrap cuts for one image's keys (reseed), in
    /// one call (tests only; the Births tail clears in bounded slices
    /// through [`Self::clear_bootstraps_slice`]).
    #[cfg(test)]
    pub(crate) fn clear_bootstraps_for_reseed(&mut self, cookie: u64, exec: u64) {
        let end = self.image_key_extent(cookie, exec);
        let _ = self.clear_bootstraps_slice(cookie, exec, 0, end, usize::MAX);
    }

    /// Journal keys one image lists now: the end of its reseed clear.
    /// The image's key list is append-only, so `[0, extent)` names
    /// exactly the keys present when the reseed began; keys appended
    /// later belong to births after it and keep their cuts. A probe
    /// (one lookup), never a walk.
    pub(crate) fn image_key_extent(&self, cookie: u64, exec: u64) -> usize {
        self.domains
            .image_keys()
            .get(&(cookie, exec))
            .map_or(0, Vec::len)
    }

    /// Clear pinned bootstrap cuts for the image's keys at list
    /// positions `[next, end)`, at most `limit` of them (reseed): a
    /// void-fenced image rebirthing above its fence replaces stale
    /// below-cut evidence with its fresh birth (which would otherwise
    /// mismatch its own pinned cut and stay degraded). Stream voids
    /// already cleared (no-op there); scoped voids keep pins for the
    /// audit, so the reseed clears them here instead. Returns the
    /// position to resume from (`end` once the image is done).
    pub(crate) fn clear_bootstraps_slice(
        &mut self,
        cookie: u64,
        exec: u64,
        next: usize,
        end: usize,
        limit: usize,
    ) -> usize {
        let stop = end.min(next.saturating_add(limit));
        let mut at = next;
        #[cfg(test)]
        let mut visited = 0usize;
        while at < stop {
            let Some(key) = self
                .domains
                .image_keys()
                .get(&(cookie, exec))
                .and_then(|keys| keys.get(at))
                .copied()
            else {
                // The list never shrinks; a missing row ends the
                // image rather than spinning on it.
                at = end;
                break;
            };
            at += 1;
            #[cfg(test)]
            {
                visited += 1;
            }
            self.domains.reseed(key);
        }
        #[cfg(test)]
        self.note_births_visits(visited);
        at
    }

    /// Whether a staged record of an unknown process sits at or below a
    /// frontier. Such entries barrier every seal past them.
    #[cfg(test)] // Synchronous oracle for the paid seal scan's differential tests.
    pub(in crate::semantics_objects::journal) fn has_unbound_staging(&self, frontier: u64) -> bool {
        self.staged.open().values().any(|entry| {
            #[cfg(test)]
            self.sealing
                .barrier_row_visits
                .set(self.sealing.barrier_row_visits.get().saturating_add(1));
            entry.converted_ticket.is_none()
                && entry.begin_ordinal <= frontier
                && Self::stands_before_all(entry.image)
        }) || self.staged.refused().iter().any(|refused| {
            #[cfg(test)]
            self.sealing
                .barrier_row_visits
                .set(self.sealing.barrier_row_visits.get().saturating_add(1));
            refused.cut <= frontier && Self::stands_before_all(refused.image)
        })
    }

    #[cfg(test)] // Synchronous oracle for the paid seal scan's differential tests.
    pub(in crate::semantics_objects::journal) fn awaits_future_terminal(
        &self,
        bootstrap: &BootstrapReceipt,
        frontier: ConsumptionOrdinal,
    ) -> bool {
        #[cfg(test)]
        self.sealing
            .awaits_terminal_checks
            .set(self.sealing.awaits_terminal_checks.get().saturating_add(1));
        if self.has_unbound_staging(frontier.0) {
            return false;
        }
        let key = bootstrap.proof().key;
        let live = self.live_keys_for_image((key.cookie, key.exec));
        if self
            .staged
            .refused()
            .iter()
            .any(|entry| entry.image == (key.cookie, key.exec) && entry.cut <= frontier.0)
        {
            return false;
        }
        let mut waiting = false;
        let mut needed = BTreeMap::<CallIdentity, usize>::new();
        for entry in self.staged.open().values().filter(|entry| {
            entry.image == (key.cookie, key.exec)
                && entry.begin_ordinal <= frontier.0
                && entry.converted_ticket.is_none()
        }) {
            let shape = shape_of_entry(entry);
            match self.attribute_call(key, &shape, &live) {
                CallAttribution::Sibling => {}
                CallAttribution::Mine => {
                    *needed.entry(shape.identity).or_default() += 1;
                }
                CallAttribution::Unclaimed => {
                    if self.identity_claimed(&shape.identity)
                        || entry.end.is_some()
                        || entry.abandon.is_some()
                        || entry.corroborated_return.is_some()
                    {
                        return false;
                    }
                    waiting = true;
                }
            }
        }
        waiting
            && needed.into_iter().all(|(identity, count)| {
                self.claim_store
                    .claims()
                    .get(&identity)
                    .and_then(|claimants| claimants.get(&key))
                    .is_some_and(|claims| claims.len() >= count)
            })
    }
}

/// Whether the thread of this call ended inside it: it never returned, so no
/// claim follows.
pub(super) fn ended_inside(entry: &OpenEntry, frontier: u64) -> bool {
    entry.end.is_none()
        && entry.corroborated_return.is_none()
        && entry.abandon.is_some_and(|staged| {
            staged.ordinal <= frontier
                && JournalAdapter::abandon_proves_frame_dead(staged.abandon.reason())
        })
}
