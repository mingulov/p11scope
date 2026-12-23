//! SPDX-License-Identifier: GPL-3.0-or-later
//! SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
//! split-from: src/semantics_objects/journal/leaves.rs

use super::*;

impl<'a> JournalLeaves<'a> {
    /// Wipe one classified open entry (one unit). An unterminated
    /// effect-free abandoned entry whose excuse depends on its queued
    /// claims is returned unwiped for a paid decision.
    pub(in crate::semantics_objects) fn wipe_open(
        &mut self,
        native: JournalNativeKey,
        _paid: Paid,
    ) -> WipeOpen {
        let Some(entry) = self.adapter.staged.open.get(&native) else {
            return WipeOpen::Done;
        };
        self.visit();
        let unterminated =
            entry.end.is_none() && !entry.begin.no_end() && entry.corroborated_return.is_none();
        let unbounded = entry.abandon.is_some_and(|staged| {
            abandon_disposition(staged.abandon.reason())
                == Some(AbandonDisposition::UnboundedInvalidation)
        });
        if unterminated
            && unbounded
            && abandonment_disposes_per_call(entry.function)
            && !entry.negative_return
        {
            return WipeOpen::Check {
                shape: shape_of_entry(entry),
                function: entry.function,
            };
        }
        let excused = unterminated && entry.abandon.is_none();
        self.apply_wipe_open(native, excused);
        WipeOpen::Done
    }

    /// Wipe one open entry whose excuse was decided (one unit).
    pub(in crate::semantics_objects) fn wipe_open_decided(
        &mut self,
        native: JournalNativeKey,
        excused: bool,
        _paid: Paid,
    ) {
        self.visit();
        self.apply_wipe_open(native, excused);
    }

    pub(super) fn apply_wipe_open(&mut self, native: JournalNativeKey, excused: bool) {
        let Some(entry) = self.drop_open(native) else {
            return;
        };
        // Wiped BEGINs leave their late terminals expected-absent at
        // ingest regardless of function (their void-wipe evidence
        // disposes them without proof); only terminals with no
        // recorded wipe taint fail-closed there.
        if excused {
            self.adapter
                .note_derived_absence(entry.image, native, entry.function);
        }
        self.adapter
            .voids
            .void_wiped
            .edit()
            .insert(native, entry.begin_ordinal);
    }

    // ---- Stop and scope ------------------------------------------------

    /// The open entry after `after` and the key it converted for (one
    /// unit), or `None` when the map exhausts.
    pub(in crate::semantics_objects) fn open_converted_for(
        &self,
        after: Option<JournalNativeKey>,
        _paid: Paid,
    ) -> Option<(JournalNativeKey, Option<JournalDomainKey>)> {
        let (native, entry) = super::super::next_after(&self.adapter.staged.open, after)?;
        self.visit();
        Some((native, entry.converted_for))
    }

    /// The refused begin at `index`: its image and shape (one unit).
    pub(in crate::semantics_objects) fn refused_at(
        &self,
        index: usize,
        _paid: Paid,
    ) -> Option<((u64, u64), StagedShape)> {
        let refused = self.adapter.staged.refused.get(index)?;
        self.visit();
        Some((refused.image, refused.shape()))
    }

    /// The key after `after` and its scope domain (one unit), or `None`
    /// when the table exhausts.
    pub(in crate::semantics_objects) fn key_after(
        &self,
        after: Option<JournalDomainKey>,
        _paid: Paid,
    ) -> Option<(JournalDomainKey, ObjectDomain)> {
        let (key, state) = super::super::next_after(&self.adapter.domains.keys, after)?;
        self.visit();
        Some((
            key,
            JournalDomainProof {
                key,
                era: state.era,
            }
            .domain(),
        ))
    }

    /// Refuse one stopped key (one unit) and return its domain's
    /// abandonment (a stop abandons held and unheld domains alike: the
    /// model names the unheld one's gap).
    pub(in crate::semantics_objects) fn stop_refuse_key(
        &mut self,
        key: JournalDomainKey,
        _paid: Paid,
    ) -> DomainRetirement {
        self.visit();
        let era = self.adapter.domains.keys[&key].era;
        let lived = self.adapter.key_is_live(key);
        self.adapter
            .domains
            .keys
            .edit()
            .get_mut(&key)
            .expect("stopped key")
            .refused = true;
        self.adapter.note_refused_mark(key, false);
        self.adapter.claim_store.claims_prune_dirty |= lived;
        DomainRetirement::abandon(ObjectDomain::sealed(&JournalDomainProof { key, era }))
    }

    /// Drop staged custody whole (bulk frees; one unit, as before).
    pub(in crate::semantics_objects) fn stop_clear(&mut self, _paid: Paid) {
        self.adapter.clear_open();
        self.adapter.ledger.release_all_h8open();
        self.adapter.staged.refused.edit().clear();
        self.adapter.staged.retained_counts.clear();
        self.adapter.staged.retained_census_drift = false;
    }

    /// Close one finished recovery (O(1) bookkeeping): a stream break
    /// invalidates and records its void cut; a drift reset follows every
    /// census-touching mode.
    pub(in crate::semantics_objects) fn finish(
        &mut self,
        mode: RecoveryMode,
        stream: bool,
        upper: u64,
    ) {
        match mode {
            RecoveryMode::Break => {
                self.adapter.staged.retained_census_drift = false;
                if stream {
                    self.adapter.stream.invalidated = true;
                    let fenced = (*self.adapter.stream.voided_through).max(upper);
                    *self.adapter.stream.voided_through.edit() = fenced;
                }
            }
            RecoveryMode::AuditVoid { .. } | RecoveryMode::RefuseAll => {
                self.adapter.staged.retained_census_drift = false;
            }
            RecoveryMode::Stop
            | RecoveryMode::ScopeOnly
            | RecoveryMode::Doom
            | RecoveryMode::LocalRaw
            | RecoveryMode::S1Only => {}
        }
    }

    // ---- Seal-time doom ------------------------------------------------

    /// Visit the open entry after `after` for the doomed key (one unit):
    /// skip other images, drop entries already converted for the key,
    /// and return unconverted entries of its image for a paid
    /// attribution.
    pub(in crate::semantics_objects) fn doom_open(
        &mut self,
        after: Option<JournalNativeKey>,
        key: JournalDomainKey,
        _paid: Paid,
    ) -> Option<(JournalNativeKey, DoomOpen)> {
        let (native, entry) = super::super::next_after(&self.adapter.staged.open, after)?;
        self.visit();
        if entry.image != key.image() {
            return Some((native, DoomOpen::Skip));
        }
        if entry.converted_for == Some(key) {
            self.drop_open(native);
            return Some((native, DoomOpen::Dropped));
        }
        if entry.converted_ticket.is_some() {
            return Some((native, DoomOpen::Skip));
        }
        Some((native, DoomOpen::Check(shape_of_entry(entry))))
    }

    /// Visit the refused begin at `read` for the doomed key (one unit):
    /// another image's member is kept (compacted toward `write`); one of
    /// the key's image is returned for a paid attribution.
    pub(in crate::semantics_objects) fn doom_refused_visit(
        &mut self,
        read: usize,
        write: &mut usize,
        key: JournalDomainKey,
        _paid: Paid,
    ) -> Option<StagedShape> {
        self.visit();
        let refused = self.adapter.staged.refused[read];
        if refused.image == key.image() {
            return Some(refused.shape());
        }
        if *write != read {
            self.adapter.staged.refused.edit()[*write] = refused;
        }
        *write += 1;
        None
    }

    /// Drop one open entry the paid attribution assigned to the doomed
    /// key (one unit).
    pub(in crate::semantics_objects) fn drop_open_decided(
        &mut self,
        native: JournalNativeKey,
        _paid: Paid,
    ) {
        self.visit();
        self.drop_open(native);
    }

    // ---- Localized raw refusal -----------------------------------------

    /// Refuse the key after `after` when its image is tainted (one
    /// unit): its scope domain when affected, and its held domain's
    /// abandonment when it newly refuses.
    pub(in crate::semantics_objects) fn raw_key(
        &mut self,
        after: Option<JournalDomainKey>,
        _paid: Paid,
    ) -> Option<(
        JournalDomainKey,
        Option<ObjectDomain>,
        Option<DomainRetirement>,
    )> {
        let key =
            super::super::next_after(&self.adapter.domains.keys, after).map(|(key, _)| key)?;
        self.visit();
        if !self.adapter.is_tainted(key.image()) {
            return Some((key, None, None));
        }
        let state = &self.adapter.domains.keys[&key];
        let scope = JournalDomainProof {
            key,
            era: state.era,
        }
        .domain();
        if state.refused {
            return Some((key, Some(scope), None));
        }
        // Disposed raw content is unknown effects from a live stream:
        // the refusal never mints past it.
        Some((key, Some(scope), self.refuse_key(key, true)))
    }

    /// Drop the open entry after `after` when its image is tainted (one
    /// unit).
    pub(in crate::semantics_objects) fn raw_open(
        &mut self,
        after: Option<JournalNativeKey>,
        _paid: Paid,
    ) -> Option<JournalNativeKey> {
        let (native, entry) = super::super::next_after(&self.adapter.staged.open, after)?;
        self.visit();
        if self.adapter.is_tainted(entry.image) {
            self.drop_open(native);
        }
        Some(native)
    }

    /// Drop tainted images' claims: with no `current` identity, visit the
    /// identity after `after` (one unit) and enter it when its image is
    /// tainted; inside an identity, drop one claimant queue per unit.
    pub(in crate::semantics_objects) fn raw_claims_step(
        &mut self,
        after: Option<CallIdentity>,
        current: Option<CallIdentity>,
        credit: &mut Credit<'_>,
    ) -> ClaimsStep {
        let Some(identity) = current else {
            let Some(identity) =
                super::super::next_after(&self.adapter.claim_store.claims, after).map(|(id, _)| id)
            else {
                return ClaimsStep::Done;
            };
            let Some(_unit) = credit.pay() else {
                return ClaimsStep::Yield;
            };
            self.visit();
            return if self.adapter.is_tainted(identity.image) {
                ClaimsStep::Enter(identity)
            } else {
                ClaimsStep::Visited(identity)
            };
        };
        let first = self
            .adapter
            .claim_store
            .claims
            .get(&identity)
            .and_then(|claimants| claimants.keys().next().copied());
        let Some(claimant) = first else {
            // Every queue dropped: the emptied identity leaves (O(1)).
            self.adapter.claim_store.claims.edit().remove(&identity);
            return ClaimsStep::Visited(identity);
        };
        let Some(_unit) = credit.pay() else {
            return ClaimsStep::Yield;
        };
        self.visit();
        let queue = self
            .adapter
            .claim_store
            .claims
            .edit()
            .get_mut(&identity)
            .and_then(|claimants| claimants.remove(&claimant))
            .expect("visited claimant");
        self.adapter.claim_store.claim_counts -= queue.len();
        self.adapter.unindex_claims(claimant, queue.len());
        ClaimsStep::Removed
    }

    // ---- S1-only originals ---------------------------------------------

    /// The S1-only subject after `after` in the retained index (one
    /// unit): its retained domain, or a conservative image taint when its
    /// key is gone.
    pub(in crate::semantics_objects) fn s1_subject(
        &mut self,
        after: Option<JournalNativeKey>,
        _paid: Paid,
    ) -> Option<(JournalNativeKey, S1Subject)> {
        let native = super::super::next_member_after(&self.adapter.staged.s1only_open, after)?;
        self.visit();
        let Some(key) = self
            .adapter
            .staged
            .open
            .get(&native)
            .and_then(|entry| entry.s1only_subject)
        else {
            return Some((native, S1Subject::None));
        };
        match self.adapter.domains.keys.get(&key) {
            Some(state) => Some((
                native,
                S1Subject::Domain(
                    JournalDomainProof {
                        key,
                        era: state.era,
                    }
                    .domain(),
                ),
            )),
            None => {
                self.adapter.promote_image_taint(key.image());
                Some((native, S1Subject::Fallback))
            }
        }
    }

    /// The key after `after` and, when its image is tainted, its domain
    /// (one unit).
    pub(in crate::semantics_objects) fn tainted_key_domain(
        &self,
        after: Option<JournalDomainKey>,
        _paid: Paid,
    ) -> Option<(JournalDomainKey, Option<ObjectDomain>)> {
        let (key, state) = super::super::next_after(&self.adapter.domains.keys, after)?;
        self.visit();
        let domain = self.adapter.is_tainted(key.image()).then(|| {
            JournalDomainProof {
                key,
                era: state.era,
            }
            .domain()
        });
        Some((key, domain))
    }

    /// Refuse the key after `after` when its domain is in the frozen
    /// union (one unit), returning its held domain's abandonment when it
    /// newly refuses.
    pub(in crate::semantics_objects) fn s1_refuse_key(
        &mut self,
        after: Option<JournalDomainKey>,
        union: &[ObjectDomain],
        _paid: Paid,
    ) -> Option<(JournalDomainKey, Option<DomainRetirement>)> {
        let (key, state) = super::super::next_after(&self.adapter.domains.keys, after)?;
        self.visit();
        let domain = JournalDomainProof {
            key,
            era: state.era,
        }
        .domain();
        if union.binary_search(&domain).is_err() {
            return Some((key, None));
        }
        if state.refused {
            return Some((key, None));
        }
        // An S1-only bulk refusal marks history unproven, never
        // invalid: fresh proof past a void re-proves it.
        Some((key, self.refuse_key(key, false)))
    }

    /// The S1-only subject after `after` (one unit): its shape when it
    /// stands for disposal. Only a subject whose key this negative refused
    /// (or whose key is gone, its image tainted) disposes; a subject
    /// retained after the union froze waits for its own negative.
    pub(in crate::semantics_objects) fn s1_dispose_read(
        &self,
        after: Option<JournalNativeKey>,
        _paid: Paid,
    ) -> Option<(JournalNativeKey, Option<StagedShape>)> {
        let native = super::super::next_member_after(&self.adapter.staged.s1only_open, after)?;
        self.visit();
        let shape = self
            .adapter
            .staged
            .open
            .get(&native)
            .filter(|entry| {
                entry.s1only_subject.is_some_and(|key| {
                    self.adapter
                        .domains
                        .keys
                        .get(&key)
                        .is_none_or(|state| state.refused)
                })
            })
            .map(shape_of_entry);
        Some((native, shape))
    }

    /// Dispose one exact S1-only original with its own claim (a paid
    /// claim decision), or, when that claim set can never fit one
    /// credit, without consuming it (one paid unit; its key is refused,
    /// so the claim can never convert).
    pub(in crate::semantics_objects) fn s1_dispose(
        &mut self,
        native: JournalNativeKey,
        paid: S1DisposePaid,
    ) {
        self.visit();
        let with_claim = match paid {
            S1DisposePaid::Claims(_claims) => true,
            S1DisposePaid::Plain(_unit) => false,
        };
        self.adapter.dispose_s1only_original(native, with_claim);
    }
}
