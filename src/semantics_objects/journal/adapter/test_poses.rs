//! SPDX-License-Identifier: GPL-3.0-or-later
//! SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
//! split-from: src/semantics_objects/journal/adapter.rs

use super::*;

impl JournalAdapter {
    /// Tests-only missing terminal: drop one open original's staged END
    /// so the disposal path's expected-absent branch can be exercised.
    #[cfg(test)]
    pub(crate) fn clear_open_end_for_test(&mut self, native: JournalNativeKey) -> bool {
        let Some(mut entry) = self.staged.open.get_mut(&native) else {
            return false;
        };
        entry.end = None;
        true
    }

    /// Tests-only post-frontier END: move one open original's staged END
    /// ordinal past the frame frontier, keeping its bytes. Only the
    /// END-ordinal check changes, so the stop-loss twin isolates it.
    #[cfg(test)]
    pub(crate) fn shift_open_end_past_frontier_for_test(
        &mut self,
        native: JournalNativeKey,
        frontier: u64,
    ) -> bool {
        let Some(mut entry) = self.staged.open.get_mut(&native) else {
            return false;
        };
        let Some(end) = entry.end.as_mut() else {
            return false;
        };
        end.ordinal = frontier.saturating_add(1);
        true
    }

    /// Tests-only post-frontier BEGIN: move one open original's BEGIN
    /// ordinal past the frame frontier. The H8Open ledger charge stays
    /// keyed at the original ordinal (re-keying is impossible: one
    /// H8Open row per operation), so on the END path the ledger link
    /// breaks too and custody refuses first; the incomplete and
    /// unclaimed paths check no ledger and isolate the ordinal alone.
    #[cfg(test)]
    pub(crate) fn shift_open_begin_past_frontier_for_test(
        &mut self,
        native: JournalNativeKey,
        frontier: u64,
    ) -> bool {
        let Some(mut entry) = self.staged.open.get_mut(&native) else {
            return false;
        };
        entry.begin_ordinal = frontier.saturating_add(1);
        true
    }

    /// Tests-only staged abandon: attach a forged (but validator-clean)
    /// ABANDON terminal to one open original, so the stop-loss twin
    /// exercises the abandon arm with every other check passing.
    #[cfg(test)]
    pub(crate) fn pose_open_abandon_for_test(
        &mut self,
        native: JournalNativeKey,
        ordinal: u64,
    ) -> bool {
        use p11scope_ebpf_common::object_journal::{
            JOURNAL_ABANDON_BYTES, JOURNAL_KIND_ABANDON, JOURNAL_REASON_STOP_CLEANUP,
            JOURNAL_VERSION,
        };
        let Some(entry) = self.staged.open.get(&native) else {
            return false;
        };
        let mut bytes = [0u8; JOURNAL_ABANDON_BYTES];
        bytes[0..2].copy_from_slice(&JOURNAL_VERSION.to_le_bytes());
        bytes[2..4].copy_from_slice(&(JOURNAL_ABANDON_BYTES as u16).to_le_bytes());
        bytes[4] = JOURNAL_KIND_ABANDON;
        bytes[8..16].copy_from_slice(&native.0.to_le_bytes());
        bytes[16..24].copy_from_slice(&native.1.to_le_bytes());
        bytes[24..32].copy_from_slice(&entry.begin.pid_tgid().to_le_bytes());
        bytes[32..40].copy_from_slice(&entry.image.0.to_le_bytes());
        bytes[40..48].copy_from_slice(&entry.image.1.to_le_bytes());
        bytes[48..52].copy_from_slice(&entry.begin.slot().to_le_bytes());
        bytes[52..56].copy_from_slice(&JOURNAL_REASON_STOP_CLEANUP.to_le_bytes());
        let Some(abandon) = p11scope_ebpf_common::object_journal::validate_abandon(&bytes) else {
            return false;
        };
        let Some(mut entry) = self.staged.open.get_mut(&native) else {
            return false;
        };
        entry.abandon = Some(StagedAbandon { ordinal, abandon });
        true
    }

    /// Tests-only corroborated return: mark one open original's return
    /// corroborated, so the stop-loss twin isolates that predicate.
    #[cfg(test)]
    pub(crate) fn pose_open_corroborated_for_test(
        &mut self,
        native: JournalNativeKey,
        value: u64,
    ) -> bool {
        let Some(mut entry) = self.staged.open.get_mut(&native) else {
            return false;
        };
        entry.corroborated_return = Some(value);
        true
    }

    /// Tests-only dropped lineage: clear one open original's resource
    /// reservation, so the stop-loss twin isolates that predicate.
    #[cfg(test)]
    pub(crate) fn clear_open_raw_resource_for_test(&mut self, native: JournalNativeKey) -> bool {
        let Some(mut entry) = self.staged.open.get_mut(&native) else {
            return false;
        };
        entry.raw_resource = None;
        true
    }

    /// Tests-only late delivery: drop one open original's staged END,
    /// so the delayed-END twin isolates that predicate (BEGIN
    /// retained, ordinary return admitted, END not yet ingested).
    /// False unless the entry exists with a staged END to drop.
    #[cfg(test)]
    pub(crate) fn pose_drop_staged_end_for_test(&mut self, native: JournalNativeKey) -> bool {
        let Some(mut entry) = self.staged.open.get_mut(&native) else {
            return false;
        };
        if entry.end.is_none() {
            return false;
        }
        entry.end = None;
        true
    }

    /// Tests-only read of the physical return fence: the reserved
    /// namespaces and their fenced return timestamps, so the
    /// orphan-release twin pins the fence advance.
    #[cfg(test)]
    pub(crate) fn physical_return_floors_for_test(&self) -> BTreeMap<u64, u64> {
        self.thread_order.physical_return_floors.clone()
    }

    /// Tests-only image disagreement: change one open original's image
    /// link without touching its BEGIN bytes (so its identity and every
    /// claim lookup still resolve), isolating the image checks.
    #[cfg(test)]
    pub(crate) fn replace_open_image_for_test(
        &mut self,
        native: JournalNativeKey,
        image: (u64, u64),
    ) -> bool {
        let Some(mut entry) = self.staged.open.get_mut(&native) else {
            return false;
        };
        entry.image = image;
        true
    }

    /// Tests-only S1-only mark: flag one open original as S1-owned
    /// under its sole claimant (else its sole bound key), so the
    /// stop-loss twin exercises the other-owner skip arm.
    #[cfg(test)]
    pub(crate) fn pose_open_s1only_for_test(&mut self, native: JournalNativeKey) -> bool {
        let Some(entry) = self.staged.open.get(&native) else {
            return false;
        };
        let identity = identity_of_begin(&entry.begin);
        let image = entry.image;
        let soles: Vec<JournalDomainKey> = self
            .claim_store
            .claims
            .get(&identity)
            .map(|claimants| claimants.keys().copied().collect())
            .unwrap_or_default();
        let key = if let [key] = soles.as_slice() {
            *key
        } else {
            let bound = self
                .domains
                .image_keys
                .get(&image)
                .cloned()
                .unwrap_or_default();
            let [key] = bound.as_slice() else {
                return false;
            };
            *key
        };
        let Some(mut entry) = self.staged.open.get_mut(&native) else {
            return false;
        };
        entry.s1only_subject = Some(key);
        true
    }

    /// Tests-only broken ledger link: release one open original's H8Open
    /// charge, so the completed-staging ledger check fails while every
    /// other predicate passes.
    #[cfg(test)]
    pub(crate) fn release_open_ledger_for_test(&mut self, native: JournalNativeKey) -> bool {
        let Some(entry) = self.staged.open.get(&native) else {
            return false;
        };
        self.ledger.release_h8open(entry.begin_ordinal);
        true
    }

    /// Tests-only dropped return floor: forget one open original's
    /// physical-return namespace floor, so the custody twin exercises
    /// the floor invariant without consuming any claim.
    #[cfg(test)]
    pub(crate) fn drop_open_return_floor_for_test(&mut self, native: JournalNativeKey) -> bool {
        let Some(entry) = self.staged.open.get(&native) else {
            return false;
        };
        self.thread_order
            .physical_return_floors
            .remove(&entry.begin.pid_tgid());
        true
    }

    /// Tests-only claim corruption: flip the sole claimant's return
    /// value for one open original, so the claim-shape check fails
    /// while identity, fingerprint and every END-derived predicate
    /// still pass. Refuses ambiguous shapes.
    #[cfg(test)]
    pub(crate) fn corrupt_claim_rv_for_test(&mut self, native: JournalNativeKey) -> bool {
        let Some(entry) = self.staged.open.get(&native) else {
            return false;
        };
        let identity = identity_of_begin(&entry.begin);
        let soles: Vec<JournalDomainKey> = self
            .claim_store
            .claims
            .get(&identity)
            .map(|claimants| claimants.keys().copied().collect())
            .unwrap_or_default();
        let [key] = soles.as_slice() else {
            return false;
        };
        let Some(claim) = self
            .claim_store
            .claims
            .edit()
            .get_mut(&identity)
            .and_then(|claimants| claimants.get_mut(key))
            .and_then(|mine| mine.front_mut())
        else {
            return false;
        };
        claim.rv ^= 0x00ff_00ff_00ff_00ff;
        true
    }

    /// Tests-only ambiguity: queue one more claim under the identity's
    /// sole claimant for one open original, cloning the front claim at
    /// `admission`. Unlike production admission this poses no image
    /// taint: the twin drives the ambiguity into the stop classifier
    /// instead. Refuses ambiguous shapes (use the keyed form to add a
    /// second key's claim).
    #[cfg(test)]
    pub(crate) fn pose_extra_claim_for_test(
        &mut self,
        native: JournalNativeKey,
        admission: u64,
    ) -> bool {
        let Some(entry) = self.staged.open.get(&native) else {
            return false;
        };
        let identity = identity_of_begin(&entry.begin);
        let soles: Vec<JournalDomainKey> = self
            .claim_store
            .claims
            .get(&identity)
            .map(|claimants| claimants.keys().copied().collect())
            .unwrap_or_default();
        let [key] = soles.as_slice() else {
            return false;
        };
        self.pose_extra_claim_for_key_for_test(native, *key, admission)
    }

    /// Tests-only keyed ambiguity: queue one more claim under `key`
    /// for one open original's identity, cloning the front claim at
    /// `admission` (taint-free, like the sole form).
    #[cfg(test)]
    pub(in crate::semantics_objects::journal) fn pose_extra_claim_for_key_for_test(
        &mut self,
        native: JournalNativeKey,
        key: JournalDomainKey,
        admission: u64,
    ) -> bool {
        let Some(entry) = self.staged.open.get(&native) else {
            return false;
        };
        let identity = identity_of_begin(&entry.begin);
        let Some(front) = self
            .claim_store
            .claims
            .get(&identity)
            .and_then(|claimants| claimants.values().next())
            .and_then(|mine| mine.front().copied())
        else {
            return false;
        };
        let mine = self
            .claim_store
            .claims
            .edit()
            .entry(identity)
            .or_default()
            .entry(key)
            .or_default();
        // The pose clones the front claim's filing pass, so it keeps
        // the production filing order (`claim_fingerprint`) only when
        // nothing filed later sits at the back: refuse loudly at the
        // pose rather than at a later prune.
        assert!(
            mine.back()
                .is_none_or(|last| last.filed_pass <= front.filed_pass),
            "a posed claim files in pass order"
        );
        mine.push_back(AdmittedJournalClaim { admission, ..front });
        self.claim_store.claim_counts += 1;
        self.claim_store.index_claim(key);
        true
    }

    /// Tests-only capable doom: the exact state a void's negative
    /// evidence leaves on one tracked key grounded in a capable frame
    /// (the void-doom arm of the recovery: refused, its capable death
    /// mark recorded, the global and the key's own fence at the
    /// consumed upper). The death rule never mints past it; only
    /// quarantine-end does.
    #[cfg(test)]
    pub(crate) fn pose_capable_doom_for_test(&mut self, proof: JournalDomainProof) -> bool {
        let lived = self.key_is_live(proof.key);
        if !self.domains.keys.contains_key(&proof.key) {
            return false;
        }
        self.domains
            .keys
            .edit()
            .get_mut(&proof.key)
            .expect("posed key")
            .refused = true;
        self.domains.note_refused_mark(proof.key, true);
        self.claim_store.claims_prune_dirty |= lived;
        let fenced = (*self.stream.voided_through).max(self.stream.consumed_through);
        *self.stream.voided_through.edit() = fenced;
        let key_fence = self.domains.keys[&proof.key].void_fence.max(fenced);
        self.domains
            .keys
            .edit()
            .get_mut(&proof.key)
            .expect("posed key")
            .void_fence = key_fence;
        true
    }

    /// Tests-only fenced doom: the exact state a void's
    /// destroyed-proof fence leaves on a still-live key (fallback
    /// mark recorded, the global fence at the consumed upper) —
    /// live-flagged but unproductive, the shape the uses-quorum
    /// mint retires past. Unlike capable doom, the key keeps
    /// converting until the mint retires it.
    #[cfg(test)]
    pub(crate) fn pose_fenced_doom_for_test(&mut self, proof: &JournalDomainProof) -> bool {
        if !self.domains.keys.contains_key(&proof.key) {
            return false;
        }
        let fenced = (*self.stream.voided_through).max(self.stream.consumed_through);
        if self.fence_destroyed_proof(proof, fenced).is_none() {
            return false;
        }
        *self.stream.voided_through.edit() = fenced;
        true
    }

    /// Tests-only sibling key: bind one more live key to one open
    /// original's image (the p11-kit/two-instance shape), mirroring the
    /// production mint without any birth.
    #[cfg(test)]
    pub(crate) fn pose_sibling_key_for_test(&mut self, native: JournalNativeKey) -> bool {
        self.sibling_key_for_test(native).is_some()
    }

    /// Tests-only two-key claim: bind the sibling key (like
    /// [`Self::pose_sibling_key_for_test`]) and queue one claim under
    /// it for the open original's identity at `admission`.
    #[cfg(test)]
    pub(crate) fn pose_sibling_claim_for_test(
        &mut self,
        native: JournalNativeKey,
        admission: u64,
    ) -> bool {
        let Some(sibling) = self.sibling_key_for_test(native) else {
            return false;
        };
        self.pose_extra_claim_for_key_for_test(native, sibling, admission)
    }

    #[cfg(test)]
    pub(in crate::semantics_objects::journal) fn sibling_key_for_test(
        &mut self,
        native: JournalNativeKey,
    ) -> Option<JournalDomainKey> {
        let entry = self.staged.open.get(&native)?;
        let image = entry.image;
        let sibling = JournalDomainKey {
            domain_tag: u64::MAX,
            caller: u32::MAX,
            cookie: image.0,
            exec: image.1,
            router: u64::MAX,
            incarnation: u32::MAX,
        };
        if self.domains.keys.contains_key(&sibling) {
            return None;
        }
        self.domains
            .keys
            .edit()
            .insert(sibling, JournalDomainState::default());
        self.domains
            .image_keys
            .edit()
            .entry(image)
            .or_default()
            .push(sibling);
        self.domains.note_binding_domain_tag(sibling);
        Some(sibling)
    }

    /// Tests-only END clock surgery: rewrite one open original's staged
    /// END event clock (timestamp and duration independently) through
    /// the real record validator, so the twin isolates the fingerprint
    /// (duration-only shift), timestamp (joint shift) and END-agreement
    /// (rewound timestamp) predicates. Full-form ENDs only.
    #[cfg(test)]
    pub(crate) fn shift_open_end_clock_for_test(
        &mut self,
        native: JournalNativeKey,
        ts_ns: u64,
        duration_ns: u64,
    ) -> bool {
        use p11scope_ebpf_common::object_journal::{
            JOURNAL_COMMON_BYTES, JOURNAL_END_FULL_BYTES, decode_journal_record,
        };
        use p11scope_ebpf_common::object_wire::publish_object_descriptors;
        let Some(entry) = self.staged.open.get(&native) else {
            return false;
        };
        let Some(staged) = entry.end else {
            return false;
        };
        let raw = staged.end.raw_bytes();
        if raw.len() != JOURNAL_END_FULL_BYTES {
            return false;
        }
        let mut patched = [0u8; JOURNAL_END_FULL_BYTES];
        patched.copy_from_slice(raw);
        patched[JOURNAL_COMMON_BYTES..JOURNAL_COMMON_BYTES + 8]
            .copy_from_slice(&ts_ns.to_le_bytes());
        patched[JOURNAL_COMMON_BYTES + 8..JOURNAL_COMMON_BYTES + 16]
            .copy_from_slice(&duration_ns.to_le_bytes());
        let rows = publish_object_descriptors();
        let Some(p11scope_ebpf_common::object_journal::JournalRecord::End(end)) =
            decode_journal_record(&patched, &rows)
        else {
            return false;
        };
        let Some(mut entry) = self.staged.open.get_mut(&native) else {
            return false;
        };
        entry.end = Some(StagedEnd {
            ordinal: staged.ordinal,
            end,
        });
        true
    }

    /// Tests-only END stamp surgery: flip one byte of one open
    /// original's staged END continuity entry stamp through the real
    /// record validator, so the twin isolates the END-agreement
    /// predicate (the stamp feeds nothing else on the path).
    /// Full-form ENDs only.
    #[cfg(test)]
    pub(crate) fn patch_open_end_stamp_for_test(&mut self, native: JournalNativeKey) -> bool {
        use p11scope_ebpf_common::object_journal::{
            JOURNAL_COMMON_BYTES, JOURNAL_END_FULL_BYTES, decode_journal_record,
        };
        use p11scope_ebpf_common::object_wire::publish_object_descriptors;
        let Some(entry) = self.staged.open.get(&native) else {
            return false;
        };
        let Some(staged) = entry.end else {
            return false;
        };
        let raw = staged.end.raw_bytes();
        if raw.len() != JOURNAL_END_FULL_BYTES {
            return false;
        }
        // Event (328) + continuity first word (8): the entry
        // stamp's first byte. Continuity is private helper data, so
        // the validator takes the patched record.
        const STAMP_AT: usize = JOURNAL_COMMON_BYTES + 328 + 8;
        let mut patched = [0u8; JOURNAL_END_FULL_BYTES];
        patched.copy_from_slice(raw);
        patched[STAMP_AT] ^= 0xff;
        let rows = publish_object_descriptors();
        let Some(p11scope_ebpf_common::object_journal::JournalRecord::End(end)) =
            decode_journal_record(&patched, &rows)
        else {
            return false;
        };
        let Some(mut entry) = self.staged.open.get_mut(&native) else {
            return false;
        };
        entry.end = Some(StagedEnd {
            ordinal: staged.ordinal,
            end,
        });
        true
    }

    /// Tests-only END clock read: one open original's staged END
    /// (ordinal, event timestamp, event duration).
    #[cfg(test)]
    pub(crate) fn open_end_clock_for_test(
        &self,
        native: JournalNativeKey,
    ) -> Option<(u64, u64, u64)> {
        let entry = self.staged.open.get(&native)?;
        let staged = entry.end?;
        let event = staged.end.payload_base().event;
        Some((staged.ordinal, event.ts_ns, event.duration_ns))
    }

    /// Tests-only vanished open: drop one open original's retained entry
    /// (with its ledger charge and census member) while keeping its
    /// claims, so the twin drives a staged head with no open entry.
    #[cfg(test)]
    pub(crate) fn drop_open_for_test(&mut self, native: JournalNativeKey) -> bool {
        let Some(entry) = self.staged.take_open(native) else {
            return false;
        };
        self.staged.retained_member_dec(
            identity_of_begin(&entry.begin),
            RetainedMember::Open(native),
        );
        self.ledger.release_h8open(entry.begin_ordinal);
        true
    }

    /// Tests-only slot read: one open original's attested slot, so the
    /// twin pins which call each counted loss consumed.
    #[cfg(test)]
    pub(crate) fn retained_start_slot_for_test(&self, native: JournalNativeKey) -> Option<u32> {
        self.staged
            .open
            .get(&native)
            .map(|entry| entry.begin.slot())
    }

    /// Tests-only image read: one open original's linked image, so the
    /// twin pins unattributed rows to their exact image.
    #[cfg(test)]
    pub(crate) fn retained_start_image_for_test(
        &self,
        native: JournalNativeKey,
    ) -> Option<(u64, u64)> {
        self.staged.open.get(&native).map(|entry| entry.image)
    }

    /// Tests-only census size: total retained members (N6 pin: every
    /// `take_open` pairs with its `retained_member_dec`).
    #[cfg(test)]
    pub(crate) fn retained_census_len_for_test(&self) -> usize {
        self.staged.retained_counts.values().map(Vec::len).sum()
    }

    /// Tests-only stale claim: file one unstaged claim under the
    /// image's sole bound key for one open original's identity,
    /// cloning the shape's front claim when one exists, else the
    /// adapter's first claim. The twin builds deterministic
    /// claimed-but-unstaged opens from unclaimed ones. Refuses
    /// multi-bound images and already-claimed shapes.
    #[cfg(test)]
    pub(crate) fn forge_stale_claim_for_test(
        &mut self,
        native: JournalNativeKey,
        admission: u64,
    ) -> bool {
        let Some(entry) = self.staged.open.get(&native) else {
            return false;
        };
        let identity = identity_of_begin(&entry.begin);
        let image = entry.image;
        if self.claim_store.claims.get(&identity).is_some() {
            return false;
        }
        let bound = self
            .domains
            .image_keys
            .get(&image)
            .cloned()
            .unwrap_or_default();
        let [key] = bound.as_slice() else {
            return false;
        };
        let key = *key;
        let template = self
            .claim_store
            .claims
            .get(&identity)
            .and_then(|claimants| claimants.values().next())
            .and_then(|mine| mine.front().copied())
            .or_else(|| {
                self.claim_store
                    .claims
                    .values()
                    .flat_map(|claimants| claimants.values())
                    .flat_map(|mine| mine.front().copied())
                    .next()
            });
        let Some(template) = template else {
            return false;
        };
        self.claim_store
            .claims
            .edit()
            .entry(identity)
            .or_default()
            .entry(key)
            .or_default()
            .push_back(AdmittedJournalClaim {
                admission,
                ..template
            });
        self.claim_store.claim_counts += 1;
        self.claim_store.index_claim(key);
        true
    }

    /// Images with unconverted staging (open or refused) that no bound
    /// key accounts for: the input `has_unbound_staging` refuses on.
    #[cfg(test)]
    pub(crate) fn unbound_staging_images_for_test(&self) -> BTreeSet<(u64, u64)> {
        self.staged
            .open
            .values()
            .filter(|entry| entry.converted_ticket.is_none())
            .map(|entry| entry.image)
            .chain(self.staged.refused.iter().map(|refused| refused.image))
            .filter(|image| !self.domains.image_keys.contains_key(image))
            .collect()
    }

    #[cfg(test)]
    pub(crate) fn retained_starts_for_test(&self) -> Vec<(u64, u64, u64)> {
        self.staged
            .open
            .iter()
            .map(|(native, entry)| (native.0, native.1, entry.begin_ordinal))
            .collect()
    }

    #[cfg(test)]
    pub(crate) fn retained_start_bytes_for_test(
        &self,
        native: (u64, u64),
    ) -> Option<[u8; p11scope_ebpf_common::object_journal::JOURNAL_BEGIN_BYTES]> {
        self.staged
            .open
            .get(&native)
            .map(|entry| *entry.begin.bytes())
    }

    /// Read the canonical invocation store and its independent census.
    /// This inspection neither claims nor consumes an original admission.
    #[cfg(test)]
    pub(crate) fn invocation_claims_for_test(&self) -> (usize, Vec<(u64, JournalDomainProof)>) {
        let mut originals = Vec::new();
        for claimants in self.claim_store.claims.values() {
            for (key, claims) in claimants {
                let proof = JournalDomainProof {
                    key: *key,
                    era: self.domains.keys[key].era,
                };
                originals.extend(claims.iter().map(|claim| (claim.admission, proof)));
            }
        }
        originals.sort_unstable_by_key(|(admission, _)| *admission);
        (self.claim_store.claim_counts, originals)
    }

    /// Test-only read of the per-claim cost counters: claim calls,
    /// retained-scan visits and prune runs.
    #[cfg(test)]
    pub(crate) fn test_claim_costs_for_test(&self) -> (u64, usize, u64) {
        (
            self.claim_store.test_claim_calls,
            self.claim_store.test_claim_scan_visits,
            self.claim_store.test_prune_runs,
        )
    }

    /// Test-only reset of the per-claim cost counters.
    #[cfg(test)]
    pub(crate) fn reset_test_claim_costs_for_test(&mut self) {
        self.claim_store.test_claim_calls = 0;
        self.claim_store.test_claim_scan_visits = 0;
        self.claim_store.test_prune_runs = 0;
    }

    /// Test-only phase-trace switch: off by default; while on, every
    /// claim records one duration sample.
    #[cfg(test)]
    pub(crate) fn set_phase_trace_for_test(&mut self, on: bool) {
        self.claim_store.test_phase_trace = on.then(Vec::new);
    }

    /// Test-only drain of the recorded phase-trace samples.
    #[cfg(test)]
    pub(crate) fn take_phase_trace_for_test(&mut self) -> Vec<TestPhaseSample> {
        self.claim_store.test_phase_trace.take().unwrap_or_default()
    }

    /// Test-only prune-skip oracle switch: off by default; while on,
    /// every skipped prune re-scans all claims to prove it would
    /// drop nothing.
    #[cfg(test)]
    pub(crate) fn set_prune_oracle_for_test(&mut self, on: bool) {
        self.claim_store.test_prune_oracle = on;
    }

    /// Test-only record of one claim sample; a no-op while tracing is off.
    #[cfg(test)]
    pub(in crate::semantics_objects::journal) fn record_claim_trace_for_test(
        &mut self,
        start: std::time::Instant,
    ) {
        if let Some(trace) = self.claim_store.test_phase_trace.as_mut() {
            trace.push(TestPhaseSample {
                phase: TestCostPhase::Claim,
                duration_ns: start.elapsed().as_nanos() as u64,
            });
        }
    }

    #[cfg(test)]
    pub(crate) fn fault_baseline_for_test(&self) -> Option<u64> {
        self.audit.last_fault
    }

    #[cfg(test)]
    pub(crate) fn open_entry_size_for_test() -> usize {
        size_of::<OpenEntry>()
    }

    #[cfg(test)]
    pub(crate) fn retained_open_charges_for_test(&self) -> Vec<usize> {
        self.staged
            .open
            .values()
            .map(|entry| {
                self.ledger
                    .h8_open_bytes_for_test(entry.begin_ordinal)
                    .expect("retained actual H8 charge")
            })
            .collect()
    }
}
