//! SPDX-License-Identifier: GPL-3.0-or-later
//! SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
//! split-from: src/discovery/identity.rs

use super::*;

impl PinnedObjects {
    pub fn summary(&self, id: PinnedObjectId) -> Option<PinnedSummary<'_>> {
        let entry = self.by_id.get(&id)?;
        Some(PinnedSummary {
            id,
            key: entry.raw.key,
            path: &entry.path,
            sha256: &entry.sha256,
            build_id: entry.build_id.as_deref(),
            identity_source: "mountinfo",
            note: entry
                .probed_maps_unproven
                .then_some(PROBED_MAPS_UNPROVEN_NOTE),
            pre_copy_up: entry.pre_copy_up,
        })
    }

    /// `Ok(true)` when every object pinned now is proven to be the file that
    /// was read ([`FileProof`]); `Ok(false)` when any is changed or is still
    /// being read again; `Err` only when a look at the file itself fails.
    /// The live identity gate: it judges the pins as they are now on every
    /// call, never the sticky history. A detected
    /// change latches the history ([`Self::provider_changed`]) and the
    /// object's bracket, but an in-place rotation that re-proves a touched
    /// file's same bytes under its fresh ctime passes again, and a changed
    /// object that left the set stops counting. A stale pin keeps refusing
    /// on every call: user space cannot set a ctime back. Success advances
    /// `last_ok_ns` only for objects never seen changed, and the first
    /// detection's bracket stays, so both paths agree on the evidence.
    pub fn check_unchanged(&self) -> Result<bool, String> {
        #[cfg(test)]
        for (id, entry) in &self.by_id {
            if let Some(fault) = super::pin_check_fault_test::take(*id) {
                return Err(format!("{}: {fault}", entry.path));
            }
        }
        for entry in self.by_id.values() {
            if !self.entry_unchanged_now(entry)? {
                return Ok(false);
            }
        }
        Ok(true)
    }

    fn entry_unchanged_now(&self, entry: &Entry) -> Result<bool, String> {
        Ok(self.answer_now(entry)? == FileAnswer::Proven)
    }

    /// Asks the file's own proof and keeps what it says as evidence. Clock
    /// reads bracket the question: last-ok can only understate the proven-ok
    /// instant, detection can only overstate the change.
    fn answer_now(&self, entry: &Entry) -> Result<FileAnswer, String> {
        let before = crate::attach::monotonic_ns();
        let answer = entry
            .ask()
            .map_err(|error| format!("{}: {error}", entry.path))?;
        match answer {
            FileAnswer::Proven if !entry.changed.get() => entry.last_ok_ns.set(before),
            FileAnswer::Proven | FileAnswer::Reading => {}
            FileAnswer::Changed => self.note_changed(entry),
            FileAnswer::Unreadable => self.note_check_failed(),
        }
        Ok(answer)
    }

    fn note_changed(&self, entry: &Entry) {
        if !entry.changed.get() {
            entry.changed.set(true);
            entry.detected_ns.set(crate::attach::monotonic_ns());
        }
        self.changed.set(true);
    }

    /// The answer for a provider that was named by its path and is watched
    /// before its first use. Programs load what the path names: once that is
    /// another file, the watch has ended, whatever the old file still is.
    pub(crate) fn named_provider_answer(&self, id: PinnedObjectId) -> Result<FileAnswer, String> {
        let answer = self.object_answer(id)?;
        let Some(entry) = self
            .by_id
            .get(&id)
            .filter(|_| answer != FileAnswer::Changed)
        else {
            return Ok(answer);
        };
        let held = entry
            .file
            .metadata()
            .map_err(|error| format!("{}: {error}", entry.path))?;
        let names_it = self
            .raw_to_id
            .iter()
            .filter(|(raw, named)| raw.prearm && **named == id)
            .all(|(raw, _)| {
                std::fs::metadata(&raw.path).is_ok_and(|now| {
                    StatFileId::from_metadata(&now) == StatFileId::from_metadata(&held)
                })
            });
        if names_it {
            return Ok(answer);
        }
        self.note_changed(entry);
        Ok(FileAnswer::Changed)
    }

    /// [`Self::check_unchanged`] for the end of a capture. It waits for files
    /// that are being read again; one without an answer in time stands as
    /// changed in the report.
    pub fn check_unchanged_at_end(&self) -> Result<bool, String> {
        self.check_unchanged_by(crate::clock::now() + LAST_READING_TIME)
    }

    /// The same for an end with more than one check: they share one deadline.
    pub fn check_unchanged_by(&self, deadline: std::time::Instant) -> Result<bool, String> {
        let answers = answers_by(self.by_id.keys().copied(), deadline, |id, time| {
            self.by_id[&id].ask_for(time)
        });
        if answers.values().any(|one| *one == Ok(FileAnswer::Reading)) {
            self.changed.set(true);
        }
        self.check_unchanged()
    }

    /// Those of `ids` that [`Self::check_unchanged`] would refuse now.
    pub(crate) fn changed_among(
        &self,
        ids: impl IntoIterator<Item = PinnedObjectId>,
    ) -> Result<BTreeSet<PinnedObjectId>, String> {
        let mut changed = BTreeSet::new();
        for id in ids {
            if let Some(entry) = self.by_id.get(&id)
                && !self.entry_unchanged_now(entry)?
            {
                changed.insert(id);
            }
        }
        Ok(changed)
    }

    /// Whether any `check_unchanged` so far saw a pinned object change.
    pub fn provider_changed(&self) -> bool {
        self.changed.get()
    }

    /// Latches the provider-changed report flag when an identity
    /// revalidation itself failed (fail closed): the report must not
    /// read clean on unproven identity. Report-only: the live gate
    /// (`check_unchanged`) re-judges the current pins on every call and
    /// never consults this flag, so this cannot refuse a later check.
    /// The sole production producer is the terminal path
    /// (`engine::note_terminal_identity_check_failed`, from run.rs
    /// terminal checks via `terminal_identity_or_gap`, `Err`-only),
    /// after which no live attach occurs; the gap it files beside the
    /// flag is the disclosure.
    pub fn note_check_failed(&self) {
        self.changed.set(true);
    }

    /// Per-object held-fd `(ino, size, ctime)` check (packet 6.13, R2-D1-8):
    /// `Ok(true)` when this one object still matches its pin. Unlike the
    /// all-objects gate, this attributes a change to one module and stays
    /// sticky per object (a watch's coverage ended at the change, whatever
    /// re-proof follows). Success advances that object's `last_ok_ns`; detection latches
    /// sticky per-object evidence (and the global flag, so changed-byte
    /// refusal keeps precedence whatever checked first).
    /// False also while the file is read again.
    pub fn check_object_unchanged(&self, id: PinnedObjectId) -> Result<bool, String> {
        Ok(self.object_answer(id)? == FileAnswer::Proven)
    }

    /// The same question, told apart: changed, or not known yet.
    pub(crate) fn object_answer(&self, id: PinnedObjectId) -> Result<FileAnswer, String> {
        let entry = self
            .by_id
            .get(&id)
            .ok_or_else(|| format!("object {id:?} is not pinned"))?;
        if entry.changed.get() {
            return Ok(FileAnswer::Changed);
        }
        #[cfg(test)]
        if let Some(fault) = super::pin_check_fault_test::take(id) {
            return Err(format!("{}: {fault}", entry.path));
        }
        self.answer_now(entry)
    }

    /// The `pinned_object_changed` uncertainty bracket for one object, when a
    /// per-object (or global) check saw it change (R2-D1-8). `None` when
    /// unchanged — or when the clock never yielded the bounds, in which case
    /// the end is still disclosed, only its instants are not.
    pub fn change_bracket(&self, id: PinnedObjectId) -> Option<crate::render::PrearmObjectChange> {
        let entry = self.by_id.get(&id)?;
        if !entry.changed.get() {
            return None;
        }
        Some(crate::render::PrearmObjectChange {
            last_ok_ns: entry.last_ok_ns.get()?,
            detected_ns: entry.detected_ns.get()?,
            previous_ino: entry.pin.parts().0,
        })
    }

    pub(super) fn insert_entry(
        &mut self,
        entry: Entry,
        skipped: &mut Vec<Skipped>,
    ) -> Option<PinnedObjectId> {
        let incoming_scan_only = entry.raw.mount_namespace.is_some();
        self.insert_entry_with_aliases(entry, incoming_scan_only, skipped)
    }

    pub(super) fn insert_entry_with_aliases(
        &mut self,
        entry: Entry,
        incoming_scan_only: bool,
        skipped: &mut Vec<Skipped>,
    ) -> Option<PinnedObjectId> {
        self.bump_copy_version();
        let key = entry.raw.key;
        if self.rejected_keys.contains(&key) {
            // A carried rejection refuses plains, but a witness-proven
            // pre observation stands on its own file: file it. The key
            // stays rejected, so no plain ever pairs under it.
            if !entry.pre_copy_up {
                self.ambiguous_keys.insert(key);
                return None;
            }
        }
        let same_key: Vec<PinnedObjectId> = self
            .by_id
            .iter()
            .filter_map(|(id, known)| (known.raw.key == key).then_some(*id))
            .collect();
        if let Some(id) = same_key
            .iter()
            .copied()
            .find(|id| ordinary_identity_equal(&self.by_id[id], &entry))
        {
            if entry.collapsed
                && let Some(kept) = self.by_id.get_mut(&id)
            {
                kept.collapsed = true;
            }
            // The dropped entry's pin-time maps rendering survives on the
            // kept entry when both describe one mount: the kernel renders
            // one file in one mount one way, so the proof stays true for
            // the kept fd, and the split re-filing reads it there. Gated
            // on the full mapping — never across the same-open-file arm's
            // mount-namespace escape, and never into the overlay heuristic
            // below, which proves no physical identity.
            if let Some(kept) = self.by_id.get_mut(&id)
                && kept.mapping == entry.mapping
                && kept.probed_maps_key.is_none()
            {
                kept.probed_maps_key = entry.probed_maps_key;
            }
            if entry.pre_copy_up
                && let Some(kept) = self.by_id.get_mut(&id)
            {
                // Same file, proven pre: the proof survives the merge.
                kept.pre_copy_up = true;
            }
            self.raw_to_id.insert(entry.raw, id);
            return Some(id);
        }
        // Pre-6.8 overlay split join, absorb-time twin of the split
        // refiles: the kept pre-arm or manifest entry's pin-time probe proved
        // its exact held fd renders at the incoming scan pin's maps key
        // for the same file, so the scan merges into the kept object
        // instead of minting a second one. A late second object re-keys
        // the provider mid-run and retires every attached slot (~1 s
        // probe outage on run-tree learned shapes). Exactly one proved
        // match merges; ambiguity or identity mismatch falls through to
        // the split behavior below (fail closed, as today).
        if same_key.is_empty() && incoming_scan_only {
            let matches: Vec<PinnedObjectId> = self
                .by_id
                .iter()
                .filter_map(|(id, known)| {
                    (known.raw.mount_namespace.is_none()
                        && known.probed_maps_key.as_ref() == Some(&key)
                        && ordinary_identity_equal(known, &entry))
                    .then_some(*id)
                })
                .collect();
            if let [id] = matches[..]
                && !self
                    .raw_to_id
                    .get(&entry.raw)
                    .is_some_and(|owner| *owner != id)
            {
                if entry.collapsed
                    && let Some(kept) = self.by_id.get_mut(&id)
                {
                    kept.collapsed = true;
                }
                if entry.pre_copy_up
                    && let Some(kept) = self.by_id.get_mut(&id)
                {
                    kept.pre_copy_up = true;
                }
                // Re-key the kept entry onto the incoming scan raw
                // (maps-canonical, as the split refile leaves it):
                // retargeting and merges read the entry, while the fd raw
                // stays as the sole resolution alias of its input. No synthetic
                // raw is minted: a second pre-arm or manifest raw per path
                // would make the refile refuse its repair (two aliases)
                // and would let a later divergent scan nuke the merged
                // object instead of refusing only the newcomer.
                if let Some(kept) = self.by_id.get_mut(&id) {
                    kept.raw = entry.raw.clone();
                }
                self.raw_to_id.insert(entry.raw, id);
                return Some(id);
            }
        }
        // A witness-proven copy-up pair files two objects under one maps
        // key: the plain observation and the pre-copy-up observation
        // whose raw matches except for the proof marker (same mount
        // namespace, key and merge path — the same observation locus).
        // The proof, not the key, routes the pair: pairing is
        // order-free. A divergent third identity is refused without
        // disturbing the proven side; a third that clones a member's
        // digest with a different file fails the key closed, and the
        // proven pre side survives that rejection.
        let paired: Vec<PinnedObjectId> = same_key
            .iter()
            .copied()
            .filter(|id| {
                let known = &self.by_id[id];
                known.raw.mount_namespace == entry.raw.mount_namespace
                    && known.raw.path == entry.raw.path
                    && known.raw.prearm == entry.raw.prearm
            })
            .collect();
        if paired.len() == 1 && self.by_id[&paired[0]].pre_copy_up != entry.pre_copy_up {
            let id = PinnedObjectId(self.next_id);
            self.next_id = self
                .next_id
                .checked_add(1)
                .expect("capture object id overflow");
            self.raw_to_id.insert(entry.raw.clone(), id);
            self.by_id.insert(id, entry);
            self.bump_revision();
            return Some(id);
        }
        // Order-freedom extends to the meeting order. Two hashed
        // same-locus plains naming different kernel files with
        // different digests are version skew (an unproven alias, a
        // rebound path): the newcomer is refused and the first stays,
        // so a divergent plain never nukes the key before the proof
        // arrives. The kept file's own fd and digest stay
        // self-consistent, so its counts keep meaning its bytes. The
        // same file re-pinned with a different digest is a rewrite
        // under a held observation instead — the kept digest no
        // longer matches the file — and stays a group rejection
        // below, like same-digest divergence (the btrfs/forgery
        // shape) and unhashed sides. And a plain third that clones a
        // pair member's digest with a different file is a forgery,
        // not skew: the key fails closed (proven pres survive the
        // rejection) instead of keeping a poisoned pair.
        if !paired.is_empty() {
            let all_plain =
                !entry.pre_copy_up && paired.iter().all(|id| !self.by_id[id].pre_copy_up);
            if all_plain {
                let newcomer_hashed = !entry.sha256.is_empty();
                let kept_hashed_skew = paired.iter().any(|id| {
                    let known = &self.by_id[id];
                    !known.sha256.is_empty()
                        && known.sha256 != entry.sha256
                        && !same_kernel_file(&known.file, &entry.file)
                });
                if newcomer_hashed && kept_hashed_skew {
                    skipped.push(Skipped {
                        subject: entry.path.clone(),
                        reason: "this maps key already names a hashed observation with a different digest; the divergent observation was not pinned"
                            .into(),
                    });
                    return None;
                }
            } else if paired.len() >= 2
                && !entry.pre_copy_up
                && paired.iter().any(|id| {
                    let known = &self.by_id[id];
                    !known.sha256.is_empty() && known.sha256 == entry.sha256
                })
            {
                // Forgery: two proven entries contradict under one key.
                // The only rejection that marks a proven collision.
                self.reject_key(key);
                self.proven_collision_keys.insert(key);
                return None;
            } else {
                skipped.push(Skipped {
                    subject: entry.path.clone(),
                    reason: if paired.len() >= 2 {
                        "this maps key already names a witness-proven copy-up pair; the divergent observation was not pinned"
                    } else {
                        "this maps key already names a witness-proven pre-copy-up file; the divergent lower observation was not pinned"
                    }
                    .into(),
                });
                return None;
            }
        }
        if incoming_scan_only
            && let Some(id) = same_key.iter().copied().find(|id| {
                self.aliases_are_scan_only(*id) && overlay_identity_equal(&self.by_id[id], &entry)
            })
        {
            skipped.push(overlay_uncertainty(&entry, &self.by_id[&id]));
            self.overlay_uncertain = true;
            if let Some(kept) = self.by_id.get_mut(&id) {
                kept.collapsed = true;
            }
            self.raw_to_id.insert(entry.raw, id);
            return Some(id);
        }
        if !same_key.is_empty() {
            let rewritten =
                matches!(same_key[..], [kept] if self.by_id[&kept].was_rewritten_as(&entry));
            if let Some(id) =
                self.rotate_same_file_generation(key, &same_key, entry, incoming_scan_only)
            {
                return Some(id);
            }
            // Group rejection: two proven entries contradict under one
            // key. The only rejection that marks a proven collision.
            self.reject_key(key);
            self.proven_collision_keys.insert(key);
            if rewritten {
                self.rewritten.insert(key, same_key.into_iter().collect());
            }
            return None;
        }
        let id = PinnedObjectId(self.next_id);
        self.next_id = self
            .next_id
            .checked_add(1)
            .expect("capture object id overflow");
        self.raw_to_id.insert(entry.raw.clone(), id);
        self.by_id.insert(id, entry);
        self.bump_revision();
        Some(id)
    }

    pub(super) fn aliases_are_scan_only(&self, id: PinnedObjectId) -> bool {
        let mut aliases = self
            .raw_to_id
            .iter()
            .filter_map(|(raw, observed)| (*observed == id).then_some(raw));
        aliases
            .next()
            .is_some_and(|raw| raw.mount_namespace.is_some())
            && aliases.all(|raw| raw.mount_namespace.is_some())
    }

    /// Whether a witness-proven pre-copy-up observation is kept under
    /// `key`: a proven side is never nuked by a sibling's pin failure.
    pub(super) fn has_pre_copy_up_for_key(&self, key: ObjectKey) -> bool {
        self.by_id
            .values()
            .any(|entry| entry.raw.key == key && entry.pre_copy_up)
    }

    pub(super) fn reject_key(&mut self, key: ObjectKey) {
        self.bump_revision();
        self.rejected_keys.insert(key);
        if self.evict_key_entries(key) {
            self.ambiguous_keys.insert(key);
        }
    }

    /// Evicts every unproven entry under `key` with full custody (ids,
    /// raws, ownership, claims, proven targets) for rejection (which
    /// then poisons the key). Returns whether anything was evicted. A
    /// witness-proven pre-copy-up observation stands on its own file:
    /// a carried rejection or a sibling's forgery never nukes it. Only
    /// unproven entries under the key are removed; their raws,
    /// ownership and claims go with them exactly as before, while the
    /// kept pre's raws stay routable.
    pub(super) fn evict_key_entries(&mut self, key: ObjectKey) -> bool {
        let ids: BTreeSet<PinnedObjectId> = self
            .by_id
            .iter()
            .filter_map(|(id, entry)| (entry.raw.key == key && !entry.pre_copy_up).then_some(*id))
            .collect();
        let kept_pre: BTreeSet<PinnedObjectId> = self
            .by_id
            .iter()
            .filter_map(|(id, entry)| (entry.raw.key == key && entry.pre_copy_up).then_some(*id))
            .collect();
        self.by_id.retain(|id, _| !ids.contains(id));
        self.raw_to_id
            .retain(|raw, id| !ids.contains(id) && (raw.key != key || kept_pre.contains(id)));
        for raws in self.raw_ownership.values_mut() {
            raws.retain(|raw| {
                raw.key != key
                    || self
                        .raw_to_id
                        .get(raw)
                        .is_some_and(|id| kept_pre.contains(id))
            });
        }
        self.scrub_proven_targets(ids.iter().copied());
        for claims in self.ownership.values_mut() {
            claims.remove(&ids);
        }
        !ids.is_empty()
    }

    /// Rotate the pin in place when `entry` re-observes the single
    /// observation kept under `key` at a newer generation: same kernel
    /// file, equal hashed bytes, same mount view, an observation path
    /// exactly matching a retained alias spelling, strictly newer
    /// ctime, a live scan on one side. The kept id survives with the
    /// fresh pin and the merged raws, so live views keep routing and
    /// no slot retires; the rotation is recorded. Returns the kept id.
    /// A stale look (same shape, older ctime) merges its raw silently
    /// without rotating. Anything else keeps today's rejection (`None`).
    pub(super) fn rotate_same_file_generation(
        &mut self,
        key: ObjectKey,
        same_key: &[PinnedObjectId],
        entry: Entry,
        incoming_scan_only: bool,
    ) -> Option<PinnedObjectId> {
        // Only a live scan rotates: two point-in-time proofs
        // disagreeing (a second staging — the drain never produces
        // one) fail closed, like today. In-place rotation needs a
        // unique target; several kept identities fail closed too.
        if entry.pre_copy_up || same_key.len() != 1 {
            return None;
        }
        let kept_id = same_key[0];
        // Scan involvement and observation-path compatibility are judged
        // over every raw alias filed under the kept id, not only its
        // representative: a pre-arm proof with a same-generation scan
        // merged onto it is scan-covered, and its scan custody must
        // survive the next staging — including a staging that arrives
        // under the scan's divergent spelling (`/lib` vs `/usr/lib`;
        // the run-learned dedupe allows the divergence, engine.rs).
        // One pass over the raw index, like the same-key scan. The
        // incoming path must exactly match a currently retained
        // spelling; a path matching none still fails closed (a rename),
        // as does a kept id with no filed alias.
        let mut kept_scanned = false;
        let mut path_retained = false;
        for (raw, id) in self.raw_to_id.iter() {
            if *id == kept_id {
                kept_scanned |= raw.mount_namespace.is_some();
                path_retained |= raw.path == entry.raw.path;
                if kept_scanned && path_retained {
                    break;
                }
            }
        }
        if !(incoming_scan_only || kept_scanned) {
            return None;
        }
        // The kept observation must be the same kernel file with the
        // same hashed bytes under the same mount view and a retained
        // observation-path spelling. A rewrite, a distinct file, an
        // unhashed, cross-view or moved-path side, or a proven pre
        // fails closed instead. Neither side may be an overlayfs open:
        // a copy-up keeps the overlay `(dev, ino)`, bytes and path
        // while only ctime moves, and the fd identity cannot tell the
        // lower-backed fd from the upper file, so an overlay ctime
        // step needs the kernel proof.
        let rotation = !entry.overlay
            && self.by_id.get(&kept_id).is_some_and(|kept| {
                !kept.overlay
                    && !kept.pre_copy_up
                    && !kept.sha256.is_empty()
                    && kept.sha256 == entry.sha256
                    && kept.mapping == entry.mapping
                    && kept.fd_dev == entry.fd_dev
                    && path_retained
                    && same_kernel_file(&kept.file, &entry.file)
            });
        if !rotation {
            return None;
        }
        // Recency: only a strictly newer observation rotates the pin.
        // A stale look merges its raw onto the kept entry silently.
        let newer = self
            .by_id
            .get(&kept_id)
            .is_some_and(|kept| kept.pin.parts().2 < entry.pin.parts().2);
        // Both branches carry the incoming proof flags the ordinary
        // merge carries: a collapse stays sticky, and the pin-time maps
        // rendering survives under the same full mapping (checked above).
        if let Some(kept) = self.by_id.get_mut(&kept_id) {
            kept.collapsed |= entry.collapsed;
            if kept.probed_maps_key.is_none() {
                kept.probed_maps_key = entry.probed_maps_key;
            }
        }
        if !newer {
            self.raw_to_id.insert(entry.raw, kept_id);
            return Some(kept_id);
        }
        // Membership is unchanged (same ids), so the revision fence
        // stands still; the copy-version fence bumped at insert entry.
        if let Some(kept) = self.by_id.get_mut(&kept_id) {
            // The other holders of this file follow, unless a change was
            // seen already: what they hold ended there.
            if !kept.takes_second_reading(&entry) {
                kept.proof = entry.proof.clone();
            }
            kept.pin = entry.pin;
            // `last_ok_ns` is the last instant a held-fd check proved the
            // pin, never the absorb time: the incoming observation's own
            // verification instant proved the rotated pin. An object
            // already seen changed keeps its first bracket untouched, so
            // the reported window never starts after the change or after
            // its own end; the live gate still passes on the re-proved pin
            // (`check_unchanged` judges the pins as they are now).
            if !kept.changed.get() {
                kept.last_ok_ns.set(entry.last_ok_ns.get());
            }
        }
        self.raw_to_id.insert(entry.raw, kept_id);
        self.superseded_keys.insert(key);
        Some(kept_id)
    }

    /// Records another member of a group that is already known only as rejected.
    /// The first contradiction establishes fail-closed state; the second
    /// establishes the finite collision-group ambiguity, once per raw key.
    pub(super) fn reject_observation(&mut self, key: ObjectKey) {
        let repeated = self.rejected_keys.contains(&key);
        self.reject_key(key);
        if repeated {
            self.ambiguous_keys.insert(key);
        }
    }

    pub(super) fn publish_ambiguities(&mut self, skipped: &mut Vec<Skipped>) {
        self.bump_copy_version();
        for key in self
            .ambiguous_keys
            .difference(&self.ambiguity_published)
            .copied()
            .collect::<Vec<_>>()
        {
            self.ambiguity_published.insert(key);
            skipped.push(if self.rewritten.contains_key(&key) {
                rewritten_file_skip()
            } else {
                ambiguous_identity_skip()
            });
        }
    }
}
