//! SPDX-License-Identifier: GPL-3.0-or-later
//! SPDX-FileCopyrightText: 2026 Denis Mingulov
//! split-from: src/discovery/identity.rs

use super::*;
use std::time::Duration;

impl PinnedObjects {
    pub fn summary(&self, id: PinnedObjectId) -> Option<PinnedSummary<'_>> {
        Some(Self::summary_of(id, self.by_id.get(&id)?))
    }

    /// What one pinned object shows of itself.
    pub(super) fn summary_of(id: PinnedObjectId, entry: &Entry) -> PinnedSummary<'_> {
        PinnedSummary {
            id,
            identity: KernelFileIdentity::of(entry.known_as()),
            key: entry.raw.key,
            path: &entry.path,
            sha256: &entry.sha256,
            build_id: entry.build_id.as_deref(),
            identity_source: "mountinfo",
            note: entry
                .probed_maps_unproven
                .then_some(PROBED_MAPS_UNPROVEN_NOTE),
            pre_copy_up: entry.pre_copy_up,
        }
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
        // All of them: a file that is changed for good hides no later change
        // of another one. They share the time for reading.
        let began = crate::clock::now();
        let mut all = true;
        for entry in self.by_id.values() {
            let left = STEP_TIME.saturating_sub(crate::clock::elapsed(&began));
            if self.answer_now(entry, left)? != FileAnswer::Proven {
                all = false;
                self.look_at_bytes(entry, left);
            }
        }
        Ok(all)
    }

    /// Goes on reading a file that only its metadata calls changed. What it
    /// says is for [`Self::hooks_in_doubt`].
    fn look_at_bytes(&self, entry: &Entry, time: Duration) {
        if entry.changed.get() {
            let _ = entry.ask_bytes(time);
        }
    }

    /// Asks the file's own proof and keeps what it says as evidence. Clock
    /// reads bracket the question: last-ok can only understate the proven-ok
    /// instant, detection can only overstate the change.
    fn answer_now(&self, entry: &Entry, time: Duration) -> Result<FileAnswer, String> {
        let before = crate::attach::monotonic_ns();
        let answer = entry
            .ask_for(time)
            .map_err(|error| format!("{}: {error}", entry.path))?;
        match answer {
            FileAnswer::Proven if !entry.changed.get() => entry.last_ok_ns.set(before),
            FileAnswer::Proven | FileAnswer::Reading => {}
            FileAnswer::Changed => self.note_changed(entry),
            FileAnswer::Unreadable => self.note_check_failed(),
        }
        Ok(answer)
    }

    pub(super) fn note_changed(&self, entry: &Entry) {
        if !entry.changed.get() {
            entry.changed.set(true);
            entry.detected_ns.set(crate::attach::monotonic_ns());
        }
        self.changed.set(true);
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
            let entry = &self.by_id[&id];
            match entry.ask_for(time)? {
                // Reading its bytes may say that the hooks are still right.
                FileAnswer::Changed if entry.ask_bytes(time)? == FileAnswer::Reading => {
                    Ok(FileAnswer::Reading)
                }
                answer => Ok(answer),
            }
        });
        if answers.values().any(|one| *one == Ok(FileAnswer::Reading)) {
            self.changed.set(true);
        }
        self.check_unchanged()
    }

    /// [`Self::check_unchanged`] for hooks that are to be set now. A file that
    /// was only deleted, renamed or touched has the same bytes, but that shows
    /// only after it was read again; one of usual size gets the time for it.
    pub(crate) fn check_unchanged_soon(&self) -> Result<bool, String> {
        // The answers are kept by the files' own proofs.
        let ids = self.by_id.keys().copied();
        answers_by(ids, crate::clock::now() + SOON, |id, time| {
            self.by_id[&id].ask_for(time)
        });
        self.check_unchanged()
    }

    /// The answer for every object, all asked side by side until `deadline`.
    pub(crate) fn answers_until(
        &self,
        deadline: std::time::Instant,
        stopped: &dyn Fn() -> bool,
    ) -> BTreeMap<PinnedObjectId, Result<FileAnswer, String>> {
        let ids = self.by_id.keys().copied();
        answers_unless(ids, deadline, stopped, |id, time| {
            self.by_id[&id].ask_for(time)
        })
    }

    /// The metadata of every opened file as it is now. A difference between two
    /// looks says that a file was touched meanwhile, nothing about its bytes.
    pub(crate) fn metadata_now(&self) -> BTreeMap<PinnedObjectId, Option<Pin>> {
        let ids = self.by_id.iter();
        ids.map(|(id, entry)| (*id, pin_of(&entry.file).ok()))
            .collect()
    }

    /// Those of `ids` that [`Self::check_unchanged`] would refuse now.
    pub(crate) fn changed_among(
        &self,
        ids: impl IntoIterator<Item = PinnedObjectId>,
    ) -> Result<BTreeSet<PinnedObjectId>, String> {
        let mut changed = BTreeSet::new();
        for id in ids {
            if let Some(entry) = self.by_id.get(&id)
                && self.answer_now(entry, STEP_TIME)? != FileAnswer::Proven
            {
                changed.insert(id);
            }
        }
        Ok(changed)
    }

    /// The files, among the objects that `hooked` names, whose hooks may be in
    /// other bytes, with what is known: [`FileAnswer::Changed`] when the bytes
    /// are others, else that nobody has read them yet or can. Reads no bytes
    /// itself; the regular check does.
    pub(crate) fn hooks_in_doubt(
        &self,
        hooked: impl Fn(PinnedObjectId) -> bool,
    ) -> BTreeMap<ObjectKey, FileAnswer> {
        if !self.changed.get() {
            return BTreeMap::new();
        }
        let mut doubted = BTreeMap::new();
        for (id, entry) in &self.by_id {
            if !hooked(*id) {
                continue;
            }
            let answer = entry.answer_for_hooks(Duration::ZERO);
            if answer != FileAnswer::Proven {
                doubted.insert(entry.raw.key, answer);
            }
        }
        doubted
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
        self.answer_now(entry, STEP_TIME)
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
        // A witness-proven file below a copy stands on its own: it is filed also
        // where the key was refused, and no plain file ever joins it there.
        let forged = self.rejected_keys.contains(&key) && !entry.pre_copy_up;
        let held = self.held_under(key, &entry, incoming_scan_only);
        let facts = PassFacts {
            forged,
            one_name: !self.can_give_up(&entry.raw),
        };
        let mut written = None;
        let is_being_written = || {
            written = entry.is_being_written();
            written.is_some()
        };
        let choice = choose(&held, facts, is_being_written);
        match choice {
            FileChoice::Known(id) => {
                self.join(id, entry);
                return Some(id);
            }
            FileChoice::New | FileChoice::Beside(_) => return Some(self.file_new(entry)),
            FileChoice::LookAgain(LookFor::Users) => {
                self.waiting_copies.insert(key);
                skipped.push(Skipped {
                    subject: crate::render::REWRITTEN_FILE_SUBJECT.into(),
                    reason: LookFor::Users.meanwhile().text().into(),
                });
            }
            FileChoice::LookAgain(LookFor::Proof) => {
                self.waiting_copies.insert(key);
                skipped.push(Skipped {
                    subject: entry.path.clone(),
                    reason: LookFor::Proof.meanwhile().text().into(),
                });
            }
            FileChoice::LookAgain(LookFor::Writer) => {
                self.waiting_copies.insert(key);
                self.open_for_writing
                    .extend(written.map(|file| (key, file)));
                skipped.push(Skipped {
                    subject: entry.path.clone(),
                    reason: LookFor::Writer.meanwhile().text().into(),
                });
            }
            // The hooks of the old bytes have to leave first; then the file is
            // read again.
            FileChoice::NewBytes(_) | FileChoice::LookAgain(LookFor::Bytes) => {
                self.refuse_collision(key);
                let files = held.iter().filter(|it| it.relation.is_one_file());
                self.rewritten.insert(key, files.map(|it| it.id).collect());
                skipped.push(Skipped {
                    subject: entry.path.clone(),
                    reason: LookFor::Bytes.meanwhile().text().into(),
                });
            }
            FileChoice::Refused(FileRefusal::Forged) if forged => {
                self.ambiguous_keys.insert(key);
            }
            FileChoice::Refused(FileRefusal::Forged) => self.refuse_collision(key),
            FileChoice::Refused(refusal) => skipped.push(Skipped {
                subject: entry.path.clone(),
                reason: refusal.text().into(),
            }),
        }
        None
    }

    /// The files held under `key`, and what `seen` is to each.
    fn held_under(
        &mut self,
        key: ObjectKey,
        seen: &Entry,
        scan_only: bool,
    ) -> Vec<FileHeld<PinnedObjectId>> {
        let held = self.related(seen, |known| {
            known.raw.key == key || known.has_standing_name(key)
        });
        if held.is_empty() && scan_only {
            // Before Linux 6.8 maps show an overlay file under another key than
            // the opened file has. The probe at pin time told that one.
            let mut held = self.related(seen, |known| {
                known.raw.mount_namespace.is_none() && known.probed_maps_key == Some(key)
            });
            held.retain(|it| it.relation == Relation::Same);
            let owner = self.raw_to_id.get(&seen.raw);
            if held.len() == 1 && owner.is_none_or(|owner| *owner == held[0].id) {
                return held;
            }
            return Vec::new();
        }
        if held.iter().any(|it| it.relation == Relation::Same) {
            return held;
        }
        // An object that goes on under another name leaves the key to the file
        // that is there now.
        self.yield_changed_name(key);
        let mut held = held;
        held.retain(|it| {
            let known = &self.by_id[&it.id];
            known.raw.key == key || known.has_standing_name(key)
        });
        held
    }

    fn related(
        &self,
        seen: &Entry,
        is_held: impl Fn(&Entry) -> bool,
    ) -> Vec<FileHeld<PinnedObjectId>> {
        let known = self.by_id.iter().filter(|(_, known)| is_held(known));
        known
            .map(|(id, known)| FileHeld {
                id: *id,
                relation: Relation::between(known, seen),
                // Its key, or a name that still leads to it.
                found_by: FoundBy::Number,
                // One that was written over is not held any more. Somebody can
                // have opened it for writing and written nothing.
                hooks: if known.names.have_no_hooks() {
                    Hooks::Stopped
                } else {
                    Hooks::Count
                },
            })
            .collect()
    }

    fn file_new(&mut self, entry: Entry) -> PinnedObjectId {
        let id = PinnedObjectId(self.next_id);
        self.next_id = self
            .next_id
            .checked_add(1)
            .expect("capture object id overflow");
        self.raw_to_id.insert(entry.raw.clone(), id);
        self.by_id.insert(id, entry);
        self.bump_revision();
        id
    }

    /// Files another observation of the object `id`: the same file with the same
    /// bytes.
    fn join(&mut self, id: PinnedObjectId, entry: Entry) {
        let Some(kept) = self.by_id.get_mut(&id) else {
            return;
        };
        let key = entry.raw.key;
        // How maps show the file is true for the kept fd as well where both were
        // opened in one mount.
        if kept.mapping == entry.mapping && kept.probed_maps_key.is_none() {
            kept.probed_maps_key = entry.probed_maps_key;
        }
        let by_probe = kept.raw.key != key && !kept.has_standing_name(key);
        if entry.pre_copy_up && (kept.raw.key == key || by_probe) {
            kept.pre_copy_up = true;
        }
        if by_probe {
            // The key that maps show takes over; the one of the fd stays as a
            // name of its input.
            kept.raw = entry.raw.clone();
        }
        // The file has new times, and the same bytes were read under them.
        let later = kept.readable_again()
            && entry.readable_again()
            && kept.fd_dev == entry.fd_dev
            && kept.pin.parts().2 < entry.pin.parts().2;
        if later {
            // The other holders of this file follow, unless a change was
            // seen already: what they hold ended there.
            if !kept.takes_second_reading(&entry) {
                kept.proof = entry.proof.clone();
            }
            kept.pin = entry.pin;
            // The last instant a held-fd check proved the pin, never the time of
            // this call. An object already seen changed keeps its first bracket.
            if !kept.changed.get() {
                kept.last_ok_ns.set(entry.last_ok_ns.get());
            }
            self.superseded_keys.insert(key);
        }
        if entry.has_names() {
            self.by_id[&id].take_names(&entry);
        }
        self.raw_to_id.insert(entry.raw, id);
    }

    /// Two files contradict each other under `key`: nobody can say any more which
    /// one a program has.
    fn refuse_collision(&mut self, key: ObjectKey) {
        self.reject_key(key);
        self.proven_collision_keys.insert(key);
    }

    /// Whether no object is lost when `raw` leads to another file from now on.
    fn can_give_up(&self, raw: &RawObjectInstance) -> bool {
        self.raw_to_id
            .get(raw)
            .is_none_or(|id| self.raw_to_id.values().filter(|it| *it == id).count() > 1)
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
        self.take_name_away(key);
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
