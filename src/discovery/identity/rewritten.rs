//! SPDX-License-Identifier: GPL-3.0-or-later
//! SPDX-FileCopyrightText: 2026 Denis Mingulov
//! A provider file whose bytes changed under its open pin. The key is refused
//! like every other collision; that it is one file, and not two that share a
//! device and inode, is what lets the engine read it again later.

use super::*;

/// The gap row of a rewritten file. It names no path.
pub(super) fn rewritten_file_skip() -> Skipped {
    Skipped {
        subject: crate::render::REWRITTEN_FILE_SUBJECT.into(),
        reason: crate::render::REWRITTEN_FILE_REASON.into(),
    }
}

impl Entry {
    /// Whether `newer` pins this very file after a rewrite. The file held open
    /// here cannot give its inode away, and both handles must show one state
    /// now. On an overlay a change makes another file of it. That nobody can say
    /// whether both are one file is no reason to refuse it: this only lets the
    /// file in again, and the scan after it proves what is hooked.
    pub(in crate::discovery) fn was_rewritten_as(&self, newer: &Self) -> bool {
        let read = |entry: &Self| !entry.pre_copy_up && !entry.sha256.is_empty();
        let one_place = if self.overlay || newer.overlay {
            self.mapping == newer.mapping
        } else {
            self.sameness(newer) != Sameness::Different
        };
        read(self)
            && read(newer)
            && self.fd_dev == newer.fd_dev
            && self.sha256 != newer.sha256
            && one_place
            // The file may be written right now: read both a few times.
            && (0..3).any(|_| {
                matches!(
                    (pin_of(&self.file), pin_of(&newer.file)),
                    // One of the two bytes is not there any more.
                    (Ok(held), Ok(read)) if held == read
                        && (held != self.pin || held != newer.pin)
                )
            })
    }
}

impl PinnedObjects {
    /// The refused keys that are one file with new bytes, each with the
    /// objects its old bytes were pinned as.
    pub(crate) fn rewritten(&self) -> &BTreeMap<ObjectKey, BTreeSet<PinnedObjectId>> {
        &self.rewritten
    }

    /// `rewritten` was proved by a candidate that was not committed. A key
    /// that is known here as two files stays that.
    pub(crate) fn note_rewritten(&mut self, rewritten: impl IntoIterator<Item = ObjectKey>) {
        for key in rewritten {
            if self.proven_collision_keys.contains(&key) && !self.rewritten.contains_key(&key) {
                continue;
            }
            let objects = self.objects_under(key);
            self.rewritten.entry(key).or_default().extend(objects);
        }
    }

    /// Takes over what another set proved about its refused keys, before its
    /// entries come in. One side that saw two different files outweighs the
    /// other. Object ids of the other set mean nothing here.
    pub(super) fn absorb_rewritten(&mut self, other: &Self) {
        for key in &other.proven_collision_keys {
            if !other.rewritten.contains_key(key) {
                self.rewritten.remove(key);
            } else {
                self.note_rewritten([*key]);
            }
        }
    }

    /// The keys under which a changed copy waits for a second look.
    pub(crate) fn take_waiting_copies(&mut self) -> BTreeSet<ObjectKey> {
        std::mem::take(&mut self.waiting_copies)
    }

    /// Nothing is read again: the keys stay refused.
    pub(crate) fn leave_rewritten(&mut self) {
        self.rewritten.clear();
    }

    pub(crate) fn refused_count(&self) -> usize {
        self.rejected_keys.len()
    }

    /// The objects filed under `key`.
    pub(crate) fn objects_under(&self, key: ObjectKey) -> BTreeSet<PinnedObjectId> {
        self.raw_to_id
            .iter()
            .filter_map(|(raw, id)| (raw.key == key).then_some(*id))
            .collect()
    }

    /// Ends the refusal of a rewritten file: the next scan pins it as a file
    /// seen for the first time. Nothing under the old pin comes back.
    pub(crate) fn admit_rewritten(&mut self, key: ObjectKey) {
        self.bump_revision();
        self.bump_copy_version();
        self.rejected_keys.remove(&key);
        self.proven_collision_keys.remove(&key);
        self.ambiguous_keys.remove(&key);
        self.ambiguity_published.remove(&key);
        self.rewritten.remove(&key);
        self.refused_keys.retain(|(_, refused)| *refused != key);
    }
}
