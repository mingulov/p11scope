//! SPDX-License-Identifier: GPL-3.0-or-later
//! SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
//! Calls read from the kernel count for a library file only while that file is
//! proven. The proof is asked after the reading, so it covers every call read.
//!
//! - Proven: the reading goes on as it is.
//! - Being read again: the reading is put back. The next one has the same
//!   absolute counts and more, so nothing is lost and nothing is counted early.
//! - Changed: the counts read before stay with the file. What came later is
//!   told apart as [`CallsAfterChange`].

use super::super::callers::{CallerCountsRead, CallerRowsRead};
use super::*;
use std::result::Result;

/// Calls of one process that came after its library file was last proven to be
/// unchanged: more than `proven`, up to `count`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct CallsAfterChange {
    pub image: ImageIdentity,
    pub object: AttachObjectId,
    pub endpoint: EndpointId,
    pub host_tgid: u32,
    pub proven: u64,
    pub count: u64,
    /// Why the file is not called changed.
    pub unread: Option<Unread>,
}

/// A file that is not proven any more, though nobody saw other bytes in it.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Unread {
    /// The end of the capture did not get it read in time.
    InTime,
    /// Looking at it or reading it failed.
    Failed,
}

/// What one read could not give to a proven file.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub(crate) struct UnprovenFiles {
    /// Some rows wait for a file that is being read again: rows of this
    /// reading, or earlier ones of a sweep that this reading completed.
    pub waiting: bool,
    /// Of the batch's changed objects, those that nobody saw changed.
    pub unread: Vec<(AttachObjectId, Unread)>,
    pub after_change: Vec<CallsAfterChange>,
}

/// Each file with its answer.
type Answers = BTreeMap<u32, FileAnswer>;

/// What a reading asks about the held files.
#[derive(Clone, Copy)]
pub(super) struct HeldFiles<'a> {
    /// The answers for some files, each asked at least once; those that are
    /// being read again share the time until the instant.
    pub answers: &'a dyn Fn(&BTreeSet<u32>, Instant) -> Answers,
    /// Whether two are one file of the kernel, whatever its bytes.
    pub same_file: &'a dyn Fn(AttachObjectId, AttachObjectId) -> bool,
}

/// How long a reading waits for its files.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum FilePatience {
    /// A pass follows, which asks again.
    PassFollows,
    /// No pass follows: the wait ends for good after a limited time.
    Last,
    /// The user does not want to wait any longer.
    Over,
}

/// The held files' answers.
pub(super) fn file_answers(
    state: &InventoryState,
    objects: &BTreeSet<u32>,
    until: Instant,
) -> Answers {
    let objects = objects.iter().copied().map(PinnedObjectId);
    let answers = state.file_answers(objects, until);
    let answer = |(object, answer): (PinnedObjectId, Result<_, _>)| {
        (object.0, answer.unwrap_or(FileAnswer::Unreadable))
    };
    answers.into_iter().map(answer).collect()
}

impl CaptureBook {
    /// Takes what is not of a proven file out of a reading. The files wait
    /// together, long enough for one of usual size: a library that is touched
    /// more often than there are readings is proven all the same.
    /// `whole_round` when this reading alone went over all counts and rows.
    pub(super) fn keep_proven(
        &mut self,
        batch: &mut WitnessBatch,
        rows: &mut CallerRowsRead,
        counts: &mut CallerCountsRead,
        patience: FilePatience,
        whole_round: bool,
        files: HeldFiles<'_>,
    ) {
        let asked = crate::clock::now();
        // Once changed is changed, whatever is asked or answered later.
        let changed: BTreeSet<u32> = self.changed_objects.iter().map(|one| one.index()).collect();
        let objects: BTreeSet<u32> = rows
            .rows
            .iter()
            .map(|(key, _)| key.object_id)
            .chain(counts.updates.iter().map(|(key, _, _)| key.object_id))
            .filter(|object| !changed.contains(object))
            .collect();
        let until = match patience {
            FilePatience::Over => asked,
            FilePatience::PassFollows | FilePatience::Last => asked + SOON,
        };
        let until = self.last_reading_until.map_or(until, |end| end.min(until));
        let answers = (files.answers)(&objects, until);
        let waiting = answers.values().any(|one| *one == FileAnswer::Reading);
        let out_of_time = waiting
            && match patience {
                FilePatience::PassFollows => false,
                FilePatience::Last => self.last_reading_is_over(asked),
                FilePatience::Over => true,
            };
        // `None` for a file whose calls are not those of the proven bytes.
        let answer_of = |object: u32| match answers.get(&object) {
            Some(FileAnswer::Proven) => Some(FileAnswer::Proven),
            Some(FileAnswer::Reading) if !out_of_time => Some(FileAnswer::Reading),
            _ => None,
        };
        let mut later = Vec::new();
        for (key, value) in std::mem::take(&mut rows.rows) {
            match answer_of(key.object_id) {
                Some(FileAnswer::Proven) => rows.rows.push((key, value)),
                Some(_) => {
                    self.cursor.put_back_row(&key, rows.sweep_completed);
                    rows.sweep_gaps |= rows.sweep_completed;
                    batch.files.waiting = true;
                }
                None => later.push((key, value, 0)),
            }
        }
        for (key, value, before) in std::mem::take(&mut counts.updates) {
            match answer_of(key.object_id) {
                Some(FileAnswer::Proven) => counts.updates.push((key, value, before)),
                Some(_) => {
                    let completed = counts.sweep_completed;
                    self.cursor.put_back_count(&key, before, completed);
                    batch.files.waiting = true;
                }
                None => later.push((key, value, before)),
            }
        }
        batch.files.waiting |= self
            .cursor
            .completed_with_put_back(rows.sweep_completed, counts.sweep_completed);
        for (key, value, proven) in later {
            let Some(object) = self.published.get(&value.witness_endpoint).copied() else {
                continue;
            };
            let unread = match answers.get(&key.object_id) {
                Some(FileAnswer::Reading) => Some(Unread::InTime),
                Some(FileAnswer::Unreadable) => Some(Unread::Failed),
                _ => None,
            };
            self.note_unproven(batch, object, unread);
            let replaced = self.replaced.get(&object);
            if replaced.is_some_and(|last| self.cursor.refresh_sweeps_completed() > *last) {
                continue;
            }
            batch.files.after_change.push(CallsAfterChange {
                image: key.image,
                object,
                endpoint: EndpointId(value.witness_endpoint),
                host_tgid: value.host_tgid,
                proven,
                count: value.saturated_entry_count(),
                unread: self.unread_objects.get(&object).copied(),
            });
        }
        if !batch.changed_objects.is_empty() {
            // Where this reading told all calls until now, it was the round
            // for which the old hooks are still to be heard.
            let rounds = self.cursor.refresh_sweeps_completed();
            let last = if whole_round { rounds } else { rounds + 1 };
            self.silence_replaced(last, files.same_file);
        }
    }

    /// The file is not proven any more, for good. Told in the batch that finds
    /// it; `unread` when nobody saw other bytes in it.
    pub(super) fn note_unproven(
        &mut self,
        batch: &mut WitnessBatch,
        object: AttachObjectId,
        unread: Option<Unread>,
    ) {
        if self.changed_objects.insert(object) {
            batch.changed_objects.push(object);
            if let Some(unread) = unread {
                self.unread_objects.insert(object, unread);
                batch.files.unread.push((object, unread));
            }
        }
    }

    /// A file waits since `began`. Whether the time for all last readings
    /// together has ended; it begins with the first file that waits.
    fn last_reading_is_over(&mut self, began: Instant) -> bool {
        let until = *self
            .last_reading_until
            .get_or_insert(began + LAST_READING_TIME);
        crate::clock::now() >= until
    }

    /// Keeps which hooks are still to be set. New ones can be the hooks of a
    /// file that was found changed before.
    pub(super) fn note_replaced(
        &mut self,
        receipt: &ExtendReceipt,
        same_file: impl Fn(AttachObjectId, AttachObjectId) -> bool,
    ) {
        for endpoint in &receipt.deferred.endpoints {
            self.deferred.insert(endpoint.id, endpoint.object);
        }
        let attached = receipt.attached.iter().map(|one| &one.id);
        let failed = receipt.failed.iter().map(|one| &one.id);
        let mut settled = false;
        for id in attached.chain(failed).chain(&receipt.known) {
            self.deferred.remove(id);
            settled = true;
        }
        if settled {
            let last = self.cursor.refresh_sweeps_completed() + 1;
            self.silence_replaced(last, &same_file);
        }
    }

    /// Hooks in the new bytes of a changed file count its calls. The hooks for
    /// its old bytes count the same calls and are heard until the round `last`,
    /// for the calls made before the new hooks. The new hooks can come before
    /// the change is noticed or after it, so this is decided at both times. A
    /// function whose new hook is still to be set is counted by the old one
    /// alone: nothing is decided while a hook of the new bytes is deferred.
    fn silence_replaced(
        &mut self,
        last: u64,
        same_file: &dyn Fn(AttachObjectId, AttachObjectId) -> bool,
    ) {
        let heard = |object: &&AttachObjectId| !self.replaced.contains_key(object);
        let heard: Vec<_> = self.changed_objects.iter().filter(heard).copied().collect();
        if heard.is_empty() {
            return;
        }
        let mut hooked: BTreeSet<_> = self
            .published
            .iter()
            .filter(|(endpoint, _)| self.attached.contains(endpoint))
            .map(|(_, object)| *object)
            .collect();
        for object in self.deferred.values() {
            hooked.remove(object);
        }
        for old in heard {
            // Numbers are given in order, so the newer bytes have a higher one.
            if hooked.iter().any(|new| *new > old && same_file(old, *new)) {
                self.replaced.insert(old, last);
            }
        }
    }
}
