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
    /// Not found changed: the end of the capture did not get it read in time.
    pub unread: bool,
}

/// What one read could not give to a proven file.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub(crate) struct UnprovenFiles {
    /// Some rows wait for a file that is being read again: rows of this
    /// reading, or earlier ones of a sweep that this reading completed.
    pub waiting: bool,
    /// Of the batch's changed objects, those that only were not read in time.
    pub unread: Vec<AttachObjectId>,
    pub after_change: Vec<CallsAfterChange>,
}

/// The answers for some files, each asked at least once; those that are being
/// read again share the time until the instant.
pub(super) type AskFiles<'a> = &'a dyn Fn(&BTreeSet<u32>, Instant) -> BTreeMap<u32, FileAnswer>;

/// The held files' answers. One that cannot be looked at is not proven.
pub(super) fn file_answers(
    state: &InventoryState,
    objects: &BTreeSet<u32>,
    until: Instant,
) -> BTreeMap<u32, FileAnswer> {
    let objects = objects.iter().copied().map(PinnedObjectId);
    let answers = state.file_answers(objects, until);
    let answer = |(object, answer): (PinnedObjectId, Result<_, _>)| {
        (object.0, answer.unwrap_or(FileAnswer::Changed))
    };
    answers.into_iter().map(answer).collect()
}

impl CaptureBook {
    /// Takes what is not of a proven file out of a reading. The files wait
    /// together, long enough for one of usual size: a library that is touched
    /// more often than there are readings is proven all the same. `last` when
    /// no pass follows: then the wait ends for good after a limited time.
    pub(super) fn keep_proven(
        &mut self,
        batch: &mut WitnessBatch,
        rows: &mut CallerRowsRead,
        counts: &mut CallerCountsRead,
        last: bool,
        ask: AskFiles<'_>,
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
        let until = asked + SOON;
        let until = self.last_reading_until.map_or(until, |end| end.min(until));
        let answers = ask(&objects, until);
        let waiting = answers.values().any(|one| *one == FileAnswer::Reading);
        let out_of_time = waiting && last && self.last_reading_is_over(asked);
        let answer_of = |object: u32| match answers.get(&object) {
            Some(FileAnswer::Reading) if out_of_time => FileAnswer::Changed,
            Some(answer) => *answer,
            None => FileAnswer::Changed,
        };
        let mut later = Vec::new();
        for (key, value) in std::mem::take(&mut rows.rows) {
            match answer_of(key.object_id) {
                FileAnswer::Proven => rows.rows.push((key, value)),
                FileAnswer::Reading => {
                    self.cursor.put_back_row(&key, rows.sweep_completed);
                    rows.sweep_gaps |= rows.sweep_completed;
                    batch.files.waiting = true;
                }
                FileAnswer::Changed => later.push((key, value, 0)),
            }
        }
        for (key, value, before) in std::mem::take(&mut counts.updates) {
            match answer_of(key.object_id) {
                FileAnswer::Proven => counts.updates.push((key, value, before)),
                FileAnswer::Reading => {
                    let completed = counts.sweep_completed;
                    self.cursor.put_back_count(&key, before, completed);
                    batch.files.waiting = true;
                }
                FileAnswer::Changed => later.push((key, value, before)),
            }
        }
        batch.files.waiting |= self
            .cursor
            .completed_with_put_back(rows.sweep_completed, counts.sweep_completed);
        for (key, value, proven) in later {
            let Some(object) = self.published.get(&value.witness_endpoint).copied() else {
                continue;
            };
            if self.changed_objects.insert(object) {
                batch.changed_objects.push(object);
                if answers.get(&key.object_id) == Some(&FileAnswer::Reading) {
                    self.unread_objects.insert(object);
                    batch.files.unread.push(object);
                }
            }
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
                unread: self.unread_objects.contains(&object),
            });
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

    /// Hooks in the new bytes of a changed file count from now on. The hooks
    /// for its old bytes count the same calls: they are heard for one more
    /// complete round, for the calls made until now. A function whose new hook
    /// is still to be set is counted by the old one alone, so that round
    /// begins only when no new hook of the file is deferred any more.
    pub(super) fn note_replaced(
        &mut self,
        receipt: &ExtendReceipt,
        same_file: impl Fn(AttachObjectId, AttachObjectId) -> bool,
    ) {
        for endpoint in &receipt.deferred.endpoints {
            self.deferred.insert(endpoint.id, endpoint.object);
        }
        let attached = receipt.attached.iter().map(|one| (one.id, one.object));
        let failed = receipt.failed.iter().map(|one| (one.id, one.object));
        let settled: Vec<_> = attached.chain(failed).collect();
        for id in settled.iter().map(|(id, _)| id).chain(&receipt.known) {
            self.deferred.remove(id);
        }
        if self.changed_objects.is_empty() {
            return;
        }
        let round = self.cursor.refresh_sweeps_completed() + 1;
        let objects: BTreeSet<_> = settled.into_iter().map(|(_, object)| object).collect();
        for new in objects {
            let hooked = |(endpoint, object): (&u32, &AttachObjectId)| {
                *object == new && self.attached.contains(endpoint)
            };
            if self.deferred.values().any(|object| *object == new)
                || !self.published.iter().any(hooked)
            {
                continue;
            }
            for &old in &self.changed_objects {
                if old != new && !self.replaced.contains_key(&old) && same_file(old, new) {
                    self.replaced.insert(old, round);
                }
            }
        }
    }
}
