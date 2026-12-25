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

/// How long the end of a capture waits for files that are read again.
const LAST_READING_TIME: std::time::Duration = std::time::Duration::from_secs(2);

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
}

/// What one read could not give to a proven file.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub(crate) struct UnprovenFiles {
    /// Some rows wait for a file that is being read again.
    pub waiting: bool,
    pub after_change: Vec<CallsAfterChange>,
}

/// The answers of one read: each file is asked once.
pub(super) struct FileAnswers<'a> {
    ask: &'a dyn Fn(u32) -> FileAnswer,
    given: BTreeMap<u32, FileAnswer>,
}

impl<'a> FileAnswers<'a> {
    pub(super) fn new(ask: &'a dyn Fn(u32) -> FileAnswer) -> Self {
        Self {
            ask,
            given: BTreeMap::new(),
        }
    }

    fn of(&mut self, object: u32) -> FileAnswer {
        *self
            .given
            .entry(object)
            .or_insert_with(|| (self.ask)(object))
    }
}

/// The held file's answer. At the end of a capture (`until`) the wait is
/// bounded, and a file without an answer by then is not proven.
pub(super) fn file_answer(
    state: &InventoryState,
    until: Option<Instant>,
    object: u32,
) -> FileAnswer {
    match state.file_answer(PinnedObjectId(object), until) {
        Ok(FileAnswer::Reading) if until.is_none() => FileAnswer::Reading,
        Ok(FileAnswer::Proven) => FileAnswer::Proven,
        Ok(FileAnswer::Reading | FileAnswer::Changed) | Err(_) => FileAnswer::Changed,
    }
}

impl CaptureBook {
    /// Takes what is not of a proven file out of a reading.
    pub(super) fn keep_proven(
        &mut self,
        batch: &mut WitnessBatch,
        rows: &mut CallerRowsRead,
        counts: &mut CallerCountsRead,
        answers: &mut FileAnswers<'_>,
    ) {
        // Once changed is changed, whatever is asked or answered later.
        for object in &self.changed_objects {
            answers.given.insert(object.index(), FileAnswer::Changed);
        }
        let mut later = Vec::new();
        for (key, value) in std::mem::take(&mut rows.rows) {
            match answers.of(key.object_id) {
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
            match answers.of(key.object_id) {
                FileAnswer::Proven => counts.updates.push((key, value, before)),
                FileAnswer::Reading => {
                    self.cursor.put_back_count(&key, before);
                    batch.files.waiting = true;
                }
                FileAnswer::Changed => later.push((key, value, before)),
            }
        }
        for (key, value, proven) in later {
            let Some(object) = self.published.get(&value.witness_endpoint).copied() else {
                continue;
            };
            if self.changed_objects.insert(object) {
                batch.changed_objects.push(object);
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
            });
        }
    }

    /// Hooks in the new bytes of a changed file count from now on. The hooks
    /// for its old bytes count the same calls: they are heard for one more
    /// complete round, for the calls made until now.
    pub(super) fn note_replaced(&mut self, state: &InventoryState, receipt: &ExtendReceipt) {
        if self.changed_objects.is_empty() {
            return;
        }
        let round = self.cursor.refresh_sweeps_completed() + 1;
        for new in receipt.attached.iter().map(|attached| attached.object) {
            for &old in &self.changed_objects {
                if old != new
                    && !self.replaced.contains_key(&old)
                    && state.same_file(PinnedObjectId(old.index()), PinnedObjectId(new.index()))
                {
                    self.replaced.insert(old, round);
                }
            }
        }
    }

    pub(super) fn begin_last_readings(&mut self) {
        if self.stopping {
            self.last_reading_until
                .get_or_insert_with(|| crate::clock::now() + LAST_READING_TIME);
        }
    }
}
