//! SPDX-License-Identifier: GPL-3.0-or-later
//! SPDX-FileCopyrightText: 2026 Denis Mingulov
//! Tells the book of unread programs when the stops of `run` do not cover a
//! program: it went on, or could use a file, without all hooks.

use super::*;

impl Engine {
    /// The program goes on although not all it maps has its hooks.
    pub(super) fn note_went_on_unhooked(&mut self, tgid: u32) {
        let now = crate::attach::monotonic_ns().unwrap_or(u64::MAX);
        self.unseen.went_on_unhooked(tgid, now);
    }

    /// These files stop nobody any more, and not all of them have their hooks.
    pub(super) fn note_unhooked_files(&mut self, files: impl IntoIterator<Item = FileId>) {
        self.member_stops.unhooked.extend(files);
        self.unseen
            .hold_fails(crate::attach::monotonic_ns().unwrap_or(u64::MAX));
    }

    /// Looks whether the files that stop nobody have their hooks by now.
    pub(super) fn settle_unhooked_files(&mut self, session: &dyn EngineSession) {
        let files = std::mem::take(&mut self.member_stops.unhooked);
        if files.is_empty() {
            return;
        }
        let missing: BTreeSet<FileId> = (files.into_iter())
            .filter(|file| {
                self.learn.is_queued(file)
                    || self.table_of_file_is_awaited(file, true)
                    || !self.provider_object_attached(file, session)
            })
            .collect();
        if missing.is_empty()
            && !self.member_stops.file_of_fuse
            && !self.member_stops.disabled
            && let Some(now) = crate::attach::monotonic_ns()
        {
            self.unseen.hold_works_again(now);
        }
        self.member_stops.unhooked = missing;
    }
}
