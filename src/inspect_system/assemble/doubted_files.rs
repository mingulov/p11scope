//! SPDX-License-Identifier: GPL-3.0-or-later
//! SPDX-FileCopyrightText: 2026 Denis Mingulov
//! What a pass does not know about a file costs only the programs that use the
//! file. They lose the proof that they were read completely, and with it the
//! answer to whose calls are counted; every other program keeps both.

use super::*;

/// The programs of a pass whose scans cannot be taken for complete.
#[derive(Default)]
pub(super) struct DoubtedPrograms {
    /// The programs that have a file with these bytes, by digest.
    users: BTreeMap<String, BTreeSet<u32>>,
    doubted: BTreeSet<u32>,
}

impl DoubtedPrograms {
    /// Notes the files of a program, before those of all programs are joined.
    pub(super) fn note_files(&mut self, pid: u32, pins: &PinnedObjects) {
        for file in pins.pinned() {
            let users = self.users.entry(file.sha256.to_string()).or_default();
            users.insert(pid);
        }
    }

    /// One of the files of this program was refused.
    pub(super) fn doubt(&mut self, pid: u32) {
        self.doubted.insert(pid);
    }

    /// Nobody knows whether the files with these bytes are one.
    pub(super) fn doubt_files(&mut self, sha256: &str) {
        self.doubted
            .extend(self.users.get(sha256).into_iter().flatten());
    }

    /// The one place that takes the proof from a program.
    pub(super) fn withdraw_scans(self, members: &mut [MemberResult]) {
        for member in members {
            if self.doubted.contains(&member.pid) {
                member.complete_scan = None;
            }
        }
    }
}
