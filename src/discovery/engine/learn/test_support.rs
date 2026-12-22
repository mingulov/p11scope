//! SPDX-License-Identifier: GPL-3.0-or-later
//! SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
//! Engine test accessors for the learn path.
use super::*;

#[cfg(test)]
impl Engine {
    pub(crate) fn learned_staged_files_for_test(&self) -> u64 {
        self.learn.learned_staged_files
    }

    pub(crate) fn learned_event_loss_for_test(&self) -> u64 {
        self.learn.learned_event_loss
    }

    pub(crate) fn learned_cap_skipped_for_test(&self) -> u64 {
        self.learn.learned_cap_skipped
    }

    pub(crate) fn learned_proof_gaps_for_test(&self) -> u64 {
        self.learn.learned_proof_gaps
    }

    pub(crate) fn learned_frame_owed_for_test(&self) -> bool {
        self.learn.learned_frame_owed
    }

    /// Installs a scripted drain channel: the twins drive production
    /// staging without fanotify privilege.
    pub(crate) fn set_learned_rx_for_test(
        &mut self,
        rx: std::sync::mpsc::Receiver<crate::fanotify::LearnMsg>,
    ) {
        self.learn.learned_rx = Some(rx);
    }
}
