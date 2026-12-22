//! SPDX-License-Identifier: GPL-3.0-or-later
//! SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
//! A process that ended while its last calls were still being read.

use super::*;

/// How far the collection of an ended process has come. Its last records
/// can still be in the ring when its end is seen, and the calls they carry
/// settle only after their quantum's tick, so the binding outlives both.
#[derive(Clone, Copy)]
pub(super) enum EndedTask {
    /// The end was seen during this quantum; its last records may still be
    /// in the ring.
    Draining {
        seen_in: crate::semantics_objects::journal::joint_driver::RawQuantumIdentity,
    },
    /// This later quantum emptied the ring, so it holds the last records.
    Settling {
        last: crate::semantics_objects::journal::joint_driver::RawQuantumIdentity,
    },
}

impl SemanticCapture {
    /// Calls joined to an ended process: nothing can scan it again, and
    /// nothing it had mapped can change any more, so what its newest scan
    /// proved is current for them as long as the router still stands by it.
    /// Returns whether the process has ended.
    pub(super) fn renew_ended_task(
        &mut self,
        io: &mut impl CaptureIo,
        (image, endpoint, slot, pid): (ImageIdentity, Endpoint, u32, u32),
        birth_cut: Option<&(
            JournalBirthCut,
            crate::semantics_objects::journal::joint_driver::RawQuantumIdentity,
        )>,
        report: &mut TickReport,
    ) -> bool {
        let Some(binding) = self.bindings.get(&image.task_cookie) else {
            return false;
        };
        if binding.domain != self.router.domain()
            || !binding.current
            || binding.image != image
            || binding.pin.pid() != pid
            || !binding.pin.original_ended()
        {
            return false;
        }
        let pin = binding.pin.clone();
        let Some(deadline) = io.now().checked_add(self.limits.pending_for) else {
            self.exhaust(report);
            return true;
        };
        let Some(watched) = io
            .retained_attachment(slot)
            .ok()
            .filter(|watched| watched.check_unchanged() == Ok(true))
        else {
            return true;
        };
        let Some((epochs, fence, ids)) = self.router.standing_partition(image, endpoint.file_slot)
        else {
            return true;
        };
        let birth = birth_cut
            .filter(|(_, quantum)| {
                self.router
                    .note_birth_offer(image, endpoint.file_slot, *quantum)
            })
            .map(|(cut, quantum)| (self.identity, cut.clone(), *quantum));
        if birth.is_some() {
            self.birth_offers_formed = self.birth_offers_formed.saturating_add(1);
        }
        report.current.push(CurrentPartitionReceipt {
            domain: self.router.domain(),
            image,
            pin,
            endpoint,
            attachment_slot: slot,
            watched,
            epochs,
            fence,
            deadline,
            ids,
            birth_retry: birth.is_some(),
            birth,
        });
        true
    }
}
