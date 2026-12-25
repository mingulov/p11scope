//! SPDX-License-Identifier: GPL-3.0-or-later
//! SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
//! A process that ended while its last calls were still being read.

use super::*;

use crate::semantics_objects::journal::joint_driver::{RawQuantumIdentity, RingPassage};

/// How far the collection of an ended process has come. Its last records
/// can still be in the ring when its end is seen, and the calls they carry
/// settle only after their quantum's tick, so the binding outlives both.
#[derive(Clone, Copy)]
pub(super) enum EndedTask {
    /// Its last records may still be in the ring. They lie below the ring
    /// position `until`, which is read when the first quantum after the one
    /// that saw the end begins.
    Draining {
        seen_in: RawQuantumIdentity,
        until: Option<usize>,
    },
    /// This quantum read past that position, so it holds the last records.
    Settling { last: RawQuantumIdentity },
}

impl EndedTask {
    pub(super) fn after(self, quantum: RawQuantumIdentity, ring: Option<RingPassage>) -> Self {
        let (Self::Draining { seen_in, until }, Some(ring)) = (self, ring) else {
            return self;
        };
        if seen_in == quantum {
            return self;
        }
        let until = until.unwrap_or(ring.produced_at_start);
        if ring.consumed >= until {
            Self::Settling { last: quantum }
        } else {
            Self::Draining {
                seen_in,
                until: Some(until),
            }
        }
    }

    pub(super) fn settled_before(self, quantum: RawQuantumIdentity) -> bool {
        matches!(self, Self::Settling { last } if last != quantum)
    }
}

impl SemanticCapture {
    /// Release the tasks whose process ended. A plain tick settles its calls
    /// at once and releases at once. A collected tick (`quantum`, and how far
    /// it read the ring) keeps an ended task until its last records were read
    /// and their quantum settled, see [`EndedTask`]. Only a new task that
    /// finds the table full cuts that short, see
    /// [`make_room`](Self::make_room).
    pub(super) fn terminal_tasks(
        &mut self,
        quantum: Option<(RawQuantumIdentity, Option<RingPassage>)>,
        report: &mut TickReport,
    ) {
        if let Some((quantum, ring)) = quantum {
            self.tasks.age_ended(quantum, ring);
            // Twice what can end up here in one tick, so none wait for long.
            let settled = self
                .tasks
                .settled_before(quantum, self.limits.terminal_reads.saturating_mul(2));
            for cookie in settled {
                self.release_task(cookie, report);
            }
        }
        let domain = self.router.domain();
        for cookie in self.tasks.newly_ended(self.limits.terminal_reads, domain) {
            self.note_ended(cookie, quantum.map(|(quantum, _)| quantum), report);
        }
        self.prune_jobs();
    }

    /// The process of this task was seen ended in `quantum`. Without one
    /// (a plain tick) its calls are settled already.
    fn note_ended(
        &mut self,
        cookie: u64,
        quantum: Option<RawQuantumIdentity>,
        report: &mut TickReport,
    ) {
        let Some(seen_in) = quantum else {
            self.release_task(cookie, report);
            return;
        };
        self.tasks.drain_ended(cookie, seen_in);
        // No scan can prove another load of an ended process.
        let resolved = self.router.end_task_scans(cookie);
        self.resolve(resolved, report);
    }

    /// Whether the table has room for one more task. A full one gives up an
    /// ended task, the furthest read first: a process that is gone never
    /// keeps a live one out. Calls of it that are still unread are counted
    /// without a process then.
    pub(super) fn make_room(&mut self, report: &mut TickReport) -> bool {
        if self.tasks.len() < self.limits.bindings {
            return true;
        }
        let known = self.tasks.furthest_read_ended();
        // One look per tick at tasks not yet known to have ended: a crowd of
        // newcomers must not poll every live process again and again.
        let ended = known.or_else(|| {
            let reads = self.tasks.take_room_reads();
            let domain = self.router.domain();
            let mut ended = self.tasks.newly_ended(reads, domain).into_iter();
            let first = ended.next();
            // The look went past the others too: remember them, or their
            // turn comes only after a whole round over the table.
            for cookie in ended {
                self.note_ended(cookie, self.tick_quantum, report);
            }
            first
        });
        if let Some(cookie) = ended {
            self.release_task(cookie, report);
        }
        self.tasks.len() < self.limits.bindings
    }

    /// The process of this task ended, and nothing waits for it any more.
    fn release_task(&mut self, cookie: u64, report: &mut TickReport) {
        let Some(proof) = self.tasks.terminal_proof(cookie) else {
            self.tasks.forget_ended(cookie);
            return;
        };
        if let Some(resolved) = self.router.retire_task(proof) {
            self.invalidate(InvalidationScope::TaskRetired(cookie), report);
            self.resolve(resolved, report);
            self.tasks.remove(cookie); // deadbit committed before pin release
        }
    }

    /// Calls joined to an ended process: nothing can scan it again, and
    /// nothing it had mapped can change any more, so what its newest scan
    /// proved is current for them as long as the router still stands by it.
    /// The same holds for calls made before skipped hooks. Returns whether
    /// one of the two is the case.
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
        let Some(binding) = self.tasks.get(image.task_cookie) else {
            return false;
        };
        if binding.domain != self.router.domain()
            || !binding.current
            || binding.image != image
            || binding.pin.pid() != pid
            || !(self.skipped.ahead()
                || matches!(binding.pin.life(), crate::process::Life::Ended(proof) if proof.by_pidfd()))
        {
            return false;
        }
        let (pin, program) = (binding.pin.clone(), binding.program.clone());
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
            self.tallies.note_birth_formed();
        }
        report.current.push(CurrentPartitionReceipt {
            domain: self.router.domain(),
            image,
            program,
            pin,
            endpoint,
            attachment_slot: slot,
            watched,
            epochs,
            fence,
            ids,
            birth_retry: birth.is_some(),
            birth,
        });
        true
    }
}
