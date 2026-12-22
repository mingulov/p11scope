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
    fn after(self, quantum: RawQuantumIdentity, ring: Option<RingPassage>) -> Self {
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

    fn settled_before(self, quantum: RawQuantumIdentity) -> bool {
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
            for ended in self.ended_tasks.values_mut() {
                *ended = ended.after(quantum, ring);
            }
            // Twice what can end up here in one tick, so none wait for long.
            let settled: Vec<_> = self
                .ended_tasks
                .iter()
                .filter(|(_, ended)| ended.settled_before(quantum))
                .map(|(&cookie, _)| cookie)
                .take(self.limits.terminal_reads.saturating_mul(2))
                .collect();
            for cookie in settled {
                self.release_task(cookie, report);
            }
        }
        for cookie in self.newly_ended(self.limits.terminal_reads) {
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
        self.ended_tasks.insert(
            cookie,
            EndedTask::Draining {
                seen_in,
                until: None,
            },
        );
        // No scan can prove another load of an ended process.
        let resolved = self.router.end_task_scans(cookie);
        self.resolve(resolved, report);
    }

    /// Whether the table has room for one more task. A full one gives up an
    /// ended task, the furthest read first: a process that is gone never
    /// keeps a live one out. Calls of it that are still unread are counted
    /// without a process then.
    pub(super) fn make_room(&mut self, report: &mut TickReport) -> bool {
        if self.bindings.len() < self.limits.bindings {
            return true;
        }
        let known = self
            .ended_tasks
            .iter()
            .min_by_key(|(_, ended)| matches!(ended, EndedTask::Draining { .. }))
            .map(|(&cookie, _)| cookie);
        // One look per tick at tasks not yet known to have ended: a crowd of
        // newcomers must not poll every live process again and again.
        let ended = known.or_else(|| {
            let reads = std::mem::take(&mut self.room_reads);
            let mut ended = self.newly_ended(reads).into_iter();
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
        self.bindings.len() < self.limits.bindings
    }

    /// The next `reads` tasks in turn, reduced to those whose process ended.
    /// The cursor advances for errors and live pins too; one pin with aliases
    /// still spends one read per task.
    fn newly_ended(&mut self, reads: usize) -> Vec<u64> {
        use std::ops::Bound::{Excluded, Unbounded};
        let after = self
            .bindings
            .range((Excluded(self.terminal_cursor), Unbounded));
        let wrapped = self.bindings.range(..=self.terminal_cursor);
        let visited: Vec<_> = after
            .chain(wrapped)
            .filter(|(cookie, _)| !self.ended_tasks.contains_key(cookie))
            .take(reads)
            .map(|(&cookie, binding)| {
                let ended = binding.domain == self.router.domain()
                    && binding.pin.pidfd().is_ok()
                    && matches!(binding.pin.wait_ready(Some(Duration::ZERO)), Ok(true));
                (cookie, ended)
            })
            .collect();
        if let Some((cookie, _)) = visited.last() {
            self.terminal_cursor = *cookie;
        }
        visited
            .into_iter()
            .filter_map(|(cookie, ended)| ended.then_some(cookie))
            .collect()
    }

    /// The process of this task ended, and nothing waits for it any more.
    fn release_task(&mut self, cookie: u64, report: &mut TickReport) {
        let Some(binding) = self.bindings.get(&cookie) else {
            self.ended_tasks.remove(&cookie);
            return;
        };
        let proof = TerminalTaskProof {
            domain: binding.domain,
            cookie,
            _pin: binding.pin.clone(),
        };
        if let Some(resolved) = self.router.retire_task(proof) {
            self.invalidate(InvalidationScope::TaskRetired(cookie), report);
            self.resolve(resolved, report);
            self.bindings.remove(&cookie); // deadbit committed before pin release
            self.ended_tasks.remove(&cookie);
        }
    }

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
            ids,
            birth_retry: birth.is_some(),
            birth,
        });
        true
    }
}
