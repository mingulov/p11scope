//! SPDX-License-Identifier: GPL-3.0-or-later
//! SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
//! The bound tasks: which are current, which ended, and which gives up its
//! place in a full table.

use super::*;

use super::ended_task::EndedTask;
use crate::semantics_objects::journal::joint_driver::{RawQuantumIdentity, RingPassage};

pub(super) struct TaskBinding {
    pub(super) domain: NativeDomainId,
    pub(super) image: ImageIdentity,
    /// The program file of this image, as its scan read it.
    pub(super) program: Option<crate::discovery::caller_registry::ExeIdentity>,
    pub(super) pin: Arc<PidPin>,
    pub(super) current: bool,
}

/// Only a retained owning binding can mint this proof, and only after the
/// original pidfd itself becomes READY. Retain the Arc through deadbit commit.
pub(crate) struct TerminalTaskProof {
    domain: NativeDomainId,
    cookie: u64,
    _pin: Arc<PidPin>,
}
impl TerminalTaskProof {
    pub(crate) fn domain(&self) -> NativeDomainId {
        self.domain
    }
    pub(crate) fn cookie(&self) -> u64 {
        self.cookie
    }
}

owned_state! {
    pub(super) struct TaskTable {
        bindings: BTreeMap<u64, TaskBinding>,
        terminal_cursor: u64,
        /// Bound tasks whose process was seen ended (collected ticks only).
        ended_tasks: BTreeMap<u64, EndedTask>,
        /// Pins this tick may still read to make room in a full table.
        room_reads: usize,
    }
}

impl TaskTable {
    pub(super) fn new() -> Self {
        Self {
            bindings: BTreeMap::new(),
            terminal_cursor: 0,
            ended_tasks: BTreeMap::new(),
            room_reads: 0,
        }
    }

    pub(super) fn get(&self, cookie: u64) -> Option<&TaskBinding> {
        self.bindings.get(&cookie)
    }

    pub(super) fn len(&self) -> usize {
        self.bindings.len()
    }

    pub(super) fn bindings(&self) -> impl Iterator<Item = &TaskBinding> {
        self.bindings.values()
    }

    pub(super) fn bind(&mut self, cookie: u64, binding: TaskBinding) {
        self.bindings.insert(cookie, binding);
    }

    /// The images the pin still holds as current, other than `image`.
    pub(super) fn current_images_of(
        &self,
        pin: &Arc<PidPin>,
        image: ImageIdentity,
    ) -> Vec<ImageIdentity> {
        self.bindings
            .values()
            .filter(|binding| {
                binding.current && binding.image != image && Arc::ptr_eq(&binding.pin, pin)
            })
            .map(|binding| binding.image)
            .collect()
    }

    /// A later program replaced this binding's image.
    pub(super) fn supersede(&mut self, cookie: u64) {
        self.bindings
            .get_mut(&cookie)
            .expect("retained binding")
            .current = false;
    }

    /// The proof that retires a task, from its own retained binding.
    pub(super) fn terminal_proof(&self, cookie: u64) -> Option<TerminalTaskProof> {
        let binding = self.bindings.get(&cookie)?;
        Some(TerminalTaskProof {
            domain: binding.domain,
            cookie,
            _pin: binding.pin.clone(),
        })
    }

    /// Release a retired task: its binding and its ended mark.
    pub(super) fn remove(&mut self, cookie: u64) {
        self.bindings.remove(&cookie);
        self.ended_tasks.remove(&cookie);
    }

    /// Drop an ended mark that has no binding left.
    pub(super) fn forget_ended(&mut self, cookie: u64) {
        self.ended_tasks.remove(&cookie);
    }

    /// Advance every ended task by one quantum.
    pub(super) fn age_ended(&mut self, quantum: RawQuantumIdentity, ring: Option<RingPassage>) {
        for ended in self.ended_tasks.values_mut() {
            *ended = ended.after(quantum, ring);
        }
    }

    /// Ended tasks whose last records were read and settled, at most `max`.
    pub(super) fn settled_before(&self, quantum: RawQuantumIdentity, max: usize) -> Vec<u64> {
        self.ended_tasks
            .iter()
            .filter(|(_, ended)| ended.settled_before(quantum))
            .map(|(&cookie, _)| cookie)
            .take(max)
            .collect()
    }

    /// Keep an ended task until its last records were read.
    pub(super) fn drain_ended(&mut self, cookie: u64, seen_in: RawQuantumIdentity) {
        self.ended_tasks.insert(
            cookie,
            EndedTask::Draining {
                seen_in,
                until: None,
            },
        );
    }

    /// The ended task a full table gives up first: the furthest read.
    pub(super) fn furthest_read_ended(&self) -> Option<u64> {
        self.ended_tasks
            .iter()
            .min_by_key(|(_, ended)| matches!(ended, EndedTask::Draining { .. }))
            .map(|(&cookie, _)| cookie)
    }

    pub(super) fn refill_room_reads(&mut self, reads: usize) {
        self.room_reads = reads;
    }

    pub(super) fn take_room_reads(&mut self) -> usize {
        std::mem::take(&mut self.room_reads)
    }

    /// The next `reads` tasks in turn, reduced to those whose process ended.
    /// The cursor advances for errors and live pins too; one pin with aliases
    /// still spends one read per task.
    pub(super) fn newly_ended(&mut self, reads: usize, domain: NativeDomainId) -> Vec<u64> {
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
                let ended = binding.domain == domain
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
}
