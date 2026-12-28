//! SPDX-License-Identifier: GPL-3.0-or-later
//! SPDX-FileCopyrightText: 2026 Denis Mingulov
//!
//! What the kernel tells of programs that replace themselves (exec) while a
//! pass works on its own thread. The pass asks here, so that such a program
//! costs only itself.

use std::collections::{BTreeMap, BTreeSet};
use std::sync::{Arc, Mutex, PoisonError, Weak};

type Noted = Mutex<BTreeMap<u32, u64>>;

/// The execs that one pass was told of: when each process did it last.
#[derive(Default)]
pub(crate) struct PassExecs(Arc<Noted>);

/// The passes under way, as their owner sees them.
#[derive(Default)]
pub(crate) struct ExecNotes {
    under_way: Vec<Weak<Noted>>,
    /// Whose exec records came since the pass before the last one was issued.
    recorded: [BTreeSet<u32>; 2],
}

impl ExecNotes {
    pub(crate) fn issue(&mut self) -> PassExecs {
        self.under_way.retain(|pass| pass.strong_count() > 0);
        let pass = PassExecs::default();
        self.under_way.push(Arc::downgrade(&pass.0));
        let [last, before] = &mut self.recorded;
        *before = std::mem::take(last);
        pass
    }

    pub(crate) fn issued(&self, pass: &PassExecs) -> bool {
        self.under_way
            .iter()
            .any(|issued| std::ptr::eq(issued.as_ptr(), Arc::as_ptr(&pass.0)))
    }

    /// The kernel recorded that `pid` replaced its program at `at`, on the
    /// clock the passes use. `None`: that clock cannot be compared, so it
    /// counts for every pass under way.
    pub(crate) fn note(&mut self, pid: u32, at: Option<u64>) {
        self.recorded[0].insert(pid);
        self.tell(pid, at);
    }

    /// A call proves that `pid` replaced its program, but not when. The record
    /// of it came before, unless it was lost.
    pub(crate) fn note_proven(&self, pid: u32) {
        if !self.recorded.iter().any(|pids| pids.contains(&pid)) {
            self.tell(pid, None);
        }
    }

    fn tell(&self, pid: u32, at: Option<u64>) {
        for pass in self.under_way.iter().filter_map(Weak::upgrade) {
            let mut noted = pass.lock().unwrap_or_else(PoisonError::into_inner);
            let last = noted.entry(pid).or_default();
            *last = at.unwrap_or(u64::MAX).max(*last);
        }
    }
}

impl PassExecs {
    /// Whether `pid` replaced its program at `from` or later. One that did
    /// it before was met as the program it is now.
    pub(super) fn since(&self, pid: u32, from: u64) -> bool {
        (self.0.lock().unwrap_or_else(PoisonError::into_inner))
            .get(&pid)
            .is_some_and(|at| *at >= from)
    }
}
