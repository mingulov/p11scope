//! SPDX-License-Identifier: GPL-3.0-or-later
//! SPDX-FileCopyrightText: 2026 Denis Mingulov
//!
//! The processes that p11scope forks for itself. They are no programs of the
//! machine, so the book leaves them out.

use std::collections::BTreeMap;
use std::sync::{Mutex, MutexGuard, PoisonError};

/// A few in a run: when each was forked and, once collected, when that was.
static HELPERS: Mutex<BTreeMap<u32, (u64, Option<u64>)>> = Mutex::new(BTreeMap::new());

fn helpers() -> MutexGuard<'static, BTreeMap<u32, (u64, Option<u64>)>> {
    HELPERS.lock().unwrap_or_else(PoisonError::into_inner)
}

/// p11scope forked `pid`, not before `forked`.
pub fn helper_forked(pid: u32, forked: u64) {
    helpers().insert(pid, (forked, None));
}

/// The child `pid` was collected; from `at` on its number can go to another
/// program. Nothing changes when it was no helper. `at` is only asked for one.
pub fn child_collected(pid: u32, at: impl FnOnce() -> Option<u64>) {
    if let Some((_, collected @ None)) = helpers().get_mut(&pid) {
        *collected = at();
    }
}

/// Whether `pid` is a helper that was not collected yet.
pub fn is_helper(pid: u32) -> bool {
    (helpers().get(&pid)).is_some_and(|(_, collected)| collected.is_none())
}

/// Whether `pid` was a helper at any moment between `from` and `to`.
pub(crate) fn was_helper(pid: u32, from: u64, to: u64) -> bool {
    (helpers().get(&pid)).is_some_and(|(forked, collected)| {
        *forked <= to && collected.is_none_or(|collected| from <= collected)
    })
}
