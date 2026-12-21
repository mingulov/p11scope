//! SPDX-License-Identifier: GPL-3.0-or-later
//! SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
//! split-from: src/process.rs

use std::cell::Cell;

thread_local! {
    static PROBES: Cell<u64> = const { Cell::new(0) };
}

pub(crate) fn probe() {
    PROBES.with(|probes| probes.set(probes.get() + 1));
}

/// Probes issued on this thread so far.
pub(crate) fn count() -> u64 {
    PROBES.with(Cell::get)
}
