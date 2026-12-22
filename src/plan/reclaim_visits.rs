//! SPDX-License-Identifier: GPL-3.0-or-later
//! SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
//! Counts the targets the reclaim accounting visits, so a test can bound the
//! work without a clock, and lets a differential test build the same plan from
//! every scan with the key-by-key accounting kept in the tests.

use std::cell::Cell;
thread_local! {
    static VISITS: Cell<usize> = const { Cell::new(0) };
    static REFERENCE: Cell<bool> = const { Cell::new(false) };
}
pub(super) fn note() {
    VISITS.with(|visits| visits.set(visits.get() + 1));
}
pub(super) fn take() -> usize {
    VISITS.with(|visits| visits.replace(0))
}
pub(super) fn uses_reference() -> bool {
    REFERENCE.with(Cell::get)
}
pub(super) fn with_reference<T>(build: impl FnOnce() -> T) -> T {
    REFERENCE.with(|reference| reference.set(true));
    let built = crate::discovery::identity::every_scan::with(build);
    REFERENCE.with(|reference| reference.set(false));
    built
}
