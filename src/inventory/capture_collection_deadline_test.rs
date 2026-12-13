//! SPDX-License-Identifier: GPL-3.0-or-later
//! SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
//! split-from: src/inventory/capture.rs
//! Scripted collection-deadline flag for the off-thread collector tests.
use std::cell::Cell;
thread_local! {
    static NOTED: Cell<bool> = const { Cell::new(false) };
}
pub(super) fn note() {
    NOTED.with(|noted| noted.set(true));
}
pub(super) fn take_noted() -> bool {
    NOTED.with(|noted| noted.replace(false))
}
