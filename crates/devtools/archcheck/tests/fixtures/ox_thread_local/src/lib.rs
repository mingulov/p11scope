// SPDX-License-Identifier: GPL-3.0-or-later
// SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
//! Unresolved prelude macros attribute textually: `thread_local!`
//! entries are statics at the call scope, exactly as rustc expands
//! them (the loader carries no sysroot, so the macro never
//! resolves, but its grammar is fixed).

use std::cell::Cell;

thread_local! {
    pub static SHARED: Cell<u32> = const { Cell::new(0) };
    static PRIVATE: Cell<u32> = const { Cell::new(0) };
}

pub fn good() -> u32 {
    1
}
