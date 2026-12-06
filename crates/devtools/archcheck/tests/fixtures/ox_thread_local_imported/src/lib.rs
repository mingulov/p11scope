// SPDX-License-Identifier: GPL-3.0-or-later
// SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
//! Imported extern item macros stay silent (no expansion boundary
//! crossed): the call is valid, generates nothing listable here,
//! and never refuses.

use std::thread_local;

thread_local! {
    static IMPORTED: std::cell::Cell<u32> = const { std::cell::Cell::new(0) };
}

pub fn good() -> u32 {
    1
}
