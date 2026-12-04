// SPDX-License-Identifier: GPL-3.0-or-later
// SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
//! Fixture test-only module, renamed through `#[path]`.

use crate::low_mod::helper;

pub mod sub {
    pub fn deep() -> u32 {
        3
    }
}

pub fn t() {
    helper();
}
