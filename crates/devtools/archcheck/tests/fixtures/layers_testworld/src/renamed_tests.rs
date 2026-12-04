// SPDX-License-Identifier: GPL-3.0-or-later
// SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
//! Fixture test-only module, renamed through `#[path]`.

use crate::low_mod::helper;

pub fn t() {
    helper();
}
