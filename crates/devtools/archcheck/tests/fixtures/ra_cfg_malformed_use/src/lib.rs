// SPDX-License-Identifier: GPL-3.0-or-later
// SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
//! A malformed cfg predicate refuses the listing with the predicate
//! line (not the item line: a benign attribute sits first).

pub fn target() -> u32 {
    1
}

#[allow(dead_code)]
#[cfg(bogus_combinator(x))]
pub use target as bad;
