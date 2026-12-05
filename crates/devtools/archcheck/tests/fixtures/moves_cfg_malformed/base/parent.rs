// SPDX-License-Identifier: GPL-3.0-or-later
// SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
//! Fixture: malformed cfg refuses comparison (moves_cfg_malformed).

pub fn live() -> u32 {
    1
}

#[cfg(bogus_combinator(x))]
pub fn bad() -> u32 {
    0
}
