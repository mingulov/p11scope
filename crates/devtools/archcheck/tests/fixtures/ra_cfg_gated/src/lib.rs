// SPDX-License-Identifier: GPL-3.0-or-later
// SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
//! Fixture crate root with a target-gated item: `win` never compiles
//! on Linux, so the inventory omits it.

#[cfg(windows)]
pub fn win() -> u32 {
    1
}

pub fn lin() -> u32 {
    2
}

#[cfg(feature = "feat")]
pub fn gated() -> u32 {
    3
}
