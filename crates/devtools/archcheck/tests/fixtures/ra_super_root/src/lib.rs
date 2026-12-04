// SPDX-License-Identifier: GPL-3.0-or-later
// SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
//! `super::*` at the crate root climbs above the root: unresolvable,
//! so the public glob refuses.

pub fn top() -> u32 {
    1
}

pub use super::*;
