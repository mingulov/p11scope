// SPDX-License-Identifier: GPL-3.0-or-later
// SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
//! Textual duplicates refuse (E0252).

pub fn t1() -> u32 {
    1
}

pub fn t2() -> u32 {
    2
}

pub use crate::t1 as dup;
pub use crate::t2 as dup;
