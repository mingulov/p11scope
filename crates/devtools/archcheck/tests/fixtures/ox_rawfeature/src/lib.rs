// SPDX-License-Identifier: GPL-3.0-or-later
// SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
//! Raw `feature` key in cfg predicates (Devin fix2 #1).
//! Control flag: feature="x".

#[cfg(r#feature = "x")]
pub fn gated() -> u32 {
    1
}

pub fn plain() -> u32 {
    2
}
