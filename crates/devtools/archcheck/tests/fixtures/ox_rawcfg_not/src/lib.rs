// SPDX-License-Identifier: GPL-3.0-or-later
// SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
//! Raw `not` combinator spelling (rustc decides validity).

#[cfg(r#not(any()))]
pub fn raw_not_empty() -> u32 {
    4
}

#[cfg(r#not(unix))]
pub fn raw_not_dead() -> u32 {
    0
}

pub fn plain() -> u32 {
    5
}
