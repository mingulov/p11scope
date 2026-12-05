// SPDX-License-Identifier: GPL-3.0-or-later
// SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
//! Raw combinator spellings (rustc decides validity).

#[cfg(r#all(unix))]
pub fn raw_all_unix() -> u32 {
    3
}

#[cfg(r#all(any(), unix))]
pub fn raw_all_dead() -> u32 {
    0
}

pub fn plain() -> u32 {
    5
}
