// SPDX-License-Identifier: GPL-3.0-or-later
// SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
//! Malformed module cfg refuses (Devin fix2 #2; rustc E0539).

#[cfg(foo(bar))]
pub mod child {
    pub fn bad() -> u32 {
        0
    }
}

pub fn good() -> u32 {
    1
}
