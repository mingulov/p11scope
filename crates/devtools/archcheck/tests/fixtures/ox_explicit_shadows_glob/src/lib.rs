// SPDX-License-Identifier: GPL-3.0-or-later
// SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
//! An explicit import shadows a glob offering the same leaf (valid
//! code): the row carries the explicit `use` text, not the glob's.

pub mod m {
    pub fn x() -> u32 {
        1
    }
}

pub mod n {
    pub fn x() -> u32 {
        2
    }
}

pub use m::x;
pub use n::*;
