// SPDX-License-Identifier: GPL-3.0-or-later
// SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
//! `use self::*` expands the importing module itself; the declaration
//! shadows the glob row, and root names stay out. `use
//! self::inner::*` resolves its prefix from the importing module
//! too, never from the crate root.

pub fn local() -> u32 {
    2
}

pub use self::*;

pub mod inner {
    pub fn deep() -> u32 {
        3
    }
}

pub use self::inner::*;
