// SPDX-License-Identifier: GPL-3.0-or-later
// SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
//! Glob-glob ambiguity is unusable downstream (E0432 at use) and
//! stays out of the listing with a recorded proof (two resolved
//! globs, no explicit binding).

pub mod a {
    pub fn x() -> u32 {
        1
    }
}

pub mod b {
    pub fn x() -> u32 {
        2
    }
}

pub use a::*;
pub use b::*;
