// SPDX-License-Identifier: GPL-3.0-or-later
// SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
//! Glob ambiguity poisons across visibilities: a private glob
//! offering a second `X` makes the public re-export unusable
//! (rustc E0432 at use sites), so nothing lists. Valid code.

pub mod a {
    pub struct X;
}

pub mod b {
    pub struct X;
}

pub use a::*;
use b::*;
