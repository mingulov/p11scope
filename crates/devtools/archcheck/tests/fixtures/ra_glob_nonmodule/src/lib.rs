// SPDX-License-Identifier: GPL-3.0-or-later
// SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
//! Glob through a non-module intermediate with a resolvable tail:
//! `target` is a function, so the glob resolves nowhere and refuses.

pub fn target() -> u32 {
    1
}

pub mod m {
    pub fn f() -> u32 {
        2
    }
}

pub use target::m::*;
