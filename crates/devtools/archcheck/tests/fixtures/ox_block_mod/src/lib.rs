// SPDX-License-Identifier: GPL-3.0-or-later
// SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
//! Block modules never leak into the public inventory: items inside
//! function bodies are unreachable from outside the crate.

pub fn good() -> u32 {
    1
}

pub fn wrapper() -> u32 {
    pub mod m {
        pub fn g() -> u32 {
            1
        }
    }
    pub fn inner() -> u32 {
        2
    }
    pub use crate::good as alias;
    m::g() + inner() + alias()
}
