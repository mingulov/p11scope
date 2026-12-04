// SPDX-License-Identifier: GPL-3.0-or-later
// SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
//! Grouped, renamed and nested-glob re-export sources.

pub use crate::inner::*;

pub fn direct() -> u32 {
    1
}

pub mod nested {
    pub fn deep() -> u32 {
        2
    }
}

pub mod sub {
    pub use super::*;
}

pub enum Level {
    Up,
    Down,
}

pub trait Things {
    fn thing(&self) -> u32;
    const COUNT: u32;
    type Output;
}
