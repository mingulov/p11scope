// SPDX-License-Identifier: GPL-3.0-or-later
// SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
//! A macro-generated public re-export lists once, with the target
//! signature (it has no textual site of its own).

pub fn target() -> u32 {
    6
}

macro_rules! make_use {
    () => {
        pub use crate::target as generated_alias;
    };
}

make_use!();
