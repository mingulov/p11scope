// SPDX-License-Identifier: GPL-3.0-or-later
// SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
//! Macro-generated module with a public re-export (Devin fix2 #3).

pub fn target() -> u32 {
    3
}

macro_rules! make_mod {
    () => {
        pub mod generated {
            pub use crate::target as alias;
        }
    };
}

make_mod!();
