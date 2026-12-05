// SPDX-License-Identifier: GPL-3.0-or-later
// SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
//! Nested macro calls generating a public re-export (Devin fix2 #3).

pub fn target() -> u32 {
    3
}

macro_rules! inner {
    () => {
        pub use crate::target as alias;
    };
}

macro_rules! outer {
    () => {
        inner!();
    };
}

outer!();
