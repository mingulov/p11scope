// SPDX-License-Identifier: GPL-3.0-or-later
// SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
//! Contradictory macro-generated bindings (invalid code: the same
//! leaf imported twice with different visibility). If
//! rust-analyzer resolves the name, the listing refuses instead of
//! picking a visibility silently.

pub fn a_target() -> u32 {
    1
}

pub fn b_target() -> u32 {
    2
}

macro_rules! make_dup {
    () => {
        pub use crate::a_target as dup;
        use crate::b_target as dup;
    };
}

make_dup!();
