// SPDX-License-Identifier: GPL-3.0-or-later
// SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
//! A macro-generated import inside a private module never lists:
//! supplementation only sees names visible from the crate root.

pub fn target() -> u32 {
    6
}

macro_rules! make_priv_use {
    () => {
        pub use crate::target as hidden_alias;
    };
}

mod priv_m {
    make_priv_use!();
}
