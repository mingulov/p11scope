// SPDX-License-Identifier: GPL-3.0-or-later
// SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
//! A macro-generated private import of a public target never lists:
//! supplementation only sees names visible from outside the crate.

pub fn target() -> u32 {
    6
}

macro_rules! make_priv_use {
    () => {
        use crate::target as sneak;
    };
}

macro_rules! make_clash {
    () => {
        mod inner_mod {
            pub use crate::target as clash;
        }
        use crate::target as clash;
    };
}

make_priv_use!();
make_clash!();
