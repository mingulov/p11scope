// SPDX-License-Identifier: GPL-3.0-or-later
// SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
//! Macro-generated import visibility in an inline module: the public
//! alias lists, the private alias stays out.

pub fn target() -> u32 {
    7
}

macro_rules! make_pub {
    () => {
        pub use crate::target as inline_pub;
    };
}

macro_rules! make_priv {
    () => {
        use crate::target as inline_priv;
    };
}

macro_rules! make_crate_vis {
    () => {
        pub(crate) use crate::target as inline_crate;
    };
}

macro_rules! make_gated {
    () => {
        pub use crate::target as gated_alias;
    };
}

macro_rules! make_gated_priv {
    () => {
        use crate::target as gated_alias;
    };
}

pub mod holder {
    make_pub!();
    make_priv!();
    make_crate_vis!();
    make_gated!();
    #[cfg(any())]
    make_gated_priv!();
}
