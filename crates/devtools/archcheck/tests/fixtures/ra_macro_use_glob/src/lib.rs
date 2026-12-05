// SPDX-License-Identifier: GPL-3.0-or-later
// SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
//! Macro-generated glob visibility: the public glob re-exports list,
//! the private glob's names stay out (their declarations still
//! list). The `$crate` glob pins macro-relative path resolution,
//! and an explicit private import shadows a public glob.

pub mod inner {
    pub fn kept() -> u32 {
        1
    }

    pub(crate) fn crate_only() -> u32 {
        9
    }
}

pub mod inner2 {
    pub fn dropped() -> u32 {
        2
    }
}

pub mod inner3 {
    pub fn dollar() -> u32 {
        3
    }
}

pub mod inner4 {
    pub fn both() -> u32 {
        4
    }
}

macro_rules! make_pub_glob {
    () => {
        pub use crate::inner::*;
    };
}

macro_rules! make_priv_glob {
    () => {
        use crate::inner2::*;
    };
}

macro_rules! make_dollar_glob {
    () => {
        pub use $crate::inner3::*;
    };
}

macro_rules! make_shadow {
    () => {
        pub use crate::inner4::*;
        use crate::inner::kept as both;
    };
}

// A textual glob overlaps the generated one: textual rows always
// win over supplement rows.
pub use inner::*;

make_pub_glob!();
make_priv_glob!();
make_dollar_glob!();
make_shadow!();
