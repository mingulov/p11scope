// SPDX-License-Identifier: GPL-3.0-or-later
// SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
//! A malformed cfg on a macro call refuses the listing at the call
//! line (re-parsed attributes carry no spans to anchor finer).

pub fn target() -> u32 {
    1
}

macro_rules! make_alias {
    () => {
        pub use crate::target as generated;
    };
}

#[cfg(bogus_combinator(x))]
make_alias!();
