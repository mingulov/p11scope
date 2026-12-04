// SPDX-License-Identifier: GPL-3.0-or-later
// SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
//! A macro-generated same-name re-export lists: the shadowing rule
//! compares (module, name), not bare definitions.

pub mod inner;

macro_rules! make_same {
    () => {
        pub use inner::exported;
    };
}

make_same!();
