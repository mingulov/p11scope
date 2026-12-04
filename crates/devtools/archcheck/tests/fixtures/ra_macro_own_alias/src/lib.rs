// SPDX-License-Identifier: GPL-3.0-or-later
// SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
//! A macro-generated alias of the scope's own declaration is an
//! import under a new name, not the declaration itself.

pub fn foo() -> u32 {
    1
}

macro_rules! alias_own {
    () => {
        pub use foo as bar;
    };
}

alias_own!();
