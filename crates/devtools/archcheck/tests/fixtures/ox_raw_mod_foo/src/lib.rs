// SPDX-License-Identifier: GPL-3.0-or-later
// SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
//! Non-keyword raw module names resolve (SG fix2 F4).

pub fn target() -> u32 {
    1
}

pub mod r#foo {
    pub fn inner_fn() -> u32 {
        2
    }

    pub use crate::target as inner_alias;
}

pub use r#foo::inner_fn as aliased;
