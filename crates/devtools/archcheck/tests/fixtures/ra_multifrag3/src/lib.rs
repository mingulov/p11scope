// SPDX-License-Identifier: GPL-3.0-or-later
// SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
//! Three fragments sharing one module, plus a macro-generated import
//! inside an inline module: every public name lists once, privates
//! never.

pub fn target() -> u32 {
    6
}

macro_rules! make_use {
    () => {
        pub use crate::target as generated_inner;
    };
}

pub mod holder {
    include!("a.rs");
    include!("b.rs");
    include!("c.rs");

    pub mod inner {
        make_use!();
    }
}
