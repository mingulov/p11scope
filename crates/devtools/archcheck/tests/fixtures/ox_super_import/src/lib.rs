// SPDX-License-Identifier: GPL-3.0-or-later
// SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
//! Leading `super` runs climb one module each in explicit imports
//! (resolved textually against the importing module).

pub mod inner {
    pub fn deep() -> u32 {
        1
    }

    pub mod leaf {
        pub use super::deep as via_super;
        pub use super::super::target as via_root;
    }
}

pub fn target() -> u32 {
    2
}
