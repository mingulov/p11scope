// SPDX-License-Identifier: GPL-3.0-or-later
// SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
//! Explicit import colliding with a same-scope declaration refuses
//! (rustc E0255).

pub mod bar {
    pub fn foo() -> u32 {
        2
    }
}

pub fn foo() -> u32 {
    1
}

pub use bar::foo;
