// SPDX-License-Identifier: GPL-3.0-or-later
// SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
//! `extern crate` colliding with a same-scope module refuses (rustc
//! E0260).

pub mod foo {
    pub fn f() -> u32 {
        1
    }
}

extern crate core as foo;
