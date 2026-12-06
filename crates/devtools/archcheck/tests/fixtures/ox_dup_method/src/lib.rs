// SPDX-License-Identifier: GPL-3.0-or-later
// SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
//! Duplicate methods in one impl block refuse (rustc E0592).

pub struct S;

impl S {
    pub fn f() -> u32 {
        1
    }

    pub fn f() -> u32 {
        2
    }
}
