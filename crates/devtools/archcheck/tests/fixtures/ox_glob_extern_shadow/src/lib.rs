// SPDX-License-Identifier: GPL-3.0-or-later
// SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
//! An explicit `extern crate` shadows a glob offering the same leaf
//! (valid code: the leaf names the extern crate).

pub mod m {
    pub struct Foo(pub u32);
}

pub use m::*;
pub extern crate core as Foo;
