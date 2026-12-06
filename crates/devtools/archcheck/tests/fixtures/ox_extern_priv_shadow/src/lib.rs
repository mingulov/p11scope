// SPDX-License-Identifier: GPL-3.0-or-later
// SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
//! A private `extern crate` shadows a public glob offering the same
//! leaf (explicit beats glob regardless of visibility): the leaf is
//! private, so nothing lists. Valid code.

pub mod m {
    pub struct Foo;
}

pub use m::*;
extern crate core as Foo;
