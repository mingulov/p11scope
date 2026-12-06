// SPDX-License-Identifier: GPL-3.0-or-later
// SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
//! Explicit import colliding with an `extern crate` record refuses
//! (rustc E0254: one leaf, two provenances).

pub mod m {
    pub struct Foo;
}

pub use m::Foo;
extern crate core as Foo;
