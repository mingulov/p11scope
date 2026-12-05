// SPDX-License-Identifier: GPL-3.0-or-later
// SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
//! A `pub` glob over a less-visible item keeps it private (E0603).

pub mod m {
    pub(crate) fn priv_fn() -> u32 {
        1
    }

    pub fn pub_fn() -> u32 {
        2
    }
}

pub use m::*;
