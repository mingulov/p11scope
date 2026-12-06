// SPDX-License-Identifier: GPL-3.0-or-later
// SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
//! Imports through a re-exported module resolve like rustc: the
//! intermediate `pub use` is transparent to resolution.

pub mod inner {
    pub fn deep() -> u32 {
        1
    }
}

pub mod facade {
    pub use crate::inner as inner;
    pub use crate::facade::inner::deep;
}
