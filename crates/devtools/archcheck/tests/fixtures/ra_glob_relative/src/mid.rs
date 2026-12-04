// SPDX-License-Identifier: GPL-3.0-or-later
// SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
//! Relative glob importing the child module's item.

pub mod inner {
    pub fn deep() -> u32 {
        1
    }
}

pub use inner::*;
