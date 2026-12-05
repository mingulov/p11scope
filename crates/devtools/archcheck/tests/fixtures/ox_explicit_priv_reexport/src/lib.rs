// SPDX-License-Identifier: GPL-3.0-or-later
// SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
//! Explicit `pub` re-export of a less-visible item refuses (E0364).

pub mod m {
    pub(crate) fn hidden() -> u32 {
        1
    }
}

pub use m::hidden;
