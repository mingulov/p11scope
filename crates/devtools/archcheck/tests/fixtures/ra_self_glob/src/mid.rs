// SPDX-License-Identifier: GPL-3.0-or-later
// SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
//! `use self::*` expands the importing module itself; the declaration
//! shadows the glob row, and root names stay out.

pub fn local() -> u32 {
    2
}

pub use self::*;
