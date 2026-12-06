// SPDX-License-Identifier: GPL-3.0-or-later
// SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
//! A named (non-glob) re-export under a raw-identifier leaf lists
//! under the emitted spelling, marker included.

pub fn target() -> u32 {
    1
}

pub use crate::target as r#match;
