// SPDX-License-Identifier: GPL-3.0-or-later
// SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
//! A same-name re-export of the scope's own raw-identifier
//! declaration refuses (rustc E0255); the marker-spelling coverage
//! lives in ra_raw_use_alias.

pub fn r#match() -> u32 {
    1
}

pub use crate::r#match;
