// SPDX-License-Identifier: GPL-3.0-or-later
// SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
//! A named (non-glob) re-export of a raw-identifier item lists under
//! the emitted spelling, marker included.

pub fn r#match() -> u32 {
    1
}

pub use crate::r#match;
