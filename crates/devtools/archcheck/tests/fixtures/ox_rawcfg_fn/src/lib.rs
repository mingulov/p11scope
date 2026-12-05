// SPDX-License-Identifier: GPL-3.0-or-later
// SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
//! Raw cfg identifiers on ordinary items (Devin fix2 #1).

#[cfg(r#unix)]
pub fn raw_unix() -> u32 {
    1
}

#[cfg(any(r#unix))]
pub fn raw_any_unix() -> u32 {
    2
}

pub fn plain() -> u32 {
    5
}

pub struct Anchor;

impl Anchor {
    #[cfg(unix)]
    pub fn pinned() -> u32 {
        6
    }

    #[cfg(any())]
    pub fn dropped() -> u32 {
        0
    }
}
