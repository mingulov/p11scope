// SPDX-License-Identifier: GPL-3.0-or-later
// SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
//! Raw-identifier glob source: glob resolution matches the unescaped
//! name while the emitted paths keep source spellings.

pub fn raw_exported() -> u32 {
    5
}

pub mod deep {
    pub fn raw_deep() -> u32 {
        6
    }
}
