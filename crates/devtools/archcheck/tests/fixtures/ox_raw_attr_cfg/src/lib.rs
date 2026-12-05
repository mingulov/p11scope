// SPDX-License-Identifier: GPL-3.0-or-later
// SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
//! Raw attribute path spellings (GLM fix2 #4; rustc decides).

pub fn target() -> u32 {
    1
}

#[r#cfg(unix)]
pub use target as raw_attr_alias;

#[r#cfg(any())]
pub use target as raw_attr_dead;
