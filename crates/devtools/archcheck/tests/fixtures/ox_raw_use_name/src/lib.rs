// SPDX-License-Identifier: GPL-3.0-or-later
// SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
//! A raw-identifier re-export through a plain Name arm in another
//! scope: the leaf matches scope entries unescaped, and lists with
//! its marker.

pub fn r#match() -> u32 {
    1
}

pub mod m {
    pub use crate::r#match;
}
