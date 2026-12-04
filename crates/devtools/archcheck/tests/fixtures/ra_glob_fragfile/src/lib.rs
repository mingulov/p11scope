// SPDX-License-Identifier: GPL-3.0-or-later
// SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
//! A glob in the second of two fragments: expanded rows carry the
//! glob's own file, not the last visited one.

pub fn target() -> u32 {
    6
}

pub mod holder {
    include!("a.rs");
    include!("b.rs");
}
