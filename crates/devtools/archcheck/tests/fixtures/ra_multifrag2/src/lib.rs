// SPDX-License-Identifier: GPL-3.0-or-later
// SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
//! Two fragments sharing one module: the public re-export lists
//! once (no supplement duplicate), and the private import in one
//! fragment never leaks through the other.

pub fn target() -> u32 {
    6
}

pub mod holder {
    include!("a.rs");
    include!("b.rs");
}
