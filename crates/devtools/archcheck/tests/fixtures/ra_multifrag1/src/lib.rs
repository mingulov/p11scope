// SPDX-License-Identifier: GPL-3.0-or-later
// SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
//! One import-only fragment: the public re-export lists, the private
//! import never does.

pub fn target() -> u32 {
    6
}

pub mod holder {
    include!("a.rs");
}
