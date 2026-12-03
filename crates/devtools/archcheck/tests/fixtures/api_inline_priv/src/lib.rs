// SPDX-License-Identifier: GPL-3.0-or-later
// SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
//! Fixture crate root (api_hides_private_inline_subtree).

mod outer {
    pub mod inner;
}

pub fn visible() -> u32 {
    1
}
