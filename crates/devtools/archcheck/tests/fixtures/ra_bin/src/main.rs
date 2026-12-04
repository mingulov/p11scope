// SPDX-License-Identifier: GPL-3.0-or-later
// SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
//! Binary crate root: with both `lib.rs` and `main.rs` present the
//! library wins, so `from_bin` stays out of the inventory.

fn main() {}

pub fn from_bin() -> u32 {
    2
}
