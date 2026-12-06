// SPDX-License-Identifier: GPL-3.0-or-later
// SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
//! Member library behind an unloaded dependency edge.

pub struct Item(pub u32);

pub fn helper() -> u32 {
    1
}
