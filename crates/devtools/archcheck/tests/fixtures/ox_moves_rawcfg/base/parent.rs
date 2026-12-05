// SPDX-License-Identifier: GPL-3.0-or-later
// SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
//! Fixture: raw-cfg compiled item (ox_moves_rawcfg).

pub fn live() -> u32 {
    1
}

#[cfg(r#unix)]
pub fn moved() -> u32 {
    0
}
