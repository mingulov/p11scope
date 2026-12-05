// SPDX-License-Identifier: GPL-3.0-or-later
// SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
//! Fixture: moves file-inner cfg (ox_moves_inner_badcfg).

#![cfg(foo(bar))]

pub fn f() -> u32 {
    1
}
