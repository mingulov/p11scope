// SPDX-License-Identifier: GPL-3.0-or-later
// SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
//! Unresolvable macro calls refuse (SG fix2 F2).

pub fn live() -> u32 {
    1
}

undefined_macro!();
