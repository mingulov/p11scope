// SPDX-License-Identifier: GPL-3.0-or-later
// SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
//! Unnamed associated constants refuse (rustc: const items in this
//! context need a name).

pub struct S;

impl S {
    pub const _: u32 = 1;
}
