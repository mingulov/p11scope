// SPDX-License-Identifier: GPL-3.0-or-later
// SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
//! Fixture: cfg-inactive items never compare (moves_cfg_dead).

pub fn live() -> u32 {
    1
}

pub struct S;

impl S {
    pub fn live_method() -> u32 {
        1
    }
}

extern "C" {
    pub fn live_foreign() -> u32;
}
