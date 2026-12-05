// SPDX-License-Identifier: GPL-3.0-or-later
// SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
//! Fixture: cfg-inactive items never compare (moves_cfg_dead).

pub fn live() -> u32 {
    1
}

#[cfg(any())]
pub fn inactive() -> u32 {
    0
}

pub struct S;

impl S {
    pub fn live_method() -> u32 {
        1
    }

    #[cfg(any())]
    pub fn inactive_method() -> u32 {
        0
    }
}

extern "C" {
    pub fn live_foreign() -> u32;

    #[cfg(any())]
    pub fn inactive_foreign() -> u32;
}
