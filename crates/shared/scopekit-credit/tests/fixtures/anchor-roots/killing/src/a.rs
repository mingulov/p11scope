//! SPDX-License-Identifier: GPL-3.0-or-later
//! SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
//! Fixture: the swap victim's `Widget::make` (never compiled, only parsed).
pub struct Widget;

impl Widget {
    pub fn make() -> u32 {
        1
    }
}
