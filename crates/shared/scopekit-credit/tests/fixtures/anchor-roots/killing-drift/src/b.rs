//! SPDX-License-Identifier: GPL-3.0-or-later
//! SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
//! Fixture: the same-name decoy plus the bullet helper (never compiled).
pub struct Gadget;

impl Gadget {
    pub fn make() -> u32 {
        2
    }
}

pub fn helper() -> u32 {
    3
}
