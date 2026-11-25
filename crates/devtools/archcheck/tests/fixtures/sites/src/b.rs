// SPDX-License-Identifier: GPL-3.0-or-later
// SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
//! Fixture allow attributes (sites_finds_allow_attributes).

#[allow(clippy::disallowed_methods)]
pub fn raw() -> Vec<u8> {
    std::fs::read("/proc/self/maps").unwrap_or_default()
}

#[allow(dead_code)]
fn unused() {}
