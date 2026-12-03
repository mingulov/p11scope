// SPDX-License-Identifier: GPL-3.0-or-later
// SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
//! Fixture nested module at `discovery::engine::inventory`
//! (api_resolves_nested_path_modules).

pub fn edge() -> u64 {
    0
}

pub fn secret() -> u64 {
    1
}

fn internal() -> u64 {
    2
}
