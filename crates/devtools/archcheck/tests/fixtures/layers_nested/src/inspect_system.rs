// SPDX-License-Identifier: GPL-3.0-or-later
// SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
//! Fixture command module (layers_resolves_nested_path_modules).

#[derive(Default)]
pub struct Catalog {
    pub rows: u64,
}

pub fn count() -> u64 {
    3
}
