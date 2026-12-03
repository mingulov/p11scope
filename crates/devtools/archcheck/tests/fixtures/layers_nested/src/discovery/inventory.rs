// SPDX-License-Identifier: GPL-3.0-or-later
// SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
//! Fixture nested module at `discovery::engine::inventory`
//! (layers_resolves_nested_path_modules).

use super::super::super::inspect_system::Catalog;

pub fn edge() -> u64 {
    let _ = Catalog::default();
    super::super::super::inspect_system::count()
}
