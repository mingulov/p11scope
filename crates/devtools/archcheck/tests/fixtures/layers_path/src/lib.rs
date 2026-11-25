// SPDX-License-Identifier: GPL-3.0-or-later
// SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
//! Fixture crate root with path-mapped modules (layers_path_attr).

pub mod plain;

#[path = "nested/mapped.rs"]
pub mod mapped;

#[path = "group/mod.rs"]
pub mod team;
