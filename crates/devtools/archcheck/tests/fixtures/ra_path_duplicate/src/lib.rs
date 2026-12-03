// SPDX-License-Identifier: GPL-3.0-or-later
// SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
//! Fixture crate root including one file as two modules: both
//! incarnations list their items.

#[path = "shared.rs"]
pub mod a;

#[path = "shared.rs"]
pub mod b;
