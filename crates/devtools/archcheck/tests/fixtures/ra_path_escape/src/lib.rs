// SPDX-License-Identifier: GPL-3.0-or-later
// SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
//! Fixture crate root with an escaping `#[path]`: the module file
//! lives beside `src/`, outside the walked tree.

#[path = "../outside.rs"]
pub mod exposed;
