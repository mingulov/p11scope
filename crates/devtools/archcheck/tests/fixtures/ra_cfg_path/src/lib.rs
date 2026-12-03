// SPDX-License-Identifier: GPL-3.0-or-later
// SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
//! Fixture crate root with a conditional `#[path]`: on Linux (`unix`)
//! the module source is `mapped.rs`.

#[cfg_attr(unix, path = "mapped.rs")]
pub mod conditional;
