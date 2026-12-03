// SPDX-License-Identifier: GPL-3.0-or-later
// SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
//! Fixture crate root with glob, grouped, renamed and nested
//! re-exports: glob names expand to the actual exported items.

pub mod inner;
pub mod mid;

pub use inner::*;
pub use mid::Level::*;
pub use mid::direct as again;
pub use mid::{direct, nested};
