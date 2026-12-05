// SPDX-License-Identifier: GPL-3.0-or-later
// SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
//! Fixture crate root with glob, grouped, renamed and nested
//! re-exports: glob names expand to the actual exported items, named
//! and declared entries shadow glob names, and private imports stay
//! out of the inventory. Grouped globs resolve each branch from the
//! shared prefix; raw-identifier segments resolve unescaped; a broken
//! private glob skips silently.

pub mod inner;
pub mod mid;
pub mod r#type;

pub use inner::*;
pub use mid::Level::*;
pub use mid::direct as again;
pub use mid::{direct, nested};
pub use mid::*;
pub use mid::{Level::*, nested::*};
pub use r#type::*;
pub use r#type::probe::*;

use inner::exported as priv_name;
use nowhere_private::*;

pub fn exported() -> u32 {
    9
}
