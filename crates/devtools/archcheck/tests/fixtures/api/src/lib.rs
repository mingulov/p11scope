// SPDX-License-Identifier: GPL-3.0-or-later
// SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
//! Fixture crate root (api_lists_public_items).

pub fn top(level: u32) -> u32 {
    level
}

pub struct Pub {
    pub field: u32,
}

struct Priv {
    field: u32,
}

pub const LIMIT: u32 = 64;

pub(crate) fn crate_only() {}

impl Pub {
    pub fn method(&self) -> u32 {
        self.field
    }

    fn hidden(&self) -> u32 {
        0
    }
}

pub trait Worker {
    fn work(&self) -> u32;
}

pub mod inner;

pub use inner::Helper;
pub use std::collections::{HashMap, HashSet};
