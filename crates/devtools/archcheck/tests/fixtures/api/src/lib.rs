// SPDX-License-Identifier: GPL-3.0-or-later
// SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
//! Fixture crate root (api_lists_public_items).

/// Documents the top function (kept out of function signatures).
pub fn top(level: u32) -> u32 {
    level
}

/// A public struct.
pub struct Pub {
    pub field: u32,
}

struct Priv {
    field: u32,
}

pub const LIMIT: u32 = 64;

pub static GLOBAL: u32 = 1;

pub type Alias = u32;

pub union Bits {
    a: u32,
    b: u32,
}

pub const fn cst() -> u32 {
    1
}

pub async fn later() {}

pub extern "C" fn ffi() {}

pub fn risky<T>(value: T) -> T
where
    T: Clone,
{
    value
}

pub struct Wrap<T>(T);

impl<T> Wrap<T> {
    pub fn unwrap(self) -> T {
        self.0
    }
}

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
