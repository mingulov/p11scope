// SPDX-License-Identifier: GPL-3.0-or-later
// SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
//! Root half of the macro glob: a `macro_export` macro plus a plain
//! item for the glob to cross.

pub mod m;

pub fn top() -> u32 {
    1
}

#[macro_export]
macro_rules! mm {
    () => {};
}
