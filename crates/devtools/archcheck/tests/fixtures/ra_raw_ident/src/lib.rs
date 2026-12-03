// SPDX-License-Identifier: GPL-3.0-or-later
// SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
//! Fixture crate root with a raw-identifier module: `r#type` lives in
//! `type.rs` and its items list under the escaped display name.

pub mod r#type;

pub fn visible() -> u32 {
    1
}
