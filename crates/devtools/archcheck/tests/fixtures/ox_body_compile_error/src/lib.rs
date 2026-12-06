// SPDX-License-Identifier: GPL-3.0-or-later
// SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
//! PINNED LENIENCY: rust-analyzer never surfaces body-position
//! eager-macro failures, so a body `compile_error!` lists `good`
//! instead of refusing. rustc rejects this crate. Bodies generate
//! no items, so the inventory is unaffected; see notes.md.

pub fn good() -> u32 {
    compile_error!("boom");
    1
}
