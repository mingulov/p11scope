// SPDX-License-Identifier: GPL-3.0-or-later
// SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
//! Qualified builtin include: valid Rust, but there is no `std`
//! crate in the loader, so rust-analyzer cannot resolve the path
//! and the inventory refuses instead of silently dropping items.

pub mod holder {
    std::include!("frag.rs");
}
