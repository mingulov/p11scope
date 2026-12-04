// SPDX-License-Identifier: GPL-3.0-or-later
// SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
//! A qualified include in configuration-dead code is never seen by
//! rust-analyzer, so it stays silent (no refusal for code that is
//! not compiled).

#[cfg(windows)]
pub mod holder {
    std::include!("frag.rs");
}

pub fn live() -> u32 {
    1
}
