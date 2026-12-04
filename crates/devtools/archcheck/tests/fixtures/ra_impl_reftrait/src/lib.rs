// SPDX-License-Identifier: GPL-3.0-or-later
// SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
//! Inherent impls for reference self types are invalid Rust, but
//! rust-analyzer resolves them and the owner names through to the
//! inner type, directly and in a fragment.

pub struct Engine;

impl &Engine {
    pub fn m(&self) -> u32 {
        1
    }
}

pub mod holder {
    include!("frag.rs");
}
