// SPDX-License-Identifier: GPL-3.0-or-later
// SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
//! Dead include of a fragment with inner attrs stays silent (rustc
//! never expands the dead module, so the inner attribute is legal
//! text there and nothing inside lists).

#[cfg(any())]
mod dead {
    include!("frag_dead.rs");
}

pub fn good() -> u32 {
    1
}
