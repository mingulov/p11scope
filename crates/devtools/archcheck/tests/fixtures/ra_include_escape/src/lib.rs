// SPDX-License-Identifier: GPL-3.0-or-later
// SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
//! An `include!` naming a file outside the walked `src/` tree: the
//! escape fixpoint still loads it, like `#[path]` escapes.

pub mod holder {
    include!("../outside.rs");
}
