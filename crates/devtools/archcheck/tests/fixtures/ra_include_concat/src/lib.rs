// SPDX-License-Identifier: GPL-3.0-or-later
// SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
//! Computed include path from pure builtins: rust-analyzer eagerly
//! evaluates `concat!`, so this expands exactly like a literal.

pub mod holder {
    include!(concat!("fr", "ag.rs"));
}
