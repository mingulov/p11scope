// SPDX-License-Identifier: GPL-3.0-or-later
// SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
//! Raw-string include literal: unescaped exactly as rust-analyzer
//! reads it.

pub mod holder {
    include!(r"frag.rs");
}
