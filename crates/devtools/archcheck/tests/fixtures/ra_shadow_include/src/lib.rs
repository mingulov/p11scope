// SPDX-License-Identifier: GPL-3.0-or-later
// SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
//! Unrenamed broken import of `include`: pins how the prelude
//! fallback behaves when an explicit import cannot resolve.

use std::include;

pub mod holder {
    include!("frag.rs");
}
