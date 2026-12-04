// SPDX-License-Identifier: GPL-3.0-or-later
// SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
//! Same name in two namespaces inside one include fragment: the
//! function and the struct each keep their own line.

pub mod holder {
    include!("frag.rs");
}
