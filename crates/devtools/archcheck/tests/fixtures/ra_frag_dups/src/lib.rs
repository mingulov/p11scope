// SPDX-License-Identifier: GPL-3.0-or-later
// SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
//! Same-named items in sibling inline modules inside one include
//! fragment: positions follow the module suffix, not the first
//! textual match.

pub mod holder {
    include!("frag.rs");
}
