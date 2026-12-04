// SPDX-License-Identifier: GPL-3.0-or-later
// SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
//! Fragment root: `frag.rs` pastes every item kind into `holder`, and
//! `Outer` anchors a cross-module impl inside the fragment.

pub struct Outer;

pub mod holder {
    include!("frag.rs");
}
