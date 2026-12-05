// SPDX-License-Identifier: GPL-3.0-or-later
// SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
//! Fixture crate root including a malformed-cfg fragment
//! (ra_fragment_cfg_malformed_refuses).

pub mod holder {
    include!("frag.rs");
}
