// SPDX-License-Identifier: GPL-3.0-or-later
// SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
//! Fixture crate root including a cfg-twinned fragment into an
//! inline module (ra_fragment_cfg_siblings...).

pub mod holder {
    include!("frag.rs");
}
