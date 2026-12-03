// SPDX-License-Identifier: GPL-3.0-or-later
// SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
//! Fixture crate root including a fragment into an inline module:
//! the fragment items list under the including module with
//! fragment file positions.

pub mod holder {
    include!("frag.rs");
}
