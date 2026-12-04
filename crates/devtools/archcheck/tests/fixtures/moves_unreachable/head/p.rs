// SPDX-License-Identifier: GPL-3.0-or-later
// SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
//! Fixture: windows-gated include (moves_unreachable).

#[cfg(windows)]
include!("frag.rs");

pub fn g() -> u32 {
    1
}
