// SPDX-License-Identifier: GPL-3.0-or-later
// SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
//! Malformed cfg on a file-module declaration refuses (SG fix2 F4).

#[cfg(bogus(x))]
pub mod m;

pub fn good() -> u32 {
    1
}
