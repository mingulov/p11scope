// SPDX-License-Identifier: GPL-3.0-or-later
// SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
//! Live include of a fragment with inner attrs refuses (rustc: inner
//! attribute not permitted in this context).

include!("frag.rs");

pub fn good() -> u32 {
    1
}
