// SPDX-License-Identifier: GPL-3.0-or-later
// SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
//! Malformed before dead: rustc reports the malformed predicate
//! (no short-circuit past it), so the listing refuses.

#[cfg(foo(bar))]
#[cfg(any())]
pub fn bad() -> u32 {
    0
}

pub fn good() -> u32 {
    1
}
