// SPDX-License-Identifier: GPL-3.0-or-later
// SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
//! Across attributes rustc stops at the first false: a killing cfg
//! silences a later malformed one, and a false `cfg_attr` condition
//! drops its payloads unvalidated. Both stay silent here.

#[cfg(any())]
#[cfg(foo(bar))]
pub fn silent() -> u32 {
    0
}

#[cfg_attr(any(), cfg(foo(bar)))]
pub fn live_attr() -> u32 {
    0
}

pub fn good() -> u32 {
    1
}
