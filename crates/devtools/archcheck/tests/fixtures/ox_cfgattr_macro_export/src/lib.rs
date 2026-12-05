// SPDX-License-Identifier: GPL-3.0-or-later
// SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
//! `cfg_attr`-gated `macro_export` lists when active (SG fix2 F3).

pub fn live() -> u32 {
    1
}

#[cfg_attr(unix, macro_export)]
macro_rules! gated_macro {
    () => {};
}
