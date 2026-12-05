// SPDX-License-Identifier: GPL-3.0-or-later
// SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
//! cfg-twinned module declarations resolve on the live twin, and a
//! fragment with twinned inline modules descends likewise.

#[cfg(any())]
pub mod twinned;
#[cfg(unix)]
pub mod twinned;

pub mod holder {
    include!("frag.rs");
}
