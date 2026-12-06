// SPDX-License-Identifier: GPL-3.0-or-later
// SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
#![cfg(unix)]

pub fn hidden() -> u32 {
    0
}

pub use crate::good as smuggled;
