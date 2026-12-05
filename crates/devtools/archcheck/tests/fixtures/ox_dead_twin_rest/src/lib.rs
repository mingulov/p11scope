// SPDX-License-Identifier: GPL-3.0-or-later
// SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
//! cfg-dead extern-crate twin stays out (GLM fix2 #2).

pub fn live() -> u32 {
    1
}

#[cfg(any())]
pub extern crate std as dead_std;

#[cfg(unix)]
pub extern crate std as live_std;
