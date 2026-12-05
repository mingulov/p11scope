// SPDX-License-Identifier: GPL-3.0-or-later
// SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
#![cfg(foo(bar))]

pub fn hidden() -> u32 {
    0
}
