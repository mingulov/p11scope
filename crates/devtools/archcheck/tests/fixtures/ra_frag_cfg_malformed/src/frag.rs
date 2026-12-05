// SPDX-License-Identifier: GPL-3.0-or-later
// SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
pub struct S;
impl S {
    pub fn same() -> u32 {
        1
    }
}
#[cfg(not(a, b))]
pub fn bad() -> u32 {
    0
}
