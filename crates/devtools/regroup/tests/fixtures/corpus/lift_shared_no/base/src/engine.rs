//! SPDX-License-Identifier: GPL-3.0-or-later
//! SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
pub struct Engine {
    keep: u32,
    ta: u32,
    la: u32,
}
impl Engine {
    fn empty() -> Self {
        Self {
            keep: 0,
            ta: 1,
            la: 2,
        }
    }
    fn bad(&self) -> u32 {
        self.ta + self.la
    }
}
