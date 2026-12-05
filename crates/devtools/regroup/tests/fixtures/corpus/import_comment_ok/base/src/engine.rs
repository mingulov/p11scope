//! SPDX-License-Identifier: GPL-3.0-or-later
//! SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
mod trace;
use self::trace::OldState; // existing
pub struct Engine {
    keep: u32,
    ta: u32,
    tb: u32,
}
impl Engine {
    fn empty() -> Self {
        Self {
            keep: 0,
            ta: 1,
            tb: 2,
        }
    }
    fn sum(&self) -> u32 {
        self.ta + self.tb + self.keep
    }
}
