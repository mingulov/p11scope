//! SPDX-License-Identifier: GPL-3.0-or-later
//! SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
pub struct Engine {
    keep: u32,
    /// The a counter.
    ta: u32,
    #[cfg(test)]
    tb: u32,
}
impl Engine {
    fn empty() -> Self {
        Self {
            keep: 0,
            ta: 1,
            #[cfg(test)]
            tb: 2,
        }
    }
    fn sum(&self) -> u32 {
        self.ta + self.keep
    }
}
