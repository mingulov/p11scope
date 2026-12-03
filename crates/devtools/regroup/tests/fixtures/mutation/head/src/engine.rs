//! SPDX-License-Identifier: GPL-3.0-or-later
//! SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
pub struct Engine {
    keep: u32,
    trace: TraceState,
}
impl Engine {
    fn empty() -> Self {
        Self {
            keep: 0,
            trace: TraceState {
                ta: 1,
                #[cfg(test)]
                tb: 2,
            },
        }
    }
    fn sum(&self) -> u32 {
        self.trace.ta + self.keep
    }
}

pub(super) struct TraceState {
    /// The a counter.
    pub(super) ta: u32,
    #[cfg(test)]
    pub(super) tb: u32,
}
