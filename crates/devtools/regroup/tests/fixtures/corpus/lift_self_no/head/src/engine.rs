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
                tb: 2,
            },
        }
    }
    fn total(&self) -> u32 {
        self.trace.sum() + self.keep
    }
    fn seed() -> u32 {
        7
    }
}

pub(super) struct TraceState {
    pub(super) ta: u32,
    pub(super) tb: u32,
}

impl TraceState {
    fn sum(&self) -> u32 {
        Self::seed() + self.ta + self.tb
    }
}
