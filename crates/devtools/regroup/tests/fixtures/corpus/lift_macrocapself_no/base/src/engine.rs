//! SPDX-License-Identifier: GPL-3.0-or-later
//! SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
pub struct Engine {
    keep: u32,
    trace: TraceState,
}
impl Engine {
    fn marker() -> u32 {
        1
    }
    fn empty() -> Self {
        Self {
            keep: 0,
            trace: TraceState {
                ta: 1,
                tb: 2,
            },
        }
    }
    fn sum(&self) -> u32 {
        dbg!(Self::marker());
        self.trace.ta + self.trace.tb
    }
    fn total(&self) -> u32 {
        self.sum() + self.keep
    }
}

impl TraceState {
    fn marker() -> u32 {
        2
    }
}

pub(super) struct TraceState {
    pub(super) ta: u32,
    pub(super) tb: u32,
}
