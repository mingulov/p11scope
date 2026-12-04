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
    fn helper(&self) -> u32 {
        self.trace.ta
    }
    fn total(&self) -> u32 {
        self.trace.sum() + self.keep
    }
}

pub(super) struct TraceState {
    pub(super) ta: u32,
    pub(super) tb: u32,
}

impl TraceState {
    fn sum(&self) -> u32 {
        self.helper() + self.tb
    }
}
