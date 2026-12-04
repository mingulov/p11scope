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
            },
        }
    }
    fn total(&self) -> u32 {
        self.trace.get() + self.keep
    }
}

pub(super) struct TraceState {
    pub(super) ta: u32,
}

impl TraceState {
    fn get(&self) -> u32 {
        self
            .ta
            .wrapping_add(1)
    }
}
