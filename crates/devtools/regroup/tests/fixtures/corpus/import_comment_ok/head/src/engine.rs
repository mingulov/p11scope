//! SPDX-License-Identifier: GPL-3.0-or-later
//! SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
mod trace;
use self::trace::{OldState, TraceState};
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
    fn sum(&self) -> u32 {
        self.trace.ta + self.trace.tb + self.keep
    }
}
