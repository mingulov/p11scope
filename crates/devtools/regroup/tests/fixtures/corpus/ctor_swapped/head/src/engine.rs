//! SPDX-License-Identifier: GPL-3.0-or-later
//! SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
use self::trace::TraceState;
pub struct Engine {
    keep: u32,
    trace: TraceState,
}
impl Engine {
    fn empty() -> Self {
        Self {
            keep: 0,
            trace: TraceState {
                tb: 2,
                ta: 1,
            },
        }
    }
    fn sum(&self) -> u32 {
        self.trace.ta + self.trace.tb + self.keep
    }
}
