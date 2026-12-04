//! SPDX-License-Identifier: GPL-3.0-or-later
//! SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
pub struct Engine {
    keep: u32,
    trace: TraceState,
    loader: LoaderState,
}
impl Engine {
    fn empty() -> Self {
        Self {
            keep: 0,
            trace: TraceState {
                ta: 1,
            },
            loader: LoaderState {
                la: 2,
            },
        }
    }
}

pub(super) struct TraceState {
    pub(super) ta: u32,
}

pub(super) struct LoaderState {
    pub(super) la: u32,
}

impl TraceState {
    fn bad(&self) -> u32 {
        self.ta + self.la
    }
}
