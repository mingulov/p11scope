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
                ta: Vec::from([
                    1,
                    2,
                ]),
                tb: None,
            },
        }
    }
}

pub(super) struct TraceState {
    pub(super) ta: Vec<u32>,
    pub(super) tb: Option<String>,
}
