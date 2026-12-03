//! SPDX-License-Identifier: GPL-3.0-or-later
//! SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
use self::loader::LoaderState;
use self::trace::TraceState;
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
                tb: 2,
            },
        }
    }
}
