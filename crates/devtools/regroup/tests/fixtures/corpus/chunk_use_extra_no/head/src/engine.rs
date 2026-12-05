//! SPDX-License-Identifier: GPL-3.0-or-later
//! SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
use super::keys::SeedId;
use std::collections::BTreeMap;
use std::io::Read;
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
                ta: BTreeMap::new(),
                tb: SeedId(0),
            },
        }
    }
}
