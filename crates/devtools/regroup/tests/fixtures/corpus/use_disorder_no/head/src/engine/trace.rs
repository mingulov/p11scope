//! SPDX-License-Identifier: GPL-3.0-or-later
//! SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
pub fn helper() -> u32 {
    7
}

use super::super::keys::SeedId;
use std::collections::BTreeMap;

pub(super) struct TraceState {
    pub(super) ta: BTreeMap<u32, u32>,
    pub(super) tb: SeedId,
}
