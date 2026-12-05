//! SPDX-License-Identifier: GPL-3.0-or-later
//! SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
pub fn helper() -> u32 {
    7
}

pub(super) struct TraceState {
    pub(super) ta: Option<Self>,
    pub(super) tb: u32,
}
