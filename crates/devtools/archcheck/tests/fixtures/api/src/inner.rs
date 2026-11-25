// SPDX-License-Identifier: GPL-3.0-or-later
// SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
//! Fixture child module (api_lists_public_items).

pub struct Helper {
    pub ready: bool,
}

impl Helper {
    pub fn help() -> u32 {
        1
    }
}
