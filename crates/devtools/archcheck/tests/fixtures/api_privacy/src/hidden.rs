// SPDX-License-Identifier: GPL-3.0-or-later
// SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
//! Fixture private module (api_respects_privacy_and_path_attr).

pub fn secret() -> u32 {
    7
}

pub struct Buried {
    pub field: u32,
}

// A re-export inside a private module stays out of the inventory,
// even though it resolves.
pub use crate::exposed;

#[macro_export]
macro_rules! leaked {
    () => {
        0
    };
}
