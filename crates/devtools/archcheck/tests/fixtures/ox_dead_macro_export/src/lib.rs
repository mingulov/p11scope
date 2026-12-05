// SPDX-License-Identifier: GPL-3.0-or-later
// SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
//! cfg-dead modules never export macros (GLM fix2 #1).

pub fn live() -> u32 {
    1
}

#[cfg(any())]
pub mod dead {
    #[macro_export]
    macro_rules! m {
        () => {};
    }
}
