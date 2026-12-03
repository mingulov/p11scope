// SPDX-License-Identifier: GPL-3.0-or-later
// SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
//! Macro call placement probe.

macro_rules! m {
    () => {
        pub fn made() -> u32 {
            1
        }
    };
}

mod one {
    m!();
}

mod two {}
