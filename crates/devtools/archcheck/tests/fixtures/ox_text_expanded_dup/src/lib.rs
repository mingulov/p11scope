// SPDX-License-Identifier: GPL-3.0-or-later
// SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
//! Textual plus generated duplicate refuses (E0252).

pub fn t1() -> u32 {
    1
}

pub fn t2() -> u32 {
    2
}

macro_rules! m {
    () => {
        pub use crate::t2 as dup;
    };
}

pub use crate::t1 as dup;
m!();
