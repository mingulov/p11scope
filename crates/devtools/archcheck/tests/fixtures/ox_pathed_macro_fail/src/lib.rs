// SPDX-License-Identifier: GPL-3.0-or-later
// SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
//! A pathed macro call that resolves then fails refuses: only
//! single-segment prelude builtins confine.

#[macro_export]
macro_rules! maybe {
    () => {};
}

crate::maybe!(1, 2);

pub fn good() -> u32 {
    1
}
