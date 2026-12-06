// SPDX-License-Identifier: GPL-3.0-or-later
// SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
//! A same-file `macro_rules!` shadows the prelude builtin, so a
//! failing call is genuine and refuses.

macro_rules! concat {
    () => {};
}

pub fn good() -> u32 {
    concat!("a", "b");
    1
}
