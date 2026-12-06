// SPDX-License-Identifier: GPL-3.0-or-later
// SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
//! A user macro failing in a body is still a genuine failure:
//! only prelude builtins confine.

macro_rules! maybe {
    () => {};
}

pub fn good() -> u32 {
    maybe!(1, 2);
    1
}
