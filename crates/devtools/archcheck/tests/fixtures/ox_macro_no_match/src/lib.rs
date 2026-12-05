// SPDX-License-Identifier: GPL-3.0-or-later
// SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
//! A macro call matching no arm refuses (invalid Rust).

macro_rules! only_empty {
    () => {};
}

only_empty!(unexpected);

pub fn live() -> u32 {
    1
}
