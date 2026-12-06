// SPDX-License-Identifier: GPL-3.0-or-later
// SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
//! Duplicate declarations refuse (rustc E0428).

pub fn f() -> u32 {
    1
}

pub fn f() -> u32 {
    2
}
