// SPDX-License-Identifier: GPL-3.0-or-later
// SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
//! Duplicate methods in one trait refuse (rustc E0428).

pub trait T {
    fn f() -> u32;
    fn f() -> u32;
}
