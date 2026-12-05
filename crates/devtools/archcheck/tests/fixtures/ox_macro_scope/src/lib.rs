// SPDX-License-Identifier: GPL-3.0-or-later
// SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
//! Macro visibility in resolved scope (design probe P8).

#[macro_export]
macro_rules! exported {
    () => {};
}

macro_rules! local {
    () => {};
}

pub fn live() -> u32 {
    1
}
