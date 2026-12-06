// SPDX-License-Identifier: GPL-3.0-or-later
// SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
//! A function and a unit struct sharing one name collide in the
//! value namespace (rustc E0428): cross-kind duplicates refuse.
//! (Record structs are types-only; see `ra_frag_kinddups`.)

pub fn same() -> u32 {
    1
}

pub struct same;
