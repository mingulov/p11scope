// SPDX-License-Identifier: GPL-3.0-or-later
// SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
//! Manifested twin of `ra_bin`: with both roots present under cargo,
//! the library wins root selection.

pub fn from_lib() -> u32 {
    1
}
