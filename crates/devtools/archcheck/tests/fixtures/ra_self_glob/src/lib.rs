// SPDX-License-Identifier: GPL-3.0-or-later
// SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
//! Root half of the `self::*` glob: names here must not leak into `mid`.

pub mod mid;

pub fn top() -> u32 {
    1
}
