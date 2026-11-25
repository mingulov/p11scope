// SPDX-License-Identifier: GPL-3.0-or-later
// SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
//! Fixture: the pre-split parent (moves_accepts_visibility_widened).

fn secret() -> u32 {
    7
}

pub fn caller() -> u32 {
    secret()
}
