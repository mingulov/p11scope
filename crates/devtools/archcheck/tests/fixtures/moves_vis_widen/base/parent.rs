// SPDX-License-Identifier: GPL-3.0-or-later
// SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
//! Fixture: the split parent (moves_accepts_visibility_widened).

pub(crate) use child::secret;

fn secret() -> u32 {
    7
}

pub fn caller() -> u32 {
    secret()
}
