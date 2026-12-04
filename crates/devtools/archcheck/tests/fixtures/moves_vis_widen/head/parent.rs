// SPDX-License-Identifier: GPL-3.0-or-later
// SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
//! Fixture: the split parent (moves_accepts_visibility_widened).

mod child;

pub(crate) use child::secret;
pub(crate) use child::secret;

pub fn caller() -> u32 {
    secret()
}
