// SPDX-License-Identifier: GPL-3.0-or-later
// SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
//! Fixture observer importing the terminal module itself
//! (layers_resolves_terminal_modules).

use crate::inspect_system::helper;

pub fn scan() -> u64 {
    helper::inside()
}
