// SPDX-License-Identifier: GPL-3.0-or-later
// SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
//! Fixture crate whose first item follows only comments: its line is
//! the documentation line, not the file top.

/// Doc first.
pub fn first() -> u32 {
    1
}
