// SPDX-License-Identifier: GPL-3.0-or-later
// SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
//! Trait glob target (never expanded: trait globs refuse).

pub trait Things {
    fn thing(&self) -> u32;
}
