// SPDX-License-Identifier: GPL-3.0-or-later
// SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
//! A bare star import parses but names no path: the glob target is
//! empty and refuses rather than expanding the importing module.

pub use *;
