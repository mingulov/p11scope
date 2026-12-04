// SPDX-License-Identifier: GPL-3.0-or-later
// SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
//! A `cfg_attr` payload that expands to `cfg(feature = "x")`: the
//! feature is mentioned in source, so it joins the union and the
//! item compiles on Linux.

#[cfg_attr(unix, cfg(feature = "x"))]
pub fn nested() -> u32 {
    7
}
