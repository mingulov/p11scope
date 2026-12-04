// SPDX-License-Identifier: GPL-3.0-or-later
// SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
//! Fixture: declaration gated by a `cfg_attr` payload expanding to
//! `cfg(feature = "x")` (moves_cfg_attr_payload).

#[cfg_attr(unix, cfg(feature = "x"))]
mod child;
