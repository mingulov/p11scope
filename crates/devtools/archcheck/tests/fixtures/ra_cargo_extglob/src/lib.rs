// SPDX-License-Identifier: GPL-3.0-or-later
// SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
//! Cargo fixture with an external glob: without a sysroot the target
//! never resolves, so the listing refuses instead of guessing.

pub mod inner;

pub use std::*;
