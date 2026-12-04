// SPDX-License-Identifier: GPL-3.0-or-later
// SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
//! Fixture crate root with a trait glob: `use Trait::*` is unstable
//! (E0658), so the listing refuses instead of guessing.

pub mod inner;

pub use inner::Things::*;
