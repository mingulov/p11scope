// SPDX-License-Identifier: GPL-3.0-or-later
// SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
//! cfg-dead trait-alias twin stays out (GLM fix2 #2).
//!
//! NOTE: trait aliases are nightly-only (E0658); rustc-stable
//! rejects this fixture. Not part of the compiler oracle; the
//! tool models trait aliases deliberately (pinned behavior).

pub fn live() -> u32 {
    1
}

pub mod holder {
    pub trait Cloneable: Clone {}

    #[cfg(any())]
    pub trait DeadAlias = Cloneable;

    #[cfg(unix)]
    pub trait LiveAlias = Cloneable;
}
