//! SPDX-License-Identifier: GPL-3.0-or-later
//! SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
//! The one place that starts threads.
#![allow(clippy::disallowed_methods)] // The owner.

use std::thread::{Builder, Scope};

/// A thread builder; name it and spawn from it.
#[inline]
pub(crate) fn builder() -> Builder {
    Builder::new()
}

/// Scoped threads, joined before this returns.
#[inline]
#[track_caller]
pub(crate) fn scope<'env, F, T>(body: F) -> T
where
    F: for<'scope> FnOnce(&'scope Scope<'scope, 'env>) -> T,
{
    std::thread::scope(body)
}
