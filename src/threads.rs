//! SPDX-License-Identifier: GPL-3.0-or-later
//! SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
//! The one place that starts threads.

use std::thread::{Builder, JoinHandle, Scope};

/// A thread builder; name it and spawn from it.
#[inline]
pub(crate) fn builder() -> Builder {
    Builder::new()
}

/// An unnamed thread. Panics when the thread cannot be created; use
/// [`builder`] to handle that.
#[inline]
#[track_caller]
pub(crate) fn spawn<F, T>(body: F) -> JoinHandle<T>
where
    F: FnOnce() -> T + Send + 'static,
    T: Send + 'static,
{
    std::thread::spawn(body)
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
