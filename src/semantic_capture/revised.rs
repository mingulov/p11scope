//! SPDX-License-Identifier: GPL-3.0-or-later
//! SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
//! A value that counts its mutable borrows.

/// A value with a revision that moves on every mutable borrow. The
/// cadence cursor keeps a scan it already paid for across a service
/// yield only while the router it was taken against is untouched:
/// any `&mut` use by a tick, a take or another entry moves the
/// revision, and the cursor withholds the stale result instead of
/// committing it. Shared reads leave the revision alone.
pub(super) struct Revised<T> {
    value: T,
    revision: u64,
}

impl<T> Revised<T> {
    pub(super) fn new(value: T) -> Self {
        Self { value, revision: 0 }
    }
    pub(super) fn revision(this: &Self) -> u64 {
        this.revision
    }
}

impl<T> std::ops::Deref for Revised<T> {
    type Target = T;
    fn deref(&self) -> &T {
        &self.value
    }
}

impl<T> std::ops::DerefMut for Revised<T> {
    fn deref_mut(&mut self) -> &mut T {
        self.revision = self.revision.wrapping_add(1);
        &mut self.value
    }
}
