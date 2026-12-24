//! SPDX-License-Identifier: GPL-3.0-or-later
//! SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
//!
//! One account for the work that a file makes. A limit for each loop does not
//! bound a file that is made to run many loops up to their limits; everything
//! that a file can repeat spends from one account instead.

use std::cell::Cell;

#[derive(Debug)]
pub(crate) struct Work {
    left: Cell<Option<u64>>,
}

/// The account is empty, now and for every later request.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct Spent;

impl Work {
    pub fn new(units: u64) -> Self {
        Self {
            left: Cell::new(Some(units)),
        }
    }

    pub fn spend(&self, units: u64) -> Result<(), Spent> {
        let left = self.left.get().and_then(|left| left.checked_sub(units));
        self.left.set(left);
        left.map(|_| ()).ok_or(Spent)
    }

    pub fn check(&self) -> Result<(), Spent> {
        self.left.get().map(|_| ()).ok_or(Spent)
    }
}
