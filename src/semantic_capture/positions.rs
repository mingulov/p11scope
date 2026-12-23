//! SPDX-License-Identifier: GPL-3.0-or-later
//! SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
//! Which collection position is minted next, and whether the allocator is
//! exhausted.

owned_state! {
    pub(super) struct Positions {
        next_token: u64,
        exhausted: bool,
    }
}

impl Positions {
    pub(super) fn new() -> Self {
        Self {
            next_token: 1,
            exhausted: false,
        }
    }

    pub(super) fn allocate(&mut self) -> Option<u64> {
        if self.exhausted {
            return None;
        }
        let next = self
            .next_token
            .checked_add(1)
            .filter(|_| self.next_token != 0)?;
        let position = self.next_token;
        self.next_token = next;
        Some(position)
    }

    /// The position the next allocation returns: every lower one was minted.
    pub(super) fn next(&self) -> u64 {
        self.next_token
    }

    /// Latch exhaustion; it never clears.
    pub(super) fn latch_exhausted(&mut self) {
        self.exhausted = true;
    }

    pub(super) fn exhausted(&self) -> bool {
        self.exhausted
    }
}
