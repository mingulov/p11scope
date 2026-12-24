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

    /// Exhaustion was seen. It latches and never clears. The first time,
    /// the last position that can still be minted goes to the loss it
    /// names (the inner `None`: none is left); later calls get `None`.
    pub(super) fn exhaust(&mut self) -> Option<Option<u64>> {
        if self.exhausted {
            return None;
        }
        let position = self.allocate();
        self.exhausted = true;
        Some(position)
    }

    pub(super) fn exhausted(&self) -> bool {
        self.exhausted
    }
}
