//! SPDX-License-Identifier: GPL-3.0-or-later
//! SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
//! split-from: src/attach.rs
//! The Session's one userspace cursor on the EVENTS ring, which the kernel
//! writes. No other code holds a reader of it.

use super::*;

owned_state! {
    pub(super) struct EventsCursor {
        /// The session's single retained `EVENTS` consumer, built once from
        /// the retained domain descriptor on first drain and reused by every
        /// later poll. It owns a duplicated descriptor plus its mappings, so
        /// it never borrows `ebpf`; `None` until the first drain keeps
        /// metrics-mode sessions (which never drain) free of reader setup.
        events_consumer: Option<events::OwnedDrain>,
    }
}

impl EventsCursor {
    pub(super) fn new() -> Self {
        Self {
            events_consumer: None,
        }
    }

    /// The retained drain, if anything drained yet. Creates no reader.
    pub(super) fn get(&self) -> Option<&events::OwnedDrain> {
        self.events_consumer.as_ref()
    }

    pub(super) fn get_mut(&mut self) -> Option<&mut events::OwnedDrain> {
        self.events_consumer.as_mut()
    }

    /// Retain the first drain.
    pub(super) fn install(&mut self, consumer: events::OwnedDrain) {
        self.events_consumer = Some(consumer);
    }
}
