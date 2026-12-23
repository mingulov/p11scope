//! SPDX-License-Identifier: GPL-3.0-or-later
//! SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>

use super::*;

/// The Session this adapter serves: its drains and producers.
pub(super) struct SessionPins {
    /// The Session drains this adapter serves, one EVENTS-map identity
    /// per attested native domain, bound exclusively by Session
    /// authority ([`JournalAdapter::bind_session_drain`]) before any
    /// collection. Presentation never pins: a drain whose EVENTS-map
    /// identity is not bound to an attested domain consumes nothing
    /// even when presented first, and a seal under a key whose domain
    /// binds another EVENTS identity refuses. Bounded by the attested
    /// domains (a subset of the key table).
    pub(super) drain_pins: BTreeMap<u64, u64>,
    /// Frozen resource-custody Session pair. This binds no semantic drain,
    /// closure, key, birth or H0 authority; those retain their real minters.
    pub(super) resource_producers: Option<crate::attach::SessionDrainProducers>,
}

impl SessionPins {
    pub(super) fn new() -> Self {
        Self {
            drain_pins: BTreeMap::new(),
            resource_producers: None,
        }
    }
}
