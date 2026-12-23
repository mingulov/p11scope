//! SPDX-License-Identifier: GPL-3.0-or-later
//! SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>

use super::*;

owned_state! {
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
        drain_pins: BTreeMap<u64, u64>,
        /// Frozen resource-custody Session pair. This binds no semantic drain,
        /// closure, key, birth or H0 authority; those retain their real minters.
        resource_producers: Option<crate::attach::SessionDrainProducers>,
    }
}

impl SessionPins {
    /// Retain the first resource producers; later ones must be the same.
    pub(super) fn bind_producers(
        &mut self,
        producers: &crate::attach::SessionDrainProducers,
    ) -> bool {
        match &self.resource_producers {
            Some(retained) => retained.same_producers(producers),
            None => {
                self.resource_producers = Some(producers.clone());
                true
            }
        }
    }

    pub(super) fn producers(&self) -> Option<&crate::attach::SessionDrainProducers> {
        self.resource_producers.as_ref()
    }

    /// Pin one attested domain to its EVENTS map. A single adapter has one
    /// ordered EVENTS/clock namespace; native domains may share that drain,
    /// never independent drains.
    pub(super) fn pin_drain(
        &mut self,
        domain_tag: u64,
        events_id: u64,
    ) -> Result<(), DrainBindRefusal> {
        if self.drain_pins.values().any(|pinned| *pinned != events_id) {
            return Err(DrainBindRefusal::DrainConflict);
        }
        match self.drain_pins.get(&domain_tag) {
            Some(pinned) if *pinned == events_id => Ok(()),
            Some(_) => Err(DrainBindRefusal::DrainConflict),
            None => {
                self.drain_pins.insert(domain_tag, events_id);
                Ok(())
            }
        }
    }

    /// The EVENTS map this domain is pinned to.
    pub(super) fn drain_of(&self, domain_tag: u64) -> Option<u64> {
        self.drain_pins.get(&domain_tag).copied()
    }

    /// Whether any domain is pinned to this EVENTS map.
    pub(super) fn has_drain(&self, events_id: u64) -> bool {
        self.drain_pins.values().any(|pinned| *pinned == events_id)
    }

    pub(super) fn new() -> Self {
        Self {
            drain_pins: BTreeMap::new(),
            resource_producers: None,
        }
    }
}
