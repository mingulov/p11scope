//! SPDX-License-Identifier: GPL-3.0-or-later
//! SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
//! split-from: src/attach/session.rs

use super::*;

/// One Session's retained drain producers: its native identity
/// domain plus its retained EVENTS domain. Private fields:
/// production builds one only through [`Session::drain_producers`]
/// (which retains both); the drain grant mints through the pair, so
/// a spliced foreign admission refuses at mint instead of pairing.
#[derive(Clone)]
pub(crate) struct SessionDrainProducers {
    pub(in crate::attach) native: crate::attach::capture::NativeDomainId,
    pub(in crate::attach) events: events::EventsDomain,
    /// Whether a journal producer is linked for this lane: only a
    /// linked lane may install key-operation (Joint) feeds. The producers
    /// drain derives this from the Session's retained sealed fact. A
    /// capability, not identity: [`SessionDrainProducers::same_producers`]
    /// ignores it.
    pub(in crate::attach) journal_linked: bool,
}

/// Session-owned Q metadata. No constructor, Clone or Copy permits a caller
/// to manufacture quiescence from ring positions or a terminal summary.
/// This records producer bounds, not a clean prefix, completed drain, process
/// death, or permission to detach. Later reads must remain within the bounds.
pub(crate) struct CollectedFinishQ {
    pub(in crate::attach) producers: SessionDrainProducers,
    pub(in crate::attach) discovery: events::DiscoveryDomain,
    pub(in crate::attach) events: events::EventsConsumptionCut,
    pub(in crate::attach) discovery_positions: aya::maps::ring_buf::RingBufPositions,
    pub(in crate::attach) grant: Option<crate::semantics_objects::journal::SessionDrainGrant>,
}

#[cfg_attr(not(test), allow(dead_code))] // Staged Q API; no machine/terminal consumer is active.
impl CollectedFinishQ {
    pub(crate) fn matches_owner(
        &self,
        producers: &SessionDrainProducers,
        discovery: &events::DiscoveryDomain,
    ) -> bool {
        self.producers.same_producers(producers) && self.discovery.same_allocation(discovery)
    }

    #[cfg(test)]
    pub(crate) fn matches_discovery_drain<S: events::RecordSource>(
        &self,
        producers: &SessionDrainProducers,
        drain: &events::DiscoveryDrain<S>,
    ) -> bool {
        self.producers.same_producers(producers) && drain.same_domain(&self.discovery)
    }

    pub(crate) fn matches_retained_grant(
        &self,
        grant: &crate::semantics_objects::journal::SessionDrainGrant,
    ) -> bool {
        self.grant.as_ref().is_some_and(|retained| {
            retained == grant && retained.matches_producers(&self.producers)
        })
    }

    /// Observation metadata only: Q does not acquire a later admission grant.
    pub(crate) fn observed_without_grant(&self) -> bool {
        self.grant.is_none()
    }

    pub(crate) fn events_stop(&self) -> usize {
        self.events.producer_bound()
    }

    pub(crate) fn discovery_stop(&self) -> usize {
        self.discovery_positions.producer
    }

    pub(crate) fn covers_events_bounds(&self, cut: &events::EventsConsumptionCut) -> bool {
        cut.within_producer_bound(&self.events)
    }

    pub(crate) fn events_at_bound(&self, cut: &events::EventsConsumptionCut) -> bool {
        cut.at_producer_bound(&self.events)
    }
}

/// Private borrowed view. Production supplies only the owning Session's
/// retained fields; tests substitute the native read leaves beneath it.
pub(in crate::attach) struct CollectedFinishQOwner<'a> {
    pub(in crate::attach) gate: &'a StopGate,
    pub(in crate::attach) producers: &'a SessionDrainProducers,
    pub(in crate::attach) discovery: &'a events::DiscoveryDomain,
    pub(in crate::attach) detach: &'a OwnedProducerDetach,
}

pub(in crate::attach) fn validate_collected_finish_q_owner(
    owner: &CollectedFinishQOwner<'_>,
    expected: &SessionDrainProducers,
    grant: Option<&crate::semantics_objects::journal::SessionDrainGrant>,
) -> Result<()> {
    anyhow::ensure!(
        owner.producers.same_producers(expected),
        "collected Finish Q requires the original Session producers"
    );
    anyhow::ensure!(
        matches!(owner.detach, OwnedProducerDetach::NotStarted),
        "collected Finish Q cannot follow producer detach"
    );
    anyhow::ensure!(
        grant.is_none_or(|retained| retained.matches_producers(owner.producers)),
        "collected Finish Q refuses a foreign retained drain grant"
    );
    Ok(())
}

pub(in crate::attach) fn observe_collected_finish_q_with(
    owner: CollectedFinishQOwner<'_>,
    expected: &SessionDrainProducers,
    grant: Option<&crate::semantics_objects::journal::SessionDrainGrant>,
    read_events: impl FnOnce() -> Result<events::EventsConsumptionCut>,
    read_discovery: impl FnOnce() -> Result<aya::maps::ring_buf::RingBufPositions>,
) -> Result<Option<CollectedFinishQ>> {
    validate_collected_finish_q_owner(&owner, expected, grant)?;
    if !owner.gate.quiescent() {
        return Ok(None);
    }
    let events = read_events()?;
    anyhow::ensure!(
        owner.producers.matches_events(events.events()),
        "collected Finish Q refuses another EVENTS allocation"
    );
    let discovery_positions = read_discovery()?;
    anyhow::ensure!(
        discovery_positions.consumer.is_multiple_of(8)
            && discovery_positions.producer.is_multiple_of(8)
            && discovery_positions.capacity != 0
            && discovery_positions.capacity.is_power_of_two()
            && discovery_positions.consumer != usize::MAX
            && discovery_positions.producer != usize::MAX
            && discovery_positions
                .producer
                .checked_sub(discovery_positions.consumer)
                .is_some_and(|unread| unread <= discovery_positions.capacity),
        "collected Finish Q refuses invalid DISCOVERY positions"
    );
    // Q must still hold after BOTH original ring observations. No dequeue,
    // callback, OBJECT_START scrub or lifecycle proof occurs in this observer.
    if !owner.gate.quiescent() {
        return Ok(None);
    }
    Ok(Some(CollectedFinishQ {
        producers: owner.producers.clone(),
        discovery: owner.discovery.clone(),
        events,
        discovery_positions,
        grant: grant.copied(),
    }))
}

impl SessionDrainProducers {
    pub(crate) fn same_producers(&self, other: &Self) -> bool {
        self.native == other.native && self.events.same_allocation(&other.events)
    }

    pub(crate) fn matches_events(&self, events: &events::EventsDomain) -> bool {
        self.events.same_allocation(events)
    }

    /// The retained native domain the admission is checked against.
    pub(crate) fn native_domain(&self) -> crate::attach::capture::NativeDomainId {
        self.native
    }

    /// The retained EVENTS-map identity the grant binds.
    pub(crate) fn events_id(&self) -> u64 {
        self.events.id()
    }

    /// Whether a journal producer is linked for this lane, as derived by
    /// the producers drain from the Session's retained sealed fact.
    pub(crate) fn journal_linked(&self) -> bool {
        self.journal_linked
    }

    /// Pair one scene's genuine test producers: its fixture's minted
    /// native domain plus its retained test EVENTS domain. The
    /// common-owner check still runs at mint — this pairs values, it
    /// never authorizes a splice. Linked, like the test sealer, so the
    /// Joint suites keep exercising the linked 0.6.0 world.
    #[cfg(test)]
    pub(crate) fn test_pair(
        native: crate::attach::capture::NativeDomainId,
        events: events::EventsDomain,
    ) -> Self {
        Self {
            native,
            events,
            journal_linked: true,
        }
    }

    /// Pair one scene's genuine test producers for the unlinked v0.5.0
    /// world: no journal producer, so the Joint birth path bars and the
    /// lane stays S1-only with one disclosure.
    #[cfg(test)]
    pub(crate) fn test_pair_unlinked(
        native: crate::attach::capture::NativeDomainId,
        events: events::EventsDomain,
    ) -> Self {
        Self {
            native,
            events,
            journal_linked: false,
        }
    }
}

impl Session {
    /// Observe this Session's actual producer Q without consuming either
    /// retained ring. A pending result retains all Session ownership.
    #[allow(dead_code)] // No machine/terminal activation in this slice.
    pub(crate) fn observe_collected_finish_q(
        &mut self,
        expected: &SessionDrainProducers,
        grant: Option<&crate::semantics_objects::journal::SessionDrainGrant>,
    ) -> Result<Option<CollectedFinishQ>> {
        let producers = self
            .drain_producers()
            .context("collected Finish Q has no retained native domain")?;
        {
            let owner = CollectedFinishQOwner {
                gate: &self.stop_gate,
                producers: &producers,
                discovery: &self.discovery_domain,
                detach: &self.producer_detach,
            };
            validate_collected_finish_q_owner(&owner, expected, grant)?;
            if !owner.gate.quiescent() {
                return Ok(None);
            }
        }
        self.ensure_events_consumer()?;
        self.ensure_discovery_consumer()?;
        let events = self
            .events_consumer
            .as_ref()
            .context("retained EVENTS consumer vanished during Q observation")?;
        let discovery = self
            .discovery_consumer
            .as_ref()
            .context("retained DISCOVERY consumer vanished during Q observation")?;
        observe_collected_finish_q_with(
            CollectedFinishQOwner {
                gate: &self.stop_gate,
                producers: &producers,
                discovery: &self.discovery_domain,
                detach: &self.producer_detach,
            },
            expected,
            grant,
            || {
                events
                    .consumption_cut()
                    .map_err(|reason| anyhow!("collected Finish EVENTS cut refused: {reason:?}"))
            },
            || Ok(events::discovery_drain_positions(discovery)),
        )
    }

    /// Same retained Session and current native Q only. This is not evidence
    /// of completed drain, clean prefix, process death or detach permission.
    #[allow(dead_code)] // Pending-at-Q forwarding remains inactive in the ordinary driver.
    pub(crate) fn matches_collected_finish_q(&self, q: &CollectedFinishQ) -> bool {
        matches!(self.producer_detach, OwnedProducerDetach::NotStarted)
            && self.stop_gate.quiescent()
            && self
                .drain_producers()
                .as_ref()
                .is_some_and(|producers| q.matches_owner(producers, &self.discovery_domain))
    }
}
