//! SPDX-License-Identifier: GPL-3.0-or-later
//! SPDX-FileCopyrightText: 2026 Denis Mingulov
//! split-from: src/events.rs

use super::*;

/// The session's single retained consumer for the private live-discovery ring.
/// It owns a duplicate descriptor and its mappings, while malformed records
/// remain deliberately independent from the public call-event transport.
pub(crate) type OwnedDiscoveryDrain = DiscoveryDrain<aya::maps::RingBuf<MapData>>;

pub(crate) struct DiscoveryDrain<S> {
    pub(super) source: S,
    /// Records taken off the DISCOVERY ring through `dequeue` or the
    /// bounded poll, malformed ones included: the userspace half of the
    /// per-ring cross-check. Session staging pops via `dequeue`, so
    /// staged-but-unapplied items are already counted here.
    pub(super) consumed: u64,
    /// `consumed` at the last read that found the ring truly empty. A read
    /// that found nothing behind a reserved but uncommitted head does not
    /// count.
    pub(super) drained_at: Option<u64>,
    pub(super) _domain: Option<DiscoveryDomain>,
    pub(super) trace_tap: Option<ProofTap>,
    pub(super) pid_lifecycle_tap: Option<crate::attach::PidLifecycleTap>,
}

impl OwnedDiscoveryDrain {
    pub(crate) fn for_session(ebpf: &Ebpf, domain: &DiscoveryDomain) -> Result<Self> {
        let ring = crate::bpf_maps::rings::discovery::reader(ebpf, &domain.0)?;
        Ok(Self::new(ring, Some(domain.clone())))
    }
}

impl<S: RecordSource> DiscoveryDrain<S> {
    fn new(source: S, domain: Option<DiscoveryDomain>) -> Self {
        Self {
            source,
            consumed: 0,
            drained_at: None,
            _domain: domain,
            trace_tap: None,
            pid_lifecycle_tap: None,
        }
    }

    #[cfg(test)]
    pub(crate) fn same_domain(&self, expected: &DiscoveryDomain) -> bool {
        self._domain
            .as_ref()
            .is_some_and(|held| held.same_allocation(expected))
    }
    pub(crate) fn attach_pid_lifecycle_tap(
        &mut self,
        tap: crate::attach::PidLifecycleTap,
    ) -> Result<(), crate::attach::PidContinuityRefusal> {
        if !self
            ._domain
            .as_ref()
            .is_some_and(|domain| tap.matches_domain(domain))
            || self
                .pid_lifecycle_tap
                .as_ref()
                .is_some_and(|installed| !installed.same_observer(&tap))
        {
            tap.observe_failure();
            if let Some(installed) = &self.pid_lifecycle_tap {
                installed.observe_failure();
            }
            return Err(crate::attach::PidContinuityRefusal::Domain);
        }
        self.pid_lifecycle_tap = Some(tap);
        Ok(())
    }

    pub(crate) fn attach_trace_tap(
        &mut self,
        tap: ProofTap,
    ) -> Result<(), crate::attach::detailed_identity::TraceProofUnknown> {
        if !self
            ._domain
            .as_ref()
            .is_some_and(|domain| tap.matches_discovery(domain))
        {
            return Err(crate::attach::detailed_identity::TraceProofUnknown::DomainMismatch);
        }
        self.trace_tap = Some(tap);
        Ok(())
    }
    #[cfg(test)]
    pub(crate) fn over_domain(source: S, domain: DiscoveryDomain) -> Self {
        Self::new(source, Some(domain))
    }

    #[cfg(test)]
    pub(crate) fn over(source: S) -> Self {
        Self::new(source, None)
    }

    #[cfg(test)]
    pub(crate) fn source(&self) -> &S {
        &self.source
    }

    #[cfg(test)]
    pub(crate) fn domain_id(&self) -> u64 {
        self._domain.as_ref().map_or(0, DiscoveryDomain::id)
    }

    /// Records this drain took off the DISCOVERY ring so far, malformed
    /// ones included. Session staging pops via `dequeue`, so staged but
    /// unapplied items are already counted.
    pub(crate) fn consumed(&self) -> u64 {
        self.consumed
    }

    /// `consumed` at the last read that found the ring empty, or `None` if
    /// no read has.
    pub(crate) fn drained_at(&self) -> Option<u64> {
        self.drained_at
    }

    pub(crate) fn dequeue(&mut self) -> Option<DiscoveryItem>
    where
        S: BoundedRecordSource,
    {
        self.dequeue_with_clock(crate::attach::monotonic_ns)
    }

    pub(super) fn dequeue_with_clock(
        &mut self,
        clock: impl FnOnce() -> Option<u64>,
    ) -> Option<DiscoveryItem>
    where
        S: BoundedRecordSource,
    {
        let pid_started = self
            .pid_lifecycle_tap
            .as_ref()
            .and_then(|tap| tap.begin_read(clock()));
        let started = self.trace_tap.as_ref().and_then(|tap| tap.read_started());
        let decoded = self
            .source
            .next_record()
            .map(|item| DiscoveryItem::decode(&item));
        if decoded.is_some() {
            self.consumed = self.consumed.saturating_add(1);
        }
        // One read of the positions serves the drain mark and both taps. A
        // drain without its domain reads none.
        let empty_positions = if decoded.is_none() && self._domain.is_some() {
            Some(self.source.positions())
        } else {
            None
        };
        if empty_positions
            .as_ref()
            .is_some_and(|positions| positions.producer == positions.consumer)
        {
            self.drained_at = Some(self.consumed);
        }
        // Observe the first raw consumption before any caller can stage or hold it.
        if let Some(tap) = &self.pid_lifecycle_tap {
            match &decoded {
                Some(DiscoveryItem::Record(record)) => tap.observe_record(record),
                Some(DiscoveryItem::Malformed) => tap.observe_malformed(),
                None => {
                    let positions = empty_positions.expect("empty observed cursor");
                    tap.observe_empty(pid_started, positions.producer, positions.consumer);
                }
            }
        }
        if let Some(tap) = &self.trace_tap {
            match &decoded {
                Some(DiscoveryItem::Record(record)) => tap.observe_discovery(record),
                Some(DiscoveryItem::Malformed) => tap.observe_failure(),
                None => {
                    let positions = empty_positions.expect("empty observed cursor");
                    tap.observe_empty(started, positions.producer == positions.consumer);
                }
            }
        }
        decoded
    }

    pub(crate) fn invalidate_pid_lifecycle_terminal(&self) {
        if let Some(tap) = &self.pid_lifecycle_tap {
            tap.invalidate_terminal();
        }
    }
}

/// The DISCOVERY ring's current producer/consumer positions, for reading
/// the Q stop positions after quiescence is proven.
pub(crate) fn discovery_drain_positions<S: BoundedRecordSource>(
    drain: &DiscoveryDrain<S>,
) -> aya::maps::ring_buf::RingBufPositions {
    drain.source.positions()
}

/// The DISCOVERY ring still holds unconsumed bytes. Read after a dequeue
/// came back empty, it means the head is reserved but not committed, and
/// records committed behind it stay invisible: that empty read did not
/// drain the ring. Only the drain advances `consumer` and `producer` only
/// grows, so `consumer == producer` proves the ring was empty at the read.
pub(crate) fn discovery_head_pending<S: BoundedRecordSource>(drain: &DiscoveryDrain<S>) -> bool {
    let positions = drain.source.positions();
    positions.producer != positions.consumer
}

/// Unconsumed DISCOVERY bytes at these positions: what the producer
/// reserved minus what the drain consumed. The lifecycle high-water is
/// the maximum of this sample across a drain.
pub(crate) fn discovery_pending_bytes(positions: aya::maps::ring_buf::RingBufPositions) -> u64 {
    (positions.producer as u64).saturating_sub(positions.consumer as u64)
}

/// Drains one bounded discovery quantum up to the producer `stop`
/// position read at Q; see [`read_records_to`]. An empty end is reported to
/// the proof with the time before the read that found it.
pub(crate) fn poll_discovery_to_position<S: BoundedRecordSource>(
    drain: &mut DiscoveryDrain<S>,
    stop: usize,
    quantum: Option<usize>,
    mut f: impl FnMut(DiscoveryItem) -> ControlFlow<()>,
) -> Result<(bool, bool)> {
    drain.invalidate_pid_lifecycle_terminal();
    let DiscoveryDrain {
        source,
        consumed,
        trace_tap,
        ..
    } = drain;
    let tap = trace_tap.as_ref();
    let mut started = tap.and_then(ProofTap::read_started);
    let ended = read_records_to(source, stop, quantum, tap, |bytes| {
        *consumed = consumed.saturating_add(1);
        let item = DiscoveryItem::decode(bytes);
        if let Some(tap) = tap {
            match &item {
                DiscoveryItem::Record(record) => tap.observe_discovery(record),
                DiscoveryItem::Malformed => tap.observe_failure(),
            }
        }
        f(item)?;
        started = tap.and_then(ProofTap::read_started);
        ControlFlow::Continue(())
    })?;
    if let (Some(tap), (post_q_record, false)) = (tap, ended) {
        tap.observe_empty(started, !post_q_record);
    }
    Ok(ended)
}
