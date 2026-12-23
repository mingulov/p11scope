//! SPDX-License-Identifier: GPL-3.0-or-later
//! SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
//! split-from: src/attach.rs
//! The Session's one userspace cursor on the DISCOVERY ring, which the
//! kernel writes, and the items moved off it but not yet dequeued.

use super::*;

owned_state! {
    pub(super) struct DiscoveryCursor {
        /// One cursor over DISCOVERY for all dequeues. The owned mapping is
        /// created lazily and then lives until this Session is dropped.
        discovery_consumer: Option<events::OwnedDiscoveryDrain>,
        /// Items moved off the DISCOVERY ring but not yet dequeued (RB-2).
        discovery_staged: DiscoveryStage,
    }
}

impl DiscoveryCursor {
    pub(super) fn new() -> Self {
        Self {
            discovery_consumer: None,
            discovery_staged: DiscoveryStage::default(),
        }
    }

    /// The retained drain, if anything drained yet. Creates no reader.
    pub(super) fn get(&self) -> Option<&events::OwnedDiscoveryDrain> {
        self.discovery_consumer.as_ref()
    }

    pub(super) fn get_mut(&mut self) -> Option<&mut events::OwnedDiscoveryDrain> {
        self.discovery_consumer.as_mut()
    }

    /// Create the drain on first use; true when this call created it.
    pub(super) fn ensure(
        &mut self,
        lifecycle: Option<&PidLifecycleTap>,
        create: impl FnOnce() -> Result<events::OwnedDiscoveryDrain>,
    ) -> Result<bool> {
        ensure_pid_discovery_consumer_with(&mut self.discovery_consumer, lifecycle, create)
    }

    pub(super) fn staged_len(&self) -> usize {
        self.discovery_staged.len()
    }

    /// Move up to `quantum` items off the ring into the FIFO, under
    /// `shared_cap`. The caller ensured the drain.
    pub(super) fn stage(
        &mut self,
        quantum: usize,
        shared_cap: usize,
    ) -> Result<DiscoveryStageOutcome> {
        let consumer = self
            .discovery_consumer
            .as_mut()
            .context("retained DISCOVERY consumer vanished after creation")?;
        Ok(self
            .discovery_staged
            .stage(quantum, shared_cap, || consumer.dequeue()))
    }

    /// Every staged item, in ring order, leaving the FIFO empty.
    pub(super) fn take_staged(&mut self) -> Vec<events::DiscoveryItem> {
        self.discovery_staged.take()
    }

    /// The oldest staged item.
    pub(super) fn pop_staged(&mut self) -> Option<events::DiscoveryItem> {
        self.discovery_staged.pop()
    }

    /// One quantum bounded by the `stop` position, staged items first. The
    /// caller ensured the drain.
    #[allow(clippy::type_complexity)]
    pub(super) fn collect_to_position(
        &mut self,
        stop: usize,
        quantum: usize,
    ) -> Result<(Vec<p11scope_ebpf_common::DiscoveryRecord>, u64, bool, bool)> {
        let consumer = self
            .discovery_consumer
            .as_mut()
            .context("retained DISCOVERY consumer vanished after creation")?;
        collect_staged_discovery_to_position(&mut self.discovery_staged, consumer, stop, quantum)
    }

    #[cfg(test)]
    pub(super) fn push_staged_malformed_for_test(&mut self) {
        self.discovery_staged
            .items
            .push_front(events::DiscoveryItem::Malformed);
    }
}
