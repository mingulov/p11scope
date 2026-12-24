//! SPDX-License-Identifier: GPL-3.0-or-later
//! SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
//! split-from: src/events.rs

use super::*;
use crate::bpf_maps::rings::{self, RetainedRing};

/// Retains one live EVENTS map so its kernel ID cannot be reused while history survives.
#[derive(Clone)]
pub(crate) struct EventsDomain(pub(super) Arc<RetainedRing>);

impl EventsDomain {
    pub(crate) fn from_events(ebpf: &Ebpf) -> Result<Self> {
        Ok(Self(Arc::new(rings::events::retain(ebpf)?)))
    }
    pub(crate) fn same_allocation(&self, other: &Self) -> bool {
        Arc::ptr_eq(&self.0, &other.0)
    }
    pub(crate) fn id(&self) -> u64 {
        self.0.id()
    }
}

/// Retains the exact DISCOVERY map independently of the loaded BPF object.
#[derive(Clone)]
pub(crate) struct DiscoveryDomain(pub(super) Arc<RetainedRing>);

impl DiscoveryDomain {
    pub(crate) fn from_discovery(ebpf: &Ebpf) -> Result<Self> {
        Ok(Self(Arc::new(rings::discovery::retain(ebpf)?)))
    }
    pub(crate) fn same_allocation(&self, other: &Self) -> bool {
        Arc::ptr_eq(&self.0, &other.0)
    }
    #[cfg(test)]
    pub(crate) fn id(&self) -> u64 {
        self.0.id()
    }
}

#[cfg(test)]
impl DiscoveryDomain {
    pub(crate) fn test_standin(id: u64) -> Self {
        let fd = std::fs::File::open("/dev/null").unwrap().into();
        Self(Arc::new(RetainedRing::for_test(id, fd)))
    }
}

impl AsFd for DiscoveryDomain {
    fn as_fd(&self) -> BorrowedFd<'_> {
        self.0.readiness()
    }
}

impl AsFd for EventsDomain {
    /// The retained EVENTS map descriptor, for readiness waits. Polling
    /// observes readability without consuming anything; the single
    /// consumer stays the event drain.
    fn as_fd(&self) -> BorrowedFd<'_> {
        self.0.readiness()
    }
}

impl EventsDomain {
    /// Synthetic identity for reducer tests; the owned FD is NOT a BPF map.
    #[cfg(test)]
    pub(crate) fn test_standin(id: u64) -> Self {
        Self::test_with_fd(id, std::fs::File::open("/dev/null").unwrap().into())
    }
    #[cfg(test)]
    pub(crate) fn test_with_fd(id: u64, fd: std::os::fd::OwnedFd) -> Self {
        Self(Arc::new(RetainedRing::for_test(id, fd)))
    }
}
