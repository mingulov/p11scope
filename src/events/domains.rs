//! SPDX-License-Identifier: GPL-3.0-or-later
//! SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
//! split-from: src/events.rs

use super::*;

/// Retains one live EVENTS map so its kernel ID cannot be reused while history survives.
#[derive(Clone)]
pub(crate) struct EventsDomain(pub(super) Arc<RetainedEvents>);

pub(super) struct RetainedEvents {
    pub(super) id: NonZeroU64,
    pub(super) _fd: OwnedFd,
}

impl EventsDomain {
    pub(crate) fn from_events(ebpf: &Ebpf) -> Result<Self> {
        let Map::RingBuf(map) = crate::bpf_maps::rings::events::map(ebpf).context("EVENTS map")?
        else {
            anyhow::bail!("EVENTS is not a ring buffer");
        };
        let id = NonZeroU64::new(u64::from(map.info()?.id())).context("EVENTS map ID is zero")?;
        let fd = map
            .fd()
            .as_fd()
            .try_clone_to_owned()
            .context("retaining EVENTS map descriptor")?;
        Ok(Self(Arc::new(RetainedEvents { id, _fd: fd })))
    }
    pub(crate) fn same_allocation(&self, other: &Self) -> bool {
        Arc::ptr_eq(&self.0, &other.0)
    }
    pub(crate) fn id(&self) -> u64 {
        self.0.id.get()
    }
}

/// Retains the exact DISCOVERY map independently of the loaded BPF object.
#[derive(Clone)]
pub(crate) struct DiscoveryDomain(pub(super) Arc<RetainedDiscovery>);

pub(super) struct RetainedDiscovery {
    pub(super) id: NonZeroU64,
    pub(super) _fd: OwnedFd,
}

impl DiscoveryDomain {
    pub(crate) fn from_discovery(ebpf: &Ebpf) -> Result<Self> {
        let Map::RingBuf(map) =
            crate::bpf_maps::rings::discovery::map(ebpf).context("DISCOVERY map")?
        else {
            anyhow::bail!("DISCOVERY is not a ring buffer");
        };
        let id =
            NonZeroU64::new(u64::from(map.info()?.id())).context("DISCOVERY map ID is zero")?;
        let fd = map
            .fd()
            .as_fd()
            .try_clone_to_owned()
            .context("retaining DISCOVERY map descriptor")?;
        Ok(Self(Arc::new(RetainedDiscovery { id, _fd: fd })))
    }
    pub(crate) fn same_allocation(&self, other: &Self) -> bool {
        Arc::ptr_eq(&self.0, &other.0)
    }
    pub(crate) fn id(&self) -> u64 {
        self.0.id.get()
    }
}

#[cfg(test)]
impl DiscoveryDomain {
    pub(crate) fn test_standin(id: u64) -> Self {
        Self(Arc::new(RetainedDiscovery {
            id: NonZeroU64::new(id).unwrap(),
            _fd: std::fs::File::open("/dev/null").unwrap().into(),
        }))
    }
}

impl AsFd for DiscoveryDomain {
    fn as_fd(&self) -> BorrowedFd<'_> {
        self.0._fd.as_fd()
    }
}

impl AsFd for EventsDomain {
    /// The retained EVENTS map descriptor, for readiness waits. Polling
    /// observes readability without consuming anything; the single
    /// consumer stays the event drain.
    fn as_fd(&self) -> BorrowedFd<'_> {
        self.0._fd.as_fd()
    }
}

impl EventsDomain {
    /// Synthetic identity for reducer tests; the owned FD is NOT a BPF map.
    #[cfg(test)]
    pub(crate) fn test_standin(id: u64) -> Self {
        Self::test_with_fd(id, std::fs::File::open("/dev/null").unwrap().into())
    }
    #[cfg(test)]
    pub(crate) fn test_with_fd(id: u64, fd: OwnedFd) -> Self {
        Self(Arc::new(RetainedEvents {
            id: NonZeroU64::new(id).unwrap(),
            _fd: fd,
        }))
    }
}
