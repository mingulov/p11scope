//! SPDX-License-Identifier: GPL-3.0-or-later
//! SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
//! The two event rings the programs produce into. Reading a ring moves its
//! consumer position, so only the reader made here does that.

use std::num::NonZeroU64;
use std::os::fd::{AsFd as _, BorrowedFd, OwnedFd};

use anyhow::{Context as _, Result, bail, ensure};
use aya::maps::{Map, MapData, RingBuf};

use super::Ebpf;
use super::keys::{Key, map_key};

/// One ring kept open apart from the loaded object, so that its kernel ID
/// cannot be reused.
pub(crate) struct RetainedRing {
    id: NonZeroU64,
    fd: OwnedFd,
}

fn ring_data(ebpf: &Ebpf, key: Key) -> Result<&MapData> {
    match ebpf.map(key).with_context(|| format!("{key} map"))? {
        Map::RingBuf(data) => Ok(data),
        _ => bail!("{key} is not a ring buffer"),
    }
}

fn retain(ebpf: &Ebpf, key: Key) -> Result<RetainedRing> {
    let data = ring_data(ebpf, key)?;
    let id = NonZeroU64::new(u64::from(data.info()?.id()))
        .with_context(|| format!("{key} map ID is zero"))?;
    let fd = data
        .fd()
        .as_fd()
        .try_clone_to_owned()
        .with_context(|| format!("retaining {key} map descriptor"))?;
    Ok(RetainedRing { id, fd })
}

fn reader(ebpf: &Ebpf, key: Key, ring: &RetainedRing) -> Result<RingBuf<MapData>> {
    let same = |data: &MapData| -> Result<()> {
        ensure!(
            u64::from(data.info()?.id()) == ring.id(),
            "{key} map does not match retained domain"
        );
        Ok(())
    };
    same(ring_data(ebpf, key)?)?;
    let retained = ring
        .fd
        .try_clone()
        .with_context(|| format!("duplicating retained {key} descriptor"))?;
    #[allow(clippy::disallowed_methods)] // The one reader of the retained ring.
    let data =
        MapData::from_fd(retained).with_context(|| format!("reopening retained {key} map"))?;
    same(&data)?;
    Ok(RingBuf::try_from(Map::from_map_data(data)?)?)
}

impl RetainedRing {
    pub(crate) fn id(&self) -> u64 {
        self.id.get()
    }

    /// For waits only: polling sees that records are there and takes none.
    pub(crate) fn readiness(&self) -> BorrowedFd<'_> {
        self.fd.as_fd()
    }

    /// A ring that is no BPF map, under a made-up ID.
    #[cfg(test)]
    pub(crate) fn for_test(id: u64, fd: OwnedFd) -> Self {
        Self {
            id: NonZeroU64::new(id).unwrap(),
            fd,
        }
    }
}

/// Call records.
pub(crate) mod events {
    use super::*;

    const NAME: Key = map_key!("EVENTS");
    /// The name, for messages and reports.
    pub(crate) const LABEL: &str = NAME.name();

    pub(crate) fn retain(ebpf: &Ebpf) -> Result<RetainedRing> {
        super::retain(ebpf, NAME)
    }

    /// The reader of the retained ring. A ring has one consumer position:
    /// take one reader per session.
    pub(crate) fn reader(ebpf: &Ebpf, ring: &RetainedRing) -> Result<RingBuf<MapData>> {
        super::reader(ebpf, NAME, ring)
    }
}

/// Loader and process records.
pub(crate) mod discovery {
    use super::*;

    const NAME: Key = map_key!("DISCOVERY");
    /// The name, for messages and reports.
    pub(crate) const LABEL: &str = NAME.name();

    pub(crate) fn retain(ebpf: &Ebpf) -> Result<RetainedRing> {
        super::retain(ebpf, NAME)
    }

    /// The reader of the retained ring, one per session as for the events.
    pub(crate) fn reader(ebpf: &Ebpf, ring: &RetainedRing) -> Result<RingBuf<MapData>> {
        super::reader(ebpf, NAME, ring)
    }
}
