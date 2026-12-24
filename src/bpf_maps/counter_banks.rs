//! SPDX-License-Identifier: GPL-3.0-or-later
//! SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
//! The counter bank directory. Userspace inserts and removes banks; the
//! programs count into the banks it holds.

pub(crate) mod banks {
    use crate::bpf_maps::Ebpf;
    use crate::bpf_maps::keys::{Key, map_key};
    use std::os::fd::{AsFd as _, AsRawFd as _};

    use anyhow::Context as _;
    use aya::maps::{HashOfMaps, Map, MapData, MapError};

    const NAME: Key = map_key!("COUNTER_BANKS");

    /// The number of the map that a bank holds. `None` when the object has
    /// no directory of banks. The outer map answers with a number, so this
    /// opens no descriptor for the bank, as `HashOfMaps::get` would.
    pub(crate) fn held_map_id(ebpf: &Ebpf, bank: u32) -> Option<std::io::Result<Option<u32>>> {
        let Some(Map::HashOfMaps(data)) = ebpf.map(NAME) else {
            return None;
        };
        let mut value = 0u32;
        let attr = crate::attach::BpfMapElementAttr {
            map_fd: data.fd().as_fd().as_raw_fd() as u32,
            key: (&bank as *const u32) as u64,
            value: (&mut value as *mut u32) as u64,
            ..Default::default()
        };
        Some(
            match crate::attach::bpf_map_element_syscall(
                crate::attach::bpf_sys::BPF_MAP_LOOKUP_ELEM,
                &attr,
                size_of::<crate::attach::BpfMapElementAttr>(),
            ) {
                Ok(()) => Ok(Some(value)),
                Err(error) if error.raw_os_error() == Some(libc::ENOENT) => Ok(None),
                Err(error) => Err(error),
            },
        )
    }

    /// Whether no bank is published.
    pub(crate) fn is_empty(ebpf: &Ebpf) -> anyhow::Result<bool> {
        let map = ebpf.map(NAME).context("counter outer map")?;
        Ok(HashOfMaps::<_, u32>::try_from(map)?.keys().next().is_none())
    }

    pub(crate) struct Directory<'a>(HashOfMaps<&'a mut MapData, u32>);

    /// The directory for changes; `None` when the object has none.
    pub(crate) fn directory(ebpf: &mut Ebpf) -> Option<Result<Directory<'_>, MapError>> {
        ebpf.map_mut(NAME)
            .map(|map| HashOfMaps::try_from(map).map(Directory))
    }

    impl Directory<'_> {
        /// Publishes a bank under a number that holds none.
        pub(crate) fn insert_new_bank(&mut self, bank: u32, map: &MapData) -> Result<(), MapError> {
            self.0
                .insert(bank, map, crate::attach::bpf_sys::BPF_NOEXIST)
        }

        pub(crate) fn remove_bank(&mut self, bank: u32) -> Result<(), MapError> {
            self.0.remove(&bank)
        }
    }
}
