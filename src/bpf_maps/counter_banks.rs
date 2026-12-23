//! SPDX-License-Identifier: GPL-3.0-or-later
//! SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
//! The counter bank directory. Userspace inserts and removes banks; the
//! programs count into the banks it holds.

pub(crate) mod banks {
    use aya::Ebpf;
    use aya::maps::{HashOfMaps, Map, MapData, MapError};

    const NAME: &str = "COUNTER_BANKS";

    /// Read only, for lookups of the bank a key holds.
    pub(crate) fn map(ebpf: &Ebpf) -> Option<&Map> {
        ebpf.map(NAME)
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
