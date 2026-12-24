//! SPDX-License-Identifier: GPL-3.0-or-later
//! SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
//! Which slots are narrowed to count-only. Only userspace writes.

pub(crate) mod switches {
    use crate::bpf_maps::Ebpf;
    use crate::bpf_maps::keys::{Key, map_key};
    use aya::maps::{Array, MapData, MapError};

    const NAME: Key = map_key!("SLOT_COUNT_ONLY");

    /// The set state of one cell: userspace only ever writes 0->1 while
    /// the slot's link is live, and the programs treat any nonzero cell
    /// as count-only.
    pub(crate) const SLOT_COUNT_ONLY_SET: u32 = 1;

    /// The cleared state of one cell: the sanctioned detach+replace path
    /// writes it before the new link goes live, so a downgraded slot
    /// index can return to semantic capture.
    pub(crate) const SLOT_COUNT_ONLY_CLEARED: u32 = 0;

    /// The switches, read only; `None` when the map is absent or misshapen.
    pub(crate) fn gate(ebpf: &Ebpf) -> Option<Array<&MapData, u32>> {
        ebpf.map(NAME).and_then(|map| Array::try_from(map).ok())
    }

    pub(crate) struct Switches<'a>(Array<&'a mut MapData, u32>);

    /// The switches for narrowing; `None` when the object has none.
    pub(crate) fn open(ebpf: &mut Ebpf) -> Option<Result<Switches<'_>, MapError>> {
        ebpf.map_mut(NAME)
            .map(|map| Array::try_from(map).map(Switches))
    }

    impl Switches<'_> {
        pub(crate) fn read(&self, slot: u32) -> Result<u32, MapError> {
            self.0.get(&slot, 0)
        }

        pub(crate) fn set_count_only(&mut self, slot: u32) -> Result<(), MapError> {
            self.0.set(slot, SLOT_COUNT_ONLY_SET, 0)
        }

        pub(crate) fn clear_count_only(&mut self, slot: u32) -> Result<(), MapError> {
            self.0.set(slot, SLOT_COUNT_ONLY_CLEARED, 0)
        }
    }
}
