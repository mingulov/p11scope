//! SPDX-License-Identifier: GPL-3.0-or-later
//! SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
//! Per-slot semantics. Only userspace writes; the programs read.

pub(crate) mod slots {
    use crate::bpf_maps::Ebpf;
    use crate::bpf_maps::keys::{Key, map_key};
    use anyhow::{Context as _, Result};
    use aya::maps::{Array, MapData, MapError};
    use p11scope_ebpf_common::SlotSemantics;

    const NAME: Key = map_key!("DESCRIPTORS");

    /// Every published row.
    pub(crate) fn all(ebpf: &Ebpf) -> Result<Vec<SlotSemantics>> {
        let descriptors: Array<_, SlotSemantics> =
            Array::try_from(ebpf.map(NAME).context("DESCRIPTORS map")?)?;
        descriptors
            .iter()
            .collect::<Result<Vec<_>, _>>()
            .map_err(anyhow::Error::from)
    }

    /// The rows, read only, for bounded reads under a deadline.
    pub(crate) fn view(ebpf: &Ebpf) -> Option<Array<&MapData, SlotSemantics>> {
        Array::try_from(ebpf.map(NAME)?).ok()
    }

    pub(crate) struct Publication<'a>(Array<&'a mut MapData, SlotSemantics>);

    pub(crate) fn publication(ebpf: &mut Ebpf) -> Result<Publication<'_>> {
        Ok(Publication(Array::try_from(
            ebpf.map_mut(NAME).context("DESCRIPTORS map")?,
        )?))
    }

    impl Publication<'_> {
        /// Publishes what one descriptor means.
        pub(crate) fn describe(&mut self, index: u32, row: SlotSemantics) -> Result<(), MapError> {
            self.0.set(index, row, 0)
        }

        /// The readback of every row.
        pub(crate) fn described(&self) -> Result<Vec<SlotSemantics>> {
            self.0
                .iter()
                .collect::<Result<Vec<_>, _>>()
                .map_err(anyhow::Error::from)
        }
    }
}
