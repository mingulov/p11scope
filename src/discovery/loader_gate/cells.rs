//! SPDX-License-Identifier: GPL-3.0-or-later
//! SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
//! The gate's two maps: rows, which userspace only reads, and
//! acknowledgements, which only userspace writes.

use super::lifetime::{LifetimeError, ReclaimedSlot};
use crate::attach::{LOADER_GATE_BUILD, MappedWords};
use crate::bpf_maps::Ebpf;
use crate::bpf_maps::map_key;
use anyhow::{Context as _, Result, bail};
use aya::maps::{Array, Map, MapData};
use p11scope_ebpf_common::LOADER_GATE_SLOTS;
use p11scope_ebpf_common::loader_gate::{LoaderGateCode, loader_gate_decode};
use std::os::fd::AsFd as _;
use std::sync::atomic::{AtomicU64, Ordering};

/// What a slot's row says.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum GateRow {
    /// No generation was ever admitted.
    Unused,
    /// The generation is live in the kernel.
    Live { generation: u32 },
    /// The kernel finished the generation; its slot waits for our
    /// acknowledgement.
    Retired { generation: u32 },
    /// The generation was acknowledged and its slot emptied.
    Reclaimed { generation: u32 },
    /// A word the kernel never writes, kept as read.
    Corrupt(u64),
}

impl GateRow {
    fn of(word: u64) -> Self {
        match loader_gate_decode(word) {
            Ok((_, LoaderGateCode::Virgin)) => Self::Unused,
            Ok((generation, LoaderGateCode::Armed)) => Self::Live { generation },
            Ok((generation, code)) if code.is_retired() => Self::Retired { generation },
            Ok((generation, _)) => Self::Reclaimed { generation },
            Err(corrupt) => Self::Corrupt(corrupt.0),
        }
    }

    /// The newest generation the kernel admitted; 0 for none.
    fn generation(self) -> Option<u32> {
        match self {
            Self::Unused => Some(0),
            Self::Live { generation }
            | Self::Retired { generation }
            | Self::Reclaimed { generation } => Some(generation),
            Self::Corrupt(_) => None,
        }
    }
}

trait RowWords {
    fn word(&self, slot: u8) -> Result<u64, String>;
}

impl RowWords for Array<MapData, u64> {
    fn word(&self, slot: u8) -> Result<u64, String> {
        self.get(&u32::from(slot), 0)
            .map_err(|error| error.to_string())
    }
}

pub(super) struct GateCells {
    rows: Box<dyn RowWords + Send + Sync>,
    acknowledged: MappedWords,
}

impl GateCells {
    /// Takes both maps out of the object, so no other handle to them stays
    /// reachable. `None` when the gate is not built in.
    pub(super) fn take(ebpf: &mut Ebpf) -> Result<Option<Self>> {
        if !LOADER_GATE_BUILD {
            return Ok(None);
        }
        let rows = Array::try_from(
            ebpf.take_map(map_key!("LOADER_GATE"))
                .context("LOADER_GATE map")?,
        )
        .context("LOADER_GATE rows")?;
        let map = ebpf
            .take_map(map_key!("LOADER_GATE_ACK"))
            .context("LOADER_GATE_ACK map")?;
        let Map::Array(data) = map else {
            bail!("refusing unexpected LOADER_GATE_ACK runtime map variant");
        };
        let acknowledged = MappedWords::from_map_fd(
            data.fd().as_fd(),
            LOADER_GATE_SLOTS as usize,
            "LOADER_GATE_ACK",
        )?;
        Ok(Some(Self {
            rows: Box::new(rows),
            acknowledged,
        }))
    }

    pub(super) fn row(&self, slot: u8) -> Result<GateRow, String> {
        self.rows.word(slot).map(GateRow::of)
    }

    fn acknowledged(&self, slot: u8) -> &AtomicU64 {
        self.acknowledged.word(usize::from(slot))
    }

    /// Lets the kernel reuse the slot of a generation whose lifetime ended,
    /// which the receipt proves. The store is complete before this returns,
    /// so it precedes the successor's token.
    ///
    /// The kernel reuses a retired row only when the acknowledgement names
    /// exactly that row's generation. A generation no hook ever used has no
    /// row; acknowledging it would replace the acknowledgement of the row
    /// that is there and block the slot for good, so nothing is stored.
    ///
    /// An error means that the kernel and the lifetime disagree: the caller
    /// must never use the slot again.
    pub(super) fn acknowledge(&self, receipt: &ReclaimedSlot) -> Result<(), LifetimeError> {
        let (slot, retired) = (receipt.slot(), receipt.retired_generation());
        let refused = |why: String| LifetimeError::AcknowledgementRefused { why };
        let row = self
            .row(slot)
            .map_err(|error| refused(format!("the gate row is unreadable: {error}")))?;
        let word = self.acknowledged(slot);
        let last = word.load(Ordering::SeqCst);
        if last >= u64::from(retired) {
            return Err(refused(
                "an equal or later generation is already acknowledged".into(),
            ));
        }
        match row {
            GateRow::Retired { generation } if generation == retired => {
                word.store(u64::from(retired), Ordering::SeqCst);
                Ok(())
            }
            // Of any generation: its hooks may still run.
            GateRow::Live { .. } => Err(refused("the kernel still holds a live row".into())),
            row if row
                .generation()
                .is_some_and(|generation| generation < retired) =>
            {
                Ok(())
            }
            _ => Err(refused("the gate row is not this generation's".into())),
        }
    }

    /// A gate of plain memory; the returned rows stand in for the kernel.
    #[cfg(test)]
    pub(super) fn scripted() -> (Self, std::sync::Arc<Vec<AtomicU64>>) {
        let rows: std::sync::Arc<Vec<AtomicU64>> =
            std::sync::Arc::new((0..LOADER_GATE_SLOTS).map(|_| AtomicU64::new(0)).collect());
        let cells = Self {
            rows: Box::new(rows.clone()),
            acknowledged: MappedWords::anonymous(LOADER_GATE_SLOTS as usize),
        };
        (cells, rows)
    }

    #[cfg(test)]
    pub(super) fn acknowledgement(&self, slot: u8) -> u64 {
        self.acknowledged(slot).load(Ordering::SeqCst)
    }
}

#[cfg(test)]
impl RowWords for std::sync::Arc<Vec<AtomicU64>> {
    fn word(&self, slot: u8) -> Result<u64, String> {
        Ok(self[usize::from(slot)].load(Ordering::SeqCst))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use p11scope_ebpf_common::loader_gate::loader_gate_encode;

    #[test]
    fn a_row_decodes_to_its_state_or_stays_corrupt() {
        use LoaderGateCode::*;
        for (word, row) in [
            (0, GateRow::Unused),
            (
                loader_gate_encode(7, Armed),
                GateRow::Live { generation: 7 },
            ),
            (
                loader_gate_encode(7, RetiredEnd),
                GateRow::Retired { generation: 7 },
            ),
            (
                loader_gate_encode(7, RetiredNoEnd),
                GateRow::Retired { generation: 7 },
            ),
            (
                loader_gate_encode(7, RetiredAbandon),
                GateRow::Retired { generation: 7 },
            ),
            (
                loader_gate_encode(7, Burned),
                GateRow::Reclaimed { generation: 7 },
            ),
            (7 << 32, GateRow::Corrupt(7 << 32)),
            (6, GateRow::Corrupt(6)),
        ] {
            assert_eq!(GateRow::of(word), row, "{word:#x}");
        }
    }
}
