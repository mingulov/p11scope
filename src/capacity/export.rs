//! SPDX-License-Identifier: GPL-3.0-or-later
//! SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
//! split-from: src/capacity.rs

use super::*;

/// Stable export record identifier. IDs are assigned once, never reused, and
/// survive crash/replay: a re-staged batch carries the same IDs.
pub type RecordId = u64;

/// What one export record carries. Omission history travels with positives
/// and counters: publication stages the whole pending set, never a subset.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ExportKind {
    PositiveEvidence,
    CounterSnapshot,
    OmissionHistory,
}

/// One staged export record with its stable ID.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ExportRecord {
    pub id: RecordId,
    pub kind: ExportKind,
    pub bytes: u64,
}

/// Content checksum over a record batch (FNV-1a over id/kind/bytes). The
/// session and the sink compare this independently: a mere flush mints no
/// ack without a matching readback.
pub fn export_checksum(records: &[ExportRecord]) -> u64 {
    let mut hash = 0xcbf2_9ce4_8422_2325u64;
    for record in records {
        for word in [record.id, record.kind as u64, record.bytes] {
            for byte in word.to_le_bytes() {
                hash ^= u64::from(byte);
                hash = hash.wrapping_mul(0x0100_0000_01b3);
            }
        }
    }
    hash
}

/// Exact final snapshot presented before staging: record count plus content
/// checksum. Construct it with [`FinalSnapshot::compute`]; anything else is
/// compared, not trusted.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct FinalSnapshot {
    pub records: u64,
    pub checksum: u64,
}

impl FinalSnapshot {
    pub fn compute(records: &[ExportRecord]) -> Self {
        Self {
            records: records.len() as u64,
            checksum: export_checksum(records),
        }
    }
}

/// Durable export acknowledgement: every record through `through_id` is
/// durable with a verified readback checksum.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct DurableAck {
    pub through_id: RecordId,
    pub checksum: u64,
}

/// A sink-side staged batch between write and commit. Dropping it without
/// commit models a crash: the session still holds the records under the
/// same stable IDs.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct StagedExport {
    pub through_id: RecordId,
    pub checksum: u64,
    pub bytes: u64,
}

/// Durable-sink failure. Always names the failed step with byte counts.
#[derive(Debug, PartialEq, Eq)]
pub enum SinkError {
    WriteFailed {
        written_bytes: u64,
        total_bytes: u64,
    },
    ReadbackMismatch {
        expected: u64,
        actual: u64,
    },
    SinkFull {
        needed_bytes: u64,
        available_bytes: u64,
    },
}

impl std::fmt::Display for SinkError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::WriteFailed {
                written_bytes,
                total_bytes,
            } => write!(
                f,
                "durable sink write failed after {written_bytes} of {total_bytes} bytes"
            ),
            Self::ReadbackMismatch { expected, actual } => write!(
                f,
                "durable sink readback mismatch: expected checksum {expected}, got {actual}"
            ),
            Self::SinkFull {
                needed_bytes,
                available_bytes,
            } => write!(
                f,
                "durable sink full: needed {needed_bytes} bytes with {available_bytes} available"
            ),
        }
    }
}

impl std::error::Error for SinkError {}

/// Two-phase durable sink: `stage` writes the batch, `commit` verifies the
/// readback checksum and mints the ack. A flush alone never mints an ack.
pub trait DurableSink {
    fn stage(&mut self, records: &[ExportRecord]) -> Result<StagedExport, SinkError>;
    fn commit(
        &mut self,
        staged: StagedExport,
        readback_checksum: u64,
    ) -> Result<DurableAck, SinkError>;
}

/// Export-session protocol refusal.
#[derive(Debug, PartialEq, Eq)]
pub enum ExportError {
    ProducersStillOpen {
        open: u64,
    },
    FinalSnapshotMissing,
    FinalSnapshotMismatch {
        expected: FinalSnapshot,
        actual: FinalSnapshot,
    },
    NothingStaged,
    AckThroughMismatch {
        expected: RecordId,
        actual: RecordId,
    },
    AckChecksumMismatch {
        expected: u64,
        actual: u64,
    },
}

impl std::fmt::Display for ExportError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::ProducersStillOpen { open } => write!(
                f,
                "durable export refused: {open} producers still open (cutoff never established)"
            ),
            Self::FinalSnapshotMissing => {
                f.write_str("durable export refused: final snapshot not included")
            }
            Self::FinalSnapshotMismatch { expected, actual } => write!(
                f,
                "durable export refused: final snapshot {expected:?} does not match pending {actual:?}"
            ),
            Self::NothingStaged => f.write_str("durable export: nothing staged to ack"),
            Self::AckThroughMismatch { expected, actual } => write!(
                f,
                "durable export refused: ack covers through record {actual} but {expected} is staged"
            ),
            Self::AckChecksumMismatch { expected, actual } => write!(
                f,
                "durable export refused: ack checksum {actual} does not match staged {expected}"
            ),
        }
    }
}

impl std::error::Error for ExportError {}

/// Replay classification: durable-log IDs at or below the ack are
/// duplicates; anything else unaccounted-for is reported, never absorbed.
pub struct ReplayReport {
    pub duplicates: u64,
    pub unaccounted: u64,
}

/// Bounded-retention durable export session. Reclaiming positive evidence
/// requires, in order: stable record IDs, producer cutoff, exact final
/// snapshot inclusion, and a covering ack from a two-phase durable sink.
/// Staging always takes the whole pending set, so omission history cannot
/// be stranded behind positives (A-F5).
pub struct ExportSession {
    pub(super) next_id: RecordId,
    pub(super) pending: BTreeMap<RecordId, ExportRecord>,
    pub(super) producers_cut_off: bool,
    pub(super) snapshot: Option<FinalSnapshot>,
    pub(super) staged: Option<Vec<ExportRecord>>,
    pub(super) acked_through: Option<RecordId>,
}

impl ExportSession {
    pub fn new() -> Self {
        Self {
            next_id: 0,
            pending: BTreeMap::new(),
            producers_cut_off: false,
            snapshot: None,
            staged: None,
            acked_through: None,
        }
    }

    pub fn append(&mut self, kind: ExportKind, bytes: u64) -> RecordId {
        let id = self.next_id;
        self.next_id += 1;
        self.pending.insert(id, ExportRecord { id, kind, bytes });
        id
    }

    pub fn pending_count(&self) -> usize {
        self.pending.len()
    }

    pub fn pending_batch(&self) -> Vec<ExportRecord> {
        self.pending.values().copied().collect()
    }

    /// Fence producers before export. A nonzero open count refuses; the
    /// cutoff is what authorizes reclamation, never a flush or an exit hint.
    pub fn cutoff_producers(&mut self, open_producers: u64) -> Result<(), ExportError> {
        if open_producers > 0 {
            return Err(ExportError::ProducersStillOpen {
                open: open_producers,
            });
        }
        self.producers_cut_off = true;
        Ok(())
    }

    /// Include the exact final snapshot. It is re-verified at stage time,
    /// so appends between inclusion and staging cannot slip through.
    pub fn include_final_snapshot(&mut self, snapshot: &FinalSnapshot) -> Result<(), ExportError> {
        let actual = FinalSnapshot::compute(&self.pending_batch());
        if *snapshot != actual {
            return Err(ExportError::FinalSnapshotMismatch {
                expected: *snapshot,
                actual,
            });
        }
        self.snapshot = Some(*snapshot);
        Ok(())
    }

    /// Stage the whole pending set under its stable IDs. Re-staging after a
    /// crash returns the same IDs; only the ack retires them.
    pub fn stage_batch(&mut self) -> Result<Vec<ExportRecord>, ExportError> {
        if !self.producers_cut_off {
            return Err(ExportError::ProducersStillOpen { open: u64::MAX });
        }
        let Some(snapshot) = self.snapshot else {
            return Err(ExportError::FinalSnapshotMissing);
        };
        let batch = self.pending_batch();
        if batch.is_empty() {
            return Err(ExportError::NothingStaged);
        }
        let actual = FinalSnapshot::compute(&batch);
        if snapshot != actual {
            return Err(ExportError::FinalSnapshotMismatch {
                expected: snapshot,
                actual,
            });
        }
        self.staged = Some(batch.clone());
        Ok(batch)
    }

    /// Retire the staged batch under a covering ack. Partial acks and
    /// checksum mismatches are refused; the batch stays pending.
    pub fn commit_ack(&mut self, ack: &DurableAck) -> Result<u64, ExportError> {
        let Some(staged) = self.staged.as_ref() else {
            return Err(ExportError::NothingStaged);
        };
        let Some(last) = staged.last() else {
            return Err(ExportError::NothingStaged);
        };
        let expected_id = last.id;
        let expected_checksum = export_checksum(staged);
        let count = staged.len() as u64;
        let ids: Vec<RecordId> = staged.iter().map(|record| record.id).collect();
        if ack.through_id != expected_id {
            return Err(ExportError::AckThroughMismatch {
                expected: expected_id,
                actual: ack.through_id,
            });
        }
        if ack.checksum != expected_checksum {
            return Err(ExportError::AckChecksumMismatch {
                expected: expected_checksum,
                actual: ack.checksum,
            });
        }
        for id in ids {
            self.pending.remove(&id);
        }
        self.acked_through = Some(ack.through_id);
        self.staged = None;
        Ok(count)
    }

    pub fn acked_through(&self) -> Option<RecordId> {
        self.acked_through
    }

    /// Classify a replayed durable log against the ack frontier and pending.
    pub fn replay_report(&self, durable_log: &[(RecordId, u64)]) -> ReplayReport {
        let mut duplicates = 0;
        let mut unaccounted = 0;
        for (id, _) in durable_log {
            if self.acked_through.is_some_and(|through| *id <= through) {
                duplicates += 1;
            } else if !self.pending.contains_key(id) {
                unaccounted += 1;
            }
        }
        ReplayReport {
            duplicates,
            unaccounted,
        }
    }
}

impl Default for ExportSession {
    fn default() -> Self {
        Self::new()
    }
}
