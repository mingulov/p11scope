//! SPDX-License-Identifier: GPL-3.0-or-later
//! SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
//! Optional bounded copies of inventory decisions. This module never decides attribution.

use crate::attach::capture::DomainCookie;
use serde::Serialize;
use std::collections::hash_map::DefaultHasher;
use std::hash::{Hash, Hasher};
use std::io::{self, Write};
use std::mem::size_of;

#[path = "diagnostics/export.rs"]
mod export;
pub(crate) use export::*;

pub(crate) const SCHEMA: &str = "p11scope/inventory-diagnostics/v1";
pub(crate) const ORDINARY_CAPACITY: usize = 24_576;
pub(crate) const EXCEPTIONAL_CAPACITY: usize = 8_192;
#[cfg(test)]
pub(crate) const MAX_RECORDS: usize = ORDINARY_CAPACITY + EXCEPTIONAL_CAPACITY;
pub(crate) const MAX_HEAP_BYTES: usize = 16 * 1024 * 1024;
pub(crate) const MAX_LINE_BYTES: usize = 1_800;
pub(crate) const SCRATCH_BYTES: usize = 8 * 1024;
pub(crate) const MAX_FILE_BYTES: u64 = 64 * 1024 * 1024;
const FOOTER_RESERVE: u64 = 64 * 1024;
const LABEL_BYTES: usize = 96;
const KIND_COUNT: usize = 5;
const REASON_COUNT: usize = 24;

macro_rules! vocabulary {
    ($name:ident { $($variant:ident),+ $(,)? }) => {
        #[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize)]
        #[serde(rename_all = "snake_case")]
        pub(crate) enum $name { $($variant),+ }
    };
}
vocabulary!(DiagnosticKind {
    CountObservation,
    OwnershipTransition,
    CountDecision,
    Publication,
    CaptureHealth
});
vocabulary!(DiagnosticReason {
    SoleOwner,
    SharedOwner,
    OwnershipUnknown,
    OwnershipTransition,
    BindingUnproven,
    IdentityChanged,
    ScanIncomplete,
    AwaitingFence,
    StaleObservation,
    PendingPublication,
    StaleDecision,
    NotAdmitted,
    CountInvalid,
    BudgetRefused,
    CaptureLoss,
    CaptureStopped,
    NativeUnavailable,
    ContextUnavailable,
    ProvenAbsence,
    DifferentSoleOwner,
    MembersFilter,
    InvalidSlot,
    InvalidEdge,
    AuthorityFailure
});
vocabulary!(ReadOrigin { Initial, Refresh });
vocabulary!(Decision {
    Staged,
    Placed,
    Rejected,
    Withheld,
    Pending
});
vocabulary!(Eligibility {
    SoleOwner,
    SharedOwner,
    Unknown,
    Unproven
});
vocabulary!(CaptureOutcome {
    Completed,
    Stopped,
    Failed,
    NativeUnavailable
});
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub(crate) enum CaptureSettlement {
    // Reserved schema value. Current capture cannot prove application quiescence.
    #[cfg_attr(not(test), expect(dead_code, reason = "reserved settlement contract"))]
    Settled,
    Unsettled,
    Unavailable,
}
vocabulary!(CaptureMode { Native, Auto });
vocabulary!(DiagnosticScope {
    System,
    Pid,
    Cgroup
});

/// Domain-tagged native identity remains opaque and is never formatted or serialized.
#[derive(Clone, Copy, PartialEq, Eq, Hash)]
pub(crate) struct NativePairKey {
    image: DomainCookie,
    exec: u64,
    object: u32,
}
impl NativePairKey {
    pub(crate) fn new(image: DomainCookie, exec: u64, object: u32) -> Self {
        Self {
            image,
            exec,
            object,
        }
    }
}

/// Finite, constant-size production projection; no strings, ownership pins or catalogs.
/// The private IDs below are only inputs to capture-local export indexes.
#[derive(Clone, Copy)]
pub(crate) struct DiagnosticRecord {
    seq: u64,
    export_omitted: bool,
    pub(crate) kind: DiagnosticKind,
    pub(crate) reason: Option<DiagnosticReason>,
    pair: Option<NativePairKey>,
    read: Option<u64>,
    epoch: Option<u64>,
    pending: Option<u64>,
    pub(crate) pid: Option<u32>,
    pub(crate) incarnation: Option<u64>,
    pub(crate) caller: Option<u32>,
    pub(crate) module: Option<u32>,
    pub(crate) origin: Option<ReadOrigin>,
    pub(crate) decision: Option<Decision>,
    pub(crate) prior_eligibility: Option<Eligibility>,
    pub(crate) new_eligibility: Option<Eligibility>,
    pub(crate) absolute: Option<u64>,
    pub(crate) base: Option<u64>,
    pub(crate) staged: Option<u64>,
    pub(crate) after: Option<u64>,
    pub(crate) through: Option<u64>,
    pub(crate) pre: Option<u64>,
    pub(crate) post: Option<u64>,
    pub(crate) fence: Option<u64>,
    pub(crate) baseline_pre: Option<u64>,
    pub(crate) baseline_post: Option<u64>,
    pub(crate) edge_total: Option<u64>,
    pub(crate) observation_ref: Option<u64>,
    pub(crate) transition_ref: Option<u64>,
    pub(crate) checkpoint: Option<u64>,
    pub(crate) sequence: Option<u64>,
    pub(crate) context_unavailable: bool,
}
impl DiagnosticRecord {
    pub(crate) fn new(kind: DiagnosticKind) -> Self {
        Self {
            seq: 0,
            export_omitted: false,
            kind,
            reason: None,
            pair: None,
            read: None,
            epoch: None,
            pending: None,
            pid: None,
            incarnation: None,
            caller: None,
            module: None,
            origin: None,
            decision: None,
            prior_eligibility: None,
            new_eligibility: None,
            absolute: None,
            base: None,
            staged: None,
            after: None,
            through: None,
            pre: None,
            post: None,
            fence: None,
            baseline_pre: None,
            baseline_post: None,
            edge_total: None,
            observation_ref: None,
            transition_ref: None,
            checkpoint: None,
            sequence: None,
            context_unavailable: false,
        }
    }
    pub(crate) fn with_pair(mut self, pair: NativePairKey) -> Self {
        self.pair = Some(pair);
        self
    }
    pub(crate) fn with_private_ids(
        mut self,
        read: Option<u64>,
        epoch: Option<u64>,
        pending: Option<u64>,
    ) -> Self {
        self.read = read;
        self.epoch = epoch;
        self.pending = pending;
        self
    }
    fn exceptional(self) -> bool {
        matches!(
            self.kind,
            DiagnosticKind::OwnershipTransition | DiagnosticKind::CaptureHealth
        ) || matches!(
            self.decision,
            Some(Decision::Rejected | Decision::Withheld | Decision::Pending)
        )
    }
}

#[derive(Clone, Copy)]
pub(crate) struct DiagnosticConfig {
    pub(crate) pid_filter: Option<u32>,
    pub(crate) ordinary_capacity: usize,
    pub(crate) exceptional_capacity: usize,
    pub(crate) mode: CaptureMode,
    pub(crate) scope: DiagnosticScope,
}
impl Default for DiagnosticConfig {
    fn default() -> Self {
        Self {
            pid_filter: None,
            ordinary_capacity: ORDINARY_CAPACITY,
            exceptional_capacity: EXCEPTIONAL_CAPACITY,
            mode: CaptureMode::Native,
            scope: DiagnosticScope::System,
        }
    }
}
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum InitError {
    InvalidLimits,
    AllocationRefused,
    HeapLimit,
}
#[derive(Clone, Copy, Serialize)]
pub(crate) struct DiagnosticOutcome {
    pub(crate) capture_outcome: CaptureOutcome,
    pub(crate) capture_settlement: CaptureSettlement,
}
#[derive(Clone, Copy, Default, Debug, Serialize)]
pub(crate) struct KindCounts {
    pub(crate) produced: u64,
    pub(crate) retained: u64,
    pub(crate) evicted: u64,
    pub(crate) filtered: u64,
    pub(crate) omitted: u64,
}
#[derive(Clone, Copy, Debug, Serialize)]
pub(crate) struct DiagnosticSummary {
    pub(crate) kinds: [KindCounts; KIND_COUNT],
    pub(crate) reasons: [u64; REASON_COUNT],
    pub(crate) counter_overflow: bool,
    pub(crate) sequence_exhausted: bool,
    pub(crate) diagnostics_complete: bool,
    pub(crate) records_written: u64,
    pub(crate) bytes_written: u64,
    pub(crate) oversized_records: u64,
    pub(crate) retained_spans: [Option<SequenceSpan>; 2],
}
impl Default for DiagnosticSummary {
    fn default() -> Self {
        Self {
            kinds: [KindCounts::default(); KIND_COUNT],
            reasons: [0; REASON_COUNT],
            counter_overflow: false,
            sequence_exhausted: false,
            diagnostics_complete: true,
            records_written: 0,
            bytes_written: 0,
            oversized_records: 0,
            retained_spans: [None; 2],
        }
    }
}
#[derive(Clone, Copy, Debug, Serialize)]
pub(crate) struct SequenceSpan {
    first: u64,
    last: u64,
}

struct Ring {
    records: Vec<DiagnosticRecord>,
    start: usize,
    limit: usize,
}
impl Ring {
    fn try_new(capacity: usize, check: &mut impl FnMut(usize) -> bool) -> Result<Self, InitError> {
        if !check(capacity * size_of::<DiagnosticRecord>()) {
            return Err(InitError::AllocationRefused);
        }
        let mut records = Vec::new();
        records
            .try_reserve_exact(capacity)
            .map_err(|_| InitError::AllocationRefused)?;
        Ok(Self {
            records,
            start: 0,
            limit: capacity,
        })
    }
    fn at(&self, index: usize) -> Option<&DiagnosticRecord> {
        (index < self.records.len())
            .then(|| &self.records[(self.start + index) % self.records.len()])
    }
    fn push(&mut self, record: DiagnosticRecord) -> Option<DiagnosticRecord> {
        if self.records.len() < self.limit {
            self.records.push(record);
            return None;
        }
        let old = std::mem::replace(&mut self.records[self.start], record);
        self.start = (self.start + 1) % self.records.len();
        Some(old)
    }
}
#[derive(Clone, Copy)]
struct PairIndex {
    key: NativePairKey,
    hash: u64,
}
#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
struct ScopedId {
    pair: u32,
    value: u64,
}
struct ExportIndexes {
    pairs: Vec<PairIndex>,
    reads: Vec<ScopedId>,
    epochs: Vec<ScopedId>,
    pending: Vec<ScopedId>,
}
impl ExportIndexes {
    fn compact_pairs(&mut self) {
        self.pairs.sort_unstable_by_key(|entry| entry.hash);
        let mut used = 0;
        let mut group_start = 0;
        for index in 0..self.pairs.len() {
            let entry = self.pairs[index];
            if used == 0 || self.pairs[used - 1].hash != entry.hash {
                group_start = used;
            }
            if !self.pairs[group_start..used]
                .iter()
                .any(|old| old.key == entry.key)
            {
                self.pairs[used] = entry;
                used += 1;
            }
        }
        self.pairs.truncate(used);
    }
    fn pair_with_hash(&self, key: NativePairKey, hash: u64) -> Option<u32> {
        let start = self.pairs.partition_point(|entry| entry.hash < hash);
        self.pairs[start..]
            .iter()
            .take_while(|entry| entry.hash == hash)
            .position(|entry| entry.key == key)
            .map(|offset| (start + offset + 1) as u32)
    }
    fn pair(&self, key: NativePairKey) -> Option<u32> {
        self.pair_with_hash(key, pair_hash(key))
    }
    fn populate(&mut self, ordinary: &Ring, exceptional: &Ring) {
        for ring in [ordinary, exceptional] {
            for record in &ring.records {
                if let Some(key) = record.pair {
                    self.pairs.push(PairIndex {
                        key,
                        hash: pair_hash(key),
                    });
                }
            }
        }
        self.compact_pairs();
        for ring in [ordinary, exceptional] {
            for record in &ring.records {
                let Some(pair) = record.pair.and_then(|key| self.pair(key)) else {
                    continue;
                };
                if let Some(value) = record.read {
                    self.reads.push(ScopedId { pair, value });
                }
                if let Some(value) = record.epoch {
                    self.epochs.push(ScopedId { pair, value });
                }
                if let Some(value) = record.pending {
                    self.pending.push(ScopedId { pair, value });
                }
            }
        }
        for index in [&mut self.reads, &mut self.epochs, &mut self.pending] {
            index.sort_unstable();
            index.dedup();
        }
    }
    fn scoped(
        index: &[ScopedId],
        pair: Option<u32>,
        value: Option<u64>,
        prefix: &'static str,
    ) -> Option<PublicId> {
        let key = ScopedId {
            pair: pair?,
            value: value?,
        };
        index.binary_search(&key).ok().map(|position| PublicId {
            prefix,
            value: position as u32 + 1,
        })
    }
    fn try_new(capacity: usize, check: &mut impl FnMut(usize) -> bool) -> Result<Self, InitError> {
        fn reserve<T>(
            capacity: usize,
            check: &mut impl FnMut(usize) -> bool,
        ) -> Result<Vec<T>, InitError> {
            if !check(capacity * size_of::<T>()) {
                return Err(InitError::AllocationRefused);
            }
            let mut vector = Vec::new();
            vector
                .try_reserve_exact(capacity)
                .map_err(|_| InitError::AllocationRefused)?;
            Ok(vector)
        }
        Ok(Self {
            pairs: reserve(capacity, check)?,
            reads: reserve(capacity, check)?,
            epochs: reserve(capacity, check)?,
            pending: reserve(capacity, check)?,
        })
    }
    fn heap_bytes(&self) -> usize {
        self.pairs.capacity() * size_of::<PairIndex>()
            + (self.reads.capacity() + self.epochs.capacity() + self.pending.capacity())
                * size_of::<ScopedId>()
    }
}

pub(crate) struct Recorder {
    config: DiagnosticConfig,
    ordinary: Ring,
    exceptional: Ring,
    indexes: ExportIndexes,
    summary: DiagnosticSummary,
    next_seq: u64,
}
impl Recorder {
    pub(crate) fn try_new(config: DiagnosticConfig) -> Result<Self, InitError> {
        Self::try_new_with_allocation_check(config, |_| true)
    }
    fn try_new_with_allocation_check(
        config: DiagnosticConfig,
        mut check: impl FnMut(usize) -> bool,
    ) -> Result<Self, InitError> {
        if config.ordinary_capacity == 0
            || config.exceptional_capacity == 0
            || config.ordinary_capacity > ORDINARY_CAPACITY
            || config.exceptional_capacity > EXCEPTIONAL_CAPACITY
            || config.pid_filter == Some(0)
        {
            return Err(InitError::InvalidLimits);
        }
        let capacity = config.ordinary_capacity + config.exceptional_capacity;
        let requested = capacity
            * (size_of::<DiagnosticRecord>() + size_of::<PairIndex>() + 3 * size_of::<ScopedId>());
        if requested + SCRATCH_BYTES > MAX_HEAP_BYTES {
            return Err(InitError::HeapLimit);
        }
        let recorder = Self {
            config,
            ordinary: Ring::try_new(config.ordinary_capacity, &mut check)?,
            exceptional: Ring::try_new(config.exceptional_capacity, &mut check)?,
            indexes: ExportIndexes::try_new(capacity, &mut check)?,
            summary: DiagnosticSummary::default(),
            next_seq: 1,
        };
        if recorder.heap_bytes() + SCRATCH_BYTES > MAX_HEAP_BYTES {
            return Err(InitError::HeapLimit);
        }
        Ok(recorder)
    }
    pub(crate) fn heap_bytes(&self) -> usize {
        (self.ordinary.records.capacity() + self.exceptional.records.capacity())
            * size_of::<DiagnosticRecord>()
            + self.indexes.heap_bytes()
    }
    /// Assign an observation reference even when the PID filter excludes the record.
    /// A returned sequence proves assignment, not retention or successful delivery.
    pub(crate) fn record(&mut self, mut record: DiagnosticRecord) -> Option<u64> {
        let kind = record.kind as usize;
        increment(
            &mut self.summary.kinds[kind].produced,
            &mut self.summary.counter_overflow,
        );
        if self.summary.counter_overflow {
            self.summary.diagnostics_complete = false;
        }
        if let Some(reason) = record.reason {
            self.note_reason(reason);
        }
        if self.next_seq == 0 {
            increment(
                &mut self.summary.kinds[kind].omitted,
                &mut self.summary.counter_overflow,
            );
            self.summary.diagnostics_complete = false;
            return None;
        }
        record.seq = self.next_seq;
        match self.next_seq.checked_add(1) {
            Some(next) => self.next_seq = next,
            None => {
                self.next_seq = 0;
                self.summary.sequence_exhausted = true;
                self.summary.diagnostics_complete = false;
            }
        }
        if record.kind != DiagnosticKind::CaptureHealth
            && self.config.pid_filter.is_some()
            && record.pid != self.config.pid_filter
        {
            increment(
                &mut self.summary.kinds[kind].filtered,
                &mut self.summary.counter_overflow,
            );
            return Some(record.seq);
        }
        let ring = if record.exceptional() {
            &mut self.exceptional
        } else {
            &mut self.ordinary
        };
        if let Some(old) = ring.push(record) {
            let counts = &mut self.summary.kinds[old.kind as usize];
            match counts.retained.checked_sub(1) {
                Some(value) => counts.retained = value,
                None => self.summary.counter_overflow = true,
            }
            increment(&mut counts.evicted, &mut self.summary.counter_overflow);
        }
        increment(
            &mut self.summary.kinds[kind].retained,
            &mut self.summary.counter_overflow,
        );
        if self.summary.counter_overflow {
            self.summary.diagnostics_complete = false;
        }
        Some(record.seq)
    }
    pub(crate) fn record_changed(
        &mut self,
        previous: Option<u64>,
        record: DiagnosticRecord,
    ) -> Option<u64> {
        if record.kind == DiagnosticKind::CountObservation
            && previous.is_some()
            && previous == record.absolute
        {
            return None;
        }
        self.record(record)
    }
    pub(crate) fn note_reason(&mut self, reason: DiagnosticReason) {
        increment(
            &mut self.summary.reasons[reason as usize],
            &mut self.summary.counter_overflow,
        );
        if self.summary.counter_overflow {
            self.summary.diagnostics_complete = false;
        }
    }
    pub(crate) fn finish(self, outcome: DiagnosticOutcome) -> FinishedDiagnostics {
        FinishedDiagnostics {
            recorder: self,
            outcome,
        }
    }
}
fn increment(counter: &mut u64, overflow: &mut bool) {
    match counter.checked_add(1) {
        Some(value) => *counter = value,
        None => *overflow = true,
    }
}

pub(crate) trait RetainedIdentityView {
    fn application(&self, caller: u32) -> Option<&str>;
    fn module(&self, module: u32) -> Option<&str>;
}

#[cfg(test)]
#[path = "diagnostics_tests.rs"]
mod tests;
