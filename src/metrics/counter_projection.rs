//! SPDX-License-Identifier: GPL-3.0-or-later
//! SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
//! Charged cumulative presentation from the existing complete counter collector.

use super::counter_collector::{
    CounterCellDelta, CounterCollector, CounterGaps, CounterHealth, CounterIssue, CounterLimits,
    CounterObservation, CounterRead, ReadReservation, ReadStage, ReadWindow, tree_bytes,
};
use super::{KernelEvidence, LegacyReadGaps, SlotReport};
use crate::discovery::identity::PinnedObjects;
use crate::plan::{AttachKey, AttachPlan, SlotOrdinal};
use crate::semantics_edge::resources::{
    OWNED_ALLOCATION_PADDING, ResourceLease, SemanticResourceReserver,
};
use p11scope_ebpf_common::CounterMode;
use std::mem::size_of;
use std::num::NonZeroU64;
mod legacy_read;
mod prearm;
use legacy_read::LegacyReadStep;
pub(crate) use prearm::PrearmRead;
use std::sync::Arc;

mod collection;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum CounterFailure {
    Read(ReadStage),
    Collection(CounterIssue),
    Projection,
}

/// Data, source rows and the actual collector's delta allocation share this
/// view's lifetime. Cloning a display tick never deep-copies any of them.
#[derive(Debug)]
struct Projection {
    source: CounterRead,
    reports: Vec<SlotReport>,
    observation: CounterObservation,
    _storage: ResourceLease,
}

#[derive(Debug, Clone)]
pub(super) struct CounterSnapshot {
    data: Option<Arc<Projection>>,
    failure: Option<CounterFailure>,
    attempted_kernel: Option<KernelEvidence>,
    discontinuity: bool,
    bank_gaps: CounterGaps,
    /// The rows' own read exhausted its RV table: per-RV counts undercount
    /// (a lower bound) while endpoint counts stay exact. Retained with the
    /// rows on a stale snapshot, never taken from the failed attempt.
    /// Rendered in text and JSON evidence, and a counter gap like the bank gaps.
    rv_lower_bound: bool,
}

impl CounterSnapshot {
    pub(super) fn has_data(&self) -> bool {
        self.data.is_some()
    }

    pub(super) fn reports(&self) -> &[SlotReport] {
        self.data.as_ref().map_or(&[], |data| &data.reports)
    }

    pub(super) fn is_fresh(&self) -> bool {
        self.data.is_some() && self.failure.is_none()
    }

    pub(super) fn failure(&self) -> Option<CounterFailure> {
        self.failure
    }

    pub(super) fn discontinuity(&self) -> bool {
        self.discontinuity
    }

    pub(super) fn mode(&self) -> Option<CounterMode> {
        self.data.as_ref().map(|data| data.source.view().mode)
    }

    pub(super) fn generation(&self) -> Option<u64> {
        self.data
            .as_ref()
            .map(|data| data.source.view().generation.get())
    }

    pub(super) fn window(&self) -> Option<ReadWindow> {
        self.data
            .as_ref()
            .and_then(|data| data.source.view().window)
    }

    pub(super) fn kernel_evidence(&self) -> Option<KernelEvidence> {
        self.attempted_kernel
            .or_else(|| self.data.as_ref().map(|data| data.source.view().kernel))
    }

    pub(super) fn health(&self) -> Option<CounterHealth> {
        if !self.is_fresh() || self.bank_gaps.health_failed {
            return None;
        }
        Some(self.data.as_ref().unwrap().source.view().health)
    }

    pub(super) fn bank_gaps(&self) -> CounterGaps {
        self.bank_gaps
    }

    pub(super) fn rv_lower_bound(&self) -> bool {
        self.rv_lower_bound
    }

    pub(super) fn deltas(&self) -> Option<&[CounterCellDelta]> {
        match &self.data.as_ref()?.observation {
            CounterObservation::Advanced { deltas, .. } => Some(deltas),
            _ => None,
        }
    }
}

impl CounterFailure {
    fn with_observed_health(self, health: CounterHealth) -> Self {
        if health.saturated {
            Self::Collection(CounterIssue::ProducerSaturated)
        } else if health.contended {
            Self::Collection(CounterIssue::Contended)
        } else {
            self
        }
    }

    fn name(self) -> &'static str {
        match self {
            Self::Read(stage) => match stage {
                ReadStage::Shape(_) => "read_shape",
                ReadStage::Budget => "read_budget",
                ReadStage::Stats => "read_stats",
                ReadStage::Rvs => "read_rvs",
                ReadStage::Health => "read_health",
                ReadStage::KernelEvidence => "read_kernel_evidence",
                ReadStage::BankRouting => "bank_routing",
                ReadStage::BankQuarantined => "bank_quarantined",
            },
            Self::Collection(issue) => match issue {
                CounterIssue::Topology => "topology",
                CounterIssue::Mode => "mode",
                CounterIssue::GenerationRollback => "generation_rollback",
                CounterIssue::Limits => "limits",
                CounterIssue::ProducerSaturated | CounterIssue::Saturated { .. } => "saturated",
                CounterIssue::Contended => "contended",
                CounterIssue::KernelEvidence => "kernel_evidence",
                CounterIssue::BankRouting => "bank_routing",
                CounterIssue::BankQuarantined => "bank_quarantined",
                CounterIssue::FoldOverflow(_) => "fold_overflow",
                CounterIssue::Regressed { .. } => "regressed",
            },
            Self::Projection => "projection",
        }
    }
}

/// Admission/capture ownership supplies these limits and this existing pool.
/// There is deliberately no default pool or Session-derived budget here.
/// The requested mode identifies an empty capture that never reads banks.
pub(crate) struct CounterCaptureInputs {
    mode: CounterMode,
    limits: CounterLimits,
    reserve: SemanticResourceReserver,
}

impl CounterCaptureInputs {
    pub(crate) fn new(
        mode: CounterMode,
        rows: usize,
        rv_keys: usize,
        reserve: SemanticResourceReserver,
    ) -> Self {
        Self {
            mode,
            limits: CounterLimits { rows, rv_keys },
            reserve,
        }
    }

    pub(crate) fn rows(&self) -> usize {
        self.limits.rows
    }

    pub(crate) fn rv_keys(&self) -> usize {
        self.limits.rv_keys
    }
}

#[derive(Debug, Clone)]
enum CaptureData {
    EventsOnly,
    Legacy(Vec<SlotReport>, KernelEvidence, LegacyReadGaps),
    Counter(CounterSnapshot),
}

/// Protected measurement plus an internal proof of acquisition in this call.
/// Cached clones preserve the measured status/window but cannot settle capture.
/// A degraded terminal snapshot carries no rows: `snapshot_failure` names
/// the read that never landed, and `terminal_error` keeps the read error
/// for the nonzero exit after the report publishes.
#[derive(Debug)]
pub(crate) struct CaptureSnapshot {
    data: CaptureData,
    new_acquisition: bool,
    snapshot_failure: Option<&'static str>,
    terminal_error: Option<String>,
    /// When a reading without a window of its own began.
    legacy_started_ns: Option<u64>,
}

impl Clone for CaptureSnapshot {
    fn clone(&self) -> Self {
        Self {
            data: self.data.clone(),
            new_acquisition: false,
            snapshot_failure: self.snapshot_failure,
            terminal_error: self.terminal_error.clone(),
            legacy_started_ns: self.legacy_started_ns,
        }
    }
}

impl CaptureSnapshot {
    /// No aggregate or kernel sample exists. The caller files the gap and
    /// keeps the error for the nonzero exit.
    pub(crate) fn empty() -> Self {
        Self {
            data: CaptureData::EventsOnly,
            new_acquisition: false,
            snapshot_failure: None,
            terminal_error: None,
            legacy_started_ns: None,
        }
    }

    fn from_counter(snapshot: CounterSnapshot) -> anyhow::Result<Self> {
        if !snapshot.has_data() || snapshot.kernel_evidence().is_none() {
            anyhow::bail!(
                "counter collection unavailable ({})",
                snapshot
                    .failure()
                    .map_or("unavailable", CounterFailure::name)
            );
        }
        Ok(Self {
            new_acquisition: snapshot.is_fresh(),
            data: CaptureData::Counter(snapshot),
            snapshot_failure: None,
            terminal_error: None,
            legacy_started_ns: None,
        })
    }

    /// When the reading of these counts began; unknown when there is none.
    pub(crate) fn read_started_ns(&self) -> Option<u64> {
        match &self.data {
            CaptureData::Counter(snapshot) => snapshot.window().map(|window| window.started_ns),
            CaptureData::Legacy(..) => self.legacy_started_ns,
            CaptureData::EventsOnly => None,
        }
    }

    /// The failed read's finite name, when the terminal published
    /// without any aggregate snapshot.
    pub(crate) fn snapshot_failure(&self) -> Option<&'static str> {
        self.snapshot_failure
    }

    /// The terminal read error, kept so the run still fails after the
    /// degraded report publishes.
    pub(crate) fn terminal_error(&self) -> Option<&str> {
        self.terminal_error.as_deref()
    }

    /// A counter terminal snapshot with no aggregate rows behind it: the
    /// failed read's finite name rides `snapshot_failure`, never a mode
    /// or generation the capture never established.
    pub(crate) fn degraded_counter(
        failure: &'static str,
        kernel: KernelEvidence,
        error: String,
    ) -> Self {
        Self {
            data: CaptureData::Counter(CounterSnapshot {
                data: None,
                failure: None,
                attempted_kernel: Some(kernel),
                discontinuity: false,
                bank_gaps: CounterGaps::default(),
                rv_lower_bound: false,
            }),
            new_acquisition: false,
            snapshot_failure: Some(failure),
            terminal_error: Some(error),
            legacy_started_ns: None,
        }
    }

    /// A legacy terminal snapshot with no read behind it: no rows, every
    /// kernel cell unknown, the return-value table failed.
    pub(crate) fn degraded_legacy(failure: &'static str, error: String) -> Self {
        Self {
            data: CaptureData::Legacy(
                Vec::new(),
                KernelEvidence::unknown(),
                LegacyReadGaps {
                    slots: super::LegacySlotGaps {
                        unread_stats: 0,
                        rv_failed: true,
                        unread_internal: 0,
                        internal_absent: false,
                    },
                    unknown_evidence: super::LEGACY_UNKNOWN_ALL,
                },
            ),
            new_acquisition: false,
            snapshot_failure: Some(failure),
            terminal_error: Some(error),
            legacy_started_ns: None,
        }
    }

    fn counter(&self) -> Option<&CounterSnapshot> {
        match &self.data {
            CaptureData::Counter(snapshot) => Some(snapshot),
            CaptureData::EventsOnly | CaptureData::Legacy(..) => None,
        }
    }

    pub(crate) fn reports(&self) -> &[SlotReport] {
        match &self.data {
            CaptureData::EventsOnly => &[],
            CaptureData::Legacy(reports, _, _) => reports,
            CaptureData::Counter(snapshot) => snapshot.reports(),
        }
    }

    fn observed_kernel(&self) -> Option<KernelEvidence> {
        match &self.data {
            CaptureData::EventsOnly => None,
            CaptureData::Legacy(_, kernel, _) => Some(*kernel),
            CaptureData::Counter(snapshot) => Some(
                snapshot
                    .kernel_evidence()
                    .expect("a presented counter snapshot retains actual kernel evidence"),
            ),
        }
    }

    /// Numeric report projection. An events-only report retains its zero
    /// display values beside the named gap. Watch decisions use PrearmRead.
    pub(crate) fn kernel_evidence(&self) -> KernelEvidence {
        self.observed_kernel().unwrap_or_default()
    }

    pub(crate) fn has_counter_gap(&self) -> bool {
        // A degraded snapshot carries no accepted read, so there is no
        // `counter_collection` object to describe; the `snapshot_failure`
        // cause supersedes this one.
        self.snapshot_failure.is_none()
            && self.counter().is_some_and(|snapshot| {
                !snapshot.is_fresh()
                    || snapshot.discontinuity()
                    || !snapshot.bank_gaps().is_clean()
                    || snapshot.rv_lower_bound()
            })
    }

    fn legacy_gaps(&self) -> Option<&LegacyReadGaps> {
        match &self.data {
            CaptureData::Legacy(_, _, gaps) => Some(gaps),
            CaptureData::EventsOnly | CaptureData::Counter(_) => None,
        }
    }

    pub(crate) fn has_legacy_gap(&self) -> bool {
        self.legacy_gaps().is_some_and(|gaps| !gaps.is_clean())
    }

    /// Optional legacy gap object for the evidence document: counts and
    /// finite reason names only. Omitted when the legacy read was exact.
    pub(crate) fn legacy_collection(&self) -> Option<serde_json::Value> {
        let gaps = self.legacy_gaps()?;
        if gaps.is_clean() {
            return None;
        }
        Some(serde_json::json!({
            "unread_stats": gaps.slots.unread_stats,
            "rv_failed": gaps.slots.rv_failed,
            "unread_internal": gaps.slots.unread_internal,
            "unknown_evidence": gaps.unknown_names(),
        }))
    }

    /// Metadata from this accepted protected snapshot only; per-bank
    /// gaps appear only when acquisition was partial.
    /// The `rv_lower_bound` flag likewise appears only when the RV table
    /// exhausted: per-RV counts are then a lower bound while endpoint
    /// counts stay exact.
    pub(crate) fn counter_collection(&self) -> Option<serde_json::Value> {
        let snapshot = self.counter()?;
        let mode = snapshot.mode()?;
        let generation = snapshot.generation()?;
        let mut value = serde_json::json!({
            "mode": mode.name(),
            "generation": generation,
            "read_window": snapshot.window().map(|window| serde_json::json!({
                "started_ns": window.started_ns, "finished_ns": window.finished_ns,
            })),
            "status": if snapshot.is_fresh() { "fresh" } else { "stale" },
            "health": snapshot.health().map(|health| serde_json::json!({
                "saturated": health.saturated, "contended": health.contended,
            })),
            "discontinuity": snapshot.discontinuity(),
            "failure": snapshot.failure().map(CounterFailure::name),
        });
        let bank_gaps = snapshot.bank_gaps();
        if !bank_gaps.is_clean() {
            value
                .as_object_mut()
                .expect("counter collection is an object")
                .insert(
                    "bank_gaps".into(),
                    serde_json::json!({
                        "failed_slots": bank_gaps.failed_slots,
                        "health_failed": bank_gaps.health_failed,
                        "kernel_failed": bank_gaps.kernel_failed,
                    }),
                );
        }
        if snapshot.rv_lower_bound() {
            value
                .as_object_mut()
                .expect("counter collection is an object")
                .insert("rv_lower_bound".into(), serde_json::Value::Bool(true));
        }
        Some(value)
    }

    pub(crate) fn counter_summary(&self) -> Option<String> {
        let snapshot = self.counter()?;
        let mode = snapshot.mode()?;
        let generation = snapshot.generation()?;
        let status = snapshot.failure().map_or_else(
            || "fresh".to_owned(),
            |failure| format!("stale ({})", failure.name()),
        );
        Some(format!(
            "Counter collection: {}; generation {}; last read {}{}{}\n",
            mode.name(),
            generation,
            status,
            if snapshot.discontinuity() {
                "; generation changed"
            } else {
                ""
            },
            if snapshot.rv_lower_bound() {
                "; per-RV counts are a lower bound"
            } else {
                ""
            },
        ))
    }
}

/// The one collection owner shared by live snapshots and final publication.
pub(crate) struct CaptureCollection {
    counter: Option<CounterCapture>,
    /// Successful snapshot acquisitions this capture, both paths. The
    /// terminal degrades only from zero: a failed terminal read behind
    /// acquired snapshots keeps failing the report.
    acquired: u64,
    /// The latest counter attempt, kept so a failed terminal read with
    /// no snapshot behind it still names its failure.
    last_counter: Option<CounterSnapshot>,
}

/// One collector per capture. No projection is reconstructed from a retained
/// baseline and an unrelated newer plan, including on acquisition failure.
/// The requested mode identifies an empty capture that never reads banks.
pub(super) struct CounterCapture {
    mode: CounterMode,
    collector: CounterCollector,
    limits: CounterLimits,
    last: Option<Arc<Projection>>,
    discontinuity: bool,
}

impl CounterCapture {
    pub(super) fn new(
        mode: CounterMode,
        limits: CounterLimits,
        reserve: SemanticResourceReserver,
    ) -> Self {
        Self {
            mode,
            collector: CounterCollector::new(limits, reserve),
            limits,
            last: None,
            discontinuity: false,
        }
    }

    fn failed(
        &self,
        failure: CounterFailure,
        kernel: Option<KernelEvidence>,
        gaps: CounterGaps,
    ) -> CounterSnapshot {
        CounterSnapshot {
            data: self.last.clone(),
            failure: Some(failure),
            attempted_kernel: kernel,
            discontinuity: self.discontinuity,
            bank_gaps: gaps,
            // The retained rows keep the bound of the read that produced
            // them: a failed attempt contributes no rows, so its own
            // exhaustion flag must not relabel them. No rows, no bound.
            rv_lower_bound: self
                .last
                .as_ref()
                .is_some_and(|data| data.source.view().rv_lower_bound),
        }
    }

    /// The replaceable boundary is native I/O, and is private. Production
    /// reaches it only from the actual prepared Session binding below.
    fn fresh_with(
        &mut self,
        plan: &AttachPlan,
        pins: &PinnedObjects,
        acquire: impl FnOnce(
            &AttachPlan,
            &PinnedObjects,
            CounterLimits,
            &SemanticResourceReserver,
        ) -> Result<CounterRead, ReadStage>,
    ) -> CounterSnapshot {
        let read = match acquire(plan, pins, self.limits, self.collector.reserver()) {
            Ok(read) => read,
            Err(stage) => {
                let _ = self.collector.observe(Err(stage));
                return self.failed(CounterFailure::Read(stage), None, CounterGaps::default());
            }
        };
        let kernel = read.view().kernel;
        let health = read.view().health;
        let gaps = read.view().gaps;
        let rv_lower_bound = read.view().rv_lower_bound;
        // Reserve and copy before observe can advance the baseline. Both the
        // acquisition's owned rows and the old displayed view remain charged.
        let (reports, storage) =
            match stage_projection(plan, pins, &read, self.collector.reserver()) {
                Ok(staged) => staged,
                Err(CounterFailure::Collection(_)) => {
                    // Incomplete folded rows still reach the actual collector,
                    // which owns generation high water and sticky issue policy.
                    let observation = self.collector.observe(Ok(read));
                    let failure = match observation {
                        CounterObservation::Unavailable(issue) => CounterFailure::Collection(issue),
                        CounterObservation::ReadFailed(stage) => CounterFailure::Read(stage),
                        CounterObservation::Initial
                        | CounterObservation::Advanced { .. }
                        | CounterObservation::GenerationChanged { .. } => {
                            unreachable!("invalid folded rows cannot establish a baseline")
                        }
                    };
                    return self.failed(failure.with_observed_health(health), Some(kernel), gaps);
                }
                Err(failure) => {
                    return self.failed(failure.with_observed_health(health), Some(kernel), gaps);
                }
            };
        let observation = self.collector.observe(Ok(read));
        let failure = match &observation {
            CounterObservation::ReadFailed(stage) => Some(CounterFailure::Read(*stage)),
            CounterObservation::Unavailable(issue) => Some(CounterFailure::Collection(*issue)),
            _ => None,
        };
        if let Some(failure) = failure {
            return self.failed(failure.with_observed_health(health), Some(kernel), gaps);
        }
        self.discontinuity |= matches!(observation, CounterObservation::GenerationChanged { .. });
        let source = self
            .collector
            .current()
            .expect("accepted observation has a baseline")
            .clone();
        let data = Arc::new(Projection {
            source,
            reports,
            observation,
            _storage: storage,
        });
        self.last = Some(Arc::clone(&data));
        CounterSnapshot {
            data: Some(data),
            failure: None,
            attempted_kernel: Some(kernel),
            discontinuity: self.discontinuity,
            bank_gaps: gaps,
            rv_lower_bound,
        }
    }
}

fn stage_projection(
    plan: &AttachPlan,
    pins: &PinnedObjects,
    read: &CounterRead,
    reserve: &SemanticResourceReserver,
) -> Result<(Vec<SlotReport>, ResourceLease), CounterFailure> {
    let view = read.view();
    let rows = view.rows.map_err(CounterFailure::Collection)?;
    let budget = || CounterFailure::Read(ReadStage::Budget);
    let mut bytes = size_of::<Projection>()
        .checked_add(2 * size_of::<usize>() + OWNED_ALLOCATION_PADDING)
        .and_then(|bytes| bytes.checked_add(rows.len().checked_mul(size_of::<SlotReport>())?))
        .and_then(|bytes| bytes.checked_add(OWNED_ALLOCATION_PADDING))
        .ok_or_else(budget)?;
    let mut charge = |amount: usize| -> Result<(), CounterFailure> {
        bytes = bytes.checked_add(amount).ok_or_else(budget)?;
        Ok(())
    };
    for raw in rows {
        let row = raw.view();
        let slot = plan
            .slots
            .get(row.slot as usize)
            .ok_or(CounterFailure::Projection)?;
        let target = AttachKey {
            object: slot.object,
            file_offset: slot.file_offset,
        };
        if row.slot != slot.index || row.target != target || row.mode != view.mode {
            return Err(CounterFailure::Projection);
        }
        if let (Some(expected), Some(actual)) = (
            plan.borrowed_target_object_of(slot),
            pins.summary(slot.object),
        ) {
            let sha256 = (!actual.sha256.is_empty()).then_some(actual.sha256);
            if expected.dev != (actual.key.device.major, actual.key.device.minor)
                || expected.ino != actual.key.inode
                || expected.sha256.as_deref() != sha256
            {
                return Err(CounterFailure::Projection);
            }
        }
        charge(
            slot.names
                .len()
                .checked_mul(size_of::<String>())
                .and_then(|bytes| bytes.checked_add(OWNED_ALLOCATION_PADDING))
                .ok_or_else(budget)?,
        )?;
        for name in &slot.names {
            charge(
                name.len()
                    .checked_add(OWNED_ALLOCATION_PADDING)
                    .ok_or_else(budget)?,
            )?;
        }
        charge(
            plan.ordinal_count(slot)
                .checked_mul(size_of::<SlotOrdinal>())
                .and_then(|bytes| bytes.checked_add(OWNED_ALLOCATION_PADDING))
                .ok_or_else(budget)?,
        )?;
        if let Some(sha256) = plan
            .borrowed_target_object_of(slot)
            .and_then(|target| target.sha256.as_ref())
        {
            charge(
                sha256
                    .len()
                    .checked_add(OWNED_ALLOCATION_PADDING)
                    .ok_or_else(budget)?,
            )?;
        }
        charge(tree_bytes::<u64, u64>(row.rv_counts.len()).ok_or_else(budget)?)?;
        // The staged owned copy of this row's unnamed reasons: the
        // list plus one `String` per token, like `names` above.
        let reasons = plan.unnamed_reasons_of(slot);
        charge(
            reasons
                .len()
                .checked_mul(size_of::<String>())
                .and_then(|bytes| bytes.checked_add(OWNED_ALLOCATION_PADDING))
                .ok_or_else(budget)?,
        )?;
        for reason in &reasons {
            charge(
                reason
                    .len()
                    .checked_add(OWNED_ALLOCATION_PADDING)
                    .ok_or_else(budget)?,
            )?;
        }
    }
    let storage = reserve.reserve(bytes).map_err(|_| budget())?;
    // Fold exec-generation duplicates like the legacy reader: two slots
    // for one function (retired plus armed) report once, summed.
    let mut reports = Vec::with_capacity(rows.len());
    for raw in rows {
        let row = raw.view();
        let slot = plan
            .slots
            .get(row.slot as usize)
            .expect("staging validated the actual row ID");
        let module = plan.module_of_slot(slot.index);
        let module_ambiguous = plan.slot_is_module_ambiguous(slot.index);
        let mut ordinals = Vec::with_capacity(plan.ordinal_count(slot));
        ordinals.extend(plan.borrowed_ordinals_of(slot));
        reports.push(SlotReport {
            names: slot.names.clone(),
            aliased: slot.aliased,
            semantic_authorized: slot.semantic_authorized,
            argument_reads: plan.argument_reads(slot),
            module,
            module_ambiguous,
            module_unresolved: module.is_none() && !module_ambiguous,
            mode: row.mode,
            calls: row.returned,
            errors: row.errors,
            in_flight: row.entered.saturating_sub(row.returned),
            total_ns: row.total_ns,
            max_ns: row.max_ns,
            buckets: *row.buckets,
            rv_counts: row.rv_counts.clone(),
            file_offset: slot.file_offset,
            target_object: plan.borrowed_target_object_of(slot).cloned(),
            ordinals,
            unnamed_reasons: plan
                .unnamed_reasons_of(slot)
                .into_iter()
                .map(str::to_string)
                .collect(),
            internal_calls: row.internal,
        });
    }
    Ok((crate::metrics::merge_slot_reports(reports), storage))
}

/// Tags a legacy aggregate-read failure with the step that failed.
/// Transparent: the message and chain are the wrapped read error's,
/// unchanged.
#[derive(Debug)]
struct LegacyReadFailure {
    step: LegacyReadStep,
    source: anyhow::Error,
}

impl LegacyReadFailure {
    fn slots(source: anyhow::Error) -> anyhow::Error {
        anyhow::Error::new(Self {
            step: LegacyReadStep::Slots,
            source,
        })
    }

    fn kernel(source: anyhow::Error) -> anyhow::Error {
        anyhow::Error::new(Self {
            step: LegacyReadStep::Kernel,
            source,
        })
    }

    fn name(&self) -> &'static str {
        match self.step {
            LegacyReadStep::Slots => "legacy_slots",
            LegacyReadStep::Kernel => "legacy_kernel",
        }
    }
}

impl std::fmt::Display for LegacyReadFailure {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(formatter, "{}", self.source)
    }
}

impl std::error::Error for LegacyReadFailure {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        self.source.chain().next()
    }
}

#[cfg(test)]
pub(super) mod tests;
