//! SPDX-License-Identifier: GPL-3.0-or-later
//! SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
//! Userspace half of v0.8.0 keymeta Task 7 (spec §17): 176-byte INFO
//! record decode, padded-string parsing, the (module, caller,
//! slot[, mechanism]) join and the section-version-8 projection
//! (`modules[].provider_info` plus the top-level
//! `provider_observations` section).
//!
//! The INFO drain in the inventory session feeds
//! [`decode_info_record`] + [`InfoJoin::ingest`] (resolving endpoint
//! → module and the header identity → caller incarnation itself)
//! and calls [`InfoJoin::note_aliased_endpoint`] /
//! [`InfoJoin::note_return_deferred`] for the attach-side gaps. The
//! shared adapters, read lists and wire codes live in
//! `p11scope_ebpf_common::inventory_info` / `object_flow`; the
//! root-crate LP64 cross-check pins them against cryptoki-sys.

use crate::discovery::caller_registry::instance_input::RegistryInstanceId;
use crate::discovery::caller_registry::{CallerId, ModuleId};
use p11scope_ebpf_common::inventory_info::{
    INFO_HEADER_LEN, INFO_KIND_MECHANISM, INFO_KIND_PROVIDER, INFO_KIND_TOKEN, INFO_LAYOUT_ILP32,
    INFO_LAYOUT_LP64, INFO_PAYLOAD_MAX, INFO_RECORD_LEN, INFO_STATUS_OK, INFO_STATUS_UNAVAILABLE,
    INFO_VERSION, InfoTrailer,
};
use std::collections::{BTreeMap, BTreeSet, VecDeque};

#[path = "provider_info/records.rs"]
mod records;
pub(crate) use records::*;
#[path = "provider_info/report_json.rs"]
mod report_json;
pub(crate) use report_json::*;

/// Per-module provider facts (rides `modules[].provider_info`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct ProviderInfo {
    pub cryptoki_major: u8,
    pub cryptoki_minor: u8,
    pub manufacturer: Option<String>,
    pub manufacturer_reason: Option<&'static str>,
    pub description: Option<String>,
    pub description_reason: Option<&'static str>,
    pub flags: u64,
    pub library_major: u8,
    pub library_minor: u8,
}

/// One (module, caller, slot) token row.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct TokenRow {
    pub module: ModuleId,
    pub caller: CallerId,
    pub slot: u64,
    pub manufacturer: Option<String>,
    pub manufacturer_reason: Option<&'static str>,
    pub model: Option<String>,
    pub model_reason: Option<&'static str>,
    pub hardware_major: u8,
    pub hardware_minor: u8,
    pub firmware_major: u8,
    pub firmware_minor: u8,
    pub flags: u64,
    pub pin_min_len: u64,
    pub pin_max_len: u64,
    pub completions: u64,
    pub changes: u64,
    pub instance: Option<RegistryInstanceId>,
}

/// One (module, caller, slot, mechanism) mechanism row.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct MechanismRow {
    pub module: ModuleId,
    pub caller: CallerId,
    pub slot: u64,
    pub mechanism: u64,
    pub min_key_size: u64,
    pub max_key_size: u64,
    pub flags: u64,
    pub completions: u64,
    pub changes: u64,
    pub instance: Option<RegistryInstanceId>,
}

/// Named section gaps, all counted (spec §17.5).
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub(crate) struct ProviderGaps {
    pub aliased: u64,
    pub return_deferred: u64,
    pub return_refused_hazard: u64,
    pub caller_unavailable: u64,
    pub mechanism_refused: u64,
    pub tokens_refused: u64,
    pub mechanisms_refused: u64,
    pub tokens_departed: u64,
    pub mechanisms_departed: u64,
    pub fact_unavailable: u64,
}

impl ProviderGaps {
    /// Fixed provider-gap reason order (spec §17.5): the single
    /// source of the reason names and their order, shared by the
    /// JSON `gaps[]` and the verbose `provider info gaps` line.
    /// Every reason here must appear in the schema prose list
    /// (`docs/schema/inventory-v1.md` `gaps[]` bullet) and in the
    /// frozen v8 schema enum — pinned by
    /// `info_gap_reasons_all_appear_in_schema_prose` and
    /// `info_gap_reasons_match_schema_enum`.
    pub(crate) const REASONS: [&str; 10] = [
        "info_aliased_endpoint",
        "info_return_deferred",
        "info_return_refused_hazard",
        "info_caller_unavailable",
        "mechanism_info_refused",
        "info_token_rows_refused",
        "info_mechanism_rows_refused",
        "info_token_departed_folded",
        "info_mechanism_departed_folded",
        "info_fact_unavailable",
    ];

    /// `(reason, count)` pairs in [`Self::REASONS`] order. The
    /// exhaustive destructure fails to compile when a field is
    /// added, so a new reason cannot silently bypass the
    /// renderers: it must take a pair here.
    pub(crate) fn ordered(&self) -> [(&'static str, u64); 10] {
        let Self {
            aliased,
            return_deferred,
            return_refused_hazard,
            caller_unavailable,
            mechanism_refused,
            tokens_refused,
            mechanisms_refused,
            tokens_departed,
            mechanisms_departed,
            fact_unavailable,
        } = self;
        [
            (Self::REASONS[0], *aliased),
            (Self::REASONS[1], *return_deferred),
            (Self::REASONS[2], *return_refused_hazard),
            (Self::REASONS[3], *caller_unavailable),
            (Self::REASONS[4], *mechanism_refused),
            (Self::REASONS[5], *tokens_refused),
            (Self::REASONS[6], *mechanisms_refused),
            (Self::REASONS[7], *tokens_departed),
            (Self::REASONS[8], *mechanisms_departed),
            (Self::REASONS[9], *fact_unavailable),
        ]
    }

    /// Every named gap counted once: the concise coverage segment's
    /// total, equal to the JSON `gaps[].count` sum.
    pub(crate) fn total(&self) -> u64 {
        self.aliased
            .saturating_add(self.return_deferred)
            .saturating_add(self.return_refused_hazard)
            .saturating_add(self.caller_unavailable)
            .saturating_add(self.mechanism_refused)
            .saturating_add(self.tokens_refused)
            .saturating_add(self.mechanisms_refused)
            .saturating_add(self.tokens_departed)
            .saturating_add(self.mechanisms_departed)
            .saturating_add(self.fact_unavailable)
    }
}

/// The joined Task 7 projection (top-level section content).
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub(crate) struct ProviderObservations {
    pub tokens: Vec<TokenRow>,
    pub mechanisms: Vec<MechanismRow>,
    pub gaps: ProviderGaps,
}

impl ProviderObservations {
    pub(crate) fn is_empty(&self) -> bool {
        self.tokens.is_empty() && self.mechanisms.is_empty() && self.gaps == ProviderGaps::default()
    }
}

fn split_string(parsed: Result<String, &'static str>) -> (Option<String>, Option<&'static str>) {
    match parsed {
        Ok(text) => (Some(text), None),
        Err(reason) => (None, Some(reason)),
    }
}

/// The (module, caller, slot[, mechanism]) join (spec §17.5):
/// last-wins repeats with completions/changes, per-process slot
/// separation, the 128-mechanism per-slot cap, the run-wide row
/// caps, departed-caller folding and the named gaps.
pub(crate) struct InfoJoin {
    providers: BTreeMap<ModuleId, ProviderInfo>,
    /// Caller-leading keys: a departed caller's rows retire as one
    /// bounded range instead of scanning the whole table. Snapshots
    /// sort back to module-leading order.
    tokens: BTreeMap<(CallerId, ModuleId, u64), TokenRow>,
    mechanisms: BTreeMap<(CallerId, ModuleId, u64, u64), MechanismRow>,
    gaps: ProviderGaps,
    /// Rows examined by departed-caller folds (work pin: each fold
    /// touches only its caller's slice, never the whole table).
    fold_visits: u64,
    /// Departed callers awaiting fold, in retire order.
    fold_queue: VecDeque<CallerId>,
    /// The in-progress departed fold and its resume position.
    fold_cursor: Option<InfoFoldCursor>,
    /// Queued plus in-progress departed callers: indexed enqueue
    /// membership, and the departed set the snapshots omit — a
    /// queued caller's rows read departed from enqueue time, before
    /// any fold slice reclaims them.
    fold_pending: BTreeSet<CallerId>,
    /// Live (token + mechanism) rows per caller, maintained at
    /// every insert and fold: the stop discloses deferred folds
    /// from these, never a pending scan.
    caller_rows: BTreeMap<CallerId, u64>,
    /// Rows still queued-but-unfolded over `fold_pending`,
    /// maintained with it: enqueue adds the caller's rows, folds
    /// subtract what they retire, and rows that land for a queued
    /// caller add on ingest.
    pending_rows: u64,
}

/// One departed caller's in-progress fold (spec §17.5): token rows
/// first, then mechanism rows, each as a resumable caller-bounded
/// range. `after` is the last retired key (exclusive resume
/// point), or `None` before the phase's first key.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct InfoFoldCursor {
    caller: CallerId,
    phase: InfoFoldPhase,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum InfoFoldPhase {
    Tokens {
        after: Option<(CallerId, ModuleId, u64)>,
    },
    Mechanisms {
        after: Option<(CallerId, ModuleId, u64, u64)>,
    },
}

impl InfoJoin {
    pub(crate) fn new() -> Self {
        Self {
            providers: BTreeMap::new(),
            tokens: BTreeMap::new(),
            mechanisms: BTreeMap::new(),
            gaps: ProviderGaps::default(),
            fold_visits: 0,
            fold_queue: VecDeque::new(),
            fold_cursor: None,
            fold_pending: BTreeSet::new(),
            caller_rows: BTreeMap::new(),
            pending_rows: 0,
        }
    }

    /// One info endpoint whose slot set is not exactly one info
    /// function keeps its usage entry (attach-side count).
    pub(crate) fn note_aliased_endpoint(&mut self) {
        self.gaps.aliased = self.gaps.aliased.saturating_add(1);
    }

    /// One endpoint/group whose info return link deferred on EMFILE
    /// (attach-side count).
    pub(crate) fn note_return_deferred(&mut self) {
        self.gaps.return_deferred = self.gaps.return_deferred.saturating_add(1);
    }

    /// One info endpoint downgraded to usage-only by the
    /// uretprobe-vs-seccomp refusal (spec §17.4).
    pub(crate) fn note_return_refused_hazard(&mut self) {
        self.gaps.return_refused_hazard = self.gaps.return_refused_hazard.saturating_add(1);
    }

    /// Queue one departed caller's rows for folding, like the
    /// caller registry folds departed edges into `departed_use`.
    /// Idempotent: a caller already queued or folding queues once
    /// (indexed membership, never a queue scan). The caller's rows
    /// read departed from here on, before any fold slice runs.
    pub(crate) fn enqueue_fold(&mut self, caller: CallerId) {
        if !self.fold_pending.insert(caller) {
            return;
        }
        self.pending_rows = self
            .pending_rows
            .saturating_add(self.caller_rows.get(&caller).copied().unwrap_or(0));
        self.fold_queue.push_back(caller);
    }

    /// One fresh token/mechanism row for `caller`: the per-caller
    /// count and, for a queued departure, the pending total grow by
    /// one. Repeats of an existing row never reach here.
    fn note_row_added(&mut self, caller: CallerId) {
        self.caller_rows
            .entry(caller)
            .and_modify(|count| *count = count.saturating_add(1))
            .or_insert(1);
        if self.fold_pending.contains(&caller) {
            self.pending_rows = self.pending_rows.saturating_add(1);
        }
    }

    /// `retired` rows of `caller` folded away: the per-caller count
    /// and the pending total shrink by as much.
    fn note_rows_folded(&mut self, caller: CallerId, retired: u64) {
        if let Some(count) = self.caller_rows.get_mut(&caller) {
            *count = count.saturating_sub(retired);
        }
        self.pending_rows = self.pending_rows.saturating_sub(retired);
    }

    /// Retire up to `bound` queued departed rows through the
    /// resumable per-caller range cursor, oldest caller first.
    /// Returns whether more rows remain queued. Rows retire with
    /// their counts landing in the named departed gaps; rows of
    /// live callers never merge (slot ids are per-process), so
    /// values leave with the row and only the folded row counts
    /// survive. Missing callers fold nothing and count nothing, but
    /// every phase probe still charges one credit even when it finds
    /// no rows, so an empty-caller queue drains bounded prefixes,
    /// never the whole queue in one step. Snapshots omit queued
    /// callers' rows throughout; folds complete over subsequent
    /// calls.
    pub(crate) fn fold_step(&mut self, bound: usize) -> bool {
        use std::ops::Bound::{Excluded, Included};
        let mut remaining = bound;
        while remaining > 0 {
            if self.fold_cursor.is_none() {
                let Some(caller) = self.fold_queue.pop_front() else {
                    return false;
                };
                self.fold_cursor = Some(InfoFoldCursor {
                    caller,
                    phase: InfoFoldPhase::Tokens { after: None },
                });
            }
            let Some(cursor) = self.fold_cursor else {
                return !self.fold_queue.is_empty();
            };
            // A phase that yields fewer keys than the remaining
            // allowance is exhausted (an empty take included) and
            // the cursor advances; a full take spends the allowance
            // and keeps the resume point after the last key taken.
            // An empty probe still charges one credit for the range
            // scan itself.
            let quota = remaining;
            match cursor.phase {
                InfoFoldPhase::Tokens { after } => {
                    let start = match after {
                        None => Included((cursor.caller, ModuleId(u32::MIN), u64::MIN)),
                        Some(key) => Excluded(key),
                    };
                    let end = Included((cursor.caller, ModuleId(u32::MAX), u64::MAX));
                    let keys: Vec<(CallerId, ModuleId, u64)> = self
                        .tokens
                        .range((start, end))
                        .take(quota)
                        .map(|(key, _)| *key)
                        .collect();
                    let took = keys.len();
                    self.fold_visits = self.fold_visits.saturating_add(took as u64);
                    for key in &keys {
                        self.tokens.remove(key);
                    }
                    self.gaps.tokens_departed =
                        self.gaps.tokens_departed.saturating_add(took as u64);
                    self.note_rows_folded(cursor.caller, took as u64);
                    remaining -= took.max(1);
                    if took < quota {
                        self.fold_cursor = Some(InfoFoldCursor {
                            caller: cursor.caller,
                            phase: InfoFoldPhase::Mechanisms { after: None },
                        });
                    } else if let Some(last) = keys.last() {
                        self.fold_cursor = Some(InfoFoldCursor {
                            caller: cursor.caller,
                            phase: InfoFoldPhase::Tokens { after: Some(*last) },
                        });
                    }
                }
                InfoFoldPhase::Mechanisms { after } => {
                    let start = match after {
                        None => Included((cursor.caller, ModuleId(u32::MIN), u64::MIN, u64::MIN)),
                        Some(key) => Excluded(key),
                    };
                    let end = Included((cursor.caller, ModuleId(u32::MAX), u64::MAX, u64::MAX));
                    let keys: Vec<(CallerId, ModuleId, u64, u64)> = self
                        .mechanisms
                        .range((start, end))
                        .take(quota)
                        .map(|(key, _)| *key)
                        .collect();
                    let took = keys.len();
                    self.fold_visits = self.fold_visits.saturating_add(took as u64);
                    for key in &keys {
                        self.mechanisms.remove(key);
                    }
                    self.gaps.mechanisms_departed =
                        self.gaps.mechanisms_departed.saturating_add(took as u64);
                    self.note_rows_folded(cursor.caller, took as u64);
                    remaining -= took.max(1);
                    if took < quota {
                        self.fold_pending.remove(&cursor.caller);
                        self.fold_cursor = None;
                        // Rows that landed for this caller after its
                        // ranges passed stay live and keep their
                        // per-caller count; only the pending total
                        // drops them with the caller.
                        let live = self.caller_rows.get(&cursor.caller).copied().unwrap_or(0);
                        self.pending_rows = self.pending_rows.saturating_sub(live);
                        if live == 0 {
                            self.caller_rows.remove(&cursor.caller);
                        }
                    } else if let Some(last) = keys.last() {
                        self.fold_cursor = Some(InfoFoldCursor {
                            caller: cursor.caller,
                            phase: InfoFoldPhase::Mechanisms { after: Some(*last) },
                        });
                    }
                }
            }
        }
        self.fold_cursor.is_some() || !self.fold_queue.is_empty()
    }

    /// Queued-but-unfolded departed folds: how many callers still
    /// pend and how many of their rows the stop has not reclaimed.
    /// The stop discloses this once instead of silently understating
    /// the departed counts — from the maintained per-caller counts,
    /// with no range probe even over thousands of empty callers.
    pub(crate) fn fold_deferred(&self) -> (u64, u64) {
        (self.fold_pending.len() as u64, self.pending_rows)
    }

    /// Fold one decoded record (with drain-resolved module,
    /// optionally resolved caller incarnation, and optional proved
    /// instance) into the join. Unavailable records publish no
    /// facts but count the named `info_fact_unavailable` gap, one
    /// per record however the caller resolved. Provider facts
    /// publish regardless of caller resolution; token and
    /// mechanism rows require a bound caller and refuse with the
    /// named counted `info_caller_unavailable` gap without one
    /// (unresolved or zero identity alike).
    pub(crate) fn ingest(
        &mut self,
        record: &InfoRecord,
        module: ModuleId,
        caller: Option<CallerId>,
        instance: Option<RegistryInstanceId>,
    ) {
        if record.status == INFO_STATUS_UNAVAILABLE {
            self.gaps.fact_unavailable = self.gaps.fact_unavailable.saturating_add(1);
            return;
        }
        match parse_info_payload(record) {
            InfoValues::Provider(values) => {
                let (manufacturer, manufacturer_reason) = split_string(values.manufacturer);
                let (description, description_reason) = split_string(values.description);
                self.providers.insert(
                    module,
                    ProviderInfo {
                        cryptoki_major: values.cryptoki_major,
                        cryptoki_minor: values.cryptoki_minor,
                        manufacturer,
                        manufacturer_reason,
                        description,
                        description_reason,
                        flags: values.flags,
                        library_major: values.library_major,
                        library_minor: values.library_minor,
                    },
                );
            }
            InfoValues::Token(values) => {
                let Some(caller) = caller else {
                    self.gaps.caller_unavailable = self.gaps.caller_unavailable.saturating_add(1);
                    return;
                };
                if record.task_cookie == 0 || record.exec_id == 0 {
                    self.gaps.caller_unavailable = self.gaps.caller_unavailable.saturating_add(1);
                    return;
                }
                let key = (caller, module, record.slot);
                let fresh = !self.tokens.contains_key(&key);
                if fresh && self.tokens.len() >= INFO_MAX_TOKEN_ROWS {
                    self.gaps.tokens_refused = self.gaps.tokens_refused.saturating_add(1);
                    return;
                }
                let (manufacturer, manufacturer_reason) = split_string(values.manufacturer);
                let (model, model_reason) = split_string(values.model);
                if fresh {
                    self.note_row_added(caller);
                }
                let row = self.tokens.entry(key).or_insert_with(|| TokenRow {
                    module,
                    caller,
                    slot: record.slot,
                    manufacturer: None,
                    manufacturer_reason: None,
                    model: None,
                    model_reason: None,
                    hardware_major: 0,
                    hardware_minor: 0,
                    firmware_major: 0,
                    firmware_minor: 0,
                    flags: 0,
                    pin_min_len: 0,
                    pin_max_len: 0,
                    completions: 0,
                    changes: 0,
                    instance: None,
                });
                row.completions = row.completions.saturating_add(1);
                let changed = row.manufacturer != manufacturer
                    || row.manufacturer_reason != manufacturer_reason
                    || row.model != model
                    || row.model_reason != model_reason
                    || row.hardware_major != values.hardware_major
                    || row.hardware_minor != values.hardware_minor
                    || row.firmware_major != values.firmware_major
                    || row.firmware_minor != values.firmware_minor
                    || row.flags != values.flags
                    || row.pin_min_len != values.pin_min_len
                    || row.pin_max_len != values.pin_max_len;
                // First observation sets the value (changes 0): a
                // fresh row has completions 1 here.
                if changed && row.completions > 1 {
                    row.changes = row.changes.saturating_add(1);
                }
                row.manufacturer = manufacturer;
                row.manufacturer_reason = manufacturer_reason;
                row.model = model;
                row.model_reason = model_reason;
                row.hardware_major = values.hardware_major;
                row.hardware_minor = values.hardware_minor;
                row.firmware_major = values.firmware_major;
                row.firmware_minor = values.firmware_minor;
                row.flags = values.flags;
                row.pin_min_len = values.pin_min_len;
                row.pin_max_len = values.pin_max_len;
                // Attribution sticks once proved: a later unproven
                // poll never clears it.
                if instance.is_some() {
                    row.instance = instance;
                }
            }
            InfoValues::Mechanism(values) => {
                let Some(caller) = caller else {
                    self.gaps.caller_unavailable = self.gaps.caller_unavailable.saturating_add(1);
                    return;
                };
                if record.task_cookie == 0 || record.exec_id == 0 {
                    self.gaps.caller_unavailable = self.gaps.caller_unavailable.saturating_add(1);
                    return;
                }
                let key = (caller, module, record.slot, record.mechanism);
                let fresh = !self.mechanisms.contains_key(&key);
                if fresh {
                    let slot_reporters = self
                        .mechanisms
                        .range(
                            (caller, module, record.slot, u64::MIN)
                                ..=(caller, module, record.slot, u64::MAX),
                        )
                        .count();
                    if slot_reporters >= INFO_MAX_MECHANISMS_PER_SLOT {
                        self.gaps.mechanism_refused = self.gaps.mechanism_refused.saturating_add(1);
                        return;
                    }
                    if self.mechanisms.len() >= INFO_MAX_MECHANISM_ROWS {
                        self.gaps.mechanisms_refused =
                            self.gaps.mechanisms_refused.saturating_add(1);
                        return;
                    }
                }
                if fresh {
                    self.note_row_added(caller);
                }
                let row = self.mechanisms.entry(key).or_insert_with(|| MechanismRow {
                    module,
                    caller,
                    slot: record.slot,
                    mechanism: record.mechanism,
                    min_key_size: 0,
                    max_key_size: 0,
                    flags: 0,
                    completions: 0,
                    changes: 0,
                    instance: None,
                });
                row.completions = row.completions.saturating_add(1);
                let changed = row.min_key_size != values.min_key_size
                    || row.max_key_size != values.max_key_size
                    || row.flags != values.flags;
                if changed && row.completions > 1 {
                    row.changes = row.changes.saturating_add(1);
                }
                row.min_key_size = values.min_key_size;
                row.max_key_size = values.max_key_size;
                row.flags = values.flags;
                if instance.is_some() {
                    row.instance = instance;
                }
            }
        }
    }

    /// Test-only terminal projection: the join's finished view.
    /// Production renders streaming views from [`InfoJoin::snapshot`].
    #[cfg(test)]
    pub(crate) fn finish(self) -> (BTreeMap<ModuleId, ProviderInfo>, ProviderObservations) {
        self.snapshot()
    }

    /// A non-destructive projection: the per-module provider facts
    /// plus the run-wide token/mechanism rows and gaps. The session
    /// renders streaming views from snapshots while the capture
    /// still runs; the terminal view finishes the join. Rows of
    /// queued-but-unfolded departed callers read departed, never
    /// live, from enqueue time — a stop right after retirement
    /// cannot publish them.
    pub(crate) fn snapshot(&self) -> (BTreeMap<ModuleId, ProviderInfo>, ProviderObservations) {
        // Caller-leading storage, module-leading output: restore the
        // deterministic (module, caller, slot[, mechanism]) order.
        let mut tokens: Vec<TokenRow> = self
            .tokens
            .values()
            .filter(|row| !self.fold_pending.contains(&row.caller))
            .cloned()
            .collect();
        tokens.sort_by_key(|row| (row.module, row.caller, row.slot));
        let mut mechanisms: Vec<MechanismRow> = self
            .mechanisms
            .values()
            .filter(|row| !self.fold_pending.contains(&row.caller))
            .cloned()
            .collect();
        mechanisms.sort_by_key(|row| (row.module, row.caller, row.slot, row.mechanism));
        (
            self.providers.clone(),
            ProviderObservations {
                tokens,
                mechanisms,
                gaps: self.gaps.clone(),
            },
        )
    }
}

#[cfg(test)]
#[path = "tests/provider_info_tests.rs"]
mod provider_info_tests;

#[cfg(test)]
#[path = "provider_info/test_helpers.rs"]
mod test_helpers;

#[cfg(test)]
#[path = "provider_info/tests.rs"]
mod tests;
