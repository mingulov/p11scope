//! SPDX-License-Identifier: GPL-3.0-or-later
//! SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
//! split-from: src/semantics_key_use.rs

use super::*;

/// One retained proved-key aggregate bucket key: (instance, object,
/// category, role, metadata_at_use) (H9 §81). The 65,536 ceiling
/// counts these keys: operations sharing one update its counters
/// without new slots; roles and metadata-at-use labels are separate
/// buckets. Carries no raw handles (the object is the opaque exact
/// observation) and no metadata values (frozen labels only).
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub(crate) struct AggKey {
    pub instance: RegistryInstanceId,
    pub object: u64,
    pub category: &'static str,
    pub role: &'static str,
    pub metadata: &'static str,
}

/// One retained proved-key aggregate's counters. The row equation
/// `started = completed + failed + cancelled + unknown + active +
/// key_join_lost` holds before counter saturation. Buckets are
/// never evicted: refused associations land in fixed counters, and
/// terminal increments move within the reserved bucket.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub(crate) struct AggCounters {
    pub started: u64,
    pub completed: u64,
    pub failed: u64,
    pub cancelled: u64,
    pub unknown: u64,
    pub active: u64,
    pub key_join_lost: u64,
}

impl AggCounters {
    pub(super) fn add(&mut self, outcome: OperationOutcome) {
        match outcome {
            OperationOutcome::Completed => self.completed = self.completed.saturating_add(1),
            OperationOutcome::Failed => self.failed = self.failed.saturating_add(1),
            OperationOutcome::Cancelled => self.cancelled = self.cancelled.saturating_add(1),
            OperationOutcome::Unknown => self.unknown = self.unknown.saturating_add(1),
        }
    }
}

/// One fixed unknown-key summary's counters (H9 §82): terminal
/// outcomes partitioned once per primary operation role, plus live
/// unknown-key activity. Fixed vocabulary — always admitted, never
/// a positive row, never a capacity refusal.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub(crate) struct UnknownCounters {
    pub completed: u64,
    pub failed: u64,
    pub cancelled: u64,
    pub unknown: u64,
    pub active: u64,
    /// By-number mechanism detail (v9): (mechanism id, terminals)
    /// pairs, the first [`Self::mech_len`] valid, allocation-free
    /// (terminals never allocate). Past
    /// [`MAX_UNKNOWN_MECHANISMS_PER_BUCKET`] distinct ids, new ids
    /// refuse into [`KeyUseEvidence::unknown_mechanism_refused`]
    /// while the counters above stay exact.
    pub mechs: [(u64, u64); MAX_UNKNOWN_MECHANISMS_PER_BUCKET],
    pub mech_len: u8,
}

impl UnknownCounters {
    pub(super) fn add(&mut self, outcome: OperationOutcome) {
        match outcome {
            OperationOutcome::Completed => self.completed = self.completed.saturating_add(1),
            OperationOutcome::Failed => self.failed = self.failed.saturating_add(1),
            OperationOutcome::Cancelled => self.cancelled = self.cancelled.saturating_add(1),
            OperationOutcome::Unknown => self.unknown = self.unknown.saturating_add(1),
        }
    }

    /// Keep one terminal's by-number attribution: bump a retained
    /// id, fill the next inline slot, or refuse (`false`) past the
    /// per-bucket cap. Allocation-free.
    pub(super) fn keep_mechanism(&mut self, id: u64) -> bool {
        self.merge_mechanism(id, 1)
    }

    /// Merge one absorbed (id, terminals) pair: bump a retained id
    /// by the full count, fill the next inline slot with it, or
    /// refuse (`false`) past the per-bucket cap. Allocation-free.
    pub(super) fn merge_mechanism(&mut self, id: u64, terminals: u64) -> bool {
        let len = usize::from(self.mech_len);
        if let Some(pair) = self.mechs[..len].iter_mut().find(|pair| pair.0 == id) {
            pair.1 = pair.1.saturating_add(terminals);
            return true;
        }
        if len >= MAX_UNKNOWN_MECHANISMS_PER_BUCKET {
            return false;
        }
        self.mechs[len] = (id, terminals);
        self.mech_len = len as u8 + 1;
        true
    }

    /// Whether any counter is nonzero: only live summaries publish.
    pub(crate) fn is_live(&self) -> bool {
        self.completed != 0
            || self.failed != 0
            || self.cancelled != 0
            || self.unknown != 0
            || self.active != 0
    }
}

/// The fixed unknown-summary category vocabulary: every S1 category
/// the reducer can observe (11 machine + 9 direct + the
/// `operation` / `direct` / `unknown` fallbacks). Mirrors the frozen
/// contract table; the schema contract test pins them equal.
pub(crate) const UNKNOWN_CATEGORIES: [&str; 23] = [
    "digest",
    "sign",
    "verify",
    "encrypt",
    "decrypt",
    "sign_recover",
    "verify_recover",
    "message_encrypt",
    "message_decrypt",
    "message_sign",
    "message_verify",
    "generate_key",
    "generate_key_pair",
    "wrap",
    "unwrap",
    "derive",
    "encapsulate",
    "decapsulate",
    "wrap_authenticated",
    "unwrap_authenticated",
    "operation",
    "direct",
    "unknown",
];

/// The fixed unknown-summary reason vocabulary (H9 §82 plus the
/// R2 same-thread nested re-entry reason). Mirrors the frozen
/// contract table; the schema contract test pins them equal.
pub(crate) const UNKNOWN_REASONS: [&str; 7] = [
    "unbound",
    "key_join_lost",
    "metadata_unknown",
    "metadata_conflicting",
    "role_unavailable",
    "not_applicable",
    SAME_THREAD_NESTED_REASON,
];

/// Fixed unknown summaries: every category × reason pair exists, so
/// terminal increments never allocate. Index `category * 7 + reason`
/// in the tables above.
pub(crate) const UNKNOWN_BUCKETS: usize = 23 * 7;

/// Distinct mechanism ids one unknown summary retains for v9
/// detail (inline, allocation-free: terminals never allocate).
/// Past the per-bucket cap, new ids refuse into
/// [`KeyUseEvidence::unknown_mechanism_refused`] while row counters
/// stay exact.
pub(crate) const MAX_UNKNOWN_MECHANISMS_PER_BUCKET: usize = 8;

/// The fixed-summary index for one (category, reason) pair. Total:
/// S1 categories and reducer reasons always land in-vocabulary (a
/// debug assertion guards that), and anything else folds into the
/// `unknown`/`unbound` summary rather than allocating or refusing.
pub(super) fn unknown_index(category: &str, reason: &str) -> usize {
    let cat = UNKNOWN_CATEGORIES
        .iter()
        .position(|known| *known == category)
        .unwrap_or_else(|| {
            debug_assert!(false, "S1 categories stay within the frozen 23");
            UNKNOWN_CATEGORIES
                .iter()
                .position(|known| *known == "unknown")
                .expect("frozen fallback row")
        });
    let why = UNKNOWN_REASONS
        .iter()
        .position(|known| *known == reason)
        .unwrap_or_else(|| {
            debug_assert!(false, "unknown reasons stay within the frozen 7");
            UNKNOWN_REASONS
                .iter()
                .position(|known| *known == "unbound")
                .expect("frozen fallback reason")
        });
    cat * UNKNOWN_REASONS.len() + why
}
