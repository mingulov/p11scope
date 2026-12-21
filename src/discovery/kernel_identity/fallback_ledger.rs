//! SPDX-License-Identifier: GPL-3.0-or-later
//! SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
//! split-from: src/discovery/kernel_identity.rs
//!
//! Kernel fallback reasons, totals and the ledger.

use super::*;

/// Finite userspace-fallback cause for one proof request. Labels and details
/// are fixed strings: they never carry PIDs, paths, verdicts or low-level
/// error text.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum KernelFallbackReason {
    BelowThreshold,
    FdHeadroom,
    TargetLimit,
    AnchorNotInstalled,
    Scope,
    Deadline,
    Clock,
    StreamInvalid,
    TargetUnavailable,
    Unvisited,
    ConflictingDuplicate,
    /// A zombie-group member request that cannot run as a single-request
    /// TID run. Named per request (never a batch verdict); kept in the
    /// kernel-identity oracle only — it never becomes the surfaced
    /// first reason until the schema vocabulary allows it.
    ZombieBatch,
}

impl KernelFallbackReason {
    pub(crate) fn label(self) -> &'static str {
        match self {
            Self::BelowThreshold => "below_threshold",
            Self::FdHeadroom | Self::TargetLimit => "fd_headroom",
            Self::AnchorNotInstalled => "anchor_not_installed",
            Self::Scope => "scope_unavailable",
            Self::Deadline => "deadline",
            Self::Clock => "clock_unavailable",
            Self::StreamInvalid => "stream_invalid",
            Self::TargetUnavailable => "target_unavailable",
            Self::Unvisited => "unvisited",
            Self::ConflictingDuplicate => "conflicting_duplicate",
            Self::ZombieBatch => "zombie_batch",
        }
    }

    pub(crate) fn detail(self) -> Option<&'static str> {
        match self {
            Self::TargetLimit => Some("target_run_limit"),
            _ => None,
        }
    }
}

impl From<RunFailure> for KernelFallbackReason {
    fn from(reason: RunFailure) -> Self {
        match reason {
            RunFailure::Scope => Self::Scope,
            RunFailure::AnchorNotInstalled => Self::AnchorNotInstalled,
            RunFailure::FdHeadroom => Self::FdHeadroom,
            RunFailure::Deadline => Self::Deadline,
            RunFailure::Clock => Self::Clock,
            RunFailure::StreamInvalid => Self::StreamInvalid,
            RunFailure::AttachOrRead => Self::TargetUnavailable,
            RunFailure::BelowThreshold => Self::BelowThreshold,
            RunFailure::TargetLimit => Self::TargetLimit,
            // The member branch intercepts this before any batch
            // fallback; if it ever leaks, it surfaces exactly what the
            // same event produced before the interception existed.
            RunFailure::TargetExited => Self::TargetUnavailable,
        }
    }
}

/// Capture-level fallback disclosure input: a pass counts once if any
/// requested proof fell back or was refused, distinct affected PIDs/keys
/// once per pass, summed across the capture, with the first finite reason
/// preserved. Overlay keys with no kernel route count here as refused
/// (never a userspace fallback edge). Counting happens when the kernel
/// answer is recorded, before the sweep witness runs, so a refused key
/// the witness later proves still counts here.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub(crate) struct KernelFallbackTotals {
    pub(crate) passes: u64,
    pub(crate) pids: u64,
    pub(crate) keys: u64,
    pub(crate) first_reason: Option<KernelFallbackReason>,
}

#[derive(Debug, Default)]
pub(super) struct PassFallback {
    pub(super) pids: BTreeSet<u32>,
    pub(super) keys: BTreeSet<ObjectKey>,
    pub(super) reason: Option<KernelFallbackReason>,
    /// Every per-request name, including ones the surfaced first reason
    /// must not carry. Test oracle only; production reads `reason`.
    #[cfg(test)]
    pub(super) per_pid: BTreeMap<u32, KernelFallbackReason>,
}

/// Session-owned fallback accounting. The current pass opens at anchor
/// installation and rolls up when its guard drops; a pass with no fallback
/// requests adds zero at every unit.
#[derive(Debug, Default)]
pub(crate) struct KernelFallbackLedger {
    pub(super) totals: KernelFallbackTotals,
    pub(super) current: Option<PassFallback>,
}

impl KernelFallbackLedger {
    pub(crate) fn begin_pass(&mut self) {
        self.end_pass();
        self.current = Some(PassFallback::default());
    }

    pub(crate) fn end_pass(&mut self) {
        let Some(pass) = self.current.take() else {
            return;
        };
        if pass.pids.is_empty() {
            return;
        }
        self.totals.passes = self.totals.passes.saturating_add(1);
        self.totals.pids = self.totals.pids.saturating_add(pass.pids.len() as u64);
        self.totals.keys = self.totals.keys.saturating_add(pass.keys.len() as u64);
        if self.totals.first_reason.is_none() {
            self.totals.first_reason = pass.reason;
        }
    }

    pub(crate) fn note_fallback(
        &mut self,
        pid: u32,
        keys: impl IntoIterator<Item = ObjectKey>,
        reason: KernelFallbackReason,
    ) {
        let Some(current) = self.current.as_mut() else {
            return;
        };
        current.pids.insert(pid);
        current.keys.extend(keys);
        #[cfg(test)]
        current.per_pid.insert(pid, reason);
        // `ZombieBatch` counts but never becomes the surfaced first
        // reason: the schema vocabulary has no such label yet.
        let surfaced = !matches!(reason, KernelFallbackReason::ZombieBatch);
        if current.reason.is_none() && surfaced {
            current.reason = Some(reason);
        }
    }

    pub(crate) fn note_batch(&mut self, batch: &AcceptedBatch<'_>, reason: KernelFallbackReason) {
        for request in batch.requests() {
            self.note_fallback(request.pid(), request_keys(request), reason);
        }
    }

    pub(crate) fn totals(&self) -> KernelFallbackTotals {
        self.totals.clone()
    }
}

pub(super) fn request_keys(request: &AcceptedRequest<'_>) -> BTreeSet<ObjectKey> {
    let wanted: BTreeSet<(u64, u64)> = request.ranges().iter().copied().collect();
    request
        .entries()
        .iter()
        .filter(|entry| wanted.contains(&(entry.start, entry.end)))
        .map(ObjectKey::of)
        .collect()
}
