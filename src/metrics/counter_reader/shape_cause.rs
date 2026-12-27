//! SPDX-License-Identifier: GPL-3.0-or-later
//! SPDX-FileCopyrightText: 2026 Denis Mingulov
//! split-from: src/metrics/counter_reader.rs
//!
//! Reader map-shape refusal causes. Lives outside the parent ratchet row; included via `mod`.

/// The exact check behind a [`ReadStage::Shape`]. One variant per refusal
/// origin, so diagnostics name the failing gate; the public refusal token
/// stays undifferentiated. The shared map-shape helper takes the caller's
/// variant, so each checked map keeps its own cause.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(in crate::metrics) enum ReaderShapeCause {
    BankInnerShape,
    BindingAbsent,
    CookieMapMissing,
    CookieShape,
    CookieView,
    CpuCountMismatch,
    CpuCountUnavailable,
    EvidenceMapMissing,
    EvidenceShape,
    EvidenceView,
    FaultShape,
    HealthMapMissing,
    HealthShape,
    HealthView,
    InternalMapMissing,
    InternalShape,
    InternalView,
    OwnerMapMissing,
    OwnerShape,
    OwnerView,
    PlanLimitsMismatch,
    PublishedIndexDuplicate,
    PublishedIndexMissing,
    RootMapMissing,
    RootShape,
    RootView,
    RvKeysOverflow,
    RvMapMissing,
    RvShape,
    RvView,
    SnapshotModeMismatch,
    StartsMapMissing,
    StartsShape,
    StatsMapMissing,
    StatsShape,
    StatsViewCounts,
    StatsViewLatency,
    StatsViewTimestamps,
}

impl ReaderShapeCause {
    #[cfg(test)]
    pub(in crate::metrics) const ALL: [Self; 38] = [
        Self::BankInnerShape,
        Self::BindingAbsent,
        Self::CookieMapMissing,
        Self::CookieShape,
        Self::CookieView,
        Self::CpuCountMismatch,
        Self::CpuCountUnavailable,
        Self::EvidenceMapMissing,
        Self::EvidenceShape,
        Self::EvidenceView,
        Self::FaultShape,
        Self::HealthMapMissing,
        Self::HealthShape,
        Self::HealthView,
        Self::InternalMapMissing,
        Self::InternalShape,
        Self::InternalView,
        Self::OwnerMapMissing,
        Self::OwnerShape,
        Self::OwnerView,
        Self::PlanLimitsMismatch,
        Self::PublishedIndexDuplicate,
        Self::PublishedIndexMissing,
        Self::RootMapMissing,
        Self::RootShape,
        Self::RootView,
        Self::RvKeysOverflow,
        Self::RvMapMissing,
        Self::RvShape,
        Self::RvView,
        Self::SnapshotModeMismatch,
        Self::StartsMapMissing,
        Self::StartsShape,
        Self::StatsMapMissing,
        Self::StatsShape,
        Self::StatsViewCounts,
        Self::StatsViewLatency,
        Self::StatsViewTimestamps,
    ];
}
