//! SPDX-License-Identifier: GPL-3.0-or-later
//! SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
//! Typed coverage kinds, beside the caller registry and the renderer.
//!
//! Old owners: `src/discovery/caller_registry.rs` (`UnknownReason` with
//! its `code`/`detail`/`text`, `UseCoverage` with its `state`, and
//! `CoverageNote`) and `src/render.rs` (`Evidence::gap_classes` with its
//! status/cause/verdict vocabulary, the `VERDICT_*` consts). Base
//! "810cadbdb". Ports are byte-identical; the differential tests call the
//! old items directly. No PKCS#11 name appears here.
//!
//! Residual (documented, not silent): `UseCoverage::Counted/Witnessed/`
//! `WatchedNoUse` and `CoverageNote::Counted/Watched` are struct variants
//! with private fields, so only the owner can build those old values.
//! Their `from_old` arms are compile-pinned (exhaustive matches) and the
//! `Unknown` arms plus every `UnknownReason` value are differentially
//! tested; the switch lane, which moves the producers, extends the
//! differential test to produced values.

use std::sync::Arc;

/// Why one edge's usage is unknown. Mirror of
/// `caller_registry::UnknownReason`: same variants, same payloads, same
/// order.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum CoverageKind {
    ScanOnly,
    NotAdmitted,
    NotAttached,
    AttachFailed,
    IdentityUnavailable,
    ScopeMembershipUnproven,
    CapacityLimited(&'static str),
    Loss(Arc<str>),
    RetiredBeforeCoverage,
    UseBeforeAdmission,
    CallerExitedBeforeMatch,
    PendingFirstUse,
    Uncounted(Arc<str>),
}

impl CoverageKind {
    /// The beside kind for an old kind. Exhaustive both ways.
    pub(crate) fn from_old(reason: &crate::discovery::caller_registry::UnknownReason) -> Self {
        use crate::discovery::caller_registry::UnknownReason as Old;
        match reason {
            Old::ScanOnly => Self::ScanOnly,
            Old::NotAdmitted => Self::NotAdmitted,
            Old::NotAttached => Self::NotAttached,
            Old::AttachFailed => Self::AttachFailed,
            Old::IdentityUnavailable => Self::IdentityUnavailable,
            Old::ScopeMembershipUnproven => Self::ScopeMembershipUnproven,
            Old::CapacityLimited(resource) => Self::CapacityLimited(resource),
            Old::Loss(reason) => Self::Loss(reason.clone()),
            Old::RetiredBeforeCoverage => Self::RetiredBeforeCoverage,
            Old::UseBeforeAdmission => Self::UseBeforeAdmission,
            Old::CallerExitedBeforeMatch => Self::CallerExitedBeforeMatch,
            Old::PendingFirstUse => Self::PendingFirstUse,
            Old::Uncounted(evidence) => Self::Uncounted(evidence.clone()),
        }
    }

    /// Stable machine code (`entries.coverage.reason`). Port of
    /// `UnknownReason::code`.
    pub(crate) const fn code(&self) -> &'static str {
        match self {
            Self::ScanOnly => "scan_only",
            Self::NotAdmitted => "not_admitted",
            Self::NotAttached => "not_attached",
            Self::AttachFailed => "attach_failed",
            Self::IdentityUnavailable => "identity_unavailable",
            Self::ScopeMembershipUnproven => "scope_membership_unproven",
            Self::CapacityLimited(_) => "capacity_limited",
            Self::Loss(_) => "loss",
            Self::RetiredBeforeCoverage => "retired_before_coverage",
            Self::UseBeforeAdmission => "use_before_admission",
            Self::CallerExitedBeforeMatch => "caller_exited_before_match",
            Self::PendingFirstUse => "pending_first_use",
            Self::Uncounted(_) => "uncounted",
        }
    }

    /// The reason's detail (`entries.coverage.detail`). Port of
    /// `UnknownReason::detail`.
    pub(crate) fn detail(&self) -> Option<&str> {
        match self {
            Self::CapacityLimited(resource) => Some(resource),
            Self::Loss(reason) => Some(reason),
            Self::Uncounted(evidence) => Some(evidence),
            _ => None,
        }
    }

    /// Human wording for snapshots and the dashboard. Port of
    /// `UnknownReason::text`.
    pub(crate) fn text(&self) -> String {
        match self {
            Self::ScanOnly => "scan only".into(),
            Self::NotAdmitted => "not admitted".into(),
            Self::NotAttached => "not attached".into(),
            Self::AttachFailed => "attach failed".into(),
            Self::IdentityUnavailable => "caller identity unavailable".into(),
            Self::ScopeMembershipUnproven => "continuous cgroup membership unproven".into(),
            Self::CapacityLimited(resource) => format!("capacity limited: {resource}"),
            Self::Loss(reason) => format!("loss: {reason}"),
            Self::RetiredBeforeCoverage => "retired before coverage".into(),
            Self::UseBeforeAdmission => "use before admission".into(),
            Self::CallerExitedBeforeMatch => "the caller exited before it could be matched".into(),
            Self::PendingFirstUse => "first use undecided".into(),
            Self::Uncounted(evidence) => format!("uncounted: {evidence}"),
        }
    }
}

/// Per-edge usage coverage: what the edge's usage columns can claim.
/// Mirror of `caller_registry::UseCoverage`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum UseCoverageKind {
    Counted {
        since_ns: u64,
        lossy: bool,
        pid_exit: bool,
    },
    Witnessed {
        first_ns: u64,
    },
    WatchedNoUse {
        since_ns: u64,
        until_ns: Option<u64>,
    },
    Unknown(CoverageKind),
}

impl UseCoverageKind {
    /// The beside kind for an old kind. Exhaustive both ways.
    pub(crate) fn from_old(coverage: &crate::discovery::caller_registry::UseCoverage) -> Self {
        use crate::discovery::caller_registry::UseCoverage as Old;
        match coverage {
            Old::Counted {
                since_ns,
                lossy,
                pid_exit,
            } => Self::Counted {
                since_ns: *since_ns,
                lossy: *lossy,
                pid_exit: *pid_exit,
            },
            Old::Witnessed { first_ns } => Self::Witnessed {
                first_ns: *first_ns,
            },
            Old::WatchedNoUse { since_ns, until_ns } => Self::WatchedNoUse {
                since_ns: *since_ns,
                until_ns: *until_ns,
            },
            Old::Unknown(reason) => Self::Unknown(CoverageKind::from_old(reason)),
        }
    }

    /// Stable state label (`entries.coverage.state`). Port of
    /// `UseCoverage::state`.
    pub(crate) const fn state(&self) -> &'static str {
        match self {
            Self::Counted { .. } => "counted",
            Self::Witnessed { .. } => "witnessed",
            Self::WatchedNoUse { .. } => "watched_no_use",
            Self::Unknown(_) => "unknown",
        }
    }

    /// Port of `UseCoverage::is_witnessed`.
    pub(crate) const fn is_witnessed(&self) -> bool {
        matches!(self, Self::Witnessed { .. })
    }
}

/// One coverage note a producer stages for an edge. Mirror of
/// `caller_registry::CoverageNote`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum CoverageNoteKind {
    Counted { since_ns: u64 },
    Watched { since_ns: u64 },
    Unknown(CoverageKind),
}

impl CoverageNoteKind {
    /// The beside kind for an old kind. Exhaustive both ways.
    pub(crate) fn from_old(note: &crate::discovery::caller_registry::CoverageNote) -> Self {
        use crate::discovery::caller_registry::CoverageNote as Old;
        match note {
            Old::Counted { since_ns } => Self::Counted {
                since_ns: *since_ns,
            },
            Old::Watched { since_ns } => Self::Watched {
                since_ns: *since_ns,
            },
            Old::Unknown(reason) => Self::Unknown(CoverageKind::from_old(reason)),
        }
    }
}

/// Observation verdict: could a call or record be missing. Port of the
/// `gap_classes` observation status vocabulary.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum ObservationStatus {
    Exact,
    Lossy,
}

impl ObservationStatus {
    pub(crate) const fn as_str(self) -> &'static str {
        match self {
            Self::Exact => "exact",
            Self::Lossy => "lossy",
        }
    }

    pub(crate) fn parse(status: &str) -> Option<Self> {
        match status {
            "exact" => Some(Self::Exact),
            "lossy" => Some(Self::Lossy),
            _ => None,
        }
    }
}

/// Attribution verdict: is a name, owner, mechanism or interpretation
/// withheld while counts stay exact. Port of the `gap_classes`
/// attribution status vocabulary.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum AttributionStatus {
    Attested,
    Withheld,
}

impl AttributionStatus {
    pub(crate) const fn as_str(self) -> &'static str {
        match self {
            Self::Attested => "attested",
            Self::Withheld => "withheld",
        }
    }

    pub(crate) fn parse(status: &str) -> Option<Self> {
        match status {
            "attested" => Some(Self::Attested),
            "withheld" => Some(Self::Withheld),
            _ => None,
        }
    }
}

/// Semantics verdict: are the event-derived sections degraded. Port of
/// the `gap_classes` semantics status vocabulary.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum SemanticsStatus {
    Complete,
    Degraded,
    NotApplicable,
}

impl SemanticsStatus {
    pub(crate) const fn as_str(self) -> &'static str {
        match self {
            Self::Complete => "complete",
            Self::Degraded => "degraded",
            Self::NotApplicable => "not_applicable",
        }
    }

    pub(crate) fn parse(status: &str) -> Option<Self> {
        match status {
            "complete" => Some(Self::Complete),
            "degraded" => Some(Self::Degraded),
            "not_applicable" => Some(Self::NotApplicable),
            _ => None,
        }
    }
}

/// Settlement verdict: whether the terminal drain is proven. Port of the
/// `gap_classes` settlement vocabulary.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Settlement {
    Proven,
    Unproven,
}

impl Settlement {
    pub(crate) const fn as_str(self) -> &'static str {
        match self {
            Self::Proven => "proven",
            Self::Unproven => "unproven",
        }
    }

    pub(crate) fn parse(status: &str) -> Option<Self> {
        match status {
            "proven" => Some(Self::Proven),
            "unproven" => Some(Self::Unproven),
            _ => None,
        }
    }
}

/// Capture completeness. Port of the `COMPLETE`/`PARTIAL` vocabulary.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Completeness {
    Complete,
    Partial,
}

impl Completeness {
    pub(crate) const fn as_str(self) -> &'static str {
        match self {
            Self::Complete => "COMPLETE",
            Self::Partial => "PARTIAL",
        }
    }

    pub(crate) fn parse(status: &str) -> Option<Self> {
        match status {
            "COMPLETE" => Some(Self::Complete),
            "PARTIAL" => Some(Self::Partial),
            _ => None,
        }
    }
}

/// Which terminal story `completeness` tells. Port of the `VERDICT_*`
/// vocabulary.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum VerdictDetail {
    CleanProven,
    CleanButUnproven,
    AttributionOnly,
    ConcreteGap,
}

impl VerdictDetail {
    pub(crate) const fn as_str(self) -> &'static str {
        match self {
            Self::CleanProven => VERDICT_CLEAN_PROVEN,
            Self::CleanButUnproven => VERDICT_CLEAN_BUT_UNPROVEN,
            Self::AttributionOnly => VERDICT_ATTRIBUTION_ONLY,
            Self::ConcreteGap => VERDICT_CONCRETE_GAP,
        }
    }

    pub(crate) fn parse(status: &str) -> Option<Self> {
        match status {
            _ if status == VERDICT_CLEAN_PROVEN => Some(Self::CleanProven),
            _ if status == VERDICT_CLEAN_BUT_UNPROVEN => Some(Self::CleanButUnproven),
            _ if status == VERDICT_ATTRIBUTION_ONLY => Some(Self::AttributionOnly),
            _ if status == VERDICT_CONCRETE_GAP => Some(Self::ConcreteGap),
            _ => None,
        }
    }
}

/// Port of `render::VERDICT_CLEAN_PROVEN`.
pub(crate) const VERDICT_CLEAN_PROVEN: &str = "clean_proven";
/// Port of `render::VERDICT_CLEAN_BUT_UNPROVEN`.
pub(crate) const VERDICT_CLEAN_BUT_UNPROVEN: &str = "clean_but_unproven";
/// Port of `render::VERDICT_ATTRIBUTION_ONLY`.
pub(crate) const VERDICT_ATTRIBUTION_ONLY: &str = "attribution_only";
/// Port of `render::VERDICT_CONCRETE_GAP`.
pub(crate) const VERDICT_CONCRETE_GAP: &str = "concrete_gap";

/// Every cause tag `Evidence::gap_classes` can stage, in the order its
/// gates check them: observation, then attribution, then semantics.
/// The all-hit differential test proves both directions.
pub(crate) const GAP_CAUSES: &[&str] = &[
    // Observation, in gate order.
    "discovery",
    "slots",
    "scan_unavailable",
    "modules_skipped",
    "attach_failures",
    "skipped",
    "in_flight_at_end",
    "surfaces",
    "vendor_interfaces",
    "interface_list",
    "event_loss",
    "coverage_retired_slots",
    "start_insert_failures",
    "unmatched_returns",
    "rv_update_failures",
    "cgroup_scope_failures",
    "abi_refusals",
    "malformed_records",
    "provider_changed",
    "kernel_control",
    "pid_namespace",
    "proc_namespace_mismatch",
    "unprotected_live_windows",
    "discovery_ring_loss",
    "discovery_ring_unexplained",
    "events_ring_unexplained",
    "discovery_state_failures",
    "discovery_read_failures",
    "discovery_truncated",
    "task_uprobe_link_losses",
    "pause_partial",
    "pause_unavailable",
    "loader_discovery",
    "scheduling.terminal_drain_truncated",
    "scheduling.sink_dropped_bytes",
    "trace_truncated",
    "pid_descendant_gaps",
    "interface_selection",
    "multi_rebuild_gaps",
    // Attribution, in gate order.
    "semantic_unverified_slots",
    "aliased",
    "module_ambiguous",
    "module_unresolved_slots",
    "unregistered_mechanisms",
    "unpublished_mechanisms",
    "discovery_conflicts",
    "discovery_uncorroborated",
    "interface_selection.selection_count_only",
    // Semantics, in gate order.
    "semantic_capture_failures",
    "template_tail_failures",
    "process_tracking_failures",
    "process_tracking_evictions",
    "state_reconciliations",
    "session_cancel_ambiguities",
    "session_cancel_unknown_flags",
    "operation_state_imports",
    "auth_state_ambiguities",
    "async_target_failures",
    "async_orphans",
    "async_duplicates",
    "async_evictions",
    "fork_state_ambiguities",
    "semantic_state_drops",
    "mechanism_id_overflow",
    "semantic_history_drops",
    "pending_at_end",
    "templates_truncated",
    "shape_decode_total_failures",
];

/// Whether a tag is one `gap_classes` can stage.
pub(crate) fn is_gap_cause(tag: &str) -> bool {
    GAP_CAUSES.contains(&tag)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::discovery::caller_registry::{UnknownReason as OldReason, UseCoverage as OldUse};
    use crate::render::tests::evidence;

    /// Every old unknown reason maps, and code/detail/text agree with
    /// the old methods on unit variants and payload edges.
    #[test]
    fn unknown_reason_agrees_with_old_on_every_variant() {
        let payloads: &[Arc<str>] = &[
            Arc::from(""),
            Arc::from("x"),
            Arc::from("attach slots"),
            Arc::from("a very long resource name that keeps going past any fold width 0123456789"),
            Arc::from("ünïcödé ресурс"),
            Arc::from("braces {0} and \"quotes\" and \n newline"),
        ];
        let mut olds = vec![
            OldReason::ScanOnly,
            OldReason::NotAdmitted,
            OldReason::NotAttached,
            OldReason::AttachFailed,
            OldReason::IdentityUnavailable,
            OldReason::ScopeMembershipUnproven,
            OldReason::RetiredBeforeCoverage,
            OldReason::UseBeforeAdmission,
            OldReason::CallerExitedBeforeMatch,
            OldReason::PendingFirstUse,
        ];
        for resource in ["", "attach slots", "counter endpoints", "fds"] {
            olds.push(OldReason::CapacityLimited(resource));
        }
        for payload in payloads {
            olds.push(OldReason::Loss(payload.clone()));
            olds.push(OldReason::Uncounted(payload.clone()));
        }
        assert_eq!(olds.len(), 10 + 4 + 2 * payloads.len());
        for old in &olds {
            let new = CoverageKind::from_old(old);
            assert_eq!(new.code(), old.code(), "{old:?}");
            assert_eq!(new.detail(), old.detail(), "{old:?}");
            assert_eq!(new.text(), old.text(), "{old:?}");
        }
        // Details exist exactly on the three payload variants.
        for old in &olds {
            let new = CoverageKind::from_old(old);
            assert_eq!(
                new.detail().is_some(),
                matches!(
                    old,
                    OldReason::CapacityLimited(_) | OldReason::Loss(_) | OldReason::Uncounted(_)
                ),
                "{old:?}"
            );
        }
    }

    /// `UseCoverage::Unknown` agrees with the old owner on every reason;
    /// the other three state labels are pinned (their old values are
    /// struct variants only the owner can build; see the module docs).
    #[test]
    fn use_coverage_agrees_with_old() {
        for old in [
            OldReason::ScanOnly,
            OldReason::NotAdmitted,
            OldReason::CapacityLimited("attach slots"),
            OldReason::Loss(Arc::from("regression")),
            OldReason::Uncounted(Arc::from("pair insert failed")),
        ] {
            let old_use = OldUse::Unknown(old);
            let new = UseCoverageKind::from_old(&old_use);
            assert_eq!(new.state(), old_use.state());
            assert_eq!(new.is_witnessed(), old_use.is_witnessed());
            assert_eq!(new.state(), "unknown");
            assert!(!new.is_witnessed());
        }
        assert_eq!(
            UseCoverageKind::Counted {
                since_ns: 7,
                lossy: true,
                pid_exit: false,
            }
            .state(),
            "counted"
        );
        assert_eq!(
            UseCoverageKind::Witnessed { first_ns: 7 }.state(),
            "witnessed"
        );
        assert!(UseCoverageKind::Witnessed { first_ns: 7 }.is_witnessed());
        assert_eq!(
            UseCoverageKind::WatchedNoUse {
                since_ns: 7,
                until_ns: None,
            }
            .state(),
            "watched_no_use"
        );
    }

    /// `CoverageNote::Unknown` maps through; the Counted/Watched arms
    /// are compile-pinned (see the module docs).
    #[test]
    fn coverage_note_unknown_maps_through() {
        for old in [OldReason::ScanOnly, OldReason::Loss(Arc::from("x"))] {
            let note = crate::discovery::caller_registry::CoverageNote::Unknown(old.clone());
            assert_eq!(
                CoverageNoteKind::from_old(&note),
                CoverageNoteKind::Unknown(CoverageKind::from_old(&old))
            );
        }
    }

    /// Restated verdict consts equal the old consts.
    #[test]
    fn verdict_consts_equal_old() {
        assert_eq!(VERDICT_CLEAN_PROVEN, crate::render::VERDICT_CLEAN_PROVEN);
        assert_eq!(
            VERDICT_CLEAN_BUT_UNPROVEN,
            crate::render::VERDICT_CLEAN_BUT_UNPROVEN
        );
        assert_eq!(
            VERDICT_ATTRIBUTION_ONLY,
            crate::render::VERDICT_ATTRIBUTION_ONLY
        );
        assert_eq!(VERDICT_CONCRETE_GAP, crate::render::VERDICT_CONCRETE_GAP);
    }

    /// Status vocabularies match the old default and parse exactly.
    #[test]
    fn statuses_match_old_default_and_parse() {
        let default = crate::render::GapClasses::default();
        assert_eq!(
            ObservationStatus::parse(default.observation.status),
            Some(ObservationStatus::Exact)
        );
        assert_eq!(
            AttributionStatus::parse(default.attribution.status),
            Some(AttributionStatus::Attested)
        );
        assert_eq!(
            SemanticsStatus::parse(default.semantics.status),
            Some(SemanticsStatus::Complete)
        );
        assert_eq!(
            Settlement::parse(default.settlement),
            Some(Settlement::Unproven)
        );
        assert_eq!(ObservationStatus::Exact.as_str(), "exact");
        assert_eq!(ObservationStatus::Lossy.as_str(), "lossy");
        assert_eq!(AttributionStatus::Attested.as_str(), "attested");
        assert_eq!(AttributionStatus::Withheld.as_str(), "withheld");
        assert_eq!(SemanticsStatus::Complete.as_str(), "complete");
        assert_eq!(SemanticsStatus::Degraded.as_str(), "degraded");
        assert_eq!(SemanticsStatus::NotApplicable.as_str(), "not_applicable");
        assert_eq!(Settlement::Proven.as_str(), "proven");
        assert_eq!(Settlement::Unproven.as_str(), "unproven");
        assert_eq!(Completeness::Complete.as_str(), "COMPLETE");
        assert_eq!(Completeness::Partial.as_str(), "PARTIAL");
        for bad in ["", "EXACT", "exact ", " exact", "loss", "UNKNOWN"] {
            assert_eq!(ObservationStatus::parse(bad), None, "{bad:?}");
            assert_eq!(AttributionStatus::parse(bad), None, "{bad:?}");
            assert_eq!(SemanticsStatus::parse(bad), None, "{bad:?}");
            assert_eq!(Settlement::parse(bad), None, "{bad:?}");
            assert_eq!(Completeness::parse(bad), None, "{bad:?}");
            assert_eq!(VerdictDetail::parse(bad), None, "{bad:?}");
        }
        for (text, verdict) in [
            ("clean_proven", VerdictDetail::CleanProven),
            ("clean_but_unproven", VerdictDetail::CleanButUnproven),
            ("attribution_only", VerdictDetail::AttributionOnly),
            ("concrete_gap", VerdictDetail::ConcreteGap),
        ] {
            assert_eq!(VerdictDetail::parse(text), Some(verdict));
            assert_eq!(verdict.as_str(), text);
        }
    }

    /// The golden schema pins every status, completeness and verdict
    /// label this module renders.
    #[test]
    fn golden_schema_pins_status_vocabulary() {
        let schema = load_schema();
        let at = |pointer: &str| -> Vec<String> {
            schema
                .pointer(pointer)
                .and_then(serde_json::Value::as_array)
                .unwrap_or_else(|| panic!("schema lacks {pointer}"))
                .iter()
                .filter_map(|v| v.as_str().map(str::to_owned))
                .collect()
        };
        assert_eq!(
            at("/properties/evidence/properties/completeness/enum"),
            ["COMPLETE", "PARTIAL"]
        );
        assert_eq!(
            at("/properties/evidence/properties/verdict_detail/enum"),
            [
                "clean_proven",
                "clean_but_unproven",
                "attribution_only",
                "concrete_gap"
            ]
        );
        assert_eq!(
            at(
                "/properties/evidence/properties/gap_classes/properties/observation/properties/status/enum"
            ),
            ["exact", "lossy"]
        );
        assert_eq!(
            at(
                "/properties/evidence/properties/gap_classes/properties/attribution/properties/status/enum"
            ),
            ["attested", "withheld"]
        );
        assert_eq!(
            at(
                "/properties/evidence/properties/gap_classes/properties/semantics/properties/status/enum"
            ),
            ["complete", "degraded", "not_applicable"]
        );
        assert_eq!(
            at("/properties/evidence/properties/gap_classes/properties/settlement/enum"),
            ["proven", "unproven"]
        );
    }

    fn load_schema() -> serde_json::Value {
        let path = concat!(
            env!("CARGO_MANIFEST_DIR"),
            "/docs/schema/observed-profile-v3.schema.json"
        );
        serde_json::from_str(&std::fs::read_to_string(path).unwrap()).unwrap()
    }

    /// The old base fixture stages no cause: statuses are the defaults.
    #[test]
    fn clean_fixture_stages_no_cause() {
        for include_selection in [false, true] {
            let classes = evidence().gap_classes(include_selection);
            assert!(classes.observation.causes.is_empty(), "{classes:?}");
            assert!(classes.attribution.causes.is_empty(), "{classes:?}");
            assert!(classes.semantics.causes.is_empty(), "{classes:?}");
            assert_eq!(classes.observation.status, "exact");
            assert_eq!(classes.attribution.status, "attested");
            assert_eq!(classes.semantics.status, "complete");
        }
    }

    /// Trip every gate of the old `gap_classes`, then prove the cause
    /// list equals the old output exactly, in order, in every class.
    #[test]
    fn all_hit_fixture_matches_cause_list_exactly() {
        use crate::render::{RingAccountEvidence, SkippedOut};
        let mut ev = evidence();
        ev.discovery.modules.clear();
        ev.slots = 0;
        ev.discovery.scan_unavailable = Some("boom".into());
        ev.discovery.modules_skipped.push(SkippedOut {
            name: "m".into(),
            reason: "r".into(),
        });
        ev.attach_failures.push("f".into());
        ev.skipped.push(SkippedOut {
            name: "d".into(),
            reason: "not null".into(),
        });
        ev.in_flight_at_end = 1;
        ev.surfaces.push(crate::plan::SurfaceSummary {
            source: "s".into(),
            walk: "partial".into(),
            acquisition: "ok".into(),
            functions: 1,
        });
        ev.vendor_interfaces = 1;
        ev.interface_list = "error: boom".into();
        ev.event_loss = 1;
        ev.coverage_retired_slots = 1;
        ev.start_insert_failures = 1;
        ev.unmatched_returns = 1;
        ev.rv_update_failures = 1;
        ev.cgroup_scope_failures = 1;
        ev.abi_refusals = 1;
        ev.malformed_records = 1;
        ev.provider_changed = true;
        ev.kernel_control.capture_halted = true;
        ev.pid_namespace = crate::pidns::PidNamespaceEvidence {
            observer: "nested",
            kernel_pids: "initial",
            proc_pids: "foreign",
        };
        ev.unprotected_live_windows = 1;
        ev.discovery_ring_loss = 1;
        for ring in [
            &mut ev.ring_accounting.discovery,
            &mut ev.ring_accounting.events,
        ] {
            *ring = Some(RingAccountEvidence {
                produced: 0,
                consumed: 0,
                dropped: 0,
                still_queued: None,
                unexplained: Some(1),
            });
        }
        ev.discovery_state_failures = 1;
        ev.discovery_read_failures = 1;
        ev.discovery_truncated = 1;
        ev.task_uprobe_link_losses = 1;
        ev.pause_partial = 1;
        ev.pause_unavailable = 1;
        ev.loader_discovery.state_read_failures = 1;
        ev.scheduling.terminal_drain_truncated = true;
        ev.stdout_data_sink = true;
        ev.scheduling.sink_dropped_bytes = 1;
        ev.trace_truncated = true;
        ev.pid_descendant_gaps = 1;
        ev.interface_selection.selection_truncated = true;
        ev.multi_rebuild_gaps = 1;
        ev.semantic_unverified_slots = 5;
        ev.aliased.push(vec!["x".into()]);
        ev.discovery.module_ambiguous = 1;
        ev.module_unresolved_slots = 1;
        ev.unregistered_mechanisms = 1;
        ev.unpublished_mechanisms = 1;
        ev.discovery.conflicts = 1;
        ev.discovery.uncorroborated = 1;
        ev.interface_selection.tuples.push(count_only_tuple());
        ev.semantic_capture_failures = 1;
        ev.template_tail_failures = 1;
        ev.process_tracking_failures = 1;
        ev.process_tracking_evictions = 1;
        ev.state_reconciliations = 1;
        ev.session_cancel_ambiguities = 1;
        ev.session_cancel_unknown_flags = 1;
        ev.operation_state_imports = 1;
        ev.auth_state_ambiguities = 1;
        ev.async_target_failures = 1;
        ev.async_orphans = 1;
        ev.async_duplicates = 1;
        ev.async_evictions = 1;
        ev.fork_state_ambiguities = 1;
        ev.semantic_state_drops = 1;
        ev.mechanism_id_overflow = 1;
        ev.semantic_history_drops = 1;
        ev.pending_at_end = 1;
        ev.templates_truncated = true;
        ev.shape_decode_total_failures = 1;

        let classes = ev.gap_classes(true);
        let expected_observation: Vec<&str> = GAP_CAUSES[..39].to_vec();
        let expected_attribution: Vec<&str> = GAP_CAUSES[39..48].to_vec();
        let expected_semantics: Vec<&str> = GAP_CAUSES[48..].to_vec();
        assert_eq!(GAP_CAUSES.len(), 68);
        assert_eq!(classes.observation.causes, expected_observation);
        assert_eq!(classes.attribution.causes, expected_attribution);
        assert_eq!(classes.semantics.causes, expected_semantics);
        assert_eq!(classes.observation.status, "lossy");
        assert_eq!(classes.attribution.status, "withheld");
        assert_eq!(classes.semantics.status, "degraded");
        assert_eq!(classes.open_calls, 1);
        // Every staged tag parses through the closed vocabulary.
        for cause in classes
            .observation
            .causes
            .iter()
            .chain(classes.attribution.causes.iter())
            .chain(classes.semantics.causes.iter())
        {
            assert!(is_gap_cause(cause), "{cause}");
        }
        assert!(!is_gap_cause("no_such_cause"));
        assert!(!is_gap_cause(""));
    }

    /// A selection-count-only tuple, the shape the old selection tests
    /// build. No name or version claim: the authority alone stages the
    /// attribution cause.
    fn count_only_tuple() -> crate::render::SelectionTuple {
        use p11scope_manifest::manifest::{
            SelectionAuthority, SelectionNameClass, SelectionRequest, SelectionVersionClass,
        };
        let request = SelectionRequest {
            name: SelectionNameClass::Null,
            version: SelectionVersionClass::Null,
            flags: 0,
        };
        crate::render::SelectionTuple {
            module: 0,
            request,
            rv: 0,
            result: None,
            table_match: false,
            inventory_matches: vec![],
            authority: SelectionAuthority::SelectionCountOnly,
            count: 1,
        }
    }

    /// The old verdict on clean, gapped and attribution-only evidence
    /// parses through the typed verdicts.
    #[test]
    fn verdict_matches_old_on_three_shapes() {
        let mut clean = evidence();
        clean.drain_proven = true;
        clean.verdict();
        assert_eq!(clean.completeness, "COMPLETE");
        assert_eq!(
            Completeness::parse(clean.completeness),
            Some(Completeness::Complete)
        );
        assert_eq!(
            VerdictDetail::parse(clean.verdict_detail),
            Some(VerdictDetail::CleanProven)
        );

        let mut clean_unproven = evidence();
        assert!(!clean_unproven.drain_proven);
        clean_unproven.verdict();
        assert_eq!(clean_unproven.completeness, "COMPLETE");
        assert_eq!(
            VerdictDetail::parse(clean_unproven.verdict_detail),
            Some(VerdictDetail::CleanButUnproven)
        );

        let mut gapped = evidence();
        gapped.in_flight_at_end = 1;
        gapped.verdict();
        assert_eq!(gapped.completeness, "PARTIAL");
        assert_eq!(
            Completeness::parse(gapped.completeness),
            Some(Completeness::Partial)
        );
        assert_eq!(
            VerdictDetail::parse(gapped.verdict_detail),
            Some(VerdictDetail::ConcreteGap)
        );

        let mut attribution_only = evidence();
        attribution_only.aliased.push(vec!["x".into()]);
        attribution_only.verdict();
        assert_eq!(attribution_only.completeness, "PARTIAL");
        assert_eq!(
            VerdictDetail::parse(attribution_only.verdict_detail),
            Some(VerdictDetail::AttributionOnly)
        );
    }
}
