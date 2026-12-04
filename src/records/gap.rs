//! SPDX-License-Identifier: GPL-3.0-or-later
//! SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
//! Typed gaps: one owner for every gap, refusal, skip, deferral and
//! coverage kind.
//!
//! A gap is built only through constructors that take a typed subject
//! and a typed kind. The valid (subject, reason) pairs are the
//! constructors; renderers format from the kind. Every template below
//! renders the same text as today's producer. No PKCS#11 name appears
//! here: subjects are observer vocabulary (modules, endpoints, callers,
//! discovery scopes).

use super::coverage::CoverageKind;
use super::deferral::DeferralKind;
use super::refusal::RefusalKind;
use super::skip::SkipKind;

/// What a gap is about. Closed: every catalogue row names one.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum SubjectClass {
    Module,
    Endpoint,
    Discovery,
    ProcessView,
    RunTree,
    LearnedFile,
    OwnedPause,
    CountingCoverage,
    CallerEdge,
    RunStop,
    MetricsScope,
    StaticProbe,
    FunctionEntry,
    OwnedHandoff,
}

impl SubjectClass {
    /// The stable catalogue name.
    pub(crate) const fn as_str(self) -> &'static str {
        match self {
            Self::Module => "module",
            Self::Endpoint => "endpoint",
            Self::Discovery => "discovery",
            Self::ProcessView => "process_view",
            Self::RunTree => "run_tree",
            Self::LearnedFile => "learned_file",
            Self::OwnedPause => "owned_pause",
            Self::CountingCoverage => "counting_coverage",
            Self::CallerEdge => "caller_edge",
            Self::RunStop => "run_stop",
            Self::MetricsScope => "metrics_scope",
            Self::StaticProbe => "static_probe",
            Self::FunctionEntry => "function_entry",
            Self::OwnedHandoff => "owned_handoff",
        }
    }

    pub(crate) fn parse(name: &str) -> Option<Self> {
        match name {
            "module" => Some(Self::Module),
            "endpoint" => Some(Self::Endpoint),
            "discovery" => Some(Self::Discovery),
            "process_view" => Some(Self::ProcessView),
            "run_tree" => Some(Self::RunTree),
            "learned_file" => Some(Self::LearnedFile),
            "owned_pause" => Some(Self::OwnedPause),
            "counting_coverage" => Some(Self::CountingCoverage),
            "caller_edge" => Some(Self::CallerEdge),
            "run_stop" => Some(Self::RunStop),
            "metrics_scope" => Some(Self::MetricsScope),
            "static_probe" => Some(Self::StaticProbe),
            "function_entry" => Some(Self::FunctionEntry),
            "owned_handoff" => Some(Self::OwnedHandoff),
            _ => None,
        }
    }

    pub(crate) fn all() -> &'static [Self] {
        use SubjectClass as C;
        &[
            C::Module,
            C::Endpoint,
            C::Discovery,
            C::ProcessView,
            C::RunTree,
            C::LearnedFile,
            C::OwnedPause,
            C::CountingCoverage,
            C::CallerEdge,
            C::RunStop,
            C::MetricsScope,
            C::StaticProbe,
            C::FunctionEntry,
            C::OwnedHandoff,
        ]
    }
}

/// Which record family a catalogue row belongs to.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum RecordKind {
    Refusal,
    Skip,
    Deferral,
    Coverage,
}

impl RecordKind {
    pub(crate) const fn as_str(self) -> &'static str {
        match self {
            Self::Refusal => "refusal",
            Self::Skip => "skip",
            Self::Deferral => "deferral",
            Self::Coverage => "coverage",
        }
    }

    pub(crate) fn parse(name: &str) -> Option<Self> {
        match name {
            "refusal" => Some(Self::Refusal),
            "skip" => Some(Self::Skip),
            "deferral" => Some(Self::Deferral),
            "coverage" => Some(Self::Coverage),
            _ => None,
        }
    }
}

/// The typed kind of one gap: a refusal, skip, deferral or coverage
/// kind. At the switch the untyped `Skipped { subject, reason }` pairs
/// become these.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum GapKind {
    Refusal(RefusalKind),
    Skip(SkipKind),
    Deferral(DeferralKind),
    Coverage(CoverageKind),
}

impl GapKind {
    pub(crate) const fn record_kind(&self) -> RecordKind {
        match self {
            Self::Refusal(_) => RecordKind::Refusal,
            Self::Skip(_) => RecordKind::Skip,
            Self::Deferral(_) => RecordKind::Deferral,
            Self::Coverage(_) => RecordKind::Coverage,
        }
    }
}

/// A module path subject. Paths are opaque: producers never validate
/// them, so neither does this type (same bounds, same refusals).
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct ModuleSubject(pub(crate) String);

impl ModuleSubject {
    pub(crate) fn new(path: impl Into<String>) -> Self {
        Self(path.into())
    }
}

/// One typed gap: its subject and its kind. Built only through the
/// constructors below, one per valid (subject, reason) family.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct Gap {
    subject: String,
    subject_class: SubjectClass,
    kind: GapKind,
}

impl Gap {
    /// A module refusal gap, filed under the module's path.
    pub(crate) fn refusal(module: &ModuleSubject, kind: RefusalKind) -> Self {
        Self {
            subject: module.0.clone(),
            subject_class: SubjectClass::Module,
            kind: GapKind::Refusal(kind),
        }
    }

    /// A capture skip gap. Fixed-subject kinds file under their fixed
    /// subject; the module/detail subjects travel in `subject`.
    pub(crate) fn skip(subject: String, subject_class: SubjectClass, kind: SkipKind) -> Self {
        Self {
            subject,
            subject_class,
            kind: GapKind::Skip(kind),
        }
    }

    /// A deferral gap: receipts and folds file under the deferred-attach
    /// subject, prearm refusals under the deferred module, and the
    /// renewing work-interval sentence under the discovery subject.
    pub(crate) fn deferral(kind: &DeferralKind, module: Option<&ModuleSubject>) -> Self {
        let subject_class = match kind {
            DeferralKind::WorkInterval => SubjectClass::Discovery,
            DeferralKind::Prearm { .. } => SubjectClass::Module,
            DeferralKind::Receipt { .. } | DeferralKind::Fold { .. } => SubjectClass::Endpoint,
        };
        let subject = match kind.fixed_subject() {
            Some(fixed) => fixed.to_string(),
            None => module.map(|m| m.0.clone()).unwrap_or_default(),
        };
        Self {
            subject,
            subject_class,
            kind: GapKind::Deferral(kind.clone()),
        }
    }

    /// A per-edge coverage gap.
    pub(crate) fn coverage(caller: String, kind: CoverageKind) -> Self {
        Self {
            subject: caller,
            subject_class: SubjectClass::CallerEdge,
            kind: GapKind::Coverage(kind),
        }
    }

    pub(crate) fn subject(&self) -> &str {
        &self.subject
    }

    pub(crate) fn subject_class(&self) -> SubjectClass {
        self.subject_class
    }

    pub(crate) fn kind(&self) -> &GapKind {
        &self.kind
    }
}

#[cfg(test)]
mod tests {
    use super::super::deferral::DeferralKind as D;
    use super::super::refusal::RefusalKind as R;
    use super::super::skip::SkipKind as S;
    use super::*;

    /// Constructors file every family under its subject with its kind.
    #[test]
    fn constructors_file_subjects_with_kinds() {
        let module = ModuleSubject::new("/opt/vendor/libx.so");
        let gap = Gap::refusal(&module, R::CapacityWhole);
        assert_eq!(gap.subject(), "/opt/vendor/libx.so");
        assert_eq!(gap.subject_class(), SubjectClass::Module);
        assert_eq!(gap.kind(), &GapKind::Refusal(R::CapacityWhole));
        assert_eq!(gap.kind().record_kind(), RecordKind::Refusal);

        let gap = Gap::skip(
            "discovery subject".to_string(),
            SubjectClass::Discovery,
            S::GenericDiscovery,
        );
        assert_eq!(gap.subject(), "discovery subject");
        assert_eq!(gap.subject_class(), SubjectClass::Discovery);
        assert_eq!(gap.kind().record_kind(), RecordKind::Skip);

        let receipt = D::Receipt { count: 2 };
        let gap = Gap::deferral(&receipt, None);
        assert_eq!(
            gap.subject(),
            super::super::deferral::DEFERRED_ATTACH_SUBJECT
        );
        assert_eq!(gap.subject_class(), SubjectClass::Endpoint);
        assert_eq!(gap.kind().record_kind(), RecordKind::Deferral);

        let prearm = D::Prearm {
            detail: "fstat failed".to_string(),
        };
        let gap = Gap::deferral(&prearm, Some(&module));
        assert_eq!(gap.subject(), "/opt/vendor/libx.so");
        assert_eq!(gap.subject_class(), SubjectClass::Module);

        // The work-interval sentence files under discovery, not the
        // endpoint class of receipts and folds.
        let gap = Gap::deferral(&D::WorkInterval, None);
        assert_eq!(
            gap.subject(),
            super::super::deferral::WORK_INTERVAL_GAP_SUBJECT
        );
        assert_eq!(gap.subject_class(), SubjectClass::Discovery);

        let gap = Gap::coverage("caller 7".to_string(), CoverageKind::ScanOnly);
        assert_eq!(gap.subject(), "caller 7");
        assert_eq!(gap.subject_class(), SubjectClass::CallerEdge);
        assert_eq!(gap.kind().record_kind(), RecordKind::Coverage);
    }

    /// Subject classes and record kinds round-trip through the catalogue
    /// names, and reject anything else.
    #[test]
    fn classes_round_trip_and_reject() {
        for class in SubjectClass::all() {
            assert_eq!(SubjectClass::parse(class.as_str()), Some(*class));
        }
        assert_eq!(SubjectClass::all().len(), 14);
        for bad in ["", "MODULE", "module ", " module", "caller", "table"] {
            assert_eq!(SubjectClass::parse(bad), None, "{bad:?}");
        }
        for (name, kind) in [
            ("refusal", RecordKind::Refusal),
            ("skip", RecordKind::Skip),
            ("deferral", RecordKind::Deferral),
            ("coverage", RecordKind::Coverage),
        ] {
            assert_eq!(RecordKind::parse(name), Some(kind));
            assert_eq!(kind.as_str(), name);
        }
        assert_eq!(RecordKind::parse("gap"), None);
        assert_eq!(RecordKind::parse(""), None);
    }
}
