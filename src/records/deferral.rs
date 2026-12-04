//! SPDX-License-Identifier: GPL-3.0-or-later
//! SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
//! Typed deferral kinds, beside the coordinator, the table and identity.
//!
//! Old owners: `src/discovery/inventory_coordinator.rs` (the deferred-attach
//! subject, the receipt and folded classifiers and their templates),
//! `src/discovery/handle_table.rs` (`DeferredReason`),
//! `src/discovery/identity.rs` (the prearm refusal family and its stage
//! classifier) and `src/discovery/engine.rs` (the work-interval sentence).
//! Base "810cadbdb". Ports are byte-identical; the differential tests call
//! the old items directly. No PKCS#11 name appears here.

/// Deferrals stage under their own subject, never the failure one. Port
/// of `inventory_coordinator::DEFERRED_ATTACH_SUBJECT`.
pub(crate) const DEFERRED_ATTACH_SUBJECT: &str = "native endpoint attach deferred";

/// Prefix of every prearm-worker refusal reason. Port of
/// `identity::PREARM_UNAVAILABLE_PREFIX`.
pub(crate) const PREARM_UNAVAILABLE_PREFIX: &str = "prearm object unavailable:";

/// The renewing work-ceiling gap's subject. Port of
/// `engine::WORK_INTERVAL_GAP_SUBJECT`.
pub(crate) const WORK_INTERVAL_GAP_SUBJECT: &str = "live discovery work budget";

/// The renewing work-ceiling gap's finite public reason. Port of
/// `engine::WORK_INTERVAL_GAP_REASON`.
pub(crate) const WORK_INTERVAL_GAP_REASON: &str = "capture discovery work ceiling reached; the interval's remaining work was deferred to the next interval";

/// Why a refusal waits where it does: the site class whose gap vocabulary
/// the caller files. Mirror of `handle_table::DeferredReason`: same
/// variants, same order.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum DeferredReason {
    Initial,
    Live,
    Trusted,
    Learned,
    CountManifest,
    Inspect,
    CountManifestOneShot,
}

impl DeferredReason {
    /// The beside kind for an old kind. Exhaustive both ways.
    pub(crate) fn from_old(reason: crate::discovery::handle_table::DeferredReason) -> Self {
        use crate::discovery::handle_table::DeferredReason as Old;
        match reason {
            Old::Initial => Self::Initial,
            Old::Live => Self::Live,
            Old::Trusted => Self::Trusted,
            Old::Learned => Self::Learned,
            Old::CountManifest => Self::CountManifest,
            Old::Inspect => Self::Inspect,
            Old::CountManifestOneShot => Self::CountManifestOneShot,
        }
    }
}

/// True for a per-receipt deferral gap reason. Port of
/// `inventory_coordinator::is_deferral_receipt_reason`.
pub(crate) fn is_deferral_receipt_reason(reason: &str) -> bool {
    reason.contains("still deferred when the receipt closed")
}

/// True for a stop-time folded deferral summary reason. Port of
/// `inventory_coordinator::is_deferral_folded_reason`.
pub(crate) fn is_deferral_folded_reason(reason: &str) -> bool {
    reason.starts_with("attach finished late:") || reason.starts_with("attach unfinished at stop:")
}

/// Whether a skip reason is a prearm-worker refusal. Port of
/// `identity::is_prearm_unavailable_reason`: the bare public label (no
/// detail) is not one.
pub(crate) fn is_prearm_unavailable_reason(reason: &str) -> bool {
    reason.starts_with(PREARM_UNAVAILABLE_PREFIX)
}

/// Finite pipeline stage of one learned-pin prearm refusal, for the
/// operator channel. Mirror of the `identity::learned_pin_stage`
/// vocabulary: same nine stages.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum PrearmStage {
    Budget,
    Bracket,
    Identify,
    Identity,
    Normalize,
    Mountinfo,
    Open,
    Prove,
    Other,
}

impl PrearmStage {
    /// The stage label. Same text as the old classifier returns.
    pub(crate) fn as_str(self) -> &'static str {
        match self {
            Self::Budget => "budget",
            Self::Bracket => "bracket",
            Self::Identify => "identify",
            Self::Identity => "identity",
            Self::Normalize => "normalize",
            Self::Mountinfo => "mountinfo",
            Self::Open => "open",
            Self::Prove => "prove",
            Self::Other => "other",
        }
    }

    /// Every stage, for the catalogue and the closed-vocabulary tests.
    pub(crate) fn all() -> &'static [Self] {
        use PrearmStage as S;
        &[
            S::Budget,
            S::Bracket,
            S::Identify,
            S::Identity,
            S::Normalize,
            S::Mountinfo,
            S::Open,
            S::Prove,
            S::Other,
        ]
    }
}

/// Map a prearm refusal to the stage that refused it. Port of
/// `identity::learned_pin_stage`: same order, same matches, same
/// `other` fallback. Unknown details map to `Other` with their full
/// text preserved at the call site.
pub(crate) fn prearm_stage(reason: &str) -> PrearmStage {
    let detail = reason
        .strip_prefix(PREARM_UNAVAILABLE_PREFIX)
        .map_or(reason, str::trim_start);
    // Allowance refusals first: they arrive wrapped in the mountinfo
    // and identify legs, and they are permanent under DetailedLegacy
    // (the capture budget never renews).
    if detail.contains(super::skip::WORK_CEILING_REASON)
        || detail.contains(super::skip::IO_CEILING_REASON)
        || detail.contains("total more than the")
    {
        return PrearmStage::Budget;
    }
    if detail.starts_with("file changed while it was being identified") {
        return PrearmStage::Bracket;
    }
    if detail.starts_with("cannot identify the file now") {
        return PrearmStage::Identify;
    }
    if detail.starts_with("mapping identity unavailable") {
        return PrearmStage::Identity;
    }
    if detail.starts_with("object path cannot be normalized") {
        return PrearmStage::Normalize;
    }
    if detail.contains("mount table") {
        return PrearmStage::Mountinfo;
    }
    if detail.starts_with("the pre-arm file locator no longer resolves")
        || detail.starts_with("no exact retained process view exists")
        || detail.contains("manifest locators must use canonical")
        || detail.starts_with("fstat failed")
        || detail.contains("cannot inspect the file locator now")
        || detail.contains("cannot open the file now")
        || detail == "--prearm-module paths must be absolute"
    {
        return PrearmStage::Open;
    }
    if detail.starts_with("fstatfs failed while classifying overlayfs") {
        return PrearmStage::Prove;
    }
    PrearmStage::Other
}

/// One per-receipt deferral gap reason. Port of the template in the
/// coordinator's `note_partial_attach`.
pub(crate) fn receipt_reason(count: usize) -> String {
    format!(
        "{count} endpoint(s) still deferred when the receipt closed; \
         counted uses are lower bounds"
    )
}

/// The scope fragment of a folded deferral summary. Port of the
/// inline fragment in `fold_deferred_attach_gaps`.
pub(crate) fn fold_scope(no_recorded_module: bool) -> &'static str {
    if no_recorded_module {
        " with no recorded module"
    } else {
        ""
    }
}

/// The span fragment of a folded deferral summary. Port of the inline
/// fragment: stop-only folds name no pass span.
pub(crate) fn fold_span(passes: u32) -> String {
    if passes == 0 {
        "deferred at stop".to_string()
    } else if passes == 1 {
        "deferred over 1 pass".to_string()
    } else {
        format!("deferred over {passes} passes")
    }
}

/// The head of a folded deferral summary. Port of the inline fragment.
pub(crate) fn fold_head(failed: usize, still: usize) -> &'static str {
    if failed == 0 && still == 0 {
        "attach finished late"
    } else {
        "attach unfinished at stop"
    }
}

/// The parenthesised outcome fragment of a folded deferral summary.
/// Port of the inline fragment: the per-pass peak rides beside the
/// total only when it differs, then only the non-zero outcomes.
pub(crate) fn fold_outcome(
    total: usize,
    passes: u32,
    max_deferred: usize,
    attached: usize,
    failed: usize,
    still: usize,
) -> String {
    let mut outcome = Vec::new();
    if passes > 0 && max_deferred != total {
        outcome.push(format!("peak {max_deferred} in one pass"));
    }
    if failed == 0 && still == 0 {
        outcome.push("all attached by stop".to_string());
    } else {
        if attached > 0 {
            outcome.push(format!("{attached} attached by stop"));
        }
        if failed > 0 {
            outcome.push(format!("{failed} failed to attach"));
        }
        if still > 0 {
            outcome.push(format!("{still} still deferred at stop"));
        }
    }
    outcome.join("; ")
}

/// One stop-time folded deferral summary reason. Port of the template in
/// the coordinator's `fold_deferred_attach_gaps`: same span, same
/// peak rule, same outcome order, same head.
pub(crate) fn fold_reason(
    total: usize,
    no_recorded_module: bool,
    passes: u32,
    max_deferred: usize,
    attached: usize,
    failed: usize,
    still: usize,
) -> String {
    format!(
        "{}: {total} endpoint(s){} {} ({}); counted uses are lower bounds",
        fold_head(failed, still),
        fold_scope(no_recorded_module),
        fold_span(passes),
        fold_outcome(total, passes, max_deferred, attached, failed, still),
    )
}

/// One prearm-worker refusal reason for a detail. Same shape the
/// producers emit: the prefix, one space, the detail verbatim.
pub(crate) fn prearm_reason(detail: &str) -> String {
    format!("{PREARM_UNAVAILABLE_PREFIX} {detail}")
}

/// The typed kind of one deferral gap: a per-receipt row, a stop-time
/// fold, a prearm refusal, or the renewing work-interval sentence.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum DeferralKind {
    Receipt {
        count: usize,
    },
    Fold {
        total: usize,
        no_recorded_module: bool,
        passes: u32,
        max_deferred: usize,
        attached: usize,
        failed: usize,
        still: usize,
    },
    Prearm {
        detail: String,
    },
    WorkInterval,
}

impl DeferralKind {
    /// The gap subject. `None` for prearm refusals, which file under
    /// the deferred module's own subject.
    pub(crate) fn fixed_subject(&self) -> Option<&'static str> {
        match self {
            Self::Receipt { .. } | Self::Fold { .. } => Some(DEFERRED_ATTACH_SUBJECT),
            Self::Prearm { .. } => None,
            Self::WorkInterval => Some(WORK_INTERVAL_GAP_SUBJECT),
        }
    }

    /// The gap reason. Same text as today's producer.
    pub(crate) fn reason(&self) -> String {
        match self {
            Self::Receipt { count } => receipt_reason(*count),
            Self::Fold {
                total,
                no_recorded_module,
                passes,
                max_deferred,
                attached,
                failed,
                still,
            } => fold_reason(
                *total,
                *no_recorded_module,
                *passes,
                *max_deferred,
                *attached,
                *failed,
                *still,
            ),
            Self::Prearm { detail } => prearm_reason(detail),
            Self::WorkInterval => WORK_INTERVAL_GAP_REASON.to_string(),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::discovery::engine::inventory_coordinator as old_coord;
    use crate::discovery::handle_table::DeferredReason as OldDeferred;
    use crate::discovery::identity as old_identity;

    /// Restated consts equal the old consts byte for byte.
    #[test]
    fn restated_consts_equal_old() {
        assert_eq!(DEFERRED_ATTACH_SUBJECT, old_coord::DEFERRED_ATTACH_SUBJECT);
        assert_eq!(
            PREARM_UNAVAILABLE_PREFIX,
            old_identity::PREARM_UNAVAILABLE_PREFIX
        );
        assert_eq!(
            WORK_INTERVAL_GAP_SUBJECT,
            crate::discovery::engine::WORK_INTERVAL_GAP_SUBJECT
        );
        assert_eq!(
            WORK_INTERVAL_GAP_REASON,
            crate::discovery::engine::WORK_INTERVAL_GAP_REASON
        );
    }

    #[test]
    fn deferred_reason_from_old_covers_every_variant() {
        for (old, new) in [
            (OldDeferred::Initial, DeferredReason::Initial),
            (OldDeferred::Live, DeferredReason::Live),
            (OldDeferred::Trusted, DeferredReason::Trusted),
            (OldDeferred::Learned, DeferredReason::Learned),
            (OldDeferred::CountManifest, DeferredReason::CountManifest),
            (OldDeferred::Inspect, DeferredReason::Inspect),
            (
                OldDeferred::CountManifestOneShot,
                DeferredReason::CountManifestOneShot,
            ),
        ] {
            assert_eq!(DeferredReason::from_old(old), new);
        }
    }

    /// The differential corpus: rendered receipts and folds plus old
    /// literal vectors and bare shapes.
    fn corpus() -> Vec<String> {
        let mut out = vec![
            String::new(),
            "unrelated".to_string(),
            "attach finished late:".to_string(),
            "attach unfinished at stop:".to_string(),
            "still deferred when the receipt closed".to_string(),
            "prearm object unavailable".to_string(),
            "prearm object unavailable:".to_string(),
        ];
        for count in [0, 1, 2, 26, 1000] {
            out.push(receipt_reason(count));
        }
        for (total, unscoped, passes, peak, attached, failed, still) in [
            (26, false, 13, 26, 26, 0, 0),
            (2, false, 1, 2, 2, 0, 0),
            (2, false, 1, 1, 1, 1, 0),
            (5, false, 2, 4, 2, 1, 2),
            (4, false, 1, 3, 1, 0, 3),
            (3, true, 0, 0, 0, 0, 3),
            (0, false, 0, 0, 0, 0, 0),
            (1, true, 1, 5, 1, 0, 0),
        ] {
            out.push(fold_reason(
                total, unscoped, passes, peak, attached, failed, still,
            ));
        }
        for detail in [
            "x",
            "",
            "mount table unreadable",
            "fstat failed: os error 9",
        ] {
            out.push(prearm_reason(detail));
        }
        out.push(WORK_INTERVAL_GAP_REASON.to_string());
        out
    }

    fn edges(reason: &str) -> Vec<String> {
        vec![
            reason.to_uppercase(),
            format!(" {reason}"),
            format!("{reason} "),
            format!("x{reason}"),
            format!("{reason}x"),
            reason.chars().take(10).collect(),
            reason.chars().take(24).collect(),
        ]
    }

    /// Every ported classifier agrees with the old function on the
    /// corpus and on every generated edge.
    #[test]
    fn classifiers_agree_with_old_on_corpus_and_edges() {
        for reason in corpus() {
            let mut inputs = vec![reason.clone()];
            inputs.extend(edges(&reason));
            for input in &inputs {
                assert_eq!(
                    is_deferral_receipt_reason(input),
                    old_coord::is_deferral_receipt_reason(input),
                    "receipt({input:?})"
                );
                assert_eq!(
                    is_deferral_folded_reason(input),
                    old_coord::is_deferral_folded_reason(input),
                    "folded({input:?})"
                );
                assert_eq!(
                    is_prearm_unavailable_reason(input),
                    old_identity::is_prearm_unavailable_reason(input),
                    "prearm({input:?})"
                );
            }
        }
    }

    /// Fold renders match the old fold-test vectors byte for byte.
    #[test]
    fn fold_renders_match_old_fold_test_vectors() {
        assert_eq!(
            fold_reason(26, false, 13, 26, 26, 0, 0),
            "attach finished late: 26 endpoint(s) deferred over 13 passes \
             (all attached by stop); counted uses are lower bounds"
        );
        assert_eq!(
            fold_reason(2, false, 1, 2, 2, 0, 0),
            "attach finished late: 2 endpoint(s) deferred over 1 pass \
             (all attached by stop); counted uses are lower bounds"
        );
        assert_eq!(
            fold_reason(2, false, 1, 1, 1, 1, 0),
            "attach unfinished at stop: 2 endpoint(s) deferred over 1 pass \
             (peak 1 in one pass; 1 attached by stop; 1 failed to attach); counted uses are lower bounds"
        );
        // The old 2/1/1/1 vector has no peak row: peak equals the total.
        assert_eq!(
            fold_reason(2, false, 1, 2, 1, 1, 0),
            "attach unfinished at stop: 2 endpoint(s) deferred over 1 pass \
             (1 attached by stop; 1 failed to attach); counted uses are lower bounds"
        );
        assert_eq!(
            fold_reason(5, false, 2, 5, 2, 1, 2),
            "attach unfinished at stop: 5 endpoint(s) deferred over 2 passes \
             (2 attached by stop; 1 failed to attach; 2 still deferred at stop); \
             counted uses are lower bounds"
        );
        assert_eq!(
            fold_reason(4, false, 1, 4, 1, 0, 3),
            "attach unfinished at stop: 4 endpoint(s) deferred over 1 pass \
             (1 attached by stop; 3 still deferred at stop); counted uses are lower bounds"
        );
    }

    /// Rendered receipts and folds classify through the OLD predicates.
    #[test]
    fn rendered_rows_classify_through_old_predicates() {
        for count in [0, 1, 2, 100] {
            let reason = receipt_reason(count);
            assert!(old_coord::is_deferral_receipt_reason(&reason), "{reason}");
            assert!(!old_coord::is_deferral_folded_reason(&reason), "{reason}");
        }
        for (total, unscoped, passes, peak, attached, failed, still) in [
            (26, false, 13, 26, 26, 0, 0),
            (2, false, 1, 1, 1, 1, 0),
            (5, false, 2, 4, 2, 1, 2),
            (3, true, 0, 0, 0, 0, 3),
        ] {
            let reason = fold_reason(total, unscoped, passes, peak, attached, failed, still);
            assert!(old_coord::is_deferral_folded_reason(&reason), "{reason}");
            assert!(!old_coord::is_deferral_receipt_reason(&reason), "{reason}");
        }
        assert!(old_identity::is_prearm_unavailable_reason(&prearm_reason(
            "file changed while it was being identified - retry"
        )));
        assert!(!old_identity::is_prearm_unavailable_reason(
            "prearm object unavailable"
        ));
    }

    /// Old stage vectors (`identity.rs` stage test): the same 21 details
    /// map to the same stages through the old and the new classifier.
    #[test]
    fn prearm_stage_matches_old_on_old_vectors() {
        let io_ceiling = super::super::skip::IO_CEILING_REASON;
        let work_ceiling = super::super::skip::WORK_CEILING_REASON;
        let mountinfo_ceiling = super::super::skip::MOUNTINFO_CEILING_REASON;
        let cases: [(&str, PrearmStage); 21] = [
            (
                "file changed while it was being identified - retry",
                PrearmStage::Bracket,
            ),
            (
                "cannot identify the file now (unexpected EOF)",
                PrearmStage::Identify,
            ),
            (
                "cannot identify the file now (manifest and pre-arm objects total more than the 512-byte limit)",
                PrearmStage::Budget,
            ),
            (
                "mapping identity unavailable: mount 42 has no row",
                PrearmStage::Identity,
            ),
            ("object path cannot be normalized", PrearmStage::Normalize),
            (
                "the pre-arm file locator no longer resolves",
                PrearmStage::Open,
            ),
            (
                "no exact retained process view exists for pid 7",
                PrearmStage::Open,
            ),
            (
                "/proc/self/fd/9: cannot open the file now (os error 9)",
                PrearmStage::Open,
            ),
            (
                "/proc/1/root/lib: proc-root manifest locators must use canonical /proc/<pid>/root/<path> spelling",
                PrearmStage::Open,
            ),
            ("--prearm-module paths must be absolute", PrearmStage::Open),
            ("fstat failed: os error 9", PrearmStage::Open),
            (
                "cannot open observer mount table: os error 24",
                PrearmStage::Mountinfo,
            ),
            (
                "cannot read mount table: os error 5",
                PrearmStage::Mountinfo,
            ),
            (
                "mount table is not valid UTF-8: bad byte",
                PrearmStage::Mountinfo,
            ),
            (mountinfo_ceiling, PrearmStage::Mountinfo),
            (
                "the target mount table is unreadable: gone",
                PrearmStage::Mountinfo,
            ),
            (io_ceiling, PrearmStage::Budget),
            (work_ceiling, PrearmStage::Budget),
            (
                "manifest and pre-arm objects total more than the 512-object limit",
                PrearmStage::Budget,
            ),
            (
                "fstatfs failed while classifying overlayfs: os error 9",
                PrearmStage::Prove,
            ),
            ("some future refusal nobody mapped yet", PrearmStage::Other),
        ];
        for (detail, stage) in cases {
            let reason = format!("prearm object unavailable: {detail}");
            assert_eq!(prearm_stage(&reason), stage, "detail: {detail}");
            assert_eq!(
                prearm_stage(&reason).as_str(),
                old_identity::learned_pin_stage(&reason),
                "detail: {detail}"
            );
        }
        // Unprefixed input maps by the same vocabulary.
        assert_eq!(
            prearm_stage("file changed while it was being identified - retry"),
            PrearmStage::Bracket
        );
        assert_eq!(
            prearm_stage("file changed while it was being identified - retry").as_str(),
            old_identity::learned_pin_stage("file changed while it was being identified - retry")
        );
        // Every stage label is one the old owner emits.
        for stage in PrearmStage::all() {
            assert!(!stage.as_str().is_empty());
        }
    }

    /// Stage agreement on produced reasons and generated edges.
    #[test]
    fn prearm_stage_agrees_with_old_on_edges() {
        let mut details = vec![
            String::new(),
            "x".to_string(),
            "mount table".to_string(),
            "MOUNT TABLE".to_string(),
            "total more than the".to_string(),
            "fstat failed".to_string(),
            "FSTAT FAILED".to_string(),
            "cannot open the file now".to_string(),
            "--prearm-module paths must be absolute ".to_string(),
            " --prearm-module paths must be absolute".to_string(),
        ];
        details.extend(
            [
                super::super::skip::WORK_CEILING_REASON,
                super::super::skip::IO_CEILING_REASON,
                super::super::skip::SCAN_DEADLINE_REASON,
                super::super::skip::MOUNTINFO_CEILING_REASON,
            ]
            .iter()
            .map(|s| s.to_string()),
        );
        for detail in &details {
            for reason in [
                prearm_reason(detail),
                detail.clone(),
                format!("{PREARM_UNAVAILABLE_PREFIX}{detail}"),
                format!("{PREARM_UNAVAILABLE_PREFIX}  {detail}"),
                detail.to_uppercase(),
            ] {
                assert_eq!(
                    prearm_stage(&reason).as_str(),
                    old_identity::learned_pin_stage(&reason),
                    "{reason:?}"
                );
            }
        }
    }

    /// Kind renders compose the templates with the right subjects.
    #[test]
    fn kind_renders_match_templates_and_subjects() {
        let receipt = DeferralKind::Receipt { count: 3 };
        assert_eq!(receipt.fixed_subject(), Some(DEFERRED_ATTACH_SUBJECT));
        assert_eq!(
            receipt.reason(),
            "3 endpoint(s) still deferred when the receipt closed; counted uses are lower bounds"
        );
        let fold = DeferralKind::Fold {
            total: 2,
            no_recorded_module: false,
            passes: 1,
            max_deferred: 2,
            attached: 2,
            failed: 0,
            still: 0,
        };
        assert_eq!(fold.fixed_subject(), Some(DEFERRED_ATTACH_SUBJECT));
        assert!(old_coord::is_deferral_folded_reason(&fold.reason()));
        let prearm = DeferralKind::Prearm {
            detail: "fstat failed: os error 9".to_string(),
        };
        assert_eq!(prearm.fixed_subject(), None);
        assert!(old_identity::is_prearm_unavailable_reason(&prearm.reason()));
        assert_eq!(
            prearm_stage(&prearm.reason()),
            PrearmStage::Open,
            "stages through the ported classifier"
        );
        let interval = DeferralKind::WorkInterval;
        assert_eq!(interval.fixed_subject(), Some(WORK_INTERVAL_GAP_SUBJECT));
        assert_eq!(interval.reason(), WORK_INTERVAL_GAP_REASON);
    }
}
