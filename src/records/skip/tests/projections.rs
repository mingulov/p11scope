//! SPDX-License-Identifier: GPL-3.0-or-later
//! SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
//! Tests (projections).
use super::*;

/// Restated scan sentences equal the old consts byte for byte.
#[test]
fn restated_scan_consts_equal_old() {
    assert_eq!(REPLACED_PROVIDER_REASON, old_scan::REPLACED_PROVIDER_REASON);
    assert_eq!(MAPS_CEILING_REASON, old_scan::MAPS_CEILING_REASON);
    assert_eq!(
        MAPS_ENTRY_CEILING_REASON,
        old_scan::MAPS_ENTRY_CEILING_REASON
    );
    assert_eq!(MOUNTINFO_CEILING_REASON, old_scan::MOUNTINFO_CEILING_REASON);
    assert_eq!(
        MOUNTINFO_ENTRY_CEILING_REASON,
        old_scan::MOUNTINFO_ENTRY_CEILING_REASON
    );
    assert_eq!(MOUNTINFO_RESUME_REASON, old_scan::MOUNTINFO_RESUME_REASON);
    assert_eq!(
        MOUNTINFO_PARK_REFUSED_REASON,
        old_scan::MOUNTINFO_PARK_REFUSED_REASON
    );
    assert_eq!(
        MOUNTINFO_GENERATION_CHANGED_REASON,
        old_scan::MOUNTINFO_GENERATION_CHANGED_REASON
    );
    assert_eq!(IO_CEILING_REASON, old_scan::IO_CEILING_REASON);
    assert_eq!(
        PER_OBJECT_ALLOWANCE_REASON,
        old_scan::PER_OBJECT_ALLOWANCE_REASON
    );
    assert_eq!(WORK_CEILING_REASON, old_scan::WORK_CEILING_REASON);
    assert_eq!(SCAN_DEADLINE_REASON, old_scan::SCAN_DEADLINE_REASON);
    assert_eq!(SCAN_CLOCK_REASON, old_scan::SCAN_CLOCK_REASON);
    assert_eq!(
        TABLE_WINDOW_CEILING_REASON,
        old_scan::TABLE_WINDOW_CEILING_REASON
    );
    assert_eq!(
        INTERFACE_WINDOW_CEILING_REASON,
        old_scan::INTERFACE_WINDOW_CEILING_REASON
    );
    assert_eq!(COLLECTION_STOP_REASON, old_scan::COLLECTION_STOP_REASON);
    assert_eq!(NO_TABLE_FOUND_MARKER, old_scan::NO_TABLE_FOUND_MARKER);
    assert_eq!(HINT_NOT_MAPPED_REASON, old_scan::HINT_NOT_MAPPED_REASON);
    assert_eq!(
        NO_ABSOLUTE_PATHNAME_REASON,
        old_scan::NO_ABSOLUTE_PATHNAME_REASON
    );
}
/// Restated exit-rescan engine sentences equal the old consts.
#[test]
fn restated_exit_rescan_consts_equal_old() {
    use crate::discovery::exit_rescan as old_rescan;
    assert_eq!(EXIT_RESCAN_ENGINE_REASON, old_rescan::EXIT_RESCAN_REASON);
    assert_eq!(
        EXIT_RESCAN_ENGINE_UNPROVEN_REASON,
        old_rescan::EXIT_RESCAN_UNPROVEN_REASON
    );
}
/// The three private mapping sentences are verified through the old
/// stop matcher: it accepts exactly these prefixes, and rejects
/// near misses built from them.
#[test]
fn private_mapping_sentences_match_old_matcher() {
    use old_scan::ScanStopKind as OldKind;
    for prefix in [
        INITIAL_MAPS_UNAVAILABLE_REASON,
        FINAL_MAPS_UNAVAILABLE_REASON,
        SCAN_GENERATION_CHANGED_REASON,
    ] {
        let wrapped = format!("{prefix}: {WORK_CEILING_REASON}");
        assert_eq!(
            old_scan::scan_stop_kind(&wrapped, None),
            Some(OldKind::WorkCeiling),
            "{wrapped:?}"
        );
        let wrapped = format!("{prefix}: {COLLECTION_STOP_REASON}");
        assert_eq!(
            old_scan::scan_stop_kind(&wrapped, None),
            Some(OldKind::CollectionStop),
            "{wrapped:?}"
        );
        // The bare sentence alone is not a stop.
        assert_eq!(old_scan::scan_stop_kind(prefix, None), None);
        // Near misses: wrong separator, case, affixes.
        for bad in [
            format!("{prefix} {WORK_CEILING_REASON}"),
            format!("{prefix}:{WORK_CEILING_REASON}"),
            format!("x{prefix}: {WORK_CEILING_REASON}"),
            prefix.to_uppercase(),
        ] {
            assert_eq!(old_scan::scan_stop_kind(&bad, None), None, "{bad:?}");
            assert_eq!(scan_stop_kind(&bad, None), None, "{bad:?}");
        }
    }
}
#[test]
fn stop_kind_from_old_covers_every_variant() {
    use old_scan::ScanStopKind as Old;
    for (old, new) in [
        (Old::WorkCeiling, ScanStopKind::WorkCeiling),
        (Old::Deadline, ScanStopKind::Deadline),
        (Old::IoCeiling, ScanStopKind::IoCeiling),
        (Old::CollectionStop, ScanStopKind::CollectionStop),
    ] {
        assert_eq!(ScanStopKind::from_old(old), new);
    }
}
/// `scan_stop_kind` agrees with the old owner on bare, wrapped and
/// mount-table shapes, pid scoping and near misses.
#[test]
fn scan_stop_kind_agrees_with_old() {
    let mut reasons = vec![
        WORK_CEILING_REASON.to_string(),
        SCAN_DEADLINE_REASON.to_string(),
        SCAN_CLOCK_REASON.to_string(),
        IO_CEILING_REASON.to_string(),
        TABLE_WINDOW_CEILING_REASON.to_string(),
        INTERFACE_WINDOW_CEILING_REASON.to_string(),
        COLLECTION_STOP_REASON.to_string(),
        PER_OBJECT_ALLOWANCE_REASON.to_string(),
        String::new(),
        "unrelated".to_string(),
    ];
    for prefix in [
        INITIAL_MAPS_UNAVAILABLE_REASON,
        FINAL_MAPS_UNAVAILABLE_REASON,
        SCAN_GENERATION_CHANGED_REASON,
    ] {
        for stop in [
            WORK_CEILING_REASON,
            SCAN_DEADLINE_REASON,
            IO_CEILING_REASON,
            COLLECTION_STOP_REASON,
            "not a stop",
        ] {
            reasons.push(format!("{prefix}: {stop}"));
        }
    }
    for pid in [0, 1, 4242, u32::MAX] {
        for detail in [
            WORK_CEILING_REASON,
            SCAN_DEADLINE_REASON,
            IO_CEILING_REASON,
            COLLECTION_STOP_REASON,
            SCAN_CLOCK_REASON,
            "not a stop",
            "",
        ] {
            reasons.push(mount_table_read_reason(pid, detail));
        }
    }
    // Near misses: a shell-quoted pathname containing the sentence
    // must never classify.
    reasons.push(format!("/opt/x '{WORK_CEILING_REASON}'"));
    reasons.push(format!("prefix {WORK_CEILING_REASON}"));
    reasons.push(format!("{WORK_CEILING_REASON} suffix"));
    reasons.push(WORK_CEILING_REASON.to_uppercase());
    reasons.push("cannot read pid 7's mount table:".to_string());
    reasons.push("cannot read pid x's mount table: y".to_string());
    reasons.push("cannot read pid 's mount table: y".to_string());
    for reason in &reasons {
        for pid in [None, Some(1), Some(4242), Some(u32::MAX)] {
            let old = old_scan::scan_stop_kind(reason, pid).map(ScanStopKind::from_old);
            assert_eq!(scan_stop_kind(reason, pid), old, "{reason:?} pid={pid:?}");
        }
        assert_eq!(
            is_work_ceiling_stop(reason),
            old_scan::is_work_ceiling_stop(reason),
            "{reason:?}"
        );
        assert_eq!(
            names_capture_budget_stop(reason),
            old_scan::names_capture_budget_stop(reason),
            "{reason:?}"
        );
    }
    // The typed latch: exact membership over the seven stops.
    let stops: [&'static str; 7] = [
        WORK_CEILING_REASON,
        SCAN_DEADLINE_REASON,
        SCAN_CLOCK_REASON,
        IO_CEILING_REASON,
        TABLE_WINDOW_CEILING_REASON,
        INTERFACE_WINDOW_CEILING_REASON,
        COLLECTION_STOP_REASON,
    ];
    for stop in stops {
        assert!(is_capture_budget_stop_reason(stop));
        assert!(old_scan::is_capture_budget_stop_reason(stop));
    }
    for other in [
        PER_OBJECT_ALLOWANCE_REASON,
        MAPS_CEILING_REASON,
        "unrelated",
        "",
    ] {
        assert!(!is_capture_budget_stop_reason(other));
        assert!(!old_scan::is_capture_budget_stop_reason(other));
    }
}
/// Mount-table wrapper round-trips, and parsing agrees with the old
/// owner on edges.
#[test]
fn mount_wrapper_agrees_with_old() {
    for pid in [0, 1, 4242, u32::MAX] {
        for detail in ["", "x", WORK_CEILING_REASON, "a: b 's mount table: c"] {
            let reason = mount_table_read_reason(pid, detail);
            assert_eq!(
                reason,
                old_scan::mount_table_read_reason(pid, detail),
                "render pid={pid} detail={detail:?}"
            );
            assert_eq!(
                parse_mount_table_read_reason(&reason),
                old_scan::parse_mount_table_read_reason(&reason),
            );
            assert_eq!(
                parse_mount_table_read_reason(&reason),
                Some((pid, detail)),
                "{reason:?}"
            );
        }
    }
    for bad in [
        "",
        "cannot read pid ",
        "cannot read pid 12",
        "cannot read pid 12's mount table:",
        "cannot read pid 12's mount table: ",
        "cannot read pid -1's mount table: x",
        "cannot read pid 1x's mount table: x",
        "cannot read pid 99999999999999999999's mount table: x",
        "CANNOT READ pid 12's mount table: x",
        "cannot read pid 12's mount table:x",
    ] {
        assert_eq!(
            parse_mount_table_read_reason(bad),
            old_scan::parse_mount_table_read_reason(bad),
            "{bad:?}"
        );
    }
}
/// The no-table producer agrees with the old owner on paths, hints
/// and quoting edges.
#[test]
fn no_table_found_agrees_with_old() {
    for path in [
        "/usr/lib/libvendor.so",
        "lib.so",
        "",
        "/opt/with space/lib.so",
        "/opt/quote'lib.so",
        "a'b'c",
        "'; rm -rf /; echo '",
        "trailing/",
        "ünïcödé.so",
        "C:\\windows\\path.dll",
    ] {
        for hinted in [false, true] {
            assert_eq!(
                no_table_found_reason(path, hinted),
                old_scan::no_table_found_reason(path, hinted),
                "path={path:?} hinted={hinted}"
            );
        }
    }
    // The marker the completeness boundary matches stays inside.
    let reason = no_table_found_reason("/x.so", false);
    assert!(reason.contains(NO_TABLE_FOUND_MARKER), "{reason}");
    let hinted = no_table_found_reason("/x.so", true);
    assert!(hinted.starts_with("matched a --module hint; "), "{hinted}");
}
/// Restated capture vocabulary equals the old consts.
#[test]
fn restated_render_consts_equal_old() {
    use crate::render as old;
    assert_eq!(NULL_POINTER_REASON, old::NULL_POINTER_REASON);
    assert_eq!(EXIT_RESCAN_PUBLIC_REASON, old::EXIT_RESCAN_PUBLIC_REASON);
    assert_eq!(
        EXIT_RESCAN_UNPROVEN_PUBLIC_REASON,
        old::EXIT_RESCAN_UNPROVEN_PUBLIC_REASON
    );
    assert_eq!(COVERAGE_RETIRED_SUBJECT, old::COVERAGE_RETIRED_SUBJECT);
    assert_eq!(COVERAGE_RETIRED_REASON, old::COVERAGE_RETIRED_REASON);
    assert_eq!(RUN_TREE_SUBJECT, old::RUN_TREE_SUBJECT);
    assert_eq!(RUN_TREE_SURVIVORS, old::RUN_TREE_SURVIVORS);
    assert_eq!(RUN_TREE_DEGRADED, old::RUN_TREE_DEGRADED);
    assert_eq!(
        RUN_TREE_MEMBERSHIP_UNKNOWN,
        old::RUN_TREE_MEMBERSHIP_UNKNOWN
    );
    assert_eq!(PAUSE_SKIP_SUBJECT, old::PAUSE_SKIP_SUBJECT);
    assert_eq!(PAUSE_ARM_FAILED_REASON, old::PAUSE_ARM_FAILED_REASON);
    assert_eq!(
        PAUSE_RELEASE_UNPROVEN_REASON,
        old::PAUSE_RELEASE_UNPROVEN_REASON
    );
    assert_eq!(MEMBER_STOP_SKIP_SUBJECT, old::MEMBER_STOP_SKIP_SUBJECT);
    assert_eq!(
        MEMBER_STOP_UNAVAILABLE_REASON,
        old::MEMBER_STOP_UNAVAILABLE_REASON
    );
    assert_eq!(LEARNED_SKIP_SUBJECT, old::LEARNED_SKIP_SUBJECT);
    assert_eq!(LEARNED_FIRST_RUN_REASON, old::LEARNED_FIRST_RUN_REASON);
    assert_eq!(LEARNED_OVERFLOW_REASON, old::LEARNED_OVERFLOW_REASON);
    assert_eq!(LEARNED_CAP_REASON, old::LEARNED_CAP_REASON);
    assert_eq!(LEARNED_TABLE_CAP_REASON, old::LEARNED_TABLE_CAP_REASON);
    assert_eq!(
        LEARNED_TABLE_UNBOUND_REASON,
        old::LEARNED_TABLE_UNBOUND_REASON
    );
    assert_eq!(LEARNED_UNAVAILABLE_REASON, old::LEARNED_UNAVAILABLE_REASON);
    assert_eq!(
        LEARNED_REPLACED_DELETED_REASON,
        old::LEARNED_REPLACED_DELETED_REASON
    );
    assert_eq!(LEARNED_DISABLED_REASON, old::LEARNED_DISABLED_REASON);
    assert_eq!(
        LEARNED_MOUNT_NAMESPACE_REASON,
        old::LEARNED_MOUNT_NAMESPACE_REASON
    );
    assert_eq!(LEARNED_UNMARKED_REASON, old::LEARNED_UNMARKED_REASON);
    assert_eq!(LEARNED_UNJOINED_REASON, old::LEARNED_UNJOINED_REASON);
    assert_eq!(
        LEARNED_NOTE_AMBIGUOUS_REASON,
        old::LEARNED_NOTE_AMBIGUOUS_REASON
    );
    assert_eq!(
        LEARNED_NOTE_UNPINNED_REASON,
        old::LEARNED_NOTE_UNPINNED_REASON
    );
    assert_eq!(
        LEARNED_PROOF_PAST_RETENTION_REASON,
        old::LEARNED_PROOF_PAST_RETENTION_REASON
    );
    assert_eq!(
        LEARNED_PROOF_SCATTERED_REASON,
        old::LEARNED_PROOF_SCATTERED_REASON
    );
    assert_eq!(
        LEARNED_PROOF_WITNESS_REASON,
        old::LEARNED_PROOF_WITNESS_REASON
    );
    assert_eq!(
        LEARNED_PROOF_REFUSED_REASON,
        old::LEARNED_PROOF_REFUSED_REASON
    );
    assert_eq!(
        METRICS_SHORT_LIVED_SUBJECT,
        old::METRICS_SHORT_LIVED_SUBJECT
    );
    assert_eq!(METRICS_SHORT_LIVED_REASON, old::METRICS_SHORT_LIVED_REASON);
}
/// The projection agrees with the old owner on every arm pair and
/// every generated edge, and the corpus uses no function subject
/// (function arms are pinned separately, without name literals).
#[test]
fn projection_agrees_with_old_on_every_arm() {
    for (subject, reason) in arm_corpus() {
        assert_eq!(
            crate::kinds::function_id(&subject),
            None,
            "corpus subject must not be a function name: {subject:?}"
        );
        let mut pairs = vec![(subject.clone(), reason.clone())];
        pairs.extend(pair_edges(&subject, &reason));
        for (subject, reason) in &pairs {
            let input = Skipped {
                subject: subject.clone(),
                reason: reason.clone(),
            };
            assert_eq!(
                project_skip(&input),
                crate::render::capture_skipped_out(&input),
                "project({subject:?}, {reason:?})"
            );
        }
    }
}
/// Each arm classifies to its kind, including the function arms
/// through the verdict parameter (no name literal needed).
#[test]
fn classify_names_every_arm() {
    use SkipKind as K;
    assert_eq!(
        SkipKind::classify(
            "process view",
            "capture process-view capacity 7 was exhausted; remaining generations were not scanned",
            false
        ),
        K::ViewCapacityExhausted
    );
    assert_eq!(
        SkipKind::classify(
            "live loader arming",
            LOADER_CONTEXT_CAPACITY_EXHAUSTED,
            false
        ),
        K::LoaderContextCapacity
    );
    assert_eq!(
        SkipKind::classify("live loader arming", LOADER_CONTEXT_CHILD_RESERVE, false),
        K::LoaderChildReserve
    );
    assert_eq!(
        SkipKind::classify(
            "live loader memory discovery",
            LOADER_SCAN_LEDGER_EXCEEDED,
            false
        ),
        K::LoaderScanLedger
    );
    assert_eq!(
        SkipKind::classify("post-arm provider discovery", LOADER_ARM_LEDGER_FULL, false),
        K::LoaderArmLedger
    );
    assert_eq!(
        SkipKind::classify(
            "live discovery work budget",
            super::super::super::deferral::WORK_INTERVAL_GAP_REASON,
            false
        ),
        K::WorkCeilingDeferred
    );
    assert_eq!(
        SkipKind::classify(
            "system",
            "8 processes in scope; discovery selected 3 for deep scanning by provider rarity (limit 2); unselected processes may contain undiscovered providers",
            false
        ),
        K::DeepScanCapped
    );
    assert_eq!(
        SkipKind::classify(
            "live discovery tick",
            "tick deep-scan quantum exhausted; refreshed views deferred to the next tick",
            false
        ),
        K::TickQuantumDeferred
    );
    assert_eq!(
        SkipKind::classify(
            "live discovery tick",
            "tick deep-scan quantum exhausted; remaining new processes deferred to the next tick",
            false
        ),
        K::TickQuantumDeferred
    );
    assert_eq!(
        SkipKind::classify(
            "live discovery tick",
            "new processes pending beyond the tick admission limit; deferred to the next tick",
            false
        ),
        K::AdmissionWindowPending
    );
    assert_eq!(
        SkipKind::classify(
            "live discovery tick",
            "3 new processes pending; tick admitted 2 for deep scanning (tick limit 64)",
            false
        ),
        K::AdmissionWindowPending
    );
    assert_eq!(
        SkipKind::classify(RUN_TREE_SUBJECT, RUN_TREE_DEGRADED, false),
        K::RunTree(RunTreeReason::Degraded)
    );
    assert_eq!(
        SkipKind::classify(COVERAGE_RETIRED_SUBJECT, COVERAGE_RETIRED_REASON, false),
        K::CoverageRetired
    );
    assert_eq!(
        SkipKind::classify(PAUSE_SKIP_SUBJECT, PAUSE_ARM_FAILED_REASON, false),
        K::Pause(PauseReason::ArmFailed)
    );
    assert_eq!(
        SkipKind::classify(
            MEMBER_STOP_SKIP_SUBJECT,
            MEMBER_STOP_UNAVAILABLE_REASON,
            false
        ),
        K::MemberStopUnavailable
    );
    assert_eq!(
        SkipKind::classify(LEARNED_SKIP_SUBJECT, LEARNED_CAP_REASON, false),
        K::Learned(LearnedReason::Cap)
    );
    assert_eq!(
        SkipKind::classify(
            METRICS_SHORT_LIVED_SUBJECT,
            METRICS_SHORT_LIVED_REASON,
            false
        ),
        K::MetricsShortLived
    );
    assert_eq!(
        SkipKind::classify("live inventory pass", "pass 1 dropped: x", false),
        K::DroppedPass
    );
    assert_eq!(
        SkipKind::classify("subject", "null pointer", true),
        K::FunctionNull
    );
    assert_eq!(
        SkipKind::classify("subject", "any other reason", true),
        K::FunctionEntry
    );
    // A function subject keeps its entry row even when the reason
    // matches a later fold: same order as the old arms.
    assert_eq!(
        SkipKind::classify("subject", WORK_CEILING_REASON, true),
        K::FunctionEntry
    );
    assert_eq!(
        SkipKind::classify(
            crate::plan::UNKNOWN_FUNCTION_NAME,
            NULL_POINTER_REASON,
            false
        ),
        K::GatedNull
    );
    assert_eq!(
        SkipKind::classify(
            "live discovery generation",
            "candidate generation changed before mutation; canonical identity, plan, and links were unchanged",
            false
        ),
        K::MidFlight
    );
    assert_eq!(
        SkipKind::classify(
            "/proc/4242/mem",
            "memory re-scan failed while it exited; 3 calls, 1 unscanned",
            false
        ),
        K::ExitRescan
    );
    assert_eq!(
        SkipKind::classify(
            "/proc/4242/mem",
            "memory re-scan failed and the process was not proven exited",
            false
        ),
        K::ExitRescanUnproven
    );
    assert_eq!(
        SkipKind::classify("scope", WORK_CEILING_REASON, false),
        K::ScanBudget
    );
    assert_eq!(
        SkipKind::classify(
            "live export hook",
            "a refreshed provider had no unique attached loader context",
            false
        ),
        K::LoaderContextMissing
    );
    assert_eq!(
        SkipKind::classify(
            "physical static probe gap",
            "an actual static detach opened a physical coverage interval whose final exact pairs or clock remain incomplete",
            false
        ),
        K::StaticGapIncomplete
    );
    assert_eq!(
        SkipKind::classify(
            "physical static probe gap",
            "static probes detached and final exact pairs reattached; the physical coverage interval remains in history",
            false
        ),
        K::StaticGapRecovered
    );
    assert_eq!(
        SkipKind::classify(
            "x",
            "cannot prove physical identity across overlay instances",
            false
        ),
        K::OverlayUncertainty
    );
    assert_eq!(
        SkipKind::classify("x", "physical identity is ambiguous", false),
        K::IdentityAmbiguity
    );
    assert_eq!(
        SkipKind::classify("x", "unsupported function-table version", false),
        K::TableVersion
    );
    assert_eq!(
        SkipKind::classify("x", NO_TABLE_FOUND_MARKER, false),
        K::TableUnavailable
    );
    assert_eq!(
        SkipKind::classify("x", "manifest object unavailable: y", false),
        K::ManifestUnavailable
    );
    assert_eq!(
        SkipKind::classify("x", "prearm object unavailable: y", false),
        K::PrearmUnavailable
    );
    assert_eq!(
        SkipKind::classify("x", "discovery transport unavailable: y", false),
        K::TransportUnavailable
    );
    assert_eq!(
        SkipKind::classify("x", "something unclassified", false),
        K::GenericDiscovery
    );
}
/// The newcomer-isolation shape matcher accepts the producer's
/// count-bearing sentences (singular and plural, any ASCII-digit
/// counts) and refuses anything appended, prepended, non-numeric
/// or reworded: only digit counts normalize out, never target
/// data.
#[test]
fn newcomer_isolation_matcher_accepts_producer_shapes_only() {
    for reason in [
        "3 new processes pending; tick admitted 2 for deep scanning (tick limit 64)",
        "1 new process pending; tick admitted 0 for deep scanning (tick limit 64)",
        "0 new processes pending; tick admitted 0 for deep scanning (tick limit 1)",
        "1200 new processes pending; tick admitted 64 for deep scanning (tick limit 64)",
    ] {
        assert!(
            is_newcomer_isolation_deferral(reason),
            "the producer shape matches: {reason:?}"
        );
    }
    // The scan-cap looseness precedent: either number suffix is
    // fixed wording, so a mismatched suffix still matches.
    assert!(is_newcomer_isolation_deferral(
        "1 new processes pending; tick admitted 1 for deep scanning (tick limit 64)"
    ));
    for reason in [
        "3 new processes pending; tick admitted 2 for deep scanning (tick limit 64) ",
        " 3 new processes pending; tick admitted 2 for deep scanning (tick limit 64)",
        "three new processes pending; tick admitted 2 for deep scanning (tick limit 64)",
        "3 new processes pending; tick admitted two for deep scanning (tick limit 64)",
        "3 new processes pending; tick admitted 2 for deep scanning (tick limit many)",
        "3 new processes pending; tick admitted 2 for deep scanning",
        "new processes pending beyond the tick admission limit; deferred to the next tick",
        "tick deep-scan quantum exhausted; refreshed views deferred to the next tick",
        "",
    ] {
        assert!(
            !is_newcomer_isolation_deferral(reason),
            "the near miss refuses: {reason:?}"
        );
    }
}

/// Producer and fold agree: every rendered newcomer-isolation
/// deferral classifies to the admission-window kind and renders
/// the finite public reason, never the count-bearing text.
#[test]
fn newcomer_isolation_render_folds_to_the_admission_reason() {
    use crate::discovery::engine::skip_dedup::DeferralReason;
    for (pending, admitted, limit) in [
        (1usize, 0usize, 64usize),
        (3, 2, 64),
        (0, 0, 1),
        (1200, 64, 64),
    ] {
        let text = DeferralReason::NewcomerIsolation {
            pending,
            admitted,
            limit,
        }
        .render();
        assert!(
            is_newcomer_isolation_deferral(&text),
            "the rendered shape matches: {text:?}"
        );
        let kind = SkipKind::classify("live discovery tick", &text, false);
        assert_eq!(kind, SkipKind::AdmissionWindowPending, "{text:?}");
        let out = kind.render("live discovery tick", false);
        assert_eq!(out.name, "discovery subject");
        assert_eq!(
            out.reason,
            "tick admission window exhausted; pending new processes were deferred to the next tick",
            "{text:?}"
        );
    }
}

/// Rendered records match the old projection's outputs arm by arm,
/// including subject handling (fixed, kept, folded).
#[test]
fn render_matches_old_outputs() {
    // Fixed subjects keep subject and reason.
    for (kind, subject, reason) in [
        (
            SkipKind::RunTree(RunTreeReason::Survivors),
            RUN_TREE_SUBJECT,
            RUN_TREE_SURVIVORS,
        ),
        (
            SkipKind::CoverageRetired,
            COVERAGE_RETIRED_SUBJECT,
            COVERAGE_RETIRED_REASON,
        ),
        (
            SkipKind::Pause(PauseReason::ReleaseUnproven),
            PAUSE_SKIP_SUBJECT,
            PAUSE_RELEASE_UNPROVEN_REASON,
        ),
        (
            SkipKind::MemberStopUnavailable,
            MEMBER_STOP_SKIP_SUBJECT,
            MEMBER_STOP_UNAVAILABLE_REASON,
        ),
        (
            SkipKind::Learned(LearnedReason::Overflow),
            LEARNED_SKIP_SUBJECT,
            LEARNED_OVERFLOW_REASON,
        ),
        (
            SkipKind::MetricsShortLived,
            METRICS_SHORT_LIVED_SUBJECT,
            METRICS_SHORT_LIVED_REASON,
        ),
    ] {
        let out = kind.render(subject, false);
        assert_eq!(out.name, subject);
        assert_eq!(out.reason, reason);
    }
    // Function subjects keep the subject with the entry reasons.
    let out = SkipKind::FunctionEntry.render("fn-subject", true);
    assert_eq!(out.name, "fn-subject");
    assert_eq!(out.reason, ENTRY_UNAVAILABLE);
    let out = SkipKind::FunctionNull.render("fn-subject", true);
    assert_eq!(out.name, "fn-subject");
    assert_eq!(out.reason, NULL_POINTER_REASON);
    let out = SkipKind::GatedNull.render(crate::plan::UNKNOWN_FUNCTION_NAME, false);
    assert_eq!(out.name, crate::plan::UNKNOWN_FUNCTION_NAME);
    assert_eq!(out.reason, NULL_POINTER_REASON);
    // Everything else folds to the discovery subject.
    for (kind, reason) in [
        (
            SkipKind::ViewCapacityExhausted,
            PROCESS_VIEW_CAPACITY_EXHAUSTED,
        ),
        (
            SkipKind::LoaderContextCapacity,
            LOADER_CONTEXT_CAPACITY_EXHAUSTED,
        ),
        (SkipKind::LoaderChildReserve, LOADER_CONTEXT_CHILD_RESERVE),
        (SkipKind::LoaderScanLedger, LOADER_SCAN_LEDGER_EXCEEDED),
        (SkipKind::LoaderArmLedger, LOADER_ARM_LEDGER_FULL),
        (
            SkipKind::WorkCeilingDeferred,
            super::super::super::deferral::WORK_INTERVAL_GAP_REASON,
        ),
        (SkipKind::TickQuantumDeferred, TICK_QUANTUM_DEFERRED),
        (SkipKind::AdmissionWindowPending, ADMISSION_WINDOW_PENDING),
        (SkipKind::DeepScanCapped, DEEP_SCAN_SELECTION_CAPPED),
        (SkipKind::DroppedPass, DISCOVERY_UNAVAILABLE),
        (SkipKind::MidFlight, MID_FLIGHT_REASON),
        (SkipKind::ExitRescan, EXIT_RESCAN_PUBLIC_REASON),
        (
            SkipKind::ExitRescanUnproven,
            EXIT_RESCAN_UNPROVEN_PUBLIC_REASON,
        ),
        (SkipKind::ScanBudget, SCAN_BUDGET_REASON),
        (SkipKind::LoaderContextMissing, LOADER_CONTEXT_REASON),
        (SkipKind::StaticGapIncomplete, STATIC_GAP_INCOMPLETE),
        (SkipKind::StaticGapRecovered, STATIC_GAP_RECOVERED),
        (SkipKind::OverlayUncertainty, SHARED_OVERLAY_UNCERTAINTY),
        (SkipKind::IdentityAmbiguity, PHYSICAL_IDENTITY_AMBIGUITY),
        (SkipKind::TableVersion, UNSUPPORTED_TABLE_VERSION),
        (SkipKind::TableUnavailable, TABLE_UNAVAILABLE),
        (SkipKind::ManifestUnavailable, MANIFEST_OBJECT_UNAVAILABLE),
        (SkipKind::PrearmUnavailable, PREARM_OBJECT_UNAVAILABLE),
        (
            SkipKind::TransportUnavailable,
            DISCOVERY_TRANSPORT_UNAVAILABLE,
        ),
        (SkipKind::GenericDiscovery, DISCOVERY_UNAVAILABLE),
    ] {
        let out = kind.render("whatever subject", false);
        assert_eq!(out.name, DISCOVERY_SUBJECT, "{kind:?}");
        assert_eq!(out.reason, reason, "{kind:?}");
    }
}
/// Redaction: secrets in internal subjects and reasons never reach
/// the public record, same as the old owner.
#[test]
fn projection_redacts_like_old() {
    for (subject, reason) in arm_corpus() {
        let input = Skipped {
            subject: subject.clone(),
            reason: reason.clone(),
        };
        let mine = project_skip(&input);
        let old = crate::render::capture_skipped_out(&input);
        assert_eq!(mine, old);
        let json = serde_json::to_string(&mine).unwrap();
        if !matches!(
            SkipKind::classify(&subject, &reason, false),
            SkipKind::FunctionNull | SkipKind::FunctionEntry | SkipKind::GatedNull
        ) {
            assert!(!json.contains("/opt/secret"), "{json}");
            assert!(!json.contains("PRIVATE_"), "{json}");
        }
        assert!(!json.contains("os error"), "{json}");
    }
}
/// Every kind's subject hint: fixed subjects name their class,
/// function rows name the entry class, static rows the probe class,
/// everything else folds to discovery.
#[test]
fn subject_hints_name_the_filing_class() {
    use super::super::super::gap::SubjectClass as C;
    use SkipKind as K;
    for (kind, class) in [
        (K::RunTree(RunTreeReason::Survivors), C::RunTree),
        (K::CoverageRetired, C::CountingCoverage),
        (K::Pause(PauseReason::ArmFailed), C::OwnedPause),
        (K::MemberStopUnavailable, C::RunStop),
        (K::Learned(LearnedReason::Cap), C::LearnedFile),
        (K::MetricsShortLived, C::MetricsScope),
        (K::FunctionNull, C::FunctionEntry),
        (K::FunctionEntry, C::FunctionEntry),
        (K::GatedNull, C::FunctionEntry),
        (K::StaticGapIncomplete, C::StaticProbe),
        (K::StaticGapRecovered, C::StaticProbe),
        (K::ViewCapacityExhausted, C::Discovery),
        (K::LoaderContextCapacity, C::Discovery),
        (K::LoaderChildReserve, C::Discovery),
        (K::LoaderScanLedger, C::Discovery),
        (K::LoaderArmLedger, C::Discovery),
        (K::WorkCeilingDeferred, C::Discovery),
        (K::TickQuantumDeferred, C::Discovery),
        (K::AdmissionWindowPending, C::Discovery),
        (K::DeepScanCapped, C::Discovery),
        (K::DroppedPass, C::Discovery),
        (K::MidFlight, C::Discovery),
        (K::ExitRescan, C::Discovery),
        (K::ExitRescanUnproven, C::Discovery),
        (K::ScanBudget, C::Discovery),
        (K::LoaderContextMissing, C::Discovery),
        (K::OverlayUncertainty, C::Discovery),
        (K::IdentityAmbiguity, C::Discovery),
        (K::TableVersion, C::Discovery),
        (K::TableUnavailable, C::Discovery),
        (K::ManifestUnavailable, C::Discovery),
        (K::PrearmUnavailable, C::Discovery),
        (K::TransportUnavailable, C::Discovery),
        (K::GenericDiscovery, C::Discovery),
    ] {
        assert_eq!(kind.subject_class_hint(), class, "{kind:?}");
    }
}
/// The twelve handoff reasons are distinct texts filing under
/// their subjects; the two step reasons file under the failed
/// step's own name.
#[test]
fn handoff_kinds_file_distinct_reasons() {
    use std::collections::BTreeSet;
    let reasons: Vec<&str> = HandoffKind::all().iter().map(|k| k.reason()).collect();
    assert_eq!(reasons.len(), 12);
    assert_eq!(reasons.iter().collect::<BTreeSet<_>>().len(), 12);
    for kind in HandoffKind::all() {
        match kind {
            HandoffKind::StepProfile | HandoffKind::StepTrace => {
                assert_eq!(kind.fixed_subject(), None, "{kind:?}");
            }
            _ => assert!(kind.fixed_subject().is_some(), "{kind:?}"),
        }
    }
    assert_eq!(
        HandoffKind::Identity.fixed_subject(),
        Some(HANDOFF_GAP_PROVIDER_IDENTITY)
    );
    assert_eq!(
        HandoffKind::TailDeadline.fixed_subject(),
        Some(HANDOFF_GAP_ORIGINAL_ROOT_TAIL)
    );
    assert_eq!(
        HandoffKind::EventsOpen.fixed_subject(),
        Some(HANDOFF_GAP_EVENTS_DRAIN)
    );
    assert_eq!(
        HandoffKind::Counter.fixed_subject(),
        Some(HANDOFF_GAP_COUNTER_COLLECTION)
    );
    assert_eq!(
        HandoffKind::RingLoss.fixed_subject(),
        Some(HANDOFF_GAP_RING_LOSS)
    );
    assert_eq!(
        HandoffKind::Kernel.fixed_subject(),
        Some(HANDOFF_GAP_KERNEL_EVIDENCE)
    );
    assert_eq!(
        HandoffStep::all()
            .iter()
            .map(|s| s.as_str())
            .collect::<Vec<_>>(),
        vec![
            HANDOFF_STEP_PAUSE_ARM,
            HANDOFF_STEP_EXEC,
            HANDOFF_STEP_POST_RELEASE
        ]
    );
}
/// The handoff port equals run.rs: every `const HANDOFF_*: &str` under `src/run/` matches live in name, text and order.
#[test]
fn handoff_port_matches_run_rs_mechanically() {
    use std::process::Command;
    let root = env!("CARGO_MANIFEST_DIR");
    let output = Command::new("python3")
        .arg("-I")
        .arg(format!("{root}/src/records/handoff_extract.py"))
        .arg("--root")
        .arg(root)
        .arg("--run")
        .arg("src/run")
        .output()
        .expect("run handoff extractor");
    assert!(
        output.status.success(),
        "extractor failed: {}",
        String::from_utf8_lossy(&output.stderr)
    );
    let text = String::from_utf8(output.stdout).expect("extractor output is UTF-8");
    let rows: Vec<(&str, &str)> = text
        .lines()
        .map(|line| line.split_once('\t').expect("NAME TAB TEXT"))
        .collect();
    assert_eq!(rows.len(), 21, "expected 21 handoff consts");
    // Every extracted name maps to its live ported const; the
    // texts must match byte for byte.
    fn live(name: &str) -> &'static str {
        match name {
            "HANDOFF_STEP_PAUSE_ARM" => HANDOFF_STEP_PAUSE_ARM,
            "HANDOFF_STEP_EXEC" => HANDOFF_STEP_EXEC,
            "HANDOFF_STEP_POST_RELEASE" => HANDOFF_STEP_POST_RELEASE,
            "HANDOFF_REASON_STEP_PROFILE" => HANDOFF_REASON_STEP_PROFILE,
            "HANDOFF_REASON_STEP_TRACE" => HANDOFF_REASON_STEP_TRACE,
            "HANDOFF_REASON_IDENTITY" => HANDOFF_REASON_IDENTITY,
            "HANDOFF_REASON_TAIL_RETIRE" => HANDOFF_REASON_TAIL_RETIRE,
            "HANDOFF_REASON_TAIL_CANCELLED" => HANDOFF_REASON_TAIL_CANCELLED,
            "HANDOFF_REASON_TAIL_DEADLINE" => HANDOFF_REASON_TAIL_DEADLINE,
            "HANDOFF_REASON_TAIL_DRAIN" => HANDOFF_REASON_TAIL_DRAIN,
            "HANDOFF_REASON_EVENTS_DRAIN" => HANDOFF_REASON_EVENTS_DRAIN,
            "HANDOFF_REASON_EVENTS_OPEN" => HANDOFF_REASON_EVENTS_OPEN,
            "HANDOFF_REASON_COUNTER" => HANDOFF_REASON_COUNTER,
            "HANDOFF_REASON_RING_LOSS" => HANDOFF_REASON_RING_LOSS,
            "HANDOFF_REASON_KERNEL" => HANDOFF_REASON_KERNEL,
            "HANDOFF_GAP_PROVIDER_IDENTITY" => HANDOFF_GAP_PROVIDER_IDENTITY,
            "HANDOFF_GAP_ORIGINAL_ROOT_TAIL" => HANDOFF_GAP_ORIGINAL_ROOT_TAIL,
            "HANDOFF_GAP_EVENTS_DRAIN" => HANDOFF_GAP_EVENTS_DRAIN,
            "HANDOFF_GAP_COUNTER_COLLECTION" => HANDOFF_GAP_COUNTER_COLLECTION,
            "HANDOFF_GAP_RING_LOSS" => HANDOFF_GAP_RING_LOSS,
            "HANDOFF_GAP_KERNEL_EVIDENCE" => HANDOFF_GAP_KERNEL_EVIDENCE,
            other => panic!("unknown handoff const {other:?}"),
        }
    }
    for (name, value) in &rows {
        assert_eq!(live(name), *value, "text drift for {name}");
    }
    // Order: the port sequences follow run.rs file order, so a
    // permutation on either side fails.
    fn kind_name(kind: HandoffKind) -> &'static str {
        match kind {
            HandoffKind::StepProfile => "HANDOFF_REASON_STEP_PROFILE",
            HandoffKind::StepTrace => "HANDOFF_REASON_STEP_TRACE",
            HandoffKind::Identity => "HANDOFF_REASON_IDENTITY",
            HandoffKind::TailRetire => "HANDOFF_REASON_TAIL_RETIRE",
            HandoffKind::TailCancelled => "HANDOFF_REASON_TAIL_CANCELLED",
            HandoffKind::TailDeadline => "HANDOFF_REASON_TAIL_DEADLINE",
            HandoffKind::TailDrain => "HANDOFF_REASON_TAIL_DRAIN",
            HandoffKind::EventsDrain => "HANDOFF_REASON_EVENTS_DRAIN",
            HandoffKind::EventsOpen => "HANDOFF_REASON_EVENTS_OPEN",
            HandoffKind::Counter => "HANDOFF_REASON_COUNTER",
            HandoffKind::RingLoss => "HANDOFF_REASON_RING_LOSS",
            HandoffKind::Kernel => "HANDOFF_REASON_KERNEL",
        }
    }
    fn step_name(step: HandoffStep) -> &'static str {
        match step {
            HandoffStep::PauseArm => "HANDOFF_STEP_PAUSE_ARM",
            HandoffStep::Exec => "HANDOFF_STEP_EXEC",
            HandoffStep::PostRelease => "HANDOFF_STEP_POST_RELEASE",
        }
    }
    let mut steps = Vec::new();
    let mut reasons = Vec::new();
    let mut gaps = Vec::new();
    for (name, _) in &rows {
        if let Some(rest) = name.strip_prefix("HANDOFF_STEP_") {
            steps.push(*name);
            assert!(
                ["PAUSE_ARM", "EXEC", "POST_RELEASE"].contains(&rest),
                "{name}"
            );
        } else if name.strip_prefix("HANDOFF_REASON_").is_some() {
            reasons.push(*name);
        } else if name.strip_prefix("HANDOFF_GAP_").is_some() {
            gaps.push(*name);
        } else {
            panic!("unexpected handoff family {name:?}");
        }
    }
    let want_steps: Vec<&str> = HandoffStep::all().iter().map(|s| step_name(*s)).collect();
    assert_eq!(steps, want_steps, "step order drifted");
    let want_reasons: Vec<&str> = HandoffKind::all().iter().map(|k| kind_name(*k)).collect();
    assert_eq!(reasons, want_reasons, "reason order drifted");
    assert_eq!(
        gaps,
        [
            "HANDOFF_GAP_PROVIDER_IDENTITY",
            "HANDOFF_GAP_ORIGINAL_ROOT_TAIL",
            "HANDOFF_GAP_EVENTS_DRAIN",
            "HANDOFF_GAP_COUNTER_COLLECTION",
            "HANDOFF_GAP_RING_LOSS",
            "HANDOFF_GAP_KERNEL_EVIDENCE",
        ],
        "gap order drifted"
    );
}
