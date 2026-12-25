//! SPDX-License-Identifier: GPL-3.0-or-later
//! SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
//! split-from: src/run/capture_loop_tests.rs
//!
//! Terminal seal tests (nesting cells, pinned revalidation). Lives
//! outside the parent ratchet row; included via `mod`.

use super::{evidence_for, semantics, terminal_identity_or_gap};

#[test]
fn prearm_nesting_uncertainty_preserves_the_observed_use_decision() {
    use crate::discovery::engine::tests::{
        prearm_mapped_engine_with_declared_stamps, watched_prearm_record,
    };
    use crate::render::{PrearmWatchEnd, PrearmWatchState};

    // Publication failure alone cannot prove use. Untracked entries
    // still count as use and prevent an idle claim for their own module.
    for (observed, expected) in [
        (false, PrearmWatchState::ArmedIdle),
        (true, PrearmWatchState::Ended),
    ] {
        let (_fixture, mut engine, session, _) = prearm_mapped_engine_with_declared_stamps(900);
        let module = watched_prearm_record(&engine).id;
        let used = observed.then_some(module).into_iter().collect();
        engine.finish_prearm_capture(
            &session,
            PrearmWatchEnd::ScopeEnd,
            Some(&used),
            &[],
            Some(5000),
            &crate::metrics::KernelEvidence {
                nest_untracked: 1,
                nest_suppressed: 3,
                ..Default::default()
            },
            0,
            None,
            false,
            None,
        );
        let watch = watched_prearm_record(&engine).watch.unwrap();
        assert_eq!(watch.state, expected);
        assert_eq!(watch.ended_by, Some(PrearmWatchEnd::ScopeEnd));
        assert_eq!((watch.since_ns, watch.until_ns), (Some(900), Some(5000)));
    }
}

/// F2: the terminal seal carries the kernel nesting cells into rendered
/// evidence: suppressed rides as an informational JSON key, untracked
/// forces PARTIAL through the named `nest_untracked` observation cause
/// with its reason fragment in concise and verbose text. Fails if the
/// seal copy, the gap cause, the fragment arm, or either JSON key
/// disappears.
#[test]
fn terminal_seal_carries_nesting_cells_with_untracked_gap() {
    let (engine, _) = crate::discovery::engine::tests::selection_output_engines();
    let state = semantics::State::new(engine.plan());
    let kernel = crate::metrics::KernelEvidence {
        nest_suppressed: 7,
        nest_untracked: 1,
        ..crate::metrics::KernelEvidence::default()
    };
    let ev = evidence_for(
        &engine,
        engine.capture_facts(),
        0,
        false,
        false,
        Default::default(),
        crate::render::ObjectCaptureEvidence::for_build(cfg!(feature = "stub-object-attributes")),
        &[],
        &Default::default(),
        &[],
        kernel,
        crate::process::TrackingEvidence::default(),
        0,
        &state,
        false,
        true,
        Default::default(),
        0,
        None,
        None,
        crate::render::SchedulingEvidence::default(),
        None,
        None,
        0,
        None,
    );
    assert_eq!(ev.nest_suppressed, 7, "seal copies the suppressed cell");
    assert_eq!(ev.nest_untracked, 1, "seal copies the untracked cell");
    assert_eq!(ev.completeness, "PARTIAL", "untracked forces PARTIAL");
    assert_eq!(ev.verdict_detail, crate::render::VERDICT_CONCRETE_GAP);
    assert!(
        ev.gap_classes
            .observation
            .causes
            .contains(&"nest_untracked"),
        "the cause is named: {:?}",
        ev.gap_classes.observation.causes
    );
    let json = crate::render::versioned_evidence(&ev);
    assert_eq!(json["nest_suppressed"], 7, "suppressed key in JSON");
    assert_eq!(json["nest_untracked"], 1, "untracked key in JSON");
    let concise = crate::render::scope_summary_with_verbosity(
        "pid",
        &[],
        &ev,
        crate::cli::TextVerbosity::Concise,
    );
    assert!(
        concise.contains("1 untracked nesting gap"),
        "concise fragment: {concise}"
    );
    let verbose = crate::render::scope_summary_with_verbosity(
        "pid",
        &[],
        &ev,
        crate::cli::TextVerbosity::Verbose,
    );
    assert!(
        verbose.contains("nest_untracked"),
        "verbose names the cause: {verbose}"
    );
}

/// v070r2: a terminal pinned-object revalidation still seals whether the
/// pins are unchanged or changed: the bool stays discarded (the sticky
/// `provider_changed` flag carries the evidence), only an I/O failure
/// becomes a stored error (and a latched gap) for the caller.
#[test]
fn terminal_pinned_check_still_seals_across_unchanged_and_changed_pins() {
    use crate::discovery::identity::test_fixture::real_scan_pin;
    let degraded = |pins: &crate::discovery::identity::PinnedObjects| {
        let noted = std::cell::Cell::new(false);
        let result = terminal_identity_or_gap(|| noted.set(true), pins.check_unchanged());
        assert_eq!(
            result.is_err(),
            noted.get(),
            "a gap is filed exactly on failure"
        );
        result.err()
    };
    let empty = crate::discovery::identity::PinnedObjects::empty();
    assert!(degraded(&empty).is_none());
    assert!(!empty.provider_changed());

    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("provider.so");
    std::fs::write(&path, b"original bytes").unwrap();
    let pins = real_scan_pin(&path, None, 1, &"ab".repeat(32));
    assert!(degraded(&pins).is_none());
    assert!(!pins.provider_changed());

    // A changed provider still seals (None): the report keeps the sealed
    // snapshot with a gap, and the sticky flag names the change.
    std::fs::write(&path, b"original bytes plus a mutation").unwrap();
    assert!(degraded(&pins).is_none());
    assert!(pins.provider_changed());
}
