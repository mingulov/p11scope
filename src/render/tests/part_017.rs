
/// Gap-noise fold: every work-ceiling wording projects to one
/// public reason, whatever subject filed it — except a function
/// subject, which keeps its entry row (the fold must never redact
/// a function name).
#[test]
fn work_ceiling_wordings_project_to_scan_budget() {
    use crate::discovery::scan::Skipped;
    const CEILING: &str =
        "capture discovery work ceiling reached; remaining provider bytes were not scanned";
    let wrapped = [
        format!("memory scan refused: initial mapping validation unavailable: {CEILING}"),
        format!("memory scan refused: final mapping validation unavailable: {CEILING}"),
        format!(
            "memory scan refused: process generation changed during acquisition: {CEILING}"
        ),
    ];
    let mut internals: Vec<(String, String)> = Vec::new();
    for subject in [
        "capture discovery",
        "live loader arming",
        "/private/PATH_OBJECT.so",
    ] {
        internals.push((subject.into(), CEILING.into()));
        for reason in &wrapped {
            internals.push((subject.into(), reason.clone()));
        }
    }
    for (subject, reason) in &internals {
        let projected = capture_skipped_out(&Skipped {
            subject: subject.clone(),
            reason: reason.clone(),
        });
        assert_eq!(projected.name, "discovery subject", "{subject} {reason}");
        assert_eq!(
            projected.reason, "scan budget exhausted",
            "{subject} {reason}"
        );
    }
    // A function subject keeps its entry row even with a ceiling reason.
    let kept = capture_skipped_out(&Skipped {
        subject: "C_Sign".into(),
        reason: CEILING.into(),
    });
    assert_eq!(kept.name, "C_Sign");
    assert_eq!(kept.reason, "function entry unavailable");
    // No path subject survives the fold, in JSON or in text.
    let mut ev = evidence();
    ev.skipped = internals
        .iter()
        .map(|(subject, reason)| {
            capture_skipped_out(&Skipped {
                subject: subject.clone(),
                reason: reason.clone(),
            })
        })
        .collect();
    ev.verdict();
    assert_eq!(ev.skipped.len(), 12);
    let document = profile_json(
        &reports_fixture(),
        VersionedEvidence::wrap(&ev),
        &state_fixture(),
        &capture_fixture(),
        false,
    );
    let rendered = document.to_string();
    assert!(!rendered.contains("PRIVATE_"), "{rendered}");
    assert!(!rendered.contains("/private/"), "{rendered}");
    let text = scope_summary("pid", &reports_fixture(), &ev);
    assert!(!text.contains("PRIVATE_"), "{text}");
    assert!(text.contains("scan budget exhausted: 12"), "{text}");
}

/// Gap-noise fold: the two no-unique-loader-context pairs project
/// to their own public reason, distinct from the ceiling row (a
/// different operator action).
#[test]
fn loader_context_pairs_project_to_their_own_reason() {
    use crate::discovery::scan::Skipped;
    let internals = [
        (
            "live export hook",
            "a refreshed provider had no unique attached loader context",
        ),
        (
            "live manifest getter hook",
            "a manifest getter's process had no unique attached loader context",
        ),
    ];
    for (subject, reason) in &internals {
        let projected = capture_skipped_out(&Skipped {
            subject: (*subject).into(),
            reason: (*reason).into(),
        });
        assert_eq!(projected.name, "discovery subject", "{subject} {reason}");
        assert_eq!(
            projected.reason, "no unique attached loader context",
            "{subject} {reason}"
        );
    }
    let mut ev = evidence();
    ev.skipped = internals
        .iter()
        .map(|(subject, reason)| {
            capture_skipped_out(&Skipped {
                subject: (*subject).into(),
                reason: (*reason).into(),
            })
        })
        .collect();
    ev.verdict();
    assert_eq!(ev.skipped.len(), 2);
    let text = scope_summary("pid", &reports_fixture(), &ev);
    assert!(
        text.contains("no unique attached loader context: 2"),
        "{text}"
    );
    assert!(!text.contains("discovery steps unavailable"), "{text}");
}

/// Gap-noise fold: near misses stay generic. Truncated, reworded,
/// re-cased, padded or suffixed variants of a folded pair, other
/// reasons under the same subjects, and the neighboring budget
/// reasons (deadline, clock) never fold.
#[test]
fn fold_near_misses_stay_generic() {
    use crate::discovery::scan::Skipped;
    let internals = [
        (
            "live discovery generation",
            "candidate generation changed before mutation",
        ),
        (
            "live discovery generation",
            "Candidate generation changed before mutation; canonical identity, plan, and links were unchanged",
        ),
        (
            "live discovery generation",
            " candidate generation changed before mutation; canonical identity, plan, and links were unchanged",
        ),
        (
            "live discovery generation",
            "candidate generation changed before mutation; canonical identity, plan, and links were unchanged; pid 42",
        ),
        (
            "process view",
            "a process in scope could not be retained or scanned before it changed",
        ),
        (
            "live export hook",
            "a refreshed provider had no unique attached loader context!",
        ),
        (
            "live export hook",
            "the process generation changed around a dynamic export attachment",
        ),
        (
            "live discovery generation",
            "a process generation changed after link mutation; its targets were retired before context cleanup",
        ),
        (
            "live discovery generation",
            "a retained process generation changed and was scheduled for conservative cleanup",
        ),
        (
            "capture discovery",
            "capture discovery deadline reached; remaining provider bytes were not scanned",
        ),
        (
            "capture discovery",
            "monotonic clock read failed; remaining provider bytes were not scanned",
        ),
        (
            "capture discovery",
            "capture attempted-I/O ceiling reached; remaining provider bytes were not read",
        ),
    ];
    for (subject, reason) in &internals {
        let projected = capture_skipped_out(&Skipped {
            subject: (*subject).into(),
            reason: (*reason).into(),
        });
        assert_eq!(projected.name, "discovery subject", "{subject} {reason}");
        assert_eq!(
            projected.reason, "discovery unavailable",
            "{subject} {reason}"
        );
    }
    let mut ev = evidence();
    ev.skipped = internals
        .iter()
        .map(|(subject, reason)| {
            capture_skipped_out(&Skipped {
                subject: (*subject).into(),
                reason: (*reason).into(),
            })
        })
        .collect();
    ev.verdict();
    let text = scope_summary("pid", &reports_fixture(), &ev);
    assert!(text.contains("12 discovery steps unavailable"), "{text}");
}

/// View-collapse fix1 (RED): the deep-scan selection cap projects to
/// one finite named reason, not the generic redaction. The three
/// engine forms (initial, live, deferred) carry only digit counts
/// plus fixed wording; the public record keeps the finite sentence
/// and the counts ride in `evidence.deep_scan_selection`.
#[test]
fn scan_cap_selection_names_the_limit_with_a_finite_reason() {
    use crate::discovery::scan::Skipped;
    let finite = "discovery deep-scan selection was capped; unselected processes may contain undiscovered providers";
    for (subject, reason) in [
        (
            "system",
            "358 processes in scope; discovery selected 234 for deep scanning by provider rarity (limit 256); unselected processes may contain undiscovered providers",
        ),
        (
            "system",
            "358 processes in scope; live discovery selected 5 new candidates for deep scanning by provider rarity (limit 256)",
        ),
        (
            "system",
            "358 processes in scope; live discovery selected 1 new candidate for deep scanning by provider rarity (limit 256)",
        ),
        (
            "system",
            "358 processes in scope; live discovery deferred 124 unscanned processes to the periodic reconciliation sweep (limit 256)",
        ),
    ] {
        let projected = capture_skipped_out(&Skipped {
            subject: subject.into(),
            reason: reason.into(),
        });
        assert_eq!(projected.name, "discovery subject", "{subject} {reason}");
        assert_eq!(projected.reason, finite, "{subject} {reason}");
    }
    // Anything carrying more (a path, a detail suffix, wrong shape)
    // stays redacted — the allowlist is exact, never prefix.
    for (subject, reason) in [
        (
            "system",
            "358 processes in scope; discovery selected 234 for deep scanning by provider rarity (limit 256); unselected processes may contain undiscovered providers; extra /private/PATH_SUFFIX",
        ),
        (
            "system",
            "358 processes in scope; discovery selected many for deep scanning by provider rarity (limit 256); unselected processes may contain undiscovered providers",
        ),
    ] {
        let projected = capture_skipped_out(&Skipped {
            subject: subject.into(),
            reason: reason.into(),
        });
        assert_eq!(projected.name, "discovery subject", "{subject} {reason}");
        assert_eq!(
            projected.reason, "discovery unavailable",
            "{subject} {reason}"
        );
    }
}

/// View-collapse fix1 (RED): over the cap the capture reports a
/// counted, named gap. JSON carries the four counts (user processes
/// seen, deep-scanned views, same-shape represented, cap); the
/// one-line text coverage names them plainly. Kernel threads are
/// not counted as processes.
#[test]
fn deep_scan_selection_reports_counted_gap_in_text_and_json() {
    use crate::discovery::scan::Skipped;
    let finite = "discovery deep-scan selection was capped; unselected processes may contain undiscovered providers";
    let internal = Skipped {
        subject: "system".into(),
        reason: "358 processes in scope; discovery selected 234 for deep scanning by provider rarity (limit 256); unselected processes may contain undiscovered providers".into(),
    };
    let mut ev = evidence();
    ev.skipped = vec![capture_skipped_out(&internal)];
    ev.discovery.deep_scan_selection = Some(DeepScanSelection {
        processes: 358,
        deep_scanned: 234,
        shape_covered: 124,
        scan_cap: 256,
    });
    ev.verdict();
    assert_eq!(ev.completeness, "PARTIAL");
    assert_eq!(ev.gap_classes.observation.causes, ["skipped"]);
    for document in [
        profile_json(
            &reports_fixture(),
            VersionedEvidence::wrap(&ev),
            &state_fixture(),
            &capture_fixture(),
            false,
        ),
        json(&reports_fixture(), &ev, &capture_fixture(), false),
    ] {
        assert_eq!(document["evidence"]["completeness"], "PARTIAL");
        assert_eq!(
            document["evidence"]["skipped"],
            serde_json::json!([{"name": "discovery subject", "reason": finite}])
        );
        assert_eq!(
            document["evidence"]["deep_scan_selection"],
            serde_json::json!({
                "processes": 358,
                "deep_scanned": 234,
                "shape_covered": 124,
                "scan_cap": 256,
            })
        );
    }
    let text = scope_summary("system", &reports_fixture(), &ev);
    assert!(text.contains("1 discovery step unavailable"), "{text}");
    assert!(text.contains(&format!("{finite}: 1")), "{text}");
    let plain = "discovery: 358 processes, 234 examined in detail (limit 256 total); same-library processes share one examination";
    assert!(text.contains(plain), "{text}");
    let line = coverage_line(&ev, false);
    assert!(line.contains(plain), "{line}");
    let verbose = coverage_line(&ev, true);
    assert!(verbose.contains(plain), "{verbose}");
}

/// View-collapse fix1 healthy twin: under the cap nothing changes.
/// No selection object, no discovery fragment, no new JSON key.
#[test]
fn deep_scan_selection_absent_keeps_output_unchanged() {
    let mut ev = evidence();
    assert!(ev.discovery.deep_scan_selection.is_none());
    ev.verdict();
    assert_eq!(ev.completeness, "COMPLETE");
    assert_eq!(
        coverage_line(&ev, false),
        "coverage: complete since the probes attached"
    );
    for document in [
        profile_json(
            &reports_fixture(),
            VersionedEvidence::wrap(&ev),
            &state_fixture(),
            &capture_fixture(),
            false,
        ),
        json(&reports_fixture(), &ev, &capture_fixture(), false),
    ] {
        assert!(document["evidence"].get("deep_scan_selection").is_none());
        assert_eq!(document["evidence"]["completeness"], "COMPLETE");
    }
    let text = scope_summary("system", &reports_fixture(), &ev);
    assert!(!text.contains("examined in detail"), "{text}");
    assert!(!text.contains("same-library processes"), "{text}");
}

/// With the compiled-in timing catalog empty (D3), debug-state discovery
/// still runs but proves nothing about timing.
#[test]
fn an_empty_timing_catalog_stays_unproven_eligible_zero_and_partial() {
    let mut ev = evidence();
    ev.loader_discovery.strategies.debug_state_every_hit = 1;
    ev.loader_discovery.dlopen_timing.unproven = 1;
    ev.loader_discovery.initial_set_timing.unproven = 1;
    ev.loader_discovery.initial_set_capture.none = 1;
    // A fully protected observed window does not create a timing proof.
    ev.unprotected_live_windows = 0;
    ev.pause = "sigstop";
    ev.pause_attempts = 1;
    ev.pause_confirmed = 1;
    ev.verdict();

    assert_eq!(
        ev.loader_discovery.dlopen_timing.qualified_pre_constructor,
        0
    );
    assert_eq!(ev.loader_discovery.dlopen_timing.known_pre_relocation, 0);
    assert_eq!(
        ev.loader_discovery
            .initial_set_timing
            .qualified_pre_constructor,
        0
    );
    assert_eq!(
        ev.loader_discovery.initial_set_timing.known_pre_relocation,
        0
    );
    assert_eq!(ev.loader_discovery.initial_set_capture.eligible, 0);
    assert_eq!(ev.completeness, "PARTIAL");
}

/// A clean `profile --pid` of an already-loaded provider arms the
/// target's loader, which then never fires: `hits` 0, one bound context
/// whose dlopen timing is unproven only because the timing catalog is
/// empty. Every hit of a bound context is counted before any record is
/// reserved, so zero hits proves no load happened during the capture and
/// no late provider's first call can have been missed. It was classified
/// as observation loss anyway, and the verdict read `concrete_gap`.
/// Once a load does happen, unproven timing stays a gap (a `run` whose
/// child dlopens its provider).
#[test]
fn an_armed_loader_that_never_fired_is_not_an_observation_gap() {
    let mut quiet = evidence();
    quiet.loader_discovery.strategies.debug_state_every_hit = 1;
    quiet.loader_discovery.dlopen_timing.unproven = 1;
    quiet.loader_discovery.hits = 0;
    quiet.verdict();
    assert!(
        !quiet
            .gap_classes(true)
            .observation
            .causes
            .contains(&"loader_discovery"),
        "{:?}",
        quiet.gap_classes(true)
    );

    let mut loaded = quiet.clone();
    loaded.loader_discovery.hits = 2;
    loaded.verdict();
    assert!(
        loaded
            .gap_classes(true)
            .observation
            .causes
            .contains(&"loader_discovery")
    );
    assert_eq!(loaded.completeness, "PARTIAL");

    let mut unarmed = quiet.clone();
    unarmed.loader_discovery.strategies.unavailable = 1;
    unarmed.loader_discovery.dlopen_timing.none = 1;
    unarmed.verdict();
    assert!(
        unarmed
            .gap_classes(true)
            .observation
            .causes
            .contains(&"loader_discovery"),
        "an unarmed loader counts no hits, so zero proves nothing"
    );
}

/// A `run` whose loader hook never fired and whose initial set was
/// never validated either (the 0-hit ghost): zero hits prove nothing
/// when the initial context itself is unproven, so the report names
/// the loader gap and stays PARTIAL.
#[test]
fn a_never_fired_loader_with_unproven_initial_set_is_an_observation_gap() {
    let mut ghost = evidence();
    ghost.loader_discovery.strategies.debug_state_every_hit = 1;
    ghost.loader_discovery.hits = 0;
    ghost.loader_discovery.initial_set_timing.unproven = 1;
    ghost.loader_discovery.initial_set_capture.none = 1;
    ghost.pause_partial = 1;
    ghost.verdict();
    assert!(
        ghost
            .gap_classes(true)
            .observation
            .causes
            .contains(&"loader_discovery"),
        "{:?}",
        ghost.gap_classes(true)
    );
    assert_eq!(ghost.completeness, "PARTIAL");
}

/// The 0-hit ghost with a single initial-set context never saw its EXEC
/// acknowledged (a second live context would exist otherwise), so the
/// kernel delivered no loader or lifecycle records for the run. The
/// report names that empty tracking instead of generic unproven timing.
#[test]
fn a_never_fired_single_context_loader_names_empty_tracking() {
    let mut ghost = evidence();
    ghost.loader_discovery.strategies.debug_state_every_hit = 1;
    ghost.loader_discovery.hits = 0;
    ghost.loader_discovery.initial_set_timing.unproven = 1;
    ghost.loader_discovery.initial_set_capture.none = 1;
    ghost.pause_partial = 1;
    ghost.verdict();
    let reasons = verdict_reasons(&ghost, false);
    assert!(
        reasons.contains("library-load tracking received nothing from the kernel"),
        "ghost names the empty tracking, got: {reasons:?}",
    );
}

/// Zero hits with two bound contexts means the EXEC was processed (a
/// second live context exists via acknowledgment or immediate re-arm)
/// but the loader tracking itself never fired: a loader-specific miss,
/// not a silent run. The report names that.
#[test]
fn a_never_fired_processed_loader_names_missed_loads() {
    let mut miss = evidence();
    miss.loader_discovery.strategies.debug_state_every_hit = 2;
    miss.loader_discovery.hits = 0;
    miss.loader_discovery.dlopen_timing.unproven = 1;
    miss.loader_discovery.initial_set_timing.unproven = 1;
    miss.loader_discovery.initial_set_capture.none = 1;
    miss.pause_partial = 1;
    miss.verdict();
    assert!(
        miss.gap_classes(true)
            .observation
            .causes
            .contains(&"loader_discovery"),
        "{:?}",
        miss.gap_classes(true)
    );
    let reasons = verdict_reasons(&miss, false);
    assert!(
        reasons.contains("library-load tracking missed loads it should have seen"),
        "processed 0-hit loader names the missed loads, got: {reasons:?}",
    );
}

/// A loader that fired keeps the generic unconfirmed-tracking text:
/// the empty-tracking and missed-loads arms are 0-hit only.
#[test]
fn a_fired_loader_keeps_generic_unproven_timing_text() {
    let mut fired = evidence();
    fired.loader_discovery.strategies.debug_state_every_hit = 2;
    fired.loader_discovery.hits = 2;
    fired.loader_discovery.dlopen_timing.unproven = 1;
    fired.loader_discovery.initial_set_timing.unproven = 1;
    fired.loader_discovery.initial_set_capture.none = 1;
    fired.pause_partial = 1;
    fired.verdict();
    assert!(
        fired
            .gap_classes(true)
            .observation
            .causes
            .contains(&"loader_discovery"),
        "{:?}",
        fired.gap_classes(true)
    );
    let reasons = verdict_reasons(&fired, false);
    assert!(
        reasons.contains("library-load tracking could not be confirmed"),
        "fired loader keeps generic text, got: {reasons:?}",
    );
    assert!(
        !reasons.contains("received nothing") && !reasons.contains("missed loads"),
        "fired loader names no 0-hit cause, got: {reasons:?}",
    );
}

/// An owned run whose pause held every loader hit and table publication
/// until the probes were attached is not an observation gap for its
/// loader timing, even with the empty catalog; the same run with one
/// unpaused hit stays lossy.
#[test]
fn a_pause_protected_loader_context_is_not_an_observation_gap() {
    let mut protected = evidence();
    protected.loader_discovery.hits = 5;
    protected.loader_discovery.strategies.debug_state_every_hit = 2;
    protected.loader_discovery.dlopen_timing.pause_protected = 1;
    protected
        .loader_discovery
        .initial_set_timing
        .pause_protected = 1;
    protected
        .loader_discovery
        .initial_set_capture
        .pause_protected = 1;
    protected.verdict();
    assert!(
        !protected
            .gap_classes(true)
            .observation
            .causes
            .contains(&"loader_discovery"),
        "{:?}",
        protected.gap_classes(true)
    );

    let mut lossy = protected.clone();
    lossy.loader_discovery.dlopen_timing.pause_protected = 0;
    lossy.loader_discovery.dlopen_timing.unproven = 1;
    lossy.verdict();
    assert!(
        lossy
            .gap_classes(true)
            .observation
            .causes
            .contains(&"loader_discovery")
    );
}

/// A loader hit whose record resolved benignly (accepted, scan
/// complete, no new provider, no suspicious close) loaded nothing the
/// capture could have missed calls through — not even with unproven
/// timing. The SoftHSM `rdrand` engine probe (a failed dlopen that
/// fires one debug-state hit with no mapping change) is the live
/// shape: exact counts with a lossy observation until this lands.
#[test]
fn benign_loader_hits_do_not_gate_exactness() {
    let mut ev = evidence();
    ev.loader_discovery.strategies.debug_state_every_hit = 1;
    ev.loader_discovery.hits = 1;
    ev.loader_discovery.benign_hits = 1;
    ev.loader_discovery.dlopen_timing.unproven = 1;
    ev.verdict();
    assert_eq!(ev.completeness, "COMPLETE");
    assert!(
        !ev.gap_classes(true)
            .observation
            .causes
            .contains(&"loader_discovery"),
        "a fully benign loader hit must not name loader_discovery: {:?}",
        ev.gap_classes(true).observation.causes
    );
}

/// Benign resolution is per-hit: one unresolved hit keeps the
/// capture lossy.
#[test]
fn partially_benign_loader_hits_stay_lossy() {
    let mut ev = evidence();
    ev.loader_discovery.strategies.debug_state_every_hit = 1;
    ev.loader_discovery.hits = 2;
    ev.loader_discovery.benign_hits = 1;
    ev.loader_discovery.dlopen_timing.unproven = 1;
    ev.verdict();
    assert_eq!(ev.completeness, "PARTIAL");
    assert!(
        ev.gap_classes(true)
            .observation
            .causes
            .contains(&"loader_discovery")
    );
}

/// A benign count above the hit count is inconsistent evidence,
/// never an exoneration: without pause proof the capture stays
/// lossy (and the checker refuses the report outright).
#[test]
fn benign_hits_above_hits_stays_lossy_without_pause_proof() {
    let mut ev = evidence();
    ev.loader_discovery.strategies.debug_state_every_hit = 1;
    ev.loader_discovery.hits = 1;
    ev.loader_discovery.benign_hits = 2;
    ev.loader_discovery.dlopen_timing.unproven = 1;
    ev.verdict();
    assert_eq!(ev.completeness, "PARTIAL");
    assert!(
        ev.gap_classes(true)
            .observation
            .causes
            .contains(&"loader_discovery")
    );
}

/// A protected window removes exactly one gap — its own. It is not a
/// licence to call the rest of the capture complete.
#[test]
fn a_protected_window_removes_only_its_corresponding_live_gap() {
    let proven = |ev: &mut Evidence| {
        ev.loader_discovery.strategies.debug_state_every_hit = 1;
        ev.loader_discovery.dlopen_timing.qualified_pre_constructor = 1;
        ev.loader_discovery
            .initial_set_timing
            .qualified_pre_constructor = 1;
        ev.loader_discovery.initial_set_capture.eligible = 1;
    };

    let mut unprotected = evidence();
    proven(&mut unprotected);
    unprotected.unprotected_live_windows = 1;
    unprotected.verdict();
    assert_eq!(unprotected.completeness, "PARTIAL");

    let mut protected = evidence();
    proven(&mut protected);
    protected.unprotected_live_windows = 0;
    protected.pause = "sigstop";
    protected.pause_attempts = 1;
    protected.pause_confirmed = 1;
    protected.verdict();
    assert_eq!(protected.completeness, "COMPLETE");

    let mut protected_but_lossy = protected.clone();
    protected_but_lossy.event_loss = 1;
    protected_but_lossy.verdict();
    assert_eq!(
        protected_but_lossy.completeness, "PARTIAL",
        "a protected window cannot erase another evidence gap"
    );
}

/// One named live-discovery loss, applied to an otherwise clean fixture.
type NamedLoss = fn(&mut Evidence);

#[test]
fn partial_is_sticky_for_every_named_live_discovery_loss() {
    let losses: Vec<(&str, NamedLoss)> = vec![
        ("scan-only semantic authority", |ev| {
            ev.semantic_unverified_slots = 1
        }),
        ("unprotected live window", |ev| {
            ev.unprotected_live_windows = 1
        }),
        ("discovery ring loss", |ev| ev.discovery_ring_loss = 1),
        ("discovery state failure", |ev| {
            ev.discovery_state_failures = 1
        }),
        ("discovery read failure", |ev| {
            ev.discovery_read_failures = 1
        }),
        ("discovery truncation", |ev| ev.discovery_truncated = 1),
        ("task-uprobe link loss", |ev| ev.task_uprobe_link_losses = 1),
        ("loader fallback", |ev| {
            ev.loader_discovery.strategies.dlopen_return = 1
        }),
        ("loader unavailable", |ev| {
            ev.loader_discovery.strategies.unavailable = 1
        }),
        // A dlopen timing class is a gap once a load happened (hits).
        ("unproven timing", |ev| {
            ev.loader_discovery.hits = 1;
            ev.loader_discovery.dlopen_timing.unproven = 1
        }),
        ("no timing", |ev| {
            ev.loader_discovery.hits = 1;
            ev.loader_discovery.dlopen_timing.none = 1
        }),
        // Every LoaderTiming class except qualified_pre_constructor is a gap,
        // for dlopen and initial-set timing alike (audit mutants M-1/M-2).
        ("known pre-relocation timing", |ev| {
            ev.loader_discovery.hits = 1;
            ev.loader_discovery.dlopen_timing.known_pre_relocation = 1
        }),
        ("initial-set unproven timing", |ev| {
            ev.loader_discovery.initial_set_timing.unproven = 1
        }),
        ("initial-set no timing", |ev| {
            ev.loader_discovery.initial_set_timing.none = 1
        }),
        ("initial-set known pre-relocation timing", |ev| {
            ev.loader_discovery.initial_set_timing.known_pre_relocation = 1
        }),
        ("initial-set capture none", |ev| {
            ev.loader_discovery.initial_set_capture.none = 1
        }),
        ("loader state read failure", |ev| {
            ev.loader_discovery.state_read_failures = 1
        }),
        ("pause partial", |ev| {
            ev.pause = "partial";
            ev.pause_attempts = 1;
            ev.pause_partial = 1;
        }),
        ("attach failure", |ev| {
            ev.attach_failures.push("C_Sign: EPERM".into())
        }),
        ("identity ambiguity", |ev| ev.discovery.module_ambiguous = 1),
        ("unresolved owner", |ev| ev.module_unresolved_slots = 1),
        ("selection truncation", |ev| {
            ev.interface_selection.selection_truncated = true
        }),
        ("selection observed uncovered", |ev| {
            ev.interface_selection.providers.push(SelectionProvider {
                module: 0,
                coverage: "observed_uncovered",
            })
        }),
        ("selection absent uncovered", |ev| {
            ev.interface_selection.providers.push(SelectionProvider {
                module: 0,
                coverage: "absent_uncovered",
            })
        }),
        ("standard export outside module", |ev| {
            ev.interface_selection
                .standard_exports
                .push(StandardExport {
                    module: 0,
                    status: "outside_module",
                })
        }),
        ("standard export unresolved", |ev| {
            ev.interface_selection
                .standard_exports
                .push(StandardExport {
                    module: 0,
                    status: "unresolved",
                })
        }),
        ("selection count-only authority", |ev| {
            ev.interface_selection.tuples.push(selection_tuple(
                0,
                true,
                SelectionAuthority::SelectionCountOnly,
            ))
        }),
        ("unmatched successful selection", |ev| {
            ev.interface_selection.tuples.push(selection_tuple(
                0,
                true,
                SelectionAuthority::None,
            ))
        }),
        ("pid descendant gap", |ev| ev.pid_descendant_gaps = 1),
        ("multi rebuild gap", |ev| ev.multi_rebuild_gaps = 1),
        ("changed provider", |ev| ev.provider_changed = true),
        ("zero modules", |ev| ev.discovery.modules.clear()),
    ];
    for (name, apply) in losses {
        let mut ev = evidence();
        apply(&mut ev);
        ev.verdict();
        assert_eq!(ev.completeness, "PARTIAL", "{name} did not force PARTIAL");
        // Sticky: a later clean pass cannot promote it back.
        ev.verdict();
        assert_eq!(ev.completeness, "PARTIAL", "{name} was un-stuck");
    }
}

#[test]
fn every_discovery_loss_serializes_nonzero_and_independently_forces_partial() {
    let losses: [(&str, NamedLoss); 5] = [
        ("discovery_ring_loss", |ev| ev.discovery_ring_loss = 7),
        ("discovery_state_failures", |ev| {
            ev.discovery_state_failures = 7
        }),
        ("discovery_read_failures", |ev| {
            ev.discovery_read_failures = 7
        }),
        ("discovery_truncated", |ev| ev.discovery_truncated = 7),
        ("task_uprobe_link_losses", |ev| {
            ev.task_uprobe_link_losses = 7
        }),
    ];
    let reports = reports_fixture();
    for (field, apply) in losses {
        let mut ev = evidence();
        apply(&mut ev);
        ev.verdict();
        assert_eq!(ev.completeness, "PARTIAL", "{field}");

        let profile = profile_json(
            &reports,
            VersionedEvidence::wrap(&ev),
            &state_fixture(),
            &capture_fixture(),
            false,
        );
        let metrics = json(&reports, &ev, &capture_fixture(), false);
        let terminal = trace_evidence_object(&ev);
        for document in [&profile["evidence"], &metrics["evidence"], &terminal] {
            assert_eq!(document[field], 7, "{field}");
            assert_eq!(document["completeness"], "PARTIAL", "{field}");
            for (other, _) in losses {
                assert_eq!(
                    document[other],
                    if other == field { 7 } else { 0 },
                    "{field} must not alias {other}"
                );
            }
        }
    }
}
