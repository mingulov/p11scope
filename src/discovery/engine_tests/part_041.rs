
/// Route 1 (ruling 23:52): a fallback scan failure with exit unproven
/// (scripted `Ok(false)` on a dead child) files a typed counted loss gap
/// (scan failed, exit not proven), keeps coverage partial for that process,
/// and the capture continues: a later live process admitted afterwards is
/// still serviced, attached and counted. Never fatal (supersedes
/// fail-closed abort).
#[test]
fn fallback_scan_failure_without_exit_proof_stays_loss() {
    let (mut fixture, mut engine, _context, mut record, mut session) = armed_seed_route(2);
    record.announced_count = 1;
    apply_ordinary_batch(&mut engine, &mut session, vec![record]).unwrap();
    assert_eq!(engine.pending_loader_scans.len(), 1);

    fixture.child.kill().unwrap();
    fixture.child.wait().unwrap();
    // Dead child, but exit unproven: script route 1's predicate false.
    engine
        .pin_probe_script
        .borrow_mut()
        .extend([PinProbeAnswer::Exited(Ok(false))]);

    let before = engine.capture_facts().discovery_losses()[3];
    let exit_before = engine.capture_facts().exit_ended_truncations();
    let outcome = apply_ordinary_batch(&mut engine, &mut session, Vec::new())
        .expect("an unproven fallback failure degrades to a loss gap, never fatal");
    assert!(!outcome.required_complete);

    assert!(engine.pending_loader_scans.is_empty());
    assert!(
        !engine
            .views
            .iter()
            .any(|view| view.id() == ProcessViewId(0)),
        "graceful completion retires the dead view after filing its loss (fatal abort stranded it retained)"
    );
    assert_eq!(engine.capture_facts().discovery_losses()[3], before + 1);
    assert_eq!(
        engine.capture_facts().exit_ended_truncations(),
        exit_before,
        "unproven stays loss, never exit-only"
    );
    assert_eq!(
        engine
            .counters
            .object_skips
            .iter()
            .filter(|skip| {
                skip.subject == "live loader memory discovery"
                    && skip.reason
                        == "a deferred loader memory scan remained unresolved after its one bounded fallback attempt"
            })
            .count(),
        1,
        "the typed loss gap record (exact subject, reason, and cardinality)"
    );
    assert!(
        engine.pin_probe_script.borrow().is_empty(),
        "route 1 consumed its scripted exit probe: {:?}",
        engine.pin_probe_script.borrow()
    );
    // Later live process still attached and counted: admitted after the
    // failure, its announced record defers and its deferred scan succeeds
    // (no new loss), proving the capture continued past the failure.
    let peer_pid = fixture.spawn_peer();
    engine
        .views
        .push(ProcessView::open(ProcessViewId(1), peer_pid).unwrap());
    let peer_position = engine
        .views
        .iter()
        .position(|view| view.id() == ProcessViewId(1))
        .expect("peer view index");
    engine
        .arm_loader_for_view(
            peer_position,
            &mut session,
            &mut true,
            &mut PendingViewRetirements::new(),
        )
        .unwrap();
    let context1 = engine.loader_registry.ids_for_view(ProcessViewId(1))[0];
    let spec1 = engine
        .loader_registry
        .context(context1)
        .unwrap()
        .spec
        .clone();
    let mapping1 = spec1.mapping.as_ref().unwrap();
    let mut record1 = loader_record_for(context1, peer_pid);
    record1.table_ptr = mapping1.start + (spec1.hook.file_offset - mapping1.file_offset);
    record1.hook_ts_ns = engine.views[peer_position].admitted_ns();
    record1.announced_count = 1;
    apply_ordinary_batch(&mut engine, &mut session, vec![record1]).unwrap();
    assert_eq!(engine.pending_loader_scans.len(), 1);
    let attempts_before = engine.loader_memory_scan_attempts;
    let losses_before = engine.capture_facts().discovery_losses()[3];
    let outcome = apply_ordinary_batch(&mut engine, &mut session, Vec::new()).unwrap();
    assert!(
        engine.pending_loader_scans.is_empty(),
        "the later scan serviced"
    );
    assert_eq!(
        engine.loader_memory_scan_attempts,
        attempts_before + 1,
        "the later scan ran"
    );
    // Direct scan-fact evidence (stronger than view retention): the later
    // process's provider module is scanned and retained. (No attach-call
    // or slot delta is owed here: the peer maps the already-attached
    // provider, so re-attaching would duplicate work by design.)
    assert_eq!(
        engine
            .modules
            .iter()
            .filter(|module| module.scanned.view == ProcessViewId(1))
            .count(),
        1,
        "the later process keeps its scanned module"
    );
    assert_eq!(
        engine.capture_facts().discovery_losses()[3],
        losses_before,
        "the later live scan files no loss"
    );
    assert!(
        engine.loader_registry.context(context1).is_some(),
        "the later process keeps its loader context"
    );
    assert!(
        engine
            .views
            .iter()
            .any(|view| view.id() == ProcessViewId(1)),
        "the later process stays retained"
    );
    assert!(
        outcome.required_complete,
        "the later batch completes (capture continued)"
    );
}

/// Mechanical boundary pin (fix2, design item 4): the per-process /
/// observer-fatal split is closed by construction, and this test fails on
/// any drift:
/// (A) every named per-process root returns a typed error (`ObserverFatal`
/// or `LoaderStepError`), never the general error type — a new `?` on an
/// untyped error past a root fails the build; per-process gap values are
/// built only by the classifier (private fields), pinned by the
/// constructor audit below;
/// (B) `ObserverFatal` is constructed only at allowlisted sites (every
/// `new`/`internal` call passes a literal site from the list; anything
/// else — including a new call with a new literal — fails);
/// (C) `into_inner` (fatal -> anyhow) occurs only in the three finish
/// functions, so the batch channel never silently untypes a fatal;
/// (D) named batch functions call no untyped per-process helper directly
/// (a new direct `read_maps`/`apply_candidate`/… `?` in batch code would
/// reach the loop mistagged — it fails here instead);
/// (E) the capture loop exit (`finish_capture_loop`, `capture_tick_with`)
/// accepts only the observer-fatal type.
/// (F) the batch record arm (`dispatch_one_queued_record`) re-raises typed
/// fatals (never a per-record gap) and settles everything else with its
/// existing fail + generation check + counted gap.
/// (G) authority callers match the whole tri-state outcome (no wildcard
/// may swallow a proof); fatal scan evidence seals at the site (no
/// deferred stash exists to overwrite or strand); the selection-record
/// transaction classifies at its candidate/apply sites and lifts through
/// the dispatch; the generic record gap has exactly one construction site
/// (the settlement arm, fed only by lifted typed outcomes).
#[test]
fn typed_per_process_boundary_is_mechanical() {
    let engine = crate::test_support::split_sources::read("src/discovery/engine.rs");

    // (A) per-process roots return typed errors only.
    for name in [
        "process_validated_loader_scan",
        "service_pending_loader_scans",
        "service_loader_arm_scans",
        "process_loader_record",
        "process_export_record",
        "process_selection_lowering",
        "process_selection_record_inner",
        "process_selection_record_with_session",
        "apply_lowered_module",
        "apply_unowned_publication",
        "apply_pinned_lowered_module",
        "loader_arm_scan_authority",
    ] {
        let start = engine
            .find(&format!("    fn {name}("))
            .or_else(|| engine.find(&format!("    pub(super) fn {name}(")))
            .unwrap_or_else(|| panic!("root {name} exists"));
        let signature = engine[start..].split_once('{').unwrap().0;
        assert!(
            signature.contains("ObserverFatal")
                || signature.contains("LoaderStepError")
                || signature.contains("AuthorityOutcome"),
            "root {name} returns a typed outcome: {signature}"
        );
        assert!(
            !signature.contains("anyhow"),
            "root {name} never names the general error type: {signature}"
        );
    }
    // (E) the loop exit accepts only the observer-fatal type.
    let finish =
        crate::test_support::split_sources::item_body("src/run.rs", "fn finish_capture_loop")
            .split_once('{')
            .unwrap()
            .0;
    assert!(
        finish.contains("Result<CaptureEnd, ObserverFatal>"),
        "the loop exit takes only ObserverFatal: {finish}"
    );
    let tick = crate::test_support::split_sources::item_body("src/run.rs", "fn capture_tick_with")
        .split_once('{')
        .unwrap()
        .0;
    assert!(
        tick.matches("ObserverFatal").count() >= 6,
        "every tick closure bound plus the return is typed: {tick}"
    );

    // (D) batch functions call no untyped per-process helper directly.
    const UNTYPED_HELPERS: &[&str] = &[
        "Self::read_maps(",
        "index_maps_or_refuse(",
        "pin_lowered_module(",
        "live_candidate_with_events(",
        "live_candidate_with_selection(",
        "apply_candidate(",
        "lower_export_record(",
        "lower_heap_publication_record(",
        "lower_publication_record(",
        "pin_scanned_view_objects",
    ];
    for name in [
        "dispatch_discovery_record",
        "dispatch_one_queued_record",
        "process_discovery_records",
        "apply_discovery_batch_inner",
        "apply_discovery_batch",
        "apply_discovery_batch_with",
        "drain_discovery_from",
        "drain_discovery",
        "collect_frame_discovery",
        "refresh_inventory",
        "retire_loader_contexts",
        "continue_terminal_batch",
        "publish_batch_tail",
        "begin_discovery_batch",
    ] {
        let body = fn_body(
            engine,
            name,
            &[
                "    fn ",
                "    pub(super) fn ",
                "    pub fn ",
                "    pub(crate) fn ",
                "\nfn ",
            ],
        );
        for helper in UNTYPED_HELPERS {
            assert!(
                !body.contains(helper),
                "batch fn {name} calls no untyped helper {helper} directly"
            );
        }
    }

    // (B) the observer-fatal constructor allowlist over every source file.
    const ALLOWLIST: &[&str] = &[
        "classify_loader_step_error",
        "process_validated_loader_scan",
        "process_selection_lowering",
        "loader_arm_scan_authority",
        "loop:discovery-pass",
        "loop:end-decision",
        "loop:drain-events",
        "loop:snapshot",
        "loop:pin-check",
        "loop:stdout",
        "loop:drain-rounds",
        "loop:trace-output",
        "loop:trace-tick",
        "loop:trace-loss",
        "run:open-stdout",
        "run:create-trace-output",
        "run:load-mech-shapes",
        "run:emit-trace-header",
        "test",
    ];
    let mut lift_param_exempt = 0;
    for (path, text) in rust_sources() {
        // This test's own body names the markers as strings; cut it out so
        // the scan never matches itself. The end anchor is assembled at
        // runtime so this very search cannot self-match its own literal.
        let text = if path.ends_with("src/discovery/engine_tests.rs") {
            let start = text
                .find("fn typed_per_process_boundary_is_mechanical(")
                .unwrap();
            let anchor: String = ["fn fn", "_body<"].concat();
            let end = text.find(&anchor).unwrap();
            format!("{}{}", &text[..start], &text[end..])
        } else {
            text
        };
        let text = text.as_str();
        // `Self::` markers only resolve to `ObserverFatal` inside its own
        // file; everywhere else `Self::new` builds other types.
        let markers: &[&str] = if path.ends_with("src/observer_fatal.rs") {
            &[
                "ObserverFatal::new(",
                "ObserverFatal::internal(",
                "Self::new(",
                "Self::internal(",
            ]
        } else {
            &["ObserverFatal::new(", "ObserverFatal::internal("]
        };
        for marker in markers {
            let mut rest = text;
            while let Some(at) = rest.find(marker) {
                let after = rest[at + marker.len()..].trim_start();
                if let Some(arg) = after.strip_prefix('"') {
                    let site = arg.split_once('"').expect("site literal ends").0;
                    assert!(
                        ALLOWLIST.contains(&site),
                        "allowlisted fatal site only ({path}): {site}"
                    );
                    assert!(
                        site != "test" || path.ends_with("src/observer_fatal.rs"),
                        "the test site lives only in observer_fatal.rs ({path})"
                    );
                } else if after.starts_with("site, error)")
                    && path.ends_with("src/observer_fatal.rs")
                {
                    // `lift_loop_error` forwards its (literal, allowlisted by
                    // the caller scan below) site parameter.
                    lift_param_exempt += 1;
                } else {
                    panic!("fatal construction takes a literal site ({path}): {marker}...");
                }
                rest = after;
            }
        }
        // `lift_loop_error` callers pass literal allowlisted sites (skip the
        // definition itself, whose parameter is named `site`).
        let mut rest = text;
        while let Some(at) = rest.find("lift_loop_error(") {
            let after = &rest[at + "lift_loop_error(".len()..];
            if after.starts_with("site: ") {
                rest = after;
                continue;
            }
            let site = after
                .strip_prefix('"')
                .and_then(|arg| arg.split_once('"').map(|(site, _)| site))
                .unwrap_or_else(|| panic!("lift sites are literal ({path})"));
            assert!(
                ALLOWLIST.contains(&site),
                "allowlisted lift site only ({path}): {site}"
            );
            rest = after;
        }
        // Test-only constructors occur only in test code: whole test files
        // are skipped above, and anything else must stay out of the
        // file's production head. The walk visits every file, so split
        // children are covered individually; the reader owns the cut, so
        // an early gated item cannot shift it.
        for marker in ["ObserverFatal::for_test(", "ObserverFatal::lift_test("] {
            let in_test_file = path.contains("tests.rs") || path.contains("test.rs");
            if in_test_file {
                continue;
            }
            let head = crate::test_support::split_sources::production_of_one(&path, text);
            assert!(
                !head.contains(marker),
                "test-only constructor in production code ({path}): {marker}"
            );
        }
    }
    assert_eq!(
        lift_param_exempt, 1,
        "exactly one parameterized lift (lift_loop_error)"
    );

    // (B2) per-process gaps are built only by the classifier: the sealed
    // struct literal occurs only in loader_outcome.rs — once for the
    // definition, once for the impl block, and once per classifier gap
    // arm (pinned so a new arm is a deliberate update). Anywhere else it
    // would not compile (private fields); the audit fails first with a
    // readable message, including for a two-step build-then-wrap.
    let mut gap_ctors = 0;
    for (path, text) in rust_sources() {
        // Same self-cut as Part B: this audit names its own needle.
        let text = if path.ends_with("src/discovery/engine_tests.rs") {
            let start = text
                .find("fn typed_per_process_boundary_is_mechanical(")
                .unwrap();
            let anchor: String = ["fn fn", "_body<"].concat();
            let end = text.find(&anchor).unwrap();
            format!("{}{}", &text[..start], &text[end..])
        } else {
            text
        };
        let mut rest = text.as_str();
        while let Some(at) = rest.find("PerProcessGap {") {
            assert!(
                path.ends_with("src/discovery/loader_outcome.rs"),
                "gap values are built only by the classifier ({path})"
            );
            gap_ctors += 1;
            rest = &rest[at + 1..];
        }
    }
    assert_eq!(
        gap_ctors, 4,
        "one struct definition, one impl block, two classifier gap arms"
    );

    // (C) fatal unwraps live only in the three finish functions. Positive
    // pins (exactly one `.into_inner()` per finish body) plus absence
    // elsewhere: no run.rs production item outside the finish items holds
    // one, and the per-process/batch files never unwrap a fatal-named
    // receiver (a differently-named receiver still needs review).
    for name in [
        "fn finish_capture_error",
        "fn finish_capture_with",
        "fn finish_quiesce_error",
    ] {
        let body = crate::test_support::split_sources::item_body("src/run.rs", name);
        assert_eq!(
            body.matches(".into_inner()").count(),
            1,
            "{name} unwraps exactly once"
        );
    }
    crate::test_support::item_pins::absent_elsewhere(
        ".into_inner()",
        &[
            "fn finish_capture_error",
            "fn finish_capture_with",
            "fn finish_quiesce_error",
        ],
        "run.rs unwrap outside the finish items",
    );
    for name in [
        "error.into_inner()",
        "loop_error.into_inner()",
        "fatal.into_inner()",
    ] {
        assert!(
            !engine.contains(name),
            "no fatal unwrap in batch/per-process code: {name}"
        );
        assert!(
            !crate::test_support::split_sources::read("src/discovery/loader_outcome.rs")
                .contains(name),
            "no fatal unwrap in the classifier: {name}"
        );
    }

    // (F) the batch record arm splits fatal from settleable: a typed fatal
    // re-raises (batch aborts, capture ends); everything else takes the
    // existing fail + generation check + counted gap below it.
    let record_arm = fn_body(
        engine,
        "dispatch_one_queued_record",
        &["    fn ", "    pub(super) fn "],
    );
    let reraise = record_arm
        .find("error.is::<ObserverFatal>()")
        .expect("the record arm downcasts for typed fatals");
    let settle = record_arm
        .find("failed exact live resolution")
        .expect("the record arm keeps its counted gap");
    assert!(
        reraise < settle,
        "the fatal re-raise precedes the generic settle"
    );
    // The dispatcher lifts typed results without re-tagging: fatals ride as
    // themselves, per-process failures as plain errors.
    let lift = fn_body(
        engine,
        "lift_dispatch_outcome",
        &["    fn ", "    pub(super) fn "],
    );
    assert!(
        lift.contains("anyhow::Error::from(fatal)"),
        "fatals ride through the lift: {lift}"
    );
    assert!(
        lift.contains("anyhow::Error::msg(per_process)"),
        "per-process failures become plain errors: {lift}"
    );

    // (G) authority callers match every tri-state arm, including the
    // Failed inner split (per-process settles, fatal propagates): a
    // wildcard match would lack these variant paths and fail here (plus
    // `unreachable` patterns fail the deny-warnings gate).
    for name in ["service_loader_arm_scans", "process_validated_loader_scan"] {
        let body = fn_body(engine, name, &["    fn ", "    pub(super) fn "]);
        for variant in [
            "AuthorityOutcome::Proven",
            "AuthorityOutcome::Mismatch",
            "AuthorityOutcome::Failed(LoaderStepError::PerProcess",
            "AuthorityOutcome::Failed(LoaderStepError::Fatal",
        ] {
            assert!(
                body.contains(variant),
                "{name} matches the whole authority outcome: missing {variant}"
            );
        }
    }
    // (G) the service proof settles before the mid-loop deferral break:
    // a failed proof is never dropped by it (fatal or gap, both decided
    // at the match). The mid-loop break is the only one whose condition
    // ends at `mutation_stopped()`; the loop-top break (which runs before
    // any proof exists) lists more conditions after it.
    let svc = fn_body(
        engine,
        "service_loader_arm_scans",
        &["    fn ", "    pub(super) fn "],
    );
    let matched = svc
        .find("match self.loader_arm_scan_authority(position, key)")
        .expect("the service matches the proof");
    let deferred = svc
        .find("session.mutation_stopped()\n            {\n                complete = false;")
        .expect("the mid-loop deferral break exists");
    assert!(
        matched < deferred,
        "the proof settles before the deferral break"
    );
    // (G) seal-at-site: no deferred scan stash exists (nothing to
    // overwrite or strand), so neither engine nor the settlement calls a
    // seal helper. Fatal arms file their evidence before propagating
    // (pinned behaviorally per arm, not by call count).
    assert!(
        !engine.contains("inflight_scan_counters"),
        "no deferred scan stash in engine.rs"
    );
    crate::test_support::split_sources::assert_absent_in_run(
        "seal_inflight_scan_counters",
        "no settlement seal call in run.rs",
    );
    // (G) the generic live record gap has exactly one construction site
    // (the settlement arm): no per-process site builds it from an untyped
    // error on its own. (The terminal variant is a distinct string.)
    assert_eq!(
        engine
            .matches("\"a structurally valid private record failed exact live resolution\"")
            .count(),
        1,
        "exactly the settlement-arm construction site"
    );
    // (G) the selection-record transaction classifies at its sites: the
    // candidate build as Candidate/CandidateBuild, the apply as
    // Apply/CandidateApply (no bare `?` on either fallible step).
    let inner = fn_body(
        engine,
        "process_selection_record_inner",
        &["    fn ", "    pub(super) fn "],
    );
    for marker in [
        "LoaderStep::Candidate",
        "LoaderHelper::CandidateBuild",
        "LoaderStep::Apply",
        "LoaderHelper::CandidateApply",
        "classify_loader_step_error(",
    ] {
        assert!(
            inner.contains(marker),
            "the selection transaction classifies: {marker}"
        );
    }
    // (G) the selection dispatch lifts the typed outcome (a fatal rides
    // as the outer ObserverFatal; per-process settles as the record gap).
    assert!(
        engine.contains("Self::lift_dispatch_outcome(self.process_selection_record_with_session("),
        "the selection dispatch lifts its typed outcome"
    );
    // (G) the authority probe consult and match shape: the detailed
    // probe is consulted only behind the split-key gate, and Unknown
    // routes to Failed (never a mismatch) — an undecided probe proves
    // nothing. Splits are unproducible on the test filesystems, so no
    // behavioral test can reach the consult; this pin (plus the pure
    // mapping unit test) is the guard, and the call-removal mutants in
    // the sweep kill against it.
    let authority = fn_body(
        engine,
        "loader_arm_scan_authority",
        &["    fn ", "    pub(super) fn "],
    );
    let gate = authority
        .find("if pin_key != locator.authority.loader_key {")
        .expect("the probe consult is gated on split keys");
    let consult = authority
        .find("self_mapped_fallback_detailed(")
        .expect("the authority consults the detailed probe");
    assert!(
        gate < consult,
        "the gate precedes the consult (equal keys never probe)"
    );
    assert_eq!(
        authority.matches("self_mapped_fallback_detailed(").count(),
        1,
        "exactly one detailed-probe consult in authority"
    );
    let matched = authority
        .find("ProbeSplit::Match =>")
        .expect("the probe match names Match");
    let match_window = &authority[matched..(matched + 60).min(authority.len())];
    assert!(
        match_window.contains("{}") && !match_window.contains("return"),
        "the Match arm proceeds: {match_window}"
    );
    let mismatched = authority
        .find("ProbeSplit::Mismatch =>")
        .expect("the probe match names Mismatch");
    let mismatch_window = &authority[mismatched..(mismatched + 200).min(authority.len())];
    assert!(
        mismatch_window.contains("AuthorityMismatch::PinMismatch"),
        "the Mismatch arm names its proof: {mismatch_window}"
    );
    let unknown = authority
        .find("ProbeSplit::Unknown =>")
        .expect("the probe match names Unknown");
    let unknown_window = &authority[unknown..(unknown + 600).min(authority.len())];
    assert!(
        unknown_window.contains("Failed("),
        "the Unknown arm fails: {unknown_window}"
    );
    assert!(
        !unknown_window
            .split_once("Failed(")
            .unwrap()
            .0
            .contains("Mismatch"),
        "the Unknown arm never mismatches: {unknown_window}"
    );
    // (G) one exit-proof decider: every loader scan/record failure
    // settlement consults `exit_proven`, never the bare predicate, so
    // the proven-exit consequence cannot diverge between arms.
    for name in [
        "service_loader_arm_scans",
        "service_pending_loader_scans",
        "process_validated_loader_scan",
        "process_loader_record",
    ] {
        let body = fn_body(engine, name, &["    fn ", "    pub(super) fn "]);
        assert!(
            body.contains("self.exit_proven("),
            "{name} settles through the one decider"
        );
        assert!(
            !body.contains("self.original_exited("),
            "{name} never consults the bare exit predicate directly"
        );
    }
}

/// Method body extractor for the boundary test: from the named `fn` to the
/// next same-indent `fn` (methods are flat; closures never match).
fn fn_body<'a>(source: &'a str, name: &str, prefixes: &[&str]) -> &'a str {
    let mut start = None;
    for prefix in prefixes {
        if let Some(at) = source.find(&format!("{prefix}{name}(")) {
            start = Some(at);
            break;
        }
    }
    let start = start.unwrap_or_else(|| panic!("fn {name} exists"));
    let rest = &source[start + 1..];
    let mut end = source.len();
    for prefix in prefixes {
        if let Some(at) = rest.find(prefix) {
            end = end.min(start + 1 + at);
        }
    }
    &source[start..end]
}

/// Every `.rs` file under `src/` (production and tests): constructor uses
/// in a file this list misses would escape the allowlist.
fn rust_sources() -> Vec<(String, String)> {
    let root = std::path::PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("src");
    let mut out = Vec::new();
    let mut stack = vec![root];
    while let Some(dir) = stack.pop() {
        let entries = std::fs::read_dir(&dir)
            .unwrap_or_else(|_| panic!("readable source dir: {}", dir.display()));
        for entry in entries {
            let entry = entry.unwrap();
            let path = entry.path();
            if path.is_dir() {
                stack.push(path);
            } else if path.extension().is_some_and(|ext| ext == "rs") {
                let text = std::fs::read_to_string(&path)
                    .unwrap_or_else(|_| panic!("readable source: {}", path.display()));
                out.push((path.display().to_string(), text));
            }
        }
    }
    assert!(!out.is_empty(), "the source walk found files");
    out
}

/// Deferred scan robustness (ruling 23:52): a deferred loader memory
/// scan that fails for a live target is a counted loss gap (scan failed,
/// exit not proven), never a capture-fatal error. The forced failure
/// models a live target the scan could not read (transient /proc
/// pressure); the live target stays retained and a later batch still
/// completes, proving the capture continued.
#[test]
fn deferred_loader_scan_failed_for_live_target_is_loss_not_fatal() {
    let (_fixture, mut engine, _context, mut record, mut session) = armed_seed_route(1);
    record.announced_count = 1;
    apply_ordinary_batch(&mut engine, &mut session, vec![record]).unwrap();
    assert_eq!(engine.pending_loader_scans.len(), 1);
    // The target stays alive (no kill): the forced failure models a live
    // target the scan could not read (transient /proc pressure).
    engine.fail_next_loader_memory_scan = true;
    let truncated_before = engine.discovery_truncated;
    let exit_before = engine.capture_facts().exit_ended_truncations();

    let outcome = apply_ordinary_batch(&mut engine, &mut session, Vec::new())
        .expect("a live target's deferred scan failure must not abort the capture");
    assert!(!outcome.required_complete);
    assert!(engine.pending_loader_scans.is_empty());
    assert!(engine.discovery_truncated > truncated_before);
    assert_eq!(
        engine.capture_facts().exit_ended_truncations(),
        exit_before,
        "a live failure is loss, not exit-only"
    );
    assert_eq!(
        engine
            .counters
            .object_skips
            .iter()
            .filter(|skip| {
                skip.subject == "live loader memory discovery"
                    && skip.reason
                        == "a deferred loader memory scan remained unresolved after its one bounded fallback attempt"
            })
            .count(),
        1,
        "the typed loss gap record (exact subject, reason, and cardinality)"
    );
    // Later work still completes on the live view.
    let outcome = apply_ordinary_batch(&mut engine, &mut session, Vec::new()).unwrap();
    assert!(
        outcome.required_complete,
        "a later batch completes (capture continued)"
    );
}

/// Site 2 (`process_loader_record` RT_ADD settle after exit): the
/// settle passes `ended = exit_proven(view)` (the one decider). A live exit race
/// is the only production trigger (the child exits mid-scan: maps
/// validation passes on the live process, the scan then fails), and
/// no deterministic seam fails a metadata scan on a live process
/// while a dead one fails earlier at maps validation — so this twin
/// performs site 2's exact settle with a genuinely dead child (live
/// pin, no script) and pins the count. The settled helper arm is
/// shared with site 3, which the retirement twin above drives end
/// to end.
#[test]
fn exit_ended_loader_scan_counts_exit_only_on_rt_add_settle_after_exit() {
    let (mut fixture, mut engine, context, mut record, mut session) = armed_seed_route(1);
    record.announced_count = 1;
    apply_ordinary_batch(&mut engine, &mut session, vec![record]).unwrap();
    let key = PendingLoaderScanKey {
        view: ProcessViewId(0),
        context,
    };
    assert!(engine.pending_loader_scans.contains_key(&key));

    fixture.child.kill().unwrap();
    fixture.child.wait().unwrap();
    // Site 2's exact predicate, on the live pin.
    assert!(engine.original_exited(ProcessViewId(0)));

    let before = engine.capture_facts().discovery_losses()[3];
    engine.settle_pending_loader_scan(
        key,
        "a deferred loader memory scan failed during export-hook preparation",
        engine.original_exited(ProcessViewId(0)),
    );

    assert!(engine.pending_loader_scans.is_empty());
    assert_eq!(engine.capture_facts().discovery_losses()[3], before + 1);
    assert_eq!(engine.capture_facts().exit_ended_truncations(), 1);
}
