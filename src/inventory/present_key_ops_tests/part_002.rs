
/// The old-kernel auto-fallback gap folds to one short clause naming
/// the missing counts; the full host summary stays verbose-only.
#[test]
fn concise_gap_summary_folds_old_kernel_counts_gap() {
    let mut presentation =
        key_ops_presentation(ObjectObservations::unavailable(7, "journal_unavailable"));
    presentation.gaps.clear();
    let stored = "call counts unavailable on this host: live capture unavailable: attaching \
        p11scope's probes is not supported on this host (Operation not supported)";
    presentation
        .gaps
        .push(named_gap("native usage feed unavailable", stored));
    let concise = render_snapshot_with_verbosity(&presentation, crate::cli::TextVerbosity::Concise);
    let block = gaps_block(&concise);
    assert_eq!(
        block,
        vec![
            "gaps: 1",
            "  1 x native usage feed unavailable - call counts unavailable on this host (see \
             'p11scope doctor')",
        ],
        "the concise gaps block:\n{concise}"
    );
    assert!(
        block[1].chars().count() <= 100,
        "over 100 chars: {:?}",
        block[1]
    );
    assert!(!concise.contains("Invalid argument"), "{concise}");
    let verbose = render_snapshot_with_verbosity(&presentation, crate::cli::TextVerbosity::Verbose);
    assert!(verbose.contains(stored), "{verbose}");
}

#[test]
fn key_ops_line_manifest_path_refusal_without_single_module_stays_generic() {
    // Manifest-path refusal, zero or several modules: no single
    // provider is nameable, so the line stays generic but still
    // names the check remedy.
    for extra in [false, true] {
        let mut presentation =
            key_ops_presentation(ObjectObservations::unavailable(7, "journal_unavailable"));
        if extra {
            let mut second = presentation.modules[0].clone();
            second.paths = vec!["/opt/vendor/libfoo-pkcs11.so".into()];
            presentation.modules.push(second);
        } else {
            presentation.modules.clear();
        }
        presentation.gaps.push(subset_refused_gap(
            "subset refused (incomplete_provider); provider function tables cannot be verified \
             from the supplied --manifest inputs: check the manifest inputs for per-key rows; \
             broad inventory continues with S1 mechanisms and API results",
        ));
        let snapshot = render_snapshot(&presentation);
        assert_eq!(
            key_ops_line(&snapshot),
            "key operations: provider function tables cannot be verified \
             from the supplied --manifest inputs; check the manifest",
            "extra={extra}: generic but checked:\n{snapshot}"
        );
    }
}

#[test]
fn key_ops_line_requested_but_refused_names_request_not_tracking_off() {
    // The flag was given but the seal refused (subset or journal
    // start): the `key operations unavailable` gap proves tracking was
    // wanted, so the header names the request and the cause, never
    // tracking-off — one wording per state (I1).
    for reason in [
        "subset refused; broad inventory continues with S1 mechanisms and API results",
        "journal-pair-missing: p11scope-journal-btf; broad inventory continues with S1 mechanisms and API results",
    ] {
        let mut presentation =
            key_ops_presentation(ObjectObservations::unavailable(7, "journal_unavailable"));
        presentation.gaps.push(GapView {
            caller: None,
            module: None,
            pid: None,
            subject: "key operations unavailable".into(),
            reason: reason.into(),
            budget: None,
            repeats: 1,
        });
        let snapshot = render_snapshot(&presentation);
        let line = key_ops_line(&snapshot);
        let want = format!(
            "key operations: requested, but per-key tracking did not start ({})",
            reason.split(';').next().unwrap().trim()
        );
        assert_eq!(line, want, "reason={reason:?}:\n{snapshot}");
        assert!(
            !line.contains("tracking is off"),
            "a refused request never reads tracking-off: {line}"
        );
    }
}

#[test]
fn key_ops_line_names_unreadable_kernel_config_with_next_step() {
    // The 0.7.2 container case: the typed refusal's operator text is the
    // gap's first segment, so the header carries the plain cause and the
    // next step on one line.
    let refusal = crate::inventory_semantics::SemanticRefusal::InstanceTracking(
        crate::attach::InstanceHooksCause::KernelConfigUnreadable,
    );
    let mut presentation =
        key_ops_presentation(ObjectObservations::unavailable(7, "journal_unavailable"));
    presentation.gaps.push(GapView {
        caller: None,
        module: None,
        pid: None,
        subject: "key operations unavailable".into(),
        reason: format!(
            "{}; broad inventory continues with S1 mechanisms and API results",
            refusal.plain_reason()
        ),
        budget: None,
        repeats: 1,
    });
    let snapshot = render_snapshot(&presentation);
    assert_eq!(
        key_ops_line(&snapshot),
        "key operations: requested, but per-key tracking did not start (no readable kernel \
         build config proves the kernel was built without LTO, so provider instances cannot \
         be tracked (instance_tracking_unavailable:kernel_config_unreadable), next: make \
         /boot/config-$(uname -r) readable to p11scope (in a container add -v \
         /boot:/boot:ro))",
        "{snapshot}"
    );
}

#[test]
fn key_ops_line_names_a_seal_that_no_provider_stayed_for() {
    // The owner's busy desktop: the header names the plain cause and the
    // next step, and no longer suggests narrowing to --pid or --module.
    let mut presentation =
        key_ops_presentation(ObjectObservations::unavailable(7, "journal_unavailable"));
    presentation.gaps.push(GapView {
        caller: None,
        module: None,
        pid: None,
        subject: "key operations unavailable".into(),
        reason: crate::inventory::unseated_scan_seal_reason(16, 5),
        budget: None,
        repeats: 1,
    });
    let snapshot = render_snapshot(&presentation);
    assert_eq!(
        key_ops_line(&snapshot),
        "key operations: requested, but per-key tracking did not start (no provider stayed \
         loaded for 8 consecutive scans (16 scans ran, longest 5), next: rerun with a longer \
         --duration or pass --manifest <manifest.json> for per-key rows)",
        "{snapshot}"
    );
}

#[test]
fn key_ops_line_populated_counts_primary_once() {
    // The level is shared by all tests: another one may have set it.
    let _level =
        crate::cli::VerbosityTestGuard::set(crate::cli::TextVerbosity::Concise);
    let mut observations = populated(3);
    observations.sessions.push(SessionRow {
        session: 7,
        origin: "opened",
        status: "live",
    });
    observations.objects.push(object_row(11));
    observations
        .key_operations
        .push(key_row("sign", "key", 2, 1, 0, "operations"));
    // The secondary association stands beside the primary's row: its
    // large counts must never leak into the tally (H9 §82).
    observations
        .key_operations
        .push(key_row("sign", SECONDARY_ROLE, 100, 50, 25, "operations"));
    observations
        .unknown_key_operations
        .push(unknown_row("sign", 3, 0, 1, "operations"));
    let presentation = key_ops_presentation(observations);
    let snapshot = render_snapshot(&presentation);
    assert_eq!(
        key_ops_block(&snapshot),
        vec![
            "key operations: 1 key on 1 provider; rev 3 populated; 1 session",
            "  unidentified provider: sign 2 completed, 1 returned an error, 0 active operations",
            "  unknown keys: sign 3 completed, 0 returned errors, 1 active operations",
        ],
        "primary + unknown only, secondary never double-counted:\n{snapshot}"
    );
}

#[test]
fn key_ops_line_stale_shows_reason() {
    // The level is shared by all tests: another one may have set it.
    let _level =
        crate::cli::VerbosityTestGuard::set(crate::cli::TextVerbosity::Concise);
    let mut observations = ObjectObservations::unavailable(9, "bootstrap_unavailable");
    observations.status = ObsStatus::Stale;
    observations.reason = "publication_budget_exhausted";
    let presentation = key_ops_presentation(observations);
    let snapshot = render_snapshot(&presentation);
    assert_eq!(
        key_ops_block(&snapshot),
        vec![
            "key operations: 0 keys on 0 providers; rev 9 stale; 0 sessions",
            "  key publication hit its budget; plain counts are unaffected",
            "  no key operations observed",
        ],
        "stale names its reason:\n{snapshot}"
    );
}

#[test]
fn key_ops_line_lossless_large_values() {
    // The level is shared by all tests: another one may have set it.
    let _level =
        crate::cli::VerbosityTestGuard::set(crate::cli::TextVerbosity::Concise);
    let mut observations = populated(5);
    observations.key_operations.push(key_row(
        "sign",
        "key",
        18_446_744_073_709_551_614,
        0,
        0,
        "operations",
    ));
    observations
        .key_operations
        .push(key_row("verify", "key", u64::MAX, 0, 0, "operations"));
    let presentation = key_ops_presentation(observations);
    let snapshot = render_snapshot(&presentation);
    let block = key_ops_block(&snapshot);
    assert_eq!(
        block,
        vec![
            "key operations: 0 keys on 1 provider; rev 5 populated; 0 sessions",
            "  unidentified provider: sign 18446744073709551614 completed, 0 returned errors, 0 active operations",
            "  unidentified provider: verify 18446744073709551615 completed, 0 returned errors, 0 active operations",
        ],
        "u64 digits render exactly, categories in order:\n{snapshot}"
    );
    // The documented exception to the 100-char cap: exact digits win,
    // so a pathological tally beside a fixed label exceeds it rather
    // than truncating counts.
    assert!(
        block[2].chars().count() > 100,
        "counts stay exact past the cap: {:?}",
        block[2]
    );
}

#[test]
fn key_ops_line_matches_dashboard_tallies() {
    // The level is shared by all tests: another one may have set it.
    let _level =
        crate::cli::VerbosityTestGuard::set(crate::cli::TextVerbosity::Concise);
    let mut observations = populated(11);
    observations.sessions.push(SessionRow {
        session: 7,
        origin: "opened",
        status: "live",
    });
    observations.objects.push(object_row(11));
    observations.objects.push(object_row(12));
    observations
        .key_operations
        .push(key_row("sign", "key", 2, 1, 3, "operations"));
    observations
        .key_operations
        .push(key_row("wrap", "wrapping_key", 4, 0, 1, "operations"));
    observations
        .key_operations
        .push(key_row("wrap", SECONDARY_ROLE, 40, 41, 42, "operations"));
    observations
        .unknown_key_operations
        .push(unknown_row("sign", 5, 6, 7, "operations"));
    let presentation = key_ops_presentation(observations.clone());
    let snapshot = render_snapshot(&presentation);
    let text_tallies = snapshot_tallies(&snapshot);
    let frame_line = dashboard_projection_line(&presentation);
    let frame_tallies = dashboard_tallies(&frame_line);
    assert_eq!(
        text_tallies, frame_tallies,
        "text and dashboard agree per category"
    );
    assert_eq!(
        text_tallies,
        vec![("sign", 7, 7, 10), ("wrap", 4, 0, 1)],
        "primary + unknown only, category order"
    );

    // Negative control: a different projection disagrees.
    let mut other = observations;
    other.key_operations[0].completed = 200;
    let other_presentation = key_ops_presentation(other);
    let other_line = dashboard_projection_line(&other_presentation);
    let other_frame = dashboard_tallies(&other_line);
    assert_ne!(
        text_tallies, other_frame,
        "the comparison is sensitive to the tallies"
    );
}

/// F5: the tally says what happened to the call ("returned an
/// error/errors"), not "failed" (which reads as an observer failure).
/// JSON keys stay `failed`.
#[test]
fn key_ops_tally_says_returned_an_error_not_failed() {
    let mut observations = populated(3);
    observations
        .key_operations
        .push(key_row("sign", "key", 2, 1, 0, "operations"));
    observations
        .key_operations
        .push(key_row("verify", "key", 5, 2, 0, "operations"));
    let presentation = key_ops_presentation(observations);
    let snapshot = render_snapshot(&presentation);
    let block = key_ops_block(&snapshot).join("\n");
    assert!(
        block.contains("1 returned an error"),
        "singular tally missing: {block}"
    );
    assert!(
        block.contains("2 returned errors"),
        "plural tally missing: {block}"
    );
    assert!(
        !block.contains(" failed"),
        "observer-failure wording leaked: {block}"
    );
}

/// F5: the dashboard projection line spells its fields (sessions,
/// keys, per-key rows, unattributed rows, revision, refused), not
/// `sess/obj/krows/urows/rev`.
#[test]
fn dashboard_projection_line_spells_fields() {
    let mut observations = populated(91);
    observations.status = ObsStatus::Populated;
    observations.reason = "none";
    observations.sessions.push(SessionRow {
        session: 7,
        origin: "opened",
        status: "live",
    });
    observations.objects.push(object_row(11));
    observations
        .key_operations
        .push(key_row("sign", "key", 2, 1, 0, "operations"));
    let presentation = key_ops_presentation(observations);
    let mut tail = LogTail::bounded();
    tail.push("p11scope: pass 1: f5");
    let frame = DisplayFrame {
        presentation: std::sync::Arc::new(presentation),
        log: tail.snapshot(),
    };
    let bytes = render_frame(
        &frame,
        Viewport {
            width: 300,
            height: 24,
        },
        &DashboardState::new(),
    );
    let text = String::from_utf8(bytes).expect("frames are valid UTF-8");
    let line = text
        .replace("\x1b[H", "")
        .replace("\x1b[K", "")
        .lines()
        .find(|line| line.contains("rev"))
        .expect("projection line")
        .to_string();
    for plain in [
        "revision",
        "sessions",
        "per-key rows",
        "unattributed rows",
        "refused",
    ] {
        assert!(line.contains(plain), "{plain} missing: {line}");
    }
    for abbrev in ["sess ", "krows", "urows", " rev "] {
        assert!(!line.contains(abbrev), "{abbrev} leaked: {line}");
    }
}

#[test]
fn key_ops_line_carries_no_object_identity() {
    let mut observations = populated(13);
    observations.sessions.push(SessionRow {
        session: 123_456_789,
        origin: "first_observed",
        status: "live",
    });
    let mut row = object_row(987_654_321_098);
    row.label = Some("label-7X-secret");
    row.requested.value_len = MetadataField {
        status: "value",
        scalar: Some(42421),
        curve: None,
        source: None,
        reason: None,
    };
    row.established.ec_params = MetadataField {
        status: "value",
        scalar: None,
        curve: Some("secp384r1"),
        source: Some("query"),
        reason: None,
    };
    observations.objects.push(row);
    let mut key = key_row("sign", "key", 2, 0, 1, "operations");
    key.instance = "instance-9Z-private".to_string();
    key.object = 987_654_321_098;
    observations.key_operations.push(key);
    let presentation = key_ops_presentation(observations.clone());
    let snapshot = render_snapshot(&presentation);
    // The whole concise block carries counts only, never identity — the
    // header and every provider line, not just the header.
    let block = key_ops_block(&snapshot).join("\n");
    for forbidden in [
        "987654321098",
        "123456789",
        "label-7X-secret",
        "42421",
        "secp384r1",
        "instance-9Z-private",
    ] {
        assert!(
            !block.contains(forbidden),
            "text block carries no object identity ({forbidden}): {block}"
        );
    }
    // Positive control: the JSON section still carries every token.
    let document = serde_json::to_string(&object_observations_json(&observations)).unwrap();
    for token in [
        "987654321098",
        "123456789",
        "label-7X-secret",
        "42421",
        "secp384r1",
        "instance-9Z-private",
    ] {
        assert!(
            document.contains(token),
            "JSON keeps the identity token ({token})"
        );
    }
}

fn named_gap(subject: &str, reason: &str) -> GapView {
    GapView {
        caller: None,
        module: None,
        pid: None,
        subject: subject.into(),
        reason: reason.into(),
        budget: None,
        repeats: 1,
    }
}

/// A linked lane with observed semantic calls and no Joint feed or
/// birth refusal names its `bootstrap_unavailable` once; the twins
/// (no calls, a named refusal, any other reason) add nothing.
#[test]
fn silent_bootstrap_unavailable_is_named_once() {
    let silent = ObjectObservations::unavailable(7, "bootstrap_unavailable");
    let gap = silent_bootstrap_gap(&silent, 1, &[named_gap("semantic input refused", "slot")])
        .expect("observed calls with no birth and no refusal are named");
    assert_eq!(gap.subject, "Joint birth unavailable; retained S1");
    assert_eq!(gap.reason, "joint_birth_unoffered");
    assert_eq!(gap.repeats, 1);
    assert!(
        silent_bootstrap_gap(&silent, 0, &[]).is_none(),
        "no observed calls: nothing owed"
    );
    let refused = [named_gap(
        "Joint birth unavailable; retained S1",
        "joint_birth_native_RowUnreadable",
    )];
    assert!(
        silent_bootstrap_gap(&silent, 1, &refused).is_none(),
        "a refusal already names it"
    );
    for reason in [
        "journal_unavailable",
        "proof_refused_fallback",
        "authority_lost",
    ] {
        let other = ObjectObservations::unavailable(7, reason);
        assert!(
            silent_bootstrap_gap(&other, 1, &[]).is_none(),
            "{reason} carries its own cause"
        );
    }
    assert!(silent_bootstrap_gap(&populated(7), 1, &[]).is_none());
}

/// The stream filter's matcher recognizes only the row the producer
/// emits: bare identities plus the synthesized subject and reason. A
/// retained row sharing the reason (or the subject with a real refusal
/// reason) must never match, so a future producer of the same reason
/// string cannot silently change filter behavior.
#[test]
fn synthetic_bootstrap_gap_matcher_rejects_near_misses() {
    use crate::discovery::caller_registry::{BudgetRefusal, CallerId};

    let silent = ObjectObservations::unavailable(7, "bootstrap_unavailable");
    let produced = silent_bootstrap_gap(&silent, 1, &[]).expect("silent bootstrap names its gap");
    assert!(
        is_synthetic_bootstrap_gap(&produced),
        "the producer's row is the row the matcher recognizes"
    );
    let synth = named_gap(
        JOINT_BIRTH_UNAVAILABLE_SUBJECT,
        JOINT_BIRTH_UNOFFERED_REASON,
    );
    assert!(
        is_synthetic_bootstrap_gap(&synth),
        "the bare synthesized row matches"
    );
    let mut with_caller = synth.clone();
    with_caller.caller = Some(CallerId(7));
    assert!(
        !is_synthetic_bootstrap_gap(&with_caller),
        "the same reason with a caller is a retained row"
    );
    let mut with_module = synth.clone();
    with_module.module = Some(ModuleId(9));
    assert!(
        !is_synthetic_bootstrap_gap(&with_module),
        "the same reason with a module is a retained row"
    );
    let mut with_pid = synth.clone();
    with_pid.pid = Some(1234);
    assert!(
        !is_synthetic_bootstrap_gap(&with_pid),
        "the same reason with a pid is a retained row"
    );
    let mut with_budget = synth.clone();
    with_budget.budget = Some(BudgetRefusal {
        resource: "edges",
        limit: 1,
        requested: 2,
    });
    assert!(
        !is_synthetic_bootstrap_gap(&with_budget),
        "the same reason with a budget is a retained row"
    );
    let retained_refusal = named_gap(
        JOINT_BIRTH_UNAVAILABLE_SUBJECT,
        "joint_birth_registration_Capacity",
    );
    assert!(
        !is_synthetic_bootstrap_gap(&retained_refusal),
        "the same subject with a real refusal reason is a retained row"
    );
    let other_subject = named_gap(
        "native usage feed unavailable",
        JOINT_BIRTH_UNOFFERED_REASON,
    );
    assert!(
        !is_synthetic_bootstrap_gap(&other_subject),
        "the same reason under another subject is a retained row"
    );
}

/// A deferred Joint birth already names the silent bootstrap: no
/// synthetic `joint_birth_unoffered` on top. The deferred subject
/// renders the late-start wording with its machine token beside
/// it; the deferred reason renders the deferred-capacity words
/// with its machine token beside it in verbose, never the
/// refusal fallback (a deferral is a counted delay, not a
/// refusal).
#[test]
fn silent_bootstrap_deferred_birth_is_named_once() {
    let silent = ObjectObservations::unavailable(7, "bootstrap_unavailable");
    let deferred = [named_gap(
        JOINT_BIRTH_DEFERRED_SUBJECT,
        "joint_birth_deferred_registration_Capacity",
    )];
    assert!(
        silent_bootstrap_gap(&silent, 1, &deferred).is_none(),
        "a deferred birth already names it"
    );
    let mut presentation =
        key_ops_presentation(ObjectObservations::unavailable(3, "bootstrap_unavailable"));
    presentation.gaps.push(named_gap(
        JOINT_BIRTH_DEFERRED_SUBJECT,
        "joint_birth_deferred_registration_Capacity",
    ));
    let verbose = render_snapshot_with_verbosity(&presentation, crate::cli::TextVerbosity::Verbose);
    assert!(
        verbose.contains(
            "Per-key tracking started late for this process; earlier calls keep plain counts"
        ),
        "{verbose}"
    );
    assert!(
        verbose.contains("(Joint birth deferred; retained S1 until re-offer)"),
        "{verbose}"
    );
    assert!(
        verbose.contains("per-key tracking for this process was deferred (capacity)"),
        "{verbose}"
    );
    assert!(
        verbose.contains("(joint_birth_deferred_registration_Capacity)"),
        "{verbose}"
    );
    assert!(
        !verbose.contains("per-key tracking refused this process"),
        "{verbose}"
    );
    let concise = render_snapshot_with_verbosity(&presentation, crate::cli::TextVerbosity::Concise);
    assert!(
        concise.contains("per-key tracking for this process was deferred (capacity)"),
        "{concise}"
    );
    assert!(
        !concise.contains("joint_birth_deferred_registration_Capacity"),
        "{concise}"
    );
    assert!(
        !concise.contains("per-key tracking refused this process"),
        "{concise}"
    );
    // Every other producible deferred token renders the same deferred
    // words, never the refusal fallback.
    for token in [
        "joint_birth_deferred_resource_capacity",
        "joint_birth_deferred_association_capacity",
        "joint_birth_deferred_registration_Storage",
    ] {
        let mut presentation =
            key_ops_presentation(ObjectObservations::unavailable(3, "bootstrap_unavailable"));
        presentation
            .gaps
            .push(named_gap(JOINT_BIRTH_DEFERRED_SUBJECT, token));
        let verbose =
            render_snapshot_with_verbosity(&presentation, crate::cli::TextVerbosity::Verbose);
        assert!(
            verbose.contains("per-key tracking for this process was deferred (capacity)"),
            "{token}: {verbose}"
        );
        assert!(
            verbose.contains(&format!("({token})")),
            "{token}: {verbose}"
        );
        assert!(
            !verbose.contains("per-key tracking refused this process"),
            "{token}: {verbose}"
        );
    }
}

/// A row that is held is not a full table: the words name what happened.
#[test]
fn a_held_row_is_not_told_as_a_full_table() {
    let calls_first = "calls came before";
    for (subject, token, words) in [
        (
            JOINT_BIRTH_DEFERRED_SUBJECT,
            "joint_birth_deferred_registration_CallsBeforeStart",
            "per-key tracking for this process was deferred (calls came before it could start)",
        ),
        (
            JOINT_BIRTH_DEFERRED_SUBJECT,
            "joint_birth_deferred_registration_RowHeld",
            "per-key tracking for this process was deferred",
        ),
        (
            JOINT_BIRTH_UNAVAILABLE_SUBJECT,
            "joint_birth_registration_CallsBeforeStart",
            "calls came before per-key tracking could start",
        ),
        (
            JOINT_BIRTH_UNAVAILABLE_SUBJECT,
            "joint_birth_registration_RowHeld",
            "per-key tracking registration refused",
        ),
    ] {
        let mut presentation =
            key_ops_presentation(ObjectObservations::unavailable(3, "bootstrap_unavailable"));
        presentation.gaps.push(named_gap(subject, token));
        let text = render_snapshot_with_verbosity(&presentation, crate::cli::TextVerbosity::Concise);
        assert!(text.contains(words), "{token}: {text}");
        assert!(!text.contains("capacity"), "{token}: {text}");
        assert_eq!(text.contains(calls_first), words.contains(calls_first));
    }
}

/// The wiring's twin: a linked capture without any observed semantic
/// call has nothing to name, so its presentation adds no gap.
#[test]
fn presentation_without_semantic_calls_adds_no_bootstrap_gap() {
    let mut harness = Harness::new(RegistryLimits::default_limits()).unwrap();
    harness.stage_scale(&ScaleSpec {
        name: "idle-bootstrap",
        callers: 1,
        modules: 1,
        edges_per_caller: 1,
        endpoints_per_module: 4,
        first_pid: 93_000,
    });
    harness.commit();
    let presentation = Presentation::capture(harness.coordinator(), "workload", 1, 2, 1);
    assert_eq!(
        presentation.object_observations.reason,
        "bootstrap_unavailable"
    );
    assert!(presentation.semantic_edges.is_empty());
    assert!(
        presentation
            .gaps
            .iter()
            .all(|gap| gap.reason != "joint_birth_unoffered")
    );
}

/// The middle twin: one registered instance with zero reduced calls
/// still yields a semantic row, so its silent `bootstrap_unavailable`
/// is named. The gap fires on registration, not on observed calls.
#[test]
fn presentation_with_registered_instance_and_no_calls_names_bootstrap_gap() {
    use crate::attach::capture::NativeDomainId;
    use crate::discovery::caller_registry::ModuleKey;
    use crate::discovery::caller_registry::instance_input as instance;
    use crate::discovery::instances::InstanceId;
    use p11scope_ebpf_common::ImageIdentity;
    let mut harness = Harness::new(RegistryLimits::default_limits()).unwrap();
    harness.stage_scale(&ScaleSpec {
        name: "idle-registered",
        callers: 1,
        modules: 1,
        edges_per_caller: 1,
        endpoints_per_module: 4,
        first_pid: 94_000,
    });
    harness.commit();
    let caller = harness
        .coordinator()
        .adapter()
        .live_id(94_000)
        .expect("live caller");
    let module = ModuleKey::known(crate::discovery::identity::KernelFileIdentity::scripted(8, 1, 100_000), Some("sha000000".into()));
    let domain = NativeDomainId::mint();
    let key = instance::key(
        domain,
        ImageIdentity {
            task_cookie: 1000,
            exec_id: 0,
        },
        InstanceId::from_raw(1),
        module,
    );
    harness
        .coordinator_mut()
        .registry_mut()
        .note_instance(instance::registration(key, caller, 100, None));
    harness.commit();
    let presentation = Presentation::capture(harness.coordinator(), "workload", 1, 2, 1);
    assert_eq!(
        presentation.object_observations.reason,
        "bootstrap_unavailable"
    );
    assert_eq!(presentation.semantic_edges.len(), 1);
    assert!(
        presentation
            .gaps
            .iter()
            .any(|gap| gap.reason == "joint_birth_unoffered"),
        "a registered instance with no calls is still owed a name"
    );
}

/// CLI-1/KEY-2: an unavailable key-operations section names its reason
/// in plain words; verbose pairs the machine reason beside it.
#[test]
fn unavailable_key_operations_name_plain_reason_with_machine_code() {
    for (reason, plain) in [
        (
            "bootstrap_unavailable",
            "per-key tracking never started, so no key can be named yet",
        ),
        (
            "authority_lost",
            "per-key tracking stopped; plain counts are unaffected",
        ),
        (
            "row_budget_exhausted",
            "per-key rows hit their budget; plain counts are unaffected",
        ),
    ] {
        let presentation = key_ops_presentation(ObjectObservations::unavailable(3, reason));
        let concise =
            render_snapshot_with_verbosity(&presentation, crate::cli::TextVerbosity::Concise);
        assert!(
            concise.contains(&format!("key operations: not available - {plain}")),
            "{reason}: {concise}"
        );
        assert!(!concise.contains(reason), "{reason} leaked: {concise}");
        let verbose =
            render_snapshot_with_verbosity(&presentation, crate::cli::TextVerbosity::Verbose);
        assert!(verbose.contains(plain), "{reason}: {verbose}");
        assert!(
            verbose.contains(&format!("(reason: {reason})")),
            "{reason}: {verbose}"
        );
    }
}

/// F3: the unlinked-journal, seal and fallback gaps render in plain
/// words with their machine tokens beside them (verbose); concise
/// must never see the raw `S1` / `joint_*` strings.
#[test]
fn joint_journal_seal_fallback_gaps_render_plain_words_with_machine_tokens() {
    let mut presentation =
        key_ops_presentation(ObjectObservations::unavailable(3, "bootstrap_unavailable"));
    presentation.gaps.push(GapView {
        caller: None,
        module: None,
        pid: None,
        subject: "per-key tracking is off; this capture keeps S1 mechanisms and API results".into(),
        reason: "joint_journal_unavailable".into(),
        budget: None,
        repeats: 1,
    });
    presentation.gaps.push(GapView {
        caller: None,
        module: None,
        pid: None,
        subject: "Joint key operations unavailable; retained S1".into(),
        reason: "joint_seal_h3_loss_history_loss".into(),
        budget: None,
        repeats: 1,
    });
    presentation.gaps.push(GapView {
        caller: None,
        module: None,
        pid: None,
        subject: "Joint key operations unavailable; retained S1".into(),
        reason: "joint_fallback_staging_full".into(),
        budget: None,
        repeats: 1,
    });
    let verbose = render_snapshot_with_verbosity(&presentation, crate::cli::TextVerbosity::Verbose);
    assert!(
        verbose.contains("per-key tracking is off; function and mechanism counts are unaffected"),
        "keeps-S1 subject needs a plain twin: {verbose}"
    );
    assert!(
        verbose.contains("per-key tracking ended early"),
        "joint_seal_* needs a plain twin: {verbose}"
    );
    assert!(
        verbose.contains("per-key tracking fell back to plain counts"),
        "joint_fallback_* needs a plain twin: {verbose}"
    );
    // The machine tokens stay beside the plain words in verbose text.
    assert!(
        verbose.contains("(joint_seal_h3_loss_history_loss)"),
        "{verbose}"
    );
    assert!(
        verbose.contains("(joint_fallback_staging_full)"),
        "{verbose}"
    );
    assert!(
        verbose.contains(
            "(per-key tracking is off; this capture keeps S1 mechanisms and API results)"
        ),
        "{verbose}"
    );
}

/// CLI-1/KEY-3: the Joint birth gap renders in plain words with the
/// machine subject and reason beside it.
#[test]
fn joint_birth_gap_renders_plain_words_with_machine_reason() {
    let mut presentation =
        key_ops_presentation(ObjectObservations::unavailable(3, "bootstrap_unavailable"));
    presentation.gaps.push(GapView {
        caller: None,
        module: None,
        pid: None,
        subject: "Joint key operations unavailable; retained S1".into(),
        reason: "joint_birth_unoffered".into(),
        budget: None,
        repeats: 1,
    });
    presentation.gaps.push(GapView {
        caller: None,
        module: None,
        pid: None,
        subject: JOINT_BIRTH_UNAVAILABLE_SUBJECT.into(),
        reason: "joint_birth_unoffered".into(),
        budget: None,
        repeats: 1,
    });
    let verbose = render_snapshot_with_verbosity(&presentation, crate::cli::TextVerbosity::Verbose);
    assert!(
        verbose.contains("Per-key tracking did not start for this process"),
        "{verbose}"
    );
    assert!(
        verbose.contains("no key session was offered to track"),
        "{verbose}"
    );
    assert!(verbose.contains("(joint_birth_unoffered)"), "{verbose}");
    assert!(
        verbose.contains("(Joint key operations unavailable; retained S1)"),
        "{verbose}"
    );
    assert!(
        verbose.contains("(Joint birth unavailable; retained S1)"),
        "{verbose}"
    );
}
