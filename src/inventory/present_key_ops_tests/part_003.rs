
/// A refused image stays S1 with a truthful plain reason: its calls
/// shed (or its records proved unusable) before tracking could cover
/// them, so per-key tracking cannot start from its first call. The
/// old "image changed" wording blamed an exec that never happened.
#[test]
fn joint_refused_image_gap_names_untracked_prefix_not_an_image_change() {
    let mut presentation =
        key_ops_presentation(ObjectObservations::unavailable(3, "bootstrap_unavailable"));
    for reason in ["joint_image_refused", "joint_birth_claim_ImageTainted"] {
        presentation.gaps.push(GapView {
            caller: None,
            module: None,
            pid: None,
            subject: JOINT_BIRTH_UNAVAILABLE_SUBJECT.into(),
            reason: reason.into(),
            budget: None,
            repeats: 1,
        });
    }
    let concise = render_snapshot_with_verbosity(&presentation, crate::cli::TextVerbosity::Concise);
    assert!(
        concise.contains("process was not tracked from its first call"),
        "{concise}"
    );
    assert!(
        !concise.contains("process image changed before tracking could start"),
        "stale exec-blaming text leaked: {concise}"
    );
    assert!(
        !concise.contains("joint_image_refused")
            && !concise.contains("joint_birth_claim_ImageTainted"),
        "machine reasons leaked to concise: {concise}"
    );
    let verbose = render_snapshot_with_verbosity(&presentation, crate::cli::TextVerbosity::Verbose);
    assert!(
        verbose.contains("process was not tracked from its first call"),
        "{verbose}"
    );
    assert!(verbose.contains("(joint_image_refused)"), "{verbose}");
    assert!(
        verbose.contains("(joint_birth_claim_ImageTainted)"),
        "{verbose}"
    );
}

/// Item 14: when --key-operations was requested but per-key tracking did
/// not start, the line names the request and the cause; without the
/// request at all it says it was not recorded and names the option.
#[test]
fn key_ops_line_requested_but_not_started_names_cause() {
    let mut presentation =
        key_ops_presentation(ObjectObservations::unavailable(7, "journal_unavailable"));
    presentation.gaps.push(GapView {
        caller: None,
        module: None,
        pid: None,
        subject: "key operations unavailable".into(),
        reason:
            "test journal refused; broad inventory continues with S1 mechanisms and API results"
                .into(),
        budget: None,
        repeats: 1,
    });
    let snapshot =
        render_snapshot_with_verbosity(&presentation, crate::cli::TextVerbosity::Concise);
    assert!(
        key_ops_line(&snapshot)
            .starts_with("key operations: requested, but per-key tracking did not start"),
        "{snapshot}"
    );
    assert!(
        !key_ops_line(&snapshot).contains("not reported"),
        "{snapshot}"
    );
    let verbose = render_snapshot_with_verbosity(&presentation, crate::cli::TextVerbosity::Verbose);
    assert!(
        key_ops_line(&verbose)
            .starts_with("key operations: requested, but per-key tracking did not start"),
        "{verbose}"
    );
    let plain = key_ops_presentation(ObjectObservations::unavailable(7, "journal_unavailable"));
    assert_eq!(
        key_ops_line(&render_snapshot(&plain)),
        "key operations: not recorded; add --key-operations",
    );
}

/// I7: overlay-witness gap reasons render in plain words in text
/// (concise folds, verbose pairs the machine token beside them);
/// JSON keeps the stored reasons unchanged.
#[test]
fn overlay_witness_gap_reasons_render_plain_words_with_machine_tokens() {
    let cases = [
        (
            "original_file_unproven: the kernel witness proved another file",
            "mapping is another file, not the held file",
        ),
        (
            "original_file_unproven: witness query budget exhausted",
            "kernel proof budget exhausted",
        ),
        (
            "original_file_unproven: kernel witness unavailable",
            "kernel proof unavailable",
        ),
        (
            "original_file_unproven: kernel witness unavailable: \
             this pass has asked its share; the next pass goes on",
            "kernel proof unavailable",
        ),
        (
            "original_file_unproven: witness anchor binding failed",
            "kernel proof anchor failed",
        ),
    ];
    // Concise: one gap at a time (no folding), plain only.
    for (reason, plain) in cases {
        let mut presentation =
            key_ops_presentation(ObjectObservations::unavailable(3, "bootstrap_unavailable"));
        presentation.gaps.clear();
        presentation
            .gaps
            .push(named_gap("/provider/lib.so", reason));
        let concise =
            render_snapshot_with_verbosity(&presentation, crate::cli::TextVerbosity::Concise);
        let block = gaps_block(&concise);
        assert_eq!(block.len(), 2, "header plus one group line: {concise}");
        assert!(block[1].contains(plain), "{reason}: {concise}");
        assert!(
            !concise.contains("original_file_unproven"),
            "{reason}: {concise}"
        );
        assert!(!concise.contains("kernel witness"), "{reason}: {concise}");
    }
    // Verbose: every gap line pairs plain words with the machine token.
    let mut presentation =
        key_ops_presentation(ObjectObservations::unavailable(3, "bootstrap_unavailable"));
    presentation.gaps.clear();
    for (reason, _) in cases {
        presentation
            .gaps
            .push(named_gap("/provider/lib.so", reason));
    }
    let verbose = render_snapshot_with_verbosity(&presentation, crate::cli::TextVerbosity::Verbose);
    for (reason, plain) in cases {
        assert!(verbose.contains(plain), "{reason}: {verbose}");
        assert!(
            verbose.contains(&format!("({reason})")),
            "{reason}: {verbose}"
        );
    }
    // JSON keeps the stored machine reasons.
    let document = crate::inventory::render_json_from_presentation(&presentation);
    let stored: Vec<&str> = document["gaps"]
        .as_array()
        .expect("gaps array")
        .iter()
        .map(|gap| gap["reason"].as_str().expect("reason"))
        .collect();
    for (reason, _) in cases {
        assert!(stored.contains(&reason), "{reason} missing: {stored:?}");
    }
}

/// The key-operations block: the header plus every indented detail line
/// that follows it, stopping at the next flush-left line.
fn key_ops_block(snapshot: &str) -> Vec<&str> {
    let lines: Vec<&str> = snapshot.lines().collect();
    let start = lines
        .iter()
        .position(|line| line.starts_with("key operations:"))
        .expect("key operations header");
    let mut block = vec![lines[start]];
    for line in &lines[start + 1..] {
        if line.starts_with(' ') {
            block.push(line);
        } else {
            break;
        }
    }
    block
}

/// The concise gaps block: the `gaps: N` header plus every indented
/// group line that follows it.
fn gaps_block(snapshot: &str) -> Vec<&str> {
    let lines: Vec<&str> = snapshot.lines().collect();
    let start = lines
        .iter()
        .position(|line| line.starts_with("gaps:"))
        .expect("gaps header");
    let mut block = vec![lines[start]];
    for line in &lines[start + 1..] {
        if line.starts_with(' ') {
            block.push(line);
        } else {
            break;
        }
    }
    block
}

/// Readable key operations: four keys over two providers render one
/// header line plus one line per provider, every line at most 100
/// chars, with no machine instance labels in concise text. The JSON
/// section keeps every per-key row.
#[test]
fn key_operations_line_wraps_per_provider() {
    let presentation = two_provider_presentation();
    // Calls at both providers, one row each way.
    assert!(
        crate::inventory_present::key_operations_sentence(
            &presentation,
            &presentation.object_observations
        )
        .is_some()
    );
    let concise = render_snapshot_with_verbosity(&presentation, crate::cli::TextVerbosity::Concise);
    let block = key_ops_block(&concise);
    assert_eq!(
        block,
        vec![
            "key operations: 4 keys on 2 providers; rev 3 populated; 2 sessions",
            "  Counted at each provider; an operation passed on between providers appears at each of them.",
            "  /opt/vendor/libfoo-pkcs11.so: decrypt 5 completed, 2 returned errors, 0 active operations",
            "  /usr/lib/x86_64-linux-gnu/softhsm/l...: sign 5 completed, 1 returned an error, 1 active operations",
        ],
        "header plus one line per provider:\n{concise}"
    );
    for line in &block {
        assert!(
            line.chars().count() <= 100,
            "over 100 chars: {line:?}:\n{concise}"
        );
    }
    assert!(!concise.contains("(i0)"), "{concise}");
    assert!(!concise.contains("(i1)"), "{concise}");
    // Positive control: the JSON section still carries every per-key row.
    let document =
        serde_json::to_value(object_observations_json(&presentation.object_observations)).unwrap();
    assert_eq!(
        document
            .get("key_operations")
            .and_then(serde_json::Value::as_array)
            .map(Vec::len),
        Some(4),
        "JSON keeps all four rows"
    );
}

/// The dashboard key line says operations count at each provider when
/// calls were seen at two, and says nothing about it at one.
#[test]
fn dashboard_key_line_marks_counting_at_each_provider() {
    let mut presentation = two_provider_presentation();
    let line = dashboard_projection_line(&presentation);
    assert!(line.contains(" | counted at each provider | "), "{line}");
    presentation.edges.truncate(1);
    let line = dashboard_projection_line(&presentation);
    assert!(!line.contains("counted at each provider"), "{line}");
    let concise = render_snapshot_with_verbosity(&presentation, crate::cli::TextVerbosity::Concise);
    assert!(
        !concise.contains(crate::provider_sum::PASSED_ON_OPERATIONS),
        "{concise}"
    );
}

/// Verbose keeps the machine instance labels beside the provider names.
#[test]
fn key_ops_verbose_provider_lines_keep_instance_labels() {
    let presentation = two_provider_presentation();
    let verbose = render_snapshot_with_verbosity(&presentation, crate::cli::TextVerbosity::Verbose);
    let block = key_ops_block(&verbose);
    assert_eq!(
        block,
        vec![
            "key operations: 4 keys on 2 providers; rev 3 populated; 2 sessions",
            "  Counted at each provider; an operation passed on between providers appears at each of them.",
            "  /opt/vendor/libfoo-pkcs11.so: decrypt 5 completed, 2 returned errors, 0 active operations (i1)",
            "  /usr/lib/x86_64-linux-gnu/soft...: sign 5 completed, 1 returned an error, 1 active operations (i0)",
        ],
        "verbose keeps instance labels in parentheses:\n{verbose}"
    );
    for line in &block {
        assert!(
            line.chars().count() <= 100,
            "over 100 chars: {line:?}:\n{verbose}"
        );
    }
}

/// Rows whose instance resolves to no provider read under a fixed
/// label in concise text (never the raw instance string); verbose
/// names the instance in parentheses.
#[test]
fn key_ops_unresolved_instance_reads_unidentified_provider() {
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
    let mut presentation = key_ops_presentation(observations);
    presentation.key_sizes_requested = true;
    let concise = render_snapshot_with_verbosity(&presentation, crate::cli::TextVerbosity::Concise);
    let block = key_ops_block(&concise);
    assert_eq!(
        block,
        vec![
            "key operations: 1 key on 1 provider; rev 3 populated; 1 session",
            "  unidentified provider: sign 2 completed, 1 returned an error, 0 active operations",
        ],
        "unresolved instances read as unidentified:\n{concise}"
    );
    assert!(
        !block.iter().any(|line| line.contains("test-instance")),
        "raw instance label leaked:\n{concise}"
    );
    let verbose = render_snapshot_with_verbosity(&presentation, crate::cli::TextVerbosity::Verbose);
    let block = key_ops_block(&verbose);
    assert_eq!(
        block[1],
        "  unidentified provider: sign 2 completed, 1 returned an error, 0 active operations \
         (test-instance)",
        "verbose names the instance:\n{verbose}"
    );
}

/// A key row whose instance folded out of `instances[]` still groups
/// under its provider through the departed aggregate's
/// folded-instance map: the folded twin renders exactly like the
/// alive control, never as unidentified.
#[test]
fn key_ops_folded_instance_resolves_its_provider() {
    use crate::discovery::caller_registry::DepartedUse;
    let mut observations = populated(3);
    observations.sessions.push(SessionRow {
        session: 7,
        origin: "opened",
        status: "live",
    });
    observations.objects.push(object_row(11));
    observations
        .key_operations
        .push(key_row_on("i9", 11, "sign", 2, 1, 0));
    let mut live = key_ops_presentation(observations.clone());
    live.key_sizes_requested = true;
    let module = live.modules[0].id;
    let caller = live.callers[0].id;
    live.instances.clear();
    live.instances.push(InstanceView {
        id: RegistryInstanceId::from_raw(9),
        caller,
        module,
        state: InstanceLifecycle::Observed,
        reason: None,
        first_seen_ns: 100,
        last_seen_ns: 200,
    });
    let mut folded = key_ops_presentation(observations);
    folded.key_sizes_requested = true;
    folded.instances.clear();
    let folded_caller = folded.callers[0].id;
    folded.modules[0].departed_use = Some(DepartedUse {
        folded_instances: std::collections::BTreeMap::from([(
            RegistryInstanceId::from_raw(9),
            folded_caller,
        )]),
        ..DepartedUse::default()
    });
    for verbosity in [
        crate::cli::TextVerbosity::Concise,
        crate::cli::TextVerbosity::Verbose,
    ] {
        let live_text = render_snapshot_with_verbosity(&live, verbosity);
        let folded_text = render_snapshot_with_verbosity(&folded, verbosity);
        let live_block = key_ops_block(&live_text);
        let folded_block = key_ops_block(&folded_text);
        assert_eq!(
            folded_block, live_block,
            "folded renders exactly like live ({verbosity:?})"
        );
        assert!(
            !folded_block[1].contains("unidentified"),
            "the folded row keeps its provider ({verbosity:?}):\n{}",
            folded_block.join("\n")
        );
    }
}

/// A module with folded instances past the bound names the dropped
/// count on its verbose `departed use:` tail, beside the identities
/// and mechanisms tails. (Per-module detail is verbose-only by
/// position; concise returns above it.)
#[test]
fn departed_tail_names_folded_instances_past_the_bound() {
    use crate::discovery::caller_registry::DepartedUse;
    let mut presentation = key_ops_presentation(populated(3));
    presentation.modules[0].departed_use = Some(DepartedUse {
        callers: 2,
        edges: 3,
        entries: 5,
        folded_instances_dropped: 7,
        ..DepartedUse::default()
    });
    let text = render_snapshot_with_verbosity(&presentation, crate::cli::TextVerbosity::Verbose);
    assert!(
        text.contains("(+7 instances past the bound)"),
        "the tail names the dropped instances:\n{text}"
    );
}

/// Verbose instance labels are projection strings: controls escape
/// like every other snapshot field, so one row can never forge a
/// second output line.
#[test]
fn key_ops_verbose_instance_labels_escape_controls() {
    let mut observations = populated(3);
    observations
        .key_operations
        .push(key_row_on("i0\nX", 11, "sign", 2, 0, 0));
    let mut presentation = key_ops_presentation(observations);
    presentation.key_sizes_requested = true;
    let verbose = render_snapshot_with_verbosity(&presentation, crate::cli::TextVerbosity::Verbose);
    let block = key_ops_block(&verbose);
    assert_eq!(block.len(), 2, "header plus one provider line:\n{verbose}");
    assert!(
        block[1].contains("(i0\\nX)"),
        "the label escapes: {:?}",
        block[1]
    );
}

/// CLI-1: a provider group with hundreds of instances keeps its
/// verbose line within 100 chars — the instance-label suffix
/// truncates with a mark instead of growing unbounded, while the
/// tally stays exact. Both group shapes (identified and
/// unidentified) bound the suffix; concise stays suffix-free.
#[test]
fn key_ops_verbose_many_instances_stay_within_100_chars() {
    fn observations_with_instances(instances: &[String]) -> ObjectObservations {
        let mut observations = populated(3);
        observations.sessions.push(SessionRow {
            session: 7,
            origin: "opened",
            status: "live",
        });
        observations.objects.push(object_row(11));
        for instance in instances {
            observations
                .key_operations
                .push(key_row_on(instance, 11, "sign", 1, 0, 0));
        }
        observations
    }
    // Unidentified: no fixture instance resolves, so every row shares
    // the one fixed-label group and all labels land on one line.
    let labels: Vec<String> = (0..300).map(|i| format!("instance-{i:03}")).collect();
    let mut presentation = key_ops_presentation(observations_with_instances(&labels));
    presentation.key_sizes_requested = true;
    presentation.instances.clear();
    let verbose = render_snapshot_with_verbosity(&presentation, crate::cli::TextVerbosity::Verbose);
    let block = key_ops_block(&verbose);
    assert_eq!(block.len(), 2, "header plus one provider line:\n{verbose}");
    assert!(
        block[1].chars().count() <= 100,
        "over 100 chars: {:?}:\n{verbose}",
        block[1]
    );
    assert!(
        block[1].contains("..."),
        "truncation is marked: {:?}",
        block[1]
    );
    assert!(
        block[1].starts_with(
            "  unidentified provider: sign 300 completed, 0 returned errors, 0 active operations ("
        ),
        "the tally stays exact: {:?}",
        block[1]
    );
    let concise = render_snapshot_with_verbosity(&presentation, crate::cli::TextVerbosity::Concise);
    let block = key_ops_block(&concise);
    assert!(
        !block[1].contains("instance-"),
        "raw instance label leaked:\n{concise}"
    );
    // Identified: every label resolves to the one harness module, so
    // the provider-named group carries all 300 labels.
    let labels: Vec<String> = (0..300).map(|i| format!("i{i}")).collect();
    let mut presentation = key_ops_presentation(observations_with_instances(&labels));
    presentation.key_sizes_requested = true;
    let module = presentation.modules[0].id;
    let caller = presentation.callers[0].id;
    presentation.instances.clear();
    for (raw, label) in labels.iter().enumerate() {
        assert_eq!(
            RegistryInstanceId::from_raw(raw as u32).label(),
            *label,
            "fixture rows resolve to the harness module"
        );
        presentation.instances.push(InstanceView {
            id: RegistryInstanceId::from_raw(raw as u32),
            caller,
            module,
            state: InstanceLifecycle::Observed,
            reason: None,
            first_seen_ns: 100,
            last_seen_ns: 200,
        });
    }
    let verbose = render_snapshot_with_verbosity(&presentation, crate::cli::TextVerbosity::Verbose);
    let block = key_ops_block(&verbose);
    assert_eq!(block.len(), 2, "header plus one provider line:\n{verbose}");
    assert!(
        block[1].chars().count() <= 100,
        "over 100 chars: {:?}:\n{verbose}",
        block[1]
    );
    assert!(
        block[1].contains("..."),
        "truncation is marked: {:?}",
        block[1]
    );
}

/// A long provider file name together with hundreds of instance
/// labels still fits the verbose line within 100 chars: the name
/// and the suffix shrink cooperatively, both marked, while the
/// tally stays exact and the suffix keeps its closing paren.
#[test]
fn key_ops_verbose_long_name_many_instances_stay_within_100_chars() {
    let labels: Vec<String> = (0..300).map(|i| format!("i{i}")).collect();
    let mut observations = populated(3);
    observations.sessions.push(SessionRow {
        session: 7,
        origin: "opened",
        status: "live",
    });
    observations.objects.push(object_row(11));
    for instance in &labels {
        observations
            .key_operations
            .push(key_row_on(instance, 11, "sign", 1, 0, 0));
    }
    let mut presentation = key_ops_presentation(observations);
    presentation.key_sizes_requested = true;
    let basename = format!("lib{}.so", "p".repeat(194));
    assert_eq!(basename.chars().count(), 200);
    presentation.modules[0].paths = vec![format!("/opt/vendor/{basename}")];
    let module = presentation.modules[0].id;
    let caller = presentation.callers[0].id;
    presentation.instances.clear();
    for (raw, label) in labels.iter().enumerate() {
        assert_eq!(
            RegistryInstanceId::from_raw(raw as u32).label(),
            *label,
            "fixture rows resolve to the harness module"
        );
        presentation.instances.push(InstanceView {
            id: RegistryInstanceId::from_raw(raw as u32),
            caller,
            module,
            state: InstanceLifecycle::Observed,
            reason: None,
            first_seen_ns: 100,
            last_seen_ns: 200,
        });
    }
    let verbose = render_snapshot_with_verbosity(&presentation, crate::cli::TextVerbosity::Verbose);
    let block = key_ops_block(&verbose);
    assert_eq!(block.len(), 2, "header plus one provider line:\n{verbose}");
    let tally = "sign 300 completed, 0 returned errors, 0 active operations";
    assert!(
        block[1].contains(tally),
        "the tally stays exact: {:?}",
        block[1].chars().take(160).collect::<String>()
    );
    assert!(
        block[1].chars().count() <= 100,
        "over 100 chars ({}): {:?}:\n{verbose}",
        block[1].chars().count(),
        block[1].chars().take(160).collect::<String>()
    );
    assert!(
        block[1].contains("..."),
        "truncation is marked: {:?}",
        block[1].chars().take(160).collect::<String>()
    );
    assert!(
        block[1].starts_with("  /opt/vendor/lib"),
        "the provider name stays first: {:?}",
        block[1].chars().take(160).collect::<String>()
    );
    assert!(
        block[1].ends_with(')'),
        "the suffix keeps its closing paren: {:?}",
        block[1].chars().take(160).collect::<String>()
    );
}

/// Capture-wide unknown-key rows (no instance) read on their own
/// `unknown keys` lines, never merged into a provider's tallies.
#[test]
fn key_ops_unknown_bucket_reads_unknown_keys_lines() {
    let mut observations = populated(3);
    observations.sessions.push(SessionRow {
        session: 7,
        origin: "opened",
        status: "live",
    });
    observations.objects.push(object_row(11));
    observations
        .unknown_key_operations
        .push(unknown_row("sign", 3, 0, 1, "operations"));
    let mut presentation = key_ops_presentation(observations);
    presentation.key_sizes_requested = true;
    let concise = render_snapshot_with_verbosity(&presentation, crate::cli::TextVerbosity::Concise);
    let block = key_ops_block(&concise);
    assert_eq!(
        block,
        vec![
            "key operations: 1 key on 0 providers; rev 3 populated; 1 session",
            "  unknown keys: sign 3 completed, 0 returned errors, 1 active operations",
        ],
        "unknown rows stay separate:\n{concise}"
    );
    let verbose = render_snapshot_with_verbosity(&presentation, crate::cli::TextVerbosity::Verbose);
    let block = key_ops_block(&verbose);
    assert_eq!(
        block[1],
        "  unknown keys: sign 3 completed, 0 returned errors, 1 active operations (unbound)",
        "verbose names the machine reason:\n{verbose}"
    );
}

/// A same-thread nested row (e.g. the NSS self-test shape) tallies
/// under `unknown keys`: concise counts it, verbose names the
/// `same_thread_nested` reason (controller ruling v080-nss-ec-double
/// R2, renamed neutral in R3: the issuer is never proven).
#[test]
fn key_ops_same_thread_nested_row_names_its_reason() {
    let mut observations = populated(3);
    observations.sessions.push(SessionRow {
        session: 7,
        origin: "opened",
        status: "live",
    });
    observations.objects.push(object_row(11));
    observations.unknown_key_operations.push(UnknownAggRow {
        category: "sign",
        reason: crate::semantics_key_use::SAME_THREAD_NESTED_REASON,
        unit: "operations",
        completed: 1,
        failed: 0,
        cancelled: 0,
        unknown: 0,
        active: 0,
        mechanisms: Vec::new(),
    });
    let mut presentation = key_ops_presentation(observations);
    presentation.key_sizes_requested = true;
    let concise = render_snapshot_with_verbosity(&presentation, crate::cli::TextVerbosity::Concise);
    let block = key_ops_block(&concise);
    assert_eq!(
        block,
        vec![
            "key operations: 1 key on 0 providers; rev 3 populated; 1 session",
            "  unknown keys: sign 1 completed, 0 returned errors, 0 active operations",
        ],
        "concise counts the nested row:\n{concise}"
    );
    let verbose = render_snapshot_with_verbosity(&presentation, crate::cli::TextVerbosity::Verbose);
    let block = key_ops_block(&verbose);
    assert_eq!(
        block[1],
        "  unknown keys: sign 1 completed, 0 returned errors, 0 active operations (same_thread_nested)",
        "verbose names the machine reason:\n{verbose}"
    );
}

/// A very long provider file name truncates to keep the provider line
/// at most 100 chars; the tally itself is never truncated.
#[test]
fn key_ops_long_provider_name_truncates_line_to_100_chars() {
    let mut observations = populated(3);
    observations
        .key_operations
        .push(key_row_on("i0", 11, "sign", 2, 1, 0));
    let mut presentation = key_ops_presentation(observations);
    let basename = format!("lib{}.so", "p".repeat(110));
    presentation.modules[0].paths = vec![format!("/opt/vendor/{basename}")];
    let caller = presentation.callers[0].id;
    let module = presentation.modules[0].id;
    presentation.instances.clear();
    presentation.instances.push(InstanceView {
        id: RegistryInstanceId::from_raw(0),
        caller,
        module,
        state: InstanceLifecycle::Observed,
        reason: None,
        first_seen_ns: 100,
        last_seen_ns: 200,
    });
    let concise = render_snapshot_with_verbosity(&presentation, crate::cli::TextVerbosity::Concise);
    let block = key_ops_block(&concise);
    assert_eq!(block.len(), 2, "header plus one provider line:\n{concise}");
    let tally = "sign 2 completed, 1 returned an error, 0 active operations";
    assert!(
        block[1].ends_with(tally),
        "the tally stays exact: {:?}",
        block[1]
    );
    assert!(
        block[1].chars().count() <= 100,
        "over 100 chars: {:?}",
        block[1]
    );
    assert!(
        block[1].contains("..."),
        "truncation is marked: {:?}",
        block[1]
    );
    assert!(block[1].starts_with("  /opt/vendor/lib"), "{:?}", block[1]);
}

/// A non-`none` publication reason reads on its own indented line so
/// the header stays short; verbose pairs it with the machine reason.
#[test]
fn key_ops_stale_reason_reads_on_own_line() {
    let mut observations = ObjectObservations::unavailable(9, "bootstrap_unavailable");
    observations.status = ObsStatus::Stale;
    observations.reason = "publication_budget_exhausted";
    let presentation = key_ops_presentation(observations);
    let concise = render_snapshot_with_verbosity(&presentation, crate::cli::TextVerbosity::Concise);
    let block = key_ops_block(&concise);
    assert_eq!(
        block,
        vec![
            "key operations: 0 keys on 0 providers; rev 9 stale; 0 sessions",
            "  key publication hit its budget; plain counts are unaffected",
            "  no key operations observed",
        ],
        "stale names its reason on its own line:\n{concise}"
    );
    for line in &block {
        assert!(
            line.chars().count() <= 100,
            "over 100 chars: {line:?}:\n{concise}"
        );
    }
    let verbose = render_snapshot_with_verbosity(&presentation, crate::cli::TextVerbosity::Verbose);
    let block = key_ops_block(&verbose);
    assert_eq!(
        block[1],
        "  key publication hit its budget; plain counts are unaffected \
         (reason: publication_budget_exhausted)",
        "verbose pairs the machine reason:\n{verbose}"
    );
}

/// Readable gaps: three gap reasons render `gaps: 3` plus one indented
/// line each, every line at most 100 chars, in plain words; verbose
/// keeps the machine tokens in parentheses.
#[test]
fn gaps_line_lists_one_reason_per_line() {
    let mut presentation =
        key_ops_presentation(ObjectObservations::unavailable(7, "journal_unavailable"));
    presentation.gaps.clear();
    presentation.gaps.push(named_gap("scope-a", "reason-a"));
    presentation.gaps.push(named_gap("scope-b", "reason-b"));
    presentation
        .gaps
        .push(named_gap("key row", "foreign_or_unproven_caller"));
    let concise = render_snapshot_with_verbosity(&presentation, crate::cli::TextVerbosity::Concise);
    let block = gaps_block(&concise);
    assert_eq!(
        block,
        vec![
            "gaps: 3",
            "  1 x key row - caller not confirmed",
            "  1 x scope-a - reason-a",
            "  1 x scope-b - reason-b",
        ],
        "one indented line per reason:\n{concise}"
    );
    for line in &block {
        assert!(
            line.chars().count() <= 100,
            "over 100 chars: {line:?}:\n{concise}"
        );
    }
    assert!(
        !block
            .iter()
            .any(|line| line.contains("--json has every item")),
        "no collapsed suffix remains: {block:?}"
    );
    let verbose = render_snapshot_with_verbosity(&presentation, crate::cli::TextVerbosity::Verbose);
    assert!(
        verbose.contains("(foreign_or_unproven_caller)"),
        "verbose keeps the machine reason:\n{verbose}"
    );
}

/// The gaps block lists every group while the group count stays
/// within the fold boundary (twenty; beyond that the block folds,
/// pinned by `gaps_block_folds_beyond_twenty_groups`).
#[test]
fn gaps_block_lists_small_groups_without_fold() {
    let mut presentation =
        key_ops_presentation(ObjectObservations::unavailable(7, "journal_unavailable"));
    presentation.gaps.clear();
    for (subject, reason) in [
        ("scope-a", "reason-a"),
        ("scope-b", "reason-b"),
        ("scope-c", "reason-c"),
        ("scope-d", "reason-d"),
    ] {
        presentation.gaps.push(named_gap(subject, reason));
    }
    let concise = render_snapshot_with_verbosity(&presentation, crate::cli::TextVerbosity::Concise);
    let block = gaps_block(&concise);
    assert_eq!(block.len(), 5, "header plus four group lines: {block:?}");
    assert_eq!(block[0], "gaps: 4");
    assert!(
        !block.iter().any(|line| line.contains("more")),
        "nothing folds: {block:?}"
    );
}

/// A scope gap that explains missing counts reads first in the
/// concise gaps block, ahead of frequent per-object groups: a single
/// `stopped before attach` row must not sink under hundreds of
/// per-object rows or fold out of the block.
#[test]
fn gaps_block_lists_scope_gaps_before_frequent_object_gaps() {
    let mut presentation =
        key_ops_presentation(ObjectObservations::unavailable(7, "journal_unavailable"));
    presentation.gaps.clear();
    presentation.gaps.push(named_gap(
        "stopped before attach",
        "the completed collection applied scan-only",
    ));
    for index in 0..25 {
        let mut object_gap = named_gap(&format!("object-{index:02}"), "reason-x");
        object_gap.pid = Some(1000 + index);
        presentation.gaps.push(object_gap.clone());
        presentation.gaps.push(object_gap);
    }
    let concise = render_snapshot_with_verbosity(&presentation, crate::cli::TextVerbosity::Concise);
    let block = gaps_block(&concise);
    assert_eq!(block[0], "gaps: 51");
    assert!(
        block[1].contains("stopped before attach"),
        "the scope gap reads first: {block:?}"
    );
}

/// A `stopped before attach` gap explains missing counts, so it
/// ranks above pid-less per-object groups (attach-set refusals,
/// catalog skips): with twenty-five refusal groups it still reads
/// first, never folds out of the block.
#[test]
fn gaps_block_ranks_stopped_before_attach_above_pidless_refusals() {
    let mut presentation =
        key_ops_presentation(ObjectObservations::unavailable(7, "journal_unavailable"));
    presentation.gaps.clear();
    presentation.gaps.push(named_gap(
        "stopped before attach",
        "the completed collection applied scan-only",
    ));
    for index in 0..25 {
        presentation.gaps.push(named_gap(
            "inventory attach set refused module",
            &format!("fixture refusal {index:02}"),
        ));
    }
    let concise = render_snapshot_with_verbosity(&presentation, crate::cli::TextVerbosity::Concise);
    let block = gaps_block(&concise);
    assert_eq!(block[0], "gaps: 26");
    assert!(
        block[1].contains("stopped before attach"),
        "the count-explaining gap reads first: {block:?}"
    );
}

/// The stopped-before-attach gap keeps its counts clause in full:
/// "counts not attached" survives the 100-char cap and the internal
/// `pass-0` term stays out of the concise line, while verbose keeps
/// the stored reason beside the plain words.
#[test]
fn concise_gap_line_keeps_counts_clause_for_stopped_before_attach() {
    let mut presentation =
        key_ops_presentation(ObjectObservations::unavailable(7, "journal_unavailable"));
    presentation.gaps.clear();
    presentation.gaps.push(named_gap(
        "stopped before attach",
        "operator stop during pass-0 collection (5.21s elapsed); the completed collection applied scan-only: modules and callers shown, counts not attached",
    ));
    let concise = render_snapshot_with_verbosity(&presentation, crate::cli::TextVerbosity::Concise);
    let block = gaps_block(&concise);
    assert_eq!(block.len(), 2);
    assert!(block[1].contains("counts not attached"), "{block:?}");
    assert!(!block[1].contains("pass-0"), "{block:?}");
    let verbose = render_snapshot_with_verbosity(&presentation, crate::cli::TextVerbosity::Verbose);
    assert!(
        verbose.contains("operator stop during pass-0 collection"),
        "{verbose}"
    );
}
