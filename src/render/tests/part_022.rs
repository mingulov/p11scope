// SPDX-License-Identifier: GPL-3.0-or-later
// SPDX-FileCopyrightText: 2026 Denis Mingulov
// The report's fields and the v3 schema's properties, both ways.

/// A layer that builds its table at run time gives counts only: the report
/// names it, and names the provider whose mechanisms and sessions it shows.
#[test]
fn a_provider_with_counts_only_is_named_with_the_provider_behind_it() {
    let mut proxy = provider(1, "x", "/usr/lib64/libp11-kit.so.0");
    proxy.tables[0].linkage = "live_return";
    let mut backend = provider(2, "x", "/usr/lib64/pkcs11/libsofthsm2.so");
    backend.tables[0].linkage = "exports";
    backend.tables[0].file_offset = Some(64);
    let idle = provider(3, "x", "/usr/lib64/opensc-pkcs11.so");
    let mut ev = evidence();
    ev.discovery.modules = vec![proxy, backend, idle];
    let row = |id, reads| {
        let mut row = provider_row(id, 2, 0, 0);
        row.names = vec!["C_SignInit".into()];
        row.argument_reads = reads;
        row
    };
    let both = [row(1, ArgumentReads::Never), row(2, ArgumentReads::Always)];
    let from_backend = "Calls only: libp11-kit.so.0. The function table is built while the \
         program runs, so mechanisms and sessions are not read there. The ones in this report \
         are from libsofthsm2.so.\n";
    assert_eq!(counts_only_line(&ev, &both), from_backend);
    assert_eq!(counts_only_line(&ev, &both[1..]), "");

    // The proof can come after the probe was attached for counting. The probe
    // stays as it is, so the provider is no source, alone or beside another.
    let mut late = row(2, ArgumentReads::Never);
    assert!(late.semantic_authorized);
    let alone = counts_only_line(&ev, std::slice::from_ref(&late));
    assert_eq!(
        alone,
        "Calls only: libsofthsm2.so. The function table could not be confirmed when p11scope \
         attached to it, so mechanisms and sessions are not read there. No other provider with \
         a session was seen, so they are unknown.\n"
    );
    late.calls = 7;
    let beside = counts_only_line(&ev, &[row(1, ArgumentReads::Never), late]);
    assert!(beside.contains("Calls only: libp11-kit.so.0."), "{beside}");
    assert!(beside.contains("Calls only: libsofthsm2.so."), "{beside}");
    assert!(beside.ends_with("so they are unknown.\n"), "{beside}");

    // Failed calls show no session and no mechanism in use.
    let mut refused = row(3, ArgumentReads::Always);
    refused.errors = refused.calls;
    let [proxy_row, backend_row] = both;
    assert_eq!(
        counts_only_line(&ev, &[proxy_row.clone(), backend_row, refused.clone()]),
        from_backend
    );
    let failed = counts_only_line(&ev, &[proxy_row, refused]);
    assert!(failed.ends_with("so they are unknown.\n"), "{failed}");
}

/// A provider that p11scope stopped reading is not told as a source without a
/// limit, whether all of its functions stopped or one.
#[test]
fn a_provider_read_at_first_only_says_so() {
    let mut ev = evidence();
    ev.discovery.modules = vec![
        provider(2, "x", "/usr/lib64/pkcs11/libsofthsm2.so"),
        provider(3, "x", "/usr/lib64/opensc-pkcs11.so"),
    ];
    let row = |id, name: &str, reads| {
        let mut row = provider_row(id, 2, 0, 0);
        row.names = vec![name.into()];
        row.argument_reads = reads;
        row
    };
    let sign = row(2, "C_SignInit", ArgumentReads::AtFirst);
    let whole = "Read at first only: libsofthsm2.so. p11scope stopped reading mechanisms and \
         sessions there during the capture; from then on the calls are only counted. The report \
         has what was read.";
    let all = [
        sign.clone(),
        row(2, "C_OpenSession", ArgumentReads::AtFirst),
    ];
    assert_eq!(counts_only_line(&ev, &all), format!("{whole}\n"));

    let partly = "Read at first only: libsofthsm2.so, some functions. p11scope stopped reading \
         mechanisms and sessions there for some functions during the capture; from then on the \
         calls of these are only counted. The report has what was read.";
    let one = [sign, row(2, "C_OpenSession", ArgumentReads::Always)];
    assert_eq!(counts_only_line(&ev, &one), format!("{partly}\n"));

    let other = row(3, "C_SignInit", ArgumentReads::Always);
    let [a, b] = one;
    assert_eq!(
        counts_only_line(&ev, &[a, b, other]),
        format!("{partly} The others in this report are from opensc-pkcs11.so.\n")
    );
}

/// The same file name in two containers: one is counted only, one is read.
#[test]
fn equal_names_of_a_counted_and_a_read_provider_are_told_apart() {
    let line = |counted: &str, read: &str| {
        let mut ev = evidence();
        ev.discovery.modules = vec![provider(1, "x", counted), provider(2, "x", read)];
        let mut rows = [provider_row(1, 2, 0, 0), provider_row(2, 2, 0, 0)];
        for (row, reads) in rows
            .iter_mut()
            .zip([ArgumentReads::Never, ArgumentReads::Always])
        {
            row.names = vec!["C_SignInit".into()];
            row.argument_reads = reads;
        }
        counts_only_line(&ev, &rows)
    };
    let text = line("/a/libsofthsm2.so", "/b/libsofthsm2.so");
    assert!(text.starts_with("Calls only: /a/libsofthsm2.so. "), "{text}");
    assert!(text.ends_with(" from /b/libsofthsm2.so.\n"), "{text}");
    let text = line("/a/libsofthsm2.so", "/a/libsofthsm2.so");
    assert!(
        text.starts_with("Calls only: /a/libsofthsm2.so [dev 8:1 ino 11]. "),
        "{text}"
    );
    assert!(
        text.ends_with(" from /a/libsofthsm2.so [dev 8:1 ino 21].\n"),
        "{text}"
    );
}

/// A whole machine can have many such providers, and the same file in many
/// containers.
#[test]
fn many_providers_with_counts_only_are_named_shortly() {
    let mut ev = evidence();
    ev.discovery.modules = ["a", "a", "b", "c", "d", "e"]
        .iter()
        .zip(1..)
        .map(|(file, id)| provider(id, "x", &format!("/{id}/{file}.so")))
        .collect();
    let rows: Vec<_> = (1..=6)
        .map(|id| {
            let mut row = provider_row(id, 1, 0, 0);
            row.names = vec!["C_OpenSession".into()];
            row.argument_reads = ArgumentReads::Never;
            row
        })
        .collect();
    let line = counts_only_line(&ev, &rows);
    assert!(line.starts_with("Calls only: a.so, b.so, c.so and 2 more. "), "{line}");
    let line = counts_only_line(&ev, &rows[..4]);
    assert!(line.starts_with("Calls only: a.so, b.so, c.so. "), "{line}");
}

/// A capture with every optional fact present: each `Option` set and each
/// list with one entry, so that the report writes every field it has.
fn evidence_with_every_field() -> Evidence {
    let mut ev = evidence();
    // A row about the last look, the one kind that writes every field.
    let (name, reason) = p11scope_unseen::last_look_rows(2, 0, 0).remove(0);
    ev.skipped.push(SkippedOut {
        name: name.into(),
        reason,
    });
    ev.kept_hooks.push("x".into());
    ev.counted_until_ns = Some(1);
    ev.child_programs_not_included = Some(None);
    let nameless = report(crate::plan::UNKNOWN_FUNCTION_NAME, 1, 0, false);
    ev.calls_behind_doubts = Some(completeness::RowDoubts::of(&[nameless]));
    ev.calls_before_hooks = Some("x".into());
    ev.discovery_retry_classes.insert("x".into(), 1);
    ev.pin_omission_notes.push(PinOmissionNote {
        kind: PIN_OMISSION_NOTE_KIND,
        path: "x".into(),
        dev: (1, 1),
        ino: 1,
        sha256: "x".into(),
        omitted_ns: 1,
        rejoined_ns: 1,
        settled_ns: 1,
        duration_ns: 1,
        module_entries_skipped_at_omission: 0,
        module_entries_skipped_at_settle: 0,
        module_history_skips_at_omission: 0,
        module_history_skips_at_settle: 0,
        module_refused_at_omission: false,
        module_refused_at_settle: false,
        module_lowered_at_omission: false,
        module_lowered_at_settle: false,
    });
    ev.pause_refused = Some("x");
    ev.snapshot_failure = Some("x");
    ev.child_still_running = Some(true);
    ev.run_tree_handed_back = Some(1);
    ev.module_unresolved_counted_slots = Some(1);
    ev.uretprobe_override = Some(UretprobeOverride {
        flag: "x",
        reason: "x".into(),
    });
    let ring = RingAccountEvidence {
        produced: 1,
        consumed: 1,
        dropped: 0,
        still_queued: Some(0),
        unexplained: Some(0),
    };
    ev.ring_accounting.discovery = Some(ring.clone());
    ev.ring_accounting.events = Some(ring);
    ev.exit_rescans.processes = 1;
    ev.exit_rescans.list.push(ExitRescanEntry {
        pid: 1,
        start_time: Some(1),
        executable: None,
        executable_unknown: Some("x"),
        calls: Some(1),
        unscanned_mapping: false,
    });
    ev.gap_exe_hints = Some(Default::default());
    ev.target_exec_hints = Some(Default::default());
    ev.p11scope_env = snapshot_env(|_| Some("1".into()));

    let request = selection_tuple(0, false, SelectionAuthority::None).request;
    let mut tuple = selection_tuple(0, true, SelectionAuthority::None);
    tuple.result = Some(request);
    tuple.inventory_matches.push(SelectionMatch {
        surface: 0,
        name_agrees: true,
        version_agrees: true,
    });
    ev.interface_selection.tuples.push(tuple);
    ev.interface_selection.providers.push(SelectionProvider {
        module: 0,
        coverage: "observed",
    });
    ev.interface_selection
        .standard_exports
        .push(StandardExport {
            module: 0,
            status: "present",
        });
    ev.interface_selection
        .inventory_surfaces
        .push(SelectionSurface {
            module: 0,
            ordinal: 0,
            kind: "x",
        });

    let discovery = &mut ev.discovery;
    discovery.discovery_mode = Some("x".into());
    discovery.modules_skipped.push(SkippedOut {
        name: "x".into(),
        reason: "x".into(),
    });
    discovery
        .manifest_object_fallbacks
        .push(ManifestObjectFallback {
            manifest: 0,
            object: 0,
            reason: "x",
            replacement: ManifestReplacement {
                dev: (1, 1),
                ino: 1,
                sha256: "x".into(),
            },
        });
    discovery.excluded_modules.push(ExcludedOut {
        path: "x".into(),
        dev: 1,
        ino: 1,
        processes: 1,
    });
    discovery.unmatched_excludes.push("x".into());
    discovery.unmatched_modules.push("x".into());
    discovery.gap_exit_mappings = Some(Default::default());
    discovery.slot_sizing = Some(crate::capacity::SlotSizing {
        requested_slots: 2,
        effective_slots: 1,
        possible_cpus: 1,
        mem_total_bytes: 1,
        budget_bytes: 1,
        stats_bytes: 1,
    });
    discovery.deep_scan_selection = Some(DeepScanSelection {
        processes: 1,
        deep_scanned: 1,
        shape_covered: 1,
        scan_cap: 1,
    });
    ev
}

/// Walks a report beside its schema (`properties`, `items`, `$ref`):
/// `missing` gets each property the schema names and the report lacks,
/// `unnamed` each key of a closed object that the schema does not name.
fn compare_fields(
    schema: &serde_json::Value,
    node: &serde_json::Value,
    value: &serde_json::Value,
    path: &str,
    missing: &mut std::collections::BTreeSet<String>,
    unnamed: &mut std::collections::BTreeSet<String>,
) {
    if let Some(reference) = node.get("$ref").and_then(serde_json::Value::as_str) {
        let target = schema
            .pointer(reference.trim_start_matches('#'))
            .expect("a resolvable $ref");
        compare_fields(schema, target, value, path, missing, unnamed);
    }
    if let Some(named) = node
        .get("properties")
        .and_then(serde_json::Value::as_object)
    {
        let object = value.as_object();
        for (key, child) in named {
            let below = format!("{path}.{key}");
            match object.and_then(|object| object.get(key)) {
                // The counter readers and the selected-detail driver own
                // what is inside these three; their own tests validate it.
                Some(_)
                    if matches!(
                        key.as_str(),
                        "counter_collection" | "legacy_collection" | "selected_detail"
                    ) => {}
                Some(found) => {
                    compare_fields(schema, child, found, &below, missing, unnamed);
                }
                None => {
                    missing.insert(below);
                }
            }
        }
        if node.get("additionalProperties") == Some(&serde_json::Value::Bool(false)) {
            for key in object.into_iter().flat_map(|object| object.keys()) {
                if !named.contains_key(key) {
                    unnamed.insert(format!("{path}.{key}"));
                }
            }
        }
    }
    if let (Some(items), Some(array)) = (node.get("items"), value.as_array()) {
        if array.is_empty() && items.get("properties").is_some() {
            missing.insert(format!("{path}[]"));
        }
        for element in array {
            compare_fields(
                schema,
                items,
                element,
                &format!("{path}[]"),
                missing,
                unnamed,
            );
        }
    }
}

/// Every property the v3 schema names is written by the report, and every
/// key of an object the schema closes is named by it.
#[test]
fn the_report_writes_the_fields_the_schema_names() {
    let path = concat!(
        env!("CARGO_MANIFEST_DIR"),
        "/docs/schema/observed-profile-v3.schema.json"
    );
    let schema: serde_json::Value =
        serde_json::from_str(&std::fs::read_to_string(path).unwrap()).unwrap();

    let ev = evidence_with_every_field();
    let mut row = report("C_Initialize", 1, 0, false);
    row.rv_counts.insert(pkcs11_types::CkRv::OK.0, 1);
    row.unnamed_reasons.push("x".into());
    row.ordinals.push(crate::plan::SlotOrdinal {
        table_file_offset: Some(0),
        ordinal: 1,
    });
    row.target_object = Some(crate::plan::TargetObject {
        dev: (1, 1),
        ino: 1,
        identity: crate::discovery::identity::KernelFileIdentity::scripted(1, 1, 1),
        sha256: Some("x".into()),
    });
    let mut capture = capture_fixture();
    capture.caller.as_mut().unwrap().exec_to_exe = Some("x".into());

    let mut counters = crate::metrics::ConsumerFixture::new();
    let counters = counters.fresh(CounterMode::Counts, 1, 5, None).unwrap();
    let legacy = crate::metrics::CaptureSnapshot::degraded_legacy("legacy_slots", "x".into());
    let document = profile_json(
        &[row],
        VersionedEvidence::wrap(&ev),
        &state_fixture(),
        &capture,
        true,
    );
    let document = with_legacy_snapshot(with_counter_snapshot(document, &counters), &legacy);
    let document = crate::metrics::selected_detail_driver::with_selected_detail(
        document,
        &crate::metrics::selected_detail_driver::SelectionLedger::new(),
    );

    let mut missing = std::collections::BTreeSet::new();
    let mut unnamed = std::collections::BTreeSet::new();
    compare_fields(&schema, &schema, &document, "", &mut missing, &mut unnamed);
    assert!(
        missing.is_empty(),
        "in the schema, never written: {missing:#?}"
    );
    assert!(unnamed.is_empty(), "written, not in the schema: {unnamed:#?}");
}

/// A library that a program could use before its functions were hooked is named
/// in the text, not only as a window in the JSON. The window alone is no
/// reason: every library that is loaded later has one.
#[test]
fn a_library_used_before_its_hooks_is_named_in_the_text() {
    // The level is shared by all tests: another one may have set it.
    let _level =
        crate::cli::VerbosityTestGuard::set(crate::cli::TextVerbosity::Concise);
    let window = |reason| UnobservedWindow {
        start_ns: 10,
        end_ns: 20,
        reason,
    };
    let mut told = evidence();
    let mut library = discovered_fixture();
    library.path = "/opt/late.so".into();
    library.early_use = EarlyUse::Nothing;
    library.unobserved_windows = Some(vec![
        window(UnobservedReason::LateDiscovery),
        window(UnobservedReason::MappedUnattached),
    ]);
    told.discovery.modules = vec![library];
    assert_eq!(early_calls_line(&told), None);
    told.discovery.modules[0].early_use = EarlyUse::BeforeHooks;
    let text = scope_summary("cgroup", &[], &told);
    assert!(text.contains("before all its functions were hooked"), "{text}");
    assert!(text.contains("/opt/late.so"), "{text}");
}

/// The way out is named only where `--pause never` held no child and the
/// capture may have missed a child's calls: never as a standing remark.
#[test]
fn pause_never_names_auto_only_where_a_child_may_have_been_missed() {
    // The level is shared by all tests: another one may have set it.
    let _level =
        crate::cli::VerbosityTestGuard::set(crate::cli::TextVerbosity::Concise);
    let said = |ev: &Evidence| scope_summary("cgroup", &[], ev).contains("--pause auto");
    let mut ev = evidence();
    ev.facts.members_not_held = true;
    assert!(!said(&ev), "nothing was missed");
    ev.unseen = p11scope_unseen::Unseen::new(&[], &[], 1);
    assert!(said(&ev));
    ev.facts.members_not_held = false;
    assert!(!said(&ev), "the children were held, or could not be under any policy");
    ev.facts.members_not_held = true;
    ev.unseen = p11scope_unseen::Unseen::new(&[], &[], 0);
    ev.skipped.push(SkippedOut {
        name: LEARNED_SKIP_SUBJECT.into(),
        reason: LEARNED_FIRST_RUN_REASON.into(),
    });
    assert!(said(&ev));
}
