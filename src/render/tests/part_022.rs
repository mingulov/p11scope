// SPDX-License-Identifier: GPL-3.0-or-later
// SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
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
    let row = |id, authorized| {
        let mut row = provider_row(id, 2, 0, 0);
        row.names = vec!["C_SignInit".into()];
        row.semantic_authorized = authorized;
        row
    };
    let both = [row(1, false), row(2, true)];
    assert_eq!(
        counts_only_line(&ev, &both),
        "Calls only: libp11-kit.so.0. The function table is built while the program runs, so \
         mechanisms and sessions are not read there. The ones in this report are from \
         libsofthsm2.so.\n"
    );
    let alone = counts_only_line(&ev, &both[..1]);
    assert!(alone.ends_with("so they are unknown.\n"), "{alone}");
    assert_eq!(counts_only_line(&ev, &both[1..]), "");
    // A table in the file that nothing confirms has another reason.
    let other = counts_only_line(&ev, &[row(2, false)]);
    assert!(other.contains("libsofthsm2.so. The function table could not be confirmed"));
}

/// A capture with every optional fact present: each `Option` set and each
/// list with one entry, so that the report writes every field it has.
fn evidence_with_every_field() -> Evidence {
    let mut ev = evidence();
    ev.skipped.push(SkippedOut {
        name: "x".into(),
        reason: "x".into(),
    });
    ev.kept_hooks.push("x".into());
    ev.counted_until_ns = Some(1);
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
    // Named for documents written before it was retired.
    assert!(missing.remove(".evidence.unmatched_forwarding"));
    assert!(
        missing.is_empty(),
        "in the schema, never written: {missing:#?}"
    );
    assert!(unnamed.is_empty(), "written, not in the schema: {unnamed:#?}");
}
