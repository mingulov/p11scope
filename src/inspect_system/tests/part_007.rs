
#[test]
fn system_outcome_renders_unless_the_proc_listing_failed() {
    // Nothing enumerated and the listing itself failed: hard error.
    assert_eq!(
        decide_system_outcome(OutcomeStats {
            enumerated: 0,
            proc_list_failed: true,
        }),
        SystemOutcome::HardError
    );
    // Nothing enumerated, listing fine: a vacuously empty machine.
    assert_eq!(
        decide_system_outcome(OutcomeStats {
            enumerated: 0,
            proc_list_failed: false,
        }),
        SystemOutcome::Render
    );
    // Enumerated, nothing inventoried: gaps with per-process reasons,
    // not a stop — ruling JK-22a.
    assert_eq!(
        decide_system_outcome(OutcomeStats {
            enumerated: 9,
            proc_list_failed: false,
        }),
        SystemOutcome::Render
    );
}

#[test]
fn fully_unreadable_machine_renders_a_partial_catalog() {
    // Ruling JK-22a: enumerated but unreadable processes are gaps with
    // per-process reasons, not a stop. Only a failed /proc listing
    // (no data source at all) stays a hard error.
    assert_eq!(
        decide_system_outcome(OutcomeStats {
            enumerated: 9,
            proc_list_failed: false,
        }),
        SystemOutcome::Render
    );
}

#[test]
fn proc_list_error_names_the_failed_listing() {
    // The only remaining hard error: /proc could not be listed, so no
    // data source exists. Unreadable members render as gaps instead
    // (see fully_unreadable_collection_assembles_zero_objects_with_sudo_hint).
    let collection = Collection {
        enumerated: Vec::new(),
        selected: Vec::new(),
        cap: MAX_SCAN_PIDS,
        cap_hit: false,
        members: Vec::new(),
        scope_gaps: vec![PidGap::scope(Skipped {
            subject: "system".into(),
            reason: "/proc could not be listed (os error 5); no process was discovered".into(),
        })],
        proc_list_failed: true,
        sweep: Vec::new(),
        sweep_unavailable: BTreeSet::new(),
        budget: CaptureWorkBudget::default(),
        digests: BTreeMap::new(),
        generations: BTreeMap::new(),
        unchanged: Default::default(),
        stopped: false,
    };
    let error = format!("{:#}", proc_list_system_error(&collection));
    assert!(error.contains("cannot inspect system"), "{error}");
    assert!(error.contains("no process was discovered"), "{error}");
}

#[test]
fn gaps_split_on_the_scan_vocabulary_and_dedup_generics() {
    let generic = |pid| {
        PidGap::generic_member(
            pid,
            Skipped {
                subject: "process view".into(),
                reason: "a process in scope could not be retained or scanned before it \
                         changed; a provider only that generation mapped was never discovered"
                    .into(),
            },
        )
    };
    let (skipped, notes) = split_gaps(
        vec![
            generic(7),
            generic(9),
            PidGap::member(
                7,
                Skipped {
                    subject: "/opt/a.so".into(),
                    reason: "identity_mismatch: mapping (8:1, 5) != opened (8:1, 6)".into(),
                },
            ),
            PidGap::member(
                9,
                Skipped {
                    subject: "/opt/b.so".into(),
                    reason: "no function table was found in its file-backed data".into(),
                },
            ),
            // Exact repeats collapse.
            PidGap::member(
                9,
                Skipped {
                    subject: "/opt/b.so".into(),
                    reason: "no function table was found in its file-backed data".into(),
                },
            ),
        ],
        vec![],
    );
    assert_eq!(skipped.len(), 2, "{skipped:?}");
    assert!(
        skipped.iter().any(|gap| gap.pid.is_none()),
        "the generic record collapses pid-less: {skipped:?}"
    );
    assert!(
        skipped
            .iter()
            .any(|gap| gap.reason.contains("identity_mismatch")),
        "{skipped:?}"
    );
    assert_eq!(notes.len(), 1, "{notes:?}");
    assert_eq!(notes[0].pid, Some(9));
    assert_eq!(notes[0].repeats, 2, "the folded repeat is counted");

    // The text says how often, for one program and for several.
    let refused = |pid| {
        PidGap::member(
            pid,
            Skipped {
                subject: "C_Sign".into(),
                reason: "entry was not attached".into(),
            },
        )
    };
    let (lone, _) = split_gaps(vec![], vec![refused(3), refused(3)]);
    let (folded, _) = split_gaps(vec![], vec![refused(3), refused(3), refused(4)]);
    for verbose in [false, true] {
        let mut text = String::new();
        crate::inspect_system::render::render_gaps(&mut text, "skipped", &lone, verbose);
        assert_eq!(
            text,
            "skipped: pid 3 C_Sign - entry was not attached (2 times)\n"
        );
    }
    let mut text = String::new();
    crate::inspect_system::render::render_gaps(&mut text, "skipped", &folded, false);
    assert_eq!(
        text,
        "skipped (3 gaps in 2 processes): entry was not attached (--json lists each)\n"
    );
}

#[test]
fn kernel_thread_absence_note_counts_once_per_pass() {
    assert_eq!(kernel_thread_absence_note(0), None);
    let one = kernel_thread_absence_note(1).expect("one absence is noted");
    assert_eq!(one.pid, None);
    assert_eq!(one.subject, "kernel threads");
    assert_eq!(
        one.reason,
        "1 process examined is a kernel thread with no user memory to scan"
    );
    let many = kernel_thread_absence_note(117).expect("many absences are noted");
    assert_eq!(many.pid, None);
    assert_eq!(many.subject, "kernel threads");
    assert_eq!(
        many.reason,
        "117 processes examined are kernel threads with no user memory to scan"
    );
}

#[test]
fn same_path_distinct_objects_group_by_identity_not_path() {
    // Pinned + unpinned under one path: a relationship with both.
    let objects = vec![
        object(
            "/tmp/x/prov.so",
            11,
            None,
            100,
            AdmissionRecord::Unresolved {
                reasons: vec!["identity_mismatch".into()],
            },
        ),
        object(
            "/tmp/x/prov.so",
            12,
            Some("aa"),
            200,
            AdmissionRecord::Admitted {
                class: "heuristic",
                endpoints: 68,
            },
        ),
        object(
            "/opt/other.so",
            13,
            Some("bb"),
            100,
            AdmissionRecord::Admitted {
                class: "heuristic",
                endpoints: 68,
            },
        ),
    ];
    let relationships = build_relationships(&objects);
    assert_eq!(relationships.len(), 1, "{relationships:?}");
    let Relationship::SamePath { path, members } = &relationships[0] else {
        panic!("{relationships:?}");
    };
    assert_eq!(path, "/tmp/x/prov.so");
    assert_eq!(members.len(), 2);
    assert_eq!(members[0].sha256, None);
    assert_eq!(members[1].sha256.as_deref(), Some("aa"));

    // Two observations of one proven identity: no relationship.
    let single = vec![
        object(
            "/opt/same.so",
            21,
            Some("cc"),
            100,
            AdmissionRecord::Admitted {
                class: "heuristic",
                endpoints: 68,
            },
        ),
        object(
            "/opt/same.so",
            21,
            Some("cc"),
            200,
            AdmissionRecord::Admitted {
                class: "heuristic",
                endpoints: 68,
            },
        ),
    ];
    assert!(build_relationships(&single).is_empty());

    // Two unpinned records under one path: unproven, never merged —
    // a relationship even when the raw keys match.
    let unpinned = vec![
        object(
            "/tmp/x/dark.so",
            31,
            None,
            100,
            AdmissionRecord::Unresolved {
                reasons: vec!["identity_mismatch".into()],
            },
        ),
        object(
            "/tmp/x/dark.so",
            31,
            None,
            200,
            AdmissionRecord::Unresolved {
                reasons: vec!["identity_mismatch".into()],
            },
        ),
    ];
    let relationships = build_relationships(&unpinned);
    assert_eq!(relationships.len(), 1, "{relationships:?}");
    let Relationship::SamePath { path, members } = &relationships[0] else {
        panic!("{relationships:?}");
    };
    assert_eq!(path, "/tmp/x/dark.so");
    assert_eq!(members.len(), 2);

    // Grouping follows observation paths, not the canonical one: an
    // object observed under two spellings shares each of them.
    let mut aliased = object(
        "/opt/link.so",
        41,
        Some("dd"),
        100,
        AdmissionRecord::Admitted {
            class: "heuristic",
            endpoints: 68,
        },
    );
    let mut second = aliased.observations[0].clone();
    second.path = "/opt/real.so".into();
    second.pid = 200;
    aliased.observations.push(second);
    let distinct = object(
        "/opt/real.so",
        42,
        Some("ee"),
        300,
        AdmissionRecord::Admitted {
            class: "heuristic",
            endpoints: 68,
        },
    );
    let relationships = build_relationships(&[aliased, distinct]);
    assert_eq!(relationships.len(), 2, "{relationships:?}");
    let Relationship::SamePath { path, members } = &relationships[0] else {
        panic!("{relationships:?}");
    };
    assert_eq!(path, "/opt/real.so");
    assert_eq!(members.len(), 2);
    assert!(
        matches!(&relationships[1], Relationship::Alias { object: 0, .. }),
        "{relationships:?}"
    );
}

/// The catalog row for a witness-proven pre-copy-up lower file
/// carries the finite marker in JSON and verbose text; ordinary
/// rows keep their exact shape, and concise stays unmarked.
#[test]
fn catalog_row_marks_only_the_pre_copy_up_object() {
    let admitted = AdmissionRecord::Admitted {
        class: "heuristic",
        endpoints: 68,
    };
    let mut lower = object("/merge/prov.so", 11, Some("ll"), 100, admitted.clone());
    lower.pre_copy_up = true;
    let upper = object("/merge/prov.so", 11, Some("uu"), 100, admitted);
    let row = object_json(&lower);
    assert_eq!(row["layer"], "pre_copy_up", "{row}");
    let row = object_json(&upper);
    assert!(
        row.get("layer").is_none(),
        "ordinary rows carry no layer key: {row}"
    );
    let processes = std::collections::BTreeMap::new();
    let mut verbose = String::new();
    render_object(
        &mut verbose,
        0,
        &lower,
        &processes,
        crate::cli::TextVerbosity::Verbose,
    );
    assert!(
        verbose.contains("object[0]  /merge/prov.so (file before copy-up)"),
        "{verbose}"
    );
    let mut concise = String::new();
    render_object(
        &mut concise,
        0,
        &lower,
        &processes,
        crate::cli::TextVerbosity::Concise,
    );
    assert!(
        !concise.contains("file before copy-up"),
        "concise stays unmarked: {concise}"
    );
    assert!(
        concise.contains("module  /merge/prov.so"),
        "concise keeps the provider line: {concise}"
    );
}

#[test]
fn one_object_under_two_paths_is_an_alias() {
    let mut aliased = object(
        "/opt/a.so",
        31,
        Some("dd"),
        100,
        AdmissionRecord::Admitted {
            class: "heuristic",
            endpoints: 68,
        },
    );
    aliased.mappings.push((200, Some(ProcessViewId::for_test(1))));
    aliased.observations.push(Observation {
        pid: 200,
        path: "/opt/b.so".into(),
        exports: vec!["C_GetFunctionList".into()],
        tables: vec![table((2, 40), 2)],
        walks: Vec::new(),
        double_loaded: false,
        interfaces: Vec::new(),
        evidence: ObservationEvidence::DeepScan,
    });
    let relationships = build_relationships(std::slice::from_ref(&aliased));
    assert_eq!(relationships.len(), 1, "{relationships:?}");
    let Relationship::Alias {
        object,
        paths,
        pids,
        ..
    } = &relationships[0]
    else {
        panic!("{relationships:?}");
    };
    assert_eq!(*object, 0);
    assert_eq!(paths, &["/opt/a.so".to_string(), "/opt/b.so".to_string()]);
    assert_eq!(pids, &[100, 200]);
}

/// The E3 negative shape at the unit level: catalog records carry
/// structure (identities, mappings, decoded tables, verdicts) and
/// never observed-call fields. The reader test pins the same over the
/// live document.
#[test]
fn catalog_json_has_no_observed_call_fields() {
    let forbidden = [
        "calls",
        "call_count",
        "observed",
        "observed_calls",
        "invocations",
        "events",
        "samples",
        "counts",
        "count",
        "latency",
        "durations",
        "rvs",
    ];
    let mut catalog = catalog_with(vec![
        object(
            "/opt/provider.so",
            11,
            Some("aa"),
            100,
            AdmissionRecord::Refused {
                class: "closure_array",
                reason: "module needs 388 more; only 512 attach slots are available".into(),
                kind: crate::plan::RefusalKind::CapacityWhole,
            },
        ),
        object(
            "/tmp/x/prov.so",
            12,
            None,
            200,
            AdmissionRecord::Unresolved {
                reasons: vec!["identity_mismatch".into()],
            },
        ),
    ]);
    catalog.relationships = build_relationships(&catalog.objects);
    let document = render_json(&catalog);
    assert_eq!(document["schema"], DOC_ID);
    // F3: the same PID-numbering object as capture evidence and inventory.
    assert_eq!(document["pid_namespace"]["kernel_pids"], "initial");
    assert!(document["pid_namespace"]["observer"].is_string());
    let mut stack = vec![&document];
    let mut keys = Vec::new();
    while let Some(value) = stack.pop() {
        match value {
            serde_json::Value::Object(map) => {
                for (key, child) in map {
                    keys.push(key.clone());
                    stack.push(child);
                }
            }
            serde_json::Value::Array(items) => stack.extend(items),
            _ => {}
        }
    }
    for key in &keys {
        assert!(
            !forbidden.contains(&key.as_str()),
            "observed-call field on a catalog record: {key}"
        );
    }
    assert!(keys.contains(&"observations".to_string()));
    assert!(keys.contains(&"mappings".to_string()));
}

#[test]
fn catalog_json_marks_every_pinned_verdict_scan_only() {
    let catalog = catalog_with(vec![
        object(
            "/opt/a.so",
            11,
            Some("aa"),
            100,
            AdmissionRecord::Admitted {
                class: "corroborated",
                endpoints: 68,
            },
        ),
        object(
            "/opt/b.so",
            12,
            Some("bb"),
            100,
            AdmissionRecord::Refused {
                class: "closure_array",
                reason: "module needs 388 more".into(),
                kind: crate::plan::RefusalKind::CapacityWhole,
            },
        ),
        object(
            "/opt/c.so",
            13,
            None,
            200,
            AdmissionRecord::Unresolved {
                reasons: vec!["identity_mismatch".into()],
            },
        ),
    ]);
    let document = render_json(&catalog);
    for index in 0..2 {
        assert_eq!(document["objects"][index]["admission"]["scan_only"], true);
        assert_eq!(
            document["objects"][index]["admission"]["note"],
            SCAN_ONLY_NOTE
        );
    }
    // Unresolved records carry bind reasons, not verdicts: no verdict
    // note to attach.
    assert_eq!(document["objects"][2]["admission"]["state"], "unresolved");
    assert!(document["objects"][2]["admission"].get("note").is_none());
    assert_eq!(document["admission"]["scan_only"], true);
    assert!(document.get("explanation").is_none());
}

#[test]
fn empty_catalog_explains_itself_in_json_and_text() {
    let mut catalog = catalog_with(Vec::new());
    catalog.scan_status = "partial";
    catalog.explanation = Some("No PKCS#11 modules discovered: deep-scanned 2 of 2".into());
    let document = render_json(&catalog);
    assert_eq!(document["objects"], serde_json::json!([]));
    assert!(
        document["explanation"]
            .as_str()
            .is_some_and(|text| text.contains("deep-scanned 2 of 2")),
        "{document}"
    );
    let text = render_text(&catalog);
    assert!(text.contains("0 provider files"), "{text}");
    assert!(text.contains("deep-scanned 2 of 2"), "{text}");
}

#[test]
fn text_names_identities_states_and_totals() {
    let catalog = catalog_with(vec![object(
        "/opt/provider.so",
        11,
        Some("aa"),
        100,
        AdmissionRecord::Refused {
            class: "closure_array",
            reason: "module needs 388 more".into(),
            kind: crate::plan::RefusalKind::CapacityWhole,
        },
    )]);
    let text = render_text_with_verbosity(&catalog, crate::cli::TextVerbosity::Verbose);
    assert!(text.contains("system - 1 provider file"), "{text}");
    assert!(text.contains("/opt/provider.so"), "{text}");
    assert!(text.contains("sha256 aa"), "{text}");
    assert!(
        text.contains("Unknown executable (PID 100) (view 0)"),
        "{text}"
    );
    assert!(
        text.contains("refused (closure_array): module needs 388 more"),
        "{text}"
    );
    assert!(text.contains(TEXT_SCAN_ONLY_NOTE), "{text}");
    assert!(text.contains("2.40"), "{text}");
    assert!(text.contains("PKCS 11"), "{text}");
    assert!(
        text.contains("processes: 2 checked in detail (scanned)"),
        "{text}"
    );
    assert!(
        text.contains("0 admitted, 0 partial, 1 refused, 0 unresolved"),
        "{text}"
    );
}

/// An unpublished proxy closure array (the p11-kit proxy alone) refuses
/// by design: the text says so in one plain line, while JSON keeps the
/// full planner reason.
#[test]
fn text_folds_unpublished_closure_refusal_to_one_plain_line() {
    // The level is shared by all tests: another one may have set it.
    let _level =
        crate::cli::VerbosityTestGuard::set(crate::cli::TextVerbosity::Concise);
    let reason = "a proxy closure array alone in the capture's first plan, or mapped during \
         the capture, attaches only its published tables, and none of its 67 lookalike \
         function tables is published yet, so calls through it are not counted \
         (a proxy closure array is admitted whole, as a prefix when mapped before the \
         capture's first plan beside a provider or named by the operator, or as published \
         tables); the providers it forwards to attach when they load";
    let catalog = catalog_with(vec![object(
        "/usr/lib64/libp11-kit.so.0.4.11",
        11,
        Some("aa"),
        100,
        AdmissionRecord::Refused {
            class: "closure_array",
            reason: reason.into(),
            kind: crate::plan::RefusalKind::AwaitingPublication,
        },
    )]);
    let text = render_text(&catalog);
    assert!(
        text.contains(
            "refused (proxy): p11-kit proxy not attached by design; the providers it forwards \
             to attach when they load"
        ),
        "{text}"
    );
    assert!(!text.contains("lookalike"), "{text}");
    assert!(!text.contains("closure_array"), "{text}");
    let document = render_json(&catalog);
    assert_eq!(
        document["objects"][0]["admission"]["reason"].as_str(),
        Some(reason),
        "{document}"
    );
}

/// Same by-design fold for a closure array outside p11-kit: the generic
/// proxy name replaces the p11-kit one.
#[test]
fn text_folds_unpublished_closure_refusal_without_proxy_name() {
    // The level is shared by all tests: another one may have set it.
    let _level =
        crate::cli::VerbosityTestGuard::set(crate::cli::TextVerbosity::Concise);
    let catalog = catalog_with(vec![object(
        "/opt/proxy.so",
        11,
        Some("aa"),
        100,
        AdmissionRecord::Refused {
            class: "closure_array",
            reason: "a proxy closure array alone in the capture's first plan, or mapped \
                 during the capture, attaches only its published tables, and none of \
                 its 3 lookalike function tables is published yet, so calls through it \
                 are not counted (a proxy closure array is admitted whole, as a prefix \
                 when mapped before the capture's first plan beside a provider or named \
                 by the operator, or as published tables); the providers it forwards to \
                 attach when they load"
                .into(),
            kind: crate::plan::RefusalKind::AwaitingPublication,
        },
    )]);
    let text = render_text(&catalog);
    assert!(
        text.contains(
            "refused (proxy): proxy closure array not attached by design; the providers it \
             forwards to attach when they load"
        ),
        "{text}"
    );
    assert!(!text.contains("closure_array"), "{text}");
}

/// A capacity closure refusal keeps its full text under `-v`: the demand
/// it states is actionable, not a by-design constant. Concise folds it
/// to the plain budget line (see
/// `concise_capacity_refusal_is_plain_budget_line`).
#[test]
fn text_keeps_capacity_closure_refusal_verbatim() {
    let reason = "module needs 388 more; only 512 attach slots are available; 480 are in \
         use - refusing to attach a prefix of its 67 lookalike function tables \
         (a proxy closure array is admitted whole, as a prefix when mapped before the \
         capture's first plan beside a provider or named by the operator, or as published \
         tables)";
    let catalog = catalog_with(vec![object(
        "/usr/lib64/libp11-kit.so.0.4.11",
        11,
        Some("aa"),
        100,
        AdmissionRecord::Refused {
            class: "closure_array",
            reason: reason.into(),
            kind: crate::plan::RefusalKind::CapacityWhole,
        },
    )]);
    let verbose = render_text_with_verbosity(&catalog, crate::cli::TextVerbosity::Verbose);
    assert!(
        verbose.contains(&format!(
            "refused (closure_array): {reason} ({TEXT_SCAN_ONLY_NOTE})"
        )),
        "{verbose}"
    );
    let document = render_json(&catalog);
    assert_eq!(
        document["objects"][0]["admission"]["reason"].as_str(),
        Some(reason),
        "{document}"
    );
}

/// Partial and refused text lines use the plain sentence, never
/// the JSON note. JSON keeps the note verbatim.
#[test]
fn text_admission_lines_use_the_plain_sentence_not_the_json_note() {
    let catalog = catalog_with(vec![
        object(
            "/opt/partial.so",
            11,
            Some("aa"),
            100,
            AdmissionRecord::Partial {
                class: "heuristic",
                endpoints: 300,
                reason: "300 of 600 endpoints attached; calls through the others are not counted"
                    .into(),
            },
        ),
        object(
            "/opt/refused.so",
            12,
            Some("bb"),
            200,
            AdmissionRecord::Refused {
                class: "corroborated",
                reason: "provider metadata unavailable".into(),
                kind: crate::plan::RefusalKind::CapacityWhole,
            },
        ),
    ]);
    for verbosity in [
        crate::cli::TextVerbosity::Concise,
        crate::cli::TextVerbosity::Verbose,
        crate::cli::TextVerbosity::Quiet,
    ] {
        let out = render_text_with_verbosity(&catalog, verbosity);
        assert!(
            !out.contains("corroboration was not consulted"),
            "{verbosity:?} prints a sentence meant for JSON: {out}"
        );
    }
    let verbose = render_text_with_verbosity(&catalog, crate::cli::TextVerbosity::Verbose);
    assert!(
        verbose.contains("partial (heuristic): 300 of 600 endpoints attached"),
        "{verbose}"
    );
    assert!(
        verbose.contains("refused (corroborated): provider metadata unavailable"),
        "{verbose}"
    );
    assert!(verbose.contains(TEXT_SCAN_ONLY_NOTE), "{verbose}");
    let document = render_json(&catalog);
    assert_eq!(
        document["objects"][0]["admission"]["note"],
        SCAN_ONLY_NOTE
    );
    assert_eq!(
        document["objects"][1]["admission"]["note"],
        SCAN_ONLY_NOTE
    );
}

/// Item 11: the header and the processes line use one count for
/// "checked in detail" (deep-scanned members only; memory-unreadable
/// members are named separately, never folded in).
#[test]
fn header_and_processes_line_agree_on_checked_in_detail() {
    let mut catalog = catalog_with(Vec::new());
    catalog.processes[1].status = MemberStatus::MemoryUnavailable { reason: "denied" };
    // Stale inventoried total: the header must count processes, not it.
    catalog.scanned = 2;
    catalog.maps_matched = 0;
    let concise = render_text_with_verbosity(&catalog, crate::cli::TextVerbosity::Concise);
    assert!(
        concise.contains("1 checked in detail, 0 matched from maps, 1 memory unreadable"),
        "{concise}"
    );
    assert!(
        concise.contains("processes: 1 memory unreadable, 1 checked in detail"),
        "{concise}"
    );
    assert!(!concise.contains("2 checked in detail"), "{concise}");
}

/// Item 11: the header labels the summed deep-scan time as deep scans,
/// never "scan took" (the command's wall time is longer).
#[test]
fn header_labels_deep_scan_time_not_scan_took() {
    let catalog = catalog_with(Vec::new());
    let concise = render_text_with_verbosity(&catalog, crate::cli::TextVerbosity::Concise);
    assert!(concise.contains("deep scans 7 ms"), "{concise}");
    assert!(!concise.contains("scan took"), "{concise}");
}

/// Item 11: the header pairs deep-scan time with the command's
/// measured wall time (`deep scans 7 ms; total 2.7 s`); without a
/// measured wall time the header stays as it was.
#[test]
fn header_pairs_deep_scans_with_wall_total() {
    let mut catalog = catalog_with(Vec::new());
    catalog.wall_ms = Some(2700);
    let concise = render_text_with_verbosity(&catalog, crate::cli::TextVerbosity::Concise);
    let header = concise.lines().next().expect("header");
    assert!(
        header.contains("deep scans 7 ms; total 2.7 s"),
        "wall total beside deep scans: {header}"
    );
    catalog.wall_ms = Some(42);
    let concise = render_text_with_verbosity(&catalog, crate::cli::TextVerbosity::Concise);
    let header = concise.lines().next().expect("header");
    assert!(
        header.contains("deep scans 7 ms; total 42 ms"),
        "sub-second totals read in ms: {header}"
    );
    catalog.wall_ms = None;
    let concise = render_text_with_verbosity(&catalog, crate::cli::TextVerbosity::Concise);
    let header = concise.lines().next().expect("header");
    assert!(header.contains("deep scans 7 ms"), "{header}");
    assert!(
        !header.contains("total"),
        "unmeasured wall stays out: {header}"
    );
}

/// Item 31: concise object headers name the provider file without an
/// index; verbose keeps `object[N]` for cross-references.
#[test]
fn concise_object_header_has_no_index() {
    let catalog = catalog_with(vec![object(
        "/opt/provider.so",
        11,
        Some("aa"),
        100,
        AdmissionRecord::Admitted {
            class: "standard",
            endpoints: 68,
        },
    )]);
    let concise = render_text_with_verbosity(&catalog, crate::cli::TextVerbosity::Concise);
    assert!(!concise.contains("object[0]"), "{concise}");
    assert!(concise.contains("/opt/provider.so"), "{concise}");
    let verbose = render_text_with_verbosity(&catalog, crate::cli::TextVerbosity::Verbose);
    assert!(verbose.contains("object[0]"), "{verbose}");
}

/// Item 12: concise admitted text says what profile/run would watch;
/// inspect itself watches nothing.
#[test]
fn concise_admitted_says_profile_run_would_watch() {
    let catalog = catalog_with(vec![object(
        "/opt/provider.so",
        11,
        Some("aa"),
        100,
        AdmissionRecord::Admitted {
            class: "standard",
            endpoints: 68,
        },
    )]);
    let text = render_text_with_verbosity(&catalog, crate::cli::TextVerbosity::Concise);
    assert!(
        text.contains("profile/run would watch 68 functions"),
        "{text}"
    );
    assert!(!text.contains("admission  watched"), "{text}");
}

/// Item 12: verbose admitted text also avoids claiming inspect watches.
#[test]
fn verbose_admitted_says_profile_run_would_watch() {
    let catalog = catalog_with(vec![object(
        "/opt/provider.so",
        11,
        Some("aa"),
        100,
        AdmissionRecord::Admitted {
            class: "standard",
            endpoints: 68,
        },
    )]);
    let text = render_text_with_verbosity(&catalog, crate::cli::TextVerbosity::Verbose);
    assert!(
        text.contains("profile/run would watch 68 functions"),
        "{text}"
    );
    assert!(!text.contains("admission  watched"), "{text}");
}

/// Item 12: the admission summary uses the JSON-aligned verdict
/// terms (admitted/refused/unresolved), never "watched": inspect
/// watches nothing.
#[test]
fn admission_summary_uses_json_aligned_terms() {
    let catalog = catalog_with(vec![object(
        "/opt/provider.so",
        11,
        Some("aa"),
        100,
        AdmissionRecord::Admitted {
            class: "standard",
            endpoints: 68,
        },
    )]);
    for (verbosity, summary) in [
        (
            crate::cli::TextVerbosity::Concise,
            "admission: 1 admitted, 0 partial, 0 refused, 0 unresolved (scan only: names \
             below come from the files themselves)",
        ),
        (
            crate::cli::TextVerbosity::Verbose,
            "admission: 1 admitted, 0 partial, 0 refused, 0 unresolved (0 possible \
             functions not yet confirmed from a second source \
             (uncorroborated_candidates); 0 functions claimed by two providers \
             (module_ambiguous); scan only: names below come from the files themselves)",
        ),
    ] {
        let text = render_text_with_verbosity(&catalog, verbosity);
        let line = text.lines().find(|line| line.starts_with("admission: "));
        assert_eq!(line, Some(summary), "{text}");
        for line in text.lines() {
            for (at, _) in line.match_indices("watch") {
                let context = &line[at.saturating_sub(6)..];
                assert!(
                    context.starts_with("would watch"),
                    "every watch claim is a would-watch prediction: {line}"
                );
            }
        }
    }
}

/// Item 12 adjacent: an admitted record with zero endpoints from
/// this scan qualifies the prediction instead of asserting
/// "would watch 0 functions" (an unscanned module deep-scans on
/// capture; a genuinely empty table admits nothing).
#[test]
fn admitted_zero_endpoints_qualifies_scan_prediction() {
    let catalog = catalog_with(vec![object(
        "/opt/unreadable.so",
        11,
        Some("aa"),
        100,
        AdmissionRecord::Admitted {
            class: "heuristic",
            endpoints: 0,
        },
    )]);
    let concise = render_text_with_verbosity(&catalog, crate::cli::TextVerbosity::Concise);
    assert!(
        concise.contains("admission  0 functions admitted from this scan"),
        "{concise}"
    );
    assert!(!concise.contains("would watch 0"), "{concise}");
    let verbose = render_text_with_verbosity(&catalog, crate::cli::TextVerbosity::Verbose);
    assert!(
        verbose.contains("admission  0 functions admitted from this scan (class heuristic;"),
        "{verbose}"
    );
    assert!(!verbose.contains("would watch 0"), "{verbose}");
}

/// Item 10: concise capacity refusal is one plain budget line; verbose
/// keeps the full planner reason.
#[test]
fn concise_capacity_refusal_is_plain_budget_line() {
    let reason = "module needs 388 more; only 512 attach slots are available; 480 are in \
         use - refusing to attach a prefix of its 67 lookalike function tables \
         (a proxy closure array is admitted whole, as a prefix when mapped before the \
         capture's first plan beside a provider or named by the operator, or as published \
         tables)";
    let catalog = catalog_with(vec![object(
        "/usr/lib64/libp11-kit.so.0.4.11",
        11,
        Some("aa"),
        100,
        AdmissionRecord::Refused {
            class: "closure_array",
            reason: reason.into(),
            kind: crate::plan::RefusalKind::CapacityWhole,
        },
    )]);
    let concise = render_text_with_verbosity(&catalog, crate::cli::TextVerbosity::Concise);
    assert!(
        concise.contains(
            "refused: too many functions for the remaining probe budget; name it \
             with --module to capture it alone"
        ),
        "{concise}"
    );
    assert!(!concise.contains("lookalike"), "{concise}");
    assert!(!concise.contains("closure_prefix"), "{concise}");
    let verbose = render_text_with_verbosity(&catalog, crate::cli::TextVerbosity::Verbose);
    assert!(verbose.contains("module needs 388 more"), "{verbose}");
}
