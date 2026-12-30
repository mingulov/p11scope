#[test]
fn capture_skip_records_exclude_private_subjects_and_reasons_from_profile_and_metrics() {
    use crate::discovery::scan::Skipped;
    let skips = [
        Skipped {
            subject: "/private/SUBJECT_PATH_SENTINEL".into(),
            reason: "mapped /private/REASON_PATH_SENTINEL could not be read".into(),
        },
        Skipped {
            subject: "pid 424242991".into(),
            reason: "scanning pid 424242992: /proc/424242992/maps: ERROR_CHAIN_SENTINEL"
                .into(),
        },
        Skipped {
            subject: "/sys/fs/cgroup/CGROUP_SUBJECT_SENTINEL.scope".into(),
            reason: "cgroup /sys/fs/cgroup/CGROUP_REASON_SENTINEL.scope failed".into(),
        },
        Skipped {
            subject: "C_Sign".into(),
            reason: "/private/ENTRY_REASON_SENTINEL.so was not pinned".into(),
        },
        Skipped {
            subject: "/private/OVERLAY_SUBJECT_SENTINEL.so".into(),
            reason: format!("{} (/private/OVERLAY_REASON_SENTINEL.so OVERLAY_KEY_SENTINEL); each is watched on its own", crate::discovery::identity::NO_ANSWER),
        },
        Skipped {
            subject: "discovery subject".into(),
            reason: crate::discovery::identity::AMBIGUOUS_REASON.into(),
        },
        Skipped {
            subject: "/private/OVERLAY_SUBJECT_SENTINEL.so".into(),
            reason: p11scope_providers::FileRefusal::NotProven.text().into(),
        },
        Skipped {
            subject: "/private/OVERLAY_SUBJECT_SENTINEL.so".into(),
            reason: p11scope_providers::FileRefusal::OtherFile.text().into(),
        },
        Skipped {
            subject: "/private/OVERLAY_SUBJECT_SENTINEL.so".into(),
            reason: p11scope_providers::FileRefusal::ThirdFile.text().into(),
        },
        Skipped {
            subject: "discovery subject".into(),
            reason: format!(
                "/private/OVERLAY_SUBJECT_SENTINEL.so: {}",
                p11scope_providers::FileRefusal::Forged.text()
            ),
        },
        Skipped {
            subject: "/private/OVERLAY_SUBJECT_SENTINEL.so".into(),
            reason: p11scope_providers::FileRefusal::OpenForWriting.text().into(),
        },
    ];
    let mut ev = evidence();
    ev.skipped = skips.iter().map(capture_skipped_out).collect();
    ev.verdict();
    let profile = profile_json(
        &reports_fixture(),
        VersionedEvidence::wrap(&ev),
        &state_fixture(),
        &capture_fixture(),
        false,
    );
    let metrics = json(&reports_fixture(), &ev, &capture_fixture(), false);
    let expected = [
        ("discovery subject", "discovery unavailable"),
        ("discovery subject", "discovery unavailable"),
        ("discovery subject", "discovery unavailable"),
        ("C_Sign", "function entry unavailable"),
        (
            "discovery subject",
            "provider files with the same bytes could not be compared by the kernel; a call may be counted at more than one of them, or be missing",
        ),
        (
            "discovery subject",
            "physical identity is ambiguous; the collision group was not attached",
        ),
        (
            "discovery subject",
            "the kernel could not say whether this is the file that is watched under the same number already; that one stays, and if they are two, calls through this one are missing until that is known",
        ),
        (
            "discovery subject",
            "another file is watched under the same number already; that one stays, and calls through this one are not counted",
        ),
        (
            "discovery subject",
            "a library and its changed copy are watched under the same number already; calls through a third file are not counted",
        ),
        (
            "discovery subject",
            "two different files with the same bytes have one number; which one a program uses is not known",
        ),
        (
            "discovery subject",
            "a library file is open for writing; calls into it are not counted until it is closed",
        ),
    ];
    for document in [profile, metrics] {
        let records = document["evidence"]["skipped"].as_array().unwrap();
        let actual: Vec<(&str, &str)> = records
            .iter()
            .map(|item| {
                (
                    item["name"].as_str().unwrap(),
                    item["reason"].as_str().unwrap(),
                )
            })
            .collect();
        assert_eq!(actual, expected);
        let rendered = serde_json::to_string(&document).unwrap();
        for sentinel in [
            "SUBJECT_PATH_SENTINEL",
            "REASON_PATH_SENTINEL",
            "424242991",
            "424242992",
            "ERROR_CHAIN_SENTINEL",
            "CGROUP_SUBJECT_SENTINEL",
            "CGROUP_REASON_SENTINEL",
            "ENTRY_REASON_SENTINEL",
            "OVERLAY_KEY_SENTINEL",
            "OVERLAY_SUBJECT_SENTINEL",
            "OVERLAY_REASON_SENTINEL",
        ] {
            assert!(
                !rendered.contains(sentinel),
                "leaked {sentinel}: {rendered}"
            );
        }
    }
}
#[test]
fn clean_capture_is_complete() {
    let mut ev = evidence();
    ev.verdict();
    assert_eq!(ev.completeness, "COMPLETE");
}

/// Review answer (a) / F-1: a capture whose only gate is withheld
/// names/semantics is `attribution_only`, never `concrete_gap`; any
/// observation loss is `concrete_gap`; `completeness` stays PARTIAL for
/// both. The inputs that drive it are published.
#[test]
fn withheld_attribution_alone_is_not_a_concrete_gap() {
    for (label, mutate) in [
        (
            "semantic_unverified_slots",
            (|ev: &mut Evidence| ev.semantic_unverified_slots = 68) as fn(&mut Evidence),
        ),
        ("aliased", |ev| {
            ev.aliased = vec![vec!["C_A".into(), "C_B".into()]]
        }),
        ("module_unresolved_slots", |ev| {
            ev.module_unresolved_slots = 1
        }),
        ("unregistered_mechanisms", |ev| {
            ev.unregistered_mechanisms = 1
        }),
        ("unpublished_mechanisms", |ev| ev.unpublished_mechanisms = 1),
    ] {
        let mut ev = evidence();
        mutate(&mut ev);
        ev.verdict();
        assert_eq!(ev.completeness, "PARTIAL", "{label}");
        assert_eq!(ev.verdict_detail, "attribution_only", "{label}");
        ev.settle_terminal();
        assert_eq!(
            ev.verdict_detail, "attribution_only",
            "{label} after the seal"
        );
    }
    for (label, mutate) in [
        (
            "event_loss",
            (|ev: &mut Evidence| ev.event_loss = 1) as fn(&mut Evidence),
        ),
        ("in_flight_at_end", |ev| ev.in_flight_at_end = 1),
        ("unprotected_live_windows", |ev| {
            ev.unprotected_live_windows = 1
        }),
        ("pending_at_end", |ev| ev.pending_at_end = 1),
    ] {
        let mut ev = evidence();
        ev.semantic_unverified_slots = 68;
        mutate(&mut ev);
        ev.verdict();
        assert_eq!(ev.verdict_detail, "concrete_gap", "{label}");
    }
    let mut ev = evidence();
    ev.semantic_unverified_slots = 68;
    ev.unprotected_live_windows = 1;
    ev.module_unresolved_slots = 2;
    ev.verdict();
    let value = serde_json::to_value(&ev).unwrap();
    assert_eq!(value["semantic_unverified_slots"], 68);
    assert_eq!(value["unprotected_live_windows"], 1);
    assert_eq!(value["module_unresolved_slots"], 2);
}

/// Rows without a provider file withhold names only when they counted
/// something; the number of such rows is reported either way.
#[test]
fn rows_without_a_provider_that_counted_nothing_do_not_withhold_names() {
    for (counted, status) in [(None, "withheld"), (Some(1), "withheld"), (Some(0), "attested")] {
        let mut ev = evidence();
        ev.module_unresolved_slots = 68;
        ev.module_unresolved_counted_slots = counted;
        ev.verdict();
        let value = serde_json::to_value(&ev).unwrap();
        assert_eq!(value["gap_classes"]["attribution"]["status"], status);
        assert_eq!(value["module_unresolved_slots"], 68);
        assert_eq!(
            value.get("module_unresolved_counted_slots"),
            counted.map(serde_json::Value::from).as_ref()
        );
    }
}

/// `gap_classes` names every contributing counter in its one class.
#[test]
fn gap_classes_name_every_contributing_counter() {
    let mut ev = evidence();
    ev.semantic_unverified_slots = 68;
    ev.event_loss = 2;
    ev.state_reconciliations = 1;
    ev.in_flight_at_end = 3;
    ev.verdict();
    assert_eq!(
        serde_json::to_value(&ev).unwrap()["gap_classes"],
        serde_json::json!({
            "observation": {"status": "lossy", "causes": ["in_flight_at_end", "event_loss"]},
            "attribution": {"status": "withheld", "causes": ["semantic_unverified_slots"]},
            "semantics": {"status": "degraded", "causes": ["state_reconciliations"]},
            "open_calls": 3,
            "settlement": "unproven",
            "stdout_data_sink": false,
        })
    );
    // Every slot count-only and nothing degraded: semantics do not apply.
    let mut ev = evidence();
    ev.semantic_unverified_slots = ev.slots;
    ev.verdict();
    assert_eq!(ev.gap_classes.semantics.status, "not_applicable");
    assert_eq!(ev.verdict_detail, VERDICT_ATTRIBUTION_ONLY);
}

/// DR-K8S-1/2: an observer outside the initial PID namespace cannot
/// resolve the kernel's PIDs, so its live discovery is unproven and the
/// observation is never exact — the cause names it, the line says why,
/// and the evidence names both numberings.
#[test]
fn an_observer_outside_the_initial_pid_namespace_is_never_exact() {
    use crate::pidns::{ObserverPidNs, PidNamespaceEvidence, PidNumbering, ProcView};
    let mut clean = evidence();
    clean.verdict();
    assert!(clean.gap_classes.observation.causes.is_empty());
    assert_eq!(
        serde_json::to_value(&clean).unwrap()["pid_namespace"],
        serde_json::json!({"observer": "initial", "kernel_pids": "initial", "proc_pids": "observer"})
    );
    for observer in [ObserverPidNs::Nested, ObserverPidNs::Unknown("x".into())] {
        let mut ev = evidence();
        ev.pid_namespace = PidNamespaceEvidence::of(&PidNumbering {
            observer: observer.clone(),
            proc_view: ProcView::Own,
        });
        ev.verdict();
        assert_eq!(ev.gap_classes.observation.status, "lossy", "{observer:?}");
        assert_eq!(ev.gap_classes.observation.causes, ["pid_namespace"]);
        assert_eq!(ev.completeness, "PARTIAL");
        assert_eq!(ev.verdict_detail, VERDICT_CONCRETE_GAP);
        assert_eq!(
            serde_json::to_value(&ev).unwrap()["pid_namespace"]["observer"],
            observer.label()
        );
        let reasons = verdict_reasons(&ev, false);
        assert!(
            reasons.contains(&format!(
                "calls may be missing (observer PID namespace {}",
                observer.label()
            )),
            "{reasons}"
        );
    }
}

/// `docker run` without `--pid=host`: when the evidence says the
/// observer saw only its own container, the `pid_namespace` gap in
/// the report names the container-only view and its remedy — the
/// same plain words as the start warning. Without the flag the
/// gap text stays exactly what it was.
#[test]
fn a_container_only_view_is_named_in_the_report_gap() {
    use crate::pidns::{PidNamespaceEvidence, PidNumbering};
    let mut ev = evidence();
    ev.pid_namespace = PidNamespaceEvidence::of(&PidNumbering {
        observer: crate::pidns::ObserverPidNs::Nested,
        proc_view: crate::pidns::ProcView::Own,
    });
    ev.container_only_view = true;
    ev.verdict();
    assert_eq!(ev.gap_classes.observation.causes, ["pid_namespace"]);
    let reasons = verdict_reasons(&ev, false);
    assert!(
        reasons.contains("only this container is visible"),
        "{reasons}"
    );
    assert!(reasons.contains("--pid=host"), "{reasons}");
    // The flag is render-only: never serialized, never a new cause.
    let value = serde_json::to_value(&ev).unwrap();
    assert!(value.get("container_only_view").is_none(), "{value}");
    let mut plain = evidence();
    plain.pid_namespace = ev.pid_namespace;
    plain.verdict();
    let reasons = verdict_reasons(&plain, false);
    assert!(!reasons.contains("only this container"), "{reasons}");
}
/// M1 (review): an initial observer reading another namespace's /proc
/// (`nsenter -m` without `-p`) is the cause `proc_namespace_mismatch`;
/// a nested observer on a stale host /proc carries both causes.
#[test]
fn a_foreign_proc_is_never_exact_either() {
    use crate::pidns::{ObserverPidNs, PidNamespaceEvidence, PidNumbering, ProcView};
    for (observer, causes) in [
        (ObserverPidNs::Initial, vec!["proc_namespace_mismatch"]),
        (
            ObserverPidNs::Nested,
            vec!["pid_namespace", "proc_namespace_mismatch"],
        ),
    ] {
        let mut ev = evidence();
        ev.pid_namespace = PidNamespaceEvidence::of(&PidNumbering {
            observer,
            proc_view: ProcView::Foreign("/proc/self: gone".into()),
        });
        ev.verdict();
        assert_eq!(ev.gap_classes.observation.status, "lossy");
        assert_eq!(ev.gap_classes.observation.causes, causes);
        assert_eq!(ev.verdict_detail, VERDICT_CONCRETE_GAP);
        assert_eq!(
            serde_json::to_value(&ev).unwrap()["pid_namespace"]["proc_pids"],
            "foreign"
        );
        assert!(verdict_reasons(&ev, false).contains("process numbering is foreign"));
    }
}
/// A NULL function-table entry cannot be called, so no call is missed
/// through it: the published skip is a fact, not an observation gap.
#[test]
fn a_null_table_entry_is_not_an_observation_loss() {
    let mut ev = evidence();
    ev.skipped = vec![SkippedOut {
        name: "C_GetFunctionStatus".into(),
        reason: "null pointer".into(),
    }];
    ev.verdict();
    assert_eq!(ev.completeness, "COMPLETE");
    ev.settle_terminal();
    assert_eq!(ev.verdict_detail, "clean_but_unproven");
    let mut ev = evidence();
    ev.skipped = vec![SkippedOut {
        name: "C_Sign".into(),
        reason: ENTRY_UNAVAILABLE.into(),
    }];
    ev.verdict();
    assert_eq!(ev.verdict_detail, "concrete_gap");
}
#[test]
fn unverified_semantic_authority_alone_forces_partial() {
    let mut ev = evidence();
    ev.semantic_unverified_slots = 1;
    ev.verdict();
    assert_eq!(ev.completeness, "PARTIAL");
    let output = live(
        &reports_fixture(),
        &ev,
        Duration::ZERO,
        "/opt/p11.so",
        "profile",
        CapturePolicy::Allowlisted,
    );
    assert!(
        output.contains(
            "coverage: partial - counts complete since probes attached; mechanisms and sessions of some calls were not read"
        ),
        "{output}"
    );
}
/// Task 1.3 mislabel guard: an admitted scan table carries (file_offset,
/// entry count, linkage kind) from plan into evidence, and a heuristic
/// table with no linkage is named `unknown` — never the PKCS#11 label its
/// ordinals suggest. Only a linkage-or-manifest-authorized table keeps
/// `function_name` names.
#[test]
fn admitted_tables_carry_provenance_and_unlinked_tables_are_unknown() {
    use crate::discovery::identity::ReconciledModule;
    use crate::discovery::scan::{ScannedEntry, ScannedInterface, ScannedModule, ScannedTable};
    use crate::process::{MountNamespaceId, ProcessViewId};
    use scopekit_procfs::maps::{Device, ObjectKey};
    let key = ObjectKey {
        device: Device { major: 8, minor: 1 },
        inode: 42,
    };
    let entry = |name: &'static str, file_offset: u64| ScannedEntry {
        name,
        object: key,
        object_path: "/opt/p11.so".into(),
        file_offset,
    };
    let object = crate::plan::TEST_PINNED_OBJECT;
    let plan = crate::plan::build_from_reconciled_modules(&[ReconciledModule {
        exports: Default::default(),
        getter_present: false,
        witness_fault: false,
        object,
        entry_objects: vec![vec![object, object], vec![object]],
        forward_verified: vec![vec![false, false], vec![false]],
        scanned: ScannedModule {
            table_decode_attempted: false,
            key_is_identity: false,
            module_hint: None,
            mapped_identity: None,
            double_loaded: false,
            same_file_loads: 1,
            pre_copy_up: None,
            view: ProcessViewId::for_test(0),
            mount_namespace: MountNamespaceId {
                device: 1,
                inode: 1,
            },
            key,
            path: "/opt/p11.so".into(),
            tables_scan_finished: false,
            tables_decode_stopped: false,
            decoder_abi: Some(scopekit_elf::ElfAbi::Lp64),
            exports: vec!["C_GetFunctionList".into()],
            tables: vec![
                ScannedTable {
                    version: (2, 40),
                    walk: "full",
                    entries: vec![entry("C_Sign", 0x10), entry("C_Verify", 0x18)],
                    null_entries: vec!["C_GetFunctionStatus"],
                    unpinned: vec![],
                    address: 0x7000,
                    file_offset: Some(0x100),
                    live_return: false,
                    manifest_supported: false,
                    extension_impossible: false,
                },
                ScannedTable {
                    version: (2, 40),
                    walk: "full",
                    entries: vec![entry("C_Encrypt", 0x20)],
                    null_entries: vec![],
                    unpinned: vec![],
                    address: 0x8000,
                    file_offset: Some(0x200),
                    live_return: false,
                    manifest_supported: false,
                    extension_impossible: false,
                },
            ],
            interfaces: vec![ScannedInterface {
                index: 0,
                name_class: "exact_standard",
                name_lossy: None,
                name_private: Some(b"PKCS 11".to_vec()),
                flags: 0,
                table: Some(1),
            }],
        },
    }]);
    assert_eq!(plan.slots.len(), 3);
    let names_of = |offset: u64| {
        plan.slots
            .iter()
            .find(|slot| slot.file_offset == offset)
            .unwrap()
            .names
            .clone()
    };
    assert_eq!(names_of(0x10), ["unknown"]);
    assert_eq!(names_of(0x18), ["unknown"]);
    assert_eq!(names_of(0x20), ["C_Encrypt"]);
    let tables = &plan.modules[0].tables;
    assert_eq!(tables.len(), 2);
    assert_eq!(tables[0].file_offset, Some(0x100));
    assert_eq!(tables[0].entries, 2);
    assert_eq!(tables[0].linkage, "heuristic");
    assert_eq!(tables[1].file_offset, Some(0x200));
    assert_eq!(tables[1].entries, 1);
    assert_eq!(tables[1].linkage, "interface");
    // The null slot of the unlinked table stays a null fact without
    // claiming which function was null.
    assert!(
        plan.skipped
            .iter()
            .any(|skip| skip.subject == "unknown" && skip.reason == "null pointer"),
        "{:?}",
        plan.skipped
    );
    // Provenance reaches rendered evidence as JSON keys, not comments.
    let mut discovered = discovered_fixture();
    discovered.tables = tables.clone();
    let value = serde_json::to_value(&discovered).unwrap();
    assert_eq!(value["tables"][0]["file_offset"], 0x100);
    assert_eq!(value["tables"][0]["entries"], 2);
    assert_eq!(value["tables"][0]["linkage"], "heuristic");
    assert_eq!(value["tables"][1]["file_offset"], 0x200);
    assert_eq!(value["tables"][1]["linkage"], "interface");
}
#[test]
fn scan_only_count_only_event_keeps_aggregate_output_and_no_semantic_payload() {
    use crate::discovery::identity::ReconciledModule;
    use crate::discovery::scan::{ScannedEntry, ScannedModule, ScannedTable};
    use crate::process::{MountNamespaceId, ProcessViewId};
    use p11scope_ebpf_common::{Event, SlotSemantics, bucket_of, capture};
    use scopekit_procfs::maps::{Device, ObjectKey};
    let key = ObjectKey {
        device: Device { major: 8, minor: 1 },
        inode: 42,
    };
    let plan = crate::plan::build_from_reconciled_modules(&[ReconciledModule {
        exports: Default::default(),
        getter_present: false,
        witness_fault: false,
        object: crate::plan::TEST_PINNED_OBJECT,
        entry_objects: vec![vec![crate::plan::TEST_PINNED_OBJECT]],
        forward_verified: vec![vec![false]],
        scanned: ScannedModule {
            table_decode_attempted: false,
            key_is_identity: false,
            module_hint: None,
            mapped_identity: None,
            double_loaded: false,
            same_file_loads: 1,
            pre_copy_up: None,
            view: ProcessViewId::for_test(0),
            mount_namespace: MountNamespaceId {
                device: 1,
                inode: 1,
            },
            key,
            path: "/opt/p11.so".into(),
            tables_scan_finished: false,
            tables_decode_stopped: false,
            decoder_abi: Some(scopekit_elf::ElfAbi::Lp64),
            exports: vec!["C_GetFunctionList".into()],
            tables: vec![ScannedTable {
                version: (2, 40),
                walk: "full",
                entries: vec![ScannedEntry {
                    name: "C_OpenSession",
                    object: key,
                    object_path: "/opt/p11.so".into(),
                    file_offset: 0x10,
                }],
                null_entries: vec![],
                unpinned: vec![],
                address: 0x7000,
                file_offset: Some(0),
                live_return: false,
                manifest_supported: false,
                extension_impossible: false,
            }],
            interfaces: vec![],
        },
    }]);
    assert_eq!(plan.entries_seen, 1);
    assert_eq!(plan.slots.len(), 1);
    assert_eq!(plan.slots[0].semantics, SlotSemantics::COUNT_ONLY);
    assert!(!plan.slots[0].semantic_authorized);
    let mut state = crate::semantics::State::with_policy(&plan, CapturePolicy::Allowlisted);
    let hostile = |index, rv| Event {
        ts_ns: index * 1_000,
        duration_ns: 100,
        pid_tgid: (100u64 << 32) | 1,
        cgroup_id: 7,
        session: 0xdead_beef,
        mechanism: 0xa11c_e000_0000_0000,
        capture: capture::MECHANISM_VALUE,
        rv,
        p0: 0xa11c_e000_0000_0001,
        p1: 0xa11c_e000_0000_0002,
        p2: 0xa11c_e000_0000_0003,
        slot: 0,
        user_type: 0xa11c_e004,
        shape: shape::GCM,
        attr_types: [0xa11c_e005; 8],
        attr_count: 8,
        attr_total: 9,
        attr_bools: 0xff,
        attr_bools_seen: 0xff,
        ..Event::default()
    };
    let events: Vec<_> = (0..25u64)
        .map(|index| {
            hostile(
                index,
                if index < 17 {
                    0
                } else if index < 20 {
                    pkcs11_types::CkRv::GENERAL_ERROR.0
                } else {
                    pkcs11_types::CkRv::PENDING.0
                },
            )
        })
        .collect();
    let mut tracer = crate::trace::Tracer::new(&plan);
    let lines: Vec<_> = events
        .iter()
        .map(|event| tracer.on_event(event, &mut state))
        .collect();
    let mut report = report("C_OpenSession", 25, 0, false);
    report.semantic_authorized = false;
    report.module = Some(crate::plan::ModuleId(0));
    report.errors = 3;
    report.total_ns = 2_500;
    report.max_ns = 100;
    report.buckets[bucket_of(100) as usize] = 25;
    report.rv_counts.insert(0, 17);
    report
        .rv_counts
        .insert(pkcs11_types::CkRv::GENERAL_ERROR.0, 3);
    report.rv_counts.insert(pkcs11_types::CkRv::PENDING.0, 5);
    let observed_rvs =
        events
            .iter()
            .fold(std::collections::BTreeMap::new(), |mut counts, event| {
                counts
                    .entry(event.rv)
                    .and_modify(|count: &mut u64| *count = count.saturating_add(1))
                    .or_insert(1);
                counts
            });
    assert_eq!(report.rv_counts, observed_rvs);
    assert_eq!(
        report.errors,
        events
            .iter()
            .filter(|event| { event.rv != 0 && event.rv != pkcs11_types::CkRv::PENDING.0 })
            .count() as u64
    );
    assert_eq!(
        report.total_ns,
        events.iter().map(|event| event.duration_ns).sum::<u64>()
    );
    assert_eq!(
        report.max_ns,
        events.iter().map(|event| event.duration_ns).max().unwrap()
    );
    let mut ev = evidence();
    ev.table_entries = plan.entries_seen;
    ev.slots = plan.slots.len();
    ev.active_slots = ev.slots;
    ev.attached_probes = 2;
    ev.semantic_unverified_slots = 1;
    ev.surfaces = plan.surfaces.clone();
    let discovered = &mut ev.discovery.modules[0];
    discovered.dev = (key.device.major, key.device.minor);
    discovered.ino = key.inode;
    discovered.path = plan.modules[0].path.clone();
    discovered.objects[0].dev = discovered.dev;
    discovered.objects[0].ino = discovered.ino;
    discovered.objects[0].path = discovered.path.clone();
    discovered.tables = plan.modules[0].tables.clone();
    discovered.interfaces = plan.modules[0].interfaces;
    ev.verdict();
    assert_eq!(
        state.cgroups()[&7].calls,
        report.calls,
        "the fixture must send every aggregate call through State"
    );
    assert_eq!(state.cgroups()[&7].errors, report.errors);
    assert!(state.mechanisms().is_empty());
    assert_eq!(state.sessions(), crate::semantics::SessionStats::default());
    assert!(state.logins().is_empty());
    assert!(state.templates().is_empty());
    assert_eq!(
        ev.surfaces[0].functions, ev.table_entries,
        "the scan table, surface, and public table-entry count must agree"
    );
    assert_eq!(ev.discovery.modules[0].tables, plan.modules[0].tables);
    assert_eq!(lines.len(), report.calls as usize);
    for (event, line) in events.iter().zip(&lines) {
        let rv = match event.rv {
            0 => "CKR_OK",
            value if value == pkcs11_types::CkRv::GENERAL_ERROR.0 => "CKR_GENERAL_ERROR",
            value if value == pkcs11_types::CkRv::PENDING.0 => "CKR_PENDING",
            value => unreachable!("unexpected fixture RV {value:#x}"),
        };
        // Task 1.3: the scan-only table is unlinked, so the trace never
        // names the slot — it shows the ordinal that reached it as a
        // numbered unnamed function (review answer (c)); the counts
        // and RVs are retained unchanged, with no per-line marker
        // (the header says once that unverified calls are not
        // decoded).
        let ordinal = crate::discovery::scan::standard_ordinal("C_OpenSession").unwrap();
        assert_eq!(
            &line[15..],
            format!(
                " Unknown executable (PID 100, TID 1) function #{ordinal} (unnamed) -> {rv} 100ns"
            ),
            "the generated trace must retain every aggregate RV without semantic payload"
        );
    }
    let profile = profile_json(
        &[report],
        VersionedEvidence::wrap(&ev),
        &state,
        &capture_fixture(),
        false,
    );
    assert_eq!(profile["evidence"]["completeness"], "PARTIAL");
    assert_eq!(
        profile["evidence"]["discovery"][0]["sources"],
        serde_json::json!(["scan"])
    );
    let function = &profile["functions"][0];
    assert_eq!(function["calls"], 25);
    assert_eq!(function["errors"], 3);
    assert_eq!(function["pending_returns"], 5);
    assert_eq!(
        function["rv_counts"],
        serde_json::json!({
            "0x0000000000000000": 17,
            "0x0000000000000005": 3,
            "0x0000000000000204": 5,
        })
    );
    assert_eq!(
        function["latency_ns"],
        serde_json::json!({
            "approximate": true,
            "p50": 64,
            "p95": 64,
            "p99": 64,
            "total": 2_500,
            "max": 100,
        })
    );
    assert_eq!(profile["mechanisms"], serde_json::json!([]));
    assert_eq!(
        profile["sessions"],
        serde_json::json!({
            "opened": 0,
            "inherited": 0,
            "closed": 0,
            "async_opened": 0,
            "peak_concurrent": 0,
            "balance": 0,
        })
    );
    assert_eq!(profile["logins"], serde_json::json!({}));
    assert_eq!(profile["templates"]["operations"], serde_json::json!([]));
    assert_eq!(profile["cgroups"][0]["calls"], 25);
    assert_eq!(profile["cgroups"][0]["errors"], 3);
    assert_eq!(profile["cgroups"][0]["mechanisms"], serde_json::json!([]));
    let rendered = format!("{profile}\n{}", lines.join("\n"));
    for value in [
        events[0].session,
        events[0].mechanism,
        events[0].p0,
        events[0].p1,
        events[0].p2,
        u64::from(events[0].user_type),
        events[0].attr_types[0],
    ] {
        for spelling in [
            value.to_string(),
            format!("0x{value:x}"),
            format!("0x{value:016x}"),
        ] {
            assert!(
                !rendered.contains(&spelling),
                "scan-only semantic payload leaked: {spelling} in {rendered}"
            );
        }
    }
}
#[test]
fn a_capture_that_discovered_nothing_is_never_complete() {
    let mut ev = evidence();
    ev.discovery.modules.clear();
    ev.verdict();
    assert_eq!(
        ev.completeness, "PARTIAL",
        "no modules => nothing was observed"
    );
}
/// The sibling of the rule above: a module was discovered, but nothing in it
/// could be attached. No attach failed (none was attempted) and a scan that
/// decoded no table produces no skips either.
#[test]
fn a_capture_that_attached_nothing_is_never_complete() {
    let mut ev = evidence();
    ev.slots = 0;
    ev.active_slots = 0;
    ev.attached_probes = 0;
    ev.verdict();
    assert_eq!(
        ev.completeness, "PARTIAL",
        "no slots => nothing was observed"
    );
}
#[test]
fn discovery_gaps_each_force_partial() {
    for mutate in [
        (|e: &mut Evidence| e.discovery.conflicts = 1) as fn(&mut Evidence),
        |e: &mut Evidence| e.discovery.uncorroborated = 1,
        |e: &mut Evidence| e.discovery.module_ambiguous = 1,
        |e: &mut Evidence| {
            e.discovery.modules_skipped.push(SkippedOut {
                name: "/opt/x.so".into(),
                reason: "capacity".into(),
            })
        },
        // An admitted provider whose growth did not fit stays attached
        // but is only partially covered (G-03).
        |e: &mut Evidence| {
            e.discovery.modules_skipped.push(SkippedOut {
                name: "/opt/grown.so".into(),
                reason: GROWTH_OMISSION_RECORD.into(),
            })
        },
        // Only `--pid` gets this transitively from `slots == 0`: a cgroup
        // with one readable and one unreadable process still plans slots.
        |e: &mut Evidence| e.discovery.scan_unavailable = Some("ptrace".into()),
    ] {
        let mut ev = evidence();
        mutate(&mut ev);
        ev.verdict();
        assert_eq!(ev.completeness, "PARTIAL");
    }
}
/// Proven pure-prearm module-only shape: one prearm-sourced module,
/// mode stamped, no filed gap.
fn module_only_proved_evidence() -> Evidence {
    let mut module = discovered_fixture();
    module.sources = vec!["prearm"];
    module.tables = vec![];
    module.unobserved_windows = Some(vec![]);
    let mut ev = evidence();
    ev.discovery.modules = vec![module];
    ev.discovery.discovery_mode = Some("module-only".to_string());
    ev
}
/// Interface selection has NO module-only carve: an unresolved
/// standard export gates even for a proven pure-prearm module.
#[test]
fn module_only_interface_selection_has_no_carve() {
    let mut ev = module_only_proved_evidence();
    ev.interface_selection.standard_exports = vec![StandardExport {
        module: 0,
        status: "unresolved",
    }];
    ev.verdict();
    assert_eq!(ev.completeness, "PARTIAL", "proven export still gates");
    assert!(
        ev.gap_classes
            .observation
            .causes
            .contains(&"interface_selection"),
        "{:?}",
        ev.gap_classes.observation.causes
    );
}
/// Semantic-unverified slots have NO module-only carve: the honest
/// count gates attribution even for a proven pure-prearm module.
#[test]
fn module_only_semantic_unverified_slots_still_gate() {
    let mut ev = module_only_proved_evidence();
    ev.semantic_unverified_slots = 2;
    ev.verdict();
    assert_eq!(ev.completeness, "PARTIAL");
    assert!(
        ev.gap_classes
            .attribution
            .causes
            .contains(&"semantic_unverified_slots")
    );
}
/// Global loss counters have NO module-only verdict carve: a
/// per-module attach proof cannot prove a global loss hid nothing.
#[test]
fn module_only_proved_shape_keeps_global_loss_causes() {
    let mut mutations: Vec<fn(&mut Evidence)> = vec![
        |e: &mut Evidence| e.discovery.scan_unavailable = Some("ptrace".into()),
        |e: &mut Evidence| e.discovery_ring_loss = 1,
        |e: &mut Evidence| e.unseen = p11scope_unseen::Unseen::new(&[], &[], 1),
        |e: &mut Evidence| e.unprotected_live_windows = 1,
    ];
    for mutate in mutations.drain(..) {
        let mut ev = module_only_proved_evidence();
        mutate(&mut ev);
        ev.verdict();
        assert_eq!(ev.completeness, "PARTIAL", "global loss still gates");
    }
}

/// A changing library files a row with a finite reason: the report says
/// which library is changing instead of a generic unavailable step.
#[test]
fn a_changing_library_row_keeps_its_finite_reason() {
    use crate::discovery::scan::Skipped;
    let row = capture_skipped_out(&Skipped {
        subject: "/private/CHANGING_SUBJECT_SENTINEL.so".into(),
        reason: p11scope_providers::FileRefusal::StillChanging.text().into(),
    });
    assert_eq!(row.name, "discovery subject");
    assert_eq!(
        row.reason,
        p11scope_providers::FileRefusal::StillChanging.text()
    );
}
