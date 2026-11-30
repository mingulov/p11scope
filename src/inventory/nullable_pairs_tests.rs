//! SPDX-License-Identifier: GPL-3.0-or-later
//! SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
//! None/Some inventory document pairs for real-validator schema checks.
//!
//! Each test renders full inventory documents through the production
//! serializers ([`render_json_from_presentation`] plus the native and
//! identity observation notes, exactly as `finish_output` assembles
//! them) and checks them into `tests/fixtures/nullable-pairs/`. The
//! Python nullable-pairs suite validates every fixture with a real
//! JSON Schema 2020-12 validator, so a schema clause that rejects
//! producer output fails there.
//!
//! Design: the None document carries null at every nullable site the
//! producer can null, and omits every conditional key without nullable
//! children; the harness-built members it cannot host are added as
//! explicit rows (a second edge/module/caller per alternate shape, so
//! no per-row tension exists). The Some document populates every
//! option and conditional. Three deviations from literal
//! all-None/all-Some are forced by producer-real shapes: provider
//! reasons (refused in None, success in Some), caller metadata
//! reasons (pending nulls in None, sampled values in Some), and
//! scope (system nulls in None, pid strings in Some).
//! Fixtures are blessed with `BLESS=1`; otherwise regeneration must
//! match the committed bytes exactly.

use super::{note_identity_observation, note_native_observation, render_json_from_presentation};
use crate::attach::BackendSelection;
use crate::discovery::caller_registry::{
    AdmissionChange, AdmissionState, BudgetRefusal, CallerId, CallerLifecycle, ExeIdentity,
    ImageAuthority, LauncherAncestor, NoteKind, UnknownReason, UseCoverage,
};
use crate::discovery::inventory_workload::{Harness, ScaleSpec};
use crate::inspect_system::{IdentityBackend, IdentitySummary};
use crate::inventory_capture::{LaneBackend, LaneSummary, LifecycleTally};
use crate::inventory_present::{
    EdgeSemanticsView, GapView, InstanceSemanticView, InstanceView, MechanismView, NoteView,
    OperationsView, Presentation,
};
use crate::inventory_provider_info::ProviderInfo;

fn check_pair(name: &str, value: &serde_json::Value) {
    let dir =
        std::path::PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("tests/fixtures/nullable-pairs");
    let path = dir.join(format!("{name}.json"));
    let text = serde_json::to_string_pretty(value).expect("pair serializes") + "\n";
    if std::env::var("BLESS").is_ok() {
        std::fs::create_dir_all(&dir).expect("fixture dir");
        std::fs::write(&path, &text).expect("write fixture");
    } else {
        let committed =
            std::fs::read_to_string(&path).expect("committed fixture exists; BLESS=1 to create");
        assert_eq!(
            committed, text,
            "fixture drift for {name}; re-bless with BLESS=1"
        );
    }
}

fn base_presentation(scope: &str) -> Presentation {
    let mut harness =
        Harness::new(crate::discovery::caller_registry::RegistryLimits::default_limits()).unwrap();
    harness.stage_scale(&ScaleSpec {
        name: "nullable-pairs",
        callers: 3,
        modules: 3,
        edges_per_caller: 2,
        endpoints_per_module: 2,
        first_pid: 91_000,
    });
    harness.commit();
    Presentation::capture(harness.coordinator(), scope, 1_000_000, 2_000_000, 3)
}

fn lane_none() -> LaneSummary {
    LaneSummary {
        retirement: crate::inventory_capture::Retirement::Unsettled(
            "fixture: stop budget passed".to_string(),
        ),
        backend: LaneBackend {
            selection: BackendSelection::Auto,
            backend: crate::attach::AttachBackend::Multi,
            fallback: None,
            scope_filter: crate::inventory_capture::ScopeFilter::None,
        },
        passes: 3,
        attached: 4,
        failed: 0,
        lifecycle: LifecycleTally::default(),
        lifecycle_high_water_bytes: None,
    }
}

fn lane_some() -> LaneSummary {
    LaneSummary {
        retirement: crate::inventory_capture::Retirement::Unsettled(
            "fixture: stop budget passed".to_string(),
        ),
        backend: LaneBackend {
            selection: BackendSelection::Auto,
            backend: crate::attach::AttachBackend::Singles,
            fallback: Some("fixture: functional probe refused multi".to_string()),
            scope_filter: crate::inventory_capture::ScopeFilter::PerfTaskAndBpf,
        },
        passes: 3,
        attached: 4,
        failed: 0,
        lifecycle: LifecycleTally {
            records: 12,
            ring_loss: 0,
            malformed: 0,
            failed_quanta: 0,
            recovery_rescans: 0,
        },
        lifecycle_high_water_bytes: None,
    }
}

fn pin_pid_namespace(document: &mut serde_json::Value) {
    // PidNamespaceEvidence renders host namespace labels that vary
    // between bare-metal and container runs. Pin the values so the
    // fixture is byte-stable; the shape (keys, enums) stays
    // serializer-real, and none of these leaves is nullable.
    document["pid_namespace"] = serde_json::json!({
        "observer": "initial",
        "kernel_pids": "initial",
        "proc_pids": "observer",
    });
}

fn finish_native(
    view: &Presentation,
    lane: &LaneSummary,
    identity: Option<&IdentitySummary>,
) -> serde_json::Value {
    let mut document = render_json_from_presentation(view);
    note_native_observation(&mut document, lane);
    if let Some(identity) = identity {
        note_identity_observation(&mut document, identity);
    }
    pin_pid_namespace(&mut document);
    document
}

fn departed_nulls(
    authority: ImageAuthority,
    lifecycle: CallerLifecycle,
) -> crate::discovery::caller_registry::DepartedUse {
    use crate::discovery::caller_registry::DepartedUse;
    DepartedUse {
        first_ns: 10,
        callers: 1,
        edges: 1,
        entries: 51,
        entries_saturated: 0,
        entries_observed: 51,
        entries_first_min_ns: None,
        entries_last_max_ns: None,
        entries_in_flight: 0,
        logical_entries: 51,
        forwarding_entries: 0,
        entry_observation: Default::default(),
        coverage_counted: 1,
        coverage_witnessed: 0,
        coverage_watched_no_use: 0,
        coverage_lossy: 0,
        coverage_pid_exit: 0,
        coverage_unknown: Default::default(),
        coverage_since_min_ns: None,
        coverage_until_max_ns: None,
        coverage_first_min_ns: None,
        mapping_mapped: 1,
        mapping_ended: 0,
        mapping_uncertain: 0,
        mapping_deep_scan: 0,
        mapping_maps_match: 1,
        mapping_interruptions: 0,
        mapping_first_min_ns: None,
        mapping_last_max_ns: None,
        mapping_reasons: Default::default(),
        mapping_reasons_overflow: 0,
        semantic_labels: Default::default(),
        semantic_unknown_edges: 0,
        mechs: Default::default(),
        mechs_overflow: 0,
        mechs_overflow_calls: 0,
        mechs_overflow_errors: 0,
        operations: Default::default(),
        has_claims: false,
        instances_folded: 2,
        instances_observed: 2,
        instances_uncertain: 0,
        instances_retired: 0,
        instances_settled_live: 2,
        instance_reasons: Default::default(),
        instance_null_reasons: 0,
        instance_first_min_ns: None,
        instance_last_max_ns: None,
        instance_api_returns: 0,
        instance_api_returns_saturated_rows: 0,
        instance_historical_only_returns: 0,
        instance_lossy_rows: 0,
        instance_loss_reasons: Default::default(),
        instance_semantic_unknown_edges: 0,
        identities: [
            (
                CallerId(99),
                crate::discovery::caller_registry::DepartedIdentity {
                    caller: CallerId(99),
                    pid: 4242,
                    start_time: None,
                    incarnation: 1,
                    exe: None,
                    authority,
                    lifecycle,
                    lifecycle_reason: None,
                    first_seen_ns: 11,
                    last_seen_ns: 12,
                    exec_observed: false,
                    metadata_status: None,
                },
            ),
            (
                CallerId(98),
                crate::discovery::caller_registry::DepartedIdentity {
                    caller: CallerId(98),
                    pid: 4243,
                    start_time: None,
                    incarnation: 1,
                    exe: Some(ExeIdentity {
                        dev: 8,
                        ino: 55,
                        mtime_secs: 0,
                        mtime_nanos: 0,
                        path: None,
                    }),
                    authority,
                    lifecycle,
                    lifecycle_reason: None,
                    first_seen_ns: 11,
                    last_seen_ns: 12,
                    exec_observed: false,
                    metadata_status: None,
                },
            ),
        ]
        .into_iter()
        .collect(),
        identities_saturated: false,
        identities_dropped: 0,
        folded_instances: Default::default(),
        folded_instances_saturated: false,
        folded_instances_dropped: 0,
    }
}

fn pin_observation_times(view: &mut Presentation) {
    // The harness stamps wall-clock instants here; pin fixed values so
    // fixtures are byte-stable across runs and hosts.
    for caller in view.callers.iter_mut() {
        caller.first_seen_ns = 101;
        caller.last_seen_ns = 202;
    }
    for edge in view.edges.iter_mut() {
        edge.mapping_first_seen_ns = 303;
        edge.mapping_last_seen_ns = 404;
    }
    for instance in view.instances.iter_mut() {
        instance.first_seen_ns = 505;
        instance.last_seen_ns = 606;
    }
}

fn none_presentation() -> Presentation {
    let mut view = base_presentation("system");
    pin_observation_times(&mut view);
    // --- callers: every Option None; c1 hosts object-valued nulls. ---
    for caller in view.callers.iter_mut() {
        caller.start_time = None;
        caller.app_hint = None;
        caller.launched_by_unit = None;
        caller.lifecycle_reason = None;
    }
    view.callers[0].exe = None;
    view.callers[0].launched_by.clear();
    view.callers[0].launcher_gap = None;
    view.callers[1].exe = Some(ExeIdentity {
        dev: 8,
        ino: 100,
        mtime_secs: 0,
        mtime_nanos: 0,
        path: None,
    });
    view.callers[1].launched_by = vec![
        LauncherAncestor {
            pid: 1,
            start_time: None,
            exe: None,
            label: None,
            exe_gap: Some("fixture: exe unreadable"),
        },
        LauncherAncestor {
            pid: 400,
            start_time: None,
            exe: Some("/sbin/init".to_string()),
            label: None,
            exe_gap: None,
        },
    ];
    view.callers[1].launcher_gap = None;
    view.callers[2].exe = None;
    view.callers[2].launched_by.clear();
    view.callers[2].launcher_gap = None;
    let c1 = view.callers[1].id;
    view.caller_metadata = crate::caller_metadata::runtime::MetadataFrame::for_test(&[(
        c1,
        crate::caller_metadata::presentation::CallerMetadata::pending(),
    )]);
    // --- modules: m0 nulls + departed object, m1 alternates, m2 bare. ---
    for module in view.modules.iter_mut() {
        module.sha256 = None;
        module.build_id = None;
        module.identity_source = None;
        module.admission_class = None;
        module.admission_endpoints = None;
        module.admission_history.clear();
        module.unbound_use = None;
        module.init.last_error_rv = None;
        module.provider_info = None;
    }
    view.modules[0].departed_use = Some(departed_nulls(
        view.callers[0].authority,
        view.callers[0].lifecycle,
    ));
    view.modules[1].departed_use = None;
    // Unbound images key on an attach-private domain cookie, so rows
    // cannot be built here; the v072-churn fixture (validated by the
    // suite) carries unbound executable rows instead.
    view.modules[1].unbound_use = Some(Default::default());
    view.modules[1].init.last_error_rv = Some(crate::inventory_present::InitErrorView {
        rv: 7,
        rv_hex: "0x7".to_string(),
        name: None,
    });
    view.modules[1].provider_info = Some(ProviderInfo {
        cryptoki_major: 2,
        cryptoki_minor: 40,
        manufacturer: None,
        manufacturer_reason: Some("non_utf8_bytes"),
        description: None,
        description_reason: Some("non_utf8_bytes"),
        flags: 0,
        library_major: 2,
        library_minor: 6,
    });
    let mut folded_mechs = departed_nulls(
        view.callers[0].authority,
        view.callers[0].lifecycle,
    );
    folded_mechs.mechs = [(
        0xDEAD_BEEFu64,
        crate::discovery::caller_registry::FoldedMech {
            returns: [0xDEADu64].into_iter().collect(),
            ..Default::default()
        },
    )]
    .into_iter()
    .collect();
    folded_mechs.identities.clear();
    view.modules[2].departed_use = Some(folded_mechs);
    // --- edges: one coverage variant each; mechanisms/operations split. ---
    view.edges[0].coverage = UseCoverage::Unknown(UnknownReason::ScanOnly);
    view.edges[0].mapping_reason = None;
    view.edges[0].entry_first_seen_ns = None;
    view.edges[0].entry_last_seen_ns = None;
    view.edges[0].semantics.mechanisms.clear();
    view.edges[0].semantics.operations = None;
    view.edges[1].coverage = UseCoverage::Counted {
        since_ns: 100,
        lossy: false,
        pid_exit: false,
    };
    view.edges[1].mapping_reason = None;
    view.edges[1].entry_first_seen_ns = None;
    view.edges[1].entry_last_seen_ns = None;
    view.edges[1].semantics.mechanisms = vec![MechanismView {
        id: 0xDEAD_BEEF,
        name: None,
        operations: vec!["sign"],
        calls: 2,
        errors: 0,
        last_seen_ns: 9,
        functions: vec!["C_Sign".to_string()],
        returns: vec![0, 0xDEAD],
        truncated: false,
    }];
    view.edges[1].semantics.operations = None;
    view.edges[2].coverage = UseCoverage::WatchedNoUse {
        since_ns: 50,
        until_ns: None,
    };
    view.edges[2].mapping_reason = None;
    view.edges[2].entry_first_seen_ns = None;
    view.edges[2].entry_last_seen_ns = None;
    view.edges[2].semantics.mechanisms.clear();
    view.edges[2].semantics.operations = None;
    // --- rows: gaps, notes, prearm, instances, semantic edges. ---
    view.gaps = vec![GapView {
        caller: None,
        module: None,
        pid: None,
        subject: "fixture gap".to_string(),
        reason: "fixture reason".to_string(),
        budget: None,
        repeats: 1,
    }];
    view.instances = vec![InstanceView {
        id: crate::discovery::caller_registry::instance_input::RegistryInstanceId::from_raw(8),
        caller: view.callers[0].id,
        module: view.modules[0].id,
        state: crate::discovery::caller_registry::instance_input::InstanceLifecycle::Uncertain,
        reason: None,
        first_seen_ns: 13,
        last_seen_ns: 14,
    }];
    view.semantic_edges = vec![
        InstanceSemanticView {
            instance:
                crate::discovery::caller_registry::instance_input::RegistryInstanceId::from_raw(8),
            caller: view.callers[0].id,
            module: view.modules[0].id,
            api_returns: None,
            saturated: false,
            historical_only_returns: 0,
            semantics: EdgeSemanticsView {
                label: "unknown",
                mechanisms: Vec::new(),
                operations: None,
            },
            lossy: false,
            reasons: Vec::new(),
        },
        InstanceSemanticView {
            instance:
                crate::discovery::caller_registry::instance_input::RegistryInstanceId::from_raw(9),
            caller: view.callers[1].id,
            module: view.modules[1].id,
            api_returns: None,
            saturated: false,
            historical_only_returns: 0,
            semantics: EdgeSemanticsView {
                label: "unknown",
                mechanisms: vec![MechanismView {
                    id: 0xDEAD_BEEF,
                    name: None,
                    operations: vec!["sign"],
                    calls: 1,
                    errors: 0,
                    last_seen_ns: 9,
                    functions: Vec::new(),
                    returns: vec![0xDEAD],
                    truncated: false,
                }],
                operations: None,
            },
            lossy: false,
            reasons: Vec::new(),
        },
    ];
    view.notes = vec![
        NoteView {
            kind: NoteKind::ActivationDeferred,
            caller: None,
            module: None,
            pid: None,
            subject: "fixture note".to_string(),
            reason: "fixture reason".to_string(),
            repeats: 1,
        },
        NoteView {
            kind: NoteKind::ActivationUnsettled,
            caller: Some(view.callers[0].id),
            module: None,
            pid: None,
            subject: "fixture note".to_string(),
            reason: "fixture reason".to_string(),
            repeats: 2,
        },
    ];
    view.notes_suppressed = 0;
    view.prearm = vec![
        crate::discovery::engine::inventory_coordinator::PrearmReportRow {
            path: "/fixture/m0.so".to_string(),
            dev: (8, 1),
            ino: 100,
            sha256: None,
            mapped: false,
            watch: None,
            attached_at_ns: None,
            unobserved_windows: None,
        },
        crate::discovery::engine::inventory_coordinator::PrearmReportRow {
            path: "/fixture/m1.so".to_string(),
            dev: (8, 1),
            ino: 101,
            sha256: Some("0".repeat(64)),
            mapped: true,
            watch: Some(crate::render::PrearmWatch {
                since_ns: None,
                state: crate::render::PrearmWatchState::Armed,
                until_ns: None,
                ended_by: None,
                changed: None,
            }),
            attached_at_ns: Some(123),
            unobserved_windows: Some(vec![crate::render::UnobservedWindow {
                start_ns: 1,
                end_ns: 2,
                reason: crate::render::UnobservedReason::PreAttach,
            }]),
        },
    ];
    view.budgets.preadmission = None;
    view.semantic_capture.final_drain = None;
    view.object_observations =
        crate::key_operation_projection::ObjectObservations::unavailable(1, "journal_unavailable");
    // Refused token rows (nulls); omission is covered by real captures.
    view.provider_observations = Some(crate::inventory_provider_info::ProviderObservations {
        tokens: vec![crate::inventory_provider_info::TokenRow {
            module: view.modules[0].id,
            caller: view.callers[0].id,
            slot: 3,
            manufacturer: None,
            manufacturer_reason: Some("non_utf8_bytes"),
            model: None,
            model_reason: Some("non_utf8_bytes"),
            hardware_major: 2,
            hardware_minor: 40,
            firmware_major: 2,
            firmware_minor: 6,
            flags: 0,
            pin_min_len: 4,
            pin_max_len: 255,
            completions: 1,
            changes: 0,
            instance: None,
        }],
        mechanisms: vec![crate::inventory_provider_info::MechanismRow {
            module: view.modules[0].id,
            caller: view.callers[0].id,
            slot: 3,
            mechanism: 0x1087,
            min_key_size: 16,
            max_key_size: 32,
            flags: 0,
            completions: 1,
            changes: 0,
            instance: None,
        }],
        gaps: Default::default(),
    });
    view.excluded_modules.clear();
    view.unmatched_excludes.clear();
    view.unmatched_forwarding.clear();
    view.unmatched_modules.clear();
    view.instance_reload_not_excluded = None;
    view.joint_audit_subjects = None;
    view
}

#[test]
fn inventory_none_pair() {
    let view = none_presentation();
    let document = finish_native(
        &view,
        &lane_none(),
        Some(&IdentitySummary {
            backend: IdentityBackend::Userspace,
            fallback: None,
        }),
    );
    assert!(
        document["observation"]["attach"]["scope_filter"].is_null(),
        "system scope renders null scope_filter"
    );
    check_pair("inventory-none", &document);
}

#[test]
fn inventory_scan_pair() {
    // Scan-lane shape: identical members, but no native observation
    // note (the scan lane never attaches) and a system identity note.
    let view = none_presentation();
    let mut document = render_json_from_presentation(&view);
    note_identity_observation(
        &mut document,
        &IdentitySummary {
            backend: IdentityBackend::Userspace,
            fallback: None,
        },
    );
    pin_pid_namespace(&mut document);
    assert!(
        document["observation"].get("attach").is_none(),
        "scan lane omits attach"
    );
    check_pair("inventory-scan", &document);
}

fn sampled_metadata(
    path: &str,
    revision: u64,
) -> crate::caller_metadata::presentation::CallerMetadata {
    use crate::caller_metadata::acquisition::{NumericAbsence, SampleValidity, UncommittedSample};
    let bytes = format!("0::/{path}\n").into_bytes();
    let membership = crate::caller_metadata::parse_cgroup_membership(&bytes);
    let now = std::time::Instant::now();
    let sample = UncommittedSample {
        membership,
        validity: SampleValidity::EndpointSampleOnly,
        numeric: NumericAbsence::NamespaceUnresolved,
        started: now,
        ended: now,
    };
    crate::caller_metadata::presentation::CallerMetadata::sampled(
        revision,
        21_000_000_000,
        21_000_020_000,
        &sample,
    )
}

fn some_presentation() -> Presentation {
    let mut view = base_presentation("pid:4242");
    pin_observation_times(&mut view);
    let docker_id = "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef";
    let pod_uid = "12345678-1234-abcd-9876-1234567890ab";
    for (index, caller) in view.callers.iter_mut().enumerate() {
        let slot = index as u64;
        caller.start_time = Some(1000 + slot);
        caller.exe = Some(ExeIdentity {
            dev: 8,
            ino: 100 + slot,
            mtime_secs: 10,
            mtime_nanos: 20,
            path: Some(format!("/usr/bin/fixture{slot}")),
        });
        caller.app_hint = Some(crate::app_hint::AppHint {
            value: format!("fixture{slot}"),
            source: crate::app_hint::AppHintSource::Comm,
        });
        caller.launched_by = vec![LauncherAncestor {
            pid: 1,
            start_time: Some(5),
            exe: Some("/sbin/init".to_string()),
            label: Some("init".to_string()),
            exe_gap: None,
        }];
        caller.launcher_gap = Some(crate::discovery::caller_registry::LauncherGap {
            subject: "fixture",
            reason: "fixture gap".to_string(),
        });
        caller.launched_by_unit = Some("user@1000.service".to_string());
        caller.lifecycle_reason = Some("fixture reason".to_string());
    }
    let (c0, c1) = (view.callers[0].id, view.callers[1].id);
    view.caller_metadata = crate::caller_metadata::runtime::MetadataFrame::for_test(&[
        (c0, sampled_metadata(&format!("docker/{docker_id}"), 7)),
        (
            c1,
            sampled_metadata(&format!("kubepods/burstable/pod{pod_uid}/{docker_id}"), 8),
        ),
    ]);
    for (index, module) in view.modules.iter_mut().enumerate() {
        let slot = index as u64;
        module.sha256 = Some(format!("{:064x}", slot + 1));
        module.build_id = Some(format!("ab12{slot}"));
        module.identity_source = Some("fixture probe".to_string());
        module.admission_class = Some("fixture-class".to_string());
        module.admission_endpoints = Some(9);
        module.admission_history = vec![AdmissionChange {
            from: AdmissionState::Unresolved,
            to: AdmissionState::Admitted,
            at_ns: 30,
        }];
        module.unbound_use = Some(Default::default());
        module.init.last_error_rv = Some(crate::inventory_present::InitErrorView {
            rv: 7,
            rv_hex: "0x7".to_string(),
            name: Some("CKR_DEVICE_ERROR".to_string()),
        });
        module.provider_info = Some(ProviderInfo {
            cryptoki_major: 2,
            cryptoki_minor: 40,
            manufacturer: Some("SoftHSM".to_string()),
            manufacturer_reason: None,
            description: Some("SoftHSM v2".to_string()),
            description_reason: None,
            flags: 0,
            library_major: 2,
            library_minor: 6,
        });
    }
    view.modules[0].departed_use = None;
    view.modules[1].departed_use = Some(populated_departed(
        view.callers[0].authority,
        view.callers[0].lifecycle,
    ));
    view.modules[2].departed_use = None;
    for edge in view.edges.iter_mut() {
        edge.mapping_reason = Some("fixture reason".to_string());
        edge.entry_first_seen_ns = Some(11);
        edge.entry_last_seen_ns = Some(12);
    }
    view.edges[0].coverage = UseCoverage::Counted {
        since_ns: 100,
        lossy: true,
        pid_exit: true,
    };
    view.edges[0].semantics.label = "sign";
    view.edges[0].semantics.mechanisms = vec![MechanismView {
        id: 0x1087,
        name: Some("AES-GCM"),
        operations: vec!["sign"],
        calls: 2,
        errors: 0,
        last_seen_ns: 9,
        functions: vec!["C_Sign".to_string()],
        returns: vec![0],
        truncated: false,
    }];
    view.edges[0].semantics.operations = Some(operations_populated());
    view.edges[1].coverage = UseCoverage::WatchedNoUse {
        since_ns: 50,
        until_ns: Some(200),
    };
    view.edges[1].semantics.label = "unknown";
    view.edges[1].semantics.mechanisms.clear();
    view.edges[1].semantics.operations = None;
    view.edges[2].coverage = UseCoverage::Witnessed { first_ns: 60 };
    view.edges[2].semantics.label = "unknown";
    view.edges[2].semantics.mechanisms.clear();
    view.edges[2].semantics.operations = None;
    view.gaps = vec![GapView {
        caller: Some(view.callers[0].id),
        module: Some(view.modules[0].id),
        pid: Some(91_000),
        subject: "fixture gap".to_string(),
        reason: "fixture reason".to_string(),
        budget: Some(BudgetRefusal {
            resource: "callers",
            limit: 64,
            requested: 65,
        }),
        repeats: 2,
    }];
    view.notes = vec![
        NoteView {
            kind: NoteKind::MemberDemoted,
            caller: Some(view.callers[0].id),
            module: Some(view.modules[0].id),
            pid: Some(91_000),
            subject: "fixture note".to_string(),
            reason: "fixture reason".to_string(),
            repeats: 1,
        },
        NoteView {
            kind: NoteKind::FoldDeferredOversized,
            caller: Some(view.callers[1].id),
            module: Some(view.modules[1].id),
            pid: Some(91_001),
            subject: "fixture note".to_string(),
            reason: "fixture reason".to_string(),
            repeats: 3,
        },
    ];
    view.notes_suppressed = 4;
    view.prearm = vec![
        crate::discovery::engine::inventory_coordinator::PrearmReportRow {
            path: "/fixture/m0.so".to_string(),
            dev: (8, 1),
            ino: 100,
            sha256: Some("1".repeat(64)),
            mapped: true,
            watch: Some(crate::render::PrearmWatch {
                since_ns: Some(70),
                state: crate::render::PrearmWatchState::Armed,
                until_ns: Some(80),
                ended_by: Some(crate::render::PrearmWatchEnd::Stop),
                changed: Some(crate::render::PrearmObjectChange {
                    last_ok_ns: 71,
                    detected_ns: 72,
                    previous_ino: 99,
                }),
            }),
            attached_at_ns: Some(123),
            unobserved_windows: Some(vec![crate::render::UnobservedWindow {
                start_ns: 1,
                end_ns: 2,
                reason: crate::render::UnobservedReason::PreAttach,
            }]),
        },
    ];
    view.instances = vec![
        InstanceView {
            id: crate::discovery::caller_registry::instance_input::RegistryInstanceId::from_raw(8),
            caller: view.callers[0].id,
            module: view.modules[0].id,
            state: crate::discovery::caller_registry::instance_input::InstanceLifecycle::Observed,
            reason: Some("fixture reason"),
            first_seen_ns: 13,
            last_seen_ns: 14,
        },
        InstanceView {
            id: crate::discovery::caller_registry::instance_input::RegistryInstanceId::from_raw(9),
            caller: view.callers[1].id,
            module: view.modules[1].id,
            state: crate::discovery::caller_registry::instance_input::InstanceLifecycle::Retired,
            reason: Some("fixture reason"),
            first_seen_ns: 15,
            last_seen_ns: 16,
        },
    ];
    view.semantic_edges = vec![InstanceSemanticView {
        instance: crate::discovery::caller_registry::instance_input::RegistryInstanceId::from_raw(
            8,
        ),
        caller: view.callers[0].id,
        module: view.modules[0].id,
        api_returns: Some(5),
        saturated: false,
        historical_only_returns: 1,
        semantics: EdgeSemanticsView {
            label: "sign",
            mechanisms: vec![MechanismView {
                id: 0x1087,
                name: Some("AES-GCM"),
                operations: vec!["sign"],
                calls: 2,
                errors: 0,
                last_seen_ns: 9,
                functions: vec!["C_Sign".to_string()],
                returns: vec![0],
                truncated: false,
            }],
            operations: Some(operations_populated()),
        },
        lossy: false,
        reasons: vec!["fixture"],
    }];
    view.budgets.preadmission = Some(
        crate::discovery::engine::inventory_coordinator::PreadmissionCounters {
            held: 1,
            limit: 64,
            pruned: 2,
            refused: 3,
        },
    );
    view.semantic_capture.final_drain = Some(true);
    view.object_observations =
        crate::key_operation_projection::ObjectObservations::unavailable(1, "journal_unavailable");
    view.provider_observations = Some(crate::inventory_provider_info::ProviderObservations {
        tokens: vec![crate::inventory_provider_info::TokenRow {
            module: view.modules[0].id,
            caller: view.callers[0].id,
            slot: 3,
            manufacturer: Some("SoftHSM".to_string()),
            manufacturer_reason: None,
            model: Some("SoftHSM v2".to_string()),
            model_reason: None,
            hardware_major: 2,
            hardware_minor: 40,
            firmware_major: 2,
            firmware_minor: 6,
            flags: 0,
            pin_min_len: 4,
            pin_max_len: 255,
            completions: 1,
            changes: 0,
            instance: Some(
                crate::discovery::caller_registry::instance_input::RegistryInstanceId::from_raw(8),
            ),
        }],
        mechanisms: vec![crate::inventory_provider_info::MechanismRow {
            module: view.modules[0].id,
            caller: view.callers[0].id,
            slot: 3,
            mechanism: 0x1087,
            min_key_size: 16,
            max_key_size: 32,
            flags: 0,
            completions: 1,
            changes: 0,
            instance: Some(
                crate::discovery::caller_registry::instance_input::RegistryInstanceId::from_raw(8),
            ),
        }],
        gaps: Default::default(),
    });
    view.excluded_modules = vec![crate::render::ExcludedOut {
        path: "/fixture/excluded.so".to_string(),
        dev: 8,
        ino: 777,
        processes: 2,
    }];
    view.unmatched_excludes = vec!["fixture-exclude".to_string()];
    view.unmatched_forwarding = vec!["fixture-forward".to_string()];
    view.unmatched_modules = vec!["fixture-module".to_string()];
    view.instance_reload_not_excluded = Some(
        crate::discovery::engine::inventory_coordinator::semantics::InventoryReloadDisclosure {
            continued_across_global: 1,
            joined_across_global: 2,
            identities: vec![
                crate::discovery::engine::inventory_coordinator::semantics::InventoryReloadDisclosureIdentity {
                    module: view.modules[0].id,
                    instances: vec![
                        crate::discovery::caller_registry::instance_input::RegistryInstanceId::from_raw(
                            8,
                        ),
                    ],
                },
            ],
        },
    );
    view.joint_audit_subjects = Some(
        crate::discovery::engine::inventory_coordinator::JointAuditSubjectDiagnosis {
            marks: 1,
            audits: 2,
            refusals_before_first_rearm: 0,
            refusals_after_first_rearm: 0,
        },
    );
    view
}

fn operations_populated() -> OperationsView {
    OperationsView {
        calls: 2,
        started: 2,
        completed: 1,
        cancelled: 0,
        failed: 1,
        unknown: 0,
        orphans: 0,
        dropped: 0,
        last_seen_ns: 9,
        active: vec![crate::inventory_present::ActiveOpView {
            category: "sign".to_string(),
            state: "live",
            count: 1,
        }],
        evidence: crate::semantics_edge::EdgeEvidence {
            state_reconciliations: 0,
            session_cancel_ambiguities: 0,
            session_cancel_unknown_flags: 0,
            operation_state_imports: 0,
            auth_state_ambiguities: 0,
            semantic_capture_failures: 0,
            async_duplicates: 0,
            async_evictions: 0,
            unmatched_closes: 0,
        },
    }
}

fn populated_departed(
    authority: ImageAuthority,
    lifecycle: CallerLifecycle,
) -> crate::discovery::caller_registry::DepartedUse {
    use crate::discovery::caller_registry::{FoldedMech, FoldedOperations};
    let mut folded = departed_nulls(authority, lifecycle);
    folded.entries_first_min_ns = Some(21);
    folded.entries_last_max_ns = Some(22);
    folded.coverage_since_min_ns = Some(23);
    folded.coverage_until_max_ns = Some(24);
    folded.coverage_first_min_ns = Some(25);
    folded.mapping_first_min_ns = Some(26);
    folded.mapping_last_max_ns = Some(27);
    folded.instance_first_min_ns = Some(28);
    folded.instance_last_max_ns = Some(29);
    folded.mechs = [(
        0x1087u64,
        FoldedMech {
            calls: 4,
            errors: 1,
            ops: ["sign"].into_iter().collect(),
            last_seen_ns: 31,
            functions: ["C_Sign".to_string()].into_iter().collect(),
            returns: [0u64].into_iter().collect(),
            truncated: false,
        },
    )]
    .into_iter()
    .collect();
    folded.operations = FoldedOperations {
        calls: 2,
        started: 2,
        completed: 1,
        cancelled: 0,
        failed: 1,
        unknown: 0,
        orphans: 0,
        dropped: 0,
        last_seen_ns: 9,
        evidence: crate::semantics_edge::EdgeEvidence {
            state_reconciliations: 0,
            session_cancel_ambiguities: 0,
            session_cancel_unknown_flags: 0,
            operation_state_imports: 0,
            auth_state_ambiguities: 0,
            semantic_capture_failures: 0,
            async_duplicates: 0,
            async_evictions: 0,
            unmatched_closes: 0,
        },
        settled_machines: 1,
        settled_pending: 0,
        settled_detached: 0,
        settled_open: 0,
        settled_active: [("sign".to_string(), "live", 1)]
            .into_iter()
            .map(|(category, state, count)| ((category, state), count))
            .collect(),
        settled_active_overflow: 0,
    };
    folded.has_claims = true;
    folded
}

#[test]
fn inventory_some_pair() {
    let view = some_presentation();
    // Pid scope carries no identity note in production; identity is
    // covered by the None document instead.
    let document = finish_native(&view, &lane_some(), None);
    assert!(
        document["observation"]["attach"]["scope_filter"] == serde_json::json!("perf-task+bpf"),
        "pid scope on singles renders the task filter"
    );
    check_pair("inventory-some", &document);
}
