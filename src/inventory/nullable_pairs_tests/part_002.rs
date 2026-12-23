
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
    folded.coverage_until_min_ns = Some(24);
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
