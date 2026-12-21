
fn latched_cause_shell_lane() -> crate::inventory_semantics::AttestedSemanticLane {
    use crate::discovery::identity::{PinnedObjectId, PinnedObjects};
    use std::collections::{BTreeMap, BTreeSet};
    let slot = crate::plan::Slot {
        index: 0,
        descriptor_index: crate::kinds::function_id("C_SignInit").unwrap() + 1,
        object: PinnedObjectId(0),
        object_path: "/stub-provider.so".into(),
        file_offset: 0x1200,
        names: vec!["C_SignInit".into()],
        aliased: false,
        semantics: crate::kinds::descriptor("C_SignInit").unwrap(),
        semantic_authorized: true,
        semantic_ambiguous: false,
        fork_safe: true,
        module_ids: vec![crate::plan::ModuleId(0)],
    };
    let subset =
        crate::discovery::engine::inventory_coordinator::semantics::AttestedSubset::scripted(
            crate::plan::AttachPlan::from_slots(vec![slot]),
            PinnedObjects::empty(),
            BTreeMap::from([(PinnedObjectId(0), BTreeSet::from([0]))]),
        );
    crate::inventory_semantics::AttestedSemanticLane::start(
        subset,
        &crate::attach::Scope::Pid(std::process::id()),
        crate::attach::BackendSelection::Auto,
    )
    .expect("shell lane starts")
}

#[test]
fn coverage_cause_lane_accessor_names_latched_run() {
    let cause = CoverageFailureCause {
        trigger: CoverageFailureTrigger::HealthRead {
            error: HealthReadError::FaultCell(MapCellError {
                errno: Some(libc::EIO),
            }),
        },
        at_ns: 777,
    };
    let mut lane = latched_cause_shell_lane();
    lane.install_test_io(Box::new(LatchedCauseOwner {
        cause: Some(cause.clone()),
        refusal: None,
    }));
    assert_eq!(
        lane.coverage_failure_cause(),
        Some(cause),
        "the lane reports the substituted cause"
    );
    let mut healthy = latched_cause_shell_lane();
    healthy.install_test_io(Box::new(LatchedCauseOwner {
        cause: None,
        refusal: None,
    }));
    assert_eq!(
        healthy.coverage_failure_cause(),
        None,
        "a healthy lane reports no cause"
    );
    let bare = latched_cause_shell_lane();
    assert_eq!(
        bare.coverage_failure_cause(),
        None,
        "a lane without substituted I/O reports no cause"
    );
}

#[test]
fn coverage_cause_receipt_row_names_audit_latch() {
    use crate::discovery::caller_registry::{OsProcessSource, RegistryLimits};
    use crate::discovery::hooks::HookRegistry;
    for posed in [true, false] {
        for refusal in [
            CurrentReceiptRefusal::Audit,
            CurrentReceiptRefusal::Partition,
        ] {
            let pid = std::process::id();
            let mut coordinator =
                crate::discovery::engine::inventory_coordinator::InventoryCoordinator::new(
                    crate::attach::Scope::Pid(pid),
                    HookRegistry::builtin(),
                    Vec::new(),
                    vec![],
                    OsProcessSource,
                    RegistryLimits::default_limits(),
                )
                .unwrap();
            let mut lane = latched_cause_shell_lane();
            let domain = lane.domain();
            let cause = CoverageFailureCause {
                trigger: CoverageFailureTrigger::HealthRead {
                    error: HealthReadError::FaultCell(MapCellError {
                        errno: Some(libc::EIO),
                    }),
                },
                at_ns: 4242,
            };
            lane.install_test_io(Box::new(LatchedCauseOwner {
                cause: posed.then(|| cause.clone()),
                refusal: Some(refusal),
            }));
            let pins = crate::discovery::identity::test_fixture::real_scan_pin(
                &std::env::current_exe().unwrap(),
                None,
                1,
                "held-test-image",
            );
            let watched = pins
                .retain_inventory_target(crate::discovery::identity::PinnedObjectId(0))
                .unwrap();
            let receipt = CurrentPartitionReceipt::scripted(
                domain,
                ImageIdentity {
                    task_cookie: 9,
                    exec_id: 9,
                },
                Arc::new(PidPin::open(pid).unwrap()),
                Endpoint {
                    object: crate::discovery::identity::PinnedObjectId(0),
                    file_slot: 0,
                    offset: 0x1200,
                },
                0,
                watched,
                CompleteEpochs {
                    local: 0,
                    global: 0,
                    fault: 0,
                    sticky: 0,
                    record_flags: 0,
                },
                0,
                std::time::Instant::now() + std::time::Duration::from_secs(60),
                Vec::new(),
            );
            let mut report = TickReport::default();
            report.current.push(receipt);
            let batch = crate::inventory_semantics::SemanticBatch::from_tick_report(
                domain,
                report,
                Vec::new(),
                0,
            )
            .expect("one receipt respects lane bounds");
            coordinator.stage_semantic_batch(batch);
            coordinator
                .commit_batch_with_semantics(false, Some(&mut lane))
                .unwrap();
            let rows: Vec<_> = coordinator
                .registry()
                .gaps()
                .iter()
                .filter(|gap| gap.subject == "semantic receipt refused")
                .collect();
            assert_eq!(rows.len(), 1, "one receipt refuses once");
            match (refusal, posed) {
                (CurrentReceiptRefusal::Audit, true) => assert_eq!(
                    rows[0].reason,
                    format!("audit coverage-cause={cause}"),
                    "the audit row names the latched trigger"
                ),
                (CurrentReceiptRefusal::Audit, false) => assert_eq!(
                    rows[0].reason, "audit",
                    "an unlatched audit refusal keeps the bare code"
                ),
                _ => assert_eq!(
                    rows[0].reason,
                    current_receipt_refusal_code(refusal),
                    "a non-audit refusal never carries the latch"
                ),
            }
        }
    }
}
