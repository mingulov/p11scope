
#[test]
fn failed_endpoints_stage_a_partial_attach_gap_per_module() {
    // O1 endpoint evidence (fix round 1): failed endpoints are sticky
    // (never retried), so a module with failed members undercounts —
    // its counted uses are lower bounds. Each receipt with new
    // failures stages one gap per affected module (bounded: every
    // failed endpoint lands in exactly one receipt): the oracle
    // withholds COUNT-EXACT over it. The subject and reason shapes
    // are pinned verbatim: the oracle matches them.
    use crate::attach::capture::{AttachedEndpoint, EndpointFailure, ExtendReceipt};
    use crate::discovery::inventory_attach_set::tests as fx;
    let dir = tempfile::tempdir().unwrap();
    let a = fx::provider(&dir, "a.so", "provider-a");
    let pins = fx::pass_pins(&[(&a, "sha-a")]);
    let mut coordinator = coordinator();
    let policy = crate::plan::AdmissionPolicy::Inventory(coordinator.attach_set.budget());
    let absorbed = coordinator.attach_set.absorb(
        &fx::lower_named(
            std::slice::from_ref(&fx::module(&pins, &a, &fx::offsets(3))),
            &pins,
            policy,
        ),
        &pins,
    );
    let verdicts = absorbed.verdicts;
    let pid = std::process::id();
    let _caller = coordinator
        .adapter
        .admit(pid, ImageAuthority::ScanPinned, 50)
        .unwrap();
    let generation = Some(crate::inspect_system::MemberGeneration {
        start_time: crate::process::process_start_time(pid).ok(),
        exe: crate::discovery::caller_registry::read_exe_identity(pid),
    });
    let catalog = capture_catalog(&pins, &[&a], pid, generation);
    coordinator.begin_capture_coverage(CaptureScopeCoverage::System);
    coordinator.project_catalog(&catalog, &verdicts, 60);
    coordinator.registry.publish();
    let endpoint = |id: u32| absorbed.delta.endpoints[id as usize];
    let failed = |id: u32| EndpointFailure {
        id: endpoint(id).id,
        object: endpoint(id).object,
        reason: "kernel refused".into(),
        link_retained: false,
    };
    // One attached, one failed: partial attach.
    coordinator.note_extend_receipt(
        &ExtendReceipt {
            attached: vec![AttachedEndpoint {
                id: endpoint(0).id,
                object: endpoint(0).object,
                at_ns: 100,
            }],
            failed: vec![failed(1)],
            ..ExtendReceipt::default()
        },
        ReceiptKind::Pass,
    );
    // A second failure for the same module: a second gap with the
    // cumulative count. A cause that the user can act on is told too.
    let unsafe_to_link = scopekit_uprobe_multi::UnsafeToClose;
    coordinator.note_extend_receipt(
        &ExtendReceipt {
            failed: vec![EndpointFailure {
                reason: format!("attaching endpoint 2: {unsafe_to_link}"),
                ..failed(2)
            }],
            ..ExtendReceipt::default()
        },
        ReceiptKind::Pass,
    );
    // An endpoint no module claims: unattributed, run-wide.
    coordinator.note_extend_receipt(
        &ExtendReceipt {
            failed: vec![EndpointFailure {
                id: crate::discovery::inventory_attach_set::EndpointId(9999),
                object: endpoint(0).object,
                reason: "kernel refused".into(),
                link_retained: false,
            }],
            ..ExtendReceipt::default()
        },
        ReceiptKind::Pass,
    );
    coordinator.commit_batch(false).unwrap();
    let gaps: Vec<_> = coordinator
        .registry
        .gaps()
        .iter()
        .filter(|gap| gap.subject == PARTIAL_ATTACH_SUBJECT)
        .collect();
    assert_eq!(
        gaps.len(),
        3,
        "one gap per module per failure receipt, plus the unattributed one: {:?}",
        coordinator.registry.gaps()
    );
    assert_eq!(
        gaps[0].reason,
        "1 of 3 endpoints failed to attach (sticky, never retried); counted uses are lower bounds"
    );
    assert_eq!(
        gaps[1].reason,
        format!(
            "2 of 3 endpoints failed to attach (sticky, never retried); counted uses are lower \
             bounds; {unsafe_to_link}"
        )
    );
    assert!(
        gaps[0].module.is_some() && gaps[1].module.is_some(),
        "attributed to the failed module: {:?}",
        gaps[0].module
    );
    assert_eq!(
        gaps[2].module, None,
        "the unclaimed endpoint reports run-wide"
    );
}

#[test]
fn deferred_endpoints_stage_a_partial_attach_gap() {
    // O1 endpoint evidence (fix round 2, F3): attachment deferred
    // past the receipt leaves the endpoint's calls uncounted, so a
    // module with deferred members undercounts exactly like one
    // with failed members — its counted uses are lower bounds and
    // the oracle withholds COUNT-EXACT over it. The gap is sticky
    // even when a later receipt attaches the endpoint: calls made
    // while it was unattached never come back.
    use crate::attach::capture::{AttachedEndpoint, ExtendReceipt};
    use crate::discovery::inventory_attach_set::tests as fx;
    let dir = tempfile::tempdir().unwrap();
    let a = fx::provider(&dir, "a.so", "provider-a");
    let pins = fx::pass_pins(&[(&a, "sha-a")]);
    let mut coordinator = coordinator();
    let policy = crate::plan::AdmissionPolicy::Inventory(coordinator.attach_set.budget());
    let absorbed = coordinator.attach_set.absorb(
        &fx::lower_named(
            std::slice::from_ref(&fx::module(&pins, &a, &fx::offsets(3))),
            &pins,
            policy,
        ),
        &pins,
    );
    let verdicts = absorbed.verdicts;
    let pid = std::process::id();
    let _caller = coordinator
        .adapter
        .admit(pid, ImageAuthority::ScanPinned, 50)
        .unwrap();
    let generation = Some(crate::inspect_system::MemberGeneration {
        start_time: crate::process::process_start_time(pid).ok(),
        exe: crate::discovery::caller_registry::read_exe_identity(pid),
    });
    let catalog = capture_catalog(&pins, &[&a], pid, generation);
    coordinator.begin_capture_coverage(CaptureScopeCoverage::System);
    coordinator.project_catalog(&catalog, &verdicts, 60);
    coordinator.registry.publish();
    let endpoint = |id: u32| absorbed.delta.endpoints[id as usize];
    let deferred = |id: u32| crate::discovery::inventory_attach_set::TargetDelta {
        endpoints: vec![endpoint(id)],
        objects: vec![endpoint(id).object],
        info_revoked: vec![],
    };
    // One attached, one deferred: partial attach.
    coordinator.note_extend_receipt(
        &ExtendReceipt {
            attached: vec![AttachedEndpoint {
                id: endpoint(0).id,
                object: endpoint(0).object,
                at_ns: 100,
            }],
            deferred: deferred(1),
            ..ExtendReceipt::default()
        },
        ReceiptKind::Pass,
    );
    // A retry attaches the deferred endpoint: no new gap, but the
    // earlier one stands (the deferral window's calls are lost).
    coordinator.note_extend_receipt(
        &ExtendReceipt {
            attached: vec![AttachedEndpoint {
                id: endpoint(1).id,
                object: endpoint(1).object,
                at_ns: 200,
            }],
            ..ExtendReceipt::default()
        },
        ReceiptKind::Pass,
    );
    coordinator.commit_batch(false).unwrap();
    let gaps: Vec<_> = coordinator
        .registry
        .gaps()
        .iter()
        .filter(|gap| gap.subject == DEFERRED_ATTACH_SUBJECT)
        .collect();
    assert_eq!(
        gaps.len(),
        1,
        "the deferred receipt stages one gap, the clean retry none: {:?}",
        coordinator.registry.gaps()
    );
    assert!(
        gaps[0].module.is_some(),
        "attributed to the deferred module: {:?}",
        gaps[0].module
    );
    assert!(
        gaps[0].reason.contains("still deferred"),
        "the reason names the deferral: {}",
        gaps[0].reason
    );
}

#[test]
fn pre_publish_deferral_attributes_to_the_staged_module() {
    // O1 endpoint evidence (round 3, F3-04): a module
    // first-discovered this pass has no committed ID when its
    // deferred receipt processes (receipts run pre-commit), but its
    // mapping stages in the same publication — so the partial-attach
    // gap attributes to the staged module instead of reporting
    // run-wide (a module-less gap would void every edge's COUNT-EXACT
    // in the oracle). No call happens before the deferral, and a
    // clean attach next pass adds no second gap.
    use crate::attach::capture::{AttachedEndpoint, ExtendReceipt};
    use crate::discovery::inventory_attach_set::tests as fx;
    let dir = tempfile::tempdir().unwrap();
    let a = fx::provider(&dir, "a.so", "provider-a");
    let b = fx::provider(&dir, "b.so", "provider-b");
    let pins = fx::pass_pins(&[(&a, "sha-a"), (&b, "sha-b")]);
    let mut coordinator = coordinator();
    let policy = crate::plan::AdmissionPolicy::Inventory(coordinator.attach_set.budget());
    let absorbed_a = coordinator.attach_set.absorb(
        &fx::lower_named(
            std::slice::from_ref(&fx::module(&pins, &a, &fx::offsets(2))),
            &pins,
            policy,
        ),
        &pins,
    );
    let mut verdicts = absorbed_a.verdicts;
    let policy = crate::plan::AdmissionPolicy::Inventory(coordinator.attach_set.budget());
    let absorbed_b = coordinator.attach_set.absorb(
        &fx::lower_named(
            std::slice::from_ref(&fx::module(&pins, &b, &fx::offsets(2))),
            &pins,
            policy,
        ),
        &pins,
    );
    verdicts.extend(absorbed_b.verdicts);
    let pid = std::process::id();
    let _caller = coordinator
        .adapter
        .admit(pid, ImageAuthority::ScanPinned, 50)
        .unwrap();
    let generation = Some(crate::inspect_system::MemberGeneration {
        start_time: crate::process::process_start_time(pid).ok(),
        exe: crate::discovery::caller_registry::read_exe_identity(pid),
    });
    // A commits; B's mapping stages but does NOT publish before its
    // deferred receipt.
    let catalog_a = capture_catalog(&pins, &[&a], pid, generation.clone());
    coordinator.begin_capture_coverage(CaptureScopeCoverage::System);
    coordinator.project_catalog(&catalog_a, &verdicts, 60);
    coordinator.registry.publish();
    let catalog_b = capture_catalog(&pins, &[&b], pid, generation);
    coordinator.project_catalog(&catalog_b, &verdicts, 70);
    let b_endpoint = absorbed_b.delta.endpoints[0];
    coordinator.note_extend_receipt(
        &ExtendReceipt {
            deferred: crate::discovery::inventory_attach_set::TargetDelta {
                endpoints: vec![b_endpoint],
                objects: vec![b_endpoint.object],
                info_revoked: vec![],
            },
            ..ExtendReceipt::default()
        },
        ReceiptKind::Pass,
    );
    coordinator.commit_batch(false).unwrap();
    let gaps: Vec<_> = coordinator
        .registry
        .gaps()
        .iter()
        .filter(|gap| gap.subject == DEFERRED_ATTACH_SUBJECT)
        .collect();
    assert_eq!(
        gaps.len(),
        1,
        "the pre-publish deferral stages one gap: {:?}",
        coordinator.registry.gaps()
    );
    let registry = &coordinator.registry;
    let b_module = registry
        .edges()
        .find(|edge| {
            registry
                .module(edge.module)
                .is_some_and(|module| module.paths.iter().any(|path| path.contains("b.so")))
        })
        .map(|edge| edge.module);
    assert_eq!(
        gaps[0].module, b_module,
        "the gap attributes to the staged module, never run-wide: {:?}",
        gaps[0]
    );
    assert!(
        gaps[0].reason.contains("still deferred"),
        "the reason names the deferral: {}",
        gaps[0].reason
    );
    // A clean attach next pass adds no second gap.
    coordinator.note_extend_receipt(
        &ExtendReceipt {
            attached: vec![AttachedEndpoint {
                id: b_endpoint.id,
                object: b_endpoint.object,
                at_ns: 200,
            }],
            ..ExtendReceipt::default()
        },
        ReceiptKind::Pass,
    );
    coordinator.commit_batch(false).unwrap();
    assert_eq!(
        coordinator
            .registry
            .gaps()
            .iter()
            .filter(|gap| gap.subject == DEFERRED_ATTACH_SUBJECT)
            .count(),
        1,
        "the clean retry adds no gap: {:?}",
        coordinator.registry.gaps()
    );
}

#[test]
fn partial_attach_subject_matches_the_oracle_drain_gate() {
    // Pinned verbatim: scripts/inventory-native-oracle.py matches this
    // subject to gate the attach drain; a rewording breaks the gate.
    assert_eq!(PARTIAL_ATTACH_SUBJECT, "native endpoint attach failed");
}

#[test]
fn deferred_receipts_gain_one_summary_per_module_at_stop() {
    // Deferred-gap fold: one module's endpoints attach in batches
    // across passes, and every pass's receipt defers the rest.
    // Mid-run each receipt stages its own deferral gap (the
    // capacity drain gate reads that per-pass activity); at stop
    // one summary appends for the module, with the distinct
    // total, the pass count and the stop outcome, while every
    // per-receipt row stays. The rc-8 shape was 13 rows for one
    // module; concise folds them under the summary, never under a
    // subject that says "failed".
    use crate::attach::capture::{AttachedEndpoint, ExtendReceipt};
    use crate::discovery::inventory_attach_set::tests as fx;
    let dir = tempfile::tempdir().unwrap();
    let a = fx::provider(&dir, "a.so", "provider-a");
    let pins = fx::pass_pins(&[(&a, "sha-a")]);
    let mut coordinator = coordinator();
    let policy = crate::plan::AdmissionPolicy::Inventory(coordinator.attach_set.budget());
    let absorbed = coordinator.attach_set.absorb(
        &fx::lower_named(
            std::slice::from_ref(&fx::module(&pins, &a, &fx::offsets(28))),
            &pins,
            policy,
        ),
        &pins,
    );
    let verdicts = absorbed.verdicts;
    let pid = std::process::id();
    let _caller = coordinator
        .adapter
        .admit(pid, ImageAuthority::ScanPinned, 50)
        .unwrap();
    let generation = Some(crate::inspect_system::MemberGeneration {
        start_time: crate::process::process_start_time(pid).ok(),
        exe: crate::discovery::caller_registry::read_exe_identity(pid),
    });
    let catalog = capture_catalog(&pins, &[&a], pid, generation);
    coordinator.begin_capture_coverage(CaptureScopeCoverage::System);
    coordinator.project_catalog(&catalog, &verdicts, 60);
    coordinator.registry.publish();
    let endpoint = |id: u32| absorbed.delta.endpoints[id as usize];
    let attached = |id: u32, at_ns: u64| {
        let target = endpoint(id);
        AttachedEndpoint {
            id: target.id,
            object: target.object,
            at_ns,
        }
    };
    // Thirteen passes attach two endpoints each and defer the
    // rest (26 down to 2); a final receipt attaches the last two
    // cleanly.
    for pass in 0..13u32 {
        let rest: Vec<_> = (2 * pass + 2..28).map(endpoint).collect();
        let objects: Vec<_> = rest.iter().map(|target| target.object).collect();
        coordinator.note_extend_receipt(
            &ExtendReceipt {
                attached: vec![
                    attached(2 * pass, 100 + u64::from(pass)),
                    attached(2 * pass + 1, 100 + u64::from(pass)),
                ],
                deferred: crate::discovery::inventory_attach_set::TargetDelta {
                    endpoints: rest,
                    objects,
                    info_revoked: vec![],
                },
                ..ExtendReceipt::default()
            },
            ReceiptKind::Pass,
        );
        if pass == 4 {
            // Apply the first five per-receipt gaps mid-run: the
            // summary appends after applied and staged rows alike.
            coordinator.commit_batch(false).unwrap();
        }
    }
    coordinator.note_extend_receipt(
        &ExtendReceipt {
            attached: vec![attached(26, 200), attached(27, 200)],
            ..ExtendReceipt::default()
        },
        ReceiptKind::Pass,
    );
    // Mid-run the deferrals never use the failure subject.
    let failed_deferrals = coordinator
        .registry
        .gaps()
        .iter()
        .filter(|gap| {
            gap.subject == PARTIAL_ATTACH_SUBJECT && gap.reason.contains("still deferred")
        })
        .count()
        + coordinator
            .registry
            .staged_gaps_for_test()
            .iter()
            .filter(|gap| {
                gap.subject == PARTIAL_ATTACH_SUBJECT && gap.reason.contains("still deferred")
            })
            .count();
    assert_eq!(
        failed_deferrals,
        0,
        "deferrals stage under the deferral subject, never failed: {:?} {:?}",
        coordinator.registry.gaps(),
        coordinator.registry.staged_gaps_for_test(),
    );
    coordinator.end_capture_coverage(1000);
    coordinator.commit_batch(false).unwrap();
    let gaps: Vec<_> = coordinator
        .registry
        .gaps()
        .iter()
        .filter(|gap| gap.subject == "native endpoint attach deferred")
        .collect();
    assert_eq!(
        gaps.len(),
        14,
        "thirteen per-receipt rows stay, one summary appends: {:?}",
        coordinator.registry.gaps()
    );
    let receipts = gaps
        .iter()
        .filter(|gap| {
            gap.reason
                .contains("still deferred when the receipt closed")
        })
        .count();
    assert_eq!(
        receipts,
        13,
        "every per-receipt row stays in gaps[]: {:?}",
        coordinator.registry.gaps()
    );
    let folded: Vec<_> = gaps
        .iter()
        .filter(|gap| gap.reason.starts_with("attach finished late:"))
        .collect();
    assert_eq!(
        folded.len(),
        1,
        "thirteen deferred receipts gain one summary: {:?}",
        coordinator.registry.gaps()
    );
    assert_eq!(
        folded[0].reason,
        "attach finished late: 26 endpoint(s) deferred over 13 passes \
             (all attached by stop); counted uses are lower bounds"
    );
    assert!(
        folded[0].module.is_some(),
        "the folded gap attributes to the deferred module: {:?}",
        folded[0]
    );
    assert!(
        coordinator.registry.gaps().iter().all(|gap| {
            !(gap.subject == PARTIAL_ATTACH_SUBJECT && gap.reason.contains("still deferred"))
        }),
        "no per-receipt deferral survives under the failure subject: {:?}",
        coordinator.registry.gaps()
    );
}

#[test]
fn mixed_failure_and_deferral_splits_causes_and_folds_only_deferrals() {
    // Deferred-gap fold, sticky-failure twin: a receipt carrying
    // both a sticky failure and deferrals splits by cause at
    // birth — the failure keeps the "failed" wording, the
    // deferral takes the deferral subject — and the stop-time
    // fold touches only the deferral side. The failure gap stands
    // exactly as staged; the deferral folds with its counts.
    use crate::attach::capture::{AttachedEndpoint, EndpointFailure, ExtendReceipt};
    use crate::discovery::inventory_attach_set::tests as fx;
    let dir = tempfile::tempdir().unwrap();
    let a = fx::provider(&dir, "a.so", "provider-a");
    let pins = fx::pass_pins(&[(&a, "sha-a")]);
    let mut coordinator = coordinator();
    let policy = crate::plan::AdmissionPolicy::Inventory(coordinator.attach_set.budget());
    let absorbed = coordinator.attach_set.absorb(
        &fx::lower_named(
            std::slice::from_ref(&fx::module(&pins, &a, &fx::offsets(4))),
            &pins,
            policy,
        ),
        &pins,
    );
    let verdicts = absorbed.verdicts;
    let pid = std::process::id();
    let _caller = coordinator
        .adapter
        .admit(pid, ImageAuthority::ScanPinned, 50)
        .unwrap();
    let generation = Some(crate::inspect_system::MemberGeneration {
        start_time: crate::process::process_start_time(pid).ok(),
        exe: crate::discovery::caller_registry::read_exe_identity(pid),
    });
    let catalog = capture_catalog(&pins, &[&a], pid, generation);
    coordinator.begin_capture_coverage(CaptureScopeCoverage::System);
    coordinator.project_catalog(&catalog, &verdicts, 60);
    coordinator.registry.publish();
    let endpoint = |id: u32| absorbed.delta.endpoints[id as usize];
    let fail = endpoint(0);
    coordinator.note_extend_receipt(
        &ExtendReceipt {
            failed: vec![EndpointFailure {
                id: fail.id,
                object: fail.object,
                reason: "kernel refused".into(),
                link_retained: false,
            }],
            deferred: crate::discovery::inventory_attach_set::TargetDelta {
                endpoints: vec![endpoint(1), endpoint(2)],
                objects: vec![endpoint(1).object, endpoint(2).object],
                info_revoked: vec![],
            },
            ..ExtendReceipt::default()
        },
        ReceiptKind::Pass,
    );
    let attach = |id: u32| {
        let target = endpoint(id);
        AttachedEndpoint {
            id: target.id,
            object: target.object,
            at_ns: 200,
        }
    };
    coordinator.note_extend_receipt(
        &ExtendReceipt {
            attached: vec![attach(1), attach(2), attach(3)],
            ..ExtendReceipt::default()
        },
        ReceiptKind::Pass,
    );
    coordinator.commit_batch(false).unwrap();
    let failures: Vec<_> = coordinator
        .registry
        .gaps()
        .iter()
        .filter(|gap| gap.subject == PARTIAL_ATTACH_SUBJECT)
        .collect();
    assert_eq!(
        failures.len(),
        1,
        "the mixed receipt stages one failure gap: {:?}",
        coordinator.registry.gaps()
    );
    assert_eq!(
        failures[0].reason,
        "1 of 4 endpoints failed to attach (sticky, never retried); counted uses are lower bounds"
    );
    coordinator.end_capture_coverage(1000);
    coordinator.commit_batch(false).unwrap();
    let failures: Vec<_> = coordinator
        .registry
        .gaps()
        .iter()
        .filter(|gap| gap.subject == PARTIAL_ATTACH_SUBJECT)
        .collect();
    assert_eq!(
        failures.len(),
        1,
        "the fold leaves the failure gap standing: {:?}",
        coordinator.registry.gaps()
    );
    assert_eq!(
        failures[0].reason,
        "1 of 4 endpoints failed to attach (sticky, never retried); counted uses are lower bounds"
    );
    let deferred: Vec<_> = coordinator
        .registry
        .gaps()
        .iter()
        .filter(|gap| gap.subject == "native endpoint attach deferred")
        .collect();
    assert_eq!(
        deferred.len(),
        2,
        "the per-receipt row stays, one summary appends: {:?}",
        coordinator.registry.gaps()
    );
    let folded: Vec<_> = deferred
        .iter()
        .filter(|gap| gap.reason.starts_with("attach finished late:"))
        .collect();
    assert_eq!(
        folded.len(),
        1,
        "the deferral side gains one summary: {:?}",
        coordinator.registry.gaps()
    );
    assert_eq!(
        folded[0].reason,
        "attach finished late: 2 endpoint(s) deferred over 1 pass \
             (all attached by stop); counted uses are lower bounds"
    );
}

/// One-module deferral fixture for the stop-summary outcome twins:
/// `offsets` endpoints under one published module, capture begun.
fn deferral_outcome_fixture(
    offsets: u64,
) -> (
    tempfile::TempDir,
    InventoryCoordinator<OsProcessSource>,
    Vec<crate::discovery::inventory_attach_set::AttachEndpoint>,
) {
    use crate::discovery::inventory_attach_set::tests as fx;
    let dir = tempfile::tempdir().unwrap();
    let a = fx::provider(&dir, "a.so", "provider-a");
    let pins = fx::pass_pins(&[(&a, "sha-a")]);
    let mut coordinator = coordinator();
    let policy = crate::plan::AdmissionPolicy::Inventory(coordinator.attach_set.budget());
    let absorbed = coordinator.attach_set.absorb(
        &fx::lower_named(
            std::slice::from_ref(&fx::module(&pins, &a, &fx::offsets(offsets))),
            &pins,
            policy,
        ),
        &pins,
    );
    let verdicts = absorbed.verdicts;
    let pid = std::process::id();
    let _caller = coordinator
        .adapter
        .admit(pid, ImageAuthority::ScanPinned, 50)
        .unwrap();
    let generation = Some(crate::inspect_system::MemberGeneration {
        start_time: crate::process::process_start_time(pid).ok(),
        exe: crate::discovery::caller_registry::read_exe_identity(pid),
    });
    let catalog = capture_catalog(&pins, &[&a], pid, generation);
    coordinator.begin_capture_coverage(CaptureScopeCoverage::System);
    coordinator.project_catalog(&catalog, &verdicts, 60);
    coordinator.registry.publish();
    let endpoints = absorbed.delta.endpoints.clone();
    (dir, coordinator, endpoints)
}

fn deferral_outcome_receipt(
    attached: &[crate::discovery::inventory_attach_set::AttachEndpoint],
    failed: &[crate::discovery::inventory_attach_set::AttachEndpoint],
    deferred: &[crate::discovery::inventory_attach_set::AttachEndpoint],
) -> crate::attach::capture::ExtendReceipt {
    use crate::attach::capture::{AttachedEndpoint, EndpointFailure, ExtendReceipt};
    ExtendReceipt {
        attached: attached
            .iter()
            .map(|target| AttachedEndpoint {
                id: target.id,
                object: target.object,
                at_ns: 200,
            })
            .collect(),
        failed: failed
            .iter()
            .map(|target| EndpointFailure {
                id: target.id,
                object: target.object,
                reason: "kernel refused".into(),
                link_retained: false,
            })
            .collect(),
        deferred: crate::discovery::inventory_attach_set::TargetDelta {
            endpoints: deferred.to_vec(),
            objects: deferred.iter().map(|target| target.object).collect(),
            info_revoked: vec![],
        },
        ..ExtendReceipt::default()
    }
}

fn deferral_summaries(coordinator: &InventoryCoordinator<OsProcessSource>) -> Vec<String> {
    coordinator
        .registry
        .gaps()
        .iter()
        .filter(|gap| {
            gap.subject == DEFERRED_ATTACH_SUBJECT && is_deferral_folded_reason(&gap.reason)
        })
        .map(|gap| gap.reason.clone())
        .collect()
}

#[test]
fn a_deferred_endpoint_that_later_fails_is_named_failed_in_the_summary() {
    // Deferral summary, retry-then-fail twin: an endpoint deferred
    // in one pass and failed when retried never attached, so the
    // stop summary names it as failed (not attached, not still
    // deferred) and never reads "all attached by stop". The
    // failure gap stays exactly as staged.
    let (_dir, mut coordinator, endpoints) = deferral_outcome_fixture(4);
    coordinator.note_extend_receipt(
        &deferral_outcome_receipt(
            &[endpoints[2], endpoints[3]],
            &[],
            &[endpoints[0], endpoints[1]],
        ),
        ReceiptKind::Pass,
    );
    coordinator.note_extend_receipt(
        &deferral_outcome_receipt(&[endpoints[1]], &[endpoints[0]], &[]),
        ReceiptKind::Pass,
    );
    coordinator.commit_batch(false).unwrap();
    coordinator.end_capture_coverage(1000);
    coordinator.commit_batch(false).unwrap();
    assert_eq!(
        deferral_summaries(&coordinator),
        vec![
            "attach unfinished at stop: 2 endpoint(s) deferred over 1 pass \
                 (1 attached by stop; 1 failed to attach); counted uses are lower bounds"
                .to_string()
        ],
        "{:?}",
        coordinator.registry.gaps()
    );
    let failures: Vec<_> = coordinator
        .registry
        .gaps()
        .iter()
        .filter(|gap| gap.subject == PARTIAL_ATTACH_SUBJECT)
        .map(|gap| gap.reason.as_str())
        .collect();
    assert_eq!(
        failures,
        vec![
            "1 of 4 endpoints failed to attach (sticky, never retried); \
                 counted uses are lower bounds"
        ],
        "the failure gap stands as staged: {:?}",
        coordinator.registry.gaps()
    );
    assert!(
        coordinator
            .registry
            .gaps()
            .iter()
            .all(|gap| !gap.reason.contains("all attached by stop")),
        "never 'all attached by stop' while a deferred endpoint failed: {:?}",
        coordinator.registry.gaps()
    );
}

#[test]
fn mixed_deferral_outcomes_count_each_endpoint_once() {
    // Deferral summary, mixed-outcome twin: of five deferred
    // endpoints, two attach later, one fails when retried and two
    // are still deferred at stop (re-deferred in the second pass).
    // Each lands in exactly one bucket; the buckets sum to the
    // distinct total.
    let (_dir, mut coordinator, endpoints) = deferral_outcome_fixture(6);
    coordinator.note_extend_receipt(
        &deferral_outcome_receipt(&[endpoints[5]], &[], &endpoints[0..5]),
        ReceiptKind::Pass,
    );
    coordinator.note_extend_receipt(
        &deferral_outcome_receipt(
            &[endpoints[0], endpoints[1]],
            &[endpoints[2]],
            &[endpoints[3], endpoints[4]],
        ),
        ReceiptKind::Pass,
    );
    coordinator.commit_batch(false).unwrap();
    coordinator.end_capture_coverage(1000);
    coordinator.commit_batch(false).unwrap();
    assert_eq!(
        deferral_summaries(&coordinator),
        vec![
            "attach unfinished at stop: 5 endpoint(s) deferred over 2 passes \
                 (2 attached by stop; 1 failed to attach; 2 still deferred at stop); \
                 counted uses are lower bounds"
                .to_string()
        ],
        "{:?}",
        coordinator.registry.gaps()
    );
    assert!(
        coordinator
            .registry
            .gaps()
            .iter()
            .all(|gap| !gap.reason.contains("all attached by stop")),
        "{:?}",
        coordinator.registry.gaps()
    );
}

#[test]
fn catalog_skipped_gap_keeps_its_folded_repeat_count() {
    // inspect folds identical gaps into one record counting them
    // (`PidGap.repeats`); inventory must keep that count instead of
    // recording three occurrences as one.
    use crate::discovery::inventory_attach_set::tests as fx;
    let dir = tempfile::tempdir().unwrap();
    let a = fx::provider(&dir, "a.so", "provider-a");
    let pins = fx::pass_pins(&[(&a, "sha-a")]);
    let mut coordinator = coordinator();
    let policy = crate::plan::AdmissionPolicy::Inventory(coordinator.attach_set.budget());
    let absorbed = coordinator.attach_set.absorb(
        &fx::lower_named(
            std::slice::from_ref(&fx::module(&pins, &a, &fx::offsets(4))),
            &pins,
            policy,
        ),
        &pins,
    );
    let verdicts = absorbed.verdicts;
    let pid = std::process::id();
    let _caller = coordinator
        .adapter
        .admit(pid, ImageAuthority::ScanPinned, 50)
        .unwrap();
    let generation = Some(crate::inspect_system::MemberGeneration {
        start_time: crate::process::process_start_time(pid).ok(),
        exe: crate::discovery::caller_registry::read_exe_identity(pid),
    });
    let mut catalog = capture_catalog(&pins, &[&a], pid, generation);
    catalog.skipped.push(crate::inspect_system::PidGap {
        pid: Some(pid),
        subject: "capture discovery".into(),
        reason: "memory scan refused: initial mapping validation unavailable: denied".into(),
        generic: false,
        repeats: 3,
    });
    coordinator.begin_capture_coverage(CaptureScopeCoverage::System);
    coordinator.project_catalog(&catalog, &verdicts, 60);
    coordinator.registry.publish();
    let index = coordinator
        .registry
        .gaps()
        .iter()
        .position(|gap| gap.subject == "capture discovery")
        .expect("the folded catalog gap is recorded");
    assert_eq!(
        coordinator.registry.gap_repeats()[index],
        3,
        "three folded occurrences stay three: {:?}",
        coordinator.registry.gaps()
    );
    // A second pass finding the same gap accumulates as before: one
    // more folded set of three lands on the standing row.
    coordinator.project_catalog(&catalog, &verdicts, 70);
    coordinator.registry.publish();
    assert_eq!(
        coordinator.registry.gap_repeats()[index],
        6,
        "a repeat filing accumulates on the standing row: {:?}",
        coordinator.registry.gaps()
    );
}
