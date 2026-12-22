
#[test]
fn deferrals_outstanding_at_stop_fold_with_the_remainder_named() {
    // Deferred-gap fold, still-deferred twin: endpoints that never
    // attached stay named in the folded gap — "still deferred at
    // stop" with the outstanding count — beside the distinct total
    // and the pass count. Counted uses stay lower bounds.
    use crate::attach::capture::{AttachedEndpoint, ExtendReceipt};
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
    let rest: Vec<_> = (0..4).map(endpoint).collect();
    let objects: Vec<_> = rest.iter().map(|target| target.object).collect();
    coordinator.note_extend_receipt(
        &ExtendReceipt {
            deferred: crate::discovery::inventory_attach_set::TargetDelta {
                endpoints: rest,
                objects,
                info_revoked: vec![],
            },
            ..ExtendReceipt::default()
        },
        ReceiptKind::Pass,
    );
    let first = endpoint(0);
    coordinator.note_extend_receipt(
        &ExtendReceipt {
            attached: vec![AttachedEndpoint {
                id: first.id,
                object: first.object,
                at_ns: 200,
            }],
            ..ExtendReceipt::default()
        },
        ReceiptKind::Pass,
    );
    coordinator.commit_batch(false).unwrap();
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
        2,
        "the per-receipt row stays, one summary appends: {:?}",
        coordinator.registry.gaps()
    );
    let folded: Vec<_> = gaps
        .iter()
        .filter(|gap| gap.reason.starts_with("attach unfinished at stop:"))
        .collect();
    assert_eq!(
        folded.len(),
        1,
        "the deferral gains one summary: {:?}",
        coordinator.registry.gaps()
    );
    assert_eq!(
        folded[0].reason,
        "attach unfinished at stop: 4 endpoint(s) deferred over 1 pass \
             (1 attached by stop; 3 still deferred at stop); counted uses are lower bounds"
    );
    assert!(
        folded[0].module.is_some(),
        "the folded gap attributes to the deferred module: {:?}",
        folded[0]
    );
}

#[test]
fn unclaimed_deferrals_gain_one_run_wide_summary() {
    // Deferred-gap fold, no-recorded-module twin: deferred
    // endpoints no module claims (evicted before the receipt)
    // report run-wide, and at stop one run-wide summary appends
    // with the distinct total, the pass count and the stop
    // outcome, while the per-receipt row stays.
    use crate::attach::capture::ExtendReceipt;
    use crate::discovery::inventory_attach_set::tests as fx;
    let dir = tempfile::tempdir().unwrap();
    let a = fx::provider(&dir, "a.so", "provider-a");
    let pins = fx::pass_pins(&[(&a, "sha-a")]);
    let mut coordinator = coordinator();
    let policy = crate::plan::AdmissionPolicy::Inventory(coordinator.attach_set.budget());
    let absorbed = coordinator.attach_set.absorb(
        &fx::lower_named(
            std::slice::from_ref(&fx::module(&pins, &a, &fx::offsets(2))),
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
    let template = absorbed.delta.endpoints[0];
    let ghost = |id: u32| crate::discovery::inventory_attach_set::AttachEndpoint {
        id: crate::discovery::inventory_attach_set::EndpointId(id),
        ..template
    };
    for _ in 0..3 {
        let rest = vec![ghost(9998), ghost(9999)];
        let objects: Vec<_> = rest.iter().map(|target| target.object).collect();
        coordinator.note_extend_receipt(
            &ExtendReceipt {
                deferred: crate::discovery::inventory_attach_set::TargetDelta {
                    endpoints: rest,
                    objects,
                    info_revoked: vec![],
                },
                ..ExtendReceipt::default()
            },
            ReceiptKind::Pass,
        );
    }
    coordinator.commit_batch(false).unwrap();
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
        2,
        "the deduped per-receipt row stays, one summary appends: {:?}",
        coordinator.registry.gaps()
    );
    let folded: Vec<_> = gaps
        .iter()
        .filter(|gap| gap.reason.starts_with("attach unfinished at stop:"))
        .collect();
    assert_eq!(
        folded.len(),
        1,
        "three unclaimed deferral receipts gain one summary: {:?}",
        coordinator.registry.gaps()
    );
    assert_eq!(
        folded[0].reason,
        "attach unfinished at stop: 2 endpoint(s) with no recorded module deferred \
             over 3 passes (2 still deferred at stop); counted uses are lower bounds"
    );
    assert_eq!(
        folded[0].module, None,
        "the unclaimed fold reports run-wide: {:?}",
        folded[0]
    );
}

/// Stop accounting: deferred ids no receipt covered fold without
/// staging a per-receipt row, so the stop summary names them still
/// deferred under their module — beside the ids a pass receipt
/// deferred, whose row and pass count stay honest.
#[test]
fn note_stop_backlog_folds_ids_no_receipt_covered() {
    use crate::attach::capture::ExtendReceipt;
    use crate::discovery::inventory_attach_set::tests as fx;
    let dir = tempfile::tempdir().unwrap();
    let a = fx::provider(&dir, "a.so", "provider-a");
    let pins = fx::pass_pins(&[(&a, "sha-a")]);
    let mut coordinator = coordinator();
    let policy = crate::plan::AdmissionPolicy::Inventory(coordinator.attach_set.budget());
    let absorbed = coordinator.attach_set.absorb(
        &fx::lower_named(
            std::slice::from_ref(&fx::module(&pins, &a, &fx::offsets(2))),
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
    // One endpoint deferred by a pass receipt: one row, one pass.
    let first = absorbed.delta.endpoints[0];
    coordinator.note_extend_receipt(
        &ExtendReceipt {
            deferred: crate::discovery::inventory_attach_set::TargetDelta {
                endpoints: vec![first],
                objects: vec![first.object],
                info_revoked: vec![],
            },
            ..ExtendReceipt::default()
        },
        ReceiptKind::Pass,
    );
    // The stop note carries both endpoints — the receipt-covered one
    // and the never-extended one — but the drain folds only the latter.
    coordinator.note_stop_backlog(absorbed.delta);
    while coordinator.drain_stop_backlog() {}
    coordinator.commit_batch(false).unwrap();
    coordinator.end_capture_coverage(1000);
    coordinator.commit_batch(false).unwrap();
    let gaps: Vec<_> = coordinator
        .registry
        .gaps()
        .iter()
        .filter(|gap| gap.subject == "native endpoint attach deferred")
        .collect();
    let rows = gaps
        .iter()
        .filter(|gap| is_deferral_receipt_reason(&gap.reason))
        .count();
    assert_eq!(
        rows,
        1,
        "only the pass receipt stages a row: {:?}",
        coordinator.registry.gaps()
    );
    let folded: Vec<_> = gaps
        .iter()
        .filter(|gap| is_deferral_folded_reason(&gap.reason))
        .collect();
    assert_eq!(
        folded.len(),
        1,
        "one summary covers both endpoints: {:?}",
        coordinator.registry.gaps()
    );
    assert!(
        folded[0].reason.contains("deferred over 1 pass"),
        "the stop note bumps no pass count: {}",
        folded[0].reason
    );
    assert!(
        folded[0].reason.contains("peak 1 in one pass")
            && folded[0].reason.contains("2 still deferred at stop"),
        "the summary splits both ids as still deferred: {}",
        folded[0].reason
    );
    assert!(
        folded[0].module.is_some(),
        "the claimed fold attributes its module: {:?}",
        folded[0]
    );
}

/// Stop-backlog pacing (INV-2, 64 units per credit): a stash of more
/// than one credit folds one credit per drain call and reports more
/// work until the stash empties, so the cooperative stop resumes on
/// its next step instead of folding a backlog in one unbounded scan.
#[test]
fn stop_backlog_drain_folds_one_credit_per_call() {
    use crate::discovery::inventory_attach_set::tests as fx;
    let dir = tempfile::tempdir().unwrap();
    let a = fx::provider(&dir, "a.so", "provider-a");
    let pins = fx::pass_pins(&[(&a, "sha-a")]);
    let mut coordinator = coordinator();
    let policy = crate::plan::AdmissionPolicy::Inventory(coordinator.attach_set.budget());
    let absorbed = coordinator.attach_set.absorb(
        &fx::lower_named(
            std::slice::from_ref(&fx::module(&pins, &a, &fx::offsets(2))),
            &pins,
            policy,
        ),
        &pins,
    );
    coordinator.begin_capture_coverage(CaptureScopeCoverage::System);
    // Ghost ids no module claims (evicted before the note): 130 of
    // them, two full credits plus a remainder of two.
    let template = absorbed.delta.endpoints[0];
    let ghost = |id: u32| crate::discovery::inventory_attach_set::AttachEndpoint {
        id: crate::discovery::inventory_attach_set::EndpointId(id),
        ..template
    };
    let endpoints: Vec<_> = (10000..10130).map(ghost).collect();
    let objects: Vec<_> = endpoints.iter().map(|target| target.object).collect();
    coordinator.note_stop_backlog(crate::discovery::inventory_attach_set::TargetDelta {
        endpoints,
        objects,
        info_revoked: vec![],
    });
    assert_eq!(
        coordinator.deferral.stop_backlog_pending.len(),
        130,
        "the note stashes the whole backlog without folding"
    );
    assert!(
        coordinator.drain_stop_backlog(),
        "the first credit reports more work"
    );
    assert_eq!(coordinator.deferral.stop_backlog_pending.len(), 66);
    assert_eq!(
        coordinator.deferral.folded_deferral_ids.len(),
        64,
        "one credit folds exactly 64 ids"
    );
    assert!(
        coordinator.drain_stop_backlog(),
        "the second credit reports more work"
    );
    assert_eq!(coordinator.deferral.stop_backlog_pending.len(), 2);
    assert_eq!(coordinator.deferral.folded_deferral_ids.len(), 128);
    assert!(
        !coordinator.drain_stop_backlog(),
        "the remainder credit reports empty"
    );
    assert!(coordinator.deferral.stop_backlog_pending.is_empty());
    assert_eq!(coordinator.deferral.folded_deferral_ids.len(), 130);
    coordinator.commit_batch(false).unwrap();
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
        1,
        "one run-wide summary covers all 130: {:?}",
        coordinator.registry.gaps()
    );
    assert_eq!(
        gaps[0].reason,
        "attach unfinished at stop: 130 endpoint(s) with no recorded module deferred at stop \
             (130 still deferred at stop); counted uses are lower bounds"
    );
}

/// Stop-only folds name no pass span and no per-pass peak: ids the
/// stop note folds without any pass receipt behind them summarize
/// under their module as `deferred at stop`, with no per-receipt
/// row (rows count pass receipts, and the stop is not one).
#[test]
fn stop_only_fold_summarizes_without_a_pass_span() {
    use crate::discovery::inventory_attach_set::tests as fx;
    let dir = tempfile::tempdir().unwrap();
    let a = fx::provider(&dir, "a.so", "provider-a");
    let pins = fx::pass_pins(&[(&a, "sha-a")]);
    let mut coordinator = coordinator();
    let policy = crate::plan::AdmissionPolicy::Inventory(coordinator.attach_set.budget());
    let absorbed = coordinator.attach_set.absorb(
        &fx::lower_named(
            std::slice::from_ref(&fx::module(&pins, &a, &fx::offsets(2))),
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
    // No pass receipt: both endpoints reach the fold only through
    // the stop note.
    coordinator.note_stop_backlog(absorbed.delta);
    while coordinator.drain_stop_backlog() {}
    coordinator.commit_batch(false).unwrap();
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
        1,
        "one module summary, no per-receipt row: {:?}",
        coordinator.registry.gaps()
    );
    assert!(
        is_deferral_folded_reason(&gaps[0].reason),
        "the stop-only summary folds like any summary: {}",
        gaps[0].reason
    );
    assert_eq!(
        gaps[0].reason,
        "attach unfinished at stop: 2 endpoint(s) deferred at stop (2 still deferred at \
             stop); counted uses are lower bounds"
    );
    assert!(
        gaps[0].module.is_some(),
        "the stop-only fold attributes its module: {:?}",
        gaps[0]
    );
}

/// Exactly-once stop attribution across a membership shrink: an
/// endpoint a pass receipt deferred under the wide module keeps its
/// original fold when the stop note re-carries it after the module
/// re-lowers without it — never a second run-wide fold no receipt
/// ever staged. Removing the drain's already-folded guard folds it
/// run-wide too and fails this test.
#[test]
fn stop_backlog_drain_keeps_fold_attribution_across_membership_shrink() {
    use crate::attach::capture::ExtendReceipt;
    use crate::discovery::inventory_attach_set::tests as fx;
    let dir = tempfile::tempdir().unwrap();
    let a = fx::provider(&dir, "a.so", "provider-a");
    let pins = fx::pass_pins(&[(&a, "sha-a")]);
    let mut coordinator = coordinator();
    let policy = crate::plan::AdmissionPolicy::Inventory(coordinator.attach_set.budget());
    let absorbed = coordinator.attach_set.absorb(
        &fx::lower_named(
            std::slice::from_ref(&fx::module(&pins, &a, &fx::offsets(2))),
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
    let shrunk = endpoint(1);
    coordinator.note_extend_receipt(
        &ExtendReceipt {
            deferred: crate::discovery::inventory_attach_set::TargetDelta {
                endpoints: vec![shrunk],
                objects: vec![shrunk.object],
                info_revoked: vec![],
            },
            ..ExtendReceipt::default()
        },
        ReceiptKind::Pass,
    );
    // Membership revised before stop: the module re-lowers with
    // only the kept endpoint, so the deferred one is unindexed when
    // the stop note re-carries it from the lane backlog.
    let repolicy = crate::plan::AdmissionPolicy::Inventory(coordinator.attach_set.budget());
    coordinator.attach_set.absorb(
        &fx::lower_named(
            std::slice::from_ref(&fx::module(&pins, &a, &fx::offsets(1))),
            &pins,
            repolicy,
        ),
        &pins,
    );
    assert_eq!(
        coordinator
            .attach_set
            .modules_with_member(shrunk.id)
            .count(),
        0,
        "the trigger is armed: the deferred endpoint is unindexed at note time"
    );
    coordinator.note_stop_backlog(crate::discovery::inventory_attach_set::TargetDelta {
        endpoints: vec![shrunk],
        objects: vec![shrunk.object],
        info_revoked: vec![],
    });
    while coordinator.drain_stop_backlog() {}
    assert!(
        !coordinator.deferral.deferral_folds.contains_key(&None),
        "no run-wide fold for an endpoint a receipt folded under its module: {:?}",
        coordinator.deferral.deferral_folds.keys().collect::<Vec<_>>()
    );
    coordinator.commit_batch(false).unwrap();
    coordinator.end_capture_coverage(1000);
    coordinator.commit_batch(false).unwrap();
    let unfinished: Vec<_> = coordinator
        .registry
        .gaps()
        .iter()
        .filter(|gap| {
            gap.subject == "native endpoint attach deferred"
                && gap.reason.starts_with("attach unfinished at stop:")
        })
        .collect();
    assert_eq!(
        unfinished.len(),
        1,
        "one module summary, never a run-wide duplicate: {:?}",
        coordinator.registry.gaps()
    );
    assert_eq!(
        unfinished[0].reason,
        "attach unfinished at stop: 1 endpoint(s) deferred over 1 pass (1 still deferred at \
             stop); counted uses are lower bounds"
    );
    assert!(
        unfinished[0].module.is_some(),
        "the folded gap keeps its original module: {:?}",
        unfinished[0]
    );
}

/// Abandoned captures stage no stop accounting: without coverage
/// the note drops the backlog instead of stashing it, so no fold
/// can stage for a capture that never ran.
#[test]
fn note_stop_backlog_drops_without_capture() {
    use crate::discovery::inventory_attach_set::tests as fx;
    let dir = tempfile::tempdir().unwrap();
    let a = fx::provider(&dir, "a.so", "provider-a");
    let pins = fx::pass_pins(&[(&a, "sha-a")]);
    let mut coordinator = coordinator();
    let policy = crate::plan::AdmissionPolicy::Inventory(coordinator.attach_set.budget());
    let absorbed = coordinator.attach_set.absorb(
        &fx::lower_named(
            std::slice::from_ref(&fx::module(&pins, &a, &fx::offsets(2))),
            &pins,
            policy,
        ),
        &pins,
    );
    coordinator.note_stop_backlog(absorbed.delta);
    assert!(
        coordinator.deferral.stop_backlog_pending.is_empty(),
        "no stash without capture"
    );
    assert!(
        !coordinator.drain_stop_backlog(),
        "nothing to drain without capture"
    );
}

/// Stop-drain fanout: one endpoint two modules claim folds once per
/// claiming module — matching what a pass receipt would stage per
/// module — never twice per module and never run-wide. The credit
/// counts endpoint ids; each id fans out to its currently recorded
/// owners.
#[test]
fn stop_backlog_drain_folds_shared_endpoint_once_per_claiming_module() {
    use crate::discovery::inventory_attach_set::tests as fx;
    let dir = tempfile::tempdir().unwrap();
    let a = fx::provider(&dir, "a.so", "provider-a");
    let b = fx::provider(&dir, "b.so", "provider-b");
    let pins = fx::pass_pins(&[(&a, "sha-a"), (&b, "sha-b")]);
    let mut coordinator = coordinator();
    let policy = crate::plan::AdmissionPolicy::Inventory(coordinator.attach_set.budget());
    let shared_offset = fx::offsets(2)[0];
    let absorbed = coordinator.attach_set.absorb(
        &fx::lower_named(
            &[
                fx::module(&pins, &a, &fx::offsets(2)),
                fx::module_with_targets(&pins, &b, &[(&a, shared_offset), (&b, 0x4000)]),
            ],
            &pins,
            policy,
        ),
        &pins,
    );
    let verdicts = absorbed.verdicts;
    let shared = absorbed
        .delta
        .endpoints
        .iter()
        .find(|target| {
            coordinator
                .attach_set
                .modules_with_member(target.id)
                .count()
                == 2
        })
        .copied()
        .expect("one endpoint both modules claim");
    let pid = std::process::id();
    let _caller = coordinator
        .adapter
        .admit(pid, ImageAuthority::ScanPinned, 50)
        .unwrap();
    let generation = Some(crate::inspect_system::MemberGeneration {
        start_time: crate::process::process_start_time(pid).ok(),
        exe: crate::discovery::caller_registry::read_exe_identity(pid),
    });
    let catalog = capture_catalog(&pins, &[&a, &b], pid, generation);
    coordinator.begin_capture_coverage(CaptureScopeCoverage::System);
    coordinator.project_catalog(&catalog, &verdicts, 60);
    coordinator.registry.publish();
    // No pass receipt: the shared endpoint reaches the fold only
    // through the stop note.
    coordinator.note_stop_backlog(crate::discovery::inventory_attach_set::TargetDelta {
        endpoints: vec![shared],
        objects: vec![shared.object],
        info_revoked: vec![],
    });
    assert!(
        !coordinator.drain_stop_backlog(),
        "one id drains in one credit"
    );
    let holding: Vec<_> = coordinator
        .deferral.deferral_folds
        .iter()
        .filter(|(_, fold)| fold.deferred_ids.contains(&shared.id))
        .map(|(key, _)| key.clone())
        .collect();
    assert_eq!(
        holding.len(),
        2,
        "the shared id folds under both claiming modules: {holding:?}"
    );
    assert!(
        holding.iter().all(|key| key.is_some()),
        "neither fold reports run-wide: {holding:?}"
    );
    coordinator.commit_batch(false).unwrap();
    coordinator.end_capture_coverage(1000);
    coordinator.commit_batch(false).unwrap();
    let unfinished: Vec<_> = coordinator
        .registry
        .gaps()
        .iter()
        .filter(|gap| {
            gap.subject == "native endpoint attach deferred"
                && gap.reason.starts_with("attach unfinished at stop:")
        })
        .collect();
    assert_eq!(
        unfinished.len(),
        2,
        "each claiming module folds its own gap: {:?}",
        coordinator.registry.gaps()
    );
    for gap in &unfinished {
        assert_eq!(
            gap.reason,
            "attach unfinished at stop: 1 endpoint(s) deferred at stop (1 still deferred at \
                 stop); counted uses are lower bounds",
            "one shared endpoint counts once per module: {gap:?}"
        );
    }
    let modules: std::collections::BTreeSet<_> = unfinished.iter().map(|gap| gap.module).collect();
    assert_eq!(
        modules.len(),
        2,
        "the two folded gaps attribute to distinct modules: {:?}",
        unfinished
    );
}

/// Unclaimed activation deferrals skip the pass span too: an
/// endpoint with no recorded module deferred by an activation
/// receipt folds run-wide without bumping passes. Removing only
/// the unclaimed arm's gate renders `over 1 pass` and fails this
/// test. (A lane cannot produce this state: pre-arm absorption
/// always claims, and only in-module shrink can unclaim before the
/// activation note; production activation deferrals are claimed.)
#[test]
fn unclaimed_activation_deferral_skips_the_pass_span() {
    use crate::attach::capture::ExtendReceipt;
    use crate::discovery::inventory_attach_set::tests as fx;
    let dir = tempfile::tempdir().unwrap();
    let a = fx::provider(&dir, "a.so", "provider-a");
    let pins = fx::pass_pins(&[(&a, "sha-a")]);
    let mut coordinator = coordinator();
    let policy = crate::plan::AdmissionPolicy::Inventory(coordinator.attach_set.budget());
    let absorbed = coordinator.attach_set.absorb(
        &fx::lower_named(
            std::slice::from_ref(&fx::module(&pins, &a, &fx::offsets(2))),
            &pins,
            policy,
        ),
        &pins,
    );
    // Evict the second endpoint before any receipt: the module
    // re-lowers with only the kept endpoint.
    let repolicy = crate::plan::AdmissionPolicy::Inventory(coordinator.attach_set.budget());
    coordinator.attach_set.absorb(
        &fx::lower_named(
            std::slice::from_ref(&fx::module(&pins, &a, &fx::offsets(1))),
            &pins,
            repolicy,
        ),
        &pins,
    );
    let evicted = absorbed.delta.endpoints[1];
    assert_eq!(
        coordinator
            .attach_set
            .modules_with_member(evicted.id)
            .count(),
        0,
        "the trigger is armed: the endpoint is unclaimed at note time"
    );
    coordinator.begin_capture_coverage(CaptureScopeCoverage::System);
    coordinator.note_extend_receipt(
        &ExtendReceipt {
            deferred: crate::discovery::inventory_attach_set::TargetDelta {
                endpoints: vec![evicted],
                objects: vec![evicted.object],
                info_revoked: vec![],
            },
            ..ExtendReceipt::default()
        },
        ReceiptKind::Activation,
    );
    coordinator.commit_batch(false).unwrap();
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
        2,
        "one run-wide row plus one run-wide summary: {:?}",
        coordinator.registry.gaps()
    );
    let summary = gaps
        .iter()
        .find(|gap| is_deferral_folded_reason(&gap.reason))
        .expect("the stop-only summary stages");
    assert_eq!(
        summary.reason,
        "attach unfinished at stop: 1 endpoint(s) with no recorded module deferred at stop \
             (1 still deferred at stop); counted uses are lower bounds"
    );
    assert_eq!(
        summary.module, None,
        "the unclaimed fold reports run-wide: {:?}",
        summary
    );
}

/// Folds never mutate attach-set attribution: the memberships read
/// before any receipt or stop note folds are identical after the
/// stop summary consumes the folds.
#[test]
fn folds_never_mutate_attach_set_attribution() {
    use crate::attach::capture::{AttachedEndpoint, ExtendReceipt};
    use crate::discovery::inventory_attach_set::tests as fx;
    let dir = tempfile::tempdir().unwrap();
    let a = fx::provider(&dir, "a.so", "provider-a");
    let pins = fx::pass_pins(&[(&a, "sha-a")]);
    let mut coordinator = coordinator();
    let policy = crate::plan::AdmissionPolicy::Inventory(coordinator.attach_set.budget());
    let absorbed = coordinator.attach_set.absorb(
        &fx::lower_named(
            std::slice::from_ref(&fx::module(&pins, &a, &fx::offsets(2))),
            &pins,
            policy,
        ),
        &pins,
    );
    let owners = |coordinator: &InventoryCoordinator<OsProcessSource>| {
        absorbed
            .delta
            .endpoints
            .iter()
            .map(|endpoint| {
                coordinator
                    .attach_set
                    .modules_with_member(endpoint.id)
                    .cloned()
                    .collect::<Vec<_>>()
            })
            .collect::<Vec<_>>()
    };
    let before = owners(&coordinator);
    coordinator.begin_capture_coverage(CaptureScopeCoverage::System);
    let first = absorbed.delta.endpoints[0];
    let second = absorbed.delta.endpoints[1];
    coordinator.note_extend_receipt(
        &ExtendReceipt {
            attached: vec![AttachedEndpoint {
                id: first.id,
                object: first.object,
                at_ns: 100,
            }],
            deferred: crate::discovery::inventory_attach_set::TargetDelta {
                endpoints: vec![second],
                objects: vec![second.object],
                info_revoked: vec![],
            },
            ..ExtendReceipt::default()
        },
        ReceiptKind::Pass,
    );
    coordinator.note_stop_backlog(absorbed.delta.clone());
    while coordinator.drain_stop_backlog() {}
    coordinator.commit_batch(false).unwrap();
    coordinator.end_capture_coverage(1000);
    coordinator.commit_batch(false).unwrap();
    assert_eq!(
        owners(&coordinator),
        before,
        "receipt folds, the stop drain and the summary leave attribution untouched"
    );
}
