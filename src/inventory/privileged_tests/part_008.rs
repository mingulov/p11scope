
/// Live discovery fault with coverage consequence: a malformed staged
/// record faults the live pump with `Unavailable` on a running
/// capture, without latching the machine; the next audited batch
/// carries the coverage failure and routes post-fault provider calls
/// to the coverage fault, the driver's fallback stop reason names
/// `Unavailable`, and Finish still publishes. Root BPF lane, serial.
#[test]
#[ignore = "privileged: live linked fault fails coverage without latching, finish publishes"]
fn privileged_key_operations_linked_fault_fails_coverage_without_latching() -> Result<()> {
    use crate::discovery::instances::{Route, UnknownReason};
    use crate::semantic_capture::{InvalidationScope, TickOutcome};
    use anyhow::Context as _;
    use std::time::{Duration, Instant};
    let workload = JointWorkload::build()?;
    let mut coordinator =
        system_joint_coordinator(&[workload.soft_copy.clone(), workload.held.clone()])?;
    let manifest_soft = provider_joint_manifest(
        workload.workload.dir.path(),
        &workload.soft_copy,
        JOINT_SOFT_FUNCTIONS,
        "keyops-cov-soft.dr37.json",
    )?;
    let manifest_held = provider_joint_manifest(
        workload.workload.dir.path(),
        &workload.held,
        &["C_SignInit", "C_Sign"],
        "keyops-cov-held.dr37.json",
    )?;
    if env!("P11SCOPE_JOURNAL_ENABLED") != "1" {
        return refuse_linked_without_journal(
            &mut coordinator,
            vec![manifest_soft, manifest_held],
            "KEY_OPS_COVFAULT",
        );
    }
    let mut lane =
        start_joint_lane_with_journal(&mut coordinator, vec![manifest_soft, manifest_held])?;
    // Fault the pump on the running capture.
    lane.stage_malformed_discovery_for_test();
    let deadline = Instant::now() + Duration::from_secs(5);
    let refused = lane.service_linked_live_discovery(64, deadline);
    ensure!(
        matches!(
            &refused,
            Err(crate::inventory_semantics::SemanticRefusal::Unavailable)
        ),
        "a faulted live pump refuses: {refused:?}"
    );
    ensure!(lane.has_joint_machine(), "no latch: machine installed");
    ensure!(
        lane.joint_disposition_reason().is_none(),
        "not DispositionRequired after a pump fault: {:?}",
        lane.joint_disposition_reason()
    );
    ensure!(lane.is_live(), "the lane stays live");
    // Post-fault provider calls: a gated script process maps first,
    // then runs its calls right before the audit drive, so the next
    // audited batch carries them.
    let go = workload.path("keyops-cov-go");
    let go_arg = go.to_str().context("go path")?.to_string();
    let soft_arg = workload
        .soft_copy
        .to_str()
        .context("soft-copy path")?
        .to_string();
    let process = workload.spawn(
        "cov",
        &[
            "b", "--cell", "C", "--module", &soft_arg, "--go", &go_arg, "--iters", "2", "--hold",
        ],
        &[],
    )?;
    drive_until_mapped(&mut coordinator, &[process.pid()])?;
    std::fs::write(&go, b"")?;
    process.wait_for("DONE ", Duration::from_secs(60))?;
    let (_by_fn, total, bad) = ledger_calls(&process.out)?;
    ensure!(
        bad == 0,
        "the post-fault script never fails: {:?}",
        process.lines()
    );
    ensure!(total > 0, "the script made post-fault provider calls");
    // Drive the begun transaction one machine step at a time until
    // the audited batch stages, then assert the coverage failure on
    // it directly.
    lane.begin_joint_commit(true).map_err(|refusal| {
        let reason = match refusal {
            crate::inventory_semantics::JointCommitRefusal::NotInitialized => "not initialized",
            crate::inventory_semantics::JointCommitRefusal::OutstandingRequest => {
                "outstanding request"
            }
            crate::inventory_semantics::JointCommitRefusal::DispositionRequired => {
                "disposition required"
            }
        };
        anyhow::anyhow!("keyops-cov: begin refused: {reason}")
    })?;
    let revision_before = coordinator.registry().published_revision();
    let audit_started = Instant::now();
    let (outcome_count, covfault_calls) = loop {
        let mut budget = crate::inventory_semantics::JointWorkBudget {
            remaining_actions: 1,
            deadline: Instant::now() + Duration::from_secs(60),
        };
        lane.service_joint(
            &mut coordinator,
            crate::inventory_semantics::JointServiceMode::Running,
            &mut budget,
        )
        .map_err(|reason| {
            anyhow::anyhow!(
                "keyops-cov: audit service refused: {reason} disposition={:?} waiters={:?}",
                lane.joint_disposition_reason(),
                lane.joint_stuck_diagnostic_for_test(),
            )
        })?;
        if let Some(batch) = coordinator.pending_semantic_batch_for_test() {
            let outcomes = batch.outcomes();
            ensure!(
                outcomes.iter().any(|outcome| matches!(
                    outcome,
                    TickOutcome::Invalidation(loss)
                        if matches!(loss.scope(), InvalidationScope::CoverageFailed)
                )),
                "the audited batch carries CoverageFailed ({} outcomes)",
                outcomes.len()
            );
            let covfault = outcomes
                .iter()
                .filter(|outcome| {
                    matches!(
                        outcome,
                        TickOutcome::Call(call)
                            if matches!(call.route(), Route::Unknown(UnknownReason::CoverageFault))
                    )
                })
                .count();
            ensure!(
                covfault > 0,
                "the audited batch routes post-fault calls to CoverageFault ({} outcomes)",
                outcomes.len()
            );
            break (outcomes.len(), covfault);
        }
        ensure!(
            audit_started.elapsed() < Duration::from_secs(120),
            "keyops-cov: no audited batch after 120 s; stuck audit={:?} h3={:?} waiters={:?}",
            lane.joint_audit_diagnostic_for_test(),
            coordinator.reference_h3_audit_state(),
            lane.joint_stuck_diagnostic_for_test(),
        );
    };
    eprintln!(
        "KEY_OPS_COVFAULT_COVERAGE total={total} covfault={covfault_calls} outcomes={outcome_count}"
    );
    ensure!(
        u64::try_from(covfault_calls).unwrap_or(u64::MAX) >= total,
        "every post-fault script call routes to CoverageFault: covfault {covfault_calls} >= total {total}"
    );
    // One driver hook on the faulted lane: the pump refuses again
    // on the sticky fault, the hook still services the machine, and
    // the fallback stop reason names Unavailable.
    let service_calls_before = lane.joint_service_calls_for_test();
    let mut driver = ClassicDriver {
        coordinator: &mut coordinator,
        inventory_scope: None,
        scope: InventoryRunScope::System,
        seal_scope: Scope::System,
        cgroup: None,
        max_scan_pids: None,
        guard: UnavailableImageGuard,
        deadline: None,
        attach_backend: crate::attach::BackendSelection::Auto,
        identity: None,
        display: None,
        semantic: Some(lane),
        scan_seal_pending: false,
        scan_seal_settle: super::ScanSealSettle::default(),
        semantic_staged: false,
        seated_summary: None,
        second_signal: None,
        lifecycle: crate::inventory_promotion::lifecycle::SelectedLifecycleService::new(),
        completion_source: None,
        pending_install: None,
        installed_promotion: None,
        retiring: None,
        joint_finish: JointFinishDriver::NotBegun,
        stop_requested: false,
        prearm_stop_probe: None,
        prearm_probe_stop: None,
        joint_first_error: None,
        suspended: false,
        joint_commit_pending: false,
        joint_tick_refusal: None,
        joint_commit_retries: 0,
        #[cfg(test)]
        terminal_seq_calls: 0,
        #[cfg(test)]
        reclaim_calls: Vec::new(),
        #[cfg(test)]
        joint_begin_calls: 0,
        #[cfg(test)]
        joint_step_calls: 0,
        #[cfg(test)]
        joint_commit_polls: 0,
        #[cfg(test)]
        take_promotion_work_calls: 0,
        #[cfg(test)]
        drive_pending_install_calls: 0,
        #[cfg(test)]
        service_caller_metadata_calls: 0,
        #[cfg(test)]
        commit_calls: 0,
    };
    driver.on_tick();
    let lane = driver.semantic.as_ref().expect("lane stays seated");
    ensure!(
        lane.joint_service_calls_for_test() == service_calls_before + 1,
        "the hook services the machine despite the pump fault"
    );
    ensure!(
        lane.joint_disposition_reason().is_none(),
        "the serviced machine latches nothing: {:?}",
        lane.joint_disposition_reason()
    );
    ensure!(
        driver.joint_tick_refusal == Some(crate::inventory_semantics::SemanticRefusal::Unavailable),
        "the fallback stop reason names Unavailable: {:?}",
        driver.joint_tick_refusal
    );
    let hook_order = driver
        .semantic
        .as_ref()
        .expect("lane stays seated")
        .hook_order_for_test();
    eprintln!("KEY_OPS_COVFAULT_HOOK order={hook_order:?}");
    ensure!(
        hook_order.ends_with(&["pump", "machine"]),
        "the hook pumped before servicing the machine, so Unavailable names the pump: {hook_order:?}"
    );
    let mut lane = driver.semantic.take().expect("lane stays seated");
    let coordinator = &mut *driver.coordinator;
    // The faulted transaction still publishes with coverage failed.
    // Poll first: the demand may already have published in the hook
    // above, and a service before its take would collect an unbound
    // drain original and re-sample the prepared base the pin reads.
    let publish_started = Instant::now();
    loop {
        let mut budget = crate::inventory_semantics::JointWorkBudget {
            remaining_actions: 1024,
            deadline: Instant::now() + Duration::from_millis(10),
        };
        let commit = lane
            .poll_joint_commit(&mut *coordinator, &mut budget)
            .map_err(|reason| {
                anyhow::anyhow!(
                    "keyops-cov: commit poll refused: {reason} disposition={:?} waiters={:?}",
                    lane.joint_disposition_reason(),
                    lane.joint_stuck_diagnostic_for_test(),
                )
            })?;
        if let crate::discovery::engine::inventory_coordinator::JointCommitProgress::Published(
            receipt,
        ) = commit
        {
            // Per-transaction pin (see service_to_published): the
            // demand bound at `base` and published exactly once. The
            // poll-first order keeps the base stable: no service runs
            // between this demand's publish and its take.
            let base = lane.joint_drive_state_for_test().7;
            let revision_after = coordinator.registry().published_revision();
            eprintln!(
                "KEY_OPS_COVFAULT_PUBLISH base={base} receipt={} window={revision_before}->{revision_after}",
                receipt.registry_published,
            );
            ensure!(
                receipt.registry_published == base + 1,
                "keyops-cov: this transaction published exactly once: base {base} -> \
                 receipt {} (window {revision_before}->{revision_after})",
                receipt.registry_published,
            );
            break;
        }
        let mut budget = crate::inventory_semantics::JointWorkBudget {
            remaining_actions: 1024,
            deadline: Instant::now() + Duration::from_millis(10),
        };
        lane.service_joint(
            &mut *coordinator,
            crate::inventory_semantics::JointServiceMode::Running,
            &mut budget,
        )
        .map_err(|reason| {
            anyhow::anyhow!(
                "keyops-cov: publish service refused: {reason} disposition={:?} waiters={:?}",
                lane.joint_disposition_reason(),
                lane.joint_stuck_diagnostic_for_test(),
            )
        })?;
        ensure!(
            publish_started.elapsed() < Duration::from_secs(120),
            "keyops-cov: unpublished after 120 s; stuck audit={:?} h3={:?} waiters={:?}",
            lane.joint_audit_diagnostic_for_test(),
            coordinator.reference_h3_audit_state(),
            lane.joint_stuck_diagnostic_for_test(),
        );
    }
    ensure!(
        lane.joint_disposition_reason().is_none(),
        "the published machine latches nothing: {:?}",
        lane.joint_disposition_reason()
    );
    // Finish still publishes on the faulted lane.
    lane.begin_joint_finish(coordinator)
        .map_err(|reason| anyhow::anyhow!("finish begins on the faulted lane: {reason}"))?;
    let mut published = false;
    for _ in 0..512 {
        let mut budget = crate::inventory_semantics::JointWorkBudget {
            remaining_actions: 1024,
            deadline: Instant::now() + Duration::from_secs(10),
        };
        match lane.poll_joint_finish(coordinator, &mut budget) {
            Ok(
                crate::discovery::engine::inventory_coordinator::JointCommitProgress::Published(_),
            ) => {
                published = true;
                break;
            }
            Ok(crate::discovery::engine::inventory_coordinator::JointCommitProgress::Pending) => {}
            Err(reason) => anyhow::bail!("finish polls on the faulted lane: {reason}"),
        }
    }
    ensure!(published, "Finish publishes with coverage failed");
    drop(driver);
    eprintln!(
        "KEY_OPS_COVFAULT refused=Unavailable latched=false outcomes={outcome_count} \
         covfault={covfault_calls} finish=published"
    );
    Ok(())
}

/// Gated guard expiry: a Finish gates the lane, then a stalled waiter
/// set still expires through guard expiry and the finish publishes,
/// with the expired waiter staged as a typed unobserved outcome and
/// counted in the unrouted gap. Old code refused the expiry at the
/// wrapper gate and latched the finish. Root BPF lane, serial.
#[test]
#[ignore = "privileged: gated guard expiry expires waiters and publishes"]
fn privileged_joint_gated_guard_expiry_expires_and_publishes() -> Result<()> {
    use crate::discovery::instances::{Route, UnknownReason};
    use crate::semantic_capture::TickOutcome;
    use std::time::{Duration, Instant};
    let workload = JointWorkload::build()?;
    let mut coordinator =
        system_joint_coordinator(&[workload.soft_copy.clone(), workload.held.clone()])?;
    let manifest_soft = provider_joint_manifest(
        workload.workload.dir.path(),
        &workload.soft_copy,
        JOINT_SOFT_FUNCTIONS,
        "keyops-gatedexp-soft.dr37.json",
    )?;
    let manifest_held = provider_joint_manifest(
        workload.workload.dir.path(),
        &workload.held,
        &["C_SignInit", "C_Sign"],
        "keyops-gatedexp-held.dr37.json",
    )?;
    if env!("P11SCOPE_JOURNAL_ENABLED") != "1" {
        return refuse_linked_without_journal(
            &mut coordinator,
            vec![manifest_soft, manifest_held],
            "KEY_OPS_GATEDEXP",
        );
    }
    let mut lane =
        start_joint_lane_with_journal(&mut coordinator, vec![manifest_soft, manifest_held])?;
    // One stalled waiter: no job, no hold, no scan, so its floor
    // holds merges incomplete and quiet until the guard trips.
    let mut base: p11scope_ebpf_common::EventRecord = unsafe { std::mem::zeroed() };
    base.event.image = p11scope_ebpf_common::ImageIdentity {
        task_cookie: 71,
        exec_id: 0,
    };
    base.event.event_type = p11scope_ebpf_common::event_type::CALL;
    let token = lane
        .pose_live_h0_guard_stall_for_test(crate::events::DecodedEventRecord {
            base,
            object: None,
            joint_resource: None,
        })
        .expect("the live lane poses its stall");
    lane.begin_joint_finish(&mut coordinator)
        .map_err(|reason| anyhow::anyhow!("finish begins on the stalled lane: {reason}"))?;
    let mut published = false;
    let mut saw_outcome = false;
    let started = Instant::now();
    // Single-action polls: the staged batch and gap stay observable
    // across polls instead of flashing past inside one quantum.
    for _ in 0..512 {
        let mut budget = crate::inventory_semantics::JointWorkBudget {
            remaining_actions: 1,
            deadline: Instant::now() + Duration::from_secs(60),
        };
        match lane.poll_joint_finish(&mut coordinator, &mut budget) {
            Ok(
                crate::discovery::engine::inventory_coordinator::JointCommitProgress::Published(_),
            ) => {
                published = true;
            }
            Ok(crate::discovery::engine::inventory_coordinator::JointCommitProgress::Pending) => {}
            Err(reason) => anyhow::bail!("finish polls on the stalled lane: {reason}"),
        }
        if !saw_outcome && let Some(batch) = coordinator.pending_semantic_batch_for_test() {
            saw_outcome = batch.outcomes().iter().any(|outcome| {
                matches!(
                    outcome,
                    TickOutcome::Call(call)
                        if call.token() == Some(token)
                            && matches!(call.route(), Route::Unknown(UnknownReason::Unobserved))
                            && call.image().task_cookie == 71
                )
            });
        }
        if published {
            break;
        }
        ensure!(
            started.elapsed() < Duration::from_secs(120),
            "gated-exp: unpublished after 120 s; stuck audit={:?} waiters={:?}",
            lane.joint_audit_diagnostic_for_test(),
            lane.joint_stuck_diagnostic_for_test(),
        );
    }
    ensure!(published, "the gated finish publishes after expiry");
    ensure!(
        saw_outcome,
        "the expired waiter stages as a typed unobserved outcome"
    );
    // The aggregated unrouted row materializes at settle: the
    // expired waiter counts there under its reason label.
    coordinator.registry_mut().stage_settled_aggregates();
    coordinator.registry_mut().publish();
    let gaps = coordinator.registry().gaps();
    let unrouted: Vec<_> = gaps
        .iter()
        .filter(|gap| gap.subject.starts_with("semantic calls unrouted"))
        .collect();
    ensure!(
        unrouted.len() == 1,
        "one aggregated unrouted row names the loss: {gaps:?}"
    );
    ensure!(
        unrouted[0].reason.contains("unobserved=1"),
        "the row counts the expired waiter: {}",
        unrouted[0].reason
    );
    eprintln!(
        "KEY_OPS_GATEDEXP token={token} outcome={saw_outcome} gap={}",
        unrouted[0].reason
    );
    Ok(())
}

/// Healthy linked control: the same linked flow as the fault twin
/// without the staged fault, through the audited batch. The pump serves
/// instead of refusing, the audited batch carries no CoverageFailed, and
/// the script's calls route normally (none to CoverageFault). That is
/// the negative control that makes the fault twin's CoverageFailed
/// interpretable. Root BPF lane, serial.
///
/// The control ends at the batch: past the audit, any further machine
/// advance on the clean lane deterministically latches `Unavailable`
/// (4/4: three driver-hook services plus one commit poll), while the
/// faulted lane advances, publishes and finishes unlatched. That
/// divergence is a product-behavior question for the linked-lane owners
/// (H0 guard semantics on clean linked lanes), not part of this control.
#[test]
#[ignore = "privileged: healthy linked control routes normally without CoverageFailed"]
fn privileged_key_operations_linked_healthy_routes_without_coverage_failed() -> Result<()> {
    use crate::discovery::instances::{Route, UnknownReason};
    use crate::semantic_capture::{InvalidationScope, TickOutcome};
    use anyhow::Context as _;
    use std::time::{Duration, Instant};
    let workload = JointWorkload::build()?;
    let mut coordinator =
        system_joint_coordinator(&[workload.soft_copy.clone(), workload.held.clone()])?;
    let manifest_soft = provider_joint_manifest(
        workload.workload.dir.path(),
        &workload.soft_copy,
        JOINT_SOFT_FUNCTIONS,
        "keyops-healthy-soft.dr37.json",
    )?;
    let manifest_held = provider_joint_manifest(
        workload.workload.dir.path(),
        &workload.held,
        &["C_SignInit", "C_Sign"],
        "keyops-healthy-held.dr37.json",
    )?;
    if env!("P11SCOPE_JOURNAL_ENABLED") != "1" {
        return refuse_linked_without_journal(
            &mut coordinator,
            vec![manifest_soft, manifest_held],
            "KEY_OPS_HEALTHY",
        );
    }
    let mut lane =
        start_joint_lane_with_journal(&mut coordinator, vec![manifest_soft, manifest_held])?;
    // No staged fault: the pump serves on the running capture.
    let deadline = Instant::now() + Duration::from_secs(5);
    let pumped = lane.service_linked_live_discovery(64, deadline);
    ensure!(pumped.is_ok(), "a healthy live pump serves: {pumped:?}");
    ensure!(lane.has_joint_machine(), "no latch: machine installed");
    ensure!(
        lane.joint_disposition_reason().is_none(),
        "no disposition on the healthy lane: {:?}",
        lane.joint_disposition_reason()
    );
    ensure!(lane.is_live(), "the lane stays live");
    // The same post-seal provider calls as the fault twin: a gated
    // script process maps first, then runs its calls right before the
    // audit drive, so the next audited batch carries them.
    let go = workload.path("keyops-healthy-go");
    let go_arg = go.to_str().context("go path")?.to_string();
    let soft_arg = workload
        .soft_copy
        .to_str()
        .context("soft-copy path")?
        .to_string();
    let process = workload.spawn(
        "healthy",
        &[
            "b", "--cell", "C", "--module", &soft_arg, "--go", &go_arg, "--iters", "2", "--hold",
        ],
        &[],
    )?;
    drive_until_mapped(&mut coordinator, &[process.pid()])?;
    std::fs::write(&go, b"")?;
    process.wait_for("DONE ", Duration::from_secs(60))?;
    let (_by_fn, total, bad) = ledger_calls(&process.out)?;
    ensure!(
        bad == 0,
        "the healthy script never fails: {:?}",
        process.lines()
    );
    ensure!(total > 0, "the script made healthy provider calls");
    // Drive the begun transaction one machine step at a time until
    // the audited batch stages, then assert the healthy shape on it
    // directly: no CoverageFailed, nothing to CoverageFault, and the
    // script's calls joined normally.
    lane.begin_joint_commit(true).map_err(|refusal| {
        let reason = match refusal {
            crate::inventory_semantics::JointCommitRefusal::NotInitialized => "not initialized",
            crate::inventory_semantics::JointCommitRefusal::OutstandingRequest => {
                "outstanding request"
            }
            crate::inventory_semantics::JointCommitRefusal::DispositionRequired => {
                "disposition required"
            }
        };
        anyhow::anyhow!("keyops-healthy: begin refused: {reason}")
    })?;
    let audit_started = Instant::now();
    let (outcome_count, covfault_calls, joined_calls) = loop {
        let mut budget = crate::inventory_semantics::JointWorkBudget {
            remaining_actions: 1,
            deadline: Instant::now() + Duration::from_secs(60),
        };
        lane.service_joint(
            &mut coordinator,
            crate::inventory_semantics::JointServiceMode::Running,
            &mut budget,
        )
        .map_err(|reason| {
            anyhow::anyhow!(
                "keyops-healthy: audit service refused: {reason} disposition={:?} waiters={:?}",
                lane.joint_disposition_reason(),
                lane.joint_stuck_diagnostic_for_test(),
            )
        })?;
        if let Some(batch) = coordinator.pending_semantic_batch_for_test() {
            let outcomes = batch.outcomes();
            ensure!(
                !outcomes.iter().any(|outcome| matches!(
                    outcome,
                    TickOutcome::Invalidation(loss)
                        if matches!(loss.scope(), InvalidationScope::CoverageFailed)
                )),
                "the healthy audited batch carries no CoverageFailed ({} outcomes)",
                outcomes.len()
            );
            let covfault = outcomes
                .iter()
                .filter(|outcome| {
                    matches!(
                        outcome,
                        TickOutcome::Call(call)
                            if matches!(call.route(), Route::Unknown(UnknownReason::CoverageFault))
                    )
                })
                .count();
            let joined = outcomes
                .iter()
                .filter(|outcome| {
                    matches!(
                        outcome,
                        TickOutcome::Call(call) if matches!(call.route(), Route::Joined(_))
                    )
                })
                .count();
            eprintln!(
                "KEY_OPS_HEALTHY_COVERAGE total={total} covfault={covfault} joined={joined} outcomes={}",
                outcomes.len()
            );
            ensure!(
                covfault == 0,
                "no healthy call routes to CoverageFault ({} outcomes)",
                outcomes.len()
            );
            ensure!(
                u64::try_from(joined).unwrap_or(u64::MAX) >= total,
                "the script's calls route normally: joined {joined} >= total {total}"
            );
            break (outcomes.len(), covfault, joined);
        }
        ensure!(
            audit_started.elapsed() < Duration::from_secs(120),
            "keyops-healthy: no audited batch after 120 s; stuck audit={:?} h3={:?} waiters={:?}",
            lane.joint_audit_diagnostic_for_test(),
            coordinator.reference_h3_audit_state(),
            lane.joint_stuck_diagnostic_for_test(),
        );
    };
    ensure!(
        lane.joint_disposition_reason().is_none(),
        "the audited machine latches nothing: {:?}",
        lane.joint_disposition_reason()
    );
    eprintln!(
        "KEY_OPS_HEALTHY served=true latched=false outcomes={outcome_count} \
         covfault={covfault_calls} joined={joined_calls}"
    );
    Ok(())
}

/// Marker gate: an ordinary live seal publishes no attach
/// generation (0, cell untouched), while a journal live seal mints
/// one (>= 1). Root BPF lane, serial.
#[test]
#[ignore = "privileged: live seal generation publishes only with the journal pair"]
fn privileged_key_operations_seal_generation_gated_by_flag() -> Result<()> {
    let workload = JointWorkload::build()?;
    let mut coordinator =
        system_joint_coordinator(&[workload.soft_copy.clone(), workload.held.clone()])?;
    let manifest_soft = provider_joint_manifest(
        workload.workload.dir.path(),
        &workload.soft_copy,
        JOINT_SOFT_FUNCTIONS,
        "keyops-gen-soft.dr37.json",
    )?;
    let manifest_held = provider_joint_manifest(
        workload.workload.dir.path(),
        &workload.held,
        &["C_SignInit", "C_Sign"],
        "keyops-gen-held.dr37.json",
    )?;
    // Flag off: the ordinary seal keeps generation 0 in every build.
    let lane = start_joint_lane(&mut coordinator, vec![manifest_soft, manifest_held])?;
    assert_eq!(
        lane.live_seal_generation_for_test(),
        Some(0),
        "an ordinary live seal publishes nothing"
    );
    drop(lane);
    drop(coordinator);
    // Flag on: only a journal build can seal linked and publish.
    if env!("P11SCOPE_JOURNAL_ENABLED") != "1" {
        eprintln!("KEY_OPS_GENERATION ordinary=0 journal=inapplicable");
        return Ok(());
    }
    let workload = JointWorkload::build()?;
    let mut coordinator =
        system_joint_coordinator(&[workload.soft_copy.clone(), workload.held.clone()])?;
    let manifest_soft = provider_joint_manifest(
        workload.workload.dir.path(),
        &workload.soft_copy,
        JOINT_SOFT_FUNCTIONS,
        "keyops-gen-soft2.dr37.json",
    )?;
    let manifest_held = provider_joint_manifest(
        workload.workload.dir.path(),
        &workload.held,
        &["C_SignInit", "C_Sign"],
        "keyops-gen-held2.dr37.json",
    )?;
    let lane = start_joint_lane_with_journal(&mut coordinator, vec![manifest_soft, manifest_held])?;
    let generation = lane.live_seal_generation_for_test();
    assert!(
        generation.is_some_and(|generation| generation >= 1),
        "a journal live seal publishes its generation: {generation:?}"
    );
    eprintln!(
        "KEY_OPS_GENERATION ordinary=0 journal={}",
        generation.unwrap_or(0)
    );
    Ok(())
}

/// Sizes lane under privilege: on a FULL journal build the lane
/// seals with `key_sizes: true` (the length pair loads on this
/// kernel and the seal publishes); on a build without the length
/// programs the sizes request refuses loudly, explained by the
/// embedded object. On a build without the journal pair the twin
/// asserts the sizes-request refusal plus the two linked refusals it
/// owns (journal preparation names the omitted build; a linked start
/// refuses attachment) and reports the cell inapplicable. Every arm
/// pins its shape live —
/// the one privileged cell that loads the length pair.
#[test]
#[ignore = "privileged: live journal lane seals with key sizes on FULL, refuses without the length pair"]
fn privileged_key_sizes_journal_seals_with_length_pair() -> Result<()> {
    let workload = JointWorkload::build()?;
    let mut coordinator =
        system_joint_coordinator(&[workload.soft_copy.clone(), workload.held.clone()])?;
    let manifest_soft = provider_joint_manifest(
        workload.workload.dir.path(),
        &workload.soft_copy,
        JOINT_SOFT_FUNCTIONS,
        "keyops-sizes-soft.dr37.json",
    )?;
    let manifest_held = provider_joint_manifest(
        workload.workload.dir.path(),
        &workload.held,
        &["C_SignInit", "C_Sign"],
        "keyops-sizes-held.dr37.json",
    )?;
    if env!("P11SCOPE_JOURNAL_ENABLED") != "1" {
        // The cell's subject is the sizes request: it refuses on an
        // omitted build too, with the same finite reason.
        use anyhow::Context as _;
        let sizes_spec = crate::attach::journal::JournalSpec { key_sizes: true };
        let error = sizes_spec
            .prepare()
            .err()
            .context("the omitted build refuses the sizes request")?;
        ensure!(
            format!("{error:#}").contains("journal-pair-unavailable-in-build"),
            "the omitted build refuses sizes with its finite reason: {error:#}"
        );
        return refuse_linked_without_journal(
            &mut coordinator,
            vec![manifest_soft, manifest_held],
            "KEY_SIZES_JOURNAL",
        );
    }
    match start_joint_lane_with_journal_sizes(
        &mut coordinator,
        vec![manifest_soft, manifest_held],
        true,
    ) {
        Ok(lane) => {
            let generation = lane.live_seal_generation_for_test();
            assert!(
                generation.is_some_and(|generation| generation >= 1),
                "a sizes live seal publishes its generation: {generation:?}"
            );
            eprintln!(
                "KEY_SIZES_JOURNAL sealed generation={}",
                generation.unwrap_or(0)
            );
            Ok(())
        }
        Err(error) => {
            // A sizes refusal is finite only when the embedded
            // object omits the length pair (P0); on FULL a refusal
            // is a broken load and fails the cell.
            let parsed = aya_obj::Object::parse(crate::EBPF_JOURNAL_OBJECT)
                .map_err(|parse| anyhow::anyhow!("the journal object parses: {parse}"))?;
            let missing: Vec<&str> = crate::attach::journal::LENGTH_PROGRAMS
                .iter()
                .copied()
                .filter(|name| !parsed.programs.contains_key(*name))
                .collect();
            ensure!(
                !missing.is_empty(),
                "FULL carries the length pair, so a sizes refusal is a broken load: {error:#}"
            );
            eprintln!(
                "KEY_SIZES_JOURNAL refused, length pair omitted: {}",
                missing.join(",")
            );
            Ok(())
        }
    }
}

/// One JOINT_R16 drive-state line: the lane gates plus the machine's
/// retained phase/demand, before every driven step (and after a
/// refusal, where the retained phase names the exact failing step).
fn joint_drive_line(
    lane: &crate::inventory_semantics::AttestedSemanticLane,
    coordinator: &InventoryCoordinator<OsProcessSource>,
    tag: &str,
    step: &str,
) {
    let (live, gated, finished, ticks, phase, demand, work, base, staging) =
        lane.joint_drive_state_for_test();
    let work = work.map_or_else(
        || "-".to_string(),
        |(attempted, pending)| format!("{attempted}/{pending}"),
    );
    let staging = staging.map_or_else(|| "-".to_string(), |detail| detail.to_string());
    let stuck = lane.joint_stuck_diagnostic_for_test();
    let stuck = stuck.as_deref().unwrap_or("-");
    let trip = lane.joint_guard_trip_for_test().unwrap_or("-");
    eprintln!(
        "JOINT_R16 {tag} step={step} live={} gated={} finished={} ticks={ticks} \
         phase={phase} demand={demand} work={work} base={base} staging={staging} \
         revision={} feeds={} stuck={stuck} trip={trip}",
        u8::from(live),
        u8::from(gated),
        u8::from(finished),
        coordinator.registry().published_revision(),
        coordinator.registry().joint_feeds(),
    );
}
