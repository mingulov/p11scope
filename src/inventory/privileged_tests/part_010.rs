
/// Stop the seated Joint lane through the production finish driver and
/// hand its session over with joined same-owner cleanup: begin to
/// Published, H0 stop, wound-down, take, and a genuine mint from the
/// production completion minter. Every loop is bounded (finite stop).
fn finish_stop_take_mint(
    driver: &mut ClassicDriver<'_>,
    tag: &str,
) -> Result<crate::inventory_promotion::lifecycle::SessionNativeCompletion> {
    use crate::inventory_promotion::lifecycle::NativeCompletionSource as _;
    joint_drive_line(
        driver.semantic.as_ref().expect("lane"),
        &*driver.coordinator,
        tag,
        "finish-begin",
    );
    driver.begin_final_joint_finish();
    ensure!(
        driver.joint_finish == JointFinishDriver::Polling,
        "{tag}: the live begin returns Ok and polls, got {:?}",
        driver.joint_finish
    );
    ensure!(
        !driver
            .semantic
            .as_ref()
            .expect("lane")
            .joint_finish_disposition_required(),
        "{tag}: the Ok begin latches nothing"
    );
    let mut polls = 0u64;
    loop {
        let outcome = {
            let (coordinator, semantic, finish, first_error) = (
                &mut *driver.coordinator,
                &mut driver.semantic,
                &mut driver.joint_finish,
                &mut driver.joint_first_error,
            );
            ClassicDriver::step_begun_joint_finish(semantic, finish, coordinator, first_error)
        };
        polls += 1;
        if driver.joint_finish == JointFinishDriver::Published {
            break;
        }
        ensure!(
            !matches!(outcome, JointStepOutcome::Abandoned),
            "{tag}: the live poll never abandons"
        );
        ensure!(
            polls < 200,
            "{tag}: the live poll reaches Published within 200 polls"
        );
    }
    eprintln!("JOINT_R16 {tag} published_after={polls}");
    let domain = driver.semantic.as_ref().expect("lane").domain();
    {
        let (coordinator, semantic) = (&mut *driver.coordinator, &mut driver.semantic);
        let lane = semantic.as_mut().expect("lane");
        if let Some(finish) = lane.finish_semantic_stop() {
            coordinator.stage_semantic_batch(finish);
            lane.note_semantic_staged();
            commit_semantic_finish(coordinator, lane)?;
            lane.note_semantic_published();
        }
        ensure!(lane.is_finished(), "{tag}: H0 stops");
    }
    let mut wound_polls = 0u64;
    loop {
        let (coordinator, semantic) = (&mut *driver.coordinator, &mut driver.semantic);
        let lane = semantic.as_mut().expect("lane");
        match lane.poll_wound_down(coordinator, &mut std::io::sink()) {
            Ok(true) => break,
            Ok(false) => {}
            Err(refusal) => anyhow::bail!("{tag}: the live wound-down never refuses: {refusal}"),
        }
        wound_polls += 1;
        ensure!(
            wound_polls < 600,
            "{tag}: the live detach joins within 600 polls"
        );
        std::thread::sleep(Duration::from_millis(10));
    }
    let session = driver
        .semantic
        .as_mut()
        .expect("lane")
        .take_joined_session()
        .map_err(|refusal| {
            anyhow::anyhow!("{tag}: the wound-down lane hands its session: {refusal}")
        })?
        .with_context(|| format!("{tag}: the live take hands the session"))?;
    eprintln!("JOINT_R16 {tag} wound_down_after={wound_polls} take=some");
    let mut minter = crate::attach::NativeCompletionMinter::new();
    minter.note_wound_down(domain, session);
    let started = Instant::now();
    loop {
        if let Some(completion) = minter.poll_completion(domain) {
            ensure!(
                completion.domain() == domain,
                "{tag}: the genuine mint names the wound-down domain"
            );
            ensure!(
                minter.take_first_failure().is_none(),
                "{tag}: the genuine mint never fails"
            );
            eprintln!(
                "JOINT_R16 {tag} minted after {} ms",
                started.elapsed().as_millis()
            );
            return Ok(completion);
        }
        ensure!(
            started.elapsed() < Duration::from_secs(30),
            "{tag}: the genuine mint completes within 30 s"
        );
        std::thread::sleep(Duration::from_millis(10));
    }
}

/// The fixture's held-sign mechanism: mode `a` (A/H/S) signs with
/// CKM_SHA256_HMAC (tests/fixtures/object-journal/live-joint.c defines
/// `CKM_SHA256_HMAC` and mode `a` sets it on its sign mechanism).
const A_SIGN_MECHANISM: u64 = 0x251;

/// The od33-1 lane disclosure, counted by its frozen reason code: the
/// subject text may evolve, the reason is the contract. Caller-less by
/// construction (once per lane).
fn count_joint_journal_unavailable(coordinator: &InventoryCoordinator<OsProcessSource>) -> u64 {
    let registry = coordinator.registry();
    registry
        .gaps()
        .iter()
        .zip(registry.gap_repeats().iter())
        .filter(|(gap, _)| gap.caller.is_none() && gap.reason == "joint_journal_unavailable")
        .map(|(_, repeats)| *repeats)
        .fold(0u64, |total, repeats| total.saturating_add(repeats))
}

/// Named route-loss gaps covering `caller`: its non-conversion gaps
/// plus every caller-less semantic/Joint/instance gap. Conversion
/// refusals ("semantic input refused") cover count-only calls only and
/// never explain a missing semantic edge, so they do not count; the
/// `joint_journal_unavailable` lane disclosure is caller-less but
/// carries a `key operations ...` subject outside this set, so it never
/// masks a silent drop either. Aggregates disclose at settle, so
/// unrouted accumulator keys awaiting disclosure count beside
/// retained rows: either proves the loss is named, never silent.
fn count_named_route_gaps(
    coordinator: &InventoryCoordinator<OsProcessSource>,
    caller: crate::discovery::caller_registry::CallerId,
) -> u64 {
    let registry = coordinator.registry();
    registry
        .gaps()
        .iter()
        .zip(registry.gap_repeats().iter())
        .filter(|(gap, _)| {
            (gap.caller == Some(caller) && gap.subject != "semantic input refused")
                || (gap.caller.is_none()
                    && (gap.subject.starts_with("semantic")
                        || gap.subject.starts_with("Joint")
                        || gap.subject.starts_with("instance")))
        })
        .map(|(_, repeats)| *repeats)
        .fold(
            registry.unrouted_pending_entries_for_test() as u64,
            |total, repeats| total.saturating_add(repeats),
        )
}

/// The v0.5.0 S1 pins shared by the three converted cells (R-51): no
/// Joint feed anywhere, exactly one `joint_journal_unavailable` lane
/// disclosure, and `object_observations` unavailable with the frozen
/// `journal_unavailable` reason.
fn assert_s1_joint_absence(
    coordinator: &InventoryCoordinator<OsProcessSource>,
    tag: &str,
    observations: &crate::key_operation_projection::ObjectObservations,
) -> Result<()> {
    ensure!(
        coordinator.registry().joint_feeds() == 0,
        "{tag}: no Joint feed without a journal producer: {}",
        coordinator.registry().joint_feeds()
    );
    ensure!(
        count_joint_journal_unavailable(coordinator) == 1,
        "{tag}: exactly one joint_journal_unavailable disclosure: {}",
        count_joint_journal_unavailable(coordinator)
    );
    ensure!(
        observations.status == crate::key_operation_projection::ObsStatus::Unavailable
            && observations.reason == "journal_unavailable",
        "{tag}: object observations are unavailable without a journal producer: {:?} ({})",
        observations.status,
        observations.reason
    );
    eprintln!(
        "JOINT_R16 {tag}-s1 feeds=0 disclosure=1 status={:?} reason={}",
        observations.status, observations.reason
    );
    Ok(())
}

/// Per-owner S1 feed state after a publish, plus the silent-drop rule.
/// For each owner: its caller id and binding; each of its semantic
/// edges (module, API returns, feed mode, receipt selection, staged and
/// reduced counts); its non-path gaps; then the caller-less semantic,
/// Joint and instance gaps. Ids, counts and reason codes only, no paths.
///
/// `completed` marks owners whose ledger is DONE: a completed owner that
/// is bound but shows no semantic edge and no named route-loss gap fails
/// loudly (silent drop = release blocker). A named route-loss gap passes
/// and is printed above. Held owners (`completed == false`) print only:
/// their returns may legitimately route in a later quantum.
fn s1_feed_check(
    coordinator: &InventoryCoordinator<OsProcessSource>,
    tag: &str,
    owners: &[(&str, u32, bool)],
) -> Result<()> {
    let registry = coordinator.registry();
    for (name, pid, _) in owners {
        let caller = coordinator.adapter().live_id(*pid);
        let bound = caller.is_some_and(|id| coordinator.semantic_bindings().get(id).is_some());
        eprintln!("JOINT_R16 {tag}-feed {name} pid={pid} caller={caller:?} bound={bound}");
        let Some(id) = caller else {
            continue;
        };
        for record in registry
            .instance_semantic_edges()
            .filter(|record| record.caller == id)
        {
            eprintln!(
                "JOINT_R16 {tag}-feed {name} edge module={:?} api={:?} mode={:?} selected={} staged={} reduced={}",
                record.module,
                record.api_returns,
                record.feed.mode(),
                record.feed.selected_receipt().is_some(),
                record.feed.staged_len(),
                record.feed.reduced(),
            );
        }
        for (gap, repeats) in registry.gaps().iter().zip(registry.gap_repeats().iter()) {
            if gap.caller == Some(id) && !gap.subject.contains('/') {
                eprintln!(
                    "JOINT_R16 {tag}-feed {name} gap subject={:?} reason={:?} repeats={repeats}",
                    gap.subject, gap.reason
                );
            }
        }
    }
    for (gap, repeats) in registry.gaps().iter().zip(registry.gap_repeats().iter()) {
        if gap.caller.is_none()
            && (gap.subject.starts_with("semantic")
                || gap.subject.starts_with("Joint")
                || gap.subject.starts_with("instance"))
        {
            eprintln!(
                "JOINT_R16 {tag}-feed gap subject={:?} reason={:?} repeats={repeats}",
                gap.subject, gap.reason
            );
        }
    }
    eprintln!(
        "JOINT_R16 {tag}-feed suppressed={}",
        registry.gaps_suppressed()
    );
    for (name, pid, completed) in owners {
        if !completed {
            continue;
        }
        let caller = coordinator.adapter().live_id(*pid);
        let bound = caller.is_some_and(|id| coordinator.semantic_bindings().get(id).is_some());
        let Some(id) = caller else {
            continue;
        };
        if !bound {
            continue;
        }
        let edges = registry
            .instance_semantic_edges()
            .filter(|record| record.caller == id)
            .count();
        if edges == 0 && count_named_route_gaps(coordinator, id) == 0 {
            anyhow::bail!(
                "{tag}: SILENT ROUTE LOSS for {name} (pid {pid} caller {id:?}): bound with \
                 completed calls but no semantic edge and no named gap (release blocker)"
            );
        }
    }
    Ok(())
}

/// Per-owner mapping state after a native drive: process liveness, the
/// live caller id, every adapter record for the pid (id, incarnation,
/// lifecycle, retired), and every registry edge of those callers
/// (module, mapping state). Ids, counts and states only, no paths.
fn mapping_diagnosis(
    coordinator: &InventoryCoordinator<OsProcessSource>,
    tag: &str,
    owners: &[(&str, u32)],
) {
    for (name, pid) in owners {
        let alive = std::path::Path::new(&format!("/proc/{pid}")).exists();
        let live = coordinator.adapter().live_id(*pid);
        eprintln!(
            "JOINT_R16 {tag}-map {name} pid={pid} alive={} live={live:?}",
            u8::from(alive)
        );
        for record in coordinator
            .adapter()
            .records()
            .filter(|record| record.pid == *pid)
        {
            eprintln!(
                "JOINT_R16 {tag}-map {name} record id={:?} incarnation={} lifecycle={:?} retired={}",
                record.id, record.incarnation, record.lifecycle, record.retired,
            );
            for edge in coordinator.registry().edges_of(record.id) {
                eprintln!(
                    "JOINT_R16 {tag}-map {name} edge module={:?} mapping={:?}",
                    edge.module, edge.mapping,
                );
            }
        }
    }
}

/// Read-only checkpoints locate the first observed phase of a retained
/// leader-link gap. The current caller for its numeric PID may differ
/// from the gap's historical caller; neither is inferred from A/B.
fn first_birth_leader_gap_diagnosis(
    coordinator: &InventoryCoordinator<OsProcessSource>,
    tag: &str,
) {
    let registry = coordinator.registry();
    let mut count = 0;
    for (index, gap) in registry.gaps().iter().enumerate() {
        if gap.subject != "leader task link loss" {
            continue;
        }
        count += 1;
        let current = gap.pid.and_then(|pid| coordinator.adapter().live_id(pid));
        eprintln!(
            "JOINT_R16 {tag}-leader-gap caller={:?} pid={:?} module={:?} repeats={:?} current={current:?} reason={:?}",
            gap.caller,
            gap.pid,
            gap.module,
            registry.gap_repeats().get(index),
            gap.reason,
        );
    }
    eprintln!(
        "JOINT_R16 {tag}-leader-gaps revision={} rows={count}",
        registry.published_revision(),
    );
}

/// One JOINT_R16 coverage-state line: capture/router image_failed
/// flags, discovery completeness, faulted keys, the faulted-overflow
/// latch and router counters. The stuck dump and the healthy q1
/// baseline share it, so a refusal names the mechanism it proved.
fn joint_coverage_line(lane: &crate::inventory_semantics::AttestedSemanticLane, tag: &str) {
    let Some((capture_failed, discovery_complete, (router_failed, faulted, overflowed), counters)) =
        lane.router_coverage_for_test()
    else {
        eprintln!("JOINT_R16 {tag}-cover none");
        return;
    };
    eprintln!(
        "JOINT_R16 {tag}-cover capture_failed={capture_failed} \
         discovery_complete={discovery_complete} router_failed={router_failed} \
         faulted={faulted} overflowed={overflowed} joined={} observations={} \
         coverage_faults={} eras={} miss_eras={} observed_evict={} faulted_evict={} \
         retired_evict={} absence_overflows={}",
        counters.joined,
        counters.observations,
        counters.coverage_faults,
        counters.eras,
        counters.miss_eras,
        counters.observed_evictions,
        counters.faulted_evictions,
        counters.retired_evictions,
        counters.absence_overflows,
    );
    match lane.instance_fault_cells_for_test() {
        Some((fault, sticky)) => {
            eprintln!("JOINT_R16 {tag}-cover fault_cell={fault} sticky_cell={sticky}");
        }
        None => eprintln!("JOINT_R16 {tag}-cover cells=unreadable"),
    }
    match lane.instance_hook_misses_for_test() {
        Some(misses) => {
            let total: u64 = misses.iter().map(|(_, misses)| misses).sum();
            let detail = misses
                .iter()
                .map(|(name, misses)| format!("{name}={misses}"))
                .collect::<Vec<_>>()
                .join(" ");
            eprintln!("JOINT_R16 {tag}-cover hook_misses={total} [{detail}]");
        }
        None => eprintln!("JOINT_R16 {tag}-cover hook_misses=unreadable"),
    }
}

/// The q1 shed verdict: a host cross-talk coverage failure shed the
/// pre-release calls and no edge can ever mint, so the cell FAILS
/// with a named environmental refusal (the runner records FAIL),
/// never passes or skips. Every input must hold: the calls account
/// (balanced, with visible shed), an edge is still missing, the
/// lane latched image_failed (no future observation, receipt,
/// binding or edge is possible), and the shed discloses its
/// coverage-fault reason. Anything weaker waits for the drain (or
/// the backstop deadline), so a late bind or an unproven stuck
/// shape never mislabels. Pinned below.
fn r16_q1_shed_verdict(
    balanced: bool,
    edges_missing: bool,
    shed: u64,
    capture_failed: bool,
    coverage_fault_disclosed: bool,
    detail: &str,
) -> Result<()> {
    if balanced && edges_missing && shed > 0 && capture_failed && coverage_fault_disclosed {
        bail!(
            "r16-q1: environmental refusal (host cross-talk coverage failure voids the \
             first-birth q1 baseline): {detail}"
        );
    }
    Ok(())
}

// Branch-forcing pins: the full stuck shape refuses (Err carries the
// named refusal and the evidence detail), while each single missing
// input proceeds (Ok). Reverting the verdict tail to `Ok(())` turns
// the refusal pin red; dropping any input check turns its pin red.
#[test]
fn r16_q1_shed_verdict_refuses_the_proven_stuck_shape() {
    let err = r16_q1_shed_verdict(true, true, 17, true, true, "entered 17 vs api 0 + shed 17")
        .expect_err("the proven stuck shape must refuse, never pass-or-skip");
    let message = format!("{err:#}");
    assert!(
        message.contains("environmental refusal"),
        "the refusal names itself: {message}"
    );
    assert!(
        message.contains("entered 17 vs api 0 + shed 17"),
        "the refusal carries the evidence detail: {message}"
    );
}

#[test]
fn r16_q1_shed_verdict_waits_unless_every_input_holds() {
    // Each single missing input proceeds: unbalanced spillover,
    // satisfied edges, no visible shed, a healthy lane (late bind),
    // and an undisclosed shed (unproven shape) all wait.
    assert!(r16_q1_shed_verdict(false, true, 17, true, true, "d").is_ok());
    assert!(r16_q1_shed_verdict(true, false, 17, true, true, "d").is_ok());
    assert!(r16_q1_shed_verdict(true, true, 0, true, true, "d").is_ok());
    assert!(r16_q1_shed_verdict(true, true, 17, false, true, "d").is_ok());
    assert!(r16_q1_shed_verdict(true, true, 17, true, false, "d").is_ok());
}

/// The stuck-q1 dump shared by the early refusal and the backstop
/// deadline: bound/feed/gap state, the full gap fingerprint, lane
/// loss counters, the first failed quantum's audit (if any tick
/// delivered one), and the coverage state. Green runs never call it.
fn r16_q1_dump_stuck(
    coordinator: &InventoryCoordinator<OsProcessSource>,
    lane: &crate::inventory_semantics::AttestedSemanticLane,
    pid_a: u32,
    pid_b: u32,
) -> Result<()> {
    s1_feed_check(
        coordinator,
        "r16-q1-stuck",
        &[("A", pid_a, false), ("B", pid_b, false)],
    )?;
    first_birth_leader_gap_diagnosis(coordinator, "r16-q1-stuck");
    for row in joint_gaps_fingerprint(coordinator) {
        eprintln!("JOINT_R16 r16-q1-stuck-gap {row}");
    }
    let (stop_collected, stop_joined, stop_shed, stop_refused) = lane.semantic_stop_call_counts();
    eprintln!(
        "JOINT_R16 r16-q1-stuck-stop collected={stop_collected} joined={stop_joined} \
         shed={stop_shed} refused={stop_refused} \
         events_lost={} bindings={} scan_refusals={:?}",
        lane.events_ring_loss_disclosed(),
        coordinator.semantic_bindings().len(),
        lane.scan_refusal_counts(),
    );
    match lane.first_failed_quantum_audit_for_test() {
        Some(audit) => eprintln!(
            "JOINT_R16 r16-q1-stuck-audit ingested={} ordinary={} malformed={} \
             discarded={} counter_error={} resource_refused={} \
             fault={}->{} fault_error={:?} drain_domain={}",
            audit.ingested,
            audit.ordinary,
            audit.malformed_delta,
            audit.discarded_delta,
            audit.counter_error,
            audit.resource_refused,
            audit.fault_before,
            audit.fault_after,
            audit.fault_error,
            audit.drain_domain,
        ),
        None => eprintln!("JOINT_R16 r16-q1-stuck-audit none"),
    }
    joint_coverage_line(lane, "r16-q1-stuck");
    Ok(())
}

/// Scan published gaps for the disclosed q1 coverage-fault
/// shape: the `semantic calls unrouted` subject whose reason names
/// `coverage_fault` (the `record_gap` call in
/// `inventory_coordinator/semantics.rs` with the
/// `UnknownReason::CoverageFault` label). Returns the last matching
/// reason for the refusal's evidence detail, or `None` when the shed
/// is undisclosed. Pinned below: a producer rename turns the pin red
/// instead of silently losing the named refusal.
fn r16_q1_coverage_fault_gap(
    gaps: &[crate::discovery::caller_registry::RegistryGap],
) -> Option<String> {
    let mut disclosed = None;
    for gap in gaps {
        if gap.subject == "semantic calls unrouted" && gap.reason.contains("coverage_fault") {
            disclosed = Some(gap.reason.clone());
        }
    }
    disclosed
}

// Pin: the q1 refusal fires only on the producer-shaped
// coverage-fault gap (the `semantic calls unrouted` subject plus
// `coverage_fault` in the reason); anything else waits. A renamed
// subject or a shed without the fault disclosure returns None, so
// the wiring cannot silently stop matching the producer.
#[test]
fn r16_q1_coverage_fault_gap_matches_only_the_disclosed_shape() {
    use crate::discovery::caller_registry::RegistryGap;
    fn gap(subject: &str, reason: &str) -> RegistryGap {
        RegistryGap {
            caller: None,
            module: None,
            pid: None,
            subject: subject.into(),
            reason: reason.into(),
            budget: None,
            units: None,
        }
    }
    // Exact producer shape (the `record_gap` call in
    // `inventory_coordinator/semantics.rs` with the
    // `UnknownReason::CoverageFault` label).
    let disclosed = "17 calls shed without a route (coverage_fault=17) with 0 bindings";
    let gaps = [gap("semantic calls unrouted", disclosed)];
    assert_eq!(
        r16_q1_coverage_fault_gap(&gaps),
        Some(disclosed.to_string())
    );
    // Wrong subject: the fault label alone never matches.
    let gaps = [gap("semantic call outcome capacity", disclosed)];
    assert_eq!(r16_q1_coverage_fault_gap(&gaps), None);
    // An unrouted shed without the fault disclosure never matches.
    let gaps = [gap(
        "semantic calls unrouted",
        "17 calls shed without a route (sticky=17) with 0 bindings",
    )];
    assert_eq!(r16_q1_coverage_fault_gap(&gaps), None);
    // No gaps: nothing disclosed.
    assert_eq!(r16_q1_coverage_fault_gap(&[]), None);
    // A later plain unrouted row never clears an earlier disclosure.
    let gaps = [
        gap("semantic calls unrouted", disclosed),
        gap(
            "semantic calls unrouted",
            "1 calls shed without a route (sticky=1) with 1 bindings",
        ),
    ];
    assert_eq!(
        r16_q1_coverage_fault_gap(&gaps),
        Some(disclosed.to_string())
    );
    // Two disclosures: the last one wins (the refusal's evidence detail).
    let later = "5 calls shed without a route (coverage_fault=5) with 2 bindings";
    let gaps = [
        gap("semantic calls unrouted", disclosed),
        gap("semantic calls unrouted", later),
    ];
    assert_eq!(r16_q1_coverage_fault_gap(&gaps), Some(later.to_string()));
}

/// Dump-and-refuse for a stuck q1 drain. When the proven cross-talk
/// shape holds (balanced with visible shed, an edge missing, the
/// lane's coverage latched failed, and the shed disclosing its
/// coverage-fault reason), dumps the stuck state and FAILS with the
/// named environmental refusal; otherwise Ok (the caller waits or,
/// at the deadline, fails unaccounted). The per-drive call fails a
/// doomed drain in milliseconds instead of the 60 s backstop; the
/// latch is monotonic and blocks every future observation, receipt,
/// binding and edge, so the early refusal cannot misfire on a run
/// that could still mint.
#[allow(clippy::too_many_arguments)]
fn r16_q1_refuse_if_proven_stuck(
    coordinator: &InventoryCoordinator<OsProcessSource>,
    lane: &crate::inventory_semantics::AttestedSemanticLane,
    pid_a: u32,
    pid_b: u32,
    q1_drives: u64,
    entered: u64,
    api: u64,
    shed: u64,
    slot: u64,
    inst: u64,
    edge_a: bool,
    edge_b: bool,
) -> Result<()> {
    let balanced = entered == api + shed + slot + inst;
    let edges_missing = !edge_a || !edge_b;
    let capture_failed = lane
        .router_coverage_for_test()
        .is_some_and(|(failed, _, _, _)| failed);
    if !(balanced && edges_missing && shed > 0 && capture_failed) {
        return Ok(());
    }
    let Some(unrouted) = r16_q1_coverage_fault_gap(coordinator.registry().gaps()) else {
        return Ok(());
    };
    r16_q1_dump_stuck(coordinator, lane, pid_a, pid_b)?;
    let cells = match lane.instance_fault_cells_for_test() {
        Some((fault, sticky)) => format!("fault_cell={fault} sticky_cell={sticky}"),
        None => String::from("cells=unreadable"),
    };
    let misses = match lane.instance_hook_misses_for_test() {
        Some(misses) => format!(
            "hook_misses={}",
            misses.iter().map(|(_, misses)| misses).sum::<u64>()
        ),
        None => String::from("hook_misses=unreadable"),
    };
    let detail = format!(
        "after {q1_drives} pre-release publishes: entered {entered} vs api {api} + shed {shed} \
         + slot {slot} + inst {inst}, edges a={} b={}, bindings={}, {cells} {misses}, \
         unrouted: \"{unrouted}\"",
        u8::from(edge_a),
        u8::from(edge_b),
        coordinator.semantic_bindings().len(),
    );
    r16_q1_shed_verdict(true, true, shed, true, true, &detail)
}
