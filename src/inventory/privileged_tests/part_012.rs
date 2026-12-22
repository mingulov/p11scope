
/// R1.6 cell 3: Joint promotion from A to B. A publishes its useful
/// calls, then winds down through the production §8.6 driver: while A
/// winds, B's queued promotion request is held (no preparation, no
/// admission); A's finish publishes, its detach joins, the genuine
/// minter mints, and the seal-drained gate retires A's namespace; only
/// then is B's request taken, B seated on the same coordinator, and B's
/// useful calls published. A retires before B is admitted.
/// v0.5.0 runs the S1 branches below (`journal_linked() == false`,
/// pinned by `production_seal_is_not_journal_linked`); the Joint asserts
/// stay behind the flag for 0.6.0.
#[test]
#[ignore = "privileged: live Joint promotion retires A before B is admitted"]
fn privileged_joint_promotion_a_to_b_lp64() -> Result<()> {
    let cell_started = Instant::now();
    let workload = JointWorkload::build()?;
    let go_a = workload.path("go-a");
    let go_a_arg = go_a.to_str().context("go-a path")?.to_string();
    let go_b = workload.path("go-b");
    let go_b_arg = go_b.to_str().context("go-b path")?.to_string();
    let soft_arg = workload
        .soft_copy
        .to_str()
        .context("soft-copy path")?
        .to_string();
    // The lane attaches before PA/PB spawn: a Joint birth needs a
    // post-attach watched-mapping change, and pre-attach processes can
    // only ever be S1-only.
    let mut coordinator = system_joint_coordinator(std::slice::from_ref(&workload.soft_copy))?;
    let manifest_soft = provider_joint_manifest(
        workload.workload.dir.path(),
        &workload.soft_copy,
        JOINT_SOFT_FUNCTIONS,
        "joint-r16-soft.dr37.json",
    )?;
    let mut lane_a = start_joint_lane(&mut coordinator, vec![manifest_soft.clone()])?;
    let process_a = workload.spawn(
        "pa",
        &[
            "b", "--cell", "PA", "--module", &soft_arg, "--go", &go_a_arg, "--iters", "1", "--hold",
        ],
        &[],
    )?;
    let process_b = workload.spawn(
        "pb",
        &[
            "b", "--cell", "PB", "--module", &soft_arg, "--go", &go_b_arg, "--iters", "1", "--hold",
        ],
        &[],
    )?;
    drive_until_mapped(&mut coordinator, &[process_a.pid(), process_b.pid()])?;
    let domain_a = lane_a.domain();
    std::fs::write(&go_a, b"")?;
    process_a.wait_for("DONE ", Duration::from_secs(60))?;
    let (a_by_fn, a_total, a_bad) = ledger_calls(&process_a.out)?;
    ensure!(a_bad == 0 && a_total > 0, "A ran its script");
    // qa: A publishes its useful calls. The ledger's count-only calls
    // (C_Initialize, C_GetSlotList) are counted but refused from
    // semantic conversion by design, each refusal disclosed;
    // `api_returns`/`reduced` cover the semantic side only, never the
    // raw entered total.
    let qa_polls = service_to_published(&mut lane_a, &mut coordinator, true, "r16c-qa")?;
    s1_feed_check(
        &coordinator,
        "r16c-qa",
        &[("A", process_a.pid(), true), ("B", process_b.pid(), false)],
    )?;
    ensure_joint_birth_marker_wired(&coordinator, "r16c-qa")?;
    let (a_semantic, a_count_only) = ledger_semantic_split(&a_by_fn);
    // Tolerant snapshot: an unbound A owns no row yet; a missing row
    // attributes nothing and the equation below decides.
    let edge_a_row = joint_edge_snapshot(&coordinator, process_a.pid(), "soft-copy.so").ok();
    let api_a = edge_a_row
        .as_ref()
        .and_then(|edge| edge.api_returns)
        .unwrap_or(0);
    let a_complete = edge_a_row.is_some() && api_a == a_semantic;
    let diagnose = |ok: bool, pid: u32, module: &str, by_fn: &BTreeMap<String, u64>| {
        if !ok {
            for line in exactness_diagnosis(&coordinator, pid, module, by_fn) {
                eprintln!("JOINT_R16 r16c-qa-diag {line}");
            }
        }
    };
    diagnose(
        api_a == a_semantic,
        process_a.pid(),
        "soft-copy.so",
        &a_by_fn,
    );
    let caller_a = caller_of(&coordinator, process_a.pid())?;
    let slot_a = count_disclosed_gaps(
        &coordinator,
        "semantic input refused",
        "slot",
        Some(caller_a),
    );
    let inst_a = coordinator.registry().instance_calls_refused(caller_a);
    assert_semantic_reconciled(
        &coordinator,
        lane_a.shed_calls_disclosed(),
        "r16c-qa",
        &[(
            "A",
            a_semantic,
            a_count_only,
            a_total,
            api_a,
            slot_a,
            inst_a,
        )],
    )?;
    if a_complete {
        let edge = edge_a_row.as_ref().expect("complete implies a row");
        ensure!(
            edge.started == Some(3) && edge.completed == Some(3),
            "A completions are exact: {:?}/{:?}",
            edge.started,
            edge.completed
        );
    } else {
        eprintln!(
            "JOINT_R16 r16c-qa A ops skipped: row={} api {api_a} < sem {a_semantic} (shed, disclosed)",
            u8::from(edge_a_row.is_some())
        );
    }
    // v0.5.0 seals every production attachment without a journal
    // producer (OD33/R-50): the S1 branch below runs, and the Joint
    // asserts stay for the 0.6.0 linked world. The branch selector is
    // trusted: a linked latch with zero installs is the unattributed
    // test default (total shed), not a linked world.
    match joint_branch(&coordinator) {
        JointBranch::Linked => {
            let edge_a = edge_a_row
                .as_ref()
                .context("A's edge exists in a linked world")?;
            diagnose(
                edge_a.reduced == a_semantic,
                process_a.pid(),
                "soft-copy.so",
                &a_by_fn,
            );
            ensure!(
                edge_a.reduced == a_semantic,
                "A reduces exactly: {} vs {a_semantic}",
                edge_a.reduced
            );
            ensure!(edge_a.joint, "A is Joint");
        }
        JointBranch::S1 => {
            ensure!(
                edge_a_row.as_ref().is_none_or(|edge| !edge.joint),
                "A stays S1-only without a journal producer"
            );
            ensure!(
                coordinator.registry().joint_feeds() == 0,
                "r16c-qa: no Joint feed without a journal producer: {}",
                coordinator.registry().joint_feeds()
            );
            ensure!(
                count_joint_journal_unavailable(&coordinator) == 1,
                "r16c-qa: exactly one joint_journal_unavailable disclosure: {}",
                count_joint_journal_unavailable(&coordinator)
            );
        }
        JointBranch::Unattributed => {
            ensure!(
                coordinator.registry().joint_feeds() == 0,
                "r16c-qa: unattributed installs no Joint feed"
            );
            ensure!(
                coordinator
                    .registry()
                    .pending_joint_receipts_for_test()
                    .is_empty(),
                "r16c-qa: unattributed receipts are empty"
            );
            let observations = coordinator
                .registry()
                .joint_observations(coordinator.registry().published_revision());
            eprintln!(
                "JOINT_R16 r16c-qa-unattributed status={:?} reason={} key_rows={}",
                observations.status,
                observations.reason,
                observations.key_operations.len()
            );
            ensure!(
                observations.status == crate::key_operation_projection::ObsStatus::Unavailable
                    && observations.reason == "bootstrap_unavailable",
                "r16c-qa: unattributed is exactly bootstrap-unavailable: {:?} ({})",
                observations.status,
                observations.reason
            );
        }
    }
    eprintln!("JOINT_R16 r16c-qa polls={qa_polls} a_api={api_a}");

    // Seat A's lane in the production promotion driver with a posed
    // install record (A's real caller/module ids): the selected-install
    // chain that would have produced it is interactive-only and covered
    // by unit scenes; everything from the wind-down entry on is live.
    // B's promotion request queues with B's real ids; its viewed frame
    // is the scripted presentation rebound to the live capture and pair
    // (the promoter verifies the exact pair against the immutable frame,
    // so the raw scripted frame would refuse). The assertions never read
    // the frame: the §8.6 hold fires before any view read, and the
    // post-retire take is proven by queue consumption plus the refusal
    // record, never by preparation.
    let held_display = super::promotion_driver_tests::headless_display();
    let mut driver =
        super::promotion_driver_tests::driver_with_display(&mut coordinator, held_display.display);
    driver.semantic = Some(lane_a);
    driver.completion_source = Some(Box::new(crate::attach::NativeCompletionMinter::new()));
    let module_a = module_of(driver.coordinator, "soft-copy.so")?;
    driver.installed_promotion = Some(InstalledPromotion {
        capture: CaptureId::new(41),
        request: RequestId::new(7),
        pair: PromotionPair::new(caller_a.0, module_a.0),
    });
    let display = driver.display.as_mut().expect("headless display");
    ensure!(
        display.promotion_enable(CaptureId::new(41)),
        "the promotion control enables"
    );
    let caller_b = caller_of(driver.coordinator, process_b.pid())?;
    let module_b = module_of(driver.coordinator, "soft-copy.so")?;
    display
        .queue_promotion_request_for_test(
            promotion_view_for_live_pair_for_test(CaptureId::new(41), caller_b, module_b),
            caller_b,
            module_b,
        )
        .map_err(|reason| anyhow::anyhow!("B's promotion request queues: {reason:?}"))?;
    eprintln!("JOINT_R16 r16c-queued b_request=ok");

    // The wind-down entry retires nothing yet: A's whole lane winds in
    // its domain with the promotion flag armed.
    driver.wind_down_installed_promotion(PromotionEnd::LaneClosed);
    ensure!(
        driver.installed_promotion.is_none(),
        "the wind-down consumes the install"
    );
    ensure!(
        driver
            .retiring
            .as_ref()
            .is_some_and(|retiring| retiring.winding.is_some()),
        "A's whole lane winds in its retiring domain"
    );
    ensure!(
        driver.coordinator.promotion_finish(),
        "A's promotion finish arms"
    );
    ensure!(
        has_gap_staged_or_committed(driver.coordinator, "selected promotion ended"),
        "the wind-down discloses its end"
    );
    ensure!(
        driver
            .retiring
            .as_ref()
            .and_then(|retiring| retiring.winding.as_ref())
            .is_some_and(|winding| winding.finish == JointFinishDriver::Polling),
        "A's promotion finish begins polling"
    );

    // While A winds, B is held: the take runs (its call counts) but
    // takes nothing — no worker, no install, no refusal record.
    driver.take_promotion_work();
    ensure!(
        driver.take_promotion_work_calls == 1,
        "the held take runs once"
    );
    ensure!(driver.lifecycle.is_idle(), "no preparation starts for B");
    ensure!(driver.pending_install.is_none(), "no install pends for B");
    ensure!(
        driver
            .retiring
            .as_ref()
            .is_some_and(|retiring| retiring.winding.is_some()),
        "A still winds"
    );
    ensure!(
        !has_gap_staged_or_committed(driver.coordinator, "selected promotion refused"),
        "a held B is not refused either"
    );
    ensure!(
        driver
            .coordinator
            .registry()
            .instance_semantic_edges()
            .all(|record| record.caller != caller_b),
        "B is admitted nowhere while A winds"
    );
    eprintln!("JOINT_R16 r16c-hold b_held=ok");

    // Retire A through the production winding poll: finish, joined
    // detach, genuine mint, seal-drained retire.
    let retire_started = Instant::now();
    let mut retire_polls = 0u64;
    while !driver.poll_joint_winding() {
        retire_polls += 1;
        ensure!(retire_polls < 1200, "A retires within 1200 winding polls");
        ensure!(
            retire_started.elapsed() < Duration::from_secs(120),
            "A retires within 120 s"
        );
        std::thread::sleep(Duration::from_millis(10));
    }
    ensure!(driver.retiring.is_none(), "A's domain retires");
    ensure!(
        !driver.coordinator.promotion_finish(),
        "the promotion flag clears on retire"
    );
    eprintln!("JOINT_R16 r16c-retire polls={retire_polls}");
    // Twin: A's namespace is gone — the same domain retires no more.
    let twin = driver.coordinator.retire_joint_domain(
        crate::inventory_promotion::lifecycle::SessionNativeCompletion::scripted(domain_a),
    );
    let Err((_, refusal)) = twin else {
        anyhow::bail!("A's retired namespace refuses a second retire as foreign")
    };
    ensure!(
        matches!(
            refusal,
            crate::discovery::engine::inventory_coordinator::semantics::JointRetireRefusal::NotLiveDomain
        ),
        "the second retire refuses as foreign"
    );

    // The hold releases: B's request is taken (the queue drains and the
    // rebound live-pair view refuses through the bounded refusal path — the §8.6
    // content is take-vs-hold, not preparation, which unit scenes own).
    // A worker starting from a rebound live-pair view would be a finding, not a
    // pass: fail loudly so it is investigated, never silently absorbed.
    driver.take_promotion_work();
    ensure!(
        driver.take_promotion_work_calls == 2,
        "the released take runs"
    );
    ensure!(
        driver
            .display
            .as_mut()
            .expect("headless display")
            .take_promotion_request()
            .is_none(),
        "the released take consumes B's request"
    );
    ensure!(
        has_gap_staged_or_committed(driver.coordinator, "selected promotion refused"),
        "the rebound live-pair view refuses through the bounded path"
    );
    ensure!(
        driver.lifecycle.is_idle(),
        "no worker starts from a rebound live-pair view"
    );
    eprintln!("JOINT_R16 r16c-take b_taken=ok");

    // B seats on the same coordinator that outlived A, and B's useful
    // calls publish exactly. B had no edge before this seat: A retired
    // before B was admitted.
    ensure!(
        driver
            .coordinator
            .registry()
            .instance_semantic_edges()
            .all(|record| record.caller != caller_b),
        "B still has no edge before its seat"
    );
    let manifest_soft_b = provider_joint_manifest(
        workload.workload.dir.path(),
        &workload.soft_copy,
        JOINT_SOFT_FUNCTIONS,
        "joint-r16-soft-b.dr37.json",
    )?;
    // The promotion driver drops here; the coordinator outlives it for B.
    let coordinator = &mut *driver.coordinator;
    let mut lane_b = start_joint_lane(&mut *coordinator, vec![manifest_soft_b])?;
    std::fs::write(&go_b, b"")?;
    process_b.wait_for("DONE ", Duration::from_secs(60))?;
    let (b_by_fn, b_total, b_bad) = ledger_calls(&process_b.out)?;
    ensure!(b_bad == 0 && b_total > 0, "B ran its script");
    let qb_polls = service_to_published(&mut lane_b, &mut *coordinator, false, "r16c-qb")?;
    s1_feed_check(
        coordinator,
        "r16c-qb",
        &[("A", process_a.pid(), false), ("B", process_b.pid(), true)],
    )?;
    let (b_semantic, b_count_only) = ledger_semantic_split(&b_by_fn);
    // Tolerant snapshot: an unbound B owns no row yet; a missing row
    // attributes nothing and the equation below decides.
    let edge_b_row = joint_edge_snapshot(coordinator, process_b.pid(), "soft-copy.so").ok();
    let api_b = edge_b_row
        .as_ref()
        .and_then(|edge| edge.api_returns)
        .unwrap_or(0);
    let b_complete = edge_b_row.is_some() && api_b == b_semantic;
    let diagnose = |ok: bool, pid: u32, module: &str, by_fn: &BTreeMap<String, u64>| {
        if !ok {
            for line in exactness_diagnosis(coordinator, pid, module, by_fn) {
                eprintln!("JOINT_R16 r16c-qb-diag {line}");
            }
        }
    };
    diagnose(
        api_b == b_semantic,
        process_b.pid(),
        "soft-copy.so",
        &b_by_fn,
    );
    let slot_b = count_disclosed_gaps(
        coordinator,
        "semantic input refused",
        "slot",
        Some(caller_b),
    );
    let inst_b = coordinator.registry().instance_calls_refused(caller_b);
    assert_semantic_reconciled(
        coordinator,
        lane_b.shed_calls_disclosed(),
        "r16c-qb",
        &[(
            "B",
            b_semantic,
            b_count_only,
            b_total,
            api_b,
            slot_b,
            inst_b,
        )],
    )?;
    if b_complete {
        let edge = edge_b_row.as_ref().expect("complete implies a row");
        ensure!(
            edge.started == Some(3) && edge.completed == Some(3),
            "B completions are exact: {:?}/{:?}",
            edge.started,
            edge.completed
        );
    } else {
        eprintln!(
            "JOINT_R16 r16c-qb B ops skipped: row={} api {api_b} < sem {b_semantic} (shed, disclosed)",
            u8::from(edge_b_row.is_some())
        );
    }
    let revision = coordinator.registry().published_revision();
    let observations = coordinator.registry().joint_observations(revision);
    // v0.5.0 seals every production attachment without a journal
    // producer (OD33/R-50): the S1 branch below runs, and the Joint
    // asserts stay for the 0.6.0 linked world. The branch selector is
    // trusted: a linked latch with zero installs is the unattributed
    // test default (total shed), not a linked world.
    match joint_branch(coordinator) {
        JointBranch::Linked => {
            let edge_b = edge_b_row
                .as_ref()
                .context("B's edge exists in a linked world")?;
            diagnose(
                edge_b.reduced == b_semantic,
                process_b.pid(),
                "soft-copy.so",
                &b_by_fn,
            );
            ensure!(
                edge_b.reduced == b_semantic,
                "B reduces exactly: {} vs {b_semantic}",
                edge_b.reduced
            );
            ensure!(edge_b.joint, "B is Joint");
            ensure!(
                !coordinator
                    .registry()
                    .pending_joint_receipts_for_test()
                    .is_empty(),
                "nonzero observed Joint receipts"
            );
            ensure!(
                !coordinator
                    .registry()
                    .keyuse_for_test()
                    .aggregates()
                    .is_empty(),
                "nonzero observed key receipts"
            );
            ensure!(
                observations.status == crate::key_operation_projection::ObsStatus::Populated,
                "the guarded H9 section populates after promotion: {:?} ({})",
                observations.status,
                observations.reason
            );
        }
        JointBranch::S1 => {
            ensure!(
                edge_b_row.as_ref().is_none_or(|edge| !edge.joint),
                "B stays S1-only without a journal producer"
            );
            assert_s1_joint_absence(coordinator, "r16c-qb", &observations)?;
        }
        JointBranch::Unattributed => {
            ensure!(
                coordinator.registry().joint_feeds() == 0,
                "r16c-qb: unattributed installs no Joint feed"
            );
            ensure!(
                coordinator
                    .registry()
                    .pending_joint_receipts_for_test()
                    .is_empty(),
                "r16c-qb: unattributed receipts are empty"
            );
            eprintln!(
                "JOINT_R16 r16c-qb-unattributed status={:?} reason={} key_rows={}",
                observations.status,
                observations.reason,
                observations.key_operations.len()
            );
            ensure!(
                observations.status == crate::key_operation_projection::ObsStatus::Unavailable
                    && observations.reason == "bootstrap_unavailable",
                "r16c-qb: unattributed is exactly bootstrap-unavailable: {:?} ({})",
                observations.status,
                observations.reason
            );
        }
    }
    // The quiet twins excuse exactly the disclosed populations: both
    // callers' count-only slot refusals (A's rows survive its retire;
    // gaps are audit rows, not domain state) and the single expected
    // rebound live-pair view promotion refusal.
    let promotion_reason = disclosed_scope_reason(coordinator, "selected promotion refused")?;
    let expected_reasons = [
        crate::inventory_promotion::PromotionRefusal::StaleView.label(),
        crate::inventory_promotion::PromotionRefusal::ManifestUnavailable.label(),
    ];
    ensure!(
        expected_reasons.contains(&promotion_reason.as_str()),
        "r16c-qb: unexpected promotion refusal reason {promotion_reason:?}, expected one of {expected_reasons:?}"
    );
    // The wind-down end was accepted staged; it must be committed by
    // now (exactly one reason: the wind-down discloses once).
    let ended_reason = disclosed_scope_reason(coordinator, "selected promotion ended")?;
    // Slot floors drop to zero (the equation pins the totals);
    // timing admission/receipt refusals are tolerated; the promotion
    // refusal pin stays exact (the mechanism, not attribution).
    let base = vec![
        QuietExemption {
            subject: "semantic input refused",
            reason: "slot",
            caller: Some(caller_a),
            min: 0,
            max: Some(a_count_only),
        },
        QuietExemption {
            subject: "semantic input refused",
            reason: "slot",
            caller: Some(caller_b),
            min: 0,
            max: Some(b_count_only),
        },
        QuietExemption {
            subject: "semantic admission deferred",
            reason: "semantic_unavailable:no_receipt",
            caller: Some(caller_a),
            min: 0,
            max: None,
        },
        QuietExemption {
            subject: "semantic admission deferred",
            reason: "semantic_unavailable:no_receipt",
            caller: Some(caller_b),
            min: 0,
            max: None,
        },
        QuietExemption {
            subject: "semantic receipt refused",
            reason: "deadline",
            caller: None,
            min: 0,
            max: None,
        },
        QuietExemption {
            subject: "semantic receipt refused",
            reason: "deadline",
            caller: Some(caller_a),
            min: 0,
            max: None,
        },
        QuietExemption {
            subject: "semantic receipt refused",
            reason: "deadline",
            caller: Some(caller_b),
            min: 0,
            max: None,
        },
        QuietExemption {
            subject: "selected promotion refused",
            reason: &promotion_reason,
            caller: None,
            min: 1,
            max: Some(1),
        },
        QuietExemption {
            subject: "selected promotion ended",
            reason: &ended_reason,
            caller: None,
            min: 1,
            max: Some(1),
        },
    ];
    // The fused gate (I14): one spec for the normal gate and the
    // adverse tail below, so the member list and the base have one
    // source, not literals that can rot apart.
    use crate::discovery::sweep_attribution::AttributionLoss;
    let member_a = controlled_member(coordinator, process_a.pid())?;
    let member_b = controlled_member(coordinator, process_b.pid())?;
    // A's lane was stopped on purpose above (wind-down, joined detach,
    // retire), so its stop disclosure is expected on A's edge if qa saw
    // one; the strict stopped-edge verdict replaces the loss twins for
    // that edge only, pinned to A's qa count. B's edge keeps the twins.
    let stopped_a: Vec<StoppedEdge> = edge_a_row
        .as_ref()
        .map(|edge| StoppedEdge {
            caller: caller_a,
            module: module_a,
            api_returns: edge.api_returns,
        })
        .into_iter()
        .collect();
    let spec = joint_quiet_gate::QuietGateSpec {
        tag: "r16c-qb",
        base,
        members: vec![member_a, member_b],
        declared: Vec::new(),
        stopped: stopped_a,
        shed: Vec::new(),
    };
    let passed = joint_quiet_gate::assert(coordinator, &spec)?;
    eprintln!(
        "JOINT_R16 r16c-qb polls={qb_polls} revision={revision} b_api={api_b} \
         promotion_refusal={promotion_reason:?}"
    );

    // Finite stop with joined same-owner cleanup for B's lane.
    let mut stop_driver = joint_finish_driver(&mut *coordinator, lane_b);
    let _completion = finish_stop_take_mint(&mut stop_driver, "r16c-stop")?;
    drop(stop_driver);
    // J8 adverse tail: the same spec, a planted member refusal,
    // and the token the gate returned. Runs after the stop checks,
    // so only this site's wiring can fail it.
    joint_quiet_gate::adverse_tail(
        coordinator,
        &spec,
        passed,
        caller_a,
        AttributionLoss::ExecChanged,
    )?;
    eprintln!("adverse tail r16c-qb ok");
    drop(driver);
    drop(process_a);
    drop(process_b);
    eprintln!(
        "JOINT_R16 r16c-stop elapsed_s={}",
        cell_started.elapsed().as_secs()
    );
    ensure!(
        cell_started.elapsed() < Duration::from_secs(300),
        "the cell stops finite"
    );
    Ok(())
}
