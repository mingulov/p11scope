
/// RED twin for the ordinary two-shape rule: unit 1 resolves the pending queue
/// (staged `pending_publication` plus per-pair placed) while confirmed-Bound
/// units 2-3 stage `sole_owner` and commit via null-pair registry summaries,
/// exactly as captured live. The retired per-pair placed demand for units 2-3
/// matches nothing on these typed records; the corrected validator accepts
/// them. Every single-clause negative must fail with its own clause message.
#[test]
fn operator_diagnostics_three_round_probe_ordinary_two_shape_lineage() -> Result<()> {
    let calls = [(90, 110), (130, 150), (170, 190)];
    let modules = twin_probe_modules();
    let ordinary = startup_probe_validator_fixture(false);
    let terminal = vec![3u64; 32];
    // RED proof: the retired demand (per-pair placed for confirmed growth)
    // matches nothing on the live two-shape records.
    for pair in 0..32 {
        let name = format!("p{pair}");
        for (absolute, base) in [(2u64, 1u64), (3, 2)] {
            let placed: Vec<_> = ordinary
                .iter()
                .filter(|row| {
                    row["kind"] == "publication"
                        && row["decision"] == "placed"
                        && row["pair"] == name.as_str()
                        && row["absolute"] == absolute
                        && row["base"] == base
                })
                .collect();
            ensure!(
                placed.is_empty(),
                "retired placed({absolute},{base}) demand unexpectedly met on {name}"
            );
        }
    }
    let facts = check_startup_probe_records(&ordinary, &terminal, 123, &modules, &calls, 0)?;
    ensure!(facts["path"] == "ordinary" && facts["fenced_pairs"] == 0);
    ensure!(facts["published"] == 3);
    let staged_index = |rows: &[serde_json::Value], pair: &str, absolute: u64| {
        rows.iter()
            .position(|row| {
                row["kind"] == "count_decision"
                    && row["decision"] == "staged"
                    && row["pair"] == pair
                    && row["absolute"] == absolute
            })
            .unwrap_or_else(|| panic!("twin staged row {pair}/{absolute}"))
    };
    let placed_index = |rows: &[serde_json::Value], pair: &str, absolute: u64| {
        rows.iter()
            .position(|row| {
                row["kind"] == "publication"
                    && row["decision"] == "placed"
                    && row["pair"] == pair
                    && row["absolute"] == absolute
            })
            .unwrap_or_else(|| panic!("twin placed row {pair}/{absolute}"))
    };
    let summary_index = |rows: &[serde_json::Value], module: &str, base: u64| {
        rows.iter()
            .position(|row| {
                row["kind"] == "publication"
                    && row["module_id"] == module
                    && row["decision"].is_null()
                    && row["base"] == base
            })
            .unwrap_or_else(|| panic!("twin summary {module}/{base}"))
    };
    // Each negative must fail with its own clause message (killing proof);
    // the passing positive above shows no clause over-fires.
    for (change, message) in [
        ("staged2_wrong_base", "A stage differs from issued growth"),
        ("staged3_wrong_staged", "A stage differs from issued growth"),
        (
            "staged2_wrong_reason",
            "needs exactly one genuine publication shape",
        ),
        ("staged2_crossed_module", "missing A stage"),
        ("staged2_unretained_oref", "original read is not retained"),
        (
            "staged2_wrong_oref_seq",
            "decision substituted its original pair/caller/read",
        ),
        (
            "staged2_wrong_through",
            "A stage differs from issued growth",
        ),
        (
            "staged3_wrong_pre",
            "decision substituted its original pair/caller/read",
        ),
        (
            "placed1_pending_mismatch",
            "needs exactly one genuine publication shape",
        ),
        (
            "staged1_wrong_reason",
            "needs exactly one genuine publication shape",
        ),
        (
            "summary1_wrong_edge_total",
            "needs exactly one genuine publication shape",
        ),
        (
            "summary1_pair_not_null",
            "needs exactly one genuine publication shape",
        ),
        (
            "summary1_missing",
            "needs exactly one genuine publication shape",
        ),
        (
            "summary2_wrong_reason",
            "needs exactly one genuine publication shape",
        ),
        ("staged2_missing", "missing A stage"),
        ("staged2_duplicate", "duplicate A stage"),
        (
            "staged2_wrong_caller",
            "ordinary growth needs one typed caller",
        ),
        (
            "summary1_seq_window",
            "needs exactly one genuine publication shape",
        ),
        (
            "summary1_wrong_caller",
            "needs exactly one genuine publication shape",
        ),
        (
            "placed1_wrong_reason",
            "first unit must remain actual published history",
        ),
        (
            "placed1_wrong_caller",
            "needs exactly one genuine publication shape",
        ),
        ("staged2_crossed_pair", "one A module spans physical pairs"),
        ("staged2_missing_caller", "ordinary staged caller"),
        ("staged2_wrong_absolute", "unissued A stage"),
        ("summary1_extra_copy", "extra A publication"),
        ("placed2_spurious_retired_shape", "extra A publication"),
    ] {
        let mut changed = ordinary.clone();
        match change {
            "staged2_wrong_base" => {
                let at = staged_index(&changed, "p0", 2);
                changed[at]["base"] = 0.into();
            }
            "staged3_wrong_staged" => {
                let at = staged_index(&changed, "p0", 3);
                changed[at]["staged"] = 2.into();
            }
            "staged2_wrong_reason" => {
                let at = staged_index(&changed, "p0", 2);
                changed[at]["reason"] = "pending_publication".into();
            }
            "staged2_crossed_module" => {
                let at = staged_index(&changed, "p0", 2);
                changed[at]["module_id"] = "mA-01".into();
            }
            "staged2_unretained_oref" => {
                let at = staged_index(&changed, "p0", 2);
                changed[at]["observation_ref"]["status"] = "filtered".into();
            }
            "staged2_wrong_oref_seq" => {
                let first = changed
                    .iter()
                    .find(|row| {
                        row["kind"] == "count_observation"
                            && row["pair"] == "p0"
                            && row["absolute"] == 1
                    })
                    .and_then(|row| row["seq"].as_u64())
                    .context("twin first observation")?;
                let at = staged_index(&changed, "p0", 2);
                changed[at]["observation_ref"]["seq"] = first.into();
            }
            "staged2_wrong_through" => {
                let at = staged_index(&changed, "p0", 2);
                changed[at]["through"] = 3.into();
            }
            "staged3_wrong_pre" => {
                let at = staged_index(&changed, "p0", 3);
                changed[at]["pre"] = 1.into();
            }
            "placed1_pending_mismatch" => {
                let at = placed_index(&changed, "p0", 1);
                changed[at]["pending"] = "hx".into();
            }
            "staged1_wrong_reason" => {
                let at = staged_index(&changed, "p0", 1);
                changed[at]["reason"] = "sole_owner".into();
            }
            "summary1_wrong_edge_total" => {
                let at = summary_index(&changed, "mA-00", 1);
                changed[at]["edge_total"] = 9.into();
            }
            "summary1_pair_not_null" => {
                let at = summary_index(&changed, "mA-00", 1);
                changed[at]["pair"] = "p0".into();
            }
            "summary1_missing" => {
                let at = summary_index(&changed, "mA-00", 1);
                changed.remove(at);
                rebuild_probe_footer(&mut changed);
            }
            "summary2_wrong_reason" => {
                let at = summary_index(&changed, "mA-00", 2);
                changed[at]["reason"] = "sole_owner".into();
            }
            "staged2_missing" => {
                let at = staged_index(&changed, "p0", 2);
                changed.remove(at);
                rebuild_probe_footer(&mut changed);
            }
            "staged2_duplicate" => {
                let max = changed
                    .iter()
                    .filter_map(|row| row["seq"].as_u64())
                    .max()
                    .context("twin max seq")?;
                let mut extra = changed[staged_index(&changed, "p0", 2)].clone();
                extra["seq"] = (max + 1).into();
                changed.insert(changed.len() - 1, extra);
                rebuild_probe_footer(&mut changed);
            }
            "staged2_wrong_caller" => {
                let at = staged_index(&changed, "p0", 2);
                changed[at]["caller"] = "c9".into();
            }
            "summary1_seq_window" => {
                // Swap the two summaries while their seqs stay with their
                // slots: each commit keeps its shape but leaves its stage
                // window, while the document order and footer stay valid.
                // (Summaries carry no observation link, so no earlier read
                // clause can fire first.)
                let first = summary_index(&changed, "mA-00", 1);
                let second = summary_index(&changed, "mA-00", 2);
                let seq_first = changed[first]["seq"].clone();
                let seq_second = changed[second]["seq"].clone();
                changed.swap(first, second);
                changed[first]["seq"] = seq_first;
                changed[second]["seq"] = seq_second;
            }
            "placed1_wrong_reason" => {
                let at = placed_index(&changed, "p0", 1);
                changed[at]["reason"] = "identity_changed".into();
            }
            "placed1_wrong_caller" => {
                let at = placed_index(&changed, "p0", 1);
                changed[at]["caller"] = "c9".into();
            }
            "staged2_crossed_pair" => {
                let at = staged_index(&changed, "p0", 2);
                changed[at]["pair"] = "p1".into();
            }
            "staged2_missing_caller" => {
                let at = staged_index(&changed, "p0", 2);
                changed[at]["caller"] = serde_json::Value::Null;
            }
            "staged2_wrong_absolute" => {
                let at = staged_index(&changed, "p0", 2);
                changed[at]["absolute"] = 9.into();
            }
            "summary1_extra_copy" => {
                let max = changed
                    .iter()
                    .filter_map(|row| row["seq"].as_u64())
                    .max()
                    .context("twin max seq")?;
                let mut extra = changed[summary_index(&changed, "mA-00", 1)].clone();
                extra["seq"] = (max + 1).into();
                changed.insert(changed.len() - 1, extra);
                rebuild_probe_footer(&mut changed);
            }
            "placed2_spurious_retired_shape" => {
                // The literal retired emission: a per-pair placed(2,1)
                // alongside the correct two-shape records must fail at the
                // extra-publication clause, never earlier.
                let max = changed
                    .iter()
                    .filter_map(|row| row["seq"].as_u64())
                    .max()
                    .context("twin max seq")?;
                let mut extra = changed[placed_index(&changed, "p0", 1)].clone();
                extra["absolute"] = 2.into();
                extra["base"] = 1.into();
                extra["after"] = 1.into();
                extra["through"] = 2.into();
                extra["edge_total"] = 2.into();
                extra["seq"] = (max + 1).into();
                changed.insert(changed.len() - 1, extra);
                rebuild_probe_footer(&mut changed);
            }
            "summary1_wrong_caller" => {
                let at = summary_index(&changed, "mA-00", 1);
                changed[at]["caller"] = "c9".into();
            }
            _ => panic!("twin has no mutation for {change}"),
        }
        match check_startup_probe_records(&changed, &terminal, 123, &modules, &calls, 0) {
            Ok(_) => bail!("false ordinary evidence accepted: {change}"),
            Err(error) => ensure!(
                error.to_string().contains(message),
                "negative {change} died on the wrong clause: {error}"
            ),
        }
    }
    Ok(())
}

/// Actual engine/BPF at a declared test-local cadence, not default CLI cost.
/// The pilot's real wall time and exported per-kind production are the input to
/// any later long schedule; no synthetic clock or record multiplier is used.
#[test]
#[ignore = "root-owned BPF lane; real3-round accelerated10ms cadence pilot, bounded90s"]
fn privileged_native_lane_pid_diagnostics_three_round_accelerated_pilot_lp64() -> Result<()> {
    with_inventory_test_poll_interval(
        Duration::from_millis(10),
        privileged_native_lane_pid_diagnostics_three_round_startup_probe_lp64,
    )
}

/// S-lever gate lane: the same real 3-round probe at the gate-configured
/// cadence (`P11SCOPE_G21_POLL_INTERVAL_MS`, unset = production default),
/// through the same scoped override as the pilot. The run declares its
/// cadence up front; any cost claim needs that cadence label.
#[test]
#[ignore = "root-owned BPF lane; real3-round gate-cadence probe, bounded90s"]
fn privileged_native_lane_pid_diagnostics_three_round_gate_cadence_probe_lp64() -> Result<()> {
    with_gate_poll_interval(privileged_native_lane_pid_diagnostics_three_round_startup_probe_lp64)?
}

/// Default-cadence cost/control lane (honest S split): the same probe pinned
/// to the production cadence however the gate variable is set. Accelerated
/// legs may qualify wrap; default CLI cost is measured here.
#[test]
#[ignore = "root-owned BPF lane; real3-round default-cadence control, bounded90s"]
fn privileged_native_lane_pid_diagnostics_three_round_default_cadence_control_lp64() -> Result<()> {
    with_gate_poll_interval_value(
        None,
        privileged_native_lane_pid_diagnostics_three_round_startup_probe_lp64,
    )?
}

/// Twin helper: a caller-bound startup-fence gap `(1, 2]` with `repeats`.
fn twin_startup_gap(caller: &str, repeats: u64) -> GapEvidence {
    GapEvidence {
        caller: Some(caller.to_owned()),
        module: None,
        subject: "rejected demoted count".to_owned(),
        reason: "the current physical owner is not proven for absolute count range (1, 2] (1 unattributed calls); historical counts remain and no witness or module-level use is recorded".to_owned(),
        repeats,
    }
}

/// Twin helper: all 32 A edges reading `count`.
fn twin_edge_counts(count: u64) -> Vec<u64> {
    vec![count; TARGETS as usize]
}

#[test]
fn operator_diagnostics_wrap_twin_startup_ordinary_pass() -> Result<()> {
    ensure!(retirement_range("absolute count range (1, 2] (1 unattributed calls)") == Some((1, 2)));
    ensure!(
        retirement_range("absolute count range (658, 659] (1 unattributed calls)")
            == Some((658, 659))
    );
    ensure!(retirement_range("no range here") == None);
    ensure!(retirement_range("absolute count range (2, 1] (0 unattributed calls)") == None);
    let gaps: Vec<GapEvidence> = Vec::new();
    ensure!(startup_fence_repeats(&gaps, "c0") == 0);
    // Pinned per-edge trajectory (Sol): every ordinary A edge reads 1, 2, 3
    // after rounds 1-3 and 400 after round 400 — never 32 per round.
    ensure!(expected_a(1, 0) == 1 && expected_a(2, 0) == 2 && expected_a(3, 0) == 3);
    ensure!(expected_a(400, 0) == 400);
    ensure!(check_startup_round(1, &twin_edge_counts(1), &gaps, "c0", None)? == 0);
    ensure!(check_startup_round(2, &twin_edge_counts(2), &gaps, "c0", Some(0))? == 0);
    ensure!(check_startup_round(3, &twin_edge_counts(3), &gaps, "c0", Some(0))? == 0);
    ensure!(check_startup_round(400, &twin_edge_counts(400), &gaps, "c0", Some(0))? == 0);
    Ok(())
}

#[test]
fn operator_diagnostics_wrap_twin_startup_fenced_pass() -> Result<()> {
    // Fenced path (Sol pinned trajectory): exact (1, 2] gap bound to this
    // caller on all 32 pairs; every A edge reads 1, 1, 2 after rounds 1-3
    // and 399 after round 400, alongside the ordinary twin's 1, 2, 3/400.
    let gaps = vec![twin_startup_gap("c0", 32)];
    ensure!(startup_fence_repeats(&gaps, "c0") == 32);
    ensure!(expected_a(2, 32) == 1 && expected_a(3, 32) == 2);
    ensure!(expected_a(400, 32) == 399);
    let no_gap: Vec<GapEvidence> = Vec::new();
    ensure!(check_startup_round(1, &twin_edge_counts(1), &no_gap, "c0", None)? == 0);
    ensure!(check_startup_round(2, &twin_edge_counts(1), &gaps, "c0", Some(0))? == 32);
    ensure!(check_startup_round(3, &twin_edge_counts(2), &gaps, "c0", Some(32))? == 32);
    ensure!(check_startup_round(4, &twin_edge_counts(3), &gaps, "c0", Some(32))? == 32);
    ensure!(check_startup_round(400, &twin_edge_counts(399), &gaps, "c0", Some(32))? == 32);
    Ok(())
}

#[test]
fn operator_diagnostics_wrap_twin_startup_underdelivery_fail() -> Result<()> {
    // Valid startup gap but wrong round-3 edges (1 or 3 instead of the
    // pinned 2) must FAIL; so must any other deficit or surplus, and the
    // old summed values (64/96/12768/12800) must FAIL as over-delivery.
    let gaps = vec![twin_startup_gap("c0", 32)];
    let empty: Vec<GapEvidence> = Vec::new();
    for (round, count, gaps, prior) in [
        (3, 1, &gaps, Some(32)),
        (3, 3, &gaps, Some(32)),
        (3, 2, &empty, Some(0)),
        (3, 4, &empty, Some(0)),
        (3, 64, &gaps, Some(32)),
        (3, 96, &empty, Some(0)),
        (2, 0, &gaps, Some(0)),
        (2, 2, &gaps, Some(0)),
        (400, 398, &gaps, Some(32)),
        (400, 400, &gaps, Some(32)),
        (400, 399, &empty, Some(0)),
        (400, 12768, &gaps, Some(32)),
        (400, 12800, &empty, Some(0)),
    ] {
        ensure!(
            check_startup_round(round, &twin_edge_counts(count), gaps, "c0", prior).is_err(),
            "wrong round-{round} edge accepted: {count}"
        );
    }
    Ok(())
}

#[test]
fn operator_diagnostics_wrap_twin_startup_mixed_edges_fail() -> Result<()> {
    // Mixed milestones wait out in the driver, so anything non-unanimous
    // here is a genuine divergence and must FAIL — as must a short vector.
    let gaps: Vec<GapEvidence> = Vec::new();
    let mut mixed = twin_edge_counts(2);
    mixed[7] = 1;
    ensure!(check_startup_round(2, &mixed, &gaps, "c0", Some(0)).is_err());
    ensure!(check_startup_round(2, &twin_edge_counts(2)[..31], &gaps, "c0", Some(0)).is_err());
    ensure!(check_startup_round(2, &[], &gaps, "c0", Some(0)).is_err());
    Ok(())
}

#[test]
fn operator_diagnostics_wrap_twin_startup_missing_gap_fail() -> Result<()> {
    // A short round-2 count with no gap evidence must FAIL (never inferred).
    let gaps: Vec<GapEvidence> = Vec::new();
    ensure!(startup_fence_repeats(&gaps, "c0") == 0);
    ensure!(check_startup_round(2, &twin_edge_counts(1), &gaps, "c0", Some(0)).is_err());
    ensure!(check_startup_round(2, &twin_edge_counts(2), &gaps, "c0", Some(0))? == 0);
    Ok(())
}

#[test]
fn operator_diagnostics_wrap_twin_startup_misbound_gap_fail() -> Result<()> {
    // A (1, 2] gap bound to another caller, or to no caller, is not this
    // caller's fence evidence and must FAIL alongside the short count.
    let foreign = vec![twin_startup_gap("c9", 32)];
    ensure!(startup_fence_repeats(&foreign, "c0") == 0);
    ensure!(check_startup_round(2, &twin_edge_counts(1), &foreign, "c0", Some(0)).is_err());
    let mut unbound = twin_startup_gap("c0", 32);
    unbound.caller = None;
    ensure!(startup_fence_repeats(&[unbound], "c0") == 0);
    ensure!(
        check_startup_round(
            2,
            &twin_edge_counts(1),
            &[twin_startup_gap("c9", 32)],
            "c0",
            Some(0)
        )
        .is_err()
    );
    // A gap with the wrong subject is not fence evidence either.
    let mut wrong_subject = twin_startup_gap("c0", 32);
    wrong_subject.subject = "native witness without mapping evidence".to_owned();
    ensure!(startup_fence_repeats(&[wrong_subject], "c0") == 0);
    Ok(())
}

#[test]
fn operator_diagnostics_wrap_twin_startup_wrong_range_fail() -> Result<()> {
    // Only the exact (1, 2] startup range counts; other ranges and partial
    // repeats must FAIL.
    let mut wrong_range = twin_startup_gap("c0", 32);
    wrong_range.reason = wrong_range.reason.replace("(1, 2]", "(0, 2]");
    ensure!(startup_fence_repeats(&[wrong_range.clone()], "c0") == 0);
    ensure!(check_startup_round(2, &twin_edge_counts(1), &[wrong_range], "c0", Some(0)).is_err());
    let partial = vec![twin_startup_gap("c0", 16)];
    ensure!(check_startup_round(2, &twin_edge_counts(1), &partial, "c0", Some(0)).is_err());
    ensure!(check_startup_round(2, &twin_edge_counts(2), &partial, "c0", Some(0)).is_err());
    // Unstable fence count between rounds must FAIL.
    let full = vec![twin_startup_gap("c0", 32)];
    ensure!(check_startup_round(3, &twin_edge_counts(2), &full, "c0", Some(0)).is_err());
    ensure!(check_startup_round(3, &twin_edge_counts(3), &full, "c0", Some(32)).is_err());
    Ok(())
}

#[test]
fn operator_diagnostics_wrap_startup_gate_accepts_full_fence_immediately() -> Result<()> {
    // A lower bound of 32 over 32 pairs is exact: first sight validates.
    let gaps = vec![twin_startup_gap("c0", 32)];
    let mut gate = StartupGate::new();
    ensure!(matches!(
        gate.poll_round2(&twin_edge_counts(1), &gaps, "c0"),
        StartupGateAction::Validate
    ));
    Ok(())
}

#[test]
fn operator_diagnostics_wrap_startup_gate_waits_out_partial_climb() -> Result<()> {
    // Live wave12 probe-0 climb 1 -> 8 -> 21 -> 32: waits, then validates.
    let mut gate = StartupGate::new();
    for repeats in [1, 8, 21] {
        let gaps = vec![twin_startup_gap("c0", repeats)];
        ensure!(matches!(
            gate.poll_round2(&twin_edge_counts(1), &gaps, "c0"),
            StartupGateAction::Wait
        ));
    }
    let gaps = vec![twin_startup_gap("c0", 32)];
    ensure!(matches!(
        gate.poll_round2(&twin_edge_counts(1), &gaps, "c0"),
        StartupGateAction::Validate
    ));
    Ok(())
}

#[test]
fn operator_diagnostics_wrap_startup_gate_requires_stable_ordinary() -> Result<()> {
    // k == 0 validates only on the second consecutive unanimous ordinary
    // trigger; pre-observation (all A == 1), mixed mid-pass batches and
    // first-sight ordinary all wait.
    let gaps: Vec<GapEvidence> = Vec::new();
    let mut gate = StartupGate::new();
    ensure!(matches!(
        gate.poll_round2(&twin_edge_counts(1), &gaps, "c0"),
        StartupGateAction::Wait
    ));
    let mut mixed = twin_edge_counts(2);
    mixed[7] = 1;
    ensure!(matches!(
        gate.poll_round2(&mixed, &gaps, "c0"),
        StartupGateAction::Wait
    ));
    ensure!(matches!(
        gate.poll_round2(&twin_edge_counts(2), &gaps, "c0"),
        StartupGateAction::Wait
    ));
    ensure!(matches!(
        gate.poll_round2(&twin_edge_counts(2), &gaps, "c0"),
        StartupGateAction::Validate
    ));
    Ok(())
}

#[test]
fn operator_diagnostics_wrap_startup_gate_fails_stalled_partial_loud() -> Result<()> {
    // A partial k frozen for FENCE_STALL_CAP triggers is a genuine partial
    // fence and fails loudly with its trajectory; flapping never trips it.
    let gaps = vec![twin_startup_gap("c0", 16)];
    let mut gate = StartupGate::new();
    for _ in 0..FENCE_STALL_CAP - 1 {
        ensure!(matches!(
            gate.poll_round2(&twin_edge_counts(1), &gaps, "c0"),
            StartupGateAction::Wait
        ));
    }
    match gate.poll_round2(&twin_edge_counts(1), &gaps, "c0") {
        StartupGateAction::Stalled { k, trajectory } => {
            ensure!(k == 16);
            ensure!(trajectory.len() == FENCE_STALL_CAP as usize);
            ensure!(trajectory.iter().all(|seen| *seen == 16));
        }
        _ => bail!("a stalled partial fence must fail loudly"),
    }
    let mut flap = StartupGate::new();
    for repeats in [16, 17, 16, 17, 16, 17, 16, 17, 16] {
        let gaps = vec![twin_startup_gap("c0", repeats)];
        ensure!(matches!(
            flap.poll_round2(&twin_edge_counts(1), &gaps, "c0"),
            StartupGateAction::Wait
        ));
    }
    Ok(())
}

#[test]
fn operator_diagnostics_wrap_startup_gate_rejects_overadvanced_ordinary() -> Result<()> {
    // Past round 2 with no fence is impossible (rounds are driver-issued),
    // on one edge or all of them.
    let gaps: Vec<GapEvidence> = Vec::new();
    let mut gate = StartupGate::new();
    ensure!(matches!(
        gate.poll_round2(&twin_edge_counts(3), &gaps, "c0"),
        StartupGateAction::Overadvanced { a: 3 }
    ));
    let mut mixed = twin_edge_counts(2);
    mixed[7] = 3;
    ensure!(matches!(
        gate.poll_round2(&mixed, &gaps, "c0"),
        StartupGateAction::Overadvanced { a: 3 }
    ));
    Ok(())
}

#[test]
fn operator_diagnostics_wrap_twin_shared_edge_publication_partitioning() -> Result<()> {
    // Sol round-3 retained behavior: the shared-edge publication recurrence,
    // pinned deterministically on the real registry without live capture.
    // One edge, observations supplied directly: initial edge 1; publish one
    // recovered (2,3] segment -> 2; then publish another pair's (2,4]
    // alongside (3,4] -> union width 2 over base 2 -> 4. The (2,3] portion
    // was already held, so the stale-base union re-adds held growth: the
    // live 2->4 jump against the pinned 3. An unchanged reread (zero
    // growth) adds nothing, while restaged demoted segments re-add across
    // publications (the merge is publication-local): the same two segments
    // again -> 6. The indexed live gate avoids this recurrence by giving
    // each pair its own edge; this test pins the recurrence itself so a
    // shared-edge premise can never silently return.
    use crate::discovery::caller_registry::{
        AdmissionState, CallerId, CallerRegistry, ModuleInfo, ModuleKey, RegistryLimits,
    };
    let mut registry = CallerRegistry::new(RegistryLimits::default_limits());
    let key = ModuleKey::physical(8, 1, 11, Some("sha0011".into()), "/lib/a.so");
    registry.note_mapping(
        CallerId(0),
        50,
        ModuleInfo {
            path: "/lib/a.so".into(),
            key: key.clone(),
            double_loaded: false,
            build_id: None,
            identity_source: Some("mountinfo".into()),
            admission: AdmissionState::Admitted,
            admission_class: Some("exact".into()),
            admission_endpoints: Some(3),
            admission_reasons: Vec::new(),
        },
        100,
    );
    registry.publish();
    let edge_count = |registry: &CallerRegistry| {
        let id = registry.module_id_for(&key).expect("module retained");
        registry
            .edge(CallerId(0), id)
            .expect("edge retained")
            .entry_count
    };
    registry.note_counted_use(CallerId(0), &key, 1, 100, 200, 0);
    registry.publish();
    ensure!(edge_count(&registry) == 1);
    registry.note_counted_use(CallerId(0), &key, 1, 300, 400, 2);
    registry.publish();
    ensure!(edge_count(&registry) == 2);
    registry.note_counted_use(CallerId(0), &key, 2, 500, 600, 2);
    registry.note_counted_use(CallerId(0), &key, 1, 510, 610, 3);
    registry.publish();
    ensure!(edge_count(&registry) == 4);
    registry.note_counted_use(CallerId(0), &key, 0, 700, 800, 4);
    registry.publish();
    ensure!(edge_count(&registry) == 4);
    registry.note_counted_use(CallerId(0), &key, 2, 900, 910, 2);
    registry.note_counted_use(CallerId(0), &key, 1, 920, 930, 3);
    registry.publish();
    ensure!(edge_count(&registry) == 6);
    Ok(())
}

/// Twin helper: terminal proof/fence records for 32 distinct pairs under
/// an explicit schedule, with the full retained boundary premise: caller
/// identity, fence absolute, per-edge edge_total, retained observation
/// refs and a strictly later recovery window (fence POST 7010 < proof
/// PRE 7020). Fence/proof shapes are `(counted + shared, counted + shared
/// + 1]`/`(counted + shared + 1, counted + shared + 2]`.
fn twin_terminal_records_as(counted: u64, shared: u64) -> Vec<serde_json::Value> {
    let mut records = Vec::new();
    for index in 0..32 {
        records.push(
            serde_json::json!({"kind":"count_decision","decision":"withheld",
            "pair":format!("p{index}"),"reason":"awaiting_fence",
            "after":counted+shared,"through":counted+shared+1,"absolute":counted+shared+1,
            "caller":"c0","pre":7000,"post":7010,
            "observation_ref":{"seq":1000+index,"status":"retained"}}),
        );
        records.push(serde_json::json!({"kind":"publication","decision":"placed",
            "module_id":format!("mB-{index:02}"),"pair":format!("p{index}"),
            "base":counted+shared+1,"absolute":counted+shared+2,"staged":1,"edge_total":1,
            "caller":"c0","pre":7020,"post":7030,
            "baseline_pre":7000,"baseline_post":7010,
            "observation_ref":{"seq":2000+index,"status":"retained"}}));
    }
    records
}

/// Twin helper: terminal proof/fence records under the full schedule
/// (fence 659, proof 660, staged 1 per pair).
fn twin_terminal_records() -> Vec<serde_json::Value> {
    twin_terminal_records_as(COUNTED, SHARED)
}

#[test]
fn operator_diagnostics_wrap_twin_terminal_32pair_pass() -> Result<()> {
    // Unit correction (Sol correction 2): 32 genuinely distinct pairs with
    // per-pair fence/proof 659/660/1; aggregates recover Sol's 21,088/21,120
    // fence/proof absolutes with staged growth 32.
    let records = twin_terminal_records();
    let (fence_sum, proof_sum, staged_sum) = check_terminal_pairs(&records, &twin_b_modules())?;
    ensure!(fence_sum == 21088 && proof_sum == 21120 && staged_sum == 32);
    Ok(())
}

#[test]
fn operator_diagnostics_wrap_twin_terminal_single_pair_rejected() -> Result<()> {
    // A single pair carrying Sol's single-fixture absolutes (21,088/21,120,
    // staged 32) cannot wrap the default rings: 32 distinct pairs required.
    let single = vec![
        serde_json::json!({"kind":"count_decision","decision":"withheld",
            "pair":"p0","reason":"awaiting_fence","after":21088,"through":21120}),
        serde_json::json!({"kind":"publication","decision":"placed",
            "module_id":"mB","pair":"p0","base":21088,"absolute":21120,"staged":32}),
    ];
    ensure!(check_terminal_pairs(&single, &twin_b_modules()).is_err());
    // 31 pairs are not 32.
    let mut short = twin_terminal_records();
    short.truncate(62);
    ensure!(check_terminal_pairs(&short, &twin_b_modules()).is_err());
    // Duplicated pair identity is not distinctness.
    let mut dup = twin_terminal_records();
    dup[62]["pair"] = serde_json::json!("p0");
    dup[63]["pair"] = serde_json::json!("p0");
    ensure!(check_terminal_pairs(&dup, &twin_b_modules()).is_err());
    // Wrong per-pair values rejected.
    let mut wrong = twin_terminal_records();
    wrong[1]["staged"] = serde_json::json!(2);
    ensure!(check_terminal_pairs(&wrong, &twin_b_modules()).is_err());
    let mut wrong_base = twin_terminal_records();
    wrong_base[1]["base"] = serde_json::json!(658);
    ensure!(check_terminal_pairs(&wrong_base, &twin_b_modules()).is_err());
    // Wrong module set rejected: proofs on mB-* never match an mA-* set.
    let other_module = twin_terminal_records();
    let wrong_set: BTreeSet<String> = (0..32).map(|index| format!("mA-{index:02}")).collect();
    ensure!(check_terminal_pairs(&other_module, &wrong_set).is_err());
    Ok(())
}

#[test]
fn operator_diagnostics_wrap_twin_terminal_requires_distinct_b_modules() -> Result<()> {
    // Two pairs sharing one B module is the old collapsed topology and must
    // FAIL: each B module carries exactly its pair's proof.
    let mut shared = twin_terminal_records();
    shared[3]["module_id"] = serde_json::json!("mB-00");
    ensure!(check_terminal_pairs(&shared, &twin_b_modules()).is_err());
    Ok(())
}

#[test]
fn operator_diagnostics_wrap_twin_terminal_requires_unit_projection() -> Result<()> {
    // Each B edge carries exactly its pair's proof, so every proof must
    // project edge_total == 1 on its own edge (partition-independent: no
    // batching premise). A wrong projection (edge_total 2) or a missing
    // one must FAIL.
    let mut split = twin_terminal_records();
    for row in split.iter_mut().skip(1).step_by(2) {
        row["edge_total"] = serde_json::json!(2);
    }
    // skip(1).step_by(2) hits odd indices (proofs): verify the premise.
    ensure!(split[1]["edge_total"] == 2 && split[3]["edge_total"] == 2);
    ensure!(split[0].get("edge_total").is_none());
    ensure!(check_terminal_pairs(&split, &twin_b_modules()).is_err());
    let mut missing = twin_terminal_records();
    for row in missing.iter_mut().skip(1).step_by(2) {
        row.as_object_mut().unwrap().remove("edge_total");
    }
    ensure!(missing[1].get("edge_total").is_none());
    ensure!(check_terminal_pairs(&missing, &twin_b_modules()).is_err());
    Ok(())
}

#[test]
fn operator_diagnostics_wrap_twin_terminal_requires_retained_refs() -> Result<()> {
    // Retained boundary observations must back every fence and proof: a
    // lost or missing observation ref must FAIL, never pass silently.
    let mut lost_proof = twin_terminal_records();
    lost_proof[1]["observation_ref"]["status"] = serde_json::json!("not_retained");
    ensure!(check_terminal_pairs(&lost_proof, &twin_b_modules()).is_err());
    let mut lost_fence = twin_terminal_records();
    lost_fence[0]["observation_ref"]["status"] = serde_json::json!("not_retained");
    ensure!(check_terminal_pairs(&lost_fence, &twin_b_modules()).is_err());
    let mut missing = twin_terminal_records();
    missing[1]
        .as_object_mut()
        .unwrap()
        .remove("observation_ref");
    ensure!(check_terminal_pairs(&missing, &twin_b_modules()).is_err());
    Ok(())
}

#[test]
fn operator_diagnostics_wrap_twin_terminal_requires_later_recovery() -> Result<()> {
    // Recovery needs a strictly later advancing read: the proof window
    // must open after the fence window closes (baseline_post < pre).
    let mut simultaneous = twin_terminal_records();
    simultaneous[1]["baseline_post"] = serde_json::json!(7020);
    ensure!(check_terminal_pairs(&simultaneous, &twin_b_modules()).is_err());
    let mut backwards = twin_terminal_records();
    backwards[1]["baseline_post"] = serde_json::json!(7035);
    ensure!(check_terminal_pairs(&backwards, &twin_b_modules()).is_err());
    let mut missing = twin_terminal_records();
    missing[1].as_object_mut().unwrap().remove("baseline_post");
    ensure!(check_terminal_pairs(&missing, &twin_b_modules()).is_err());
    Ok(())
}

#[test]
fn operator_diagnostics_wrap_twin_terminal_rejects_overlapping_placement() -> Result<()> {
    // No B placement may overlap a withheld fence interval: a (658,660]
    // double-placement on p0 must FAIL even though the exact proof exists.
    let mut doubled = twin_terminal_records();
    doubled.push(serde_json::json!({"kind":"publication","decision":"placed",
        "module_id":"mB-00","pair":"p0","base":658,"absolute":660,"staged":2,
        "edge_total":2,"caller":"c0","pre":7020,"post":7030,
        "baseline_pre":7000,"baseline_post":7010,
        "observation_ref":{"seq":2000,"status":"retained"}}));
    ensure!(check_terminal_pairs(&doubled, &twin_b_modules()).is_err());
    Ok(())
}

#[test]
fn operator_diagnostics_wrap_twin_terminal_rejects_extra_b_placement() -> Result<()> {
    // B must carry exactly the 32 proofs: any extra placement, even outside
    // the fence interval, must FAIL (early or foreign attribution).
    let mut extra = twin_terminal_records();
    extra.push(serde_json::json!({"kind":"publication","decision":"placed",
        "module_id":"mB-00","pair":"p0","base":660,"absolute":661,"staged":1,
        "edge_total":2,"caller":"c0","pre":7040,"post":7050,
        "baseline_pre":7020,"baseline_post":7030,
        "observation_ref":{"seq":2000,"status":"retained"}}));
    ensure!(check_terminal_pairs(&extra, &twin_b_modules()).is_err());
    Ok(())
}

#[test]
fn operator_diagnostics_wrap_twin_terminal_requires_caller_identity() -> Result<()> {
    // All 32 fences and proofs must share one caller: a foreign proof and
    // a fence with the wrong absolute must FAIL.
    let mut foreign = twin_terminal_records();
    foreign[1]["caller"] = serde_json::json!("c9");
    ensure!(check_terminal_pairs(&foreign, &twin_b_modules()).is_err());
    let mut wrong_absolute = twin_terminal_records();
    wrong_absolute[0]["absolute"] = serde_json::json!(660);
    ensure!(check_terminal_pairs(&wrong_absolute, &twin_b_modules()).is_err());
    Ok(())
}

#[test]
fn operator_diagnostics_wrap_twin_terminal_rejects_compensating_absolutes() -> Result<()> {
    // Per-pair exactness, not aggregate sums: one proof at 659 and another
    // at 661 keeps the 21,120 sum but must FAIL.
    let mut compensating = twin_terminal_records();
    compensating[1]["absolute"] = serde_json::json!(659);
    compensating[3]["absolute"] = serde_json::json!(661);
    ensure!(check_terminal_pairs(&compensating, &twin_b_modules()).is_err());
    Ok(())
}

#[test]
fn operator_diagnostics_wrap_twin_one_ring_wrap_fails() -> Result<()> {
    // Both default rings must really wrap: an export with ordinary
    // evictions but zero exceptional evictions must FAIL.
    let (mut healthy, _) = diagnostic_validator_fixture();
    let last = healthy.len() - 1;
    healthy[last]["kinds"][1]["evicted"] = serde_json::json!(0);
    healthy[last]["kinds"][1]["produced"] = serde_json::json!(1);
    let bytes = seal_validator_fixture(&mut healthy);
    ensure!(check_wrap_records(&healthy, bytes, &twin_b_modules(), 123, "c0").is_err());
    Ok(())
}

#[test]
fn operator_diagnostics_wrap_twin_wrap_schedule_args() -> Result<()> {
    // The live wrap schedule fits the fixture bounds and its workload
    // deadline covers the run budget.
    let args = schedule_args(&WRAP_SCHEDULE)?;
    ensure!(
        args.len() == 4
            && args[1] == WRAP_SCHEDULE.deadline_ms.to_string()
            && args[2] == WRAP_COUNTED.to_string()
            && args[3] == WRAP_SHARED.to_string(),
        "wrap schedule args lost their values: {args:?}"
    );
    ensure!(
        WRAP_COUNTED != COUNTED || WRAP_SHARED != SHARED,
        "the shortened gate must differ from the legacy 400/258 schedule"
    );
    Ok(())
}
