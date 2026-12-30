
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
    let key = ModuleKey::known(crate::discovery::identity::KernelFileIdentity::scripted(8, 1, 11), Some("sha0011".into()));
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
    registry.note_counted_use(None, CallerId(0), &key, 1, 100, 200, 0);
    registry.publish();
    ensure!(edge_count(&registry) == 1);
    registry.note_counted_use(None, CallerId(0), &key, 1, 300, 400, 2);
    registry.publish();
    ensure!(edge_count(&registry) == 2);
    registry.note_counted_use(None, CallerId(0), &key, 2, 500, 600, 2);
    registry.note_counted_use(None, CallerId(0), &key, 1, 510, 610, 3);
    registry.publish();
    ensure!(edge_count(&registry) == 4);
    registry.note_counted_use(None, CallerId(0), &key, 0, 700, 800, 4);
    registry.publish();
    ensure!(edge_count(&registry) == 4);
    registry.note_counted_use(None, CallerId(0), &key, 2, 900, 910, 2);
    registry.note_counted_use(None, CallerId(0), &key, 1, 920, 930, 3);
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
