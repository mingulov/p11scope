
#[test]
fn operator_diagnostics_wrap_twin_wrap_schedule_export_pass() -> Result<()> {
    // A healthy wrapped export at the live schedule passes the schedule
    // validators, with the terminal fence/proof and retained shared suffix
    // at the shortened absolutes. The legacy full-schedule validators must
    // reject it (schedule distinction is load-bearing, not vacuous).
    let (records, bytes) = diagnostic_validator_fixture_schedule(WRAP_COUNTED, WRAP_SHARED);
    check_wrap_records_schedule(
        &records,
        bytes,
        &twin_b_modules(),
        123,
        "c0",
        WRAP_COUNTED,
        WRAP_SHARED,
    )?;
    ensure!(
        check_wrap_records(&records, bytes, &twin_b_modules(), 123, "c0").is_err(),
        "legacy 400/258 validators accepted a shortened-schedule export"
    );
    let (fence, proof, staged) = check_terminal_pairs_schedule(
        &records,
        &twin_b_modules(),
        Some("c0"),
        WRAP_COUNTED,
        WRAP_SHARED,
    )?;
    ensure!(
        fence == 32 * (WRAP_COUNTED + WRAP_SHARED + 1)
            && proof == 32 * (WRAP_COUNTED + WRAP_SHARED + 2)
            && staged == 32,
        "shortened terminal sums drifted: fence={fence} proof={proof} staged={staged}"
    );
    ensure!(
        check_retained_shared_suffix(
            &records,
            &twin_b_modules(),
            Some("c0"),
            WRAP_COUNTED,
            WRAP_SHARED,
        )? == (WRAP_COUNTED + WRAP_SHARED - 1, WRAP_COUNTED + WRAP_SHARED),
        "shortened shared suffix misplaced"
    );
    Ok(())
}

#[test]
fn operator_diagnostics_wrap_twin_wrap_schedule_wrap_mutations_fail() -> Result<()> {
    // Mutation proof for the shortened gate: every wrap break that the
    // full-schedule oracle catches must also fail at the live schedule.
    let (healthy, _) = diagnostic_validator_fixture_schedule(WRAP_COUNTED, WRAP_SHARED);
    for mutation in [
        "exceptional_no_eviction",
        "ordinary_no_eviction",
        "missing_proof",
        "missing_shared_tail",
    ] {
        let mut changed = healthy.clone();
        let last = changed.len() - 1;
        match mutation {
            "exceptional_no_eviction" => {
                changed[last]["kinds"][1]["evicted"] = serde_json::json!(0);
                changed[last]["kinds"][1]["produced"] = serde_json::json!(1);
            }
            "ordinary_no_eviction" => {
                changed[last]["kinds"][0]["evicted"] = serde_json::json!(0);
                changed[last]["kinds"][0]["produced"] =
                    changed[last]["kinds"][0]["retained"].clone();
            }
            "missing_proof" => {
                let at = changed
                    .iter()
                    .position(|row| {
                        row["kind"] == "publication"
                            && row["decision"] == "placed"
                            && row["pair"] == "p0"
                    })
                    .context("p0 proof row")?;
                changed[at]["decision"] = serde_json::Value::Null;
            }
            _ => {
                let at = changed
                    .iter()
                    .position(|row| {
                        row["decision"] == "withheld"
                            && row["reason"] == "shared_owner"
                            && row["absolute"] == WRAP_COUNTED + WRAP_SHARED
                            && row["pair"] == "p0"
                    })
                    .context("p0 shared tail row")?;
                changed[at]["reason"] = serde_json::Value::Null;
            }
        }
        let bytes = seal_validator_fixture(&mut changed);
        ensure!(
            check_wrap_records_schedule(
                &changed,
                bytes,
                &twin_b_modules(),
                123,
                "c0",
                WRAP_COUNTED,
                WRAP_SHARED,
            )
            .is_err(),
            "shortened wrap accepted a broken export: {mutation}"
        );
    }
    Ok(())
}

#[test]
fn operator_diagnostics_wrap_twin_wrap_schedule_parity_mutations() -> Result<()> {
    // Parity at the live counted schedule: matched legs pass exactly, and
    // every parity break (disposition mismatch, altered counts) fails.
    for k in [0, 32] {
        let leg = primary_facts_schedule(
            &primary_validator_fixture_schedule(123, 0, k, WRAP_COUNTED),
            123,
            k,
            WRAP_COUNTED,
        )?;
        check_paired_parity_schedule(&leg, k, &leg.clone(), k, WRAP_COUNTED)?;
    }
    let off = primary_facts_schedule(
        &primary_validator_fixture_schedule(123, 0, 0, WRAP_COUNTED),
        123,
        0,
        WRAP_COUNTED,
    )?;
    let on = primary_facts_schedule(
        &primary_validator_fixture_schedule(456, 500, 0, WRAP_COUNTED),
        456,
        0,
        WRAP_COUNTED,
    )?;
    check_paired_parity_schedule(&off, 0, &on, 0, WRAP_COUNTED)?;
    let fenced = primary_facts_schedule(
        &primary_validator_fixture_schedule(123, 0, 32, WRAP_COUNTED),
        123,
        32,
        WRAP_COUNTED,
    )?;
    ensure!(check_paired_parity_schedule(&off, 0, &fenced, 32, WRAP_COUNTED).is_err());
    ensure!(check_paired_parity_schedule(&fenced, 32, &off, 0, WRAP_COUNTED).is_err());
    for (edge, count) in [
        ("provider-A-00.so", WRAP_COUNTED - 1),
        ("provider-A-31.so", WRAP_COUNTED + 1),
        ("provider-B-00.so", 0),
        ("provider-B-31.so", 2),
    ] {
        let mut altered = off.clone();
        altered["edges"][edge]["count"] = serde_json::json!(count);
        ensure!(
            check_paired_parity_schedule(&off, 0, &altered, 0, WRAP_COUNTED).is_err(),
            "shortened parity accepted {edge}={count}"
        );
    }
    Ok(())
}

#[test]
fn operator_diagnostics_wrap_twin_probe_double_placed_fence_fails() -> Result<()> {
    // A fenced pair's withheld second unit cannot also be placed: adding a
    // placed (2,1) publication alongside the p0 fence must FAIL.
    let calls = [(90, 110), (130, 150), (170, 190)];
    let modules = twin_probe_modules();
    let mut fenced = startup_probe_validator_fixture(true);
    let obs_seq = fenced
        .iter()
        .find(|row| {
            row["kind"] == "count_observation" && row["pair"] == "p0" && row["absolute"] == 2
        })
        .and_then(|row| row["seq"].as_u64())
        .context("p0 second observation")?;
    let footer = fenced.pop().context("probe footer")?;
    let max_seq = fenced
        .iter()
        .filter_map(|row| row["seq"].as_u64())
        .max()
        .context("max probe seq")?;
    fenced.push(
        serde_json::json!({"kind":"publication","decision":"placed","reason":"sole_owner",
        "pair":"p0","seq":max_seq+1,"module_id":"mA-00","absolute":2,"base":1,
        "staged":1,"observation_ref":{"seq":obs_seq,"status":"retained"},
        "baseline_pre":150,"baseline_post":160}),
    );
    let mut footer = footer;
    footer["records_written"] = serde_json::json!(fenced.len() as u64 - 1);
    // Publication is kinds[3] (count_observation, ownership_transition,
    // count_decision, publication, capture_health).
    let before = footer["kinds"][3]["retained"]
        .as_u64()
        .context("pub retained")?;
    footer["kinds"][3]["retained"] = serde_json::json!(before + 1);
    footer["kinds"][3]["produced"] = serde_json::json!(before + 1);
    fenced.push(footer);
    let terminal = vec![2u64; 32];
    match check_startup_probe_records(&fenced, &terminal, 123, &modules, &calls, 32) {
        Ok(_) => bail!("double-placed fence accepted"),
        Err(error) => ensure!(
            error
                .to_string()
                .contains("withheld second round cannot also be placed"),
            "double-placed negative died on the wrong clause: {error}"
        ),
    }
    Ok(())
}

#[test]
fn operator_diagnostics_three_round_probe_rejects_frozen_third_unit() -> Result<()> {
    // Frozen third units alongside full recovery and an exact fence count
    // must fail stop-completeness even when every other assertion passes.
    let calls = [(90, 110), (130, 150), (170, 190)];
    let modules = twin_probe_modules();
    let mut rows = startup_probe_validator_fixture(true);
    let footer = rows.pop().context("probe footer")?;
    rows.push(
        serde_json::json!({"kind":"count_decision","decision":"withheld",
        "pair":"p0","seq":1000,"reason":"capture_stopped","after":2,
        "through":3,"absolute":3,
        "observation_ref":{"seq":130,"status":"retained"}}),
    );
    let mut footer = footer;
    footer["records_written"] = serde_json::json!(rows.len() as u64 - 1);
    let before = footer["kinds"][2]["retained"]
        .as_u64()
        .context("decision retained")?;
    footer["kinds"][2]["retained"] = serde_json::json!(before + 1);
    footer["kinds"][2]["produced"] = serde_json::json!(before + 1);
    rows.push(footer);
    let terminal = vec![2u64; 32];
    match check_startup_probe_records(&rows, &terminal, 123, &modules, &calls, 32) {
        Ok(_) => bail!("frozen third unit accepted"),
        Err(error) => ensure!(
            error.to_string().contains("still withheld at stop"),
            "frozen negative died on the wrong clause: {error}"
        ),
    }
    Ok(())
}

#[test]
fn operator_diagnostics_wrap_twin_primary_facts_rejects_wrong_b() -> Result<()> {
    // Each B edge is exactly 1 (its own pair's proof): 0, 2 and the old
    // summed 32 must FAIL under both dispositions, on any B edge.
    for k in [0, 32] {
        for wrong in [0, 2, 32] {
            for edge in [32, 63] {
                let mut altered = primary_validator_fixture_k(123, 0, k);
                altered["edges"][edge]["entries"]["count"] = serde_json::json!(wrong);
                ensure!(
                    primary_facts_k(&altered, 123, k).is_err(),
                    "wrong B accepted: k={k} B={wrong} edge={edge}"
                );
            }
        }
    }
    Ok(())
}

#[test]
fn operator_diagnostics_wrap_twin_paired_parity_matched_pass() -> Result<()> {
    // Identical owned primary facts under the same validated disposition
    // pass, including across runs (identities and times normalize inside
    // primary_facts, never by count replacement here).
    for k in [0, 32] {
        let leg = primary_facts_k(&primary_validator_fixture_k(123, 0, k), 123, k)?;
        check_paired_parity(&leg, k, &leg.clone(), k)?;
    }
    let off = primary_facts_k(&primary_validator_fixture_k(123, 0, 0), 123, 0)?;
    let on = primary_facts_k(&primary_validator_fixture_k(456, 500, 0), 456, 0)?;
    check_paired_parity(&off, 0, &on, 0)?;
    Ok(())
}

#[test]
fn operator_diagnostics_wrap_twin_paired_parity_disposition_mismatch_fail() -> Result<()> {
    // Different legitimate dispositions each pass their own oracle but do
    // not prove literal count equality: dk != ek must FAIL, never
    // normalize into agreement.
    let ordinary = primary_facts_k(&primary_validator_fixture_k(123, 0, 0), 123, 0)?;
    let fenced = primary_facts_k(&primary_validator_fixture_k(123, 0, 32), 123, 32)?;
    ensure!(check_paired_parity(&ordinary, 0, &fenced, 32).is_err());
    ensure!(check_paired_parity(&fenced, 32, &ordinary, 0).is_err());
    Ok(())
}

#[test]
fn operator_diagnostics_wrap_twin_paired_parity_altered_primary_fail() -> Result<()> {
    // Altering any owned primary count fails, even where a normalized
    // comparison would still pass; a leg contradicting its own validated
    // disposition fails before comparison.
    let off = primary_facts_k(&primary_validator_fixture_k(123, 0, 0), 123, 0)?;
    for (edge, count) in [
        ("provider-A-00.so", 399),
        ("provider-A-31.so", 401),
        ("provider-B-00.so", 0),
        ("provider-B-31.so", 2),
    ] {
        let mut on = off.clone();
        on["edges"][edge]["count"] = serde_json::json!(count);
        ensure!(
            check_paired_parity(&off, 0, &on, 0).is_err(),
            "altered primary accepted: {edge}={count}"
        );
    }
    let mut bad = off.clone();
    bad["edges"]["provider-A-00.so"]["count"] = serde_json::json!(399);
    ensure!(check_paired_parity(&bad, 0, &off, 0).is_err());
    ensure!(check_paired_parity(&off, 0, &bad, 0).is_err());
    Ok(())
}

#[test]
fn operator_diagnostics_wrap_twin_schedule_requires_32_objects() -> Result<()> {
    use scopekit_identity::file::probe::kernel_maps_key_for;
    use scopekit_heldfile::UnboundedProbeBudget;
    let dir = tempfile::tempdir()?;
    // 32 genuinely distinct objects.
    let mut keys = Vec::new();
    for index in 0..32 {
        let path = dir.path().join(format!("libdemotion-common-{index:02}.so"));
        std::fs::write(&path, vec![index as u8; 64])?;
        let file = std::fs::File::open(&path)?;
        keys.push(kernel_maps_key_for(&file, &mut UnboundedProbeBudget).map(p11scope_manifest::identity::maps_object_key).context("twin file key")?);
    }
    let rows: Vec<_> = keys
        .iter()
        .enumerate()
        .map(|(index, key)| {
            serde_json::json!({
                "slot": 4 + index as u64,
                "dev_major": key.device.major, "dev_minor": key.device.minor,
                "ino": key.inode, "offset": index as u64,
            })
        })
        .collect();
    let refs: Vec<_> = rows.iter().collect();
    let validated = native_target_files(&refs, dir.path())?;
    ensure!(validated.len() == 32);
    ensure!(
        validated.iter().collect::<BTreeSet<_>>().len() == 32,
        "per-slot file keys must be pairwise distinct"
    );
    // 32 offsets within ONE file are one pair, never 32: rejected.
    let single_rows: Vec<_> = (0..32)
        .map(|offset| {
            serde_json::json!({
                "slot": 4 + offset,
                "dev_major": keys[0].device.major, "dev_minor": keys[0].device.minor,
                "ino": keys[0].inode, "offset": offset,
            })
        })
        .collect();
    let single_refs: Vec<_> = single_rows.iter().collect();
    ensure!(native_target_files(&single_refs, dir.path()).is_err());
    // Slot/file mismatch rejected (slot 4 in file 01).
    let mut swapped = rows.clone();
    swapped[0] = serde_json::json!({
        "slot": 4,
        "dev_major": keys[1].device.major, "dev_minor": keys[1].device.minor,
        "ino": keys[1].inode, "offset": 0,
    });
    let swapped_refs: Vec<_> = swapped.iter().collect();
    ensure!(native_target_files(&swapped_refs, dir.path()).is_err());
    // Out-of-range offset rejected.
    let mut long = rows.clone();
    long[0]["offset"] = 64.into();
    let long_refs: Vec<_> = long.iter().collect();
    ensure!(native_target_files(&long_refs, dir.path()).is_err());
    Ok(())
}

/// Twin helper: a module-bound ambiguity gap with `repeats`.
fn twin_ambiguity_gap(module: &str, repeats: u64) -> GapEvidence {
    GapEvidence {
        caller: None,
        module: Some(module.to_owned()),
        subject: "rejected demoted count".to_owned(),
        reason: "a native witness endpoint is shared by 2 admitted modules (re-resolved with 1 unattributed calls after sharing appeared): which module was used is ambiguous, so no edge and no module-level use is recorded".to_owned(),
        repeats,
    }
}

#[test]
fn operator_diagnostics_wrap_twin_shared_checkpoint() -> Result<()> {
    let modules_a: Vec<String> = (0..32).map(|index| format!("mA-{index:02}")).collect();
    let modules_b: Vec<String> = (0..32).map(|index| format!("mB-{index:02}")).collect();
    let gaps_at = |repeats: u64| -> Vec<GapEvidence> {
        modules_a
            .iter()
            .chain(modules_b.iter())
            .map(|module| twin_ambiguity_gap(module, repeats))
            .collect()
    };
    ensure!(ambiguity_repeats(&gaps_at(4), "mA-00") == 4);
    ensure!(ambiguity_repeats(&gaps_at(4), "mB-31") == 4);
    ensure!(ambiguity_repeats(&gaps_at(4), "mX") == 0);
    // Power-of-two rounds gate every sharer module exactly at the round.
    check_shared_checkpoint(4, &gaps_at(4), &modules_a, &modules_b)?;
    check_shared_checkpoint(1, &gaps_at(1), &modules_a, &modules_b)?;
    // Short repeats fail at checkpoints.
    ensure!(check_shared_checkpoint(4, &gaps_at(2), &modules_a, &modules_b).is_err());
    // One asymmetric module fails.
    let mut asymmetric = gaps_at(4);
    asymmetric[7].repeats = 2;
    ensure!(check_shared_checkpoint(4, &asymmetric, &modules_a, &modules_b).is_err());
    // One missing module fails.
    let mut missing = gaps_at(4);
    missing.remove(40);
    ensure!(check_shared_checkpoint(4, &missing, &modules_a, &modules_b).is_err());
    // Non-power rounds pass through (mid-run lower bounds cannot gate).
    check_shared_checkpoint(3, &gaps_at(0), &modules_a, &modules_b)?;
    check_shared_checkpoint(258, &gaps_at(4), &modules_a, &modules_b)?;
    // Short module lists fail before any checkpoint read.
    ensure!(check_shared_checkpoint(4, &gaps_at(4), &modules_a[..31], &modules_b).is_err());
    Ok(())
}

/// Replay a complete event stream's gap events to exact final repeats:
/// each `gap_recorded` opens an identity (index order), each `gap_repeated`
/// sets its exact count. The pre-`ended` flush makes the last value exact.
fn replay_gap_repeats(rows: &[serde_json::Value]) -> Vec<GapEvidence> {
    let mut evidence = Vec::new();
    for row in rows {
        let event = &row["event"];
        if row["kind"] == "gap_recorded" {
            let (Some(subject), Some(reason)) =
                (event["subject"].as_str(), event["reason"].as_str())
            else {
                continue;
            };
            evidence.push(GapEvidence {
                caller: event["caller"].as_str().map(str::to_owned),
                module: event["module"].as_str().map(str::to_owned),
                subject: subject.to_owned(),
                reason: reason.to_owned(),
                repeats: 1,
            });
        } else if row["kind"] == "gap_repeated"
            && let (Some(index), Some(repeats)) =
                (event["index"].as_u64(), event["repeats"].as_u64())
            && let Some(known) = evidence.get_mut(index as usize)
        {
            known.repeats = repeats;
        }
    }
    evidence
}

#[test]
fn operator_diagnostics_wrap_twin_primary_facts_disposition() -> Result<()> {
    // The validated startup disposition carries into final primary facts:
    // every A edge reads exactly the pinned per-edge value (400 ordinary,
    // 399 fenced), every B edge reads exactly 1, and the totals are
    // independently fixed at 12,800-k and 32.
    let ordinary = primary_facts_k(&primary_validator_fixture_k(123, 0, 0), 123, 0)?;
    ensure!(ordinary["edges"]["provider-A-00.so"]["count"] == 400);
    ensure!(ordinary["edges"]["provider-A-31.so"]["count"] == 400);
    ensure!(ordinary["edges"]["provider-B-00.so"]["count"] == 1);
    ensure!(ordinary["edges"]["provider-B-31.so"]["count"] == 1);
    ensure!(facts_side_total(&ordinary, 'A')? == 12800);
    ensure!(facts_side_total(&ordinary, 'B')? == 32);
    let fenced = primary_facts_k(&primary_validator_fixture_k(123, 0, 32), 123, 32)?;
    ensure!(fenced["edges"]["provider-A-00.so"]["count"] == 399);
    ensure!(fenced["edges"]["provider-A-31.so"]["count"] == 399);
    ensure!(fenced["edges"]["provider-B-00.so"]["count"] == 1);
    ensure!(facts_side_total(&fenced, 'A')? == 12768);
    ensure!(facts_side_total(&fenced, 'B')? == 32);
    // Crossed dispositions fail: neither leg may borrow the other's count.
    ensure!(primary_facts_k(&primary_validator_fixture_k(123, 0, 32), 123, 0).is_err());
    ensure!(primary_facts_k(&primary_validator_fixture_k(123, 0, 0), 123, 32).is_err());
    // Loss counters and lossy coverage fail under both dispositions.
    for k in [0, 32] {
        let mut loss = primary_validator_fixture_k(123, 0, k);
        loss["observation"]["lifecycle"]["ring_loss"] = 1.into();
        ensure!(primary_facts_k(&loss, 123, k).is_err());
        let mut lossy = primary_validator_fixture_k(123, 0, k);
        lossy["edges"][32]["entries"]["coverage"]["lossy"] = true.into();
        ensure!(primary_facts_k(&lossy, 123, k).is_err());
        let mut integrity = primary_validator_fixture_k(123, 0, k);
        integrity["observation"]["native_witnesses"]["integrity"] = 1.into();
        ensure!(primary_facts_k(&integrity, 123, k).is_err());
    }
    Ok(())
}

#[test]
fn operator_diagnostics_wrap_twin_passview_gap_evidence() -> Result<()> {
    // PassView must capture full gap payloads (caller/module binding plus
    // stream-tracked repeats), never bare reason strings.
    let dir = tempfile::tempdir()?;
    let path = dir.path().join("events.jsonl");
    let edge_a = serde_json::json!({"seq":0,"kind":"edge_observed","event":{
        "entries":{"count":1},"presence":"mapped","capture":"armed",
        "identity_context":{"caller":{"id":"c0","pid":123},
            "module":{"id":"m1","path":"/owned/provider-A-01.so"}}}});
    let gap = serde_json::json!({"seq":1,"kind":"gap_recorded","event":{
        "index":0,"caller":"c0","module":null,"pid":null,
        "subject":"rejected demoted count",
        "reason":"the current physical owner is not proven for absolute count range (1, 2] (1 unattributed calls); x",
        "budget":null}});
    let repeated =
        serde_json::json!({"seq":2,"kind":"gap_repeated","event":{"index":0,"repeats":32}});
    let committed = serde_json::json!({"seq":3,"kind":"pass_committed","event":{"pass":1}});
    std::fs::write(&path, format!("{edge_a}\n{gap}\n{repeated}\n{committed}\n"))?;
    let mut view = PassView::default();
    ensure!(view.refresh(&path, 123)?);
    ensure!(view.a.contains_key(&1));
    ensure!(view.caller_id.as_deref() == Some("c0"));
    ensure!(view.module_a.get(&1).is_some_and(|id| id == "m1"));
    ensure!(view.a_counts().is_none());
    ensure!(view.modules_a().is_none());
    ensure!(view.evidence.len() == 1);
    let observed = &view.evidence[0];
    ensure!(observed.caller.as_deref() == Some("c0"));
    ensure!(observed.subject == "rejected demoted count");
    ensure!(observed.repeats == 32);
    ensure!(startup_fence_repeats(&view.evidence, "c0") == 32);
    // No new rows: quiet, stable evidence.
    ensure!(!view.refresh(&path, 123)?);
    ensure!(view.evidence.len() == 1 && view.evidence[0].repeats == 32);
    // Out-of-range repeat index is ignored, never a crash.
    // (append after the consumed offset)
    use std::io::Write;
    let mut file = std::fs::OpenOptions::new().append(true).open(&path)?;
    writeln!(
        file,
        "{}",
        serde_json::json!({"seq":4,"kind":"gap_repeated","event":{"index":9,"repeats":99}})
    )?;
    writeln!(
        file,
        "{}",
        serde_json::json!({"seq":5,"kind":"pass_committed","event":{"pass":3}})
    )?;
    ensure!(view.refresh(&path, 123)?);
    ensure!(view.evidence.len() == 1 && view.evidence[0].repeats == 32);
    Ok(())
}

#[test]
fn operator_diagnostics_wrap_twin_replay_gap_repeats() -> Result<()> {
    let rows = vec![
        serde_json::json!({"kind":"gap_recorded","event":{
            "index":0,"caller":"c0","module":null,"subject":"rejected demoted count",
            "reason":"r0","budget":null}}),
        serde_json::json!({"kind":"gap_recorded","event":{
            "index":1,"caller":null,"module":"m0","subject":"rejected demoted count",
            "reason":"r1","budget":null}}),
        serde_json::json!({"kind":"gap_repeated","event":{"index":0,"repeats":4}}),
        serde_json::json!({"kind":"gap_repeated","event":{"index":1,"repeats":128}}),
        serde_json::json!({"kind":"gap_repeated","event":{"index":0,"repeats":32}}),
        serde_json::json!({"kind":"pass_committed","event":{"pass":1}}),
    ];
    let replayed = replay_gap_repeats(&rows);
    ensure!(replayed.len() == 2);
    ensure!(replayed[0].repeats == 32 && replayed[0].caller.as_deref() == Some("c0"));
    ensure!(replayed[1].repeats == 128 && replayed[1].module.as_deref() == Some("m0"));
    // Non-gap rows are ignored; empty replays to empty.
    ensure!(replay_gap_repeats(&[]).is_empty());
    Ok(())
}

#[test]
fn operator_diagnostics_wrap_twin_provider_index_parsing() -> Result<()> {
    // Only exact indexed suffixes identify a wrap edge.
    ensure!(provider_index("/tmp/x/provider-A-00.so", 'A') == Some(0));
    ensure!(provider_index("/tmp/x/provider-A-31.so", 'A') == Some(31));
    ensure!(provider_index("/tmp/x/provider-B-07.so", 'B') == Some(7));
    ensure!(provider_index("provider-B-00.so", 'B') == Some(0));
    ensure!(provider_index("/tmp/x/provider-A-07.so", 'B').is_none());
    ensure!(provider_index("/tmp/x/provider-B-07.so", 'A').is_none());
    ensure!(provider_index("/tmp/x/provider-A.so", 'A').is_none());
    ensure!(provider_index("/tmp/x/provider-A-32.so", 'A').is_none());
    ensure!(provider_index("/tmp/x/provider-A-7.so", 'A') == Some(7));
    ensure!(provider_index("/tmp/x/other.so", 'A').is_none());
    ensure!(provider_index("/tmp/x/provider-A-07.so.1", 'A').is_none());
    Ok(())
}

#[test]
fn operator_diagnostics_wrap_twin_wrap_b_modules() -> Result<()> {
    // The export validator's B module set comes from the primary document
    // by indexed suffix, independent of counts.
    let document = primary_validator_fixture_k(123, 0, 0);
    let found = wrap_b_modules(&document, 123)?;
    ensure!(found.len() == 32);
    let expected: BTreeSet<String> = document["modules"]
        .as_array()
        .context("fixture modules")?
        .iter()
        .filter(|module| {
            module["paths"][0]
                .as_str()
                .is_some_and(|path| path.contains("provider-B-"))
        })
        .filter_map(|module| module["id"].as_str().map(str::to_owned))
        .collect();
    ensure!(found == expected);
    // A missing B edge fails, as does a duplicated B index.
    let mut short = document.clone();
    short["modules"][33]["paths"] = serde_json::json!(["/owned/other.so"]);
    ensure!(wrap_b_modules(&short, 123).is_err());
    let mut dup = document.clone();
    dup["modules"][34]["paths"] = serde_json::json!(["/owned/provider-B-01.so"]);
    ensure!(wrap_b_modules(&dup, 123).is_err());
    Ok(())
}

/// Twin helper: one exact final gap stream — startup k, one caller-bound
/// identity repeated32 for each issued shared unit, and32 terminal fences.
fn twin_final_gap_rows(startup: u64, fence: u64) -> Vec<serde_json::Value> {
    let mut rows = vec![
        serde_json::json!({"kind":"gap_recorded","event":{
            "caller":"c0","module":null,"subject":"rejected demoted count",
            "reason":"the current physical owner is not proven for absolute count range (1, 2] (1 unattributed calls); x"}}),
        serde_json::json!({"kind":"gap_repeated","event":{"index":0,"repeats":startup}}),
    ];
    let mut index = 1u64;
    for absolute in COUNTED + 1..=COUNTED + SHARED {
        rows.push(serde_json::json!({"kind":"gap_recorded","event":{
            "caller":"c0","module":null,"subject":"rejected demoted count",
            "reason":format!("the current physical owner is not proven for absolute count range ({}, {absolute}] (1 unattributed calls); x",absolute-1)}}));
        rows.push(
            serde_json::json!({"kind":"gap_repeated","event":{"index":index,"repeats":TARGETS}}),
        );
        index += 1;
    }
    rows.push(serde_json::json!({"kind":"gap_recorded","event":{
        "caller":"c0","module":null,"subject":"rejected demoted count",
        "reason":"the current physical owner is not proven for absolute count range (658, 659] (1 unattributed calls); x"}}));
    rows.push(serde_json::json!({"kind":"gap_repeated","event":{"index":index,"repeats":fence}}));
    rows
}

#[test]
fn operator_diagnostics_wrap_twin_verify_final_gaps() -> Result<()> {
    let modules_a: Vec<String> = (0..32).map(|index| format!("mA-{index:02}")).collect();
    let modules_b: Vec<String> = (0..32).map(|index| format!("mB-{index:02}")).collect();
    // The validator takes the live-accumulated evidence (replayed here from
    // fixture rows): rotated segments beyond retention are evicted, so a
    // post-run file replay would be incomplete.
    let exact = |startup: u64, fence: u64| replay_gap_repeats(&twin_final_gap_rows(startup, fence));
    verify_final_gaps(&exact(32, 32), "c0", &modules_a, &modules_b, 32)?;
    verify_final_gaps(&exact(0, 32), "c0", &modules_a, &modules_b, 0)?;
    // Wrong startup, fence, or one shared caller/range multiplicity fails.
    ensure!(verify_final_gaps(&exact(0, 32), "c0", &modules_a, &modules_b, 32).is_err());
    ensure!(verify_final_gaps(&exact(32, 31), "c0", &modules_a, &modules_b, 32).is_err());
    let mut short = twin_final_gap_rows(32, 32);
    short[3]["event"]["repeats"] = serde_json::json!(TARGETS - 1);
    ensure!(
        verify_final_gaps(
            &replay_gap_repeats(&short),
            "c0",
            &modules_a,
            &modules_b,
            32
        )
        .is_err()
    );
    ensure!(verify_final_gaps(&exact(32, 32), "c0", &modules_a[..31], &modules_b, 32).is_err());
    Ok(())
}

#[test]
fn operator_diagnostics_wrap_twin_final_gap_flush_consumed() -> Result<()> {
    let modules_a: Vec<_> = (0..32).map(|index| format!("mA-{index:02}")).collect();
    let modules_b: Vec<_> = (0..32).map(|index| format!("mB-{index:02}")).collect();
    let dir = tempfile::tempdir()?;
    let events = dir.path().join("events.jsonl");
    let mut rows = twin_final_gap_rows(0, TARGETS);
    rows[3]["event"]["repeats"] = 16.into();
    let mut file = std::fs::File::create(&events)?;
    for (seq, row) in rows.iter_mut().enumerate() {
        row["seq"] = seq.into();
        writeln!(file, "{row}")?;
    }
    let mut view = PassView {
        caller_id: Some("c0".into()),
        module_a: modules_a
            .iter()
            .enumerate()
            .map(|(index, id)| (index as u32, id.clone()))
            .collect(),
        module_b: modules_b
            .iter()
            .enumerate()
            .map(|(index, id)| (index as u32, id.clone()))
            .collect(),
        ..PassView::default()
    };
    view.refresh(&events, 123)?;
    ensure!(verify_final_gaps(&view.evidence, "c0", &modules_a, &modules_b, 0).is_err());
    let seq = rows.len();
    writeln!(
        file,
        "{}",
        serde_json::json!({"seq":seq,"kind":"gap_repeated","event":{"index":1,"repeats":32}})
    )?;
    writeln!(
        file,
        "{}",
        serde_json::json!({"seq":seq+1,"kind":"ended","event":{}})
    )?;
    verify_final_view_gaps(&mut view, &events, 123, 0, COUNTED, SHARED)?;
    ensure!(view.last_seq == Some((seq + 1) as u64));
    // A late excess cannot hide behind the previously qualifying checkpoint.
    writeln!(
        file,
        "{}",
        serde_json::json!({"seq":seq+2,"kind":"gap_repeated","event":{"index":1,"repeats":33}})
    )?;
    ensure!(verify_final_view_gaps(&mut view, &events, 123, 0, COUNTED, SHARED).is_err());
    Ok(())
}

/// Twin helper: a caller-bound range gap `(base, absolute]` with `repeats`.
fn twin_range_gap(caller: &str, base: u64, absolute: u64, repeats: u64) -> GapEvidence {
    GapEvidence {
        caller: Some(caller.to_owned()),
        module: None,
        subject: "rejected demoted count".to_owned(),
        reason: format!(
            "the current physical owner is not proven for absolute count range ({base}, {absolute}] ({} unattributed calls); x",
            absolute - base
        ),
        repeats,
    }
}

#[test]
fn operator_diagnostics_wrap_twin_retirement_shared_ranges() -> Result<()> {
    let modules_a: Vec<String> = (0..32).map(|index| format!("mA-{index:02}")).collect();
    let modules_b: Vec<String> = (0..32).map(|index| format!("mB-{index:02}")).collect();
    for (counted, shared) in [(32, 4), (COUNTED, SHARED)] {
        let exact: Vec<_> = (1..=shared)
            .map(|round| twin_range_gap("c0", counted + round - 1, counted + round, TARGETS))
            .collect();
        // Exercise the current live shared gate first: caller-bound retirement
        // dispositions must qualify without inventing per-sharer module gaps.
        let check = |gaps: &[GapEvidence], completed: u64| {
            check_retirement_shared_checkpoint(gaps, "c0", counted, completed)
        };
        check(&exact[..1], 1)?;
        check(&exact, shared)?;
        for mutation in [
            "missing",
            "duplicate",
            "short",
            "excess",
            "caller",
            "module",
            "range",
            "growth",
            "subject",
        ] {
            let mut changed = exact.clone();
            match mutation {
                "missing" => {
                    changed.remove(0);
                }
                "duplicate" => changed.push(exact[0].clone()),
                "short" => changed[0].repeats = TARGETS - 1,
                "excess" => changed[0].repeats = TARGETS + 1,
                "caller" => changed[0].caller = Some("foreign".into()),
                "module" => changed[0].module = Some(modules_a[0].clone()),
                "range" => changed[0] = twin_range_gap("c0", counted - 1, counted, TARGETS),
                "growth" => {
                    changed[0].reason = changed[0]
                        .reason
                        .replace("1 unattributed", "2 unattributed")
                }
                "subject" => changed[0].subject = "another disclosure".into(),
                _ => unreachable!(),
            }
            ensure!(
                check(&changed, shared).is_err(),
                "accepted retirement mutation {mutation}"
            );
        }
        let mut compensated = exact.clone();
        compensated[0].repeats -= 1;
        compensated.extend(
            modules_a
                .iter()
                .chain(&modules_b)
                .map(|module| twin_ambiguity_gap(module, shared)),
        );
        ensure!(
            check(&compensated, shared).is_err(),
            "module disclosures cannot replace a caller retirement unit"
        );
    }
    Ok(())
}

/// A complete bounded diagnostic input, independent of observed count totals.
/// Each pair has its own initial A placement, four issued shared units and
/// its own final B proof. Native topology/ledger checks remain separate.
fn twin_shared_pair_records() -> Vec<serde_json::Value> {
    twin_shared_pair_records_as(0)
}

fn twin_shared_pair_records_as(k: u64) -> Vec<serde_json::Value> {
    let mut records = Vec::new();
    let mut seq = 1u64;
    for index in 0..32 {
        let pair = format!("p{index}");
        for absolute in 1..=32 {
            records.push(serde_json::json!({"kind":"count_observation","seq":seq,
                "caller":"c0","pair":pair,"absolute":absolute,"pre":1000+10*absolute,"post":1001+10*absolute}));
            let mut decision = serde_json::json!({"kind":"count_decision","decision":"staged","reason":"sole_owner",
                "seq":seq+1,"caller":"c0","pair":pair,"module_id":format!("mA-{index:02}"),
                "base":absolute-1,"absolute":absolute,"staged":1,"after":absolute-1,"through":absolute,
                "pre":1000+10*absolute,"post":1001+10*absolute,
                "observation_ref":{"seq":seq,"status":"retained"}});
            if k == TARGETS && absolute == 2 {
                decision["kind"] = "count_decision".into();
                decision["decision"] = "withheld".into();
                decision["reason"] = "awaiting_fence".into();
                decision["module_id"] = serde_json::Value::Null;
                decision["after"] = 1.into();
                decision["through"] = 2.into();
            }
            if k == TARGETS && absolute == 2 {
                records.push(decision);
                seq += 2;
            } else {
                let publication = if k == TARGETS && absolute == 3 {
                    decision["reason"] = "pending_publication".into();
                    decision["pending"] = format!("h{seq}").into();
                    let mut placed = decision.clone();
                    placed["seq"] = (seq + 2).into();
                    placed["kind"] = "publication".into();
                    placed["decision"] = "placed".into();
                    placed["reason"] = "sole_owner".into();
                    placed["edge_total"] = expected_a(absolute, k).into();
                    placed
                } else {
                    serde_json::json!({"kind":"publication","seq":seq+2,"caller":"c0",
                        "module_id":format!("mA-{index:02}"),"pair":null,"decision":null,
                        "base":absolute-1,"staged":1,"edge_total":expected_a(absolute,k),
                        "reason":"context_unavailable","context_unavailable":true})
                };
                records.push(decision);
                records.push(publication);
                seq += 3;
            }
        }
        for round in 1..=4 {
            let absolute = 32 + round;
            records.push(serde_json::json!({"kind":"count_observation","seq":seq,
                "caller":"c0","pair":pair,"absolute":absolute,"pre":1000+10*absolute,"post":1001+10*absolute}));
            records.push(serde_json::json!({"kind":"count_decision","seq":seq+1,
                "caller":"c0","pair":pair,"decision":"withheld","reason":"shared_owner",
                "after":absolute-1,"through":absolute,"absolute":absolute,
                "pre":1000+10*absolute,"post":1001+10*absolute,
                "observation_ref":{"seq":seq,"status":"retained"}}));
            seq += 2;
        }
        for absolute in [37, 38] {
            records.push(serde_json::json!({"kind":"count_observation","seq":seq,
                "caller":"c0","pair":pair,"absolute":absolute,"pre":1000+10*absolute,"post":1001+10*absolute}));
            let mut row = serde_json::json!({"seq":seq+1,"caller":"c0","pair":pair,
                "absolute":absolute,"pre":1000+10*absolute,"post":1001+10*absolute,
                "observation_ref":{"seq":seq,"status":"retained"}});
            if absolute == 37 {
                row["kind"] = "count_decision".into();
                row["decision"] = "withheld".into();
                row["reason"] = "awaiting_fence".into();
                row["after"] = 36.into();
                row["through"] = 37.into();
            } else {
                row["kind"] = "publication".into();
                row["decision"] = "placed".into();
                row["module_id"] = format!("mB-{index:02}").into();
                row["base"] = 37.into();
                row["staged"] = 1.into();
                row["edge_total"] = 1.into();
                row["baseline_pre"] = 1370.into();
                row["baseline_post"] = 1371.into();
            }
            records.push(row);
            seq += 2;
        }
    }
    records
}
