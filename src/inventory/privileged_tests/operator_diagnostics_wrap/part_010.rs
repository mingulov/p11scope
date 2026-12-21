
#[test]
fn operator_diagnostics_wrap_genuine_ordinary_a_lineage() -> Result<()> {
    use crate::discovery::engine::inventory_coordinator::{
        G21CountDiagnosticFixture, genuine_g21_count_diagnostics,
    };
    let actual: G21CountDiagnosticFixture = genuine_g21_count_diagnostics(false);
    let by_seq = actual
        .records
        .iter()
        .filter_map(|row| row["seq"].as_u64().map(|seq| (seq, row)))
        .collect();
    let (pair, reads) = check_a_count_lineage(
        &actual.records,
        &by_seq,
        &actual.caller,
        &actual.module_a,
        &actual.issued_a,
        &actual.committed_a,
    )?;
    ensure!(
        reads.len() == 4
            && !pair.is_empty()
            && actual.module_b.is_none()
            && actual.issued_after_a.is_empty()
            && actual.committed_b.is_empty()
    );
    for mutation in [
        "staging_pair",
        "staging_read",
        "direct_pair",
        "direct_total",
        "missing_direct",
    ] {
        let mut changed = actual.records.clone();
        let stage = changed
            .iter()
            .position(|row| row["decision"] == "staged" && row["absolute"] == 6)
            .unwrap();
        let direct = changed
            .iter()
            .position(|row| row["kind"] == "publication" && row["edge_total"] == 6)
            .unwrap();
        match mutation {
            "staging_pair" => changed[stage]["pair"] = "foreign".into(),
            "staging_read" => changed[stage]["pre"] = 1.into(),
            "direct_pair" => changed[direct]["pair"] = pair.clone().into(),
            "direct_total" => changed[direct]["edge_total"] = 7.into(),
            "missing_direct" => {
                changed.remove(direct);
            }
            _ => unreachable!(),
        }
        let by_seq = changed
            .iter()
            .filter_map(|row| row["seq"].as_u64().map(|seq| (seq, row)))
            .collect();
        ensure!(
            check_a_count_lineage(
                &changed,
                &by_seq,
                &actual.caller,
                &actual.module_a,
                &actual.issued_a,
                &actual.committed_a
            )
            .is_err(),
            "accepted genuine A mutation {mutation}"
        );
    }
    Ok(())
}

#[test]
fn operator_diagnostics_wrap_genuine_recovered_a_lineage() -> Result<()> {
    use crate::discovery::engine::inventory_coordinator::genuine_g21_count_diagnostics;
    let actual = genuine_g21_count_diagnostics(true);
    let by_seq = actual
        .records
        .iter()
        .filter_map(|row| row["seq"].as_u64().map(|seq| (seq, row)))
        .collect();
    let (pair, _) = check_a_count_lineage(
        &actual.records,
        &by_seq,
        &actual.caller,
        &actual.module_a,
        &actual.issued_a,
        &actual.committed_a,
    )?;
    ensure!(actual.issued_after_a == [6, 7, 8] && actual.committed_b == [(6, 0), (7, 0), (8, 1)]);
    let proof = actual
        .records
        .iter()
        .find(|row| row["decision"] == "placed" && row["absolute"] == 8)
        .context("genuine B proof")?;
    ensure!(
        proof["pair"] == pair
            && proof["module_id"] == actual.module_b.as_deref().context("B module")?
            && proof["edge_total"] == 1
            && proof["base"] == 7
            && proof["staged"] == 1
    );
    original_diagnostic_read(&by_seq, proof, &actual.caller, true)?;
    Ok(())
}

#[test]
fn operator_diagnostics_wrap_twin_shared_pairs_no_compensation() -> Result<()> {
    let exact = twin_shared_pair_records();
    let modules_a: Vec<String> = (0..32).map(|index| format!("mA-{index:02}")).collect();
    let modules_b: Vec<String> = (0..32).map(|index| format!("mB-{index:02}")).collect();
    let committed = |k| ACommittedMilestones {
        k,
        rounds: (1..=32)
            .map(|round| (round, vec![expected_a(round, k); 32]))
            .collect(),
    };
    let ordinary_commits = committed(0);
    let fenced_commits = committed(TARGETS);
    let check = |records: &[serde_json::Value]| {
        check_shared_pair_dispositions(
            records,
            "c0",
            &modules_a,
            &modules_b,
            32,
            4,
            &ordinary_commits,
        )
    };
    check(&exact)?;
    let mut wrong_commit = committed(0);
    wrong_commit.rounds[10].1[7] += 1;
    ensure!(
        check_shared_pair_dispositions(&exact, "c0", &modules_a, &modules_b, 32, 4, &wrong_commit)
            .is_err(),
        "diagnostic totals cannot replace an independent committed milestone"
    );
    let mut fenced = twin_shared_pair_records_as(TARGETS);
    check_shared_pair_dispositions(
        &fenced,
        "c0",
        &modules_a,
        &modules_b,
        32,
        4,
        &fenced_commits,
    )?;
    let startup = fenced
        .iter_mut()
        .find(|row| row["reason"] == "awaiting_fence" && row["through"] == 2)
        .unwrap();
    startup["pair"] = "p1".into();
    ensure!(
        check_shared_pair_dispositions(
            &fenced,
            "c0",
            &modules_a,
            &modules_b,
            32,
            4,
            &fenced_commits
        )
        .is_err()
    );
    for mutation in [
        "duplicate_pair",
        "missing",
        "overlap",
        "range",
        "caller",
        "observation",
        "reference",
        "placement",
        "module_pair",
        "crossed_b",
        "raw_pair",
        "raw_extra",
        "interval",
        "fence_duplicate",
        "fence_reference",
        "proof_baseline",
        "a_missing",
        "a_compensation",
    ] {
        let mut changed = exact.clone();
        let at = changed
            .iter()
            .position(|row| row["decision"] == "withheld" && row["reason"] == "shared_owner")
            .unwrap();
        match mutation {
            "duplicate_pair" => {
                for row in &mut changed {
                    if row["pair"] == "p0" && row["reason"] == "shared_owner" {
                        row["pair"] = "p1".into();
                    }
                }
            }
            "missing" => {
                changed.remove(at);
            }
            "overlap" => changed.push(changed[at].clone()),
            "range" => {
                changed[at]["after"] = 31.into();
                changed[at]["through"] = 33.into();
            }
            "caller" => changed[at]["caller"] = "foreign".into(),
            "observation" => changed[at]["absolute"] = 34.into(),
            "reference" => changed[at]["observation_ref"]["seq"] = 999_999.into(),
            "placement" => {
                changed[at]["kind"] = "publication".into();
                changed[at]["decision"] = "placed".into();
                changed[at]["module_id"] = "mA-00".into();
            }
            "module_pair" => changed[1]["module_id"] = "mA-01".into(),
            "crossed_b" => {
                for row in &mut changed {
                    if row["kind"] == "publication" && row["module_id"] == "mB-00" {
                        row["module_id"] = "mB-01".into();
                    } else if row["kind"] == "publication" && row["module_id"] == "mB-01" {
                        row["module_id"] = "mB-00".into();
                    }
                }
            }
            "raw_pair" => changed[at - 1]["pair"] = "foreign".into(),
            "raw_extra" => changed.push(
                serde_json::json!({"kind":"count_observation","seq":1_000_000,
                "caller":"c0","pair":"foreign","absolute":33,"pre":1330,"post":1331}),
            ),
            "interval" => changed[at]["pre"] = 1332.into(),
            "fence_duplicate" => {
                let fence = changed
                    .iter()
                    .find(|row| row["reason"] == "awaiting_fence")
                    .unwrap()
                    .clone();
                changed.push(fence);
            }
            "fence_reference" => {
                let fence = changed
                    .iter_mut()
                    .find(|row| row["reason"] == "awaiting_fence")
                    .unwrap();
                fence["observation_ref"]["seq"] = 999_999.into();
            }
            "proof_baseline" => {
                let proof = changed
                    .iter_mut()
                    .find(|row| row["module_id"] == "mB-00")
                    .unwrap();
                proof["baseline_post"] = 1361.into();
            }
            "a_missing" => {
                changed.remove(1);
            }
            "a_compensation" => {
                changed[1]["staged"] = 2.into();
                changed.remove(3);
            }
            _ => unreachable!(),
        }
        ensure!(
            check(&changed).is_err(),
            "accepted compensating shared-pair mutation {mutation}"
        );
    }
    Ok(())
}

#[test]
fn operator_diagnostics_wrap_twin_pilot_complete_export() -> Result<()> {
    let mut exact = vec![
        serde_json::json!({"kind":"header","scope":"pid","mode":"native","pid_filter":123,
        "limits":{"ordinary_records":24576,"exceptional_records":8192,"heap_bytes":8*1024*1024}}),
    ];
    exact.extend(twin_shared_pair_records());
    let names = [
        "count_observation",
        "ownership_transition",
        "count_decision",
        "publication",
        "capture_health",
    ];
    let kinds: Vec<_> = names.iter().map(|name| {
        let count = exact.iter().filter(|row| row["kind"] == *name).count();
        serde_json::json!({"produced":count,"retained":count,"evicted":0,"filtered":0,"omitted":0})
    }).collect();
    exact.push(
        serde_json::json!({"kind":"footer","diagnostics_complete":true,"counter_overflow":false,
        "sequence_exhausted":false,"oversized_records":0,"kinds":kinds}),
    );
    let bytes = seal_validator_fixture(&mut exact);
    check_bounded_pilot_export(&exact, bytes, 123)?;
    for mutation in [
        "seq", "evicted", "filtered", "omitted", "produced", "limits", "bytes", "footer",
    ] {
        let mut changed = exact.clone();
        let last = changed.len() - 1;
        match mutation {
            "seq" => changed[1]["seq"] = 3.into(),
            "evicted" | "filtered" | "omitted" => changed[last]["kinds"][0][mutation] = 1.into(),
            "produced" => changed[last]["kinds"][0]["produced"] = 0.into(),
            "limits" => changed[0]["limits"]["ordinary_records"] = 100.into(),
            "bytes" => changed[last]["bytes_written"] = 1.into(),
            "footer" => changed[last]["diagnostics_complete"] = false.into(),
            _ => unreachable!(),
        }
        ensure!(
            check_bounded_pilot_export(&changed, bytes, 123).is_err(),
            "accepted incomplete pilot export {mutation}"
        );
    }
    let dir = tempfile::tempdir()?;
    let path = dir.path().join("diagnostics.jsonl");
    std::fs::write(
        &path,
        "{\"kind\":\"header\"}\nmalformed\n{\"kind\":\"footer\"}\n",
    )?;
    let (rows, note, complete) = read_pilot_records(&path);
    ensure!(!complete && rows.len() == 2 && note.contains("skipped_lines=1"));
    Ok(())
}

#[test]
fn operator_diagnostics_wrap_twin_pilot_primary_schedule() -> Result<()> {
    for k in [0, TARGETS] {
        let mut document = primary_validator_fixture_k(123, 0, k);
        for edge in document["edges"]
            .as_array_mut()
            .unwrap()
            .iter_mut()
            .take(TARGETS as usize)
        {
            edge["entries"]["count"] = expected_a(32, k).into();
        }
        let caller = primary_pid_caller(&document, 123)?;
        primary_facts_core_schedule(&document, 123, k, caller, 32)?;
        ensure!(
            primary_facts(&document, 123, k).is_err(),
            "short pilot cannot replace full counts"
        );
        for mutation in ["a", "b", "loss", "retirement"] {
            let mut changed = document.clone();
            match mutation {
                "a" => changed["edges"][0]["entries"]["count"] = (expected_a(32, k) + 1).into(),
                "b" => changed["edges"][32]["entries"]["count"] = 2.into(),
                "loss" => changed["observation"]["lifecycle"]["ring_loss"] = 1.into(),
                "retirement" => changed["observation"]["retirement"] = "open".into(),
                _ => unreachable!(),
            }
            let caller = primary_pid_caller(&changed, 123)?;
            ensure!(
                primary_facts_core_schedule(&changed, 123, k, caller, 32).is_err(),
                "accepted pilot primary mutation {mutation}"
            );
        }
    }
    Ok(())
}

#[test]
fn operator_diagnostics_wrap_twin_schedule_args_pilot() -> Result<()> {
    let args = schedule_args(&PILOT_SCHEDULE)?;
    ensure!(
        args == vec!["0123456789abcdef0123456789abcdef", "590000", "32", "4"],
        "pilot workload arguments drifted: {args:?}"
    );
    let full = WrapSchedule {
        counted: COUNTED,
        shared: SHARED,
        run_seconds: RUN_SECONDS,
        deadline_ms: 1_200_000,
    };
    let args = schedule_args(&full)?;
    ensure!(
        args[1..] == ["1200000", "400", "258"],
        "full workload arguments drifted: {args:?}"
    );
    for schedule in [
        WrapSchedule {
            counted: 0,
            shared: 4,
            run_seconds: 540,
            deadline_ms: 590_000,
        },
        WrapSchedule {
            counted: 401,
            shared: 4,
            run_seconds: 540,
            deadline_ms: 590_000,
        },
        WrapSchedule {
            counted: 32,
            shared: 0,
            run_seconds: 540,
            deadline_ms: 590_000,
        },
        WrapSchedule {
            counted: 32,
            shared: 259,
            run_seconds: 540,
            deadline_ms: 590_000,
        },
        WrapSchedule {
            counted: 32,
            shared: 4,
            run_seconds: 540,
            deadline_ms: 0,
        },
        WrapSchedule {
            counted: 32,
            shared: 4,
            run_seconds: 540,
            deadline_ms: 1_200_001,
        },
        WrapSchedule {
            counted: 32,
            shared: 4,
            run_seconds: 600,
            deadline_ms: 590_000,
        },
    ] {
        ensure!(
            schedule_args(&schedule).is_err(),
            "out-of-range schedule accepted: {} {} {}",
            schedule.counted,
            schedule.shared,
            schedule.deadline_ms
        );
    }
    Ok(())
}

#[test]
fn operator_diagnostics_wrap_twin_startup_round_schedule() -> Result<()> {
    // Pilot budget (32 counted): rounds 1-3 follow the pinned per-edge
    // trajectory on both paths, round 32 is terminal, round 33 is out of
    // range even with unanimous edges.
    let empty: Vec<GapEvidence> = Vec::new();
    let fenced = vec![twin_startup_gap("c0", 32)];
    ensure!(check_startup_round_as(1, &twin_edge_counts(1), &empty, "c0", None, 32)? == 0);
    ensure!(check_startup_round_as(2, &twin_edge_counts(2), &empty, "c0", Some(0), 32)? == 0);
    ensure!(check_startup_round_as(3, &twin_edge_counts(3), &empty, "c0", Some(0), 32)? == 0);
    ensure!(check_startup_round_as(32, &twin_edge_counts(32), &empty, "c0", Some(0), 32)? == 0);
    ensure!(check_startup_round_as(2, &twin_edge_counts(1), &fenced, "c0", Some(0), 32)? == 32);
    ensure!(check_startup_round_as(32, &twin_edge_counts(31), &fenced, "c0", Some(32), 32)? == 32);
    ensure!(check_startup_round_as(33, &twin_edge_counts(33), &empty, "c0", Some(0), 32).is_err());
    ensure!(check_startup_round_as(0, &twin_edge_counts(0), &empty, "c0", None, 32).is_err());
    ensure!(
        check_startup_round_as(32, &twin_edge_counts(32), &fenced, "c0", Some(32), 32).is_err()
    );
    // The full budget still ends at 400, not 32.
    ensure!(check_startup_round_as(400, &twin_edge_counts(400), &empty, "c0", Some(0), 400)? == 0);
    ensure!(check_startup_round_as(32, &twin_edge_counts(32), &empty, "c0", Some(0), 400)? == 0);
    Ok(())
}

#[test]
fn operator_diagnostics_wrap_twin_fence_gap_schedule() -> Result<()> {
    // Pilot fence is (36, 37]; the full fence is (658, 659]. Each
    // schedule sees only its own range.
    let pilot = vec![twin_range_gap("c0", 36, 37, 32)];
    ensure!(fence_gap_repeats_as(&pilot, "c0", 32, 4) == 32);
    ensure!(fence_gap_repeats(&pilot, "c0") == 0);
    let full = vec![twin_range_gap("c0", 658, 659, 32)];
    ensure!(fence_gap_repeats(&full, "c0") == 32);
    ensure!(fence_gap_repeats_as(&full, "c0", 32, 4) == 0);
    // Wrong growth in the reason text is not a range at all.
    let broken = vec![GapEvidence {
        caller: Some("c0".to_owned()),
        module: None,
        subject: "rejected demoted count".to_owned(),
        reason: "absolute count range (36, 37] (2 unattributed calls)".to_owned(),
        repeats: 32,
    }];
    ensure!(fence_gap_repeats_as(&broken, "c0", 32, 4) == 0);
    Ok(())
}

#[test]
fn operator_diagnostics_wrap_twin_terminal_pairs_schedule() -> Result<()> {
    // Pilot terminal sums: fence 32x37, proof 32x38, staged 32.
    let pilot = twin_terminal_records_as(32, 4);
    ensure!(
        check_terminal_pairs_schedule(&pilot, &twin_b_modules(), None, 32, 4)?
            == (32 * 37, 32 * 38, 32)
    );
    // Full terminal sums are unchanged: 32x659, 32x660, 32.
    let full = twin_terminal_records_as(COUNTED, SHARED);
    ensure!(check_terminal_pairs_as(&full, &twin_b_modules(), None)? == (32 * 659, 32 * 660, 32));
    // Crossed schedules fail both ways: the shapes are budget-pinned.
    ensure!(
        check_terminal_pairs_schedule(&pilot, &twin_b_modules(), None, COUNTED, SHARED).is_err()
    );
    ensure!(check_terminal_pairs_schedule(&full, &twin_b_modules(), None, 32, 4).is_err());
    // A non-unit staged proof fails under its own schedule (records
    // interleave fence/proof per pair, so index 1 is the first proof).
    let mut altered = pilot.clone();
    altered[1]["staged"] = 2.into();
    ensure!(check_terminal_pairs_schedule(&altered, &twin_b_modules(), None, 32, 4).is_err());
    Ok(())
}

#[test]
fn operator_diagnostics_wrap_twin_verify_final_gaps_schedule() -> Result<()> {
    let modules_a: Vec<String> = (0..32).map(|index| format!("mA-{index:02}")).collect();
    let modules_b: Vec<String> = (0..32).map(|index| format!("mB-{index:02}")).collect();
    let pilot_gaps = |startup: u64| {
        let mut gaps = vec![twin_startup_gap("c0", startup)];
        gaps.extend((1..=4).map(|round| twin_range_gap("c0", 32 + round - 1, 32 + round, TARGETS)));
        gaps.push(twin_range_gap("c0", 36, 37, 32));
        gaps
    };
    verify_final_gaps_as(&pilot_gaps(32), "c0", &modules_a, &modules_b, 32, 32, 4)?;
    verify_final_gaps_as(&pilot_gaps(0), "c0", &modules_a, &modules_b, 0, 32, 4)?;
    // One short shared range, a full-shape fence, or a mismatched k fails.
    let mut short = pilot_gaps(32);
    short[1].repeats = 3;
    ensure!(verify_final_gaps_as(&short, "c0", &modules_a, &modules_b, 32, 32, 4).is_err());
    let mut crossed = pilot_gaps(32);
    crossed.pop();
    crossed.push(twin_range_gap("c0", 658, 659, 32));
    ensure!(verify_final_gaps_as(&crossed, "c0", &modules_a, &modules_b, 32, 32, 4).is_err());
    ensure!(verify_final_gaps_as(&pilot_gaps(0), "c0", &modules_a, &modules_b, 32, 32, 4).is_err());
    Ok(())
}

#[test]
fn operator_diagnostics_wrap_twin_refresh_follows_rotation() -> Result<()> {
    // A mid-run rotation (live renamed to events.jsonl.1, fresh live with a
    // marker) loses no rows and duplicates none: the merge is by global
    // sequence, so live content re-read from its rotated segment drops out.
    let dir = tempfile::tempdir()?;
    let live = dir.path().join("events.jsonl");
    let edge = |seq: u64, count: u64| {
        format!(
            "{}\n",
            serde_json::json!({"seq":seq,"kind":"edge_observed","event":{
                "identity_context":{"caller":{"pid":7,"id":"c0"},
                    "module":{"path":"/x/provider-A-07.so","id":"m7"}},
                "entries":{"count":count}}})
        )
    };
    let commit = |seq: u64| {
        format!(
            "{}\n",
            serde_json::json!({"seq":seq,"kind":"pass_committed","event":{}})
        )
    };
    std::fs::write(&live, format!("{}{}", edge(0, 1), commit(1)))?;
    let mut view = PassView::default();
    ensure!(view.refresh(&live, 7)?);
    ensure!(view.last_seq == Some(1));
    ensure!(view.commits == 1);
    // Rotate: live content moves to events.jsonl.1; the new live starts
    // with the marker (higher seq, written first) plus fresh rows.
    std::fs::rename(&live, dir.path().join("events.jsonl.1"))?;
    std::fs::write(
        &live,
        format!(
            "{}\n{}{}",
            serde_json::json!({"seq":3,"kind":"rotated","event":{}}),
            edge(2, 2),
            commit(4)
        ),
    )?;
    ensure!(view.refresh(&live, 7)?);
    ensure!(view.last_seq == Some(4));
    ensure!(view.commits == 2);
    ensure!(
        view.a
            .get(&7)
            .and_then(|edge| edge["entries"]["count"].as_u64())
            == Some(2)
    );
    // A second rotation is followed the same way; eviction of the consumed
    // first segment is harmless.
    std::fs::rename(&live, dir.path().join("events.jsonl.2"))?;
    std::fs::remove_file(dir.path().join("events.jsonl.1"))?;
    std::fs::write(&live, format!("{}{}", edge(5, 3), commit(6)))?;
    ensure!(view.refresh(&live, 7)?);
    ensure!(view.last_seq == Some(6));
    ensure!(view.commits == 3);
    ensure!(
        view.a
            .get(&7)
            .and_then(|edge| edge["entries"]["count"].as_u64())
            == Some(3)
    );
    Ok(())
}

#[test]
fn operator_diagnostics_wrap_twin_refresh_rejects_eviction_hole() -> Result<()> {
    // Evidence evicted before reading (a sequence gap) fails loudly instead
    // of validating on a partial stream.
    let dir = tempfile::tempdir()?;
    let live = dir.path().join("events.jsonl");
    std::fs::write(
        &live,
        "{\"seq\":0,\"kind\":\"pass_committed\",\"event\":{}}\n",
    )?;
    let mut view = PassView::default();
    ensure!(view.refresh(&live, 7)?);
    std::fs::write(
        &live,
        "{\"seq\":0,\"kind\":\"pass_committed\",\"event\":{}}\n{\"seq\":5,\"kind\":\"pass_committed\",\"event\":{}}\n",
    )?;
    ensure!(view.refresh(&live, 7).is_err());
    Ok(())
}

#[test]
fn operator_diagnostics_wrap_twin_refresh_incremental_live_offset() -> Result<()> {
    // Incremental live reads: a quiet tick consumes no new bytes, a partial
    // trailing line waits for its newline, and a replaced live file restarts
    // from byte 0 even when the old offset lands exactly on a line boundary
    // (identity reset, never a silent skip). A re-recorded gap identity with
    // a fresh sequence stays deduplicated, exactly as the linear scan did.
    let dir = tempfile::tempdir()?;
    let live = dir.path().join("events.jsonl");
    let commit = |seq: u64| {
        format!(
            "{}\n",
            serde_json::json!({"seq":seq,"kind":"pass_committed","event":{}})
        )
    };
    let gap = |seq: u64| {
        format!(
            "{}\n",
            serde_json::json!({"seq":seq,"kind":"gap_recorded","event":{
                "index":0,"caller":"c0","module":null,
                "subject":"rejected demoted count","reason":"r"}})
        )
    };
    std::fs::write(&live, format!("{}{}", commit(0), gap(1)))?;
    let mut view = PassView::default();
    ensure!(view.refresh(&live, 7)?);
    ensure!(view.last_seq == Some(1));
    ensure!(view.evidence.len() == 1 && view.evidence_index.len() == 1);
    let len = std::fs::metadata(&live)?.len();
    ensure!(view.live_offset == len);
    // Quiet tick: no new bytes, no movement, stable offset.
    ensure!(!view.refresh(&live, 7)?);
    ensure!(view.live_offset == len && view.last_seq == Some(1));
    // Partial trailing line: deferred, not parsed, offset held.
    {
        use std::io::Write;
        let mut file = std::fs::OpenOptions::new().append(true).open(&live)?;
        let full = commit(2);
        file.write_all(&full.as_bytes()[..full.len() - 1])?;
    }
    ensure!(!view.refresh(&live, 7)?);
    ensure!(view.live_offset == len && view.last_seq == Some(1));
    // Completing newline: the row lands exactly once.
    {
        use std::io::Write;
        let mut file = std::fs::OpenOptions::new().append(true).open(&live)?;
        file.write_all(b"\n")?;
    }
    ensure!(view.refresh(&live, 7)?);
    ensure!(view.last_seq == Some(2) && view.commits == 2);
    // Replaced live file whose old offset is an exact line boundary: the
    // identity change restarts from 0 instead of skipping the first row.
    // (Rename, not remove+create, so the new live provably has a fresh
    // inode; the rotated segment's rows drop out by sequence.)
    let boundary = view.live_offset;
    let mut pad = String::new();
    let first = loop {
        let row = serde_json::json!({"seq":3,"kind":"pass_committed","event":{"pad":pad}});
        let line = format!("{row}\n");
        if line.len() == boundary as usize {
            break line;
        }
        ensure!(line.len() < boundary as usize, "pad overshoot");
        pad.push('x');
    };
    std::fs::rename(&live, dir.path().join("events.jsonl.9"))?;
    std::fs::write(&live, format!("{first}{}{}", gap(4), commit(5)))?;
    ensure!(view.refresh(&live, 7)?);
    ensure!(view.last_seq == Some(5));
    ensure!(view.commits == 4);
    ensure!(view.evidence.len() == 1 && view.evidence_index.len() == 1);
    Ok(())
}

/// The wrap fixture's 97 prebuilt inputs: 32 distinct common objects plus
/// the 64 indexed providers and the workload driver.
fn wrap_prebuilt_files() -> Vec<String> {
    (0..32)
        .map(|index| format!("libdemotion-common-{index:02}.so"))
        .chain((0..32).map(|index| format!("provider-A-{index:02}.so")))
        .chain((0..32).map(|index| format!("provider-B-{index:02}.so")))
        .chain(["workload".to_owned()])
        .collect()
}

/// Wrap-only prebuilt copy (the shared four-file helper cannot carry 32
/// distinct objects): validates every input before making private copies.
fn copy_wrap_prebuilt(source: &Path, destination: &Path) -> Result<()> {
    use std::os::unix::fs::PermissionsExt;
    ensure!(
        source.is_absolute(),
        "prebuilt wrap directory must be absolute"
    );
    let mut inputs = Vec::new();
    for name in wrap_prebuilt_files() {
        let path = source.join(&name);
        let metadata = std::fs::symlink_metadata(&path)
            .with_context(|| format!("reading prebuilt wrap input {}", path.display()))?;
        ensure!(
            metadata.file_type().is_file(),
            "prebuilt wrap input must be a regular nonsymlink file: {}",
            path.display()
        );
        ensure!(
            name != "workload" || metadata.permissions().mode() & 0o111 != 0,
            "prebuilt wrap workload must be executable"
        );
        inputs.push((path, name, metadata.permissions()));
    }
    for (path, name, permissions) in inputs {
        let target = destination.join(&name);
        std::fs::copy(&path, &target)
            .with_context(|| format!("copying prebuilt wrap input {}", path.display()))?;
        std::fs::set_permissions(target, permissions)?;
    }
    Ok(())
}

#[test]
fn operator_diagnostics_wrap_twin_wrap_prebuilt_copies_97_files() -> Result<()> {
    use std::os::unix::fs::PermissionsExt;
    let files = wrap_prebuilt_files();
    ensure!(files.len() == 97);
    let source = tempfile::tempdir()?;
    let destination = tempfile::tempdir()?;
    for name in &files {
        let path = source.path().join(name);
        std::fs::write(&path, name.as_bytes())?;
        let mode = if name == "workload" { 0o750 } else { 0o640 };
        std::fs::set_permissions(path, std::fs::Permissions::from_mode(mode))?;
    }
    copy_wrap_prebuilt(source.path(), destination.path())?;
    for name in &files {
        let path = destination.path().join(name);
        ensure!(std::fs::read(&path)? == name.as_bytes());
        let mode = if name == "workload" { 0o750 } else { 0o640 };
        ensure!(std::fs::metadata(path)?.permissions().mode() & 0o777 == mode);
    }
    // Missing inputs refuse.
    ensure!(copy_wrap_prebuilt(source.path(), tempfile::tempdir()?.path()).is_ok());
    std::fs::remove_file(source.path().join(&files[0]))?;
    ensure!(copy_wrap_prebuilt(source.path(), tempfile::tempdir()?.path()).is_err());
    ensure!(copy_wrap_prebuilt(Path::new("relative"), destination.path()).is_err());
    Ok(())
}

/// Twin helper: the PID validator export re-headed to `scope: "system"`
/// with an explicit null filter, every non-health row stamped with the
/// owned PID and caller, and the footer resealed. Production stamps
/// caller identity (with the adapter PID) on every non-health record and
/// leaves global health rows pid-less.
fn diagnostic_validator_fixture_system(
    owned_pid: u32,
    caller: &str,
) -> (Vec<serde_json::Value>, u64) {
    let (mut records, _) = diagnostic_validator_fixture();
    let last = records.len() - 1;
    records[0]["scope"] = serde_json::json!("system");
    records[0]["pid_filter"] = serde_json::Value::Null;
    for row in records.iter_mut().take(last).skip(1) {
        if row["kind"] == "capture_health" {
            row.as_object_mut().unwrap().remove("pid");
        } else {
            row["pid"] = serde_json::json!(owned_pid);
            row["caller"] = serde_json::json!(caller);
        }
    }
    let bytes = seal_validator_fixture(&mut records);
    (records, bytes)
}

/// Twin helper: indexes of the placed terminal-proof publications.
fn twin_system_proof_positions(records: &[serde_json::Value]) -> Vec<usize> {
    records
        .iter()
        .enumerate()
        .filter(|(_, row)| row["kind"] == "publication" && row["decision"] == "placed")
        .map(|(index, _)| index)
        .collect()
}

/// Twin helper: the PID primary document plus one idle foreign caller
/// with a foreign-only module and edge. System capture honestly
/// observes the machine; foreign-only activity must not disturb the
/// owned population or borrow owned modules.
fn primary_validator_fixture_system(owned_pid: u32, shift: u64, k: u64) -> serde_json::Value {
    use crate::discovery::caller_registry::{CallerId, ModuleId};
    let mut document = primary_validator_fixture_k(owned_pid, shift, k);
    let caller = CallerId(shift as u32 + 100);
    let module = ModuleId(shift as u32 + 101);
    document["callers"]
        .as_array_mut()
        .unwrap()
        .push(serde_json::json!({
            "id": caller.label(), "pid": 999, "lifecycle": "mapped",
            "retired": false, "lifecycle_reason": null,
        }));
    document["modules"]
        .as_array_mut()
        .unwrap()
        .push(serde_json::json!({
            "id": module.label(), "paths": ["/foreign/other.so"],
            "lifecycle": "mapped", "unloaded_observed": false,
        }));
    document["edges"]
        .as_array_mut()
        .unwrap()
        .push(fixture_edge_json(caller, module, shift + 700, false));
    document
}

#[test]
fn operator_diagnostics_wrap_twin_system_scope_pid_pass() -> Result<()> {
    // The PID cell filters diagnostics to exactly the owned workload.
    ensure!(
        WrapScope::select(InspectScope::Pid(123), Some(123), 123)? == WrapScope::Pid { pid: 123 }
    );
    ensure!(WrapCell::Pid.scope(123)? == WrapScope::Pid { pid: 123 });
    ensure!(WrapScope::Pid { pid: 123 }.owned_pid() == 123);
    Ok(())
}

#[test]
fn operator_diagnostics_wrap_twin_system_scope_system_pass() -> Result<()> {
    // The system cell captures unfiltered and anchors on the owned PID.
    let scope = WrapScope::select(InspectScope::System, None, 123)?;
    ensure!(scope == WrapScope::System { owned_pid: 123 });
    ensure!(scope.owned_pid() == 123);
    ensure!(WrapCell::System.scope(123)? == WrapScope::System { owned_pid: 123 });
    Ok(())
}

#[test]
fn operator_diagnostics_wrap_twin_system_scope_rejects_pid_shaped_input() -> Result<()> {
    // A system leg must never carry a PID filter, and a PID scope never
    // validates as a system scope.
    ensure!(WrapScope::select(InspectScope::System, Some(123), 123).is_err());
    ensure!(WrapScope::select(InspectScope::System, Some(456), 123).is_err());
    ensure!(
        WrapScope::select(InspectScope::Pid(123), Some(123), 123)?
            != WrapScope::System { owned_pid: 123 }
    );
    Ok(())
}

#[test]
fn operator_diagnostics_wrap_twin_system_scope_rejects_mismatched_filter() -> Result<()> {
    // A PID leg needs its exact filter; a zero owner is no process.
    ensure!(WrapScope::select(InspectScope::Pid(123), None, 123).is_err());
    ensure!(WrapScope::select(InspectScope::Pid(123), Some(456), 123).is_err());
    ensure!(WrapScope::select(InspectScope::Pid(123), Some(123), 456).is_err());
    ensure!(WrapScope::select(InspectScope::System, None, 0).is_err());
    ensure!(WrapScope::select(InspectScope::Pid(0), Some(0), 0).is_err());
    Ok(())
}

#[test]
fn operator_diagnostics_wrap_twin_system_export_pass() -> Result<()> {
    // The healthy system export validates: system header, explicit null
    // filter, owned rows, terminal pairs on the owned caller, both rings
    // wrapped.
    let (records, bytes) = diagnostic_validator_fixture_system(123, "c0");
    ensure!(twin_system_proof_positions(&records).len() == 32);
    check_wrap_records_system(&records, bytes, &twin_b_modules(), 123, "c0")?;
    Ok(())
}
