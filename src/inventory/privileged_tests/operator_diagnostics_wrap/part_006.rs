
#[test]
fn operator_diagnostics_wrap_twin_pilot_ledger_summary() -> Result<()> {
    let calls = vec![
        serde_json::json!({"kind":"identity"}),
        serde_json::json!({"kind":"call","phase":"a","round":1}),
        serde_json::json!({"kind":"call","phase":"shared","round":1}),
        serde_json::json!({"kind":"complete","complete":false,"calls":2}),
    ];
    let acks = vec![
        serde_json::json!({"event":"a-done","round":1}),
        serde_json::json!({"event":"shared-done","round":1}),
    ];
    let summary = pilot_ledger_summary(&calls, &acks);
    ensure!(
        summary.contains("call_rows=2")
            && summary.contains("\"a\": 1")
            && summary.contains("complete=false")
            && summary.contains("a-done/1"),
        "partial ledger summary lost its counts: {summary}"
    );
    ensure!(
        pilot_ledger_summary(&[], &[]).contains("call_rows=0"),
        "empty ledger summary failed"
    );
    Ok(())
}

#[test]
fn operator_diagnostics_wrap_twin_pilot_summary_stats() -> Result<()> {
    // Four validated A rounds at 4 passes and 5.2s each, 37 stop calls
    // per pass: the steady window (rounds 4+) covers one delta here.
    let report = PilotReport {
        outcome: PilotOutcome::ProofReached,
        k: 0,
        passes: 16,
        stop_calls: 592,
        elapsed_ms: 20_800,
        rounds: (1..=4)
            .map(|round| PilotRoundSample {
                phase: "a-validated",
                round,
                elapsed_ms: round as u128 * 5200,
                passes: round * 4,
                stop_calls: round * 148,
            })
            .collect(),
        pass_samples: (1..=16)
            .map(|passes| PilotPassSample {
                passes,
                elapsed_ms: passes as u128 * 1300,
                stop_calls: 37,
                batch: 1,
            })
            .collect(),
        footer: None,
        ledger_summary: String::new(),
        engine_passes: Some(16),
    };
    let stats = pilot_summary_stats(&report);
    ensure!(
        stats.contains("a_rounds=4")
            && stats.contains("passes_per_round_all=4.00")
            && stats.contains("steady_rounds=1")
            && stats.contains("passes_per_round_steady=4.00")
            && stats.contains("sec_per_round_steady=5.20")
            && stats.contains("sec_per_pass=1.300")
            && stats.contains("turns_per_pass=37.0")
            && stats.contains("turns_per_round_steady=148.00"),
        "summary stats arithmetic drifted: {stats}"
    );
    let empty = PilotReport {
        outcome: PilotOutcome::ProofReached,
        k: 0,
        passes: 0,
        stop_calls: 0,
        elapsed_ms: 0,
        rounds: Vec::new(),
        pass_samples: Vec::new(),
        footer: None,
        ledger_summary: String::new(),
        engine_passes: None,
    };
    ensure!(
        pilot_summary_stats(&empty).contains("a_rounds=0"),
        "empty summary failed"
    );
    Ok(())
}

/// One wrap-pair edge rendered through the actual snapshot serializer, so
/// the host fixture cannot drift from installed output again (the G21
/// oracle failure: the old fixture invented event-only `presence`/
/// `capture` keys the renderer never emits).
fn fixture_edge_json(
    caller: crate::discovery::caller_registry::CallerId,
    module: crate::discovery::caller_registry::ModuleId,
    shift: u64,
    is_a: bool,
) -> serde_json::Value {
    fixture_edge_json_k(caller, module, shift, is_a, 0)
}

fn fixture_edge_json_k(
    caller: crate::discovery::caller_registry::CallerId,
    module: crate::discovery::caller_registry::ModuleId,
    shift: u64,
    is_a: bool,
    k: u64,
) -> serde_json::Value {
    fixture_edge_json_schedule(caller, module, shift, is_a, k, COUNTED)
}

fn fixture_edge_json_schedule(
    caller: crate::discovery::caller_registry::CallerId,
    module: crate::discovery::caller_registry::ModuleId,
    shift: u64,
    is_a: bool,
    k: u64,
    counted: u64,
) -> serde_json::Value {
    use crate::discovery::caller_registry::{
        MappingEvidence, MappingState, SEMANTIC_UNKNOWN, UnknownReason, UseCoverage,
    };
    use crate::inventory_present::{Activity, Capture, EdgeSemanticsView, EdgeView, Presence};
    crate::inventory::edge_json(&EdgeView {
        caller,
        module,
        mapping: if is_a {
            MappingState::Ended
        } else {
            MappingState::Mapped
        },
        mapping_reason: None,
        mapping_evidence: MappingEvidence::DeepScan,
        mapping_first_seen_ns: 100 + shift,
        mapping_last_seen_ns: 200 + shift,
        mapping_interruptions: 0,
        entry_count: if is_a { expected_a(counted, k) } else { 1 },
        entry_saturated: false,
        entry_first_seen_ns: Some(120 + shift),
        entry_last_seen_ns: Some(180 + shift),
        entry_in_flight: false,
        entry_observation: "observed",
        coverage: if is_a {
            UseCoverage::Unknown(UnknownReason::NotAttached)
        } else {
            UseCoverage::Counted {
                since_ns: 110 + shift,
                lossy: false,
                pid_exit: false,
            }
        },
        presence: if is_a {
            Presence::Unloaded
        } else {
            Presence::Mapped
        },
        capture: if is_a {
            Capture::Retired
        } else {
            Capture::Armed
        },
        activity: if is_a {
            Activity::Unknown
        } else {
            Activity::RecentlyObserved
        },
        semantics: EdgeSemanticsView {
            label: SEMANTIC_UNKNOWN,
            mechanisms: Vec::new(),
            operations: None,
        },
    })
}

/// Host-only validator documents. These do not constitute installed capture or
/// wrap evidence; the ignored gate always reads the actual product output.
fn primary_validator_fixture(pid: u32, shift: u64) -> serde_json::Value {
    primary_validator_fixture_k(pid, shift, 0)
}

fn primary_validator_fixture_k(pid: u32, shift: u64, k: u64) -> serde_json::Value {
    primary_validator_fixture_schedule(pid, shift, k, COUNTED)
}

fn primary_validator_fixture_schedule(
    pid: u32,
    shift: u64,
    k: u64,
    counted: u64,
) -> serde_json::Value {
    use crate::discovery::caller_registry::{CallerId, ModuleId};
    let caller = CallerId(shift as u32);
    let mut modules = Vec::new();
    let mut edges = Vec::new();
    for index in 0..TARGETS as u32 {
        let module = ModuleId(shift as u32 + 1 + index * 2);
        modules.push(serde_json::json!({"id":module.label(),
            "paths":[format!("/owned/provider-A-{index:02}.so")],
            "lifecycle":"unloaded","unloaded_observed":true}));
        edges.push(fixture_edge_json_schedule(
            caller,
            module,
            shift + u64::from(index),
            true,
            k,
            counted,
        ));
    }
    for index in 0..TARGETS as u32 {
        let module = ModuleId(shift as u32 + 2 + index * 2);
        modules.push(serde_json::json!({"id":module.label(),
            "paths":[format!("/owned/provider-B-{index:02}.so")],
            "lifecycle":"mapped","unloaded_observed":false}));
        edges.push(fixture_edge_json(
            caller,
            module,
            shift + 100 + u64::from(index),
            false,
        ));
    }
    serde_json::json!({
        "observation":{"lane":"native","settlement":"unsettled","retirement":"closed",
            "lifecycle":{"records":shift+10,"ring_loss":0,"malformed":0,"failed_quanta":0,"recovery_rescans":0},
            "native_witnesses":{"rows":shift+20,"bound":shift+20,"unbound":0,"pending":0,"integrity":0,
                "unbound_reasons":{},"placement":{"edge":shift+20,"module":0,"ambiguous":0,"unresolved":0}}},
        "callers":[{"id":caller.label(),"pid":pid,"lifecycle":"mapped","retired":false,"lifecycle_reason":null}],
        "modules":modules,"edges":edges,"gaps":[]
    })
}

/// Primary facts with a validated startup disposition `k`: A must read
/// exactly the pinned edge (`expected_a(400, k)`, 400 ordinary or 399
/// fenced) and B must read exactly 1.
fn primary_facts_k(document: &serde_json::Value, pid: u32, k: u64) -> Result<serde_json::Value> {
    primary_facts(document, pid, k)
}

#[test]
fn operator_diagnostics_wrap_primary_validator_preserves_meaningful_facts() -> Result<()> {
    let healthy = primary_validator_fixture(123, 0);
    let expected = primary_facts(&healthy, 123, 0)?;
    ensure!(
        expected == primary_facts(&primary_validator_fixture(456, 500), 456, 0)?,
        "only identities, actual times and benign record totals may normalize"
    );
    for change in [
        "reason",
        "detail",
        "temporal_shape",
        "recovery_rescans",
        "unbound_reason",
        "caller_reason",
    ] {
        let mut altered = healthy.clone();
        match change {
            "reason" => {
                altered["edges"][0]["entries"]["coverage"]["reason"] =
                    "retired_before_coverage".into()
            }
            "detail" => {
                altered["edges"][0]["entries"]["coverage"]["detail"] =
                    "changed unknown context".into()
            }
            "temporal_shape" => altered["edges"][0]["entries"]["coverage"]["until_ns"] = 300.into(),
            "recovery_rescans" => {
                altered["observation"]["lifecycle"]["recovery_rescans"] = 1.into()
            }
            "unbound_reason" => {
                altered["observation"]["native_witnesses"]["unbound_reasons"]["cookie_unavailable"] =
                    1.into()
            }
            _ => altered["callers"][0]["lifecycle_reason"] = "changed caller context".into(),
        }
        ensure!(
            primary_facts(&altered, 123, 0)? != expected,
            "discarded meaningful primary fact: {change}"
        );
    }
    for change in [
        "retirement",
        "missing_settlement",
        "malformed",
        "failed_quanta",
        "ring_loss",
        "integrity",
        "duplicate_label",
        "missing_label",
        "duplicate_module",
        "count",
        "mapping_state",
        "module_lifecycle",
        "loss",
        "lossy",
    ] {
        let mut altered = healthy.clone();
        match change {
            "retirement" => altered["observation"]["retirement"] = "unsettled".into(),
            "missing_settlement" => {
                altered["observation"]
                    .as_object_mut()
                    .unwrap()
                    .remove("settlement");
            }
            "malformed" | "failed_quanta" | "ring_loss" => {
                altered["observation"]["lifecycle"][change] = 1.into()
            }
            "integrity" => altered["observation"]["native_witnesses"]["integrity"] = 1.into(),
            "duplicate_label" => {
                let mut duplicate = altered["edges"][32].clone();
                duplicate["module"] = altered["modules"][33]["id"].clone();
                altered["edges"][33] = duplicate;
                altered["modules"][33]["paths"] = serde_json::json!(["/owned/provider-B-00.so"]);
                altered["modules"][33]["lifecycle"] = "mapped".into();
                altered["modules"][33]["unloaded_observed"] = false.into();
            }
            "missing_label" => {
                altered["modules"][33]["paths"] = serde_json::json!(["/owned/other.so"])
            }
            "duplicate_module" => {
                let duplicate = altered["modules"][32]["id"].clone();
                altered["modules"][33]["id"] = duplicate;
            }
            "count" => altered["edges"][0]["entries"]["count"] = 1.into(),
            "mapping_state" => altered["edges"][0]["mapping"]["state"] = "mapped".into(),
            "module_lifecycle" => altered["modules"][0]["lifecycle"] = "mapped".into(),
            "loss" => altered["edges"][0]["entries"]["coverage"]["reason"] = "loss".into(),
            _ => altered["edges"][32]["entries"]["coverage"]["lossy"] = true.into(),
        }
        ensure!(
            primary_facts(&altered, 123, 0).is_err(),
            "invalid primary capture accepted: {change}"
        );
    }
    Ok(())
}

#[test]
fn operator_diagnostics_wrap_fixture_edges_match_snapshot_renderer_shape() -> Result<()> {
    // Meta-fix for the G21 oracle failure: pin the snapshot/event shape
    // contract both ways so the host fixture can never again invent
    // event-only keys the renderer does not emit.
    //
    // The reference MUST come straight from production edge_json on an
    // independently built EdgeView, never via fixture_edge_json (which also
    // builds the fixture side below): anything invented inside that helper
    // would otherwise pass on both sides. The construction duplication is
    // deliberate independence, not dead weight.
    use crate::discovery::caller_registry::{
        CallerId, MappingEvidence, MappingState, ModuleId, SEMANTIC_UNKNOWN, UseCoverage,
    };
    use crate::inventory_present::{Activity, Capture, EdgeSemanticsView, EdgeView, Presence};
    let rendered = crate::inventory::edge_json(&EdgeView {
        caller: CallerId(0),
        module: ModuleId(1),
        mapping: MappingState::Mapped,
        mapping_reason: None,
        mapping_evidence: MappingEvidence::DeepScan,
        mapping_first_seen_ns: 100,
        mapping_last_seen_ns: 200,
        mapping_interruptions: 0,
        entry_count: 1,
        entry_saturated: false,
        entry_first_seen_ns: Some(120),
        entry_last_seen_ns: Some(180),
        entry_in_flight: false,
        entry_observation: "observed",
        coverage: UseCoverage::Counted {
            since_ns: 110,
            lossy: false,
            pid_exit: false,
        },
        presence: Presence::Mapped,
        capture: Capture::Armed,
        activity: Activity::RecentlyObserved,
        semantics: EdgeSemanticsView {
            label: SEMANTIC_UNKNOWN,
            mechanisms: Vec::new(),
            operations: None,
        },
    });
    let renderer_keys: BTreeSet<&str> = rendered
        .as_object()
        .context("renderer edge object")?
        .keys()
        .map(String::as_str)
        .collect();
    for key in ["caller", "module", "mapping", "entries"] {
        ensure!(
            renderer_keys.contains(key),
            "renderer dropped oracle-read key: {key}"
        );
    }
    for key in ["presence", "capture"] {
        ensure!(
            !renderer_keys.contains(key),
            "renderer leaks event-only key: {key}"
        );
    }
    for shift in [0, 500] {
        let fixture = primary_validator_fixture(123, shift);
        let edges = fixture["edges"].as_array().context("fixture edges")?;
        ensure!(edges.len() == 2 * TARGETS as usize);
        for edge in edges {
            for key in edge.as_object().context("fixture edge object")?.keys() {
                ensure!(
                    renderer_keys.contains(key.as_str()),
                    "fixture edge key diverged from renderer shape: {key}"
                );
            }
        }
    }
    Ok(())
}

fn seal_validator_fixture(records: &mut [serde_json::Value]) -> u64 {
    let last = records.len() - 1;
    records[last]["records_written"] = ((last - 1) as u64).into();
    loop {
        let bytes = records
            .iter()
            .map(|row| serde_json::to_vec(row).unwrap().len() as u64 + 1)
            .sum::<u64>();
        if records[last]["bytes_written"] == bytes {
            return bytes;
        }
        records[last]["bytes_written"] = bytes.into();
    }
}

fn diagnostic_validator_fixture() -> (Vec<serde_json::Value>, u64) {
    diagnostic_validator_fixture_schedule(COUNTED, SHARED)
}

/// Synthetic wrapped export under an explicit schedule: full default-ring
/// occupancy with both-ring eviction, terminal fence/proof pairs and a
/// retained shared suffix through the last issued shared unit.
fn diagnostic_validator_fixture_schedule(
    counted: u64,
    shared: u64,
) -> (Vec<serde_json::Value>, u64) {
    let mut records = vec![
        serde_json::json!({"kind":"header","scope":"pid","mode":"native","pid_filter":123,
        "limits":{"ordinary_records":24576,"exceptional_records":8192,"heap_bytes":8*1024*1024}}),
    ];
    let mut sequence = 100u64;
    let mut push = |mut row: serde_json::Value| {
        let seq = sequence;
        row["seq"] = seq.into();
        sequence += 1;
        records.push(row);
        seq
    };
    push(serde_json::json!({"kind":"ownership_transition"}));
    push(serde_json::json!({"kind":"capture_health"}));
    for _ in 0..8094 {
        push(serde_json::json!({"kind":"count_decision","decision":"withheld"}));
    }
    // The oldest retained exceptional unit straddles the ordinary boundary:
    // p0's original second-to-last read(seq1) is genuinely absent; all last
    // reads remain.
    for absolute in [counted + shared - 1, counted + shared] {
        for index in 0..32 {
            let pre = 6000 + 10 * (absolute - (counted + shared - 1));
            let lost = absolute == counted + shared - 1 && index == 0;
            let observation = if lost {
                1
            } else {
                push(
                    serde_json::json!({"kind":"count_observation","caller":"c0","pair":format!("p{index}"),
                    "absolute":absolute,"pre":pre,"post":pre+1}),
                )
            };
            push(
                serde_json::json!({"kind":"count_decision","decision":"withheld","reason":"shared_owner",
                "caller":"c0","pair":format!("p{index}"),"after":absolute-1,"through":absolute,"absolute":absolute,
                "pre":pre,"post":pre+1,"observation_ref":{"seq":observation,"status":if lost {"not_retained"} else {"retained"}},
                "history_complete":!lost}),
            );
        }
    }
    for index in 0..32 {
        let observation = push(
            serde_json::json!({"kind":"count_observation","caller":"c0","pair":format!("p{index}"),
            "absolute":counted+shared+1,"pre":7000,"post":7010}),
        );
        push(
            serde_json::json!({"kind":"count_decision","decision":"withheld","reason":"awaiting_fence",
            "caller":"c0","pair":format!("p{index}"),"after":counted+shared,"through":counted+shared+1,
            "absolute":counted+shared+1,"pre":7000,"post":7010,"observation_ref":{"seq":observation,"status":"retained"}}),
        );
    }
    for _ in 0..24416 {
        push(serde_json::json!({"kind":"count_observation"}));
    }
    push(serde_json::json!({"kind":"publication"}));
    for index in 0..32 {
        let observation = push(
            serde_json::json!({"kind":"count_observation","caller":"c0","pair":format!("p{index}"),
            "absolute":counted+shared+2,"pre":7020,"post":7030}),
        );
        push(
            serde_json::json!({"kind":"publication","decision":"placed","module_id":format!("mB-{index:02}"),
            "pair":format!("p{index}"),"base":counted+shared+1,"absolute":counted+shared+2,"staged":1,
            "edge_total":1,"caller":"c0","pre":7020,"post":7030,"baseline_pre":7000,"baseline_post":7010,
            "observation_ref":{"seq":observation,"status":"retained"},
            "transition_ref":{"seq":2,"status":"not_retained"},"history_complete":false}),
        );
    }
    let retained = [24543u64, 1, 8190, 33, 1];
    let evicted = [1u64, 1, 0, 0, 0];
    let kinds: Vec<_> = retained.into_iter().zip(evicted).map(|(retained,evicted)|
        serde_json::json!({"produced":retained+evicted,"retained":retained,"evicted":evicted,"filtered":0,"omitted":0})).collect();
    records.push(serde_json::json!({"kind":"footer","diagnostics_complete":true,"kinds":kinds,
        "counter_overflow":false,"sequence_exhausted":false,"oversized_records":0,"records_written":0,"bytes_written":0}));
    let bytes = seal_validator_fixture(&mut records);
    (records, bytes)
}

/// Twin helper: the 32 indexed B module ids `mB-00..31`.
fn twin_b_modules() -> BTreeSet<String> {
    (0..32).map(|index| format!("mB-{index:02}")).collect()
}

#[test]
fn operator_diagnostics_wrap_retained_validator_checks_actual_rows() -> Result<()> {
    let (healthy, bytes) = diagnostic_validator_fixture();
    check_wrap_records(&healthy, bytes, &twin_b_modules(), 123, "c0")?;
    for change in [
        "remove_row",
        "retained_lie",
        "swap_entries",
        "duplicate_entry",
        "extra_kind_label",
        "unknown_kind",
        "capacity",
        "retained_reference",
        "not_retained_reference",
        "missing_pair",
    ] {
        let mut altered = healthy.clone();
        let last = altered.len() - 1;
        match change {
            "remove_row" => {
                altered.remove(1);
            }
            "retained_lie" => {
                altered[last]["kinds"][0]["retained"] = 24544.into();
                altered[last]["kinds"][0]["produced"] = 24545.into();
            }
            "swap_entries" => altered[last]["kinds"].as_array_mut().unwrap().swap(0, 1),
            "duplicate_entry" => {
                let duplicate = altered[last]["kinds"][0].clone();
                altered[last]["kinds"][1] = duplicate;
            }
            "extra_kind_label" => altered[last]["kinds"][0]["kind"] = "count_observation".into(),
            "unknown_kind" => altered[1]["kind"] = "invented_record".into(),
            "capacity" => {
                let row = altered
                    .iter_mut()
                    .rfind(|row| row["kind"] == "count_decision")
                    .unwrap();
                row["kind"] = "count_observation".into();
                row["decision"] = serde_json::Value::Null;
                altered[last]["kinds"][0]["retained"] = 24544.into();
                altered[last]["kinds"][0]["produced"] = 24545.into();
                altered[last]["kinds"][2]["retained"] = 8189.into();
                altered[last]["kinds"][2]["produced"] = 8189.into();
            }
            "retained_reference" => {
                altered[last - 1]["transition_ref"]["status"] = "retained".into()
            }
            "not_retained_reference" => altered[last - 1]["transition_ref"]["seq"] = 100.into(),
            _ => altered[last - 1]["pair"] = "p0".into(),
        }
        let bytes = seal_validator_fixture(&mut altered);
        ensure!(
            check_wrap_records(&altered, bytes, &twin_b_modules(), 123, "c0").is_err(),
            "retained-output corruption passed: {change}"
        );
    }
    Ok(())
}

#[test]
fn operator_diagnostics_wrap_twin_full_shared_suffix_no_compensation() -> Result<()> {
    let (exact, bytes) = diagnostic_validator_fixture();
    check_wrap_records(&exact, bytes, &twin_b_modules(), 123, "c0")?;
    // The boundary657 read of p0 is unavailable; only the common658 unit
    // is proven with all original reads. No prior shared rounds are rebuilt.
    ensure!(
        check_retained_shared_suffix(&exact, &twin_b_modules(), Some("c0"), COUNTED, SHARED)?
            == (COUNTED + SHARED - 1, COUNTED + SHARED)
    );
    let public: Vec<_> = (1..=SHARED)
        .map(|round| twin_range_gap("c0", COUNTED + round - 1, COUNTED + round, TARGETS))
        .collect();
    check_retirement_shared_checkpoint(&public, "c0", COUNTED, SHARED)?;
    for mutation in [
        "duplicate_pair",
        "missing_tail",
        "missing_boundary_with_retained_read",
        "range",
        "caller",
        "read_identity",
    ] {
        let mut changed = exact.clone();
        let absolute = if mutation == "missing_boundary_with_retained_read" {
            COUNTED + SHARED - 1
        } else {
            COUNTED + SHARED
        };
        let pair = if mutation == "missing_boundary_with_retained_read" {
            "p1"
        } else {
            "p0"
        };
        let at = changed
            .iter()
            .position(|row| {
                row["decision"] == "withheld"
                    && row["reason"] == "shared_owner"
                    && row["absolute"] == absolute
                    && row["pair"] == pair
            })
            .unwrap();
        match mutation {
            "duplicate_pair" => changed[at]["pair"] = "p1".into(),
            "missing_tail" | "missing_boundary_with_retained_read" => {
                for field in ["reason", "pair", "after", "through", "absolute"] {
                    changed[at][field] = serde_json::Value::Null;
                }
            }
            "range" => changed[at]["after"] = (absolute - 2).into(),
            "caller" => changed[at]["caller"] = "foreign".into(),
            "read_identity" => {
                let seq = changed[at]["observation_ref"]["seq"].clone();
                let read = changed.iter_mut().find(|row| row["seq"] == seq).unwrap();
                read["pair"] = "foreign".into();
            }
            _ => unreachable!(),
        }
        // Both the independent public multiplicity and the terminal32 pair
        // proofs remain healthy. They cannot compensate for shared suffix loss.
        check_retirement_shared_checkpoint(&public, "c0", COUNTED, SHARED)?;
        check_terminal_pairs_as(&changed, &twin_b_modules(), Some("c0"))?;
        let bytes = seal_validator_fixture(&mut changed);
        ensure!(
            check_wrap_records(&changed, bytes, &twin_b_modules(), 123, "c0").is_err(),
            "full export accepted shared suffix compensation {mutation}"
        );
    }
    Ok(())
}

#[test]
fn operator_diagnostics_wrap_reads_only_new_complete_lines() -> Result<()> {
    let directory = tempfile::tempdir()?;
    let path = directory.path().join("events");
    std::fs::write(&path, b"{\"kind\":\"started\"}\n{\"kind\":")?;
    let mut offset = 0;
    let rows = new_lines(&path, &mut offset)?;
    ensure!(rows.len() == 1 && rows[0]["kind"] == "started");
    ensure!(new_lines(&path, &mut offset)?.is_empty());
    use std::io::Write;
    std::fs::OpenOptions::new()
        .append(true)
        .open(&path)?
        .write_all(b"\"pass_committed\"}\n")?;
    let rows = new_lines(&path, &mut offset)?;
    ensure!(rows.len() == 1 && rows[0]["kind"] == "pass_committed");
    ensure!(new_lines(&path, &mut offset)?.is_empty());
    Ok(())
}

#[test]
fn operator_diagnostics_wrap_refresh_triggers_on_view_change() -> Result<()> {
    // The validation trigger is the trailing commit or any view-changing
    // row: an edge-only or gap-only batch (a read landing between a pass's
    // rows and its commit marker) must still validate, never skip.
    let directory = tempfile::tempdir()?;
    let path = directory.path().join("events");
    let edge = "{\"seq\":0,\"kind\":\"edge_observed\",\"event\":{\"identity_context\":{\"caller\":{\"pid\":7,\"id\":\"c0\"},\"module\":{\"path\":\"/x/provider-A-07.so\",\"id\":\"m7\"}},\"entries\":{\"count\":4}}}\n";
    let gap = "{\"seq\":0,\"kind\":\"gap_recorded\",\"event\":{\"caller\":\"c0\",\"subject\":\"s\",\"reason\":\"r\"}}\n";
    let commit = "{\"seq\":0,\"kind\":\"pass_committed\",\"event\":{}}\n";
    let other = "{\"seq\":0,\"kind\":\"caller_event\",\"event\":{}}\n";
    // Edge-only batch: view moved (A edge + caller), no commit yet.
    let mut view = PassView::default();
    std::fs::write(&path, edge)?;
    ensure!(view.refresh(&path, 7)?);
    ensure!(view.a.contains_key(&7) && view.caller_id.as_deref() == Some("c0"));
    ensure!(view.module_a.get(&7).is_some_and(|id| id == "m7"));
    // Gap-only batch: evidence moved, no commit yet.
    let mut view = PassView::default();
    std::fs::write(&path, gap)?;
    ensure!(view.refresh(&path, 7)?);
    ensure!(view.evidence.len() == 1);
    // Foreign-pid edge batch: view untouched, no commit, no trigger.
    let mut view = PassView::default();
    std::fs::write(&path, edge.replace("\"pid\":7", "\"pid\":8"))?;
    ensure!(!view.refresh(&path, 7)?);
    ensure!(view.a.is_empty());
    // Unrelated-kind batch: nothing moved, no trigger.
    let mut view = PassView::default();
    std::fs::write(&path, other)?;
    ensure!(!view.refresh(&path, 7)?);
    // Trailing commit still triggers on its own.
    let mut view = PassView::default();
    std::fs::write(&path, commit)?;
    ensure!(view.refresh(&path, 7)?);
    // Empty delta never triggers.
    ensure!(!view.refresh(&path, 7)?);
    Ok(())
}

/// Sum of one side's 32 indexed edge counts in primary facts.
fn facts_side_total(facts: &serde_json::Value, side: char) -> Result<u64> {
    let mut total = 0u64;
    for index in 0..TARGETS {
        let label = format!("provider-{side}-{index:02}.so");
        total += facts["edges"][label.as_str()]["count"]
            .as_u64()
            .with_context(|| format!("{label} count missing"))?;
    }
    Ok(total)
}

/// Strict paired off/on comparison (Sol): both legs run the identical
/// deterministic issued schedule with milestone gating (the matched
/// prelude), so they must validate the same startup disposition and their
/// owned primary facts must compare exactly equal. No count replacement:
/// replacing counts before comparison proves conditional agreement only,
/// and different legitimate dispositions each pass their own oracle without
/// proving literal count equality. Expected counts come from the issued
/// schedule plus observed startup gaps, never from reported diagnostics.
fn check_paired_parity(
    disabled: &serde_json::Value,
    dk: u64,
    enabled: &serde_json::Value,
    ek: u64,
) -> Result<()> {
    check_paired_parity_schedule(disabled, dk, enabled, ek, COUNTED)
}

/// Strict paired off/on comparison under an explicit counted-round schedule.
fn check_paired_parity_schedule(
    disabled: &serde_json::Value,
    dk: u64,
    enabled: &serde_json::Value,
    ek: u64,
    counted: u64,
) -> Result<()> {
    for index in 0..TARGETS {
        let a_label = format!("provider-A-{index:02}.so");
        let b_label = format!("provider-B-{index:02}.so");
        ensure!(
            disabled["edges"][a_label.as_str()]["count"] == expected_a(counted, dk)
                && enabled["edges"][a_label.as_str()]["count"] == expected_a(counted, ek),
            "leg A-{index:02} contradicts its validated disposition: dk={dk} ek={ek}"
        );
        ensure!(
            disabled["edges"][b_label.as_str()]["count"] == 1
                && enabled["edges"][b_label.as_str()]["count"] == 1,
            "leg B-{index:02} is not exactly its pair's proof"
        );
    }
    ensure!(
        facts_side_total(disabled, 'A')? == TARGETS * expected_a(counted, dk)
            && facts_side_total(enabled, 'A')? == TARGETS * expected_a(counted, ek)
            && facts_side_total(disabled, 'B')? == TARGETS
            && facts_side_total(enabled, 'B')? == TARGETS,
        "paired legs disagree with the fixed {}-k/32 totals: dk={dk} ek={ek}",
        TARGETS * counted,
    );
    ensure!(
        dk == ek,
        "paired legs disagree on startup disposition: dk={dk} ek={ek}"
    );
    ensure!(
        disabled == enabled,
        "diagnostics changed primary count/coverage/loss facts: off={disabled}, on={enabled}, dk={dk}, ek={ek}"
    );
    eprintln!("G21_PARITY dk={dk} ek={ek} match=true");
    Ok(())
}

/// Run one wrap-parity cell at its declared accelerated cadence (R-17),
/// through the existing test-only scoped override. Production cadence is
/// untouched; the run declares its cadence up front.
fn with_wrap_cadence<T>(interval_ms: u64, action: impl FnOnce() -> T) -> T {
    eprintln!(
        "{}",
        declare_gate_poll_interval("wrap-leg fixed", Duration::from_millis(interval_ms),)
    );
    with_inventory_test_poll_interval(Duration::from_millis(interval_ms), action)
}

#[test]
#[ignore = "root-owned BPF lane; prebuilt32-object fixture, paired default-ring wrap at declared 250ms cadence"]
fn privileged_native_lane_pid_diagnostics_wrap_and_primary_parity_lp64() -> Result<()> {
    with_wrap_cadence(WRAP_PID_POLL_INTERVAL_MS, || {
        let (disabled, dk) = run_wrap(false)?;
        let (enabled, ek) = run_wrap(true)?;
        check_paired_parity_schedule(&disabled, dk, &enabled, ek, WRAP_COUNTED)
    })
}

/// Bounded system wrap pair (cell 3): the identical 32-object schedule
/// under unfiltered system capture, with owned-caller validators and
/// the same strict paired off/on parity, at the declared 50ms cadence.
#[test]
#[ignore = "root-owned BPF lane; prebuilt32-object fixture, bounded system default-ring wrap pair at declared 50ms cadence"]
fn privileged_native_lane_system_diagnostics_wrap_and_primary_parity_lp64() -> Result<()> {
    with_wrap_cadence(WRAP_SYSTEM_POLL_INTERVAL_MS, || {
        let (disabled, dk) = run_wrap_system(false)?;
        let (enabled, ek) = run_wrap_system(true)?;
        check_paired_parity_schedule(&disabled, dk, &enabled, ek, WRAP_COUNTED)
    })
}
