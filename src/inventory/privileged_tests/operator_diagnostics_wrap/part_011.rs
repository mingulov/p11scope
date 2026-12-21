
#[test]
fn operator_diagnostics_wrap_twin_system_export_rejects_pid_shaped_header() -> Result<()> {
    // A PID-shaped header never validates as a system export: neither
    // scope pid, nor any present filter, nor a missing filter key, nor a
    // non-native mode.
    let (mut pid_scope, _) = diagnostic_validator_fixture_system(123, "c0");
    pid_scope[0]["scope"] = serde_json::json!("pid");
    pid_scope[0]["pid_filter"] = serde_json::json!(123);
    let bytes = seal_validator_fixture(&mut pid_scope);
    ensure!(check_wrap_records_system(&pid_scope, bytes, &twin_b_modules(), 123, "c0").is_err());
    let (mut filtered, _) = diagnostic_validator_fixture_system(123, "c0");
    filtered[0]["pid_filter"] = serde_json::json!(123);
    let bytes = seal_validator_fixture(&mut filtered);
    ensure!(check_wrap_records_system(&filtered, bytes, &twin_b_modules(), 123, "c0").is_err());
    let (mut missing, _) = diagnostic_validator_fixture_system(123, "c0");
    missing[0].as_object_mut().unwrap().remove("pid_filter");
    let bytes = seal_validator_fixture(&mut missing);
    ensure!(check_wrap_records_system(&missing, bytes, &twin_b_modules(), 123, "c0").is_err());
    let (mut mode, _) = diagnostic_validator_fixture_system(123, "c0");
    mode[0]["mode"] = serde_json::json!("auto");
    let bytes = seal_validator_fixture(&mut mode);
    ensure!(check_wrap_records_system(&mode, bytes, &twin_b_modules(), 123, "c0").is_err());
    Ok(())
}

#[test]
fn operator_diagnostics_wrap_twin_system_export_rejects_foreign_pid() -> Result<()> {
    // Owned-caller validation: any pid-bearing row outside the owned PID
    // fails — on ordinary rows and on terminal proofs alike — as does a
    // missing PID on a non-health row or a PID on the global health row.
    let modules = twin_b_modules();
    let (records, _) = diagnostic_validator_fixture_system(123, "c0");
    let proofs = twin_system_proof_positions(&records);
    ensure!(proofs.len() == 32);
    let mut foreign_row = records.clone();
    foreign_row[1]["pid"] = serde_json::json!(999);
    let bytes = seal_validator_fixture(&mut foreign_row);
    ensure!(check_wrap_records_system(&foreign_row, bytes, &modules, 123, "c0").is_err());
    let mut foreign_proof = records.clone();
    foreign_proof[proofs[0]]["pid"] = serde_json::json!(999);
    let bytes = seal_validator_fixture(&mut foreign_proof);
    ensure!(check_wrap_records_system(&foreign_proof, bytes, &modules, 123, "c0").is_err());
    let mut missing_pid = records.clone();
    missing_pid[1].as_object_mut().unwrap().remove("pid");
    let bytes = seal_validator_fixture(&mut missing_pid);
    ensure!(check_wrap_records_system(&missing_pid, bytes, &modules, 123, "c0").is_err());
    let health = records
        .iter()
        .position(|row| row["kind"] == "capture_health")
        .context("health row")?;
    let mut health_pid = records.clone();
    health_pid[health]["pid"] = serde_json::json!(123);
    let bytes = seal_validator_fixture(&mut health_pid);
    ensure!(check_wrap_records_system(&health_pid, bytes, &modules, 123, "c0").is_err());
    Ok(())
}

#[test]
fn operator_diagnostics_wrap_twin_system_export_rejects_foreign_caller() -> Result<()> {
    // Terminal proofs must bind the live-observed owned caller id: a
    // consistently foreign caller fails the owned pin even with the owned
    // PID, while the matching pin passes the same export.
    let modules = twin_b_modules();
    let (foreign, bytes) = diagnostic_validator_fixture_system(123, "c9");
    ensure!(check_wrap_records_system(&foreign, bytes, &modules, 123, "c0").is_err());
    check_wrap_records_system(&foreign, bytes, &modules, 123, "c9")?;
    // A single foreign proof among owned ones fails on consistency too.
    let (mut mixed, _) = diagnostic_validator_fixture_system(123, "c0");
    let proofs = twin_system_proof_positions(&mixed);
    ensure!(proofs.len() == 32);
    mixed[proofs[0]]["caller"] = serde_json::json!("c9");
    let bytes = seal_validator_fixture(&mut mixed);
    ensure!(check_wrap_records_system(&mixed, bytes, &modules, 123, "c0").is_err());
    Ok(())
}

#[test]
fn operator_diagnostics_wrap_twin_system_export_requires_wrap_properties() -> Result<()> {
    // The system validator inherits every fail-closed wrap property:
    // unit per-edge proofs, retained references, advancing
    // recovery windows, and a real both-ring wrap.
    let modules = twin_b_modules();
    let (records, _) = diagnostic_validator_fixture_system(123, "c0");
    let proofs = twin_system_proof_positions(&records);
    ensure!(proofs.len() == 32);
    for change in [
        "wrong_projection",
        "lost_reference",
        "stale_window",
        "one_ring_wrap",
    ] {
        let mut altered = records.clone();
        match change {
            "wrong_projection" => {
                for index in proofs.iter() {
                    altered[*index]["edge_total"] = serde_json::json!(2);
                }
            }
            "lost_reference" => {
                altered[proofs[0]]["observation_ref"]["status"] = serde_json::json!("not_retained");
            }
            "stale_window" => {
                altered[proofs[0]]["baseline_post"] = altered[proofs[0]]["pre"].clone();
            }
            _ => {
                let last = altered.len() - 1;
                altered[last]["kinds"][1]["evicted"] = serde_json::json!(0);
                altered[last]["kinds"][1]["produced"] = serde_json::json!(1);
            }
        }
        let bytes = seal_validator_fixture(&mut altered);
        ensure!(
            check_wrap_records_system(&altered, bytes, &modules, 123, "c0").is_err(),
            "broken wrap property accepted: {change}"
        );
    }
    Ok(())
}

#[test]
fn operator_diagnostics_wrap_twin_system_primary_pass() -> Result<()> {
    // The pinned A/B projections apply unchanged under system capture,
    // and the owned facts equal the PID validator's on the same
    // population — foreign-only presence changes nothing.
    for k in [0, 32] {
        let facts = primary_facts_system(&primary_validator_fixture_system(123, 0, k), 123, k)?;
        ensure!(facts["edges"]["provider-A-00.so"]["count"] == expected_a(COUNTED, k));
        ensure!(facts["edges"]["provider-A-31.so"]["count"] == expected_a(COUNTED, k));
        ensure!(facts["edges"]["provider-B-00.so"]["count"] == 1);
        ensure!(facts["edges"]["provider-B-31.so"]["count"] == 1);
        let pid_facts = primary_facts(&primary_validator_fixture_k(123, 0, k), 123, k)?;
        ensure!(facts == pid_facts);
    }
    Ok(())
}

#[test]
fn operator_diagnostics_wrap_twin_system_primary_rejects_foreign_caller() -> Result<()> {
    // Owned-caller validation: a foreign caller borrowing an owned
    // module fails, as do a missing or duplicated owned caller.
    let mut borrowed = primary_validator_fixture_system(123, 0, 0);
    borrowed["edges"][64]["module"] = borrowed["modules"][33]["id"].clone();
    ensure!(primary_facts_system(&borrowed, 123, 0).is_err());
    let mut missing = primary_validator_fixture_system(123, 0, 0);
    missing["callers"].as_array_mut().unwrap().remove(0);
    ensure!(primary_facts_system(&missing, 123, 0).is_err());
    let mut duplicated = primary_validator_fixture_system(123, 0, 0);
    let owned_entry = duplicated["callers"][0].clone();
    duplicated["callers"]
        .as_array_mut()
        .unwrap()
        .push(owned_entry);
    ensure!(primary_facts_system(&duplicated, 123, 0).is_err());
    Ok(())
}

#[test]
fn operator_diagnostics_wrap_twin_system_primary_rejects_wrong_counts() -> Result<()> {
    // The pinned edge projections bind under system capture too.
    let mut wrong_a = primary_validator_fixture_system(123, 0, 0);
    wrong_a["edges"][0]["entries"]["count"] = serde_json::json!(399);
    ensure!(primary_facts_system(&wrong_a, 123, 0).is_err());
    let mut wrong_b = primary_validator_fixture_system(123, 0, 32);
    wrong_b["edges"][32]["entries"]["count"] = serde_json::json!(2);
    ensure!(primary_facts_system(&wrong_b, 123, 32).is_err());
    Ok(())
}

#[test]
fn operator_diagnostics_wrap_twin_system_paired_parity_dispositions() -> Result<()> {
    // System owned facts flow through the strict paired comparison:
    // matched legs pass across runs, differing dispositions fail.
    let off = primary_facts_system(&primary_validator_fixture_system(123, 0, 0), 123, 0)?;
    let on = primary_facts_system(&primary_validator_fixture_system(456, 500, 0), 456, 0)?;
    check_paired_parity(&off, 0, &on, 0)?;
    let fenced = primary_facts_system(&primary_validator_fixture_system(123, 0, 32), 123, 32)?;
    ensure!(check_paired_parity(&off, 0, &fenced, 32).is_err());
    Ok(())
}

#[test]
fn operator_diagnostics_wrap_twin_system_scope_round_trip() -> Result<()> {
    // A validated scope reproduces its capture inputs exactly: the PID
    // leg scopes and filters to the owner, the system leg scopes wide
    // with no filter.
    let pid = WrapScope::select(InspectScope::Pid(123), Some(123), 123)?;
    ensure!(pid.inspect_scope() == InspectScope::Pid(123));
    ensure!(pid.diagnostics_pid_filter() == Some(123));
    let system = WrapScope::select(InspectScope::System, None, 123)?;
    ensure!(system.inspect_scope() == InspectScope::System);
    ensure!(system.diagnostics_pid_filter().is_none());
    Ok(())
}
