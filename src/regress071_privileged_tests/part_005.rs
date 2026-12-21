
#[test]
fn shortlived_stream_witness_subject_matches_producer() {
    let producer =
        crate::test_support::split_sources::read("src/discovery/caller_registry/unbound_images.rs");
    let pinned = format!("UNBOUND_USE_SUBJECT: &str = \"{R071C_UNBOUND_WITNESS_SUBJECT}\"");
    assert!(
        producer.contains(pinned.as_str()),
        "producer witness subject drifted"
    );
}

#[test]
fn shortlived_stream_failure_evidence_keeps_witness_past_module_flood() {
    let mut doc = planted_shortlived_mismatch_doc();
    let owned_gap = doc["gaps"][0].clone();
    // 4096 same-module noise rows before the witness row: module-only
    // relevance would still drop it.
    let mut gaps: Vec<serde_json::Value> = (0..4096)
        .map(|n| {
            serde_json::json!({"subject": "module-noise", "module": "m1", "repeats": 1, "n": n})
        })
        .collect();
    gaps.push(owned_gap);
    doc["gaps"] = serde_json::Value::from(gaps);
    let (owned, module_id) = inventory_owned_module(&doc, "owned", 11).unwrap();
    let tmp = tempfile::tempdir().unwrap();
    let evdir = tmp.path().join("ev");
    let driver_log = tmp.path().join("driver.log");
    std::fs::write(&driver_log, "CHILD n=1\n").unwrap();
    let observer_log = tmp.path().join("observer.log");
    std::fs::write(&observer_log, "x\n").unwrap();
    write_r071c_failure_evidence(
        "R071T",
        &evdir,
        &doc,
        owned,
        &module_id,
        &driver_log,
        &observer_log,
        162,
        7542,
        7499,
        163,
        0,
    );
    let gaps: serde_json::Value =
        serde_json::from_str(&std::fs::read_to_string(evdir.join("r071c-gaps.json")).unwrap())
            .unwrap();
    assert_eq!(gaps["total"], serde_json::Value::from(4097));
    assert_eq!(
        gaps["kept"],
        serde_json::Value::from(R071C_EVIDENCE_MAX_GAPS)
    );
    assert_eq!(gaps["dropped"], serde_json::Value::from(1));
    assert_eq!(gaps["witness_total"], serde_json::Value::from(1));
    assert_eq!(gaps["witness_kept"], serde_json::Value::from(1));
    assert_eq!(gaps["relevant_total"], serde_json::Value::from(4096));
    assert_eq!(
        gaps["relevant_kept"],
        serde_json::Value::from(R071C_EVIDENCE_MAX_GAPS - 1)
    );
    let kept = gaps["gaps"].as_array().unwrap();
    assert_eq!(
        kept[0]["subject"],
        serde_json::Value::from("used by an unidentified caller image")
    );
    assert_eq!(kept[1]["subject"], serde_json::Value::from("module-noise"));
}
