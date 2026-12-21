
#[test]
fn mt_key_judge_accepts_exact_populated_rows() {
    let observations = serde_json::json!({
        "status": "populated",
        "key_operations": [
            {"category": "sign", "completed": 378, "object": 3},
            {"category": "sign", "completed": 0, "object": 4},
        ],
        "unknown_key_operations": [
            {"category": "sign", "completed": 13, "reason": "key_join_lost"},
            {"category": "sign", "completed": 9, "reason": "unbound"},
            {"category": "generate_key_pair", "completed": 1, "reason": "not_applicable"},
        ],
    });
    assert_eq!(
        judge_mt_key_observations(&observations, 400).unwrap(),
        "rows=378 unknown=22 total=400 nrows=2"
    );
}

#[test]
fn mt_key_judge_rejects_ledger_plus_one() {
    let observations = serde_json::json!({
        "status": "populated",
        "key_operations": [{"category": "sign", "completed": 400}],
        "unknown_key_operations": [],
    });
    let error = judge_mt_key_observations(&observations, 401).unwrap_err();
    assert!(
        format!("{error:#}").contains("observer-vs-ledger sign mismatch"),
        "unexpected error: {error:#}"
    );
}

#[test]
fn mt_key_judge_rejects_unknown_reason_outside_the_race_buckets() {
    let observations = serde_json::json!({
        "status": "populated",
        "key_operations": [{"category": "sign", "completed": 390}],
        "unknown_key_operations": [
            {"category": "sign", "completed": 10, "reason": "mystery"},
        ],
    });
    let error = judge_mt_key_observations(&observations, 400).unwrap_err();
    assert!(
        format!("{error:#}").contains("not a known MT race bucket"),
        "unexpected error: {error:#}"
    );
}

#[test]
fn mt_key_judge_rejects_all_unknown_rows() {
    let observations = serde_json::json!({
        "status": "populated",
        "key_operations": [],
        "unknown_key_operations": [
            {"category": "sign", "completed": 400, "reason": "unbound"},
        ],
    });
    let error = judge_mt_key_observations(&observations, 400).unwrap_err();
    assert!(
        format!("{error:#}").contains("vacuous"),
        "unexpected error: {error:#}"
    );
}

#[test]
fn mt_key_judge_pins_the_journal_refusal() {
    // The pinned refusal is only valid on a journal-less build; on a
    // journal-carrying build the same observation is a journal
    // regression and must fail (the mutant this twin carries).
    let observations =
        serde_json::json!({"status": "unavailable", "reason": "journal_unavailable"});
    let outcome = judge_mt_key_observations(&observations, 400);
    if env!("P11SCOPE_JOURNAL_ENABLED") == "1" {
        let error = outcome.unwrap_err();
        assert!(
            format!("{error:#}").contains("a journal regression"),
            "unexpected error: {error:#}"
        );
    } else {
        assert_eq!(outcome.unwrap(), "refused=journal_unavailable");
    }
}

#[test]
fn mt_key_judge_rejects_a_different_refusal() {
    let observations =
        serde_json::json!({"status": "unavailable", "reason": "bootstrap_unavailable"});
    let error = judge_mt_key_observations(&observations, 400).unwrap_err();
    assert!(
        format!("{error:#}").contains("pinned journal_unavailable refusal"),
        "unexpected error: {error:#}"
    );
}

// ---------------------------------------------------------------------------
// Key-sizes live verdicts: the judges behind the two privileged cells
// below. Shared sign accounting (rows plus named race buckets equal
// the LEDGER exactly, at least one sign proved) with per-row size
// verdicts: the sizes judge requires RSA-2048 from `sign_output`
// evidence, the off judge requires unknown sizes beside inferred
// families.
// ---------------------------------------------------------------------------

/// Shared sign accounting behind both sizes judges: populated only
/// (sizes prove nothing on a refused run), proved sign rows plus the
/// named single-thread race buckets equal the LEDGER exactly, and at
/// least one sign lands in a proved row. Returns the proved sign rows
/// with their completed counts.
fn key_sizes_sign_totals(
    observations: &serde_json::Value,
    ledger_signs: u64,
    tag: &str,
) -> Result<(Vec<serde_json::Value>, u64, u64)> {
    let status = observations
        .get("status")
        .and_then(serde_json::Value::as_str)
        .context("object_observations status")?;
    ensure!(
        status == "populated",
        "{tag}: object_observations status is {status}, want populated (sizes prove only on a populated run)"
    );
    let rows = observations
        .get("key_operations")
        .and_then(serde_json::Value::as_array)
        .context("key_operations rows")?;
    let sign_rows: Vec<serde_json::Value> = rows
        .iter()
        .filter(|row| row.get("category").and_then(serde_json::Value::as_str) == Some("sign"))
        .cloned()
        .collect();
    let rows_done: u64 = sign_rows
        .iter()
        .map(|row| {
            row.get("completed")
                .and_then(serde_json::Value::as_u64)
                .unwrap_or(0)
        })
        .sum();
    let unknown = observations
        .get("unknown_key_operations")
        .and_then(serde_json::Value::as_array)
        .context("unknown_key_operations")?;
    let mut unknown_done = 0u64;
    for bucket in unknown
        .iter()
        .filter(|bucket| bucket.get("category").and_then(serde_json::Value::as_str) == Some("sign"))
    {
        let reason = bucket
            .get("reason")
            .and_then(serde_json::Value::as_str)
            .context("unknown sign reason")?;
        ensure!(
            reason == "key_join_lost" || reason == "unbound",
            "{tag}: unknown sign bucket {reason} is not a known race bucket"
        );
        unknown_done += bucket
            .get("completed")
            .and_then(serde_json::Value::as_u64)
            .unwrap_or(0);
    }
    ensure!(
        rows_done + unknown_done == ledger_signs,
        "{tag}: observer-vs-ledger sign mismatch: rows {rows_done} + unknown {unknown_done} != ledger {ledger_signs}"
    );
    ensure!(
        rows_done > 0,
        "{tag}: no sign landed in a key row: rows 0 + unknown {unknown_done} is vacuous"
    );
    Ok((sign_rows, rows_done, unknown_done))
}

/// Judge `object_observations` for the sizes run: exact sign
/// accounting, every completed sign row infers RSA-2048 from
/// `sign_output` evidence with exact completions, and families infer
/// RSA as the control.
fn judge_key_sizes_observations(
    observations: &serde_json::Value,
    ledger_signs: u64,
) -> Result<String> {
    let (sign_rows, rows_done, unknown_done) =
        key_sizes_sign_totals(observations, ledger_signs, "KEYSIZE")?;
    for row in &sign_rows {
        let completed = row
            .get("completed")
            .and_then(serde_json::Value::as_u64)
            .unwrap_or(0);
        if completed == 0 {
            continue;
        }
        let object = row.get("object").and_then(serde_json::Value::as_u64);
        let family = row
            .get("inferred_family")
            .context("sign row inferred_family")?;
        ensure!(
            family.get("status").and_then(serde_json::Value::as_str) == Some("inferred"),
            "KEYSIZE: object {object:?} family status is {}, want inferred",
            family.get("status").unwrap_or(&serde_json::Value::Null)
        );
        ensure!(
            family.get("value").and_then(serde_json::Value::as_str) == Some("rsa"),
            "KEYSIZE: object {object:?} family value is not rsa: {family}"
        );
        ensure!(
            family
                .get("completions")
                .and_then(serde_json::Value::as_u64)
                == Some(completed),
            "KEYSIZE: object {object:?} family completions disagree with completed {completed}: {family}"
        );
        let size = row.get("inferred_size").context("sign row inferred_size")?;
        ensure!(
            size.get("status").and_then(serde_json::Value::as_str) == Some("inferred"),
            "KEYSIZE: object {object:?} size status is {}, want inferred",
            size.get("status").unwrap_or(&serde_json::Value::Null)
        );
        let detail = size.get("detail").context("inferred size detail")?;
        ensure!(
            detail.get("kind").and_then(serde_json::Value::as_str) == Some("rsa"),
            "KEYSIZE: object {object:?} size kind is not rsa: {detail}"
        );
        ensure!(
            detail.get("size_class").and_then(serde_json::Value::as_u64) == Some(2048),
            "KEYSIZE: object {object:?} size_class is not 2048: {detail}"
        );
        ensure!(
            detail
                .get("modulus_bytes")
                .and_then(serde_json::Value::as_u64)
                == Some(256),
            "KEYSIZE: object {object:?} modulus_bytes is not 256: {detail}"
        );
        ensure!(
            detail.get("evidence").and_then(serde_json::Value::as_str) == Some("sign_output"),
            "KEYSIZE: object {object:?} size evidence is not sign_output: {detail}"
        );
        ensure!(
            size.get("completions").and_then(serde_json::Value::as_u64) == Some(completed),
            "KEYSIZE: object {object:?} size completions disagree with completed {completed}: {size}"
        );
    }
    Ok(format!(
        "rows={rows_done} unknown={unknown_done} total={ledger_signs} size=rsa2048"
    ))
}

/// Judge `object_observations` for the no-sizes twin: exact sign
/// accounting, every completed sign row carries unknown sizes (null
/// detail, zero completions), and families still infer RSA.
fn judge_key_sizes_off_observations(
    observations: &serde_json::Value,
    ledger_signs: u64,
) -> Result<String> {
    let (sign_rows, rows_done, unknown_done) =
        key_sizes_sign_totals(observations, ledger_signs, "KEYSIZE_OFF")?;
    for row in &sign_rows {
        let completed = row
            .get("completed")
            .and_then(serde_json::Value::as_u64)
            .unwrap_or(0);
        if completed == 0 {
            continue;
        }
        let object = row.get("object").and_then(serde_json::Value::as_u64);
        let family = row
            .get("inferred_family")
            .context("sign row inferred_family")?;
        ensure!(
            family.get("status").and_then(serde_json::Value::as_str) == Some("inferred"),
            "KEYSIZE_OFF: object {object:?} family status is {}, want inferred",
            family.get("status").unwrap_or(&serde_json::Value::Null)
        );
        ensure!(
            family.get("value").and_then(serde_json::Value::as_str) == Some("rsa"),
            "KEYSIZE_OFF: object {object:?} family value is not rsa: {family}"
        );
        ensure!(
            family
                .get("completions")
                .and_then(serde_json::Value::as_u64)
                == Some(completed),
            "KEYSIZE_OFF: object {object:?} family completions disagree with completed {completed}: {family}"
        );
        let size = row.get("inferred_size").context("sign row inferred_size")?;
        ensure!(
            size.get("status").and_then(serde_json::Value::as_str) == Some("unknown"),
            "KEYSIZE_OFF: object {object:?} size status is {}, want unknown",
            size.get("status").unwrap_or(&serde_json::Value::Null)
        );
        ensure!(
            size.get("detail").is_some_and(|detail| detail.is_null()),
            "KEYSIZE_OFF: object {object:?} size detail is not null: {size}"
        );
        ensure!(
            size.get("completions").and_then(serde_json::Value::as_u64) == Some(0),
            "KEYSIZE_OFF: object {object:?} size completions are not 0: {size}"
        );
    }
    Ok(format!(
        "rows={rows_done} unknown={unknown_done} total={ledger_signs} size=off"
    ))
}

#[test]
fn key_sizes_judge_accepts_exact_rsa2048_row() {
    let observations = serde_json::json!({
        "status": "populated",
        "key_operations": [
            {
                "category": "sign",
                "completed": 3,
                "object": 3,
                "inferred_family": {"status": "inferred", "value": "rsa", "completions": 3},
                "inferred_size": {
                    "status": "inferred",
                    "detail": {"kind": "rsa", "size_class": 2048, "modulus_bytes": 256, "evidence": "sign_output"},
                    "completions": 3,
                },
            },
        ],
        "unknown_key_operations": [],
    });
    assert_eq!(
        judge_key_sizes_observations(&observations, 3).unwrap(),
        "rows=3 unknown=0 total=3 size=rsa2048"
    );
}

#[test]
fn key_sizes_judge_rejects_missing_size() {
    let observations = serde_json::json!({
        "status": "populated",
        "key_operations": [
            {
                "category": "sign",
                "completed": 3,
                "object": 3,
                "inferred_family": {"status": "inferred", "value": "rsa", "completions": 3},
                "inferred_size": {"status": "unknown", "detail": null, "completions": 0},
            },
        ],
        "unknown_key_operations": [],
    });
    let error = judge_key_sizes_observations(&observations, 3).unwrap_err();
    assert!(
        format!("{error:#}").contains("want inferred"),
        "unexpected error: {error:#}"
    );
}

#[test]
fn key_sizes_judge_rejects_wrong_size_class() {
    let observations = serde_json::json!({
        "status": "populated",
        "key_operations": [
            {
                "category": "sign",
                "completed": 3,
                "object": 3,
                "inferred_family": {"status": "inferred", "value": "rsa", "completions": 3},
                "inferred_size": {
                    "status": "inferred",
                    "detail": {"kind": "rsa", "size_class": 3072, "modulus_bytes": 384, "evidence": "sign_output"},
                    "completions": 3,
                },
            },
        ],
        "unknown_key_operations": [],
    });
    let error = judge_key_sizes_observations(&observations, 3).unwrap_err();
    assert!(
        format!("{error:#}").contains("size_class"),
        "unexpected error: {error:#}"
    );
}

#[test]
fn key_sizes_judge_rejects_ledger_mismatch() {
    let observations = serde_json::json!({
        "status": "populated",
        "key_operations": [
            {
                "category": "sign",
                "completed": 2,
                "object": 3,
                "inferred_family": {"status": "inferred", "value": "rsa", "completions": 2},
                "inferred_size": {
                    "status": "inferred",
                    "detail": {"kind": "rsa", "size_class": 2048, "modulus_bytes": 256, "evidence": "sign_output"},
                    "completions": 2,
                },
            },
        ],
        "unknown_key_operations": [],
    });
    let error = judge_key_sizes_observations(&observations, 3).unwrap_err();
    assert!(
        format!("{error:#}").contains("observer-vs-ledger sign mismatch"),
        "unexpected error: {error:#}"
    );
}

#[test]
fn key_sizes_off_judge_accepts_unsized_row() {
    let observations = serde_json::json!({
        "status": "populated",
        "key_operations": [
            {
                "category": "sign",
                "completed": 3,
                "object": 3,
                "inferred_family": {"status": "inferred", "value": "rsa", "completions": 3},
                "inferred_size": {"status": "unknown", "detail": null, "completions": 0},
            },
        ],
        "unknown_key_operations": [],
    });
    assert_eq!(
        judge_key_sizes_off_observations(&observations, 3).unwrap(),
        "rows=3 unknown=0 total=3 size=off"
    );
}

#[test]
fn key_sizes_off_judge_rejects_present_size() {
    let observations = serde_json::json!({
        "status": "populated",
        "key_operations": [
            {
                "category": "sign",
                "completed": 3,
                "object": 3,
                "inferred_family": {"status": "inferred", "value": "rsa", "completions": 3},
                "inferred_size": {
                    "status": "inferred",
                    "detail": {"kind": "rsa", "size_class": 2048, "modulus_bytes": 256, "evidence": "sign_output"},
                    "completions": 3,
                },
            },
        ],
        "unknown_key_operations": [],
    });
    let error = judge_key_sizes_off_observations(&observations, 3).unwrap_err();
    assert!(
        format!("{error:#}").contains("want unknown"),
        "unexpected error: {error:#}"
    );
}

#[test]
fn key_sizes_off_judge_rejects_missing_detail() {
    let observations = serde_json::json!({
        "status": "populated",
        "key_operations": [
            {
                "category": "sign",
                "completed": 3,
                "object": 3,
                "inferred_family": {"status": "inferred", "value": "rsa", "completions": 3},
                "inferred_size": {"status": "unknown", "completions": 0},
            },
        ],
        "unknown_key_operations": [],
    });
    let error = judge_key_sizes_off_observations(&observations, 3).unwrap_err();
    assert!(
        format!("{error:#}").contains("detail"),
        "unexpected error: {error:#}"
    );
}

#[test]
fn key_sizes_off_judge_rejects_vacuous_rows() {
    let observations = serde_json::json!({
        "status": "populated",
        "key_operations": [],
        "unknown_key_operations": [
            {"category": "sign", "completed": 3, "reason": "unbound"},
        ],
    });
    let error = judge_key_sizes_off_observations(&observations, 3).unwrap_err();
    assert!(
        format!("{error:#}").contains("vacuous"),
        "unexpected error: {error:#}"
    );
}

#[test]
fn key_sizes_judge_rejects_refused_run() {
    let observations = serde_json::json!({
        "status": "unavailable",
        "key_operations": [
            {
                "category": "sign",
                "completed": 3,
                "object": 3,
                "inferred_family": {"status": "inferred", "value": "rsa", "completions": 3},
                "inferred_size": {
                    "status": "inferred",
                    "detail": {"kind": "rsa", "size_class": 2048, "modulus_bytes": 256, "evidence": "sign_output"},
                    "completions": 3,
                },
            },
        ],
        "unknown_key_operations": [],
    });
    let error = judge_key_sizes_observations(&observations, 3).unwrap_err();
    assert!(
        format!("{error:#}").contains("want populated"),
        "unexpected error: {error:#}"
    );
}

#[test]
fn key_sizes_judge_rejects_unknown_reason_outside_race_buckets() {
    let observations = serde_json::json!({
        "status": "populated",
        "key_operations": [
            {
                "category": "sign",
                "completed": 2,
                "object": 3,
                "inferred_family": {"status": "inferred", "value": "rsa", "completions": 2},
                "inferred_size": {
                    "status": "inferred",
                    "detail": {"kind": "rsa", "size_class": 2048, "modulus_bytes": 256, "evidence": "sign_output"},
                    "completions": 2,
                },
            },
        ],
        "unknown_key_operations": [
            {"category": "sign", "completed": 1, "reason": "stale"},
        ],
    });
    let error = judge_key_sizes_observations(&observations, 3).unwrap_err();
    assert!(
        format!("{error:#}").contains("not a known race bucket"),
        "unexpected error: {error:#}"
    );
}

#[test]
fn key_sizes_judge_rejects_family_status() {
    let observations = serde_json::json!({
        "status": "populated",
        "key_operations": [
            {
                "category": "sign",
                "completed": 3,
                "object": 3,
                "inferred_family": {"status": "unknown", "value": null, "completions": 0},
                "inferred_size": {
                    "status": "inferred",
                    "detail": {"kind": "rsa", "size_class": 2048, "modulus_bytes": 256, "evidence": "sign_output"},
                    "completions": 3,
                },
            },
        ],
        "unknown_key_operations": [],
    });
    let error = judge_key_sizes_observations(&observations, 3).unwrap_err();
    assert!(
        format!("{error:#}").contains("family status"),
        "unexpected error: {error:#}"
    );
}

#[test]
fn key_sizes_judge_rejects_family_value() {
    let observations = serde_json::json!({
        "status": "populated",
        "key_operations": [
            {
                "category": "sign",
                "completed": 3,
                "object": 3,
                "inferred_family": {"status": "inferred", "value": "ec", "completions": 3},
                "inferred_size": {
                    "status": "inferred",
                    "detail": {"kind": "rsa", "size_class": 2048, "modulus_bytes": 256, "evidence": "sign_output"},
                    "completions": 3,
                },
            },
        ],
        "unknown_key_operations": [],
    });
    let error = judge_key_sizes_observations(&observations, 3).unwrap_err();
    assert!(
        format!("{error:#}").contains("family value is not rsa"),
        "unexpected error: {error:#}"
    );
}

#[test]
fn key_sizes_judge_rejects_family_completions() {
    let observations = serde_json::json!({
        "status": "populated",
        "key_operations": [
            {
                "category": "sign",
                "completed": 3,
                "object": 3,
                "inferred_family": {"status": "inferred", "value": "rsa", "completions": 2},
                "inferred_size": {
                    "status": "inferred",
                    "detail": {"kind": "rsa", "size_class": 2048, "modulus_bytes": 256, "evidence": "sign_output"},
                    "completions": 3,
                },
            },
        ],
        "unknown_key_operations": [],
    });
    let error = judge_key_sizes_observations(&observations, 3).unwrap_err();
    assert!(
        format!("{error:#}").contains("family completions disagree"),
        "unexpected error: {error:#}"
    );
}

#[test]
fn key_sizes_judge_rejects_wrong_size_kind() {
    let observations = serde_json::json!({
        "status": "populated",
        "key_operations": [
            {
                "category": "sign",
                "completed": 3,
                "object": 3,
                "inferred_family": {"status": "inferred", "value": "rsa", "completions": 3},
                "inferred_size": {
                    "status": "inferred",
                    "detail": {"kind": "ec", "size_class": 2048, "modulus_bytes": 256, "evidence": "sign_output"},
                    "completions": 3,
                },
            },
        ],
        "unknown_key_operations": [],
    });
    let error = judge_key_sizes_observations(&observations, 3).unwrap_err();
    assert!(
        format!("{error:#}").contains("size kind is not rsa"),
        "unexpected error: {error:#}"
    );
}

#[test]
fn key_sizes_judge_rejects_wrong_modulus_bytes() {
    let observations = serde_json::json!({
        "status": "populated",
        "key_operations": [
            {
                "category": "sign",
                "completed": 3,
                "object": 3,
                "inferred_family": {"status": "inferred", "value": "rsa", "completions": 3},
                "inferred_size": {
                    "status": "inferred",
                    "detail": {"kind": "rsa", "size_class": 2048, "modulus_bytes": 128, "evidence": "sign_output"},
                    "completions": 3,
                },
            },
        ],
        "unknown_key_operations": [],
    });
    let error = judge_key_sizes_observations(&observations, 3).unwrap_err();
    assert!(
        format!("{error:#}").contains("modulus_bytes is not 256"),
        "unexpected error: {error:#}"
    );
}

#[test]
fn key_sizes_judge_rejects_wrong_evidence() {
    let observations = serde_json::json!({
        "status": "populated",
        "key_operations": [
            {
                "category": "sign",
                "completed": 3,
                "object": 3,
                "inferred_family": {"status": "inferred", "value": "rsa", "completions": 3},
                "inferred_size": {
                    "status": "inferred",
                    "detail": {"kind": "rsa", "size_class": 2048, "modulus_bytes": 256, "evidence": "encrypt_output"},
                    "completions": 3,
                },
            },
        ],
        "unknown_key_operations": [],
    });
    let error = judge_key_sizes_observations(&observations, 3).unwrap_err();
    assert!(
        format!("{error:#}").contains("size evidence is not sign_output"),
        "unexpected error: {error:#}"
    );
}

#[test]
fn key_sizes_judge_rejects_size_completions() {
    let observations = serde_json::json!({
        "status": "populated",
        "key_operations": [
            {
                "category": "sign",
                "completed": 3,
                "object": 3,
                "inferred_family": {"status": "inferred", "value": "rsa", "completions": 3},
                "inferred_size": {
                    "status": "inferred",
                    "detail": {"kind": "rsa", "size_class": 2048, "modulus_bytes": 256, "evidence": "sign_output"},
                    "completions": 2,
                },
            },
        ],
        "unknown_key_operations": [],
    });
    let error = judge_key_sizes_observations(&observations, 3).unwrap_err();
    assert!(
        format!("{error:#}").contains("size completions disagree"),
        "unexpected error: {error:#}"
    );
}

#[test]
fn key_sizes_off_judge_rejects_family_status() {
    let observations = serde_json::json!({
        "status": "populated",
        "key_operations": [
            {
                "category": "sign",
                "completed": 3,
                "object": 3,
                "inferred_family": {"status": "unknown", "value": null, "completions": 0},
                "inferred_size": {"status": "unknown", "detail": null, "completions": 0},
            },
        ],
        "unknown_key_operations": [],
    });
    let error = judge_key_sizes_off_observations(&observations, 3).unwrap_err();
    assert!(
        format!("{error:#}").contains("family status"),
        "unexpected error: {error:#}"
    );
}

#[test]
fn key_sizes_off_judge_rejects_family_value() {
    let observations = serde_json::json!({
        "status": "populated",
        "key_operations": [
            {
                "category": "sign",
                "completed": 3,
                "object": 3,
                "inferred_family": {"status": "inferred", "value": "ec", "completions": 3},
                "inferred_size": {"status": "unknown", "detail": null, "completions": 0},
            },
        ],
        "unknown_key_operations": [],
    });
    let error = judge_key_sizes_off_observations(&observations, 3).unwrap_err();
    assert!(
        format!("{error:#}").contains("family value is not rsa"),
        "unexpected error: {error:#}"
    );
}

#[test]
fn key_sizes_off_judge_rejects_family_completions() {
    let observations = serde_json::json!({
        "status": "populated",
        "key_operations": [
            {
                "category": "sign",
                "completed": 3,
                "object": 3,
                "inferred_family": {"status": "inferred", "value": "rsa", "completions": 2},
                "inferred_size": {"status": "unknown", "detail": null, "completions": 0},
            },
        ],
        "unknown_key_operations": [],
    });
    let error = judge_key_sizes_off_observations(&observations, 3).unwrap_err();
    assert!(
        format!("{error:#}").contains("family completions disagree"),
        "unexpected error: {error:#}"
    );
}

#[test]
fn key_sizes_off_judge_rejects_nonzero_size_completions() {
    let observations = serde_json::json!({
        "status": "populated",
        "key_operations": [
            {
                "category": "sign",
                "completed": 3,
                "object": 3,
                "inferred_family": {"status": "inferred", "value": "rsa", "completions": 3},
                "inferred_size": {"status": "unknown", "detail": null, "completions": 1},
            },
        ],
        "unknown_key_operations": [],
    });
    let error = judge_key_sizes_off_observations(&observations, 3).unwrap_err();
    assert!(
        format!("{error:#}").contains("size completions are not 0"),
        "unexpected error: {error:#}"
    );
}

/// Single-threaded RSA-2048 signs through real journal BPF to an
/// inferred size in the JSON report: `inventory --pid --capture
/// native --key-operations --key-sizes --manifest` over 1 thread x
/// 3 `mt_sign` signs lands the signs in a key row with
/// `inferred_size` RSA-2048 from `sign_output` evidence. No
/// hand-built wire records anywhere on the path: lengths arrive in
/// real END records from the length pair. Needs an observer binary
/// via `P11SCOPE_E2E_OBSERVER` or a `p11scope` sibling of this test
/// binary. Prints KEYSIZE lines. Root BPF lane, serial, about a
/// minute.
#[test]
#[ignore = "privileged: live RSA-2048 signs through real journal BPF report an inferred size"]
fn privileged_inventory_pid_key_sizes_live_sign_reports_size() -> Result<()> {
    let module = softhsm_path()?;
    let observer = observer_binary()?;
    let workload = E2eWorkload::build_with(&module, &mt_sign_source(), "mt_sign", "keysize")?;
    let outcome = key_sizes_inner(&workload, &module, &observer, true);
    keep_workload_on_failure(workload, outcome, "KEYSIZE")
}

/// Twin without `--key-sizes`: the identical run reports the same
/// sign rows with no sizes (unknown status, null detail, zero
/// completions) while families still infer RSA. Prints KEYSIZE_OFF
/// lines. Root BPF lane, serial, about a minute.
#[test]
#[ignore = "privileged: live RSA-2048 signs without --key-sizes report no size"]
fn privileged_inventory_pid_key_sizes_off_live_sign_reports_no_size() -> Result<()> {
    let module = softhsm_path()?;
    let observer = observer_binary()?;
    let workload = E2eWorkload::build_with(&module, &mt_sign_source(), "mt_sign", "keysize")?;
    let outcome = key_sizes_inner(&workload, &module, &observer, false);
    keep_workload_on_failure(workload, outcome, "KEYSIZE_OFF")
}
