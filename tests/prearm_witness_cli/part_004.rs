
/// Whether the profile carries the learned first-use gap as a
/// structured skip row for the exact subject and reason: only an
/// `evidence.skipped[]` entry with render's `SkippedOut` name/reason
/// proves the gap — the same phrases anywhere else in the document
/// (a note, a path, another row's text) prove nothing.
fn has_first_use_gap_record(profile: &serde_json::Value) -> bool {
    // Keep beside render::LEARNED_SKIP_SUBJECT / LEARNED_FIRST_RUN_REASON.
    const SUBJECT: &str = "learned provider file";
    const REASON: &str =
        "a provider file was learned after its first use; its earlier calls were not observed";
    profile["evidence"]["skipped"]
        .as_array()
        .is_some_and(|skipped| {
            skipped.iter().any(|skip| {
                skip["name"].as_str() == Some(SUBJECT) && skip["reason"].as_str() == Some(REASON)
            })
        })
}

/// Negative controls for the gap record above: only the structured
/// skip row counts.
#[test]
fn first_use_gap_record_requires_the_structured_skip() {
    let row = serde_json::json!({
        "name": "learned provider file",
        "reason": "a provider file was learned after its first use; its earlier calls were not observed",
    });
    assert!(has_first_use_gap_record(
        &serde_json::json!({"evidence": {"skipped": [row]}})
    ));
    // The same phrases outside any skip row.
    assert!(!has_first_use_gap_record(&serde_json::json!({
        "evidence": {
            "skipped": [],
            "note": "learned provider file x learned after its first use",
        }
    })));
    // The right subject with the wrong reason.
    assert!(!has_first_use_gap_record(&serde_json::json!({
        "evidence": {"skipped": [{
            "name": "learned provider file",
            "reason": "file-learning events were lost; some provider files may not have been learned",
        }]}
    })));
    // No evidence section at all.
    assert!(!has_first_use_gap_record(&serde_json::json!({})));
}
