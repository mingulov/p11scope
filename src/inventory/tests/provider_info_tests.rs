//! SPDX-License-Identifier: GPL-3.0-or-later
//! SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
//! split-from: src/inventory/provider_info.rs
//! INFO join regression tests: the unavailable-record gap contract
//! (KI-23) beside the moved nullable-pairs checks.

use super::test_helpers::*;
use super::*;

fn oo8_check_pair(name: &str, value: &serde_json::Value) {
    let dir =
        std::path::PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("tests/fixtures/nullable-pairs");
    let path = dir.join(format!("{name}.json"));
    let text = serde_json::to_string_pretty(value).expect("pair serializes") + "\n";
    if std::env::var("BLESS").is_ok() {
        std::fs::create_dir_all(&dir).expect("fixture dir");
        std::fs::write(&path, &text).expect("write fixture");
    } else {
        let committed =
            std::fs::read_to_string(&path).expect("committed fixture exists; BLESS=1 to create");
        assert_eq!(
            committed, text,
            "fixture drift for {name}; re-bless with BLESS=1"
        );
    }
}

#[test]
fn oo_v8_provider_none_pair() {
    let observations = ProviderObservations {
        tokens: vec![TokenRow {
            module: ModuleId(0),
            caller: CallerId(0),
            slot: 3,
            manufacturer: None,
            manufacturer_reason: Some("non_utf8_bytes"),
            model: None,
            model_reason: Some("non_utf8_bytes"),
            hardware_major: 2,
            hardware_minor: 40,
            firmware_major: 2,
            firmware_minor: 6,
            flags: 0,
            pin_min_len: 4,
            pin_max_len: 255,
            completions: 1,
            changes: 0,
            instance: None,
        }],
        mechanisms: vec![MechanismRow {
            module: ModuleId(0),
            caller: CallerId(0),
            slot: 3,
            mechanism: 0x1087,
            min_key_size: 16,
            max_key_size: 32,
            flags: 0,
            completions: 1,
            changes: 0,
            instance: None,
        }],
        gaps: ProviderGaps::default(),
    };
    let section = provider_observations_json(&observations);
    assert!(section["tokens"][0]["manufacturer"].is_null());
    assert!(section["tokens"][0].get("instance").is_none());
    oo8_check_pair("oo-v8-provider-none", &section);
}

#[test]
fn oo_v8_provider_some_pair() {
    let observations = ProviderObservations {
        tokens: vec![TokenRow {
            module: ModuleId(0),
            caller: CallerId(0),
            slot: 3,
            manufacturer: Some("SoftHSM".to_string()),
            manufacturer_reason: None,
            model: Some("SoftHSM v2".to_string()),
            model_reason: None,
            hardware_major: 2,
            hardware_minor: 40,
            firmware_major: 2,
            firmware_minor: 6,
            flags: 0,
            pin_min_len: 4,
            pin_max_len: 255,
            completions: 1,
            changes: 0,
            instance: Some(RegistryInstanceId::from_raw(8)),
        }],
        mechanisms: vec![MechanismRow {
            module: ModuleId(0),
            caller: CallerId(0),
            slot: 3,
            mechanism: 0x1087,
            min_key_size: 16,
            max_key_size: 32,
            flags: 0,
            completions: 1,
            changes: 0,
            instance: Some(RegistryInstanceId::from_raw(8)),
        }],
        gaps: ProviderGaps {
            aliased: 1,
            ..Default::default()
        },
    };
    let section = provider_observations_json(&observations);
    assert!(section["tokens"][0]["manufacturer"].is_string());
    oo8_check_pair("oo-v8-provider-some", &section);
}

// KI-23 regression at the join seam (review archive
// `evidence/extrev/tests/ki-21-23.patch`,
// `ki23_accepted_unavailable_info_is_accounted_for`): valid
// unavailable records publish no facts but count one gap each,
// separately from malformed or missing-caller rows. Total-based:
// the dedicated counter lands with the fix.
#[test]
fn info_unavailable_records_count_one_gap_each() {
    let cases = [
        provider_record(),
        token_record_ilp32(),
        record_bytes(
            INFO_KIND_MECHANISM,
            INFO_LAYOUT_LP64,
            &full_mech_lp64(),
            5,
            1082,
            11,
        ),
    ];
    let mut join = InfoJoin::new();
    for mut bytes in cases {
        bytes[51] = INFO_STATUS_UNAVAILABLE;
        bytes[56..].fill(0);
        let record = decode_info_record(&bytes).expect("valid unavailable INFO record");
        assert_eq!(record.status, INFO_STATUS_UNAVAILABLE);
        join.ingest(&record, ModuleId(0), Some(CallerId(0)), None);
    }
    let (providers, observations) = join.finish();
    assert!(providers.is_empty());
    assert!(observations.tokens.is_empty() && observations.mechanisms.is_empty());
    assert_eq!(observations.gaps.caller_unavailable, 0);
    assert_eq!(observations.gaps.fact_unavailable, 3);
    assert_eq!(
        observations.gaps.total(),
        3,
        "one gap per unavailable record"
    );
}

#[test]
fn info_unavailable_counts_without_caller_resolution() {
    // An unavailable row counts its fact gap however the caller
    // resolved: unbound (None) and zero-identity rows never read
    // as caller gaps.
    let mut join = InfoJoin::new();
    let full = full_token_lp64();
    let payload = payload_of(&full, &TOKEN_RANGES_LP64);
    let mut unbound = record_bytes(INFO_KIND_TOKEN, INFO_LAYOUT_LP64, &payload, 3, 0, 11);
    unbound[51] = INFO_STATUS_UNAVAILABLE;
    unbound[56..].fill(0);
    let record = decode_info_record(&unbound).expect("unavailable token decodes");
    join.ingest(&record, ModuleId(0), None, None);
    let mech = full_mech_lp64();
    let mut zero = record_bytes(INFO_KIND_MECHANISM, INFO_LAYOUT_LP64, &mech, 3, 1082, 0);
    zero[16..32].fill(0);
    zero[51] = INFO_STATUS_UNAVAILABLE;
    zero[56..].fill(0);
    let record = decode_info_record(&zero).expect("zero-identity unavailable decodes");
    join.ingest(&record, ModuleId(0), Some(CallerId(0)), None);
    let (providers, observations) = join.finish();
    assert!(providers.is_empty());
    assert!(observations.tokens.is_empty() && observations.mechanisms.is_empty());
    assert_eq!(observations.gaps.caller_unavailable, 0);
    assert_eq!(observations.gaps.fact_unavailable, 2);
    assert_eq!(observations.gaps.total(), 2);
}

#[test]
fn info_ok_records_leave_fact_unavailable_at_zero() {
    // Negative control: completed facts publish rows and never
    // touch the unavailable-fact gap.
    let mut join = InfoJoin::new();
    let provider = decode_info_record(&provider_record()).expect("provider decodes");
    join.ingest(&provider, ModuleId(0), Some(CallerId(0)), None);
    let full = full_token_lp64();
    let payload = payload_of(&full, &TOKEN_RANGES_LP64);
    let token = decode_info_record(&record_bytes(
        INFO_KIND_TOKEN,
        INFO_LAYOUT_LP64,
        &payload,
        3,
        0,
        11,
    ))
    .expect("token decodes");
    join.ingest(&token, ModuleId(0), Some(CallerId(0)), None);
    let mech = full_mech_lp64();
    let mechanism = decode_info_record(&record_bytes(
        INFO_KIND_MECHANISM,
        INFO_LAYOUT_LP64,
        &mech,
        3,
        1082,
        11,
    ))
    .expect("mechanism decodes");
    join.ingest(&mechanism, ModuleId(0), Some(CallerId(0)), None);
    let (providers, observations) = join.finish();
    assert_eq!(providers.len(), 1);
    assert_eq!(observations.tokens.len(), 1);
    assert_eq!(observations.mechanisms.len(), 1);
    assert_eq!(observations.gaps.fact_unavailable, 0);
}

#[test]
fn info_unavailable_only_join_renders_named_gap() {
    // An unavailable-only join is Task 7 content: the section
    // renders with the named gap row, never empty.
    let mut join = InfoJoin::new();
    for mut bytes in [provider_record(), token_record_ilp32()] {
        bytes[51] = INFO_STATUS_UNAVAILABLE;
        bytes[56..].fill(0);
        let record = decode_info_record(&bytes).expect("unavailable decodes");
        join.ingest(&record, ModuleId(0), Some(CallerId(0)), None);
    }
    let (_, observations) = join.finish();
    assert!(!observations.is_empty());
    assert!(observations.tokens.is_empty() && observations.mechanisms.is_empty());
    let section = provider_observations_json(&observations);
    assert_eq!(
        section["gaps"],
        serde_json::json!([{"reason": "info_fact_unavailable", "count": 2}])
    );
}

#[test]
fn info_fact_unavailable_saturates_at_max() {
    // The gap counter saturates: one more unavailable record at
    // u64::MAX keeps MAX instead of wrapping or panicking.
    let mut join = InfoJoin::new();
    join.gaps.fact_unavailable = u64::MAX;
    let mut bytes = provider_record();
    bytes[51] = INFO_STATUS_UNAVAILABLE;
    bytes[56..].fill(0);
    let record = decode_info_record(&bytes).expect("unavailable decodes");
    join.ingest(&record, ModuleId(0), Some(CallerId(0)), None);
    let (_, observations) = join.finish();
    assert_eq!(observations.gaps.fact_unavailable, u64::MAX);
}
