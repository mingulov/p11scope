
#[test]
fn info_schema_v8_pins_task7_section_contract() {
    let mut join = InfoJoin::new();
    ingest_token(&mut join, 0, 0);
    let full = full_mech_lp64();
    let record = decode_info_record(&record_bytes(
        INFO_KIND_MECHANISM,
        INFO_LAYOUT_LP64,
        &full,
        0,
        1082,
        100,
    ))
    .expect("mechanism record decodes");
    join.ingest(
        &record,
        ModuleId(0),
        Some(CallerId(0)),
        Some(RegistryInstanceId::from_raw(9)),
    );
    join.note_aliased_endpoint();
    join.note_return_deferred();
    let provider = decode_info_record(&provider_record()).expect("provider record decodes");
    join.ingest(&provider, ModuleId(0), Some(CallerId(0)), None);
    let (providers, observations) = join.finish();
    let section = provider_observations_json(&observations);
    assert_eq!(section["version"], 8);
    let mut keys: Vec<&str> = section
        .as_object()
        .expect("section object")
        .keys()
        .map(String::as_str)
        .collect();
    keys.sort_unstable();
    assert_eq!(keys, vec!["gaps", "mechanisms", "tokens", "version"]);
    let token = &section["tokens"][0];
    let mut token_keys: Vec<&str> = token
        .as_object()
        .expect("token object")
        .keys()
        .map(String::as_str)
        .collect();
    token_keys.sort_unstable();
    assert_eq!(
        token_keys,
        vec![
            "caller",
            "changes",
            "completions",
            "firmware_major",
            "firmware_minor",
            "flags",
            "hardware_major",
            "hardware_minor",
            "manufacturer",
            "model",
            "module",
            "pin_max_len",
            "pin_min_len",
            "slot",
        ]
    );
    assert_eq!(token["module"], "m0");
    assert_eq!(token["caller"], "c0");
    assert!(token["slot"].is_u64());
    assert!(token["flags"].is_u64());
    let mechanism = &section["mechanisms"][0];
    assert_eq!(mechanism["instance"], "i9");
    assert!(mechanism["min_key_size"].is_u64());
    assert!(mechanism["max_key_size"].is_u64());
    let mut mechanism_keys: Vec<&str> = mechanism
        .as_object()
        .expect("mechanism object")
        .keys()
        .map(String::as_str)
        .collect();
    mechanism_keys.sort_unstable();
    assert_eq!(
        mechanism_keys,
        vec![
            "caller",
            "changes",
            "completions",
            "flags",
            "instance",
            "max_key_size",
            "mechanism",
            "min_key_size",
            "module",
            "slot",
        ]
    );
    let info = provider_info_json(&providers[&ModuleId(0)]);
    let mut info_keys: Vec<&str> = info
        .as_object()
        .expect("provider info object")
        .keys()
        .map(String::as_str)
        .collect();
    info_keys.sort_unstable();
    assert_eq!(
        info_keys,
        vec![
            "cryptoki_major",
            "cryptoki_minor",
            "description",
            "flags",
            "library_major",
            "library_minor",
            "manufacturer",
        ]
    );
    // The exact key sets above pin the producer output itself: a
    // `serial` (or label/session/memory/clock) key injected into
    // any Task 7 renderer fails this test, not just the schema or
    // golden twins.
    fn walk_keys(value: &serde_json::Value, found: &mut Vec<String>) {
        match value {
            serde_json::Value::Object(map) => {
                for (key, child) in map {
                    found.push(key.clone());
                    walk_keys(child, found);
                }
            }
            serde_json::Value::Array(items) => {
                for child in items {
                    walk_keys(child, found);
                }
            }
            _ => {}
        }
    }
    let mut found = Vec::new();
    walk_keys(&section, &mut found);
    walk_keys(&info, &mut found);
    for key in &found {
        let lowered = key.to_lowercase();
        for forbidden in [
            "serial",
            "label",
            "utctime",
            "sessioncount",
            "session_count",
            "memory",
            "password",
        ] {
            assert!(
                !lowered.contains(forbidden),
                "excluded key {key:?} in producer output"
            );
        }
        if lowered.contains("pin") {
            assert!(
                ["pin_min_len", "pin_max_len"].contains(&lowered.as_str()),
                "unexpected pin key {key:?} in producer output"
            );
        }
    }
    let gaps = section["gaps"].as_array().expect("gaps array");
    let reasons: Vec<&str> = gaps
        .iter()
        .map(|gap| gap["reason"].as_str().expect("gap reason"))
        .collect();
    assert_eq!(
        reasons,
        vec!["info_aliased_endpoint", "info_return_deferred"]
    );
}

#[test]
fn info_join_refuses_token_rows_past_the_run_wide_cap() {
    // Spec §17.5: tokens are bounded run-wide; overflow refuses
    // new rows with a named counted gap while re-polls of kept
    // rows still complete.
    assert_eq!(INFO_MAX_TOKEN_ROWS, 4096);
    let mut join = InfoJoin::new();
    for slot in 0..INFO_MAX_TOKEN_ROWS as u64 {
        ingest_token(&mut join, slot, 0);
    }
    ingest_token(&mut join, INFO_MAX_TOKEN_ROWS as u64, 0);
    ingest_token(&mut join, 0, 0);
    let (_, observations) = join.finish();
    assert_eq!(observations.tokens.len(), INFO_MAX_TOKEN_ROWS);
    assert_eq!(observations.gaps.tokens_refused, 1);
    let row = observations
        .tokens
        .iter()
        .find(|row| row.slot == 0)
        .expect("slot 0 stands");
    assert_eq!(row.completions, 2);
}

#[test]
fn info_join_refuses_mechanism_rows_past_the_run_wide_cap() {
    // Spec §17.5: mechanisms are bounded run-wide beside the
    // 128-per-slot cap; overflow refuses new rows with a named
    // counted gap while re-polls of kept rows still complete.
    assert_eq!(INFO_MAX_MECHANISM_ROWS, 32768);
    let mut join = InfoJoin::new();
    let full = full_mech_lp64();
    let mut rows = 0u64;
    for slot in 0..256u64 {
        for mechanism in 0..128u64 {
            let record = decode_info_record(&record_bytes(
                INFO_KIND_MECHANISM,
                INFO_LAYOUT_LP64,
                &full,
                slot,
                mechanism,
                100,
            ))
            .expect("mechanism record decodes");
            join.ingest(&record, ModuleId(0), Some(CallerId(0)), None);
            rows += 1;
        }
    }
    assert_eq!(rows, INFO_MAX_MECHANISM_ROWS as u64);
    let record = decode_info_record(&record_bytes(
        INFO_KIND_MECHANISM,
        INFO_LAYOUT_LP64,
        &full,
        256,
        0,
        100,
    ))
    .expect("mechanism record decodes");
    join.ingest(&record, ModuleId(0), Some(CallerId(0)), None);
    let record = decode_info_record(&record_bytes(
        INFO_KIND_MECHANISM,
        INFO_LAYOUT_LP64,
        &full,
        0,
        7,
        100,
    ))
    .expect("mechanism record decodes");
    join.ingest(&record, ModuleId(0), Some(CallerId(0)), None);
    let (_, observations) = join.finish();
    assert_eq!(observations.mechanisms.len(), INFO_MAX_MECHANISM_ROWS);
    assert_eq!(observations.gaps.mechanisms_refused, 1);
    assert_eq!(observations.gaps.mechanism_refused, 0);
    let row = observations
        .mechanisms
        .iter()
        .find(|row| row.slot == 0 && row.mechanism == 7)
        .expect("reporter 7 stands");
    assert_eq!(row.completions, 2);
}

#[test]
fn info_join_folds_departed_caller_rows_with_counts() {
    // Spec §17.5: folding a departed caller retires its rows and
    // counts them; live callers stand untouched.
    let mut join = InfoJoin::new();
    ingest_token(&mut join, 0, 0);
    ingest_token(&mut join, 0, 1);
    ingest_token(&mut join, 1, 1);
    let full = full_mech_lp64();
    for (caller, slot) in [(0u32, 0u64), (1, 0), (1, 1)] {
        let record = decode_info_record(&record_bytes(
            INFO_KIND_MECHANISM,
            INFO_LAYOUT_LP64,
            &full,
            slot,
            1082,
            100 + u64::from(caller),
        ))
        .expect("mechanism record decodes");
        join.ingest(&record, ModuleId(0), Some(CallerId(caller)), None);
    }
    join.enqueue_fold(CallerId(9));
    join.enqueue_fold(CallerId(1));
    while join.fold_step(INFO_FOLD_ROWS_PER_CALL) {}
    let (_, observations) = join.finish();
    assert_eq!(observations.tokens.len(), 1);
    assert_eq!(observations.tokens[0].caller, CallerId(0));
    assert_eq!(observations.mechanisms.len(), 1);
    assert_eq!(observations.mechanisms[0].caller, CallerId(0));
    assert_eq!(observations.gaps.tokens_departed, 2);
    assert_eq!(observations.gaps.mechanisms_departed, 2);
}

#[test]
fn fold_departed_caller_touches_only_its_own_rows() {
    // Scale fixture: a large unrelated live population (1000
    // token + 1000 mechanism rows) plus 2+2 rows for the
    // departing caller. The fold must touch the departing
    // slice, never scan the whole table.
    let mut join = InfoJoin::new();
    let full = full_mech_lp64();
    for slot in 0..1000u64 {
        ingest_token(&mut join, slot, 0);
        let record = decode_info_record(&record_bytes(
            INFO_KIND_MECHANISM,
            INFO_LAYOUT_LP64,
            &full,
            slot,
            0x1082,
            100,
        ))
        .expect("mechanism record decodes");
        join.ingest(&record, ModuleId(0), Some(CallerId(0)), None);
    }
    ingest_token(&mut join, 0, 9);
    ingest_token(&mut join, 1, 9);
    for mechanism in [0x1082u64, 0x1083] {
        let record = decode_info_record(&record_bytes(
            INFO_KIND_MECHANISM,
            INFO_LAYOUT_LP64,
            &full,
            0,
            mechanism,
            109,
        ))
        .expect("mechanism record decodes");
        join.ingest(&record, ModuleId(0), Some(CallerId(9)), None);
    }
    assert_eq!(join.tokens.len(), 1002);
    assert_eq!(join.mechanisms.len(), 1002);
    let visits_before = join.fold_visits;
    join.enqueue_fold(CallerId(9));
    assert!(
        !join.fold_step(INFO_FOLD_ROWS_PER_CALL),
        "four rows fold in one bounded step"
    );
    let visits = join.fold_visits - visits_before;
    assert!(
        visits <= 16,
        "fold touches the departing slice, not the table: {visits}"
    );
    assert_eq!(join.tokens.len(), 1000);
    assert_eq!(join.mechanisms.len(), 1000);
    let (_, observations) = join.finish();
    assert_eq!(observations.gaps.tokens_departed, 2);
    assert_eq!(observations.gaps.mechanisms_departed, 2);
}

/// Keymeta Task 7 departed fold (spec §17.5, INV-2): one caller
/// can own hundreds of rows, and each fold call retires only a
/// bounded slice of them through the resumable cursor — never
/// the caller's whole table in one synchronous pass. Steps
/// complete over subsequent calls with exact departed counts.
#[test]
fn fold_many_row_caller_retires_a_bounded_slice_per_call() {
    let mut join = InfoJoin::new();
    let full = full_mech_lp64();
    for slot in 0..500u64 {
        ingest_token(&mut join, slot, 9);
        let record = decode_info_record(&record_bytes(
            INFO_KIND_MECHANISM,
            INFO_LAYOUT_LP64,
            &full,
            slot,
            0x1082,
            100 + slot,
        ))
        .expect("mechanism record decodes");
        join.ingest(&record, ModuleId(0), Some(CallerId(9)), None);
    }
    assert_eq!(join.tokens.len(), 500);
    assert_eq!(join.mechanisms.len(), 500);
    join.enqueue_fold(CallerId(9));
    join.enqueue_fold(CallerId(9));
    let mut steps = 0u32;
    let mut visits_before = join.fold_visits;
    while join.fold_step(INFO_FOLD_ROWS_PER_CALL) {
        steps += 1;
        let visits = join.fold_visits - visits_before;
        assert!(
            visits <= INFO_FOLD_ROWS_PER_CALL as u64,
            "step {steps} retires a bounded slice: {visits}"
        );
        visits_before = join.fold_visits;
        assert!(steps <= 20, "1000 rows fold in bounded steps");
    }
    let visits = join.fold_visits - visits_before;
    assert!(
        visits <= INFO_FOLD_ROWS_PER_CALL as u64,
        "the final step stays bounded: {visits}"
    );
    assert_eq!(
        join.fold_visits, 1000,
        "every row retires exactly once across the steps"
    );
    assert_eq!(join.tokens.len(), 0);
    assert_eq!(join.mechanisms.len(), 0);
    let (_, observations) = join.finish();
    assert_eq!(observations.gaps.tokens_departed, 500);
    assert_eq!(observations.gaps.mechanisms_departed, 500);
}

/// Keymeta Task 7 departed fold (spec §17.5): a 65-row caller
/// retires 64 rows in one bounded slice, and the unfolded
/// remainder must not read as live — the queued departure is
/// visible to the snapshot before the fold completes, so a stop
/// right after the slice cannot publish a departed row.
#[test]
fn fold_step_over_65_rows_hides_the_unfolded_remainder_from_snapshots() {
    let mut join = InfoJoin::new();
    for slot in 0..65u64 {
        ingest_token(&mut join, slot, 9);
    }
    join.enqueue_fold(CallerId(9));
    assert!(
        join.fold_step(INFO_FOLD_ROWS_PER_CALL),
        "one row still pends after the first 64-row slice"
    );
    let (_, observations) = join.snapshot();
    assert_eq!(
        observations.gaps.tokens_departed, 64,
        "the first slice retires 64 rows"
    );
    assert!(
        observations.tokens.is_empty(),
        "the unfolded remainder of a queued caller reads departed, never live: {:?}",
        observations
            .tokens
            .iter()
            .map(|row| (row.caller, row.slot))
            .collect::<Vec<_>>()
    );
}

/// Keymeta Task 7 departed fold (spec §17.5, INV-2): empty
/// callers still cost probe work — one fold step over 4096
/// queued callers with no rows must retire a bounded prefix,
/// never drain the whole queue for zero visits.
#[test]
fn fold_step_charges_empty_caller_probes() {
    let mut join = InfoJoin::new();
    for caller in 0..4096u32 {
        join.enqueue_fold(CallerId(caller));
    }
    let visits_before = join.fold_visits;
    assert!(
        join.fold_step(INFO_FOLD_ROWS_PER_CALL),
        "one step retires a bounded prefix of the empty-caller queue"
    );
    assert_eq!(
        join.fold_visits - visits_before,
        0,
        "no rows retire from empty callers"
    );
    assert_eq!(
        join.fold_queue.len(),
        4096 - 32,
        "each empty caller costs its two phase probes against the 64-credit slice"
    );
}

/// Keymeta Task 7 departed fold (spec §17.5, INV-2): the Finish
/// disclosure over queued-but-unfolded callers reads maintained
/// counts, never table scans — 4096 empty pending callers disclose
/// with zero unfolded rows, and live rows keep their counts even
/// when the tables disagree (a pending scan would read zero).
#[test]
fn finish_disclosure_spends_no_probes_over_empty_callers() {
    let mut join = InfoJoin::new();
    for caller in 0..4096u32 {
        join.enqueue_fold(CallerId(caller));
    }
    assert_eq!(
        join.fold_deferred(),
        (4096, 0),
        "the pending count discloses with zero unfolded rows"
    );
    let mut join = InfoJoin::new();
    for slot in 0..3u64 {
        ingest_token(&mut join, slot, 7);
    }
    ingest_token(&mut join, 0, 9);
    join.enqueue_fold(CallerId(7));
    join.enqueue_fold(CallerId(9));
    assert_eq!(
        join.fold_deferred(),
        (2, 4),
        "three plus one rows pend before the tables disagree"
    );
    join.tokens.clear();
    join.mechanisms.clear();
    assert_eq!(
        join.fold_deferred(),
        (2, 4),
        "the disclosure reads maintained counts, never table scans"
    );
}

/// Keymeta Task 7 departed fold (spec §17.5): the maintained
/// disclosure counts stay exact across ingest, repeats,
/// queueing and partial folds — repeats add no rows, a bounded
/// slice decrements the pending total, rows that land for a
/// queued caller count while queued, and draining the queue
/// clears both counts with no per-caller residue.
#[test]
fn finish_disclosure_counts_stay_exact_across_folds() {
    let mut join = InfoJoin::new();
    // Caller 7: three token rows; a repeat adds no row.
    for slot in 0..3u64 {
        ingest_token(&mut join, slot, 7);
    }
    ingest_token(&mut join, 0, 7);
    // Caller 9: one token row and two mechanism rows.
    ingest_token(&mut join, 0, 9);
    let full = full_mech_lp64();
    for mechanism in [0x1082u64, 0x1083] {
        let record = decode_info_record(&record_bytes(
            INFO_KIND_MECHANISM,
            INFO_LAYOUT_LP64,
            &full,
            0,
            mechanism,
            109,
        ))
        .expect("mechanism record decodes");
        join.ingest(&record, ModuleId(0), Some(CallerId(9)), None);
    }
    assert_eq!(join.fold_deferred(), (0, 0), "nothing pends yet");
    join.enqueue_fold(CallerId(7));
    join.enqueue_fold(CallerId(9));
    assert_eq!(
        join.fold_deferred(),
        (2, 6),
        "three token rows plus one token and two mechanism rows"
    );
    // A bounded slice retires two of caller 7's token rows.
    assert!(
        join.fold_step(2),
        "four rows still pend after the first slice"
    );
    assert_eq!(join.fold_deferred(), (2, 4));
    // Rows that land for a queued caller count while queued.
    ingest_token(&mut join, 9, 7);
    assert_eq!(join.fold_deferred(), (2, 5));
    // Draining the queue clears both counts.
    while join.fold_step(INFO_FOLD_ROWS_PER_CALL) {}
    assert_eq!(join.fold_deferred(), (0, 0));
    assert!(
        join.caller_rows.is_empty(),
        "no per-caller count survives its fold: {:?}",
        join.caller_rows
    );
}

#[test]
fn info_gaps_render_new_reasons_in_fixed_order() {
    let observations = ProviderObservations {
        tokens: Vec::new(),
        mechanisms: Vec::new(),
        gaps: ProviderGaps {
            aliased: 1,
            return_deferred: 2,
            return_refused_hazard: 9,
            caller_unavailable: 3,
            mechanism_refused: 4,
            tokens_refused: 5,
            mechanisms_refused: 6,
            tokens_departed: 7,
            mechanisms_departed: 8,
            fact_unavailable: 10,
        },
    };
    let section = provider_observations_json(&observations);
    let gaps = section["gaps"].as_array().expect("gaps array");
    let reasons: Vec<&str> = gaps
        .iter()
        .map(|gap| gap["reason"].as_str().expect("gap reason"))
        .collect();
    assert_eq!(
        reasons,
        vec![
            "info_aliased_endpoint",
            "info_return_deferred",
            "info_return_refused_hazard",
            "info_caller_unavailable",
            "mechanism_info_refused",
            "info_token_rows_refused",
            "info_mechanism_rows_refused",
            "info_token_departed_folded",
            "info_mechanism_departed_folded",
            "info_fact_unavailable",
        ]
    );
    let counts: Vec<u64> = gaps
        .iter()
        .map(|gap| gap["count"].as_u64().expect("gap count"))
        .collect();
    assert_eq!(counts, vec![1, 2, 9, 3, 4, 5, 6, 7, 8, 10]);
}

/// Every reason the code can emit appears in the schema prose
/// list (`docs/schema/inventory-v1.md` `gaps[]` bullet): a
/// reason added to the code without its prose line fails here,
/// naming the missing reason. Scoped to the bullet itself, so
/// a stray mention elsewhere in the document does not satisfy
/// the check.
#[test]
fn info_gap_reasons_all_appear_in_schema_prose() {
    const PROSE: &str = include_str!("../../../../docs/schema/inventory-v1.md");
    const BULLET: &str = "- `gaps[]` (`{reason, count}`, fixed reason order, nonzero rows";
    let start = PROSE.find(BULLET).expect("the gaps[] prose bullet exists");
    let rest = &PROSE[start..];
    let end = rest[1..]
        .find("\n- ")
        .map(|index| index + 1)
        .unwrap_or(rest.len());
    let list = &rest[..end];
    let missing: Vec<&str> = ProviderGaps::REASONS
        .iter()
        .filter(|reason| !list.contains(*reason))
        .copied()
        .collect();
    assert!(
        missing.is_empty(),
        "gap reasons missing from the schema prose gaps[] list: {missing:?}"
    );
}

/// The code's reason order matches the frozen v8 schema enum
/// exactly: names and order, no drift either way.
#[test]
fn info_gap_reasons_match_schema_enum() {
    const SCHEMA: &str =
        include_str!("../../../../docs/schema/inventory-v1-object-observations-v8.schema.json");
    let schema: serde_json::Value = serde_json::from_str(SCHEMA).expect("the v8 schema parses");
    let reasons: Vec<&str> = schema["$defs"]["gap_row"]["properties"]["reason"]["enum"]
        .as_array()
        .expect("the gap reason enum exists")
        .iter()
        .map(|reason| reason.as_str().expect("a reason string"))
        .collect();
    assert_eq!(reasons, ProviderGaps::REASONS);
}

/// `ordered()` covers every `ProviderGaps` field exactly once:
/// one record with a distinct nonzero count per field renders
/// to the exact (reason, count) vector, and `total()` agrees
/// with the rendered counts. The struct literal and the
/// destructure inside `ordered()` both fail to compile when a
/// field is added, so a new reason cannot silently bypass
/// either the renderers or the coverage total.
#[test]
fn info_gaps_ordered_covers_every_field_exactly() {
    let gaps = ProviderGaps {
        aliased: 1,
        return_deferred: 2,
        return_refused_hazard: 3,
        caller_unavailable: 4,
        mechanism_refused: 5,
        tokens_refused: 6,
        mechanisms_refused: 7,
        tokens_departed: 8,
        mechanisms_departed: 9,
        fact_unavailable: 10,
    };
    let pairs: Vec<(&str, u64)> = gaps.ordered().into_iter().collect();
    assert_eq!(
        pairs,
        vec![
            ("info_aliased_endpoint", 1),
            ("info_return_deferred", 2),
            ("info_return_refused_hazard", 3),
            ("info_caller_unavailable", 4),
            ("mechanism_info_refused", 5),
            ("info_token_rows_refused", 6),
            ("info_mechanism_rows_refused", 7),
            ("info_token_departed_folded", 8),
            ("info_mechanism_departed_folded", 9),
            ("info_fact_unavailable", 10),
        ]
    );
    let rendered: u64 = pairs.iter().map(|(_, count)| count).sum();
    assert_eq!(gaps.total(), rendered);
    assert_eq!(gaps.total(), 55);
}

/// Root-crate LP64 cross-check (spec §17.1 layer 3): the shared
/// read lists cover exactly the read fields of the cryptoki-sys
/// 0.5.0 bindgen types — every read field's
/// `size_of`/`offset_of` sits inside the ranges, and every
/// excluded §17.2 byte (label, serial, session counts, memory
/// sizes, utcTime) plus every struct pad sits outside them. A pin
/// bump that moves any field fails here. The ia32 literals are
/// pinned by the byte-exact round-trip buffers below.
#[test]
fn info_read_lists_match_cryptoki_sys_lp64() {
    use core::mem::{offset_of, size_of};
    use cryptoki_sys::{CK_INFO, CK_MECHANISM_INFO, CK_TOKEN_INFO, CK_ULONG, CK_VERSION};
    use p11scope_ebpf_common::LinuxLayout::Lp64;
    use p11scope_ebpf_common::inventory_info::{
        info_payload_len, info_read_ranges, info_span_size,
    };
    // This host is LP64: the bindgen word is 8 bytes.
    assert_eq!(size_of::<CK_ULONG>(), 8);
    assert_eq!(size_of::<CK_VERSION>(), 2);
    // (kind, bindgen span, read fields as (offset, width),
    // excluded fields as (offset, width)).
    type FieldCase<'a> = (u8, usize, &'a [(usize, usize)], &'a [(usize, usize)]);
    let cases: [FieldCase<'_>; 3] = [
        (
            INFO_KIND_PROVIDER,
            size_of::<CK_INFO>(),
            &[
                (
                    offset_of!(CK_INFO, cryptokiVersion),
                    size_of::<CK_VERSION>(),
                ),
                (offset_of!(CK_INFO, manufacturerID), 32),
                (offset_of!(CK_INFO, flags), size_of::<CK_ULONG>()),
                (offset_of!(CK_INFO, libraryDescription), 32),
                (offset_of!(CK_INFO, libraryVersion), size_of::<CK_VERSION>()),
            ],
            &[],
        ),
        (
            INFO_KIND_TOKEN,
            size_of::<CK_TOKEN_INFO>(),
            &[
                (offset_of!(CK_TOKEN_INFO, manufacturerID), 32),
                (offset_of!(CK_TOKEN_INFO, model), 16),
                (offset_of!(CK_TOKEN_INFO, flags), size_of::<CK_ULONG>()),
                (
                    offset_of!(CK_TOKEN_INFO, ulMaxPinLen),
                    size_of::<CK_ULONG>(),
                ),
                (
                    offset_of!(CK_TOKEN_INFO, ulMinPinLen),
                    size_of::<CK_ULONG>(),
                ),
                (
                    offset_of!(CK_TOKEN_INFO, hardwareVersion),
                    size_of::<CK_VERSION>(),
                ),
                (
                    offset_of!(CK_TOKEN_INFO, firmwareVersion),
                    size_of::<CK_VERSION>(),
                ),
            ],
            &[
                (offset_of!(CK_TOKEN_INFO, label), 32),
                (offset_of!(CK_TOKEN_INFO, serialNumber), 16),
                (
                    offset_of!(CK_TOKEN_INFO, ulMaxSessionCount),
                    size_of::<CK_ULONG>(),
                ),
                (
                    offset_of!(CK_TOKEN_INFO, ulSessionCount),
                    size_of::<CK_ULONG>(),
                ),
                (
                    offset_of!(CK_TOKEN_INFO, ulMaxRwSessionCount),
                    size_of::<CK_ULONG>(),
                ),
                (
                    offset_of!(CK_TOKEN_INFO, ulRwSessionCount),
                    size_of::<CK_ULONG>(),
                ),
                (
                    offset_of!(CK_TOKEN_INFO, ulTotalPublicMemory),
                    size_of::<CK_ULONG>(),
                ),
                (
                    offset_of!(CK_TOKEN_INFO, ulFreePublicMemory),
                    size_of::<CK_ULONG>(),
                ),
                (
                    offset_of!(CK_TOKEN_INFO, ulTotalPrivateMemory),
                    size_of::<CK_ULONG>(),
                ),
                (
                    offset_of!(CK_TOKEN_INFO, ulFreePrivateMemory),
                    size_of::<CK_ULONG>(),
                ),
                (offset_of!(CK_TOKEN_INFO, utcTime), 16),
            ],
        ),
        (
            INFO_KIND_MECHANISM,
            size_of::<CK_MECHANISM_INFO>(),
            &[
                (
                    offset_of!(CK_MECHANISM_INFO, ulMinKeySize),
                    size_of::<CK_ULONG>(),
                ),
                (
                    offset_of!(CK_MECHANISM_INFO, ulMaxKeySize),
                    size_of::<CK_ULONG>(),
                ),
                (offset_of!(CK_MECHANISM_INFO, flags), size_of::<CK_ULONG>()),
            ],
            &[],
        ),
    ];
    for (kind, bindgen_span, read_fields, excluded) in cases {
        let span = usize::from(info_span_size(kind, Lp64).expect("span"));
        assert_eq!(span, bindgen_span, "kind {kind}: span is the bindgen size");
        let list = info_read_ranges(kind, Lp64).expect("ranges");
        let live = &list.ranges[..usize::from(list.count)];
        let mut covered = vec![false; span];
        let mut sum = 0usize;
        for (off, len) in live {
            let (off, len) = (usize::from(*off), usize::from(*len));
            for byte in &mut covered[off..off + len] {
                assert!(!*byte, "kind {kind}: ranges are disjoint");
                *byte = true;
            }
            sum += len;
        }
        assert_eq!(
            sum,
            usize::from(info_payload_len(kind, Lp64).expect("payload len")),
            "kind {kind}: bytes sum"
        );
        for (off, len) in read_fields {
            assert!(
                covered[*off..off + len].iter().all(|byte| *byte),
                "kind {kind}: read field [{off}..{}) covered",
                off + len
            );
        }
        for (off, len) in excluded {
            assert!(
                covered[*off..off + len].iter().all(|byte| !*byte),
                "kind {kind}: excluded field [{off}..{}) never read",
                off + len
            );
        }
        // No read byte is unaccounted: every covered byte belongs
        // to a read field.
        for (index, byte) in covered.iter().enumerate() {
            if *byte {
                assert!(
                    read_fields
                        .iter()
                        .any(|(off, len)| index >= *off && index < *off + *len),
                    "kind {kind}: byte {index} belongs to a read field"
                );
            }
        }
    }
}

fn full_mech_ilp32() -> [u8; 12] {
    let mut mech = [0u8; 12];
    mech[0..4].copy_from_slice(&128u32.to_le_bytes());
    mech[4..8].copy_from_slice(&256u32.to_le_bytes());
    mech[8..12].copy_from_slice(&3u32.to_le_bytes());
    mech
}
