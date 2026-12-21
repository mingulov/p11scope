
#[test]
fn info_wire_codes_are_frozen() {
    assert_eq!(INFO_RECORD_LEN, 176);
    assert_eq!(INFO_VERSION, 1);
    assert_eq!(INFO_KIND_PROVIDER, 1);
    assert_eq!(INFO_KIND_TOKEN, 2);
    assert_eq!(INFO_KIND_MECHANISM, 3);
    assert_eq!(INFO_LAYOUT_LP64, 1);
    assert_eq!(INFO_LAYOUT_ILP32, 2);
    assert_eq!(INFO_STATUS_OK, 0);
    assert_eq!(INFO_STATUS_UNAVAILABLE, 1);
    assert_eq!(INFO_MAX_MECHANISMS_PER_SLOT, 128);
    assert_eq!(PROVIDER_OBSERVATIONS_VERSION, 8);
}

#[test]
fn info_decode_accepts_provider_lp64_with_exact_fields() {
    let bytes = provider_record();
    let record = decode_info_record(&bytes).expect("provider record decodes");
    assert_eq!(record.endpoint, 7);
    assert_eq!(record.kind, INFO_KIND_PROVIDER);
    assert_eq!(record.layout, INFO_LAYOUT_LP64);
    assert_eq!(record.host_tgid, 4242);
    assert_eq!(record.task_cookie, 11);
    assert_eq!(record.exec_id, 9);
    let InfoValues::Provider(values) = parse_info_payload(&record) else {
        panic!("provider kind parses provider values");
    };
    assert_eq!((values.cryptoki_major, values.cryptoki_minor), (3, 1));
    assert_eq!(values.manufacturer, Ok("SoftHSM".to_string()));
    assert_eq!(values.flags, 0);
    assert_eq!(values.description, Ok("SoftHSM v2".to_string()));
    assert_eq!((values.library_major, values.library_minor), (2, 6));
}

#[test]
fn info_decode_accepts_provider_ia32_with_exact_fields() {
    let bytes = provider_record_ilp32();
    let record = decode_info_record(&bytes).expect("ia32 provider record decodes");
    assert_eq!(record.kind, INFO_KIND_PROVIDER);
    assert_eq!(record.layout, INFO_LAYOUT_ILP32);
    assert_eq!(record.payload_len, 72);
    let InfoValues::Provider(values) = parse_info_payload(&record) else {
        panic!("provider kind parses provider values");
    };
    assert_eq!((values.cryptoki_major, values.cryptoki_minor), (3, 1));
    assert_eq!(values.manufacturer, Ok("SoftHSM".to_string()));
    assert_eq!(values.flags, 0);
    assert_eq!(values.description, Ok("SoftHSM v2".to_string()));
    assert_eq!((values.library_major, values.library_minor), (2, 6));
}

#[test]
fn info_decode_accepts_token_ia32_with_exact_fields() {
    let bytes = token_record_ilp32();
    let record = decode_info_record(&bytes).expect("ia32 token record decodes");
    assert_eq!(record.kind, INFO_KIND_TOKEN);
    assert_eq!(record.layout, INFO_LAYOUT_ILP32);
    assert_eq!(record.slot, 3);
    let InfoValues::Token(values) = parse_info_payload(&record) else {
        panic!("token kind parses token values");
    };
    assert_eq!(values.manufacturer, Ok("TokenMfr".to_string()));
    assert_eq!(values.model, Ok("Model-X".to_string()));
    assert_eq!(values.flags, 0x06);
    assert_eq!(values.pin_min_len, 4);
    assert_eq!(values.pin_max_len, 255);
    assert_eq!((values.hardware_major, values.hardware_minor), (2, 6));
    assert_eq!((values.firmware_major, values.firmware_minor), (2, 7));
}

#[test]
fn info_decode_accepts_mechanism_on_both_layouts() {
    let full = full_mech_lp64();
    let record = decode_info_record(&record_bytes(
        INFO_KIND_MECHANISM,
        INFO_LAYOUT_LP64,
        &full,
        5,
        1082,
        11,
    ))
    .expect("LP64 mechanism record decodes");
    let InfoValues::Mechanism(values) = parse_info_payload(&record) else {
        panic!("mechanism kind parses mechanism values");
    };
    assert_eq!(values.min_key_size, 1024);
    assert_eq!(values.max_key_size, 4096);
    assert_eq!(values.flags, 1);

    let mut ia32 = [0u8; 12];
    ia32[0..4].copy_from_slice(&512u32.to_le_bytes());
    ia32[4..8].copy_from_slice(&1024u32.to_le_bytes());
    ia32[8..12].copy_from_slice(&3u32.to_le_bytes());
    let record = decode_info_record(&record_bytes(
        INFO_KIND_MECHANISM,
        INFO_LAYOUT_ILP32,
        &ia32,
        5,
        1082,
        11,
    ))
    .expect("ia32 mechanism record decodes");
    let InfoValues::Mechanism(values) = parse_info_payload(&record) else {
        panic!("ia32 mechanism kind parses mechanism values");
    };
    assert_eq!(values.min_key_size, 512);
    assert_eq!(values.max_key_size, 1024);
    assert_eq!(values.flags, 3);
}

#[test]
fn info_decode_refuses_malformed_records_with_named_reasons() {
    let good = provider_record();
    let mut cases: Vec<(&str, Vec<u8>, &str)> = Vec::new();
    cases.push(("short", good[..175].to_vec(), "bad_length"));
    let mut long = good.clone();
    long.push(0);
    cases.push(("long", long, "bad_length"));
    let mut version = good.clone();
    version[48..50].copy_from_slice(&2u16.to_le_bytes());
    cases.push(("version", version, "unknown_version"));
    let mut kind = good.clone();
    kind[4] = 4;
    kind[50] = 4;
    cases.push(("kind", kind, "unknown_kind"));
    let mut kind_zero = good.clone();
    kind_zero[4] = 0;
    kind_zero[50] = 0;
    cases.push(("kind-zero", kind_zero, "unknown_kind"));
    let mut layout = good.clone();
    layout[5] = 3;
    layout[52] = 3;
    cases.push(("layout", layout, "unknown_layout"));
    let mut mismatch = good.clone();
    mismatch[50] = INFO_KIND_TOKEN;
    cases.push(("kind-mismatch", mismatch, "kind_mismatch"));
    let mut layout_mismatch = good.clone();
    layout_mismatch[52] = INFO_LAYOUT_ILP32;
    cases.push(("layout-mismatch", layout_mismatch, "layout_mismatch"));
    let mut payload_len = good.clone();
    payload_len[53] = 75;
    cases.push(("payload-len", payload_len, "bad_payload_len"));
    let mut reserved = good.clone();
    reserved[6] = 1;
    cases.push(("header-reserved", reserved, "nonzero_reserved"));
    let mut reserved_high = good.clone();
    reserved_high[12] = 1;
    cases.push(("header-reserved-high", reserved_high, "nonzero_reserved"));
    let mut trailer_reserved = good.clone();
    trailer_reserved[55] = 1;
    cases.push(("trailer-reserved", trailer_reserved, "nonzero_reserved"));
    let mut status = good.clone();
    status[51] = 2;
    cases.push(("status", status, "unknown_status"));
    assert_eq!(cases.len(), 13);
    for (name, bytes, reason) in cases {
        assert_eq!(
            decode_info_record(&bytes),
            Err(reason),
            "case {name} refuses with {reason}"
        );
    }
}

#[test]
fn info_decode_refuses_nonzero_trailer_slack() {
    // Spec §17.4: trailer bytes past payload_len are zero; the
    // writer zero-fills the 120-byte payload window.
    let good = provider_record();
    // First slack byte (payload_len 76, slack starts at 56 + 76).
    let mut first = good.clone();
    first[56 + 76] = 1;
    assert_eq!(
        decode_info_record(&first),
        Err("nonzero_trailer_slack"),
        "nonzero first slack byte refuses"
    );
    // Last trailer byte.
    let mut last = good.clone();
    last[175] = 0xFF;
    assert_eq!(
        decode_info_record(&last),
        Err("nonzero_trailer_slack"),
        "nonzero last slack byte refuses"
    );
    // Short-payload kind (mechanism LP64, payload_len 24): slack
    // starts at 56 + 24.
    let mech = full_mech_lp64();
    let short = record_bytes(INFO_KIND_MECHANISM, INFO_LAYOUT_LP64, &mech, 5, 1082, 11);
    let mut slacked = short.clone();
    slacked[56 + 24] = 1;
    assert_eq!(
        decode_info_record(&slacked),
        Err("nonzero_trailer_slack"),
        "nonzero slack on a short payload refuses"
    );
    // Zero slack still decodes.
    decode_info_record(&good).expect("zero-slack record decodes");
}

#[test]
fn info_decode_refuses_nonzero_slot_for_provider_kind() {
    // Spec §17.4: slot is 0 for C_GetInfo records.
    let mut bytes = provider_record();
    bytes[32..40].copy_from_slice(&5u64.to_le_bytes());
    assert_eq!(
        decode_info_record(&bytes),
        Err("nonzero_slot"),
        "provider record with nonzero slot refuses"
    );
    // Token rows may carry a slot (healthy control).
    let full = full_token_lp64();
    let payload = payload_of(&full, &TOKEN_RANGES_LP64);
    let token = record_bytes(INFO_KIND_TOKEN, INFO_LAYOUT_LP64, &payload, 3, 0, 11);
    decode_info_record(&token).expect("token record with a slot decodes");
}

#[test]
fn info_decode_refuses_nonzero_mechanism_for_provider_and_token() {
    // Spec §17.4: mechanism is 0 for C_GetInfo and C_GetTokenInfo.
    let mut provider = provider_record();
    provider[40..48].copy_from_slice(&7u64.to_le_bytes());
    assert_eq!(
        decode_info_record(&provider),
        Err("nonzero_mechanism"),
        "provider record with nonzero mechanism refuses"
    );
    let full = full_token_lp64();
    let payload = payload_of(&full, &TOKEN_RANGES_LP64);
    let token = record_bytes(INFO_KIND_TOKEN, INFO_LAYOUT_LP64, &payload, 3, 7, 11);
    assert_eq!(
        decode_info_record(&token),
        Err("nonzero_mechanism"),
        "token record with nonzero mechanism refuses"
    );
    // Mechanism rows carry a mechanism id (healthy control).
    let mech = full_mech_lp64();
    let row = record_bytes(INFO_KIND_MECHANISM, INFO_LAYOUT_LP64, &mech, 5, 1082, 11);
    decode_info_record(&row).expect("mechanism record with an id decodes");
}

#[test]
fn info_trim_trims_padded_strings_and_refuses_non_utf8() {
    assert_eq!(trim_padded(b"SoftHSM   "), Ok("SoftHSM".to_string()));
    assert_eq!(trim_padded(b"A\0B      "), Ok("A".to_string()));
    assert_eq!(
        trim_padded(b"                                "),
        Ok(String::new())
    );
    assert_eq!(trim_padded(b"A B  "), Ok("A B".to_string()));
    assert_eq!(trim_padded(b"\xff\xfe      "), Err(INFO_STRING_NON_UTF8));
    assert_eq!(INFO_STRING_NON_UTF8, "non_utf8_bytes");
}

#[test]
fn info_payload_never_touches_excluded_ranges() {
    // Every excluded §17.2 byte and every struct pad holds 0xAA
    // above; exact parsed output proves the parser never reads
    // them (0xAA is non-UTF8, so any contact would refuse or
    // corrupt a field).
    let full = full_token_lp64();
    let payload = payload_of(&full, &TOKEN_RANGES_LP64);
    assert_eq!(payload.len(), 76);
    let record = decode_info_record(&record_bytes(
        INFO_KIND_TOKEN,
        INFO_LAYOUT_LP64,
        &payload,
        0,
        0,
        11,
    ))
    .expect("token record decodes");
    let InfoValues::Token(values) = parse_info_payload(&record) else {
        panic!("token kind parses token values");
    };
    assert_eq!(values.manufacturer, Ok("TokenMfr".to_string()));
    assert_eq!(values.model, Ok("Model-X".to_string()));
    assert_eq!(values.flags, 0x06);
    assert_eq!(values.pin_min_len, 4);
    assert_eq!(values.pin_max_len, 255);

    // Trailer slack past payload_len refuses: nonzero slack
    // is a writer bug, never silently ignored (spec §17.4).
    let mut slacked = provider_record();
    slacked[56 + 76..].fill(0xFF);
    assert_eq!(
        decode_info_record(&slacked),
        Err("nonzero_trailer_slack"),
        "0xFF trailer slack refuses"
    );
}

#[test]
fn info_token_pin_policy_publishes_exact() {
    let mut full = full_token_lp64();
    full[96..104].copy_from_slice(&0xA5A5u64.to_le_bytes());
    let payload = payload_of(&full, &TOKEN_RANGES_LP64);
    let record = decode_info_record(&record_bytes(
        INFO_KIND_TOKEN,
        INFO_LAYOUT_LP64,
        &payload,
        0,
        0,
        11,
    ))
    .expect("token record decodes");
    let InfoValues::Token(values) = parse_info_payload(&record) else {
        panic!("token kind parses token values");
    };
    assert_eq!(values.flags, 0xA5A5);
    assert_eq!(values.pin_min_len, 4);
    assert_eq!(values.pin_max_len, 255);
}

#[test]
fn info_token_pin_lens_match_cryptoki_sys_field_assignment() {
    // Oracle-connected twin: the PIN lengths are assigned by
    // cryptoki-sys field name (never by numeric offset), so a
    // parser min/max swap cannot hide behind a mirrored fixture
    // the way hand-placed bytes once did.
    use cryptoki_sys::CK_TOKEN_INFO;
    use std::mem::{offset_of, size_of};

    assert_eq!(offset_of!(CK_TOKEN_INFO, ulMaxPinLen), 136);
    assert_eq!(offset_of!(CK_TOKEN_INFO, ulMinPinLen), 144);
    let mut token: CK_TOKEN_INFO = unsafe { std::mem::zeroed() };
    token.ulMaxPinLen = 255;
    token.ulMinPinLen = 4;
    token.flags = 0x06;
    let raw = unsafe {
        std::slice::from_raw_parts(
            std::ptr::from_ref(&token).cast::<u8>(),
            size_of::<CK_TOKEN_INFO>(),
        )
    };
    let payload = payload_of(raw, &TOKEN_RANGES_LP64);
    assert_eq!(payload.len(), 76);
    let record = decode_info_record(&record_bytes(
        INFO_KIND_TOKEN,
        INFO_LAYOUT_LP64,
        &payload,
        0,
        0,
        11,
    ))
    .expect("token record decodes");
    let InfoValues::Token(values) = parse_info_payload(&record) else {
        panic!("token kind parses token values");
    };
    assert_eq!(values.pin_min_len, 4);
    assert_eq!(values.pin_max_len, 255);
    assert_eq!(values.flags, 0x06);
}

#[test]
fn info_lp64_struct_layout_matches_cryptoki_sys() {
    use cryptoki_sys::{CK_INFO, CK_MECHANISM_INFO, CK_TOKEN_INFO};
    use std::mem::{offset_of, size_of};

    assert_eq!(size_of::<CK_INFO>(), 88);
    assert_eq!(offset_of!(CK_INFO, cryptokiVersion), 0);
    assert_eq!(offset_of!(CK_INFO, manufacturerID), 2);
    assert_eq!(offset_of!(CK_INFO, flags), 40);
    assert_eq!(offset_of!(CK_INFO, libraryDescription), 48);
    assert_eq!(offset_of!(CK_INFO, libraryVersion), 80);

    assert_eq!(size_of::<CK_TOKEN_INFO>(), 208);
    assert_eq!(offset_of!(CK_TOKEN_INFO, label), 0);
    assert_eq!(offset_of!(CK_TOKEN_INFO, manufacturerID), 32);
    assert_eq!(offset_of!(CK_TOKEN_INFO, model), 64);
    assert_eq!(offset_of!(CK_TOKEN_INFO, serialNumber), 80);
    assert_eq!(offset_of!(CK_TOKEN_INFO, flags), 96);
    assert_eq!(offset_of!(CK_TOKEN_INFO, ulMaxPinLen), 136);
    assert_eq!(offset_of!(CK_TOKEN_INFO, ulMinPinLen), 144);
    assert_eq!(offset_of!(CK_TOKEN_INFO, hardwareVersion), 184);
    assert_eq!(offset_of!(CK_TOKEN_INFO, firmwareVersion), 186);
    assert_eq!(offset_of!(CK_TOKEN_INFO, utcTime), 188);

    assert_eq!(size_of::<CK_MECHANISM_INFO>(), 24);
    assert_eq!(offset_of!(CK_MECHANISM_INFO, ulMinKeySize), 0);
    assert_eq!(offset_of!(CK_MECHANISM_INFO, ulMaxKeySize), 8);
    assert_eq!(offset_of!(CK_MECHANISM_INFO, flags), 16);

    // The §17.1 spans the entry guard enforces.
    assert_eq!(
        CK_INFO_SPAN,
        [(INFO_LAYOUT_LP64, 88), (INFO_LAYOUT_ILP32, 76)]
    );
    assert_eq!(
        TOKEN_SPAN,
        [(INFO_LAYOUT_LP64, 208), (INFO_LAYOUT_ILP32, 160)]
    );
    assert_eq!(MECH_SPAN, [(INFO_LAYOUT_LP64, 24), (INFO_LAYOUT_ILP32, 12)]);
}

fn ingest_token(join: &mut InfoJoin, slot: u64, caller: u32) {
    let full = full_token_lp64();
    let payload = payload_of(&full, &TOKEN_RANGES_LP64);
    let record = decode_info_record(&record_bytes(
        INFO_KIND_TOKEN,
        INFO_LAYOUT_LP64,
        &payload,
        slot,
        0,
        100 + u64::from(caller),
    ))
    .expect("token record decodes");
    join.ingest(&record, ModuleId(0), Some(CallerId(caller)), None);
}

#[test]
fn info_join_repeats_bump_completions_and_changes() {
    let mut join = InfoJoin::new();
    ingest_token(&mut join, 0, 0);
    ingest_token(&mut join, 0, 0);
    let (_, observations) = join.finish();
    assert_eq!(observations.tokens.len(), 1);
    assert_eq!(observations.tokens[0].completions, 2);
    assert_eq!(observations.tokens[0].changes, 0);

    // Changed flags: completions and changes both bump, one row.
    let mut join = InfoJoin::new();
    ingest_token(&mut join, 0, 0);
    let mut full = full_token_lp64();
    full[96..104].copy_from_slice(&0x07u64.to_le_bytes());
    let payload = payload_of(&full, &TOKEN_RANGES_LP64);
    let record = decode_info_record(&record_bytes(
        INFO_KIND_TOKEN,
        INFO_LAYOUT_LP64,
        &payload,
        0,
        0,
        100,
    ))
    .expect("token record decodes");
    join.ingest(&record, ModuleId(0), Some(CallerId(0)), None);
    let (_, observations) = join.finish();
    assert_eq!(observations.tokens.len(), 1);
    assert_eq!(observations.tokens[0].completions, 2);
    assert_eq!(observations.tokens[0].changes, 1);
    assert_eq!(observations.tokens[0].flags, 0x07);

    // Swapped token: last-wins, single entry, changes bump.
    let mut full = full_token_lp64();
    full[64..80].copy_from_slice(&padded(b"Model-Y", 16));
    let payload = payload_of(&full, &TOKEN_RANGES_LP64);
    let record = decode_info_record(&record_bytes(
        INFO_KIND_TOKEN,
        INFO_LAYOUT_LP64,
        &payload,
        0,
        0,
        100,
    ))
    .expect("token record decodes");
    let mut join = InfoJoin::new();
    ingest_token(&mut join, 0, 0);
    join.ingest(&record, ModuleId(0), Some(CallerId(0)), None);
    let (_, observations) = join.finish();
    assert_eq!(observations.tokens.len(), 1);
    assert_eq!(observations.tokens[0].model.as_deref(), Some("Model-Y"));
    assert_eq!(observations.tokens[0].completions, 2);
    assert_eq!(observations.tokens[0].changes, 1);
}

#[test]
fn info_join_caps_mechanisms_at_128_per_slot() {
    let mut join = InfoJoin::new();
    for mechanism in 0..129u64 {
        let full = full_mech_lp64();
        let record = decode_info_record(&record_bytes(
            INFO_KIND_MECHANISM,
            INFO_LAYOUT_LP64,
            &full,
            0,
            mechanism,
            100,
        ))
        .expect("mechanism record decodes");
        join.ingest(&record, ModuleId(0), Some(CallerId(0)), None);
    }
    let (_, observations) = join.finish();
    assert_eq!(observations.mechanisms.len(), 128);
    assert_eq!(observations.gaps.mechanism_refused, 1);
    assert!(
        observations
            .mechanisms
            .iter()
            .all(|row| row.mechanism < 128),
        "first 128 reporters stand"
    );

    // Re-polling a capped reporter completes without consuming
    // new cap or refusing.
    let mut join = InfoJoin::new();
    for mechanism in 0..128u64 {
        let full = full_mech_lp64();
        let record = decode_info_record(&record_bytes(
            INFO_KIND_MECHANISM,
            INFO_LAYOUT_LP64,
            &full,
            0,
            mechanism,
            100,
        ))
        .expect("mechanism record decodes");
        join.ingest(&record, ModuleId(0), Some(CallerId(0)), None);
    }
    let full = full_mech_lp64();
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
    assert_eq!(observations.mechanisms.len(), 128);
    assert_eq!(observations.gaps.mechanism_refused, 0);
    let row = observations
        .mechanisms
        .iter()
        .find(|row| row.mechanism == 7)
        .expect("reporter 7 stands");
    assert_eq!(row.completions, 2);
}

#[test]
fn info_join_separates_slots_per_process() {
    let mut join = InfoJoin::new();
    ingest_token(&mut join, 0, 0);
    ingest_token(&mut join, 0, 1);
    ingest_token(&mut join, 1, 0);
    let (_, observations) = join.finish();
    assert_eq!(observations.tokens.len(), 3);
    let keys: Vec<(u32, u32, u64)> = observations
        .tokens
        .iter()
        .map(|row| (row.module.0, row.caller.0, row.slot))
        .collect();
    assert_eq!(keys, vec![(0, 0, 0), (0, 0, 1), (0, 1, 0)]);
}

#[test]
fn info_join_attaches_instance_only_when_proven() {
    let full = full_token_lp64();
    let payload = payload_of(&full, &TOKEN_RANGES_LP64);
    let record = decode_info_record(&record_bytes(
        INFO_KIND_TOKEN,
        INFO_LAYOUT_LP64,
        &payload,
        0,
        0,
        100,
    ))
    .expect("token record decodes");
    let mut join = InfoJoin::new();
    join.ingest(
        &record,
        ModuleId(0),
        Some(CallerId(0)),
        Some(RegistryInstanceId::from_raw(7)),
    );
    ingest_token(&mut join, 1, 0);
    let (_, observations) = join.finish();
    assert_eq!(
        observations.tokens[0].instance,
        Some(RegistryInstanceId::from_raw(7))
    );
    assert_eq!(observations.tokens[1].instance, None);
}

#[test]
fn info_join_repoll_without_instance_keeps_proved_instance() {
    // Attribution sticks once proved: re-polling the SAME row
    // without an instance never clears it (token and mechanism).
    let full = full_token_lp64();
    let payload = payload_of(&full, &TOKEN_RANGES_LP64);
    let record = decode_info_record(&record_bytes(
        INFO_KIND_TOKEN,
        INFO_LAYOUT_LP64,
        &payload,
        0,
        0,
        100,
    ))
    .expect("token record decodes");
    let mut join = InfoJoin::new();
    join.ingest(
        &record,
        ModuleId(0),
        Some(CallerId(0)),
        Some(RegistryInstanceId::from_raw(7)),
    );
    join.ingest(&record, ModuleId(0), Some(CallerId(0)), None);
    let mech = full_mech_lp64();
    let record = decode_info_record(&record_bytes(
        INFO_KIND_MECHANISM,
        INFO_LAYOUT_LP64,
        &mech,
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
    join.ingest(&record, ModuleId(0), Some(CallerId(0)), None);
    let (_, observations) = join.finish();
    assert_eq!(observations.tokens.len(), 1);
    assert_eq!(observations.tokens[0].completions, 2);
    assert_eq!(
        observations.tokens[0].instance,
        Some(RegistryInstanceId::from_raw(7))
    );
    assert_eq!(observations.mechanisms.len(), 1);
    assert_eq!(observations.mechanisms[0].completions, 2);
    assert_eq!(
        observations.mechanisms[0].instance,
        Some(RegistryInstanceId::from_raw(9))
    );
}

#[test]
fn info_join_zero_identity_refuses_rows_with_named_gap() {
    // Zero caller identity: provider_info still publishes, but
    // token/mechanism rows are refused (never keyed under a
    // shared zero caller).
    let mut join = InfoJoin::new();
    let provider = decode_info_record(&provider_record()).expect("provider record decodes");
    join.ingest(&provider, ModuleId(0), Some(CallerId(0)), None);
    let full = full_token_lp64();
    let payload = payload_of(&full, &TOKEN_RANGES_LP64);
    let mut zero = record_bytes(INFO_KIND_TOKEN, INFO_LAYOUT_LP64, &payload, 0, 0, 0);
    zero[24..32].copy_from_slice(&0u64.to_le_bytes());
    let token = decode_info_record(&zero).expect("zero-identity record decodes");
    join.ingest(&token, ModuleId(0), Some(CallerId(0)), None);
    let mech = full_mech_lp64();
    let mut zero_mech = record_bytes(INFO_KIND_MECHANISM, INFO_LAYOUT_LP64, &mech, 0, 1082, 0);
    zero_mech[24..32].copy_from_slice(&0u64.to_le_bytes());
    let mechanism = decode_info_record(&zero_mech).expect("zero-identity record decodes");
    join.ingest(&mechanism, ModuleId(0), Some(CallerId(0)), None);
    let (providers, observations) = join.finish();
    assert_eq!(providers.len(), 1);
    assert!(observations.tokens.is_empty());
    assert!(observations.mechanisms.is_empty());
    assert_eq!(observations.gaps.caller_unavailable, 2);
}

#[test]
fn info_join_unavailable_records_publish_nothing() {
    let mut bytes = provider_record();
    bytes[51] = INFO_STATUS_UNAVAILABLE;
    // Wire-valid unavailable bytes: the whole payload window is
    // zero (a populated prefix refuses at decode).
    let len = usize::from(bytes[53]);
    bytes[56..56 + len].fill(0);
    let record = decode_info_record(&bytes).expect("unavailable record decodes");
    assert_eq!(record.status, INFO_STATUS_UNAVAILABLE);
    let mut join = InfoJoin::new();
    join.ingest(&record, ModuleId(0), Some(CallerId(0)), None);
    let (providers, observations) = join.finish();
    assert!(providers.is_empty());
    assert!(observations.tokens.is_empty());
    assert!(observations.mechanisms.is_empty());
    assert_eq!(observations.gaps.fact_unavailable, 1);
    assert_eq!(observations.gaps.total(), 1);
}

#[test]
fn info_status_unavailable_refuses_nonzero_payload_prefix() {
    // Status 1 carries a zero payload over the whole 120-byte
    // window (the writer zeroes it): any nonzero byte inside the
    // declared prefix refuses, not just slack past it.
    let mut bytes = provider_record();
    bytes[51] = INFO_STATUS_UNAVAILABLE;
    assert_eq!(
        decode_info_record(&bytes),
        Err("nonzero_unavailable_payload"),
        "populated payload with status 1 refuses"
    );
    // Single-byte mutants inside the declared prefix of an
    // otherwise wire-valid unavailable record (first and last
    // prefix bytes).
    let mut valid = record_bytes(INFO_KIND_PROVIDER, INFO_LAYOUT_LP64, &[0u8; 76], 0, 0, 11);
    valid[51] = INFO_STATUS_UNAVAILABLE;
    decode_info_record(&valid).expect("zero-payload unavailable decodes");
    valid[56] = 1;
    assert_eq!(
        decode_info_record(&valid),
        Err("nonzero_unavailable_payload"),
        "nonzero first prefix byte refuses"
    );
    valid[56] = 0;
    valid[56 + 75] = 0xFF;
    assert_eq!(
        decode_info_record(&valid),
        Err("nonzero_unavailable_payload"),
        "nonzero last prefix byte refuses"
    );
}

#[test]
fn info_join_provider_last_wins_without_counters() {
    let mut join = InfoJoin::new();
    let first = decode_info_record(&provider_record()).expect("provider record decodes");
    join.ingest(&first, ModuleId(0), Some(CallerId(0)), None);
    let mut info = full_ck_info_lp64();
    info[48..80].copy_from_slice(&padded(b"SoftHSM v3", 32));
    let payload = payload_of(&info, &CK_INFO_RANGES_LP64);
    let second = decode_info_record(&record_bytes(
        INFO_KIND_PROVIDER,
        INFO_LAYOUT_LP64,
        &payload,
        0,
        0,
        100,
    ))
    .expect("provider record decodes");
    join.ingest(&second, ModuleId(0), Some(CallerId(0)), None);
    let (providers, observations) = join.finish();
    assert_eq!(providers.len(), 1);
    let rendered = provider_info_json(&providers[&ModuleId(0)]);
    assert_eq!(rendered["description"], "SoftHSM v3");
    assert!(rendered.get("completions").is_none());
    assert!(rendered.get("changes").is_none());
    assert!(observations.tokens.is_empty());
}

#[test]
fn info_projection_is_deterministic() {
    let build = || {
        let mut join = InfoJoin::new();
        ingest_token(&mut join, 1, 1);
        ingest_token(&mut join, 0, 1);
        ingest_token(&mut join, 0, 0);
        let full = full_mech_lp64();
        for mechanism in [1082u64, 4231] {
            let record = decode_info_record(&record_bytes(
                INFO_KIND_MECHANISM,
                INFO_LAYOUT_LP64,
                &full,
                0,
                mechanism,
                100,
            ))
            .expect("mechanism record decodes");
            join.ingest(&record, ModuleId(0), Some(CallerId(0)), None);
        }
        let (providers, observations) = join.finish();
        let provider = decode_info_record(&provider_record()).expect("provider record decodes");
        let mut join = InfoJoin::new();
        join.ingest(&provider, ModuleId(0), Some(CallerId(0)), None);
        let (providers2, _) = join.finish();
        let _ = providers;
        (
            provider_observations_json(&observations),
            provider_info_json(&providers2[&ModuleId(0)]),
        )
    };
    let (first_obs, first_info) = build();
    let (second_obs, second_info) = build();
    assert_eq!(
        serde_json::to_string(&first_obs).expect("serialize"),
        serde_json::to_string(&second_obs).expect("serialize")
    );
    assert_eq!(
        serde_json::to_string(&first_info).expect("serialize"),
        serde_json::to_string(&second_info).expect("serialize")
    );
}
