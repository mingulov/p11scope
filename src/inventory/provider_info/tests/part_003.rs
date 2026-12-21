
/// One writer→decoder round trip through the production path:
/// the return adapter packs the struct bytes, the shared encoder
/// emits the 176-byte record, and the decoder accepts exactly
/// those bytes. Struct buffers are built at the transcribed
/// §17.1 offsets (the ia32 oracle, cited to the i686 bindgen
/// asserts); LP64 additionally cross-checks against bindgen
/// above.
fn round_trip_via_writer(
    kind: u8,
    layout_code: u8,
    struct_bytes: &[u8],
    slot: u64,
    mechanism: u64,
) -> Vec<u8> {
    use p11scope_ebpf_common::LinuxLayout;
    use p11scope_ebpf_common::inventory_info::{InfoHeader, encode_info_record};
    use p11scope_ebpf_common::object_flow::{InfoReturnVerdict, InfoStart, adapter_info_return};
    let layout = match layout_code {
        INFO_LAYOUT_LP64 => LinuxLayout::Lp64,
        _ => LinuxLayout::Ilp32,
    };
    let base = 0x4000u64;
    let stash = InfoStart {
        info_ptr: base,
        slot,
        mechanism,
        kind,
        layout: layout_code,
        reserved: [0; 6],
    };
    let mut reader =
        p11scope_ebpf_common::FnByteReader(|address: u64, _layout: LinuxLayout, out: &mut [u8]| {
            let start = usize::try_from(address.wrapping_sub(base)).map_err(|_| ())?;
            let end = start.checked_add(out.len()).ok_or(())?;
            out.copy_from_slice(struct_bytes.get(start..end).ok_or(())?);
            Ok(())
        });
    let mut payload = [0xCCu8; INFO_PAYLOAD_MAX];
    let verdict = adapter_info_return(&stash, 0, layout, &mut payload, &mut reader);
    let InfoReturnVerdict::Emit(len) = verdict else {
        panic!("kind {kind}: CKR_OK packs, got {verdict:?}");
    };
    assert!(
        payload[len as usize..].iter().all(|byte| *byte == 0),
        "kind {kind}: slack past {len} is zero"
    );
    let header = InfoHeader {
        endpoint: 7,
        kind,
        layout: layout_code,
        reserved0: 0,
        host_tgid: 4242,
        reserved1: 0,
        task_cookie: 11,
        exec_id: 9,
        slot,
        mechanism,
    };
    let mut out = [0xCCu8; INFO_RECORD_LEN];
    assert!(encode_info_record(
        &mut out,
        &header,
        INFO_STATUS_OK,
        &payload
    ));
    out.to_vec()
}

#[test]
fn info_round_trip_provider_lp64() {
    let full = full_ck_info_lp64();
    let bytes = round_trip_via_writer(INFO_KIND_PROVIDER, INFO_LAYOUT_LP64, &full, 0, 0);
    assert!(!bytes.contains(&0xAA), "no pad byte reaches the record");
    let record = decode_info_record(&bytes).expect("the writer output decodes");
    assert_eq!(record.kind, INFO_KIND_PROVIDER);
    assert_eq!(record.layout, INFO_LAYOUT_LP64);
    assert_eq!(record.payload_len, 76);
    let InfoValues::Provider(values) = parse_info_payload(&record) else {
        panic!("provider kind parses as provider");
    };
    assert_eq!((values.cryptoki_major, values.cryptoki_minor), (3, 1));
    assert_eq!(values.manufacturer.as_deref(), Ok("SoftHSM"));
    assert_eq!(values.flags, 0);
    assert_eq!(values.description.as_deref(), Ok("SoftHSM v2"));
    assert_eq!((values.library_major, values.library_minor), (2, 6));
}

#[test]
fn info_round_trip_provider_ilp32() {
    let full = full_ck_info_ilp32();
    let bytes = round_trip_via_writer(INFO_KIND_PROVIDER, INFO_LAYOUT_ILP32, &full, 0, 0);
    assert!(!bytes.contains(&0xAA), "no pad byte reaches the record");
    let record = decode_info_record(&bytes).expect("the writer output decodes");
    assert_eq!(record.kind, INFO_KIND_PROVIDER);
    assert_eq!(record.layout, INFO_LAYOUT_ILP32);
    assert_eq!(record.payload_len, 72);
    let InfoValues::Provider(values) = parse_info_payload(&record) else {
        panic!("provider kind parses as provider");
    };
    assert_eq!((values.cryptoki_major, values.cryptoki_minor), (3, 1));
    assert_eq!(values.manufacturer.as_deref(), Ok("SoftHSM"));
    assert_eq!(values.flags, 0);
    assert_eq!(values.description.as_deref(), Ok("SoftHSM v2"));
    assert_eq!((values.library_major, values.library_minor), (2, 6));
}

#[test]
fn info_round_trip_token_lp64() {
    let full = full_token_lp64();
    let bytes = round_trip_via_writer(INFO_KIND_TOKEN, INFO_LAYOUT_LP64, &full, 3, 0);
    assert!(
        !bytes.contains(&0xAA),
        "no excluded byte reaches the record"
    );
    let record = decode_info_record(&bytes).expect("the writer output decodes");
    assert_eq!(record.kind, INFO_KIND_TOKEN);
    assert_eq!(record.layout, INFO_LAYOUT_LP64);
    assert_eq!(record.payload_len, 76);
    assert_eq!(record.slot, 3);
    let InfoValues::Token(values) = parse_info_payload(&record) else {
        panic!("token kind parses as token");
    };
    assert_eq!(values.manufacturer.as_deref(), Ok("TokenMfr"));
    assert_eq!(values.model.as_deref(), Ok("Model-X"));
    assert_eq!(values.flags, 0x06);
    assert_eq!(values.pin_min_len, 4);
    assert_eq!(values.pin_max_len, 255);
    assert_eq!((values.hardware_major, values.hardware_minor), (2, 6));
    assert_eq!((values.firmware_major, values.firmware_minor), (2, 7));
}

#[test]
fn info_round_trip_token_ilp32() {
    let full = full_token_ilp32();
    let bytes = round_trip_via_writer(INFO_KIND_TOKEN, INFO_LAYOUT_ILP32, &full, 3, 0);
    assert!(
        !bytes.contains(&0xAA),
        "no excluded byte reaches the record"
    );
    let record = decode_info_record(&bytes).expect("the writer output decodes");
    assert_eq!(record.kind, INFO_KIND_TOKEN);
    assert_eq!(record.layout, INFO_LAYOUT_ILP32);
    assert_eq!(record.payload_len, 64);
    assert_eq!(record.slot, 3);
    let InfoValues::Token(values) = parse_info_payload(&record) else {
        panic!("token kind parses as token");
    };
    assert_eq!(values.manufacturer.as_deref(), Ok("TokenMfr"));
    assert_eq!(values.model.as_deref(), Ok("Model-X"));
    assert_eq!(values.flags, 0x06);
    assert_eq!(values.pin_min_len, 4);
    assert_eq!(values.pin_max_len, 255);
    assert_eq!((values.hardware_major, values.hardware_minor), (2, 6));
    assert_eq!((values.firmware_major, values.firmware_minor), (2, 7));
}

#[test]
fn info_round_trip_mechanism_lp64() {
    let full = full_mech_lp64();
    let bytes = round_trip_via_writer(INFO_KIND_MECHANISM, INFO_LAYOUT_LP64, &full, 3, 0x1082);
    let record = decode_info_record(&bytes).expect("the writer output decodes");
    assert_eq!(record.kind, INFO_KIND_MECHANISM);
    assert_eq!(record.layout, INFO_LAYOUT_LP64);
    assert_eq!(record.payload_len, 24);
    assert_eq!(record.slot, 3);
    assert_eq!(record.mechanism, 0x1082);
    let InfoValues::Mechanism(values) = parse_info_payload(&record) else {
        panic!("mechanism kind parses as mechanism");
    };
    assert_eq!(values.min_key_size, 1024);
    assert_eq!(values.max_key_size, 4096);
    assert_eq!(values.flags, 1);
}

#[test]
fn info_round_trip_mechanism_ilp32() {
    let full = full_mech_ilp32();
    let bytes = round_trip_via_writer(INFO_KIND_MECHANISM, INFO_LAYOUT_ILP32, &full, 3, 0x1082);
    let record = decode_info_record(&bytes).expect("the writer output decodes");
    assert_eq!(record.kind, INFO_KIND_MECHANISM);
    assert_eq!(record.layout, INFO_LAYOUT_ILP32);
    assert_eq!(record.payload_len, 12);
    assert_eq!(record.slot, 3);
    assert_eq!(record.mechanism, 0x1082);
    let InfoValues::Mechanism(values) = parse_info_payload(&record) else {
        panic!("mechanism kind parses as mechanism");
    };
    assert_eq!(values.min_key_size, 128);
    assert_eq!(values.max_key_size, 256);
    assert_eq!(values.flags, 3);
}

/// An unreadable struct at return still yields a valid record:
/// status UNAVAILABLE with a zero payload decodes, and the join
/// publishes no facts from it but counts the unavailable-fact gap.
#[test]
fn info_round_trip_unavailable_joins_to_nothing() {
    use p11scope_ebpf_common::LinuxLayout;
    use p11scope_ebpf_common::inventory_info::{InfoHeader, encode_info_record};
    use p11scope_ebpf_common::object_flow::{InfoReturnVerdict, InfoStart, adapter_info_return};
    let stash = InfoStart {
        info_ptr: 0x4000,
        slot: 3,
        mechanism: 0,
        kind: INFO_KIND_TOKEN,
        layout: INFO_LAYOUT_LP64,
        reserved: [0; 6],
    };
    let mut reader = p11scope_ebpf_common::FnByteReader(
        |_address: u64, _layout: LinuxLayout, _out: &mut [u8]| Err(()),
    );
    let mut payload = [0xCCu8; INFO_PAYLOAD_MAX];
    let verdict = adapter_info_return(&stash, 0, LinuxLayout::Lp64, &mut payload, &mut reader);
    assert_eq!(verdict, InfoReturnVerdict::Unavailable);
    assert_eq!(payload, [0u8; INFO_PAYLOAD_MAX]);
    let header = InfoHeader {
        endpoint: 7,
        kind: INFO_KIND_TOKEN,
        layout: INFO_LAYOUT_LP64,
        reserved0: 0,
        host_tgid: 4242,
        reserved1: 0,
        task_cookie: 11,
        exec_id: 9,
        slot: 3,
        mechanism: 0,
    };
    let mut out = [0xCCu8; INFO_RECORD_LEN];
    assert!(encode_info_record(
        &mut out,
        &header,
        INFO_STATUS_UNAVAILABLE,
        &payload
    ));
    let record = decode_info_record(&out).expect("unavailable decodes");
    assert_eq!(record.status, INFO_STATUS_UNAVAILABLE);
    let mut join = InfoJoin::new();
    join.ingest(&record, ModuleId(1), Some(CallerId(11)), None);
    let (providers, observations) = join.finish();
    assert!(providers.is_empty());
    assert!(observations.tokens.is_empty());
    assert!(observations.mechanisms.is_empty());
    assert_eq!(observations.gaps.fact_unavailable, 1);
    assert_eq!(observations.gaps.total(), 1);
}
