/// Keymeta Task 7 ring gate, drain half (5k zero-loss): five thousand
/// writer-built records across token and mechanism rows flow through
/// the bounded INFO service, decode, and join with no loss, no
/// malformed record and no refusal.
#[test]
fn info_drain_absorbs_five_thousand_records_without_loss() {
    use super::super::activation::service_inventory_info_with;
    use crate::discovery::caller_registry::{CallerId, ModuleId};
    use crate::inventory_provider_info::{InfoJoin, decode_info_record};
    use p11scope_ebpf_common::inventory_info::{
        INFO_KIND_MECHANISM, INFO_KIND_TOKEN, INFO_LAYOUT_LP64, INFO_RECORD_LEN, INFO_STATUS_OK,
        InfoHeader, encode_info_record,
    };
    use p11scope_ebpf_common::object_flow::{InfoStart, adapter_info_return};
    use p11scope_ebpf_common::{FnByteReader, LinuxLayout};
    use std::collections::VecDeque;
    // 3000 token rows (distinct slots, one caller) stay under the
    // 4096 run-wide cap; 2000 mechanism rows (25 slots × 80
    // mechanisms) stay under both the per-slot 128 and the run-wide
    // 32768 cap.
    let mut records = Vec::with_capacity(5000);
    for slot in 0..3000u64 {
        let mut struct_bytes = vec![0xAAu8; 208];
        struct_bytes[32..64].copy_from_slice(&[b'M'; 32]);
        struct_bytes[64..80].copy_from_slice(&[b'X'; 16]);
        struct_bytes[96..104].copy_from_slice(&0x06u64.to_le_bytes());
        struct_bytes[136..144].copy_from_slice(&255u64.to_le_bytes());
        struct_bytes[144..152].copy_from_slice(&4u64.to_le_bytes());
        struct_bytes[184..186].copy_from_slice(&[2, 6]);
        struct_bytes[186..188].copy_from_slice(&[2, 7]);
        records.push((INFO_KIND_TOKEN, struct_bytes, slot, 0u64));
    }
    for slot in 0..25u64 {
        for mechanism in 0..80u64 {
            let mut struct_bytes = vec![0u8; 24];
            struct_bytes[0..8].copy_from_slice(&1024u64.to_le_bytes());
            struct_bytes[8..16].copy_from_slice(&4096u64.to_le_bytes());
            struct_bytes[16..24].copy_from_slice(&1u64.to_le_bytes());
            records.push((INFO_KIND_MECHANISM, struct_bytes, slot, 0x1000 + mechanism));
        }
    }
    assert_eq!(records.len(), 5000);
    let mut feeder = VecDeque::with_capacity(5000);
    for (kind, struct_bytes, slot, mechanism) in &records {
        let base = 0x4000u64;
        let stash = InfoStart {
            info_ptr: base,
            slot: *slot,
            mechanism: *mechanism,
            kind: *kind,
            layout: INFO_LAYOUT_LP64,
            reserved: [0; 6],
        };
        let mut reader = FnByteReader(|address: u64, _layout: LinuxLayout, out: &mut [u8]| {
            let start = usize::try_from(address.wrapping_sub(base)).map_err(|_| ())?;
            out.copy_from_slice(struct_bytes.get(start..start + out.len()).ok_or(())?);
            Ok(())
        });
        let mut payload = [0u8; 120];
        let verdict = adapter_info_return(&stash, 0, LinuxLayout::Lp64, &mut payload, &mut reader);
        assert!(matches!(
            verdict,
            p11scope_ebpf_common::object_flow::InfoReturnVerdict::Emit(_)
        ));
        let header = InfoHeader {
            endpoint: 7,
            kind: *kind,
            layout: INFO_LAYOUT_LP64,
            reserved0: 0,
            host_tgid: 4242,
            reserved1: 0,
            task_cookie: 11,
            exec_id: 9,
            slot: *slot,
            mechanism: *mechanism,
        };
        let mut out = [0u8; INFO_RECORD_LEN];
        assert!(encode_info_record(
            &mut out,
            &header,
            INFO_STATUS_OK,
            &payload
        ));
        feeder.push_back(super::super::activation::InfoItem::Record(out));
    }
    let mut join = InfoJoin::new();
    let mut malformed = 0u64;
    let service = service_inventory_info_with(
        8192,
        Instant::now() + Duration::from_secs(30),
        || Ok(feeder.pop_front()),
        |record: [u8; 176]| match decode_info_record(&record) {
            Ok(decoded) => {
                join.ingest(&decoded, ModuleId(1), Some(CallerId(11)), None);
                Ok(())
            }
            Err(_) => {
                malformed += 1;
                Ok(())
            }
        },
    )
    .unwrap();
    assert_eq!(service.dispatched, 5000);
    assert_eq!(malformed, 0);
    let mut accounting = InfoRingAccounting::default();
    accounting.note_info_quantum(5000, service.dispatched as u64);
    assert_eq!(accounting.loss, 0, "zero-loss across the 5k quantum");
    let (providers, observations) = join.finish();
    assert!(providers.is_empty(), "no provider records in this gate");
    assert_eq!(observations.tokens.len(), 3000);
    assert_eq!(observations.mechanisms.len(), 2000);
    assert_eq!(
        observations.gaps,
        crate::inventory_provider_info::ProviderGaps::default()
    );
}

/// The kernel attach keeps the order of the attach set: the giant that was
/// found first has the lowest object number and must not take the window.
#[test]
fn groups_are_attached_in_the_order_of_the_attach_set() {
    let (_dir, set, _, mut endpoints) = fx::libraries(&[2000, 1000, 7]);
    let (kit, kit2, sign) = (endpoints[0], endpoints[2000], endpoints[3000]);
    set.sort_drain_order(&mut endpoints, AttachBackend::Multi);
    let of_endpoint: BTreeMap<u32, AttachObjectId> = endpoints
        .iter()
        .map(|endpoint| (endpoint.id.0, endpoint.object))
        .collect();
    let objects = endpoints.iter().map(|endpoint| endpoint.object);
    let waiting = TargetDelta {
        objects: objects.collect::<BTreeSet<_>>().into_iter().collect(),
        endpoints,
        ..TargetDelta::default()
    };
    let mut harness = Harness::multi(4096, None);
    let window = long_window(4096);
    let receipt = harness.extend_with_custody(waiting, &set, window, &mut || Ok(()));
    assert_eq!(receipt.attached.len(), 3007);
    let links: Vec<AttachObjectId> = harness
        .group_ops()
        .iter()
        .map(|(_, members)| of_endpoint[&members[0]])
        .collect();
    let expected = [sign, kit2, kit, kit2].map(|endpoint| endpoint.object);
    assert_eq!(links[..4], expected, "{links:?}");
    harness.assert_group_invariants();
}

/// The capture stops between two links: what is left waits in the same order,
/// so the next window goes on where this one ended.
#[test]
fn what_a_window_leaves_waits_in_the_order_it_was_given() {
    let (_dir, set, _, mut endpoints) = fx::libraries(&[2000, 1000, 7]);
    set.sort_drain_order(&mut endpoints, AttachBackend::Multi);
    let ids = |endpoints: &[AttachEndpoint]| -> Vec<u32> {
        endpoints.iter().map(|endpoint| endpoint.id.0).collect()
    };
    let given = ids(&endpoints);
    let objects = endpoints.iter().map(|endpoint| endpoint.object);
    let waiting = TargetDelta {
        objects: objects.collect::<BTreeSet<_>>().into_iter().collect(),
        endpoints,
        ..TargetDelta::default()
    };
    let mut harness = Harness::multi(4096, None);
    // The clock stands still but for the links, so the first one ends the
    // window however busy the machine is.
    let _clock = crate::clock::posed::pose();
    harness.io.group_delay = Duration::from_millis(80);
    let window = ExtendWindow::new(1000, crate::clock::now() + Duration::from_millis(50)).unwrap();
    let receipt = harness.extend_with_custody(waiting, &set, window, &mut || Ok(()));
    let set_now = receipt.attached.len();
    assert!((1..1000).contains(&set_now), "{set_now}");
    assert_eq!(ids(&receipt.deferred.endpoints), given[set_now..]);
}
