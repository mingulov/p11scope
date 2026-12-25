
fn ia32_oracle(stack_pointer: u64, index: u32) -> Option<u64> {
    if index > 6 {
        return None;
    }
    let base = u128::from(stack_pointer & 0xffff_ffff);
    let address = base + (u128::from(index) + 1) * 4;
    (address + 3 <= 0xffff_ffff).then_some(address as u64)
}

#[test]
fn ia32_argument_reader_matches_literal_address_and_value_oracle() {
    for stack_pointer in [0x1000, 0xaaaa_aaaa_0000_1000, u32::MAX as u64 - 31] {
        for index in 0..=6 {
            let expected_address = ia32_oracle(stack_pointer, index);
            let calls = Cell::new(0);
            let actual = read_ia32_arg_with(stack_pointer, index, |address| {
                calls.set(calls.get() + 1);
                assert_eq!(Some(address), expected_address);
                Ok(if index == 0 { 0 } else { u32::MAX })
            });
            assert_eq!(actual, if index == 0 { 0 } else { u32::MAX as u64 });
            assert_eq!(calls.get(), 1);
        }
    }
}

#[test]
fn ia32_argument_reader_refuses_without_read_and_uses_exact_sentinel() {
    for (stack_pointer, index) in [
        (0x1000, 7),
        (0x1000, u32::MAX),
        (u32::MAX as u64 - 30, 6),
        (0xffff_ffff_ffff_ffff, 0),
    ] {
        let calls = Cell::new(0);
        let actual = read_ia32_arg_with(stack_pointer, index, |_| {
            calls.set(calls.get() + 1);
            Ok(0)
        });
        assert_eq!(actual, IA32_ARG_READ_FAILURE);
        assert_eq!(calls.get(), 0);
        assert_eq!(ia32_oracle(stack_pointer, index), None);
    }
}

#[test]
fn ia32_argument_reader_propagates_read_failure_as_exact_sentinel() {
    let calls = Cell::new(0);
    let actual = read_ia32_arg_with(0x1000, 3, |address| {
        calls.set(calls.get() + 1);
        assert_eq!(address, 0x1010);
        Err(())
    });
    assert_eq!(actual, IA32_ARG_READ_FAILURE);
    assert_eq!(calls.get(), 1);
}

#[test]
fn target_layout_accepts_only_exact_conventional_selectors() {
    assert_eq!(target_layout_from_cs(0x33), Some(LinuxLayout::Lp64));
    assert_eq!(target_layout_from_cs(0x23), Some(LinuxLayout::Ilp32));
    for refused in [0, 0x2b, 0x32, 0x34, 0x1_0000_0023, 0x1_0000_0033] {
        assert_eq!(
            target_layout_from_cs(refused),
            None,
            "selector {refused:#x}"
        );
    }
}

#[test]
fn target_words_and_stack_addresses_respect_the_selected_width() {
    assert_eq!(
        normalize_target_word(0xfeed_face_8000_0005, LinuxLayout::Ilp32),
        0x8000_0005
    );
    assert_eq!(
        normalize_target_word(0xfeed_face_8000_0005, LinuxLayout::Lp64),
        0xfeed_face_8000_0005
    );
    assert_eq!(
        target_word_end(u32::MAX as u64 - 3, LinuxLayout::Ilp32),
        Some(u32::MAX as u64)
    );
    assert_eq!(
        target_word_end(u32::MAX as u64 - 2, LinuxLayout::Ilp32),
        None
    );
    assert_eq!(target_word_end(u64::MAX, LinuxLayout::Ilp32), None);
    assert_eq!(
        target_word_end(u64::MAX - 7, LinuxLayout::Lp64),
        Some(u64::MAX)
    );
    assert_eq!(target_word_end(u64::MAX - 6, LinuxLayout::Lp64), None);
    assert_eq!(target_word_end(u64::MAX, LinuxLayout::Lp64), None);

    for index in 0..=6 {
        assert_eq!(
            target_stack_arg_address(0xaaaa_aaaa_0000_1000, index, LinuxLayout::Ilp32),
            Some(0x1004 + u64::from(index) * 4),
        );
    }
    assert_eq!(
        target_stack_arg_address(0x1000, 7, LinuxLayout::Ilp32),
        None
    );
    assert_eq!(
        target_stack_arg_address(u32::MAX as u64 - 31, 6, LinuxLayout::Ilp32),
        Some(u32::MAX as u64 - 3)
    );
    assert_eq!(
        target_stack_arg_address(u32::MAX as u64 - 30, 6, LinuxLayout::Ilp32),
        None
    );
    assert_eq!(
        target_stack_arg_address(u64::MAX - 15, 6, LinuxLayout::Lp64),
        Some(u64::MAX - 7)
    );
    assert_eq!(
        target_stack_arg_address(u64::MAX - 14, 6, LinuxLayout::Lp64),
        None
    );
    assert_eq!(target_stack_arg_address(0x1000, 5, LinuxLayout::Lp64), None);
}

#[test]
fn slot_semantics_is_a_padding_free_map_value() {
    assert_eq!(
        MAX_SLOTS,
        if cfg!(feature = "wide-detailed-2112") {
            2_112
        } else {
            512
        }
    );
    assert_eq!(core::mem::size_of::<SlotSemantics>(), 18);
    assert_eq!(core::mem::align_of::<SlotSemantics>(), 2);
    assert_eq!(ARG_NONE, u8::MAX);
}

#[test]
fn package_g_capacity_bounds_share_one_native_slot_literal() {
    assert_eq!(
        MAX_SLOTS,
        if cfg!(feature = "wide-detailed-2112") {
            2_112
        } else {
            512
        }
    );
    assert_eq!(NATIVE_OWNER_SLOT_BOUND, MAX_SLOTS);
    assert_eq!(EXPERIMENTAL_SLOT_CANDIDATE, 8_192);
    assert_ne!(EXPERIMENTAL_SLOT_CANDIDATE, MAX_SLOTS);
    // Locks the Package G storage-model input: 5 u64 counters plus 32
    // u64 latency buckets.
    assert_eq!(core::mem::size_of::<SlotStats>(), 296);
}

#[test]
fn compact_counter_stats_have_exact_layout_and_zero_defaults() {
    use core::mem::{align_of, offset_of, size_of};

    assert_eq!(size_of::<CountStats>(), 24);
    assert_eq!(align_of::<CountStats>(), 8);
    assert_eq!(offset_of!(CountStats, entered), 0);
    assert_eq!(offset_of!(CountStats, returned), 8);
    assert_eq!(offset_of!(CountStats, errors), 16);
    assert_eq!(
        CounterMode::Counts.stats_bytes(),
        size_of::<CountStats>() as u64
    );
    let counts = CountStats::default();
    assert_eq!([counts.entered, counts.returned, counts.errors], [0; 3]);

    assert_eq!(size_of::<TimestampStats>(), 40);
    assert_eq!(align_of::<TimestampStats>(), 8);
    assert_eq!(offset_of!(TimestampStats, entered), 0);
    assert_eq!(offset_of!(TimestampStats, returned), 8);
    assert_eq!(offset_of!(TimestampStats, errors), 16);
    assert_eq!(offset_of!(TimestampStats, total_ns), 24);
    assert_eq!(offset_of!(TimestampStats, max_ns), 32);
    assert_eq!(
        CounterMode::Timestamps.stats_bytes(),
        size_of::<TimestampStats>() as u64
    );
    let timestamps = TimestampStats::default();
    assert_eq!(
        [
            timestamps.entered,
            timestamps.returned,
            timestamps.errors,
            timestamps.total_ns,
            timestamps.max_ns,
        ],
        [0; 5]
    );
    assert_eq!(
        CounterMode::Latency.stats_bytes(),
        size_of::<SlotStats>() as u64
    );

    #[cfg(feature = "user")]
    {
        fn assert_pod<T: aya::Pod>() {}
        assert_pod::<CountStats>();
        assert_pod::<TimestampStats>();
    }
}

#[test]
fn task_newtask_offset_config_cell_is_exact_and_fail_closed() {
    assert_eq!(CFG_TASK_NEWTASK_OFFSETS, 1);
    let packed = pack_task_newtask_offsets(32, 56);
    assert_eq!(packed, (1u64 << 32) | (56u64 << 16) | 32);
    assert_eq!(unpack_task_newtask_offsets(packed), Some((32, 56)));
    assert_eq!(unpack_task_newtask_offsets(packed & !(1u64 << 32)), None);
    assert_eq!(unpack_task_newtask_offsets(packed | (1u64 << 63)), None);
}

#[test]
fn task_newtask_classification_filters_threads_and_hides_clone_flags() {
    assert_eq!(classify_task_newtask(0), Some(event_type::FORK));
    assert_eq!(
        classify_task_newtask(0x2_0000_0000),
        Some(event_type::FORK_INTO_CGROUP)
    );
    assert_eq!(classify_task_newtask(0x2000_0000), Some(event_type::FORK));
    assert_eq!(
        classify_task_newtask(CLONE_INTO_CGROUP),
        Some(event_type::FORK_INTO_CGROUP)
    );
    assert_eq!(classify_task_newtask(CLONE_THREAD), None);
    assert_eq!(
        classify_task_newtask(CLONE_THREAD | CLONE_INTO_CGROUP),
        None
    );
}

/// Mutation caught: treating the full cookie as a slot corrupts the
/// existing aggregate-map keys when a descriptor is selected.
#[test]
fn slot_attach_cookie_keeps_slot_and_descriptor_in_separate_words() {
    assert_eq!(attach_cookie(0, 0), 0);
    assert_eq!(cookie_slot(attach_cookie(0, 0)), 0);
    assert_eq!(cookie_descriptor(attach_cookie(0, 0)), 0);

    let cookie = attach_cookie(0x1234_5678, 0x9abc_def0);
    assert_eq!(cookie, 0x9abc_def0_1234_5678);
    assert_eq!(cookie_slot(cookie), 0x1234_5678);
    assert_eq!(cookie_descriptor(cookie), 0x9abc_def0);

    let maximum = attach_cookie(u32::MAX, u32::MAX);
    assert_eq!(cookie_slot(maximum), u32::MAX);
    assert_eq!(cookie_descriptor(maximum), u32::MAX);
}

/// Mutation caught: a descriptor decode that shifts by anything
/// other than the encoded high word (`>> 40` collapses every valid
/// descriptor below 256 to zero) or that offsets the decoded value
/// (`wrapping_add(1)` breaks every descriptor). Every valid
/// descriptor - the count-only zero and the 104 canonical entries -
/// must round-trip for every slot.
#[test]
fn every_valid_descriptor_round_trips_through_attach_cookie() {
    for slot in [0, 1, 0x1234_5678, u32::MAX] {
        for descriptor in 0..MAX_DESCRIPTORS {
            assert_eq!(
                cookie_descriptor(attach_cookie(slot, descriptor)),
                descriptor,
                "slot {slot} descriptor {descriptor}"
            );
        }
    }
}

#[test]
fn rv_and_evidence_abi_preserve_every_failure_class() {
    let key = RvKey {
        slot: 7,
        _pad: 0,
        rv: 0x1_0000_0001,
    };
    assert_eq!(key.rv, 0x1_0000_0001);
    assert_eq!(core::mem::size_of::<RvKey>(), 16);
    assert_eq!(core::mem::offset_of!(RvKey, rv), 8);

    let indices = [
        EVIDENCE_RING_LOSS,
        EVIDENCE_START_INSERT_FAILURES,
        EVIDENCE_UNMATCHED_RETURNS,
        EVIDENCE_RV_UPDATE_FAILURES,
        EVIDENCE_CGROUP_SCOPE_FAILURES,
        EVIDENCE_SEMANTIC_CAPTURE_FAILURES,
        EVIDENCE_TEMPLATE_TAIL_FAILURES,
        EVIDENCE_UNREGISTERED_MECHANISMS,
        EVIDENCE_ABI_REFUSALS,
        EVIDENCE_LENGTH_INSERT_FAILURES,
        EVIDENCE_LENGTH_STASH_MISMATCHES,
        EVIDENCE_NEST_SUPPRESSED,
        EVIDENCE_NEST_UNTRACKED,
    ];
    for (position, index) in indices.iter().enumerate() {
        assert_eq!(*index as usize, position);
    }
    assert_eq!(EVIDENCE_CELLS, indices.len() as u32);
}

#[test]
fn buckets_are_monotonic_and_saturating() {
    assert_eq!(bucket_of(0), 0);
    assert_eq!(bucket_of(1), 1);
    assert_eq!(bucket_of(2), 2);
    assert_eq!(bucket_of(3), 2);
    assert_eq!(bucket_of(4), 3);
    // Monotonic across the whole range.
    let mut prev = 0;
    let mut ns = 1u64;
    while ns < u64::MAX / 2 {
        let b = bucket_of(ns);
        assert!(b >= prev, "bucket went backwards at {ns}");
        prev = b;
        ns *= 2;
    }
    // Saturates, never indexes out of bounds.
    assert_eq!(bucket_of(u64::MAX), (LATENCY_BUCKETS - 1) as u32);
    assert!((bucket_of(u64::MAX) as usize) < LATENCY_BUCKETS);
}

#[test]
fn image_identity_refuses_missing_cookie_and_changed_image() {
    let first = ImageIdentity {
        task_cookie: 7,
        exec_id: 0,
    };
    assert!(image_pair_matches(first, first));
    for other in [
        ImageIdentity::default(),
        ImageIdentity {
            task_cookie: 0,
            exec_id: 1,
        },
        ImageIdentity {
            task_cookie: 8,
            exec_id: 0,
        },
        ImageIdentity {
            task_cookie: 7,
            exec_id: 1,
        },
    ] {
        assert!(!image_pair_matches(first, other));
        assert!(!image_pair_matches(other, first));
    }
    assert!(!image_pair_matches(
        ImageIdentity::default(),
        ImageIdentity::default()
    ));
}

#[test]
fn physical_owner_and_control_have_exact_native_layouts() {
    use core::mem::{align_of, offset_of, size_of};
    assert_eq!(size_of::<ThreadOwner>(), 544);
    assert_eq!(align_of::<ThreadOwner>(), 8);
    assert_eq!(offset_of!(ThreadOwner, original_pid_tgid), 0);
    assert_eq!(offset_of!(ThreadOwner, discovery_cookies), 8);
    assert_eq!(offset_of!(ThreadOwner, occupied), 520);
    assert_eq!(offset_of!(ThreadOwner, selection_domains), 528);
    assert_eq!(offset_of!(ThreadOwner, start_count), 536);
    assert_eq!(offset_of!(ThreadOwner, flags), 540);
    assert_eq!(size_of::<ThreadOwnerControl>(), 56);
    assert_eq!(offset_of!(ThreadOwnerControl, limit), 0);
    assert_eq!(offset_of!(ThreadOwnerControl, outstanding), 8);
    assert_eq!(offset_of!(ThreadOwnerControl, poison), 16);
    assert_eq!(offset_of!(ThreadOwnerControl, admission_failures), 24);
    assert_eq!(offset_of!(ThreadOwnerControl, reclamation_failures), 32);
    assert_eq!(offset_of!(ThreadOwnerControl, abandoned_start), 40);
    assert_eq!(offset_of!(ThreadOwnerControl, abandoned_discovery), 48);
    assert_eq!(size_of::<StartKey>(), 16);
    assert_eq!(size_of::<StateKey>(), 24);
    assert_eq!(offset_of!(StartKey, slot), 8);
    assert_eq!(offset_of!(StartKey, _pad), 12);
    assert_eq!(offset_of!(StateKey, attach_cookie), 8);
    assert_eq!(offset_of!(StateKey, domain), 16);
    assert_eq!(
        THREAD_OWNER_LIMIT,
        if cfg!(feature = "small-state-maps") {
            65
        } else {
            16448
        }
    );
}

#[test]
fn image_identity_wire_and_control_layout() {
    use core::mem::{offset_of, size_of};
    assert_eq!(size_of::<ImageIdentity>(), 16);
    assert_eq!(offset_of!(ImageIdentity, exec_id), 8);
    assert_eq!(size_of::<CallStartSeed>(), 32);
    assert_eq!(core::mem::align_of::<CallStartSeed>(), 8);
    assert_eq!(offset_of!(CallStartSeed, ts_ns), 0);
    assert_eq!(offset_of!(CallStartSeed, image), 8);
    assert_eq!(offset_of!(CallStartSeed, object_required), 24);
    assert_eq!(size_of::<ImageIdentityControl>(), 40);
    assert_eq!(offset_of!(ImageIdentityControl, limit), 0);
    assert_eq!(offset_of!(ImageIdentityControl, next_ticket), 8);
    assert_eq!(offset_of!(ImageIdentityControl, unavailable), 16);
    assert_eq!(offset_of!(ImageIdentityControl, create_failures), 24);
    assert_eq!(offset_of!(ImageIdentityControl, retry_exhausted), 32);
    assert_eq!(offset_of!(CallStart, attr_types), 96);
    assert_eq!(offset_of!(CallStart, attr_types1), 176);
    assert_eq!(offset_of!(CallStart, capture), 256);
    assert_eq!(offset_of!(CallStart, object_required), 264);
    assert_eq!(offset_of!(CallStart, image), 272);
    assert_eq!(offset_of!(Event, image), 288);
    assert_eq!(offset_of!(Event, child_image), 304);
    assert_eq!(offset_of!(Event, root_affiliation), 320);
}

#[test]
fn loader_gate_and_bank_select_have_exact_native_layouts() {
    use core::mem::{offset_of, size_of};
    assert_eq!(LOADER_GATE_SLOTS, 256);
    assert_eq!(size_of::<LoaderGateRow>(), 8);
    assert_eq!(offset_of!(LoaderGateRow, word), 0);
    assert_eq!(size_of::<LoaderGateControl>(), 96);
    assert_eq!(offset_of!(LoaderGateControl, limit), 0);
    assert_eq!(offset_of!(LoaderGateControl, cutover), 8);
    assert_eq!(offset_of!(LoaderGateControl, admitted), 16);
    assert_eq!(offset_of!(LoaderGateControl, refusals), 24);
    assert_eq!(offset_of!(LoaderGateControl, retired), 32);
    assert_eq!(offset_of!(LoaderGateControl, reclaims), 40);
    assert_eq!(offset_of!(LoaderGateControl, retained), 48);
    assert_eq!(offset_of!(LoaderGateControl, retained_peak), 56);
    assert_eq!(offset_of!(LoaderGateControl, update_losses), 64);
    assert_eq!(offset_of!(LoaderGateControl, corrupt), 72);
    assert_eq!(offset_of!(LoaderGateControl, undecided), 80);
    assert_eq!(offset_of!(LoaderGateControl, format), 88);
    assert_eq!(size_of::<ImageBankSelect>(), 96);
    assert_eq!(offset_of!(ImageBankSelect, bank), 0);
    assert_eq!(offset_of!(ImageBankSelect, prepared), 8);
    assert_eq!(offset_of!(ImageBankSelect, cuts), 24);
    assert_eq!(offset_of!(ImageBankSelect, refusals), 32);
    assert_eq!(offset_of!(ImageBankSelect, incarnation), 40);
    assert_eq!(offset_of!(ImageBankSelect, folded), 56);
    assert_eq!(offset_of!(ImageBankSelect, folds), 72);
    assert_eq!(offset_of!(ImageBankSelect, folded_issued), 80);
    assert_eq!(offset_of!(ImageBankSelect, update_losses), 88);
}

#[test]
fn event_and_callstart_have_no_implicit_padding() {
    // Both cross the kernel/userspace boundary as raw bytes; implicit
    // tail padding would read as uninitialized on one side.
    assert_eq!(core::mem::size_of::<CallStart>(), 288);
    assert_eq!(core::mem::size_of::<Event>(), 328);
    assert_eq!(core::mem::size_of::<EventRecord>(), 368);
    assert_eq!(core::mem::align_of::<CallStart>(), 8);
    assert_eq!(core::mem::align_of::<Event>(), 8);
    assert_eq!(core::mem::align_of::<EventRecord>(), 8);
    let call_start = CallStart::default();
    assert_eq!(
        core::mem::offset_of!(CallStart, image) + core::mem::size_of_val(&call_start.image),
        core::mem::size_of::<CallStart>()
    );
    let event = Event::default();
    assert_eq!(
        core::mem::offset_of!(Event, root_affiliation)
            + core::mem::size_of_val(&event.root_affiliation),
        core::mem::size_of::<Event>()
    );
    let record = EventRecord::default();
    assert_eq!(
        core::mem::offset_of!(EventRecord, continuity) + core::mem::size_of_val(&record.continuity),
        core::mem::size_of::<EventRecord>()
    );
}

#[test]
fn instance_continuity_wire_layout_is_exact() {
    use core::mem::{align_of, offset_of, size_of};
    // Task 3 Stage A private transport: `CallStart` and `Event` are
    // unchanged; the continuity tail follows the event in the ring record
    // and the entry half lives in `INSTANCE_START`.
    assert_eq!(size_of::<CallStart>(), 288);
    assert_eq!(offset_of!(Event, root_affiliation), 320);
    assert_eq!(offset_of!(EventRecord, event), 0);
    assert_eq!(offset_of!(EventRecord, continuity), 328);
    assert_eq!(size_of::<InstanceContinuity>(), 40);
    assert_eq!(offset_of!(InstanceContinuity, entry_ip), 0);
    assert_eq!(offset_of!(InstanceContinuity, entry_stamp), 8);
    assert_eq!(offset_of!(InstanceContinuity, return_stamp), 24);
    assert_eq!(size_of::<InstanceEntry>(), 24);
    assert_eq!(offset_of!(InstanceEntry, entry_ip), 0);
    assert_eq!(offset_of!(InstanceEntry, entry_stamp), 8);
    assert_eq!(size_of::<InstanceStamp>(), 16);
    assert_eq!(align_of::<InstanceStamp>(), 4);
    assert_eq!(offset_of!(InstanceStamp, epoch), 0);
    assert_eq!(offset_of!(InstanceStamp, global), 4);
    assert_eq!(offset_of!(InstanceStamp, fault), 8);
    assert_eq!(offset_of!(InstanceStamp, file_slot_plus1), 12);
    assert_eq!(offset_of!(InstanceStamp, flags), 14);
    assert_eq!(size_of::<InstanceRecord>(), 152);
    assert_eq!(offset_of!(InstanceRecord, slot_plus1), 0);
    assert_eq!(offset_of!(InstanceRecord, epoch), 64);
    assert_eq!(offset_of!(InstanceRecord, flags), 128);
    assert_eq!(offset_of!(InstanceRecord, exec_attach_gen), 136);
    assert_eq!(offset_of!(InstanceRecord, journal_bootstrap), 144);
    assert_eq!(size_of::<JournalAdmissionControl>(), 16);
    assert_eq!(offset_of!(JournalAdmissionControl, spent), 0);
    assert_eq!(offset_of!(JournalAdmissionControl, failed), 8);
    assert_eq!(
        journal_marker::read_word(0),
        journal_marker::MarkerRead::Unpublished
    );
    assert_eq!(
        journal_marker::read_word(1),
        journal_marker::MarkerRead::Dirty
    );
    assert_eq!(
        journal_marker::read_word(journal_marker::ready_word(7)),
        journal_marker::MarkerRead::Ready(7)
    );
    assert_eq!(
        journal_marker::read_word(3),
        journal_marker::MarkerRead::Invalid
    );
    assert_eq!(
        journal_marker::read_word(4),
        journal_marker::MarkerRead::Invalid
    );
    assert_eq!(size_of::<InstanceFileKey>(), 16);
    assert_eq!(size_of::<InstanceCalib>(), 40);
    assert_eq!(offset_of!(InstanceCalib, vm_start), 8);
    assert_eq!(offset_of!(InstanceCalib, dev), 16);
    assert_eq!(offset_of!(InstanceCalib, ino), 24);
    assert_eq!(offset_of!(InstanceCalib, hits), 32);
    assert_eq!(size_of::<InstanceCounters>(), 80);
    assert_eq!(instance::FILE_SLOTS, 1_024);
    assert_eq!(instance::RECORD_SLOTS, 8);
    // Flags are disjoint single bits; VALID is distinct from every reason.
    let reasons = [
        instance::STAMP_NO_FILE,
        instance::STAMP_NO_TASK,
        instance::STAMP_SHARED_MM,
        instance::STAMP_OVERFLOW,
        instance::STAMP_LOCAL_FAULT,
    ];
    let mut seen = instance::STAMP_VALID;
    for flag in reasons {
        assert_eq!(flag.count_ones(), 1);
        assert_eq!(seen & flag, 0);
        seen |= flag;
    }
    assert_eq!(
        instance::RECORD_SHARED_MM,
        u64::from(instance::STAMP_SHARED_MM)
    );
    assert_eq!(
        instance::RECORD_OVERFLOW,
        u64::from(instance::STAMP_OVERFLOW)
    );
    assert_eq!(
        instance::RECORD_LOCAL_FAULT,
        u64::from(instance::STAMP_LOCAL_FAULT)
    );
}

#[test]
fn instance_stamp_join_predicate_requires_valid_equal_clean_stamps() {
    let clean = InstanceStamp {
        epoch: 3,
        global: 1,
        fault: 0,
        file_slot_plus1: 2,
        flags: instance::STAMP_VALID,
    };
    assert!(instance::stamp_joinable(clean, clean));
    let mut moved = clean;
    moved.epoch = 4;
    assert!(!instance::stamp_joinable(clean, moved), "straddle");
    assert!(!instance::stamp_joinable(
        InstanceStamp::default(),
        InstanceStamp::default()
    ));
    for reason in [
        instance::STAMP_NO_FILE,
        instance::STAMP_NO_TASK,
        instance::STAMP_SHARED_MM,
        instance::STAMP_OVERFLOW,
        instance::STAMP_LOCAL_FAULT,
    ] {
        let mut flagged = clean;
        flagged.flags |= reason;
        assert!(!instance::stamp_joinable(flagged, flagged), "{reason:#x}");
    }
    let mut other_file = clean;
    other_file.file_slot_plus1 = 0;
    assert!(!instance::stamp_joinable(other_file, other_file));
}

#[test]
fn root_affiliation_control_layout_and_separate_bounds() {
    use core::mem::{align_of, offset_of, size_of};
    assert_eq!(size_of::<RootAffiliationControl>(), 64);
    assert_eq!(align_of::<RootAffiliationControl>(), 8);
    assert_eq!(offset_of!(RootAffiliationControl, affiliation_reserved), 0);
    assert_eq!(offset_of!(RootAffiliationControl, failure_flags), 8);
    assert_eq!(offset_of!(RootAffiliationControl, admission_failures), 16);
    assert_eq!(offset_of!(RootAffiliationControl, create_failures), 24);
    assert_eq!(offset_of!(RootAffiliationControl, malformed_failures), 32);
    assert_eq!(offset_of!(RootAffiliationControl, classifier_failures), 40);
    assert_eq!(offset_of!(RootAffiliationControl, delete_failures), 48);
    assert_eq!(offset_of!(RootAffiliationControl, refund_failures), 56);
    assert_eq!(ROOT_AFFILIATION_LIMIT_NORMAL, 16_384);
    assert_eq!(ROOT_AFFILIATION_LIMIT_SMALL, 3);
    assert_eq!(ROOT_AFFILIATION_UNKNOWN, 0);
    assert_eq!(ROOT_AFFILIATION_POSITIVE, 1);
}

#[test]
fn vendor_attribute_high_bits_cannot_alias_the_boolean_allowlist() {
    assert_eq!(attr_bool::bit_for_attr_type(0x01), Some(0));
    assert_eq!(attr_bool::bit_for_attr_type(0x1_0000_0001), None);
}

#[test]
fn ring_bytes_is_page_aligned_power_of_two() {
    assert!(RING_BYTES.is_power_of_two());
    assert_eq!(RING_BYTES % 4096, 0);
}

#[test]
fn default_ring_bytes_is_32mib() {
    // Pins the default so the small-ring override (Cargo feature,
    // opt-in only) can never change it silently.
    #[cfg(not(feature = "small-ring"))]
    assert_eq!(RING_BYTES, 32 * 1024 * 1024);
}

/// Only a journal (Joint) capture loads the joint-sized EVENTS ring
/// (currently equal to the default).
#[test]
fn joint_ring_bytes_is_32mib() {
    assert_eq!(JOINT_RING_BYTES, 32 * 1024 * 1024);
    assert_eq!(JOINT_RING_BYTES % 4096, 0);
}

#[test]
fn induced_gap_capacities_are_explicit() {
    #[cfg(not(feature = "small-state-maps"))]
    assert_eq!(
        (START_ENTRIES, RV_ENTRIES),
        (
            16_384,
            if cfg!(feature = "wide-detailed-2112") {
                8_192
            } else {
                4_096
            }
        ),
    );
    #[cfg(feature = "small-ring")]
    assert_eq!(RING_BYTES, 4_096);
    #[cfg(feature = "small-state-maps")]
    assert_eq!((START_ENTRIES, RV_ENTRIES), (1, 1));
}

#[test]
fn sentinels_do_not_collide_with_real_values() {
    // CKM_SHA256 = 0x250, CKU_USER = 1, session handles are small.
    assert_ne!(MECH_NONE, 0x250);
    assert_ne!(USER_TYPE_NONE, 1);
    assert_ne!(SESSION_NONE, 0);
}

/// Narrowing before validation would turn an unknown LP64 user type
/// into an allowed login, including a context-specific login exemption.
#[test]
fn finite_login_user_type_checks_full_width_before_narrowing() {
    for (raw, expected) in [
        (0, 0),
        (1, 1),
        (2, 2),
        (3, USER_TYPE_NONE),
        (0x8000_0000, USER_TYPE_NONE),
        (u32::MAX as u64, USER_TYPE_NONE),
        (u64::MAX, USER_TYPE_NONE),
    ] {
        assert_eq!(LoginUserType::from_word(raw).code(), expected, "user type {raw:#x}");
    }
    for bit in 32..64 {
        for user_type in [0, 1, 2] {
            let raw = (1u64 << bit) | user_type;
            assert_eq!(
                LoginUserType::from_word(raw).code(),
                USER_TYPE_NONE,
                "high-bit alias {raw:#x}"
            );
        }
    }
}

/// Mutation caught: any field reorder, type-width change, or tail reuse
/// makes host and BPF disagree about the private discovery transport.
#[test]
fn discovery_transport_has_the_exact_frozen_layout() {
    assert_eq!(core::mem::size_of::<DiscoveryRecord>(), 920);
    assert_eq!(core::mem::align_of::<DiscoveryRecord>(), 8);
    assert_eq!(core::mem::offset_of!(DiscoveryRecord, hook_ts_ns), 0);
    assert_eq!(core::mem::offset_of!(DiscoveryRecord, pid_tgid), 8);
    assert_eq!(core::mem::offset_of!(DiscoveryRecord, table_ptr), 16);
    assert_eq!(core::mem::offset_of!(DiscoveryRecord, interface_flags), 24);
    assert_eq!(core::mem::offset_of!(DiscoveryRecord, pointers), 32);
    assert_eq!(core::mem::offset_of!(DiscoveryRecord, kind), 864);
    assert_eq!(core::mem::offset_of!(DiscoveryRecord, case_id), 865);
    assert_eq!(core::mem::offset_of!(DiscoveryRecord, interface_index), 866);
    assert_eq!(core::mem::offset_of!(DiscoveryRecord, name_class), 867);
    assert_eq!(core::mem::offset_of!(DiscoveryRecord, status_flags), 868);
    assert_eq!(core::mem::offset_of!(DiscoveryRecord, usable_n), 869);
    assert_eq!(
        core::mem::offset_of!(DiscoveryRecord, pointers_attempted),
        870
    );
    assert_eq!(
        core::mem::offset_of!(DiscoveryRecord, completed_prefix),
        871
    );
    assert_eq!(core::mem::offset_of!(DiscoveryRecord, version_major), 872);
    assert_eq!(core::mem::offset_of!(DiscoveryRecord, version_minor), 873);
    assert_eq!(
        core::mem::offset_of!(DiscoveryRecord, selection_version_class),
        874
    );
    assert_eq!(core::mem::offset_of!(DiscoveryRecord, reserved_zero), 875);
    assert_eq!(core::mem::offset_of!(DiscoveryRecord, symbol_id), 876);
    assert_eq!(core::mem::offset_of!(DiscoveryRecord, announced_count), 880);
    assert_eq!(
        core::mem::offset_of!(DiscoveryRecord, reserved_tail_zero),
        884
    );
    assert_eq!(core::mem::offset_of!(DiscoveryRecord, send_signal_rc), 888);
    assert_eq!(core::mem::offset_of!(DiscoveryRecord, return_rv), 896);
    assert_eq!(core::mem::offset_of!(DiscoveryRecord, request_flags), 904);
    assert_eq!(core::mem::offset_of!(DiscoveryRecord, binding_id), 912);

    assert_eq!(core::mem::offset_of!(StateKey, pid_tgid), 0);
    assert_eq!(core::mem::offset_of!(StateKey, attach_cookie), 8);
    assert_eq!(core::mem::offset_of!(StateKey, domain), 16);
    assert_eq!(core::mem::offset_of!(StartState, arg0), 0);
    assert_eq!(core::mem::offset_of!(StartState, arg1), 8);
    assert_eq!(core::mem::offset_of!(StartState, arg2), 16);
    assert_eq!(core::mem::offset_of!(PauseKey, tgid), 0);
    assert_eq!(core::mem::offset_of!(PauseKey, pad), 4);
    assert_eq!(core::mem::offset_of!(PauseKey, generation_token), 8);

    assert_eq!(core::mem::size_of::<StateKey>(), 24);
    assert_eq!(core::mem::size_of::<StartState>(), 24);
    assert_eq!(core::mem::size_of::<PauseKey>(), 16);
    for align in [
        core::mem::align_of::<StateKey>(),
        core::mem::align_of::<StartState>(),
        core::mem::align_of::<PauseKey>(),
    ] {
        assert_eq!(align, 8);
    }
    let key = PauseKey {
        tgid: 7,
        pad: 0,
        generation_token: 9,
    };
    assert_eq!(key.pad, 0);
}

/// Packet 6.14 (Option A): kind-7 leader-exit-mapping summaries reuse
/// `DiscoveryRecord` byte-identical and validate their exact payload
/// shape: slot+1 cells in `pointers[0..8]`, kind-7 status bits only.
#[test]
fn leader_exit_mappings_abi_offsets_unchanged() {
    use core::mem::{offset_of, size_of};
    assert_eq!(size_of::<DiscoveryRecord>(), 920);
    assert_eq!(offset_of!(DiscoveryRecord, pointers), 32);
    assert_eq!(offset_of!(DiscoveryRecord, kind), 864);
    assert_eq!(offset_of!(DiscoveryRecord, status_flags), 868);
    assert_eq!(offset_of!(DiscoveryRecord, binding_id), 912);

    // Guards: nonzero reserved words, wrong kind, oversized slot ids
    // and unknown status bits stay invalid. Slot cells are slot+1, so
    // instance::FILE_SLOTS is the largest encodable value.
    let mut reserved = discovery_record(DISCOVERY_KIND_LEADER_EXIT_MAPPINGS);
    reserved.pointers[8] = 1;
    assert!(!valid_discovery_record(&reserved));
    let mut wrong_kind = discovery_record(8);
    wrong_kind.pointers[0] = 3;
    assert!(!valid_discovery_record(&wrong_kind));
    let mut oversized = discovery_record(DISCOVERY_KIND_LEADER_EXIT_MAPPINGS);
    oversized.pointers[0] = u64::from(instance::FILE_SLOTS) + 1;
    assert!(!valid_discovery_record(&oversized));
    let mut bad_status = discovery_record(DISCOVERY_KIND_LEADER_EXIT_MAPPINGS);
    bad_status.pointers[0] = 3;
    bad_status.status_flags = 0x80; // the remaining free bit
    assert!(!valid_discovery_record(&bad_status));
    let mut foreign_status = discovery_record(DISCOVERY_KIND_LEADER_EXIT_MAPPINGS);
    foreign_status.status_flags = DISCOVERY_STATUS_READ_FAILURE;
    assert!(!valid_discovery_record(&foreign_status));

    // The exact kind-7 payload shape validates.
    let mut summary = discovery_record(DISCOVERY_KIND_LEADER_EXIT_MAPPINGS);
    summary.pointers[0] = 3;
    assert!(valid_discovery_record(&summary));
    let mut boundary = discovery_record(DISCOVERY_KIND_LEADER_EXIT_MAPPINGS);
    boundary.pointers[7] = u64::from(instance::FILE_SLOTS);
    boundary.status_flags =
        DISCOVERY_STATUS_EXIT_MAP_SHARED_MM | DISCOVERY_STATUS_EXIT_MAP_LOCAL_FAULT;
    assert!(valid_discovery_record(&boundary));
    let mut empty = discovery_record(DISCOVERY_KIND_LEADER_EXIT_MAPPINGS);
    empty.status_flags = DISCOVERY_STATUS_EXIT_MAP_HOOKS_REFUSED;
    assert!(valid_discovery_record(&empty));
}

/// 6.14 Option A remap contract: the BPF exit hook projects each
/// set native record bit to the ABI status bit one position
/// higher and drops every other bit. The native values are read
/// from the C header (no literals on either side of the header
/// comparison); the ABI values are pinned by the value test.
#[test]
fn exit_map_native_to_abi_remap_matches_c_header() {
    let header = include_str!("../../../ebpf/native/instance_epoch.h");
    let native = |name: &str| -> u64 {
        let line = header
            .lines()
            .find(|line| {
                line.strip_prefix("#define ").is_some_and(|rest| {
                    rest.starts_with(name) && rest[name.len()..].starts_with(' ')
                })
            })
            .unwrap_or_else(|| panic!("{name} missing from instance_epoch.h"));
        let shift: u32 = line
            .split("<<")
            .nth(1)
            .expect("native record bit is a left shift")
            .trim()
            .trim_end_matches(')')
            .parse()
            .expect("numeric shift");
        1u64 << shift
    };
    assert_eq!(native("INST_RECORD_SHARED_MM"), instance::RECORD_SHARED_MM);
    assert_eq!(native("INST_RECORD_OVERFLOW"), instance::RECORD_OVERFLOW);
    assert_eq!(native("INST_RECORD_OBSERVER"), instance::RECORD_OBSERVER);
    assert_eq!(
        native("INST_RECORD_LOCAL_FAULT"),
        instance::RECORD_LOCAL_FAULT
    );
    assert_eq!(
        u64::from(DISCOVERY_STATUS_EXIT_MAP_SHARED_MM),
        instance::RECORD_SHARED_MM << 1
    );
    assert_eq!(
        u64::from(DISCOVERY_STATUS_EXIT_MAP_OVERFLOW),
        instance::RECORD_OVERFLOW << 1
    );
    assert_eq!(
        u64::from(DISCOVERY_STATUS_EXIT_MAP_LOCAL_FAULT),
        instance::RECORD_LOCAL_FAULT << 1
    );
}

#[test]
fn exec_exe_identity_abi_pointers_shape() {
    // 6.14 Option B RED: an EXEC may carry the raw exe (s_dev,
    // i_ino) pair in pointers[0..2] when extensive mode is armed.
    // The pair is data: any value validates, the tail stays zero,
    // and every other EXEC rule is unchanged.
    let mut present = discovery_record(DISCOVERY_KIND_EXEC);
    present.pointers[0] = 0x103_00001;
    present.pointers[1] = 802;
    assert!(valid_discovery_record(&present));
    let mut tail = discovery_record(DISCOVERY_KIND_EXEC);
    tail.pointers[2] = 1;
    assert!(!valid_discovery_record(&tail));
    let absent = discovery_record(DISCOVERY_KIND_EXEC);
    assert!(valid_discovery_record(&absent));
}
