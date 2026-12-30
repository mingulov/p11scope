
#[test]
fn track_short_lived_bit_arms_detailed_scopes_only() {
    // 6.14 Option B RED: the extensive-mode bit is orthogonal to
    // scope and policy on detailed objects, and refused by the
    // inventory-only exact config (Detailed-only arming).
    for scope in [FLAG_PID_FILTER, FLAG_CGROUP_FILTER, FLAG_SYSTEM_FILTER] {
        for policy in [
            FLAG_POLICY_ALLOWLISTED,
            FLAG_POLICY_UNSAFE_UNVALIDATED_METADATA,
            FLAG_POLICY_AGGREGATE,
        ] {
            assert!(
                valid_config(scope | policy | FLAG_TRACK_SHORT_LIVED),
                "scope {scope:#x}"
            );
        }
    }
    assert!(!valid_inventory_config(
        FLAG_POLICY_INVENTORY | FLAG_TRACK_SHORT_LIVED
    ));
}

#[test]
fn count_only_armed_bit_rides_detailed_configs_only() {
    // Count-only arming: the bit rides every Detailed scope +
    // policy combination (the BPF entry gates its switch read on
    // it), and both inventory gates refuse it (no switch there).
    assert_eq!(FLAG_COUNT_ONLY_ARMED, 1 << 9);
    for scope in [FLAG_PID_FILTER, FLAG_CGROUP_FILTER, FLAG_SYSTEM_FILTER] {
        for policy in [
            FLAG_POLICY_ALLOWLISTED,
            FLAG_POLICY_UNSAFE_UNVALIDATED_METADATA,
            FLAG_POLICY_AGGREGATE,
        ] {
            assert!(valid_config(scope | policy), "scope {scope:#x}");
            assert!(
                valid_config(scope | policy | FLAG_COUNT_ONLY_ARMED),
                "armed scope {scope:#x}"
            );
        }
        assert!(!valid_inventory_config(
            FLAG_POLICY_INVENTORY | scope | FLAG_COUNT_ONLY_ARMED
        ));
        assert!(!valid_inventory_config_exact(
            FLAG_POLICY_INVENTORY | scope | FLAG_COUNT_ONLY_ARMED
        ));
    }
}

#[test]
fn inventory_config_accepts_exe_identity_bit_with_one_scope() {
    // Unidentified-caller executables: inventory-callers captures arm the extensive bit for
    // the EXEC exe-identity read (the EXEC ticket rides the record
    // already, so the join needs no new kernel state). The bit stays
    // orthogonal to scope; without a scope, or beside an unknown
    // bit, the config still refuses.
    for scope in [FLAG_PID_FILTER, FLAG_CGROUP_FILTER, FLAG_SYSTEM_FILTER] {
        assert!(
            valid_inventory_config(FLAG_POLICY_INVENTORY | scope | FLAG_TRACK_SHORT_LIVED),
            "scope {scope:#x}"
        );
    }
    assert!(!valid_inventory_config(
        FLAG_POLICY_INVENTORY | FLAG_TRACK_SHORT_LIVED
    ));
    assert!(!valid_inventory_config(
        FLAG_POLICY_INVENTORY | FLAG_SYSTEM_FILTER | FLAG_TRACK_SHORT_LIVED | FLAG_PAUSE_ENABLED
    ));
}

#[test]
fn inventory_config_exact_refuses_exe_identity_bit() {
    // Non-Callers inventory builds keep the exact compares: one
    // scope plus the inventory policy, nothing else. The
    // exe-identity bit never arms there, so it never validates
    // there either — the Callers gate above is its only home.
    for scope in [FLAG_PID_FILTER, FLAG_CGROUP_FILTER, FLAG_SYSTEM_FILTER] {
        assert!(
            valid_inventory_config_exact(FLAG_POLICY_INVENTORY | scope),
            "scope {scope:#x}"
        );
        assert!(
            !valid_inventory_config_exact(FLAG_POLICY_INVENTORY | scope | FLAG_TRACK_SHORT_LIVED),
            "scope {scope:#x} with the exe-identity bit"
        );
    }
    assert!(!valid_inventory_config_exact(
        FLAG_POLICY_INVENTORY | FLAG_TRACK_SHORT_LIVED
    ));
    assert!(!valid_inventory_config_exact(
        FLAG_POLICY_INVENTORY | FLAG_SYSTEM_FILTER | FLAG_PAUSE_ENABLED
    ));
}

#[test]
fn discovery_producer_decisions_cover_the_finite_edges() {
    assert_eq!(
        discovery_table_slots(DISCOVERY_KIND_FUNCTION_LIST_RETURN, 2, 0),
        68
    );
    assert_eq!(
        discovery_table_slots(DISCOVERY_KIND_FUNCTION_LIST_RETURN, 2, 40),
        68
    );
    assert_eq!(
        discovery_table_slots(DISCOVERY_KIND_INTERFACE_LIST_ELEMENT_RETURN, 3, 1),
        92
    );
    assert_eq!(
        discovery_table_slots(DISCOVERY_KIND_INTERFACE_RETURN, 3, 2),
        104
    );
    assert_eq!(
        discovery_table_slots(DISCOVERY_KIND_INTERFACE_RETURN, 4, 0),
        68
    );
    assert_eq!(discovery_table_slots(DISCOVERY_KIND_EXEC, 3, 2), 0);
    assert_eq!(discovery_usable_prefix(false, 104), 104);
    assert_eq!(discovery_usable_prefix(true, 67), 67);

    assert!(!valid_loader_cookie(0));
    assert!(!valid_loader_cookie(1));
    assert!(valid_loader_cookie((LOADER_STATE_ABSENT_SENTINEL << 9) | 7));
    assert!(valid_loader_cookie(LOADER_STATE_PRESENT | 7));

    assert!(!discovery_pause_enabled(false, FLAG_PAUSE_ENABLED, 7));
    assert!(!discovery_pause_enabled(true, 0, 7));
    assert!(!discovery_pause_enabled(true, FLAG_PAUSE_ENABLED, 0));
    assert!(discovery_pause_enabled(true, FLAG_PAUSE_ENABLED, 7));
    assert!(!discovery_pause_coalesced(PAUSE_ARMED, false));
    assert!(!discovery_pause_coalesced(PAUSE_REQUESTED, true));
    assert!(discovery_pause_coalesced(PAUSE_REQUESTED, false));

    assert!(!discovery_state_take_failed(true, true));
    assert!(discovery_state_take_failed(false, true));
    assert!(discovery_state_take_failed(true, false));
}

#[test]
fn member_stop_shapes_are_fixed() {
    assert_eq!(core::mem::size_of::<MemberFileKey>(), 16);
    assert_eq!(core::mem::size_of::<MemberStop>(), 40);
    assert_eq!(core::mem::offset_of!(MemberStop, hook_ts_ns), 16);
    assert_eq!(core::mem::offset_of!(MemberStop, vm_start), 24);
    assert_eq!(core::mem::offset_of!(MemberStop, vm_end), 32);
    assert_eq!(core::mem::size_of::<MemberStopConfig>(), 12);
    assert_eq!(core::mem::offset_of!(MemberStopConfig, exempt_tgid), 4);
    assert_eq!(core::mem::offset_of!(MemberStopConfig, ask_tid), 8);
    assert_eq!(core::mem::size_of::<MemberFileAnswer>(), 32);
    assert_eq!(core::mem::offset_of!(MemberFileAnswer, vm_start), 16);
}

/// A legacy acquisition describes the common ordinal catalog, independently
/// of the provider's version bytes, including sparse and empty tables.
#[test]
fn discovery_legacy_acquisition_width_ignores_version_metadata() {
    for (major, minor) in [
        (0, 0),
        (2, 0),
        (2, 40),
        (3, 0),
        (3, 1),
        (3, 2),
        (4, 0),
        (255, 255),
    ] {
        assert_eq!(
            discovery_table_slots(DISCOVERY_KIND_FUNCTION_LIST_RETURN, major, minor),
            68,
            "{major}.{minor}"
        );
    }
}

/// Unrecognized metadata cannot erase the common prefix of a standard
/// interface; recognized extension hints stay within the known catalog.
#[test]
fn discovery_interface_acquisition_keeps_common_slots_for_unknown_metadata() {
    for (major, minor, expected) in [
        (0, 0, 68),
        (2, 0, 68),
        (2, 40, 68),
        (3, 0, 92),
        (3, 1, 92),
        (3, 2, 104),
        (3, 3, 104),
        (4, 0, 68),
        (255, 255, 68),
    ] {
        for kind in [
            DISCOVERY_KIND_INTERFACE_LIST_ELEMENT_RETURN,
            DISCOVERY_KIND_INTERFACE_RETURN,
        ] {
            assert_eq!(
                discovery_table_slots(kind, major, minor),
                expected,
                "{major}.{minor}"
            );
        }
    }
}

#[test]
fn discovery_state_take_scope_loss_is_counted_only_after_a_successful_take() {
    assert!(discovery_state_take_scope_lost(true, true, false));
    assert!(!discovery_state_take_scope_lost(true, true, true));
    assert!(!discovery_state_take_scope_lost(false, true, false));
    assert!(!discovery_state_take_scope_lost(true, false, false));
}

#[test]
fn interface_continuation_packs_decodes_and_progresses() {
    assert_eq!(TAIL_CALLS_INTERFACE_WORKER_SLOT, 0);
    assert_eq!(TAIL_CALLS_TEMPLATE_SECOND_SLOT, 1);
    assert_eq!(PAIR_CALLS_SECOND_SLOT, 0);
    assert_eq!(PAIR_CALLS_ENTRIES, 1);
    let symbol_id = 0x00ab_cdef;
    assert_eq!(
        interface_continuation_pack(1, 0, symbol_id),
        Some((u64::from(symbol_id) << 40) | (1u64 << 8))
    );
    assert_eq!(
        interface_continuation_pack(16, 15, symbol_id),
        Some((u64::from(symbol_id) << 40) | (16u64 << 8) | 15)
    );
    assert_eq!(
        interface_continuation_pack(17, 0, symbol_id),
        Some((u64::from(symbol_id) << 40) | (17u64 << 8))
    );
    assert_eq!(
        interface_continuation_pack(u64::from(u32::MAX), 0, symbol_id),
        Some((u64::from(symbol_id) << 40) | (u64::from(u32::MAX) << 8))
    );
    assert_eq!(
        interface_continuation_pack(u64::MAX, 15, symbol_id),
        Some((u64::from(symbol_id) << 40) | (u64::from(u32::MAX) << 8) | 15)
    );
    assert_eq!(interface_continuation_pack(1, 0, 0), None);
    assert_eq!(interface_continuation_pack(1, 0, 0x0100_0000), None);

    assert_eq!(
        interface_continuation_unpack(interface_continuation_pack(1, 0, symbol_id).unwrap()),
        Some((1, 0, symbol_id))
    );
    assert_eq!(
        interface_continuation_unpack(interface_continuation_pack(16, 15, symbol_id).unwrap()),
        Some((16, 15, symbol_id))
    );
    assert_eq!(
        interface_continuation_unpack(interface_continuation_pack(17, 15, symbol_id).unwrap()),
        Some((17, 15, symbol_id))
    );
    assert_eq!(
        interface_continuation_unpack(
            interface_continuation_pack(u64::MAX, 15, symbol_id).unwrap()
        ),
        Some((u32::MAX, 15, symbol_id))
    );
    assert_eq!(
        interface_continuation_unpack(interface_continuation_pack(1, 15, symbol_id).unwrap()),
        None
    );
    assert_eq!(
        interface_continuation_unpack(interface_continuation_pack(16, 16, symbol_id).unwrap()),
        None
    );
    assert_eq!(
        interface_continuation_unpack(interface_continuation_pack(0, 0, symbol_id).unwrap()),
        None
    );
    assert_eq!(interface_continuation_unpack(1u64 << 40), None);

    assert_eq!(
        interface_continuation_next(interface_continuation_pack(1, 0, symbol_id).unwrap()),
        None
    );
    assert_eq!(
        interface_continuation_next(interface_continuation_pack(16, 14, symbol_id).unwrap()),
        Some(interface_continuation_pack(16, 15, symbol_id).unwrap())
    );
    assert_eq!(
        interface_continuation_next(interface_continuation_pack(16, 15, symbol_id).unwrap()),
        None
    );
    assert_eq!(
        interface_continuation_next(interface_continuation_pack(17, 15, symbol_id).unwrap()),
        None
    );
}

/// Mutation caught: reordering a counter silently assigns one kernel loss
/// class to the wrong userspace evidence owner.
#[test]
fn discovery_counter_and_status_values_are_frozen() {
    assert_eq!(DISCOVERY_KIND_FUNCTION_LIST_RETURN, 1);
    assert_eq!(DISCOVERY_KIND_INTERFACE_LIST_ELEMENT_RETURN, 2);
    assert_eq!(DISCOVERY_KIND_LOADER, 3);
    assert_eq!(DISCOVERY_KIND_INTERFACE_RETURN, 4);
    assert_eq!(DISCOVERY_KIND_EXEC, 5);
    assert_eq!(DISCOVERY_KIND_LEADER_EXIT, 6);
    assert_eq!(DISCOVERY_KIND_LEADER_EXIT_MAPPINGS, 7);
    assert_eq!(DISCOVERY_NAME_NA, 0);
    assert_eq!(DISCOVERY_NAME_EXACT_STANDARD, 1);
    assert_eq!(DISCOVERY_NAME_OTHER, 2);
    assert_eq!(DISCOVERY_NAME_NULL, 3);
    assert_eq!(DISCOVERY_NAME_UNREADABLE, 4);
    assert_eq!(DISCOVERY_STATUS_READ_FAILURE, 0x01);
    assert_eq!(DISCOVERY_STATUS_COALESCED_NO_HELPER, 0x02);
    assert_eq!(DISCOVERY_STATUS_LOADER_CONTEXT_INVALID, 0x04);
    assert_eq!(DISCOVERY_STATUS_EXIT_MAP_SHARED_MM, 0x08);
    assert_eq!(DISCOVERY_STATUS_EXIT_MAP_OVERFLOW, 0x10);
    assert_eq!(DISCOVERY_STATUS_EXIT_MAP_LOCAL_FAULT, 0x20);
    assert_eq!(DISCOVERY_STATUS_EXIT_MAP_HOOKS_REFUSED, 0x40);
    assert_eq!(PAUSE_ARMED, 1);
    assert_eq!(PAUSE_REQUESTED, 2);
    assert_eq!(COALESCED_NO_HELPER_RC, i64::MIN);
    assert_eq!(DISCOVERY_COUNTER_RING_LOSS, 0);
    assert_eq!(DISCOVERY_COUNTER_EXPORT_STATE_FAILURES, 1);
    assert_eq!(DISCOVERY_COUNTER_EXPORT_BOUNDED_READ_FAILURES, 2);
    assert_eq!(DISCOVERY_COUNTER_LOADER_HITS, 3);
    assert_eq!(DISCOVERY_COUNTER_LOADER_STATE_READ_FAILURES, 4);
    assert_eq!(DISCOVERY_COUNTER_CELLS, 5);
    assert_eq!(PRODUCED_DISCOVERY, 0);
    assert_eq!(PRODUCED_EVENTS, 1);
    assert_eq!(PRODUCED_INFO, 2);
    assert_eq!(PRODUCED_CELLS, 3);
}

/// Keymeta Task 7 (spec §17.4): the INFO ring joins the produced
/// cross-check as cell 2. RED-a: the cell does not exist yet.
#[test]
fn produced_cells_count_discovery_events_and_info() {
    assert_eq!(PRODUCED_INFO, 2);
    assert_eq!(PRODUCED_CELLS, 3);
}

/// Keymeta Task 7 (spec §17.4): the `INFO_EVIDENCE` cells —
/// insert failures, unmatched returns, nested overwrites,
/// stash mismatches, INFO ring losses and abandoned in-flight
/// calls — never silent, never folded into EVIDENCE.
#[test]
fn info_evidence_cells_pin_the_six_counters() {
    assert_eq!(INFO_EVIDENCE_INSERT_FAILURES, 0);
    assert_eq!(INFO_EVIDENCE_UNMATCHED_RETURNS, 1);
    assert_eq!(INFO_EVIDENCE_NESTED_OVERWRITES, 2);
    assert_eq!(INFO_EVIDENCE_STASH_MISMATCHES, 3);
    assert_eq!(INFO_EVIDENCE_RING_LOSS, 4);
    assert_eq!(INFO_EVIDENCE_ABANDONED_CALLS, 5);
    assert_eq!(INFO_EVIDENCE_CELLS, 6);
}

fn discovery_record(kind: u8) -> DiscoveryRecord {
    let mut record: DiscoveryRecord = unsafe { core::mem::zeroed() };
    record.kind = kind;
    record.pid_tgid = (17u64 << 32) | 17;
    record
}

fn function_list_record() -> DiscoveryRecord {
    let mut record = discovery_record(DISCOVERY_KIND_FUNCTION_LIST_RETURN);
    record.table_ptr = 0x1000;
    record.symbol_id = 1;
    record
}

/// A failed next-word read must not erase words the probe already read,
/// including an observed NULL between two non-NULL target words.
#[test]
fn discovery_failed_read_preserves_completed_pointer_words() {
    for completed in [1, 3, 67, 68, 91, 92, 103] {
        assert_eq!(discovery_usable_prefix(true, completed), completed);
    }
    let mut record = function_list_record();
    record.version_major = 3;
    record.version_minor = 2;
    record.status_flags = DISCOVERY_STATUS_READ_FAILURE;
    record.pointers_attempted = 4;
    record.completed_prefix = 3;
    record.usable_n = 3;
    record.pointers[0] = 0x2000;
    record.pointers[2] = 0x3000;
    assert!(valid_discovery_record(&record));
    assert_eq!(record.pointers[1], 0, "the middle NULL was read");

    for usable in [0, 1, 2, 4] {
        record.usable_n = usable;
        assert!(!valid_discovery_record(&record), "usable={usable}");
    }
    record.usable_n = 3;
    record.pointers[3] = 0x4000;
    assert!(
        !valid_discovery_record(&record),
        "an unread trailing word cannot be transported as observed"
    );
}

/// Interface classification still bounds the carried data: partial standard
/// tables survive, while a nonstandard name cannot acquire a raw prefix.
#[test]
fn discovery_failed_interface_read_keeps_prefix_and_name_guards() {
    let mut listed = discovery_record(DISCOVERY_KIND_INTERFACE_LIST_ELEMENT_RETURN);
    listed.symbol_id = 2;
    listed.announced_count = 1;
    listed.table_ptr = 0x1000;
    listed.name_class = DISCOVERY_NAME_EXACT_STANDARD;
    listed.status_flags = DISCOVERY_STATUS_READ_FAILURE;
    listed.version_major = 3;
    listed.version_minor = 2;
    listed.pointers_attempted = 69;
    listed.completed_prefix = 68;
    listed.usable_n = 68;
    listed.pointers[67] = 0x2000;
    assert!(valid_discovery_record(&listed));
    listed.name_class = DISCOVERY_NAME_OTHER;
    assert!(!valid_discovery_record(&listed));

    let mut selected = discovery_record(DISCOVERY_KIND_INTERFACE_RETURN);
    selected.binding_id = 9;
    selected.case_id = DISCOVERY_NAME_EXACT_STANDARD;
    selected.interface_index = DISCOVERY_VERSION_NULL;
    selected.name_class = DISCOVERY_NAME_EXACT_STANDARD;
    selected.selection_version_class = DISCOVERY_VERSION_OTHER;
    selected.table_ptr = 0x1000;
    selected.status_flags = DISCOVERY_STATUS_READ_FAILURE;
    selected.pointers_attempted = 4;
    selected.completed_prefix = 3;
    selected.usable_n = 3;
    selected.pointers[2] = 0x2000;
    assert!(valid_discovery_record(&selected));
    selected.name_class = DISCOVERY_NAME_OTHER;
    assert!(!valid_discovery_record(&selected));
}

/// A size question carries the process, the time and the hook symbol only:
/// any other payload word — a count, a table address, list content — stays
/// invalid.
#[test]
fn discovery_size_question_carries_only_its_symbol() {
    let mut asked = discovery_record(DISCOVERY_KIND_INTERFACE_LIST_SIZE);
    asked.symbol_id = 2;
    assert!(valid_discovery_record(&asked));
    asked.symbol_id = 0;
    assert!(!valid_discovery_record(&asked));
    asked.symbol_id = 2;
    for mutate in [
        |value: &mut DiscoveryRecord| value.table_ptr = 1,
        |value: &mut DiscoveryRecord| value.interface_flags = 1,
        |value: &mut DiscoveryRecord| value.pointers[0] = 1,
        |value: &mut DiscoveryRecord| value.case_id = 1,
        |value: &mut DiscoveryRecord| value.interface_index = 1,
        |value: &mut DiscoveryRecord| value.name_class = DISCOVERY_NAME_OTHER,
        |value: &mut DiscoveryRecord| value.status_flags = DISCOVERY_STATUS_READ_FAILURE,
        |value: &mut DiscoveryRecord| value.usable_n = 1,
        |value: &mut DiscoveryRecord| value.pointers_attempted = 1,
        |value: &mut DiscoveryRecord| value.completed_prefix = 1,
        |value: &mut DiscoveryRecord| value.version_major = 3,
        |value: &mut DiscoveryRecord| value.version_minor = 2,
        |value: &mut DiscoveryRecord| value.selection_version_class = DISCOVERY_VERSION_OTHER,
        |value: &mut DiscoveryRecord| value.announced_count = 1,
        |value: &mut DiscoveryRecord| value.return_rv = 1,
        |value: &mut DiscoveryRecord| value.request_flags = 1,
        |value: &mut DiscoveryRecord| value.binding_id = 1,
        |value: &mut DiscoveryRecord| value.send_signal_rc = 1,
        |value: &mut DiscoveryRecord| value.send_signal_rc = COALESCED_NO_HELPER_RC,
    ] {
        let mut value = asked;
        mutate(&mut value);
        assert!(!valid_discovery_record(&value));
    }
}

/// A legacy record cannot carry more words than its producer can acquire;
/// interface records retain their larger transport capacity.
#[test]
fn discovery_export_prefix_respects_acquisition_capacity() {
    for (words, expected) in [(68, true), (69, false), (104, false)] {
        let mut record = function_list_record();
        record.version_major = 255;
        record.version_minor = 255;
        record.pointers_attempted = words;
        record.completed_prefix = words;
        record.usable_n = words;
        record.pointers[usize::from(words) - 1] = 0x2000;
        assert_eq!(valid_discovery_record(&record), expected, "legacy {words}");
    }

    let mut record = function_list_record();
    record.pointers_attempted = 69;
    record.completed_prefix = 68;
    record.usable_n = 68;
    record.status_flags = DISCOVERY_STATUS_READ_FAILURE;
    record.pointers[67] = 0x2000;
    assert!(!valid_discovery_record(&record), "attempted-only overflow");

    record.kind = DISCOVERY_KIND_INTERFACE_LIST_ELEMENT_RETURN;
    record.symbol_id = 2;
    record.announced_count = 1;
    record.name_class = DISCOVERY_NAME_EXACT_STANDARD;
    record.status_flags = 0;
    record.pointers_attempted = 104;
    record.completed_prefix = 104;
    record.usable_n = 104;
    record.pointers[103] = 0x3000;
    assert!(valid_discovery_record(&record), "full interface capacity");
    record.pointers_attempted = 105;
    assert!(
        !valid_discovery_record(&record),
        "interface capacity overflow"
    );
}

/// A finite native candidacy value must survive decoding without making
/// any other lifecycle payload admissible.
#[test]
fn exec_task_decoder_accepts_only_finite_classes_and_valid_leader_ids() {
    let mut record = discovery_record(DISCOVERY_KIND_EXEC);
    record.hook_ts_ns = 10;
    record.pid_tgid = (17u64 << 32) | 17;
    record.case_id = 1;
    assert!(
        valid_discovery_record(&record),
        "checked same-task EXEC candidacy must be decoded"
    );
    for class in [0, 1, 2] {
        record.case_id = class;
        assert!(valid_discovery_record(&record), "finite EXEC class {class}");
    }
    for class in 3..=u8::MAX {
        record.case_id = class;
        assert!(
            !valid_discovery_record(&record),
            "invalid EXEC class {class}"
        );
    }
    for ids in [0, 17, 17u64 << 32, (17u64 << 32) | 18, u64::MAX] {
        record.case_id = 1;
        record.pid_tgid = ids;
        assert!(!valid_discovery_record(&record), "invalid EXEC IDs {ids}");
    }
}

/// Literal wide boundaries (ADR identity-design P1.1): the old budget is
/// interior now; quota sits past 262,144, never at 16,384.
#[test]
fn exec_binding_id_accepts_literal_wide_boundaries() {
    for ticket in [16_385, 262_144] {
        let mut record = discovery_record(DISCOVERY_KIND_EXEC);
        record.binding_id = ticket;
        assert!(
            valid_discovery_record(&record),
            "literal accept ticket={ticket}"
        );
        assert_eq!(record.exec_task_ticket(), Some(ticket));
    }
    for ticket in [262_145, 1 << 32, u64::MAX] {
        let mut record = discovery_record(DISCOVERY_KIND_EXEC);
        record.binding_id = ticket;
        assert!(
            !valid_discovery_record(&record),
            "literal refuse ticket={ticket}"
        );
        assert_eq!(record.exec_task_ticket(), None);
    }
}

/// A bounded original task ticket is private EXEC transport, independent
/// of its finite same-task class; it never relaxes another payload field.
#[test]
fn exec_generation_ticket_is_bounded_and_kind_specific() {
    for class in 0..=2 {
        for ticket in [0, 1, IMAGE_IDENTITY_TICKET_LIMIT] {
            let mut record = discovery_record(DISCOVERY_KIND_EXEC);
            record.case_id = class;
            record.binding_id = ticket;
            assert!(
                valid_discovery_record(&record),
                "class={class} ticket={ticket}"
            );
            assert_eq!(record.exec_task_ticket(), (ticket != 0).then_some(ticket));
            record.status_flags = DISCOVERY_STATUS_COALESCED_NO_HELPER;
            record.send_signal_rc = COALESCED_NO_HELPER_RC;
            assert!(valid_discovery_record(&record));
            record.send_signal_rc = 0;
            assert!(!valid_discovery_record(&record));
        }
    }
    for ticket in [IMAGE_IDENTITY_TICKET_LIMIT + 1, 1 << 32, u64::MAX] {
        let mut record = discovery_record(DISCOVERY_KIND_EXEC);
        record.binding_id = ticket;
        assert!(
            !valid_discovery_record(&record),
            "noncanonical ticket={ticket}"
        );
        assert_eq!(record.exec_task_ticket(), None);
    }
    for kind in [DISCOVERY_KIND_LEADER_EXIT, DISCOVERY_KIND_LOADER] {
        let mut record = discovery_record(kind);
        record.binding_id = 1;
        assert!(!valid_discovery_record(&record), "wrong kind={kind}");
        assert_eq!(record.exec_task_ticket(), None);
    }
    let mut selection = discovery_record(DISCOVERY_KIND_INTERFACE_RETURN);
    selection.binding_id = IMAGE_IDENTITY_TICKET_LIMIT + 1;
    assert_eq!(
        selection.exec_task_ticket(),
        None,
        "kind4 is not an EXEC ticket"
    );
}

#[test]
fn exec_task_classification_requires_checked_equal_leader_and_user_dumpability() {
    let leader = (17u64 << 32) | 17;
    let maximum = i32::MAX as u64;
    for (old, current, dumpable, expected) in [
        (17, leader, 1, 1),
        (maximum, (maximum << 32) | maximum, 1, 1),
        (17, leader, 0, 0),
        (17, leader, 2, 0),
        (17, leader, u32::MAX, 0),
        (18, leader, 0, 2),
        (18, leader, 1, 2),
        (0, leader, 1, 0),
        (u64::MAX, leader, 1, 0),
        (1u64 << 32 | 17, leader, 1, 0),
        (i32::MAX as u64 + 1, leader, 1, 0),
        (17, 0, 1, 0),
        (17, 17, 1, 0),
        (17, 17u64 << 32, 1, 0),
        (17, (17u64 << 32) | 18, 1, 0),
        (17, (1u64 << 63) | (1u64 << 31), 1, 0),
        (u32::MAX as u64, u64::MAX, 1, 0),
    ] {
        assert_eq!(
            classify_exec_task(old, current, dumpable),
            expected,
            "old={old} current={current} dumpable={dumpable}"
        );
    }
}

#[test]
fn exec_task_decoder_retains_zero_payload_reserved_and_pause_contract() {
    let mutations: &[fn(&mut DiscoveryRecord)] = &[
        |r| r.table_ptr = 1,
        |r| r.interface_flags = 1,
        // 6.14 Option B (ratified Row A, owner 2026-10-29 item 5):
        // pointers[0..2] are the exe (s_dev, i_ino) data pair, not
        // reserved; the reserved tail starts at pointers[2].
        |r| r.pointers[2] = 1,
        |r| r.pointers[DISCOVERY_POINTERS - 1] = 1,
        |r| r.interface_index = 1,
        |r| r.name_class = 1,
        |r| r.status_flags = DISCOVERY_STATUS_READ_FAILURE,
        |r| r.usable_n = 1,
        |r| r.pointers_attempted = 1,
        |r| r.completed_prefix = 1,
        |r| r.version_major = 1,
        |r| r.version_minor = 1,
        |r| r.selection_version_class = 1,
        |r| r.reserved_zero[0] = 1,
        |r| r.symbol_id = 1,
        |r| r.announced_count = 1,
        |r| r.reserved_tail_zero[3] = 1,
        |r| r.return_rv = 1,
        |r| r.request_flags = 1,
        |r| r.binding_id = IMAGE_IDENTITY_TICKET_LIMIT + 1,
        |r| r.send_signal_rc = COALESCED_NO_HELPER_RC,
        |r| r.send_signal_rc = i64::MAX,
    ];
    for class in [0, 1, 2] {
        let mut record = discovery_record(DISCOVERY_KIND_EXEC);
        record.case_id = class;
        for mutate in mutations {
            let mut bad = record;
            mutate(&mut bad);
            assert!(!valid_discovery_record(&bad));
        }
        record.status_flags = DISCOVERY_STATUS_COALESCED_NO_HELPER;
        record.send_signal_rc = COALESCED_NO_HELPER_RC;
        assert!(valid_discovery_record(&record));
        record.send_signal_rc = 0;
        assert!(!valid_discovery_record(&record));
    }
    for class in 1..=u8::MAX {
        let mut exit = discovery_record(DISCOVERY_KIND_LEADER_EXIT);
        exit.case_id = class;
        assert!(!valid_discovery_record(&exit));
    }
}

/// Mutation caught: a malformed private value or phase-owned field reaches
/// Task 6 as if it were a structurally valid discovery fact.
#[test]
fn discovery_record_validation_is_finite_and_phase_local() {
    let mut export = function_list_record();
    export.version_major = 3;
    export.version_minor = 2;
    export.pointers[0] = 0x2000;
    export.usable_n = 1;
    export.pointers_attempted = 1;
    export.completed_prefix = 1;
    assert!(valid_discovery_record(&export));

    export.status_flags = DISCOVERY_STATUS_READ_FAILURE | DISCOVERY_STATUS_COALESCED_NO_HELPER;
    export.send_signal_rc = COALESCED_NO_HELPER_RC;
    assert!(valid_discovery_record(&export));
    export.send_signal_rc = 0;
    assert!(!valid_discovery_record(&export));
    export.send_signal_rc = COALESCED_NO_HELPER_RC;
    export.status_flags = DISCOVERY_STATUS_READ_FAILURE;
    assert!(!valid_discovery_record(&export));

    let mut non_loader_case = discovery_record(DISCOVERY_KIND_EXEC);
    non_loader_case.case_id = 3;
    assert!(!valid_discovery_record(&non_loader_case));

    let mut invalid_loader = discovery_record(DISCOVERY_KIND_LOADER);
    invalid_loader.status_flags = DISCOVERY_STATUS_LOADER_CONTEXT_INVALID;
    assert!(valid_discovery_record(&invalid_loader));
    invalid_loader.case_id = 1;
    assert!(!valid_discovery_record(&invalid_loader));

    let mut wrong_count = discovery_record(DISCOVERY_KIND_FUNCTION_LIST_RETURN);
    wrong_count.symbol_id = 1;
    wrong_count.announced_count = 1;
    assert!(!valid_discovery_record(&wrong_count));

    let mut interface = discovery_record(DISCOVERY_KIND_INTERFACE_LIST_ELEMENT_RETURN);
    interface.symbol_id = 2;
    interface.name_class = DISCOVERY_NAME_OTHER;
    interface.interface_index = 4;
    interface.announced_count = 4;
    assert!(!valid_discovery_record(&interface));
    interface.announced_count = 5;
    assert!(valid_discovery_record(&interface));

    let mut loader = discovery_record(DISCOVERY_KIND_LOADER);
    loader.table_ptr = 0x3000;
    loader.announced_count = 2;
    assert!(valid_discovery_record(&loader));
    loader.announced_count = 3;
    assert!(!valid_discovery_record(&loader));
}

/// The loader token word: zero (pre-existing records), 40-bit tokens
/// and old-format cookies all cross; garbage never does.
#[test]
fn loader_binding_accepts_zero_token_and_old_cookie_shapes() {
    let mut base = discovery_record(DISCOVERY_KIND_LOADER);
    base.table_ptr = 0x3000;
    for binding in [
        0,
        0x100,            // twin: delta-0 old cookie and gen-1 token coincide
        0x201,            // old absent cookie, context 2
        0x0080_0000_0000, // wide token-only: generation 2^31, slot 0
        0xffffffffff,     // widest token: generation 2^32 - 1, slot 255
        0xb00,            // old present cookie, delta 5
    ] {
        base.binding_id = binding;
        assert!(valid_discovery_record(&base), "binding={binding:#x}");
    }
}

#[test]
fn loader_binding_rejects_garbage_and_invalid_arm_pins_zero() {
    let mut base = discovery_record(DISCOVERY_KIND_LOADER);
    base.table_ptr = 0x3000;
    for binding in [0x1, 0xff, 0x1_0000_0000_0000, 0x0100_0000_0000] {
        base.binding_id = binding;
        assert!(!valid_discovery_record(&base), "binding={binding:#x}");
    }
    let mut invalid = discovery_record(DISCOVERY_KIND_LOADER);
    invalid.status_flags = DISCOVERY_STATUS_LOADER_CONTEXT_INVALID;
    assert!(valid_discovery_record(&invalid));
    invalid.binding_id = 0x100;
    assert!(!valid_discovery_record(&invalid));
}

#[test]
fn loader_pending_status_carries_a_token_shaped_word() {
    let mut pending = discovery_record(DISCOVERY_KIND_LOADER);
    pending.table_ptr = 0x3000;
    // 0x80 is DISCOVERY_STATUS_LOADER_ACK_PENDING, defined with the impl.
    pending.status_flags = 0x80;
    pending.binding_id = 0x100;
    assert!(valid_discovery_record(&pending));
    pending.binding_id = 0x1;
    assert!(!valid_discovery_record(&pending));
}

/// Mutation caught: an arbitrary 64-bit private value is accepted as a
/// helper return even though bpf_send_signal returns a signed 32-bit int.
#[test]
fn discovery_private_result_is_zero_sentinel_or_sign_extended_i32() {
    let mut record = function_list_record();
    for rc in [0, 1, -1, i64::from(i32::MAX), i64::from(i32::MIN)] {
        record.send_signal_rc = rc;
        assert!(valid_discovery_record(&record), "rc={rc}");
    }
    record.send_signal_rc = i64::from(i32::MAX) + 1;
    assert!(!valid_discovery_record(&record));
    record.send_signal_rc = i64::from(i32::MIN) - 1;
    assert!(!valid_discovery_record(&record));
    record.send_signal_rc = COALESCED_NO_HELPER_RC;
    assert!(!valid_discovery_record(&record));
    record.status_flags = DISCOVERY_STATUS_COALESCED_NO_HELPER;
    assert!(valid_discovery_record(&record));
}
