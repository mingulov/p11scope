
#[test]
fn selection_transport_round_trips_failures() {
    assert_eq!(
        [
            DISCOVERY_VERSION_NULL,
            DISCOVERY_VERSION_UNREADABLE,
            DISCOVERY_VERSION_V2_40,
            DISCOVERY_VERSION_V3_0,
            DISCOVERY_VERSION_V3_1,
            DISCOVERY_VERSION_V3_2,
            DISCOVERY_VERSION_OTHER,
        ],
        [0, 1, 2, 3, 4, 5, 6]
    );
    assert_eq!(discovery_version_class(3, 2), DISCOVERY_VERSION_V3_2);
    assert_eq!(discovery_version_class(0, 0), DISCOVERY_VERSION_OTHER);
    assert_eq!(discovery_version_class(9, 9), DISCOVERY_VERSION_OTHER);
    for request_name in [
        DISCOVERY_NAME_EXACT_STANDARD,
        DISCOVERY_NAME_OTHER,
        DISCOVERY_NAME_NULL,
        DISCOVERY_NAME_UNREADABLE,
    ] {
        for request_version in 0..=DISCOVERY_VERSION_OTHER {
            let mut record = discovery_record(DISCOVERY_KIND_INTERFACE_RETURN);
            record.binding_id = u64::MAX;
            record.case_id = request_name;
            record.interface_index = request_version;
            record.request_flags = u64::MAX;
            record.return_rv = u64::MAX;
            assert!(valid_discovery_record(&record));
        }
    }

    for result_name in [
        DISCOVERY_NAME_EXACT_STANDARD,
        DISCOVERY_NAME_OTHER,
        DISCOVERY_NAME_NULL,
        DISCOVERY_NAME_UNREADABLE,
    ] {
        let mut record = discovery_record(DISCOVERY_KIND_INTERFACE_RETURN);
        record.binding_id = u64::MAX;
        record.case_id = DISCOVERY_NAME_EXACT_STANDARD;
        record.interface_index = DISCOVERY_VERSION_V3_0;
        record.name_class = result_name;
        record.interface_flags = DISCOVERY_INTERFACE_FLAGS_OTHER;
        record.table_ptr = 0x1000;
        record.selection_version_class = DISCOVERY_VERSION_V3_0;
        record.status_flags = if result_name == DISCOVERY_NAME_UNREADABLE {
            DISCOVERY_STATUS_READ_FAILURE
        } else {
            0
        };
        if result_name == DISCOVERY_NAME_UNREADABLE {
            record.selection_version_class = DISCOVERY_VERSION_UNREADABLE;
        }
        assert!(valid_discovery_record(&record));
    }

    for result_version in 0..=DISCOVERY_VERSION_OTHER {
        let mut record = discovery_record(DISCOVERY_KIND_INTERFACE_RETURN);
        record.binding_id = u64::MAX;
        record.case_id = DISCOVERY_NAME_EXACT_STANDARD;
        record.interface_index = DISCOVERY_VERSION_V3_0;
        record.name_class = DISCOVERY_NAME_EXACT_STANDARD;
        record.table_ptr = if result_version == DISCOVERY_VERSION_NULL {
            0
        } else {
            0x1000
        };
        record.selection_version_class = result_version;
        record.status_flags = if matches!(
            result_version,
            DISCOVERY_VERSION_NULL | DISCOVERY_VERSION_UNREADABLE
        ) {
            DISCOVERY_STATUS_READ_FAILURE
        } else {
            0
        };
        assert!(valid_discovery_record(&record));
    }

    let mut record = discovery_record(DISCOVERY_KIND_INTERFACE_RETURN);
    record.binding_id = u64::MAX;
    record.case_id = DISCOVERY_NAME_EXACT_STANDARD;
    record.interface_index = DISCOVERY_VERSION_V3_0;
    record.name_class = DISCOVERY_NAME_EXACT_STANDARD;
    record.table_ptr = 0x1000;
    record.selection_version_class = DISCOVERY_VERSION_V3_0;
    record.version_major = 3;
    record.version_minor = 0;
    assert!(!valid_discovery_record(&record));

    record.binding_id = 0;
    assert!(!valid_discovery_record(&record));

    let mut walked = discovery_record(DISCOVERY_KIND_INTERFACE_RETURN);
    walked.binding_id = 1;
    walked.case_id = DISCOVERY_NAME_EXACT_STANDARD;
    walked.interface_index = DISCOVERY_VERSION_V3_0;
    walked.name_class = DISCOVERY_NAME_EXACT_STANDARD;
    walked.table_ptr = 0x2000;
    walked.selection_version_class = DISCOVERY_VERSION_V3_0;
    walked.pointers_attempted = 92;
    walked.completed_prefix = 92;
    walked.usable_n = 92;
    for (index, pointer) in walked.pointers[..92].iter_mut().enumerate() {
        *pointer = 0x3000 + index as u64;
    }
    assert!(valid_discovery_record(&walked));

    let mut bad = walked;
    bad.return_rv = 1;
    assert!(!valid_discovery_record(&bad));
    bad = walked;
    bad.return_rv = 1;
    bad.name_class = DISCOVERY_NAME_OTHER;
    assert!(!valid_discovery_record(&bad));
    bad = walked;
    bad.name_class = DISCOVERY_NAME_UNREADABLE;
    assert!(!valid_discovery_record(&bad));
    bad = walked;
    bad.selection_version_class = DISCOVERY_VERSION_UNREADABLE;
    assert!(!valid_discovery_record(&bad));
    bad.status_flags = 0;
    bad.selection_version_class = DISCOVERY_VERSION_V3_0;
    bad.table_ptr = 0;
    assert!(!valid_discovery_record(&bad));
    bad = walked;
    bad.symbol_id = 1;
    assert!(!valid_discovery_record(&bad));
}

#[test]
fn state_key_domains_separate_equal_pid_and_cookie() {
    let export = StateKey {
        pid_tgid: 7,
        attach_cookie: u64::MAX,
        domain: STATE_DOMAIN_EXPORT,
    };
    let selection = StateKey {
        domain: STATE_DOMAIN_SELECTION,
        ..export
    };
    assert_ne!(export, selection);
}

#[test]
fn export_cookies_separate_state_owners_and_preserve_the_hook_id() {
    let first = export_attach_cookie(7, 0, 0x00ab_cdef).unwrap();
    let other_object = export_attach_cookie(8, 0, 0x00ab_cdef).unwrap();
    let other_context = export_attach_cookie(7, 1, 0x00ab_cdef).unwrap();
    assert_eq!(
        decode_export_attach_cookie(first),
        Some((7, 0, 0x00ab_cdef))
    );
    assert_ne!(first, other_object);
    assert_ne!(first, other_context);
    let key = |attach_cookie| StateKey {
        pid_tgid: 9,
        attach_cookie,
        domain: STATE_DOMAIN_EXPORT,
    };
    assert_ne!(key(first), key(other_object));
    assert_ne!(key(first), key(other_context));
    assert_eq!(
        export_attach_cookie(0, u8::MAX, 1),
        Some(0x0000_0000_ff00_0001)
    );
    assert_eq!(
        export_attach_cookie(u32::MAX, u8::MAX, 0x00ff_ffff),
        Some(u64::MAX)
    );
    assert_eq!(export_attach_cookie(7, 0, 0), None);
    assert_eq!(export_attach_cookie(7, 0, 0x0100_0000), None);
    assert_eq!(decode_export_attach_cookie(0), None);
    assert_eq!(decode_export_attach_cookie(1u64 << 32), None);
    let (_, _, symbol_id) = decode_export_attach_cookie(first).unwrap();
    assert_eq!(
        interface_continuation_unpack(interface_continuation_pack(1, 0, symbol_id).unwrap()),
        Some((1, 0, 0x00ab_cdef))
    );
}

/// Mutation caught: a producer-owned field, finite status, prefix bound,
/// or required zero is silently accepted for the wrong record kind.
#[test]
fn discovery_kind_fields_and_bounds_are_structurally_exact() {
    let mut record = function_list_record();
    for status in [
        0,
        DISCOVERY_STATUS_READ_FAILURE,
        DISCOVERY_STATUS_COALESCED_NO_HELPER,
        DISCOVERY_STATUS_READ_FAILURE | DISCOVERY_STATUS_COALESCED_NO_HELPER,
    ] {
        record.status_flags = status;
        record.send_signal_rc = if status & DISCOVERY_STATUS_COALESCED_NO_HELPER != 0 {
            COALESCED_NO_HELPER_RC
        } else {
            0
        };
        record.usable_n = 0;
        assert!(valid_discovery_record(&record), "status={status:#x}");
    }
    record.status_flags = DISCOVERY_STATUS_LOADER_CONTEXT_INVALID;
    record.send_signal_rc = 0;
    assert!(!valid_discovery_record(&record));

    let mut malformed = function_list_record();
    malformed.reserved_zero[0] = 1;
    assert!(!valid_discovery_record(&malformed));
    malformed = function_list_record();
    malformed.reserved_tail_zero[3] = 1;
    assert!(!valid_discovery_record(&malformed));
    // Hostile result flags: every word outside {0, FORK_SAFE} is one class,
    // and a record carrying the raw word is refused.
    assert_eq!(interface_flags_class(0), DISCOVERY_INTERFACE_FLAGS_ZERO);
    assert_eq!(
        interface_flags_class(1),
        DISCOVERY_INTERFACE_FLAGS_FORK_SAFE
    );
    assert_eq!(interface_flags_class(2), DISCOVERY_INTERFACE_FLAGS_OTHER);
    for hostile in [3, 0x5345_4352_4554_2121, 1 << 63, u64::MAX] {
        assert_eq!(
            interface_flags_class(hostile),
            DISCOVERY_INTERFACE_FLAGS_OTHER
        );
        let mut raw = discovery_record(DISCOVERY_KIND_INTERFACE_LIST_ELEMENT_RETURN);
        raw.symbol_id = 2;
        raw.name_class = DISCOVERY_NAME_OTHER;
        raw.announced_count = 1;
        raw.interface_flags = hostile;
        assert!(
            !valid_discovery_record(&raw),
            "{hostile:#x} crossed the ring"
        );
        raw.interface_flags = interface_flags_class(hostile);
        assert!(valid_discovery_record(&raw));
    }
    for mutate in [
        |value: &mut DiscoveryRecord| value.case_id = 1,
        |value: &mut DiscoveryRecord| value.interface_index = 1,
        |value: &mut DiscoveryRecord| value.name_class = DISCOVERY_NAME_OTHER,
        |value: &mut DiscoveryRecord| value.interface_flags = 1,
        |value: &mut DiscoveryRecord| value.symbol_id = 0,
        |value: &mut DiscoveryRecord| value.announced_count = 1,
    ] {
        let mut value = function_list_record();
        mutate(&mut value);
        assert!(!valid_discovery_record(&value));
    }
    malformed = function_list_record();
    malformed.table_ptr = 0;
    assert!(!valid_discovery_record(&malformed));
    malformed.status_flags = DISCOVERY_STATUS_READ_FAILURE;
    assert!(valid_discovery_record(&malformed));

    malformed = function_list_record();
    malformed.pointers_attempted = 105;
    assert!(!valid_discovery_record(&malformed));
    malformed = function_list_record();
    malformed.pointers_attempted = 1;
    malformed.completed_prefix = 2;
    assert!(!valid_discovery_record(&malformed));
    malformed = function_list_record();
    malformed.pointers_attempted = 1;
    malformed.completed_prefix = 1;
    malformed.usable_n = 2;
    assert!(!valid_discovery_record(&malformed));
    malformed = function_list_record();
    malformed.pointers[1] = 7;
    assert!(!valid_discovery_record(&malformed));
    malformed = function_list_record();
    malformed.status_flags = DISCOVERY_STATUS_READ_FAILURE;
    malformed.usable_n = 0;
    malformed.pointers_attempted = 1;
    malformed.completed_prefix = 1;
    malformed.pointers[0] = 7;
    assert!(!valid_discovery_record(&malformed));

    let mut listed = discovery_record(DISCOVERY_KIND_INTERFACE_LIST_ELEMENT_RETURN);
    listed.symbol_id = 2;
    listed.name_class = DISCOVERY_NAME_OTHER;
    listed.interface_index = 15;
    listed.announced_count = 16;
    listed.interface_flags = 7;
    assert!(
        !valid_discovery_record(&listed),
        "a raw flags word never crosses the ring"
    );
    listed.interface_flags = DISCOVERY_INTERFACE_FLAGS_OTHER;
    assert!(valid_discovery_record(&listed));
    listed.interface_index = 16;
    assert!(!valid_discovery_record(&listed));
    listed.interface_index = 15;
    listed.announced_count = 15;
    assert!(!valid_discovery_record(&listed));

    let mut direct = discovery_record(DISCOVERY_KIND_INTERFACE_RETURN);
    direct.symbol_id = 0;
    direct.binding_id = 1;
    direct.case_id = DISCOVERY_NAME_EXACT_STANDARD;
    direct.interface_index = DISCOVERY_VERSION_NULL;
    direct.name_class = DISCOVERY_NAME_NULL;
    direct.interface_flags = 9;
    direct.status_flags = DISCOVERY_STATUS_READ_FAILURE;
    assert!(
        !valid_discovery_record(&direct),
        "a raw flags word never crosses the ring"
    );
    direct.interface_flags = DISCOVERY_INTERFACE_FLAGS_OTHER;
    assert!(valid_discovery_record(&direct));
    direct.interface_index = DISCOVERY_VERSION_OTHER + 1;
    assert!(!valid_discovery_record(&direct));
    direct.interface_index = 0;
    direct.announced_count = 1;
    assert!(!valid_discovery_record(&direct));

    let mut loader = discovery_record(DISCOVERY_KIND_LOADER);
    loader.table_ptr = 0x3000;
    loader.case_id = u8::MAX;
    for r_state in 0..=2 {
        loader.announced_count = r_state;
        assert!(valid_discovery_record(&loader));
    }
    loader.announced_count = 3;
    assert!(!valid_discovery_record(&loader));
    loader.announced_count = 0;
    loader.interface_flags = 1;
    assert!(!valid_discovery_record(&loader));

    let mut invalid_loader = discovery_record(DISCOVERY_KIND_LOADER);
    invalid_loader.status_flags = DISCOVERY_STATUS_LOADER_CONTEXT_INVALID;
    assert!(valid_discovery_record(&invalid_loader));
    for mutate in [
        |value: &mut DiscoveryRecord| value.table_ptr = 1,
        |value: &mut DiscoveryRecord| value.case_id = 1,
        |value: &mut DiscoveryRecord| value.announced_count = 1,
        |value: &mut DiscoveryRecord| value.send_signal_rc = 1,
    ] {
        let mut value = invalid_loader;
        mutate(&mut value);
        assert!(!valid_discovery_record(&value));
    }

    let mut exec = discovery_record(DISCOVERY_KIND_EXEC);
    assert!(valid_discovery_record(&exec));
    exec.status_flags = DISCOVERY_STATUS_COALESCED_NO_HELPER;
    exec.send_signal_rc = COALESCED_NO_HELPER_RC;
    assert!(valid_discovery_record(&exec));
    exec.table_ptr = 1;
    assert!(!valid_discovery_record(&exec));

    let mut exit = discovery_record(DISCOVERY_KIND_LEADER_EXIT);
    assert!(valid_discovery_record(&exit));
    exit.status_flags = DISCOVERY_STATUS_COALESCED_NO_HELPER;
    exit.send_signal_rc = COALESCED_NO_HELPER_RC;
    assert!(!valid_discovery_record(&exit));

    assert!(!valid_discovery_record(&discovery_record(0)));
    assert!(!valid_discovery_record(&discovery_record(8)));
}

/// Mutation caught: pause can be enabled for system scope or without
/// the scope filter that supplies the exact nonzero generation token.
/// (A cgroup scope supplies it through the owned child's PID_FILTER
/// row; see `pause_accepts_cgroup_beside_pid_while_system_stays_refused`.)
#[test]
fn pause_config_is_pid_or_cgroup_only() {
    assert!(valid_config(
        FLAG_PID_FILTER | FLAG_POLICY_ALLOWLISTED | FLAG_PAUSE_ENABLED
    ));
    assert!(valid_config(
        FLAG_CGROUP_FILTER | FLAG_POLICY_ALLOWLISTED | FLAG_PAUSE_ENABLED
    ));
    assert!(!valid_config(
        FLAG_SYSTEM_FILTER | FLAG_POLICY_ALLOWLISTED | FLAG_PAUSE_ENABLED
    ));
    assert!(!valid_config(FLAG_PAUSE_ENABLED | FLAG_POLICY_ALLOWLISTED));
}

/// Mutation caught: one test-only ring feature accidentally shrinks the
/// unrelated production event ring.
#[test]
fn discovery_ring_feature_changes_only_discovery() {
    #[cfg(not(feature = "small-discovery-ring"))]
    assert_eq!(DISCOVERY_BYTES, 2 * 1024 * 1024);
    #[cfg(feature = "small-discovery-ring")]
    {
        assert_eq!(DISCOVERY_BYTES, 4_096);
        assert_eq!(RING_BYTES, 32 * 1024 * 1024);
    }
}

/// The Inventory flavors compile an 8 MiB lifecycle ring (4 KiB under
/// the small-ring feature); Detailed keeps its 2 MiB constant above.
#[test]
fn inventory_lifecycle_ring_is_eight_mebibytes() {
    #[cfg(not(feature = "small-discovery-ring"))]
    assert_eq!(INVENTORY_DISCOVERY_BYTES, 8 * 1024 * 1024);
    #[cfg(feature = "small-discovery-ring")]
    assert_eq!(INVENTORY_DISCOVERY_BYTES, 4_096);
}
