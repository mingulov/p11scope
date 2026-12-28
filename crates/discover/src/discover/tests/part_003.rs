
#[test]
fn selection_bracket_rejects_synthetic_remap() {
    let first = maps::MapEntry {
        start: 0x1000,
        end: 0x2000,
        file_offset: 0,
        permissions: *b"r-xp",
        device: Device { major: 1, minor: 2 },
        inode: 3,
        raw_path: Some(b"/provider.so".to_vec()),
    };
    let mut remapped = first.clone();
    remapped.start = 0x3000;
    remapped.end = 0x4000;
    let result = selection_bracket(|| Ok(vec![first]), |_| Ok(7u8), || Ok(vec![remapped]));
    assert_eq!(result, Err(SelectionFailure::ProviderChanged));
}

#[test]
fn selection_bracket_refuses_invalid_snapshots() {
    let provider = maps::MapEntry {
        start: 0x1000,
        end: 0x2000,
        file_offset: 0,
        permissions: *b"r-xp",
        device: Device { major: 1, minor: 2 },
        inode: 3,
        raw_path: Some(b"/provider.so".to_vec()),
    };
    let anonymous = maps::MapEntry {
        start: 0x3000,
        end: 0x4000,
        file_offset: 0,
        permissions: *b"rw-p",
        device: Device { major: 0, minor: 0 },
        inode: 0,
        raw_path: None,
    };
    let overlap = maps::MapEntry {
        start: 0x3800,
        end: 0x4800,
        ..anonymous.clone()
    };
    let valid = vec![provider, anonymous];
    let invalid = vec![valid[0].clone(), valid[1].clone(), overlap];

    let reads = std::cell::Cell::new(0);
    let invalid_a = selection_bracket(
        || Ok(invalid.clone()),
        |_| {
            reads.set(reads.get() + 1);
            Ok(7u8)
        },
        || Ok(valid.clone()),
    );
    assert_eq!(invalid_a, Err(SelectionFailure::ProviderChanged));
    assert_eq!(reads.get(), 0, "invalid A must prevent dependent reads");

    let invalid_b = selection_bracket(|| Ok(valid.clone()), |_| Ok(7u8), || Ok(invalid.clone()));
    assert_eq!(invalid_b, Err(SelectionFailure::ProviderChanged));

    let both_invalid =
        selection_bracket(|| Ok(invalid.clone()), |_| Ok(7u8), || Ok(invalid.clone()));
    assert_eq!(both_invalid, Err(SelectionFailure::ProviderChanged));

    let stable = selection_bracket(|| Ok(valid.clone()), |_| Ok(7u8), || Ok(valid.clone()));
    assert_eq!(stable, Ok(7));
}

#[test]
fn selection_bracket_validation_overrides_absence_classifications() {
    let module_key = ObjectKey {
        device: Device { major: 1, minor: 2 },
        inode: 3,
    };
    let provider = maps::MapEntry {
        start: 0x1000,
        end: 0x2000,
        file_offset: 0,
        permissions: *b"r-xp",
        device: module_key.device,
        inode: module_key.inode,
        raw_path: Some(b"/provider.so".to_vec()),
    };
    let anonymous = maps::MapEntry {
        start: 0x3000,
        end: 0x4000,
        file_offset: 0,
        permissions: *b"rw-p",
        device: Device { major: 0, minor: 0 },
        inode: 0,
        raw_path: None,
    };
    let valid = vec![provider, anonymous.clone()];
    let invalid = vec![
        valid[0].clone(),
        anonymous.clone(),
        maps::MapEntry {
            start: 0x3800,
            end: 0x4800,
            ..anonymous
        },
    ];
    let mut objects = ObjectTable {
        module_key,
        approved: BTreeSet::new(),
        ids: BTreeMap::new(),
        records: Vec::new(),
        identify_spent: Rc::new(IdentifyBudget::default()),
    };

    let valid_table_absence = selection_bracket(
        || Ok(valid.clone()),
        |_| Err::<(), _>(SelectionFailure::UnreadableTable),
        || Ok(valid.clone()),
    );
    assert_eq!(valid_table_absence, Err(SelectionFailure::UnreadableTable));

    let invalid_b_table = selection_bracket(
        || Ok(valid.clone()),
        |_| Err::<(), _>(SelectionFailure::UnreadableTable),
        || Ok(invalid.clone()),
    );
    assert_eq!(invalid_b_table, Err(SelectionFailure::ProviderChanged));

    let valid_function_absence = selection_bracket(
        || Ok(valid.clone()),
        |index| {
            Ok(resolve_values(
                vec![("C_Test", 0x9000)],
                index,
                &mut objects,
            ))
        },
        || Ok(valid.clone()),
    );
    assert!(matches!(
        valid_function_absence.unwrap()[0].resolution,
        Resolution::Unmapped
    ));

    let invalid_b_function = selection_bracket(
        || Ok(valid.clone()),
        |index| {
            Ok(resolve_values(
                vec![("C_Test", 0x9000)],
                index,
                &mut objects,
            ))
        },
        || Ok(invalid.clone()),
    );
    assert_eq!(invalid_b_function, Err(SelectionFailure::ProviderChanged));
}

#[test]
fn selection_bracket_ignores_unrelated_anonymous_mapping_churn() {
    let provider = maps::MapEntry {
        start: 0x1000,
        end: 0x2000,
        file_offset: 0,
        permissions: *b"r-xp",
        device: Device { major: 1, minor: 2 },
        inode: 3,
        raw_path: Some(b"/provider.so".to_vec()),
    };
    let worker_stack = maps::MapEntry {
        start: 0x3000,
        end: 0x4000,
        file_offset: 0,
        permissions: *b"rw-p",
        device: Device { major: 0, minor: 0 },
        inode: 0,
        raw_path: None,
    };
    let result = selection_bracket(
        || Ok(vec![provider.clone(), worker_stack]),
        |_| Ok(7u8),
        || Ok(vec![provider.clone()]),
    );
    assert_eq!(result, Ok(7));
}

#[test]
fn selection_bracket_orders_snapshots_around_resolution() {
    let events = std::cell::RefCell::new(Vec::new());
    let result = selection_bracket(
        || {
            events.borrow_mut().push("a");
            Ok(Vec::new())
        },
        |_| {
            events.borrow_mut().push("read");
            Ok(7u8)
        },
        || {
            events.borrow_mut().push("b");
            Ok(Vec::new())
        },
    );
    assert_eq!(result.unwrap(), 7);
    assert_eq!(*events.borrow(), vec!["a", "read", "b"]);
}

#[test]
fn selection_inventory_indices_require_literal_pointer_equality() {
    let indices = selection_inventory_indices(&[Some(0x1000), Some(0x2000), Some(0x1000)], 0x3000);
    assert!(indices.is_empty());
    assert_eq!(
        selection_inventory_indices(&[Some(0x1000), Some(0x2000)], 0x2000),
        vec![1]
    );
}

#[test]
fn known_incomplete_selection_table_is_unreadable() {
    let table = SelectionTable {
        id: 0,
        version: Version { major: 3, minor: 0 },
        walk: WalkOutcome::Unreadable {
            detail: "short table".into(),
        },
        functions: vec![],
        semantic_authorized: false,
    };
    assert!(selection_table_incomplete(&table, false));
}

#[test]
fn selection_metadata_drift_preserves_real_words_but_changed_word_refuses() {
    #[repr(C)]
    struct Table {
        version: cryptoki_sys::CK_VERSION,
        functions: [usize; 104],
    }
    let mut table = Box::new(Table {
        version: cryptoki_sys::CK_VERSION { major: 3, minor: 2 },
        functions: [0; 104],
    });
    table.functions[0] = selection_metadata_drift_preserves_real_words_but_changed_word_refuses
        as *const () as usize;
    table.functions[103] = table.functions[0];
    let pointer = (&*table) as *const Table as usize;
    let memory = ProcessMemory::open().unwrap();
    let source = Ok(Surface::StandardInterface {
        version: table.version,
    });
    let snapshot = inventory_snapshot(&memory, pointer, source);
    assert_eq!(snapshot.values.len(), 104);
    table.version = cryptoki_sys::CK_VERSION {
        major: 2,
        minor: 40,
    };
    let diagnostic = confirm_selection_snapshot(&memory, pointer, &snapshot, Some((3, 2)))
        .expect("metadata drift does not invalidate identical function words")
        .unwrap();
    assert!(diagnostic.starts_with("version metadata changed:"));
    let mapping_entries = read_self_maps().unwrap();
    let mappings = validated_map_index(&mapping_entries).unwrap();
    let maps::Resolved::File { device, inode, .. } = mappings.resolve(table.functions[0] as u64)
    else {
        panic!("test code must be file-backed");
    };
    let module_key = ObjectKey { device, inode };
    let executable = small_owned_elf();
    let identity = identity_and_key(&executable, &IdentifyBudget::default())
        .unwrap()
        .1;
    let mut objects = ObjectTable::new(
        executable,
        module_key,
        identity,
        BTreeSet::from([module_key]),
        Rc::new(IdentifyBudget::default()),
    );
    let (observed, _) = selection_table_for(
        pointer,
        Version { major: 3, minor: 2 },
        &snapshot,
        &mappings,
        &mut objects,
    );
    assert_eq!(observed.functions.len(), 104);
    assert!(matches!(
        observed.functions[103].resolution,
        Resolution::Resolved { .. }
    ));
    table.functions[5] = 1;
    assert_eq!(
        confirm_selection_snapshot(&memory, pointer, &snapshot, Some((3, 2))),
        Err(SelectionFailure::ProviderChanged)
    );
    let invalid_snapshot = inventory_snapshot(&memory, pointer, source);
    table.functions[5] = 2;
    assert_eq!(
        confirm_selection_snapshot(&memory, pointer, &invalid_snapshot, Some((2, 40))),
        Err(SelectionFailure::ProviderChanged),
        "invalid observed words participate in coherence too"
    );
}

/// A table that ends in unmapped memory keeps the name of the first
/// function that could not be read, with and without a readable header.
#[test]
fn selection_table_detail_names_the_unreadable_function() {
    let page = unsafe { libc::sysconf(libc::_SC_PAGESIZE) as usize };
    let base = unsafe {
        libc::mmap(
            std::ptr::null_mut(),
            page * 2,
            libc::PROT_READ | libc::PROT_WRITE,
            libc::MAP_PRIVATE | libc::MAP_ANONYMOUS,
            -1,
            0,
        )
    };
    assert_ne!(base, libc::MAP_FAILED);
    let second = unsafe { base.cast::<u8>().add(page) };
    // Unmapped, not protected: /proc/self/mem reads through PROT_NONE.
    assert_eq!(unsafe { libc::munmap(second.cast(), page) }, 0);
    // The version word and five function words lie in front of the hole.
    let pointer = base as usize + page - 6 * std::mem::size_of::<usize>();
    let memory = ProcessMemory::open().unwrap();
    let entries = read_self_maps().unwrap();
    let mappings = validated_map_index(&entries).unwrap();
    let executable = small_owned_elf();
    let (key, identity) = identity_and_key(&executable, &IdentifyBudget::default()).unwrap();
    let mut objects = ObjectTable::new(
        executable,
        key,
        identity,
        BTreeSet::from([key]),
        Rc::new(IdentifyBudget::default()),
    );
    let version = cryptoki_sys::CK_VERSION {
        major: 2,
        minor: 40,
    };
    let sources: [Result<Surface, &str>; 2] = [
        Ok(Surface::LegacyFunctionList { version }),
        Err("header"),
    ];
    for source in sources {
        let header_known = source.is_ok();
        let snapshot = inventory_snapshot(&memory, pointer, source);
        assert_eq!(snapshot.values.len(), 5);
        let (table, _) = selection_table_for(
            pointer,
            Version {
                major: 2,
                minor: 40,
            },
            &snapshot,
            &mappings,
            &mut objects,
        );
        let WalkOutcome::Unreadable { detail } = table.walk else {
            panic!("the walk stops at the hole");
        };
        let named = "C_GetSlotInfo unreadable after 5 complete function words";
        if header_known {
            assert_eq!(detail, named);
        } else {
            assert_eq!(
                detail,
                format!("version header unreadable: metadata unavailable; functions: {named}")
            );
        }
    }
    assert_eq!(unsafe { libc::munmap(base, page) }, 0);
}
