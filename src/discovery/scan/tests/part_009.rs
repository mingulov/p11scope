
/// The scan-1 controller copy of Fedora 44's stock SoftHSM, read
/// read-only and never executed: it must carry the mislabelled {3,2}
/// 68-slot table this fix accepts. Skips cleanly where the copy is
/// absent; the synthetic tests above stay the positive. File bytes
/// hold unrelocated addends rather than runtime pointers, so the slot
/// contents are pinned through the file's own `R_X86_64_64`
/// relocations (which name each slot's target in 2.x order), while
/// decoding is covered synthetically.
#[test]
fn fedora_softhsm_copy_carries_a_mislabelled_68_slot_table() {
    use p11scope_manifest::identity::inspect_file_with_reader_exporting;
    use scopekit_heldfile::open_object;
    use std::os::unix::fs::FileExt as _;
    const LANE_COPY: &str = "/var/tmp/p11scope-ws-tmp/scan-1/libsofthsm2-fc44.so";
    const CONTROLLER_COPY: &str = "/var/tmp/p11scope-ws-tmp/fedora-inputs/libsofthsm2-fc44.so";
    const FEDORA_STOCK: &str = "/usr/lib64/pkcs11/libsofthsm2.so";
    // The table's virtual address in Fedora's build (the start of
    // `.data`). Translated to a file offset through the program
    // headers below; never used as a file offset directly.
    const TABLE_VADDR: u64 = 0xe7000;
    // The 2.x `CK_FUNCTION_LIST` width (`LEGACY_PREFIX_SLOTS`): the
    // number of slot relocations the Fedora table must carry.
    const TABLE_SLOTS: usize = 68;
    const EXPECTED_VERSION: u64 = 0x0203;
    const PT_LOAD: u32 = 1;
    const SHT_RELA: u32 = 4;
    const R_X86_64_64: u32 = 1;

    fn le16(bytes: &[u8], at: usize, what: &str) -> u16 {
        u16::from_le_bytes(
            bytes
                .get(at..at + 2)
                .unwrap_or_else(|| panic!("{what} at {at:#x} runs past the file"))
                .try_into()
                .expect("two bytes"),
        )
    }

    fn le32(bytes: &[u8], at: usize, what: &str) -> u32 {
        u32::from_le_bytes(
            bytes
                .get(at..at + 4)
                .unwrap_or_else(|| panic!("{what} at {at:#x} runs past the file"))
                .try_into()
                .expect("four bytes"),
        )
    }

    fn le64(bytes: &[u8], at: usize, what: &str) -> u64 {
        u64::from_le_bytes(
            bytes
                .get(at..at + 8)
                .unwrap_or_else(|| panic!("{what} at {at:#x} runs past the file"))
                .try_into()
                .expect("eight bytes"),
        )
    }

    // Translate a virtual address to a file offset through the
    // `PT_LOAD` program headers. The whole `len` bytes must be
    // file-backed (`p_filesz`, not `p_memsz`).
    fn file_offset_of(bytes: &[u8], vaddr: u64, len: u64) -> usize {
        // ELF64 header: e_phoff@0x20, e_phentsize@0x36, e_phnum@0x38.
        let phoff = le64(bytes, 0x20, "program header offset") as usize;
        let phentsize = le16(bytes, 0x36, "program header size") as usize;
        let phnum = le16(bytes, 0x38, "program header count") as usize;
        assert_eq!(phentsize, 56, "ELF64 program headers are 56 bytes");
        // p_type@0, p_offset@8, p_vaddr@16, p_filesz@32.
        for index in 0..phnum {
            let header = phoff + index * phentsize;
            if le32(bytes, header, "program header type") != PT_LOAD {
                continue;
            }
            let offset = le64(bytes, header + 8, "segment file offset");
            let start = le64(bytes, header + 16, "segment virtual address");
            let filesz = le64(bytes, header + 32, "segment file size");
            let end = start.checked_add(filesz).expect("segment range");
            let want_end = vaddr.checked_add(len).expect("table range");
            if start <= vaddr && want_end <= end {
                return (vaddr - start + offset) as usize;
            }
        }
        panic!("{vaddr:#x} (+{len:#x}) is not file-backed by any LOAD segment");
    }

    // Every RELA entry in the file as (address, type, symbol name),
    // resolving symbols through each RELA section's linked symbol
    // and string tables.
    fn rela_entries(bytes: &[u8]) -> Vec<(u64, u32, String)> {
        // ELF64 header: e_shoff@0x28, e_shentsize@0x3a, e_shnum@0x3c.
        let shoff = le64(bytes, 0x28, "section header offset") as usize;
        let shentsize = le16(bytes, 0x3a, "section header size") as usize;
        let shnum = le16(bytes, 0x3c, "section header count") as usize;
        assert_eq!(shentsize, 64, "ELF64 section headers are 64 bytes");
        // sh_type@4, sh_offset@24, sh_size@32, sh_link@40, sh_entsize@56.
        let mut out = Vec::new();
        for index in 0..shnum {
            let header = shoff + index * shentsize;
            if le32(bytes, header + 4, "section type") != SHT_RELA {
                continue;
            }
            let rela_off = le64(bytes, header + 24, "RELA section offset") as usize;
            let rela_size = le64(bytes, header + 32, "RELA section size") as usize;
            let link = le32(bytes, header + 40, "RELA symbol table link") as usize;
            let entsize = le64(bytes, header + 56, "RELA entry size") as usize;
            assert_eq!(entsize, 24, "ELF64 RELA entries are 24 bytes");
            assert_eq!(rela_size % 24, 0, "RELA size is a multiple of 24");
            assert!(link < shnum, "RELA links to section {link} of {shnum}");
            let symtab = shoff + link * shentsize;
            let sym_off = le64(bytes, symtab + 24, "symbol table offset") as usize;
            let sym_size = le64(bytes, symtab + 32, "symbol table size") as usize;
            let sym_entsize = le64(bytes, symtab + 56, "symbol entry size") as usize;
            assert_eq!(sym_entsize, 24, "ELF64 symbol entries are 24 bytes");
            let strlink = le32(bytes, symtab + 40, "string table link") as usize;
            assert!(
                strlink < shnum,
                "symtab links to section {strlink} of {shnum}"
            );
            let strtab = shoff + strlink * shentsize;
            let str_off = le64(bytes, strtab + 24, "string table offset") as usize;
            let str_size = le64(bytes, strtab + 32, "string table size") as usize;
            assert!(
                str_off
                    .checked_add(str_size)
                    .is_some_and(|end| end <= bytes.len()),
                "the string table fits the file"
            );
            for entry in 0..rela_size / 24 {
                let at = rela_off + entry * 24;
                let r_offset = le64(bytes, at, "relocation offset");
                let r_info = le64(bytes, at + 8, "relocation info");
                let sym = (r_info >> 32) as usize;
                let typ = (r_info & 0xffff_ffff) as u32;
                assert!(
                    sym < sym_size / 24,
                    "relocation symbol {sym} fits its table"
                );
                // st_name@0.
                let name_off = le32(bytes, sym_off + sym * 24, "symbol name offset") as usize;
                assert!(name_off < str_size, "symbol name offset fits its table");
                let tail = bytes
                    .get(str_off + name_off..)
                    .unwrap_or_else(|| panic!("symbol name at {name_off:#x} runs past the file"));
                let end = tail
                    .iter()
                    .position(|byte| *byte == 0)
                    .unwrap_or_else(|| panic!("symbol name at {name_off:#x} is unterminated"));
                let name = std::str::from_utf8(&tail[..end])
                    .unwrap_or_else(|_| panic!("symbol name at {name_off:#x} is UTF-8"))
                    .to_string();
                out.push((r_offset, typ, name));
            }
        }
        out
    }

    let path = match std::env::var("P11SCOPE_SCAN1_SOFTHSM") {
        Ok(path) if !path.is_empty() => {
            let path = PathBuf::from(path);
            assert!(
                path.is_file(),
                "P11SCOPE_SCAN1_SOFTHSM requires {} to exist",
                path.display()
            );
            path
        }
        _ => {
            let found = [LANE_COPY, CONTROLLER_COPY, FEDORA_STOCK]
                .into_iter()
                .map(PathBuf::from)
                .find(|path| path.is_file());
            let Some(path) = found else {
                eprintln!(
                    "SKIP fedora_softhsm_copy_carries_a_mislabelled_68_slot_table: \
                         reason=fedora-softhsm-copy-absent \
                         (set P11SCOPE_SCAN1_SOFTHSM to require it)"
                );
                return;
            };
            path
        }
    };
    let bytes =
        std::fs::read(&path).unwrap_or_else(|error| panic!("read {}: {error}", path.display()));
    assert_eq!(
        &bytes[..4],
        b"\x7fELF",
        "{} is an ELF object",
        path.display()
    );
    assert_eq!(bytes[4], 2, "{} is 64-bit", path.display());
    assert_eq!(bytes[5], 1, "{} is little-endian", path.display());
    assert_eq!(
        le16(&bytes, 18, "machine"),
        62,
        "{} is x86-64",
        path.display()
    );
    let table_len = 8 + TABLE_SLOTS * 8;
    let table_off = file_offset_of(&bytes, TABLE_VADDR, table_len as u64);
    assert!(
        table_off
            .checked_add(table_len)
            .is_some_and(|end| end <= bytes.len()),
        "{} is {} bytes; the Fedora table needs {table_len} bytes at file offset {table_off:#x}",
        path.display(),
        bytes.len()
    );
    let word = u64::from_le_bytes(
        bytes[table_off..table_off + 8]
            .try_into()
            .expect("eight version bytes"),
    );
    assert_eq!(
        word, EXPECTED_VERSION,
        "the Fedora table declares version 3.2"
    );
    let first_slot = TABLE_VADDR + 8;
    let past_slots = first_slot + (TABLE_SLOTS as u64) * 8;
    let mut slots: Vec<(u64, u32, String)> = rela_entries(&bytes)
        .into_iter()
        .filter(|(offset, _, _)| *offset >= first_slot && *offset < past_slots)
        .collect();
    slots.sort_by_key(|(offset, _, _)| *offset);
    assert_eq!(
        slots.len(),
        TABLE_SLOTS,
        "{} carries exactly {TABLE_SLOTS} slot relocations from {first_slot:#x}",
        path.display()
    );
    for (ordinal, (offset, typ, name)) in slots.iter().enumerate() {
        let want = first_slot + (ordinal as u64) * 8;
        assert_eq!(*offset, want, "slot {ordinal} relocation address");
        assert_eq!(*typ, R_X86_64_64, "slot {ordinal} ({name}) relocation type");
        let expected = function_name(ordinal)
            .unwrap_or_else(|| panic!("ordinal {ordinal} has a catalog name"));
        assert_eq!(*name, expected, "slot {ordinal} names its 2.x function");
    }
    let file =
        open_object(&path).unwrap_or_else(|error| panic!("open {}: {error}", path.display()));
    let inspected = inspect_file_with_reader_exporting(
        &file,
        |file, bytes, offset| file.read_at(bytes, offset),
        &["C_GetFunctionList", "C_GetInterface"],
    )
    .unwrap_or_else(|error| panic!("inspect {}: {error}", path.display()));
    let exported: Vec<&str> = inspected
        .exports
        .iter()
        .map(|(name, _)| name.as_str())
        .collect();
    assert!(
        exported.contains(&"C_GetFunctionList"),
        "{} must export C_GetFunctionList: {exported:?}",
        path.display()
    );
    assert!(
        !exported.contains(&"C_GetInterface"),
        "{} must not export C_GetInterface: {exported:?}",
        path.display()
    );
}

#[test]
fn dense_candidates_and_interfaces_stop_at_capture_caps() {
    let maps = parse_maps(
        b"1000-3000 r-xp 00000000 08:01 7 /lib/provider.so\n\
              7000-80000 r--p 00001000 08:01 7 /lib/provider.so\n",
    )
    .unwrap();
    let map_index = MapIndex::new(&maps).unwrap();
    let table_len = 8 + 104 * 8;
    let mut snapshot = vec![0u8; 513 * table_len];
    for table in 0..513 {
        let base = table * table_len;
        snapshot[base..base + 8].copy_from_slice(&0x0203u64.to_ne_bytes());
        for slot in 0..104 {
            let at = base + 8 + slot * 8;
            snapshot[at..at + 8].copy_from_slice(&0x1500u64.to_ne_bytes());
        }
    }
    let mut budget = CaptureWorkBudget::default();
    let (tables, skipped) = detect_tables(&snapshot, 0x7000, &map_index, &mut budget);
    assert_eq!(tables.len(), 512, "candidate amplification must be bounded");
    assert_eq!(
        tables
            .iter()
            .map(|table| table.entries.len())
            .sum::<usize>(),
        53_248,
        "decoded entry amplification must be bounded"
    );
    assert_eq!(skipped.len(), 1, "one bounded exhaustion result");

    // E09: identical triples are repeats and decode free; the cap still
    // bounds distinct interfaces, so the 513 distinct triples below
    // (distinct flags) stop at 512 with one exhaustion result.
    let table = tables[0].clone();
    let mut interfaces = vec![0u8; 513 * INTERFACE_BYTES];
    for interface in 0..513 {
        let base = interface * INTERFACE_BYTES;
        interfaces[base + WORD..base + 2 * WORD].copy_from_slice(&table.address.to_ne_bytes());
        interfaces[base + 2 * WORD..base + 3 * WORD]
            .copy_from_slice(&(interface as u64).to_ne_bytes());
    }
    let mem = tempfile::tempfile().unwrap();
    let mut operation_bytes = 0;
    let (interfaces, interface_skips) = scan_interfaces(
        &interfaces,
        &mem,
        std::slice::from_ref(&table),
        &map_index,
        ObjectKey::of(&maps[0]),
        &mut budget,
        &mut operation_bytes,
    );
    assert_eq!(
        interfaces.len(),
        512,
        "interface amplification must be bounded"
    );
    assert_eq!(interface_skips.len(), 1, "one bounded exhaustion result");
    assert_eq!(
        interface_skips[0],
        "capture interface decode ceiling reached (512 records); remaining interface data \
             was not decoded"
    );

    // The same 513 triples without distinct flags are one interface seen
    // 513 times: all decode, one lifetime record is consumed, and no
    // exhaustion evidence is owed.
    let mut budget = CaptureWorkBudget::default();
    let mut repeats = vec![0u8; 513 * INTERFACE_BYTES];
    for interface in 0..513 {
        let base = interface * INTERFACE_BYTES;
        repeats[base + WORD..base + 2 * WORD].copy_from_slice(&table.address.to_ne_bytes());
    }
    let mut operation_bytes = 0;
    let (interfaces, interface_skips) = scan_interfaces(
        &repeats,
        &mem,
        &[table],
        &map_index,
        ObjectKey::of(&maps[0]),
        &mut budget,
        &mut operation_bytes,
    );
    assert_eq!(interfaces.len(), 513, "repeats still decode");
    assert!(
        interface_skips.is_empty(),
        "repeats refuse nothing: {interface_skips:?}"
    );
    assert_eq!(budget.interface_records_count(), 1);
}

/// The completeness boundary matches `maps` unusable-path vocabulary by
/// value; pin it here so a drift fails loudly instead of silently
/// stalling retirement.
#[test]
fn unusable_path_vocabulary_stays_pinned_for_the_classifier() {
    let maps = parse_maps(
        b"1000-2000 r--p 00000000 08:01 7 /lib/provider.so (deleted)\n\
              2000-3000 r--p 00000000 08:01 8 /lib/a\\012b.so\n\
              3000-4000 r--p 00000000 08:01 9 /lib/\xff.so\n",
    )
    .unwrap();
    let map_index = MapIndex::new(&maps).unwrap();
    let reason = |address| match map_index.resolve(address) {
        Resolved::File {
            path: MappedPath::Unusable { reason },
            ..
        } => reason,
        resolved => panic!("{address:#x} must be unusable: {resolved:?}"),
    };
    let reasons = [reason(0x1000), reason(0x2000), reason(0x3000)];
    assert_eq!(
        reasons.as_slice(),
        [
            "deleted mapping",
            "ambiguous \\012 pathname",
            "non-UTF-8 pathname"
        ]
    );
    for reason in reasons {
        // Owner rule 2026-11-09 (data-always): a deleted mapping may
        // still carry executable code, so it truncates; the other two
        // unusable spellings stay benign.
        if reason == "deleted mapping" {
            assert!(scan_skip_truncates(&reason), "{reason:?} must truncate");
        } else {
            assert!(!scan_skip_truncates(&reason), "{reason:?} must stay benign");
        }
    }
}

#[test]
fn table_cap_declines_are_terminal_while_format_and_mapping_failures_retry() {
    // A past-retention decline is a stable verdict for its pinned file
    // identity: rescanning re-derives the same decline, so the scan
    // stays complete and the filed gap names the unproven anchors.
    // Format refusals and mapping races stay truncating: a short or
    // racing file can become provable, so a rescan is useful.
    for reason in [
        "ELF tables are past the 134217728-byte retention; raw-scan anchors unproven",
        "ELF program-header table is over its entry bound",
        "ELF section-header table is over its entry bound",
        "ELF dynamic-symbol table is over its entry bound",
        "ELF dynamic-string table is over its entry bound",
        "ELF dynamic table is over its entry bound",
    ] {
        assert!(!scan_skip_truncates(reason), "{reason:?} must stay benign");
    }
    for reason in [
        "not an ELF object: bad magic",
        MAPPING_CHANGED_REASON,
        "memory scan refused: torn read",
    ] {
        assert!(scan_skip_truncates(reason), "{reason:?} must truncate");
    }
}

#[test]
fn flood_refusals_are_terminal_and_cacheable() {
    // A walked-table flood is a stable verdict for its pinned file
    // identity like a table-cap decline: the same bytes refuse the
    // same way, so no rescan is owed and the refusal caches.
    for reason in [
        "duplicate export flood past the per-name bound; exports unproven",
        "function starts past the bound; starts unproven",
    ] {
        assert!(!scan_skip_truncates(reason), "{reason:?} must stay benign");
        assert!(
            p11scope_manifest::elf::is_gate_refusal_reason(reason),
            "{reason:?} must cache"
        );
    }
}

#[test]
fn every_layout_a_version_word_selects_is_fully_nameable() {
    // decode_candidate names ordinals from the pinned catalog. Pin that every
    // walkable layout a target can select stays inside it, so a dependency
    // skew fails here instead of refusing (or panicking on) real tables.
    let mut checked = 0;
    for major in [2u64, 3] {
        for minor in 0u64..=40 {
            let Some((version, spans, _)) = spans_for(major | (minor << 8)) else {
                continue;
            };
            let fields: usize = spans.iter().map(|span| span.fields().len()).sum();
            assert!(fields > 0, "{version:?}");
            for ordinal in 0..fields {
                assert!(
                    function_name(ordinal).is_some(),
                    "{version:?} ordinal {ordinal} of {fields} has no catalog name"
                );
            }
            checked += 1;
        }
    }
    assert!(
        checked >= 41 + 3,
        "every 2.0-2.40 and 3.0-3.2 layout is checked"
    );
}

#[test]
fn table_name_authorization_matches_linkage_for_every_evidence_pattern() {
    for bits in 0u8..32 {
        let score = TableEvidenceScore {
            linked: bits & 1 != 0,
            live_return: bits & 2 != 0,
            manifest: bits & 4 != 0,
            full_walk: bits & 8 != 0,
            exports: bits & 16 != 0,
        };
        let expected = if score.linked {
            "interface"
        } else if score.live_return {
            "live_return"
        } else if score.manifest {
            "manifest"
        } else if score.exports {
            "exports"
        } else {
            "heuristic"
        };
        assert_eq!(table_linkage(&score), expected, "{score:?}");
        // Names are published exactly when some publication evidence exists;
        // walk plausibility alone never authorizes them.
        assert_eq!(
            table_name_authorized(&score),
            expected != "heuristic",
            "{score:?}"
        );
        let toggled = TableEvidenceScore {
            full_walk: !score.full_walk,
            ..score
        };
        assert_eq!(
            table_name_authorized(&toggled),
            table_name_authorized(&score),
            "{score:?}"
        );
    }
}

#[test]
fn tables_order_by_evidence_strongest_first_and_stably() {
    let table =
        |address: u64, walk: &'static str, live_return: bool, manifest: bool| ScannedTable {
            version: (2, 40),
            walk,
            entries: Vec::new(),
            null_entries: Vec::new(),
            unpinned: Vec::new(),
            address,
            file_offset: Some(address),
            live_return,
            manifest_supported: manifest,
            extension_impossible: false,
        };
    let tables = [
        table(0x1000, "full", false, false),         // 0: heuristic
        table(0x2000, "full", false, true),          // 1: manifest
        table(0x3000, "full", true, false),          // 2: live return
        table(0x4000, "full", false, false),         // 3: heuristic, ties with 0
        table(0x5000, "known_prefix", false, false), // 4: weakest
        table(0x6000, "full", false, false),         // 5: linked by an interface
        table(0x7000, "full", false, false),         // 6: caller-held live return
        table(0x8000, "full", false, false),         // 7: caller-held manifest offset
    ];
    let interfaces = [ScannedInterface {
        index: 0,
        name_class: "exact_standard",
        name_lossy: None,
        name_private: None,
        flags: 0,
        table: Some(5),
    }];
    let order = order_tables_by_evidence(
        &tables,
        &interfaces,
        &[0x7000],
        &[0x8000],
        &ObjectExports::NONE,
    );
    assert_eq!(order, [5, 2, 6, 1, 7, 0, 3, 4]);
    let mut sorted = order.clone();
    sorted.sort_unstable();
    assert_eq!(
        sorted,
        (0..tables.len()).collect::<Vec<_>>(),
        "a permutation"
    );
    let scores: Vec<_> = order
        .iter()
        .map(|&index| {
            table_evidence_score(
                index,
                &tables,
                &interfaces,
                &[0x7000],
                &[0x8000],
                &ObjectExports::NONE,
            )
        })
        .collect();
    assert!(
        scores.windows(2).all(|pair| pair[0] >= pair[1]),
        "{scores:?}"
    );
}

/// U-15: only the standard `"PKCS 11"` interface implies the standard
/// function-list layout. A vendor (`"other"`), `"null"` or `"unreadable"`
/// interface's table has a vendor or unknown layout, so it must not gain
/// `linked`, must not report linkage `"interface"`, and must not be
/// name-authorized on that basis alone.
#[test]
fn table_name_authorization_requires_exact_standard_interface_linkage() {
    let table = ScannedTable {
        version: (2, 40),
        walk: "full",
        entries: Vec::new(),
        null_entries: Vec::new(),
        unpinned: Vec::new(),
        address: 0x9000,
        file_offset: Some(0x9000),
        live_return: false,
        manifest_supported: false,
        extension_impossible: false,
    };
    let tables = [table];
    for name_class in ["other", "null", "unreadable"] {
        let interfaces = [ScannedInterface {
            index: 0,
            name_class,
            name_lossy: None,
            name_private: None,
            flags: 0,
            table: Some(0),
        }];
        let score = table_evidence_score(0, &tables, &interfaces, &[], &[], &ObjectExports::NONE);
        assert!(!score.linked, "{name_class} must not set linked");
        assert_eq!(
            table_linkage(&score),
            "heuristic",
            "{name_class} interface carries no standard-layout evidence"
        );
        assert!(
            !table_name_authorized(&score),
            "{name_class}-named interface must not authorize standard names"
        );
    }

    let standard = [ScannedInterface {
        index: 0,
        name_class: "exact_standard",
        name_lossy: None,
        name_private: None,
        flags: 0,
        table: Some(0),
    }];
    let score = table_evidence_score(0, &tables, &standard, &[], &[], &ObjectExports::NONE);
    assert!(score.linked, "exact_standard must set linked");
    assert_eq!(table_linkage(&score), "interface");
    assert!(table_name_authorized(&score));
}

/// An opaque return is observable without layout names; independently
/// bound manifest evidence can still supply those names.
#[test]
fn opaque_publication_needs_independent_layout_evidence_for_names() {
    let live_returned = ScannedTable {
        version: (2, 40),
        walk: "full",
        entries: Vec::new(),
        null_entries: Vec::new(),
        unpinned: Vec::new(),
        address: 0xa000,
        file_offset: Some(0xa000),
        live_return: true,
        manifest_supported: false,
        extension_impossible: false,
    };
    let manifest_backed = ScannedTable {
        address: 0xb000,
        file_offset: Some(0xb000),
        live_return: false,
        manifest_supported: true,
        ..live_returned.clone()
    };
    let tables = [live_returned, manifest_backed];
    let interfaces = [
        ScannedInterface {
            index: 0,
            name_class: "other",
            name_lossy: None,
            name_private: Some(b"Vendor Wrapper".to_vec()),
            flags: 0,
            table: Some(0),
        },
        ScannedInterface {
            index: 1,
            name_class: "unreadable",
            name_lossy: None,
            name_private: None,
            flags: 0,
            table: Some(1),
        },
    ];

    let live_score = table_evidence_score(0, &tables, &interfaces, &[], &[], &ObjectExports::NONE);
    assert!(!live_score.linked, "the vendor interface must not link");
    assert!(!live_score.live_return);
    assert_eq!(table_linkage(&live_score), "heuristic");
    assert!(!table_name_authorized(&live_score));
    assert!(table_observation_authorized(&tables[0], &live_score));

    let manifest_score =
        table_evidence_score(1, &tables, &interfaces, &[], &[], &ObjectExports::NONE);
    assert!(
        !manifest_score.linked,
        "the unreadable interface must not link"
    );
    assert!(manifest_score.manifest);
    assert_eq!(table_linkage(&manifest_score), "manifest");
    assert!(table_name_authorized(&manifest_score));
}

/// U-15 consequence: linkage also drives ordering, so a table linked only
/// by a non-standard interface no longer jumps the queue on that link —
/// it orders by whatever plain evidence remains. With no other evidence
/// on either side, a stable sort keeps discovery order, exactly as if
/// the vendor interface did not exist.
#[test]
fn non_standard_interface_link_no_longer_outranks_heuristic_evidence_in_ordering() {
    let discovered_first = ScannedTable {
        version: (2, 40),
        walk: "full",
        entries: Vec::new(),
        null_entries: Vec::new(),
        unpinned: Vec::new(),
        address: 0xc000,
        file_offset: Some(0xc000),
        live_return: false,
        manifest_supported: false,
        extension_impossible: false,
    };
    let vendor_linked_discovered_second = ScannedTable {
        address: 0xd000,
        file_offset: Some(0xd000),
        ..discovered_first.clone()
    };
    let tables = [discovered_first, vendor_linked_discovered_second];
    let interfaces = [ScannedInterface {
        index: 0,
        name_class: "other",
        name_lossy: None,
        name_private: Some(b"Vendor Wrapper".to_vec()),
        flags: 0,
        table: Some(1),
    }];

    let order = order_tables_by_evidence(&tables, &interfaces, &[], &[], &ObjectExports::NONE);

    assert_eq!(
        order,
        [0, 1],
        "a vendor-only interface link no longer wins evidence priority; \
             equal-evidence tables keep discovery order"
    );
    let vendor_linked_score =
        table_evidence_score(1, &tables, &interfaces, &[], &[], &ObjectExports::NONE);
    assert!(
        !vendor_linked_score.linked,
        "the vendor interface must not set linked"
    );
    assert_eq!(table_linkage(&vendor_linked_score), "heuristic");
}

#[test]
fn interface_address_index_keeps_the_first_duplicate_table() {
    let maps = parse_maps(b"1000-3000 r-xp 00000000 08:01 7 /lib/provider.so\n").unwrap();
    let map_index = MapIndex::new(&maps).unwrap();
    let tables = [
        ScannedTable {
            version: (2, 40),
            walk: "full",
            entries: Vec::new(),
            null_entries: Vec::new(),
            unpinned: Vec::new(),
            address: 0x7000,
            file_offset: Some(0),
            live_return: false,
            manifest_supported: false,
            extension_impossible: false,
        },
        ScannedTable {
            version: (3, 2),
            walk: "full",
            entries: Vec::new(),
            null_entries: Vec::new(),
            unpinned: Vec::new(),
            address: 0x7000,
            file_offset: Some(0),
            live_return: false,
            manifest_supported: false,
            extension_impossible: false,
        },
    ];
    let mut snapshot = vec![0u8; INTERFACE_BYTES];
    snapshot[WORD..2 * WORD].copy_from_slice(&0x7000u64.to_ne_bytes());
    let mem = tempfile::tempfile().unwrap();
    let mut operation_bytes = 0;
    let (interfaces, skipped) = scan_interfaces(
        &snapshot,
        &mem,
        &tables,
        &map_index,
        ObjectKey::of(&maps[0]),
        &mut CaptureWorkBudget::default(),
        &mut operation_bytes,
    );
    assert!(skipped.is_empty());
    assert_eq!(interfaces[0].table, Some(0));
}

#[test]
fn interface_name_reads_share_the_capture_io_budget() {
    let maps = parse_maps(
        b"0-1000 r--p 00000000 08:01 7 /lib/provider.so\n\
              1000-3000 r-xp 00001000 08:01 7 /lib/provider.so\n",
    )
    .unwrap();
    let map_index = MapIndex::new(&maps).unwrap();
    let name_file = tempfile::NamedTempFile::new().unwrap();
    std::fs::write(name_file.path(), b"_PKCS 11\0").unwrap();
    let mem = File::open(name_file.path()).unwrap();
    let table = ScannedTable {
        version: (2, 40),
        walk: "full",
        entries: vec![],
        null_entries: vec![],
        unpinned: vec![],
        address: 0x7000,
        file_offset: Some(0),
        live_return: false,
        manifest_supported: false,
        extension_impossible: false,
    };
    let mut snapshot = vec![0u8; INTERFACE_BYTES];
    snapshot[..WORD].copy_from_slice(&1u64.to_ne_bytes());
    snapshot[WORD..2 * WORD].copy_from_slice(&table.address.to_ne_bytes());
    let mut budget = CaptureWorkBudget::new(ScanLimits {
        per_object_bytes: 64,
        total_bytes: 1,
    });
    let mut operation_bytes = 0;
    let (interfaces, skipped) = scan_interfaces(
        &snapshot,
        &mem,
        &[table],
        &map_index,
        ObjectKey::of(&maps[0]),
        &mut budget,
        &mut operation_bytes,
    );
    assert_eq!(interfaces.len(), 1);
    assert_eq!(interfaces[0].name_class, "unreadable");
    assert_eq!(budget.attempted_io_bytes(), 1);
    assert_eq!(
        skipped.len(),
        1,
        "the unread name remainder is one omission"
    );
    assert_eq!(skipped[0], IO_CEILING_REASON);
}

#[test]
fn interface_name_in_non_absolute_mapping_is_not_dereferenced() {
    let maps = parse_maps(b"0-2000 r--p 00000000 08:01 7 provider.so\n").unwrap();
    let map_index = MapIndex::new(&maps).unwrap();
    let mem_file = tempfile::NamedTempFile::new().unwrap();
    std::fs::write(mem_file.path(), b"xPKCS 11\0").unwrap();
    let mem = File::open(mem_file.path()).unwrap();
    let table = ScannedTable {
        version: (2, 40),
        walk: "full",
        entries: Vec::new(),
        null_entries: Vec::new(),
        unpinned: Vec::new(),
        address: 0x7000,
        file_offset: Some(0),
        live_return: false,
        manifest_supported: false,
        extension_impossible: false,
    };
    let mut snapshot = vec![0u8; INTERFACE_BYTES];
    snapshot[..WORD].copy_from_slice(&1u64.to_ne_bytes());
    snapshot[WORD..2 * WORD].copy_from_slice(&table.address.to_ne_bytes());
    let mut budget = CaptureWorkBudget::default();
    let mut operation_bytes = 0;
    let (interfaces, skipped) = scan_interfaces(
        &snapshot,
        &mem,
        &[table],
        &map_index,
        ObjectKey::of(&maps[0]),
        &mut budget,
        &mut operation_bytes,
    );
    assert!(skipped.is_empty());
    assert_eq!(interfaces.len(), 1);
    assert_eq!(interfaces[0].name_class, "unreadable");
    assert_eq!(operation_bytes, 0);
    assert_eq!(budget.attempted_io_bytes(), 0);
}
