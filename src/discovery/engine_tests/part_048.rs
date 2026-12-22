
#[test]
fn a_mid_drain_ring_failure_retains_the_already_dequeued_prefix() {
    let pid = std::process::id();
    let (mut engine, owner) = Engine::retiring_loader_context(pid);
    let unrelated = LoaderContextId::from_case_id(9);
    let mut session = ScriptedSession::with_records([], 16);
    session.detach_exports = vec![terminal_export()];
    // The post-detach drain takes two records off the ring, then fails.
    session.dequeues.extend([
        Ok(Some(crate::events::DiscoveryItem::Record(
            loader_record_for(owner, pid),
        ))),
        Ok(Some(crate::events::DiscoveryItem::Record(
            loader_record_for(unrelated, pid),
        ))),
        Err(anyhow!("scripted ring read failed")),
    ]);

    apply_ordinary_batch(&mut engine, &mut session, Vec::new())
        .expect("a failed terminal drain is loss, never a batch error");

    assert_eq!(
        engine.loader.loader_records_accepted, 0,
        "an incomplete batch dispatches nothing"
    );
    let batch = engine.terminal.terminal_batch.as_ref().unwrap();
    assert_eq!(
        batch.record_count(),
        2,
        "the records already off the ring stay in the retained prefix"
    );
    assert!(!batch.complete());
    assert_eq!(
        batch.tagged_owners(),
        [Some(owner), None],
        "only the owned record of the retained prefix carries authority"
    );
    let journal = engine.terminal.terminal_journal.unwrap();
    assert!(!journal.dispatch_started && !journal.retry_used);

    // The one shared continuation finishes the drain and dispatches once.
    session
        .dequeues
        .push_back(Ok(Some(crate::events::DiscoveryItem::Record(
            loader_record_for(owner, pid),
        ))));
    apply_ordinary_batch(&mut engine, &mut session, Vec::new()).unwrap();

    assert_eq!(
        engine.loader.loader_records_accepted, 3,
        "every dequeued record reached dispatch exactly once"
    );
    assert!(engine.terminal.terminal_batch.is_none());
    assert!(engine.terminal.terminal_journal.is_none());
    assert!(engine.loader_registry.context(owner).is_none());
}

/// The post-detach collector shares the quantum. A stop there is retained
/// as an explicitly incomplete batch — never claimed complete, nothing
/// dispatched — and the one shared continuation finishes it once the ring
/// reads empty, dispatching every dequeued record exactly once.
#[test]
fn a_quantum_stop_after_detach_retains_an_incomplete_batch_until_the_ring_reads_empty() {
    let pid = std::process::id();
    let (mut engine, owner) = Engine::retiring_loader_context(pid);
    let unrelated = LoaderContextId::from_case_id(9);
    let mut session = ScriptedSession::with_records([], 1024);
    session.detach_exports = vec![terminal_export()];
    session
        .dequeues
        .push_back(Ok(Some(crate::events::DiscoveryItem::Record(
            loader_record_for(owner, pid),
        ))));
    session
        .dequeues
        .extend((1..=LIVE_DISCOVERY_DRAIN_QUANTUM).map(|_| {
            Ok(Some(crate::events::DiscoveryItem::Record(
                loader_record_for(unrelated, pid),
            )))
        }));
    session
        .dequeues
        .push_back(Err(anyhow!("dequeued past the quantum")));

    apply_ordinary_batch(&mut engine, &mut session, Vec::new())
        .expect("a quantum stop is backlog, never a batch error");

    assert_eq!(
        engine.loader.loader_records_accepted, 0,
        "an incomplete batch dispatches nothing"
    );
    let batch = engine.terminal.terminal_batch.as_ref().unwrap();
    assert_eq!(batch.record_count(), LIVE_DISCOVERY_DRAIN_QUANTUM);
    assert!(
        !batch.complete(),
        "a quantum stop never claims a complete drain"
    );
    assert_eq!(
        session.dequeues.len(),
        2,
        "the record past the quantum and the sentinel stay queued"
    );
    assert!(engine.terminal.terminal_journal.is_some());

    session.dequeues.pop_back();
    apply_ordinary_batch(&mut engine, &mut session, Vec::new()).unwrap();

    assert_eq!(
        engine.loader.loader_records_accepted as usize,
        LIVE_DISCOVERY_DRAIN_QUANTUM + 1,
        "every dequeued record reached dispatch exactly once"
    );
    assert!(engine.terminal.terminal_batch.is_none());
    assert!(engine.terminal.terminal_journal.is_none());
    assert!(engine.loader_registry.context(owner).is_none());
}

/// The terminal sink charges too: a retained prefix is dequeued work even
/// while nothing has been dispatched yet.
#[test]
fn a_retained_terminal_prefix_is_charged_as_capture_work() {
    const WORK_CEILING: u64 = 16 * 1024 * 1024;
    let pid = std::process::id();
    let (mut engine, owner) = Engine::retiring_loader_context(pid);
    assert!(
        engine
            .budget
            .charge(WORK_CEILING - LIVE_DISCOVERY_DRAIN_QUANTUM as u64)
    );
    let mut session = ScriptedSession::with_records([], 1024);
    session.detach_exports = vec![terminal_export()];
    session
        .dequeues
        .extend((0..=LIVE_DISCOVERY_DRAIN_QUANTUM).map(|_| {
            Ok(Some(crate::events::DiscoveryItem::Record(
                loader_record_for(owner, pid),
            )))
        }));

    apply_ordinary_batch(&mut engine, &mut session, Vec::new()).unwrap();

    assert_eq!(engine.loader.loader_records_accepted, 0);
    assert!(!engine.terminal.terminal_batch.as_ref().unwrap().complete());
    assert!(
        !engine.budget.charge(1),
        "the retained quantum consumed the last work units"
    );
}

#[test]
fn terminal_predispatch_counter_failure_retains_the_exact_batch_for_one_retry() {
    let pid = std::process::id();
    let (mut engine, owner) = Engine::retiring_loader_context(pid);
    let unrelated = LoaderContextId::from_case_id(9);
    let (selection_export, selection_record) = closed_terminal_selection(&mut engine, owner, pid);
    let mut session = ScriptedSession::with_records(
        [
            loader_record_for(owner, pid),
            loader_record_for(owner, pid),
            loader_record_for(unrelated, pid),
            selection_record,
        ],
        16,
    );
    session.detach_exports = vec![terminal_export(), selection_export];
    session.fail_counter_reads([false, true]);

    apply_ordinary_batch(&mut engine, &mut session, Vec::new()).unwrap();

    assert_eq!(
        engine.loader.loader_records_accepted, 0,
        "a predispatch counter failure dispatches nothing"
    );
    let batch = engine.terminal.terminal_batch.as_ref().unwrap();
    assert_eq!(batch.record_count(), 4);
    assert!(batch.complete());
    assert_eq!(batch.authority.owner, owner);
    assert_eq!(
        batch.authority.exports,
        [terminal_export(), selection_export]
    );
    assert_eq!(
        batch.tagged_owners(),
        [Some(owner), Some(owner), None, Some(owner)],
        "only the owned records carry terminal authority"
    );
    let journal = engine.terminal.terminal_journal.unwrap();
    assert!(journal.retry_used && !journal.dispatch_started);
    assert_eq!(
        engine.selection.selection_bindings[&selection_export.cookie].coverage,
        SelectionCoverageState::OwnedClosed(NonZeroU64::new(1).unwrap()),
        "a retained retry does not invalidate the closed proof"
    );

    apply_ordinary_batch(&mut engine, &mut session, Vec::new()).unwrap();

    assert_eq!(
        engine.loader.loader_records_accepted, 3,
        "the one retry dispatches the exact retained batch once"
    );
    assert!(engine.terminal.terminal_batch.is_none());
    assert!(engine.terminal.terminal_journal.is_none());
    assert!(engine.loader_registry.context(owner).is_none());
}

#[test]
fn an_exhausted_terminal_predispatch_retry_cleans_up_without_dispatching() {
    let pid = std::process::id();
    let (mut engine, owner) = Engine::retiring_loader_context(pid);
    let (selection_export, selection_record) = closed_terminal_selection(&mut engine, owner, pid);
    let mut session =
        ScriptedSession::with_records([loader_record_for(owner, pid), selection_record], 16);
    session.detach_exports = vec![selection_export];
    session.fail_counter_reads([false, true]);

    apply_ordinary_batch(&mut engine, &mut session, Vec::new()).unwrap();
    assert!(engine.terminal.terminal_journal.unwrap().retry_used);
    assert_eq!(
        engine.selection.selection_bindings[&selection_export.cookie].coverage,
        SelectionCoverageState::OwnedClosed(NonZeroU64::new(1).unwrap())
    );

    session.fail_counter_reads([false, true]);
    apply_ordinary_batch(&mut engine, &mut session, Vec::new()).unwrap();

    assert_eq!(
        engine.loader.loader_records_accepted, 0,
        "an exhausted retry never replays the records it dropped"
    );
    assert!(engine.terminal.terminal_batch.is_none());
    assert!(engine.terminal.terminal_journal.is_none());
    assert!(engine.loader_registry.context(owner).is_none());
    assert_eq!(
        engine.selection.selection_bindings[&selection_export.cookie].coverage,
        SelectionCoverageState::Uncovered
    );
}

#[test]
fn a_failed_owned_prearm_cleanup_uses_the_shared_predispatch_journal() {
    let pid = std::process::id();
    let (mut engine, owner) = Engine::retiring_loader_context(pid);
    let unrelated = LoaderContextId::from_case_id(9);
    let mut session = ScriptedSession::with_records(
        [
            loader_record_for(owner, pid),
            loader_record_for(unrelated, pid),
        ],
        16,
    );
    session.detach_exports = vec![terminal_export()];
    session.fail_counter_reads([true]);
    // A prior snapshot already authorized these hits, so only the routing
    // of the failed post-detach read is under test.
    engine.publish.counter_snapshot = session.counters;
    let mut pending_views = PendingViewRetirements::new();

    let error = engine
        .fail_owned_prearm_attachment(
            owner,
            true,
            &mut session,
            &mut pending_views,
            "loader registry mark-attached failed".into(),
        )
        .unwrap_err();

    assert!(error.to_string().contains("mark-attached"), "{error:#}");
    assert_eq!(
        engine.loader.loader_records_accepted, 0,
        "a failed post-detach counter snapshot dispatches nothing"
    );
    let batch = engine.terminal.terminal_batch.as_ref().unwrap();
    assert_eq!(batch.record_count(), 2);
    assert!(batch.complete());
    assert_eq!(batch.authority.exports, [terminal_export()]);
    assert_eq!(batch.tagged_owners(), [Some(owner), None]);
    let journal = engine.terminal.terminal_journal.unwrap();
    assert!(journal.retry_used && !journal.dispatch_started);
    assert!(
        engine.loader_registry.is_tombstoned(owner),
        "the tombstone survives the shared one retry"
    );

    apply_ordinary_batch(&mut engine, &mut session, Vec::new()).unwrap();

    assert_eq!(
        engine.loader.loader_records_accepted, 2,
        "the shared retry dispatches the exact batch once"
    );
    assert!(engine.terminal.terminal_batch.is_none());
    assert!(engine.terminal.terminal_journal.is_none());
    assert!(engine.loader_registry.context(owner).is_none());
}

#[test]
fn a_failed_owned_prearm_drain_retains_its_dequeued_prefix() {
    let pid = std::process::id();
    let (mut engine, owner) = Engine::retiring_loader_context(pid);
    let mut session = ScriptedSession::with_records([], 16);
    session.detach_exports = vec![terminal_export()];
    // The pre-arm drain takes one record off the ring, then the ring fails.
    session.dequeues.extend([
        Ok(Some(crate::events::DiscoveryItem::Record(
            loader_record_for(owner, pid),
        ))),
        Err(anyhow!("scripted ring read failed")),
    ]);
    let mut pending_views = PendingViewRetirements::new();

    let error = engine
        .fail_owned_prearm_attachment(
            owner,
            true,
            &mut session,
            &mut pending_views,
            "loader registry mark-attached failed".into(),
        )
        .unwrap_err();

    assert!(error.to_string().contains("mark-attached"), "{error:#}");
    assert_eq!(
        engine.loader.loader_records_accepted, 0,
        "an incomplete batch dispatches nothing"
    );
    let batch = engine.terminal.terminal_batch.as_ref().unwrap();
    assert_eq!(
        batch.record_count(),
        1,
        "the record already off the ring stays in the retained prefix"
    );
    assert!(!batch.complete());
    assert_eq!(batch.tagged_owners(), [Some(owner)]);
    assert!(engine.loader_registry.is_tombstoned(owner));

    // The one shared continuation finishes the drain and dispatches once.
    session
        .dequeues
        .push_back(Ok(Some(crate::events::DiscoveryItem::Record(
            loader_record_for(owner, pid),
        ))));
    apply_ordinary_batch(&mut engine, &mut session, Vec::new()).unwrap();

    assert_eq!(
        engine.loader.loader_records_accepted, 2,
        "every dequeued record reached dispatch exactly once"
    );
    assert!(engine.terminal.terminal_batch.is_none());
    assert!(engine.terminal.terminal_journal.is_none());
    assert!(engine.loader_registry.context(owner).is_none());
}

#[test]
fn a_started_terminal_journal_retries_registry_cleanup_without_replaying_records() {
    let pid = std::process::id();
    let (mut engine, owner) = Engine::retiring_loader_context(pid);
    let unrelated = LoaderContextId::from_case_id(9);
    let mut session = ScriptedSession::with_records(
        [
            loader_record_for(owner, pid),
            loader_record_for(unrelated, pid),
        ],
        16,
    );
    session.fail_counter_reads([false, true]);
    apply_ordinary_batch(&mut engine, &mut session, Vec::new()).unwrap();
    assert_eq!(engine.loader.loader_records_accepted, 0);

    // The tombstoned entry is gone before the retry, so the started journal
    // can never finish its cleanup.
    engine.loader_registry.remove(owner).unwrap();
    apply_ordinary_batch(&mut engine, &mut session, Vec::new()).unwrap();

    assert_eq!(
        engine.loader.loader_records_accepted, 2,
        "the retry dispatched the exact batch once"
    );
    assert!(engine.terminal.terminal_batch.is_none());
    assert!(
        engine.terminal.terminal_journal.unwrap().dispatch_started,
        "a failed registry removal keeps the started journal pending"
    );

    apply_ordinary_batch(&mut engine, &mut session, Vec::new()).unwrap();

    assert_eq!(
        engine.loader.loader_records_accepted, 2,
        "a started journal repeats only its registry removal"
    );
    assert!(engine.terminal.terminal_batch.is_none());
    assert!(engine.terminal.terminal_journal.unwrap().dispatch_started);
}

#[test]
fn pt_interp_alias_binds_the_mapped_dev_inode_and_mapping_path() {
    use p11scope_manifest::maps::Device;

    let interpreter = PathBuf::from("/lib64/ld-linux-x86-64.so.2");
    let mapped = PathBuf::from("/usr/lib/x86_64-linux-gnu/ld-linux-x86-64.so.2");
    let key = ObjectKey {
        device: Device {
            major: 0,
            minor: 32,
        },
        inode: 35_110_329,
    };
    let maps = vec![
        MapEntry {
            start: 0x1000,
            end: 0x2000,
            file_offset: 0,
            permissions: *b"r-xp",
            device: Device {
                major: 8,
                minor: 32,
            },
            inode: key.inode,
            raw_path: Some(interpreter.as_os_str().as_encoded_bytes().to_vec()),
        },
        MapEntry {
            start: 0x3000,
            end: 0x4000,
            file_offset: 0,
            permissions: *b"r-xp",
            device: key.device,
            inode: key.inode,
            raw_path: Some(mapped.as_os_str().as_encoded_bytes().to_vec()),
        },
    ];

    let index = MapIndex::new(&maps).unwrap();
    let (mapping, path) = exact_executable_mapping(&index, key).unwrap();
    assert_eq!(mapping.start, 0x3000, "inode alone is not full identity");
    assert_eq!(path, mapped, "pin through the mapping's usable alias");
    assert_ne!(path, interpreter, "PT_INTERP spelling is not map authority");
}

fn bounded_elf(interpreters: &[&[u8]]) -> Vec<u8> {
    let count = interpreters.len().max(1);
    let table_len = count * ELF_PROGRAM_HEADER_BYTES;
    let mut bytes = vec![0u8; ELF_HEADER_BYTES + table_len];
    bytes[..4].copy_from_slice(b"\x7fELF");
    bytes[4] = 2;
    bytes[5] = 1;
    bytes[6] = 1;
    bytes[16..18].copy_from_slice(&3u16.to_le_bytes());
    bytes[18..20].copy_from_slice(&62u16.to_le_bytes());
    bytes[20..24].copy_from_slice(&1u32.to_le_bytes());
    bytes[32..40].copy_from_slice(&(ELF_HEADER_BYTES as u64).to_le_bytes());
    bytes[52..54].copy_from_slice(&(ELF_HEADER_BYTES as u16).to_le_bytes());
    bytes[54..56].copy_from_slice(&(ELF_PROGRAM_HEADER_BYTES as u16).to_le_bytes());
    bytes[56..58].copy_from_slice(&(count as u16).to_le_bytes());
    if interpreters.is_empty() {
        bytes[ELF_HEADER_BYTES..ELF_HEADER_BYTES + 4].copy_from_slice(&1u32.to_le_bytes());
        return bytes;
    }
    for (index, interpreter) in interpreters.iter().enumerate() {
        let program = ELF_HEADER_BYTES + index * ELF_PROGRAM_HEADER_BYTES;
        let offset = bytes.len() as u64;
        bytes[program..program + 4].copy_from_slice(&3u32.to_le_bytes());
        bytes[program + 8..program + 16].copy_from_slice(&offset.to_le_bytes());
        bytes[program + 32..program + 40]
            .copy_from_slice(&(interpreter.len() as u64).to_le_bytes());
        bytes.extend_from_slice(interpreter);
    }
    bytes
}

fn bounded_interpreter(bytes: &[u8]) -> std::result::Result<Option<PathBuf>, String> {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("executable");
    std::fs::write(&path, bytes).unwrap();
    let file = std::fs::File::open(path).unwrap();
    read_bounded_interpreter(&file, bytes.len() as u64).map(|(path, _)| path)
}

fn bounded_elf32(interpreter: &[u8]) -> Vec<u8> {
    let mut bytes = vec![0u8; 52 + 32 + interpreter.len()];
    bytes[..7].copy_from_slice(b"\x7fELF\x01\x01\x01");
    bytes[16..18].copy_from_slice(&3u16.to_le_bytes());
    bytes[18..20].copy_from_slice(&3u16.to_le_bytes());
    bytes[20..24].copy_from_slice(&1u32.to_le_bytes());
    bytes[28..32].copy_from_slice(&52u32.to_le_bytes());
    bytes[40..42].copy_from_slice(&52u16.to_le_bytes());
    bytes[42..44].copy_from_slice(&32u16.to_le_bytes());
    bytes[44..46].copy_from_slice(&1u16.to_le_bytes());
    bytes[52..56].copy_from_slice(&3u32.to_le_bytes());
    bytes[56..60].copy_from_slice(&84u32.to_le_bytes());
    bytes[68..72].copy_from_slice(&(interpreter.len() as u32).to_le_bytes());
    bytes[84..].copy_from_slice(interpreter);
    bytes
}

#[test]
fn bounded_pt_interp_reader_rejects_malformed_or_unbounded_elf() {
    assert_eq!(
        bounded_interpreter(&bounded_elf(&[b"/lib/ld.so\0"])),
        Ok(Some(PathBuf::from("/lib/ld.so")))
    );
    assert_eq!(bounded_interpreter(&bounded_elf(&[])), Ok(None));
    assert_eq!(
        bounded_interpreter(&bounded_elf32(b"/lib/ld-linux.so.2\0")),
        Ok(Some(PathBuf::from("/lib/ld-linux.so.2")))
    );
    for interpreter in [
        &b"relative\0"[..],
        &b"/lib/ld.so"[..],
        &b"/lib/ld\0.so\0"[..],
        &b"\0"[..],
    ] {
        assert!(bounded_interpreter(&bounded_elf(&[interpreter])).is_err());
    }
    assert!(bounded_interpreter(&bounded_elf(&[b"/a\0", b"/b\0"])).is_err());
    let oversized = vec![b'a'; scopekit_elf::MAX_INTERPRETER_BYTES + 1];
    assert!(bounded_interpreter(&bounded_elf(&[&oversized])).is_err());

    let mut malformed = bounded_elf(&[b"/lib/ld.so\0"]);
    for index in [4usize, 5, 18, 52, 54] {
        let saved = malformed[index];
        malformed[index] = 0;
        assert!(
            bounded_interpreter(&malformed).is_err(),
            "accepted byte {index}"
        );
        malformed[index] = saved;
    }
    malformed[56..58].copy_from_slice(&0xffffu16.to_le_bytes());
    assert!(bounded_interpreter(&malformed).is_err());

    let mut out_of_bounds = bounded_elf(&[b"/lib/ld.so\0"]);
    out_of_bounds[32..40].copy_from_slice(&u64::MAX.to_le_bytes());
    assert!(bounded_interpreter(&out_of_bounds).is_err());
    let mut overflowing_interp = bounded_elf(&[b"/lib/ld.so\0"]);
    overflowing_interp[ELF_HEADER_BYTES + 8..ELF_HEADER_BYTES + 16]
        .copy_from_slice(&u64::MAX.to_le_bytes());
    assert!(bounded_interpreter(&overflowing_interp).is_err());
}

/// Task 11 fix round 3 (shadow finding 5). The live consumers used the
/// compatibility `maps::resolve(&[MapEntry], addr)`, which rebuilds — and
/// so revalidates, O(entries) — the whole index for every lookup: the
/// loader snapshot loops were quadratic in a target-controlled entry count
/// and none of it was charged. One validated index is now built per
/// accepted snapshot and every examined entry and lookup is charged, so
/// this exact unit arithmetic is what a regression to that wrapper breaks.
#[test]
fn one_charged_index_serves_every_live_lookup_in_one_snapshot() {
    const WORK_CEILING: u64 = 16 * 1024 * 1024;
    let key = ObjectKey {
        device: Device { major: 8, minor: 1 },
        inode: 20,
    };
    // The shape a target creates to make a per-lookup index rebuild
    // quadratic: many executable mappings of one identity and one path.
    let entries: Vec<MapEntry> = (0..128u64)
        .map(|index| MapEntry {
            start: 0x700000 + index * 0x2000,
            end: 0x700000 + index * 0x2000 + 0x1000,
            file_offset: index * 0x1000,
            permissions: if index % 2 == 0 { *b"r-xp" } else { *b"rw-p" },
            device: key.device,
            inode: if index % 2 == 0 { key.inode } else { 0 },
            raw_path: (index % 2 == 0).then(|| b"/lib/ld.so".to_vec()),
        })
        .collect();
    let matching = 64u64;

    // One validation pass per snapshot, then one unit per entry examined
    // and one per index lookup in each of the two snapshot loops.
    let expected = entries.len() as u64 * 3 + matching * 2;
    let snapshots = |budget: &mut CaptureWorkBudget| {
        let index = index_maps_or_refuse(&entries, budget).expect("a kernel-ordered snapshot");
        let executable =
            executable_map_snapshot(&index, key, budget).expect("the executable mappings");
        assert_eq!(executable.len() as u64, matching);
        let (path, loader) = loader_map_snapshot(&index, key, budget).expect("the loader mappings");
        assert_eq!(path, PathBuf::from("/lib/ld.so"));
        assert_eq!(loader.len() as u64, matching);
    };

    let mut budget = CaptureWorkBudget::default();
    assert!(budget.charge(WORK_CEILING - expected));
    snapshots(&mut budget);
    assert!(
        !budget.charge(1),
        "one index and two charged passes cost exactly {expected} units"
    );

    let mut budget = CaptureWorkBudget::default();
    assert!(budget.charge(WORK_CEILING - expected - 1));
    snapshots(&mut budget);
    assert!(budget.charge(1), "and never fewer");
    assert!(!budget.charge(1));

    // A stopped capture refuses the snapshot under its own reason, not as
    // "no usable executable mapping".
    let mut budget = CaptureWorkBudget::default();
    assert!(!budget.charge(u64::MAX));
    assert_eq!(
        index_maps_or_refuse(&entries, &mut budget).unwrap_err(),
        WORK_CEILING_REASON
    );
    let index = MapIndex::new(&entries).unwrap();
    assert_eq!(
        executable_map_snapshot(&index, key, &mut budget).unwrap_err(),
        WORK_CEILING_REASON
    );
    assert_eq!(
        loader_map_snapshot(&index, key, &mut budget).unwrap_err(),
        WORK_CEILING_REASON
    );
}

#[test]
fn loader_mapping_selection_is_path_qualified_and_offset_exact() {
    let key = ObjectKey {
        device: Device { major: 8, minor: 1 },
        inode: 20,
    };
    let mapping = |start, offset, path: &[u8]| MapEntry {
        start,
        end: start + 0x1000,
        file_offset: offset,
        permissions: *b"r-xp",
        device: key.device,
        inode: key.inode,
        raw_path: Some(path.to_vec()),
    };
    let maps = vec![
        mapping(0x700000, 0, b"/lib/ld.so"),
        mapping(0x702000, 0x2000, b"/lib/ld.so"),
    ];
    let mut budget = CaptureWorkBudget::default();
    let index = MapIndex::new(&maps).unwrap();
    let (path, executable) = loader_map_snapshot(&index, key, &mut budget).unwrap();
    assert_eq!(path, PathBuf::from("/lib/ld.so"));
    assert_eq!(
        unique_mapping_for_offset(&executable, 0x2100).unwrap(),
        maps[1]
    );

    let mut collision = maps.clone();
    collision.push(mapping(0x800000, 0, b"/other/ld.so"));
    let collision_index = MapIndex::new(&collision).unwrap();
    assert!(loader_map_snapshot(&collision_index, key, &mut budget).is_err());
    assert!(unique_mapping_for_offset(&executable, 0x5000).is_err());
}

fn overlay_split_snapshot_fixture() -> (ObjectKey, ObjectKey, Vec<MapEntry>, tempfile::TempDir, File)
{
    use crate::discovery::identity::test_fixture::overlay as overlay_key_fixture;
    // The fd names the overlay device; pre-6.8 maps prints the backing one.
    let fd_key = overlay_key_fixture(41);
    let maps_key = ObjectKey {
        device: Device {
            major: 0,
            minor: 21,
        },
        inode: fd_key.inode,
    };
    let maps = vec![MapEntry {
        start: 0x700000,
        end: 0x701000,
        file_offset: 0,
        permissions: *b"r-xp",
        device: maps_key.device,
        inode: maps_key.inode,
        raw_path: Some(b"/lib/ld.so".to_vec()),
    }];
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("loader.so");
    std::fs::write(&path, "p11scope-loader-probe").unwrap();
    let file = std::fs::File::open(&path).unwrap();
    (fd_key, maps_key, maps, dir, file)
}

#[test]
fn executable_snapshot_retries_on_the_probed_overlay_key() {
    use crate::discovery::identity::test_fixture::FakeSelfMappingProbe;
    let (fd_key, maps_key, maps, _dir, file) = overlay_split_snapshot_fixture();
    let mut budget = CaptureWorkBudget::default();
    let index = MapIndex::new(&maps).unwrap();
    assert_eq!(
        executable_map_snapshot(&index, fd_key, &mut budget).unwrap_err(),
        NO_EXECUTABLE_MAPPING_REASON
    );
    let probe = FakeSelfMappingProbe::new(true, Some(maps_key));
    let found = executable_snapshot_for_fd(&index, &file, fd_key, &mut budget, &probe).unwrap();
    assert_eq!(found.len(), 1);
    assert_eq!(found[0].1, PathBuf::from("/lib/ld.so"));
}

#[test]
fn executable_snapshot_keeps_todays_error_when_the_probe_refuses() {
    use crate::discovery::identity::test_fixture::FakeSelfMappingProbe;
    let (fd_key, maps_key, maps, _dir, file) = overlay_split_snapshot_fixture();
    let mut budget = CaptureWorkBudget::default();
    let index = MapIndex::new(&maps).unwrap();
    let probe = FakeSelfMappingProbe::new(false, Some(maps_key));
    assert_eq!(
        executable_snapshot_for_fd(&index, &file, fd_key, &mut budget, &probe).unwrap_err(),
        NO_EXECUTABLE_MAPPING_REASON
    );
    let mut stopped = CaptureWorkBudget::default();
    assert!(!stopped.charge(u64::MAX));
    let probe = FakeSelfMappingProbe::new(true, Some(maps_key));
    assert_eq!(
        executable_snapshot_for_fd(&index, &file, fd_key, &mut stopped, &probe).unwrap_err(),
        WORK_CEILING_REASON,
        "a budget stop is not a missing mapping and must not retry"
    );
    assert_eq!(probe.overlay_checks.get(), 0);
}

#[test]
fn loader_snapshot_retries_on_the_probed_overlay_key() {
    use crate::discovery::identity::test_fixture::FakeSelfMappingProbe;
    let (fd_key, maps_key, maps, _dir, file) = overlay_split_snapshot_fixture();
    let mut budget = CaptureWorkBudget::default();
    let index = MapIndex::new(&maps).unwrap();
    let probe = FakeSelfMappingProbe::new(true, Some(maps_key));
    let (path, found) = loader_snapshot_for_fd(&index, &file, fd_key, &mut budget, &probe).unwrap();
    assert_eq!(path, PathBuf::from("/lib/ld.so"));
    assert_eq!(found.len(), 1);
}

#[test]
fn loader_pin_match_accepts_equal_keys_without_probe() {
    use crate::discovery::identity::test_fixture::FakeSelfMappingProbe;
    let (fd_key, _maps_key, _maps, _dir, file) = overlay_split_snapshot_fixture();
    let mut budget = CaptureWorkBudget::default();
    let probe = FakeSelfMappingProbe::new(true, None);
    assert!(loader_pin_matches_locator(
        fd_key,
        fd_key,
        &file,
        &mut budget,
        &probe
    ));
    assert_eq!(probe.overlay_checks.get(), 0);
    assert_eq!(probe.probes.get(), 0);
}

#[test]
fn loader_pin_match_accepts_split_identity_on_probe_proof() {
    use crate::discovery::identity::test_fixture::FakeSelfMappingProbe;
    let (fd_key, maps_key, _maps, _dir, file) = overlay_split_snapshot_fixture();
    let mut budget = CaptureWorkBudget::default();
    let probe = FakeSelfMappingProbe::new(true, Some(maps_key));
    assert!(loader_pin_matches_locator(
        maps_key,
        fd_key,
        &file,
        &mut budget,
        &probe
    ));
    assert_eq!(probe.probes.get(), 1);
}

#[test]
fn loader_pin_match_refuses_genuine_mismatch() {
    use crate::discovery::identity::test_fixture::FakeSelfMappingProbe;
    use p11scope_manifest::maps::Device;
    let (fd_key, maps_key, _maps, _dir, file) = overlay_split_snapshot_fixture();
    let mut budget = CaptureWorkBudget::default();
    let other = ObjectKey {
        device: Device { major: 9, minor: 9 },
        inode: maps_key.inode,
    };
    let probe = FakeSelfMappingProbe::new(true, Some(other));
    assert!(!loader_pin_matches_locator(
        maps_key,
        fd_key,
        &file,
        &mut budget,
        &probe
    ));
}

#[test]
fn loader_pin_match_refuses_split_off_overlay() {
    use crate::discovery::identity::test_fixture::FakeSelfMappingProbe;
    let (fd_key, maps_key, _maps, _dir, file) = overlay_split_snapshot_fixture();
    let mut budget = CaptureWorkBudget::default();
    let probe = FakeSelfMappingProbe::new(false, Some(maps_key));
    assert!(!loader_pin_matches_locator(
        maps_key,
        fd_key,
        &file,
        &mut budget,
        &probe
    ));
    assert_eq!(probe.probes.get(), 0);
}

#[test]
fn matching_snapshot_never_consults_the_probe() {
    use crate::discovery::identity::test_fixture::FakeSelfMappingProbe;
    let (fd_key, _, _, _dir, file) = overlay_split_snapshot_fixture();
    let maps = vec![MapEntry {
        start: 0x700000,
        end: 0x701000,
        file_offset: 0,
        permissions: *b"r-xp",
        device: fd_key.device,
        inode: fd_key.inode,
        raw_path: Some(b"/lib/ld.so".to_vec()),
    }];
    let mut budget = CaptureWorkBudget::default();
    let index = MapIndex::new(&maps).unwrap();
    let probe = FakeSelfMappingProbe::new(true, Some(fd_key));
    assert!(executable_snapshot_for_fd(&index, &file, fd_key, &mut budget, &probe).is_ok());
    assert_eq!(probe.overlay_checks.get(), 0);
    assert_eq!(probe.probes.get(), 0);
}

/// The pre-6.8 overlayfs manifest join, forged: a scan pin filed under the
/// maps/backing key and a manifest pin for the same file under the opened
/// fd's overlay key, as `pin_scanned_object` and `pin_manifest_objects` file
/// them. `manifest_naming` records the retargeted (backing) provenance.
fn split_manifest_join_fixture() -> (
    tempfile::TempDir,
    Manifest,
    PinnedObjects,
    p11scope_manifest::maps::ObjectKey,
    p11scope_manifest::maps::ObjectKey,
    std::sync::Arc<std::fs::File>,
) {
    use crate::discovery::identity::test_fixture::{
        PATH as PROVIDER_PATH, manifest_pin, split_scan_pin,
    };
    let dir = tempfile::tempdir().unwrap();
    let file = overlay_backing_file(&dir, "provider.so");
    let maps_key = overlay_key(21);
    let fd_key = overlay_key(41);
    let mut scan = split_scan_pin(maps_key, fd_key, OVERLAY_SHA, 1);
    overlay_reback(&mut scan, &file);
    let mut manifest_pins = manifest_pin(fd_key, OVERLAY_SHA, 1);
    overlay_reback(&mut manifest_pins, &file);
    let mut pinned = scan;
    assert!(pinned.absorb(manifest_pins).is_empty());
    let mut manifest = manifest_naming(PROVIDER_PATH, Some(OVERLAY_SHA.to_string()));
    manifest.provenance_objects[0].device_major = maps_key.device.major;
    manifest.provenance_objects[0].device_minor = maps_key.device.minor;
    manifest.provenance_objects[0].inode = maps_key.inode;
    (dir, manifest, pinned, maps_key, fd_key, file)
}

fn refile_recorded_aliases(
    manifest: &Manifest,
    pinned: &mut PinnedObjects,
    budget: &mut CaptureWorkBudget,
    probe: &crate::discovery::identity::test_fixture::FakeSelfMappingProbe,
) {
    for object in &manifest.objects {
        let (key, path) = capture_manifest_object_key(manifest, object.id).unwrap();
        pinned.refile_split_manifest_alias(key, path, budget, probe);
    }
}

/// On pre-6.8 the exact manifest join misses its split pin; the shared
/// self-mapping probe re-files the manifest alias onto its scan pin, so the
/// engine merge, plan lowering and every per-function join resolve one
/// provider exactly as on >= 6.8.
#[test]
fn manifest_join_refiles_a_pre68_overlay_split_onto_its_scan_pin() {
    use crate::discovery::identity::test_fixture::{FakeSelfMappingProbe, PATH as PROVIDER_PATH};
    let (_dir, manifest, mut pinned, maps_key, _fd_key, _file) = split_manifest_join_fixture();
    assert_eq!(
        manifest_module_object(&manifest, &pinned),
        None,
        "the split join misses before the probe re-files it"
    );
    let mut budget = CaptureWorkBudget::default();
    let probe = FakeSelfMappingProbe::new(true, Some(maps_key));
    refile_recorded_aliases(&manifest, &mut pinned, &mut budget, &probe);
    let found = manifest_module_object(&manifest, &pinned)
        .expect("the probe re-files the split alias onto its scan pin");
    assert_eq!(
        pinned.summary(found).unwrap().key,
        maps_key,
        "the scan pin's maps key stays canonical downstream"
    );
    assert_eq!(
        pinned.sources(found),
        vec!["scan", "manifest"],
        "the re-filed pin carries both authorities, as on >= 6.8"
    );
    assert_eq!(
        pinned.id_for_path(PROVIDER_PATH),
        Some(found),
        "one manifest alias names the provider after re-filing"
    );
    assert_eq!(probe.probes.get(), 1, "the probe renders the join key once");
}
