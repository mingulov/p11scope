
const GOOD_MAPS: &[u8] = b"00400000-00401000 r-xp 00000000 08:01 11 /usr/lib/a.so\n\
00401000-00402000 r--p 00001000 08:01 11 /usr/lib/a.so\n";
// What a torn read looks like: a line served after another thread's
// mmap moved the cursor, so ranges arrive out of order.
const TORN_MAPS: &[u8] = b"00401000-00402000 r--p 00001000 08:01 11 /usr/lib/a.so\n\
00400000-00401000 r-xp 00000000 08:01 11 /usr/lib/a.so\n";

fn scripted(reads: Vec<&'static [u8]>) -> impl FnMut() -> std::io::Result<Vec<u8>> {
    let mut reads = reads.into_iter();
    move || Ok(reads.next().expect("no more scripted reads").to_vec())
}

#[test]
fn a_torn_self_maps_snapshot_is_read_again() {
    let entries = read_self_maps_with(scripted(vec![TORN_MAPS, TORN_MAPS, GOOD_MAPS])).unwrap();
    assert_eq!(entries.len(), 2);
    assert!(maps::MapIndex::new(&entries).is_ok());
}

#[test]
fn a_self_maps_snapshot_torn_on_every_attempt_is_refused() {
    let err = read_self_maps_with(scripted(vec![TORN_MAPS; scopekit_procfs::maps_read::TORN_MAPS_ATTEMPTS])).unwrap_err();
    assert!(err.contains("unsorted or overlapping"), "{err}");
}

#[test]
fn a_self_maps_parse_error_is_not_retried() {
    let mut calls = 0;
    let err = read_self_maps_with(|| {
        calls += 1;
        Ok(b"not a maps line\n".to_vec())
    })
    .unwrap_err();
    assert_eq!(calls, 1, "{err}");
}

#[test]
fn self_maps_stay_readable_while_another_thread_maps_and_unmaps() {
    use std::sync::atomic::{AtomicBool, Ordering};
    let stop = AtomicBool::new(false);
    std::thread::scope(|scope| {
        scope.spawn(|| {
            while !stop.load(Ordering::Relaxed) {
                let held: Vec<Vec<u8>> = (0..64).map(|_| vec![0u8; 1 << 20]).collect();
                drop(held);
            }
        });
        // Stop the mapper before asserting, so a failure cannot leave
        // the scope waiting on it forever.
        let failures: Vec<String> = (0..200).filter_map(|_| read_self_maps().err()).collect();
        stop.store(true, Ordering::Relaxed);
        assert!(failures.is_empty(), "torn snapshots surfaced: {failures:?}");
    });
}

#[test]
fn relative_module_is_rejected_before_loading() {
    let err = discover(Path::new("provider.so")).unwrap_err();
    assert!(err.contains("absolute path"), "{err}");
}

/// Reads one provider name the way discovery does: against this
/// process's live maps, scoped to `module_key`.
fn read_name_at(memory: &ProcessMemory, module_key: ObjectKey, address: usize) -> NameRead {
    let entries = read_self_maps().unwrap();
    let index = validated_map_index(&entries).unwrap();
    read_name(memory, &index, module_key, address)
}

const TEST_PROVIDER_KEY: ObjectKey = ObjectKey {
    device: Device { major: 8, minor: 1 },
    inode: 7,
};

/// Clone the live mappings containing `addrs`, re-keyed as provider
/// mappings: the bounds stay exactly what the kernel reported, only
/// provenance is scripted, so the 64-byte cap and the in-mapping bound
/// stay testable now that foreign mappings are refused.
fn provider_view(
    entries: &[maps::MapEntry],
    addrs: &[u64],
    module_key: ObjectKey,
) -> Vec<maps::MapEntry> {
    let index = validated_map_index(entries).unwrap();
    let mut view = Vec::new();
    for addr in addrs {
        let containing = index.containing(*addr).expect("test buffer is mapped");
        if view
            .iter()
            .all(|entry: &maps::MapEntry| entry.start != containing.start)
        {
            let mut entry = containing.clone();
            entry.device = module_key.device;
            entry.inode = module_key.inode;
            entry.raw_path = Some(b"/provider.so".to_vec());
            view.push(entry);
        }
    }
    view.sort_by_key(|entry| entry.start);
    view
}

#[test]
fn provider_names_are_read_through_a_bounded_snapshot() {
    let memory = ProcessMemory::open().unwrap();
    let exact = b"PKCS 11\0ignored";
    let overlong = [b'x'; INTERFACE_NAME_CAP];
    let entries = read_self_maps().unwrap();
    let view = provider_view(
        &entries,
        &[exact.as_ptr() as u64, overlong.as_ptr() as u64],
        TEST_PROVIDER_KEY,
    );
    let index = validated_map_index(&view).unwrap();
    let name = read_name(&memory, &index, TEST_PROVIDER_KEY, exact.as_ptr() as usize);
    assert_eq!(name.raw.as_deref(), Some(b"PKCS 11".as_slice()));
    assert_eq!(name.lossy.as_deref(), Some("PKCS 11"));
    assert_eq!(name.error, None);

    let name = read_name(
        &memory,
        &index,
        TEST_PROVIDER_KEY,
        overlong.as_ptr() as usize,
    );
    let expected = format!("overlong interface name (cap {INTERFACE_NAME_CAP} bytes)");
    assert_eq!(name.error.as_deref(), Some(expected.as_str()));
    assert_eq!(name.raw.as_deref(), Some(overlong.as_slice()));

    assert!(memory.read_exact(usize::MAX, 2).is_err());
}

#[test]
fn interface_name_read_stops_at_the_readable_mapping_end() {
    let memory = ProcessMemory::open().unwrap();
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
    const PREFIX: &[u8] = b"EDGE!";
    const ADJACENT: &[u8] = b"ADJACENT_SECRET\0";
    let address = unsafe { (base as *mut u8).add(page - PREFIX.len()) };
    let second = unsafe { (base as *mut u8).add(page) };
    unsafe {
        std::ptr::copy_nonoverlapping(PREFIX.as_ptr(), address, PREFIX.len());
        std::ptr::copy_nonoverlapping(ADJACENT.as_ptr(), second, ADJACENT.len());
    }
    assert_eq!(
        unsafe { libc::mprotect(second.cast(), page, libc::PROT_READ) },
        0
    );
    let entries = read_self_maps().unwrap();
    let containing = entries
        .iter()
        .find(|entry| entry.start <= address as u64 && (address as u64) < entry.end)
        .expect("the name pointer is mapped");
    assert_eq!(containing.permissions[0], b'r');
    assert_eq!(containing.end, address as u64 + PREFIX.len() as u64);

    let view = provider_view(&entries, &[address as u64], TEST_PROVIDER_KEY);
    let provider_index = validated_map_index(&view).unwrap();
    let name = read_name(
        &memory,
        &provider_index,
        TEST_PROVIDER_KEY,
        address as usize,
    );
    assert_eq!(unsafe { libc::munmap(base, page * 2) }, 0);

    let error = name.error.as_deref().expect("an in-VMA NUL is required");
    assert_eq!(error, "unterminated interface name at readable mapping end");
    assert!(
        name.raw
            .as_deref()
            .is_none_or(|raw| raw.len() <= PREFIX.len()),
        "the read crossed into the adjacent mapping: {:?}",
        name.raw
    );
}

#[test]
fn name_read_reports_a_short_pread_without_an_address() {
    // A regular file shorter than the read offset answers Ok(0):
    // the helper's address never enters the diagnostic.
    let dir = std::env::temp_dir().join(format!("name-short-pread-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();
    let path = dir.join("short");
    std::fs::write(&path, b"01234567").unwrap();
    let memory = ProcessMemory(File::open(&path).unwrap());
    let probe = b"unread\0";
    let entries = read_self_maps().unwrap();
    let view = provider_view(&entries, &[probe.as_ptr() as u64], TEST_PROVIDER_KEY);
    let index = validated_map_index(&view).unwrap();
    let name = read_name(&memory, &index, TEST_PROVIDER_KEY, probe.as_ptr() as usize);
    assert!(name.raw.is_none());
    assert!(name.lossy.is_none());
    assert_eq!(name.error.as_deref(), Some("short name pread"));
    std::fs::remove_dir_all(dir).unwrap();
}

#[test]
fn name_read_reports_a_failed_pread_without_an_address() {
    // A write-only descriptor fails the read: only the fixed prefix
    // plus the OS error are recorded, never the address.
    let dir = std::env::temp_dir().join(format!("name-failed-pread-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();
    let path = dir.join("write-only");
    std::fs::write(&path, b"01234567").unwrap();
    let memory = ProcessMemory(File::options().write(true).open(&path).unwrap());
    let probe = b"unread\0";
    let entries = read_self_maps().unwrap();
    let view = provider_view(&entries, &[probe.as_ptr() as u64], TEST_PROVIDER_KEY);
    let index = validated_map_index(&view).unwrap();
    let name = read_name(&memory, &index, TEST_PROVIDER_KEY, probe.as_ptr() as usize);
    assert!(name.raw.is_none());
    assert!(name.lossy.is_none());
    let error = name.error.as_deref().expect("a failed read is refused");
    // Exact on this Linux target: any inserted address, before or
    // after the OS error, fails here.
    assert_eq!(error, "name pread failed: Bad file descriptor (os error 9)");
    std::fs::remove_dir_all(dir).unwrap();
}

#[test]
fn interface_name_outside_readable_mappings_is_refused() {
    let memory = ProcessMemory::open().unwrap();

    let unmapped = read_name_at(&memory, TEST_PROVIDER_KEY, usize::MAX);
    assert!(unmapped.raw.is_none());
    let error = unmapped
        .error
        .as_deref()
        .expect("an unmapped pointer is refused");
    assert!(error.contains("outside any mapping"), "{error}");

    let page = unsafe { libc::sysconf(libc::_SC_PAGESIZE) as usize };
    let base = unsafe {
        libc::mmap(
            std::ptr::null_mut(),
            page,
            libc::PROT_READ | libc::PROT_WRITE,
            libc::MAP_PRIVATE | libc::MAP_ANONYMOUS,
            -1,
            0,
        )
    };
    assert_ne!(base, libc::MAP_FAILED);
    let secret = b"PROTECTED\0";
    unsafe {
        std::ptr::copy_nonoverlapping(secret.as_ptr(), base.cast::<u8>(), secret.len());
    }
    assert_eq!(unsafe { libc::mprotect(base, page, libc::PROT_NONE) }, 0);

    let unreadable = read_name_at(&memory, TEST_PROVIDER_KEY, base as usize);
    assert_eq!(unsafe { libc::munmap(base, page) }, 0);

    assert!(unreadable.raw.is_none());
    let error = unreadable
        .error
        .as_deref()
        .expect("a non-readable mapping is refused");
    assert!(error.contains("non-readable"), "{error}");
}

/// One out-of-provider pointer must publish nothing: the address
/// has to be readable (so the refusal comes from the provider-scope
/// check, not an earlier arm) and the refusal stays recorded.
fn assert_name_outside_provider_is_refused(
    memory: &ProcessMemory,
    index: &maps::MapIndex<'_>,
    address: usize,
    label: &str,
) {
    let containing = index
        .containing(address as u64)
        .unwrap_or_else(|| panic!("{label}: the probe address must be mapped"));
    assert_eq!(
        containing.permissions[0], b'r',
        "{label}: the probe address must stay readable"
    );
    let name = read_name(memory, index, TEST_PROVIDER_KEY, address);
    assert!(
        name.raw.is_none(),
        "{label}: out-of-provider bytes were published: {name:?}"
    );
    let error = name.error.as_deref().unwrap_or_else(|| {
        panic!("{label}: an out-of-provider pointer needs a recorded refusal: {name:?}")
    });
    assert!(error.contains("provider mappings"), "{label}: {error}");
}

#[test]
fn interface_name_outside_provider_mappings_is_refused() {
    let memory = ProcessMemory::open().unwrap();
    let entries = read_self_maps().unwrap();
    let index = validated_map_index(&entries).unwrap();
    // A hostile provider can point pInterfaceName at any readable
    // mapping; readable with an in-mapping NUL is not enough: only
    // provider bytes may publish. Each buffer below pins a different
    // refusal arm while staying live, readable and NUL-terminated.
    // The .rodata literal is file-backed with the wrong key: the
    // foreign-File arm.
    let rodata_name = b"HOSTILE_RODATA_NAME\0";
    let rodata_addr = rodata_name.as_ptr() as usize;
    let file_key = match index.resolve(rodata_addr as u64) {
        maps::Resolved::File { device, inode, .. } => ObjectKey { device, inode },
        resolved => panic!("the literal must stay file-backed: {resolved:?}"),
    };
    assert_ne!(
        file_key, TEST_PROVIDER_KEY,
        "the literal must keep the wrong key"
    );
    assert_name_outside_provider_is_refused(&memory, &index, rodata_addr, "rodata");
    // Real heap and stack buffers are Anonymous mappings: the
    // stack/environment arm, where heap and environment secrets live
    // (the helper retains its environment).
    let heap_name: Box<[u8]> = b"HOSTILE_HEAP_NAME\0".to_vec().into_boxed_slice();
    let heap_addr = heap_name.as_ptr() as usize;
    assert!(
        matches!(index.resolve(heap_addr as u64), maps::Resolved::Anonymous),
        "the heap buffer must stay anonymous"
    );
    assert_name_outside_provider_is_refused(&memory, &index, heap_addr, "heap");
    let stack_name = *b"HOSTILE_STACK_NAME\0";
    let stack_addr = stack_name.as_ptr() as usize;
    assert!(
        matches!(index.resolve(stack_addr as u64), maps::Resolved::Anonymous),
        "the stack buffer must stay anonymous"
    );
    assert_name_outside_provider_is_refused(&memory, &index, stack_addr, "stack");
}

/// A real address-bearing header failure, proving the probes below
/// strip something genuine rather than passing on an empty echo.
fn address_bearing_header_error(memory: &ProcessMemory) -> String {
    let header = read_version(memory, 0x1000).unwrap_err();
    assert!(
        header.contains("0x"),
        "the probe needs a real address-bearing failure: {header}"
    );
    header
}

fn assert_walk_detail_has_no_address(detail: &str) {
    assert!(
        !detail.contains("0x") && !detail.contains("pread"),
        "walk detail leaks a read address: {detail}"
    );
}

#[test]
fn surface_walk_function_detail_carries_no_address() {
    let memory = ProcessMemory::open().unwrap();
    // An unmapped table base reads like a torn provider table: every
    // word fails. The diagnostic must keep fixed text plus the ordinal
    // count, never the helper's raw pread address.
    let legacy = Surface::LegacyFunctionList {
        version: cryptoki_sys::CK_VERSION {
            major: 2,
            minor: 40,
        },
    };
    let snapshot = snapshot_table(&memory, 0x1000, inventory_tables(legacy));
    assert!(
        snapshot.values.is_empty(),
        "the unmapped base must read nothing"
    );
    let WalkOutcome::Unreadable { detail } = &snapshot.walk else {
        panic!(
            "an unreadable table must stay unreadable: {:?}",
            snapshot.walk
        );
    };
    assert_walk_detail_has_no_address(detail);
}

#[test]
fn surface_walk_header_detail_carries_no_address() {
    let memory = ProcessMemory::open().unwrap();
    // The version-header arm echoes a real header read failure.
    let header = address_bearing_header_error(&memory);
    let snapshot = inventory_snapshot(&memory, 0x1000, Err(header.as_str()));
    let WalkOutcome::Unreadable { detail } = &snapshot.walk else {
        panic!(
            "an unreadable header must stay unreadable: {:?}",
            snapshot.walk
        );
    };
    assert_walk_detail_has_no_address(detail);
}

#[test]
fn walked_table_header_detail_carries_no_address() {
    let memory = ProcessMemory::open().unwrap();
    // A readable table with an unreadable header keeps its words; only
    // the header echo can carry an address.
    let header = address_bearing_header_error(&memory);
    let words = [0usize; 104];
    let snapshot = inventory_snapshot(&memory, words.as_ptr() as usize, Err(header.as_str()));
    assert_eq!(
        snapshot.values.len(),
        68,
        "the legacy walk keeps its complete words"
    );
    let WalkOutcome::Unreadable { detail } = &snapshot.walk else {
        panic!(
            "an unreadable header must stay unreadable: {:?}",
            snapshot.walk
        );
    };
    assert_walk_detail_has_no_address(detail);
}

#[test]
fn interface_name_read_is_capped_at_64_bytes() {
    let memory = ProcessMemory::open().unwrap();
    let overlong = vec![b'x'; 256];
    let entries = read_self_maps().unwrap();
    let view = provider_view(&entries, &[overlong.as_ptr() as u64], TEST_PROVIDER_KEY);
    let index = validated_map_index(&view).unwrap();
    let name = read_name(
        &memory,
        &index,
        TEST_PROVIDER_KEY,
        overlong.as_ptr() as usize,
    );
    assert_eq!(name.raw.as_deref().map(<[u8]>::len), Some(64));
    let error = name
        .error
        .as_deref()
        .expect("a name without a NUL is refused");
    let expected = format!("overlong interface name (cap {INTERFACE_NAME_CAP} bytes)");
    assert_eq!(error, expected.as_str());
}

#[test]
fn mapped_path_identity_requires_device_and_inode() {
    let exe = small_owned_elf();
    let key = identity_and_key(&exe, &IdentifyBudget::default())
        .unwrap()
        .0;
    assert!(
        validated_identity(&exe, key, &IdentifyBudget::default())
            .unwrap()
            .reusable
    );

    let wrong = ObjectKey {
        inode: key.inode.wrapping_add(1),
        ..key
    };
    let err = validated_identity(&exe, wrong, &IdentifyBudget::default()).unwrap_err();
    assert!(err.contains("device/inode mismatch"), "{err}");
}

/// A distinct-key copy of the small fixture: same bytes, fresh
/// inode, so charge-once tests can tell rechecks from new objects.
fn copied_owned_elf(name: &str) -> PathBuf {
    let dir = std::env::temp_dir().join(format!(
        "p11scope-discover-copy-{name}-{}",
        std::process::id()
    ));
    std::fs::create_dir_all(&dir).unwrap();
    let path = dir.join("copy.so");
    std::fs::copy(small_owned_elf(), &path).unwrap();
    path
}

#[test]
fn identify_reads_share_one_cumulative_byte_budget() {
    let exe = small_owned_elf();
    let len = std::fs::metadata(&exe).unwrap().len();
    let other = selection_spend_fixture();
    let other_len = std::fs::metadata(&other).unwrap().len();
    let budget = IdentifyBudget::default();
    let key = identity_and_key(&exe, &budget).unwrap().0;
    assert_eq!(budget.spent.get(), len, "the first read charges its bytes");
    validated_identity(&exe, key, &budget).unwrap();
    assert_eq!(
        budget.spent.get(),
        len,
        "a recheck of a charged key streams free"
    );
    identity_and_key(&other, &budget).unwrap();
    assert_eq!(
        budget.spent.get(),
        len + other_len,
        "a distinct key charges again"
    );
    // Near the cap the next fresh key debits its partial head, then
    // fails: never an upfront size refusal, and a failed inspection
    // keeps its partial debit.
    budget.spent.set(MAX_TOTAL_OBJECT_BYTES - 10);
    let third = copied_owned_elf("identify-third");
    let third_file = scopekit_heldfile::open_object(&third).unwrap();
    let third_key = file_key(&third_file).unwrap();
    let error = validated_identity(&third, third_key, &budget).unwrap_err();
    assert_eq!(
        error,
        format!(
            "cannot identify {} for reuse: read failed: identified objects total more than the {MAX_TOTAL_OBJECT_BYTES}-byte limit",
            third.display()
        )
    );
    assert_eq!(
        budget.spent.get(),
        MAX_TOTAL_OBJECT_BYTES,
        "the partial head stays debited"
    );
}

/// An identification that spends its total exactly ends cleanly:
/// the terminating zero-read probes EOF free instead of refusing
/// the spent allowance as a shortfall — and the recheck streams
/// its charged span the same way.
#[test]
fn exact_total_budget_ends_at_eof_instead_of_refusing() {
    let path = copied_owned_elf("exact-total");
    let len = std::fs::metadata(&path).unwrap().len();
    let budget = IdentifyBudget::default();
    budget.spent.set(MAX_TOTAL_OBJECT_BYTES - len);
    let (key, _) = identity_and_key(&path, &budget).unwrap();
    assert_eq!(budget.spent.get(), MAX_TOTAL_OBJECT_BYTES);
    validated_identity(&path, key, &budget).unwrap();
    assert_eq!(budget.spent.get(), MAX_TOTAL_OBJECT_BYTES);
}

/// Charge-state lifecycle twin: a first identification that fails
/// after a partial debit must NOT mark the key charged — the
/// immediate recheck is still a charged attempt and fails closed
/// instead of streaming the whole file free.
#[test]
fn failed_partial_first_identification_stays_uncharged() {
    let third = copied_owned_elf("twin-third");
    let third_file = scopekit_heldfile::open_object(&third).unwrap();
    let third_key = file_key(&third_file).unwrap();
    let budget = IdentifyBudget::default();
    budget.spent.set(MAX_TOTAL_OBJECT_BYTES - 10);
    let error = validated_identity(&third, third_key, &budget).unwrap_err();
    assert_eq!(
        error,
        format!(
            "cannot identify {} for reuse: read failed: identified objects total more than the {MAX_TOTAL_OBJECT_BYTES}-byte limit",
            third.display()
        )
    );
    assert_eq!(budget.spent.get(), MAX_TOTAL_OBJECT_BYTES);
    let error = validated_identity(&third, third_key, &budget).unwrap_err();
    assert_eq!(
        error,
        format!(
            "cannot identify {} for reuse: read failed: identified objects total more than the {MAX_TOTAL_OBJECT_BYTES}-byte limit",
            third.display()
        )
    );
    assert_eq!(budget.spent.get(), MAX_TOTAL_OBJECT_BYTES);
}

/// A key whose bytes read in full but fail identification (here:
/// unparseable bytes) is not marked charged either: every attempt
/// debits until one succeeds.
/// Split-identity twin: the same fd identified first under its own
/// file key F and then under its maps rendering M (bridged by the
/// probe) debits once — charging follows the opened fd, not the
/// expected key — so the second identification leaves `spent`
/// unchanged.
#[test]
fn split_identity_recheck_under_maps_key_is_free() {
    let exe = small_owned_elf();
    let len = std::fs::metadata(&exe).unwrap().len();
    let file = scopekit_heldfile::open_object(&exe).unwrap();
    let fd_key = file_key(&file).unwrap();
    let probe = FakeSelfMappingProbe::new(true, Some(split_maps_key()));
    let mut budget = UnboundedProbeBudget;
    let spent = IdentifyBudget::default();
    validated_file_identity_with_probe(&exe, &file, fd_key, &probe, &mut budget, &spent).unwrap();
    assert_eq!(spent.spent.get(), len);
    validated_file_identity_with_probe(&exe, &file, split_maps_key(), &probe, &mut budget, &spent)
        .unwrap();
    assert_eq!(
        spent.spent.get(),
        len,
        "same fd under its maps key streams free"
    );
}

#[test]
fn failed_parse_does_not_charge_the_key() {
    let dir = std::env::temp_dir().join(format!(
        "p11scope-discover-unparseable-{}",
        std::process::id()
    ));
    std::fs::create_dir_all(&dir).unwrap();
    let path = dir.join("note.bin");
    std::fs::write(&path, b"this is not an ELF object").unwrap();
    let len = std::fs::metadata(&path).unwrap().len();
    let file = scopekit_heldfile::open_object(&path).unwrap();
    let key = file_key(&file).unwrap();
    let budget = IdentifyBudget::default();
    validated_identity(&path, key, &budget).unwrap_err();
    assert_eq!(budget.spent.get(), len);
    validated_identity(&path, key, &budget).unwrap_err();
    assert_eq!(
        budget.spent.get(),
        2 * len,
        "a failed key re-debits instead of streaming free"
    );
}

/// Same-inode growth twin: charging records the byte span the
/// first identification paid for, and a recheck past it refuses
/// instead of streaming the unbounded tail free.
#[test]
fn recheck_past_the_charged_span_refuses() {
    let exe = copied_owned_elf("grown-span");
    let len = std::fs::metadata(&exe).unwrap().len();
    let budget = IdentifyBudget::default();
    let key = identity_and_key(&exe, &budget).unwrap().0;
    assert_eq!(budget.spent.get(), len);
    // Grow the same inode modestly: trailing zeros keep the
    // headers valid, so only the charged-span gate refuses.
    std::fs::OpenOptions::new()
        .write(true)
        .open(&exe)
        .unwrap()
        .set_len(len + 4096)
        .unwrap();
    let error = validated_identity(&exe, key, &budget).unwrap_err();
    assert!(
        error.contains("charged span"),
        "a grown recheck names its gap: {error}"
    );
    assert_eq!(budget.spent.get(), len, "the refused tail debits nothing");
}

/// The fifty-gigabyte twin of the span refusal: the same inode
/// grown sparse refuses at the charged edge without reading the
/// tail, so the recheck stays bounded no matter how far the file
/// grew after its first identification.
#[test]
fn recheck_of_a_charged_key_grown_to_fifty_gigabytes_refuses_fast() {
    let exe = copied_owned_elf("grown-50g");
    let len = std::fs::metadata(&exe).unwrap().len();
    let budget = IdentifyBudget::default();
    let key = identity_and_key(&exe, &budget).unwrap().0;
    // An unchanged recheck still streams free — and its
    // completion keeps the charged span for the grown recheck.
    validated_identity(&exe, key, &budget).unwrap();
    assert_eq!(budget.spent.get(), len);
    std::fs::OpenOptions::new()
        .write(true)
        .open(&exe)
        .unwrap()
        .set_len(50 * 1024 * 1024 * 1024)
        .unwrap();
    let error = validated_identity(&exe, key, &budget).unwrap_err();
    assert!(
        error.contains("charged span"),
        "a 50G grown recheck names its gap: {error}"
    );
    assert_eq!(budget.spent.get(), len, "the refused tail debits nothing");
}

#[test]
fn provenance_reads_share_the_identify_budget() {
    let exe = small_owned_elf();
    let len = std::fs::metadata(&exe).unwrap().len();
    let file = scopekit_heldfile::open_object(&exe).unwrap();
    let key = file_key(&file).unwrap();
    let other = copied_owned_elf("prov-other");
    let other_len = std::fs::metadata(&other).unwrap().len();
    let other_file = scopekit_heldfile::open_object(&other).unwrap();
    let other_key = file_key(&other_file).unwrap();
    let budget = IdentifyBudget::default();
    validated_identity(&exe, key, &budget).unwrap();
    validated_provenance_identity(&exe, &file, key, &budget).unwrap();
    assert_eq!(
        budget.spent.get(),
        len,
        "a recheck of a charged key streams free"
    );
    validated_provenance_identity(&other, &other_file, other_key, &budget).unwrap();
    assert_eq!(
        budget.spent.get(),
        len + other_len,
        "module and provenance reads share one counter"
    );
    budget.spent.set(MAX_TOTAL_OBJECT_BYTES - 10);
    let third = copied_owned_elf("prov-third");
    let third_file = scopekit_heldfile::open_object(&third).unwrap();
    let third_key = file_key(&third_file).unwrap();
    let error = validated_provenance_identity(&third, &third_file, third_key, &budget).unwrap_err();
    assert_eq!(
        error,
        format!(
            "cannot identify {} for reuse: read failed: identified objects total more than the {MAX_TOTAL_OBJECT_BYTES}-byte limit",
            third.display()
        )
    );
    assert_eq!(budget.spent.get(), MAX_TOTAL_OBJECT_BYTES);
}

/// One synthetic maps line carrying `key`, for tests that must not
/// depend on a live (tearing) maps read. Addresses are fixed: only
/// device/inode feed the key under test.
fn scripted_maps_bytes(key: &ObjectKey) -> Vec<u8> {
    format!(
        "10000000-10001000 r-xp 00000000 {:02x}:{:02x} {} /synthetic/probe-target\n",
        key.device.major, key.device.minor, key.inode
    )
    .into_bytes()
}

/// A minimal provider whose C_GetInterface answers CKR_OK with a
/// garbage table pointer: every selection query runs both maps
/// snapshots, then fails reading the interface. Shape-only; the
/// table is never walked.
fn selection_spend_fixture() -> PathBuf {
    static FIXTURE: std::sync::OnceLock<PathBuf> = std::sync::OnceLock::new();
    FIXTURE
            .get_or_init(|| {
                let dir = std::env::temp_dir().join(format!(
                    "p11scope-discover-spend-{}",
                    std::process::id()
                ));
                std::fs::create_dir_all(&dir).unwrap();
                let source = dir.join("selection-spend.c");
                let path = dir.join("selection-spend.so");
                std::fs::write(
                    &source,
                    "typedef unsigned long CK_RV;\n\
                     typedef unsigned long CK_FLAGS;\n\
                     CK_RV C_GetInterface(void *name, void *version, void **output, CK_FLAGS flags) {\n\
                         (void)name; (void)version; (void)flags;\n\
                         *output = (void *)0x12345;\n\
                         return 0;\n\
                     }\n",
                )
                .unwrap();
                assert!(
                    std::process::Command::new("gcc")
                        .args(["-shared", "-fPIC", "-o"])
                        .arg(&path)
                        .arg(&source)
                        .status()
                        .unwrap()
                        .success(),
                    "the selection-spend fixture must compile"
                );
                path
            })
            .clone()
}

/// Selection snapshots share the budget: one selection run over the
/// garbage-output fixture charges exactly one module read however
/// many snapshots recheck it. Per-closure counter threading is
/// pinned by the wiring shape test below: spend alone cannot
/// attribute free rechecks. The snapshots parse scripted maps
/// bytes, so no live (tearing) read can skip a debit: single
/// attempt.
#[test]
fn selection_snapshots_charge_the_shared_identify_budget() {
    let provider = selection_spend_fixture();
    let lib = unsafe { Library::new(&provider) }.unwrap();
    let memory = ProcessMemory::open().unwrap();
    let len = std::fs::metadata(&provider).unwrap().len();
    let module_file = scopekit_heldfile::open_object(&provider).unwrap();
    let module_file_key = file_key(&module_file).unwrap();
    let module_identity = identity_and_key(&provider, &IdentifyBudget::default())
        .unwrap()
        .1;
    let maps_bytes = scripted_maps_bytes(&module_file_key);
    let spent = Rc::new(IdentifyBudget::default());
    let mut objects = ObjectTable::new(
        provider.clone(),
        module_file_key,
        module_identity.clone(),
        BTreeSet::from([module_file_key]),
        Rc::clone(&spent),
    );
    let (acquisition, queries) = selection_acquisition(
        &lib,
        Some(1),
        Some(1),
        &memory,
        &[],
        &provider,
        module_file_key,
        module_file_key,
        &module_identity,
        &mut objects,
        &spent,
        &|| Ok(maps_bytes.clone()),
    );
    assert_eq!(acquisition, SelectionAcquisition::Queried);
    assert_eq!(queries.len(), 10);
    assert_eq!(
        spent.spent.get(),
        len,
        "the first snapshot charges the module; its rechecks stream free"
    );
}

/// The production pipeline honors the injected budget end to end: a
/// fresh counter yields a valid manifest with debited bytes, while an
/// exhausted counter fails the discovery at the first identify read.
/// Driven on the selection-spend fixture through `discover_with_budget`.
#[test]
fn discovery_pipeline_honors_the_injected_budget() {
    let provider = selection_spend_fixture();
    let open_memory = || ProcessMemory::open().unwrap().0;
    let spent = Rc::new(IdentifyBudget::default());
    let manifest = discover_with_budget(&provider, open_memory(), Rc::clone(&spent)).unwrap();
    // Exact end-to-end spend: every debited byte belongs to a
    // distinct object the manifest or its provenance records, each
    // counted once by key.
    let mut paths = BTreeSet::new();
    for object in &manifest.objects {
        paths.insert(object.path.clone());
    }
    for object in &manifest.provenance_objects {
        paths.insert(object.path.clone());
    }
    let mut by_key = BTreeMap::new();
    for path in &paths {
        let file = std::fs::File::open(path).unwrap();
        let key = file_key(&file).unwrap();
        let len = file.metadata().unwrap().len();
        by_key.entry(key).or_insert(len);
    }
    let expected: u64 = by_key.values().sum();
    assert_eq!(
        spent.spent.get(),
        expected,
        "the pipeline debits exactly its distinct objects"
    );
    assert!(
        p11scope_manifest::validate::validate_structure(&manifest).is_empty(),
        "the budgeted discovery stays structurally valid"
    );
    let spent = Rc::new(IdentifyBudget::exhausted_for_test());
    let error = discover_with_budget(&provider, open_memory(), spent).unwrap_err();
    assert_eq!(
        error,
        format!(
            "cannot identify {} for reuse: read failed: identified objects total more than the {MAX_TOTAL_OBJECT_BYTES}-byte limit",
            provider.display()
        )
    );
}

/// The public entry delegates to the budgeted pipeline: full
/// discovery through `discover_with_self_memory` succeeds with a
/// valid manifest. Behavioral backstop for the wiring pin below: a
/// deleted delegation panics here instead of passing silently.
#[test]
fn public_entry_discovers_through_the_budgeted_pipeline() {
    let provider = selection_spend_fixture();
    let manifest = discover_with_self_memory(&provider, ProcessMemory::open().unwrap().0).unwrap();
    assert!(
        p11scope_manifest::validate::validate_structure(&manifest).is_empty(),
        "public-entry discovery stays structurally valid"
    );
}
