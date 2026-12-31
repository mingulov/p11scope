
#[test]
fn interface_names_do_not_cross_readable_vmas() {
    let _guard = serial_guard();
    const PREFIX: &[u8] = b"EDGE";
    const ADJACENT: &[u8] = b"ADJACENT_SECRET\0";

    let dir = tmp("scan-interface-vma-boundary");
    let source = dir.join("interface_array.c");
    std::fs::write(&source, INTERFACE_ARRAY_FIXTURE).unwrap();
    let so = compile(&dir, "vma-ifaces", &source, &[]);
    let page = unsafe { libc::sysconf(libc::_SC_PAGESIZE) as usize };
    assert!(page.is_power_of_two());

    let file = std::fs::OpenOptions::new()
        .read(true)
        .write(true)
        .open(&so)
        .unwrap();
    let first_offset = file.metadata().unwrap().len().next_multiple_of(page as u64);
    file.set_len(first_offset + 3 * page as u64).unwrap();
    file.write_all_at(PREFIX, first_offset + page as u64 - PREFIX.len() as u64)
        .unwrap();
    file.write_all_at(ADJACENT, first_offset + 2 * page as u64)
        .unwrap();

    let reserved = unsafe {
        libc::mmap(
            std::ptr::null_mut(),
            2 * page,
            libc::PROT_NONE,
            libc::MAP_PRIVATE | libc::MAP_ANONYMOUS,
            -1,
            0,
        )
    };
    assert_ne!(reserved, libc::MAP_FAILED);
    let first = unsafe {
        libc::mmap(
            reserved,
            page,
            libc::PROT_READ,
            libc::MAP_PRIVATE | libc::MAP_FIXED,
            file.as_raw_fd(),
            first_offset as libc::off_t,
        )
    };
    assert_eq!(first, reserved);
    let second_address = unsafe { reserved.cast::<u8>().add(page).cast() };
    let second = unsafe {
        libc::mmap(
            second_address,
            page,
            libc::PROT_READ,
            libc::MAP_PRIVATE | libc::MAP_FIXED,
            file.as_raw_fd(),
            (first_offset + 2 * page as u64) as libc::off_t,
        )
    };
    assert_eq!(second, second_address);
    let name = unsafe { reserved.cast::<u8>().add(page - PREFIX.len()) };

    load_and_populate(&so);
    let path = std::ffi::CString::new(so.to_str().unwrap()).unwrap();
    let handle = unsafe { libc::dlopen(path.as_ptr(), libc::RTLD_NOW | libc::RTLD_LOCAL) };
    assert!(!handle.is_null());
    let symbol = std::ffi::CString::new("p11scope_set_vendor_name").unwrap();
    let setter = unsafe { libc::dlsym(handle, symbol.as_ptr()) };
    assert!(!setter.is_null());
    let setter: extern "C" fn(*mut libc::c_char) = unsafe { std::mem::transmute(setter) };
    setter(name.cast());

    let maps = scopekit_procfs::maps::parse_maps(
        &std::fs::read(format!("/proc/{}/maps", std::process::id())).unwrap(),
    )
    .unwrap();
    let name_address = name as u64;
    let containing = maps
        .iter()
        .find(|entry| entry.start <= name_address && name_address < entry.end)
        .unwrap();
    assert_eq!(containing.end, name_address + PREFIX.len() as u64);
    let adjacent = maps
        .iter()
        .find(|entry| entry.start == containing.end)
        .unwrap();
    assert_eq!(
        (adjacent.device, adjacent.inode),
        (containing.device, containing.inode)
    );

    let outcome = scan_self(std::slice::from_ref(&so));
    assert_eq!(unsafe { libc::munmap(reserved, 2 * page) }, 0);
    let module = outcome
        .modules()
        .iter()
        .find(|module| module.path.ends_with("vma-ifaces.so"))
        .unwrap();
    let boundary = module
        .interfaces
        .iter()
        .find(|interface| interface.flags == 0x55)
        .unwrap();
    assert_eq!(boundary.name_class, "unreadable");
    assert_eq!(boundary.name_lossy, None);

    let text = p11scope::inspect::render_text(
        std::process::id(),
        &outcome,
        &p11scope::discovery::identity::PinnedObjects::empty(),
    );
    assert!(
        !text.contains("EDGE"),
        "unterminated prefix became a name: {text}"
    );
    assert!(
        !text.contains("ADJACENT_SECRET"),
        "adjacent VMA bytes became a name: {text}"
    );
}

#[test]
fn a_table_less_object_and_a_non_elf_hint_produce_no_module_and_no_panic() {
    let _guard = serial_guard();
    let dir = tmp("scan-negative");
    let plain = dir.join("plain.so");
    let c = dir.join("plain.c");
    std::fs::write(&c, "int unrelated(void){return 1;}\n").unwrap();
    assert!(
        Command::new("gcc")
            .args(["-shared", "-fPIC", "-o"])
            .arg(&plain)
            .arg(&c)
            .status()
            .unwrap()
            .success()
    );
    load_and_populate_ignoring_missing_entry(&plain);

    let ScanOutcome::Scanned { modules, .. } = scan_self(std::slice::from_ref(&plain)) else {
        panic!("scan must be available")
    };
    // The hint is honoured, so the object is identified; it just has nothing in it.
    let module = modules
        .iter()
        .find(|m| m.path.ends_with("plain.so"))
        .expect("a hinted object that is mapped must be identified");
    assert!(
        module.tables.is_empty() && module.interfaces.is_empty() && module.exports.is_empty(),
        "an object with no table must yield no tables: {module:?}"
    );

    let text = dir.join("not-elf.so");
    std::fs::write(&text, b"not an elf at all\n").unwrap();
    let ScanOutcome::Scanned { skipped, .. } = scan_self(std::slice::from_ref(&text)) else {
        panic!("scan must be available")
    };
    // The hint names a file that is not mapped at all: recorded, never fatal.
    assert!(
        skipped.iter().any(|s| s.subject.contains("not-elf.so")),
        "{skipped:?}"
    );
}

fn load_and_populate_ignoring_missing_entry(so: &Path) {
    let c = std::ffi::CString::new(so.to_str().unwrap()).unwrap();
    let handle = unsafe { libc::dlopen(c.as_ptr(), libc::RTLD_NOW | libc::RTLD_LOCAL) };
    assert!(!handle.is_null(), "dlopen {}", so.display());
}

/// A version word at the end of file-backed data does not satisfy the detector's
/// complete-body clause and therefore is not evidence of a truncated table.
#[test]
fn a_table_header_running_past_file_backed_data_is_silently_ignored() {
    let _guard = serial_guard();
    let dir = tmp("scan-truncated");
    let so = build_fixture(&dir, "truncated", &["-DMATRIX_INTERFACES=0"]);
    load_and_populate(&so);
    let ScanOutcome::Scanned {
        modules, skipped, ..
    } = scan_self(std::slice::from_ref(&so))
    else {
        panic!("scan must be available")
    };
    // The tables that do fit are still found, so this is not a wholesale failure.
    let module = modules
        .iter()
        .find(|m| m.path.ends_with("truncated.so"))
        .unwrap();
    assert!(!module.tables.is_empty(), "{module:?}");
    assert!(
        !skipped.iter().any(|s| s.reason.contains("extends past")),
        "a version word without its complete pointer body is not a candidate: {skipped:?}"
    );
}

/// The same obligation with no hint in sight. An object that exports a registry
/// entry point is one the *tool itself* classified as a provider: it reaches
/// `discovery[]` and `capture.modules[]` as a module this capture observed. If
/// its table is built at run time, nothing was ever probed in it — and with no
/// entry to skip, no attach to fail and no counter to raise, a capture that
/// found any other provider publishes COMPLETE over the gap.
#[test]
fn an_unhinted_object_the_tool_called_a_provider_says_when_it_yielded_no_table() {
    let _guard = serial_guard();
    let dir = tmp("scan-unhinted-empty");
    let so = dir.join("tableless.so");
    let c = dir.join("tableless.c");
    std::fs::write(
        &c,
        "unsigned long C_GetFunctionList(void **out){ (void)out; return 5; }\n",
    )
    .unwrap();
    assert!(
        Command::new("gcc")
            .args(["-shared", "-fPIC", "-o"])
            .arg(&so)
            .arg(&c)
            .status()
            .unwrap()
            .success()
    );
    load_and_populate_ignoring_missing_entry(&so);
    let ScanOutcome::Scanned {
        modules, skipped, ..
    } = scan_self(&[])
    else {
        panic!("scan must be available")
    };
    assert!(
        modules
            .iter()
            .any(|m| m.path.ends_with("tableless.so") && m.tables.is_empty()),
        "the export makes it a module this capture reports: {modules:?}"
    );
    // The no-table reason quotes the module's own path in its discover
    // hint; judge the wording around it, not the fixture directory name.
    let reasons: Vec<String> = skipped
        .iter()
        .filter(|s| s.subject.ends_with("tableless.so"))
        .map(|s| s.reason.replace(s.subject.as_str(), "<module>"))
        .collect();
    assert!(
        reasons.iter().any(|r| r.contains("no function table")),
        "a provider that yielded no table must say so: {skipped:?}"
    );
    assert!(
        !reasons.iter().any(|r| r.contains("hint")),
        "nobody hinted this module; no reason may claim one: {reasons:?}"
    );
}

#[test]
fn a_hinted_object_with_no_table_says_so() {
    let _guard = serial_guard();
    let dir = tmp("scan-hinted-empty");
    let plain = dir.join("empty.so");
    let c = dir.join("empty.c");
    std::fs::write(&c, "int unrelated(void){return 1;}\n").unwrap();
    assert!(
        Command::new("gcc")
            .args(["-shared", "-fPIC", "-o"])
            .arg(&plain)
            .arg(&c)
            .status()
            .unwrap()
            .success()
    );
    load_and_populate_ignoring_missing_entry(&plain);
    let ScanOutcome::Scanned { skipped, .. } = scan_self(std::slice::from_ref(&plain)) else {
        panic!("scan must be available")
    };
    assert!(
        skipped
            .iter()
            .any(|s| s.subject.ends_with("empty.so") && s.reason.contains("--module hint")),
        "an explicitly named module that yielded nothing must be explained: {skipped:?}"
    );
}

/// The readable non-executable bytes the scan would snapshot for `so`, as the scan
/// itself counts them — used to size a budget that admits exactly one object.
fn readable_data_bytes(so: &Path) -> u64 {
    readable_data_bytes_for(std::process::id(), so)
}

fn readable_data_bytes_for(pid: u32, so: &Path) -> u64 {
    use std::os::unix::fs::MetadataExt as _;
    let inode = std::fs::metadata(so).unwrap().ino();
    let maps =
        scopekit_procfs::maps::parse_maps(&std::fs::read(format!("/proc/{pid}/maps")).unwrap())
            .unwrap();
    maps.iter()
        .filter(|m| m.inode == inode && m.permissions[0] == b'r' && m.permissions[2] != b'x')
        .map(|m| m.end - m.start)
        .sum()
}

fn maps_snapshot_bytes() -> u64 {
    u64::try_from(std::fs::read("/proc/self/maps").unwrap().len())
        .expect("/proc/self/maps length fits in u64")
}

/// The ELF bytes the raw scan charges (structural tables with section-name
/// classification, plus the open's hash-proof meter) — sizes a budget
/// that admits exactly one object.
fn elf_table_bytes(so: &Path) -> u64 {
    let (file, hooks) = (std::fs::File::open(so).unwrap(), HookRegistry::builtin());
    let (wanted, len) = (hooks.names(), file.metadata().unwrap().len());
    let (facts, proof) = scopekit_elf::ProofMeter::tallied(|m| {
        scopekit_elf::read_raw_scan_facts_bounded(&file, &wanted, &p11scope_file_functions::INTERFACE_GETTER_NAMES, len, m)
    });
    facts.unwrap().structural_bytes + proof.bytes
}

#[test]
fn the_per_capture_byte_cap_accumulates_across_objects() {
    use std::io::Read as _;
    use std::process::Stdio;
    use std::time::{Duration, Instant};

    let _guard = serial_guard();
    let dir = tmp("scan-capture-cap");
    let first = build_fixture(&dir, "budget-a", &["-DMATRIX_INTERFACES=0"]);
    let second = build_fixture(&dir, "budget-b", &["-DMATRIX_INTERFACES=0"]);
    let driver = dir.join("driver");
    assert!(
        Command::new("gcc")
            .args(["-std=c11", "-O2", "-Wall", "-Wextra", "-Werror", "-o"])
            .arg(&driver)
            .arg(
                Path::new(env!("CARGO_MANIFEST_DIR"))
                    .join("tests/fixtures/live-discovery-driver.c")
            )
            .args(["-ldl", "-pthread"])
            .status()
            .unwrap()
            .success()
    );
    let mut child = support::ChildGuard::new(
        Command::new(&driver)
            .arg("dlopen")
            .args([&first, &second])
            .env_clear()
            .env("P11SCOPE_FIXTURE_INTERFACES", "0")
            .env("P11SCOPE_FIXTURE_POST_GATE", "1")
            .stdin(Stdio::piped())
            .stdout(Stdio::null())
            .stderr(Stdio::piped())
            .die_with_parent()
            .spawn()
            .unwrap(),
    );
    let pid = child.child.id();
    let mut stderr = child.child.stderr.take().unwrap();
    let mut readiness = Vec::new();
    let deadline = Instant::now() + Duration::from_secs(5);
    while !readiness.ends_with(b"P11SCOPE_FIXTURE driver done\n") {
        let remaining = deadline.saturating_duration_since(Instant::now());
        assert!(!remaining.is_zero() && readiness.len() < 4096);
        assert!(support::poll_fd(stderr.as_raw_fd(), remaining).unwrap());
        let mut byte = [0];
        assert_eq!(
            stderr.read(&mut byte).unwrap(),
            1,
            "fixture exited before ready"
        );
        readiness.extend_from_slice(&byte);
    }
    let hooks = HookRegistry::builtin();
    let hints = [first.clone(), second.clone()];
    let request = ScanRequest {
        pid,
        hints: &hints,
        hooks: &hooks,
    };
    // The native child blocks with both providers loaded, so test-worker maps
    // cannot alter acquisition costs between these scans. Measure all identity
    // work, then remove the final object's data allowance. The replay cannot
    // finish maps B, so both decoded objects keep with the failure named
    // (data-always, controller R1) — never an empty view.
    let mut calibration_budget = CaptureWorkBudget::new(ScanLimits {
        per_object_bytes: 64 * 1024 * 1024,
        total_bytes: 512 * 1024 * 1024,
    });
    let calibration = scan_pid(&request, &mut calibration_budget).unwrap();
    let calibrated = calibration.modules();
    assert_eq!(calibrated.len(), 2);
    for hint in &hints {
        assert!(calibrated.iter().any(|m| Path::new(&m.path) == hint));
    }
    assert!(
        calibrated
            .iter()
            .all(|m| !m.tables.is_empty() && m.interfaces.is_empty()),
        "both fixtures must have tables and no auxiliary interface reads"
    );
    assert!(
        calibration.skipped().is_empty(),
        "{:?}",
        calibration.skipped()
    );
    let last = &calibrated[1];
    let last_data_bytes = readable_data_bytes_for(pid, Path::new(&last.path));
    assert!(last_data_bytes > 0);
    let total_bytes = calibration_budget
        .attempted_io_bytes()
        .checked_sub(last_data_bytes)
        .expect("the completed scan charged the final object's mapped data");
    let mut budget = CaptureWorkBudget::new(ScanLimits {
        per_object_bytes: 64 * 1024 * 1024,
        total_bytes,
    });
    let outcome = scan_pid(&request, &mut budget).unwrap();
    let ScanOutcome::Scanned {
        modules, skipped, ..
    } = &outcome
    else {
        panic!("scan must be available")
    };
    // Data-always (controller R1): the IO-starved bracket keeps what the
    // scan decoded. The first-scanned object decoded fully before the
    // allowance ran out; the second keeps unproven and unfinished.
    assert_eq!(
        modules.len(),
        2,
        "both decoded objects keep past an IO-starved bracket: {modules:?}"
    );
    let first_path = Path::new(&calibrated[0].path);
    let first = modules
        .iter()
        .find(|m| Path::new(&m.path) == first_path)
        .expect("the fully decoded object keeps");
    assert!(
        !first.tables.is_empty(),
        "the first object decoded before exhaustion: {first:?}"
    );
    assert!(
        modules.iter().all(|m| !m.tables_scan_finished),
        "kept modules never claim a finished tables scan: {modules:?}"
    );
    assert!(
        skipped
            .iter()
            .any(|skip| skip.reason.contains("capture attempted-I/O ceiling")),
        "{skipped:?}"
    );
    assert!(
        skipped.iter().any(|skip| skip
            .reason
            .starts_with("memory scan refused: final mapping validation unavailable")),
        "{skipped:?}"
    );
    assert_eq!(budget.attempted_io_bytes(), total_bytes);
    child
        .terminate()
        .expect("reap the blocked native scan fixture");
}

#[test]
fn separate_process_scans_cannot_renew_the_capture_byte_budget() {
    let _guard = serial_guard();
    let dir = tmp("scan-shared-capture-cap");
    let first = build_fixture(&dir, "shared-a", &["-DMATRIX_INTERFACES=0"]);
    let second = build_fixture(&dir, "shared-b", &["-DMATRIX_INTERFACES=0"]);
    load_and_populate(&first);
    load_and_populate(&second);
    let object_bytes = readable_data_bytes(&first);
    let elf_bytes = elf_table_bytes(&first).max(elf_table_bytes(&second));
    assert!(elf_bytes < std::fs::metadata(&first).unwrap().len());
    assert_eq!(object_bytes, readable_data_bytes(&second));
    // This process is its own target: another test's thread can add a mapping
    // during the scan, which is then read once more. One spare listing covers
    // that and is far from enough for the second scan.
    let total_bytes = maps_snapshot_bytes()
        .checked_mul(3)
        .and_then(|bytes| {
            bytes.checked_add(std::fs::read("/proc/self/mountinfo").unwrap().len() as u64)
        })
        .and_then(|bytes| bytes.checked_add(elf_bytes))
        .and_then(|bytes| bytes.checked_add(object_bytes))
        .and_then(|bytes| bytes.checked_add(1)) // room to establish maps B EOF
        .expect("capture byte budget fits in u64");
    let hooks = HookRegistry::builtin();
    let limits = ScanLimits {
        per_object_bytes: 64 * 1024 * 1024,
        total_bytes,
    };
    let mut budget = CaptureWorkBudget::new(limits);
    let first_outcome = scan_pid(
        &ScanRequest {
            pid: std::process::id(),
            hints: &[first],
            hooks: &hooks,
        },
        &mut budget,
    )
    .unwrap();
    let second_outcome = scan_pid(
        &ScanRequest {
            pid: std::process::id(),
            hints: &[second],
            hooks: &hooks,
        },
        &mut budget,
    )
    .unwrap();
    assert!(first_outcome.modules().iter().any(|m| !m.tables.is_empty()));
    assert!(
        second_outcome.modules().iter().all(|m| m.tables.is_empty())
            && second_outcome
                .skipped()
                .iter()
                .any(|skip| skip.reason.contains("capture attempted-I/O ceiling")),
        "a later process scan must not receive a fresh capture allowance: {second_outcome:?}"
    );
}

/// The version-matrix fixture plus a `pad_bytes` *initialized* data tail, so
/// the readable file-backed data exceeds the per-object cap under test. BSS
/// would not do: uninitialized pages are anonymous, not attributed to the
/// object.
fn build_padded_fixture(dir: &Path, name: &str, pad_bytes: u64) -> PathBuf {
    let source = Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("tests/fixtures/discover/version_matrix.c");
    let pad = dir.join(format!("{name}-pad.c"));
    std::fs::write(
        &pad,
        format!("char a5_sparse_pad[{pad_bytes}] = {{ 1 }};\n"),
    )
    .unwrap();
    let so = dir.join(format!("{name}.so"));
    let ok = Command::new("gcc")
        .args(["-shared", "-fPIC", "-o"])
        .arg(&so)
        .arg(&source)
        .arg(&pad)
        .arg("-DMATRIX_INTERFACES=0")
        .status()
        .unwrap()
        .success();
    assert!(ok, "gcc failed for {name}");
    so
}

#[test]
fn per_operation_allowance_degrades_as_a_named_gap_not_a_size_refusal() {
    let _guard = serial_guard();
    let dir = tmp("scan-cap");
    // Admit earlier mount-table identity work, then exhaust the allowance
    // one byte short of the full data snapshot (v0.8.0: no whole-size
    // gate; reads degrade incrementally). The sparse export check itself
    // is ungated, so the module is still identified by its exports, and
    // the nearly complete snapshot still decodes its tables.
    // The per-operation allowance also bounds the mount-table read, so the
    // pad must dominate this host's table: a fixed 256 KiB pad failed the
    // precondition below on a host with a larger mountinfo.
    let mountinfo_bytes = u64::try_from(std::fs::read("/proc/self/mountinfo").unwrap().len())
        .expect("mountinfo length fits in u64");
    let so = build_padded_fixture(&dir, "capped", (256 * 1024).max(4 * mountinfo_bytes));
    load_and_populate(&so);
    let file_bytes = std::fs::metadata(&so).unwrap().len();
    let data_bytes = readable_data_bytes(&so);
    assert!(
        data_bytes > 64 * 1024,
        "the pad must dominate: {data_bytes}"
    );
    let per_object_bytes = file_bytes
        .min(data_bytes)
        .checked_sub(1)
        .unwrap()
        .max(mountinfo_bytes);
    assert!(
        per_object_bytes < data_bytes,
        "the allowance must bite the data snapshot: {per_object_bytes} < {data_bytes}"
    );
    let hooks = HookRegistry::builtin();
    let mut budget = CaptureWorkBudget::new(ScanLimits {
        per_object_bytes,
        total_bytes: 512 * 1024 * 1024,
    });
    let outcome = scan_pid(
        &ScanRequest {
            pid: std::process::id(),
            hints: std::slice::from_ref(&so),
            hooks: &hooks,
        },
        &mut budget,
    )
    .unwrap();
    let ScanOutcome::Scanned {
        modules, skipped, ..
    } = outcome
    else {
        panic!("scan must be available")
    };
    assert!(
        modules.iter().any(|m| m.path.ends_with("capped.so")),
        "the export check passes, so the module is identified: {modules:?}"
    );
    assert!(
        modules
            .iter()
            .filter(|m| m.path.ends_with("capped.so"))
            .all(|m| !m.tables.is_empty()),
        "a nearly complete snapshot still yields tables: {modules:?}"
    );
    assert!(
        skipped.iter().any(|skip| {
            skip.subject.ends_with("capped.so")
                && skip.reason.contains("per-object I/O allowance reached")
        }),
        "the exhausted allowance keeps its named gap: {skipped:?}"
    );
    assert!(
        skipped
            .iter()
            .all(|skip| !skip.reason.contains("too_large")),
        "no size wording may remain: {skipped:?}"
    );
    let mut exact_budget = CaptureWorkBudget::new(ScanLimits {
        per_object_bytes: data_bytes,
        total_bytes: 512 * 1024 * 1024,
    });
    let exact = scan_pid(
        &ScanRequest {
            pid: std::process::id(),
            hints: std::slice::from_ref(&so),
            hooks: &hooks,
        },
        &mut exact_budget,
    )
    .unwrap();
    assert!(exact.skipped().is_empty(), "{:?}", exact.skipped());
    assert_eq!(exact.modules().len(), 1);
    assert_eq!(Path::new(&exact.modules()[0].path), so);
    assert!(!exact.modules()[0].tables.is_empty());
}

#[test]
fn scan_budget_charges_only_the_prefix_read_before_aggregate_exhaustion() {
    let _guard = serial_guard();
    let dir = tmp("scan-prefix-budget");
    let so = build_fixture(&dir, "prefix-capped", &["-DMATRIX_INTERFACES=0"]);
    load_and_populate(&so);
    let total_bytes = maps_snapshot_bytes()
        .checked_add(elf_table_bytes(&so))
        .and_then(|bytes| bytes.checked_add(readable_data_bytes(&so) - 1))
        .expect("capture byte budget fits in u64");
    let hooks = HookRegistry::builtin();
    let mut budget = CaptureWorkBudget::new(ScanLimits {
        per_object_bytes: 64 * 1024 * 1024,
        total_bytes,
    });
    let outcome = scan_pid(
        &ScanRequest {
            pid: std::process::id(),
            hints: &[so],
            hooks: &hooks,
        },
        &mut budget,
    )
    .unwrap();
    assert_eq!(
        budget.attempted_io_bytes(),
        total_bytes,
        "only the bytes actually read before the next refused read are charged"
    );
    // Data-always (controller R1): the IO-starved bracket keeps what the
    // scan decoded, unfinished, with the failure named — never an empty view.
    assert_eq!(
        outcome.modules().len(),
        1,
        "the decoded object keeps past an IO-starved bracket: {:?}",
        outcome.modules()
    );
    assert!(
        outcome.modules()[0].tables.is_empty(),
        "the one-byte-short snapshot decoded no table: {:?}",
        outcome.modules()
    );
    assert!(
        outcome
            .skipped()
            .iter()
            .any(|skip| skip.subject == outcome.modules()[0].path
                && skip.reason.contains("capture attempted-I/O ceiling")),
        "the short data read stays named on its module: {:?}",
        outcome.skipped()
    );
    assert!(
        !outcome.modules()[0].tables_scan_finished,
        "a kept module never claims a finished tables scan: {:?}",
        outcome.modules()
    );
    assert!(
        outcome.skipped().iter().any(|skip| skip
            .reason
            .starts_with("memory scan refused: final mapping validation unavailable")),
        "{:?}",
        outcome.skipped()
    );
    assert!(
        outcome
            .skipped()
            .iter()
            .any(|skip| skip.reason.contains("capture") && skip.reason.contains("ceiling")),
        "the unread remainder must be explicit: {:?}",
        outcome.skipped()
    );
}

/// An unreadable `/proc/<pid>/mem` costs the tables, never the object inventory and
/// never the call (spec §4.1 step 3, §4.9). The target is a same-uid *non-descendant*,
/// which `ptrace_scope >= 1` refuses; the expected outcome is derived from the live
/// configuration rather than assumed, exactly as `proc_access.rs` does.
#[test]
fn an_unreadable_proc_mem_is_reported_as_unavailable_not_as_an_error() {
    let mut decoy = support::MatchingDecoy::spawn().expect("launch matching-command decoy");
    let target = support::SameUidNonDescendant::spawn().expect("launch detached target");
    let pid = target.pid();

    let exe = std::fs::read_link(format!("/proc/{pid}/exe")).expect("target exe link");
    assert!(support::is_sleep(&exe));
    // The launcher proves exec, which can precede relocation/RELRO. This
    // inventory control requires sleep to have finished startup and blocked.
    let deadline = std::time::Instant::now() + std::time::Duration::from_secs(5);
    loop {
        let stat = std::fs::read_to_string(format!("/proc/{pid}/stat")).unwrap();
        if stat
            .rsplit_once(") ")
            .is_some_and(|(_, rest)| rest.starts_with("S "))
        {
            break;
        }
        assert!(
            std::time::Instant::now() < deadline,
            "target did not enter sleep"
        );
        std::thread::sleep(std::time::Duration::from_millis(1));
    }
    let raw_mem_errno = std::fs::File::open(format!("/proc/{pid}/mem"))
        .err()
        .and_then(|error| error.raw_os_error());
    let hooks = HookRegistry::builtin();
    let mut budget = CaptureWorkBudget::default();
    let outcome = scan_pid(
        &ScanRequest {
            pid,
            hints: std::slice::from_ref(&exe),
            hooks: &hooks,
        },
        &mut budget,
    );
    let outcome = outcome.expect("an unreadable /proc/<pid>/mem is never fatal");
    assert!(
        decoy.is_alive().unwrap(),
        "scan target cleanup touched decoy"
    );
    let scope: i32 = std::fs::read_to_string("/proc/sys/kernel/yama/ptrace_scope")
        .map(|s| s.trim().parse().unwrap_or(0))
        .unwrap_or(0);
    let is_root = unsafe { libc::geteuid() } == 0;
    let refused = if is_root { scope > 2 } else { scope > 0 };
    eprintln!(
        "MEASURED: euid_root={is_root}, ptrace_scope={scope}, raw_mem_errno={raw_mem_errno:?}, outcome={:?}",
        outcome.unavailable_reason()
    );
    if refused {
        assert!(matches!(raw_mem_errno, Some(libc::EACCES | libc::EPERM)));
    } else {
        assert_eq!(raw_mem_errno, None, "the healthy memory open must succeed");
    }
    assert_eq!(
        outcome.unavailable_reason(),
        refused.then_some("ptrace"),
        "ptrace_scope={scope}, euid_root={is_root}"
    );
    // Either way the hinted object is identified from maps + .dynsym alone.
    let module = outcome
        .modules()
        .iter()
        .find(|m| m.path == exe.display().to_string())
        .unwrap_or_else(|| panic!("{} must still be identified: {outcome:?}", exe.display()));
    if refused {
        assert!(
            module.tables.is_empty() && module.interfaces.is_empty(),
            "no memory was read, so nothing may be claimed: {module:?}"
        );
        assert!(
            outcome
                .skipped()
                .iter()
                .any(|s| s.subject == format!("/proc/{pid}/mem")),
            "the refusal itself must be recorded: {:?}",
            outcome.skipped()
        );
    }
}

#[test]
fn softhsm_if_installed_is_discovered_without_false_positives() {
    let _guard = serial_guard();
    // A missing provider is a failure: the test checks nothing without it.
    let module = [
        "/usr/lib/softhsm/libsofthsm2.so",
        "/usr/lib/x86_64-linux-gnu/softhsm/libsofthsm2.so",
        "/usr/lib/aarch64-linux-gnu/softhsm/libsofthsm2.so",
        "/usr/lib64/pkcs11/libsofthsm2.so",
        "/usr/lib64/softhsm/libsofthsm2.so",
    ]
    .into_iter()
    .map(Path::new)
    .find(|module| module.exists())
    .expect("SoftHSM2 is not installed at any known path");
    let address = load_and_populate(module);
    let ScanOutcome::Scanned { modules, .. } = scan_self(&[module.to_path_buf()]) else {
        panic!("scan must be available")
    };
    let found = modules
        .iter()
        .find(|m| m.path.contains("libsofthsm2.so"))
        .expect("SoftHSM2 must be discovered");
    assert!(
        !found.tables.is_empty(),
        "SoftHSM2 must expose at least one table"
    );
    let oracle = Oracle::current();
    let expected = oracle_offsets(&oracle.read_table(address, true));
    let mut checked = 0usize;
    for table in &found.tables {
        for entry in &table.entries {
            if let Some(want) = expected.get(entry.name) {
                assert_eq!(
                    entry.file_offset, *want,
                    "{} offset disagrees with the direct read",
                    entry.name
                );
                checked += 1;
            }
        }
    }
    eprintln!(
        "softhsm: {} tables, {checked} entries cross-checked against the direct read",
        found.tables.len()
    );
    // Without this the loop above could agree with the helper vacuously.
    assert!(
        checked >= 60,
        "a 2.40 table has 68 slots; only {checked} were cross-checked"
    );
}

#[test]
fn inspect_renders_a_scanned_fixture_end_to_end() {
    let _guard = serial_guard();
    let dir = tmp("inspect-e2e");
    let so = build_fixture(&dir, "inspected", &["-DMATRIX_INTERFACES=0"]);
    load_and_populate(&so);
    let hooks = HookRegistry::builtin();
    let mut budget = CaptureWorkBudget::default();
    let outcome = scan_pid(
        &ScanRequest {
            pid: std::process::id(),
            hints: std::slice::from_ref(&so),
            hooks: &hooks,
        },
        &mut budget,
    )
    .unwrap();
    let (pinned, _) = p11scope::discovery::identity::pin_scanned_objects(
        std::process::id(),
        outcome.modules(),
        &mut budget,
    )
    .unwrap();
    let text = p11scope::inspect::render_text(std::process::id(), &outcome, &pinned);
    assert!(text.contains("inspected.so"), "{text}");
    // The per-table version is verbose-only since CLI-1 (concise keeps
    // one line per provider); the same fact through its detail channel.
    let verbose = p11scope::inspect::render_text_with_verbosity(
        std::process::id(),
        &outcome,
        &pinned,
        p11scope::cli::TextVerbosity::Verbose,
    );
    assert!(verbose.contains("2.40"), "{verbose}");
    let json = p11scope::inspect::render_json(std::process::id(), &outcome, &pinned);
    assert_eq!(json["schema"], "p11scope/inspect/v1");
    assert!(
        json["modules"][0]["identity"]["sha256"]
            .as_str()
            .unwrap()
            .len()
            == 64
    );
}
