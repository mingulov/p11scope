
/// Sparse ELF64 with pandoc-sized dynamic spans: `.dynsym`
/// 11,497,776 B at offset 4096 linked to `.dynstr` 43,660,724 B,
/// plus a tiny `.shstrtab`. Total spans 55,158,500 B fit a 64 MiB
/// window. Sparse hole, so 4 KiB on disk for a 55 MB file.
fn write_pandoc_sized_dynsym_elf(path: &Path) {
    const DYNSYM_BYTES: u64 = 11_497_776;
    const DYNSTR_BYTES: u64 = 43_660_724;
    const DYNSYM_OFF: u64 = 4096;
    const DYNSTR_OFF: u64 = DYNSYM_OFF + DYNSYM_BYTES;
    const SHSTRTAB_OFF: u64 = 320;
    let mut header = [0u8; 64];
    header[0..4].copy_from_slice(b"\x7fELF");
    header[4] = 2;
    header[5] = 1;
    header[6] = 1;
    header[16..18].copy_from_slice(&3u16.to_le_bytes());
    header[18..20].copy_from_slice(&62u16.to_le_bytes());
    header[20..24].copy_from_slice(&1u32.to_le_bytes());
    header[40..48].copy_from_slice(&64u64.to_le_bytes());
    header[52..54].copy_from_slice(&64u16.to_le_bytes());
    header[54..56].copy_from_slice(&56u16.to_le_bytes());
    header[58..60].copy_from_slice(&64u16.to_le_bytes());
    header[60..62].copy_from_slice(&4u16.to_le_bytes());
    header[62..64].copy_from_slice(&3u16.to_le_bytes());
    let mut shdr1 = [0u8; 64];
    shdr1[4..8].copy_from_slice(&11u32.to_le_bytes());
    shdr1[8..16].copy_from_slice(&2u64.to_le_bytes());
    shdr1[24..32].copy_from_slice(&DYNSYM_OFF.to_le_bytes());
    shdr1[32..40].copy_from_slice(&DYNSYM_BYTES.to_le_bytes());
    shdr1[40..44].copy_from_slice(&2u32.to_le_bytes());
    shdr1[48..56].copy_from_slice(&8u64.to_le_bytes());
    shdr1[56..64].copy_from_slice(&24u64.to_le_bytes());
    let mut shdr2 = [0u8; 64];
    shdr2[4..8].copy_from_slice(&3u32.to_le_bytes());
    shdr2[8..16].copy_from_slice(&2u64.to_le_bytes());
    shdr2[24..32].copy_from_slice(&DYNSTR_OFF.to_le_bytes());
    shdr2[32..40].copy_from_slice(&DYNSTR_BYTES.to_le_bytes());
    shdr2[48..56].copy_from_slice(&1u64.to_le_bytes());
    let mut shdr3 = [0u8; 64];
    shdr3[4..8].copy_from_slice(&3u32.to_le_bytes());
    shdr3[24..32].copy_from_slice(&SHSTRTAB_OFF.to_le_bytes());
    shdr3[32..40].copy_from_slice(&11u64.to_le_bytes());
    shdr3[48..56].copy_from_slice(&1u64.to_le_bytes());
    let file = std::fs::File::create(path).unwrap();
    use std::io::Write as _;
    let mut out = std::io::BufWriter::new(&file);
    out.write_all(&header).unwrap();
    out.write_all(&[0u8; 64]).unwrap();
    out.write_all(&shdr1).unwrap();
    out.write_all(&shdr2).unwrap();
    out.write_all(&shdr3).unwrap();
    out.write_all(b"\0.shstrtab\0").unwrap();
    out.flush().unwrap();
    drop(out);
    file.set_len(DYNSTR_OFF + DYNSTR_BYTES).unwrap();
}

/// Sparse ELF64 with a 2 GiB `.shstrtab` hole (tiny tables, 4 KiB
/// on disk): section 1 is a 16-byte ALLOC PROGBITS, section 2 is
/// the 2 GiB STRTAB the header names as the section-name table.
fn write_sparse_huge_shstrtab_elf(path: &Path) {
    const SHSTRTAB_BYTES: u64 = 2 * 1024 * 1024 * 1024;
    const SHSTRTAB_OFF: u64 = 4096;
    const PROGBITS_OFF: u64 = 256;
    let mut header = [0u8; 64];
    header[0..4].copy_from_slice(b"\x7fELF");
    header[4] = 2;
    header[5] = 1;
    header[6] = 1;
    header[16..18].copy_from_slice(&3u16.to_le_bytes());
    header[18..20].copy_from_slice(&62u16.to_le_bytes());
    header[20..24].copy_from_slice(&1u32.to_le_bytes());
    header[40..48].copy_from_slice(&64u64.to_le_bytes());
    header[52..54].copy_from_slice(&64u16.to_le_bytes());
    header[54..56].copy_from_slice(&56u16.to_le_bytes());
    header[58..60].copy_from_slice(&64u16.to_le_bytes());
    header[60..62].copy_from_slice(&3u16.to_le_bytes());
    header[62..64].copy_from_slice(&2u16.to_le_bytes());
    let mut shdr1 = [0u8; 64];
    shdr1[0..4].copy_from_slice(&1u32.to_le_bytes());
    shdr1[4..8].copy_from_slice(&1u32.to_le_bytes());
    shdr1[8..16].copy_from_slice(&2u64.to_le_bytes());
    shdr1[24..32].copy_from_slice(&PROGBITS_OFF.to_le_bytes());
    shdr1[32..40].copy_from_slice(&16u64.to_le_bytes());
    shdr1[48..56].copy_from_slice(&1u64.to_le_bytes());
    let mut shdr2 = [0u8; 64];
    shdr2[4..8].copy_from_slice(&3u32.to_le_bytes());
    shdr2[24..32].copy_from_slice(&SHSTRTAB_OFF.to_le_bytes());
    shdr2[32..40].copy_from_slice(&SHSTRTAB_BYTES.to_le_bytes());
    shdr2[48..56].copy_from_slice(&1u64.to_le_bytes());
    let file = std::fs::File::create(path).unwrap();
    use std::io::Write as _;
    let mut out = std::io::BufWriter::new(&file);
    out.write_all(&header).unwrap();
    out.write_all(&[0u8; 64]).unwrap();
    out.write_all(&shdr1).unwrap();
    out.write_all(&shdr2).unwrap();
    out.write_all(&[0u8; 16]).unwrap();
    out.flush().unwrap();
    drop(out);
    file.set_len(SHSTRTAB_OFF + SHSTRTAB_BYTES).unwrap();
}

/// fix3: pandoc-sized spans admit in the scan: the 11.5 MB / 43.7 MB
/// spans total 55 MB inside a 64 MiB window, so the file scans and a
/// later object in the same pass still scans.
#[test]
fn inventory_pandoc_sized_spans_admit_in_the_same_pass() {
    let dir = tempfile::tempdir().unwrap();
    let pandoc_path = dir.path().join("pandoc-sized.so");
    write_pandoc_sized_dynsym_elf(&pandoc_path);
    let small_path = dir.path().join("small.so");
    write_many_phdr_elf(&small_path, 1);
    let pandoc = File::open(&pandoc_path).unwrap();
    let small = File::open(&small_path).unwrap();
    assert!(
        crate::discovery::identity::file_inodes_are_unique(&pandoc)
            && crate::discovery::identity::file_inodes_are_unique(&small),
        "the lane TMPDIR must name one file per (device, inode)"
    );
    let pandoc_key = object_key_of(&pandoc);
    let small_key = object_key_of(&small);
    let mut budget = CaptureWorkBudget::for_inventory(inventory_limits(
        64 << 20,
        16 << 20,
        4096,
        32768,
        4096,
        512,
    ));
    let window = budget.begin_window(WindowId::new(1), u64::MAX).unwrap();
    let scan = budget.checkpoint(window.clone()).unwrap();
    provider_facts_for(&pandoc, pandoc_key, &[], &mut budget)
        .expect("pandoc-sized spans must admit in the scan");
    provider_facts_for(&small, small_key, &[], &mut budget)
        .expect("a later object in the same pass still scans");
    assert_eq!(budget.stopped_reason(), None);
    budget.finish_scan(scan).unwrap();
    budget.finish_window(window).unwrap();
}

/// fix4 C1: pandoc-sized spans admit under the production cgroup
/// collection allowance. The 55 MB table walk charges window I/O
/// only (entries via `spend`), never 1 unit per 32 bytes of
/// collection work, so neither the pandoc-sized object nor the
/// next small object stops the pass.
#[test]
fn inventory_pandoc_sized_spans_admit_under_production_collection_allowance() {
    let dir = tempfile::tempdir().unwrap();
    let pandoc_path = dir.path().join("pandoc-sized.so");
    write_pandoc_sized_dynsym_elf(&pandoc_path);
    let small_path = dir.path().join("small.so");
    write_many_phdr_elf(&small_path, 1);
    let pandoc = File::open(&pandoc_path).unwrap();
    let small = File::open(&small_path).unwrap();
    assert!(
        crate::discovery::identity::file_inodes_are_unique(&pandoc)
            && crate::discovery::identity::file_inodes_are_unique(&small),
        "the lane TMPDIR must name one file per (device, inode)"
    );
    let pandoc_key = object_key_of(&pandoc);
    let small_key = object_key_of(&small);
    // Production inventory window (`inventory_config`) and the
    // production cgroup walk allowance (`CgroupWalkLimits::default`).
    let window =
        InventoryWindowLimits::new(INVENTORY_WINDOW_IO_BYTES, 1 << 20, 4096, 32768, 4096).unwrap();
    let retained = InventoryRetainedLimits::new(8192, 32768, 8192, 128, 128, 16 << 20).unwrap();
    let limits = InventoryDiscoveryLimits::new(8 << 20, window, retained).unwrap();
    let mut budget = CaptureWorkBudget::for_inventory(limits);
    let control = crate::scope::inventory_cgroup::CollectionControl::new(None);
    let shared = std::sync::Arc::new(std::sync::Mutex::new(
        crate::scope::inventory_cgroup::CgroupWalkBudget::new(
            crate::scope::inventory_cgroup::CgroupWalkLimits::default(),
        ),
    ));
    let checked = control.clone();
    let charged = std::sync::Arc::clone(&shared);
    budget.set_collection_work(CollectionWork::new(move |units| {
        let units = usize::try_from(units).unwrap_or(usize::MAX);
        charged.lock().unwrap().charge_work(&checked, units).is_ok()
    }));
    assert!(
        budget.has_collection_work(),
        "the twin must install the production collection hook"
    );
    let window_token = budget.begin_window(WindowId::new(1), u64::MAX).unwrap();
    let scan = budget.checkpoint(window_token.clone()).unwrap();
    provider_facts_for(&pandoc, pandoc_key, &[], &mut budget)
        .expect("pandoc-sized spans must admit under the production collection allowance");
    provider_facts_for(&small, small_key, &[], &mut budget)
        .expect("a later object still scans under the production collection allowance");
    assert_eq!(budget.stopped_reason(), None);
    let used = shared.lock().unwrap().used.units;
    assert!(
        used < (1 << 20),
        "the table walk must not exhaust the 1 MiB collection allowance, used {used}"
    );
    budget.finish_scan(scan).unwrap();
    budget.finish_window(window_token).unwrap();
}

/// fix3: a 2 GiB sparse `.shstrtab` next to a real library leaves
/// the pass running: both the crafted file and the real library
/// scan in the same window without tripping the I/O ceiling.
#[test]
fn inventory_huge_shstrtab_leaves_the_pass_running() {
    let dir = tempfile::tempdir().unwrap();
    let crafted_path = dir.path().join("huge-shstrtab.so");
    write_sparse_huge_shstrtab_elf(&crafted_path);
    let library_path = dir.path().join("real-library.so");
    std::fs::copy("/bin/sh", &library_path).unwrap();
    let crafted = File::open(&crafted_path).unwrap();
    let library = File::open(&library_path).unwrap();
    assert!(
        crate::discovery::identity::file_inodes_are_unique(&crafted)
            && crate::discovery::identity::file_inodes_are_unique(&library),
        "the lane TMPDIR must name one file per (device, inode)"
    );
    let crafted_key = object_key_of(&crafted);
    let library_key = object_key_of(&library);
    let mut budget = CaptureWorkBudget::for_inventory(inventory_limits(
        64 << 20,
        1 << 20,
        4096,
        32768,
        4096,
        512,
    ));
    let window = budget.begin_window(WindowId::new(1), u64::MAX).unwrap();
    let scan = budget.checkpoint(window.clone()).unwrap();
    provider_facts_for(&crafted, crafted_key, &[], &mut budget)
        .expect("the crafted shstrtab file must scan without draining");
    provider_facts_for(&library, library_key, &[], &mut budget)
        .expect("the real library still scans in the same pass");
    assert_eq!(budget.stopped_reason(), None);
    assert!(
        budget.attempted_io_bytes() < (64 << 20),
        "the window must not drain, charged {}",
        budget.attempted_io_bytes()
    );
    budget.finish_scan(scan).unwrap();
    budget.finish_window(window).unwrap();
}

/// A budget with a 1 MiB per-object allowance under an 8 MiB
/// window: per-object shortfalls name themselves while the window
/// still admits.
fn small_object_inventory_limits() -> InventoryDiscoveryLimits {
    let window = InventoryWindowLimits::new(8 << 20, 1 << 20, 4096, 32768, 4096).unwrap();
    let retained = InventoryRetainedLimits::new(512, 512, 512, 4, 4, 64 * 1024).unwrap();
    InventoryDiscoveryLimits::new(1 << 20, window, retained).unwrap()
}

/// Important-2: a spent per-object allowance with window room left
/// refuses reads without stopping the pass; only a spent window
/// stops it.
#[test]
fn per_object_shortfall_refuses_reads_without_stopping_the_pass() {
    let mut budget = CaptureWorkBudget::for_inventory(small_object_inventory_limits());
    let token = budget.begin_window(WindowId::new(1), u64::MAX).unwrap();
    let scan = budget.checkpoint(token.clone()).unwrap();
    assert_eq!(
        budget.allowed_io(1 << 20, 5),
        0,
        "the per-object leg is spent"
    );
    assert_eq!(
        budget.stopped_reason(),
        None,
        "a per-object shortfall stops nothing"
    );
    assert_eq!(budget.allowed_io(0, 5), 5, "window room still admits");
    budget.record_io(8 << 20);
    assert_eq!(budget.allowed_io(0, 5), 0, "the window is spent");
    assert_eq!(
        budget.stopped_reason(),
        Some(IO_CEILING_REASON),
        "a spent window still stops the pass"
    );
    budget.finish_scan(scan).unwrap();
    budget.finish_window(token).unwrap();
}

/// Important-2: a snapshot past the per-object allowance names the
/// per-object shortfall and leaves the pass running.
#[test]
fn snapshot_past_the_per_object_allowance_names_it_without_stopping() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("two-mb.so");
    std::fs::copy("/bin/sh", &path).unwrap();
    std::fs::OpenOptions::new()
        .write(true)
        .open(&path)
        .unwrap()
        .set_len(2 << 20)
        .unwrap();
    let file = File::open(&path).unwrap();
    let mut budget = CaptureWorkBudget::for_inventory(small_object_inventory_limits());
    let token = budget.begin_window(WindowId::new(1), u64::MAX).unwrap();
    let scan = budget.checkpoint(token.clone()).unwrap();
    let error = read_elf_snapshot(&file, &mut budget).unwrap_err();
    assert!(
        error.contains("per-object I/O allowance reached"),
        "got {error:?}"
    );
    assert_eq!(budget.stopped_reason(), None);
    budget.finish_scan(scan).unwrap();
    budget.finish_window(token).unwrap();
}

/// Important-2: a memory mapping past the per-object allowance
/// reports the per-object shortfall without stopping the pass.
#[test]
fn mapping_past_the_per_object_allowance_names_it_without_stopping() {
    let file = tempfile::NamedTempFile::new().unwrap();
    std::fs::write(file.path(), vec![7u8; 2 << 20]).unwrap();
    let mem = File::open(file.path()).unwrap();
    let entry = &parse_maps(b"0-200000 rw-p 00000000 08:01 7 /lib/provider.so\n").unwrap()[0];
    let mut budget = CaptureWorkBudget::for_inventory(small_object_inventory_limits());
    let token = budget.begin_window(WindowId::new(1), u64::MAX).unwrap();
    let scan = budget.checkpoint(token.clone()).unwrap();
    let mut operation_bytes = 0u64;
    let (bytes, short, exhausted) = read_mapping(&mem, entry, &mut budget, &mut operation_bytes);
    assert_eq!(
        bytes.len(),
        1 << 20,
        "the per-object allowance bounds one mapping"
    );
    assert!(exhausted);
    assert!(
        short
            .as_deref()
            .unwrap_or("")
            .contains("per-object I/O allowance reached"),
        "got {short:?}"
    );
    assert_eq!(budget.stopped_reason(), None);
    budget.finish_scan(scan).unwrap();
    budget.finish_window(token).unwrap();
}

#[test]
fn production_inventory_window_fits_a_measured_real_world_closure() {
    // The trivial nodata harness maps 16.3 MiB of sub-8-MiB objects on
    // Fedora (14.8 MiB on dev) plus ~1 MiB of provider pin and snapshot
    // reads; a 16 MiB production window trips from pass 0 there and the
    // cell attaches zero endpoints. The production window must admit an
    // 18 MiB closure of distinct small ELFs through the real
    // export-facts debit path. Floor only: the window may be raised,
    // never lowered below the measured need.
    //
    // v0.8.0: the debit is the post-read structural table charge, not
    // the retired full-length reservation (a full-length debit cannot
    // both fit the window and examine large files). The floor stands:
    // the closure's tables must still fit the production window.
    const MEASURED_NEED_BYTES: u64 = 18 * 1024 * 1024;
    const {
        assert!(INVENTORY_WINDOW_IO_BYTES >= 18 * 1024 * 1024);
    }
    let per_file = File::open("/bin/sh").unwrap().metadata().unwrap().len();
    assert!(per_file > 0 && per_file < 8 * 1024 * 1024);
    let dir = tempfile::tempdir().unwrap();
    let count = usize::try_from(MEASURED_NEED_BYTES.div_ceil(per_file)).unwrap();
    let mut files = Vec::with_capacity(count);
    for index in 0..count {
        let path = dir.path().join(format!("closure-{index}.so"));
        std::fs::copy("/bin/sh", &path).unwrap();
        files.push(File::open(&path).unwrap());
    }
    let total = per_file * count as u64;
    assert!(total >= MEASURED_NEED_BYTES);
    let window =
        InventoryWindowLimits::new(INVENTORY_WINDOW_IO_BYTES, 1 << 20, 4096, 32768, 4096).unwrap();
    let retained = InventoryRetainedLimits::new(8192, 32768, 8192, 128, 128, 16 << 20).unwrap();
    let limits = InventoryDiscoveryLimits::new(8 << 20, window, retained).unwrap();
    let mut budget = CaptureWorkBudget::for_inventory(limits);
    let token = budget.begin_window(WindowId::new(1), u64::MAX).unwrap();
    let scan = budget.checkpoint(token.clone()).unwrap();
    let wanted = ["C_GetFunctionList"];
    for file in &files {
        read_raw_scan_facts_budgeted(file, &wanted, &mut budget).unwrap();
    }
    assert_eq!(budget.stopped_reason(), None);
    let charged = budget.attempted_io_bytes();
    assert!(
        charged > 0 && charged < total,
        "structural charge {charged} must sit between 0 and the {total}-byte closure"
    );
    assert!(
        charged <= INVENTORY_WINDOW_IO_BYTES,
        "the closure's tables must fit the production window: {charged}"
    );
    budget.finish_scan(scan).unwrap();
    budget.finish_window(token).unwrap();
}

/// A scan-IO double that serves canned maps bytes but never stashes
/// a cold member: the default `note_cold_member` (drop) and
/// `cold_member_for` (`None`) are exactly the shape every scripted
/// fixture IO has.
struct NoStashScriptedIo {
    maps: Vec<u8>,
}

impl ScanIo for NoStashScriptedIo {
    type Memory = File;

    fn open_maps(
        &mut self,
        _view: &ProcessView,
        _budget: &mut CaptureWorkBudget,
    ) -> std::io::Result<Box<dyn Read>> {
        Ok(Box::new(std::io::Cursor::new(self.maps.clone())))
    }

    fn open_mem(
        &mut self,
        _view: &ProcessView,
        _: &mut CaptureWorkBudget,
    ) -> std::io::Result<File> {
        Err(std::io::Error::other("scripted IO serves no mem"))
    }

    fn final_generation(
        &mut self,
        _view: &ProcessView,
        _: &mut CaptureWorkBudget,
    ) -> Result<(), String> {
        Ok(())
    }
}

/// The raw-clone survivor for the scan cold-route twin: reports one
/// readiness byte over the pipe (whose write end arrives as the
/// argument) after arming, then parks in `pause()`. Raw syscalls
/// only (it runs on a COW-inherited stack).
extern "C" fn pause_survivor_main(arg: *mut std::ffi::c_void) -> libc::c_int {
    // Parent-death guard (same body as
    // `crate::fixture_guard::DieWithParent`, with the owner from the
    // pre-fork store): a test that dies abruptly must not strand the
    // parking survivor. Async-signal-safe: atomic load, prctl, getppid.
    let owner = crate::fixture_guard::SURVIVOR_OWNER_PID.load(std::sync::atomic::Ordering::Acquire);
    unsafe {
        if libc::prctl(libc::PR_SET_PDEATHSIG, libc::SIGKILL as libc::c_ulong) != 0 {
            libc::_exit(127);
        }
        if libc::getppid() != owner as libc::pid_t {
            libc::_exit(127);
        }
    }
    // Readiness: the spawner returns only after this write, so a
    // returned group is always armed. Without it, the spawner thread
    // can exit before the survivor arms, and the `getppid` recheck
    // cannot observe thread death, so the survivor misses its death
    // signal and keeps the group alive forever.
    let wfd = arg as usize as libc::c_int;
    let byte = [1u8; 1];
    // SAFETY: writing the stack byte to the pipe.
    let wrote = unsafe { libc::write(wfd, byte.as_ptr().cast(), byte.len()) };
    if wrote != byte.len() as isize {
        unsafe {
            libc::syscall(libc::SYS_exit, 1);
        }
    }
    // SAFETY: the readiness byte was reported; the write end served
    // its single byte.
    unsafe {
        libc::close(wfd);
    }
    loop {
        // SAFETY: `pause()` takes no arguments and only returns on a signal.
        unsafe {
            libc::pause();
        }
    }
}

/// A warm view of a group whose leader the test then turns into a
/// zombie with one live survivor: the forked child blocks on a go
/// pipe so the parent opens the view while the leader lives, then
/// the child raw-clones one survivor and exits its leader thread.
/// Killed and reaped on drop. The stack box stays alive here
/// because the survivor runs on the child's copy of it for the
/// survivor's whole life.
struct WarmZombieView {
    view: ProcessView,
    tgid: u32,
    _stack: Box<[u8; 65536]>,
}

impl WarmZombieView {
    fn spawn() -> Self {
        let mut stack = Box::new([0u8; 65536]);
        let top = stack.as_mut_ptr_range().end as *mut std::ffi::c_void;
        let mut go = [0; 2];
        // SAFETY: a valid two-element array for pipe2.
        assert_eq!(unsafe { libc::pipe2(go.as_mut_ptr(), libc::O_CLOEXEC) }, 0);
        let mut ready = [0; 2];
        // SAFETY: a valid two-element array for pipe2.
        assert_eq!(
            unsafe { libc::pipe2(ready.as_mut_ptr(), libc::O_CLOEXEC) },
            0
        );
        // SAFETY: the child only closes one end, reads one go byte,
        // clones, and exits its leader thread; no allocator, no
        // pthread, no locks.
        // The survivor's parent-death owner, stored before the fork
        // it inherits (see `SURVIVOR_OWNER_PID`).
        crate::fixture_guard::SURVIVOR_OWNER_PID
            .store(std::process::id(), std::sync::atomic::Ordering::Release);
        let pid = unsafe { libc::fork() };
        assert!(pid >= 0, "warm-view fork failed");
        if pid == 0 {
            unsafe {
                libc::close(go[1]);
                libc::close(ready[0]);
                let mut byte = [0u8; 1];
                let got = libc::read(go[0], byte.as_mut_ptr().cast(), byte.len());
                if got != byte.len() as isize {
                    libc::_exit(1);
                }
                const FLAGS: libc::c_int = libc::CLONE_VM
                    | libc::CLONE_FS
                    | libc::CLONE_FILES
                    | libc::CLONE_SIGHAND
                    | libc::CLONE_THREAD
                    | libc::CLONE_SYSVSEM;
                let cloned = libc::clone(
                    pause_survivor_main,
                    top,
                    FLAGS,
                    ready[1] as isize as *mut std::ffi::c_void,
                );
                if cloned < 0 {
                    libc::_exit(1);
                }
                // The main thread exits alone; the survivor keeps the group.
                libc::syscall(libc::SYS_exit, 0);
                libc::_exit(0);
            }
        }
        // SAFETY: the parent keeps the write end and closes its read
        // copy, so the child reads EOF (never hangs) if the parent dies.
        unsafe {
            libc::close(go[0]);
            libc::close(ready[1]);
        }
        let tgid = pid as u32;
        let view =
            ProcessView::open(ProcessViewId(7501), tgid).expect("a warm view opens while alive");
        // Release the child only after the view pins the live leader.
        let byte = [1u8; 1];
        // SAFETY: writing one byte to the owned pipe.
        let wrote = unsafe { libc::write(go[1], byte.as_ptr().cast(), byte.len()) };
        assert_eq!(wrote, byte.len() as isize, "the go byte releases the child");
        // SAFETY: the write end served its single write.
        unsafe {
            libc::close(go[1]);
        }
        // The survivor reports readiness after arming: one byte proves
        // this returns only an armed group (a survivor that died first
        // closes its ends, so a short read ends as EOF, never a hang).
        let mut armed = [0u8; 1];
        loop {
            // SAFETY: `read` into the live stack buffer.
            let got = unsafe { libc::read(ready[0], armed.as_mut_ptr().cast(), armed.len()) };
            if got == armed.len() as isize {
                break;
            }
            if got == 0 {
                panic!("the survivor died before reporting readiness");
            }
            if got < 0 {
                let error = std::io::Error::last_os_error();
                if error.raw_os_error() == Some(libc::EINTR) {
                    continue;
                }
                panic!("survivor readiness read failed: {error}");
            }
        }
        // SAFETY: the readiness byte was consumed; the read end served
        // its single byte.
        unsafe {
            libc::close(ready[0]);
        }
        let deadline = std::time::Instant::now() + std::time::Duration::from_secs(10);
        while !crate::process::process_is_zombie(tgid) {
            assert!(
                std::time::Instant::now() < deadline,
                "leader {tgid} never reached zombie state"
            );
            std::thread::sleep(std::time::Duration::from_millis(2));
        }
        Self {
            view,
            tgid,
            _stack: stack,
        }
    }
}

impl Drop for WarmZombieView {
    fn drop(&mut self) {
        unsafe {
            // SIGKILL to the TGID stops the survivor; the leader is dead.
            libc::kill(self.tgid as libc::pid_t, libc::SIGKILL);
            let mut status = 0;
            while libc::waitpid(self.tgid as libc::pid_t, &mut status, 0) < 0 {
                let err = std::io::Error::last_os_error().raw_os_error();
                if err == Some(libc::ECHILD) {
                    break;
                }
                assert_eq!(err, Some(libc::EINTR));
            }
        }
    }
}

/// A warm zombie view must die with its spawner: without the
/// survivor's parent-death arm the parked survivor keeps the group
/// alive forever once its spawner is gone. A helper thread plays
/// the spawner; only the arm can kill the forgotten group.
#[test]
fn warm_zombie_view_dies_with_spawning_thread() {
    let recorded = std::thread::spawn(|| {
        let warm = WarmZombieView::spawn();
        let start = crate::process::process_start_time(warm.tgid)
            .expect("the group leader has a start time");
        let recorded = vec![(warm.tgid, start)];
        std::mem::forget(warm);
        recorded
    })
    .join()
    .expect("the spawner thread joins");
    let survivors =
        crate::fixture_guard::poll_descendants_gone(&recorded, std::time::Duration::from_secs(2));
    crate::fixture_guard::cleanup_descendants(&recorded);
    assert!(
        survivors.is_empty(),
        "the warm zombie view {recorded:?} outlived its spawner"
    );
}

/// A scripted IO never mints a real cold member: with a warm view
/// of a real zombie-with-survivor group, the cold attempt keeps the
/// exited outcome (`None`) and spends no mint budget. Control: the
/// production IO on the same view DOES mint, proving the group is
/// cold-admittable (so the `None` above is the gate, not a dead group).
#[test]
fn scripted_scan_io_never_mints_cold_member_for_real_zombie() {
    let warm = WarmZombieView::spawn();
    let mut scripted = NoStashScriptedIo {
        maps: b"00400000-00401000 r-xp 00000000 08:01 1234 /bin/true\n".to_vec(),
    };
    let mut budget = CaptureWorkBudget::default();
    assert!(
        acquire_cold_survivor_maps(&warm.view, &mut budget, &mut scripted).is_none(),
        "a scripted IO keeps the exited outcome for a real zombie with a survivor"
    );
    assert_eq!(
        budget.work_units_count(),
        0,
        "a scripted IO spends no mint budget"
    );
    let mut production = ProcScanIo {
        cold: None,
        witness_used: 0,
    };
    let mut control_budget = CaptureWorkBudget::default();
    let maps = acquire_cold_survivor_maps(&warm.view, &mut control_budget, &mut production)
        .expect("the production IO mints the same group's survivor");
    assert!(!maps.is_empty(), "the control serves real survivor maps");
}

/// The deep-scan guard must not join a stale lower mapping whose
/// `(dev, ino)` equals the held upper file (R-41). These tests pin the
/// production contract: an overlay-held, `(dev, ino)`-equal caller
/// range requires a kernel original-file verdict, and anything but a
/// same-file verdict refuses with the finite gap
/// `original_file_unproven` — never a join.
const K1_RED_OVERLAY_MAGIC: u64 = p11scope_manifest::identity::OVERLAYFS_SUPER_MAGIC;
const K1_RED_EXT4_MAGIC: u64 = 0xef53;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum K1RedVerdict {
    SameFile,
    OtherFile,
    Unavailable,
    BindingFailed,
}

struct K1RedIo {
    reads: std::collections::BTreeMap<(u64, u64), crate::discovery::identity::FileIdentity>,
    batch_calls: Vec<Vec<(u64, u64)>>,
    short_batch: bool,
    held_magic: Option<u64>,
    witness: std::collections::VecDeque<K1RedVerdict>,
    prove_calls: usize,
    witness_used: u32,
    witness_max: u32,
    diagnosed: Option<WitnessOutcome>,
}

impl K1RedIo {
    fn overlay(
        reads: std::collections::BTreeMap<(u64, u64), crate::discovery::identity::FileIdentity>,
    ) -> Self {
        Self {
            reads,
            batch_calls: Vec::new(),
            short_batch: false,
            held_magic: Some(K1_RED_OVERLAY_MAGIC),
            witness: std::collections::VecDeque::new(),
            prove_calls: 0,
            witness_used: 0,
            witness_max: 8,
            diagnosed: None,
        }
    }

    fn ext4(
        reads: std::collections::BTreeMap<(u64, u64), crate::discovery::identity::FileIdentity>,
    ) -> Self {
        Self {
            reads,
            batch_calls: Vec::new(),
            short_batch: false,
            held_magic: Some(K1_RED_EXT4_MAGIC),
            witness: std::collections::VecDeque::new(),
            prove_calls: 0,
            witness_used: 0,
            witness_max: 8,
            diagnosed: None,
        }
    }

    fn script_same_file(&mut self) {
        self.witness.push_back(K1RedVerdict::SameFile);
    }

    fn script_other_file(&mut self) {
        self.witness.push_back(K1RedVerdict::OtherFile);
    }

    fn script_unavailable(&mut self) {
        self.witness.push_back(K1RedVerdict::Unavailable);
    }

    fn script_binding_failed(&mut self) {
        self.witness.push_back(K1RedVerdict::BindingFailed);
    }

    fn script_diagnosed(&mut self, outcome: WitnessOutcome) {
        self.diagnosed = Some(outcome);
    }

    fn exhaust(&mut self) {
        self.witness_used = self.witness_max;
    }

    /// Drop the last verdict from the next batch: a faulty IO
    /// shape the guard must refuse, never silently truncate.
    fn truncate_batch(&mut self) {
        self.short_batch = true;
    }
}

impl ScanIo for K1RedIo {
    type Memory = std::fs::File;

    fn open_maps(
        &mut self,
        _: &ProcessView,
        _: &mut CaptureWorkBudget,
    ) -> std::io::Result<Box<dyn std::io::Read>> {
        panic!("the guard never opens maps")
    }

    fn open_mem(
        &mut self,
        _: &ProcessView,
        _: &mut CaptureWorkBudget,
    ) -> std::io::Result<Self::Memory> {
        panic!("the guard never opens memory")
    }

    fn final_generation(
        &mut self,
        _: &ProcessView,
        _: &mut CaptureWorkBudget,
    ) -> Result<(), String> {
        panic!("the guard never checks the final generation")
    }

    fn range_identity(
        &mut self,
        _: &ProcessView,
        start: u64,
        end: u64,
        _: &mut CaptureWorkBudget,
    ) -> Result<std::io::Result<crate::discovery::identity::FileIdentity>, String> {
        Ok(self
            .reads
            .get(&(start, end))
            .copied()
            .ok_or_else(|| std::io::Error::from(std::io::ErrorKind::NotFound)))
    }

    fn range_identities(
        &mut self,
        view: &ProcessView,
        ranges: &[(u64, u64)],
        budget: &mut CaptureWorkBudget,
    ) -> Result<Vec<std::io::Result<crate::discovery::identity::FileIdentity>>, String> {
        self.batch_calls.push(ranges.to_vec());
        let mut verdicts: Vec<std::io::Result<crate::discovery::identity::FileIdentity>> = ranges
            .iter()
            .map(|&(start, end)| self.range_identity(view, start, end, budget))
            .collect::<Result<_, _>>()?;
        if self.short_batch {
            verdicts.pop();
        }
        Ok(verdicts)
    }

    fn prove_original_file(
        &mut self,
        _: &ProcessView,
        _: &std::fs::File,
        _: &MappedFile,
        _: ObjectKey,
        range: (u64, u64),
        _: &mut CaptureWorkBudget,
    ) -> WitnessVerdict {
        if self.witness_used >= self.witness_max {
            return WitnessVerdict::Failed(WitnessFailure::BudgetExhausted);
        }
        self.prove_calls += 1;
        self.witness_used += 1;
        let _ = range;
        match self
            .witness
            .pop_front()
            .expect("scripted witness queried past its script")
        {
            K1RedVerdict::SameFile => WitnessVerdict::SameFile,
            K1RedVerdict::OtherFile => WitnessVerdict::OtherFile,
            K1RedVerdict::Unavailable => WitnessVerdict::Failed(WitnessFailure::Unavailable),
            K1RedVerdict::BindingFailed => {
                WitnessVerdict::Failed(WitnessFailure::AnchorBindingFailed)
            }
        }
    }

    fn prove_original_file_diagnosed(
        &mut self,
        view: &ProcessView,
        file: &std::fs::File,
        held: &MappedFile,
        key: ObjectKey,
        range: (u64, u64),
        budget: &mut CaptureWorkBudget,
    ) -> WitnessOutcome {
        if let Some(outcome) = self.diagnosed.take() {
            self.prove_calls += 1;
            self.witness_used += 1;
            return outcome;
        }
        let verdict = self.prove_original_file(view, file, held, key, range, budget);
        WitnessOutcome {
            verdict,
            diagnosis: None,
        }
    }
}

/// Scripted IO for the copy-up fallback twins: verdicts served
/// from a queue under a scripted witness budget, candidates and
/// opens scripted by path (a missing open is unopenable).
struct CopyUpScriptIo {
    verdicts: std::collections::VecDeque<WitnessVerdict>,
    outcomes: std::collections::VecDeque<WitnessOutcome>,
    prove_calls: usize,
    witness_used: u32,
    witness_max: u32,
    candidates: Vec<std::path::PathBuf>,
    candidates_err: Option<String>,
    opens: std::collections::BTreeMap<std::path::PathBuf, std::fs::File>,
    opened: Vec<std::path::PathBuf>,
    held: MappedFile,
}
