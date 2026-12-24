
#[test]
fn opened_file_identity_rejects_same_size_inode_before_hint_matching() {
    let directory = tempfile::tempdir().unwrap();
    let original_path = directory.path().join("provider.so");
    let replacement_path = directory.path().join("replacement.so");
    std::fs::write(&original_path, b"same-size provider bytes").unwrap();
    std::fs::copy(&original_path, &replacement_path).unwrap();

    let original_file = scopekit_heldfile::open_object(&original_path).unwrap();
    let original_identity = p11scope_manifest::identity::mapping_file_key(&original_file).unwrap();
    let captured = ObjectKey {
        device: scopekit_procfs::maps::Device {
            major: original_identity.device_major,
            minor: original_identity.device_minor,
        },
        inode: original_identity.inode,
    };
    let replacement_file = scopekit_heldfile::open_object(&replacement_path).unwrap();
    let replacement_identity =
        p11scope_manifest::identity::mapping_file_key(&replacement_file).unwrap();
    assert_eq!(
        original_file.metadata().unwrap().len(),
        replacement_file.metadata().unwrap().len(),
        "the replacement must be the same size"
    );
    assert_ne!(captured.inode, replacement_identity.inode);
    let view = ProcessView::open(ProcessViewId::for_test(0), std::process::id()).unwrap();
    assert!(
        opened_file_identity_guard(
            &view,
            &replacement_file,
            captured,
            &mut crate::process::MountTableCache::default(),
            &mut CaptureWorkBudget::default(),
        )
        .is_err(),
        "a same-size replacement inode must be refused before hint matching"
    );

    let scan_body = &crate::test_support::split_sources::read("src/discovery/scan.rs")
        [crate::test_support::split_sources::read("src/discovery/scan.rs")
            .find("pub fn scan_process_view(")
            .expect("scan entry")..];
    let scan_lines = scan_body.lines().map(str::trim).collect::<Vec<_>>();
    let guard = scan_lines
            .iter()
            .position(|line| {
                *line
                    == "if let Err(reason) = opened_file_identity_guard(view, &file, key, &mut mounts, budget) {"
            })
            .expect("the shared identity guard must run in the scan");
    // The guard decision immediately follows every successful target
    // open; only a map_files-proven file under a kernel-empty mount
    // table skips the guard itself (the sandbox-maps exemption,
    // accepted on its merits by the controller ruling of 2026-11-10
    // 16:00: the like-for-like map_files proof passed AND the target
    // mountinfo read OK and empty — a sandboxed target's dangling
    // root breaks table rendering, so resolution is impossible rather
    // than failed — the VMA proof already bound that fd, and the
    // range guard plus the maps bracket still run).
    assert_eq!(
        scan_lines[guard - 1],
        "if !guard_exempt {",
        "only the proven map_files exemption skips the identity guard"
    );
    assert_eq!(
        scan_lines[guard - 2],
        "#[allow(clippy::collapsible_if)]",
        "the exemption keeps the guard call on its own pinnable line"
    );
    assert_eq!(
        scan_lines[guard - 4],
        "};",
        "the guard decision must immediately follow every successful target open"
    );
    // The exemption's two halves stay narrow: root opens never exempt,
    // and the fallback exempts only on a kernel-empty mount-table read
    // (an unreadable or nonempty table keeps the guard). The fallback
    // lives above the scan entry, so these pin against the whole file.
    for exemption_line in [
        "Ok(file) => (file, false),",
        "guard_exempt: mountinfo_empty,",
        "Ok(((), text)) if text.is_empty()",
    ] {
        crate::test_support::split_sources::read("src/discovery/scan.rs")
            .lines()
            .map(str::trim)
            .position(|line| line == exemption_line)
            .expect("the map_files exemption keeps its narrow shape");
    }
    // Narrowed-out mappings stay silent on pre-exclusion failures (the
    // exclusion-before-narrowing contract); only in-scope mismatches
    // record a skip.
    assert_eq!(
        &scan_lines[guard + 1..guard + 4],
        [
            "if !narrowed_out {",
            "skipped.push(Skipped { subject, reason });",
            "}"
        ],
        "identity mismatch skips the opened object unless narrowed out"
    );
    // Hint attribution lives in its helper now (the proven lower
    // file re-attributes through the same gates); the call site
    // still orders it after the guard.
    let attribution = scan_lines
        .iter()
        .position(|line| {
            *line == "attribute_module_hint(&matched, request.hints, &file, &mut hint_matched);"
        })
        .expect("hint-specific attribution must remain after the guard");
    assert!(
        guard < attribution,
        "identity must be checked before hint gating"
    );
    // The alias gate lives in the attribution helper now; it still
    // compares both opened files.
    crate::test_support::split_sources::read("src/discovery/scan.rs")
        .lines()
        .map(str::trim)
        .position(|line| line == "match hint_gate(*kind, &hints[*index], actual) {")
        .expect("attribution must gate aliases using both opened files");
    // The moved helpers keep their contracts: the attribution helper
    // still gates aliases, the facts helper still brackets its read
    // with the pin, and the offer helper still records the held
    // identity it examined.
    for helper_line in [
        "let (named_hint, refusal) = first_attributable_hint(matched, hints, file);",
        "let before = pin_of(file)?;",
        "check_pin_after_read(pin_of(file), &before)?;",
        "identity: mapped.identity,",
        "key_is_identity: mapped.key_is_identity(p11scope_manifest::identity::maps_file_key(key)),",
    ] {
        crate::test_support::split_sources::read("src/discovery/scan.rs")
            .lines()
            .map(str::trim)
            .position(|line| line == helper_line)
            .expect("the moved helper keeps its contract");
    }
    // ELF facts live in their helper now (the proven lower file
    // re-reads through the same pin bracket); the call site still
    // orders the read after attribution.
    let elf_pin = scan_lines
        .iter()
        .position(|line| {
            *line == "let mut facts = match provider_facts_for(&file, key, &wanted, budget) {"
        })
        .expect("ELF inspection pin");
    assert!(
        guard < attribution && attribution < elf_pin,
        "alias rejection must happen after maps identity and before ELF/table work"
    );
    let guard_body = &crate::test_support::split_sources::read("src/discovery/scan.rs")
        [crate::test_support::split_sources::read("src/discovery/scan.rs")
            .find("fn opened_file_identity_guard(")
            .expect("identity guard")..];
    assert!(guard_body.contains(
        "crate::discovery::identity::retained_object_key_cached(view, file, mounts, budget)"
    ));
    // The examined push lives in its offer helper now (the proven
    // lower file offers through the same census); the call site
    // still offers the opened file.
    for decision in [
        "if narrowed_out && !excludes_present {\n            continue;\n        }",
        "if hinted && !attributable {",
        "if request.hints.is_empty() && exports.is_empty() {",
        "offer_examined_file(&mut examined, &mut custody, key, held, file, budget);",
    ] {
        assert!(
            scan_body.contains(decision),
            "missing scan decision: {decision}"
        );
    }
}

/// A memfd's mount (`mnt_id` 0) is absent from every mount
/// table, so resolving it fails exactly the way a foreign,
/// root-filtered table fails a join: the guard's missing-mount
/// arm, unprivileged.
fn unresolvable_memfd(name: &std::ffi::CStr) -> File {
    use std::os::unix::io::FromRawFd as _;
    // SAFETY: memfd_create with a NUL-terminated name takes no fd input.
    let fd = unsafe { libc::memfd_create(name.as_ptr(), libc::MFD_CLOEXEC) };
    assert!(
        fd >= 0,
        "memfd_create failed: {}",
        std::io::Error::last_os_error()
    );
    // SAFETY: memfd_create returned a fresh owned descriptor.
    unsafe { File::from_raw_fd(fd) }
}

/// The arm-entry premise both missing-mount twins share: the fd
/// must fail resolution with the missing-mount error, or the
/// twins below would silently test another path.
fn assert_missing_mount_unresolvable(view: &ProcessView, file: &File) {
    let error = crate::discovery::identity::retained_object_key_cached(
        view,
        file,
        &mut crate::process::MountTableCache::default(),
        &mut CaptureWorkBudget::default(),
    )
    .expect_err("a memfd mount stays unresolvable, forcing the guard arm");
    assert!(
        p11scope_manifest::identity::is_missing_mount_id_error(&error),
        "the guard arm needs the missing-mount error, got {error:?}"
    );
}

/// The missing-mount arm's accept half, at the guard itself: an
/// unresolvable fd at its own key accepts without the mount
/// table. Fails on an unconditional refusal in the arm.
#[test]
fn opened_file_identity_guard_accepts_a_missing_mount_match() {
    let view = ProcessView::open(ProcessViewId::for_test(0), std::process::id()).unwrap();
    let file = unresolvable_memfd(c"guard-missing-mount-match");
    assert_missing_mount_unresolvable(&view, &file);
    let metadata = file.metadata().unwrap();
    let expected = ObjectKey {
        device: Device {
            major: u64::from(libc::major(metadata.dev())),
            minor: u64::from(libc::minor(metadata.dev())),
        },
        inode: metadata.ino(),
    };
    assert!(
        opened_file_identity_guard(
            &view,
            &file,
            expected,
            &mut crate::process::MountTableCache::default(),
            &mut CaptureWorkBudget::default(),
        )
        .is_ok(),
        "an unresolvable fd at its own key must be accepted"
    );
}

/// The missing-mount arm's stranger half, at the guard itself: an
/// unresolvable fd under another key refuses with the shared
/// mismatch wording. Fails on an unconditional accept in the arm.
#[test]
fn opened_file_identity_guard_refuses_a_missing_mount_stranger() {
    let view = ProcessView::open(ProcessViewId::for_test(0), std::process::id()).unwrap();
    let file = unresolvable_memfd(c"guard-missing-mount-stranger");
    assert_missing_mount_unresolvable(&view, &file);
    let expected = ObjectKey {
        device: Device { major: 8, minor: 1 },
        inode: 999,
    };
    let error = opened_file_identity_guard(
        &view,
        &file,
        expected,
        &mut crate::process::MountTableCache::default(),
        &mut CaptureWorkBudget::default(),
    )
    .expect_err("an unresolvable stranger must be refused");
    assert!(
        error.contains("does not match mapped object"),
        "the stranger refuses with the shared wording, got {error:?}"
    );
}

#[test]
fn lower_elf_facts_cache_under_the_lower_files_own_key() {
    // The proven lower file's ELF facts must cache under the
    // lower file's own mapping key — never under the upper's
    // maps key with the lower fd (the pin carries no device, so
    // that key collides across lower files). Line-pinned like
    // the ELF inspection pin above.
    let lines: Vec<&str> = crate::test_support::split_sources::read("src/discovery/scan.rs")
        .lines()
        .map(str::trim)
        .collect();
    assert!(
        lines.contains(&"match provider_facts_for(&proof.file, lower_key, &wanted, budget) {"),
        "lower facts keyed by the lower file's mapping key"
    );
    assert!(
        !lines.contains(&"match provider_facts_for(&proof.file, key, &wanted, budget) {"),
        "lower facts never cached under the upper's maps key"
    );
}

#[test]
fn a_short_read_returns_what_it_got_and_says_why_it_stopped() {
    let file = tempfile::NamedTempFile::new().unwrap();
    std::fs::write(file.path(), vec![7u8; 64]).unwrap();
    let mem = File::open(file.path()).unwrap();
    let entry = &parse_maps(b"0-1000 rw-p 00000000 08:01 7 /lib/provider.so\n").unwrap()[0];
    let (bytes, short, exhausted) =
        read_mapping(&mem, entry, &mut CaptureWorkBudget::default(), &mut 0);
    assert!(!exhausted);
    assert_eq!(bytes, vec![7u8; 64], "what was read is kept");
    let short = short.expect("a short snapshot must say so");
    assert!(
        short.contains("read 64 of 4096 bytes") && short.contains("no bytes"),
        "{short}"
    );
}

/// A scan whose target exits between the object open and the data
/// snapshot: production `/proc/<pid>/mem` reads return `Ok(0)` once the
/// target's mm is gone (an unmapped VMA in a live process fails with
/// EIO instead), so every data mapping snapshots zero bytes against a
/// dead pin. Models the alive-time open/proof with the default open and
/// scripted matching identities, then kills the child on the first
/// memory read — exactly the busy-host dlopen/dlclose-churn shape.
struct ExitMidScanFixture {
    _dir: tempfile::TempDir,
    _reap: ReapOnDrop,
    child: std::rc::Rc<std::cell::RefCell<std::process::Child>>,
    pin: std::sync::Arc<crate::process::PidPin>,
    pid: u32,
    path: PathBuf,
    maps: String,
    identity: scopekit_identity::file::keys::StatFileId,
    killed: std::rc::Rc<std::cell::Cell<bool>>,
    weak_pin: bool,
}

struct ReapOnDrop(std::rc::Rc<std::cell::RefCell<std::process::Child>>);
impl Drop for ReapOnDrop {
    fn drop(&mut self) {
        let mut child = self.0.borrow_mut();
        let _ = child.kill();
        let _ = child.wait();
    }
}

struct ExitMidScanMemory {
    child: std::rc::Rc<std::cell::RefCell<std::process::Child>>,
    pin: std::sync::Arc<crate::process::PidPin>,
    pid: u32,
    killed: std::rc::Rc<std::cell::Cell<bool>>,
    weak_pin: bool,
}

impl ScanMemory for ExitMidScanMemory {
    fn read_memory_at(&self, _bytes: &mut [u8], _offset: u64) -> std::io::Result<usize> {
        if !self.killed.get() {
            self.killed.set(true);
            self.child
                .borrow_mut()
                .kill()
                .expect("the mid-scan exit must be deliverable");
            let deadline = std::time::Instant::now() + std::time::Duration::from_secs(10);
            if self.weak_pin {
                // A start-time fallback pin never flips for an
                // unreaped zombie, so the zombie state itself is the
                // wait condition; the test asserts the pin blindness.
                while !crate::process::process_is_zombie(self.pid) {
                    assert!(
                        std::time::Instant::now() < deadline,
                        "the killed scan target must become a zombie promptly"
                    );
                    std::thread::sleep(std::time::Duration::from_millis(1));
                }
            } else {
                while self.pin.still_the_same() {
                    assert!(
                        std::time::Instant::now() < deadline,
                        "the killed scan target must exit promptly"
                    );
                    std::thread::sleep(std::time::Duration::from_millis(1));
                }
                assert!(
                    crate::process::process_is_zombie(self.pid),
                    "the mid-scan target exits, it is not reused"
                );
            }
        }
        // Post-exit `/proc/<pid>/mem` reads: the kernel returns 0 once
        // the target's mm is gone.
        Ok(0)
    }
}

impl ScanIo for ExitMidScanFixture {
    type Memory = ExitMidScanMemory;
    fn open_maps(
        &mut self,
        _: &ProcessView,
        _: &mut CaptureWorkBudget,
    ) -> std::io::Result<Box<dyn Read>> {
        Ok(Box::new(std::io::Cursor::new(
            self.maps.as_bytes().to_vec(),
        )))
    }
    fn open_mem(
        &mut self,
        _: &ProcessView,
        _: &mut CaptureWorkBudget,
    ) -> std::io::Result<ExitMidScanMemory> {
        Ok(ExitMidScanMemory {
            child: self.child.clone(),
            pin: self.pin.clone(),
            pid: self.pid,
            killed: self.killed.clone(),
            weak_pin: self.weak_pin,
        })
    }
    fn held_identity(&mut self, _file: &File) -> Option<scopekit_identity::file::mapped::MappedFile> {
        Some(scopekit_identity::file::mapped::MappedFile {
            identity: self.identity,
            fs_magic: Some(0xef53),
        })
    }
    fn range_identity(
        &mut self,
        _view: &ProcessView,
        _start: u64,
        _end: u64,
        _: &mut CaptureWorkBudget,
    ) -> Result<std::io::Result<scopekit_identity::file::keys::StatFileId>, String> {
        Ok(Ok(self.identity))
    }
    fn final_generation(
        &mut self,
        view: &ProcessView,
        _: &mut CaptureWorkBudget,
    ) -> Result<(), String> {
        view.run_while_same(|| ())
    }
}

impl ExitMidScanFixture {
    fn new(weak_pin: bool) -> (Self, ProcessView) {
        use crate::fixture_guard::DieWithParent as _;
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("provider.so");
        std::fs::write(&path, BracketFixture::minimal_provider_elf(8)).unwrap();
        let child = std::rc::Rc::new(std::cell::RefCell::new(
            std::process::Command::new("sleep")
                .arg("60")
                .die_with_parent()
                .spawn()
                .unwrap(),
        ));
        let pid = child.borrow().id();
        let view = if weak_pin {
            crate::process::start_time_pinned_process_view_for_test(ProcessViewId::for_test(75), pid).unwrap()
        } else {
            ProcessView::open(ProcessViewId::for_test(74), pid).unwrap()
        };
        assert!(view.still_the_same());
        let pin = view.retained_pin_arc().clone();
        let key_view = ProcessView::open(ProcessViewId::for_test(73), std::process::id()).unwrap();
        let file = File::open(&path).unwrap();
        let key = crate::discovery::identity::retained_object_key(
            &key_view,
            &file,
            &mut CaptureWorkBudget::default(),
        )
        .unwrap();
        let identity = format!(
            "{:x}:{:x} {} {}",
            key.device.major,
            key.device.minor,
            key.inode,
            path.display()
        );
        let maps = format!(
            "1000-2000 r-xp 00000000 {identity}\n\
                 4000-6000 rw-p 00002000 {identity}\n\
                 7000-8000 r--p 00004000 {identity}\n"
        );
        let identity = scopekit_identity::file::keys::StatFileId::from_word(37, 9);
        (
            Self {
                _dir: dir,
                _reap: ReapOnDrop(child.clone()),
                child,
                pin,
                pid,
                path,
                maps,
                identity,
                killed: std::rc::Rc::new(std::cell::Cell::new(false)),
                weak_pin,
            },
            view,
        )
    }
}

/// Exit twin: zero-byte data snapshots against a dead pin name the
/// exit exactly, and the module — zero bytes examined — keeps no
/// verified-absence no-table row.
#[test]
fn zero_byte_snapshot_of_an_exited_process_names_the_exit_exactly() {
    let (mut fixture, view) = ExitMidScanFixture::new(false);
    let hooks = HookRegistry::builtin();
    let hints = [fixture.path.clone()];
    let (outcome, _, _, _) = scan_view_with_examined(
        &ScanRequest {
            pid: view.pid(),
            hints: &hints,
            hooks: &hooks,
        },
        &view,
        &mut CaptureWorkBudget::default(),
        &mut fixture,
        true,
    )
    .expect("a mid-scan exit names its gaps, it does not error");
    assert!(!view.still_the_same(), "the mid-scan exit really happened");
    let reasons: Vec<&str> = outcome
        .skipped()
        .iter()
        .map(|skip| skip.reason.as_str())
        .collect();
    assert_eq!(
        reasons
            .iter()
            .filter(|reason| reason.contains("read 0 of"))
            .count(),
        2,
        "both data mappings name their zero-byte snapshot: {reasons:?}"
    );
    assert!(
        reasons
            .iter()
            .any(|reason| reason.contains("the process exited during the snapshot")),
        "the exit is named exactly: {reasons:?}"
    );
    assert!(
        reasons
            .iter()
            .all(|reason| !reason.contains(NO_TABLE_FOUND_MARKER)),
        "zero examined bytes claim no verified absence: {reasons:?}"
    );
}

/// Live twin: a zero-byte snapshot against a live pin keeps the
/// established read wording, but — like the exit twin — zero examined
/// bytes still claim no verified-absence no-table row.
#[test]
fn zero_byte_snapshot_of_a_live_process_keeps_the_read_wording() {
    let mut fixture = BracketFixture::new(8, false);
    fixture.mem.set_len(0).unwrap();
    let identity = scopekit_identity::file::keys::StatFileId::from_word(37, 9);
    fixture.mapped = Some((identity, identity));
    let outcome = fixture
        .run(&mut CaptureWorkBudget::default())
        .expect("a live scan names its gaps, it does not error");
    let reasons: Vec<&str> = outcome
        .skipped()
        .iter()
        .map(|skip| skip.reason.as_str())
        .collect();
    assert!(
        reasons
            .iter()
            .any(|reason| reason.contains("read 0 of")
                && reason.contains("the read returned no bytes")),
        "the live zero-byte read keeps its wording: {reasons:?}"
    );
    assert!(
        !outcome.modules().is_empty(),
        "the live scan keeps its module: {outcome:?}"
    );
    assert!(
        reasons
            .iter()
            .all(|reason| !reason.contains(NO_TABLE_FOUND_MARKER)),
        "zero examined bytes claim no verified absence: {reasons:?}"
    );
}

/// No-table suppression, data-empty arm: a module with only executable
/// mappings (no data pages to snapshot) keeps its no-table row — there
/// are no per-mapping rows to carry the gap.
#[test]
fn module_with_only_executable_mappings_keeps_its_no_table_row() {
    let mut f = BracketFixture::new(8, false);
    let executable_only: String = f
        .maps_a
        .lines()
        .filter(|line| line.contains(" r-xp "))
        .map(|line| format!("{line}\n"))
        .collect();
    assert!(
        executable_only.contains("provider.so"),
        "the filtered maps still name the provider: {executable_only:?}"
    );
    assert!(
        !executable_only.contains(" r--p ") && !executable_only.contains(" rw-p "),
        "the filtered maps carry no data pages: {executable_only:?}"
    );
    f.maps_a = executable_only.clone();
    f.maps_b = executable_only;
    let outcome = f
        .run(&mut CaptureWorkBudget::default())
        .expect("an r-xp-only scan completes");
    assert!(
        outcome
            .skipped()
            .iter()
            .any(|skip| skip.reason.contains(NO_TABLE_FOUND_MARKER)),
        "the data-empty module keeps its no-table row: {:?}",
        outcome.skipped()
    );
}

/// Fallback-pin twin: the target exits mid-scan under a start-time
/// fallback pin, which reads the unreaped zombie as alive. Tier-3
/// review I1 (`opus-rv-zero-byte-snapshot-t3`): a fallback pin cannot
/// prove a whole-group exit — a zombie leader with live members reads
/// identically — so the zero-byte snapshots keep the read wording
/// instead of naming an exit they cannot prove. No vacuous no-table
/// row either way.
#[test]
fn zero_byte_snapshot_of_a_fallback_pinned_zombie_keeps_the_read_wording() {
    let (mut fixture, view) = ExitMidScanFixture::new(true);
    let hooks = HookRegistry::builtin();
    let hints = [fixture.path.clone()];
    let (outcome, _, _, _) = scan_view_with_examined(
        &ScanRequest {
            pid: view.pid(),
            hints: &hints,
            hooks: &hooks,
        },
        &view,
        &mut CaptureWorkBudget::default(),
        &mut fixture,
        true,
    )
    .expect("a mid-scan exit names its gaps, it does not error");
    assert!(
        view.still_the_same(),
        "the fallback pin reads the zombie as alive"
    );
    assert!(
        crate::process::process_is_zombie(view.pid()),
        "the mid-scan exit really happened"
    );
    let reasons: Vec<&str> = outcome
        .skipped()
        .iter()
        .map(|skip| skip.reason.as_str())
        .collect();
    assert_eq!(
        reasons
            .iter()
            .filter(|reason| reason.contains("read 0 of"))
            .count(),
        2,
        "both data mappings name their zero-byte snapshot: {reasons:?}"
    );
    assert!(
        reasons
            .iter()
            .any(|reason| reason.contains("read 0 of")
                && reason.contains("the read returned no bytes")),
        "the unproven exit keeps the read wording: {reasons:?}"
    );
    assert!(
        reasons
            .iter()
            .all(|reason| !reason.contains("the process exited during the snapshot")),
        "a fallback pin never names an exit it cannot prove: {reasons:?}"
    );
    assert!(
        reasons
            .iter()
            .all(|reason| !reason.contains(NO_TABLE_FOUND_MARKER)),
        "zero examined bytes claim no verified absence: {reasons:?}"
    );
}

/// Tier-3 review I1 helper twin ("leader exiting, member live"): a
/// pidfd-pinned group whose leader released its mm mid-exit (state R
/// with `PF_EXITING`, TGID maps empty) while a member stays live
/// keeps the read wording. The old live-member observation needs leader Z,
/// so it answers Unresolved on this shape and fails open. The scripted
/// empty maps stand in for the leader's released mm — a live leader
/// reads the same decision inputs (birth matches, state is not Z) —
/// while the pidfd pin, the retained birth and the live member are
/// real.
#[test]
fn zero_byte_snapshot_of_an_exiting_leader_with_a_live_member_keeps_the_read_wording() {
    use crate::process::cold_view_tests::ColdLeaderSubject;
    use crate::process::leader_exit::LeaderExitReadBudget;
    let group = ColdLeaderSubject::spawn(1);
    let pid = group.pid();
    let worker = group.tids[0];
    assert!(
        !crate::process::process_is_zombie(pid),
        "the leader is still alive"
    );
    assert!(
        std::fs::metadata(format!("/proc/{pid}/task/{worker}")).is_ok(),
        "the member is live"
    );
    assert!(
        !std::fs::read_to_string(format!("/proc/{pid}/maps"))
            .expect("TGID maps are readable")
            .is_empty(),
        "a live leader shows nonempty TGID maps: the emptiness below is scripted"
    );
    let view = ProcessView::open(ProcessViewId::for_test(76), pid).expect("a view opens on the live group");
    assert_eq!(
        view.original_exited(),
        Ok(false),
        "the pin proves the group alive"
    );
    assert!(
        view.retained_pin().pidfd().is_ok(),
        "a pidfd-backed pin, not the fallback"
    );
    assert!(
        !zero_read_names_exit_with(
            &view,
            || true,
            &mut LeaderExitReadBudget::for_final_exit_proof(None)
        ),
        "an exiting leader with a live member keeps the read wording"
    );
}

/// Tier-3 review I1 helper twin ("exhausted budget"): an exhausted
/// exit-proof budget answers Unresolved — never alive, never exited —
/// so the zero-byte read keeps the read wording ("Exhaustion never
/// proves absence"). The old observation fails open here too. Zombie
/// leader, empty TGID maps and the live member are real; only the
/// budget is scripted.
#[test]
fn zero_byte_snapshot_with_an_exhausted_exit_budget_keeps_the_read_wording() {
    use crate::process::cold_view_tests::ColdLeaderSubject;
    use crate::process::leader_exit::LeaderExitReadBudget;
    let mut group = ColdLeaderSubject::spawn(1);
    group.leave_leader();
    let pid = group.pid();
    assert!(
        crate::process::process_is_zombie(pid),
        "the leader really exited"
    );
    assert!(
        std::fs::read_to_string(format!("/proc/{pid}/maps"))
            .expect("TGID maps are readable")
            .is_empty(),
        "a zombie-leader group shows empty TGID maps while alive"
    );
    let view = ProcessView::open(ProcessViewId::for_test(77), pid)
        .expect("a cold view opens through the live survivor");
    assert_eq!(
        view.original_exited(),
        Ok(false),
        "the pin proves the group alive"
    );
    assert!(
        view.retained_pin().pidfd().is_ok(),
        "a pidfd-backed pin, not the fallback"
    );
    assert!(
        !zero_read_names_exit_with(&view, || true, &mut LeaderExitReadBudget::for_test(0)),
        "an exhausted exit budget keeps the read wording"
    );
    group.call_three();
}

/// Equivalence: a reaped pid under a pidfd pin names the exit before
/// and after the exit-proof consolidation — the pin proves the end.
#[test]
fn zero_byte_snapshot_of_a_pidfd_pinned_reaped_process_names_the_exit() {
    use crate::fixture_guard::DieWithParent as _;
    let mut child = std::process::Command::new("sleep")
        .arg("30")
        .stdin(std::process::Stdio::null())
        .stdout(std::process::Stdio::null())
        .die_with_parent()
        .spawn()
        .expect("a sleeper spawns");
    let pid = child.id();
    let view = ProcessView::open(ProcessViewId::for_test(78), pid).expect("a view opens on the live child");
    child.kill().expect("the child dies on demand");
    child.wait().expect("the child is reaped");
    assert!(
        crate::process::process_proven_exited(pid),
        "fixture precondition: the pid names no process"
    );
    assert_eq!(
        view.original_exited(),
        Ok(true),
        "fixture precondition: the pin proves the original exited"
    );
    assert!(zero_read_names_exit(&view, None), "a proven reap names the exit");
}

/// Equivalence: a reaped pid under a fallback pin names the exit
/// before and after the consolidation — the reap proves the end.
#[test]
fn zero_byte_snapshot_of_a_fallback_pinned_reaped_process_names_the_exit() {
    use crate::fixture_guard::DieWithParent as _;
    let mut child = std::process::Command::new("sleep")
        .arg("30")
        .stdin(std::process::Stdio::null())
        .stdout(std::process::Stdio::null())
        .die_with_parent()
        .spawn()
        .expect("a sleeper spawns");
    let pid = child.id();
    let view = crate::process::start_time_pinned_process_view_for_test(ProcessViewId::for_test(79), pid)
        .expect("a fallback view opens on the live child");
    child.kill().expect("the child dies on demand");
    child.wait().expect("the child is reaped");
    assert!(
        crate::process::process_proven_exited(pid),
        "fixture precondition: the pid names no process"
    );
    assert_eq!(
        view.original_exited(),
        Ok(true),
        "fixture precondition: the pin reads the reap as exited"
    );
    assert!(zero_read_names_exit(&view, None), "a proven reap names the exit");
}

/// Tier-3 review I2: pid reuse (a start-time mismatch) is NOT an
/// exit — the current occupant is live, so the zero-byte read keeps
/// the read wording.
#[test]
fn zero_byte_snapshot_of_a_reused_pid_keeps_the_read_wording() {
    let pid = std::process::id();
    let view = crate::process::reused_process_view_for_test(ProcessViewId::for_test(80), pid)
        .expect("a reused view builds on the live process");
    assert_eq!(
        view.original_exited(),
        Ok(true),
        "a start-time mismatch reads exited through the pin"
    );
    assert!(
        !crate::process::process_proven_exited(pid),
        "the current occupant is live"
    );
    assert!(
        !zero_read_names_exit(&view, None),
        "a reused pid never names an exit"
    );
}
