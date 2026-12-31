
impl MapFilesFallbackFixture {
    fn new() -> Self {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("libfixture.so");
        // Minimal independent x86-64 ELF header, mirroring
        // BracketFixture: parseable, exporting nothing wanted.
        let mut elf = vec![0u8; 64];
        elf[..7].copy_from_slice(&[0x7f, b'E', b'L', b'F', 2, 1, 1]);
        elf[16..18].copy_from_slice(&3u16.to_le_bytes());
        elf[18..20].copy_from_slice(&62u16.to_le_bytes());
        elf[20..24].copy_from_slice(&1u32.to_le_bytes());
        elf[52..54].copy_from_slice(&64u16.to_le_bytes());
        elf[54..56].copy_from_slice(&56u16.to_le_bytes());
        elf[58..60].copy_from_slice(&64u16.to_le_bytes());
        std::fs::write(&path, elf).unwrap();
        let view = ProcessView::open(ProcessViewId::for_test(72), std::process::id()).unwrap();
        let file = File::open(&path).unwrap();
        let key = crate::discovery::identity::retained_object_key(
            &view,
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
                 7000-8000 r--p 00004000 {identity}\n"
        );
        let mem = tempfile::tempfile().unwrap();
        mem.set_len(0xc000).unwrap();
        Self {
            _dir: dir,
            path,
            key,
            view,
            maps,
            mem,
            log: Default::default(),
            root_failure: None,
            map_files: MapFilesScript::Fail(libc::EPERM),
            mapped: None,
            deleted_held: None,
            mountinfo_empty: None,
            restated: None,
            restated_err: None,
        }
    }

    fn unreachable_root() -> MappedOpenError {
        MappedOpenError {
            reason: "opening object within retained target root: No such process (os error 3)"
                .into(),
            foreign_target_root: Some("/proc/99999/fdinfo".into()),
            errno: Some(libc::ESRCH),
        }
    }

    /// The chrooted-daemon shape (rtkit-daemon: target root
    /// `/proc`, a foreign mount namespace, so no host fallback):
    /// an existing file the retained root cannot see.
    fn foreign_enoent() -> MappedOpenError {
        MappedOpenError {
            reason:
                "opening object within retained target root: No such file or directory (os error 2)"
                    .into(),
            foreign_target_root: Some("/proc".into()),
            errno: Some(libc::ENOENT),
        }
    }

    /// A genuinely missing file under the observer's own root:
    /// never a jail, never a fallback trigger.
    fn same_root_enoent() -> MappedOpenError {
        MappedOpenError {
            reason:
                "opening object within retained target root: No such file or directory (os error 2)"
                    .into(),
            foreign_target_root: None,
            errno: Some(libc::ENOENT),
        }
    }

    /// Re-render the fixture maps with the kernel's replaced-file
    /// marker: the group keeps its key while its path reads
    /// `<path> (deleted)`.
    fn render_deleted_maps(&mut self) {
        self.render_deleted_maps_with(&self.path.display().to_string());
    }

    /// The marker shape under an arbitrary displayed path (a memfd
    /// rendering keeps the fixture key).
    fn render_deleted_maps_with(&mut self, display: &str) {
        let identity = format!(
            "{:x}:{:x} {} {}",
            self.key.device.major, self.key.device.minor, self.key.inode, display
        );
        self.maps = format!(
            "1000-2000 r-xp 00000000 {identity} (deleted)\n\
                 7000-8000 r--p 00004000 {identity} (deleted)\n"
        );
    }

    /// The marker shape with the file still on disk: the scan
    /// branches on the suffix, not on the unlink.
    fn set_deleted_suffix(&mut self) {
        self.render_deleted_maps();
    }

    /// The mixed-rendering shape: the first range keeps the
    /// `<path> (deleted)` marker (so the join still runs — `usable`
    /// derives from the first entry only) while the second range
    /// renders `alias` usable under the same key (suffix shape:
    /// the file stays on disk; the scan branches on the marker).
    /// The group IS single-path, so the deleted clause is the
    /// only barrier before the consult.
    fn render_mixed_deleted_usable_maps(&mut self, alias: &str) {
        let key = format!(
            "{:x}:{:x} {}",
            self.key.device.major, self.key.device.minor, self.key.inode
        );
        self.maps = format!(
            "1000-2000 r-xp 00000000 {key} {} (deleted)\n\
                 7000-8000 r--p 00004000 {key} {alias}\n",
            self.path.display(),
        );
    }

    /// The faithful replaced-on-disk shape: the path is unlinked
    /// while a held handle keeps the running bytes (the guard and
    /// the ELF read below run live against the unlinked fd).
    fn set_deleted_unlinked(&mut self) {
        let held = File::open(&self.path).unwrap();
        std::fs::remove_file(&self.path).unwrap();
        self.render_deleted_maps();
        self.deleted_held = Some(held);
    }

    /// The held running bytes after [`Self::set_deleted_unlinked`],
    /// cloned for one `map_files` serve.
    fn deleted_served(&self) -> File {
        self.deleted_held
            .as_ref()
            .expect("set_deleted_unlinked first")
            .try_clone()
            .unwrap()
    }

    /// Scripted held identities model an ordinary filesystem, like
    /// BracketFixture: the magic is explicit.
    fn scripted_held(
        identity: scopekit_identity::file::keys::StatFileId,
    ) -> scopekit_identity::file::mapped::MappedFile {
        scopekit_identity::file::mapped::MappedFile {
            identity,
            fs_magic: Some(0xef53),
        }
    }

    /// Re-render the maps under an arbitrary key the fixture file
    /// cannot resolve to: the mount-table guard must refuse it,
    /// proving the guard ran.
    fn set_arbitrary_key(&mut self, major: u64, minor: u64, inode: u64, path: &str) {
        self.key = ObjectKey {
            device: Device { major, minor },
            inode,
        };
        let identity = format!("{major:x}:{minor:x} {inode} {path}");
        self.maps = format!(
            "1000-2000 r-xp 00000000 {identity}\n\
                 7000-8000 r--p 00004000 {identity}\n"
        );
    }

    fn run(
        &mut self,
        budget: &mut CaptureWorkBudget,
    ) -> Result<(ScanOutcome, Vec<ExaminedObject>, bool, BTreeSet<ObjectKey>), String> {
        self.run_with_hints(budget, &[])
    }

    fn run_with_hints(
        &mut self,
        budget: &mut CaptureWorkBudget,
        hints: &[PathBuf],
    ) -> Result<(ScanOutcome, Vec<ExaminedObject>, bool, BTreeSet<ObjectKey>), String> {
        let view = ProcessView::open(self.view.id(), self.view.pid()).unwrap();
        let hooks = HookRegistry::builtin();
        scan_view_with_examined(
            &ScanRequest {
                pid: view.pid(),
                hints,
                hooks: &hooks,
            },
            &view,
            budget,
            self,
            true,
        )
    }
}

/// The sandboxed-process shape: the target-root open fails with
/// `ESRCH` (an unreachable root, not an exit — the generation pin
/// holds), while the VMA's `map_files` link opens the mapped file.
/// The object must be examined, with no gap left behind.
#[test]
fn map_files_fallback_examines_object_when_target_root_is_unreachable() {
    use scopekit_identity::file::keys::StatFileId;
    let mut fixture = MapFilesFallbackFixture::new();
    let identity = StatFileId::from_word(37, 9, None);
    fixture.root_failure = Some(MapFilesFallbackFixture::unreachable_root());
    fixture.map_files = MapFilesScript::Serve(File::open(fixture.path.clone()).unwrap());
    fixture.mapped = Some((MapFilesFallbackFixture::scripted_held(identity), identity));
    let (outcome, examined, _, _) = fixture.run(&mut CaptureWorkBudget::default()).unwrap();
    let subject = fixture.path.display().to_string();
    assert!(
        examined.iter().any(|object| object.key == fixture.key),
        "the map_files object must be examined, got examined={examined:?} skipped={:?}",
        outcome.skipped()
    );
    assert!(
        outcome.skipped().iter().all(|skip| skip.subject != subject),
        "no gap may remain for the examined object, got {:?}",
        outcome.skipped()
    );
    assert!(
        fixture
            .log
            .borrow()
            .iter()
            .any(|line| line.starts_with("map_files 1000-2000")),
        "the fallback must open the group's VMA range, got {:?}",
        fixture.log.borrow()
    );
}

/// Control twin: a reachable target root opens the object the
/// ordinary way; `map_files` stays untouched.
#[test]
fn map_files_fallback_keeps_the_root_open_on_a_reachable_target() {
    use scopekit_identity::file::keys::StatFileId;
    let mut fixture = MapFilesFallbackFixture::new();
    let identity = StatFileId::from_word(37, 9, None);
    fixture.root_failure = None;
    fixture.mapped = Some((MapFilesFallbackFixture::scripted_held(identity), identity));
    let (outcome, examined, _, _) = fixture.run(&mut CaptureWorkBudget::default()).unwrap();
    assert!(
        examined.iter().any(|object| object.key == fixture.key),
        "the root-opened object must be examined, got examined={examined:?} skipped={:?}",
        outcome.skipped()
    );
    assert!(
        outcome.skipped().is_empty(),
        "no gap may remain on the healthy route, got {:?}",
        outcome.skipped()
    );
    assert!(
        fixture
            .log
            .borrow()
            .iter()
            .all(|line| !line.starts_with("map_files")),
        "the healthy route must not touch map_files, got {:?}",
        fixture.log.borrow()
    );
}

/// Safety twin: the served file and the VMA's kernel identity
/// disagree (the range was remapped after the maps read) — refuse
/// with a named gap, never examine the wrong file.
#[test]
fn map_files_fallback_refuses_when_the_vma_identity_differs() {
    use scopekit_identity::file::keys::StatFileId;
    let mut fixture = MapFilesFallbackFixture::new();
    fixture.root_failure = Some(MapFilesFallbackFixture::unreachable_root());
    fixture.map_files = MapFilesScript::Serve(File::open(fixture.path.clone()).unwrap());
    fixture.mapped = Some((
        MapFilesFallbackFixture::scripted_held(StatFileId::from_word(37, 9, None)),
        StatFileId::from_word(37, 10, None),
    ));
    let (outcome, examined, _, _) = fixture.run(&mut CaptureWorkBudget::default()).unwrap();
    let subject = fixture.path.display().to_string();
    assert!(
        examined.iter().all(|object| object.key != fixture.key),
        "the mismatched object must stay unexamined, got {examined:?}"
    );
    assert!(
        outcome.modules().is_empty(),
        "the mismatched object must not join, got {:?}",
        outcome.modules()
    );
    assert!(
        outcome.skipped().iter().any(|skip| {
            skip.subject == subject
                && skip.reason.contains("map_files")
                && skip.reason.contains("refused")
        }),
        "the mismatch must refuse with a named map_files gap, got {:?}",
        outcome.skipped()
    );
}

/// The fallback attempt itself is recorded: when `map_files` stays
/// unreadable, the original failure keeps its count and name, with
/// the attempt beside it.
#[test]
fn map_files_fallback_keeps_a_named_gap_when_map_files_is_unreadable() {
    use scopekit_identity::file::keys::StatFileId;
    let mut fixture = MapFilesFallbackFixture::new();
    let identity = StatFileId::from_word(37, 9, None);
    fixture.root_failure = Some(MapFilesFallbackFixture::unreachable_root());
    fixture.map_files = MapFilesScript::Fail(libc::EPERM);
    fixture.mapped = Some((MapFilesFallbackFixture::scripted_held(identity), identity));
    let (outcome, examined, _, _) = fixture.run(&mut CaptureWorkBudget::default()).unwrap();
    let subject = fixture.path.display().to_string();
    assert!(
        examined.iter().all(|object| object.key != fixture.key),
        "the unopenable object must stay unexamined, got {examined:?}"
    );
    let skip = outcome
        .skipped()
        .iter()
        .find(|skip| skip.subject == subject)
        .unwrap_or_else(|| panic!("a named gap must remain, got {:?}", outcome.skipped()));
    assert!(
        skip.reason.starts_with(
            "opening object within retained target root: No such process (os error 3)"
        ),
        "the original failure keeps its name, got {:?}",
        skip.reason
    );
    assert!(
        skip.reason.contains("(map_files fallback:"),
        "the attempt is recorded beside it, got {:?}",
        skip.reason
    );
    assert!(
        skip.reason
            .contains("(target root /proc/99999/fdinfo differs from the observer root)"),
        "the foreign root keeps its suffix, got {:?}",
        skip.reason
    );
}

/// The exemption needs a kernel-empty mount table: with a readable
/// table (this fixture's own), the mount-table guard still runs for a
/// map_files-proven file — even one whose identities would prove the
/// key — and refuses the mismatch. The negative control that keeps the
/// live exemption honest: proof alone never skips the guard.
#[test]
fn map_files_fallback_runs_the_mount_table_guard_when_mountinfo_is_available() {
    use scopekit_identity::file::keys::StatFileId;
    use scopekit_identity::file::mapped::MappedFile;
    let mut fixture = MapFilesFallbackFixture::new();
    fixture.set_arbitrary_key(8, 1, 999, "/libfixture-arbitrary.so");
    fixture.root_failure = Some(MapFilesFallbackFixture::unreachable_root());
    fixture.map_files = MapFilesScript::Serve(File::open(fixture.path.clone()).unwrap());
    let proven = StatFileId::from_word(libc::makedev(8, 1), 999, None);
    fixture.mapped = Some((
        MappedFile {
            identity: proven,
            fs_magic: Some(0xef53),
        },
        proven,
    ));
    let (outcome, examined, _, _) = fixture.run(&mut CaptureWorkBudget::default()).unwrap();
    assert!(
        examined.iter().all(|object| object.key != fixture.key),
        "the key-mismatched object must stay unexamined, got {examined:?}"
    );
    assert!(
        outcome.skipped().iter().any(|skip| {
            skip.subject == "/libfixture-arbitrary.so"
                && skip.reason.contains("does not match mapped object")
        }),
        "the mount-table guard must refuse the mismatch, got {:?}",
        outcome.skipped()
    );
}

/// The exemption's positive half at runtime: a map_files-proven
/// file under a kernel-empty mount table is examined even though
/// the mount-table guard would refuse its key (the scripted twin
/// of the live sandboxed shape). Fails if the exemption is
/// disabled: the guard then refuses the arbitrary key.
#[test]
fn map_files_fallback_examines_proven_object_when_mountinfo_is_empty() {
    use scopekit_identity::file::keys::StatFileId;
    use scopekit_identity::file::mapped::MappedFile;
    let mut fixture = MapFilesFallbackFixture::new();
    fixture.set_arbitrary_key(8, 1, 999, "/libfixture-arbitrary.so");
    fixture.root_failure = Some(MapFilesFallbackFixture::unreachable_root());
    fixture.map_files = MapFilesScript::Serve(File::open(fixture.path.clone()).unwrap());
    let proven = StatFileId::from_word(libc::makedev(8, 1), 999, None);
    fixture.mapped = Some((
        MappedFile {
            identity: proven,
            fs_magic: Some(0xef53),
        },
        proven,
    ));
    // The exempt path binds the proven file to the maps key rather
    // than the guard: script the proven rendering at that key.
    fixture.restated = Some(fixture.key);
    fixture.mountinfo_empty = Some(true);
    let (outcome, examined, _, _) = fixture.run(&mut CaptureWorkBudget::default()).unwrap();
    assert!(
        examined.iter().any(|object| object.key == fixture.key),
        "the exempt proven object must be examined, got examined={examined:?} skipped={:?}",
        outcome.skipped()
    );
    assert!(
        outcome
            .skipped()
            .iter()
            .all(|skip| skip.subject != "/libfixture-arbitrary.so"),
        "no gap may remain for the exempt object, got {:?}",
        outcome.skipped()
    );
}

/// Safety twin: a scripted nonempty mount table keeps the guard —
/// a proven file whose key the guard refuses stays refused (an
/// unreadable table collapses to the same `false`, so the one
/// script covers both). Fails if the exemption ignores the table.
#[test]
fn map_files_fallback_runs_the_mount_table_guard_when_mountinfo_is_scripted_nonempty() {
    use scopekit_identity::file::keys::StatFileId;
    use scopekit_identity::file::mapped::MappedFile;
    let mut fixture = MapFilesFallbackFixture::new();
    fixture.set_arbitrary_key(8, 1, 999, "/libfixture-arbitrary.so");
    fixture.root_failure = Some(MapFilesFallbackFixture::unreachable_root());
    fixture.map_files = MapFilesScript::Serve(File::open(fixture.path.clone()).unwrap());
    let proven = StatFileId::from_word(libc::makedev(8, 1), 999, None);
    fixture.mapped = Some((
        MappedFile {
            identity: proven,
            fs_magic: Some(0xef53),
        },
        proven,
    ));
    fixture.mountinfo_empty = Some(false);
    // Match the maps key so a stuck-true exemption would examine and fail.
    fixture.restated = Some(fixture.key);
    let (outcome, examined, _, _) = fixture.run(&mut CaptureWorkBudget::default()).unwrap();
    assert!(
        examined.iter().all(|object| object.key != fixture.key),
        "the key-mismatched object must stay unexamined, got {examined:?}"
    );
    assert!(
        outcome.skipped().iter().any(|skip| {
            skip.subject == "/libfixture-arbitrary.so"
                && skip.reason.contains("does not match mapped object")
        }),
        "the mount-table guard must refuse the mismatch, got {:?}",
        outcome.skipped()
    );
}

/// Healthy twin for the exempt path's real comparison: scripted
/// empty mountinfo with the fixture's own key examines through
/// the live re-stat — fast path or kernel probe, per filesystem —
/// the end-to-end shape the live sandbox re-check repeats.
#[test]
fn map_files_fallback_examines_a_live_key_match_when_mountinfo_is_empty() {
    use scopekit_identity::file::keys::StatFileId;
    let mut fixture = MapFilesFallbackFixture::new();
    let identity = StatFileId::from_word(37, 9, None);
    fixture.root_failure = Some(MapFilesFallbackFixture::unreachable_root());
    fixture.map_files = MapFilesScript::Serve(File::open(fixture.path.clone()).unwrap());
    fixture.mapped = Some((MapFilesFallbackFixture::scripted_held(identity), identity));
    fixture.mountinfo_empty = Some(true);
    let (outcome, examined, _, _) = fixture.run(&mut CaptureWorkBudget::default()).unwrap();
    let subject = fixture.path.display().to_string();
    assert!(
        examined.iter().any(|object| object.key == fixture.key),
        "the exempt object must be examined, got examined={examined:?} skipped={:?}",
        outcome.skipped()
    );
    assert!(
        outcome.skipped().iter().all(|skip| skip.subject != subject),
        "no gap may remain for the exempt object, got {:?}",
        outcome.skipped()
    );
}

/// A VMA that raced between the maps read and the proof: the maps
/// key still names the old file while the proof bound the current
/// one. The exempt path skips the mount-table guard — the only
/// fd-key-vs-maps-key check — so it must refuse the stale key by
/// name here, never examine under it.
#[test]
fn map_files_fallback_refuses_a_racing_vma_on_the_exempt_path() {
    use scopekit_identity::file::keys::StatFileId;
    use scopekit_identity::file::mapped::MappedFile;
    let mut fixture = MapFilesFallbackFixture::new();
    fixture.set_arbitrary_key(8, 1, 999, "/libfixture-arbitrary.so");
    fixture.root_failure = Some(MapFilesFallbackFixture::unreachable_root());
    fixture.map_files = MapFilesScript::Serve(File::open(fixture.path.clone()).unwrap());
    let proven = StatFileId::from_word(libc::makedev(8, 1), 999, None);
    fixture.mapped = Some((
        MappedFile {
            identity: proven,
            fs_magic: Some(0xef53),
        },
        proven,
    ));
    // The maps key predates the remap; the live re-stat reports
    // the current file, which the kernel renders away from the
    // stale key.
    fixture.restated = None;
    fixture.mountinfo_empty = Some(true);
    let (outcome, examined, _, _) = fixture.run(&mut CaptureWorkBudget::default()).unwrap();
    assert!(
        examined.iter().all(|object| object.key != fixture.key),
        "the racing object must stay unexamined, got {examined:?}"
    );
    assert!(
        outcome.skipped().iter().any(|skip| {
            skip.subject == "/libfixture-arbitrary.so"
                && skip.reason.contains("does not match mapped object")
        }),
        "the stale key must refuse by name, got {:?}",
        outcome.skipped()
    );
}

/// Fail-closed twin: when the exempt-path re-stat itself fails,
/// the proven file stays unproven — the original failure keeps
/// its count and name, with the attempt beside it, never an
/// examination under an unchecked key.
#[test]
fn map_files_fallback_keeps_the_gap_when_the_exempt_restat_fails() {
    use scopekit_identity::file::keys::StatFileId;
    let mut fixture = MapFilesFallbackFixture::new();
    let identity = StatFileId::from_word(37, 9, None);
    fixture.root_failure = Some(MapFilesFallbackFixture::unreachable_root());
    fixture.map_files = MapFilesScript::Serve(File::open(fixture.path.clone()).unwrap());
    fixture.mapped = Some((MapFilesFallbackFixture::scripted_held(identity), identity));
    fixture.mountinfo_empty = Some(true);
    fixture.restated_err = Some("injected re-stat failure".into());
    let (outcome, examined, _, _) = fixture.run(&mut CaptureWorkBudget::default()).unwrap();
    let subject = fixture.path.display().to_string();
    assert!(
        examined.iter().all(|object| object.key != fixture.key),
        "the unrestated object must stay unexamined, got {examined:?}"
    );
    let skip = outcome
        .skipped()
        .iter()
        .find(|skip| skip.subject == subject)
        .unwrap_or_else(|| panic!("a named gap must remain, got {:?}", outcome.skipped()));
    assert!(
        skip.reason.starts_with(
            "opening object within retained target root: No such process (os error 3)"
        ),
        "the original failure keeps its name, got {:?}",
        skip.reason
    );
    assert!(
        skip.reason.contains("(map_files fallback:")
            && skip.reason.contains("could not be re-stated"),
        "the failed re-stat stays recorded beside it, got {:?}",
        skip.reason
    );
    assert!(
        skip.reason
            .contains("(target root /proc/99999/fdinfo differs from the observer root)"),
        "the foreign root keeps its suffix, got {:?}",
        skip.reason
    );
}

/// A served non-regular file is never scanned: the `map_files`
/// entry of a file-backed VMA is its regular file, so anything
/// else refuses with its own named reason.
#[test]
fn map_files_fallback_refuses_a_served_non_regular_file() {
    use scopekit_identity::file::keys::StatFileId;
    let mut fixture = MapFilesFallbackFixture::new();
    let identity = StatFileId::from_word(37, 9, None);
    fixture.root_failure = Some(MapFilesFallbackFixture::unreachable_root());
    fixture.map_files = MapFilesScript::Serve(File::open(fixture.path.parent().unwrap()).unwrap());
    fixture.mapped = Some((MapFilesFallbackFixture::scripted_held(identity), identity));
    let (outcome, examined, _, _) = fixture.run(&mut CaptureWorkBudget::default()).unwrap();
    let subject = fixture.path.display().to_string();
    assert!(
        examined.iter().all(|object| object.key != fixture.key),
        "the non-regular serve must stay unexamined, got {examined:?}"
    );
    assert!(
        outcome.skipped().iter().any(|skip| {
            skip.subject == subject
                && skip.reason.contains("map_files")
                && skip.reason.contains("not a regular file")
        }),
        "the non-regular serve must refuse by name, got {:?}",
        outcome.skipped()
    );
}

/// v0.8.0: the served file joins at any size, like a root-opened
/// one. A sparse serve past the old 512 MiB object cap is examined
/// (demand-paged export check), never refused for its size.
#[test]
fn map_files_fallback_examines_a_serve_past_the_old_size_cap() {
    use scopekit_identity::file::keys::StatFileId;
    let mut fixture = MapFilesFallbackFixture::new();
    let identity = StatFileId::from_word(37, 9, None);
    // Extend the fixture file itself (same inode the maps key names):
    // a same-file serve past the old cap must join.
    std::fs::OpenOptions::new()
        .write(true)
        .open(&fixture.path)
        .unwrap()
        .set_len(600 * 1024 * 1024)
        .unwrap();
    fixture.root_failure = Some(MapFilesFallbackFixture::unreachable_root());
    fixture.map_files = MapFilesScript::Serve(File::open(&fixture.path).unwrap());
    fixture.mapped = Some((MapFilesFallbackFixture::scripted_held(identity), identity));
    let (outcome, examined, _, _) = fixture.run(&mut CaptureWorkBudget::default()).unwrap();
    assert!(
        examined.iter().any(|object| object.key == fixture.key),
        "the large serve must be examined, got examined={examined:?} skipped={:?}",
        outcome.skipped()
    );
    assert!(
        outcome
            .skipped()
            .iter()
            .all(|skip| !skip.reason.contains("limit is")),
        "no size wording may remain, got {:?}",
        outcome.skipped()
    );
}

/// A library replaced on disk while running (the maps line reads
/// `<path> (deleted)`) still runs its old bytes: the scan opens
/// the VMA's own file through `map_files`, proves it
/// like-for-like, and examines it — the replaced-file gap must go.
#[test]
fn map_files_deleted_examines_the_running_copy_of_a_replaced_object() {
    use scopekit_identity::file::keys::StatFileId;
    let mut fixture = MapFilesFallbackFixture::new();
    fixture.set_deleted_unlinked();
    let identity = StatFileId::from_word(37, 9, None);
    fixture.map_files = MapFilesScript::Serve(fixture.deleted_served());
    fixture.mapped = Some((MapFilesFallbackFixture::scripted_held(identity), identity));
    let (outcome, examined, _, _) = fixture.run(&mut CaptureWorkBudget::default()).unwrap();
    assert!(
        examined.iter().any(|object| object.key == fixture.key),
        "the replaced object must be examined, got examined={examined:?} skipped={:?}",
        outcome.skipped()
    );
    assert!(
        outcome
            .skipped()
            .iter()
            .all(|skip| skip.reason != REPLACED_PROVIDER_REASON),
        "no replaced-file gap may remain for the joined object, got {:?}",
        outcome.skipped()
    );
    assert!(
        fixture
            .log
            .borrow()
            .iter()
            .any(|line| line.starts_with("map_files 1000-2000")),
        "the join must open the group's VMA range, got {:?}",
        fixture.log.borrow()
    );
}

/// A hinted replaced object mints its module under the replaced
/// marker: the published path keeps ` (deleted)` so `-v`/JSON name
/// the running copy as replaced on disk, and the hint stays
/// matched (never a spurious not-mapped gap).
#[test]
fn map_files_deleted_hinted_module_keeps_the_replaced_marker_in_its_path() {
    use scopekit_identity::file::keys::StatFileId;
    let mut fixture = MapFilesFallbackFixture::new();
    fixture.set_deleted_unlinked();
    let identity = StatFileId::from_word(37, 9, None);
    fixture.map_files = MapFilesScript::Serve(fixture.deleted_served());
    fixture.mapped = Some((MapFilesFallbackFixture::scripted_held(identity), identity));
    let hint = fixture.path.clone();
    let (outcome, _, _, _) = fixture
        .run_with_hints(
            &mut CaptureWorkBudget::default(),
            std::slice::from_ref(&hint),
        )
        .unwrap();
    assert_eq!(
        outcome.modules().len(),
        1,
        "the hinted replaced object must mint one module, got {:?} skipped={:?}",
        outcome.modules(),
        outcome.skipped()
    );
    assert_eq!(
        outcome.modules()[0].path,
        format!("{} (deleted)", hint.display()),
        "the module path names the running copy as replaced"
    );
    assert!(
        outcome
            .skipped()
            .iter()
            .all(|skip| skip.reason != REPLACED_PROVIDER_REASON),
        "no replaced-file gap may remain for the joined module, got {:?}",
        outcome.skipped()
    );
    assert!(
        outcome
            .skipped()
            .iter()
            .all(|skip| skip.reason != HINT_NOT_MAPPED_REASON),
        "the stripped hint stays matched, got {:?}",
        outcome.skipped()
    );
}

/// Safety twin: the served file and the VMA's kernel identity
/// disagree — refuse with the named `map_files` refusal, never
/// examine a stranger as the running copy. (The verbatim
/// replaced gap below is only for attempts that never produced a
/// provable file.)
#[test]
fn map_files_deleted_refuses_when_the_vma_identity_differs() {
    use scopekit_identity::file::keys::StatFileId;
    let mut fixture = MapFilesFallbackFixture::new();
    fixture.set_deleted_suffix();
    fixture.map_files = MapFilesScript::Serve(File::open(fixture.path.clone()).unwrap());
    fixture.mapped = Some((
        MapFilesFallbackFixture::scripted_held(StatFileId::from_word(37, 9, None)),
        StatFileId::from_word(37, 10, None),
    ));
    let (outcome, examined, _, _) = fixture.run(&mut CaptureWorkBudget::default()).unwrap();
    let subject = format!("{} (deleted)", fixture.path.display());
    assert!(
        examined.iter().all(|object| object.key != fixture.key),
        "the mismatched object must stay unexamined, got {examined:?}"
    );
    assert!(
        outcome.modules().is_empty(),
        "the mismatched object must not join, got {:?}",
        outcome.modules()
    );
    assert!(
        outcome.skipped().iter().any(|skip| {
            skip.subject == subject
                && skip.reason.contains("map_files")
                && skip.reason.contains("refused")
        }),
        "the mismatch must refuse with a named map_files gap, got {:?}",
        outcome.skipped()
    );
}

/// Without `map_files` (an unprivileged EPERM) the replaced object
/// keeps its exact replaced-file gap: byte-identical degradation,
/// never a new reason and never silence.
#[test]
fn map_files_deleted_keeps_the_verbatim_gap_when_map_files_is_unreadable() {
    use scopekit_identity::file::keys::StatFileId;
    let mut fixture = MapFilesFallbackFixture::new();
    fixture.set_deleted_suffix();
    let identity = StatFileId::from_word(37, 9, None);
    fixture.map_files = MapFilesScript::Fail(libc::EPERM);
    fixture.mapped = Some((MapFilesFallbackFixture::scripted_held(identity), identity));
    let (outcome, examined, _, _) = fixture.run(&mut CaptureWorkBudget::default()).unwrap();
    let subject = format!("{} (deleted)", fixture.path.display());
    assert!(
        examined.iter().all(|object| object.key != fixture.key),
        "the unopenable object must stay unexamined, got {examined:?}"
    );
    let skip = outcome
        .skipped()
        .iter()
        .find(|skip| skip.subject == subject)
        .unwrap_or_else(|| panic!("a named gap must remain, got {:?}", outcome.skipped()));
    assert_eq!(
        skip.reason, REPLACED_PROVIDER_REASON,
        "the replaced gap keeps its exact wording"
    );
}

/// Scope twin: a memfd mapping (`/memfd:name (deleted)`) is
/// anonymous memory, never a replaced disk file — no `map_files`
/// attempt even when the route would serve, and the replaced gap
/// stays verbatim.
#[test]
fn map_files_deleted_ignores_memfd_mappings() {
    use scopekit_identity::file::keys::StatFileId;
    let mut fixture = MapFilesFallbackFixture::new();
    fixture.render_deleted_maps_with("/memfd:libfixture");
    let identity = StatFileId::from_word(37, 9, None);
    fixture.map_files = MapFilesScript::Serve(File::open(fixture.path.clone()).unwrap());
    fixture.mapped = Some((MapFilesFallbackFixture::scripted_held(identity), identity));
    let (outcome, examined, _, _) = fixture.run(&mut CaptureWorkBudget::default()).unwrap();
    assert!(
        examined.iter().all(|object| object.key != fixture.key),
        "the memfd mapping must stay unexamined, got {examined:?}"
    );
    let skip = outcome
        .skipped()
        .iter()
        .find(|skip| skip.subject == "/memfd:libfixture (deleted)")
        .unwrap_or_else(|| panic!("a named gap must remain, got {:?}", outcome.skipped()));
    assert_eq!(
        skip.reason, REPLACED_PROVIDER_REASON,
        "the memfd gap keeps the replaced wording"
    );
    assert!(
        fixture
            .log
            .borrow()
            .iter()
            .all(|line| !line.starts_with("map_files")),
        "the memfd mapping must not touch map_files, got {:?}",
        fixture.log.borrow()
    );
}

/// A chrooted daemon's root (rtkit-daemon: target root `/proc`, a
/// foreign mount namespace, so no host fallback) hides an existing
/// file as ENOENT: the VMA's `map_files` link opens the true file
/// and the object joins like the ESRCH shape.
#[test]
fn map_files_fallback_examines_object_on_foreign_root_enoent() {
    use scopekit_identity::file::keys::StatFileId;
    let mut fixture = MapFilesFallbackFixture::new();
    let identity = StatFileId::from_word(37, 9, None);
    fixture.root_failure = Some(MapFilesFallbackFixture::foreign_enoent());
    fixture.map_files = MapFilesScript::Serve(File::open(fixture.path.clone()).unwrap());
    fixture.mapped = Some((MapFilesFallbackFixture::scripted_held(identity), identity));
    let (outcome, examined, _, _) = fixture.run(&mut CaptureWorkBudget::default()).unwrap();
    let subject = fixture.path.display().to_string();
    assert!(
        examined.iter().any(|object| object.key == fixture.key),
        "the foreign-ENOENT object must be examined, got examined={examined:?} skipped={:?}",
        outcome.skipped()
    );
    assert!(
        outcome.skipped().iter().all(|skip| skip.subject != subject),
        "no gap may remain for the examined object, got {:?}",
        outcome.skipped()
    );
    assert!(
        fixture
            .log
            .borrow()
            .iter()
            .any(|line| line.starts_with("map_files 1000-2000")),
        "the fallback must open the group's VMA range, got {:?}",
        fixture.log.borrow()
    );
}
