
    /// The jailed-sibling pin bug: one process view maps the same provider
    /// file through an unreachable target root (a sandboxed browser child
    /// jailed in a dead helper's `/proc/<pid>/fdinfo`, a chrooted daemon in
    /// a foreign mount namespace) while a sibling view opens it normally.
    /// The scan examines the jailed mapping through the VMA's own
    /// `map_files` link; the pin must reopen that same file the same way.
    /// A pin that cannot open its root must never poison the proven
    /// sibling's key: the group attaches on the proven file, and the
    /// jailed view's module binds to the merged pin. (Without the pin-side
    /// route the jailed view's open failure rejects the whole raw-key
    /// group, and a warm multi-process browser's provider is never
    /// discovered at all.)
    #[test]
    #[ignore = "root: self-chrooting pin child in a fresh mount namespace"]
    fn privileged_jailed_view_pins_through_map_files_without_poisoning_its_group() {
        if std::env::var_os(PIN_JAIL_MODE_ENV).is_some() {
            pin_jail_child_main();
            return;
        }
        pin_jail_preflight().unwrap();
        let cell = "discovery::identity::tests::privileged_jailed_view_pins_through_map_files_without_poisoning_its_group";
        // Both jail modes map the same libc file: each child re-executed
        // this same test binary, so its pre-chroot mappings are this
        // process's files under host-absolute paths.
        let own = std::process::id();
        let (own_path, own_key) = maps_libc_line(own);
        let hosted = std::fs::File::open(&own_path).unwrap();
        let mapping = mapping_file_key(&hosted).unwrap();
        assert_eq!(
            (mapping.device_major, mapping.device_minor, mapping.inode),
            (own_key.device.major, own_key.device.minor, own_key.inode),
            "the maps key must be the hosted file's mountinfo key"
        );
        let own_view = ProcessView::open(ProcessViewId(0), own).unwrap();
        let own_module = pin_jail_module(&own_view, own_key, &own_path);
        // Mode one: an empty directory root in a fresh mount namespace
        // (the chrooted-daemon shape: opens fail ENOENT, the host-root
        // fallback is correctly refused, the mount table stays readable).
        let dir_owned = tempfile::tempdir().unwrap();
        let dir_jail = dir_owned.path().canonicalize().unwrap();
        let dir_subject = PinJailChild::spawn("dir", cell, dir_jail, dir_owned);
        let dir_pid = dir_subject.pid();
        assert_eq!(
            std::fs::read_link(format!("/proc/{dir_pid}/root")).unwrap(),
            dir_subject.dir.path().canonicalize().unwrap(),
            "the dir jail child must stay inside its empty root"
        );
        // Mode two: a dead helper's `/proc/<pid>/fdinfo` root (the exact
        // sandboxed-browser-child shape: opens fail ESRCH and the mount
        // table reads kernel-empty).
        let mut helper = std::process::Command::new("sleep")
            .arg("300")
            .spawn()
            .expect("spawn pin jail helper");
        let helper_pid = helper.id();
        let scratch = tempfile::tempdir().unwrap();
        let dangle_subject = PinJailChild::spawn(
            "dangle",
            cell,
            std::path::PathBuf::from(format!("/proc/{helper_pid}/fdinfo")),
            scratch,
        );
        let dangle_pid = dangle_subject.pid();
        // SAFETY: signal a known helper pid; the wait below reaps it.
        unsafe {
            libc::kill(helper_pid as libc::pid_t, libc::SIGKILL);
        }
        let _ = helper.wait();
        assert!(
            std::fs::read_link(format!("/proc/{dangle_pid}/root")).is_ok(),
            "the dangling jail child must stay alive on its dead root"
        );
        assert_eq!(
            std::fs::read_to_string(format!("/proc/{dangle_pid}/mountinfo")).unwrap(),
            "",
            "the dangling jail must read a kernel-empty mount table"
        );
        let mut pins = Vec::new();
        let mut skipped = Vec::new();
        let mut modules = Vec::new();
        for (id, pid, what) in [(1u32, dir_pid, "dir"), (2u32, dangle_pid, "dangle")] {
            let (child_path, child_key) = maps_libc_line(pid);
            assert_eq!(child_path, own_path, "both views must map one libc path");
            assert_eq!(child_key, own_key, "both views must map one libc file");
            let child_view = ProcessView::open(ProcessViewId(id), pid).unwrap();
            assert_ne!(
                child_view.mount_namespace(),
                own_view.mount_namespace(),
                "the pin jail child must live in a fresh mount namespace"
            );
            let child_module = pin_jail_module(&child_view, child_key, &child_path);
            let (child_pins, child_skipped) = pin_scanned_view_objects(
                &child_view,
                std::slice::from_ref(&child_module),
                &mut CaptureWorkBudget::default(),
            )
            .unwrap();
            pins.push(child_pins);
            skipped.extend(child_skipped);
            modules.push((child_module, what));
        }
        let (own_pins, own_skipped) = pin_scanned_view_objects(
            &own_view,
            std::slice::from_ref(&own_module),
            &mut CaptureWorkBudget::default(),
        )
        .unwrap();
        assert!(own_skipped.is_empty(), "{own_skipped:?}");
        skipped.extend(own_skipped);
        let (aggregate, aggregate_skipped) =
            PinnedObjects::aggregate_views([&own_pins, &pins[0], &pins[1]]);
        skipped.extend(aggregate_skipped);
        // The merge is order-independent: jailed views first must attach
        // the group exactly like the proven sibling first.
        let (reversed, reversed_skipped) =
            PinnedObjects::aggregate_views([&pins[0], &pins[1], &own_pins]);
        skipped.extend(reversed_skipped);
        assert!(
            !reversed.rejects(own_key),
            "arrival order must not matter: {skipped:?}"
        );
        assert!(
            reversed
                .id_for_scanned(&own_module, own_key, &own_path)
                .is_some()
                && reversed
                    .id_for_scanned(&modules[0].0, own_key, &own_path)
                    .is_some()
                && reversed
                    .id_for_scanned(&modules[1].0, own_key, &own_path)
                    .is_some(),
            "every view binds in reverse arrival order: {skipped:?}"
        );
        assert!(
            !aggregate.rejects(own_key),
            "the jailed views must not reject their proven group: {skipped:?}"
        );
        assert!(
            aggregate
                .id_for_scanned(&own_module, own_key, &own_path)
                .is_some(),
            "the proven sibling binds: {skipped:?}"
        );
        for (module, what) in &modules {
            assert!(
                aggregate
                    .id_for_scanned(module, module.key, &module.path)
                    .is_some(),
                "the {what} jailed view binds the merged pin: {skipped:?}"
            );
        }
        assert!(
            skipped
                .iter()
                .all(|skip| !skip.reason.contains("physical identity is ambiguous")),
            "no collision ambiguity for one proven file: {skipped:?}"
        );
    }

    #[test]
    fn pin_map_files_trigger_fires_only_for_unreachable_or_foreign_roots() {
        let failure = |errno: Option<i32>, foreign: bool| MappedOpenError {
            reason: "opening object within retained target root: probe".into(),
            foreign_target_root: foreign.then(|| "/proc/1/fdinfo".into()),
            errno,
        };
        // Healthy: an unreachable root retries, and so does a file the
        // retained root cannot see under a foreign root.
        assert!(pin_map_files_fallback_triggered(&failure(
            Some(libc::ESRCH),
            true
        )));
        assert!(pin_map_files_fallback_triggered(&failure(
            Some(libc::ENOENT),
            true
        )));
        // An unreachable root retries whatever the root comparison
        // says: ESRCH under a live generation pin is a jail, not an
        // exit, even when the roots compare equal.
        assert!(pin_map_files_fallback_triggered(&failure(
            Some(libc::ESRCH),
            false
        )));
        // A genuinely missing file under the observer's own root never
        // retries, and neither does any other errno or a refusal that
        // carries no errno at all.
        assert!(!pin_map_files_fallback_triggered(&failure(
            Some(libc::ENOENT),
            false
        )));
        assert!(!pin_map_files_fallback_triggered(&failure(
            Some(libc::EACCES),
            true
        )));
        assert!(!pin_map_files_fallback_triggered(&failure(None, true)));
        assert!(!pin_map_files_fallback_triggered(&failure(None, false)));
    }

    #[test]
    fn pin_fallback_ranges_match_key_and_path_bytes_exactly() {
        use p11scope_manifest::maps::MapEntry;
        let key = ObjectKey {
            device: Device { major: 8, minor: 1 },
            inode: INODE,
        };
        let module = test_fixture::module(key);
        let raw = RawObjectInstance::scanned(&module, key, &module.path).unwrap();
        let entry = |start: u64, end: u64, key: ObjectKey, path: Option<&str>| MapEntry {
            start,
            end,
            file_offset: 0,
            permissions: *b"r--p",
            device: key.device,
            inode: key.inode,
            raw_path: path.map(|path| path.as_bytes().to_vec()),
        };
        let same = entry(0x1000, 0x2000, key, Some(&module.path));
        let other_key = entry(
            0x2000,
            0x3000,
            ObjectKey {
                device: key.device,
                inode: key.inode + 1,
            },
            Some(&module.path),
        );
        let other_path = entry(0x3000, 0x4000, key, Some("/lib/other.so"));
        let deleted = entry(
            0x4000,
            0x5000,
            key,
            Some(&format!("{} (deleted)", module.path)),
        );
        let anonymous = entry(0x5000, 0x6000, key, None);
        let entries = [same, other_key, other_path, deleted, anonymous];
        let ranges = pin_fallback_ranges(&entries, &raw);
        assert_eq!(
            ranges.len(),
            1,
            "only the same-key same-path range opens: {ranges:?}"
        );
        assert_eq!((ranges[0].start, ranges[0].end), (0x1000, 0x2000));
        assert!(
            pin_fallback_ranges(&entries[1..], &raw).is_empty(),
            "no match without the same-key same-path range"
        );
    }

    /// One fresh-maps VMA range for the pin-proof tests: `key` selects
    /// the same-key group, `path` the exact-path open choice, and
    /// `permissions` the caller rule (`r-xp` on a `.so` path is a
    /// caller range).
    fn pin_proof_entry(
        start: u64,
        key: ObjectKey,
        path: Option<&str>,
        permissions: &[u8; 4],
    ) -> MapEntry {
        MapEntry {
            start,
            end: start + 0x1000,
            file_offset: 0,
            permissions: *permissions,
            device: key.device,
            inode: key.inode,
            raw_path: path.map(|path| path.as_bytes().to_vec()),
        }
    }

    /// A proven different file beside `held`: another device, another inode.
    fn pin_stranger(held: FileIdentity) -> FileIdentity {
        FileIdentity {
            dev: held.dev + 0x100,
            ino: held.ino + 1,
        }
    }

    /// The scanned raw instance and held identity for the pin-proof
    /// tests: the fixture provider path under an 8:1 key.
    fn pin_proof_setup() -> (ObjectKey, String, RawObjectInstance, FileIdentity) {
        let key = ObjectKey {
            device: Device { major: 8, minor: 1 },
            inode: INODE,
        };
        let module = module(key);
        let raw = RawObjectInstance::scanned(&module, key, &module.path).unwrap();
        let held = FileIdentity {
            dev: 0x801,
            ino: INODE,
        };
        (key, module.path, raw, held)
    }

    /// The fallback's proof-set selector under test: the complete
    /// fresh same-key group the pin proof must prove (the exact-path
    /// selection only chooses the range to open).
    fn proof_selection<'a>(entries: &'a [MapEntry], raw: &RawObjectInstance) -> Vec<&'a MapEntry> {
        pin_proof_ranges(entries, raw)
    }

    /// One scripted fresh `map_files` read for a proof range.
    #[derive(Clone, Copy)]
    enum ScriptedRead {
        /// The range serves this `vm_file` identity.
        Identity(FileIdentity),
        /// The read fails `EACCES`: a capability refusal skips best-effort.
        AccessDenied,
        /// The read fails generically: a range unmapped since skips too.
        Unmapped,
    }

    /// Script every selected range's fresh `map_files` identity. Every
    /// selected start needs a script; a missing one fails loud so a
    /// proof range can never pass by default.
    fn pin_scripted_proof<'a>(
        selected: &[&'a MapEntry],
        reads: &std::collections::BTreeMap<u64, ScriptedRead>,
    ) -> Vec<(&'a MapEntry, std::io::Result<FileIdentity>)> {
        selected
            .iter()
            .map(|entry| {
                let read = reads.get(&entry.start).unwrap_or_else(|| {
                    panic!(
                        "no scripted identity for range {:x}-{:x}",
                        entry.start, entry.end
                    )
                });
                let served = match read {
                    ScriptedRead::Identity(identity) => Ok(*identity),
                    ScriptedRead::AccessDenied => {
                        Err(std::io::Error::from_raw_os_error(libc::EACCES))
                    }
                    ScriptedRead::Unmapped => Err(std::io::Error::new(
                        std::io::ErrorKind::NotFound,
                        "scripted unmapped range",
                    )),
                };
                (*entry, served)
            })
            .collect()
    }

    #[test]
    fn pin_single_executable_overlay_range_needs_witness() {
        let (key, path, raw, held) = pin_proof_setup();
        let held_file = MappedFile {
            identity: held,
            fs_magic: Some(scopekit_identity::file::allowlist::OVERLAYFS_SUPER_MAGIC),
        };
        let entries = [pin_proof_entry(0x1000, key, Some(&path), b"r-xp")];
        let selected = proof_selection(&entries, &raw);
        assert_eq!(selected.len(), 1, "the opened range is the proof set");
        let proof = pin_scripted_proof(
            &selected,
            &std::collections::BTreeMap::from([(0x1000, ScriptedRead::Identity(held))]),
        );
        let outcome = pin_proof_outcome(&held_file, &proof, 0, &raw);
        assert!(
            matches!(&outcome, Err(PinMapFilesRefusal::Unproven(reason)) if reason.contains("needs the original-file witness")),
            "a lone equal overlay caller stays unproven like the scan guard: {outcome:?}"
        );
    }

    #[test]
    fn pin_single_executable_unknown_filesystem_needs_witness() {
        let (key, path, raw, held) = pin_proof_setup();
        // No `statfs` magic: an unproven filesystem fails closed like overlayfs.
        let held_file = MappedFile {
            identity: held,
            fs_magic: None,
        };
        let entries = [pin_proof_entry(0x1000, key, Some(&path), b"r-xp")];
        let selected = proof_selection(&entries, &raw);
        assert_eq!(selected.len(), 1, "the opened range is the proof set");
        let proof = pin_scripted_proof(
            &selected,
            &std::collections::BTreeMap::from([(0x1000, ScriptedRead::Identity(held))]),
        );
        let outcome = pin_proof_outcome(&held_file, &proof, 0, &raw);
        assert!(
            matches!(&outcome, Err(PinMapFilesRefusal::Unproven(reason)) if reason.contains("needs the original-file witness")),
            "a lone equal caller on an unproven filesystem stays unproven: {outcome:?}"
        );
    }

    #[test]
    fn pin_first_executable_overlay_range_needs_witness() {
        let (key, path, raw, held) = pin_proof_setup();
        let held_file = MappedFile {
            identity: held,
            fs_magic: Some(scopekit_identity::file::allowlist::OVERLAYFS_SUPER_MAGIC),
        };
        let entries = [
            pin_proof_entry(0x1000, key, Some(&path), b"r-xp"),
            pin_proof_entry(0x2000, key, Some(&path), b"r--p"),
        ];
        let selected = proof_selection(&entries, &raw);
        assert_eq!(selected.len(), 2, "both same-path ranges prove");
        let proof = pin_scripted_proof(
            &selected,
            &std::collections::BTreeMap::from([
                (0x1000, ScriptedRead::Identity(held)),
                (0x2000, ScriptedRead::Identity(held)),
            ]),
        );
        let outcome = pin_proof_outcome(&held_file, &proof, 0, &raw);
        assert!(
            matches!(&outcome, Err(PinMapFilesRefusal::Unproven(reason)) if reason.contains("needs the original-file witness") && reason.contains("1000-2000")),
            "the first range meets the same witness rule as a later one: {outcome:?}"
        );
    }

    #[test]
    fn pin_first_executable_unknown_filesystem_needs_witness() {
        let (key, path, raw, held) = pin_proof_setup();
        let held_file = MappedFile {
            identity: held,
            fs_magic: None,
        };
        let entries = [
            pin_proof_entry(0x1000, key, Some(&path), b"r-xp"),
            pin_proof_entry(0x2000, key, Some(&path), b"r--p"),
        ];
        let selected = proof_selection(&entries, &raw);
        assert_eq!(selected.len(), 2, "both same-path ranges prove");
        let proof = pin_scripted_proof(
            &selected,
            &std::collections::BTreeMap::from([
                (0x1000, ScriptedRead::Identity(held)),
                (0x2000, ScriptedRead::Identity(held)),
            ]),
        );
        let outcome = pin_proof_outcome(&held_file, &proof, 0, &raw);
        assert!(
            matches!(&outcome, Err(PinMapFilesRefusal::Unproven(reason)) if reason.contains("needs the original-file witness") && reason.contains("1000-2000")),
            "the first range on an unproven filesystem stays unproven: {outcome:?}"
        );
    }

    #[test]
    fn pin_later_executable_overlay_range_needs_witness() {
        // Control: a witness-requiring caller at a later position was
        // already refused; the fix must keep refusing it.
        let (key, path, raw, held) = pin_proof_setup();
        let held_file = MappedFile {
            identity: held,
            fs_magic: Some(scopekit_identity::file::allowlist::OVERLAYFS_SUPER_MAGIC),
        };
        let entries = [
            pin_proof_entry(0x1000, key, Some(&path), b"r--p"),
            pin_proof_entry(0x2000, key, Some(&path), b"r-xp"),
        ];
        let selected = proof_selection(&entries, &raw);
        assert_eq!(selected.len(), 2, "both same-path ranges prove");
        let proof = pin_scripted_proof(
            &selected,
            &std::collections::BTreeMap::from([
                (0x1000, ScriptedRead::Identity(held)),
                (0x2000, ScriptedRead::Identity(held)),
            ]),
        );
        let outcome = pin_proof_outcome(&held_file, &proof, 0, &raw);
        assert!(
            matches!(&outcome, Err(PinMapFilesRefusal::Unproven(reason)) if reason.contains("needs the original-file witness") && reason.contains("2000-3000")),
            "a later equal overlay caller stays unproven: {outcome:?}"
        );
    }

    #[test]
    fn pin_non_overlay_equal_group_proves() {
        // Control: equality still proves off overlayfs, first range included.
        let (key, path, raw, held) = pin_proof_setup();
        let held_file = MappedFile {
            identity: held,
            fs_magic: Some(0xef53),
        };
        let entries = [
            pin_proof_entry(0x1000, key, Some(&path), b"r-xp"),
            pin_proof_entry(0x2000, key, Some(&path), b"r--p"),
        ];
        let selected = proof_selection(&entries, &raw);
        assert_eq!(selected.len(), 2, "both same-path ranges prove");
        let proof = pin_scripted_proof(
            &selected,
            &std::collections::BTreeMap::from([
                (0x1000, ScriptedRead::Identity(held)),
                (0x2000, ScriptedRead::Identity(held)),
            ]),
        );
        let outcome = pin_proof_outcome(&held_file, &proof, 0, &raw);
        assert_eq!(outcome, Ok(()), "an equal group off overlayfs proves");
    }

    #[test]
    fn pin_different_path_stranger_refuses() {
        // A same-key range at another pathname with a different physical
        // identity refuses the pin, like the scan-side guard refuses it.
        let (key, path, raw, held) = pin_proof_setup();
        let held_file = MappedFile {
            identity: held,
            fs_magic: Some(0xef53),
        };
        let entries = [
            pin_proof_entry(0x1000, key, Some(&path), b"r-xp"),
            pin_proof_entry(0x2000, key, Some("/lib/other.so"), b"r-xp"),
        ];
        let selected = proof_selection(&entries, &raw);
        assert_eq!(selected.len(), 2, "both same-key ranges prove");
        let opened = selected
            .iter()
            .position(|entry| entry.start == 0x1000)
            .unwrap();
        let proof = pin_scripted_proof(
            &selected,
            &std::collections::BTreeMap::from([
                (0x1000, ScriptedRead::Identity(held)),
                (0x2000, ScriptedRead::Identity(pin_stranger(held))),
            ]),
        );
        let outcome = pin_proof_outcome(&held_file, &proof, opened, &raw);
        assert!(
            matches!(&outcome, Err(PinMapFilesRefusal::Refused(reason)) if reason.contains("names more than one file")),
            "a different-path stranger refuses the whole key: {outcome:?}"
        );
    }

    #[test]
    fn pin_earlier_different_path_stranger_refuses() {
        // The contradictory range may sort before the opened one in maps
        // order; the proof still inspects it.
        let (key, path, raw, held) = pin_proof_setup();
        let held_file = MappedFile {
            identity: held,
            fs_magic: Some(0xef53),
        };
        let entries = [
            pin_proof_entry(0x1000, key, Some("/lib/other.so"), b"r-xp"),
            pin_proof_entry(0x2000, key, Some(&path), b"r-xp"),
        ];
        let selected = proof_selection(&entries, &raw);
        assert_eq!(selected.len(), 2, "both same-key ranges prove");
        let opened = selected
            .iter()
            .position(|entry| entry.start == 0x2000)
            .unwrap();
        let proof = pin_scripted_proof(
            &selected,
            &std::collections::BTreeMap::from([
                (0x1000, ScriptedRead::Identity(pin_stranger(held))),
                (0x2000, ScriptedRead::Identity(held)),
            ]),
        );
        let outcome = pin_proof_outcome(&held_file, &proof, opened, &raw);
        assert!(
            matches!(&outcome, Err(PinMapFilesRefusal::Refused(reason)) if reason.contains("names more than one file")),
            "an earlier different-path stranger refuses the whole key: {outcome:?}"
        );
    }

    #[test]
    fn pin_different_path_witness_requiring_caller_needs_witness() {
        // A same-key caller at another pathname whose equality needs the
        // original-file witness stays unproven; the opened data range
        // alone cannot prove it.
        let (key, path, raw, held) = pin_proof_setup();
        let held_file = MappedFile {
            identity: held,
            fs_magic: Some(scopekit_identity::file::allowlist::OVERLAYFS_SUPER_MAGIC),
        };
        let entries = [
            pin_proof_entry(0x1000, key, Some(&path), b"r--p"),
            pin_proof_entry(0x2000, key, Some("/lib/other.so"), b"r-xp"),
        ];
        let selected = proof_selection(&entries, &raw);
        assert_eq!(selected.len(), 2, "both same-key ranges prove");
        let opened = selected
            .iter()
            .position(|entry| entry.start == 0x1000)
            .unwrap();
        let proof = pin_scripted_proof(
            &selected,
            &std::collections::BTreeMap::from([
                (0x1000, ScriptedRead::Identity(held)),
                (0x2000, ScriptedRead::Identity(held)),
            ]),
        );
        let outcome = pin_proof_outcome(&held_file, &proof, opened, &raw);
        assert!(
            matches!(&outcome, Err(PinMapFilesRefusal::Unproven(reason)) if reason.contains("needs the original-file witness") && reason.contains("2000-3000")),
            "a different-path overlay caller stays unproven: {outcome:?}"
        );
    }

    #[test]
    fn pin_same_path_stranger_refuses() {
        // Control: a same-path stranger was already refused; the fix
        // must keep refusing it with the same wording.
        let (key, path, raw, held) = pin_proof_setup();
        let held_file = MappedFile {
            identity: held,
            fs_magic: Some(0xef53),
        };
        let entries = [
            pin_proof_entry(0x1000, key, Some(&path), b"r-xp"),
            pin_proof_entry(0x2000, key, Some(&path), b"r-xp"),
        ];
        let selected = proof_selection(&entries, &raw);
        assert_eq!(selected.len(), 2, "both same-path ranges prove");
        let proof = pin_scripted_proof(
            &selected,
            &std::collections::BTreeMap::from([
                (0x1000, ScriptedRead::Identity(held)),
                (0x2000, ScriptedRead::Identity(pin_stranger(held))),
            ]),
        );
        let outcome = pin_proof_outcome(&held_file, &proof, 0, &raw);
        assert!(
            matches!(&outcome, Err(PinMapFilesRefusal::Refused(reason)) if reason.contains("names more than one file")),
            "a same-path stranger refuses the whole key: {outcome:?}"
        );
    }

    #[test]
    fn pin_healthy_same_file_alias_proves() {
        // Control: two pathnames over one file still prove together.
        let (key, path, raw, held) = pin_proof_setup();
        let held_file = MappedFile {
            identity: held,
            fs_magic: Some(0xef53),
        };
        let entries = [
            pin_proof_entry(0x1000, key, Some(&path), b"r-xp"),
            pin_proof_entry(0x2000, key, Some("/lib/other.so"), b"r-xp"),
        ];
        let selected = proof_selection(&entries, &raw);
        let opened = selected
            .iter()
            .position(|entry| entry.start == 0x1000)
            .unwrap();
        let proof = pin_scripted_proof(
            &selected,
            &std::collections::BTreeMap::from([
                (0x1000, ScriptedRead::Identity(held)),
                (0x2000, ScriptedRead::Identity(held)),
            ]),
        );
        let outcome = pin_proof_outcome(&held_file, &proof, opened, &raw);
        assert_eq!(outcome, Ok(()), "one file under two pathnames proves");
    }

    #[test]
    fn pin_opened_stranger_refuses_without_proven_file() {
        // The first held-versus-range inequality refusal: when the
        // opened range itself is another file, the pin refuses with its
        // own wording instead of proving anything.
        let (key, path, raw, held) = pin_proof_setup();
        let held_file = MappedFile {
            identity: held,
            fs_magic: Some(0xef53),
        };
        let entries = [
            pin_proof_entry(0x1000, key, Some(&path), b"r-xp"),
            pin_proof_entry(0x2000, key, Some(&path), b"r--p"),
        ];
        let selected = proof_selection(&entries, &raw);
        assert_eq!(selected.len(), 2, "both same-path ranges prove");
        let proof = pin_scripted_proof(
            &selected,
            &std::collections::BTreeMap::from([
                (0x1000, ScriptedRead::Identity(pin_stranger(held))),
                (0x2000, ScriptedRead::Identity(held)),
            ]),
        );
        let outcome = pin_proof_outcome(&held_file, &proof, 0, &raw);
        assert!(
            matches!(&outcome, Err(PinMapFilesRefusal::Refused(reason)) if reason.contains("was refused without a proven file")),
            "an opened stranger refuses without a proven file: {outcome:?}"
        );
    }

    #[test]
    fn pin_proof_ranges_cover_every_same_key_range() {
        // The proof set is every fresh range under the maps key,
        // whatever pathname spelling it carries — the scan's candidate
        // group for this key. Only another key stays out.
        let (key, path, raw, _) = pin_proof_setup();
        let other_key = ObjectKey {
            device: key.device,
            inode: key.inode + 1,
        };
        let entries = [
            pin_proof_entry(0x1000, key, Some(&path), b"r-xp"),
            pin_proof_entry(0x2000, key, Some("/lib/other.so"), b"r-xp"),
            pin_proof_entry(0x3000, key, Some(&format!("{path} (deleted)")), b"r--p"),
            pin_proof_entry(0x4000, other_key, Some(&path), b"r-xp"),
            pin_proof_entry(0x5000, key, None, b"r--p"),
        ];
        let selected = proof_selection(&entries, &raw);
        let starts: Vec<u64> = selected.iter().map(|entry| entry.start).collect();
        assert_eq!(
            starts,
            vec![0x1000, 0x2000, 0x3000, 0x5000],
            "the proof set is every same-key range: {selected:?}"
        );
    }

    #[test]
    fn pin_unreadable_later_range_keeps_best_effort_proof() {
        // Control: an unreadable later range — a refused capability or
        // a range unmapped since — still skips best-effort, exactly as
        // the scan-side guard skips it.
        let (key, path, raw, held) = pin_proof_setup();
        let held_file = MappedFile {
            identity: held,
            fs_magic: Some(0xef53),
        };
        let entries = [
            pin_proof_entry(0x1000, key, Some(&path), b"r-xp"),
            pin_proof_entry(0x2000, key, Some(&path), b"r-xp"),
            pin_proof_entry(0x3000, key, Some(&path), b"r--p"),
        ];
        let selected = proof_selection(&entries, &raw);
        assert_eq!(selected.len(), 3, "all same-path ranges prove");
        let proof = pin_scripted_proof(
            &selected,
            &std::collections::BTreeMap::from([
                (0x1000, ScriptedRead::Identity(held)),
                (0x2000, ScriptedRead::AccessDenied),
                (0x3000, ScriptedRead::Unmapped),
            ]),
        );
        let outcome = pin_proof_outcome(&held_file, &proof, 0, &raw);
        assert_eq!(outcome, Ok(()), "unreadable later ranges skip best-effort");
    }

    #[test]
    fn pin_unreadable_opened_range_refuses() {
        // Failure twin of the best-effort control above: failure to
        // prove the very file opened must refuse — only later ranges
        // skip. Every open-family errno refuses the same way.
        let (key, path, raw, held) = pin_proof_setup();
        let held_file = MappedFile {
            identity: held,
            fs_magic: Some(0xef53),
        };
        let entries = [
            pin_proof_entry(0x1000, key, Some(&path), b"r--p"),
            pin_proof_entry(0x2000, key, Some(&path), b"r--p"),
        ];
        // Healthy control: the same shape with a readable opened
        // range proves, so the refusals below turn on the read error.
        let healthy: Vec<(&MapEntry, std::io::Result<FileIdentity>)> =
            vec![(&entries[0], Ok(held)), (&entries[1], Ok(held))];
        assert_eq!(
            pin_proof_outcome(&held_file, &healthy, 0, &raw),
            Ok(()),
            "a readable equal opened range proves"
        );
        for errno in [libc::EACCES, libc::EPERM, libc::ENOENT] {
            let proof: Vec<(&MapEntry, std::io::Result<FileIdentity>)> = vec![
                (&entries[0], Err(std::io::Error::from_raw_os_error(errno))),
                (&entries[1], Ok(held)),
            ];
            let outcome = pin_proof_outcome(&held_file, &proof, 0, &raw);
            assert!(
                matches!(&outcome, Err(PinMapFilesRefusal::Unproven(reason)) if reason.contains("VMA identity unreadable")),
                "an unreadable opened range (errno {errno}) refuses unproven: {outcome:?}"
            );
        }
    }

    /// The scan-produced deleted raw instance for `key`: the scanner
    /// publishes the kernel's ` (deleted)` marker in
    /// `ScannedModule.path`, and normalization keeps it verbatim.
    fn pin_deleted_raw(key: ObjectKey) -> (String, RawObjectInstance) {
        let scanned = module(key);
        let deleted = format!("{} (deleted)", scanned.path);
        let raw = RawObjectInstance::scanned(&scanned, key, &deleted).unwrap();
        assert_eq!(
            raw.path, deleted,
            "the scanner's deleted marker survives normalization"
        );
        (deleted, raw)
    }

    #[test]
    fn pin_deleted_scanned_path_selects_no_fallback_range() {
        // A replaced file's still-mapped copy must never be opened by
        // the pin fallback: byte equality between the scan-produced
        // deleted path and its deleted maps entry is not a selection.
        let (key, path, raw, _) = pin_proof_setup();
        let (deleted, raw_deleted) = pin_deleted_raw(key);
        let entries = [
            pin_proof_entry(0x1000, key, Some(&deleted), b"r-xp"),
            pin_proof_entry(0x2000, key, Some(&path), b"r-xp"),
        ];
        assert!(
            pin_fallback_ranges(&entries, &raw_deleted).is_empty(),
            "a deleted scanned path opens no fallback range"
        );
        // Healthy twin: the ordinary path still selects exactly its
        // own range (and never the deleted rendering).
        let ranges = pin_fallback_ranges(&entries, &raw);
        assert_eq!(ranges.len(), 1, "the ordinary path still selects");
        assert_eq!(ranges[0].start, 0x2000);
    }

    #[test]
    fn pin_deleted_scanned_path_refuses_in_proof() {
        // Even with a like-for-like equal identity, a deleted raw
        // path refuses with the replaced-file gap instead of proving.
        let (key, path, raw, held) = pin_proof_setup();
        let (deleted, raw_deleted) = pin_deleted_raw(key);
        let held_file = MappedFile {
            identity: held,
            fs_magic: Some(0xef53),
        };
        let entries = [pin_proof_entry(0x1000, key, Some(&deleted), b"r--p")];
        let proof: Vec<(&MapEntry, std::io::Result<FileIdentity>)> = vec![(&entries[0], Ok(held))];
        let outcome = pin_proof_outcome(&held_file, &proof, 0, &raw_deleted);
        assert!(
            matches!(&outcome, Err(PinMapFilesRefusal::Refused(reason)) if reason.contains("replaced on disk while running")),
            "a deleted scanned path refuses with the replaced-file gap: {outcome:?}"
        );
        // Healthy twin: the identical shape under the ordinary path
        // proves.
        let live = [pin_proof_entry(0x1000, key, Some(&path), b"r--p")];
        let proof: Vec<(&MapEntry, std::io::Result<FileIdentity>)> = vec![(&live[0], Ok(held))];
        assert_eq!(
            pin_proof_outcome(&held_file, &proof, 0, &raw),
            Ok(()),
            "the ordinary-path twin still proves"
        );
    }

    #[test]
    fn pin_deleted_sibling_range_refuses() {
        // A same-key sibling that now renders deleted stays in the
        // proof set and refuses the pin on its own evidence, even
        // when the opened range itself is ordinary and equal.
        let (key, path, raw, held) = pin_proof_setup();
        let (deleted, _) = pin_deleted_raw(key);
        let held_file = MappedFile {
            identity: held,
            fs_magic: Some(0xef53),
        };
        let entries = [
            pin_proof_entry(0x1000, key, Some(&path), b"r--p"),
            pin_proof_entry(0x2000, key, Some(&deleted), b"r--p"),
        ];
        let selected = proof_selection(&entries, &raw);
        assert_eq!(
            selected.len(),
            2,
            "every same-key sibling stays in the proof set"
        );
        let proof: Vec<(&MapEntry, std::io::Result<FileIdentity>)> =
            vec![(&entries[0], Ok(held)), (&entries[1], Ok(held))];
        let outcome = pin_proof_outcome(&held_file, &proof, 0, &raw);
        assert!(
            matches!(&outcome, Err(PinMapFilesRefusal::Refused(reason)) if reason.contains("replaced on disk while running")),
            "a deleted sibling refuses with the replaced-file gap: {outcome:?}"
        );
    }
