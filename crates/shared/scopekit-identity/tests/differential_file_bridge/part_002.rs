
#[test]
fn trigger_matrix_matches_both_copies() {
    let mut rows = 0;
    for words in corpus_lines() {
        if words[0] != "trigger" {
            continue;
        }
        rows += 1;
        let errno = parse_errno(&words[1]);
        let foreign = parse_bool(&words[2]);
        let expected = parse_bool(&words[3]);
        let provenance = words[4..].join(" ");
        let failure = oracle::MappedOpenError {
            foreign_target_root: foreign.then(|| "/foreign".to_string()),
            errno,
        };
        // The two in-tree copies are token identical; both agree here.
        assert_eq!(
            oracle::map_files_fallback_triggered(&failure),
            oracle::pin_map_files_fallback_triggered(&failure),
            "{provenance}: the two copies"
        );
        assert_eq!(
            map_files_fallback_triggered(errno, foreign),
            oracle::map_files_fallback_triggered(&failure),
            "{provenance}: crate vs oracle"
        );
        assert_eq!(
            map_files_fallback_triggered(errno, foreign),
            expected,
            "{provenance}"
        );
    }
    assert!(rows > 0);
}

#[test]
fn name_rendering_matches_format_and_oracle() {
    for (start, end) in [
        (0, 0),
        (0, 1),
        (1, 0),
        (0x1000, 0x2000),
        (0x7f00_0000_0000, 0x7f00_0000_1000),
        (0xabcdef01, 0x12345678),
        (u64::MAX, u64::MAX),
        (u64::MAX, 0),
    ] {
        let mut got = [0u8; MAP_FILES_NAME_LEN];
        let mut want = [0u8; MAP_FILES_NAME_LEN];
        let got_len = write_map_files_name(start, end, &mut got);
        let want_len = oracle::write_map_files_name(start, end, &mut want);
        assert_eq!(
            (got_len, &got[..]),
            (want_len, &want[..]),
            "{start:x}-{end:x}"
        );
        let text = format!("{start:x}-{end:x}");
        assert_eq!(&got[..got_len], text.as_bytes());
        assert_eq!(got[got_len], 0);
    }
}

#[test]
fn entry_identity_reads_any_path_like_metadata() {
    let (path, file) = bridge_tempfile("entry-ident");
    let path_text = path.to_str().unwrap().to_string();
    let got = map_files_entry_identity(&path_text).unwrap();
    let want = oracle::map_files_entry_identity(&path_text).unwrap();
    assert_eq!((got.dev.word(), got.ino), (want.dev, want.ino));
    let md = file.metadata().unwrap();
    use std::os::unix::fs::MetadataExt as _;
    assert_eq!((got.dev.word(), got.ino), (md.dev(), md.ino()));
    // The entry-file twin adds the same magic both sides read.
    let got_file = map_files_entry_file(&path_text).unwrap();
    let want_file = oracle::map_files_entry_file(&path_text).unwrap();
    assert_eq!(got_file.identity, got);
    assert_eq!(got_file.fs_magic, want_file.fs_magic);
    assert!(got_file.fs_magic.is_some());
    std::fs::remove_file(&path).ok();
}

#[test]
fn held_dir_opens_and_names_its_process() {
    let dir = MapFilesDir::open(std::process::id()).expect("self map_files must open");
    let oracle_dir =
        oracle::MapFilesDir::open(std::process::id()).expect("oracle self map_files must open");
    let meta = dir.directory_metadata().unwrap();
    let oracle_meta = oracle_dir.directory_metadata().unwrap();
    use std::os::unix::fs::MetadataExt as _;
    assert_eq!(
        (meta.dev(), meta.ino()),
        (oracle_meta.dev(), oracle_meta.ino())
    );
    // A bogus pid never opens.
    assert!(MapFilesDir::open(u32::MAX).is_err());
    assert!(oracle::MapFilesDir::open(u32::MAX).is_err());
}

#[test]
fn self_mapping_proves_or_refuses_with_the_oracle_message() {
    let (path, file) = bridge_tempfile("self-map");
    let mut notes = 0;
    let got = self_mapped_file(&file, &mut || notes += 1);
    let want = oracle::self_mapped_file(&file);
    // The identity-only twin agrees with its own parent on both sides.
    let mut twin_notes = 0;
    assert_eq!(
        self_mapped_identity(&file, &mut || twin_notes += 1).map(|id| (id.dev.word(), id.ino)),
        oracle::self_mapped_identity(&file).map(|id| (id.dev, id.ino))
    );
    match (got, want) {
        (Ok(got), Ok(want)) => {
            assert_eq!(
                (got.identity.dev.word(), got.identity.ino),
                (want.identity.dev, want.identity.ino)
            );
            assert_eq!(got.fs_magic, want.fs_magic);
            assert_eq!(notes, 0, "a proof notes no capability");
        }
        (Err(got), Err(want)) => {
            assert_eq!(got, want, "refusal messages must match exactly");
            assert!(
                got.starts_with("map_files of the held object: "),
                "the mmap must have succeeded, the stat refused: {got:?}"
            );
            assert_eq!(notes, 1, "a denied stat notes the capability once");
        }
        (got, want) => panic!("crate and oracle diverged: {got:?} vs {want:?}"),
    }
    // No lingering mapping whatever the outcome: the temp path is
    // mapped only by the probe, so its absence afterwards proves the
    // guard unmapped. Match the full path: parallel tests map
    // same-named files in their own dirs.
    let maps = std::fs::read_to_string("/proc/self/maps").unwrap();
    let path_text = path.to_str().unwrap().to_string();
    assert!(
        !maps.lines().any(|line| line.contains(&path_text)),
        "the probe mapping must not linger"
    );
    // An empty file cannot be mapped, on both sides with one message.
    let empty_path = path.with_extension("empty");
    std::fs::write(&empty_path, b"").unwrap();
    let empty = std::fs::File::open(&empty_path).unwrap();
    assert_eq!(
        self_mapped_file(&empty, &mut || notes += 1),
        Err("an empty file cannot be mapped".to_string())
    );
    assert_eq!(
        oracle::self_mapped_file(&empty),
        Err("an empty file cannot be mapped".to_string())
    );
    std::fs::remove_file(&path).ok();
    std::fs::remove_file(&empty_path).ok();
}

#[test]
fn same_scanned_file_names_the_stranger() {
    let scanned = StatFileId::from_word(37, 9);
    let oracle_scanned = oracle::FileIdentity { dev: 37, ino: 9 };
    // Equal joins.
    assert_eq!(check_same_scanned_file(scanned, Ok(scanned)), Ok(()));
    // An unreadable pin side keeps the key check as the proof.
    assert_eq!(
        check_same_scanned_file(scanned, Err("gone".to_string())),
        Ok(())
    );
    // A readable stranger refuses with the exact message, both sides.
    let stranger = StatFileId::from_word(47, 9);
    let oracle_stranger = oracle::FileIdentity { dev: 47, ino: 9 };
    let got = check_same_scanned_file(scanned, Ok(stranger)).unwrap_err();
    let want = oracle::check_same_scanned_file(oracle_scanned, Ok(oracle_stranger)).unwrap_err();
    assert_eq!(got, want);
    assert!(
        got.starts_with("identity_mismatch: the pinned file (st_dev 47 st_ino 9)"),
        "{got:?}"
    );
}

#[test]
fn deleted_markers_match_oracle_on_suffix_edges() {
    for path in [
        "/lib/x.so (deleted)",
        "/lib/x.so",
        "/lib/x.so (deleted) ",
        "(deleted)",
        "",
    ] {
        assert_eq!(
            path_is_deleted_marker(path),
            oracle::path_is_deleted_marker(path),
            "{path:?}"
        );
    }
    for raw in [
        Some(b"/lib/x.so (deleted)".as_slice()),
        Some(b"/lib/x.so".as_slice()),
        Some(b"".as_slice()),
        None,
    ] {
        let entry = oracle::MapEntry {
            start: 0,
            end: 0,
            raw_path: raw.map(|bytes| bytes.to_vec()),
            caller: false,
        };
        assert_eq!(
            range_path_is_deleted_marker(raw),
            oracle::entry_is_deleted_marker(&entry)
        );
    }
}

#[test]
fn pin_proof_outcome_matches_oracle_case_by_case() {
    let held = MappedFile {
        identity: StatFileId::from_word(37, 9),
        fs_magic: Some(0xef53),
    };
    let oracle_held = oracle::MappedFile {
        identity: oracle::FileIdentity { dev: 37, ino: 9 },
        fs_magic: Some(0xef53),
    };
    let key = MapsFileKey::from_row(8, 1, 42);
    let oracle_key = oracle::ObjectKey {
        device: oracle::Device { major: 8, minor: 1 },
        inode: 42,
    };
    let raw = PinRaw {
        path_deleted: false,
        key,
    };
    let oracle_raw = oracle::RawObjectInstance {
        path: "/lib/x.so".to_string(),
        key: oracle_key,
    };
    let ok =
        |dev: u64, ino: u64| -> std::io::Result<StatFileId> { Ok(StatFileId::from_word(dev, ino)) };
    let oracle_ok = |dev: u64, ino: u64| -> std::io::Result<oracle::FileIdentity> {
        Ok(oracle::FileIdentity { dev, ino })
    };
    let entry = |start: u64, end: u64| oracle::MapEntry {
        start,
        end,
        raw_path: Some(b"/lib/x.so".to_vec()),
        caller: false,
    };
    // one-entry group, proven.
    {
        let entries = [entry(0x1000, 0x2000)];
        let proof = [PinProofRange {
            start: 0x1000,
            end: 0x2000,
            is_caller: false,
            deleted_marker: false,
            identity: ok(37, 9),
        }];
        let oracle_proof = [(&entries[0], oracle_ok(37, 9))];
        let mut notes = 0;
        assert_eq!(
            pin_proof_outcome(
                &held,
                &proof,
                0,
                &raw,
                crate::discovery::scan::REPLACED_PROVIDER_REASON,
                &mut || notes += 1
            ),
            Ok(())
        );
        assert_eq!(
            oracle::pin_proof_outcome(&oracle_held, &oracle_proof, 0, &oracle_raw),
            Ok(())
        );
    }
    // Opened range is another file: the VMA refusal, same text.
    {
        let entries = [entry(0x1000, 0x2000)];
        let proof = [PinProofRange {
            start: 0x1000,
            end: 0x2000,
            is_caller: false,
            deleted_marker: false,
            identity: ok(47, 9),
        }];
        let oracle_proof = [(&entries[0], oracle_ok(47, 9))];
        let mut notes = 0;
        let got = pin_proof_outcome(
            &held,
            &proof,
            0,
            &raw,
            crate::discovery::scan::REPLACED_PROVIDER_REASON,
            &mut || notes += 1,
        )
        .unwrap_err();
        let want =
            oracle::pin_proof_outcome(&oracle_held, &oracle_proof, 0, &oracle_raw).unwrap_err();
        assert_eq!(format!("{got:?}"), format!("{want:?}"));
        assert!(matches!(got, MapFilesRefusal::Refused(_)));
    }
    // Sibling stranger after a proven open: the stranger refusal.
    {
        let entries = [entry(0x1000, 0x2000), entry(0x3000, 0x4000)];
        let proof = [
            PinProofRange {
                start: 0x1000,
                end: 0x2000,
                is_caller: false,
                deleted_marker: false,
                identity: ok(37, 9),
            },
            PinProofRange {
                start: 0x3000,
                end: 0x4000,
                is_caller: false,
                deleted_marker: false,
                identity: ok(47, 9),
            },
        ];
        let oracle_proof = [
            (&entries[0], oracle_ok(37, 9)),
            (&entries[1], oracle_ok(47, 9)),
        ];
        let mut notes = 0;
        let got = pin_proof_outcome(
            &held,
            &proof,
            0,
            &raw,
            crate::discovery::scan::REPLACED_PROVIDER_REASON,
            &mut || notes += 1,
        )
        .unwrap_err();
        let want =
            oracle::pin_proof_outcome(&oracle_held, &oracle_proof, 0, &oracle_raw).unwrap_err();
        assert_eq!(format!("{got:?}"), format!("{want:?}"));
    }
    // Caller range needing the witness: unproven, both sides.
    {
        let overlay = MappedFile {
            identity: StatFileId::from_word(37, 9),
            fs_magic: Some(OVERLAYFS_SUPER_MAGIC),
        };
        let oracle_overlay = oracle::MappedFile {
            identity: oracle::FileIdentity { dev: 37, ino: 9 },
            fs_magic: Some(OVERLAYFS_SUPER_MAGIC),
        };
        let entries = [oracle::MapEntry {
            start: 0x1000,
            end: 0x2000,
            raw_path: Some(b"/lib/x.so".to_vec()),
            caller: true,
        }];
        let proof = [PinProofRange {
            start: 0x1000,
            end: 0x2000,
            is_caller: true,
            deleted_marker: false,
            identity: ok(37, 9),
        }];
        let oracle_proof = [(&entries[0], oracle_ok(37, 9))];
        let mut notes = 0;
        let got = pin_proof_outcome(
            &overlay,
            &proof,
            0,
            &raw,
            crate::discovery::scan::REPLACED_PROVIDER_REASON,
            &mut || notes += 1,
        )
        .unwrap_err();
        let want =
            oracle::pin_proof_outcome(&oracle_overlay, &oracle_proof, 0, &oracle_raw).unwrap_err();
        assert_eq!(format!("{got:?}"), format!("{want:?}"));
        assert!(matches!(got, MapFilesRefusal::Unproven(_)));
    }
    // Deleted markers refuse with the named gap, on path or range.
    for (path_deleted, range_deleted) in [(true, false), (false, true)] {
        let raw = PinRaw { path_deleted, key };
        let oracle_raw = oracle::RawObjectInstance {
            path: if path_deleted {
                "/lib/x.so (deleted)".to_string()
            } else {
                "/lib/x.so".to_string()
            },
            key: oracle_key,
        };
        let entries = [oracle::MapEntry {
            start: 0x1000,
            end: 0x2000,
            raw_path: Some(if range_deleted {
                b"/lib/x.so (deleted)".to_vec()
            } else {
                b"/lib/x.so".to_vec()
            }),
            caller: false,
        }];
        let proof = [PinProofRange {
            start: 0x1000,
            end: 0x2000,
            is_caller: false,
            deleted_marker: range_deleted,
            identity: ok(37, 9),
        }];
        let oracle_proof = [(&entries[0], oracle_ok(37, 9))];
        let mut notes = 0;
        let got = pin_proof_outcome(
            &held,
            &proof,
            0,
            &raw,
            crate::discovery::scan::REPLACED_PROVIDER_REASON,
            &mut || notes += 1,
        )
        .unwrap_err();
        let want =
            oracle::pin_proof_outcome(&oracle_held, &oracle_proof, 0, &oracle_raw).unwrap_err();
        assert_eq!(
            got,
            MapFilesRefusal::Refused(crate::discovery::scan::REPLACED_PROVIDER_REASON.to_string())
        );
        assert_eq!(format!("{got:?}"), format!("{want:?}"));
    }
    // Empty group and unreadable opened range: unproven texts.
    {
        let mut notes = 0;
        let empty: [PinProofRange; 0] = [];
        let oracle_empty: [(&oracle::MapEntry, std::io::Result<oracle::FileIdentity>); 0] = [];
        assert_eq!(
            format!(
                "{:?}",
                pin_proof_outcome(
                    &held,
                    &empty,
                    0,
                    &raw,
                    crate::discovery::scan::REPLACED_PROVIDER_REASON,
                    &mut || notes += 1
                )
                .unwrap_err()
            ),
            format!(
                "{:?}",
                oracle::pin_proof_outcome(&oracle_held, &oracle_empty, 0, &oracle_raw).unwrap_err()
            )
        );
        let entries = [entry(0x1000, 0x2000)];
        let err = std::io::Error::from_raw_os_error(libc::EIO);
        let proof = [PinProofRange {
            start: 0x1000,
            end: 0x2000,
            is_caller: false,
            deleted_marker: false,
            identity: Err(std::io::Error::from_raw_os_error(libc::EIO)),
        }];
        let oracle_proof = [(&entries[0], Err(err))];
        assert_eq!(
            format!(
                "{:?}",
                pin_proof_outcome(
                    &held,
                    &proof,
                    0,
                    &raw,
                    crate::discovery::scan::REPLACED_PROVIDER_REASON,
                    &mut || notes += 1
                )
                .unwrap_err()
            ),
            format!(
                "{:?}",
                oracle::pin_proof_outcome(&oracle_held, &oracle_proof, 0, &oracle_raw).unwrap_err()
            )
        );
    }
}

#[test]
fn pin_proof_assembly_matches_oracle() {
    let (a, b, c) = (
        oracle::MapEntry {
            start: 0x1000,
            end: 0x2000,
            raw_path: None,
            caller: false,
        },
        oracle::MapEntry {
            start: 0x3000,
            end: 0x4000,
            raw_path: None,
            caller: false,
        },
        oracle::MapEntry {
            start: 0x5000,
            end: 0x6000,
            raw_path: None,
            caller: false,
        },
    );
    let group = [&a, &b, &c];
    // Every position carries a distinct identity so a misordered or
    // mislabeled proof cannot hide behind equal payloads.
    let ids = [
        StatFileId::from_word(37, 9),
        StatFileId::from_word(37, 10),
        StatFileId::from_word(37, 11),
    ];
    let oracle_ids = [
        oracle::FileIdentity { dev: 37, ino: 9 },
        oracle::FileIdentity { dev: 37, ino: 10 },
        oracle::FileIdentity { dev: 37, ino: 11 },
    ];
    // Happy path at every position: first, middle, last. The proof
    // must run in maps (group) order with the opened range spliced at
    // `opened` — position, pointer and payload, not just length.
    for opened in 0..3 {
        let mut siblings = Vec::new();
        let mut oracle_siblings = Vec::new();
        for (index, entry) in group.iter().enumerate() {
            if index == opened {
                continue;
            }
            siblings.push((*entry, Ok(ids[index])));
            oracle_siblings.push((*entry, Ok(oracle_ids[index])));
        }
        let got = pin_proof_assembly(&group, opened, group[opened], Ok(ids[opened]), siblings);
        let want = oracle::pin_proof_assembly(
            &group,
            opened,
            group[opened],
            Ok(oracle_ids[opened]),
            oracle_siblings,
        );
        assert_eq!(got.is_some(), want.is_some(), "opened {opened}");
        let (got_proof, got_opened) = got.unwrap();
        let (want_proof, want_opened) = want.unwrap();
        assert_eq!(got_opened, opened, "opened {opened}");
        assert_eq!(want_opened, opened, "opened {opened}: oracle");
        assert_eq!(got_proof.len(), group.len(), "opened {opened}");
        assert_eq!(want_proof.len(), group.len(), "opened {opened}: oracle");
        for (index, entry) in group.iter().enumerate() {
            assert!(
                std::ptr::eq(got_proof[index].0, *entry),
                "opened {opened}: crate position {index} names the wrong range"
            );
            assert!(
                std::ptr::eq(want_proof[index].0, *entry),
                "opened {opened}: oracle position {index} names the wrong range"
            );
            assert_eq!(
                got_proof[index]
                    .1
                    .as_ref()
                    .ok()
                    .map(|id| (id.dev.word(), id.ino)),
                Some((ids[index].dev.word(), ids[index].ino)),
                "opened {opened}: crate position {index} carries the wrong identity"
            );
            assert_eq!(
                want_proof[index].1.as_ref().ok().map(|id| (id.dev, id.ino)),
                Some((oracle_ids[index].dev, oracle_ids[index].ino)),
                "opened {opened}: oracle position {index} carries the wrong identity"
            );
        }
    }
    // A failed sibling read rides through at its own position.
    let failed: std::io::Result<StatFileId> = Err(std::io::Error::other("boom"));
    let got = pin_proof_assembly(
        &group,
        0,
        &a,
        Ok(ids[0]),
        vec![(&b, failed), (&c, Ok(ids[2]))],
    );
    let (proof, _) = got.expect("a failed sibling read still assembles");
    assert!(proof[1].1.is_err(), "the error stays at the middle range");
    assert!(std::ptr::eq(proof[1].0, &b));
    // Racing shapes refuse on both sides.
    let id = ids[0];
    let oracle_id = oracle_ids[0];
    assert!(
        pin_proof_assembly(&group, 1, &a, Ok(id), vec![(&b, Ok(id)), (&c, Ok(ids[2]))]).is_none()
    );
    assert!(
        oracle::pin_proof_assembly(
            &group,
            1,
            &a,
            Ok(oracle_id),
            vec![(&b, Ok(oracle_id)), (&c, Ok(oracle_ids[2]))]
        )
        .is_none()
    );
    assert!(pin_proof_assembly(&group, 0, &a, Ok(id), vec![]).is_none());
    assert!(oracle::pin_proof_assembly(&group, 0, &a, Ok(oracle_id), vec![]).is_none());
    // Misordered siblings refuse even at the right length.
    assert!(
        pin_proof_assembly(
            &group,
            0,
            &a,
            Ok(ids[0]),
            vec![(&c, Ok(ids[2])), (&b, Ok(ids[1]))]
        )
        .is_none()
    );
    assert!(
        oracle::pin_proof_assembly(
            &group,
            0,
            &a,
            Ok(oracle_ids[0]),
            vec![(&c, Ok(oracle_ids[2])), (&b, Ok(oracle_ids[1]))]
        )
        .is_none()
    );
}

#[test]
fn guard_outcomes_cover_none_stranger_and_witness() {
    let held = MappedFile {
        identity: StatFileId::from_word(37, 9),
        fs_magic: Some(0xef53),
    };
    let key = MapsFileKey::from_row(8, 1, 42);
    let mut notes = 0;
    // No held proof proves vacuously.
    assert_eq!(
        mapped_guard_outcome(None, key, &[], &mut || notes += 1),
        Ok(GuardOutcome::Proven)
    );
    // Equal ranges prove.
    let ranges = [GuardRange {
        start: 0x1000,
        end: 0x2000,
        is_caller: false,
        identity: Ok(StatFileId::from_word(37, 9)),
    }];
    assert_eq!(
        mapped_guard_outcome(Some(held), key, &ranges, &mut || notes += 1),
        Ok(GuardOutcome::Proven)
    );
    // A stranger refuses with the shared stranger text (pinned
    // absolutely via the pin oracle's identical arm above).
    let ranges = [GuardRange {
        start: 0x3000,
        end: 0x4000,
        is_caller: false,
        identity: Ok(StatFileId::from_word(47, 9)),
    }];
    let message = mapped_guard_outcome(Some(held), key, &ranges, &mut || notes += 1).unwrap_err();
    assert!(
        message.starts_with("mapped range 3000-4000 is another file (st_dev 47 st_ino 9)"),
        "{message:?}"
    );
    // The first witness-requiring range latches; later ones keep it.
    let overlay = MappedFile {
        identity: StatFileId::from_word(37, 9),
        fs_magic: Some(OVERLAYFS_SUPER_MAGIC),
    };
    let ranges = [
        GuardRange {
            start: 0x1000,
            end: 0x2000,
            is_caller: true,
            identity: Ok(StatFileId::from_word(37, 9)),
        },
        GuardRange {
            start: 0x3000,
            end: 0x4000,
            is_caller: true,
            identity: Ok(StatFileId::from_word(37, 9)),
        },
    ];
    assert_eq!(
        mapped_guard_outcome(Some(overlay), key, &ranges, &mut || notes += 1),
        Ok(GuardOutcome::UnprovenOverlay {
            range: (0x1000, 0x2000)
        })
    );
    // Unreadable ranges skip best-effort.
    let ranges = [GuardRange {
        start: 0x1000,
        end: 0x2000,
        is_caller: true,
        identity: Err(std::io::Error::from_raw_os_error(libc::EIO)),
    }];
    assert_eq!(
        mapped_guard_outcome(Some(overlay), key, &ranges, &mut || notes += 1),
        Ok(GuardOutcome::Proven)
    );
}

#[test]
fn restated_fd_key_matches_the_manual_construction() {
    let (path, file) = bridge_tempfile("restated");
    let got = restated_fd_key(&file).unwrap();
    let md = file.metadata().unwrap();
    use std::os::unix::fs::MetadataExt as _;
    // The transcribed body: major/minor decode plus the inode.
    assert_eq!(
        (got.dev.major, got.dev.minor, got.ino),
        (
            u64::from(libc::major(md.dev())),
            u64::from(libc::minor(md.dev())),
            md.ino()
        )
    );
    assert_eq!(
        got,
        MapsFileKey::from_stat(StatDev::from_word(md.dev()), md.ino())
    );
    std::fs::remove_file(&path).ok();
}

#[test]
fn map_files_identity_names_a_live_mapping_or_refuses() {
    // Read our own mappings, pick the first file-backed range, and
    // prove the bridge reads it like-for-like with a direct stat when
    // privileged, or refuses EACCES/EPERM when not. Either arm asserts
    // the outcome shape; the corpus pins the identities.
    let maps = std::fs::read_to_string("/proc/self/maps").unwrap();
    let mut picked = None;
    for line in maps.lines() {
        let fields: Vec<&str> = line.split_whitespace().collect();
        if fields.len() < 6 || fields[4] == "0" {
            continue;
        }
        let Some((low, high)) = fields[0].split_once('-') else {
            continue;
        };
        let (Ok(start), Ok(end)) = (u64::from_str_radix(low, 16), u64::from_str_radix(high, 16))
        else {
            continue;
        };
        picked = Some((start, end));
        break;
    }
    let (start, end) = picked.expect("the test process must map a file");
    let pid = std::process::id();
    match map_files_identity(pid, start, end) {
        Ok(got) => {
            let want = oracle::map_files_identity(pid, start, end).unwrap();
            assert_eq!((got.dev.word(), got.ino), (want.dev, want.ino));
            // The held-dir twin reads the same entry, both sides.
            let dir = MapFilesDir::open(pid).unwrap();
            let oracle_dir = oracle::MapFilesDir::open(pid).unwrap();
            let dir_got = dir.identity(start, end).unwrap();
            let dir_want = oracle_dir.identity(start, end).unwrap();
            assert_eq!(dir_got, got);
            assert_eq!(
                (dir_got.dev.word(), dir_got.ino),
                (dir_want.dev, dir_want.ino)
            );
        }
        Err(error) => {
            assert!(
                matches!(error.raw_os_error(), Some(libc::EACCES | libc::EPERM)),
                "unprivileged map_files must refuse EACCES/EPERM, got {error:?}"
            );
            assert!(oracle::map_files_identity(pid, start, end).is_err());
        }
    }
    // A bogus range never stats.
    assert!(map_files_identity(pid, u64::MAX - 0x1000, u64::MAX).is_err());
}
