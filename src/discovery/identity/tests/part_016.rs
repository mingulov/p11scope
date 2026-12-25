
    #[test]
    fn object_checks_are_per_object_and_name_nonunique_inode_filesystems() {
        assert_eq!(nonunique_inode_kind(0x6573_5546), Some("fuse"));
        assert_eq!(nonunique_inode_kind(0x6969), Some("nfs"));
        assert_eq!(nonunique_inode_kind(0xef53), None, "ext4 inodes are unique");
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("provider.so");
        std::fs::write(&path, b"provider bytes").unwrap();
        let pinned = super::test_fixture::real_scan_pin(&path, None, 1, SHA);
        let id = pinned.pinned().next().unwrap().id;
        assert_eq!(pinned.object_unchanged(id), Ok(true));
        assert_eq!(pinned.nonunique_inode_filesystem(id), Ok(None));
        std::fs::write(&path, b"replaced provider bytes").unwrap();
        assert_eq!(pinned.object_unchanged(id), Ok(false));
        assert!(
            !pinned.provider_changed(),
            "the per-object check does not latch the whole set"
        );
        assert!(pinned.object_unchanged(PinnedObjectId(999)).is_err());
    }

    #[test]
    fn unique_inode_decision_refuses_fuse_and_network_filesystems() {
        assert!(
            !inodes_name_one_file(0x6573_5546, None),
            "FUSE inode numbers are daemon-chosen"
        );
        assert!(
            !inodes_name_one_file(0x6969, None),
            "NFS inode numbers are server-assigned"
        );
        assert!(!inodes_name_one_file(0x517b, None));
        assert!(!inodes_name_one_file(0xff53_4d42, None));
        assert!(!inodes_name_one_file(0xfe53_4d42, None));
        assert!(!inodes_name_one_file(0x0102_1997, None));
        assert!(!inodes_name_one_file(0x00c3_6400, None));
        assert!(!inodes_name_one_file(0x5346_414f, None));
        assert!(!inodes_name_one_file(0x7375_7245, None));
    }

    #[test]
    fn unique_inode_decision_accepts_ordinary_filesystems() {
        assert!(inodes_name_one_file(0xef53, None), "ext4");
        assert!(inodes_name_one_file(0x5846_5342, None), "xfs");
        assert!(inodes_name_one_file(0x9123_683e, None), "btrfs");
        assert!(
            inodes_name_one_file(0x0102_1994, Some("rw,inode64")),
            "tmpfs inode64"
        );
    }

    #[test]
    fn unique_inode_decision_refuses_tmpfs_inode32() {
        assert!(
            !inodes_name_one_file(0x0102_1994, Some("rw,size=1024k,inode32")),
            "tmpfs inode32 wraps its 32-bit counter"
        );
        assert!(
            !inodes_name_one_file(0x0102_1994, None),
            "an unreadable mount table fails closed"
        );
    }

    #[test]
    fn unique_inode_decision_treats_neither_token_tmpfs_as_unique() {
        // Pins the disclosed fallback in `inodes_name_one_file`: a tmpfs
        // line showing neither `inode32` nor `inode64` (a kernel built
        // without CONFIG_TMPFS_INODE64, where tmpfs uses 32-bit inode
        // numbers) counts as unique, because refusing it would drop every
        // tmpfs object on such kernels. The residual (two live files
        // sharing a number plus an exact whole-pin and digest match) must
        // be named in the release known issues; flipping this leg is a
        // behaviour choice for the release line, not a silent edit.
        assert!(
            inodes_name_one_file(0x0102_1994, Some("rw,relatime")),
            "neither-token tmpfs counts as unique (see comment)"
        );
        assert!(
            inodes_name_one_file(0x0102_1994, Some("rw,size=1024k")),
            "super-options without either token stay unique"
        );
    }

    #[test]
    fn unique_inode_decision_matches_super_option_tokens_exactly() {
        assert!(
            inodes_name_one_file(0x0102_1994, Some("rw,noinode32x")),
            "inode32 must be a whole comma-separated token, not a substring"
        );
        assert!(
            !inodes_name_one_file(0x0102_1994, Some("inode32")),
            "a bare inode32 option still refuses"
        );
    }

    #[test]
    fn mount_super_options_reads_the_mount_table() {
        let table = "34 45 0:29 / /run rw,nosuid,nodev shared:13 - tmpfs tmpfs rw,size=1024k,inode32\n\
             41 45 0:7 / /dev rw,nosuid shared:2 - devtmpfs devtmpfs rw,size=1024k,mode=755\n";
        assert_eq!(
            mount_super_options(table, 34),
            Some("rw,size=1024k,inode32")
        );
        assert_eq!(
            mount_super_options(table, 41),
            Some("rw,size=1024k,mode=755")
        );
        assert_eq!(mount_super_options(table, 999), None, "absent mount");
        assert_eq!(
            mount_super_options("34 45 0:29 / /run rw,nosuid,nodev\n", 34),
            None,
            "a line without the separator is malformed"
        );
    }

    #[test]
    fn tmpfs_device_options_match_the_superblock_not_the_mount_id() {
        // The clone mount's ID (90210) is absent; the observer-visible
        // mount of the same tmpfs superblock (0:66) names the options.
        let table = "100 45 8:3 / / rw,relatime shared:1 - ext4 /dev/sda3 rw\n\
             555 45 0:66 / /mnt rw,relatime shared:44 - tmpfs tmpfs rw,inode64\n\
             90210 44 0:66 / /mnt rw,relatime shared:45 - tmpfs tmpfs rw,inode64\n";
        assert_eq!(
            mount_super_options_for_tmpfs_device(table, 0, 66),
            Some("rw,inode64"),
            "the observer row answers for the clone's device"
        );
        // A row whose mount ID equals the minor is not a device match.
        let decoy = "66 45 0:67 / /other rw,relatime shared:2 - tmpfs tmpfs rw,inode64\n";
        assert_eq!(
            mount_super_options_for_tmpfs_device(decoy, 0, 66),
            None,
            "mount IDs never satisfy a device match"
        );
        assert_eq!(
            mount_super_options_for_tmpfs_device(table, 0, 67),
            None,
            "a genuinely foreign superblock still misses"
        );
    }

    #[test]
    fn tmpfs_device_options_require_a_tmpfs_row() {
        // Same device, wrong filesystem type: btrfs subvolumes share a
        // device with independent inode numbering, so only a tmpfs row
        // may answer.
        let table = "555 45 0:66 / /mnt rw,relatime shared:44 - btrfs /dev/sda3 rw\n";
        assert_eq!(
            mount_super_options_for_tmpfs_device(table, 0, 66),
            None,
            "a non-tmpfs row never answers for a tmpfs fd"
        );
        // The options verdict stays with `tmpfs_nonunique_kind`: the
        // helper reports, never judges.
        let inode32 = "555 45 0:66 / /mnt rw,relatime shared:44 - tmpfs tmpfs rw,inode32\n";
        assert_eq!(
            mount_super_options_for_tmpfs_device(inode32, 0, 66),
            Some("rw,inode32")
        );
        assert_eq!(
            tmpfs_nonunique_kind(mount_super_options_for_tmpfs_device(inode32, 0, 66)),
            Some("tmpfs-inode32"),
            "an inode32 same-superblock row still refuses"
        );
    }

    #[test]
    fn tmpfs_device_options_skip_malformed_rows() {
        // Malformed rows never match, but they must not veto a valid
        // row later in the table either.
        let table = "555 45 0:66 / /mnt rw,relatime\n\
             556 45 bogus / /mnt rw,relatime shared:44 - tmpfs tmpfs rw\n\
             557 45 0:66 / /mnt rw,relatime shared:44 - tmpfs tmpfs\n\
             558 45 0:66 / /mnt rw,relatime shared:44 - tmpfs tmpfs rw,seclabel\n";
        assert_eq!(
            mount_super_options_for_tmpfs_device(table, 0, 66),
            Some("rw,seclabel"),
            "only the well-formed tmpfs row answers"
        );
        assert_eq!(
            mount_super_options_for_tmpfs_device("not a mountinfo row\n", 0, 66),
            None,
            "a table without rows never answers"
        );
    }

    /// The `st_dev` bridge decodes the userspace layout: `makedev`
    /// round-trips exactly, including past the raw-layout coincidence
    /// (major 0 minor 256) and past major 255. A raw-word decoder
    /// (`KernelDev::decode`) answers (1, 44) for `makedev(0, 300) and
    /// would look up the wrong mountinfo row.
    #[test]
    fn stat_words_decode_past_both_boundaries() {
        for (major, minor) in [
            (0u32, 66u32),
            (0, 255),
            (0, 256),
            (0, 300),
            (8, 1),
            (259, 7),
            (300, 5),
        ] {
            let word = libc::makedev(major, minor);
            let decoded = scopekit_identity::dev::StatDev::from_word(word).decode();
            assert_eq!(
                (decoded.major, decoded.minor),
                (u64::from(major), u64::from(minor)),
                "makedev({major}, {minor}) must round-trip, got {decoded:?} from {word:#x}",
            );
        }
    }

    /// The trap this bridge exists to close: the raw decoder reads a
    /// userspace tmpfs word as a different device once the minor
    /// passes 255, so the same-superblock row is missed and uniqueness
    /// fails closed wrongly. Pinned so a future "simplification" back
    /// to the kernel decode fails loudly here instead of shipping silent.
    #[test]
    fn the_kernel_decode_misreads_a_userspace_word() {
        let word = libc::makedev(0, 300);
        let raw = scopekit_identity::dev::KernelDev::from_word(word).decode();
        assert_eq!(
            (raw.major, raw.minor),
            (1, 44),
            "the raw decoder misreads makedev(0, 300); the bridge must not use it"
        );
        let bridged = scopekit_identity::dev::StatDev::from_word(word).decode();
        assert_eq!(
            (bridged.major, bridged.minor),
            (0, 300),
            "the bridge answers the mountinfo pair"
        );
        let table = "555 45 0:300 / /mnt rw,relatime shared:44 - tmpfs tmpfs rw,inode64\n";
        assert_eq!(
            mount_super_options_for_tmpfs_device(table, bridged.major, bridged.minor),
            Some("rw,inode64"),
            "the bridged pair finds the high-minor row"
        );
        assert_eq!(
            mount_super_options_for_tmpfs_device(table, raw.major, raw.minor),
            None,
            "the raw-decoded pair finds nothing"
        );
    }

    /// The bounded procfs row reader refuses any row over 64 KiB before
    /// it reaches the match: a matching row of exactly 64 KiB whose
    /// newline lands in the next chunk is found, one byte longer is
    /// refused, and so is an unterminated over-long final row.
    #[test]
    fn metered_row_reader_refuses_rows_over_64_kib_before_matching() {
        let dir = tempfile::tempdir().unwrap();
        let cases = [
            (64 * 1024, true, true),
            (64 * 1024 + 1, true, false),
            (64 * 1024 + 1, false, false),
        ];
        for (length, terminated, accepted) in cases {
            let path = dir.path().join(format!("rows-{length}-{terminated}"));
            let mut text = b"short row\n".to_vec();
            let mut row = b"match".to_vec();
            row.resize(length, b'x');
            text.extend_from_slice(&row);
            if terminated {
                text.extend_from_slice(b"\ntrailer\n");
            }
            std::fs::write(&path, &text).unwrap();
            let found = metered_find_line(path.to_str().unwrap(), &mut || true, |line| {
                line.starts_with("match").then_some(line.len())
            })
            .expect("an unmetered read is never refused");
            if accepted {
                assert_eq!(
                    found,
                    Ok(Some(length)),
                    "a {length}-byte row is within the limit"
                );
            } else {
                assert!(
                    found.is_err(),
                    "a {length}-byte row (terminated {terminated}) is refused, got {found:?}"
                );
            }
        }
    }

    #[test]
    fn tmpfs_unresolved_mount_is_a_distinct_nonunique_kind() {
        // A tmpfs mount the table cannot resolve (absent row, malformed
        // line, container fd via the observer's table) fails closed but
        // must not borrow the `inode32` name: operators reading the gap
        // would otherwise chase a mount option that is not set.
        assert_eq!(tmpfs_nonunique_kind(None), Some("tmpfs-unresolved"));
        assert_eq!(
            tmpfs_nonunique_kind(Some("rw,size=1024k,inode32")),
            Some("tmpfs-inode32")
        );
        assert_eq!(tmpfs_nonunique_kind(Some("rw,inode64")), None);
        assert_eq!(tmpfs_nonunique_kind(Some("rw,relatime")), None);
    }

    /// A tmpfs file opened through a mount-namespace clone mount keeps
    /// unique inode numbers: the clone shares its superblock (and inode
    /// space) with the observer-visible mount while carrying a mount ID
    /// the observer's table never names. Uniqueness resolves through
    /// the same-device observer row; without that fallback the learned
    /// pin for a private-mount provider cannot even match itself and
    /// its loader note never joins (the witness private-mount cell).
    /// A file on a genuinely foreign superblock (no same-device row)
    /// still fails closed. The shared mount is driven to minor 256 or
    /// past, past the userspace/raw layout coincidence, so a raw-word
    /// decoder fails this cell instead of passing silently. Needs root:
    /// tmpfs mounts plus a child in a private mount namespace whose fds
    /// the parent reopens through `/proc/<child>/fd`.
    #[test]
    #[ignore = "privileged: clone-mount tmpfs uniqueness resolves through the same superblock (root, mount, unshare)"]
    fn privileged_clone_mount_tmpfs_file_keeps_unique_inodes() {
        use std::os::unix::fs::MetadataExt as _;
        use std::os::unix::io::AsRawFd as _;
        // SAFETY: every libc call below checks its return; fds are
        // owned exactly once (raw fds the child reports are opened
        // fresh by the parent, never taken over).
        assert_eq!(
            unsafe { libc::geteuid() },
            0,
            "this cell mounts tmpfs: run as root"
        );
        let dir = tempfile::tempdir().expect("cell dir");
        let mnt2 = dir.path().join("mnt2");
        std::fs::create_dir_all(&mnt2).expect("twin mnt dir");
        // Mount tmpfs instances until one lands at minor 256 or past:
        // the userspace and raw device layouts agree below 256, so only
        // a high minor distinguishes the decoders (the RED shape). The
        // loop reads the minor from mountinfo text, never through the
        // helper under test. Bounded: anonymous minors climb while
        // mounts stay live.
        let mut mounted: Vec<std::path::PathBuf> = Vec::new();
        let mnt = loop {
            if mounted.len() >= 600 {
                panic!("no tmpfs minor past 255 within 600 mounts");
            }
            let next = dir.path().join(format!("spam{}", mounted.len()));
            std::fs::create_dir_all(&next).expect("spam dir");
            let next_c =
                std::ffi::CString::new(next.to_str().expect("utf8 spam")).expect("spam cstr");
            assert_eq!(
                unsafe {
                    libc::mount(
                        c"tmpfs".as_ptr(),
                        next_c.as_ptr(),
                        c"tmpfs".as_ptr(),
                        0,
                        std::ptr::null(),
                    )
                },
                0,
                "mount tmpfs: {}",
                std::io::Error::last_os_error()
            );
            mounted.push(next);
            let spelling = mounted
                .last()
                .expect("just pushed")
                .to_str()
                .expect("utf8 spam");
            let table = std::fs::read_to_string("/proc/self/mountinfo").expect("observer table");
            let minor: u64 = table
                .lines()
                .find(|line| line.split_whitespace().nth(4) == Some(spelling))
                .and_then(|line| line.split_whitespace().nth(2))
                .and_then(|device| device.split_once(':').map(|(_, minor)| minor))
                .and_then(|minor| minor.parse().ok())
                .expect("the fresh mount names its minor");
            if minor >= 256 {
                break mounted.last().expect("just pushed").clone();
            }
        };
        struct UnmountAllOnDrop {
            paths: Vec<std::path::PathBuf>,
        }
        impl Drop for UnmountAllOnDrop {
            fn drop(&mut self) {
                for path in &self.paths {
                    if let Some(spelling) = path.to_str()
                        && let Ok(cstr) = std::ffi::CString::new(spelling)
                    {
                        unsafe {
                            libc::umount2(cstr.as_ptr(), 0);
                        }
                    }
                }
            }
        }
        let _mnts_guard = UnmountAllOnDrop { paths: mounted };
        let file_path = mnt.join("provider.so");
        let mnt2_c = std::ffi::CString::new(mnt2.to_str().expect("utf8 mnt2")).expect("mnt2 cstr");
        let file_c =
            std::ffi::CString::new(file_path.to_str().expect("utf8 file")).expect("file cstr");
        let twin_c =
            std::ffi::CString::new(mnt2.join("twin.so").to_str().expect("utf8 twin").to_owned())
                .expect("twin cstr");
        // The file lands on the tmpfs: writing before the mount would
        // hide it under the mountpoint.
        std::fs::write(&file_path, b"clone-mount-identity-bytes").expect("write tmpfs file");
        let ready = crate::test_support::cloexec_pipe();
        let done = crate::test_support::cloexec_pipe();
        // SAFETY: single-threaded test binary (the runner passes
        // `--test-threads=1`); the child runs syscalls only, then
        // `_exit`, touching nothing the parent allocated after this.
        let child = unsafe { libc::fork() };
        assert!(child >= 0, "fork: {}", std::io::Error::last_os_error());
        if child == 0 {
            // Child: privatize (nothing we mount may leak back), enter
            // a private mount namespace, open the shared file plus a
            // file on a private twin tmpfs, report both fd numbers,
            // then sleep until the parent is done.
            unsafe {
                libc::close(ready[0]);
                libc::close(done[1]);
            }
            let fail = |code: libc::c_int| -> ! {
                // SAFETY: terminal child exit; no cleanup runs here.
                unsafe { libc::_exit(code) };
            };
            // Unshare first, then privatize inside the copy: the
            // reverse order would flip propagation host-wide, and an
            // unprivatized copy would leak the twin mount back to the
            // parent through the shared peer.
            if unsafe { libc::unshare(libc::CLONE_NEWNS) } != 0 {
                fail(12);
            }
            if unsafe {
                libc::mount(
                    std::ptr::null(),
                    c"/".as_ptr(),
                    std::ptr::null(),
                    libc::MS_PRIVATE | libc::MS_REC,
                    std::ptr::null(),
                )
            } != 0
            {
                fail(11);
            }
            if unsafe {
                libc::mount(
                    c"tmpfs".as_ptr(),
                    mnt2_c.as_ptr(),
                    c"tmpfs".as_ptr(),
                    0,
                    std::ptr::null(),
                )
            } != 0
            {
                fail(13);
            }
            let twin_fd =
                unsafe { libc::open(twin_c.as_ptr(), libc::O_CREAT | libc::O_WRONLY, 0o644) };
            if twin_fd < 0 {
                fail(14);
            }
            let bytes = b"twin-identity-bytes";
            if unsafe { libc::write(twin_fd, bytes.as_ptr().cast(), bytes.len()) }
                != bytes.len() as isize
            {
                fail(15);
            }
            unsafe {
                libc::close(twin_fd);
            }
            let shared = unsafe { libc::open(file_c.as_ptr(), libc::O_RDONLY) };
            if shared < 0 {
                fail(16);
            }
            let twin = unsafe { libc::open(twin_c.as_ptr(), libc::O_RDONLY) };
            if twin < 0 {
                fail(17);
            }
            let numbers = (shared as u32).to_le_bytes();
            let numbers2 = (twin as u32).to_le_bytes();
            let mut report = [0u8; 8];
            report[..4].copy_from_slice(&numbers);
            report[4..].copy_from_slice(&numbers2);
            if unsafe { libc::write(ready[1], report.as_ptr().cast(), 8) } != 8 {
                fail(18);
            }
            let mut byte = [0u8; 1];
            if unsafe { libc::read(done[0], byte.as_mut_ptr().cast(), 1) } != 1 {
                fail(19);
            }
            unsafe {
                libc::close(shared);
                libc::close(twin);
                libc::close(ready[1]);
                libc::close(done[0]);
                libc::_exit(0);
            }
        }
        unsafe {
            libc::close(ready[1]);
            libc::close(done[0]);
        }
        let mut report = [0u8; 8];
        let mut got = 0usize;
        while got < 8 {
            let step = unsafe { libc::read(ready[0], report[got..].as_mut_ptr().cast(), 8 - got) };
            assert!(step > 0, "child must report two fd numbers");
            got += step as usize;
        }
        unsafe {
            libc::close(ready[0]);
        }
        let shared_no = u32::from_le_bytes(report[..4].try_into().unwrap());
        let twin_no = u32::from_le_bytes(report[4..].try_into().unwrap());
        // Reopen the child's fds through /proc: the kernel preserves
        // the opening mount context, so these fds carry the clone and
        // twin mount IDs the observer's table never names.
        let shared = std::fs::File::open(format!("/proc/{child}/fd/{shared_no}"))
            .expect("reopen the clone-mount fd");
        let twin =
            std::fs::File::open(format!("/proc/{child}/fd/{twin_no}")).expect("reopen twin fd");
        let observer =
            std::fs::File::open(&file_path).expect("open the same file in this namespace");
        let mnt_id_of = |file: &std::fs::File| -> u64 {
            let text = std::fs::read_to_string(format!("/proc/self/fdinfo/{}", file.as_raw_fd()))
                .expect("fdinfo");
            text.lines()
                .find_map(|line| line.strip_prefix("mnt_id:\t"))
                .expect("mnt_id line")
                .parse()
                .expect("numeric mnt_id")
        };
        let table = std::fs::read_to_string("/proc/self/mountinfo").expect("observer table");
        let shared_mid = mnt_id_of(&shared);
        let twin_mid = mnt_id_of(&twin);
        let observer_mid = mnt_id_of(&observer);
        // Preconditions, or the verdicts below are vacuous: the clone
        // and twin IDs are foreign, the observer's own is not, and the
        // observer sees exactly the shared superblock (same device as
        // the clone fd, absent for the twin).
        assert!(
            mount_super_options(&table, shared_mid).is_none(),
            "the clone mount ID must be foreign: {shared_mid}"
        );
        assert!(
            mount_super_options(&table, twin_mid).is_none(),
            "the twin mount ID must be foreign: {twin_mid}"
        );
        assert!(
            mount_super_options(&table, observer_mid).is_some(),
            "the observer mount ID must resolve: {observer_mid}"
        );
        let shared_dev = scopekit_identity::dev::StatDev::from_word(observer.metadata().expect("stat").dev()).decode();
        assert!(
            shared_dev.minor >= 256,
            "the shared mount must prove the high-minor shape, got {}:{}",
            shared_dev.major,
            shared_dev.minor
        );
        assert!(
            mount_super_options_for_tmpfs_device(&table, shared_dev.major, shared_dev.minor)
                .is_some(),
            "the observer must see the shared superblock"
        );
        let twin_stat = twin.metadata().expect("twin stat");
        let twin_dev = scopekit_identity::dev::StatDev::from_word(twin_stat.dev()).decode();
        assert!(
            mount_super_options_for_tmpfs_device(&table, twin_dev.major, twin_dev.minor).is_none(),
            "no observer row may share the twin superblock"
        );
        // The verdicts: the clone-mount file keeps unique inodes
        // through its shared superblock; the genuinely foreign twin
        // still fails closed.
        assert!(
            file_inodes_are_unique(&shared),
            "a clone-mount tmpfs file names one file per (device, inode)"
        );
        assert!(
            file_inodes_are_unique(&observer),
            "the observer-side open stays unique"
        );
        assert!(
            !file_inodes_are_unique(&twin),
            "a genuinely foreign superblock still fails closed"
        );
        // The veto inputs above the verdict: the clone-side pin matches
        // itself (reflexivity the join's member check assumes) and
        // merges with the observer-side pin of the same file.
        let key = ObjectKey {
            device: shared_dev,
            inode: observer.metadata().expect("stat").ino(),
        };
        let spelling = file_path.to_str().expect("utf8 file").to_owned();
        let pin_file = |file: std::fs::File, mount_id: u64, prearm: bool| -> Entry {
            let metadata = file.metadata().expect("pin stat");
            let raw = if prearm {
                RawObjectInstance::prearm(key, spelling.clone()).expect("prearm raw")
            } else {
                RawObjectInstance::scanned(&module(key), key, &spelling).expect("scan raw")
            };
            Entry {
                mapping: MappingFileKey {
                    mount_id,
                    device_major: shared_dev.major,
                    device_minor: shared_dev.minor,
                    inode: key.inode,
                },
                raw,
                fd_dev: metadata.dev(),
                pin: pin_of(&file).expect("pin"),
                proof: FileProof::new(pin_of(&file).expect("pin")),
                file: TableHandle::for_test(std::sync::Arc::new(file)),
                mapped: None,
                path: spelling.clone(),
                sha256: "clone-mount-test-digest".to_owned(),
                build_id: None,
                abi: ElfAbi::Lp64,
                exports: std::sync::Arc::from(Vec::new()),
                function_starts: std::sync::Arc::from(Vec::new()),
                getter_present: false,
                witness_fault: false,
                overlay: false,
                pre_copy_up: false,
                collapsed: false,
                probed_maps_unproven: false,
                probed_maps_key: None,
                last_ok_ns: std::cell::Cell::new(None),
                changed: std::cell::Cell::new(false),
                detected_ns: std::cell::Cell::new(None),
            }
        };
        let clone_pin = pin_file(shared, shared_mid, true);
        assert!(
            ordinary_identity_equal(&clone_pin, &clone_pin),
            "a clone-mount pin matches itself"
        );
        let observer_pin = pin_file(observer, observer_mid, false);
        assert!(
            ordinary_identity_equal(&clone_pin, &observer_pin),
            "the clone-mount pin merges with the observer-side pin"
        );
        let mut pins = PinnedObjects::empty();
        let mut skipped = Vec::new();
        let first = pins.insert_entry(clone_pin, &mut skipped);
        assert!(first.is_some(), "the clone pin files");
        let second = pins.insert_entry(observer_pin, &mut skipped);
        assert!(second.is_some(), "the observer pin files, never rejects");
        assert_eq!(
            pins.by_id.len(),
            1,
            "same-file cross-mount pins merge into one object"
        );
        assert!(skipped.is_empty(), "the merge files no gap: {skipped:?}");
        drop(pins);
        // Release the child, then prove nothing leaked: it exits
        // clean, the tmpfs unmounts, and the twin mount never escapes
        // the child's namespace.
        assert_eq!(
            unsafe { libc::write(done[1], [1u8].as_ptr().cast(), 1) },
            1,
            "release the child"
        );
        unsafe {
            libc::close(done[1]);
        }
        let mut status = 0 as libc::c_int;
        assert_eq!(
            unsafe { libc::waitpid(child, &mut status, 0) },
            child,
            "reap the child"
        );
        assert!(
            libc::WIFEXITED(status) && libc::WEXITSTATUS(status) == 0,
            "the child exits clean, status {status}"
        );
        drop(_mnts_guard);
        let table = std::fs::read_to_string("/proc/self/mountinfo").expect("observer table");
        let spam_prefix = format!("{}/spam", dir.path().to_str().expect("utf8 cell dir"));
        assert!(
            !table.lines().any(|line| line
                .split_whitespace()
                .nth(4)
                .is_some_and(|mount| mount.starts_with(&spam_prefix))),
            "every spam tmpfs unmounts"
        );
        let mnt2_spelling = mnt2.to_str().expect("utf8 mnt2");
        assert!(
            !table.contains(mnt2_spelling),
            "the twin mount never escapes the child namespace"
        );
    }

    #[test]
    fn inode_uniqueness_classification_counts_as_a_provider_metadata_read() {
        // The `fstatfs` behind the uniqueness verdict reads provider
        // metadata, so the twins' no-provider-I/O proof must observe it.
        // (RED: unobserved before the tag.)
        use std::cell::Cell;
        use std::rc::Rc;
        let file = std::fs::File::open("/bin/sh").unwrap();
        let reads = Rc::new(Cell::new(0u32));
        let reads_in = Rc::clone(&reads);
        provider_metadata_read_test::observe(
            move |_post_sample| reads_in.set(reads_in.get() + 1),
            || {
                let _ = file_inodes_are_unique(&file);
            },
        );
        assert_eq!(
            reads.get(),
            1,
            "the fstatfs classification must be observed"
        );
    }

    #[test]
    fn overlay_canonicalization_remaps_existing_view_claims() {
        let a = module(overlay(102));
        let mut pinned = pins(&[(overlay(102), SHA, 1)]);
        own_all_raws(&mut pinned);
        reconcile_scanned_modules(std::slice::from_ref(&a), &mut pinned);

        let b = module(overlay(104));
        let mut incoming = pins(&[(overlay(104), SHA, 1)]);
        own_all_raws(&mut incoming);
        reconcile_scanned_modules(std::slice::from_ref(&b), &mut incoming);
        pinned.absorb(incoming);

        let modules = [a, b];
        reconcile_scanned_modules(&modules, &mut pinned);
        for module in modules {
            let claims = pinned.view_claims(module.view).expect("view claims");
            assert!(
                claims
                    .tables
                    .iter()
                    .chain(claims.targets.iter().map(|(id, _)| id))
                    .chain(&claims.pins)
                    .all(|id| pinned.by_id.contains_key(id)),
                "view {:?} retained a removed pre-collapse ID: {claims:?}",
                module.view
            );
        }
    }

    /// Models the measured common case: two containers from one image layer expose
    /// matching overlay metadata under different anonymous devices. Two slots caused
    /// doubled counts in the live lane; one slot restores its exact count oracle, but
    /// the unit predicate cannot prove physical identity and must publish uncertainty.
    #[test]
    fn common_shared_overlay_layer_is_one_module_and_one_slot_with_uncertainty() {
        let modules = vec![module(overlay(104)), module(overlay(102))];
        let mut pinned = pins(&[(overlay(104), SHA, 1), (overlay(102), SHA, 1)]);
        own_all_raws(&mut pinned);

        let (modules, collapsed, uncertainty) = reconcile_scanned_modules(&modules, &mut pinned);
        assert_eq!(collapsed, 1);
        assert_eq!(uncertainty.len(), 1, "{uncertainty:?}");
        assert!(uncertainty[0].subject.starts_with(PATH), "{uncertainty:?}");
        assert!(
            uncertainty[0]
                .reason
                .contains("cannot prove physical identity"),
            "{uncertainty:?}"
        );
        let plan = crate::plan::build_from_reconciled_modules(&modules);
        assert_eq!(plan.slots.len(), 1, "{:?}", plan.slots);
        assert_eq!(plan.modules.len(), 1, "{:?}", plan.modules);
        // One module reached by two mounts is not two modules claiming one target:
        // the slot keeps its semantics and the capture stays attributed.
        assert_eq!(plan.slots[0].module_ids.len(), 1);
        // Task 1.3: the unlinked table's ordinal label is gated to `unknown`,
        // and an unnamed slot cannot resolve one descriptor.
        assert_eq!(plan.slots[0].names, ["unknown"]);
        assert!(plan.slots[0].semantic_ambiguous);
        assert_eq!(plan.module_ambiguous, 0);
        assert_eq!(
            plan.entries_seen, 1,
            "duplicate view claims stay in ownership, not public table cardinality"
        );
        assert_eq!(plan.modules[0].tables.len(), 1);
        assert_eq!(plan.surfaces.len(), 1);
        // Every plan reference is a capture-local pin ID; attach has no raw-key or
        // pathname fallback.
        assert!(pinned.attach_path_for(plan.slots[0].object).is_ok());
        assert!(pinned.attach_path_for(plan.modules[0].object).is_ok());
        assert_eq!(
            pinned
                .view_claims(ProcessViewId::for_test(102))
                .expect("first view")
                .targets
                .len(),
            1
        );
        assert_eq!(
            pinned
                .view_claims(ProcessViewId::for_test(104))
                .expect("second view")
                .targets
                .len(),
            1
        );
    }

    /// Two mounts of two byte-identical filesystem images (squashfs, erofs, iso, a
    /// loop-mounted ext4) are two superblocks — two devices — holding two genuinely
    /// distinct kernel inodes that carry the image's inode number, size and ctime
    /// *verbatim*. Every content conjunct is satisfied by construction rather than by
    /// coincidence, so nothing about the bytes can separate them; a uprobe on one does
    /// not fire for the other, and merging them silently drops the second mount's calls.
    /// Non-overlay classification excludes this direct-image case. It does not make
    /// the inverse claim: overlay classification still cannot prove identity.
    #[test]
    fn two_mounts_of_one_filesystem_image_are_not_merged() {
        let image = |minor| ObjectKey {
            device: Device { major: 7, minor },
            inode: INODE,
        };
        let modules = vec![module(image(0)), module(image(1))];
        let mut pinned = image_pins(&[(image(0), SHA, 1), (image(1), SHA, 1)]);
        own_all_raws(&mut pinned);

        let (modules, collapsed, lost) = reconcile_scanned_modules(&modules, &mut pinned);
        assert_eq!((collapsed, lost), (0, vec![]));
        let plan = crate::plan::build_from_reconciled_modules(&modules);
        assert_eq!(plan.slots.len(), 2, "{:?}", plan.slots);
        assert_eq!(plan.modules.len(), 2, "{:?}", plan.modules);
    }

    /// Hooks for a named provider are for what its path names.
    #[test]
    fn a_named_provider_ends_when_its_path_names_another_file() {
        let key = ObjectKey {
            device: Device { major: 8, minor: 1 },
            inode: INODE,
        };
        let dir = tempfile::tempdir().unwrap();
        let (staged, path, _file) = staged_real_pin(&dir, "provider.so", key);
        let id = staged.pinned().next().unwrap().id;
        let mut staged = staged;
        let (mut raw, _) = staged.raw_to_id.map.pop_first().unwrap();
        raw.path = path.to_str().unwrap().into();
        staged.raw_to_id.insert(raw, id);
        assert_eq!(staged.named_provider_answer(id), Ok(FileAnswer::Proven));
        let second = dir.path().join("second.so");
        std::fs::hard_link(&path, &second).unwrap();
        std::fs::remove_file(&second).unwrap();
        assert_eq!(staged.named_provider_answer(id), Ok(FileAnswer::Reading));
        std::fs::write(&second, b"another file").unwrap();
        std::fs::rename(&second, &path).unwrap();
        assert_eq!(staged.named_provider_answer(id), Ok(FileAnswer::Changed));
        assert!(staged.change_bracket(id).is_some());
    }

    /// On overlayfs the open file cannot tell which file changed: new
    /// metadata is a changed file, and nothing takes that back.
    #[test]
    fn a_changed_overlay_file_stays_changed_for_its_hooks() {
        let key = overlay(7);
        let dir = tempfile::tempdir().unwrap();
        let (mut staged, path, _file) = staged_real_pin(&dir, "provider.so", key);
        for entry in staged.by_id.values_mut() {
            entry.overlay = true;
        }
        let id = staged.pinned().next().unwrap().id;
        let mut held = staged.retain_inventory_target(id).unwrap();
        assert_eq!(held.file_answer(), Ok(FileAnswer::Proven));
        step_mtime(&path, 1_000_000);
        assert_eq!(held.file_answer(), Ok(FileAnswer::Changed));
        held.entry.repin();
        assert_eq!(held.file_answer(), Ok(FileAnswer::Changed));
        assert_eq!(held.share().file_answer(), Ok(FileAnswer::Changed));
    }

    /// A program that runs on after a package update maps "<path> (deleted)".
    /// Only the file that is held and proven answers for that, and only when
    /// the kernel says that the mapping is this file.
    #[test]
    fn a_deleted_mapping_of_a_held_file_is_that_file() {
        let key = ObjectKey {
            device: Device { major: 8, minor: 1 },
            inode: INODE,
        };
        let dir = tempfile::tempdir().unwrap();
        let (mut staged, path, file) = staged_real_pin(&dir, "provider.so", key);
        let kernel_file = StatFileId::from_metadata(&file.metadata().unwrap());
        const EXT4: u64 = 0xef53;
        const FUSE: u64 = 0x6573_5546;
        const NINE_P: u64 = 0x0102_1997;
        let shown = |fs_magic| {
            Some(MappedFile {
                identity: kernel_file,
                fs_magic,
            })
        };
        for entry in staged.by_id.values_mut() {
            entry.overlay = false;
            entry.mapped = shown(Some(EXT4));
        }
        let id = staged.pinned().next().unwrap().id;
        let held = staged.retain_inventory_target(id).unwrap();
        let mut raw = held.entry.raw.clone();
        // The new link count is new metadata: the file has to be read again.
        std::fs::remove_file(&path).unwrap();
        let targets = RetainedMappedIdentities::from_targets([&held]);
        assert!(targets.held_entry(&raw, Some(kernel_file)).is_none());
        raw.path.push_str(" (deleted)");
        let entry = targets.held_entry(&raw, Some(kernel_file)).unwrap();
        assert_eq!(entry.raw, raw);
        assert_eq!(entry.ask(), Ok(FileAnswer::Reading));
        assert!(targets.held_entry(&raw, None).is_none());
        let other = StatFileId::from_metadata(&dir.path().metadata().unwrap());
        assert!(targets.held_entry(&raw, Some(other)).is_none());
        // Where a number can mean another file, the file is opened and read.
        let answers = |target: &RetainedInventoryTarget| {
            RetainedMappedIdentities::from_targets([target])
                .held_entry(&raw, Some(kernel_file))
                .is_some()
        };
        for magic in [Some(FUSE), Some(NINE_P), None] {
            let mut target = held.share();
            target.entry.mapped = shown(magic);
            assert!(!answers(&target), "{magic:?}");
        }
        let mut target = held.share();
        target.entry.collapsed = true;
        assert!(!answers(&target));
        assert!(answers(&held));
        held.changed.set(true);
        assert!(!answers(&held));
    }
