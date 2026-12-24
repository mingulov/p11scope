
#[test]
fn btf_scan_rejects_malformed_blobs() {
    let good = seq_info_fixture(true, true, false);
    let mut bad_magic = good.clone();
    bad_magic[0] = 0x00;
    assert!(matches!(
        btf_has_struct_member(&bad_magic, TASK_VMA_INFO_STRUCT, "mm"),
        Err(BtfScanError::BadMagic)
    ));
    assert!(matches!(
        btf_has_struct_member(&good[..10], TASK_VMA_INFO_STRUCT, "mm"),
        Err(BtfScanError::TooShort)
    ));
    let mut bad_version = good.clone();
    bad_version[2] = 0x09;
    assert!(matches!(
        btf_has_struct_member(&bad_version, TASK_VMA_INFO_STRUCT, "mm"),
        Err(BtfScanError::BadHeader)
    ));
    let mut flagged = good.clone();
    flagged[3] = 0x01;
    assert!(matches!(
        btf_has_struct_member(&flagged, TASK_VMA_INFO_STRUCT, "mm"),
        Err(BtfScanError::BadHeader)
    ));
    assert_eq!(
        check_kernel_identity_btf(&flagged),
        Err(KernelDeny::FixMissing),
        "a flagged blob denies"
    );
    let truncated = &good[..good.len() - 8];
    assert!(matches!(
        btf_has_struct_member(truncated, TASK_VMA_INFO_STRUCT, "mm"),
        Err(BtfScanError::Truncated | BtfScanError::BadString(_))
    ));
    let mut bad_kind = good.clone();
    // The struct header info word sits 4 bytes into the type
    // section (after the INT's 16 bytes): force an unknown kind.
    let info_at = 24 + 16 + 4;
    bad_kind[info_at + 3] = 0x1F;
    assert!(matches!(
        btf_has_struct_member(&bad_kind, TASK_VMA_INFO_STRUCT, "mm"),
        Err(BtfScanError::UnknownKind(31))
    ));
}

#[test]
fn kernel_deny_labels_match_section_7() {
    assert_eq!(KernelDeny::FixMissing.label(), "kernel_fix_missing");
    assert_eq!(KernelDeny::NoTaskIterPidfd.label(), "no_task_iter_pidfd");
    assert_eq!(KernelDeny::NoBtf("gone".to_owned()).label(), "no_btf");
    let reason = KernelDeny::FixMissing.reason();
    assert!(
        reason.contains("kernel_fix_missing") && reason.contains("7ff94f276f8e"),
        "the fix text names the upstream commit, got {reason:?}"
    );
    assert!(
        !reason.contains("uname"),
        "the deny vocabulary never mentions uname, got {reason:?}"
    );
}

#[test]
fn kernel_deny_gate_matrix() {
    assert!(
        check_kernel_identity_btf(&seq_info_fixture(true, true, false)).is_ok(),
        "mm + attach func allows"
    );
    assert!(
        check_kernel_identity_btf(&seq_info_fixture(true, false, true)).is_ok(),
        "mm + task-type enum allows (pid_fd fallback witness)"
    );
    assert!(
        matches!(
            check_kernel_identity_btf(&seq_info_fixture(false, true, false)),
            Err(KernelDeny::FixMissing)
        ),
        "task-only struct denies even with the attach func"
    );
    assert!(
        matches!(
            check_kernel_identity_btf(&seq_info_fixture(true, false, false)),
            Err(KernelDeny::NoTaskIterPidfd)
        ),
        "mm without any pid_fd witness denies"
    );
    assert!(
        matches!(
            check_kernel_identity_btf(&[0u8; 64]),
            Err(KernelDeny::FixMissing)
        ),
        "an unscannable blob denies as fix-missing (fail closed)"
    );
}

#[test]
fn kernel_deny_never_consults_uname() {
    // Closure-wide: the deny path lives in the loader/probe
    // children, not the facade.
    let source = crate::test_support::split_sources::production("src/attach/identity_iter.rs");
    // Split spellings: the token list itself must not contain the
    // tokens it forbids.
    let tokens = [
        concat!("libc::", "uname"),
        concat!("uts", "name"),
        concat!("Uts", "Name"),
        concat!("gethost", "name"),
        concat!("/proc/", "version"),
    ];
    for token in tokens {
        assert!(
            !source.contains(token),
            "the deny path must never consult {token:?}"
        );
    }
}

#[test]
fn kernel_deny_host_btf_is_eligible() {
    match std::fs::read(VMLINUX_BTF_PATH) {
        Ok(bytes) => assert!(
            check_kernel_identity_btf(&bytes).is_ok(),
            "gate hosts (6.1.8+/6.2+) carry the mm fix; deny paths are pinned by fixtures and guest cells"
        ),
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => {
            assert!(
                matches!(read_vmlinux_btf(), Err(KernelDeny::NoBtf(_))),
                "missing BTF denies as no_btf"
            );
        }
        Err(error) => panic!("host BTF unreadable: {error}"),
    }
}

// -- D2c EPERM on WRONLY fds (RED-first) ----------------------------------

/// Borrow a loaded identity map's fd. Panics loudly on a missing map
/// or an unexpected variant: the object contract pins both.
#[cfg(test)]
fn loaded_map_fd<'a>(ebpf: &'a crate::bpf_maps::Ebpf, name: &str) -> BorrowedFd<'a> {
    let map = ebpf
        .map_for_test(name)
        .unwrap_or_else(|| panic!("{name} map missing from the loaded object"));
    let data = match map {
        aya::maps::Map::HashMap(data) | aya::maps::Map::Array(data) => data,
        _ => panic!("{name} map has an unexpected variant"),
    };
    data.fd().as_fd()
}

/// Raw `BPF_MAP_LOOKUP_ELEM` through `fd`. Test-only: production code
/// must never read the anchor maps (I6).
#[cfg(test)]
fn raw_map_lookup(fd: BorrowedFd<'_>, key: &[u8], value: &mut [u8]) -> io::Result<()> {
    let mut attr = MapElemAttr {
        map_fd: fd.as_raw_fd() as u32,
        reserved: 0,
        key: key.as_ptr().addr() as u64,
        value: value.as_mut_ptr().addr() as u64,
        flags: 0,
    };
    bpf(
        BPF_MAP_LOOKUP_ELEM,
        std::ptr::addr_of_mut!(attr).cast(),
        size_of::<MapElemAttr>(),
    )?;
    Ok(())
}

/// Raw `BPF_MAP_GET_NEXT_KEY` through `fd`: `None` asks for the first
/// key. Test-only (I6).
#[cfg(test)]
fn raw_map_next_key(fd: BorrowedFd<'_>, key: Option<&[u8]>, next: &mut [u8]) -> io::Result<()> {
    let mut attr = MapElemAttr {
        map_fd: fd.as_raw_fd() as u32,
        reserved: 0,
        key: key.map_or(0, |key| key.as_ptr().addr() as u64),
        value: next.as_mut_ptr().addr() as u64,
        flags: 0,
    };
    bpf(
        BPF_MAP_GET_NEXT_KEY,
        std::ptr::addr_of_mut!(attr).cast(),
        size_of::<MapElemAttr>(),
    )?;
    Ok(())
}

/// Raw `BPF_MAP_LOOKUP_AND_DELETE_ELEM` through `fd`. Test-only (I6).
/// On a WRONLY fd the permission check fires before any map-type
/// dispatch, so nothing is ever deleted here.
#[cfg(test)]
fn raw_map_lookup_and_delete(fd: BorrowedFd<'_>, key: &[u8], value: &mut [u8]) -> io::Result<()> {
    let mut attr = MapElemAttr {
        map_fd: fd.as_raw_fd() as u32,
        reserved: 0,
        key: key.as_ptr().addr() as u64,
        value: value.as_mut_ptr().addr() as u64,
        flags: 0,
    };
    bpf(
        BPF_MAP_LOOKUP_AND_DELETE_ELEM,
        std::ptr::addr_of_mut!(attr).cast(),
        size_of::<MapElemAttr>(),
    )?;
    Ok(())
}

/// Raw single-element `BPF_MAP_LOOKUP_BATCH` through `fd`, starting
/// from the beginning. Returns the filled count. Test-only (I6).
#[cfg(test)]
fn raw_map_lookup_batch(fd: BorrowedFd<'_>, keys: &mut [u8], values: &mut [u8]) -> io::Result<u32> {
    let mut out_batch = [0u8; 8];
    let mut attr = MapBatchAttr {
        in_batch: 0,
        out_batch: out_batch.as_mut_ptr().addr() as u64,
        keys: keys.as_mut_ptr().addr() as u64,
        values: values.as_mut_ptr().addr() as u64,
        count: 1,
        map_fd: fd.as_raw_fd() as u32,
        elem_flags: 0,
        flags: 0,
    };
    bpf(
        BPF_MAP_LOOKUP_BATCH,
        std::ptr::addr_of_mut!(attr).cast(),
        size_of::<MapBatchAttr>(),
    )?;
    Ok(attr.count)
}

#[cfg(test)]
fn assert_eperm(result: io::Result<()>, operation: &str, map: &str) {
    match result {
        Ok(()) => panic!("{operation} on WRONLY map {map} unexpectedly succeeded"),
        Err(error) => assert_eq!(
            error.raw_os_error(),
            Some(libc::EPERM),
            "{operation} on WRONLY map {map} must fail EPERM"
        ),
    }
}

/// D2c/I6: every syscall read through the loaded object's WRONLY
/// anchor-map fds fails with `EPERM` (F3): lookup, get-next-key,
/// lookup-and-delete, and batch lookup, on all three WRONLY maps
/// (`anchors`, `anchor_slots`, `anchor_observed`). The readable
/// `config` map is the non-vacuity control: the same syscalls there
/// succeed, proving the test issues well-formed calls. Run as root
/// with `--ignored`: the strict load fails loudly without privileges
/// and the test never passes vacuously.
#[test]
#[ignore = "privileged: WRONLY anchor fds refuse all syscall reads with EPERM"]
fn wronly_anchor_fds_refuse_reads_with_eperm() {
    let btf = aya::Btf::from_sys_fs().expect("EPERM gate requires readable host BTF");
    let loaded = load_identity_object_strict(&btf).expect("EPERM gate requires the strict load");
    // (name, key bytes, value bytes) per WRONLY map, from the object
    // contract (`identity_object_has_two_iter_programs_and_five_maps`).
    for (name, key_len, value_len) in [
        ("anchors", 8usize, 16usize),
        ("anchor_slots", 4, 8),
        ("anchor_observed", 4, 8),
    ] {
        let fd = loaded_map_fd(&loaded.ebpf, name);
        let key = vec![0u8; key_len];
        let mut value = vec![0u8; value_len];
        assert_eperm(raw_map_lookup(fd, &key, &mut value), "lookup", name);
        let mut next = vec![0u8; key_len];
        assert_eperm(raw_map_next_key(fd, None, &mut next), "get_next_key", name);
        assert_eperm(
            raw_map_lookup_and_delete(fd, &key, &mut value),
            "lookup_and_delete",
            name,
        );
        let mut batch_keys = vec![0u8; key_len];
        let mut batch_values = vec![0u8; value_len];
        match raw_map_lookup_batch(fd, &mut batch_keys, &mut batch_values) {
            Ok(count) => panic!("batch lookup on WRONLY map {name} filled {count}"),
            Err(error) => assert_eq!(
                error.raw_os_error(),
                Some(libc::EPERM),
                "batch lookup on WRONLY map {name} must fail EPERM"
            ),
        }
    }
    // Non-vacuity control: the readable `config` ARRAY (key 4, one entry) answers the same
    // calls. The kernel copies the whole `IdentityConfig` (40 bytes): never a shorter buffer.
    let config = loaded_map_fd(&loaded.ebpf, "config");
    let key = [0u8; 4];
    let mut value = [0u8; size_of::<IdentityConfig>()];
    raw_map_lookup(config, &key, &mut value).expect("readable-map lookup succeeds");
    let mut next = [0xFFu8; 4];
    raw_map_next_key(config, None, &mut next).expect("readable-map next-key succeeds");
    assert_eq!(next, [0, 0, 0, 0], "the first (only) config key is 0");
    let mut batch_keys = [0u8; 4];
    let mut batch_values = [0u8; size_of::<IdentityConfig>()];
    let filled = raw_map_lookup_batch(config, &mut batch_keys, &mut batch_values)
        .expect("readable-map batch lookup succeeds");
    assert_eq!(filled, 1, "the one config entry is returned");
}

// -- D2c arena + functional probe (RED-first) ------------------------------

#[cfg(test)]
fn probe_tempdir() -> tempfile::TempDir {
    let dir = tempfile::tempdir().expect("probe tempdir");
    std::fs::set_permissions(
        dir.path(),
        std::os::unix::fs::PermissionsExt::from_mode(0o700),
    )
    .expect("chmod 0700");
    dir
}

/// Own-VMA shapes overlapping `[base, base + len)`: `(start, end,
/// perms, path)` per line, in maps order.
#[cfg(test)]
fn own_reservation_shape(base: u64, len: u64) -> Vec<(u64, u64, String, String)> {
    let maps = std::fs::read_to_string("/proc/self/maps").expect("read own maps");
    let mut shape = Vec::new();
    for line in maps.lines() {
        let mut fields = line.split_whitespace();
        let range = fields.next().unwrap_or("");
        let perms = fields.next().unwrap_or("").to_owned();
        let (start, end) = range.split_once('-').unwrap_or(("0", "0"));
        let start = u64::from_str_radix(start, 16).unwrap_or(0);
        let end = u64::from_str_radix(end, 16).unwrap_or(0);
        if start < base + len && end > base {
            let path = fields.nth(3).unwrap_or("").to_owned();
            shape.push((start, end, perms, path));
        }
    }
    shape
}

#[test]
fn anchor_arena_maps_and_releases_slots() {
    let dir = probe_tempdir();
    let file = dir.path().join("anchor-a");
    let content: Vec<u8> = (0..4096u32).map(|i| (i % 251) as u8).collect();
    std::fs::write(&file, &content).expect("write anchor file");
    let arena = AnchorArena::reserve(4).expect("reserve 4 slots");
    assert_eq!(arena.base() & (PAGE_GRANULE - 1), 0, "page-aligned base");
    assert_eq!(arena.len(), 4 * ANCHOR_STRIDE);
    assert_eq!(arena.slot_page(1), Some(arena.base() + ANCHOR_STRIDE));
    assert_eq!(arena.slot_page(4), None);
    let opened = std::fs::File::open(&file).expect("open anchor file");
    arena.map_slot(1, opened.as_fd()).expect("map slot 1");
    // The mapped bytes are readable at the slot page.
    let slot = arena.slot_page(1).expect("slot 1 page");
    let bytes = unsafe { std::slice::from_raw_parts(slot as *const u8, 4096) };
    assert_eq!(bytes, content.as_slice(), "the slot page shows the file");
    // The no-merge shape: the slot page stands exactly alone. Its
    // guard neighbours may merge OUTWARD with adjacent compatible
    // VMAs (parallel tests mmap constantly, and the kernel is free
    // to coalesce at the reservation edges), but neither the prot
    // nor the file backing lets anything merge ACROSS the slot page:
    // the lines beside it always end/start exactly at its bounds.
    let shape = own_reservation_shape(arena.base(), arena.len());
    let slot_line = shape
        .iter()
        .find(|(start, end, _, _)| *start == slot && *end == slot + 4096)
        .unwrap_or_else(|| panic!("the slot page stands alone, got {shape:?}"));
    assert_eq!(slot_line.2, "r--p");
    assert_eq!(slot_line.3, file.to_string_lossy());
    let slot_at = shape
        .iter()
        .position(|line| line.0 == slot)
        .expect("slot line position");
    if slot_at > 0 {
        assert_eq!(shape[slot_at - 1].1, slot, "the guard ends at the slot");
        assert_eq!(shape[slot_at - 1].2, "---p");
    }
    if slot_at + 1 < shape.len() {
        assert_eq!(
            shape[slot_at + 1].0,
            slot + 4096,
            "the guard starts after the slot"
        );
        assert_eq!(shape[slot_at + 1].2, "---p");
    }
    // The arena's config validates for a 2-slot pass.
    let config = arena.config(7, 2, 1234);
    assert_eq!(config.generation, 7);
    assert_eq!(config.arena_base, arena.base());
    assert_eq!(config.slots, 2);
    assert_eq!(config.observer_tgid, 1234);
    validate_arena_config(&config).expect("arena config validates");
    arena.release_slot(1).expect("release slot 1");
    // Release rejoins the reservation: every overlapping line is an
    // anonymous guard again, and together they cover the whole
    // range. Outward merges are fine (see above); what matters is
    // that no file page remains and no hole opens.
    let merged = own_reservation_shape(arena.base(), arena.len());
    assert!(
        !merged.is_empty(),
        "the reservation is still mapped, got {merged:?}"
    );
    let mut covered = arena.base();
    for (start, end, perms, _) in &merged {
        assert_eq!(perms, "---p", "release restores guards, got {merged:?}");
        assert!(*start <= covered, "release leaves no hole, got {merged:?}");
        covered = covered.max(*end);
    }
    assert!(
        covered >= arena.base() + arena.len(),
        "release covers the reservation, got {merged:?}"
    );
}

#[test]
fn anchor_arena_rejects_bad_shapes() {
    assert!(AnchorArena::reserve(0).is_err(), "zero slots rejects");
    assert!(
        AnchorArena::reserve(ANCHOR_SLOTS + 1).is_err(),
        "over-cap rejects"
    );
    let full = AnchorArena::reserve(ANCHOR_SLOTS).expect("full reserve");
    assert!(full.slot_page(ANCHOR_SLOTS - 1).is_some());
    assert_eq!(full.slot_page(ANCHOR_SLOTS), None);
    let arena = AnchorArena::reserve(2).expect("reserve 2");
    let dir = probe_tempdir();
    let file = dir.path().join("f");
    std::fs::write(&file, [7u8; 64]).expect("write");
    let opened = std::fs::File::open(&file).expect("open");
    assert!(
        arena.map_slot(2, opened.as_fd()).is_err(),
        "slot == slots rejects"
    );
    assert!(
        arena.release_slot(2).is_err(),
        "release past the end rejects"
    );
    assert_eq!(arena.slot_page(2), None);
}

/// The child's reported addresses must be the starts of its three
/// `r-xp` probe-file ranges (validates the address-report channel the
/// privileged probe joins on). Unprivileged.
#[test]
fn probe_child_maps_probe_files_executable() {
    let dir = probe_tempdir();
    let fixture = write_probe_fixture(dir.path()).expect("fixture");
    let paths = [&fixture.hardlink, &fixture.b, &fixture.copy];
    let mut child =
        spawn_exec_mapping_child(&paths.map(std::path::PathBuf::from)).expect("spawn child");
    assert_eq!(child.addrs().len(), 3, "one address per mapping");
    let mut seen = std::collections::BTreeSet::new();
    for addr in child.addrs() {
        assert_eq!(addr & (PAGE_GRANULE - 1), 0, "page-aligned mapping");
        assert!(seen.insert(addr), "distinct mappings");
    }
    let maps =
        std::fs::read_to_string(format!("/proc/{}/maps", child.pid())).expect("read child maps");
    for (path, addr) in paths.iter().zip(child.addrs().iter()) {
        let mut hits = 0;
        for line in maps.lines() {
            let mut fields = line.split_whitespace();
            let range = fields.next().unwrap_or("");
            let perms = fields.next().unwrap_or("");
            let tail: Vec<&str> = fields.collect();
            if tail.last() == Some(&path.to_string_lossy().as_ref()) && perms.contains('x') {
                let (start, _) = range.split_once('-').expect("maps range");
                let start = u64::from_str_radix(start, 16).expect("maps start");
                assert_eq!(&start, addr, "reported address starts the VMA");
                hits += 1;
            }
        }
        assert_eq!(hits, 1, "exactly one exec VMA for {}", path.display());
    }
    child.reap();
}

/// A precreated `probe-a` symlink is never followed: the fixture
/// write fails and the link target keeps its bytes. Unprivileged.
#[test]
fn write_probe_fixture_rejects_symlink_fixtures() {
    let dir = probe_tempdir();
    let victim = dir.path().join("victim");
    std::fs::write(&victim, b"victim bytes").expect("write victim");
    std::os::unix::fs::symlink(&victim, dir.path().join("probe-a")).expect("plant link");
    assert!(
        write_probe_fixture(dir.path()).is_err(),
        "symlinked fixture must fail"
    );
    assert_eq!(
        std::fs::read(&victim).expect("read victim"),
        b"victim bytes",
        "the fixture write followed a precreated symlink"
    );
    assert!(
        std::fs::symlink_metadata(dir.path().join("probe-a"))
            .expect("stat link")
            .is_symlink(),
        "the planted link was replaced"
    );
}

/// A precreated regular `probe-b` is never truncated: exclusive
/// creation fails and the existing bytes survive. Unprivileged.
#[test]
fn write_probe_fixture_rejects_precreated_files() {
    let dir = probe_tempdir();
    let squatter = dir.path().join("probe-b");
    std::fs::write(&squatter, b"squatter bytes").expect("write squatter");
    assert!(
        write_probe_fixture(dir.path()).is_err(),
        "precreated fixture must fail"
    );
    assert_eq!(
        std::fs::read(&squatter).expect("read squatter"),
        b"squatter bytes",
        "the fixture write truncated a precreated file"
    );
}

/// A symlinked fixture directory is never descended into: the write
/// fails without touching the link target. Unprivileged.
#[test]
fn write_probe_fixture_rejects_symlinked_dir() {
    let dir = probe_tempdir();
    let target = dir.path().join("real");
    std::fs::create_dir(&target).expect("create target");
    let link = dir.path().join("linked");
    std::os::unix::fs::symlink(&target, &link).expect("plant dir link");
    assert!(
        write_probe_fixture(&link).is_err(),
        "symlinked dir must fail"
    );
    assert!(
        std::fs::read_dir(&target)
            .expect("read target")
            .next()
            .is_none(),
        "the fixture write descended into a symlinked dir"
    );
}

/// The strict-load FD cost pins the object surface: one fd per `.maps`
/// definition plus one per `iter/task_vma` program, plus the two
/// cloned program fds [`StrictIdentity`] retains, plus the one shared
/// BTF fd aya retains through program data. Any map/program added to
/// `vma_identity.c` must update the reservation first.
#[test]
fn strict_load_fd_cost_matches_object() {
    let root = std::path::Path::new(env!("CARGO_MANIFEST_DIR"));
    let source = std::fs::read_to_string(root.join("crates/ebpf/native/vma_identity.c"))
        .expect("read vma_identity.c");
    let maps = source.matches("SEC(\".maps\")").count();
    let programs = source.matches("SEC(\"iter/task_vma\")").count();
    // The shared BTF fd is verifiable without privileges: the embedded
    // object carries non-empty BTF, and aya loads it into the kernel
    // and retains the fd in every program's data (one distinct fd via
    // `Arc`), failing `iter` loads when that BTF load fails — so a
    // successful strict load holds it.
    let object = aya_obj::Object::parse(IDENTITY_OBJECT).expect("parse identity object");
    let has_btf = object
        .btf
        .as_ref()
        .is_some_and(|btf| !btf.to_bytes().is_empty());
    assert!(
        has_btf,
        "identity object carries BTF, so strict load retains the shared BTF fd"
    );
    assert_eq!(
        STRICT_LOAD_RETAINED_FDS,
        maps + programs + 2 + 1,
        "strict load retains one fd per map/program plus 2 clones plus the shared BTF fd: {maps} maps, {programs} programs"
    );
    // The probe transients are the 2 anchor files, the observer pidfd,
    // and one attach link plus its iterator (runs are sequential). The
    // fork pipe's read end closes before the first iterator runs, so it
    // is not part of the peak.
    assert_eq!(
        FUNCTIONAL_PROBE_TRANSIENT_FDS, 5,
        "probe peak is 2 anchor files + pidfd + link + iter; the fork pipe closes first"
    );
    assert_eq!(
        SESSION_SETUP_PEAK_FDS,
        STRICT_LOAD_RETAINED_FDS + FUNCTIONAL_PROBE_TRANSIENT_FDS + 1,
        "setup peak is the probe load plus probe transients plus the fork/BTF spare"
    );
    assert_eq!(
        SESSION_SETUP_PEAK_FDS, 16,
        "the setup peak stays 16 (10 + 5 + 1), conservative for the traced path"
    );
}

/// The nested probe must not hold the observer pidfd and the child
/// pidfd at once (6 transient fds vs the pinned 5): the observer
/// pidfd closes before the child pidfd opens. A source-order pin —
/// the peak has no other unprivileged observable; the privileged
/// nested probe cell runs the reordered lines live.
#[test]
fn nested_probe_closes_the_observer_pidfd_before_the_child_pidfd() {
    let production = crate::test_support::split_sources::production("src/attach/identity_iter.rs");
    let body = production
        .split_once("pub fn run_functional_probe(")
        .expect("probe fn exists")
        .1;
    let close = body.find("drop(pidfd)").expect("observer pidfd closes");
    let open = body
        .find("open_pidfd(child.pid())")
        .expect("child pidfd opens");
    assert!(
        close < open,
        "the observer pidfd must close before the child pidfd opens"
    );
}

/// §6.5 on the host: a hard link to an anchored file reads back its
/// slot, a byte-identical copy reads NONE, and a stale generation
/// reads NONE everywhere (the `gen`-check probe). Run as root with
/// `--ignored`.
#[test]
#[ignore = "privileged: functional probe proves hardlink-match vs copy-NONE"]
fn functional_probe_proves_hardlink_match_and_copy_none() {
    ensure_kernel_identity_btf().expect("the probe needs an eligible kernel");
    let btf = aya::Btf::from_sys_fs().expect("readable host BTF");
    let mut loaded = load_identity_object_strict(&btf).expect("strict load");
    let dir = probe_tempdir();
    let report = run_functional_probe(dir.path(), &mut loaded, 1).expect("probe runs");
    assert_eq!(
        report.anchor_outcomes,
        vec![(0, AnchorOutcome::Ok), (1, AnchorOutcome::Ok)],
        "both slots install exactly once"
    );
    assert_eq!(report.hardlink_verdict, TargetVerdict::Slot(0));
    assert_eq!(report.second_verdict, TargetVerdict::Slot(1));
    assert_eq!(report.copy_verdict, TargetVerdict::Unmatched);
    // Numbering-aware like `probe_succeeded`: the nested run proves
    // the single emitter is the child by pidfd construction, while
    // its initial-namespace tgid is unknowable to compare by number.
    if crate::pidns::numbering().agrees() {
        assert_eq!(
            report.pids_seen,
            vec![report.child_pid],
            "only the child emits"
        );
    } else {
        assert_eq!(report.pids_seen.len(), 1, "only the child emits");
    }
    assert_eq!(
        report.child_unmatched_count + 2,
        report.child_record_count,
        "only the two anchored ranges match; every inherited VMA is NONE"
    );
    assert!(report.demoted_pids.is_empty(), "no conflicting duplicates");
    assert!(report.stale_unmatched, "the stale generation reads NONE");
    eprintln!(
        "W3-2 functional probe: child {} emitted {} records ({} NONE), \
             hardlink=slot0 second=slot1 copy=NONE stale=all-NONE",
        report.child_pid, report.child_record_count, report.child_unmatched_count,
    );
}

/// The functional probe under a nested PID namespace: BPF numbers
/// tasks in the initial namespace while the observer numbers them
/// in its own, so the probe must translate (kind observers run
/// nested). Forks, enters a fresh pid/mount namespace pair with a
/// fresh /proc (the `unshare -pf --mount-proc` shape, without the
/// binary), re-execs this binary to run the inner probe there, and
/// asserts the inner positive ran (exit 0 plus `1 passed`, never a
/// zero-match pass). Run as root with `--ignored`.
#[test]
#[ignore = "privileged: functional probe passes in a nested pid namespace"]
fn functional_probe_passes_in_nested_pid_namespace() {
    use std::ffi::CString;
    use std::io::Read;
    use std::os::unix::ffi::OsStrExt;
    use std::os::unix::io::FromRawFd;
    let exe = std::env::current_exe().expect("own test binary");
    let args = [
        CString::new(exe.as_os_str().as_bytes()).expect("exe has no nul"),
        CString::new("--exact").unwrap(),
        CString::new(
            "attach::identity_iter::tests::functional_probe_proves_hardlink_match_and_copy_none",
        )
        .unwrap(),
        CString::new("--ignored").unwrap(),
        CString::new("--test-threads=1").unwrap(),
        CString::new("--nocapture").unwrap(),
    ];
    let mut argv: Vec<*const libc::c_char> = args.iter().map(|arg| arg.as_ptr()).collect();
    argv.push(std::ptr::null());
    let mut pipe = [0 as libc::c_int; 2];
    // SAFETY: out-param pipe pair; the parent closes the write end
    // after forking and reads the read end to EOF.
    assert_eq!(unsafe { libc::pipe(pipe.as_mut_ptr()) }, 0, "pipe works");
    // SAFETY: the child only calls async-signal-safe libc, then
    // re-execs or exits with a distinct status; all CStrings were
    // built before forking. The parent waits below.
    let pid = unsafe { libc::fork() };
    assert!(pid >= 0, "fork for the nested probe runner");
    if pid == 0 {
        nested_probe_child(pipe[1], &argv);
    }
    // SAFETY: our own pipe write end; closing first lets EOF arrive
    // when the re-exec'd grandchild exits.
    assert_eq!(unsafe { libc::close(pipe[1]) }, 0, "close our write end");
    // SAFETY: our own pipe read end, owned from here to EOF.
    let mut reader = unsafe { std::fs::File::from_raw_fd(pipe[0]) };
    let mut output = Vec::new();
    reader.read_to_end(&mut output).expect("read inner output");
    let mut status: libc::c_int = 0;
    // SAFETY: waiting for our own forked child.
    let waited = unsafe { libc::waitpid(pid, &mut status, 0) };
    assert_eq!(waited, pid, "reap the nested probe runner");
    let text = String::from_utf8_lossy(&output);
    assert!(
        libc::WIFEXITED(status) && libc::WEXITSTATUS(status) == 0,
        "inner probe passed nested (runner status {status}): {text}"
    );
    assert!(
        text.contains("test result: ok. 1 passed; 0 failed"),
        "the inner positive ran (not a zero-match pass): {text}"
    );
}

/// Child side of the nested probe runner: enter a fresh PID
/// namespace, fork the grandchild into it, and exit with the
/// grandchild's status (70 for a setup failure). Async-signal-safe
/// only: no allocation, no locks, `_exit` on every path. Call only
/// in the post-fork child.
fn nested_probe_child(write_fd: libc::c_int, argv: &[*const libc::c_char]) -> ! {
    unsafe {
        if libc::unshare(libc::CLONE_NEWPID) != 0 {
            libc::_exit(70);
        }
        let pid = libc::fork();
        if pid < 0 {
            libc::_exit(70);
        }
        if pid == 0 {
            // Grandchild: fresh mount namespace, private mounts, a
            // /proc bound to the new PID namespace, then re-exec.
            if libc::unshare(libc::CLONE_NEWNS) != 0 {
                libc::_exit(70);
            }
            if libc::mount(
                std::ptr::null(),
                c"/".as_ptr(),
                std::ptr::null(),
                libc::MS_REC | libc::MS_PRIVATE,
                std::ptr::null(),
            ) != 0
            {
                libc::_exit(70);
            }
            if libc::mount(
                c"proc".as_ptr(),
                c"/proc".as_ptr(),
                c"proc".as_ptr(),
                0,
                std::ptr::null(),
            ) != 0
            {
                libc::_exit(70);
            }
            if libc::dup2(write_fd, libc::STDOUT_FILENO) < 0
                || libc::dup2(write_fd, libc::STDERR_FILENO) < 0
            {
                libc::_exit(70);
            }
            libc::execv(argv[0], argv.as_ptr());
            libc::_exit(70);
        }
        // Close our copy of the write end so the parent sees EOF
        // when the grandchild exits.
        libc::close(write_fd);
        let mut status: libc::c_int = 0;
        if libc::waitpid(pid, &mut status, 0) != pid {
            libc::_exit(70);
        }
        if libc::WIFEXITED(status) {
            libc::_exit(libc::WEXITSTATUS(status));
        }
        libc::_exit(70);
    }
}

// -- D2c cost substrate (RED-first) ----------------------------------------

#[test]
fn pause_children_spawn_alive_and_reap() {
    let mut children = spawn_pause_children(4).expect("spawn 4");
    assert_eq!(children.len(), 4);
    for child in &children {
        assert!(child.addrs().is_empty(), "pause children report nothing");
        // SAFETY: signal-0 existence probe on our own live child.
        let alive = unsafe { libc::kill(child.pid() as libc::pid_t, 0) };
        assert_eq!(alive, 0, "child {} is alive", child.pid());
    }
    for child in &mut children {
        child.reap();
    }
    for child in &children {
        // SAFETY: the reaped pid is gone (a reused pid here would
        // need a fork in the microseconds since `waitpid`).
        let gone = unsafe { libc::kill(child.pid() as libc::pid_t, 0) };
        assert_ne!(gone, 0, "child {} is reaped", child.pid());
    }
}

/// A mapping child must die with its spawner: without the
/// parent-death arm it parks in `pause()` forever after reporting
/// once its spawner is gone. A helper thread plays the spawner;
/// only the arm can kill the forgotten child.
#[test]
fn exec_mapping_child_dies_with_spawning_thread() {
    // The mapped fixture stays alive until the test ends.
    let (recorded, _dir) = std::thread::spawn(|| {
        let dir = probe_tempdir();
        let fixture = write_probe_fixture(dir.path()).expect("fixture");
        let paths = [&fixture.hardlink, &fixture.b, &fixture.copy];
        let child = spawn_exec_mapping_child(&paths.map(std::path::PathBuf::from))
            .expect("the mapping child spawns");
        let pid = child.pid();
        let start =
            crate::process::process_start_time(pid).expect("the mapping child has a start time");
        let recorded = vec![(pid, start)];
        std::mem::forget(child);
        (recorded, dir)
    })
    .join()
    .expect("the spawner thread joins");
    let survivors =
        crate::fixture_guard::poll_descendants_gone(&recorded, std::time::Duration::from_secs(2));
    crate::fixture_guard::cleanup_descendants(&recorded);
    assert!(
        survivors.is_empty(),
        "the mapping child {recorded:?} outlived its spawner"
    );
}

/// Pause children must die with their spawner: without the
/// parent-death arm they park in `pause()` forever once their
/// spawner is gone. A helper thread plays the spawner; only the
/// arm can kill the forgotten children.
#[test]
fn pause_children_die_with_spawning_thread() {
    let recorded = std::thread::spawn(|| {
        let children = spawn_pause_children(2).expect("spawn 2");
        let mut recorded = Vec::with_capacity(children.len());
        for child in &children {
            let start = crate::process::process_start_time(child.pid())
                .expect("the pause child has a start time");
            recorded.push((child.pid(), start));
        }
        std::mem::forget(children);
        recorded
    })
    .join()
    .expect("the spawner thread joins");
    let survivors =
        crate::fixture_guard::poll_descendants_gone(&recorded, std::time::Duration::from_secs(2));
    crate::fixture_guard::cleanup_descendants(&recorded);
    assert!(
        survivors.is_empty(),
        "the pause children {recorded:?} outlived their spawner"
    );
}
