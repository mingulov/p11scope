
use super::fixture::*;
use super::*;

fn watched(path: &Path, soname: &[u8]) -> WatchedProvider {
    let (dev, ino) = record_identity_of(path);
    WatchedProvider {
        path: path.to_path_buf(),
        soname: soname.to_vec(),
        dev,
        ino,
    }
}

fn analyzed(
    dir: &Path,
    watched: Vec<WatchedProvider>,
    exe: &Path,
    libs: &[&Path],
) -> (StaticHint, ExtensiveState) {
    let mut state = ExtensiveState::new();
    state.set_enabled(true);
    state.set_watched_for_test(watched);
    state.learn_scan_path(cache_key_of(exe), exe);
    for lib in libs {
        state.learn_scan_path(cache_key_of(lib), lib);
    }
    let (dev, ino) = record_identity_of(exe);
    let hint = state.analyze_executable(dev, ino);
    let _ = dir;
    (hint, state)
}

#[test]
fn kdev_key_decodes_kernel_dev() {
    assert_eq!(
        kdev_key(0x103_00001, 802),
        ObjectKey {
            device: Device {
                major: 0x103,
                minor: 1
            },
            inode: 802
        }
    );
    assert_eq!(
        kdev_key(0, 0),
        ObjectKey {
            device: Device { major: 0, minor: 0 },
            inode: 0
        }
    );
    // Live round-trip: the recorded pair decodes back to the
    // scan-learned key on this machine's filesystem.
    let dir = tempfile::tempdir().unwrap();
    let exe = write_elf(dir.path(), "rt", &build_elf(&ElfSpec::exe(&[])));
    let (dev, ino) = record_identity_of(&exe);
    assert_eq!(kdev_key(dev, ino), cache_key_of(&exe));
    assert!(!ExeIdentity { dev, ino }.absent());
    assert!(ExeIdentity { dev: 0, ino: 0 }.absent());
}

#[test]
fn learn_scan_path_bounds_cache() {
    let mut state = ExtensiveState::new();
    state.set_enabled(true);
    // Disabled captures learn nothing (zero footprint when off).
    let mut off = ExtensiveState::new();
    let key = |inode| ObjectKey {
        device: Device { major: 8, minor: 1 },
        inode,
    };
    off.learn_scan_path(key(7), Path::new("/z"));
    assert_eq!(off.path_cache_len_for_test(), 0);
    state.learn_scan_path(key(0), Path::new("/x"));
    assert_eq!(state.path_cache_len_for_test(), 0);
    state.learn_scan_path(key(7), Path::new("/a"));
    state.learn_scan_path(key(7), Path::new("/b"));
    assert_eq!(state.path_cache_len_for_test(), 1);
    assert_eq!(state.path_cache.get(&key(7)).unwrap(), &PathBuf::from("/a"));
    for inode in 8..8 + HINT_MAX_PATH_CACHE_ENTRIES as u64 {
        state.learn_scan_path(key(inode), Path::new("/f"));
    }
    assert_eq!(state.path_cache_len_for_test(), HINT_MAX_PATH_CACHE_ENTRIES);
}

#[test]
fn elf_needed_parses_direct_entries_64() {
    let dir = tempfile::tempdir().unwrap();
    let provider = write_elf(
        dir.path(),
        "libprov.so.1",
        &build_elf(&ElfSpec::lib(b"libprov.so.1", &[])),
    );
    let exe = write_elf(
        dir.path(),
        "exe",
        &build_elf(&ElfSpec::exe(&[b"libprov.so.1"])),
    );
    let (hint, state) = analyzed(
        dir.path(),
        vec![watched(&provider, b"libprov.so.1")],
        &exe,
        &[&provider],
    );
    assert_eq!(hint, StaticHint::LinksProvider);
    assert_eq!(state.analyses_run_for_test(), 1);
    assert!(state.capture_bytes_charged_for_test() > 0);
    assert_eq!(state.verdicts_len_for_test(), 1);
}

#[test]
fn elf_needed_parses_direct_entries_32() {
    let dir = tempfile::tempdir().unwrap();
    let mut provider_spec = ElfSpec::lib(b"libprov.so.1", &[]);
    provider_spec.bits32 = true;
    provider_spec.vaddr_bias = 0x0804_8000;
    let mut exe_spec = ElfSpec::exe(&[b"libprov.so.1"]);
    exe_spec.bits32 = true;
    exe_spec.vaddr_bias = 0x0804_8000;
    let provider = write_elf(dir.path(), "libprov.so", &build_elf(&provider_spec));
    let exe = write_elf(dir.path(), "exe32", &build_elf(&exe_spec));
    let (hint, state) = analyzed(
        dir.path(),
        vec![watched(&provider, b"libprov.so.1")],
        &exe,
        &[&provider],
    );
    assert_eq!(hint, StaticHint::LinksProvider);
    assert_eq!(state.analyses_run_for_test(), 1);
}

#[test]
fn elf_needed_biased_vaddr_translates_strtab() {
    let dir = tempfile::tempdir().unwrap();
    let mut spec = ElfSpec::exe(&[b"libprov.so.1"]);
    spec.vaddr_bias = 0x400_000;
    let provider = write_elf(
        dir.path(),
        "libprov.so.1",
        &build_elf(&ElfSpec::lib(b"libprov.so.1", &[])),
    );
    let exe = write_elf(dir.path(), "exeb", &build_elf(&spec));
    let (hint, _) = analyzed(
        dir.path(),
        vec![watched(&provider, b"libprov.so.1")],
        &exe,
        &[&provider],
    );
    assert_eq!(hint, StaticHint::LinksProvider);
}

#[test]
fn elf_needed_transitive_depth2_links_provider() {
    let dir = tempfile::tempdir().unwrap();
    let provider = write_elf(
        dir.path(),
        "libprov.so.1",
        &build_elf(&ElfSpec::lib(b"libprov.so.1", &[])),
    );
    let helper = write_elf(
        dir.path(),
        "libhelper.so.1",
        &build_elf(&ElfSpec::lib(b"libhelper.so.1", &[b"libprov.so.1"])),
    );
    let exe = write_elf(
        dir.path(),
        "exe",
        &build_elf(&ElfSpec::exe(&[b"libhelper.so.1"])),
    );
    let (hint, _) = analyzed(
        dir.path(),
        vec![watched(&provider, b"libprov.so.1")],
        &exe,
        &[&provider, &helper],
    );
    assert_eq!(hint, StaticHint::LinksProvider);
}

#[test]
fn elf_needed_loader_soname_links_loader() {
    let dir = tempfile::tempdir().unwrap();
    let exe = write_elf(
        dir.path(),
        "exe",
        &build_elf(&ElfSpec::exe(&[b"libp11-kit.so.0"])),
    );
    let (hint, _) = analyzed(dir.path(), vec![], &exe, &[]);
    assert_eq!(hint, StaticHint::LinksPkcs11Loader);
}

#[test]
fn elf_needed_provider_wins_over_loader() {
    let dir = tempfile::tempdir().unwrap();
    let provider = write_elf(
        dir.path(),
        "libprov.so.1",
        &build_elf(&ElfSpec::lib(b"libprov.so.1", &[])),
    );
    let exe = write_elf(
        dir.path(),
        "exe",
        &build_elf(&ElfSpec::exe(&[b"libp11-kit.so.0", b"libprov.so.1"])),
    );
    let (hint, _) = analyzed(
        dir.path(),
        vec![watched(&provider, b"libprov.so.1")],
        &exe,
        &[&provider],
    );
    assert_eq!(hint, StaticHint::LinksProvider);
}

#[test]
fn elf_needed_unpinned_provider_name_proves_nothing() {
    let dir = tempfile::tempdir().unwrap();
    let evil = write_elf(
        dir.path(),
        "evilprov.so",
        &build_elf(&ElfSpec::lib(b"evilprov.so", &[])),
    );
    let exe = write_elf(
        dir.path(),
        "exe",
        &build_elf(&ElfSpec::exe(&[b"evilprov.so"])),
    );
    // Resolvable and well-formed, but not a watched provider.
    let (hint, _) = analyzed(dir.path(), vec![], &exe, &[&evil]);
    assert_eq!(hint, StaticHint::NoStaticLinkWithinScope);
}

#[test]
fn elf_needed_depth3_provider_ignored() {
    let dir = tempfile::tempdir().unwrap();
    let provider = write_elf(
        dir.path(),
        "libprov.so.1",
        &build_elf(&ElfSpec::lib(b"libprov.so.1", &[])),
    );
    let deep = write_elf(
        dir.path(),
        "libdeep.so",
        &build_elf(&ElfSpec::lib(b"libdeep.so", &[b"libprov.so.1"])),
    );
    let middle = write_elf(
        dir.path(),
        "libmid.so",
        &build_elf(&ElfSpec::lib(b"libmid.so", &[b"libdeep.so"])),
    );
    let exe = write_elf(
        dir.path(),
        "exe",
        &build_elf(&ElfSpec::exe(&[b"libmid.so"])),
    );
    // The provider name sits in libdeep (depth 3): out of scope,
    // so the in-scope set is complete without it.
    let (hint, _) = analyzed(
        dir.path(),
        vec![watched(&provider, b"libprov.so.1")],
        &exe,
        &[&provider, &middle, &deep],
    );
    assert_eq!(hint, StaticHint::NoStaticLinkWithinScope);
}

#[test]
fn elf_needed_cycle_terminates() {
    let dir = tempfile::tempdir().unwrap();
    let liba = write_elf(
        dir.path(),
        "liba.so",
        &build_elf(&ElfSpec::lib(b"liba.so", &[b"libb.so"])),
    );
    let libb = write_elf(
        dir.path(),
        "libb.so",
        &build_elf(&ElfSpec::lib(b"libb.so", &[b"liba.so"])),
    );
    let exe = write_elf(dir.path(), "exe", &build_elf(&ElfSpec::exe(&[b"liba.so"])));
    let (hint, _) = analyzed(dir.path(), vec![], &exe, &[&liba, &libb]);
    assert_eq!(hint, StaticHint::NoStaticLinkWithinScope);
}

#[test]
fn elf_needed_static_exe_has_no_link() {
    let dir = tempfile::tempdir().unwrap();
    let mut bytes = build_elf(&ElfSpec::exe(&[]));
    // Well-formed headers, zero program headers: no dynamic
    // section, so the in-scope needed set is empty and complete.
    bytes[56] = 0;
    bytes[57] = 0;
    let exe = write_elf(dir.path(), "static", &bytes);
    let (hint, _) = analyzed(dir.path(), vec![], &exe, &[]);
    assert_eq!(hint, StaticHint::NoStaticLinkWithinScope);
}

#[test]
fn elf_needed_dlopen_only_stays_no_static_link() {
    let dir = tempfile::tempdir().unwrap();
    let provider = write_elf(
        dir.path(),
        "libprov.so.1",
        &build_elf(&ElfSpec::lib(b"libprov.so.1", &[])),
    );
    // A dlopen-only user names only libc: the provider is
    // invisible by design, honestly negative.
    let exe = write_elf(
        dir.path(),
        "exe",
        &build_elf(&ElfSpec::exe(&[b"libc.so.6"])),
    );
    let (hint, _) = analyzed(
        dir.path(),
        vec![watched(&provider, b"libprov.so.1")],
        &exe,
        &[&provider],
    );
    // libc.so.6 is unresolvable here, so this fixture would be
    // unknown; resolve it with a stub to prove the negative.
    let _ = hint;
    let libc = write_elf(
        dir.path(),
        "libc.so.6",
        &build_elf(&ElfSpec::lib(b"libc.so.6", &[])),
    );
    let (hint, _) = analyzed(
        dir.path(),
        vec![watched(&provider, b"libprov.so.1")],
        &exe,
        &[&provider, &libc],
    );
    assert_eq!(hint, StaticHint::NoStaticLinkWithinScope);
}

#[test]
fn elf_needed_rejects_truncated_dynamic() {
    let dir = tempfile::tempdir().unwrap();
    let mut bytes = build_elf(&ElfSpec::exe(&[b"libprov.so.1"]));
    bytes.truncate(bytes.len() / 2);
    let exe = write_elf(dir.path(), "trunc", &bytes);
    let (hint, state) = analyzed(dir.path(), vec![], &exe, &[]);
    assert_eq!(hint, StaticHint::Unknown);
    assert!(state.capture_bytes_charged_for_test() > 0);
    assert_eq!(state.analyses_run_for_test(), 1);
}

#[test]
fn elf_needed_rejects_bad_magic() {
    let dir = tempfile::tempdir().unwrap();
    let mut bytes = build_elf(&ElfSpec::exe(&[]));
    bytes[0] = 0;
    let exe = write_elf(dir.path(), "bad", &bytes);
    let (hint, state) = analyzed(dir.path(), vec![], &exe, &[]);
    assert_eq!(hint, StaticHint::Unknown);
    assert_eq!(state.analyses_run_for_test(), 1);
}

#[test]
fn elf_needed_name_length_boundary() {
    let dir = tempfile::tempdir().unwrap();
    let ok_name = vec![b'n'; 255];
    let exe_ok = write_elf(
        dir.path(),
        "ok255",
        &build_elf(&ElfSpec::exe(&[ok_name.as_slice()])),
    );
    let stub_file = write_elf(
        dir.path(),
        "stub255",
        &build_elf(&ElfSpec::lib(&ok_name, &[])),
    );
    // The stub file itself carries the 255-byte basename, so the
    // name resolves and the negative completes.
    let ok_str = std::str::from_utf8(&ok_name).unwrap().to_string();
    let stub = dir.path().join(&ok_str);
    std::fs::rename(&stub_file, &stub).unwrap();
    let (hint, _) = analyzed(dir.path(), vec![], &exe_ok, &[&stub]);
    assert_eq!(hint, StaticHint::NoStaticLinkWithinScope);

    let long_name = vec![b'n'; 256];
    let exe_long = write_elf(
        dir.path(),
        "ok256",
        &build_elf(&ElfSpec::exe(&[long_name.as_slice()])),
    );
    let (hint, _) = analyzed(dir.path(), vec![], &exe_long, &[]);
    assert_eq!(hint, StaticHint::Unknown);
}

#[test]
fn elf_needed_object_budget_voids_analysis() {
    let dir = tempfile::tempdir().unwrap();
    // A 40-deep chain of distinct libs: object 33 exceeds the
    // 32-object budget. Depth caps the walk first unless the
    // objects fan out at depth 1, so hang 40 libs off the exe.
    let mut names: Vec<Vec<u8>> = Vec::new();
    let mut libs: Vec<PathBuf> = Vec::new();
    for index in 0..40 {
        let name = format!("libf{index:02}.so").into_bytes();
        let lib = write_elf(
            dir.path(),
            &format!("libf{index:02}.so"),
            &build_elf(&ElfSpec::lib(&name, &[])),
        );
        names.push(name);
        libs.push(lib);
    }
    let refs: Vec<&[u8]> = names.iter().map(Vec::as_slice).collect();
    let exe = write_elf(dir.path(), "fan", &build_elf(&ElfSpec::exe(&refs)));
    let lib_refs: Vec<&Path> = libs.iter().map(PathBuf::as_path).collect();
    let (hint, state) = analyzed(dir.path(), vec![], &exe, &lib_refs);
    assert_eq!(hint, StaticHint::Unknown);
    assert_eq!(state.analyses_run_for_test(), 1);
}

#[test]
fn elf_needed_edge_budget_voids_analysis() {
    let dir = tempfile::tempdir().unwrap();
    let names: Vec<Vec<u8>> = (0..129)
        .map(|index| format!("libg{index:03}.so").into_bytes())
        .collect();
    let refs: Vec<&[u8]> = names.iter().map(Vec::as_slice).collect();
    let exe = write_elf(dir.path(), "edges", &build_elf(&ElfSpec::exe(&refs)));
    // All unresolvable: the 129th examined edge exceeds the
    // 128-edge budget before the set completes.
    let (hint, state) = analyzed(dir.path(), vec![], &exe, &[]);
    assert_eq!(hint, StaticHint::Unknown);
    assert_eq!(state.analyses_run_for_test(), 1);
}

#[test]
fn elf_needed_exe_byte_budget_voids_analysis() {
    let dir = tempfile::tempdir().unwrap();
    let mut spec = ElfSpec::exe(&[b"libprov.so.1"]);
    spec.strtab_pad = 2 * 1024 * 1024;
    let exe = write_elf(dir.path(), "big", &build_elf(&spec));
    let (hint, state) = analyzed(dir.path(), vec![], &exe, &[]);
    assert_eq!(hint, StaticHint::Unknown);
    assert_eq!(state.analyses_run_for_test(), 1);
}

#[test]
fn elf_needed_capture_byte_budget_voids_analysis() {
    let dir = tempfile::tempdir().unwrap();
    let exe = write_elf(dir.path(), "exe", &build_elf(&ElfSpec::exe(&[])));
    let exe2 = write_elf(dir.path(), "exe2", &build_elf(&ElfSpec::exe(&[])));
    let mut state = ExtensiveState::new();
    state.set_enabled(true);
    state.learn_scan_path(cache_key_of(&exe), &exe);
    state.learn_scan_path(cache_key_of(&exe2), &exe2);
    let (dev, ino) = record_identity_of(&exe);
    assert_eq!(
        state.analyze_executable(dev, ino),
        StaticHint::NoStaticLinkWithinScope
    );
    assert_eq!(state.analyses_run_for_test(), 1);
    // A spent capture budget refuses the next miss before any
    // work; the earlier analysis is unaffected.
    state.capture_bytes_charged = HINT_MAX_BYTES_PER_CAPTURE;
    let (dev2, ino2) = record_identity_of(&exe2);
    assert_eq!(state.analyze_executable(dev2, ino2), StaticHint::Unknown);
    assert_eq!(state.analyses_run_for_test(), 1);
}

#[test]
fn elf_needed_unresolvable_branch_voids_only_negative() {
    let dir = tempfile::tempdir().unwrap();
    let exe = write_elf(
        dir.path(),
        "exe",
        &build_elf(&ElfSpec::exe(&[b"libmissing.so.9"])),
    );
    let (hint, state) = analyzed(dir.path(), vec![], &exe, &[]);
    assert_eq!(hint, StaticHint::Unknown);
    assert_eq!(state.analyses_run_for_test(), 1);
}

#[test]
fn elf_needed_positive_survives_unresolved_sibling() {
    let dir = tempfile::tempdir().unwrap();
    let provider = write_elf(
        dir.path(),
        "libprov.so.1",
        &build_elf(&ElfSpec::lib(b"libprov.so.1", &[])),
    );
    let exe = write_elf(
        dir.path(),
        "exe",
        &build_elf(&ElfSpec::exe(&[b"libmissing.so.9", b"libprov.so.1"])),
    );
    let (hint, _) = analyzed(
        dir.path(),
        vec![watched(&provider, b"libprov.so.1")],
        &exe,
        &[&provider],
    );
    assert_eq!(hint, StaticHint::LinksProvider);
}

#[test]
fn elf_needed_loader_witness_survives_later_overbudget() {
    let dir = tempfile::tempdir().unwrap();
    let mut names: Vec<Vec<u8>> = vec![b"libp11-kit.so.0".to_vec()];
    names.extend((0..129).map(|index| format!("libh{index:03}.so").into_bytes()));
    let refs: Vec<&[u8]> = names.iter().map(Vec::as_slice).collect();
    let exe = write_elf(dir.path(), "mixed", &build_elf(&ElfSpec::exe(&refs)));
    // The loader chain completed within budget before the edge
    // budget blew; the complete witness stands.
    let (hint, _) = analyzed(dir.path(), vec![], &exe, &[]);
    assert_eq!(hint, StaticHint::LinksPkcs11Loader);
}

#[test]
fn elf_needed_verdict_cache_hit_skips_reparse() {
    let dir = tempfile::tempdir().unwrap();
    let provider = write_elf(
        dir.path(),
        "libprov.so.1",
        &build_elf(&ElfSpec::lib(b"libprov.so.1", &[])),
    );
    let exe = write_elf(
        dir.path(),
        "exe",
        &build_elf(&ElfSpec::exe(&[b"libprov.so.1"])),
    );
    let mut state = ExtensiveState::new();
    state.set_enabled(true);
    state.set_watched_for_test(vec![watched(&provider, b"libprov.so.1")]);
    state.learn_scan_path(cache_key_of(&exe), &exe);
    state.learn_scan_path(cache_key_of(&provider), &provider);
    let (dev, ino) = record_identity_of(&exe);
    assert_eq!(
        state.analyze_executable(dev, ino),
        StaticHint::LinksProvider
    );
    assert_eq!(
        state.analyze_executable(dev, ino),
        StaticHint::LinksProvider
    );
    assert_eq!(state.analyses_run_for_test(), 1);
    assert_eq!(state.verdicts_len_for_test(), 1);
}

#[test]
fn elf_needed_changed_file_refuses_cache_hit() {
    let dir = tempfile::tempdir().unwrap();
    let exe = write_elf(dir.path(), "exe", &build_elf(&ElfSpec::exe(&[])));
    let mut state = ExtensiveState::new();
    state.set_enabled(true);
    state.learn_scan_path(cache_key_of(&exe), &exe);
    let (dev, ino) = record_identity_of(&exe);
    assert_eq!(
        state.analyze_executable(dev, ino),
        StaticHint::NoStaticLinkWithinScope
    );
    // Same path and inode, new bytes: the snapshot mismatches,
    // so the hit is refused and the file is re-analyzed.
    std::fs::write(&exe, build_elf(&ElfSpec::exe(&[]))).unwrap();
    assert_eq!(
        state.analyze_executable(dev, ino),
        StaticHint::NoStaticLinkWithinScope
    );
    assert_eq!(state.analyses_run_for_test(), 2);
}

#[test]
fn elf_needed_replaced_path_refuses_stale_key() {
    let dir = tempfile::tempdir().unwrap();
    let exe = write_elf(dir.path(), "exe", &build_elf(&ElfSpec::exe(&[])));
    let mut state = ExtensiveState::new();
    state.set_enabled(true);
    state.learn_scan_path(cache_key_of(&exe), &exe);
    let (dev, ino) = record_identity_of(&exe);
    // Atomic rename-over replacement: the path resolves to a
    // provably different inode on every filesystem (remove+create
    // reuses the freed inode on ext4, voiding the premise below).
    let fresh = write_elf(dir.path(), "exe.new", &build_elf(&ElfSpec::exe(&[])));
    std::fs::rename(&fresh, &exe).unwrap();
    let (new_dev, new_ino) = record_identity_of(&exe);
    assert_ne!((dev, ino), (new_dev, new_ino), "replacement kept identity");
    assert_eq!(state.analyze_executable(dev, ino), StaticHint::Unknown);
    assert_eq!(state.analyses_run_for_test(), 1);
}

// P2-1 RED 1: changed-or-unavailable exe pre/post snapshot voids the
// publication (Row A), inserting nothing. Stable twins keep proper
// hints, including under a full verdict cache.
#[test]
fn elf_needed_changed_exe_snapshot_voids_publication() {
    fn append_byte(path: &Path) {
        use std::io::Write as _;
        let mut file = std::fs::OpenOptions::new().append(true).open(path).unwrap();
        file.write_all(&[0]).unwrap();
        file.sync_all().unwrap();
    }

    let dir = tempfile::tempdir().unwrap();
    let provider = write_elf(
        dir.path(),
        "libprov.so.1",
        &build_elf(&ElfSpec::lib(b"libprov.so.1", &[])),
    );
    let exe_stable = write_elf(
        dir.path(),
        "stable",
        &build_elf(&ElfSpec::exe(&[b"libprov.so.1"])),
    );
    let exe_changed = write_elf(
        dir.path(),
        "changed",
        &build_elf(&ElfSpec::exe(&[b"libprov.so.1"])),
    );
    let exe_unavail = write_elf(
        dir.path(),
        "unavail",
        &build_elf(&ElfSpec::exe(&[b"libprov.so.1"])),
    );

    let mut state = ExtensiveState::new();
    state.set_enabled(true);
    state.set_watched_for_test(vec![watched(&provider, b"libprov.so.1")]);
    for candidate in [&exe_stable, &exe_changed, &exe_unavail, &provider] {
        state.learn_scan_path(cache_key_of(candidate), candidate);
    }

    // Stable twin: proper hint, cached.
    let (sdev, sino) = record_identity_of(&exe_stable);
    assert_eq!(
        state.analyze_executable(sdev, sino),
        StaticHint::LinksProvider
    );
    assert_eq!(state.verdicts_len_for_test(), 1);

    // Changed mid-analysis (append between brackets): Unknown, no insert.
    state.test_exe_mutator = Some(append_byte);
    let (cdev, cino) = record_identity_of(&exe_changed);
    assert_eq!(state.analyze_executable(cdev, cino), StaticHint::Unknown);
    assert_eq!(
        state.verdicts_len_for_test(),
        1,
        "changed exe must not insert"
    );

    // Unavailable post snapshot: Unknown, no insert.
    state.test_exe_mutator = None;
    state.test_fail_exe_post_snapshot = true;
    let (udev, uino) = record_identity_of(&exe_unavail);
    assert_eq!(state.analyze_executable(udev, uino), StaticHint::Unknown);
    assert_eq!(state.verdicts_len_for_test(), 1);
    state.test_fail_exe_post_snapshot = false;

    // Unavailable pre snapshot: Unknown, no insert.
    state.test_fail_exe_pre_snapshot = true;
    let exe_pre = write_elf(
        dir.path(),
        "pre",
        &build_elf(&ElfSpec::exe(&[b"libprov.so.1"])),
    );
    state.learn_scan_path(cache_key_of(&exe_pre), &exe_pre);
    let (pdev, pino) = record_identity_of(&exe_pre);
    assert_eq!(state.analyze_executable(pdev, pino), StaticHint::Unknown);
    assert_eq!(state.verdicts_len_for_test(), 1);
    state.test_fail_exe_pre_snapshot = false;

    // Stable twin still hints after the failures (cache hit).
    assert_eq!(
        state.analyze_executable(sdev, sino),
        StaticHint::LinksProvider
    );
    assert_eq!(state.analyses_run_for_test(), 4);

    // Full verdict cache neighbor: hits serve, new verdicts retain nothing.
    let mut full = ExtensiveState::new();
    full.set_enabled(true);
    full.set_watched_for_test(vec![watched(&provider, b"libprov.so.1")]);
    full.learn_scan_path(cache_key_of(&exe_stable), &exe_stable);
    full.learn_scan_path(cache_key_of(&provider), &provider);
    let (fdev, fino) = record_identity_of(&exe_stable);
    assert_eq!(
        full.analyze_executable(fdev, fino),
        StaticHint::LinksProvider
    );
    for index in 0..HINT_MAX_VERDICT_CACHE_ENTRIES - 1 {
        let key = (
            0xffff_ffff_0000_0000u64 + index as u64,
            0xffff_ffff_0000_0000u64 + index as u64,
        );
        full.verdicts.insert(
            key,
            VerdictEntry {
                hint: StaticHint::NoStaticLinkWithinScope,
                size: 0,
                mtime_sec: 0,
                mtime_nsec: 0,
                ctime_sec: 0,
                ctime_nsec: 0,
                deps: Vec::new(),
                resolutions: Vec::new(),
                watched_names: Vec::new(),
            },
        );
    }
    assert_eq!(full.verdicts_len_for_test(), HINT_MAX_VERDICT_CACHE_ENTRIES);
    assert_eq!(
        full.analyze_executable(fdev, fino),
        StaticHint::LinksProvider
    );
    assert_eq!(full.analyses_run_for_test(), 1);
    let exe_new = write_elf(
        dir.path(),
        "newstable",
        &build_elf(&ElfSpec::exe(&[b"libprov.so.1"])),
    );
    full.learn_scan_path(cache_key_of(&exe_new), &exe_new);
    let (ndev, nino) = record_identity_of(&exe_new);
    assert_eq!(
        full.analyze_executable(ndev, nino),
        StaticHint::LinksProvider
    );
    assert_eq!(full.verdicts_len_for_test(), HINT_MAX_VERDICT_CACHE_ENTRIES);
    assert_eq!(full.analyses_run_for_test(), 2);
}

// P2-1 RED 2: a changed intermediate dependency voids its required
// chain to Unknown. A direct-provider chain that avoids the changed
// object still links.
#[test]
fn elf_needed_changed_intermediate_voids_required_chain() {
    fn append_if_helper(path: &Path) {
        if path
            .file_name()
            .is_some_and(|name| name == "libhelper.so.1")
        {
            use std::io::Write as _;
            let mut file = std::fs::OpenOptions::new().append(true).open(path).unwrap();
            file.write_all(&[0]).unwrap();
            file.sync_all().unwrap();
        }
    }

    let dir = tempfile::tempdir().unwrap();
    let provider = write_elf(
        dir.path(),
        "libprov.so.1",
        &build_elf(&ElfSpec::lib(b"libprov.so.1", &[])),
    );
    let helper = write_elf(
        dir.path(),
        "libhelper.so.1",
        &build_elf(&ElfSpec::lib(b"libhelper.so.1", &[b"libprov.so.1"])),
    );
    let exe = write_elf(
        dir.path(),
        "exe",
        &build_elf(&ElfSpec::exe(&[b"libhelper.so.1"])),
    );
    let exe_direct = write_elf(
        dir.path(),
        "direct",
        &build_elf(&ElfSpec::exe(&[b"libprov.so.1"])),
    );

    let mut stable = ExtensiveState::new();
    stable.set_enabled(true);
    stable.set_watched_for_test(vec![watched(&provider, b"libprov.so.1")]);
    for candidate in [&exe, &helper, &provider, &exe_direct] {
        stable.learn_scan_path(cache_key_of(candidate), candidate);
    }
    let (edev, eino) = record_identity_of(&exe);
    assert_eq!(
        stable.analyze_executable(edev, eino),
        StaticHint::LinksProvider
    );

    let mut changed = ExtensiveState::new();
    changed.set_enabled(true);
    changed.set_watched_for_test(vec![watched(&provider, b"libprov.so.1")]);
    for candidate in [&exe, &helper, &provider, &exe_direct] {
        changed.learn_scan_path(cache_key_of(candidate), candidate);
    }
    changed.test_intermediate_mutator = Some(append_if_helper);
    assert_eq!(changed.analyze_executable(edev, eino), StaticHint::Unknown);
    assert_eq!(changed.verdicts_len_for_test(), 0);

    // Neighbor: the direct chain avoids the changed helper.
    let (ddev, dino) = record_identity_of(&exe_direct);
    assert_eq!(
        changed.analyze_executable(ddev, dino),
        StaticHint::LinksProvider
    );
    assert_eq!(changed.verdicts_len_for_test(), 1);
}

// P2-1 RED 3: remaining capture allowance below the first required
// span refuses before the excess read. Exact-bound twins succeed;
// failed and duplicate work still charges; earlier verdicts survive.
#[test]
fn elf_needed_capture_budget_checked_before_span_reads() {
    let dir = tempfile::tempdir().unwrap();
    let provider = write_elf(
        dir.path(),
        "libprov.so.1",
        &build_elf(&ElfSpec::lib(b"libprov.so.1", &[])),
    );
    let helper = write_elf(
        dir.path(),
        "libhelper.so.1",
        &build_elf(&ElfSpec::lib(b"libhelper.so.1", &[b"libprov.so.1"])),
    );
    let exe = write_elf(
        dir.path(),
        "exe",
        &build_elf(&ElfSpec::exe(&[b"libhelper.so.1"])),
    );

    let mut measure = ExtensiveState::new();
    measure.set_enabled(true);
    measure.set_watched_for_test(vec![watched(&provider, b"libprov.so.1")]);
    for candidate in [&exe, &helper, &provider] {
        measure.learn_scan_path(cache_key_of(candidate), candidate);
    }
    let (edev, eino) = record_identity_of(&exe);
    assert_eq!(
        measure.analyze_executable(edev, eino),
        StaticHint::LinksProvider
    );
    let total = measure.capture_bytes_charged_for_test();
    assert!(total > 64, "fixture too small to test span gating");

    // Just below the 64-byte header span: Unknown, refused span
    // charged once, nothing cached.
    let mut starved = ExtensiveState::new();
    starved.set_enabled(true);
    starved.set_watched_for_test(vec![watched(&provider, b"libprov.so.1")]);
    for candidate in [&exe, &helper, &provider] {
        starved.learn_scan_path(cache_key_of(candidate), candidate);
    }
    starved.capture_bytes_charged = HINT_MAX_BYTES_PER_CAPTURE - 63;
    let before = starved.capture_bytes_charged_for_test();
    assert_eq!(starved.analyze_executable(edev, eino), StaticHint::Unknown);
    assert_eq!(
        starved.capture_bytes_charged_for_test(),
        before + 64,
        "refused span charged once, no excess read"
    );
    assert_eq!(starved.verdicts_len_for_test(), 0);
    assert_eq!(starved.analyses_run_for_test(), 1);

    // Exact-bound twin: remaining equals the measured total.
    let mut exact = ExtensiveState::new();
    exact.set_enabled(true);
    exact.set_watched_for_test(vec![watched(&provider, b"libprov.so.1")]);
    for candidate in [&exe, &helper, &provider] {
        exact.learn_scan_path(cache_key_of(candidate), candidate);
    }
    exact.capture_bytes_charged = HINT_MAX_BYTES_PER_CAPTURE - total;
    assert_eq!(
        exact.analyze_executable(edev, eino),
        StaticHint::LinksProvider
    );
    assert_eq!(
        exact.capture_bytes_charged_for_test(),
        HINT_MAX_BYTES_PER_CAPTURE
    );
    assert_eq!(exact.verdicts_len_for_test(), 1);

    // Failed work charges; duplicate re-attempts charge again.
    let mut truncated = build_elf(&ElfSpec::exe(&[b"libprov.so.1"]));
    truncated.truncate(truncated.len() / 2);
    let exe_trunc = write_elf(dir.path(), "trunc", &truncated);
    let mut failed = ExtensiveState::new();
    failed.set_enabled(true);
    failed.set_watched_for_test(vec![watched(&provider, b"libprov.so.1")]);
    failed.learn_scan_path(cache_key_of(&exe_trunc), &exe_trunc);
    failed.learn_scan_path(cache_key_of(&provider), &provider);
    let (tdev, tino) = record_identity_of(&exe_trunc);
    let before_fail = failed.capture_bytes_charged_for_test();
    assert_eq!(failed.analyze_executable(tdev, tino), StaticHint::Unknown);
    let after_first = failed.capture_bytes_charged_for_test();
    assert!(after_first > before_fail, "failed parse must charge");
    assert_eq!(failed.verdicts_len_for_test(), 0);
    assert_eq!(failed.analyze_executable(tdev, tino), StaticHint::Unknown);
    assert!(
        failed.capture_bytes_charged_for_test() > after_first,
        "duplicate failed work must charge again"
    );
    assert_eq!(failed.analyses_run_for_test(), 2);

    // Earlier complete verdicts survive a later starved refusal.
    let exe_direct = write_elf(
        dir.path(),
        "direct",
        &build_elf(&ElfSpec::exe(&[b"libprov.so.1"])),
    );
    let mut preserve = ExtensiveState::new();
    preserve.set_enabled(true);
    preserve.set_watched_for_test(vec![watched(&provider, b"libprov.so.1")]);
    for candidate in [&exe, &helper, &provider, &exe_direct] {
        preserve.learn_scan_path(cache_key_of(candidate), candidate);
    }
    let (ddev, dino) = record_identity_of(&exe_direct);
    assert_eq!(
        preserve.analyze_executable(ddev, dino),
        StaticHint::LinksProvider
    );
    assert_eq!(preserve.verdicts_len_for_test(), 1);
    preserve.capture_bytes_charged = HINT_MAX_BYTES_PER_CAPTURE - 63;
    assert_eq!(preserve.analyze_executable(edev, eino), StaticHint::Unknown);
    assert!(
        preserve.verdicts.contains_key(&(ddev, dino)),
        "earlier verdict preserved"
    );
}

// P2-1 RED 4: the direct-provider early return and the empty or
// no-provider closure obey the same per-span capture cap. Cache
// hits need no reads; revalidation and late-unrelated-failure
// witnesses keep their standing.
#[test]
fn elf_needed_capture_budget_gates_provider_and_empty_closure() {
    let dir = tempfile::tempdir().unwrap();
    let provider = write_elf(
        dir.path(),
        "libprov.so.1",
        &build_elf(&ElfSpec::lib(b"libprov.so.1", &[])),
    );
    let exe_direct = write_elf(
        dir.path(),
        "direct",
        &build_elf(&ElfSpec::exe(&[b"libprov.so.1"])),
    );
    let exe_empty = write_elf(dir.path(), "empty", &build_elf(&ElfSpec::exe(&[])));

    let mut measure_direct = ExtensiveState::new();
    measure_direct.set_enabled(true);
    measure_direct.set_watched_for_test(vec![watched(&provider, b"libprov.so.1")]);
    measure_direct.learn_scan_path(cache_key_of(&exe_direct), &exe_direct);
    measure_direct.learn_scan_path(cache_key_of(&provider), &provider);
    let (ddev, dino) = record_identity_of(&exe_direct);
    assert_eq!(
        measure_direct.analyze_executable(ddev, dino),
        StaticHint::LinksProvider
    );
    let total_direct = measure_direct.capture_bytes_charged_for_test();

    let mut measure_empty = ExtensiveState::new();
    measure_empty.set_enabled(true);
    measure_empty.learn_scan_path(cache_key_of(&exe_empty), &exe_empty);
    let (edev, eino) = record_identity_of(&exe_empty);
    assert_eq!(
        measure_empty.analyze_executable(edev, eino),
        StaticHint::NoStaticLinkWithinScope
    );
    let total_empty = measure_empty.capture_bytes_charged_for_test();

    // Starved direct-provider early return: Unknown, no excess read.
    let mut starved_direct = ExtensiveState::new();
    starved_direct.set_enabled(true);
    starved_direct.set_watched_for_test(vec![watched(&provider, b"libprov.so.1")]);
    starved_direct.learn_scan_path(cache_key_of(&exe_direct), &exe_direct);
    starved_direct.learn_scan_path(cache_key_of(&provider), &provider);
    starved_direct.capture_bytes_charged = HINT_MAX_BYTES_PER_CAPTURE - 63;
    let before_direct = starved_direct.capture_bytes_charged_for_test();
    assert_eq!(
        starved_direct.analyze_executable(ddev, dino),
        StaticHint::Unknown
    );
    assert_eq!(
        starved_direct.capture_bytes_charged_for_test(),
        before_direct + 64,
        "direct early return must not over-read"
    );

    // Starved empty closure: Unknown, no excess read.
    let mut starved_empty = ExtensiveState::new();
    starved_empty.set_enabled(true);
    starved_empty.learn_scan_path(cache_key_of(&exe_empty), &exe_empty);
    starved_empty.capture_bytes_charged = HINT_MAX_BYTES_PER_CAPTURE - 63;
    let before_empty = starved_empty.capture_bytes_charged_for_test();
    assert_eq!(
        starved_empty.analyze_executable(edev, eino),
        StaticHint::Unknown
    );
    assert_eq!(
        starved_empty.capture_bytes_charged_for_test(),
        before_empty + 64,
        "empty closure must not over-read"
    );

    // Exact-bound twins hit the limit precisely and keep their hints.
    let mut exact_direct = ExtensiveState::new();
    exact_direct.set_enabled(true);
    exact_direct.set_watched_for_test(vec![watched(&provider, b"libprov.so.1")]);
    exact_direct.learn_scan_path(cache_key_of(&exe_direct), &exe_direct);
    exact_direct.learn_scan_path(cache_key_of(&provider), &provider);
    exact_direct.capture_bytes_charged = HINT_MAX_BYTES_PER_CAPTURE - total_direct;
    assert_eq!(
        exact_direct.analyze_executable(ddev, dino),
        StaticHint::LinksProvider
    );
    assert_eq!(
        exact_direct.capture_bytes_charged_for_test(),
        HINT_MAX_BYTES_PER_CAPTURE
    );

    let mut exact_empty = ExtensiveState::new();
    exact_empty.set_enabled(true);
    exact_empty.learn_scan_path(cache_key_of(&exe_empty), &exe_empty);
    exact_empty.capture_bytes_charged = HINT_MAX_BYTES_PER_CAPTURE - total_empty;
    assert_eq!(
        exact_empty.analyze_executable(edev, eino),
        StaticHint::NoStaticLinkWithinScope
    );
    assert_eq!(
        exact_empty.capture_bytes_charged_for_test(),
        HINT_MAX_BYTES_PER_CAPTURE
    );

    // Cache hit with low remaining needs no reads and still serves.
    let mut cached = ExtensiveState::new();
    cached.set_enabled(true);
    cached.set_watched_for_test(vec![watched(&provider, b"libprov.so.1")]);
    cached.learn_scan_path(cache_key_of(&exe_direct), &exe_direct);
    cached.learn_scan_path(cache_key_of(&provider), &provider);
    assert_eq!(
        cached.analyze_executable(ddev, dino),
        StaticHint::LinksProvider
    );
    cached.capture_bytes_charged = HINT_MAX_BYTES_PER_CAPTURE - 63;
    assert_eq!(
        cached.analyze_executable(ddev, dino),
        StaticHint::LinksProvider,
        "cache hit needs no reads"
    );
    assert_eq!(cached.analyses_run_for_test(), 1);
    assert_eq!(
        cached.capture_bytes_charged_for_test(),
        HINT_MAX_BYTES_PER_CAPTURE - 63
    );

    // Revalidation neighbor: same inode, new bytes refuse the stale hit.
    let mut reval = ExtensiveState::new();
    reval.set_enabled(true);
    reval.learn_scan_path(cache_key_of(&exe_empty), &exe_empty);
    assert_eq!(
        reval.analyze_executable(edev, eino),
        StaticHint::NoStaticLinkWithinScope
    );
    std::fs::write(&exe_empty, build_elf(&ElfSpec::exe(&[]))).unwrap();
    assert_eq!(
        reval.analyze_executable(edev, eino),
        StaticHint::NoStaticLinkWithinScope
    );
    assert_eq!(reval.analyses_run_for_test(), 2);

    // Late-unrelated-failure neighbors keep their witnesses.
    let exe_loader_mixed = write_elf(
        dir.path(),
        "loadermix",
        &build_elf(&ElfSpec::exe(&[b"libp11-kit.so.0", b"libmissing.so.9"])),
    );
    let exe_provider_mixed = write_elf(
        dir.path(),
        "provmix",
        &build_elf(&ElfSpec::exe(&[b"libprov.so.1", b"libmissing.so.9"])),
    );
    let mut late = ExtensiveState::new();
    late.set_enabled(true);
    late.set_watched_for_test(vec![watched(&provider, b"libprov.so.1")]);
    late.learn_scan_path(cache_key_of(&exe_loader_mixed), &exe_loader_mixed);
    late.learn_scan_path(cache_key_of(&exe_provider_mixed), &exe_provider_mixed);
    late.learn_scan_path(cache_key_of(&provider), &provider);
    let (ldev, lino) = record_identity_of(&exe_loader_mixed);
    assert_eq!(
        late.analyze_executable(ldev, lino),
        StaticHint::LinksPkcs11Loader
    );
    let (pdev, pino) = record_identity_of(&exe_provider_mixed);
    assert_eq!(
        late.analyze_executable(pdev, pino),
        StaticHint::LinksProvider
    );
}

// 614b P2#3: the 32-object budget reserves each new candidate
// before it is opened, so object 33 is never examined. The padded
// 33rd object makes any actual span read visible in the capture
// byte charge: the learned twin must charge exactly what the
// unlearned twin charges.
#[test]
fn elf_needed_object_attempts_stop_before_33() {
    let dir = tempfile::tempdir().unwrap();
    let mut names: Vec<Vec<u8>> = Vec::new();
    let mut libs: Vec<PathBuf> = Vec::new();
    for index in 0..32 {
        let name = format!("libo{index:02}.so").into_bytes();
        let mut spec = ElfSpec::lib(&name, &[]);
        if index == 31 {
            spec.strtab_pad = 64 * 1024;
        }
        let lib = write_elf(dir.path(), &format!("libo{index:02}.so"), &build_elf(&spec));
        names.push(name);
        libs.push(lib);
    }
    // At-cap positive control: executable + 31 dependencies is
    // exactly 32 objects and completes.
    let refs31: Vec<&[u8]> = names[..31].iter().map(Vec::as_slice).collect();
    let exe31 = write_elf(dir.path(), "atcap", &build_elf(&ElfSpec::exe(&refs31)));
    let lib_refs31: Vec<&Path> = libs[..31].iter().map(PathBuf::as_path).collect();
    let (hint, _) = analyzed(dir.path(), vec![], &exe31, &lib_refs31);
    assert_eq!(hint, StaticHint::NoStaticLinkWithinScope);

    let refs: Vec<&[u8]> = names.iter().map(Vec::as_slice).collect();
    let exe = write_elf(dir.path(), "overcap", &build_elf(&ElfSpec::exe(&refs)));
    let lib_refs: Vec<&Path> = libs.iter().map(PathBuf::as_path).collect();
    let (hint_learned, learned) = analyzed(dir.path(), vec![], &exe, &lib_refs);
    let (hint_unlearned, unlearned) = analyzed(dir.path(), vec![], &exe, &lib_refs31);
    assert_eq!(hint_learned, StaticHint::Unknown);
    assert_eq!(hint_unlearned, StaticHint::Unknown);
    assert_eq!(
        learned.capture_bytes_charged_for_test(),
        unlearned.capture_bytes_charged_for_test(),
        "object 33 must be refused before any of its spans are read"
    );
}

// 614b P2#3: failed candidates (SONAME-mismatched or malformed)
// consume the same pre-open object budget, so a matching
// candidate ordered after the budget is never opened. Candidate
// order is path-cache key order; the matching body is written
// into whichever file sorts last.
#[test]
fn elf_needed_failed_candidates_consume_object_budget() {
    fn scenario(dir: &Path, base: &str, count: usize, malformed: bool) -> (PathBuf, Vec<PathBuf>) {
        let mut paths = Vec::new();
        for index in 0..count {
            let sub = dir.join(format!("{base}-{index}"));
            std::fs::create_dir(&sub).unwrap();
            paths.push(write_elf(&sub, base, &[0u8; 8]));
        }
        let mut ordered: Vec<(ObjectKey, PathBuf)> = paths
            .iter()
            .map(|path| (cache_key_of(path), path.clone()))
            .collect();
        ordered.sort();
        let bad_body = if malformed {
            vec![0u8; 128]
        } else {
            build_elf(&ElfSpec::lib(b"libother.so", &[]))
        };
        let good_body = build_elf(&ElfSpec::lib(base.as_bytes(), &[]));
        for (pos, (_, path)) in ordered.iter().enumerate() {
            let body = if pos + 1 == count {
                &good_body
            } else {
                &bad_body
            };
            std::fs::write(path, body).unwrap();
        }
        let exe = write_elf(
            dir,
            &format!("exe-{base}"),
            &build_elf(&ElfSpec::exe(&[base.as_bytes()])),
        );
        (exe, paths)
    }

    let dir = tempfile::tempdir().unwrap();
    for malformed in [false, true] {
        let base = if malformed { "liby.so" } else { "libx.so" };
        let (exe, libs) = scenario(dir.path(), base, 40, malformed);
        let refs: Vec<&Path> = libs.iter().map(PathBuf::as_path).collect();
        let (hint, state) = analyzed(dir.path(), vec![], &exe, &refs);
        assert_eq!(
            hint,
            StaticHint::Unknown,
            "malformed={malformed}: failed candidates must exhaust the \
                 object budget before the matching candidate is opened"
        );
        assert_eq!(state.analyses_run_for_test(), 1);
    }
    // Below-cap twin: a handful of failed candidates still
    // reaches the matching one and completes the negative.
    let (exe, libs) = scenario(dir.path(), "libz.so", 6, false);
    let refs: Vec<&Path> = libs.iter().map(PathBuf::as_path).collect();
    let (hint, _) = analyzed(dir.path(), vec![], &exe, &refs);
    assert_eq!(hint, StaticHint::NoStaticLinkWithinScope);
}

fn transitive_state(provider: &Path, exe: &Path, helper: &Path) -> ExtensiveState {
    let mut state = ExtensiveState::new();
    state.set_enabled(true);
    state.set_watched_for_test(vec![watched(provider, b"libprov.so.1")]);
    for candidate in [exe, helper, provider] {
        state.learn_scan_path(cache_key_of(candidate), candidate);
    }
    state
}

// 614b P2#4: a transitive cache hit must revalidate the
// intermediate dependency evidence, not just the executable. An
// unchanged helper still serves the hit; an overwritten helper
// (same inode, now needing the provider) refuses it.
#[test]
fn elf_needed_transitive_cache_revalidates_changed_helper() {
    let dir = tempfile::tempdir().unwrap();
    let provider = write_elf(
        dir.path(),
        "libprov.so.1",
        &build_elf(&ElfSpec::lib(b"libprov.so.1", &[])),
    );
    let helper = write_elf(
        dir.path(),
        "libhelper.so.1",
        &build_elf(&ElfSpec::lib(b"libhelper.so.1", &[])),
    );
    let exe = write_elf(
        dir.path(),
        "exe",
        &build_elf(&ElfSpec::exe(&[b"libhelper.so.1"])),
    );
    let mut state = transitive_state(&provider, &exe, &helper);
    let (dev, ino) = record_identity_of(&exe);
    assert_eq!(
        state.analyze_executable(dev, ino),
        StaticHint::NoStaticLinkWithinScope
    );
    // Stable helper: the hit serves without re-analysis.
    assert_eq!(
        state.analyze_executable(dev, ino),
        StaticHint::NoStaticLinkWithinScope
    );
    assert_eq!(state.analyses_run_for_test(), 1);
    // Same helper inode, SONAME preserved, now needing the
    // provider: the cached negative must not survive.
    std::fs::write(
        &helper,
        build_elf(&ElfSpec::lib(b"libhelper.so.1", &[b"libprov.so.1"])),
    )
    .unwrap();
    assert_eq!(
        state.analyze_executable(dev, ino),
        StaticHint::LinksProvider,
        "changed helper must refuse the cached transitive negative"
    );
    assert_eq!(state.analyses_run_for_test(), 2);
    let mut fresh = transitive_state(&provider, &exe, &helper);
    assert_eq!(
        fresh.analyze_executable(dev, ino),
        StaticHint::LinksProvider
    );
}

// 614b P2#4: a removed helper voids a cached completed hint to
// unknown, and a helper replaced from provider-needing to empty
// turns a cached positive into a fresh negative.
#[test]
fn elf_needed_transitive_cache_refuses_removed_or_replaced_helper() {
    let dir = tempfile::tempdir().unwrap();
    let provider = write_elf(
        dir.path(),
        "libprov.so.1",
        &build_elf(&ElfSpec::lib(b"libprov.so.1", &[])),
    );
    let helper = write_elf(
        dir.path(),
        "libhelper.so.1",
        &build_elf(&ElfSpec::lib(b"libhelper.so.1", &[])),
    );
    let exe = write_elf(
        dir.path(),
        "exe",
        &build_elf(&ElfSpec::exe(&[b"libhelper.so.1"])),
    );
    let mut removed = transitive_state(&provider, &exe, &helper);
    let (dev, ino) = record_identity_of(&exe);
    assert_eq!(
        removed.analyze_executable(dev, ino),
        StaticHint::NoStaticLinkWithinScope
    );
    std::fs::remove_file(&helper).unwrap();
    assert_eq!(
        removed.analyze_executable(dev, ino),
        StaticHint::Unknown,
        "removed helper must refuse the cached transitive negative"
    );
    assert_eq!(removed.analyses_run_for_test(), 2);

    // Positive-to-negative: the helper first needs the provider,
    // then is overwritten empty at the same inode.
    std::fs::write(
        &helper,
        build_elf(&ElfSpec::lib(b"libhelper.so.1", &[b"libprov.so.1"])),
    )
    .unwrap();
    let mut replaced = transitive_state(&provider, &exe, &helper);
    assert_eq!(
        replaced.analyze_executable(dev, ino),
        StaticHint::LinksProvider
    );
    assert_eq!(
        replaced.analyze_executable(dev, ino),
        StaticHint::LinksProvider
    );
    assert_eq!(replaced.analyses_run_for_test(), 1);
    std::fs::write(&helper, build_elf(&ElfSpec::lib(b"libhelper.so.1", &[]))).unwrap();
    assert_eq!(
        replaced.analyze_executable(dev, ino),
        StaticHint::NoStaticLinkWithinScope,
        "replaced helper must refuse the cached transitive positive"
    );
    assert_eq!(replaced.analyses_run_for_test(), 2);
}

// 614b round-2 P2#1: a learned path replaced with a writerless FIFO
// must refuse promptly (Unknown) instead of blocking in open. The
// adverse analysis runs in an owned child with a bounded wait: the
// parent kills a blocked child and fails, so RED never hangs the
// suite. Cold/cached x executable/intermediate.
const FIFO_CHILD_DIR: &str = "P11SCOPE_614B_FIFO_DIR";
const FIFO_CHILD_TIMEOUT_SECS: u64 = 15;

fn replace_with_fifo(path: &Path) {
    use std::os::unix::fs::FileTypeExt as _;
    std::fs::remove_file(path).unwrap();
    let raw = std::ffi::CString::new(path.as_os_str().as_bytes()).unwrap();
    // SAFETY: NUL-free path, mode bits only.
    let rc = unsafe { libc::mkfifo(raw.as_ptr(), 0o644) };
    assert_eq!(rc, 0, "mkfifo {}", path.display());
    assert!(
        std::fs::symlink_metadata(path)
            .unwrap()
            .file_type()
            .is_fifo()
    );
}

/// Parent side: respawn this same test in an owned child with a
/// bounded wait; child side: run `child` in the parent-owned dir.
/// A blocked child is killed and fails the test instead of hanging
/// it. The helper's exact one-test check plus the marker assertion
/// keep a misnamed selector (zero tests run) from passing vacuously.
fn fifo_child_or_spawn(test_name: &str, case: &str, child: fn(&Path)) {
    let test = format!("discovery::elf_needed::tests::{test_name}");
    if crate::test_support::isolation::in_child(&test, case) {
        let dir = std::env::var_os(FIFO_CHILD_DIR).expect("fifo child dir");
        child(Path::new(&dir));
        println!("FIFO-CASE {case} DONE");
        return;
    }
    let dir = tempfile::tempdir().unwrap();
    let output = crate::test_support::isolation::run_child_with_timeout(
        &test,
        case,
        std::time::Duration::from_secs(FIFO_CHILD_TIMEOUT_SECS),
        |command| {
            command
                .env(FIFO_CHILD_DIR, dir.path())
                .stderr(std::process::Stdio::inherit());
        },
    );
    let stdout = String::from_utf8_lossy(&output.stdout);
    assert!(
        stdout.contains(&format!("FIFO-CASE {case} DONE")),
        "fifo case {case} child did not complete: stdout={stdout:?}"
    );
}

fn fifo_case_exe_cold(dir: &Path) {
    let provider = write_elf(
        dir,
        "libprov.so.1",
        &build_elf(&ElfSpec::lib(b"libprov.so.1", &[])),
    );
    let exe = write_elf(dir, "exe", &build_elf(&ElfSpec::exe(&[b"libprov.so.1"])));
    let mut state = ExtensiveState::new();
    state.set_enabled(true);
    state.set_watched_for_test(vec![watched(&provider, b"libprov.so.1")]);
    state.learn_scan_path(cache_key_of(&exe), &exe);
    state.learn_scan_path(cache_key_of(&provider), &provider);
    let (dev, ino) = record_identity_of(&exe);
    replace_with_fifo(&exe);
    assert_eq!(state.analyze_executable(dev, ino), StaticHint::Unknown);
    assert_eq!(
        state.capture_bytes_charged_for_test(),
        0,
        "fifo exe must be refused before any ELF read"
    );
    assert_eq!(state.verdicts_len_for_test(), 0);
    assert_eq!(state.analyses_run_for_test(), 1);
}

fn fifo_case_exe_cached(dir: &Path) {
    let provider = write_elf(
        dir,
        "libprov.so.1",
        &build_elf(&ElfSpec::lib(b"libprov.so.1", &[])),
    );
    let exe = write_elf(dir, "exe", &build_elf(&ElfSpec::exe(&[b"libprov.so.1"])));
    let mut state = ExtensiveState::new();
    state.set_enabled(true);
    state.set_watched_for_test(vec![watched(&provider, b"libprov.so.1")]);
    state.learn_scan_path(cache_key_of(&exe), &exe);
    state.learn_scan_path(cache_key_of(&provider), &provider);
    let (dev, ino) = record_identity_of(&exe);
    assert_eq!(
        state.analyze_executable(dev, ino),
        StaticHint::LinksProvider
    );
    let charged = state.capture_bytes_charged_for_test();
    assert!(charged > 0);
    assert_eq!(state.verdicts_len_for_test(), 1);
    replace_with_fifo(&exe);
    assert_eq!(state.analyze_executable(dev, ino), StaticHint::Unknown);
    assert_eq!(
        state.capture_bytes_charged_for_test(),
        charged,
        "cached fifo exe must be refused before any ELF read"
    );
    assert_eq!(state.verdicts_len_for_test(), 0, "stale verdict dropped");
    assert_eq!(state.analyses_run_for_test(), 2);
}

fn fifo_case_helper_cold(dir: &Path) {
    let provider = write_elf(
        dir,
        "libprov.so.1",
        &build_elf(&ElfSpec::lib(b"libprov.so.1", &[])),
    );
    let helper = write_elf(
        dir,
        "libhelper.so.1",
        &build_elf(&ElfSpec::lib(b"libhelper.so.1", &[b"libprov.so.1"])),
    );
    let exe = write_elf(dir, "exe", &build_elf(&ElfSpec::exe(&[b"libhelper.so.1"])));
    // Unlearned-helper twin: the same shape with the helper never
    // learned, so the refusal reads only the executable.
    let mut twin = ExtensiveState::new();
    twin.set_enabled(true);
    twin.set_watched_for_test(vec![watched(&provider, b"libprov.so.1")]);
    twin.learn_scan_path(cache_key_of(&exe), &exe);
    twin.learn_scan_path(cache_key_of(&provider), &provider);
    let (dev, ino) = record_identity_of(&exe);
    assert_eq!(twin.analyze_executable(dev, ino), StaticHint::Unknown);
    let twin_charged = twin.capture_bytes_charged_for_test();

    let mut state = ExtensiveState::new();
    state.set_enabled(true);
    state.set_watched_for_test(vec![watched(&provider, b"libprov.so.1")]);
    state.learn_scan_path(cache_key_of(&exe), &exe);
    state.learn_scan_path(cache_key_of(&helper), &helper);
    state.learn_scan_path(cache_key_of(&provider), &provider);
    replace_with_fifo(&helper);
    assert_eq!(state.analyze_executable(dev, ino), StaticHint::Unknown);
    assert_eq!(
        state.capture_bytes_charged_for_test(),
        twin_charged,
        "fifo helper must be refused before any of its spans are read"
    );
    assert_eq!(state.verdicts_len_for_test(), 0);
    assert_eq!(state.analyses_run_for_test(), 1);
}

fn fifo_case_helper_cached(dir: &Path) {
    let provider = write_elf(
        dir,
        "libprov.so.1",
        &build_elf(&ElfSpec::lib(b"libprov.so.1", &[])),
    );
    let helper = write_elf(
        dir,
        "libhelper.so.1",
        &build_elf(&ElfSpec::lib(b"libhelper.so.1", &[b"libprov.so.1"])),
    );
    let exe = write_elf(dir, "exe", &build_elf(&ElfSpec::exe(&[b"libhelper.so.1"])));
    let mut state = ExtensiveState::new();
    state.set_enabled(true);
    state.set_watched_for_test(vec![watched(&provider, b"libprov.so.1")]);
    state.learn_scan_path(cache_key_of(&exe), &exe);
    state.learn_scan_path(cache_key_of(&helper), &helper);
    state.learn_scan_path(cache_key_of(&provider), &provider);
    let (dev, ino) = record_identity_of(&exe);
    assert_eq!(
        state.analyze_executable(dev, ino),
        StaticHint::LinksProvider
    );
    let charged = state.capture_bytes_charged_for_test();
    assert_eq!(state.verdicts_len_for_test(), 1);
    // Unlearned-helper twin: measures the executable-only spans a
    // stale-hit re-analysis legitimately re-reads. The FIFO helper
    // itself must contribute nothing beyond that.
    let mut twin = ExtensiveState::new();
    twin.set_enabled(true);
    twin.set_watched_for_test(vec![watched(&provider, b"libprov.so.1")]);
    twin.learn_scan_path(cache_key_of(&exe), &exe);
    twin.learn_scan_path(cache_key_of(&provider), &provider);
    assert_eq!(twin.analyze_executable(dev, ino), StaticHint::Unknown);
    let exe_only = twin.capture_bytes_charged_for_test();
    replace_with_fifo(&helper);
    assert_eq!(state.analyze_executable(dev, ino), StaticHint::Unknown);
    assert_eq!(
        state.capture_bytes_charged_for_test(),
        charged + exe_only,
        "re-analysis must re-read only the executable, never the fifo helper"
    );
    assert_eq!(state.verdicts_len_for_test(), 0, "stale verdict dropped");
    assert_eq!(state.analyses_run_for_test(), 2);
}

#[test]
fn elf_needed_fifo_exe_cold_refuses_promptly() {
    fifo_child_or_spawn(
        "elf_needed_fifo_exe_cold_refuses_promptly",
        "exe-cold",
        fifo_case_exe_cold,
    );
}

#[test]
fn elf_needed_fifo_exe_cached_refuses_promptly() {
    fifo_child_or_spawn(
        "elf_needed_fifo_exe_cached_refuses_promptly",
        "exe-cached",
        fifo_case_exe_cached,
    );
}

#[test]
fn elf_needed_fifo_intermediate_cold_refuses_promptly() {
    fifo_child_or_spawn(
        "elf_needed_fifo_intermediate_cold_refuses_promptly",
        "helper-cold",
        fifo_case_helper_cold,
    );
}

#[test]
fn elf_needed_fifo_intermediate_cached_refuses_promptly() {
    fifo_child_or_spawn(
        "elf_needed_fifo_intermediate_cached_refuses_promptly",
        "helper-cached",
        fifo_case_helper_cached,
    );
}

// 614b round-2 P2#1 controls: a learned path that is a normal
// symlink to a regular file still analyzes (pinning follows it,
// then the same-FD checks run), and a regular-file replacement of
// an intermediate still refuses promptly in-process.
#[test]
fn elf_needed_reopen_symlink_and_regular_controls() {
    let dir = tempfile::tempdir().unwrap();
    let provider = write_elf(
        dir.path(),
        "libprov.so.1",
        &build_elf(&ElfSpec::lib(b"libprov.so.1", &[])),
    );
    let helper_real = write_elf(
        dir.path(),
        "helper.real",
        &build_elf(&ElfSpec::lib(b"libhelper.so.1", &[b"libprov.so.1"])),
    );
    let helper_link = dir.path().join("libhelper.so.1");
    std::os::unix::fs::symlink(&helper_real, &helper_link).unwrap();
    let exe_real = write_elf(
        dir.path(),
        "exe.real",
        &build_elf(&ElfSpec::exe(&[b"libhelper.so.1"])),
    );
    let exe_link = dir.path().join("exe");
    std::os::unix::fs::symlink(&exe_real, &exe_link).unwrap();
    let mut state = ExtensiveState::new();
    state.set_enabled(true);
    state.set_watched_for_test(vec![watched(&provider, b"libprov.so.1")]);
    state.learn_scan_path(cache_key_of(&exe_link), &exe_link);
    state.learn_scan_path(cache_key_of(&helper_link), &helper_link);
    state.learn_scan_path(cache_key_of(&provider), &provider);
    let (dev, ino) = record_identity_of(&exe_link);
    assert_eq!(
        state.analyze_executable(dev, ino),
        StaticHint::LinksProvider
    );
    assert_eq!(
        state.analyze_executable(dev, ino),
        StaticHint::LinksProvider
    );
    assert_eq!(state.analyses_run_for_test(), 1);
    // Regular-file replacement of the intermediate refuses promptly.
    // Atomic rename-over: the path resolves to a provably different
    // inode on every filesystem (remove+create reuses the freed
    // inode on ext4, taking the re-analysis branch instead).
    let helper_fresh = write_elf(
        dir.path(),
        "helper.new",
        &build_elf(&ElfSpec::lib(b"libhelper.so.1", &[b"libprov.so.1"])),
    );
    std::fs::rename(&helper_fresh, &helper_real).unwrap();
    assert_eq!(state.analyze_executable(dev, ino), StaticHint::Unknown);
    assert_eq!(state.analyses_run_for_test(), 2);
}

// Inode-reuse twin of the control above: the same identity with
// changed bytes (what remove+create yields on inode-recycling
// filesystems such as ext4) re-analyzes the current bytes instead
// of serving the stale verdict or voiding. An in-place rewrite
// keeps the inode on every filesystem while the snapshot changes.
#[test]
fn elf_needed_reused_inode_reanalyzes_current_bytes() {
    let dir = tempfile::tempdir().unwrap();
    let provider = write_elf(
        dir.path(),
        "libprov.so.1",
        &build_elf(&ElfSpec::lib(b"libprov.so.1", &[])),
    );
    let helper_real = write_elf(
        dir.path(),
        "helper.real",
        &build_elf(&ElfSpec::lib(b"libhelper.so.1", &[b"libprov.so.1"])),
    );
    let helper_link = dir.path().join("libhelper.so.1");
    std::os::unix::fs::symlink(&helper_real, &helper_link).unwrap();
    let exe_real = write_elf(
        dir.path(),
        "exe.real",
        &build_elf(&ElfSpec::exe(&[b"libhelper.so.1"])),
    );
    let exe_link = dir.path().join("exe");
    std::os::unix::fs::symlink(&exe_real, &exe_link).unwrap();
    let mut state = ExtensiveState::new();
    state.set_enabled(true);
    state.set_watched_for_test(vec![watched(&provider, b"libprov.so.1")]);
    state.learn_scan_path(cache_key_of(&exe_link), &exe_link);
    state.learn_scan_path(cache_key_of(&helper_link), &helper_link);
    state.learn_scan_path(cache_key_of(&provider), &provider);
    let (dev, ino) = record_identity_of(&exe_link);
    assert_eq!(
        state.analyze_executable(dev, ino),
        StaticHint::LinksProvider
    );
    assert_eq!(state.analyses_run_for_test(), 1);
    let helper_identity = record_identity_of(&helper_real);
    std::fs::write(
        &helper_real,
        build_elf(&ElfSpec::lib(b"libhelper.so.1", &[])),
    )
    .unwrap();
    assert_eq!(
        record_identity_of(&helper_real),
        helper_identity,
        "in-place rewrite must keep the helper identity"
    );
    assert_eq!(
        state.analyze_executable(dev, ino),
        StaticHint::NoStaticLinkWithinScope
    );
    assert_eq!(state.analyses_run_for_test(), 2);
}

// 614b round-2 P2#2: strtab file-offset translation must use
// checked arithmetic and validate the full DT_STRSZ span against
// the containing load's file-backed range. An overflowing offset,
// a span past the segment end, and a wildly overlong DT_STRSZ are
// Malformed before any strtab read or charge — in both debug and
// optimized profiles. Fixture layout notes: the 64-bit builder
// places PT_LOAD p_offset at file 72 and the DT_STRSZ value at
// file 216 (dynamic array at 176, third entry); the 32-bit
// builder places the DT_STRSZ value at file 136 (dynamic array
// at 116, third entry). Pre-strtab charges are therefore 64 +
// 112 + 64 (64-bit) and 64 + 64 + 32 (32-bit): the header span
// is always 64 bytes.
fn patch_le64(bytes: &mut [u8], at: usize, value: u64) {
    bytes[at..at + 8].copy_from_slice(&value.to_le_bytes());
}

fn patch_le32(bytes: &mut [u8], at: usize, value: u32) {
    bytes[at..at + 4].copy_from_slice(&value.to_le_bytes());
}

/// Read one fixture's bytes through the bounded parser with ample
/// budgets. A translation panic fails the test at the production
/// line; the parser must return Malformed, never panic.
fn read_fixture(bytes: &[u8]) -> (Result<ElfNeeded, ElfReadFailure>, u64) {
    let dir = tempfile::tempdir().unwrap();
    let path = write_elf(dir.path(), "case", bytes);
    let file = std::fs::File::open(&path).unwrap();
    let mut charge = 0u64;
    let result = read_elf_needed(&file, &mut charge, 0);
    (result, charge)
}

#[test]
fn elf_needed_strtab_offset_overflow_is_malformed() {
    let mut bytes = build_elf(&ElfSpec::exe(&[b"libprov.so.1"]));
    // PT_LOAD p_offset overflows u64 once the in-range vaddr delta
    // is added; every surrounding span stays small and valid.
    patch_le64(&mut bytes, 72, u64::MAX - 50);
    let (result, charge) = read_fixture(&bytes);
    assert_eq!(result, Err(ElfReadFailure::Malformed));
    assert_eq!(charge, 64 + 112 + 64, "refused strtab span charges nothing");
}

#[test]
fn elf_needed_strtab_span_past_load_end_is_malformed() {
    // Overlong by 100: the span starts in-range but ends past the
    // load's file-backed range.
    let mut bytes = build_elf(&ElfSpec::exe(&[b"libprov.so.1"]));
    patch_le64(&mut bytes, 216, 14 + 100);
    let (result, charge) = read_fixture(&bytes);
    assert_eq!(result, Err(ElfReadFailure::Malformed));
    assert_eq!(charge, 64 + 112 + 64, "refused strtab span charges nothing");
}

#[test]
fn elf_needed_strtab_wildly_overlong_strsz_is_malformed() {
    // 8 MiB of string table claimed inside a ~254-byte load: the
    // span check refuses before the byte budget is even consulted.
    let mut bytes = build_elf(&ElfSpec::exe(&[b"libprov.so.1"]));
    patch_le64(&mut bytes, 216, 8 * 1024 * 1024);
    let (result, charge) = read_fixture(&bytes);
    assert_eq!(result, Err(ElfReadFailure::Malformed));
    assert_eq!(charge, 64 + 112 + 64, "refused strtab span charges nothing");
}

#[test]
fn elf_needed_strtab_span_checked_32bit() {
    let mut spec = ElfSpec::exe(&[b"libprov.so.1"]);
    spec.bits32 = true;
    spec.vaddr_bias = 0x0804_8000;
    let mut bytes = build_elf(&spec);
    patch_le32(&mut bytes, 136, 14 + 100);
    let (result, charge) = read_fixture(&bytes);
    assert_eq!(result, Err(ElfReadFailure::Malformed));
    assert_eq!(charge, 64 + 64 + 32, "refused strtab span charges nothing");
}

#[test]
fn elf_needed_malformed_strtab_stays_unknown_uncached() {
    let mut bytes = build_elf(&ElfSpec::exe(&[b"libprov.so.1"]));
    patch_le64(&mut bytes, 72, u64::MAX - 50);
    let dir = tempfile::tempdir().unwrap();
    let exe = write_elf(dir.path(), "badstr", &bytes);
    let mut state = ExtensiveState::new();
    state.set_enabled(true);
    state.learn_scan_path(cache_key_of(&exe), &exe);
    let (dev, ino) = record_identity_of(&exe);
    assert_eq!(state.analyze_executable(dev, ino), StaticHint::Unknown);
    assert_eq!(state.verdicts_len_for_test(), 0);
    assert_eq!(state.analyses_run_for_test(), 1);
    assert_eq!(state.analyze_executable(dev, ino), StaticHint::Unknown);
    assert_eq!(state.analyses_run_for_test(), 2, "unknown is never cached");
}

fn exec_record(pid: u32, kind: u8, binding_id: u64) -> DiscoveryRecord {
    let mut pointers = [0u64; p11scope_ebpf_common::DISCOVERY_POINTERS];
    pointers[0] = 0xD0;
    pointers[1] = 0xE1;
    DiscoveryRecord {
        hook_ts_ns: 900,
        pid_tgid: (u64::from(pid) << 32) | u64::from(pid),
        table_ptr: 0,
        interface_flags: 0,
        pointers,
        kind,
        case_id: 0,
        interface_index: 0,
        name_class: 0,
        status_flags: 0,
        usable_n: 0,
        pointers_attempted: 0,
        completed_prefix: 0,
        version_major: 0,
        version_minor: 0,
        selection_version_class: 0,
        reserved_zero: [0],
        symbol_id: 0,
        announced_count: 0,
        reserved_tail_zero: [0; 4],
        send_signal_rc: 0,
        return_rv: 0,
        request_flags: 0,
        binding_id,
    }
}

#[test]
fn exec_stash_seeds_only_on_bounded_ticket() {
    use p11scope_ebpf_common::{DISCOVERY_KIND_EXEC, IMAGE_IDENTITY_TICKET_LIMIT};
    let mut state = ExtensiveState::new();
    state.set_enabled(true);
    // An over-limit ticket must not seed the stash.
    state.note_exec_record(&exec_record(
        4242,
        DISCOVERY_KIND_EXEC,
        IMAGE_IDENTITY_TICKET_LIMIT + 1,
    ));
    assert!(state.stash.is_empty(), "over-limit ticket must not seed");
    // Zero still seeds nothing (existing rule preserved).
    state.note_exec_record(&exec_record(4243, DISCOVERY_KIND_EXEC, 0));
    assert!(state.stash.is_empty(), "zero ticket must not seed");
    // A non-EXEC kind never seeds, even with a nonzero word.
    state.note_exec_record(&exec_record(4244, DISCOVERY_KIND_EXEC + 1, 7));
    assert!(state.stash.is_empty(), "non-EXEC record must not seed");
    // The boundary ticket seeds with the record's exe words.
    state.note_exec_record(&exec_record(
        4245,
        DISCOVERY_KIND_EXEC,
        IMAGE_IDENTITY_TICKET_LIMIT,
    ));
    let stashed = state.stash.get(&4245).expect("boundary ticket seeds");
    assert_eq!(
        (stashed.dev, stashed.ino, stashed.exec_ts_ns),
        (0xD0, 0xE1, 900)
    );
}

// 7.10b: under aggregate policy (`--mode metrics`) the kernel
// stamps no EXEC ticket, so an opted-in stash seeds from the
// EXEC's exe words and the gap exit classifies a real hint —
// the same join strength via admission plus timestamp ordering
// and consume-once.
#[test]
fn aggregate_ticketless_exec_seeds_the_stash() {
    use p11scope_ebpf_common::DISCOVERY_KIND_EXEC;
    let dir = tempfile::tempdir().unwrap();
    let provider = write_elf(
        dir.path(),
        "libagg.so.1",
        &build_elf(&ElfSpec::lib(b"libagg.so.1", &[])),
    );
    let exe = write_elf(
        dir.path(),
        "aexe",
        &build_elf(&ElfSpec::exe(&[b"libagg.so.1"])),
    );
    let mut state = ExtensiveState::new();
    state.set_enabled(true);
    state.set_seed_without_ticket(true);
    state.set_watched_for_test(vec![watched(&provider, b"libagg.so.1")]);
    state.learn_scan_path(cache_key_of(&exe), &exe);
    let (dev, ino) = record_identity_of(&exe);
    let mut exec = exec_record(4242, DISCOVERY_KIND_EXEC, 0);
    exec.pointers[0] = dev;
    exec.pointers[1] = ino;
    exec.hook_ts_ns = 100;
    state.note_exec_record(&exec);
    assert!(
        state.stash.contains_key(&4242),
        "ticketless aggregate EXEC must seed"
    );
    let mut exit = exec_record(4242, DISCOVERY_KIND_EXEC, 0);
    exit.kind = p11scope_ebpf_common::DISCOVERY_KIND_LEADER_EXIT;
    exit.hook_ts_ns = 200;
    assert_eq!(state.classify_gap(&exit), StaticHint::LinksProvider);
    assert_eq!(state.hints().links_provider, 1);
    assert_eq!(state.hints().total(), 1);
}

// 7.10b guard: without the aggregate opt-in, a ticketless EXEC
// still seeds nothing — the qualified Detailed rule is unchanged.
#[test]
fn detailed_ticketless_exec_still_refuses_the_stash() {
    use p11scope_ebpf_common::DISCOVERY_KIND_EXEC;
    let mut state = ExtensiveState::new();
    state.set_enabled(true);
    state.note_exec_record(&exec_record(4242, DISCOVERY_KIND_EXEC, 0));
    assert!(
        state.stash.is_empty(),
        "Detailed ticketless EXEC must not seed"
    );
    let mut exit = exec_record(4242, DISCOVERY_KIND_EXEC, 0);
    exit.kind = p11scope_ebpf_common::DISCOVERY_KIND_LEADER_EXIT;
    exit.hook_ts_ns = 200;
    assert_eq!(state.classify_gap(&exit), StaticHint::Unknown);
    assert_eq!(state.analyses_run_for_test(), 0);
}
