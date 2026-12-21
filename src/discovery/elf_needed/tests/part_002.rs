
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
