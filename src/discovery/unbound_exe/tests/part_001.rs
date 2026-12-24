
const TICK_NS: u64 = 10_000_000;

/// The kernel word for `fstat` metadata: major/minor through the
/// shared encode, so staged EXEC pairs live in the mapped domain
/// like every real EXEC pair.
fn kdev_of(meta: &std::fs::Metadata) -> u64 {
    scopekit_identity::dev::StatDev::from_word(meta.dev())
        .decode()
        .to_kernel()
        .word()
}

struct ScriptedProc {
    start: Option<u64>,
    exe: Option<ExeIdentity>,
    start_calls: Cell<usize>,
    exe_calls: Cell<usize>,
}

impl ScriptedProc {
    fn dead() -> Self {
        Self {
            start: None,
            exe: None,
            start_calls: Cell::new(0),
            exe_calls: Cell::new(0),
        }
    }

    fn live(start: u64, dev: u64, ino: u64, path: &str) -> Self {
        Self {
            start: Some(start),
            exe: Some(ExeIdentity {
                dev,
                ino,
                mtime_secs: 0,
                mtime_nanos: 0,
                path: Some(path.to_string()),
            }),
            start_calls: Cell::new(0),
            exe_calls: Cell::new(0),
        }
    }

    fn reads(&self, trusted: bool, mono_now: Option<u64>, boot_now: Option<u64>) -> ProcReads<'_> {
        ProcReads {
            start_time: Box::new(|_| {
                self.start_calls.set(self.start_calls.get() + 1);
                self.start
            }),
            exe_identity: Box::new(|_| {
                self.exe_calls.set(self.exe_calls.get() + 1);
                self.exe.clone()
            }),
            trusted,
            mono_now,
            boot_now,
            tick_ns: TICK_NS,
        }
    }
}

struct ScriptedScan {
    map: HashMap<(u64, u64), String>,
    multi: HashMap<(u64, u64), Vec<String>>,
    verify_answers: HashMap<String, (u64, u64)>,
    verify_calls: Cell<usize>,
}

impl ScriptedScan {
    fn empty() -> Self {
        Self {
            map: HashMap::new(),
            multi: HashMap::new(),
            verify_answers: HashMap::new(),
            verify_calls: Cell::new(0),
        }
    }

    fn learned(&mut self, dev: u64, ino: u64, path: &str, verify: Option<(u64, u64)>) {
        self.map.insert((dev, ino), path.to_string());
        if let Some(pair) = verify {
            self.verify_answers.insert(path.to_string(), pair);
        }
    }

    /// Teach several spellings for one pair (a snapshot-clone
    /// collision): the first is also the primary map entry.
    fn learned_multi(&mut self, dev: u64, ino: u64, paths: &[&str]) {
        self.multi.insert(
            (dev, ino),
            paths.iter().map(|path| path.to_string()).collect(),
        );
        if let Some(first) = paths.first() {
            self.map.insert((dev, ino), first.to_string());
        }
        for path in paths {
            self.verify_answers.insert(path.to_string(), (dev, ino));
        }
    }

    fn scan(&self) -> ScanLearned<'_> {
        ScanLearned {
            by_identity: &self.map,
            verify: Box::new(|path| {
                self.verify_calls.set(self.verify_calls.get() + 1);
                self.verify_answers.get(path).copied()
            }),
            all_by_identity: if self.multi.is_empty() {
                None
            } else {
                Some(&self.multi)
            },
        }
    }
}

/// (a): a live process whose start predates the EXEC and whose
/// maps-domain exe identity equals the joined pair resolves by
/// its live link.
#[test]
fn live_process_with_matching_start_and_identity_resolves() {
    let mut resolver = ExeResolver::new();
    resolver.set_index_dirs(Vec::new());
    let proc = ScriptedProc::live(100, 8, 99, "/bin/x");
    let scan = ScriptedScan::empty();
    let exe = resolver.resolve(
        7,
        8,
        99,
        2_000_000_000,
        &proc.reads(true, Some(3_000_000_000), Some(3_000_000_000)),
        &scan.scan(),
    );
    assert_eq!(
        exe,
        UnboundExe {
            dev: 8,
            ino: 99,
            path: Some("/bin/x".to_string()),
            resolution: ExeResolution::ProcAlive,
            identity_candidates: vec!["/bin/x".to_string()],
        }
    );
}

/// (a) PID reuse: a live different process (start after the EXEC)
/// is never used, and resolution falls through to unknown.
#[test]
fn reused_pid_with_later_start_is_never_used() {
    let mut resolver = ExeResolver::new();
    resolver.set_index_dirs(Vec::new());
    let proc = ScriptedProc::live(300, 8, 99, "/bin/x");
    let scan = ScriptedScan::empty();
    let exe = resolver.resolve(
        7,
        8,
        99,
        2_000_000_000,
        &proc.reads(true, Some(3_000_000_000), Some(3_000_000_000)),
        &scan.scan(),
    );
    assert_eq!(
        exe,
        UnboundExe {
            dev: 8,
            ino: 99,
            path: None,
            resolution: ExeResolution::PathUnknown,
            identity_candidates: Vec::new(),
        }
    );
}

/// (a): the start matches but the live exe differs (the process
/// exec'd again): the live link is not the joined image.
#[test]
fn live_process_with_changed_identity_falls_through() {
    let mut resolver = ExeResolver::new();
    resolver.set_index_dirs(Vec::new());
    let proc = ScriptedProc::live(100, 8, 1000, "/bin/other");
    let scan = ScriptedScan::empty();
    let exe = resolver.resolve(
        7,
        8,
        99,
        2_000_000_000,
        &proc.reads(true, Some(3_000_000_000), Some(3_000_000_000)),
        &scan.scan(),
    );
    assert_eq!(exe.resolution, ExeResolution::PathUnknown);
    assert_eq!((exe.dev, exe.ino, exe.path), (8, 99, None));
}

/// (a) is skipped without trusted clocks/numbering even when the
/// numbers would match; the scan hit below still resolves.
#[test]
fn untrusted_proc_reads_skip_to_scan() {
    let mut resolver = ExeResolver::new();
    resolver.set_index_dirs(Vec::new());
    let proc = ScriptedProc::live(100, 8, 99, "/bin/x");
    let mut scan = ScriptedScan::empty();
    scan.learned(8, 99, "/usr/bin/x", Some((8, 99)));
    let exe = resolver.resolve(
        7,
        8,
        99,
        2_000_000_000,
        &proc.reads(false, Some(3_000_000_000), Some(3_000_000_000)),
        &scan.scan(),
    );
    assert_eq!(
        exe,
        UnboundExe {
            dev: 8,
            ino: 99,
            path: Some("/usr/bin/x".to_string()),
            resolution: ExeResolution::ScanLearned,
            identity_candidates: vec!["/usr/bin/x".to_string()],
        }
    );
    assert_eq!(
        proc.start_calls.get(),
        0,
        "untrusted reads make no proc reads"
    );
    assert_eq!(
        proc.exe_calls.get(),
        0,
        "untrusted reads make no proc reads"
    );
}

/// (a) needs both clocks; without them the live process cannot
/// be ordered against the EXEC.
#[test]
fn missing_clocks_skip_live_process() {
    let mut resolver = ExeResolver::new();
    resolver.set_index_dirs(Vec::new());
    let proc = ScriptedProc::live(100, 8, 99, "/bin/x");
    let mut scan = ScriptedScan::empty();
    scan.learned(8, 99, "/usr/bin/x", Some((8, 99)));
    let exe = resolver.resolve(
        7,
        8,
        99,
        2_000_000_000,
        &proc.reads(true, None, Some(3_000_000_000)),
        &scan.scan(),
    );
    assert_eq!(exe.resolution, ExeResolution::ScanLearned);
}

/// (b): the process is gone but the scan learned the same
/// maps-domain `(dev, ino)` from an admitted caller.
#[test]
fn scan_learned_hit_resolves_after_exit() {
    let mut resolver = ExeResolver::new();
    resolver.set_index_dirs(Vec::new());
    let proc = ScriptedProc::dead();
    let mut scan = ScriptedScan::empty();
    scan.learned(8, 99, "/usr/bin/x", Some((8, 99)));
    let exe = resolver.resolve(
        7,
        8,
        99,
        2_000_000_000,
        &proc.reads(true, Some(3_000_000_000), Some(3_000_000_000)),
        &scan.scan(),
    );
    assert_eq!(
        exe,
        UnboundExe {
            dev: 8,
            ino: 99,
            path: Some("/usr/bin/x".to_string()),
            resolution: ExeResolution::ScanLearned,
            identity_candidates: vec!["/usr/bin/x".to_string()],
        }
    );
}

/// One learned spelling resolves unambiguously: the single
/// candidate is the path, and the image is not ambiguous.
#[test]
fn single_learned_path_resolves_unambiguous() {
    let mut resolver = ExeResolver::new();
    resolver.set_index_dirs(Vec::new());
    let proc = ScriptedProc::dead();
    let mut scan = ScriptedScan::empty();
    scan.learned(8, 99, "/usr/bin/x", Some((8, 99)));
    let exe = resolver.resolve(
        7,
        8,
        99,
        2_000_000_000,
        &proc.reads(true, Some(3_000_000_000), Some(3_000_000_000)),
        &scan.scan(),
    );
    assert_eq!(exe.resolution, ExeResolution::ScanLearned);
    assert_eq!(exe.path.as_deref(), Some("/usr/bin/x"));
    assert!(!exe.identity_ambiguous());
    assert_eq!(exe.identity_candidates, vec!["/usr/bin/x".to_string()]);
}

/// Two learned spellings for one pair (snapshot-clone
/// collision): the caller keeps a shown path and the image
/// reads ambiguous with both candidates.
#[test]
fn two_learned_paths_for_one_pair_resolve_ambiguous() {
    let mut resolver = ExeResolver::new();
    resolver.set_index_dirs(Vec::new());
    let proc = ScriptedProc::dead();
    let mut scan = ScriptedScan::empty();
    scan.learned_multi(82, 257, &["/snap/a/tool", "/snap/b/tool"]);
    let exe = resolver.resolve(
        7,
        82,
        257,
        2_000_000_000,
        &proc.reads(true, Some(3_000_000_000), Some(3_000_000_000)),
        &scan.scan(),
    );
    assert_eq!(exe.resolution, ExeResolution::ScanLearned);
    assert!(
        exe.path.as_deref() == Some("/snap/a/tool") || exe.path.as_deref() == Some("/snap/b/tool"),
        "a colliding pair keeps a shown path: {exe:?}"
    );
    assert!(
        exe.identity_ambiguous(),
        "a colliding pair reads ambiguous: {exe:?}"
    );
    assert_eq!(
        exe.identity_candidates,
        vec!["/snap/a/tool".to_string(), "/snap/b/tool".to_string()],
        "both candidates list in a stable order: {exe:?}"
    );
}

/// Two system-index spellings for one pair: same rule — a shown
/// path plus the ambiguity, never first-wins silence. The
/// hardlinked pair shares its index bucket like snapshot clones
/// share their inode.
#[test]
fn two_system_index_paths_for_one_pair_resolve_ambiguous() {
    let dir = tempfile::tempdir().unwrap();
    let first = dir.path().join("a-tool");
    std::fs::write(&first, b"tool").unwrap();
    let second = dir.path().join("b-tool");
    std::fs::hard_link(&first, &second).unwrap();
    let first_text = first.to_string_lossy().into_owned();
    let second_text = second.to_string_lossy().into_owned();
    let ino = std::fs::metadata(&first).unwrap().ino();
    let mut resolver = ExeResolver::new();
    resolver.set_index_dirs(vec![dir.path().to_path_buf()]);
    resolver.set_scripted_maps_identities(HashMap::from([
        (first_text.clone(), (82, ino)),
        (second_text.clone(), (82, ino)),
    ]));
    let proc = ScriptedProc::dead();
    let scan = ScriptedScan::empty();
    let exe = resolver.resolve(
        7,
        82,
        ino,
        2_000_000_000,
        &proc.reads(true, Some(3_000_000_000), Some(3_000_000_000)),
        &scan.scan(),
    );
    assert_eq!(exe.resolution, ExeResolution::SystemIndex);
    assert!(
        exe.path.as_deref() == Some(first_text.as_str())
            || exe.path.as_deref() == Some(second_text.as_str()),
        "a colliding pair keeps a shown path: {exe:?}"
    );
    assert!(
        exe.identity_ambiguous(),
        "a colliding pair reads ambiguous: {exe:?}"
    );
    assert_eq!(
        exe.identity_candidates,
        vec![first_text, second_text],
        "both candidates list in a stable order: {exe:?}"
    );
}

/// A learned spelling beats an index spelling for the shown
/// path (an admitted caller proved it executes) while both
/// list as candidates, sorted.
#[test]
fn learned_spelling_is_preferred_over_an_index_spelling() {
    let dir = tempfile::tempdir().unwrap();
    let indexed = dir.path().join("tool");
    std::fs::write(&indexed, b"tool").unwrap();
    let indexed_text = indexed.to_string_lossy().into_owned();
    let ino = std::fs::metadata(&indexed).unwrap().ino();
    let learned = "/snap/learned/tool";
    let mut resolver = ExeResolver::new();
    resolver.set_index_dirs(vec![dir.path().to_path_buf()]);
    resolver.set_scripted_maps_identities(HashMap::from([(indexed_text.clone(), (82, ino))]));
    let proc = ScriptedProc::dead();
    let mut scan = ScriptedScan::empty();
    scan.learned(82, ino, learned, Some((82, ino)));
    let exe = resolver.resolve(
        7,
        82,
        ino,
        2_000_000_000,
        &proc.reads(true, Some(3_000_000_000), Some(3_000_000_000)),
        &scan.scan(),
    );
    assert_eq!(exe.resolution, ExeResolution::ScanLearned);
    assert_eq!(exe.path.as_deref(), Some(learned));
    assert!(exe.identity_ambiguous(), "{exe:?}");
    let mut expected = vec![learned.to_string(), indexed_text];
    expected.sort();
    assert_eq!(exe.identity_candidates, expected, "{exe:?}");
}

/// Two spellings of one file (a symlinked parent dir, like a
/// merged-`/usr` `/bin/x` vs `/usr/bin/x` pair) name one
/// candidate — the sorted-first spelling — with no false
/// ambiguity.
#[test]
fn canonical_aliases_of_one_file_read_unambiguous() {
    let dir = tempfile::tempdir().unwrap();
    let real = dir.path().join("real");
    std::fs::create_dir(&real).unwrap();
    std::fs::write(real.join("tool"), b"tool").unwrap();
    std::os::unix::fs::symlink(&real, dir.path().join("link")).unwrap();
    let direct = real.join("tool").to_string_lossy().into_owned();
    let aliased = dir.path().join("link/tool").to_string_lossy().into_owned();
    let mut resolver = ExeResolver::new();
    resolver.set_index_dirs(Vec::new());
    let proc = ScriptedProc::dead();
    let mut scan = ScriptedScan::empty();
    scan.learned_multi(82, 257, &[&direct, &aliased]);
    let exe = resolver.resolve(
        7,
        82,
        257,
        2_000_000_000,
        &proc.reads(true, Some(3_000_000_000), Some(3_000_000_000)),
        &scan.scan(),
    );
    assert_eq!(exe.resolution, ExeResolution::ScanLearned);
    // Sorted-first spelling wins deterministically.
    assert_eq!(exe.path.as_deref(), Some(aliased.as_str()));
    assert!(!exe.identity_ambiguous(), "{exe:?}");
    assert_eq!(exe.identity_candidates, vec![aliased], "{exe:?}");
}

/// The primary spelling verifies once even when it also
/// lists among the known teacher spellings.
#[test]
fn learned_primary_verifies_once() {
    let mut resolver = ExeResolver::new();
    resolver.set_index_dirs(Vec::new());
    let proc = ScriptedProc::dead();
    let mut scan = ScriptedScan::empty();
    scan.learned_multi(8, 99, &["/usr/bin/x", "/alt/bin/x"]);
    let exe = resolver.resolve(
        7,
        8,
        99,
        2_000_000_000,
        &proc.reads(true, Some(3_000_000_000), Some(3_000_000_000)),
        &scan.scan(),
    );
    assert_eq!(exe.resolution, ExeResolution::ScanLearned);
    assert_eq!(scan.verify_calls.get(), 2);
}

/// (b): a learned path whose current maps-domain identity
/// differs (the file was replaced) is refused.
#[test]
fn scan_learned_stale_path_refuses() {
    let mut resolver = ExeResolver::new();
    resolver.set_index_dirs(Vec::new());
    let proc = ScriptedProc::dead();
    let mut scan = ScriptedScan::empty();
    scan.learned(8, 99, "/usr/bin/x", Some((8, 1000)));
    let exe = resolver.resolve(
        7,
        8,
        99,
        2_000_000_000,
        &proc.reads(true, Some(3_000_000_000), Some(3_000_000_000)),
        &scan.scan(),
    );
    assert_eq!(exe.resolution, ExeResolution::PathUnknown);
    assert_eq!(scan.verify_calls.get(), 1);
}

/// (c): the process is gone and the scan never saw the binary,
/// but the system index holds the joined maps-domain identity.
#[test]
fn system_index_resolves_after_exit() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("tool");
    std::fs::write(&path, b"tool").unwrap();
    let path_text = path.to_string_lossy().into_owned();
    let (dev, ino) = real_maps_identity(&path_text).expect("the staged tool maps");
    let mut resolver = ExeResolver::new();
    resolver.set_index_dirs(vec![dir.path().to_path_buf()]);
    let proc = ScriptedProc::dead();
    let scan = ScriptedScan::empty();
    let exe = resolver.resolve(
        7,
        dev,
        ino,
        2_000_000_000,
        &proc.reads(true, Some(3_000_000_000), Some(3_000_000_000)),
        &scan.scan(),
    );
    assert_eq!(
        exe,
        UnboundExe {
            dev,
            ino,
            path: Some(path.to_string_lossy().into_owned()),
            resolution: ExeResolution::SystemIndex,
            identity_candidates: vec![path.to_string_lossy().into_owned()],
        }
    );
    assert_eq!(
        resolver.index_builds(),
        1,
        "the first miss builds the index once"
    );
}

/// (c): only listed dirs are indexed — a binary elsewhere never
/// resolves through the index.
#[test]
fn system_index_ignores_unlisted_dirs() {
    let listed = tempfile::tempdir().unwrap();
    let elsewhere = tempfile::tempdir().unwrap();
    let path = elsewhere.path().join("tool");
    std::fs::write(&path, b"tool").unwrap();
    let meta = std::fs::metadata(&path).unwrap();
    let mut resolver = ExeResolver::new();
    resolver.set_index_dirs(vec![listed.path().to_path_buf()]);
    let proc = ScriptedProc::dead();
    let scan = ScriptedScan::empty();
    let exe = resolver.resolve(
        7,
        kdev_of(&meta),
        meta.ino(),
        2_000_000_000,
        &proc.reads(true, Some(3_000_000_000), Some(3_000_000_000)),
        &scan.scan(),
    );
    assert_eq!(exe.resolution, ExeResolution::PathUnknown);
}

/// (d): nothing names the joined pair.
#[test]
fn unknown_identity_reports_path_unknown() {
    let mut resolver = ExeResolver::new();
    resolver.set_index_dirs(Vec::new());
    let proc = ScriptedProc::dead();
    let scan = ScriptedScan::empty();
    let exe = resolver.resolve(
        7,
        8,
        99,
        2_000_000_000,
        &proc.reads(true, Some(3_000_000_000), Some(3_000_000_000)),
        &scan.scan(),
    );
    assert_eq!(
        exe,
        UnboundExe {
            dev: 8,
            ino: 99,
            path: None,
            resolution: ExeResolution::PathUnknown,
            identity_candidates: Vec::new(),
        }
    );
}

/// A deleted binary: the index named it once, but the path no
/// longer maps, so the lookup-time verification refuses.
#[test]
fn deleted_binary_stays_unknown() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("tool");
    std::fs::write(&path, b"tool").unwrap();
    let path_text = path.to_string_lossy().into_owned();
    let (dev, ino) = real_maps_identity(&path_text).expect("the staged tool maps");
    let mut resolver = ExeResolver::new();
    resolver.set_index_dirs(vec![dir.path().to_path_buf()]);
    let proc = ScriptedProc::dead();
    let scan = ScriptedScan::empty();
    let first = resolver.resolve(
        7,
        dev,
        ino,
        2_000_000_000,
        &proc.reads(true, Some(3_000_000_000), Some(3_000_000_000)),
        &scan.scan(),
    );
    assert_eq!(first.resolution, ExeResolution::SystemIndex);
    std::fs::remove_file(&path).unwrap();
    let second = resolver.resolve(
        7,
        dev,
        ino,
        2_000_000_000,
        &proc.reads(true, Some(3_000_000_000), Some(3_000_000_000)),
        &scan.scan(),
    );
    assert_eq!(second.resolution, ExeResolution::PathUnknown);
    assert_eq!((second.dev, second.ino), (dev, ino));
}

/// A `(0, 0)` pair means the kernel read failed: unavailable
/// without any userspace read.
#[test]
fn zero_pair_is_unavailable_without_reads() {
    let mut resolver = ExeResolver::new();
    resolver.set_index_dirs(Vec::new());
    let proc = ScriptedProc::live(100, 8, 99, "/bin/x");
    let mut scan = ScriptedScan::empty();
    scan.learned(8, 99, "/usr/bin/x", Some((8, 99)));
    let exe = resolver.resolve(
        7,
        0,
        0,
        2_000_000_000,
        &proc.reads(true, Some(3_000_000_000), Some(3_000_000_000)),
        &scan.scan(),
    );
    assert_eq!(
        exe,
        UnboundExe {
            dev: 0,
            ino: 0,
            path: None,
            resolution: ExeResolution::ExeUnavailable,
            identity_candidates: Vec::new(),
        }
    );
    assert_eq!(proc.start_calls.get() + proc.exe_calls.get(), 0);
    assert_eq!(scan.verify_calls.get(), 0);
    assert_eq!(resolver.index_builds(), 0, "no pair means no index build");
}

/// The index is built once on the first miss and cached.
#[test]
fn index_is_built_once_and_cached() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("tool");
    std::fs::write(&path, b"tool").unwrap();
    let meta = std::fs::metadata(&path).unwrap();
    let mut resolver = ExeResolver::new();
    resolver.set_index_dirs(vec![dir.path().to_path_buf()]);
    let proc = ScriptedProc::dead();
    let scan = ScriptedScan::empty();
    let reads = || proc.reads(true, Some(9_000_000_000), Some(9_000_000_000));
    resolver.resolve(
        7,
        kdev_of(&meta),
        meta.ino(),
        2_000_000_000,
        &reads(),
        &scan.scan(),
    );
    resolver.resolve(
        8,
        kdev_of(&meta),
        meta.ino(),
        2_000_000_000,
        &reads(),
        &scan.scan(),
    );
    assert_eq!(resolver.index_builds(), 1);
    assert_eq!(resolver.index_len(), 1);
}

/// The index is bounded: past the cap, entries shed and the
/// length never exceeds it.
#[test]
fn index_is_bounded() {
    let dir = tempfile::tempdir().unwrap();
    for name in ["a", "b", "c", "d", "e"] {
        std::fs::write(dir.path().join(name), b"x").unwrap();
    }
    let mut resolver = ExeResolver::new();
    resolver.set_index_dirs(vec![dir.path().to_path_buf()]);
    resolver.set_index_cap(3);
    let proc = ScriptedProc::dead();
    let scan = ScriptedScan::empty();
    resolver.resolve(
        7,
        8,
        99,
        2_000_000_000,
        &proc.reads(true, Some(3_000_000_000), Some(3_000_000_000)),
        &scan.scan(),
    );
    assert_eq!(resolver.index_len(), 3);
    assert_eq!(resolver.index_shed(), 2);
}

/// A final-component symlink is never indexed: the
/// confirmation probe would refuse it, so it must not spend cap.
#[test]
fn index_skips_final_component_symlinks() {
    let dir = tempfile::tempdir().unwrap();
    let target = dir.path().join("tool");
    std::fs::write(&target, b"tool").unwrap();
    std::os::unix::fs::symlink(&target, dir.path().join("link")).unwrap();
    let mut resolver = ExeResolver::new();
    resolver.set_index_dirs(vec![dir.path().to_path_buf()]);
    let proc = ScriptedProc::dead();
    let scan = ScriptedScan::empty();
    resolver.resolve(
        7,
        8,
        99,
        2_000_000_000,
        &proc.reads(true, Some(3_000_000_000), Some(3_000_000_000)),
        &scan.scan(),
    );
    assert_eq!(resolver.index_len(), 1);
}

/// A prepared index answers the first miss without a walk.
#[test]
fn prepared_index_answers_the_first_miss() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("tool");
    std::fs::write(&path, b"tool").unwrap();
    let (dev, ino) = real_maps_identity(path.to_str().unwrap()).unwrap();
    let mut resolver = ExeResolver::new();
    resolver.set_index_dirs(vec![dir.path().to_path_buf()]);
    resolver.set_now(1_000_000_000);
    resolver.prepare();
    assert_eq!(
        resolver.system_index_hits(dev, ino),
        [path.to_str().unwrap().to_owned()]
    );
    assert_eq!(resolver.index_builds(), 1);
}

/// A tree that did not change is not walked again, however old the index.
#[test]
fn index_keeps_an_unchanged_tree() {
    let dir = tempfile::tempdir().unwrap();
    std::fs::write(dir.path().join("tool"), b"tool").unwrap();
    let settle = |age| {
        let old = std::time::SystemTime::now() - std::time::Duration::from_secs(age);
        std::fs::File::open(dir.path())
            .and_then(|file| file.set_modified(old))
            .unwrap();
    };
    settle(3_600);
    let mut resolver = ExeResolver::new();
    resolver.set_index_dirs(vec![dir.path().to_path_buf(), dir.path().join("absent")]);
    resolver.set_now(1_000_000_000);
    resolver.refresh_index_if_stale();
    resolver.set_now(1_000_000_000 + 2 * INDEX_REFRESH_WINDOW_NS);
    resolver.refresh_index_if_stale();
    assert_eq!(resolver.index_builds(), 1, "nothing changed");
    std::fs::write(dir.path().join("other"), b"other").unwrap();
    settle(1_800);
    resolver.set_now(1_000_000_000 + 4 * INDEX_REFRESH_WINDOW_NS);
    resolver.refresh_index_if_stale();
    assert_eq!((resolver.index_builds(), resolver.index_len()), (2, 2));
}

/// A rebuild takes a bounded piece per call. Until it is complete the older
/// index answers, and then the new one replaces it whole.
#[test]
fn index_rebuild_never_holds_the_caller() {
    let dir = tempfile::tempdir().unwrap();
    let write = |name: String| std::fs::write(dir.path().join(name), b"tool").unwrap();
    for file in 0..300 {
        write(format!("old-{file:03}"));
    }
    let mut resolver = ExeResolver::new();
    resolver.set_index_dirs(vec![dir.path().to_path_buf()]);
    resolver.set_rebuild_slice(Duration::ZERO, Duration::ZERO);
    resolver.set_now(1_000_000_000);
    resolver.refresh_index_if_stale();
    assert_eq!(resolver.index_len(), 300, "the first build runs to its end");
    for file in 0..300 {
        write(format!("new-{file:03}"));
    }
    resolver.set_now(1_000_000_000 + 2 * INDEX_REFRESH_WINDOW_NS);
    let mut calls = 0;
    while resolver.index_len() == 300 {
        resolver.refresh_index_if_stale();
        calls += 1;
        assert!(calls < 100, "the rebuild ends");
    }
    assert_eq!((resolver.index_len(), resolver.index_builds()), (600, 2));
    // 600 names listed and indexed, 64 a call.
    assert!(calls >= 18, "{calls} calls");
    // Between two slices the caller is left alone.
    write("one-more".into());
    resolver.set_rebuild_slice(Duration::ZERO, Duration::from_secs(3_600));
    resolver.set_now(1_000_000_000 + 4 * INDEX_REFRESH_WINDOW_NS);
    for _ in 0..100 {
        resolver.refresh_index_if_stale();
    }
    assert_eq!((resolver.index_len(), resolver.index_builds()), (600, 3));
}

/// The walk reads directories only: a file whose inode cannot be read
/// (a listable directory that refuses lookups) is indexed all the same.
#[test]
fn index_reads_no_inode_per_entry() {
    use std::os::unix::fs::PermissionsExt as _;
    let dir = tempfile::tempdir().unwrap();
    let locked = dir.path().join("bin");
    std::fs::create_dir(&locked).unwrap();
    std::fs::write(locked.join("tool"), b"tool").unwrap();
    std::fs::set_permissions(&locked, std::fs::Permissions::from_mode(0o444)).unwrap();
    let mut resolver = ExeResolver::new();
    resolver.set_index_dirs(vec![locked.clone()]);
    resolver.refresh_index_if_stale();
    assert_eq!(resolver.index_len(), 1);
    std::fs::set_permissions(&locked, std::fs::Permissions::from_mode(0o755)).unwrap();
}

/// LIM-1: the index cap is pinned from measurement (5,675
/// entries walked on the build host) and is never lowered.
#[test]
fn index_cap_pinned_from_measurement() {
    assert_eq!(DEFAULT_MAX_SYSTEM_INDEX_ENTRIES, 65_536);
}

/// The index refreshes at most every few seconds.
#[test]
fn index_refresh_is_gated_by_time() {
    let dir = tempfile::tempdir().unwrap();
    std::fs::write(dir.path().join("a"), b"x").unwrap();
    let mut resolver = ExeResolver::new();
    resolver.set_index_dirs(vec![dir.path().to_path_buf()]);
    resolver.set_now(1_000_000_000);
    let proc = ScriptedProc::dead();
    let scan = ScriptedScan::empty();
    let reads = || proc.reads(true, Some(9_000_000_000), Some(9_000_000_000));
    resolver.resolve(7, 8, 99, 2_000_000_000, &reads(), &scan.scan());
    assert_eq!(resolver.index_builds(), 1);
    resolver.set_now(1_000_000_000 + 1_000_000_000);
    resolver.resolve(7, 8, 99, 2_000_000_000, &reads(), &scan.scan());
    assert_eq!(resolver.index_builds(), 1, "no rebuild within the window");
    std::fs::write(dir.path().join("b"), b"x").unwrap();
    resolver.set_now(1_000_000_000 + 60_000_000_000);
    resolver.resolve(7, 8, 99, 2_000_000_000, &reads(), &scan.scan());
    assert_eq!(resolver.index_builds(), 2, "a stale index rebuilds");
    assert_eq!(resolver.index_len(), 2);
}

/// (c) on a btrfs-style host: the EXEC's mapped device differs
/// from the path's stat device, but the mapped identity matches,
/// so the index still resolves. The scripted maps answer stands
/// in for the split-device host.
#[test]
fn system_index_bridges_split_stat_and_maps_devices() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("tool");
    std::fs::write(&path, b"tool").unwrap();
    let path_text = path.to_string_lossy().into_owned();
    let meta = std::fs::metadata(&path).unwrap();
    let mapped_dev = meta.dev().wrapping_add(0x1_0000_0000);
    assert_ne!(
        mapped_dev,
        meta.dev(),
        "the test needs split stat/maps devices"
    );
    let mut resolver = ExeResolver::new();
    resolver.set_index_dirs(vec![dir.path().to_path_buf()]);
    resolver.set_scripted_maps_identities(HashMap::from([(
        path_text.clone(),
        (mapped_dev, meta.ino()),
    )]));
    let proc = ScriptedProc::dead();
    let scan = ScriptedScan::empty();
    let exe = resolver.resolve(
        7,
        mapped_dev,
        meta.ino(),
        2_000_000_000,
        &proc.reads(true, Some(3_000_000_000), Some(3_000_000_000)),
        &scan.scan(),
    );
    assert_eq!(
        exe,
        UnboundExe {
            dev: mapped_dev,
            ino: meta.ino(),
            path: Some(path_text.clone()),
            resolution: ExeResolution::SystemIndex,
            identity_candidates: vec![path_text],
        }
    );
}

/// (c): a stat-domain pair that never mapped to the indexed path
/// (the btrfs split read backwards) stays unknown: stat alone
/// never confirms an EXEC pair.
#[test]
fn system_index_refuses_stat_only_pairs() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("tool");
    std::fs::write(&path, b"tool").unwrap();
    let path_text = path.to_string_lossy().into_owned();
    let meta = std::fs::metadata(&path).unwrap();
    let mut resolver = ExeResolver::new();
    resolver.set_index_dirs(vec![dir.path().to_path_buf()]);
    resolver.set_scripted_maps_identities(HashMap::from([(
        path_text,
        (meta.dev().wrapping_add(1), meta.ino()),
    )]));
    let proc = ScriptedProc::dead();
    let scan = ScriptedScan::empty();
    let exe = resolver.resolve(
        7,
        meta.dev(),
        meta.ino(),
        2_000_000_000,
        &proc.reads(true, Some(3_000_000_000), Some(3_000_000_000)),
        &scan.scan(),
    );
    assert_eq!(exe.resolution, ExeResolution::PathUnknown);
    assert_eq!((exe.dev, exe.ino, exe.path), (meta.dev(), meta.ino(), None));
}

/// The mapping probe names the file's own maps identity: the ino
/// always matches stat (inos are not device-domain values), and
/// the pair is stable across calls.
#[test]
fn maps_probe_names_the_file_it_maps() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("tool");
    std::fs::write(&path, b"tool").unwrap();
    let path_text = path.to_string_lossy().into_owned();
    let meta = std::fs::metadata(&path).unwrap();
    let first = real_maps_identity(&path_text).expect("the staged tool maps");
    assert_eq!(first.1, meta.ino(), "the mapped ino is the file's ino");
    let second = real_maps_identity(&path_text).expect("the probe is repeatable");
    assert_eq!(first, second, "the mapped identity is stable");
}

/// The mapping probe fails closed: missing, empty, and
/// non-file paths read `None`, never a guessed pair.
#[test]
fn maps_probe_fails_closed() {
    let dir = tempfile::tempdir().unwrap();
    assert_eq!(
        real_maps_identity(dir.path().join("absent").to_str().unwrap()),
        None
    );
    let empty = dir.path().join("empty");
    std::fs::write(&empty, b"").unwrap();
    assert_eq!(
        real_maps_identity(empty.to_str().unwrap()),
        None,
        "an empty file has no page to map"
    );
    assert_eq!(
        real_maps_identity(dir.path().to_str().unwrap()),
        None,
        "a directory is not mappable"
    );
}

/// The maps parser finds the covering mapping (wide major/minor
/// included) and skips malformed lines without failing the read.
#[test]
fn maps_parser_finds_the_covering_mapping() {
    let maps = "\
00400000-00401000 r--p 00000000 103:04 99 /bin/x
malformed line without fields
7f00-7g00 r--p 00000000 00:00 0
7fab0000-7fab1000 r--p 00000000 00:2f 4242 /lib/y
";
    let expect = scopekit_identity::dev::MapsDev {
        major: 0x103,
        minor: 0x04,
    }
    .to_kernel()
    .word();
    assert_eq!(maps_identity_at(maps.as_bytes(), 0x0040_0000), Some((expect, 99)));
    assert_eq!(maps_identity_at(maps.as_bytes(), 0x0040_0fff), Some((expect, 99)));
    assert_eq!(maps_identity_at(maps.as_bytes(), 0x0040_1000), None);
    assert_eq!(
        maps_identity_at(maps.as_bytes(), 0x7fab_0000).map(|pair| pair.1),
        Some(4242)
    );
    assert_eq!(maps_identity_at(b"", 0x0040_0000), None);
}

/// Before 6.8 the maps of an overlay file name the layer's file, while the
/// kernel records the overlay's inode. The opened file proves that pair only
/// where `fstat` gives the overlay's own device.
#[test]
fn an_overlay_file_is_named_by_the_pair_the_kernel_records_only_when_proven() {
    let word = |major, minor| {
        scopekit_identity::dev::MapsDev::from(Device { major, minor })
            .to_kernel()
            .word()
    };
    let kernel = (word(0, 42), 149_700);
    let mapped = (word(0, 22), 149_700);
    let file = |stat_dev, mount_dev| {
        Some(OverlayFile {
            stat_dev,
            mount_dev,
            ino: 149_700,
        })
    };

    assert_eq!(exec_pair(mapped, file((0, 42), (0, 42))), kernel);
    // Another file of that number: on another overlay, on a plain file
    // system, and on a second layer of an overlay that cannot tell them apart.
    assert_ne!(exec_pair(mapped, file((0, 51), (0, 51))), kernel);
    assert_eq!(exec_pair(mapped, None), mapped);
    assert_eq!(exec_pair(mapped, file((0, 44), (0, 42))), mapped);
    // From 6.8 the maps name the overlay's inode, whatever `fstat` says.
    assert_eq!(exec_pair(kernel, file((0, 44), (0, 42))), kernel);
}
