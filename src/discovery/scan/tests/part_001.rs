
use super::super::engine::tests::ParkedSleep;
use super::super::scan_pass::{
    SCAN_IN_PROGRESS_SUBJECT, decode_cursor_bytes, scan_in_progress_reason,
};
use super::*;
use scopekit_elf::{ProofMeter, read_export_facts};

/// Synthetic export facts for cache-accounting fixtures: no getter, no
/// witness fault, no definitions beyond what the caller lists.
fn elf_export_facts(abi: ElfAbi, exports: Vec<(String, u64)>) -> ElfExportFacts {
    ElfExportFacts {
        abi,
        exports,
        definition_exports: Vec::new(),
        getter_present: false,
        witness_fault: false,
        excluded_anchor_ranges: Vec::new(),
        plain: Plain::No,
        read_ns: crate::attach::monotonic_ns().expect("monotonic clock reads"),
    }
}
/// The scheduling latch match is exact membership, never a substring
/// search: every budget-stop constant matches, while a composed
/// reason (a pin-wait detail prefixed with a module pathname, a
/// budget phrase with an action suffix, an unknown refusal) does
/// not — a pathname containing diagnostic vocabulary can never
/// classify as a capture-wide budget stop.
#[test]
fn budget_stop_latch_match_is_exact_membership() {
    for reason in BUDGET_EXHAUSTION_REASONS {
        assert!(
            is_capture_budget_stop_reason(reason),
            "the latch must match its own constant: {reason}"
        );
    }
    let poisoned_path = format!("/tmp/probe/{WORK_CEILING_REASON}/libx.so");
    let composed = format!("{poisoned_path}: library file open waits; the pin waits");
    // `&'static str` latches only; leak the composed strings so the
    // negative controls exercise the real signature.
    let composed: &'static str = Box::leak(composed.into_boxed_str());
    assert!(
        !is_capture_budget_stop_reason(composed),
        "a pathname carrying the ceiling phrase must not match"
    );
    let suffixed: &'static str = Box::leak(
        format!("{WORK_CEILING_REASON}; the pin waits for the next tick").into_boxed_str(),
    );
    assert!(
        !is_capture_budget_stop_reason(suffixed),
        "a budget phrase with a suffix must not match"
    );
    assert!(
        !is_capture_budget_stop_reason(REPLACED_PROVIDER_REASON),
        "a routine per-member refusal must not match"
    );
}

fn exclusion_inputs(excludes: &[PathBuf]) -> (ExcludePaths, ExcludeNames) {
    use std::os::unix::ffi::OsStrExt as _;
    use std::os::unix::fs::MetadataExt as _;
    let paths = excludes
        .iter()
        .filter(|e| e.as_os_str().as_bytes().contains(&b'/'))
        .filter_map(|e| {
            std::fs::metadata(e)
                .ok()
                .map(|m| (e.clone(), m.dev(), m.ino()))
        })
        .collect();
    let names = excludes
        .iter()
        .filter(|e| !e.as_os_str().as_bytes().contains(&b'/'))
        .map(|e| (e.clone(), e.as_os_str().as_bytes().to_vec()))
        .collect();
    (paths, names)
}

/// A full `--exclude-module` path excludes exactly that file by identity.
#[test]
fn exclude_match_path_excludes_exactly_that_file() {
    let dir = tempfile::tempdir().unwrap();
    let target = dir.path().join("libtarget.so.1");
    let other = dir.path().join("libother.so.1");
    std::fs::write(&target, b"fake-a").unwrap();
    std::fs::write(&other, b"fake-b").unwrap();
    let (paths, names) = exclusion_inputs(std::slice::from_ref(&target));
    assert_eq!(paths.len(), 1);
    let file = File::open(&target).unwrap();
    assert_eq!(
        exclude_match(target.to_str().unwrap(), &file, &paths, &names),
        Some(target.clone())
    );
    let other_file = File::open(&other).unwrap();
    assert_eq!(
        exclude_match(other.to_str().unwrap(), &other_file, &paths, &names),
        None
    );
}

/// A symlinked exclusion path follows the link like `--module` does.
#[test]
fn exclude_match_path_follows_symlinks() {
    let dir = tempfile::tempdir().unwrap();
    let real = dir.path().join("libreal.so.1");
    let link = dir.path().join("liblink.so");
    std::fs::write(&real, b"fake").unwrap();
    std::os::unix::fs::symlink(&real, &link).unwrap();
    let (paths, names) = exclusion_inputs(std::slice::from_ref(&link));
    assert_eq!(paths.len(), 1);
    let file = File::open(&real).unwrap();
    assert_eq!(
        exclude_match(real.to_str().unwrap(), &file, &paths, &names),
        Some(link.clone())
    );
}

/// The same path string in another mount namespace is a different file
/// (different identity) and is NOT excluded: matching is by fstat
/// identity, never by path string.
#[test]
fn exclude_match_path_ignores_a_different_file_at_the_same_path() {
    let dir = tempfile::tempdir().unwrap();
    let excluded = dir.path().join("libns.so.1");
    let stranger = dir.path().join("libother.so.1");
    std::fs::write(&excluded, b"fake-a").unwrap();
    std::fs::write(&stranger, b"fake-b").unwrap();
    let (paths, names) = exclusion_inputs(std::slice::from_ref(&excluded));
    // Same path string as the exclusion, but a different file's handle.
    let stranger_file = File::open(&stranger).unwrap();
    assert_eq!(
        exclude_match(excluded.to_str().unwrap(), &stranger_file, &paths, &names),
        None
    );
}

/// A bare `--exclude-module` name matches every file with that basename.
#[test]
fn exclude_match_bare_name_matches_basename() {
    let dir = tempfile::tempdir().unwrap();
    let named = dir.path().join("libbare.so.0");
    std::fs::write(&named, b"not-an-elf").unwrap();
    let bare = PathBuf::from("libbare.so.0");
    let (paths, names) = exclusion_inputs(std::slice::from_ref(&bare));
    assert!(paths.is_empty());
    let file = File::open(&named).unwrap();
    assert_eq!(
        exclude_match(named.to_str().unwrap(), &file, &paths, &names),
        Some(bare)
    );
}

/// A bare name matching no basename still matches by ELF soname, across
/// versions: `libp11-kit.so.0` matches both `.0.4.8` and `.0.4.5`.
#[test]
fn exclude_match_bare_name_matches_soname_across_versions() {
    use crate::discovery::elf_needed::fixture::{ElfSpec, build_elf, write_elf};
    let dir = tempfile::tempdir().unwrap();
    let v1 = write_elf(
        dir.path(),
        "libp11-kit.so.0.4.8",
        &build_elf(&ElfSpec::lib(b"libp11-kit.so.0", &[])),
    );
    let v2 = write_elf(
        dir.path(),
        "libp11-kit.so.0.4.5",
        &build_elf(&ElfSpec::lib(b"libp11-kit.so.0", &[])),
    );
    let bare = PathBuf::from("libp11-kit.so.0");
    let (paths, names) = exclusion_inputs(std::slice::from_ref(&bare));
    for path in [&v1, &v2] {
        let file = File::open(path).unwrap();
        assert_eq!(
            exclude_match(path.to_str().unwrap(), &file, &paths, &names),
            Some(bare.clone()),
            "{}",
            path.display()
        );
    }
    // An exact file name matches that version only.
    let exact = PathBuf::from("libp11-kit.so.0.4.8");
    let (paths, names) = exclusion_inputs(std::slice::from_ref(&exact));
    let file = File::open(&v1).unwrap();
    assert_eq!(
        exclude_match(v1.to_str().unwrap(), &file, &paths, &names),
        Some(exact.clone())
    );
    let file = File::open(&v2).unwrap();
    assert_eq!(
        exclude_match(v2.to_str().unwrap(), &file, &paths, &names),
        None
    );
}

/// A mapped file both hinted (`--module`) and excluded is refused at
/// discovery with a named error, before any attach. Uses a stopped
/// child and one of its own mapped libraries, so no host path is
/// hard-coded.
#[test]
fn scan_refuses_a_module_both_hinted_and_excluded() {
    let child = crate::inspect_system::demotion_retirement_producer_tests::OwnedStoppedChild::new();
    let pid = child.id();
    let maps = std::fs::read_to_string(format!("/proc/{pid}/maps"))
        .expect("own stopped child maps are readable");
    let so = maps
        .lines()
        .filter_map(|line| line.rsplit(' ').next())
        .find(|path| path.contains(".so") && std::path::Path::new(path).is_absolute())
        .expect("a stopped shell maps at least one shared library")
        .to_string();
    let basename = std::path::Path::new(&so)
        .file_name()
        .expect("mapped library has a file name")
        .to_os_string();
    let hooks = HookRegistry::builtin();
    let hints = vec![PathBuf::from(&so)];
    let mut budget = CaptureWorkBudget::default();
    budget.set_excludes(vec![PathBuf::from(basename)]);
    let error = scan_pid(
        &ScanRequest {
            pid,
            hints: &hints,
            hooks: &hooks,
        },
        &mut budget,
    )
    .expect_err("a hinted file matched by --exclude-module is refused");
    assert!(
        error.contains("both named by --module and matched by --exclude-module"),
        "{error}"
    );
}

/// A getter manifest's program object is memory-scanned like a
/// provider without narrowing the scan, and an empty result there is
/// no loss (its getter hooks own runtime tables). Twins: without the
/// identity the exportless program is only examined; named by
/// `--module` the same empty object keeps its no-table row.
#[test]
fn a_getter_manifest_program_object_is_scanned_without_narrowing() {
    use std::os::unix::fs::MetadataExt as _;
    let child = crate::inspect_system::demotion_retirement_producer_tests::OwnedStoppedChild::new();
    let pid = child.id();
    let exe = std::fs::read_link(format!("/proc/{pid}/exe")).expect("own child exe");
    let meta = std::fs::metadata(&exe).expect("own child exe stat");
    let exe = exe.display().to_string();
    let hooks = HookRegistry::builtin();
    let scan = |objects: Vec<(u64, u64)>, hints: &[PathBuf]| {
        let mut budget = CaptureWorkBudget::default();
        budget.set_getter_objects(objects);
        match scan_pid(
            &ScanRequest {
                pid,
                hints,
                hooks: &hooks,
            },
            &mut budget,
        )
        .expect("own stopped child scans")
        {
            ScanOutcome::Scanned {
                modules, skipped, ..
            } => (modules, skipped),
            ScanOutcome::Unavailable { reason, .. } => {
                panic!("own stopped child memory is readable: {reason}")
            }
        }
    };
    let has_module = |modules: &[ScannedModule]| modules.iter().any(|m| m.path == exe);
    let no_table_row = |skipped: &[Skipped]| {
        skipped
            .iter()
            .any(|skip| skip.subject == exe && skip.reason.contains(NO_TABLE_FOUND_MARKER))
    };
    let (modules, _) = scan(Vec::new(), &[]);
    assert!(
        !has_module(&modules),
        "an exportless program is not scanned"
    );
    let (modules, skipped) = scan(vec![(meta.dev(), meta.ino())], &[]);
    assert!(has_module(&modules), "the getter program object is scanned");
    assert!(!no_table_row(&skipped), "{skipped:?}");
    let (modules, skipped) = scan(Vec::new(), &[PathBuf::from(&exe)]);
    assert!(has_module(&modules));
    assert!(
        no_table_row(&skipped),
        "--module keeps its row: {skipped:?}"
    );
}

/// F5: under `--module` narrowing, a disjoint `--exclude-module` is
/// still evaluated (before the hint filter): the excluded mapping is
/// recorded as excluded, never misreported as "matched no mapped file",
/// while the hinted module is still examined and nothing is attached
/// for the excluded one. Uses a stopped child and two of its own
/// mapped libraries with distinct basenames, so no host path is
/// hard-coded.
#[test]
fn scan_records_excluded_mappings_despite_module_narrowing() {
    let child = crate::inspect_system::demotion_retirement_producer_tests::OwnedStoppedChild::new();
    let pid = child.id();
    let maps = std::fs::read_to_string(format!("/proc/{pid}/maps"))
        .expect("own stopped child maps are readable");
    let mut libs: Vec<String> = maps
        .lines()
        .filter_map(|line| line.rsplit(' ').next())
        .filter(|path| path.contains(".so") && std::path::Path::new(path).is_absolute())
        .map(str::to_string)
        .collect();
    libs.sort();
    libs.dedup();
    assert!(
        !libs.is_empty(),
        "a stopped shell maps at least one shared library"
    );
    let basename_of = |path: &str| {
        std::path::Path::new(path)
            .file_name()
            .expect("mapped library has a file name")
            .to_os_string()
    };
    let hinted = libs
        .iter()
        .find(|path| basename_of(path) != basename_of(&libs[0]))
        .expect("the child maps libraries with distinct basenames")
        .clone();
    let excluded = libs[0].clone();
    assert_ne!(basename_of(&hinted), basename_of(&excluded));
    let hooks = HookRegistry::builtin();
    let hints = vec![PathBuf::from(&hinted)];
    let mut budget = CaptureWorkBudget::default();
    budget.set_excludes(vec![PathBuf::from(basename_of(&excluded))]);
    let outcome = scan_pid(
        &ScanRequest {
            pid,
            hints: &hints,
            hooks: &hooks,
        },
        &mut budget,
    )
    .expect("a disjoint exclusion beside --module narrowing succeeds");
    let _ = outcome;
    assert!(
        budget
            .excluded()
            .iter()
            .any(|record| record.path == excluded),
        "the narrowed-out exclusion is recorded, not unmatched: {:?}",
        budget.excluded()
    );
    assert!(
        budget.excluded().iter().all(|record| record.path != hinted),
        "the hinted module is examined, never excluded: {:?}",
        budget.excluded()
    );
}

/// An exclusion matching nothing returns no match (the caller reports
/// the input as unmatched).
#[test]
fn exclude_match_reports_no_match_for_unrelated_files() {
    let dir = tempfile::tempdir().unwrap();
    let unrelated = dir.path().join("libunrelated.so");
    std::fs::write(&unrelated, b"not-an-elf").unwrap();
    let missing = dir.path().join("libmissing.so");
    let (paths, names) = exclusion_inputs(&[missing, PathBuf::from("libnope.so")]);
    assert!(paths.is_empty(), "an unresolvable path matches nothing");
    let file = File::open(&unrelated).unwrap();
    assert_eq!(
        exclude_match(unrelated.to_str().unwrap(), &file, &paths, &names),
        None
    );
}

/// M2: an exact `--module` path names the scanned module it narrows in.
/// Holds both before and after the narrowing derivation (the old
/// identity match agrees here); guards the mechanism swap.
#[test]
fn scan_names_a_module_narrowed_in_by_its_exact_path() {
    let mut fixture = BracketFixture::new(8, true);
    let view = ProcessView::open(fixture.view.id(), fixture.view.pid()).unwrap();
    let hints = [fixture.path.clone()];
    let outcome = scan_process_view_with_io(
        &ScanRequest {
            pid: view.pid(),
            hints: &hints,
            hooks: &HookRegistry::builtin(),
        },
        &view,
        &mut CaptureWorkBudget::default(),
        &mut fixture,
    )
    .unwrap();
    assert_eq!(outcome.modules().len(), 1, "{:#?}", outcome.skipped());
    assert_eq!(
        outcome.modules()[0].module_hint,
        Some(fixture.path.clone()),
        "the attributed narrowing hint is the named signal"
    );
}

/// M2: an inode alias confirmed against the opened files (a hardlink)
/// names the scanned module. Holds both before and after the narrowing
/// derivation; guards the mechanism swap.
#[test]
fn scan_names_a_module_narrowed_in_by_a_confirmed_inode_alias() {
    let mut fixture = BracketFixture::new(8, true);
    let alias = fixture._dir.path().join("provider-alias.so");
    std::fs::hard_link(&fixture.path, &alias).unwrap();
    let view = ProcessView::open(fixture.view.id(), fixture.view.pid()).unwrap();
    let hints = [alias.clone()];
    let outcome = scan_process_view_with_io(
        &ScanRequest {
            pid: view.pid(),
            hints: &hints,
            hooks: &HookRegistry::builtin(),
        },
        &view,
        &mut CaptureWorkBudget::default(),
        &mut fixture,
    )
    .unwrap();
    assert_eq!(outcome.modules().len(), 1, "{:#?}", outcome.skipped());
    assert_eq!(
        outcome.modules()[0].module_hint,
        Some(alias),
        "the confirmed alias is the named signal"
    );
}

/// M2: a bare `--module` name never narrows a mapped file in — not even
/// its own basename — so no scanned module can ever carry a
/// basename/soname naming. The basename/soname branches are dead.
#[test]
fn bare_module_name_narrows_no_mapped_file_in() {
    let mut fixture = BracketFixture::new(8, true);
    let view = ProcessView::open(fixture.view.id(), fixture.view.pid()).unwrap();
    let bare = PathBuf::from("provider.so");
    let outcome = scan_process_view_with_io(
        &ScanRequest {
            pid: view.pid(),
            hints: std::slice::from_ref(&bare),
            hooks: &HookRegistry::builtin(),
        },
        &view,
        &mut CaptureWorkBudget::default(),
        &mut fixture,
    )
    .unwrap();
    assert!(
        outcome.modules().is_empty(),
        "a bare name narrows everything out: {:?}",
        outcome
            .modules()
            .iter()
            .map(|module| &module.path)
            .collect::<Vec<_>>()
    );
    assert!(
        outcome
            .skipped()
            .iter()
            .any(|skip| { skip.subject == "provider.so" && skip.reason == HINT_NOT_MAPPED_REASON }),
        "the bare hint matches no mapped file: {:?}",
        outcome.skipped()
    );
}

#[test]
fn held_scan_transfers_opened_nonprovider_and_invalidates_failed_brackets() {
    use crate::discovery::kernel_identity::ExaminedCustody;
    use crate::discovery::sweep_attribution::{SegmentPolicy};
    use scopekit_hostenv::lease::{ReservationOwner};
    use std::os::fd::AsRawFd;
    for failure in 0..4 {
        let mut fixture = BracketFixture::new(8, false);
        let meta = std::fs::metadata(&fixture.path).unwrap();
        let identity = scopekit_identity::file::keys::StatFileId::from_word(meta.dev(), meta.ino());
        fixture.mapped = Some((identity, identity));
        fixture.fail_open_b = failure == 1;
        fixture.fail_read_b = failure == 2;
        fixture.fail_generation = failure == 3;
        // Script maps/memory reads, but retain the real file the scanner
        // opened. This does not claim a live kernel identity proof.
        let view = ProcessView::open(fixture.view.id(), fixture.view.pid()).unwrap();
        let hooks = HookRegistry::builtin();
        let owner = ReservationOwner::for_examined(SegmentPolicy::from_headroom(16, 0, 0), 2);
        let mut custody = ExaminedCustody::new(owner.clone(), BTreeMap::new());
        // The offer's real census has a wall-time budget; what is tested
        // here is what the scan does with the file it offered.
        custody.pose_census_for_test(SegmentPolicy::from_headroom(16, 0, 0));
        let scan = custody.begin_scan();
        let mut budget = CaptureWorkBudget::default();
        let (outcome, examined, _, _) = scan_view_with_custody(
            &ScanRequest {
                pid: view.pid(),
                hints: &[],
                hooks: &hooks,
            },
            &view,
            &mut budget,
            &mut fixture,
            false,
            &mut custody,
            scan,
        )
        .unwrap();
        if failure == 0 {
            assert!(outcome.mapping_scan_completed());
            assert_eq!(examined.len(), 1);
            assert_eq!(
                owner.snapshot().examined,
                1,
                "scan returned metadata without its exact File"
            );
            let fd = custody.file_for_test(scan).unwrap().as_raw_fd();
            std::fs::remove_file(&fixture.path).unwrap();
            assert!(custody.file_for_test(scan).unwrap().metadata().is_ok());
            // The fd number may be reused by a parallel test the moment
            // custody drops, so prove closure by object identity instead:
            // afterwards the number is free or names a different object.
            let identity = crate::discovery::identity::test_fixture::record_open_fd(fd);
            drop(custody);
            crate::discovery::identity::test_fixture::assert_fd_closed(fd, identity);
        } else {
            assert!(!outcome.mapping_scan_completed());
            assert!(examined.is_empty());
            assert_eq!(
                owner.snapshot().examined,
                0,
                "failed scan retained file custody"
            );
        }
    }
}

pub(super) fn final_maps_refusal(
    view: &ProcessView,
    budget: &mut CaptureWorkBudget,
    read_failure: bool,
) -> ScanOutcome {
    let mut fixture = BracketFixture::new(8, true);
    fixture.fail_open_b = !read_failure;
    fixture.fail_read_b = read_failure;
    let hints = [fixture.path.clone()];
    scan_process_view_with_io(
        &ScanRequest {
            pid: view.pid(),
            hints: &hints,
            hooks: &HookRegistry::builtin(),
        },
        view,
        budget,
        &mut fixture,
    )
    .unwrap()
}

pub(super) fn bracket_refusal(view: &ProcessView, budget: &mut CaptureWorkBudget) -> ScanOutcome {
    let mut fixture = BracketFixture::new(8, true);
    fixture.maps_b = fixture.maps_b.replace("4000-6000", "4000-4810");
    let hints = [fixture.path.clone()];
    scan_process_view_with_io(
        &ScanRequest {
            pid: view.pid(),
            hints: &hints,
            hooks: &HookRegistry::builtin(),
        },
        view,
        budget,
        &mut fixture,
    )
    .unwrap()
}

// Raw maps text is authored independently of candidate_groups/MapIndex. Only
// the temporary file identity is interpolated; no production maps builder is used.
struct BracketFixture {
    _dir: tempfile::TempDir,
    path: PathBuf,
    extra: Vec<PathBuf>,
    view: ProcessView,
    maps_a: String,
    maps_b: String,
    mem: File,
    log: std::rc::Rc<std::cell::RefCell<Vec<String>>>,
    maps_reads: usize,
    before_b: Option<(u64, u64)>,
    fail_open_b: bool,
    fail_read_b: bool,
    fail_generation: bool,
    /// `/proc/<pid>/mem` refuses to open (EIO): the scan keeps its
    /// object inventory but no target-memory table read happens.
    fail_mem_open: bool,
    expire_at_b: bool,
    /// Monotonic-clock reads fail during the maps-B snapshot, so the
    /// bracket meets `SCAN_CLOCK_REASON` instead of a deadline.
    fail_clock_at_b: bool,
    /// Work units `final_generation` spends before proving the
    /// generation (0 spends nothing, like before): production proves
    /// the filesystem there, which spends budget work.
    final_generation_spend: u64,
    /// The work allowed from maps B on. What the scan spends before depends
    /// on the machine's mount table, which can change between two scans.
    work_from_b: Option<u64>,
    /// The same for attempted I/O.
    io_from_b: Option<u64>,
    /// Scripted `vm_file` identities (held fd, every target range); `None`
    /// reads the real ones.
    mapped: Option<(
        scopekit_identity::file::keys::StatFileId,
        scopekit_identity::file::keys::StatFileId,
    )>,
    /// Scripted `/proc/<pid>/exe` target; `None` reads the live link.
    /// Models an exec between passes (same pid and start time, new
    /// image): decode cursors must miss across it.
    exe_override: Option<PathBuf>,
    /// An unmapped `[start, end)` range: a read that crosses its start
    /// returns the bytes before it and a read that starts inside it
    /// fails, like `/proc/<pid>/mem` at a hole.
    hole: Option<(u64, u64)>,
    /// Filesystem magic of the scripted held identity: ext4 unless a
    /// twin models an overlay mapping that needs the witness.
    held_magic: u64,
}

thread_local! {
    /// Generation probes issued on this thread when the bracket
    /// fixture's `final_generation` returned: probes counted after
    /// this mark are the closing bracket's own.
    static FINAL_GENERATION_PROBES: std::cell::Cell<Option<u64>> =
        const { std::cell::Cell::new(None) };
}

struct BracketMemory {
    file: File,
    log: std::rc::Rc<std::cell::RefCell<Vec<String>>>,
    hole: Option<(u64, u64)>,
}

impl ScanMemory for BracketMemory {
    fn read_memory_at(&self, bytes: &mut [u8], offset: u64) -> std::io::Result<usize> {
        self.log
            .borrow_mut()
            .push(format!("memory {offset:x} {}", bytes.len()));
        let readable = match self.hole {
            Some((start, end)) if (start..end).contains(&offset) => {
                return Err(std::io::Error::from_raw_os_error(libc::EIO));
            }
            Some((start, _)) if offset < start => bytes.len().min((start - offset) as usize),
            _ => bytes.len(),
        };
        self.file.read_at(&mut bytes[..readable], offset)
    }
}

impl ScanIo for BracketFixture {
    type Memory = BracketMemory;
    fn open_maps(
        &mut self,
        _: &ProcessView,
        budget: &mut CaptureWorkBudget,
    ) -> std::io::Result<Box<dyn Read>> {
        self.maps_reads += 1;
        if self.maps_reads == 2 {
            self.before_b = Some((budget.attempted_io_bytes(), budget.work_units_count()));
            if let Some(bytes) = self.io_from_b {
                budget.set_io_left_for_test(bytes);
            }
            if let Some(units) = self.work_from_b {
                budget.set_work_ceiling_for_test(budget.work_units_count() + units);
            }
        }
        self.log
            .borrow_mut()
            .push(format!("maps {}", self.maps_reads));
        if self.maps_reads == 2 && self.fail_open_b {
            return Err(std::io::Error::other("injected maps B open failure"));
        }
        if self.maps_reads == 2 && self.fail_read_b {
            struct FailedRead;
            impl Read for FailedRead {
                fn read(&mut self, _: &mut [u8]) -> std::io::Result<usize> {
                    Err(std::io::Error::other("injected maps B read failure"))
                }
            }
            return Ok(Box::new(FailedRead));
        }
        Ok(Box::new(std::io::Cursor::new(
            if self.maps_reads == 1 {
                &self.maps_a
            } else {
                &self.maps_b
            }
            .as_bytes()
            .to_vec(),
        )))
    }
    fn open_mem(
        &mut self,
        _: &ProcessView,
        _: &mut CaptureWorkBudget,
    ) -> std::io::Result<BracketMemory> {
        if self.fail_mem_open {
            return Err(std::io::Error::from_raw_os_error(libc::EIO));
        }
        Ok(BracketMemory {
            file: self.mem.try_clone()?,
            log: self.log.clone(),
            hole: self.hole,
        })
    }
    fn maps_now(&self) -> Option<u64> {
        if self.fail_clock_at_b && self.maps_reads == 2 {
            None
        } else if self.expire_at_b && self.maps_reads == 2 {
            Some(u64::MAX)
        } else {
            crate::attach::monotonic_ns()
        }
    }
    fn held_identity(&mut self, file: &File) -> Option<scopekit_identity::file::mapped::MappedFile> {
        match self.mapped {
            // Scripted identities model an ordinary filesystem: the
            // magic is explicit (an unproven filesystem would require
            // the original-file witness instead of the legacy join).
            Some((held, _)) => Some(scopekit_identity::file::mapped::MappedFile {
                identity: held,
                fs_magic: Some(self.held_magic),
            }),
            None => crate::discovery::identity::self_mapped_file(file).ok(),
        }
    }
    fn range_identity(
        &mut self,
        view: &ProcessView,
        start: u64,
        end: u64,
        _: &mut CaptureWorkBudget,
    ) -> Result<std::io::Result<scopekit_identity::file::keys::StatFileId>, String> {
        match self.mapped {
            Some((_, range)) => Ok(Ok(range)),
            None => view.run_while_same(|| {
                scopekit_identity::file::map_files::map_files_identity(view.pid(), start, end)
            }),
        }
    }
    fn final_generation(
        &mut self,
        view: &ProcessView,
        budget: &mut CaptureWorkBudget,
    ) -> Result<(), String> {
        self.log.borrow_mut().push("final generation".into());
        if self.final_generation_spend > 0 {
            budget
                .spend(self.final_generation_spend)
                .map_err(str::to_owned)?;
        }
        let generation = if self.fail_generation {
            Err("injected generation loss".into())
        } else {
            view.run_while_same(|| ())
        };
        FINAL_GENERATION_PROBES
            .with(|mark| mark.set(Some(crate::process::generation_probe_test::count())));
        generation
    }
    fn exe_target(&mut self, view: &ProcessView) -> std::io::Result<PathBuf> {
        if let Some(scripted) = &self.exe_override {
            return Ok(scripted.clone());
        }
        std::fs::read_link(format!("/proc/{}/exe", view.pid()))
    }
    fn exe_link(
        &mut self,
        view: &ProcessView,
        admit: &mut dyn FnMut() -> bool,
    ) -> Option<LinkRead> {
        if let Some(scripted) = &self.exe_override {
            return admit().then(|| {
                LinkRead::Target(
                    std::os::unix::ffi::OsStrExt::as_bytes(scripted.as_os_str()).to_vec(),
                )
            });
        }
        scopekit_procfs::metered::readlink_once(&format!("/proc/{}/exe", view.pid()), admit)
    }
}
