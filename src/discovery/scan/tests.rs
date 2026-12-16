//! SPDX-License-Identifier: GPL-3.0-or-later
//! SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
//! split-from: src/discovery/scan.rs

mod resume_matrix;

use super::super::engine::tests::ParkedSleep;
use super::super::scan_pass::{
    SCAN_IN_PROGRESS_SUBJECT, decode_cursor_bytes, scan_in_progress_reason,
};
use super::*;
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
/// `--module` the same empty object keeps its row — verified absence,
/// or the not-scanned gap on a merged-code host link.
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
    // Either absence-family row keeps the test's promise: on a
    // merged-code host link the hinted program files the not-scanned
    // gap where a separate-code link files verified absence.
    let kept_row = |skipped: &[Skipped]| {
        skipped.iter().any(|skip| {
            skip.subject == exe
                && (skip.reason.contains(NO_TABLE_FOUND_MARKER) || reason_is_rx_gap(&skip.reason))
        })
    };
    let (modules, _) = scan(Vec::new(), &[]);
    assert!(
        !has_module(&modules),
        "an exportless program is not scanned"
    );
    let (modules, skipped) = scan(vec![(meta.dev(), meta.ino())], &[]);
    assert!(has_module(&modules), "the getter program object is scanned");
    assert!(!kept_row(&skipped), "{skipped:?}");
    let (modules, skipped) = scan(Vec::new(), &[PathBuf::from(&exe)]);
    assert!(has_module(&modules));
    assert!(kept_row(&skipped), "--module keeps its row: {skipped:?}");
    // The kept row must match the file's RX evidence exactly: absence
    // for proven code-only bytes, the gap otherwise. The oracle
    // recomputes the verdict from the executable file through the
    // manifest crate, independent of the scan's own cache path — so a
    // scan that files the wrong row kind for this host link fails here.
    let exe_file = p11scope_manifest::identity::open_object(std::path::Path::new(&exe))
        .expect("the child exe opens for the layout oracle");
    let proof = p11scope_manifest::elf::read_raw_scan_facts_bounded(&exe_file, &[], u64::MAX)
        .expect("the child exe parses for the layout oracle")
        .rx_segment_proof;
    let has_absence = skipped
        .iter()
        .any(|skip| skip.subject == exe && skip.reason.contains(NO_TABLE_FOUND_MARKER));
    let has_gap = skipped
        .iter()
        .any(|skip| skip.subject == exe && reason_is_rx_gap(&skip.reason));
    match proof {
        RxSegmentProof::CodeOnly => assert!(
            has_absence && !has_gap,
            "proven code-only bytes keep verified absence, never the gap: {skipped:?}"
        ),
        // The detector never yields `Unevaluated` (only synthesized
        // modules carry it), but if it ever did the gap row would be
        // the right one — never verified absence.
        RxSegmentProof::HoldsData | RxSegmentProof::Unproven | RxSegmentProof::Unevaluated => {
            assert!(
                has_gap && !has_absence,
                "unexamined RX bytes keep the gap, never verified absence ({proof:?}): {skipped:?}"
            )
        }
    }
}

/// F5: under `--module` narrowing, a disjoint `--exclude-module` is
/// still evaluated (before the hint filter): the excluded mapping is
/// recorded as excluded, never misreported as "not mapped in the target",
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
    use crate::discovery::sweep_attribution::{ReservationOwner, SegmentPolicy};
    use std::os::fd::AsRawFd;
    for failure in 0..4 {
        let mut fixture = BracketFixture::new(8, false);
        let meta = std::fs::metadata(&fixture.path).unwrap();
        let identity = crate::discovery::identity::FileIdentity {
            dev: meta.dev(),
            ino: meta.ino(),
        };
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
                owner.examined_for_test().0,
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
                owner.examined_for_test().0,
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
    /// Scripted `vm_file` identities (held fd, every target range); `None`
    /// reads the real ones.
    mapped: Option<(
        crate::discovery::identity::FileIdentity,
        crate::discovery::identity::FileIdentity,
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
    fn held_identity(&mut self, file: &File) -> Option<crate::discovery::identity::MappedFile> {
        match self.mapped {
            // Scripted identities model an ordinary filesystem: the
            // magic is explicit (an unproven filesystem would require
            // the original-file witness instead of the legacy join).
            Some((held, _)) => Some(crate::discovery::identity::MappedFile {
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
    ) -> Result<std::io::Result<crate::discovery::identity::FileIdentity>, String> {
        match self.mapped {
            Some((_, range)) => Ok(Ok(range)),
            None => view.run_while_same(|| {
                crate::discovery::identity::map_files_identity(view.pid(), start, end)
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
        crate::process::metered_io::readlink_once(&format!("/proc/{}/exe", view.pid()), admit)
    }
}

impl BracketFixture {
    /// Minimal independent x86 ELF header; the real ELF reader selects ABI.
    fn minimal_provider_elf(width: usize) -> Vec<u8> {
        let mut elf = vec![0u8; 64];
        elf[..7].copy_from_slice(&[0x7f, b'E', b'L', b'F', if width == 8 { 2 } else { 1 }, 1, 1]);
        elf[16..18].copy_from_slice(&3u16.to_le_bytes());
        elf[18..20].copy_from_slice(&(if width == 8 { 62u16 } else { 3 }).to_le_bytes());
        elf[20..24].copy_from_slice(&1u32.to_le_bytes());
        if width == 8 {
            elf[52..54].copy_from_slice(&64u16.to_le_bytes());
            elf[54..56].copy_from_slice(&56u16.to_le_bytes());
            elf[58..60].copy_from_slice(&64u16.to_le_bytes());
        } else {
            elf[40..42].copy_from_slice(&52u16.to_le_bytes());
            elf[42..44].copy_from_slice(&32u16.to_le_bytes());
            elf[46..48].copy_from_slice(&40u16.to_le_bytes());
        }
        elf
    }

    fn populate_provider_memory(mem: &File, base: u64, width: usize) {
        let mut table = vec![0u8; 69 * width];
        table[..2].copy_from_slice(&[2, 40]);
        for slot in 0..68 {
            // Null slot plus own and dependency function targets.
            let pointer: u64 = match slot {
                0 => base + 0x1100,
                1 => 0,
                _ => 0x9100,
            };
            table[(slot + 1) * width..(slot + 2) * width]
                .copy_from_slice(&pointer.to_le_bytes()[..width]);
        }
        mem.write_all_at(&table, base + 0x4800).unwrap();
        for (slot, value) in [base + 0xb100, base + 0x4800, 0].into_iter().enumerate() {
            mem.write_all_at(
                &value.to_le_bytes()[..width],
                base + 0x7100 + (slot * width) as u64,
            )
            .unwrap();
        }
        mem.write_all_at(b"PKCS 11\0PRIVATE_READ_AHEAD_CANARY", base + 0xb100)
            .unwrap();
    }

    fn new(width: usize, populated: bool) -> Self {
        Self::with_providers(width, populated, &[])
    }

    /// Build `provider.so` plus `extra_names` at `0x10000 * index` ranges,
    /// creating all backing files up front and assigning names in strictly
    /// ascending `ObjectKey` order so `candidate_groups` visits
    /// `provider.so` then `extra_names` deterministically even when
    /// concurrent tempdir churn reuses freed lower inodes.
    fn with_providers(width: usize, populated: bool, extra_names: &[&str]) -> Self {
        let dir = tempfile::tempdir().unwrap();
        let view = ProcessView::open(ProcessViewId(71), std::process::id()).unwrap();
        let elf = Self::minimal_provider_elf(width);
        let total = 1 + extra_names.len();
        let mut staged = Vec::with_capacity(total);
        for index in 0..total {
            let stage_path = dir.path().join(format!(".stage-{index}"));
            std::fs::write(&stage_path, &elf).unwrap();
            let file = File::open(&stage_path).unwrap();
            let key = crate::discovery::identity::retained_object_key(
                &view,
                &file,
                &mut CaptureWorkBudget::default(),
            )
            .unwrap();
            staged.push((key, stage_path));
        }
        staged.sort_by_key(|(key, _)| *key);

        let mem = tempfile::tempfile().unwrap();
        mem.set_len(if total == 1 {
            0xc000
        } else {
            0x10000u64 * total as u64
        })
        .unwrap();

        let mut maps_a = String::new();
        let mut ordered_keys = Vec::with_capacity(total);
        let mut paths = Vec::with_capacity(total);
        for (index, ((expected_key, stage_path), final_name)) in staged
            .into_iter()
            .zip(std::iter::once("provider.so").chain(extra_names.iter().copied()))
            .enumerate()
        {
            let final_path = dir.path().join(final_name);
            std::fs::rename(&stage_path, &final_path).unwrap();
            let file = File::open(&final_path).unwrap();
            let key = crate::discovery::identity::retained_object_key(
                &view,
                &file,
                &mut CaptureWorkBudget::default(),
            )
            .unwrap();
            assert_eq!(key, expected_key);
            let identity = format!(
                "{:x}:{:x} {} {}",
                key.device.major,
                key.device.minor,
                key.inode,
                final_path.display()
            );
            let base = 0x10000u64 * index as u64;
            maps_a.push_str(&format!(
                "{:x}-{:x} r-xp 00000000 {identity}\n\
                     {:x}-{:x} rw-p 00002000 {identity}\n\
                     {:x}-{:x} r--p 00004000 {identity}\n",
                base + 0x1000,
                base + 0x2000,
                base + 0x4000,
                base + 0x6000,
                base + 0x7000,
                base + 0x8000,
            ));
            if index == 0 {
                maps_a.push_str("9000-a000 r-xp 00000000 08:01 999 /dependency.so\n");
            }
            maps_a.push_str(&format!(
                "{:x}-{:x} r-xp 00005000 {identity}\n",
                base + 0xb000,
                base + 0xc000,
            ));
            if populated {
                Self::populate_provider_memory(&mem, base, width);
            }
            ordered_keys.push(key);
            paths.push(final_path);
        }
        assert!(
            ordered_keys.windows(2).all(|w| w[0] < w[1]),
            "provider ObjectKeys must be strictly ascending: {ordered_keys:?}"
        );
        let mut paths = paths.into_iter();
        let path = paths.next().unwrap();
        let extra = paths.collect();
        Self {
            _dir: dir,
            path,
            extra,
            view,
            maps_b: maps_a.clone(),
            maps_a,
            mem,
            log: Default::default(),
            maps_reads: 0,
            before_b: None,
            fail_open_b: false,
            fail_read_b: false,
            fail_generation: false,
            fail_mem_open: false,
            expire_at_b: false,
            fail_clock_at_b: false,
            final_generation_spend: 0,
            mapped: None,
            exe_override: None,
            hole: None,
            held_magic: 0xef53,
        }
    }

    fn run(&mut self, budget: &mut CaptureWorkBudget) -> Result<ScanOutcome, String> {
        let hints = [self.path.clone()];
        self.run_with_hints(&hints, budget)
    }

    fn provider_paths(&self) -> Vec<PathBuf> {
        std::iter::once(self.path.clone())
            .chain(self.extra.iter().cloned())
            .collect()
    }

    fn run_with_hints(
        &mut self,
        hints: &[PathBuf],
        budget: &mut CaptureWorkBudget,
    ) -> Result<ScanOutcome, String> {
        let view = ProcessView::open(self.view.id(), self.view.pid()).unwrap();
        let hooks = HookRegistry::builtin();
        let outcome = scan_process_view_with_io(
            &ScanRequest {
                pid: view.pid(),
                hints,
                hooks: &hooks,
            },
            &view,
            budget,
            self,
        );
        self.log.borrow_mut().push("publication".into());
        outcome
    }

    fn run_examined_with_hints(
        &mut self,
        hints: &[PathBuf],
        budget: &mut CaptureWorkBudget,
    ) -> (ScanOutcome, Vec<ExaminedObject>) {
        let view = ProcessView::open(self.view.id(), self.view.pid()).unwrap();
        let hooks = HookRegistry::builtin();
        let (outcome, examined, _, _) = scan_view_with_examined(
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
        .unwrap();
        self.log.borrow_mut().push("publication".into());
        (outcome, examined)
    }

    fn assert_refused(&mut self, budget: &mut CaptureWorkBudget, reason: &str) {
        let outcome = self
            .run(budget)
            .expect("refusals must carry evidence, not discard it in Err");
        assert_eq!(
            outcome
                .modules()
                .iter()
                .map(|m| m.tables.len() + m.interfaces.len())
                .sum::<usize>(),
            0,
            "unvalidated tables/interfaces escaped"
        );
        assert!(
            outcome
                .skipped()
                .iter()
                .any(|skip| skip.reason.contains(reason)),
            "missing explicit {reason:?}: {:?}",
            outcome.skipped()
        );
    }
}

#[test]
fn a_mapped_range_of_another_file_with_the_same_key_refuses_the_object() {
    use crate::discovery::identity::FileIdentity;
    let read = FileIdentity { dev: 37, ino: 9 };

    // Every range is the opened file: scanned, and the module carries the
    // identity the later pin must reopen.
    let mut same = BracketFixture::new(8, true);
    same.mapped = Some((read, read));
    let outcome = same.run(&mut CaptureWorkBudget::default()).unwrap();
    let module = outcome
        .modules()
        .iter()
        .find(|module| module.path == same.path.display().to_string())
        .unwrap_or_else(|| panic!("{:?}", outcome.skipped()));
    assert_eq!(module.mapped_identity, Some(read));
    assert!(!module.tables.is_empty(), "{:?}", outcome.skipped());

    // Same maps key, but the target maps another subvolume's file
    // (btrfs): the object is refused, never scanned as the opened path.
    let mut other = BracketFixture::new(8, true);
    other.mapped = Some((read, FileIdentity { dev: 47, ino: 9 }));
    let outcome = other.run(&mut CaptureWorkBudget::default()).unwrap();
    assert!(
        outcome
            .modules()
            .iter()
            .all(|module| module.path != other.path.display().to_string()),
        "{:?}",
        outcome.modules()
    );
    assert!(
        outcome
            .skipped()
            .iter()
            .any(|skip| skip.reason.contains("names more than one file")),
        "{:?}",
        outcome.skipped()
    );
}

#[test]
fn p2_bracket_split_span_with_unchanged_generation() {
    let mut f = BracketFixture::new(8, true);
    let original = f
        .maps_b
        .lines()
        .find(|line| line.starts_with("4000-"))
        .unwrap()
        .to_owned();
    let identity = original.split_once("00002000 ").unwrap().1;
    f.maps_b = f.maps_b.replace(
        &original,
        &format!("4000-5000 rw-p 00002000 {identity}\n5000-6000 r--p 00003000 {identity}"),
    );
    f.assert_refused(
        &mut CaptureWorkBudget::default(),
        "memory scan refused: mapping changed during acquisition",
    );
    assert!(f.view.still_the_same());
}

#[test]
fn p2_bracket_function_dependency_full_mapping_equality() {
    for replacement in [
        "9000-a000 r-xp 00000010 08:01 999 /dependency.so",
        "9000-a000 r-xp 00000000 08:01 998 /dependency.so",
        "9000-a000 r-xp 00000000 08:02 999 /dependency.so",
        "9000-a000 r--p 00000000 08:01 999 /dependency.so",
        "9000-a000 r-xs 00000000 08:01 999 /dependency.so",
        "9080-a000 r-xp 00000000 08:01 999 /dependency.so",
        "9000-a000 r-xp 00000000 08:01 999 /replacement.so",
    ] {
        let mut f = BracketFixture::new(8, true);
        f.maps_b = f.maps_b.replace(
            "9000-a000 r-xp 00000000 08:01 999 /dependency.so",
            replacement,
        );
        f.assert_refused(
            &mut CaptureWorkBudget::default(),
            "mapping changed during acquisition",
        );
    }
}

#[test]
fn p2_bracket_span_end_both_abis() {
    for width in [8, 4] {
        let mut f = BracketFixture::new(width, true);
        f.maps_b = f.maps_b.replace("4000-6000", "4000-4810");
        f.assert_refused(
            &mut CaptureWorkBudget::default(),
            "mapping changed during acquisition",
        );
    }
}

#[test]
fn p2_bracket_empty_result_checks_changed_and_added_data() {
    for added in [false, true] {
        let mut f = BracketFixture::new(8, false);
        if added {
            let identity = f
                .maps_a
                .lines()
                .next()
                .unwrap()
                .split_once("00000000 ")
                .unwrap()
                .1;
            f.maps_b
                .push_str(&format!("d000-e000 rw-p 00006000 {identity}\n"));
        } else {
            f.maps_b = f.maps_b.replace("4000-6000", "4000-5000");
        }
        f.assert_refused(
            &mut CaptureWorkBudget::default(),
            "mapping changed during acquisition",
        );
    }
}

#[test]
fn p2_bracket_interface_descriptor_and_name_mapping() {
    for (old, new) in [("7000-8000", "7000-7110"), ("b000-c000", "b000-b110")] {
        let mut f = BracketFixture::new(8, true);
        f.maps_b = f.maps_b.replace(old, new);
        f.assert_refused(
            &mut CaptureWorkBudget::default(),
            "mapping changed during acquisition",
        );
        let reads = f
            .log
            .borrow()
            .iter()
            .filter(|event| event.starts_with("memory b100"))
            .count();
        assert_eq!(reads, 1, "validation must not dereference names again");
    }
}

#[test]
fn p2_bracket_blank_maps_b_is_unavailable() {
    let mut f = BracketFixture::new(8, true);
    f.maps_b = "\n".into();
    f.assert_refused(
        &mut CaptureWorkBudget::default(),
        "final mapping validation unavailable",
    );
}

#[test]
fn p2_bracket_unavailable_b() {
    for case in [
        "open",
        "read",
        "malformed",
        "overlap",
        "truncated",
        "empty",
        "bytes",
        "entries",
    ] {
        let mut f = BracketFixture::new(8, true);
        match case {
            "open" => f.fail_open_b = true,
            "read" => f.fail_read_b = true,
            "malformed" => f.maps_b.push_str("malformed\n"),
            "overlap" => f.maps_b.push_str("b000-d000 r--p 0 0:0 0\n"),
            "truncated" => {
                f.maps_b.pop();
            }
            "empty" => f.maps_b.clear(),
            "bytes" => f.maps_b.push_str(&format!(
                "d000-e000 r--p 0 0:0 0 /{}\n",
                "x".repeat(MAX_MAPS_BYTES as usize)
            )),
            "entries" => f
                .maps_b
                .push_str(&"d000-e000 r--p 0 0:0 0\n".repeat(MAX_MAP_ENTRIES + 1)),
            _ => unreachable!(),
        }
        let detail = match case {
            "open" => "injected maps B open failure",
            "read" => "injected maps B read failure",
            "malformed" => "invalid /proc maps line",
            "overlap" => "reversed or overlapping",
            "truncated" | "empty" => "empty or truncated",
            "bytes" => MAPS_CEILING_REASON,
            "entries" => MAPS_ENTRY_CEILING_REASON,
            _ => unreachable!(),
        };
        f.assert_refused(
            &mut CaptureWorkBudget::default(),
            &format!("{FINAL_MAPS_UNAVAILABLE_REASON}: {detail}"),
        );
        eprintln!("unavailable B case {case}: refused with {detail}");
    }
}

#[test]
fn p2_bracket_incomplete_a_never_scans() {
    let mut control = BracketFixture::new(8, true);
    assert_eq!(
        control
            .run(&mut CaptureWorkBudget::default())
            .unwrap()
            .modules()
            .len(),
        1
    );

    let mut f = BracketFixture::new(8, true);
    let mut budget = CaptureWorkBudget::new(ScanLimits {
        per_object_bytes: u64::MAX,
        total_bytes: f.maps_a.len() as u64 - 1,
    });
    f.assert_refused(
        &mut budget,
        "memory scan refused: initial mapping validation unavailable",
    );
    assert!(
        !f.log
            .borrow()
            .iter()
            .any(|event| event.starts_with("memory "))
    );

    let mut invalid = BracketFixture::new(8, true);
    invalid
        .maps_a
        .push_str("b000-d000 r--p 0 0:0 0 [overlap]\n");
    invalid.assert_refused(
        &mut CaptureWorkBudget::default(),
        "memory scan refused: initial mapping validation unavailable: reversed or overlapping",
    );
    assert!(
        !invalid
            .log
            .borrow()
            .iter()
            .any(|event| event.starts_with("memory "))
    );
}

#[test]
fn p2_bracket_generation_loss_keeps_refusal() {
    let mut f = BracketFixture::new(8, true);
    f.fail_generation = true;
    f.assert_refused(
        &mut CaptureWorkBudget::default(),
        "memory scan refused: process generation changed during acquisition",
    );
}

#[test]
fn p2_bracket_b_consumes_capture_io_allowance() {
    let mut control = BracketFixture::new(8, true);
    let mut measured = CaptureWorkBudget::default();
    assert_eq!(
        control.run(&mut measured).unwrap().modules()[0]
            .tables
            .len(),
        1
    );
    let mut f = BracketFixture::new(8, true);
    let mut budget = CaptureWorkBudget::new(ScanLimits {
        per_object_bytes: u64::MAX,
        // Unfixed A-only cost plus less than one B snapshot.
        total_bytes: control
            .before_b
            .map_or(measured.attempted_io_bytes(), |b| b.0)
            + f.maps_b.len() as u64 / 2,
    });
    // Data-always (controller R1): an IO-starved bracket over a live
    // view keeps the decoded module with the failure named, never an
    // empty view — unlike the work-starved twin, which clears.
    let outcome = f.run(&mut budget).unwrap();
    assert_eq!(outcome.modules().len(), 1);
    assert_eq!(outcome.modules()[0].tables.len(), 1);
    assert!(
        !outcome.modules()[0].tables_scan_finished,
        "a kept module never claims a finished tables scan: {outcome:?}"
    );
    assert!(
        outcome
            .skipped()
            .iter()
            .any(|skip| skip.reason.contains("final mapping validation unavailable"))
    );
    assert!(
        outcome
            .skipped()
            .iter()
            .any(|skip| skip.reason.contains("capture attempted-I/O ceiling")),
        "the IO exhaustion stays named: {:?}",
        outcome.skipped()
    );
    assert!(!outcome.mapping_scan_completed());
}

#[test]
fn p2_bracket_b_consumes_work_allowance() {
    let mut control = BracketFixture::new(8, true);
    let mut measured = CaptureWorkBudget::default();
    assert_eq!(
        control.run(&mut measured).unwrap().modules()[0]
            .tables
            .len(),
        1
    );
    let mut f = BracketFixture::new(8, true);
    let mut budget = CaptureWorkBudget::with_work_ceiling(
        control
            .before_b
            .map_or(measured.work_units_count(), |b| b.1)
            + 1,
    );
    // A work-starved bracket over a live view drops the decoded
    // module with the failure named: its pins cannot succeed, so the
    // bracket clears instead of publishing.
    let outcome = f.run(&mut budget).unwrap();
    assert!(
        outcome.modules().is_empty(),
        "a work-starved bracket publishes nothing: {outcome:?}"
    );
    assert!(
        outcome
            .skipped()
            .iter()
            .any(|skip| skip.reason.contains("final mapping validation unavailable"))
    );
    assert!(!outcome.mapping_scan_completed());
}

extern "C" fn ceiling_anchor() {}

/// Fill `count` table-candidate slots with distinct crafted tables
/// decoded against a synthetic map index, so the scan under test
/// meets a nearly saturated 512-candidate ceiling. The index is
/// synthetic — never the live `/proc/self/maps`, whose snapshot
/// tears under parallel-test mmap churn — with a writable data
/// range for the nominal table addresses and an executable file
/// range covering the slot targets. The direct decodes charge walk
/// work like any decode, so callers sizing a tight work ceiling
/// must saturate first and add the control run's `before_b` figure
/// on top of the spent saturation work.
fn saturate_table_candidates(budget: &mut CaptureWorkBudget, count: usize) {
    let anchor = ceiling_anchor as *const () as usize as u64;
    let exec_start = anchor & !0xfff;
    let data_start = exec_start + 0x10_0000;
    let maps = [
        MapEntry {
            start: exec_start,
            end: exec_start + 0x1000,
            file_offset: 0,
            permissions: *b"r-xp",
            device: Device { major: 8, minor: 1 },
            inode: 999,
            raw_path: Some(b"/synthetic/saturate-test".to_vec()),
        },
        MapEntry {
            start: data_start,
            end: data_start + 0x2000,
            file_offset: 0,
            permissions: *b"rw-p",
            device: Device { major: 0, minor: 0 },
            inode: 0,
            raw_path: None,
        },
    ];
    let map_index = MapIndex::new(&maps).expect("synthetic entries are sorted and disjoint");
    let data = &maps[1];
    let mut snapshot = vec![0u8; 2048];
    snapshot[..8].copy_from_slice(&0x2802u64.to_le_bytes());
    for slot in 0..255 {
        let at = 8 + slot * 8;
        snapshot[at..at + 8]
            .copy_from_slice(&(ceiling_anchor as *const () as usize as u64).to_le_bytes());
    }
    for table in 0..count {
        let address = data.start + table as u64 * 8;
        let decoded = decode_exact_table(
            &snapshot,
            address,
            LinuxLayout::Lp64,
            &map_index,
            budget,
            None,
        )
        .expect("a valid table decodes")
        .expect("all slots walkable");
        assert!(!decoded.entries.is_empty());
    }
    assert_eq!(
        budget.table_candidates_count(),
        count,
        "every saturation decode charges exactly one candidate"
    );
}

/// The table-decode ceiling names its remainder while a work-starved
/// bracket drops what it decoded: one provider fills the 512th
/// candidate slot, the other two are refused, the work budget
/// starves the final bracket, and the live view still pins the
/// process. The decoded module must be dropped with the bracket
/// failure named — a work-starved bracket never publishes, since
/// its pins cannot succeed — plus one counted gap for the two
/// undecoded files.
#[test]
fn work_starved_bracket_drops_decoded_tables_with_counted_undecoded_gap() {
    // Control: the same saturated ceiling with a healthy work budget.
    // One provider fills the 512th candidate slot, two are refused
    // per-file, and the bracket passes. Its scan-only work figure
    // sizes the test ceiling so exactly the bracket starves: refused
    // files break their sweep early, so a fully-decoding control
    // would oversize the ceiling and the bracket would pass.
    let mut control = BracketFixture::with_providers(8, true, &["provider2.so", "provider3.so"]);
    let mut control_budget = CaptureWorkBudget::default();
    saturate_table_candidates(&mut control_budget, MAX_TABLE_CANDIDATES - 1);
    let control_sat_work = control_budget.work_units_count();
    let control_outcome = control
        .run_with_hints(&control.provider_paths(), &mut control_budget)
        .unwrap();
    assert_eq!(
        control_outcome
            .modules()
            .iter()
            .filter(|module| !module.tables.is_empty())
            .count(),
        1,
        "the control decodes exactly the 512th candidate: {control_outcome:?}"
    );
    assert!(
        control_outcome.mapping_scan_completed(),
        "the control bracket passes: {control_outcome:?}"
    );

    let mut f = BracketFixture::with_providers(8, true, &["provider2.so", "provider3.so"]);
    let mut budget = CaptureWorkBudget::default();
    saturate_table_candidates(&mut budget, MAX_TABLE_CANDIDATES - 1);
    let scan_work = control
        .before_b
        .map_or(control_budget.work_units_count(), |b| b.1)
        - control_sat_work;
    budget.set_work_ceiling_for_test(budget.work_units_count() + scan_work + 1);
    let hints = f.provider_paths();
    let (outcome, examined) = f.run_examined_with_hints(&hints, &mut budget);

    let decoded: Vec<_> = outcome
        .modules()
        .iter()
        .filter(|module| !module.tables.is_empty())
        .collect();
    assert!(
        outcome.modules().is_empty(),
        "a work-starved bracket drops its decoded modules: {outcome:?}"
    );
    assert!(
        decoded.is_empty(),
        "no decoded table survives a work-starved bracket: {outcome:?}"
    );
    assert!(
        outcome
            .skipped()
            .iter()
            .any(|skip| skip.subject == "table decode"
                && skip.reason
                    == "2 provider files were not decoded: table decode ceiling reached"),
        "one named, counted gap for the refused files: {:?}",
        outcome.skipped()
    );
    assert_eq!(
        outcome
            .skipped()
            .iter()
            .filter(
                |skip| skip.reason == "provider file was not decoded: table decode ceiling reached"
            )
            .count(),
        2,
        "one plain per-file ceiling row per refused file: {:?}",
        outcome.skipped()
    );
    assert!(
        outcome
            .skipped()
            .iter()
            .all(|skip| !skip.reason.contains(NO_TABLE_FOUND_MARKER)),
        "no disappearance is claimed for refused files: {:?}",
        outcome.skipped()
    );
    assert!(
        outcome
            .skipped()
            .iter()
            .any(|skip| skip.reason.contains("table decode ceiling reached")),
        "the ceiling itself stays named: {:?}",
        outcome.skipped()
    );
    assert!(
        outcome
            .skipped()
            .iter()
            .any(|skip| skip.reason.contains("final mapping validation unavailable")),
        "the starved bracket stays explicit evidence: {:?}",
        outcome.skipped()
    );
    assert!(
        examined.is_empty(),
        "absence evidence still needs the full bracket: {examined:?}"
    );
    assert!(
        !outcome.mapping_scan_completed(),
        "a starved bracket never claims a completed mapping scan"
    );
}

/// Healthy twin: with no ceiling pressure every provider decodes,
/// the bracket passes, and no undecoded gap is invented.
#[test]
fn healthy_scan_decodes_all_providers_without_an_undecoded_gap() {
    let mut f = BracketFixture::with_providers(8, true, &["provider2.so", "provider3.so"]);
    let mut budget = CaptureWorkBudget::default();
    let hints = f.provider_paths();
    let outcome = f.run_with_hints(&hints, &mut budget).unwrap();
    assert_eq!(outcome.modules().len(), 3, "{outcome:?}");
    assert!(
        outcome
            .modules()
            .iter()
            .all(|module| module.tables.len() == 1),
        "{outcome:?}"
    );
    assert!(
        outcome
            .skipped()
            .iter()
            .all(|skip| !skip.reason.contains("were not decoded")
                && !skip.reason.contains("was not decoded")),
        "no undecoded gap without a refusal: {:?}",
        outcome.skipped()
    );
    assert!(outcome.mapping_scan_completed(), "{outcome:?}");
}

/// Refusal twin: a proven generation loss on a healthy budget still
/// drops every module and refuses nothing spuriously. The two
/// mixed-leg twins below prove the same when the other half
/// starves: a lost generation is never a budget reason, so the
/// every-failing-half keep never rescues it.
#[test]
fn proven_generation_loss_still_drops_modules_without_an_undecoded_gap() {
    let mut f = BracketFixture::new(8, true);
    f.fail_generation = true;
    let outcome = f.run(&mut CaptureWorkBudget::default()).unwrap();
    assert!(
        outcome.modules().is_empty(),
        "a proven loss keeps the fail-closed bracket: {outcome:?}"
    );
    assert!(
        outcome
            .skipped()
            .iter()
            .all(|skip| !skip.reason.contains("were not decoded")
                && !skip.reason.contains("was not decoded")),
        "no undecoded gap without a refusal: {:?}",
        outcome.skipped()
    );
    assert!(
        outcome.skipped().iter().any(|skip| skip
            .reason
            .contains("process generation changed during acquisition")),
        "the loss stays named: {:?}",
        outcome.skipped()
    );
}

/// Mixed-leg twin of the refusal above: the maps-B read starves the
/// DetailedLegacy I/O allowance (which sets no sticky stop) while
/// the generation check genuinely fails. The keep needs EVERY
/// failing half to name a budget reason, so the lost generation
/// keeps the fail-closed clear even though the other half starved.
#[test]
fn io_starved_bracket_with_a_proven_generation_loss_still_drops_modules() {
    let mut control = BracketFixture::new(8, true);
    let mut measured = CaptureWorkBudget::default();
    assert_eq!(control.run(&mut measured).unwrap().modules().len(), 1);
    let mut f = BracketFixture::new(8, true);
    f.fail_generation = true;
    let mut budget = CaptureWorkBudget::new(ScanLimits {
        per_object_bytes: u64::MAX,
        total_bytes: control
            .before_b
            .map_or(measured.attempted_io_bytes(), |b| b.0)
            + f.maps_b.len() as u64 / 2,
    });
    let outcome = f.run(&mut budget).unwrap();
    assert_eq!(
        budget.stopped_reason(),
        None,
        "DetailedLegacy I/O exhaustion sets no sticky stop: {outcome:?}"
    );
    assert!(
        outcome.modules().is_empty(),
        "a proven generation loss clears even when the other half starved: {outcome:?}"
    );
    assert!(
        outcome
            .skipped()
            .iter()
            .any(|skip| skip.reason.contains("final mapping validation unavailable")),
        "the starved half stays named: {:?}",
        outcome.skipped()
    );
    assert!(
        outcome
            .skipped()
            .iter()
            .any(|skip| skip.reason.contains("capture attempted-I/O ceiling")),
        "the IO exhaustion stays named: {:?}",
        outcome.skipped()
    );
    assert!(
        outcome.skipped().iter().any(|skip| skip
            .reason
            .contains("process generation changed during acquisition")),
        "the loss stays named: {:?}",
        outcome.skipped()
    );
    assert!(!outcome.mapping_scan_completed());
}

/// Sticky-stop twin: maps B hits its entry ceiling (a truncated
/// snapshot, never a budget reason) and the generation proof's
/// first spend then trips the work ceiling, setting the sticky
/// stop. A sticky-stop keep would publish here; the
/// every-failing-half rule clears.
#[test]
fn maps_entry_ceiling_with_a_starved_generation_proof_still_drops_modules() {
    // Measure this shape's pre-generation work: the entry ceiling
    // fails maps B before any validation spend, so a healthy-budget
    // run of the same shape ends exactly where the proof's spend
    // must trip.
    let mut control = BracketFixture::new(8, true);
    control
        .maps_b
        .push_str(&"d000-e000 r--p 0 0:0 0\n".repeat(MAX_MAP_ENTRIES + 1));
    let mut measured = CaptureWorkBudget::default();
    let control_outcome = control.run(&mut measured).unwrap();
    assert!(
        control_outcome.modules().is_empty(),
        "the entry ceiling alone clears: {control_outcome:?}"
    );
    assert_eq!(
        measured.stopped_reason(),
        None,
        "the maps entry ceiling sets no stop: {control_outcome:?}"
    );
    let mut f = BracketFixture::new(8, true);
    f.maps_b
        .push_str(&"d000-e000 r--p 0 0:0 0\n".repeat(MAX_MAP_ENTRIES + 1));
    f.final_generation_spend = 1;
    let mut budget = CaptureWorkBudget::with_work_ceiling(measured.work_units_count());
    let outcome = f.run(&mut budget).unwrap();
    assert_eq!(
        budget.stopped_reason(),
        Some(WORK_CEILING_REASON),
        "the proof's spend trips the work ceiling: {outcome:?}"
    );
    assert!(
        outcome.modules().is_empty(),
        "a truncated maps snapshot clears even under a sticky budget stop: {outcome:?}"
    );
    assert!(
        outcome
            .skipped()
            .iter()
            .any(|skip| skip.reason.contains(MAPS_ENTRY_CEILING_REASON)),
        "the truncated snapshot stays named: {:?}",
        outcome.skipped()
    );
    assert!(
        outcome.skipped().iter().any(|skip| skip
            .reason
            .contains("process generation changed during acquisition")),
        "the starved proof stays named: {:?}",
        outcome.skipped()
    );
    assert!(!outcome.mapping_scan_completed());
}

/// The counted gap does not need a starved bracket: with a healthy
/// work budget the refused file is still counted beside the decoded
/// one, and the passing bracket validates the decoded module.
#[test]
fn table_ceiling_counts_refused_files_when_the_bracket_passes() {
    let mut f = BracketFixture::with_providers(8, true, &["provider2.so"]);
    let mut budget = CaptureWorkBudget::default();
    saturate_table_candidates(&mut budget, MAX_TABLE_CANDIDATES - 1);
    let hints = f.provider_paths();
    let outcome = f.run_with_hints(&hints, &mut budget).unwrap();
    let decoded: Vec<_> = outcome
        .modules()
        .iter()
        .filter(|module| !module.tables.is_empty())
        .collect();
    assert_eq!(decoded.len(), 1, "{outcome:?}");
    assert!(
        outcome
            .skipped()
            .iter()
            .any(|skip| skip.subject == "table decode"
                && skip.reason == "1 provider file was not decoded: table decode ceiling reached"),
        "singular counted gap for the refused file: {:?}",
        outcome.skipped()
    );
    let refused = hints[1].display().to_string();
    assert!(
        outcome.skipped().iter().any(|skip| skip.subject == refused
            && skip.reason == "provider file was not decoded: table decode ceiling reached"),
        "plain per-file ceiling row for the refused file: {:?}",
        outcome.skipped()
    );
    assert!(
        outcome
            .skipped()
            .iter()
            .all(|skip| !skip.reason.contains(NO_TABLE_FOUND_MARKER)),
        "no disappearance is claimed for a refused file: {:?}",
        outcome.skipped()
    );
    assert!(
        outcome.mapping_scan_completed(),
        "a passing bracket still completes: {outcome:?}"
    );
}

/// Regression test: multi-provider bracket fixtures must assign
/// `provider.so` and subsequent providers strictly ascending
/// `ObjectKey`s even after directory churn frees lower inodes, so
/// `candidate_groups` (`BTreeMap<ObjectKey, _>`) visits `hints[0]`
/// before `hints[1]`.
#[test]
fn bracket_fixture_orders_provider_object_keys_ascending() {
    for _ in 0..16 {
        let churn = tempfile::tempdir().unwrap();
        let mut scratch = Vec::new();
        for i in 0..6 {
            let p = churn.path().join(format!("churn-{i}"));
            std::fs::write(&p, b"churn").unwrap();
            scratch.push(p);
        }
        for p in scratch.into_iter().step_by(2) {
            std::fs::remove_file(p).unwrap();
        }
        let f = BracketFixture::with_providers(8, true, &["provider2.so", "provider3.so"]);
        let hints = f.provider_paths();
        let keys: Vec<_> = hints
            .iter()
            .map(|path| {
                let file = File::open(path).unwrap();
                crate::discovery::identity::retained_object_key(
                    &f.view,
                    &file,
                    &mut CaptureWorkBudget::default(),
                )
                .unwrap()
            })
            .collect();
        assert!(
            keys.windows(2).all(|w| w[0] < w[1]),
            "fixture provider ObjectKeys must stay ascending: {keys:?}"
        );
    }
}

/// The stop-break site carries the same plain row while the
/// work-starved bracket drops the module: with the table ceiling
/// fully saturated and the work budget sized to stop inside the
/// first provider's tables scan, the refused module breaks the
/// loop with its plain ceiling row (never the no-table remedy),
/// the second provider is never visited, the counted gap says one,
/// and the starved bracket publishes nothing. Ceilings are probed,
/// not computed: work accounting is deterministic, and the first
/// ceiling with the break shape wins.
#[test]
fn refused_file_stopped_mid_scan_keeps_its_plain_ceiling_row() {
    fn break_shape(delta: u64) -> Option<ScanOutcome> {
        let mut probe = BracketFixture::with_providers(8, true, &["provider2.so"]);
        let mut budget = CaptureWorkBudget::default();
        saturate_table_candidates(&mut budget, MAX_TABLE_CANDIDATES);
        budget.set_work_ceiling_for_test(budget.work_units_count() + delta);
        let hints = probe.provider_paths();
        let outcome = probe.run_with_hints(&hints, &mut budget).unwrap();
        let refused = hints[0].display().to_string();
        (outcome.modules().is_empty()
            && outcome.skipped().iter().any(|skip| {
                skip.subject == "table decode"
                    && skip.reason
                        == "1 provider file was not decoded: table decode ceiling reached"
            })
            && outcome.skipped().iter().any(|skip| {
                skip.subject == refused
                    && skip.reason == "provider file was not decoded: table decode ceiling reached"
            }))
        .then_some(outcome)
    }
    let delta = [350u64, 450, 550, 650, 800, 1000]
        .into_iter()
        .find(|delta| break_shape(*delta).is_some())
        .expect("a probe ceiling stops inside the first refused scan");

    let mut f = BracketFixture::with_providers(8, true, &["provider2.so"]);
    let mut budget = CaptureWorkBudget::default();
    saturate_table_candidates(&mut budget, MAX_TABLE_CANDIDATES);
    budget.set_work_ceiling_for_test(budget.work_units_count() + delta);
    let hints = f.provider_paths();
    let outcome = f.run_with_hints(&hints, &mut budget).unwrap();
    assert_eq!(budget.stopped_reason(), Some(WORK_CEILING_REASON));
    assert!(
        outcome.modules().is_empty(),
        "the work-starved bracket publishes nothing: {outcome:?}"
    );
    assert!(
        outcome
            .skipped()
            .iter()
            .any(|skip| skip.subject == hints[0].display().to_string()
                && skip.reason == "provider file was not decoded: table decode ceiling reached"),
        "plain per-file ceiling row on the stop-break path: {:?}",
        outcome.skipped()
    );
    assert!(
        outcome
            .skipped()
            .iter()
            .all(|skip| !skip.reason.contains(NO_TABLE_FOUND_MARKER)),
        "no disappearance is claimed for the refused file: {:?}",
        outcome.skipped()
    );
    assert!(
        !outcome.mapping_scan_completed(),
        "a stopped scan never claims a completed mapping scan"
    );
}

/// The IO-exhausted twin of the counted gap: with the table ceiling
/// fully saturated and the capture I/O total sized to exhaust inside
/// the refused module's tables scan, the refused file is still counted
/// AND keeps its plain per-file ceiling row (data-always), alongside
/// its IO-ceiling row. Totals are probed, not computed: IO accounting
/// is deterministic, and the first total with the exhaust-inside shape
/// wins. No scan stop is set (DetailedLegacy IO exhaustion never
/// stops), so the row comes from the normal path, not the break path.
#[test]
fn io_exhausted_refused_file_keeps_its_plain_ceiling_row() {
    fn exhaust_shape(total: u64) -> Option<ScanOutcome> {
        let mut probe = BracketFixture::new(8, true);
        let mut budget = CaptureWorkBudget::new(ScanLimits {
            per_object_bytes: u64::MAX,
            total_bytes: total,
        });
        saturate_table_candidates(&mut budget, MAX_TABLE_CANDIDATES);
        let hints = probe.provider_paths();
        let Ok(outcome) = probe.run_with_hints(&hints, &mut budget) else {
            return None;
        };
        let gap = outcome.skipped().iter().any(|skip| {
            skip.subject == "table decode"
                && skip.reason == "1 provider file was not decoded: table decode ceiling reached"
        });
        let io = outcome
            .skipped()
            .iter()
            .any(|skip| skip.reason == IO_CEILING_REASON);
        (gap && io).then_some(outcome)
    }
    let total = (512u64..16384)
        .step_by(64)
        .find(|total| exhaust_shape(*total).is_some())
        .expect("a probe total exhausts inside the refused scan");

    let mut f = BracketFixture::new(8, true);
    let mut budget = CaptureWorkBudget::new(ScanLimits {
        per_object_bytes: u64::MAX,
        total_bytes: total,
    });
    saturate_table_candidates(&mut budget, MAX_TABLE_CANDIDATES);
    let hints = f.provider_paths();
    let outcome = f.run_with_hints(&hints, &mut budget).unwrap();
    let provider = hints[0].display().to_string();
    assert!(
        outcome
            .skipped()
            .iter()
            .any(|skip| skip.subject == "table decode"
                && skip.reason == "1 provider file was not decoded: table decode ceiling reached"),
        "the refused file is counted: {:?}",
        outcome.skipped()
    );
    assert!(
        outcome
            .skipped()
            .iter()
            .any(|skip| skip.subject == provider && skip.reason == IO_CEILING_REASON),
        "mapping reads exhausted inside this module: {:?}",
        outcome.skipped()
    );
    assert_eq!(
        budget.stopped_reason(),
        None,
        "no stop: the row below comes from the normal path: {:?}",
        outcome.skipped()
    );
    assert!(
        outcome.skipped().iter().any(|skip| skip.subject == provider
            && skip.reason == "provider file was not decoded: table decode ceiling reached"),
        "the counted file keeps its plain row past IO exhaustion: {:?}",
        outcome.skipped()
    );
    assert!(
        outcome
            .skipped()
            .iter()
            .all(|skip| !skip.reason.contains(NO_TABLE_FOUND_MARKER)),
        "no disappearance is claimed for the refused file: {:?}",
        outcome.skipped()
    );
}

/// The discovery-window cause noun: an Inventory budget whose window
/// table allowance refuses a decode stops with the window reason, and
/// both the per-file row and the counted gap name the window — never
/// the retained budget. The pre-stop assertion pins the transition:
/// the same budget names the retained budget before the window stops.
#[test]
fn undecoded_cause_names_the_window_allowance_after_a_window_stop() {
    let mut budget = CaptureWorkBudget::for_inventory(inventory_limits(4096, 64, 1, 68, 4, 4));
    let token = budget.begin_window(WindowId::new(1), u64::MAX).unwrap();
    let scan = budget.checkpoint(token.clone()).unwrap();
    assert!(budget.admit_decoded_table(68));
    assert_eq!(
        undecoded_cause(&budget),
        "retained table-key budget reached",
        "before the window stops, the retained budget is named"
    );
    assert!(!budget.admit_decoded_table(68));
    assert_eq!(budget.stopped_reason(), Some(TABLE_WINDOW_CEILING_REASON));
    assert_eq!(
        undecoded_file_reason(&budget),
        "provider file was not decoded: discovery window table decode allowance reached"
    );
    assert_eq!(
        undecoded_files_reason(2, &budget),
        "2 provider files were not decoded: discovery window table decode allowance reached"
    );
    assert!(
        scan_skip_truncates(&undecoded_file_reason(&budget)),
        "a window-refused file is bounded evidence, never verified absence"
    );
    budget.finish_scan(scan).unwrap();
    budget.finish_window(token).unwrap();
}

/// C1 twin (two providers): the check proves the first provider's
/// mapping changed (`Ok(false)`), then the second provider's
/// validation spend starves the work ceiling. The proven-changed
/// module is dropped without a per-module row; the bracket failure
/// names the occurrence. The work-starved bracket drops the later,
/// never-validated module too — a work-starved bracket never publishes.
#[test]
fn work_starved_bracket_drops_both_modules_with_named_rows() {
    fn changed_first() -> BracketFixture {
        let mut fixture = BracketFixture::with_providers(8, true, &["provider2.so"]);
        fixture.maps_b = fixture
            .maps_b
            .replacen("4000-6000 rw-p", "4000-4810 rw-p", 1);
        fixture
    }
    // Healthy control: no stop, the changed module drops with its row.
    let mut control = changed_first();
    let hints = control.provider_paths();
    let changed_path = hints[0].display().to_string();
    let mut measured = CaptureWorkBudget::default();
    let control_outcome = control.run_with_hints(&hints, &mut measured).unwrap();
    assert!(
        control_outcome
            .modules()
            .iter()
            .all(|m| m.path != changed_path),
        "healthy control drops the changed module: {control_outcome:?}"
    );
    assert!(
        control_outcome
            .skipped()
            .iter()
            .any(|s| s.subject == changed_path && s.reason == MAPPING_CHANGED_REASON),
        "healthy control names the change: {control_outcome:?}"
    );
    assert_eq!(control_outcome.modules().len(), 1);
    assert!(control_outcome.mapping_scan_completed());
    // One work unit short of the healthy total starves the last spend
    // of the second validation — after the first returned `Ok(false)`.
    let mut f = changed_first();
    let hints = f.provider_paths();
    let changed_path = hints[0].display().to_string();
    let kept_path = hints[1].display().to_string();
    let mut budget = CaptureWorkBudget::with_work_ceiling(measured.work_units_count() - 1);
    let outcome = f.run_with_hints(&hints, &mut budget).unwrap();
    assert_eq!(budget.stopped_reason(), Some(WORK_CEILING_REASON));
    assert!(
        outcome.modules().iter().all(|m| m.path != changed_path),
        "a proven-changed module is dropped, never published: {outcome:?}"
    );
    assert!(
        !outcome
            .skipped()
            .iter()
            .any(|s| s.subject == changed_path && s.reason == MAPPING_CHANGED_REASON),
        "a work-starved clear files no per-module row; the bracket failure names the occurrence: {outcome:?}"
    );
    assert!(
        outcome.modules().iter().all(|m| m.path != kept_path),
        "the work-starved bracket drops the later unproven module too: {outcome:?}"
    );
    assert!(
        outcome.modules().is_empty(),
        "a work-starved bracket publishes nothing: {outcome:?}"
    );
    assert!(
        outcome
            .skipped()
            .iter()
            .any(|skip| skip.reason.contains("final mapping validation unavailable")),
        "the starved bracket stays explicit evidence: {:?}",
        outcome.skipped()
    );
    assert!(!outcome.mapping_scan_completed());
}

/// C1 twin (generation stop): the check passes — one validation proves
/// a mapping change — then `final_generation` spends the last work
/// unit (production proves the filesystem there). The `(Ok, Err)` arm
/// drops the proven-changed module with no per-module row; the
/// generation proof names the occurrence and drops the unproven
/// module too.
#[test]
fn generation_stop_after_a_passed_check_still_drops_a_proven_changed_module() {
    for changed in [false, true] {
        let mut control = BracketFixture::new(8, true);
        if changed {
            control.maps_b = control.maps_b.replace("4000-6000", "4000-4810");
        }
        let mut measured = CaptureWorkBudget::default();
        let control_outcome = control.run(&mut measured).unwrap();
        let control_path = control.path.display().to_string();
        if changed {
            assert!(
                control_outcome
                    .modules()
                    .iter()
                    .all(|m| m.path != control_path),
                "healthy control drops the changed module: {control_outcome:?}"
            );
        } else {
            assert_eq!(control_outcome.modules().len(), 1);
        }
        // The hook's single unit is exactly over the healthy total, so
        // every validation passes and only the generation proof starves.
        let mut f = BracketFixture::new(8, true);
        if changed {
            f.maps_b = f.maps_b.replace("4000-6000", "4000-4810");
        }
        let path = f.path.display().to_string();
        f.final_generation_spend = 1;
        let mut budget = CaptureWorkBudget::with_work_ceiling(measured.work_units_count());
        let outcome = f.run(&mut budget).unwrap();
        assert_eq!(budget.stopped_reason(), Some(WORK_CEILING_REASON));
        assert!(
            outcome.skipped().iter().any(|skip| skip
                .reason
                .contains("process generation changed during acquisition")),
            "the starved generation proof stays named: {:?}",
            outcome.skipped()
        );
        if changed {
            assert!(
                outcome.modules().is_empty(),
                "a proven-changed module is dropped, never published: {outcome:?}"
            );
            assert!(
                !outcome
                    .skipped()
                    .iter()
                    .any(|s| s.subject == path && s.reason == MAPPING_CHANGED_REASON),
                "a work-starved clear files no per-module row; the generation proof names the occurrence: {outcome:?}"
            );
        } else {
            assert!(
                outcome.modules().is_empty(),
                "a work-starved generation proof publishes nothing: {outcome:?}"
            );
        }
        assert!(!outcome.mapping_scan_completed());
    }
}

/// I2 (window stop): an Inventory window table-decode refusal stops
/// the scan, and the bracket fails on the sticky stop. The keep must
/// publish the decoded module beside the counted gap — the window
/// noun ("1 provider file was not decoded") is true only when the
/// other file WAS decoded.
#[test]
fn window_stop_keeps_decoded_modules_with_a_true_undecoded_count() {
    let mut f = BracketFixture::with_providers(8, true, &["provider2.so"]);
    let mut budget =
        CaptureWorkBudget::for_inventory(inventory_limits(1 << 26, 1 << 24, 1, 4096, 64, 64));
    let token = budget.begin_window(WindowId::new(1), u64::MAX).unwrap();
    let scan = budget.checkpoint(token.clone()).unwrap();
    let hints = f.provider_paths();
    let result = f.run_with_hints(&hints, &mut budget);
    let stop = budget.stopped_reason();
    let _ = budget.finish_scan(scan);
    let _ = budget.finish_window(token);
    let outcome = result.unwrap();
    assert_eq!(stop, Some(TABLE_WINDOW_CEILING_REASON));
    assert_eq!(
        outcome.modules().len(),
        2,
        "both visited providers keep: {outcome:?}"
    );
    let decoded: Vec<_> = outcome
        .modules()
        .iter()
        .filter(|m| !m.tables.is_empty())
        .collect();
    assert_eq!(
        decoded.len(),
        1,
        "the decoded file publishes beside the gap: {outcome:?}"
    );
    assert!(
            outcome.skipped().iter().any(|skip| skip.subject == "table decode"
                && skip.reason
                    == "1 provider file was not decoded: discovery window table decode allowance reached"),
            "one named, counted window gap: {:?}",
            outcome.skipped()
        );
    let refused = hints[1].display().to_string();
    assert!(
            outcome.skipped().iter().any(|skip| skip.subject == refused
                && skip.reason
                    == "provider file was not decoded: discovery window table decode allowance reached"),
            "the refused file keeps its plain row: {:?}",
            outcome.skipped()
        );
    assert!(
        outcome.modules().iter().all(|m| !m.tables_scan_finished),
        "kept modules never claim a finished tables scan: {outcome:?}"
    );
    assert!(
        outcome
            .skipped()
            .iter()
            .any(|skip| skip.reason.contains("final mapping validation unavailable")),
        "the starved bracket stays explicit evidence: {:?}",
        outcome.skipped()
    );
    assert!(!outcome.mapping_scan_completed());
}

/// I2 (interface-window stop): the window interface allowance refuses
/// the second provider's interface triple and stops the scan. Both
/// decoded tables keep with the bracket failure named.
#[test]
fn interface_window_stop_keeps_decoded_tables() {
    let mut f = BracketFixture::with_providers(8, true, &["provider2.so"]);
    let mut budget =
        CaptureWorkBudget::for_inventory(inventory_limits(1 << 26, 1 << 24, 64, 4096, 1, 64));
    let token = budget.begin_window(WindowId::new(1), u64::MAX).unwrap();
    let scan = budget.checkpoint(token.clone()).unwrap();
    let hints = f.provider_paths();
    let result = f.run_with_hints(&hints, &mut budget);
    let stop = budget.stopped_reason();
    let _ = budget.finish_scan(scan);
    let _ = budget.finish_window(token);
    let outcome = result.unwrap();
    assert_eq!(stop, Some(INTERFACE_WINDOW_CEILING_REASON));
    assert_eq!(
        outcome.modules().len(),
        2,
        "both decoded providers keep: {outcome:?}"
    );
    assert!(
        outcome.modules().iter().all(|m| m.tables.len() == 1),
        "both tables decoded: {outcome:?}"
    );
    assert!(
        outcome.modules().iter().all(|m| !m.tables_scan_finished),
        "kept modules never claim a finished tables scan: {outcome:?}"
    );
    assert!(
        outcome
            .skipped()
            .iter()
            .any(|skip| skip.reason.contains("final mapping validation unavailable")),
        "the starved bracket stays explicit evidence: {:?}",
        outcome.skipped()
    );
    assert!(!outcome.mapping_scan_completed());
}

/// I2 (collection stop) with C1 safety: two providers, the first
/// changed; the shared collection allowance fails exactly at the
/// bracket's closing poll (the last collection checkpoint of the
/// identical control run). The proven-changed module drops with its
/// row; the validated later module keeps, unfinished.
#[test]
fn collection_stop_in_the_check_keeps_validated_modules() {
    use std::sync::Arc;
    use std::sync::atomic::{AtomicU64, Ordering};
    fn changed_first() -> BracketFixture {
        let mut fixture = BracketFixture::with_providers(8, true, &["provider2.so"]);
        fixture.maps_b = fixture
            .maps_b
            .replacen("4000-6000 rw-p", "4000-4810 rw-p", 1);
        fixture
    }
    // Control: count the collection checkpoints of the identical shape.
    let mut control = changed_first();
    let control_hints = control.provider_paths();
    let calls = Arc::new(AtomicU64::new(0));
    let counted = calls.clone();
    let mut control_budget = CaptureWorkBudget::default();
    control_budget.set_collection_work(CollectionWork::new(move |_| {
        counted.fetch_add(1, Ordering::SeqCst);
        true
    }));
    let control_outcome = control
        .run_with_hints(&control_hints, &mut control_budget)
        .unwrap();
    assert!(control_outcome.mapping_scan_completed());
    let total = calls.load(Ordering::SeqCst);
    assert!(total > 0, "the control must checkpoint collection work");
    // Fail exactly the last checkpoint: the closing poll after both
    // validations ran (the first proved its change).
    let mut f = changed_first();
    let hints = f.provider_paths();
    let changed_path = hints[0].display().to_string();
    let kept_path = hints[1].display().to_string();
    let fired = Arc::new(AtomicU64::new(0));
    let gate = fired.clone();
    let mut budget = CaptureWorkBudget::default();
    budget.set_collection_work(CollectionWork::new(move |_| {
        gate.fetch_add(1, Ordering::SeqCst) + 1 < total
    }));
    let outcome = f.run_with_hints(&hints, &mut budget).unwrap();
    assert_eq!(
        budget.stopped_reason(),
        Some("cgroup collection stopped or shared work allowance exhausted")
    );
    assert!(
        outcome.modules().iter().all(|m| m.path != changed_path),
        "a proven-changed module is dropped, never published: {outcome:?}"
    );
    assert!(
        outcome
            .skipped()
            .iter()
            .any(|s| s.subject == changed_path && s.reason == MAPPING_CHANGED_REASON),
        "the proven change stays named: {outcome:?}"
    );
    let kept: Vec<_> = outcome
        .modules()
        .iter()
        .filter(|m| m.path == kept_path)
        .collect();
    assert_eq!(kept.len(), 1, "the validated module keeps: {outcome:?}");
    assert_eq!(kept[0].tables.len(), 1);
    assert!(
        !kept[0].tables_scan_finished,
        "a kept module never claims a finished tables scan: {outcome:?}"
    );
    assert!(
        outcome.skipped().iter().any(|skip| skip
            .reason
            .contains("final mapping validation unavailable")
            && skip.reason.contains("cgroup collection stopped")),
        "the starved bracket stays explicit evidence: {:?}",
        outcome.skipped()
    );
    assert!(!outcome.mapping_scan_completed());
}

/// I2 (clock failure): monotonic-clock reads fail during the maps-B
/// snapshot, so the bracket meets `SCAN_CLOCK_REASON`. The decoded
/// module keeps with the failure named, unfinished.
#[test]
fn clock_failure_in_the_check_keeps_decoded_modules() {
    let mut f = BracketFixture::new(8, true);
    f.fail_clock_at_b = true;
    let mut budget = CaptureWorkBudget::default();
    budget.set_deadline(Some(u64::MAX));
    let outcome = f.run(&mut budget).unwrap();
    assert_eq!(budget.stopped_reason(), Some(SCAN_CLOCK_REASON));
    assert_eq!(outcome.modules().len(), 1);
    assert_eq!(outcome.modules()[0].tables.len(), 1);
    assert!(
        !outcome.modules()[0].tables_scan_finished,
        "a kept module never claims a finished tables scan: {outcome:?}"
    );
    assert!(
        outcome
            .skipped()
            .iter()
            .any(|skip| skip.reason.contains("final mapping validation unavailable")),
        "the starved bracket stays explicit evidence: {:?}",
        outcome.skipped()
    );
    assert!(!outcome.mapping_scan_completed());
}

/// I2 (Inventory IO stop): the window IO allowance exhausts inside
/// the maps-B snapshot — after a complete decode — so the bracket
/// fails on the sticky IO stop. The decoded module keeps, unfinished.
#[test]
fn inventory_io_stop_in_the_check_keeps_decoded_modules() {
    // Control: the identical shape with a generous window; its IO
    // total sizes the test window to exhaust mid-B-snapshot.
    let mut control = BracketFixture::new(8, true);
    let mut control_budget =
        CaptureWorkBudget::for_inventory(inventory_limits(1 << 26, 1 << 24, 64, 4096, 64, 64));
    let token = control_budget
        .begin_window(WindowId::new(1), u64::MAX)
        .unwrap();
    let scan = control_budget.checkpoint(token.clone()).unwrap();
    let control_hints = control.provider_paths();
    let control_outcome = control
        .run_with_hints(&control_hints, &mut control_budget)
        .unwrap();
    assert!(control_outcome.mapping_scan_completed());
    let total_io = control_budget.attempted_io_bytes();
    let maps_b_len = control.maps_b.len() as u64;
    control_budget.finish_scan(scan).unwrap();
    control_budget.finish_window(token).unwrap();

    let mut f = BracketFixture::new(8, true);
    assert_eq!(f.maps_b.len() as u64, maps_b_len);
    let mut budget = CaptureWorkBudget::for_inventory(inventory_limits(
        total_io - maps_b_len / 2,
        1 << 24,
        64,
        4096,
        64,
        64,
    ));
    let token = budget.begin_window(WindowId::new(1), u64::MAX).unwrap();
    let scan = budget.checkpoint(token.clone()).unwrap();
    let hints = f.provider_paths();
    let result = f.run_with_hints(&hints, &mut budget);
    let stop = budget.stopped_reason();
    let _ = budget.finish_scan(scan);
    let _ = budget.finish_window(token);
    let outcome = result.unwrap();
    assert_eq!(stop, Some(IO_CEILING_REASON));
    assert_eq!(outcome.modules().len(), 1);
    assert_eq!(outcome.modules()[0].tables.len(), 1);
    assert!(
        !outcome.modules()[0].tables_scan_finished,
        "a kept module never claims a finished tables scan: {outcome:?}"
    );
    assert!(
        outcome
            .skipped()
            .iter()
            .any(|skip| skip.reason.contains("final mapping validation unavailable")),
        "the starved bracket stays explicit evidence: {:?}",
        outcome.skipped()
    );
    assert!(!outcome.mapping_scan_completed());
}

/// M1: every counted undecoded file carries its per-file row, for
/// every work ceiling (sweeps the stop position through the scan —
/// tables loop, interface loop, and between modules). Gaps parse by
/// reason shape alone: only the counted summary starts with a number
/// (per-file rows start with "provider"), and the summary subject is
/// pinned by the named-gap tests, not here.
#[test]
fn refused_rows_match_the_counted_gap_at_every_stop_position() {
    let mut mismatches = Vec::new();
    let mut shapes = std::collections::BTreeMap::new();
    for delta in 1u64..=3000 {
        let mut f = BracketFixture::with_providers(8, true, &["provider2.so"]);
        let mut budget = CaptureWorkBudget {
            table_candidates: MAX_TABLE_CANDIDATES,
            ..Default::default()
        };
        budget.set_work_ceiling_for_test(budget.work_units_count() + delta);
        let hints = f.provider_paths();
        let Ok(outcome) = f.run_with_hints(&hints, &mut budget) else {
            continue;
        };
        let counted: usize = outcome
            .skipped()
            .iter()
            .filter_map(|s| {
                let (n, rest) = s.reason.split_once(' ')?;
                if rest.starts_with("provider file was not decoded")
                    || rest.starts_with("provider files were not decoded")
                {
                    n.parse::<usize>().ok()
                } else {
                    None
                }
            })
            .sum();
        let rows = outcome
            .skipped()
            .iter()
            .filter(|s| s.reason.starts_with("provider file was not decoded: "))
            .count();
        *shapes
            .entry((counted, rows, outcome.modules().len()))
            .or_insert(0u32) += 1;
        if counted != rows {
            if mismatches.len() < 2 {
                eprintln!(
                    "MISMATCH delta {delta}: counted {counted} rows {rows} modules {} stop {:?} skipped {:?}",
                    outcome.modules().len(),
                    budget.stopped_reason(),
                    outcome
                        .skipped()
                        .iter()
                        .map(|s| (s.subject.as_str(), s.reason.as_str()))
                        .collect::<Vec<_>>()
                );
            }
            mismatches.push((delta, counted, rows));
        }
    }
    eprintln!("shapes (counted, rows, modules) -> runs: {shapes:?}");
    assert!(
        mismatches.is_empty(),
        "{} mismatches, first: {:?}",
        mismatches.len(),
        &mismatches[..mismatches.len().min(5)]
    );
}

/// The retained file-key cause noun: an Inventory budget with only its
/// file-key budget exhausted names the table-key budget, with no scan
/// stop set. The runtime budget stays generous, so a runtime noun
/// here would be a misattribution.
#[test]
fn undecoded_cause_names_retained_file_keys_when_only_they_are_exhausted() {
    let window = InventoryWindowLimits::new(1 << 20, 1 << 20, 64, 4096, 64).unwrap();
    let retained = InventoryRetainedLimits::new(1, 8, 8, 4, 4, 64 * 1024).unwrap();
    let limits = InventoryDiscoveryLimits::new(1 << 20, window, retained).unwrap();
    let mut budget = CaptureWorkBudget::for_inventory(limits);
    let token = budget.begin_window(WindowId::new(1), u64::MAX).unwrap();
    let scan = budget.checkpoint(token.clone()).unwrap();
    assert!(budget.note_table_admitted(table_identity(1)));
    assert!(
        !budget.note_table_admitted(table_identity(2)),
        "the second file key is refused"
    );
    assert_eq!(budget.stopped_reason(), None);
    assert_eq!(
        undecoded_file_reason(&budget),
        "provider file was not decoded: retained table-key budget reached"
    );
    assert_eq!(
        undecoded_files_reason(3, &budget),
        "3 provider files were not decoded: retained table-key budget reached"
    );
    assert!(
        scan_skip_truncates(&undecoded_file_reason(&budget)),
        "a retained-refused file is bounded evidence, never verified absence"
    );
    budget.finish_scan(scan).unwrap();
    budget.finish_window(token).unwrap();
}

/// The retained runtime-key cause noun: an Inventory budget with only
/// its runtime-key budget exhausted must name the runtime keys — never
/// the table keys. The file-key budget stays generous, so a table-key
/// noun here would be a misattribution.
#[test]
fn undecoded_cause_names_retained_runtime_keys_not_table_keys() {
    let window = InventoryWindowLimits::new(1 << 20, 1 << 20, 64, 4096, 64).unwrap();
    let retained = InventoryRetainedLimits::new(8, 1, 8, 4, 4, 64 * 1024).unwrap();
    let limits = InventoryDiscoveryLimits::new(1 << 20, window, retained).unwrap();
    let mut budget = CaptureWorkBudget::for_inventory(limits);
    let token = budget.begin_window(WindowId::new(1), u64::MAX).unwrap();
    let scan = budget.checkpoint(token.clone()).unwrap();
    let runtime = |view| RuntimeTableIdentity {
        view: ProcessViewId(view),
        address: 0x1000,
        version_word: 0x2802,
        usable: 68,
        content: u64::from(view),
    };
    assert!(budget.note_runtime_table_admitted(runtime(1)));
    assert!(
        !budget.note_runtime_table_admitted(runtime(2)),
        "the second runtime key is refused"
    );
    assert_eq!(budget.stopped_reason(), None);
    assert_eq!(
        undecoded_file_reason(&budget),
        "provider file was not decoded: retained runtime-key budget reached"
    );
    assert_eq!(
        undecoded_files_reason(3, &budget),
        "3 provider files were not decoded: retained runtime-key budget reached"
    );
    assert!(
        scan_skip_truncates(&undecoded_file_reason(&budget)),
        "a retained-refused file is bounded evidence, never verified absence"
    );
    budget.finish_scan(scan).unwrap();
    budget.finish_window(token).unwrap();
}

/// Both retained budgets exhausted: the cause names both families, so
/// neither a file-key nor a runtime-key refusal is misnamed.
#[test]
fn undecoded_cause_names_both_retained_budgets_when_both_are_exhausted() {
    let window = InventoryWindowLimits::new(1 << 20, 1 << 20, 64, 4096, 64).unwrap();
    let retained = InventoryRetainedLimits::new(1, 1, 8, 4, 4, 64 * 1024).unwrap();
    let limits = InventoryDiscoveryLimits::new(1 << 20, window, retained).unwrap();
    let mut budget = CaptureWorkBudget::for_inventory(limits);
    let token = budget.begin_window(WindowId::new(1), u64::MAX).unwrap();
    let scan = budget.checkpoint(token.clone()).unwrap();
    assert!(budget.note_table_admitted(table_identity(1)));
    assert!(budget.note_runtime_table_admitted(RuntimeTableIdentity {
        view: ProcessViewId(1),
        address: 0x1000,
        version_word: 0x2802,
        usable: 68,
        content: 1,
    }));
    assert!(
        !budget.note_table_admitted(table_identity(2)),
        "the second file key is refused"
    );
    assert_eq!(budget.stopped_reason(), None);
    assert_eq!(
        undecoded_file_reason(&budget),
        "provider file was not decoded: retained table and runtime-key budgets reached"
    );
    assert_eq!(
        undecoded_files_reason(3, &budget),
        "3 provider files were not decoded: retained table and runtime-key budgets reached"
    );
    assert!(
        scan_skip_truncates(&undecoded_file_reason(&budget)),
        "a retained-refused file is bounded evidence, never verified absence"
    );
    budget.finish_scan(scan).unwrap();
    budget.finish_window(token).unwrap();
}

#[test]
fn p2_bracket_independent_module_survives_refused_neighbor() {
    let mut f = BracketFixture::new(8, true);
    let neighbor = BracketFixture::new(8, true);
    let extra = neighbor
        .maps_a
        .lines()
        .filter(|line| !line.contains("/dependency.so"))
        .map(|line| {
            line.replace("1000-2000", "11000-12000")
                .replace("4000-6000", "14000-16000")
                .replace("7000-8000", "17000-18000")
                .replace("b000-c000", "1b000-1c000")
        })
        .collect::<Vec<_>>()
        .join("\n")
        + "\n";
    f.maps_a.push_str(&extra);
    f.maps_b = f.maps_a.replacen("4000-6000 rw-p", "4000-4810 rw-p", 1);
    f.mem.set_len(0x1c000).unwrap();
    let mut table = [0; 69 * 8];
    neighbor.mem.read_exact_at(&mut table, 0x4800).unwrap();
    f.mem.write_all_at(&table, 0x14800).unwrap();
    let view = ProcessView::open(ProcessViewId(71), std::process::id()).unwrap();
    let hints = [f.path.clone(), neighbor.path.clone()];
    let outcome = scan_process_view_with_io(
        &ScanRequest {
            pid: view.pid(),
            hints: &hints,
            hooks: &HookRegistry::builtin(),
        },
        &view,
        &mut CaptureWorkBudget::default(),
        &mut f,
    )
    .unwrap();
    assert_eq!(
        outcome.modules().len(),
        1,
        "only the independent module should survive"
    );
    assert_eq!(
        outcome.modules()[0].path,
        neighbor.path.display().to_string()
    );
    assert_eq!(outcome.modules()[0].tables.len(), 1);
    assert!(
        outcome
            .skipped()
            .iter()
            .any(|skip| skip.subject == f.path.display().to_string()
                && skip.reason == MAPPING_CHANGED_REASON)
    );
}

#[test]
fn p2_bracket_b_checks_deadline() {
    let mut f = BracketFixture::new(8, true);
    f.expire_at_b = true;
    let mut budget = CaptureWorkBudget::default();
    budget.set_deadline(Some(u64::MAX));
    // Data-always: a deadline-starved bracket over a live view keeps
    // the decoded module with the failure named, never an empty view.
    let hints = [f.path.clone()];
    let (outcome, examined) = f.run_examined_with_hints(&hints, &mut budget);
    assert_eq!(outcome.modules().len(), 1);
    assert_eq!(outcome.modules()[0].tables.len(), 1);
    assert!(
        !outcome.modules()[0].tables_scan_finished,
        "a kept module never claims a finished tables scan: {outcome:?}"
    );
    assert!(
        outcome
            .skipped()
            .iter()
            .any(|skip| skip.reason.contains("final mapping validation unavailable"))
    );
    assert!(
        examined.is_empty(),
        "absence evidence still needs the full bracket: {examined:?}"
    );
    assert!(!outcome.mapping_scan_completed());
}

#[test]
fn p2_bracket_stable_and_unrelated_vma_positive_controls() {
    for width in [8, 4] {
        for unrelated in [false, true] {
            let mut f = BracketFixture::new(width, true);
            if unrelated {
                f.maps_a.push_str("d000-e000 rw-p 0 0:0 0 [unrelated]\n");
                f.maps_b.push_str("d000-f000 rw-p 0 0:0 0 [unrelated]\n");
            }
            let mut budget = CaptureWorkBudget::default();
            let outcome = f.run(&mut budget).unwrap();
            assert_eq!(outcome.modules().len(), 1, "{outcome:?}");
            assert_eq!(outcome.modules()[0].tables.len(), 1, "{outcome:?}");
            assert_eq!(outcome.modules()[0].tables[0].entries.len(), 67);
            assert_eq!(outcome.modules()[0].tables[0].null_entries.len(), 1);
            assert_eq!(outcome.modules()[0].interfaces.len(), 1);
            assert_eq!(
                outcome.modules()[0].interfaces[0].name_lossy.as_deref(),
                Some("PKCS 11")
            );
            assert!(outcome.skipped().is_empty(), "{outcome:?}");
            let log = f.log.borrow();
            assert_eq!(log.first().unwrap(), "maps 1");
            assert_eq!(
                &log[log.len() - 3..],
                ["maps 2", "final generation", "publication"]
            );
            assert!(
                log[1..log.len() - 3]
                    .iter()
                    .all(|event| event.starts_with("memory "))
            );
            assert!(
                budget.attempted_io_bytes()
                    >= (f.maps_a.len() + f.maps_b.len()) as u64 + 0x3000 + 32 + 64
            );
        }
    }
}

#[test]
fn source_pins_one_index_per_live_snapshot() {
    // Item-pinned (I1): the engine closure moves; the item lookup follows it.
    let usable_path =
        crate::test_support::split_sources::item_body("src/discovery/engine.rs", "usable_path");
    assert!(usable_path.contains("maps.resolve(mapping.start)"));
    assert!(!usable_path.contains("maps::resolve("));
    assert!(!usable_path.contains("resolve(&"));

    let index_maps_or_refuse = crate::test_support::split_sources::item_body(
        "src/discovery/scan.rs",
        "index_maps_or_refuse",
    );
    assert_eq!(
        index_maps_or_refuse.matches("MapIndex::new(").count(),
        1,
        "shared snapshot index must be constructed exactly once"
    );
}

/// Task 11 fix round 3 (shadow finding 5, scan branch). `parse_maps`,
/// `MapIndex::new` and `candidate_groups` are each O(entries) on a snapshot
/// the target sizes, and none of them charged or polled: a dense map could
/// defer the capture's first check until after all three, and a stop that
/// arrived before the scan broke the group loop with no published reason.
/// The preprocessing is now charged and answers the stop before the first
/// group, publishing exactly what stopped it.
#[test]
fn the_scan_charges_its_map_preprocessing_and_answers_the_stop_before_any_group() {
    let pid = std::process::id();
    let hooks = HookRegistry::builtin();
    let request = ScanRequest {
        pid,
        hints: &[],
        hooks: &hooks,
    };

    let mut budget = CaptureWorkBudget::default();
    assert!(
        !budget.charge(u64::MAX),
        "the work ceiling refuses and sticks"
    );
    let outcome = scan_pid(&request, &mut budget).expect("a stopped capture still scans");
    assert!(
        outcome.modules().is_empty(),
        "a stopped capture scans no group: {:?}",
        outcome.modules().len()
    );
    assert!(
        outcome
            .skipped()
            .iter()
            .any(|skip| skip.subject == "capture discovery" && skip.reason == WORK_CEILING_REASON),
        "the stop is published, never a silent break: {:?}",
        outcome.skipped()
    );

    // Isolate map preprocessing from constructor work: the retained view
    // predates exhaustion, and this existing I/O fixture serves five real
    // authored map rows without spending filesystem-proof work first.
    let mut fixture = BracketFixture::new(8, true);
    let view = ProcessView::open(fixture.view.id(), fixture.view.pid()).unwrap();
    let mut budget = CaptureWorkBudget::with_work_ceiling(1);
    let (outcome, examined, _, _) =
        scan_view_with_examined(&request, &view, &mut budget, &mut fixture, true)
            .expect("a bounded retained-view scan");
    assert!(
        outcome
            .skipped()
            .iter()
            .any(|skip| skip.subject == "capture discovery" && skip.reason == WORK_CEILING_REASON),
        "the map preprocessing spends the last units and stops here: {:?}",
        outcome.skipped()
    );
    assert!(outcome.modules().is_empty());
    assert_eq!(
        fixture.maps_reads, 1,
        "the initial snapshot reached preprocessing"
    );
    assert!(
        examined.is_empty(),
        "a stopped snapshot grants no examined-object evidence"
    );
    assert!(!outcome.mapping_scan_completed());
}

#[test]
fn scan_pid_constructor_budget_stops_are_structured_partial_results() {
    use crate::process::cold_view_tests::ColdLeaderSubject;

    for cold in [false, true] {
        let mut group = ColdLeaderSubject::spawn(1);
        if cold {
            group.leave_leader();
        }
        let hooks = HookRegistry::builtin();
        let request = ScanRequest {
            pid: group.pid(),
            hints: &[],
            hooks: &hooks,
        };
        let mut sticky = CaptureWorkBudget::default();
        assert!(!sticky.charge(u64::MAX));
        let mut expired = CaptureWorkBudget::default();
        expired.set_deadline(Some(0));
        let mut cancelled = CaptureWorkBudget::default();
        cancelled.set_collection_work(CollectionWork::new(|_| false));
        let mut budgets = vec![
            sticky,
            CaptureWorkBudget::with_work_ceiling(1),
            expired,
            cancelled,
        ];
        if cold {
            budgets.push(CaptureWorkBudget::new(ScanLimits {
                per_object_bytes: 0,
                total_bytes: 0,
            }));
        }
        for mut budget in budgets {
            let outcome = scan_pid(&request, &mut budget)
                .expect("a capture budget stop is partial, not an unreadable-provider error");
            assert!(outcome.modules().is_empty());
            assert!(
                !outcome.mapping_scan_completed(),
                "no accepted current maps proof exists"
            );
            let reason = budget
                .stopped_reason()
                .expect("the actual budget records the refusal");
            assert!(
                outcome
                    .skipped()
                    .iter()
                    .any(|skip| skip.subject == "capture discovery" && skip.reason == reason),
                "actual stop reason is retained: {:?}",
                outcome.skipped()
            );
            if !cold {
                assert_eq!(budget.attempted_io_bytes(), 0);
            }
        }
        let mut healthy = CaptureWorkBudget::default();
        let outcome = scan_pid(&request, &mut healthy).unwrap();
        assert!(
            outcome
                .modules()
                .iter()
                .any(|module| Path::new(&module.path) == group.program)
        );
        if !cold {
            group.leave_leader();
        }
        group.call_three();
    }
    let hooks = HookRegistry::builtin();
    let missing = ScanRequest {
        pid: u32::MAX,
        hints: &[],
        hooks: &hooks,
    };
    assert!(
        scan_pid(&missing, &mut CaptureWorkBudget::default()).is_err(),
        "ordinary identity failures retain the public error scope"
    );
}

/// Task 9.2-fix5 item A. A process that has already exited cannot have its
/// memory read and cannot read any more of anyone else's: the scan drops
/// it silently like a pid that exited before discovery (the exit ledger
/// counts the generation), and a published skip would carry the pid in
/// both its subject and its message, so a `--cgroup` capture of
/// pkcs11-check's `--isolation file` shape published one undeduplicable
/// public loss per finished subprocess. A refusal is a different thing
/// entirely and stays loud.
#[test]
fn only_a_refusal_to_read_target_memory_is_a_published_loss() {
    use std::io::Error;

    assert_eq!(
        mem_unavailable(&Error::from_raw_os_error(libc::ESRCH)),
        ("gone", false)
    );
    assert_eq!(
        mem_unavailable(&Error::from_raw_os_error(libc::EACCES)),
        ("ptrace", true)
    );
    assert_eq!(
        mem_unavailable(&Error::from_raw_os_error(libc::EPERM)),
        ("ptrace", true)
    );
    assert_eq!(
        mem_unavailable(&Error::from_raw_os_error(libc::EIO)),
        ("unreadable", true)
    );
}

/// Known exit churn and wrapped `ENOENT`/`ESRCH` from the target's
/// own `/proc` custody are the exit-in-progress `gone` class, still
/// published, so the engine's teardown wait and post-scan
/// whole-group proof decide the latch and the record; every other
/// wrapped failure stays `unreadable` and published.
#[test]
fn unproven_exit_findings_are_the_gone_class_and_other_wrapped_failures_stay_unreadable() {
    use std::io::Error;
    for message in COLD_EXIT_CHURN_MESSAGES {
        assert_eq!(
            mem_unavailable(&Error::other(message)),
            ("gone", true),
            "{message}"
        );
    }
    // The producers' own text where it is cheap to get: a released
    // namespace reads exactly like a missing pid's.
    let released =
        crate::process::mount_namespace_id(u32::MAX).expect_err("no task has pid u32::MAX");
    assert_eq!(
        released,
        "cannot identify process mount namespace: No such file or directory (os error 2)"
    );
    for message in [
        released.as_str(),
        // Seen live (Chromium helper teardown, CR-RUN-SIGN on fedora).
        "opening retained proc member: No such file or directory (os error 2)",
        "cold process task census unavailable: No such file or directory (os error 2)",
        "cold member root unavailable: No such file or directory (os error 2)",
        "reading retained proc stat: No such process (os error 3)",
        "cannot identify process mount namespace: No such process (os error 3)",
    ] {
        assert_eq!(
            mem_unavailable(&Error::other(message)),
            ("gone", true),
            "{message}"
        );
    }
    let ceiling = format!("{WORK_CEILING_REASON}: No such file or directory (os error 2)");
    for message in [
        "cold process filesystem proof deadline exhausted",
        "cold process task census unavailable: Input/output error (os error 5)",
        "cannot identify process mount namespace: Permission denied (os error 13)",
        "a retained view crossed leader exit and requires fresh member custody",
        "cold process filesystem requires the original leader at Z (and more)",
        "No such file or directory (os error 2)",
        "opening retained proc member: No such file or directory (os error 2) later",
        ceiling.as_str(),
    ] {
        assert_eq!(
            mem_unavailable(&Error::other(message)),
            ("unreadable", true),
            "{message}"
        );
    }
    assert_eq!(
        mem_unavailable(&Error::from_raw_os_error(libc::ENOENT)),
        ("unreadable", true)
    );
}

/// The scan over a live leader (it has not read dead yet) files every
/// exit finding as `gone`, published with its own reason, never
/// `unreadable`: the race where the group finishes exiting just
/// after the open.
#[test]
fn exit_findings_before_the_leader_reads_dead_scan_as_gone() {
    let pid = std::process::id();
    let view = ProcessView::open(ProcessViewId(184), pid).expect("own view opens");
    let vanished = [
        "cannot identify process mount namespace: No such file or directory (os error 2)",
        "opening retained proc member: No such file or directory (os error 2)",
    ];
    for message in COLD_EXIT_CHURN_MESSAGES.into_iter().chain(vanished) {
        let outcome = scan_with_wrapped_mem_failure_for_test(
            &ScanRequest {
                pid,
                hints: &[],
                hooks: &HookRegistry::builtin(),
            },
            &view,
            &mut CaptureWorkBudget::default(),
            message,
        )
        .unwrap_or_else(|error| panic!("{message}: a live leader stays loud: {error}"));
        assert_eq!(outcome.unavailable_reason(), Some("gone"), "{message}");
        assert!(
            outcome
                .skipped()
                .iter()
                .any(|skip| skip.subject == mem_open_subject(pid) && skip.reason == message),
            "{message}: the exit finding stays published with its reason: {:?}",
            outcome.skipped()
        );
    }
}

/// The exit shape for the exit-rescan listing stash: the mem open
/// fails as an exit; the closing bracket's maps re-read (`None`
/// refuses) and generation check are scripted.
struct ExitListingFixture {
    first: Vec<u8>,
    again: Option<Vec<u8>>,
    generation: Result<(), String>,
    reads: usize,
}
impl ScanIo for ExitListingFixture {
    type Memory = File;
    fn open_maps(
        &mut self,
        _: &ProcessView,
        _: &mut CaptureWorkBudget,
    ) -> std::io::Result<Box<dyn Read>> {
        self.reads += 1;
        let maps = if self.reads == 1 {
            Some(self.first.clone())
        } else {
            self.again.clone()
        };
        maps.map(|maps| Box::new(std::io::Cursor::new(maps)) as Box<dyn Read>)
            .ok_or_else(|| std::io::Error::other("maps re-read refused"))
    }
    fn open_mem(&mut self, _: &ProcessView, _: &mut CaptureWorkBudget) -> std::io::Result<File> {
        Err(std::io::Error::other(
            "opening retained proc member: No such file or directory (os error 2)",
        ))
    }
    fn final_generation(
        &mut self,
        _: &ProcessView,
        _: &mut CaptureWorkBudget,
    ) -> Result<(), String> {
        self.generation.clone()
    }
}

/// Scans the fixture child's view under `fixture` with `hints`,
/// returning the outcome and the stashed first-read listing.
fn exit_listing_scan(
    pid: u32,
    mut fixture: ExitListingFixture,
    hints: &[PathBuf],
) -> (ScanOutcome, Option<Vec<ObjectKey>>) {
    let view = ProcessView::open(ProcessViewId(185), pid).expect("child view opens");
    let mut budget = CaptureWorkBudget::default();
    let outcome = scan_process_view_with_io(
        &ScanRequest {
            pid,
            hints,
            hooks: &HookRegistry::builtin(),
        },
        &view,
        &mut budget,
        &mut fixture,
    )
    .expect("the exit shape scans");
    assert_eq!(outcome.unavailable_reason(), Some("gone"));
    let listing = budget.exit_rescans_mut().take_first_read(pid);
    (outcome, listing)
}

/// The exit-rescan listing is the first read's, decided by the scan
/// itself: a closing bracket that fails only its maps re-read, or
/// that proves a module changed, clears or drops the module but the
/// mapped provider stays listed; a provider object the first read
/// could not open makes the listing unknown, never a shorter one.
#[test]
fn the_exit_listing_is_the_first_reads_and_unknown_when_it_lost_an_object() {
    // The victim file comes from a private parked child, never from
    // this shared libtest process: concurrent tests map and drop
    // short-lived fixture objects there, so a self-maps pick races
    // their TempDir cleanup. The guard holds the child parked
    // through every read below; the assertions are unchanged.
    let _child = ParkedSleep::spawn_parked(std::process::Command::new("sleep").arg("600"));
    let pid = _child.pid();
    let own = std::fs::read_to_string(format!("/proc/{pid}/maps")).unwrap();
    let so = own
        .lines()
        .filter(|line| {
            line.split_whitespace()
                .nth(1)
                .is_some_and(|p| p.contains('x'))
        })
        .filter_map(|line| line.split_whitespace().nth(5))
        .find(|path| path.starts_with('/') && path.contains(".so"))
        .expect("this test binary maps a shared library")
        .to_string();
    let lines: String = own
        .lines()
        .filter(|line| line.split_whitespace().nth(5) == Some(so.as_str()))
        .map(|line| format!("{line}\n"))
        .collect();
    let hints = vec![PathBuf::from(&so)];
    let fixture = |again: Option<Vec<u8>>, generation: Result<(), String>| ExitListingFixture {
        first: lines.clone().into_bytes(),
        again,
        generation,
        reads: 0,
    };
    // Healthy bracket: the module stays and is the listing.
    let (outcome, listing) = exit_listing_scan(
        pid,
        fixture(Some(lines.clone().into_bytes()), Ok(())),
        &hints,
    );
    let keys: Vec<ObjectKey> = outcome.modules().iter().map(|module| module.key).collect();
    assert_eq!(keys.len(), 1, "{:?}", outcome.skipped());
    assert_eq!(listing, Some(keys.clone()));
    // Final maps re-read refused alone: the bracket clears the module.
    let (outcome, listing) = exit_listing_scan(pid, fixture(None, Ok(())), &hints);
    assert!(outcome.modules().is_empty());
    assert!(
        outcome
            .skipped()
            .iter()
            .any(|skip| skip.reason.starts_with(FINAL_MAPS_UNAVAILABLE_REASON)),
        "{:?}",
        outcome.skipped()
    );
    assert_eq!(
        listing,
        Some(keys.clone()),
        "final-maps-only keeps it listed"
    );
    // The re-read proves the mapping changed: the module drops.
    let moved: String = lines
        .lines()
        .map(|line| {
            let mut fields: Vec<&str> = line.split_whitespace().collect();
            fields[0] = "10000-11000";
            format!("{}\n", fields.join(" "))
        })
        .take(1)
        .collect();
    let (outcome, listing) =
        exit_listing_scan(pid, fixture(Some(moved.into_bytes()), Ok(())), &hints);
    assert!(outcome.modules().is_empty());
    assert!(
        outcome
            .skipped()
            .iter()
            .any(|skip| skip.reason == MAPPING_CHANGED_REASON),
        "{:?}",
        outcome.skipped()
    );
    assert_eq!(listing, Some(keys), "mapping-changed keeps it listed");
    // A mapped object the first read cannot open: unknown.
    let gone =
        b"7f0000000000-7f0000001000 r-xp 00000000 08:01 4242 /nonexistent-p11scope/libgone.so\n";
    let (outcome, listing) = exit_listing_scan(
        pid,
        ExitListingFixture {
            first: gone.to_vec(),
            again: Some(gone.to_vec()),
            generation: Ok(()),
            reads: 0,
        },
        &[],
    );
    assert!(
        outcome
            .skipped()
            .iter()
            .any(|skip| skip.subject.contains("libgone.so")),
        "{:?}",
        outcome.skipped()
    );
    assert_eq!(listing, None, "a lost object leaves the listing unknown");
}

/// Scripted maps plus one scripted `/proc/<pid>/mem` errno, for the
/// mid-scan mem-failure tests below.
struct MemErrnoFixture {
    maps: Vec<u8>,
    mem_errno: i32,
}
impl ScanIo for MemErrnoFixture {
    type Memory = File;
    fn open_maps(
        &mut self,
        _: &ProcessView,
        _: &mut CaptureWorkBudget,
    ) -> std::io::Result<Box<dyn Read>> {
        Ok(Box::new(std::io::Cursor::new(self.maps.clone())))
    }
    fn open_mem(&mut self, _: &ProcessView, _: &mut CaptureWorkBudget) -> std::io::Result<File> {
        Err(std::io::Error::from_raw_os_error(self.mem_errno))
    }
    fn final_generation(
        &mut self,
        view: &ProcessView,
        _: &mut CaptureWorkBudget,
    ) -> Result<(), String> {
        view.run_while_same(|| ())
    }
}

/// Scripted maps plus one scripted no-errno `/proc/<pid>/mem`
/// failure: a wrapped cold-proof message, as `ProcScanIo::open_mem`
/// surfaces `with_filesystem` errors via `io::Error::other`.
struct MemMsgFixture {
    maps: Vec<u8>,
    message: String,
}
impl ScanIo for MemMsgFixture {
    type Memory = File;
    fn open_maps(
        &mut self,
        _: &ProcessView,
        _: &mut CaptureWorkBudget,
    ) -> std::io::Result<Box<dyn Read>> {
        Ok(Box::new(std::io::Cursor::new(self.maps.clone())))
    }
    fn open_mem(&mut self, _: &ProcessView, _: &mut CaptureWorkBudget) -> std::io::Result<File> {
        Err(std::io::Error::other(self.message.clone()))
    }
    fn final_generation(
        &mut self,
        view: &ProcessView,
        _: &mut CaptureWorkBudget,
    ) -> Result<(), String> {
        view.run_while_same(|| ())
    }
}

/// Scripted maps plus a mem open that reaps the subject first: the
/// whole group exits between the open and the post-check, so the
/// scan takes the generation-change refusal, never silence.
struct MemKillFixture {
    maps: Vec<u8>,
    child: Option<std::process::Child>,
}
impl ScanIo for MemKillFixture {
    type Memory = File;
    fn open_maps(
        &mut self,
        _: &ProcessView,
        _: &mut CaptureWorkBudget,
    ) -> std::io::Result<Box<dyn Read>> {
        Ok(Box::new(std::io::Cursor::new(self.maps.clone())))
    }
    fn open_mem(&mut self, _: &ProcessView, _: &mut CaptureWorkBudget) -> std::io::Result<File> {
        let mut child = self.child.take().expect("one mem open per scan");
        child.kill().expect("the subject dies on demand");
        child.wait().expect("the subject is reaped");
        Err(std::io::Error::from_raw_os_error(libc::EIO))
    }
    fn final_generation(
        &mut self,
        view: &ProcessView,
        _: &mut CaptureWorkBudget,
    ) -> Result<(), String> {
        view.run_while_same(|| ())
    }
}

fn scan_own_view_with_mem_errno(mem_errno: i32) -> Result<ScanOutcome, String> {
    let pid = std::process::id();
    let view = ProcessView::open(ProcessViewId(0), pid).expect("own view opens");
    let maps = b"00400000-00401000 r--p 00000000 08:01 1234 /bin/true\n".to_vec();
    let mut io = MemErrnoFixture { maps, mem_errno };
    scan_process_view_with_io(
        &ScanRequest {
            pid,
            hints: &[],
            hooks: &HookRegistry::builtin(),
        },
        &view,
        &mut CaptureWorkBudget::default(),
        &mut io,
    )
}

/// A child that exits between the maps read and the mem open surfaces
/// `ESRCH` from `/proc/<pid>/mem`. On a proven whole-group exit that
/// is the ordinary end of a process, not a memory-unreadable loss
/// (its per-class count on the silent path is owned by the engine
/// exit-scan work and not implemented here). The scan returns the exited error
/// so the engine drops the view silently instead of latching a
/// global `scan_unavailable` that would fail never-mapped cells.
///
/// Controller ruling on this test (BOTH, first half): re-fixture it
/// on a proven-exited view so it still pins the silent exited path
/// described above. A reaped pid cannot reach the scan-level silent
/// path (its pin reads gone, so the mem open takes the
/// generation-change refusal); only a whole-group-proven view that
/// still reads same-generation takes the scan-level exited path.
/// The helper holds that shape with the pidfd unready and every
/// thread past user mode. The live-view twin below keeps the loud
/// side, so the I1 fail-open stays closed.
#[test]
fn mem_esrch_mid_scan_takes_the_exited_path_not_unavailable() {
    let (view, pid, _guard) = hold_traced_group_in_proven_final_exit(ProcessViewId(89));
    let maps = b"00400000-00401000 r--p 00000000 08:01 1234 /bin/true\n".to_vec();
    let mut io = MemErrnoFixture {
        maps,
        mem_errno: libc::ESRCH,
    };
    let result = scan_process_view_with_io(
        &ScanRequest {
            pid,
            hints: &[],
            hooks: &HookRegistry::builtin(),
        },
        &view,
        &mut CaptureWorkBudget::default(),
        &mut io,
    );
    let error = result.expect_err("ESRCH mem on a proven-exited view must take the exited path");
    assert!(
        error.contains(&format!("pid {pid} exited before discovery")),
        "{error}"
    );
}

/// Controller ruling on `mem_esrch_mid_scan_...` (BOTH, second half):
/// a live view with a scripted mem `ESRCH` stays loud. `ESRCH`
/// proves only the leader mm gone, never a whole-group exit, so the
/// I1 fail-open stays closed. Loud `gone` carries no published skip
/// (see `only_a_refusal_to_read_target_memory_is_a_published_loss`),
/// but the reason still latches `scan_unavailable`.
#[test]
fn mem_esrch_on_a_live_view_stays_unavailable() {
    let result = scan_own_view_with_mem_errno(libc::ESRCH);
    let outcome = result.expect("ESRCH mem on a live view must stay loud, not take Err");
    assert_eq!(
        outcome.unavailable_reason(),
        Some("gone"),
        "ESRCH mem on a live view must stay loud: {outcome:?}"
    );
    assert!(
        outcome.skipped().is_empty(),
        "loud gone carries no published skip: {:?}",
        outcome.skipped()
    );
}

/// `ENOENT` from the mem open proves nothing by itself: a live
/// target whose `/proc` visibility changes between the maps read
/// and the mem open (a committed setuid under hidepid) surfaces
/// the same errno as a reaped child. Only a fresh whole-group
/// proof takes the exited path; a live pid keeps its loud
/// refusal, counted with its own reason.
#[test]
fn mem_enoent_on_a_live_view_stays_unavailable() {
    let pid = std::process::id();
    let result = scan_own_view_with_mem_errno(libc::ENOENT);
    let outcome = result.expect("ENOENT mem on a live view must stay loud, not take Err");
    assert_eq!(
        outcome.unavailable_reason(),
        Some("unreadable"),
        "ENOENT mem on a live view must stay loud: {outcome:?}"
    );
    assert!(
        outcome
            .skipped()
            .iter()
            .any(|skip| skip.subject == format!("/proc/{pid}/mem")),
        "ENOENT mem on a live view stays counted: {:?}",
        outcome.skipped()
    );
}

/// Guard against over-suppression: a mem failure that proves no exit
/// on a live view stays a loud `Unavailable`, never the silent
/// exited path.
#[test]
fn mem_eio_on_a_live_view_stays_unavailable() {
    let result = scan_own_view_with_mem_errno(libc::EIO);
    let outcome = result.expect("EIO mem on a live view must stay Unavailable, not Err");
    assert_eq!(
        outcome.unavailable_reason(),
        Some("unreadable"),
        "EIO mem must stay loud: {outcome:?}"
    );
}

/// A dead leader with a live member must not silence the live
/// group's errno'd mem refusal. Leader-Z proves only the leader
/// dead; the whole-group pin proof keeps the refusal loud and
/// counted.
#[test]
fn mem_eacces_on_dead_leader_with_live_member_stays_unavailable() {
    use crate::process::cold_view_tests::ColdLeaderSubject;
    let mut group = ColdLeaderSubject::spawn(1);
    group.leave_leader();
    let pid = group.pid();
    assert!(
        crate::process::process_is_zombie(pid),
        "fixture precondition: the leader is Z"
    );
    assert!(
        crate::process::generation_dead(pid),
        "fixture precondition: leader-Z reads dead via the bare pid"
    );
    let view = ProcessView::open(ProcessViewId(77), pid)
        .expect("a cold view opens through the live survivor");
    assert_eq!(
        view.original_exited(),
        Ok(false),
        "fixture precondition: the whole group still runs via the pin"
    );
    assert!(
        view.retained_pin().pidfd().is_ok(),
        "fixture precondition: a pidfd-backed pin, not the fallback"
    );
    let maps = b"00400000-00401000 r--p 00000000 08:01 1234 /bin/true\n".to_vec();
    let mut io = MemErrnoFixture {
        maps,
        mem_errno: libc::EACCES,
    };
    let result = scan_process_view_with_io(
        &ScanRequest {
            pid,
            hints: &[],
            hooks: &HookRegistry::builtin(),
        },
        &view,
        &mut CaptureWorkBudget::default(),
        &mut io,
    );
    let outcome = result.expect("EACCES mem on a live group must stay loud, not take Err");
    assert_eq!(
        outcome.unavailable_reason(),
        Some("ptrace"),
        "dead leader + live member refusal stays loud: {outcome:?}"
    );
    assert!(
        outcome
            .skipped()
            .iter()
            .any(|skip| skip.subject == format!("/proc/{pid}/mem")),
        "dead leader + live member refusal stays counted: {:?}",
        outcome.skipped()
    );
    group.call_three();
}

/// A fallback pin (no pidfd) cannot see zombies through its
/// start-time comparison, but leader-Z still proves only the
/// leader dead: a dead leader with a live member keeps the live
/// group's errno'd refusal loud and counted. Only a reaped pid
/// (`kill` `ESRCH`, hidepid-proof) silences without pidfd
/// authority.
#[test]
fn mem_eacces_on_dead_leader_with_fallback_pin_stays_unavailable() {
    use crate::process::cold_view_tests::ColdLeaderSubject;
    let mut group = ColdLeaderSubject::spawn(1);
    group.leave_leader();
    let pid = group.pid();
    assert!(
        crate::process::process_is_zombie(pid),
        "fixture precondition: the leader is Z"
    );
    assert!(
        crate::process::generation_dead(pid),
        "fixture precondition: leader-Z reads dead via the bare pid"
    );
    let view = crate::process::start_time_pinned_process_view_for_test(ProcessViewId(78), pid)
        .expect("a cold view opens through the live survivor");
    assert_eq!(
        view.original_exited(),
        Ok(false),
        "fixture precondition: the whole group still runs via the pin"
    );
    assert!(
        view.retained_pin().pidfd().is_err(),
        "fixture precondition: a fallback pin without pidfd authority"
    );
    let maps = b"00400000-00401000 r--p 00000000 08:01 1234 /bin/true\n".to_vec();
    let mut io = MemErrnoFixture {
        maps,
        mem_errno: libc::EACCES,
    };
    let result = scan_process_view_with_io(
        &ScanRequest {
            pid,
            hints: &[],
            hooks: &HookRegistry::builtin(),
        },
        &view,
        &mut CaptureWorkBudget::default(),
        &mut io,
    );
    let outcome = result.expect("EACCES mem on a live group must stay loud, not take Err");
    assert_eq!(
        outcome.unavailable_reason(),
        Some("ptrace"),
        "dead leader + live member refusal stays loud: {outcome:?}"
    );
    assert!(
        outcome
            .skipped()
            .iter()
            .any(|skip| skip.subject == format!("/proc/{pid}/mem")),
        "dead leader + live member refusal stays counted: {:?}",
        outcome.skipped()
    );
    group.call_three();
}

/// Non-exit cold-proof failures are never an exit, even with the
/// leader at Z: budget, deadline, metadata I/O, namespace and
/// ambiguity refusals stay loud and counted with their own
/// reason. Only the known exit-churn messages may silence.
#[test]
fn mem_non_exit_cold_proof_failures_stay_loud() {
    use crate::process::cold_view_tests::ColdLeaderSubject;
    let mut group = ColdLeaderSubject::spawn(1);
    group.leave_leader();
    let pid = group.pid();
    assert!(
        crate::process::process_is_zombie(pid),
        "fixture precondition: the leader is Z"
    );
    assert!(
        crate::process::generation_dead(pid),
        "fixture precondition: leader-Z reads dead via the bare pid"
    );
    let view = ProcessView::open(ProcessViewId(79), pid)
        .expect("a cold view opens through the live survivor");
    assert_eq!(
        view.original_exited(),
        Ok(false),
        "fixture precondition: the whole group still runs via the pin"
    );
    let maps = b"00400000-00401000 r--p 00000000 08:01 1234 /bin/true\n".to_vec();
    let loud: &[(&str, &str)] = &[
        (
            "budget",
            "capture discovery work ceiling reached; remaining provider bytes were not scanned",
        ),
        (
            "deadline",
            "cold process filesystem proof deadline exhausted",
        ),
        (
            "metadata io",
            "cold process filesystem metadata I/O is unavailable",
        ),
        (
            "metadata unreadable",
            "cold process filesystem metadata unreadable: Input/output error (os error 5)",
        ),
        (
            "census io",
            "cold process task census unavailable: Input/output error (os error 5)",
        ),
        (
            "namespace",
            "cannot identify process mount namespace: Permission denied (os error 13)",
        ),
        (
            "ambiguity",
            "cold process filesystem is ambiguous: live members do not share one mount namespace and root",
        ),
        (
            "membership",
            "cold process member no longer proves original group membership",
        ),
        (
            "fresh custody",
            "a retained view crossed leader exit and requires fresh member custody",
        ),
    ];
    for (label, message) in loud {
        let mut io = MemMsgFixture {
            maps: maps.clone(),
            message: message.to_string(),
        };
        let result = scan_process_view_with_io(
            &ScanRequest {
                pid,
                hints: &[],
                hooks: &HookRegistry::builtin(),
            },
            &view,
            &mut CaptureWorkBudget::default(),
            &mut io,
        );
        let outcome = match result {
            Ok(outcome) => outcome,
            Err(error) => panic!("{label} mem failure must stay loud, not take Err: {error}"),
        };
        assert_eq!(
            outcome.unavailable_reason(),
            Some("unreadable"),
            "{label} mem failure must stay loud: {outcome:?}"
        );
        assert!(
            outcome.skipped().iter().any(|skip| {
                skip.subject == format!("/proc/{pid}/mem") && skip.reason == *message
            }),
            "{label} mem failure stays counted with its own reason: {:?}",
            outcome.skipped()
        );
    }
    group.call_three();
}

/// Guard for the allowlist above: the known cold exit-churn
/// messages still take the silent exited path while the leader
/// reads dead, so dying children never latch a global
/// `scan_unavailable`.
#[test]
fn mem_known_exit_churn_stays_silent() {
    use crate::process::cold_view_tests::ColdLeaderSubject;
    let mut group = ColdLeaderSubject::spawn(1);
    group.leave_leader();
    let pid = group.pid();
    assert!(
        crate::process::process_is_zombie(pid),
        "fixture precondition: the leader is Z"
    );
    let view = ProcessView::open(ProcessViewId(80), pid)
        .expect("a cold view opens through the live survivor");
    let maps = b"00400000-00401000 r--p 00000000 08:01 1234 /bin/true\n".to_vec();
    let churn: &[&str] = &[
        "cold process filesystem requires the original leader at Z",
        "cold process task census contains an unproven or exiting member",
        "cold process leader generation or Z boundary changed",
        "cold process task census changed; filesystem remains unproven",
        "cold process member generation or liveness changed",
        "cold process member changed while its filesystem was checked",
        "cold process member changed during directory acquisition",
        "cold process filesystem has no proven live nonleader",
        "original process exited while its filesystem was identified",
        "original process exited during filesystem access",
    ];
    for message in churn {
        let mut io = MemMsgFixture {
            maps: maps.clone(),
            message: message.to_string(),
        };
        let result = scan_process_view_with_io(
            &ScanRequest {
                pid,
                hints: &[],
                hooks: &HookRegistry::builtin(),
            },
            &view,
            &mut CaptureWorkBudget::default(),
            &mut io,
        );
        let error = match result {
            Err(error) => error,
            Ok(outcome) => panic!("{message} must stay silent: {outcome:?}"),
        };
        assert!(
            error.contains(&format!("pid {pid} exited before discovery")),
            "{message}: {error}"
        );
    }
    group.call_three();
}

/// Guard for the `ENOENT` proof: a reaped pid still takes the
/// silent exited path. The view opens on the live child; the
/// kill plus reap proves the end before the decision runs.
#[test]
fn mem_enoent_after_reap_takes_the_exited_path() {
    use crate::fixture_guard::DieWithParent as _;
    use std::process::Command;
    let mut child = Command::new("sleep")
        .arg("30")
        .stdin(std::process::Stdio::null())
        .stdout(std::process::Stdio::null())
        .die_with_parent()
        .spawn()
        .expect("a sleeper spawns");
    let pid = child.id();
    let view = ProcessView::open(ProcessViewId(81), pid).expect("a view opens on the live child");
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
    assert!(
        mem_open_exited_for_view(&view, pid, &std::io::Error::from_raw_os_error(libc::ENOENT)),
        "ENOENT after a proven reap takes the exited path"
    );
}

/// Equivalence: `ENOENT` on a fallback-pinned reaped pid takes the
/// exited path before and after the exit-proof consolidation — the
/// reap proves the end.
#[test]
fn mem_enoent_on_a_fallback_pinned_reaped_pid_takes_the_exited_path() {
    use crate::fixture_guard::DieWithParent as _;
    use std::process::Command;
    let mut child = Command::new("sleep")
        .arg("30")
        .stdin(std::process::Stdio::null())
        .stdout(std::process::Stdio::null())
        .die_with_parent()
        .spawn()
        .expect("a sleeper spawns");
    let pid = child.id();
    let view = crate::process::start_time_pinned_process_view_for_test(ProcessViewId(83), pid)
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
    assert!(
        mem_open_exited_for_view(&view, pid, &std::io::Error::from_raw_os_error(libc::ENOENT)),
        "ENOENT after a proven reap takes the exited path"
    );
}

/// Equivalence: `ENOENT` on a fallback-pinned live process stays loud
/// before and after the consolidation — nothing proves an exit.
#[test]
fn mem_enoent_on_a_fallback_pinned_live_process_stays_unavailable() {
    let pid = std::process::id();
    let view = crate::process::start_time_pinned_process_view_for_test(ProcessViewId(84), pid)
        .expect("a fallback view opens on the live process");
    assert_eq!(
        view.original_exited(),
        Ok(false),
        "fixture precondition: the pin proves the process alive"
    );
    assert!(
        !mem_open_exited_for_view(&view, pid, &std::io::Error::from_raw_os_error(libc::ENOENT)),
        "ENOENT on a live fallback view stays loud"
    );
}

/// Equivalence: an errno'd refusal on a fallback-pinned reaped pid
/// takes the exited path before and after the consolidation — the
/// reap proves the end.
#[test]
fn mem_eacces_on_a_fallback_pinned_reaped_pid_takes_the_exited_path() {
    use crate::fixture_guard::DieWithParent as _;
    use std::process::Command;
    let mut child = Command::new("sleep")
        .arg("30")
        .stdin(std::process::Stdio::null())
        .stdout(std::process::Stdio::null())
        .die_with_parent()
        .spawn()
        .expect("a sleeper spawns");
    let pid = child.id();
    let view = crate::process::start_time_pinned_process_view_for_test(ProcessViewId(85), pid)
        .expect("a fallback view opens on the live child");
    child.kill().expect("the child dies on demand");
    child.wait().expect("the child is reaped");
    assert!(
        crate::process::process_proven_exited(pid),
        "fixture precondition: the pid names no process"
    );
    assert!(
        mem_open_exited_for_view(&view, pid, &std::io::Error::from_raw_os_error(libc::EACCES)),
        "EACCES after a proven reap takes the exited path"
    );
}

/// Tier-3 review I2: pid reuse (a start-time mismatch) is NOT an
/// exit — the current occupant is live, so `ENOENT` stays loud.
#[test]
fn mem_enoent_on_a_reused_pid_stays_unavailable() {
    let pid = std::process::id();
    let view = crate::process::reused_process_view_for_test(ProcessViewId(86), pid)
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
        !mem_open_exited_for_view(&view, pid, &std::io::Error::from_raw_os_error(libc::ENOENT)),
        "ENOENT on a reused pid stays loud"
    );
}

/// `ESRCH` from the mem open proves only that the leader's mm is
/// gone (the leader completed `exit_mm`); with a live member the
/// group can still run user code, so the refusal stays loud.
#[test]
fn mem_esrch_on_dead_leader_with_live_member_stays_unavailable() {
    use crate::process::cold_view_tests::ColdLeaderSubject;
    let mut group = ColdLeaderSubject::spawn(1);
    group.leave_leader();
    let pid = group.pid();
    assert!(
        crate::process::process_is_zombie(pid),
        "the leader really exited"
    );
    let worker = group.tids[0];
    assert!(
        std::fs::metadata(format!("/proc/{pid}/task/{worker}")).is_ok(),
        "the member is live"
    );
    let view = ProcessView::open(ProcessViewId(87), pid)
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
        !crate::process::whole_group_proven_exited(&view),
        "a live member keeps the group unproven"
    );
    assert!(
        !mem_open_exited_for_view(&view, pid, &std::io::Error::from_raw_os_error(libc::ESRCH)),
        "ESRCH on a dead-leader/live-member group stays loud"
    );
    group.call_three();
}

#[cfg(any(target_env = "gnu", target_env = "uclibc"))]
type TracedPtraceRequest = libc::c_uint;
#[cfg(not(any(target_env = "gnu", target_env = "uclibc")))]
type TracedPtraceRequest = libc::c_int;

fn traced_wait_tid_within(
    tid: libc::pid_t,
    within: std::time::Duration,
    what: &str,
) -> libc::c_int {
    let deadline = std::time::Instant::now() + within;
    loop {
        let mut status: libc::c_int = 0;
        // SAFETY: a writable status word; `tid` is our traced task.
        let rc = unsafe { libc::waitpid(tid, &mut status, libc::__WALL | libc::WNOHANG) };
        if rc == tid {
            return status;
        }
        if rc < 0 {
            let error = std::io::Error::last_os_error();
            if error.kind() == std::io::ErrorKind::Interrupted {
                continue;
            }
            panic!("waitpid({tid}) for {what} failed: {error}");
        }
        assert!(
            std::time::Instant::now() < deadline,
            "no wait status from {tid} for {what} within {within:?}"
        );
        std::thread::sleep(std::time::Duration::from_millis(1));
    }
}

fn traced_ptrace_op(request: TracedPtraceRequest, tid: libc::pid_t, data: usize) {
    // SAFETY: `tid` is stopped under our ptrace; `data` is valid
    // for the request (a flag word or a writable `c_ulong`).
    let rc = unsafe { libc::ptrace(request, tid, 0usize, data) };
    assert!(
        rc >= 0,
        "ptrace({request}, {tid}) failed: {}",
        std::io::Error::last_os_error()
    );
}

fn traced_wait_exit_event(tid: libc::pid_t, event: libc::c_int, what: &str) {
    let status = traced_wait_tid_within(tid, std::time::Duration::from_secs(10), what);
    assert!(
        libc::WIFSTOPPED(status)
            && libc::WSTOPSIG(status) == libc::SIGTRAP
            && (status >> 16) & 0xffff == event,
        "{what}: unexpected wait status {status:#x} from {tid}"
    );
}

const TRACED_MT_EXIT_SOURCE: &str = r#"
#define _GNU_SOURCE
#include <pthread.h>
#include <stdlib.h>
#include <sys/syscall.h>
#include <unistd.h>

static pthread_mutex_t gate = PTHREAD_MUTEX_INITIALIZER;
static pthread_cond_t changed = PTHREAD_COND_INITIALIZER;
static unsigned ready = 0;

static void *worker(void *arg) {
    int fd = *(int *)arg;
    if (pthread_mutex_lock(&gate)) _exit(10);
    ready++;
    if (pthread_cond_broadcast(&changed)) _exit(11);
    if (pthread_mutex_unlock(&gate)) _exit(12);
    char byte;
    if (read(fd, &byte, 1) != 1) _exit(13);
    syscall(SYS_exit, 0);
    return NULL;
}

int main(int argc, char **argv) {
    if (argc != 3) return 2;
    static int fds[2];
    fds[0] = atoi(argv[1]);
    fds[1] = atoi(argv[2]);
    pthread_t t0, t1;
    if (pthread_create(&t0, NULL, worker, &fds[0])) return 3;
    if (pthread_create(&t1, NULL, worker, &fds[1])) return 4;
    if (pthread_mutex_lock(&gate)) return 5;
    while (ready != 2)
        if (pthread_cond_wait(&changed, &gate)) return 6;
    if (pthread_mutex_unlock(&gate)) return 7;
    if (write(STDOUT_FILENO, "R", 1) != 1) return 8;
    pthread_exit(NULL);
}
"#;

struct TracedFinalExitGuard {
    leader: libc::pid_t,
    tids: Vec<libc::pid_t>,
    child: Option<std::process::Child>,
    _temp: tempfile::TempDir,
}
impl Drop for TracedFinalExitGuard {
    fn drop(&mut self) {
        let Some(mut child) = self.child.take() else {
            return;
        };
        // SAFETY: signalling our own child's thread group.
        unsafe { libc::kill(self.leader, libc::SIGKILL) };
        let deadline = std::time::Instant::now() + std::time::Duration::from_secs(10);
        let leader = self.leader;
        for tid in self.tids.drain(..).chain(std::iter::once(leader)) {
            loop {
                let mut status: libc::c_int = 0;
                // SAFETY: a writable status word; reaping our tracee.
                let rc = unsafe { libc::waitpid(tid, &mut status, libc::__WALL | libc::WNOHANG) };
                let exited = libc::WIFEXITED(status) || libc::WIFSIGNALED(status);
                if rc < 0 || (rc == tid && exited) || std::time::Instant::now() >= deadline {
                    break;
                }
                if rc == tid {
                    // SAFETY: `tid` is stopped under our ptrace.
                    unsafe { libc::ptrace(libc::PTRACE_CONT, tid, 0usize, 0usize) };
                    continue;
                }
                std::thread::sleep(std::time::Duration::from_millis(1));
            }
        }
        while std::time::Instant::now() < deadline && matches!(child.try_wait(), Ok(None)) {
            std::thread::sleep(std::time::Duration::from_millis(1));
        }
    }
}

/// Hold a traced 2-worker group in proven final exit: the leader is a
/// zombie, one worker is reaped, and the last worker is an unreaped
/// traced zombie, so the pidfd stays unready while the walk proves the
/// end. The returned view still reads same-generation, so a scan
/// reaches the mem decision instead of the generation-change refusal.
/// Every wait is bounded; the guard reaps on drop.
fn hold_traced_group_in_proven_final_exit(
    view_id: ProcessViewId,
) -> (ProcessView, u32, TracedFinalExitGuard) {
    use std::io::{Read as _, Write as _};
    use std::os::unix::io::AsRawFd as _;
    use std::os::unix::process::CommandExt as _;
    use std::time::{Duration, Instant};

    let dir = tempfile::tempdir().unwrap();
    let source = dir.path().join("mt-exit.c");
    let executable = dir.path().join("mt-exit");
    std::fs::write(&source, TRACED_MT_EXIT_SOURCE).unwrap();
    let built = std::process::Command::new("cc")
        .args(["-std=c11", "-Wall", "-Wextra", "-Werror", "-pthread", "-O1"])
        .arg(&source)
        .arg("-o")
        .arg(&executable)
        .status()
        .unwrap();
    assert!(built.success(), "fixture build failed: {built}");

    let (r0, mut w0) = std::io::pipe().unwrap();
    let (r1, mut w1) = std::io::pipe().unwrap();
    let (r0_raw, r1_raw) = (r0.as_raw_fd(), r1.as_raw_fd());
    let mut command = std::process::Command::new(&executable);
    command
        .args([r0_raw.to_string(), r1_raw.to_string()])
        .stdout(std::process::Stdio::piped());
    // SAFETY: only async-signal-safe prctl/fcntl/ptrace before exec.
    unsafe {
        command.pre_exec(move || {
            if libc::prctl(libc::PR_SET_PDEATHSIG, libc::SIGKILL as libc::c_ulong) != 0
                || libc::fcntl(r0_raw, libc::F_SETFD, 0) != 0
                || libc::fcntl(r1_raw, libc::F_SETFD, 0) != 0
                || libc::ptrace(libc::PTRACE_TRACEME, 0, 0usize, 0usize) < 0
            {
                return Err(std::io::Error::last_os_error());
            }
            Ok(())
        });
    }
    let mut child = command.spawn().unwrap();
    drop((r0, r1));
    let leader = child.id() as libc::pid_t;
    let mut stdout = child.stdout.take().unwrap();
    let mut guard = TracedFinalExitGuard {
        leader,
        tids: Vec::new(),
        child: Some(child),
        _temp: dir,
    };

    let exec_stop = traced_wait_tid_within(leader, Duration::from_secs(10), "the exec stop");
    assert!(
        libc::WIFSTOPPED(exec_stop) && libc::WSTOPSIG(exec_stop) == libc::SIGTRAP,
        "exec stop {exec_stop:#x}"
    );
    traced_ptrace_op(
        libc::PTRACE_SETOPTIONS,
        leader,
        (libc::PTRACE_O_TRACECLONE | libc::PTRACE_O_TRACEEXIT | libc::PTRACE_O_EXITKILL) as usize,
    );
    traced_ptrace_op(libc::PTRACE_CONT, leader, 0);
    for _ in 0..2 {
        traced_wait_exit_event(leader, libc::PTRACE_EVENT_CLONE, "a worker clone");
        let mut new_tid: libc::c_ulong = 0;
        traced_ptrace_op(
            libc::PTRACE_GETEVENTMSG,
            leader,
            std::ptr::from_mut(&mut new_tid) as usize,
        );
        let tid = new_tid as libc::pid_t;
        guard.tids.push(tid);
        let stop = traced_wait_tid_within(tid, Duration::from_secs(10), "the worker start stop");
        assert!(
            libc::WIFSTOPPED(stop) && libc::WSTOPSIG(stop) == libc::SIGSTOP,
            "worker start {stop:#x}"
        );
        traced_ptrace_op(libc::PTRACE_CONT, tid, 0);
        traced_ptrace_op(libc::PTRACE_CONT, leader, 0);
    }
    let (tid0, tid1) = (guard.tids[0], guard.tids[1]);

    let mut poll = libc::pollfd {
        fd: stdout.as_raw_fd(),
        events: libc::POLLIN,
        revents: 0,
    };
    // SAFETY: one valid pollfd.
    assert_eq!(unsafe { libc::poll(&mut poll, 1, 10_000) }, 1, "ready byte");
    let mut ready = [0u8; 1];
    stdout.read_exact(&mut ready).unwrap();
    assert_eq!(ready, *b"R");

    // The scan view opens while the group is live; its pin retains
    // the pidfd and the leader birth across the exits below.
    let pid = leader as u32;
    let view = ProcessView::open(view_id, pid).expect("a view opens on the live traced group");
    assert!(view.retained_pin().pidfd().is_ok(), "a pidfd-backed pin");

    traced_wait_exit_event(leader, libc::PTRACE_EVENT_EXIT, "the leader exit");
    traced_ptrace_op(libc::PTRACE_CONT, leader, 0);
    let deadline = Instant::now() + Duration::from_secs(10);
    while !crate::process::process_is_zombie(pid) {
        assert!(
            Instant::now() < deadline,
            "the leader never became a zombie"
        );
        std::thread::sleep(Duration::from_millis(1));
    }

    w0.write_all(&[1]).unwrap();
    traced_wait_exit_event(tid0, libc::PTRACE_EVENT_EXIT, "worker 0 exit");
    traced_ptrace_op(libc::PTRACE_CONT, tid0, 0);
    let status0 = traced_wait_tid_within(tid0, Duration::from_secs(10), "worker 0 reap");
    assert!(libc::WIFEXITED(status0), "worker 0 {status0:#x}");
    guard.tids.retain(|tid| *tid != tid0);

    // The last worker runs on to an unreaped traced zombie: past
    // user mode, still on the thread list, pidfd still unready.
    w1.write_all(&[1]).unwrap();
    traced_wait_exit_event(tid1, libc::PTRACE_EVENT_EXIT, "worker 1 exit");
    traced_ptrace_op(libc::PTRACE_CONT, tid1, 0);
    let stat = format!("/proc/{pid}/task/{tid1}/stat");
    let deadline = Instant::now() + Duration::from_secs(10);
    loop {
        let text = std::fs::read_to_string(&stat).unwrap_or_default();
        let state = text
            .rfind(')')
            .and_then(|end| text[end + 1..].split_whitespace().next())
            .unwrap_or("");
        if state == "Z" {
            break;
        }
        assert!(
            Instant::now() < deadline,
            "worker 1 never became a zombie: {text:?}"
        );
        std::thread::sleep(Duration::from_millis(1));
    }
    assert_eq!(
        view.original_exited(),
        Ok(false),
        "an unreaped worker keeps the pidfd unready"
    );
    assert!(
        crate::process::whole_group_proven_exited(&view),
        "the /proc walk proves the final exit before the pidfd is ready"
    );
    assert!(
        view.still_the_same(),
        "the proven final exit still reads same-generation"
    );
    (view, pid, guard)
}

/// Scan-level positive for the final-exit arm: a traced group with
/// every thread past user mode (a zombie leader, the last worker
/// an unreaped traced zombie) keeps its pidfd unready, yet the
/// /proc walk proves the end — so a zero-byte read names the exit
/// and errno'd mem refusals take the silent path. Every wait is
/// bounded; the drop guard reaps the traced group on any failure.
#[test]
fn final_exit_without_pidfd_ready_renames_zero_reads_and_silences_mem_refusals() {
    use std::io::{Read as _, Write as _};
    use std::os::unix::io::AsRawFd as _;
    use std::os::unix::process::CommandExt as _;
    use std::time::{Duration, Instant};

    fn wait_tid_within(tid: libc::pid_t, within: Duration, what: &str) -> libc::c_int {
        let deadline = Instant::now() + within;
        loop {
            let mut status: libc::c_int = 0;
            // SAFETY: a writable status word; `tid` is our traced task.
            let rc = unsafe { libc::waitpid(tid, &mut status, libc::__WALL | libc::WNOHANG) };
            if rc == tid {
                return status;
            }
            if rc < 0 {
                let error = std::io::Error::last_os_error();
                if error.kind() == std::io::ErrorKind::Interrupted {
                    continue;
                }
                panic!("waitpid({tid}) for {what} failed: {error}");
            }
            assert!(
                Instant::now() < deadline,
                "no wait status from {tid} for {what} within {within:?}"
            );
            std::thread::sleep(Duration::from_millis(1));
        }
    }

    #[cfg(any(target_env = "gnu", target_env = "uclibc"))]
    type PtraceRequest = libc::c_uint;
    #[cfg(not(any(target_env = "gnu", target_env = "uclibc")))]
    type PtraceRequest = libc::c_int;

    fn ptrace_op(request: PtraceRequest, tid: libc::pid_t, data: usize) {
        // SAFETY: `tid` is stopped under our ptrace; `data` is valid
        // for the request (a flag word or a writable `c_ulong`).
        let rc = unsafe { libc::ptrace(request, tid, 0usize, data) };
        assert!(
            rc >= 0,
            "ptrace({request}, {tid}) failed: {}",
            std::io::Error::last_os_error()
        );
    }

    fn wait_exit_event(tid: libc::pid_t, event: libc::c_int, what: &str) {
        let status = wait_tid_within(tid, Duration::from_secs(10), what);
        assert!(
            libc::WIFSTOPPED(status)
                && libc::WSTOPSIG(status) == libc::SIGTRAP
                && (status >> 16) & 0xffff == event,
            "{what}: unexpected wait status {status:#x} from {tid}"
        );
    }

    struct TracedGroup {
        leader: libc::pid_t,
        tids: Vec<libc::pid_t>,
        child: Option<std::process::Child>,
    }
    impl Drop for TracedGroup {
        fn drop(&mut self) {
            let Some(mut child) = self.child.take() else {
                return;
            };
            // SAFETY: signalling our own child's thread group.
            unsafe { libc::kill(self.leader, libc::SIGKILL) };
            let deadline = Instant::now() + Duration::from_secs(10);
            let leader = self.leader;
            for tid in self.tids.drain(..).chain(std::iter::once(leader)) {
                loop {
                    let mut status: libc::c_int = 0;
                    // SAFETY: a writable status word; reaping our tracee.
                    let rc =
                        unsafe { libc::waitpid(tid, &mut status, libc::__WALL | libc::WNOHANG) };
                    let exited = libc::WIFEXITED(status) || libc::WIFSIGNALED(status);
                    if rc < 0 || (rc == tid && exited) || Instant::now() >= deadline {
                        break;
                    }
                    if rc == tid {
                        // SAFETY: `tid` is stopped under our ptrace.
                        unsafe { libc::ptrace(libc::PTRACE_CONT, tid, 0usize, 0usize) };
                        continue;
                    }
                    std::thread::sleep(Duration::from_millis(1));
                }
            }
            while Instant::now() < deadline && matches!(child.try_wait(), Ok(None)) {
                std::thread::sleep(Duration::from_millis(1));
            }
        }
    }

    // One traced two-worker shape for the module: the shared
    // helper builds this same fixture.
    const MT_EXIT_SOURCE: &str = TRACED_MT_EXIT_SOURCE;

    let dir = tempfile::tempdir().unwrap();
    let source = dir.path().join("mt-exit.c");
    let executable = dir.path().join("mt-exit");
    std::fs::write(&source, MT_EXIT_SOURCE).unwrap();
    let built = std::process::Command::new("cc")
        .args(["-std=c11", "-Wall", "-Wextra", "-Werror", "-pthread", "-O1"])
        .arg(&source)
        .arg("-o")
        .arg(&executable)
        .status()
        .unwrap();
    assert!(built.success(), "fixture build failed: {built}");

    let (r0, mut w0) = std::io::pipe().unwrap();
    let (r1, mut w1) = std::io::pipe().unwrap();
    let (r0_raw, r1_raw) = (r0.as_raw_fd(), r1.as_raw_fd());
    let mut command = std::process::Command::new(&executable);
    command
        .args([r0_raw.to_string(), r1_raw.to_string()])
        .stdout(std::process::Stdio::piped());
    // SAFETY: only async-signal-safe prctl/fcntl/ptrace before exec.
    unsafe {
        command.pre_exec(move || {
            if libc::prctl(libc::PR_SET_PDEATHSIG, libc::SIGKILL as libc::c_ulong) != 0
                || libc::fcntl(r0_raw, libc::F_SETFD, 0) != 0
                || libc::fcntl(r1_raw, libc::F_SETFD, 0) != 0
                || libc::ptrace(libc::PTRACE_TRACEME, 0, 0usize, 0usize) < 0
            {
                return Err(std::io::Error::last_os_error());
            }
            Ok(())
        });
    }
    let mut child = command.spawn().unwrap();
    drop((r0, r1));
    let leader = child.id() as libc::pid_t;
    let mut stdout = child.stdout.take().unwrap();
    let mut group = TracedGroup {
        leader,
        tids: Vec::new(),
        child: Some(child),
    };

    let exec_stop = wait_tid_within(leader, Duration::from_secs(10), "the exec stop");
    assert!(
        libc::WIFSTOPPED(exec_stop) && libc::WSTOPSIG(exec_stop) == libc::SIGTRAP,
        "exec stop {exec_stop:#x}"
    );
    ptrace_op(
        libc::PTRACE_SETOPTIONS,
        leader,
        (libc::PTRACE_O_TRACECLONE | libc::PTRACE_O_TRACEEXIT | libc::PTRACE_O_EXITKILL) as usize,
    );
    ptrace_op(libc::PTRACE_CONT, leader, 0);
    for _ in 0..2 {
        wait_exit_event(leader, libc::PTRACE_EVENT_CLONE, "a worker clone");
        let mut new_tid: libc::c_ulong = 0;
        ptrace_op(
            libc::PTRACE_GETEVENTMSG,
            leader,
            std::ptr::from_mut(&mut new_tid) as usize,
        );
        let tid = new_tid as libc::pid_t;
        group.tids.push(tid);
        let stop = wait_tid_within(tid, Duration::from_secs(10), "the worker start stop");
        assert!(
            libc::WIFSTOPPED(stop) && libc::WSTOPSIG(stop) == libc::SIGSTOP,
            "worker start {stop:#x}"
        );
        ptrace_op(libc::PTRACE_CONT, tid, 0);
        ptrace_op(libc::PTRACE_CONT, leader, 0);
    }
    let (tid0, tid1) = (group.tids[0], group.tids[1]);

    let mut poll = libc::pollfd {
        fd: stdout.as_raw_fd(),
        events: libc::POLLIN,
        revents: 0,
    };
    // SAFETY: one valid pollfd.
    assert_eq!(unsafe { libc::poll(&mut poll, 1, 10_000) }, 1, "ready byte");
    let mut ready = [0u8; 1];
    stdout.read_exact(&mut ready).unwrap();
    assert_eq!(ready, *b"R");

    // The scan view opens while the group is live; its pin retains
    // the pidfd and the leader birth across the exits below.
    let pid = leader as u32;
    let view =
        ProcessView::open(ProcessViewId(88), pid).expect("a view opens on the live traced group");
    assert!(view.retained_pin().pidfd().is_ok(), "a pidfd-backed pin");

    wait_exit_event(leader, libc::PTRACE_EVENT_EXIT, "the leader exit");
    ptrace_op(libc::PTRACE_CONT, leader, 0);
    let deadline = Instant::now() + Duration::from_secs(10);
    while !crate::process::process_is_zombie(pid) {
        assert!(
            Instant::now() < deadline,
            "the leader never became a zombie"
        );
        std::thread::sleep(Duration::from_millis(1));
    }

    w0.write_all(&[1]).unwrap();
    wait_exit_event(tid0, libc::PTRACE_EVENT_EXIT, "worker 0 exit");
    ptrace_op(libc::PTRACE_CONT, tid0, 0);
    let status0 = wait_tid_within(tid0, Duration::from_secs(10), "worker 0 reap");
    assert!(libc::WIFEXITED(status0), "worker 0 {status0:#x}");
    group.tids.retain(|tid| *tid != tid0);

    // The last worker runs on to an unreaped traced zombie: past
    // user mode, still on the thread list, pidfd still unready.
    w1.write_all(&[1]).unwrap();
    wait_exit_event(tid1, libc::PTRACE_EVENT_EXIT, "worker 1 exit");
    ptrace_op(libc::PTRACE_CONT, tid1, 0);
    let stat = format!("/proc/{pid}/task/{tid1}/stat");
    let deadline = Instant::now() + Duration::from_secs(10);
    loop {
        let text = std::fs::read_to_string(&stat).unwrap_or_default();
        let state = text
            .rfind(')')
            .and_then(|end| text[end + 1..].split_whitespace().next())
            .unwrap_or("");
        if state == "Z" {
            break;
        }
        assert!(
            Instant::now() < deadline,
            "worker 1 never became a zombie: {text:?}"
        );
        std::thread::sleep(Duration::from_millis(1));
    }
    assert_eq!(
        view.original_exited(),
        Ok(false),
        "an unreaped worker keeps the pidfd unready"
    );
    assert!(
        crate::process::whole_group_proven_exited(&view),
        "the /proc walk proves the final exit before the pidfd is ready"
    );
    assert!(
        zero_read_names_exit(&view),
        "a proven final exit names the exit"
    );
    for (name, errno) in [
        ("EACCES", libc::EACCES),
        ("ENOENT", libc::ENOENT),
        ("ESRCH", libc::ESRCH),
    ] {
        assert!(
            mem_open_exited_for_view(&view, pid, &std::io::Error::from_raw_os_error(errno)),
            "{name} in proven final exit takes the exited path"
        );
    }

    let status1 = wait_tid_within(tid1, Duration::from_secs(10), "worker 1 reap");
    assert!(libc::WIFEXITED(status1), "worker 1 {status1:#x}");
    group.tids.clear();
    let mut child = group.child.take().unwrap();
    let deadline = Instant::now() + Duration::from_secs(10);
    let status = loop {
        if let Some(status) = child.try_wait().unwrap() {
            break status;
        }
        assert!(Instant::now() < deadline, "the leader was never reapable");
        std::thread::sleep(Duration::from_millis(1));
    };
    assert!(status.success(), "{status}");
    assert_eq!(view.original_exited(), Ok(true));
}

/// The whole group can still exit between the mem open and the
/// post-check: that race takes the generation-change refusal,
/// never the silent exited path and never a global latch.
#[test]
fn mem_open_generation_change_takes_refused_not_silent() {
    use crate::fixture_guard::DieWithParent as _;
    use std::process::Command;
    let child = Command::new("sleep")
        .arg("30")
        .stdin(std::process::Stdio::null())
        .stdout(std::process::Stdio::null())
        .die_with_parent()
        .spawn()
        .expect("a sleeper spawns");
    let pid = child.id();
    let view = ProcessView::open(ProcessViewId(82), pid).expect("a view opens on the live child");
    let maps = b"00400000-00401000 r--p 00000000 08:01 1234 /bin/true\n".to_vec();
    let mut io = MemKillFixture {
        maps,
        child: Some(child),
    };
    let result = scan_process_view_with_io(
        &ScanRequest {
            pid,
            hints: &[],
            hooks: &HookRegistry::builtin(),
        },
        &view,
        &mut CaptureWorkBudget::default(),
        &mut io,
    );
    let outcome = result.expect("a mid-open exit refuses, never the silent Err path");
    assert!(
        outcome
            .skipped()
            .iter()
            .any(|skip| skip.reason.contains(SCAN_GENERATION_CHANGED_REASON)),
        "a mid-open exit names the generation change: {:?}",
        outcome.skipped()
    );
    assert!(
        outcome.modules().is_empty(),
        "a refused scan decodes nothing: {:?}",
        outcome.modules()
    );
}

/// `mem_open_exited` decides from the strongest proof available: the
/// open errno first, then a fresh pid read. `u32::MAX` never names a
/// process, so it stands in for a dead pid deterministically.
#[test]
fn mem_open_exited_proves_exit_from_errno_or_fresh_pid_read() {
    use std::io::Error;
    let live = std::process::id();
    let dead = u32::MAX;
    // Errno proof needs no pid read: `ESRCH`/`ENOENT` mean gone even
    // for a pid that is alive now (reuse after the open failed).
    assert!(mem_open_exited(
        live,
        &Error::from_raw_os_error(libc::ESRCH)
    ));
    assert!(mem_open_exited(
        live,
        &Error::from_raw_os_error(libc::ENOENT)
    ));
    // Wrapped validation failures (cold-filesystem exit churn) carry
    // no errno: the fresh pid read decides.
    let churn = "cold process task census contains an unproven or exiting member";
    assert!(mem_open_exited(dead, &Error::other(churn)));
    assert!(!mem_open_exited(live, &Error::other(churn)));
    // Ordinary refusals on a live pid stay loud, and prove exit on a
    // dead one (the refusal fired microseconds before the exit).
    assert!(!mem_open_exited(
        live,
        &Error::from_raw_os_error(libc::EACCES)
    ));
    assert!(!mem_open_exited(live, &Error::from_raw_os_error(libc::EIO)));
    assert!(mem_open_exited(
        dead,
        &Error::from_raw_os_error(libc::EACCES)
    ));
    assert!(mem_open_exited(dead, &Error::from_raw_os_error(libc::EIO)));
}

#[test]
fn only_walkable_version_words_become_candidates() {
    // 67 / 68 / 92 / 104 slots + the version word, in bytes. Future
    // minors walk their known prefix (owner-approved 2026-09-27), so
    // [2,41] and [3,9] size exactly like the layouts they prefix.
    for (word, expected) in [
        (0x0002u64, Some(((2u8, 0u8), 8 + 67 * 8))),
        (0x2802, Some(((2, 40), 8 + 68 * 8))),
        (0x2902, Some(((2, 41), 8 + 68 * 8))),
        (0x0003, Some(((3, 0), 8 + 92 * 8))),
        (0x0203, Some(((3, 2), 8 + 104 * 8))),
        (0x0903, Some(((3, 9), 8 + 104 * 8))),
    ] {
        let (version, spans, _) = spans_for(word).expect("walkable");
        assert_eq!(
            Some((version, span_bytes(LinuxLayout::Lp64, spans).unwrap())),
            expected
        );
    }
    // Padding bytes set, unknown major, all-zero word.
    for word in [0x1_2802u64, 0x0304, 0x0004, 0] {
        assert!(spans_for(word).is_none(), "{word:#x} must not be a table");
    }
}

/// Package F (E08/E15/E21): the explicit known ABI bounds. Only
/// these version words walk a full table; any other minor of a known
/// major walks the known prefix with an explicit marker (owner-approved
/// 2026-09-27: the scan follows the helper's versioning rule, so 3.x
/// past 3.2 prefixes the 104-slot 3.2 layout like the manifest path);
/// only a new major refuses. The exhaustive low-word sweep proves the
/// full set is exactly this — bounded total work, no panic on any input.
#[test]
fn f_package_known_abi_bounds_walk_full_only_for_supported_shapes() {
    for (word, version, slots) in [
        (0x2802u64, (2u8, 40u8), 68usize),
        (0x0003, (3, 0), 92),
        (0x0103, (3, 1), 92),
        (0x0203, (3, 2), 104),
    ] {
        let (decoded, spans, walk) = spans_for(word).expect("supported shape walks");
        assert_eq!((decoded, walk), (version, "full"));
        assert_eq!(
            spans.iter().map(|span| span.fields().len()).sum::<usize>(),
            slots,
            "{version:?} walks its exact slot count"
        );
    }
    let (_, _, walk) = spans_for(0x2702).expect("a 2.39 prefix decodes");
    assert_eq!(
        walk, "known_prefix",
        "non-listed minors stay explicitly bounded"
    );
    for (word, version, slots) in [
        (0x2902u64, (2u8, 41u8), 68usize),
        (0x0303, (3, 3), 104),
        (0x0903, (3, 9), 104),
    ] {
        let (decoded, spans, walk) = spans_for(word).expect("future minor walks");
        assert_eq!((decoded, walk), (version, "known_prefix"));
        assert_eq!(
            spans.iter().map(|span| span.fields().len()).sum::<usize>(),
            slots,
            "{version:?} walks its known-prefix slot count"
        );
    }
    for word in [0x0004u64, 0x0204, 0x0000, 0xffff, 0x1_0000, u64::MAX] {
        assert!(spans_for(word).is_none(), "{word:#x} must not be a table");
    }
    let mut full = Vec::new();
    for word in 0..=0xffffu64 {
        if let Some(((major, minor), _, walk)) = spans_for(word)
            && walk == "full"
        {
            full.push((major, minor));
        }
    }
    full.sort();
    full.dedup();
    assert_eq!(
        full,
        vec![
            (2, 0),
            (2, 1),
            (2, 10),
            (2, 11),
            (2, 20),
            (2, 30),
            (2, 40),
            (3, 0),
            (3, 1),
            (3, 2),
        ],
        "the full-walk set is exactly the known ABI bounds"
    );
}

/// One group from maps text: the group's entries in map order, as
/// the scan loop sees them.
fn group_of(text: &[u8], inode: u64) -> Vec<MapEntry> {
    let maps = parse_maps(text).unwrap();
    let groups = candidate_groups(&maps);
    assert_eq!(groups.len(), 1);
    groups
        .iter()
        .find(|(key, _)| key.inode == inode)
        .unwrap_or_else(|| panic!("missing group for inode {inode}"))
        .1
        .iter()
        .map(|entry| (*entry).clone())
        .collect()
}

fn group_refs(entries: &[MapEntry]) -> Vec<&MapEntry> {
    entries.iter().collect()
}

#[test]
fn double_load_detector_fires_only_on_duplicate_executable_coverage() {
    // One load: each segment once — no duplicate.
    let single = group_of(
        b"1000-2000 r--p 00000000 08:01 7 /lib/provider.so\n\
              2000-3000 r-xp 00001000 08:01 7 /lib/provider.so\n\
              3000-4000 r--p 00002000 08:01 7 /lib/provider.so\n\
              4000-5000 rw-p 00003000 08:01 7 /lib/provider.so\n",
        7,
    );
    assert!(!duplicate_exec_coverage(&group_refs(&single)));
    // A dlmopen double-load: the r-x file range mapped twice at
    // different addresses (shape observed from a real double-load).
    let double = group_of(
        b"a000-a100 r--p 00000000 08:01 7 /lib/provider.so\n\
              a100-a200 r-xp 00001000 08:01 7 /lib/provider.so\n\
              b000-b100 r--p 00000000 08:01 7 /lib/provider.so\n\
              b100-b200 r-xp 00001000 08:01 7 /lib/provider.so\n",
        7,
    );
    assert!(duplicate_exec_coverage(&group_refs(&double)));
    // Disjoint executable ranges (two segments, one load each).
    let disjoint = group_of(
        b"a100-a200 r-xp 00001000 08:01 7 /lib/provider.so\n\
              b100-b200 r-xp 00002000 08:01 7 /lib/provider.so\n",
        7,
    );
    assert!(!duplicate_exec_coverage(&group_refs(&disjoint)));
    // Data-only duplicates: no call surface, no evidence.
    let data = group_of(
        b"a000-a100 r--p 00000000 08:01 7 /lib/provider.so\n\
              a100-a200 r-xp 00001000 08:01 7 /lib/provider.so\n\
              b000-b100 r--p 00000000 08:01 7 /lib/provider.so\n",
        7,
    );
    assert!(!duplicate_exec_coverage(&group_refs(&data)));
    // Partial executable overlap still shares offsets.
    let overlap = group_of(
        b"a100-a300 r-xp 00001000 08:01 7 /lib/provider.so\n\
              b100-b300 r-xp 00001100 08:01 7 /lib/provider.so\n",
        7,
    );
    assert!(duplicate_exec_coverage(&group_refs(&overlap)));
    // The same mapping listed twice is the one mapping, never a
    // duplicate (defensive: real maps never repeat a line).
    let repeated = group_of(
        b"a100-a200 r-xp 00001000 08:01 7 /lib/provider.so\n\
              a100-a200 r-xp 00001000 08:01 7 /lib/provider.so\n",
        7,
    );
    assert!(!duplicate_exec_coverage(&group_refs(&repeated)));
}

#[test]
fn same_file_load_count_counts_distinct_executable_instances() {
    // One load: each offset mapped once.
    let single = group_of(
        b"1000-2000 r--p 00000000 08:01 7 /lib/provider.so\n\
              2000-3000 r-xp 00001000 08:01 7 /lib/provider.so\n",
        7,
    );
    assert_eq!(duplicate_exec_load_count(&group_refs(&single)), 1);
    // A dlmopen double-load: the r-x file range mapped twice at
    // different addresses.
    let double = group_of(
        b"a100-a200 r-xp 00001000 08:01 7 /lib/provider.so\n\
              b100-b200 r-xp 00001000 08:01 7 /lib/provider.so\n",
        7,
    );
    assert_eq!(duplicate_exec_load_count(&group_refs(&double)), 2);
    // A third same-file load: the same r-x file range at a third
    // address. The boolean detector stays true here too, so only
    // the count sees the new instance.
    let triple = group_of(
        b"a100-a200 r-xp 00001000 08:01 7 /lib/provider.so\n\
              b100-b200 r-xp 00001000 08:01 7 /lib/provider.so\n\
              c100-c200 r-xp 00001000 08:01 7 /lib/provider.so\n",
        7,
    );
    assert_eq!(duplicate_exec_load_count(&group_refs(&triple)), 3);
    assert!(duplicate_exec_coverage(&group_refs(&triple)));
    // Disjoint executable ranges: two segments, one load each.
    let disjoint = group_of(
        b"a100-a200 r-xp 00001000 08:01 7 /lib/provider.so\n\
              b100-b200 r-xp 00002000 08:01 7 /lib/provider.so\n",
        7,
    );
    assert_eq!(duplicate_exec_load_count(&group_refs(&disjoint)), 1);
    // Data-only duplicates: no call surface, still one load.
    let data = group_of(
        b"a000-a100 r--p 00000000 08:01 7 /lib/provider.so\n\
              a100-a200 r-xp 00001000 08:01 7 /lib/provider.so\n\
              b000-b100 r--p 00000000 08:01 7 /lib/provider.so\n",
        7,
    );
    assert_eq!(duplicate_exec_load_count(&group_refs(&data)), 1);
    // Partial executable overlap still shares offsets: two loads.
    let overlap = group_of(
        b"a100-a300 r-xp 00001000 08:01 7 /lib/provider.so\n\
              b100-b300 r-xp 00001100 08:01 7 /lib/provider.so\n",
        7,
    );
    assert_eq!(duplicate_exec_load_count(&group_refs(&overlap)), 2);
    // The same mapping listed twice is the one mapping.
    let repeated = group_of(
        b"a100-a200 r-xp 00001000 08:01 7 /lib/provider.so\n\
              a100-a200 r-xp 00001000 08:01 7 /lib/provider.so\n",
        7,
    );
    assert_eq!(duplicate_exec_load_count(&group_refs(&repeated)), 1);
}

#[test]
fn ilp32_tables_use_four_byte_words_and_ignore_adjacent_poison() {
    let maps = parse_maps(b"1000-3000 r-xp 00000000 08:01 7 /lib/provider.so\n").unwrap();
    let map_index = MapIndex::new(&maps).unwrap();
    for (version, fields) in [(0x0002u32, 67), (0x2802, 68), (0x0003, 92), (0x0203, 104)] {
        let mut snapshot = vec![0xa5; 4 + fields * 4 + 3];
        snapshot[..4].copy_from_slice(&version.to_le_bytes());
        for ordinal in 0..fields {
            let offset = 4 + ordinal * 4;
            snapshot[offset..offset + 4].copy_from_slice(&0x1500u32.to_le_bytes());
        }
        assert_eq!(
            exact_table_bytes(&snapshot[..4], LinuxLayout::Ilp32),
            Some(4 + fields * 4)
        );
        let (tables, skipped) = detect_tables_for_layout(
            LinuxLayout::Ilp32,
            &snapshot,
            0x7000,
            &map_index,
            &mut CaptureWorkBudget::default(),
        );
        assert!(skipped.is_empty(), "{version:#x}: {skipped:?}");
        assert_eq!(tables.len(), 1, "{version:#x}");
        assert_eq!(tables[0].entries.len(), fields, "{version:#x}");

        snapshot.truncate(4 + fields * 4 - 1);
        let truncated = detect_tables_for_layout(
            LinuxLayout::Ilp32,
            &snapshot,
            0x7000,
            &map_index,
            &mut CaptureWorkBudget::default(),
        )
        .0;
        if fields > 68 {
            assert_eq!(truncated.len(), 1, "the legacy prefix is complete");
            assert_eq!(truncated[0].walk, "known_prefix");
            assert_eq!(truncated[0].entries.len(), 68);
            snapshot.truncate(4 + 68 * 4 - 1);
        } else {
            assert!(truncated.is_empty(), "an incomplete legacy layout refuses");
        }
        assert!(
            detect_tables_for_layout(
                LinuxLayout::Ilp32,
                &snapshot,
                0x7000,
                &map_index,
                &mut CaptureWorkBudget::default(),
            )
            .0
            .is_empty(),
            "a truncated final legacy target word is never decoded"
        );
    }
}

#[test]
fn a_shorter_match_inside_a_longer_one_is_dropped() {
    let maps = parse_maps(b"1000-3000 r-xp 00000000 08:01 7 /lib/provider.so\n").unwrap();
    let map_index = MapIndex::new(&maps).unwrap();
    // A 3.2 table (104 slots) whose 68th..104th slots also start with a word that
    // reads as a valid 2.40 header would otherwise be reported twice.
    let mut snapshot = vec![0u8; 8 + 104 * 8];
    snapshot[..8].copy_from_slice(&0x0203u64.to_ne_bytes());
    for slot in 0..104 {
        let at = 8 + slot * 8;
        snapshot[at..at + 8].copy_from_slice(&0x1500u64.to_ne_bytes());
    }
    let inner = 8 + 30 * 8;
    snapshot[inner..inner + 8].copy_from_slice(&0x2802u64.to_ne_bytes());
    let (tables, truncated) = detect_tables(
        &snapshot,
        0x7000,
        &map_index,
        &mut CaptureWorkBudget::default(),
    );
    assert_eq!(tables.len(), 1);
    assert_eq!(tables[0].version, (3, 2));
    assert_eq!(tables[0].address, 0x7000);
    // The 2.40 header word is a NULL-looking non-pointer, so it is recorded as an
    // entry of the 3.2 table pointing into the provider's executable mapping.
    assert_eq!(tables[0].entries.len(), 104);
    assert!(truncated.is_empty(), "{truncated:?}");
}

#[test]
fn a_header_whose_body_runs_past_the_snapshot_is_not_a_candidate() {
    let maps = parse_maps(b"1000-3000 r-xp 00000000 08:01 7 /lib/provider.so\n").unwrap();
    let map_index = MapIndex::new(&maps).unwrap();
    // A 2.40 header with only 10 of its 68 slots inside the snapshot: exactly the
    // shape of a table whose .bss has spilled into an anonymous mapping.
    let mut snapshot = vec![0u8; 8 + 10 * 8];
    snapshot[..8].copy_from_slice(&0x2802u64.to_ne_bytes());
    for slot in 0..10 {
        let at = 8 + slot * 8;
        snapshot[at..at + 8].copy_from_slice(&0x1500u64.to_ne_bytes());
    }
    let (tables, truncated) = detect_tables(
        &snapshot,
        0x7000,
        &map_index,
        &mut CaptureWorkBudget::default(),
    );
    assert!(tables.is_empty(), "an incomplete table is never decoded");
    assert!(truncated.is_empty(), "a version word alone is not evidence");
    // Ordinary data must not generate this diagnostic.
    assert!(
        detect_tables(
            &vec![0u8; 4096],
            0x7000,
            &map_index,
            &mut CaptureWorkBudget::default()
        )
        .1
        .is_empty()
    );
}

/// Fixture maps for the mislabelled-table tests: an executable
/// provider mapping for valid slots, a file-backed data mapping for
/// unrelated tail words, and a readable mapping holding the snapshot.
fn mislabelled_fixture_maps() -> Vec<MapEntry> {
    parse_maps(
        b"1000-3000 r-xp 00000000 08:01 7 /lib/provider.so\n\
              4000-5000 rw-p 00001000 08:01 7 /lib/provider.so\n\
              7000-9000 r--p 00002000 08:01 7 /lib/provider.so\n",
    )
    .unwrap()
}

/// A table image with `head` valid executable slots followed by `tail`
/// file-backed data words under the given version word.
fn mislabelled_snapshot(word: u64, head: usize, tail: usize) -> Vec<u8> {
    let mut snapshot = vec![0u8; 8 + (head + tail) * 8];
    snapshot[..8].copy_from_slice(&word.to_le_bytes());
    for slot in 0..head {
        let at = 8 + slot * 8;
        snapshot[at..at + 8].copy_from_slice(&0x1500u64.to_le_bytes());
    }
    for slot in 0..tail {
        let at = 8 + (head + slot) * 8;
        snapshot[at..at + 8].copy_from_slice(&0x4500u64.to_le_bytes());
    }
    snapshot
}

#[test]
fn genuine_tables_decode_their_declared_slot_count() {
    let maps = mislabelled_fixture_maps();
    let map_index = MapIndex::new(&maps).unwrap();
    for (word, version, slots) in [
        (0x2802u64, (2u8, 40u8), 68usize),
        (0x0003, (3, 0), 92),
        (0x0103, (3, 1), 92),
        (0x0203, (3, 2), 104),
    ] {
        let snapshot = mislabelled_snapshot(word, slots, 0);
        let table = decode_exact_table(
            &snapshot,
            0x7000,
            LinuxLayout::Lp64,
            &map_index,
            &mut CaptureWorkBudget::default(),
            None,
        )
        .expect("budget must admit the table")
        .unwrap_or_else(|| panic!("{version:?} must decode"));
        assert_eq!(table.version, version);
        assert_eq!(table.walk, "full");
        assert_eq!(table.entries.len(), slots, "{version:?}");
        assert!(table.null_entries.is_empty(), "{version:?}");
    }
}

#[test]
fn mislabelled_3x_prefix_decodes_without_an_extended_snapshot() {
    let maps = mislabelled_fixture_maps();
    let map_index = MapIndex::new(&maps).unwrap();
    for layout in [LinuxLayout::Lp64, LinuxLayout::Ilp32] {
        let width = layout.word_bytes();
        for minor in [0u8, 1, 2, 255] {
            let mut snapshot = vec![0u8; 69 * width];
            snapshot[0] = 3;
            snapshot[1] = minor;
            for slot in snapshot[width..].chunks_exact_mut(width) {
                slot.copy_from_slice(&0x1500u64.to_le_bytes()[..width]);
            }
            let (table, len) = decode_candidate(
                layout,
                &snapshot,
                0,
                0x7000,
                &map_index,
                &mut CaptureWorkBudget::default(),
                DecodeContext {
                    runtime_view: None,
                    strict_tail: true,
                },
            )
            .expect("the prefix fits the budget")
            .expect("a complete legacy prefix does not need extended bytes");
            assert_eq!(table.version, (3, minor));
            assert_eq!(table.walk, "known_prefix");
            assert_eq!(table.entries.len(), 68);
            assert_eq!(table.decoded_slot_count(), 68);
            assert_eq!(len, 69 * width);
            let declared_slots = if minor < 2 { 92 } else { 104 };
            for extra in [1, width, (declared_slots - 68) * width - 1] {
                let mut partial_tail = snapshot.clone();
                partial_tail.resize(snapshot.len() + extra, 0xa5);
                let partial = decode_exact_table(
                    &partial_tail,
                    0x7000,
                    layout,
                    &map_index,
                    &mut CaptureWorkBudget::default(),
                    None,
                )
                .unwrap()
                .expect("an unproven partial extension cannot discard the legacy prefix");
                assert_eq!(partial.walk, "known_prefix");
                assert_eq!(partial.entries, table.entries);
                assert_eq!(partial.decoded_slot_count(), 68);
            }
            assert_eq!(
                exact_table_addresses_n(&snapshot, layout, table.decoded_slot_count()),
                Some(vec![0x1500; 68])
            );
            let mut dependencies = ScanDependencies::default();
            dependencies.retain_tables(
                std::slice::from_ref(&table),
                &snapshot,
                0x7000,
                layout,
                &map_index,
                &mut CaptureWorkBudget::default(),
            );
            assert!(!dependencies.invalid_span);
            assert_eq!(
                dependencies.targets.keys().copied().collect::<Vec<_>>(),
                [0x1000]
            );
            let identity = interface_identity(&table, "null", &None, 0, &map_index, None)
                .expect("the prefix has its file identity");
            let InterfaceTableKey::File(identity) = identity.table else {
                panic!("the table is file-backed");
            };
            assert_eq!(identity.usable, 68);
        }
    }
}

#[test]
fn mislabelled_3x_short_snapshots_refuse_incomplete_or_invalid_legacy_prefixes() {
    let maps = mislabelled_fixture_maps();
    let map_index = MapIndex::new(&maps).unwrap();
    for layout in [LinuxLayout::Lp64, LinuxLayout::Ilp32] {
        let width = layout.word_bytes();
        let mut snapshot = vec![0u8; 69 * width];
        snapshot[0] = 3;
        snapshot[1] = 2;
        for slot in snapshot[width..].chunks_exact_mut(width) {
            slot.copy_from_slice(&0x1500u64.to_le_bytes()[..width]);
        }
        for len in 0..snapshot.len() {
            assert!(
                decode_exact_table(
                    &snapshot[..len],
                    0x7000,
                    layout,
                    &map_index,
                    &mut CaptureWorkBudget::default(),
                    None,
                )
                .unwrap()
                .is_none(),
                "{layout:?}: incomplete legacy prefix at {len} bytes"
            );
        }
        for broken in [0usize, 67] {
            for pointer in [0x4500u64, 0x6000, u64::MAX] {
                let mut invalid = snapshot.clone();
                let at = width + broken * width;
                invalid[at..at + width].copy_from_slice(&pointer.to_le_bytes()[..width]);
                assert!(
                    decode_exact_table(
                        &invalid,
                        0x7000,
                        layout,
                        &map_index,
                        &mut CaptureWorkBudget::default(),
                        None,
                    )
                    .unwrap()
                    .is_none(),
                    "{layout:?}: invalid legacy slot {broken} ({pointer:#x})"
                );
            }
        }
        snapshot[0] = 4;
        assert!(
            decode_exact_table(
                &snapshot,
                0x7000,
                layout,
                &map_index,
                &mut CaptureWorkBudget::default(),
                None,
            )
            .unwrap()
            .is_none(),
            "unknown major versions remain refused"
        );
    }
}

/// Fedora's stock SoftHSM labels its 68-slot 2.x table {3,2}. The scan
/// accepts the complete 68-slot prefix instead of rejecting the table
/// for its unusable 3.x tail.
#[test]
fn mislabelled_3x_table_with_complete_68_prefix_decodes_as_68() {
    let maps = mislabelled_fixture_maps();
    let map_index = MapIndex::new(&maps).unwrap();
    for (word, version, tail) in [
        (0x0203u64, (3u8, 2u8), 36usize),
        (0x0003, (3, 0), 24),
        (0x0103, (3, 1), 24),
    ] {
        let snapshot = mislabelled_snapshot(word, 68, tail);
        let table = decode_exact_table(
            &snapshot,
            0x7000,
            LinuxLayout::Lp64,
            &map_index,
            &mut CaptureWorkBudget::default(),
            None,
        )
        .expect("budget must admit the table")
        .unwrap_or_else(|| panic!("{version:?} with a complete 68 prefix must decode"));
        assert_eq!(table.version, version, "the declared version stays visible");
        assert_eq!(table.walk, "known_prefix", "{version:?}");
        assert_eq!(table.entries.len(), 68, "{version:?}");
        assert!(table.null_entries.is_empty(), "{version:?}");
        assert!(
            table.entries.iter().all(|entry| entry.file_offset < 0x2000),
            "{version:?}: every entry resolves into the executable mapping"
        );
    }
    // The Fedora tail starts with an executable word (the personality
    // routine) before the unrelated data: the prefix decision waits
    // for the first unusable slot instead of stopping at slot 68.
    let mut snapshot = mislabelled_snapshot(0x0203, 68, 36);
    for slot in 68..71 {
        let at = 8 + slot * 8;
        snapshot[at..at + 8].copy_from_slice(&0x1500u64.to_le_bytes());
    }
    let table = decode_exact_table(
        &snapshot,
        0x7000,
        LinuxLayout::Lp64,
        &map_index,
        &mut CaptureWorkBudget::default(),
        None,
    )
    .expect("budget must admit the table")
    .expect("an executable-led tail still decodes the 68 prefix");
    assert_eq!((table.version, table.walk), ((3, 2), "known_prefix"));
    assert_eq!(table.entries.len(), 68);
}

#[test]
fn mislabelled_3x_table_with_incomplete_68_prefix_is_rejected() {
    let maps = mislabelled_fixture_maps();
    let map_index = MapIndex::new(&maps).unwrap();
    // 67 of the first 68 slots valid, one data word inside the prefix.
    for broken in [0usize, 67] {
        let mut snapshot = mislabelled_snapshot(0x0203, 68, 36);
        let at = 8 + broken * 8;
        snapshot[at..at + 8].copy_from_slice(&0x4500u64.to_le_bytes());
        assert!(
            decode_exact_table(
                &snapshot,
                0x7000,
                LinuxLayout::Lp64,
                &map_index,
                &mut CaptureWorkBudget::default(),
                None,
            )
            .expect("budget must admit the attempt")
            .is_none(),
            "slot {broken} breaks the 68 prefix"
        );
    }
    // An all-NULL 68 prefix is data, not a table.
    let mut snapshot = vec![0u8; 8 + 104 * 8];
    snapshot[..8].copy_from_slice(&0x0203u64.to_le_bytes());
    for slot in 68..104 {
        let at = 8 + slot * 8;
        snapshot[at..at + 8].copy_from_slice(&0x4500u64.to_le_bytes());
    }
    assert!(
        decode_exact_table(
            &snapshot,
            0x7000,
            LinuxLayout::Lp64,
            &map_index,
            &mut CaptureWorkBudget::default(),
            None,
        )
        .expect("budget must admit the attempt")
        .is_none(),
        "an all-NULL 68 prefix is not a table"
    );
    // The complete legacy prefix must be present, independently of
    // the declared extended layout. A 67-slot prefix stays refused.
    let snapshot = mislabelled_snapshot(0x0203, 67, 0);
    assert!(
        decode_exact_table(
            &snapshot,
            0x7000,
            LinuxLayout::Lp64,
            &map_index,
            &mut CaptureWorkBudget::default(),
            None,
        )
        .expect("budget must admit the attempt")
        .is_none(),
        "an incomplete legacy prefix is not a table"
    );
}

#[test]
fn mislabelled_3x_table_sweep_finds_single_68_slot_table() {
    let maps = mislabelled_fixture_maps();
    let map_index = MapIndex::new(&maps).unwrap();
    let snapshot = mislabelled_snapshot(0x0203, 68, 36);
    let (tables, skipped) = detect_tables(
        &snapshot,
        0x7000,
        &map_index,
        &mut CaptureWorkBudget::default(),
    );
    assert!(skipped.is_empty(), "{skipped:?}");
    assert_eq!(tables.len(), 1, "the sweep finds the mislabelled table");
    assert_eq!(tables[0].version, (3, 2));
    assert_eq!(tables[0].walk, "known_prefix");
    assert_eq!(tables[0].address, 0x7000);
    assert_eq!(tables[0].entries.len(), 68);
    // The decoded extent is the 68-slot prefix: overlap handling
    // must not swallow the 36 tail bytes as table.
    let (_, len) = decode_candidate(
        LinuxLayout::Lp64,
        &snapshot,
        0,
        0x7000,
        &map_index,
        &mut CaptureWorkBudget::default(),
        DecodeContext {
            runtime_view: None,
            strict_tail: true,
        },
    )
    .expect("budget must admit the table")
    .expect("offset 0 must decode");
    assert_eq!(len, 8 + 68 * 8);
}

/// A full-extent 3.2-labelled image: valid executable entries at
/// `entries`, NULL holes elsewhere in the legacy prefix, file-backed
/// data words across the whole extension. The sweep must refuse the
/// single-entry shape (a BSS lookalike); the getter path decodes it
/// (the provider's own address rules out a lookalike).
fn sparse_3x_snapshot(entries: &[usize]) -> Vec<u8> {
    let mut snapshot = vec![0u8; 8 + 104 * 8];
    snapshot[..8].copy_from_slice(&0x0203u64.to_le_bytes());
    for &ordinal in entries {
        let at = 8 + ordinal * 8;
        snapshot[at..at + 8].copy_from_slice(&0x1500u64.to_le_bytes());
    }
    for ordinal in 68..104 {
        let at = 8 + ordinal * 8;
        snapshot[at..at + 8].copy_from_slice(&0x4500u64.to_le_bytes());
    }
    snapshot
}

#[test]
fn sweep_refuses_single_entry_and_zero_entry_3x_lookalikes() {
    let maps = mislabelled_fixture_maps();
    let map_index = MapIndex::new(&maps).unwrap();
    for entries in [&[0][..], &[][..]] {
        let snapshot = sparse_3x_snapshot(entries);
        let (tables, skipped) = detect_tables(
            &snapshot,
            0x7000,
            &map_index,
            &mut CaptureWorkBudget::default(),
        );
        assert!(skipped.is_empty(), "{entries:?}: {skipped:?}");
        assert!(
            tables.is_empty(),
            "{entries:?}: the sweep must refuse a lookalike with fewer than two prefix entries"
        );
    }
    // Positive control: the same tail behind a complete 68-entry
    // prefix still decodes on the sweep, so the refusal above pins
    // the entry count, not the tail shape.
    let full = mislabelled_snapshot(0x0203, 68, 36);
    let (tables, skipped) =
        detect_tables(&full, 0x7000, &map_index, &mut CaptureWorkBudget::default());
    assert!(skipped.is_empty(), "{skipped:?}");
    assert_eq!(tables.len(), 1, "the full prefix still decodes");
    assert_eq!(tables[0].entries.len(), 68);
}

#[test]
fn exact_decode_accepts_a_getter_returned_single_entry_3x_table() {
    let maps = mislabelled_fixture_maps();
    let map_index = MapIndex::new(&maps).unwrap();
    let snapshot = sparse_3x_snapshot(&[0]);
    let table = decode_exact_table(
        &snapshot,
        0x7000,
        LinuxLayout::Lp64,
        &map_index,
        &mut CaptureWorkBudget::default(),
        None,
    )
    .expect("budget must admit the attempt")
    .expect("one validated entry at a provider-returned address decodes");
    assert_eq!(table.version, (3, 2));
    assert_eq!(table.walk, "known_prefix");
    assert_eq!(table.entries.len(), 1);
    assert_eq!(table.decoded_slot_count(), 68);
    // Zero entries stay refused on the getter path too: no validated
    // slot, no table.
    let empty = sparse_3x_snapshot(&[]);
    assert!(
        decode_exact_table(
            &empty,
            0x7000,
            LinuxLayout::Lp64,
            &map_index,
            &mut CaptureWorkBudget::default(),
            None,
        )
        .expect("budget must admit the attempt")
        .is_none(),
        "an all-NULL prefix is not a table on any path"
    );
}

/// A decoded mislabelled table: version {3,2}, walk `known_prefix`,
/// 68 entries at the fixture snapshot base.
fn short_prefix_table() -> ScannedTable {
    let device = Device { major: 8, minor: 1 };
    ScannedTable {
        version: (3, 2),
        walk: "known_prefix",
        entries: (0..68)
            .map(|_| ScannedEntry {
                name: "C_Initialize",
                object: ObjectKey { device, inode: 7 },
                object_path: "/lib/provider.so".to_string(),
                file_offset: 0x500,
            })
            .collect(),
        null_entries: Vec::new(),
        unpinned: Vec::new(),
        address: 0x7000,
        file_offset: Some(0x2000),
        live_return: false,
        manifest_supported: false,
        extension_impossible: false,
    }
}

#[test]
fn interface_identity_charges_a_short_prefix_under_its_decoded_count() {
    let maps = mislabelled_fixture_maps();
    let map_index = MapIndex::new(&maps).unwrap();
    let device = Device { major: 8, minor: 1 };
    let table = short_prefix_table();
    let identity = interface_identity(&table, "null", &None, 0, &map_index, None)
        .expect("a file-backed table always has an identity");
    assert_eq!(
        identity.table,
        InterfaceTableKey::File(TableIdentity {
            device,
            inode: 7,
            file_offset: 0x2000,
            version_word: 0x0203,
            usable: 68,
        }),
        "the repeat key charges what the decode admitted"
    );
}

#[test]
fn own_export_corroboration_does_not_depend_on_the_declared_table_label() {
    let mut table = short_prefix_table();
    table.entries.truncate(1);
    table.null_entries = (1..68)
        .map(|ordinal| function_name(ordinal).unwrap())
        .collect();
    let symbols = [("C_Initialize".to_string(), 0x500)];
    let exports = ObjectExports {
        object: table.entries[0].object,
        symbols: &symbols,
        getter_present: false,
        witness_fault: false,
    };
    for version in [(2, 40), (3, 0), (3, 1), (3, 2)] {
        table.version = version;
        table.walk = if version == (2, 40) {
            "full"
        } else {
            "known_prefix"
        };
        let score = table_evidence_score(0, std::slice::from_ref(&table), &[], &[], &[], &exports);
        assert!(
            score.exports,
            "{version:?}: identical observed positions and exports"
        );
        assert!(table_name_authorized(&score));
        assert!(
            !table_evidence_score(
                0,
                std::slice::from_ref(&table),
                &[],
                &[],
                &[],
                &ObjectExports::NONE
            )
            .exports
        );
    }
}

#[test]
fn observed_runtime_identity_distinguishes_invalid_words_from_null_and_each_other() {
    let maps = parse_maps(
        b"1000-3000 r-xp 00000000 08:01 7 /lib/provider.so\n6000-7000 rw-p 00000000 00:00 0\n",
    )
    .unwrap();
    let index = MapIndex::new(&maps).unwrap();
    let mut budget = CaptureWorkBudget::default();
    let view = ProcessViewId(77);
    let mut words = vec![0x1500u64; 68];
    for invalid in [1u64, 2, 0] {
        words[5] = invalid;
        let table = decode_observed_words(
            (7, 231),
            &words,
            68,
            0x6000,
            &index,
            &mut budget,
            Some(view),
        )
        .unwrap()
        .unwrap();
        assert_eq!(table.unpinned.len(), usize::from(invalid != 0));
        assert_eq!(table.null_entries.len(), usize::from(invalid == 0));
        let identity =
            observed_interface_identity(&table, "null", &None, 0, &index, Some(view), &budget)
                .unwrap();
        let InterfaceTableKey::Runtime(key) = identity.table else {
            panic!("anonymous table");
        };
        assert!(budget.runtime_table_already_admitted(&key));
    }
    assert_eq!(budget.admitted_runtime_tables.len(), 3);
    assert_eq!(budget.runtime_table_contents.len(), 1);
    assert_eq!(budget.table_candidates_count(), 3);
}

#[test]
fn raw_extended_export_anchor_is_not_gated_by_header_metadata() {
    let maps = mislabelled_fixture_maps();
    let index = MapIndex::new(&maps).unwrap();
    let mut snapshot = vec![0u8; 105 * 8];
    snapshot[..8].copy_from_slice(&0xa5a5_0000_0000_e707u64.to_le_bytes());
    snapshot[104 * 8..105 * 8].copy_from_slice(&0x1500u64.to_le_bytes());
    let symbols = [(function_name(103).unwrap().to_string(), 0x500)];
    let exports = ObjectExports {
        object: ObjectKey {
            device: Device { major: 8, minor: 1 },
            inode: 7,
        },
        symbols: &symbols,
        getter_present: false,
        witness_fault: false,
    };
    let (tables, skipped) = detect_tables_with_clock(
        LinuxLayout::Lp64,
        &snapshot,
        0x7000,
        &index,
        &mut CaptureWorkBudget::default(),
        Some(&exports),
        &[],
        || Some(0),
    );
    assert!(skipped.is_empty());
    let table = tables
        .iter()
        .find(|table| table.address == 0x7000)
        .expect("the actual export position anchors the observed extension");
    assert_eq!(table.entries.len(), 1);
    assert_eq!(table.entries[0].name, function_name(103).unwrap());
    assert_eq!(table.decoded_slot_count(), 104);
    assert_eq!(table.null_entries.len(), 103);
}

/// Busy-host guard twin for the zero-run skip: a version table
/// and an export anchor after a long zero run (the BSS shape of
/// real provider data pages) still decode exactly, with no
/// skipped evidence lost or invented.
#[test]
fn tables_after_a_long_zero_run_still_decode() {
    let maps = mislabelled_fixture_maps();
    let index = MapIndex::new(&maps).unwrap();
    let symbols = [("C_Initialize".to_string(), 0x500)];
    let exports = ObjectExports {
        object: ObjectKey {
            device: Device { major: 8, minor: 1 },
            inode: 7,
        },
        symbols: &symbols,
        getter_present: false,
        witness_fault: false,
    };
    let gap_words = 20_000usize;
    let mut snapshot = vec![0u8; (gap_words + 105) * 8];
    let at = gap_words * 8;
    snapshot[at..at + 8].copy_from_slice(&0x2802u64.to_le_bytes());
    snapshot[at + 8..at + 16].copy_from_slice(&0x1500u64.to_le_bytes());
    let (tables, skipped) = detect_tables_with_clock(
        LinuxLayout::Lp64,
        &snapshot,
        0x7000,
        &index,
        &mut CaptureWorkBudget::default(),
        Some(&exports),
        &[],
        || Some(0),
    );
    assert!(skipped.is_empty(), "no evidence invented: {skipped:?}");
    let table = tables
        .iter()
        .find(|table| table.address == 0x7000 + at as u64)
        .expect("the table after the zero run still decodes");
    assert_eq!(table.entries.len(), 1);
    assert_eq!(table.entries[0].name, "C_Initialize");
    // The same run without anchor rescue: two valid but
    // unexported pointers (0x1508 sits in the fixture's r-xp
    // mapping but names no export) still decode at the exact
    // address. Only the header visit finds them, so a skip that
    // overshoots the header loses the table.
    let mut snapshot = vec![0u8; (gap_words + 105) * 8];
    let at = gap_words * 8;
    snapshot[at..at + 8].copy_from_slice(&0x2802u64.to_le_bytes());
    snapshot[at + 8..at + 16].copy_from_slice(&0x1508u64.to_le_bytes());
    snapshot[at + 16..at + 24].copy_from_slice(&0x1508u64.to_le_bytes());
    let (tables, skipped) = detect_tables_with_clock(
        LinuxLayout::Lp64,
        &snapshot,
        0x7000,
        &index,
        &mut CaptureWorkBudget::default(),
        Some(&exports),
        &[],
        || Some(0),
    );
    assert!(skipped.is_empty(), "no evidence invented: {skipped:?}");
    let table = tables
        .iter()
        .find(|table| table.address == 0x7000 + at as u64)
        .expect("the unanchored table after the zero run still decodes");
    assert_eq!(table.entries.len(), 2);
}

#[test]
fn same_base_extension_anchor_preserves_known_prefix_and_extra_targets() {
    let maps = mislabelled_fixture_maps();
    let index = MapIndex::new(&maps).unwrap();
    let symbols = [
        ("C_Initialize".to_string(), 0x500),
        (function_name(103).unwrap().to_string(), 0x700),
    ];
    let exports = ObjectExports {
        object: ObjectKey {
            device: Device { major: 8, minor: 1 },
            inode: 7,
        },
        symbols: &symbols,
        getter_present: false,
        witness_fault: false,
    };
    for word in [0x2802u64, 0x0003, 0x0103] {
        let mut snapshot = vec![0u8; 105 * 8];
        snapshot[..8].copy_from_slice(&word.to_le_bytes());
        snapshot[8..16].copy_from_slice(&0x1500u64.to_le_bytes());
        snapshot[93 * 8..94 * 8].copy_from_slice(&0x1600u64.to_le_bytes());
        snapshot[104 * 8..105 * 8].copy_from_slice(&0x1700u64.to_le_bytes());
        let (tables, skipped) = detect_tables_with_clock(
            LinuxLayout::Lp64,
            &snapshot,
            0x7000,
            &index,
            &mut CaptureWorkBudget::default(),
            Some(&exports),
            &[],
            || Some(0),
        );
        assert!(skipped.is_empty());
        let targets: BTreeSet<_> = tables
            .iter()
            .filter(|table| table.address == 0x7000)
            .flat_map(|table| table.entries.iter().map(|entry| entry.file_offset))
            .collect();
        assert_eq!(
            targets,
            [0x500, 0x600, 0x700].into_iter().collect(),
            "{word:#x}: a shorter strict shape must not erase independently anchored targets"
        );
        assert!(
            tables
                .iter()
                .enumerate()
                .any(|(at, table)| table.address == 0x7000
                    && table.decoded_slot_count() <= 92
                    && table_evidence_score(at, &tables, &[], &[], &[], &exports).exports),
            "the known prefix retains its exact own-export name evidence"
        );
        assert!(
            tables
                .iter()
                .enumerate()
                .any(|(at, table)| table.address == 0x7000
                    && table.decoded_slot_count() == 104
                    && !table_name_authorized(&table_evidence_score(
                        at,
                        &tables,
                        &[],
                        &[],
                        &[],
                        &exports
                    ))),
            "unproven extension callbacks remain unknown/count-only"
        );
    }
}

#[test]
fn runtime_fingerprint_is_not_reused_for_a_different_decoded_shape() {
    let maps = parse_maps(
        b"1000-3000 r-xp 00000000 08:01 7 /lib/provider.so\n6000-7000 rw-p 00000000 00:00 0\n",
    )
    .unwrap();
    let index = MapIndex::new(&maps).unwrap();
    let mut budget = CaptureWorkBudget::default();
    let view = ProcessViewId(78);
    let mut table = decode_observed_words(
        (2, 40),
        &[0x1500; 68],
        68,
        0x6000,
        &index,
        &mut budget,
        Some(view),
    )
    .unwrap()
    .unwrap();
    let before =
        observed_interface_identity(&table, "null", &None, 0, &index, Some(view), &budget).unwrap();
    table.entries[0].file_offset += 1;
    let after =
        observed_interface_identity(&table, "null", &None, 0, &index, Some(view), &budget).unwrap();
    assert_ne!(
        before, after,
        "a stale raw fingerprint cannot replace a changed current table shape"
    );
}

#[test]
fn retain_tables_ignores_unmapped_tail_words_beyond_the_decoded_prefix() {
    let maps = mislabelled_fixture_maps();
    let map_index = MapIndex::new(&maps).unwrap();
    let table = short_prefix_table();
    let mut snapshot = mislabelled_snapshot(0x0203, 68, 36);
    for slot in 68..104 {
        let at = 8 + slot * 8;
        snapshot[at..at + 8].copy_from_slice(&(0x100u64 + slot as u64).to_le_bytes());
    }
    let mut dependencies = ScanDependencies::default();
    dependencies.retain_tables(
        std::slice::from_ref(&table),
        &snapshot,
        0x7000,
        LinuxLayout::Lp64,
        &map_index,
        &mut CaptureWorkBudget::default(),
    );
    assert!(
        !dependencies.invalid_span,
        "unmapped tail words are outside the decoded span"
    );
    assert_eq!(
        dependencies.targets.keys().collect::<Vec<_>>(),
        [&0x1000],
        "only the executable mapping is a dependency target"
    );
}

#[test]
fn raw_export_anchor_does_not_name_an_unproven_private_callback() {
    let maps = mislabelled_fixture_maps();
    let index = MapIndex::new(&maps).unwrap();
    let symbols = [("C_Initialize".to_string(), 0x500)];
    let exports = ObjectExports {
        object: ObjectKey {
            device: Device { major: 8, minor: 1 },
            inode: 7,
        },
        symbols: &symbols,
        getter_present: false,
        witness_fault: false,
    };
    for word in [0x2802u64, 0x0003, 0x0103, 0x0203, 0xe707] {
        let mut snapshot = vec![0u8; 69 * 8];
        snapshot[..8].copy_from_slice(&(0xa5a5_0000_0000_0000u64 | word).to_le_bytes());
        snapshot[8..16].copy_from_slice(&0x1500u64.to_le_bytes());
        snapshot[16..24].copy_from_slice(&0x1600u64.to_le_bytes());
        let (tables, skipped) = detect_tables_with_clock(
            LinuxLayout::Lp64,
            &snapshot,
            0x7000,
            &index,
            &mut CaptureWorkBudget::default(),
            Some(&exports),
            &[],
            || Some(0),
        );
        assert!(skipped.is_empty());
        let table = tables
            .iter()
            .find(|table| table.address == 0x7000)
            .expect("valid targets remain observable");
        assert_eq!(table.entries.len(), 2);
        let score = table_evidence_score(0, std::slice::from_ref(table), &[], &[], &[], &exports);
        assert!(
            !score.exports,
            "{word:#x}: the private callback lacks ordinal/name proof"
        );
        assert!(
            !table_name_authorized(&score),
            "uncertain API names stay unknown/count-only"
        );
    }
}

#[test]
fn raw_metadata_preserves_a_real_elf_zero_fill_table_in_the_last_file_page() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("provider.so");
    assert!(
        std::process::Command::new("gcc")
            .args(["-shared", "-fPIC", "-o"])
            .arg(&path)
            .arg(concat!(
                env!("CARGO_MANIFEST_DIR"),
                "/crates/discover/tests/fixture/version_matrix.c"
            ))
            .status()
            .unwrap()
            .success()
    );
    let file = open_object(&path).unwrap();
    let elf = ElfSnapshot::read(&file).unwrap();
    let facts = elf.raw_scan_facts(&["C_GetFunctionList"]).unwrap();
    let table_va = elf
        .defined_symbol_virtual_address("t240", 69 * 8)
        .unwrap()
        .unwrap();
    let getter_va = elf
        .defined_symbol_virtual_address("C_GetFunctionList", 1)
        .unwrap()
        .unwrap();
    let bytes = std::fs::read(&path).unwrap();
    let u16_at = |at| u16::from_le_bytes(bytes[at..at + 2].try_into().unwrap());
    let u64_at = |at| u64::from_le_bytes(bytes[at..at + 8].try_into().unwrap());
    assert_eq!(&bytes[..5], b"\x7fELF\x02");
    let phoff = u64_at(32) as usize;
    let phsize = usize::from(u16_at(54));
    assert_eq!(phsize, 56);
    let metadata = file.metadata().unwrap();
    let device = Device {
        major: u64::from(libc::major(metadata.dev())),
        minor: u64::from(libc::minor(metadata.dev())),
    };
    let object = ObjectKey {
        device,
        inode: metadata.ino(),
    };
    let bias = 0x100_0000u64;
    let mut maps_text = String::new();
    let mut zero_fill_last_page = false;
    // Derive the mapping geometry from this ELF's actual PT_LOADs. A
    // file-named last page contains loader-zeroed bytes after p_filesz;
    // their VMA offset projection does not identify file content.
    for i in 0..usize::from(u16_at(56)) {
        let at = phoff + i * phsize;
        if u32::from_le_bytes(bytes[at..at + 4].try_into().unwrap()) != 1 {
            continue;
        }
        let flags = u32::from_le_bytes(bytes[at + 4..at + 8].try_into().unwrap());
        let offset = u64_at(at + 8);
        let va = u64_at(at + 16);
        let filesz = u64_at(at + 32);
        let memsz = u64_at(at + 40);
        let start = va & !4095;
        let end = (va + filesz + 4095) & !4095;
        if va + filesz <= table_va && table_va + 69 * 8 <= end {
            assert!(table_va + 69 * 8 <= va + memsz);
            zero_fill_last_page = true;
        }
        maps_text.push_str(&format!(
            "{:x}-{:x} r{}{}p {:08x} {:x}:{:x} {} {}\n",
            bias + start,
            bias + end,
            if flags & 2 != 0 { 'w' } else { '-' },
            if flags & 1 != 0 { 'x' } else { '-' },
            offset & !4095,
            device.major,
            device.minor,
            object.inode,
            path.display(),
        ));
    }
    assert!(
        zero_fill_last_page,
        "fixture must exercise the real BSS tail"
    );
    let maps = parse_maps(maps_text.as_bytes()).unwrap();
    let index = MapIndex::new(&maps).unwrap();
    let mut snapshot = vec![0u8; 69 * 8];
    snapshot[4 * 8..5 * 8].copy_from_slice(&(bias + getter_va).to_le_bytes());
    let exports = ObjectExports {
        object,
        symbols: &facts.exports,
        getter_present: facts.getter_present,
        witness_fault: facts.witness_fault,
    };
    for (header, walk) in [(0x2802u64, "full"), (0xa5a5_0000_0000_e707, "known_prefix")] {
        snapshot[..8].copy_from_slice(&header.to_le_bytes());
        let (tables, skipped) = detect_tables_with_clock(
            LinuxLayout::Lp64,
            &snapshot,
            bias + table_va,
            &index,
            &mut CaptureWorkBudget::default(),
            Some(&exports),
            &facts.excluded_anchor_ranges,
            || Some(0),
        );
        assert!(skipped.is_empty(), "{skipped:?}");
        assert_eq!(tables.len(), 1, "zero-fill table is useful: {tables:?}");
        assert_eq!(tables[0].walk, walk);
        assert_eq!(tables[0].entries.len(), 1);
        assert_eq!(tables[0].entries[0].name, "C_GetFunctionList");
        assert_eq!(tables[0].null_entries.len(), 67);
    }
}

#[test]
fn strict_raw_metadata_header_does_not_admit_gnu_property_padding_and_arrays() {
    let maps = mislabelled_fixture_maps();
    let index = MapIndex::new(&maps).unwrap();
    let symbols = [("C_GetFunctionList".to_string(), 0x900)];
    let exports = ObjectExports {
        object: ObjectKey {
            device: Device { major: 8, minor: 1 },
            inode: 7,
        },
        symbols: &symbols,
        getter_present: false,
        witness_fault: false,
    };
    // Actual ABI26 LP64 rv64 shape: GNU property value 3 looks like
    // version 3.0, 66 padding words are NULL, and .init_array/.fini_array
    // pointers look like ordinals 66/67. The dynamic tail is not a table.
    // The installed b58 failure admitted its two unknown targets and
    // counted an extra destructor call. None has an own-export anchor.
    let mut snapshot = vec![0u8; 93 * 8];
    snapshot[..8].copy_from_slice(&3u64.to_le_bytes());
    snapshot[(67 * 8)..(68 * 8)].copy_from_slice(&0x1500u64.to_le_bytes());
    snapshot[(68 * 8)..(69 * 8)].copy_from_slice(&0x1600u64.to_le_bytes());
    snapshot[(69 * 8)..(70 * 8)].copy_from_slice(&0xcu64.to_le_bytes());
    let ranges = [(0x2000, 0x2008), (0x2218, 0x2228)];
    let mut budget = CaptureWorkBudget::default();
    let (tables, skipped) = detect_tables_with_clock(
        LinuxLayout::Lp64,
        &snapshot,
        0x7000,
        &index,
        &mut budget,
        Some(&exports),
        &ranges,
        || Some(0),
    );
    assert!(skipped.is_empty(), "metadata is not a provider refusal");
    assert!(
        tables.is_empty(),
        "ELF metadata cannot anchor a strict raw table: {tables:?}"
    );
    assert_eq!(
        budget.table_candidates, 0,
        "reject before admitting decoded table capacity"
    );

    // The same sparse/private layout in ordinary data remains useful:
    // neither NULL count, version label nor target names are filters.
    for word in [0x2802u64, 0x0003, 0x0203] {
        snapshot[..8].copy_from_slice(&word.to_le_bytes());
        let (tables, skipped) = detect_tables_with_clock(
            LinuxLayout::Lp64,
            &snapshot,
            0x7000,
            &index,
            &mut CaptureWorkBudget::default(),
            Some(&exports),
            &[],
            || Some(0),
        );
        assert!(skipped.is_empty());
        let table = tables.iter().find(|table| table.address == 0x7000).unwrap();
        assert_eq!(table.entries.len(), 2);
        assert_eq!(table.null_entries.len(), 66);
        assert_eq!(table.decoded_slot_count(), 68);
        assert_eq!(
            table.walk,
            if word == 0x2802 {
                "full"
            } else {
                "known_prefix"
            }
        );
    }
    // Explicitly acquired words retain their bounded observation even
    // when the returned address happens to lie in ELF metadata. All-NULL
    // acquisition is different from an unanchored all-zero memory scan.
    for words in [vec![0; 68], vec![0x1500; 68]] {
        let table = decode_observed_words(
            (3, 2),
            &words,
            68,
            0x7000,
            &index,
            &mut CaptureWorkBudget::default(),
            None,
        )
        .unwrap()
        .unwrap();
        assert_eq!(table.decoded_slot_count(), 68);
        assert_eq!(table.walk, "full");
        assert_eq!(table.null_entries.len(), if words[0] == 0 { 68 } else { 0 });
    }
}

#[test]
fn strict_raw_metadata_header_requires_exact_elf_owner_provenance() {
    let maps = mislabelled_fixture_maps();
    let index = MapIndex::new(&maps).unwrap();
    let mut snapshot = vec![0u8; 69 * 8];
    snapshot[..8].copy_from_slice(&0x2802u64.to_le_bytes());
    snapshot[8..16].copy_from_slice(&0x1500u64.to_le_bytes());
    for (inode, ranges, retained) in [
        (7, vec![(0x2000, 0x2008)], false),
        (8, vec![(0x2000, 0x2008)], true),
        (7, vec![(0x1ff8, 0x2000)], true),
        (7, vec![(0x2008, 0x2010)], true),
        (7, vec![(0x1fff, 0x2001)], false),
    ] {
        let exports = ObjectExports {
            object: ObjectKey {
                device: Device { major: 8, minor: 1 },
                inode,
            },
            symbols: &[],
            getter_present: false,
            witness_fault: false,
        };
        let (tables, skipped) = detect_tables_with_clock(
            LinuxLayout::Lp64,
            &snapshot,
            0x7000,
            &index,
            &mut CaptureWorkBudget::default(),
            Some(&exports),
            &ranges,
            || Some(0),
        );
        assert!(skipped.is_empty());
        assert_eq!(
            tables.iter().any(|table| table.address == 0x7000),
            retained,
            "inode={inode}, ranges={ranges:?}"
        );
    }
}

#[test]
fn raw_metadata_exclusion_uses_the_anchor_word_not_header_or_target() {
    let maps = mislabelled_fixture_maps();
    let index = MapIndex::new(&maps).unwrap();
    let symbols = [("C_Initialize".to_string(), 0x500)];
    let exports = ObjectExports {
        object: ObjectKey {
            device: Device { major: 8, minor: 1 },
            inode: 7,
        },
        symbols: &symbols,
        getter_present: false,
        witness_fault: false,
    };
    let mut snapshot = vec![0u8; 69 * 8];
    snapshot[..8].copy_from_slice(&0xa5a5_0000_0000_e707u64.to_le_bytes());
    snapshot[8..16].copy_from_slice(&0x1500u64.to_le_bytes());
    snapshot[16..24].copy_from_slice(&0x1600u64.to_le_bytes());
    // The actual anchor is file word [0x2008,0x2010). Header-only
    // overlap and adjacent metadata cannot discard a normal data array.
    for (ranges, retained) in [
        (vec![], true),
        (vec![(0x2000, 0x2008)], true),
        (vec![(0x2010, 0x2020)], true),
        (vec![(0x2008, 0x2010)], false),
        (vec![(0x2007, 0x2009)], false),
        (vec![(0x200f, 0x2011)], false),
    ] {
        let (tables, skipped) = detect_tables_with_clock(
            LinuxLayout::Lp64,
            &snapshot,
            0x7000,
            &index,
            &mut CaptureWorkBudget::default(),
            Some(&exports),
            &ranges,
            || Some(0),
        );
        assert!(skipped.is_empty());
        assert_eq!(
            tables.iter().any(|table| table.address == 0x7000),
            retained,
            "{ranges:?}"
        );
        // The same readable acquired words remain useful even if an
        // explicit caller actually returned an address in metadata.
        let table = decode_observed_words(
            (7, 231),
            &[0x1500, 0x1600],
            68,
            0x7000,
            &index,
            &mut CaptureWorkBudget::default(),
            None,
        )
        .unwrap()
        .unwrap();
        assert_eq!(table.entries.len(), 2);
    }
    assert!(raw_anchor_overlaps_metadata(&[(0x100, 0x108)], 0x104, 4));
    assert!(!raw_anchor_overlaps_metadata(&[(0x100, 0x108)], 0x108, 4));
    assert!(raw_anchor_overlaps_metadata(&[], u64::MAX, 8));
}

#[test]
fn aliased_export_tail_charges_one_table_not_one_per_alias() {
    // Mirror of the capacity fixture layout: a 2.40 table whose words
    // past the distinct bodies alias the exported getter. Every alias
    // occurrence is an anchor candidate, but candidates the overlap
    // pass would discard must not charge the table budget: charging one
    // candidate per alias burns ~36 candidates per provider and
    // exhausts the 512-candidate ceiling at 14 providers (952
    // endpoints), starving system scale. Four aliases keep every
    // candidate inside the real table, so exactly one table decodes.
    let maps = mislabelled_fixture_maps();
    let index = MapIndex::new(&maps).unwrap();
    let symbols = [("C_GetFunctionList".to_string(), 0x500)];
    let exports = ObjectExports {
        object: ObjectKey {
            device: Device { major: 8, minor: 1 },
            inode: 7,
        },
        symbols: &symbols,
        getter_present: false,
        witness_fault: false,
    };
    // Anchor address: the r-x mapping runs 0x1000-0x3000 at file
    // offset 0, so file offset 0x500 lands at 0x1500.
    let getter = 0x1500u64;
    let mut snapshot = 0x2802u64.to_le_bytes().to_vec();
    for slot in 0..68u64 {
        let word = if slot == 3 { getter } else { 0x1600 + slot * 8 };
        snapshot.extend_from_slice(&word.to_le_bytes());
    }
    for _ in 0..4 {
        snapshot.extend_from_slice(&getter.to_le_bytes());
    }
    let mut budget = CaptureWorkBudget::default();
    let (tables, skipped) = detect_tables_with_clock(
        LinuxLayout::Lp64,
        &snapshot,
        0x7000,
        &index,
        &mut budget,
        Some(&exports),
        &[],
        || Some(0),
    );
    assert!(skipped.is_empty(), "{skipped:?}");
    assert_eq!(tables.len(), 1, "one real table, no anchor phantoms");
    assert_eq!(tables[0].address, 0x7000);
    assert_eq!(tables[0].version, (2, 40));
    assert_eq!(tables[0].entries.len(), 68);
    assert_eq!(
        budget.table_candidates_count(),
        1,
        "aliases must not charge the table budget"
    );
    assert_eq!(budget.decoded_table_entries_count(), 68);
}

#[test]
fn long_aliased_tail_charges_two_tables_for_thirty_six_aliases() {
    // The full capacity tail: 36 alias occurrences. The first candidate
    // past the real table's end touches but does not overlap it, so the
    // overlap pass keeps it (a second charged table); every later alias
    // overlaps that kept decode and must not charge. Burn per provider
    // drops from ~36 candidates to 2, fitting 121 providers (8192
    // endpoints) in the per-pass budget. The kept adjacent decode is
    // downstream-harmless: its targets repeat the real table's.
    let maps = mislabelled_fixture_maps();
    let index = MapIndex::new(&maps).unwrap();
    let symbols = [("C_GetFunctionList".to_string(), 0x500)];
    let exports = ObjectExports {
        object: ObjectKey {
            device: Device { major: 8, minor: 1 },
            inode: 7,
        },
        symbols: &symbols,
        getter_present: false,
        witness_fault: false,
    };
    let getter = 0x1500u64;
    let mut snapshot = 0x2802u64.to_le_bytes().to_vec();
    for slot in 0..68u64 {
        let word = if slot == 3 { getter } else { 0x1600 + slot * 8 };
        snapshot.extend_from_slice(&word.to_le_bytes());
    }
    for _ in 0..36 {
        snapshot.extend_from_slice(&getter.to_le_bytes());
    }
    // Pad past the alias run so every candidate decodes a full width.
    for _ in 0..68 {
        snapshot.extend_from_slice(&0u64.to_le_bytes());
    }
    let mut budget = CaptureWorkBudget::default();
    let (tables, skipped) = detect_tables_with_clock(
        LinuxLayout::Lp64,
        &snapshot,
        0x7000,
        &index,
        &mut budget,
        Some(&exports),
        &[],
        || Some(0),
    );
    assert!(skipped.is_empty(), "{skipped:?}");
    assert_eq!(tables.len(), 2, "real table plus one adjacent decode");
    assert_eq!(tables[0].address, 0x7000);
    assert_eq!(tables[0].entries.len(), 68);
    assert_eq!(
        budget.table_candidates_count(),
        2,
        "one kept adjacent decode, no cascade"
    );
}

#[test]
fn anchor_skip_equal_length_tie_goes_to_the_earlier_start() {
    // D1: unvalidated dominator with equal length but later start,
    // scanned first. The overlap pass (validated desc, length desc,
    // start asc) keeps the earlier start; the skip must mirror it,
    // so the later-scanned earlier candidate is not dominated.
    assert!(
        !super::anchor_kept_dominates(100, 64, false, 90, 64),
        "later start must not dominate an overlapping earlier start of equal length"
    );
    assert!(
        super::anchor_kept_dominates(90, 64, false, 100, 64),
        "earlier start dominates a later start of equal length"
    );
    assert!(
        super::anchor_kept_dominates(100, 72, false, 90, 64),
        "longer decode still dominates a shorter overlap"
    );
    assert!(
        !super::anchor_kept_dominates(90, 64, false, 100, 72),
        "shorter decode never dominates a longer overlap"
    );
}

#[test]
fn private_capacity_tail_exposes_shared_reserve_without_api_name_proof() {
    use crate::discovery::identity::{PinnedObjectId, PinnedObjects, ReconciledModule};
    use crate::plan::{
        AdmissionPolicy, AdmissionScope, build_from_sources_for_policy_scoped,
        classify_scanned_object,
    };

    let maps = mislabelled_fixture_maps();
    let index = MapIndex::new(&maps).unwrap();
    // Exactly the CAPACITY_UNIQUE=32 layout:31 private bodies plus
    // GFL at ordinal3, with remaining observed words aliasing GFL.
    let mut words = vec![0x1500u64; 68];
    for ordinal in 0..31 {
        words[if ordinal < 3 { ordinal } else { ordinal + 1 }] = 0x1600 + ordinal as u64 * 8;
    }
    let mut snapshot = 0x2802u64.to_le_bytes().to_vec();
    for word in words {
        snapshot.extend_from_slice(&word.to_le_bytes());
    }
    let table = decode_exact_table(
        &snapshot,
        0x7000,
        LinuxLayout::Lp64,
        &index,
        &mut CaptureWorkBudget::default(),
        None,
    )
    .unwrap()
    .unwrap();
    assert_eq!(table.entries.len(), 68);
    assert_eq!(
        table
            .entries
            .iter()
            .map(|entry| entry.file_offset)
            .collect::<BTreeSet<_>>()
            .len(),
        32
    );
    let key = table.entries[0].object;
    let make = |object: u32, mut tables: Vec<ScannedTable>, exports: Vec<(String, u64)>| {
        let path = format!("/owned/{object}.so");
        let key = ObjectKey {
            inode: u64::from(object),
            ..key
        };
        for table in &mut tables {
            for entry in &mut table.entries {
                entry.object = key;
                entry.object_path = path.clone();
            }
        }
        ReconciledModule {
            entry_objects: tables
                .iter()
                .map(|table| vec![PinnedObjectId(object); table.entries.len()])
                .collect(),
            forward_verified: tables
                .iter()
                .map(|table| vec![false; table.entries.len()])
                .collect(),
            object: PinnedObjectId(object),
            exports: exports.into(),
            getter_present: false,
            witness_fault: false,
            scanned: ScannedModule {
                rx_segment_proof: RxSegmentProof::CodeOnly,
                table_decode_attempted: false,
                key_is_identity: false,
                module_hint: None,
                mapped_identity: None,
                view: ProcessViewId(object),
                mount_namespace: MountNamespaceId {
                    device: 0,
                    inode: 1,
                },
                key,
                double_loaded: false,
                same_file_loads: 1,
                pre_copy_up: None,
                path,
                tables_scan_finished: false,
                tables_decode_stopped: false,
                decoder_abi: Some(ElfAbi::Lp64),
                exports: Vec::new(),
                tables,
                interfaces: Vec::new(),
            },
        }
    };
    let mut tail = make(
        2,
        vec![table.clone()],
        vec![("C_GetFunctionList".into(), 0x500)],
    );
    assert_eq!(
        classify_scanned_object(std::slice::from_ref(&tail)).0,
        "heuristic"
    );
    let score = table_evidence_score(
        0,
        &tail.scanned.tables,
        &[],
        &[],
        &[],
        &ObjectExports {
            object: tail.scanned.key,
            symbols: &tail.exports,
            getter_present: tail.getter_present,
            witness_fault: tail.witness_fault,
        },
    );
    assert!(!table_name_authorized(&score));
    let background = make(
        1,
        (0..120)
            .map(|row| {
                let mut known = table.clone();
                known.live_return = true;
                known.file_offset = Some(0x4000 + row * 1024);
                for (ordinal, entry) in known.entries.iter_mut().enumerate() {
                    entry.file_offset = row * 1024 + ordinal as u64 * 8;
                }
                known
            })
            .collect(),
        Vec::new(),
    );
    let plan = |tail: &ReconciledModule| {
        build_from_sources_for_policy_scoped(
            &[background.clone(), tail.clone()],
            &[],
            &PinnedObjects::empty(),
            AdmissionPolicy::inventory(crate::capacity::InventoryBudget::new(8192, 65536).unwrap()),
            AdmissionScope::Shared,
        )
    };
    let refused = plan(&tail);
    assert_eq!(refused.slots.len(), 8160);
    assert!(
        refused
            .modules_skipped
            .iter()
            .any(|skip| skip.subject == "/owned/2.so" && skip.reason.contains("2048 are reserved")),
        "{:?}",
        refused.modules_skipped
    );
    tail.scanned.tables[0].live_return = true;
    assert_eq!(
        classify_scanned_object(std::slice::from_ref(&tail)).0,
        "corroborated"
    );
    assert_eq!(
        plan(&tail).slots.len(),
        8192,
        "actual publication takes the reserve"
    );
}

#[test]
fn raw_anchor_preparation_honors_the_small_remaining_work_budget() {
    let maps = mislabelled_fixture_maps();
    let index = MapIndex::new(&maps).unwrap();
    let symbols: Vec<_> = (0..256)
        .map(|_| ("C_Initialize".to_string(), 0x500))
        .collect();
    let exports = ObjectExports {
        object: ObjectKey {
            device: Device { major: 8, minor: 1 },
            inode: 7,
        },
        symbols: &symbols,
        getter_present: false,
        witness_fault: false,
    };
    let mut budget = CaptureWorkBudget::default();
    assert!(budget.charge(DEFAULT_WORK_CEILING - 8));
    let (tables, skipped) = detect_tables_with_clock(
        LinuxLayout::Lp64,
        &[],
        0x7000,
        &index,
        &mut budget,
        Some(&exports),
        &[],
        || Some(0),
    );
    assert!(tables.is_empty());
    assert!(
        !skipped.is_empty(),
        "anchor preparation must stop, even with an empty snapshot"
    );
    assert!(budget.work_units_count() <= DEFAULT_WORK_CEILING);
}

#[test]
fn retain_tables_ignores_mapped_data_tail_words_beyond_the_decoded_prefix() {
    let maps = mislabelled_fixture_maps();
    let map_index = MapIndex::new(&maps).unwrap();
    let table = short_prefix_table();
    // Mapped-data tail words (the Fedora typeinfo shape): still no
    // data dependency, still a valid span.
    let snapshot = mislabelled_snapshot(0x0203, 68, 36);
    let mut dependencies = ScanDependencies::default();
    dependencies.retain_tables(
        std::slice::from_ref(&table),
        &snapshot,
        0x7000,
        LinuxLayout::Lp64,
        &map_index,
        &mut CaptureWorkBudget::default(),
    );
    assert!(!dependencies.invalid_span);
    assert_eq!(
        dependencies.targets.keys().collect::<Vec<_>>(),
        [&0x1000],
        "data tail words are never dependency targets"
    );
}

#[test]
fn exact_table_addresses_n_bounds_reads_to_the_decoded_prefix() {
    let bounded = mislabelled_snapshot(0x0203, 68, 36);
    let prefix =
        exact_table_addresses_n(&bounded, LinuxLayout::Lp64, 68).expect("the decoded prefix reads");
    assert_eq!(prefix.len(), 68);
    assert!(prefix.iter().all(|address| *address == 0x1500));
    let whole = exact_table_addresses_n(&bounded, LinuxLayout::Lp64, 104)
        .expect("the declared layout still reads whole");
    assert_eq!(whole.len(), 104);
    assert_ne!(prefix, whole, "the bound must exclude the tail words");
    assert_eq!(
        whole,
        exact_table_addresses(&bounded, LinuxLayout::Lp64).expect("the unbounded form reads"),
        "the unbounded form keeps reading the declared layout"
    );
    assert_eq!(
        exact_table_addresses_n(&bounded, LinuxLayout::Lp64, 105),
        None,
        "a count wider than the walked layout refuses"
    );
    assert_eq!(
        exact_table_addresses_n(&[0u8; 8], LinuxLayout::Lp64, 68),
        None,
        "a header no layout walks refuses"
    );
}

#[test]
fn decoded_slot_count_sums_entries_nulls_and_unpinned() {
    let mut table = short_prefix_table();
    assert_eq!(table.decoded_slot_count(), 68);
    table.null_entries.push("C_GetFunctionList");
    table.unpinned.push(Skipped {
        subject: "C_GetSlotList".to_string(),
        reason: "entry was not attached".to_string(),
    });
    assert_eq!(
        table.decoded_slot_count(),
        70,
        "holes and moved-aside records stay counted as decoded"
    );
}

/// A stable mapping yields an identical admitted set every pass: a
/// BSS word in the tail span flipping to a version-like value between
/// deep-scan passes (no mapping change) must not admit a second
/// single-entry table. Such churn was once suspected of the Fedora
/// call retirements, but those gaps reproduce with a static scan, so
/// this is sweep-stability hardening, not their cause. This twin pins
/// that stability over the real tail shape (executable-led
/// personality slot, data typeinfo slot, BSS tail).
#[test]
fn mislabelled_68_slot_prefix_stays_stable_when_tail_words_change_between_passes() {
    let maps = mislabelled_fixture_maps();
    let map_index = MapIndex::new(&maps).unwrap();
    // One mapping-sized snapshot: real table at offset 0 (68 distinct
    // executable slots, Fedora tail with personality + typeinfo), then
    // BSS zeros. Pass B flips one BSS word (slot 99's position) to a
    // version word with a single distinct executable entry behind it.
    fn sweep_snapshot(with_false_version: bool) -> Vec<u8> {
        let mut snapshot = vec![0u8; 2048];
        snapshot[..8].copy_from_slice(&0x0203u64.to_le_bytes());
        for ordinal in 0..68 {
            let address = 0x1500u64 + ordinal as u64 * 0x10;
            let at = 8 + ordinal * 8;
            snapshot[at..at + 8].copy_from_slice(&address.to_le_bytes());
        }
        // Fedora tail: slot 68 executable (personality), slot 69 data
        // (typeinfo), slots 70..98 file constants (data), slots 99..103
        // BSS (zeros here, the file-tail span).
        let tail = [(68usize, 0x1500u64), (69, 0x4500u64)];
        for (slot, word) in tail {
            let at = 8 + slot * 8;
            snapshot[at..at + 8].copy_from_slice(&word.to_le_bytes());
        }
        for slot in 70..99 {
            let at = 8 + slot * 8;
            snapshot[at..at + 8].copy_from_slice(&0x4500u64.to_le_bytes());
        }
        if with_false_version {
            // BSS counter reaching 515 between passes: a version word
            // at slot 99's position with one new executable entry
            // (offset 0xa00, outside the real 68 distinct offsets
            // 0x500..0x930) behind 67 NULL holes, then data tail.
            let base = 8 + 99 * 8;
            snapshot[base..base + 8].copy_from_slice(&0x0203u64.to_le_bytes());
            snapshot[base + 8..base + 16].copy_from_slice(&0x1a00u64.to_le_bytes());
            for ordinal in 68..104 {
                let at = base + 8 + ordinal * 8;
                snapshot[at..at + 8].copy_from_slice(&0x4500u64.to_le_bytes());
            }
        }
        snapshot
    }
    let first = sweep_snapshot(false);
    let second = sweep_snapshot(true);
    let (tables_a, skipped_a) = detect_tables(
        &first,
        0x7000,
        &map_index,
        &mut CaptureWorkBudget::default(),
    );
    let (tables_b, skipped_b) = detect_tables(
        &second,
        0x7000,
        &map_index,
        &mut CaptureWorkBudget::default(),
    );
    assert!(skipped_a.is_empty(), "{skipped_a:?}");
    assert!(skipped_b.is_empty(), "{skipped_b:?}");
    assert_eq!(
        tables_a.len(),
        1,
        "the first pass finds the real 68-slot table"
    );
    assert_eq!(tables_a[0].entries.len(), 68);
    // The BSS false version must not admit a second table: same count,
    // same entries, same key on both passes with no mapping change.
    assert_eq!(
        tables_b.len(),
        tables_a.len(),
        "a BSS version-like word must not grow the admitted set"
    );
    assert_eq!(
        tables_b, tables_a,
        "the admitted set must be identical when only BSS tail words change"
    );
}

/// The scan-1 controller copy of Fedora 44's stock SoftHSM, read
/// read-only and never executed: it must carry the mislabelled {3,2}
/// 68-slot table this fix accepts. Skips cleanly where the copy is
/// absent; the synthetic tests above stay the positive. File bytes
/// hold unrelocated addends rather than runtime pointers, so the slot
/// contents are pinned through the file's own `R_X86_64_64`
/// relocations (which name each slot's target in 2.x order), while
/// decoding is covered synthetically.
#[test]
fn fedora_softhsm_copy_carries_a_mislabelled_68_slot_table() {
    use p11scope_manifest::identity::{inspect_file_with_reader_exporting, open_object};
    use std::os::unix::fs::FileExt as _;
    const LANE_COPY: &str = "/var/tmp/p11scope-ws-tmp/scan-1/libsofthsm2-fc44.so";
    const CONTROLLER_COPY: &str = "/var/tmp/p11scope-ws-tmp/fedora-inputs/libsofthsm2-fc44.so";
    const FEDORA_STOCK: &str = "/usr/lib64/pkcs11/libsofthsm2.so";
    // The table's virtual address in Fedora's build (the start of
    // `.data`). Translated to a file offset through the program
    // headers below; never used as a file offset directly.
    const TABLE_VADDR: u64 = 0xe7000;
    // The 2.x `CK_FUNCTION_LIST` width (`LEGACY_PREFIX_SLOTS`): the
    // number of slot relocations the Fedora table must carry.
    const TABLE_SLOTS: usize = 68;
    const EXPECTED_VERSION: u64 = 0x0203;
    const PT_LOAD: u32 = 1;
    const SHT_RELA: u32 = 4;
    const R_X86_64_64: u32 = 1;

    fn le16(bytes: &[u8], at: usize, what: &str) -> u16 {
        u16::from_le_bytes(
            bytes
                .get(at..at + 2)
                .unwrap_or_else(|| panic!("{what} at {at:#x} runs past the file"))
                .try_into()
                .expect("two bytes"),
        )
    }

    fn le32(bytes: &[u8], at: usize, what: &str) -> u32 {
        u32::from_le_bytes(
            bytes
                .get(at..at + 4)
                .unwrap_or_else(|| panic!("{what} at {at:#x} runs past the file"))
                .try_into()
                .expect("four bytes"),
        )
    }

    fn le64(bytes: &[u8], at: usize, what: &str) -> u64 {
        u64::from_le_bytes(
            bytes
                .get(at..at + 8)
                .unwrap_or_else(|| panic!("{what} at {at:#x} runs past the file"))
                .try_into()
                .expect("eight bytes"),
        )
    }

    // Translate a virtual address to a file offset through the
    // `PT_LOAD` program headers. The whole `len` bytes must be
    // file-backed (`p_filesz`, not `p_memsz`).
    fn file_offset_of(bytes: &[u8], vaddr: u64, len: u64) -> usize {
        // ELF64 header: e_phoff@0x20, e_phentsize@0x36, e_phnum@0x38.
        let phoff = le64(bytes, 0x20, "program header offset") as usize;
        let phentsize = le16(bytes, 0x36, "program header size") as usize;
        let phnum = le16(bytes, 0x38, "program header count") as usize;
        assert_eq!(phentsize, 56, "ELF64 program headers are 56 bytes");
        // p_type@0, p_offset@8, p_vaddr@16, p_filesz@32.
        for index in 0..phnum {
            let header = phoff + index * phentsize;
            if le32(bytes, header, "program header type") != PT_LOAD {
                continue;
            }
            let offset = le64(bytes, header + 8, "segment file offset");
            let start = le64(bytes, header + 16, "segment virtual address");
            let filesz = le64(bytes, header + 32, "segment file size");
            let end = start.checked_add(filesz).expect("segment range");
            let want_end = vaddr.checked_add(len).expect("table range");
            if start <= vaddr && want_end <= end {
                return (vaddr - start + offset) as usize;
            }
        }
        panic!("{vaddr:#x} (+{len:#x}) is not file-backed by any LOAD segment");
    }

    // Every RELA entry in the file as (address, type, symbol name),
    // resolving symbols through each RELA section's linked symbol
    // and string tables.
    fn rela_entries(bytes: &[u8]) -> Vec<(u64, u32, String)> {
        // ELF64 header: e_shoff@0x28, e_shentsize@0x3a, e_shnum@0x3c.
        let shoff = le64(bytes, 0x28, "section header offset") as usize;
        let shentsize = le16(bytes, 0x3a, "section header size") as usize;
        let shnum = le16(bytes, 0x3c, "section header count") as usize;
        assert_eq!(shentsize, 64, "ELF64 section headers are 64 bytes");
        // sh_type@4, sh_offset@24, sh_size@32, sh_link@40, sh_entsize@56.
        let mut out = Vec::new();
        for index in 0..shnum {
            let header = shoff + index * shentsize;
            if le32(bytes, header + 4, "section type") != SHT_RELA {
                continue;
            }
            let rela_off = le64(bytes, header + 24, "RELA section offset") as usize;
            let rela_size = le64(bytes, header + 32, "RELA section size") as usize;
            let link = le32(bytes, header + 40, "RELA symbol table link") as usize;
            let entsize = le64(bytes, header + 56, "RELA entry size") as usize;
            assert_eq!(entsize, 24, "ELF64 RELA entries are 24 bytes");
            assert_eq!(rela_size % 24, 0, "RELA size is a multiple of 24");
            assert!(link < shnum, "RELA links to section {link} of {shnum}");
            let symtab = shoff + link * shentsize;
            let sym_off = le64(bytes, symtab + 24, "symbol table offset") as usize;
            let sym_size = le64(bytes, symtab + 32, "symbol table size") as usize;
            let sym_entsize = le64(bytes, symtab + 56, "symbol entry size") as usize;
            assert_eq!(sym_entsize, 24, "ELF64 symbol entries are 24 bytes");
            let strlink = le32(bytes, symtab + 40, "string table link") as usize;
            assert!(
                strlink < shnum,
                "symtab links to section {strlink} of {shnum}"
            );
            let strtab = shoff + strlink * shentsize;
            let str_off = le64(bytes, strtab + 24, "string table offset") as usize;
            let str_size = le64(bytes, strtab + 32, "string table size") as usize;
            assert!(
                str_off
                    .checked_add(str_size)
                    .is_some_and(|end| end <= bytes.len()),
                "the string table fits the file"
            );
            for entry in 0..rela_size / 24 {
                let at = rela_off + entry * 24;
                let r_offset = le64(bytes, at, "relocation offset");
                let r_info = le64(bytes, at + 8, "relocation info");
                let sym = (r_info >> 32) as usize;
                let typ = (r_info & 0xffff_ffff) as u32;
                assert!(
                    sym < sym_size / 24,
                    "relocation symbol {sym} fits its table"
                );
                // st_name@0.
                let name_off = le32(bytes, sym_off + sym * 24, "symbol name offset") as usize;
                assert!(name_off < str_size, "symbol name offset fits its table");
                let tail = bytes
                    .get(str_off + name_off..)
                    .unwrap_or_else(|| panic!("symbol name at {name_off:#x} runs past the file"));
                let end = tail
                    .iter()
                    .position(|byte| *byte == 0)
                    .unwrap_or_else(|| panic!("symbol name at {name_off:#x} is unterminated"));
                let name = std::str::from_utf8(&tail[..end])
                    .unwrap_or_else(|_| panic!("symbol name at {name_off:#x} is UTF-8"))
                    .to_string();
                out.push((r_offset, typ, name));
            }
        }
        out
    }

    let path = match std::env::var("P11SCOPE_SCAN1_SOFTHSM") {
        Ok(path) if !path.is_empty() => {
            let path = PathBuf::from(path);
            assert!(
                path.is_file(),
                "P11SCOPE_SCAN1_SOFTHSM requires {} to exist",
                path.display()
            );
            path
        }
        _ => {
            let found = [LANE_COPY, CONTROLLER_COPY, FEDORA_STOCK]
                .into_iter()
                .map(PathBuf::from)
                .find(|path| path.is_file());
            let Some(path) = found else {
                eprintln!(
                    "SKIP fedora_softhsm_copy_carries_a_mislabelled_68_slot_table: \
                         reason=fedora-softhsm-copy-absent \
                         (set P11SCOPE_SCAN1_SOFTHSM to require it)"
                );
                return;
            };
            path
        }
    };
    let bytes =
        std::fs::read(&path).unwrap_or_else(|error| panic!("read {}: {error}", path.display()));
    assert_eq!(
        &bytes[..4],
        b"\x7fELF",
        "{} is an ELF object",
        path.display()
    );
    assert_eq!(bytes[4], 2, "{} is 64-bit", path.display());
    assert_eq!(bytes[5], 1, "{} is little-endian", path.display());
    assert_eq!(
        le16(&bytes, 18, "machine"),
        62,
        "{} is x86-64",
        path.display()
    );
    let table_len = 8 + TABLE_SLOTS * 8;
    let table_off = file_offset_of(&bytes, TABLE_VADDR, table_len as u64);
    assert!(
        table_off
            .checked_add(table_len)
            .is_some_and(|end| end <= bytes.len()),
        "{} is {} bytes; the Fedora table needs {table_len} bytes at file offset {table_off:#x}",
        path.display(),
        bytes.len()
    );
    let word = u64::from_le_bytes(
        bytes[table_off..table_off + 8]
            .try_into()
            .expect("eight version bytes"),
    );
    assert_eq!(
        word, EXPECTED_VERSION,
        "the Fedora table declares version 3.2"
    );
    let first_slot = TABLE_VADDR + 8;
    let past_slots = first_slot + (TABLE_SLOTS as u64) * 8;
    let mut slots: Vec<(u64, u32, String)> = rela_entries(&bytes)
        .into_iter()
        .filter(|(offset, _, _)| *offset >= first_slot && *offset < past_slots)
        .collect();
    slots.sort_by_key(|(offset, _, _)| *offset);
    assert_eq!(
        slots.len(),
        TABLE_SLOTS,
        "{} carries exactly {TABLE_SLOTS} slot relocations from {first_slot:#x}",
        path.display()
    );
    for (ordinal, (offset, typ, name)) in slots.iter().enumerate() {
        let want = first_slot + (ordinal as u64) * 8;
        assert_eq!(*offset, want, "slot {ordinal} relocation address");
        assert_eq!(*typ, R_X86_64_64, "slot {ordinal} ({name}) relocation type");
        let expected = function_name(ordinal)
            .unwrap_or_else(|| panic!("ordinal {ordinal} has a catalog name"));
        assert_eq!(*name, expected, "slot {ordinal} names its 2.x function");
    }
    let file =
        open_object(&path).unwrap_or_else(|error| panic!("open {}: {error}", path.display()));
    let inspected = inspect_file_with_reader_exporting(
        &file,
        |file, bytes, offset| file.read_at(bytes, offset),
        &["C_GetFunctionList", "C_GetInterface"],
    )
    .unwrap_or_else(|error| panic!("inspect {}: {error}", path.display()));
    let exported: Vec<&str> = inspected
        .exports
        .iter()
        .map(|(name, _)| name.as_str())
        .collect();
    assert!(
        exported.contains(&"C_GetFunctionList"),
        "{} must export C_GetFunctionList: {exported:?}",
        path.display()
    );
    assert!(
        !exported.contains(&"C_GetInterface"),
        "{} must not export C_GetInterface: {exported:?}",
        path.display()
    );
}

#[test]
fn dense_candidates_and_interfaces_stop_at_capture_caps() {
    let maps = parse_maps(
        b"1000-3000 r-xp 00000000 08:01 7 /lib/provider.so\n\
              7000-80000 r--p 00001000 08:01 7 /lib/provider.so\n",
    )
    .unwrap();
    let map_index = MapIndex::new(&maps).unwrap();
    let table_len = 8 + 104 * 8;
    let mut snapshot = vec![0u8; 513 * table_len];
    for table in 0..513 {
        let base = table * table_len;
        snapshot[base..base + 8].copy_from_slice(&0x0203u64.to_ne_bytes());
        for slot in 0..104 {
            let at = base + 8 + slot * 8;
            snapshot[at..at + 8].copy_from_slice(&0x1500u64.to_ne_bytes());
        }
    }
    let mut budget = CaptureWorkBudget::default();
    let (tables, skipped) = detect_tables(&snapshot, 0x7000, &map_index, &mut budget);
    assert_eq!(tables.len(), 512, "candidate amplification must be bounded");
    assert_eq!(
        tables
            .iter()
            .map(|table| table.entries.len())
            .sum::<usize>(),
        53_248,
        "decoded entry amplification must be bounded"
    );
    assert_eq!(skipped.len(), 1, "one bounded exhaustion result");

    // E09: identical triples are repeats and decode free; the cap still
    // bounds distinct interfaces, so the 513 distinct triples below
    // (distinct flags) stop at 512 with one exhaustion result.
    let table = tables[0].clone();
    let mut interfaces = vec![0u8; 513 * INTERFACE_BYTES];
    for interface in 0..513 {
        let base = interface * INTERFACE_BYTES;
        interfaces[base + WORD..base + 2 * WORD].copy_from_slice(&table.address.to_ne_bytes());
        interfaces[base + 2 * WORD..base + 3 * WORD]
            .copy_from_slice(&(interface as u64).to_ne_bytes());
    }
    let mem = tempfile::tempfile().unwrap();
    let mut operation_bytes = 0;
    let (interfaces, interface_skips) = scan_interfaces(
        &interfaces,
        &mem,
        std::slice::from_ref(&table),
        &map_index,
        ObjectKey::of(&maps[0]),
        &mut budget,
        &mut operation_bytes,
    );
    assert_eq!(
        interfaces.len(),
        512,
        "interface amplification must be bounded"
    );
    assert_eq!(interface_skips.len(), 1, "one bounded exhaustion result");
    assert_eq!(
        interface_skips[0],
        "capture interface decode ceiling reached (512 records); remaining interface data \
             was not decoded"
    );

    // The same 513 triples without distinct flags are one interface seen
    // 513 times: all decode, one lifetime record is consumed, and no
    // exhaustion evidence is owed.
    let mut budget = CaptureWorkBudget::default();
    let mut repeats = vec![0u8; 513 * INTERFACE_BYTES];
    for interface in 0..513 {
        let base = interface * INTERFACE_BYTES;
        repeats[base + WORD..base + 2 * WORD].copy_from_slice(&table.address.to_ne_bytes());
    }
    let mut operation_bytes = 0;
    let (interfaces, interface_skips) = scan_interfaces(
        &repeats,
        &mem,
        &[table],
        &map_index,
        ObjectKey::of(&maps[0]),
        &mut budget,
        &mut operation_bytes,
    );
    assert_eq!(interfaces.len(), 513, "repeats still decode");
    assert!(
        interface_skips.is_empty(),
        "repeats refuse nothing: {interface_skips:?}"
    );
    assert_eq!(budget.interface_records_count(), 1);
}

/// The completeness boundary matches `maps` unusable-path vocabulary by
/// value; pin it here so a drift fails loudly instead of silently
/// stalling retirement.
#[test]
fn unusable_path_vocabulary_stays_pinned_for_the_classifier() {
    let maps = parse_maps(
        b"1000-2000 r--p 00000000 08:01 7 /lib/provider.so (deleted)\n\
              2000-3000 r--p 00000000 08:01 8 /lib/a\\012b.so\n\
              3000-4000 r--p 00000000 08:01 9 /lib/\xff.so\n",
    )
    .unwrap();
    let map_index = MapIndex::new(&maps).unwrap();
    let reason = |address| match map_index.resolve(address) {
        Resolved::File {
            path: MappedPath::Unusable { reason },
            ..
        } => reason,
        resolved => panic!("{address:#x} must be unusable: {resolved:?}"),
    };
    let reasons = [reason(0x1000), reason(0x2000), reason(0x3000)];
    assert_eq!(
        reasons.as_slice(),
        [
            "deleted mapping",
            "ambiguous \\012 pathname",
            "non-UTF-8 pathname"
        ]
    );
    for reason in reasons {
        // Owner rule 2026-11-09 (data-always): a deleted mapping may
        // still carry executable code, so it truncates; the other two
        // unusable spellings stay benign.
        if reason == "deleted mapping" {
            assert!(scan_skip_truncates(&reason), "{reason:?} must truncate");
        } else {
            assert!(!scan_skip_truncates(&reason), "{reason:?} must stay benign");
        }
    }
}

#[test]
fn every_layout_a_version_word_selects_is_fully_nameable() {
    // decode_candidate names ordinals from the pinned catalog. Pin that every
    // walkable layout a target can select stays inside it, so a dependency
    // skew fails here instead of refusing (or panicking on) real tables.
    let mut checked = 0;
    for major in [2u64, 3] {
        for minor in 0u64..=40 {
            let Some((version, spans, _)) = spans_for(major | (minor << 8)) else {
                continue;
            };
            let fields: usize = spans.iter().map(|span| span.fields().len()).sum();
            assert!(fields > 0, "{version:?}");
            for ordinal in 0..fields {
                assert!(
                    function_name(ordinal).is_some(),
                    "{version:?} ordinal {ordinal} of {fields} has no catalog name"
                );
            }
            checked += 1;
        }
    }
    assert!(
        checked >= 41 + 3,
        "every 2.0-2.40 and 3.0-3.2 layout is checked"
    );
}

#[test]
fn table_name_authorization_matches_linkage_for_every_evidence_pattern() {
    for bits in 0u8..32 {
        let score = TableEvidenceScore {
            linked: bits & 1 != 0,
            live_return: bits & 2 != 0,
            manifest: bits & 4 != 0,
            full_walk: bits & 8 != 0,
            exports: bits & 16 != 0,
        };
        let expected = if score.linked {
            "interface"
        } else if score.live_return {
            "live_return"
        } else if score.manifest {
            "manifest"
        } else if score.exports {
            "exports"
        } else {
            "heuristic"
        };
        assert_eq!(table_linkage(&score), expected, "{score:?}");
        // Names are published exactly when some publication evidence exists;
        // walk plausibility alone never authorizes them.
        assert_eq!(
            table_name_authorized(&score),
            expected != "heuristic",
            "{score:?}"
        );
        let toggled = TableEvidenceScore {
            full_walk: !score.full_walk,
            ..score
        };
        assert_eq!(
            table_name_authorized(&toggled),
            table_name_authorized(&score),
            "{score:?}"
        );
    }
}

#[test]
fn tables_order_by_evidence_strongest_first_and_stably() {
    let table =
        |address: u64, walk: &'static str, live_return: bool, manifest: bool| ScannedTable {
            version: (2, 40),
            walk,
            entries: Vec::new(),
            null_entries: Vec::new(),
            unpinned: Vec::new(),
            address,
            file_offset: Some(address),
            live_return,
            manifest_supported: manifest,
            extension_impossible: false,
        };
    let tables = [
        table(0x1000, "full", false, false),         // 0: heuristic
        table(0x2000, "full", false, true),          // 1: manifest
        table(0x3000, "full", true, false),          // 2: live return
        table(0x4000, "full", false, false),         // 3: heuristic, ties with 0
        table(0x5000, "known_prefix", false, false), // 4: weakest
        table(0x6000, "full", false, false),         // 5: linked by an interface
        table(0x7000, "full", false, false),         // 6: caller-held live return
        table(0x8000, "full", false, false),         // 7: caller-held manifest offset
    ];
    let interfaces = [ScannedInterface {
        index: 0,
        name_class: "exact_standard",
        name_lossy: None,
        name_private: None,
        flags: 0,
        table: Some(5),
    }];
    let order = order_tables_by_evidence(
        &tables,
        &interfaces,
        &[0x7000],
        &[0x8000],
        &ObjectExports::NONE,
    );
    assert_eq!(order, [5, 2, 6, 1, 7, 0, 3, 4]);
    let mut sorted = order.clone();
    sorted.sort_unstable();
    assert_eq!(
        sorted,
        (0..tables.len()).collect::<Vec<_>>(),
        "a permutation"
    );
    let scores: Vec<_> = order
        .iter()
        .map(|&index| {
            table_evidence_score(
                index,
                &tables,
                &interfaces,
                &[0x7000],
                &[0x8000],
                &ObjectExports::NONE,
            )
        })
        .collect();
    assert!(
        scores.windows(2).all(|pair| pair[0] >= pair[1]),
        "{scores:?}"
    );
}

/// U-15: only the standard `"PKCS 11"` interface implies the standard
/// function-list layout. A vendor (`"other"`), `"null"` or `"unreadable"`
/// interface's table has a vendor or unknown layout, so it must not gain
/// `linked`, must not report linkage `"interface"`, and must not be
/// name-authorized on that basis alone.
#[test]
fn table_name_authorization_requires_exact_standard_interface_linkage() {
    let table = ScannedTable {
        version: (2, 40),
        walk: "full",
        entries: Vec::new(),
        null_entries: Vec::new(),
        unpinned: Vec::new(),
        address: 0x9000,
        file_offset: Some(0x9000),
        live_return: false,
        manifest_supported: false,
        extension_impossible: false,
    };
    let tables = [table];
    for name_class in ["other", "null", "unreadable"] {
        let interfaces = [ScannedInterface {
            index: 0,
            name_class,
            name_lossy: None,
            name_private: None,
            flags: 0,
            table: Some(0),
        }];
        let score = table_evidence_score(0, &tables, &interfaces, &[], &[], &ObjectExports::NONE);
        assert!(!score.linked, "{name_class} must not set linked");
        assert_eq!(
            table_linkage(&score),
            "heuristic",
            "{name_class} interface carries no standard-layout evidence"
        );
        assert!(
            !table_name_authorized(&score),
            "{name_class}-named interface must not authorize standard names"
        );
    }

    let standard = [ScannedInterface {
        index: 0,
        name_class: "exact_standard",
        name_lossy: None,
        name_private: None,
        flags: 0,
        table: Some(0),
    }];
    let score = table_evidence_score(0, &tables, &standard, &[], &[], &ObjectExports::NONE);
    assert!(score.linked, "exact_standard must set linked");
    assert_eq!(table_linkage(&score), "interface");
    assert!(table_name_authorized(&score));
}

/// An opaque return is observable without layout names; independently
/// bound manifest evidence can still supply those names.
#[test]
fn opaque_publication_needs_independent_layout_evidence_for_names() {
    let live_returned = ScannedTable {
        version: (2, 40),
        walk: "full",
        entries: Vec::new(),
        null_entries: Vec::new(),
        unpinned: Vec::new(),
        address: 0xa000,
        file_offset: Some(0xa000),
        live_return: true,
        manifest_supported: false,
        extension_impossible: false,
    };
    let manifest_backed = ScannedTable {
        address: 0xb000,
        file_offset: Some(0xb000),
        live_return: false,
        manifest_supported: true,
        ..live_returned.clone()
    };
    let tables = [live_returned, manifest_backed];
    let interfaces = [
        ScannedInterface {
            index: 0,
            name_class: "other",
            name_lossy: None,
            name_private: Some(b"Vendor Wrapper".to_vec()),
            flags: 0,
            table: Some(0),
        },
        ScannedInterface {
            index: 1,
            name_class: "unreadable",
            name_lossy: None,
            name_private: None,
            flags: 0,
            table: Some(1),
        },
    ];

    let live_score = table_evidence_score(0, &tables, &interfaces, &[], &[], &ObjectExports::NONE);
    assert!(!live_score.linked, "the vendor interface must not link");
    assert!(!live_score.live_return);
    assert_eq!(table_linkage(&live_score), "heuristic");
    assert!(!table_name_authorized(&live_score));
    assert!(table_observation_authorized(&tables[0], &live_score));

    let manifest_score =
        table_evidence_score(1, &tables, &interfaces, &[], &[], &ObjectExports::NONE);
    assert!(
        !manifest_score.linked,
        "the unreadable interface must not link"
    );
    assert!(manifest_score.manifest);
    assert_eq!(table_linkage(&manifest_score), "manifest");
    assert!(table_name_authorized(&manifest_score));
}

/// U-15 consequence: linkage also drives ordering, so a table linked only
/// by a non-standard interface no longer jumps the queue on that link —
/// it orders by whatever plain evidence remains. With no other evidence
/// on either side, a stable sort keeps discovery order, exactly as if
/// the vendor interface did not exist.
#[test]
fn non_standard_interface_link_no_longer_outranks_heuristic_evidence_in_ordering() {
    let discovered_first = ScannedTable {
        version: (2, 40),
        walk: "full",
        entries: Vec::new(),
        null_entries: Vec::new(),
        unpinned: Vec::new(),
        address: 0xc000,
        file_offset: Some(0xc000),
        live_return: false,
        manifest_supported: false,
        extension_impossible: false,
    };
    let vendor_linked_discovered_second = ScannedTable {
        address: 0xd000,
        file_offset: Some(0xd000),
        ..discovered_first.clone()
    };
    let tables = [discovered_first, vendor_linked_discovered_second];
    let interfaces = [ScannedInterface {
        index: 0,
        name_class: "other",
        name_lossy: None,
        name_private: Some(b"Vendor Wrapper".to_vec()),
        flags: 0,
        table: Some(1),
    }];

    let order = order_tables_by_evidence(&tables, &interfaces, &[], &[], &ObjectExports::NONE);

    assert_eq!(
        order,
        [0, 1],
        "a vendor-only interface link no longer wins evidence priority; \
             equal-evidence tables keep discovery order"
    );
    let vendor_linked_score =
        table_evidence_score(1, &tables, &interfaces, &[], &[], &ObjectExports::NONE);
    assert!(
        !vendor_linked_score.linked,
        "the vendor interface must not set linked"
    );
    assert_eq!(table_linkage(&vendor_linked_score), "heuristic");
}

#[test]
fn interface_address_index_keeps_the_first_duplicate_table() {
    let maps = parse_maps(b"1000-3000 r-xp 00000000 08:01 7 /lib/provider.so\n").unwrap();
    let map_index = MapIndex::new(&maps).unwrap();
    let tables = [
        ScannedTable {
            version: (2, 40),
            walk: "full",
            entries: Vec::new(),
            null_entries: Vec::new(),
            unpinned: Vec::new(),
            address: 0x7000,
            file_offset: Some(0),
            live_return: false,
            manifest_supported: false,
            extension_impossible: false,
        },
        ScannedTable {
            version: (3, 2),
            walk: "full",
            entries: Vec::new(),
            null_entries: Vec::new(),
            unpinned: Vec::new(),
            address: 0x7000,
            file_offset: Some(0),
            live_return: false,
            manifest_supported: false,
            extension_impossible: false,
        },
    ];
    let mut snapshot = vec![0u8; INTERFACE_BYTES];
    snapshot[WORD..2 * WORD].copy_from_slice(&0x7000u64.to_ne_bytes());
    let mem = tempfile::tempfile().unwrap();
    let mut operation_bytes = 0;
    let (interfaces, skipped) = scan_interfaces(
        &snapshot,
        &mem,
        &tables,
        &map_index,
        ObjectKey::of(&maps[0]),
        &mut CaptureWorkBudget::default(),
        &mut operation_bytes,
    );
    assert!(skipped.is_empty());
    assert_eq!(interfaces[0].table, Some(0));
}

#[test]
fn interface_name_reads_share_the_capture_io_budget() {
    let maps = parse_maps(
        b"0-1000 r--p 00000000 08:01 7 /lib/provider.so\n\
              1000-3000 r-xp 00001000 08:01 7 /lib/provider.so\n",
    )
    .unwrap();
    let map_index = MapIndex::new(&maps).unwrap();
    let name_file = tempfile::NamedTempFile::new().unwrap();
    std::fs::write(name_file.path(), b"_PKCS 11\0").unwrap();
    let mem = File::open(name_file.path()).unwrap();
    let table = ScannedTable {
        version: (2, 40),
        walk: "full",
        entries: vec![],
        null_entries: vec![],
        unpinned: vec![],
        address: 0x7000,
        file_offset: Some(0),
        live_return: false,
        manifest_supported: false,
        extension_impossible: false,
    };
    let mut snapshot = vec![0u8; INTERFACE_BYTES];
    snapshot[..WORD].copy_from_slice(&1u64.to_ne_bytes());
    snapshot[WORD..2 * WORD].copy_from_slice(&table.address.to_ne_bytes());
    let mut budget = CaptureWorkBudget::new(ScanLimits {
        per_object_bytes: 64,
        total_bytes: 1,
    });
    let mut operation_bytes = 0;
    let (interfaces, skipped) = scan_interfaces(
        &snapshot,
        &mem,
        &[table],
        &map_index,
        ObjectKey::of(&maps[0]),
        &mut budget,
        &mut operation_bytes,
    );
    assert_eq!(interfaces.len(), 1);
    assert_eq!(interfaces[0].name_class, "unreadable");
    assert_eq!(budget.attempted_io_bytes(), 1);
    assert_eq!(
        skipped.len(),
        1,
        "the unread name remainder is one omission"
    );
    assert_eq!(skipped[0], IO_CEILING_REASON);
}

#[test]
fn interface_name_in_non_absolute_mapping_is_not_dereferenced() {
    let maps = parse_maps(b"0-2000 r--p 00000000 08:01 7 provider.so\n").unwrap();
    let map_index = MapIndex::new(&maps).unwrap();
    let mem_file = tempfile::NamedTempFile::new().unwrap();
    std::fs::write(mem_file.path(), b"xPKCS 11\0").unwrap();
    let mem = File::open(mem_file.path()).unwrap();
    let table = ScannedTable {
        version: (2, 40),
        walk: "full",
        entries: Vec::new(),
        null_entries: Vec::new(),
        unpinned: Vec::new(),
        address: 0x7000,
        file_offset: Some(0),
        live_return: false,
        manifest_supported: false,
        extension_impossible: false,
    };
    let mut snapshot = vec![0u8; INTERFACE_BYTES];
    snapshot[..WORD].copy_from_slice(&1u64.to_ne_bytes());
    snapshot[WORD..2 * WORD].copy_from_slice(&table.address.to_ne_bytes());
    let mut budget = CaptureWorkBudget::default();
    let mut operation_bytes = 0;
    let (interfaces, skipped) = scan_interfaces(
        &snapshot,
        &mem,
        &[table],
        &map_index,
        ObjectKey::of(&maps[0]),
        &mut budget,
        &mut operation_bytes,
    );
    assert!(skipped.is_empty());
    assert_eq!(interfaces.len(), 1);
    assert_eq!(interfaces[0].name_class, "unreadable");
    assert_eq!(operation_bytes, 0);
    assert_eq!(budget.attempted_io_bytes(), 0);
}

/// Busy-host guard twin for the interface zero-run skip: one
/// valid triple immediately after a multi-window zero run still
/// decodes exactly once, pinning the skip landing.
#[test]
fn interfaces_after_a_long_zero_run_still_decode() {
    let maps = parse_maps(
        b"0-1000 r--p 00000000 08:01 7 /lib/provider.so\n\
              1000-3000 r-xp 00001000 08:01 7 /lib/provider.so\n",
    )
    .unwrap();
    let map_index = MapIndex::new(&maps).unwrap();
    let table = ScannedTable {
        version: (2, 40),
        walk: "full",
        entries: Vec::new(),
        null_entries: Vec::new(),
        unpinned: Vec::new(),
        address: 0x7000,
        file_offset: Some(0),
        live_return: false,
        manifest_supported: false,
        extension_impossible: false,
    };
    let gap_words = 20_000usize;
    let mut snapshot = vec![0u8; (gap_words + 3) * WORD];
    snapshot[gap_words * WORD + WORD..gap_words * WORD + 2 * WORD]
        .copy_from_slice(&0x7000u64.to_ne_bytes());
    let mem = tempfile::tempfile().unwrap();
    let mut operation_bytes = 0;
    let (interfaces, skipped) = scan_interfaces(
        &snapshot,
        &mem,
        std::slice::from_ref(&table),
        &map_index,
        ObjectKey::of(&maps[0]),
        &mut CaptureWorkBudget::default(),
        &mut operation_bytes,
    );
    assert!(skipped.is_empty(), "no evidence invented: {skipped:?}");
    assert_eq!(
        interfaces.len(),
        1,
        "the triple after the zero run still decodes"
    );
    assert_eq!(interfaces[0].table, Some(0));
    assert_eq!(interfaces[0].name_class, "null");
    assert_eq!(interfaces[0].flags, 0);
}

/// A hint naming a path that exists only inside the target's mount namespace has no
/// local identity, so an exact path match must bypass observer-side opening. The
/// inode-alias branch has the opposite rule and requires two opened-file identities.
#[test]
fn alias_hint_requires_same_opened_file_identity() {
    let directory = tempfile::tempdir().unwrap();
    let provider = directory.path().join("provider.so");
    let alias = directory.path().join("provider-alias.so");
    let foreign = directory.path().join("foreign.so");
    std::fs::write(&provider, b"provider bytes").unwrap();
    std::fs::hard_link(&provider, &alias).unwrap();
    std::fs::write(&foreign, b"provider bytes").unwrap();
    let target = open_object(&provider).unwrap();

    // Two simultaneously opened names for the same object are one alias.
    assert_eq!(hint_gate(HintMatch::Inode, &alias, &target), Ok(()));

    // Two equal-size files are not aliases, even on one filesystem.
    let refused = hint_gate(HintMatch::Inode, &foreign, &target).unwrap_err();
    assert!(
        refused.contains("physical identity") && refused.contains("another filesystem"),
        "{refused}"
    );

    // The device comparison is material: equal inode and size from another
    // opened-device domain must still be rejected. The privileged scan fixture
    // supplies the corresponding real cross-mount pair.
    let target_identity = opened_hint_identity(&target).unwrap();
    let foreign_device = OpenedHintIdentity {
        device: target_identity.device.wrapping_add(1),
        ..target_identity
    };
    assert!(opened_hint_identity_gate(foreign_device, target_identity).is_err());

    // Exact path match with no local identity (containerized target): accepted.
    let absent = directory.path().join("target-namespace-only.so");
    assert_eq!(hint_gate(HintMatch::Path, &absent, &target), Ok(()));
}

/// M2: the narrowing's attribution names a verbatim path match without
/// consulting observer identity (the container case the old
/// identity-first matcher dropped).
#[test]
fn first_attributable_hint_names_a_verbatim_hint_without_observer_resolution() {
    let directory = tempfile::tempdir().unwrap();
    let mapped = directory.path().join("libclosure.so.0");
    std::fs::write(&mapped, b"fake").unwrap();
    let file = open_object(&mapped).unwrap();
    let hint = PathBuf::from("/target-namespace-only/libclosure.so.0");
    let matched = [(0, HintMatch::Path)];
    assert_eq!(
        first_attributable_hint(&matched, std::slice::from_ref(&hint), &file),
        (Some(hint), None),
        "verbatim attribution names without observer resolution"
    );
}

/// M2: an inode match confirmed against the opened files attributes its
/// hint; an unconfirmed one attributes nothing and carries the gate's
/// refusal, as the narrowing reported it.
#[test]
fn first_attributable_hint_confirms_an_inode_alias_before_naming() {
    let directory = tempfile::tempdir().unwrap();
    let provider = directory.path().join("provider.so");
    let alias = directory.path().join("provider-alias.so");
    let foreign = directory.path().join("foreign.so");
    std::fs::write(&provider, b"provider bytes").unwrap();
    std::fs::hard_link(&provider, &alias).unwrap();
    std::fs::write(&foreign, b"provider bytes").unwrap();
    let target = open_object(&provider).unwrap();

    let matched = [(0, HintMatch::Inode)];
    assert_eq!(
        first_attributable_hint(&matched, std::slice::from_ref(&alias), &target),
        (Some(alias.clone()), None),
        "the confirmed alias names"
    );

    let (named, refusal) =
        first_attributable_hint(&matched, std::slice::from_ref(&foreign), &target);
    assert_eq!(named, None, "the foreign file names nothing");
    let refusal = refusal.expect("the gate refusal is carried");
    assert!(
        refusal.contains("physical identity") && refusal.contains("another filesystem"),
        "{refusal}"
    );
}

/// M2: attribution takes the first passing hint in hint order and keeps
/// the last gate refusal seen, exactly as the narrowing's `any` did.
#[test]
fn first_attributable_hint_takes_the_first_passing_hint_in_order() {
    let directory = tempfile::tempdir().unwrap();
    let provider = directory.path().join("provider.so");
    let foreign = directory.path().join("foreign.so");
    std::fs::write(&provider, b"provider bytes").unwrap();
    std::fs::write(&foreign, b"provider bytes").unwrap();
    let target = open_object(&provider).unwrap();
    let hints = [foreign, provider.clone()];
    let matched = [(0, HintMatch::Inode), (1, HintMatch::Path)];
    let (named, refusal) = first_attributable_hint(&matched, &hints, &target);
    assert_eq!(named, Some(provider), "the first passing hint wins");
    let refusal = refusal.expect("the earlier refusal is carried");
    assert!(
        refusal.contains("physical identity"),
        "the narrowing still reports why the first hint failed: {refusal}"
    );
}

#[test]
fn scan_accepts_a_real_hardlink_alias() {
    let mut fixture = BracketFixture::new(8, true);
    let alias = fixture._dir.path().join("provider-alias.so");
    std::fs::hard_link(&fixture.path, &alias).unwrap();
    let view = ProcessView::open(fixture.view.id(), fixture.view.pid()).unwrap();
    let hints = [alias];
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
}

#[test]
#[ignore = "requires a root-owned target with two private cross-device mounts"]
fn privileged_cross_device_same_inode_alias_is_refused_on_scan_path() {
    let pid = std::env::var("P11SCOPE_ALIAS_COLLISION_PID")
        .expect("fixture target pid")
        .parse::<u32>()
        .expect("numeric fixture target pid");
    let hint = PathBuf::from(
        std::env::var_os("P11SCOPE_ALIAS_COLLISION_HINT").expect("fixture hint path"),
    );
    let target = PathBuf::from(
        std::env::var_os("P11SCOPE_ALIAS_COLLISION_TARGET").expect("fixture target path"),
    );
    let hardlink = PathBuf::from(
        std::env::var_os("P11SCOPE_ALIAS_COLLISION_HARDLINK")
            .expect("fixture target hardlink path"),
    );
    let hint_metadata = std::fs::metadata(&hint).expect("stat fixture hint");
    let target_metadata = std::fs::metadata(&target).expect("stat fixture target");
    let hardlink_metadata = std::fs::metadata(&hardlink).expect("stat fixture hardlink");
    assert_ne!(hint_metadata.dev(), target_metadata.dev());
    assert_eq!(hint_metadata.ino(), target_metadata.ino());
    assert_eq!(hint_metadata.len(), target_metadata.len());
    assert_eq!(hardlink_metadata.dev(), target_metadata.dev());
    assert_eq!(hardlink_metadata.ino(), target_metadata.ino());

    let view = ProcessView::open(ProcessViewId(0), pid).expect("retain fixture target");
    let scan = |hint: PathBuf| {
        let hints = [hint];
        scan_process_view_without_memory(
            &ScanRequest {
                pid,
                hints: &hints,
                hooks: &HookRegistry::builtin(),
            },
            &view,
            &mut CaptureWorkBudget::default(),
        )
        .expect("scan fixture target")
    };

    let exact = scan(target);
    assert_eq!(
        exact.modules().len(),
        1,
        "valid provider was not found by exact target path: {:#?}",
        exact.skipped()
    );
    let alias = scan(hardlink);
    assert_eq!(
        alias.modules().len(),
        1,
        "valid provider was not found by its physical hardlink: {:#?}",
        alias.skipped()
    );

    let outcome = scan(hint);
    assert!(outcome.modules().is_empty(), "foreign alias was admitted");
    assert!(
        outcome
            .skipped()
            .iter()
            .any(|skip| skip.reason.contains("physical identity")),
        "missing physical-identity refusal: {:#?}",
        outcome.skipped()
    );
}

fn foreign_failure(subject: &str, reason: &str, root: &str) -> ForeignOpenFailure {
    ForeignOpenFailure {
        subject: subject.into(),
        reason: reason.into(),
        root: root.into(),
    }
}

/// Foreign-root open failures stay per-object (JSON and `-v` keep
/// every object; concise folds): only the retained-root prefix
/// gains the target-root suffix, grouped per distinct reason by the
/// renderers. A non-retained refusal keeps its exact producer
/// wording, and a precondition refusal keeps its own record too.
#[test]
fn foreign_root_skips_keep_every_object_with_its_root() {
    let enoent =
        "opening object within retained target root: No such file or directory (os error 2)";
    let not_regular = "target-root object is not a regular file";
    let skips = foreign_root_skips(vec![
        foreign_failure("/lib/a.so", enoent, "/etc/avahi"),
        foreign_failure("/lib/b.so", enoent, "/etc/avahi"),
        foreign_failure("/lib/data.so", not_regular, "/etc/avahi"),
        foreign_failure(
            "relative/path.so",
            "target-root object requires an absolute path without parent traversal",
            "/etc/avahi",
        ),
    ]);
    assert_eq!(skips.len(), 4, "no per-object record is merged: {skips:#?}");
    for skip in &skips[0..2] {
        assert!(
            skip.reason.starts_with(enoent)
                && skip
                    .reason
                    .contains("(target root /etc/avahi differs from the observer root)"),
            "a retained-root failure names its target root: {skip:#?}"
        );
    }
    assert_eq!(skips[0].subject, "/lib/a.so");
    assert_eq!(skips[1].subject, "/lib/b.so");
    assert_eq!(
        skips[2].reason, not_regular,
        "a non-retained refusal keeps its exact wording: {:#?}",
        skips[2]
    );
    assert_eq!(
        skips[3].reason, "target-root object requires an absolute path without parent traversal",
        "a precondition refusal keeps its own record: {:#?}",
        skips[3]
    );
}

/// Every preflight miss fails with its named reason; nothing skips.
/// Unprivileged this observes the root gate; privileged it observes
/// the pass (or a later named probe).
#[test]
fn nschroot_preflight_fails_named_never_skips() {
    match nschroot_preflight() {
        Ok(()) => {
            assert_eq!(
                unsafe { libc::geteuid() },
                0,
                "preflight passes only with privilege"
            );
        }
        Err(reason) => {
            assert!(
                reason.starts_with("NSCHROOT-PREFLIGHT "),
                "named reason, never a skip: {reason}"
            );
        }
    }
}

/// Re-exec channel for the self-chrooting scan fixture below. The parent
/// half respawns this same test binary with these variables set; the child
/// half enters the new root and sleeps until the parent kills it. Its
/// mappings keep their pre-chroot host paths, exactly like avahi-daemon
/// after it chroots to `/etc/avahi`. The fresh mount namespace for
/// `nschroot` comes from the `unshare(1)` launch: an in-process unshare on
/// a libtest worker thread would diverge only that thread, leaving the
/// process view (what the scan reads) behind.
const CHROOT_SCAN_MODE_ENV: &str = "P11SCOPE_CHROOT_SCAN_MODE";
const CHROOT_SCAN_DIR_ENV: &str = "P11SCOPE_CHROOT_SCAN_DIR";
const CHROOT_SCAN_PARENT_NS_ENV: &str = "P11SCOPE_CHROOT_SCAN_PARENT_NS";

fn chroot_scan_child_main() {
    let mode = std::env::var(CHROOT_SCAN_MODE_ENV).unwrap();
    let dir = std::env::var(CHROOT_SCAN_DIR_ENV).unwrap();
    if mode == "nschroot" {
        let parent = std::env::var(CHROOT_SCAN_PARENT_NS_ENV).unwrap();
        let own = std::fs::read_link("/proc/self/ns/mnt")
            .unwrap()
            .display()
            .to_string();
        assert_ne!(
            own, parent,
            "the nschroot child must run in a fresh mount namespace"
        );
    }
    let dir_c = std::ffi::CString::new(dir).unwrap();
    // SAFETY: a NUL-terminated path; chroot affects only this child.
    assert_eq!(
        unsafe { libc::chroot(dir_c.as_ptr()) },
        0,
        "chroot scan child cannot chroot"
    );
    let slash = std::ffi::CString::new("/").unwrap();
    // SAFETY: a NUL-terminated path; chdir affects only this child.
    assert_eq!(
        unsafe { libc::chdir(slash.as_ptr()) },
        0,
        "chroot scan child cannot chdir after chroot"
    );
    // Bounded sleep: the parent kills this child once scanned; the bound
    // only reaps orphans if the parent dies first.
    std::thread::sleep(std::time::Duration::from_secs(120));
}

/// A live child held inside an empty root directory. Killed and reaped on
/// drop, on every exit path.
struct ChrootScanChild {
    child: std::process::Child,
    dir: tempfile::TempDir,
}

/// Named-precondition gate for the `nschroot` collapse cell: root
/// (chroot), `unshare(1)` and a mintable mount namespace. Any miss
/// FAILS with its name; nothing here ever skips.
fn nschroot_preflight() -> Result<(), String> {
    // SAFETY: geteuid takes no arguments and has no side effects.
    if unsafe { libc::geteuid() } != 0 {
        return Err("NSCHROOT-PREFLIGHT root: chroot and mount namespaces need root".into());
    }
    match std::process::Command::new("unshare")
        .args(["-m", "true"])
        .output()
    {
        Ok(output) if output.status.success() => Ok(()),
        Ok(output) => {
            let stderr = String::from_utf8_lossy(&output.stderr);
            if stderr.contains("Operation not permitted") {
                Err(format!(
                    "NSCHROOT-PREFLIGHT mountns: the kernel refused the fixture mount namespace: {}",
                    stderr.trim()
                ))
            } else {
                // Anything else proceeds so a real failure surfaces
                // loudly at the launch below.
                Ok(())
            }
        }
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => Err(format!(
            "NSCHROOT-PREFLIGHT mountns: unshare(1) is unavailable: {error}"
        )),
        Err(error) => Err(format!(
            "NSCHROOT-PREFLIGHT mountns: cannot probe mount namespaces: {error}"
        )),
    }
}

impl ChrootScanChild {
    /// Spawn the child half of `test`: `"chroot"` re-runs this binary
    /// directly (shared mount namespace), `"nschroot"` launches it via
    /// `unshare -m` so the whole child process starts in a fresh mount
    /// namespace. The `"nschroot"` caller passes [`nschroot_preflight`]
    /// first; a missing precondition fails there with its name, never
    /// here.
    fn spawn(mode: &str, test: &str) -> Self {
        // SAFETY: geteuid takes no arguments and has no side effects.
        assert_eq!(
            unsafe { libc::geteuid() },
            0,
            "this cell needs root (chroot)"
        );
        let dir = tempfile::tempdir().unwrap();
        let canonical = dir.path().canonicalize().unwrap();
        let parent_ns = std::fs::read_link("/proc/self/ns/mnt")
            .unwrap()
            .display()
            .to_string();
        let exe = std::env::current_exe().unwrap();
        let mut command = if mode == "nschroot" {
            let mut command = std::process::Command::new("unshare");
            command.arg("-m").arg(&exe).args([
                "--exact",
                test,
                "--ignored",
                "--nocapture",
                "--test-threads=1",
            ]);
            command
        } else {
            let mut command = std::process::Command::new(exe);
            command.args([
                "--exact",
                test,
                "--ignored",
                "--nocapture",
                "--test-threads=1",
            ]);
            command
        };
        command
            .env(CHROOT_SCAN_MODE_ENV, mode)
            .env(CHROOT_SCAN_DIR_ENV, dir.path())
            .env(CHROOT_SCAN_PARENT_NS_ENV, &parent_ns);
        let mut child = command.spawn().expect("spawn chroot scan child");
        let pid = child.id();
        let deadline = std::time::Instant::now() + std::time::Duration::from_secs(15);
        loop {
            if std::fs::read_link(format!("/proc/{pid}/root")).is_ok_and(|link| link == canonical) {
                break;
            }
            if let Some(status) = child.try_wait().unwrap() {
                panic!("chroot scan child exited early: {status:?}");
            }
            assert!(
                std::time::Instant::now() < deadline,
                "chroot scan child never entered {}",
                dir.path().display()
            );
            std::thread::sleep(std::time::Duration::from_millis(20));
        }
        Self { child, dir }
    }

    fn pid(&self) -> u32 {
        self.child.id()
    }
}

impl Drop for ChrootScanChild {
    fn drop(&mut self) {
        // SAFETY: signal a known child pid; failure means it already exited.
        unsafe {
            libc::kill(self.child.id() as libc::pid_t, libc::SIGKILL);
        }
        let _ = self.child.wait();
    }
}

/// The chrooted-daemon observability bug: a process that mapped its
/// objects before chroot (avahi-daemon, named, sshd privsep) keeps
/// host-absolute paths in `/proc/<pid>/maps`, but every mapped object
/// was opened inside the retained target root (`/proc/<pid>/root`), so
/// every object failed with ENOENT on every pass and `--system` never
/// converged. Mappings that verify against the host root must resolve.
#[test]
#[ignore = "root: self-chrooting scan child (chroot, process scan)"]
fn privileged_chrooted_process_scan_resolves_host_mappings() {
    if std::env::var_os(CHROOT_SCAN_MODE_ENV).is_some() {
        chroot_scan_child_main();
        return;
    }
    let subject = ChrootScanChild::spawn(
        "chroot",
        "discovery::scan::tests::privileged_chrooted_process_scan_resolves_host_mappings",
    );
    let pid = subject.pid();
    // Fixture proof: the child really is chrooted, its maps still name
    // host paths, and those paths exist on the host but not under the
    // child's root.
    let exe = std::env::current_exe().unwrap();
    let maps = std::fs::read_to_string(format!("/proc/{pid}/maps")).unwrap();
    assert!(
        maps.lines()
            .any(|line| line.ends_with(exe.to_str().unwrap())),
        "the chrooted child must map its host executable: {exe:?}"
    );
    let relative = exe.strip_prefix("/").unwrap();
    assert!(
        exe.exists(),
        "the mapped executable must exist on the host: {exe:?}"
    );
    assert!(
        !subject.dir.path().join(relative).exists(),
        "the mapped executable must not exist under the chroot"
    );
    let view = ProcessView::open(ProcessViewId(71), pid).expect("retain chrooted child");
    assert!(view.still_the_same());
    let mut budget = CaptureWorkBudget::default();
    // Primitive-level precondition, unchanged by the fix: opening a
    // mapped path inside the retained target root fails, because maps
    // paths render host-absolute to the observer.
    view.with_filesystem(&mut budget, |filesystem, _| {
        let error = filesystem
            .open_rooted_detailed(&exe)
            .expect_err("target-root open must fail inside the chroot")
            .reason;
        assert!(
            error.contains("opening object within retained target root"),
            "unexpected primitive error: {error}"
        );
        Ok::<(), String>(())
    })
    .unwrap();
    let hooks = HookRegistry::builtin();
    let request = ScanRequest {
        pid,
        hints: &[],
        hooks: &hooks,
    };
    let (outcome, examined, _, _) =
        scan_process_view_examined(&request, &view, &mut budget).expect("scan chrooted child");
    assert!(view.still_the_same());
    assert!(
        outcome.mapping_scan_completed(),
        "the chrooted scan must complete its mapping bracket: {:#?}",
        outcome.skipped()
    );
    // Every retained-root failure must at least attempt the gated host
    // fallback (this test binary itself exceeds the shared object size
    // cap, so its own mapping keeps a fallback-attempted row while the
    // libraries resolve).
    let unattempted: Vec<_> = outcome
        .skipped()
        .iter()
        .filter(|skip| {
            skip.reason
                .contains("opening object within retained target root")
                && !skip.reason.contains("(host-root fallback:")
        })
        .collect();
    assert!(
        unattempted.is_empty(),
        "chrooted mappings must resolve via the gated host-root fallback: {unattempted:#?}"
    );
    assert!(
        !examined.is_empty(),
        "the chrooted child's libraries must be examined: {:#?}",
        outcome.skipped()
    );
    // The positive check names real libraries: libc and ld-linux from
    // the child's own maps (host paths, no hard-coded location) must
    // resolve to examined keys, and no examined file may hide an
    // identity mismatch or a missing mount-table row.
    let maps_after = std::fs::read_to_string(format!("/proc/{pid}/maps")).unwrap();
    for want in ["libc.so.6", "ld-linux"] {
        let path = maps_after
            .lines()
            .filter(|line| line.contains(want))
            .filter_map(|line| line.split_whitespace().last())
            .find(|path| path.starts_with('/'))
            .unwrap_or_else(|| panic!("the chrooted child must map {want}"));
        let file = std::fs::File::open(path).unwrap_or_else(|_| panic!("host must open {path}"));
        let key = p11scope_manifest::identity::mapping_file_key(&file)
            .unwrap_or_else(|_| panic!("host must key {path}"));
        assert!(
            examined.iter().any(|object| {
                object.key.device.major == key.device_major
                    && object.key.device.minor == key.device_minor
                    && object.key.inode == key.inode
            }),
            "the chrooted child's {want} ({path}) must be examined: {examined:#?}"
        );
    }
    for skip in outcome.skipped() {
        assert!(
            !skip.reason.contains("does not match mapped object")
                && !skip.reason.contains("missing from the mount table"),
            "no examined file hides a mismatch or missing mount: {skip:#?}"
        );
    }
}

/// Twin: when the target root is foreign AND the mount namespace differs
/// (a container-like view), the host root must not be trusted at all:
/// no host-root fallback is attempted. The VMA's own file still opens
/// through the kernel's `map_files` link and proves like-for-like, so
/// the child's libraries examine exactly like the same-namespace
/// twin's — only the host-root fallback stays refused. (Before the
/// `map_files` join this cell pinned per-object retained-root gaps
/// that concise folded; the rendering of such gaps stays pinned by
/// `foreign_root_skips_keep_every_object_with_its_root` and
/// `concise_folds_foreign_root_gaps_by_reason_and_keeps_json_complete`.)
#[test]
#[ignore = "root: self-chrooting scan child in a fresh mount namespace"]
fn privileged_foreign_mount_namespace_scan_collapses_unopenable_objects() {
    if std::env::var_os(CHROOT_SCAN_MODE_ENV).is_some() {
        chroot_scan_child_main();
        return;
    }
    nschroot_preflight().expect("nschroot preconditions hold");
    let subject = ChrootScanChild::spawn(
        "nschroot",
        "discovery::scan::tests::privileged_foreign_mount_namespace_scan_collapses_unopenable_objects",
    );
    let pid = subject.pid();
    let maps = std::fs::read_to_string(format!("/proc/{pid}/maps")).unwrap();
    assert!(
        !maps.is_empty(),
        "the foreign-root child must have mappings to examine"
    );
    let view = ProcessView::open(ProcessViewId(72), pid).expect("retain foreign-root child");
    let hooks = HookRegistry::builtin();
    let request = ScanRequest {
        pid,
        hints: &[],
        hooks: &hooks,
    };
    let mut budget = CaptureWorkBudget::default();
    // Trigger premise, mirrored from the same-namespace twin: the
    // child really is chrooted into the empty fixture dir with a
    // foreign mount namespace, the raw target-root open fails, and
    // the gated open still fails — without a host attempt — with
    // the foreign ENOENT the `map_files` trigger needs. Without
    // this block a successful forbidden host fallback would be
    // invisible below (it examines with no record at all).
    let exe = std::env::current_exe().unwrap();
    let canonical = subject.dir.path().canonicalize().unwrap();
    assert_eq!(
        std::fs::read_link(format!("/proc/{pid}/root")).unwrap(),
        canonical,
        "the foreign-root child must be chrooted into the fixture dir"
    );
    assert_ne!(
        std::fs::read_link(format!("/proc/{pid}/ns/mnt")).unwrap(),
        std::fs::read_link("/proc/self/ns/mnt").unwrap(),
        "the foreign-root child must run in another mount namespace"
    );
    view.with_filesystem(&mut budget, |filesystem, _| {
        let error = filesystem
            .open_rooted_detailed(&exe)
            .expect_err("target-root open must fail inside the chroot")
            .reason;
        assert!(
            error.contains("opening object within retained target root"),
            "unexpected primitive error: {error}"
        );
        let gated = filesystem
            .open_mapped_object(&exe)
            .expect_err("the gated open must refuse the foreign namespace");
        assert!(
            gated
                .reason
                .contains("opening object within retained target root"),
            "unexpected gated error: {}",
            gated.reason
        );
        assert!(
            !gated.reason.contains("(host-root fallback:"),
            "the gated open must not attempt the host fallback: {}",
            gated.reason
        );
        assert!(
            map_files_fallback_triggered(&gated),
            "the gated failure must trigger the map_files fallback: {gated:?}"
        );
        Ok::<(), String>(())
    })
    .unwrap();
    let (outcome, examined, _, _) =
        scan_process_view_examined(&request, &view, &mut budget).expect("scan foreign-root child");
    assert!(view.still_the_same());
    assert!(
        outcome.mapping_scan_completed(),
        "the foreign-root scan must complete its mapping bracket: {:#?}",
        outcome.skipped()
    );
    assert!(
        outcome.modules().is_empty(),
        "no provider can be proven from the fixture's mappings: {:#?}",
        outcome.modules()
    );
    assert!(
        outcome.skipped().iter().all(|skip| {
            !skip.subject.contains("unopenable in foreign target root")
                && !skip.reason.contains("mapped objects unopenable")
        }),
        "remaining skips stay per-object, never a merged row: {:#?}",
        outcome.skipped()
    );
    assert!(
        outcome
            .skipped()
            .iter()
            .all(|skip| !skip.reason.contains("(host-root fallback:")),
        "a foreign mount namespace never attempts the host fallback: {:#?}",
        outcome.skipped()
    );
    // The `map_files` join resolves every triggered foreign-ENOENT
    // failure: no retained-root gap may remain (a served stranger or
    // the oversized test binary refuses on its own evidence instead).
    assert!(
        outcome.skipped().iter().all(|skip| {
            !skip
                .reason
                .contains("opening object within retained target root")
        }),
        "no retained-root gap survives the map_files join: {:#?}",
        outcome.skipped()
    );
    assert!(
        !examined.is_empty(),
        "the foreign-root child's libraries must be examined: {:#?}",
        outcome.skipped()
    );
    // The positive check names real libraries: libc and ld-linux from
    // the child's own maps (host paths, no hard-coded location) must
    // resolve to examined keys.
    let maps_after = std::fs::read_to_string(format!("/proc/{pid}/maps")).unwrap();
    for want in ["libc.so.6", "ld-linux"] {
        let path = maps_after
            .lines()
            .filter(|line| line.contains(want))
            .filter_map(|line| line.split_whitespace().last())
            .find(|path| path.starts_with('/'))
            .unwrap_or_else(|| panic!("the foreign-root child must map {want}"));
        let file = std::fs::File::open(path).unwrap_or_else(|_| panic!("host must open {path}"));
        let key = p11scope_manifest::identity::mapping_file_key(&file)
            .unwrap_or_else(|_| panic!("host must key {path}"));
        assert!(
            examined.iter().any(|object| {
                object.key.device.major == key.device_major
                    && object.key.device.minor == key.device_minor
                    && object.key.inode == key.inode
            }),
            "the foreign-root child's {want} ({path}) must be examined: {examined:#?}"
        );
    }
}

/// H-3 regression: one scan read its view's `/proc/<pid>/mountinfo` once
/// per mapped executable object — a full kernel render and parse of the
/// mount table each time, charged to the capture's non-renewable I/O
/// allowance. On a container host with hundreds of objects and a thousand
/// mounts that is tens of megabytes per scan. One scan reads it once while
/// it stays unchanged.
#[test]
fn one_scan_reads_its_mount_table_once() {
    let view = ProcessView::open(ProcessViewId(0), std::process::id()).unwrap();
    let maps = parse_maps(&std::fs::read("/proc/self/maps").unwrap()).unwrap();
    let objects = candidate_groups(&maps).len();
    assert!(
        objects >= 3,
        "this test process maps several objects: {objects}"
    );
    let hooks = HookRegistry::default();
    let request = ScanRequest {
        pid: std::process::id(),
        hints: &[],
        hooks: &hooks,
    };
    let witness = crate::process::MountChangeWitness::new();
    let before = crate::process::mountinfo_reads_for_test();

    scan_process_view_without_memory(&request, &view, &mut CaptureWorkBudget::default()).unwrap();

    let reads = crate::process::mountinfo_reads_for_test() - before;
    // A mount change elsewhere on the host during the scan must be read
    // again; only an unchanged table has to be read exactly once.
    if !witness.changed() {
        assert_eq!(
            reads, 1,
            "one mount-table read for {objects} mapped objects"
        );
    }
}

#[test]
fn opened_file_identity_rejects_same_size_inode_before_hint_matching() {
    let directory = tempfile::tempdir().unwrap();
    let original_path = directory.path().join("provider.so");
    let replacement_path = directory.path().join("replacement.so");
    std::fs::write(&original_path, b"same-size provider bytes").unwrap();
    std::fs::copy(&original_path, &replacement_path).unwrap();

    let original_file = p11scope_manifest::identity::open_object(&original_path).unwrap();
    let original_identity = p11scope_manifest::identity::mapping_file_key(&original_file).unwrap();
    let captured = ObjectKey {
        device: p11scope_manifest::maps::Device {
            major: original_identity.device_major,
            minor: original_identity.device_minor,
        },
        inode: original_identity.inode,
    };
    let replacement_file = p11scope_manifest::identity::open_object(&replacement_path).unwrap();
    let replacement_identity =
        p11scope_manifest::identity::mapping_file_key(&replacement_file).unwrap();
    assert_eq!(
        original_file.metadata().unwrap().len(),
        replacement_file.metadata().unwrap().len(),
        "the replacement must be the same size"
    );
    assert_ne!(captured.inode, replacement_identity.inode);
    let view = ProcessView::open(ProcessViewId(0), std::process::id()).unwrap();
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
        "key_is_identity: mapped.key_is_identity(key),",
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
    let view = ProcessView::open(ProcessViewId(0), std::process::id()).unwrap();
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
    let view = ProcessView::open(ProcessViewId(0), std::process::id()).unwrap();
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
    identity: crate::discovery::identity::FileIdentity,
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
    fn held_identity(&mut self, _file: &File) -> Option<crate::discovery::identity::MappedFile> {
        Some(crate::discovery::identity::MappedFile {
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
    ) -> Result<std::io::Result<crate::discovery::identity::FileIdentity>, String> {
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
            crate::process::start_time_pinned_process_view_for_test(ProcessViewId(75), pid).unwrap()
        } else {
            ProcessView::open(ProcessViewId(74), pid).unwrap()
        };
        assert!(view.still_the_same());
        let pin = view.retained_pin_arc().clone();
        let key_view = ProcessView::open(ProcessViewId(73), std::process::id()).unwrap();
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
        let identity = crate::discovery::identity::FileIdentity { dev: 37, ino: 9 };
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
    let identity = crate::discovery::identity::FileIdentity { dev: 37, ino: 9 };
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

/// Minimal ELF64 in one of two linker shapes: `rx_rodata` merges
/// `.rodata` into the executable LOAD (the default aarch64 link),
/// otherwise `.rodata` sits in its own read-only LOAD (x86-64
/// separate-code). A NOTE header rides in the rodata-carrying LOAD.
/// Constants are raw ELF values (the unit tests do not link the
/// manifest crate's `object` dependency).
fn rx_shaped_provider_elf(rx_rodata: bool) -> Vec<u8> {
    const PT_LOAD: u32 = 1;
    const PT_NOTE: u32 = 4;
    const PF_X: u32 = 1;
    const PF_R: u32 = 4;
    const SHT_PROGBITS: u32 = 1;
    const SHT_STRTAB: u32 = 3;
    const SHF_ALLOC: u64 = 2;
    const SHF_EXECINSTR: u64 = 4;
    let phnum = if rx_rodata { 2 } else { 3 };
    let phoff = 64usize;
    let text_off = phoff + phnum * 56;
    let rodata_off = text_off + 16;
    let note_off = rodata_off + 16;
    let shstr: &[u8] = b"\0.text\0.rodata\0.shstrtab\0";
    let shstr_off = note_off + 16;
    let shoff = (shstr_off + shstr.len()).next_multiple_of(8);
    let mut bytes = vec![0u8; shoff + 4 * 64];
    bytes[..7].copy_from_slice(&[0x7f, b'E', b'L', b'F', 2, 1, 1]);
    bytes[16..18].copy_from_slice(&3u16.to_le_bytes());
    bytes[18..20].copy_from_slice(&62u16.to_le_bytes());
    bytes[20..24].copy_from_slice(&1u32.to_le_bytes());
    bytes[0x20..0x28].copy_from_slice(&(phoff as u64).to_le_bytes());
    bytes[0x28..0x30].copy_from_slice(&(shoff as u64).to_le_bytes());
    bytes[52..54].copy_from_slice(&64u16.to_le_bytes());
    bytes[54..56].copy_from_slice(&56u16.to_le_bytes());
    bytes[56..58].copy_from_slice(&(phnum as u16).to_le_bytes());
    bytes[58..60].copy_from_slice(&64u16.to_le_bytes());
    bytes[60..62].copy_from_slice(&4u16.to_le_bytes());
    bytes[62..64].copy_from_slice(&3u16.to_le_bytes());
    let mut ph = phoff;
    let mut put_ph = |kind: u32, flags: u32, offset: usize, filesz: usize| {
        bytes[ph..ph + 4].copy_from_slice(&kind.to_le_bytes());
        bytes[ph + 4..ph + 8].copy_from_slice(&flags.to_le_bytes());
        bytes[ph + 8..ph + 16].copy_from_slice(&(offset as u64).to_le_bytes());
        bytes[ph + 16..ph + 24].copy_from_slice(&(offset as u64).to_le_bytes());
        bytes[ph + 24..ph + 32].copy_from_slice(&(offset as u64).to_le_bytes());
        bytes[ph + 32..ph + 40].copy_from_slice(&(filesz as u64).to_le_bytes());
        bytes[ph + 40..ph + 48].copy_from_slice(&(filesz as u64).to_le_bytes());
        bytes[ph + 48..ph + 56].copy_from_slice(&1u64.to_le_bytes());
        ph += 56;
    };
    if rx_rodata {
        put_ph(PT_LOAD, PF_R | PF_X, 0, note_off + 16);
    } else {
        put_ph(PT_LOAD, PF_R | PF_X, 0, rodata_off);
        put_ph(PT_LOAD, PF_R, rodata_off, 32);
    }
    put_ph(PT_NOTE, PF_R, note_off, 16);
    bytes[text_off..text_off + 16].copy_from_slice(&[0x90; 16]);
    bytes[rodata_off..rodata_off + 16].copy_from_slice(b"const-table-byte");
    bytes[note_off..note_off + 4].copy_from_slice(&4u32.to_le_bytes());
    bytes[shstr_off..shstr_off + shstr.len()].copy_from_slice(shstr);
    let mut sh = shoff;
    let mut put_sh = |name: u32, kind: u32, flags: u64, offset: usize, size: usize| {
        bytes[sh..sh + 4].copy_from_slice(&name.to_le_bytes());
        bytes[sh + 4..sh + 8].copy_from_slice(&kind.to_le_bytes());
        bytes[sh + 8..sh + 16].copy_from_slice(&flags.to_le_bytes());
        bytes[sh + 16..sh + 24].copy_from_slice(&(offset as u64).to_le_bytes());
        bytes[sh + 24..sh + 32].copy_from_slice(&(offset as u64).to_le_bytes());
        bytes[sh + 32..sh + 40].copy_from_slice(&(size as u64).to_le_bytes());
        sh += 64;
    };
    put_sh(0, 0, 0, 0, 0);
    put_sh(1, SHT_PROGBITS, SHF_ALLOC | SHF_EXECINSTR, text_off, 16);
    put_sh(7, SHT_PROGBITS, SHF_ALLOC, rodata_off, 16);
    put_sh(15, SHT_STRTAB, 0, shstr_off, shstr.len());
    bytes
}

/// ARM link shape (`.rodata` merged into the executable LOAD) with
/// the RX-mapped data unreadable (a memory hole over it): the scan
/// cannot examine those bytes, so the table-less module files the
/// named not-scanned gap — never verified absence — and the scan does
/// not finish for it. Readable RX bytes are examined instead (see
/// `rx_described_note_bytes_are_examined_instead_of_gapped`).
#[test]
fn rx_resident_rodata_files_a_coverage_gap_not_verified_absence() {
    let mut f = BracketFixture::new(8, false);
    std::fs::write(&f.path, rx_shaped_provider_elf(true)).unwrap();
    // The crafted `.rodata` (file 0xc0..0xd0) and note (0xd0..0xe0)
    // map through r-xp [0x1000, 0x2000) at file offset 0: the hole
    // makes both described ranges unreadable.
    f.hole = Some((0x10c0, 0x10f0));
    let outcome = f
        .run(&mut CaptureWorkBudget::default())
        .expect("an RX-rodata scan completes");
    let rows: Vec<_> = outcome
        .skipped()
        .iter()
        .filter(|skip| skip.subject == f.path.to_string_lossy())
        .collect();
    assert!(
        rows.iter()
            .any(|skip| skip.reason.contains(RX_RESIDENT_DATA_MARKER)),
        "the RX-rodata module must file the not-scanned gap: {:?}",
        outcome.skipped()
    );
    assert!(
        rows.iter()
            .all(|skip| !skip.reason.contains(NO_TABLE_FOUND_MARKER)),
        "the RX-rodata module must never claim verified absence: {rows:?}"
    );
    let module = outcome
        .modules()
        .iter()
        .find(|module| module.path == f.path.to_string_lossy())
        .expect("the provider module publishes");
    assert!(
        !module.tables_scan_finished,
        "the gap withholds scan-finished"
    );
    assert!(module.tables_decode_stopped, "the gap marks decode stopped");
}

/// x86-64 separate-code twin (`.rodata` in its own read-only LOAD):
/// pure-code RX keeps the benign verified-absence row.
#[test]
fn separate_rodata_keeps_verified_absence() {
    let mut f = BracketFixture::new(8, false);
    std::fs::write(&f.path, rx_shaped_provider_elf(false)).unwrap();
    let outcome = f
        .run(&mut CaptureWorkBudget::default())
        .expect("a separate-rodata scan completes");
    let rows: Vec<_> = outcome
        .skipped()
        .iter()
        .filter(|skip| skip.subject == f.path.to_string_lossy())
        .collect();
    assert!(
        rows.iter()
            .any(|skip| skip.reason.contains(NO_TABLE_FOUND_MARKER)),
        "the separate-rodata module keeps its no-table row: {:?}",
        outcome.skipped()
    );
    assert!(
        rows.iter()
            .all(|skip| !skip.reason.contains(RX_RESIDENT_DATA_MARKER)),
        "the separate-rodata module files no RX-data gap: {rows:?}"
    );
}

/// Merged-code scan that decodes a real table from non-executable
/// data while `.rodata` in RX is unreadable (a memory hole over
/// it): the table publishes and stays usable, but the RX bytes were
/// never examined, so the module still files the not-scanned gap and
/// the scan does not finish for it — "exactly one table" stays
/// unproven over a partially swept surface. Readable RX bytes are
/// examined instead (see `rx_mapped_const_table_is_found_not_gapped`).
#[test]
fn rx_resident_rodata_with_decoded_table_still_files_the_gap() {
    let mut f = BracketFixture::new(8, true);
    std::fs::write(&f.path, rx_shaped_provider_elf(true)).unwrap();
    f.hole = Some((0x10c0, 0x10f0));
    let outcome = f
        .run(&mut CaptureWorkBudget::default())
        .expect("a merged scan with tables completes");
    let module = outcome
        .modules()
        .iter()
        .find(|module| module.path == f.path.to_string_lossy())
        .expect("the provider module publishes");
    assert!(
        !module.tables.is_empty(),
        "the populated table must decode from non-executable data"
    );
    assert!(
        module
            .tables
            .iter()
            .all(|table| table.decoded_slot_count() > 0),
        "decoded tables stay usable beside the gap"
    );
    let rows: Vec<_> = outcome
        .skipped()
        .iter()
        .filter(|skip| skip.subject == f.path.to_string_lossy())
        .collect();
    assert!(
        rows.iter()
            .any(|skip| skip.reason.contains(RX_RESIDENT_DATA_MARKER)),
        "the merged module must file the not-scanned gap beside its tables: {:?}",
        outcome.skipped()
    );
    assert!(
        rows.iter()
            .all(|skip| !skip.reason.contains(NO_TABLE_FOUND_MARKER)),
        "the merged module must never claim verified absence: {rows:?}"
    );
    assert!(
        !module.tables_scan_finished,
        "the gap withholds scan-finished despite decoded tables"
    );
    assert!(module.tables_decode_stopped, "the gap marks decode stopped");
    assert_eq!(
        module.rx_segment_proof,
        RxSegmentProof::HoldsData,
        "the module carries its RX evidence for the backstop"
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
    let view = ProcessView::open(ProcessViewId(76), pid).expect("a view opens on the live group");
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
            &mut LeaderExitReadBudget::for_final_exit_proof()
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
    let view = ProcessView::open(ProcessViewId(77), pid)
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
    let view = ProcessView::open(ProcessViewId(78), pid).expect("a view opens on the live child");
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
    assert!(zero_read_names_exit(&view), "a proven reap names the exit");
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
    let view = crate::process::start_time_pinned_process_view_for_test(ProcessViewId(79), pid)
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
    assert!(zero_read_names_exit(&view), "a proven reap names the exit");
}

/// Tier-3 review I2: pid reuse (a start-time mismatch) is NOT an
/// exit — the current occupant is live, so the zero-byte read keeps
/// the read wording.
#[test]
fn zero_byte_snapshot_of_a_reused_pid_keeps_the_read_wording() {
    let pid = std::process::id();
    let view = crate::process::reused_process_view_for_test(ProcessViewId(80), pid)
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
        !zero_read_names_exit(&view),
        "a reused pid never names an exit"
    );
}

/// Cold-view twin: a dead leader with an exited member and a live member
/// shows empty TGID maps while the group is alive, so zero reads keep
/// the established wording — never the exit naming. The scripted zero
/// mem stands in for the exited member's per-tid reads; the pin, the
/// empty TGID maps and the live member are real.
#[test]
fn zero_byte_snapshot_of_a_live_group_with_an_exited_member_keeps_the_read_wording() {
    use crate::process::cold_view_tests::ColdLeaderSubject;
    let mut group = ColdLeaderSubject::spawn(2);
    group.leave_leader();
    group.exit_one_worker();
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
    let view =
        ProcessView::open(ProcessViewId(76), pid).expect("a cold view opens on the live group");
    assert!(view.still_the_same(), "the pin reads the live group");
    assert_eq!(
        view.original_exited(),
        Ok(false),
        "the pin proves the group alive"
    );
    let mut fixture = BracketFixture::new(8, false);
    fixture.mem.set_len(0).unwrap();
    let identity = crate::discovery::identity::FileIdentity { dev: 37, ino: 9 };
    fixture.mapped = Some((identity, identity));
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
    .expect("a live-group scan names its gaps, it does not error");
    assert!(view.still_the_same(), "the group is still alive");
    group.call_three();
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
        "the live-group zero-byte read keeps its wording: {reasons:?}"
    );
    assert!(
        reasons
            .iter()
            .all(|reason| !reason.contains("the process exited during the snapshot")),
        "a live group is never exit-worded: {reasons:?}"
    );
    assert!(
        reasons
            .iter()
            .all(|reason| !reason.contains(NO_TABLE_FOUND_MARKER)),
        "zero examined bytes claim no verified absence: {reasons:?}"
    );
}

/// Fail-closed twin: an unprovable fallback pin (`still_the_same() ==
/// false` with no start time) on a live, mapped process must not name
/// an exit — a transient stat failure or missing start time never
/// proves an exit without maps proof. Helper-level: the scan entry
/// check rejects unprovable views before any data read, so the rename
/// decision itself is the seam that keeps the read wording.
#[test]
fn zero_byte_snapshot_of_an_unprovable_live_process_keeps_the_read_wording() {
    let pid = std::process::id();
    let view = crate::process::unprovable_process_view_for_test(ProcessViewId(77), pid)
        .expect("an unprovable view opens on the live process");
    assert!(
        !view.still_the_same(),
        "the unprovable pin reads not-the-same on a live pid"
    );
    assert_ne!(
        view.original_exited(),
        Ok(true),
        "no exit is proven without a start time"
    );
    assert!(
        !std::fs::read_to_string(format!("/proc/{pid}/maps"))
            .expect("live maps are readable")
            .is_empty(),
        "the live process stays mapped"
    );
    assert!(
        !zero_read_names_exit(&view),
        "an unproven pin never names an exit without maps proof"
    );
}

/// No-table suppression, partial-read arm: a data mapping that yields
/// bytes and then hits the zero-byte stop still truncates its module —
/// the per-mapping partial row stays, but the verified-absence marker
/// must not claim a complete scan from a truncated snapshot.
#[test]
fn partial_snapshot_followed_by_a_zero_read_keeps_no_verified_absence_row() {
    let mut f = BracketFixture::new(8, false);
    let code = f
        .maps_a
        .lines()
        .find(|line| line.contains(" r-xp ") && line.contains("provider.so"))
        .expect("the fixture still maps provider code")
        .to_string();
    let data_line = f
        .maps_a
        .lines()
        .find(|line| line.contains(" rw-p ") && line.contains("provider.so"))
        .expect("the fixture still carries the rw-p range");
    let identity = data_line
        .split_once("00002000 ")
        .expect("the rw-p offset still pins the identity")
        .1;
    let huge_maps = format!("{code}\n4000-204000 rw-p 00002000 {identity}\n");
    f.maps_a = huge_maps.clone();
    f.maps_b = huge_maps;
    f.mem.set_len(0x5000).unwrap();
    let identity = crate::discovery::identity::FileIdentity { dev: 37, ino: 9 };
    f.mapped = Some((identity, identity));
    let outcome = f
        .run(&mut CaptureWorkBudget::default())
        .expect("a partial scan names its gaps, it does not error");
    let reasons: Vec<&str> = outcome
        .skipped()
        .iter()
        .map(|skip| skip.reason.as_str())
        .collect();
    assert!(
        reasons
            .iter()
            .any(|reason| reason.contains("read 4096 of 2097152 bytes")),
        "the partial zero-stop names its shortfall: {reasons:?}"
    );
    assert!(
        reasons
            .iter()
            .all(|reason| !reason.contains(NO_TABLE_FOUND_MARKER)),
        "a truncated snapshot claims no verified absence: {reasons:?}"
    );
}

#[test]
fn a_pointer_into_data_or_nowhere_rejects_the_whole_candidate() {
    let maps = parse_maps(
        b"1000-2000 r-xp 00000000 08:01 7 /lib/provider.so\n\
              2000-3000 rw-p 00001000 08:01 7 /lib/provider.so\n",
    )
    .unwrap();
    let map_index = MapIndex::new(&maps).unwrap();
    let build = |bad: u64| {
        let mut snapshot = vec![0u8; 8 + 68 * 8];
        snapshot[..8].copy_from_slice(&0x2802u64.to_ne_bytes());
        for slot in 0..68 {
            let at = 8 + slot * 8;
            snapshot[at..at + 8].copy_from_slice(&0x1500u64.to_ne_bytes());
        }
        snapshot[8..16].copy_from_slice(&bad.to_ne_bytes());
        snapshot
    };
    assert_eq!(
        detect_tables(
            &build(0x1600),
            0x2000,
            &map_index,
            &mut CaptureWorkBudget::default()
        )
        .0
        .len(),
        1
    );
    assert!(
        detect_tables(
            &build(0x2500),
            0x2000,
            &map_index,
            &mut CaptureWorkBudget::default()
        )
        .0
        .is_empty()
    ); // rw- data
    assert!(
        detect_tables(
            &build(0x9000),
            0x2000,
            &map_index,
            &mut CaptureWorkBudget::default()
        )
        .0
        .is_empty()
    ); // unmapped
    // Every slot NULL: a zeroed page is not a table.
    assert!(
        detect_tables(
            &vec![0u8; 8 + 68 * 8],
            0x2000,
            &map_index,
            &mut CaptureWorkBudget::default()
        )
        .0
        .is_empty()
    );
    // One NULL slot among live ones is legitimate evidence, not a rejection.
    let mut with_null = build(0x1600);
    with_null[16..24].copy_from_slice(&0u64.to_ne_bytes());
    let (tables, _) = detect_tables(
        &with_null,
        0x2000,
        &map_index,
        &mut CaptureWorkBudget::default(),
    );
    assert_eq!(tables[0].null_entries.len(), 1);
    assert_eq!(tables[0].entries.len(), 67);
}

#[test]
fn exact_table_addresses_keep_non_null_fields_in_canonical_order() {
    let mut snapshot = vec![0u8; 8 + 68 * 8];
    snapshot[..8].copy_from_slice(&0x2802u64.to_ne_bytes());
    snapshot[8..16].copy_from_slice(&0x1110u64.to_ne_bytes());
    snapshot[16..24].copy_from_slice(&0u64.to_ne_bytes());
    snapshot[24..32].copy_from_slice(&0x3330u64.to_ne_bytes());

    assert_eq!(
        exact_table_addresses(&snapshot, LinuxLayout::Lp64).unwrap(),
        [0x1110, 0x3330]
    );
}

#[test]
fn cgroup_shared_control_stops_actual_scan_charge() {
    let control = crate::scope::inventory_cgroup::CollectionControl::new(None);
    let checked = control.clone();
    let mut budget = CaptureWorkBudget::default();
    budget.set_collection_work(CollectionWork::new(move |_| checked.check().is_ok()));
    assert!(budget.charge(1));
    control.cancel();
    assert!(
        !budget.charge(1),
        "a stopped collection cannot continue decoded-record work"
    );
}

#[test]
fn cgroup_shared_control_stops_actual_scan_and_maps_reads() {
    let control = crate::scope::inventory_cgroup::CollectionControl::new(None);
    let checked = control.clone();
    let mut budget = CaptureWorkBudget::default();
    budget.set_collection_work(CollectionWork::new(move |_| checked.check().is_ok()));
    assert_eq!(budget.allowed_io(0, 10), 10);
    struct StopAfterRead {
        control: crate::scope::inventory_cgroup::CollectionControl,
        reads: Arc<std::sync::atomic::AtomicUsize>,
        bytes: std::io::Cursor<Vec<u8>>,
    }
    impl std::io::Read for StopAfterRead {
        fn read(&mut self, out: &mut [u8]) -> std::io::Result<usize> {
            self.reads.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
            let read = self.bytes.read(out)?;
            self.control.cancel();
            Ok(read)
        }
    }
    let reads = Arc::new(std::sync::atomic::AtomicUsize::new(0));
    let reader = StopAfterRead {
        control: control.clone(),
        reads: reads.clone(),
        bytes: std::io::Cursor::new(b"1000-2000 r-xp 00000000 08:01 7 /lib/a.so\n".to_vec()),
    };
    let result = read_maps_checked(
        reader,
        &mut budget,
        MapsReadLimits {
            max_bytes: 1024,
            max_entries: 10,
            chunk: 8,
        },
        || Some(1),
        &mut MapsReadBuffers::default(),
    );
    assert!(
        result.is_err(),
        "the production maps read loop must stop after cancellation"
    );
    assert_eq!(
        reads.load(std::sync::atomic::Ordering::SeqCst),
        1,
        "no second read after the checkpoint observes cancellation"
    );
    assert_eq!(
        budget.allowed_io(0, 10),
        0,
        "the deep scan read boundary must poll control"
    );
    assert_eq!(
        budget.allowed_capture_io(10),
        0,
        "the maps sweep read boundary must poll control"
    );
}

#[test]
fn work_budget_allows_exact_ceiling_and_rejects_overflow() {
    let mut budget = CaptureWorkBudget::with_work_ceiling(4);
    assert!(budget.charge(4));
    assert!(!budget.charge(1));
    budget.set_work_units_for_test(u64::MAX);
    assert!(!budget.charge(1));
}

#[test]
fn near_miss_field_validation_stops_at_work_ceiling() {
    let maps = parse_maps(b"1000-3000 r-xp 00000000 08:01 7 /lib/provider.so\n").unwrap();
    let map_index = MapIndex::new(&maps).unwrap();
    let mut snapshot = vec![0u8; 8 + 104 * 8];
    snapshot[..8].copy_from_slice(&0x0203u64.to_ne_bytes());
    for slot in 0..104 {
        let at = 8 + slot * 8;
        snapshot[at..at + 8].copy_from_slice(&0x1500u64.to_ne_bytes());
    }
    snapshot[8 + 103 * 8..8 + 104 * 8].copy_from_slice(&0x9000u64.to_ne_bytes());
    let mut budget = CaptureWorkBudget::with_work_ceiling(104);
    let (tables, skipped) = detect_tables(&snapshot, 0x7000, &map_index, &mut budget);
    assert!(tables.is_empty());
    assert_eq!(skipped, vec![WORK_CEILING_REASON]);
}

#[test]
fn taking_an_empty_stop_does_not_hide_a_later_work_stop() {
    let mut budget = CaptureWorkBudget::with_work_ceiling(0);
    assert_eq!(budget.take_scan_stop_reason(), None);
    assert!(!budget.charge(1));
    assert_eq!(budget.take_scan_stop_reason(), Some(WORK_CEILING_REASON));
    assert_eq!(budget.take_scan_stop_reason(), None);
}

/// Synthetic ELF64 with `e_phnum == PN_XNUM` (the real count
/// rides section 0's `sh_info`) but a zero `e_phentsize`: the
/// byte cap computes 0 while the count stays billion-scale.
fn write_zero_phentsize_xnum_elf(path: &std::path::Path) {
    let mut header = [0u8; 64];
    header[0..4].copy_from_slice(b"\x7fELF");
    header[4] = 2;
    header[5] = 1;
    header[6] = 1;
    header[16..18].copy_from_slice(&2u16.to_le_bytes());
    header[18..20].copy_from_slice(&62u16.to_le_bytes());
    header[20..24].copy_from_slice(&1u32.to_le_bytes());
    header[32..40].copy_from_slice(&128u64.to_le_bytes());
    header[40..48].copy_from_slice(&64u64.to_le_bytes());
    header[52..54].copy_from_slice(&64u16.to_le_bytes());
    header[54..56].copy_from_slice(&0u16.to_le_bytes());
    header[56..58].copy_from_slice(&0xffffu16.to_le_bytes());
    header[58..60].copy_from_slice(&64u16.to_le_bytes());
    let mut section0 = [0u8; 64];
    section0[44..48].copy_from_slice(&u32::MAX.to_le_bytes());
    let mut bytes = header.to_vec();
    bytes.extend_from_slice(&section0);
    std::fs::write(path, bytes).unwrap();
}

#[test]
fn zero_phentsize_xnum_does_not_stop_scan_pass_for_later_providers() {
    let dir = tempfile::tempdir().unwrap();
    let crafted_path = dir.path().join("zero-phentsize.so");
    write_zero_phentsize_xnum_elf(&crafted_path);
    let crafted = File::open(&crafted_path).unwrap();
    let sound_path = dir.path().join("sound.so");
    std::fs::copy("/bin/sh", &sound_path).unwrap();
    let sound = File::open(&sound_path).unwrap();
    let mut budget = CaptureWorkBudget::default();
    let first = read_raw_scan_facts_budgeted(&crafted, &[], &mut budget);
    assert!(
        first.is_err(),
        "the crafted file is refused as its own file"
    );
    assert_eq!(
        budget.stopped_reason(),
        None,
        "a corrupt file must not stop the pass"
    );
    let second = read_raw_scan_facts_budgeted(&sound, &[], &mut budget);
    assert!(second.is_ok(), "later providers still scan: {second:?}");
}

#[test]
fn deadline_polling_uses_the_local_window_boundary_after_variable_work() {
    let maps = parse_maps(b"1000-3000 r-xp 00000000 08:01 7 /lib/provider.so\n").unwrap();
    let map_index = MapIndex::new(&maps).unwrap();
    let second_offset = 4095 * WORD;
    let mut snapshot = vec![0u8; second_offset + 8 + 104 * WORD];
    for offset in [0, second_offset] {
        snapshot[offset..offset + 8].copy_from_slice(&0x0203u64.to_ne_bytes());
        for slot in 0..104 {
            let at = offset + 8 + slot * WORD;
            snapshot[at..at + WORD].copy_from_slice(&0x1500u64.to_ne_bytes());
        }
    }
    let mut budget = CaptureWorkBudget::default();
    budget.set_deadline(Some(10));
    let mut polls = 0;
    let (tables, skipped) = detect_tables_with_clock(
        LinuxLayout::Lp64,
        &snapshot,
        0x7000,
        &map_index,
        &mut budget,
        None,
        &[],
        || {
            polls += 1;
            Some(if polls == 1 { 0 } else { 10 })
        },
    );
    assert_eq!(polls, 2, "initial and next local 4096-window boundary");
    assert!(
        tables
            .iter()
            .any(|table| table.address == 0x7000 + second_offset as u64)
    );
    assert_eq!(skipped, vec![SCAN_DEADLINE_REASON]);
}

#[test]
fn maps_reader_distinguishes_eof_byte_entry_io_and_deadline_bounds() {
    use std::io::Cursor;

    let run = |input: &[u8], max_bytes, max_entries, total_bytes, clock: Vec<Option<u64>>| {
        let mut budget = CaptureWorkBudget::new(ScanLimits {
            per_object_bytes: u64::MAX,
            total_bytes,
        });
        budget.set_deadline(Some(5));
        let mut clock = clock.into_iter();
        read_maps_with_limits(
            Cursor::new(input),
            &mut budget,
            max_bytes,
            max_entries,
            4,
            || clock.next().unwrap_or(Some(0)),
        )
        .unwrap()
    };

    let (_, reasons) = run(b"aa\nbb\n", 6, 10, 100, vec![Some(0), Some(0), Some(0)]);
    assert!(
        reasons.is_empty(),
        "exact EOF is not a byte cut: {reasons:?}"
    );

    let (bytes, reasons) = run(b"aa\nbb\n", 5, 10, 100, vec![Some(0), Some(0), Some(0)]);
    assert_eq!(bytes, b"aa\n");
    assert!(reasons.contains(&MAPS_CEILING_REASON));

    let (bytes, reasons) = run(b"aa\nbb\n", 100, 1, 100, vec![Some(0), Some(0), Some(0)]);
    assert_eq!(bytes, b"aa\n");
    assert!(reasons.contains(&MAPS_ENTRY_CEILING_REASON));

    let (bytes, reasons) = run(b"aa\nbb\n", 100, 10, 3, vec![Some(0), Some(0), Some(0)]);
    assert_eq!(bytes, b"aa\n");
    assert!(reasons.contains(&IO_CEILING_REASON));

    let (bytes, reasons) = run(b"aa\nbb\n", 5, 1, 100, vec![Some(0), Some(0), Some(10)]);
    assert_eq!(bytes, b"aa\n");
    assert!(reasons.contains(&MAPS_CEILING_REASON));
    assert!(reasons.contains(&MAPS_ENTRY_CEILING_REASON));
}

#[test]
fn budgeted_elf_reader_never_overspends_or_reads_after_deadline() {
    let short = tempfile::tempfile().unwrap();
    short.set_len(8).unwrap();
    let mut budget = CaptureWorkBudget::new(ScanLimits {
        per_object_bytes: 8,
        total_bytes: 7,
    });
    let mut requests = Vec::new();
    let error = read_elf_snapshot_with(
        &short,
        &mut budget,
        |_| None,
        |file, bytes, offset| {
            requests.push(bytes.len());
            file.read_at(bytes, offset)
        },
    )
    .unwrap_err();
    assert!(error.contains(IO_CEILING_REASON), "{error}");
    assert_eq!(
        requests,
        [7],
        "the underlying reader sees only admitted bytes"
    );
    assert_eq!(budget.attempted_io_bytes(), 7);

    let mut budget = CaptureWorkBudget::default();
    let mut reads = 0;
    let error = read_elf_snapshot_with(
        &short,
        &mut budget,
        |_| Some(SCAN_DEADLINE_REASON),
        |file, bytes, offset| {
            reads += 1;
            file.read_at(bytes, offset)
        },
    )
    .unwrap_err();
    assert!(error.contains(SCAN_DEADLINE_REASON), "{error}");
    assert_eq!(
        reads, 0,
        "an expired deadline refuses before the first read"
    );
    assert_eq!(budget.attempted_io_bytes(), 0);

    let long = tempfile::tempfile().unwrap();
    long.set_len((READ_CHUNK + 1) as u64).unwrap();
    let mut budget = CaptureWorkBudget::default();
    let mut polls = 0;
    let mut reads = 0;
    let error = read_elf_snapshot_with(
        &long,
        &mut budget,
        |_| {
            polls += 1;
            (polls == 2).then_some(SCAN_DEADLINE_REASON)
        },
        |file, bytes, offset| {
            reads += 1;
            file.read_at(bytes, offset)
        },
    )
    .unwrap_err();
    assert!(error.contains(SCAN_DEADLINE_REASON), "{error}");
    assert_eq!(polls, 2);
    assert_eq!(reads, 1, "expiry between chunks prevents the next read");
    assert_eq!(budget.attempted_io_bytes(), READ_CHUNK as u64);
}

#[test]
fn maps_reader_trims_incomplete_lines_on_deadline_and_clock_failure() {
    use std::io::Cursor;

    for (clock, reason) in [
        (vec![Some(0), Some(10)], SCAN_DEADLINE_REASON),
        (vec![Some(0), None], SCAN_CLOCK_REASON),
    ] {
        let mut budget = CaptureWorkBudget::new(ScanLimits::default());
        budget.set_deadline(Some(5));
        let mut clock = clock.into_iter();
        let (bytes, reasons) =
            read_maps_with_limits(Cursor::new(b"aa\nbb\n"), &mut budget, 100, 10, 4, || {
                clock.next().unwrap_or(Some(0))
            })
            .unwrap();
        assert_eq!(bytes, b"aa\n");
        assert!(reasons.contains(&reason), "{reasons:?}");
    }
}

/// Task 11 fix round 2 (csf_ce5962b root closure): the live engine's
/// per-record snapshot is refused whole — never trimmed — at the byte,
/// entry, and total-I/O ceilings and at the batch deadline; an already
/// expired deadline refuses before a byte is read, on every read of the
/// stopped batch, not only the once the reader reports it.
#[test]
fn live_maps_snapshot_is_refused_whole_at_every_bound() {
    use std::io::Cursor;

    let line: &[u8] = b"7f0000000000-7f0000001000 r-xp 00000000 08:01 12345 /opt/p.so\n";
    let snapshot = |budget: &mut CaptureWorkBudget, input: &[u8], clock: Vec<Option<u64>>| {
        let mut clock = clock.into_iter();
        read_maps_or_refuse(Cursor::new(input), budget, || {
            clock.next().unwrap_or(Some(0))
        })
    };

    // Lines long enough that the byte ceiling lands before the entry ceiling.
    let long_line = [&line[..line.len() - 1], &[b'p'; 64][..], b"\n"].concat();
    let oversized =
        long_line.repeat(usize::try_from(MAX_MAPS_BYTES).unwrap() / long_line.len() + 1);
    assert!(u64::try_from(oversized.len()).unwrap() > MAX_MAPS_BYTES);
    let mut budget = CaptureWorkBudget::default();
    assert_eq!(
        snapshot(&mut budget, &oversized, vec![]).err(),
        Some(MAPS_CEILING_REASON.into()),
        "one byte over the byte ceiling is refused, not trimmed"
    );

    let short_line: &[u8] = b"0-1 ---p 0 0:0 0\n";
    let mut budget = CaptureWorkBudget::default();
    assert_eq!(
        snapshot(&mut budget, &short_line.repeat(MAX_MAP_ENTRIES + 1), vec![]).err(),
        Some(MAPS_ENTRY_CEILING_REASON.into()),
        "one entry over the entry ceiling is refused, not trimmed"
    );

    let mut budget = CaptureWorkBudget::new(ScanLimits {
        per_object_bytes: u64::MAX,
        total_bytes: 8,
    });
    assert_eq!(
        snapshot(&mut budget, &line.repeat(2), vec![]).err(),
        Some(IO_CEILING_REASON.into()),
        "the capture's total-I/O ceiling refuses the snapshot"
    );

    let mut budget = CaptureWorkBudget::default();
    budget.set_deadline(Some(5));
    assert_eq!(
        snapshot(
            &mut budget,
            &line.repeat(2),
            vec![Some(0), Some(0), Some(10)]
        )
        .err(),
        Some(SCAN_DEADLINE_REASON.into()),
        "a deadline reached during the read refuses the snapshot"
    );

    let mut budget = CaptureWorkBudget::default();
    budget.set_deadline(Some(5));
    for attempt in 1..=2 {
        assert_eq!(
            snapshot(&mut budget, line, vec![Some(10)]).err(),
            Some(SCAN_DEADLINE_REASON.into()),
            "read {attempt} of a stopped batch is refused"
        );
        assert_eq!(
            budget.attempted_io_bytes(),
            0,
            "read {attempt} read nothing"
        );
    }

    let mut budget = CaptureWorkBudget::default();
    let entries = snapshot(&mut budget, line, vec![]).unwrap();
    assert_eq!(entries.len(), 1);
    assert_eq!(
        budget.attempted_io_bytes(),
        u64::try_from(line.len()).unwrap(),
        "a complete snapshot is charged to the capture's I/O total"
    );
}

/// The buffer-reusing maps read returns exactly what the fresh-buffer
/// read returns: the same entries on success, the same refusal at the
/// byte, entry and total-I/O ceilings and at the batch deadline
/// (including an already-expired one), and the same I/O charge. One
/// shared buffer serves every case in sequence, including a small read
/// right after the oversized one, so cross-read reuse is covered too.
#[test]
fn reused_maps_buffers_match_fresh_reads_at_every_ceiling() {
    use std::io::Cursor;

    enum BudgetKind {
        Default,
        CappedTotal(u64),
        Deadline(u64),
    }
    fn make_budget(kind: &BudgetKind) -> CaptureWorkBudget {
        match *kind {
            BudgetKind::Default => CaptureWorkBudget::default(),
            BudgetKind::CappedTotal(total_bytes) => CaptureWorkBudget::new(ScanLimits {
                per_object_bytes: u64::MAX,
                total_bytes,
            }),
            BudgetKind::Deadline(at) => {
                let mut budget = CaptureWorkBudget::default();
                budget.set_deadline(Some(at));
                budget
            }
        }
    }

    let line: &[u8] = b"7f0000000000-7f0000001000 r-xp 00000000 08:01 12345 /opt/p.so\n";
    let long_line = [&line[..line.len() - 1], &[b'p'; 64][..], b"\n"].concat();
    let oversized =
        long_line.repeat(usize::try_from(MAX_MAPS_BYTES).unwrap() / long_line.len() + 1);
    assert!(u64::try_from(oversized.len()).unwrap() > MAX_MAPS_BYTES);
    let short_line: &[u8] = b"0-1 ---p 0 0:0 0\n";
    let many_entries = short_line.repeat(MAX_MAP_ENTRIES + 1);
    let two_lines = line.repeat(2);

    struct Case<'a> {
        name: &'static str,
        input: &'a [u8],
        kind: BudgetKind,
        script: Vec<Option<u64>>,
    }
    let cases = vec![
        Case {
            name: "complete",
            input: line,
            kind: BudgetKind::Default,
            script: vec![],
        },
        Case {
            name: "byte ceiling",
            input: &oversized,
            kind: BudgetKind::Default,
            script: vec![],
        },
        Case {
            name: "complete after oversized",
            input: line,
            kind: BudgetKind::Default,
            script: vec![],
        },
        Case {
            name: "entry ceiling",
            input: &many_entries,
            kind: BudgetKind::Default,
            script: vec![],
        },
        Case {
            name: "total-I/O ceiling",
            input: &two_lines,
            kind: BudgetKind::CappedTotal(8),
            script: vec![],
        },
        Case {
            name: "deadline during read",
            input: &two_lines,
            kind: BudgetKind::Deadline(5),
            script: vec![Some(0), Some(0), Some(10)],
        },
        Case {
            name: "expired deadline",
            input: line,
            kind: BudgetKind::Deadline(5),
            script: vec![Some(10)],
        },
    ];

    let mut bufs = MapsReadBuffers::default();
    for case in &cases {
        let mut fresh_budget = make_budget(&case.kind);
        let mut fresh_clock = case.script.clone().into_iter();
        let fresh = read_maps_or_refuse(Cursor::new(case.input), &mut fresh_budget, || {
            fresh_clock.next().unwrap_or(Some(0))
        });
        let fresh_io = fresh_budget.attempted_io_bytes();

        let mut reused_budget = make_budget(&case.kind);
        let mut reused_clock = case.script.clone().into_iter();
        let reused = read_maps_or_refuse_with_buffers(
            Cursor::new(case.input),
            &mut reused_budget,
            || reused_clock.next().unwrap_or(Some(0)),
            &mut bufs,
        );
        let reused_io = reused_budget.attempted_io_bytes();

        assert_eq!(
            reused, fresh,
            "{}: the reused-buffer read differs from the fresh read",
            case.name
        );
        assert_eq!(
            reused_io, fresh_io,
            "{}: the reused-buffer read charges different I/O",
            case.name
        );
    }
}

/// A maps buffer reused across reads is truncated between them: the
/// second read sees only its own bytes, and neither allocation grows.
/// (Mutation: dropping the truncate makes the short read return the
/// long one's entries plus its own.)
#[test]
fn reused_maps_buffer_is_truncated_between_reads() {
    use std::io::Cursor;

    let long: &[u8] = b"7f0000000000-7f0000001000 r-xp 00000000 08:01 11 /a.so\n7f0000001000-7f0000002000 r--p 00001000 08:01 11 /a.so\n7f0000002000-7f0000003000 rw-p 00002000 00:00 0\n";
    let short: &[u8] = b"400000-401000 r-xp 00000000 08:01 22 /b\n";

    let mut bufs = MapsReadBuffers::default();
    let mut budget = CaptureWorkBudget::default();
    let first =
        read_maps_or_refuse_with_buffers(Cursor::new(long), &mut budget, || Some(0), &mut bufs)
            .unwrap();
    assert_eq!(first.len(), 3);
    let (bytes_cap, chunk_cap) = (bufs.bytes.capacity(), bufs.chunk.capacity());

    let mut budget = CaptureWorkBudget::default();
    let second =
        read_maps_or_refuse_with_buffers(Cursor::new(short), &mut budget, || Some(0), &mut bufs)
            .unwrap();

    let mut budget = CaptureWorkBudget::default();
    let fresh = read_maps_or_refuse(Cursor::new(short), &mut budget, || Some(0)).unwrap();
    assert_eq!(
        second, fresh,
        "the reused buffer leaked the previous read into this one"
    );
    assert_eq!(second.len(), 1);
    assert_eq!(
        bufs.bytes.capacity(),
        bytes_cap,
        "the bytes buffer reallocated between reads"
    );
    assert_eq!(
        bufs.chunk.capacity(),
        chunk_cap,
        "the chunk buffer reallocated between reads"
    );
}

/// Heap allocations per 1,000 maps reads, fresh vs reused buffers (C7
/// A2 measurement; the counter is per thread, so this runs in the
/// default suite; `--nocapture` prints the counts). Counts the
/// byte-read level only, so the delta is exactly the scratch reuse;
/// parsing allocates identically on identical bytes. The reused
/// buffers allocate once each, on the first read, and never again.
#[test]
fn maps_reuse_allocation_count_per_thousand_reads() {
    use std::io::Cursor;

    let line: &[u8] = b"7f0000000000-7f0000001000 r-xp 00000000 08:01 12345 /opt/p.so\n";
    let input = line.repeat(40);
    let read_fresh = || {
        let mut budget = CaptureWorkBudget::default();
        let (bytes, reasons) = read_maps_with_limits(
            Cursor::new(input.as_slice()),
            &mut budget,
            MAX_MAPS_BYTES,
            MAX_MAP_ENTRIES,
            64 * 1024,
            || Some(0),
        )
        .unwrap();
        assert!(reasons.is_empty());
        assert_eq!(bytes.len(), input.len());
    };
    let (_, fresh_allocs, fresh_bytes) = crate::test_alloc::count_allocs_during(|| {
        for _ in 0..1000 {
            read_fresh();
        }
    });

    let mut bufs = MapsReadBuffers::default();
    let (_, reused_allocs, reused_bytes) = crate::test_alloc::count_allocs_during(|| {
        for _ in 0..1000 {
            let mut budget = CaptureWorkBudget::default();
            let reasons = read_maps_bytes_with_buffers(
                Cursor::new(input.as_slice()),
                &mut budget,
                MAX_MAPS_BYTES,
                MAX_MAP_ENTRIES,
                64 * 1024,
                || Some(0),
                &mut bufs,
            )
            .unwrap();
            assert!(reasons.is_empty());
            assert_eq!(bufs.bytes.len(), input.len());
        }
    });

    println!("fresh per 1000 reads: {fresh_allocs} allocs, {fresh_bytes} bytes");
    println!("reused per 1000 reads: {reused_allocs} allocs, {reused_bytes} bytes");
    assert!(
        fresh_allocs >= 2000,
        "a fresh read allocates its bytes and its chunk: {fresh_allocs}"
    );
    assert!(
        reused_allocs <= 2,
        "reused buffers allocate only on the first read: {reused_allocs}"
    );
}

/// Indicative wall time per 1,000 maps reads, fresh vs reused buffers
/// (a criterion-free loop, not a benchmark; run single-threaded:
/// `test -- --ignored maps_reuse_timing --test-threads=1 --nocapture`).
#[test]
#[ignore = "manual: indicative maps-reuse timing loop, no pass/fail bar; run by hand single-threaded"]
fn maps_reuse_timing_per_thousand_reads() {
    use std::io::Cursor;
    use std::time::Instant;

    let line: &[u8] = b"7f0000000000-7f0000001000 r-xp 00000000 08:01 12345 /opt/p.so\n";
    let input = line.repeat(40);
    let fresh_once = || {
        let mut budget = CaptureWorkBudget::default();
        let (bytes, _) = read_maps_with_limits(
            Cursor::new(input.as_slice()),
            &mut budget,
            MAX_MAPS_BYTES,
            MAX_MAP_ENTRIES,
            64 * 1024,
            || Some(0),
        )
        .unwrap();
        assert_eq!(bytes.len(), input.len());
    };
    fresh_once();
    let start = Instant::now();
    for _ in 0..1000 {
        fresh_once();
    }
    let fresh = start.elapsed();

    let mut bufs = MapsReadBuffers::default();
    let start = Instant::now();
    for _ in 0..1000 {
        let mut budget = CaptureWorkBudget::default();
        let reasons = read_maps_bytes_with_buffers(
            Cursor::new(input.as_slice()),
            &mut budget,
            MAX_MAPS_BYTES,
            MAX_MAP_ENTRIES,
            64 * 1024,
            || Some(0),
            &mut bufs,
        )
        .unwrap();
        assert!(reasons.is_empty());
        assert_eq!(bufs.bytes.len(), input.len());
    }
    let reused = start.elapsed();

    println!(
        "fresh per 1000 reads: {fresh:?} ({:.1} ns/read)",
        fresh.as_nanos() as f64 / 1000.0
    );
    println!(
        "reused per 1000 reads: {reused:?} ({:.1} ns/read)",
        reused.as_nanos() as f64 / 1000.0
    );
}

#[derive(Debug)]
enum ReaderStep {
    Bytes(Vec<u8>),
    Error(std::io::ErrorKind),
    Eof,
}

#[derive(Debug)]
struct RecordingReader {
    steps: std::collections::VecDeque<ReaderStep>,
    requests: Vec<usize>,
}

impl RecordingReader {
    fn new(steps: impl IntoIterator<Item = ReaderStep>) -> Self {
        Self {
            steps: steps.into_iter().collect(),
            requests: Vec::new(),
        }
    }
}

impl Read for &mut RecordingReader {
    fn read(&mut self, buffer: &mut [u8]) -> std::io::Result<usize> {
        self.requests.push(buffer.len());
        match self.steps.pop_front().unwrap_or(ReaderStep::Eof) {
            ReaderStep::Bytes(bytes) => {
                assert!(bytes.len() <= buffer.len());
                buffer[..bytes.len()].copy_from_slice(&bytes);
                Ok(bytes.len())
            }
            ReaderStep::Error(kind) => Err(std::io::Error::from(kind)),
            ReaderStep::Eof => Ok(0),
        }
    }
}

/// The learned-pin retry total covers one full per-operation
/// proof allowance per bounded re-proof operation: the mountinfo
/// table cap plus the per-operation allowance the pin-time maps
/// probe actually reads under (not the ordinary maps scanner's
/// byte cap) plus EOF-lookahead margin. Every pass then offers
/// each operation the same range as the initial pass, so the
/// shared total never binds before the per-operation caps and a
/// retry never cuts a proof the initial pin completes.
#[test]
fn learned_retry_total_covers_each_operation_proof_range() {
    assert_eq!(
        LEARNED_RETRY_TOTAL_IO_BYTES,
        MAX_MOUNTINFO_BYTES
            .saturating_add(ScanLimits::default().per_object_bytes)
            .saturating_add(READ_CHUNK as u64),
        "the retry total derives from the caps its operations use"
    );
}

#[test]
fn mountinfo_reader_proves_eof_at_the_exact_byte_cap_and_refuses_excess() {
    let mut exact = RecordingReader::new([ReaderStep::Bytes(b"abc\n".to_vec()), ReaderStep::Eof]);
    let mut budget = CaptureWorkBudget::new(ScanLimits {
        per_object_bytes: 4,
        total_bytes: 5,
    });
    assert_eq!(
        read_mountinfo_with(&mut exact, &mut budget, 8, |_| None).unwrap(),
        "abc\n"
    );
    assert_eq!(exact.requests, [5, 1], "the final request is EOF lookahead");
    assert_eq!(budget.attempted_io_bytes(), 4);

    // The per-object leg binds the table: one byte past it refuses
    // with the excess byte charged (controller ruling 18:58, A —
    // the bound is min(per_object, 64 MiB), never raised).
    let mut excess = RecordingReader::new([ReaderStep::Bytes(b"abc\nx".to_vec())]);
    let mut budget = CaptureWorkBudget::new(ScanLimits {
        per_object_bytes: 4,
        total_bytes: 5,
    });
    assert_eq!(
        read_mountinfo_with(&mut excess, &mut budget, 8, |_| None).unwrap_err(),
        MOUNTINFO_CEILING_REASON
    );
    assert_eq!(excess.requests, [5]);
    assert_eq!(budget.attempted_io_bytes(), 5, "the excess byte is charged");

    // Past the absolute byte cap, the read refuses with the excess
    // byte charged. Eight full 8 MiB reads fill the cap; the ninth
    // single byte trips it.
    let mut steps = Vec::new();
    for _ in 0..8 {
        steps.push(ReaderStep::Bytes(vec![b'x'; 8 << 20]));
    }
    steps.push(ReaderStep::Bytes(vec![b'x'; 1]));
    let mut excess = RecordingReader::new(steps);
    let mut budget = CaptureWorkBudget::new(ScanLimits {
        per_object_bytes: u64::MAX,
        total_bytes: u64::MAX,
    });
    assert_eq!(
        read_mountinfo_with(&mut excess, &mut budget, 8 << 20, |_| None).unwrap_err(),
        MOUNTINFO_CEILING_REASON
    );
    let mut want_requests = vec![8 << 20; 8];
    want_requests.push(1);
    assert_eq!(excess.requests, want_requests, "the 9-read shape is exact");
    assert_eq!(
        budget.attempted_io_bytes(),
        MAX_MOUNTINFO_BYTES + 1,
        "the excess byte is charged"
    );
    assert_eq!(
        excess.requests,
        [vec![8 << 20; 8], vec![1]].concat(),
        "eight full reads fill the absolute cap and the ninth probes one byte"
    );
}

/// Twin (A): a zero per-object leg admits nothing — the mountinfo
/// read refuses with the ceiling reason without reading.
/// Serves a byte stream in whatever request sizes the reader asks
/// for, recording each request (a file position that persists across
/// passes, like a parked table fd).
struct StreamReader {
    data: Vec<u8>,
    at: usize,
    requests: Vec<usize>,
}

impl Read for &mut StreamReader {
    fn read(&mut self, buffer: &mut [u8]) -> std::io::Result<usize> {
        self.requests.push(buffer.len());
        let read = buffer.len().min(self.data.len() - self.at);
        buffer[..read].copy_from_slice(&self.data[self.at..self.at + read]);
        self.at += read;
        Ok(read)
    }
}

/// Resumable twin of the per-object leg (INV-2): a table larger than
/// the leg parks after the leg plus its probe byte, resumes from the
/// parked bytes each pass, and converges to the one-shot table. Each
/// pass's typed record is (requests, attempted bytes, parked bytes,
/// line work) and the whole table is exact.
#[test]
fn mountinfo_resumable_reader_parks_each_pass_and_converges_to_the_one_shot_table() {
    let table: Vec<u8> = (0..5)
        .flat_map(|line| format!("{line:02} 1 8:1 / /m rw\n").into_bytes())
        .collect();
    assert_eq!(table.len(), 85, "five 17-byte rows");
    let roomy = ScanLimits {
        per_object_bytes: u64::MAX,
        total_bytes: u64::MAX,
    };
    let mut reference = StreamReader {
        data: table.clone(),
        at: 0,
        requests: Vec::new(),
    };
    let one_shot = read_mountinfo_with(
        &mut reference,
        &mut CaptureWorkBudget::new(roomy),
        8,
        |_| None,
    )
    .unwrap();
    let mut reader = StreamReader {
        data: table,
        at: 0,
        requests: Vec::new(),
    };
    let mut progress = MountinfoProgress::default();
    let mut passes = Vec::new();
    let text = loop {
        assert!(passes.len() < 8, "the read converges: {passes:?}");
        let mut budget = CaptureWorkBudget::new(ScanLimits {
            per_object_bytes: 16,
            total_bytes: u64::MAX,
        });
        reader.requests.clear();
        let step =
            read_mountinfo_resumable_with(&mut reader, &mut budget, 8, |_| None, &mut progress)
                .unwrap();
        let line_work = budget.work_units_count() - reader.requests.len() as u64;
        passes.push((
            reader.requests.clone(),
            budget.attempted_io_bytes(),
            progress.bytes_read(),
            line_work,
        ));
        match step {
            MountinfoStep::Complete(text) => break text,
            MountinfoStep::LegReached => {}
            MountinfoStep::Stopped(reason) => panic!("a roomy pass never stops: {reason}"),
        }
    };
    assert_eq!(
        text, one_shot,
        "the resumed table equals the one-shot table"
    );
    assert_eq!(
        passes,
        vec![
            (vec![8, 8, 1], 17, 17, 1),
            (vec![8, 8, 1], 17, 34, 1),
            (vec![8, 8, 1], 17, 51, 1),
            (vec![8, 8, 1], 17, 68, 1),
            (vec![8, 8, 1], 17, 85, 1),
            (vec![8], 0, 0, 0),
        ],
        "each pass reads its leg plus one probe byte and parks"
    );
}

/// Healable-stop class (INV-2, controller ruling N4): a resumable pass
/// cut short by its budget keeps every byte the fd returned and stops
/// with a typed [`MountinfoStep::Stopped`]; a roomy next pass resumes
/// from those bytes and converges to the whole table. One site per
/// stop: the I/O ceiling, the deadline, the read's work charge and the
/// line-work charge after a read. Each record is (step, parked bytes,
/// line work) and the resumed text is exact.
#[test]
fn mountinfo_resumable_reader_keeps_its_progress_across_every_healable_stop() {
    let table: Vec<u8> = (0..5)
        .flat_map(|line| format!("{line:02} 1 8:1 / /m rw\n").into_bytes())
        .collect();
    let roomy = || {
        CaptureWorkBudget::new(ScanLimits {
            per_object_bytes: u64::MAX,
            total_bytes: u64::MAX,
        })
    };
    let stopped = |step: MountinfoStep| match step {
        MountinfoStep::Stopped(reason) => reason,
        other => panic!("a healable stop parks, never {other:?}"),
    };
    // (site, pass-1 budget, pass-1 deadline trip on call N, expected
    // reason, parked bytes after pass 1, line work charged in pass 1)
    let io_budget = || {
        CaptureWorkBudget::new(ScanLimits {
            per_object_bytes: u64::MAX,
            total_bytes: 10,
        })
    };
    let work_budget = |ceiling| {
        let mut budget = roomy();
        budget.set_work_ceiling_for_test(ceiling);
        budget
    };
    type Site = (
        &'static str,
        CaptureWorkBudget,
        Option<u32>,
        &'static str,
        u64,
        u64,
    );
    let sites: Vec<Site> = vec![
        ("io ceiling", io_budget(), None, IO_CEILING_REASON, 10, 1),
        ("deadline", roomy(), Some(2), SCAN_DEADLINE_REASON, 8, 1),
        (
            "read charge",
            work_budget(0),
            None,
            WORK_CEILING_REASON,
            0,
            0,
        ),
        (
            "line charge",
            work_budget(1),
            None,
            WORK_CEILING_REASON,
            8,
            0,
        ),
    ];
    for (site, mut budget, trip, reason, parked, line_work) in sites {
        let mut reader = StreamReader {
            data: table.clone(),
            at: 0,
            requests: Vec::new(),
        };
        let mut progress = MountinfoProgress::default();
        let mut calls = 0u32;
        let step = read_mountinfo_resumable_with(
            &mut reader,
            &mut budget,
            8,
            |_| {
                calls += 1;
                (trip == Some(calls)).then_some(SCAN_DEADLINE_REASON)
            },
            &mut progress,
        )
        .unwrap_or_else(|error| panic!("{site}: a healable stop never refuses: {error}"));
        let work = budget.work_units_count();
        let reads = reader.requests.len() as u64;
        assert_eq!(
            (
                stopped(step).as_str(),
                progress.bytes_read(),
                work.saturating_sub(reads)
            ),
            (reason, parked, line_work),
            "{site}: pass 1 stops, keeps its bytes and charges its lines"
        );
        assert_eq!(reader.at as u64, parked, "{site}: every byte read is kept");
        let mut resume = roomy();
        reader.requests.clear();
        let step =
            read_mountinfo_resumable_with(&mut reader, &mut resume, 8, |_| None, &mut progress)
                .unwrap();
        let resumed_lines = resume.work_units_count() - reader.requests.len() as u64;
        assert_eq!(
            step,
            MountinfoStep::Complete(String::from_utf8(table.clone()).unwrap()),
            "{site}: the resumed read is the whole table, no byte skipped or repeated"
        );
        assert_eq!(
            line_work + resumed_lines,
            5,
            "{site}: every line is charged exactly once across the passes"
        );
    }
}

/// The owed-line site at EOF: a stop that hits the line charge on the
/// final chunk leaves those lines owed, and the resuming pass, which
/// reads only EOF, charges them before it publishes the table.
#[test]
fn mountinfo_resumable_reader_charges_owed_lines_at_eof() {
    let table = b"00 1 8:1 / /m rw\n".to_vec();
    let mut reader = StreamReader {
        data: table.clone(),
        at: 0,
        requests: Vec::new(),
    };
    let mut budget = CaptureWorkBudget::new(ScanLimits {
        per_object_bytes: u64::MAX,
        total_bytes: u64::MAX,
    });
    budget.set_work_ceiling_for_test(1);
    let mut progress = MountinfoProgress::default();
    let step = read_mountinfo_resumable_with(&mut reader, &mut budget, 64, |_| None, &mut progress)
        .unwrap();
    assert_eq!(step, MountinfoStep::Stopped(WORK_CEILING_REASON.into()));
    assert_eq!(progress.bytes_read(), table.len() as u64);
    assert_eq!(
        (
            progress.newline_count,
            progress.observed_lines,
            progress.pending_lines,
            progress.chunk_newlines,
            progress.lines_charged,
        ),
        (1, 0, 1, 0, 0),
        "a failed drain folds its scanned newline and parks the uncharged line"
    );
    let mut resume = CaptureWorkBudget::new(ScanLimits {
        per_object_bytes: u64::MAX,
        total_bytes: u64::MAX,
    });
    reader.requests.clear();
    let step = read_mountinfo_resumable_with(&mut reader, &mut resume, 64, |_| None, &mut progress)
        .unwrap();
    assert_eq!(reader.requests, vec![64], "the resume reads only EOF");
    assert_eq!(
        step,
        MountinfoStep::Complete(String::from_utf8(table).unwrap())
    );
    assert_eq!(
        resume.work_units_count(),
        2,
        "one read charge plus the one owed line"
    );
}

/// A drain stopped inside its remainder strides folds the paid
/// charges and every scanned newline, parks the uncharged remainder
/// and the byte meter untouched, and reports the stop: seventy
/// counted lines under a 64 ceiling pay one stride and owe six.
#[test]
fn mountinfo_drain_folds_paid_charges_when_its_strides_stop() {
    let mut progress = MountinfoProgress {
        table: b"a\n".to_vec(),
        observed_lines: 0,
        newline_count: 0,
        encoding: MountinfoUtf8::default(),
        scanned: 2,
        pending_lines: 70,
        byte_stride_used: 8000,
        lines_charged: 0,
        chunk_newlines: 70,
    };
    let mut budget = CaptureWorkBudget::new(ScanLimits {
        per_object_bytes: u64::MAX,
        total_bytes: u64::MAX,
    });
    budget.set_work_ceiling_for_test(64);
    let outcome = drain_mountinfo_segment(
        &mut progress,
        &mut budget,
        &|reason: &str| Ok(MountinfoStep::Stopped(reason.to_string())),
        MountinfoBound::Resumable,
        u64::MAX,
        0,
        MAX_MOUNTINFO_BYTES,
    );
    assert_eq!(
        outcome,
        std::ops::ControlFlow::Break(Ok(MountinfoStep::Stopped(WORK_CEILING_REASON.into())))
    );
    assert_eq!(
        (
            progress.newline_count,
            progress.observed_lines,
            progress.pending_lines,
            progress.chunk_newlines,
            progress.lines_charged,
        ),
        (70, 64, 6, 0, 0),
        "the paid stride folds, the six owed lines park"
    );
    assert_eq!(
        progress.byte_stride_used, 8000,
        "the stop fold keeps the byte meter for the resume"
    );
}

/// The mid-chunk stop (INV-2): a deadline landing inside the scan —
/// past the first 64-line stride — parks with the scan cursor behind
/// the table end; the resume scans the parked tail from the cursor and
/// converges byte-exact, charging every line exactly once. The byte at
/// the stop point starts a two-byte sequence, so the resume must
/// re-validate the boundary byte from the cursor state, not
/// double-step a split sequence.
#[test]
fn mountinfo_resumable_reader_stops_mid_chunk_and_resumes_byte_exact() {
    let mut table: Vec<u8> = (0..64)
        .flat_map(|line| format!("{line:02} 1 8:1 / /m rw\n").into_bytes())
        .collect();
    assert_eq!(table.len(), 64 * 17, "sixty-four 17-byte rows");
    table.extend_from_slice("é4 1 8:1 / /m rw\n".as_bytes());
    table.extend((65..70).flat_map(|line| format!("{line:02} 1 8:1 / /m rw\n").into_bytes()));
    assert_eq!(
        table.len(),
        64 * 17 + 18 + 5 * 17,
        "the two-byte row adds one"
    );
    let roomy = || {
        CaptureWorkBudget::new(ScanLimits {
            per_object_bytes: u64::MAX,
            total_bytes: u64::MAX,
        })
    };
    let mut reader = StreamReader {
        data: table.clone(),
        at: 0,
        requests: Vec::new(),
    };
    let mut budget = roomy();
    let mut progress = MountinfoProgress::default();
    reset_reader_scan_counters_for_test();
    let mut calls = 0u32;
    let step = read_mountinfo_resumable_with(
        &mut reader,
        &mut budget,
        2048,
        |_| {
            calls += 1;
            // Call 1 is the pre-read poll; call 2 is the poll after
            // the first 64-line stride spend, mid-scan.
            (calls == 2).then_some(SCAN_DEADLINE_REASON)
        },
        &mut progress,
    )
    .unwrap();
    assert_eq!(step, MountinfoStep::Stopped(SCAN_DEADLINE_REASON.into()));
    assert_eq!(
        reader.requests,
        vec![2048],
        "pass 1 reads the whole table at once"
    );
    assert_eq!(progress.table.len(), table.len(), "every byte read is kept");
    assert_eq!(
        progress.scanned,
        64 * 17,
        "the cursor parks right past the 64th newline"
    );
    assert_eq!(
        reader_bytes_scanned_for_test(),
        64 * 17,
        "the scan stops before looking past the stride boundary"
    );
    assert_eq!(
        reader_newlines_scanned_for_test(),
        64,
        "exactly the first stride of newlines is scanned"
    );
    assert_eq!(
        budget.work_units_count() - reader.requests.len() as u64,
        64,
        "pass 1 charges the read plus the one completed stride"
    );
    let mut resume = roomy();
    reader.requests.clear();
    let step =
        read_mountinfo_resumable_with(&mut reader, &mut resume, 2048, |_| None, &mut progress)
            .unwrap();
    assert_eq!(reader.requests, vec![2048], "the resume reads only EOF");
    assert_eq!(
        step,
        MountinfoStep::Complete(String::from_utf8(table).unwrap()),
        "the resumed read is the whole table, no byte skipped or repeated"
    );
    assert_eq!(
        resume.work_units_count() - reader.requests.len() as u64,
        6,
        "the resume charges exactly the six tail lines"
    );
}

/// The byte-stride twin (INV-2): a newline-free table crosses two
/// 8 KiB byte strides; a deadline at the first stride's poll parks
/// with the cursor exactly at the boundary, and the resume pays the
/// second stride plus the trailing partial — two byte units and one
/// line unit, each exactly once.
#[test]
fn mountinfo_byte_stride_stops_and_resumes_with_exact_work() {
    let table = vec![b'a'; 20_000];
    let roomy = || {
        CaptureWorkBudget::new(ScanLimits {
            per_object_bytes: u64::MAX,
            total_bytes: u64::MAX,
        })
    };
    let mut reader = StreamReader {
        data: table.clone(),
        at: 0,
        requests: Vec::new(),
    };
    let mut budget = roomy();
    let mut progress = MountinfoProgress::default();
    reset_reader_scan_counters_for_test();
    let mut calls = 0u32;
    let step = read_mountinfo_resumable_with(
        &mut reader,
        &mut budget,
        20_000,
        |_| {
            calls += 1;
            // Call 1 is the pre-read poll; call 2 is the poll after
            // the first 8 KiB byte-stride spend, mid-scan.
            (calls == 2).then_some(SCAN_DEADLINE_REASON)
        },
        &mut progress,
    )
    .unwrap();
    assert_eq!(step, MountinfoStep::Stopped(SCAN_DEADLINE_REASON.into()));
    assert_eq!(progress.table.len(), table.len(), "every byte read is kept");
    assert_eq!(
        progress.scanned, 8192,
        "the cursor parks exactly at the byte-stride boundary"
    );
    assert_eq!(
        reader_bytes_scanned_for_test(),
        8192,
        "the scan stops before looking past the boundary"
    );
    assert_eq!(
        budget.work_units_count() - reader.requests.len() as u64,
        1,
        "pass 1 charges the read plus the one completed byte stride"
    );
    let mut resume = roomy();
    reader.requests.clear();
    let step =
        read_mountinfo_resumable_with(&mut reader, &mut resume, 20_000, |_| None, &mut progress)
            .unwrap();
    assert_eq!(reader.requests, vec![20_000], "the resume reads only EOF");
    assert_eq!(
        step,
        MountinfoStep::Complete(String::from_utf8(table).unwrap()),
        "the resumed read is the whole table, no byte skipped or repeated"
    );
    assert_eq!(
        resume.work_units_count() - reader.requests.len() as u64,
        2,
        "the resume charges exactly the second byte stride and the trailing partial"
    );
}

/// The byte meter resets at each segment fold: across two 10000-byte
/// reads the second stride fires 8192 bytes into the second segment
/// (absolute 18192), not 8192 bytes after the first stride. A stop
/// there parks the cursor at the folded position.
#[test]
fn mountinfo_byte_meter_resets_at_each_segment_fold() {
    let table = vec![b'a'; 20_000];
    let roomy = || {
        CaptureWorkBudget::new(ScanLimits {
            per_object_bytes: u64::MAX,
            total_bytes: u64::MAX,
        })
    };
    let mut reader = StreamReader {
        data: table.clone(),
        at: 0,
        requests: Vec::new(),
    };
    let mut budget = roomy();
    let mut progress = MountinfoProgress::default();
    reset_reader_scan_counters_for_test();
    let mut calls = 0u32;
    let step = read_mountinfo_resumable_with(
        &mut reader,
        &mut budget,
        10_000,
        |_| {
            calls += 1;
            // Calls 1-3 are the pre-read polls and the first
            // segment's byte-stride poll; call 4 is the second
            // segment's byte-stride poll.
            (calls == 4).then_some(SCAN_DEADLINE_REASON)
        },
        &mut progress,
    )
    .unwrap();
    assert_eq!(step, MountinfoStep::Stopped(SCAN_DEADLINE_REASON.into()));
    assert_eq!(
        progress.scanned,
        10_000 + 8192,
        "the second stride fires 8192 bytes into its own segment"
    );
    assert_eq!(
        reader_bytes_scanned_for_test(),
        10_000 + 8192,
        "the scan stops at the folded boundary"
    );
    assert_eq!(
        budget.work_units_count() - reader.requests.len() as u64,
        3,
        "pass 1 charges two byte strides and the first segment's trailing"
    );
    let mut resume = roomy();
    reader.requests.clear();
    let step =
        read_mountinfo_resumable_with(&mut reader, &mut resume, 10_000, |_| None, &mut progress)
            .unwrap();
    assert_eq!(
        step,
        MountinfoStep::Complete(String::from_utf8(table).unwrap()),
        "the resumed read is the whole table"
    );
    assert_eq!(
        resume.work_units_count() - reader.requests.len() as u64,
        0,
        "the resume charges nothing new: every stride already folded"
    );
}

/// The byte meter persists across a stop: a drain stopped on its
/// trailing spend parks 8000 metered bytes, and the resume fires
/// its byte stride 192 bytes into the fresh segment (absolute
/// 8192) instead of missing it.
#[test]
fn mountinfo_byte_meter_persists_across_a_stop() {
    let table = vec![b'a'; 8200];
    let mut reader = StreamReader {
        data: table.clone(),
        at: 0,
        requests: Vec::new(),
    };
    let mut budget = CaptureWorkBudget::new(ScanLimits {
        per_object_bytes: u64::MAX,
        total_bytes: u64::MAX,
    });
    budget.set_work_ceiling_for_test(1);
    let mut progress = MountinfoProgress::default();
    let step =
        read_mountinfo_resumable_with(&mut reader, &mut budget, 8000, |_| None, &mut progress)
            .unwrap();
    assert_eq!(step, MountinfoStep::Stopped(WORK_CEILING_REASON.into()));
    assert_eq!(
        (progress.scanned, progress.table.len()),
        (8000, 8000),
        "the failed trailing spend parks a fully scanned segment"
    );
    let mut resume = CaptureWorkBudget::new(ScanLimits {
        per_object_bytes: u64::MAX,
        total_bytes: u64::MAX,
    });
    reader.requests.clear();
    let step =
        read_mountinfo_resumable_with(&mut reader, &mut resume, 8000, |_| None, &mut progress)
            .unwrap();
    assert_eq!(
        step,
        MountinfoStep::Complete(String::from_utf8(table).unwrap()),
        "the resumed read is the whole table"
    );
    assert_eq!(
        resume.work_units_count() - reader.requests.len() as u64,
        2,
        "the trailing partial plus the one persisted-meter byte stride"
    );
}

/// Invalid bytes past a mid-chunk stop refuse on resume at their exact
/// position: the parked tail is never published unvalidated.
#[test]
fn mountinfo_resumable_reader_refuses_invalid_utf8_after_a_mid_chunk_stop() {
    let mut table: Vec<u8> = (0..70)
        .flat_map(|line| format!("{line:02} 1 8:1 / /m rw\n").into_bytes())
        .collect();
    assert_eq!(table.len(), 70 * 17);
    table[1150] = 0xFF;
    let mut reader = StreamReader {
        data: table.clone(),
        at: 0,
        requests: Vec::new(),
    };
    let mut budget = CaptureWorkBudget::new(ScanLimits {
        per_object_bytes: u64::MAX,
        total_bytes: u64::MAX,
    });
    let mut progress = MountinfoProgress::default();
    let mut calls = 0u32;
    let step = read_mountinfo_resumable_with(
        &mut reader,
        &mut budget,
        2048,
        |_| {
            calls += 1;
            (calls == 2).then_some(SCAN_DEADLINE_REASON)
        },
        &mut progress,
    )
    .unwrap();
    assert_eq!(step, MountinfoStep::Stopped(SCAN_DEADLINE_REASON.into()));
    assert_eq!(
        progress.scanned,
        64 * 17,
        "pass 1 stops before the invalid byte"
    );
    let mut resume = CaptureWorkBudget::new(ScanLimits {
        per_object_bytes: u64::MAX,
        total_bytes: u64::MAX,
    });
    let error =
        read_mountinfo_resumable_with(&mut reader, &mut resume, 2048, |_| None, &mut progress)
            .unwrap_err();
    assert_eq!(
        error,
        "mount table is not valid UTF-8: invalid sequence at byte 1150"
    );
}

/// One-shot reads keep their budget stops as errors (the healable
/// typed stop is resumable-only), so the one-shot shape is unchanged.
#[test]
fn mountinfo_one_shot_reader_keeps_budget_stops_as_errors() {
    let mut reader = RecordingReader::new([ReaderStep::Bytes(b"abc\n".to_vec()), ReaderStep::Eof]);
    let mut budget = CaptureWorkBudget::new(ScanLimits {
        per_object_bytes: u64::MAX,
        total_bytes: u64::MAX,
    });
    budget.set_work_ceiling_for_test(0);
    assert_eq!(
        read_mountinfo_with(&mut reader, &mut budget, 8, |_| None).unwrap_err(),
        WORK_CEILING_REASON
    );
}

/// Terminal-stop class (finding 5): only the controller-named healable
/// stops (deadline, I/O ceiling, work ceiling — ruling N4) park as
/// [`MountinfoStep::Stopped`]; every other stop refuses with its
/// reason, so a terminal stop never holds the slot across passes.
#[test]
fn mountinfo_resumable_reader_refuses_non_healable_stops() {
    let table = b"00 1 8:1 / /m rw\n".to_vec();
    let roomy = || {
        CaptureWorkBudget::new(ScanLimits {
            per_object_bytes: u64::MAX,
            total_bytes: u64::MAX,
        })
    };
    // (site, latched stop, deadline-trip reason)
    let sites: [(&str, Option<&'static str>, Option<&'static str>); 3] = [
        ("collection stop", Some(COLLECTION_STOP_REASON), None),
        ("clock stop", None, Some(SCAN_CLOCK_REASON)),
        ("table-window stop", Some(TABLE_WINDOW_CEILING_REASON), None),
    ];
    for (site, latched, trip) in sites {
        let mut reader = StreamReader {
            data: table.clone(),
            at: 0,
            requests: Vec::new(),
        };
        let mut budget = roomy();
        if let Some(latched) = latched {
            budget.pass_owner().set_scan_stop(latched);
        }
        let mut progress = MountinfoProgress::default();
        let mut calls = 0u32;
        let error = read_mountinfo_resumable_with(
            &mut reader,
            &mut budget,
            64,
            |_| {
                calls += 1;
                (trip.is_some() && calls == 1).then(|| trip.unwrap_or("unreachable"))
            },
            &mut progress,
        )
        .unwrap_err();
        assert_eq!(
            error,
            latched.or(trip).unwrap_or("unreachable"),
            "{site}: a non-healable stop refuses with its reason"
        );
        assert_eq!(
            progress.bytes_read(),
            0,
            "{site}: a refused stop keeps no bytes"
        );
    }
}

/// The absolute 64 MiB cap still refuses a resumable read (only the
/// per-object leg parks): the same nine-read shape as the one-shot.
#[test]
fn mountinfo_resumable_reader_refuses_past_the_absolute_cap() {
    let mut steps: Vec<_> = (0..8)
        .map(|_| ReaderStep::Bytes(vec![b'x'; 8 << 20]))
        .collect();
    steps.push(ReaderStep::Bytes(vec![b'x'; 1]));
    let mut excess = RecordingReader::new(steps);
    let mut budget = CaptureWorkBudget::new(ScanLimits {
        per_object_bytes: u64::MAX,
        total_bytes: u64::MAX,
    });
    let mut progress = MountinfoProgress::default();
    assert_eq!(
        read_mountinfo_resumable_with(&mut excess, &mut budget, 8 << 20, |_| None, &mut progress)
            .unwrap_err(),
        MOUNTINFO_CEILING_REASON
    );
    assert_eq!(excess.requests, [vec![8 << 20; 8], vec![1]].concat());
}

/// A zero leg admits nothing on the resumable path too: it refuses
/// without reading (parking would never progress).
#[test]
fn mountinfo_resumable_reader_refuses_a_zero_leg() {
    let mut reader = RecordingReader::new([ReaderStep::Bytes(b"abc\n".to_vec())]);
    let mut budget = CaptureWorkBudget::new(ScanLimits {
        per_object_bytes: 0,
        total_bytes: u64::MAX,
    });
    let mut progress = MountinfoProgress::default();
    assert_eq!(
        read_mountinfo_resumable_with(&mut reader, &mut budget, 8, |_| None, &mut progress)
            .unwrap_err(),
        MOUNTINFO_CEILING_REASON
    );
    assert!(reader.requests.is_empty());
}

#[test]
fn mountinfo_reader_refuses_a_zero_per_object_leg() {
    let mut reader = RecordingReader::new([ReaderStep::Bytes(b"abc\n".to_vec()), ReaderStep::Eof]);
    let mut budget = CaptureWorkBudget::new(ScanLimits {
        per_object_bytes: 0,
        total_bytes: u64::MAX,
    });
    assert_eq!(
        read_mountinfo_with(&mut reader, &mut budget, 8, |_| None).unwrap_err(),
        MOUNTINFO_CEILING_REASON
    );
    assert!(reader.requests.is_empty(), "nothing is read");
    assert_eq!(budget.attempted_io_bytes(), 0);
}

#[test]
fn mountinfo_reader_charges_lines_and_reused_aggregate_budget() {
    let exact_lines = vec![b'\n'; MAX_MOUNTINFO_ENTRIES];
    let mut exact = RecordingReader::new([ReaderStep::Bytes(exact_lines), ReaderStep::Eof]);
    let mut budget = CaptureWorkBudget::default();
    assert!(read_mountinfo_with(&mut exact, &mut budget, 2 * 1024 * 1024, |_| None).is_ok());
    let first_bytes = budget.attempted_io_bytes();
    assert_eq!(exact.requests.len(), 2);

    let mut excess =
        RecordingReader::new([ReaderStep::Bytes(vec![b'\n'; MAX_MOUNTINFO_ENTRIES + 1])]);
    assert_eq!(
        read_mountinfo_with(&mut excess, &mut budget, 2 * 1024 * 1024, |_| None).unwrap_err(),
        MOUNTINFO_ENTRY_CEILING_REASON
    );
    assert_eq!(
        budget.attempted_io_bytes(),
        first_bytes + u64::try_from(MAX_MOUNTINFO_ENTRIES + 1).unwrap()
    );
}

#[test]
fn mountinfo_reader_retries_interrupted_reads_but_refuses_other_partial_errors() {
    let mut interrupted = RecordingReader::new([
        ReaderStep::Bytes(b"17 ".to_vec()),
        ReaderStep::Error(std::io::ErrorKind::Interrupted),
        ReaderStep::Bytes(b"1\n".to_vec()),
        ReaderStep::Eof,
    ]);
    let mut budget = CaptureWorkBudget::default();
    assert_eq!(
        read_mountinfo_with(&mut interrupted, &mut budget, 3, |_| None).unwrap(),
        "17 1\n"
    );
    assert_eq!(interrupted.requests.len(), 4, "EINTR and EOF are attempts");
    assert_eq!(budget.attempted_io_bytes(), 5);
    assert_eq!(
        budget.work_units_count(),
        5,
        "four attempts plus one observed line"
    );

    let mut failed = RecordingReader::new([
        ReaderStep::Bytes(b"17 1 8:1 /".to_vec()),
        ReaderStep::Error(std::io::ErrorKind::Other),
    ]);
    let mut budget = CaptureWorkBudget::default();
    assert!(read_mountinfo_with(&mut failed, &mut budget, 32, |_| None).is_err());
    assert_eq!(failed.requests.len(), 2);
    assert_eq!(budget.attempted_io_bytes(), 10);
}

#[test]
fn mountinfo_reader_never_reads_after_exhaustion_and_rechecks_deadline_before_publish() {
    for (mut budget, reason) in [
        (
            CaptureWorkBudget::new(ScanLimits {
                per_object_bytes: 0,
                total_bytes: 8,
            }),
            MOUNTINFO_CEILING_REASON,
        ),
        (
            CaptureWorkBudget::new(ScanLimits {
                per_object_bytes: 8,
                total_bytes: 0,
            }),
            IO_CEILING_REASON,
        ),
    ] {
        let mut reader = RecordingReader::new([ReaderStep::Bytes(b"x".to_vec())]);
        assert_eq!(
            read_mountinfo_with(&mut reader, &mut budget, 8, |_| None).unwrap_err(),
            reason
        );
        assert!(reader.requests.is_empty());
    }

    let mut aggregate_exact =
        RecordingReader::new([ReaderStep::Bytes(b"abc\n".to_vec()), ReaderStep::Eof]);
    let mut budget = CaptureWorkBudget::new(ScanLimits {
        per_object_bytes: 4,
        total_bytes: 4,
    });
    assert_eq!(
        read_mountinfo_with(&mut aggregate_exact, &mut budget, 8, |_| None).unwrap_err(),
        IO_CEILING_REASON
    );
    assert_eq!(
        aggregate_exact.requests,
        [4],
        "aggregate exhaustion refuses without an EOF probe"
    );
    assert_eq!(budget.attempted_io_bytes(), 4);

    let mut budget = CaptureWorkBudget::default();
    assert!(!budget.charge(u64::MAX));
    let mut stopped = RecordingReader::new([ReaderStep::Bytes(b"x".to_vec())]);
    assert_eq!(
        read_mountinfo_with(&mut stopped, &mut budget, 8, |_| None).unwrap_err(),
        WORK_CEILING_REASON
    );
    assert!(stopped.requests.is_empty());

    let mut deadline =
        RecordingReader::new([ReaderStep::Bytes(b"17 1\n".to_vec()), ReaderStep::Eof]);
    let mut budget = CaptureWorkBudget::default();
    let mut polls = 0;
    let error = read_mountinfo_with(&mut deadline, &mut budget, 8, |_| {
        polls += 1;
        (polls == 3).then_some(SCAN_DEADLINE_REASON)
    })
    .unwrap_err();
    assert_eq!(error, SCAN_DEADLINE_REASON);
    assert_eq!(deadline.requests.len(), 2);
    assert_eq!(polls, 3, "before each read and after EOF publication");

    let mut between = RecordingReader::new([
        ReaderStep::Bytes(b"17 ".to_vec()),
        ReaderStep::Bytes(b"1\n".to_vec()),
    ]);
    let mut budget = CaptureWorkBudget::default();
    let mut polls = 0;
    assert_eq!(
        read_mountinfo_with(&mut between, &mut budget, 3, |_| {
            polls += 1;
            (polls == 2).then_some(SCAN_DEADLINE_REASON)
        })
        .unwrap_err(),
        SCAN_DEADLINE_REASON
    );
    assert_eq!(between.requests.len(), 1, "expiry prevents the next chunk");
}

/// One mount-table read charges at most 64 new lines per credit and
/// polls the stop between strides: 130 lines in a single chunk take
/// three line strides (64/64/2) with a stop poll between each, so a
/// stop landing mid-table refuses instead of charging the whole
/// table in one unbounded spend.
#[test]
fn mountinfo_reader_polls_between_64_line_strides() {
    let chunk = "1 1 8:1 / / rw - ext4 /dev/root rw\n".repeat(130);
    let mut reader = RecordingReader::new([ReaderStep::Bytes(chunk.into_bytes()), ReaderStep::Eof]);
    let mut budget = CaptureWorkBudget::default();
    let mut polls = 0;
    read_mountinfo_with(&mut reader, &mut budget, 1024 * 1024, |_| {
        polls += 1;
        None
    })
    .unwrap();
    assert_eq!(
        polls, 5,
        "loop-top, two inter-stride, loop-top, publish: {polls}"
    );
}

/// A stop landing between two line strides refuses with only the
/// finished strides charged: tripping on the first inter-stride
/// poll (poll 2) charges the one read plus the first 64 lines.
#[test]
fn mountinfo_reader_stop_between_strides_charges_only_finished_strides() {
    let chunk = "1 1 8:1 / / rw - ext4 /dev/root rw\n".repeat(130);
    let mut reader = RecordingReader::new([ReaderStep::Bytes(chunk.into_bytes()), ReaderStep::Eof]);
    let mut budget = CaptureWorkBudget::default();
    let mut polls = 0;
    let error = read_mountinfo_with(&mut reader, &mut budget, 1024 * 1024, |_| {
        polls += 1;
        (polls == 2).then_some(SCAN_DEADLINE_REASON)
    })
    .unwrap_err();
    assert_eq!(error, SCAN_DEADLINE_REASON);
    assert_eq!(
        budget.work_units_count(),
        65,
        "one read plus the first 64-line stride: {}",
        budget.work_units_count()
    );
}

/// INV-2 visit bound: a stop at the first inter-stride poll must stop
/// the actual newline scan, not just the charging. 129 rows in one
/// chunk, tripping on poll 2, may discover only the first 64
/// terminators while charging 64 row units plus one read unit.
#[test]
fn mountinfo_reader_stop_between_strides_scans_only_finished_strides() {
    reset_reader_scan_counters_for_test();
    let line = "1 1 8:1 / / rw - ext4 /dev/root rw\n";
    let chunk = line.repeat(129);
    let mut reader = RecordingReader::new([ReaderStep::Bytes(chunk.into_bytes()), ReaderStep::Eof]);
    let mut budget = CaptureWorkBudget::default();
    let mut polls = 0;
    let error = read_mountinfo_with(&mut reader, &mut budget, 1024 * 1024, |_| {
        polls += 1;
        (polls == 2).then_some(SCAN_DEADLINE_REASON)
    })
    .unwrap_err();
    assert_eq!(error, SCAN_DEADLINE_REASON);
    assert_eq!(
        budget.work_units_count(),
        65,
        "one read plus the first 64-line stride: {}",
        budget.work_units_count()
    );
    assert_eq!(
        reader_newlines_scanned_for_test(),
        64,
        "only the finished stride is scanned: {}",
        reader_newlines_scanned_for_test()
    );
    assert_eq!(
        reader_bytes_scanned_for_test(),
        (line.len() * 64) as u64,
        "only the finished stride bytes are scanned: {}",
        reader_bytes_scanned_for_test()
    );
}

/// INV-2 byte bound: a chunk without newlines cannot scan unbounded
/// for one line credit. 16 KiB with no terminator, tripping on the
/// first byte-stride poll (poll 2), may scan only the first 8 KiB
/// while charging one read plus one byte credit.
#[test]
fn mountinfo_reader_long_line_stops_between_byte_strides() {
    reset_reader_scan_counters_for_test();
    let chunk = vec![b'x'; 16 * 1024];
    let mut reader = RecordingReader::new([ReaderStep::Bytes(chunk), ReaderStep::Eof]);
    let mut budget = CaptureWorkBudget::default();
    let mut polls = 0;
    let error = read_mountinfo_with(&mut reader, &mut budget, 1024 * 1024, |_| {
        polls += 1;
        (polls == 2).then_some(SCAN_DEADLINE_REASON)
    })
    .unwrap_err();
    assert_eq!(error, SCAN_DEADLINE_REASON);
    assert_eq!(
        reader_bytes_scanned_for_test(),
        MOUNTINFO_BYTE_STRIDE as u64,
        "only the first byte stride is scanned: {}",
        reader_bytes_scanned_for_test()
    );
    assert_eq!(
        reader_newlines_scanned_for_test(),
        0,
        "no terminator in a newline-free chunk"
    );
    assert_eq!(
        budget.work_units_count(),
        2,
        "one read plus the first byte stride: {}",
        budget.work_units_count()
    );
}

/// A line split across chunks counts once: the first chunk's
/// trailing partial is the same line the next chunk continues, so
/// a newline-free continuation ending mid-line adds no new line.
#[test]
fn mountinfo_reader_cross_chunk_partial_counts_once() {
    reset_reader_scan_counters_for_test();
    let mut reader = RecordingReader::new([
        ReaderStep::Bytes(b"ab".to_vec()),
        ReaderStep::Bytes(b"cd".to_vec()),
        ReaderStep::Eof,
    ]);
    let mut budget = CaptureWorkBudget::default();
    assert_eq!(
        read_mountinfo_with(&mut reader, &mut budget, 8, |_| None).unwrap(),
        "abcd"
    );
    assert_eq!(
        budget.work_units_count(),
        4,
        "three reads plus the one split line: {}",
        budget.work_units_count()
    );
    assert_eq!(reader_newlines_scanned_for_test(), 0);
    assert_eq!(reader_bytes_scanned_for_test(), 4);
}

/// INV-2 twins: 64 rows resolve in a single line credit with no
/// inter-stride poll; the 65th row opens a second credit with one
/// poll between. Visit counts equal charged rows exactly.
#[test]
fn mountinfo_reader_64_65_row_twins_count_rows_per_credit() {
    let line = "1 1 8:1 / / rw - ext4 /dev/root rw\n";
    for (rows, polls_want, units_want) in [(64, 3, 1 + 64 + 1), (65, 4, 1 + 65 + 1)] {
        reset_reader_scan_counters_for_test();
        let chunk = line.repeat(rows);
        let mut reader =
            RecordingReader::new([ReaderStep::Bytes(chunk.into_bytes()), ReaderStep::Eof]);
        let mut budget = CaptureWorkBudget::default();
        let mut polls = 0;
        read_mountinfo_with(&mut reader, &mut budget, 1024 * 1024, |_| {
            polls += 1;
            None
        })
        .expect("the twin chunk must read");
        assert_eq!(polls, polls_want, "rows: {rows}");
        assert_eq!(budget.work_units_count(), units_want, "rows: {rows}");
        assert_eq!(
            reader_newlines_scanned_for_test(),
            rows as u64,
            "rows: {rows}"
        );
        assert_eq!(
            reader_bytes_scanned_for_test(),
            (line.len() * rows) as u64,
            "rows: {rows}"
        );
    }
}

/// EOF byte-stride twins: a newline-free chunk ending exactly on
/// the 8 KiB boundary still charges its final byte stride (one
/// read, one trailing line, one byte stride, one EOF probe), while
/// the byte below charges no byte stride and the byte above
/// charges its stride in-loop. Sizes and totals are literals.
#[test]
fn mountinfo_reader_eof_byte_stride_twins_charge_the_boundary() {
    for (size, units_want) in [(8191, 3), (8192, 4), (8193, 4)] {
        reset_reader_scan_counters_for_test();
        let chunk = vec![b'x'; size];
        let mut reader = RecordingReader::new([ReaderStep::Bytes(chunk.clone()), ReaderStep::Eof]);
        let mut budget = CaptureWorkBudget::default();
        let table = read_mountinfo_with(&mut reader, &mut budget, 1024 * 1024, |_| None)
            .expect("the twin chunk must read");
        assert_eq!(table.into_bytes(), chunk, "size: {size}");
        assert_eq!(reader_bytes_scanned_for_test(), size as u64, "size: {size}");
        assert_eq!(reader_newlines_scanned_for_test(), 0, "size: {size}");
        assert_eq!(budget.work_units_count(), units_want, "size: {size}");
    }
}

/// The byte-stride bound is 8 KiB literally: the stride twins pin
/// the mechanics, this pins the documented number.
#[test]
fn mountinfo_reader_byte_stride_is_8kib() {
    assert_eq!(MOUNTINFO_BYTE_STRIDE, 8 * 1024);
}

/// INV-2 encoding bound: an invalid byte fails fast instead of
/// reading the whole table and validating it after the last poll.
/// A 1 MiB chunk with an invalid lead byte refuses after its first
/// read instead of charging a full scan.
#[test]
fn mountinfo_reader_invalid_utf8_fails_fast() {
    reset_reader_scan_counters_for_test();
    let mut bytes = vec![b'x'; 1024 * 1024];
    bytes[0] = 0xFF;
    let mut reader = RecordingReader::new([ReaderStep::Bytes(bytes), ReaderStep::Eof]);
    let mut budget = CaptureWorkBudget::default();
    let error = read_mountinfo_with(&mut reader, &mut budget, 1024 * 1024, |_| None).unwrap_err();
    assert!(
        error.starts_with("mount table is not valid UTF-8"),
        "invalid bytes refuse as an encoding error: {error}"
    );
    assert!(
        budget.work_units_count() < 10,
        "the encoding refusal precedes the full scan: {}",
        budget.work_units_count()
    );
}

/// Valid multi-byte UTF-8 still reads: the incremental encoding
/// check accepts a mountpoint carrying a two-byte character.
#[test]
fn mountinfo_reader_valid_multibyte_utf8_resolves() {
    reset_reader_scan_counters_for_test();
    let line = "1 1 8:1 / /münt rw - ext4 /dev/root rw\n";
    let mut reader =
        RecordingReader::new([ReaderStep::Bytes(line.as_bytes().to_vec()), ReaderStep::Eof]);
    let mut budget = CaptureWorkBudget::default();
    let table = read_mountinfo_with(&mut reader, &mut budget, 1024 * 1024, |_| None)
        .expect("valid multi-byte UTF-8 must read");
    assert_eq!(table, line);
}

/// A truncated multi-byte sequence at EOF refuses as an encoding
/// error instead of resolving.
#[test]
fn mountinfo_reader_truncated_utf8_at_eof_refuses() {
    reset_reader_scan_counters_for_test();
    let bytes = b"1 1 8:1 / /mnt rw - ext4 /dev/root rw\nabc\xC3".to_vec();
    let mut reader = RecordingReader::new([ReaderStep::Bytes(bytes), ReaderStep::Eof]);
    let mut budget = CaptureWorkBudget::default();
    let error = read_mountinfo_with(&mut reader, &mut budget, 1024 * 1024, |_| None).unwrap_err();
    assert!(
        error.starts_with("mount table is not valid UTF-8"),
        "a truncated sequence refuses as an encoding error: {error}"
    );
}

/// The in-loop entry-ceiling precheck stops the actual newline
/// scan, not just the charging: 640 lines past the ceiling refuse
/// after exactly ceiling-plus-one-stride terminators instead of
/// scanning the whole chunk.
#[test]
fn mountinfo_reader_entry_ceiling_stops_the_newline_scan() {
    reset_reader_scan_counters_for_test();
    let mut excess =
        RecordingReader::new([ReaderStep::Bytes(vec![b'\n'; MAX_MOUNTINFO_ENTRIES + 640])]);
    let mut budget = CaptureWorkBudget::default();
    assert_eq!(
        read_mountinfo_with(&mut excess, &mut budget, 2 * 1024 * 1024, |_| None).unwrap_err(),
        MOUNTINFO_ENTRY_CEILING_REASON
    );
    assert_eq!(
        reader_newlines_scanned_for_test(),
        (MAX_MOUNTINFO_ENTRIES + MOUNTINFO_STRIDE) as u64,
        "the precheck stops the scan at the first over-ceiling stride: {}",
        reader_newlines_scanned_for_test()
    );
    assert_eq!(
        budget.work_units_count(),
        (MAX_MOUNTINFO_ENTRIES + 1) as u64,
        "one read plus the ceiling lines: {}",
        budget.work_units_count()
    );
}

/// Completing a line stride covers its bytes: 64 short lines plus
/// an 8 KiB newline-free run, with allowance for exactly the read
/// and the lines, scans the whole chunk before the trailing
/// charge refuses. Without the reset the byte stride would fire
/// 2 KiB early and refuse 2 KiB short.
#[test]
fn mountinfo_reader_line_stride_covers_its_bytes() {
    reset_reader_scan_counters_for_test();
    let mut chunk = "x".repeat(31);
    chunk.push('\n');
    let chunk = chunk.repeat(64);
    let mut chunk = chunk.into_bytes();
    chunk.extend_from_slice(&vec![b'y'; 8192]);
    let mut reader = RecordingReader::new([ReaderStep::Bytes(chunk), ReaderStep::Eof]);
    let mut budget = CaptureWorkBudget::default();
    assert!(budget.charge(budget.work_ceiling() - 65));
    assert_eq!(
        read_mountinfo_with(&mut reader, &mut budget, 1024 * 1024, |_| None).unwrap_err(),
        WORK_CEILING_REASON
    );
    assert_eq!(
        reader_newlines_scanned_for_test(),
        64,
        "all line terminators scanned: {}",
        reader_newlines_scanned_for_test()
    );
    assert_eq!(
        reader_bytes_scanned_for_test(),
        64 * 32 + 8192,
        "lines plus the whole run scanned: {}",
        reader_bytes_scanned_for_test()
    );
}

/// The observer-table resolve behind the examined-mode lower-file arm
/// (`scan_view_examined_mode`'s `LowerProven` re-derivation) strides
/// like every other production resolution: the same key as the
/// unmetered primitive on a live budget, and a loud ceiling refusal
/// once the allowance is spent — one unit of headroom covers the
/// table read's chunk spend, so the line-stride spend refuses.
#[test]
fn observer_table_resolve_refuses_on_an_exhausted_budget() {
    let file = std::fs::File::open("/bin/sh").unwrap();
    let key = crate::discovery::identity::identity_of(&file, &mut CaptureWorkBudget::default())
        .expect("a live budget resolves the observer table");
    let unmetered = p11scope_manifest::identity::mapping_file_key(&file).unwrap();
    assert_eq!(
        (key.device_major, key.device_minor, key.inode),
        (
            unmetered.device_major,
            unmetered.device_minor,
            unmetered.inode
        ),
        "the metered resolve binds the same file"
    );

    let mut budget = CaptureWorkBudget::default();
    assert!(budget.charge(budget.work_ceiling() - 1));
    let error = crate::discovery::identity::identity_of(&file, &mut budget).unwrap_err();
    assert_eq!(error, WORK_CEILING_REASON);
    assert_eq!(
        budget.work_units_count(),
        budget.work_ceiling(),
        "the chunk spend lands, the line-stride spend refuses: {}",
        budget.work_units_count()
    );
}

/// The examined-mode lower-file decision threads the caller's budget
/// through the metered resolve: a live budget binds the same file as
/// the unmetered primitive and charges the caller, while a spent
/// allowance refuses loudly with the named gap. A fresh allowance or
/// the unmetered primitive inside the decision succeeds on a spent
/// caller budget instead of refusing.
#[test]
fn lower_proven_key_threads_the_caller_budget() {
    let file = std::fs::File::open("/bin/sh").unwrap();
    let mut budget = CaptureWorkBudget::default();
    let key = lower_proven_key(&file, &mut budget).expect("a live budget binds the lower file");
    let unmetered = p11scope_manifest::identity::mapping_file_key(&file).unwrap();
    assert_eq!(
        (key.device.major, key.device.minor, key.inode),
        (
            unmetered.device_major,
            unmetered.device_minor,
            unmetered.inode
        ),
        "the metered lower key binds the same file"
    );
    // fdinfo row, exact-id rows, delegate re-read, table chunk and
    // line reads: a live resolve always charges its caller.
    assert!(
        budget.work_units_count() >= 6,
        "the caller pays for the resolve: {}",
        budget.work_units_count()
    );

    let mut spent = CaptureWorkBudget::default();
    assert!(spent.charge(spent.work_ceiling()));
    let error = lower_proven_key(&file, &mut spent).unwrap_err();
    assert_eq!(
        error,
        format!("lower mapping identity unavailable: {WORK_CEILING_REASON}"),
        "a spent allowance keeps the named gap"
    );
    assert_eq!(spent.work_units_count(), spent.work_ceiling());
}

/// Full-scan fixture for the LowerProven arm: scripted maps over a
/// small real ELF, zeroed memory, an overlayfs held identity matching
/// the maps key, a scripted witness-verdict sequence (held query
/// first, then one per lower candidate), and scripted lower
/// candidates served from real held files.
struct LowerProvenScanFixture {
    maps: Vec<u8>,
    held: MappedFile,
    outcomes: std::collections::VecDeque<WitnessOutcome>,
    candidates: Vec<PathBuf>,
    served: HashMap<PathBuf, File>,
    prove_calls: usize,
}

struct LowerProvenScanMemory;

impl ScanMemory for LowerProvenScanMemory {
    fn read_memory_at(&self, bytes: &mut [u8], _offset: u64) -> std::io::Result<usize> {
        bytes.fill(0);
        Ok(bytes.len())
    }
}

impl ScanIo for LowerProvenScanFixture {
    type Memory = LowerProvenScanMemory;

    fn open_maps(
        &mut self,
        _: &ProcessView,
        _: &mut CaptureWorkBudget,
    ) -> std::io::Result<Box<dyn Read>> {
        Ok(Box::new(std::io::Cursor::new(self.maps.clone())))
    }

    fn open_mem(
        &mut self,
        _: &ProcessView,
        _: &mut CaptureWorkBudget,
    ) -> std::io::Result<LowerProvenScanMemory> {
        Ok(LowerProvenScanMemory)
    }

    fn final_generation(
        &mut self,
        view: &ProcessView,
        _: &mut CaptureWorkBudget,
    ) -> Result<(), String> {
        view.run_while_same(|| ())
    }

    fn held_identity(&mut self, _file: &File) -> Option<MappedFile> {
        Some(self.held)
    }

    fn range_identity(
        &mut self,
        _: &ProcessView,
        _: u64,
        _: u64,
        _: &mut CaptureWorkBudget,
    ) -> Result<std::io::Result<crate::discovery::identity::FileIdentity>, String> {
        Ok(Ok(self.held.identity))
    }

    fn prove_original_file_diagnosed(
        &mut self,
        _: &ProcessView,
        _: &File,
        _: &MappedFile,
        _: ObjectKey,
        _: (u64, u64),
        _: &mut CaptureWorkBudget,
    ) -> WitnessOutcome {
        self.prove_calls += 1;
        self.outcomes
            .pop_front()
            .expect("one scripted verdict per witness query")
    }

    fn lower_candidates(
        &mut self,
        _: &ProcessView,
        _: &Path,
        _: &mut CaptureWorkBudget,
    ) -> Result<Vec<PathBuf>, String> {
        Ok(self.candidates.clone())
    }

    fn open_lower_candidate(
        &mut self,
        _: &ProcessView,
        candidate: &Path,
        _: &mut CaptureWorkBudget,
    ) -> Result<File, String> {
        self.served
            .get(candidate)
            .and_then(|file| file.try_clone().ok())
            .ok_or_else(|| format!("unscripted lower candidate {}", candidate.display()))
    }
}

/// Drive one full deep scan over the LowerProven fixture and return
/// the outcome, the maps key, the witness query count, and the
/// caller-budget work delta. The provider file at
/// `dir/libprov.so` must already exist (one write per test keeps
/// pins stable across the compared scans).
fn scan_lower_proven_provider(
    dir: &tempfile::TempDir,
    outcomes: Vec<WitnessOutcome>,
    candidates: Vec<PathBuf>,
    served: HashMap<PathBuf, File>,
) -> (ScanOutcome, ObjectKey, usize, u64) {
    use std::os::unix::fs::MetadataExt as _;
    let so_path = dir.path().join("libprov.so");
    let view =
        ProcessView::open(ProcessViewId(702), std::process::id()).expect("the test process opens");
    let key_file = std::fs::File::open(&so_path).expect("the fixture provider opens");
    let mut mounts = MountTableCache::default();
    let mut key_budget = CaptureWorkBudget::default();
    let key = crate::discovery::identity::retained_object_key_cached(
        &view,
        &key_file,
        &mut mounts,
        &mut key_budget,
    )
    .expect("the fixture key resolves");
    let (major, minor, ino) = (key.device.major, key.device.minor, key.inode);
    let maps = format!(
        "7f1000000000-7f1000001000 r-xp 00000000 {major:02x}:{minor:02x} {ino} {}\n\
             7f1000001000-7f1000002000 r--p 00001000 {major:02x}:{minor:02x} {ino} {}\n\
             7f1000002000-7f1000003000 rw-p 00002000 {major:02x}:{minor:02x} {ino} {}\n",
        so_path.display(),
        so_path.display(),
        so_path.display(),
    );
    let meta = std::fs::metadata(&so_path).expect("the fixture provider stats");
    let held = MappedFile {
        identity: crate::discovery::identity::FileIdentity {
            dev: meta.dev(),
            ino: meta.ino(),
        },
        fs_magic: Some(K1_RED_OVERLAY_MAGIC),
    };
    let mut fixture = LowerProvenScanFixture {
        maps: maps.into_bytes(),
        held,
        outcomes: outcomes.into(),
        candidates,
        served,
        prove_calls: 0,
    };
    let mut budget = CaptureWorkBudget::default();
    let hooks = HookRegistry::builtin();
    let (outcome, _, _, _) = scan_view_with_examined(
        &ScanRequest {
            pid: view.pid(),
            hints: std::slice::from_ref(&so_path),
            hooks: &hooks,
        },
        &view,
        &mut budget,
        &mut fixture,
        true,
    )
    .expect("the scan must complete, not error");
    let prove_calls = fixture.prove_calls;
    (outcome, key, prove_calls, budget.work_units_count())
}

/// The real LowerProven arm threads the scan's budget through the
/// metered lower resolve: a Held scan and a LowerProven scan over
/// identical fixtures differ by exactly one direct lower-resolve
/// charge on the caller budget, and the LowerProven scan carries
/// no lower-identity gap. A fresh allowance or the unmetered
/// primitive at either the helper or the scan call site charges
/// the caller nothing for the resolve, collapsing the difference
/// to zero.
#[test]
fn examined_scan_lower_proven_arm_threads_the_caller_budget() {
    let dir = tempfile::tempdir().unwrap();
    let so_path = dir.path().join("libprov.so");
    let exe = std::fs::read("/bin/true").expect("a small system ELF reads");
    std::fs::write(&so_path, &exe).expect("the fixture provider writes");

    // One direct lower-resolve charge on this host's live mount table.
    let lower_file = std::fs::File::open(&so_path).unwrap();
    let mut resolve_budget = CaptureWorkBudget::default();
    let lower_key = lower_proven_key(&lower_file, &mut resolve_budget)
        .expect("a live budget binds the lower file");
    let resolve_cost = resolve_budget.work_units_count();
    assert!(
        resolve_cost >= 6,
        "a live resolve charges its caller: {resolve_cost}"
    );

    // Held scan: the witness proves the held file; no lower resolve.
    let (_held_outcome, held_key, held_queries, held_delta) = scan_lower_proven_provider(
        &dir,
        vec![WitnessOutcome {
            verdict: WitnessVerdict::SameFile,
            diagnosis: None,
        }],
        Vec::new(),
        HashMap::new(),
    );
    assert_eq!(held_queries, 1, "the held query runs once");
    assert_eq!(lower_key, held_key, "the lower key equals the maps key");

    // LowerProven scan: other-file held verdict, same-file lower verdict.
    let (lower_outcome, lower_maps_key, lower_queries, lower_delta) = scan_lower_proven_provider(
        &dir,
        vec![
            WitnessOutcome {
                verdict: WitnessVerdict::OtherFile,
                diagnosis: None,
            },
            WitnessOutcome {
                verdict: WitnessVerdict::SameFile,
                diagnosis: None,
            },
        ],
        vec![so_path.clone()],
        HashMap::from([(so_path, lower_file.try_clone().unwrap())]),
    );
    assert_eq!(lower_queries, 2, "held plus lower queries run");
    assert_eq!(
        lower_key, lower_maps_key,
        "the lower key equals the maps key"
    );
    assert!(
        lower_outcome.skipped().iter().all(|skip| !skip
            .reason
            .starts_with("lower mapping identity unavailable")),
        "a live resolve keeps no lower gap: {:?}",
        lower_outcome.skipped()
    );
    assert_eq!(
        lower_delta - held_delta,
        resolve_cost,
        "the scan pays exactly one lower resolve on its own budget \
             (held {held_delta}, lower {lower_delta}, direct {resolve_cost})"
    );
}

/// The real LowerProven arm resolves the proven lower FD, not the
/// stale upper file: with distinct upper and lower files, the
/// scan's lower resolve binds the lower file's identity. The
/// charge-delta twin above cannot see a wrong-FD swap (same file,
/// same charge), so this pins the descriptor instead of the cost —
/// and asserts no cross-read cost equality, staying immune to
/// mount-table churn.
#[test]
fn examined_scan_lower_proven_arm_resolves_the_proven_lower_file() {
    use std::os::unix::fs::MetadataExt as _;
    let dir = tempfile::tempdir().unwrap();
    let upper_path = dir.path().join("libprov.so");
    let lower_path = dir.path().join("liblower.so");
    let exe = std::fs::read("/bin/true").expect("a small system ELF reads");
    std::fs::write(&upper_path, &exe).expect("the upper provider writes");
    std::fs::write(&lower_path, &exe).expect("the lower provider writes");
    let upper_id = {
        let meta = std::fs::metadata(&upper_path).expect("the upper provider stats");
        (meta.dev(), meta.ino())
    };
    let lower_file = std::fs::File::open(&lower_path).unwrap();
    let lower_id = {
        let meta = lower_file.metadata().expect("the lower provider stats");
        (meta.dev(), meta.ino())
    };
    assert_ne!(upper_id, lower_id, "the twin files are distinct objects");

    reset_lower_proven_resolved_for_test();
    let (lower_outcome, _, lower_queries, _) = scan_lower_proven_provider(
        &dir,
        vec![
            WitnessOutcome {
                verdict: WitnessVerdict::OtherFile,
                diagnosis: None,
            },
            WitnessOutcome {
                verdict: WitnessVerdict::SameFile,
                diagnosis: None,
            },
        ],
        vec![lower_path.clone()],
        HashMap::from([(lower_path, lower_file.try_clone().unwrap())]),
    );
    assert_eq!(lower_queries, 2, "held plus lower queries run");
    assert_eq!(
        lower_proven_resolved_for_test(),
        Some(lower_id),
        "the arm resolves the proven lower file"
    );
    assert_ne!(
        lower_proven_resolved_for_test(),
        Some(upper_id),
        "the stale upper file is never resolved"
    );
    assert!(
        lower_outcome.skipped().iter().all(|skip| !skip
            .reason
            .starts_with("lower mapping identity unavailable")),
        "a live resolve keeps no lower gap: {:?}",
        lower_outcome.skipped()
    );
}

/// Fix A: admission charges each unique table once. Byte-identical
/// repeats skip the candidate charge but still decode (per-view results
/// are never served from a cache); byte-different tables charge again.
#[test]
fn repeat_table_bytes_skip_the_candidate_charge_but_still_decode() {
    fn table_snapshot(version: u64, fields: usize) -> Vec<u8> {
        let mut snapshot = vec![0u8; 8 + fields * 8];
        snapshot[..8].copy_from_slice(&version.to_le_bytes());
        for slot in 0..fields {
            let at = 8 + slot * 8;
            snapshot[at..at + 8].copy_from_slice(&0x1500u64.to_le_bytes());
        }
        snapshot
    }

    let maps = parse_maps(
        b"1000-3000 r-xp 00000000 08:01 7 /lib/provider.so\n\
              7000-9000 r--p 00001000 08:01 7 /lib/provider.so\n",
    )
    .unwrap();
    let map_index = MapIndex::new(&maps).unwrap();
    let mut budget = CaptureWorkBudget::default();

    let first_snapshot = table_snapshot(0x0203, 104);
    let first = decode_exact_table(
        &first_snapshot,
        0x7000,
        LinuxLayout::Lp64,
        &map_index,
        &mut budget,
        None,
    )
    .expect("a valid table decodes")
    .expect("all slots walkable");
    assert_eq!(budget.table_candidates_count(), 1);

    let repeat = decode_exact_table(
        &first_snapshot,
        0x7000,
        LinuxLayout::Lp64,
        &map_index,
        &mut budget,
        None,
    )
    .expect("a valid table decodes")
    .expect("the repeat decodes too, never from a cache");
    assert_eq!(repeat, first);
    assert_eq!(
        budget.table_candidates_count(),
        1,
        "byte-identical repeats must not burn another candidate"
    );

    let other_snapshot = table_snapshot(0x0003, 92);
    let other = decode_exact_table(
        &other_snapshot,
        0x7000,
        LinuxLayout::Lp64,
        &map_index,
        &mut budget,
        None,
    )
    .expect("a valid table decodes")
    .expect("different bytes decode");
    assert_ne!(other.version, first.version);
    assert_eq!(
        budget.table_candidates_count(),
        2,
        "byte-different tables burn again"
    );
}

// Two scans, one file: authored maps reference a real copied binary so the
// ELF-snapshot read has real bytes to charge. Executable mapping only: the
// group carries code (candidate_groups keeps it) but no readable data
// pages, so no target-memory reads pollute the per-scan I/O delta.
struct ElfExportFactsFixture {
    _dir: tempfile::TempDir,
    path: PathBuf,
    maps: String,
    mem: File,
    next_view: u32,
}

impl ScanIo for ElfExportFactsFixture {
    type Memory = File;
    fn open_maps(
        &mut self,
        _: &ProcessView,
        _: &mut CaptureWorkBudget,
    ) -> std::io::Result<Box<dyn Read>> {
        Ok(Box::new(std::io::Cursor::new(
            self.maps.clone().into_bytes(),
        )))
    }
    fn open_mem(&mut self, _: &ProcessView, _: &mut CaptureWorkBudget) -> std::io::Result<File> {
        self.mem.try_clone()
    }
    fn final_generation(
        &mut self,
        view: &ProcessView,
        _: &mut CaptureWorkBudget,
    ) -> Result<(), String> {
        view.run_while_same(|| ())
    }
}

impl ElfExportFactsFixture {
    fn new() -> Self {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("provider.so");
        std::fs::copy("/bin/sh", &path).unwrap();
        Self::wrap(dir, path)
    }

    /// A real hook-exporting provider, so sparse tests pin facts — not
    /// just the absence of facts — on files past the old whole-size gate.
    fn new_provider() -> Self {
        let dir = tempfile::tempdir().unwrap();
        let c = dir.path().join("provider.c");
        let path = dir.path().join("provider.so");
        std::fs::write(
            &c,
            "unsigned long C_GetFunctionList(void **p){(void)p;return 0;}\n\
                 unsigned long NSC_GetFunctionList(void **p){(void)p;return 0;}\n",
        )
        .unwrap();
        let ok = std::process::Command::new("gcc")
            .args(["-shared", "-fPIC", "-o"])
            .arg(&path)
            .arg(&c)
            .status()
            .unwrap()
            .success();
        assert!(ok, "gcc failed for the provider fixture");
        Self::wrap(dir, path)
    }

    fn wrap(dir: tempfile::TempDir, path: PathBuf) -> Self {
        let view = ProcessView::open(ProcessViewId(71), std::process::id()).unwrap();
        let file = File::open(&path).unwrap();
        let key = crate::discovery::identity::retained_object_key(
            &view,
            &file,
            &mut CaptureWorkBudget::default(),
        )
        .unwrap();
        let maps = format!(
            "1000-2000 r-xp 00000000 {:x}:{:x} {} {}\n",
            key.device.major,
            key.device.minor,
            key.inode,
            path.display(),
        );
        let mem = tempfile::tempfile().unwrap();
        mem.set_len(0x2000).unwrap();
        Self {
            _dir: dir,
            path,
            maps,
            mem,
            next_view: 72,
        }
    }

    fn scan(&mut self, budget: &mut CaptureWorkBudget) -> ScanOutcome {
        let id = self.next_view;
        self.next_view += 1;
        let view = ProcessView::open(ProcessViewId(id), std::process::id()).unwrap();
        let hints = [self.path.clone()];
        let hooks = HookRegistry::builtin();
        scan_process_view_with_io(
            &ScanRequest {
                pid: view.pid(),
                hints: &hints,
                hooks: &hooks,
            },
            &view,
            budget,
            self,
        )
        .unwrap()
    }
}

#[test]
fn second_view_of_same_file_reads_no_elf_bytes() {
    let mut fixture = ElfExportFactsFixture::new();
    let file_len = std::fs::metadata(&fixture.path).unwrap().len();
    assert!(file_len > 0, "the fixture must have bytes worth caching");
    let mut budget = CaptureWorkBudget::default();

    // First scan reads the sparse ELF tables (plus maps and the mount table).
    let first = fixture.scan(&mut budget);
    let charged_first = budget.attempted_io_bytes();
    assert!(
        charged_first < file_len,
        "first scan charges sparse ELF tables, not the whole file: \
             {charged_first} < {file_len}"
    );
    assert_eq!(first.modules().len(), 1, "skipped: {:?}", first.skipped());

    // Second scan of the same file: maps/mountinfo bytes only, no ELF re-read.
    let second = fixture.scan(&mut budget);
    let charged_second = budget.attempted_io_bytes() - charged_first;
    assert_eq!(second.modules().len(), 1, "skipped: {:?}", second.skipped());
    assert_eq!(
        second.modules()[0].decoder_abi,
        first.modules()[0].decoder_abi,
        "both scans report the same ABI"
    );
    assert_eq!(
        second.modules()[0].exports,
        first.modules()[0].exports,
        "both scans report the same export names"
    );
    assert!(
        charged_second < file_len,
        "second scan must not re-read {file_len} ELF bytes (charged {charged_second})"
    );
    assert!(
        charged_second < charged_first,
        "the cache hit charges no ELF bytes: {charged_second} < {charged_first}"
    );
}

#[test]
fn changed_file_rereads_elf() {
    use std::io::Write as _;

    let mut fixture = ElfExportFactsFixture::new();
    let mut budget = CaptureWorkBudget::default();
    let first = fixture.scan(&mut budget);
    assert_eq!(first.modules().len(), 1, "skipped: {:?}", first.skipped());
    let charged_first = budget.attempted_io_bytes();

    // A size-changing rewrite between scans (same path and inode).
    let mut rewritten = std::fs::OpenOptions::new()
        .append(true)
        .open(&fixture.path)
        .unwrap();
    rewritten.write_all(&[0; 1024]).unwrap();
    drop(rewritten);
    let new_len = std::fs::metadata(&fixture.path).unwrap().len();

    // A changed file misses the cache: the ELF tables are read and charged again.
    let second = fixture.scan(&mut budget);
    let charged_second = budget.attempted_io_bytes() - charged_first;
    assert!(
        charged_second < new_len,
        "changed file is re-read sparsely: {charged_second} < {new_len}"
    );
    assert_eq!(second.modules().len(), 1, "skipped: {:?}", second.skipped());

    // A third scan hits the new pin: strictly fewer bytes than the re-read.
    let third = fixture.scan(&mut budget);
    let charged_third = budget.attempted_io_bytes() - charged_first - charged_second;
    assert_eq!(third.modules().len(), 1, "skipped: {:?}", third.skipped());
    assert!(
        charged_third < charged_second,
        "the re-read tables are cached again: {charged_third} < {charged_second}"
    );

    // The reported facts come from the new bytes, not the cached read.
    let file = File::open(&fixture.path).unwrap();
    let snapshot = ElfSnapshot::read(&file).unwrap();
    let hooks = HookRegistry::builtin();
    let wanted = hooks.names();
    let expected: Vec<String> = snapshot
        .exports_matching(&wanted)
        .unwrap()
        .into_iter()
        .map(|(name, _)| name)
        .collect();
    assert_eq!(second.modules()[0].decoder_abi, Some(snapshot.abi()));
    assert_eq!(second.modules()[0].exports, expected);
}

#[test]
fn oversize_file_exports_are_checked_sparsely() {
    // A hook-exporting provider sparsely extended past the
    // per-operation allowance (the libxul shape): the export check
    // still reports facts, charging tables rather than the file.
    // Explicit small limits keep the fixture fast.
    let mut fixture = ElfExportFactsFixture::new_provider();
    let oversize = 2 * 1024 * 1024;
    std::fs::OpenOptions::new()
        .write(true)
        .open(&fixture.path)
        .unwrap()
        .set_len(oversize)
        .unwrap();
    let file_len = std::fs::metadata(&fixture.path).unwrap().len();
    let limits = ScanLimits {
        per_object_bytes: 1024 * 1024,
        total_bytes: u64::MAX,
    };
    assert!(file_len > limits.per_object_bytes);

    let mut budget = CaptureWorkBudget::new(limits);
    let outcome = fixture.scan(&mut budget);
    assert_eq!(
        outcome.modules().len(),
        1,
        "skipped: {:?}",
        outcome.skipped()
    );
    assert!(
        !outcome.modules()[0].exports.is_empty(),
        "hook exports must be reported past the per-object cap"
    );
    assert!(
        outcome
            .skipped()
            .iter()
            .all(|skip| !skip.reason.contains("too_large")),
        "no whole-size gate on the export check: {:?}",
        outcome.skipped()
    );
    assert!(
        budget.attempted_io_bytes() < file_len,
        "charged bytes must be tables, not the {file_len}-byte file: {}",
        budget.attempted_io_bytes()
    );
}

#[test]
fn sparse_read_charges_bounded_bytes() {
    // A 2 MiB provider: a whole-file read would charge megabytes, while
    // the export tables cost kilobytes.
    let mut fixture = ElfExportFactsFixture::new_provider();
    std::fs::OpenOptions::new()
        .write(true)
        .open(&fixture.path)
        .unwrap()
        .set_len(2 * 1024 * 1024)
        .unwrap();

    let mut budget = CaptureWorkBudget::default();
    let outcome = fixture.scan(&mut budget);
    assert_eq!(
        outcome.modules().len(),
        1,
        "skipped: {:?}",
        outcome.skipped()
    );
    assert!(
        !outcome.modules()[0].exports.is_empty(),
        "hook exports must be reported"
    );
    assert!(
        budget.attempted_io_bytes() < 1024 * 1024,
        "first scan must charge ELF tables, not the 2 MiB file: {}",
        budget.attempted_io_bytes()
    );
}

#[test]
fn retained_export_reads_preserve_getter_facts_and_refuse_exhausted_budgets() {
    let fixture = ElfExportFactsFixture::new_provider();
    let file = File::open(&fixture.path).unwrap();
    let size = file.metadata().unwrap().len();
    let wanted = ["C_GetFunctionList", "NSC_GetFunctionList", "not_exported"];
    let (abi, exports, _) = p11scope_manifest::elf::read_export_facts(&file, &wanted).unwrap();
    assert_eq!(exports.len(), 2, "standard and vendor getter controls");

    let mut budget = CaptureWorkBudget::new(ScanLimits {
        per_object_bytes: size,
        total_bytes: size,
    });
    assert_eq!(
        read_retained_export_facts_budgeted(&file, &wanted, &mut budget).unwrap(),
        (abi, exports.clone())
    );
    assert_eq!(budget.attempted_io_bytes(), size);

    let mut bounded = CaptureWorkBudget::new(ScanLimits {
        per_object_bytes: size,
        total_bytes: size - 1,
    });
    let error = read_retained_export_facts_budgeted(&file, &wanted, &mut bounded).unwrap_err();
    assert!(error.contains(IO_CEILING_REASON), "{error}");
    assert_eq!(bounded.attempted_io_bytes(), size - 1);

    let mut expired = CaptureWorkBudget::default();
    expired.set_deadline(Some(0));
    let error = read_retained_export_facts_budgeted(&file, &wanted, &mut expired).unwrap_err();
    assert!(error.contains(SCAN_DEADLINE_REASON), "{error}");
    assert_eq!(expired.attempted_io_bytes(), 0);

    let mut inventory = CaptureWorkBudget::for_inventory(inventory_limits(size, 2, 1, 1, 1, 1));
    assert!(read_retained_export_facts_budgeted(&file, &wanted, &mut inventory).is_err());
    assert_eq!(inventory.attempted_io_bytes(), 0, "no active scan");
    let window = inventory.begin_window(WindowId::new(1), u64::MAX).unwrap();
    let scan = inventory.checkpoint(window.clone()).unwrap();
    assert_eq!(
        read_retained_export_facts_budgeted(&file, &wanted, &mut inventory).unwrap(),
        (abi, exports)
    );
    assert_eq!(inventory.attempted_io_bytes(), size);
    let error = read_retained_export_facts_budgeted(&file, &wanted, &mut inventory).unwrap_err();
    assert!(error.contains(IO_CEILING_REASON), "{error}");
    assert_eq!(inventory.attempted_io_bytes(), size);
    inventory.finish_scan(scan).unwrap();
    inventory.finish_window(window).unwrap();
}

#[test]
fn sparse_export_charge_applies_capture_ceiling_post_hoc() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("provider.so");
    std::fs::copy("/bin/sh", &path).unwrap();
    let file = File::open(&path).unwrap();
    let hooks = HookRegistry::builtin();
    let wanted = hooks.names();

    // No room for even the ELF header: the identical ceiling skip today's
    // mid-read abort produces, with the budget saturated as today.
    let mut budget = CaptureWorkBudget::new(ScanLimits {
        per_object_bytes: u64::MAX,
        total_bytes: 10,
    });
    let error = read_export_facts_budgeted(&file, &wanted, &mut budget).unwrap_err();
    assert_eq!(error, format!("read failed: {IO_CEILING_REASON}"));
    assert_eq!(budget.attempted_io_bytes(), 10);

    // Room for the tables: bounded bytes charged, facts equal the oracle.
    let mut budget = CaptureWorkBudget::new(ScanLimits {
        per_object_bytes: u64::MAX,
        total_bytes: u64::MAX,
    });
    let (abi, exports) = read_export_facts_budgeted(&file, &wanted, &mut budget).unwrap();
    let charged = budget.attempted_io_bytes();
    assert!(
        charged > 0 && charged < 1024 * 1024,
        "the tables must cost bounded bytes: {charged}"
    );
    let snapshot = ElfSnapshot::read(&file).unwrap();
    assert_eq!(abi, snapshot.abi());
    assert_eq!(exports, snapshot.exports_matching(&wanted).unwrap());
}

/// A3-M1 hardening: a failed post-read re-pin refuses with the pin's own
/// I/O message — never folded into the changed-file retry. `before` and
/// the mismatching pin are real `pin_of` values from two files (distinct
/// inodes, so deterministically unequal); the I/O error carries `pin_of`'s
/// verbatim `fstat failed` shape. (An end-to-end injection would need an
/// fd-closing hook — racy under parallel tests — or a `pin_of` seam, so
/// the decision itself is pinned here; the call-site wiring is enforced
/// by the dead-code lint denying an uncalled helper.)
#[test]
fn post_read_pin_io_error_reports_its_own_message() {
    let dir = tempfile::tempdir().unwrap();
    let first = dir.path().join("first.so");
    let second = dir.path().join("second.so");
    std::fs::copy("/bin/sh", &first).unwrap();
    std::fs::copy("/bin/sh", &second).unwrap();
    let before = pin_of(&File::open(&first).unwrap()).unwrap();
    let other = pin_of(&File::open(&second).unwrap()).unwrap();
    assert_ne!(other, before, "distinct files pin distinctly");

    // The I/O arm: a failed re-pin reports its own message, still refused.
    let io = "fstat failed: simulated I/O failure".to_string();
    assert_eq!(
        check_pin_after_read(Err(io.clone()), &before),
        Err(io),
        "a pin I/O error must not be misdescribed as a change"
    );
    // The refusal arm: a changed file keeps the retry message.
    assert_eq!(
        check_pin_after_read(Ok(other), &before),
        Err("file changed while it was being scanned - retry".to_string())
    );
    // The stable arm: an unchanged file passes with no refusal.
    assert_eq!(check_pin_after_read(Ok(before), &before), Ok(()));
}

/// SYSPLAN E07: a saturated table budget must still recognize unchanged
/// repeats. 512 distinct candidate tables sharing one endpoint set fill
/// the ceiling; an unchanged rescan of two of them must decode both with
/// no new charges and no exhaustion evidence — budget-limited absence
/// must never look like the tables disappeared.
#[test]
fn e07_saturated_table_budget_still_recognizes_unchanged_repeats() {
    let maps = parse_maps(
        b"1000-3000 r-xp 00000000 08:01 7 /lib/provider.so\n\
              7000-80000 r--p 00001000 08:01 7 /lib/provider.so\n",
    )
    .unwrap();
    let map_index = MapIndex::new(&maps).unwrap();
    let table_len = 8 + 104 * 8;
    let mut snapshot = vec![0u8; 512 * table_len];
    for table in 0..512 {
        let base = table * table_len;
        snapshot[base..base + 8].copy_from_slice(&0x0203u64.to_ne_bytes());
        for slot in 0..104 {
            let at = base + 8 + slot * 8;
            snapshot[at..at + 8].copy_from_slice(&0x1500u64.to_ne_bytes());
        }
    }
    let mut budget = CaptureWorkBudget::default();
    let (tables, skipped) = detect_tables(&snapshot, 0x7000, &map_index, &mut budget);
    assert_eq!(tables.len(), 512, "all distinct candidates decode");
    assert!(
        skipped.is_empty(),
        "exactly filling the ceiling refuses nothing: {skipped:?}"
    );
    assert_eq!(budget.table_candidates_count(), 512);
    assert!(
        tables
            .windows(2)
            .all(|pair| pair[0].entries == pair[1].entries),
        "512 candidate tables share few endpoints"
    );

    // An unchanged rescan of two of the same tables at their own
    // addresses: repeats, recognized under the saturated cap.
    let rescan = snapshot[..2 * table_len].to_vec();
    let (repeated, rescan_skipped) = detect_tables(&rescan, 0x7000, &map_index, &mut budget);
    assert_eq!(
        repeated.len(),
        2,
        "an unchanged rescan under a saturated cap still decodes its repeats"
    );
    assert_eq!(repeated[0], tables[0]);
    assert_eq!(repeated[1], tables[1]);
    assert_eq!(
        budget.table_candidates_count(),
        512,
        "repeats must not burn new candidates"
    );
    assert!(
        rescan_skipped.is_empty(),
        "nothing new was refused, so no exhaustion evidence is owed: {rescan_skipped:?}"
    );
}

/// SYSPLAN E09: one unchanged interface rescanned 513 times charges the
/// 512-record lifetime allowance once. Attempted I/O and work accrue on
/// every rescan — uniqueness deduplicates cardinality, never work.
#[test]
fn e09_repeated_interface_rescans_charge_once_but_work_every_time() {
    let maps = parse_maps(
        b"0-1000 r--p 00000000 08:01 7 /lib/provider.so\n\
              1000-3000 r-xp 00001000 08:01 7 /lib/provider.so\n\
              7000-9000 r--p 00002000 08:01 7 /lib/provider.so\n",
    )
    .unwrap();
    let map_index = MapIndex::new(&maps).unwrap();
    let name_file = tempfile::NamedTempFile::new().unwrap();
    std::fs::write(name_file.path(), b"_PKCS 11\0").unwrap();
    let mem = File::open(name_file.path()).unwrap();
    let table = ScannedTable {
        version: (2, 40),
        walk: "full",
        entries: Vec::new(),
        null_entries: Vec::new(),
        unpinned: Vec::new(),
        address: 0x7000,
        file_offset: Some(0x2000),
        live_return: false,
        manifest_supported: false,
        extension_impossible: false,
    };
    let mut snapshot = vec![0u8; INTERFACE_BYTES];
    snapshot[..WORD].copy_from_slice(&1u64.to_ne_bytes());
    snapshot[WORD..2 * WORD].copy_from_slice(&table.address.to_ne_bytes());
    let key = ObjectKey::of(&maps[0]);
    let mut budget = CaptureWorkBudget::default();

    let mut first_io = 0;
    for scan in 0..513 {
        let mut operation_bytes = 0;
        let (interfaces, skipped) = scan_interfaces(
            &snapshot,
            &mem,
            std::slice::from_ref(&table),
            &map_index,
            key,
            &mut budget,
            &mut operation_bytes,
        );
        assert_eq!(
            interfaces.len(),
            1,
            "rescan {scan}: the unchanged interface still decodes"
        );
        assert_eq!(interfaces[0].name_class, "exact_standard");
        assert!(
            skipped.is_empty(),
            "rescan {scan}: a repeat refuses nothing: {skipped:?}"
        );
        if scan == 0 {
            first_io = budget.attempted_io_bytes();
            assert!(first_io > 0, "the name read charges attempted I/O");
        }
    }
    assert_eq!(
        budget.interface_records_count(),
        1,
        "513 rescans of one interface consume one lifetime record"
    );
    assert_eq!(
        budget.attempted_io_bytes(),
        513 * first_io,
        "attempted I/O accrues per rescan, independent of uniqueness"
    );
    assert_eq!(
        budget.work_units_count(),
        513,
        "work accrues per rescan, independent of uniqueness"
    );
}

/// SYSPLAN E09 countercontrol: a changed table at a reused address is a
/// new interface, not a repeat — while a genuine repeat across processes
/// sharing one provider inode stays free.
#[test]
fn e09_changed_table_at_a_reused_address_charges_again() {
    let maps = parse_maps(
        b"1000-3000 r-xp 00000000 08:01 7 /lib/provider.so\n\
              7000-9000 r--p 00001000 08:01 7 /lib/provider.so\n",
    )
    .unwrap();
    let map_index = MapIndex::new(&maps).unwrap();
    let table_v2 = ScannedTable {
        version: (2, 3),
        walk: "full",
        entries: Vec::new(),
        null_entries: Vec::new(),
        unpinned: Vec::new(),
        address: 0x7000,
        file_offset: Some(0),
        live_return: false,
        manifest_supported: false,
        extension_impossible: false,
    };
    let mut table_v3 = table_v2.clone();
    table_v3.version = (3, 2);
    let mut snapshot = vec![0u8; INTERFACE_BYTES];
    snapshot[WORD..2 * WORD].copy_from_slice(&0x7000u64.to_ne_bytes());
    let mem = tempfile::tempfile().unwrap();
    let key = ObjectKey::of(&maps[0]);
    let mut budget = CaptureWorkBudget::default();
    let mut operation_bytes = 0;

    let (first, skipped) = scan_interfaces(
        &snapshot,
        &mem,
        std::slice::from_ref(&table_v2),
        &map_index,
        key,
        &mut budget,
        &mut operation_bytes,
    );
    assert_eq!(first.len(), 1);
    assert!(skipped.is_empty());
    assert_eq!(budget.interface_records_count(), 1);

    // Same address, changed table: a new interface, charged again.
    let (changed, skipped) = scan_interfaces(
        &snapshot,
        &mem,
        std::slice::from_ref(&table_v3),
        &map_index,
        key,
        &mut budget,
        &mut operation_bytes,
    );
    assert_eq!(changed.len(), 1, "the changed table still decodes");
    assert!(skipped.is_empty());
    assert_eq!(
        budget.interface_records_count(),
        2,
        "a changed table at a reused address is not a false repeat"
    );

    // The original table again: a genuine repeat, free.
    let (repeat, skipped) = scan_interfaces(
        &snapshot,
        &mem,
        std::slice::from_ref(&table_v2),
        &map_index,
        key,
        &mut budget,
        &mut operation_bytes,
    );
    assert_eq!(repeat.len(), 1);
    assert!(skipped.is_empty());
    assert_eq!(
        budget.interface_records_count(),
        2,
        "a genuine repeat must not burn another record"
    );
}

/// SYSPLAN E09 runtime countercontrol: anonymous tables have no stable
/// file owner, so their interfaces are scoped to one process generation
/// and sensitive to content — a freed slot reallocated with different
/// entries at a reused address charges again.
#[test]
fn e09_runtime_interface_repeats_are_view_scoped_and_content_sensitive() {
    let maps = parse_maps(
        b"1000-3000 r-xp 00000000 08:01 7 /lib/provider.so\n\
              7000-9000 rw-p 00000000 00:00 0\n",
    )
    .unwrap();
    let map_index = MapIndex::new(&maps).unwrap();
    let entry = |file_offset: u64| ScannedEntry {
        name: function_name(0).unwrap(),
        object: ObjectKey::of(&maps[0]),
        object_path: "/lib/provider.so".to_string(),
        file_offset,
    };
    let table = ScannedTable {
        version: (2, 3),
        walk: "full",
        entries: vec![entry(0x100)],
        null_entries: vec![function_name(1).unwrap()],
        unpinned: Vec::new(),
        address: 0x7000,
        file_offset: None,
        live_return: false,
        manifest_supported: false,
        extension_impossible: false,
    };
    let mut changed = table.clone();
    changed.entries = vec![entry(0x200)];
    let mut snapshot = vec![0u8; INTERFACE_BYTES];
    snapshot[WORD..2 * WORD].copy_from_slice(&0x7000u64.to_ne_bytes());
    let mem = tempfile::tempfile().unwrap();
    let key = ObjectKey::of(&maps[0]);
    let mut budget = CaptureWorkBudget::default();
    let mut operation_bytes = 0;
    let scan = |budget: &mut CaptureWorkBudget,
                operation_bytes: &mut u64,
                tables: &[ScannedTable],
                view: ProcessViewId|
     -> usize {
        let (interfaces, skipped) = scan_interfaces_for_layout(
            LinuxLayout::Lp64,
            &snapshot,
            0,
            &mem,
            tables,
            &map_index,
            key,
            budget,
            operation_bytes,
            Some(view),
        );
        assert_eq!(interfaces.len(), 1, "every scan still decodes");
        assert!(skipped.is_empty(), "{skipped:?}");
        budget.interface_records_count()
    };

    assert_eq!(
        scan(
            &mut budget,
            &mut operation_bytes,
            std::slice::from_ref(&table),
            ProcessViewId(0)
        ),
        1
    );
    assert_eq!(
        scan(
            &mut budget,
            &mut operation_bytes,
            std::slice::from_ref(&table),
            ProcessViewId(0)
        ),
        1,
        "an unchanged repeat in the same generation is free"
    );
    assert_eq!(
        scan(
            &mut budget,
            &mut operation_bytes,
            std::slice::from_ref(&table),
            ProcessViewId(1)
        ),
        2,
        "a new process generation is not a repeat"
    );
    assert_eq!(
        scan(
            &mut budget,
            &mut operation_bytes,
            &[changed],
            ProcessViewId(1)
        ),
        3,
        "changed entries at a reused address charge again"
    );
}

/// The scan-to-live-candidate boundary: only verified absence is benign.
/// Every bounded/incomplete outcome — ceilings, stops, refusals, partial
/// reads — truncates, and unknown future reasons fail closed.
#[test]
fn no_table_skip_reason_ends_with_the_discover_action() {
    assert_eq!(
        no_table_found_reason("/usr/lib64/pkcs11/libsofthsm2.so", false),
        "no function table was found in its file-backed data; a table built at run time in \
             .bss or on the heap is outside the memory scan's reach; to observe it, run \
             p11scope-discover --module /usr/lib64/pkcs11/libsofthsm2.so -o <manifest.json> and \
             pass --manifest <manifest.json>"
    );
    let hinted = no_table_found_reason("/opt/p11.so", true);
    assert!(
        hinted.starts_with("matched a --module hint; "),
        "{hinted:?} must keep the hint prefix"
    );
    assert!(
        hinted.ends_with(
            "; to observe it, run p11scope-discover --module /opt/p11.so -o <manifest.json> \
                 and pass --manifest <manifest.json>"
        ),
        "{hinted:?} must end with the action naming its own path"
    );
    assert!(!hinted.contains('\n'), "{hinted:?} must stay one line");
}

#[test]
fn no_table_found_reason_quotes_paths_needing_shell_quoting() {
    let spaced = no_table_found_reason("/opt/my providers/p11.so", false);
    assert!(
        spaced.ends_with(
            "; to observe it, run p11scope-discover --module '/opt/my providers/p11.so' -o \
                 <manifest.json> and pass --manifest <manifest.json>"
        ),
        "{spaced:?} must quote a path with spaces"
    );
    assert!(!spaced.contains('\n'), "{spaced:?} must stay one line");
    let quoted = no_table_found_reason("/opt/p11's;rm/x.so", false);
    assert!(
        quoted.contains("--module '/opt/p11'\\''s;rm/x.so' -o"),
        "{quoted:?} must escape the quote and stay one shell word"
    );
}

#[test]
fn scan_skip_truncation_classifier_marks_only_verified_absence_benign() {
    let mut budget = CaptureWorkBudget::default();
    let table_reason = budget.table_exhaustion_reason().unwrap();
    let interface_reason = budget.interface_exhaustion_reason().unwrap();
    let undecoded_reason = undecoded_file_reason(&budget);
    let rx_gap = rx_resident_data_reason("/opt/p11.so", false);
    let rx_gap_hinted = rx_resident_data_reason("/opt/p11.so", true);
    let rx_unknown = rx_unproven_segment_reason("/opt/p11.so", false);
    let rx_unknown_hinted = rx_unproven_segment_reason("/opt/p11.so", true);
    let truncating = [
        IO_CEILING_REASON,
        WORK_CEILING_REASON,
        SCAN_DEADLINE_REASON,
        SCAN_CLOCK_REASON,
        MAPS_CEILING_REASON,
        MAPS_ENTRY_CEILING_REASON,
        MOUNTINFO_CEILING_REASON,
        MOUNTINFO_ENTRY_CEILING_REASON,
        table_reason.as_str(),
        interface_reason.as_str(),
        undecoded_reason.as_str(),
        "too_large (123 bytes; per-object cap is 456)",
        MAPPING_CHANGED_REASON,
        "memory scan refused: final mapping validation unavailable: gone",
        "memory scan refused: initial mapping validation unavailable: gone",
        "memory scan refused: process generation changed during acquisition: gone",
        "file changed while it was being scanned - retry",
        "partial snapshot of one data mapping: read 3 of 9 bytes: the read failed: gone",
        // Owner rule 2026-11-09 (data-always): a deleted mapping may
        // still carry executable code, so it truncates — never
        // verified absence.
        "deleted mapping",
        REPLACED_PROVIDER_REASON,
        // Owner-approved 2026-09-27: F-14's version skip is retired, so
        // its constant is gone; fail-closed coverage stays via the
        // unknown-reason entry below.
        "some future reason",
        // Executable-segment-data gap: unscanned file-backed data is
        // unknown, never verified absence.
        RX_RESIDENT_DATA_MARKER,
        rx_gap.as_str(),
        rx_gap_hinted.as_str(),
        // Unproven-executable-segment gap: the fail-closed arm for
        // sectionless or otherwise unevaluated RX contents.
        RX_UNPROVEN_SEGMENT_MARKER,
        rx_unknown.as_str(),
        rx_unknown_hinted.as_str(),
    ];
    for reason in truncating {
        assert!(
            scan_skip_truncates(reason),
            "{reason:?} must truncate the scan it came from"
        );
    }
    let plain = no_table_found_reason("/opt/p11.so", false);
    let hinted = no_table_found_reason("/opt/p11.so", true);
    let benign = [
        plain.as_str(),
        hinted.as_str(),
        "not mapped in the target",
        "no absolute pathname in /proc/<pid>/maps",
        "ambiguous \\012 pathname",
        "non-UTF-8 pathname",
    ];
    for reason in benign {
        assert!(
            !scan_skip_truncates(reason),
            "{reason:?} is verified absence, not truncation"
        );
    }
}

/// The replaced-file reason stays neutral: the scan skipped before it
/// opened the file, so it must not claim the mapping is (or is not) a
/// provider. Pinned byte-exactly; renderers match this text.
#[test]
fn replaced_provider_reason_stays_neutral_and_truncating() {
    assert_eq!(
        REPLACED_PROVIDER_REASON,
        "replaced on disk while running; not examined, calls not counted"
    );
    assert!(
        scan_skip_truncates(REPLACED_PROVIDER_REASON),
        "the neutral wording must still truncate coverage"
    );
}

/// The executable-segment-data gap reason stays a named truncating
/// gap: byte-exact marker, one line, quoting like its sibling, and
/// never the verified-absence marker.
#[test]
fn rx_resident_data_reason_names_a_truncating_gap() {
    assert_eq!(
        RX_RESIDENT_DATA_MARKER,
        "file-backed data inside an executable segment was not scanned"
    );
    for hinted in [false, true] {
        let reason = rx_resident_data_reason("/opt/p11.so", hinted);
        assert!(
            reason.contains(RX_RESIDENT_DATA_MARKER),
            "{reason:?} must carry the gap marker"
        );
        assert!(
            !reason.contains(NO_TABLE_FOUND_MARKER),
            "{reason:?} must never read as verified absence"
        );
        assert!(!reason.contains('\n'), "{reason:?} must stay one line");
        assert!(
            scan_skip_truncates(&reason),
            "{reason:?} must truncate the scan it came from"
        );
    }
    let spaced = rx_resident_data_reason("/opt/my providers/p11.so", false);
    assert!(
        spaced.contains("--module '/opt/my providers/p11.so' -o"),
        "{spaced:?} must quote a path with spaces"
    );
}

/// The unproven-executable-segment gap reason stays a named
/// truncating gap: byte-exact marker, one line, quoting like its
/// sibling, never the verified-absence marker — and never the
/// data-positive marker either (unproven is not positive evidence).
#[test]
fn rx_unproven_segment_reason_names_a_truncating_gap() {
    assert_eq!(
        RX_UNPROVEN_SEGMENT_MARKER,
        "an executable segment that could not be proven code-only was not scanned"
    );
    for hinted in [false, true] {
        let reason = rx_unproven_segment_reason("/opt/p11.so", hinted);
        assert!(
            reason.contains(RX_UNPROVEN_SEGMENT_MARKER),
            "{reason:?} must carry the gap marker"
        );
        assert!(
            !reason.contains(NO_TABLE_FOUND_MARKER),
            "{reason:?} must never read as verified absence"
        );
        assert!(
            !reason.contains(RX_RESIDENT_DATA_MARKER),
            "{reason:?} must not claim positive data evidence"
        );
        assert!(!reason.contains('\n'), "{reason:?} must stay one line");
        assert!(
            scan_skip_truncates(&reason),
            "{reason:?} must truncate the scan it came from"
        );
    }
    let spaced = rx_unproven_segment_reason("/opt/my providers/p11.so", false);
    assert!(
        spaced.contains("--module '/opt/my providers/p11.so' -o"),
        "{spaced:?} must quote a path with spaces"
    );
    assert!(
        reason_is_rx_gap(&rx_resident_data_reason("/opt/p11.so", false)),
        "the backstop dedupe must recognize the data gap"
    );
    assert!(
        reason_is_rx_gap(&spaced),
        "the backstop dedupe must recognize the unproven gap"
    );
    assert!(
        !reason_is_rx_gap(&no_table_found_reason("/opt/p11.so", false)),
        "the backstop dedupe must not mistake absence for a gap"
    );
}

/// A never-read module's gap row renders as the named unproven gap:
/// the unproven marker (never absence, never positive data), one
/// line, truncating, and recognized by the backstop dedupe.
#[test]
fn rx_gap_reason_renders_unevaluated_as_the_unproven_gap() {
    for hinted in [false, true] {
        let reason = rx_gap_reason(RxSegmentProof::Unevaluated, "/opt/p11.so", hinted);
        assert!(
            reason.contains(RX_UNPROVEN_SEGMENT_MARKER),
            "{reason:?} must carry the named gap marker"
        );
        assert!(
            !reason.contains(NO_TABLE_FOUND_MARKER),
            "{reason:?} must never read as verified absence"
        );
        assert!(
            !reason.contains(RX_RESIDENT_DATA_MARKER),
            "{reason:?} must not claim positive data evidence"
        );
        assert!(!reason.contains('\n'), "{reason:?} must stay one line");
        assert!(
            scan_skip_truncates(&reason),
            "{reason:?} must truncate the scan it came from"
        );
        assert!(
            reason_is_rx_gap(&reason),
            "the backstop dedupe must recognize the never-read gap"
        );
    }
}

/// Scripted maps for the `--module`-names-a-replaced-copy shape: one
/// executable group rendering `<hint> (deleted)`. Memory reads stay
/// off; the flag is about the mapping pass, not `/proc/<pid>/mem`.
struct DeletedHintFixture {
    maps: Vec<u8>,
}

struct DeletedHintMemory;

impl ScanMemory for DeletedHintMemory {
    fn read_memory_at(&self, _bytes: &mut [u8], _offset: u64) -> std::io::Result<usize> {
        Err(std::io::Error::other("memory not scripted"))
    }
}

impl ScanIo for DeletedHintFixture {
    type Memory = DeletedHintMemory;

    fn open_maps(
        &mut self,
        _: &ProcessView,
        _: &mut CaptureWorkBudget,
    ) -> std::io::Result<Box<dyn Read>> {
        Ok(Box::new(std::io::Cursor::new(self.maps.clone())))
    }

    fn open_mem(
        &mut self,
        _: &ProcessView,
        _: &mut CaptureWorkBudget,
    ) -> std::io::Result<DeletedHintMemory> {
        Err(std::io::Error::other("mem not scripted"))
    }

    fn final_generation(
        &mut self,
        view: &ProcessView,
        _: &mut CaptureWorkBudget,
    ) -> Result<(), String> {
        view.run_while_same(|| ())
    }
}

/// A `--module` hint naming the replaced copy matches its still-mapped
/// `<path> (deleted)` group: the scan names the replaced-file gap and
/// never reports the hint as "not mapped in the target". The group is
/// still never opened or attached.
#[test]
fn module_hint_naming_a_replaced_copy_names_the_gap_not_a_miss() {
    let dir = tempfile::tempdir().unwrap();
    let hint = dir.path().join("libtok.so");
    std::fs::write(&hint, b"provider bytes").unwrap();
    let maps = format!(
        "7f0000000000-7f0000001000 r-xp 00000000 08:01 4242 {} (deleted)\n",
        hint.display()
    );
    let mut fixture = DeletedHintFixture {
        maps: maps.into_bytes(),
    };
    let view = ProcessView::open(ProcessViewId(502), std::process::id()).unwrap();
    let mut budget = CaptureWorkBudget::default();
    let (outcome, _, hints_examined, _) = scan_view_with_examined(
        &ScanRequest {
            pid: view.pid(),
            hints: std::slice::from_ref(&hint),
            hooks: &HookRegistry::builtin(),
        },
        &view,
        &mut budget,
        &mut fixture,
        false,
    )
    .expect("the scan must complete, not error");
    assert!(hints_examined, "the scan reached the hint loop");
    assert!(
        outcome.modules().is_empty(),
        "a replaced copy is never attached, got {:?}",
        outcome.modules()
    );
    let reasons: Vec<(&str, &str)> = outcome
        .skipped()
        .iter()
        .map(|skip| (skip.subject.as_str(), skip.reason.as_str()))
        .collect();
    assert!(
        reasons
            .iter()
            .any(|(subject, reason)| subject.ends_with(" (deleted)")
                && *reason == REPLACED_PROVIDER_REASON),
        "the hint names the replaced-file gap, got {reasons:?}"
    );
    assert!(
        !reasons
            .iter()
            .any(|(_, reason)| *reason == HINT_NOT_MAPPED_REASON),
        "the replaced copy is mapped, never missed, got {reasons:?}"
    );
}

/// Non-UTF-8 twin of the replaced-copy hint match: `mapped_path`
/// classifies `\012`-free paths ending in ` (deleted)` as a deleted
/// mapping before the UTF-8 check, so the stripped comparison must run
/// in the OsStr/bytes domain — never through `str` — or the hint is
/// misreported as not mapped.
#[test]
fn non_utf8_hint_naming_a_replaced_copy_names_the_gap_not_a_miss() {
    use std::os::unix::ffi::{OsStrExt as _, OsStringExt as _};
    let dir = tempfile::tempdir().unwrap();
    let hint = dir
        .path()
        .join(std::ffi::OsString::from_vec(b"libtok\xff.so".to_vec()));
    std::fs::write(&hint, b"provider bytes").unwrap();
    let mut maps = b"7f0000000000-7f0000001000 r-xp 00000000 08:01 4242 ".to_vec();
    maps.extend_from_slice(hint.as_os_str().as_bytes());
    maps.extend_from_slice(b" (deleted)\n");
    let mut fixture = DeletedHintFixture { maps };
    let view = ProcessView::open(ProcessViewId(502), std::process::id()).unwrap();
    let mut budget = CaptureWorkBudget::default();
    let (outcome, _, hints_examined, _) = scan_view_with_examined(
        &ScanRequest {
            pid: view.pid(),
            hints: std::slice::from_ref(&hint),
            hooks: &HookRegistry::builtin(),
        },
        &view,
        &mut budget,
        &mut fixture,
        false,
    )
    .expect("the scan must complete, not error");
    assert!(hints_examined, "the scan reached the hint loop");
    assert!(
        outcome.modules().is_empty(),
        "a replaced copy is never attached, got {:?}",
        outcome.modules()
    );
    let reasons: Vec<(&str, &str)> = outcome
        .skipped()
        .iter()
        .map(|skip| (skip.subject.as_str(), skip.reason.as_str()))
        .collect();
    assert!(
        reasons
            .iter()
            .any(|(subject, reason)| subject.ends_with(" (deleted)")
                && *reason == REPLACED_PROVIDER_REASON),
        "the hint names the replaced-file gap, got {reasons:?}"
    );
    assert!(
        !reasons
            .iter()
            .any(|(_, reason)| *reason == HINT_NOT_MAPPED_REASON),
        "the replaced copy is mapped, never missed, got {reasons:?}"
    );
}

// Owner-approved 2026-09-27: `unsupported_version_of` and its matrix
// test are retired with F-14's version skip — future minors walk now,
// so there is no version refusal to classify. The version matrix lives
// on as `future_minor_version_words_walk_the_known_prefix` above.

// Owner-approved 2026-09-27: F-14's version skip is retired. Future
// minors now walk as known prefixes (see the tests below), so a
// version-shaped word that decodes nothing is data, not a refused
// table — the sweep stays silent and the render vocabulary keeps the
// legacy reason only so old captures still validate.
#[test]
fn short_future_minor_word_is_data_not_a_refused_table() {
    let maps = parse_maps(b"1000-3000 r-xp 00000000 08:01 7 /lib/provider.so\n").unwrap();
    let map_index = MapIndex::new(&maps).unwrap();
    let mut snapshot = vec![0u8; 64];
    snapshot[..8].copy_from_slice(&0x2902u64.to_ne_bytes());
    snapshot[16..24].copy_from_slice(&0x2902u64.to_ne_bytes());
    let mut budget = CaptureWorkBudget::default();
    let (tables, skipped) = detect_tables(&snapshot, 0x7000, &map_index, &mut budget);
    assert!(tables.is_empty(), "64 bytes cannot hold a 68-slot table");
    assert!(
        skipped.is_empty(),
        "no version skip is emitted: {skipped:?}"
    );
    // The public mapping still renders the legacy reason, finite
    // vocabulary: old captures validate unchanged.
    let out = crate::render::capture_skipped_out(&Skipped {
        subject: "discovery subject".into(),
        reason: "unsupported function-table version; the scanner does not walk this layout".into(),
    });
    assert_eq!(
        out.reason,
        "unsupported function-table version; the scanner does not walk this layout"
    );
}

// Owner-approved 2026-09-27: the scanner follows the same versioning
// rule as the helper/manifest path — any minor of a known major (2.x,
// 3.x) walks, newer minors as the known prefix; only a new major
// refuses. `tables_for` bounds every minor to its known prefix (68 /
// 104 slots), so no upper minor bound is needed here.
#[test]
fn future_minor_version_words_walk_the_known_prefix() {
    for (word, version, slots) in [
        (0x2902u64, (2u8, 41u8), 68usize),
        (0xff02, (2, 255), 68),
        (0x0303, (3, 3), 104),
        (0x0903, (3, 9), 104),
        (0xff03, (3, 255), 104),
    ] {
        let (decoded, spans, walk) = spans_for(word).expect("future minor walks");
        assert_eq!((decoded, walk), (version, "known_prefix"), "{word:#x}");
        assert_eq!(
            spans.iter().map(|span| span.fields().len()).sum::<usize>(),
            slots,
            "{version:?} walks its known-prefix slot count"
        );
    }
    // A new major stays refused: unknown layout, walk nothing.
    for word in [
        0x0004u64,
        0x0204,
        0x0304,
        0x0000,
        0xffff,
        0x1_0000,
        u64::MAX,
    ] {
        assert!(spans_for(word).is_none(), "{word:#x} must not be a table");
    }
}

// Owner-approved 2026-09-27: a complete future-minor table decodes and
// attaches as its known prefix — the [3,9] interface table as the
// 104-slot 3.2 layout, the [2,41] legacy table as the 68-slot layout —
// with no version skip.
#[test]
fn future_minor_tables_decode_as_known_prefix_without_a_version_skip() {
    let maps = parse_maps(b"1000-3000 r-xp 00000000 08:01 7 /lib/provider.so\n").unwrap();
    let map_index = MapIndex::new(&maps).unwrap();
    for (word, version, slots) in [(0x0903u64, (3u8, 9u8), 104usize), (0x2902, (2, 41), 68)] {
        let mut snapshot = vec![0u8; 8 + slots * 8];
        snapshot[..8].copy_from_slice(&word.to_ne_bytes());
        for slot in 0..slots {
            let at = 8 + slot * 8;
            snapshot[at..at + 8].copy_from_slice(&0x1500u64.to_ne_bytes());
        }
        let mut budget = CaptureWorkBudget::default();
        let (tables, skipped) = detect_tables(&snapshot, 0x7000, &map_index, &mut budget);
        assert_eq!(tables.len(), 1, "{version:?}: one table");
        assert_eq!(tables[0].version, version);
        assert_eq!(tables[0].walk, "known_prefix");
        assert_eq!(
            tables[0].entries.len() + tables[0].null_entries.len(),
            slots,
            "{version:?}: the known-prefix slots"
        );
        assert!(
            skipped
                .iter()
                .all(|reason| !reason.contains("unsupported function-table")),
            "{version:?}: no version skip: {skipped:?}"
        );
    }
}

// Owner-approved 2026-09-27: a new major ([4,0]) is refused — and the
// refusal is silent at the scan gate, exactly like the manifest path's
// `TableSet::Refuse` (empty walk, no skip): a version-shaped word for
// an unknown layout is data, not a table.
#[test]
fn new_major_version_word_is_refused_without_a_skip() {
    assert!(spans_for(0x0004).is_none());
    let maps = parse_maps(b"1000-3000 r-xp 00000000 08:01 7 /lib/provider.so\n").unwrap();
    let map_index = MapIndex::new(&maps).unwrap();
    let mut snapshot = vec![0u8; 64];
    snapshot[..8].copy_from_slice(&0x0004u64.to_ne_bytes());
    let mut budget = CaptureWorkBudget::default();
    let (tables, skipped) = detect_tables(&snapshot, 0x7000, &map_index, &mut budget);
    assert!(tables.is_empty());
    assert!(
        skipped.is_empty(),
        "a refused major leaves no skip: {skipped:?}"
    );
}

fn inventory_limits(
    window_io: u64,
    window_work: u64,
    decoded_tables: usize,
    decoded_entries: usize,
    interfaces: usize,
    retained_tables: usize,
) -> InventoryDiscoveryLimits {
    InventoryDiscoveryLimits::new(
        window_io,
        InventoryWindowLimits::new(
            window_io,
            window_work,
            decoded_tables,
            decoded_entries,
            interfaces,
        )
        .unwrap(),
        InventoryRetainedLimits::new(
            retained_tables,
            retained_tables,
            retained_tables,
            4,
            4,
            64 * 1024,
        )
        .unwrap(),
    )
    .unwrap()
}

/// Inventory limits with the usual four-entry file caches but a chosen
/// accounted-byte ceiling, for carried-cache byte-edge tests.
fn tight_export_limits(cache_bytes: u64) -> InventoryDiscoveryLimits {
    InventoryDiscoveryLimits::new(
        8 << 20,
        InventoryWindowLimits::new(8 << 20, 1 << 20, 4096, 32768, 4096).unwrap(),
        InventoryRetainedLimits::new(512, 512, 512, 4, 4, cache_bytes).unwrap(),
    )
    .unwrap()
}

fn table_identity(index: u64) -> TableIdentity {
    TableIdentity {
        device: Device { major: 8, minor: 1 },
        inode: index + 1,
        file_offset: index * 8,
        version_word: 0x2802,
        usable: 68,
    }
}

#[test]
fn inventory_limits_are_checked_and_detailed_legacy_stays_the_default() {
    assert!(InventoryWindowLimits::new(0, 1, 1, 1, 1).is_err());
    assert!(InventoryWindowLimits::new(1, 0, 1, 1, 1).is_err());
    assert!(InventoryRetainedLimits::new(0, 1, 1, 1, 1, 1).is_err());
    let window = InventoryWindowLimits::new(8, 1, 1, 1, 1).unwrap();
    let retained = InventoryRetainedLimits::new(1, 1, 1, 1, 1, 1).unwrap();
    assert!(InventoryDiscoveryLimits::new(0, window, retained).is_err());
    assert!(InventoryDiscoveryLimits::new(9, window, retained).is_err());

    let mut detailed = CaptureWorkBudget::default();
    assert_eq!(detailed.policy(), DiscoveryPolicy::DetailedLegacy);
    for _ in 0..MAX_TABLE_CANDIDATES {
        assert!(detailed.admit_table(1));
    }
    assert!(!detailed.admit_table(1));
    assert!(
        detailed.begin_window(WindowId::new(1), 10).is_err(),
        "DetailedLegacy does not silently opt into renewable inventory work"
    );
}

#[test]
fn inventory_windows_renew_work_io_and_decode_but_keep_evidence_and_keys() {
    let limits = inventory_limits(4, 2, 1, 68, 1, 4);
    let mut budget = CaptureWorkBudget::for_inventory(limits);
    assert!(budget.remaining_window_io().is_err());
    assert!(!budget.charge(1), "inventory work needs an active window");

    let first = budget.begin_window(WindowId::new(1), 100).unwrap();
    let first_scan = budget.checkpoint(first.clone()).unwrap();
    assert!(budget.charge(1));
    assert!(budget.admit_decoded_table(68));
    let identity = table_identity(1);
    assert!(budget.note_table_admitted(identity));
    assert!(budget.charge(1));
    assert!(!budget.charge(1));
    // Owner-approved 2026-09-27: F-14's version-refusal counter is
    // retired with the skip (future minors walk now); stickiness of
    // prior loss stays covered by the work-units assertion below.
    budget.finish_scan(first_scan).unwrap();
    let first_receipt = budget.finish_window(first.clone()).unwrap();
    assert_eq!(first_receipt.work_units(), 2);
    assert_eq!(first_receipt.stop_reason(), Some(WORK_CEILING_REASON));
    assert_eq!(budget.retained_counts().tables, 1);
    assert!(
        budget.checkpoint(first.clone()).is_err(),
        "finished token is stale"
    );
    assert!(
        budget.begin_window(WindowId::new(1), 200).is_err(),
        "window IDs are monotonic"
    );

    let second = budget.begin_window(WindowId::new(2), 200).unwrap();
    let second_scan = budget.checkpoint(second.clone()).unwrap();
    assert!(budget.charge(1), "work allowance renews");
    assert!(budget.admit_decoded_table(68), "decode allowance renews");
    assert!(
        budget.note_table_admitted(identity),
        "a repeat remains valid"
    );
    assert!(budget.charge(1));
    assert_eq!(
        budget.retained_counts().tables,
        1,
        "repeat key does not grow retention"
    );
    assert_eq!(
        budget.work_units_count(),
        4,
        "lifetime work evidence is cumulative"
    );
    budget.finish_scan(second_scan).unwrap();
    budget.finish_window(second).unwrap();
}

#[test]
fn inventory_rejects_stale_missing_and_active_window_transitions() {
    let mut budget = CaptureWorkBudget::for_inventory(inventory_limits(8, 8, 2, 136, 2, 4));
    assert!(budget.remaining_window_io().is_err());
    let first = budget.begin_window(WindowId::new(7), 100).unwrap();
    let scan = budget.checkpoint(first.clone()).unwrap();
    let stale = scan.clone();
    let finished = scan.clone();
    assert!(
        budget.checkpoint(first.clone()).is_err(),
        "one scan owns the window"
    );
    assert!(budget.begin_window(WindowId::new(8), 200).is_err());
    assert!(budget.finish_window(first.clone()).is_err());
    budget.finish_scan(scan).unwrap();
    let current = budget.checkpoint(first.clone()).unwrap();
    assert!(
        budget.finish_scan(stale).is_err(),
        "scan A cannot finish scan B in the same window"
    );
    assert!(
        budget.finish_window(first.clone()).is_err(),
        "failed stale completion leaves scan B active"
    );
    assert!(
        budget.begin_window(WindowId::new(8), 200).is_err(),
        "failed stale completion cannot authorize renewal"
    );
    budget.finish_scan(current).unwrap();
    budget.finish_window(first.clone()).unwrap();
    assert!(budget.finish_scan(finished).is_err());
    assert!(budget.checkpoint(first.clone()).is_err());
    assert!(budget.begin_window(WindowId::new(6), 300).is_err());
    assert!(
        !budget.note_table_admitted(table_identity(99)),
        "retained inventory state cannot change outside an owned scan"
    );
}

#[test]
fn inventory_tokens_are_bound_to_one_budget_domain() {
    let limits = inventory_limits(8, 8, 2, 136, 2, 4);
    let mut first_budget = CaptureWorkBudget::for_inventory(limits);
    let mut second_budget = CaptureWorkBudget::for_inventory(limits);
    let first = first_budget.begin_window(WindowId::new(1), 100).unwrap();
    let second = second_budget.begin_window(WindowId::new(1), 100).unwrap();

    assert!(
        second_budget.checkpoint(first.clone()).is_err(),
        "equal caller IDs do not transfer authority across budgets"
    );
    let scan = second_budget.checkpoint(second.clone()).unwrap();
    second_budget.finish_scan(scan).unwrap();
    second_budget.finish_window(second).unwrap();
    first_budget.finish_window(first).unwrap();
}

#[test]
fn inventory_scan_serial_overflow_refuses_without_creating_an_owner() {
    let mut budget = CaptureWorkBudget::for_inventory(inventory_limits(8, 8, 2, 136, 2, 4));
    let window = budget.begin_window(WindowId::new(1), 100).unwrap();
    budget.set_next_scan_serial_for_test(u64::MAX);

    assert!(budget.checkpoint(window.clone()).is_err());
    assert!(
        budget.finish_window(window).is_ok(),
        "overflow must not install a phantom active scan"
    );
}

#[test]
fn inventory_window_deadline_survives_nested_deadline_clear() {
    let mut budget = CaptureWorkBudget::for_inventory(inventory_limits(8, 8, 2, 136, 2, 4));
    let first = budget.begin_window(WindowId::new(1), 10).unwrap();
    let scan = budget.checkpoint(first.clone()).unwrap();
    budget.set_deadline(Some(5));
    assert_eq!(budget.check_deadline(Some(5)), Some(SCAN_DEADLINE_REASON));
    budget.set_deadline(None);
    assert_eq!(
        budget.stopped_reason(),
        Some(SCAN_DEADLINE_REASON),
        "clearing a nested deadline cannot clear the window stop"
    );
    budget.finish_scan(scan).unwrap();
    budget.finish_window(first).unwrap();

    let second = budget.begin_window(WindowId::new(2), 20).unwrap();
    let scan = budget.checkpoint(second.clone()).unwrap();
    budget.set_deadline(Some(30));
    assert_eq!(budget.check_deadline(Some(19)), None);
    assert_eq!(budget.check_deadline(Some(20)), Some(SCAN_DEADLINE_REASON));
    budget.finish_scan(scan).unwrap();
    budget.finish_window(second).unwrap();
}

#[test]
fn inventory_decoder_retains_513_candidates_and_charges_repeats_across_windows() {
    let table_len = 8 + 68 * 8;
    let table_end = 0x7000 + 514 * table_len as u64;
    let maps = parse_maps(
        format!(
            "1000-3000 r-xp 00000000 08:01 7 /lib/provider.so\n\
                 7000-{table_end:x} r--p 00001000 08:01 9 /lib/tables.so\n"
        )
        .as_bytes(),
    )
    .unwrap();
    let map_index = MapIndex::new(&maps).unwrap();
    let mut snapshot = vec![0u8; table_len];
    snapshot[..8].copy_from_slice(&0x2802u64.to_ne_bytes());
    for slot in 0..68 {
        let at = 8 + slot * 8;
        snapshot[at..at + 8].copy_from_slice(&0x1500u64.to_ne_bytes());
    }

    let limits = inventory_limits(8, 68, 1, 68, 1, 513);
    let mut budget = CaptureWorkBudget::for_inventory(limits);
    for index in 0..513u64 {
        let token = budget
            .begin_window(WindowId::new(index + 1), u64::MAX)
            .unwrap();
        let scan = budget.checkpoint(token.clone()).unwrap();
        let address = 0x7000 + index * table_len as u64;
        assert!(
            decode_exact_table(
                &snapshot,
                address,
                LinuxLayout::Lp64,
                &map_index,
                &mut budget,
                None,
            )
            .unwrap()
            .is_some(),
            "candidate {index} passes the actual decoder"
        );
        budget.finish_scan(scan).unwrap();
        budget.finish_window(token).unwrap();
    }
    assert_eq!(budget.retained_counts().tables, 513);
    assert_eq!(budget.table_candidates_count(), 513);
    assert_eq!(budget.decoded_table_entries_count(), 513 * 68);
    assert_eq!(budget.work_units_count(), 513 * 68);
    assert_eq!(budget.refusal_counts(), (0, 0));

    let token = budget.begin_window(WindowId::new(514), u64::MAX).unwrap();
    let scan = budget.checkpoint(token.clone()).unwrap();
    assert!(
        decode_exact_table(
            &snapshot,
            0x7000,
            LinuxLayout::Lp64,
            &map_index,
            &mut budget,
            None,
        )
        .unwrap()
        .is_some(),
        "a repeat still traverses the actual decoder"
    );
    assert_eq!(budget.retained_counts().tables, 513);
    assert_eq!(budget.table_candidates_count(), 514);
    assert_eq!(budget.decoded_table_entries_count(), 514 * 68);
    assert_eq!(budget.work_units_count(), 514 * 68);
    budget.finish_scan(scan).unwrap();
    budget.finish_window(token).unwrap();

    let token = budget.begin_window(WindowId::new(515), u64::MAX).unwrap();
    let scan = budget.checkpoint(token.clone()).unwrap();
    assert!(
        decode_exact_table(
            &snapshot,
            0x7000 + 513 * table_len as u64,
            LinuxLayout::Lp64,
            &map_index,
            &mut budget,
            None,
        )
        .is_err(),
        "the configured retained-key limit refuses one decoded candidate over"
    );
    assert_eq!(budget.retained_counts().tables, 513);
    assert_eq!(budget.table_candidates_count(), 515);
    assert_eq!(budget.decoded_table_entries_count(), 515 * 68);
    assert_eq!(budget.work_units_count(), 515 * 68);
    assert_eq!(budget.refusal_counts(), (1, 0));
    budget.finish_scan(scan).unwrap();
    budget.finish_window(token).unwrap();
}

#[test]
fn inventory_runtime_interface_and_cache_bounds_are_independent_and_exact() {
    let window = InventoryWindowLimits::new(1024, 32, 4, 512, 4).unwrap();
    let retained = InventoryRetainedLimits::new(2, 1, 1, 1, 1, u64::MAX).unwrap();
    let limits = InventoryDiscoveryLimits::new(1024, window, retained).unwrap();
    let mut budget = CaptureWorkBudget::for_inventory(limits);
    let token = budget.begin_window(WindowId::new(1), u64::MAX).unwrap();
    let scan = budget.checkpoint(token.clone()).unwrap();

    let runtime = |view| RuntimeTableIdentity {
        view: ProcessViewId(view),
        address: 0x1000,
        version_word: 0x2802,
        usable: 68,
        content: u64::from(view),
    };
    assert!(budget.note_runtime_table_admitted(runtime(1)));
    assert!(!budget.note_runtime_table_admitted(runtime(2)));

    let interface = |flags| InterfaceIdentity {
        table: InterfaceTableKey::File(table_identity(1)),
        name: InterfaceNameKey::Null,
        flags,
    };
    assert!(budget.note_interface_admitted(interface(1)));
    assert!(!budget.note_interface_admitted(interface(2)));

    let file = File::open("/bin/sh").unwrap();
    let inspected = p11scope_manifest::identity::inspect_file(&file).unwrap();
    let pin = pin_of(&file).unwrap();
    let fd_dev = file.metadata().unwrap().dev();
    let key = |inode| InspectedFileKey {
        device: Device { major: 8, minor: 1 },
        inode,
        pin,
        fd_dev,
    };
    assert!(budget.note_inspected_file(key(1), inspected.clone()));
    assert!(!budget.note_inspected_file(key(2), inspected));

    let facts = ElfExportFacts {
        abi: ElfAbi::Lp64,
        exports: vec![("C_GetFunctionList".into(), 7)],
        getter_present: false,
        witness_fault: false,
        rx_segment_proof: RxSegmentProof::CodeOnly,
        rx_data_ranges: Vec::new(),
        excluded_anchor_ranges: Vec::new(),
    };
    assert!(budget.note_elf_export_facts(key(1), facts.clone()));
    assert!(!budget.note_elf_export_facts(key(2), facts));
    assert_eq!(budget.retained_counts().runtime_tables, 1);
    assert_eq!(budget.retained_counts().interfaces, 1);
    assert_eq!(budget.retained_counts().inspected, 1);
    assert_eq!(budget.retained_counts().exports, 1);

    budget.finish_scan(scan).unwrap();
    budget.finish_window(token).unwrap();
    let next = budget.begin_window(WindowId::new(2), u64::MAX).unwrap();
    assert!(budget.inspected_file(&key(1)).is_some());
    assert!(budget.elf_export_facts_for(&key(1)).is_some());
    budget.finish_window(next).unwrap();
}

/// Capture scans (DetailedLegacy) refuse inspection/export cache growth
/// past the capture entry ceilings: a long `--system` capture scanning
/// thousands of distinct files must not retain every file's facts
/// forever (pre-fix, all 4096 synthetic admissions below were kept).
#[test]
fn capture_file_caches_refuse_past_entry_ceilings() {
    let mut budget = CaptureWorkBudget::new(ScanLimits::default());
    let file = File::open("/bin/sh").unwrap();
    let inspected = p11scope_manifest::identity::inspect_file(&file).unwrap();
    let pin = pin_of(&file).unwrap();
    let fd_dev = file.metadata().unwrap().dev();
    let key = |inode| InspectedFileKey {
        device: Device { major: 8, minor: 1 },
        inode,
        pin,
        fd_dev,
    };
    let facts = ElfExportFacts {
        abi: ElfAbi::Lp64,
        exports: vec![("C_GetFunctionList".into(), 7)],
        getter_present: false,
        witness_fault: false,
        rx_segment_proof: RxSegmentProof::CodeOnly,
        rx_data_ranges: Vec::new(),
        excluded_anchor_ranges: Vec::new(),
    };
    assert!(budget.note_inspected_file(key(0), inspected.clone()));
    assert!(budget.note_elf_export_facts(key(0), facts.clone()));
    for i in 1..4 * CAPTURE_INSPECTION_CACHE_ENTRIES {
        let inode = i as u64;
        budget.note_inspected_file(key(inode), inspected.clone());
        budget.note_elf_export_facts(key(inode), facts.clone());
    }
    let snapshot = budget.retained_counts();
    let (inspected_len, exports_len) = (snapshot.inspected, snapshot.exports);
    assert!(
        inspected_len <= CAPTURE_INSPECTION_CACHE_ENTRIES,
        "inspected cache grew past its ceiling: {inspected_len}"
    );
    assert!(
        exports_len <= CAPTURE_EXPORT_CACHE_ENTRIES,
        "export cache grew past its ceiling: {exports_len}"
    );
}

/// Capture scans refuse file-cache growth past the capture byte ceiling:
/// a run of huge export lists (tens of thousands of symbols, as in big
/// test binaries) must not retain tens of MiB each without bound.
#[test]
fn capture_file_caches_refuse_past_byte_ceiling() {
    let mut budget = CaptureWorkBudget::new(ScanLimits::default());
    let file = File::open("/bin/sh").unwrap();
    let pin = pin_of(&file).unwrap();
    let fd_dev = file.metadata().unwrap().dev();
    let key = |inode| InspectedFileKey {
        device: Device { major: 8, minor: 1 },
        inode,
        pin,
        fd_dev,
    };
    // ~1 MiB of export names per value: 200 values would retain ~200 MiB.
    let exports: Vec<(String, u64)> = (0..20_000u64)
        .map(|i| (format!("exported_symbol_{i:06}"), i))
        .collect();
    let facts = ElfExportFacts {
        abi: ElfAbi::Lp64,
        exports,
        getter_present: false,
        witness_fault: false,
        rx_segment_proof: RxSegmentProof::CodeOnly,
        rx_data_ranges: Vec::new(),
        excluded_anchor_ranges: Vec::new(),
    };
    for i in 0..200 {
        budget.note_elf_export_facts(key(i), facts.clone());
    }
    let snapshot = budget.retained_counts();
    let (exports_len, bytes) = (snapshot.exports, snapshot.bytes);
    assert!(
        bytes <= CAPTURE_RETAINED_CACHE_BYTES,
        "export cache bytes grew past the ceiling: {bytes}"
    );
    assert!(
        exports_len < 200,
        "export cache admitted every huge value: {exports_len}"
    );
}

/// Capture scans refuse loader-facts growth past the export entry
/// ceiling (the loader map shares it).
#[test]
fn capture_loader_cache_refuses_past_entry_ceiling() {
    let mut budget = CaptureWorkBudget::new(ScanLimits::default());
    let file = File::open("/bin/sh").unwrap();
    let pin = pin_of(&file).unwrap();
    let key = |device| LoaderFactsKey { device, pin };
    let facts = LoaderElfFacts {
        abi: ElfAbi::Lp64,
        hook: Ok(None),
        state_address: Ok(None),
    };
    assert!(budget.note_loader_elf_facts(key(0), facts.clone()));
    for device in 1..4 * CAPTURE_EXPORT_CACHE_ENTRIES as u64 {
        budget.note_loader_elf_facts(key(device), facts.clone());
    }
    assert!(
        budget.loader_cache_len() <= CAPTURE_EXPORT_CACHE_ENTRIES,
        "loader cache grew past its ceiling: {}",
        budget.loader_cache_len()
    );
}

/// Two different files in two Btrfs subvolumes render the same maps
/// (device, inode) and the same whole Pin{ino,size,ctime} (39 of 40
/// host tries), differing only in the held fd's st_dev. Neither
/// inspection cache may hand one file's digest and exports to the
/// other.
#[test]
fn btrfs_equal_pin_twins_never_share_an_inspection() {
    let window = InventoryWindowLimits::new(1024, 32, 4, 512, 4).unwrap();
    let retained = InventoryRetainedLimits::new(2, 1, 1, 1, 1, u64::MAX).unwrap();
    let limits = InventoryDiscoveryLimits::new(1024, window, retained).unwrap();
    let mut budget = CaptureWorkBudget::for_inventory(limits);
    let token = budget.begin_window(WindowId::new(1), u64::MAX).unwrap();
    let scan = budget.checkpoint(token.clone()).unwrap();

    let file = File::open("/bin/sh").unwrap();
    let inspected = p11scope_manifest::identity::inspect_file(&file).unwrap();
    let pin = pin_of(&file).unwrap();
    // Both twins render one maps key and one pin; only the held fd's
    // st_dev (the subvolume's anonymous device) tells them apart.
    let twin_a = InspectedFileKey {
        device: Device {
            major: 0,
            minor: 140,
        },
        inode: 257,
        pin,
        fd_dev: 82,
    };
    let twin_b = InspectedFileKey {
        device: Device {
            major: 0,
            minor: 140,
        },
        inode: 257,
        pin,
        fd_dev: 97,
    };
    let facts = ElfExportFacts {
        abi: ElfAbi::Lp64,
        exports: vec![("C_GetFunctionList".into(), 7)],
        getter_present: false,
        witness_fault: false,
        rx_segment_proof: RxSegmentProof::CodeOnly,
        rx_data_ranges: Vec::new(),
        excluded_anchor_ranges: Vec::new(),
    };
    assert!(budget.note_inspected_file(twin_a, inspected));
    assert!(budget.note_elf_export_facts(twin_a, facts));
    assert_eq!(
        budget.inspected_file(&twin_b),
        None,
        "a different file with an equal maps key and pin must not reuse the cached inspection"
    );
    assert_eq!(
        budget.elf_export_facts_for(&twin_b),
        None,
        "a different file with an equal maps key and pin must not reuse the cached export facts"
    );

    budget.finish_scan(scan).unwrap();
    budget.finish_window(token).unwrap();
}

/// Healthy twin: the same file inspected twice reuses its cached
/// inspection and export facts (the cache still serves the common case).
#[test]
fn same_file_inspection_is_reused_from_cache() {
    let window = InventoryWindowLimits::new(1024, 32, 4, 512, 4).unwrap();
    let retained = InventoryRetainedLimits::new(2, 1, 1, 1, 1, u64::MAX).unwrap();
    let limits = InventoryDiscoveryLimits::new(1024, window, retained).unwrap();
    let mut budget = CaptureWorkBudget::for_inventory(limits);
    let token = budget.begin_window(WindowId::new(1), u64::MAX).unwrap();
    let scan = budget.checkpoint(token.clone()).unwrap();

    let file = File::open("/bin/sh").unwrap();
    let inspected = p11scope_manifest::identity::inspect_file(&file).unwrap();
    let key = InspectedFileKey {
        device: Device { major: 8, minor: 1 },
        inode: 7,
        pin: pin_of(&file).unwrap(),
        fd_dev: file.metadata().unwrap().dev(),
    };
    let facts = ElfExportFacts {
        abi: ElfAbi::Lp64,
        exports: vec![("C_GetFunctionList".into(), 7)],
        getter_present: false,
        witness_fault: false,
        rx_segment_proof: RxSegmentProof::CodeOnly,
        rx_data_ranges: Vec::new(),
        excluded_anchor_ranges: Vec::new(),
    };
    assert!(budget.note_inspected_file(key, inspected.clone()));
    assert!(budget.note_elf_export_facts(key, facts.clone()));
    assert_eq!(budget.inspected_file(&key), Some(inspected));
    assert_eq!(budget.elf_export_facts_for(&key), Some(facts));

    budget.finish_scan(scan).unwrap();
    budget.finish_window(token).unwrap();
}

#[test]
fn inventory_cache_byte_limit_accepts_exact_size_and_refuses_one_over() {
    let file = File::open("/bin/sh").unwrap();
    let key = InspectedFileKey {
        device: Device { major: 8, minor: 1 },
        inode: 7,
        pin: pin_of(&file).unwrap(),
        fd_dev: file.metadata().unwrap().dev(),
    };
    let exact = ElfExportFacts {
        abi: ElfAbi::Lp64,
        exports: vec![("C_GetFunctionList".into(), 7)],
        getter_present: false,
        witness_fault: false,
        rx_segment_proof: RxSegmentProof::CodeOnly,
        rx_data_ranges: Vec::new(),
        excluded_anchor_ranges: Vec::new(),
    };
    let exact_bytes = export_cache_bytes(&key, &exact);
    let window = InventoryWindowLimits::new(1024, 32, 4, 512, 4).unwrap();
    let retained = InventoryRetainedLimits::new(1, 1, 1, 1, 1, exact_bytes).unwrap();
    let mut budget = CaptureWorkBudget::for_inventory(
        InventoryDiscoveryLimits::new(1024, window, retained).unwrap(),
    );
    let token = budget.begin_window(WindowId::new(1), u64::MAX).unwrap();
    let scan = budget.checkpoint(token.clone()).unwrap();

    assert!(budget.note_elf_export_facts(key, exact.clone()));
    assert_eq!(budget.retained_counts().bytes, exact_bytes);
    let one_over = ElfExportFacts {
        abi: exact.abi,
        exports: vec![("C_GetFunctionList_".into(), 7)],
        getter_present: false,
        witness_fault: false,
        rx_segment_proof: RxSegmentProof::CodeOnly,
        rx_data_ranges: Vec::new(),
        excluded_anchor_ranges: Vec::new(),
    };
    assert_eq!(export_cache_bytes(&key, &one_over), exact_bytes + 1);
    assert!(!budget.note_elf_export_facts(key, one_over));
    assert_eq!(budget.elf_export_facts_for(&key), Some(exact));
    assert_eq!(budget.retained_counts().bytes, exact_bytes);

    budget.finish_scan(scan).unwrap();
    budget.finish_window(token).unwrap();
}

/// The loader-facts wrapper keeps its own entry allowance: a full
/// export map refuses further exports but never loader retention, and
/// the loader map refuses its own second entry past the same limit
/// value. Bytes share the one ceiling; a sealed budget refuses.
#[test]
fn inventory_loader_cache_bounds_are_separate_and_exact() {
    let file = File::open("/bin/sh").unwrap();
    let pin = pin_of(&file).unwrap();
    let fd_dev = file.metadata().unwrap().dev();
    let window = InventoryWindowLimits::new(1024, 32, 4, 512, 4).unwrap();
    let retained = InventoryRetainedLimits::new(2, 1, 1, 1, 1, u64::MAX).unwrap();
    let limits = InventoryDiscoveryLimits::new(1024, window, retained).unwrap();
    let mut budget = CaptureWorkBudget::for_inventory(limits);
    let token = budget.begin_window(WindowId::new(1), u64::MAX).unwrap();
    let scan = budget.checkpoint(token.clone()).unwrap();

    let export_key = |inode| InspectedFileKey {
        device: Device { major: 8, minor: 1 },
        inode,
        pin,
        fd_dev,
    };
    let exports = ElfExportFacts {
        abi: ElfAbi::Lp64,
        exports: vec![("C_GetFunctionList".into(), 7)],
        getter_present: false,
        witness_fault: false,
        rx_segment_proof: RxSegmentProof::CodeOnly,
        rx_data_ranges: Vec::new(),
        excluded_anchor_ranges: Vec::new(),
    };
    assert!(budget.note_elf_export_facts(export_key(1), exports.clone()));
    assert!(!budget.note_elf_export_facts(export_key(2), exports));

    let loader_key = |device| LoaderFactsKey { device, pin };
    let loader_facts = LoaderElfFacts {
        abi: ElfAbi::Lp64,
        hook: Ok(None),
        state_address: Ok(None),
    };
    // The export map is full, but the loader map counts separately.
    assert!(budget.note_loader_elf_facts(loader_key(1), loader_facts.clone()));
    assert_eq!(
        budget.loader_elf_facts_for(&loader_key(1)),
        Some(loader_facts.clone())
    );
    // The loader map's own allowance is the same limit value: one more
    // entry refuses.
    assert!(!budget.note_loader_elf_facts(loader_key(2), loader_facts.clone()));

    budget.finish_scan(scan).unwrap();
    budget.finish_window(token).unwrap();

    // Sealed on a fresh budget: the loader map is empty, so only the
    // no-active-scan gate can refuse (on the budget above, entry
    // fullness would refuse for the wrong reason).
    let mut sealed = CaptureWorkBudget::for_inventory(limits);
    let token = sealed.begin_window(WindowId::new(1), u64::MAX).unwrap();
    let scan = sealed.checkpoint(token.clone()).unwrap();
    sealed.finish_scan(scan).unwrap();
    assert!(!sealed.note_loader_elf_facts(loader_key(3), loader_facts));
    sealed.finish_window(token).unwrap();
}

/// The loader-facts byte gate is exact: a value sized exactly to the
/// shared ceiling retains, and one byte over refuses with the old value
/// intact.
#[test]
fn inventory_loader_cache_byte_limit_accepts_exact_size_and_refuses_one_over() {
    let pin = pin_of(&File::open("/bin/sh").unwrap()).unwrap();
    let key = LoaderFactsKey { device: 9, pin };
    let exact = LoaderElfFacts {
        abi: ElfAbi::Lp64,
        hook: Ok(None),
        state_address: Ok(None),
    };
    let exact_bytes = loader_cache_bytes(&key, &exact);
    let window = InventoryWindowLimits::new(1024, 32, 4, 512, 4).unwrap();
    let retained = InventoryRetainedLimits::new(1, 1, 1, 1, 1, exact_bytes).unwrap();
    let mut budget = CaptureWorkBudget::for_inventory(
        InventoryDiscoveryLimits::new(1024, window, retained).unwrap(),
    );
    let token = budget.begin_window(WindowId::new(1), u64::MAX).unwrap();
    let scan = budget.checkpoint(token.clone()).unwrap();

    assert!(budget.note_loader_elf_facts(key, exact.clone()));
    assert_eq!(budget.retained_counts().bytes, exact_bytes);
    let one_over = LoaderElfFacts {
        abi: exact.abi,
        hook: Err("e".into()),
        state_address: Ok(None),
    };
    assert_eq!(loader_cache_bytes(&key, &one_over), exact_bytes + 1);
    assert!(!budget.note_loader_elf_facts(key, one_over));
    assert_eq!(budget.loader_elf_facts_for(&key), Some(exact));
    assert_eq!(budget.retained_counts().bytes, exact_bytes);

    budget.finish_scan(scan).unwrap();
    budget.finish_window(token).unwrap();
}

#[test]
fn inventory_adaptive_windows_respect_policy_maxima_and_operation_continuations() {
    let maximum = InventoryWindowLimits::new(8, 8, 2, 136, 2).unwrap();
    let retained = InventoryRetainedLimits::new(4, 4, 4, 1, 1, 4096).unwrap();
    let limits = InventoryDiscoveryLimits::new(4, maximum, retained).unwrap();
    let mut budget = CaptureWorkBudget::for_inventory(limits);
    let oversized = InventoryWindowLimits::new(8, 9, 2, 136, 2).unwrap();
    assert!(
        budget
            .begin_window_with_limits(WindowId::new(1), oversized, 100)
            .is_err()
    );

    let small = InventoryWindowLimits::new(4, 2, 1, 68, 1).unwrap();
    let first = budget
        .begin_window_with_limits(WindowId::new(1), small, 100)
        .unwrap();
    let scan = budget.checkpoint(first.clone()).unwrap();
    assert_eq!(budget.allowed_io(3, 8), 1);
    budget.record_io(1);
    budget.finish_scan(scan).unwrap();
    budget.finish_window(first).unwrap();

    let second = budget
        .begin_window_with_limits(WindowId::new(2), small, 200)
        .unwrap();
    let scan = budget.checkpoint(second.clone()).unwrap();
    assert_eq!(
        budget.allowed_io(4, 1),
        0,
        "renewal does not reset a continued operation's size guard"
    );
    budget.finish_scan(scan).unwrap();
    budget.finish_window(second).unwrap();

    let third = budget
        .begin_window_with_limits(WindowId::new(3), small, 300)
        .unwrap();
    let scan = budget.checkpoint(third.clone()).unwrap();
    assert!(budget.admit_decoded_table(68));
    assert!(!budget.admit_decoded_table(1));
    budget.finish_scan(scan).unwrap();
    budget.finish_window(third).unwrap();

    let fourth = budget
        .begin_window_with_limits(WindowId::new(4), small, 400)
        .unwrap();
    let scan = budget.checkpoint(fourth.clone()).unwrap();
    assert!(budget.admit_decoded_interface());
    assert!(!budget.admit_decoded_interface());
    budget.finish_scan(scan).unwrap();
    budget.finish_window(fourth).unwrap();
}

#[test]
fn inventory_reader_exhausts_window_a_and_progresses_in_b_with_sticky_totals() {
    let mut budget = CaptureWorkBudget::for_inventory(inventory_limits(4, 32, 2, 136, 2, 4));
    let first = budget.begin_window(WindowId::new(1), u64::MAX).unwrap();
    let scan = budget.checkpoint(first.clone()).unwrap();
    let mut first_reader = std::io::Cursor::new(b"17 1\n".as_slice());
    assert_eq!(
        read_mountinfo_with(&mut first_reader, &mut budget, 8, |_| None).unwrap_err(),
        IO_CEILING_REASON
    );
    assert_eq!(budget.attempted_io_bytes(), 4);
    budget.finish_scan(scan).unwrap();
    let receipt = budget.finish_window(first).unwrap();
    assert_eq!(receipt.io_bytes(), 4);
    assert_eq!(receipt.stop_reason(), Some(IO_CEILING_REASON));

    let second = budget.begin_window(WindowId::new(2), u64::MAX).unwrap();
    let scan = budget.checkpoint(second.clone()).unwrap();
    let mut second_reader = std::io::Cursor::new(b"a\n".as_slice());
    assert_eq!(
        read_mountinfo_with(&mut second_reader, &mut budget, 8, |_| None).unwrap(),
        "a\n"
    );
    assert_eq!(
        budget.attempted_io_bytes(),
        6,
        "lifetime I/O stays cumulative"
    );
    budget.finish_scan(scan).unwrap();
    budget.finish_window(second).unwrap();
    assert_eq!(
        budget.window_exhaustions(),
        1,
        "the prior loss stays sticky"
    );
}

#[test]
fn inventory_export_preflight_refuses_before_excess_io() {
    let file = File::open("/bin/sh").unwrap();
    let hooks = HookRegistry::builtin();
    let mut budget = CaptureWorkBudget::for_inventory(inventory_limits(16, 32, 2, 136, 2, 4));
    let token = budget.begin_window(WindowId::new(1), u64::MAX).unwrap();
    let scan = budget.checkpoint(token.clone()).unwrap();
    let error = read_export_facts_budgeted(&file, &hooks.names(), &mut budget).unwrap_err();
    assert_eq!(error, format!("read failed: {IO_CEILING_REASON}"));
    assert_eq!(
        budget.attempted_io_bytes(),
        16,
        "the refused window drains its remainder, spending nothing beyond it"
    );
    budget.finish_scan(scan).unwrap();
    budget.finish_window(token).unwrap();
}

#[test]
fn inventory_export_refuses_without_owned_live_work() {
    // v0.8.0: the structural post-read debit replaced the reservation.
    // A window without a scan refuses before parsing (nothing spent);
    // a past deadline or an exhausted work allowance refuses after the
    // parse with its named stop (the structural debit is not refunded).
    let file = File::open("/bin/sh").unwrap();
    let size = file.metadata().unwrap().len();
    let wanted: [&str; 0] = [];

    let mut no_scan = CaptureWorkBudget::for_inventory(inventory_limits(size, 2, 1, 1, 1, 1));
    let window = no_scan.begin_window(WindowId::new(1), u64::MAX).unwrap();
    let error = read_raw_scan_facts_budgeted(&file, &wanted, &mut no_scan).unwrap_err();
    assert_eq!(
        error,
        "read failed: inventory discovery requires an active scan"
    );
    assert_eq!(no_scan.attempted_io_bytes(), 0);
    no_scan.finish_window(window).unwrap();

    let mut expired = CaptureWorkBudget::for_inventory(inventory_limits(size, 1 << 20, 1, 1, 1, 1));
    let window = expired.begin_window(WindowId::new(1), 0).unwrap();
    let scan = expired.checkpoint(window.clone()).unwrap();
    let error = read_raw_scan_facts_budgeted(&file, &wanted, &mut expired).unwrap_err();
    assert_eq!(error, SCAN_DEADLINE_REASON);
    assert!(
        expired.attempted_io_bytes() > 0,
        "the structural debit is not refunded by the deadline"
    );
    assert_eq!(expired.stopped_reason(), Some(SCAN_DEADLINE_REASON));
    expired.finish_scan(scan).unwrap();
    expired.finish_window(window).unwrap();

    let mut stopped = CaptureWorkBudget::for_inventory(inventory_limits(size, 1, 1, 1, 1, 1));
    let window = stopped.begin_window(WindowId::new(1), u64::MAX).unwrap();
    let scan = stopped.checkpoint(window.clone()).unwrap();
    assert!(stopped.charge(1));
    assert!(!stopped.charge(1));
    let error = read_raw_scan_facts_budgeted(&file, &wanted, &mut stopped).unwrap_err();
    assert_eq!(error, WORK_CEILING_REASON);
    assert!(
        stopped.attempted_io_bytes() > 0,
        "the structural debit is not refunded by the stop"
    );
    assert_eq!(stopped.stopped_reason(), Some(WORK_CEILING_REASON));
    stopped.finish_scan(scan).unwrap();
    stopped.finish_window(window).unwrap();
}

/// v0.8.0: the inventory full-length reservation is retired. A
/// sparse provider past the old 512 MiB object cap is examined
/// under a window far smaller than the file, charging its tables
/// rather than its length.
#[test]
fn inventory_export_check_charges_tables_not_file_length() {
    let fixture = ElfExportFactsFixture::new_provider();
    std::fs::OpenOptions::new()
        .write(true)
        .open(&fixture.path)
        .unwrap()
        .set_len(600 * 1024 * 1024)
        .unwrap();
    let file_len = std::fs::metadata(&fixture.path).unwrap().len();
    let wanted = ["C_GetFunctionList", "NSC_GetFunctionList", "not_exported"];
    let mut budget = CaptureWorkBudget::for_inventory(inventory_limits(
        8 << 20,
        1 << 20,
        4096,
        32768,
        4096,
        512,
    ));
    let window = budget.begin_window(WindowId::new(1), u64::MAX).unwrap();
    let scan = budget.checkpoint(window.clone()).unwrap();
    let file = File::open(&fixture.path).unwrap();
    let facts = read_raw_scan_facts_budgeted(&file, &wanted, &mut budget).unwrap();
    assert_eq!(facts.exports.len(), 2, "standard and vendor hooks");
    let charged = budget.attempted_io_bytes();
    assert!(
        charged > 0 && charged < file_len,
        "structural charge {charged} must sit between 0 and the {file_len}-byte file"
    );
    assert!(
        charged < 1024 * 1024,
        "tables of a small provider cost kilobytes, not {charged} bytes"
    );
    budget.finish_scan(scan).unwrap();
    budget.finish_window(window).unwrap();
}

/// v0.8.0: a failed export parse charges nothing beyond its probe,
/// and a starved window or a past deadline keeps its named gap —
/// never a size refusal. The C1 gate refuses malformed images before
/// any parse, charging only the 64-byte header probe it read.
#[test]
fn inventory_export_check_keeps_ceiling_and_deadline_gaps() {
    let malformed = tempfile::tempfile().unwrap();
    malformed.set_len(4096).unwrap();
    let mut failed = CaptureWorkBudget::for_inventory(inventory_limits(
        8 << 20,
        1 << 20,
        4096,
        32768,
        4096,
        512,
    ));
    let window = failed.begin_window(WindowId::new(1), u64::MAX).unwrap();
    let scan = failed.checkpoint(window.clone()).unwrap();
    let error = read_raw_scan_facts_budgeted(&malformed, &[], &mut failed).unwrap_err();
    assert!(
        error.contains("not parseable") || error.contains("not an ELF"),
        "a malformed image refuses by parse, got {error:?}"
    );
    assert_eq!(
        failed.attempted_io_bytes(),
        64,
        "a gate refusal debits only its header probe, nothing post-read"
    );
    failed.finish_scan(scan).unwrap();
    failed.finish_window(window).unwrap();

    let file = File::open("/bin/sh").unwrap();
    let mut starved =
        CaptureWorkBudget::for_inventory(inventory_limits(1, 1 << 20, 4096, 32768, 4096, 512));
    let window = starved.begin_window(WindowId::new(1), u64::MAX).unwrap();
    let scan = starved.checkpoint(window.clone()).unwrap();
    let error = read_raw_scan_facts_budgeted(&file, &[], &mut starved).unwrap_err();
    assert_eq!(error, format!("read failed: {IO_CEILING_REASON}"));
    starved.finish_scan(scan).unwrap();
    starved.finish_window(window).unwrap();

    let file = File::open("/bin/sh").unwrap();
    let mut expired = CaptureWorkBudget::for_inventory(inventory_limits(
        8 << 20,
        1 << 20,
        4096,
        32768,
        4096,
        512,
    ));
    let window = expired.begin_window(WindowId::new(1), 1).unwrap();
    let scan = expired.checkpoint(window.clone()).unwrap();
    let error = read_raw_scan_facts_budgeted(&file, &[], &mut expired).unwrap_err();
    assert_eq!(error, SCAN_DEADLINE_REASON);
    assert!(
        expired.attempted_io_bytes() > 0,
        "the structural debit is not refunded by the deadline"
    );
    expired.finish_scan(scan).unwrap();
    expired.finish_window(window).unwrap();
}

/// Synthetic ELF64 with `phnum` zero program headers: PT_NULL, so
/// the legacy parser accepts any count and only the table gate
/// refuses the over-cap file.
fn write_many_phdr_elf(path: &Path, phnum: u16) {
    let mut header = [0u8; 64];
    header[0..4].copy_from_slice(b"\x7fELF");
    header[4] = 2;
    header[5] = 1;
    header[6] = 1;
    header[16..18].copy_from_slice(&2u16.to_le_bytes());
    header[18..20].copy_from_slice(&62u16.to_le_bytes());
    header[20..24].copy_from_slice(&1u32.to_le_bytes());
    header[32..40].copy_from_slice(&64u64.to_le_bytes());
    header[52..54].copy_from_slice(&64u16.to_le_bytes());
    header[54..56].copy_from_slice(&56u16.to_le_bytes());
    header[56..58].copy_from_slice(&phnum.to_le_bytes());
    header[58..60].copy_from_slice(&64u16.to_le_bytes());
    let mut bytes = header.to_vec();
    bytes.resize(64 + phnum as usize * 56, 0);
    std::fs::write(path, bytes).unwrap();
}

/// Tiny Mach-O 64 header (64 bytes): the gate refuses on the magic
/// alone, so no load commands are needed for the caching twin.
fn write_tiny_macho(path: &Path) {
    let mut bytes = [0u8; 64];
    bytes[0..4].copy_from_slice(&0xfeedfacfu32.to_le_bytes());
    bytes[4..8].copy_from_slice(&0x01000007u32.to_le_bytes());
    std::fs::write(path, bytes).unwrap();
}

/// Tiny big-endian ELF64 header (64 bytes): the gate refuses on the
/// data encoding alone.
fn write_tiny_bigendian_elf(path: &Path) {
    let mut header = [0u8; 64];
    header[0..4].copy_from_slice(b"\x7fELF");
    header[4] = 2;
    header[5] = 2;
    header[6] = 1;
    std::fs::write(path, header).unwrap();
}

/// Sparse ELF32 with a 2 GiB `.dynsym` (120-byte section table,
/// 4 KiB on disk): section 1 is DYNSYM (`sh_size` 2 GiB at offset
/// 4096, linked to section 2), section 2 is a 16-byte dynstr
/// doubling as the section-name table. 32-bit because 2 GiB is a
/// multiple of the 16-byte `Elf32_Sym` but not of the 24-byte
/// `Elf64_Sym`. Without the C2 gate the walk iterates 134M zero
/// symbols and charges 2 GiB after the walk, draining the pass
/// window.
fn write_sparse_huge_dynsym_elf(path: &Path) {
    const DYNSYM_BYTES: u64 = 2 * 1024 * 1024 * 1024;
    const DYNSYM_OFF: u64 = 4096;
    let mut header = [0u8; 52];
    header[0..4].copy_from_slice(b"\x7fELF");
    header[4] = 1;
    header[5] = 1;
    header[6] = 1;
    header[16..18].copy_from_slice(&3u16.to_le_bytes());
    header[18..20].copy_from_slice(&3u16.to_le_bytes());
    header[20..24].copy_from_slice(&1u32.to_le_bytes());
    header[28..32].copy_from_slice(&0u32.to_le_bytes());
    header[32..36].copy_from_slice(&52u32.to_le_bytes());
    header[40..42].copy_from_slice(&52u16.to_le_bytes());
    header[42..44].copy_from_slice(&32u16.to_le_bytes());
    header[46..48].copy_from_slice(&40u16.to_le_bytes());
    header[48..50].copy_from_slice(&3u16.to_le_bytes());
    header[50..52].copy_from_slice(&2u16.to_le_bytes());
    let mut shdr1 = [0u8; 40];
    shdr1[4..8].copy_from_slice(&11u32.to_le_bytes());
    shdr1[8..12].copy_from_slice(&2u32.to_le_bytes());
    shdr1[16..20].copy_from_slice(&(DYNSYM_OFF as u32).to_le_bytes());
    shdr1[20..24].copy_from_slice(&(DYNSYM_BYTES as u32).to_le_bytes());
    shdr1[24..28].copy_from_slice(&2u32.to_le_bytes());
    shdr1[32..36].copy_from_slice(&4u32.to_le_bytes());
    shdr1[36..40].copy_from_slice(&16u32.to_le_bytes());
    let mut shdr2 = [0u8; 40];
    shdr2[4..8].copy_from_slice(&3u32.to_le_bytes());
    shdr2[8..12].copy_from_slice(&2u32.to_le_bytes());
    shdr2[16..20].copy_from_slice(&172u32.to_le_bytes());
    shdr2[20..24].copy_from_slice(&16u32.to_le_bytes());
    shdr2[32..36].copy_from_slice(&1u32.to_le_bytes());
    let file = std::fs::File::create(path).unwrap();
    use std::io::Write as _;
    let mut out = std::io::BufWriter::new(&file);
    out.write_all(&header).unwrap();
    out.write_all(&[0u8; 40]).unwrap();
    out.write_all(&shdr1).unwrap();
    out.write_all(&shdr2).unwrap();
    out.write_all(&[0u8; 16]).unwrap();
    out.flush().unwrap();
    drop(out);
    file.set_len(DYNSYM_OFF + DYNSYM_BYTES).unwrap();
}

fn object_key_of(file: &File) -> ObjectKey {
    use std::os::unix::fs::MetadataExt as _;
    let meta = file.metadata().unwrap();
    ObjectKey {
        device: Device {
            major: u64::from(libc::major(meta.dev())),
            minor: u64::from(libc::minor(meta.dev())),
        },
        inode: meta.ino(),
    }
}

/// Table bytes the gate pre-charges for one file: the ELF header
/// plus both header tables, from the file's own header words.
fn header_table_bytes(file: &File) -> u64 {
    use std::os::unix::fs::FileExt as _;
    let mut header = [0u8; 64];
    file.read_at(&mut header, 0).unwrap();
    let phnum = u16::from_le_bytes(header[56..58].try_into().unwrap()) as u64;
    let phentsize = u16::from_le_bytes(header[54..56].try_into().unwrap()) as u64;
    let shnum = u16::from_le_bytes(header[60..62].try_into().unwrap()) as u64;
    let shentsize = u16::from_le_bytes(header[58..60].try_into().unwrap()) as u64;
    64 + phnum * phentsize + shnum * shentsize
}

/// B1: a program-header table over 64 KiB refuses with its named
/// gap before any parse, charging only the header probe it read.
#[test]
fn inventory_table_gate_refuses_huge_tables_without_parsing() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("many-phdr.so");
    write_many_phdr_elf(&path, 2048);
    let file = File::open(&path).unwrap();
    let key = object_key_of(&file);
    let mut budget = CaptureWorkBudget::for_inventory(inventory_limits(
        8 << 20,
        1 << 20,
        4096,
        32768,
        4096,
        512,
    ));
    let window = budget.begin_window(WindowId::new(1), u64::MAX).unwrap();
    let scan = budget.checkpoint(window.clone()).unwrap();
    let error = provider_facts_for(&file, key, &[], &mut budget).unwrap_err();
    assert_eq!(
        error,
        "ELF program-header table is 114688 bytes; limit is 65536"
    );
    assert_eq!(
        budget.attempted_io_bytes(),
        64,
        "the refusal charges its 64-byte header probe only"
    );
    assert_eq!(budget.work_units_count(), 0);
    budget.finish_scan(scan).unwrap();
    budget.finish_window(window).unwrap();
}

/// B1/C2: table work spends against the window before the parse:
/// a work allowance smaller than the table entries refuses with the
/// work ceiling owing only the pre-charged tables and dynamic spans,
/// never the full structural charge (only the section-name remainder
/// rides post-parse).
#[test]
fn inventory_table_precharge_spends_work_before_parsing() {
    let fixture = ElfExportFactsFixture::new_provider();
    let file = File::open(&fixture.path).unwrap();
    let key = object_key_of(&file);
    let (gated, _) = p11scope_manifest::elf::read_table_bounds(&file);
    let tables = gated.expect("the fixture parses").table_bytes();
    let mut budget =
        CaptureWorkBudget::for_inventory(inventory_limits(8 << 20, 1, 4096, 32768, 4096, 512));
    let window = budget.begin_window(WindowId::new(1), u64::MAX).unwrap();
    let scan = budget.checkpoint(window.clone()).unwrap();
    let error = provider_facts_for(&file, key, &["C_GetFunctionList"], &mut budget).unwrap_err();
    assert_eq!(error, WORK_CEILING_REASON);
    assert_eq!(
        budget.attempted_io_bytes(),
        tables,
        "the work refusal owes the pre-charged tables only"
    );
    budget.finish_scan(scan).unwrap();
    budget.finish_window(window).unwrap();
    let mut whole = CaptureWorkBudget::for_inventory(inventory_limits(
        8 << 20,
        1 << 20,
        4096,
        32768,
        4096,
        512,
    ));
    let window = whole.begin_window(WindowId::new(1), u64::MAX).unwrap();
    let scan = whole.checkpoint(window.clone()).unwrap();
    provider_facts_for(&file, key, &["C_GetFunctionList"], &mut whole).unwrap();
    assert!(
        whole.attempted_io_bytes() > tables,
        "structural {} must exceed tables {tables}",
        whole.attempted_io_bytes()
    );
    whole.finish_scan(scan).unwrap();
    whole.finish_window(window).unwrap();
}

/// B1: the table refusal caches per file identity: the repeat
/// names the same gap owing nothing more — no re-read, no
/// re-spend.
#[test]
fn inventory_table_refusal_is_cached_per_file_identity() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("many-phdr.so");
    write_many_phdr_elf(&path, 2048);
    let file = File::open(&path).unwrap();
    assert!(
        crate::discovery::identity::file_inodes_are_unique(&file),
        "the lane TMPDIR must name one file per (device, inode)"
    );
    let key = object_key_of(&file);
    let mut budget = CaptureWorkBudget::for_inventory(inventory_limits(
        8 << 20,
        1 << 20,
        4096,
        32768,
        4096,
        512,
    ));
    let window = budget.begin_window(WindowId::new(1), u64::MAX).unwrap();
    let scan = budget.checkpoint(window.clone()).unwrap();
    let first = provider_facts_for(&file, key, &[], &mut budget).unwrap_err();
    assert_eq!(
        first,
        "ELF program-header table is 114688 bytes; limit is 65536"
    );
    assert_eq!(budget.attempted_io_bytes(), 64);
    let second = provider_facts_for(&file, key, &[], &mut budget).unwrap_err();
    assert_eq!(second, first);
    assert_eq!(
        budget.attempted_io_bytes(),
        64,
        "the cached refusal rereads nothing"
    );
    assert_eq!(budget.work_units_count(), 0);
    budget.finish_scan(scan).unwrap();
    budget.finish_window(window).unwrap();
}

/// C1: pre-parse format refusals cache per file identity like
/// table caps: Mach-O and big-endian twins each refuse once on the
/// header probe, then reread nothing.
#[test]
fn inventory_format_refusal_is_cached_per_file_identity() {
    let dir = tempfile::tempdir().unwrap();
    for (name, writer, expected) in [
        (
            "tiny-macho",
            write_tiny_macho as fn(&Path),
            "not an ELF object (MachO)",
        ),
        (
            "tiny-bigendian.so",
            write_tiny_bigendian_elf as fn(&Path),
            "not a little-endian ELF object",
        ),
    ] {
        let path = dir.path().join(name);
        writer(&path);
        let file = File::open(&path).unwrap();
        assert!(
            crate::discovery::identity::file_inodes_are_unique(&file),
            "the lane TMPDIR must name one file per (device, inode)"
        );
        let key = object_key_of(&file);
        let mut budget = CaptureWorkBudget::for_inventory(inventory_limits(
            8 << 20,
            1 << 20,
            4096,
            32768,
            4096,
            512,
        ));
        let window = budget.begin_window(WindowId::new(1), u64::MAX).unwrap();
        let scan = budget.checkpoint(window.clone()).unwrap();
        let first = provider_facts_for(&file, key, &[], &mut budget).unwrap_err();
        assert_eq!(first, expected, "{name}");
        assert_eq!(budget.attempted_io_bytes(), 64, "{name}");
        let second = provider_facts_for(&file, key, &[], &mut budget).unwrap_err();
        assert_eq!(second, first, "{name}");
        assert_eq!(
            budget.attempted_io_bytes(),
            64,
            "the cached {name} refusal rereads nothing"
        );
        assert_eq!(budget.work_units_count(), 0, "{name}");
        budget.finish_scan(scan).unwrap();
        budget.finish_window(window).unwrap();
    }
}

/// The cgroup pass carry: export facts and gate refusals taken from
/// one budget are reused by the next pass's budget with zero reads,
/// while a changed pin (same inode, new size) misses and is read
/// again. Facts, not bytes: the second pass starts with a plain
/// empty budget plus the carried bundle.
#[test]
fn inventory_retained_file_facts_carry_reuse_and_re_read_a_changed_file() {
    use std::io::Write as _;

    let dir = tempfile::tempdir().unwrap();
    let facts_path = dir.path().join("library.so");
    std::fs::copy("/bin/sh", &facts_path).unwrap();
    let refusal_path = dir.path().join("many-phdr.so");
    write_many_phdr_elf(&refusal_path, 2048);
    let facts_file = File::open(&facts_path).unwrap();
    let refusal_file = File::open(&refusal_path).unwrap();
    assert!(
        crate::discovery::identity::file_inodes_are_unique(&facts_file)
            && crate::discovery::identity::file_inodes_are_unique(&refusal_file),
        "the lane TMPDIR must name one file per (device, inode)"
    );
    let facts_key = object_key_of(&facts_file);
    let refusal_key = object_key_of(&refusal_file);
    let limits = || inventory_limits(8 << 20, 1 << 20, 4096, 32768, 4096, 512);

    let mut first = CaptureWorkBudget::for_inventory(limits());
    let window = first.begin_window(WindowId::new(1), u64::MAX).unwrap();
    let scan = first.checkpoint(window.clone()).unwrap();
    let facts = provider_facts_for(&facts_file, facts_key, &[], &mut first).unwrap();
    assert!(first.attempted_io_bytes() > 0);
    let refusal = provider_facts_for(&refusal_file, refusal_key, &[], &mut first).unwrap_err();
    first.finish_scan(scan).unwrap();
    first.finish_window(window).unwrap();
    let carried = first.take_retained_file_facts();

    let mut second = CaptureWorkBudget::for_inventory(limits()).with_retained_file_facts(carried);
    let window = second.begin_window(WindowId::new(1), u64::MAX).unwrap();
    let scan = second.checkpoint(window.clone()).unwrap();
    assert_eq!(
        provider_facts_for(&facts_file, facts_key, &[], &mut second).unwrap(),
        facts
    );
    assert_eq!(
        provider_facts_for(&refusal_file, refusal_key, &[], &mut second).unwrap_err(),
        refusal
    );
    assert_eq!(
        second.attempted_io_bytes(),
        0,
        "carried facts and refusals reread nothing"
    );
    second.finish_scan(scan).unwrap();
    second.finish_window(window).unwrap();

    // Same inode, larger size: the pin moved, so the entry misses.
    let original_key = InspectedFileKey::for_open_file(
        &facts_file,
        facts_key.device,
        facts_key.inode,
        pin_of(&facts_file).unwrap(),
    )
    .unwrap();
    std::fs::OpenOptions::new()
        .append(true)
        .open(&facts_path)
        .unwrap()
        .write_all(&[0u8; 1024])
        .unwrap();
    let changed_key = InspectedFileKey::for_open_file(
        &facts_file,
        facts_key.device,
        facts_key.inode,
        pin_of(&facts_file).unwrap(),
    )
    .unwrap();
    assert_ne!(changed_key, original_key);
    assert!(
        second.elf_export_facts_for(&original_key).is_some(),
        "the unchanged entry is still carried"
    );
    assert!(
        second.elf_export_facts_for(&changed_key).is_none(),
        "a changed pin names no carried entry (an identity-only cache would serve stale facts)"
    );
    let window = second.begin_window(WindowId::new(2), u64::MAX).unwrap();
    let scan = second.checkpoint(window.clone()).unwrap();
    let reread = provider_facts_for(&facts_file, facts_key, &[], &mut second).unwrap();
    assert!(
        second.attempted_io_bytes() > 0,
        "a changed pin is read again"
    );
    assert_eq!(reread.abi, facts.abi);
    assert_eq!(reread.exports, facts.exports);
    assert!(
        second.elf_export_facts_for(&changed_key).is_some(),
        "the re-read facts cache under the changed pin"
    );
    second.finish_scan(scan).unwrap();
    second.finish_window(window).unwrap();
}

/// A full carried cache still admits a new file: the insertion
/// reclaims a carried entry this pass did not touch, so the new
/// file's second lookup is a zero-read hit. Without recency
/// reclamation the full bundle refuses every new key and in-pass
/// deduplication degrades to the old per-pass-cache failure.
#[test]
fn inventory_full_carried_cache_reclaims_untouched_entries_for_a_new_file() {
    let dir = tempfile::tempdir().unwrap();
    let limits = || inventory_limits(8 << 20, 1 << 20, 4096, 32768, 4096, 512);

    let mut first = CaptureWorkBudget::for_inventory(limits());
    let window = first.begin_window(WindowId::new(1), u64::MAX).unwrap();
    let scan = first.checkpoint(window.clone()).unwrap();
    let mut filled = Vec::new();
    for index in 0..4 {
        let path = dir.path().join(format!("filled-{index}.so"));
        std::fs::copy("/bin/sh", &path).unwrap();
        let file = File::open(&path).unwrap();
        assert!(
            crate::discovery::identity::file_inodes_are_unique(&file),
            "the lane TMPDIR must name one file per (device, inode)"
        );
        let key = object_key_of(&file);
        provider_facts_for(&file, key, &[], &mut first).unwrap();
        filled.push((file, key));
    }
    let exports = first.retained_counts().exports;
    assert_eq!(exports, 4, "the first pass fills the 4-entry export map");
    first.finish_scan(scan).unwrap();
    first.finish_window(window).unwrap();
    let carried = first.take_retained_file_facts();
    assert_eq!(carried.counts().export, 4, "the carried export map is full");

    let newcomer_path = dir.path().join("newcomer.so");
    std::fs::copy("/bin/sh", &newcomer_path).unwrap();
    let newcomer = File::open(&newcomer_path).unwrap();
    let newcomer_key = object_key_of(&newcomer);
    let mut second = CaptureWorkBudget::for_inventory(limits()).with_retained_file_facts(carried);
    let window = second.begin_window(WindowId::new(1), u64::MAX).unwrap();
    let scan = second.checkpoint(window.clone()).unwrap();
    // Touch the carried file with the smallest cache key: plain
    // key-order eviction would pick exactly that entry first, so the
    // protection assertion cannot depend on inode allocation order.
    let (used_file, used_object_key, used_cache_key) = filled
        .iter()
        .map(|(file, object_key)| {
            let cache_key = InspectedFileKey::for_open_file(
                file,
                object_key.device,
                object_key.inode,
                pin_of(file).unwrap(),
            )
            .unwrap();
            (file, object_key, cache_key)
        })
        .min_by_key(|(_, _, cache_key)| *cache_key)
        .unwrap();
    let used = provider_facts_for(used_file, *used_object_key, &[], &mut second).unwrap();
    assert_eq!(second.attempted_io_bytes(), 0, "the carried file is a hit");
    let newcomer_facts = provider_facts_for(&newcomer, newcomer_key, &[], &mut second).unwrap();
    let first_cost = second.attempted_io_bytes();
    assert!(first_cost > 0, "the newcomer's first lookup reads it");
    assert_eq!(
        provider_facts_for(&newcomer, newcomer_key, &[], &mut second).unwrap(),
        newcomer_facts
    );
    assert_eq!(
        second.attempted_io_bytes(),
        first_cost,
        "a full carried cache must reclaim a dead entry and dedupe the newcomer"
    );
    assert_eq!(
        second.retained_counts().exports,
        4,
        "the newcomer replaced one carried entry, not grew the map"
    );
    assert_eq!(
        second.elf_export_facts_for(&used_cache_key),
        Some(used),
        "an entry this pass used is never reclaimed"
    );
    assert_eq!(
        second.retained_counts().bytes,
        second.retained_file_bytes_recount(),
        "reclamation keeps the retained byte counter exact"
    );
    second.finish_scan(scan).unwrap();
    second.finish_window(window).unwrap();
}

/// Stale carried entries from another descriptor device or pin are
/// reclaimed for the current pass's files in every carried map, so a
/// restarted container or remounted overlay cannot leave the whole
/// bundle pinned on dead keys.
#[test]
fn inventory_stale_carried_entries_are_reclaimed_for_new_files() {
    let file = File::open("/bin/sh").unwrap();
    let pin = pin_of(&file).unwrap();
    let inspected = p11scope_manifest::identity::inspect_file(&file).unwrap();
    let export_facts = ElfExportFacts {
        abi: ElfAbi::Lp64,
        exports: vec![("C_GetFunctionList".into(), 7)],
        getter_present: false,
        witness_fault: false,
        rx_segment_proof: RxSegmentProof::CodeOnly,
        rx_data_ranges: Vec::new(),
        excluded_anchor_ranges: Vec::new(),
    };
    let loader_facts = LoaderElfFacts {
        abi: ElfAbi::Lp64,
        hook: Ok(None),
        state_address: Ok(None),
    };
    let limits = || inventory_limits(8 << 20, 1 << 20, 4096, 32768, 4096, 512);

    let mut first = CaptureWorkBudget::for_inventory(limits());
    let window = first.begin_window(WindowId::new(1), u64::MAX).unwrap();
    let scan = first.checkpoint(window.clone()).unwrap();
    let stale_key = |inode| InspectedFileKey {
        device: Device { major: 8, minor: 1 },
        inode,
        pin,
        fd_dev: 7,
    };
    for inode in 0..4u64 {
        let key = stale_key(inode);
        assert!(first.note_inspected_file(key, inspected.clone()));
        assert!(first.note_elf_export_facts(key, export_facts.clone()));
        assert!(first.note_table_cap_refusal(key, "stale table-cap refusal".into()));
        assert!(first.note_loader_elf_facts(
            LoaderFactsKey {
                device: 100 + inode,
                pin,
            },
            loader_facts.clone(),
        ));
    }
    let snapshot = first.retained_counts();
    let (inspected_len, exports_len) = (snapshot.inspected, snapshot.exports);
    assert_eq!((inspected_len, exports_len), (4, 4));
    assert_eq!(first.loader_cache_len(), 4);
    first.finish_scan(scan).unwrap();
    first.finish_window(window).unwrap();
    let carried = first.take_retained_file_facts();
    let counts = carried.counts();
    assert_eq!(
        (
            counts.inspection,
            counts.export,
            counts.refusal,
            counts.loader
        ),
        (4, 4, 4, 4),
        "every carried map is full before the stale-entry pass"
    );

    let mut second = CaptureWorkBudget::for_inventory(limits()).with_retained_file_facts(carried);
    let window = second.begin_window(WindowId::new(1), u64::MAX).unwrap();
    let scan = second.checkpoint(window.clone()).unwrap();
    // A different descriptor device and inode: every carried entry is
    // dead for this pass.
    let fresh = InspectedFileKey {
        device: Device { major: 8, minor: 1 },
        inode: 99,
        pin,
        fd_dev: 8,
    };
    let fresh_loader = LoaderFactsKey { device: 999, pin };
    assert!(second.inspected_file(&fresh).is_none());
    assert!(second.elf_export_facts_for(&fresh).is_none());
    assert!(second.table_cap_refusal_for(&fresh).is_none());
    assert!(second.loader_elf_facts_for(&fresh_loader).is_none());
    // Use the smallest carried key in every map: key-order reclamation
    // would otherwise pick it first, so surviving the insertion proves
    // touched carried entries are protected.
    let used_stale = stale_key(0);
    let used_loader = LoaderFactsKey { device: 100, pin };
    assert!(second.inspected_file(&used_stale).is_some());
    assert!(second.elf_export_facts_for(&used_stale).is_some());
    assert!(second.table_cap_refusal_for(&used_stale).is_some());
    assert!(second.loader_elf_facts_for(&used_loader).is_some());
    assert!(second.note_inspected_file(fresh, inspected.clone()));
    assert!(second.note_elf_export_facts(fresh, export_facts.clone()));
    assert!(second.note_table_cap_refusal(fresh, "fresh table-cap refusal".into()));
    assert!(second.note_loader_elf_facts(fresh_loader, loader_facts.clone()));
    assert_eq!(
        second.inspected_file(&fresh),
        Some(inspected),
        "the new file's inspection is cached after reclaiming a stale entry"
    );
    assert_eq!(second.elf_export_facts_for(&fresh), Some(export_facts));
    assert_eq!(
        second.table_cap_refusal_for(&fresh),
        Some("fresh table-cap refusal".into())
    );
    assert_eq!(
        second.loader_elf_facts_for(&fresh_loader),
        Some(loader_facts)
    );
    assert_eq!(second.loader_cache_len(), 4);
    assert!(
        second.inspected_file(&used_stale).is_some(),
        "an inspected entry this pass used is never reclaimed"
    );
    assert!(
        second.elf_export_facts_for(&used_stale).is_some(),
        "an export entry this pass used is never reclaimed"
    );
    assert!(
        second.table_cap_refusal_for(&used_stale).is_some(),
        "a refusal entry this pass used is never reclaimed"
    );
    assert!(
        second.loader_elf_facts_for(&used_loader).is_some(),
        "a loader entry this pass used is never reclaimed"
    );
    assert_eq!(
        second.retained_counts().bytes,
        second.retained_file_bytes_recount(),
        "reclamation keeps the retained byte counter exact"
    );
    second.finish_scan(scan).unwrap();
    second.finish_window(window).unwrap();
}

/// Pre-open facts carry across the collector pass boundary: store →
/// take → install keeps the entry, the byte counter exact, and the
/// second budget hits. The take must move the entries with their
/// bytes; dropping the map while carrying its counter trips the
/// install byte assert (debug) and inflates the ceiling (release).
#[test]
fn preopen_facts_carry_across_take_install_with_exact_bytes() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("carry.so");
    std::fs::write(&path, b"fake library bytes").unwrap();
    let metadata = std::fs::metadata(&path).unwrap();
    let key = PreopenFileKey::for_target(
        crate::process::MountNamespaceId {
            device: 1,
            inode: 2,
        },
        Device { major: 8, minor: 1 },
        3,
        &metadata,
    );
    let facts = ElfExportFacts {
        abi: ElfAbi::Lp64,
        exports: vec![("C_GetFunctionList".into(), 7)],
        getter_present: false,
        witness_fault: false,
        rx_segment_proof: RxSegmentProof::CodeOnly,
        rx_data_ranges: Vec::new(),
        excluded_anchor_ranges: Vec::new(),
    };
    let limits = || inventory_limits(8 << 20, 1 << 20, 4096, 32768, 4096, 512);
    let mut first = CaptureWorkBudget::for_inventory(limits());
    let window = first.begin_window(WindowId::new(1), u64::MAX).unwrap();
    let scan = first.checkpoint(window.clone()).unwrap();
    let stored_ns = crate::attach::monotonic_ns().expect("monotonic clock reads");
    assert!(
        first.note_preopen_facts(
            key,
            PreopenEntry {
                facts: facts.clone(),
                stored_ns,
            },
        ),
        "the first pass stores one pre-open entry"
    );
    let bytes_before_take = first.retained_counts().bytes;
    assert!(
        bytes_before_take > 0,
        "storing accounts bytes: {bytes_before_take}"
    );
    first.finish_scan(scan).unwrap();
    first.finish_window(window).unwrap();
    let carried = first.take_retained_file_facts();
    assert_eq!(
        carried.counts().preopen,
        1,
        "the carried bundle holds the pre-open entry"
    );
    assert_eq!(
        carried.counts().bytes,
        bytes_before_take,
        "the carried byte counter travels with its entries"
    );
    let mut second = CaptureWorkBudget::for_inventory(limits()).with_retained_file_facts(carried);
    assert_eq!(
        second.preopen_cache_len(),
        1,
        "install carries the pre-open map"
    );
    assert_eq!(
        second.retained_counts().bytes,
        second.retained_file_bytes_recount(),
        "install keeps the retained byte counter exact"
    );
    assert_eq!(
        second.retained_counts().bytes,
        bytes_before_take,
        "carried bytes survive the take/install round trip"
    );
    let window = second.begin_window(WindowId::new(1), u64::MAX).unwrap();
    let scan = second.checkpoint(window.clone()).unwrap();
    let now_ns = crate::attach::monotonic_ns().expect("monotonic clock reads");
    assert_eq!(
        second.preopen_facts_for(&key, now_ns),
        Some(facts),
        "the second budget hits the carried pre-open entry"
    );
    second.finish_scan(scan).unwrap();
    second.finish_window(window).unwrap();
}

/// RAII guard for the forced-consult thread-local in these twins:
/// sets true on creation, false on drop, so a panicking test never
/// pollutes the worker thread for the next test.
struct ForcePreopenConsultGuard;
impl ForcePreopenConsultGuard {
    fn forced() -> Self {
        FORCE_PREOPEN_FACTS_CONSULT.with(|force| force.set(true));
        Self
    }
    fn unforced() -> Self {
        FORCE_PREOPEN_FACTS_CONSULT.with(|force| force.set(false));
        Self
    }
}
impl Drop for ForcePreopenConsultGuard {
    fn drop(&mut self) {
        FORCE_PREOPEN_FACTS_CONSULT.with(|force| force.set(false));
    }
}

/// The call-site consult gate pins each fail-closed clause: a fully
/// eligible group consults, while a replaced-file join, a narrowed
/// run, a custody offer, a hinted run or an excluded run keeps the
/// full path. Dropping any clause consults where it must not.
#[test]
fn preopen_call_site_eligible_pins_each_fail_closed_clause() {
    assert!(
        preopen_call_site_eligible(false, false, false, true, true, true),
        "a plain unhinted unexcluded group consults"
    );
    for (name, eligible) in [
        (
            "deleted",
            preopen_call_site_eligible(true, false, false, true, true, true),
        ),
        (
            "narrowed",
            preopen_call_site_eligible(false, true, false, true, true, true),
        ),
        (
            "custody",
            preopen_call_site_eligible(false, false, true, true, true, true),
        ),
        (
            "hints",
            preopen_call_site_eligible(false, false, false, false, true, true),
        ),
        (
            "exclude-paths",
            preopen_call_site_eligible(false, false, false, true, false, true),
        ),
        (
            "exclude-names",
            preopen_call_site_eligible(false, false, false, true, true, false),
        ),
    ] {
        assert!(!eligible, "a {name} group keeps the full path");
    }
}

/// Scan one live child through the production examined entry (the
/// real pre-open call site). Fails unless the maps bracket completed
/// and the shared budget never stopped, so a zero-hit third scan
/// names the guard, never a stopped or incomplete scan. Full-path
/// evidence comes from provider metadata reads (hinted runs and
/// observer-unmapped files never populate `examined`).
fn preopen_call_site_scan(
    pid: u32,
    hints: &[PathBuf],
    hooks: &HookRegistry,
    budget: &mut CaptureWorkBudget,
) {
    let view = ProcessView::open(ProcessViewId(0), pid).expect("the child view opens");
    let (outcome, _, _, _) =
        scan_process_view_examined(&ScanRequest { pid, hints, hooks }, &view, budget)
            .expect("the child scan runs");
    assert!(
        outcome.mapping_scan_completed(),
        "the scan bracket completed: {:?}",
        outcome.skipped()
    );
    assert!(
        budget.stopped_reason().is_none(),
        "the shared budget never stops across the three scans"
    );
}

/// One mapped shared library of a child, by absolute path: the
/// hint/exclude target these twins own without hard-coding a host
/// path.
fn preopen_call_site_mapped_so(pid: u32) -> String {
    let maps =
        std::fs::read_to_string(format!("/proc/{pid}/maps")).expect("the child maps are readable");
    maps.lines()
        .filter_map(|line| line.rsplit(' ').next())
        .find(|path| path.contains(".so") && std::path::Path::new(path).is_absolute())
        .expect("the child maps at least one shared library")
        .to_string()
}

/// A hinted run never consults: the first two plain scans store
/// then hit every group, while the third scan with a `--module`
/// hint takes the full path (re-opens) and adds zero hits.
/// Removing the hints clause serves the hinted group from cache.
#[test]
fn preopen_call_site_hinted_group_skips_consult() {
    use crate::inspect_system::demotion_retirement_producer_tests::OwnedStoppedChild;
    let _force = ForcePreopenConsultGuard::forced();
    let child = OwnedStoppedChild::new();
    let pid = child.id();
    let so = preopen_call_site_mapped_so(pid);
    let hooks = HookRegistry::builtin();
    let mut budget = CaptureWorkBudget::default();
    preopen_call_site_scan(pid, &[], &hooks, &mut budget);
    assert_eq!(
        budget.preopen_hits_for_test(),
        0,
        "the cold first scan misses every group"
    );
    preopen_call_site_scan(pid, &[], &hooks, &mut budget);
    let hits = budget.preopen_hits_for_test();
    assert!(
        hits > 0,
        "the plain repeat hits (entries stored and hittable): {hits}"
    );
    let hints = vec![PathBuf::from(&so)];
    let (_, reads) =
        metadata_reads_during(|| preopen_call_site_scan(pid, &hints, &hooks, &mut budget));
    assert!(
        reads > 0,
        "the hinted group re-opens instead of hitting: {reads}"
    );
    assert_eq!(
        budget.preopen_hits_for_test(),
        hits,
        "the hinted run consults nothing"
    );
}

/// A narrowed-out group never consults: with a hint plus an
/// exclude present the narrowed groups reach the call site (no
/// early skip) and still take the full path. The narrowed clause
/// alone is redundant (a narrowed group is always a hinted run,
/// so the hints clause co-blocks); only a fail-open of the whole
/// narrowed barrier (narrowed+hints+exclude-paths) serves a
/// narrowed-group hit, and the narrowed single flip stays
/// equivalent (hints+exclude-paths alone serves the hinted group).
#[test]
fn preopen_call_site_narrowed_group_skips_consult() {
    use crate::inspect_system::demotion_retirement_producer_tests::OwnedStoppedChild;
    let _force = ForcePreopenConsultGuard::forced();
    let child = OwnedStoppedChild::new();
    let pid = child.id();
    let so = preopen_call_site_mapped_so(pid);
    // A resolvable exclude that matches no mapped file: it keeps
    // narrowed groups on the call-site path without excluding the
    // hinted file (hinted-plus-excluded would refuse the scan).
    let scratch = tempfile::tempdir().unwrap();
    let hooks = HookRegistry::builtin();
    let mut budget = CaptureWorkBudget::default();
    preopen_call_site_scan(pid, &[], &hooks, &mut budget);
    assert_eq!(
        budget.preopen_hits_for_test(),
        0,
        "the cold first scan misses every group"
    );
    preopen_call_site_scan(pid, &[], &hooks, &mut budget);
    let hits = budget.preopen_hits_for_test();
    assert!(
        hits > 0,
        "the plain repeat hits (entries stored and hittable): {hits}"
    );
    budget.set_excludes(vec![scratch.path().to_path_buf()]);
    let hints = vec![PathBuf::from(&so)];
    let (_, reads) =
        metadata_reads_during(|| preopen_call_site_scan(pid, &hints, &hooks, &mut budget));
    assert!(
        reads > 0,
        "scan 3 re-opens (hinted group) instead of hitting: {reads}"
    );
    // Proved by the narrowed-only mutant (fails here with this
    // message): broader guard mutants trip the reads assert
    // above first, so they prove nothing about this line.
    assert_eq!(
        budget.preopen_hits_for_test(),
        hits,
        "narrowed groups never consult"
    );
}

/// A custody-held scan never consults: the first two plain scans
/// store then hit, while the held third scan re-opens every group
/// via the full path and adds zero hits. Removing the custody
/// clause serves the held groups from cache.
#[test]
fn preopen_call_site_custody_scan_skips_consult() {
    use crate::discovery::kernel_identity::ExaminedCustody;
    use crate::discovery::sweep_attribution::{ReservationOwner, SegmentPolicy};
    use crate::inspect_system::demotion_retirement_producer_tests::OwnedStoppedChild;
    let _force = ForcePreopenConsultGuard::forced();
    let child = OwnedStoppedChild::new();
    let pid = child.id();
    let hooks = HookRegistry::builtin();
    let mut budget = CaptureWorkBudget::default();
    preopen_call_site_scan(pid, &[], &hooks, &mut budget);
    assert_eq!(
        budget.preopen_hits_for_test(),
        0,
        "the cold first scan misses every group"
    );
    preopen_call_site_scan(pid, &[], &hooks, &mut budget);
    let hits = budget.preopen_hits_for_test();
    assert!(
        hits > 0,
        "the plain repeat hits (entries stored and hittable): {hits}"
    );
    let owner = ReservationOwner::for_examined(SegmentPolicy::from_headroom(64, 0, 0), 64);
    let mut custody = ExaminedCustody::new(owner.clone(), BTreeMap::new());
    let scan = custody.begin_scan();
    let held = || {
        let view = ProcessView::open(ProcessViewId(0), pid).expect("the child view opens");
        scan_process_view_held(
            &ScanRequest {
                pid,
                hints: &[],
                hooks: &hooks,
            },
            &view,
            &mut budget,
            &mut custody,
            scan,
        )
        .expect("the held scan runs")
    };
    let ((outcome, _, _, _), reads) = metadata_reads_during(held);
    assert!(
        outcome.mapping_scan_completed(),
        "the held scan bracket completed: {:?}",
        outcome.skipped()
    );
    assert!(
        budget.stopped_reason().is_none(),
        "the shared budget never stops across the three scans"
    );
    assert!(
        reads > 0,
        "the held scan re-opens instead of hitting: {reads}"
    );
    assert_eq!(
        budget.preopen_hits_for_test(),
        hits,
        "a custody-held scan consults nothing"
    );
}

/// An `--exclude-module` path run never consults: the excluded
/// file is still opened for its attribution, but no group hits.
/// Removing the exclude-paths clause serves every group from
/// cache and records the excluded file examined instead.
#[test]
fn preopen_call_site_excluded_path_scan_skips_consult() {
    use crate::inspect_system::demotion_retirement_producer_tests::OwnedStoppedChild;
    let _force = ForcePreopenConsultGuard::forced();
    let child = OwnedStoppedChild::new();
    let pid = child.id();
    let so = preopen_call_site_mapped_so(pid);
    let hooks = HookRegistry::builtin();
    let mut budget = CaptureWorkBudget::default();
    preopen_call_site_scan(pid, &[], &hooks, &mut budget);
    assert_eq!(
        budget.preopen_hits_for_test(),
        0,
        "the cold first scan misses every group"
    );
    preopen_call_site_scan(pid, &[], &hooks, &mut budget);
    let hits = budget.preopen_hits_for_test();
    assert!(
        hits > 0,
        "the plain repeat hits (entries stored and hittable): {hits}"
    );
    budget.set_excludes(vec![PathBuf::from(&so)]);
    let (_, reads) =
        metadata_reads_during(|| preopen_call_site_scan(pid, &[], &hooks, &mut budget));
    assert!(
        reads > 0,
        "the excluded run re-opens instead of hitting: {reads}"
    );
    assert_eq!(
        budget.preopen_hits_for_test(),
        hits,
        "an excluded-paths run consults nothing"
    );
}

/// A bare-name `--exclude-module` run never consults: same shape
/// as the path twin, through the exclude-names clause. Removing
/// that clause serves every group from cache.
#[test]
fn preopen_call_site_excluded_name_scan_skips_consult() {
    use crate::inspect_system::demotion_retirement_producer_tests::OwnedStoppedChild;
    let _force = ForcePreopenConsultGuard::forced();
    let child = OwnedStoppedChild::new();
    let pid = child.id();
    let so = preopen_call_site_mapped_so(pid);
    let name = std::path::Path::new(&so)
        .file_name()
        .expect("the mapped library has a file name");
    let hooks = HookRegistry::builtin();
    let mut budget = CaptureWorkBudget::default();
    preopen_call_site_scan(pid, &[], &hooks, &mut budget);
    assert_eq!(
        budget.preopen_hits_for_test(),
        0,
        "the cold first scan misses every group"
    );
    preopen_call_site_scan(pid, &[], &hooks, &mut budget);
    let hits = budget.preopen_hits_for_test();
    assert!(
        hits > 0,
        "the plain repeat hits (entries stored and hittable): {hits}"
    );
    budget.set_excludes(vec![PathBuf::from(name)]);
    let (_, reads) =
        metadata_reads_during(|| preopen_call_site_scan(pid, &[], &hooks, &mut budget));
    assert!(
        reads > 0,
        "the excluded run re-opens instead of hitting: {reads}"
    );
    assert_eq!(
        budget.preopen_hits_for_test(),
        hits,
        "an excluded-names run consults nothing"
    );
}

/// A replaced-file join never consults: the maps render the
/// group deleted, the join opens the VMA's own file through
/// `map_files`, and the call-site gate keeps the joined group off
/// the consult even though a matching seeded entry exists.
/// Scripted join (a live join needs privileges the test host
/// lacks); the `map_files` log line plus the examined key prove
/// the group reached the call site. Removing the deleted clause
/// together with the single-path gate (the deleted+single double)
/// hits the seed instead of skipping; the single flip is
/// co-blocked by the single-path gate for this all-deleted
/// rendering (the mixed-rendering twin pins the single kill).
#[test]
fn preopen_call_site_deleted_join_skips_consult() {
    use crate::discovery::identity::FileIdentity;
    use std::os::unix::fs::MetadataExt as _;
    let _force = ForcePreopenConsultGuard::forced();
    let mut fixture = MapFilesFallbackFixture::new();
    // Suffix shape with the file still on disk: the scan branches
    // on the marker, and the consult under test needs a statable
    // usable path.
    fixture.set_deleted_suffix();
    // Premise on the production parser, grouper and predicate: the
    // fixture text must stay one two-entry group that is NOT
    // single-path, else the co-block claim below would rot silently
    // (the mixed twin pins the single-path shape).
    let parsed = parse_maps(fixture.maps.as_bytes()).expect("the deleted maps parse");
    let parsed_index = MapIndex::new(&parsed).expect("the deleted entries index");
    let groups = candidate_groups(&parsed);
    assert_eq!(
        groups.len(),
        1,
        "the deleted renderings share one key: {groups:?}"
    );
    let group = groups.values().next().expect("one deleted group");
    assert_eq!(group.len(), 2, "the deleted group keeps both renderings");
    assert!(
        !preopen_group_single_path(group, &parsed_index),
        "premise: the all-deleted group is not single-path"
    );
    let identity = FileIdentity { dev: 37, ino: 9 };
    fixture.map_files = MapFilesScript::Serve(File::open(fixture.path.clone()).unwrap());
    fixture.mapped = Some((MapFilesFallbackFixture::scripted_held(identity), identity));
    // The joined consult key: the observer namespace (the fixture
    // view is the observer itself), the scripted maps identity,
    // and the replaced path's live pin.
    let ns_meta = std::fs::metadata("/proc/self/ns/mnt").expect("stat observer mount ns");
    let target = std::fs::metadata(&fixture.path).expect("stat the replaced path");
    let seed_key = PreopenFileKey::for_target(
        crate::process::MountNamespaceId {
            device: ns_meta.dev(),
            inode: ns_meta.ino(),
        },
        fixture.key.device,
        fixture.key.inode,
        &target,
    );
    let mut budget = CaptureWorkBudget::default();
    let now_ns = crate::attach::monotonic_ns().expect("monotonic clock reads");
    assert!(
        budget.note_preopen_facts(
            seed_key,
            PreopenEntry {
                facts: ElfExportFacts {
                    abi: p11scope_manifest::elf::ElfAbi::Lp64,
                    exports: Vec::new(),
                    getter_present: false,
                    witness_fault: false,
                    rx_segment_proof: RxSegmentProof::CodeOnly,
                    rx_data_ranges: Vec::new(),
                    excluded_anchor_ranges: Vec::new(),
                },
                stored_ns: now_ns,
            },
        ),
        "the deleted-join seed stores"
    );
    assert!(
        budget.preopen_facts_for(&seed_key, now_ns).is_some(),
        "the seed is hittable before the scan"
    );
    let (outcome, examined, _, _) = fixture.run(&mut budget).unwrap();
    assert!(
        fixture
            .log
            .borrow()
            .iter()
            .any(|line| line.starts_with("map_files 1000-2000")),
        "the join opens the group's VMA range, got {:?}",
        fixture.log.borrow()
    );
    assert!(
        examined.iter().any(|object| object.key == fixture.key),
        "the joined group takes the full path, got examined={examined:?} skipped={:?}",
        outcome.skipped()
    );
    assert_eq!(
        budget.preopen_hits_for_test(),
        0,
        "the joined group never consults (its seed never hits)"
    );
}

/// A mixed deleted+usable same-key group never consults: the first
/// range renders `<path> (deleted)` so the join still runs (`usable`
/// derives from the first entry only), while the second range
/// renders a usable hardlink alias of the same key (suffix shape:
/// the file stays on disk; the scan branches on the marker). The
/// group IS single-path, so the deleted clause is the only barrier
/// before the consult. Removing the deleted clause hits the seed
/// instead of skipping.
#[test]
fn preopen_call_site_mixed_deleted_usable_group_skips_consult() {
    use crate::discovery::identity::FileIdentity;
    use std::os::unix::fs::MetadataExt as _;
    let _force = ForcePreopenConsultGuard::forced();
    let mut fixture = MapFilesFallbackFixture::new();
    // A real hardlink alias: the same inode under a second path,
    // so both maps lines render the fixture key while only the
    // first carries the deleted marker.
    let alias = fixture.path.with_file_name("libfixture-alias.so");
    std::fs::hard_link(&fixture.path, &alias).unwrap();
    fixture.render_mixed_deleted_usable_maps(&alias.display().to_string());
    // Premise on the production parser, grouper and predicate: the
    // fixture text must stay one two-entry group that IS
    // single-path, else this twin would pass without pinning the
    // deleted clause.
    let parsed = parse_maps(fixture.maps.as_bytes()).expect("the mixed maps parse");
    let parsed_index = MapIndex::new(&parsed).expect("the mixed entries index");
    let groups = candidate_groups(&parsed);
    assert_eq!(
        groups.len(),
        1,
        "the mixed renderings share one key: {groups:?}"
    );
    let group = groups.values().next().expect("one mixed group");
    assert_eq!(group.len(), 2, "the mixed group keeps both renderings");
    assert!(
        preopen_group_single_path(group, &parsed_index),
        "premise: the mixed deleted+usable group is single-path"
    );
    let identity = FileIdentity { dev: 37, ino: 9 };
    fixture.map_files = MapFilesScript::Serve(File::open(fixture.path.clone()).unwrap());
    fixture.mapped = Some((MapFilesFallbackFixture::scripted_held(identity), identity));
    // The joined consult key: the observer namespace (the fixture
    // view is the observer itself), the scripted maps identity,
    // and the replaced path's live pin.
    let ns_meta = std::fs::metadata("/proc/self/ns/mnt").expect("stat observer mount ns");
    let target = std::fs::metadata(&fixture.path).expect("stat the replaced path");
    let seed_key = PreopenFileKey::for_target(
        crate::process::MountNamespaceId {
            device: ns_meta.dev(),
            inode: ns_meta.ino(),
        },
        fixture.key.device,
        fixture.key.inode,
        &target,
    );
    let mut budget = CaptureWorkBudget::default();
    let now_ns = crate::attach::monotonic_ns().expect("monotonic clock reads");
    assert!(
        budget.note_preopen_facts(
            seed_key,
            PreopenEntry {
                facts: ElfExportFacts {
                    abi: p11scope_manifest::elf::ElfAbi::Lp64,
                    exports: Vec::new(),
                    getter_present: false,
                    witness_fault: false,
                    rx_segment_proof: RxSegmentProof::CodeOnly,
                    rx_data_ranges: Vec::new(),
                    excluded_anchor_ranges: Vec::new(),
                },
                stored_ns: now_ns,
            },
        ),
        "the mixed-join seed stores"
    );
    assert!(
        budget.preopen_facts_for(&seed_key, now_ns).is_some(),
        "the seed is hittable before the scan"
    );
    let (outcome, examined, _, _) = fixture.run(&mut budget).unwrap();
    assert!(
        fixture
            .log
            .borrow()
            .iter()
            .any(|line| line.starts_with("map_files 1000-2000")),
        "the mixed join opens the group's VMA range, got {:?}",
        fixture.log.borrow()
    );
    assert!(
        examined.iter().any(|object| object.key == fixture.key),
        "the mixed joined group takes the full path, got examined={examined:?} skipped={:?}",
        outcome.skipped()
    );
    assert_eq!(
        budget.preopen_hits_for_test(),
        0,
        "the mixed joined group never consults (its seed never hits)"
    );
}

/// The same-root comparison behind the consult gate: the same
/// directory matches, distinct directories differ, and unreadable
/// inputs fail closed (never consult).
#[test]
fn preopen_roots_match_compares_directories_fail_closed() {
    let left = tempfile::tempdir().unwrap();
    let right = tempfile::tempdir().unwrap();
    assert!(
        preopen_roots_match(left.path(), left.path()),
        "the same root matches itself"
    );
    assert!(
        !preopen_roots_match(left.path(), right.path()),
        "distinct roots never match"
    );
    assert!(
        !preopen_roots_match(left.path(), &left.path().join("missing")),
        "an unreadable target root fails closed"
    );
    assert!(
        !preopen_roots_match(&left.path().join("missing"), left.path()),
        "an unreadable observer root fails closed"
    );
}

/// The observer's own view shares its root: the gate admits the
/// common same-root case and only refuses genuinely chrooted views.
#[test]
fn preopen_same_root_matches_own_view() {
    let view = ProcessView::open(ProcessViewId(1), std::process::id()).unwrap();
    assert!(preopen_same_root(&view), "the observer shares its own root");
}

/// The filesystem plumbing behind the consult gate: a real file
/// reports its magic and flags, while a NUL-containing path fails
/// closed. A dead probe (always `None`) would leave production
/// never consulting while forced tests still pass.
#[test]
fn preopen_target_fs_reports_real_filesystem_and_rejects_nul() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("probe.so");
    std::fs::write(&path, b"fake library bytes").unwrap();
    let (magic, _) = preopen_target_fs(&path).expect("a real file reports its filesystem");
    assert!(
        magic.is_some(),
        "a real file reports a filesystem magic: {magic:?}"
    );
    let nul = std::path::Path::new("bad\0path");
    assert_eq!(
        preopen_target_fs(nul),
        None,
        "a NUL-containing path fails closed"
    );
}

/// One synthetic mapping entry rendering `raw_path` at a fixed
/// address, for direct consult twins that need a single-path group.
fn preopen_test_entry(raw_path: &[u8], start: u64) -> MapEntry {
    MapEntry {
        start,
        end: start + 0x1000,
        file_offset: 0,
        permissions: *b"r-xp",
        device: Device { major: 8, minor: 1 },
        inode: 999,
        raw_path: Some(raw_path.to_vec()),
    }
}

/// The consult skips foreign mount namespaces even when forced:
/// usable paths resolve per namespace, so a cross-namespace stat
/// would key the wrong file. Dropping the check consults across
/// namespaces.
#[test]
fn preopen_consult_skips_when_mount_namespace_differs() {
    use std::os::unix::ffi::OsStrExt as _;
    let _force = ForcePreopenConsultGuard::forced();
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("ns.so");
    std::fs::write(&path, b"fake library bytes").unwrap();
    let entries = [preopen_test_entry(path.as_os_str().as_bytes(), 0x1000)];
    let map_index = MapIndex::new(&entries).unwrap();
    let group: Vec<&MapEntry> = entries.iter().collect();
    let view = ProcessView::open(ProcessViewId(1), std::process::id()).unwrap();
    let key = ObjectKey {
        device: Device { major: 8, minor: 1 },
        inode: 999,
    };
    let mut budget = CaptureWorkBudget::default();
    assert!(
        matches!(
            preopen_consult(
                &view,
                key,
                &group,
                &map_index,
                &path,
                &mut budget,
                false,
                true
            ),
            PreopenConsult::Skip
        ),
        "a foreign-namespace group keeps the full path"
    );
}

/// The consult skips differing roots even when forced and under the
/// same mount namespace: a chrooted target resolves the same path
/// to a different file, so the observer stat would key the wrong
/// generation. Dropping the check reuses across roots.
#[test]
fn preopen_consult_skips_when_root_differs() {
    use std::os::unix::ffi::OsStrExt as _;
    let _force = ForcePreopenConsultGuard::forced();
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("root.so");
    std::fs::write(&path, b"fake library bytes").unwrap();
    let entries = [preopen_test_entry(path.as_os_str().as_bytes(), 0x1000)];
    let map_index = MapIndex::new(&entries).unwrap();
    let group: Vec<&MapEntry> = entries.iter().collect();
    let view = ProcessView::open(ProcessViewId(1), std::process::id()).unwrap();
    let key = ObjectKey {
        device: Device { major: 8, minor: 1 },
        inode: 999,
    };
    let mut budget = CaptureWorkBudget::default();
    assert!(
        matches!(
            preopen_consult(
                &view,
                key,
                &group,
                &map_index,
                &path,
                &mut budget,
                true,
                false
            ),
            PreopenConsult::Skip
        ),
        "a differing-root group keeps the full path"
    );
}

/// The consult stats a single path, so a group spanning distinct
/// paths keeps the full path even when forced. Dropping the check
/// stats one alias while the group names another. Both paths name
/// real files (so the identity stat succeeds): without the
/// single-path guard the consult would miss, not skip.
#[test]
fn preopen_consult_skips_multi_path_groups() {
    use std::os::unix::ffi::OsStrExt as _;
    let _force = ForcePreopenConsultGuard::forced();
    let dir = tempfile::tempdir().unwrap();
    let first = dir.path().join("a.so");
    let second = dir.path().join("b.so");
    std::fs::write(&first, b"fake library a").unwrap();
    std::fs::write(&second, b"fake library b").unwrap();
    let entries = [
        preopen_test_entry(first.as_os_str().as_bytes(), 0x1000),
        preopen_test_entry(second.as_os_str().as_bytes(), 0x2000),
    ];
    let map_index = MapIndex::new(&entries).unwrap();
    let group: Vec<&MapEntry> = entries.iter().collect();
    let view = ProcessView::open(ProcessViewId(1), std::process::id()).unwrap();
    let key = ObjectKey {
        device: Device { major: 8, minor: 1 },
        inode: 999,
    };
    let mut budget = CaptureWorkBudget::default();
    assert!(
        !preopen_group_single_path(&group, &map_index),
        "distinct paths are not single-path"
    );
    assert!(
        matches!(
            preopen_consult(
                &view,
                key,
                &group,
                &map_index,
                &first,
                &mut budget,
                true,
                true
            ),
            PreopenConsult::Skip
        ),
        "a multi-path group keeps the full path"
    );
}

/// The unforced consult runs the real probe plus gate: on this
/// test host's filesystem (never overlayfs or 9p read-only) it
/// skips without reading identity. Removing the gate would miss
/// here instead of skipping.
#[test]
fn preopen_consult_skips_ineligible_filesystem_when_unforced() {
    use std::os::unix::ffi::OsStrExt as _;
    let _force = ForcePreopenConsultGuard::unforced();
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("plain.so");
    std::fs::write(&path, b"fake library bytes").unwrap();
    let entries = [preopen_test_entry(path.as_os_str().as_bytes(), 0x1000)];
    let map_index = MapIndex::new(&entries).unwrap();
    let group: Vec<&MapEntry> = entries.iter().collect();
    let view = ProcessView::open(ProcessViewId(1), std::process::id()).unwrap();
    let key = ObjectKey {
        device: Device { major: 8, minor: 1 },
        inode: 999,
    };
    let mut budget = CaptureWorkBudget::default();
    assert!(
        !preopen_consult_forced(),
        "this twin runs with the consult unforced"
    );
    let (magic, read_only) =
        preopen_target_fs(&path).expect("the premise probe reads the host filesystem");
    assert!(
        magic != Some(p11scope_manifest::identity::OVERLAYFS_SUPER_MAGIC)
            && !(magic == Some(NINE_P_MAGIC) && read_only),
        "premise: this host's filesystem is consult-ineligible (magic={magic:?} \
             read_only={read_only}); on overlayfs or 9p read-only this twin cannot pin the gate"
    );
    assert!(
        matches!(
            preopen_consult(
                &view,
                key,
                &group,
                &map_index,
                &path,
                &mut budget,
                true,
                true
            ),
            PreopenConsult::Skip
        ),
        "an ineligible filesystem keeps the full path when unforced"
    );
}

/// An unreadable usable path falls back even when forced: the gate
/// is bypassed but the identity stat still fails closed. Dropping
/// the check would consult without identity.
#[test]
fn preopen_consult_skips_unreadable_paths_when_forced() {
    use std::os::unix::ffi::OsStrExt as _;
    let _force = ForcePreopenConsultGuard::forced();
    let dir = tempfile::tempdir().unwrap();
    let missing = dir.path().join("missing.so");
    assert!(
        std::fs::metadata(&missing).is_err(),
        "the probe path names no file"
    );
    let entries = [preopen_test_entry(missing.as_os_str().as_bytes(), 0x1000)];
    let map_index = MapIndex::new(&entries).unwrap();
    let group: Vec<&MapEntry> = entries.iter().collect();
    let view = ProcessView::open(ProcessViewId(1), std::process::id()).unwrap();
    let key = ObjectKey {
        device: Device { major: 8, minor: 1 },
        inode: 999,
    };
    let mut budget = CaptureWorkBudget::default();
    assert!(
        matches!(
            preopen_consult(
                &view,
                key,
                &group,
                &map_index,
                &missing,
                &mut budget,
                true,
                true
            ),
            PreopenConsult::Skip
        ),
        "an unreadable path keeps the full path"
    );
}

/// A getter-matched object re-opens even when forced: its getter
/// logic needs the open file. Dropping the check would serve getter
/// targets from cache (the watch-level T6 twin pins the same guard
/// end to end).
#[test]
fn preopen_consult_skips_getter_objects_when_forced() {
    use std::os::unix::ffi::OsStrExt as _;
    use std::os::unix::fs::MetadataExt as _;
    let _force = ForcePreopenConsultGuard::forced();
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("getter.so");
    std::fs::write(&path, b"fake library bytes").unwrap();
    let target = std::fs::metadata(&path).unwrap();
    let entries = [preopen_test_entry(path.as_os_str().as_bytes(), 0x1000)];
    let map_index = MapIndex::new(&entries).unwrap();
    let group: Vec<&MapEntry> = entries.iter().collect();
    let view = ProcessView::open(ProcessViewId(1), std::process::id()).unwrap();
    let key = ObjectKey {
        device: Device { major: 8, minor: 1 },
        inode: 999,
    };
    let mut budget = CaptureWorkBudget::default();
    budget.set_getter_objects(vec![(target.dev(), target.ino())]);
    assert!(
        matches!(
            preopen_consult(
                &view,
                key,
                &group,
                &map_index,
                &path,
                &mut budget,
                true,
                true
            ),
            PreopenConsult::Skip
        ),
        "a getter-matched object keeps the full path"
    );
}

/// A refused lookup charge falls back even when forced: the hit
/// path charges its own lookup instead of running uncharged.
/// Dropping the check would consult past budget refusal.
#[test]
fn preopen_consult_skips_when_lookup_budget_refused() {
    use std::os::unix::ffi::OsStrExt as _;
    let _force = ForcePreopenConsultGuard::forced();
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("spend.so");
    std::fs::write(&path, b"fake library bytes").unwrap();
    let entries = [preopen_test_entry(path.as_os_str().as_bytes(), 0x1000)];
    let map_index = MapIndex::new(&entries).unwrap();
    let group: Vec<&MapEntry> = entries.iter().collect();
    let view = ProcessView::open(ProcessViewId(1), std::process::id()).unwrap();
    let key = ObjectKey {
        device: Device { major: 8, minor: 1 },
        inode: 999,
    };
    let mut budget = CaptureWorkBudget::with_work_ceiling(0);
    assert!(
        matches!(
            preopen_consult(
                &view,
                key,
                &group,
                &map_index,
                &path,
                &mut budget,
                true,
                true
            ),
            PreopenConsult::Skip
        ),
        "a budget-refused lookup keeps the full path"
    );
}

/// A TTL-expired entry misses through the retained lookup (not just
/// the pure freshness predicate): the second budget re-proves
/// instead of serving old facts past a slow underlay. Removing the
/// freshness check would hit here.
#[test]
fn preopen_facts_lookup_misses_after_ttl_expiry() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("ttl.so");
    std::fs::write(&path, b"fake library bytes").unwrap();
    let metadata = std::fs::metadata(&path).unwrap();
    let key = PreopenFileKey::for_target(
        crate::process::MountNamespaceId {
            device: 1,
            inode: 2,
        },
        Device { major: 8, minor: 1 },
        3,
        &metadata,
    );
    let facts = ElfExportFacts {
        abi: ElfAbi::Lp64,
        exports: Vec::new(),
        getter_present: false,
        witness_fault: false,
        rx_segment_proof: RxSegmentProof::CodeOnly,
        rx_data_ranges: Vec::new(),
        excluded_anchor_ranges: Vec::new(),
    };
    let mut budget = CaptureWorkBudget::default();
    let stored_ns = 1_000u64;
    assert!(
        budget.note_preopen_facts(
            key,
            PreopenEntry {
                facts: facts.clone(),
                stored_ns,
            },
        ),
        "the entry stores"
    );
    assert_eq!(
        budget.preopen_facts_for(&key, stored_ns + PREOPEN_ENTRY_TTL_NS),
        Some(facts.clone()),
        "the TTL boundary still hits"
    );
    assert_eq!(
        budget.preopen_facts_for(&key, stored_ns + PREOPEN_ENTRY_TTL_NS + 1),
        None,
        "an expired entry misses and re-proves"
    );
}

/// The pre-open store gate pins each clause: a Miss key plus a
/// proven guard plus a readable clock stores; a missing key, an
/// unproven overlay, or a failed clock never stores. Dropping the
/// Proven clause would store unproven facts.
#[test]
fn preopen_should_store_pins_key_proven_and_clock() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("store.so");
    std::fs::write(&path, b"fake library bytes").unwrap();
    let metadata = std::fs::metadata(&path).unwrap();
    let key = PreopenFileKey::for_target(
        crate::process::MountNamespaceId {
            device: 1,
            inode: 2,
        },
        Device { major: 8, minor: 1 },
        3,
        &metadata,
    );
    assert_eq!(
        preopen_should_store(Some(key), GuardOutcome::Proven, Some(1000)),
        Some((key, 1000)),
        "a proven miss with a clock stores"
    );
    assert_eq!(
        preopen_should_store(None, GuardOutcome::Proven, Some(1000)),
        None,
        "no key never stores"
    );
    assert_eq!(
        preopen_should_store(
            Some(key),
            GuardOutcome::UnprovenOverlay { range: (0, 1) },
            Some(1000)
        ),
        None,
        "an unproven overlay never stores"
    );
    assert_eq!(
        preopen_should_store(Some(key), GuardOutcome::Proven, None),
        None,
        "a failed clock never stores"
    );
}

/// A live entry that a later member has not reached yet must survive
/// the earlier member's insertions. Reclamation that only looks at the
/// current pass evicts the low-sorting live entry on every pass once
/// churn entries fill the carried map.
#[test]
fn inventory_carried_cold_entries_are_reclaimed_before_a_live_entry() {
    let file = File::open("/bin/sh").unwrap();
    let pin = pin_of(&file).unwrap();
    let key = |inode| InspectedFileKey {
        device: Device { major: 8, minor: 1 },
        inode,
        pin,
        fd_dev: 7,
    };
    let facts = ElfExportFacts {
        abi: ElfAbi::Lp64,
        exports: vec![("C_GetFunctionList".into(), 7)],
        getter_present: false,
        witness_fault: false,
        rx_segment_proof: RxSegmentProof::CodeOnly,
        rx_data_ranges: Vec::new(),
        excluded_anchor_ranges: Vec::new(),
    };
    let limits = || inventory_limits(8 << 20, 1 << 20, 4096, 32768, 4096, 512);
    // The live entry sorts below every other key, so reclamation that
    // ignores the previous pass's use picks it first.
    let live = key(1);
    let fixed = key(2);

    let mut carried = RetainedFileFacts::default();
    for pass in 0..8u64 {
        let mut budget =
            CaptureWorkBudget::for_inventory(limits()).with_retained_file_facts(carried);
        let window = budget.begin_window(WindowId::new(1), u64::MAX).unwrap();
        let scan = budget.checkpoint(window.clone()).unwrap();
        // Member A walks its stable file and then a fresh churn file;
        // member B's live entry sorts lower and is still untouched.
        assert!(budget.note_elf_export_facts(fixed, facts.clone()));
        assert!(budget.note_elf_export_facts(key(10 + pass), facts.clone()));
        if pass == 0 {
            assert!(budget.note_elf_export_facts(live, facts.clone()));
        } else {
            assert_eq!(
                budget.elf_export_facts_for(&live),
                Some(facts.clone()),
                "a live carried entry must survive earlier insertions on pass {pass}"
            );
        }
        budget.finish_scan(scan).unwrap();
        budget.finish_window(window).unwrap();
        carried = budget.take_retained_file_facts();
    }
}

/// A refused byte-ceiling insertion never evicts a carried entry: the
/// untouched entries in the map cannot free enough to fit, so the pass
/// keeps what it already has instead of losing one for nothing.
#[test]
fn inventory_refused_byte_ceiling_insertion_keeps_carried_entries() {
    let file = File::open("/bin/sh").unwrap();
    let pin = pin_of(&file).unwrap();
    let key = |inode| InspectedFileKey {
        device: Device { major: 8, minor: 1 },
        inode,
        pin,
        fd_dev: 7,
    };
    let facts = ElfExportFacts {
        abi: ElfAbi::Lp64,
        exports: vec![("C_GetFunctionList".into(), 7)],
        getter_present: false,
        witness_fault: false,
        rx_segment_proof: RxSegmentProof::CodeOnly,
        rx_data_ranges: Vec::new(),
        excluded_anchor_ranges: Vec::new(),
    };
    let small_bytes = export_cache_bytes(&key(0), &facts);
    let limits = || tight_export_limits(small_bytes * 3);

    let mut first = CaptureWorkBudget::for_inventory(limits());
    let window = first.begin_window(WindowId::new(1), u64::MAX).unwrap();
    let scan = first.checkpoint(window.clone()).unwrap();
    assert!(first.note_elf_export_facts(key(0), facts.clone()));
    assert!(first.note_elf_export_facts(key(1), facts.clone()));
    first.finish_scan(scan).unwrap();
    first.finish_window(window).unwrap();
    let carried = first.take_retained_file_facts();
    assert_eq!(carried.counts().export, 2);

    let mut second = CaptureWorkBudget::for_inventory(limits()).with_retained_file_facts(carried);
    let window = second.begin_window(WindowId::new(1), u64::MAX).unwrap();
    let scan = second.checkpoint(window.clone()).unwrap();
    // Touch the first carried entry; the other stays untouched.
    assert_eq!(second.elf_export_facts_for(&key(0)), Some(facts.clone()));
    let huge = ElfExportFacts {
        exports: (0..20_000u64)
            .map(|index| (format!("bulk_symbol_{index:06}"), index))
            .collect(),
        ..facts.clone()
    };
    assert!(
        !second.note_elf_export_facts(key(9), huge),
        "a value that cannot fit even after evicting every untouched entry is refused"
    );
    assert_eq!(
        second.retained_counts().exports,
        2,
        "a refused insertion leaves the carried entries intact"
    );
    assert_eq!(second.elf_export_facts_for(&key(1)), Some(facts.clone()));
    assert_eq!(second.elf_export_facts_for(&key(0)), Some(facts));
    assert_eq!(
        second.retained_counts().bytes,
        second.retained_file_bytes_recount(),
        "a refusal changes no retained bytes"
    );
    second.finish_scan(scan).unwrap();
    second.finish_window(window).unwrap();
}

/// A byte-ceiling insertion evicts in a loop until it fits: one
/// untouched entry may free less than the shortfall, and the retained
/// map must not keep refusing while more reclaimable entries remain.
#[test]
fn inventory_byte_ceiling_evicts_until_the_insertion_fits() {
    let file = File::open("/bin/sh").unwrap();
    let pin = pin_of(&file).unwrap();
    let key = |inode| InspectedFileKey {
        device: Device { major: 8, minor: 1 },
        inode,
        pin,
        fd_dev: 7,
    };
    let facts = ElfExportFacts {
        abi: ElfAbi::Lp64,
        exports: vec![("C_GetFunctionList".into(), 7)],
        getter_present: false,
        witness_fault: false,
        rx_segment_proof: RxSegmentProof::CodeOnly,
        rx_data_ranges: Vec::new(),
        excluded_anchor_ranges: Vec::new(),
    };
    let small_bytes = export_cache_bytes(&key(0), &facts);
    let medium = ElfExportFacts {
        exports: (0..40u64)
            .map(|index| (format!("medium_symbol_{index:02}"), index))
            .collect(),
        ..facts.clone()
    };
    let medium_bytes = export_cache_bytes(&key(0), &medium);
    assert!(
        medium_bytes >= 2 * small_bytes,
        "the medium value must need two small entries' worth of room"
    );
    let byte_limit = small_bytes + medium_bytes;
    let limits = || tight_export_limits(byte_limit);

    let mut first = CaptureWorkBudget::for_inventory(limits());
    let window = first.begin_window(WindowId::new(1), u64::MAX).unwrap();
    let scan = first.checkpoint(window.clone()).unwrap();
    for inode in 1..=3u64 {
        assert!(first.note_elf_export_facts(key(inode), facts.clone()));
    }
    assert_eq!(first.retained_counts().bytes, 3 * small_bytes);
    first.finish_scan(scan).unwrap();
    first.finish_window(window).unwrap();
    let carried = first.take_retained_file_facts();
    assert_eq!(carried.counts().export, 3);

    let mut second = CaptureWorkBudget::for_inventory(limits()).with_retained_file_facts(carried);
    let window = second.begin_window(WindowId::new(1), u64::MAX).unwrap();
    let scan = second.checkpoint(window.clone()).unwrap();
    assert!(
        second.note_elf_export_facts(key(9), medium.clone()),
        "reclamation keeps evicting until the insertion fits"
    );
    let snapshot = second.retained_counts();
    let (exports, bytes) = (snapshot.exports, snapshot.bytes);
    assert_eq!(exports, 2, "two small entries made room for the medium one");
    assert!(bytes <= byte_limit);
    assert_eq!(bytes, second.retained_file_bytes_recount());
    assert_eq!(second.elf_export_facts_for(&key(3)), Some(facts));
    assert_eq!(second.elf_export_facts_for(&key(9)), Some(medium));
    second.finish_scan(scan).unwrap();
    second.finish_window(window).unwrap();
}

/// One cursor key plus an empty-fingerprint cursor for cursor-table
/// twins: `complete` and `seq` as given.
fn decode_cursor_for_test(
    pid: u32,
    start_time: u64,
    inode: u64,
    complete: bool,
    seq: u64,
) -> (DecodeCursorKey, DecodeCursor) {
    let file = File::open("/bin/sh").unwrap();
    let key = DecodeCursorKey {
        pid,
        start_time,
        file: InspectedFileKey {
            device: Device { major: 8, minor: 1 },
            inode,
            pin: pin_of(&file).unwrap(),
            fd_dev: 7,
        },
        exec: None,
    };
    let cursor = DecodeCursor {
        fingerprint: Vec::new(),
        tables: SweepFrontier {
            snapshot: 0,
            word: 0,
        },
        interfaces: SweepFrontier {
            snapshot: 0,
            word: 0,
        },
        tables_reprove_below: None,
        anchors: None,
        cached_tables: Vec::new(),
        cached_interfaces: Vec::new(),
        unlinked: Vec::new(),
        targets: Vec::new(),
        complete,
        validated: complete,
        rx_examined: false,
        seq,
    };
    (key, cursor)
}

/// The in-progress gap wording is pinned exactly (done/total plus
/// decoded tables): the per-pass view names it while unfinished.
#[test]
fn scan_in_progress_reason_pins_done_total_wording() {
    assert_eq!(
        scan_in_progress_reason(2, 5, 7),
        "scan in progress: 2 of 5 objects finished (7 tables decoded so far); \
             the next pass resumes where this one stopped"
    );
    assert_eq!(SCAN_IN_PROGRESS_SUBJECT, "scan_in_progress");
}

/// End-of-view continuation naming: while the view holds
/// unfinished cursors, genuine pass-budget stops (the exact bare
/// wordings and the exact producer-owned refusal wrappings) drop
/// and the in-progress gap names the continuation; without
/// unfinished cursors — none, another view's, or only completed —
/// every gap stays verbatim, so a stall keeps its exact raw wording.
/// A no-table diagnosis whose module path contains the ceiling
/// sentence, and any other non-producer wrapping of a stop
/// sentence, is producer-unrelated text, never a raw stop: both
/// stay verbatim even while unfinished.
#[test]
fn continued_view_gap_drops_raw_stops_only_while_unfinished() {
    let tricky_path = format!("/tmp/evil/{WORK_CEILING_REASON}/libprovider.so");
    let tricky = no_table_found_reason(&tricky_path, false);
    let wrapped_work = format!("{FINAL_MAPS_UNAVAILABLE_REASON}: {WORK_CEILING_REASON}");
    let wrapped_collection = format!("{INITIAL_MAPS_UNAVAILABLE_REASON}: {COLLECTION_STOP_REASON}");
    let generic_wrapping = format!("prefix: {WORK_CEILING_REASON}");
    let skips = || {
        vec![
            Skipped {
                subject: "m".into(),
                reason: WORK_CEILING_REASON.into(),
            },
            Skipped {
                subject: "m".into(),
                reason: wrapped_work.clone(),
            },
            Skipped {
                subject: "m".into(),
                reason: COLLECTION_STOP_REASON.into(),
            },
            Skipped {
                subject: "m".into(),
                reason: wrapped_collection.clone(),
            },
            Skipped {
                subject: tricky_path.clone(),
                reason: tricky.clone(),
            },
            Skipped {
                subject: "m".into(),
                reason: generic_wrapping.clone(),
            },
            Skipped {
                subject: "m".into(),
                reason: "unrelated refusal".into(),
            },
        ]
    };
    // Unfinished cursor in this view: raw stops drop, gap named.
    let mut budget =
        CaptureWorkBudget::default().with_retained_file_facts(RetainedFileFacts::default());
    let (key, cursor) = decode_cursor_for_test(7, 9, 11, false, 0);
    assert!(budget.record_decode_cursor(key, cursor));
    let mut skipped = skips();
    let gap = continued_view_gap(&mut skipped, &budget, 7, Some(9))
        .expect("an unfinished view names its continuation");
    assert_eq!(gap.0, SCAN_IN_PROGRESS_SUBJECT);
    assert_eq!(
        skipped
            .iter()
            .map(|skip| skip.reason.as_str())
            .collect::<Vec<_>>(),
        vec![
            tricky.as_str(),
            generic_wrapping.as_str(),
            "unrelated refusal"
        ],
        "genuine stops drop while unfinished, unrelated text stays"
    );
    // Negative: no cursors, everything stays verbatim.
    let bare = CaptureWorkBudget::default();
    let mut skipped = skips();
    assert_eq!(continued_view_gap(&mut skipped, &bare, 7, Some(9)), None);
    assert_eq!(skipped.len(), 7, "a stall keeps its exact raw wording");
    // Negative: unfinished cursors in another view do not filter.
    let mut skipped = skips();
    assert_eq!(continued_view_gap(&mut skipped, &budget, 8, Some(9)), None);
    assert_eq!(skipped.len(), 7);
    // Negative: only completed cursors do not filter.
    let mut done =
        CaptureWorkBudget::default().with_retained_file_facts(RetainedFileFacts::default());
    let (key, cursor) = decode_cursor_for_test(7, 9, 11, true, 0);
    assert!(done.record_decode_cursor(key, cursor));
    let mut skipped = skips();
    assert_eq!(continued_view_gap(&mut skipped, &done, 7, Some(9)), None);
    assert_eq!(skipped.len(), 7);
}

/// Stop-provenance table (finding 2, narrowed by ruling 17:58):
/// the exact bare sentence and the producer-owned scan-refusal
/// wrappings classify work and collection stops only; the pin-time
/// mount-table wrapper additionally classifies deadline and I/O
/// stops. Another process's wrapped stop, a pathname containing the
/// sentence and unrelated text never classify. The presentation
/// fold still matches work stops only.
#[test]
fn scan_stop_kind_names_every_healable_stop_shape() {
    // (stop, kind, bare/refusal shapes classify it)
    let kinds = [
        (WORK_CEILING_REASON, ScanStopKind::WorkCeiling, true),
        (COLLECTION_STOP_REASON, ScanStopKind::CollectionStop, true),
        (SCAN_DEADLINE_REASON, ScanStopKind::Deadline, false),
        (IO_CEILING_REASON, ScanStopKind::IoCeiling, false),
    ];
    for (stop, kind, bare) in kinds {
        assert_eq!(
            scan_stop_kind(stop, None),
            bare.then_some(kind),
            "bare [{stop}] classifies work/collection only"
        );
        assert_eq!(
            scan_stop_kind(stop, Some(7)),
            bare.then_some(kind),
            "a bare stop ignores pid"
        );
        for prefix in [
            INITIAL_MAPS_UNAVAILABLE_REASON,
            FINAL_MAPS_UNAVAILABLE_REASON,
            SCAN_GENERATION_CHANGED_REASON,
        ] {
            let wrapped = format!("{prefix}: {stop}");
            assert_eq!(
                scan_stop_kind(&wrapped, None),
                bare.then_some(kind),
                "refusal [{wrapped}] classifies work/collection only"
            );
        }
        let tabled = mount_table_read_reason(7, stop);
        assert_eq!(
            scan_stop_kind(&tabled, Some(7)),
            Some(kind),
            "own mount-table [{tabled}]"
        );
        assert_eq!(
            scan_stop_kind(&tabled, None),
            Some(kind),
            "unpid mount-table [{tabled}]"
        );
        assert_eq!(
            scan_stop_kind(&tabled, Some(8)),
            None,
            "another pid's stop is not this member's"
        );
    }
    let tricky_path = format!("/tmp/evil/{WORK_CEILING_REASON}/libprovider.so");
    let tricky = no_table_found_reason(&tricky_path, false);
    assert_eq!(
        scan_stop_kind(&tricky, None),
        None,
        "a pathname containing the sentence never classifies"
    );
    assert_eq!(
        scan_stop_kind(&format!("prefix: {WORK_CEILING_REASON}"), None),
        None,
        "a generic wrapping never classifies"
    );
    assert_eq!(
        scan_stop_kind("unrelated refusal", None),
        None,
        "a non-stop never classifies"
    );
    assert_eq!(
        scan_stop_kind(SCAN_CLOCK_REASON, None),
        None,
        "clock stays unrecognized"
    );
    assert_eq!(
        scan_stop_kind(TABLE_WINDOW_CEILING_REASON, None),
        None,
        "decode windows stay unrecognized"
    );
    assert!(
        is_work_ceiling_stop(WORK_CEILING_REASON),
        "work still folds"
    );
    assert!(
        !is_work_ceiling_stop(SCAN_DEADLINE_REASON),
        "deadline never folds"
    );
    assert!(!is_work_ceiling_stop(IO_CEILING_REASON), "I/O never folds");
}

/// Continuation twin (finding 2, narrowed by ruling 17:58): while
/// the view holds unfinished cursors, deadline and I/O stops in this
/// member's mount-table wrapper drop like work stops and the
/// in-progress gap names the continuation; bare deadline and I/O
/// stops, another member's wrapped stop and unrelated text stay
/// verbatim.
#[test]
fn continued_view_gap_drops_deadline_and_io_stops_while_unfinished() {
    let foreign = mount_table_read_reason(8, IO_CEILING_REASON);
    let skips = || {
        vec![
            Skipped {
                subject: "m".into(),
                reason: SCAN_DEADLINE_REASON.into(),
            },
            Skipped {
                subject: "m".into(),
                reason: IO_CEILING_REASON.into(),
            },
            Skipped {
                subject: "m".into(),
                reason: mount_table_read_reason(7, SCAN_DEADLINE_REASON),
            },
            Skipped {
                subject: "m".into(),
                reason: mount_table_read_reason(7, IO_CEILING_REASON),
            },
            Skipped {
                subject: "m".into(),
                reason: foreign.clone(),
            },
            Skipped {
                subject: "m".into(),
                reason: "unrelated refusal".into(),
            },
        ]
    };
    let mut budget =
        CaptureWorkBudget::default().with_retained_file_facts(RetainedFileFacts::default());
    let (key, cursor) = decode_cursor_for_test(7, 9, 11, false, 0);
    assert!(budget.record_decode_cursor(key, cursor));
    let mut skipped = skips();
    let gap = continued_view_gap(&mut skipped, &budget, 7, Some(9))
        .expect("an unfinished view names its continuation");
    assert_eq!(gap.0, SCAN_IN_PROGRESS_SUBJECT);
    assert_eq!(
        skipped
            .iter()
            .map(|skip| skip.reason.as_str())
            .collect::<Vec<_>>(),
        vec![
            SCAN_DEADLINE_REASON,
            IO_CEILING_REASON,
            foreign.as_str(),
            "unrelated refusal"
        ],
        "wrapped healable stops drop while unfinished; bare, foreign and unrelated stay"
    );
    let bare = CaptureWorkBudget::default();
    let mut skipped = skips();
    assert_eq!(continued_view_gap(&mut skipped, &bare, 7, Some(9)), None);
    assert_eq!(skipped.len(), 6, "a stall keeps its exact raw wording");
}

/// Cursor reclamation under a tight byte ceiling: dead generations
/// go first, then the oldest completed cursor; a live unfinished
/// cursor is never evicted, and a refusal keeps the old cursor.
/// A completed sweep the cursor cache refuses still covers its
/// layout: an admitted object completes under byte pressure (the
/// completed cursor alone exceeds the retained ceiling), restarts on
/// the same identity and layout behind its old partial frontier, and
/// once the independent cursor freezes, the climb through finished
/// ground earns no resumed pass. The control restarts a
/// never-completed object and its genuine rise still earns one.
#[test]
fn cache_refused_completion_still_covers_its_layout() {
    let unit = {
        let (key, cursor) = decode_cursor_for_test(1, 2, 3, false, 0);
        decode_cursor_bytes(&key, &cursor)
    };
    let limits = || tight_export_limits(unit * 4);
    let at = |pid: u32, inode: u64, word: u64, complete: bool| {
        let (key, mut cursor) = decode_cursor_for_test(pid, 9, inode, complete, 0);
        cursor.tables = SweepFrontier { snapshot: 0, word };
        if complete {
            // Larger than the whole retained ceiling: refused.
            cursor.anchors = Some(
                (0..4096u64)
                    .map(|address| (address, vec![0usize; 4]))
                    .collect(),
            );
            assert!(decode_cursor_bytes(&key, &cursor) > unit * 4);
        }
        (key, cursor)
    };
    for (target, completes, expect) in [(21u64, true, false), (22u64, false, true)] {
        let mut facts = RetainedFileFacts::default();
        let mut pass = |records: Vec<(DecodeCursorKey, DecodeCursor)>| {
            let mut budget = CaptureWorkBudget::for_inventory(limits())
                .with_retained_file_facts(std::mem::take(&mut facts));
            for (key, cursor) in records {
                let _ = budget.record_decode_cursor(key, cursor);
            }
            facts = budget.take_retained_file_facts();
            facts.resume_observation().raised
        };
        let _ = pass(vec![at(7, 11, 100, false), at(8, 21, 10, false)]);
        let mut second = vec![at(7, 11, 101, false)];
        if completes {
            second.push(at(8, target, 10, true));
        }
        assert!(pass(second), "the independent cursor rose");
        assert!(pass(vec![at(7, 11, 102, false), at(8, target, 5, false)]));
        assert_eq!(
            pass(vec![at(7, 11, 102, false), at(8, target, 20, false)]),
            expect,
            "only genuine progress earns a pass (target {target})"
        );
    }
}

/// A resumable cursor key's executable read waits for the pass: a
/// stopped pass refuses it with no procfs read; a running pass reads
/// once.
#[test]
fn resume_exec_read_is_refused_once_the_pass_stops() {
    let mut budget =
        CaptureWorkBudget::default().with_retained_file_facts(RetainedFileFacts::default());
    let mut reads = 0;
    assert_eq!(
        resume_view_exec(
            &mut budget,
            |admit| admit().then_some(GenerationProof::Current),
            |admit| {
                if !admit() {
                    return None;
                }
                reads += 1;
                Some(LinkRead::Target(b"/bin/sh".to_vec()))
            }
        ),
        Some(Some(b"/bin/sh".to_vec()))
    );
    assert_eq!(reads, 1);
    budget.pass_owner().set_scan_stop(WORK_CEILING_REASON);
    let mut reads = 0;
    assert_eq!(
        resume_view_exec(
            &mut budget,
            |admit| admit().then_some(GenerationProof::Current),
            |admit| {
                if !admit() {
                    return None;
                }
                reads += 1;
                Some(LinkRead::Unknown)
            }
        ),
        None,
        "a stopped pass refuses the read"
    );
    assert_eq!(reads, 0, "no procfs read after the stop");
}

/// A resume-armed budget whose shared collection work admits exactly
/// `credits` units; the counter reports the units admitted so far.
fn credited_resume_budget(
    credits: u64,
) -> (
    CaptureWorkBudget,
    std::sync::Arc<std::sync::atomic::AtomicU64>,
) {
    use std::sync::atomic::{AtomicU64, Ordering};
    let admitted = std::sync::Arc::new(AtomicU64::new(0));
    let counted = admitted.clone();
    let mut budget =
        CaptureWorkBudget::default().with_retained_file_facts(RetainedFileFacts::default());
    budget.set_collection_work(CollectionWork::new(move |units| {
        let spent = counted.load(Ordering::SeqCst);
        if spent.saturating_add(units) > credits {
            return false;
        }
        counted.store(spent + units, Ordering::SeqCst);
        true
    }));
    (budget, admitted)
}

/// The executable-image bracket buys each operation with its own
/// unit: the opening generation check, the readlink and the closing
/// check. With fewer than three units the key is refused, never
/// built from an unclosed bracket. Only two current probes make a
/// key: a proved change or an unknown probe on either side refuses
/// it (no image read after a failed opening probe), and an unknown
/// or truncated link (`ENOENT` included) refuses it.
#[test]
fn resume_exec_bracket_admits_each_generation_check_and_the_read() {
    use std::sync::atomic::Ordering;
    for credits in 0..=4u64 {
        let (mut budget, admitted) = credited_resume_budget(credits);
        let operations = std::cell::Cell::new(0u64);
        let image = resume_view_exec(
            &mut budget,
            |admit| {
                if !admit() {
                    return None;
                }
                operations.set(operations.get() + 1);
                Some(GenerationProof::Current)
            },
            |admit| {
                if !admit() {
                    return None;
                }
                operations.set(operations.get() + 1);
                Some(LinkRead::Target(b"/bin/sh".to_vec()))
            },
        );
        assert!(
            operations.get() <= admitted.load(Ordering::SeqCst),
            "credits {credits}: {} operations for {} admitted units",
            operations.get(),
            admitted.load(Ordering::SeqCst)
        );
        let expected = (credits >= 3).then(|| Some(b"/bin/sh".to_vec()));
        assert_eq!(image, expected, "credits {credits}");
        if credits >= 3 {
            assert_eq!(
                operations.get(),
                3,
                "a healthy bracket runs all three steps"
            );
        }
    }
    for (opening, closing, link, expected) in [
        (
            GenerationProof::Changed,
            GenerationProof::Current,
            LinkRead::Target(b"/bin/sh".to_vec()),
            None,
        ),
        (
            GenerationProof::Unknown,
            GenerationProof::Current,
            LinkRead::Target(b"/bin/sh".to_vec()),
            None,
        ),
        (
            GenerationProof::Current,
            GenerationProof::Unknown,
            LinkRead::Target(b"/bin/sh".to_vec()),
            None,
        ),
        (
            GenerationProof::Current,
            GenerationProof::Changed,
            LinkRead::Target(b"/bin/sh".to_vec()),
            None,
        ),
        (
            GenerationProof::Current,
            GenerationProof::Current,
            LinkRead::Unknown,
            None,
        ),
        (
            GenerationProof::Current,
            GenerationProof::Current,
            LinkRead::Target(b"/bin/sh".to_vec()),
            Some(Some(b"/bin/sh".to_vec())),
        ),
    ] {
        let (mut budget, _) = credited_resume_budget(3);
        let reads = std::cell::Cell::new(0u64);
        let mut probes = [opening, closing].into_iter();
        let got = resume_view_exec(
            &mut budget,
            |admit| admit().then(|| probes.next().unwrap()),
            |admit| {
                admit().then(|| {
                    reads.set(reads.get() + 1);
                    link.clone()
                })
            },
        );
        assert_eq!(
            got, expected,
            "opening {opening:?}, closing {closing:?}, link {link:?}"
        );
        if opening != GenerationProof::Current {
            assert_eq!(reads.get(), 0, "no readlink after a failed opening probe");
        }
    }
}

/// The metered primitives issue one native call per admitted unit,
/// closes included (an open buys its close), at every credit count
/// from zero, and agree with the unmetered reads when credit is
/// ample: the mount table read to its end, a start-time row, the
/// executable link, a pidfd poll, fstat and fstatfs.
#[test]
fn metered_primitives_issue_one_native_call_per_admitted_unit() {
    use crate::process::metered_io::{self, syscall_test};
    let pid = std::process::id();
    let file = File::open("/proc/self/exe").unwrap();
    let pidfd = crate::process::ProcessView::open(ProcessViewId(91), pid).unwrap();
    let run = |what: &str, ample: u64, action: &mut dyn FnMut(&mut dyn FnMut() -> bool) -> bool| {
        for credits in (0..=8u64).chain([ample]) {
            let mut admitted = 0u64;
            let before = syscall_test::count();
            let healthy = action(&mut || {
                if admitted == credits {
                    return false;
                }
                admitted += 1;
                true
            });
            let issued = syscall_test::count() - before;
            assert!(
                issued <= admitted,
                "{what}, credits {credits}: {issued} native calls for {admitted} units"
            );
            if credits == ample {
                assert!(healthy, "{what}: ample credit gives the unmetered answer");
            }
        }
    };
    run("mount table to EOF", 1 << 20, &mut |admit| {
        matches!(
            metered_io::find_line("/proc/self/mountinfo", admit, |_| None::<()>),
            Some(Ok(None))
        )
    });
    let start = crate::process::process_start_time(pid).unwrap();
    run(
        "start time",
        4,
        &mut |admit| matches!(crate::process::metered_start_time(pid, admit), Some(Ok(read)) if read == start),
    );
    let exe = std::fs::read_link("/proc/self/exe").unwrap();
    run("exe link", 1, &mut |admit| {
        metered_io::readlink_once("/proc/self/exe", admit)
            == Some(metered_io::LinkRead::Target(
                exe.as_os_str().as_bytes().to_vec(),
            ))
    });
    run("pidfd generation", 1, &mut |admit| {
        pidfd.metered_generation(admit) == Some(GenerationProof::Current)
    });
    run("fstat", 1, &mut |admit| {
        matches!(
            metered_io::fstat(std::os::fd::AsRawFd::as_raw_fd(&file), admit),
            Some(Ok(_))
        )
    });
    run("fstatfs", 1, &mut |admit| {
        matches!(
            metered_io::fstatfs(std::os::fd::AsRawFd::as_raw_fd(&file), admit),
            Some(Ok(_))
        )
    });
    assert_eq!(
        metered_io::readlink_once("/proc/self/no-such-link", &mut || true),
        Some(metered_io::LinkRead::Unknown)
    );
}

/// Generation verdicts carry proof: a reused pid (different start
/// time on the fallback pin) is a proved change, a fallback pin with
/// no retained start time proves nothing, and the closing check turns
/// a probe that runs out of its reserved units into unknown, probing
/// at most once.
#[test]
fn generation_verdicts_distinguish_change_from_unknown() {
    let pid = std::process::id();
    let reused = crate::process::reused_process_view_for_test(ProcessViewId(92), pid).unwrap();
    assert_eq!(
        reused.metered_generation(&mut || true),
        Some(GenerationProof::Changed)
    );
    let unprovable =
        crate::process::unprovable_process_view_for_test(ProcessViewId(93), pid).unwrap();
    assert_eq!(
        unprovable.metered_generation(&mut || true),
        Some(GenerationProof::Unknown)
    );
    let current =
        crate::process::start_time_pinned_process_view_for_test(ProcessViewId(94), pid).unwrap();
    assert_eq!(
        current.metered_generation(&mut || true),
        Some(GenerationProof::Current)
    );

    let mut budget =
        CaptureWorkBudget::default().with_retained_file_facts(RetainedFileFacts::default());
    let mut closing = ClosingGeneration::reserve(&mut budget).expect("credit");
    let mut probes = 0;
    let starved = closing.verdict(|admit| {
        probes += 1;
        for _ in 0..CLOSING_GENERATION_UNITS + 1 {
            if !admit() {
                return None;
            }
        }
        Some(GenerationProof::Changed)
    });
    assert_eq!(
        starved,
        GenerationProof::Unknown,
        "an over-budget probe proves nothing"
    );
    assert_eq!(
        closing.verdict(|_| Some(GenerationProof::Changed)),
        GenerationProof::Unknown
    );
    assert_eq!(probes, 1, "one probe, its verdict shared");
    let mut refused =
        CaptureWorkBudget::default().with_retained_file_facts(RetainedFileFacts::default());
    refused.pass_owner().set_scan_stop(WORK_CEILING_REASON);
    assert!(
        ClosingGeneration::reserve(&mut refused).is_none(),
        "a stopped pass reserves nothing"
    );
}

/// Count the provider metadata reads (`fstat`, `fstatfs`, mount
/// table and fdinfo reads) one action performs on this thread.
fn metadata_reads_during<T>(action: impl FnOnce() -> T) -> (T, u64) {
    let reads = std::rc::Rc::new(std::cell::Cell::new(0u64));
    let counted = reads.clone();
    let value = crate::discovery::identity::provider_metadata_read_test::observe(
        move |_| counted.set(counted.get() + 1),
        action,
    );
    (value, reads.get())
}

/// One file's cursor-key metadata reads, each under its own unit:
/// with `credits` units the helper performs at most `credits`
/// reads, a stopped pass performs none, and ample credit yields the
/// same key the unmetered helpers compute for the held fd.
fn assert_cursor_key_reads_are_admitted(file: &File, ample: u64) {
    use std::sync::atomic::Ordering;
    let key = object_key_of(file);
    let expected = crate::discovery::identity::file_inodes_are_unique(file).then(|| {
        InspectedFileKey::for_open_file(file, key.device, key.inode, pin_of(file).unwrap()).unwrap()
    });
    for credits in (0..=8u64).chain([ample]) {
        let (mut budget, admitted) = credited_resume_budget(credits);
        let (got, reads) = metadata_reads_during(|| cursor_file_key_for(file, key, &mut budget));
        assert!(
            reads <= admitted.load(Ordering::SeqCst),
            "credits {credits}: {reads} metadata reads for {} admitted units",
            admitted.load(Ordering::SeqCst)
        );
        if credits == ample {
            assert_eq!(got, expected, "ample credit keys the held fd");
        }
    }
    let (mut stopped, _) = credited_resume_budget(ample);
    stopped.pass_owner().set_scan_stop(WORK_CEILING_REASON);
    let (got, reads) = metadata_reads_during(|| cursor_file_key_for(file, key, &mut stopped));
    assert_eq!((got, reads), (None, 0), "a stopped pass reads nothing");
}

/// The decode-cursor file key is built from metered reads: every
/// `fstat`/`fstatfs` (and, on tmpfs, every mount-table and fdinfo
/// read) is admitted first, on an ordinary filesystem and on tmpfs.
#[test]
fn cursor_file_key_admits_each_metadata_read() {
    use std::os::fd::AsRawFd as _;
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("provider.so");
    std::fs::write(&path, b"provider").unwrap();
    let file = File::open(&path).unwrap();
    assert!(
        crate::discovery::identity::file_inodes_are_unique(&file),
        "the positive control needs a unique-inode filesystem"
    );
    assert_cursor_key_reads_are_admitted(&file, 64);
    let shm = tempfile::NamedTempFile::new_in("/dev/shm").unwrap();
    let held = File::open(shm.path()).unwrap();
    let mut stat = std::mem::MaybeUninit::<libc::statfs>::uninit();
    // SAFETY: fstatfs fills `stat` for the valid fd; read only on success.
    assert_eq!(
        unsafe { libc::fstatfs(held.as_raw_fd(), stat.as_mut_ptr()) },
        0
    );
    // SAFETY: initialized by the successful fstatfs above.
    #[allow(clippy::unnecessary_cast)]
    let magic = unsafe { stat.assume_init().f_type } as u64 & 0xffff_ffff;
    assert_eq!(
        magic,
        crate::discovery::identity::TMPFS_SUPER_MAGIC,
        "/dev/shm is the tmpfs control"
    );
    assert_cursor_key_reads_are_admitted(&held, 1 << 20);
}

/// A completed sweep the cursor cache refuses earns no pass of its
/// own: with the independent cursor frozen, the completion pass
/// raises nothing, while a retained completion (room in the cache)
/// still counts as progress.
#[test]
fn cache_refused_completion_raises_no_pass() {
    let unit = {
        let (key, cursor) = decode_cursor_for_test(1, 2, 3, false, 0);
        decode_cursor_bytes(&key, &cursor)
    };
    let at = |pid: u32, inode: u64, word: u64, complete: bool, oversized: bool| {
        let (key, mut cursor) = decode_cursor_for_test(pid, 9, inode, complete, 0);
        cursor.tables = SweepFrontier { snapshot: 0, word };
        if oversized {
            cursor.anchors = Some(
                (0..4096u64)
                    .map(|address| (address, vec![0usize; 4]))
                    .collect(),
            );
            assert!(decode_cursor_bytes(&key, &cursor) > unit * 4);
        }
        (key, cursor)
    };
    for (oversized, cache_bytes, raises) in [(true, unit * 4, false), (false, unit * 64, true)] {
        let mut facts = RetainedFileFacts::default();
        let mut pass = |records: Vec<(DecodeCursorKey, DecodeCursor)>| {
            let mut budget = CaptureWorkBudget::for_inventory(tight_export_limits(cache_bytes))
                .with_retained_file_facts(std::mem::take(&mut facts));
            let stored: Vec<bool> = records
                .into_iter()
                .map(|(key, cursor)| budget.record_decode_cursor(key, cursor))
                .collect();
            facts = budget.take_retained_file_facts();
            (facts.resume_observation().raised, stored)
        };
        let _ = pass(vec![
            at(7, 11, 100, false, false),
            at(8, 21, 10, false, false),
        ]);
        let (raised, stored) = pass(vec![
            at(7, 11, 100, false, false),
            at(8, 21, 10, true, oversized),
        ]);
        assert_eq!(
            stored[1], !oversized,
            "the completion is refused only when oversized"
        );
        assert_eq!(
            raised, raises,
            "completion pass (oversized {oversized}): only a retained completion raises"
        );
    }
}

/// A failed native call proves nothing: procfs `ENOENT` (hidepid, a
/// namespace boundary, a racing exit) on a live process neither
/// retires its generation, keys its view without an image, nor
/// reclaims its unfinished cursor. Only a positive proof does: a
/// different start time, a ready pidfd, or no such pid (the control:
/// a reaped child on the fallback pin is still a proved change).
#[test]
fn procfs_enoent_on_a_live_process_proves_nothing() {
    use crate::process::metered_io::{self, NativeOp, syscall_test};
    let pid = std::process::id();
    let pinned =
        crate::process::start_time_pinned_process_view_for_test(ProcessViewId(95), pid).unwrap();
    syscall_test::fail_nth(NativeOp::Open, 0, libc::ENOENT);
    let verdict = pinned.metered_generation(&mut || true);
    syscall_test::disarm();
    assert_eq!(
        verdict,
        Some(GenerationProof::Unknown),
        "a hidden stat on a live pid is no exit"
    );
    syscall_test::fail_nth(NativeOp::Readlink, 0, libc::ENOENT);
    let link = metered_io::readlink_once("/proc/self/exe", &mut || true);
    syscall_test::disarm();
    assert_eq!(
        link,
        Some(metered_io::LinkRead::Unknown),
        "a hidden executable link is no image-less state"
    );

    // Control: a reaped child is a proved change.
    let mut child = std::process::Command::new("sleep")
        .arg("30")
        .spawn()
        .unwrap();
    let reaped =
        crate::process::start_time_pinned_process_view_for_test(ProcessViewId(96), child.id())
            .unwrap();
    child.kill().unwrap();
    child.wait().unwrap();
    assert_eq!(
        reaped.metered_generation(&mut || true),
        Some(GenerationProof::Changed),
        "a reaped child is a proved change"
    );

    // Cache victim: two live unfinished cursors fill the cache; a
    // hidden liveness read must not reclaim either for a third.
    let start = crate::process::process_start_time(pid).unwrap();
    let cursor = |inode: u64, seq: u64| {
        let (key, mut cursor) = decode_cursor_for_test(pid, start, inode, false, seq);
        cursor.fingerprint = vec![
            MappingFingerprintEntry {
                start: 0,
                end: 0x1000,
                file_offset: 0,
                permissions: *b"rw-p",
            };
            16
        ];
        (key, cursor)
    };
    let one = {
        let (key, cursor) = cursor(3, 0);
        decode_cursor_bytes(&key, &cursor)
    };
    let mut budget = CaptureWorkBudget::for_inventory(tight_export_limits(one * 2 + one / 2))
        .with_retained_file_facts(RetainedFileFacts::default());
    let (first_key, first) = cursor(41, 0);
    let (second_key, second) = cursor(42, 1);
    assert!(budget.record_decode_cursor(first_key.clone(), first));
    assert!(budget.record_decode_cursor(second_key.clone(), second));
    let (third_key, third) = cursor(43, 2);
    syscall_test::fail_nth(NativeOp::Open, 0, libc::ENOENT);
    let _ = budget.record_decode_cursor(third_key, third);
    syscall_test::disarm();
    assert!(
        budget.decode_cursor(&first_key).is_some() && budget.decode_cursor(&second_key).is_some(),
        "a hidden liveness read reclaims no live unfinished cursor"
    );
}

/// The production closing generation proof of a warm view issues
/// only metered native calls, one per debit, at every credit count:
/// a healthy view proves current with the namespace and generation
/// checks, and an interrupted pidfd poll is one attempt that proves
/// nothing (no retry, no current).
#[test]
fn production_closing_proof_issues_one_native_call_per_debit() {
    use crate::process::metered_io::{NativeOp, syscall_test};
    use std::sync::atomic::Ordering;
    let view = ProcessView::open(ProcessViewId(97), std::process::id()).unwrap();
    for credits in 0..=4u64 {
        let (mut budget, admitted) = credited_resume_budget(credits);
        let before = syscall_test::count();
        let proof = ProcScanIo::new().final_generation(&view, &mut budget);
        let calls = syscall_test::count() - before;
        let debits = admitted.load(Ordering::SeqCst);
        assert!(
            calls <= debits,
            "credits {credits}: {calls} native calls for {debits} debits"
        );
        if credits >= 2 {
            assert_eq!(
                proof,
                Ok(()),
                "credits {credits}: a healthy view proves current"
            );
            assert!(
                calls >= 2,
                "credits {credits}: the healthy proof issues its namespace and generation checks through the metered primitives, got {calls}"
            );
        } else {
            assert!(proof.is_err(), "credits {credits}: an unbought proof fails");
        }
    }
    let (mut budget, _) = credited_resume_budget(8);
    let before = syscall_test::count();
    syscall_test::fail_nth(NativeOp::Poll, 0, libc::EINTR);
    let proof = ProcScanIo::new().final_generation(&view, &mut budget);
    syscall_test::disarm();
    let polls = syscall_test::since(before)
        .into_iter()
        .filter(|op| *op == NativeOp::Poll)
        .count();
    assert!(
        proof.is_err(),
        "an interrupted poll is unknown, not current"
    );
    assert_eq!(polls, 1, "an interrupted poll is never retried");
}

/// A missing namespace link is a routing hint, never a proof: the
/// closing check of a live warm view whose namespace stat meets
/// `ENOENT` takes only the cold retained-member proof, which needs
/// the original leader at Z, so it fails closed. It never re-enters
/// the warm leader route (whose namespace lookup and pidfd poll would
/// run outside the metered primitives and prove the view current):
/// the failed stat is its only stat, and the metered cold proof that
/// follows stops at the live leader. The positive: a warm
/// view whose leader then exits proves current through its retained
/// live member.
#[test]
fn closing_namespace_enoent_takes_only_the_cold_proof() {
    use crate::process::cold_view_tests::ColdLeaderSubject;
    use crate::process::metered_io::{NativeOp, syscall_test};
    use std::sync::atomic::Ordering;
    let view = ProcessView::open(ProcessViewId(99), std::process::id()).unwrap();
    for credits in [1u64, 4, 8, 64] {
        let (mut budget, admitted) = credited_resume_budget(credits);
        let before = syscall_test::count();
        syscall_test::fail_nth(NativeOp::Stat, 0, libc::ENOENT);
        let proof = ProcScanIo::new().final_generation(&view, &mut budget);
        syscall_test::disarm();
        let calls = syscall_test::since(before);
        let debits = admitted.load(Ordering::SeqCst);
        assert!(
            proof.is_err(),
            "credits {credits}: a hidden namespace link on a live leader proves nothing, got {proof:?}"
        );
        assert_eq!(
            calls.first(),
            Some(&NativeOp::Stat),
            "credits {credits}: the failed stat comes first ({calls:?})"
        );
        assert_eq!(
            calls.iter().filter(|op| **op == NativeOp::Stat).count(),
            1,
            "credits {credits}: the warm route's namespace stat is never retried ({calls:?})"
        );
        assert!(
            calls.len() as u64 <= debits,
            "credits {credits}: {calls:?} for {debits} debits"
        );
        assert!(
            !view.cold_filesystem_observed(),
            "credits {credits}: a live leader never becomes cold custody"
        );
    }
    // Healthy control on the same view: the warm metered proof.
    let (mut budget, _) = credited_resume_budget(8);
    assert_eq!(
        ProcScanIo::new().final_generation(&view, &mut budget),
        Ok(())
    );

    // Positive: the leader exits after the warm view opened.
    let mut group = ColdLeaderSubject::spawn(1);
    let warm = ProcessView::open(ProcessViewId(100), group.pid()).unwrap();
    assert!(!warm.cold_filesystem_observed());
    group.leave_leader();
    let mut budget = CaptureWorkBudget::default();
    assert_eq!(
        ProcScanIo::new().final_generation(&warm, &mut budget),
        Ok(()),
        "a zombie leader with a live member proves current through cold custody"
    );
    assert!(warm.cold_filesystem_observed());
    group.call_three();
}

/// Read syscalls this thread has issued (per-task I/O accounting:
/// `read`, `pread` and their vector forms).
fn thread_read_syscalls() -> u64 {
    std::fs::read_to_string("/proc/thread-self/io")
        .unwrap()
        .lines()
        .find_map(|line| line.strip_prefix("syscr: "))
        .unwrap()
        .trim()
        .parse()
        .unwrap()
}

/// The cold closing proof makes only metered native calls, one per
/// debit, on a real group whose leader exited: through the warm view's
/// transition and through an already-cold view, at every credit count
/// and with `EINTR` injected at each native call (one attempt, then a
/// failed proof). Reads outside the counting shim are caught by the
/// thread's own read-syscall counter.
#[test]
fn cold_closing_proof_issues_only_metered_calls_per_debit() {
    use crate::process::cold_view_tests::ColdLeaderSubject;
    use crate::process::metered_io::{NativeOp, syscall_test};
    use std::sync::atomic::Ordering;
    let overhead = {
        let first = thread_read_syscalls();
        let second = thread_read_syscalls();
        second - first
    };
    let template = ColdLeaderSubject::spawn(1);
    // A fresh subject and view per measurement: a warm view turns cold
    // on its first transition, so reusing it would measure the cold
    // route under the warm label.
    let fresh = |warm: bool| {
        let mut group = template.sibling(1);
        let view = if warm {
            let view = ProcessView::open(ProcessViewId(101), group.pid()).unwrap();
            assert!(!view.cold_filesystem_observed());
            group.leave_leader();
            view
        } else {
            group.leave_leader();
            ProcessView::open(ProcessViewId(102), group.pid()).unwrap()
        };
        (group, view)
    };
    // One measured closing proof: the outcome, the shim calls, the
    // debits and the read syscalls issued outside the shim.
    let measure = |view: &ProcessView, credits: u64| {
        let (mut budget, admitted) = credited_resume_budget(credits);
        let before = syscall_test::count();
        let reads_before = thread_read_syscalls();
        let proof = ProcScanIo::new().final_generation(view, &mut budget);
        let reads = thread_read_syscalls() - reads_before - overhead;
        let calls = syscall_test::since(before);
        let shim_reads = calls
            .iter()
            .filter(|op| matches!(op, NativeOp::Read | NativeOp::Pread))
            .count() as u64;
        (
            proof,
            calls,
            admitted.load(Ordering::SeqCst),
            reads.saturating_sub(shim_reads),
        )
    };
    for (name, warm) in [("warm transition", true), ("cold", false)] {
        let (mut group, view) = fresh(warm);
        let (proof, healthy, debits, unmetered) = measure(&view, u64::MAX);
        assert_eq!(
            proof,
            Ok(()),
            "{name}: a cold group with a live member proves current"
        );
        assert!(view.cold_filesystem_observed(), "{name}: the view is cold");
        assert_eq!(unmetered, 0, "{name}: {unmetered} reads outside the shim");
        assert!(
            !healthy.is_empty() && healthy.len() as u64 <= debits,
            "{name}: {healthy:?} for {debits} debits"
        );
        group.call_three();
        for credits in 0..debits {
            let (_group, view) = fresh(warm);
            let (proof, calls, admitted, unmetered) = measure(&view, credits);
            assert!(
                proof.is_err(),
                "{name}, credits {credits}: an unbought proof fails"
            );
            assert!(
                calls.len() as u64 <= admitted && unmetered == 0,
                "{name}, credits {credits}: {calls:?} for {admitted} debits, {unmetered} unmetered reads"
            );
        }
        for (position, op) in healthy.iter().enumerate() {
            if *op == NativeOp::Close {
                continue;
            }
            let nth = healthy[..position]
                .iter()
                .filter(|seen| *seen == op)
                .count() as u32;
            let (_group, view) = fresh(warm);
            syscall_test::fail_nth(*op, nth, libc::EINTR);
            let (proof, calls, admitted, unmetered) = measure(&view, u64::MAX);
            syscall_test::disarm();
            assert!(
                proof.is_err(),
                "{name}: EINTR at {op:?} #{nth} proves nothing"
            );
            assert!(
                calls.len() as u64 <= admitted && unmetered == 0,
                "{name}: EINTR at {op:?} #{nth}: {calls:?} for {admitted} debits"
            );
            assert!(
                calls.iter().filter(|seen| *seen == op).count() <= nth as usize + 1,
                "{name}: EINTR at {op:?} #{nth} was retried ({calls:?})"
            );
        }
    }
}

/// The replay's positioned read on the process memory file is one
/// metered `pread` per admitted unit: a refused admission issues no
/// call, a healthy read issues one, and an interrupted read is one
/// unsuccessful attempt (no retry).
#[test]
fn replay_read_is_one_metered_pread_per_debit() {
    use crate::process::metered_io::{NativeOp, syscall_test};
    let file = File::open("/proc/self/exe").unwrap();
    let mut bytes = [0u8; 64];
    let before = syscall_test::count();
    assert!(file.replay_read_at(&mut bytes, 0, &mut || false).is_none());
    assert!(
        syscall_test::since(before).is_empty(),
        "a refused replay read issues no call"
    );
    let mut admitted = 0u64;
    let before = syscall_test::count();
    let read = file.replay_read_at(&mut bytes, 0, &mut || {
        admitted += 1;
        true
    });
    assert!(matches!(read, Some(Ok(64))), "{read:?}");
    assert_eq!(&bytes[..4], b"\x7fELF");
    assert_eq!(syscall_test::since(before), vec![NativeOp::Pread]);
    assert_eq!(admitted, 1);
    let before = syscall_test::count();
    syscall_test::fail_nth(NativeOp::Pread, 0, libc::EINTR);
    let read = file.replay_read_at(&mut bytes, 0, &mut || true);
    syscall_test::disarm();
    assert!(
        matches!(read, Some(Err(_))),
        "an interrupted read is an error"
    );
    assert_eq!(
        syscall_test::since(before),
        vec![NativeOp::Pread],
        "an interrupted read is never retried"
    );
}

/// Every metered entry point, at every credit count and with `EINTR`
/// or `ENOENT` injected at each native call it issues, issues at most
/// one native call per debit and never repeats the failed call (no
/// hidden retry; a failed stat read may buy one pid probe after it,
/// admitted like any call). The calls are counted at the one shim every
/// kernel entry goes through; the prepaid close counts against the
/// open's second unit.
#[test]
fn every_metered_entry_point_issues_one_native_call_per_debit() {
    use crate::process::metered_io::{self, MeteredFile, NativeOp, syscall_test};
    let pid = std::process::id();
    let file = File::open("/proc/self/exe").unwrap();
    let fd = std::os::fd::AsRawFd::as_raw_fd(&file);
    let view = ProcessView::open(ProcessViewId(98), pid).unwrap();
    let start = crate::process::process_start_time(pid).unwrap();
    let mut group = crate::process::cold_view_tests::ColdLeaderSubject::spawn(1);
    group.leave_leader();
    let cold = ProcessView::open(ProcessViewId(103), group.pid()).unwrap();
    type Entry<'a> = (&'a str, Box<dyn Fn(&mut dyn FnMut() -> bool) + 'a>);
    let entries: Vec<Entry<'_>> = vec![
        (
            "open, read, close",
            Box::new(|admit| {
                if let Some(Ok(mut opened)) = MeteredFile::open("/proc/self/stat", admit) {
                    let _ = opened.read(&mut [0u8; 64], admit);
                }
            }),
        ),
        (
            "find_line",
            Box::new(|admit| {
                let _ = metered_io::find_line("/proc/self/mountinfo", admit, |_| None::<()>);
            }),
        ),
        (
            "read_record",
            Box::new(|admit| {
                let _ = metered_io::read_record("/proc/self/stat", 4096, admit);
            }),
        ),
        (
            "readlink_once",
            Box::new(|admit| {
                let _ = metered_io::readlink_once("/proc/self/exe", admit);
            }),
        ),
        (
            "poll_ready_once",
            Box::new(|admit| {
                let _ = view.metered_generation(admit);
            }),
        ),
        (
            "fstat",
            Box::new(|admit| {
                let _ = metered_io::fstat(fd, admit);
            }),
        ),
        (
            "fstatfs",
            Box::new(|admit| {
                let _ = metered_io::fstatfs(fd, admit);
            }),
        ),
        (
            "stat_path",
            Box::new(|admit| {
                let _ = metered_io::stat_path("/proc/self/ns/mnt", admit);
            }),
        ),
        (
            "pid_absent",
            Box::new(|admit| {
                let _ = metered_io::pid_absent(pid, admit);
            }),
        ),
        (
            "metered_pid_generation",
            Box::new(|admit| {
                let _ = crate::process::metered_pid_generation(pid, start, admit);
            }),
        ),
        (
            "metered_closing_proof",
            Box::new(|admit| {
                let _ = view.metered_closing_proof(admit);
            }),
        ),
        (
            "pread_once",
            Box::new(|admit| {
                let _ = metered_io::pread_once(
                    std::os::fd::AsFd::as_fd(&file),
                    &mut [0u8; 64],
                    0,
                    admit,
                );
            }),
        ),
        (
            "replay_read_at",
            Box::new(|admit| {
                let _ = file.replay_read_at(&mut [0u8; 64], 0, admit);
            }),
        ),
        (
            "cold_closing_proof",
            Box::new(|admit| {
                let _ = cold.cold_closing_proof(admit);
            }),
        ),
    ];
    let measure = |run: &dyn Fn(&mut dyn FnMut() -> bool), credits: u64| {
        let mut admitted = 0u64;
        let before = syscall_test::count();
        run(&mut || {
            if admitted == credits {
                return false;
            }
            admitted += 1;
            true
        });
        (syscall_test::since(before), admitted)
    };
    let mut exercised = 0usize;
    for (name, run) in &entries {
        let (healthy, debits) = measure(run.as_ref(), u64::MAX);
        assert!(
            !healthy.is_empty(),
            "{name}: the healthy run issues native calls"
        );
        assert!(
            healthy.len() as u64 <= debits,
            "{name}: {} native calls for {debits} debits ({healthy:?})",
            healthy.len()
        );
        for credits in 0..=debits {
            let (calls, admitted) = measure(run.as_ref(), credits);
            assert!(
                calls.len() as u64 <= admitted,
                "{name}, credits {credits}: {calls:?} for {admitted} debits"
            );
        }
        for (position, op) in healthy.iter().enumerate() {
            if *op == NativeOp::Close {
                continue;
            }
            let nth = healthy[..position]
                .iter()
                .filter(|seen| *seen == op)
                .count() as u32;
            for errno in [libc::EINTR, libc::ENOENT] {
                syscall_test::fail_nth(*op, nth, errno);
                let (calls, admitted) = measure(run.as_ref(), u64::MAX);
                syscall_test::disarm();
                assert!(
                    calls.len() as u64 <= admitted,
                    "{name}: errno {errno} at {op:?} #{nth}: {calls:?} for {admitted} debits (healthy {healthy:?})"
                );
                let attempts = calls.iter().filter(|seen| *seen == op).count();
                assert!(
                    attempts <= nth as usize + 1,
                    "{name}: errno {errno} at {op:?} #{nth} was retried ({calls:?})"
                );
                exercised += 1;
            }
        }
    }
    assert!(
        exercised >= 2 * entries.len(),
        "every entry point met a fault"
    );
    drop(entries);
    group.call_three();
}

/// A task name can hold a newline: the metered start-time reader
/// reads the whole stat record and parses past the name, so a live
/// task renamed `c2\nworker` still proves its start time.
#[test]
fn metered_start_time_reads_past_a_newline_in_the_task_name() {
    let (expected, metered) = std::thread::spawn(|| {
        let name = std::ffi::CString::new("c2\nworker").unwrap();
        // SAFETY: PR_SET_NAME reads a NUL-terminated name of this thread.
        assert_eq!(unsafe { libc::prctl(libc::PR_SET_NAME, name.as_ptr()) }, 0);
        // SAFETY: gettid has no preconditions.
        let tid = unsafe { libc::gettid() } as u32;
        let stat = std::fs::read(format!("/proc/{tid}/stat")).unwrap();
        assert!(
            stat.iter().filter(|byte| **byte == b'\n').count() >= 2,
            "the task name holds a newline"
        );
        let expected = crate::process::process_start_time(tid).unwrap();
        let metered = crate::process::metered_start_time(tid, &mut || true)
            .expect("an unmetered read is never refused")
            .ok();
        (expected, metered)
    })
    .join()
    .unwrap();
    assert_eq!(metered, Some(expected));
}

/// An interrupted open is one attempt: no retry under its two units,
/// no close for a descriptor that never opened, and an error result.
#[test]
fn metered_open_interrupted_is_one_attempt() {
    use crate::process::metered_io::{MeteredFile, NativeOp, syscall_test};
    let before = syscall_test::count();
    let mut admitted = 0u64;
    syscall_test::fail_nth(NativeOp::Open, 0, libc::EINTR);
    let opened = MeteredFile::open("/proc/self/stat", &mut || {
        admitted += 1;
        true
    });
    syscall_test::disarm();
    assert!(
        matches!(opened, Some(Err(_))),
        "an interrupted open is an error"
    );
    drop(opened);
    assert_eq!(syscall_test::since(before), vec![NativeOp::Open]);
    assert_eq!(admitted, 2, "the open bought its close");
}

/// Source text with `//` comment lines dropped and string and char
/// literals blanked, so a scan sees code only.
fn code_only(source: &str) -> String {
    let mut out = String::with_capacity(source.len());
    for line in source.lines() {
        if line.trim_start().starts_with("//") {
            out.push('\n');
            continue;
        }
        let mut chars = line.chars().peekable();
        while let Some(ch) = chars.next() {
            match ch {
                '"' => {
                    out.push('"');
                    while let Some(inner) = chars.next() {
                        if inner == '\\' {
                            chars.next();
                        } else if inner == '"' {
                            break;
                        }
                    }
                    out.push('"');
                }
                '/' if chars.peek() == Some(&'/') => break,
                _ => out.push(ch),
            }
        }
        out.push('\n');
    }
    out
}

/// The body (braces included) of the first `fn name` in `code`.
fn fn_body<'a>(code: &'a str, name: &str) -> &'a str {
    let start = [format!("fn {name}("), format!("fn {name}<")]
        .iter()
        .filter_map(|signature| code.find(signature.as_str()))
        .min()
        .unwrap_or_else(|| panic!("fn {name} is present"));
    let open = start + code[start..].find('{').expect("a body");
    let mut depth = 0usize;
    for (offset, ch) in code[open..].char_indices() {
        match ch {
            '{' => depth += 1,
            '}' => {
                depth -= 1;
                if depth == 0 {
                    return &code[open..=open + offset];
                }
            }
            _ => {}
        }
    }
    panic!("fn {name} body is closed");
}

/// Every raw syscall token the guard below recognises: opens and
/// file reads (whose `File` drop is a close), metadata calls,
/// readlinks (std's `read_link` retries a full buffer), polls and
/// their retry wrappers, generation probes and native calls.
const RAW_SYSCALL_TOKENS: [&str; 17] = [
    "std::fs::",
    "File::open",
    "OpenOptions",
    "read_link",
    ".metadata()",
    "libc::",
    "read_to_string",
    "read_to_end",
    ".read(",
    "process_start_time",
    "still_the_same",
    "run_while_same",
    "pidfd_ready",
    "poll_pidfd_once",
    "exe_target(",
    "unsafe",
    "drop(",
];

/// The admitted native calls the metered primitives issue, each
/// through the one counting shim (`native`), one per unit. The
/// prepaid close (`NativeOp::Close`) is bought by its open.
const METERED_OPERATIONS: [&str; 11] = [
    "native(NativeOp::Open,",
    "native(NativeOp::Read,",
    "native(NativeOp::Pread,",
    "native(NativeOp::Readlink,",
    "native(NativeOp::Poll,",
    "native(NativeOp::Fstat,",
    "native(NativeOp::Fstatfs,",
    "native(NativeOp::Stat,",
    "native(NativeOp::Statx,",
    "native(NativeOp::Getdents,",
    "native(NativeOp::Kill,",
];

/// The kernel entry points the primitives may reach, only inside a
/// `native(..)` call: std's wrappers retry (`File::open` loops on
/// `EINTR`, `read_link` grows its buffer) and so never appear.
const NATIVE_SYSCALLS: [&str; 12] = [
    "libc::open(",
    "libc::read(",
    "libc::pread(",
    "libc::close(",
    "libc::readlink(",
    "libc::poll(",
    "libc::fstat(",
    "libc::fstatfs(",
    "libc::stat(",
    "libc::statx(",
    "libc::syscall(",
    "libc::kill(",
];

/// Std I/O and errno inspection the primitives may not use: the
/// std wrappers retry under one unit, and an errno kind is no proof
/// (only the module's errno table maps an error to an outcome).
const PRIMITIVE_FORBIDDEN: [&str; 7] = [
    "std::fs::",
    "fs::File",
    "io::Read",
    "OpenOptions",
    "read_at",
    "ErrorKind",
    ".kind()",
];

/// Errno inspection an audited caller may not use: a failed call is
/// unknown, never a proof that a process or link is gone.
const PROOF_FORBIDDEN: [&str; 3] = ["ErrorKind", ".kind()", "raw_os_error"];

/// Byte spans of every `native(` call's argument list in `code`.
fn native_spans(code: &str) -> Vec<(usize, usize)> {
    let mut spans = Vec::new();
    for (at, _) in code.match_indices("native(") {
        if code[..at]
            .chars()
            .last()
            .is_some_and(|ch| ch.is_alphanumeric() || ch == '_')
        {
            continue;
        }
        let open = at + "native".len();
        let mut depth = 0usize;
        for (offset, ch) in code[open..].char_indices() {
            match ch {
                '(' => depth += 1,
                ')' => {
                    depth -= 1;
                    if depth == 0 {
                        spans.push((open, open + offset));
                        break;
                    }
                }
                _ => {}
            }
        }
    }
    spans
}

/// Every `fn` body (name, body) in `code`, in source order.
fn all_fn_bodies(code: &str) -> Vec<(String, &str)> {
    let mut bodies = Vec::new();
    for (at, _) in code.match_indices("fn ") {
        if at > 0
            && code[..at]
                .chars()
                .last()
                .is_some_and(|ch| ch.is_alphanumeric() || ch == '_')
        {
            continue;
        }
        let name: String = code[at + 3..]
            .chars()
            .take_while(|ch| ch.is_alphanumeric() || *ch == '_')
            .collect();
        let after = code[at + 3 + name.len()..].chars().next();
        if name.is_empty() || !matches!(after, Some('(' | '<')) {
            continue;
        }
        // A declaration without a body (a trait method) ends at a
        // `;` outside parentheses and brackets; a definition opens
        // its body with the first `{` there.
        let mut depth = 0i32;
        let mut has_body = false;
        for ch in code[at..].chars() {
            match ch {
                '(' | '[' => depth += 1,
                ')' | ']' => depth -= 1,
                '{' if depth == 0 => {
                    has_body = true;
                    break;
                }
                ';' if depth == 0 => break,
                _ => {}
            }
        }
        if !has_body {
            continue;
        }
        bodies.push((name.clone(), fn_body(&code[at..], &name)));
    }
    bodies
}

/// Ordered admission walk that records, rather than panics on, every
/// operation with no unspent admitted unit before it.
fn admission_violations(
    what: &str,
    body: &str,
    admits: &[&str],
    operations: &[&str],
) -> Vec<String> {
    let mut events: Vec<(usize, bool, &str)> = Vec::new();
    for admit in admits {
        events.extend(body.match_indices(admit).map(|(at, _)| (at, true, *admit)));
    }
    for operation in operations {
        events.extend(
            body.match_indices(operation)
                .map(|(at, _)| (at, false, *operation)),
        );
    }
    events.sort_unstable();
    let mut units = 0usize;
    let mut violations = Vec::new();
    for (at, admit, token) in events {
        if admit {
            units += 1;
        } else if units == 0 {
            violations.push(format!(
                "{what}: `{token}` at byte {at} has no admitted unit"
            ));
        } else {
            units -= 1;
        }
    }
    violations
}

/// Production-file text of a walked root: the full text of every
/// chunk whose file survives in `production_chunks` (moved-out
/// `#[cfg(test)]` children dropped), joined exactly like `read`,
/// so `test_only_ranges` keeps cutting inline test regions as on
/// the monolith. Unsplit files read byte-identical to a plain
/// file read.
fn product_files_source(relative: &str) -> Option<String> {
    let path = format!("src/{relative}");
    let full = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join(&path);
    if !full.is_file() {
        return None;
    }
    let kept: std::collections::HashSet<String> =
        crate::test_support::split_sources::production_chunks(&path)
            .iter()
            .map(|chunk| chunk.file.clone())
            .collect();
    let kept_chunks: Vec<_> = crate::test_support::split_sources::read_chunks(&path)
        .into_iter()
        .filter(|chunk| kept.contains(&chunk.file))
        .collect();
    Some(crate::test_support::split_sources::join_chunk_texts(
        &kept_chunks,
    ))
}

/// Production text of a source file through the split-aware reader,
/// code only. Missing files still return [`None`].
fn production_code(relative: &str) -> Option<String> {
    let path = format!("src/{relative}");
    let full = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join(&path);
    if !full.is_file() {
        return None;
    }
    Some(code_only(crate::test_support::split_sources::production(
        &path,
    )))
}

/// Source guard over every syscall reachable from the resume,
/// cursor-key, replay and closing-bracket code. Raw syscalls live
/// only in the metered primitives (`process/metered_io.rs`): each
/// asks `admit()` immediately before its single native call, an open
/// buys its close with it (the drop closes, prepaid), and none loops
/// or retries. Every audited caller holds no raw syscall token at all
/// (closes, polls and their retry wrappers, std readlinks, generation
/// probes, opens and reads included) and reaches I/O only through
/// those primitives. All violations are collected, so one run names
/// every unmetered site.
#[test]
fn resume_io_sites_admit_every_syscall() {
    let mut violations: Vec<String> = Vec::new();
    let mut walked = 0usize;
    let raw_free = |what: &str, body: &str, violations: &mut Vec<String>| {
        for token in RAW_SYSCALL_TOKENS {
            if body.contains(token) {
                violations.push(format!(
                    "{what}: raw syscall token `{token}` outside the metered primitives"
                ));
            }
        }
    };
    let proof_free = |what: &str, body: &str, violations: &mut Vec<String>| {
        for token in PROOF_FORBIDDEN {
            if body.contains(token) {
                violations.push(format!(
                    "{what}: `{token}` reads an errno as proof outside the errno table"
                ));
            }
        }
    };

    // 1. The metered primitives.
    match production_code("process/metered_io.rs") {
        None => violations.push("process/metered_io.rs: the metered primitives are missing".into()),
        Some(primitives) => {
            for token in PRIMITIVE_FORBIDDEN {
                if primitives.contains(token) {
                    violations.push(format!(
                        "metered_io: `{token}` (a retrying std wrapper or an errno read as proof)"
                    ));
                }
            }
            let spans = native_spans(&primitives);
            for syscall in NATIVE_SYSCALLS {
                for (at, _) in primitives.match_indices(syscall) {
                    if !spans.iter().any(|(start, end)| *start < at && at < *end) {
                        violations.push(format!(
                            "metered_io: `{syscall}` at byte {at} bypasses the counting shim"
                        ));
                    }
                }
            }
            for op in METERED_OPERATIONS {
                if !primitives.contains(op) {
                    violations.push(format!("metered_io: no `{op}` primitive"));
                }
            }
            let mut covered = 0usize;
            for (name, body) in all_fn_bodies(&primitives) {
                let operations: usize = METERED_OPERATIONS
                    .iter()
                    .map(|op| body.matches(op).count())
                    .sum();
                covered += operations;
                walked += operations;
                violations.extend(admission_violations(
                    &format!("metered_io::{name}"),
                    body,
                    &["admit()"],
                    &METERED_OPERATIONS,
                ));
                if operations > 0 {
                    for keyword in ["loop", "while ", "for "] {
                        if body.contains(keyword) {
                            violations.push(format!(
                                "metered_io::{name}: `{keyword}` around a native call (a retry)"
                            ));
                        }
                    }
                }
                if (name == "open" || name == "directory") && body.matches("admit()").count() != 2 {
                    violations.push(format!(
                        "metered_io::{name} must buy its open and its close"
                    ));
                }
                if name == "drop"
                    && (operations > 0
                        || body.contains("admit()")
                        || !body.contains("native(NativeOp::Close,"))
                {
                    violations.push("metered_io: the close in drop is prepaid by the open".into());
                }
                if name == "find_line"
                    && !(body.contains("MeteredFile::open(")
                        && body.contains(".read(&mut chunk, admit)"))
                {
                    violations.push("metered_io::find_line reads only through MeteredFile".into());
                }
            }
            let total: usize = METERED_OPERATIONS
                .iter()
                .map(|op| primitives.matches(op).count())
                .sum();
            if total != covered {
                violations.push(format!(
                    "metered_io: {} native calls outside a walked fn",
                    total - covered
                ));
            }
            if covered < METERED_OPERATIONS.len() {
                violations.push(format!("metered_io: only {covered} native calls found"));
            }
        }
    }

    // 2. Callers: no raw token at all.
    let audited: [(&str, &[&str]); 5] = [
        (
            "discovery/scan.rs",
            &[
                "resume_view_exec",
                "cursor_file_key_for",
                "reserve",
                "verdict",
            ],
        ),
        (
            "discovery/identity.rs",
            &[
                "filesystem_without_unique_inodes_metered",
                "file_inodes_are_unique_metered",
                "metered_find_line",
            ],
        ),
        (
            "process.rs",
            &[
                "metered_generation",
                "metered_start_time",
                "metered_pid_generation",
                "metered_closing_proof",
                "cold_closing_proof",
            ],
        ),
        (
            "discovery/scan_pass.rs",
            &["decode_generation_live_cached", "admit_resume_syscall"],
        ),
        (
            "process/view_filesystem.rs",
            &[
                "metered_cold_closing_proof",
                "metered_task",
                "metered_task_ids",
                "metered_leader_at_z",
                "metered_group_current",
            ],
        ),
    ];
    for (file, names) in audited {
        let Some(code) = production_code(file) else {
            violations.push(format!("{file}: unreadable"));
            continue;
        };
        let bodies = all_fn_bodies(&code);
        for name in names {
            let found: Vec<&str> = bodies
                .iter()
                .filter(|(fn_name, _)| fn_name == name)
                .map(|(_, body)| *body)
                .collect();
            if found.is_empty() {
                violations.push(format!("{file}: fn {name} is missing"));
            }
            for body in found {
                raw_free(&format!("{file}::{name}"), body, &mut violations);
                proof_free(&format!("{file}::{name}"), body, &mut violations);
            }
        }
    }
    // The whole resume pass owner performs no raw syscall.
    if let Some(pass) = production_code("discovery/scan_pass.rs") {
        for (name, body) in all_fn_bodies(&pass) {
            raw_free(&format!("scan_pass::{name}"), body, &mut violations);
            if name.contains("live") || name.contains("generation") {
                proof_free(&format!("scan_pass::{name}"), body, &mut violations);
            }
        }
        let admission = fn_body(&pass, "admit_resume_syscall");
        if !(admission.contains("self.stopped_now().is_none()")
            && admission.contains("self.collection_checkpoint(1)"))
        {
            violations.push("admit_resume_syscall: one stop check plus one charged unit".into());
        }
    }

    // 3. Sites in the scan.
    let scan_code = production_code("discovery/scan.rs").expect("scan.rs");
    if scan_code.matches("cursor_file_key_for(").count() != 3 {
        violations.push("cursor_file_key_for: the definition plus two call sites".into());
    }
    for site in [
        "let mut cursor_file_key = cursor_file_key_for(&file, key, budget);",
        "cursor_file_key = cursor_file_key_for(&proof.file, lower_key, budget);",
    ] {
        if !scan_code.contains(site) {
            violations.push(format!("metered call site missing: {site}"));
        }
    }
    if let Some(at) =
        scan_code.find("let cursor_key = match (view.start_time(), cursor_file_key) {")
    {
        let site = &scan_code[at..];
        let site = &site[..site.find("let fingerprint").unwrap_or(site.len())];
        raw_free("cursor-key exec site", site, &mut violations);
        if !(site.contains("resume_view_exec(")
            && site.contains("view.metered_generation(admit)")
            && site.contains("io.exe_link(view, admit)"))
        {
            violations.push("cursor-key exec site: metered generation and bounded readlink".into());
        }
    } else {
        violations.push("cursor-key exec site missing".into());
    }
    if let Some(at) = scan_code.find("let generation = io.final_generation(view, budget);") {
        let bracket = &scan_code[at..];
        let bracket = &bracket[..bracket.find("examined.clear();").unwrap_or(bracket.len())];
        raw_free("closing bracket", bracket, &mut violations);
        let verdicts = bracket
            .matches("closing.verdict(|admit| view.metered_generation(admit))")
            .count();
        if verdicts == 0 || verdicts != bracket.matches("metered_generation(").count() {
            violations.push("closing bracket: probes only through the reserved verdict".into());
        }
    } else {
        violations.push("closing bracket missing".into());
    }
    // The production closing proof: warm views through the metered
    // primitives, the cold retained-member proof kept as it was.
    match scan_code
        .find("impl ScanIo for ProcScanIo")
        .map(|at| &scan_code[at..])
        .and_then(|code| bodies_named(code, "final_generation"))
    {
        Some(body) => {
            if !(body.contains("metered_closing_proof(")
                && body.contains("view.cold_filesystem_observed()"))
            {
                violations.push(
                        "ProcScanIo::final_generation: the warm proof goes through metered_closing_proof"
                            .into(),
                    );
            }
            // One closing path: the metered warm proof, then only the
            // cold retained-member proof, never the generic route
            // that may fall back to the warm leader.
            if body.contains("with_filesystem") || body.matches("cold_closing_proof(").count() != 2
            {
                violations.push(
                    "ProcScanIo::final_generation: a cold arm takes only cold_closing_proof".into(),
                );
            }
            proof_free("ProcScanIo::final_generation", body, &mut violations);
        }
        None => violations.push("ProcScanIo::final_generation missing".into()),
    }
    // Replay outcomes are typed: an unavailable read or a refused
    // re-proof is never read as divergent bytes.
    for (name, required) in [
        ("reread_table_extent", "ReplayRead::Unavailable"),
        ("reprove_cached_table", "ReplayProof::Refused"),
    ] {
        match bodies_named(&scan_code, name) {
            Some(body) if body.contains(required) && !body.contains("Ok(None)") => {}
            Some(_) => violations.push(format!("{name}: typed outcome `{required}`")),
            None => violations.push(format!("{name} missing")),
        }
    }
    match bodies_named(&scan_code, "reread_table_extent") {
        Some(body) => {
            raw_free("reread_table_extent", body, &mut violations);
            let read = body.find("replay_read_at(");
            let stop = body.find("budget.stopped_now()");
            let spend = body.find("budget.spend(1)");
            if !(read.is_some() && read < stop && stop < spend)
                || body.matches("replay_read_at(").count() != 1
                || body.matches("budget.spend(").count() != 1
                || body.contains("read_memory_at(")
            {
                violations.push(
                        "reread_table_extent: one metered replay read admitted by a stop poll and one charge"
                            .into(),
                    );
            }
            walked += 1;
        }
        None => violations.push("reread_table_extent missing".into()),
    }
    // The cold closing proof requires cold custody: the original
    // leader at Z and its live members, never the warm leader route.
    match production_code("process.rs")
        .as_deref()
        .and_then(|code| bodies_named(code, "cold_closing_proof").map(str::to_owned))
    {
        Some(body) => {
            let compact: String = body.split_whitespace().collect();
            if !compact.contains("view_filesystem::metered_cold_closing_proof(&self.pin,")
                || compact.contains("open_for_view")
                || compact.contains("with_filesystem")
                || compact.contains("self.filesystem(")
            {
                violations
                    .push("ProcessView::cold_closing_proof: only the metered cold proof".into());
            }
        }
        None => violations.push("ProcessView::cold_closing_proof missing".into()),
    }
    // The production replay read is the one metered pread.
    match scan_code
        .find("impl ScanMemory for File")
        .map(|at| &scan_code[at..])
        .and_then(|code| bodies_named(code, "replay_read_at"))
    {
        Some(body)
            if body.matches("pread_once(").count() == 1
                && !body.contains("read_at(")
                && !body.contains("read_memory_at")
                && !body.contains("FileExt") => {}
        Some(_) => {
            violations.push("ScanMemory for File::replay_read_at: exactly one metered pread".into())
        }
        None => violations.push("ScanMemory for File::replay_read_at missing".into()),
    }

    // 4. The capped member selection charges each stat read.
    let cgroup_code = production_code("inspect_system/inventory_cgroup.rs").expect("cgroup");
    violations.extend(admission_violations(
        "capped_member_selection",
        fn_body(&cgroup_code, "capped_member_selection"),
        &["charge()"],
        &["read_stat("],
    ));
    walked += 1;

    if walked < 8 {
        violations.push(format!("the guard selected only {walked} operations"));
    }
    assert!(
        violations.is_empty(),
        "{} unmetered site(s):\n{}",
        violations.len(),
        violations.join("\n")
    );
}

/// Capture-diagnostics transport guard: the decode/retry trace lines
/// must reach stderr only through the bounded no-wait sink
/// (`try_stderr_line`), never a direct blocking `eprintln!`. A full
/// pipe or stalled terminal must shed these lines, never park the
/// capture thread. Target-controlled path text stays Debug-quoted at
/// the terminal boundary (no log-line injection).
#[test]
fn decode_trace_lines_use_the_bounded_stderr_sink() {
    let mut violations: Vec<String> = Vec::new();
    let mut walked = 0usize;
    let mut hits = [0usize; 3];
    for relative in ["discovery/scan.rs", "discovery/engine.rs"] {
        // Production code only (this guard's own literals live in the
        // tests mod), through the split-aware reader.
        let production = crate::test_support::split_sources::production(&format!("src/{relative}"));
        let lines: Vec<&str> = production.lines().collect();
        for (slot, marker) in [
            "p11scope: decode-scan",
            "p11scope: decode-staged",
            "p11scope: owe-incomplete",
        ]
        .into_iter()
        .enumerate()
        {
            for (index, line) in lines.iter().enumerate() {
                if !line.contains(marker) {
                    continue;
                }
                hits[slot] += 1;
                walked += 1;
                // The marker's own line first (single-line writes),
                // then upward (multi-line formats).
                let writer =
                    lines[..=index].iter().rev().take(8).find(|prior| {
                        prior.contains("eprintln!") || prior.contains("try_stderr_line")
                    });
                match writer {
                    Some(prior) if prior.contains("try_stderr_line") => {}
                    _ => violations.push(format!(
                        "{relative}: `{marker}` is not written through the bounded sink"
                    )),
                }
                if marker.contains("decode-staged") && !line.contains("{:?}") {
                    violations.push(format!(
                        "{relative}: `{marker}` must Debug-quote its module path"
                    ));
                }
            }
        }
    }
    for (slot, marker) in [
        "p11scope: decode-scan",
        "p11scope: decode-staged",
        "p11scope: owe-incomplete",
    ]
    .into_iter()
    .enumerate()
    {
        if hits[slot] == 0 {
            violations.push(format!("`{marker}` trace is missing"));
        }
    }
    if walked < 5 {
        violations.push(format!("the guard selected only {walked} trace lines"));
    }
    assert!(
        violations.is_empty(),
        "{} unbounded trace site(s):\n{}",
        violations.len(),
        violations.join("\n")
    );
}

/// fd-2 capture for the decode-line gate twins (mirrors the
/// learned-pin capture in engine_tests). Held under the
/// crate-wide verbosity guard, which serializes every fd capture
/// in the test process.
struct DecodeGateStderrCapture {
    saved: std::os::fd::OwnedFd,
}

impl DecodeGateStderrCapture {
    fn start(path: &std::path::Path) -> (Self, std::fs::File) {
        use std::os::unix::io::{AsRawFd as _, FromRawFd as _};
        let file = std::fs::File::create(path).expect("stderr capture file");
        // SAFETY: dup of the stderr fd; checked return.
        let saved_raw = unsafe { libc::dup(2) };
        assert!(saved_raw >= 0, "dup stderr");
        // SAFETY: owned dup from the checked call above.
        let saved = unsafe { std::os::fd::OwnedFd::from_raw_fd(saved_raw) };
        // SAFETY: flush C streams before swapping the fd.
        unsafe {
            libc::fflush(std::ptr::null_mut());
        }
        // SAFETY: stderr (fd 2) redirected to the capture file; checked.
        let redirected = unsafe { libc::dup2(file.as_raw_fd(), 2) };
        assert_eq!(redirected, 2, "redirect stderr");
        (Self { saved }, file)
    }
}

impl Drop for DecodeGateStderrCapture {
    fn drop(&mut self) {
        use std::os::unix::io::AsRawFd as _;
        // SAFETY: restore stderr from the saved dup; best effort.
        unsafe {
            libc::fflush(std::ptr::null_mut());
            libc::dup2(self.saved.as_raw_fd(), 2);
        }
    }
}

/// Restores `P11SCOPE_CAPTURE_DIAGNOSTICS` on drop. Held under the
/// crate-wide verbosity guard, which serializes every writer and
/// reader of this gate's inputs for the test process.
struct DecodeGateDiagnosticsEnv {
    previous: Option<std::ffi::OsString>,
}

impl DecodeGateDiagnosticsEnv {
    fn set(value: &str) -> Self {
        let previous = std::env::var_os("P11SCOPE_CAPTURE_DIAGNOSTICS");
        // SAFETY: confinement per the struct doc; restored on drop.
        unsafe {
            std::env::set_var("P11SCOPE_CAPTURE_DIAGNOSTICS", value);
        }
        Self { previous }
    }

    fn cleared() -> Self {
        let previous = std::env::var_os("P11SCOPE_CAPTURE_DIAGNOSTICS");
        // SAFETY: confinement per the struct doc; restored on drop.
        unsafe {
            std::env::remove_var("P11SCOPE_CAPTURE_DIAGNOSTICS");
        }
        Self { previous }
    }
}

impl Drop for DecodeGateDiagnosticsEnv {
    fn drop(&mut self) {
        // SAFETY: confinement per the struct doc.
        unsafe {
            match &self.previous {
                Some(value) => std::env::set_var("P11SCOPE_CAPTURE_DIAGNOSTICS", value),
                None => std::env::remove_var("P11SCOPE_CAPTURE_DIAGNOSTICS"),
            }
        }
    }
}

/// A pid no test scans: the decode-scan gate twin drives a scan
/// request for it, so the captured line is this test's own even
/// when other scan tests run concurrently.
const DECODE_GATE_MAGIC_PID: u32 = 424_242;

/// Drives one scan request for [`DECODE_GATE_MAGIC_PID`] at
/// `verbosity` (plus the diagnostics env var when `with_env`),
/// capturing stderr. The pid never matches the view, so the scan
/// refuses after printing its decode-scan line (the line prints
/// before the pid check); returns the captured text. Asserts the
/// refusal, so an absence assertion on the returned text is
/// non-vacuous.
fn drive_decode_scan_line(
    verbosity: crate::cli::TextVerbosity,
    stderr_path: &std::path::Path,
    with_env: bool,
) -> String {
    assert_ne!(
        DECODE_GATE_MAGIC_PID,
        std::process::id(),
        "the magic pid must not be this test process"
    );
    let _guard = crate::cli::VerbosityTestGuard::set(verbosity);
    let _env = if with_env {
        DecodeGateDiagnosticsEnv::set("1")
    } else {
        // Silent phases must not depend on the ambient shell.
        DecodeGateDiagnosticsEnv::cleared()
    };
    let mut fixture = BracketFixture::new(8, false);
    let _mounts = pin_compact_mountinfo(&[&fixture.path]);
    let view = ProcessView::open(ProcessViewId(71), std::process::id()).unwrap();
    let hooks = HookRegistry::builtin();
    let mut budget = CaptureWorkBudget::new(ScanLimits {
        per_object_bytes: u64::MAX,
        total_bytes: u64::MAX,
    });
    let (capture, _file) = DecodeGateStderrCapture::start(stderr_path);
    let outcome = scan_process_view_with_io(
        &ScanRequest {
            pid: DECODE_GATE_MAGIC_PID,
            hints: &[],
            hooks: &hooks,
        },
        &view,
        &mut budget,
        &mut fixture,
    );
    drop(capture);
    assert!(
        outcome.is_err(),
        "the mismatched pid refuses at {verbosity:?}"
    );
    std::fs::read_to_string(stderr_path).expect("read captured stderr")
}

/// The per-scan decode line prints only under the diagnostics env
/// var: plain `-v` stays silent while the scan still runs.
#[test]
fn decode_scan_line_prints_only_under_the_diagnostics_env() {
    let dir = tempfile::tempdir().expect("stderr dir");
    let silent = dir.path().join("v.stderr");
    let stderr = drive_decode_scan_line(crate::cli::TextVerbosity::Verbose, &silent, false);
    assert!(
        !stderr.contains(&format!("decode-scan pid={DECODE_GATE_MAGIC_PID}")),
        "plain -v prints no decode-scan line: {stderr:?}"
    );
    let loud = dir.path().join("env.stderr");
    let stderr = drive_decode_scan_line(crate::cli::TextVerbosity::Concise, &loud, true);
    assert!(
        stderr.contains(&format!("decode-scan pid={DECODE_GATE_MAGIC_PID}")),
        "the diagnostics env var prints the decode-scan line: {stderr:?}"
    );
}

/// Drives one roomy scan (its module completes: the plain
/// decode-staged site) and one work-starved scan (it stops
/// mid-tables: the stopped decode-staged site) at `verbosity`
/// (plus the diagnostics env var when `with_env`), capturing
/// stderr. The tight ceiling is a quarter of the roomy run's
/// measured work, which lands inside the tables sweep (a ceiling
/// profile pins this: lower stops pre-module, higher reaches the
/// plain site). A work-starved bracket clears the tight run's
/// modules, so only its stop proves it ran. Returns the captured
/// text with the fixture path, the roomy module count and whether
/// the tight scan stopped, so absence assertions are non-vacuous.
fn drive_decode_staged_lines(
    verbosity: crate::cli::TextVerbosity,
    stderr_path: &std::path::Path,
    with_env: bool,
) -> (String, String, usize, bool) {
    let _guard = crate::cli::VerbosityTestGuard::set(verbosity);
    let _env = if with_env {
        DecodeGateDiagnosticsEnv::set("1")
    } else {
        // Silent phases must not depend on the ambient shell.
        DecodeGateDiagnosticsEnv::cleared()
    };
    let mut fixture = BracketFixture::new(8, false);
    let _mounts = pin_compact_mountinfo(&[&fixture.path]);
    let (capture, _file) = DecodeGateStderrCapture::start(stderr_path);
    let mut roomy_budget = CaptureWorkBudget::new(ScanLimits {
        per_object_bytes: u64::MAX,
        total_bytes: u64::MAX,
    });
    let roomy = fixture.run(&mut roomy_budget).unwrap();
    let healthy = roomy_budget.work_units_count();
    let mut tight_budget = CaptureWorkBudget::with_work_ceiling(healthy / 4);
    let _tight = fixture.run(&mut tight_budget).unwrap();
    let tight_stopped = tight_budget.stopped_reason().is_some();
    drop(capture);
    let stderr = std::fs::read_to_string(stderr_path).expect("read captured stderr");
    let path = fixture.path.display().to_string();
    (stderr, path, roomy.modules().len(), tight_stopped)
}

/// Both per-module decode-staged lines print only under the
/// diagnostics env var: plain `-v` stays silent while both scans
/// still run (one completes its module, one stops mid-tables).
#[test]
fn decode_staged_lines_print_only_under_the_diagnostics_env() {
    let dir = tempfile::tempdir().expect("stderr dir");
    let silent = dir.path().join("v.stderr");
    let (stderr, path, roomy_modules, tight_stopped) =
        drive_decode_staged_lines(crate::cli::TextVerbosity::Verbose, &silent, false);
    assert_eq!(roomy_modules, 1, "the roomy scan staged its module");
    assert!(tight_stopped, "the starved scan stopped");
    assert!(
        !stderr.contains(&path),
        "plain -v prints no decode-staged line: {stderr:?}"
    );
    let loud = dir.path().join("env.stderr");
    let (stderr, path, roomy_modules, tight_stopped) =
        drive_decode_staged_lines(crate::cli::TextVerbosity::Concise, &loud, true);
    assert_eq!(
        (roomy_modules, tight_stopped),
        (1, true),
        "both scans reached their sites"
    );
    let staged: Vec<&str> = stderr
        .lines()
        .filter(|line| line.contains("decode-staged") && line.contains(&path))
        .collect();
    assert_eq!(
        staged.len(),
        2,
        "the diagnostics env var prints both decode-staged lines: {stderr:?}"
    );
    assert!(
        staged.iter().any(|line| line.contains("stopped=true")),
        "one line is the stopped site: {staged:?}"
    );
    assert!(
        staged.iter().any(|line| !line.contains("stopped=")),
        "one line is the plain site: {staged:?}"
    );
}

/// Byte ranges of test-only regions: `#[test]` / `#[cfg(test)]`
/// items (including whole tests modules), brace-matched so
/// interspersed helpers are skipped like the tests mods
/// themselves. Only line-start attributes count (rustfmt puts
/// real attributes on their own lines), so markers quoted in
/// strings, comments, or other guards' patterns never match.
/// The exact-count pins below trip loudly on any skip drift in
/// either direction, so naive matching here fails closed.
fn test_only_ranges(source: &str) -> Vec<(usize, usize)> {
    let mut ranges = Vec::new();
    let mut offset = 0usize;
    for raw in source.split_inclusive('\n') {
        let line_start = offset;
        offset += raw.len();
        let trimmed = raw.trim_start();
        if !trimmed.starts_with("#[test]") && !trimmed.starts_with("#[cfg(test)]") {
            continue;
        }
        if in_test_ranges(&ranges, line_start) {
            continue;
        }
        let after = &source[line_start..];
        let semi = after.find(';').unwrap_or(usize::MAX);
        let open = after.find('{').unwrap_or(usize::MAX);
        if open >= semi {
            ranges.push((line_start, line_start + semi + 1));
            continue;
        }
        let mut depth = 0usize;
        let mut end = source.len();
        for (at, ch) in after[open..].char_indices() {
            match ch {
                '{' => depth += 1,
                '}' => {
                    depth -= 1;
                    if depth == 0 {
                        end = line_start + open + at + 1;
                        break;
                    }
                }
                _ => {}
            }
        }
        ranges.push((line_start, end));
    }
    ranges
}

fn in_test_ranges(ranges: &[(usize, usize)], pos: usize) -> bool {
    ranges.iter().any(|&(start, end)| pos >= start && pos < end)
}

/// Copy of `source` with the contents of every string, char
/// literal, and comment replaced by spaces (newlines and length
/// preserved, so line splits and byte offsets still apply).
/// Structural scans (region matching, literal bodies, shape
/// matching) run on this text so quoted code-like text can never
/// skew a match; content checks that need real text read the
/// original lines at the same offsets.
fn blank_strings_and_comments(source: &str) -> String {
    fn blank_to(out: &mut [u8], from: usize, to: usize) {
        for byte in &mut out[from..to] {
            if *byte != b'\n' {
                *byte = b' ';
            }
        }
    }
    let bytes = source.as_bytes();
    let mut out = bytes.to_vec();
    let mut i = 0usize;
    while i < bytes.len() {
        let rest = &bytes[i..];
        // Line comment to end of line.
        if rest.starts_with(b"//") {
            let mut end = i;
            while end < bytes.len() && bytes[end] != b'\n' {
                end += 1;
            }
            blank_to(&mut out, i, end);
            i = end;
            continue;
        }
        // Block comment, nesting like rustc.
        if rest.starts_with(b"/*") {
            let start = i;
            let mut depth = 0usize;
            while i < bytes.len() {
                if bytes[i..].starts_with(b"/*") {
                    depth += 1;
                    i += 2;
                } else if bytes[i..].starts_with(b"*/") {
                    depth -= 1;
                    i += 2;
                    if depth == 0 {
                        break;
                    }
                } else {
                    i += 1;
                }
            }
            blank_to(&mut out, start, i);
            continue;
        }
        // Raw string r#"..."# (any hash count).
        if rest[0] == b'r' {
            let mut hashes = 0usize;
            while rest.get(1 + hashes) == Some(&b'#') {
                hashes += 1;
            }
            if rest.get(1 + hashes) == Some(&b'"') {
                let start = i;
                let mut close = Vec::with_capacity(1 + hashes);
                close.push(b'"');
                close.extend(std::iter::repeat_n(b'#', hashes));
                i += 1 + hashes + 1;
                while i < bytes.len() && !bytes[i..].starts_with(&close) {
                    i += 1;
                }
                i = (i + close.len()).min(bytes.len());
                blank_to(&mut out, start, i);
                continue;
            }
        }
        // Ordinary string with escapes.
        if rest[0] == b'"' {
            let start = i;
            i += 1;
            while i < bytes.len() {
                if bytes[i] == b'\\' {
                    i += 2;
                    continue;
                }
                if bytes[i] == b'"' {
                    i += 1;
                    break;
                }
                i += 1;
            }
            blank_to(&mut out, start, i);
            continue;
        }
        // Char literal ('x', escapes); a bare lifetime has no
        // closing quote nearby and is left alone (it carries no
        // braces or dots that matter here).
        if rest[0] == b'\''
            && let Some(end) = [3usize, 4, 5, 6]
                .into_iter()
                .map(|len| i + len)
                .find(|&end| {
                    end <= bytes.len()
                        && bytes[end - 1] == b'\''
                        && !bytes[i + 1..end - 1].contains(&b'\'')
                        && !bytes[i + 1..end - 1].contains(&b'\n')
                })
        {
            blank_to(&mut out, i, end);
            i = end;
            continue;
        }
        i += 1;
    }
    String::from_utf8(out).expect("blanking preserves UTF-8 boundaries")
}

/// Body of the braced item whose `{` sits at byte `open` (the
/// braces included). Runs to end-of-file when unbalanced; the
/// count pins below trip loudly if that ever hides a site.
fn brace_matched_body(source: &str, open: usize) -> &str {
    let mut depth = 0usize;
    for (at, ch) in source[open..].char_indices() {
        match ch {
            '{' => depth += 1,
            '}' => {
                depth -= 1;
                if depth == 0 {
                    return &source[open..open + at + 1];
                }
            }
            _ => {}
        }
    }
    &source[open..]
}

/// Decode-attempt provenance guard: `table_decode_attempted` fails
/// closed by construction. Every constructor defaults it to `false`
/// (pinned per file — any other site writing the bit fails);
/// exactly one production site originates `true` (the memory-backed
/// sweep entry, marked `ATTEMPT-PRODUCER`); truth moves forward only
/// through the enumerated propagations (replay restore, copy
/// inherit, merge OR, metadata-restoration carry); scanned modules
/// move into reconciled rows whole (no reconstruction, pinned
/// shapes). Any other production write is a fail-open: a gap for a
/// module that was never decoded. Test staging is free but lives in
/// test regions.
#[test]
fn table_decode_attempted_has_a_single_producer() {
    let mut violations: Vec<String> = Vec::new();
    let mut producers = 0usize;
    let mut restores = 0usize;
    let mut merges = 0usize;
    let mut copies = 0usize;
    let mut carries = 0usize;
    let mut false_counts: std::collections::BTreeMap<&str, usize> =
        std::collections::BTreeMap::new();
    let mut move_shapes: Vec<String> = Vec::new();
    let mut walked = 0usize;
    for relative in [
        "discovery/scan.rs",
        "discovery/engine.rs",
        "discovery/identity.rs",
        "attach.rs",
        "inspect.rs",
        "inspect_system.rs",
        "plan.rs",
        "render.rs",
        "metrics.rs",
        "metrics/counter_projection.rs",
        "metrics/counter_reader.rs",
        "discovery/inventory_attach_set.rs",
    ] {
        // Split-aware reads only for split files: production() leaves a
        // dangling #[cfg(test)] tail on pub(crate) mod tests files (engine,
        // plan, render, inventory_attach_set), which overflows the range
        // walker below, so those roots read full file text with inline
        // test regions cut by test_only_ranges. Moved-out #[cfg(test)]
        // children are dropped per root (product_files_source):
        // counting their fixtures would turn the 0-site invariant
        // into a fixture count. Unsplit files keep their
        // byte-identical read. identity.rs is also split: read it
        // through the split-aware helper (code-only; identity.rs
        // holds no markers here).
        let source = if relative == "discovery/scan.rs" {
            crate::test_support::split_sources::production("src/discovery/scan.rs").to_string()
        } else if relative == "discovery/identity.rs" {
            production_code(relative).unwrap_or_else(|| panic!("{relative} must be readable"))
        } else {
            product_files_source(relative).unwrap_or_else(|| panic!("{relative} must be readable"))
        };
        if relative == "render.rs" {
            // Routing proof: MID_FLIGHT_REASON lives only in the
            // split children, so a root-only read fails here.
            assert!(
                source.contains("MID_FLIGHT_REASON"),
                "render.rs read must cover its split children"
            );
        }
        // Structural scans (regions, literal bodies) run on the
        // brace-blanked text; content checks read original lines.
        let masked = blank_strings_and_comments(&source);
        let ranges = test_only_ranges(&masked);
        // Production lines with byte offsets (test regions cut out).
        // Line splitting follows the original text; offsets match
        // the masked text byte for byte.
        let mut prod: Vec<(usize, &str)> = Vec::new();
        let mut offset = 0usize;
        for (number, raw) in source.split_inclusive('\n').enumerate() {
            if !in_test_ranges(&ranges, offset) {
                prod.push((number + 1, raw.trim_end()));
            }
            offset += raw.len();
        }
        // Field writes.
        for (index, (number, line)) in prod.iter().enumerate() {
            if !line.contains("table_decode_attempted") {
                continue;
            }
            walked += 1;
            let here = format!("{relative}:{number}");
            if line.contains("pub table_decode_attempted: bool,") {
                continue;
            }
            if line.contains("table_decode_attempted: false,") {
                *false_counts.entry(relative).or_insert(0) += 1;
                continue;
            }
            if line.contains("table_decode_attempted: true") {
                violations.push(format!(
                    "{here}: constructors must not originate the bit (default false)"
                ));
                continue;
            }
            if line.contains("|= incoming.table_decode_attempted") {
                merges += 1;
                continue;
            }
            if line.contains("table_decode_attempted: source.table_decode_attempted,") {
                copies += 1;
                continue;
            }
            if line.contains("= current.scanned.table_decode_attempted") {
                carries += 1;
                continue;
            }
            if line.contains("table_decode_attempted = true") {
                let marked = prod[..index]
                    .iter()
                    .rev()
                    .take(10)
                    .any(|(_, prior)| prior.contains("ATTEMPT-PRODUCER"));
                let restored = prod[..index]
                    .iter()
                    .rev()
                    .take(10)
                    .any(|(_, prior)| prior.contains("ATTEMPT-RESTORE"));
                match (marked, restored) {
                        (true, false) => producers += 1,
                        (false, true) => restores += 1,
                        _ => violations.push(format!(
                            "{here}: `= true` needs exactly one ATTEMPT-PRODUCER or ATTEMPT-RESTORE marker above it"
                        )),
                    }
                continue;
            }
            if line.contains(':') || line.contains('=') || line.contains("|=") {
                violations.push(format!("{here}: unlisted production write to the bit"));
            }
            // else: a read (the backstop predicate) — free.
        }
        // Reconstructed literals and pass-through moves, matched on
        // blanked text so nesting (and only real nesting) sets the
        // body bounds. Scanned-field shapes carry no braces, so the
        // masked text reads them identically.
        let mut pos = 0usize;
        for raw in source.split_inclusive('\n') {
            let line_start = pos;
            pos += raw.len();
            if in_test_ranges(&ranges, line_start) {
                continue;
            }
            let line = raw.trim_end();
            // Declarations and signatures are not constructions.
            let head = line.trim_start();
            if head.starts_with("pub struct ")
                || head.starts_with("struct ")
                || head.starts_with("impl ")
                || line.contains("->")
            {
                continue;
            }
            if let Some(open) = line.find("ScannedModule {") {
                let body = brace_matched_body(&masked, line_start + open + "ScannedModule ".len());
                for body_line in body.lines() {
                    if body_line.trim_start().starts_with("..") {
                        violations.push(format!(
                                "{relative}: struct-update reconstruction of a scanned module is forbidden (move whole values)"
                            ));
                        break;
                    }
                }
            }
            if let Some(open) = line.find("ReconciledModule {") {
                let body =
                    brace_matched_body(&masked, line_start + open + "ReconciledModule ".len());
                for body_line in body.lines() {
                    let field = body_line.trim();
                    if field == "scanned,"
                        || field.starts_with("scanned:")
                        || field.starts_with("scanned =")
                    {
                        move_shapes.push(field.to_string());
                    }
                }
            }
        }
    }
    for (name, count) in [
        ("ATTEMPT-PRODUCER", producers),
        ("ATTEMPT-RESTORE", restores),
        ("merge OR", merges),
        ("copy inherit", copies),
        ("restoration carry", carries),
    ] {
        if count != 1 {
            violations.push(format!("expected exactly one {name} site, found {count}"));
        }
    }
    for (file, expected) in [
        ("discovery/scan.rs", 1),
        ("discovery/engine.rs", 4),
        ("discovery/identity.rs", 0),
        ("attach.rs", 0),
        ("inspect.rs", 0),
        ("inspect_system.rs", 0),
        ("plan.rs", 0),
        ("render.rs", 0),
        ("metrics.rs", 0),
        ("metrics/counter_projection.rs", 0),
        ("metrics/counter_reader.rs", 0),
        ("discovery/inventory_attach_set.rs", 0),
    ] {
        let found = false_counts.get(file).copied().unwrap_or(0);
        if found != expected {
            violations.push(format!(
                    "{file}: expected {expected} default-false production site(s), found {found} (extend the guard and the site table after review)"
                ));
        }
    }
    move_shapes.sort();
    let mut expected_moves = vec![
        "scanned,".to_string(),
        "scanned: self.module.take().ok_or(GraphRefusal::Identity)?,".to_string(),
    ];
    expected_moves.sort();
    if move_shapes != expected_moves {
        violations.push(format!(
                "reconciled pass-through moves must be exactly the two pinned whole-value shapes, found {move_shapes:?}"
            ));
    }
    if walked < 10 {
        violations.push(format!("the guard selected only {walked} field lines"));
    }
    assert!(
        violations.is_empty(),
        "{} provenance violation(s):\n{}",
        violations.len(),
        violations.join("\n")
    );
}

fn bodies_named<'a>(code: &'a str, name: &str) -> Option<&'a str> {
    all_fn_bodies(code)
        .into_iter()
        .find(|(fn_name, _)| fn_name == name)
        .map(|(_, body)| body)
}

#[test]
fn record_decode_cursor_reclaims_dead_then_oldest_completed_never_live_unfinished() {
    let live_pid = std::process::id();
    let live_start = crate::process::process_start_time(live_pid).unwrap();
    // No such pid: every cursor keyed here reads dead.
    let dead_pid = u32::MAX - 1;
    let cursor = |pid: u32, start: u64, inode: u64, complete: bool, seq: u64| {
        let (key, mut cursor) = decode_cursor_for_test(pid, start, inode, complete, seq);
        // One fingerprint entry per cursor so bytes differ by size.
        cursor.fingerprint = vec![
            MappingFingerprintEntry {
                start: 0,
                end: 0x1000,
                file_offset: 0,
                permissions: *b"rw-p",
            };
            16
        ];
        (key, cursor)
    };
    let one = {
        let (key, cursor) = cursor(1, 2, 3, true, 0);
        decode_cursor_bytes(&key, &cursor)
    };
    // Two cursors fit, three do not.
    let limits = || tight_export_limits(one * 2 + one / 2);
    let mut budget = CaptureWorkBudget::for_inventory(limits())
        .with_retained_file_facts(RetainedFileFacts::default());
    // Oldest completed, then a dead unfinished generation.
    let (old_key, old) = cursor(11, 12, 21, true, 0);
    assert!(budget.record_decode_cursor(old_key.clone(), old));
    let (dead_key, dead) = cursor(dead_pid, 13, 22, false, 1);
    assert!(budget.record_decode_cursor(dead_key.clone(), dead));
    // A live unfinished cursor evicts the dead generation first
    // (not the oldest completed: dead work can never resume).
    let (live_key, live) = cursor(live_pid, live_start, 23, false, 2);
    assert!(budget.record_decode_cursor(live_key.clone(), live));
    assert!(
        budget.decode_cursor(&dead_key).is_none(),
        "the dead generation reclaims first"
    );
    assert!(
        budget.decode_cursor(&old_key).is_some(),
        "the oldest completed survives while dead entries exist"
    );
    assert!(budget.decode_cursor(&live_key).is_some());
    // One more completed cursor evicts the oldest completed now that
    // no dead entries remain; the live unfinished cursor stays.
    let (new_key, new) = cursor(31, 32, 24, true, 3);
    assert!(budget.record_decode_cursor(new_key.clone(), new));
    assert!(
        budget.decode_cursor(&old_key).is_none(),
        "the oldest completed reclaims next"
    );
    assert!(
        budget.decode_cursor(&live_key).is_some(),
        "a live unfinished cursor is never evicted"
    );
    // A single cursor bigger than the ceiling refuses without
    // destroying anything carried.
    let (big_key, mut big) = cursor(41, 42, 25, false, 4);
    big.fingerprint = vec![
        MappingFingerprintEntry {
            start: 0,
            end: 0x1000,
            file_offset: 0,
            permissions: *b"rw-p",
        };
        1 << 20
    ];
    assert!(!budget.record_decode_cursor(big_key, big));
    assert!(
        budget.decode_cursor(&live_key).is_some() && budget.decode_cursor(&new_key).is_some(),
        "a refused insertion keeps the carried cursors"
    );
    assert_eq!(
        budget.take_retained_file_facts().cursor_counts(),
        CursorCounts {
            cursors: 2,
            unfinished: 1,
        },
        "the live unfinished plus the new completed cursor carry to the next pass"
    );
}

/// Group order: unfinished objects oldest-first (stable), everything
/// else in B-tree order; without unfinished cursors the order is
/// byte-identical to the input.
#[test]
fn decode_resume_orders_unfinished_objects_oldest_first() {
    let maps = parse_maps(
            b"1000-2000 r-xp 00000000 08:01 7 /lib/a.so\n3000-4000 r--p 00000000 08:01 7 /lib/a.so\n5000-6000 r-xp 00000000 08:01 8 /lib/b.so\n7000-8000 r--p 00000000 08:01 8 /lib/b.so\n9000-a000 r-xp 00000000 08:01 9 /lib/c.so\nb000-c000 r--p 00000000 08:01 9 /lib/c.so\n",
        )
        .unwrap();
    let groups = candidate_groups(&maps);
    assert_eq!(groups.len(), 3);
    let order = |ordered: Vec<(ObjectKey, Vec<&MapEntry>)>| {
        ordered.iter().map(|(key, _)| key.inode).collect::<Vec<_>>()
    };
    // Negative control: no cursors, B-tree order preserved exactly.
    let bare = CaptureWorkBudget::default();
    assert_eq!(
        order(bare.order_groups_for_resume(7, Some(9), groups.clone())),
        vec![7, 8, 9]
    );
    // Unfinished B (seq 5) and A (seq 2): oldest first, C stays last.
    let mut budget =
        CaptureWorkBudget::default().with_retained_file_facts(RetainedFileFacts::default());
    for (inode, seq) in [(8u64, 5u64), (7u64, 2u64)] {
        let (key, cursor) = decode_cursor_for_test(7, 9, inode, false, seq);
        assert!(budget.record_decode_cursor(key, cursor));
    }
    assert_eq!(
        order(budget.order_groups_for_resume(7, Some(9), groups)),
        vec![7, 8, 9],
        "unfinished oldest-first (A seq 2 before B seq 5), C last"
    );
}

/// Member order: pids holding unfinished cursors scan first,
/// oldest-first; without unfinished cursors the order is untouched.
#[test]
fn order_pids_for_resume_scans_unfinished_members_first() {
    let mut bare = vec![5u32, 3, 9];
    CaptureWorkBudget::default().order_pids_for_resume(&mut bare);
    assert_eq!(bare, vec![5, 3, 9], "no cursors: order untouched");
    let mut budget =
        CaptureWorkBudget::default().with_retained_file_facts(RetainedFileFacts::default());
    for (pid, seq) in [(9u32, 1u64), (5u32, 0u64)] {
        let (key, cursor) = decode_cursor_for_test(pid, 7, u64::from(pid) + 100, false, seq);
        assert!(budget.record_decode_cursor(key, cursor));
    }
    let mut pids = vec![5u32, 3, 9];
    budget.order_pids_for_resume(&mut pids);
    assert_eq!(
        pids,
        vec![5, 9, 3],
        "unfinished oldest-first, the rest stable"
    );
}

/// The view gap reports done/total/cached-tables while unfinished
/// and vanishes once everything completes (or for other views).
#[test]
fn view_in_progress_gap_reports_done_total_tables() {
    let mut budget =
        CaptureWorkBudget::default().with_retained_file_facts(RetainedFileFacts::default());
    // Two completed (one cached table each) plus one unfinished.
    for (inode, complete, tables) in [
        (11u64, true, 1usize),
        (12u64, true, 1usize),
        (13u64, false, 0usize),
    ] {
        let (key, mut cursor) = decode_cursor_for_test(7, 9, inode, complete, inode);
        cursor.cached_tables = vec![
            crate::discovery::scan::ScannedTable {
                version: (2, 40),
                walk: "full",
                entries: Vec::new(),
                null_entries: Vec::new(),
                unpinned: Vec::new(),
                address: 0x1000,
                file_offset: Some(0x200),
                live_return: false,
                manifest_supported: false,
                extension_impossible: false,
            };
            tables
        ];
        assert!(budget.record_decode_cursor(key, cursor));
    }
    assert_eq!(
        budget.view_scan_progress(7, Some(9)),
        Some((2, 3, 2)),
        "the progress tuple feeds gap filtering directly"
    );
    let gap = budget
        .view_in_progress_gap(7, Some(9))
        .expect("unfinished view names its gap");
    assert_eq!(gap.0, SCAN_IN_PROGRESS_SUBJECT);
    assert_eq!(
        gap.1,
        "scan in progress: 2 of 3 objects finished (2 tables decoded so far); \
             the next pass resumes where this one stopped"
    );
    assert_eq!(
        budget.view_in_progress_gap(8, Some(9)),
        None,
        "other views get no gap"
    );
}

/// Cursor admission without pressure performs zero process-liveness
/// probes: 64 unfinished cursors with ample headroom insert and update
/// with no `/proc` census ahead of the fit check.
#[test]
fn cursor_admission_without_pressure_probes_no_processes() {
    let mut budget =
        CaptureWorkBudget::default().with_retained_file_facts(RetainedFileFacts::default());
    for index in 0..64u32 {
        let pid = u32::MAX - index;
        let (key, cursor) =
            decode_cursor_for_test(pid, u64::from(index) + 1000, u64::from(index), false, 0);
        assert!(budget.record_decode_cursor(key, cursor));
    }
    assert_eq!(
        budget.decode_liveness_probes(),
        0,
        "in-budget inserts probe no processes"
    );
    // Updates (same keys, advanced frontiers) stay probe-free too.
    for index in 0..64u32 {
        let pid = u32::MAX - index;
        let (key, mut cursor) =
            decode_cursor_for_test(pid, u64::from(index) + 1000, u64::from(index), false, 0);
        cursor.tables.word = 10;
        assert!(budget.record_decode_cursor(key, cursor));
    }
    assert_eq!(
        budget.decode_liveness_probes(),
        0,
        "in-budget updates probe no processes"
    );
}

/// Reclamation under pressure probes each distinct generation once:
/// cursors sharing one generation cost one probe, and victim selection
/// reuses the cached result instead of repeating process I/O.
#[test]
fn cursor_reclamation_probes_each_generation_once() {
    let cursor = |pid: u32, start: u64, inode: u64, complete: bool, seq: u64| {
        let (key, mut cursor) = decode_cursor_for_test(pid, start, inode, complete, seq);
        cursor.fingerprint = vec![
            MappingFingerprintEntry {
                start: 0,
                end: 0x1000,
                file_offset: 0,
                permissions: *b"rw-p",
            };
            16
        ];
        (key, cursor)
    };
    let one = {
        let (key, cursor) = cursor(1, 2, 3, true, 0);
        decode_cursor_bytes(&key, &cursor)
    };
    let limits = || tight_export_limits(one * 2 + one / 2);
    let mut budget = CaptureWorkBudget::for_inventory(limits())
        .with_retained_file_facts(RetainedFileFacts::default());
    // Two cursors sharing one dead generation plus room for one more.
    let (first_key, first) = cursor(u32::MAX - 1, 1001, 21, false, 0);
    assert!(budget.record_decode_cursor(first_key.clone(), first));
    let (second_key, second) = cursor(u32::MAX - 1, 1001, 22, false, 1);
    assert!(budget.record_decode_cursor(second_key.clone(), second));
    assert_eq!(budget.decode_liveness_probes(), 0);
    // A third cursor forces pressure: its own generation is never a
    // victim, so the one distinct candidate generation probes once
    // and victim selection reuses it.
    let (third_key, third) = cursor(u32::MAX - 2, 1002, 23, false, 2);
    assert!(budget.record_decode_cursor(third_key.clone(), third));
    assert_eq!(
        budget.decode_liveness_probes(),
        1,
        "one probe per distinct generation, reused across victim selection"
    );
    assert!(
        budget.decode_cursor(&first_key).is_none(),
        "the oldest dead generation reclaims first"
    );
    assert!(budget.decode_cursor(&third_key).is_some());
    // A fourth cursor reuses the cached generation and probes only
    // the new one.
    let (fourth_key, fourth) = cursor(u32::MAX - 3, 1003, 24, false, 3);
    assert!(budget.record_decode_cursor(fourth_key, fourth));
    assert_eq!(
        budget.decode_liveness_probes(),
        2,
        "each distinct generation probes once per pass"
    );
    assert!(
        budget.decode_cursor(&second_key).is_none(),
        "the oldest dead generation reclaims first"
    );
}

/// Reclamation under pressure respects a set stop: the insertion is
/// refused without an unbounded probe run (fit-first inserts, which
/// need no probes, still record their resume points while stopped).
#[test]
fn cursor_reclamation_stops_when_the_pass_stops() {
    let cursor = |pid: u32, start: u64, inode: u64, complete: bool, seq: u64| {
        let (key, mut cursor) = decode_cursor_for_test(pid, start, inode, complete, seq);
        cursor.fingerprint = vec![
            MappingFingerprintEntry {
                start: 0,
                end: 0x1000,
                file_offset: 0,
                permissions: *b"rw-p",
            };
            16
        ];
        (key, cursor)
    };
    let one = {
        let (key, cursor) = cursor(1, 2, 3, true, 0);
        decode_cursor_bytes(&key, &cursor)
    };
    let mut budget = CaptureWorkBudget::for_inventory(tight_export_limits(one * 2 + one / 2))
        .with_retained_file_facts(RetainedFileFacts::default());
    let (first_key, first) = cursor(u32::MAX - 1, 1001, 21, false, 0);
    assert!(budget.record_decode_cursor(first_key.clone(), first));
    let (second_key, second) = cursor(u32::MAX - 2, 1002, 22, false, 1);
    assert!(budget.record_decode_cursor(second_key.clone(), second));
    // Stop the pass through its window work ceiling (a windowless
    // charge refuses without setting the sticky stop).
    let window = budget.begin_window(WindowId::new(1), u64::MAX).unwrap();
    let _scan = budget.checkpoint(window.clone()).unwrap();
    assert!(!budget.charge((1 << 20) + 1), "the pass is stopped");
    assert!(budget.stopped_reason().is_some());
    let probes_before = budget.decode_liveness_probes();
    let (third_key, third) = cursor(u32::MAX - 3, 1003, 23, false, 2);
    assert!(
        !budget.record_decode_cursor(third_key.clone(), third),
        "pressure admission refuses while the pass is stopped"
    );
    assert_eq!(
        budget.decode_liveness_probes(),
        probes_before,
        "no probe run starts past a set stop"
    );
    assert!(
        budget.decode_cursor(&first_key).is_some() && budget.decode_cursor(&second_key).is_some(),
        "a refused insertion keeps the carried cursors"
    );
}

/// A capped rarity selection that excludes the oldest unfinished
/// member reserves it a slot: under a 1-slot cap the newer rare
/// member must yield to the unfinished one (whose progress the next
/// pass resumes), instead of starving it behind selection order.
#[test]
fn capped_selection_reserves_slots_for_unfinished_members() {
    let old: Vec<MapEntry> =
        parse_maps(b"1000-2000 r-xp 00000000 08:01 7 /lib/common.so\n").unwrap();
    let new: Vec<MapEntry> = parse_maps(
            b"1000-2000 r-xp 00000000 08:01 7 /lib/common.so\n3000-4000 r-xp 00000000 08:01 8 /lib/rare.so\n",
        )
        .unwrap();
    let sweep = vec![(1001u32, old), (1002u32, new)];
    let mut budget =
        CaptureWorkBudget::default().with_retained_file_facts(RetainedFileFacts::default());
    let (key, cursor) = decode_cursor_for_test(1001, 70, 71, false, 0);
    assert!(budget.record_decode_cursor(key, cursor));
    let mut selected = crate::discovery::engine::select_deep_scan_candidates(&sweep, 1);
    assert_eq!(
        selected,
        vec![1002],
        "rarity alone picks the newer rare member (setup pin)"
    );
    let eligible = BTreeSet::from([1001u32, 1002u32]);
    budget.reserve_unfinished_selection(&mut selected, &eligible, 1);
    assert_eq!(
        selected,
        vec![1001],
        "the oldest unfinished member is reserved its slot under the cap"
    );
}

/// Capped reservation prefers the oldest eligible unfinished member:
/// it displaces the rarity-lowest tail, or a younger unfinished
/// member when the missing one is older — never the reverse — and
/// skips ineligible pids and members already selected.
/// The capped selection keeps its kernel-thread exclusion and the
/// reservation's eligibility together: with one credit, the proved
/// kernel thread (pid 1) is excluded and counted, nothing more is
/// read after the first denial, and the unread member holding an
/// unfinished cursor (pid 4) stays eligible and is reserved.
#[test]
fn capped_selection_excludes_proved_kernel_threads_and_reserves_unread_unfinished() {
    let sweep: crate::discovery::engine::SweepSnapshots =
        (1..=4u32).map(|pid| (pid, Vec::new())).collect();
    let mut budget =
        CaptureWorkBudget::default().with_retained_file_facts(RetainedFileFacts::default());
    let (key, cursor) = decode_cursor_for_test(4, 70, 40, false, 0);
    assert!(budget.record_decode_cursor(key, cursor));
    let kthread = "1 (kthreadd) S 0 0 0 0 -1 2129984 0 0 0 0 0 0 0 0 20 0 1 0 5 0 0".to_string();
    let mut reads = Vec::new();
    let mut credits = 1usize;
    let selected = crate::inspect_system::inventory_cgroup::capped_member_selection(
        &sweep,
        &BTreeSet::new(),
        2,
        &mut budget,
        &mut |pid| {
            reads.push(pid);
            Ok(kthread.clone())
        },
        &mut || {
            if credits == 0 {
                return false;
            }
            credits -= 1;
            true
        },
    );
    assert_eq!(reads, [1], "one charged read, none after the denial");
    assert_eq!(
        budget.kernel_thread_absences(),
        1,
        "the proved kernel thread is counted"
    );
    assert!(
        !selected.contains(&1),
        "the proved kernel thread is excluded: {selected:?}"
    );
    assert!(
        selected.contains(&4),
        "the unread unfinished member is reserved: {selected:?}"
    );
    assert_eq!(selected.len(), 2, "the cap holds: {selected:?}");
}

#[test]
fn capped_selection_reservation_prefers_oldest_eligible_unfinished() {
    let mut budget =
        CaptureWorkBudget::default().with_retained_file_facts(RetainedFileFacts::default());
    for (pid, seq) in [(1001u32, 0u64), (1002u32, 5u64)] {
        let (key, cursor) = decode_cursor_for_test(pid, 70, u64::from(pid), false, seq);
        assert!(budget.record_decode_cursor(key, cursor));
    }
    // The missing oldest displaces the rarity-lowest tail member.
    let mut selected = vec![2001u32, 2002u32];
    let eligible = BTreeSet::from([1001u32, 2001u32, 2002u32]);
    budget.reserve_unfinished_selection(&mut selected, &eligible, 2);
    assert_eq!(
        selected,
        vec![2001, 1001],
        "the oldest unfinished member displaces the tail"
    );
    // A cap full of younger unfinished work yields to an older
    // missing member (strict oldest-first across passes).
    let mut selected = vec![1002u32];
    let eligible = BTreeSet::from([1001u32, 1002u32]);
    budget.reserve_unfinished_selection(&mut selected, &eligible, 1);
    assert_eq!(
        selected,
        vec![1001],
        "a missing older member displaces a younger unfinished one"
    );
    // A missing newer member waits behind selected older work.
    let mut selected = vec![1001u32];
    let eligible = BTreeSet::from([1001u32, 1002u32]);
    budget.reserve_unfinished_selection(&mut selected, &eligible, 1);
    assert_eq!(
        selected,
        vec![1001],
        "a missing newer member never displaces older unfinished work"
    );
    // An ineligible missing member never enters, even with a free slot.
    let mut selected = vec![1001u32];
    let eligible = BTreeSet::from([1001u32]);
    budget.reserve_unfinished_selection(&mut selected, &eligible, 2);
    assert_eq!(
        selected,
        vec![1001],
        "an ineligible missing member never enters the selection"
    );
    // A missing member fills a free slot oldest-first.
    let mut selected = vec![2001u32];
    let eligible = BTreeSet::from([1001u32, 2001u32]);
    budget.reserve_unfinished_selection(&mut selected, &eligible, 2);
    assert_eq!(
        selected,
        vec![2001, 1001],
        "a missing member fills a free slot oldest-first"
    );
}

/// Pins this thread's view mount-table reads to the rows of the host
/// table that the fixture's own files live on (their fdinfo mount ids)
/// plus the root mount. The split cells size their per-object leg to
/// the fixture's mappings, and the leg also bounds the mount table
/// (controller ruling 18:58, A): a host table larger than the leg
/// would otherwise move every pass boundary by one. Hold the returned
/// pair for the fixture's lifetime.
fn pin_compact_mountinfo(
    paths: &[&Path],
) -> (
    tempfile::NamedTempFile,
    crate::process::PinnedMountinfoGuard,
) {
    let mut ids = BTreeSet::new();
    for path in paths {
        let file = File::open(path).unwrap();
        let fdinfo = std::fs::read_to_string(format!(
            "/proc/self/fdinfo/{}",
            std::os::fd::AsRawFd::as_raw_fd(&file)
        ))
        .unwrap();
        let id = fdinfo
            .lines()
            .find_map(|line| line.strip_prefix("mnt_id:"))
            .map(|id| id.trim().to_string())
            .expect("fdinfo names the mount id");
        ids.insert(id);
    }
    let host = std::fs::read_to_string("/proc/self/mountinfo").unwrap();
    let rows: String = host
        .lines()
        .filter(|line| {
            let mut fields = line.split(' ');
            let id = fields.next().unwrap_or_default();
            let mount_point = fields.nth(3).unwrap_or_default();
            ids.contains(id) || mount_point == "/"
        })
        .map(|line| format!("{line}\n"))
        .collect();
    assert!(
        rows.lines().count() >= ids.len(),
        "every fixture mount has its row"
    );
    let mut table = tempfile::NamedTempFile::new().unwrap();
    std::io::Write::write_all(&mut table, rows.as_bytes()).unwrap();
    let guard = crate::process::pin_mountinfo_for_test(table.path());
    (table, guard)
}

/// Drive one scan pass with an armed budget: `limits` plus the carried
/// bundle (empty for pass one). Returns the outcome and the bundle the
/// pass takes back, so twins can thread real resume state across passes.
fn armed_scan_pass(
    fixture: &mut BracketFixture,
    limits: ScanLimits,
    carried: RetainedFileFacts,
) -> (Result<ScanOutcome, String>, RetainedFileFacts) {
    let mut budget = CaptureWorkBudget::new(limits).with_retained_file_facts(carried);
    let outcome = fixture.run(&mut budget);
    let carried = budget.take_retained_file_facts();
    (outcome, carried)
}

/// Whether the fixture's memory log shows a re-read at or after
/// `offset` (a resumed pass re-acquiring bytes, never a replay).
fn log_reread_at_or_after(fixture: &BracketFixture, offset: u64) -> bool {
    fixture.log.borrow().iter().any(|event| {
        event
            .strip_prefix("memory ")
            .and_then(|rest| rest.split_once(' '))
            .and_then(|(at, _)| u64::from_str_radix(at, 16).ok())
            .is_some_and(|at| at >= offset)
    })
}

/// Whether the fixture's memory log shows a read starting exactly at
/// `offset`. A resumed pass re-reads from its frontier (or skips fully
/// swept mappings), so the exact mapping start appears only when the
/// pass scanned fresh.
fn log_has_memory_read_at(fixture: &BracketFixture, offset: u64) -> bool {
    fixture.log.borrow().iter().any(|event| {
        event
            .strip_prefix("memory ")
            .and_then(|rest| rest.split_once(' '))
            .and_then(|(at, _)| u64::from_str_radix(at, 16).ok())
            .is_some_and(|at| at == offset)
    })
}

/// A truncated mapping snapshot is a resume point, never a completed
/// decode: the per-object leg covers the first data mapping fully but
/// stops 0x80 bytes into the second, before its interface triple. Pass
/// one must stay unfinished; pass two (fresh per-object budget) must
/// re-read the second mapping and find the triple.
#[test]
fn truncated_mapping_snapshot_resumes_and_never_completes() {
    let mut fixture = BracketFixture::new(8, true);
    let _mounts = pin_compact_mountinfo(&[&fixture.path]);
    let limits = ScanLimits {
        per_object_bytes: 0x2000 + 0x80,
        total_bytes: u64::MAX,
    };
    let (first, carried) = armed_scan_pass(&mut fixture, limits, RetainedFileFacts::default());
    let first = first.unwrap();
    assert_eq!(first.modules().len(), 1);
    assert_eq!(
        first.modules()[0].tables.len(),
        1,
        "the first mapping decoded fully"
    );
    assert!(
        first.modules()[0].interfaces.is_empty(),
        "the triple past the truncation is not yet examined"
    );
    assert!(
        !first.modules()[0].tables_scan_finished,
        "a truncated snapshot grants no finished-scan evidence"
    );
    assert_eq!(
        carried.cursor_counts(),
        CursorCounts {
            cursors: 1,
            unfinished: 1,
        },
        "the truncated object carries an unfinished cursor, never a completed decode"
    );
    fixture.log.borrow_mut().clear();
    let (second, carried) = armed_scan_pass(&mut fixture, limits, carried);
    let second = second.unwrap();
    assert!(
        log_reread_at_or_after(&fixture, 0x7000),
        "pass two must re-read the truncated mapping, not replay it: {:?}",
        fixture.log.borrow()
    );
    assert_eq!(
        second.modules()[0].interfaces.len(),
        1,
        "pass two finds the triple past the truncation: {:?}",
        second.modules()[0].interfaces
    );
    assert_eq!(
        carried.cursor_counts().unfinished,
        0,
        "fully acquired passes converge"
    );
}

/// A held first decode proves no absence and never completes: pass one
/// scans a member-stop-held view whose data still holds pre-relocation
/// words (zero tables, no verified-absence row, an unfinished cursor);
/// pass two, after release and relocation, re-reads the data range and
/// decodes the table. A completed-empty cursor would replay the absence
/// instead of re-reading, losing every in-table call permanently.
#[test]
fn held_first_decode_withholds_and_rescans_after_release() {
    let mut fixture = BracketFixture::new(8, false);
    let _mounts = pin_compact_mountinfo(&[&fixture.path]);
    let limits = ScanLimits {
        per_object_bytes: u64::MAX,
        total_bytes: u64::MAX,
    };
    let mut budget =
        CaptureWorkBudget::new(limits).with_retained_file_facts(RetainedFileFacts::default());
    budget.set_scan_view_held(true);
    let first = fixture.run(&mut budget).unwrap();
    let carried = budget.take_retained_file_facts();
    assert_eq!(first.modules().len(), 1);
    assert!(
        first.modules()[0].tables.is_empty(),
        "pre-relocation words decode no tables"
    );
    assert!(
        first.modules()[0].interfaces.is_empty(),
        "pre-relocation words link no interfaces"
    );
    assert!(
        !first.modules()[0].tables_scan_finished,
        "a held empty decode never finishes"
    );
    assert!(
        first
            .skipped()
            .iter()
            .all(|skip| !skip.reason.contains(NO_TABLE_FOUND_MARKER)),
        "no verified-absence row from a frozen snapshot: {:?}",
        first.skipped()
    );
    assert_eq!(
        carried.cursor_counts(),
        CursorCounts {
            cursors: 1,
            unfinished: 1,
        },
        "the held object carries an unfinished cursor, never a completed decode"
    );
    // Release lands and the loader relocates: the table appears in memory.
    BracketFixture::populate_provider_memory(&fixture.mem, 0, 8);
    fixture.log.borrow_mut().clear();
    let (second, carried) = armed_scan_pass(&mut fixture, limits, carried);
    let second = second.unwrap();
    assert!(
        log_reread_at_or_after(&fixture, 0x4000),
        "pass two must re-read the data range, not replay the absence: {:?}",
        fixture.log.borrow()
    );
    assert!(
        log_has_memory_read_at(&fixture, 0x4000),
        "pass two restarts at the mapping start, never mid-range: {:?}",
        fixture.log.borrow()
    );
    assert_eq!(
        second.modules()[0].tables.len(),
        1,
        "pass two decodes the relocated table"
    );
    assert_eq!(
        second.modules()[0].interfaces.len(),
        1,
        "pass two re-sweeps the interface range too: {:?}",
        fixture.log.borrow()
    );
    assert!(
        second.modules()[0].tables_scan_finished,
        "the relocated decode finishes"
    );
    assert_eq!(
        carried.cursor_counts().unfinished,
        0,
        "the confirmed decode converges"
    );
}

/// A held empty decode that stays empty files its row after
/// release: pass one (held, roomy) withholds over frozen words;
/// pass two, released, re-proves from word zero, finds nothing,
/// and completes the confirmed absence with its row.
#[test]
fn held_empty_decode_files_its_row_after_release() {
    let mut fixture = BracketFixture::new(8, false);
    let _mounts = pin_compact_mountinfo(&[&fixture.path]);
    let limits = ScanLimits {
        per_object_bytes: u64::MAX,
        total_bytes: u64::MAX,
    };
    let mut budget =
        CaptureWorkBudget::new(limits).with_retained_file_facts(RetainedFileFacts::default());
    budget.set_scan_view_held(true);
    let first = fixture.run(&mut budget).unwrap();
    let carried = budget.take_retained_file_facts();
    assert_eq!(first.modules().len(), 1);
    assert!(
        first.modules()[0].tables.is_empty(),
        "frozen words decode no tables"
    );
    assert!(
        !first.modules()[0].tables_scan_finished,
        "a held empty decode never finishes"
    );
    assert!(
        first
            .skipped()
            .iter()
            .all(|skip| !skip.reason.contains(NO_TABLE_FOUND_MARKER)),
        "no verified-absence row from a frozen snapshot: {:?}",
        first.skipped()
    );
    fixture.log.borrow_mut().clear();
    let (second, carried) = armed_scan_pass(&mut fixture, limits, carried);
    let second = second.unwrap();
    assert!(
        log_has_memory_read_at(&fixture, 0x4000),
        "pass two re-proves its unproven prefix from word zero: {:?}",
        fixture.log.borrow()
    );
    assert!(
        second.modules()[0].tables.is_empty(),
        "the layout stays empty"
    );
    assert!(
        second.modules()[0].tables_scan_finished,
        "the re-proven pass completes the confirmed absence"
    );
    assert!(
        second
            .skipped()
            .iter()
            .any(|skip| skip.reason.contains(NO_TABLE_FOUND_MARKER)),
        "the confirmed absence files its row: {:?}",
        second.skipped()
    );
    assert_eq!(
        carried.cursor_counts().unfinished,
        0,
        "the confirmed decode converges"
    );
}

/// An unheld empty decode still withholds once: the first sighting of a
/// layout stages an unconfirmed partial cursor without filing the
/// verified-absence row; only a second pass over the same layout
/// completes the absence and files its row.
#[test]
fn first_empty_sighting_withholds_until_a_second_pass_confirms() {
    let mut fixture = BracketFixture::new(8, false);
    let _mounts = pin_compact_mountinfo(&[&fixture.path]);
    let limits = ScanLimits {
        per_object_bytes: u64::MAX,
        total_bytes: u64::MAX,
    };
    let (first, carried) = armed_scan_pass(&mut fixture, limits, RetainedFileFacts::default());
    let first = first.unwrap();
    assert_eq!(first.modules().len(), 1);
    assert!(
        first.modules()[0].tables.is_empty(),
        "zero bytes decode no tables"
    );
    assert!(
        !first.modules()[0].tables_scan_finished,
        "a first-sighting empty decode never finishes"
    );
    assert!(
        first
            .skipped()
            .iter()
            .all(|skip| !skip.reason.contains(NO_TABLE_FOUND_MARKER)),
        "no verified-absence row before confirmation: {:?}",
        first.skipped()
    );
    assert_eq!(
        carried.cursor_counts(),
        CursorCounts {
            cursors: 1,
            unfinished: 1,
        },
        "the first sighting carries an unfinished cursor"
    );
    fixture.log.borrow_mut().clear();
    let (second, carried) = armed_scan_pass(&mut fixture, limits, carried);
    let second = second.unwrap();
    assert!(
        second.modules()[0].tables.is_empty(),
        "the layout stays empty"
    );
    assert!(
        log_reread_at_or_after(&fixture, 0x4000),
        "confirmation re-reads, never replays: {:?}",
        fixture.log.borrow()
    );
    assert!(
        second.modules()[0].tables_scan_finished,
        "the second sighting completes the proven absence"
    );
    assert!(
        second
            .skipped()
            .iter()
            .any(|skip| skip.reason.contains(NO_TABLE_FOUND_MARKER)),
        "the confirmed absence files its row: {:?}",
        second.skipped()
    );
    assert_eq!(
        carried.cursor_counts().unfinished,
        0,
        "the confirmed decode converges"
    );
}

/// Without resume (single-shot engine and inspect scans) a held empty
/// decode files no verified-absence row — but still finishes:
/// finished-ness is the sole-gate input, and the engine's prompt
/// rescan (not a decode cursor) revisits the decode.
#[test]
fn unarmed_held_empty_decode_files_no_row_but_finishes() {
    let mut fixture = BracketFixture::new(8, false);
    let _mounts = pin_compact_mountinfo(&[&fixture.path]);
    let mut budget = CaptureWorkBudget::default();
    budget.set_scan_view_held(true);
    let outcome = fixture.run(&mut budget).unwrap();
    assert_eq!(outcome.modules().len(), 1);
    assert!(
        outcome.modules()[0].tables.is_empty(),
        "pre-relocation words decode no tables"
    );
    assert!(
        outcome
            .skipped()
            .iter()
            .all(|skip| !skip.reason.contains(NO_TABLE_FOUND_MARKER)),
        "no verified-absence row from a frozen snapshot: {:?}",
        outcome.skipped()
    );
    assert!(
        outcome.modules()[0].tables_scan_finished,
        "unarmed finished-ness is the sole input, not cursor permanence"
    );
}

/// Without resume, a clean unheld empty decode files its row on
/// the single pass: first evidence stands (the engine's owe and
/// retract heals it if a later scan disagrees).
#[test]
fn unarmed_unheld_empty_decode_files_its_row() {
    let mut fixture = BracketFixture::new(8, false);
    let _mounts = pin_compact_mountinfo(&[&fixture.path]);
    let outcome = fixture.run(&mut CaptureWorkBudget::default()).unwrap();
    assert_eq!(outcome.modules().len(), 1);
    assert!(
        outcome.modules()[0].tables.is_empty(),
        "zero bytes decode no tables"
    );
    assert!(
        outcome.modules()[0].tables_scan_finished,
        "the clean single pass finishes"
    );
    assert!(
        outcome
            .skipped()
            .iter()
            .any(|skip| skip.reason.contains(NO_TABLE_FOUND_MARKER)),
        "the single-pass empty decode files its row: {:?}",
        outcome.skipped()
    );
}

/// A held pass over already-recorded partial progress still withholds:
/// pass one sweeps partway unheld (genuine partial frontiers, no tables
/// yet); pass two, held, resumes from those frontiers (the fully swept
/// first mapping is not re-read), decodes nothing new, and stages an
/// unfinished cursor with no row. Without the held clause the resumed
/// pass would complete its empty decode.
#[test]
fn held_resumed_pass_withholds_and_keeps_its_frontiers() {
    let mut fixture = BracketFixture::new(8, false);
    let _mounts = pin_compact_mountinfo(&[&fixture.path]);
    let tight = ScanLimits {
        per_object_bytes: 0x2000 + 0x80,
        total_bytes: u64::MAX,
    };
    let (first, carried) = armed_scan_pass(&mut fixture, tight, RetainedFileFacts::default());
    let first = first.unwrap();
    assert_eq!(first.modules().len(), 1);
    assert!(
        first.modules()[0].tables.is_empty(),
        "zero bytes decode no tables"
    );
    assert!(
        !first.modules()[0].tables_scan_finished,
        "the tight first pass stays partial"
    );
    let roomy = ScanLimits {
        per_object_bytes: u64::MAX,
        total_bytes: u64::MAX,
    };
    let mut budget = CaptureWorkBudget::new(roomy).with_retained_file_facts(carried);
    budget.set_scan_view_held(true);
    fixture.log.borrow_mut().clear();
    let second = fixture.run(&mut budget).unwrap();
    let carried = budget.take_retained_file_facts();
    assert!(
        !log_has_memory_read_at(&fixture, 0x4000),
        "pass two resumes its frontiers instead of scanning fresh: {:?}",
        fixture.log.borrow()
    );
    assert!(
        second.modules()[0].tables.is_empty(),
        "frozen words decode no tables"
    );
    assert!(
        !second.modules()[0].tables_scan_finished,
        "a held resumed pass never finishes"
    );
    assert!(
        second
            .skipped()
            .iter()
            .all(|skip| !skip.reason.contains(NO_TABLE_FOUND_MARKER)),
        "no verified-absence row from a frozen snapshot: {:?}",
        second.skipped()
    );
    assert_eq!(
        carried.cursor_counts().unfinished,
        1,
        "the held pass stages an unfinished cursor"
    );
}

/// Control: an unheld first sighting that decodes tables completes at
/// once — only empty decodes wait for confirmation.
#[test]
fn unheld_nonempty_first_sighting_completes_at_once() {
    let mut fixture = BracketFixture::new(8, true);
    let _mounts = pin_compact_mountinfo(&[&fixture.path]);
    let limits = ScanLimits {
        per_object_bytes: u64::MAX,
        total_bytes: u64::MAX,
    };
    let (first, carried) = armed_scan_pass(&mut fixture, limits, RetainedFileFacts::default());
    let first = first.unwrap();
    assert_eq!(first.modules().len(), 1);
    assert_eq!(first.modules()[0].tables.len(), 1);
    assert_eq!(first.modules()[0].interfaces.len(), 1);
    assert!(
        first.modules()[0].tables_scan_finished,
        "a decoded first sighting finishes"
    );
    assert!(
        first
            .skipped()
            .iter()
            .all(|skip| !skip.reason.contains(NO_TABLE_FOUND_MARKER)),
        "decoded tables owe no absence row: {:?}",
        first.skipped()
    );
    assert_eq!(
        carried.cursor_counts().unfinished,
        0,
        "a decoded first sighting completes its cursor"
    );
}

/// The held mark is consumed by exactly one scan: a second scan on the
/// same budget without a fresh mark files the row normally, proving no
/// mark leaks into later scans.
#[test]
fn held_mark_consumed_once_never_leaks_into_later_scans() {
    let mut fixture = BracketFixture::new(8, false);
    let _mounts = pin_compact_mountinfo(&[&fixture.path]);
    let mut budget = CaptureWorkBudget::default();
    budget.set_scan_view_held(true);
    let first = fixture.run(&mut budget).unwrap();
    assert!(
        first
            .skipped()
            .iter()
            .all(|skip| !skip.reason.contains(NO_TABLE_FOUND_MARKER)),
        "the held scan files no row: {:?}",
        first.skipped()
    );
    let second = fixture.run(&mut budget).unwrap();
    assert!(
        second
            .skipped()
            .iter()
            .any(|skip| skip.reason.contains(NO_TABLE_FOUND_MARKER)),
        "the unmarked second scan files its row: {:?}",
        second.skipped()
    );
}

/// A withheld restart re-sweeps from word zero, not merely from the
/// re-read overlap: pass one scans held over zero bytes; relocation
/// then publishes a table at the mapping's first word, which a
/// nonzero restart frontier would skip even though its bytes re-read.
#[test]
fn withheld_restart_resweeps_from_word_zero() {
    let mut fixture = BracketFixture::new(8, false);
    let _mounts = pin_compact_mountinfo(&[&fixture.path]);
    let limits = ScanLimits {
        per_object_bytes: u64::MAX,
        total_bytes: u64::MAX,
    };
    let mut budget =
        CaptureWorkBudget::new(limits).with_retained_file_facts(RetainedFileFacts::default());
    budget.set_scan_view_held(true);
    let first = fixture.run(&mut budget).unwrap();
    let carried = budget.take_retained_file_facts();
    assert!(first.modules()[0].tables.is_empty());
    assert!(!first.modules()[0].tables_scan_finished);
    // Relocation publishes the table at the mapping's first word.
    let mut table = vec![0u8; 69 * 8];
    table[..2].copy_from_slice(&[2, 40]);
    for slot in 0..68 {
        let pointer: u64 = match slot {
            0 => 0x1100,
            1 => 0,
            _ => 0x9100,
        };
        table[(slot + 1) * 8..(slot + 2) * 8].copy_from_slice(&pointer.to_le_bytes());
    }
    use std::os::unix::fs::FileExt as _;
    fixture.mem.write_all_at(&table, 0x4000).unwrap();
    let (second, _) = armed_scan_pass(&mut fixture, limits, carried);
    let second = second.unwrap();
    assert_eq!(
        second.modules()[0].tables.len(),
        1,
        "the restarted sweep examines word zero: {:?}",
        second.modules()[0].tables
    );
}

/// Devin's shape: a partial pre-relocation first pass must never
/// complete empty after relocation. Pass one sweeps partway unheld
/// over zero bytes; relocation then publishes a table in the swept
/// prefix; the roomy second pass keeps advancing (lazy re-proof:
/// a mid-advance pass never stalls for its owed prefix), so the
/// relocated table waits; the third pass finds its resumed frontier
/// at the region end, re-sweeps from word zero to re-prove the
/// prefix, recovers the table, and finishes (no verified-absence
/// row on a nonempty decode).
#[test]
fn partial_prerelocation_first_pass_never_completes_empty() {
    let mut fixture = BracketFixture::new(8, false);
    let _mounts = pin_compact_mountinfo(&[&fixture.path]);
    let tight = ScanLimits {
        per_object_bytes: 0x2000 + 0x80,
        total_bytes: u64::MAX,
    };
    let (first, carried) = armed_scan_pass(&mut fixture, tight, RetainedFileFacts::default());
    let first = first.unwrap();
    assert_eq!(first.modules().len(), 1);
    assert!(
        first.modules()[0].tables.is_empty(),
        "zero bytes decode no tables"
    );
    assert!(
        !first.modules()[0].tables_scan_finished,
        "the tight first pass stays partial"
    );
    // Relocation publishes the table in the already swept prefix.
    BracketFixture::populate_provider_memory(&fixture.mem, 0, 8);
    let roomy = ScanLimits {
        per_object_bytes: u64::MAX,
        total_bytes: u64::MAX,
    };
    fixture.log.borrow_mut().clear();
    let (second, carried) = armed_scan_pass(&mut fixture, roomy, carried);
    let second = second.unwrap();
    assert!(
        !log_has_memory_read_at(&fixture, 0x4000),
        "the mid-advance pass keeps advancing, never re-sweeps: {:?}",
        fixture.log.borrow()
    );
    assert!(
        second.modules()[0].tables.is_empty(),
        "the relocated prefix table waits for the re-prove pass"
    );
    assert!(
        !second.modules()[0].tables_scan_finished,
        "the unproven prefix still withholds"
    );
    assert!(
        second
            .skipped()
            .iter()
            .all(|skip| !skip.reason.contains(NO_TABLE_FOUND_MARKER)),
        "no verified-absence row over an unproven prefix: {:?}",
        second.skipped()
    );
    fixture.log.borrow_mut().clear();
    let (third, carried) = armed_scan_pass(&mut fixture, roomy, carried);
    let third = third.unwrap();
    assert!(
        log_has_memory_read_at(&fixture, 0x4000),
        "the at-end pass re-sweeps its unproven prefix from word zero: {:?}",
        fixture.log.borrow()
    );
    assert_eq!(
        third.modules()[0].tables.len(),
        1,
        "the re-sweep recovers the relocated prefix table"
    );
    assert_eq!(
        third.modules()[0].interfaces.len(),
        1,
        "the re-sweep re-links the interface range too"
    );
    assert!(
        third.modules()[0].tables_scan_finished,
        "the recovered decode finishes"
    );
    assert!(
        third
            .skipped()
            .iter()
            .all(|skip| !skip.reason.contains(NO_TABLE_FOUND_MARKER)),
        "no verified-absence row on a nonempty decode: {:?}",
        third.skipped()
    );
    assert_eq!(
        carried.cursor_counts().unfinished,
        0,
        "the recovered decode converges"
    );
}

/// The replay path files the absence row only for proven-complete
/// cursors: pass one withholds, pass two confirms (row), pass three
/// replays the confirmed absence and the row stands. Guards that the
/// resume-proof rules never silence a proven replay.
#[test]
fn confirmed_empty_replay_keeps_its_row() {
    let mut fixture = BracketFixture::new(8, false);
    let _mounts = pin_compact_mountinfo(&[&fixture.path]);
    let limits = ScanLimits {
        per_object_bytes: u64::MAX,
        total_bytes: u64::MAX,
    };
    let (first, carried) = armed_scan_pass(&mut fixture, limits, RetainedFileFacts::default());
    let first = first.unwrap();
    assert!(!first.modules()[0].tables_scan_finished);
    assert!(
        first
            .skipped()
            .iter()
            .all(|skip| !skip.reason.contains(NO_TABLE_FOUND_MARKER))
    );
    let (second, carried) = armed_scan_pass(&mut fixture, limits, carried);
    let second = second.unwrap();
    assert!(second.modules()[0].tables_scan_finished);
    assert!(
        second
            .skipped()
            .iter()
            .any(|skip| skip.reason.contains(NO_TABLE_FOUND_MARKER)),
        "the confirming pass files its row: {:?}",
        second.skipped()
    );
    let (third, _) = armed_scan_pass(&mut fixture, limits, carried);
    let third = third.unwrap();
    assert!(
        third.modules()[0].tables.is_empty(),
        "the replayed absence stays empty"
    );
    assert!(
        third.modules()[0].tables_scan_finished,
        "the replayed cursor stays finished"
    );
    assert!(
        third
            .skipped()
            .iter()
            .any(|skip| skip.reason.contains(NO_TABLE_FOUND_MARKER)),
        "the replayed absence keeps its row: {:?}",
        third.skipped()
    );
}

/// A metadata-only scan inventories without reading target memory:
/// its modules carry no tables and claim no decode attempt.
#[test]
fn metadata_only_scan_claims_no_decode_attempt() {
    let mut fixture = BracketFixture::new(8, false);
    let _mounts = pin_compact_mountinfo(&[&fixture.path]);
    let view = ProcessView::open(fixture.view.id(), fixture.view.pid()).unwrap();
    let hooks = HookRegistry::builtin();
    let hints = [fixture.path.clone()];
    let mut budget = CaptureWorkBudget::new(ScanLimits {
        per_object_bytes: u64::MAX,
        total_bytes: u64::MAX,
    });
    let outcome = scan_process_view_with_io_mode(
        &ScanRequest {
            pid: view.pid(),
            hints: &hints,
            hooks: &hooks,
        },
        &view,
        &mut budget,
        &mut fixture,
        false,
    )
    .unwrap();
    assert_eq!(outcome.modules().len(), 1);
    assert!(
        outcome.modules()[0].tables.is_empty(),
        "no memory read decodes no tables"
    );
    assert!(
        !outcome.modules()[0].table_decode_attempted,
        "metadata-only inventory claims no table decode attempt: {:?}",
        outcome.modules()[0]
    );
}

/// A mem-open failure keeps the object inventory but claims no
/// decode attempt: the outcome is Unavailable with unattempted
/// modules and the mem row naming the failure.
#[test]
fn mem_open_failure_claims_no_decode_attempt() {
    let mut fixture = BracketFixture::new(8, false);
    fixture.fail_mem_open = true;
    let _mounts = pin_compact_mountinfo(&[&fixture.path]);
    let mut budget = CaptureWorkBudget::new(ScanLimits {
        per_object_bytes: u64::MAX,
        total_bytes: u64::MAX,
    });
    let outcome = fixture.run(&mut budget).unwrap();
    assert!(
        matches!(outcome, ScanOutcome::Unavailable { .. }),
        "a refused mem open reports Unavailable"
    );
    assert_eq!(outcome.modules().len(), 1);
    assert!(
        !outcome.modules()[0].table_decode_attempted,
        "an unreadable-memory module claims no table decode attempt: {:?}",
        outcome.modules()[0]
    );
    assert!(
        outcome
            .skipped()
            .iter()
            .any(|skip| skip.subject.contains("/proc/") && skip.subject.contains("/mem")),
        "the mem failure is still named loudly: {:?}",
        outcome.skipped()
    );
}

/// A validated complete cursor re-emits its decode without
/// re-sweeping, but the re-emit carries the attempt the completed
/// decode proved (exempt replays file no scan row, so the backstop
/// needs the carried bit).
#[test]
fn complete_cursor_replay_carries_the_decode_attempt() {
    let mut fixture = BracketFixture::new(8, false);
    let _mounts = pin_compact_mountinfo(&[&fixture.path]);
    let limits = ScanLimits {
        per_object_bytes: u64::MAX,
        total_bytes: u64::MAX,
    };
    let (_, carried) = armed_scan_pass(&mut fixture, limits, RetainedFileFacts::default());
    let (_, carried) = armed_scan_pass(&mut fixture, limits, carried);
    let (third, _) = armed_scan_pass(&mut fixture, limits, carried);
    let third = third.unwrap();
    assert!(
        third.modules()[0].tables_scan_finished,
        "the third pass replays the completed cursor"
    );
    assert!(
        third.modules()[0].table_decode_attempted,
        "the replay carries the attempt its completed decode proved: {:?}",
        third.modules()[0]
    );
}

/// A deferred first sighting re-proves its partial prefix: pass one
/// exhausts its per-object leg partway (empty, unfinished, no row);
/// pass two keeps advancing (lazy re-proof: a mid-advance pass never
/// stalls for its owed prefix), so the absence stays unproven; pass
/// three finds its resumed frontier at the region end, re-sweeps
/// from word zero to re-prove the prefix it read pre-proof, then
/// completes the confirmed absence. Only the unproven prefix is ever
/// re-walked.
#[test]
fn deferred_first_sighting_reproves_its_partial_prefix() {
    let mut fixture = BracketFixture::new(8, false);
    let _mounts = pin_compact_mountinfo(&[&fixture.path]);
    let tight = ScanLimits {
        per_object_bytes: 0x2000 + 0x80,
        total_bytes: u64::MAX,
    };
    let (first, carried) = armed_scan_pass(&mut fixture, tight, RetainedFileFacts::default());
    let first = first.unwrap();
    assert_eq!(first.modules().len(), 1);
    assert!(
        first.modules()[0].tables.is_empty(),
        "zero bytes decode no tables"
    );
    assert!(
        !first.modules()[0].tables_scan_finished,
        "the tight first pass stays partial"
    );
    let roomy = ScanLimits {
        per_object_bytes: u64::MAX,
        total_bytes: u64::MAX,
    };
    fixture.log.borrow_mut().clear();
    let (second, carried) = armed_scan_pass(&mut fixture, roomy, carried);
    let second = second.unwrap();
    assert!(
        !log_has_memory_read_at(&fixture, 0x4000),
        "the mid-advance pass keeps advancing, never re-sweeps: {:?}",
        fixture.log.borrow()
    );
    assert!(
        second.modules()[0].tables.is_empty(),
        "the layout stays empty"
    );
    assert!(
        !second.modules()[0].tables_scan_finished,
        "the unproven prefix still withholds"
    );
    assert!(
        second
            .skipped()
            .iter()
            .all(|skip| !skip.reason.contains(NO_TABLE_FOUND_MARKER)),
        "no verified-absence row over an unproven prefix: {:?}",
        second.skipped()
    );
    fixture.log.borrow_mut().clear();
    let (third, carried) = armed_scan_pass(&mut fixture, roomy, carried);
    let third = third.unwrap();
    assert!(
        log_has_memory_read_at(&fixture, 0x4000),
        "the at-end pass re-sweeps its unproven prefix from word zero: {:?}",
        fixture.log.borrow()
    );
    assert!(
        third.modules()[0].tables.is_empty(),
        "the layout stays empty"
    );
    assert!(
        third.modules()[0].tables_scan_finished,
        "the re-proven pass completes the confirmed absence"
    );
    assert!(
        third
            .skipped()
            .iter()
            .any(|skip| skip.reason.contains(NO_TABLE_FOUND_MARKER)),
        "the confirmed absence files its row: {:?}",
        third.skipped()
    );
    assert_eq!(
        carried.cursor_counts().unfinished,
        0,
        "the confirmed decode converges"
    );
}

/// A clean scan leaves the decode unstopped: the roomy fixture decode is
/// unstopped, unexhausted and unrefused, so the backstop stop
/// verdict stays clear.
#[test]
fn clean_scan_leaves_the_decode_unstopped() {
    let mut fixture = BracketFixture::new(8, false);
    let _mounts = pin_compact_mountinfo(&[&fixture.path]);
    let mut budget = CaptureWorkBudget::new(ScanLimits {
        per_object_bytes: u64::MAX,
        total_bytes: u64::MAX,
    });
    let outcome = fixture.run(&mut budget).unwrap();
    assert_eq!(outcome.modules().len(), 1);
    assert!(
        outcome.modules()[0].tables_scan_finished,
        "the roomy scan finishes"
    );
    assert!(
        !outcome.modules()[0].tables_decode_stopped,
        "a clean decode leaves the backstop stop verdict clear"
    );
}

/// An I/O-exhausted scan marks the decode stopped: the tight
/// per-object leg stops the mapping read short, so the module
/// keeps its short row and the backstop owes it no row.
#[test]
fn io_exhausted_scan_marks_the_decode_stopped() {
    let mut fixture = BracketFixture::new(8, true);
    let _mounts = pin_compact_mountinfo(&[&fixture.path]);
    let limits = ScanLimits {
        per_object_bytes: 0x2000 + 0x80,
        total_bytes: u64::MAX,
    };
    let mut budget = CaptureWorkBudget::new(limits);
    let outcome = fixture.run(&mut budget).unwrap();
    assert_eq!(outcome.modules().len(), 1);
    assert!(
        !outcome.modules()[0].tables_scan_finished,
        "the tight scan stays unfinished"
    );
    assert!(
        outcome.modules()[0].tables_decode_stopped,
        "an exhausted decode sets the backstop stop verdict"
    );
}

/// A short-read scan marks the decode stopped through truncation
/// alone: the hole fails the data read with no exhaustion, stop
/// or refusal, and the partial snapshot is bounded evidence.
#[test]
fn short_read_scan_marks_the_decode_stopped() {
    let mut fixture = BracketFixture::new(8, false);
    fixture.hole = Some((0x4000, 0x5000));
    let _mounts = pin_compact_mountinfo(&[&fixture.path]);
    let mut budget = CaptureWorkBudget::new(ScanLimits {
        per_object_bytes: u64::MAX,
        total_bytes: u64::MAX,
    });
    let outcome = fixture.run(&mut budget).unwrap();
    assert_eq!(outcome.modules().len(), 1);
    assert!(
        outcome
            .skipped()
            .iter()
            .any(|skip| skip.subject == fixture.path.display().to_string()
                && scan_skip_truncates(&skip.reason)),
        "the hole files a truncating short row: {:?}",
        outcome.skipped()
    );
    assert!(
        !outcome
            .skipped()
            .iter()
            .any(|skip| skip.reason == IO_CEILING_REASON),
        "no exhaustion shares the blame: {:?}",
        outcome.skipped()
    );
    assert!(
        outcome.modules()[0].tables_decode_stopped,
        "a short-read decode sets the backstop stop verdict"
    );
}

/// A refused scan marks the decode stopped through the refusal
/// alone: saturated table candidates refuse the populated
/// module's decode with no exhaustion, short read or stop.
#[test]
fn refused_scan_marks_the_decode_stopped() {
    let mut fixture = BracketFixture::new(8, true);
    let _mounts = pin_compact_mountinfo(&[&fixture.path]);
    let mut budget = CaptureWorkBudget::new(ScanLimits {
        per_object_bytes: u64::MAX,
        total_bytes: u64::MAX,
    });
    saturate_table_candidates(&mut budget, MAX_TABLE_CANDIDATES);
    let outcome = fixture.run(&mut budget).unwrap();
    assert_eq!(outcome.modules().len(), 1);
    assert!(
        outcome
            .skipped()
            .iter()
            .any(|skip| skip.subject == fixture.path.display().to_string()
                && skip.reason.contains("provider file was not decoded")),
        "the refusal files its ceiling row: {:?}",
        outcome.skipped()
    );
    assert!(
        !outcome.skipped().iter().any(
            |skip| skip.reason == IO_CEILING_REASON || skip.reason.contains("partial snapshot")
        ),
        "no exhaustion or short read shares the blame: {:?}",
        outcome.skipped()
    );
    assert!(
        outcome.modules()[0].tables_decode_stopped,
        "a refused decode sets the backstop stop verdict"
    );
}

/// A window-stopped scan marks the decode stopped: the tiny
/// Inventory I/O window trips mid-mapping, the scan stops, and
/// the kept module carries the stop verdict.
#[test]
fn window_stopped_scan_marks_the_decode_stopped() {
    let mut fixture = BracketFixture::new(8, false);
    let _mounts = pin_compact_mountinfo(&[&fixture.path]);
    let window = InventoryWindowLimits::new(6144, 1 << 20, 64, 4096, 64).unwrap();
    let retained = InventoryRetainedLimits::new(8, 8, 8, 4, 4, 64 * 1024).unwrap();
    let limits = InventoryDiscoveryLimits::new(6144, window, retained).unwrap();
    let mut budget = CaptureWorkBudget::for_inventory(limits);
    let token = budget.begin_window(WindowId::new(1), u64::MAX).unwrap();
    let scan = budget.checkpoint(token.clone()).unwrap();
    let outcome = fixture.run(&mut budget).unwrap();
    let stopped = budget.stopped_reason();
    budget.finish_scan(scan).unwrap();
    budget.finish_window(token).unwrap();
    assert_eq!(outcome.modules().len(), 1);
    assert!(stopped.is_some(), "the window trips the scan stop");
    assert!(
        outcome.modules()[0].tables_decode_stopped,
        "a stopped decode sets the backstop stop verdict"
    );
}

/// A completed-cursor replay carries the decode unstopped: the
/// re-emit proved its decode on an earlier pass, so the backstop
/// stop verdict stays clear on the replay.
#[test]
fn complete_cursor_replay_leaves_the_decode_unstopped() {
    let mut fixture = BracketFixture::new(8, false);
    let _mounts = pin_compact_mountinfo(&[&fixture.path]);
    let limits = ScanLimits {
        per_object_bytes: u64::MAX,
        total_bytes: u64::MAX,
    };
    let (_, carried) = armed_scan_pass(&mut fixture, limits, RetainedFileFacts::default());
    let (_, carried) = armed_scan_pass(&mut fixture, limits, carried);
    let (third, _) = armed_scan_pass(&mut fixture, limits, carried);
    let third = third.unwrap();
    assert!(
        third.modules()[0].tables_scan_finished,
        "the third pass replays the completed cursor"
    );
    assert!(
        !third.modules()[0].tables_decode_stopped,
        "the replay carries the unstopped verdict its completed decode proved"
    );
}

/// One provider with a single 12 MiB data mapping holding a table at
/// offset 0 and a rival table at 9 MiB, scanned under the production
/// 8 MiB per-object leg: pass one acquires the first 8 MiB only, so
/// the rival table waits for pass two's bounded continuation read.
struct BigMappingFixture {
    _dir: tempfile::TempDir,
    path: PathBuf,
    view: ProcessView,
    maps: String,
    mem: File,
    log: std::rc::Rc<std::cell::RefCell<Vec<String>>>,
}

struct BigMappingMemory {
    file: File,
    log: std::rc::Rc<std::cell::RefCell<Vec<String>>>,
}

impl ScanMemory for BigMappingMemory {
    fn read_memory_at(&self, bytes: &mut [u8], offset: u64) -> std::io::Result<usize> {
        self.log
            .borrow_mut()
            .push(format!("memory {offset:x} {}", bytes.len()));
        use std::os::unix::fs::FileExt as _;
        self.file.read_at(bytes, offset)
    }
}

impl ScanIo for BigMappingFixture {
    type Memory = BigMappingMemory;
    fn open_maps(
        &mut self,
        _: &ProcessView,
        _: &mut CaptureWorkBudget,
    ) -> std::io::Result<Box<dyn Read>> {
        self.log.borrow_mut().push("maps".into());
        Ok(Box::new(std::io::Cursor::new(
            self.maps.as_bytes().to_vec(),
        )))
    }
    fn open_mem(
        &mut self,
        _: &ProcessView,
        _: &mut CaptureWorkBudget,
    ) -> std::io::Result<BigMappingMemory> {
        Ok(BigMappingMemory {
            file: self.mem.try_clone()?,
            log: self.log.clone(),
        })
    }
    fn final_generation(
        &mut self,
        view: &ProcessView,
        _: &mut CaptureWorkBudget,
    ) -> Result<(), String> {
        view.run_while_same(|| ())
    }
}

impl BigMappingFixture {
    const DATA_BASE: u64 = 0x100_0000;
    const DATA_LEN: u64 = 12 << 20;
    const RIVAL_AT: u64 = 9 << 20;
    const DEP_BASE: u64 = 0x9000;

    fn write_table(mem: &File, at: u64) {
        let mut table = vec![0u8; 69 * 8];
        table[..2].copy_from_slice(&[2, 40]);
        for slot in 0..68 {
            let pointer: u64 = match slot {
                0 => 0x1100,
                1 => 0,
                _ => Self::DEP_BASE + 0x100,
            };
            table[(slot + 1) * 8..(slot + 2) * 8].copy_from_slice(&pointer.to_le_bytes());
        }
        use std::os::unix::fs::FileExt as _;
        mem.write_all_at(&table, at).unwrap();
    }

    fn new_empty() -> Self {
        let dir = tempfile::tempdir().unwrap();
        let view = ProcessView::open(ProcessViewId(72), std::process::id()).unwrap();
        let path = dir.path().join("big-provider.so");
        std::fs::write(&path, BracketFixture::minimal_provider_elf(8)).unwrap();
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
                 9000-a000 r-xp 00000000 08:01 999 /dependency.so\n\
                 {:x}-{:x} rw-p 00002000 {identity}\n",
            Self::DATA_BASE,
            Self::DATA_BASE + Self::DATA_LEN,
        );
        let mem = tempfile::tempfile().unwrap();
        mem.set_len(Self::DATA_BASE + Self::DATA_LEN).unwrap();
        Self {
            _dir: dir,
            path,
            view,
            maps,
            mem,
            log: Default::default(),
        }
    }

    fn new() -> Self {
        let fixture = Self::new_empty();
        Self::write_table(&fixture.mem, Self::DATA_BASE);
        Self::write_table(&fixture.mem, Self::DATA_BASE + Self::RIVAL_AT);
        fixture
    }

    fn run(&mut self, budget: &mut CaptureWorkBudget) -> Result<ScanOutcome, String> {
        let view = ProcessView::open(self.view.id(), self.view.pid()).unwrap();
        let hooks = HookRegistry::builtin();
        let hints = [self.path.clone()];
        scan_process_view_with_io(
            &ScanRequest {
                pid: view.pid(),
                hints: &hints,
                hooks: &hooks,
            },
            &view,
            budget,
            self,
        )
    }
}

/// A rival table 9 MiB into a 12 MiB mapping is never examined by an
/// 8 MiB per-object read, so pass one stays unfinished and grants no
/// finished-scan evidence; pass two continues from the byte frontier
/// and decodes both tables (a truncated snapshot cached as complete
/// would hide the rival and wrongly authorize sole-table semantics).
#[test]
fn rival_table_beyond_the_per_object_leg_is_found_on_the_next_pass() {
    let mut fixture = BigMappingFixture::new();
    let limits = ScanLimits {
        per_object_bytes: 8 << 20,
        total_bytes: u64::MAX,
    };
    let mut first =
        CaptureWorkBudget::new(limits).with_retained_file_facts(RetainedFileFacts::default());
    let outcome = fixture.run(&mut first).unwrap();
    let addresses: Vec<u64> = outcome.modules()[0]
        .tables
        .iter()
        .map(|table| table.address)
        .collect();
    assert_eq!(
        addresses,
        vec![BigMappingFixture::DATA_BASE],
        "pass one decodes only the table inside the first 8 MiB"
    );
    assert!(
        !outcome.modules()[0].tables_scan_finished,
        "the truncated 8 MiB prefix grants no finished-scan evidence"
    );
    let carried = first.take_retained_file_facts();
    assert_eq!(
        carried.cursor_counts(),
        CursorCounts {
            cursors: 1,
            unfinished: 1,
        },
        "the 4 MiB of unread bytes keep the object unfinished"
    );
    let mut second = CaptureWorkBudget::new(limits).with_retained_file_facts(carried);
    let outcome = fixture.run(&mut second).unwrap();
    let mut addresses: Vec<u64> = outcome.modules()[0]
        .tables
        .iter()
        .map(|table| table.address)
        .collect();
    addresses.sort_unstable();
    assert_eq!(
        addresses,
        vec![
            BigMappingFixture::DATA_BASE,
            BigMappingFixture::DATA_BASE + BigMappingFixture::RIVAL_AT
        ],
        "pass two continues from the byte frontier and decodes the rival table"
    );
    assert!(
        outcome.modules()[0].tables_scan_finished,
        "complete acquisition restores finished-scan evidence"
    );
    assert_eq!(
        second.take_retained_file_facts().cursor_counts().unfinished,
        0,
        "fully acquired passes converge"
    );
}

/// A large empty decode completes only with its absence row: 12 MiB
/// of zero bytes under production 8 MiB legs needs a re-prove pass
/// that itself stops on the leg, so completion lands on a later
/// pass that reads no fresh bytes. That pass must still file the
/// named absence row — a finished empty decode is never silent.
#[test]
fn large_empty_reproof_completion_files_its_row() {
    let mut fixture = BigMappingFixture::new_empty();
    let limits = ScanLimits {
        per_object_bytes: 8 << 20,
        total_bytes: u64::MAX,
    };
    let mut carried = RetainedFileFacts::default();
    let mut finished_passes = 0u32;
    for pass in 1..=6 {
        let mut budget = CaptureWorkBudget::new(limits).with_retained_file_facts(carried);
        let outcome = fixture.run(&mut budget).unwrap();
        carried = budget.take_retained_file_facts();
        assert_eq!(outcome.modules().len(), 1, "pass {pass} keeps its module");
        assert!(
            outcome.modules()[0].tables.is_empty(),
            "pass {pass}: zero bytes decode no tables"
        );
        if outcome.modules()[0].tables_scan_finished {
            finished_passes += 1;
            assert!(
                outcome
                    .skipped()
                    .iter()
                    .any(|skip| skip.reason.contains(NO_TABLE_FOUND_MARKER)),
                "pass {pass}: a finished empty decode files its absence row: {:?}",
                outcome.skipped()
            );
        }
        if carried.cursor_counts().unfinished == 0 {
            break;
        }
    }
    assert!(
        finished_passes > 0,
        "the large empty decode converges (non-vacuous)"
    );
}

/// One directly decodable legacy table (version 2.40, slot 0 in the
/// provider's own text, slot 1 NULL, the rest in /dependency.so),
/// mirroring `BracketFixture::populate_provider_memory` at any address.
fn write_legacy_table_at(mem: &File, at: u64) {
    let mut table = vec![0u8; 69 * 8];
    table[..2].copy_from_slice(&[2, 40]);
    for slot in 0..68 {
        let pointer: u64 = match slot {
            0 => 0x1100,
            1 => 0,
            _ => 0x9100,
        };
        table[(slot + 1) * 8..(slot + 2) * 8].copy_from_slice(&pointer.to_le_bytes());
    }
    use std::os::unix::fs::FileExt as _;
    mem.write_all_at(&table, at).unwrap();
}

/// One `CK_INTERFACE` triple (`name`, `function list`, `flags`).
fn write_interface_triple_at(mem: &File, at: u64, name: u64, table: u64, flags: u64) {
    use std::os::unix::fs::FileExt as _;
    for (slot, value) in [name, table, flags].into_iter().enumerate() {
        mem.write_all_at(&value.to_le_bytes(), at + (slot * 8) as u64)
            .unwrap();
    }
}

/// Drive one Inventory-policy scan pass with an armed budget: `limits`
/// plus the carried bundle, with the pass window and scan begun like
/// the collectors begin them. Returns the outcome and the bundle.
fn armed_inventory_scan_pass(
    fixture: &mut BracketFixture,
    limits: InventoryDiscoveryLimits,
    carried: RetainedFileFacts,
) -> (Result<ScanOutcome, String>, RetainedFileFacts) {
    let mut budget = CaptureWorkBudget::for_inventory(limits).with_retained_file_facts(carried);
    let window = budget.begin_window(WindowId::new(1), u64::MAX).unwrap();
    let scan = budget.checkpoint(window.clone()).unwrap();
    let outcome = fixture.run(&mut budget);
    budget.finish_scan(scan).unwrap();
    budget.finish_window(window).unwrap();
    let carried = budget.take_retained_file_facts();
    (outcome, carried)
}

/// An interface refused by the retained-key ceiling is retried, not
/// lost: pass one admits the first triple and holds at the refused
/// second; pass two (fresh keys) admits it and converges with both
/// names. A sweep that finished past the refusal would replay the
/// first triple forever and never decode the second.
#[test]
fn refused_interface_is_retried_on_the_next_pass() {
    let mut fixture = BracketFixture::new(8, true);
    write_interface_triple_at(&fixture.mem, 0x5000, 0xb100, 0x4800, 0);
    write_interface_triple_at(&fixture.mem, 0x5100, 0xb200, 0x4800, 0);
    {
        use std::os::unix::fs::FileExt as _;
        fixture
            .mem
            .write_all_at(b"B-UNIQUE-NAME\0", 0xb200)
            .unwrap();
    }
    let limits = inventory_limits(8 << 20, 1 << 20, 4096, 32768, 4096, 1);
    let mut carried = RetainedFileFacts::default();
    let mut names = Vec::new();
    let mut finished = false;
    for _ in 0..3 {
        let (outcome, next) = armed_inventory_scan_pass(&mut fixture, limits, carried);
        carried = next;
        let outcome = outcome.unwrap();
        names = outcome.modules()[0]
            .interfaces
            .iter()
            .filter_map(|interface| interface.name_lossy.clone())
            .collect();
        names.sort();
        finished = outcome.modules()[0].tables_scan_finished;
        if carried.cursor_counts().unfinished == 0 {
            break;
        }
    }
    assert_eq!(
        names,
        vec!["B-UNIQUE-NAME".to_string(), "PKCS 11".to_string()],
        "the refused triple is retried with fresh keys, not dropped"
    );
    assert!(
        finished,
        "complete decoding restores finished-scan evidence"
    );
}

/// A table refused by the retained-key ceiling holds the table
/// frontier and converges across passes (three tables under a 1-key
/// ceiling need three passes). Guards the refusal-hold path while the
/// truncation and replay paths change around it.
#[test]
fn refused_table_holds_its_frontier_and_converges_across_passes() {
    let mut fixture = BracketFixture::new(8, true);
    write_legacy_table_at(&fixture.mem, 0x5800);
    write_legacy_table_at(&fixture.mem, 0x7500);
    let limits = inventory_limits(8 << 20, 1 << 20, 4096, 32768, 4096, 1);
    let mut carried = RetainedFileFacts::default();
    let mut addresses = Vec::new();
    let mut finished = false;
    for _ in 0..4 {
        let (outcome, next) = armed_inventory_scan_pass(&mut fixture, limits, carried);
        carried = next;
        let outcome = outcome.unwrap();
        addresses = outcome.modules()[0]
            .tables
            .iter()
            .map(|table| table.address)
            .collect();
        addresses.sort_unstable();
        finished = outcome.modules()[0].tables_scan_finished;
        if carried.cursor_counts().unfinished == 0 {
            break;
        }
    }
    assert_eq!(
        addresses,
        vec![0x4800, 0x5800, 0x7500],
        "each refused table is retried until all three decode"
    );
    assert!(
        finished,
        "complete decoding restores finished-scan evidence"
    );
}

/// A table the bracket refused for a changed external target must not
/// replay past that change: when the target change persists into pass
/// two, the cached decode misses its mapping dependencies and pass two
/// re-reads and re-decodes from the current mappings instead.
#[test]
fn changed_external_target_is_not_replayed_without_validation() {
    let mut fixture = BracketFixture::new(8, true);
    fixture.maps_b = fixture.maps_b.replace(
        "9000-a000 r-xp 00000000 08:01 999 /dependency.so",
        "9000-a000 r-xp 00000000 08:01 999 /replacement.so",
    );
    let limits = ScanLimits {
        per_object_bytes: u64::MAX,
        total_bytes: u64::MAX,
    };
    let (first, carried) = armed_scan_pass(&mut fixture, limits, RetainedFileFacts::default());
    let first = first.unwrap();
    assert!(
        first
            .modules()
            .iter()
            .all(|module| module.tables.is_empty()),
        "pass one refuses the table whose target moved: {:?}",
        first.modules()
    );
    // The target change persists: both of pass two's snapshots carry it.
    fixture.maps_a.clone_from(&fixture.maps_b);
    fixture.maps_reads = 0;
    fixture.log.borrow_mut().clear();
    let (second, _) = armed_scan_pass(&mut fixture, limits, carried);
    let second = second.unwrap();
    assert!(
        log_reread_at_or_after(&fixture, 0x4000),
        "pass two must re-read the provider, not replay the refused decode: {:?}",
        fixture.log.borrow()
    );
    assert_eq!(
        second.modules()[0].tables.len(),
        1,
        "the re-decoded table validates against the current mappings"
    );
    assert!(
        second.modules()[0].tables_scan_finished,
        "a validated fresh decode restores finished-scan evidence"
    );
}

/// The replay path re-validates external targets every pass: a table
/// decoded and cached on pass one is refused again when its target
/// moves during pass two, exactly like a fresh decode. Replaying the
/// cached rows past the move would publish an unvalidated table with
/// finished-scan evidence.
#[test]
fn target_changed_during_the_replay_pass_refuses_the_table() {
    let mut fixture = BracketFixture::new(8, true);
    let limits = ScanLimits {
        per_object_bytes: u64::MAX,
        total_bytes: u64::MAX,
    };
    let (first, carried) = armed_scan_pass(&mut fixture, limits, RetainedFileFacts::default());
    assert_eq!(first.unwrap().modules()[0].tables.len(), 1);
    assert_eq!(
        carried.cursor_counts(),
        CursorCounts {
            cursors: 1,
            unfinished: 0
        }
    );
    fixture.maps_b = fixture.maps_a.replace(
        "9000-a000 r-xp 00000000 08:01 999 /dependency.so",
        "9000-a000 r-xp 00000000 08:01 999 /replacement.so",
    );
    fixture.maps_reads = 0;
    let (second, carried) = armed_scan_pass(&mut fixture, limits, carried);
    let second = second.unwrap();
    assert!(
        second
            .modules()
            .iter()
            .all(|module| module.tables.is_empty()),
        "the replayed table is refused when its target moves: {:?}",
        second.modules()
    );
    assert!(
        second
            .skipped()
            .iter()
            .any(|skip| skip.reason.contains("mapping changed during acquisition")),
        "the refusal names the mapping change: {:?}",
        second.skipped()
    );
    assert!(
        carried.decode_cursors_for_test().is_empty(),
        "a proven mapping change discards the cached decode"
    );
}

/// Re-proof never publishes a stale refutation proof: same-entries
/// rows carry with the proof cleared, while a stale proof beside
/// changed entries rescans to the fresh truth. Every other shape
/// carries cached exactly on equality or genuine prefix extension
/// (matching what the sweep re-decodes); a divergent or shorter
/// fresh row rescans.
#[test]
fn reproof_invalidates_stale_proofs_and_carries_cached_otherwise() {
    let maps = mislabelled_fixture_maps();
    let map_index = MapIndex::new(&maps).unwrap();
    let decode = |snapshot: &[u8]| {
        decode_candidate(
            LinuxLayout::Lp64,
            snapshot,
            0,
            0x7000,
            &map_index,
            &mut CaptureWorkBudget::default(),
            DecodeContext {
                runtime_view: None,
                strict_tail: true,
            },
        )
        .expect("budget must admit the decode")
        .expect("the image must decode")
        .0
    };
    let reprove = |cached: &ScannedTable, extent: &[u8]| {
        reprove_cached_table(
            LinuxLayout::Lp64,
            cached,
            extent,
            &map_index,
            &mut CaptureWorkBudget::default(),
        )
        .carried()
    };
    // Stale proof plus extension: rescan to the fresh truth (the
    // end-to-end twin below pins the published surface).
    let stale = decode(&mislabelled_snapshot(0x0003, 68, 24));
    assert_eq!(stale.decoded_slot_count(), 68);
    assert_eq!(stale.walk, "known_prefix");
    assert!(stale.extension_impossible);
    let extended = mislabelled_snapshot(0x0003, 92, 0);
    assert!(
        reprove(&stale, &extended).is_none(),
        "a stale proof beside changed entries rescans"
    );
    // Stale proof with identical entries: carry with the proof
    // cleared, keeping the monotonic observation flags.
    let mut cached = stale.clone();
    cached.live_return = true;
    let mut fresh_same = stale.clone();
    fresh_same.extension_impossible = false;
    fresh_same.live_return = false;
    let carried = carried_replay_row(&cached, &fresh_same).expect("stale same-entries invalidates");
    assert_eq!(carried.decoded_slot_count(), 68);
    assert!(
        !carried.extension_impossible,
        "the stale refutation is cleared, never published"
    );
    assert!(
        carried.live_return,
        "invalidation preserves monotonic observation flags"
    );
    // Stable rows carry cached.
    let stable = reprove(&stale, &mislabelled_snapshot(0x0003, 68, 24)).expect("stable replays");
    assert_eq!(stable.decoded_slot_count(), 68);
    assert!(stable.extension_impossible);
    // Genuine extension carries cached (matching the sweep).
    let truncated = decode(&mislabelled_snapshot(0x0003, 68, 0));
    assert!(!truncated.extension_impossible);
    let grown = reprove(&truncated, &extended).expect("genuine extension carries cached");
    assert_eq!(grown.decoded_slot_count(), 68);
    assert!(!grown.extension_impossible);
    // A divergent head rescans past a stale proof (the stale
    // branch rejects it beside the changed entries) ...
    let mut divergent = extended.clone();
    divergent[8 + 5 * 8..8 + 6 * 8].copy_from_slice(&0x1600u64.to_le_bytes());
    assert!(
        reprove(&stale, &divergent).is_none(),
        "a divergent head rescans past a stale proof"
    );
    // ... and past the unproved truncated row at the entry-prefix
    // comparison itself: this is the assertion that kills a mutant
    // dropping that check.
    assert!(
        reprove(&truncated, &divergent).is_none(),
        "a divergent head rescans past an unproved prefix"
    );
    // A shorter fresh row rescans: past a full row at the walk
    // check ...
    let full = decode(&mislabelled_snapshot(0x0003, 92, 0));
    assert!(
        reprove(&full, &mislabelled_snapshot(0x0003, 68, 0)).is_none(),
        "a shorter row rescans"
    );
    // ... and past an unproved shorter prefix at the entry-prefix
    // comparison itself.
    let mut shorter = truncated.clone();
    assert!(
        shorter.entries.len() > 60,
        "the truncated row must hold entries past the control cut: {}",
        shorter.entries.len()
    );
    shorter.entries.truncate(60);
    assert!(
        carried_replay_row(&truncated, &shorter).is_none(),
        "an unproved shorter prefix rescans at the prefix matcher"
    );
}

/// End to end: pass one caches a complete 68-slot legacy prefix with
/// a proven refutation; the writable tail then decodes 92 slots under
/// unchanged mappings. Pass two must publish the 92-slot extension
/// with finished-scan evidence — never the cached 68-slot surface.
#[test]
fn replay_pass_publishes_the_extended_table_after_a_writable_tail_change() {
    let mut fixture = BracketFixture::new(8, false);
    // A 3.0 table: 68 valid slots plus 24 file-backed data words,
    // whose structural failure refutes the 92-wide layout.
    let mut table = vec![0u8; 8 + 92 * 8];
    table[..2].copy_from_slice(&[3, 0]);
    for slot in 0..68 {
        let pointer: u64 = match slot {
            0 => 0x1100,
            1 => 0,
            _ => 0x9100,
        };
        table[(slot + 1) * 8..(slot + 2) * 8].copy_from_slice(&pointer.to_le_bytes());
    }
    for slot in 68..92 {
        table[(slot + 1) * 8..(slot + 2) * 8].copy_from_slice(&0x4100u64.to_le_bytes());
    }
    std::os::unix::fs::FileExt::write_all_at(&fixture.mem, &table, 0x4800).unwrap();
    let limits = ScanLimits {
        per_object_bytes: u64::MAX,
        total_bytes: u64::MAX,
    };
    let (first, carried) = armed_scan_pass(&mut fixture, limits, RetainedFileFacts::default());
    let first = first.unwrap();
    assert_eq!(first.modules()[0].tables.len(), 1);
    assert_eq!(first.modules()[0].tables[0].decoded_slot_count(), 68);
    assert_eq!(first.modules()[0].tables[0].walk, "known_prefix");
    assert!(
        first.modules()[0].tables[0].extension_impossible,
        "pass one proves the refutation"
    );
    assert_eq!(
        carried.cursor_counts(),
        CursorCounts {
            cursors: 1,
            unfinished: 0
        }
    );
    // The writable tail now decodes: identical head, valid extension,
    // mappings unchanged.
    for slot in 68..92 {
        std::os::unix::fs::FileExt::write_all_at(
            &fixture.mem,
            &0x9100u64.to_le_bytes(),
            0x4800 + 8 + (slot * 8) as u64,
        )
        .unwrap();
    }
    fixture.maps_reads = 0;
    let (second, _) = armed_scan_pass(&mut fixture, limits, carried);
    let second = second.unwrap();
    assert_eq!(
        second.modules()[0].tables.len(),
        1,
        "the extended table publishes exactly once: {:?}",
        second.modules()[0].tables
    );
    assert_eq!(
        second.modules()[0].tables[0].decoded_slot_count(),
        92,
        "pass two publishes the fresh extension, not the cached prefix"
    );
    assert_eq!(second.modules()[0].tables[0].walk, "full");
    assert!(
        !second.modules()[0].tables[0].extension_impossible,
        "the published row carries no stale refutation"
    );
    assert!(
        second.modules()[0].tables_scan_finished,
        "the fresh decode restores finished-scan evidence"
    );
}

/// An exec between passes (same pid and start time, new image) misses
/// the decode cursor: pass two re-reads the provider instead of
/// replaying rows decoded from the pre-exec address space.
#[test]
fn exec_between_passes_misses_the_decode_cursor() {
    let mut fixture = BracketFixture::new(8, true);
    let limits = ScanLimits {
        per_object_bytes: u64::MAX,
        total_bytes: u64::MAX,
    };
    let (first, carried) = armed_scan_pass(&mut fixture, limits, RetainedFileFacts::default());
    assert_eq!(first.unwrap().modules()[0].tables.len(), 1);
    fixture.exe_override = Some(PathBuf::from("/other/binary"));
    fixture.maps_reads = 0;
    fixture.log.borrow_mut().clear();
    let (second, _) = armed_scan_pass(&mut fixture, limits, carried);
    let second = second.unwrap();
    assert!(
        log_reread_at_or_after(&fixture, 0x4000),
        "pass two must re-read after an exec, not replay: {:?}",
        fixture.log.borrow()
    );
    assert_eq!(
        second.modules()[0].tables.len(),
        1,
        "the post-exec address space re-decodes under the same layout"
    );
}

/// A module the bracket refused leaves no publishable cursor: neither
/// a completed decode nor cached rows survive a proven mapping change
/// (a transient validation failure, below, keeps a rowless frontier).
#[test]
fn bracket_rejected_module_leaves_no_publishable_cursor() {
    let mut fixture = BracketFixture::new(8, true);
    fixture.maps_b = fixture.maps_b.replace(
        "9000-a000 r-xp 00000000 08:01 999 /dependency.so",
        "9000-a000 r-xp 00000000 08:01 999 /replacement.so",
    );
    let limits = ScanLimits {
        per_object_bytes: u64::MAX,
        total_bytes: u64::MAX,
    };
    let (outcome, carried) = armed_scan_pass(&mut fixture, limits, RetainedFileFacts::default());
    assert!(
        outcome
            .unwrap()
            .modules()
            .iter()
            .all(|module| module.tables.is_empty()),
        "the refused table does not publish"
    );
    assert!(
        carried.decode_cursors_for_test().is_empty(),
        "a proven mapping change discards the candidate decode"
    );
}

/// A transient bracket failure (maps B unreadable, generation
/// unproven either way) publishes nothing and caches nothing: bytes
/// the scan could not validate prove nothing, so no frontier, rows or
/// completed decode ride on the unvalidated pass (budget-starved
/// brackets, which keep their rows count-only, are the separate
/// availability path).
#[test]
fn transient_bracket_failure_discards_the_unvalidated_decode() {
    let mut fixture = BracketFixture::new(8, true);
    fixture.fail_open_b = true;
    let limits = ScanLimits {
        per_object_bytes: u64::MAX,
        total_bytes: u64::MAX,
    };
    let (outcome, carried) = armed_scan_pass(&mut fixture, limits, RetainedFileFacts::default());
    assert!(
        outcome
            .unwrap()
            .modules()
            .iter()
            .all(|module| module.tables.is_empty()),
        "the unvalidated table does not publish"
    );
    assert!(
        carried.decode_cursors_for_test().is_empty(),
        "no frontier or rows ride an unvalidated pass"
    );
}

/// A proven generation loss retires the pid's decode cursors at the
/// scan's own lifecycle boundary: the next pass re-scans fresh instead
/// of replaying rows from a dead generation.
#[test]
fn proven_generation_loss_retires_the_pid_cursors() {
    let mut fixture = BracketFixture::new(8, true);
    fixture.fail_generation = true;
    let limits = ScanLimits {
        per_object_bytes: u64::MAX,
        total_bytes: u64::MAX,
    };
    let (outcome, carried) = armed_scan_pass(&mut fixture, limits, RetainedFileFacts::default());
    assert!(
        outcome
            .unwrap()
            .modules()
            .iter()
            .all(|module| module.tables.is_empty()),
        "the generation-lost table does not publish"
    );
    assert!(
        carried.decode_cursors_for_test().is_empty(),
        "a proven generation loss retires the pid's cursors"
    );
}

/// An object absent from the current mappings retires its decode
/// cursor: the fresh maps prove it unmapped, so the stale cursor must
/// not linger in progress totals or replay later.
#[test]
fn unmapped_object_retires_its_decode_cursor() {
    let mut fixture = BracketFixture::new(8, true);
    let limits = ScanLimits {
        per_object_bytes: u64::MAX,
        total_bytes: u64::MAX,
    };
    let (first, carried) = armed_scan_pass(&mut fixture, limits, RetainedFileFacts::default());
    assert_eq!(first.unwrap().modules()[0].tables.len(), 1);
    assert_eq!(
        carried.cursor_counts(),
        CursorCounts {
            cursors: 1,
            unfinished: 0
        }
    );
    let stripped: String = fixture
        .maps_a
        .lines()
        .filter(|line| !line.contains("provider.so"))
        .collect::<Vec<_>>()
        .join("\n")
        + "\n";
    fixture.maps_a = stripped.clone();
    fixture.maps_b = stripped;
    fixture.maps_reads = 0;
    let (_, carried) = armed_scan_pass(&mut fixture, limits, carried);
    assert!(
        carried.decode_cursors_for_test().is_empty(),
        "the unmapped object's cursor retires on the proved maps"
    );
}

/// A refused interface triple is unproven bytes: the sweep must report
/// unfinished so the frontier holds and a later pass retries it with
/// fresh admission. A sweep that reaches loop exit past the refusal
/// would advance the frontier over the triple and lose it forever.
#[test]
fn interface_cardinality_refusal_leaves_the_sweep_unfinished() {
    let maps = parse_maps(
            b"4000-6000 rw-p 00002000 08:01 7 /lib/provider.so\nb000-c000 r--p 00005000 08:01 7 /lib/provider.so\n",
        )
        .unwrap();
    let index = MapIndex::new(&maps).unwrap();
    let key = ObjectKey {
        device: Device { major: 8, minor: 1 },
        inode: 7,
    };
    let tables = [ScannedTable {
        version: (2, 40),
        walk: "full",
        entries: Vec::new(),
        null_entries: Vec::new(),
        unpinned: Vec::new(),
        address: 0x4800,
        file_offset: Some(0x800),
        live_return: false,
        manifest_supported: false,
        extension_impossible: false,
    }];
    let mut snapshot = vec![0u8; 48];
    for (triple, name) in [(0usize, 0xb100u64), (24usize, 0xb200u64)] {
        snapshot[triple..triple + 8].copy_from_slice(&name.to_le_bytes());
        snapshot[triple + 8..triple + 16].copy_from_slice(&0x4800u64.to_le_bytes());
    }
    let mem = tempfile::tempfile().unwrap();
    mem.set_len(0xc000).unwrap();
    {
        use std::os::unix::fs::FileExt as _;
        mem.write_all_at(b"PKCS 11\0", 0xb100).unwrap();
        mem.write_all_at(b"B-UNIQUE\0", 0xb200).unwrap();
    }
    let memory = BracketMemory {
        file: mem,
        log: Default::default(),
        hole: None,
    };
    let limits = || inventory_limits(1 << 20, 1 << 20, 4096, 32768, 4096, 1);
    // Armed: the refusal breaks the sweep at the refused word, so the
    // next pass re-examines exactly what no pass finished.
    let mut armed = CaptureWorkBudget::for_inventory(limits())
        .with_retained_file_facts(RetainedFileFacts::default());
    let window = armed.begin_window(WindowId::new(1), u64::MAX).unwrap();
    let scan = armed.checkpoint(window.clone()).unwrap();
    let mut operation_bytes = 0u64;
    let (found, _) = scan_interfaces_for_layout(
        LinuxLayout::Lp64,
        &snapshot,
        0,
        &memory,
        &tables,
        &index,
        key,
        &mut armed,
        &mut operation_bytes,
        None,
    );
    assert_eq!(found.len(), 1, "one triple admitted under a 1-key ceiling");
    assert_eq!(
        armed.take_iface_swept(),
        (3, false),
        "the refused triple holds the frontier for the next pass"
    );
    armed.finish_scan(scan).unwrap();
    armed.finish_window(window).unwrap();
    // Disarmed (single shot, no next pass): the sweep still examines
    // every triple but reports unfinished, never a clean loop exit.
    let mut bare = CaptureWorkBudget::for_inventory(limits());
    let window = bare.begin_window(WindowId::new(1), u64::MAX).unwrap();
    let scan = bare.checkpoint(window.clone()).unwrap();
    let mut operation_bytes = 0u64;
    let (found, _) = scan_interfaces_for_layout(
        LinuxLayout::Lp64,
        &snapshot,
        0,
        &memory,
        &tables,
        &index,
        key,
        &mut bare,
        &mut operation_bytes,
        None,
    );
    assert_eq!(found.len(), 1);
    assert_eq!(
        bare.take_iface_swept(),
        (4, false),
        "a disarmed sweep examines past the refusal but stays unfinished"
    );
    bare.finish_scan(scan).unwrap();
    bare.finish_window(window).unwrap();
}

/// An anchor-only table split across a pass boundary decodes exactly
/// like a roomy pass: pass one visits the header (direct decode
/// rejects it) and stops before the export anchor; pass two visits
/// the anchor and recovers the header through a bounded lookback
/// instead of skipping it as already examined.
#[test]
fn anchor_only_table_split_across_passes_decodes_like_a_roomy_pass() {
    let maps = mislabelled_fixture_maps();
    let index = MapIndex::new(&maps).unwrap();
    let mut snapshot = vec![0u8; 105 * 8];
    snapshot[..8].copy_from_slice(&0xa5a5_0000_0000_e707u64.to_le_bytes());
    // Nonzero filler in words 1..50 defeats the zero-run skip so the
    // work ceiling can stop between header and anchor; words 51..103
    // stay zero so the anchor decode keeps its proven slot shape.
    for word in snapshot[8..50 * 8].as_chunks_mut::<8>().0 {
        word.copy_from_slice(&0x1500u64.to_le_bytes());
    }
    snapshot[104 * 8..105 * 8].copy_from_slice(&0x1500u64.to_le_bytes());
    let symbols = [(function_name(103).unwrap().to_string(), 0x500)];
    let exports = ObjectExports {
        object: ObjectKey {
            device: Device { major: 8, minor: 1 },
            inode: 7,
        },
        symbols: &symbols,
        getter_present: false,
        witness_fault: false,
    };
    let anchors: BTreeMap<u64, Vec<usize>> = BTreeMap::from([(0x1500u64, vec![103usize])]);
    // Pass one: the prologue's anchors are already cached (zero cost);
    // the ceiling stops the sweep after 26 words (header visited at
    // word 0, anchor at word 104 unvisited). Each filler word costs
    // two charges (sweep plus its anchor attempt, which underflows and
    // is skipped), so 1 + 25 * 2 charges sweep words 0..25.
    let mut first = CaptureWorkBudget::default();
    first.set_work_ceiling_for_test(51);
    first.set_table_resume(0, Some(anchors.clone()));
    let (tables, skipped) = detect_tables_with_clock(
        LinuxLayout::Lp64,
        &snapshot,
        0x7000,
        &index,
        &mut first,
        Some(&exports),
        &[],
        || Some(0),
    );
    assert!(
        tables.is_empty(),
        "the header alone decodes nothing (anchor unvisited)"
    );
    assert!(
        skipped
            .iter()
            .any(|reason| reason.contains(WORK_CEILING_REASON)),
        "pass one stops on its work ceiling: {skipped:?}"
    );
    assert_eq!(
        first.take_table_swept(),
        (26, false),
        "pass one sweeps the header but not the anchor"
    );
    // Pass two resumes at word 26 with the cached anchors.
    let mut second = CaptureWorkBudget::default();
    second.set_table_resume(26, Some(anchors));
    let (tables, skipped) = detect_tables_with_clock(
        LinuxLayout::Lp64,
        &snapshot,
        0x7000,
        &index,
        &mut second,
        Some(&exports),
        &[],
        || Some(0),
    );
    assert!(skipped.is_empty(), "no evidence invented: {skipped:?}");
    let split = tables
        .iter()
        .find(|table| table.address == 0x7000)
        .expect("pass two recovers the header through the visited anchor");
    // The roomy control decodes the same table in one pass.
    let mut roomy = CaptureWorkBudget::default();
    let (tables, _) = detect_tables_with_clock(
        LinuxLayout::Lp64,
        &snapshot,
        0x7000,
        &index,
        &mut roomy,
        Some(&exports),
        &[],
        || Some(0),
    );
    let whole = tables
        .iter()
        .find(|table| table.address == 0x7000)
        .expect("the roomy pass decodes the anchor-only table");
    assert_eq!(
        split, whole,
        "the split decode reconciles exactly with the roomy decode"
    );
}

/// Split-pass table reconciliation mirrors one roomy pass's overlap
/// elimination: exact duplicates collapse, a validated shape
/// outranks an overlapping anchored recovery, same-start pairs
/// coexist (the extension retains additional targets), and
/// interfaces re-link onto the final list (a dropped table's
/// interfaces keep their triple evidence with no table link).
#[test]
fn resumed_table_merge_reconciles_like_a_roomy_pass() {
    let table = |address: u64, walk: &'static str, slots: usize| ScannedTable {
        version: (2, 40),
        walk,
        entries: Vec::new(),
        null_entries: vec!["C_Finalize"; 104][..slots].to_vec(),
        unpinned: Vec::new(),
        address,
        file_offset: Some(address),
        live_return: false,
        manifest_supported: false,
        extension_impossible: false,
    };
    let validated = table(0x4800, "full", 68);
    let overlapped = table(0x4808, "known_prefix", 104);
    let prefix = table(0x5000, "full", 68);
    let extension = table(0x5000, "known_prefix", 104);
    let (tables, index_map) = reconcile_resumed_tables(
        vec![validated.clone(), overlapped, prefix.clone()],
        vec![validated.clone(), extension.clone()],
        LinuxLayout::Lp64,
    );
    let addresses: Vec<u64> = tables.iter().map(|table| table.address).collect();
    assert_eq!(
        addresses,
        vec![0x4800, 0x5000, 0x5000],
        "the validated shape wins its overlap; same-start pairs coexist"
    );
    assert_eq!(tables[1], prefix, "the same-start validated prefix is kept");
    assert_eq!(
        tables[2], extension,
        "the same-start anchored extension is kept alongside it"
    );
    assert_eq!(
        index_map,
        vec![Some(0), None, Some(1), None, Some(2)],
        "kept positions re-link; dropped positions read None"
    );
    let interface = |table: Option<usize>| ScannedInterface {
        index: 0,
        name_class: "other",
        name_lossy: None,
        name_private: None,
        flags: 0,
        table,
    };
    let mut interfaces = vec![interface(Some(1)), interface(Some(0)), interface(Some(9))];
    let merged = merge_resumed_module_tables(
        vec![validated.clone()],
        vec![validated],
        &mut interfaces,
        LinuxLayout::Lp64,
    );
    assert_eq!(merged.len(), 1, "exact duplicates collapse to one table");
    assert_eq!(
        interfaces
            .iter()
            .map(|interface| interface.table)
            .collect::<Vec<_>>(),
        vec![None, Some(0), None],
        "interfaces re-link onto the reconciled list"
    );
}

/// An unfinished snapshot defers the rest of the module to the next
/// pass only when resume is armed; single-shot passes keep the
/// historical traversal and sweep on.
#[test]
fn unfinished_snapshot_defers_only_when_resume_is_armed() {
    let armed = CaptureWorkBudget::default().with_retained_file_facts(RetainedFileFacts::default());
    let bare = CaptureWorkBudget::default();
    assert!(!snapshot_defers_to_next_pass(true, &armed));
    assert!(!snapshot_defers_to_next_pass(true, &bare));
    assert!(snapshot_defers_to_next_pass(false, &armed));
    assert!(
        !snapshot_defers_to_next_pass(false, &bare),
        "single-shot passes keep the historical traversal"
    );
}

/// Advancing a cursor keeps its creation order: progress never moves
/// an object to the tail, so oldest-first resume order survives
/// repeated advances across passes.
#[test]
fn advancing_a_cursor_keeps_its_creation_order() {
    let mut budget =
        CaptureWorkBudget::default().with_retained_file_facts(RetainedFileFacts::default());
    let (key_a, _) = decode_cursor_for_test(7, 9, 100, false, 0);
    let (key_b, _) = decode_cursor_for_test(7, 9, 101, false, 0);
    let no_tables: Vec<ScannedTable> = Vec::new();
    let no_ifaces: Vec<ScannedInterface> = Vec::new();
    let advance = |budget: &mut CaptureWorkBudget, key: Option<DecodeCursorKey>, word: u64| {
        record_module_cursor(
            budget,
            key,
            &[],
            SweepFrontier { snapshot: 0, word },
            SweepFrontier {
                snapshot: 0,
                word: 0,
            },
            None,
            &None,
            &no_tables,
            &no_ifaces,
            &[],
            5,
            0,
            2,
            false,
            &[],
            true,
            false,
        );
    };
    advance(&mut budget, Some(key_a.clone()), 5);
    advance(&mut budget, Some(key_b.clone()), 3);
    advance(&mut budget, Some(key_b.clone()), 8);
    advance(&mut budget, Some(key_a.clone()), 10);
    assert_eq!(
        budget.decode_cursor(&key_a).map(|cursor| cursor.seq),
        Some(0),
        "advancing never re-sequences a valid cursor"
    );
    assert_eq!(
        budget.decode_cursor(&key_b).map(|cursor| cursor.seq),
        Some(1),
        "advancing never re-sequences a valid cursor"
    );
    let maps = parse_maps(
            b"1000-2000 r-xp 00000000 08:01 100 /lib/a.so\n3000-4000 r--p 00000000 08:01 100 /lib/a.so\n5000-6000 r-xp 00000000 08:01 101 /lib/b.so\n7000-8000 r--p 00000000 08:01 101 /lib/b.so\n",
        )
        .unwrap();
    let groups = candidate_groups(&maps);
    let ordered: Vec<u64> = budget
        .order_groups_for_resume(7, Some(9), groups)
        .iter()
        .map(|(key, _)| key.inode)
        .collect();
    assert_eq!(
        ordered,
        vec![100, 101],
        "oldest-first order survives repeated advances"
    );
}

/// Budgets that never carried file facts refuse a full map without
/// scanning for evictable entries; a carried budget still reclaims.
#[test]
fn budgets_without_carried_facts_refuse_without_an_eviction_scan() {
    let file = File::open("/bin/sh").unwrap();
    let pin = pin_of(&file).unwrap();
    let key = |inode| InspectedFileKey {
        device: Device { major: 8, minor: 1 },
        inode,
        pin,
        fd_dev: 7,
    };
    let facts = ElfExportFacts {
        abi: ElfAbi::Lp64,
        exports: vec![("C_GetFunctionList".into(), 7)],
        getter_present: false,
        witness_fault: false,
        rx_segment_proof: RxSegmentProof::CodeOnly,
        rx_data_ranges: Vec::new(),
        excluded_anchor_ranges: Vec::new(),
    };

    let mut capture = CaptureWorkBudget::default();
    for inode in 0..CAPTURE_EXPORT_CACHE_ENTRIES as u64 {
        assert!(capture.note_elf_export_facts(key(inode), facts.clone()));
    }
    assert!(!capture.note_elf_export_facts(key(u64::MAX), facts.clone()));
    assert_eq!(
        capture.eviction_scans_count(),
        0,
        "a budget that never carried file facts keeps the O(1) refusal"
    );
    assert_eq!(
        capture.retained_counts().exports,
        CAPTURE_EXPORT_CACHE_ENTRIES
    );

    // The same refusal shape in a carried budget scans and reclaims,
    // so the guard cannot hide a missing eviction.
    let limits = || inventory_limits(8 << 20, 1 << 20, 4096, 32768, 4096, 512);
    let mut first = CaptureWorkBudget::for_inventory(limits());
    let window = first.begin_window(WindowId::new(1), u64::MAX).unwrap();
    let scan = first.checkpoint(window.clone()).unwrap();
    for inode in 0..4u64 {
        assert!(first.note_elf_export_facts(key(inode), facts.clone()));
    }
    first.finish_scan(scan).unwrap();
    first.finish_window(window).unwrap();
    let carried = first.take_retained_file_facts();
    let mut second = CaptureWorkBudget::for_inventory(limits()).with_retained_file_facts(carried);
    let window = second.begin_window(WindowId::new(1), u64::MAX).unwrap();
    let scan = second.checkpoint(window.clone()).unwrap();
    assert!(second.note_elf_export_facts(key(9), facts));
    assert_eq!(
        second.eviction_scans_count(),
        1,
        "a carried budget does scan for an evictable entry"
    );
    second.finish_scan(scan).unwrap();
    second.finish_window(window).unwrap();
}
#[test]
fn inventory_snapshot_read_charges_the_window_not_collection_work() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("library.so");
    std::fs::copy("/bin/sh", &path).unwrap();
    let file = File::open(&path).unwrap();
    let size = file.metadata().unwrap().len();
    assert!(size > 0);
    let mut budget = CaptureWorkBudget::for_inventory(inventory_limits(
        8 << 20,
        1 << 20,
        4096,
        32768,
        4096,
        512,
    ));
    let charged = std::sync::Arc::new(std::sync::Mutex::new(0u64));
    let counted = std::sync::Arc::clone(&charged);
    budget.set_collection_work(CollectionWork::new(move |units| {
        *counted.lock().unwrap() += units;
        true
    }));
    let window = budget.begin_window(WindowId::new(1), u64::MAX).unwrap();
    let scan = budget.checkpoint(window.clone()).unwrap();
    let snapshot = read_elf_snapshot(&file, &mut budget).unwrap();
    assert_eq!(
        budget.attempted_io_bytes(),
        size,
        "the whole snapshot was read"
    );
    let hook_units = *charged.lock().unwrap();
    assert!(
        hook_units < size.div_ceil(32),
        "snapshot bytes must debit the window, never convert to collection work: \
             {hook_units} hook units for {size} bytes"
    );
    assert_eq!(
        budget.work_units_count(),
        0,
        "snapshot bytes charge the window only"
    );
    let entries = snapshot.table_bounds().table_entries();
    assert!(entries > 0, "the fixture has table entries to charge");
    budget.spend(entries).unwrap();
    assert_eq!(
        budget.work_units_count(),
        entries,
        "parsed entries charge collection work"
    );
    budget.finish_scan(scan).unwrap();
    budget.finish_window(window).unwrap();
}

/// C2: a sparse 2 GiB `.dynsym` refuses as a per-object named gap
/// without draining the pass window: a later object in the same
/// pass still scans, and the repeat rereads nothing.
#[test]
fn inventory_huge_dynsym_is_a_per_object_gap_that_leaves_the_pass_running() {
    let dir = tempfile::tempdir().unwrap();
    let huge_path = dir.path().join("huge-dynsym.so");
    write_sparse_huge_dynsym_elf(&huge_path);
    let small_path = dir.path().join("small.so");
    write_many_phdr_elf(&small_path, 1);
    let huge = File::open(&huge_path).unwrap();
    let small = File::open(&small_path).unwrap();
    assert!(
        crate::discovery::identity::file_inodes_are_unique(&huge)
            && crate::discovery::identity::file_inodes_are_unique(&small),
        "the lane TMPDIR must name one file per (device, inode)"
    );
    let huge_key = object_key_of(&huge);
    let small_key = object_key_of(&small);
    let mut budget = CaptureWorkBudget::for_inventory(inventory_limits(
        64 << 20,
        1 << 20,
        4096,
        32768,
        4096,
        512,
    ));
    let window = budget.begin_window(WindowId::new(1), u64::MAX).unwrap();
    let scan = budget.checkpoint(window.clone()).unwrap();
    let first = provider_facts_for(&huge, huge_key, &[], &mut budget).unwrap_err();
    assert!(
        first.contains("dynamic-symbol table is 2147483648 bytes")
            && first.contains("limit is 67108864"),
        "the oversized span names the whole 64 MiB window, got {first:?}"
    );
    assert!(
        !first.contains("ceiling"),
        "never the pass-wide ceiling, got {first:?}"
    );
    let after_huge = budget.attempted_io_bytes();
    assert!(
        after_huge < 1 << 20,
        "the refused span must not drain the 64 MiB window, charged {after_huge}"
    );
    provider_facts_for(&small, small_key, &[], &mut budget)
        .expect("a later object in the same pass still scans");
    let repeat = provider_facts_for(&huge, huge_key, &[], &mut budget).unwrap_err();
    assert_eq!(repeat, first);
    assert_eq!(
        budget.attempted_io_bytes(),
        after_huge + header_table_bytes(&small),
        "the cached span refusal rereads nothing beyond the small object"
    );
    budget.finish_scan(scan).unwrap();
    budget.finish_window(window).unwrap();
}

/// Sparse ELF64 with pandoc-sized dynamic spans: `.dynsym`
/// 11,497,776 B at offset 4096 linked to `.dynstr` 43,660,724 B,
/// plus a tiny `.shstrtab`. Total spans 55,158,500 B fit a 64 MiB
/// window. Sparse hole, so 4 KiB on disk for a 55 MB file.
fn write_pandoc_sized_dynsym_elf(path: &Path) {
    const DYNSYM_BYTES: u64 = 11_497_776;
    const DYNSTR_BYTES: u64 = 43_660_724;
    const DYNSYM_OFF: u64 = 4096;
    const DYNSTR_OFF: u64 = DYNSYM_OFF + DYNSYM_BYTES;
    const SHSTRTAB_OFF: u64 = 320;
    let mut header = [0u8; 64];
    header[0..4].copy_from_slice(b"\x7fELF");
    header[4] = 2;
    header[5] = 1;
    header[6] = 1;
    header[16..18].copy_from_slice(&3u16.to_le_bytes());
    header[18..20].copy_from_slice(&62u16.to_le_bytes());
    header[20..24].copy_from_slice(&1u32.to_le_bytes());
    header[40..48].copy_from_slice(&64u64.to_le_bytes());
    header[52..54].copy_from_slice(&64u16.to_le_bytes());
    header[54..56].copy_from_slice(&56u16.to_le_bytes());
    header[58..60].copy_from_slice(&64u16.to_le_bytes());
    header[60..62].copy_from_slice(&4u16.to_le_bytes());
    header[62..64].copy_from_slice(&3u16.to_le_bytes());
    let mut shdr1 = [0u8; 64];
    shdr1[4..8].copy_from_slice(&11u32.to_le_bytes());
    shdr1[8..16].copy_from_slice(&2u64.to_le_bytes());
    shdr1[24..32].copy_from_slice(&DYNSYM_OFF.to_le_bytes());
    shdr1[32..40].copy_from_slice(&DYNSYM_BYTES.to_le_bytes());
    shdr1[40..44].copy_from_slice(&2u32.to_le_bytes());
    shdr1[48..56].copy_from_slice(&8u64.to_le_bytes());
    shdr1[56..64].copy_from_slice(&24u64.to_le_bytes());
    let mut shdr2 = [0u8; 64];
    shdr2[4..8].copy_from_slice(&3u32.to_le_bytes());
    shdr2[8..16].copy_from_slice(&2u64.to_le_bytes());
    shdr2[24..32].copy_from_slice(&DYNSTR_OFF.to_le_bytes());
    shdr2[32..40].copy_from_slice(&DYNSTR_BYTES.to_le_bytes());
    shdr2[48..56].copy_from_slice(&1u64.to_le_bytes());
    let mut shdr3 = [0u8; 64];
    shdr3[4..8].copy_from_slice(&3u32.to_le_bytes());
    shdr3[24..32].copy_from_slice(&SHSTRTAB_OFF.to_le_bytes());
    shdr3[32..40].copy_from_slice(&11u64.to_le_bytes());
    shdr3[48..56].copy_from_slice(&1u64.to_le_bytes());
    let file = std::fs::File::create(path).unwrap();
    use std::io::Write as _;
    let mut out = std::io::BufWriter::new(&file);
    out.write_all(&header).unwrap();
    out.write_all(&[0u8; 64]).unwrap();
    out.write_all(&shdr1).unwrap();
    out.write_all(&shdr2).unwrap();
    out.write_all(&shdr3).unwrap();
    out.write_all(b"\0.shstrtab\0").unwrap();
    out.flush().unwrap();
    drop(out);
    file.set_len(DYNSTR_OFF + DYNSTR_BYTES).unwrap();
}

/// Sparse ELF64 with a 2 GiB `.shstrtab` hole (tiny tables, 4 KiB
/// on disk): section 1 is a 16-byte ALLOC PROGBITS, section 2 is
/// the 2 GiB STRTAB the header names as the section-name table.
fn write_sparse_huge_shstrtab_elf(path: &Path) {
    const SHSTRTAB_BYTES: u64 = 2 * 1024 * 1024 * 1024;
    const SHSTRTAB_OFF: u64 = 4096;
    const PROGBITS_OFF: u64 = 256;
    let mut header = [0u8; 64];
    header[0..4].copy_from_slice(b"\x7fELF");
    header[4] = 2;
    header[5] = 1;
    header[6] = 1;
    header[16..18].copy_from_slice(&3u16.to_le_bytes());
    header[18..20].copy_from_slice(&62u16.to_le_bytes());
    header[20..24].copy_from_slice(&1u32.to_le_bytes());
    header[40..48].copy_from_slice(&64u64.to_le_bytes());
    header[52..54].copy_from_slice(&64u16.to_le_bytes());
    header[54..56].copy_from_slice(&56u16.to_le_bytes());
    header[58..60].copy_from_slice(&64u16.to_le_bytes());
    header[60..62].copy_from_slice(&3u16.to_le_bytes());
    header[62..64].copy_from_slice(&2u16.to_le_bytes());
    let mut shdr1 = [0u8; 64];
    shdr1[0..4].copy_from_slice(&1u32.to_le_bytes());
    shdr1[4..8].copy_from_slice(&1u32.to_le_bytes());
    shdr1[8..16].copy_from_slice(&2u64.to_le_bytes());
    shdr1[24..32].copy_from_slice(&PROGBITS_OFF.to_le_bytes());
    shdr1[32..40].copy_from_slice(&16u64.to_le_bytes());
    shdr1[48..56].copy_from_slice(&1u64.to_le_bytes());
    let mut shdr2 = [0u8; 64];
    shdr2[4..8].copy_from_slice(&3u32.to_le_bytes());
    shdr2[24..32].copy_from_slice(&SHSTRTAB_OFF.to_le_bytes());
    shdr2[32..40].copy_from_slice(&SHSTRTAB_BYTES.to_le_bytes());
    shdr2[48..56].copy_from_slice(&1u64.to_le_bytes());
    let file = std::fs::File::create(path).unwrap();
    use std::io::Write as _;
    let mut out = std::io::BufWriter::new(&file);
    out.write_all(&header).unwrap();
    out.write_all(&[0u8; 64]).unwrap();
    out.write_all(&shdr1).unwrap();
    out.write_all(&shdr2).unwrap();
    out.write_all(&[0u8; 16]).unwrap();
    out.flush().unwrap();
    drop(out);
    file.set_len(SHSTRTAB_OFF + SHSTRTAB_BYTES).unwrap();
}

/// fix3: pandoc-sized spans admit in the scan: the 11.5 MB / 43.7 MB
/// spans total 55 MB inside a 64 MiB window, so the file scans and a
/// later object in the same pass still scans.
#[test]
fn inventory_pandoc_sized_spans_admit_in_the_same_pass() {
    let dir = tempfile::tempdir().unwrap();
    let pandoc_path = dir.path().join("pandoc-sized.so");
    write_pandoc_sized_dynsym_elf(&pandoc_path);
    let small_path = dir.path().join("small.so");
    write_many_phdr_elf(&small_path, 1);
    let pandoc = File::open(&pandoc_path).unwrap();
    let small = File::open(&small_path).unwrap();
    assert!(
        crate::discovery::identity::file_inodes_are_unique(&pandoc)
            && crate::discovery::identity::file_inodes_are_unique(&small),
        "the lane TMPDIR must name one file per (device, inode)"
    );
    let pandoc_key = object_key_of(&pandoc);
    let small_key = object_key_of(&small);
    let mut budget = CaptureWorkBudget::for_inventory(inventory_limits(
        64 << 20,
        16 << 20,
        4096,
        32768,
        4096,
        512,
    ));
    let window = budget.begin_window(WindowId::new(1), u64::MAX).unwrap();
    let scan = budget.checkpoint(window.clone()).unwrap();
    provider_facts_for(&pandoc, pandoc_key, &[], &mut budget)
        .expect("pandoc-sized spans must admit in the scan");
    provider_facts_for(&small, small_key, &[], &mut budget)
        .expect("a later object in the same pass still scans");
    assert_eq!(budget.stopped_reason(), None);
    budget.finish_scan(scan).unwrap();
    budget.finish_window(window).unwrap();
}

/// fix4 C1: pandoc-sized spans admit under the production cgroup
/// collection allowance. The 55 MB table walk charges window I/O
/// only (entries via `spend`), never 1 unit per 32 bytes of
/// collection work, so neither the pandoc-sized object nor the
/// next small object stops the pass.
#[test]
fn inventory_pandoc_sized_spans_admit_under_production_collection_allowance() {
    let dir = tempfile::tempdir().unwrap();
    let pandoc_path = dir.path().join("pandoc-sized.so");
    write_pandoc_sized_dynsym_elf(&pandoc_path);
    let small_path = dir.path().join("small.so");
    write_many_phdr_elf(&small_path, 1);
    let pandoc = File::open(&pandoc_path).unwrap();
    let small = File::open(&small_path).unwrap();
    assert!(
        crate::discovery::identity::file_inodes_are_unique(&pandoc)
            && crate::discovery::identity::file_inodes_are_unique(&small),
        "the lane TMPDIR must name one file per (device, inode)"
    );
    let pandoc_key = object_key_of(&pandoc);
    let small_key = object_key_of(&small);
    // Production inventory window (`inventory_config`) and the
    // production cgroup walk allowance (`CgroupWalkLimits::default`).
    let window =
        InventoryWindowLimits::new(INVENTORY_WINDOW_IO_BYTES, 1 << 20, 4096, 32768, 4096).unwrap();
    let retained = InventoryRetainedLimits::new(8192, 32768, 8192, 128, 128, 16 << 20).unwrap();
    let limits = InventoryDiscoveryLimits::new(8 << 20, window, retained).unwrap();
    let mut budget = CaptureWorkBudget::for_inventory(limits);
    let control = crate::scope::inventory_cgroup::CollectionControl::new(None);
    let shared = std::sync::Arc::new(std::sync::Mutex::new(
        crate::scope::inventory_cgroup::CgroupWalkBudget::new(
            crate::scope::inventory_cgroup::CgroupWalkLimits::default(),
        ),
    ));
    let checked = control.clone();
    let charged = std::sync::Arc::clone(&shared);
    budget.set_collection_work(CollectionWork::new(move |units| {
        let units = usize::try_from(units).unwrap_or(usize::MAX);
        charged.lock().unwrap().charge_work(&checked, units).is_ok()
    }));
    assert!(
        budget.has_collection_work(),
        "the twin must install the production collection hook"
    );
    let window_token = budget.begin_window(WindowId::new(1), u64::MAX).unwrap();
    let scan = budget.checkpoint(window_token.clone()).unwrap();
    provider_facts_for(&pandoc, pandoc_key, &[], &mut budget)
        .expect("pandoc-sized spans must admit under the production collection allowance");
    provider_facts_for(&small, small_key, &[], &mut budget)
        .expect("a later object still scans under the production collection allowance");
    assert_eq!(budget.stopped_reason(), None);
    let used = shared.lock().unwrap().used.units;
    assert!(
        used < (1 << 20),
        "the table walk must not exhaust the 1 MiB collection allowance, used {used}"
    );
    budget.finish_scan(scan).unwrap();
    budget.finish_window(window_token).unwrap();
}

/// fix3: a 2 GiB sparse `.shstrtab` next to a real library leaves
/// the pass running: both the crafted file and the real library
/// scan in the same window without tripping the I/O ceiling.
#[test]
fn inventory_huge_shstrtab_leaves_the_pass_running() {
    let dir = tempfile::tempdir().unwrap();
    let crafted_path = dir.path().join("huge-shstrtab.so");
    write_sparse_huge_shstrtab_elf(&crafted_path);
    let library_path = dir.path().join("real-library.so");
    std::fs::copy("/bin/sh", &library_path).unwrap();
    let crafted = File::open(&crafted_path).unwrap();
    let library = File::open(&library_path).unwrap();
    assert!(
        crate::discovery::identity::file_inodes_are_unique(&crafted)
            && crate::discovery::identity::file_inodes_are_unique(&library),
        "the lane TMPDIR must name one file per (device, inode)"
    );
    let crafted_key = object_key_of(&crafted);
    let library_key = object_key_of(&library);
    let mut budget = CaptureWorkBudget::for_inventory(inventory_limits(
        64 << 20,
        1 << 20,
        4096,
        32768,
        4096,
        512,
    ));
    let window = budget.begin_window(WindowId::new(1), u64::MAX).unwrap();
    let scan = budget.checkpoint(window.clone()).unwrap();
    provider_facts_for(&crafted, crafted_key, &[], &mut budget)
        .expect("the crafted shstrtab file must scan without draining");
    provider_facts_for(&library, library_key, &[], &mut budget)
        .expect("the real library still scans in the same pass");
    assert_eq!(budget.stopped_reason(), None);
    assert!(
        budget.attempted_io_bytes() < (64 << 20),
        "the window must not drain, charged {}",
        budget.attempted_io_bytes()
    );
    budget.finish_scan(scan).unwrap();
    budget.finish_window(window).unwrap();
}

/// A budget with a 1 MiB per-object allowance under an 8 MiB
/// window: per-object shortfalls name themselves while the window
/// still admits.
fn small_object_inventory_limits() -> InventoryDiscoveryLimits {
    let window = InventoryWindowLimits::new(8 << 20, 1 << 20, 4096, 32768, 4096).unwrap();
    let retained = InventoryRetainedLimits::new(512, 512, 512, 4, 4, 64 * 1024).unwrap();
    InventoryDiscoveryLimits::new(1 << 20, window, retained).unwrap()
}

/// Important-2: a spent per-object allowance with window room left
/// refuses reads without stopping the pass; only a spent window
/// stops it.
#[test]
fn per_object_shortfall_refuses_reads_without_stopping_the_pass() {
    let mut budget = CaptureWorkBudget::for_inventory(small_object_inventory_limits());
    let token = budget.begin_window(WindowId::new(1), u64::MAX).unwrap();
    let scan = budget.checkpoint(token.clone()).unwrap();
    assert_eq!(
        budget.allowed_io(1 << 20, 5),
        0,
        "the per-object leg is spent"
    );
    assert_eq!(
        budget.stopped_reason(),
        None,
        "a per-object shortfall stops nothing"
    );
    assert_eq!(budget.allowed_io(0, 5), 5, "window room still admits");
    budget.record_io(8 << 20);
    assert_eq!(budget.allowed_io(0, 5), 0, "the window is spent");
    assert_eq!(
        budget.stopped_reason(),
        Some(IO_CEILING_REASON),
        "a spent window still stops the pass"
    );
    budget.finish_scan(scan).unwrap();
    budget.finish_window(token).unwrap();
}

/// Important-2: a snapshot past the per-object allowance names the
/// per-object shortfall and leaves the pass running.
#[test]
fn snapshot_past_the_per_object_allowance_names_it_without_stopping() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("two-mb.so");
    std::fs::copy("/bin/sh", &path).unwrap();
    std::fs::OpenOptions::new()
        .write(true)
        .open(&path)
        .unwrap()
        .set_len(2 << 20)
        .unwrap();
    let file = File::open(&path).unwrap();
    let mut budget = CaptureWorkBudget::for_inventory(small_object_inventory_limits());
    let token = budget.begin_window(WindowId::new(1), u64::MAX).unwrap();
    let scan = budget.checkpoint(token.clone()).unwrap();
    let error = read_elf_snapshot(&file, &mut budget).unwrap_err();
    assert!(
        error.contains("per-object I/O allowance reached"),
        "got {error:?}"
    );
    assert_eq!(budget.stopped_reason(), None);
    budget.finish_scan(scan).unwrap();
    budget.finish_window(token).unwrap();
}

/// Important-2: a memory mapping past the per-object allowance
/// reports the per-object shortfall without stopping the pass.
#[test]
fn mapping_past_the_per_object_allowance_names_it_without_stopping() {
    let file = tempfile::NamedTempFile::new().unwrap();
    std::fs::write(file.path(), vec![7u8; 2 << 20]).unwrap();
    let mem = File::open(file.path()).unwrap();
    let entry = &parse_maps(b"0-200000 rw-p 00000000 08:01 7 /lib/provider.so\n").unwrap()[0];
    let mut budget = CaptureWorkBudget::for_inventory(small_object_inventory_limits());
    let token = budget.begin_window(WindowId::new(1), u64::MAX).unwrap();
    let scan = budget.checkpoint(token.clone()).unwrap();
    let mut operation_bytes = 0u64;
    let (bytes, short, exhausted) = read_mapping(&mem, entry, &mut budget, &mut operation_bytes);
    assert_eq!(
        bytes.len(),
        1 << 20,
        "the per-object allowance bounds one mapping"
    );
    assert!(exhausted);
    assert!(
        short
            .as_deref()
            .unwrap_or("")
            .contains("per-object I/O allowance reached"),
        "got {short:?}"
    );
    assert_eq!(budget.stopped_reason(), None);
    budget.finish_scan(scan).unwrap();
    budget.finish_window(token).unwrap();
}

#[test]
fn production_inventory_window_fits_a_measured_real_world_closure() {
    // The trivial nodata harness maps 16.3 MiB of sub-8-MiB objects on
    // Fedora (14.8 MiB on dev) plus ~1 MiB of provider pin and snapshot
    // reads; a 16 MiB production window trips from pass 0 there and the
    // cell attaches zero endpoints. The production window must admit an
    // 18 MiB closure of distinct small ELFs through the real
    // export-facts debit path. Floor only: the window may be raised,
    // never lowered below the measured need.
    //
    // v0.8.0: the debit is the post-read structural table charge, not
    // the retired full-length reservation (a full-length debit cannot
    // both fit the window and examine large files). The floor stands:
    // the closure's tables must still fit the production window.
    const MEASURED_NEED_BYTES: u64 = 18 * 1024 * 1024;
    const {
        assert!(INVENTORY_WINDOW_IO_BYTES >= 18 * 1024 * 1024);
    }
    let per_file = File::open("/bin/sh").unwrap().metadata().unwrap().len();
    assert!(per_file > 0 && per_file < 8 * 1024 * 1024);
    let dir = tempfile::tempdir().unwrap();
    let count = usize::try_from(MEASURED_NEED_BYTES.div_ceil(per_file)).unwrap();
    let mut files = Vec::with_capacity(count);
    for index in 0..count {
        let path = dir.path().join(format!("closure-{index}.so"));
        std::fs::copy("/bin/sh", &path).unwrap();
        files.push(File::open(&path).unwrap());
    }
    let total = per_file * count as u64;
    assert!(total >= MEASURED_NEED_BYTES);
    let window =
        InventoryWindowLimits::new(INVENTORY_WINDOW_IO_BYTES, 1 << 20, 4096, 32768, 4096).unwrap();
    let retained = InventoryRetainedLimits::new(8192, 32768, 8192, 128, 128, 16 << 20).unwrap();
    let limits = InventoryDiscoveryLimits::new(8 << 20, window, retained).unwrap();
    let mut budget = CaptureWorkBudget::for_inventory(limits);
    let token = budget.begin_window(WindowId::new(1), u64::MAX).unwrap();
    let scan = budget.checkpoint(token.clone()).unwrap();
    let wanted = ["C_GetFunctionList"];
    for file in &files {
        read_raw_scan_facts_budgeted(file, &wanted, &mut budget).unwrap();
    }
    assert_eq!(budget.stopped_reason(), None);
    let charged = budget.attempted_io_bytes();
    assert!(
        charged > 0 && charged < total,
        "structural charge {charged} must sit between 0 and the {total}-byte closure"
    );
    assert!(
        charged <= INVENTORY_WINDOW_IO_BYTES,
        "the closure's tables must fit the production window: {charged}"
    );
    budget.finish_scan(scan).unwrap();
    budget.finish_window(token).unwrap();
}

/// A scan-IO double that serves canned maps bytes but never stashes
/// a cold member: the default `note_cold_member` (drop) and
/// `cold_member_for` (`None`) are exactly the shape every scripted
/// fixture IO has.
struct NoStashScriptedIo {
    maps: Vec<u8>,
}

impl ScanIo for NoStashScriptedIo {
    type Memory = File;

    fn open_maps(
        &mut self,
        _view: &ProcessView,
        _budget: &mut CaptureWorkBudget,
    ) -> std::io::Result<Box<dyn Read>> {
        Ok(Box::new(std::io::Cursor::new(self.maps.clone())))
    }

    fn open_mem(
        &mut self,
        _view: &ProcessView,
        _: &mut CaptureWorkBudget,
    ) -> std::io::Result<File> {
        Err(std::io::Error::other("scripted IO serves no mem"))
    }

    fn final_generation(
        &mut self,
        _view: &ProcessView,
        _: &mut CaptureWorkBudget,
    ) -> Result<(), String> {
        Ok(())
    }
}

/// The raw-clone survivor for the scan cold-route twin: reports one
/// readiness byte over the pipe (whose write end arrives as the
/// argument) after arming, then parks in `pause()`. Raw syscalls
/// only (it runs on a COW-inherited stack).
extern "C" fn pause_survivor_main(arg: *mut std::ffi::c_void) -> libc::c_int {
    // Parent-death guard (same body as
    // `crate::fixture_guard::DieWithParent`, with the owner from the
    // pre-fork store): a test that dies abruptly must not strand the
    // parking survivor. Async-signal-safe: atomic load, prctl, getppid.
    let owner = crate::fixture_guard::SURVIVOR_OWNER_PID.load(std::sync::atomic::Ordering::Acquire);
    unsafe {
        if libc::prctl(libc::PR_SET_PDEATHSIG, libc::SIGKILL as libc::c_ulong) != 0 {
            libc::_exit(127);
        }
        if libc::getppid() != owner as libc::pid_t {
            libc::_exit(127);
        }
    }
    // Readiness: the spawner returns only after this write, so a
    // returned group is always armed. Without it, the spawner thread
    // can exit before the survivor arms, and the `getppid` recheck
    // cannot observe thread death, so the survivor misses its death
    // signal and keeps the group alive forever.
    let wfd = arg as usize as libc::c_int;
    let byte = [1u8; 1];
    // SAFETY: writing the stack byte to the pipe.
    let wrote = unsafe { libc::write(wfd, byte.as_ptr().cast(), byte.len()) };
    if wrote != byte.len() as isize {
        unsafe {
            libc::syscall(libc::SYS_exit, 1);
        }
    }
    // SAFETY: the readiness byte was reported; the write end served
    // its single byte.
    unsafe {
        libc::close(wfd);
    }
    loop {
        // SAFETY: `pause()` takes no arguments and only returns on a signal.
        unsafe {
            libc::pause();
        }
    }
}

/// A warm view of a group whose leader the test then turns into a
/// zombie with one live survivor: the forked child blocks on a go
/// pipe so the parent opens the view while the leader lives, then
/// the child raw-clones one survivor and exits its leader thread.
/// Killed and reaped on drop. The stack box stays alive here
/// because the survivor runs on the child's copy of it for the
/// survivor's whole life.
struct WarmZombieView {
    view: ProcessView,
    tgid: u32,
    _stack: Box<[u8; 65536]>,
}

impl WarmZombieView {
    fn spawn() -> Self {
        let mut stack = Box::new([0u8; 65536]);
        let top = stack.as_mut_ptr_range().end as *mut std::ffi::c_void;
        let mut go = [0; 2];
        // SAFETY: a valid two-element array for pipe2.
        assert_eq!(unsafe { libc::pipe2(go.as_mut_ptr(), libc::O_CLOEXEC) }, 0);
        let mut ready = [0; 2];
        // SAFETY: a valid two-element array for pipe2.
        assert_eq!(
            unsafe { libc::pipe2(ready.as_mut_ptr(), libc::O_CLOEXEC) },
            0
        );
        // SAFETY: the child only closes one end, reads one go byte,
        // clones, and exits its leader thread; no allocator, no
        // pthread, no locks.
        // The survivor's parent-death owner, stored before the fork
        // it inherits (see `SURVIVOR_OWNER_PID`).
        crate::fixture_guard::SURVIVOR_OWNER_PID
            .store(std::process::id(), std::sync::atomic::Ordering::Release);
        let pid = unsafe { libc::fork() };
        assert!(pid >= 0, "warm-view fork failed");
        if pid == 0 {
            unsafe {
                libc::close(go[1]);
                libc::close(ready[0]);
                let mut byte = [0u8; 1];
                let got = libc::read(go[0], byte.as_mut_ptr().cast(), byte.len());
                if got != byte.len() as isize {
                    libc::_exit(1);
                }
                const FLAGS: libc::c_int = libc::CLONE_VM
                    | libc::CLONE_FS
                    | libc::CLONE_FILES
                    | libc::CLONE_SIGHAND
                    | libc::CLONE_THREAD
                    | libc::CLONE_SYSVSEM;
                let cloned = libc::clone(
                    pause_survivor_main,
                    top,
                    FLAGS,
                    ready[1] as isize as *mut std::ffi::c_void,
                );
                if cloned < 0 {
                    libc::_exit(1);
                }
                // The main thread exits alone; the survivor keeps the group.
                libc::syscall(libc::SYS_exit, 0);
                libc::_exit(0);
            }
        }
        // SAFETY: the parent keeps the write end and closes its read
        // copy, so the child reads EOF (never hangs) if the parent dies.
        unsafe {
            libc::close(go[0]);
            libc::close(ready[1]);
        }
        let tgid = pid as u32;
        let view =
            ProcessView::open(ProcessViewId(7501), tgid).expect("a warm view opens while alive");
        // Release the child only after the view pins the live leader.
        let byte = [1u8; 1];
        // SAFETY: writing one byte to the owned pipe.
        let wrote = unsafe { libc::write(go[1], byte.as_ptr().cast(), byte.len()) };
        assert_eq!(wrote, byte.len() as isize, "the go byte releases the child");
        // SAFETY: the write end served its single write.
        unsafe {
            libc::close(go[1]);
        }
        // The survivor reports readiness after arming: one byte proves
        // this returns only an armed group (a survivor that died first
        // closes its ends, so a short read ends as EOF, never a hang).
        let mut armed = [0u8; 1];
        loop {
            // SAFETY: `read` into the live stack buffer.
            let got = unsafe { libc::read(ready[0], armed.as_mut_ptr().cast(), armed.len()) };
            if got == armed.len() as isize {
                break;
            }
            if got == 0 {
                panic!("the survivor died before reporting readiness");
            }
            if got < 0 {
                let error = std::io::Error::last_os_error();
                if error.raw_os_error() == Some(libc::EINTR) {
                    continue;
                }
                panic!("survivor readiness read failed: {error}");
            }
        }
        // SAFETY: the readiness byte was consumed; the read end served
        // its single byte.
        unsafe {
            libc::close(ready[0]);
        }
        let deadline = std::time::Instant::now() + std::time::Duration::from_secs(10);
        while !crate::process::process_is_zombie(tgid) {
            assert!(
                std::time::Instant::now() < deadline,
                "leader {tgid} never reached zombie state"
            );
            std::thread::sleep(std::time::Duration::from_millis(2));
        }
        Self {
            view,
            tgid,
            _stack: stack,
        }
    }
}

impl Drop for WarmZombieView {
    fn drop(&mut self) {
        unsafe {
            // SIGKILL to the TGID stops the survivor; the leader is dead.
            libc::kill(self.tgid as libc::pid_t, libc::SIGKILL);
            let mut status = 0;
            while libc::waitpid(self.tgid as libc::pid_t, &mut status, 0) < 0 {
                let err = std::io::Error::last_os_error().raw_os_error();
                if err == Some(libc::ECHILD) {
                    break;
                }
                assert_eq!(err, Some(libc::EINTR));
            }
        }
    }
}

/// A warm zombie view must die with its spawner: without the
/// survivor's parent-death arm the parked survivor keeps the group
/// alive forever once its spawner is gone. A helper thread plays
/// the spawner; only the arm can kill the forgotten group.
#[test]
fn warm_zombie_view_dies_with_spawning_thread() {
    let recorded = std::thread::spawn(|| {
        let warm = WarmZombieView::spawn();
        let start = crate::process::process_start_time(warm.tgid)
            .expect("the group leader has a start time");
        let recorded = vec![(warm.tgid, start)];
        std::mem::forget(warm);
        recorded
    })
    .join()
    .expect("the spawner thread joins");
    let survivors =
        crate::fixture_guard::poll_descendants_gone(&recorded, std::time::Duration::from_secs(2));
    crate::fixture_guard::cleanup_descendants(&recorded);
    assert!(
        survivors.is_empty(),
        "the warm zombie view {recorded:?} outlived its spawner"
    );
}

/// A scripted IO never mints a real cold member: with a warm view
/// of a real zombie-with-survivor group, the cold attempt keeps the
/// exited outcome (`None`) and spends no mint budget. Control: the
/// production IO on the same view DOES mint, proving the group is
/// cold-admittable (so the `None` above is the gate, not a dead group).
#[test]
fn scripted_scan_io_never_mints_cold_member_for_real_zombie() {
    let warm = WarmZombieView::spawn();
    let mut scripted = NoStashScriptedIo {
        maps: b"00400000-00401000 r-xp 00000000 08:01 1234 /bin/true\n".to_vec(),
    };
    let mut budget = CaptureWorkBudget::default();
    assert!(
        acquire_cold_survivor_maps(&warm.view, &mut budget, &mut scripted).is_none(),
        "a scripted IO keeps the exited outcome for a real zombie with a survivor"
    );
    assert_eq!(
        budget.work_units_count(),
        0,
        "a scripted IO spends no mint budget"
    );
    let mut production = ProcScanIo {
        cold: None,
        witness_used: 0,
    };
    let mut control_budget = CaptureWorkBudget::default();
    let maps = acquire_cold_survivor_maps(&warm.view, &mut control_budget, &mut production)
        .expect("the production IO mints the same group's survivor");
    assert!(!maps.is_empty(), "the control serves real survivor maps");
}

/// The deep-scan guard must not join a stale lower mapping whose
/// `(dev, ino)` equals the held upper file (R-41). These tests pin the
/// production contract: an overlay-held, `(dev, ino)`-equal caller
/// range requires a kernel original-file verdict, and anything but a
/// same-file verdict refuses with the finite gap
/// `original_file_unproven` — never a join.
const K1_RED_OVERLAY_MAGIC: u64 = p11scope_manifest::identity::OVERLAYFS_SUPER_MAGIC;
const K1_RED_EXT4_MAGIC: u64 = 0xef53;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum K1RedVerdict {
    SameFile,
    OtherFile,
    Unavailable,
    BindingFailed,
}

struct K1RedIo {
    reads: std::collections::BTreeMap<(u64, u64), crate::discovery::identity::FileIdentity>,
    batch_calls: Vec<Vec<(u64, u64)>>,
    short_batch: bool,
    held_magic: Option<u64>,
    witness: std::collections::VecDeque<K1RedVerdict>,
    prove_calls: usize,
    witness_used: u32,
    witness_max: u32,
    diagnosed: Option<WitnessOutcome>,
}

impl K1RedIo {
    fn overlay(
        reads: std::collections::BTreeMap<(u64, u64), crate::discovery::identity::FileIdentity>,
    ) -> Self {
        Self {
            reads,
            batch_calls: Vec::new(),
            short_batch: false,
            held_magic: Some(K1_RED_OVERLAY_MAGIC),
            witness: std::collections::VecDeque::new(),
            prove_calls: 0,
            witness_used: 0,
            witness_max: 8,
            diagnosed: None,
        }
    }

    fn ext4(
        reads: std::collections::BTreeMap<(u64, u64), crate::discovery::identity::FileIdentity>,
    ) -> Self {
        Self {
            reads,
            batch_calls: Vec::new(),
            short_batch: false,
            held_magic: Some(K1_RED_EXT4_MAGIC),
            witness: std::collections::VecDeque::new(),
            prove_calls: 0,
            witness_used: 0,
            witness_max: 8,
            diagnosed: None,
        }
    }

    fn script_same_file(&mut self) {
        self.witness.push_back(K1RedVerdict::SameFile);
    }

    fn script_other_file(&mut self) {
        self.witness.push_back(K1RedVerdict::OtherFile);
    }

    fn script_unavailable(&mut self) {
        self.witness.push_back(K1RedVerdict::Unavailable);
    }

    fn script_binding_failed(&mut self) {
        self.witness.push_back(K1RedVerdict::BindingFailed);
    }

    fn script_diagnosed(&mut self, outcome: WitnessOutcome) {
        self.diagnosed = Some(outcome);
    }

    fn exhaust(&mut self) {
        self.witness_used = self.witness_max;
    }

    /// Drop the last verdict from the next batch: a faulty IO
    /// shape the guard must refuse, never silently truncate.
    fn truncate_batch(&mut self) {
        self.short_batch = true;
    }
}

impl ScanIo for K1RedIo {
    type Memory = std::fs::File;

    fn open_maps(
        &mut self,
        _: &ProcessView,
        _: &mut CaptureWorkBudget,
    ) -> std::io::Result<Box<dyn std::io::Read>> {
        panic!("the guard never opens maps")
    }

    fn open_mem(
        &mut self,
        _: &ProcessView,
        _: &mut CaptureWorkBudget,
    ) -> std::io::Result<Self::Memory> {
        panic!("the guard never opens memory")
    }

    fn final_generation(
        &mut self,
        _: &ProcessView,
        _: &mut CaptureWorkBudget,
    ) -> Result<(), String> {
        panic!("the guard never checks the final generation")
    }

    fn range_identity(
        &mut self,
        _: &ProcessView,
        start: u64,
        end: u64,
        _: &mut CaptureWorkBudget,
    ) -> Result<std::io::Result<crate::discovery::identity::FileIdentity>, String> {
        Ok(self
            .reads
            .get(&(start, end))
            .copied()
            .ok_or_else(|| std::io::Error::from(std::io::ErrorKind::NotFound)))
    }

    fn range_identities(
        &mut self,
        view: &ProcessView,
        ranges: &[(u64, u64)],
        budget: &mut CaptureWorkBudget,
    ) -> Result<Vec<std::io::Result<crate::discovery::identity::FileIdentity>>, String> {
        self.batch_calls.push(ranges.to_vec());
        let mut verdicts: Vec<std::io::Result<crate::discovery::identity::FileIdentity>> = ranges
            .iter()
            .map(|&(start, end)| self.range_identity(view, start, end, budget))
            .collect::<Result<_, _>>()?;
        if self.short_batch {
            verdicts.pop();
        }
        Ok(verdicts)
    }

    fn prove_original_file(
        &mut self,
        _: &ProcessView,
        _: &std::fs::File,
        _: &MappedFile,
        _: ObjectKey,
        range: (u64, u64),
        _: &mut CaptureWorkBudget,
    ) -> WitnessVerdict {
        if self.witness_used >= self.witness_max {
            return WitnessVerdict::Failed(WitnessFailure::BudgetExhausted);
        }
        self.prove_calls += 1;
        self.witness_used += 1;
        let _ = range;
        match self
            .witness
            .pop_front()
            .expect("scripted witness queried past its script")
        {
            K1RedVerdict::SameFile => WitnessVerdict::SameFile,
            K1RedVerdict::OtherFile => WitnessVerdict::OtherFile,
            K1RedVerdict::Unavailable => WitnessVerdict::Failed(WitnessFailure::Unavailable),
            K1RedVerdict::BindingFailed => {
                WitnessVerdict::Failed(WitnessFailure::AnchorBindingFailed)
            }
        }
    }

    fn prove_original_file_diagnosed(
        &mut self,
        view: &ProcessView,
        file: &std::fs::File,
        held: &MappedFile,
        key: ObjectKey,
        range: (u64, u64),
        budget: &mut CaptureWorkBudget,
    ) -> WitnessOutcome {
        if let Some(outcome) = self.diagnosed.take() {
            self.prove_calls += 1;
            self.witness_used += 1;
            return outcome;
        }
        let verdict = self.prove_original_file(view, file, held, key, range, budget);
        WitnessOutcome {
            verdict,
            diagnosis: None,
        }
    }
}

/// Scripted IO for the copy-up fallback twins: verdicts served
/// from a queue under a scripted witness budget, candidates and
/// opens scripted by path (a missing open is unopenable).
struct CopyUpScriptIo {
    verdicts: std::collections::VecDeque<WitnessVerdict>,
    outcomes: std::collections::VecDeque<WitnessOutcome>,
    prove_calls: usize,
    witness_used: u32,
    witness_max: u32,
    candidates: Vec<std::path::PathBuf>,
    candidates_err: Option<String>,
    opens: std::collections::BTreeMap<std::path::PathBuf, std::fs::File>,
    opened: Vec<std::path::PathBuf>,
    held: MappedFile,
}

impl CopyUpScriptIo {
    fn scripted(verdicts: Vec<WitnessVerdict>, candidates: Vec<std::path::PathBuf>) -> Self {
        Self {
            verdicts: verdicts.into(),
            outcomes: std::collections::VecDeque::new(),
            prove_calls: 0,
            witness_used: 0,
            witness_max: 8,
            candidates,
            candidates_err: None,
            opens: std::collections::BTreeMap::new(),
            opened: Vec::new(),
            held: MappedFile {
                identity: crate::discovery::identity::FileIdentity { dev: 9, ino: 9 },
                fs_magic: None,
            },
        }
    }

    fn serve(&mut self, candidate: &std::path::Path, file: std::fs::File) {
        self.opens.insert(candidate.to_path_buf(), file);
    }

    /// Fail the next lower-candidates enumeration with `error`
    /// (a mount-table read failure, never "no candidates").
    fn fail_candidates(&mut self, error: String) {
        self.candidates_err = Some(error);
    }

    fn exhaust(&mut self) {
        self.witness_used = self.witness_max;
    }

    fn script_outcome(&mut self, outcome: WitnessOutcome) {
        self.outcomes.push_back(outcome);
    }
}

impl ScanIo for CopyUpScriptIo {
    type Memory = std::fs::File;

    fn open_maps(
        &mut self,
        _: &ProcessView,
        _: &mut CaptureWorkBudget,
    ) -> std::io::Result<Box<dyn std::io::Read>> {
        panic!("the join never opens maps")
    }

    fn open_mem(
        &mut self,
        _: &ProcessView,
        _: &mut CaptureWorkBudget,
    ) -> std::io::Result<Self::Memory> {
        panic!("the join never opens memory")
    }

    fn final_generation(
        &mut self,
        _: &ProcessView,
        _: &mut CaptureWorkBudget,
    ) -> Result<(), String> {
        panic!("the join never checks the final generation")
    }

    fn range_identity(
        &mut self,
        _: &ProcessView,
        _: u64,
        _: u64,
        _: &mut CaptureWorkBudget,
    ) -> Result<std::io::Result<crate::discovery::identity::FileIdentity>, String> {
        panic!("the join never reads range identity")
    }

    fn prove_original_file(
        &mut self,
        _: &ProcessView,
        _: &std::fs::File,
        _: &MappedFile,
        _: ObjectKey,
        _: (u64, u64),
        _: &mut CaptureWorkBudget,
    ) -> WitnessVerdict {
        if self.witness_used >= self.witness_max {
            return WitnessVerdict::Failed(WitnessFailure::BudgetExhausted);
        }
        self.prove_calls += 1;
        self.witness_used += 1;
        self.verdicts
            .pop_front()
            .expect("scripted witness queried past its script")
    }

    fn prove_original_file_diagnosed(
        &mut self,
        view: &ProcessView,
        file: &std::fs::File,
        held: &MappedFile,
        key: ObjectKey,
        range: (u64, u64),
        budget: &mut CaptureWorkBudget,
    ) -> WitnessOutcome {
        // Scripted diagnosed outcomes serve queries past the
        // scripted verdicts (a missing verdict past them is a
        // harness bug, not a witness query).
        if self.verdicts.is_empty()
            && let Some(outcome) = self.outcomes.pop_front()
        {
            if self.witness_used >= self.witness_max {
                return WitnessOutcome {
                    verdict: WitnessVerdict::Failed(WitnessFailure::BudgetExhausted),
                    diagnosis: None,
                };
            }
            self.prove_calls += 1;
            self.witness_used += 1;
            return outcome;
        }
        WitnessOutcome {
            verdict: self.prove_original_file(view, file, held, key, range, budget),
            diagnosis: None,
        }
    }

    fn held_identity(&mut self, _: &std::fs::File) -> Option<MappedFile> {
        Some(self.held)
    }

    fn lower_candidates(
        &mut self,
        _: &ProcessView,
        _: &Path,
        _: &mut CaptureWorkBudget,
    ) -> Result<Vec<PathBuf>, String> {
        if let Some(error) = &self.candidates_err {
            return Err(error.clone());
        }
        Ok(self.candidates.clone())
    }

    fn open_lower_candidate(
        &mut self,
        _: &ProcessView,
        candidate: &Path,
        _: &mut CaptureWorkBudget,
    ) -> Result<File, String> {
        self.opened.push(candidate.to_path_buf());
        self.opens
            .get(candidate)
            .and_then(|file| file.try_clone().ok())
            .ok_or_else(|| format!("cannot open lower candidate {}", candidate.display()))
    }
}

fn copyup_script_key() -> ObjectKey {
    ObjectKey {
        device: Device {
            major: 0,
            minor: 42,
        },
        inode: 7,
    }
}

fn run_copyup_join(io: &mut CopyUpScriptIo, merged: &Path) -> Result<CopyUpJoin, String> {
    let view = ProcessView::open(crate::process::ProcessViewId(1), std::process::id()).unwrap();
    let mut budget = CaptureWorkBudget::default();
    let file = std::fs::File::open("/dev/null").unwrap();
    let held = MappedFile {
        identity: crate::discovery::identity::FileIdentity { dev: 42, ino: 7 },
        fs_magic: Some(K1_RED_OVERLAY_MAGIC),
    };
    witness_join_with_copyup(
        io,
        &view,
        &file,
        &held,
        copyup_script_key(),
        (0x1000, 0x2000),
        merged,
        &mut budget,
    )
}

#[test]
fn copyup_fallback_first_same_file_wins() {
    let dir = tempfile::tempdir().unwrap();
    let lower0 = dir.path().join("lower0.so");
    let lower1 = dir.path().join("lower1.so");
    std::fs::write(&lower0, b"lower-zero").unwrap();
    std::fs::write(&lower1, b"lower-one").unwrap();
    let mut io = CopyUpScriptIo::scripted(
        vec![
            WitnessVerdict::OtherFile,
            WitnessVerdict::OtherFile,
            WitnessVerdict::SameFile,
        ],
        vec![lower0.clone(), lower1.clone()],
    );
    io.serve(&lower0, std::fs::File::open(&lower0).unwrap());
    io.serve(&lower1, std::fs::File::open(&lower1).unwrap());
    let proof = match run_copyup_join(&mut io, Path::new("/mnt/merged/lib.so")) {
        Ok(CopyUpJoin::LowerProven(proof)) => proof,
        other => panic!("the second lower candidate proves: {other:?}"),
    };
    assert_eq!(proof.candidate, 1, "the proof carries the winning index");
    assert_eq!(proof.mapped, io.held, "the proof carries the lower held");
    assert_eq!(io.prove_calls, 3, "held plus two lower queries");
    assert_eq!(io.opened, vec![lower0, lower1], "candidates open in order");
}

#[test]
fn copyup_fallback_held_same_file_skips_candidates() {
    let mut io = CopyUpScriptIo::scripted(
        vec![WitnessVerdict::SameFile],
        vec![PathBuf::from("/lower/lib.so")],
    );
    match run_copyup_join(&mut io, Path::new("/mnt/merged/lib.so")) {
        Ok(CopyUpJoin::Held) => {}
        other => panic!("the held file joins without a fallback: {other:?}"),
    }
    assert_eq!(io.prove_calls, 1, "only the held query runs");
    assert!(io.opened.is_empty(), "no candidate opens");
}

/// Lower-candidate consumer twin (finding 2): a mount-table read
/// failure while enumerating lower candidates is an error with its
/// exact text — never an empty list. A budget stop therefore reaches
/// the scan as the stop it is, not as "no lower candidates".
#[test]
fn lower_candidates_propagates_a_mount_table_stop() {
    let view = ProcessView::open(crate::process::ProcessViewId(31), std::process::id()).unwrap();
    let mut io = ProcScanIo::new();
    let mut budget = CaptureWorkBudget::with_work_ceiling(1);
    assert!(budget.charge(1));
    let error = io
        .lower_candidates(&view, Path::new("/mnt/merged/lib.so"), &mut budget)
        .expect_err("a stopped table read is an error, never an empty list");
    assert!(
        error.contains(WORK_CEILING_REASON),
        "the stop keeps its text: {error}"
    );
    // Control: the same read with a roomy budget succeeds, so the
    // error above is the stop, not unconditional breakage.
    let mut roomy = CaptureWorkBudget::default();
    io.lower_candidates(&view, Path::new("/mnt/merged/lib.so"), &mut roomy)
        .expect("a roomy read succeeds");
}

/// Empty-check arms twin (finding 2): the production probe reports
/// true only for a read that succeeds with empty text. A failed
/// read keeps the mount-table guard (false), exactly like a table
/// that reads anything at all.
#[test]
fn target_mountinfo_is_empty_keeps_the_guard_on_a_failed_read() {
    let view = ProcessView::open(crate::process::ProcessViewId(33), std::process::id()).unwrap();
    let mut io = ProcScanIo::new();
    let mut mounts = MountTableCache::default();
    let mut stopped = CaptureWorkBudget::with_work_ceiling(1);
    assert!(stopped.charge(1));
    assert!(
        !io.target_mountinfo_is_empty(&view, &mut mounts, &mut stopped),
        "a failed read keeps the guard"
    );
    let mut roomy = CaptureWorkBudget::default();
    assert!(
        !io.target_mountinfo_is_empty(&view, &mut mounts, &mut roomy),
        "a nonempty table keeps the guard"
    );
}

/// Empty-check decision table (NB1 seam): the shared predicate answers
/// every read shape — `Ok` empty (exempt), `Ok` nonempty and `Err`
/// (both keep the guard) — without a live empty-table target.
#[test]
fn mountinfo_empty_decision_covers_every_read_shape() {
    assert!(
        mountinfo_read_is_empty(&Ok(((), ""))),
        "a kernel-empty table is exempt"
    );
    assert!(
        !mountinfo_read_is_empty(&Ok(((), "17 1 8:1 / / rw\n"))),
        "a nonempty table keeps the guard"
    );
    assert!(
        !mountinfo_read_is_empty(&Err("cannot read mount table: stale".to_string())),
        "a failed read keeps the guard"
    );
}

/// Lower-candidate chain twin: a mount-table stop while enumerating
/// propagates through the fallback search and the copy-up join with
/// its exact text.
#[test]
fn copyup_join_propagates_a_lower_candidates_stop() {
    let mut io = CopyUpScriptIo::scripted(
        vec![WitnessVerdict::OtherFile],
        vec![PathBuf::from("/lower/lib.so")],
    );
    let stop = mount_table_read_reason(std::process::id(), WORK_CEILING_REASON);
    io.fail_candidates(stop.clone());
    let error = run_copyup_join(&mut io, Path::new("/mnt/merged/lib.so"))
        .expect_err("a lower-candidates stop refuses the join");
    assert_eq!(error, stop, "the stop keeps its exact text");
    assert_eq!(io.prove_calls, 1, "only the held query runs");
    assert!(io.opened.is_empty(), "no candidate opens");
}

#[test]
fn copyup_fallback_exhausted_held_keeps_gap() {
    let mut io = CopyUpScriptIo::scripted(
        vec![WitnessVerdict::OtherFile],
        vec![PathBuf::from("/lower/lib.so")],
    );
    io.exhaust();
    let reason = match run_copyup_join(&mut io, Path::new("/mnt/merged/lib.so")) {
        Err(reason) => reason,
        other => panic!("an exhausted held query refuses: {other:?}"),
    };
    assert_eq!(
        reason,
        WitnessVerdict::Failed(WitnessFailure::BudgetExhausted)
            .gap_reason()
            .expect("the exhausted verdict refuses"),
        "the held exhaustion reason, byte-identical"
    );
    assert_eq!(io.prove_calls, 0, "no query runs past exhaustion");
    assert!(io.opened.is_empty(), "no candidate opens");
}

#[test]
fn copyup_fallback_exhaustion_mid_search_stops() {
    let dir = tempfile::tempdir().unwrap();
    let lower = dir.path().join("lower.so");
    std::fs::write(&lower, b"lower").unwrap();
    let mut io = CopyUpScriptIo::scripted(vec![WitnessVerdict::OtherFile], vec![lower.clone()]);
    io.serve(&lower, std::fs::File::open(&lower).unwrap());
    io.witness_used = 7;
    let reason = match run_copyup_join(&mut io, Path::new("/mnt/merged/lib.so")) {
        Err(reason) => reason,
        other => panic!("exhaustion mid-search refuses: {other:?}"),
    };
    let canonical = WitnessVerdict::OtherFile
        .gap_reason()
        .expect("the other-file verdict refuses");
    assert_eq!(
        reason,
        format!("{canonical}; lower candidates refused: 1 (witness query budget exhausted)"),
        "the exhausting stage is named"
    );
    assert_eq!(io.prove_calls, 1, "only the held query runs");
    assert_eq!(
        io.opened,
        vec![lower],
        "the candidate opens, then the search stops"
    );
}

#[test]
fn copyup_fallback_unopenable_candidate_skipped() {
    let dir = tempfile::tempdir().unwrap();
    let good = dir.path().join("good.so");
    std::fs::write(&good, b"good").unwrap();
    let bad = PathBuf::from("/lower/missing.so");
    let mut io = CopyUpScriptIo::scripted(
        vec![WitnessVerdict::OtherFile, WitnessVerdict::SameFile],
        vec![bad.clone(), good.clone()],
    );
    io.serve(&good, std::fs::File::open(&good).unwrap());
    let proof = match run_copyup_join(&mut io, Path::new("/mnt/merged/lib.so")) {
        Ok(CopyUpJoin::LowerProven(proof)) => proof,
        other => panic!("the openable candidate proves: {other:?}"),
    };
    assert_eq!(proof.candidate, 1, "the proof carries the winning index");
    assert_eq!(io.prove_calls, 2, "held plus the openable query");
    assert_eq!(io.opened, vec![bad, good], "both candidates attempted");
}

#[test]
fn copyup_fallback_no_candidates_keeps_gap() {
    let mut io = CopyUpScriptIo::scripted(vec![WitnessVerdict::OtherFile], Vec::new());
    let reason = match run_copyup_join(&mut io, Path::new("/mnt/merged/lib.so")) {
        Err(reason) => reason,
        other => panic!("no lower candidates refuses: {other:?}"),
    };
    assert_eq!(
        reason,
        WitnessVerdict::OtherFile
            .gap_reason()
            .expect("the other-file verdict refuses"),
        "no proven lower keeps the held query's reason"
    );
    assert_eq!(io.prove_calls, 1, "only the held query runs");
}

#[test]
fn copyup_fallback_all_candidates_other_keeps_gap() {
    let dir = tempfile::tempdir().unwrap();
    let lower0 = dir.path().join("lower0.so");
    let lower1 = dir.path().join("lower1.so");
    std::fs::write(&lower0, b"lower-zero").unwrap();
    std::fs::write(&lower1, b"lower-one").unwrap();
    let mut io = CopyUpScriptIo::scripted(
        vec![
            WitnessVerdict::OtherFile,
            WitnessVerdict::OtherFile,
            WitnessVerdict::OtherFile,
        ],
        vec![lower0, lower1],
    );
    for candidate in io.candidates.clone() {
        io.serve(&candidate, std::fs::File::open(&candidate).unwrap());
    }
    let reason = match run_copyup_join(&mut io, Path::new("/mnt/merged/lib.so")) {
        Err(reason) => reason,
        other => panic!("all-other candidates refuse: {other:?}"),
    };
    let canonical = WitnessVerdict::OtherFile
        .gap_reason()
        .expect("the other-file verdict refuses");
    assert_eq!(
        reason,
        format!(
            "{canonical}; lower candidates refused: 2 (the kernel witness proved another file; the kernel witness proved another file)"
        ),
        "every refusal stage named"
    );
    assert_eq!(io.prove_calls, 3, "held plus two lower queries");
}

#[test]
fn copyup_fallback_held_unavailable_refuses_without_fallback() {
    let mut io = CopyUpScriptIo::scripted(
        vec![WitnessVerdict::Failed(WitnessFailure::Unavailable)],
        vec![PathBuf::from("/lower/lib.so")],
    );
    let reason = match run_copyup_join(&mut io, Path::new("/mnt/merged/lib.so")) {
        Err(reason) => reason,
        other => panic!("an unavailable held query refuses: {other:?}"),
    };
    assert_eq!(
        reason,
        WitnessVerdict::Failed(WitnessFailure::Unavailable)
            .gap_reason()
            .expect("the unavailable verdict refuses"),
        "the held unavailable reason, byte-identical"
    );
    assert_eq!(io.prove_calls, 1, "only the held query runs");
    assert!(io.opened.is_empty(), "no candidate opens");
}

#[test]
fn copyup_fallback_names_per_candidate_refusals() {
    // Every skipped candidate is a counted refusal in the terminal
    // gap (finite stage, never the index or path), not a silent skip.
    let dir = tempfile::tempdir().unwrap();
    let good = dir.path().join("good.so");
    std::fs::write(&good, b"good").unwrap();
    let bad = PathBuf::from("/lower/missing.so");
    let mut io = CopyUpScriptIo::scripted(
        vec![WitnessVerdict::OtherFile, WitnessVerdict::OtherFile],
        vec![bad.clone(), good.clone()],
    );
    io.serve(&good, std::fs::File::open(&good).unwrap());
    let reason = match run_copyup_join(&mut io, Path::new("/mnt/merged/lib.so")) {
        Err(reason) => reason,
        other => panic!("all-refused candidates refuse: {other:?}"),
    };
    let canonical = WitnessVerdict::OtherFile
        .gap_reason()
        .expect("the other-file verdict refuses");
    assert!(
        reason.starts_with(canonical),
        "the held reason keeps its prefix: {reason}"
    );
    assert!(
        reason.contains("lower candidates refused: 2"),
        "both skips counted: {reason}"
    );
    for stage in [
        "could not be opened",
        "the kernel witness proved another file",
    ] {
        assert!(reason.contains(stage), "refusal stage named: {reason}");
    }
    assert!(
        !reason.contains("index "),
        "no candidate index reaches output: {reason}"
    );
    assert!(
        !reason.contains("missing.so"),
        "candidate paths never published: {reason}"
    );
    assert_eq!(io.prove_calls, 2, "held plus the openable query");
}

#[test]
fn copyup_fallback_refusal_publishes_no_candidate_index() {
    // The terminal gap publishes only the refused count and the
    // finite stage words — no candidate index reaches output
    // (allowlist-v3 lower row), in text or JSON alike.
    let dir = tempfile::tempdir().unwrap();
    let good = dir.path().join("good.so");
    std::fs::write(&good, b"good").unwrap();
    let bad = PathBuf::from("/lower/missing.so");
    let mut io = CopyUpScriptIo::scripted(
        vec![WitnessVerdict::OtherFile, WitnessVerdict::OtherFile],
        vec![bad.clone(), good.clone()],
    );
    io.serve(&good, std::fs::File::open(&good).unwrap());
    let reason = match run_copyup_join(&mut io, Path::new("/mnt/merged/lib.so")) {
        Err(reason) => reason,
        other => panic!("all-refused candidates refuse: {other:?}"),
    };
    assert!(
        reason.contains("lower candidates refused: 2"),
        "both skips counted: {reason}"
    );
    for stage in [
        "could not be opened",
        "the kernel witness proved another file",
    ] {
        assert!(
            reason.contains(stage),
            "finite stage words published: {reason}"
        );
    }
    assert!(
        !reason.contains("index "),
        "no candidate index reaches output: {reason}"
    );
    assert!(
        !reason.contains("missing.so"),
        "candidate paths never published: {reason}"
    );
}

#[test]
fn copyup_fallback_all_unopenable_names_each_refusal() {
    // The nested-container shape: every candidate unopenable, each
    // refusal counted with its finite stage (design step 5: named,
    // not silent; never by index).
    let mut io = CopyUpScriptIo::scripted(
        vec![WitnessVerdict::OtherFile],
        vec![
            PathBuf::from("/lower/first.so"),
            PathBuf::from("/lower/second.so"),
        ],
    );
    let reason = match run_copyup_join(&mut io, Path::new("/mnt/merged/lib.so")) {
        Err(reason) => reason,
        other => panic!("unopenable candidates refuse: {other:?}"),
    };
    assert!(
        reason.contains("lower candidates refused: 2"),
        "both skips counted: {reason}"
    );
    assert!(
        reason.contains("could not be opened"),
        "refusal stage named: {reason}"
    );
    assert!(
        !reason.contains("index "),
        "no candidate index reaches output: {reason}"
    );
    assert!(
        !reason.contains("first.so") && !reason.contains("second.so"),
        "candidate paths never published: {reason}"
    );
    assert_eq!(io.prove_calls, 1, "only the held query runs");
}

#[test]
fn copyup_fallback_failed_candidate_verdicts_named() {
    // Failed candidate queries name their finite stage, with the
    // diagnosis note when the query carries one.
    let dir = tempfile::tempdir().unwrap();
    let lower0 = dir.path().join("lower0.so");
    let lower1 = dir.path().join("lower1.so");
    std::fs::write(&lower0, b"lower-zero").unwrap();
    std::fs::write(&lower1, b"lower-one").unwrap();
    let mut io = CopyUpScriptIo::scripted(
        vec![
            WitnessVerdict::OtherFile,
            WitnessVerdict::Failed(WitnessFailure::Unavailable),
            WitnessVerdict::Failed(WitnessFailure::AnchorBindingFailed),
        ],
        vec![lower0.clone(), lower1.clone()],
    );
    io.serve(&lower0, std::fs::File::open(&lower0).unwrap());
    io.serve(&lower1, std::fs::File::open(&lower1).unwrap());
    let reason = match run_copyup_join(&mut io, Path::new("/mnt/merged/lib.so")) {
        Err(reason) => reason,
        other => panic!("failed candidates refuse: {other:?}"),
    };
    assert!(
        reason.contains("kernel witness unavailable"),
        "unavailable named: {reason}"
    );
    assert!(
        reason.contains("witness anchor binding failed"),
        "binding failure named: {reason}"
    );
    assert!(
        !reason.contains("index "),
        "no candidate index reaches output: {reason}"
    );
    assert_eq!(io.prove_calls, 3, "held plus two lower queries");
}

#[test]
fn copyup_fallback_unavailable_candidate_carries_diagnosis_note() {
    // A diagnosed unavailable candidate appends the plain-words stage.
    let dir = tempfile::tempdir().unwrap();
    let lower = dir.path().join("lower.so");
    std::fs::write(&lower, b"lower").unwrap();
    let mut io = CopyUpScriptIo::scripted(vec![WitnessVerdict::OtherFile], vec![lower.clone()]);
    io.serve(&lower, std::fs::File::open(&lower).unwrap());
    io.script_outcome(WitnessOutcome {
        verdict: WitnessVerdict::Failed(WitnessFailure::Unavailable),
        diagnosis: Some(WitnessDiagnosis {
            stage: WitnessStage::ExplicitUserspace,
        }),
    });
    let reason = match run_copyup_join(&mut io, Path::new("/mnt/merged/lib.so")) {
        Err(reason) => reason,
        other => panic!("a diagnosed refusal refuses: {other:?}"),
    };
    assert!(
        reason
            .contains("kernel witness unavailable: explicit userspace disables the kernel witness"),
        "diagnosis note carried: {reason}"
    );
    assert!(
        !reason.contains("index "),
        "no candidate index reaches output: {reason}"
    );
}

fn k1_red_identity() -> crate::discovery::identity::FileIdentity {
    crate::discovery::identity::FileIdentity { dev: 42, ino: 7 }
}

fn k1_red_key() -> ObjectKey {
    ObjectKey {
        device: Device {
            major: 0,
            minor: 42,
        },
        inode: 7,
    }
}

fn k1_red_entry(start: u64, permissions: &[u8; 4]) -> MapEntry {
    MapEntry {
        start,
        end: start + 0x1000,
        file_offset: 0,
        permissions: *permissions,
        device: Device {
            major: 0,
            minor: 42,
        },
        inode: 7,
        raw_path: Some(b"/opt/prov.so".to_vec()),
    }
}

/// The guard under test. The held magic rides the fake into the
/// held `MappedFile`. The guard marks witness-requiring joins
/// unproven and never consults the witness itself.
fn run_k1_guard(
    io: &mut K1RedIo,
    held: crate::discovery::identity::FileIdentity,
    group: &[&MapEntry],
) -> Result<GuardOutcome, String> {
    let view = ProcessView::open(crate::process::ProcessViewId(1), std::process::id()).unwrap();
    let mut budget = CaptureWorkBudget::default();
    let held = MappedFile {
        identity: held,
        fs_magic: io.held_magic,
    };
    mapped_file_guard(io, &view, Some(held), k1_red_key(), group, &mut budget)
}

/// The provider-branch prove step under test: one witness query over
/// the outcome's range, mirroring the production call site. Panics
/// for a proven outcome, which production never proves.
fn run_k1_prove(
    io: &mut K1RedIo,
    held: crate::discovery::identity::FileIdentity,
    outcome: GuardOutcome,
) -> Option<String> {
    let GuardOutcome::UnprovenOverlay { range } = outcome else {
        panic!("the prove step runs only for unproven outcomes, got {outcome:?}");
    };
    let view = ProcessView::open(crate::process::ProcessViewId(1), std::process::id()).unwrap();
    let mut budget = CaptureWorkBudget::default();
    let file = std::fs::File::open("/dev/null").unwrap();
    let held = MappedFile {
        identity: held,
        fs_magic: io.held_magic,
    };
    witness_join(io, &view, &file, &held, k1_red_key(), range, &mut budget)
}

#[test]
fn k1_guard_marks_unproven_without_spending() {
    // The D1 pin: marking a witness-requiring join never consults
    // the witness, so non-provider files spend nothing. No script:
    // any consultation fails loud.
    let held = k1_red_identity();
    let entries: Vec<MapEntry> = (0..3)
        .map(|index| k1_red_entry(0x7f00_0000 + index * 0x1000, b"r-xp"))
        .collect();
    let group: Vec<&MapEntry> = entries.iter().collect();
    let reads: std::collections::BTreeMap<(u64, u64), crate::discovery::identity::FileIdentity> =
        entries
            .iter()
            .map(|entry| ((entry.start, entry.end), held))
            .collect();
    let mut io = K1RedIo::overlay(reads);
    let outcome = run_k1_guard(&mut io, held, &group)
        .expect("the guard marks, never refuses, an equal overlay group");
    assert_eq!(
        outcome,
        GuardOutcome::UnprovenOverlay {
            range: (entries[0].start, entries[0].end),
        },
        "the outcome names the first witness-requiring range"
    );
    assert_eq!(io.prove_calls, 0, "marking spends no query");
    assert_eq!(io.witness_used, 0, "marking spends no budget");
}

/// Busy-host deep scans: the guard reads one group's ranges in
/// ONE batched call (production holds a single filesystem proof
/// across it) instead of one proved call per range, and a
/// different file in the middle of the batch still refuses.
#[test]
fn guard_reads_a_group_in_one_batch_and_refuses_a_middle_mismatch() {
    let held = k1_red_identity();
    let entries: Vec<MapEntry> = (0..3)
        .map(|index| k1_red_entry(0x7f10_0000 + index * 0x1000, b"r-xp"))
        .collect();
    let group: Vec<&MapEntry> = entries.iter().collect();
    let other = crate::discovery::identity::FileIdentity { dev: 42, ino: 8 };
    let mut reads: std::collections::BTreeMap<
        (u64, u64),
        crate::discovery::identity::FileIdentity,
    > = entries
        .iter()
        .map(|entry| ((entry.start, entry.end), held))
        .collect();
    reads.insert((entries[1].start, entries[1].end), other);
    let mut io = K1RedIo::ext4(reads);
    let reason = run_k1_guard(&mut io, held, &group)
        .expect_err("a middle range mapping another file refuses");
    assert!(
        reason.contains("is another file"),
        "the mismatch keeps its named refusal: {reason}"
    );
    assert_eq!(
        io.batch_calls.len(),
        1,
        "one batched read serves the whole group: {:?}",
        io.batch_calls
    );
    assert_eq!(
        io.batch_calls[0],
        entries
            .iter()
            .map(|entry| (entry.start, entry.end))
            .collect::<Vec<_>>(),
        "the batch carries every range in group order"
    );
}

/// Comparable verdict for one range-identity read: the kernel
/// identity on success, errno plus kind on refusal. Unprivileged
/// self reads refuse; parity — not success — is the pin.
fn identity_verdict_key(
    verdict: &std::io::Result<crate::discovery::identity::FileIdentity>,
) -> String {
    match verdict {
        Ok(identity) => format!("ok:{}:{}", identity.dev, identity.ino),
        Err(error) => format!("err:{:?}:{:?}", error.raw_os_error(), error.kind()),
    }
}

/// The production batch override reads what the sequential path
/// reads: `ProcScanIo::range_identities` across one filesystem
/// proof returns the same per-range verdicts, in input order, as
/// one proved `range_identity` call per range. The trailing
/// invalid range keeps the group order-sensitive, so a dropped
/// or reordered range fails the comparison.
#[test]
fn production_batch_matches_sequential_range_reads() {
    let view = ProcessView::open(crate::process::ProcessViewId(1), std::process::id()).unwrap();
    // The test's own first file-backed mappings (its executable,
    // never unloaded mid-test) keep every range mapped for both
    // passes over the group.
    let maps = parse_maps(&std::fs::read("/proc/self/maps").unwrap()).unwrap();
    let mut ranges: Vec<(u64, u64)> = maps
        .iter()
        .filter(|entry| {
            entry
                .raw_path
                .as_deref()
                .is_some_and(|path| path.starts_with(b"/"))
        })
        .take(4)
        .map(|entry| (entry.start, entry.end))
        .collect();
    assert!(
        ranges.len() >= 2,
        "the test process maps file-backed ranges"
    );
    // Invalid (start >= end): refused before any filesystem read,
    // so its verdict differs from every mapped range on any host.
    ranges.push((0x1000, 0x1000));
    let mut batch = ProcScanIo::new();
    let batched = batch
        .range_identities(&view, &ranges, &mut CaptureWorkBudget::default())
        .expect("one filesystem proof brackets the group");
    assert_eq!(
        batched.len(),
        ranges.len(),
        "the batch returns one verdict per range"
    );
    let mut sequential_io = ProcScanIo::new();
    let sequential: Vec<std::io::Result<crate::discovery::identity::FileIdentity>> = ranges
        .iter()
        .map(|&(start, end)| {
            sequential_io
                .range_identity(&view, start, end, &mut CaptureWorkBudget::default())
                .expect("each range proves on its own")
        })
        .collect();
    let batched_keys: Vec<String> = batched.iter().map(identity_verdict_key).collect();
    let sequential_keys: Vec<String> = sequential.iter().map(identity_verdict_key).collect();
    assert_ne!(
        batched_keys.first(),
        batched_keys.last(),
        "the invalid range keeps the group order-sensitive"
    );
    assert_eq!(
        batched_keys, sequential_keys,
        "the batch reads what the sequential path reads, in order"
    );
}

/// A batch that returns fewer verdicts than ranges refuses the
/// group: the guard never silently truncates to the short batch.
#[test]
fn guard_refuses_a_short_identity_batch() {
    let held = k1_red_identity();
    let entries: Vec<MapEntry> = (0..3)
        .map(|index| k1_red_entry(0x7f10_0000 + index * 0x1000, b"r-xp"))
        .collect();
    let group: Vec<&MapEntry> = entries.iter().collect();
    let reads: std::collections::BTreeMap<(u64, u64), crate::discovery::identity::FileIdentity> =
        entries
            .iter()
            .map(|entry| ((entry.start, entry.end), held))
            .collect();
    let mut io = K1RedIo::ext4(reads);
    io.truncate_batch();
    let reason = run_k1_guard(&mut io, held, &group)
        .expect_err("a short batch refuses instead of truncating");
    assert!(
        reason.contains("2 verdicts for 3 ranges"),
        "the refusal names the short batch: {reason}"
    );
}

/// The sub-stage readout shares the stage gate exactly: any value
/// but `=1` (including `=0`) prints neither line.
#[test]
fn substage_gate_matches_the_stage_gate() {
    struct RestoreEnv {
        key: &'static str,
        previous: Option<std::ffi::OsString>,
    }
    impl Drop for RestoreEnv {
        fn drop(&mut self) {
            // SAFETY: no other thread in this test process touches
            // this variable (no other Rust test reads it), and the
            // value is restored on every exit path.
            unsafe {
                match &self.previous {
                    Some(value) => std::env::set_var(self.key, value),
                    None => std::env::remove_var(self.key),
                }
            }
        }
    }
    let _restore = RestoreEnv {
        key: "P11SCOPE_STAGE_TIMINGS",
        previous: std::env::var_os("P11SCOPE_STAGE_TIMINGS"),
    };
    // SAFETY: same confinement as the `Drop` above.
    unsafe {
        std::env::set_var("P11SCOPE_STAGE_TIMINGS", "0");
    }
    assert!(
        !crate::inspect_system::stage_timings_requested(),
        "=0 requests no stage line"
    );
    assert!(
        !crate::discovery::scan::substage::enabled(),
        "=0 enables no sub-stage line either"
    );
}

#[test]
fn k1_guard_stale_lower_refuses_with_named_gap() {
    let held = k1_red_identity();
    let entry = k1_red_entry(0x7f00_0000, b"r-xp");
    let mut io = K1RedIo::overlay(std::collections::BTreeMap::from([(
        (entry.start, entry.end),
        held,
    )]));
    assert_eq!(io.held_magic, Some(K1_RED_OVERLAY_MAGIC));
    let outcome = run_k1_guard(&mut io, held, &[&entry])
        .expect("the guard marks an equal overlay range unproven");
    assert!(matches!(outcome, GuardOutcome::UnprovenOverlay { .. }));
    assert_eq!(io.prove_calls, 0, "marking spends nothing");
    io.script_other_file();
    let reason = run_k1_prove(&mut io, held, outcome)
        .expect("the stale lower mapping must refuse, never join the held upper file");
    assert!(
        reason.contains("original_file_unproven"),
        "the refusal carries the finite gap, got {reason:?}"
    );
    assert_eq!(io.prove_calls, 1, "the refusal came from the witness");
}

#[test]
fn k1_guard_fresh_upper_joins_through_one_witness_query() {
    let held = k1_red_identity();
    let entry = k1_red_entry(0x7f00_0000, b"r-xp");
    let mut io = K1RedIo::overlay(std::collections::BTreeMap::from([(
        (entry.start, entry.end),
        held,
    )]));
    assert_eq!(io.held_magic, Some(K1_RED_OVERLAY_MAGIC));
    let outcome = run_k1_guard(&mut io, held, &[&entry])
        .expect("the guard marks an equal overlay range unproven");
    assert!(matches!(outcome, GuardOutcome::UnprovenOverlay { .. }));
    io.script_same_file();
    assert!(
        run_k1_prove(&mut io, held, outcome).is_none(),
        "the fresh upper mapping joins the held upper file"
    );
    assert_eq!(io.prove_calls, 1, "the join came from the witness");
    assert_eq!(io.witness_used, 1, "one budgeted query per file");
}

#[test]
fn k1_guard_budget_exhaustion_refuses_never_joins() {
    let held = k1_red_identity();
    let entry = k1_red_entry(0x7f00_0000, b"r-xp");
    let mut io = K1RedIo::overlay(std::collections::BTreeMap::from([(
        (entry.start, entry.end),
        held,
    )]));
    io.exhaust();
    let outcome = run_k1_guard(&mut io, held, &[&entry]).expect("marking needs no budget");
    assert!(matches!(outcome, GuardOutcome::UnprovenOverlay { .. }));
    io.script_same_file();
    let reason = run_k1_prove(&mut io, held, outcome)
        .expect("exhaustion refuses, never degrades to (dev, ino)");
    assert!(
        reason.contains("original_file_unproven"),
        "exhaustion carries the finite gap, got {reason:?}"
    );
    assert_eq!(io.prove_calls, 0, "no query runs past the budget");
}

#[test]
fn k1_prove_appends_plain_stage_for_unavailable() {
    // RED: an unavailable verdict with a diagnosis refuses with the
    // canonical prefix plus the plain-words stage.
    let held = k1_red_identity();
    let entry = k1_red_entry(0x7f00_0000, b"r-xp");
    let mut io = K1RedIo::overlay(std::collections::BTreeMap::from([(
        (entry.start, entry.end),
        held,
    )]));
    let outcome = run_k1_guard(&mut io, held, &[&entry])
        .expect("the guard marks an equal overlay range unproven");
    io.script_diagnosed(WitnessOutcome {
        verdict: WitnessVerdict::Failed(WitnessFailure::Unavailable),
        diagnosis: Some(WitnessDiagnosis {
            stage: WitnessStage::CollectionWork,
        }),
    });
    let reason = run_k1_prove(&mut io, held, outcome).expect("unavailable refuses");
    assert_eq!(
        reason,
        "original_file_unproven: kernel witness unavailable: \
             scoped collection deactivates the kernel proof"
    );
    assert_eq!(io.prove_calls, 1, "the refusal came from the witness");
}

#[test]
fn k1_prove_keeps_canonical_reason_without_diagnosis() {
    // RED: an unavailable verdict without a diagnosis (scripted IOs,
    // old behavior) refuses with the exact canonical reason.
    let held = k1_red_identity();
    let entry = k1_red_entry(0x7f00_0000, b"r-xp");
    let mut io = K1RedIo::overlay(std::collections::BTreeMap::from([(
        (entry.start, entry.end),
        held,
    )]));
    let outcome = run_k1_guard(&mut io, held, &[&entry])
        .expect("the guard marks an equal overlay range unproven");
    io.script_unavailable();
    let reason = run_k1_prove(&mut io, held, outcome).expect("unavailable refuses");
    assert_eq!(reason, GAP_WITNESS_UNAVAILABLE);
    assert_eq!(io.prove_calls, 1, "the refusal came from the witness");
}

#[test]
fn k1_prove_spends_one_query_per_file() {
    // Nine witness-requiring ranges in one file: the guard marks the
    // first and the prove step runs exactly one query for all of
    // them, however large the group.
    let held = k1_red_identity();
    let entries: Vec<MapEntry> = (0..9)
        .map(|index| k1_red_entry(0x7f00_0000 + index * 0x1000, b"r-xp"))
        .collect();
    let group: Vec<&MapEntry> = entries.iter().collect();
    let reads: std::collections::BTreeMap<(u64, u64), crate::discovery::identity::FileIdentity> =
        entries
            .iter()
            .map(|entry| ((entry.start, entry.end), held))
            .collect();
    let mut io = K1RedIo::overlay(reads);
    let outcome = run_k1_guard(&mut io, held, &group)
        .expect("the guard marks a multi-range overlay group unproven");
    assert_eq!(
        outcome,
        GuardOutcome::UnprovenOverlay {
            range: (entries[0].start, entries[0].end),
        },
        "the outcome names the first witness-requiring range"
    );
    assert_eq!(io.prove_calls, 0, "marking spends nothing");
    io.script_same_file();
    assert!(
        run_k1_prove(&mut io, held, outcome).is_none(),
        "one verdict joins the whole file"
    );
    assert_eq!(io.prove_calls, 1, "exactly one query ran for nine ranges");
    assert_eq!(io.witness_used, 1, "exactly one budget unit spent");
}

#[test]
fn k1_guard_witness_unavailable_refuses_with_gap() {
    let held = k1_red_identity();
    let entry = k1_red_entry(0x7f00_0000, b"r-xp");
    let mut io = K1RedIo::overlay(std::collections::BTreeMap::from([(
        (entry.start, entry.end),
        held,
    )]));
    let outcome = run_k1_guard(&mut io, held, &[&entry])
        .expect("the guard marks an equal overlay range unproven");
    io.script_unavailable();
    let reason = run_k1_prove(&mut io, held, outcome)
        .expect("an unavailable witness refuses, never silently joins");
    assert!(
        reason.contains("original_file_unproven"),
        "unavailability carries the finite gap, got {reason:?}"
    );
    assert_eq!(
        io.prove_calls, 1,
        "the failed attempt still spends the budget"
    );
}

#[test]
fn k1_guard_anchor_binding_failure_refuses_with_gap() {
    let held = k1_red_identity();
    let entry = k1_red_entry(0x7f00_0000, b"r-xp");
    let mut io = K1RedIo::overlay(std::collections::BTreeMap::from([(
        (entry.start, entry.end),
        held,
    )]));
    let outcome = run_k1_guard(&mut io, held, &[&entry])
        .expect("the guard marks an equal overlay range unproven");
    io.script_binding_failed();
    let reason = run_k1_prove(&mut io, held, outcome)
        .expect("an anchor binding failure refuses with the named gap");
    assert!(
        reason.contains("original_file_unproven"),
        "binding failure carries the finite gap, got {reason:?}"
    );
    assert_eq!(
        io.prove_calls, 1,
        "the failed attempt still spends the budget"
    );
}

#[test]
fn explicit_userspace_deep_scan_witness_stays_off() {
    // Explicit `--identity-backend userspace` loads no BPF: the
    // production deep-scan witness refuses with its named reason,
    // spending neither budget nor query.
    use crate::discovery::overlay_witness::witness_stats_for_test;
    let view = ProcessView::open(crate::process::ProcessViewId(1), std::process::id()).unwrap();
    let file = std::fs::File::open("/dev/null").unwrap();
    let held = MappedFile {
        identity: k1_red_identity(),
        fs_magic: Some(K1_RED_OVERLAY_MAGIC),
    };
    let mut budget = CaptureWorkBudget::default();
    budget.set_explicit_userspace();
    let mut io = ProcScanIo::new();
    let (queries_before, _) = witness_stats_for_test();
    let outcome = io.prove_original_file_diagnosed(
        &view,
        &file,
        &held,
        k1_red_key(),
        (0x7f00_0000, 0x7f00_1000),
        &mut budget,
    );
    assert_eq!(
        outcome.verdict,
        WitnessVerdict::Failed(WitnessFailure::Unavailable)
    );
    assert_eq!(
        outcome.diagnosis.map(|diagnosis| diagnosis.stage),
        Some(WitnessStage::ExplicitUserspace)
    );
    assert_eq!(io.witness_used(), 0, "the refusal spends no budget");
    let (queries_after, _) = witness_stats_for_test();
    assert_eq!(
        queries_before, queries_after,
        "the refusal runs no witness query"
    );
    let mut join_io = ProcScanIo::new();
    let reason = witness_join(
        &mut join_io,
        &view,
        &file,
        &held,
        k1_red_key(),
        (0x7f00_0000, 0x7f00_1000),
        &mut budget,
    )
    .expect("explicit userspace refuses with a gap");
    assert_eq!(
        reason,
        "original_file_unproven: kernel witness unavailable: \
             explicit userspace disables the kernel witness"
    );
}

#[test]
fn auto_deep_scan_witness_attempts_a_query() {
    // Twin: without the explicit flag the production witness
    // spends its budget and runs a query (which fails at load in
    // an unprivileged unit test, but still counts).
    use crate::discovery::overlay_witness::witness_stats_for_test;
    let view = ProcessView::open(crate::process::ProcessViewId(1), std::process::id()).unwrap();
    let file = std::fs::File::open("/dev/null").unwrap();
    let held = MappedFile {
        identity: k1_red_identity(),
        fs_magic: Some(K1_RED_OVERLAY_MAGIC),
    };
    let mut budget = CaptureWorkBudget::default();
    let mut io = ProcScanIo::new();
    let (queries_before, _) = witness_stats_for_test();
    let outcome = io.prove_original_file_diagnosed(
        &view,
        &file,
        &held,
        k1_red_key(),
        (0x7f00_0000, 0x7f00_1000),
        &mut budget,
    );
    assert_eq!(io.witness_used(), 1, "the attempt spends its budget");
    let (queries_after, _) = witness_stats_for_test();
    assert!(
        queries_after > queries_before,
        "the attempt runs a witness query"
    );
    // The unprivileged load fails, but never at the explicit stage.
    assert_ne!(
        outcome.diagnosis.map(|diagnosis| diagnosis.stage),
        Some(WitnessStage::ExplicitUserspace)
    );
}

#[test]
fn k1_guard_non_overlay_keys_join_without_witness() {
    let held = k1_red_identity();
    let entry = k1_red_entry(0x7f00_0000, b"r-xp");
    // No script: any witness consultation fails loud.
    let mut io = K1RedIo::ext4(std::collections::BTreeMap::from([(
        (entry.start, entry.end),
        held,
    )]));
    assert_eq!(io.held_magic, Some(K1_RED_EXT4_MAGIC));
    let outcome =
        run_k1_guard(&mut io, held, &[&entry]).expect("non-overlay keys keep today's join");
    assert_eq!(
        outcome,
        GuardOutcome::Proven,
        "no witness marking off overlayfs"
    );
    assert_eq!(io.prove_calls, 0, "the witness is never consulted");
    assert_eq!(io.witness_used, 0, "no budget spent off the witness path");
}

#[test]
fn k1_guard_legacy_refusal_needs_no_witness() {
    let held = k1_red_identity();
    let other = crate::discovery::identity::FileIdentity { dev: 42, ino: 9 };
    let entry = k1_red_entry(0x7f00_0000, b"r-xp");
    // No script: any witness consultation fails loud.
    let mut io = K1RedIo::overlay(std::collections::BTreeMap::from([(
        (entry.start, entry.end),
        other,
    )]));
    let reason = run_k1_guard(&mut io, held, &[&entry])
        .expect_err("an already-unequal (dev, ino) keeps today's refusal");
    assert!(
        reason.contains("names more than one file"),
        "the legacy refusal text stands, got {reason:?}"
    );
    assert_eq!(io.prove_calls, 0, "the witness is never consulted");
    assert_eq!(io.witness_used, 0, "no budget spent off the witness path");
}

#[test]
fn k1_guard_data_range_needs_no_witness() {
    let held = k1_red_identity();
    let entry = k1_red_entry(0x7f00_0000, b"r--p");
    // No script: any witness consultation fails loud.
    let mut io = K1RedIo::overlay(std::collections::BTreeMap::from([(
        (entry.start, entry.end),
        held,
    )]));
    let outcome = run_k1_guard(&mut io, held, &[&entry])
        .expect("a data range keeps the legacy equality join");
    assert_eq!(outcome, GuardOutcome::Proven, "data ranges need no witness");
    assert_eq!(io.prove_calls, 0, "only caller ranges consult the witness");
    assert_eq!(io.witness_used, 0, "no budget spent off the witness path");
}

/// Full-scan fixture for one overlay-held provider file: scripted
/// maps over a small real ELF (`/bin/true` copied under a `.so`
/// name), zeroed memory, an overlayfs held identity whose
/// `(dev, ino)` equals the maps key, and a witness that either
/// delegates to the production original-file proof (which
/// early-outs, kernel-free, under scoped collection) or serves a
/// scripted verdict.
struct OverlayPublishFixture {
    maps: Vec<u8>,
    held: MappedFile,
    scripted: Option<WitnessOutcome>,
}

struct OverlayPublishMemory;

impl ScanMemory for OverlayPublishMemory {
    fn read_memory_at(&self, bytes: &mut [u8], _offset: u64) -> std::io::Result<usize> {
        bytes.fill(0);
        Ok(bytes.len())
    }
}

impl ScanIo for OverlayPublishFixture {
    type Memory = OverlayPublishMemory;

    fn open_maps(
        &mut self,
        _: &ProcessView,
        _: &mut CaptureWorkBudget,
    ) -> std::io::Result<Box<dyn Read>> {
        Ok(Box::new(std::io::Cursor::new(self.maps.clone())))
    }

    fn open_mem(
        &mut self,
        _: &ProcessView,
        _: &mut CaptureWorkBudget,
    ) -> std::io::Result<OverlayPublishMemory> {
        Ok(OverlayPublishMemory)
    }

    fn final_generation(
        &mut self,
        view: &ProcessView,
        _: &mut CaptureWorkBudget,
    ) -> Result<(), String> {
        view.run_while_same(|| ())
    }

    fn held_identity(&mut self, _file: &File) -> Option<MappedFile> {
        Some(self.held)
    }

    fn range_identity(
        &mut self,
        _: &ProcessView,
        _: u64,
        _: u64,
        _: &mut CaptureWorkBudget,
    ) -> Result<std::io::Result<crate::discovery::identity::FileIdentity>, String> {
        Ok(Ok(self.held.identity))
    }

    fn prove_original_file_diagnosed(
        &mut self,
        view: &ProcessView,
        file: &File,
        held: &MappedFile,
        key: ObjectKey,
        range: (u64, u64),
        budget: &mut CaptureWorkBudget,
    ) -> WitnessOutcome {
        match self.scripted {
            Some(outcome) => outcome,
            None => prove_original_file_diagnosed(view.pid(), file, held, key, &[range], budget),
        }
    }
}

/// Drive one full deep scan over the overlay fixture: `collection`
/// installs the cgroup scoped-collection hook (the production
/// witness then deactivates, kernel-free), `scripted` replaces the
/// witness verdict instead of delegating to production.
fn scan_overlay_provider(
    dir: &tempfile::TempDir,
    collection: bool,
    scripted: Option<WitnessOutcome>,
) -> (ScanOutcome, std::path::PathBuf) {
    use std::os::unix::fs::MetadataExt as _;
    let so_path = dir.path().join("libprov.so");
    // A small real ELF under a `.so` name (the test image itself is
    // hundreds of megabytes and would blow the fixture's budget).
    let exe = std::fs::read("/bin/true").expect("a small system ELF reads");
    std::fs::write(&so_path, &exe).expect("the fixture provider writes");
    // The maps key comes from the same production function the
    // opened-file guard validates against (on btrfs the stat
    // device differs from the mapped device).
    let view =
        ProcessView::open(ProcessViewId(701), std::process::id()).expect("the test process opens");
    let key_file = std::fs::File::open(&so_path).expect("the fixture provider opens");
    let mut mounts = MountTableCache::default();
    let mut key_budget = CaptureWorkBudget::default();
    let key = crate::discovery::identity::retained_object_key_cached(
        &view,
        &key_file,
        &mut mounts,
        &mut key_budget,
    )
    .expect("the fixture key resolves");
    let (major, minor, ino) = (key.device.major, key.device.minor, key.inode);
    let maps = format!(
        "7f1000000000-7f1000001000 r-xp 00000000 {major:02x}:{minor:02x} {ino} {}\n\
             7f1000001000-7f1000002000 r--p 00001000 {major:02x}:{minor:02x} {ino} {}\n\
             7f1000002000-7f1000003000 rw-p 00002000 {major:02x}:{minor:02x} {ino} {}\n",
        so_path.display(),
        so_path.display(),
        so_path.display(),
    );
    // The held identity is the file's own stat namespace (what
    // `map_files` reports), distinct from the maps key above.
    let meta = std::fs::metadata(&so_path).expect("the fixture provider stats");
    let held = MappedFile {
        identity: crate::discovery::identity::FileIdentity {
            dev: meta.dev(),
            ino: meta.ino(),
        },
        fs_magic: Some(K1_RED_OVERLAY_MAGIC),
    };
    let mut fixture = OverlayPublishFixture {
        maps: maps.into_bytes(),
        held,
        scripted,
    };
    let mut budget = CaptureWorkBudget::default();
    if collection {
        budget.set_collection_work(CollectionWork::new(|_| true));
    }
    let hooks = HookRegistry::builtin();
    let (outcome, _, _, _) = scan_view_with_examined(
        &ScanRequest {
            pid: view.pid(),
            hints: std::slice::from_ref(&so_path),
            hooks: &hooks,
        },
        &view,
        &mut budget,
        &mut fixture,
        true,
    )
    .expect("the scan must complete, not error");
    (outcome, so_path)
}

/// An unavailable witness under scoped collection is a named gap,
/// not unfinished decoding: the object's decode cursor completes
/// (the gap is re-derived and named on every pass), so the view
/// holds no scan in progress and a cgroup member scan can finish.
/// The module itself still claims no finished tables scan. Twin: a
/// proven witness completes its cursor the same way.
#[test]
fn cgroup_scoped_unproven_witness_completes_its_decode_cursor() {
    let run = |collection: bool, magic: u64| {
        let mut fixture = BracketFixture::new(8, true);
        let identity = crate::discovery::identity::FileIdentity { dev: 37, ino: 9 };
        fixture.mapped = Some((identity, identity));
        fixture.held_magic = magic;
        let mut budget = CaptureWorkBudget::new(ScanLimits {
            per_object_bytes: u64::MAX,
            total_bytes: u64::MAX,
        })
        .with_retained_file_facts(RetainedFileFacts::default());
        if collection {
            budget.set_collection_work(CollectionWork::new(|_| true));
        }
        let outcome = fixture.run(&mut budget).unwrap();
        (outcome, budget.take_retained_file_facts())
    };
    let (outcome, carried) = run(true, K1_RED_OVERLAY_MAGIC);
    assert_eq!(outcome.modules().len(), 1, "{:?}", outcome.skipped());
    assert!(
        outcome.skipped().iter().any(|skip| skip
            .reason
            .starts_with("original_file_unproven: kernel witness unavailable")),
        "the witness gap is named: {:?}",
        outcome.skipped()
    );
    assert!(!outcome.modules()[0].tables_scan_finished);
    assert_eq!(
        carried.cursor_counts(),
        CursorCounts {
            cursors: 1,
            unfinished: 0,
        },
        "a fully decoded object waits on no later pass: {:?}",
        carried.decode_cursors_for_test()
    );
    // Twin: an ordinary filesystem proves the join and completes.
    let (outcome, carried) = run(true, 0xef53);
    assert!(
        outcome.modules()[0].tables_scan_finished,
        "{:?}",
        outcome.skipped()
    );
    assert_eq!(
        carried.cursor_counts(),
        CursorCounts {
            cursors: 1,
            unfinished: 0
        }
    );
}

/// Cgroup inventory on an overlay rootfs: scoped collection
/// deactivates the kernel witness, so the overlay provider refuses
/// with the witness-unavailable gap — but the scan must still
/// publish the found module with that named gap (PARTIAL coverage
/// downstream), never an empty view. No proof is claimed: the
/// tables scan never finishes on the degraded module.
#[test]
fn cgroup_scoped_scan_publishes_overlay_module_with_unproven_gap() {
    let dir = tempfile::tempdir().unwrap();
    let (outcome, so_path) = scan_overlay_provider(&dir, true, None);
    let modules = outcome.modules();
    assert_eq!(
        modules.len(),
        1,
        "scoped collection publishes the found overlay module, got {modules:?} with skips {:?}",
        outcome.skipped(),
    );
    assert_eq!(modules[0].path, so_path.display().to_string());
    assert!(
        !modules[0].tables_scan_finished,
        "the degraded module claims no finished tables scan"
    );
    assert!(
        outcome.skipped().iter().any(|skip| skip.reason
            == "original_file_unproven: kernel witness unavailable: \
                    scoped collection deactivates the kernel proof"),
        "the named unavailable gap stands, got {:?}",
        outcome.skipped(),
    );
}

/// Healthy twin: without scoped collection the witness proves the
/// fresh mapping and the module joins with no unproven gap (the
/// `--system`/`--pid` shape on overlayfs).
#[test]
fn unscoped_scan_with_proven_witness_joins_without_gap() {
    let dir = tempfile::tempdir().unwrap();
    let (outcome, so_path) = scan_overlay_provider(
        &dir,
        false,
        Some(WitnessOutcome {
            verdict: WitnessVerdict::SameFile,
            diagnosis: None,
        }),
    );
    let modules = outcome.modules();
    assert_eq!(
        modules.len(),
        1,
        "a proven overlay module joins, got {modules:?} with skips {:?}",
        outcome.skipped(),
    );
    assert_eq!(modules[0].path, so_path.display().to_string());
    assert!(
        outcome
            .skipped()
            .iter()
            .all(|skip| !skip.reason.contains("original_file_unproven")),
        "a proven join carries no unproven gap, got {:?}",
        outcome.skipped(),
    );
}

/// Soundness twin: a proven-another-file verdict still refuses,
/// even under scoped collection — a stale lower mapping never
/// publishes the fresh upper file's facts.
#[test]
fn cgroup_scoped_scan_refuses_proven_stale_overlay_module() {
    let dir = tempfile::tempdir().unwrap();
    let (outcome, _) = scan_overlay_provider(
        &dir,
        true,
        Some(WitnessOutcome {
            verdict: WitnessVerdict::OtherFile,
            diagnosis: None,
        }),
    );
    assert!(
        outcome.modules().is_empty(),
        "a proven-stale mapping never publishes, got {:?}",
        outcome.modules(),
    );
    assert!(
        outcome
            .skipped()
            .iter()
            .any(|skip| skip.reason.contains("original_file_unproven")),
        "the stale refusal carries the finite gap, got {:?}",
        outcome.skipped(),
    );
}

/// Boundary twins: budget exhaustion and anchor failure keep
/// refusing under scoped collection — only the unavailable family
/// (the witness never ran) degrades to publish-with-gap.
#[test]
fn cgroup_scoped_scan_refuses_exhausted_and_anchor_failures() {
    for verdict in [
        WitnessVerdict::Failed(WitnessFailure::BudgetExhausted),
        WitnessVerdict::Failed(WitnessFailure::AnchorBindingFailed),
    ] {
        let dir = tempfile::tempdir().unwrap();
        let (outcome, _) = scan_overlay_provider(
            &dir,
            true,
            Some(WitnessOutcome {
                verdict,
                diagnosis: None,
            }),
        );
        assert!(
            outcome.modules().is_empty(),
            "a {verdict:?} refusal never publishes, got {:?}",
            outcome.modules(),
        );
    }
}

/// Scope twin: without scoped collection an unavailable witness
/// keeps refusing (the `--system`/`--pid` fail-closed shape where
/// the proof substrate itself is broken) — only the
/// userspace-only cgroup path degrades.
/// How the fallback fixture answers a `map_files` open: serve a
/// fixture file (cloned per open), or fail with a scripted errno.
enum MapFilesScript {
    Serve(File),
    Fail(i32),
}

/// A scan fixture whose target-root open is scripted while its
/// `map_files` range opens a real fixture file: the sandboxed-process
/// shape (an unreachable root, a working `map_files` route), with the
/// maps key, guards and ELF facts all real.
struct MapFilesFallbackFixture {
    _dir: tempfile::TempDir,
    path: PathBuf,
    key: ObjectKey,
    view: ProcessView,
    maps: String,
    mem: File,
    log: std::rc::Rc<std::cell::RefCell<Vec<String>>>,
    /// Scripted target-root open failure; `None` performs the real
    /// open (the healthy route).
    root_failure: Option<MappedOpenError>,
    map_files: MapFilesScript,
    /// Scripted `vm_file` identities (held fd with its filesystem
    /// magic, target range).
    mapped: Option<(
        crate::discovery::identity::MappedFile,
        crate::discovery::identity::FileIdentity,
    )>,
    /// A held handle to the fixture file after its path was
    /// unlinked: the replaced-on-disk shape (the maps line reads
    /// `<path> (deleted)` while the running bytes stay open).
    deleted_held: Option<File>,
    /// Scripted mount-table emptiness for the exemption probe;
    /// `None` runs the live probe (this fixture's own table reads
    /// nonempty). `Some(false)` scripts both collapsed states at
    /// once: an unreadable and a nonempty table both keep the guard.
    mountinfo_empty: Option<bool>,
    /// Scripted re-stated key of the served file for the
    /// exempt-path maps-key check; `None` stats the live fd.
    restated: Option<ObjectKey>,
    /// Scripted re-stat failure for the exempt-path maps-key
    /// check; `Some` fails the re-stat instead of keying the fd.
    restated_err: Option<String>,
}

struct MapFilesFallbackMemory {
    file: File,
}

impl ScanMemory for MapFilesFallbackMemory {
    fn read_memory_at(&self, bytes: &mut [u8], offset: u64) -> std::io::Result<usize> {
        self.file.read_at(bytes, offset)
    }
}

impl ScanIo for MapFilesFallbackFixture {
    type Memory = MapFilesFallbackMemory;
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
    ) -> std::io::Result<MapFilesFallbackMemory> {
        Ok(MapFilesFallbackMemory {
            file: self.mem.try_clone()?,
        })
    }
    fn open_mapped_object(
        &mut self,
        view: &ProcessView,
        path: &str,
        budget: &mut CaptureWorkBudget,
    ) -> Result<File, MappedOpenError> {
        self.log.borrow_mut().push(format!("root open {path}"));
        match &self.root_failure {
            Some(failure) => Err(failure.clone()),
            // The healthy route: the real open, mirroring the
            // default (the fixture path exists under our own root).
            None => match view.with_filesystem(budget, |filesystem, _| {
                Ok(filesystem.open_mapped_object(Path::new(path)))
            }) {
                Ok(opened) => opened,
                Err(reason) => Err(MappedOpenError {
                    reason,
                    foreign_target_root: None,
                    errno: None,
                }),
            },
        }
    }
    fn open_map_files(
        &mut self,
        view: &ProcessView,
        start: u64,
        end: u64,
        _budget: &mut CaptureWorkBudget,
    ) -> std::io::Result<File> {
        self.log
            .borrow_mut()
            .push(format!("map_files {start:x}-{end:x} pid {}", view.pid()));
        match &self.map_files {
            MapFilesScript::Serve(file) => file.try_clone(),
            MapFilesScript::Fail(errno) => Err(std::io::Error::from_raw_os_error(*errno)),
        }
    }
    fn held_identity(&mut self, file: &File) -> Option<crate::discovery::identity::MappedFile> {
        match self.mapped {
            Some((held, _)) => Some(held),
            None => crate::discovery::identity::self_mapped_file(file).ok(),
        }
    }
    fn range_identity(
        &mut self,
        view: &ProcessView,
        start: u64,
        end: u64,
        _: &mut CaptureWorkBudget,
    ) -> Result<std::io::Result<crate::discovery::identity::FileIdentity>, String> {
        match self.mapped {
            Some((_, range)) => Ok(Ok(range)),
            None => view.run_while_same(|| {
                crate::discovery::identity::map_files_identity(view.pid(), start, end)
            }),
        }
    }
    fn target_mountinfo_is_empty(
        &mut self,
        view: &ProcessView,
        mounts: &mut crate::process::MountTableCache,
        budget: &mut CaptureWorkBudget,
    ) -> bool {
        match self.mountinfo_empty {
            Some(scripted) => scripted,
            // The live probe, deciding through the shared predicate.
            None => mountinfo_read_is_empty(&view.open_then_cached_mountinfo(
                |_| Ok(()),
                mounts,
                budget,
            )),
        }
    }
    fn restated_fd_key(&mut self, file: &File) -> std::io::Result<ObjectKey> {
        if let Some(reason) = &self.restated_err {
            return Err(std::io::Error::other(reason.clone()));
        }
        match self.restated {
            Some(key) => Ok(key),
            // The live re-stat, mirroring the default.
            None => file.metadata().map(|metadata| ObjectKey {
                device: Device {
                    major: u64::from(libc::major(metadata.dev())),
                    minor: u64::from(libc::minor(metadata.dev())),
                },
                inode: metadata.ino(),
            }),
        }
    }
    fn final_generation(
        &mut self,
        view: &ProcessView,
        _: &mut CaptureWorkBudget,
    ) -> Result<(), String> {
        view.run_while_same(|| ())
    }
}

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
        let view = ProcessView::open(ProcessViewId(72), std::process::id()).unwrap();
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
        identity: crate::discovery::identity::FileIdentity,
    ) -> crate::discovery::identity::MappedFile {
        crate::discovery::identity::MappedFile {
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
    use crate::discovery::identity::FileIdentity;
    let mut fixture = MapFilesFallbackFixture::new();
    let identity = FileIdentity { dev: 37, ino: 9 };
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
    use crate::discovery::identity::FileIdentity;
    let mut fixture = MapFilesFallbackFixture::new();
    let identity = FileIdentity { dev: 37, ino: 9 };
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
    use crate::discovery::identity::FileIdentity;
    let mut fixture = MapFilesFallbackFixture::new();
    fixture.root_failure = Some(MapFilesFallbackFixture::unreachable_root());
    fixture.map_files = MapFilesScript::Serve(File::open(fixture.path.clone()).unwrap());
    fixture.mapped = Some((
        MapFilesFallbackFixture::scripted_held(FileIdentity { dev: 37, ino: 9 }),
        FileIdentity { dev: 37, ino: 10 },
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
    use crate::discovery::identity::FileIdentity;
    let mut fixture = MapFilesFallbackFixture::new();
    let identity = FileIdentity { dev: 37, ino: 9 };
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
    use crate::discovery::identity::{FileIdentity, MappedFile};
    let mut fixture = MapFilesFallbackFixture::new();
    fixture.set_arbitrary_key(8, 1, 999, "/libfixture-arbitrary.so");
    fixture.root_failure = Some(MapFilesFallbackFixture::unreachable_root());
    fixture.map_files = MapFilesScript::Serve(File::open(fixture.path.clone()).unwrap());
    let proven = FileIdentity {
        dev: libc::makedev(8, 1),
        ino: 999,
    };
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
    use crate::discovery::identity::{FileIdentity, MappedFile};
    let mut fixture = MapFilesFallbackFixture::new();
    fixture.set_arbitrary_key(8, 1, 999, "/libfixture-arbitrary.so");
    fixture.root_failure = Some(MapFilesFallbackFixture::unreachable_root());
    fixture.map_files = MapFilesScript::Serve(File::open(fixture.path.clone()).unwrap());
    let proven = FileIdentity {
        dev: libc::makedev(8, 1),
        ino: 999,
    };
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
    use crate::discovery::identity::{FileIdentity, MappedFile};
    let mut fixture = MapFilesFallbackFixture::new();
    fixture.set_arbitrary_key(8, 1, 999, "/libfixture-arbitrary.so");
    fixture.root_failure = Some(MapFilesFallbackFixture::unreachable_root());
    fixture.map_files = MapFilesScript::Serve(File::open(fixture.path.clone()).unwrap());
    let proven = FileIdentity {
        dev: libc::makedev(8, 1),
        ino: 999,
    };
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
    use crate::discovery::identity::FileIdentity;
    let mut fixture = MapFilesFallbackFixture::new();
    let identity = FileIdentity { dev: 37, ino: 9 };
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
    use crate::discovery::identity::{FileIdentity, MappedFile};
    let mut fixture = MapFilesFallbackFixture::new();
    fixture.set_arbitrary_key(8, 1, 999, "/libfixture-arbitrary.so");
    fixture.root_failure = Some(MapFilesFallbackFixture::unreachable_root());
    fixture.map_files = MapFilesScript::Serve(File::open(fixture.path.clone()).unwrap());
    let proven = FileIdentity {
        dev: libc::makedev(8, 1),
        ino: 999,
    };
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
    use crate::discovery::identity::FileIdentity;
    let mut fixture = MapFilesFallbackFixture::new();
    let identity = FileIdentity { dev: 37, ino: 9 };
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
    use crate::discovery::identity::FileIdentity;
    let mut fixture = MapFilesFallbackFixture::new();
    let identity = FileIdentity { dev: 37, ino: 9 };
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
    use crate::discovery::identity::FileIdentity;
    let mut fixture = MapFilesFallbackFixture::new();
    let identity = FileIdentity { dev: 37, ino: 9 };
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
    use crate::discovery::identity::FileIdentity;
    let mut fixture = MapFilesFallbackFixture::new();
    fixture.set_deleted_unlinked();
    let identity = FileIdentity { dev: 37, ino: 9 };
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
    use crate::discovery::identity::FileIdentity;
    let mut fixture = MapFilesFallbackFixture::new();
    fixture.set_deleted_unlinked();
    let identity = FileIdentity { dev: 37, ino: 9 };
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
    use crate::discovery::identity::FileIdentity;
    let mut fixture = MapFilesFallbackFixture::new();
    fixture.set_deleted_suffix();
    fixture.map_files = MapFilesScript::Serve(File::open(fixture.path.clone()).unwrap());
    fixture.mapped = Some((
        MapFilesFallbackFixture::scripted_held(FileIdentity { dev: 37, ino: 9 }),
        FileIdentity { dev: 37, ino: 10 },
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
    use crate::discovery::identity::FileIdentity;
    let mut fixture = MapFilesFallbackFixture::new();
    fixture.set_deleted_suffix();
    let identity = FileIdentity { dev: 37, ino: 9 };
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
    use crate::discovery::identity::FileIdentity;
    let mut fixture = MapFilesFallbackFixture::new();
    fixture.render_deleted_maps_with("/memfd:libfixture");
    let identity = FileIdentity { dev: 37, ino: 9 };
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
    use crate::discovery::identity::FileIdentity;
    let mut fixture = MapFilesFallbackFixture::new();
    let identity = FileIdentity { dev: 37, ino: 9 };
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

/// Safety twin: foreign-root ENOENT with a disagreeing VMA refuses
/// by name, exactly like the ESRCH shape.
#[test]
fn map_files_fallback_refuses_foreign_enoent_when_the_vma_identity_differs() {
    use crate::discovery::identity::FileIdentity;
    let mut fixture = MapFilesFallbackFixture::new();
    fixture.root_failure = Some(MapFilesFallbackFixture::foreign_enoent());
    fixture.map_files = MapFilesScript::Serve(File::open(fixture.path.clone()).unwrap());
    fixture.mapped = Some((
        MapFilesFallbackFixture::scripted_held(FileIdentity { dev: 37, ino: 9 }),
        FileIdentity { dev: 37, ino: 10 },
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

/// Scope twin: ENOENT under the observer's own root is a genuinely
/// missing file, not a jail — no `map_files` attempt even when the
/// route would serve, and the original gap stays verbatim.
#[test]
fn map_files_fallback_ignores_same_root_enoent() {
    use crate::discovery::identity::FileIdentity;
    let mut fixture = MapFilesFallbackFixture::new();
    let identity = FileIdentity { dev: 37, ino: 9 };
    fixture.root_failure = Some(MapFilesFallbackFixture::same_root_enoent());
    fixture.map_files = MapFilesScript::Serve(File::open(fixture.path.clone()).unwrap());
    fixture.mapped = Some((MapFilesFallbackFixture::scripted_held(identity), identity));
    let (outcome, examined, _, _) = fixture.run(&mut CaptureWorkBudget::default()).unwrap();
    let subject = fixture.path.display().to_string();
    assert!(
        examined.iter().all(|object| object.key != fixture.key),
        "the missing object must stay unexamined, got {examined:?}"
    );
    let skip = outcome
        .skipped()
        .iter()
        .find(|skip| skip.subject == subject)
        .unwrap_or_else(|| panic!("a named gap must remain, got {:?}", outcome.skipped()));
    assert_eq!(
        skip.reason,
        "opening object within retained target root: No such file or directory (os error 2)",
        "the same-root gap keeps its exact wording"
    );
    assert!(
        fixture
            .log
            .borrow()
            .iter()
            .all(|line| !line.starts_with("map_files")),
        "the same-root failure must not touch map_files, got {:?}",
        fixture.log.borrow()
    );
}

/// Stacked-fallback twin: in a same-namespace chroot the host
/// fallback runs first and, when it fails, the preserved target
/// errno still triggers `map_files` second. The stacked gap keeps
/// both annotations in order, then the foreign suffix.
#[test]
fn map_files_fallback_stacks_after_a_failed_host_fallback_in_a_shared_namespace() {
    use crate::discovery::identity::FileIdentity;
    let mut fixture = MapFilesFallbackFixture::new();
    let identity = FileIdentity { dev: 37, ino: 9 };
    fixture.root_failure = Some(MappedOpenError {
        reason: "opening object within retained target root: No such file or directory \
                     (os error 2) (host-root fallback: open failed: No such file or directory \
                     (os error 2))"
            .into(),
        foreign_target_root: Some("/proc/12345/root".into()),
        errno: Some(libc::ENOENT),
    });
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
    let host = skip
        .reason
        .find("(host-root fallback:")
        .unwrap_or_else(|| panic!("the host attempt stays recorded, got {:?}", skip.reason));
    let map_files = skip
        .reason
        .find("(map_files fallback:")
        .unwrap_or_else(|| panic!("the second attempt stays recorded, got {:?}", skip.reason));
    assert!(
        host < map_files,
        "the host attempt precedes the map_files attempt, got {:?}",
        skip.reason
    );
    assert!(
        skip.reason
            .contains("(target root /proc/12345/root differs from the observer root)"),
        "the foreign root keeps its suffix, got {:?}",
        skip.reason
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

#[test]
fn unscoped_scan_with_unavailable_witness_keeps_refusing() {
    let dir = tempfile::tempdir().unwrap();
    let (outcome, _) = scan_overlay_provider(
        &dir,
        false,
        Some(WitnessOutcome {
            verdict: WitnessVerdict::Failed(WitnessFailure::Unavailable),
            diagnosis: None,
        }),
    );
    assert!(
        outcome.modules().is_empty(),
        "an unscoped unavailable refusal never publishes, got {:?}",
        outcome.modules(),
    );
    assert!(
        outcome
            .skipped()
            .iter()
            .any(|skip| skip.reason == GAP_WITNESS_UNAVAILABLE),
        "the canonical unavailable gap stands, got {:?}",
        outcome.skipped(),
    );
}

/// Build a cc `.so`, then patch it into the Fedora separate-code
/// shape: the first executable LOAD covers file `[0, 0x1000)` and the
/// named data section moves to `[data_start, data_start + data_len)`
/// inside it. Only two surgical patches (one program header, one
/// section header); every other header — including the export tables
/// — is the linker's own. Fails loudly when the host toolchain
/// cannot build the shape (never a silent skip).
fn patch_rx_data_shape(so_bytes: &[u8], data_start: u64, data_len: u64) -> Vec<u8> {
    fn le_u16_at(bytes: &[u8], offset: usize) -> u16 {
        u16::from_le_bytes(bytes[offset..offset + 2].try_into().unwrap())
    }
    fn le_u32_at(bytes: &[u8], offset: usize) -> u32 {
        u32::from_le_bytes(bytes[offset..offset + 4].try_into().unwrap())
    }
    fn le_u64_at(bytes: &[u8], offset: usize) -> u64 {
        u64::from_le_bytes(bytes[offset..offset + 8].try_into().unwrap())
    }
    assert_eq!(&so_bytes[..4], b"\x7fELF", "a cc .so is ELF");
    assert_eq!(so_bytes[4], 2, "the test .so is 64-bit");
    assert!(
        so_bytes.len() as u64 >= 0x1000,
        "the test .so covers the patched RX file range"
    );
    let mut patched = so_bytes.to_vec();
    // First executable LOAD -> file [0, 0x1000), matching the fixture's
    // scripted r-xp mapping (file offset 0, length 0x1000).
    let phoff = le_u64_at(&patched, 0x20) as usize;
    let phentsize = le_u16_at(&patched, 0x36) as usize;
    let phnum = le_u16_at(&patched, 0x38) as usize;
    let mut rx_patched = false;
    for index in 0..phnum {
        let base = phoff + index * phentsize;
        let p_type = le_u32_at(&patched, base);
        let p_flags = le_u32_at(&patched, base + 4);
        if p_type == 1 && p_flags & 0x1 != 0 {
            let p_vaddr = le_u64_at(&patched, base + 16);
            let p_memsz = le_u64_at(&patched, base + 40);
            let p_align = le_u64_at(&patched, base + 48);
            assert_eq!(
                p_vaddr % p_align,
                0,
                "the RX LOAD stays congruent after the offset patch"
            );
            patched[base + 8..base + 16].copy_from_slice(&0u64.to_le_bytes());
            patched[base + 16..base + 24].copy_from_slice(&p_vaddr.to_le_bytes());
            patched[base + 32..base + 40].copy_from_slice(&0x1000u64.to_le_bytes());
            patched[base + 40..base + 48].copy_from_slice(&p_memsz.max(0x1000).to_le_bytes());
            rx_patched = true;
            break;
        }
    }
    assert!(rx_patched, "the test .so has an executable LOAD");
    // The data section moves inside the patched RX file range.
    let shoff = le_u64_at(&patched, 0x28) as usize;
    let shentsize = le_u16_at(&patched, 0x3a) as usize;
    let shnum = le_u16_at(&patched, 0x3c) as usize;
    let shstrndx = le_u16_at(&patched, 0x3e) as usize;
    let str_base = shoff + shstrndx * shentsize;
    let str_off = le_u64_at(&patched, str_base + 24) as usize;
    let section_name = |base: usize| -> &[u8] {
        let name_off = le_u32_at(&patched, base) as usize;
        let start = str_off + name_off;
        let end = patched[start..]
            .iter()
            .position(|byte| *byte == 0)
            .map(|len| start + len)
            .unwrap_or(patched.len());
        &patched[start..end]
    };
    let mut data_patched = false;
    for index in 0..shnum {
        let base = shoff + index * shentsize;
        if section_name(base) != b".rodata" {
            continue;
        }
        let flags = le_u64_at(&patched, base + 8);
        assert_eq!(flags & 0x6, 0x2, ".rodata is allocated non-executable data");
        patched[base + 24..base + 32].copy_from_slice(&data_start.to_le_bytes());
        patched[base + 32..base + 40].copy_from_slice(&data_len.to_le_bytes());
        data_patched = true;
        break;
    }
    assert!(data_patched, "the test .so has a .rodata section");
    assert!(
        data_start
            .checked_add(data_len)
            .is_some_and(|end| end <= 0x1000),
        "the data range fits the patched RX file range"
    );
    patched
}

/// cc-built provider mutated into the Fedora shape: `.rodata` file
/// bytes described inside the executable LOAD. Returns the fixture
/// with the provider file replaced (same path, same dev/ino).
fn rx_data_fixture(data_start: u64, data_len: u64) -> BracketFixture {
    rx_data_fixture_patched(data_start, data_len, |_| {})
}

/// `rx_data_fixture` plus one more surgical patch over the patched
/// provider bytes (a second described range, a corrupt claim).
fn rx_data_fixture_patched(
    data_start: u64,
    data_len: u64,
    patch: impl FnOnce(&mut Vec<u8>),
) -> BracketFixture {
    let source = "const int p11scope_rx_anchor = 42;\nint p11scope_rx_probe = 1;\n";
    let dir = tempfile::tempdir().unwrap();
    let src_path = dir.path().join("rxprobe.c");
    let so_path = dir.path().join("rxprobe.so");
    std::fs::write(&src_path, source).unwrap();
    let built = std::process::Command::new("cc")
        .args(["-shared", "-fPIC", "-O0"])
        .arg(&src_path)
        .arg("-o")
        .arg(&so_path)
        .status()
        .unwrap();
    assert!(built.success(), "fixture .so build failed: {built}");
    let so_bytes = std::fs::read(&so_path).unwrap();
    let mut patched = patch_rx_data_shape(&so_bytes, data_start, data_len);
    patch(&mut patched);
    let fixture = BracketFixture::new(8, false);
    std::fs::write(&fixture.path, &patched).unwrap();
    fixture
}

/// WEAK form (Fedora owned-provider): described data bytes live in
/// the RX LOAD but hold no table. The scan examines those bytes with
/// the mapping reader instead of filing the not-scanned gap: no gap
/// row, verified absence, finished, unstopped — the 0.8.0 verdict.
#[test]
fn rx_described_note_bytes_are_examined_instead_of_gapped() {
    let mut fixture = rx_data_fixture(0x300, 0x60);
    let mut budget = CaptureWorkBudget::default();
    let outcome = fixture.run(&mut budget).expect("the scan runs");
    let ScanOutcome::Scanned {
        modules, skipped, ..
    } = outcome
    else {
        panic!("scripted memory is readable");
    };
    let module = modules
        .iter()
        .find(|module| module.path == fixture.path.display().to_string())
        .expect("the hinted provider is scanned");
    assert_eq!(
        module.rx_segment_proof,
        RxSegmentProof::HoldsData,
        "the oracle shape holds data in RX"
    );
    assert!(
        !skipped
            .iter()
            .any(|skip| skip.subject == module.path && reason_is_rx_gap(&skip.reason)),
        "examined RX bytes file no gap: {skipped:?}"
    );
    assert!(
        skipped
            .iter()
            .any(|skip| skip.subject == module.path && skip.reason.contains(NO_TABLE_FOUND_MARKER)),
        "the empty decode keeps verified absence: {skipped:?}"
    );
    assert!(module.tables_scan_finished, "the examined scan finishes");
    assert!(
        !module.tables_decode_stopped,
        "the examined scan is unstopped"
    );
}

/// STRONG form (noseparate-code `.rodata` in RX): a const table
/// lives at RX-mapped bytes. The scan decodes it from the described
/// range with the mapping reader — the table is found, no gap files,
/// the scan finishes.
#[test]
fn rx_mapped_const_table_is_found_not_gapped() {
    use std::os::unix::fs::FileExt as _;
    // File [0x500, 0xa00): real alignment padding in the test .so,
    // described as data only by the patched `.rodata` — clear of the
    // file's real metadata ([0x270, 0x490)), where the decoder
    // rightly refuses table candidates as non-witnesses.
    let mut fixture = rx_data_fixture(0x500, 0x500);
    // The proven table blob, written at the RX-mapped address of file
    // 0x500 (the fixture's r-xp mapping covers file [0, 0x1000) at
    // [0x1000, 0x2000)): version [2, 40], slot targets in the own
    // text mapping and /dependency.so, like `populate_provider_memory`.
    let base = 0x1500u64;
    let width = 8usize;
    let mut table = vec![0u8; 69 * width];
    table[..2].copy_from_slice(&[2, 40]);
    for slot in 0..68 {
        let pointer: u64 = match slot {
            0 => 0x1100,
            1 => 0,
            _ => 0x9100,
        };
        table[(slot + 1) * width..(slot + 2) * width]
            .copy_from_slice(&pointer.to_le_bytes()[..width]);
    }
    fixture.mem.write_all_at(&table, base).unwrap();
    let mut budget = CaptureWorkBudget::default();
    let outcome = fixture.run(&mut budget).expect("the scan runs");
    let ScanOutcome::Scanned {
        modules, skipped, ..
    } = outcome
    else {
        panic!("scripted memory is readable");
    };
    let module = modules
        .iter()
        .find(|module| module.path == fixture.path.display().to_string())
        .expect("the hinted provider is scanned");
    assert_eq!(
        module.rx_segment_proof,
        RxSegmentProof::HoldsData,
        "the oracle shape holds data in RX"
    );
    assert!(
        !module.tables.is_empty(),
        "the RX-mapped table is found: {skipped:?}"
    );
    assert!(
        module.tables.iter().any(|table| table.address == base),
        "the table decodes at its RX address: {:?}",
        module
            .tables
            .iter()
            .map(|table| table.address)
            .collect::<Vec<_>>()
    );
    assert!(
        !skipped
            .iter()
            .any(|skip| skip.subject == module.path && reason_is_rx_gap(&skip.reason)),
        "examined RX bytes file no gap: {skipped:?}"
    );
    assert!(module.tables_scan_finished, "the examined scan finishes");
}

/// Patch the named ELF64 section header's file range (and its
/// address, when given). Fails loudly when the section is absent.
fn patch_named_section(bytes: &mut [u8], name: &[u8], offset: u64, size: u64, addr: Option<u64>) {
    let le_u16 =
        |bytes: &[u8], at: usize| u16::from_le_bytes(bytes[at..at + 2].try_into().unwrap());
    let le_u32 =
        |bytes: &[u8], at: usize| u32::from_le_bytes(bytes[at..at + 4].try_into().unwrap());
    let le_u64 =
        |bytes: &[u8], at: usize| u64::from_le_bytes(bytes[at..at + 8].try_into().unwrap());
    let shoff = le_u64(bytes, 0x28) as usize;
    let shentsize = le_u16(bytes, 0x3a) as usize;
    let shnum = le_u16(bytes, 0x3c) as usize;
    let shstrndx = le_u16(bytes, 0x3e) as usize;
    let str_off = le_u64(bytes, shoff + shstrndx * shentsize + 24) as usize;
    for index in 0..shnum {
        let base = shoff + index * shentsize;
        let start = str_off + le_u32(bytes, base) as usize;
        let end = start + bytes[start..].iter().position(|byte| *byte == 0).unwrap();
        if &bytes[start..end] != name {
            continue;
        }
        if let Some(addr) = addr {
            bytes[base + 16..base + 24].copy_from_slice(&addr.to_le_bytes());
        }
        bytes[base + 24..base + 32].copy_from_slice(&offset.to_le_bytes());
        bytes[base + 32..base + 40].copy_from_slice(&size.to_le_bytes());
        return;
    }
    panic!(
        "the test .so has a {} section",
        String::from_utf8_lossy(name)
    );
}

/// Virtual address of the first executable LOAD of an ELF64 file.
fn rx_load_vaddr(bytes: &[u8]) -> u64 {
    let le_u16 = |at: usize| u16::from_le_bytes(bytes[at..at + 2].try_into().unwrap());
    let le_u32 = |at: usize| u32::from_le_bytes(bytes[at..at + 4].try_into().unwrap());
    let le_u64 = |at: usize| u64::from_le_bytes(bytes[at..at + 8].try_into().unwrap());
    let (phoff, phentsize, phnum) = (le_u64(0x20) as usize, le_u16(0x36) as usize, le_u16(0x38));
    (0..usize::from(phnum))
        .map(|index| phoff + index * phentsize)
        .find(|base| le_u32(*base) == 1 && le_u32(base + 4) & 0x1 != 0)
        .map(|base| le_u64(base + 16))
        .expect("the test .so has an executable LOAD")
}

/// Replace the provider's first executable mapping (`[0x1000,
/// 0x2000)` at file 0) with `pieces` (start, end, file offset) in
/// both maps snapshots; an empty list unmaps it.
fn replace_rx_mapping(fixture: &mut BracketFixture, pieces: &[(u64, u64, u64)]) {
    const PREFIX: &str = "1000-2000 r-xp 00000000 ";
    for maps in [&mut fixture.maps_a, &mut fixture.maps_b] {
        let line = maps
            .lines()
            .find(|line| line.starts_with(PREFIX))
            .expect("the provider's executable mapping")
            .to_string();
        let identity = line.strip_prefix(PREFIX).unwrap();
        let replacement: String = pieces
            .iter()
            .map(|(start, end, offset)| format!("{start:x}-{end:x} r-xp {offset:08x} {identity}\n"))
            .collect();
        *maps = maps.replace(&format!("{line}\n"), &replacement);
    }
}

/// A proven version-(2,40) table blob at `base`, slot targets in the
/// own text mapping and /dependency.so (the STRONG-form layout).
fn write_rx_table(fixture: &BracketFixture, base: u64) {
    use std::os::unix::fs::FileExt as _;
    let width = 8usize;
    let mut table = vec![0u8; 69 * width];
    table[..2].copy_from_slice(&[2, 40]);
    for slot in 0..68 {
        let pointer: u64 = match slot {
            0 => 0x1100,
            1 => 0,
            _ => 0x9100,
        };
        table[(slot + 1) * width..(slot + 2) * width].copy_from_slice(&pointer.to_le_bytes());
    }
    fixture.mem.write_all_at(&table, base).unwrap();
}

/// A standard `PKCS 11` interface triple at `at` naming `table`; the
/// name lives in the provider's second executable mapping.
fn write_interface_triple(fixture: &BracketFixture, at: u64, table: u64) {
    use std::os::unix::fs::FileExt as _;
    for (slot, value) in [0xb100u64, table, 0].into_iter().enumerate() {
        fixture
            .mem
            .write_all_at(&value.to_le_bytes(), at + slot as u64 * 8)
            .unwrap();
    }
    fixture.mem.write_all_at(b"PKCS 11\0", 0xb100).unwrap();
}

/// One unarmed scan of the hinted provider: its module and the rows.
fn scan_rx_module(fixture: &mut BracketFixture) -> (ScannedModule, Vec<Skipped>) {
    let mut budget = CaptureWorkBudget::default();
    let outcome = fixture.run(&mut budget).expect("the scan runs");
    let ScanOutcome::Scanned {
        modules, skipped, ..
    } = outcome
    else {
        panic!("scripted memory is readable");
    };
    let module = modules
        .into_iter()
        .find(|module| module.path == fixture.path.display().to_string())
        .expect("the hinted provider is scanned");
    (module, skipped)
}

fn has_rx_gap(module: &ScannedModule, skipped: &[Skipped]) -> bool {
    skipped
        .iter()
        .any(|skip| skip.subject == module.path && reason_is_rx_gap(&skip.reason))
}

fn has_no_table_row(module: &ScannedModule, skipped: &[Skipped]) -> bool {
    skipped
        .iter()
        .any(|skip| skip.subject == module.path && skip.reason.contains(NO_TABLE_FOUND_MARKER))
}

/// An unreadable RX claim (a section whose file range lies past EOF
/// but whose address names executable bytes) beside readable
/// described data: the readable range is examined, but the poisoned
/// claim was never read, so the gap still files.
#[test]
fn rx_poisoned_claim_beside_described_data_keeps_the_gap() {
    let mut fixture = rx_data_fixture_patched(0x300, 0x60, |bytes| {
        let vaddr = rx_load_vaddr(bytes);
        let past_end = bytes.len() as u64 + 0x1000;
        patch_named_section(bytes, b".comment", past_end, 0x10, Some(vaddr + 0x10));
    });
    let (module, skipped) = scan_rx_module(&mut fixture);
    assert_eq!(
        module.rx_segment_proof,
        RxSegmentProof::HoldsData,
        "the readable .rodata claim still proves data in RX"
    );
    assert!(
        has_rx_gap(&module, &skipped),
        "a poisoned RX claim keeps the gap: {skipped:?}"
    );
    assert!(
        !has_no_table_row(&module, &skipped),
        "no verified absence over a poisoned surface: {skipped:?}"
    );
    assert!(
        !module.tables_scan_finished,
        "the gapped scan never finishes"
    );
}

/// A described range only partly covered by readable executable
/// mappings: the mapped pieces are examined and the unmapped
/// remainder keeps the named gap (hole at start, middle and end).
/// Healthy twin: a contiguous split over two mappings covers the
/// whole range and keeps verified absence.
#[test]
fn rx_partly_mapped_described_range_keeps_the_gap() {
    // Described range: file [0x500, 0xa00).
    type Pieces<'a> = &'a [(u64, u64, u64)];
    let holes: [(&str, Pieces<'_>); 4] = [
        ("hole at start", &[(0x1800, 0x2000, 0x800)]),
        (
            "hole in middle",
            &[(0x1000, 0x1600, 0), (0x1800, 0x2000, 0x800)],
        ),
        ("hole at end", &[(0x1000, 0x1800, 0)]),
        ("unmapped", &[]),
    ];
    for (label, pieces) in holes {
        let mut fixture = rx_data_fixture(0x500, 0x500);
        replace_rx_mapping(&mut fixture, pieces);
        let (module, skipped) = scan_rx_module(&mut fixture);
        assert_eq!(
            module.rx_segment_proof,
            RxSegmentProof::HoldsData,
            "{label}"
        );
        assert!(
            has_rx_gap(&module, &skipped),
            "{label}: the unmapped remainder keeps the gap: {skipped:?}"
        );
        assert!(
            !has_no_table_row(&module, &skipped),
            "{label}: no verified absence: {skipped:?}"
        );
        assert!(!module.tables_scan_finished, "{label}: never finished");
    }
    let mut fixture = rx_data_fixture(0x500, 0x500);
    replace_rx_mapping(
        &mut fixture,
        &[(0x1000, 0x1700, 0), (0x1700, 0x2000, 0x700)],
    );
    let (module, skipped) = scan_rx_module(&mut fixture);
    assert!(
        !has_rx_gap(&module, &skipped),
        "a fully covered split range files no gap: {skipped:?}"
    );
    assert!(
        has_no_table_row(&module, &skipped),
        "the covered split keeps verified absence: {skipped:?}"
    );
    assert!(module.tables_scan_finished, "the covered split finishes");
}

/// A completed decode cursor over examined RX data replays only under
/// the same RX mapping layout. Unchanged layout: the replay re-emits
/// verified absence without re-reading the RX range (the staged
/// examination flag carries it). Changed RX-only layout (every data
/// mapping identical): the replay misses and a fresh examine files
/// the gap for the now-unmapped range.
#[test]
fn rx_examined_replay_keys_on_the_rx_mapping_layout() {
    let mut fixture = rx_data_fixture(0x300, 0x60);
    let _mounts = pin_compact_mountinfo(&[&fixture.path]);
    let limits = ScanLimits {
        per_object_bytes: u64::MAX,
        total_bytes: u64::MAX,
    };
    let path = fixture.path.display().to_string();
    let provider = |outcome: &ScanOutcome| {
        outcome
            .modules()
            .iter()
            .find(|module| module.path == path)
            .cloned()
            .expect("the hinted provider is scanned")
    };
    let (first, carried) = armed_scan_pass(&mut fixture, limits, RetainedFileFacts::default());
    let first = first.unwrap();
    assert!(
        !has_rx_gap(&provider(&first), first.skipped()),
        "{:?}",
        first.skipped()
    );
    let (second, carried) = armed_scan_pass(&mut fixture, limits, carried);
    let second = second.unwrap();
    let module = provider(&second);
    assert!(module.tables_scan_finished, "the confirming pass completes");
    assert!(
        !has_rx_gap(&module, second.skipped()),
        "{:?}",
        second.skipped()
    );
    assert!(
        has_no_table_row(&module, second.skipped()),
        "{:?}",
        second.skipped()
    );
    // Unchanged layout: a replay, not a fresh examine.
    fixture.log.borrow_mut().clear();
    let (third, carried) = armed_scan_pass(&mut fixture, limits, carried);
    let third = third.unwrap();
    let module = provider(&third);
    assert!(
        !log_has_memory_read_at(&fixture, 0x1300),
        "the unchanged layout replays without re-reading RX: {:?}",
        fixture.log.borrow()
    );
    assert!(
        !has_rx_gap(&module, third.skipped()),
        "the replay carries the examination: {:?}",
        third.skipped()
    );
    assert!(
        has_no_table_row(&module, third.skipped()),
        "the replay keeps verified absence: {:?}",
        third.skipped()
    );
    assert!(module.tables_scan_finished, "the replay stays finished");
    assert!(!module.tables_decode_stopped, "the replay stays unstopped");
    // RX-only layout change: the described range is no longer mapped.
    replace_rx_mapping(&mut fixture, &[(0x1000, 0x1200, 0)]);
    let (fourth, _) = armed_scan_pass(&mut fixture, limits, carried);
    let fourth = fourth.unwrap();
    let module = provider(&fourth);
    assert!(
        has_rx_gap(&module, fourth.skipped()),
        "an RX-only layout change forces a fresh examine: {:?}",
        fourth.skipped()
    );
    assert!(
        !has_no_table_row(&module, fourth.skipped()),
        "no stale verified absence: {:?}",
        fourth.skipped()
    );
    assert!(
        !module.tables_scan_finished,
        "the gapped re-examine never finishes"
    );
}

/// The RX table sweep walks the absolute word lattice, like the data
/// sweep (page-aligned mappings): a described range starting at 4 mod
/// 8 must still find an 8-byte-aligned LP64 table inside it.
#[test]
fn rx_table_sweep_keeps_the_absolute_word_lattice() {
    let mut fixture = rx_data_fixture(0x504, 0x4fc);
    write_rx_table(&fixture, 0x1508);
    let (module, skipped) = scan_rx_module(&mut fixture);
    assert!(
        module.tables.iter().any(|table| table.address == 0x1508),
        "the aligned table inside an unaligned range decodes: {:?} {skipped:?}",
        module
            .tables
            .iter()
            .map(|table| table.address)
            .collect::<Vec<_>>()
    );
    assert!(!has_rx_gap(&module, &skipped), "{skipped:?}");
    assert!(module.tables_scan_finished, "the examined scan finishes");
}

/// An interface triple in ordinary data naming a table first decoded
/// from described RX bytes links to it (the link step runs over the
/// final table set).
#[test]
fn data_interface_triple_links_an_rx_resident_table() {
    let mut fixture = rx_data_fixture(0x500, 0x500);
    write_rx_table(&fixture, 0x1500);
    // r--p data mapping [0x7000, 0x8000).
    write_interface_triple(&fixture, 0x7100, 0x1500);
    let (module, skipped) = scan_rx_module(&mut fixture);
    let table = module
        .tables
        .iter()
        .position(|table| table.address == 0x1500)
        .unwrap_or_else(|| panic!("the RX table decodes: {skipped:?}"));
    assert_eq!(
        module
            .interfaces
            .iter()
            .filter(|interface| interface.table == Some(table))
            .count(),
        1,
        "the data-resident triple links the RX table: {:?} {skipped:?}",
        module.interfaces
    );
    assert!(!has_rx_gap(&module, &skipped), "{skipped:?}");
}

/// An interface triple in one described RX range naming a table
/// decoded from a later described RX range links to it: the RX
/// sweep's unlinked hints join the module's link step instead of
/// leaking past it.
#[test]
fn rx_interface_triple_links_a_table_from_a_later_rx_range() {
    // Two disjoint described ranges: .rodata [0x500, 0x700) and the
    // (non-allocated) .comment moved to [0x800, 0xb00).
    let mut fixture = rx_data_fixture_patched(0x500, 0x200, |bytes| {
        patch_named_section(bytes, b".comment", 0x800, 0x300, None);
    });
    write_rx_table(&fixture, 0x1800);
    write_interface_triple(&fixture, 0x1500, 0x1800);
    let (module, skipped) = scan_rx_module(&mut fixture);
    let table = module
        .tables
        .iter()
        .position(|table| table.address == 0x1800)
        .unwrap_or_else(|| panic!("the later-range RX table decodes: {skipped:?}"));
    assert_eq!(
        module
            .interfaces
            .iter()
            .filter(|interface| interface.table == Some(table))
            .count(),
        1,
        "the earlier-range triple links the later-range table: {:?} {skipped:?}",
        module.interfaces
    );
    assert!(!has_rx_gap(&module, &skipped), "{skipped:?}");
}

/// Retained-byte accounting charges the described RX range payload
/// on both export-fact cache paths (export and pre-open), exactly.
#[test]
fn retained_fact_bytes_charge_rx_data_ranges() {
    let file = File::open("/bin/sh").unwrap();
    let key = InspectedFileKey {
        device: Device { major: 8, minor: 1 },
        inode: 7,
        pin: pin_of(&file).unwrap(),
        fd_dev: file.metadata().unwrap().dev(),
    };
    let facts = |ranges: Vec<(u64, u64)>| ElfExportFacts {
        abi: ElfAbi::Lp64,
        exports: vec![("C_GetFunctionList".into(), 7)],
        getter_present: false,
        witness_fault: false,
        rx_segment_proof: RxSegmentProof::HoldsData,
        rx_data_ranges: ranges,
        excluded_anchor_ranges: Vec::new(),
    };
    let three = vec![(0x100, 0x200), (0x300, 0x400), (0x500, 0x600)];
    let range = std::mem::size_of::<(u64, u64)>() as u64;
    assert_eq!(
        export_cache_bytes(&key, &facts(three.clone())),
        export_cache_bytes(&key, &facts(Vec::new())) + 3 * range,
        "export facts charge every described RX range"
    );
    let metadata = std::fs::metadata("/bin/sh").unwrap();
    let preopen_key = PreopenFileKey::for_target(
        crate::process::MountNamespaceId {
            device: 1,
            inode: 2,
        },
        Device { major: 8, minor: 1 },
        3,
        &metadata,
    );
    let entry = |ranges| PreopenEntry {
        facts: facts(ranges),
        stored_ns: 0,
    };
    assert_eq!(
        preopen_cache_bytes(&preopen_key, &entry(three)),
        preopen_cache_bytes(&preopen_key, &entry(Vec::new())) + 3 * range,
        "pre-open facts charge every described RX range"
    );
}

fn coverage_map(start: u64, end: u64, file_offset: u64, permissions: &[u8; 4]) -> MapEntry {
    MapEntry {
        start,
        end,
        file_offset,
        permissions: *permissions,
        device: Device { major: 8, minor: 1 },
        inode: 7,
        raw_path: None,
    }
}

fn coverage_piece(start: u64, end: u64, file_offset: u64) -> MapEntry {
    coverage_map(start, end, file_offset, b"r-xp")
}

/// The RX coverage walk proves coverage per byte range: the union of
/// readable executable overlaps must cover every byte of every range.
#[test]
fn rx_range_coverage_is_proven_per_byte_range() {
    let low = coverage_map(0x1000, 0x1600, 0, b"r-xp");
    let high = coverage_map(0x1800, 0x2000, 0x800, b"r-xp");
    let split = coverage_map(0x1600, 0x1800, 0x600, b"r-xp");
    let data = coverage_map(0x4000, 0x5000, 0x500, b"r--p");
    let unreadable = coverage_map(0x1600, 0x1800, 0x600, b"--xp");
    let clock = || Some(0);
    let run = |ranges: &[(u64, u64)], group: &[&MapEntry]| {
        let mut budget = CaptureWorkBudget::default();
        let mut skipped = Vec::new();
        let coverage = rx_range_coverage(ranges, group, &mut budget, &mut skipped, "m", clock)
            .expect("an unbounded walk completes");
        assert!(skipped.is_empty(), "{skipped:?}");
        coverage
    };
    // Fully inside one mapping: complete, one piece at the mapped address.
    assert_eq!(
        run(&[(0x500, 0x600)], &[&low, &data, &high]),
        RxCoverage {
            pieces: vec![coverage_piece(0x1500, 0x1600, 0)],
            complete: true,
        }
    );
    // Hole in the middle [0x600, 0x800): both pieces read, incomplete.
    assert_eq!(
        run(&[(0x500, 0xa00)], &[&low, &data, &high]),
        RxCoverage {
            pieces: vec![
                coverage_piece(0x1500, 0x1600, 0),
                coverage_piece(0x1800, 0x1a00, 0x800),
            ],
            complete: false,
        }
    );
    // Hole at the start and at the end.
    assert!(!run(&[(0x500, 0xa00)], &[&high]).complete, "hole at start");
    assert!(!run(&[(0x500, 0xa00)], &[&low]).complete, "hole at end");
    // A contiguous split, in either order: complete.
    assert!(run(&[(0x500, 0xa00)], &[&low, &split, &high]).complete);
    assert!(run(&[(0x500, 0xa00)], &[&high, &split, &low]).complete);
    // Only a non-executable or an unreadable mapping over the hole:
    // never coverage.
    assert!(!run(&[(0x500, 0xa00)], &[&low, &data, &high]).complete);
    assert!(!run(&[(0x500, 0xa00)], &[&low, &unreadable, &high]).complete);
    // Every range must be covered: one covered, one not.
    let two = run(&[(0x500, 0x600), (0x700, 0x780)], &[&low, &high]);
    assert!(!two.complete, "the second range is unmapped");
    assert_eq!(two.pieces, vec![coverage_piece(0x1500, 0x1600, 0)]);
    // Empty and inverted ranges prove nothing.
    assert!(!run(&[(0x500, 0x500)], &[&low]).complete, "empty range");
    assert!(!run(&[(0x600, 0x500)], &[&low]).complete, "inverted range");
}

/// The coverage walk charges one work unit per range×mapping visit,
/// refuses on a stopped or exhausted budget with one stop row, and
/// polls the deadline at the first visit and every 64 visits after.
#[test]
fn rx_range_coverage_charges_every_visit_and_polls_the_deadline() {
    let mappings: Vec<MapEntry> = (0..100u64)
        .map(|index| {
            coverage_map(
                0x10000 + index * 0x1000,
                0x11000 + index * 0x1000,
                index * 0x1000,
                b"r--p",
            )
        })
        .collect();
    let group: Vec<&MapEntry> = mappings.iter().collect();
    let ranges = [(0x0, 0x10), (0x20, 0x30)];
    // Unbounded: exactly ranges × mappings units.
    let mut budget = CaptureWorkBudget::default();
    let before = budget.work_units_count();
    let mut skipped = Vec::new();
    let coverage = rx_range_coverage(&ranges, &group, &mut budget, &mut skipped, "m", || Some(0))
        .expect("an unbounded walk completes");
    assert!(!coverage.complete, "data mappings never cover RX ranges");
    assert_eq!(
        budget.work_units_count() - before,
        200,
        "one unit per visit"
    );
    // A ceiling below the walk refuses with the ceiling row.
    let mut budget = CaptureWorkBudget::with_work_ceiling(150);
    let mut skipped = Vec::new();
    assert_eq!(
        rx_range_coverage(&ranges, &group, &mut budget, &mut skipped, "m", || Some(0)),
        None
    );
    assert_eq!(
        budget.work_units_count(),
        150,
        "the walk stops at the ceiling"
    );
    assert_eq!(skipped.len(), 1, "one stop row: {skipped:?}");
    assert_eq!(skipped[0].reason, WORK_CEILING_REASON);
    // An already-stopped scan refuses at the first visit, charging nothing.
    let mut budget = CaptureWorkBudget::with_work_ceiling(1);
    assert!(!budget.charge(2), "the scan stops");
    let charged = budget.work_units_count();
    let mut skipped = Vec::new();
    assert_eq!(
        rx_range_coverage(&ranges, &group, &mut budget, &mut skipped, "m", || Some(0)),
        None
    );
    assert_eq!(
        budget.work_units_count(),
        charged,
        "nothing more is charged"
    );
    // Deadline: the clock reads under the deadline at the first poll
    // and past it at the second, which must come at visit 64.
    let mut budget = CaptureWorkBudget::default();
    budget.set_deadline(Some(1_000));
    let before = budget.work_units_count();
    let mut reads = 0u32;
    let clock = || {
        reads += 1;
        Some(if reads == 1 { 0 } else { 2_000 })
    };
    let mut skipped = Vec::new();
    assert_eq!(
        rx_range_coverage(&ranges, &group, &mut budget, &mut skipped, "m", clock),
        None
    );
    assert_eq!(
        budget.work_units_count() - before,
        RX_COVERAGE_POLL_VISITS,
        "the second poll comes after 64 charged visits"
    );
    assert_eq!(skipped.len(), 1, "one deadline row: {skipped:?}");
    assert_eq!(skipped[0].reason, SCAN_DEADLINE_REASON);
    // A deadline already past refuses at the first visit.
    let mut budget = CaptureWorkBudget::default();
    budget.set_deadline(Some(1_000));
    let before = budget.work_units_count();
    let mut skipped = Vec::new();
    assert_eq!(
        rx_range_coverage(&ranges, &group, &mut budget, &mut skipped, "m", || Some(
            2_000
        )),
        None
    );
    assert_eq!(budget.work_units_count(), before, "no visit is charged");
}

/// The RX sweep starts on the absolute word lattice.
#[test]
fn rx_lattice_pad_aligns_to_the_absolute_word() {
    assert_eq!(rx_lattice_pad(0x1500, 8), 0);
    assert_eq!(rx_lattice_pad(0x1504, 8), 4);
    assert_eq!(rx_lattice_pad(0x1501, 8), 7);
    assert_eq!(rx_lattice_pad(0x1507, 8), 1);
    assert_eq!(rx_lattice_pad(0x1504, 4), 0);
    assert_eq!(rx_lattice_pad(0x1502, 4), 2);
    assert_eq!(rx_lattice_pad(0x1503, 4), 1);
}

/// A row the RX examination files after the RX table decoded
/// withholds it: the gap files. One fixture (an RX triple naming an
/// RX table), every per-object I/O allowance that refuses a read
/// after the table decoded (the RX triple's name read files its row
/// from the interface phase). A work or deadline stop is not swept
/// here: it latches, and the scan then publishes no outcome at all.
/// Healthy twin: unbounded, the interface links and no gap files.
#[test]
fn rx_interface_phase_stop_or_row_keeps_the_gap() {
    let mut fixture = rx_data_fixture(0x500, 0x500);
    write_rx_table(&fixture, 0x1600);
    write_interface_triple(&fixture, 0x1500, 0x1600);
    let path = fixture.path.display().to_string();
    // A ceiling can stop the scan before the provider is reached:
    // nothing to judge there (`None`).
    let mut scan = |mut budget: CaptureWorkBudget| {
        let outcome = fixture.run(&mut budget).ok()?;
        let module = outcome
            .modules()
            .iter()
            .find(|module| module.path == path)
            .cloned()?;
        Some((
            module,
            outcome.skipped().to_vec(),
            budget.work_units_count(),
        ))
    };
    let (module, skipped, _) =
        scan(CaptureWorkBudget::default()).expect("the unbounded scan reaches the provider");
    assert!(
        module.tables.iter().any(|table| table.address == 0x1600),
        "{skipped:?}"
    );
    assert_eq!(module.interfaces.len(), 1, "{skipped:?}");
    assert!(!has_rx_gap(&module, &skipped), "{skipped:?}");
    let mut io_rows = 0;
    for per_object_bytes in (0x3000u64..0x6000).step_by(8) {
        let Some((module, skipped, _)) = scan(CaptureWorkBudget::new(ScanLimits {
            per_object_bytes,
            total_bytes: u64::MAX,
        })) else {
            continue;
        };
        let decoded = module.tables.iter().any(|table| table.address == 0x1600);
        let refused = skipped.iter().any(|skip| skip.reason == IO_CEILING_REASON);
        if !(decoded && refused) {
            continue;
        }
        io_rows += 1;
        assert!(
            has_rx_gap(&module, &skipped),
            "{per_object_bytes:#x}: a refused read after the RX table decoded keeps the gap: {skipped:?}"
        );
    }
    assert!(
        io_rows > 0,
        "some allowance refuses after the RX table decoded"
    );
}

/// The RX table phase's own completion record withholds even when
/// its stop files no row: the candidate ceiling reports once, so a
/// data-sweep refusal that already filed the ceiling row leaves the
/// RX table phase refused silently. The RX table is then never
/// decoded, and the gap must still file.
#[test]
fn rx_table_phase_silent_refusal_keeps_the_gap() {
    let mut fixture = rx_data_fixture(0x500, 0x500);
    write_rx_table(&fixture, 0x1600);
    // Two data tables in the rw-p mapping [0x4000, 0x6000).
    write_rx_table(&fixture, 0x4800);
    write_rx_table(&fixture, 0x4c00);
    let path = fixture.path.display().to_string();
    let mut silent_refusals = 0;
    for headroom in 1..=8usize {
        let mut budget = CaptureWorkBudget::default();
        saturate_table_candidates(&mut budget, MAX_TABLE_CANDIDATES - headroom);
        let Ok(outcome) = fixture.run(&mut budget) else {
            continue;
        };
        let Some(module) = outcome.modules().iter().find(|module| module.path == path) else {
            continue;
        };
        let skipped = outcome.skipped();
        let ceiling_rows = skipped
            .iter()
            .filter(|skip| skip.reason.contains("table decode ceiling reached"))
            .count();
        let data_decoded = module.tables.iter().any(|table| table.address == 0x4800);
        let rx_decoded = module.tables.iter().any(|table| table.address == 0x1600);
        if !(data_decoded && !rx_decoded && ceiling_rows > 0) {
            continue;
        }
        silent_refusals += 1;
        assert!(
            has_rx_gap(module, skipped),
            "headroom {headroom}: a silently refused RX table phase keeps the gap: {skipped:?}"
        );
    }
    assert!(
        silent_refusals > 0,
        "some headroom refuses the RX table after the data sweep reported the ceiling"
    );
}

/// A row the RX interface phase files while its sweep still finishes
/// (the interface-record ceiling refusing the RX triple: refused
/// triples are skipped, not fatal) withholds the examination: the
/// interface the RX bytes describe was not recorded, so the gap
/// files beside the decoded RX table.
#[test]
fn rx_interface_phase_refusal_row_keeps_the_gap() {
    let mut fixture = rx_data_fixture(0x500, 0x500);
    write_rx_table(&fixture, 0x1600);
    write_interface_triple(&fixture, 0x1500, 0x1600);
    let mut budget = CaptureWorkBudget::default();
    while budget.admit_interface() {}
    let (module, skipped) = {
        let outcome = fixture.run(&mut budget).expect("the scan runs");
        let path = fixture.path.display().to_string();
        let module = outcome
            .modules()
            .iter()
            .find(|module| module.path == path)
            .cloned()
            .expect("the hinted provider is scanned");
        (module, outcome.skipped().to_vec())
    };
    assert!(
        module.tables.iter().any(|table| table.address == 0x1600),
        "the RX table decodes: {skipped:?}"
    );
    assert!(
        module.interfaces.is_empty(),
        "the ceiling refused the RX triple: {:?}",
        module.interfaces
    );
    assert!(
        skipped
            .iter()
            .any(|skip| skip.reason.contains("interface") && scan_skip_truncates(&skip.reason)),
        "the interface phase filed the ceiling row: {skipped:?}"
    );
    assert!(
        has_rx_gap(&module, &skipped),
        "a refusal row from the interface phase keeps the gap: {skipped:?}"
    );
}

/// The RX interface phase's own completion record withholds even when
/// its refusal files no row: the interface ceiling reports once, so a
/// data-resident triple refused first files the row and the RX
/// triple's refusal is silent. The gap must still file.
#[test]
fn rx_interface_phase_silent_refusal_keeps_the_gap() {
    let mut fixture = rx_data_fixture(0x500, 0x500);
    write_rx_table(&fixture, 0x1600);
    write_interface_triple(&fixture, 0x1500, 0x1600);
    // r--p data mapping [0x7000, 0x8000): swept before the RX phase.
    write_interface_triple(&fixture, 0x7100, 0x1600);
    let mut budget = CaptureWorkBudget::default();
    while budget.admit_interface() {}
    let outcome = fixture.run(&mut budget).expect("the scan runs");
    let path = fixture.path.display().to_string();
    let module = outcome
        .modules()
        .iter()
        .find(|module| module.path == path)
        .expect("the hinted provider is scanned");
    let skipped = outcome.skipped();
    assert!(
        module.tables.iter().any(|table| table.address == 0x1600),
        "the RX table decodes: {skipped:?}"
    );
    assert!(module.interfaces.is_empty(), "{:?}", module.interfaces);
    assert_eq!(
        skipped
            .iter()
            .filter(|skip| skip.reason.contains("interface") && scan_skip_truncates(&skip.reason))
            .count(),
        1,
        "the ceiling row files once (for the data triple): {skipped:?}"
    );
    assert!(
        has_rx_gap(module, skipped),
        "the silently refused RX triple keeps the gap: {skipped:?}"
    );
}
