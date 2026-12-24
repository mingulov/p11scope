//! SPDX-License-Identifier: GPL-3.0-or-later
//! SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
//! split-from: src/discovery/quantum_prefault_tests.rs

use super::*;

fn resident_page_count(addr: usize, len: usize) -> usize {
    let pages = len.div_ceil(4096);
    let mut vec = vec![0u8; pages];
    let rc = unsafe { libc::mincore(addr as *mut libc::c_void, len, vec.as_mut_ptr()) };
    assert_eq!(rc, 0, "mincore: {}", std::io::Error::last_os_error());
    vec.iter().filter(|byte| **byte != 0).count()
}

/// A real file mapped by this process, dropped from the page cache:
/// the production prefault seam must fault its pages in (privileged
/// branch) or refuse custody fail-closed without touching them
/// (unavailable-`map_files` branch, the identity precedent).
fn prefault_fixture_file() -> (tempfile::TempDir, std::path::PathBuf, std::fs::File) {
    prefault_fixture_file_len(64 * 1024)
}

fn prefault_fixture_file_len(len: usize) -> (tempfile::TempDir, std::path::PathBuf, std::fs::File) {
    let dir = tempfile::tempdir().expect("a fixture directory");
    let path = dir.path().join("getter-data.bin");
    let file = std::fs::OpenOptions::new()
        .read(true)
        .write(true)
        .create(true)
        .truncate(true)
        .open(&path)
        .expect("create the fixture file");
    use std::os::unix::fs::FileExt as _;
    file.write_all_at(&vec![0xa5u8; len], 0)
        .expect("write the fixture file");
    file.sync_all().expect("sync the fixture file");
    assert_eq!(
        unsafe { libc::posix_fadvise(file.as_raw_fd(), 0, 0, libc::POSIX_FADV_DONTNEED) },
        0,
        "drop the fixture pages from the page cache"
    );
    (dir, path, file)
}

fn prefault_fixture_engine(
    path: &std::path::Path,
) -> (
    Engine,
    ProcessViewId,
    PinnedObjectId,
    usize,
    usize,
    *mut libc::c_void,
) {
    let len = std::fs::metadata(path).expect("fixture metadata").len() as usize;
    prefault_fixture_engine_len(path, len)
}

fn prefault_fixture_engine_len(
    path: &std::path::Path,
    len: usize,
) -> (
    Engine,
    ProcessViewId,
    PinnedObjectId,
    usize,
    usize,
    *mut libc::c_void,
) {
    use std::os::unix::fs::MetadataExt as _;
    // SAFETY: one private read-only mapping of a valid held fd, unmapped
    // by the caller.
    let held = std::fs::File::open(path).expect("open the fixture file");
    let base = unsafe {
        libc::mmap(
            std::ptr::null_mut(),
            len,
            libc::PROT_READ,
            libc::MAP_PRIVATE,
            held.as_raw_fd(),
            0,
        )
    };
    assert_ne!(base, libc::MAP_FAILED, "mmap the fixture file");
    let start = base as u64;
    let maps = std::fs::read_to_string("/proc/self/maps").expect("read own maps");
    let line = maps
        .lines()
        .find(|line| {
            line.split_ascii_whitespace()
                .next()
                .is_some_and(|range| range == format!("{start:x}-{:x}", start + len as u64))
        })
        .expect("the fixture mapping in own maps");
    let mut fields = line.split_ascii_whitespace();
    let _range = fields.next();
    let _perms = fields.next();
    let _offset = fields.next();
    let device = fields.next().expect("maps device");
    let (major, minor) = device.split_once(':').expect("maps device shape");
    let key = ObjectKey {
        device: Device {
            major: u64::from_str_radix(major, 16).expect("maps major"),
            minor: u64::from_str_radix(minor, 16).expect("maps minor"),
        },
        inode: held.metadata().expect("fixture metadata").ino(),
    };
    let pins = crate::discovery::identity::test_fixture::real_scan_pin(path, Some(key), 1, "sha");
    let object = pins.pinned().next().expect("the fixture pin").id;
    let mut engine = Engine::empty();
    let view = ProcessView::open_with_budget(
        ProcessViewId::for_test(987_001),
        std::process::id(),
        &mut engine.budget,
    )
    .expect("open the own-process view");
    let view_id = view.id();
    engine.view_table.views.push(view);
    engine.publish.pinned = pins;
    (engine, view_id, object, start as usize, len, base)
}

/// A second private mapping of the same fixture file (same maps key
/// and kernel identity), for two-range custody-gate fixtures.
/// SAFETY: the caller unmaps it once.
fn prefault_fixture_second_mapping(
    path: &std::path::Path,
    len: usize,
    offset: usize,
) -> (usize, *mut libc::c_void) {
    let held = std::fs::File::open(path).expect("open the fixture file");
    let base = unsafe {
        libc::mmap(
            std::ptr::null_mut(),
            len,
            libc::PROT_READ,
            libc::MAP_PRIVATE,
            held.as_raw_fd(),
            offset as i64,
        )
    };
    assert_ne!(base, libc::MAP_FAILED, "mmap the second fixture file");
    (base as usize, base)
}

/// Asserts the fixture's kernel identity is provable (the privileged
/// branch ran); fails loudly unprivileged, where the gate seams below
/// would be vacuous.
fn prefault_assert_privileged_custody(
    addr: usize,
    len: usize,
    object: PinnedObjectId,
    engine: &Engine,
) {
    let custody = scopekit_identity::file::map_files::map_files_identity(
        std::process::id(),
        addr as u64,
        addr as u64 + len as u64,
    );
    let candidate = custody.expect("privileged custody: map_files identity must be readable");
    let expected = engine
        .publish
        .pinned
        .object_mapped_identity(object)
        .expect("the pinned side proves its identity")
        .identity;
    assert_eq!(candidate, expected, "candidate and pinned identities agree");
}

/// The privileged positive seam: custody proves both kernel
/// identities readable, every fixture page faults in, every byte is
/// charged to capture I/O, and the DetailedLegacy work ceiling is
/// debited per range and per chunk. Curated in the privileged
/// inventory; ordinary CI cannot prove any of it (the unprivileged
/// twin below only proves fail-closed refusal).
#[test]
#[ignore = "privileged: map_files custody and /proc/pid/mem prefault seam"]
fn prefault_seam_faults_real_file_pages() {
    use std::os::unix::fs::MetadataExt as _;
    let (_dir, path, _file) = prefault_fixture_file_len(128 * 1024);
    let (mut engine, view_id, object, addr, len, base) = prefault_fixture_engine(&path);
    prefault_assert_privileged_custody(addr, len, object, &engine);
    assert_eq!(
        resident_page_count(addr, len),
        0,
        "no fixture page resident before the prefault"
    );
    let attempted_before = engine.budget.attempted_io_bytes();
    let work_before = engine.budget.work_units_count();
    engine.prefault_manifest_getter_data(view_id, &[(object, 0, "C_GetFunctionList".into())]);
    assert_eq!(
        resident_page_count(addr, len),
        len / 4096,
        "the prefault faulted every fixture page in"
    );
    let delta = engine.budget.attempted_io_bytes() - attempted_before;
    let baseline_before = engine.budget.attempted_io_bytes();
    let _ = Engine::read_maps(&engine.view_table.views[0], &mut engine.budget);
    let baseline = engine.budget.attempted_io_bytes() - baseline_before;
    assert!(
        delta.saturating_sub(baseline) >= len as u64,
        "every prefault byte is charged to capture I/O accounting (delta {delta}, maps baseline {baseline})"
    );
    let work_delta = engine.budget.work_units_count() - work_before;
    eprintln!("prefault seam: io_delta={delta} baseline={baseline} work_delta={work_delta}");
    assert_eq!(
        work_delta, 12,
        "one work unit per range (1) and per chunk (2) on the DetailedLegacy path, plus the fixture's own 9; got {work_delta}"
    );
    let _ = std::fs::metadata(&path).expect("fixture metadata").ino();
    // SAFETY: exactly the fixture mapping made above, unmapped once.
    unsafe { libc::munmap(base, len) };
}

/// The unprivileged twin: without `map_files` access custody fails
/// closed on both sides and nothing is read; run privileged it takes
/// the fault-in arm. The branch taken is printed for the evidence.
#[test]
fn prefault_seam_refuses_without_custody() {
    use std::os::unix::fs::MetadataExt as _;
    let (_dir, path, _file) = prefault_fixture_file();
    let (mut engine, view_id, object, addr, len, base) = prefault_fixture_engine(&path);
    let custody = scopekit_identity::file::map_files::map_files_identity(
        std::process::id(),
        addr as u64,
        addr as u64 + len as u64,
    );
    assert_eq!(
        resident_page_count(addr, len),
        0,
        "no fixture page resident before the prefault"
    );
    engine.prefault_manifest_getter_data(view_id, &[(object, 0, "C_GetFunctionList".into())]);
    let after = resident_page_count(addr, len);
    match custody {
        Ok(_) => {
            eprintln!("prefault seam branch: privileged fault-in");
            assert_eq!(after, len / 4096, "the prefault faulted every page in");
        }
        Err(error) => {
            eprintln!("prefault seam branch: unprivileged fail-closed");
            // Unprivileged: following map_files is EPERM on both sides,
            // so custody fails closed and nothing is read.
            assert_eq!(
                error.raw_os_error(),
                Some(libc::EPERM),
                "the candidate side fails closed with EPERM: {error}"
            );
            assert!(
                engine
                    .publish
                    .pinned
                    .object_mapped_identity(object)
                    .is_err(),
                "the pinned side fails closed the same way"
            );
            assert_eq!(after, 0, "nothing was read without custody");
        }
    }
    let _ = std::fs::metadata(&path).expect("fixture metadata").ino();
    // SAFETY: exactly the fixture mapping made above, unmapped once.
    unsafe { libc::munmap(base, len) };
}

#[test]
fn prefault_seam_honours_the_frame_deadline() {
    let (_dir, path, _file) = prefault_fixture_file();
    let (mut engine, view_id, object, addr, len, base) = prefault_fixture_engine(&path);
    engine.frame.frame_deadline_ns = Some(1);
    assert!(engine.frame_work_exhausted(), "the frame is already spent");
    engine.prefault_manifest_getter_data(view_id, &[(object, 0, "C_GetFunctionList".into())]);
    assert_eq!(
        resident_page_count(addr, len),
        0,
        "a spent frame faults nothing"
    );
    // SAFETY: exactly the fixture mapping made above, unmapped once.
    unsafe { libc::munmap(base, len) };
}

/// The entry frame gate's own observable: with the frame already
/// spent the pass returns before the maps read, so it attempts no
/// I/O bytes and charges no work. The residency-only honours test
/// above cannot see this gate (the custody gate breaks the pass for
/// the same spent frame); removing the entry guard moves the maps
/// cost into `attempted_io_bytes` and fails this test.
#[test]
fn prefault_seam_entry_gate_skips_maps_and_work_when_frame_spent() {
    let (_dir, path, _file) = prefault_fixture_file();
    let (mut engine, view_id, object, _addr, len, base) = prefault_fixture_engine(&path);
    engine.frame.frame_deadline_ns = Some(1);
    assert!(engine.frame_work_exhausted(), "the frame is already spent");
    let attempted_before = engine.budget.attempted_io_bytes();
    let work_before = engine.budget.work_units_count();
    engine.prefault_manifest_getter_data(view_id, &[(object, 0, "C_GetFunctionList".into())]);
    assert_eq!(
        engine.budget.attempted_io_bytes(),
        attempted_before,
        "the entry gate returns before the maps read"
    );
    assert_eq!(
        engine.budget.work_units_count(),
        work_before,
        "the entry gate charges no work"
    );
    // SAFETY: exactly the fixture mapping made above, unmapped once.
    unsafe { libc::munmap(base, len) };
}

/// Runs the prefault with scripted gate sources: the frame clock is
/// fresh (`deadline - 1`) except at now-call `spent_at_now_call`,
/// where it reaches the installed deadline; the budget deadline
/// hits only at budget-call `hit_at_budget_call`. Call order for one
/// range: entry now#0; custody now#1/budget#0; chunk k now#(k+2) /
/// budget#(k+1).
fn prefault_scripted_run(
    engine: &mut Engine,
    view_id: ProcessViewId,
    object: PinnedObjectId,
    spent_at_now_call: Option<usize>,
    hit_at_budget_call: Option<usize>,
) {
    use crate::discovery::engine::getter::prefault::PrefaultGateSources;
    use std::cell::Cell;
    let deadline = engine
        .frame
        .frame_deadline_ns
        .expect("frame deadline installed");
    let now_calls = Cell::new(0usize);
    let budget_calls = Cell::new(0usize);
    let sources = PrefaultGateSources {
        now: &|| {
            let call = now_calls.get();
            now_calls.set(call + 1);
            if spent_at_now_call == Some(call) {
                Some(deadline)
            } else {
                Some(deadline - 1)
            }
        },
        budget_deadline_hit: &|_: &mut CaptureWorkBudget| {
            let call = budget_calls.get();
            budget_calls.set(call + 1);
            hit_at_budget_call == Some(call)
        },
    };
    engine.prefault_manifest_getter_data_with(
        view_id,
        &[(object, 0, "C_GetFunctionList".into())],
        &sources,
    );
    eprintln!(
        "scripted gates: now_calls={} budget_calls={}",
        now_calls.get(),
        budget_calls.get()
    );
}

const SCRIPTED_FRAME_DEADLINE: u64 = 1_000_000_000_000;

/// Per-chunk frame gate: the frame expires at the second chunk's
/// poll (now#3), so exactly the first 64 KiB faults in.
#[test]
#[ignore = "privileged: map_files custody and /proc/pid/mem prefault seam"]
fn prefault_seam_frame_gate_stops_the_second_chunk() {
    let (_dir, path, _file) = prefault_fixture_file_len(192 * 1024);
    let (mut engine, view_id, object, addr, len, base) = prefault_fixture_engine(&path);
    prefault_assert_privileged_custody(addr, len, object, &engine);
    assert_eq!(
        resident_page_count(addr, len),
        0,
        "no pages resident before"
    );
    engine.frame.frame_deadline_ns = Some(SCRIPTED_FRAME_DEADLINE);
    let attempted_before = engine.budget.attempted_io_bytes();
    prefault_scripted_run(&mut engine, view_id, object, Some(3), None);
    assert_eq!(
        resident_page_count(addr, 64 * 1024),
        16,
        "the first chunk faulted in before the frame expired"
    );
    // Residency past the read span is fault-around/readahead, not
    // evidence of reads; the recorded bytes are the exact observable.
    let delta = engine.budget.attempted_io_bytes() - attempted_before;
    let baseline_before = engine.budget.attempted_io_bytes();
    let _ = Engine::read_maps(&engine.view_table.views[0], &mut engine.budget);
    let baseline = engine.budget.attempted_io_bytes() - baseline_before;
    assert_eq!(
        delta.saturating_sub(baseline),
        64 * 1024,
        "only the first chunk was read: the per-chunk frame gate stopped the pass"
    );
    // SAFETY: exactly the fixture mapping made above, unmapped once.
    unsafe { libc::munmap(base, len) };
}

/// Two-range scripted-gate fixture: two mappings of one file (one
/// maps key, one identity), run under the scripted sources, returns
/// the ranges in maps order with their mapping bases for the caller
/// to unmap once each.
fn prefault_two_range_gate_run(
    spent_at_now_call: Option<usize>,
    hit_at_budget_call: Option<usize>,
) -> (
    usize,
    usize,
    usize,
    *mut libc::c_void,
    *mut libc::c_void,
    u64,
) {
    // Disjoint file pages (second mapping at offset 128 KiB): the
    // two ranges share no page-cache pages and their file offsets
    // are not contiguous, so the kernel cannot merge the VMAs.
    let (_dir, path, _file) = prefault_fixture_file_len(192 * 1024);
    let (mut engine, view_id, object, addr, len, base) =
        prefault_fixture_engine_len(&path, 64 * 1024);
    let (addr2, base2) = prefault_fixture_second_mapping(&path, 64 * 1024, 128 * 1024);
    prefault_assert_privileged_custody(addr, len, object, &engine);
    assert_eq!(
        resident_page_count(addr, len),
        0,
        "no pages resident before"
    );
    assert_eq!(
        resident_page_count(addr2, len),
        0,
        "no pages resident before"
    );
    engine.frame.frame_deadline_ns = Some(SCRIPTED_FRAME_DEADLINE);
    let attempted_before = engine.budget.attempted_io_bytes();
    prefault_scripted_run(
        &mut engine,
        view_id,
        object,
        spent_at_now_call,
        hit_at_budget_call,
    );
    let delta = engine.budget.attempted_io_bytes() - attempted_before;
    let baseline_before = engine.budget.attempted_io_bytes();
    let _ = Engine::read_maps(&engine.view_table.views[0], &mut engine.budget);
    let baseline = engine.budget.attempted_io_bytes() - baseline_before;
    let file_bytes = delta.saturating_sub(baseline);
    if addr < addr2 {
        (addr, addr2, len, base, base2, file_bytes)
    } else {
        (addr2, addr, len, base2, base, file_bytes)
    }
}

/// Per-range custody frame gate: calls are entry now#0, custody r1
/// now#1/budget#0, chunk r1 now#2/budget#1, custody r2 now#3 — the
/// frame expires at the second range's custody poll, so the first
/// range faults in and the second is never proven.
#[test]
#[ignore = "privileged: map_files custody and /proc/pid/mem prefault seam"]
fn prefault_seam_frame_gate_stops_custody_at_the_second_range() {
    let (first, _second, len, base1, base2, file_bytes) =
        prefault_two_range_gate_run(Some(3), None);
    assert_eq!(
        resident_page_count(first, len),
        len / 4096,
        "first range in"
    );
    assert_eq!(
        file_bytes,
        64 * 1024,
        "only the first range was read: the custody frame gate stopped r2"
    );
    // SAFETY: exactly the two fixture mappings, once each.
    unsafe { libc::munmap(base1, len) };
    unsafe { libc::munmap(base2, len) };
}

/// Per-range custody budget-deadline gate: budget calls are custody
/// r1#0, chunk r1#1, custody r2#2 — the deadline hits at the second
/// range's custody poll, so the second range is never proven.
#[test]
#[ignore = "privileged: map_files custody and /proc/pid/mem prefault seam"]
fn prefault_seam_budget_deadline_stops_custody_at_the_second_range() {
    let (first, _second, len, base1, base2, file_bytes) =
        prefault_two_range_gate_run(None, Some(2));
    assert_eq!(
        resident_page_count(first, len),
        len / 4096,
        "first range in"
    );
    assert_eq!(
        file_bytes,
        64 * 1024,
        "only the first range was read: the custody budget gate stopped r2"
    );
    // SAFETY: exactly the two fixture mappings, once each.
    unsafe { libc::munmap(base1, len) };
    unsafe { libc::munmap(base2, len) };
}

/// Per-chunk budget-deadline gate: the budget deadline hits at the
/// second chunk's poll (budget#2), so exactly the first chunk reads.
#[test]
#[ignore = "privileged: map_files custody and /proc/pid/mem prefault seam"]
fn prefault_seam_budget_deadline_stops_the_second_chunk() {
    let (_dir, path, _file) = prefault_fixture_file_len(192 * 1024);
    let (mut engine, view_id, object, addr, len, base) = prefault_fixture_engine(&path);
    prefault_assert_privileged_custody(addr, len, object, &engine);
    assert_eq!(
        resident_page_count(addr, len),
        0,
        "no pages resident before"
    );
    engine.frame.frame_deadline_ns = Some(SCRIPTED_FRAME_DEADLINE);
    let attempted_before = engine.budget.attempted_io_bytes();
    prefault_scripted_run(&mut engine, view_id, object, None, Some(2));
    assert_eq!(resident_page_count(addr, 64 * 1024), 16, "first chunk read");
    let delta = engine.budget.attempted_io_bytes() - attempted_before;
    let baseline_before = engine.budget.attempted_io_bytes();
    let _ = Engine::read_maps(&engine.view_table.views[0], &mut engine.budget);
    let baseline = engine.budget.attempted_io_bytes() - baseline_before;
    assert_eq!(
        delta.saturating_sub(baseline),
        64 * 1024,
        "only the first chunk was read: the per-chunk budget gate stopped the pass"
    );
    // SAFETY: exactly the fixture mapping made above, unmapped once.
    unsafe { libc::munmap(base, len) };
}

/// Window gate, real budget: the capture I/O window is left with
/// exactly one maps read plus 32 KiB, so the first chunk is capped
/// at 32 KiB and the spent window stops the pass before chunk two.
#[test]
#[ignore = "privileged: map_files custody and /proc/pid/mem prefault seam"]
fn prefault_seam_spent_window_stops_the_pass() {
    let (_dir, path, _file) = prefault_fixture_file_len(256 * 1024);
    let (mut engine, view_id, object, addr, len, base) = prefault_fixture_engine(&path);
    prefault_assert_privileged_custody(addr, len, object, &engine);
    assert_eq!(
        resident_page_count(addr, len),
        0,
        "no pages resident before"
    );
    let before = engine
        .budget
        .remaining_window_io()
        .expect("detailed window");
    let _ = Engine::read_maps(&engine.view_table.views[0], &mut engine.budget);
    let after = engine
        .budget
        .remaining_window_io()
        .expect("detailed window");
    let maps_cost = before - after;
    let leave = maps_cost + 32 * 1024;
    engine
        .budget
        .record_io(usize::try_from(after - leave).expect("top-up fits usize"));
    assert_eq!(
        engine
            .budget
            .remaining_window_io()
            .expect("detailed window"),
        leave,
        "exactly one internal maps read plus half a chunk of window remains"
    );
    let attempted_before = engine.budget.attempted_io_bytes();
    engine.prefault_manifest_getter_data(view_id, &[(object, 0, "C_GetFunctionList".into())]);
    assert_eq!(
        resident_page_count(addr, 32 * 1024),
        8,
        "the first chunk was capped at the window remainder"
    );
    let delta = engine.budget.attempted_io_bytes() - attempted_before;
    assert_eq!(
        delta - maps_cost,
        32 * 1024,
        "exactly the capped chunk was read: the spent window stopped the pass"
    );
    // SAFETY: exactly the fixture mapping made above, unmapped once.
    unsafe { libc::munmap(base, len) };
}
