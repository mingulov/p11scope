//! SPDX-License-Identifier: GPL-3.0-or-later
//! SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
//! split-from: src/discovery/engine_tests.rs

use super::*;

/// Two quantum-exhausted ticks deferring different refreshed counts file
/// one deferral record, not one per tick: the reason carries no count,
/// so the exact-text dedup in the skip filing merges them instead of
/// accumulating a row per exhausted tick for the whole capture.
#[test]
fn quantum_deferral_records_dedupe_across_deferred_counts() {
    let first = e06_spawn_sleeps(1);
    let kept_pid = first[0].pid();
    let scope_dir = tempfile::tempdir().expect("a scope directory");
    e06_write_listing(scope_dir.path(), &[kept_pid]);
    let scope = crate::scope::cgroup(scope_dir.path()).expect("open scope directory");
    let args = e06_cgroup_args(scope_dir.path(), vec![], None);
    let mut engine = Engine::discover(&args, &scope, None).expect("an uncapped cgroup captures");
    engine.request_refresh(kept_pid, None);
    engine.scheduler.set_tick_quantum_ns_for_test(0);
    refresh_inventory_once(&mut engine);

    let second = e06_spawn_sleeps(1);
    let second_pid = second[0].pid();
    e06_write_listing(scope_dir.path(), &[kept_pid, second_pid]);
    engine.scheduler.set_tick_quantum_ns_for_test(u64::MAX);
    refresh_inventory_once(&mut engine);
    assert_eq!(
        engine.views.len(),
        2,
        "the second view admits once unblocked"
    );

    engine.request_refresh(kept_pid, None);
    engine.request_refresh(second_pid, None);
    engine.scheduler.set_tick_quantum_ns_for_test(0);
    refresh_inventory_once(&mut engine);
    let filed = engine
        .counters
        .object_skips
        .iter()
        .filter(|skip| {
            skip.subject == "live discovery tick"
                && skip.reason
                    == "tick deep-scan quantum exhausted; refreshed views deferred to the next tick"
        })
        .count();
    assert_eq!(
        filed, 1,
        "one deferral record across both ticks: {:?}",
        engine.counters.object_skips
    );
    let counted_variants = engine
        .counters
        .object_skips
        .iter()
        .filter(|skip| {
            skip.subject == "live discovery tick"
                && skip.reason.contains("refreshed views deferred")
                && skip.reason
                    != "tick deep-scan quantum exhausted; refreshed views deferred to the next tick"
        })
        .count();
    assert_eq!(
        counted_variants, 0,
        "no counted variant of the quantum deferral survives: {:?}",
        engine.counters.object_skips
    );
}

#[test]
fn prefault_ranges_select_only_matching_readable_file_mappings() {
    use crate::discovery::identity::test_fixture::pin_set;
    let key = ObjectKey {
        device: Device { major: 8, minor: 1 },
        inode: 42,
    };
    let pins = pin_set(&[(key, "sha-module", 7)], false);
    let object = pins.pinned().next().unwrap().id;
    let entry = |start, end, permissions, device, inode| MapEntry {
        start,
        end,
        file_offset: 0,
        permissions,
        device,
        inode,
        raw_path: None,
    };
    let kept = key.device;
    let maps = vec![
        entry(0x1000, 0x2000, *b"r--p", kept, 42),
        // Getter tables can sit in an executable segment; the prefault
        // bytes are discarded, so readable RX ranges are kept.
        entry(0x3000, 0x4000, *b"r-xp", kept, 42),
        entry(0x5000, 0x6000, *b"rw-p", kept, 43),
        entry(0x7000, 0x8000, *b"rw-p", kept, 0),
        entry(0x9000, 0xa000, *b"-w-p", kept, 42),
        entry(0xb000, 0xc000, *b"rwxp", kept, 42),
        // A reversed span and a foreign device never select.
        entry(0xe000, 0xd000, *b"rw-p", kept, 42),
        entry(0xf000, 0x10000, *b"rw-p", Device { major: 8, minor: 2 }, 42),
    ];
    let ranges =
        crate::discovery::engine::getter::prefault::prefault_getter_ranges(&maps, &[object], &pins);
    assert_eq!(
        ranges,
        vec![
            (0x1000, 0x2000, object),
            (0x3000, 0x4000, object),
            (0xb000, 0xc000, object)
        ]
    );
    assert!(
        crate::discovery::engine::getter::prefault::prefault_getter_ranges(
            &maps,
            &[PinnedObjectId(424242)],
            &pins
        )
        .is_empty(),
        "an unpinned site object matches nothing"
    );
}

#[test]
fn prefault_read_ranges_chunks_charges_and_skips_failed_ranges() {
    let ranges = [(0x1000u64, 0x1000 + 0x18000), (0x90000, 0x90000 + 0x8000)];
    let mut attempted: Vec<u64> = Vec::new();
    let mut charges = 0usize;
    let total = crate::discovery::engine::getter::prefault::prefault_read_ranges(
        &ranges,
        &mut || {
            charges += 1;
            true
        },
        &mut |addr, buf| {
            attempted.push(addr);
            Ok(buf.len())
        },
    );
    assert_eq!(attempted, vec![0x1000, 0x11000, 0x90000]);
    assert_eq!(charges, 3);
    assert_eq!(total, 0x18000 + 0x8000);

    let mut attempted: Vec<u64> = Vec::new();
    let mut left = 2usize;
    let total = crate::discovery::engine::getter::prefault::prefault_read_ranges(
        &ranges,
        &mut || {
            if left == 0 {
                false
            } else {
                left -= 1;
                true
            }
        },
        &mut |addr, buf| {
            attempted.push(addr);
            Ok(buf.len())
        },
    );
    assert_eq!(
        attempted,
        vec![0x1000, 0x11000],
        "a spent charge stops the pass"
    );
    assert_eq!(total, 0x18000);

    let mut attempted: Vec<u64> = Vec::new();
    let total = crate::discovery::engine::getter::prefault::prefault_read_ranges(
        &ranges,
        &mut || true,
        &mut |addr, buf| {
            attempted.push(addr);
            if addr == 0x11000 {
                Err(std::io::Error::from(std::io::ErrorKind::UnexpectedEof))
            } else {
                Ok(buf.len())
            }
        },
    );
    assert_eq!(
        attempted,
        vec![0x1000, 0x11000, 0x90000],
        "a failed read ends only its range"
    );
    assert_eq!(total, 0x10000 + 0x8000);

    // A short read advances by what it delivered, not by the chunk.
    let mut attempted: Vec<u64> = Vec::new();
    let total = crate::discovery::engine::getter::prefault::prefault_read_ranges(
        &[(0x1000u64, 0x1000 + 0x8000)],
        &mut || true,
        &mut |addr, buf| {
            attempted.push(addr);
            let _ = buf;
            Ok(0x1000usize.min(buf.len()))
        },
    );
    assert_eq!(attempted.len(), 8, "0x8000 bytes in 0x1000 pieces");
    assert_eq!(
        attempted[1], 0x2000,
        "the cursor advances by the short read"
    );
    assert_eq!(total, 0x8000);

    // An empty read ends only its range, like a failed one.
    let mut attempted: Vec<u64> = Vec::new();
    let total = crate::discovery::engine::getter::prefault::prefault_read_ranges(
        &ranges,
        &mut || true,
        &mut |addr, buf| {
            attempted.push(addr);
            if addr == 0x1000 { Ok(0) } else { Ok(buf.len()) }
        },
    );
    assert_eq!(
        attempted,
        vec![0x1000, 0x90000],
        "an empty read ends only its range"
    );
    assert_eq!(total, 0x8000);
}

/// Custody compares kernel `vm_file` identities like-for-like (both
/// sides stat a `map_files` entry): the maps-rendered device never
/// enters the comparison, so the ext4 raw-word trap and the
/// btrfs/overlay split-device shapes prove exactly when the kernel
/// identities are equal and refuse otherwise.
#[test]
fn prefault_custody_compares_kernel_identities_not_maps_devices() {
    use crate::discovery::engine::getter::prefault::prefault_range_proven_with;
    use crate::discovery::identity::FileIdentity;
    // ext4 shape: `st_dev` word makedev(8,1) decodes under the kernel
    // layout as (0,2049), never the maps device (8,1); the old proof
    // dropped every such range.
    let ext4 = FileIdentity {
        dev: libc::makedev(8, 1),
        ino: 42,
    };
    assert!(prefault_range_proven_with(
        0x1000,
        0x2000,
        &ext4,
        &mut |_, _| Ok(ext4)
    ));
    // btrfs shape: one maps device for every subvolume; this file's
    // kernel identity carries its own subvolume device.
    let btrfs = FileIdentity {
        dev: libc::makedev(0, 37),
        ino: 42,
    };
    assert!(prefault_range_proven_with(
        0x1000,
        0x2000,
        &btrfs,
        &mut |_, _| Ok(btrfs)
    ));
    // The stranger twin: same inode number, another subvolume.
    let stranger = FileIdentity {
        dev: libc::makedev(0, 38),
        ino: 42,
    };
    assert!(!prefault_range_proven_with(
        0x1000,
        0x2000,
        &btrfs,
        &mut |_, _| Ok(stranger)
    ));
    // An unreadable candidate identity proves nothing.
    assert!(!prefault_range_proven_with(
        0x1000,
        0x2000,
        &btrfs,
        &mut |_, _| { Err(std::io::Error::from(std::io::ErrorKind::PermissionDenied)) }
    ));
}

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
    file.write_all_at(&vec![0xa5u8; 64 * 1024], 0)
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
    use std::os::unix::fs::MetadataExt as _;
    // SAFETY: one private read-only mapping of a valid held fd, unmapped
    // by the caller.
    let held = std::fs::File::open(path).expect("open the fixture file");
    let base = unsafe {
        libc::mmap(
            std::ptr::null_mut(),
            64 * 1024,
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
                .is_some_and(|range| range == format!("{start:x}-{:x}", start + 64 * 1024))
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
        ProcessViewId(987_001),
        std::process::id(),
        &mut engine.budget,
    )
    .expect("open the own-process view");
    let view_id = view.id();
    engine.views.push(view);
    engine.pinned = pins;
    (engine, view_id, object, start as usize, 64 * 1024, base)
}

#[test]
fn prefault_seam_faults_real_file_pages() {
    use std::os::unix::fs::MetadataExt as _;
    let (_dir, path, _file) = prefault_fixture_file();
    let (mut engine, view_id, object, addr, len, base) = prefault_fixture_engine(&path);
    let custody = crate::discovery::identity::map_files_identity(
        std::process::id(),
        addr as u64,
        addr as u64 + len as u64,
    );
    let before = resident_page_count(addr, len);
    assert_eq!(before, 0, "no fixture page resident before the prefault");
    let attempted_before = engine.budget.attempted_io_bytes();
    engine.prefault_manifest_getter_data(view_id, &[(object, 0, "C_GetFunctionList".into())]);
    let after = resident_page_count(addr, len);
    match custody {
        Ok(candidate) => {
            let expected = engine
                .pinned
                .object_mapped_identity(object)
                .expect("the pinned side proves its identity")
                .identity;
            assert_eq!(
                candidate, expected,
                "candidate and pinned kernel identities agree (st_dev {}, st_ino {})",
                candidate.dev, candidate.ino
            );
            assert_eq!(
                after,
                len / 4096,
                "the prefault faulted every fixture page in"
            );
            let delta = engine.budget.attempted_io_bytes() - attempted_before;
            let baseline_before = engine.budget.attempted_io_bytes();
            let _ = Engine::read_maps(&engine.views[0], &mut engine.budget);
            let baseline = engine.budget.attempted_io_bytes() - baseline_before;
            assert!(
                delta.saturating_sub(baseline) >= len as u64,
                "every prefault byte is charged to capture I/O accounting (delta {delta}, maps baseline {baseline})"
            );
        }
        Err(error) => {
            // Unprivileged: following map_files is EPERM on both sides,
            // so custody fails closed and nothing is read.
            assert_eq!(
                error.raw_os_error(),
                Some(libc::EPERM),
                "the candidate side fails closed with EPERM: {error}"
            );
            assert!(
                engine.pinned.object_mapped_identity(object).is_err(),
                "the pinned side fails closed the same way"
            );
            assert_eq!(after, 0, "nothing was read without custody");
            let _ = std::fs::metadata(&path).expect("fixture metadata").ino();
        }
    }
    // SAFETY: exactly the fixture mapping made above, unmapped once.
    unsafe { libc::munmap(base, len) };
}

#[test]
fn prefault_seam_honours_the_frame_deadline() {
    let (_dir, path, _file) = prefault_fixture_file();
    let (mut engine, view_id, object, addr, len, base) = prefault_fixture_engine(&path);
    engine.frame_deadline_ns = Some(1);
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

/// The single pre-attach call site stays wired ahead of the export
/// attach, and the prefault never decodes a userspace `st_dev` word
/// with the kernel-layout decoder again.
#[test]
fn prefault_call_site_precedes_attach_and_never_decodes_st_dev() {
    let getter = read_source("src/discovery/engine/getter.rs");
    let call = "self.prefault_manifest_getter_data(view, &sites);";
    assert_eq!(getter.matches(call).count(), 1, "exactly one prefault call");
    let call_at = getter.find(call).expect("the prefault call");
    let attach_at = getter[call_at..]
        .find("self.attach_export_work(view")
        .expect("the export attach after the prefault")
        + call_at;
    assert!(call_at < attach_at, "prefault runs before hooks attach");
    let prefault = read_source("src/discovery/engine/getter/prefault.rs");
    assert!(
        !prefault.contains("from_kdev"),
        "the kernel-layout device decoder never sees a userspace st_dev word"
    );
}

fn read_source(rel: &str) -> String {
    std::fs::read_to_string(std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join(rel))
        .expect("read the pinned source file")
}

fn dedup_key(subject: &str, reason: &str) -> (String, String) {
    crate::discovery::engine::skip_dedup::skipped_dedup_key(subject, reason)
}

/// Every enrolled count-bearing deferral family merges across its
/// varying counts at the single dedup owner; the retained record
/// still carries the newest filed count.
#[test]
fn deferral_shape_keys_merge_count_variants_per_site() {
    let pairs: &[(&str, &str, &str)] = &[
        (
            "live discovery tick",
            "3 new processes pending; tick admitted 2 for deep scanning (tick limit 4)",
            "1 new process pending; tick admitted 1 for deep scanning (tick limit 4)",
        ),
        (
            "scope label",
            "reconciliation sweep covered 9 of 10 observed processes and revalidated 2 retained generations; 1 deferred to the next sweep",
            "reconciliation sweep covered 4 of 10 observed processes and revalidated 0 retained generations; 6 deferred to the next sweep",
        ),
        (
            "scope label",
            "reconciliation sweep covered 9 of 10 observed processes and revalidated 2 retained generations; wall clock unavailable, 1 deferred to the next sweep",
            "reconciliation sweep covered 4 of 10 observed processes and revalidated 2 retained generations; wall clock unavailable, 6 deferred to the next sweep",
        ),
        (
            "scope label",
            "reconciliation sweep covered 9 of 10 observed processes and revalidated 2 retained generations; wall-time quantum exhausted, 1 deferred to the next sweep",
            "reconciliation sweep covered 4 of 10 observed processes and revalidated 2 retained generations; wall-time quantum exhausted, 6 deferred to the next sweep",
        ),
        (
            "process maps sweep",
            "maps snapshots unavailable for 2 of 9 attempted processes; provider presence remains unknown",
            "maps snapshots unavailable for 5 of 9 attempted processes; provider presence remains unknown",
        ),
        (
            "live discovery rotation",
            "3 unscanned processes are cooling down after exploratory rotation",
            "1 unscanned process is cooling down after exploratory rotation",
        ),
        (
            "scope label",
            "7 processes in scope; live discovery deferred 3 unscanned processes to the periodic reconciliation sweep (limit 4)",
            "9 processes in scope; live discovery deferred 1 unscanned process to the periodic reconciliation sweep (limit 8)",
        ),
    ];
    for (subject, first, second) in pairs {
        assert_eq!(
            dedup_key(subject, first),
            dedup_key(subject, second),
            "count variants merge: {first} / {second}"
        );
    }
    // The scan-cap builder's own forms, driven through the real fn.
    assert_eq!(
        dedup_key("scope", &scan_cap_reason(30, 2, 4, true)),
        dedup_key("scope", &scan_cap_reason(41, 4, 4, true)),
        "live scan-cap counts merge"
    );
    assert_eq!(
        dedup_key("scope", &scan_cap_reason(30, 2, 4, true)),
        dedup_key("scope", &scan_cap_reason(30, 1, 4, true)),
        "live scan-cap singular merges"
    );
    assert_eq!(
        dedup_key("scope", &scan_cap_reason(30, 2, 4, false)),
        dedup_key("scope", &scan_cap_reason(41, 3, 9, false)),
        "initial scan-cap counts merge"
    );
    // Distinct causes never merge: reconciliation tails, scan-cap
    // forms, the retire family against the count-free quantum family,
    // and any non-enrolled per-object reason.
    let distinct: &[(&str, &str)] = &[
        (
            "reconciliation sweep covered 9 of 10 observed processes and revalidated 2 retained generations; wall clock unavailable, 1 deferred to the next sweep",
            "reconciliation sweep covered 9 of 10 observed processes and revalidated 2 retained generations; wall-time quantum exhausted, 1 deferred to the next sweep",
        ),
        (
            "30 processes in scope; discovery selected 2 for deep scanning by provider rarity (limit 4); unselected processes may contain undiscovered providers",
            "30 processes in scope; live discovery selected 2 new candidates for deep scanning by provider rarity (limit 4)",
        ),
        (
            "3 new processes pending; tick admitted 2 for deep scanning (tick limit 4)",
            "tick deep-scan quantum exhausted; refreshed views deferred to the next tick",
        ),
        (
            "planned object '/lib/a.so178' lost its comparable pin before evidence rendered; its calls are unattributed",
            "planned object '/lib/a.so179' lost its comparable pin before evidence rendered; its calls are unattributed",
        ),
    ];
    for (first, second) in distinct {
        assert_ne!(
            dedup_key("scope", first),
            dedup_key("scope", second),
            "distinct causes stay distinct: {first} / {second}"
        );
    }
}

/// Filing each enrolled family twice with different counts through
/// the owner (`mark_partial`, and `note_object_skips` on the retire
/// path) leaves exactly one record carrying the newest filed count.
#[test]
fn counted_deferral_sites_dedupe_at_the_owner() {
    let mut engine = Engine::empty();
    engine.mark_partial(
        "live discovery tick",
        "3 new processes pending; tick admitted 2 for deep scanning (tick limit 4)",
    );
    engine.mark_partial(
        "live discovery tick",
        "1 new process pending; tick admitted 1 for deep scanning (tick limit 4)",
    );
    engine.mark_partial(
        "process maps sweep",
        "maps snapshots unavailable for 2 of 9 attempted processes; provider presence remains unknown",
    );
    engine.mark_partial(
        "process maps sweep",
        "maps snapshots unavailable for 5 of 9 attempted processes; provider presence remains unknown",
    );
    engine.mark_partial(
        "/scope",
        "reconciliation sweep covered 9 of 10 observed processes and revalidated 2 retained generations; 1 deferred to the next sweep",
    );
    engine.mark_partial(
        "/scope",
        "reconciliation sweep covered 4 of 10 observed processes and revalidated 0 retained generations; 6 deferred to the next sweep",
    );
    engine.note_object_skips(vec![Skipped {
        subject: "live discovery tick".into(),
        reason: "5 new processes pending; tick admitted 4 for deep scanning (tick limit 4)".into(),
    }]);
    let tick_rows: Vec<&Skipped> = engine
        .counters
        .object_skips
        .iter()
        .filter(|skip| skip.subject == "live discovery tick")
        .collect();
    assert_eq!(
        tick_rows.len(),
        1,
        "one retire-family record: {tick_rows:?}"
    );
    assert_eq!(
        tick_rows[0].reason,
        "5 new processes pending; tick admitted 4 for deep scanning (tick limit 4)",
        "the newest filed count is carried, never lost"
    );
    assert_eq!(
        engine
            .counters
            .object_skips
            .iter()
            .filter(|skip| skip.subject == "process maps sweep")
            .count(),
        1,
        "one maps-sweep record"
    );
    assert_eq!(
        engine
            .counters
            .object_skips
            .iter()
            .filter(|skip| skip.subject == "/scope")
            .count(),
        1,
        "one reconciliation record"
    );
}

/// The enrolled templates stay enrolled: each site's distinctive
/// wording and its normalized shape live side by side, so a wording
/// change at a site without a shape update fails here.
#[test]
fn deferral_site_templates_stay_enrolled() {
    let shape = read_source("src/discovery/engine/skip_dedup.rs");
    let retire = read_source("src/discovery/engine/retire.rs");
    assert!(retire.contains("tick admitted"), "retire site wording");
    assert!(
        shape.contains("tick admitted # for deep scanning (tick limit #)"),
        "retire shape enrolled"
    );
    let scan_orch = read_source("src/discovery/engine/scan_orch.rs");
    for fragment in [
        "reconciliation sweep covered",
        "maps snapshots unavailable",
        "cooling down after exploratory rotation",
        "live discovery deferred",
        "deferred to the next sweep",
    ] {
        assert!(scan_orch.contains(fragment), "scan_orch site: {fragment}");
    }
    for fragment in [
        "reconciliation sweep covered # of # observed process",
        "maps snapshots unavailable for # of # attempted process",
        "unscanned process is cooling down after exploratory rotation",
        "live discovery deferred # unscanned process",
    ] {
        assert!(shape.contains(fragment), "scan_orch shape: {fragment}");
    }
    let engine = read_source("src/discovery/engine.rs");
    assert!(
        engine.contains("processes in scope; "),
        "scan-cap site wording"
    );
    assert!(
        engine.contains("listed as 0 in cgroup.procs"),
        "invisible-members site wording"
    );
    for fragment in ["process in scope; ", "listed as # in cgroup.procs"] {
        assert!(shape.contains(fragment), "engine shape: {fragment}");
    }
}
