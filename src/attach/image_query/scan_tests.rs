//! SPDX-License-Identifier: GPL-3.0-or-later
//! SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
//! split-from: src/attach/image_query.rs
//! Positive image-scan bracket tests: scripted seals, batch
//! parsing, maps confirmation and the iterator reader.
use super::*;
use std::collections::VecDeque;
use std::time::{Duration, Instant};

#[test]
fn absence_query_envelope_covers_complete_maps_and_refuses_before_parse() {
    use crate::semantics_edge::resources::{SEMANTIC_RESOURCE_LIMIT, SEMANTIC_TRANSITION_SCRATCH};
    let bound = absence_query_storage_bytes(1, 1024, 30).unwrap();
    assert!(bound + SEMANTIC_TRANSITION_SCRATCH < SEMANTIC_RESOURCE_LIMIT);
    for (keys, target, sides) in [(usize::MAX, 0, 0), (0, usize::MAX, 0), (0, 0, usize::MAX)] {
        assert!(absence_query_storage_bytes(keys, target, sides).is_none());
    }

    let prefix = b"00001000-00002000 r-xp 00000000 00:00 1 /";
    let mut line = prefix.to_vec();
    line.resize(511, b'p');
    line.push(b'\n');
    let full = line.repeat(ABSENCE_MAPS_ROWS);
    assert_eq!(full.len(), ABSENCE_MAPS_BYTES);
    let ((rows, bytes), allocations, allocated) = crate::test_alloc::count_allocs_during(|| {
        let parsed = parse_absence_maps(&full, ABSENCE_MAPS_ROWS).unwrap();
        (
            parsed.len(),
            parsed
                .iter()
                .map(|entry| entry.raw_path.as_ref().map_or(0, Vec::len))
                .sum::<usize>(),
        )
    });
    assert_eq!(rows, ABSENCE_MAPS_ROWS);
    assert!(bytes > ABSENCE_MAPS_BYTES / 2 && allocations >= ABSENCE_MAPS_ROWS);
    assert!(
        allocated <= bound,
        "all actual parser requests fit the precharged query bound"
    );

    let over_rows = b"0-1 r--p 0 0:0 0\n".repeat(ABSENCE_MAPS_ROWS + 1);
    let (refused, allocations, allocated) = crate::test_alloc::count_allocs_during(|| {
        parse_absence_maps(&over_rows, ABSENCE_MAPS_ROWS)
    });
    assert_eq!(refused.err(), Some(ImageQueryRefusal::Capacity));
    assert_eq!(
        (allocations, allocated),
        (0, 0),
        "a complete N+1 snapshot is refused before parsing/copying any path"
    );

    // Peak tracking uses <=4096 owned paths so the existing bounded
    // instrumentation remains complete; it also observes temporary drop.
    let ((), peak) = crate::test_alloc::requested_peak_during(|| {
        drop(parse_absence_maps(&full[..512 * 4096], ABSENCE_MAPS_ROWS).unwrap());
    });
    assert!(!peak.incomplete && peak.failed_requests == 0);
    assert!(peak.realloc_overlap_bytes <= bound);
    assert_eq!((peak.live_bytes, peak.live_blocks), (0, 0));
}

pub(super) fn domain() -> NativeDomainId {
    NativeDomainId::mint()
}
fn row(
    generation: u64,
    cookie: u64,
    exec_id: u64,
    sequence: u64,
    slot: u32,
    status: u32,
) -> Vec<u8> {
    [
        generation.to_le_bytes().as_slice(),
        cookie.to_le_bytes().as_slice(),
        exec_id.to_le_bytes().as_slice(),
        sequence.to_le_bytes().as_slice(),
        slot.to_le_bytes().as_slice(),
        status.to_le_bytes().as_slice(),
    ]
    .concat()
}
fn valid_stream() -> Vec<u8> {
    [row(3, 7, 0, 2, 0, 1), row(3, 0, 1, 2, 1, 3)].concat()
}
#[test]
fn pidfd_zero_selector_never_means_all_tasks() {
    assert_eq!(selector_pidfd(0), Err(ImageQueryRefusal::Custody));
    assert_eq!(selector_pidfd(1), Ok(1));
}
#[test]
fn private_image_hash_requires_permanent_flags_and_original_write_only_fd() {
    use std::fs::{File, OpenOptions};
    let file = tempfile::NamedTempFile::new().unwrap();
    let write_only = OpenOptions::new().write(true).open(file.path()).unwrap();
    let read_only = File::open(file.path()).unwrap();
    let read_write = OpenOptions::new()
        .read(true)
        .write(true)
        .open(file.path())
        .unwrap();
    assert_eq!(
        read_fd_access_mode(write_only.as_raw_fd()).unwrap(),
        libc::O_WRONLY
    );
    assert!(read_fd_access_mode(-1).is_err());
    for (name, value) in [("IMAGE_CONTINUITY", 24), ("IMAGE_TGID_INDEX", 8)] {
        for count in [1, 262_144] {
            let expected = super::super::map_metadata(aya::maps::MapType::Hash, 8, value, count, 1);
            validate_image_map_contract(name, expected, expected, write_only.as_fd()).unwrap();
            for fd in [read_only.as_fd(), read_write.as_fd()] {
                assert!(validate_image_map_contract(name, expected, expected, fd).is_err());
            }
            for actual in [
                super::super::ExactMapMetadata {
                    flags: 0,
                    ..expected
                },
                super::super::ExactMapMetadata {
                    flags: 17,
                    ..expected
                },
                super::super::ExactMapMetadata {
                    key_size: 9,
                    ..expected
                },
                super::super::ExactMapMetadata {
                    value_size: value + 1,
                    ..expected
                },
                super::super::ExactMapMetadata {
                    max_entries: count + 1,
                    ..expected
                },
                super::super::ExactMapMetadata {
                    map_type: aya::maps::MapType::Array,
                    ..expected
                },
            ] {
                assert!(
                    validate_image_map_contract(name, actual, expected, write_only.as_fd())
                        .is_err()
                );
            }
        }
    }
}
#[test]
fn image_query_rejects_foreign_cookie_duplicate_and_stale_generation() {
    for bytes in [
        [row(3, 8, 0, 2, 0, 1), row(3, 0, 1, 2, 1, 3)].concat(),
        [row(2, 7, 0, 2, 0, 1), row(3, 0, 1, 2, 1, 3)].concat(),
    ] {
        assert!(parse_batch(domain(), 3, &[7], &bytes).is_err());
    }
    let duplicate = [
        row(3, 7, 0, 2, 0, 1),
        row(3, 7, 0, 2, 0, 1),
        row(3, 0, 2, 3, 2, 3),
    ]
    .concat();
    assert!(parse_batch(domain(), 3, &[7, 8], &duplicate).is_err());
    let owner = domain();
    let batch = parse_batch(owner, 3, &[7], &valid_stream()).unwrap();
    assert_eq!(batch.domain(), owner);
    assert_eq!(batch.image(7).unwrap().exec_id, 0);
}
pub(super) struct Script {
    pub(super) images: VecDeque<ImageIdentity>,
    pub(super) query_raised: VecDeque<bool>,
    pub(super) epoch: CompleteEpochs,
    pub(super) deadline: Instant,
    pub(super) fence: u64,
    pub(super) audits: usize,
    pub(super) audit_failure: Option<usize>,
    pub(super) epoch_changes: VecDeque<CompleteEpochs>,
    pub(super) empty_ranges: bool,
    pub(super) expire_on_ranges: bool,
    pub(super) audit_reader: Option<Box<dyn FnMut() -> Result<bool, ImageQueryRefusal>>>,
}
impl ScanSource for Script {
    fn budget(&self) -> Result<(), ImageQueryRefusal> {
        if Instant::now() >= self.deadline {
            Err(ImageQueryRefusal::Deadline)
        } else {
            Ok(())
        }
    }
    fn audit(&mut self) -> Result<bool, ImageQueryRefusal> {
        self.audits += 1;
        let mut raised = false;
        if let Some(read) = &mut self.audit_reader {
            raised = read()?;
        }
        if Some(self.audits) == self.audit_failure {
            return Err(ImageQueryRefusal::Coverage);
        }
        Ok(raised)
    }
    fn query(&mut self) -> Result<(ImageIdentity, bool), ImageQueryRefusal> {
        let image = self.images.pop_front().ok_or(ImageQueryRefusal::Unstable)?;
        Ok((image, self.query_raised.pop_front().unwrap_or(false)))
    }
    fn epochs(&mut self) -> Result<CompleteEpochs, ImageQueryRefusal> {
        Ok(self.epoch_changes.pop_front().unwrap_or(self.epoch))
    }
    fn ranges(&mut self) -> Result<Vec<MapRange>, ImageQueryRefusal> {
        if self.expire_on_ranges {
            self.deadline = Instant::now();
        }
        Ok(if self.empty_ranges {
            Vec::new()
        } else {
            vec![MapRange::new(0x1000, 0x2000, 0, true)]
        })
    }
    fn fence(&self, original: u64) -> bool {
        original == self.fence
    }
}
pub(super) fn script(exec_after: u64) -> Script {
    Script {
        // A third closing read: the positive seal consumes two
        // image reads per attempt; the absence seal consumes one
        // more after its identity confirmation (N14).
        images: VecDeque::from([
            ImageIdentity {
                task_cookie: 7,
                exec_id: 0,
            },
            ImageIdentity {
                task_cookie: 7,
                exec_id: exec_after,
            },
            ImageIdentity {
                task_cookie: 7,
                exec_id: exec_after,
            },
        ]),
        epoch: CompleteEpochs {
            local: 0,
            global: 0,
            fault: 0,
            sticky: 0,
            record_flags: 0,
        },
        deadline: Instant::now() + Duration::from_secs(1),
        fence: 4,
        audits: 0,
        audit_failure: None,
        epoch_changes: VecDeque::new(),
        empty_ranges: false,
        expire_on_ranges: false,
        audit_reader: None,
        query_raised: VecDeque::new(),
    }
}
#[test]
fn same_cookie_reexec_during_scan_refuses() {
    assert!(scan_with(&mut script(1), domain(), 0, 4).is_err());
}
#[test]
fn stable_full_image_scan_has_nonempty_ranges() {
    let mut source = script(0);
    let proof = scan_with(&mut source, domain(), 0, 4).unwrap();
    assert!(!proof.ranges().is_empty());
    assert_eq!(proof.image().exec_id, 0);
    assert_eq!(proof.fence(), 4);
    assert_eq!(source.audits, 2);
}
#[test]
fn original_fence_change_refuses_the_entire_scan() {
    assert!(scan_with(&mut script(0), domain(), 0, 3).is_err());
}
#[test]
fn image_query_requires_complete_end_and_no_partial_bytes() {
    let valid = valid_stream();
    for bytes in [&valid[..ROW_LEN], &valid[..valid.len() - 1]] {
        assert!(parse_batch(domain(), 3, &[7], bytes).is_err());
    }
    let bad_end = [row(3, 7, 0, 2, 0, 1), row(3, 0, 1, 1, 1, 3)].concat();
    assert!(parse_batch(domain(), 3, &[7], &bad_end).is_err());
}
#[test]
fn image_query_swapped_slots_refuse_while_ordered_batch_answers() {
    // 6.05 step 1(b): the lookup answers only for the requested
    // cookies in their requested slots. Correctly slotted rows
    // answer with the queried domain stamped; swapped or wild
    // slots refuse with Stream even when every cookie was
    // requested. The pidfd live-before/after half is pinned by
    // a_cookie_answer_needs_the_pidfd_live_before_and_after_the_lookup.
    let ordered = [
        row(3, 7, 0, 2, 0, 1),
        row(3, 8, 1, 4, 1, 1),
        row(3, 0, 2, 3, 2, 3),
    ]
    .concat();
    let owner = domain();
    let batch = parse_batch(owner, 3, &[7, 8], &ordered).expect("ordered batch answers");
    assert_eq!(batch.domain(), owner);
    assert_eq!(batch.image(7).unwrap().exec_id, 0);
    assert_eq!(batch.image(8).unwrap().exec_id, 1);
    assert!(batch.image(9).is_none(), "no unrequested cookie answers");
    let swapped = [
        row(3, 8, 1, 4, 0, 1),
        row(3, 7, 0, 2, 1, 1),
        row(3, 0, 2, 3, 2, 3),
    ]
    .concat();
    assert_eq!(
        parse_batch(domain(), 3, &[7, 8], &swapped).err(),
        Some(ImageQueryRefusal::Stream),
        "requested cookies in swapped slots refuse"
    );
    let wild = [
        row(3, 7, 0, 2, 5, 1),
        row(3, 8, 1, 4, 1, 1),
        row(3, 0, 2, 3, 2, 3),
    ]
    .concat();
    assert_eq!(
        parse_batch(domain(), 3, &[7, 8], &wild).err(),
        Some(ImageQueryRefusal::Stream),
        "a slot past the request set refuses"
    );
}

#[test]
fn post_scan_audit_failure_empty_ranges_and_late_io_never_seal() {
    let mut failed_audit = script(0);
    failed_audit.audit_failure = Some(2);
    assert!(matches!(
        scan_with(&mut failed_audit, domain(), 0, 4),
        Err(ImageQueryRefusal::Coverage)
    ));
    let mut empty = script(0);
    empty.empty_ranges = true;
    assert!(matches!(
        scan_with(&mut empty, domain(), 0, 4),
        Err(ImageQueryRefusal::Empty)
    ));
    let mut late = script(0);
    late.expire_on_ranges = true;
    assert!(matches!(
        scan_with(&mut late, domain(), 0, 4),
        Err(ImageQueryRefusal::Deadline)
    ));
}

#[test]
fn miss_read_after_final_query_prevents_seal_and_permanently_fails() {
    let owner = std::rc::Rc::new(CoverageControl::test_owner(true));
    let audit_owner = owner.clone();
    let mut reads = 0;
    let mut source = script(0);
    source.audit_reader = Some(Box::new(move || {
        reads += 1;
        let mut stats: Vec<_> = super::super::INSTANCE_PROGRAMS
            .iter()
            .enumerate()
            .map(|(index, (name, _))| {
                (
                    *name,
                    super::super::HookStats {
                        program_id: index as u32 + 1,
                        ..super::super::HookStats::default()
                    },
                )
            })
            .collect();
        let expected = stats
            .iter()
            .map(|(name, stat)| (*name, stat.program_id))
            .collect();
        if reads == 2 {
            stats[3].1.program_id = 0;
        }
        super::super::instance::audit_image_hooks_with(
            &audit_owner,
            true,
            4,
            &expected,
            || Ok("1".into()),
            || Ok(stats),
            || Ok((0, 0)),
            &mut std::collections::BTreeMap::new(),
            || Ok(1),
        )
        .map_err(|_| ImageQueryRefusal::Coverage)
    }));
    assert!(matches!(
        scan_with(&mut source, domain(), 0, 4),
        Err(ImageQueryRefusal::Coverage)
    ));
    assert_eq!(source.audits, 2);
    assert!(!owner.enabled());
    assert!(owner.enable().is_err());
}

#[test]
fn complete_epoch_changes_retry_three_whole_attempts_and_exhaustion_refuses() {
    let mut source = script(0);
    source.images = VecDeque::from(vec![source.images[0]; 6]);
    let mut changed = source.epoch;
    changed.global = 1;
    source.epoch_changes = VecDeque::from([source.epoch, changed].repeat(3));
    assert!(matches!(
        scan_with(&mut source, domain(), 0, 4),
        Err(ImageQueryRefusal::Unstable)
    ));
    assert_eq!(source.audits, 6);
    for cell in 0..5 {
        let mut exhausted = script(0);
        match cell {
            0 => exhausted.epoch.local = u64::from(u32::MAX) + 1,
            1 => exhausted.epoch.global = u64::from(u32::MAX) + 1,
            2 => exhausted.epoch.fault = u64::from(u32::MAX) + 1,
            3 => exhausted.epoch.sticky = 1,
            _ => exhausted.epoch.record_flags = 1,
        }
        assert!(matches!(
            scan_with(&mut exhausted, domain(), 0, 4),
            Err(ImageQueryRefusal::Coverage)
        ));
    }
}

#[test]
fn actual_iterator_reader_rejects_eagain_and_accepts_only_eof() {
    use std::io::Write as _;
    let mut raw = [0; 2];
    // SAFETY: valid two-element output buffer; pipe2 returns two owned fds.
    assert_eq!(
        unsafe { libc::pipe2(raw.as_mut_ptr(), libc::O_NONBLOCK | libc::O_CLOEXEC) },
        0
    );
    // SAFETY: pipe2 succeeded and these are its distinct newly owned fds.
    let read = unsafe { OwnedFd::from_raw_fd(raw[0]) };
    let mut write = std::fs::File::from(unsafe { OwnedFd::from_raw_fd(raw[1]) });
    let deadline = Instant::now() + Duration::from_secs(1);
    assert!(matches!(
        read_iterator(read.as_fd(), deadline, 128),
        Err(ImageQueryRefusal::Stream)
    ));
    write.write_all(b"complete bytes").unwrap();
    drop(write);
    assert_eq!(
        read_iterator(read.as_fd(), deadline, 128).unwrap(),
        b"complete bytes"
    );
    assert!(matches!(
        read_iterator(read.as_fd(), Instant::now(), 128),
        Err(ImageQueryRefusal::Deadline)
    ));
}

#[test]
fn permanent_failure_wins_enable_between_its_two_cas_operations() {
    use std::sync::atomic::{AtomicU64, Ordering};
    for initial in [0, 1] {
        let cell = AtomicU64::new(initial);
        fail_coverage_with(&cell, || {
            std::thread::scope(|scope| {
                scope.spawn(|| {
                    assert!(
                        cell.compare_exchange(0, 1, Ordering::SeqCst, Ordering::SeqCst)
                            .is_err()
                    );
                });
            });
        });
        assert_eq!(cell.load(Ordering::SeqCst), 2);
    }
    // The other race ordering: activation wins first, then failure revokes it.
    let cell = AtomicU64::new(0);
    assert!(
        cell.compare_exchange(0, 1, Ordering::SeqCst, Ordering::SeqCst)
            .is_ok()
    );
    fail_coverage_with(&cell, || {});
    assert_eq!(cell.load(Ordering::SeqCst), 2);
}

struct ProcFixture {
    directory: tempfile::TempDir,
    pin: crate::process::PidPin,
    original: std::path::PathBuf,
    successor: std::path::PathBuf,
    key: p11scope_manifest::maps::ObjectKey,
    identity: crate::discovery::instances::MappedFileIdentity,
}
impl ProcFixture {
    fn new() -> Self {
        use std::os::unix::fs::MetadataExt as _;
        let directory = tempfile::tempdir().unwrap();
        let pin = crate::process::PidPin::open(std::process::id()).unwrap();
        let birth = pin.start_time().unwrap();
        std::fs::write(
            directory.path().join("stat"),
            format!(
                "{} (fixture) S {} {birth}\n",
                pin.pid(),
                ["0"; 18].join(" ")
            ),
        )
        .unwrap();
        let original = directory.path().join("original");
        let successor = directory.path().join("successor");
        std::fs::write(&original, b"original file").unwrap();
        std::fs::write(&successor, b"successor file").unwrap();
        std::fs::create_dir(directory.path().join("map_files")).unwrap();
        std::os::unix::fs::symlink(&original, directory.path().join("map_files/1000-2000"))
            .unwrap();
        // A maps key may collide across subvolumes; map_files resolves
        // another device domain. Neither is reconstructed from pathname.
        let key = p11scope_manifest::maps::ObjectKey {
            device: p11scope_manifest::maps::Device {
                major: 0,
                minor: 99,
            },
            inode: 7,
        };
        std::fs::write(
            directory.path().join("maps"),
            b"1000-2000 r-xp 00000000 00:63 7 /provider\n",
        )
        .unwrap();
        let metadata = std::fs::metadata(&successor).unwrap();
        let identity = crate::discovery::instances::MappedFileIdentity {
            dev: metadata.dev(),
            ino: metadata.ino(),
        };
        assert_ne!(identity.dev, libc::makedev(0, 99));
        Self {
            directory,
            pin,
            original,
            successor,
            key,
            identity,
        }
    }
    fn replace_map_file(&self) {
        let link = self.directory.path().join("map_files/1000-2000");
        std::fs::remove_file(&link).unwrap();
        std::os::unix::fs::symlink(&self.successor, link).unwrap();
    }
}

#[test]
fn actual_proc_ranges_reject_truncation_over_budget_and_calibration_collision() {
    let fixture = ProcFixture::new();
    let proc =
        crate::process::ProcPin::test_open_at(&fixture.pin, fixture.directory.path()).unwrap();
    let deadline = Instant::now() + Duration::from_secs(2);
    let keys = [fixture.key];
    // Same maps key is insufficient: the original link resolves another file.
    assert!(
        read_confirmed_ranges_with(&proc, &keys, fixture.identity, deadline, 1024, || {})
            .unwrap()
            .is_empty()
    );
    fixture.replace_map_file();
    assert!(
        !read_confirmed_ranges_with(&proc, &keys, fixture.identity, deadline, 1024, || {})
            .unwrap()
            .is_empty()
    );
    assert!(matches!(
        read_confirmed_ranges_with(&proc, &keys, fixture.identity, deadline, 8, || {}),
        Err(ImageQueryRefusal::Custody)
    ));
    std::fs::write(
        fixture.directory.path().join("maps"),
        b"1000-2000 r-xp 00000000 00:63 7 /truncated",
    )
    .unwrap();
    assert!(matches!(
        read_confirmed_ranges_with(&proc, &keys, fixture.identity, deadline, 1024, || {}),
        Err(ImageQueryRefusal::Stream)
    ));
    assert!(
        read_confirmed_ranges_with(&proc, &keys, fixture.identity, Instant::now(), 1024, || {})
            .is_err()
    );
}

#[test]
fn calibration_keyed_ranges_keep_own_mount_and_drop_second_mount() {
    use std::os::unix::fs::MetadataExt as _;
    // Pre-6.8 overlay, the probed 6.6.157 D1/D2/D4 shape: the
    // watched file's own mount carries overlay key (0:66, 11), a
    // second mount of the same lower file carries (0:68, 11), and
    // BOTH mounts' maps lines carry the shared backing key
    // (0:52, 11). Watch keys come from the production helper; the
    // raw key alone selects nothing.
    let fixture = ProcFixture::new();
    std::fs::write(
        fixture.directory.path().join("maps"),
        b"1000-2000 r--p 00000000 00:34 11 /merged/provider.so\n\
        3000-4000 r--p 00000000 00:34 11 /merged/provider.so\n",
    )
    .unwrap();
    // The own range resolves to the watched file; the second-mount
    // range resolves to another file behind the same maps line.
    let link = |name: &str| fixture.directory.path().join("map_files").join(name);
    std::fs::remove_file(link("1000-2000")).unwrap();
    std::os::unix::fs::symlink(&fixture.successor, link("1000-2000")).unwrap();
    std::os::unix::fs::symlink(&fixture.original, link("3000-4000")).unwrap();
    let proc =
        crate::process::ProcPin::test_open_at(&fixture.pin, fixture.directory.path()).unwrap();
    let deadline = Instant::now() + Duration::from_secs(2);
    let metadata = std::fs::metadata(&fixture.successor).unwrap();
    let identity = crate::discovery::instances::MappedFileIdentity {
        dev: metadata.dev(),
        ino: metadata.ino(),
    };
    let raw = p11scope_manifest::maps::ObjectKey {
        device: p11scope_manifest::maps::Device {
            major: 0,
            minor: 66,
        },
        inode: 11,
    };
    assert!(
        read_confirmed_ranges_with(&proc, &[raw], identity, deadline, 1024, || {})
            .unwrap()
            .is_empty(),
        "raw-only keys must select nothing pre-6.8"
    );
    let keys = super::super::instance::maps_keys_for_watch(
        vec![raw],
        p11scope_ebpf_common::InstanceFileKey { dev: 52, ino: 11 },
    );
    assert_eq!(
        read_confirmed_ranges_with(&proc, &keys, identity, deadline, 1024, || {}).unwrap(),
        vec![crate::discovery::instances::MapRange::new(
            0x1000, 0x2000, 0, false
        )]
    );
}

struct ProcScript<'a> {
    script: Script,
    fixture: &'a ProcFixture,
    proc: crate::process::ProcPin<'a>,
    replaced: bool,
}
impl ScanSource for ProcScript<'_> {
    fn budget(&self) -> Result<(), ImageQueryRefusal> {
        self.script.budget()
    }
    fn audit(&mut self) -> Result<bool, ImageQueryRefusal> {
        self.script.audit()
    }
    fn query(&mut self) -> Result<(ImageIdentity, bool), ImageQueryRefusal> {
        self.script.query()
    }
    fn epochs(&mut self) -> Result<CompleteEpochs, ImageQueryRefusal> {
        self.script.epochs()
    }
    fn ranges(&mut self) -> Result<Vec<MapRange>, ImageQueryRefusal> {
        let replace = !self.replaced;
        self.replaced = true;
        read_confirmed_ranges_with(
            &self.proc,
            &[self.fixture.key],
            self.fixture.identity,
            self.script.deadline,
            1024,
            || {
                if replace {
                    self.fixture.replace_map_file();
                }
            },
        )
    }
    fn fence(&self, original: u64) -> bool {
        self.script.fence(original)
    }
}

#[test]
fn equal_birth_nonleader_shape_rejects_mixed_ranges_and_allows_stable_successor() {
    let old = ImageIdentity {
        task_cookie: 7,
        exec_id: 3,
    };
    let new = ImageIdentity {
        task_cookie: 8,
        exec_id: 4,
    };
    for retry in [false, true] {
        let fixture = ProcFixture::new();
        assert!(fixture.original.exists());
        // Exact same admission birth and original pidfd can acquire the
        // retained directory; de_thread is detected by full image brackets.
        let proc =
            crate::process::ProcPin::test_open_at(&fixture.pin, fixture.directory.path()).unwrap();
        let mut scripted = script(0);
        scripted.images = if retry {
            VecDeque::from([old, new, new, new])
        } else {
            VecDeque::from([old, new])
        };
        let mut source = ProcScript {
            script: scripted,
            fixture: &fixture,
            proc,
            replaced: false,
        };
        let result = scan_with(&mut source, domain(), 0, 4);
        if retry {
            let proof = result.unwrap();
            assert!(proof.image() == new);
            assert!(!proof.ranges().is_empty());
            assert_eq!(source.script.audits, 4);
        } else {
            assert!(result.is_err(), "mixed old maps/new map_files sealed");
        }
    }
}

/// A query's own internal pre/post audits consume hook-miss growth: a
/// query that raised invalidates the reads outside it, so the bracket
/// retries instead of sealing the pre-raise fault value.
#[test]
fn a_raising_internal_query_audit_retries_the_positive_seal() {
    let image = ImageIdentity {
        task_cookie: 7,
        exec_id: 0,
    };
    for (case, raised) in [
        ("first", VecDeque::from([true, false, false, false])),
        ("second", VecDeque::from([false, true, false, false])),
    ] {
        let mut source = script(0);
        source.images = VecDeque::from(vec![image; 4]);
        source.query_raised = raised;
        assert!(
            scan_with(&mut source, domain(), 0, 4).is_ok(),
            "{case} raised query seals after retry"
        );
        assert_eq!(source.audits, 4, "{case}: the raised attempt is retried");
    }
}

/// A bracket query's raise union: a raise on either internal side
/// invalidates the reads outside the query.
#[test]
fn query_raised_union_decision_table() {
    assert!(!query_raised_union(false, false));
    assert!(query_raised_union(true, false));
    assert!(query_raised_union(false, true));
    assert!(query_raised_union(true, true));
}

/// Kernel budget trips refuse per item: a recorded deadline/visit
/// cause maps to Deadline (counted, retried next pass), never to a
/// whole-view Stream. Cause values mirror `IMG_FAIL_*`.
#[test]
fn completed_control_maps_budget_trips_to_deadline() {
    let control = QueryControl {
        generation: 11_011,
        deadline_ns: 22_022,
        visit_limit: 33_033,
        count: 44_044,
        visits: 77_077,
        emitted: 88_088,
        failed: 99_099,
    };
    let done = |failed: u64| QueryControl {
        generation: 11_011,
        deadline_ns: 22_022,
        visit_limit: 33_033,
        count: 44_044,
        visits: 55_055,
        emitted: 66_066,
        failed,
    };
    assert_eq!(
        completed_query_refusal(&done(QUERY_FAILED_VISITS), &control, 2),
        Err(ImageQueryRefusal::Deadline)
    );
    assert_eq!(
        completed_query_refusal(&done(QUERY_FAILED_DEADLINE), &control, 2),
        Err(ImageQueryRefusal::Deadline)
    );
    // A trip cause on a desynced completion stays fail-closed.
    let mut stale = done(QUERY_FAILED_VISITS);
    stale.generation = 11_012;
    assert_eq!(
        completed_query_refusal(&stale, &control, 2),
        Err(ImageQueryRefusal::Stream)
    );
    // Generic and unknown causes stay fail-closed; clean runs pass.
    assert_eq!(
        completed_query_refusal(&done(QUERY_FAILED_GENERIC), &control, 2),
        Err(ImageQueryRefusal::Stream)
    );
    assert_eq!(
        completed_query_refusal(&done(424_242), &control, 2),
        Err(ImageQueryRefusal::Stream)
    );
    let clean = QueryControl {
        emitted: 2,
        visits: 54_321,
        ..done(0)
    };
    assert_eq!(completed_query_refusal(&clean, &control, 2), Ok(()));
}

/// The cause decision table: only the two budget trips degrade
/// per item; zero, generic and unknown values stay Stream.
#[test]
fn trip_cause_refusal_decision_table() {
    use ImageQueryRefusal::{Deadline, Stream};
    assert_eq!(trip_cause_refusal(0), Stream);
    assert_eq!(trip_cause_refusal(QUERY_FAILED_GENERIC), Stream);
    assert_eq!(trip_cause_refusal(QUERY_FAILED_VISITS), Deadline);
    assert_eq!(trip_cause_refusal(QUERY_FAILED_DEADLINE), Deadline);
    assert_eq!(trip_cause_refusal(u64::MAX), Stream);
}

/// Every echo field and every completion counter guards the seal:
/// each single mismatch refuses, the exact completion passes.
#[test]
fn completed_control_echo_and_counter_matrix() {
    let control = QueryControl {
        generation: 11_011,
        deadline_ns: 22_022,
        visit_limit: 33_033,
        count: 44_044,
        visits: 77_077,
        emitted: 88_088,
        failed: 99_099,
    };
    let done = || QueryControl {
        generation: 11_011,
        deadline_ns: 22_022,
        visit_limit: 33_033,
        count: 44_044,
        visits: 54_321,
        emitted: 2,
        failed: 0,
    };
    assert_eq!(completed_query_refusal(&done(), &control, 2), Ok(()));
    let each_echo = |mutate: fn(&mut QueryControl), case: &str| {
        let mut mismatched = done();
        mutate(&mut mismatched);
        assert_eq!(
            completed_query_refusal(&mismatched, &control, 2),
            Err(ImageQueryRefusal::Stream),
            "{case} echo mismatch refuses"
        );
    };
    each_echo(|done| done.generation += 1, "generation");
    each_echo(|done| done.count += 1, "count");
    each_echo(|done| done.deadline_ns += 1, "deadline_ns");
    each_echo(|done| done.visit_limit += 1, "visit_limit");
    for (case, visits, emitted) in [
        ("under-emitted", 54_321, 0),
        ("under-visited", 1, 2),
        ("over-visited", VISIT_LIMIT + 1, 2),
    ] {
        let mut counters = done();
        counters.visits = visits;
        counters.emitted = emitted;
        assert_eq!(
            completed_query_refusal(&counters, &control, 2),
            Err(ImageQueryRefusal::Stream),
            "{case} counter mismatch refuses"
        );
    }
}

/// A trip recorded on the terminal callback (or before the last
/// pin emitted) leaves partial counters by construction: visits
/// is spent before the trip check, emitted only after a data row.
/// The recorded cause must therefore win over the clean-run
/// counter guards: a terminal deadline trip on a one-pin run
/// (visits=1, emitted=1) refuses Deadline per item, never Stream.
/// Causes are fed as literals: these are the ABI mirror values.
#[test]
fn terminal_trip_cause_wins_over_partial_counters() {
    let control = QueryControl {
        generation: 11_011,
        deadline_ns: 22_022,
        visit_limit: 33_033,
        count: 44_044,
        visits: 77_077,
        emitted: 88_088,
        failed: 99_099,
    };
    let done = |visits: u64, emitted: u64, failed: u64| QueryControl {
        generation: 11_011,
        deadline_ns: 22_022,
        visit_limit: 33_033,
        count: 44_044,
        visits,
        emitted,
        failed,
    };
    for (case, visits, emitted, failed) in [
        ("terminal deadline", 1, 1, 3),
        ("terminal visits", 1, 1, 2),
        ("visits before first row", 1, 0, 2),
        ("deadline before first row", 0, 0, 3),
    ] {
        assert_eq!(
            completed_query_refusal(&done(visits, emitted, failed), &control, 2),
            Err(ImageQueryRefusal::Deadline),
            "{case}: recorded trip degrades per item"
        );
    }
    // Generic and unknown recorded causes stay fail-closed even
    // with partial counters; a desynced echo stays fail-closed
    // even with a budget cause.
    for failed in [1, 424_242] {
        assert_eq!(
            completed_query_refusal(&done(1, 1, failed), &control, 2),
            Err(ImageQueryRefusal::Stream),
            "recorded cause {failed} stays fail-closed"
        );
    }
    let mut stale = done(1, 1, 3);
    stale.generation = 11_012;
    assert_eq!(
        completed_query_refusal(&stale, &control, 2),
        Err(ImageQueryRefusal::Stream),
        "echo mismatch stays fail-closed"
    );
}

/// The `QUERY_FAILED_*` host mirror of the kernel's `IMG_FAIL_*`
/// values is pinned by exact literal: a drifted constant must
/// fail here, not silently reinterpret the kernel's cause word.
#[test]
fn query_failed_mirror_constants_are_literal_pinned() {
    use ImageQueryRefusal::{Deadline, Stream};
    assert_eq!(QUERY_FAILED_GENERIC, 1);
    assert_eq!(QUERY_FAILED_VISITS, 2);
    assert_eq!(QUERY_FAILED_DEADLINE, 3);
    assert_eq!(trip_cause_refusal(1), Stream);
    assert_eq!(trip_cause_refusal(2), Deadline);
    assert_eq!(trip_cause_refusal(3), Deadline);
    assert_eq!(trip_cause_refusal(0), Stream);
    assert_eq!(trip_cause_refusal(99), Stream);
}

/// Without comparable clock origins no userspace sample can express
/// the kernel budget: refuse instead of bricking every query (under
/// a negative offset) or silently disabling the kernel deadline
/// (under a positive one).
#[test]
fn deadline_without_comparable_origins_refuses() {
    // Injected clock: the budget is exactly start + window.
    let now = Instant::now();
    let future = now + Duration::from_secs(60);
    assert_eq!(
        conservative_deadline_with_at(future, false, Some(1_000_000_007), now),
        Err(ImageQueryRefusal::Deadline)
    );
    assert_eq!(
        conservative_deadline_with_at(future, true, Some(1_000_000_007), now),
        Ok(1_000_000_007 + 60_000_000_000),
        "deadline is exactly the injected start plus the window"
    );
    // No clock sample refuses either way.
    assert_eq!(
        conservative_deadline_with_at(future, true, None, now),
        Err(ImageQueryRefusal::Deadline)
    );
    // An expired budget refuses even with comparable origins.
    assert_eq!(
        conservative_deadline_with_at(
            future,
            true,
            Some(1_000_000_007),
            future + Duration::from_secs(1),
        ),
        Err(ImageQueryRefusal::Deadline)
    );
    // The live wrapper delegating to the injected core still
    // budgets the full window over its clock sample.
    let budgeted = conservative_deadline_with(future, true, Some(1_000_000)).unwrap();
    assert!(budgeted >= 1_000_000 + 55_000_000_000);
}

/// A 0-byte `/proc/<pid>/maps` read (a zombie leader with live
/// workers still calling the provider) is a corrupt read, never a
/// witness: the positive path refuses Stream exactly like the
/// absence path's empty-listing refusal.
#[test]
fn empty_maps_listing_refuses_as_corrupt_read() {
    for (case, bytes) in [("zero-byte", b"" as &[u8]), ("blank-lines", b"\n\n")] {
        let fixture = ProcFixture::new();
        std::fs::write(fixture.directory.path().join("maps"), bytes).unwrap();
        let proc =
            crate::process::ProcPin::test_open_at(&fixture.pin, fixture.directory.path()).unwrap();
        let deadline = Instant::now() + Duration::from_secs(2);
        assert_eq!(
            read_confirmed_ranges_with(
                &proc,
                &[fixture.key],
                fixture.identity,
                deadline,
                1024,
                || {}
            )
            .err(),
            Some(ImageQueryRefusal::Stream),
            "{case} maps listing refuses"
        );
    }
}

/// The terminal lookup behind `ImageQueryOwner::query`: the
/// recorded block — distinct from the installed control, a
/// default, and every clean candidate — reaches the finish
/// unchanged; an unreadable lookup refuses Stream.
#[test]
fn finish_recorded_query_forwards_the_recorded_completion() {
    use ImageQueryRefusal::{Deadline, Stream};
    let domain = NativeDomainId::mint();
    let control = QueryControl {
        generation: 11_011,
        deadline_ns: 22_022,
        visit_limit: 33_033,
        count: 44_044,
        visits: 77_077,
        emitted: 88_088,
        failed: 99_099,
    };
    let recorded = |failed: u64| QueryControl {
        generation: 11_011,
        deadline_ns: 22_022,
        visit_limit: 33_033,
        count: 44_044,
        visits: 55_055,
        emitted: 66_066,
        failed,
    };
    let requested = [50_501u64, 77_777];
    let generation = 606_060u64;
    assert_eq!(
        finish_recorded_query(
            Ok::<QueryControl, u32>(recorded(3)),
            &control,
            2,
            domain,
            generation,
            &requested,
            &[]
        ),
        Err(Deadline),
        "recorded deadline trip reaches the finish"
    );
    assert_eq!(
        finish_recorded_query(
            Ok::<QueryControl, u32>(recorded(2)),
            &control,
            2,
            domain,
            generation,
            &requested,
            &[]
        ),
        Err(Deadline),
        "recorded visits trip reaches the finish"
    );
    assert_eq!(
        finish_recorded_query(
            Ok::<QueryControl, u32>(recorded(1)),
            &control,
            2,
            domain,
            generation,
            &requested,
            &[]
        ),
        Err(Stream),
        "recorded generic failure stays Stream"
    );
    assert_eq!(
        finish_recorded_query::<u32>(
            Err(424_242),
            &control,
            2,
            domain,
            generation,
            &requested,
            &[]
        ),
        Err(Stream),
        "unreadable recorded block refuses Stream"
    );
    let clean = QueryControl {
        emitted: 2,
        visits: 54_321,
        ..recorded(0)
    };
    let mut bytes = vec![0u8; 3 * ROW_LEN];
    let put_u64 = |bytes: &mut [u8], at: usize, value: u64| {
        bytes[at..at + 8].copy_from_slice(&value.to_le_bytes());
    };
    let put_u32 = |bytes: &mut [u8], at: usize, value: u32| {
        bytes[at..at + 4].copy_from_slice(&value.to_le_bytes());
    };
    put_u64(&mut bytes, 0, generation);
    put_u64(&mut bytes, 8, 50_501);
    put_u64(&mut bytes, 16, 1_001_001);
    put_u64(&mut bytes, 24, 222_222);
    put_u32(&mut bytes, 36, 1);
    put_u64(&mut bytes, 40, generation);
    put_u64(&mut bytes, 48, 77_777);
    put_u64(&mut bytes, 56, 2_002_002);
    put_u64(&mut bytes, 64, 444_444);
    put_u32(&mut bytes, 72, 1);
    put_u32(&mut bytes, 76, 1);
    put_u64(&mut bytes, 80, generation);
    put_u64(&mut bytes, 96, 2);
    put_u64(&mut bytes, 104, 33_333);
    put_u32(&mut bytes, 112, 2);
    put_u32(&mut bytes, 116, 3);
    assert_eq!(
        finish_recorded_query(
            Ok::<QueryControl, u32>(clean),
            &control,
            2,
            domain,
            generation,
            &requested,
            &bytes
        ),
        Ok(ImageQueryBatch {
            domain,
            images: BTreeMap::from([
                (
                    50_501,
                    ImageIdentity {
                        task_cookie: 50_501,
                        exec_id: 1_001_001,
                    },
                ),
                (
                    77_777,
                    ImageIdentity {
                        task_cookie: 77_777,
                        exec_id: 2_002_002,
                    },
                ),
            ]),
        }),
        "recorded clean completion parses to the exact batch"
    );
}

/// The session audit's raised verdict: true and false both
/// forward exactly; any audit error refuses Coverage.
#[test]
fn audit_raised_value_forwards_the_audit_verdict() {
    assert_eq!(audit_raised_value(Ok::<bool, u32>(true)), Ok(true));
    assert_eq!(audit_raised_value(Ok::<bool, u32>(false)), Ok(false));
    assert_eq!(
        audit_raised_value(Err::<bool, u32>(424_242)),
        Err(ImageQueryRefusal::Coverage)
    );
}

/// The retained owner's domain: each owner forwards its own
/// minted domain; no owner forwards None.
#[test]
fn image_query_domain_forwards_the_owner_domain() {
    let first_domain = NativeDomainId::mint();
    let second_domain = NativeDomainId::mint();
    let first = ImageQueryOwner {
        domain: first_domain,
        generation: 111_111,
        pidfd_selector: true,
    };
    let second = ImageQueryOwner {
        domain: second_domain,
        generation: 222_222,
        pidfd_selector: false,
    };
    assert_eq!(image_query_domain(Some(&first)), Some(first_domain));
    assert_eq!(image_query_domain(Some(&second)), Some(second_domain));
    assert_eq!(image_query_domain(None), None);
}
