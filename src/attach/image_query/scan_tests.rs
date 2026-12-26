//! SPDX-License-Identifier: GPL-3.0-or-later
//! SPDX-FileCopyrightText: 2026 Denis Mingulov
//! split-from: src/attach/image_query.rs
//! Positive image-scan bracket tests: scripted seals, batch
//! parsing, maps confirmation and the iterator reader.
use super::*;
use crate::discovery::caller_registry::ExeIdentity;
use std::collections::VecDeque;
use std::os::fd::FromRawFd as _;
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
pub(super) fn row(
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
pub(super) fn valid_stream() -> Vec<u8> {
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
            validate_image_map_contract(name, expected, expected, || {
                read_fd_access_mode(write_only.as_raw_fd())
            })
            .unwrap();
            for fd in [read_only.as_fd(), read_write.as_fd()] {
                assert!(
                    validate_image_map_contract(name, expected, expected, || read_fd_access_mode(
                        fd.as_raw_fd()
                    ))
                    .is_err()
                );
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
                    validate_image_map_contract(name, actual, expected, || {
                        read_fd_access_mode(write_only.as_raw_fd())
                    })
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
    pub(super) programs: VecDeque<ExeIdentity>,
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
    fn program(&mut self) -> Option<ExeIdentity> {
        self.programs.pop_front()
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
        programs: VecDeque::new(),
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
/// The program a proof carries is the one of its image, also when the process
/// changes it once or twice while the scan reads, or ends.
#[test]
fn a_proof_carries_the_program_of_its_own_image() {
    let program = |ino| ExeIdentity {
        dev: 1,
        ino,
        mtime_secs: 0,
        mtime_nanos: 0,
        path: None,
    };
    let (a, b) = (program(1), program(2));
    let scan = |numbers: &[u64], programs: &[&ExeIdentity]| {
        let mut source = script(0);
        source.images = numbers
            .iter()
            .map(|&exec_id| ImageIdentity {
                task_cookie: 7,
                exec_id,
            })
            .collect();
        source.programs = programs.iter().map(|&program| program.clone()).collect();
        let proof = scan_with(&mut source, domain(), 0, 4).ok()?;
        Some((proof.image().exec_id, proof.program().cloned()))
    };
    // A to B before the program is read, and after it.
    assert_eq!(scan(&[1, 2, 2, 2], &[&b, &b]), Some((2, Some(b.clone()))));
    assert_eq!(scan(&[1, 2, 2, 2], &[&a, &b]), Some((2, Some(b.clone()))));
    // A to B and back to A: the B read in between belongs to neither number.
    assert_eq!(scan(&[1, 3, 3, 3], &[&b, &a]), Some((3, Some(a.clone()))));
    // The number moves in every attempt.
    assert_eq!(scan(&[1, 2, 3, 4, 5, 6], &[&a, &b, &a]), None);
    // B ends: no second number, or no program.
    assert_eq!(scan(&[2], &[&b]), None);
    assert_eq!(scan(&[2, 2], &[]), Some((2, None)));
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

include!("scan_tests/part_001.rs");
