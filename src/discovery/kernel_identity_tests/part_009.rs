
#[test]
fn auto_kernel_custody_holds_anchors_to_cap() {
    // The auto/kernel twin: full custody still takes anchors up to its
    // capacity and refuses past it with AnchorCap. Late offers carry
    // zero caller counts so they always lose the rank comparison.
    //
    // Load-exposed second outcome: the 10 ms file-descriptor census can
    // refuse under host load at creation or at the gate offer. A census
    // refusal is a valid outcome with its own full contract — the exact
    // named reason plus zero anchors held — never a blanket pass. The
    // anchors-held path below keeps every original assertion.
    let dir = tempfile::tempdir().unwrap();
    let stored: Vec<_> = (0..EXAMINED_ANCHOR_CAP + 10)
        .map(|index| opened(dir.path(), &format!("kept-{index}.so")))
        .collect();
    let mut callers = BTreeMap::new();
    for (index, (_, object)) in stored.iter().enumerate() {
        callers.insert(object.key, usize::from(index < EXAMINED_ANCHOR_CAP) * 100);
    }
    let mut custody = crate::inspect_system::build_identity_custody(callers, true);
    if custody.failed() {
        // Creation-census refusal: the census names its exact reason,
        // custody starts with zero capacity, and every offer refuses
        // with FdHeadroom before any census — the failed twin of the
        // explicit-userspace zero-capacity shape.
        assert_eq!(
            crate::discovery::sweep_attribution::FD_CENSUS_REASON,
            "identity file-descriptor census is unavailable",
            "the creation refusal names its exact census reason"
        );
        assert_eq!(custody.owner.examined_capacity(), 0);
        let owner = custody.owner.clone();
        let scan = custody.begin_scan();
        let mut refused = 0usize;
        let ((), calls) = crate::discovery::sweep_attribution::count_censuses_for_test(|| {
            for (index, (file, examined)) in stored.into_iter().enumerate() {
                let key = examined.key;
                assert!(
                    !custody.offer(scan, examined, file),
                    "offer {index} took an anchor after the creation census refused"
                );
                refused += 1;
                assert_eq!(
                    custody.missing.get(&(scan, key)),
                    Some(&AnchorDeny::FdHeadroom),
                    "offer {index} refused without FdHeadroom after the creation census refused"
                );
            }
        });
        assert_eq!(refused, EXAMINED_ANCHOR_CAP + 10);
        assert_eq!(calls, 0, "refused offers took {calls} strict censuses");
        assert!(custody.candidates.is_empty());
        assert_eq!(
        (owner.snapshot().examined, owner.snapshot().peak_examined),
        (0, 0)
    );
        assert!(custody.failed(), "a capacity refusal reopened custody");
        println!(
            "auto_kernel_custody outcome: creation census refused, \
             {refused} FdHeadroom refusals, {calls} censuses"
        );
        return;
    }
    let cap = custody.owner.examined_capacity();
    assert!(cap > 0, "test hosts hold anchor headroom");
    let owner = custody.owner.clone();
    let scan = custody.begin_scan();
    let mut held = 0usize;
    let mut refused = 0usize;
    let mut gate_refused = false;
    let ((), calls) = crate::discovery::sweep_attribution::count_censuses_for_test(|| {
        for (index, (file, examined)) in stored.into_iter().enumerate() {
            let key = examined.key;
            if custody.offer(scan, examined, file) {
                held += 1;
            } else {
                refused += 1;
                if custody.failed() {
                    // Gate-census refusal mid-loop: this and every later
                    // offer refuses with FdHeadroom; takes before the
                    // failure are drained, never kept.
                    gate_refused = true;
                    assert_eq!(
                        custody.missing.get(&(scan, key)),
                        Some(&AnchorDeny::FdHeadroom),
                        "offer {index} refused without FdHeadroom after the gate census failed"
                    );
                } else {
                    assert_eq!(
                        custody.missing.get(&(scan, key)),
                        Some(&AnchorDeny::AnchorCap),
                        "offer {index} refused without AnchorCap"
                    );
                }
            }
        }
    });
    if gate_refused {
        // Gate-census refusal contract: the exact named reason, no
        // anchor survives the failure, and the refusing in-loop census
        // was actually attempted.
        assert_eq!(
            crate::discovery::sweep_attribution::FD_CENSUS_REASON,
            "identity file-descriptor census is unavailable",
            "the gate refusal names its exact census reason"
        );
        assert!(custody.failed(), "the gate refusal did not stick");
        assert!(
            custody.candidates.is_empty(),
            "the gate refusal kept anchors"
        );
        assert_eq!(
            owner.snapshot().examined,
            0,
            "the gate refusal leaked examined leases"
        );
        assert!(calls >= 1, "no offer took the gate census");
        println!(
            "auto_kernel_custody outcome: gate census refused mid-loop, \
             {held} taken then drained, {refused} refused"
        );
        return;
    }
    assert_eq!(held, cap, "full custody held {held} of {cap}");
    assert_eq!(custody.candidates.len(), cap);
    assert_eq!(
        (owner.snapshot().examined, owner.snapshot().peak_examined),
        (cap, cap)
    );
    assert!(calls >= 1, "no offer took the gate census");
    // Late zero-count offers always lose once the cap fills with
    // hundred-count anchors; on hosts whose capacity reaches the full
    // anchor cap that is exactly the ten tail offers, while smaller
    // hosts may additionally replace among the hundred-count offers.
    if cap == EXAMINED_ANCHOR_CAP {
        assert_eq!(refused, 10, "cap run refused {refused} instead of 10");
    } else {
        assert!(
            refused >= 10,
            "a zero-count tail offer took on a small host"
        );
    }
    println!("auto_kernel_custody outcome: anchors held to cap {cap}, {refused} refused past it");
}

/// Sweep test helpers must not assume an infallible real FD census:
/// the 10 ms census refuses under host load, so lease-semantics
/// helpers use deterministic from_headroom fixtures. The only
/// tolerated real census call below is the twin match, which asserts
/// both the live shape and the exact refusal reason.
#[test]
fn test_helpers_take_no_infallible_real_census() {
    // Built in halves so this guard never flags its own needles.
    let probe = ["try_snapshot", "("].concat();
    let twin = ["match SegmentPolicy::try_snapshot", "("].concat();
    let mut twins = 0;
    for file in [
        "d4_ext4_cells.rs",
        "d4_overlay_cells.rs",
        "d4_population_cells.rs",
        "d4_zombie_cells.rs",
        "kernel_identity_tests.rs",
        "sweep_attribution_tests.rs",
    ] {
        let path = format!("src/discovery/{file}");
        let text = crate::test_support::split_sources::read(&path);
        for (index, line) in text.lines().enumerate() {
            let code = line.split("//").next().unwrap_or("");
            if !code.contains(&probe) {
                continue;
            }
            if code.contains(&twin) {
                twins += 1;
                continue;
            }
            panic!(
                "{}:{} takes an infallible real census: {line}",
                file,
                index + 1
            );
        }
    }
    assert_eq!(
        twins, 1,
        "the tolerated real-census twin is gone or duplicated"
    );
}

#[test]
fn empty_and_full_custody_confirm_identically() {
    // Parity: the userspace pass only needs the confirm plumbing —
    // reconcile the confirm census, then grant confirm leases from the
    // owner. An empty (explicit userspace) custody and a full (auto)
    // custody reconcile the same census and grant identical leases:
    // grants are bounded by the policy alone, never reduced by held
    // anchors. (A live-scan parity fixture is impossible unprivileged:
    // this host refuses /proc/self/map_files entry reads with EPERM,
    // so scans record no examined objects; scan-result independence
    // from takes follows structurally — the single offer call site
    // ignores the return — and end-to-end edge parity is shown by the
    // release-binary A/B in the report.)
    let dir = tempfile::tempdir().unwrap();
    let policy = SegmentPolicy::from_headroom(64, 4, 100);
    // Deterministic fixtures, no real census: parity is the subject
    // here, and a live 10 ms census can refuse under host load, which
    // used to return early and skip the parity assertions below. The
    // live creation/gate refusal contracts stay pinned by the
    // explicit_userspace/auto_kernel twins above.
    let build = |take: bool| {
        let cap = if take { EXAMINED_ANCHOR_CAP } else { 0 };
        let mut custody = custody(cap, BTreeMap::new());
        let scan = custody.begin_scan();
        for index in 0..40 {
            let (file, examined) = opened(dir.path(), &format!("c{}-{index}.so", u8::from(take)));
            custody.offer_with_census(scan, examined, file, || {
                Ok(SegmentPolicy::from_headroom(10_000, 0, 0))
            });
        }
        custody
    };
    let mut empty = build(false);
    let mut full = build(true);
    assert!(
        !empty.failed(),
        "empty custody failed on a deterministic census"
    );
    assert!(
        !full.failed(),
        "full custody failed on a deterministic census"
    );
    assert!(empty.candidates.is_empty());
    assert_eq!(full.candidates.len(), 40);
    assert_eq!(empty.owner.snapshot().examined, 0);
    assert_eq!(full.owner.snapshot().examined, 40);
    empty.reconcile_census(Ok(policy)).unwrap();
    full.reconcile_census(Ok(policy)).unwrap();
    let drain = |owner: &ReservationOwner| {
        let mut held = Vec::new();
        let mut counts = [0usize; 4];
        while let Ok(lease) = owner.batch().pin() {
            held.push(lease);
            counts[0] += 1;
        }
        while let Ok(lease) = owner.batch().transient() {
            held.push(lease);
            counts[1] += 1;
        }
        while let Ok(lease) = owner.immediate().pin() {
            held.push(lease);
            counts[2] += 1;
        }
        while let Ok(lease) = owner.immediate().transient() {
            held.push(lease);
            counts[3] += 1;
        }
        counts
    };
    // Retained 53, worker pairs 4, immediate pin 1, immediate I/O 1:
    // the policy bounds, identical with 0 or 40 held anchors.
    assert_eq!(drain(&empty.owner), [53, 4, 1, 1]);
    assert_eq!(drain(&full.owner), [53, 4, 1, 1]);
}

#[test]
fn custody_worst_candidate_costs_one_rank_per_offer() {
    // At-cap replacement must not re-scan every candidate's rank per
    // offer: each offer evaluates its own rank exactly once (losers
    // compare against the maintained worst), so the rank-evaluation
    // count equals the offer count exactly while the winners stay the
    // eight most-called keys.
    let dir = tempfile::tempdir().unwrap();
    let stored: Vec<_> = (0..24)
        .map(|index| opened(dir.path(), &format!("w-{index}.so")))
        .collect();
    let mut callers = BTreeMap::new();
    for (index, (_, object)) in stored.iter().enumerate() {
        let count = match index {
            0..=7 => index + 1,
            8..=15 => 0,
            _ => index + 1,
        };
        callers.insert(object.key, count);
    }
    let mut wanted: Vec<_> = stored
        .iter()
        .skip(16)
        .map(|(_, object)| object.key)
        .collect();
    wanted.sort_unstable();
    let mut custody = custody(8, callers);
    let owner = custody.owner.clone();
    let scan = custody.begin_scan();
    let calls = Cell::new(0usize);
    for (file, object) in stored {
        custody.offer_with_census(scan, object, file, || {
            calls.set(calls.get() + 1);
            Ok(SegmentPolicy::from_headroom(10_000, 0, 0))
        });
    }
    assert_eq!(calls.get(), 1, "ranked offers re-took the census");
    assert_eq!(
        custody.rank_evals_for_test(),
        24,
        "the worst-candidate search re-evaluated ranks"
    );
    let mut actual: Vec<_> = custody
        .candidates
        .iter()
        .map(|held| held.examined.key)
        .collect();
    actual.sort_unstable();
    assert_eq!(
        actual, wanted,
        "the maintained worst changed the replacement order"
    );
    assert_eq!(
        (owner.snapshot().examined, owner.snapshot().peak_examined),
        (8, 8)
    );
}

/// Finding #1 RED: a partial Kernel answer (overlay ranges only) inside a
/// successful run must not drop userspace proofs for non-overlay ranges.
/// Scripted partial mimics `unproven_answer` for a mixed overlay+plain
/// request (missing anchor / demoted / unvisited / zombie member).
mod partial_kernel_mixed {
    use super::super::{PassBinding, ProofDecision, RunFailure, ValidatedTargetSegment};
    use crate::discovery::caller_registry::ExeIdentity;
    use crate::discovery::confirm_shards::{AcceptedBatch, SegmentProof};
    use crate::discovery::identity::FileIdentity;
    use crate::discovery::identity::{MappedFile, PinnedObjectId};
    use crate::discovery::scan::CaptureWorkBudget;
    use crate::discovery::sweep_attribution::{ConfirmIo, Confirmation, KnownKeyIndex, MappedIdentities, ObjectChecks, RangeProof, SegmentPolicy};
    use scopekit_hostenv::lease::{IoResources, ReservationOwner};
    use p11scope_manifest::maps::{Device, MapEntry, ObjectKey};
    use std::collections::{BTreeMap, BTreeSet};
    use std::sync::{Arc, Mutex};

    const OVERLAY_INO: u64 = 7_101;
    const PLAIN_INO: u64 = 7_102;
    const OVERLAY_RANGE: (u64, u64) = (0x1000_0000, 0x1000_1000);
    const PLAIN_RANGE: (u64, u64) = (0x2000_0000, 0x2000_1000);
    const PID: u32 = 7100;

    fn key(inode: u64) -> ObjectKey {
        ObjectKey {
            device: Device { major: 8, minor: 1 },
            inode,
        }
    }

    fn vm_file(inode: u64) -> FileIdentity {
        FileIdentity {
            dev: 37,
            ino: inode,
        }
    }

    fn entry(range: (u64, u64), inode: u64, path: &str) -> MapEntry {
        MapEntry {
            start: range.0,
            end: range.1,
            permissions: *b"r-xp",
            file_offset: 0,
            device: Device { major: 8, minor: 1 },
            inode,
            raw_path: Some(path.as_bytes().to_vec()),
        }
    }

    struct MixedChecks {
        overlay: PinnedObjectId,
        plain: PinnedObjectId,
    }

    impl ObjectChecks for MixedChecks {
        fn nonunique_inodes(&self, _: PinnedObjectId) -> Result<Option<&'static str>, String> {
            Ok(None)
        }
        fn unchanged(&self, _: PinnedObjectId) -> Result<bool, String> {
            Ok(true)
        }
        fn mapped_identity(&self, object: PinnedObjectId) -> Result<MappedFile, String> {
            if object == self.overlay {
                Ok(MappedFile {
                    identity: vm_file(OVERLAY_INO),
                    fs_magic: Some(scopekit_identity::file::allowlist::OVERLAYFS_SUPER_MAGIC),
                })
            } else {
                Ok(MappedFile {
                    identity: vm_file(PLAIN_INO),
                    fs_magic: Some(0x01021994),
                })
            }
        }
    }

    struct PartialKernelHook {
        binding: PassBinding,
    }

    impl PartialKernelHook {
        fn new() -> Self {
            Self {
                binding: PassBinding {
                    session: Arc::new(()),
                    generation: 1,
                    arena_base: 0,
                    arena_len: 64,
                },
            }
        }
    }

    impl SegmentProof for PartialKernelHook {
        fn prove<'r>(
            &'r mut self,
            batch: &AcceptedBatch<'_>,
            _budget: &mut CaptureWorkBudget,
            _resources: &IoResources,
        ) -> ProofDecision<'r> {
            let mut answers = Vec::new();
            for request in batch.requests() {
                let mut map = MappedIdentities::new();
                if let Some(first) = request.ranges().first() {
                    map.insert(*first, RangeProof::OverlayRefused);
                }
                answers.push(Some(map));
            }
            ProofDecision::Kernel(ValidatedTargetSegment {
                binding: &self.binding,
                batch: batch.token().clone(),
                answers,
            })
        }
    }

    struct ExceptOverlayHook;

    impl SegmentProof for ExceptOverlayHook {
        fn prove<'r>(
            &'r mut self,
            batch: &AcceptedBatch<'_>,
            _budget: &mut CaptureWorkBudget,
            _resources: &IoResources,
        ) -> ProofDecision<'r> {
            let mut refused = Vec::new();
            for request in batch.requests() {
                let mut map = MappedIdentities::new();
                if let Some(first) = request.ranges().first() {
                    map.insert(*first, RangeProof::OverlayRefused);
                }
                refused.push(map);
            }
            ProofDecision::UserspaceExceptOverlay {
                reason: RunFailure::StreamInvalid,
                refused,
            }
        }
    }

    struct MixedIo {
        reads: Arc<Mutex<Vec<(u32, u64, u64)>>>,
    }

    impl ConfirmIo for MixedIo {
        type Pin = std::fs::File;
        fn mapped_file(&mut self, pid: u32, start: u64, end: u64) -> Result<FileIdentity, String> {
            self.reads.lock().unwrap().push((pid, start, end));
            if (start, end) == OVERLAY_RANGE {
                Ok(vm_file(OVERLAY_INO))
            } else {
                Ok(vm_file(PLAIN_INO))
            }
        }
        fn open(&mut self, _pid: u32) -> Result<Self::Pin, String> {
            std::fs::File::open("/dev/null").map_err(|e| e.to_string())
        }
        fn start_time(&self, _pin: &Self::Pin) -> Option<u64> {
            Some(4242)
        }
        fn still_the_same(&self, _pin: &Self::Pin) -> bool {
            true
        }
        fn exe(&self, _pid: u32) -> Option<ExeIdentity> {
            Some(ExeIdentity {
                dev: 1,
                ino: 100,
                mtime_secs: 0,
                mtime_nanos: 0,
                path: Some("/usr/bin/caller".into()),
            })
        }
        fn maps(
            &mut self,
            _pid: u32,
            _budget: &mut CaptureWorkBudget,
        ) -> Result<Vec<MapEntry>, String> {
            Ok(vec![
                entry(OVERLAY_RANGE, OVERLAY_INO, "/opt/overlay.so"),
                entry(PLAIN_RANGE, PLAIN_INO, "/opt/plain.so"),
            ])
        }
        fn gone(&self, _pid: u32) -> bool {
            false
        }
    }

    impl crate::discovery::confirm_shards::ShardableIo for MixedIo {
        type Maps = std::io::Cursor<Vec<u8>>;
        fn open_maps(&mut self, _pid: u32) -> std::io::Result<Self::Maps> {
            let text = format!(
                "{:x}-{:x} r-xp 00000000 08:01 {} /opt/overlay.so\n{:x}-{:x} r-xp 00000000 08:01 {} /opt/plain.so\n",
                OVERLAY_RANGE.0,
                OVERLAY_RANGE.1,
                OVERLAY_INO,
                PLAIN_RANGE.0,
                PLAIN_RANGE.1,
                PLAIN_INO,
            );
            Ok(std::io::Cursor::new(text.into_bytes()))
        }
        fn maps_now(&self) -> Option<u64> {
            Some(1_000_000)
        }
    }

    fn mixed_index() -> KnownKeyIndex {
        let overlay = PinnedObjectId(1);
        let plain = PinnedObjectId(2);
        let checks = MixedChecks { overlay, plain };
        KnownKeyIndex::build(
            [
                (key(OVERLAY_INO), Some(overlay)),
                (key(PLAIN_INO), Some(plain)),
            ],
            &BTreeMap::from([(key(OVERLAY_INO), overlay), (key(PLAIN_INO), plain)]),
            [],
            &checks,
        )
        .0
    }

    fn mixed_sweep() -> Vec<(u32, Vec<MapEntry>)> {
        vec![(
            PID,
            vec![
                entry(OVERLAY_RANGE, OVERLAY_INO, "/opt/overlay.so"),
                entry(PLAIN_RANGE, PLAIN_INO, "/opt/plain.so"),
            ],
        )]
    }

    #[test]
    fn partial_kernel_scalar_reads_plain_skips_overlay() {
        let reads = Arc::new(Mutex::new(Vec::new()));
        let mut io = MixedIo {
            reads: reads.clone(),
        };
        let pin = std::fs::File::open("/dev/null").unwrap();
        let prepared = crate::discovery::sweep_attribution::PreparedConfirmation {
            pin: crate::discovery::sweep_attribution::ReservedPin { pin, _lease: None },
            before: ExeIdentity {
                dev: 1,
                ino: 100,
                mtime_secs: 0,
                mtime_nanos: 0,
                path: Some("/usr/bin/caller".into()),
            },
            entries: vec![
                entry(OVERLAY_RANGE, OVERLAY_INO, "/opt/overlay.so"),
                entry(PLAIN_RANGE, PLAIN_INO, "/opt/plain.so"),
            ],
            ranges: vec![OVERLAY_RANGE, PLAIN_RANGE],
            member: None,
        };
        let policy = SegmentPolicy::from_headroom(16, 1, 1);
        let owner = ReservationOwner::new(policy);
        let resources = owner.batch();
        let mut budget = CaptureWorkBudget::default();
        let mut hook = PartialKernelHook::new();
        let out = crate::discovery::confirm_shards::prove_and_finish_prepared(
            &mut io,
            PID,
            prepared,
            &mut hook,
            &resources,
            &mut budget,
        );
        let Confirmation::Confirmed(read) = out else {
            panic!("scalar partial kernel lost: {out:?}");
        };
        assert!(
            read.mapped.contains_key(&PLAIN_RANGE),
            "plain range missing from scalar partial-kernel map: {:?}",
            read.mapped
        );
        assert_eq!(
            read.mapped.get(&OVERLAY_RANGE),
            Some(&RangeProof::OverlayRefused)
        );
        assert_eq!(
            reads.lock().unwrap().as_slice(),
            &[(PID, PLAIN_RANGE.0, PLAIN_RANGE.1)],
            "scalar partial kernel must read plain only, never overlay"
        );
    }

    #[test]
    fn partial_kernel_sharded_reads_plain_skips_overlay() {
        let reads = Arc::new(Mutex::new(Vec::new()));
        let make_io = || MixedIo {
            reads: reads.clone(),
        };
        let sweep = mixed_sweep();
        let policy = SegmentPolicy::from_headroom(16, 1, sweep.len());
        let owner = ReservationOwner::new(policy);
        let mut budget = CaptureWorkBudget::default();
        let mut hook = PartialKernelHook::new();
        let out = crate::discovery::confirm_shards::attribute_unselected_with_segment_proof(
            &sweep,
            &BTreeSet::new(),
            &BTreeSet::new(),
            &mixed_index(),
            &mut budget,
            policy,
            &owner,
            1,
            &make_io,
            &mut hook,
        );
        assert_eq!(out.members.len(), 1, "{:?}", out.member_losses);
        let keys: Vec<_> = out.members[0].objects.iter().map(|o| o.key).collect();
        assert_eq!(keys, [key(PLAIN_INO)], "{:?}", out.member_losses);
        let labels: Vec<&str> = out.losses.keys().map(|l| l.label()).collect();
        assert_eq!(
            labels,
            ["overlay_kernel_unavailable"],
            "{:?}",
            out.member_losses
        );
        assert_eq!(
            reads.lock().unwrap().as_slice(),
            &[(PID, PLAIN_RANGE.0, PLAIN_RANGE.1)],
            "sharded partial kernel must read plain only, never overlay"
        );
    }

    #[test]
    fn except_overlay_scalar_reads_plain_skips_overlay() {
        let reads = Arc::new(Mutex::new(Vec::new()));
        let mut io = MixedIo {
            reads: reads.clone(),
        };
        let pin = std::fs::File::open("/dev/null").unwrap();
        let prepared = crate::discovery::sweep_attribution::PreparedConfirmation {
            pin: crate::discovery::sweep_attribution::ReservedPin { pin, _lease: None },
            before: ExeIdentity {
                dev: 1,
                ino: 100,
                mtime_secs: 0,
                mtime_nanos: 0,
                path: Some("/usr/bin/caller".into()),
            },
            entries: vec![
                entry(OVERLAY_RANGE, OVERLAY_INO, "/opt/overlay.so"),
                entry(PLAIN_RANGE, PLAIN_INO, "/opt/plain.so"),
            ],
            ranges: vec![OVERLAY_RANGE, PLAIN_RANGE],
            member: None,
        };
        let policy = SegmentPolicy::from_headroom(16, 1, 1);
        let owner = ReservationOwner::new(policy);
        let resources = owner.batch();
        let mut budget = CaptureWorkBudget::default();
        let mut hook = ExceptOverlayHook;
        let out = crate::discovery::confirm_shards::prove_and_finish_prepared(
            &mut io,
            PID,
            prepared,
            &mut hook,
            &resources,
            &mut budget,
        );
        let Confirmation::Confirmed(read) = out else {
            panic!("scalar except-overlay lost: {out:?}");
        };
        assert!(read.mapped.contains_key(&PLAIN_RANGE), "{:?}", read.mapped);
        assert_eq!(
            reads.lock().unwrap().as_slice(),
            &[(PID, PLAIN_RANGE.0, PLAIN_RANGE.1)]
        );
    }

    #[test]
    fn except_overlay_sharded_reads_plain_skips_overlay() {
        let reads = Arc::new(Mutex::new(Vec::new()));
        let make_io = || MixedIo {
            reads: reads.clone(),
        };
        let sweep = mixed_sweep();
        let policy = SegmentPolicy::from_headroom(16, 1, sweep.len());
        let owner = ReservationOwner::new(policy);
        let mut budget = CaptureWorkBudget::default();
        let mut hook = ExceptOverlayHook;
        let out = crate::discovery::confirm_shards::attribute_unselected_with_segment_proof(
            &sweep,
            &BTreeSet::new(),
            &BTreeSet::new(),
            &mixed_index(),
            &mut budget,
            policy,
            &owner,
            1,
            &make_io,
            &mut hook,
        );
        assert_eq!(out.members.len(), 1, "{:?}", out.member_losses);
        let labels: Vec<&str> = out.losses.keys().map(|l| l.label()).collect();
        assert_eq!(
            labels,
            ["overlay_kernel_unavailable"],
            "{:?}",
            out.member_losses
        );
        assert_eq!(
            reads.lock().unwrap().as_slice(),
            &[(PID, PLAIN_RANGE.0, PLAIN_RANGE.1)]
        );
    }
}
