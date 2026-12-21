    use crate::discovery::caller_registry::ExeIdentity;
    use crate::discovery::confirm_shards::{
        AcceptedBatch, SegmentProof, attribute_failed_install_sweep,
        attribute_unselected_capture_excluded_with_witness, attribute_unselected_with_policy,
        attribute_unselected_with_segment_proof,
        attribute_unselected_with_segment_proof_with_witness,
    };
    use crate::discovery::identity::ExaminedObject;
    use crate::discovery::identity::FileIdentity;
    use crate::discovery::identity::{MappedFile, PinnedObjectId, PinnedObjects};
    use crate::discovery::overlay_witness::{
        OVERLAY_SWEEP_WITNESS_QUERIES_PER_PASS, SweepWitness, WitnessFailure, WitnessVerdict,
    };
    use crate::discovery::scan::CaptureWorkBudget;
    use crate::discovery::sweep_attribution::{
        ConfirmIo, KnownKeyIndex, MappedIdentities, ObjectChecks, RangeProof, ReservationOwner,
        SegmentPolicy,
    };
    use p11scope_manifest::maps::{Device, MapEntry, ObjectKey};
    use std::collections::{BTreeMap, BTreeSet};
    use std::sync::{Arc, Mutex};

    const OVERLAY_INO: u64 = 7_101;
    const PLAIN_INO: u64 = 7_102;
    const EXAMINED_INO: u64 = 7_103;
    const OVERLAY_RANGE: (u64, u64) = (0x1000_0000, 0x1000_1000);
    const OVERLAY_RANGE2: (u64, u64) = (0x1800_0000, 0x1800_1000);
    const PLAIN_RANGE: (u64, u64) = (0x2000_0000, 0x2000_1000);
    const EXAMINED_RANGE: (u64, u64) = (0x3000_0000, 0x3000_1000);
    const PID: u32 = 7200;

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
                    fs_magic: Some(p11scope_manifest::identity::OVERLAYFS_SUPER_MAGIC),
                })
            } else {
                Ok(MappedFile {
                    identity: vm_file(PLAIN_INO),
                    fs_magic: Some(0x01021994),
                })
            }
        }
    }

    /// Partial kernel answer: refuses the first range of each request
    /// (the overlay range in these worlds) inside a `Kernel` decision,
    /// like a run that proved nothing but answered.
    struct KernelRefusedHook {
        binding: super::PassBinding,
    }

    impl KernelRefusedHook {
        fn new() -> Self {
            Self {
                binding: super::PassBinding {
                    session: Arc::new(()),
                    generation: 1,
                    arena_base: 0,
                    arena_len: 64,
                },
            }
        }
    }

    impl SegmentProof for KernelRefusedHook {
        fn prove<'r>(
            &'r mut self,
            batch: &AcceptedBatch<'_>,
            _budget: &mut CaptureWorkBudget,
            _resources: &crate::discovery::sweep_attribution::IoResources,
        ) -> super::ProofDecision<'r> {
            let mut answers = Vec::new();
            for request in batch.requests() {
                let mut map = MappedIdentities::new();
                if let Some(first) = request.ranges().first() {
                    map.insert(*first, RangeProof::OverlayRefused);
                }
                answers.push(Some(map));
            }
            super::ProofDecision::Kernel(super::ValidatedTargetSegment {
                binding: &self.binding,
                batch: batch.token().clone(),
                answers,
            })
        }
    }

    /// Refuses exactly the overlay ranges of each request (no sweep
    /// route), leaving every other range for userspace reads.
    struct OverlayOnlyHook;

    impl SegmentProof for OverlayOnlyHook {
        fn prove<'r>(
            &'r mut self,
            batch: &AcceptedBatch<'_>,
            _budget: &mut CaptureWorkBudget,
            _resources: &crate::discovery::sweep_attribution::IoResources,
        ) -> super::ProofDecision<'r> {
            let mut refused = Vec::new();
            for request in batch.requests() {
                let mut map = MappedIdentities::new();
                for range in request.ranges() {
                    if *range == OVERLAY_RANGE {
                        map.insert(*range, RangeProof::OverlayRefused);
                    }
                }
                refused.push(map);
            }
            super::ProofDecision::UserspaceExceptOverlay {
                reason: super::RunFailure::AnchorNotInstalled,
                refused,
            }
        }
    }

    struct ReasonHook {
        reason: super::RunFailure,
    }

    impl SegmentProof for ReasonHook {
        fn prove<'r>(
            &'r mut self,
            batch: &AcceptedBatch<'_>,
            _budget: &mut CaptureWorkBudget,
            _resources: &crate::discovery::sweep_attribution::IoResources,
        ) -> super::ProofDecision<'r> {
            let mut refused = Vec::new();
            for request in batch.requests() {
                let mut map = MappedIdentities::new();
                if let Some(first) = request.ranges().first() {
                    map.insert(*first, RangeProof::OverlayRefused);
                }
                refused.push(map);
            }
            super::ProofDecision::UserspaceExceptOverlay {
                reason: self.reason,
                refused,
            }
        }
    }

    type WitnessCalls = Arc<Mutex<Vec<(u32, ObjectKey, Vec<(u64, u64)>)>>>;
    type IoReads = Arc<Mutex<Vec<(u32, u64, u64)>>>;

    struct ScriptedSweepWitness {
        verdict: WitnessVerdict,
        calls: WitnessCalls,
        used: u32,
        limit: u32,
    }

    impl ScriptedSweepWitness {
        fn new(verdict: WitnessVerdict) -> (Self, WitnessCalls) {
            let calls = Arc::new(Mutex::new(Vec::new()));
            (
                Self {
                    verdict,
                    calls: calls.clone(),
                    used: 0,
                    limit: OVERLAY_SWEEP_WITNESS_QUERIES_PER_PASS,
                },
                calls,
            )
        }

        fn exhausted() -> (Self, WitnessCalls) {
            let calls = Arc::new(Mutex::new(Vec::new()));
            (
                Self {
                    verdict: WitnessVerdict::SameFile,
                    calls: calls.clone(),
                    used: OVERLAY_SWEEP_WITNESS_QUERIES_PER_PASS,
                    limit: OVERLAY_SWEEP_WITNESS_QUERIES_PER_PASS,
                },
                calls,
            )
        }
    }

    impl SweepWitness for ScriptedSweepWitness {
        fn prove(
            &mut self,
            pid: u32,
            _file: &std::fs::File,
            _held: &MappedFile,
            key: ObjectKey,
            ranges: &[(u64, u64)],
            _budget: &mut CaptureWorkBudget,
        ) -> WitnessVerdict {
            if self.used >= self.limit {
                return WitnessVerdict::Failed(WitnessFailure::BudgetExhausted);
            }
            self.used += 1;
            self.calls.lock().unwrap().push((pid, key, ranges.to_vec()));
            self.verdict
        }

        fn queries_per_pass(&self) -> u32 {
            self.limit
        }
    }

    struct MixedIo {
        reads: Arc<Mutex<Vec<(u32, u64, u64)>>>,
        plain_only: bool,
        two_overlay_ranges: bool,
        plain_below_pid: Option<u32>,
    }

    impl MixedIo {
        fn plain_for(&self, pid: u32) -> bool {
            self.plain_only || self.plain_below_pid.is_some_and(|below| pid < below)
        }
    }

    impl ConfirmIo for MixedIo {
        type Pin = std::fs::File;
        fn mapped_file(&mut self, pid: u32, start: u64, end: u64) -> Result<FileIdentity, String> {
            self.reads.lock().unwrap().push((pid, start, end));
            if (start, end) == EXAMINED_RANGE {
                // The examined mapping vanished between the phase-one
                // read and the confirm: the Idle preparation promotes.
                return Err(crate::discovery::sweep_attribution::RANGE_NOT_MAPPED.to_string());
            }
            if (start, end) == OVERLAY_RANGE
                || (self.two_overlay_ranges && (start, end) == OVERLAY_RANGE2)
            {
                Ok(vm_file(OVERLAY_INO))
            } else {
                Ok(vm_file(PLAIN_INO))
            }
        }
        fn open(&mut self, _pid: u32) -> Result<Self::Pin, String> {
            std::fs::File::open("/dev/null").map_err(|error| error.to_string())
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
            pid: u32,
            _budget: &mut CaptureWorkBudget,
        ) -> Result<Vec<MapEntry>, String> {
            if self.plain_for(pid) {
                return Ok(vec![entry(PLAIN_RANGE, PLAIN_INO, "/opt/plain.so")]);
            }
            if self.two_overlay_ranges {
                return Ok(vec![
                    entry(OVERLAY_RANGE, OVERLAY_INO, "/opt/overlay.so"),
                    entry(OVERLAY_RANGE2, OVERLAY_INO, "/opt/overlay.so"),
                    entry(PLAIN_RANGE, PLAIN_INO, "/opt/plain.so"),
                ]);
            }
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
        fn open_maps(&mut self, pid: u32) -> std::io::Result<Self::Maps> {
            let text = if self.plain_for(pid) {
                format!(
                    "{:x}-{:x} r-xp 00000000 08:01 {} /opt/plain.so\n",
                    PLAIN_RANGE.0, PLAIN_RANGE.1, PLAIN_INO,
                )
            } else if self.two_overlay_ranges {
                format!(
                    "{:x}-{:x} r-xp 00000000 08:01 {} /opt/overlay.so\n{:x}-{:x} r-xp 00000000 08:01 {} /opt/overlay.so\n{:x}-{:x} r-xp 00000000 08:01 {} /opt/plain.so\n",
                    OVERLAY_RANGE.0,
                    OVERLAY_RANGE.1,
                    OVERLAY_INO,
                    OVERLAY_RANGE2.0,
                    OVERLAY_RANGE2.1,
                    OVERLAY_INO,
                    PLAIN_RANGE.0,
                    PLAIN_RANGE.1,
                    PLAIN_INO,
                )
            } else {
                format!(
                    "{:x}-{:x} r-xp 00000000 08:01 {} /opt/overlay.so\n{:x}-{:x} r-xp 00000000 08:01 {} /opt/plain.so\n",
                    OVERLAY_RANGE.0,
                    OVERLAY_RANGE.1,
                    OVERLAY_INO,
                    PLAIN_RANGE.0,
                    PLAIN_RANGE.1,
                    PLAIN_INO,
                )
            };
            Ok(std::io::Cursor::new(text.into_bytes()))
        }
        fn maps_now(&self) -> Option<u64> {
            Some(1_000_000)
        }
    }

    fn world_with(examined: Vec<ExaminedObject>) -> (PinnedObjects, KnownKeyIndex) {
        let pins = crate::discovery::identity::test_fixture::pin_set(
            &[
                (key(OVERLAY_INO), "overlay-digest", 1),
                (key(PLAIN_INO), "plain-digest", 1),
            ],
            false,
        );
        let mut overlay_id = None;
        let mut plain_id = None;
        for summary in pins.pinned() {
            if summary.key == key(OVERLAY_INO) {
                overlay_id = Some(summary.id);
            } else if summary.key == key(PLAIN_INO) {
                plain_id = Some(summary.id);
            }
        }
        let (overlay_id, plain_id) = (overlay_id.unwrap(), plain_id.unwrap());
        let checks = MixedChecks {
            overlay: overlay_id,
            plain: plain_id,
        };
        let index = KnownKeyIndex::build(
            [
                (key(OVERLAY_INO), Some(overlay_id)),
                (key(PLAIN_INO), Some(plain_id)),
            ],
            &BTreeMap::from([(key(OVERLAY_INO), overlay_id), (key(PLAIN_INO), plain_id)]),
            examined,
            &checks,
        )
        .0;
        assert!(index.is_overlay_key(key(OVERLAY_INO)));
        assert!(!index.is_overlay_key(key(PLAIN_INO)));
        (pins, index)
    }

    fn world() -> (PinnedObjects, KnownKeyIndex, Vec<(u32, Vec<MapEntry>)>) {
        let (pins, index) = world_with(Vec::new());
        let sweep = vec![(
            PID,
            vec![
                entry(OVERLAY_RANGE, OVERLAY_INO, "/opt/overlay.so"),
                entry(PLAIN_RANGE, PLAIN_INO, "/opt/plain.so"),
            ],
        )];
        (pins, index, sweep)
    }

    /// A caller whose phase-one maps only an examined key (Idle
    /// preparation) while the live maps hold the overlay and plain
    /// keys: the examined read reports the mapping gone, so the Idle
    /// preparation promotes and the promotion's witness proves the
    /// refused overlay key from the live maps.
    fn promotion_world() -> (PinnedObjects, KnownKeyIndex, Vec<(u32, Vec<MapEntry>)>) {
        let (pins, index) = world_with(vec![ExaminedObject {
            key: key(EXAMINED_INO),
            identity: vm_file(EXAMINED_INO),
            key_is_identity: false,
        }]);
        let sweep = vec![(
            PID,
            vec![entry(EXAMINED_RANGE, EXAMINED_INO, "/opt/examined.so")],
        )];
        (pins, index, sweep)
    }

    fn run_without_witness(
        sweep: &[(u32, Vec<MapEntry>)],
        index: &KnownKeyIndex,
        reason: super::RunFailure,
        reads: &IoReads,
    ) -> crate::discovery::sweep_attribution::SweepAttribution {
        let make_io = || MixedIo {
            reads: reads.clone(),
            plain_only: false,
            two_overlay_ranges: false,
            plain_below_pid: None,
        };
        let policy = SegmentPolicy::from_headroom(16, 1, sweep.len());
        let owner = ReservationOwner::new(policy);
        let mut budget = CaptureWorkBudget::default();
        let mut hook = ReasonHook { reason };
        attribute_unselected_with_segment_proof(
            sweep,
            &BTreeSet::new(),
            &BTreeSet::new(),
            index,
            &mut budget,
            policy,
            &owner,
            1,
            &make_io,
            &mut hook,
        )
    }

    #[allow(clippy::too_many_arguments)]
    fn run_with_witness(
        sweep: &[(u32, Vec<MapEntry>)],
        index: &KnownKeyIndex,
        pins: &PinnedObjects,
        reason: super::RunFailure,
        reads: &IoReads,
        witness: &mut dyn SweepWitness,
        window_start: u64,
        window_denominator: usize,
    ) -> crate::discovery::sweep_attribution::SweepAttribution {
        run_with_witness_headroom(
            sweep,
            index,
            pins,
            reason,
            reads,
            witness,
            window_start,
            window_denominator,
            16,
        )
    }

    #[allow(clippy::too_many_arguments)]
    fn run_with_witness_headroom(
        sweep: &[(u32, Vec<MapEntry>)],
        index: &KnownKeyIndex,
        pins: &PinnedObjects,
        reason: super::RunFailure,
        reads: &IoReads,
        witness: &mut dyn SweepWitness,
        window_start: u64,
        window_denominator: usize,
        headroom: usize,
    ) -> crate::discovery::sweep_attribution::SweepAttribution {
        let make_io = || MixedIo {
            reads: reads.clone(),
            plain_only: false,
            two_overlay_ranges: false,
            plain_below_pid: None,
        };
        let policy = SegmentPolicy::from_headroom(headroom, 1, sweep.len());
        let owner = ReservationOwner::new(policy);
        let mut budget = CaptureWorkBudget::default();
        let mut hook = ReasonHook { reason };
        attribute_unselected_with_segment_proof_with_witness(
            sweep,
            &BTreeSet::new(),
            &BTreeSet::new(),
            index,
            &mut budget,
            policy,
            &owner,
            1,
            &make_io,
            &mut hook,
            pins,
            witness,
            window_start,
            window_denominator,
        )
        .0
    }

    #[test]
    fn watched_overlay_witness_samefile_joins_without_overlay_read() {
        let (pins, index, sweep) = world();
        // Before the witness route: the watched overlay refusal keeps the
        // named loss while the plain key joins (finding #1 behaviour).
        let reads = Arc::new(Mutex::new(Vec::new()));
        let before = run_without_witness(
            &sweep,
            &index,
            super::RunFailure::AnchorNotInstalled,
            &reads,
        );
        assert_eq!(before.members.len(), 1, "{:?}", before.member_losses);
        let keys: Vec<_> = before.members[0].objects.iter().map(|o| o.key).collect();
        assert_eq!(keys, [key(PLAIN_INO)], "{:?}", before.member_losses);
        // With the witness route: SameFile joins the overlay too, still
        // with no userspace read of the overlay range.
        let reads = Arc::new(Mutex::new(Vec::new()));
        let (mut witness, calls) = ScriptedSweepWitness::new(WitnessVerdict::SameFile);
        let after = run_with_witness(
            &sweep,
            &index,
            &pins,
            super::RunFailure::AnchorNotInstalled,
            &reads,
            &mut witness,
            0,
            1,
        );
        assert_eq!(after.members.len(), 1, "{:?}", after.member_losses);
        let mut keys: Vec<_> = after.members[0].objects.iter().map(|o| o.key).collect();
        keys.sort();
        let mut expected = vec![key(OVERLAY_INO), key(PLAIN_INO)];
        expected.sort();
        assert_eq!(keys, expected, "{:?}", after.member_losses);
        assert!(after.losses.is_empty(), "{:?}", after.member_losses);
        assert_eq!(
            reads.lock().unwrap().as_slice(),
            &[(PID, PLAIN_RANGE.0, PLAIN_RANGE.1)],
            "the witness joins without reading the overlay range"
        );
        assert_eq!(
            calls.lock().unwrap().as_slice(),
            &[(PID, key(OVERLAY_INO), vec![OVERLAY_RANGE])],
            "one witness query for the refused overlay key"
        );
    }

    fn run_capture_excluded_with_policy(
        sweep: &[(u32, Vec<MapEntry>)],
        index: &KnownKeyIndex,
        pins: &PinnedObjects,
        reads: &IoReads,
        witness: &mut dyn SweepWitness,
        policy: SegmentPolicy,
    ) -> crate::discovery::sweep_attribution::SweepAttribution {
        let make_io = || MixedIo {
            reads: reads.clone(),
            plain_only: false,
            two_overlay_ranges: false,
            plain_below_pid: None,
        };
        let owner = ReservationOwner::new(policy);
        let mut budget = CaptureWorkBudget::default();
        attribute_unselected_capture_excluded_with_witness(
            sweep,
            &BTreeSet::new(),
            &BTreeSet::new(),
            index,
            &mut budget,
            policy,
            &owner,
            1,
            &make_io,
            pins,
            witness,
            0,
            1,
        )
        .0
    }

    /// Custody census-failure fallback keeps the overlay witness
    /// (run17 site i): the policy comes from the real fallback arm on
    /// an injected census failure, and a SameFile witness verdict still
    /// joins the refused overlay key through the immediate path. A
    /// witness-less immediate path runs no query and keeps the loss —
    /// every assertion below goes RED on it.
    #[test]
    fn custody_fallback_still_queries_the_overlay_witness() {
        let (pins, index, sweep) = world();
        let owner = ReservationOwner::for_examined(SegmentPolicy::from_headroom(16, 0, 0), 1);
        let mut custody =
            crate::discovery::kernel_identity::ExaminedCustody::new(owner, BTreeMap::new());
        let policy = crate::inspect_system::identity_confirmation_policy_for_test(
            &mut custody,
            Err("injected census failure".to_string()),
        )
        .expect("fallback policy");
        assert_eq!(
            (policy.headroom, policy.workers, policy.retained),
            (3, 0, 0),
            "the custody fallback stays the bounded immediate shape"
        );
        let reads = Arc::new(Mutex::new(Vec::new()));
        let (mut witness, calls) = ScriptedSweepWitness::new(WitnessVerdict::SameFile);
        let out =
            run_capture_excluded_with_policy(&sweep, &index, &pins, &reads, &mut witness, policy);
        assert_eq!(out.members.len(), 1, "{:?}", out.member_losses);
        let mut keys: Vec<_> = out.members[0].objects.iter().map(|o| o.key).collect();
        keys.sort();
        let mut expected = vec![key(OVERLAY_INO), key(PLAIN_INO)];
        expected.sort();
        assert_eq!(keys, expected, "{:?}", out.member_losses);
        assert!(out.losses.is_empty(), "{:?}", out.member_losses);
        assert_eq!(
            calls.lock().unwrap().as_slice(),
            &[(PID, key(OVERLAY_INO), vec![OVERLAY_RANGE])],
            "the fallback queries the refused overlay key"
        );
    }

    /// Snapshot-failure fallback keeps the overlay witness (run17 site
    /// ii): the non-custody path's documented failure value behaves the
    /// same through the immediate path. The census failure itself is
    /// fd/timing-dependent and cannot be forced deterministically, so
    /// the twin pins the failure value's behavior, citing its source.
    #[test]
    fn snapshot_fallback_still_queries_the_overlay_witness() {
        let (pins, index, sweep) = world();
        // SegmentPolicy::snapshot()'s failure arm
        // (sweep_attribution.rs): from_headroom(IMMEDIATE_FDS, 0, N).
        let policy = SegmentPolicy::from_headroom(3, 0, sweep.len());
        let reads = Arc::new(Mutex::new(Vec::new()));
        let (mut witness, calls) = ScriptedSweepWitness::new(WitnessVerdict::SameFile);
        let out =
            run_capture_excluded_with_policy(&sweep, &index, &pins, &reads, &mut witness, policy);
        assert_eq!(out.members.len(), 1, "{:?}", out.member_losses);
        let mut keys: Vec<_> = out.members[0].objects.iter().map(|o| o.key).collect();
        keys.sort();
        let mut expected = vec![key(OVERLAY_INO), key(PLAIN_INO)];
        expected.sort();
        assert_eq!(keys, expected, "{:?}", out.member_losses);
        assert!(out.losses.is_empty(), "{:?}", out.member_losses);
        assert_eq!(
            calls.lock().unwrap().as_slice(),
            &[(PID, key(OVERLAY_INO), vec![OVERLAY_RANGE])],
            "the fallback queries the refused overlay key"
        );
    }

    #[test]
    fn watched_overlay_witness_otherfile_keeps_loss_without_read_or_join() {
        let (pins, index, sweep) = world();
        let reads = Arc::new(Mutex::new(Vec::new()));
        let (mut witness, calls) = ScriptedSweepWitness::new(WitnessVerdict::OtherFile);
        let out = run_with_witness(
            &sweep,
            &index,
            &pins,
            super::RunFailure::AnchorNotInstalled,
            &reads,
            &mut witness,
            0,
            1,
        );
        assert_eq!(out.members.len(), 1, "{:?}", out.member_losses);
        let keys: Vec<_> = out.members[0].objects.iter().map(|o| o.key).collect();
        assert_eq!(keys, [key(PLAIN_INO)], "{:?}", out.member_losses);
        let labels: Vec<&str> = out.losses.keys().map(|loss| loss.label()).collect();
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
        assert_eq!(calls.lock().unwrap().len(), 1);
    }

    #[test]
    fn watched_overlay_witness_budget_exhaustion_keeps_loss() {
        let (pins, index, sweep) = world();
        let reads = Arc::new(Mutex::new(Vec::new()));
        let (mut witness, calls) = ScriptedSweepWitness::exhausted();
        let out = run_with_witness(
            &sweep,
            &index,
            &pins,
            super::RunFailure::AnchorNotInstalled,
            &reads,
            &mut witness,
            0,
            1,
        );
        assert_eq!(out.members.len(), 1, "{:?}", out.member_losses);
        let labels: Vec<&str> = out.losses.keys().map(|loss| loss.label()).collect();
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
        assert!(
            calls.lock().unwrap().is_empty(),
            "an exhausted budget runs no query"
        );
    }

    #[test]
    fn attempt_cap_overlay_takes_no_witness_query() {
        let (pins, index, sweep) = world();
        let reads = Arc::new(Mutex::new(Vec::new()));
        let (mut witness, calls) = ScriptedSweepWitness::new(WitnessVerdict::SameFile);
        let out = run_with_witness(
            &sweep,
            &index,
            &pins,
            super::RunFailure::TargetLimit,
            &reads,
            &mut witness,
            0,
            1,
        );
        assert_eq!(out.members.len(), 1, "{:?}", out.member_losses);
        let labels: Vec<&str> = out.losses.keys().map(|loss| loss.label()).collect();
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
        assert!(
            calls.lock().unwrap().is_empty(),
            "attempt-cap keeps the loss with no witness query"
        );
    }

    #[allow(clippy::too_many_arguments)]
    fn run_with_hook(
        sweep: &[(u32, Vec<MapEntry>)],
        index: &KnownKeyIndex,
        pins: &PinnedObjects,
        reads: &IoReads,
        hook: &mut impl SegmentProof,
        witness: &mut dyn SweepWitness,
        plain_only: bool,
        two_overlay_ranges: bool,
        plain_below_pid: Option<u32>,
        window_start: u64,
        window_denominator: usize,
    ) -> crate::discovery::sweep_attribution::SweepAttribution {
        let make_io = || MixedIo {
            reads: reads.clone(),
            plain_only,
            two_overlay_ranges,
            plain_below_pid,
        };
        let policy = SegmentPolicy::from_headroom(16, 1, sweep.len());
        let owner = ReservationOwner::new(policy);
        let mut budget = CaptureWorkBudget::default();
        attribute_unselected_with_segment_proof_with_witness(
            sweep,
            &BTreeSet::new(),
            &BTreeSet::new(),
            index,
            &mut budget,
            policy,
            &owner,
            1,
            &make_io,
            hook,
            pins,
            witness,
            window_start,
            window_denominator,
        )
        .0
    }

    fn run_policy(
        sweep: &[(u32, Vec<MapEntry>)],
        index: &KnownKeyIndex,
        reads: &IoReads,
    ) -> crate::discovery::sweep_attribution::SweepAttribution {
        let make_io = || MixedIo {
            reads: reads.clone(),
            plain_only: false,
            two_overlay_ranges: false,
            plain_below_pid: None,
        };
        let policy = SegmentPolicy::from_headroom(16, 1, sweep.len());
        let owner = ReservationOwner::new(policy);
        let mut budget = CaptureWorkBudget::default();
        attribute_unselected_with_policy(
            sweep,
            &BTreeSet::new(),
            &BTreeSet::new(),
            index,
            &mut budget,
            policy,
            &owner,
            1,
            &make_io,
        )
    }

    fn run_failed_install(
        capture_excluded: bool,
        sweep: &[(u32, Vec<MapEntry>)],
        index: &KnownKeyIndex,
        pins: &PinnedObjects,
        reads: &IoReads,
        witness: &mut dyn SweepWitness,
    ) -> (
        crate::discovery::sweep_attribution::SweepAttribution,
        Option<usize>,
    ) {
        let make_io = || MixedIo {
            reads: reads.clone(),
            plain_only: false,
            two_overlay_ranges: false,
            plain_below_pid: None,
        };
        let policy = SegmentPolicy::from_headroom(16, 1, sweep.len());
        let owner = ReservationOwner::new(policy);
        let mut budget = CaptureWorkBudget::default();
        attribute_failed_install_sweep(
            capture_excluded,
            sweep,
            &BTreeSet::new(),
            &BTreeSet::new(),
            index,
            &mut budget,
            policy,
            &owner,
            1,
            &make_io,
            pins,
            witness,
            0,
            1,
        )
    }

    fn overlay_joined(out: &crate::discovery::sweep_attribution::SweepAttribution) -> Vec<u32> {
        let mut pids: Vec<u32> = out
            .members
            .iter()
            .filter(|member| {
                member
                    .objects
                    .iter()
                    .any(|object| object.key == key(OVERLAY_INO))
            })
            .map(|member| member.pid)
            .collect();
        pids.sort_unstable();
        pids
    }
