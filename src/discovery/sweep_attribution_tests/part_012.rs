
/// A stalled census (the 10 ms `within` budget) reports a timeout,
/// distinct from entry, cap and syscall failures: only the timeout is
/// retryable next pass, the rest fail closed (the v7.3.1-n34 trigger
/// was a scheduling stall, not FD pressure).
#[test]
fn d3b_census_timeout_reports_distinct_from_other_failures() {
    let entries = || [Ok::<_, ()>(()), Ok(()), Ok(())].into_iter();
    assert_eq!(
        census_allowance_typed(100, entries(), 4, || false).unwrap_err(),
        CensusError::Timeout,
        "a scheduling stall is a timeout"
    );
    assert!(
        matches!(
            census_allowance_typed(100, [Ok(()), Err(())].into_iter(), 4, || true).unwrap_err(),
            CensusError::Unavailable(_)
        ),
        "an entry failure fails closed"
    );
    assert!(
        matches!(
            census_allowance_typed(100, entries(), 3, || true).unwrap_err(),
            CensusError::Unavailable(_)
        ),
        "a cap overrun fails closed"
    );
    // The legacy rendering stays uniform: existing refusal text is
    // unchanged whichever way the census failed.
    assert_eq!(CensusError::Timeout.to_string(), FD_CENSUS_REASON);
}

#[test]
fn d3b_census_reconciliation_requires_quiescence_and_counts_holds_once() {
    let owner = ReservationOwner::for_examined(SegmentPolicy::from_headroom(10, 0, 0), 2);
    let hold = owner.examined().unwrap();
    let held_file = std::fs::File::open("/dev/null").unwrap();
    let immediate = owner.immediate();
    let pin = immediate.pin().unwrap();
    let fresh = SegmentPolicy::from_headroom(6, 1, 1);
    assert!(
        owner.reconcile(fresh).is_err(),
        "live confirmation pin rebased"
    );
    drop(pin);
    let worker = immediate.transient().unwrap();
    assert!(
        owner.reconcile(fresh).is_err(),
        "live transient worker rebased"
    );
    drop(worker);
    owner.reconcile(fresh).unwrap();
    assert!(
        owner.examined().is_err(),
        "new custody after the census boundary"
    );
    let batch = owner.batch();
    let pin = batch.pin().unwrap();
    let transient = batch.transient().unwrap();
    let immediate_pin = immediate.pin().unwrap();
    let immediate_io = immediate.transient().unwrap();
    assert_eq!(owner.snapshot().used, [1, 2, 1, 2]);
    assert_eq!(owner.snapshot().examined, 1);
    drop((pin, transient, immediate_pin, immediate_io));
    drop(held_file);
    drop(hold);
    assert_eq!(owner.snapshot().used, [0; 4]);
    assert_eq!(owner.snapshot().examined, 0);
}

/// A delivered reply does not release the worker's source Arc. The observer
/// owns no source, and the next immediate operation awaits real destruction.
#[test]
fn d3a_directory_final_drop_fences_immediate_reuse() {
    let policy = SegmentPolicy::from_headroom(3, 4, 2);
    let owner = ReservationOwner::new(policy);
    let resources = owner.immediate();
    let lease = resources.transient().unwrap();
    let held = Arc::new(HeldMapFiles {
        dir: Some(MapFilesDir::open(std::process::id()).unwrap()),
        lease: Some(lease),
        closed: DropFence::default(),
        observer: None,
    });
    let weak = Arc::downgrade(&held);
    let observer = held.closed.clone(); // no source Arc in the observer
    let delivered = std::sync::Barrier::new(2);
    let release = std::sync::Barrier::new(2);
    std::thread::scope(|scope| {
        let worker_source = held.clone();
        scope.spawn(|| {
            delivered.wait(); // analogous to proof result delivery
            release.wait();
            drop(worker_source);
        });
        drop(held);
        delivered.wait();
        assert!(
            weak.upgrade()
                .unwrap()
                .dir
                .as_ref()
                .unwrap()
                .directory_metadata()
                .is_ok()
        );
        assert_eq!(owner.snapshot().used, [0, 0, 0, 2]);
        assert!(resources.transient().is_err());
        assert!(!*observer.0.0.lock().unwrap());
        release.wait();
        observer.wait();
        assert!(weak.upgrade().is_none());
        assert_eq!(owner.snapshot().used, [0; 4]);
        let next = resources.transient().unwrap();
        drop(next);
    });
    assert_eq!(owner.snapshot().used, [0; 4]);
}

/// Characterization (pins today's sweep rule): a userspace `map_files`
/// identity equal to the held object's joins, and an unequal one refuses
/// with the mismatch loss. The K1 witness avoids the joining shape for
/// overlay keys by never producing `MapFiles` proofs.
#[test]
fn k1_sweep_userspace_identity_equality_joins() {
    let expected = StatFileId::from_word(42, 7, None);
    let entry = mapping(0x7f00_0000, b"r-xp", 7, "/opt/prov.so");
    let mapped =
        MappedIdentities::from([((entry.start, entry.end), RangeProof::MapFiles(expected))]);
    prove_match(expected, None, &[&entry], &mapped, false).expect("equal userspace identity joins");
    let other = StatFileId::from_word(42, 9, None);
    let mapped = MappedIdentities::from([((entry.start, entry.end), RangeProof::MapFiles(other))]);
    let (loss, _) = prove_match(expected, None, &[&entry], &mapped, false)
        .expect_err("unequal identity refuses");
    assert_eq!(loss, AttributionLoss::IdentityMismatch);
}

/// K2 RED (R1a): an overlay key whose kernel run is unavailable (here: the
/// pure-userspace sweep, which never runs the kernel) yields the named
/// loss, never a userspace-identity edge — even when the identities agree.
#[test]
fn k2_sweep_overlay_userspace_equality_refuses() {
    let checks = Checks {
        fs_magic: BTreeMap::from([(
            OBJECT,
            Some(scopekit_identity::file::allowlist::OVERLAYFS_SUPER_MAGIC),
        )]),
        ..Checks::default()
    };
    let index = provider_index(&checks);
    let sweep = [(1001u32, provider_caller())];
    let mut probe = Probe::over(&sweep);
    let out = run(&sweep, &BTreeSet::new(), &index, &mut probe);
    assert_eq!(out.probed, 1, "the confirm still runs; the prove refuses");
    assert!(
        out.members.is_empty(),
        "overlay userspace equality joined: {:?}",
        out.members
    );
    let labels: Vec<&str> = out.losses.keys().map(|loss| loss.label()).collect();
    assert_eq!(
        labels,
        ["overlay_kernel_unavailable"],
        "losses: {:?}",
        out.member_losses
    );
}

/// K2: the prove step refuses agreeing userspace identity and ladder
/// refusal markers for overlay keys with the named loss, keeps the
/// read-failure loss for genuinely unreadable proofs, and still joins on
/// the kernel proof.
#[test]
fn k2_prove_match_overlay_refuses_userspace_joins_kernel() {
    let expected = StatFileId::from_word(42, 7, None);
    let entry = mapping(0x7f00_0000, b"r-xp", 7, "/opt/prov.so");
    let range = (entry.start, entry.end);
    let mapped = MappedIdentities::from([(range, RangeProof::MapFiles(expected))]);
    let (loss, _) = prove_match(expected, None, &[&entry], &mapped, true)
        .expect_err("overlay userspace equality refuses");
    assert_eq!(loss, AttributionLoss::OverlayKernelUnavailable);
    let mapped = MappedIdentities::from([(range, RangeProof::OverlayRefused)]);
    let (loss, detail) = prove_match(expected, None, &[&entry], &mapped, true)
        .expect_err("overlay refusal marker refuses");
    assert_eq!(loss, AttributionLoss::OverlayKernelUnavailable);
    assert_eq!(
        detail,
        "a mapping needs the kernel proof (overlayfs or an unproven filesystem) \
         and no kernel proof covered it"
    );
    let slots = BTreeSet::from([Slot(0)]);
    let mapped = MappedIdentities::from([(range, RangeProof::Kernel(Slot(0)))]);
    prove_match(expected, Some(&slots), &[&entry], &mapped, true)
        .expect("overlay kernel proof joins");
    let mapped = MappedIdentities::from([(range, RangeProof::Unavailable("denied".into()))]);
    let (loss, _) = prove_match(expected, None, &[&entry], &mapped, true)
        .expect_err("overlay read failure refuses");
    assert_eq!(loss, AttributionLoss::MapFilesUnavailable);
}

/// R77: a dead witness refuses with the named loss and says it never
/// answered, while an unanswered question keeps the asked-again detail.
#[test]
fn k1_prove_match_dead_witness_says_it_never_answered() {
    let expected = StatFileId::from_word(42, 7, None);
    let entry = mapping(0x7f00_0000, b"r-xp", 7, "/opt/prov.so");
    let range = (entry.start, entry.end);
    let mapped = MappedIdentities::from([(range, RangeProof::WitnessDead)]);
    let (loss, detail) = prove_match(expected, None, &[&entry], &mapped, true)
        .expect_err("a dead witness refuses");
    assert_eq!(loss, AttributionLoss::OverlayKernelUnavailable);
    assert_eq!(
        detail,
        "a mapping needs the kernel proof (overlayfs or an unproven filesystem) \
         and the kernel witness never answered"
    );
}

/// K1-R2: the private witness session proves a watched overlay caller in
/// the kernel (no attach-set exclusions); its verdict joins like a
/// sweep kernel proof, never like userspace identity.
#[test]
fn k1_r2_prove_match_witnessed_joins_overlay() {
    let expected = StatFileId::from_word(42, 7, None);
    let entry = mapping(0x7f00_0000, b"r-xp", 7, "/opt/prov.so");
    let range = (entry.start, entry.end);
    let mapped = MappedIdentities::from([(range, RangeProof::Witnessed)]);
    prove_match(expected, None, &[&entry], &mapped, true).expect("witnessed overlay joins");
}

/// K2 RED (R1b): an unproven filesystem (`statfs` unreadable) refuses
/// like overlayfs — fail closed, matching the deep-scan witness rule.
#[test]
fn k2_sweep_unproven_fs_magic_refuses() {
    let checks = Checks {
        fs_magic: BTreeMap::from([(OBJECT, None)]),
        ..Checks::default()
    };
    let index = provider_index(&checks);
    let sweep = [(1001u32, provider_caller())];
    let mut probe = Probe::over(&sweep);
    let out = run(&sweep, &BTreeSet::new(), &index, &mut probe);
    assert_eq!(out.probed, 1, "the confirm still runs; the prove refuses");
    assert!(
        out.members.is_empty(),
        "unproven userspace equality joined: {:?}",
        out.members
    );
    let labels: Vec<&str> = out.losses.keys().map(|loss| loss.label()).collect();
    assert_eq!(
        labels,
        ["overlay_kernel_unavailable"],
        "losses: {:?}",
        out.member_losses
    );
}

/// K2 control: a non-overlay key keeps today's userspace fallback edge.
#[test]
fn k2_sweep_non_overlay_userspace_equality_still_joins() {
    let checks = Checks {
        fs_magic: BTreeMap::from([(OBJECT, Some(EXT4_MAGIC))]),
        ..Checks::default()
    };
    let index = provider_index(&checks);
    let sweep = [(1001u32, provider_caller())];
    let mut probe = Probe::over(&sweep);
    let out = run(&sweep, &BTreeSet::new(), &index, &mut probe);
    let pids: Vec<u32> = out.members.iter().map(|member| member.pid).collect();
    assert_eq!(pids, [1001]);
    assert!(out.losses.is_empty(), "{:?}", out.member_losses);
}

/// K2 RED (R1a): refusal is per key, not per process — one caller mapping
/// an overlay provider and a plain provider keeps the plain edge while the
/// overlay key yields the named loss.
#[test]
fn k2_sweep_mixed_overlay_and_plain_keys_split() {
    const PLAIN_OBJECT: PinnedObjectId = PinnedObjectId(9);
    const OVERLAY_INO: u64 = 7_101;
    const PLAIN_INO: u64 = 7_102;
    let mut entries = object(0x1000_0000, OVERLAY_INO, "/opt/overlay.so");
    entries.extend(object(0x2000_0000, PLAIN_INO, "/opt/plain.so"));
    let checks = Checks {
        identities: BTreeMap::from([
            (OBJECT, Ok(vm_file(OVERLAY_INO))),
            (PLAIN_OBJECT, Ok(vm_file(PLAIN_INO))),
        ]),
        fs_magic: BTreeMap::from([
            (
                OBJECT,
                Some(scopekit_identity::file::allowlist::OVERLAYFS_SUPER_MAGIC),
            ),
            (PLAIN_OBJECT, Some(EXT4_MAGIC)),
        ]),
        ..Checks::default()
    };
    let index = KnownKeyIndex::build(
        [
            (key(OVERLAY_INO), Some(OBJECT)),
            (key(PLAIN_INO), Some(PLAIN_OBJECT)),
        ],
        &BTreeMap::from([(key(OVERLAY_INO), OBJECT), (key(PLAIN_INO), PLAIN_OBJECT)]),
        [],
        &checks,
    )
    .0;
    let sweep = [(1001u32, entries)];
    let mut probe = Probe::over(&sweep);
    let out = run(&sweep, &BTreeSet::new(), &index, &mut probe);
    assert_eq!(out.members.len(), 1, "{:?}", out.member_losses);
    let keys: Vec<ObjectKey> = out.members[0].objects.iter().map(|o| o.key).collect();
    assert_eq!(keys, [key(PLAIN_INO)], "{:?}", out.member_losses);
    let labels: Vec<&str> = out.losses.keys().map(|loss| loss.label()).collect();
    assert_eq!(
        labels,
        ["overlay_kernel_unavailable"],
        "losses: {:?}",
        out.member_losses
    );
}

/// K2 (witness): every userspace proof entry point refuses with the
/// fixed marker, so a lost kernel run can never degrade to an edge.
#[test]
fn k1_witness_adapter_refuses_userspace_proof() {
    let mut adapter = WitnessNoFallback::new(Io::healthy());
    assert_eq!(
        adapter.mapped_file(10_001, 0, 0x1000),
        Err(WITNESS_NO_USERSPACE_PROOF.to_string())
    );
    let results = adapter.mapped_files(10_001, &[(0, 0x1000), (0x1000, 0x2000)]);
    assert_eq!(results.len(), 2);
    for result in &results {
        assert_eq!(
            result.as_ref().expect_err("batched proof refuses"),
            WITNESS_NO_USERSPACE_PROOF
        );
    }
    let reserved = adapter.mapped_files_reserved(10_001, &[(0, 0x1000)], None);
    assert_eq!(reserved, vec![Err(WITNESS_NO_USERSPACE_PROOF.to_string())]);
}

/// The adapter refuses even when the inner IO would serve the read, and
/// delegates every non-proof method untouched.
#[test]
fn k1_witness_adapter_delegates_everything_else() {
    let mut inner = Io::healthy();
    inner.mapped.insert(0, Ok(StatFileId::from_word(1, 2, None)));
    let mut adapter = WitnessNoFallback::new(inner);
    assert!(
        adapter.mapped_file(10_001, 0, 0x1000).is_err(),
        "a servable inner read still refuses"
    );
    assert_eq!(adapter.open(10_001), Ok(1));
    assert_eq!(adapter.start_time(&1), Some(4_242));
    assert!(adapter.still_the_same(&1));
    assert_eq!(adapter.exe(10_001), Some(exe()));
    assert_eq!(
        adapter.maps(10_001, &mut CaptureWorkBudget::default()),
        Ok(provider_caller())
    );
    assert!(!adapter.gone(10_001));
    assert!(
        adapter
            .mint_member(10_001, &1, &mut CaptureWorkBudget::default())
            .is_ok()
    );
    assert!(adapter.take_member().is_none());
    adapter.return_member(10_001, None);
}

/// The kernel run keeps its retained pidfd through the adapter;
/// without it the run itself would fall back.
#[test]
fn k1_witness_adapter_keeps_the_kernel_run_pidfd() {
    let mut inner = OsConfirmIo::with_pool(None);
    let pin = inner.open(std::process::id()).expect("own pid opens");
    let adapter = WitnessNoFallback::new(inner);
    assert!(
        adapter.borrowed_pidfd(&pin).is_some(),
        "the adapter delegates the retained pidfd"
    );
}

struct SayingWitness(crate::discovery::overlay_witness::WitnessVerdict);

impl crate::discovery::overlay_witness::SweepWitness for SayingWitness {
    fn prove(
        &mut self,
        _: u32,
        _: &std::fs::File,
        _: &MappedFile,
        _: ObjectKey,
        _: &[(u64, u64)],
        _: &mut CaptureWorkBudget,
    ) -> crate::discovery::overlay_witness::WitnessVerdict {
        self.0
    }
}

/// A new program that uses a provider on an overlay is known as soon as the
/// kernel says that it maps the watched file, and only then.
#[test]
fn a_new_program_on_an_overlay_is_attributed_when_the_kernel_says_so() {
    use crate::discovery::overlay_witness::{WitnessFailure, WitnessVerdict};
    let snapshot = provider_caller();
    let ranges = proof_ranges(&snapshot, &BTreeSet::from([key(PROVIDER)]));
    assert!(!ranges.is_empty());
    let file = Arc::new(std::fs::File::open("/dev/null").unwrap());
    let held = MappedFile {
        identity: vm_file(PROVIDER),
        fs_magic: Some(0x794c_7630),
    };
    for (verdict, proof) in [
        (WitnessVerdict::SameFile, RangeProof::Witnessed),
        (WitnessVerdict::OtherFile, RangeProof::AnotherFile),
        (
            WitnessVerdict::Failed(WitnessFailure::Unavailable),
            RangeProof::OverlayRefused,
        ),
    ] {
        let mut inner = Probe::over(&[(42, snapshot.clone())]);
        let mut witness = SayingWitness(verdict);
        let mut probe = WitnessedProbe {
            inner: &mut inner,
            witness: &mut witness,
            files_of: &|_| [Some((file.clone(), held)), None],
        };
        let read = probe.confirm(
            42,
            &BTreeSet::from([key(PROVIDER)]),
            &mut CaptureWorkBudget::default(),
        );
        let Confirmation::Confirmed(read) = read else {
            panic!("{read:?}");
        };
        for range in &ranges {
            assert_eq!(read.mapped.get(range), Some(&proof), "{verdict:?}");
        }
        assert_eq!(inner.calls, [42, 42], "asked again after the answer");
    }
}

/// After a change on an overlay a library and its copy have one number in the
/// maps. Each program is attributed to the one that it has.
#[test]
fn both_files_of_a_key_are_asked_about() {
    use crate::discovery::overlay_witness::{SweepWitness, WitnessFailure, WitnessVerdict};
    const BELOW: PinnedObjectId = PinnedObjectId(8);
    /// The program 42 has the copy, 43 the file below, and nobody knows of 44.
    struct Kernel;
    impl SweepWitness for Kernel {
        fn prove(
            &mut self,
            pid: u32,
            _: &std::fs::File,
            held: &MappedFile,
            _: ObjectKey,
            _: &[(u64, u64)],
            _: &mut CaptureWorkBudget,
        ) -> WitnessVerdict {
            match (pid, held.identity == vm_file(PROVIDER)) {
                (42, true) | (43, false) => WitnessVerdict::SameFile,
                (44, false) => WitnessVerdict::Failed(WitnessFailure::Unavailable),
                // 45 has neither of them.
                _ => WitnessVerdict::OtherFile,
            }
        }
    }
    struct Pair(Checks);
    impl ObjectChecks for Pair {
        fn nonunique_inodes(&self, _: PinnedObjectId) -> Result<Option<&'static str>, String> {
            Ok(None)
        }
        fn unchanged(&self, object: PinnedObjectId) -> Result<bool, String> {
            self.0.unchanged(object)
        }
        fn mapped_identity(&self, object: PinnedObjectId) -> Result<MappedFile, String> {
            self.0.mapped_identity(object)
        }
        fn file_below(&self, object: PinnedObjectId) -> Option<PinnedObjectId> {
            (object == OBJECT).then_some(BELOW)
        }
    }
    let index = |bound: &[PinnedObjectId]| {
        KnownKeyIndex::build(
            bound.iter().map(|object| (key(PROVIDER), Some(*object))),
            &BTreeMap::from([(key(PROVIDER), OBJECT)]),
            [],
            &Pair(Checks::default()),
        )
        .0
    };
    let sweep = [42, 43, 44, 45].map(|pid| (pid, provider_caller()));
    let file = Arc::new(std::fs::File::open("/dev/null").unwrap());
    let held = |inode| MappedFile {
        identity: vm_file(inode),
        fs_magic: Some(0x794c_7630),
    };
    let mut inner = Probe::over(&sweep);
    let mut probe = WitnessedProbe {
        inner: &mut inner,
        witness: &mut Kernel,
        files_of: &|_| [PROVIDER, 9_999].map(|inode| Some((file.clone(), held(inode)))),
    };
    let out = attribute_unselected(
        &sweep,
        &BTreeSet::new(),
        &BTreeSet::new(),
        &index(&[OBJECT, BELOW]),
        &mut probe,
        &mut CaptureWorkBudget::default(),
    );
    let found = (out.members.iter()).map(|member| (member.pid, member.objects[0].object));
    assert_eq!(found.collect::<Vec<_>>(), [(42, OBJECT), (43, BELOW)]);
    let losses = [AttributionLoss::OverlayKernelUnavailable, AttributionLoss::AnotherFile];
    let missing = [44, 45].into_iter().zip(losses);
    let named = (out.member_losses.iter()).map(|(pid, (loss, _))| (*pid, *loss));
    assert_eq!(named.collect::<Vec<_>>(), missing.collect::<Vec<_>>());
    assert!(losses.iter().all(|loss| !loss.fails_the_pass()));
    // A third file with this key belongs to no pair.
    let third = index(&[OBJECT, BELOW, PinnedObjectId(9)]);
    assert!(matches!(third.classify(key(PROVIDER)), KeyClass::Ineligible(_)));
}

/// A program maps two watched files. The kernel gives no proof for the one on
/// an overlay, and the other one is a mismatch: the program is named by the
/// mismatch, whichever of them comes first.
#[test]
fn a_missing_overlay_proof_hides_no_other_loss_of_the_program() {
    const SECOND: u64 = PROVIDER + 100;
    const SECOND_OBJECT: PinnedObjectId = PinnedObjectId(4);
    let mut snapshot = lib5(0x1000_0000, PROVIDER, PROVIDER_PATH);
    snapshot.extend(lib5(0x2000_0000, SECOND, "/opt/second.so"));
    let index = KnownKeyIndex::build(
        [
            (key(PROVIDER), Some(OBJECT)),
            (key(SECOND), Some(SECOND_OBJECT)),
        ],
        &BTreeMap::from([(key(PROVIDER), OBJECT), (key(SECOND), SECOND_OBJECT)]),
        [],
        &Checks {
            identities: BTreeMap::from([(SECOND_OBJECT, Ok(vm_file(SECOND)))]),
            ..Checks::default()
        },
    )
    .0;
    let texts = [PROVIDER_TEXT, (0x2000_1000, 0x2000_2000)];
    let unproven = || RangeProof::OverlayRefused;
    let mismatch = || RangeProof::MapFiles(vm_file(9_999));
    for proofs in [[unproven(), mismatch()], [mismatch(), unproven()]] {
        let sweep = vec![(10_001, snapshot.clone())];
        let mut probe = Probe::over(&sweep);
        let mapped = MappedIdentities::from_iter(texts.into_iter().zip(proofs.clone()));
        probe.mapped.insert(10_001, mapped);
        let out = run(&sweep, &BTreeSet::new(), &index, &mut probe);
        let both = [
            (AttributionLoss::IdentityMismatch, 1),
            (AttributionLoss::OverlayKernelUnavailable, 1),
        ];
        assert_eq!(out.losses, BTreeMap::from(both), "{proofs:?}");
        let (loss, detail) = &out.member_losses[&10_001];
        assert_eq!(*loss, AttributionLoss::IdentityMismatch, "{proofs:?}");
        assert!(detail.contains("st_ino 9999"), "{detail}");
        assert!(loss.fails_the_pass());
    }
}

/// The same for two mappings of one file.
#[test]
fn a_missing_overlay_proof_hides_no_mismatch_of_the_same_file() {
    let expected = vm_file(PROVIDER);
    let entries = [0x1000, 0x5000].map(|start| mapping(start, b"r-xp", PROVIDER, PROVIDER_PATH));
    let ranges = entries.each_ref().map(|entry| (entry.start, entry.end));
    let mismatch = RangeProof::MapFiles(vm_file(9_999));
    for unproven in [RangeProof::OverlayRefused, RangeProof::MapFiles(expected)] {
        for proofs in [
            [unproven.clone(), mismatch.clone()],
            [mismatch.clone(), unproven.clone()],
        ] {
            let mapped = MappedIdentities::from_iter(ranges.into_iter().zip(proofs));
            let group = entries.each_ref();
            let (loss, _) = prove_match(expected, None, &group, &mapped, true).unwrap_err();
            assert_eq!(loss, AttributionLoss::IdentityMismatch, "{mapped:?}");
        }
    }
}
