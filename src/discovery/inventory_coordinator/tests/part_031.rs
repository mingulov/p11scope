
#[test]
fn exit_clock_comparability_matches_this_process_offsets() {
    let (active, children, offsets) = oracle_clock_inputs_under(std::path::Path::new("/proc/self"));
    assert_eq!(
        super::exit_clocks_comparable(),
        oracle_clock_verdict(active.as_ref(), children.as_ref(), offsets.as_deref()),
        "the detector reads this process's active time namespace"
    );
}

/// hg#3 wiring: an empty root reads all-absent through the shared
/// readers — exactly the `CONFIG_TIME_NS=n` shape — and the oracle
/// compares it, agreeing with production. The live test takes this
/// same path on that kernel; it is never skipped.
#[test]
fn clock_oracle_compares_an_empty_root_like_no_time_namespaces() {
    use crate::attach::TimeNsRead::Absent;
    let root = tempfile::tempdir().expect("empty proc root");
    let (active, children, offsets) = oracle_clock_inputs_under(root.path());
    assert!(
        matches!((&active, &children, &offsets), (Absent, Absent, Absent)),
        "an empty root reads all-absent: {active:?} {children:?} {offsets:?}"
    );
    assert!(
        oracle_clock_verdict(active.as_ref(), children.as_ref(), offsets.as_deref()),
        "the oracle compares the all-absent shape"
    );
    assert!(
        super::exit_clocks_comparable_with(Absent, Absent, Absent),
        "production compares the all-absent shape"
    );
}

/// hg#3: the live oracle and production agree on every
/// read-classification shape, including the all-absent
/// `CONFIG_TIME_NS=n` configuration. Offsets strings are
/// well-formed (as real kernels expose): adversarial-parse shapes
/// are excluded by design, since the oracle keeps its own lenient
/// scan as an independent cross-check of production's strict parse.
#[test]
fn clock_oracle_agrees_with_production_on_every_read_shape() {
    use crate::attach::TimeNsRead::{Absent, Present, Unreadable};
    let same: std::path::PathBuf = "time:[4026531834]".into();
    let other: std::path::PathBuf = "time:[4026532900]".into();
    let zero = "monotonic           0         0\nboottime            0         0\n";
    let offset = "monotonic           5         0\nboottime            0         0\n";
    let no_monotonic = "boottime            0         0\n";
    type Row<'a> = (
        &'a str,
        crate::attach::TimeNsRead<&'a std::path::PathBuf>,
        crate::attach::TimeNsRead<&'a std::path::PathBuf>,
        crate::attach::TimeNsRead<&'a str>,
        bool,
    );
    let rows: Vec<Row<'_>> = vec![
        ("all absent compare", Absent, Absent, Absent, true),
        (
            "unreadable active never compares",
            Unreadable,
            Present(&same),
            Present(zero),
            false,
        ),
        (
            "unreadable children never compare",
            Present(&same),
            Unreadable,
            Present(zero),
            false,
        ),
        (
            "unreadable offsets never compare",
            Present(&same),
            Present(&same),
            Unreadable,
            false,
        ),
        (
            "partially absent active never compares",
            Absent,
            Present(&same),
            Present(zero),
            false,
        ),
        (
            "partially absent children never compare",
            Present(&same),
            Absent,
            Present(zero),
            false,
        ),
        (
            "partially absent offsets never compare",
            Present(&same),
            Present(&same),
            Absent,
            false,
        ),
        (
            "identical namespaces with zero offsets compare",
            Present(&same),
            Present(&same),
            Present(zero),
            true,
        ),
        (
            "differing namespaces never compare",
            Present(&same),
            Present(&other),
            Present(zero),
            false,
        ),
        (
            "a nonzero offset never compares",
            Present(&same),
            Present(&same),
            Present(offset),
            false,
        ),
        (
            "a missing monotonic line never compares",
            Present(&same),
            Present(&same),
            Present(no_monotonic),
            false,
        ),
    ];
    for (name, active, children, offsets, expected) in rows {
        assert_eq!(
            oracle_clock_verdict(active, children, offsets),
            expected,
            "oracle verdict: {name}"
        );
        assert_eq!(
            super::exit_clocks_comparable_with(active, children, offsets),
            expected,
            "production verdict: {name}"
        );
    }
}

/// H6 stale attribution, active time namespace (F7b): the offsets
/// file exposes `time_ns_for_children`, so differing active and
/// children namespaces read incomparable even with a zero offset —
/// otherwise an offset active namespace plus a zero-offset
/// children namespace would wrongly enable comparison and suppress
/// genuine exits. Anything unreadable stays incomparable (closed).
/// Fully absent files compare: no time namespaces, one origin.
#[test]
fn differing_time_namespaces_read_incomparable_despite_zero_offsets() {
    use crate::attach::TimeNsRead::{Absent, Present, Unreadable};

    let active: std::path::PathBuf = "time:[4026531834]".into();
    let children_same: std::path::PathBuf = "time:[4026531834]".into();
    let children_other: std::path::PathBuf = "time:[4026532900]".into();
    let zero = "monotonic           0         0\nboottime            0         0\n";
    let offset = "monotonic           5         0\nboottime            0         0\n";
    assert!(
        super::exit_clocks_comparable_with(
            Present(&active),
            Present(&children_same),
            Present(zero)
        ),
        "identical namespaces with a zero offset compare"
    );
    assert!(
        super::exit_clocks_comparable_with(Absent, Absent, Absent),
        "absent files compare: a kernel without time namespaces shares one origin"
    );
    assert!(
        !super::exit_clocks_comparable_with(
            Present(&active),
            Present(&children_other),
            Present(zero)
        ),
        "differing namespaces never compare, even with a zero offset"
    );
    assert!(
        !super::exit_clocks_comparable_with(
            Present(&active),
            Present(&children_same),
            Present(offset)
        ),
        "a nonzero offset never compares"
    );
    assert!(
        !super::exit_clocks_comparable_with(Absent, Present(&children_same), Present(zero)),
        "a partially absent set reads incomparable"
    );
    assert!(
        !super::exit_clocks_comparable_with(Present(&active), Absent, Present(zero)),
        "a partially absent set reads incomparable"
    );
    assert!(
        !super::exit_clocks_comparable_with(Present(&active), Present(&children_same), Absent),
        "partially absent offsets read incomparable"
    );
    assert!(
        !super::exit_clocks_comparable_with(Unreadable, Present(&children_same), Present(zero)),
        "an unreadable active namespace reads incomparable"
    );
    assert!(
        !super::exit_clocks_comparable_with(Present(&active), Unreadable, Present(zero)),
        "an unreadable children namespace reads incomparable"
    );
    assert!(
        !super::exit_clocks_comparable_with(Present(&active), Present(&children_same), Unreadable),
        "unreadable offsets read incomparable"
    );
    assert!(
        !super::exit_clocks_comparable_with(
            Present(&active),
            Present(&children_same),
            Present("monotonic           xx         0\n")
        ),
        "unparseable offsets read incomparable"
    );
}

/// H6 stale attribution, unvalidated clocks: with an unknown clock
/// offset the stale-exit guard stays off — even a predating exit
/// records rather than risk suppressing a genuine one — and one
/// gap says the clocks are unvalidated.
#[test]
fn unvalidated_exit_clocks_record_without_filtering() {
    fn exit_record(pid: u32, hook_ts_ns: u64) -> p11scope_ebpf_common::DiscoveryRecord {
        // SAFETY: DiscoveryRecord contains only integer fields.
        let mut record: p11scope_ebpf_common::DiscoveryRecord = unsafe { std::mem::zeroed() };
        record.hook_ts_ns = hook_ts_ns;
        record.pid_tgid = (u64::from(pid) << 32) | u64::from(pid);
        record.kind = p11scope_ebpf_common::DISCOVERY_KIND_LEADER_EXIT;
        record
    }

    let (mut native, _leader) = NativeScene::new();
    assert!(
        native.scene.coordinator.leader_exit.exit_clocks_comparable,
        "scripted scenes define comparable clocks"
    );
    native.scene.coordinator.leader_exit.exit_clocks_comparable = false;
    // Predates pid 7's admission at 50: filtered with validated
    // clocks, recorded without.
    for _ in 0..2 {
        let receipt = native.stage(NativeBatch::Lifecycle(DiscoveryBatch::scripted(
            native.domain,
            vec![exit_record(7, 40)],
            native.stamps.tick(),
        )));
        assert!(receipt.events.is_empty());
        native.scene.coordinator.commit_batch(false).unwrap();
    }
    let subjects = native.gap_subjects();
    assert_eq!(
        subjects
            .iter()
            .filter(|subject| subject.as_str() == "leader task link loss")
            .count(),
        1,
        "the unfiltered exit records once: {subjects:?}"
    );
    assert_eq!(
        subjects
            .iter()
            .filter(|subject| subject.as_str() == "leader-exit clocks unvalidated")
            .count(),
        1,
        "one gap notes the unvalidated clocks: {subjects:?}"
    );
}

/// A scripted source that counts identity reads and can diverge from
/// the collection's truth: post-sample commits must use the verified
/// generation, never fresh reads.
struct CountingSource {
    inner: crate::discovery::caller_registry::tests::ScriptedSource,
    identity_reads: std::rc::Rc<Cell<u64>>,
    divergent: std::rc::Rc<Cell<bool>>,
}

impl crate::discovery::caller_registry::ProcessSource for CountingSource {
    type Pin = (u32, u64);

    fn open(&mut self, pid: u32) -> Result<Self::Pin, String> {
        self.inner.open(pid)
    }

    fn still_the_same(&self, pin: &Self::Pin) -> bool {
        self.inner.still_the_same(pin)
    }

    fn start_time(&self, pid: u32) -> Option<u64> {
        self.identity_reads
            .set(self.identity_reads.get().saturating_add(1));
        if self.divergent.get() {
            return Some(123_456_789);
        }
        self.inner.start_time(pid)
    }

    fn exe_identity(&self, pid: u32) -> Option<ExeIdentity> {
        self.identity_reads
            .set(self.identity_reads.get().saturating_add(1));
        if self.divergent.get() {
            return Some(ExeIdentity {
                dev: 4242,
                ino: 4242,
                mtime_secs: 0,
                mtime_nanos: 0,
                path: Some("/diverged".into()),
            });
        }
        self.inner.exe_identity(pid)
    }

    fn gone(&self, pid: u32) -> bool {
        self.inner.gone(pid)
    }
    fn proven_exited(&self, pid: u32) -> bool {
        self.inner.proven_exited(pid)
    }
    fn leader_proven_live(&self, pid: u32, pin: &Self::Pin) -> bool {
        self.inner.leader_proven_live(pid, pin)
    }
}

/// H6 commit order: a held handoff commits under its verified
/// pre-sample generation with zero post-sample identity reads. A
/// source that diverges after the end sample still commits the
/// verified generation — fresh reads never override it.
#[test]
fn handoff_commit_uses_the_verified_generation_without_post_sample_reads() {
    let child = crate::inspect_system::demotion_retirement_producer_tests::OwnedStoppedChild::new();
    let pid = child.id();
    let fixture = tempfile::tempdir().unwrap();
    std::fs::write(fixture.path().join("cgroup.procs"), format!("{pid}\n")).unwrap();
    let mut coordinator = InventoryCoordinator::new(
        crate::scope::cgroup(fixture.path()).unwrap(),
        HookRegistry::builtin(),
        Vec::new(),
        vec![],
        crate::discovery::caller_registry::OsProcessSource,
        RegistryLimits::default_limits(),
    )
    .unwrap();
    coordinator.begin_capture_coverage(CaptureScopeCoverage::Cgroup);
    let mut collection = coordinator
        .cgroup_collector(
            CgroupWalkState::default(),
            CgroupWalkLimits::default(),
            CollectionControl::new(None),
            None,
            crate::scope::inventory_cgroup::CollectionProgress::new(),
        )
        .unwrap()();
    // The pre-sample preparation: the walk shows the live member and
    // its generation is verified before the end sample runs.
    let preparation = collection.preparation(pid).expect("member prepared");
    assert!(preparation.check(), "the walk shows the live member");
    let verified = preparation.generation().clone();
    let mut requested = BTreeSet::new();
    requested.insert(pid);
    collection.sample_end(&requested);
    let permit = collection.permit(pid).expect("the end sample permits");
    assert_eq!(
        permit.generation(),
        &verified,
        "the member is stable across the sample"
    );

    // Commit under a source that diverges after the end sample: the
    // handoff still commits its verified generation, reading nothing.
    let identity_reads = std::rc::Rc::new(Cell::new(0));
    let divergent = std::rc::Rc::new(Cell::new(false));
    let inner = crate::discovery::caller_registry::tests::ScriptedSource::default();
    inner.spawn_matching_process(pid);
    let source = CountingSource {
        inner,
        identity_reads: std::rc::Rc::clone(&identity_reads),
        divergent: std::rc::Rc::clone(&divergent),
    };
    let registry = CallerRegistry::new(RegistryLimits::default_limits());
    let mut adapter = CallerAdapter::new(source, registry.semantic_storage_reserver());
    let old = adapter.admit(pid, ImageAuthority::ScanPinned, 1).unwrap();
    let (_, pin) = adapter.retire_for_exec_handoff(old, 2).unwrap();
    identity_reads.set(0);
    divergent.set(true);
    let (id, admitted) = adapter
        .commit_handoff_caller(pid, pin, permit, verified.clone(), 3_000, &mut || {
            Some(3_100)
        })
        .map_err(|failure| failure.reason)
        .expect("the verified generation commits");
    assert!(admitted, "the handoff mints its successor");
    assert_eq!(
        identity_reads.get(),
        0,
        "commit performs no post-sample identity reads"
    );
    let record = adapter.record(id).expect("successor retained");
    assert_eq!(record.start_time, verified.start_time);
    assert_eq!(record.exe, verified.exe);
    assert_eq!(record.first_seen_ns, 3_000);
    assert_eq!(record.admitted_ns, 3_100);
    assert_eq!(adapter.live_id(pid), Some(id));
}
