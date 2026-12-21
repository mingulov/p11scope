
#[test]
fn d3b_invalid_scan_and_census_failure_close_owned_files() {
    let dir = tempfile::tempdir().unwrap();
    let mut custody = custody(2, BTreeMap::new());
    let owner = custody.owner.clone();
    let (first, examined) = opened(dir.path(), "first.so");
    let first_fd = FdToken::of(&first);
    let one = custody.begin_scan();
    assert!(custody.offer_for_test(one, examined, first));
    let (second, examined) = opened(dir.path(), "second.so");
    let second_fd = FdToken::of(&second);
    let two = custody.begin_scan();
    assert!(custody.offer_for_test(two, examined, second));
    custody.discard_scan(one);
    assert!(!fd_open(first_fd));
    assert!(fd_open(second_fd));
    assert_eq!(owner.examined_for_test().0, 1);
    let transient = owner.immediate().transient().unwrap();
    assert!(
        custody
            .reconcile(SegmentPolicy::from_headroom(6, 1, 1))
            .is_err()
    );
    assert!(!fd_open(second_fd));
    assert_eq!(owner.examined_for_test().0, 0);
    drop(transient);
    assert_eq!(owner.state_for_test().0, [0; 4]);
}

#[test]
fn d3b_empty_files_never_gain_an_anchor() {
    let dir = tempfile::tempdir().unwrap();
    let (file, examined) = opened(dir.path(), "empty.so");
    file.set_len(0).unwrap();
    let mut custody = custody(1, BTreeMap::new());
    let scan = custody.begin_scan();
    assert!(custody.offer_for_test(scan, examined, file));
    let pins = PinnedObjects::empty();
    let pass = AnchorPass::prepare(&pins, [], custody);
    assert!(pass.candidates.is_empty());
    assert_eq!(pass.fallback[&examined.key], AnchorDeny::AnchorNotInstalled);
}

#[test]
fn d3b_run_closes_before_anchor_and_file_release_on_success_or_error() {
    for error in [false, true] {
        let dir = tempfile::tempdir().unwrap();
        let (file, examined) = opened(dir.path(), "retained.so");
        let file_fd = FdToken::of(&file);
        let mut custody = custody(1, BTreeMap::new());
        let scan = custody.begin_scan();
        assert!(custody.offer_for_test(scan, examined, file));
        let pins = PinnedObjects::empty();
        let mut pass = AnchorPass::prepare(&pins, [], custody);
        assert!(pass.arena.is_some());
        let arena_address = pass.arena.as_ref().unwrap().base();
        let arena_mapping = anchor_mapping(arena_address);
        let events = Rc::new(RefCell::new(Vec::new()));
        let arena_events = events.clone();
        pass.after_arena = Some(DropObserver(Some(Box::new(move || {
            assert!(
                !anchor_mapping_held(&arena_mapping),
                "arena stayed mapped when files began to release"
            );
            assert!(
                fd_open(file_fd),
                "examined File closed before its anchor arena"
            );
            arena_events.borrow_mut().push("arena");
        }))));
        let file_events = events.clone();
        pass.after_files = Some(DropObserver(Some(Box::new(move || {
            assert!(!fd_open(file_fd), "examined File leaked after owner drop");
            file_events.borrow_mut().push("file");
        }))));
        let run = tempfile::tempfile().unwrap();
        run.write_at(&anchor_stream(&[(0, ANCHOR_OK, 0)]), 0)
            .unwrap();
        let run_fd = FdToken::of(&run);
        let link = tempfile::tempfile().unwrap();
        let link_fd = FdToken::of(&link);
        let deadline = std::time::Instant::now()
            + if error {
                std::time::Duration::ZERO
            } else {
                std::time::Duration::from_secs(10)
            };
        let result = pass.read_fixture_run(run.into(), link.into(), deadline, 128);
        assert_eq!(result.is_err(), error);
        assert!(!fd_open(run_fd), "iterator remained live after consumption");
        assert!(!fd_open(link_fd), "link remained live after consumption");
        assert!(mapped(arena_address));
        assert!(fd_open(file_fd));
        events.borrow_mut().push("iterator");
        if let Ok(bytes) = result {
            pass.accept_anchor_run(&bytes, 1).unwrap();
        }
        drop(pass);
        assert!(!fd_open(file_fd));
        assert_eq!(&*events.borrow(), &["iterator", "arena", "file"]);
    }
}

#[test]
fn d3b_partial_anchor_install_and_failed_target_close_all_custody() {
    let dir = tempfile::tempdir().unwrap();
    let mut custody = custody(2, BTreeMap::new());
    let owner = custody.owner.clone();
    let mut fds = Vec::new();
    for name in ["one.so", "two.so"] {
        let (file, examined) = opened(dir.path(), name);
        fds.push(FdToken::of(&file));
        let scan = custody.begin_scan();
        assert!(custody.offer_for_test(scan, examined, file));
    }
    let pins = PinnedObjects::empty();
    let pass = AnchorPass::prepare(&pins, [], custody);
    let address = pass.arena.as_ref().unwrap().base();
    let arena_mapping = anchor_mapping(address);
    let mut session = fixture_session();
    if let SessionObject::Fixture { target, .. } = &mut session.object {
        *target = vec![1; 64];
    }
    let deadline = std::time::Instant::now() + std::time::Duration::from_secs(10);
    let mut installed = session.install_anchors(pass, 1, deadline).unwrap();
    assert_eq!(
        installed.pass.as_ref().unwrap().expected.len(),
        1,
        "partial installation invented the absent anchor"
    );
    assert_eq!(installed.pass.as_ref().unwrap().fallback.len(), 1);
    assert!(fds.iter().all(|fd| fd_open(*fd)));
    // The scripted session uses actual owned FDs and the production consume
    // primitive; this is an over-limit read, not a live BPF verdict.
    let result = installed.read_target(None, deadline, 32);
    assert!(result.is_err());
    assert!(mapped(address) && fds.iter().all(|fd| fd_open(*fd)));
    drop(installed);
    assert!(!anchor_mapping_held(&arena_mapping));
    assert!(fds.iter().all(|fd| !fd_open(*fd)));
    assert_eq!(owner.examined_for_test().0, 0);
    assert!(session.binding.is_none() && !session.scope.ready());
}

struct LoadedFixture {
    id: usize,
    generation: u64,
    scope: BTreeSet<u32>,
    slots: Vec<u32>,
    file: File,
    events: Rc<RefCell<Vec<(usize, &'static str)>>>,
}
impl Drop for LoadedFixture {
    fn drop(&mut self) {
        self.events.borrow_mut().push((self.id, "drop"));
    }
}

#[test]
fn d3b_probe_owner_drops_before_fresh_production_load() {
    let events = Rc::new(RefCell::new(Vec::new()));
    let loads = Cell::new(0);
    let probe_fd = Cell::new(None);
    let production = probe_then_fresh(
        || {
            let id = loads.get();
            if id > 0 {
                assert!(
                    !fd_open(probe_fd.get().unwrap()),
                    "probe FD overlaps production load"
                );
            }
            loads.set(id + 1);
            events.borrow_mut().push((id, "load"));
            Ok::<_, &'static str>(LoadedFixture {
                id,
                generation: 0,
                scope: BTreeSet::new(),
                slots: Vec::new(),
                file: tempfile::tempfile().unwrap(),
                events: events.clone(),
            })
        },
        |probe| {
            probe_fd.set(Some(FdToken::of(&probe.file)));
            probe.generation = 42;
            probe.scope.insert(123);
            probe.slots.push(7);
            events.borrow_mut().push((probe.id, "probe"));
            Ok(())
        },
    )
    .unwrap();
    assert_eq!(loads.get(), 2, "probe state reused as production state");
    assert_eq!(production.generation, 0);
    assert!(production.scope.is_empty() && production.slots.is_empty());
    assert_eq!(
        &*events.borrow(),
        &[(0, "load"), (0, "probe"), (0, "drop"), (1, "load")]
    );
}

#[test]
fn d3b_failed_probe_never_loads_production_state() {
    let loads = Cell::new(0);
    let fd = Cell::new(None);
    let result = probe_then_fresh(
        || {
            loads.set(loads.get() + 1);
            Ok::<_, &'static str>(tempfile::tempfile().unwrap())
        },
        |probe| {
            fd.set(Some(FdToken::of(probe)));
            Err("failed probe")
        },
    );
    assert!(result.is_err());
    assert_eq!(loads.get(), 1);
    assert!(!fd_open(fd.get().unwrap()));
}

#[test]
fn d3b_probe_report_requires_every_functional_outcome() {
    use crate::attach::identity_iter::{AnchorOutcome, FunctionalProbeReport, TargetVerdict};
    let report = FunctionalProbeReport {
        child_pid: 17,
        anchor_outcomes: vec![(0, AnchorOutcome::Ok), (1, AnchorOutcome::Ok)],
        hardlink_verdict: TargetVerdict::Slot(0),
        second_verdict: TargetVerdict::Slot(1),
        copy_verdict: TargetVerdict::Unmatched,
        child_record_count: 3,
        child_unmatched_count: 1,
        pids_seen: vec![17],
        demoted_pids: vec![],
        stale_unmatched: true,
    };
    assert!(probe_succeeded(&report));
    for failure in 0..7 {
        let mut report = report.clone();
        match failure {
            0 => report.anchor_outcomes[1].1 = AnchorOutcome::Full,
            1 => report.hardlink_verdict = TargetVerdict::Unmatched,
            2 => report.second_verdict = TargetVerdict::Slot(0),
            3 => report.copy_verdict = TargetVerdict::Slot(0),
            4 => report.pids_seen.push(18),
            5 => report.demoted_pids.push(17),
            _ => report.stale_unmatched = false,
        }
        assert!(
            !probe_succeeded(&report),
            "probe outcome {failure} was not required"
        );
    }
}

// These cells exercise the dormant production adapter, shared charged
// preparation and live finish. Target bytes script a kernel response; the
// fixture's actual held Files and owned run FDs do not prove a live BPF join.
const ADAPTER_PID: u32 = 4100;
const ADAPTER_RANGES: [(u64, u64); 2] = [(0x1000, 0x2000), (0x3000, 0x4000)];

fn target_stream(records: &[(u32, (u64, u64), u32)]) -> Vec<u8> {
    let mut bytes = Vec::new();
    for &(pid, (start, end), verdict) in records {
        let mut record = [0u8; 32];
        record[..2].copy_from_slice(&RECORD_MAGIC.to_le_bytes());
        record[2] = RECORD_VERSION;
        record[3] = crate::attach::identity_iter::KIND_VMA;
        record[4..8].copy_from_slice(&pid.to_le_bytes());
        record[8..16].copy_from_slice(&start.to_le_bytes());
        record[16..24].copy_from_slice(&end.to_le_bytes());
        record[24..28].copy_from_slice(&verdict.to_le_bytes());
        record[28..32].copy_from_slice(&1u32.to_le_bytes());
        bytes.extend_from_slice(&record);
    }
    bytes.extend_from_slice(&anchor_stream(&[]));
    bytes
}

fn complete_target() -> Vec<u8> {
    target_stream(&ADAPTER_RANGES.map(|range| (ADAPTER_PID, range, 0)))
}

#[derive(Default)]
struct AdapterCell {
    target: Vec<u8>,
    alias: bool,
    distinct_examined_same_key: bool,
    ranges: Option<Vec<(u64, u64)>>,
    page_offset: bool,
    exec_changed: bool,
    pid_changed: bool,
    capture_watched: bool,
    foreign_identity: bool,
}

#[derive(Default)]
struct AdapterTrace {
    opens: usize,
    closes: usize,
    reads: Vec<(u32, u64, u64)>,
    events: Vec<&'static str>,
    pin: Option<FdToken>,
    pin_closed: Option<ClosedFdEvidence>,
}

struct AdapterPin {
    file: Option<(File, tempfile::TempPath)>,
    trace: Rc<RefCell<AdapterTrace>>,
}
impl Drop for AdapterPin {
    fn drop(&mut self) {
        let (file, path) = self
            .file
            .take()
            .expect("fixture pin owns its original File");
        let token = FdToken::of(&file);
        assert!(fd_open(token));
        drop(file);
        let closed = ClosedFdEvidence::capture(token, path);
        let mut trace = self.trace.borrow_mut();
        trace.pin_closed = Some(closed);
        trace.closes += 1;
        trace.events.push("close-pin");
    }
}

struct AdapterIo {
    entries: Vec<p11scope_manifest::maps::MapEntry>,
    identity: FileIdentity,
    trace: Rc<RefCell<AdapterTrace>>,
    exe_reads: Cell<usize>,
    exec_changed: bool,
    pid_changed: bool,
}
impl ConfirmIo for AdapterIo {
    type Pin = AdapterPin;
    fn open(&mut self, pid: u32) -> Result<Self::Pin, String> {
        assert_eq!(pid, ADAPTER_PID);
        let (file, path) = tempfile::NamedTempFile::new().unwrap().into_parts();
        let mut trace = self.trace.borrow_mut();
        trace.opens += 1;
        trace.events.push("pin");
        trace.pin = Some(FdToken::of(&file));
        drop(trace);
        Ok(AdapterPin {
            file: Some((file, path)),
            trace: self.trace.clone(),
        })
    }
    fn mapped_file(&mut self, pid: u32, start: u64, end: u64) -> Result<FileIdentity, String> {
        let mut trace = self.trace.borrow_mut();
        assert!(
            fd_open(trace.pin.unwrap()),
            "fallback lost its original process pin"
        );
        trace.reads.push((pid, start, end));
        trace.events.push("map-files");
        Ok(self.identity)
    }
    fn start_time(&self, pin: &Self::Pin) -> Option<u64> {
        assert!(fd_open(FdToken::of(&pin.file.as_ref().unwrap().0)));
        self.trace.borrow_mut().events.push("start-time");
        Some(42)
    }
    fn still_the_same(&self, pin: &Self::Pin) -> bool {
        assert!(fd_open(FdToken::of(&pin.file.as_ref().unwrap().0)));
        self.trace.borrow_mut().events.push("generation");
        !self.pid_changed
    }
    fn exe(&self, _: u32) -> Option<crate::discovery::caller_registry::ExeIdentity> {
        let reads = self.exe_reads.get();
        self.exe_reads.set(reads + 1);
        self.trace.borrow_mut().events.push(if reads == 0 {
            "exe-before"
        } else {
            "exe-after"
        });
        Some(crate::discovery::caller_registry::ExeIdentity {
            dev: 1,
            ino: if reads > 0 && self.exec_changed { 3 } else { 2 },
            mtime_secs: 0,
            mtime_nanos: 0,
            path: Some("fixture-executable".into()),
        })
    }
    fn maps(
        &mut self,
        _: u32,
        _: &mut crate::discovery::scan::CaptureWorkBudget,
    ) -> Result<Vec<p11scope_manifest::maps::MapEntry>, String> {
        self.trace.borrow_mut().events.push("maps");
        Ok(self.entries.clone())
    }
    fn gone(&self, _: u32) -> bool {
        false
    }
}

struct AdapterChecks(FileIdentity, Option<u64>);
impl super::super::sweep_attribution::ObjectChecks for AdapterChecks {
    fn nonunique_inodes(&self, _: PinnedObjectId) -> Result<Option<&'static str>, String> {
        Ok(None)
    }
    fn unchanged(&self, _: PinnedObjectId) -> Result<bool, String> {
        Ok(true)
    }
    fn mapped_identity(
        &self,
        _: PinnedObjectId,
    ) -> Result<super::super::identity::MappedFile, String> {
        Ok(super::super::identity::MappedFile {
            identity: self.0,
            fs_magic: self.1,
        })
    }
}

struct AdapterObservation {
    out: super::super::sweep_attribution::SweepAttribution,
    trace: Rc<RefCell<AdapterTrace>>,
    target_reads: usize,
    charges: u64,
    fallback_reason: Option<KernelFallbackReason>,
}

fn adapter_cell(cell: AdapterCell) -> AdapterObservation {
    let dir = tempfile::tempdir().unwrap();
    let (file, examined) = opened(dir.path(), "provider.so");
    drop(file);
    let pins = super::super::identity::test_fixture::real_scan_pin(
        &dir.path().join("provider.so"),
        None,
        1,
        "scripted-adapter-fixture",
    );
    let id = pins.pinned().next().unwrap().id;
    let owner = ReservationOwner::for_examined(SegmentPolicy::from_headroom(16, 0, 0), 1);
    let mut custody = ExaminedCustody::new(owner.clone(), BTreeMap::new());
    if cell.alias {
        let file = File::open(dir.path().join("provider.so")).unwrap();
        let scan = custody.begin_scan();
        assert!(custody.offer_for_test(scan, examined, file));
    }
    if cell.distinct_examined_same_key {
        let (file, mut distinct) = opened(dir.path(), "distinct.so");
        assert_ne!(distinct.identity, examined.identity);
        // Script only the mapped-key collision. These remain two independently
        // opened actual Files; this is not a claim of a live kernel collision.
        distinct.key = examined.key;
        let scan = custody.begin_scan();
        assert!(custody.offer_for_test(scan, distinct, file));
    }
    let exclusions = if cell.capture_watched {
        let target = pins.retain_inventory_target(id).unwrap();
        let (file, unrelated) = opened(dir.path(), "unrelated-anchor.so");
        let scan = custody.begin_scan();
        assert!(custody.offer_for_test(scan, unrelated, file));
        KernelAnchorExclusions::from_targets([&target])
    } else {
        KernelAnchorExclusions::default()
    };
    let pass = AnchorPass::prepare_excluding(&pins, [(examined.key, id)], custody, &exclusions);
    let mut session = fixture_session();
    if let SessionObject::Fixture { anchor, target, .. } = &mut session.object {
        *target = cell.target;
        if cell.alias {
            *anchor = anchor_stream(&[(0, ANCHOR_OK, 0), (1, ANCHOR_DUP, 0)]);
        } else if cell.distinct_examined_same_key {
            *anchor = anchor_stream(&[(0, ANCHOR_OK, 0), (1, ANCHOR_OK, 0)]);
        }
    }
    let deadline = std::time::Instant::now() + std::time::Duration::from_secs(10);
    let mut installed = session.install_anchors(pass, 1, deadline).unwrap();
    if !cell.capture_watched {
        assert!(installed.pass.as_ref().unwrap().expected[&examined.key].contains(&Slot(0)));
    }
    let entries: Vec<_> = cell
        .ranges
        .unwrap_or_else(|| ADAPTER_RANGES.to_vec())
        .into_iter()
        .map(|(start, end)| p11scope_manifest::maps::MapEntry {
            start,
            end,
            permissions: *b"r-xp",
            file_offset: if cell.page_offset { 4096 } else { 0 },
            device: examined.key.device,
            inode: examined.key.inode,
            raw_path: Some(b"/fixture/provider.so".to_vec()),
        })
        .collect();
    let foreign_file = cell
        .foreign_identity
        .then(|| opened(dir.path(), "foreign-mapped.so"));
    let trace = Rc::new(RefCell::new(AdapterTrace::default()));
    let io = AdapterIo {
        entries: entries.clone(),
        identity: foreign_file
            .as_ref()
            .map_or(examined.identity, |(_, foreign)| foreign.identity),
        trace: trace.clone(),
        exe_reads: Cell::new(0),
        exec_changed: cell.exec_changed,
        pid_changed: cell.pid_changed,
    };
    let (mut index, refused) = KnownKeyIndex::build(
        [(examined.key, Some(id))],
        &BTreeMap::from([(examined.key, id)]),
        [],
        &AdapterChecks(examined.identity, Some(0x01021994)),
    );
    assert!(refused.is_empty());
    let mut budget = crate::discovery::scan::CaptureWorkBudget::default();
    let mut probe = KernelMemberProbe::new(&mut installed, io, deadline);
    probe.install_expectations(&mut index).unwrap();
    let out = super::super::sweep_attribution::attribute_unselected(
        &[(ADAPTER_PID, entries)],
        &BTreeSet::new(),
        &BTreeSet::new(),
        &index,
        &mut probe,
        &mut budget,
    );
    drop(probe);
    let target_reads = match &installed.session.object {
        SessionObject::Fixture { reads, .. } => reads.get() - 1,
        _ => unreachable!(),
    };
    let charges = budget.work_units_count();
    assert_eq!(owner.state_for_test().0, [0; 4]);
    let trace_state = trace.borrow();
    assert_eq!((trace_state.opens, trace_state.closes), (1, 1));
    assert!(trace_state.pin_closed.as_ref().unwrap().was_closed());
    assert_eq!(&trace_state.events[..3], &["pin", "exe-before", "maps"]);
    drop(trace_state);
    drop(installed);
    let fallback_reason = session.fallback_totals().first_reason;
    AdapterObservation {
        out,
        trace,
        target_reads,
        charges,
        fallback_reason,
    }
}

#[test]
fn capture_watched_anchor_fallback_keeps_same_pin_and_userspace_truth() {
    for exec_changed in [false, true] {
        let observation = adapter_cell(AdapterCell {
            capture_watched: true,
            exec_changed,
            target: complete_target(),
            ..Default::default()
        });
        assert_eq!(
            observation.target_reads, 0,
            "watched request reached a kernel target run"
        );
        assert_eq!(observation.charges, 2);
        assert_eq!(
            observation.trace.borrow().reads,
            ADAPTER_RANGES.map(|(start, end)| (ADAPTER_PID, start, end))
        );
        assert_eq!(observation.out.members.len(), usize::from(!exec_changed));
        assert_eq!(
            observation.fallback_reason,
            Some(KernelFallbackReason::AnchorNotInstalled)
        );
    }
}

#[test]
fn capture_watched_fallback_rejects_foreign_map_files_identity() {
    let observation = adapter_cell(AdapterCell {
        capture_watched: true,
        foreign_identity: true,
        target: complete_target(),
        ..Default::default()
    });
    assert_eq!(observation.target_reads, 0);
    assert_eq!(observation.charges, 2);
    assert_eq!(
        observation.trace.borrow().reads,
        ADAPTER_RANGES.map(|(start, end)| (ADAPTER_PID, start, end))
    );
    assert!(
        observation.out.members.is_empty(),
        "coarse exclusion became an identity proof"
    );
    assert_eq!(
        observation.fallback_reason,
        Some(KernelFallbackReason::AnchorNotInstalled)
    );
}

fn assert_adapter_attempt(observation: &AdapterObservation, fallback: bool) {
    assert_eq!(
        observation.charges, 2,
        "fallback charged the logical ranges again"
    );
    assert_eq!(
        observation.target_reads, 1,
        "actual adapter did not consume its target run"
    );
    let reads = observation.trace.borrow().reads.clone();
    let expected = if fallback {
        ADAPTER_RANGES
            .map(|(start, end)| (ADAPTER_PID, start, end))
            .to_vec()
    } else {
        Vec::new()
    };
    assert_eq!(
        reads, expected,
        "kernel evidence retried or reopened userspace proof"
    );
}

#[derive(Default)]
struct EligibilityVisits {
    count: usize,
    expire_after: Option<usize>,
}

thread_local! {
    static ELIGIBILITY_VISITS: RefCell<Option<EligibilityVisits>> = const { RefCell::new(None) };
}

// Counts actual MapEntry visits in production eligibility preparation. The
// injected expiry uses the existing budget deadline, not a separate fake stop.
pub(super) fn note_eligibility_visit(budget: &mut crate::discovery::scan::CaptureWorkBudget) {
    ELIGIBILITY_VISITS.with(|visits| {
        let mut visits = visits.borrow_mut();
        if let Some(visits) = visits.as_mut() {
            visits.count += 1;
            if visits.expire_after == Some(visits.count) {
                budget.set_deadline(Some(0));
            }
        }
    });
}

fn measured_eligibility(
    cell: AdapterCell,
    expire_after: Option<usize>,
) -> (AdapterObservation, usize) {
    struct Reset;
    impl Drop for Reset {
        fn drop(&mut self) {
            ELIGIBILITY_VISITS.with(|visits| *visits.borrow_mut() = None);
        }
    }
    ELIGIBILITY_VISITS.with(|visits| {
        assert!(visits.borrow().is_none());
        *visits.borrow_mut() = Some(EligibilityVisits {
            count: 0,
            expire_after,
        });
    });
    let reset = Reset;
    let observation = adapter_cell(cell);
    let count = ELIGIBILITY_VISITS.with(|visits| visits.borrow().as_ref().unwrap().count);
    drop(reset);
    (observation, count)
}

#[test]
fn d3c_matched_key_rejects_distinct_examined_file_under_same_key() {
    let admitted = adapter_cell(AdapterCell {
        target: complete_target(),
        distinct_examined_same_key: true,
        ..Default::default()
    });
    assert_eq!(
        admitted.out.members.len(),
        1,
        "admitted A lost its own anchor"
    );
    assert_adapter_attempt(&admitted, false);
    let distinct = adapter_cell(AdapterCell {
        target: target_stream(&ADAPTER_RANGES.map(|range| (ADAPTER_PID, range, 1))),
        distinct_examined_same_key: true,
        ..Default::default()
    });
    assert!(
        distinct.out.members.is_empty(),
        "examined B's slot was accepted as admitted provider A"
    );
    assert_eq!(
        distinct.out.losses,
        BTreeMap::from([(
            super::super::sweep_attribution::AttributionLoss::IdentityMismatch,
            1
        )])
    );
    assert_adapter_attempt(&distinct, false);
}

#[test]
fn d3c_validated_alias_keeps_admitted_object_positive() {
    let observation = adapter_cell(AdapterCell {
        target: complete_target(),
        alias: true,
        ..Default::default()
    });
    assert_eq!(observation.out.members.len(), 1);
    assert!(observation.out.losses.is_empty());
    assert_adapter_attempt(&observation, false);
}

fn large_adapter_cell() -> AdapterCell {
    let ranges: Vec<_> = (0..2048)
        .map(|n| (0x1000 + n * 0x2000, 0x2000 + n * 0x2000))
        .collect();
    AdapterCell {
        target: target_stream(
            &ranges
                .iter()
                .map(|&range| (ADAPTER_PID, range, 0))
                .collect::<Vec<_>>(),
        ),
        ranges: Some(ranges),
        ..Default::default()
    }
}

#[test]
fn d3c_large_ranges_use_bounded_eligibility_work() {
    let (observation, visits) = measured_eligibility(large_adapter_cell(), None);
    assert_eq!(
        observation.out.members.len(),
        1,
        "large exact-range proof failed"
    );
    assert!(observation.out.losses.is_empty());
    assert_eq!(observation.target_reads, 1);
    assert_eq!(observation.charges, 2048);
    assert!(observation.trace.borrow().reads.is_empty());
    assert!(
        visits <= 4096,
        "eligibility visited {visits} entries for 2048 exact ranges"
    );
}

#[test]
fn d3c_eligibility_honors_injected_deadline_before_unbounded_work() {
    let (observation, visits) = measured_eligibility(large_adapter_cell(), Some(16));
    assert!(observation.out.members.is_empty());
    assert_eq!(observation.target_reads, 0);
    assert!(observation.trace.borrow().reads.is_empty());
    assert_eq!(observation.charges, 2048);
    assert_eq!(
        observation.out.losses,
        BTreeMap::from([(super::super::sweep_attribution::AttributionLoss::Budget, 1)])
    );
    assert!(
        visits <= 64,
        "deadline expired at visit 16 but eligibility continued through {visits} entries"
    );
}

#[test]
fn d3c_complete_slots_and_validated_alias_match_all_ranges() {
    for alias in [false, true] {
        let observation = adapter_cell(AdapterCell {
            target: complete_target(),
            alias,
            ..Default::default()
        });
        assert_eq!(
            observation
                .out
                .members
                .iter()
                .map(|member| member.pid)
                .collect::<Vec<_>>(),
            [ADAPTER_PID]
        );
        assert!(observation.out.losses.is_empty());
        assert_adapter_attempt(&observation, false);
    }
}

#[test]
fn d3c_valid_none_is_negative_without_userspace_retry() {
    let observation = adapter_cell(AdapterCell {
        target: target_stream(&[
            (ADAPTER_PID, ADAPTER_RANGES[0], 0),
            (
                ADAPTER_PID,
                ADAPTER_RANGES[1],
                crate::attach::identity_iter::VERDICT_NONE,
            ),
        ]),
        ..Default::default()
    });
    assert!(
        observation.out.members.is_empty(),
        "NONE became a userspace-positive edge"
    );
    assert_eq!(
        observation.out.losses,
        BTreeMap::from([(
            super::super::sweep_attribution::AttributionLoss::IdentityMismatch,
            1
        )])
    );
    assert_adapter_attempt(&observation, false);
}

#[test]
fn d3c_page_offset_keeps_file_identity_but_join_requires_exact_range() {
    let exact = adapter_cell(AdapterCell {
        target: complete_target(),
        page_offset: true,
        ..Default::default()
    });
    assert_eq!(exact.out.members.len(), 1);
    assert_adapter_attempt(&exact, false);
    let shifted = adapter_cell(AdapterCell {
        target: target_stream(&[
            (ADAPTER_PID, (0x2000, 0x3000), 0),
            (ADAPTER_PID, ADAPTER_RANGES[1], 0),
        ]),
        page_offset: true,
        ..Default::default()
    });
    assert!(
        shifted.out.members.is_empty(),
        "an adjacent range answered the requested range"
    );
    assert_eq!(
        shifted.out.losses,
        BTreeMap::from([(
            super::super::sweep_attribution::AttributionLoss::MappingChanged,
            1
        )])
    );
    assert_adapter_attempt(&shifted, false);
}

#[test]
fn d3c_present_pid_missing_range_is_mapping_changed() {
    let observation = adapter_cell(AdapterCell {
        target: target_stream(&[(ADAPTER_PID, ADAPTER_RANGES[0], 0)]),
        ..Default::default()
    });
    assert!(
        observation.out.members.is_empty(),
        "one proved range admitted an incomplete group"
    );
    assert_eq!(
        observation.out.losses,
        BTreeMap::from([(
            super::super::sweep_attribution::AttributionLoss::MappingChanged,
            1
        )])
    );
    assert_adapter_attempt(&observation, false);
}

#[test]
fn d3c_unvisited_pid_uses_same_prepared_pin_without_recharge() {
    let observation = adapter_cell(AdapterCell {
        target: target_stream(&[]),
        ..Default::default()
    });
    assert_eq!(
        observation.out.members.len(),
        1,
        "unvisited PID silently disappeared"
    );
    assert_adapter_attempt(&observation, true);
}

#[test]
fn d3c_conflicting_duplicate_falls_back_with_same_prepared_pin() {
    let observation = adapter_cell(AdapterCell {
        target: target_stream(&[
            (ADAPTER_PID, ADAPTER_RANGES[0], 0),
            (
                ADAPTER_PID,
                ADAPTER_RANGES[0],
                crate::attach::identity_iter::VERDICT_NONE,
            ),
            (ADAPTER_PID, ADAPTER_RANGES[1], 0),
        ]),
        ..Default::default()
    });
    assert_eq!(observation.out.members.len(), 1);
    assert_adapter_attempt(&observation, true);
}
