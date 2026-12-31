use crate::discovery::scan::{InventoryDiscoveryLimits, InventoryRetainedLimits, InventoryWindowLimits, ScanLimits, WindowId};
use scopekit_procfs::maps_read::{
    TORN_MAPS_REASON, read_maps_or_refuse, read_settled_maps, settled_or_refused,
};
use crate::discovery::sweep_attribution::{
    AttributeGate, AttributionLoss, Confirmation, FD_RESOURCE_REASON, MappedIdentities,
    ObjectChecks, PreparationKind, RANGE_NOT_MAPPED, RangeProof, attribute_unselected,
    finish_confirmation, preparation_kind, prepare_confirmation, unreached_confirmation,
};
use crate::fixture_guard::DieWithParent as _;
use scopekit_procfs::maps::{Device, ObjectKey};
use std::cell::Cell;
use std::collections::{BTreeMap, HashSet};
use std::sync::Mutex;
use std::sync::atomic::{AtomicU64, AtomicUsize, Ordering};

const PROVIDER: u64 = 7_001;
const LIBC: u64 = 7_002;
const OBJECT: PinnedObjectId = PinnedObjectId(1);
const T0: u64 = 1_000_000;

fn key(inode: u64) -> ObjectKey {
    ObjectKey {
        device: Device { major: 8, minor: 1 },
        inode,
    }
}

fn vm_file(inode: u64) -> StatFileId {
    StatFileId::from_word(37, inode, None)
}

fn line(start: u64, perms: &str, inode: u64, path: &str) -> String {
    format!(
        "{start:x}-{:x} {perms} 00000000 08:01 {inode} {path}\n",
        start + 0x1000
    )
}

fn object_lines(base: u64, inode: u64, path: &str) -> String {
    line(base, "r--p", inode, path) + &line(base + 0x1000, "r-xp", inode, path)
}

/// One pid's scripted world: its phase-1 snapshot, what its confirmation
/// re-read shows, and how its operating-system reads answer.
#[derive(Clone)]
struct Script {
    phase_one: Vec<MapEntry>,
    confirm_maps: Option<String>,
    /// Opens of its maps that still serve a torn listing.
    torn_opens: std::sync::Arc<AtomicUsize>,
}

fn kind(pid: u32) -> u32 {
    pid % 7
}

/// The maps text of `pid` (phase 1 and, unless scripted otherwise, the
/// confirmation): callers map the provider, idle pids map libc (examined)
/// and some an unexamined library.
fn maps_text(pid: u32) -> String {
    let mut text = String::new();
    if kind(pid) <= 3 {
        text += &object_lines(0x1000_0000, PROVIDER, "/usr/lib/softhsm/libsofthsm2.so");
    }
    text += &object_lines(0x2000_0000, LIBC, "/usr/lib/libc.so.6");
    if kind(pid) == 5 {
        let inode = 8_000 + u64::from(pid);
        text += &object_lines(0x3000_0000, inode, &format!("/usr/lib/libu{inode}.so"));
    }
    text
}

fn world(n: u32) -> BTreeMap<u32, Script> {
    (1..=n)
        .map(|i| {
            let pid = 200 + i * 3;
            let text = maps_text(pid);
            let confirm_maps = match pid % 11 {
                // The provider unloaded before the confirmation.
                4 => Some(object_lines(0x2000_0000, LIBC, "/usr/lib/libc.so.6")),
                // The maps file does not open.
                9 => None,
                _ => Some(text.clone()),
            };
            let phase_one = scopekit_procfs::maps::parse_maps(text.as_bytes()).unwrap();
            (
                pid,
                Script {
                    phase_one,
                    confirm_maps,
                    torn_opens: Default::default(),
                },
            )
        })
        .collect()
}

struct Checks;

impl ObjectChecks for Checks {
    fn nonunique_inodes(&self, _: PinnedObjectId) -> Result<Option<&'static str>, String> {
        Ok(None)
    }
    fn unchanged(&self, _: PinnedObjectId) -> Result<bool, String> {
        Ok(true)
    }
    fn mapped_identity(&self, _: PinnedObjectId) -> Result<MappedFile, String> {
        Ok(MappedFile {
            identity: vm_file(PROVIDER),
            fs_magic: Some(0x01021994),
        })
    }
}

fn index() -> KnownKeyIndex {
    let examined = [ExaminedObject {
        key: key(LIBC),
        identity: vm_file(LIBC),
        key_is_identity: false,
    }];
    KnownKeyIndex::build(
        [(key(PROVIDER), Some(OBJECT))],
        &BTreeMap::from([(key(PROVIDER), OBJECT)]),
        examined,
        &Checks,
    )
    .0
}

/// The scripted `/proc`: a fresh one per probe call, as in production.
struct FakeIo<'w> {
    world: &'w BTreeMap<u32, Script>,
    exe_reads: Cell<u32>,
    pid: Cell<u32>,
    threads: &'w Mutex<HashSet<std::thread::ThreadId>>,
}

impl ConfirmIo for FakeIo<'_> {
    type Pin = u32;

    fn mapped_file(&mut self, pid: u32, start: u64, _end: u64) -> Result<StatFileId, String> {
        self.threads
            .lock()
            .unwrap()
            .insert(std::thread::current().id());
        match (pid + (start >> 24) as u32) % 13 {
            0 => Err(RANGE_NOT_MAPPED.into()),
            1 => Err("Operation not permitted (os error 1)".into()),
            // A btrfs-style collision: the same key, another file.
            2 => Ok(vm_file(99)),
            _ => {
                let inode = match start >> 28 {
                    1 => PROVIDER,
                    2 => LIBC,
                    _ => 8_000 + u64::from(pid),
                };
                Ok(vm_file(inode))
            }
        }
    }

    fn open(&mut self, pid: u32) -> Result<u32, String> {
        self.pid.set(pid);
        if pid % 17 == 6 {
            Err("No such process (os error 3)".into())
        } else {
            Ok(pid)
        }
    }

    fn start_time(&self, pin: &u32) -> Option<u64> {
        (pin % 29 != 5).then_some(u64::from(*pin) * 7)
    }

    fn still_the_same(&self, pin: &u32) -> bool {
        pin % 31 != 7
    }

    fn exe(&self, pid: u32) -> Option<ExeIdentity> {
        let reads = self.exe_reads.get();
        self.exe_reads.set(reads + 1);
        if pid % 23 == 3 {
            return None;
        }
        Some(ExeIdentity {
            dev: 1,
            // An exec between the two reads.
            ino: if pid % 19 == 8 { u64::from(reads) } else { 100 },
            mtime_secs: 10,
            mtime_nanos: 0,
            path: Some("/usr/bin/caller".into()),
        })
    }

    fn maps(&mut self, pid: u32, budget: &mut CaptureWorkBudget) -> Result<Vec<MapEntry>, String> {
        let maps = read_settled_maps(|| {
            let file = self.open_maps(pid).map_err(|error| error.to_string())?;
            read_maps_or_refuse(file, budget, || self.maps_now()).map_err(|error| error.to_string())
        })?;
        settled_or_refused(maps)
    }

    fn gone(&self, pid: u32) -> bool {
        pid.is_multiple_of(2)
    }
}

impl ShardableIo for FakeIo<'_> {
    type Maps = std::io::Cursor<Vec<u8>>;

    fn open_maps(&mut self, pid: u32) -> std::io::Result<Self::Maps> {
        self.pid.set(pid);
        let script = &self.world[&pid];
        let torn = script
            .torn_opens
            .try_update(Ordering::Relaxed, Ordering::Relaxed, |left| left.checked_sub(1))
            .is_ok();
        match &script.confirm_maps {
            // The first range again, behind the last.
            Some(text) if torn => {
                let first = text.lines().next().unwrap_or_default();
                Ok(std::io::Cursor::new(format!("{text}{first}\n").into_bytes()))
            }
            Some(text) => Ok(std::io::Cursor::new(text.clone().into_bytes())),
            None => Err(std::io::Error::from_raw_os_error(libc::ENOENT)),
        }
    }

    /// One clock reading per pid: the same on any thread, in any order.
    fn maps_now(&self) -> Option<u64> {
        Some(T0 + 10 * u64::from(self.pid.get()))
    }
}

type State = (crate::discovery::scan::MapsSweepBudgetState, u64);

struct Outcome {
    attribution: SweepAttribution,
    state: State,
    threads: usize,
}

fn run(
    world: &BTreeMap<u32, Script>,
    shards: usize,
    make_budget: &dyn Fn() -> CaptureWorkBudget,
) -> Outcome {
    let threads = Mutex::new(HashSet::new());
    let make_io = || FakeIo {
        world,
        exe_reads: Cell::new(0),
        pid: Cell::new(0),
        threads: &threads,
    };
    let sweep: Vec<(u32, Vec<MapEntry>)> = world
        .iter()
        .map(|(pid, script)| (*pid, script.phase_one.clone()))
        .collect();
    // A few pids were deep-scanned, a few had no phase-1 snapshot.
    let selected: BTreeSet<u32> = sweep
        .iter()
        .map(|(pid, _)| *pid)
        .filter(|pid| pid % 41 == 0)
        .collect();
    let unavailable: BTreeSet<u32> = sweep
        .iter()
        .map(|(pid, _)| *pid)
        .filter(|pid| pid % 43 == 1)
        .collect();
    let index = index();
    let mut budget = make_budget();
    let policy = SegmentPolicy::from_headroom(64, 4, sweep.len());
    let owner = ReservationOwner::new(policy);
    let attribution = attribute_unselected_with_policy(
        &sweep,
        &unavailable,
        &selected,
        &index,
        &mut budget,
        policy,
        &owner,
        shards,
        &make_io,
    );
    assert_eq!(owner.snapshot().used, [0; 4]);
    let threads = threads.lock().unwrap().len();
    Outcome {
        attribution,
        state: budget.confirm_state_for_test(),
        threads,
    }
}

fn assert_equivalent(
    world: &BTreeMap<u32, Script>,
    make_budget: &dyn Fn() -> CaptureWorkBudget,
    what: &str,
) -> SweepAttribution {
    let serial = run(world, 1, make_budget);
    for shards in 2..=5 {
        let sharded = run(world, shards, make_budget);
        assert_eq!(
            sharded.attribution, serial.attribution,
            "{what}: attribution ({shards} shards)"
        );
        assert_eq!(
            sharded.state, serial.state,
            "{what}: budget ({shards} shards)"
        );
    }
    serial.attribution
}

fn legacy(total_bytes: u64, work: u64) -> impl Fn() -> CaptureWorkBudget {
    move || {
        let mut budget = CaptureWorkBudget::new(ScanLimits {
            per_object_bytes: 1 << 20,
            total_bytes,
        });
        budget.set_work_ceiling_for_test(work);
        budget
    }
}

/// The scripted world exercises every branch the comparison should see.
#[test]
fn the_scripted_world_reaches_every_outcome() {
    let world = world(120);
    let outcome = run(&world, 1, &legacy(u64::MAX, u64::MAX));
    let attribution = outcome.attribution;
    assert!(attribution.members.len() > 10, "{attribution:?}");
    assert!(attribution.losses.len() >= 4, "{:?}", attribution.losses);
    assert!(!attribution.exited.is_empty());
    assert!(!attribution.unexamined.is_empty());
    assert!(attribution.unavailable > 0);
    assert!(attribution.probed > attribution.members.len());
}

/// Row "confirmation/proof reads": the scripted confirmation publishes
/// its journaled reads through the installed sink in both the serial
/// and the sharded executor. Each journaled read bumps twice (the
/// journal shadow, then the commit replay against the parent budget);
/// reads in journals dropped before commit bump once. The scripted
/// world is host-independent, so the total is exact; dropping the
/// journal's sink wiring changes it, so this kills that wiring.
#[test]
fn confirmation_publishes_journaled_reads_through_the_sink() {
    use scopekit_cgroup::walk::CollectionProgress;
    let world = world(120);
    for shards in [1, 4] {
        let progress = CollectionProgress::new();
        let sunk = progress.clone();
        let outcome = run(&world, shards, &|| {
            let mut budget = legacy(u64::MAX, u64::MAX)();
            budget.set_progress(sunk.clone());
            budget
        });
        assert!(
            !outcome.attribution.members.is_empty(),
            "{shards} shards: the scripted world must confirm a member"
        );
        assert_eq!(
            progress.get(),
            165,
            "{shards} shards: every journaled read must publish through the sink"
        );
    }
}

/// A finished confirmation replayed after a collection stop keeps its
/// member: the sharded driver confirms first and replays after, so the
/// replay must classify finished work on its merits instead of
/// relabeling it a budget loss.
#[test]
fn finished_replay_after_a_collection_stop_keeps_the_confirmed_member() {
    let world = world(30);
    let index = index();
    let prove = index.map_files_keys();
    // A caller with no scripted failure (the Confirmed assert proves it).
    let pid = 203u32;
    let phase_one = world[&pid].phase_one.clone();
    let threads = Mutex::new(HashSet::new());
    let mut io = FakeIo {
        world: &world,
        exe_reads: Cell::new(0),
        pid: Cell::new(0),
        threads: &threads,
    };
    let mut budget = legacy(u64::MAX, u64::MAX)();
    let prepared = prepare_confirmation(&mut io, pid, &prove, &mut budget, None)
        .expect("the clean fixture prepares");
    let mut mapped = MappedIdentities::new();
    for range in &prepared.ranges {
        mapped.insert(
            *range,
            RangeProof::from(io.mapped_file(pid, range.0, range.1)),
        );
    }
    let confirmation = finish_confirmation(&io, pid, prepared, mapped, None, &mut budget);
    assert!(
        matches!(confirmation, Confirmation::Confirmed(_)),
        "the clean fixture finishes: {confirmation:?}"
    );
    // The pass stops after the work finished; the replay must keep it.
    budget.set_collection_work(CollectionWork::new(|_| false));
    let none = BTreeSet::new();
    let mut out = SweepAttribution::default();
    let mut probe = FinishedProbe {
        confirmation: Some(confirmation),
        mapped: MappedIdentities::new(),
    };
    attribute_one(
        &mut out,
        pid,
        &phase_one,
        &none,
        &none,
        &index,
        &prove,
        &mut probe,
        &mut budget,
        AttributeGate::Replay,
    );
    assert!(
        out.members
            .iter()
            .any(|m| m.pid == pid && !m.objects.is_empty()),
        "the finished confirmation stays a member: {out:?}"
    );
    assert!(
        !out.member_losses.contains_key(&pid),
        "no loss beside the kept member: {out:?}"
    );
}

/// A witness that must never be queried: the fixture has no overlay
/// keys, so any call is a test bug, not a product path.
struct NullWitness {
    calls: u32,
}

impl SweepWitness for NullWitness {
    fn prove(
        &mut self,
        _pid: u32,
        _file: &std::fs::File,
        _held: &MappedFile,
        _key: ObjectKey,
        _ranges: &[(u64, u64)],
        _budget: &mut CaptureWorkBudget,
    ) -> WitnessVerdict {
        self.calls += 1;
        WitnessVerdict::Failed(WitnessFailure::Unavailable)
    }
}

/// The exact production executor under a collection stop: the hook
/// admits the first segments' work and refuses past it. Every unreached
/// pid files exactly one named Budget loss, finished members stay
/// members, and nothing disappears. Single-shard: worker shadow
/// consults share the hook counter, so a multi-threaded stop boundary
/// is timing-dependent by design (production too); accounting stays
/// honest at every boundary, pinned here deterministically. Both
/// driver shapes run: retained segments and the retained==0 immediate
/// path (each with its own admission gate).
#[test]
fn sharded_executor_collection_stop_counts_the_tail_and_keeps_finished_work() {
    for policy in [
        SegmentPolicy::from_headroom(12, 2, 60),
        SegmentPolicy::from_headroom(4, 1, 60),
    ] {
        collection_stop_counts_the_tail(policy);
    }
}

fn collection_stop_counts_the_tail(policy: SegmentPolicy) {
    let world = world(60);
    let sweep: Vec<(u32, Vec<scopekit_procfs::maps::MapEntry>)> = world
        .iter()
        .map(|(pid, script)| (*pid, script.phase_one.clone()))
        .collect();
    let selected: BTreeSet<u32> = sweep
        .iter()
        .map(|(pid, _)| *pid)
        .filter(|pid| pid % 41 == 0)
        .collect();
    let unavailable: BTreeSet<u32> = sweep
        .iter()
        .map(|(pid, _)| *pid)
        .filter(|pid| pid % 43 == 1)
        .collect();
    let index = index();
    let order: BTreeMap<u32, usize> = sweep
        .iter()
        .enumerate()
        .map(|(at, (pid, _))| (*pid, at))
        .collect();
    // One worker: the caller thread admits, previews, commits,
    // proves and finishes in sweep order.
    assert!(
        policy.headroom >= 3,
        "the test needs the segment/immediate paths, not the FD-resource path"
    );
    let retained = policy.retained;
    let shards = 1;
    let threads = Mutex::new(HashSet::new());
    let make_io = || FakeIo {
        world: &world,
        exe_reads: Cell::new(0),
        pid: Cell::new(0),
        threads: &threads,
    };
    // Stop mid-sweep at admission granularity: units<=1 consults
    // (deadline checks, spends, finish polls) never refuse, so only
    // the ordered per-pid admission polls can latch, and the stop
    // can never straddle a preview/commit pair. The asserts below
    // are structural (prefix order, both sides non-empty), never
    // an exact boundary pid.
    let polls = AtomicU64::new(0);
    let mut budget = legacy(u64::MAX, u64::MAX)();
    budget.set_collection_work(CollectionWork::new(move |units| {
        units <= 1 || polls.fetch_add(1, Ordering::SeqCst) < 40
    }));
    let owner = ReservationOwner::new(policy);
    let pins = PinnedObjects::empty();
    let mut witness = NullWitness { calls: 0 };
    let (attribution, refused) = attribute_unselected_capture_excluded_with_witness(
        &sweep,
        &unavailable,
        &selected,
        &index,
        &mut budget,
        policy,
        &owner,
        shards,
        &make_io,
        &pins,
        &mut witness,
        0,
        0,
    );
    assert_eq!(owner.snapshot().used, [0; 4]);
    assert_eq!(witness.calls, 0, "no overlay keys, no queries");
    assert_eq!(refused, 0, "no overlay candidates");
    // The stop lands between pids, never straddling a journal: no
    // fail-closed divergence may hide among the losses.
    assert!(
        !attribution
            .member_losses
            .values()
            .any(|(_, reason)| { reason.as_str() == CANCELLED || reason.as_str() == DIVERGED }),
        "no cancelled/diverged pids: {attribution:?}"
    );
    // No pid disappears: every pid that owes confirmation work
    // (Confirm-kind, except the scripted unload race whose
    // provider vanishes before the re-read) lands in a terminal
    // bucket. Idle pids whose stat proves nothing pending and
    // settled pids may stay traceless — the implicit
    // examined-clean bucket, like the serial executor.
    for (pid, entries) in &sweep {
        let in_bucket = attribution.members.iter().any(|m| m.pid == *pid)
            || attribution.member_losses.contains_key(pid)
            || attribution.exited.contains(pid)
            || attribution.unexamined.contains_key(pid)
            || unavailable.contains(pid)
            || selected.contains(pid);
        let unloaded_race = pid % 11 == 4;
        let needs_record = matches!(
            preparation_kind(*pid, entries, &unavailable, &selected, &index),
            PreparationKind::Confirm
        ) && !unloaded_race;
        assert!(
            in_bucket || !needs_record,
            "confirmable pid {pid} disappeared: {attribution:?}"
        );
    }
    // Both sides of the stop are exercised.
    assert!(
        !attribution.members.is_empty(),
        "finished work kept (retained {retained}): {attribution:?}"
    );
    let budget_pids: Vec<u32> = attribution
        .member_losses
        .iter()
        .filter(|(_, (loss, _))| *loss == AttributionLoss::Budget)
        .map(|(pid, _)| *pid)
        .collect();
    assert!(
        !budget_pids.is_empty(),
        "the stop bites (retained {retained}): {attribution:?}"
    );
    // Exactly one Budget loss per unreached pid.
    assert_eq!(
        attribution
            .losses
            .get(&AttributionLoss::Budget)
            .copied()
            .unwrap_or(0),
        budget_pids.len(),
        "Budget counted once per pid: {attribution:?}"
    );
    // Failed replays classify through the Lost branch: every
    // stopped pid keeps its honest unexamined disclosure (a
    // serial-style early return would drop it).
    for pid in &budget_pids {
        assert!(
            attribution.unexamined.get(pid).copied().unwrap_or(0) > 0,
            "stopped pid {pid} keeps its unexamined keys: {attribution:?}"
        );
    }
    // Ordered admission: every finished member precedes every
    // stopped pid, and no stopped pid keeps a member.
    let max_member = attribution
        .members
        .iter()
        .map(|m| order[&m.pid])
        .max()
        .unwrap();
    let min_budget = budget_pids.iter().map(|pid| order[pid]).min().unwrap();
    assert!(
        max_member < min_budget,
        "members end at {max_member}, stopped pids start at {min_budget}: {attribution:?}"
    );
    for pid in &budget_pids {
        assert!(
            !attribution.members.iter().any(|m| m.pid == *pid),
            "stopped pid {pid} keeps no member: {attribution:?}"
        );
    }
    // At least one stopped pid went through the admission gate
    // itself (its reason), not just a later finish poll: the gate
    // provably fired.
    assert!(
        budget_pids.iter().any(|pid| {
            attribution
                .member_losses
                .get(pid)
                .is_some_and(|(_, reason)| {
                    reason == "the pass collection budget stopped before its mappings were examined"
                })
        }),
        "the admission gate filed a stopped pid: {attribution:?}"
    );
}

/// An Idle snapshot replayed with a Failed stopped-before-work
/// confirmation still files its Budget loss: the early-return branch
/// must drain the carried failure instead of dropping it as
/// examined-clean.
#[test]
fn idle_replay_after_a_collection_stop_files_its_budget_loss() {
    let world = world(10);
    let index = index();
    let prove = index.map_files_keys();
    // A libc-only pid: no usable matches, pending examined ranges.
    let pid = 209u32;
    let phase_one = world[&pid].phase_one.clone();
    let mut budget = legacy(u64::MAX, u64::MAX)();
    let none = BTreeSet::new();
    let mut out = SweepAttribution::default();
    let mut probe = FinishedProbe {
        confirmation: Some(unreached_confirmation()),
        mapped: MappedIdentities::new(),
    };
    attribute_one(
        &mut out,
        pid,
        &phase_one,
        &none,
        &none,
        &index,
        &prove,
        &mut probe,
        &mut budget,
        AttributeGate::Replay,
    );
    assert!(
        out.member_losses.get(&pid).is_some_and(|(loss, reason)| {
            *loss == AttributionLoss::Budget
                && reason == "the pass collection budget stopped before its mappings were examined"
        }),
        "the stopped Idle pid files its Budget loss: {out:?}"
    );
    assert!(
        out.unexamined.get(&pid).copied().unwrap_or(0) > 0,
        "the stopped Idle pid keeps its unexamined keys: {out:?}"
    );
    assert!(
        !out.members.iter().any(|m| m.pid == pid),
        "no member without proof: {out:?}"
    );
}

/// A cancelled segment replayed under a collection stop keeps its
/// CANCELLED cause: the replay classifies finished answers on merits
/// and never relabels them a budget loss.
#[test]
fn cancelled_replay_after_a_collection_stop_keeps_its_cause() {
    let world = world(10);
    let sweep: Vec<(u32, Vec<scopekit_procfs::maps::MapEntry>)> = world
        .iter()
        .map(|(pid, script)| (*pid, script.phase_one.clone()))
        .collect();
    let none = BTreeSet::new();
    let index = index();
    let prove = index.map_files_keys();
    let mut budget = legacy(u64::MAX, u64::MAX)();
    budget.set_collection_work(CollectionWork::new(|_| false));
    let mut out = SweepAttribution::default();
    cancel_segment(
        &mut out,
        0..sweep.len(),
        &sweep,
        &none,
        &none,
        &index,
        &prove,
        &mut budget,
    );
    assert!(
        !out.losses.contains_key(&AttributionLoss::Budget),
        "no budget relabel: {out:?}"
    );
    let mut cancelled = 0;
    for (pid, entries) in &sweep {
        if !matches!(
            preparation_kind(*pid, entries, &none, &none, &index),
            PreparationKind::Confirm
        ) {
            continue;
        }
        cancelled += 1;
        assert!(
            out.member_losses.get(pid).is_some_and(|(loss, reason)| {
                *loss == AttributionLoss::ConfirmUnreadable && reason == CANCELLED
            }),
            "caller {pid} keeps CANCELLED: {out:?}"
        );
    }
    assert!(cancelled > 0, "callers were cancelled: {out:?}");
}

/// FD-resource refusals replayed under a collection stop keep their
/// cause: the headroom-exhausted path files its named loss, never
/// Budget.
#[test]
fn headroom_refusals_after_a_collection_stop_keep_their_cause() {
    let world = world(10);
    let sweep: Vec<(u32, Vec<scopekit_procfs::maps::MapEntry>)> = world
        .iter()
        .map(|(pid, script)| (*pid, script.phase_one.clone()))
        .collect();
    let none = BTreeSet::new();
    let index = index();
    let threads = Mutex::new(HashSet::new());
    let make_io = || FakeIo {
        world: &world,
        exe_reads: Cell::new(0),
        pid: Cell::new(0),
        threads: &threads,
    };
    let mut budget = legacy(u64::MAX, u64::MAX)();
    budget.set_collection_work(CollectionWork::new(|_| false));
    let policy = SegmentPolicy::from_headroom(2, 1, sweep.len());
    assert!(policy.headroom < 3);
    let owner = ReservationOwner::new(policy);
    let attribution = attribute_unselected_with_policy(
        &sweep,
        &none,
        &none,
        &index,
        &mut budget,
        policy,
        &owner,
        1,
        &make_io,
    );
    assert!(
        !attribution.losses.contains_key(&AttributionLoss::Budget),
        "no budget relabel: {attribution:?}"
    );
    let mut refused = 0;
    for (pid, entries) in &sweep {
        if !matches!(
            preparation_kind(*pid, entries, &none, &none, &index),
            PreparationKind::Confirm
        ) {
            continue;
        }
        refused += 1;
        assert!(
            attribution
                .member_losses
                .get(pid)
                .is_some_and(|(loss, reason)| {
                    *loss == AttributionLoss::ConfirmUnreadable && reason == FD_RESOURCE_REASON
                }),
            "caller {pid} keeps its FD-resource loss: {attribution:?}"
        );
    }
    assert!(refused > 0, "callers were refused: {attribution:?}");
}

/// No ceiling: every shard count gives the serial attribution and budget,
/// and the proofs are read on more than one thread.
#[test]
fn sharded_confirmation_equals_serial_without_a_ceiling() {
    let world = world(120);
    assert_equivalent(&world, &legacy(u64::MAX, u64::MAX), "unbounded");
    let sharded = run(&world, 4, &legacy(u64::MAX, u64::MAX));
    assert!(sharded.threads > 1, "the proofs must be read on the shards");
}

/// The work ceiling (one unit per proof range, charged first) crossed at
/// every point of the stage, inside shards and on their boundaries.
#[test]
fn sharded_confirmation_equals_serial_at_every_work_ceiling() {
    let world = world(120);
    let unbounded = run(&world, 1, &legacy(u64::MAX, u64::MAX));
    let total = unbounded.state.1;
    assert!(total > 100, "{total}");
    let mut budget_losses = 0;
    for ceiling in (0..=total + 2).step_by(3) {
        let attribution = assert_equivalent(
            &world,
            &legacy(u64::MAX, ceiling),
            &format!("work ceiling {ceiling}"),
        );
        budget_losses += attribution
            .losses
            .get(&crate::discovery::sweep_attribution::AttributionLoss::Budget)
            .copied()
            .unwrap_or(0);
    }
    assert!(budget_losses > 0, "the ceiling must cost confirmations");
}

/// The capture I/O ceiling on the confirmation re-reads, crossed at every
/// point of the stage.
#[test]
fn sharded_confirmation_equals_serial_at_every_capture_io_ceiling() {
    let world = world(120);
    let unbounded = run(&world, 1, &legacy(u64::MAX, u64::MAX));
    let total = unbounded.state.0.attempted_io_bytes;
    assert!(total > 1_000, "{total}");
    for ceiling in (0..=total + 1)
        .step_by(211)
        .chain([total - 1, total, total + 1])
    {
        assert_equivalent(
            &world,
            &legacy(ceiling, u64::MAX),
            &format!("I/O ceiling {ceiling}"),
        );
    }
}

/// A deadline crossed at every pid of the stage.
#[test]
fn sharded_confirmation_equals_serial_at_every_deadline() {
    let world = world(90);
    let mut refused = 0;
    for pid in world.keys().copied().step_by(2) {
        for offset in [0, 5] {
            let deadline = T0 + 10 * u64::from(pid) + offset;
            let make = move || {
                let mut budget = legacy(u64::MAX, u64::MAX)();
                budget.set_deadline(Some(deadline));
                budget
            };
            let attribution = assert_equivalent(&world, &make, &format!("deadline {deadline}"));
            refused += attribution
                .losses
                .get(&crate::discovery::sweep_attribution::AttributionLoss::Budget)
                .copied()
                .unwrap_or(0);
        }
    }
    assert!(refused > 0, "the deadline must refuse confirmations");
}
