
/// Inventory policy: window I/O and work allowances and the window
/// deadline, each crossed inside a shard.
#[test]
fn sharded_confirmation_equals_serial_under_an_inventory_window() {
    let world = world(90);
    let unbounded = run(&world, 1, &legacy(u64::MAX, u64::MAX));
    let (io, work) = (unbounded.state.0.attempted_io_bytes, unbounded.state.1);
    let pids: Vec<u32> = world.keys().copied().collect();
    for (window_io, window_work, deadline) in [
        (io * 2, work * 2, u64::MAX),
        (io / 2, work * 2, u64::MAX),
        (io * 2, work / 2, u64::MAX),
        (io * 2, work * 2, T0 + 10 * u64::from(pids[50]) + 1),
        (io / 3, work / 3, T0 + 10 * u64::from(pids[70])),
    ] {
        let make = move || {
            let limits = InventoryDiscoveryLimits::new(
                window_io.min(1 << 16),
                InventoryWindowLimits::new(window_io, window_work, 64, 1 << 16, 64).unwrap(),
                InventoryRetainedLimits::new(16, 16, 16, 4, 4, 64 * 1024).unwrap(),
            )
            .unwrap();
            let mut budget = CaptureWorkBudget::for_inventory(limits);
            let token = budget.begin_window(WindowId::new(1), deadline).unwrap();
            budget.checkpoint(token).unwrap();
            budget
        };
        assert_equivalent(
            &world,
            &make,
            &format!("inventory io {window_io} work {window_work} deadline {deadline}"),
        );
    }
}

/// Root, through the production `/proc` reads: real `sleep` children whose
/// libc text is a matched key. Every child is pinned, re-read and proven
/// on the shards and replayed; the result is the serial production probe's,
/// member for member (start times, exe identities, paths).
#[test]
#[ignore = "root (map_files): proves real children's ranges"]
fn privileged_sharded_confirmation_equals_the_serial_production_probe() {
    use crate::discovery::sweep_attribution::{OsConfirmIo, OsMemberProbe};
    struct Kill(Vec<std::process::Child>);
    impl Drop for Kill {
        fn drop(&mut self) {
            for child in &mut self.0 {
                let _ = child.kill();
                let _ = child.wait();
            }
        }
    }
    let children = Kill(
        (0..24)
            .map(|_| {
                std::process::Command::new("sleep")
                    .arg("60")
                    .die_with_parent()
                    .spawn()
                    .unwrap()
            })
            .collect(),
    );
    // Exec-settle (dev-flake): a pre-exec child still maps this test binary
    // (including its libc), so a fixed sleep cannot prove readiness. Only
    // read maps once every child exec'd sleep AND mapped libc text — the
    // condition this sweep actually consumes below. Bounded; on timeout
    // FAILS LOUD naming the child, never silently proceeds.
    let self_exe = std::env::current_exe().unwrap();
    for child in &children.0 {
        let pid = child.id();
        let exe = format!("/proc/{pid}/exe");
        let maps_path = format!("/proc/{pid}/maps");
        let mut settled = false;
        let mut evidence = String::from("no read attempted");
        for _ in 0..200 {
            let image = std::fs::read_link(&exe).ok();
            let execed = image.as_ref().is_some_and(|image| image != &self_exe);
            let libc_mapped = std::fs::read(&maps_path)
                .ok()
                .and_then(|text| scopekit_procfs::maps::parse_maps(&text).ok())
                .is_some_and(|entries| {
                    entries.iter().any(|entry| {
                        entry.permissions[2] == b'x'
                            && entry
                                .raw_path
                                .as_deref()
                                .is_some_and(|path| path.windows(4).any(|w| w == b"libc"))
                    })
                });
            if execed && libc_mapped {
                settled = true;
                break;
            }
            evidence = format!("exe={image:?} libc_mapped={libc_mapped}");
            std::thread::sleep(std::time::Duration::from_millis(10));
        }
        assert!(settled, "sleep child {pid} never settled; last {evidence}");
    }
    let sweep: Vec<(u32, Vec<MapEntry>)> = children
        .0
        .iter()
        .map(|child| {
            let text = std::fs::read(format!("/proc/{}/maps", child.id())).unwrap();
            (
                child.id(),
                scopekit_procfs::maps::parse_maps(&text).unwrap(),
            )
        })
        .collect();
    let (pid, entries) = &sweep[0];
    let libc_text = entries
        .iter()
        .find(|entry| {
            entry.permissions[2] == b'x'
                && entry
                    .raw_path
                    .as_deref()
                    .is_some_and(|path| path.windows(4).any(|w| w == b"libc"))
        })
        .expect("sleep maps libc text");
    let identity =
        scopekit_identity::file::map_files::map_files_identity(*pid, libc_text.start, libc_text.end)
            .unwrap();
    struct Held(StatFileId);
    impl ObjectChecks for Held {
        fn nonunique_inodes(&self, _: PinnedObjectId) -> Result<Option<&'static str>, String> {
            Ok(None)
        }
        fn unchanged(&self, _: PinnedObjectId) -> Result<bool, String> {
            Ok(true)
        }
        fn mapped_identity(&self, _: PinnedObjectId) -> Result<MappedFile, String> {
            Ok(MappedFile {
                identity: self.0,
                fs_magic: Some(0x01021994),
            })
        }
    }
    let libc = ObjectKey::of(libc_text);
    let (index, _) = KnownKeyIndex::build(
        [(libc, Some(OBJECT))],
        &BTreeMap::from([(libc, OBJECT)]),
        [],
        &Held(identity),
    );
    let none = BTreeSet::new();
    let mut serial_budget = CaptureWorkBudget::default();
    let serial = attribute_unselected(
        &sweep,
        &none,
        &none,
        &index,
        &mut OsMemberProbe::default(),
        &mut serial_budget,
    );
    assert_eq!(serial.members.len(), sweep.len(), "{serial:?}");
    for shards in 2..=4 {
        let mut budget = CaptureWorkBudget::default();
        let sharded = attribute_unselected_sharded(
            &sweep,
            &none,
            &none,
            &index,
            &mut budget,
            shards,
            &OsConfirmIo::default,
        );
        assert_eq!(sharded, serial, "{shards} shards");
        assert_eq!(
            budget.confirm_state_for_test().1,
            serial_budget.confirm_state_for_test().1,
            "work charged ({shards} shards)"
        );
    }
}

/// A detailed budget's capture I/O ceiling refuses a maps re-read without
/// a sticky stop, before its proofs are charged, so a replay can spend
/// less work on a pid than its shard did: the shadow then stops on the work
/// ceiling at a later pid where the capture budget does not. Skewed so that
/// it happens: the first shard is I/O-heavy and work-light, the second
/// opens with a work-heavy caller and then idle examined pids. Every cell
/// still gives the serial attribution and budget (an uncovered pid is
/// confirmed live, not replayed from a short record).
#[test]
fn sharded_confirmation_equals_serial_when_a_replay_spends_less_than_its_shard() {
    const SOFTHSM: &str = "/usr/lib/softhsm/libsofthsm2.so";
    let anon: String = (0..300u64)
        .map(|i| {
            let start = 0x5000_0000 + i * 0x2000;
            format!("{start:x}-{:x} rw-p 00000000 00:00 0 \n", start + 0x1000)
        })
        .collect();
    let mut world = BTreeMap::new();
    for i in 0..8u32 {
        let pid = 1_001 + i * 4;
        let text: String = match i {
            0..4 => object_lines(0x1000_0000, PROVIDER, SOFTHSM) + &anon,
            4 => (0..40u64)
                .map(|r| line(0x1000_0000 + r * 0x2000, "r-xp", PROVIDER, SOFTHSM))
                .collect(),
            _ => (0..10u64)
                .map(|r| line(0x2000_0000 + r * 0x2000, "r-xp", LIBC, "/usr/lib/libc.so.6"))
                .collect(),
        };
        let phase_one = scopekit_procfs::maps::parse_maps(text.as_bytes()).unwrap();
        world.insert(
            pid,
            Script {
                phase_one,
                confirm_maps: Some(text),
                torn_opens: Default::default(),
            },
        );
    }
    let unbounded = run(&world, 1, &legacy(u64::MAX, u64::MAX));
    let (io, work) = (unbounded.state.0.attempted_io_bytes, unbounded.state.1);
    assert!(io > 30_000 && work > 40, "io {io} work {work}");
    for io_ceiling in (0..=io + 1).step_by(usize::try_from(io / 40).unwrap()) {
        for work_ceiling in 0..=work + 1 {
            assert_equivalent(
                &world,
                &legacy(io_ceiling, work_ceiling),
                &format!("io {io_ceiling} work {work_ceiling}"),
            );
        }
    }
}

/// D3a catches end-to-end speculation: every accepted pin must survive until
/// shared proof and the live final checks, after all segment preparations.
#[derive(Default)]
struct D3aEvents {
    events: Vec<(u32, &'static str)>,
    pins: BTreeSet<u32>,
    requests: Vec<(u32, u64, u64)>,
    peak_pins: usize,
    prepare_threads: HashSet<std::thread::ThreadId>,
    proof_threads: HashSet<std::thread::ThreadId>,
}

struct D3aPin {
    pid: u32,
    events: std::sync::Arc<Mutex<D3aEvents>>,
    file: Option<std::fs::File>,
}

impl Drop for D3aPin {
    fn drop(&mut self) {
        drop(self.file.take());
        let mut events = self.events.lock().unwrap();
        assert!(events.pins.remove(&self.pid));
        events.events.push((self.pid, "drop"));
    }
}

struct D3aIo<'w> {
    world: &'w BTreeMap<u32, Script>,
    events: std::sync::Arc<Mutex<D3aEvents>>,
    exe_reads: Cell<u32>,
    stale_idle: Option<u32>,
    bad_range: Option<u64>,
    changed_generation: bool,
    changed_exe: bool,
    fail_at: Option<(u32, &'static str)>,
    panic_at: Option<(u32, &'static str)>,
}

impl D3aIo<'_> {
    fn fails(&self, pid: u32, stage: &'static str) -> bool {
        assert_ne!(
            self.panic_at,
            Some((pid, stage)),
            "injected D3a worker cancellation"
        );
        self.fail_at == Some((pid, stage))
    }
}

impl ConfirmIo for D3aIo<'_> {
    type Pin = D3aPin;

    fn mapped_file(&mut self, pid: u32, start: u64, end: u64) -> Result<StatFileId, String> {
        if self.fails(pid, "proof") {
            return Err("scripted proof unavailable".into());
        }
        let mut events = self.events.lock().unwrap();
        events.proof_threads.insert(std::thread::current().id());
        events.events.push((pid, "proof"));
        events.requests.push((pid, start, end));
        if self.stale_idle == Some(pid) && start == 0x2000_1000 {
            return Err(RANGE_NOT_MAPPED.into());
        }
        Ok(vm_file(if self.bad_range == Some(start) {
            99
        } else if start >> 28 == 1 {
            PROVIDER
        } else {
            LIBC
        }))
    }

    fn open(&mut self, pid: u32) -> Result<Self::Pin, String> {
        if self.fails(pid, "pin") {
            return Err("scripted pin unavailable".into());
        }
        let file = std::fs::File::open("/dev/null").unwrap();
        let mut events = self.events.lock().unwrap();
        assert!(events.pins.insert(pid), "a reread retained the old pin");
        events.peak_pins = events.peak_pins.max(events.pins.len());
        events.events.push((pid, "pin"));
        Ok(D3aPin {
            pid,
            events: self.events.clone(),
            file: Some(file),
        })
    }

    fn start_time(&self, pin: &Self::Pin) -> Option<u64> {
        let fails = self.fails(pin.pid, "start");
        let mut events = self.events.lock().unwrap();
        assert!(events.pins.contains(&pin.pid));
        events.events.push((pin.pid, "start"));
        (!fails).then_some(u64::from(pin.pid))
    }

    fn still_the_same(&self, pin: &Self::Pin) -> bool {
        let mut events = self.events.lock().unwrap();
        assert!(events.pins.contains(&pin.pid));
        events.events.push((pin.pid, "same"));
        !self.changed_generation
    }

    fn exe(&self, pid: u32) -> Option<ExeIdentity> {
        let reads = self.exe_reads.get();
        self.exe_reads.set(reads + 1);
        if self.fails(pid, if reads == 0 { "before" } else { "after" }) {
            return None;
        }
        self.events
            .lock()
            .unwrap()
            .events
            .push((pid, if reads == 0 { "before" } else { "after" }));
        Some(ExeIdentity {
            dev: 1,
            ino: if self.changed_exe && reads > 0 {
                101
            } else {
                100
            },
            mtime_secs: 10,
            mtime_nanos: 0,
            path: None,
        })
    }

    fn maps(&mut self, pid: u32, budget: &mut CaptureWorkBudget) -> Result<Vec<MapEntry>, String> {
        let file = self.open_maps(pid).map_err(|error| error.to_string())?;
        read_maps_or_refuse(file, budget, || self.maps_now()).map_err(|error| error.to_string())
    }

    fn gone(&self, _pid: u32) -> bool {
        false
    }
}

impl ShardableIo for D3aIo<'_> {
    type Maps = std::io::Cursor<Vec<u8>>;

    fn open_maps(&mut self, pid: u32) -> std::io::Result<Self::Maps> {
        self.events
            .lock()
            .unwrap()
            .prepare_threads
            .insert(std::thread::current().id());
        if self.fails(pid, "maps") {
            return Err(std::io::Error::from_raw_os_error(libc::EACCES));
        }
        self.events.lock().unwrap().events.push((pid, "maps"));
        self.world[&pid]
            .confirm_maps
            .as_ref()
            .map(|text| std::io::Cursor::new(text.clone().into_bytes()))
            .ok_or_else(|| std::io::Error::from_raw_os_error(libc::ENOENT))
    }

    fn maps_now(&self) -> Option<u64> {
        Some(T0)
    }
}

fn d3a_caller_world(pids: &[u32]) -> BTreeMap<u32, Script> {
    pids.iter()
        .map(|&pid| {
            let text = object_lines(0x1000_0000, PROVIDER, "/usr/lib/softhsm/libsofthsm2.so");
            (
                pid,
                Script {
                    phase_one: scopekit_procfs::maps::parse_maps(text.as_bytes()).unwrap(),
                    confirm_maps: Some(text),
                    torn_opens: Default::default(),
                },
            )
        })
        .collect()
}

#[test]
fn d3a_prepare_prove_finish_order() {
    let world = d3a_caller_world(&[1001, 1002]);
    let events = std::sync::Arc::new(Mutex::new(D3aEvents::default()));
    let make_io = || D3aIo {
        world: &world,
        events: events.clone(),
        exe_reads: Cell::new(0),
        stale_idle: None,
        bad_range: None,
        changed_generation: false,
        changed_exe: false,
        fail_at: None,
        panic_at: None,
    };
    let sweep: Vec<_> = world
        .iter()
        .map(|(&pid, script)| (pid, script.phase_one.clone()))
        .collect();
    let out = attribute_unselected_sharded(
        &sweep,
        &BTreeSet::new(),
        &BTreeSet::new(),
        &index(),
        &mut legacy(u64::MAX, u64::MAX)(),
        1,
        &make_io,
    );
    assert_eq!(
        out.members
            .iter()
            .map(|member| member.pid)
            .collect::<Vec<_>>(),
        [1001, 1002]
    );
    let events = events.lock().unwrap();
    let first_proof = events
        .events
        .iter()
        .position(|(_, event)| *event == "proof")
        .unwrap();
    for pid in [1001, 1002] {
        assert!(
            events.events[..first_proof].contains(&(pid, "maps")),
            "proof preceded segment preparation: {:?}",
            events.events
        );
        let proof = events
            .events
            .iter()
            .position(|event| *event == (pid, "proof"))
            .unwrap();
        let after = events
            .events
            .iter()
            .position(|event| *event == (pid, "after"))
            .unwrap();
        let same = events
            .events
            .iter()
            .position(|event| *event == (pid, "same"))
            .unwrap();
        let start = events
            .events
            .iter()
            .position(|event| *event == (pid, "start"))
            .unwrap();
        let drop = events
            .events
            .iter()
            .position(|event| *event == (pid, "drop"))
            .unwrap();
        assert!(proof < after && after < same && same < start && start < drop);
    }
    assert!(events.pins.is_empty());
    assert_eq!(
        events.requests,
        [
            (1001, 0x1000_1000, 0x1000_2000),
            (1002, 0x1000_1000, 0x1000_2000)
        ]
    );
}

#[test]
fn d3a_promotions_charge_after_segment() {
    let mut world = d3a_caller_world(&[1001, 1002]);
    world.get_mut(&1001).unwrap().phase_one = scopekit_procfs::maps::parse_maps(
        object_lines(0x2000_0000, LIBC, "/usr/lib/libc.so.6").as_bytes(),
    )
    .unwrap();
    let events = std::sync::Arc::new(Mutex::new(D3aEvents::default()));
    let make_io = || D3aIo {
        world: &world,
        events: events.clone(),
        exe_reads: Cell::new(0),
        stale_idle: Some(1001),
        bad_range: None,
        changed_generation: false,
        changed_exe: false,
        fail_at: None,
        panic_at: None,
    };
    let sweep: Vec<_> = world
        .iter()
        .map(|(&pid, script)| (pid, script.phase_one.clone()))
        .collect();
    let mut budget = legacy(u64::MAX, 2)();
    let out = attribute_unselected_sharded(
        &sweep,
        &BTreeSet::new(),
        &BTreeSet::new(),
        &index(),
        &mut budget,
        1,
        &make_io,
    );
    assert_eq!(
        out.members
            .iter()
            .map(|member| member.pid)
            .collect::<Vec<_>>(),
        [1002],
        "phase-D promotion stole a later segment charge: {out:?}"
    );
    assert_eq!(
        out.member_losses[&1001].0,
        crate::discovery::sweep_attribution::AttributionLoss::Budget
    );
    // A refused promotion leaves the original examined key unproven,
    // exactly as the existing lost-confirmation policy specifies.
    assert_eq!(out.unexamined_objects, BTreeSet::from([key(LIBC)]));
    assert_eq!(out.unexamined, BTreeMap::from([(1001, 1)]));
    assert_eq!(budget.confirm_state_for_test().1, 2);
    let events = events.lock().unwrap();
    let maps: Vec<_> = events
        .events
        .iter()
        .filter(|(_, event)| *event == "maps")
        .map(|(pid, _)| *pid)
        .collect();
    assert_eq!(maps, [1002, 1001]);
    assert!(events.pins.is_empty());
}

/// Catches selecting a header/remnant or accepting only one proved text VMA.
#[test]
fn d3a_requested_ranges_and_every_range() {
    use crate::discovery::sweep_attribution::AttributionLoss;
    let mut world = d3a_caller_world(&[1001, 1002]);
    let text = object_lines(0x1000_0000, PROVIDER, "/usr/lib/softhsm/libsofthsm2.so")
        + &line(
            0x1000_3000,
            "r-xp",
            PROVIDER,
            "/usr/lib/softhsm/libsofthsm2.so",
        )
        + &line(
            0x1000_4000,
            "rw-p",
            PROVIDER,
            "/usr/lib/softhsm/libsofthsm2.so",
        );
    world.get_mut(&1001).unwrap().phase_one =
        scopekit_procfs::maps::parse_maps(text.as_bytes()).unwrap();
    world.get_mut(&1001).unwrap().confirm_maps = Some(text);
    world.get_mut(&1002).unwrap().phase_one = scopekit_procfs::maps::parse_maps(
        line(
            0x1000_0000,
            "r--p",
            PROVIDER,
            "/usr/lib/softhsm/libsofthsm2.so",
        )
        .as_bytes(),
    )
    .unwrap();
    let sweep: Vec<_> = world
        .iter()
        .map(|(&pid, script)| (pid, script.phase_one.clone()))
        .collect();
    for shards in [1, 4] {
        let events = std::sync::Arc::new(Mutex::new(D3aEvents::default()));
        let make_io = || D3aIo {
            world: &world,
            events: events.clone(),
            exe_reads: Cell::new(0),
            stale_idle: None,
            bad_range: Some(0x1000_3000),
            changed_generation: false,
            changed_exe: false,
            fail_at: None,
            panic_at: None,
        };
        let mut budget = legacy(u64::MAX, u64::MAX)();
        let out = attribute_unselected_sharded(
            &sweep,
            &BTreeSet::new(),
            &BTreeSet::new(),
            &index(),
            &mut budget,
            shards,
            &make_io,
        );
        assert!(
            out.members.is_empty(),
            "one negative executable range cannot match: {out:?}"
        );
        assert_eq!(
            out.member_losses.keys().copied().collect::<Vec<_>>(),
            [1001]
        );
        assert_eq!(
            out.member_losses[&1001].0,
            AttributionLoss::IdentityMismatch
        );
        assert!(out.unexamined.is_empty());
        assert_eq!(out.probed, 1);
        assert_eq!(budget.confirm_state_for_test().1, 2);
        let events = events.lock().unwrap();
        assert_eq!(
            events.requests,
            [
                (1001, 0x1000_1000, 0x1000_2000),
                (1001, 0x1000_3000, 0x1000_4000)
            ]
        );
        assert!(!events.events.iter().any(|(pid, _)| *pid == 1002));
        assert!(events.pins.is_empty());
    }
}

/// Catches reusing speculative final identity answers after shared proof.
#[test]
fn d3a_live_final_checks_refuse_exec_and_generation_changes() {
    use crate::discovery::sweep_attribution::AttributionLoss;
    let world = d3a_caller_world(&[1001]);
    let sweep = vec![(1001, world[&1001].phase_one.clone())];
    for (generation, exe, want) in [
        (true, false, AttributionLoss::GenerationChanged),
        (false, true, AttributionLoss::ExecChanged),
    ] {
        let events = std::sync::Arc::new(Mutex::new(D3aEvents::default()));
        let make_io = || D3aIo {
            world: &world,
            events: events.clone(),
            exe_reads: Cell::new(0),
            stale_idle: None,
            bad_range: None,
            changed_generation: generation,
            changed_exe: exe,
            fail_at: None,
            panic_at: None,
        };
        let out = attribute_unselected_sharded(
            &sweep,
            &BTreeSet::new(),
            &BTreeSet::new(),
            &index(),
            &mut legacy(u64::MAX, u64::MAX)(),
            2,
            &make_io,
        );
        assert!(out.members.is_empty());
        assert_eq!(out.member_losses[&1001].0, want);
        let events = events.lock().unwrap();
        assert_eq!(events.requests, [(1001, 0x1000_1000, 0x1000_2000)]);
        assert!(events.pins.is_empty());
    }
}

fn d3a_policy_run(
    world: &BTreeMap<u32, Script>,
    policy: SegmentPolicy,
    threads: usize,
    work: u64,
    stale: Option<u32>,
    failure: Option<(u32, &'static str)>,
    panic: Option<(u32, &'static str)>,
) -> (
    SweepAttribution,
    State,
    std::sync::Arc<Mutex<D3aEvents>>,
    ReservationOwner,
) {
    let events = std::sync::Arc::new(Mutex::new(D3aEvents::default()));
    let make_io = || D3aIo {
        world,
        events: events.clone(),
        exe_reads: Cell::new(0),
        stale_idle: stale,
        bad_range: None,
        changed_generation: false,
        changed_exe: false,
        fail_at: failure,
        panic_at: panic,
    };
    let sweep: Vec<_> = world
        .iter()
        .map(|(&pid, script)| (pid, script.phase_one.clone()))
        .collect();
    let owner = ReservationOwner::new(policy);
    let mut budget = legacy(u64::MAX, work)();
    let out = attribute_unselected_with_policy(
        &sweep,
        &BTreeSet::new(),
        &BTreeSet::new(),
        &index(),
        &mut budget,
        policy,
        &owner,
        threads,
        &make_io,
    );
    (out, budget.confirm_state_for_test(), events, owner)
}

/// Catches borrowing the 64-FD reserve, multiplying caps per shard and
/// confusing an unavailable batch with an unavailable immediate operation.
#[test]
fn d3a_headroom_zero_one_and_multiple_workers() {
    let mut world = d3a_caller_world(&[1001, 1002, 1003]);
    world.get_mut(&1003).unwrap().phase_one = scopekit_procfs::maps::parse_maps(
        line(
            0x1000_0000,
            "r--p",
            PROVIDER,
            "/usr/lib/softhsm/libsofthsm2.so",
        )
        .as_bytes(),
    )
    .unwrap();
    for headroom in [0, 1, 2, 3, 4, 5, 6, 12, 64] {
        let policy = SegmentPolicy::from_headroom(headroom, 4, world.len());
        let (serial, state, events, owner) =
            d3a_policy_run(&world, policy, 1, u64::MAX, None, None, None);
        let events = events.lock().unwrap();
        assert!(events.pins.is_empty());
        assert_eq!(owner.snapshot().used, [0; 4]);
        assert!(owner.snapshot().peak_total <= headroom);
        assert!(owner.snapshot().peak_allowance <= headroom);
        if headroom < 3 {
            assert!(events.events.is_empty());
            assert!(serial.members.is_empty());
            assert_eq!(
                serial.member_losses.keys().copied().collect::<Vec<_>>(),
                [1001, 1002]
            );
            assert!(serial.member_losses.values().all(|(loss, _)| *loss
                == crate::discovery::sweep_attribution::AttributionLoss::ConfirmUnreadable));
            assert_eq!(state.1, 0);
        } else {
            assert_eq!(
                serial
                    .members
                    .iter()
                    .map(|member| member.pid)
                    .collect::<Vec<_>>(),
                [1001, 1002]
            );
            assert_eq!(state.1, 2);
            assert!(events.peak_pins <= policy.retained.max(1));
            if headroom <= 6 {
                assert_eq!(events.peak_pins, 1);
            }
        }
        drop(events);
        let (parallel, parallel_state, _, owner) =
            d3a_policy_run(&world, policy, 4, u64::MAX, None, None, None);
        assert_eq!(parallel, serial, "H={headroom}");
        assert_eq!(parallel_state, state, "H={headroom}");
        assert_eq!(owner.snapshot().used, [0; 4]);
    }
    let world = d3a_caller_world(&[1001, 1002, 1003, 1004, 1005, 1006, 1007, 1008]);
    let policy = SegmentPolicy::from_headroom(20, 4, world.len());
    let (_, _, events, owner) = d3a_policy_run(&world, policy, 4, u64::MAX, None, None, None);
    let events = events.lock().unwrap();
    assert!(
        events.proof_threads.len() > 1,
        "normal headroom lost A5 parallelism"
    );
    assert!(events.peak_pins <= policy.retained);
    assert!(events.pins.is_empty());
    assert_eq!(owner.snapshot().used, [0; 4]);
    assert!(owner.snapshot().peak[0] <= policy.retained);
    assert!(owner.snapshot().peak[1] <= 2 * policy.workers);
}

#[test]
fn d3a_zero_headroom_preserves_settled_facts() {
    use crate::discovery::sweep_attribution::AttributionLoss;
    let mut world = d3a_caller_world(&[1001, 1002, 1003, 1004, 1005, 1006, 1007]);
    for (pid, text) in [
        (1003, line(0x3000_0000, "r-xp", 9001, "/usr/lib/unknown.so")),
        (
            1004,
            line(
                0x1000_0000,
                "r-xp",
                PROVIDER,
                "/usr/lib/softhsm/libsofthsm2.so (deleted)",
            ),
        ),
        (1005, object_lines(0x2000_0000, LIBC, "/usr/lib/libc.so.6")),
        (
            1007,
            line(
                0x1000_0000,
                "r--p",
                PROVIDER,
                "/usr/lib/softhsm/libsofthsm2.so",
            ),
        ),
    ] {
        world.get_mut(&pid).unwrap().phase_one =
            scopekit_procfs::maps::parse_maps(text.as_bytes()).unwrap();
    }
    let sweep: Vec<_> = world
        .iter()
        .map(|(&pid, script)| (pid, script.phase_one.clone()))
        .collect();
    let policy = SegmentPolicy::from_headroom(0, 4, world.len());
    let owner = ReservationOwner::new(policy);
    let mut budget = legacy(u64::MAX, u64::MAX)();
    let make_io = || -> D3aIo<'_> { panic!("zero headroom must never construct an I/O adapter") };
    let out = attribute_unselected_with_policy(
        &sweep,
        &BTreeSet::from([1002]),
        &BTreeSet::from([1001]),
        &index(),
        &mut budget,
        policy,
        &owner,
        4,
        &make_io,
    );
    assert!(out.members.is_empty());
    assert_eq!(out.unavailable, 1);
    assert_eq!(out.probed, 1);
    assert_eq!(
        out.member_losses.keys().copied().collect::<Vec<_>>(),
        [1004, 1006]
    );
    assert_eq!(out.member_losses[&1004].0, AttributionLoss::DeletedMapping);
    assert_eq!(
        out.member_losses[&1006].0,
        AttributionLoss::ConfirmUnreadable
    );
    assert_eq!(out.unexamined, BTreeMap::from([(1003, 1), (1005, 1)]));
    assert_eq!(
        out.unexamined_objects,
        BTreeSet::from([key(LIBC), key(9001)])
    );
    assert_eq!(budget.confirm_state_for_test().0.attempted_io_bytes, 0);
    assert_eq!(budget.confirm_state_for_test().1, 1);
    assert_eq!(owner.snapshot().used, [0; 4]);
    assert_eq!(owner.snapshot().peak_total, 0);
}
