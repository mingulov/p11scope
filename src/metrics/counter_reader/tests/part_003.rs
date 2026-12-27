
#[test]
#[ignore = "requires an explicitly granted native map-only BPF lane; no attach/program load"]
fn counter_reader_requires_exact_maps_and_health() {
    // Missing controls cannot inherit Inventory's absent-is-clean rule;
    // LRU or mismatched shapes cannot masquerade as lossless counters.
    use bpf_map_type::*;
    let mut maps = native_maps(CounterMode::Counts);
    for name in [
        "STATS",
        "RV_COUNTS",
        "START",
        "COUNTER_HEALTH",
        "EVIDENCE",
        "INTERNAL",
        "OWNER_CTL",
        "COOKIE_CTL",
        "ROOT_CTL",
    ] {
        let removed = maps.remove(name).unwrap();
        let expected = match name {
            "STATS" => ReaderShapeCause::StatsMapMissing,
            "RV_COUNTS" => ReaderShapeCause::RvMapMissing,
            "START" => ReaderShapeCause::StartsMapMissing,
            "COUNTER_HEALTH" => ReaderShapeCause::HealthMapMissing,
            "EVIDENCE" => ReaderShapeCause::EvidenceMapMissing,
            "INTERNAL" => ReaderShapeCause::InternalMapMissing,
            "OWNER_CTL" => ReaderShapeCause::OwnerMapMissing,
            "COOKIE_CTL" => ReaderShapeCause::CookieMapMissing,
            _ => ReaderShapeCause::RootMapMissing,
        };
        assert_eq!(
            NativeSource::new(|name| maps.get(name).map(ReadMap::from), CounterMode::Counts, 0).err(),
            Some(ReadStage::Shape(expected)),
            "missing {name}"
        );
        maps.insert(name, removed);
    }
    assert_eq!(
        NativeSource::new(|name| maps.get(name).map(ReadMap::from), CounterMode::Latency, 0).err(),
        Some(ReadStage::Shape(ReaderShapeCause::StatsShape))
    );
    for (name, kind, key_bytes, value_bytes, capacity) in [
        ("STATS", BPF_MAP_TYPE_PERCPU_ARRAY, 4, 40, 512),
        ("STATS", BPF_MAP_TYPE_PERCPU_ARRAY, 4, 24, 511),
        ("RV_COUNTS", BPF_MAP_TYPE_LRU_PERCPU_HASH, 16, 8, 4096),
        ("RV_COUNTS", BPF_MAP_TYPE_PERCPU_HASH, 8, 8, 4096),
        ("RV_COUNTS", BPF_MAP_TYPE_PERCPU_HASH, 16, 8, 4095),
        ("START", BPF_MAP_TYPE_HASH, 16, 288, 16383),
        ("COUNTER_HEALTH", BPF_MAP_TYPE_ARRAY, 4, 8, 2),
        ("COUNTER_HEALTH", BPF_MAP_TYPE_PERCPU_ARRAY, 4, 8, 1),
        ("EVIDENCE", BPF_MAP_TYPE_PERCPU_ARRAY, 4, 8, 8),
        ("OWNER_CTL", BPF_MAP_TYPE_ARRAY, 4, 48, 1),
    ] {
        let previous = maps
            .insert(name, native_map(kind, key_bytes, value_bytes, capacity))
            .unwrap();
        let expected = match name {
            "STATS" => ReaderShapeCause::StatsShape,
            "RV_COUNTS" => ReaderShapeCause::RvShape,
            "START" => ReaderShapeCause::StartsShape,
            "COUNTER_HEALTH" => ReaderShapeCause::HealthShape,
            "EVIDENCE" => ReaderShapeCause::EvidenceShape,
            _ => ReaderShapeCause::OwnerShape,
        };
        assert_eq!(
            NativeSource::new(|name| maps.get(name).map(ReadMap::from), CounterMode::Counts, 0).err(),
            Some(ReadStage::Shape(expected)),
            "wrong {name}"
        );
        maps.insert(name, previous);
    }
    // Banked timing reads share the legacy 24-byte aggregate template
    // (the fixture above): the typed view must accept it in every mode.
    for mode in [
        CounterMode::Counts,
        CounterMode::Timestamps,
        CounterMode::Latency,
    ] {
        assert!(
            NativeSource::with_bounds(
                |name| maps.get(name).map(ReadMap::from),
                mode,
                CounterMode::Counts,
                4096,
                16384,
                NATIVE_SLOTS as u32,
                None,
                0,
            )
            .is_ok(),
            "{mode:?} banked read over the legacy aggregate"
        );
    }
    // The aggregate shape check follows the template, not the mode.
    assert_eq!(
        NativeSource::with_bounds(
            |name| maps.get(name).map(ReadMap::from),
            CounterMode::Timestamps,
            CounterMode::Timestamps,
            4096,
            16384,
            NATIVE_SLOTS as u32,
            None,
            0,
        )
        .err(),
        Some(ReadStage::Shape(ReaderShapeCause::StatsShape))
    );
    for (index, issue) in [
        (0, CounterIssue::ProducerSaturated),
        (1, CounterIssue::Contended),
    ] {
        PerCpuArray::<_, u64>::try_from(maps.get_mut("COUNTER_HEALTH").unwrap())
            .unwrap()
            .set(index, native_pair_values([0, 1], 0), 0)
            .unwrap();
        let pool = test_pool();
        let source = NativeSource::new(|name| maps.get(name).map(ReadMap::from), CounterMode::Counts, 0).unwrap();
        let mut collector = CounterCollector::new(LIMITS, pool.reserver());
        assert_eq!(
            collector.observe(acquire(
                &source,
                NonZeroU64::new(7).unwrap(),
                &plan(),
                LIMITS,
                &pool.reserver()
            )),
            CounterObservation::Unavailable(issue)
        );
        PerCpuArray::<_, u64>::try_from(maps.get_mut("COUNTER_HEALTH").unwrap())
            .unwrap()
            .set(index, native_values(0, 0), 0)
            .unwrap();
        let source = NativeSource::new(|name| maps.get(name).map(ReadMap::from), CounterMode::Counts, 0).unwrap();
        assert_eq!(
            collector.observe(acquire(
                &source,
                NonZeroU64::new(7).unwrap(),
                &plan(),
                LIMITS,
                &pool.reserver()
            )),
            CounterObservation::Unavailable(issue)
        );
        assert_eq!(
            collector.observe(acquire(
                &source,
                NonZeroU64::new(8).unwrap(),
                &plan(),
                LIMITS,
                &pool.reserver()
            )),
            CounterObservation::GenerationChanged {
                previous: 7,
                current: 8
            }
        );
    }
    for failure in 0..13 {
        let owner = ThreadOwnerControl {
            limit: 16448,
            poison: u64::from(failure == 0),
            admission_failures: u64::from(failure == 1),
            ..ThreadOwnerControl::default()
        };
        let cookie = ImageIdentityControl {
            limit: 262144,
            unavailable: u64::from(failure == 2),
            ..ImageIdentityControl::default()
        };
        let root = RootAffiliationControl {
            failure_flags: u64::from(failure == 3),
            ..RootAffiliationControl::default()
        };
        Array::<_, ThreadOwnerControl>::try_from(maps.get_mut("OWNER_CTL").unwrap())
            .unwrap()
            .set(0, owner, 0)
            .unwrap();
        Array::<_, ImageIdentityControl>::try_from(maps.get_mut("COOKIE_CTL").unwrap())
            .unwrap()
            .set(0, cookie, 0)
            .unwrap();
        Array::<_, RootAffiliationControl>::try_from(maps.get_mut("ROOT_CTL").unwrap())
            .unwrap()
            .set(0, root, 0)
            .unwrap();
        for index in 0..9 {
            PerCpuArray::<_, u64>::try_from(maps.get_mut("EVIDENCE").unwrap())
                .unwrap()
                .set(index, native_values(u64::from(failure == 4 + index), 0), 0)
                .unwrap();
        }
        let pool = test_pool();
        let source = NativeSource::new(|name| maps.get(name).map(ReadMap::from), CounterMode::Counts, 0).unwrap();
        assert_eq!(
            CounterCollector::new(LIMITS, pool.reserver()).observe(acquire(
                &source,
                NonZeroU64::new(7).unwrap(),
                &plan(),
                LIMITS,
                &pool.reserver()
            )),
            CounterObservation::Initial,
            "native control/evidence failure {failure} installs a baseline"
        );
    }
}

struct OwnedFixture(std::process::Child);
impl Drop for OwnedFixture {
    fn drop(&mut self) {
        let _ = self.0.kill();
        let _ = self.0.wait();
    }
}
impl OwnedFixture {
    fn token(&mut self, expected: &str) {
        use std::io::Read;
        use std::os::fd::AsRawFd;
        use std::time::Instant;
        let deadline = Instant::now() + FIXTURE_STEP_BUDGET;
        let output = self.0.stdout.as_mut().unwrap();
        let mut line = Vec::new();
        loop {
            let remaining = deadline.saturating_duration_since(Instant::now());
            assert!(
                !remaining.is_zero(),
                "owned counter fixture barrier timed out"
            );
            let mut poll = libc::pollfd {
                fd: output.as_raw_fd(),
                events: libc::POLLIN,
                revents: 0,
            };
            let millis = i32::try_from(remaining.as_millis().max(1)).unwrap();
            // SAFETY: one initialized pollfd is live for the finite call.
            let ready = unsafe { libc::poll(&mut poll, 1, millis) };
            if ready < 0
                && std::io::Error::last_os_error().kind() == std::io::ErrorKind::Interrupted
            {
                continue;
            }
            assert!(ready > 0, "owned fixture did not reach its next barrier");
            let mut byte = [0u8; 1];
            output.read_exact(&mut byte).unwrap();
            if byte[0] == b'\n' {
                break;
            }
            assert!(line.len() < 16, "fixture emits only finite protocol tokens");
            line.push(byte[0]);
        }
        assert_eq!(line, expected.as_bytes());
    }
    fn command(&mut self, byte: u8) {
        use std::io::Write;
        self.0.stdin.as_mut().unwrap().write_all(&[byte]).unwrap();
    }
}

fn old_return_survives_append_with_mode(mode: CounterMode) {
    use crate::attach::Scope;
    use crate::attach::counter_banks::{BankPublication, BankReservation};
    use std::io::Read;
    use std::path::PathBuf;
    use std::process::{Command, Stdio};

    assert_eq!(
        env!("P11SCOPE_COUNTER_OBJECTS_ENABLED"),
        "1",
        "actual counter objects are required"
    );
    let provider = PathBuf::from(
        std::env::var_os("P11SCOPE_COUNTER_BANK_FIXTURE_PROVIDER")
            .expect("prebuild tests/fixtures/counter-banks.c with -DCOUNTER_BANK_PROVIDER"),
    );
    let workload = PathBuf::from(
        std::env::var_os("P11SCOPE_COUNTER_BANK_FIXTURE_WORKLOAD")
            .expect("prebuild the same fixture's dlopen/pthread driver"),
    );
    let mut file = std::fs::File::open(&provider).unwrap();
    let elf = scopekit_elf::ElfSnapshot::read(&file).unwrap();
    assert_eq!(elf.abi(), scopekit_elf::ElfAbi::Lp64);
    let old_offset = elf
        .defined_symbol("counter_bank_old")
        .unwrap()
        .unwrap()
        .file_offset;
    let hot_offset = elf
        .defined_symbol("counter_bank_hot")
        .unwrap()
        .unwrap()
        .file_offset;
    assert_ne!(old_offset, hot_offset);
    assert!(elf.is_executable_offset(old_offset) && elf.is_executable_offset(hot_offset));
    let mut provider_bytes = Vec::new();
    file.read_to_end(&mut provider_bytes).unwrap();
    use sha2::Digest;
    let digest: String = sha2::Sha256::digest(&provider_bytes)
        .iter()
        .map(|byte| format!("{byte:02x}"))
        .collect();
    // Fixture-only explicit pin: real opened file/metadata/digest/ELF
    // offsets. This cell grants no discovery or semantic authority.
    let pins =
        crate::discovery::identity::test_fixture::real_scan_pin(&provider, None, 1, &digest);
    let object = pins.pinned().next().unwrap().id;
    use std::os::unix::fs::MetadataExt;
    let selected = file.metadata().unwrap();
    let pinned = pins.file_for(object).unwrap().metadata().unwrap();
    assert_eq!(
        (selected.dev(), selected.ino()),
        (pinned.dev(), pinned.ino())
    );
    let mut old = slot(0, 0);
    old.object = object;
    old.object_path = provider.to_string_lossy().into_owned();
    old.file_offset = old_offset;
    old.names = vec!["counter_bank_old".into()];
    let mut hot = old.clone();
    hot.index = 1;
    hot.file_offset = hot_offset;
    hot.names = vec!["counter_bank_hot".into()];
    let policy = crate::plan::AdmissionPolicy::counters(
        crate::capacity::CounterBudget::new(8192).unwrap(),
    );
    let mut history = AttachPlan::from_slots_with_policy(vec![old.clone()], policy).unwrap();
    let grown = AttachPlan::from_slots_with_policy(vec![old, hot], policy).unwrap();

    let child = Command::new(&workload)
        .arg(&provider)
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::inherit())
        .die_with_parent()
        .spawn()
        .unwrap();
    let mut fixture = OwnedFixture(child);
    fixture.token("READY");
    let cpus = aya::util::nr_cpus().unwrap();
    let pool = SemanticResourcePool::reference_limit(512 * 1024 * 1024);
    let base = BankReservation {
        retained_bytes: 128 * 1024 * 1024,
        transient_bytes: 64 * 1024 * 1024,
        metadata_bytes: 32 * 1024 * 1024,
        file_descriptors: cpus.checked_mul(4).unwrap() + 512,
    };
    let stage = stage_envelope_for_range(
        mode,
        cpus,
        &grown.slots,
        provider_copy_charge(&pins, &grown.slots),
        false,
    );
    // Embedded bytes, never staged OUT_DIR files: privileged cells
    // also run from a delivered binary (CI shards, Fedora live
    // hosts), where the build directory does not exist.
    let bytes = crate::attach::counter_banks::counter_object_for_mode(mode);
    let mut session = Session::prepare_counter_banks(
        &Scope::Pid(fixture.0.id()),
        bytes,
        base,
        &pool.reserver(),
    )
    .unwrap();
    let limits = CounterLimits {
        rows: 2,
        rv_keys: 4,
    };
    let BankPublication::Published {
        transaction: old_transaction,
        extent,
    } = session.stage_counter_banks(&mut history, &pins, stage, &pool.reserver())
    else {
        panic!("first actual bank did not publish");
    };
    assert_eq!((extent.first, extent.end), (0, 1));
    assert_eq!(history.counter_consumed_end(), 1);
    let binding = session.counter_reader_binding().unwrap().unwrap();
    assert_eq!(binding.mode(), mode);
    assert_eq!(
        binding.generation(),
        session.counter_collection_generation()
    );
    assert_eq!(binding.logical_slots(), 8192);
    assert_eq!(binding.rv_keys(), 65536);
    assert_eq!(binding.start_rows(), 16384);
    assert_eq!(binding.possible_cpus(), cpus);
    assert!(read_bound(binding, &history, &pins, limits, &pool.reserver()).is_ok());
    // Another file beside the provider: only there is it provably another one.
    // A system file may be on an overlay, where other numbers prove nothing.
    let foreign_dir = tempfile::tempdir_in(provider.parent().unwrap()).unwrap();
    let foreign_path = foreign_dir.path().join("foreign-provider.so");
    std::fs::copy("/usr/bin/true", &foreign_path).unwrap();
    let foreign = crate::discovery::identity::test_fixture::real_scan_pin(
        &foreign_path,
        None,
        1,
        "foreign-provider-content",
    );
    assert!(
        matches!(
            read_bound(
                session.counter_reader_binding().unwrap().unwrap(),
                &history,
                &foreign,
                limits,
                &pool.reserver(),
            ),
            Err(ReadStage::BankRouting)
        ),
        "a present binding must still validate the actual provider plan"
    );
    let mut collector = CounterCollector::new(limits, pool.reserver());
    assert_eq!(
        collector.observe(read_banked(
            &session,
            &history,
            &pins,
            limits,
            &pool.reserver()
        )),
        CounterObservation::Initial
    );

    fixture.command(b'S');
    fixture.token("HELD");
    let starts: aya::maps::HashMap<_, StartKey, CallStart> =
        aya::maps::HashMap::try_from(session.ebpf.map_for_test("START").unwrap()).unwrap();
    let keys: Vec<_> = starts.keys().take(2).collect::<Result<_, _>>().unwrap();
    assert_eq!(
        keys.len(),
        1,
        "a genuine old START is held across publication"
    );
    assert_eq!(keys[0].slot, 0);
    let held = starts.get(&keys[0], 0).unwrap();
    assert_eq!(held.object_required, 0);
    if mode.has_timing() {
        assert_ne!(held.ts_ns, 0, "a timing START holds the entry clock");
    } else {
        assert_eq!(held.ts_ns, 0);
    }
    match collector.observe(read_banked(
        &session,
        &history,
        &pins,
        limits,
        &pool.reserver(),
    )) {
        CounterObservation::Advanced { deltas, .. } => {
            assert_eq!((deltas[0].entered, deltas[0].returned), (1, 0));
            assert_eq!(deltas[0].mode, mode);
            assert_eq!((deltas[0].total_ns, deltas[0].max_ns), (0, 0));
            assert_eq!(deltas[0].buckets.iter().sum::<u64>(), 0);
        }
        other => panic!("actual held entry was not collected: {other:?}"),
    }
    let delta = history.extend_exact(grown).unwrap();
    assert_eq!(
        delta.new.iter().map(|slot| slot.index).collect::<Vec<_>>(),
        [1]
    );
    assert!(delta.replace.is_empty() && delta.retire.is_empty());
    let BankPublication::Published {
        transaction: new_transaction,
        extent,
    } = session.stage_counter_banks(&mut history, &pins, stage, &pool.reserver())
    else {
        panic!("actual append did not publish");
    };
    assert_eq!((extent.first, extent.end), (1, 2));
    assert_eq!(history.counter_consumed_end(), 2);
    assert!(new_transaction > old_transaction);
    fixture.command(b'H');
    fixture.token("HOT");
    let hot_max = match collector.observe(read_banked(
        &session,
        &history,
        &pins,
        limits,
        &pool.reserver(),
    )) {
        CounterObservation::Advanced { deltas, .. } => {
            assert_eq!((deltas[0].entered, deltas[0].returned), (0, 0));
            assert_eq!(deltas[0].mode, mode);
            assert_eq!((deltas[0].total_ns, deltas[0].max_ns), (0, 0));
            assert_eq!(deltas[0].buckets.iter().sum::<u64>(), 0);
            assert_eq!(
                (deltas[1].entered, deltas[1].returned, deltas[1].errors),
                (1, 1, 1)
            );
            assert_eq!(deltas[1].rv_counts.get(&0x1_0000_0204), Some(&1));
            assert_eq!(deltas[1].mode, mode);
            assert_eq!(
                deltas[1].total_ns, deltas[1].max_ns,
                "a single completion carries one span"
            );
            if mode.has_histogram() {
                assert_eq!(deltas[1].buckets.iter().sum::<u64>(), 1);
            } else {
                assert_eq!(deltas[1].buckets.iter().sum::<u64>(), 0);
            }
            deltas[1].max_ns
        }
        other => panic!("actual new hot bank was not collected: {other:?}"),
    };
    fixture.command(b'R');
    fixture.token("DONE");
    assert!(fixture.0.wait().unwrap().success());
    let (old_total, old_max, old_buckets) = match collector.observe(read_banked(
        &session,
        &history,
        &pins,
        limits,
        &pool.reserver(),
    )) {
        CounterObservation::Advanced { deltas, .. } => {
            assert_eq!(
                (deltas[0].entered, deltas[0].returned, deltas[0].errors),
                (0, 1, 0)
            );
            assert_eq!(deltas[0].rv_counts.get(&0x204), Some(&1));
            assert_eq!(deltas[0].mode, mode);
            assert_eq!(
                deltas[0].total_ns, deltas[0].max_ns,
                "the held call contributes one span"
            );
            if mode.has_timing() {
                assert!(
                    deltas[0].total_ns > 0 && deltas[0].max_ns > 0,
                    "the held call spans the append"
                );
            } else {
                assert_eq!((deltas[0].total_ns, deltas[0].max_ns), (0, 0));
            }
            let old_buckets = if mode.has_histogram() {
                assert_eq!(deltas[0].buckets.iter().sum::<u64>(), 1);
                1
            } else {
                assert_eq!(deltas[0].buckets.iter().sum::<u64>(), 0);
                0
            };
            assert_eq!((deltas[1].entered, deltas[1].returned), (0, 0));
            assert_eq!(deltas[1].mode, mode);
            assert_eq!(deltas[1].total_ns, 0);
            assert_eq!(
                deltas[1].max_ns, hot_max,
                "the cumulative hot max survives the final observation"
            );
            assert_eq!(deltas[1].buckets.iter().sum::<u64>(), 0);
            (deltas[0].total_ns, deltas[0].max_ns, old_buckets)
        }
        other => panic!("old-bank return did not survive the new transaction: {other:?}"),
    };
    eprintln!(
        "{}_OLD_RETURN_SURVIVED total_ns={old_total} max_ns={old_max} buckets={old_buckets}",
        mode.name().to_uppercase(),
    );
    session.stop_gate().request_stop();
    session
        .detach_producers_driven(|| false, &mut Vec::new())
        .unwrap();
    assert!(session.producers_detached());
    assert!(session.stop_gate().quiescent());
    let starts: aya::maps::HashMap<_, StartKey, CallStart> =
        aya::maps::HashMap::try_from(session.ebpf.map_for_test("START").unwrap()).unwrap();
    assert!(starts.keys().next().is_none());
    let owner =
        Array::<_, ThreadOwnerControl>::try_from(session.ebpf.map_for_test("OWNER_CTL").unwrap())
            .unwrap()
            .get(&0, 0)
            .unwrap();
    assert_eq!(
        (owner.outstanding, owner.poison, owner.abandoned_start),
        (0, 0, 0)
    );
    // No quiet optional NULL is counted as settlement; the actual old
    // START, full64 RV, both return credits and native cleanup were read.
    drop(collector);
    drop(session);
    assert_eq!(
        pool.snapshot().charged_bytes,
        SEMANTIC_TRANSITION_SCRATCH,
        "actual native owners and collected storage refund only after drop"
    );
}

#[test]
#[ignore = "requires explicitly prebuilt LP64 counter-banks fixtures and authorized native attach"]
fn counter_bank_session_old_return_survives_append_lp64() {
    if env!("P11SCOPE_COUNTER_OBJECTS_ENABLED") != "1" {
        crate::attach::counter_banks::assert_counter_build_omitted_twin(
            "metrics::counter_reader::tests::counter_bank_session_old_return_survives_append_lp64",
        );
        return;
    }
    old_return_survives_append_with_mode(CounterMode::Counts);
}

#[test]
#[ignore = "requires explicitly prebuilt LP64 counter-banks fixtures, validated timestamps and latency format2 objects, and authorized native attach; runs a counts-null twin first"]
fn counter_bank_session_timing_old_return_survives_append_lp64() {
    if env!("P11SCOPE_COUNTER_OBJECTS_ENABLED") != "1" {
        crate::attach::counter_banks::assert_counter_build_omitted_twin(
            "metrics::counter_reader::tests::counter_bank_session_timing_old_return_survives_append_lp64",
        );
        return;
    }
    for mode in [
        CounterMode::Counts,
        CounterMode::Timestamps,
        CounterMode::Latency,
    ] {
        old_return_survives_append_with_mode(mode);
    }
}

const GROWTH_ENDPOINTS: usize = 8192;
const GROWTH_RVS: [u64; 3] = [0, 0x204, 0x1_0000_0204];

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
struct GrowthLedgerRow {
    entered: u64,
    returned: u64,
    errors: u64,
    rvs: [u64; 3],
    other: u64,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct GrowthHotRange {
    index: usize,
    first: u64,
    count: u64,
    completed: u64,
}

#[derive(Clone, Debug, PartialEq, Eq)]
struct GrowthLedger {
    rows: Vec<GrowthLedgerRow>,
    hot: Option<GrowthHotRange>,
    /// (index, rv) keys the kernel refused to store because the
    /// single pinned-CPU RV pool copy was already full. Oracle-only
    /// metadata: the fixture ledger never carries it, so row
    /// equality against the fixture stays on the rows themselves.
    refused_keys: Vec<(usize, u64)>,
}

impl GrowthLedger {
    fn empty() -> Self {
        Self {
            rows: vec![GrowthLedgerRow::default(); GROWTH_ENDPOINTS],
            hot: None,
            refused_keys: Vec::new(),
        }
    }

    fn call(&mut self, index: usize, rv: u64) {
        let row = &mut self.rows[index];
        row.entered += 1;
        row.returned += 1;
        row.errors += u64::from(rv != 0 && rv != 0x204);
        if let Some(kind) = GROWTH_RVS.iter().position(|&known| known == rv) {
            row.rvs[kind] += 1;
        } else {
            row.other += 1;
        }
    }

    fn totals(&self) -> [u64; 3] {
        self.rows.iter().fold([0u64; 3], |totals, row| {
            [
                totals[0].checked_add(row.entered).unwrap(),
                totals[1].checked_add(row.returned).unwrap(),
                totals[2].checked_add(row.errors).unwrap(),
            ]
        })
    }

    fn rv_counts(&self, index: usize) -> BTreeMap<u64, u64> {
        let row = self.rows[index];
        let mut result: BTreeMap<_, _> = GROWTH_RVS
            .into_iter()
            .zip(row.rvs)
            .filter(|(_, count)| *count != 0)
            .collect();
        if let Some(hot) = self.hot.filter(|hot| hot.index == index) {
            assert_eq!(hot.count, hot.completed);
            assert_eq!(row.other, hot.completed);
            for ordinal in 0..hot.completed {
                let rv = hot.first.checked_add(ordinal).unwrap();
                assert!(!GROWTH_RVS.contains(&rv));
                assert!(result.insert(rv, 1).is_none());
            }
        } else {
            assert_eq!(row.other, 0);
        }
        result
    }
}

// The limit on one wait for an owned fixture: a barrier line, a WHOLE command or
// ledger, the child's exit. It only guards against a hang; no cell states a
// speed. In a nested 7.4 guest 8,192 calls through the placed probes took 0.34 s
// in one pass and 9 to 38 s in others, and 65,537 calls 41 to 61 s (else about
// 3 s): the guest CPU loses that time below the guest, and a busy or shared
// machine can do the same to any step.
const FIXTURE_STEP_BUDGET: std::time::Duration = std::time::Duration::from_secs(300);
// The limit on a whole growth case, also only against a hang. Producer close
// shares it.
const GROWTH_CASE_BUDGET: std::time::Duration = std::time::Duration::from_secs(600);
// Singles teardown closes every link serially (about 50 ms each on the
// 6.6 guest and the 7.0 host): correct and finite, not fast. Its case
// budget adds a per-link close allowance at twice that rate.
const GROWTH_SINGLES_CLOSE_PER_LINK: std::time::Duration =
    std::time::Duration::from_millis(100);

fn growth_reap_until(
    child: &mut std::process::Child,
    deadline: std::time::Instant,
) -> std::io::Result<Option<std::process::ExitStatus>> {
    loop {
        match child.try_wait() {
            Ok(Some(status)) => return Ok(Some(status)),
            Err(error) if error.kind() == std::io::ErrorKind::Interrupted => {}
            Err(error) => return Err(error),
            Ok(None) => {}
        }
        let remaining = deadline.saturating_duration_since(std::time::Instant::now());
        if remaining.is_zero() {
            return Ok(None);
        }
        std::thread::sleep(remaining.min(std::time::Duration::from_millis(10)));
    }
}

/// Lowest soft RLIMIT_NOFILE a growth run stages under: two retained
/// links per endpoint, plus one worst fresh-extent charge and slack for
/// session maps, fixtures and pipes. Small hosts (soft 1024) refuse the
/// first 512-endpoint stage without it (1026 > 1024); the product check
/// is correct, so the cell provides the OS budget it stages against.
fn growth_fd_soft_floor(final_count: usize) -> u64 {
    // Two retained links per endpoint, plus one worst fresh-extent
    // charge (512 endpoints: 512 * 2 links + 1 bank + 1 transient) and
    // slack for session maps, fixtures and pipes.
    (2 * final_count as u64) + 4096
}

fn ensure_fd_budget_with(
    need: u64,
    get: impl FnOnce() -> std::io::Result<(u64, u64)>,
    set: impl FnOnce(u64, u64) -> std::io::Result<()>,
) -> std::io::Result<()> {
    let (soft, hard) = get()?;
    if soft >= need {
        return Ok(());
    }
    if hard >= need {
        return set(need, hard);
    }
    set(need, need)
}

// rlim_t is 32-bit on ia32, so the u64 cast is needed off LP64.
#[allow(clippy::unnecessary_cast)]
fn ensure_growth_fd_budget(final_count: usize) -> crate::test_support::isolation::FdLimitGuard {
    let need = growth_fd_soft_floor(final_count);
    crate::test_support::isolation::FdLimitGuard::raise_soft_to_at_least(need as libc::rlim_t)
}

struct GrowthDriver {
    child: std::process::Child,
    output: std::process::ChildStdout,
    buffered: std::collections::VecDeque<u8>,
    operation_deadline: std::time::Instant,
}

impl Drop for GrowthDriver {
    fn drop(&mut self) {
        let pid = self.child.id();
        let cleanup = match self.child.try_wait() {
            Ok(Some(_)) => return,
            Ok(None) => {
                let _ = self.child.kill();
                growth_reap_until(
                    &mut self.child,
                    std::time::Instant::now() + FIXTURE_STEP_BUDGET,
                )
            }
            Err(error) => Err(error),
        };
        if !matches!(cleanup, Ok(Some(_))) {
            eprintln!(
                "owned Counts growth fixture PID {pid} remains pending after bounded kill/reap; cleanup unproved: {cleanup:?}"
            );
            if !std::thread::panicking() {
                panic!("owned Counts growth fixture PID {pid} cleanup unproved");
            }
        }
    }
}
