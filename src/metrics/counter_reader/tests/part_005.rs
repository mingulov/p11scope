
impl NativeGrowthRun {
    fn new_with_backend_and_mode(
        final_count: usize,
        case_deadline: std::time::Instant,
        backend: crate::attach::AttachBackend,
        mode: CounterMode,
    ) -> Self {
        use crate::attach::counter_banks::{BankPublication, BankReservation};
        use sha2::Digest;
        use std::io::Read;
        use std::os::unix::fs::MetadataExt;
        use std::path::PathBuf;
        assert!(matches!(final_count, 513 | 8192));
        assert_eq!(env!("P11SCOPE_COUNTER_OBJECTS_ENABLED"), "1");
        assert_eq!(
            env!("P11SCOPE_COUNTER_OBJECTS_OUTPUTS"),
            "counts-bank-growth-v2,timestamps-bank-growth-v2,latency-bank-growth-v2"
        );
        let fd_limit = ensure_growth_fd_budget(final_count);
        let provider = PathBuf::from(
            std::env::var_os("P11SCOPE_COUNTER_GROWTH_FIXTURE_PROVIDER")
                .expect("prebuild counter-bank-growth.c with -DCOUNTER_BANK_GROWTH_PROVIDER"),
        );
        let workload = PathBuf::from(
            std::env::var_os("P11SCOPE_COUNTER_GROWTH_FIXTURE_WORKLOAD")
                .expect("prebuild counter-bank-growth.c's LP64 dlopen/pthread driver"),
        );
        let mut file = std::fs::File::open(&provider).unwrap();
        let elf = scopekit_elf::ElfSnapshot::read(&file).unwrap();
        assert_eq!(elf.abi(), scopekit_elf::ElfAbi::Lp64);
        // One batch symbol walk/index, rather than 8192 defined_symbol parses.
        let wanted: Vec<_> = (0..GROWTH_ENDPOINTS)
            .map(|i| format!("counter_bank_growth_e{i:04x}"))
            .collect();
        let borrowed: Vec<_> = wanted.iter().map(String::as_str).collect();
        let mut index = elf.exports_matching(&borrowed).unwrap();
        index.sort_unstable_by(|a, b| a.0.cmp(&b.0));
        assert_eq!(index.len(), GROWTH_ENDPOINTS);
        let mut offsets = Vec::with_capacity(GROWTH_ENDPOINTS);
        for ((name, offset), wanted) in index.iter().zip(&wanted) {
            assert_eq!(name, wanted);
            assert!(elf.is_executable_offset(*offset));
            offsets.push(*offset);
        }
        let mut unique = offsets.clone();
        unique.sort_unstable();
        assert!(
            unique.windows(2).all(|pair| pair[0] != pair[1]),
            "8192 real distinct physical endpoints are required"
        );
        // This source-defined LOCAL FUNC is a separate real executable body,
        // never a fabricated offset, an alias, or an extra accepted link.
        let extra_offset = elf
            .defined_symbol("endpoint_body")
            .unwrap()
            .expect("provider's actual endpoint_body FUNC")
            .file_offset;
        assert!(elf.is_executable_offset(extra_offset));
        assert!(unique.binary_search(&extra_offset).is_err());
        let mut bytes = Vec::new();
        file.read_to_end(&mut bytes).unwrap();
        let digest = scopekit_heldfile::hex(&sha2::Sha256::digest(&bytes));
        let pins = crate::discovery::identity::test_fixture::real_scan_pin(
            &provider, None, 1, &digest,
        );
        let object = pins.pinned().next().unwrap().id;
        let selected = file.metadata().unwrap();
        let pinned = pins.file_for(object).unwrap().metadata().unwrap();
        assert_eq!(
            (selected.dev(), selected.ino()),
            (pinned.dev(), pinned.ino())
        );
        let slots: Vec<_> = offsets
            .into_iter()
            .enumerate()
            .map(|(i, offset)| {
                let mut target = slot(i as u32, 0);
                target.object = object;
                target.object_path = provider.to_string_lossy().into_owned();
                target.file_offset = offset;
                target.names = vec![wanted[i].clone()];
                target.aliased = false;
                target
            })
            .collect();
        let mut extra = slots[0].clone();
        extra.file_offset = extra_offset;
        extra.names = vec!["endpoint_body".into()];
        let fixture = GrowthDriver::spawn(&workload, &provider);
        let policy = crate::plan::AdmissionPolicy::counters(
            crate::capacity::CounterBudget::new(8192).unwrap(),
        );
        let mut history =
            AttachPlan::from_slots_with_policy(slots[..512].to_vec(), policy).unwrap();
        let cpus = aya::util::nr_cpus().unwrap();
        let pool = SemanticResourcePool::reference_limit(2 * 1024 * 1024 * 1024);
        let base = BankReservation {
            retained_bytes: 128 * 1024 * 1024,
            transient_bytes: 64 * 1024 * 1024,
            metadata_bytes: 32 * 1024 * 1024,
            file_descriptors: cpus.checked_mul(4).unwrap() + 512,
        };
        // Caller envelopes only: no OS limit is changed. Resource admission
        // is a separate controller gate before this ignored cell can run.
        let stage = stage_envelope_for_range(
            mode,
            cpus,
            &slots,
            provider_copy_charge(&pins, &slots),
            backend == crate::attach::AttachBackend::Multi,
        );
        // Embedded bytes, never staged OUT_DIR files: privileged cells
        // also run from a delivered binary (CI shards, Fedora live
        // hosts), where the build directory does not exist.
        let artifact = crate::attach::counter_banks::counter_object_for_mode(mode);
        let scope = crate::attach::Scope::Pid(fixture.child.id());
        let mut session = match backend {
            crate::attach::AttachBackend::Singles => {
                Session::prepare_counter_banks(&scope, artifact, base, &pool.reserver())
            }
            crate::attach::AttachBackend::Multi => Session::prepare_counter_banks_with_backend(
                &scope,
                artifact,
                base,
                &pool.reserver(),
                backend,
            ),
        }
        .unwrap();
        assert_native_growth_backend(&session, backend, false);
        let publication =
            session.stage_counter_banks(&mut history, &pins, stage, &pool.reserver());
        assert!(
            matches!(
                publication,
                BankPublication::Published {
                    extent: crate::attach::counter_banks::BankExtent { first: 0, end: 512 },
                    ..
                }
            ),
            "first growth publication: {publication:?}"
        );
        assert_native_growth_backend(&session, backend, true);
        let limits = CounterLimits {
            rows: final_count,
            rv_keys: 65536,
        };
        let mut run = Self {
            _fd_limit: fd_limit,
            fixture,
            session,
            collector: CounterCollector::new(limits, pool.reserver()),
            pins,
            slots,
            extra,
            history,
            pool,
            limits,
            stage,
            expected: GrowthLedger::empty(),
            previous: None,
            case_deadline,
            case_budget: growth_case_budget(backend, final_count),
            mode,
        };
        run.checkpoint();
        run
    }

    fn checkpoint(&mut self) {
        let actual = self.fixture.ledger();
        assert_eq!(
            actual.hot, self.expected.hot,
            "independent hot-RV completion"
        );
        assert_eq!(
            actual.totals(),
            self.expected.totals(),
            "independent completion totals"
        );
        for (index, (actual, expected)) in
            actual.rows.iter().zip(&self.expected.rows).enumerate()
        {
            assert_eq!(actual, expected, "independent driver row {index}");
        }
        self.sample();
    }

    fn sample(&mut self) {
        let count = self.history.slots.len();
        assert!(
            self.expected.rows[count..]
                .iter()
                .all(|row| *row == GrowthLedgerRow::default())
        );
        let read = read_banked(
            &self.session,
            &self.history,
            &self.pins,
            self.limits,
            &self.pool.reserver(),
        )
        .unwrap();
        {
            let view = read.view();
            assert_eq!(view.health, CounterHealth::default());
            assert_eq!(view.kernel, KernelEvidence::default());
            let rows = view.rows.unwrap();
            assert_eq!(rows.len(), count);
            let mut totals = [0u64; 3];
            for (index, row) in rows.iter().enumerate() {
                let actual = row.view();
                let expected = self.expected.rows[index];
                assert_eq!(actual.slot as usize, index);
                assert_eq!(
                    actual.target,
                    AttachKey {
                        object: self.history.slots[index].object,
                        file_offset: self.history.slots[index].file_offset
                    }
                );
                assert_eq!(
                    (actual.entered, actual.returned, actual.errors),
                    (expected.entered, expected.returned, expected.errors),
                    "native cumulative row {index}"
                );
                assert_eq!(
                    *actual.rv_counts,
                    self.expected.rv_counts(index),
                    "full64 native RV row {index}"
                );
                match self.mode {
                    CounterMode::Counts => {
                        assert_eq!((actual.total_ns, actual.max_ns), (0, 0));
                        assert!(actual.buckets.iter().all(|&value| value == 0));
                    }
                    CounterMode::Timestamps => {
                        assert!(
                            actual.total_ns >= actual.max_ns,
                            "native cumulative timing row {index}"
                        );
                        assert!(actual.buckets.iter().all(|&value| value == 0));
                    }
                    CounterMode::Latency => {
                        assert!(
                            actual.total_ns >= actual.max_ns,
                            "native cumulative timing row {index}"
                        );
                        assert_eq!(
                            actual.buckets.iter().sum::<u64>(),
                            actual.returned,
                            "each native completion lands in exactly one bucket, row {index}"
                        );
                    }
                }
                totals[0] += actual.entered;
                totals[1] += actual.returned;
                totals[2] += actual.errors;
            }
            assert_eq!(totals, self.expected.totals());
        }
        let observation = self.collector.observe(Ok(read));
        if let Some(previous) = &self.previous {
            let CounterObservation::Advanced { deltas, .. } = observation else {
                panic!("complete actual growth collection: {observation:?}");
            };
            assert_eq!(deltas.len(), count);
            for (index, delta) in deltas.iter().enumerate() {
                let before = previous.rows[index];
                let after = self.expected.rows[index];
                assert_eq!(delta.slot as usize, index);
                assert_eq!(
                    (delta.entered, delta.returned, delta.errors),
                    (
                        after.entered - before.entered,
                        after.returned - before.returned,
                        after.errors - before.errors
                    ),
                    "native delta row {index}"
                );
                let old_rvs = previous.rv_counts(index);
                let expected_rvs: BTreeMap<_, _> = self
                    .expected
                    .rv_counts(index)
                    .into_iter()
                    .filter_map(|(rv, now)| {
                        let difference = now - old_rvs.get(&rv).copied().unwrap_or(0);
                        (difference != 0).then_some((rv, difference))
                    })
                    .collect();
                assert_eq!(delta.rv_counts, expected_rvs, "full64 delta row {index}");
            }
        } else {
            assert_eq!(observation, CounterObservation::Initial);
        }
        self.previous = Some(self.expected.clone());
        eprintln!(
            "{}_GROWTH_CHECKPOINT published={count} totals={:?}",
            self.mode.name().to_uppercase(),
            self.expected.totals()
        );
    }

    fn held_start(&self) -> (u64, u32, u64) {
        let starts: aya::maps::HashMap<_, StartKey, CallStart> =
            aya::maps::HashMap::try_from(self.session.ebpf.map_for_test("START").unwrap()).unwrap();
        let keys: Vec<_> = starts.keys().take(2).collect::<Result<_, _>>().unwrap();
        assert_eq!(keys.len(), 1, "one actual old START must remain held");
        assert_eq!((keys[0].slot, keys[0]._pad), (0, 0));
        let start = starts.get(&keys[0], 0).unwrap();
        assert_eq!(start.object_required, 0);
        if self.mode.has_timing() {
            assert_ne!(start.ts_ns, 0, "a timing START holds the entry clock");
        } else {
            assert_eq!(start.ts_ns, 0);
        }
        (keys[0].pid_tgid, keys[0].slot, start.slot_id)
    }

    fn assert_held_timing(&self) {
        // The row-0 call was held from START to RELEASE across the whole
        // run: its single completion carries a multi-syscall span on the
        // nanosecond clock, so cumulative total and max are both live.
        let read = read_banked(
            &self.session,
            &self.history,
            &self.pins,
            self.limits,
            &self.pool.reserver(),
        )
        .unwrap();
        let view = read.view();
        assert_eq!(view.mode, self.mode);
        let rows = view.rows.unwrap();
        let first = rows[0].view();
        assert_eq!(first.slot, 0);
        assert!(first.entered > 0 && first.returned > 0);
        assert!(
            first.total_ns > 0 && first.max_ns > 0,
            "the whole-run held call carries live timing"
        );
        if self.mode.has_histogram() {
            assert_eq!(
                first.buckets.iter().sum::<u64>(),
                first.returned,
                "every row-0 completion lands in exactly one bucket"
            );
        }
    }

    fn bank_ids(&self) -> Vec<u32> {
        let view = self
            .session
            .counter_bank_view(&self.history, &self.pins, &self.pool.reserver())
            .unwrap();
        (0..self.history.slots.len())
            .step_by(512)
            .map(|index| {
                let (map, cell) = view.bank_cell(index as u32).unwrap();
                let shape = crate::bpf_maps::Shape::from(map);
                assert_eq!(shape.variant(), crate::bpf_maps::Variant::PerCpuArray);
                assert_eq!(cell, 0);
                shape.id().unwrap()
            })
            .collect()
    }

    fn grow(&mut self, end: usize) {
        let first = self.history.slots.len();
        let ids = self.bank_ids();
        let candidate = AttachPlan::from_slots_with_policy(
            self.slots[..end].to_vec(),
            self.history.admission_policy(),
        )
        .unwrap();
        let delta = self.history.extend_exact(candidate).unwrap();
        assert_eq!(delta.new.len(), end - first);
        assert!(delta.retire.is_empty() && delta.replace.is_empty());
        let publication = self.session.stage_counter_banks(
            &mut self.history,
            &self.pins,
            self.stage,
            &self.pool.reserver(),
        );
        assert_growth_published(publication, first as u32, end as u32);
        assert_eq!(self.history.counter_consumed_end() as usize, end);
        let after = self.bank_ids();
        assert_eq!(after[..ids.len()], ids);
        assert_eq!(
            after
                .iter()
                .copied()
                .collect::<std::collections::BTreeSet<_>>()
                .len(),
            after.len()
        );
    }

    fn step(&mut self, index: usize) {
        let rv = GROWTH_RVS[index % 3];
        self.fixture.command(&format!("STEP {index}"));
        self.fixture.expect(&format!("STEP {index} {rv:016x}"));
        self.expected.call(index, rv);
        self.checkpoint();
    }

    fn refuse_n_plus_one(&mut self) {
        assert_eq!(self.history.slots.len(), GROWTH_ENDPOINTS);
        let before = self.history.clone();
        let ids = self.bank_ids();
        let charge = self.pool.snapshot().charged_bytes;
        // One real new physical helper plus 8192 retained original cells is
        // a lifetime demand of 8193 even if the fresh snapshot lists only it.
        let candidate = AttachPlan::from_slots_with_policy(
            vec![self.extra.clone()],
            self.history.admission_policy(),
        )
        .unwrap();
        let error = self.history.extend_exact(candidate).unwrap_err();
        assert!(
            error.contains("8193") && error.contains("8192") && error.contains("counter"),
            "{error}"
        );
        assert!(
            self.history == before,
            "N+1 refusal is atomic before native work"
        );
        assert_eq!(self.history.counter_consumed_end(), 8192);
        assert_eq!(self.pool.snapshot().charged_bytes, charge);
        assert_eq!(self.bank_ids(), ids);
        self.checkpoint();
    }

    fn finish(mut self) {
        self.fixture.command("RELEASE");
        self.fixture.expect("RELEASED 0 0000000000000204");
        self.expected.rows[0].returned += 1;
        self.expected.rows[0].rvs[1] += 1;
        self.checkpoint();
        let count = self.history.slots.len();
        assert!(
            self.expected.rows[..count]
                .iter()
                .all(|row| row.entered > 0 && row.returned > 0)
        );
        self.fixture.command("QUIT");
        self.fixture.expect(&format!("DONE {count}"));
        self.fixture.wait_after_done();
        self.sample(); // No extra credit or hidden health failure on driver exit.
        if self.mode.has_timing() {
            self.assert_held_timing();
        }
        self.session.stop_gate().request_stop();
        // Normal stop uses only what remains of the original whole-case
        // budget. Driver commands/reap retain their separate 5s bounds.
        let case_deadline = self.case_deadline;
        let mut progress = Vec::new();
        self.session
            .detach_producers_driven(
                || std::time::Instant::now() >= case_deadline,
                &mut progress,
            )
            .unwrap_or_else(|error| {
                panic!(
                    "producer close failed or exceeded the original case deadline; cleanup unproved: {error:#}\ncleanup progress:\n{}",
                    String::from_utf8_lossy(&progress)
                )
            });
        assert!(self.session.producers_detached() && self.session.stop_gate().quiescent());
        let starts: aya::maps::HashMap<_, StartKey, CallStart> =
            aya::maps::HashMap::try_from(self.session.ebpf.map_for_test("START").unwrap()).unwrap();
        assert!(starts.keys().next().is_none());
        let owner = Array::<_, ThreadOwnerControl>::try_from(
            self.session.ebpf.map_for_test("OWNER_CTL").unwrap(),
        )
        .unwrap()
        .get(&0, 0)
        .unwrap();
        assert_eq!(
            (owner.outstanding, owner.poison, owner.abandoned_start),
            (0, 0, 0)
        );
        let banks = self.bank_ids().len();
        eprintln!(
            "{}_GROWTH_POPULATION allocated={count} published={count} exercised={count} banks={banks} ledger_completed={}",
            self.mode.name().to_uppercase(),
            self.expected.totals()[1]
        );
        drop(self.collector);
        drop(self.session);
        assert_eq!(
            self.pool.snapshot().charged_bytes,
            SEMANTIC_TRANSITION_SCRATCH
        );
        let started = self
            .case_deadline
            .checked_sub(self.case_budget)
            .expect("case deadline follows its budget");
        let elapsed = std::time::Instant::now().saturating_duration_since(started);
        assert!(
            std::time::Instant::now() < self.case_deadline,
            "native growth case exceeded its original {:?} budget after {elapsed:?}",
            self.case_budget
        );
    }
}

fn native_growth_population(final_count: usize) {
    native_growth_population_with_backend(final_count, crate::attach::AttachBackend::Singles);
}

fn native_growth_population_with_backend(
    final_count: usize,
    backend: crate::attach::AttachBackend,
) {
    native_growth_population_with_backend_and_mode(final_count, backend, CounterMode::Counts);
}

/// Whole-case budget for a growth cell. Singles teardown closes every
/// link serially, so its budget adds a per-link close allowance to the
/// case budget. Multi adds the limit of the one long step its 8,192 cell has.
fn growth_case_budget(
    backend: crate::attach::AttachBackend,
    final_count: usize,
) -> std::time::Duration {
    match backend {
        crate::attach::AttachBackend::Singles => {
            // Two links per endpoint plus the bank, keepalive and lifecycle links.
            let links = u32::try_from(2 * final_count + 3).expect("growth link count fits u32");
            GROWTH_CASE_BUDGET + GROWTH_SINGLES_CLOSE_PER_LINK * links
        }
        crate::attach::AttachBackend::Multi if final_count >= GROWTH_ENDPOINTS => {
            GROWTH_CASE_BUDGET + GROWTH_BULK_STEP_BUDGET
        }
        crate::attach::AttachBackend::Multi => GROWTH_CASE_BUDGET,
    }
}

#[test]
fn growth_case_budget_derives_singles_deadline_from_links() {
    use crate::attach::AttachBackend;
    use std::time::Duration;
    // Singles: the 60 s case budget plus 100 ms per link (two per
    // endpoint plus the bank, keepalive and lifecycle links).
    assert_eq!(
        growth_case_budget(AttachBackend::Singles, 513),
        Duration::from_secs(60) + Duration::from_millis(100) * 1029
    );
    assert_eq!(
        growth_case_budget(AttachBackend::Singles, 8192),
        Duration::from_secs(60) + Duration::from_millis(100) * 16387
    );
    // Multi: the flat 60 s, plus 300 s where one step makes 8,192 calls.
    assert_eq!(
        growth_case_budget(AttachBackend::Multi, 513),
        Duration::from_secs(60)
    );
    assert_eq!(
        growth_case_budget(AttachBackend::Multi, 8192),
        Duration::from_secs(360)
    );
}

fn native_growth_population_with_backend_and_mode(
    final_count: usize,
    backend: crate::attach::AttachBackend,
    mode: CounterMode,
) {
    let budget = growth_case_budget(backend, final_count);
    let case_deadline = std::time::Instant::now() + budget;
    let mut run =
        NativeGrowthRun::new_with_backend_and_mode(final_count, case_deadline, backend, mode);
    run.fixture.command("START");
    run.fixture.expect("HELD 0");
    run.expected.rows[0].entered += 1;
    let held = run.held_start();
    run.checkpoint();
    run.step(511);
    run.grow(513);
    assert_native_growth_backend(&run.session, backend, true);
    assert_eq!(run.held_start(), held);
    run.checkpoint();
    run.step(512);
    if final_count == GROWTH_ENDPOINTS {
        run.grow(GROWTH_ENDPOINTS);
        assert_native_growth_backend(&run.session, backend, true);
        assert_eq!(run.held_start(), held);
        run.checkpoint();
        run.step(8191);
        assert_eq!(run.bank_ids().len(), 16);
    } else {
        assert_eq!(run.bank_ids().len(), 2);
    }
    run.fixture
        .calls_command(&format!("RUN 0 {final_count}"), final_count);
    run.fixture.expect(&format!("RAN 0 {final_count}"));
    for index in 0..final_count {
        run.expected.call(index, GROWTH_RVS[index % 3]);
    }
    run.checkpoint();
    // A three-value full64 range is useful traffic, not RV/START exhaustion.
    let index = final_count - 1;
    let first = 0x2_0000_0204;
    run.fixture
        .command(&format!("HOT_RV {index} {first:016x} 3"));
    run.fixture
        .expect(&format!("HOT_RV {index} {first:016x} 3"));
    for rv in first..first + 3 {
        run.expected.call(index, rv);
    }
    run.expected.hot = Some(GrowthHotRange {
        index,
        first,
        count: 3,
        completed: 3,
    });
    assert_eq!(run.held_start(), held);
    run.checkpoint();
    if final_count == GROWTH_ENDPOINTS {
        run.refuse_n_plus_one();
    }
    run.finish();
}

#[test]
fn counter_growth_helper_deadlines_refuse_incomplete_cleanup() {
    use std::process::{Command, Stdio};
    use std::time::Instant;
    let child = Command::new("/bin/sh")
        .args(["-c", "printf 'READY 1 8192\n'; IFS= read -r unused"])
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .die_with_parent()
        .spawn()
        .unwrap();
    let mut fixture = GrowthDriver::from_child(child);
    // A whole-operation deadline expires even with a buffered ledger row;
    // another line must not acquire a fresh five-second allowance.
    fixture.buffered.extend(b"ROW 0 0 0 0 0 0 0 0\n");
    fixture.operation_deadline = Instant::now();
    assert!(std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| fixture.line())).is_err());
    fixture.operation_deadline = Instant::now() + GROWTH_OPERATION_BUDGET;
    fixture.expect("ROW 0 0 0 0 0 0 0 0");
    assert!(
        growth_reap_until(&mut fixture.child, Instant::now())
            .unwrap()
            .is_none(),
        "a pending child is not successful exit proof"
    );
    fixture.child.kill().unwrap();
    assert!(
        growth_reap_until(&mut fixture.child, Instant::now() + GROWTH_OPERATION_BUDGET)
            .unwrap()
            .is_some()
    );
}

#[test]
#[ignore = "requires prebuilt LP64 growth fixtures, selected format2 object, and authorized 513-endpoint native attachment"]
fn counter_bank_session_boundary_511_512_counts_growth_lp64() {
    if env!("P11SCOPE_COUNTER_OBJECTS_ENABLED") != "1" {
        crate::attach::counter_banks::assert_counter_build_omitted_twin(
            "metrics::counter_reader::tests::counter_bank_session_boundary_511_512_counts_growth_lp64",
        );
        return;
    }
    native_growth_population(513);
}

#[test]
#[ignore = "requires prebuilt LP64 growth fixtures, selected format2 object, proven kernel Multi PID filtering, and authorized 513-endpoint native Multi attachment"]
fn counter_bank_session_boundary_511_512_counts_growth_multi_lp64() {
    if env!("P11SCOPE_COUNTER_OBJECTS_ENABLED") != "1" {
        crate::attach::counter_banks::assert_counter_build_omitted_twin(
            "metrics::counter_reader::tests::counter_bank_session_boundary_511_512_counts_growth_multi_lp64",
        );
        return;
    }
    native_growth_population_with_backend(513, crate::attach::AttachBackend::Multi);
}

#[test]
#[ignore = "requires prebuilt LP64 growth fixtures and separate FD/memory/native admission for 8192 distinct endpoints after the boundary pilot"]
fn counter_bank_session_useful_8192_counts_growth_lp64() {
    if env!("P11SCOPE_COUNTER_OBJECTS_ENABLED") != "1" {
        crate::attach::counter_banks::assert_counter_build_omitted_twin(
            "metrics::counter_reader::tests::counter_bank_session_useful_8192_counts_growth_lp64",
        );
        return;
    }
    native_growth_population(8192);
}

#[test]
#[ignore = "requires prebuilt LP64 growth fixtures, selected format2 object, and separate FD/memory/native admission for 8192 distinct endpoints after the qualified Multi513 pilot"]
fn counter_bank_session_useful_8192_counts_growth_multi_lp64() {
    if env!("P11SCOPE_COUNTER_OBJECTS_ENABLED") != "1" {
        crate::attach::counter_banks::assert_counter_build_omitted_twin(
            "metrics::counter_reader::tests::counter_bank_session_useful_8192_counts_growth_multi_lp64",
        );
        return;
    }
    native_growth_population_with_backend(8192, crate::attach::AttachBackend::Multi);
}

/// Growth-fixture parts for Engine-driven counter cells: the same
/// provider, workload, pins and slots the direct-session harness uses,
/// but no Session (the Engine builds it through the start chain).
struct EngineCounterFixture {
    provider: std::path::PathBuf,
    digest: String,
    object: crate::discovery::identity::PinnedObjectId,
    fixture: GrowthDriver,
    pins: crate::discovery::identity::PinnedObjects,
    slots: Vec<Slot>,
    extra: Slot,
}

/// Owned growth fixtures a cell compiles itself: the provider and
/// its dlopen/pthread driver from
/// `tests/fixtures/counter-bank-growth.c`. The tempdir outlives
/// the capture through the owning cell.
struct OwnedGrowthFixtures {
    _dir: tempfile::TempDir,
    provider: std::path::PathBuf,
    workload: std::path::PathBuf,
}

/// Compile the owned growth fixtures with `cc`, as other cells
/// compile theirs: the provider shares the source with
/// `-DCOUNTER_BANK_GROWTH_PROVIDER`, the driver links
/// `-ldl -lpthread`.
fn build_owned_growth_fixtures() -> OwnedGrowthFixtures {
    use std::process::Command;
    let source = std::path::PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .join("tests/fixtures/counter-bank-growth.c");
    assert!(source.is_file(), "growth fixture source is missing");
    let dir = tempfile::tempdir().expect("fixture tempdir");
    let provider = dir.path().join("provider.so");
    let workload = dir.path().join("driver");
    let output = Command::new("cc")
        .args([
            "-std=c11",
            "-O2",
            "-Wall",
            "-Wextra",
            "-Werror",
            "-fPIC",
            "-shared",
            "-DCOUNTER_BANK_GROWTH_PROVIDER",
        ])
        .arg(&source)
        .arg("-o")
        .arg(&provider)
        .output()
        .expect("running cc for the growth provider");
    assert!(
        output.status.success(),
        "growth provider build failed: {}",
        String::from_utf8_lossy(&output.stderr)
    );
    let output = Command::new("cc")
        .args(["-std=c11", "-O2", "-Wall", "-Wextra", "-Werror"])
        .arg(&source)
        .arg("-o")
        .arg(&workload)
        .args(["-ldl", "-lpthread"])
        .output()
        .expect("running cc for the growth driver");
    assert!(
        output.status.success(),
        "growth driver build failed: {}",
        String::from_utf8_lossy(&output.stderr)
    );
    OwnedGrowthFixtures {
        _dir: dir,
        provider,
        workload,
    }
}

fn engine_counter_fixture() -> EngineCounterFixture {
    use std::path::PathBuf;
    let provider = PathBuf::from(
        std::env::var_os("P11SCOPE_COUNTER_GROWTH_FIXTURE_PROVIDER")
            .expect("prebuild counter-bank-growth.c with -DCOUNTER_BANK_GROWTH_PROVIDER"),
    );
    let workload = PathBuf::from(
        std::env::var_os("P11SCOPE_COUNTER_GROWTH_FIXTURE_WORKLOAD")
            .expect("prebuild counter-bank-growth.c's LP64 dlopen/pthread driver"),
    );
    engine_counter_fixture_from(&provider, &workload)
}

/// The Engine-driven counter fixture over explicit provider and
/// workload paths: the same pins, slots and driver the env-based
/// entry builds, for cells that compile their own fixtures.
fn engine_counter_fixture_from(
    provider: &std::path::Path,
    workload: &std::path::Path,
) -> EngineCounterFixture {
    use sha2::Digest;
    use std::io::Read;
    use std::os::unix::fs::MetadataExt;
    assert_eq!(env!("P11SCOPE_COUNTER_OBJECTS_ENABLED"), "1");
    assert_eq!(
        env!("P11SCOPE_COUNTER_OBJECTS_OUTPUTS"),
        "counts-bank-growth-v2,timestamps-bank-growth-v2,latency-bank-growth-v2"
    );
    let mut file = std::fs::File::open(provider).unwrap();
    let elf = scopekit_elf::ElfSnapshot::read(&file).unwrap();
    assert_eq!(elf.abi(), scopekit_elf::ElfAbi::Lp64);
    let wanted: Vec<_> = (0..GROWTH_ENDPOINTS)
        .map(|i| format!("counter_bank_growth_e{i:04x}"))
        .collect();
    let borrowed: Vec<_> = wanted.iter().map(String::as_str).collect();
    let mut index = elf.exports_matching(&borrowed).unwrap();
    index.sort_unstable_by(|a, b| a.0.cmp(&b.0));
    assert_eq!(index.len(), GROWTH_ENDPOINTS);
    let mut offsets = Vec::with_capacity(GROWTH_ENDPOINTS);
    for ((name, offset), wanted) in index.iter().zip(&wanted) {
        assert_eq!(name, wanted);
        assert!(elf.is_executable_offset(*offset));
        offsets.push(*offset);
    }
    let mut unique = offsets.clone();
    unique.sort_unstable();
    assert!(
        unique.windows(2).all(|pair| pair[0] != pair[1]),
        "8192 real distinct physical endpoints are required"
    );
    let extra_offset = elf
        .defined_symbol("endpoint_body")
        .unwrap()
        .expect("provider's actual endpoint_body FUNC")
        .file_offset;
    assert!(elf.is_executable_offset(extra_offset));
    assert!(unique.binary_search(&extra_offset).is_err());
    let mut bytes = Vec::new();
    file.read_to_end(&mut bytes).unwrap();
    let digest = scopekit_heldfile::hex(&sha2::Sha256::digest(&bytes));
    let pins =
        crate::discovery::identity::test_fixture::real_scan_pin(provider, None, 1, &digest);
    let object = pins.pinned().next().unwrap().id;
    let selected = file.metadata().unwrap();
    let pinned = pins.file_for(object).unwrap().metadata().unwrap();
    assert_eq!(
        (selected.dev(), selected.ino()),
        (pinned.dev(), pinned.ino())
    );
    let slots: Vec<_> = offsets
        .into_iter()
        .enumerate()
        .map(|(i, offset)| {
            let mut target = slot(i as u32, 0);
            target.object = object;
            target.object_path = provider.to_string_lossy().into_owned();
            target.file_offset = offset;
            target.names = vec![wanted[i].clone()];
            target.aliased = false;
            target
        })
        .collect();
    let mut extra = slots[0].clone();
    extra.file_offset = extra_offset;
    extra.names = vec!["endpoint_body".into()];
    let fixture = GrowthDriver::spawn(workload, provider);
    EngineCounterFixture {
        provider: provider.to_path_buf(),
        digest,
        object,
        fixture,
        pins,
        slots,
        extra,
    }
}

/// A second pin set over the same provider file for growth candidates;
/// the assigned ID must match the fixture's, or slots would dangle.
fn repin_counter_fixture(
    parts: &EngineCounterFixture,
) -> crate::discovery::identity::PinnedObjects {
    let pins = crate::discovery::identity::test_fixture::real_scan_pin(
        &parts.provider,
        None,
        1,
        &parts.digest,
    );
    assert_eq!(pins.pinned().next().unwrap().id, parts.object);
    pins
}
