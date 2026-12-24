
impl GrowthDriver {
    fn spawn(workload: &std::path::Path, provider: &std::path::Path) -> Self {
        use std::process::{Command, Stdio};
        let child = Command::new(workload)
            .arg(provider)
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::inherit())
            .die_with_parent()
            .spawn()
            .unwrap();
        Self::from_child(child)
    }

    fn from_child(mut child: std::process::Child) -> Self {
        let output = child.stdout.take().unwrap();
        let mut fixture = Self {
            child,
            output,
            buffered: std::collections::VecDeque::new(),
            operation_deadline: std::time::Instant::now() + GROWTH_OPERATION_BUDGET,
        };
        fixture.expect("READY 1 8192");
        fixture
    }

    fn wait_after_done(&mut self) {
        let pid = self.child.id();
        let status = growth_reap_until(
            &mut self.child,
            std::time::Instant::now() + GROWTH_OPERATION_BUDGET,
        )
        .unwrap_or_else(|error| {
            panic!("owned fixture PID {pid} exit read failed; cleanup unproved: {error}")
        })
        .unwrap_or_else(|| {
            panic!("owned fixture PID {pid} failed to exit after DONE; cleanup unproved")
        });
        assert!(
            status.success(),
            "owned fixture PID {pid} failed after DONE: {status}"
        );
    }

    fn line(&mut self) -> String {
        use std::io::Read;
        use std::os::fd::AsRawFd;
        let mut line = Vec::new();
        loop {
            let remaining = self
                .operation_deadline
                .saturating_duration_since(std::time::Instant::now());
            assert!(
                !remaining.is_zero(),
                "owned growth fixture whole-operation deadline expired"
            );
            if let Some(byte) = self.buffered.pop_front() {
                if byte == b'\n' {
                    return String::from_utf8(line).unwrap();
                }
                assert!(byte != 0 && byte != b'\r' && line.len() < 256);
                line.push(byte);
                continue;
            }
            let mut poll = libc::pollfd {
                fd: self.output.as_raw_fd(),
                events: libc::POLLIN,
                revents: 0,
            };
            // SAFETY: one initialized pollfd is live throughout this bounded call.
            let ready = unsafe {
                libc::poll(
                    &mut poll,
                    1,
                    i32::try_from(remaining.as_millis().max(1)).unwrap(),
                )
            };
            if ready < 0
                && std::io::Error::last_os_error().kind() == std::io::ErrorKind::Interrupted
            {
                continue;
            }
            assert!(
                ready > 0,
                "owned growth fixture did not reach its next barrier"
            );
            let mut chunk = [0u8; 4096];
            match self.output.read(&mut chunk) {
                Err(error) if error.kind() == std::io::ErrorKind::Interrupted => continue,
                result => {
                    let count = result.unwrap();
                    assert!(
                        count != 0,
                        "owned growth fixture exited before its next barrier"
                    );
                    self.buffered.extend(&chunk[..count]);
                }
            }
        }
    }

    fn expect(&mut self, expected: &str) {
        assert_eq!(self.line(), expected);
    }

    fn command(&mut self, command: &str) {
        use std::io::Write;
        assert!(command.is_ascii() && command.len() < 79 && !command.contains('\n'));
        self.operation_deadline = std::time::Instant::now() + GROWTH_OPERATION_BUDGET;
        writeln!(self.child.stdin.as_mut().unwrap(), "{command}").unwrap();
    }

    /// A command that makes `calls` calls through the placed probes.
    fn calls_command(&mut self, command: &str, calls: usize) {
        self.command(command);
        if calls >= GROWTH_ENDPOINTS {
            self.operation_deadline = std::time::Instant::now() + GROWTH_BULK_STEP_BUDGET;
        }
    }

    fn ledger(&mut self) -> GrowthLedger {
        self.command("LEDGER");
        self.expect("LEDGER_BEGIN 8192");
        let mut ledger = GrowthLedger::empty();
        for (index, row) in ledger.rows.iter_mut().enumerate() {
            let line = self.line();
            let fields: Vec<_> = line.split_ascii_whitespace().collect();
            assert_eq!(fields.len(), 9);
            assert_eq!(fields[0], "ROW");
            let values: Vec<u64> = fields[1..].iter().map(|s| s.parse().unwrap()).collect();
            assert_eq!(values[0], index as u64);
            *row = GrowthLedgerRow {
                entered: values[1],
                returned: values[2],
                errors: values[3],
                rvs: [values[4], values[5], values[6]],
                other: values[7],
            };
        }
        let mut line = self.line();
        if line.starts_with("HOT_RV_LEDGER ") {
            let fields: Vec<_> = line.split_ascii_whitespace().collect();
            assert_eq!(fields.len(), 5);
            ledger.hot = Some(GrowthHotRange {
                index: fields[1].parse().unwrap(),
                first: u64::from_str_radix(fields[2], 16).unwrap(),
                count: fields[3].parse().unwrap(),
                completed: fields[4].parse().unwrap(),
            });
            line = self.line();
        }
        let fields: Vec<_> = line.split_ascii_whitespace().collect();
        assert_eq!(fields.len(), 4);
        assert_eq!(fields[0], "LEDGER_END");
        let totals: Vec<u64> = fields[1..].iter().map(|s| s.parse().unwrap()).collect();
        assert_eq!(totals, ledger.totals());
        ledger
    }
}

// Native invocation also requires an outer exact-test 60s deadline and
// owned-child kill/reap on failure. Native FD teardown can outlast this
// helper's failure. An outer timeout is FAIL / cleanup unproved, never
// successful qualification or permission to retry.
fn assert_native_growth_backend(
    session: &Session,
    backend: crate::attach::AttachBackend,
    static_attached: bool,
) {
    if backend != crate::attach::AttachBackend::Multi {
        return;
    }
    let evidence = session.attach_backend_evidence();
    assert_eq!(evidence.selection, "multi");
    assert!(evidence.fallback.is_none());
    assert_eq!(evidence.scope_filter, Some("kernel-pid+bpf"));
    assert_eq!(session.static_multi_attached(), static_attached);
}

/// Headroom above the estimated staged requirement on each byte leg
/// of the counter stage envelope. The estimate already runs the real
/// accounting; this covers bound slack and future drift.
const STAGE_HEADROOM: usize = 32 * 1024 * 1024;

/// Cell slot-shape mirror for envelope tests: one provider object, a
/// provider-length path, one caller-named symbol per slot, like the
/// growth and old-return cells build. Identity still comes from pins.
fn envelope_shape_slots(
    count: usize,
    name: impl Fn(usize) -> String,
) -> (
    tempfile::TempDir,
    crate::discovery::identity::PinnedObjects,
    Vec<Slot>,
) {
    use crate::discovery::identity::test_fixture::real_scan_pin;
    use sha2::Digest;
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("counter-growth-provider.so");
    let bytes = b"counter growth provider fixture";
    std::fs::write(&path, bytes).unwrap();
    let digest = scopekit_heldfile::hex(&sha2::Sha256::digest(bytes));
    let pins = real_scan_pin(&path, None, 1, &digest);
    let object = pins.pinned().next().unwrap().id;
    // Same length as the cell provider paths, so the per-slot path
    // charge matches the cells' class.
    let object_path =
        "/home/user/.cache/p11scope-vng/a2dev-ba4a/cells/counter-growth-provider.so".to_owned();
    assert_eq!(object_path.len(), 74);
    let slots = (0..count)
        .map(|i| {
            let mut target = slot(i as u32, 0);
            target.object = object;
            target.object_path = object_path.clone();
            target.file_offset = 0x80 + 16 * i as u64;
            target.names = vec![name(i)];
            target.aliased = false;
            target
        })
        .collect();
    (dir, pins, slots)
}

/// The same provider-copy charge `NativeIo` levies, summed over slots.
fn provider_copy_charge(
    pins: &crate::discovery::identity::PinnedObjects,
    slots: &[Slot],
) -> usize {
    slots
        .iter()
        .try_fold(0usize, |bytes, slot| {
            bytes.checked_add(
                pins.retained_target_copy_allocation_charge(slot.object)?
                    .checked_mul(4)?,
            )
        })
        .expect("fixture provider charges fit")
}

/// The counter cells' stage envelope: the estimated staged requirement
/// over the whole endpoint range — which dominates every smaller stage
/// by construction — plus headroom on each byte leg. The estimator
/// inputs dominate production: every spanned bank, twice the staged
/// positions capacity, the full provider-copy sum, and (Multi) twice
/// the endpoint count for links. FDs need no headroom: the whole-range
/// fresh extent already dominates every stage's charge.
fn stage_envelope_for_range(
    mode: CounterMode,
    cpus: usize,
    slots: &[Slot],
    provider_copies: usize,
    multi: bool,
) -> crate::attach::counter_banks::BankReservation {
    use crate::attach::counter_banks::estimate_counter_stage_reservation;
    let bound = slots.len();
    let required = estimate_counter_stage_reservation(
        mode,
        16,
        512,
        slots,
        0,
        bound as u32,
        2 * bound,
        cpus,
        bound.div_ceil(512),
        provider_copies,
        multi.then_some((2 * bound, 2 * bound)),
    )
    .expect("stage envelope inputs are finite");
    crate::attach::counter_banks::BankReservation {
        retained_bytes: required
            .retained_bytes
            .checked_add(STAGE_HEADROOM)
            .expect("retained stage envelope fits"),
        transient_bytes: required
            .transient_bytes
            .checked_add(STAGE_HEADROOM)
            .expect("transient stage envelope fits"),
        metadata_bytes: required
            .metadata_bytes
            .checked_add(STAGE_HEADROOM)
            .expect("metadata stage envelope fits"),
        file_descriptors: required.file_descriptors,
    }
}

#[test]
fn growth_stage_envelope_covers_real_staged_requirements() {
    use crate::attach::counter_banks::estimate_counter_stage_reservation;
    let (_dir, pins, slots) = envelope_shape_slots(GROWTH_ENDPOINTS, |i| {
        format!("counter_bank_growth_e{i:04x}")
    });
    let provider_all = provider_copy_charge(&pins, &slots);
    // The cells' three true stages: slots staged, fresh extent,
    // pre-stage positions capacity, fresh banks, and (Multi) pre-stage
    // link length/capacity by construction.
    let stages = [
        (512usize, 0u32, 512u32, 0usize, 1usize, (0usize, 0usize)),
        (513, 512, 513, 512, 1, (1024, 1024)),
        (8192, 513, 8192, 513, 14, (1026, 1026)),
    ];
    let mut failures = Vec::new();
    for mode in [
        CounterMode::Counts,
        CounterMode::Timestamps,
        CounterMode::Latency,
    ] {
        for cpus in [12usize, 256] {
            for multi in [false, true] {
                let envelope =
                    stage_envelope_for_range(mode, cpus, &slots, provider_all, multi);
                for (all, first, end, old_capacity, new_banks, links) in stages {
                    let required = estimate_counter_stage_reservation(
                        mode,
                        16,
                        512,
                        &slots[..all],
                        first,
                        end,
                        old_capacity,
                        cpus,
                        new_banks,
                        provider_copy_charge(&pins, &slots[first as usize..end as usize]),
                        multi.then_some(links),
                    )
                    .unwrap();
                    let context =
                        format!("growth {mode:?} P={cpus} multi={multi} stage {first}..{end}");
                    for (field, have, need) in [
                        ("retained", envelope.retained_bytes, required.retained_bytes),
                        (
                            "transient",
                            envelope.transient_bytes,
                            required.transient_bytes,
                        ),
                        ("metadata", envelope.metadata_bytes, required.metadata_bytes),
                        ("fds", envelope.file_descriptors, required.file_descriptors),
                    ] {
                        if have < need {
                            failures.push(format!("{context}: {field} {have} < {need}"));
                        }
                    }
                }
            }
        }
    }
    assert!(
        failures.is_empty(),
        "stage envelope shortfalls:\n{}",
        failures.join("\n")
    );
}

#[test]
fn old_return_stage_envelope_covers_real_staged_requirements() {
    use crate::attach::counter_banks::estimate_counter_stage_reservation;
    let (_dir, pins, slots) = envelope_shape_slots(2, |i| {
        ["counter_bank_old", "counter_bank_hot"][i].to_owned()
    });
    let provider_all = provider_copy_charge(&pins, &slots);
    let stages = [(1usize, 0u32, 1u32, 0usize, 1usize), (2, 1, 2, 1, 0)];
    let mut failures = Vec::new();
    for mode in [
        CounterMode::Counts,
        CounterMode::Timestamps,
        CounterMode::Latency,
    ] {
        for cpus in [12usize, 256] {
            let envelope = stage_envelope_for_range(mode, cpus, &slots, provider_all, false);
            for (all, first, end, old_capacity, new_banks) in stages {
                let required = estimate_counter_stage_reservation(
                    mode,
                    16,
                    512,
                    &slots[..all],
                    first,
                    end,
                    old_capacity,
                    cpus,
                    new_banks,
                    provider_copy_charge(&pins, &slots[first as usize..end as usize]),
                    None,
                )
                .unwrap();
                let context = format!("old-return {mode:?} P={cpus} stage {first}..{end}");
                for (field, have, need) in [
                    ("retained", envelope.retained_bytes, required.retained_bytes),
                    (
                        "transient",
                        envelope.transient_bytes,
                        required.transient_bytes,
                    ),
                    ("metadata", envelope.metadata_bytes, required.metadata_bytes),
                    ("fds", envelope.file_descriptors, required.file_descriptors),
                ] {
                    if have < need {
                        failures.push(format!("{context}: {field} {have} < {need}"));
                    }
                }
            }
        }
    }
    assert!(
        failures.is_empty(),
        "stage envelope shortfalls:\n{}",
        failures.join("\n")
    );
}

#[test]
fn stage_reservation_check_refuses_below_requirement() {
    use crate::attach::counter_banks::{
        BankRefusal, BankReservation, check_counter_stage_reservation,
        estimate_counter_stage_reservation,
    };
    let (_dir, pins, slots) = envelope_shape_slots(GROWTH_ENDPOINTS, |i| {
        format!("counter_bank_growth_e{i:04x}")
    });
    // A real requirement (the first RED row: counts at P=12, final growth stage).
    let required = estimate_counter_stage_reservation(
        CounterMode::Counts,
        16,
        512,
        &slots,
        513,
        8192,
        513,
        12,
        14,
        provider_copy_charge(&pins, &slots[513..]),
        None,
    )
    .unwrap();
    let need = (
        required.retained_bytes,
        required.transient_bytes,
        required.metadata_bytes,
        required.file_descriptors,
    );
    assert!(
        need.0 > 0 && need.1 > 0 && need.2 > 0 && need.3 > 0,
        "the twin needs a nonzero requirement: {need:?}"
    );
    assert!(
        check_counter_stage_reservation(required, need).is_ok(),
        "exact fit admits"
    );
    for (field, short) in [
        (
            "retained",
            BankReservation {
                retained_bytes: need.0 - 1,
                ..required
            },
        ),
        (
            "transient",
            BankReservation {
                transient_bytes: need.1 - 1,
                ..required
            },
        ),
        (
            "metadata",
            BankReservation {
                metadata_bytes: need.2 - 1,
                ..required
            },
        ),
        (
            "file descriptors",
            BankReservation {
                file_descriptors: need.3 - 1,
                ..required
            },
        ),
    ] {
        assert_eq!(
            check_counter_stage_reservation(short, need),
            Err(BankRefusal::Budget),
            "{field} minus one refuses"
        );
    }
}

/// Assert the staged extent published. A mismatch names the actual
/// publication (variant, extent, refusal) instead of failing silent.
fn assert_growth_published(
    publication: crate::attach::counter_banks::BankPublication,
    first: u32,
    end: u32,
) {
    use crate::attach::counter_banks::{BankExtent, BankPublication};
    assert!(
        matches!(publication, BankPublication::Published { extent, .. } if extent == BankExtent { first, end }),
        "growth publication for {first}..{end}: {publication:?}"
    );
}

#[test]
fn growth_publication_mismatch_names_variant_extent_and_refusal() {
    use crate::attach::counter_banks::{BankExtent, BankPublication, BankRefusal};
    let mismatches: [(BankPublication, &[&str]); 3] = [
        (
            BankPublication::RolledBack {
                transaction: 7,
                extent: BankExtent {
                    first: 513,
                    end: 8192,
                },
                reason: BankRefusal::Budget,
            },
            &["RolledBack", "513", "8192", "Budget"],
        ),
        (
            BankPublication::Refused(BankRefusal::Budget),
            &["Refused", "Budget"],
        ),
        (
            BankPublication::Published {
                transaction: 7,
                extent: BankExtent { first: 0, end: 512 },
            },
            &["Published", "512"],
        ),
    ];
    for (publication, expected) in mismatches {
        let message = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
            assert_growth_published(publication, 513, 8192);
        }))
        .expect_err("a mismatched publication must panic");
        let text = message
            .downcast_ref::<String>()
            .cloned()
            .or_else(|| message.downcast_ref::<&str>().map(|text| text.to_string()))
            .expect("panic carries its message");
        for word in expected {
            assert!(text.contains(word), "mismatch message names {word}: {text}");
        }
    }
    assert_growth_published(
        BankPublication::Published {
            transaction: 7,
            extent: BankExtent {
                first: 513,
                end: 8192,
            },
        },
        513,
        8192,
    );
}

#[test]
fn counter_growth_refusal_text_renders_endpoint_ceiling_in_plain_words() {
    use crate::attach::counter_banks::{BankPublication, BankRefusal};
    use crate::discovery::engine::counter_growth_refusal_text;
    // The over-ceiling growth refusal carries the requested and ceiling
    // counts; the user sees plain words with the numbers, never the
    // Debug token.
    let ceiling = BankPublication::Refused(BankRefusal::BudgetExhausted {
        resource: "counter endpoints",
        needed: 8193,
        available: 8192,
    });
    assert_eq!(
        counter_growth_refusal_text(&ceiling, None),
        "8193 endpoints exceed the 8192 counter ceiling"
    );
    assert_eq!(
        counter_growth_refusal_text(
            &ceiling,
            Some("counter plan budget differs from the staged budget")
        ),
        "8193 endpoints exceed the 8192 counter ceiling \
             (counter plan budget differs from the staged budget)"
    );
    // Every other refusal keeps its exact historical token text.
    let memory = BankPublication::Refused(BankRefusal::BudgetExhausted {
        resource: "counter-memory-limit",
        needed: 1,
        available: 0,
    });
    assert_eq!(
        counter_growth_refusal_text(&memory, None),
        format!("{memory:?}")
    );
    let topology = BankPublication::Refused(BankRefusal::Topology);
    assert_eq!(
        counter_growth_refusal_text(&topology, Some("counter pinned provider changed")),
        "Refused(Topology) (counter pinned provider changed)"
    );
}

#[test]
fn counter_staging_refusal_text_renders_endpoint_ceiling_in_plain_words() {
    use crate::attach::counter_banks::{BankPublication, BankRefusal};
    use crate::discovery::engine::counter_staging_refusal_text;
    // The over-ceiling initial-staging refusal carries the requested
    // and ceiling counts; the user sees plain words with the numbers
    // behind the staging prefix, never the Debug token.
    let ceiling = BankPublication::Refused(BankRefusal::BudgetExhausted {
        resource: "counter endpoints",
        needed: 8193,
        available: 8192,
    });
    assert_eq!(
        counter_staging_refusal_text(&ceiling, None),
        "counter bank staging refused: 8193 endpoints exceed the 8192 counter ceiling"
    );
    assert_eq!(
        counter_staging_refusal_text(
            &ceiling,
            Some("counter plan budget differs from the staged budget")
        ),
        "counter bank staging refused: 8193 endpoints exceed the 8192 counter ceiling \
             (counter plan budget differs from the staged budget)"
    );
    // Every other refusal keeps its exact historical token text.
    let memory = BankPublication::Refused(BankRefusal::BudgetExhausted {
        resource: "counter-memory-limit",
        needed: 1,
        available: 0,
    });
    assert_eq!(
        counter_staging_refusal_text(&memory, None),
        format!("counter bank staging refused: {memory:?}")
    );
    let topology = BankPublication::Refused(BankRefusal::Topology);
    assert_eq!(
        counter_staging_refusal_text(&topology, Some("counter pinned provider changed")),
        "counter bank staging refused: Refused(Topology) (counter pinned provider changed)"
    );
}

#[test]
fn counter_terminal_transient_matches_reader() {
    use crate::attach::counter_banks::counter_read_transient_bytes;
    for mode in [
        CounterMode::Counts,
        CounterMode::Timestamps,
        CounterMode::Latency,
    ] {
        for cpus in [1usize, 2, 12, 256] {
            for (rv_keys, logical_slots, row_count) in
                [(12usize, 8192usize, 512usize), (65536, 8192, 8192)]
            {
                let expected = transient_bytes(mode, cpus, rv_keys)
                    .and_then(|n| n.checked_add(logical_slots))
                    .and_then(|n| {
                        n.checked_add(
                            row_count.checked_mul(size_of::<crate::plan::AttachKey>())?,
                        )
                    })
                    .and_then(|n| n.checked_add(2 * OWNED_ALLOCATION_PADDING))
                    .unwrap();
                assert_eq!(
                    counter_read_transient_bytes(mode, cpus, rv_keys, logical_slots, row_count)
                        .unwrap(),
                    expected,
                    "{mode:?} P={cpus} rv={rv_keys} rows={row_count}"
                );
            }
        }
    }
}

#[test]
fn counter_terminal_storage_dominates_read_reservation() {
    use crate::attach::counter_banks::counter_read_storage_bytes;
    use crate::metrics::counter_collector::CounterRow;
    assert!(
        size_of::<CounterRow>() <= 1024,
        "the per-row bound must dominate CounterRow"
    );
    for (rows, rv_keys) in [(2usize, 4usize), (512, 12), (8192, 65536)] {
        let pool = test_pool();
        let baseline = pool.snapshot().charged_bytes;
        let storage = ReadReservation::reserve(rows, rv_keys, &pool.reserver()).unwrap();
        let actual = pool.snapshot().charged_bytes - baseline;
        drop(storage);
        let bound = counter_read_storage_bytes(rows, rv_keys).unwrap();
        assert!(
            bound >= actual,
            "storage bound {bound} must dominate actual {actual} for {rows} rows {rv_keys} RVs"
        );
    }
}

#[test]
fn counter_rv_exhaustion_is_lower_bound_and_keeps_endpoint_counts() {
    use crate::attach::counter_banks::BANK_RV_FAULT;
    let (_dir, history, snapshot, pool) =
        crate::attach::counter_banks::tests::growth_snapshot_fixture(false);
    assert_eq!(snapshot.original_indices(), [0, 2]);
    let mut first = Scripted::sample(CounterMode::Counts, false);
    let last_stats = first.stats.remove(&1).unwrap();
    first.stats.insert(2, last_stats);
    first.rvs.push((key(2, 0x1_0000_0204), [1, 0]));
    // The quiescent kernel pairing carries the RV bit and its loss
    // cell together; the bit-only write-window read is pinned below.
    first.fault_bits = BANK_RV_FAULT;
    first.kernel.rv_update_failures = 1;
    first.published = Some(snapshot);
    let limits = CounterLimits {
        rows: 3,
        rv_keys: 12,
    };
    let generation = NonZeroU64::new(41).unwrap();
    assert!(
        first.rv_exhausted().unwrap(),
        "the RV fault marks a lower bound"
    );
    let read = acquire(&first, generation, &history, limits, &pool.reserver()).unwrap();
    let rows = read.view().rows.unwrap();
    assert_eq!(
        rows.iter()
            .map(|row| (
                row.view().slot,
                row.view().entered,
                row.view().returned,
                row.view().errors
            ))
            .collect::<Vec<_>>(),
        [(0, 3, 5, 1), (2, 1, 1, 0)],
        "entered/returned/errors stay exact under RV exhaustion"
    );
    assert_eq!(rows[0].view().rv_counts.get(&HIGH_RV), Some(&1));
    assert_eq!(rows[1].view().rv_counts.get(&0x1_0000_0204), Some(&1));
    let mut collector = CounterCollector::new(limits, pool.reserver());
    assert_eq!(collector.observe(Ok(read)), CounterObservation::Initial);
    let (_dir2, history2, snapshot2, _) =
        crate::attach::counter_banks::tests::growth_snapshot_fixture(false);
    assert_eq!(history2.slots.len(), history.slots.len());
    let mut second = Scripted::sample(CounterMode::Counts, true);
    let last_stats = second.stats.remove(&1).unwrap();
    second.stats.insert(2, last_stats);
    second.rvs.push((key(2, 0x1_0000_0204), [2, 0]));
    second.fault_bits = BANK_RV_FAULT;
    second.kernel.rv_update_failures = 1;
    second.published = Some(snapshot2);
    assert!(second.rv_exhausted().unwrap());
    let read2 = acquire(&second, generation, &history, limits, &pool.reserver()).unwrap();
    let rows2 = read2.view().rows.unwrap();
    assert_eq!(
        rows2
            .iter()
            .map(|row| (row.view().slot, row.view().entered, row.view().returned))
            .collect::<Vec<_>>(),
        [(0, 8, 9), (2, 2, 2)],
        "existing keys keep counting"
    );
    assert_eq!(rows2[0].view().rv_counts.get(&HIGH_RV), Some(&2));
    match collector.observe(Ok(read2)) {
        CounterObservation::Advanced { deltas, .. } => {
            assert_eq!((deltas[0].entered, deltas[0].returned), (5, 4));
            assert_eq!(deltas[0].rv_counts.get(&HIGH_RV), Some(&1));
        }
        other => panic!("exhaustion must not stop existing keys: {other:?}"),
    }
}

#[test]
fn counter_rv_fault_bit_without_loss_cell_is_unproven() {
    use crate::attach::counter_banks::BANK_RV_FAULT;
    let limits = CounterLimits {
        rows: 3,
        rv_keys: 12,
    };
    let generation = NonZeroU64::new(41).unwrap();
    let (_dir, history, snapshot, pool) =
        crate::attach::counter_banks::tests::growth_snapshot_fixture(false);
    let mut source = Scripted::sample(CounterMode::Counts, false);
    let last_stats = source.stats.remove(&1).unwrap();
    source.stats.insert(2, last_stats);
    source.fault_bits = BANK_RV_FAULT;
    source.published = Some(snapshot);
    assert_eq!(
        source.kernel.rv_update_failures, 0,
        "this read shows the bit before its separately written loss cell"
    );
    let read = acquire(&source, generation, &history, limits, &pool.reserver()).unwrap();
    assert!(
        read.view().rows.is_ok(),
        "the bit-only write-window read must not void endpoint rows"
    );
    assert_eq!(read.view().kernel.rv_update_failures, 0);
    assert!(
        read.view().rv_lower_bound,
        "the bit alone closes the RV table as unproven, never clean"
    );
}

#[test]
fn counter_rv_exhaustion_publishes_a_named_lower_bound() {
    use crate::attach::counter_banks::BANK_RV_FAULT;
    let limits = CounterLimits {
        rows: 3,
        rv_keys: 12,
    };
    let generation = NonZeroU64::new(41).unwrap();
    let (_dir, history, snapshot, pool) =
        crate::attach::counter_banks::tests::growth_snapshot_fixture(false);
    let mut source = Scripted::sample(CounterMode::Counts, false);
    let last_stats = source.stats.remove(&1).unwrap();
    source.stats.insert(2, last_stats);
    source.fault_bits = BANK_RV_FAULT;
    source.kernel.rv_update_failures = 1;
    source.published = Some(snapshot);
    let read = acquire(&source, generation, &history, limits, &pool.reserver()).unwrap();
    assert!(
        read.view().rows.is_ok(),
        "rows stay readable under RV exhaustion"
    );
    assert!(
        read.view().rv_lower_bound,
        "an RV-only fault must publish the RV table as a lower bound"
    );
    let (_dir2, history2, snapshot2, _) =
        crate::attach::counter_banks::tests::growth_snapshot_fixture(false);
    let mut clean = Scripted::sample(CounterMode::Counts, false);
    let last_stats = clean.stats.remove(&1).unwrap();
    clean.stats.insert(2, last_stats);
    clean.published = Some(snapshot2);
    let read = acquire(&clean, generation, &history2, limits, &pool.reserver()).unwrap();
    assert!(read.view().rows.is_ok());
    assert!(
        !read.view().rv_lower_bound,
        "a read without an RV fault is not a lower bound"
    );
}

struct NativeGrowthRun {
    // Hold the staged fd budget until the run finishes.
    _fd_limit: crate::test_support::isolation::FdLimitGuard,
    // Kill/reap an owned blocked driver before the Session drops on failure.
    fixture: GrowthDriver,
    session: Session,
    collector: CounterCollector,
    pins: crate::discovery::identity::PinnedObjects,
    slots: Vec<Slot>,
    extra: Slot,
    history: AttachPlan,
    pool: SemanticResourcePool,
    limits: CounterLimits,
    stage: crate::attach::counter_banks::BankReservation,
    expected: GrowthLedger,
    previous: Option<GrowthLedger>,
    case_deadline: std::time::Instant,
    case_budget: std::time::Duration,
    mode: CounterMode,
}
