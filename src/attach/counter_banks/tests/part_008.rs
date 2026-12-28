
#[test]
fn bank_payload_charges_mode_bytes_times_possible_cpus() {
    for (mode, bytes) in [
        (CounterMode::Counts, 24usize),
        (CounterMode::Timestamps, 40usize),
        (CounterMode::Latency, 296usize),
    ] {
        let geometry = BankGeometry::checked(mode, 16, 512).unwrap();
        for cpus in [1usize, 2, 12, 256] {
            assert_eq!(
                geometry.bank_payload_bytes(cpus),
                Ok(512 * bytes * cpus),
                "{mode:?} at P={cpus}"
            );
        }
        assert_eq!(
            geometry.bank_payload_bytes(0),
            Err(BankRefusal::Topology),
            "{mode:?}"
        );
        assert_eq!(
            geometry.bank_payload_bytes(usize::MAX),
            Err(BankRefusal::Budget),
            "{mode:?}"
        );
    }
    // Per-bank latency bytes at P=256 stay exactly representable; the
    // sixteen-bank growth below is what the 256 MiB envelope refuses.
    let latency = BankGeometry::checked(CounterMode::Latency, 16, 512).unwrap();
    assert_eq!(latency.bank_payload_bytes(256), Ok(512 * 296 * 256));
    assert_eq!(
        latency.bank_payload_bytes(usize::MAX / (512 * 296) + 1),
        Err(BankRefusal::Budget)
    );
    // Sixteen latency banks at P=256 (~620 MiB of payload) refuse against
    // a 256 MiB envelope before any allocation; counts and timestamps fit
    // the same envelope, and funded latency refuses the 256 MiB kernel map
    // cap (fixed 143,394,816 plus 16 banks, needed 764,151,808).
    for (mode, retained, funded) in [
        (CounterMode::Counts, 256 * 1024 * 1024, true),
        (CounterMode::Timestamps, 256 * 1024 * 1024, true),
        (CounterMode::Latency, 256 * 1024 * 1024, false),
    ] {
        let pool = SemanticResourcePool::reference_limit(4 * 1024 * 1024 * 1024);
        let baseline = pool.snapshot().charged_bytes;
        let mut directory = BankDirectory::growth_v2_for(mode);
        let mut history = plan(8192);
        let mut io = GrowthIo::new(&pool);
        io.cpus = 256;
        let envelope = BankReservation {
            retained_bytes: retained,
            transient_bytes: 256 * 1024 * 1024,
            metadata_bytes: 16 * 1024 * 1024,
            file_descriptors: 131_072,
        };
        let publication = directory.stage_with(&mut io, &mut history, envelope, &pool.reserver());
        if funded {
            assert!(
                matches!(
                    publication,
                    BankPublication::Published { extent, .. }
                        if extent.first == 0 && extent.end == 8192
                ),
                "{mode:?} with {retained} retained bytes: {publication:?}"
            );
            assert_eq!(directory.published_indices().count(), 8192, "{mode:?}");
        } else {
            assert_eq!(publication, BankPublication::Refused(BankRefusal::Budget));
            assert!(
                io.trace.is_empty(),
                "budget refusal precedes native work: {:?}",
                io.trace
            );
            assert_eq!(pool.snapshot().charged_bytes, baseline);
            assert!(directory.published_indices().next().is_none());
            assert_eq!(directory.allocated_high_water(), 0);
        }
    }
    let pool = SemanticResourcePool::reference_limit(4 * 1024 * 1024 * 1024);
    let baseline = pool.snapshot().charged_bytes;
    let mut directory = BankDirectory::growth_v2_for(CounterMode::Latency);
    let mut history = plan(8192);
    let mut io = GrowthIo::new(&pool);
    io.cpus = 256;
    let publication = directory.stage_with(
        &mut io,
        &mut history,
        BankReservation {
            retained_bytes: 1024 * 1024 * 1024,
            transient_bytes: 256 * 1024 * 1024,
            metadata_bytes: 16 * 1024 * 1024,
            file_descriptors: 131_072,
        },
        &pool.reserver(),
    );
    assert_eq!(
        publication,
        BankPublication::Refused(BankRefusal::BudgetExhausted {
            resource: "counter-memory-limit",
            // fixed 160,860,160 plus 16 latency banks at 38,797,312 each.
            needed: 781_617_152,
            available: 268_435_456,
        }),
        "funded latency 16 banks refuse the kernel map cap: {publication:?}"
    );
    assert!(
        io.trace.is_empty(),
        "memory-cap refusal precedes native work: {:?}",
        io.trace
    );
    assert_eq!(pool.snapshot().charged_bytes, baseline);
    assert!(directory.published_indices().next().is_none());
    assert_eq!(directory.allocated_high_water(), 0);
}

#[test]
fn counter_build_gate_refuses_disabled() {
    for disabled in ["0", "", "2", "yes"] {
        let refusal = super::check_counter_build(disabled, "").unwrap_err();
        assert!(
            refusal.contains("counter-mode-unavailable-in-build"),
            "{disabled:?}: {refusal}"
        );
    }
    assert!(
        super::check_counter_build(
            "1",
            "counts-bank-growth-v2,timestamps-bank-growth-v2,latency-bank-growth-v2",
        )
        .is_ok()
    );
}

#[test]
fn counter_preparation_refuses_when_objects_disabled() {
    use super::super::{AttachBackend, BpfLoopVerdict};
    if env!("P11SCOPE_COUNTER_OBJECTS_ENABLED") == "1" {
        assert_eq!(
            env!("P11SCOPE_COUNTER_OBJECTS_OUTPUTS"),
            "counts-bank-growth-v2,timestamps-bank-growth-v2,latency-bank-growth-v2"
        );
        return;
    }
    assert_eq!(env!("P11SCOPE_COUNTER_OBJECTS_OUTPUTS"), "");
    let pool = SemanticResourcePool::reference_limit(64 * 1024 * 1024);
    let envelope = BankReservation {
        retained_bytes: 1024 * 1024,
        transient_bytes: 1024 * 1024,
        metadata_bytes: 64 * 1024,
        file_descriptors: 1024,
    };
    // The build gate refuses before the kernel probe: even a kernel that
    // would allow counters gets the build token, and a kernel refusal
    // never masks it (deterministic checks run first).
    for verdict in [
        BpfLoopVerdict::Available,
        BpfLoopVerdict::Unavailable("needs Linux 5.17+".into()),
    ] {
        let Err(refusal) = CounterPreparation::new_with_backend_and_probe(
            b"not an object",
            envelope,
            &pool.reserver(),
            AttachBackend::Singles,
            || verdict.clone(),
        ) else {
            panic!("disabled build must refuse preparation");
        };
        let message = format!("{refusal:#}");
        assert!(
            message.contains("counter-mode-unavailable-in-build"),
            "{message}"
        );
    }
}

#[cfg(feature = "wide-detailed-2112")]
#[test]
fn counter_preparation_stays_healthy_on_wide_build() {
    use super::super::{AttachBackend, BpfLoopVerdict};
    assert_eq!(env!("P11SCOPE_COUNTER_OBJECTS_ENABLED"), "1");
    assert_eq!(
        env!("P11SCOPE_COUNTER_OBJECTS_OUTPUTS"),
        "counts-bank-growth-v2,timestamps-bank-growth-v2,latency-bank-growth-v2"
    );
    assert!(!crate::EBPF_COUNTER_COUNTS_OBJECT.is_empty());
    // The build gate passes; garbage bytes fail at object parsing or the
    // embedded pin, never with a build or kernel token.
    let pool = SemanticResourcePool::reference_limit(64 * 1024 * 1024);
    let envelope = BankReservation {
        retained_bytes: 1024 * 1024,
        transient_bytes: 1024 * 1024,
        metadata_bytes: 64 * 1024,
        file_descriptors: 1024,
    };
    let Err(error) = CounterPreparation::new_with_backend_and_probe(
        b"not an object",
        envelope,
        &pool.reserver(),
        AttachBackend::Singles,
        || BpfLoopVerdict::Available,
    ) else {
        panic!("garbage bytes must fail");
    };
    let text = format!("{error:#}");
    assert!(
        !text.contains("counter-mode-unavailable-in-build"),
        "wide must stay healthy: {text}"
    );
    assert!(
        !text.contains("counter-mode-unavailable-on-kernel"),
        "wide must stay healthy: {text}"
    );
}

#[cfg(feature = "stub-object-attributes")]
#[test]
fn counter_preparation_stays_healthy_on_p0_build() {
    use super::super::{AttachBackend, BpfLoopVerdict};
    assert_eq!(env!("P11SCOPE_COUNTER_OBJECTS_ENABLED"), "1");
    assert_eq!(
        env!("P11SCOPE_COUNTER_OBJECTS_OUTPUTS"),
        "counts-bank-growth-v2,timestamps-bank-growth-v2,latency-bank-growth-v2"
    );
    assert!(!crate::EBPF_COUNTER_COUNTS_OBJECT.is_empty());
    // The build gate passes; garbage bytes fail at object parsing or the
    // embedded pin, never with a build or kernel token.
    let pool = SemanticResourcePool::reference_limit(64 * 1024 * 1024);
    let envelope = BankReservation {
        retained_bytes: 1024 * 1024,
        transient_bytes: 1024 * 1024,
        metadata_bytes: 64 * 1024,
        file_descriptors: 1024,
    };
    let Err(error) = CounterPreparation::new_with_backend_and_probe(
        b"not an object",
        envelope,
        &pool.reserver(),
        AttachBackend::Singles,
        || BpfLoopVerdict::Available,
    ) else {
        panic!("garbage bytes must fail");
    };
    let text = format!("{error:#}");
    assert!(
        !text.contains("counter-mode-unavailable-in-build"),
        "p0 must stay healthy: {text}"
    );
    assert!(
        !text.contains("counter-mode-unavailable-on-kernel"),
        "p0 must stay healthy: {text}"
    );
}

#[cfg(feature = "unsafe-unvalidated-metadata")]
#[test]
fn counter_preparation_stays_healthy_on_unsafe_build() {
    use super::super::{AttachBackend, BpfLoopVerdict};
    assert_eq!(env!("P11SCOPE_COUNTER_OBJECTS_ENABLED"), "1");
    assert_eq!(
        env!("P11SCOPE_COUNTER_OBJECTS_OUTPUTS"),
        "counts-bank-growth-v2,timestamps-bank-growth-v2,latency-bank-growth-v2"
    );
    assert!(!crate::EBPF_COUNTER_COUNTS_OBJECT.is_empty());
    let pool = SemanticResourcePool::reference_limit(64 * 1024 * 1024);
    let envelope = BankReservation {
        retained_bytes: 1024 * 1024,
        transient_bytes: 1024 * 1024,
        metadata_bytes: 64 * 1024,
        file_descriptors: 1024,
    };
    let Err(error) = CounterPreparation::new_with_backend_and_probe(
        b"not an object",
        envelope,
        &pool.reserver(),
        AttachBackend::Singles,
        || BpfLoopVerdict::Available,
    ) else {
        panic!("garbage bytes must fail");
    };
    let text = format!("{error:#}");
    assert!(
        !text.contains("counter-mode-unavailable-in-build"),
        "unsafe must stay healthy: {text}"
    );
    assert!(
        !text.contains("counter-mode-unavailable-on-kernel"),
        "unsafe must stay healthy: {text}"
    );
}

/// Loads every bank mode object: sixteen per-mode inner maps are staged
/// into the outer map, then the two bank roots and the two lifecycle
/// roots load against them. No attachment, commit publication or
/// workload runs here.
#[test]
#[ignore = "requires the default build with embedded counter objects, BPF privilege and LP64 map/program load"]
fn counter_bank_mode_objects_load_lp64() {
    if env!("P11SCOPE_COUNTER_OBJECTS_ENABLED") != "1" {
        super::assert_counter_build_omitted_twin(
            "attach::counter_banks::tests::counter_bank_mode_objects_load_lp64",
        );
        return;
    }
    assert_eq!(env!("P11SCOPE_COUNTER_OBJECTS_ENABLED"), "1");
    assert_eq!(
        env!("P11SCOPE_COUNTER_OBJECTS_OUTPUTS"),
        "counts-bank-growth-v2,timestamps-bank-growth-v2,latency-bank-growth-v2"
    );
    let directory = tempfile::tempdir().expect("counter load directory");
    for (mode, token, counter_mode, value_bytes) in [
        (
            "counts",
            "counts-bank-growth-v2",
            CounterMode::Counts,
            24u32,
        ),
        (
            "timestamps",
            "timestamps-bank-growth-v2",
            CounterMode::Timestamps,
            40,
        ),
        (
            "latency",
            "latency-bank-growth-v2",
            CounterMode::Latency,
            296,
        ),
    ] {
        let path = directory.path().join(format!("p11scope-ebpf-{token}"));
        std::fs::write(&path, super::counter_object_for_mode(counter_mode))
            .expect("write embedded bank object");
        let check = std::process::Command::new("python3")
            .args([
                "-I",
                "scripts/check-counter-object.py",
                "--mode",
                mode,
                "--profile",
                token,
            ])
            .arg(&path)
            .output()
            .expect("run bank checker");
        assert!(
            check.status.success(),
            "{mode}: {}",
            String::from_utf8_lossy(&check.stderr)
        );
        let bytes = std::fs::read(&path).unwrap();
        let parsed = aya_obj::Object::parse(&bytes).unwrap();
        for (name, expected) in [
            ("COUNTER_BANKS", (13, 4, 4, 16, 128)),
            ("COUNTER_BANK_META", (1, 4, 32, 8192, 128)),
            ("COUNTER_BANK_COMMIT", (1, 8, 16, 8192, 128)),
            ("RV_COUNTS", (5, 16, 8, 65536, 0)),
            ("SLOT_FILE", (2, 4, 4, 8192, 128)),
            ("STATS", (6, 4, 24, 512, 0)),
            ("START", (1, 16, 288, 16384, 0)),
        ] {
            let map = parsed.maps.get(name).expect("actual required bank map");
            assert_eq!(
                (
                    map.map_type(),
                    map.key_size(),
                    map.value_size(),
                    map.max_entries(),
                    map.map_flags()
                ),
                expected,
                "{mode} actual emitted {name}"
            );
        }
        let inner = parsed.maps["COUNTER_BANKS"].inner().unwrap();
        assert_eq!(
            (
                inner.map_type(),
                inner.key_size(),
                inner.value_size(),
                inner.max_entries(),
                inner.map_flags()
            ),
            (6, 4, value_bytes, 512, 0),
            "{mode} actual inner template"
        );
        drop(parsed);
        let mut object = aya::EbpfLoader::new()
            .allow_unsupported_maps()
            .load_file(&path)
            .expect("load bank BTF and maps");
        let storage: std::collections::BTreeMap<_, _> = object
            .maps()
            .filter_map(|(name, map)| match map {
                aya::maps::Map::Unsupported(data) => Some((name, data)),
                _ => None,
            })
            .collect();
        let expected = std::collections::BTreeMap::from([
            ("PROC_EPOCH", 152u32),
            ("ROOT_AFFILIATION", 8),
            ("TASK_COOKIE", 8),
            ("THREAD_OWNER", 560),
        ]);
        assert_eq!(
            storage.keys().collect::<Vec<_>>(),
            expected.keys().collect::<Vec<_>>(),
            "{mode}"
        );
        for (name, value_size) in expected {
            let info = storage[name].info().expect("read native task-storage info");
            assert_eq!(
                (
                    info.map_type().unwrap(),
                    info.key_size(),
                    info.value_size(),
                    info.max_entries(),
                    info.map_flags(),
                ),
                (aya::maps::MapType::TaskStorage, 4, value_size, 0, 1),
                "{mode} {name}"
            );
        }
        drop(storage);
        let native_banks: Vec<_> = (0..16)
            .map(|bank| {
                aya::maps::MapData::create(
                    aya_obj::Map::new_from_params(6, 4, value_bytes, 512, 0),
                    &format!("{mode}_bank{bank}"),
                    None,
                )
                .expect("allocate actual 512-cell bank")
            })
            .collect();
        let ids: std::collections::BTreeSet<_> = native_banks
            .iter()
            .map(|bank| {
                let info = bank.info().expect("actual inner-map metadata");
                assert_eq!(
                    (
                        info.map_type().unwrap(),
                        info.key_size(),
                        info.value_size(),
                        info.max_entries(),
                        info.map_flags()
                    ),
                    (
                        aya::maps::MapType::PerCpuArray,
                        4,
                        value_bytes,
                        512,
                        0
                    ),
                    "{mode}",
                );
                assert_ne!(info.id(), 0, "{mode}");
                info.id()
            })
            .collect();
        assert_eq!(
            ids.len(),
            16,
            "{mode} all sixteen banks retain distinct native IDs"
        );
        {
            let mut banks: aya::maps::HashOfMaps<_, u32> = object
                .map_mut("COUNTER_BANKS")
                .expect("real outer map")
                .try_into()
                .expect("real HashOfMaps ABI");
            for (index, bank) in native_banks.iter().enumerate() {
                banks
                    .insert(index as u32, bank, 1)
                    .expect("stage bank with BPF_NOEXIST");
                assert_eq!(
                    banks.get(&(index as u32), 0).unwrap().info().unwrap().id(),
                    bank.info().unwrap().id(),
                    "{mode}",
                );
            }
        }
        for name in PROGRAMS {
            let program: &mut aya::programs::UProbe = object
                .program_mut(name)
                .expect("bank root")
                .try_into()
                .expect("uprobe program kind");
            program
                .load()
                .expect("actual outer-to-inner verifier bridge");
        }
        for name in ["sched_process_exec", "sched_process_exit"] {
            let program: &mut aya::programs::RawTracePoint = object
                .program_mut(name)
                .expect("actual lifecycle root")
                .try_into()
                .expect("raw tracepoint program kind");
            program
                .load()
                .expect("actual full-bound owner cleanup verifier");
        }
    }
}

/// C1 live twin: the doctor counter preflight loads every counter
/// object through the production Session preparation. Gate-1 builds
/// once refused all three here (the build-wide gate flag applied to
/// gate-free counter objects) while doctor reported them available.
#[test]
#[ignore = "privileged: counter preflight loads every counter object through Session preparation"]
fn counter_object_preflight_loads_all_modes() {
    if env!("P11SCOPE_COUNTER_OBJECTS_ENABLED") != "1" {
        super::assert_counter_build_omitted_twin(
            "attach::counter_banks::tests::counter_object_preflight_loads_all_modes",
        );
        return;
    }
    assert_eq!(env!("P11SCOPE_COUNTER_OBJECTS_ENABLED"), "1");
    for mode in [
        CounterMode::Counts,
        CounterMode::Timestamps,
        CounterMode::Latency,
    ] {
        super::counter_object_preflight(mode)
            .unwrap_or_else(|failure| panic!("{mode:?} preflight: {failure}"));
    }
}

#[test]
fn format2_link_stage_requires_exact_extent() {
    let pool = SemanticResourcePool::reference_limit(4 * 1024 * 1024);
    let mut banks = reader_banks(&pool);
    banks.geometry = BankGeometry::checked(CounterMode::Counts, 16, 512).unwrap();
    *banks.directory.lock().unwrap() = BankDirectory::counts_growth_v2();
    let slots = vec![slot(511, 1), slot(512, 2)];
    // The existing atomic is an exact (first,end) guard, not a slot mask.
    // This literal crosses a bank boundary and cannot be mistaken for2.
    let stage = banks
        .begin_link_stage(0x0000_01ff_0000_0201)
        .expect("format2 extent511..513 must admit its complete target pair");
    assert!(banks.permits_link_stage(&slots));
    assert!(!banks.permits_link_stage(&slots[..1]));
    assert!(!banks.permits_link_stage(&[slot(511, 1), slot(513, 2)]));
    assert!(banks.begin_link_stage(0x0000_0200_0000_0201).is_err());
    assert!(
        banks.permits_link_stage(&slots),
        "overlap refusal preserves the existing guard"
    );
    drop(stage);
    assert!(!banks.permits_link_stage(&slots));
    for invalid in [
        0,
        0x0000_0200_0000_0200,
        0x0000_0201_0000_0200,
        0x0000_2000_0000_2001,
    ] {
        assert!(
            banks.begin_link_stage(invalid).is_err(),
            "invalid extent {invalid:#x}"
        );
    }
    let last = banks.begin_link_stage(0x0000_1fff_0000_2000).unwrap();
    assert!(banks.permits_link_stage(&[slot(8191, 3)]));
    assert!(!banks.permits_link_stage(&[slot(8192, 3)]));
    drop(last);
}

#[test]
fn counter_reader_binding_distinguishes_legacy_from_present_refusal() {
    assert!(
        reader_profile_with(
            None,
            |_| panic!("legacy absence must not inspect counter maps"),
            || panic!("legacy absence must not query counter CPU topology"),
        )
        .unwrap()
        .is_none()
    );
    let pool = SemanticResourcePool::reference_limit(4 * 1024 * 1024);
    let banks = reader_banks(&pool);
    assert!(matches!(
        reader_profile_with(Some(&banks), |_| Err(BankRefusal::Native), || Ok(2)),
        Err(BankRefusal::Native)
    ));
    assert!(matches!(
        reader_profile_with(Some(&banks), reader_metadata, || Err(BankRefusal::Native)),
        Err(BankRefusal::Native)
    ));
    banks.directory.lock().unwrap().quarantined = true;
    assert!(matches!(
        reader_profile_with(
            Some(&banks),
            |_| panic!("quarantine must not become a healthy profile"),
            || Ok(2)
        ),
        Err(BankRefusal::Quarantined)
    ));
    *banks.directory.lock().unwrap() = BankDirectory::counts_growth_v2();
    assert!(matches!(
        reader_profile_with(
            Some(&banks),
            |_| panic!("incomplete format2 must refuse before map I/O"),
            || panic!("incomplete format2 must refuse before CPU I/O")
        ),
        Err(BankRefusal::Shape(BankShapeCause::BindingGeometryChanged))
    ));
}

#[test]
fn counter_reader_binding_reports_validated_prepared_counts_bounds() {
    let pool = SemanticResourcePool::reference_limit(4 * 1024 * 1024);
    let banks = reader_banks(&pool);
    let profile = reader_profile_with(Some(&banks), reader_metadata, || Ok(2))
        .unwrap()
        .unwrap();
    assert_eq!(profile.mode(), p11scope_ebpf_common::CounterMode::Counts);
    assert_eq!(profile.logical_slots(), 512);
    assert_eq!(profile.rv_keys(), 4096);
    assert_eq!(profile.start_rows(), 16384);
    assert_eq!(profile.possible_cpus(), 2);
    assert!(matches!(
        reader_profile_with(Some(&banks), reader_metadata, || Ok(3)),
        Err(BankRefusal::Topology)
    ));
    assert!(
        matches!(
            reader_profile_with(
                Some(&banks),
                |name| {
                    let mut actual = reader_metadata(name)?;
                    if name == "STATS" {
                        actual.value_size = 40;
                    }
                    Ok(actual)
                },
                || Ok(2)
            ),
            Err(BankRefusal::Shape(BankShapeCause::StatsShape))
        ),
        "a timestamps-shaped map cannot relabel this Counts preparation"
    );
}

/// Bank geometry is fixed and profile-independent: every release
/// build carries the same format2 bank objects.
#[test]
fn counter_preparation_refuses_when_bpf_loop_is_absent() {
    use super::super::{AttachBackend, BpfLoopVerdict};
    let pool = SemanticResourcePool::reference_limit(64 * 1024 * 1024);
    let baseline = pool.snapshot().charged_bytes;
    // Garbage bytes: the kernel refusal precedes parsing entirely.
    let refused = CounterPreparation::new_with_backend_and_probe(
        b"not an ELF object",
        reservation(),
        &pool.reserver(),
        AttachBackend::Singles,
        || BpfLoopVerdict::Unavailable("test kernel lacks helper 181".into()),
    );
    let Err(error) = refused else {
        panic!("kernel refusal must fail");
    };
    let text = format!("{error:#}");
    assert!(
        text.starts_with("counter-mode-unavailable-on-kernel:"),
        "{text}"
    );
    assert!(text.contains("helper 181"), "{text}");
    assert_eq!(pool.snapshot().charged_bytes, baseline);
    // An unproven probe defers: some later gate refuses, never the
    // kernel token, and nothing stays charged.
    for verdict in [
        BpfLoopVerdict::Available,
        BpfLoopVerdict::Unknown("test control load failed".into()),
    ] {
        let charged = pool.snapshot().charged_bytes;
        let result = CounterPreparation::new_with_backend_and_probe(
            b"not an ELF object",
            reservation(),
            &pool.reserver(),
            AttachBackend::Singles,
            || verdict,
        );
        let Err(error) = result else {
            panic!("deferred preparation of garbage bytes must fail");
        };
        let text = format!("{error:#}");
        assert!(
            !text.contains("counter-mode-unavailable-on-kernel"),
            "must defer past the kernel gate: {text}"
        );
        assert_eq!(pool.snapshot().charged_bytes, charged);
    }
}

#[test]
fn counter_preparation_charges_terminal_reserve_from_pool() {
    use super::super::{AttachBackend, BpfLoopVerdict};
    // Omitted-object builds refuse at the build gate before any reserve;
    // that refusal has its own cell. This cell pins the terminal wiring
    // through the constructor the Session calls.
    if env!("P11SCOPE_COUNTER_OBJECTS_ENABLED") != "1" {
        return;
    }
    let object = super::counter_object_for_mode(CounterMode::Counts);
    assert!(!object.is_empty());
    let cpus = aya::util::nr_cpus().unwrap();
    let mode = CounterMode::Counts;
    let terminal_bytes = super::counter_terminal_reserve_bytes(mode, cpus).unwrap();
    let envelope = BankReservation {
        retained_bytes: 1024 * 1024 * 1024,
        transient_bytes: 512 * 1024 * 1024,
        metadata_bytes: 64 * 1024 * 1024,
        file_descriptors: 1_048_576,
    };
    // Success grows charged bytes by retained + transient + terminal.
    let pool = SemanticResourcePool::reference_limit(4 * 1024 * 1024 * 1024);
    let baseline = pool.snapshot().charged_bytes;
    let preparation = CounterPreparation::new_with_backend_and_probe(
        object,
        envelope,
        &pool.reserver(),
        AttachBackend::Singles,
        || BpfLoopVerdict::Available,
    )
    .expect("healthy preparation charges the terminal reserve");
    assert!(
        preparation.banks.terminal.is_some(),
        "preparation must hold the terminal lease"
    );
    let (retained, transient) = envelope.charges().unwrap();
    assert_eq!(
        pool.snapshot().charged_bytes,
        baseline + retained + transient + terminal_bytes,
        "preparation charges the terminal reserve from the pool"
    );
    drop(preparation);
    assert_eq!(pool.snapshot().charged_bytes, baseline);
    // A pool one byte short of the terminal figure refuses with the
    // terminal token and leaves the pool at baseline.
    let short = SemanticResourcePool::reference_limit(terminal_bytes - 1);
    let short_baseline = short.snapshot().charged_bytes;
    let Err(refusal) = CounterPreparation::new_with_backend_and_probe(
        object,
        envelope,
        &short.reserver(),
        AttachBackend::Singles,
        || BpfLoopVerdict::Available,
    ) else {
        panic!("a pool below the terminal reserve must refuse");
    };
    let message = format!("{refusal:#}");
    assert!(
        message.contains("counter terminal reserve refused"),
        "{message}"
    );
    assert_eq!(short.snapshot().charged_bytes, short_baseline);
}

#[test]
fn counter_preparation_memory_preflight_precedes_pool_reserves() {
    use super::super::{AttachBackend, BpfLoopVerdict};
    // Same build gate as the terminal cell above: omitted-object builds
    // refuse before the preflight.
    if env!("P11SCOPE_COUNTER_OBJECTS_ENABLED") != "1" {
        return;
    }
    let object = super::counter_object_for_mode(CounterMode::Counts);
    assert!(!object.is_empty());
    // P=1024 through the CPU-count seam: the fixed maps alone
    // (623,282,176 bytes) exceed the 256 MiB cap, so the affordable
    // ceiling is zero. No host reaches this count; the seam is the only
    // way to stage it.
    assert_eq!(
        super::counter_affordable_endpoints(CounterMode::Counts, 1024).unwrap(),
        0
    );
    let envelope = BankReservation {
        retained_bytes: 1024 * 1024 * 1024,
        transient_bytes: 512 * 1024 * 1024,
        metadata_bytes: 64 * 1024 * 1024,
        file_descriptors: 1_048_576,
    };
    // A funded pool still refuses with the token and stays at baseline.
    let pool = SemanticResourcePool::reference_limit(4 * 1024 * 1024 * 1024);
    let baseline = pool.snapshot().charged_bytes;
    let Err(refusal) = CounterPreparation::new_with_backend_probe_and_cpus(
        object,
        envelope,
        &pool.reserver(),
        AttachBackend::Singles,
        || BpfLoopVerdict::Available,
        Some(1024),
    ) else {
        panic!("fixed-exceeds preparation must refuse");
    };
    let message = format!("{refusal:#}");
    assert!(message.contains("counter-memory-limit"), "{message}");
    assert_eq!(pool.snapshot().charged_bytes, baseline);
    // A pool too small for keepalive still reports the cap first: the
    // preflight runs before any pool reservation.
    let small = SemanticResourcePool::reference_limit(1024 * 1024);
    let small_baseline = small.snapshot().charged_bytes;
    let Err(refusal) = CounterPreparation::new_with_backend_probe_and_cpus(
        object,
        envelope,
        &small.reserver(),
        AttachBackend::Singles,
        || BpfLoopVerdict::Available,
        Some(1024),
    ) else {
        panic!("fixed-exceeds preparation must refuse before keepalive");
    };
    let message = format!("{refusal:#}");
    assert!(message.contains("counter-memory-limit"), "{message}");
    assert_eq!(small.snapshot().charged_bytes, small_baseline);
}

#[test]
fn counter_verifier_budget_refusal_maps_e2big_only() {
    // A kernel verifier-budget rejection (E2BIG from BPF_PROG_LOAD,
    // shaped as the genuine loader error) becomes the finite named
    // refusal without the raw verifier log.
    let loaded = anyhow::Error::new(aya::programs::ProgramError::LoadError {
        io_error: std::io::Error::from_raw_os_error(libc::E2BIG),
        verifier_log: aya_obj::VerifierLog::new("verifier-line\n".repeat(9000)),
    })
    .context("loading function_list_return");
    let mapped = map_counter_verifier_budget_refusal(loaded);
    assert_eq!(
        mapped.to_string(),
        "counter-mode-unavailable-on-kernel: the kernel verifier rejected a counter program as too complex (E2BIG)"
    );
    assert!(
        !format!("{mapped:#}").contains("verifier-line"),
        "the raw verifier log must not survive the mapping"
    );
    // Every other failure passes through with its chain unchanged: the
    // old-kernel token (no E2BIG), the Multi pid-filter errno (EINVAL),
    // a bare io E2BIG without a program load, and an unrelated error.
    for untouched in [
        anyhow::anyhow!(
            "counter-mode-unavailable-on-kernel: the kernel loads BPF programs but rejects the bpf_loop (helper 181) probe"
        ),
        std::io::Error::from_raw_os_error(libc::EINVAL).into(),
        std::io::Error::from_raw_os_error(libc::E2BIG).into(),
        anyhow::anyhow!("some other failure"),
    ] {
        let before = format!("{untouched:#}");
        let after = map_counter_verifier_budget_refusal(untouched);
        assert_eq!(format!("{after:#}"), before);
    }
}

#[test]
fn counter_verifier_budget_refusal_keeps_log_exhaustion_untouched() {
    // ENOSPC (verifier log exhaustion) classifies as a budget refusal
    // only at the attach/doctor seam; the counter mapping rewrites
    // E2BIG alone, so an ENOSPC chain passes through with its errno
    // intact instead of taking the kernel-specific token.
    let untouched: anyhow::Error = std::io::Error::from_raw_os_error(libc::ENOSPC).into();
    let untouched = untouched.context("loading function_list_return");
    let before = format!("{untouched:#}");
    assert!(before.contains("os error 28"), "{before}");
    let after = map_counter_verifier_budget_refusal(untouched);
    assert_eq!(format!("{after:#}"), before);
    assert!(
        !format!("{after:#}").contains("counter-mode-unavailable-on-kernel"),
        "ENOSPC must not take the kernel-specific token: {after:#}"
    );
}

#[test]
fn counter_verifier_budget_refusal_keeps_map_create_e2big() {
    // A map-create E2BIG is not a program-load refusal: only a genuine
    // BPF_PROG_LOAD E2BIG takes the old-kernel token. The map error
    // keeps its own text and errno.
    let map_create =
        anyhow::Error::new(aya::EbpfError::MapError(aya::maps::MapError::CreateError {
            name: "COUNTS".to_string(),
            io_error: std::io::Error::from_raw_os_error(libc::E2BIG),
        }))
        .context("creating counter map");
    let before = format!("{map_create:#}");
    assert!(before.contains("os error 7"), "{before}");
    let after = map_counter_verifier_budget_refusal(map_create);
    assert_eq!(format!("{after:#}"), before);
    assert!(
        !format!("{after:#}").contains("counter-mode-unavailable-on-kernel"),
        "a map-create E2BIG must keep its own error: {after:#}"
    );
}
