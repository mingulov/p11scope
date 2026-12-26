
#[test]
fn counter_start_error_maps_e2big_load_chain_to_the_named_refusal() {
    // The 6.1 production shape: aya's load error (E2BIG source, long
    // verifier log) under a loader context, as start_on_backend sees
    // it. The token replaces the whole chain; neither generic hint
    // may survive.
    let loaded = anyhow::Error::new(aya::programs::ProgramError::LoadError {
        io_error: std::io::Error::from_raw_os_error(libc::E2BIG),
        verifier_log: aya_obj::VerifierLog::new("verifier-line\n".repeat(9000)),
    })
    .context("loading function_list_return");
    let mapped = super::map_counter_start_error(loaded);
    let text = format!("{mapped:#}");
    assert!(
        text.starts_with("counter-mode-unavailable-on-kernel:"),
        "{text}"
    );
    assert!(!text.contains("p11scope bug"), "{text}");
    assert!(!text.contains("CAP_BPF"), "{text}");
    assert!(!text.contains("verifier-line"), "{text}");
}

#[test]
fn counter_start_error_passes_named_refusals_through_unwrapped() {
    // The old-kernel token and the build token pass through with no
    // generic hint; a wrapped token keeps the token and gains no
    // hint; anything else keeps the generic hint.
    for token in [
        "counter-mode-unavailable-on-kernel: the kernel loads BPF programs but rejects the bpf_loop (helper 181) probe (test); counter bank objects need Linux 5.17+",
        "counter-mode-unavailable-in-build: this build omits counter objects",
    ] {
        let mapped = super::map_counter_start_error(anyhow::anyhow!("{token}"));
        assert_eq!(format!("{mapped:#}"), token);
    }
    let wrapped = anyhow::anyhow!(
            "counter-mode-unavailable-on-kernel: the kernel loads BPF programs but rejects the bpf_loop (helper 181) probe (test)"
        )
        .context("preparing counter banks");
    let text = format!("{:#}", super::map_counter_start_error(wrapped));
    assert!(
        text.contains("counter-mode-unavailable-on-kernel:"),
        "{text}"
    );
    assert!(!text.contains("CAP_BPF"), "{text}");
    assert!(!text.contains("p11scope bug"), "{text}");
    let other = super::map_counter_start_error(anyhow::anyhow!("some other failure"));
    let text = format!("{other:#}");
    assert!(text.contains("some other failure"), "{text}");
    assert!(text.contains("CAP_BPF"), "{text}");
}

#[test]
fn counter_budget_token_applies_only_to_real_e2big() {
    // ENOSPC (an exhausted verifier log buffer, never the
    // instruction budget) keeps its errno and never becomes the
    // old-kernel token, at the mapping and at the start seam alike:
    // both read the shared E2BIG-only budget errno predicate.
    let loaded: anyhow::Error = std::io::Error::from_raw_os_error(libc::ENOSPC).into();
    let mapped = super::map_counter_verifier_budget_refusal(loaded.context("loading p11_return"));
    let text = format!("{mapped:#}");
    assert!(
        !text.contains("counter-mode-unavailable-on-kernel"),
        "{text}"
    );
    assert!(
        mapped.chain().any(|cause| cause
            .downcast_ref::<std::io::Error>()
            .is_some_and(|io| io.raw_os_error() == Some(libc::ENOSPC))),
        "{text}"
    );
    let loaded: anyhow::Error = std::io::Error::from_raw_os_error(libc::ENOSPC).into();
    let started = super::map_counter_start_error(loaded.context("loading p11_return"));
    let text = format!("{started:#}");
    assert!(
        !text.contains("counter-mode-unavailable-on-kernel"),
        "{text}"
    );
    assert!(text.contains("CAP_BPF"), "{text}");
}

#[test]
fn counter_load_refusal_names_e2big_and_bounds_other_failures() {
    // The preflight names the same token for a real E2BIG, even
    // wrapped under loader context; any other failure is a
    // one-line errno-class text (unproven, never refused), and a
    // failure with no errno at all gets the static fallback.
    let e2big = anyhow::Error::new(aya::programs::ProgramError::LoadError {
        io_error: std::io::Error::from_raw_os_error(libc::E2BIG),
        verifier_log: aya_obj::VerifierLog::new("verifier-line\n".repeat(9000)),
    })
    .context("loading function_list_return");
    assert_eq!(
        super::counter_load_refusal(&e2big),
        super::COUNTER_VERIFIER_BUDGET_REFUSAL
    );
    let denied: anyhow::Error = std::io::Error::from_raw_os_error(libc::EPERM).into();
    let text = super::counter_load_refusal(&denied.context("loading p11_return"));
    assert!(text.starts_with("counter object load failed ("), "{text}");
    assert!(!text.contains('\n'), "{text}");
    assert!(!text.contains("counter-mode-"), "{text}");
    let bare = anyhow::anyhow!("no errno here");
    assert_eq!(
        super::counter_load_refusal(&bare),
        "counter object load failed before the verifier ran"
    );
}

#[test]
fn counter_load_refusal_keeps_map_create_e2big() {
    // A map-create E2BIG is not a program-load refusal: the preflight
    // must not take the verifier-budget token for it. Fails while the
    // preflight matches any io E2BIG in the chain.
    let map_create =
        anyhow::Error::new(aya::EbpfError::MapError(aya::maps::MapError::CreateError {
            name: "COUNTS".to_string(),
            io_error: std::io::Error::from_raw_os_error(libc::E2BIG),
        }))
        .context("creating counter map");
    let text = super::counter_load_refusal(&map_create);
    assert!(text.starts_with("counter object load failed ("), "{text}");
    assert!(!text.contains("counter-mode-"), "{text}");
}

#[test]
fn counter_load_refusal_keeps_bare_io_e2big() {
    // A bare io E2BIG with no program load behind it is unproven, never
    // a verifier verdict. Fails while the preflight matches any io E2BIG.
    let bare: anyhow::Error = std::io::Error::from_raw_os_error(libc::E2BIG).into();
    let text = super::counter_load_refusal(&bare.context("loading BPF object"));
    assert!(text.starts_with("counter object load failed ("), "{text}");
    assert!(!text.contains("counter-mode-"), "{text}");
}

/// The C producer's bucket index must equal the shared `bucket_of` over
/// the full equality boundary set, in both timing modes.
#[test]
fn counter_bank_bucket_matches_bucket_of() {
    use p11scope_ebpf_common::bucket_of;
    use std::collections::BTreeSet;
    use std::process::Command;
    let mut inputs = BTreeSet::from([0u64, u64::MAX]);
    for shift in 0..64u32 {
        let power = 1u64 << shift;
        inputs.insert(power - 1);
        inputs.insert(power);
        inputs.insert(power + 1);
    }
    let inputs: Vec<u64> = inputs.into_iter().collect();
    assert_eq!(
        inputs.len(),
        190,
        "boundary set dedups only the small-k overlaps"
    );
    let temporary = tempfile::tempdir().expect("counter bucket probe directory");
    for mode in ["TIMESTAMPS", "LATENCY"] {
        let binary = temporary.path().join(format!("bank-bucket-{mode}"));
        let mode_flag = format!("-DP11SCOPE_BANK_MODE_{mode}");
        let output = Command::new("clang-18")
            .arg(&mode_flag)
            .args([
                "-O2",
                "-g",
                "-Wall",
                "-Wextra",
                "-Werror",
                "-DP11SCOPE_COUNTER_BANK_PROOF",
                "-I",
                "crates/ebpf/native",
                "tests/fixtures/task-owner/bank_bucket_probe.c",
                "-o",
            ])
            .arg(&binary)
            .output()
            .expect("compile actual bank_bucket producer");
        assert!(
            output.status.success(),
            "native {mode} bucket compile: {}",
            String::from_utf8_lossy(&output.stderr)
        );
        let hex: Vec<String> = inputs.iter().map(|value| format!("{value:x}")).collect();
        let output = Command::new(&binary)
            .args(&hex)
            .output()
            .expect("run actual bank_bucket producer");
        assert!(
            output.status.success(),
            "native {mode} bucket run: {}",
            String::from_utf8_lossy(&output.stderr)
        );
        let stdout = String::from_utf8(output.stdout).expect("bucket lines are text");
        let buckets: Vec<u32> = stdout
            .lines()
            .map(|line| line.parse().expect("bucket index per line"))
            .collect();
        assert_eq!(buckets.len(), inputs.len());
        for (input, actual) in inputs.iter().zip(buckets) {
            assert_eq!(
                actual,
                bucket_of(*input),
                "C bank_bucket({input:#x}) in {mode} mode"
            );
        }
    }
}

/// Bank roots never touch the legacy per-slot aggregate map: the timing
/// producer must not even name it. (The counts twin is pinned the same
/// way by the object checker; timing profiles land with the checker.)
#[test]
fn counter_bank_timing_roots_never_touch_stats() {
    let source = std::fs::read_to_string("crates/ebpf/native/counter_bank_timing.c")
        .expect("timing bank producer source");
    assert!(
        !source.contains("STATS"),
        "timing producer must not name the legacy aggregate map"
    );
}

/// 5.15 refusal cell: without helper 181, counter preparation refuses
/// with the kernel token before parsing or charging anything. Runs on
/// pre-5.17 kernels with BPF privilege; the 6.1/6.6/host positive side
/// is the existing growth cells, which must keep passing unmodified.
#[test]
#[ignore = "requires the default build with embedded counter objects, BPF privilege and a pre-5.17 kernel"]
fn counter_preparation_refuses_without_bpf_loop_on_old_kernels() {
    use super::super::BpfLoopVerdict;
    assert_eq!(env!("P11SCOPE_COUNTER_OBJECTS_ENABLED"), "1");
    assert_eq!(
        env!("P11SCOPE_COUNTER_OBJECTS_OUTPUTS"),
        "counts-bank-growth-v2,timestamps-bank-growth-v2,latency-bank-growth-v2"
    );
    // Wrong kernel for this cell fails loud here, never as a vacuous pass.
    assert!(
        matches!(
            super::super::kernel_bpf_loop_probe(),
            BpfLoopVerdict::Unavailable(_)
        ),
        "this refusal cell runs only where the kernel lacks helper 181"
    );
    // Embedded bytes, never staged OUT_DIR files: privileged cells
    // also run from a delivered binary (CI shards, Fedora live
    // hosts), where the build directory does not exist.
    let bytes = counter_object_for_mode(CounterMode::Counts);
    let pool = SemanticResourcePool::reference_limit(4 * 1024 * 1024 * 1024);
    let baseline = pool.snapshot().charged_bytes;
    let envelope = BankReservation {
        retained_bytes: 1024 * 1024 * 1024,
        transient_bytes: 512 * 1024 * 1024,
        metadata_bytes: 64 * 1024 * 1024,
        file_descriptors: 1_048_576,
    };
    let refused = CounterPreparation::new(bytes, envelope, &pool.reserver());
    let Err(error) = refused else {
        panic!("old-kernel preparation must refuse");
    };
    let text = format!("{error:#}");
    assert!(
        text.starts_with("counter-mode-unavailable-on-kernel:"),
        "{text}"
    );
    assert_eq!(pool.snapshot().charged_bytes, baseline);
}

#[test]
fn counter_spec_prepares_requested_mode() {
    use super::super::{AttachBackend, BpfLoopVerdict};
    if env!("P11SCOPE_COUNTER_OBJECTS_ENABLED") != "1" {
        // Disabled builds refuse at the build gate (twin below); the
        // healthy path needs embedded objects.
        return;
    }
    for mode in [
        CounterMode::Counts,
        CounterMode::Timestamps,
        CounterMode::Latency,
    ] {
        let pool = SemanticResourcePool::reference_limit(1024 * 1024 * 1024);
        let baseline = pool.snapshot().charged_bytes;
        assert!(!super::counter_object_for_mode(mode).is_empty());
        let spec =
            super::CounterSpec::for_production(mode, 8, pool.reserver()).expect("spec sizes");
        let prepared = spec
            .prepare_with_probe_and_cpus(
                AttachBackend::Singles,
                || BpfLoopVerdict::Available,
                Some(8),
            )
            .expect("spec prepares");
        assert_eq!(prepared.banks.geometry_mode(), mode);
        assert!(
            pool.snapshot().charged_bytes > baseline,
            "{mode:?}: preparation holds terminal, keepalive and scratch"
        );
    }
}

#[test]
fn counter_spec_production_prepare_matches_probe_and_build() {
    use super::super::AttachBackend;
    let pool = SemanticResourcePool::reference_limit(1024 * 1024 * 1024);
    let cpus = aya::util::nr_cpus().expect("possible CPUs");
    let spec = super::CounterSpec::for_production(CounterMode::Counts, cpus, pool.reserver())
        .expect("spec sizes");
    match spec.prepare(AttachBackend::Singles) {
        Ok(prepared) => {
            assert_eq!(
                env!("P11SCOPE_COUNTER_OBJECTS_ENABLED"),
                "1",
                "success needs embedded objects"
            );
            assert_eq!(prepared.banks.geometry_mode(), CounterMode::Counts);
        }
        Err(error) => {
            let text = format!("{error:#}");
            assert!(
                text.contains("counter-mode-unavailable-in-build")
                    || text.starts_with("counter-mode-unavailable-on-kernel:"),
                "production prepare refuses only at the build or kernel gate: {text}"
            );
        }
    }
}

#[test]
fn counter_spec_refuses_when_objects_disabled() {
    use super::super::{AttachBackend, BpfLoopVerdict};
    if env!("P11SCOPE_COUNTER_OBJECTS_ENABLED") == "1" {
        assert_eq!(
            env!("P11SCOPE_COUNTER_OBJECTS_OUTPUTS"),
            "counts-bank-growth-v2,timestamps-bank-growth-v2,latency-bank-growth-v2"
        );
        return;
    }
    let pool = SemanticResourcePool::reference_limit(64 * 1024 * 1024);
    let baseline = pool.snapshot().charged_bytes;
    for mode in [
        CounterMode::Counts,
        CounterMode::Timestamps,
        CounterMode::Latency,
    ] {
        let spec =
            super::CounterSpec::for_production(mode, 8, pool.reserver()).expect("spec sizes");
        let Err(error) = spec.prepare_with_probe_and_cpus(
            AttachBackend::Singles,
            || BpfLoopVerdict::Available,
            Some(8),
        ) else {
            panic!("{mode:?}: disabled builds must refuse preparation");
        };
        assert!(
            format!("{error:#}").contains("counter-mode-unavailable-in-build"),
            "{mode:?}: {error:#}"
        );
    }
    assert_eq!(
        pool.snapshot().charged_bytes,
        baseline,
        "build refusal charges nothing and attaches zero links (no session)"
    );
}

#[test]
fn counter_spec_prepare_validates_envelope() {
    use super::super::{AttachBackend, BpfLoopVerdict};
    let pool = SemanticResourcePool::reference_limit(64 * 1024 * 1024);
    let zero = BankReservation {
        retained_bytes: 0,
        transient_bytes: 0,
        metadata_bytes: 0,
        file_descriptors: 0,
    };
    let spec = super::CounterSpec::new(CounterMode::Counts, zero, pool.reserver());
    let Err(error) = spec.prepare_with_probe_and_cpus(
        AttachBackend::Singles,
        || BpfLoopVerdict::Available,
        Some(8),
    ) else {
        panic!("a zero envelope must refuse");
    };
    let text = format!("{error:#}");
    if env!("P11SCOPE_COUNTER_OBJECTS_ENABLED") == "1" {
        assert!(text.contains("invalid counter reservation"), "{text}");
    } else {
        assert!(text.contains("counter-mode-unavailable-in-build"), "{text}");
    }
}

#[test]
fn counter_rv_key_pool_matches_geometry() {
    for mode in [
        CounterMode::Counts,
        CounterMode::Timestamps,
        CounterMode::Latency,
    ] {
        let geometry = super::BankGeometry::checked(mode, 16, 512).unwrap();
        assert_eq!(geometry.rv_keys(), super::COUNTER_RV_KEY_POOL);
    }
}

#[test]
fn counter_stage_envelope_funds_first_512_fds() {
    let history = plan(512);
    let envelope = super::estimate_counter_stage_reservation(
        CounterMode::Counts,
        16,
        512,
        &history.slots,
        0,
        512,
        0,
        12,
        1,
        0,
        Some((0, 0)),
    )
    .unwrap();
    // 512 endpoints times two link FDs, plus one bank and one transient:
    // the soft-1024 failure twin's `needed >= 1026` floor.
    assert_eq!(envelope.file_descriptors, 1026);
}

// ---- selected-detail toggle (A2.8, R5) ----

/// Same-provider slots with distinct offsets: the growth shape the
/// privileged toggle cells stage (bank 0 full, bank 1 entered).
/// Shared with the 6.15 detail adapter's tests (which stage their
/// own broad banks through the same genuine publication path).
pub(crate) fn toggle_object_plan(object: PinnedObjectId, count: u32) -> AttachPlan {
    AttachPlan::from_slots_with_policy(
        (0..count)
            .map(|index| {
                let mut target = slot(index, 0);
                target.object = object;
                target.file_offset = 0x80 + u64::from(index) * 0x10;
                target.names = vec![format!("C_Toggle{index:04x}")];
                target
            })
            .collect(),
        crate::plan::AdmissionPolicy::counters(crate::capacity::CounterBudget::new(8192).unwrap()),
    )
    .unwrap()
}

/// Shared with the 6.15 detail adapter's tests.
pub(crate) fn toggle_provider(
    dir: &tempfile::TempDir,
    name: &str,
    bytes: &[u8],
) -> std::path::PathBuf {
    let path = dir.path().join(name);
    std::fs::write(&path, bytes).unwrap();
    path
}

/// Admission for 513+ same-provider slots: per-slot provider-copy
/// charges times staging overlap exceed the small growth reservation.
fn toggle_reservation() -> BankReservation {
    BankReservation {
        retained_bytes: 32 * 1024 * 1024,
        transient_bytes: 16 * 1024 * 1024,
        metadata_bytes: 1024 * 1024,
        file_descriptors: 4096,
    }
}

/// Scripted broad banks with `history` staged through the injected
/// map-I/O seam: published positions plus retained providers, the
/// same state the gate reads live. Shared with the 6.15 detail
/// adapter's tests (returns the banks only; the growth twin keeps
/// its own injected seam for trace asserts).
pub(crate) fn stage_toggle_banks(
    pool: &SemanticResourcePool,
    objects: &PinnedObjects,
    history: &mut AttachPlan,
) -> CounterBanks {
    let geometry =
        BankGeometry::checked(p11scope_ebpf_common::CounterMode::Counts, 16, 512).unwrap();
    let keepalive_bytes = CounterKeepalive::allocation_bytes(geometry).unwrap();
    let banks = CounterBanks {
        geometry,
        directory: Arc::new(Mutex::new(BankDirectory::counts_growth_v2())),
        keepalive: CounterKeepalive::precharge_with_geometry(
            &pool.reserver(),
            keepalive_bytes,
            geometry,
        )
        .unwrap(),
        cpus: 2,
        backend: crate::attach::AttachBackend::Singles,
        link_staging: Arc::new(AtomicU64::new(0)),
        terminal: None,
        detail_child_ring_bytes: crate::run::resolve_detail_child_ring_bytes(None),
        last_check: None,
    };
    let mut io = GrowthIo::new(pool);
    io.target_store = Some(objects);
    io.provider_owner = Some(&banks.keepalive.custody);
    // Size the staging envelope from the plan through the same
    // production estimator growth staging uses, floored by the
    // fixed reservation: small scenes keep their exact historical
    // charges, while WIDE-scale scenes (past the old 4096-FD
    // ceiling) stage instead of refusing `Budget`.
    let publication = {
        let mut directory = banks.directory.lock().unwrap();
        let end = history.slots.len() as u32;
        let new_banks = if end == 0 {
            0
        } else {
            (0..geometry.banks as usize)
                .filter(|&bank| {
                    directory.bank_ids.get(bank).copied().flatten().is_none()
                        && bank <= ((end - 1) / geometry.cells) as usize
                })
                .count()
        };
        let estimated = super::estimate_counter_stage_reservation(
            p11scope_ebpf_common::CounterMode::Counts,
            geometry.banks,
            geometry.cells,
            &history.slots,
            0,
            end,
            directory.positions.capacity(),
            2,
            new_banks,
            0,
            None,
        )
        .expect("toggle extent sizes");
        let floor = toggle_reservation();
        let reservation = BankReservation {
            retained_bytes: floor.retained_bytes.max(estimated.retained_bytes),
            transient_bytes: floor.transient_bytes.max(estimated.transient_bytes),
            metadata_bytes: floor.metadata_bytes.max(estimated.metadata_bytes),
            file_descriptors: floor.file_descriptors.max(estimated.file_descriptors),
        };
        directory.stage_with(&mut io, history, reservation, &pool.reserver())
    };
    assert!(
        matches!(publication, BankPublication::Published { .. }),
        "toggle prefix stages: {publication:?}"
    );
    banks
}

fn poison_toggle_mutex<T>(mutex: &Mutex<T>) {
    let _ = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
        let _guard = mutex.lock().unwrap();
        panic!("intentional toggle-test poison");
    }));
    assert!(mutex.is_poisoned(), "the mutex stays poisoned");
}

#[test]
fn detail_child_envelope_sizes_maps_fds_and_links() {
    use p11scope_ebpf_common::{CallStart, MAX_SLOTS, RV_ENTRIES, START_ENTRIES, SlotStats};
    // The detail child keeps the pre-v0.7.0 4 MiB ring by default.
    const DETAIL: u32 = crate::run::DETAIL_CHILD_RING_BYTES;
    assert_eq!(DETAIL, 4 * 1024 * 1024);
    assert_eq!(crate::run::resolve_detail_child_ring_bytes(None), DETAIL);
    assert_eq!(
        crate::run::resolve_detail_child_ring_bytes(Some(1 << 26)),
        1 << 26
    );
    let dir = tempfile::tempdir().unwrap();
    let path = toggle_provider(&dir, "provider.so", b"toggle child provider bytes");
    let objects =
        crate::discovery::identity::test_fixture::real_scan_pin(&path, None, 1, "toggle-digest");
    let object = objects.pinned().next().unwrap().id;
    let slots = toggle_object_plan(object, 1).slots;
    let copy = objects
        .retained_target_copy_allocation_charge(object)
        .unwrap();
    assert!(copy > 0, "a real provider copy charges nonzero bytes");
    let envelope = super::detail_child_envelope(&slots, &objects, 2, DETAIL).unwrap();
    let stats = MAX_SLOTS as usize * size_of::<SlotStats>() * 2;
    let start = START_ENTRIES as usize * (16 + size_of::<CallStart>());
    let rv = RV_ENTRIES as usize * (16 + 8 * 2);
    // Full child maps plus the documented control block and one
    // provider copy with staging overlap; nothing is per-endpoint
    // except the copies, because the child loads the full shape.
    assert_eq!(
        envelope.bytes,
        stats + start + rv + DETAIL as usize + 64 * 1024 + copy * 4
    );
    // Entry+return per endpoint plus map/pin/pidfd slack: the
    // worst case covers Singles exactly and Multi loosely.
    assert_eq!(envelope.file_descriptors, 2 + 64);
    let wide = toggle_object_plan(object, 512).slots;
    let wide_envelope = super::detail_child_envelope(&wide, &objects, 2, DETAIL).unwrap();
    assert_eq!(
        wide_envelope.bytes - envelope.bytes,
        copy * 4 * 511,
        "only provider copies scale with child endpoints"
    );
    assert_eq!(wide_envelope.file_descriptors, 2 * 512 + 64);
    // Floors: no child without endpoints, no Detailed child past the
    // slot bound, no per-CPU sizing without CPUs, no unknown object.
    assert_eq!(
        super::detail_child_envelope(&[], &objects, 2, DETAIL).unwrap_err(),
        super::DetailToggleRefusal::ChildShape
    );
    let over = toggle_object_plan(object, MAX_SLOTS + 1).slots;
    assert_eq!(
        super::detail_child_envelope(&over, &objects, 2, DETAIL).unwrap_err(),
        super::DetailToggleRefusal::ChildShape
    );
    assert_eq!(
        super::detail_child_envelope(&slots, &objects, 0, DETAIL).unwrap_err(),
        super::DetailToggleRefusal::Budget
    );
    let mut foreign_slot = slots[0].clone();
    foreign_slot.object = PinnedObjectId(object.0 + 1000);
    assert_eq!(
        super::detail_child_envelope(&[foreign_slot], &objects, 2, DETAIL).unwrap_err(),
        super::DetailToggleRefusal::Budget
    );
    assert_eq!(
        super::detail_child_envelope(&slots, &objects, usize::MAX, DETAIL).unwrap_err(),
        super::DetailToggleRefusal::Budget
    );
}

#[test]
fn counter_detail_reserve_charges_child_and_snapshots_broad() {
    let dir = tempfile::tempdir().unwrap();
    let path = toggle_provider(&dir, "provider.so", b"toggle broad provider bytes");
    let objects =
        crate::discovery::identity::test_fixture::real_scan_pin(&path, None, 1, "toggle-digest");
    let object = objects.pinned().next().unwrap().id;
    let pool = SemanticResourcePool::reference_limit(64 * 1024 * 1024);
    let mut history = toggle_object_plan(object, 513);
    let banks = stage_toggle_banks(&pool, &objects, &mut history);
    let custody = banks.keepalive.custody.lock().unwrap();
    assert!(
        custody.providers[512].is_some(),
        "bank-1 slot retains its provider"
    );
    drop(custody);
    let generation = NonZeroU64::new(7).unwrap();
    let child_slots = history.slots[512..513].to_vec();
    let expected = super::detail_child_envelope(
        &child_slots,
        &objects,
        aya::util::nr_cpus().unwrap(),
        crate::run::DETAIL_CHILD_RING_BYTES,
    )
    .unwrap();
    // Reserve additionally retains the bind-time identity: the
    // child slot keys, one retained live target for the distinct
    // child object (never the whole pin store), and the broad
    // share.
    let retained = child_slots.len() * std::mem::size_of::<crate::plan::AttachKey>()
        + std::mem::size_of::<(
            crate::discovery::identity::PinnedObjectId,
            crate::discovery::identity::RetainedInventoryTarget,
        )>()
        + objects
            .retained_target_copy_allocation_charge(object)
            .expect("provider copy charge sizes")
        + banks.keepalive.custody.lock().unwrap().providers[512]
            .as_ref()
            .unwrap()
            .retained_copy_allocation_charge()
            .expect("broad share charge sizes")
        + 3 * crate::semantics_edge::resources::OWNED_ALLOCATION_PADDING;
    let before = pool.snapshot().charged_bytes;
    let reservation = banks
        .reserve_detail_window(
            super::BroadToggleFacts {
                generation,
                stopped: false,
            },
            &history,
            &objects,
            512,
            child_slots.as_slice(),
            41,
            &pool.reserver(),
        )
        .unwrap();
    // The R6 child row plus the retained bind-time identity:
    // charged at reserve through the capture reserver, to the byte.
    assert_eq!(
        pool.snapshot().charged_bytes - before,
        expected.bytes + retained,
        "reserve charges exactly envelope plus retention"
    );
    assert_eq!(reservation.selected(), 512);
    assert_eq!(
        reservation.physical(),
        crate::plan::AttachKey {
            object,
            file_offset: 0x80 + 512 * 0x10,
        }
    );
    let mark = reservation.mark_before();
    assert_eq!((mark.seq, mark.generation), (41, generation));
    assert_eq!(
        mark.indices,
        (0..513).collect::<Vec<_>>(),
        "the before-mark carries every published original index"
    );
    assert_eq!(mark.transaction, NonZeroU64::new(2));
    // Binding assigns the sealed generation and keeps the marks.
    let window = reservation.bind_generation(9);
    assert_eq!(window.selected(), 512);
    assert_eq!(window.detail_generation(), 9);
    assert_eq!(window.mark_before().seq, 41);
}

#[test]
fn counter_detail_window_refuses_stopping_broad() {
    let dir = tempfile::tempdir().unwrap();
    let path = toggle_provider(&dir, "provider.so", b"toggle stopping provider bytes");
    let objects =
        crate::discovery::identity::test_fixture::real_scan_pin(&path, None, 1, "toggle-digest");
    let object = objects.pinned().next().unwrap().id;
    let pool = SemanticResourcePool::reference_limit(64 * 1024 * 1024);
    let mut history = toggle_object_plan(object, 513);
    let banks = stage_toggle_banks(&pool, &objects, &mut history);
    let child_slots = history.slots[512..513].to_vec();
    let charged = pool.snapshot().charged_bytes;
    assert_eq!(
        banks
            .reserve_detail_window(
                super::BroadToggleFacts {
                    generation: NonZeroU64::new(7).unwrap(),
                    stopped: true
                },
                &history,
                &objects,
                512,
                child_slots.as_slice(),
                41,
                &pool.reserver(),
            )
            .unwrap_err(),
        super::DetailToggleRefusal::BroadStopping
    );
    assert_eq!(
        pool.snapshot().charged_bytes,
        charged,
        "a refused reserve charges nothing"
    );
}

#[test]
fn counter_detail_window_refuses_unpublished_selection() {
    let dir = tempfile::tempdir().unwrap();
    let path = toggle_provider(&dir, "provider.so", b"toggle unpublished provider bytes");
    let objects =
        crate::discovery::identity::test_fixture::real_scan_pin(&path, None, 1, "toggle-digest");
    let object = objects.pinned().next().unwrap().id;
    let pool = SemanticResourcePool::reference_limit(64 * 1024 * 1024);
    let mut history = toggle_object_plan(object, 513);
    let banks = stage_toggle_banks(&pool, &objects, &mut history);
    // Genuine directory states, set directly: the transitions that
    // produce them belong to staging (covered there); the gate must
    // match every non-published state.
    {
        let mut directory = banks.directory.lock().unwrap();
        directory.positions[7].state = super::PositionState::Pending;
        directory.positions[8].state = super::PositionState::NeverPublishedRetired;
    }
    for selected in [7, 8, 513, 8191] {
        let child_slots = history.slots[..1].to_vec();
        assert_eq!(
            banks
                .reserve_detail_window(
                    super::BroadToggleFacts {
                        generation: NonZeroU64::new(7).unwrap(),
                        stopped: false
                    },
                    &history,
                    &objects,
                    selected,
                    child_slots.as_slice(),
                    41,
                    &pool.reserver(),
                )
                .unwrap_err(),
            super::DetailToggleRefusal::NotPublished,
            "selection {selected} is not a published broad row"
        );
    }
    // A plan row that no longer names its published key is not the
    // published selection either, even at a published index.
    let mut relabeled = history.clone();
    relabeled.slots[9].file_offset += 0x10;
    let child_slots = relabeled.slots[9..10].to_vec();
    assert_eq!(
        banks
            .reserve_detail_window(
                super::BroadToggleFacts {
                    generation: NonZeroU64::new(7).unwrap(),
                    stopped: false,
                },
                &relabeled,
                &objects,
                9,
                child_slots.as_slice(),
                41,
                &pool.reserver(),
            )
            .unwrap_err(),
        super::DetailToggleRefusal::NotPublished
    );
}

#[test]
fn counter_detail_window_refuses_foreign_and_changed_provider() {
    let dir = tempfile::tempdir().unwrap();
    let old_path = toggle_provider(&dir, "old-provider.so", b"identical owned provider bytes");
    let foreign_path = toggle_provider(
        &dir,
        "foreign-provider.so",
        b"identical owned provider bytes",
    );
    let old =
        crate::discovery::identity::test_fixture::real_scan_pin(&old_path, None, 1, "same-digest");
    let foreign = crate::discovery::identity::test_fixture::real_scan_pin(
        &foreign_path,
        None,
        2,
        "same-digest",
    );
    let object = old.pinned().next().unwrap().id;
    assert_eq!(foreign.pinned().next().unwrap().id, object);
    let pool = SemanticResourcePool::reference_limit(64 * 1024 * 1024);
    let mut history = toggle_object_plan(object, 513);
    let banks = stage_toggle_banks(&pool, &old, &mut history);
    let open = |objects: &PinnedObjects,
                child_slots: &[Slot],
                selected: u32|
     -> Result<super::DetailWindowReservation, super::DetailToggleRefusal> {
        banks.reserve_detail_window(
            super::BroadToggleFacts {
                generation: NonZeroU64::new(7).unwrap(),
                stopped: false,
            },
            &history,
            objects,
            selected,
            child_slots,
            41,
            &pool.reserver(),
        )
    };
    // Same local id, offset and content do not identify the held
    // file: the child covers the selected offset but names another
    // kernel file.
    let mut foreign_slots = toggle_object_plan(object, 1).slots;
    foreign_slots[0].file_offset = 0x80 + 512 * 0x10;
    assert_eq!(
        open(&foreign, foreign_slots.as_slice(), 512).unwrap_err(),
        super::DetailToggleRefusal::Foreign
    );
    // A child that does not cover the selected endpoint is foreign
    // to the selection, even on the same file.
    let elsewhere = history.slots[511..512].to_vec();
    assert_eq!(
        open(&old, elsewhere.as_slice(), 512).unwrap_err(),
        super::DetailToggleRefusal::Foreign
    );
    // An in-place rewrite keeps the kernel file but changes the
    // bytes: same file, changed provider.
    std::fs::write(&old_path, b"identical owned provider bytes, rewritten").unwrap();
    let child_slots = history.slots[512..513].to_vec();
    assert_eq!(
        open(&old, child_slots.as_slice(), 512).unwrap_err(),
        super::DetailToggleRefusal::Changed
    );
}

/// "Another library" is said only when it is known.
#[test]
fn a_child_object_that_nobody_can_place_is_not_called_foreign() {
    use super::DetailToggleRefusal as Refusal;
    for (sameness, refusal) in [
        (Sameness::Same, Refusal::Changed),
        (Sameness::CannotTell, Refusal::Unproven),
        (Sameness::Different, Refusal::Foreign),
    ] {
        assert_eq!(Refusal::of_another(sameness), refusal);
    }
}
