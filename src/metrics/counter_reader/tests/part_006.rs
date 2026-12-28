
/// Owning module for injected counter slots, mirroring what discovery
/// would have scanned: one heuristic table over the fixture endpoints,
/// bound to the fixture pins. The Engine rebuilds its plan from these
/// modules during loader arming; without them the rebuild retires every
/// injected slot and staging refuses Topology on the all-inactive plan.
fn counter_module_for_slots(
    provider: &std::path::Path,
    pins: &crate::discovery::identity::PinnedObjects,
    object: crate::discovery::identity::PinnedObjectId,
    slots: &[Slot],
) -> crate::discovery::identity::ReconciledModule {
    use crate::discovery::scan::{ScannedEntry, ScannedModule, ScannedTable};
    let key = pins.summary(object).unwrap().key;
    // The loader-arming rebuild re-binds this module against the pins,
    // and the bind key includes the mount namespace. `real_scan_pin`
    // records a synthetic `{device: 1, inode: minor}` namespace, so the
    // module must reproduce it exactly or the bind drops the module.
    let mount_namespace = crate::process::MountNamespaceId {
        device: 1,
        inode: key.device.minor,
    };
    let path = provider.display().to_string();
    let entries = slots
        .iter()
        .map(|slot| ScannedEntry {
            name: "C_Sign",
            object: key,
            object_path: path.clone(),
            file_offset: slot.file_offset,
        })
        .collect::<Vec<_>>();
    crate::discovery::identity::ReconciledModule {
        scanned: ScannedModule {
            table_decode_attempted: false,
            key_is_identity: false,
            module_hint: None,
            mapped_identity: None,
            view: crate::process::ProcessViewId::for_test(0),
            mount_namespace,
            key,
            double_loaded: false,
            same_file_loads: 1,
            pre_copy_up: None,
            path,
            tables_scan_finished: false,
            tables_decode_stopped: false,
            decoder_abi: Some(scopekit_elf::ElfAbi::Lp64),
            exports: vec!["C_GetFunctionList".to_string()],
            tables: vec![ScannedTable {
                version: (2, 40),
                walk: "full",
                entries,
                null_entries: vec![],
                unpinned: vec![],
                address: 0x7000,
                file_offset: Some(0),
                live_return: false,
                manifest_supported: false,
                extension_impossible: false,
            }],
            interfaces: vec![],
        },
        object,
        entry_objects: vec![vec![object; slots.len()]],
        forward_verified: vec![vec![false; slots.len()]],
        exports: Default::default(),
        getter_present: false,
        witness_fault: false,
    }
}

fn engine_over_counter_fixture(
    parts: &mut EngineCounterFixture,
    slots: Vec<Slot>,
) -> crate::discovery::engine::Engine {
    let pid = parts.fixture.child.id();
    engine_over_counter_fixture_with_scope(parts, slots, crate::attach::Scope::Pid(pid))
}

fn engine_over_counter_fixture_with_scope(
    parts: &mut EngineCounterFixture,
    slots: Vec<Slot>,
    scope: crate::attach::Scope,
) -> crate::discovery::engine::Engine {
    let mut engine = crate::discovery::engine::Engine::empty_for_test();
    let pid = parts.fixture.child.id();
    let view =
        crate::process::ProcessView::open(crate::process::ProcessViewId::for_test(0), pid).unwrap();
    let modules = vec![counter_module_for_slots(
        &parts.provider,
        &parts.pins,
        parts.object,
        &slots,
    )];
    let plan = crate::plan::AttachPlan::from_slots_with_policy(
        slots,
        crate::plan::AdmissionPolicy::detailed(),
    )
    .unwrap();
    let pins = std::mem::replace(
        &mut parts.pins,
        crate::discovery::identity::PinnedObjects::empty(),
    );
    engine.inject_counter_start_state_for_test(scope, vec![view], plan, pins, modules);
    engine
}

/// The published endpoint count, as a collection pass reads it.
fn published_endpoints(
    session: &crate::attach::Session,
    engine: &crate::discovery::engine::Engine,
) -> usize {
    session
        .counter_bank_view(engine.plan(), engine.pinned(), &engine.counter_reserver())
        .unwrap()
        .snapshot()
        .original_indices()
        .len()
}

#[test]
#[ignore = "requires LP64 counter-bank-growth fixtures and authorized native Multi staging as root: Engine-driven first-512 Counts staging"]
fn counter_engine_stages_first_512_counts_multi_lp64() {
    if env!("P11SCOPE_COUNTER_OBJECTS_ENABLED") != "1" {
        crate::attach::counter_banks::assert_counter_build_omitted_twin(
            "metrics::counter_reader::tests::counter_engine_stages_first_512_counts_multi_lp64",
        );
        return;
    }
    let mut parts = engine_counter_fixture();
    let first = parts.slots[..512].to_vec();
    let mut engine = engine_over_counter_fixture(&mut parts, first);
    let session = engine
        .start_session(
            crate::attach::CapturePolicy::Counter(CounterMode::Counts),
            None,
            crate::attach::BackendSelection::Multi,
        )
        .unwrap();
    assert_native_growth_backend(&session, crate::attach::AttachBackend::Multi, true);
    assert_eq!(published_endpoints(&session, &engine), 512);
    // S9 Multi finite-stop proof: teardown reuses the existing drop
    // path with no new machinery, and a Multi detach of one link per
    // object completes promptly. The Singles stop-estimate twin is a
    // later slice (its ~16k-link detach is the slow one).
    let stop = std::time::Instant::now();
    drop(session);
    drop(engine);
    assert!(
        stop.elapsed() < std::time::Duration::from_secs(120),
        "Multi counter stop is finite and prompt, took {:?}",
        stop.elapsed()
    );
}

#[test]
#[ignore = "requires LP64 counter-bank-growth fixtures and authorized native Multi staging as root: Engine-driven growth to 8192, then an atomic over-ceiling refusal"]
fn counter_engine_growth_over_ceiling_refuses_atomically_lp64() {
    if env!("P11SCOPE_COUNTER_OBJECTS_ENABLED") != "1" {
        crate::attach::counter_banks::assert_counter_build_omitted_twin(
            "metrics::counter_reader::tests::counter_engine_growth_over_ceiling_refuses_atomically_lp64",
        );
        return;
    }
    let mut parts = engine_counter_fixture();
    let first = parts.slots[..512].to_vec();
    let mut engine = engine_over_counter_fixture(&mut parts, first);
    let mut session = engine
        .start_session(
            crate::attach::CapturePolicy::Counter(CounterMode::Counts),
            None,
            crate::attach::BackendSelection::Multi,
        )
        .unwrap();
    // Grow to the 8192 endpoint ceiling through the production apply path.
    let full = parts.slots.clone();
    let fresh = full[512..].to_vec();
    let plan = crate::plan::AttachPlan::from_slots_with_policy(
        full,
        crate::plan::AdmissionPolicy::Counters(
            crate::capacity::CounterBudget::new(8192).unwrap(),
        ),
    )
    .unwrap();
    let (completed, failed, partials) = engine
        .apply_counter_growth_for_test(&mut session, plan, fresh, repin_counter_fixture(&parts))
        .unwrap();
    assert_eq!((completed, failed), (7680, 0));
    assert!(
        partials.is_empty(),
        "clean growth marks no PARTIAL: {partials:?}"
    );
    assert_eq!(
        published_endpoints(&session, &engine),
        8192
    );
    // One endpoint past the ceiling refuses atomically. Validated plan
    // constructors cap at 8192, so the twin hand-extends the plan to
    // reach the staging gate — the same gate production hits for memory
    // over-ceiling on larger hosts (unreachable for counts at this
    // host's CPU count, where the ceiling is the full 8192).
    let mut past = parts.slots.clone();
    let mut last = parts.extra.clone();
    last.index = 8192;
    past.push(last);
    let fresh = past[8192..].to_vec();
    let mut plan = crate::plan::AttachPlan::from_slots_with_policy(
        past[..8192].to_vec(),
        crate::plan::AdmissionPolicy::Counters(
            crate::capacity::CounterBudget::new(8192).unwrap(),
        ),
    )
    .unwrap();
    plan.slots.push(past[8192].clone());
    let (completed, failed, partials) = engine
        .apply_counter_growth_for_test(&mut session, plan, fresh, repin_counter_fixture(&parts))
        .unwrap();
    assert_eq!(completed, 0);
    assert_eq!(failed, 0);
    assert_eq!(partials.len(), 1);
    assert!(
        partials[0].contains("8193 endpoints exceed the 8192 counter ceiling"),
        "refusal states the budget in plain words with the counts: {}",
        partials[0]
    );
    assert_eq!(
        published_endpoints(&session, &engine),
        8192,
        "the published prefix stays intact"
    );
    // The intact prefix stays readable through the collection path.
    let mut collection = crate::metrics::CaptureCollection::new(Some(
        crate::metrics::CounterCaptureInputs::new(
            CounterMode::Counts,
            8192,
            65536,
            engine.counter_reserver(),
        ),
    ));
    let snapshot = collection
        .fresh(&session, engine.plan(), engine.pinned(), true)
        .unwrap();
    assert_eq!(snapshot.reports().len(), 8192);
    drop(session);
    drop(engine);
}

/// Exclusively owned cgroup for counter scope cells: the fixture child
/// moves in, so it is the only in-scope task and no foreign discovery
/// record disturbs the deterministic prefix. Declared before the
/// fixture so it drops (and removes the emptied dir) after the child.
struct OwnedCounterCgroup {
    path: std::path::PathBuf,
}

impl OwnedCounterCgroup {
    fn create() -> std::io::Result<Self> {
        let path = std::path::PathBuf::from(format!(
            "/sys/fs/cgroup/p11scope-a27counter-{}",
            std::process::id()
        ));
        std::fs::create_dir(&path)?;
        Ok(Self { path })
    }

    fn move_in(&self, pid: u32) -> std::io::Result<()> {
        std::fs::write(self.path.join("cgroup.procs"), pid.to_string())
    }
}

impl Drop for OwnedCounterCgroup {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir(&self.path);
    }
}

#[test]
#[ignore = "requires LP64 counter-bank-growth fixtures, a cgroup v2 hierarchy, and authorized native Multi staging as root: Engine-driven cgroup growth to 8192, then an atomic over-ceiling refusal"]
fn counter_engine_growth_cgroup_counts_multi_lp64() {
    if env!("P11SCOPE_COUNTER_OBJECTS_ENABLED") != "1" {
        crate::attach::counter_banks::assert_counter_build_omitted_twin(
            "metrics::counter_reader::tests::counter_engine_growth_cgroup_counts_multi_lp64",
        );
        return;
    }
    let group =
        OwnedCounterCgroup::create().expect("cgroup v2 hierarchy for the counter cgroup cell");
    let mut parts = engine_counter_fixture();
    group
        .move_in(parts.fixture.child.id())
        .expect("fixture child joins the owned cgroup");
    let first = parts.slots[..512].to_vec();
    let scope = crate::scope::cgroup(&group.path).expect("retained cgroup scope");
    let mut engine = engine_over_counter_fixture_with_scope(&mut parts, first, scope);
    let mut session = engine
        .start_session(
            crate::attach::CapturePolicy::Counter(CounterMode::Counts),
            None,
            crate::attach::BackendSelection::Multi,
        )
        .unwrap();
    assert_eq!(published_endpoints(&session, &engine), 512);
    // Cgroup growth stages through the same seam as PID growth.
    let full = parts.slots.clone();
    let fresh = full[512..].to_vec();
    let plan = crate::plan::AttachPlan::from_slots_with_policy(
        full,
        crate::plan::AdmissionPolicy::Counters(
            crate::capacity::CounterBudget::new(8192).unwrap(),
        ),
    )
    .unwrap();
    let (completed, failed, partials) = engine
        .apply_counter_growth_for_test(&mut session, plan, fresh, repin_counter_fixture(&parts))
        .unwrap();
    assert_eq!((completed, failed), (7680, 0));
    assert!(
        partials.is_empty(),
        "clean growth marks no PARTIAL: {partials:?}"
    );
    assert_eq!(
        published_endpoints(&session, &engine),
        8192
    );
    // One endpoint past the ceiling refuses atomically; the published
    // prefix stays intact.
    let mut past = parts.slots.clone();
    let mut last = parts.extra.clone();
    last.index = 8192;
    past.push(last);
    let fresh = past[8192..].to_vec();
    let mut plan = crate::plan::AttachPlan::from_slots_with_policy(
        past[..8192].to_vec(),
        crate::plan::AdmissionPolicy::Counters(
            crate::capacity::CounterBudget::new(8192).unwrap(),
        ),
    )
    .unwrap();
    plan.slots.push(past[8192].clone());
    let (completed, failed, partials) = engine
        .apply_counter_growth_for_test(&mut session, plan, fresh, repin_counter_fixture(&parts))
        .unwrap();
    assert_eq!(completed, 0);
    assert_eq!(failed, 0);
    assert_eq!(partials.len(), 1);
    assert!(
        partials[0].contains("8193 endpoints exceed the 8192 counter ceiling"),
        "refusal states the budget in plain words with the counts: {}",
        partials[0]
    );
    assert_eq!(
        published_endpoints(&session, &engine),
        8192,
        "the published prefix stays intact"
    );
    eprintln!("COUNTER_ENGINE_CGROUP_GROWTH published=8192 over_ceiling_partials=1");
    drop(session);
    drop(engine);
}

#[test]
#[ignore = "requires LP64 counter-bank-growth fixtures and authorized native Multi staging as root: Engine-driven system growth to 8192, then an atomic over-ceiling refusal"]
fn counter_engine_growth_system_counts_multi_lp64() {
    if env!("P11SCOPE_COUNTER_OBJECTS_ENABLED") != "1" {
        crate::attach::counter_banks::assert_counter_build_omitted_twin(
            "metrics::counter_reader::tests::counter_engine_growth_system_counts_multi_lp64",
        );
        return;
    }
    let mut parts = engine_counter_fixture();
    let first = parts.slots[..512].to_vec();
    let mut engine =
        engine_over_counter_fixture_with_scope(&mut parts, first, crate::attach::Scope::System);
    let mut session = engine
        .start_session(
            crate::attach::CapturePolicy::Counter(CounterMode::Counts),
            None,
            crate::attach::BackendSelection::Multi,
        )
        .unwrap();
    // Foreign execs during start may have appended keys through real
    // discovery, so grow the CURRENT plan to the ceiling instead of
    // assuming the deterministic 512 prefix. Nothing processes
    // discovery between the manual applies below, so the over-ceiling
    // delta below is exact.
    let current = engine.plan().slots.clone();
    let high_water = current.len();
    assert!(
        (512..8192).contains(&high_water),
        "start stages the 512 prefix plus bounded foreign keys, got {high_water}"
    );
    // The view refuses a plan whose length differs from the staged
    // positions, so reading it proves every adopted slot staged once.
    assert!(published_endpoints(&session, &engine) <= high_water);
    let staged: std::collections::BTreeSet<_> = current
        .iter()
        .map(|slot| (slot.object, slot.file_offset))
        .collect();
    let mut candidate_slots = current;
    let mut fresh = Vec::new();
    for slot in &parts.slots {
        if candidate_slots.len() == 8192 {
            break;
        }
        if staged.contains(&(slot.object, slot.file_offset)) {
            continue;
        }
        let mut grown = slot.clone();
        grown.index = candidate_slots.len() as u32;
        candidate_slots.push(grown.clone());
        fresh.push(grown);
    }
    assert_eq!(
        candidate_slots.len(),
        8192,
        "the fixture holds the ceiling plus foreign headroom"
    );
    let plan = crate::plan::AttachPlan::from_slots_with_policy(
        candidate_slots,
        crate::plan::AdmissionPolicy::Counters(
            crate::capacity::CounterBudget::new(8192).unwrap(),
        ),
    )
    .unwrap();
    let fresh_len = fresh.len();
    let (completed, failed, partials) = engine
        .apply_counter_growth_for_test(&mut session, plan, fresh, repin_counter_fixture(&parts))
        .unwrap();
    assert_eq!((completed, failed), (fresh_len, 0));
    assert!(published_endpoints(&session, &engine) <= 8192);
    assert_eq!(engine.plan().slots.len(), 8192, "growth reaches the ceiling");
    // One endpoint past the ceiling refuses atomically; the published
    // prefix stays intact. PARTIALs are cumulative, so the refusal
    // adds exactly one to whatever foreign applies marked. The budget
    // check precedes the key checks, so the PID-mirror plan refuses
    // with the budget token regardless of foreign keys.
    let mut past = parts.slots.clone();
    let mut last = parts.extra.clone();
    last.index = 8192;
    past.push(last);
    let fresh = past[8192..].to_vec();
    let mut plan = crate::plan::AttachPlan::from_slots_with_policy(
        past[..8192].to_vec(),
        crate::plan::AdmissionPolicy::Counters(
            crate::capacity::CounterBudget::new(8192).unwrap(),
        ),
    )
    .unwrap();
    plan.slots.push(past[8192].clone());
    let (completed, failed, over_partials) = engine
        .apply_counter_growth_for_test(&mut session, plan, fresh, repin_counter_fixture(&parts))
        .unwrap();
    assert_eq!(completed, 0);
    assert_eq!(failed, 0);
    assert_eq!(
        over_partials.len(),
        partials.len() + 1,
        "the refusal adds exactly one PARTIAL: {over_partials:?} vs {partials:?}"
    );
    assert!(
        over_partials.last().is_some_and(
            |reason| reason.contains("8193 endpoints exceed the 8192 counter ceiling")
        ),
        "refusal states the budget in plain words with the counts: {over_partials:?}"
    );
    assert!(published_endpoints(&session, &engine) <= 8192);
    assert_eq!(engine.plan().slots.len(), 8192, "the published prefix stays intact");
    eprintln!("COUNTER_ENGINE_SYSTEM_GROWTH endpoints=8192 over_ceiling_delta=1");
    drop(session);
    drop(engine);
}

/// Parse the Singles stop estimate line the product prints into
/// its link count and estimated seconds. Returns `None` when the
/// line or either number is missing, so callers fail loudly instead
/// of bounding against a guess.
fn parse_singles_stop_estimate(text: &str) -> Option<(usize, u64)> {
    let line = text
        .lines()
        .find(|line| line.contains("probe links one at a time"))?;
    let links = line
        .split("closing ")
        .nth(1)?
        .split(" probe links")
        .next()?
        .trim()
        .parse::<usize>()
        .ok()?;
    let secs = line
        .split("about ")
        .nth(1)?
        .split(" s,")
        .next()?
        .trim()
        .parse::<u64>()
        .ok()?;
    Some((links, secs))
}

#[test]
fn singles_stop_estimate_parser_reads_links_and_seconds() {
    // The product's exact estimate shape, plus the small historical
    // line from the detach tests.
    assert_eq!(
        parse_singles_stop_estimate(
            "p11scope: closing 8192 probe links one at a time (no batched uprobe detach on this kernel); up to about 410 s, progress follows\n"
        ),
        Some((8192, 410))
    );
    assert_eq!(
        parse_singles_stop_estimate(
            "p11scope: closing 40 probe links one at a time (no batched uprobe detach on this kernel); up to about 2 s, progress follows\n"
        ),
        Some((40, 2))
    );
    // A missing line or unparsable numbers refuse instead of guessing.
    assert_eq!(parse_singles_stop_estimate("no estimate here\n"), None);
    assert_eq!(
        parse_singles_stop_estimate(
            "p11scope: closing many probe links one at a time; about soon s, progress follows\n"
        ),
        None
    );
}

#[test]
#[ignore = "requires LP64 counter-bank-growth fixtures and authorized native Singles staging as root: Engine-driven Singles growth to 8192, then a stop that prints the one-at-a-time detach estimate"]
fn counter_singles_stop_prints_detach_estimate_lp64() {
    if env!("P11SCOPE_COUNTER_OBJECTS_ENABLED") != "1" {
        crate::attach::counter_banks::assert_counter_build_omitted_twin(
            "metrics::counter_reader::tests::counter_singles_stop_prints_detach_estimate_lp64",
        );
        return;
    }
    // Singles growth is backend selection, not a separate code path:
    // the same Engine seams stage and grow, and the stop reuses the
    // existing detach drive with no new machinery.
    let mut parts = engine_counter_fixture();
    let first = parts.slots[..512].to_vec();
    let mut engine = engine_over_counter_fixture(&mut parts, first);
    let mut session = engine
        .start_session(
            crate::attach::CapturePolicy::Counter(CounterMode::Counts),
            None,
            crate::attach::BackendSelection::Singles,
        )
        .unwrap();
    assert_eq!(published_endpoints(&session, &engine), 512);
    let full = parts.slots.clone();
    let fresh = full[512..].to_vec();
    let plan = crate::plan::AttachPlan::from_slots_with_policy(
        full,
        crate::plan::AdmissionPolicy::Counters(
            crate::capacity::CounterBudget::new(8192).unwrap(),
        ),
    )
    .unwrap();
    let (completed, failed, partials) = engine
        .apply_counter_growth_for_test(&mut session, plan, fresh, repin_counter_fixture(&parts))
        .unwrap();
    assert_eq!((completed, failed), (7680, 0));
    assert!(
        partials.is_empty(),
        "clean growth marks no PARTIAL: {partials:?}"
    );
    assert_eq!(
        published_endpoints(&session, &engine),
        8192
    );
    // The detach estimate is a verbose diagnostic; enable it around the
    // driven stop (this privileged case runs in its own process).
    // The crate-wide guard also restores on panic.
    let _guard = crate::cli::VerbosityTestGuard::set(crate::cli::TextVerbosity::Verbose);
    let stop = std::time::Instant::now();
    let mut out = Vec::new();
    let detached = session.detach_producers_driven(|| false, &mut out);
    detached.unwrap();
    drop(_guard);
    let wall = stop.elapsed();
    let text = String::from_utf8(out).unwrap();
    assert!(
        text.contains("closing ") && text.contains("probe links one at a time"),
        "Singles stop prints the detach estimate: {text:?}"
    );
    // The bound derives from the product's own estimate: twice the
    // printed seconds. Singles stops must be correct and finite and
    // disclosed, not fast; the factor keeps the finiteness check
    // while the estimate carries the rate.
    let (links, estimate_secs) = parse_singles_stop_estimate(&text)
        .expect("the printed estimate parses into a link count and seconds");
    let bound = std::time::Duration::from_secs(estimate_secs.saturating_mul(2));
    assert!(
        wall < bound,
        "Singles counter stop is finite: {links} links took {wall:?} against twice the printed {estimate_secs} s estimate"
    );
    eprintln!("COUNTER_SINGLES_STOP wall_ms={}", wall.as_millis());
    drop(session);
    drop(engine);
}

#[test]
#[ignore = "requires LP64 counter-bank-growth fixtures and authorized native Multi staging as root: Engine-driven Multi stop prints no one-at-a-time detach estimate"]
fn counter_multi_stop_prints_no_detach_estimate_lp64() {
    if env!("P11SCOPE_COUNTER_OBJECTS_ENABLED") != "1" {
        crate::attach::counter_banks::assert_counter_build_omitted_twin(
            "metrics::counter_reader::tests::counter_multi_stop_prints_no_detach_estimate_lp64",
        );
        return;
    }
    let mut parts = engine_counter_fixture();
    let first = parts.slots[..512].to_vec();
    let mut engine = engine_over_counter_fixture(&mut parts, first);
    let mut session = engine
        .start_session(
            crate::attach::CapturePolicy::Counter(CounterMode::Counts),
            None,
            crate::attach::BackendSelection::Multi,
        )
        .unwrap();
    assert_eq!(published_endpoints(&session, &engine), 512);
    let stop = std::time::Instant::now();
    let mut out = Vec::new();
    session.detach_producers_driven(|| false, &mut out).unwrap();
    let wall = stop.elapsed();
    let text = String::from_utf8(out).unwrap();
    assert!(
        !text.contains("probe links one at a time"),
        "Multi stop prints no detach estimate: {text:?}"
    );
    assert!(
        wall < std::time::Duration::from_secs(120),
        "Multi counter stop is finite and prompt, took {wall:?}"
    );
    eprintln!("COUNTER_MULTI_STOP_NO_ESTIMATE completed=1");
    drop(session);
    drop(engine);
}

#[test]
#[ignore = "requires LP64 counter-bank-growth fixtures and authorized native Singles staging as root: a second stop signal abandons a Singles counter detach promptly with the typed interruption"]
fn counter_singles_stop_second_signal_abandons_lp64() {
    if env!("P11SCOPE_COUNTER_OBJECTS_ENABLED") != "1" {
        crate::attach::counter_banks::assert_counter_build_omitted_twin(
            "metrics::counter_reader::tests::counter_singles_stop_second_signal_abandons_lp64",
        );
        return;
    }
    // The run_abandon_report harness shape at session level: the drive
    // runs on this thread while a second signal arrives from another,
    // and the drive returns the typed interruption instead of joining
    // the remaining closes.
    use std::sync::Arc;
    use std::sync::atomic::{AtomicBool, Ordering};
    let mut parts = engine_counter_fixture();
    let first = parts.slots[..512].to_vec();
    let mut engine = engine_over_counter_fixture(&mut parts, first);
    let mut session = engine
        .start_session(
            crate::attach::CapturePolicy::Counter(CounterMode::Counts),
            None,
            crate::attach::BackendSelection::Singles,
        )
        .unwrap();
    let grown = parts.slots[..2048].to_vec();
    let fresh = grown[512..].to_vec();
    let plan = crate::plan::AttachPlan::from_slots_with_policy(
        grown,
        crate::plan::AdmissionPolicy::Counters(
            crate::capacity::CounterBudget::new(8192).unwrap(),
        ),
    )
    .unwrap();
    let (completed, failed, _) = engine
        .apply_counter_growth_for_test(&mut session, plan, fresh, repin_counter_fixture(&parts))
        .unwrap();
    assert_eq!((completed, failed), (1536, 0));
    let second = Arc::new(AtomicBool::new(false));
    let flag = Arc::clone(&second);
    let signal = std::thread::spawn(move || {
        std::thread::sleep(std::time::Duration::from_millis(100));
        flag.store(true, Ordering::SeqCst);
    });
    // The one-shot estimate is a verbose diagnostic; enable it around the
    // driven stop (this privileged case runs in its own process).
    // The crate-wide guard also restores on panic.
    let _guard = crate::cli::VerbosityTestGuard::set(crate::cli::TextVerbosity::Verbose);
    let stop = std::time::Instant::now();
    let mut out = Vec::new();
    let error = session
        .detach_producers_driven(|| second.load(Ordering::SeqCst), &mut out)
        .unwrap_err();
    drop(_guard);
    let wall = stop.elapsed();
    signal.join().unwrap();
    assert!(
        error.is::<crate::attach::CleanupInterrupted>(),
        "second signal abandons with the typed interruption: {error:?}"
    );
    let text = String::from_utf8(out).unwrap();
    assert!(
        text.contains("probe links one at a time"),
        "the one-shot estimate still prints before abandonment: {text:?}"
    );
    assert!(
        wall < std::time::Duration::from_secs(30),
        "abandonment is prompt, took {wall:?}"
    );
    eprintln!(
        "COUNTER_SINGLES_ABANDON interrupted=1 wall_ms={}",
        wall.as_millis()
    );
    drop(session);
    drop(engine);
}

/// Engine-driven growth for one timing mode on Multi: stage the first
/// 512, grow to the 8192 ceiling through the production apply path,
/// then refuse one past the ceiling atomically with the prefix intact.
/// At most 88 CPUs every mode affords the full 8192 ceiling.
fn engine_timing_growth_cell(mode: CounterMode, marker: &str) {
    let mut parts = engine_counter_fixture();
    let first = parts.slots[..512].to_vec();
    let mut engine = engine_over_counter_fixture(&mut parts, first);
    let mut session = engine
        .start_session(
            crate::attach::CapturePolicy::Counter(mode),
            None,
            crate::attach::BackendSelection::Multi,
        )
        .unwrap();
    assert_eq!(published_endpoints(&session, &engine), 512);
    let full = parts.slots.clone();
    let fresh = full[512..].to_vec();
    let plan = crate::plan::AttachPlan::from_slots_with_policy(
        full,
        crate::plan::AdmissionPolicy::Counters(
            crate::capacity::CounterBudget::new(8192).unwrap(),
        ),
    )
    .unwrap();
    let (completed, failed, partials) = engine
        .apply_counter_growth_for_test(&mut session, plan, fresh, repin_counter_fixture(&parts))
        .unwrap();
    assert_eq!((completed, failed), (7680, 0));
    assert!(
        partials.is_empty(),
        "clean growth marks no PARTIAL: {partials:?}"
    );
    assert_eq!(
        published_endpoints(&session, &engine),
        8192
    );
    let mut past = parts.slots.clone();
    let mut last = parts.extra.clone();
    last.index = 8192;
    past.push(last);
    let fresh = past[8192..].to_vec();
    let mut plan = crate::plan::AttachPlan::from_slots_with_policy(
        past[..8192].to_vec(),
        crate::plan::AdmissionPolicy::Counters(
            crate::capacity::CounterBudget::new(8192).unwrap(),
        ),
    )
    .unwrap();
    plan.slots.push(past[8192].clone());
    let (completed, failed, partials) = engine
        .apply_counter_growth_for_test(&mut session, plan, fresh, repin_counter_fixture(&parts))
        .unwrap();
    assert_eq!(completed, 0);
    assert_eq!(failed, 0);
    assert_eq!(partials.len(), 1);
    assert!(
        partials[0].contains("8193 endpoints exceed the 8192 counter ceiling"),
        "refusal states the budget in plain words with the counts: {}",
        partials[0]
    );
    assert_eq!(
        published_endpoints(&session, &engine),
        8192,
        "the published prefix stays intact"
    );
    eprintln!("{marker}");
    drop(session);
    drop(engine);
}

#[test]
#[ignore = "requires LP64 counter-bank-growth fixtures and authorized native Multi staging as root: Engine-driven timestamps growth to 8192, then an atomic over-ceiling refusal"]
fn counter_engine_growth_timestamps_multi_lp64() {
    if env!("P11SCOPE_COUNTER_OBJECTS_ENABLED") != "1" {
        crate::attach::counter_banks::assert_counter_build_omitted_twin(
            "metrics::counter_reader::tests::counter_engine_growth_timestamps_multi_lp64",
        );
        return;
    }
    engine_timing_growth_cell(
        CounterMode::Timestamps,
        "COUNTER_ENGINE_TIMESTAMPS_GROWTH published=8192 over_ceiling_partials=1",
    );
}

#[test]
#[ignore = "requires LP64 counter-bank-growth fixtures and authorized native Multi staging as root: Engine-driven latency growth to 8192, then an atomic over-ceiling refusal"]
fn counter_engine_growth_latency_multi_lp64() {
    if env!("P11SCOPE_COUNTER_OBJECTS_ENABLED") != "1" {
        crate::attach::counter_banks::assert_counter_build_omitted_twin(
            "metrics::counter_reader::tests::counter_engine_growth_latency_multi_lp64",
        );
        return;
    }
    engine_timing_growth_cell(
        CounterMode::Latency,
        "COUNTER_ENGINE_LATENCY_GROWTH published=8192 over_ceiling_partials=1",
    );
}

const SOFT1024_CHILD: &str = "P11SCOPE_A27_SOFT1024_CHILD";
/// Marker the re-executed child prints after `body()` returns. The
/// parent requires this line plus libtest's `1 passed`, so a child
/// that merely exited 0 while filtered to nothing fails loudly.
const SOFT1024_DONE_MARKER: &str = "P11SCOPE_SOFT1024_CHILD_DONE";

/// The exact bytes the re-executed child prints after `body()` returns.
/// The leading newline ends libtest's `--nocapture` progress line, so
/// the marker stands on its own line for the parent's exact match.
fn soft1024_child_marker_line(cell: &str) -> String {
    format!("\n{SOFT1024_DONE_MARKER} {cell}\n")
}

// rlim_t is 32-bit on ia32, so the u64 casts are needed off LP64.
#[allow(clippy::unnecessary_cast)]
fn soft_nofile() -> u64 {
    crate::test_support::isolation::FdLimitGuard::current().rlim_cur as u64
}

#[allow(clippy::unnecessary_cast)]
fn hard_nofile() -> u64 {
    crate::test_support::isolation::FdLimitGuard::current().rlim_max as u64
}

#[allow(clippy::unnecessary_cast)]
fn set_soft_nofile(soft: u64) -> crate::test_support::isolation::FdLimitGuard {
    crate::test_support::isolation::FdLimitGuard::set_soft(soft as libc::rlim_t)
}

/// Verifies a soft-1024 child's captured stdout: the child must have
/// exited successfully, printed its done-marker line (proving `body()`
/// ran to completion), and reported exactly one passed test. A
/// skipped or filtered child (no marker, `0 passed`) fails.
fn soft1024_child_output_ok(cell: &str, status_ok: bool, stdout: &str) -> bool {
    if !status_ok {
        return false;
    }
    let expected = format!("{SOFT1024_DONE_MARKER} {cell}");
    stdout.lines().any(|line| line == expected) && stdout.contains("1 passed")
}

/// Last `max` bytes of `s` on a character boundary, for bounded
/// failure messages over captured child output.
fn soft1024_tail(s: &str, max: usize) -> &str {
    let mut start = s.len().saturating_sub(max);
    while start < s.len() && !s.is_char_boundary(start) {
        start += 1;
    }
    &s[start..]
}
