
/// E25: the preflight walk proves exactly what the merge would fail on.
/// Every failure mode below must fail identically (same message) in both,
/// and a failed merge must leave the facts usable — the merge is atomic.
#[test]
fn merge_preflight_agrees_with_merge_on_failure_modes() {
    const TEST: &str =
        "discovery::engine::tests::merge_preflight_agrees_with_merge_on_failure_modes";
    if !crate::test_support::isolation::enter(TEST, "e07-merge-preflight-failures") {
        return;
    }
    let (provider, mut engine, _, mut loader) = e07_planted();
    loader.rescan(&mut engine);
    assert!(!engine.publish.modules.is_empty());
    let reconciled = engine.publish.modules[0].clone();
    let object = reconciled.object;
    let so_id = object;
    let plan = plan::build_from_reconciled_modules(&[]);
    let counters = DiscoveryCounters::default();
    let manifest = valid_manifest_for(std::slice::from_ref(&provider.path), &[0u32; 67]);

    // One failing input set per mode. Refused-module resolution shares
    // `module_id_for_object` with the covered modes; refused plans only
    // arise from ceiling rebuilds, which the suite covers elsewhere.
    struct FailureMode {
        name: &'static str,
        modules: Vec<ReconciledModule>,
        manifests: Vec<Manifest>,
        ordinals: Vec<u32>,
        pins: PinnedObjects,
        facts: CaptureFacts,
    }
    let object_without_identity = PinnedObjectId(999);
    let modes = vec![
        FailureMode {
            name: "ordinal mismatch",
            modules: Vec::new(),
            manifests: vec![manifest.clone()],
            ordinals: Vec::new(),
            pins: engine.publish.pinned.clone(),
            facts: engine.publish.capture_facts.clone(),
        },
        FailureMode {
            name: "module without opened identity",
            modules: vec![ReconciledModule {
                exports: Default::default(),
                getter_present: false,
                witness_fault: false,
                object: object_without_identity,
                scanned: reconciled.scanned.clone(),
                entry_objects: Vec::new(),
                forward_verified: Vec::new(),
            }],
            manifests: Vec::new(),
            ordinals: Vec::new(),
            pins: engine.publish.pinned.clone(),
            facts: engine.publish.capture_facts.clone(),
        },
        FailureMode {
            name: "module without stable ID",
            modules: vec![reconciled.clone()],
            manifests: Vec::new(),
            ordinals: Vec::new(),
            pins: engine.publish.pinned.clone(),
            facts: CaptureFacts::default(),
        },
        FailureMode {
            name: "table without parallel identities",
            modules: vec![ReconciledModule {
                exports: Default::default(),
                getter_present: false,
                witness_fault: false,
                object: so_id,
                scanned: reconciled.scanned.clone(),
                entry_objects: Vec::new(),
                forward_verified: Vec::new(),
            }],
            manifests: Vec::new(),
            ordinals: Vec::new(),
            pins: engine.publish.pinned.clone(),
            facts: engine.publish.capture_facts.clone(),
        },
        FailureMode {
            name: "entry target without identity",
            modules: vec![ReconciledModule {
                exports: Default::default(),
                getter_present: false,
                witness_fault: false,
                object: so_id,
                scanned: reconciled.scanned.clone(),
                entry_objects: vec![vec![
                    object_without_identity;
                    reconciled.scanned.tables[0].entries.len()
                ]],
                forward_verified: vec![vec![false; reconciled.scanned.tables[0].entries.len()]],
            }],
            manifests: Vec::new(),
            ordinals: Vec::new(),
            pins: engine.publish.pinned.clone(),
            facts: engine.publish.capture_facts.clone(),
        },
        FailureMode {
            name: "manifest without pinned identity",
            modules: Vec::new(),
            manifests: vec![manifest],
            ordinals: vec![0],
            pins: engine.publish.pinned.clone(),
            facts: engine.publish.capture_facts.clone(),
        },
    ];
    for mode in modes {
        let preflight = match mode.facts.resolve_merge_inputs(
            &plan,
            &mode.pins,
            &mode.modules,
            &mode.manifests,
            &mode.ordinals,
        ) {
            Ok(()) => panic!("{}: the preflight must fail", mode.name),
            Err(error) => error.to_string(),
        };
        let mut attempted = mode.facts.clone();
        let merge = match attempted.merge_current(
            &plan,
            &mode.pins,
            &mode.modules,
            &mode.manifests,
            &mode.ordinals,
            &counters,
            &crate::prearm_module::PrearmState::empty(),
            &BTreeMap::new(),
        ) {
            Ok(()) => panic!("{}: the merge must fail", mode.name),
            Err(error) => error.to_string(),
        };
        assert_eq!(
            preflight, merge,
            "{}: proof and merge must agree",
            mode.name
        );
        // The failed merge changed nothing observable: valid inputs still
        // merge cleanly into the same facts.
        if let Err(error) = attempted.merge_current(
            &plan,
            &mode.pins,
            &[],
            &[],
            &[],
            &counters,
            &crate::prearm_module::PrearmState::empty(),
            &BTreeMap::new(),
        ) {
            panic!("{}: facts stay usable after failure: {error:#}", mode.name);
        }
    }
}

/// E25: preflight success implies merge success with identical results.
/// Two merges of real candidate inputs produce byte-identical histories
/// and public projections.
#[test]
fn merge_preflight_success_implies_identical_merge_results() {
    const TEST: &str =
        "discovery::engine::tests::merge_preflight_success_implies_identical_merge_results";
    if !crate::test_support::isolation::enter(TEST, "e07-merge-preflight-success") {
        return;
    }
    let (_provider, mut engine, _, mut loader) = e07_planted();
    loader.rescan(&mut engine);

    let inputs = (
        engine.publish.plan.clone(),
        engine.publish.pinned.clone(),
        engine.publish.modules.clone(),
        engine.inputs.manifests.clone(),
        engine.inputs.manifest_ordinals.clone(),
        engine.publish.counters.clone(),
    );
    engine
        .publish.capture_facts
        .resolve_merge_inputs(&inputs.0, &inputs.1, &inputs.2, &inputs.3, &inputs.4)
        .expect("the preflight proves real candidate inputs");
    let mut first = engine.publish.capture_facts.clone();
    first
        .merge_current(
            &inputs.0,
            &inputs.1,
            &inputs.2,
            &inputs.3,
            &inputs.4,
            &inputs.5,
            &crate::prearm_module::PrearmState::empty(),
            &BTreeMap::new(),
        )
        .expect("the merge accepts real candidate inputs");
    let mut second = engine.publish.capture_facts.clone();
    second
        .merge_current(
            &inputs.0,
            &inputs.1,
            &inputs.2,
            &inputs.3,
            &inputs.4,
            &inputs.5,
            &crate::prearm_module::PrearmState::empty(),
            &BTreeMap::new(),
        )
        .expect("the merge is repeatable");
    assert_eq!(
        format!("{:?}", first.visible_history()),
        format!("{:?}", second.visible_history()),
        "merges produce identical histories"
    );
    let mut plan_a = inputs.0.clone();
    let mut plan_b = inputs.0.clone();
    first.apply_to_plan(&mut plan_a);
    second.apply_to_plan(&mut plan_b);
    assert_eq!(plan_a.skipped, plan_b.skipped);
    assert_eq!(plan_a.entries_seen, plan_b.entries_seen);
    assert_eq!(
        format!("{:?}", first.discovery(&plan_a, &[], &[])),
        format!("{:?}", second.discovery(&plan_b, &[], &[])),
        "merges publish identical discovery"
    );
}

/// A function that a manifest could not place is not reported as skipped when
/// the same library has a probe for it from elsewhere, as from a table that the
/// scan read. One that nothing found stays, also when another library has it.
#[test]
fn a_function_found_elsewhere_is_not_skipped() {
    const TEST: &str = "discovery::engine::tests::a_function_found_elsewhere_is_not_skipped";
    if !crate::test_support::isolation::enter(TEST, "e07-found-elsewhere") {
        return;
    }
    let (_provider, mut engine, _, mut loader) = e07_planted();
    loader.rescan(&mut engine);
    let mut plan = engine.publish.plan.clone();
    let slot = (plan.slots.iter())
        .find(|slot| plan.is_active(slot.index) && !slot.names.is_empty())
        .expect("a planned hook")
        .clone();
    let (library, hooked) = (slot.module_ids[0], slot.names[0].clone());
    let other = plan::ModuleId(library.0 + 900);
    let (nameless, unusable) = (
        Resolution::NoSymbol,
        Resolution::UnusableFile {
            reason: "the place cannot be used".into(),
            path_hex: String::new(),
        },
    );
    let mut facts = CaptureFacts::default();
    facts.history.modules = (engine.publish.capture_facts.visible_history().modules).clone();
    // Found once, as every occurrence that was ever decoded is kept.
    let key = engine.publish.pinned.clone();
    let key = (key.pinned())
        .find_map(|pin| key.owned_timing_key(pin.id))
        .expect("a pinned file with a digest");
    facts.history.decoded.insert(DecodedOccurrence::Target {
        module: library,
        name: hooked.clone().into(),
        object: Arc::new(key),
        file_offset: slot.file_offset,
        occurrence: 0,
    });
    let rows = [
        // No place in the manifest, hooked from elsewhere: no gap.
        (library, hooked.as_str(), &nameless),
        // Another place of the same name, known and not usable: a gap.
        (library, hooked.as_str(), &unusable),
        // Nothing hooks these two.
        (library, "C_NotHooked", &nameless),
        (other, hooked.as_str(), &nameless),
    ];
    for (function, (module, name, resolution)) in rows.into_iter().enumerate() {
        facts.history.note_manifest_skip(
            DecodedOccurrence::ManifestFunction {
                module,
                manifest: 0,
                surface: 0,
                function,
            },
            resolution,
            Skipped {
                subject: name.into(),
                reason: format!("row {function}"),
            },
        );
    }
    let left = |facts: &mut CaptureFacts, plan: &mut plan::AttachPlan| -> Vec<String> {
        facts.apply_to_plan(plan);
        plan.skipped.iter().map(|skip| skip.reason.clone()).collect()
    };
    assert_eq!(
        left(&mut facts, &mut plan),
        [
            "a second place of this function is not watched: row 1",
            "row 2",
            "row 3"
        ]
    );
    // With a table of the library read, a name without a symbol is covered by
    // the table (or the library does not have it), whatever its hooks are
    // called.
    let table = TableOccurrence::Scan {
        module: library,
        version: (3, 0),
        entries: 92,
        file_offset: None,
        occurrence: 0,
    };
    facts.history.tables.insert(
        table.clone(),
        plan::TableSummary {
            version: (3, 0),
            entries: 92,
            source: "scan",
            file_offset: None,
            linkage: "scan",
            exports_agreeing: None,
        },
    );
    // The library's own list of the plan and the one of the report's
    // `discovery[].skipped` are cleaned like the report's `skipped`.
    let position = (plan.modules.iter())
        .position(|module| module.id == library)
        .expect("the hooked library");
    plan.modules[position].skipped.push(Skipped {
        subject: "C_NotHooked".into(),
        reason: "row 2".into(),
    });
    assert_eq!(
        left(&mut facts, &mut plan),
        [
            "a second place of this function is not watched: row 1",
            "row 3"
        ]
    );
    assert_eq!(plan.modules[position].skipped, []);
    let discovery = facts.discovery(&plan, &[], &[]);
    let listed: Vec<&str> = (discovery.modules.iter())
        .filter(|module| module.id == library)
        .flat_map(|module| module.skipped.iter().map(|skip| skip.name.as_str()))
        .collect();
    // Of the three rows of this library only the unusable place is left.
    assert_eq!(listed, [hooked.as_str()]);
    facts.history.tables.remove(&table);
    // Refused later, it has no hook any more: the gap is back.
    plan.slots.clear();
    assert_eq!(
        left(&mut facts, &mut plan),
        ["row 0", "row 1", "row 2", "row 3"]
    );
}

/// Success-side equivalence for a missing fallback replacement: the
/// preflight passes, both merges succeed with byte-identical
/// histories carrying the named gap, and both publish identical
/// discovery. There is no failure mode here — the loss degrades.
#[test]
fn missing_replacement_merges_identically_with_its_gap() {
    use crate::discovery::identity::test_fixture::pin_set;
    let key_plan = ObjectKey {
        device: scopekit_procfs::maps::Device { major: 8, minor: 1 },
        inode: 42,
    };
    let key_repl = ObjectKey {
        device: scopekit_procfs::maps::Device { major: 8, minor: 1 },
        inode: 43,
    };
    let mut pins = pin_set(
        &[(key_plan, "sha-plan", 7), (key_repl, "sha-repl", 7)],
        false,
    );
    let ids: Vec<_> = pins.pinned().map(|pin| pin.id).collect();
    let (plan_id, replacement) = (ids[0], ids[1]);
    let mut plan = plan_with(2, 0);
    plan.modules[0].object = plan_id;
    for slot in &mut plan.slots {
        slot.object = plan_id;
    }
    pins.remove_pin_for_test(replacement);
    let mut counters = DiscoveryCounters::default();
    counters.manifest_fallbacks.push(ManifestFallback {
        manifest: 0,
        object: 3,
        reason: ManifestStaleReason::IdentityMismatch,
        replacement,
        proof: BoundFallbackProof {
            module: replacement,
            tables: Vec::new(),
            required_targets: BTreeMap::new(),
        },
    });
    let facts = CaptureFacts::default();
    facts
        .resolve_merge_inputs(&plan, &pins, &[], &[], &[])
        .expect("a missing replacement still resolves");
    let mut first = facts.clone();
    first
        .merge_current(
            &plan,
            &pins,
            &[],
            &[],
            &[],
            &counters,
            &crate::prearm_module::PrearmState::empty(),
            &BTreeMap::new(),
        )
        .expect("the merge accepts the gap");
    let mut second = facts.clone();
    second
        .merge_current(
            &plan,
            &pins,
            &[],
            &[],
            &[],
            &counters,
            &crate::prearm_module::PrearmState::empty(),
            &BTreeMap::new(),
        )
        .expect("the merge is repeatable");
    assert_eq!(
        format!("{:?}", first.visible_history()),
        format!("{:?}", second.visible_history()),
        "merges produce identical histories"
    );
    let gap = (
        "manifest object fallback".to_string(),
        "manifest 0 object 3 lost its replacement pin before evidence rendered; the fallback row is unattributed"
            .to_string(),
    );
    assert_eq!(
        first.visible_history().losses.get(&gap),
        second.visible_history().losses.get(&gap),
        "both histories carry the same named gap"
    );
    assert!(
        first.visible_history().losses.contains_key(&gap),
        "the gap names the lost replacement"
    );
    let mut plan_a = plan.clone();
    let mut plan_b = plan.clone();
    first.apply_to_plan(&mut plan_a);
    second.apply_to_plan(&mut plan_b);
    assert_eq!(
        format!("{:?}", first.discovery(&plan_a, &[], &[])),
        format!("{:?}", second.discovery(&plan_b, &[], &[])),
        "merges publish identical discovery"
    );
}

/// The scan-to-live-candidate completeness contract: a clean scan over a
/// live budget is complete; stops, refusals and truncating skips are not,
/// while verified-absence skips keep a scan complete.
#[test]
fn scan_and_pin_reports_completeness_for_the_candidate_boundary() {
    let pid = std::process::id();
    let view = ProcessView::open(ProcessViewId::for_test(0), pid).unwrap();
    let hooks = HookRegistry::builtin();
    fn clean(
        _: &ScanRequest<'_>,
        _: &ProcessView,
        _: &mut CaptureWorkBudget,
    ) -> Result<ScanOutcome, String> {
        Ok(ScanOutcome::Scanned {
            modules: Vec::new(),
            skipped: Vec::new(),
            scan_ms: 0,
        })
    }

    // A clean scan over a live budget is complete.
    let mut budget = CaptureWorkBudget::default();
    let mut counters = DiscoveryCounters::default();
    let (_, _, complete) = scan_and_pin_with(
        &view,
        &[],
        &hooks,
        &mut budget,
        &mut counters,
        false,
        &mut crate::timing::StageTimings::default(),
        &mut TeardownDeferralBudget::new(),
        None,
        clean,
        None,
        crate::discovery::handle_table::Filing::Untracked,
    )
    .unwrap();
    assert!(complete);

    // Verified absence keeps a scan complete.
    let mut budget = CaptureWorkBudget::default();
    let mut counters = DiscoveryCounters::default();
    let (_, _, complete) = scan_and_pin_with(
        &view,
        &[],
        &hooks,
        &mut budget,
        &mut counters,
        false,
        &mut crate::timing::StageTimings::default(),
        &mut TeardownDeferralBudget::new(),
        None,
        |_, _, _| {
            Ok::<_, String>(ScanOutcome::Scanned {
                modules: Vec::new(),
                skipped: vec![Skipped {
                    subject: "/lib/provider.so".into(),
                    reason: crate::discovery::scan::HINT_NOT_MAPPED_REASON.into(),
                }],
                scan_ms: 0,
            })
        },
        None,
        crate::discovery::handle_table::Filing::Untracked,
    )
    .unwrap();
    assert!(complete, "verified absence is complete");

    // A truncating skip marks the scan incomplete.
    let mut budget = CaptureWorkBudget::default();
    let mut counters = DiscoveryCounters::default();
    let (_, _, complete) = scan_and_pin_with(
        &view,
        &[],
        &hooks,
        &mut budget,
        &mut counters,
        false,
        &mut crate::timing::StageTimings::default(),
        &mut TeardownDeferralBudget::new(),
        None,
        |_, _, _| {
            Ok::<_, String>(ScanOutcome::Scanned {
                modules: Vec::new(),
                skipped: vec![Skipped {
                    subject: "/lib/provider.so".into(),
                    reason: IO_CEILING_REASON.into(),
                }],
                scan_ms: 0,
            })
        },
        None,
        crate::discovery::handle_table::Filing::Untracked,
    )
    .unwrap();
    assert!(!complete, "a truncating skip is incomplete");

    // An unavailable memory scan is incomplete: nothing was examined.
    let mut budget = CaptureWorkBudget::default();
    let mut counters = DiscoveryCounters::default();
    let (_, _, complete) = scan_and_pin_with(
        &view,
        &[],
        &hooks,
        &mut budget,
        &mut counters,
        false,
        &mut crate::timing::StageTimings::default(),
        &mut TeardownDeferralBudget::new(),
        None,
        |_, _, _| {
            Ok::<_, String>(ScanOutcome::Unavailable {
                reason: "ptrace",
                modules: Vec::new(),
                skipped: Vec::new(),
            })
        },
        None,
        crate::discovery::handle_table::Filing::Untracked,
    )
    .unwrap();
    assert!(!complete, "an unavailable scan is incomplete");

    // A stopped budget marks the scan incomplete even with clean output.
    let mut budget = CaptureWorkBudget::default();
    assert!(!budget.charge(u64::MAX), "the budget stops");
    let mut counters = DiscoveryCounters::default();
    let (_, _, complete) = scan_and_pin_with(
        &view,
        &[],
        &hooks,
        &mut budget,
        &mut counters,
        false,
        &mut crate::timing::StageTimings::default(),
        &mut TeardownDeferralBudget::new(),
        None,
        clean,
        None,
        crate::discovery::handle_table::Filing::Untracked,
    )
    .unwrap();
    assert!(!complete, "a stopped scan is incomplete");
    // A refused new candidate marks the scan incomplete.
    let mut budget = CaptureWorkBudget::default();
    for _ in 0..512 {
        assert!(budget.admit_table(1));
    }
    let mut counters = DiscoveryCounters::default();
    let (_, _, complete) = scan_and_pin_with(
        &view,
        &[],
        &hooks,
        &mut budget,
        &mut counters,
        false,
        &mut crate::timing::StageTimings::default(),
        &mut TeardownDeferralBudget::new(),
        None,
        |_, _, budget| {
            assert!(!budget.admit_table(1), "the 513th candidate refuses");
            Ok::<_, String>(ScanOutcome::Scanned {
                modules: Vec::new(),
                skipped: Vec::new(),
                scan_ms: 0,
            })
        },
        None,
        crate::discovery::handle_table::Filing::Untracked,
    )
    .unwrap();
    assert!(!complete, "a refused candidate is incomplete");
}

// SYSPLAN Package C (E06): fair bounded system exploration.
//
// The RED pair below pins the experiment before the fix: with the scan cap
// full of long-lived provider-free views, a later process carrying a unique
// provider is never reached — ordinary ticks have no free slot and the
// reconcile slice selects into zero free slots, so the newcomer starves
// forever. The shared-inode twin is the countercontrol: the starvation is
// generic, not specific to unique providers, so the fix must cover both.
fn e06_cgroup_args(
    scope_dir: &Path,
    hints: Vec<PathBuf>,
    max_scan_pids: Option<usize>,
) -> CaptureArgs {
    CaptureArgs {
        modules: hints,
        max_scan_pids,
        ..capture_args(ScopeArg::Cgroup(scope_dir.to_path_buf()))
    }
}

/// Settle/convergence poll budget for the E06 sleeper helpers: 1000 polls
/// at 5 ms (5 s). The per-child readiness loop and the settled helper's
/// global shape tail share one budget so a sibling descheduled after
/// settling cannot time out the tail while the per-child window would
/// still have waited.
const E06_SETTLE_POLLS: usize = 1000;

/// Spawn `count` parked `sleep infinity` children for provider-free tests:
/// each child has exec'd and is parked (blocked in nanosleep, or showing
/// stable executable maps when `/proc/<pid>/wchan` is unavailable/zero on
/// restricted kernels). Makes no provider-shape assumption: a statically
/// linked sleeper (no `.so` maps at all) is accepted. Tests that assert on
/// capped single-shape selection must use [`e06_spawn_settled_sleeps`].
fn e06_spawn_sleeps(count: usize) -> Vec<SystemScopeChildGuard> {
    e06_spawn_sleepers(Path::new("sleep"), count, false)
}

/// Spawn `count` parked children from an explicit executable (the shared
/// helper above resolves `sleep` via `PATH`): identical plain readiness,
/// so tests can substitute a controlled parker. The `infinity` argument
/// parks `sleep`; the static parker ignores argv.
fn e06_spawn_sleeps_with(exe: &Path, count: usize) -> Vec<SystemScopeChildGuard> {
    e06_spawn_sleepers(exe, count, false)
}

/// Spawn `count` parked `sleep infinity` children with one settled provider
/// shape: plain readiness plus the global convergence tail, so capped
/// selection sees a single group and admits the lowest pid. Requires a
/// dynamically linked `sleep` (a static binary maps no `.so` shape to
/// converge on), failing loudly otherwise; only the shape-asserting tests
/// use this helper.
fn e06_spawn_settled_sleeps(count: usize) -> Vec<SystemScopeChildGuard> {
    e06_spawn_sleepers(Path::new("sleep"), count, true)
}

fn e06_spawn_sleepers(exe: &Path, count: usize, settled: bool) -> Vec<SystemScopeChildGuard> {
    let guards: Vec<SystemScopeChildGuard> = (0..count)
        .map(|_| {
            SystemScopeChildGuard::new(
                std::process::Command::new(exe)
                    .arg("infinity")
                    .stdin(std::process::Stdio::null())
                    .stdout(std::process::Stdio::null())
                    .stderr(std::process::Stdio::null())
                    .die_with_parent()
                    .spawn()
                    .unwrap(),
            )
        })
        .collect();
    // Readiness: wait until every child has exec'd and parked (blocked in
    // nanosleep, or fallback to stable executable maps when
    // /proc/<pid>/wchan is unavailable/zero on restricted kernels), so
    // neither maps snapshots nor engine scans race a mid-exec child under
    // heavy parallel load. The fallback checks executable maps only, never
    // a provider shape: settling on a partial snapshot is harmless here
    // because provider-free tests admit no sibling by shape. When `settled`
    // is set, the global tail below additionally waits for all siblings to
    // share one settled shape, so capped selection sees a single group.
    let self_exe = std::env::current_exe().unwrap();
    for guard in &guards {
        let pid = guard.pid();
        let exe = format!("/proc/{pid}/exe");
        let wchan = format!("/proc/{pid}/wchan");
        let maps_path = format!("/proc/{pid}/maps");
        let mut ready = false;
        for _ in 0..E06_SETTLE_POLLS {
            if std::fs::read_link(&exe).is_ok_and(|target| target != self_exe) {
                let sleeping = std::fs::read_to_string(&wchan)
                    .ok()
                    .map(|text| text.trim().to_string());
                if sleeping
                    .as_deref()
                    .is_some_and(|text| text.contains("nanosleep"))
                {
                    ready = true;
                    break;
                }
                if matches!(sleeping.as_deref(), None | Some("" | "0"))
                    && let Ok(bytes) = std::fs::read(&maps_path)
                    && let Ok(maps) = parse_maps(&bytes)
                    && maps
                        .iter()
                        .any(|mapping| mapping.permissions[2] == b'x' && mapping.inode != 0)
                    && MapIndex::new(&maps).is_ok()
                {
                    std::thread::sleep(std::time::Duration::from_millis(5));
                    if let Ok(stable_bytes) = std::fs::read(&maps_path)
                        && let Ok(stable_maps) = parse_maps(&stable_bytes)
                        && stable_maps
                            .iter()
                            .any(|mapping| mapping.permissions[2] == b'x' && mapping.inode != 0)
                        && MapIndex::new(&stable_maps).is_ok()
                    {
                        ready = true;
                        break;
                    }
                }
            }
            std::thread::sleep(std::time::Duration::from_millis(5));
        }
        assert!(ready, "sleep child {pid} never became ready");
    }
    if !settled {
        return guards;
    }
    // Global shape convergence: per-child readiness can still leave siblings
    // on different snapshots (one parked while another was descheduled
    // mid-startup). Wait until every sibling maps the same provider shape.
    for _ in 0..E06_SETTLE_POLLS {
        let mut shapes: Vec<BTreeSet<ObjectKey>> = Vec::new();
        let mut converged = true;
        for guard in &guards {
            let pid = guard.pid();
            let Ok(bytes) = std::fs::read(format!("/proc/{pid}/maps")) else {
                converged = false;
                break;
            };
            let Ok(maps) = parse_maps(&bytes) else {
                converged = false;
                break;
            };
            let Some(shape) = e06_settled_shape(&maps) else {
                converged = false;
                break;
            };
            shapes.push(shape);
        }
        if converged && shapes.windows(2).all(|pair| pair[0] == pair[1]) {
            return guards;
        }
        std::thread::sleep(std::time::Duration::from_millis(5));
    }
    let summary: Vec<String> = guards
        .iter()
        .map(|guard| {
            let pid = guard.pid();
            let detail = std::fs::read(format!("/proc/{pid}/maps"))
                .ok()
                .and_then(|bytes| parse_maps(&bytes).ok())
                .and_then(|maps| e06_settled_shape(&maps))
                .map(|shape| format!("{} keys", shape.len()))
                .unwrap_or_else(|| "unsettled".to_string());
            format!("{pid}={detail}")
        })
        .collect();
    panic!(
        "sleep children never converged on one provider shape: {}",
        summary.join(", ")
    );
}

/// Settled provider shape for [`e06_spawn_settled_sleeps`] readiness:
/// `Some` only when the maps carry a non-empty `.so` set with no
/// `/etc/ld.so.cache` transient (mapped by `ld` during startup; its ".so"
/// substring makes it a shape member whose singleton rarity-orders before
/// the settled group). Assumes `sleep` is dynamically linked: a static
/// binary mapping no `.so` at all never settles (`None` forever), failing
/// loudly at the convergence assert rather than testing an unmapped path.
fn e06_settled_shape(maps: &[MapEntry]) -> Option<BTreeSet<ObjectKey>> {
    if maps.iter().any(|mapping| {
        mapping.raw_path.as_ref().is_some_and(|path| {
            path.windows(b"ld.so.cache".len())
                .any(|window| window == b"ld.so.cache")
        })
    }) {
        return None;
    }
    let shape: BTreeSet<ObjectKey> = maps
        .iter()
        .filter(|entry| crate::discovery::scan::is_provider_mapping(entry))
        .map(ObjectKey::of)
        .collect();
    (!shape.is_empty()).then_some(shape)
}

/// `e06_spawn_settled_sleeps` readiness: every child has finished
/// dynamic-linker startup — identical provider shapes (the same `.so`
/// key set, no `/etc/ld.so.cache` transient) — so a capped selection
/// sees one shape and admits the lowest pid. A child settled mid-startup
/// (wchan "0" with a partial maps snapshot) forms a singleton that rarity
/// orders before the settled group, breaking lowest-pid assertions
/// downstream.
#[test]
fn e06_spawned_sleeps_share_one_settled_provider_shape() {
    let mut sleeps = e06_spawn_settled_sleeps(5);
    let mut shapes: Vec<BTreeSet<ObjectKey>> = Vec::new();
    for guard in &sleeps {
        let pid = guard.pid();
        let bytes = std::fs::read(format!("/proc/{pid}/maps")).expect("readable maps");
        let maps = parse_maps(&bytes).expect("parseable maps");
        for mapping in &maps {
            if let Some(path) = &mapping.raw_path
                && path
                    .windows(b"ld.so.cache".len())
                    .any(|window| window == b"ld.so.cache")
            {
                panic!("sleep child {pid} still maps /etc/ld.so.cache: unsettled startup");
            }
        }
        let key: BTreeSet<ObjectKey> = maps
            .iter()
            .filter(|entry| crate::discovery::scan::is_provider_mapping(entry))
            .map(ObjectKey::of)
            .collect();
        assert!(!key.is_empty(), "sleep child {pid} maps no provider shape");
        shapes.push(key);
    }
    for (index, shape) in shapes.iter().enumerate().skip(1) {
        assert_eq!(
            *shape, shapes[0],
            "sleeper {index} shape differs from sleeper 0: startup race"
        );
    }
    for child in &mut sleeps {
        child.reap().unwrap();
    }
}

/// Assert a parked static child maps no shared object, by file identity:
/// every file-backed mapping (inode != 0; [vdso]/[vvar]/anonymous have
/// inode 0) carries the one (device, inode) key, and one of those
/// mappings is the parker executable itself (exact file-name suffix).
/// Compares maps entries only within the maps device domain (never
/// fstat-vs-maps: Btrfs st_dev differs from the mapped device), and
/// never runs the `.so`-substring production heuristic, so incidental
/// TMPDIR spelling (e.g. a `.source` directory) cannot fail it.
fn e06_assert_static_child_single_file(pid: u32, maps: &[MapEntry], exe_name: &str) {
    let backed: Vec<&MapEntry> = maps.iter().filter(|entry| entry.inode != 0).collect();
    assert!(!backed.is_empty(), "static child {pid} maps no file at all");
    let first = ObjectKey::of(backed[0]);
    assert!(
        backed.iter().all(|entry| ObjectKey::of(entry) == first),
        "static child {pid} maps a second file besides its own executable"
    );
    assert!(
        backed.iter().any(|entry| entry
            .raw_path
            .as_ref()
            .is_some_and(|path| path.ends_with(exe_name.as_bytes()))),
        "static child {pid} maps no path ending in {exe_name}"
    );
    assert!(
        backed.iter().any(|entry| entry.permissions[2] == b'x'),
        "static child {pid} keeps a file-backed executable mapping"
    );
}

/// The shared sleeper helper accepts a statically linked child: a parked
/// parker mapping only its own file (no shared object) is a usable
/// provider-free process (twin: the settled-shape helper still requires
/// a dynamic layout for its shape assertions). Spawns two to cover the
/// sibling path as well.
#[test]
fn e06_spawn_sleeps_accepts_statically_linked_child() {
    let dir = tempfile::tempdir().expect("a fixture directory");
    let sleeper = e06_build_static_sleeper(dir.path());
    let exe = sleeper
        .file_name()
        .and_then(|name| name.to_str())
        .expect("a sleeper file name");
    let mut children = e06_spawn_sleeps_with(&sleeper, 2);
    assert_eq!(children.len(), 2);
    for guard in &children {
        let pid = guard.pid();
        let bytes = std::fs::read(format!("/proc/{pid}/maps")).expect("readable maps");
        let maps = parse_maps(&bytes).expect("parseable maps");
        e06_assert_static_child_single_file(pid, &maps, exe);
    }
    for child in &mut children {
        child.reap().unwrap();
    }
}

/// The static parker is accepted even when its scratch path contains
/// `.so` (e.g. a `.source` directory): the shared helper makes no
/// provider-shape assumption, and the no-shared-object assertion below
/// reads file identity, never path spelling — so incidental TMPDIR
/// spelling cannot fail the fixture. Builds under a `.source` subdir
/// on purpose, so the spelling is pinned even on clean TMPDIRs.
#[test]
fn e06_static_sleeper_accepted_under_dot_so_scratch_path() {
    let dir = tempfile::tempdir().expect("a fixture directory");
    let dot_so = dir.path().join(".source");
    std::fs::create_dir_all(&dot_so).expect("a dot-so scratch dir");
    let sleeper = e06_build_static_sleeper(&dot_so);
    let exe = sleeper
        .file_name()
        .and_then(|name| name.to_str())
        .expect("a sleeper file name");
    let mut children = e06_spawn_sleeps_with(&sleeper, 2);
    assert_eq!(children.len(), 2);
    for guard in &children {
        let pid = guard.pid();
        let bytes = std::fs::read(format!("/proc/{pid}/maps")).expect("readable maps");
        let maps = parse_maps(&bytes).expect("parseable maps");
        e06_assert_static_child_single_file(pid, &maps, exe);
    }
    for child in &mut children {
        child.reap().unwrap();
    }
}
