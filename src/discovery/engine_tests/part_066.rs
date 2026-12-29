
#[test]
fn manifest_selection_queries_merge_once_and_preserve_manifest_loss() {
    let (_fixture, mut engine, _session) = initial_export_route();
    let path = engine.publish.modules[0].scanned.path.clone();
    let function_offset = object_facts(Path::new(&path)).2;
    let mut manifest = valid_manifest_for(&[PathBuf::from(&path)], &[0; 67]);
    manifest.interface_list = Acquisition::Ok;
    manifest.surfaces[0].acquisition = Acquisition::Absent;
    manifest.surfaces[0].walk = WalkOutcome::NotWalked;
    manifest.surfaces[0].functions.clear();
    let interface_functions: Vec<_> = pkcs11_module::FUNCTION_LIST_FIELDS
        .iter()
        .chain(pkcs11_module::FUNCTION_LIST_3_0_EXTRA_FIELDS.iter())
        .map(|field| FunctionRecord {
            name: field.name.into(),
            resolution: Resolution::NullPointer,
        })
        .collect();
    for index in 0..16 {
        manifest.surfaces.push(SurfaceRecord {
            source: SurfaceSource::Interface {
                index,
                raw_name_hex: Some("504b4353203131".into()),
                name_lossy: Some("PKCS 11".into()),
                name_error: None,
                flags: 0,
                classification: InterfaceClassification::ExactStandard,
            },
            acquisition: Acquisition::Ok,
            version: Some(Version { major: 3, minor: 0 }),
            walk: WalkOutcome::Full,
            functions: interface_functions.clone(),
        });
    }
    manifest.selection_evidence = manifest_selection_evidence(
        Version { major: 3, minor: 0 },
        &[("C_Initialize", function_offset)],
    );
    {
        let query = &mut manifest.selection_evidence.queries[4];
        query.result = Some(SelectionRequest {
            name: SelectionNameClass::ExactStandard,
            version: SelectionVersionClass::V3_0,
            flags: 0,
        });
        query.selection_table = None;
        query.inventory_matches = (1..=16)
            .map(
                |surface| p11scope_manifest::manifest::SelectionInventoryMatch {
                    surface,
                    name_agrees: true,
                    version_agrees: true,
                },
            )
            .collect();
        query.authority = SelectionAuthority::Inventory;
    }
    manifest.selection_evidence.tables.clear();
    manifest.selection_evidence.queries[5].rv = 0;
    manifest.selection_evidence.queries[5].helper_failure =
        Some(p11scope_manifest::manifest::SelectionFailure::NullOutput);
    manifest.selection_evidence.selection_truncated = true;
    let expected_queries: Vec<_> = manifest
        .selection_evidence
        .queries
        .iter()
        .map(|query| (query.request, query.rv, query.result, query.authority))
        .collect();
    let manifest_pins = pin_manifest_objects(&manifest).unwrap();
    assert!(engine.publish.pinned.absorb(manifest_pins.clone()).is_empty());
    engine.inputs.manifests.push(manifest.clone());
    engine.inputs.manifest_ordinals.push(17);

    engine.publish_current_capture_facts().unwrap();
    let first = engine.publish.capture_facts.history.selections.clone();
    let first_surfaces = engine.publish.capture_facts.history.selection_surfaces.clone();
    engine.publish_current_capture_facts().unwrap();

    assert_eq!(engine.publish.capture_facts.history.selections, first);
    assert_eq!(first.len(), 10, "all ten fixed manifest rows are imported");
    assert!(first.iter().all(|tuple| tuple.count == 1));
    assert_eq!(
        first
            .iter()
            .map(|tuple| (tuple.request, tuple.rv, tuple.result, tuple.authority))
            .collect::<Vec<_>>(),
        expected_queries,
        "every fixed query, including the helper-failure row, is imported exactly"
    );
    let inventory_tuple = first
        .iter()
        .find(|tuple| tuple.authority == SelectionAuthority::Inventory)
        .expect("the inventory-backed row is retained");
    assert_eq!(inventory_tuple.inventory_matches.len(), 16);
    assert!(
        inventory_tuple
            .inventory_matches
            .iter()
            .enumerate()
            .all(|(index, matched)| {
                matched.surface.base.manifest_identity == Some((17, index as u32 + 1))
            })
    );
    assert_eq!(
        engine.publish.capture_facts.history.selection_surfaces,
        first_surfaces
    );
    assert!(engine.publish.capture_facts.history.selection_truncated);
    let manifest_identities: BTreeSet<_> = first_surfaces
        .iter()
        .filter_map(|surface| surface.base.manifest_identity)
        .collect();
    assert_eq!(
        manifest_identities,
        (1..=16).map(|index| (17, index)).collect()
    );

    let projected = engine.interface_selection(&Default::default());
    assert_eq!(projected.inventory_surfaces.len(), 16);
    assert!(
        projected
            .inventory_surfaces
            .iter()
            .all(|surface| surface.module == 0)
    );
    assert!(projected.tuples.iter().all(|tuple| {
        tuple.module == 0
            && tuple
                .inventory_matches
                .iter()
                .all(|matched| matched.surface < projected.inventory_surfaces.len() as u16)
    }));
    assert!(
        !serde_json::to_string(&projected)
            .unwrap()
            .contains("manifest_identity")
    );

    let mut rendered = evidence_verdict(&engine.publish.plan, &engine.publish.pinned, &engine.publish.counters);
    rendered.interface_selection = projected;
    rendered.verdict();
    assert_eq!(rendered.completeness, "PARTIAL");

    // A second accepted manifest gets a distinct private ordinal, but a
    // repeated publication must not duplicate either its rows or matches.
    engine.publish.pinned.absorb(manifest_pins);
    engine.inputs.manifests.push(manifest);
    engine.inputs.manifest_ordinals.push(18);
    engine.publish_current_capture_facts().unwrap();
    let twice = engine.publish.capture_facts.history.selections.clone();
    assert_eq!(twice.len(), 11);
    assert!(twice.iter().all(|tuple| {
        if tuple.authority == SelectionAuthority::Inventory {
            tuple.count == 1
        } else {
            tuple.count == 2
        }
    }));
    let inventory_matches: BTreeSet<_> = twice
        .iter()
        .filter(|tuple| tuple.authority == SelectionAuthority::Inventory)
        .flat_map(|tuple| {
            tuple
                .inventory_matches
                .iter()
                .map(|matched| matched.surface.base.manifest_identity)
        })
        .collect();
    assert_eq!(inventory_matches.len(), 32);
    assert!(inventory_matches.contains(&Some((17, 1))));
    assert!(inventory_matches.contains(&Some((18, 16))));
    let reprojected = engine.interface_selection(&Default::default());
    engine.publish_current_capture_facts().unwrap();
    assert_eq!(engine.publish.capture_facts.history.selections, twice);
    assert_eq!(
        engine.interface_selection(&Default::default()),
        reprojected,
        "the second manifest ordinal reprojects identically after republication"
    );

    // The tuple budget is capture-wide: seven live tuples plus the ten
    // offline rows leave only nine offline rows admitted.
    let (_bound_fixture, mut bound, _bound_session) = initial_export_route();
    for flags in 0..7 {
        bound.publish.capture_facts.record_selection(
            LiveSelectionTuple {
                module: plan::ModuleId(0),
                request: SelectionRequest {
                    name: SelectionNameClass::Null,
                    version: SelectionVersionClass::Null,
                    flags,
                },
                rv: 99,
                result: None,
                inventory_matches: Vec::new(),
                authority: SelectionAuthority::None,
                count: 1,
            },
            false,
        );
    }
    let bound_path = bound.publish.modules[0].scanned.path.clone();
    let bound_offset = object_facts(Path::new(&bound_path)).2;
    let mut bound_manifest = valid_manifest_for(&[PathBuf::from(&bound_path)], &[0; 67]);
    bound_manifest.selection_evidence = manifest_selection_evidence(
        Version { major: 3, minor: 0 },
        &[("C_Initialize", bound_offset)],
    );
    let bound_pins = pin_manifest_objects(&bound_manifest).unwrap();
    assert!(bound.publish.pinned.absorb(bound_pins).is_empty());
    bound.inputs.manifests.push(bound_manifest);
    bound.inputs.manifest_ordinals.push(19);
    bound.publish_current_capture_facts().unwrap();
    assert_eq!(bound.publish.capture_facts.history.selections.len(), 16);
    assert!(bound.publish.capture_facts.history.selection_truncated);
}

#[test]
fn offline_helper_failure_alone_marks_exact_loss_and_partial() {
    let (_fixture, mut engine, _session) = initial_export_route();
    let path = engine.publish.modules[0].scanned.path.clone();
    let offset = object_facts(Path::new(&path)).2;
    let mut manifest = valid_manifest_for(&[PathBuf::from(&path)], &[0; 67]);
    manifest.selection_evidence =
        manifest_selection_evidence(Version { major: 3, minor: 0 }, &[("C_Initialize", offset)]);
    manifest.selection_evidence.selection_truncated = false;
    manifest.selection_evidence.queries[5].rv = 0;
    manifest.selection_evidence.queries[5].helper_failure =
        Some(p11scope_manifest::manifest::SelectionFailure::NullOutput);
    let pins = pin_manifest_objects(&manifest).unwrap();
    assert!(engine.publish.pinned.absorb(pins).is_empty());
    engine.inputs.manifests.push(manifest);
    engine.inputs.manifest_ordinals.push(20);

    engine.publish_current_capture_facts().unwrap();

    let loss = Skipped {
        subject: "offline interface selection".into(),
        reason: OFFLINE_SELECTION_LOSS_REASON.into(),
    };
    assert_eq!(
        engine
            .publish.capture_facts
            .history
            .losses
            .get(&(loss.subject.clone(), loss.reason.clone())),
        Some(&loss)
    );
    let mut evidence = evidence_verdict(&engine.publish.plan, &engine.publish.pinned, &engine.publish.counters);
    evidence.interface_selection = engine.interface_selection(&Default::default());
    evidence.verdict();
    assert_eq!(evidence.completeness, "PARTIAL");
}

/// Fix A, engine leg: the same export table in two ordinary batches burns one
/// candidate. This drives the export-record admit site (engine.rs); the
/// scan-level test covers the memory-scan site, and both share the budget.
/// (The loader-route shape from the first draft is vacuous here: probing
/// showed the seed fixture's memory scan admits zero tables, so 0→0 passes
/// with or without the fix. The export fixture below admits a real table.)
#[test]
fn identical_table_in_two_batches_burns_one_candidate() {
    let (view, _maps, record) = self_export_fixture(ProcessViewId::for_test(0));
    let mut engine = Engine::empty();
    engine.view_table.ids.set_next(1);
    engine.view_table.views.push(view);
    // This test binary is larger than the default per-object cap, which
    // would skip its own pin for an unrelated reason.
    engine.budget = CaptureWorkBudget::new(ScanLimits {
        per_object_bytes: u64::MAX,
        total_bytes: u64::MAX,
    });
    let mut session = ScriptedSession::default();
    let first = apply_ordinary_batch(&mut engine, &mut session, vec![record]).unwrap();
    let candidates_after_first = engine.budget.table_candidates_count();
    assert_eq!(candidates_after_first, 1);
    let second = apply_ordinary_batch(&mut engine, &mut session, vec![record]).unwrap();
    assert!(first.required_complete);
    assert!(second.required_complete);
    assert_eq!(
        engine.budget.table_candidates_count(),
        candidates_after_first,
        "the second identical table must not burn another candidate"
    );
}

/// Fix C: phase-1 selection prefers rare providers over pid order, so a
/// just-started high-pid provider is deep-scanned instead of truncated away.
/// Under the cap the selection is the identity (today's exact order).
#[test]
fn candidate_selection_prefers_rare_providers_over_pid_order() {
    fn map_entry(path: &str, inode: u64) -> MapEntry {
        MapEntry {
            start: 0x1000,
            end: 0x2000,
            file_offset: 0,
            permissions: *b"r-xp",
            device: Device { major: 8, minor: 1 },
            inode,
            raw_path: Some(path.as_bytes().to_vec()),
        }
    }
    let sweep: Vec<(u32, Vec<MapEntry>)> = vec![
        (7, vec![map_entry("/usr/lib/libp11-kit.so", 9)]),
        (8, vec![map_entry("/usr/lib/libp11-kit.so", 9)]),
        (9001, vec![map_entry("/tmp/uniq-p11.so", 10)]),
    ];
    assert_eq!(select_scan_candidates(&sweep, &Default::default(), 1, ScanPreference::LowestPid), vec![9001]);
    assert_eq!(select_scan_candidates(&sweep, &Default::default(), 2, ScanPreference::LowestPid), vec![9001, 7]);
    assert_eq!(select_scan_candidates(&sweep, &Default::default(), 3, ScanPreference::LowestPid), vec![7, 8, 9001]);
}

/// Every mapped `.so` counts for the order, so a machine with many programs has
/// more rare libraries than places. The files the user named come first, and
/// still every program has its turn in repeated passes.
#[test]
fn a_named_library_is_read_before_rarer_ones_and_nobody_starves() {
    let maps = |path: &str, inode: u64| {
        vec![MapEntry {
            start: 0x1000,
            end: 0x2000,
            file_offset: 0,
            permissions: *b"r-xp",
            device: Device { major: 8, minor: 1 },
            inode,
            raw_path: Some(path.as_bytes().to_vec()),
        }]
    };
    let dir = tempfile::tempdir().unwrap();
    let linked = dir.path().join("linked.so");
    std::fs::write(&linked, b"library").unwrap();
    let number = std::os::unix::fs::MetadataExt::ino(&std::fs::metadata(&linked).unwrap());
    let named = [PathBuf::from("/opt/hsm/named.so"), linked];
    let mut sweep: Vec<(u32, Vec<MapEntry>)> = (100..164u32)
        .map(|pid| (pid, maps(&format!("/usr/lib/rare-{pid}.so"), u64::from(pid))))
        .collect();
    for pid in [900, 901] {
        sweep.push((pid, maps("/opt/hsm/named.so", 9000)));
        sweep.push((pid + 10, maps("/other/name.so", number)));
    }
    let known = KnownFiles { named: &named, ..Default::default() };
    let first = select_scan_candidates(&sweep, &known, 4, ScanPreference::LowestPid);
    assert_eq!(first, vec![900, 910, 100, 101]);
    // One that was read and gave up its place waits like the others.
    let stale = [900, 901].into();
    let later = select_scan_candidates(&sweep, &known, 4, ScanPreference::NotStale(&stale));
    assert_eq!(later, vec![910, 100, 101, 102]);
    // Twice as many named libraries as places.
    for pid in 200..208u32 {
        sweep.push((pid, maps(&format!("/{pid}/named.so"), u64::from(pid))));
    }
    let mut tiers = crate::discovery::scan_pass::MemberTiers::default();
    for _ in 0..(64 + 8 + 2usize).div_ceil(4) {
        let pass = select_scan_candidates(&sweep, &known, 4, ScanPreference::Tiers(&tiers));
        tiers.examined.extend(pass);
    }
    assert!((100..164).chain(200..208).all(|pid| tiers.examined.contains(&pid)));
}

/// Rarity contract for linker-startup transients: a sleeper whose maps still
/// carry `/etc/ld.so.cache` (mapped by `ld` during startup, unmapped once
/// settled; the path contains ".so" so it is a shape member) forms a
/// singleton group whose unique file sorts before the settled group.
/// Selection is rarity order, never a lowest-pid prefix: a highest-pid
/// transient selects `[highest, lowest]` and a second-pid transient selects
/// `[second, lowest]`. A pure subset without the transient (a partial
/// `.so` set) also breaks the prefix: the settled group's unique file is
/// rarer, so the settled group sorts first and a highest-pid subset
/// selects `[lowest, subset]`. The reconcile-cursor prefix assertion holds
/// only for one shape (identical settled sleepers); two shapes follow this
/// order.
#[test]
fn selection_prefers_ld_so_cache_transient_before_settled_group() {
    fn map_entry(path: &str, inode: u64) -> MapEntry {
        MapEntry {
            start: 0x1000,
            end: 0x2000,
            file_offset: 0,
            permissions: *b"r-xp",
            device: Device {
                major: 0,
                minor: 35,
            },
            inode,
            raw_path: Some(path.as_bytes().to_vec()),
        }
    }
    fn settled() -> Vec<MapEntry> {
        vec![
            map_entry("/usr/lib/x86_64-linux-gnu/ld-linux-x86-64.so.2", 1001),
            map_entry("/usr/lib/x86_64-linux-gnu/libc.so.6", 1002),
            map_entry("/usr/lib/x86_64-linux-gnu/libm.so.6", 1003),
        ]
    }
    fn transient() -> Vec<MapEntry> {
        let mut entries = settled();
        entries.push(map_entry("/etc/ld.so.cache", 2001));
        entries
    }
    fn subset() -> Vec<MapEntry> {
        // A partial `.so` set with no transient: the settled group's
        // unique file (libm) is rarer than the shared files, so the
        // settled group sorts first.
        vec![
            map_entry("/usr/lib/x86_64-linux-gnu/ld-linux-x86-64.so.2", 1001),
            map_entry("/usr/lib/x86_64-linux-gnu/libc.so.6", 1002),
        ]
    }
    // Highest-pid transient: `[highest, lowest]`, the CI failure shape.
    let sweep: Vec<(u32, Vec<MapEntry>)> = vec![
        (100, settled()),
        (101, settled()),
        (102, settled()),
        (103, settled()),
        (104, transient()),
    ];
    assert_eq!(select_scan_candidates(&sweep, &Default::default(), 2, ScanPreference::LowestPid), vec![104, 100]);
    // Second-pid transient: `[second, lowest]`.
    let sweep: Vec<(u32, Vec<MapEntry>)> = vec![
        (100, settled()),
        (101, transient()),
        (102, settled()),
        (103, settled()),
        (104, settled()),
    ];
    assert_eq!(select_scan_candidates(&sweep, &Default::default(), 2, ScanPreference::LowestPid), vec![101, 100]);
    // Highest-pid pure subset: `[lowest, subset]`, not a pid prefix.
    let sweep: Vec<(u32, Vec<MapEntry>)> = vec![
        (100, settled()),
        (101, settled()),
        (102, settled()),
        (103, settled()),
        (104, subset()),
    ];
    assert_eq!(select_scan_candidates(&sweep, &Default::default(), 2, ScanPreference::LowestPid), vec![100, 104]);
}

/// F2: the published over-cap diagnostic agrees with the actual selected
/// set — real counts, the cap, and the rarity method, never a "first N"
/// prefix claim and never a pid. Refresh counts new candidates only.
#[test]
fn scan_cap_diagnostic_reports_actual_selection() {
    // Rare provider lives at the highest pid: selection is [9001], not [7].
    assert_eq!(
        scan_cap_deferral(3, 1, 1, false).render(),
        "3 processes in scope; discovery selected 1 for deep scanning by provider rarity (limit 1); unselected processes may contain undiscovered providers"
    );
    // Grouped case: cap 2 yields one representative.
    assert_eq!(
        scan_cap_deferral(4, 1, 2, false).render(),
        "4 processes in scope; discovery selected 1 for deep scanning by provider rarity (limit 2); unselected processes may contain undiscovered providers"
    );
    assert_eq!(
        scan_cap_deferral(3, 1, 2, true).render(),
        "3 processes in scope; live discovery selected 1 new candidate for deep scanning by provider rarity (limit 2)"
    );
    assert_eq!(
        scan_cap_deferral(5, 0, 0, true).render(),
        "5 processes in scope; live discovery selected 0 new candidates for deep scanning by provider rarity (limit 0)"
    );
    for reason in [
        scan_cap_deferral(3, 1, 1, false).render(),
        scan_cap_deferral(3, 1, 2, true).render(),
    ] {
        assert!(!reason.contains("first"), "no prefix claim: {reason}");
        assert!(!reason.contains("9001"), "no pid leaks: {reason}");
    }
}

/// ABC-T4 coverage: the pure selection edges — equal-rarity tie-break goes
/// to the lowest pid, pids with no provider mapping trail as individuals,
/// and an under-cap sweep keeps today's ascending identity order.
#[test]
fn selection_edges_tie_break_empty_key_under_cap() {
    fn map_entry(path: &str, inode: u64) -> MapEntry {
        MapEntry {
            start: 0x1000,
            end: 0x2000,
            file_offset: 0,
            permissions: *b"r-xp",
            device: Device { major: 8, minor: 1 },
            inode,
            raw_path: Some(path.as_bytes().to_vec()),
        }
    }
    // Tie-break: both files are mapped by exactly 2 pids and both groups
    // have 2 members, so the order falls through to lowest pid.
    let tied: Vec<(u32, Vec<MapEntry>)> = vec![
        (30, vec![map_entry("/usr/lib/liba.so", 11)]),
        (31, vec![map_entry("/usr/lib/liba.so", 11)]),
        (40, vec![map_entry("/usr/lib/libb.so", 12)]),
        (41, vec![map_entry("/usr/lib/libb.so", 12)]),
    ];
    assert_eq!(select_scan_candidates(&tied, &Default::default(), 2, ScanPreference::LowestPid), vec![30, 40]);
    // Empty key: pids with no provider mapping (no entries at all, or an
    // anonymous mapping) trail as individuals behind the representatives.
    let keyed: Vec<(u32, Vec<MapEntry>)> = vec![
        (7, vec![map_entry("/tmp/uniq-p11.so", 10)]),
        (100, vec![]),
        (101, vec![map_entry("/usr/lib/liba.so", 0)]),
    ];
    assert_eq!(select_scan_candidates(&keyed, &Default::default(), 2, ScanPreference::LowestPid), vec![7, 100]);
    assert_eq!(select_scan_candidates(&keyed, &Default::default(), 3, ScanPreference::LowestPid), vec![7, 100, 101]);
    // Under cap: the sweep length fits, so the selection is the identity —
    // all pids ascending however unsorted the input.
    let under: Vec<(u32, Vec<MapEntry>)> = vec![
        (50, vec![map_entry("/usr/lib/liba.so", 11)]),
        (9, vec![]),
        (30, vec![map_entry("/tmp/uniq-p11.so", 10)]),
    ];
    assert_eq!(select_scan_candidates(&under, &Default::default(), 3, ScanPreference::LowestPid), vec![9, 30, 50]);
}

/// Freshness-tiered selection with nothing scanned agrees exactly with
/// rarity selection: every group is fresh, representatives stay lowest,
/// unmapped trail in pid order. Single-pass sites keep today's behavior.
#[test]
fn fresh_first_selection_with_empty_scanned_matches_rarity_selection() {
    fn map_entry(path: &str, inode: u64) -> MapEntry {
        MapEntry {
            start: 0x1000,
            end: 0x2000,
            file_offset: 0,
            permissions: *b"r-xp",
            device: Device { major: 8, minor: 1 },
            inode,
            raw_path: Some(path.as_bytes().to_vec()),
        }
    }
    let sweep: Vec<(u32, Vec<MapEntry>)> = vec![
        (30, vec![map_entry("/usr/lib/liba.so", 11)]),
        (31, vec![map_entry("/usr/lib/liba.so", 11)]),
        (40, vec![map_entry("/usr/lib/libb.so", 12)]),
        (41, vec![map_entry("/usr/lib/libb.so", 12)]),
        (50, vec![]),
        (9001, vec![map_entry("/tmp/uniq-p11.so", 10)]),
    ];
    let empty = crate::discovery::scan_pass::MemberTiers::default();
    for cap in 1..=sweep.len() {
        assert_eq!(
            select_scan_candidates(&sweep, &Default::default(), cap, ScanPreference::Tiers(&empty)),
            select_scan_candidates(&sweep, &Default::default(), cap, ScanPreference::LowestPid),
            "empty freshness agrees at cap {cap}"
        );
    }
}

/// A newcomer group ranked below the cut by pure rarity is never
/// selected across identical passes (today's starvation, pinned); once
/// earlier passes scanned the incumbents, freshness tiers rescue it in
/// the next pass instead of losing every pass.
#[test]
fn fresh_first_selection_rescues_a_newcomer_group_below_the_cut() {
    fn map_entry(path: &str, inode: u64) -> MapEntry {
        MapEntry {
            start: 0x1000,
            end: 0x2000,
            file_offset: 0,
            permissions: *b"r-xp",
            device: Device { major: 8, minor: 1 },
            inode,
            raw_path: Some(path.as_bytes().to_vec()),
        }
    }
    // G_rare={10} (min_global 1), G_common={20,21,22} (min_global 3),
    // G_new={30,31,32,33} (min_global 4). Cap 2.
    let sweep: Vec<(u32, Vec<MapEntry>)> = vec![
        (10, vec![map_entry("/tmp/rare-p11.so", 1)]),
        (20, vec![map_entry("/usr/lib/libcommon.so", 2)]),
        (21, vec![map_entry("/usr/lib/libcommon.so", 2)]),
        (22, vec![map_entry("/usr/lib/libcommon.so", 2)]),
        (30, vec![map_entry("/opt/new-p11.so", 3)]),
        (31, vec![map_entry("/opt/new-p11.so", 3)]),
        (32, vec![map_entry("/opt/new-p11.so", 3)]),
        (33, vec![map_entry("/opt/new-p11.so", 3)]),
    ];
    // Pass 1: nothing scanned yet; the newcomer group loses the cut.
    let first = crate::discovery::scan_pass::MemberTiers::default();
    assert_eq!(
        select_scan_candidates(&sweep, &Default::default(), 2, ScanPreference::Tiers(&first)),
        vec![10, 20]
    );
    // Pure rarity repeats pass 1 forever: the newcomer never scans.
    assert_eq!(select_scan_candidates(&sweep, &Default::default(), 2, ScanPreference::LowestPid), vec![10, 20]);
    // Pass 2: pass 1 scanned {10, 20}; the all-fresh newcomer group
    // jumps ahead of the all-scanned rare group.
    let scanned = crate::discovery::scan_pass::MemberTiers {
        examined: [10, 20].into_iter().collect(),
        ..Default::default()
    };
    assert_eq!(
        select_scan_candidates(&sweep, &Default::default(), 2, ScanPreference::Tiers(&scanned)),
        vec![21, 30]
    );
}

/// A never-scanned selection rep survives the skip set and re-decodes
/// next pass: fresh-first diverts the caller shape-group's single rep
/// to the never-scanned member (pid 264), and the skip set must not
/// prune it as a stable non-rep (the v7.3.1-n34 anti-healing: no deep
/// scan, no pin, zero witness queries, permanent loss). The tiers
/// prove pid 6 decoded while 264 never did, so the rep survives and
/// re-decodes next pass.
#[test]
fn never_scanned_selection_rep_survives_the_skip_set() {
    fn map_entry(path: &str, inode: u64) -> MapEntry {
        MapEntry {
            start: 0x1000,
            end: 0x2000,
            file_offset: 0,
            permissions: *b"r-xp",
            device: Device { major: 8, minor: 1 },
            inode,
            raw_path: Some(path.as_bytes().to_vec()),
        }
    }
    // One caller shape-group: pid 6 decoded last pass, pid 264 was
    // refused before any scan. Same provider mapping, same snapshot.
    let provider = vec![map_entry("/usr/lib/libsofthsm2.so", 4242)];
    let sweep: Vec<(u32, Vec<MapEntry>)> = vec![(6, provider.clone()), (264, provider.clone())];
    let tiers = crate::discovery::scan_pass::MemberTiers {
        examined: [6].into_iter().collect(),
        ..Default::default()
    };
    assert_eq!(
        select_scan_candidates(&sweep, &Default::default(), 1, ScanPreference::Tiers(&tiers)),
        vec![264],
        "fresh-first diverts the group's rep to the never-scanned member"
    );
    let digest = crate::inspect_system::digest_maps_snapshot(&provider);
    let priors = crate::inspect_system::ScanPriors {
        digests: [(6, (Some(60), digest)), (264, (Some(2640), digest))]
            .into_iter()
            .collect(),
        mapper_groups: [(0, [6].into_iter().collect())].into_iter().collect(),
        holders: Default::default(),
    };
    let live = |pid: u32| {
        if pid == 6 { Some(60) } else { Some(2640) }
    };
    let scanned = tiers.scanned_equivalent();
    let skip = crate::inspect_system::unchanged_skip_set(&sweep, &priors, live, &scanned);
    assert!(
        !skip.contains(&264),
        "the never-scanned rep must survive to re-decode: {skip:?}"
    );
}

/// A mixed shape-group is represented by a decoded member while one
/// exists — never by a never-scanned member. The decoded rep re-decodes
/// (proving the provider again); the never-scanned peer then maps-matches
/// or scans next pass instead of diverting the group's only slot. With no
/// decoded member the group keeps fresh-first (see the newcomer test);
/// stale groups keep lowest-pid rep either way.
#[test]
fn mixed_group_rep_prefers_a_decoded_member_over_never_scanned() {
    fn map_entry(path: &str, inode: u64) -> MapEntry {
        MapEntry {
            start: 0x1000,
            end: 0x2000,
            file_offset: 0,
            permissions: *b"r-xp",
            device: Device { major: 8, minor: 1 },
            inode,
            raw_path: Some(path.as_bytes().to_vec()),
        }
    }
    let stale = vec![map_entry("/usr/lib/libb.so", 222)];
    let mixed = vec![map_entry("/usr/lib/liba.so", 111)];
    let sweep: Vec<(u32, Vec<MapEntry>)> = vec![
        (10, stale.clone()),
        (11, stale.clone()),
        (20, mixed.clone()),
        (21, mixed.clone()),
        (22, mixed.clone()),
    ];
    let tiers = crate::discovery::scan_pass::MemberTiers {
        examined: [10, 11, 20].into_iter().collect(),
        decoded: [20].into_iter().collect(),
        ..Default::default()
    };
    assert_eq!(
        select_scan_candidates(&sweep, &Default::default(), 2, ScanPreference::Tiers(&tiers)),
        vec![20, 10],
        "the mixed group is represented by its decoded member; the stale group keeps lowest pid"
    );
}

/// Deep-scan selection never spends slots on kernel threads: they have no
/// user address space to scan. A fixture /proc with 260 kernel threads at
/// the lowest pids and 40 unmapped user processes at high pids still
/// deep-scans every user process under a 256 cap.
#[test]
fn kernel_threads_first_in_pid_order_do_not_consume_deep_scan_slots() {
    fn map_entry(path: &str, inode: u64) -> MapEntry {
        MapEntry {
            start: 0x1000,
            end: 0x2000,
            file_offset: 0,
            permissions: *b"r-xp",
            device: Device { major: 8, minor: 1 },
            inode,
            raw_path: Some(path.as_bytes().to_vec()),
        }
    }
    fn stat_line(pid: u32, comm: &str, flags: u32) -> String {
        format!("{pid} ({comm}) S 0 0 0 0 -1 {flags} 0 0 0 0 0 0 0 0 20 0 1 0 0 0")
    }
    let proc_root = std::env::temp_dir().join(format!("demo2-kthreads-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&proc_root);
    let mut sweep: Vec<(u32, Vec<MapEntry>)> = Vec::new();
    for pid in 2..262u32 {
        let dir = proc_root.join(pid.to_string());
        std::fs::create_dir_all(&dir).unwrap();
        std::fs::write(
            dir.join("stat"),
            stat_line(pid, "kworker", scopekit_procfs::stat::PF_KTHREAD),
        )
        .unwrap();
        sweep.push((pid, Vec::new()));
    }
    for (index, pid) in (10000..10040u32).enumerate() {
        let dir = proc_root.join(pid.to_string());
        std::fs::create_dir_all(&dir).unwrap();
        std::fs::write(dir.join("stat"), stat_line(pid, "worker", 0x0040_0000)).unwrap();
        sweep.push((pid, vec![map_entry("/usr/bin/worker", 500 + index as u64)]));
    }
    let excluded = kernel_thread_exclusions(&sweep, &BTreeSet::new(), &proc_root);
    assert_eq!(excluded.len(), 260, "{excluded:?}");
    // The bug this pins: without the exclusion the 256 cap fills with
    // kernel threads and no user process is selected.
    let unfiltered = select_scan_candidates(&sweep, &Default::default(), 256, ScanPreference::LowestPid);
    assert_eq!(unfiltered.len(), 256);
    assert!(unfiltered.iter().all(|pid| *pid < 10000), "{unfiltered:?}");
    let eligible: Vec<(u32, Vec<MapEntry>)> = sweep
        .into_iter()
        .filter(|(pid, _)| !excluded.contains(pid))
        .collect();
    let selected = select_scan_candidates(&eligible, &Default::default(), 256, ScanPreference::LowestPid);
    assert_eq!(selected.len(), 40, "{selected:?}");
    assert!(selected.iter().all(|pid| *pid >= 10000), "{selected:?}");
    let _ = std::fs::remove_dir_all(&proc_root);
}

/// The over-cap trigger counts user processes only: a host with 300
/// kernel threads (past the old 256 total) but only 200 user processes is
/// NOT over the deep-scan cap. A fixture /proc pins the filter; a pid
/// with no stat at all stays eligible (fail-closed).
#[test]
fn over_cap_trigger_counts_user_processes_only() {
    fn stat_line(pid: u32, comm: &str, flags: u32) -> String {
        format!("{pid} ({comm}) S 0 0 0 0 -1 {flags} 0 0 0 0 0 0 0 0 20 0 1 0 0 0")
    }
    let proc_root = std::env::temp_dir().join(format!("scan1k-usercap-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&proc_root);
    let mut pids = Vec::new();
    for pid in 2..302u32 {
        let dir = proc_root.join(pid.to_string());
        std::fs::create_dir_all(&dir).unwrap();
        std::fs::write(
            dir.join("stat"),
            stat_line(pid, "kworker", scopekit_procfs::stat::PF_KTHREAD),
        )
        .unwrap();
        pids.push(pid);
    }
    for pid in 10000..10200u32 {
        let dir = proc_root.join(pid.to_string());
        std::fs::create_dir_all(&dir).unwrap();
        std::fs::write(dir.join("stat"), stat_line(pid, "worker", 0)).unwrap();
        pids.push(pid);
    }
    pids.push(424242);
    assert_eq!(pids.len(), 501);
    let kept = user_process_pids(&pids, &proc_root);
    assert_eq!(kept.len(), 201, "{kept:?}");
    assert!(kept.iter().all(|pid| *pid >= 10000), "{kept:?}");
    assert!(
        kept.len() <= MAX_SCAN_PIDS,
        "300 kernel threads + 200 user processes is not over the cap"
    );
    let _ = std::fs::remove_dir_all(&proc_root);
}

/// A fixture /proc stat line with explicit flags and start time (field
/// 22), for the pid-class cache tests: reuse is a new directory mtime,
/// with the same start time when the realloc lands in one jiffy.
fn pid_cache_stat_line(pid: u32, comm: &str, flags: u32, start_time: u64) -> String {
    format!("{pid} ({comm}) S 0 0 0 0 -1 {flags} 0 0 0 0 0 0 0 0 20 0 1 0 {start_time} 0")
}

fn pid_cache_fixture(proc_root: &std::path::Path, entries: &[(u32, &str, u32, u64)]) {
    for (pid, comm, flags, start_time) in entries {
        let dir = proc_root.join(pid.to_string());
        std::fs::create_dir_all(&dir).unwrap();
        std::fs::write(
            dir.join("stat"),
            pid_cache_stat_line(*pid, comm, *flags, *start_time),
        )
        .unwrap();
    }
}

/// Pins a fixture pid dir's mtime without any timing assumption:
/// fixture filesystems may quantize timestamps coarsely, so twins
/// set the mtime they need instead of sleeping between writes.
fn set_pid_dir_mtime(dir: &std::path::Path, mtime: std::time::SystemTime) {
    std::fs::File::open(dir)
        .unwrap()
        .set_modified(mtime)
        .unwrap();
}

/// RED (§8.2): the per-refresh pid filter caches classifications across
/// refreshes. A second refresh over unchanged pids re-reads nothing:
/// revoking read permission on the fixture stats between refreshes proves
/// no re-read (chmod touches ctime, neither the inode nor the directory
/// mtime the guard compares), yet filtering stays identical.
#[test]
fn cached_pid_filter_reuses_classification_across_refreshes() {
    use std::os::unix::fs::PermissionsExt as _;
    let proc_root = std::env::temp_dir().join(format!("perf-pidcache-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&proc_root);
    pid_cache_fixture(
        &proc_root,
        &[
            (101, "kworker", scopekit_procfs::stat::PF_KTHREAD, 100),
            (102, "worker", 0, 200),
        ],
    );
    let mut engine = Engine::empty();
    engine.inputs.proc_root = proc_root.clone();
    let pids = vec![101u32, 102];
    assert_eq!(engine.cached_user_process_pids(&pids), vec![102]);
    for pid in &pids {
        std::fs::set_permissions(
            proc_root.join(pid.to_string()).join("stat"),
            std::fs::Permissions::from_mode(0o000),
        )
        .unwrap();
    }
    assert_eq!(
        engine.cached_user_process_pids(&pids),
        vec![102],
        "the cached classes filter without re-reading"
    );
    assert_eq!(engine.pid_cache_stats_for_test(), (2, 2));
    let _ = std::fs::remove_dir_all(&proc_root);
}

/// RED (§8.2): pid reuse with a different start time re-classifies. A
/// cached kernel thread rewritten as a user process (new mtime, new
/// start time) rejoins the filtered set, while an untouched kernel
/// thread stays excluded.
#[test]
fn cached_pid_filter_reclassifies_on_pid_reuse() {
    let proc_root = std::env::temp_dir().join(format!("perf-pidreuse-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&proc_root);
    pid_cache_fixture(
        &proc_root,
        &[
            (101, "kworker", scopekit_procfs::stat::PF_KTHREAD, 100),
            (102, "worker", 0, 200),
            (103, "kworker", scopekit_procfs::stat::PF_KTHREAD, 300),
        ],
    );
    let mut engine = Engine::empty();
    engine.inputs.proc_root = proc_root.clone();
    let pids = vec![101u32, 102, 103];
    assert_eq!(engine.cached_user_process_pids(&pids), vec![102]);
    // Reuse destroys and recreates the pid directory (as procfs does),
    // and the new generation's directory mtime is set explicitly
    // distinct: no sleep, no timestamp-granularity assumption.
    let old_mtime = std::fs::metadata(proc_root.join("101"))
        .unwrap()
        .modified()
        .unwrap();
    std::fs::remove_dir_all(proc_root.join("101")).unwrap();
    pid_cache_fixture(&proc_root, &[(101, "reused", 0, 400)]);
    set_pid_dir_mtime(
        &proc_root.join("101"),
        old_mtime + std::time::Duration::from_secs(3600),
    );
    assert_eq!(
        engine.cached_user_process_pids(&pids),
        vec![101, 102],
        "the reused pid re-classifies as a user process; 103 stays out"
    );
    let _ = std::fs::remove_dir_all(&proc_root);
}

/// RED (§8.2 fix1): pid reuse within one jiffy re-classifies. Stat
/// start time (field 22) has 10 ms resolution, so an exit+realloc
/// inside one jiffy presents as "new directory identity, same start"
/// — which must still re-read the class, never keep the cached one.
/// Here a cached kernel thread is reused by a user process with the
/// identical start time; it must rejoin the filtered set.
#[test]
fn cached_pid_filter_reclassifies_same_jiffy_reuse_kthread_to_user() {
    let proc_root = std::env::temp_dir().join(format!("perf-pidrejiffy-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&proc_root);
    pid_cache_fixture(
        &proc_root,
        &[
            (101, "kworker", scopekit_procfs::stat::PF_KTHREAD, 3135074),
            (102, "worker", 0, 200),
        ],
    );
    let mut engine = Engine::empty();
    engine.inputs.proc_root = proc_root.clone();
    let pids = vec![101u32, 102];
    assert_eq!(engine.cached_user_process_pids(&pids), vec![102]);
    // Same-jiffy reuse: procfs destroys and recreates the directory
    // but the new generation starts in the same jiffy, so field 22
    // is unchanged while the flags flip to user. The new directory
    // mtime is set explicitly distinct: no sleep, no
    // timestamp-granularity assumption.
    let old_mtime = std::fs::metadata(proc_root.join("101"))
        .unwrap()
        .modified()
        .unwrap();
    std::fs::remove_dir_all(proc_root.join("101")).unwrap();
    pid_cache_fixture(&proc_root, &[(101, "reused", 0, 3135074)]);
    set_pid_dir_mtime(
        &proc_root.join("101"),
        old_mtime + std::time::Duration::from_secs(3600),
    );
    assert_eq!(
        engine.cached_user_process_pids(&pids),
        vec![101, 102],
        "same start time with a new mtime is reuse, not the same generation"
    );
    let _ = std::fs::remove_dir_all(&proc_root);
}

/// Two files with one number in the maps, as after a change on an overlay: one
/// program of each is read in every pass.
#[test]
fn a_program_with_the_other_file_of_a_number_is_read_too() {
    use crate::discovery::overlay_witness::FileSeen;
    let library = MapEntry {
        start: 0x1000,
        end: 0x2000,
        file_offset: 0,
        permissions: *b"r-xp",
        device: Device { major: 0, minor: 42 },
        inode: 7,
        raw_path: Some(b"/opt/hsm/library.so".to_vec()),
    };
    let file = ObjectKey::of(&library);
    let sweep: Vec<_> = (1..=40).map(|pid| (pid, vec![library.clone()])).collect();
    let mut known = KnownFiles::default();
    let read = |known: &KnownFiles<'_>| {
        select_scan_candidates(&sweep, known, 32, ScanPreference::LowestPid)
    };
    assert_eq!(read(&known), [1]);
    known.seen.insert((30, file), FileSeen::Another);
    assert_eq!(read(&known), [30, 1]);
}
