
/// Scan without the rebuild, so the A2 probe can observe a broad total
/// refusal as evidence instead of an expect panic.
fn scan_engine_over_pids(pids: &[u32], broad_admit: bool) -> Engine {
    let hooks = HookRegistry::builtin();
    let mut engine = Engine::empty();
    engine.inputs.hooks = hooks.clone();
    engine.selection.broad_admit = broad_admit;
    for pid in pids {
        let id = engine.allocate_view_id().expect("view id");
        let view = ProcessView::open(id, *pid).expect("retain child view");
        engine.retain_view_id(id).expect("retain view id");
        let mut counters = DiscoveryCounters::default();
        let broad = engine.selection.broad_admit;
        let (found, pins) = scan_and_pin(
            &view,
            &[],
            &hooks,
            &mut engine.budget,
            &mut counters,
            broad,
            &mut engine.stage_timings,
        )
        .expect("scan live child");
        engine.view_table.scan_inputs.insert(
            view.id(),
            ScanInput {
                modules: found,
                pins,
                counters,
            },
        );
        engine.view_table.views.push(view);
    }
    engine
}

fn drain_records(engine: &mut Engine, records: Vec<DiscoveryRecord>) -> ScriptedSession {
    let mut session = ScriptedSession::with_records(records, 0);
    engine
        .drain_discovery_from(&mut session)
        .expect("live drain applies");
    session
}

/// `(object path, file offset)` for every plan slot, via pinned summaries.
fn slot_targets(engine: &Engine) -> std::collections::BTreeSet<(String, u64)> {
    engine
        .plan()
        .slots
        .iter()
        .map(|slot| {
            let summary = engine
                .pinned()
                .summary(slot.object)
                .expect("slot object is pinned");
            (summary.path.to_string(), slot.file_offset)
        })
        .collect()
}

/// Pinned `(device, inode)` per slot object path.
fn slot_object_keys(engine: &Engine) -> std::collections::BTreeMap<String, (u64, u64, u64)> {
    let mut keys = std::collections::BTreeMap::new();
    for slot in &engine.plan().slots {
        let summary = engine
            .pinned()
            .summary(slot.object)
            .expect("slot object is pinned");
        keys.insert(
            summary.path.to_string(),
            (
                summary.key.device.major,
                summary.key.device.minor,
                summary.key.inode,
            ),
        );
    }
    keys
}

/// Expected `(object path, file offset)` from printed tables + maps.
fn printed_targets(
    maps: &[MapLite],
    tables: &[TablePrint],
) -> std::collections::BTreeSet<(String, u64)> {
    tables
        .iter()
        .flat_map(|table| &table.entries)
        .map(|(addr, _)| {
            let (path, offset, _) = MapLite::file_target(maps, *addr);
            (path, offset)
        })
        .collect()
}

/// Mirrors `decoded_occurrence_count`'s target arm: occurrence-distinct
/// `(name, object, offset)` records across pieces.
fn occurrence_distinct(pieces: &[Vec<(String, String, u64)>]) -> usize {
    let mut seen = std::collections::BTreeSet::new();
    for piece in pieces {
        let mut occurrences = std::collections::BTreeMap::new();
        for record in piece {
            let occurrence = occurrences.entry(record.clone()).or_insert(0usize);
            seen.insert((record.0.clone(), record.1.clone(), record.2, *occurrence));
            *occurrence += 1;
        }
    }
    seen.len()
}

/// Ordinal labels for one printed table, via the shared catalog — the
/// same authority the scan decoder names entries with.
fn table_piece(table: &TablePrint, maps: &[MapLite]) -> Vec<(String, String, u64)> {
    table
        .entries
        .iter()
        .enumerate()
        .map(|(ord, (addr, _))| {
            let (path, offset, _) = MapLite::file_target(maps, *addr);
            (
                pkcs11_module::function_name(ord)
                    .expect("catalog covers every fixture ordinal")
                    .to_string(),
                path,
                offset,
            )
        })
        .collect()
}

/// Run one standard workload scenario; returns the parsed oracle JSON.
fn run_oracle(
    build: &PubBuild,
    provider: &Path,
    scenario: &str,
    seed: u64,
    dir: &Path,
) -> serde_json::Value {
    let log = dir.join(format!("{scenario}.log"));
    let oracle_path = dir.join(format!("{scenario}.oracle.json"));
    let output = Command::new(&build.workload)
        .arg(provider)
        .arg(scenario)
        .arg(seed.to_string())
        .arg(&log)
        .arg(&oracle_path)
        .output()
        .expect("spawn workload");
    assert!(
        output.status.success(),
        "workload {scenario} seed {seed} failed: {}",
        String::from_utf8_lossy(&output.stderr)
    );
    let text = std::fs::read_to_string(&oracle_path).expect("read oracle");
    serde_json::from_str(&text).expect("parse oracle JSON")
}

/// Parsed oracle call: `(layer, func, idx, via, rv)`.
fn oracle_calls(oracle: &serde_json::Value) -> Vec<(String, String, u64, String, u64)> {
    oracle["expected"]
        .as_array()
        .expect("oracle expected")
        .iter()
        .map(|line| {
            let parts: Vec<&str> = line.as_str().expect("line").split_whitespace().collect();
            assert_eq!(parts.len(), 7, "log line shape");
            (
                parts[2].to_string(),
                parts[3].to_string(),
                parts[4].parse().expect("idx"),
                parts[5].to_string(),
                parts[6].parse().expect("rv"),
            )
        })
        .collect()
}

/// Fixture-contract symbol for one wrapper-table entry: the name the
/// stage print must carry (non-stripped builds only).
fn contract_sym(nentry: usize, ord: usize, idx: i64, fwd_mask: i32) -> String {
    if nentry == 68 {
        return "mw_legacy".to_string();
    }
    assert_eq!(nentry, 104);
    if ord == 65 {
        return "mw_shared_status".to_string();
    }
    if ord == 66 {
        return "mw_shared_cancel".to_string();
    }
    if let Some(ex) = EX_ORDS
        .iter()
        .position(|candidate| *candidate as usize == ord)
    {
        if fwd_mask & (1 << ex) != 0 {
            return format!("mw_backend_{ord}");
        }
        return format!("mw_closure_{ord}_{idx}");
    }
    "mw_shared".to_string()
}

/// Every printed entry carries its contract symbol: the print path and
/// the provider agree exactly. `fwds` maps wrapper index to fwd mask.
fn assert_contract_syms(publish: &PublishBlock, fwds: &[(i64, i32)]) {
    for table in std::iter::once(&publish.legacy).chain(publish.elements.iter()) {
        let fwd = fwds
            .iter()
            .find(|(idx, _)| *idx == table.index)
            .map_or(0, |(_, fwd)| *fwd);
        for (ord, (_, sym)) in table.entries.iter().enumerate() {
            assert_eq!(
                *sym,
                contract_sym(table.nentry, ord, table.index, fwd),
                "table {} ord {ord}",
                table.index
            );
        }
    }
}

/// Coverage split: wrapper-layer calls plus direct backend calls must
/// land on admitted slots; nested backend calls are out of publication
/// reach (no published table names them) and are reported separately so
/// the gap is explicit, never silent.
struct Coverage {
    admitted: std::collections::BTreeSet<(String, u64)>,
    nested_backend: std::collections::BTreeSet<(String, u64)>,
}

fn split_coverage(
    maps: &[MapLite],
    publish: &PublishBlock,
    backends: &std::collections::BTreeMap<u32, u64>,
    oracle: &serde_json::Value,
) -> Coverage {
    let by_index: std::collections::BTreeMap<i64, &TablePrint> = publish
        .elements
        .iter()
        .map(|table| (table.index, table))
        .collect();
    let mut covered = Coverage {
        admitted: std::collections::BTreeSet::new(),
        nested_backend: std::collections::BTreeSet::new(),
    };
    for (layer, func, idx, via, rv) in oracle_calls(oracle) {
        assert_eq!(rv, 0, "none of the nine scenarios fails a call");
        assert_ne!(layer, "shared", "no shared-layer calls here");
        assert_ne!(layer, "legacy", "legacy is never called here");
        let table = by_index
            .get(&(idx as i64))
            .unwrap_or_else(|| panic!("oracle calls unpublished index {idx}"));
        let ord = ex_ord(&func);
        let (addr, _) = &table.entries[ord as usize];
        // Forwarding is an address fact (backend.so mapping), never a
        // symbol fact: stripped builds print no symbols.
        let forwarded = MapLite::containing(maps, *addr)
            .unwrap_or_else(|| panic!("{func} {idx}: entry unmapped"))
            .path
            .ends_with("backend.so");
        match layer.as_str() {
            "wrapper" => {
                assert!(!forwarded, "{func} {idx}: wrapper calls never forward");
                assert_eq!(via, "direct");
                let (path, offset, _) = MapLite::file_target(maps, *addr);
                covered.admitted.insert((path, offset));
            }
            "backend" if via == "direct" => {
                assert!(forwarded, "{func} {idx}: direct backend is forwarded");
                let (path, offset, _) = MapLite::file_target(maps, *addr);
                covered.admitted.insert((path, offset));
            }
            "backend" => {
                assert_eq!(via, "nested");
                assert!(!forwarded, "{func} {idx}: nested backend is not forwarded");
                let addr = backends.get(&ord).expect("backend addr");
                let (path, offset, _) = MapLite::file_target(maps, *addr);
                covered.nested_backend.insert((path, offset));
            }
            other => panic!("unknown layer {other}"),
        }
    }
    covered
}

/// Full-lifetime costing assertions shared by every case: the whole
/// bracket stays inside its independent ceilings, and wall time is
/// measured, never assumed.
fn assert_costing(engine: &Engine, wall: std::time::Duration, label: &str) {
    let limits = engine.budget.limits();
    assert_eq!(
        limits.total_bytes,
        512 * 1024 * 1024,
        "{label}: capture cap"
    );
    assert!(
        engine.budget.attempted_io_bytes() < limits.total_bytes,
        "{label}: I/O {} bytes inside the capture cap",
        engine.budget.attempted_io_bytes()
    );
    assert!(
        engine.budget.work_units_count() <= 16 * 1024 * 1024,
        "{label}: work inside the 16 Mi ceiling"
    );
    assert!(
        engine.budget.table_candidates_count() <= 512,
        "{label}: table candidates inside the 512 ceiling"
    );
    assert!(
        engine.budget.decoded_table_entries_count() <= 512 * 104,
        "{label}: decoded entries inside the 53,248 ceiling"
    );
    assert!(
        engine.budget.interface_records_count() <= 512,
        "{label}: interface records inside the 512 ceiling"
    );
    assert!(
        wall < std::time::Duration::from_secs(120),
        "{label}: wall time {wall:?} is bounded"
    );
    eprintln!(
        "{label}: io={} work={} candidates={} entries={} interfaces={} wall={wall:?}",
        engine.budget.attempted_io_bytes(),
        engine.budget.work_units_count(),
        engine.budget.table_candidates_count(),
        engine.budget.decoded_table_entries_count(),
        engine.budget.interface_records_count(),
    );
}

/// Count-only treatment: pure live/heuristic publication evidence never
/// authorizes semantics on its own in the main plan. Fresh-manifest
/// corroboration, exact interface linkage and sole-complete tables do;
/// a stale manifest's fallback proof lends names
/// only (controller 2026-11-12 05:25). Tests with those use their own
/// assertions.
fn assert_count_only(engine: &Engine) {
    assert!(
        engine
            .plan()
            .slots
            .iter()
            .all(|slot| !slot.semantic_authorized && slot.descriptor_index == 0),
        "publication admits count-only targets, never semantic authority"
    );
}

/// Templates the file-backed sweep can see: printed pool tables whose
/// full extent (version word plus every entry slot) sits in file-backed
/// mappings. A version word alone proves nothing — decode needs all
/// 104 pointers in-snapshot.
fn file_backed_templates<'a>(maps: &[MapLite], templates: &'a [TablePrint]) -> Vec<&'a TablePrint> {
    templates
        .iter()
        .filter(|table| {
            let extent = table.addr..table.addr + 8 + 8 * table.nentry as u64;
            extent
                .clone()
                .all(|addr| MapLite::containing(maps, addr).is_some_and(|mapping| mapping.ino != 0))
        })
        .collect()
}

/// Expected slot names from printed claimants. Mirrors the plan merge:
/// every claimant's ordinal label, `unknown` only when no claimant
/// authorizes the target.
fn expected_slot_names(
    maps: &[MapLite],
    claimants: &[(&TablePrint, bool)],
) -> std::collections::BTreeMap<(String, u64), Vec<String>> {
    let mut names: std::collections::BTreeMap<(String, u64), std::collections::BTreeSet<String>> =
        std::collections::BTreeMap::new();
    for (table, authorized) in claimants {
        for (ord, (addr, _)) in table.entries.iter().enumerate() {
            let (path, offset, _) = MapLite::file_target(maps, *addr);
            let label = if *authorized {
                pkcs11_module::function_name(ord)
                    .expect("catalog covers every fixture ordinal")
                    .to_string()
            } else {
                "unknown".to_string()
            };
            names.entry((path, offset)).or_default().insert(label);
        }
    }
    names
        .into_iter()
        .map(|(target, mut labels)| {
            if labels.len() > 1 {
                labels.remove("unknown");
            }
            (target, labels.into_iter().collect())
        })
        .collect()
}

fn actual_slot_names(engine: &Engine) -> std::collections::BTreeMap<(String, u64), Vec<String>> {
    engine
        .plan()
        .slots
        .iter()
        .map(|slot| {
            let summary = engine
                .pinned()
                .summary(slot.object)
                .expect("slot object is pinned");
            (
                (summary.path.to_string(), slot.file_offset),
                slot.names.clone(),
            )
        })
        .collect()
}

/// Physical unlocated instances, including distinct retained allocations after
/// address reuse. Compatible shorter extents are source observations of the
/// same view/address/content, rather than additional physical allocations.
fn live_instances(engine: &Engine) -> Vec<(u64, (u8, u8), bool, bool)> {
    let mut observations: Vec<_> = engine
        .publish.modules
        .iter()
        .flat_map(|module| {
            module
                .scanned
                .tables
                .iter()
                .filter(|table| table.file_offset.is_none())
                .map(|table| (module.scanned.view, table.clone()))
        })
        .collect();
    // Use the most informative content first so a common short prefix cannot
    // merge two distinct retained allocations with different extended targets.
    observations.sort_by_key(|(_, table)| std::cmp::Reverse(table.decoded_slot_count()));
    let mut physical: Vec<(ProcessViewId, ScannedTable)> = Vec::new();
    for (view, table) in observations {
        if let Some((_, known)) = physical.iter_mut().find(|(known_view, known)| {
            *known_view == view
                && known.address == table.address
                && known.entries.starts_with(&table.entries)
                && known.null_entries.starts_with(&table.null_entries)
                && known.unpinned.starts_with(&table.unpinned)
        }) {
            known.live_return |= table.live_return;
            known.manifest_supported |= table.manifest_supported;
        } else {
            physical.push((view, table));
        }
    }
    let mut live: Vec<_> = physical
        .into_iter()
        .map(|(_, table)| {
            (
                table.address,
                table.version,
                table.live_return,
                table.manifest_supported,
            )
        })
        .collect();
    live.sort();
    live
}

fn sorted_live(
    mut instances: Vec<(u64, (u8, u8), bool, bool)>,
) -> Vec<(u64, (u8, u8), bool, bool)> {
    instances.sort();
    instances
}

/// Instance fidelity: exactly one admitted instance carries the
/// printed table's address with exactly its normalized entries — never
/// stale bytes after address reuse, never a lookalike template's.
fn assert_instance_entries(
    engine: &Engine,
    maps: &[MapLite],
    printed: &TablePrint,
    expect_live_return: bool,
) {
    let expected: Vec<(String, u64)> = printed
        .entries
        .iter()
        .map(|(addr, _)| {
            let (path, offset, _) = MapLite::file_target(maps, *addr);
            (path, offset)
        })
        .collect();
    let mut matches = engine
        .publish.modules
        .iter()
        .flat_map(|module| &module.scanned.tables)
        .filter(|table| {
            table.address == printed.addr
                && table.version == (printed.major, printed.minor)
                && table.live_return == expect_live_return
                && table.null_entries.is_empty()
                && table.unpinned.is_empty()
                && table.entries.len() == expected.len()
                && table
                    .entries
                    .iter()
                    .zip(&expected)
                    .all(|(entry, (path, offset))| {
                        &entry.object_path == path && entry.file_offset == *offset
                    })
        });
    assert!(
        matches.next().is_some(),
        "no admitted instance carries {:#x} with the printed entries",
        printed.addr
    );
    assert!(
        matches.next().is_none(),
        "the printed content admits exactly once at {:#x}",
        printed.addr
    );
}

/// Plan linkage per template version-word offset: pins the sweep's own
/// interface triples apart from publication evidence (U-15: only an
/// `exact_standard` triple reads as `interface`; anything else reads
/// as plain heuristic).
fn template_linkage(engine: &Engine) -> std::collections::BTreeMap<u64, &'static str> {
    engine
        .plan()
        .modules
        .iter()
        .flat_map(|module| &module.tables)
        .filter(|table| table.version == (3, 2) && table.entries == 104)
        .filter_map(|table| table.file_offset.map(|offset| (offset, table.linkage)))
        .collect()
}

#[test]
fn same_allocation_observed_at_two_extents_is_one_live_instance() {
    let build = pub_build();
    let mut stage = StageChild::spawn(&build.workload, &build.provider);
    for want in 0..18 {
        assert_eq!(stage.alloc(0, -1).0, want);
    }
    for index in 0..17 {
        stage.free(index);
    }
    let published = stage.publish();
    let table = published
        .elements
        .iter()
        .find(|table| table.index == 17)
        .unwrap();
    let maps = MapLite::snapshot(stage.pid);
    let hooks = HookRegistry::builtin();
    let mut engine = engine_over_pids(&[stage.pid]);
    // The two ABI origins can expose different known extents of the same
    // actual allocation. Each record still gets a fresh real memory read.
    drain_records(&mut engine, vec![gfl_record(stage.pid, table, &hooks)]);
    drain_records(
        &mut engine,
        vec![element_record(stage.pid, table.addr, 0, 1, &hooks)],
    );
    assert_eq!(
        live_instances(&engine),
        vec![(table.addr, (3, 2), true, false)],
        "source observations do not manufacture another physical allocation"
    );
    let observations: Vec<_> = engine
        .publish.modules
        .iter()
        .flat_map(|module| &module.scanned.tables)
        .filter(|observed| observed.address == table.addr)
        .collect();
    assert_eq!(
        observations.len(),
        2,
        "different known extents remain source observations"
    );
    let targets: std::collections::BTreeSet<_> = observations
        .iter()
        .flat_map(|observed| {
            observed
                .entries
                .iter()
                .map(|entry| (entry.object_path.clone(), entry.file_offset))
        })
        .collect();
    assert_eq!(targets, printed_targets(&maps, std::slice::from_ref(table)));
}

/// Case 1: no active wrappers. Only the legacy table is published; the
/// heap path stays empty, templates stay heuristic inventory, and the
/// anonymous-but-published legacy table admits with authorized names.
#[test]
fn no_active_wrappers_admits_only_templates_and_published_legacy() {
    let build = pub_build();
    let dir = pub_tmp("t1-none");
    let mut stage = StageChild::spawn(&build.workload, &build.provider);
    let maps = MapLite::snapshot(stage.pid);
    let templates = stage.templates().expect("normal build shows its pool");
    let publish = stage.publish();
    assert_eq!(publish.elements.len(), 1, "legacy list element only");
    assert_contract_syms(&publish, &[]);
    let visible = file_backed_templates(&maps, &templates);
    let visible_indices: Vec<i64> = visible.iter().map(|table| table.index).collect();
    assert_eq!(
        visible_indices,
        vec![0, 1, 2, 3],
        "the sweep sees the file tail of the pool, nothing else"
    );

    let oracle = run_oracle(&build, &build.provider, "legacy", 0, &dir);
    assert_eq!(oracle["total"].as_u64().unwrap(), 0);
    assert!(oracle["legacy"]["published"].as_bool().unwrap());

    let started = Instant::now();
    let mut engine = engine_over_pids(&[stage.pid]);
    assert_eq!(
        engine.plan().slots.len(),
        27,
        "scan-only baseline: four heuristic templates"
    );
    let hooks = HookRegistry::builtin();
    let mut records = publish_records(stage.pid, &publish, &hooks);
    records.push(gfl_record(stage.pid, &publish.legacy, &hooks));
    let session = drain_records(&mut engine, records);
    let wall = started.elapsed();

    // Exact target set: the published legacy table plus the four
    // sweep-visible templates — 1 legacy + 4x6 closures + 3 shared.
    let mut printed = vec![publish.legacy.clone()];
    printed.extend(visible.iter().map(|table| (*table).clone()));
    assert_eq!(slot_targets(&engine), printed_targets(&maps, &printed));
    assert_eq!(engine.plan().slots.len(), 28);
    assert_eq!(slot_object_keys(&engine).len(), 1, "provider only");
    assert!(
        engine.publish.modules.iter().all(|module| module
            .scanned
            .tables
            .iter()
            .all(|table| table.file_offset.is_some() || table.version != (3, 2))),
        "no heap wrapper tables exist, none admit"
    );

    // Provenance: the legacy instance carries the live return; nothing
    // else does.
    assert_eq!(
        live_instances(&engine),
        vec![(publish.legacy.addr, (2, 40), true, false)]
    );
    assert_instance_entries(&engine, &maps, &publish.legacy, true);
    let linkage: std::collections::BTreeMap<Option<u64>, Vec<&str>> = {
        let mut by_offset: std::collections::BTreeMap<Option<u64>, Vec<&str>> =
            std::collections::BTreeMap::new();
        for module in &engine.plan().modules {
            for table in &module.tables {
                by_offset
                    .entry(table.file_offset)
                    .or_default()
                    .push(table.linkage);
            }
        }
        by_offset
    };
    assert_eq!(linkage.get(&None).map(Vec::len), Some(1));
    assert_eq!(linkage[&None], vec!["live_return"]);
    // The sweep's own triples are pinned, not widened: template[0]'s
    // unreadable-name link is not `exact_standard`, so it carries no
    // standard-layout evidence and reads as plain heuristic, never
    // `interface` (U-15; F-T2-1).
    let template_offsets: Vec<u64> = visible
        .iter()
        .map(|table| MapLite::file_target(&maps, table.addr).1)
        .collect();
    assert_eq!(
        template_linkage(&engine),
        template_offsets
            .iter()
            .zip(["heuristic", "heuristic", "heuristic", "heuristic"])
            .map(|(offset, linkage)| (*offset, linkage))
            .collect::<std::collections::BTreeMap<_, _>>(),
    );

    // Names: the published legacy table authorizes all 68 ordinal
    // labels on its one slot; every heuristic-only closure — including
    // template[0]'s, whose only link is not `exact_standard` (U-15) —
    // stays unknown.
    let template_auth = |_index: i64| false;
    let mut claimants: Vec<(&TablePrint, bool)> = vec![(&publish.legacy, true)];
    claimants.extend(
        visible
            .iter()
            .map(|table| (*table, template_auth(table.index))),
    );
    assert_eq!(
        actual_slot_names(&engine),
        expected_slot_names(&maps, &claimants)
    );
    let unknown: Vec<(String, u64)> = actual_slot_names(&engine)
        .iter()
        .filter(|(_, names)| **names == vec!["unknown".to_string()])
        .map(|(target, _)| target.clone())
        .collect();
    // 4 templates x 6 index-specific closures, plus the 3 targets they
    // share: template[0]'s link no longer authorizes them either, so
    // they lose the "known" reading they only had through it (U-15).
    assert_eq!(
        unknown.len(),
        27,
        "heuristic-only idx0-3 closures plus the 3 shared targets"
    );

    assert_eq!(engine.plan().uncorroborated_candidates, 0);
    assert!(engine.plan().skipped.is_empty());
    assert!(engine.plan().modules_skipped.is_empty());
    assert_eq!(engine.plan().modules.len(), 1);
    let piece: Vec<(String, String, u64)> = printed
        .iter()
        .flat_map(|table| table_piece(table, &maps))
        .collect();
    assert_eq!(engine.plan().entries_seen, occurrence_distinct(&[piece]));
    assert_eq!(engine.plan().entries_seen, 484);

    // Cardinality: 4 scan candidates + 1 published legacy (the gfl and
    // element records deduplicate on one runtime identity).
    assert_eq!(engine.budget.table_candidates_count(), 5);
    assert_eq!(engine.budget.decoded_table_entries_count(), 484);
    // The sweep's template[0] triple plus the live list element.
    assert_eq!(engine.budget.interface_records_count(), 2);
    assert_eq!(
        session.attached_slots.iter().sum::<usize>(),
        engine.plan().slots.len() - 27,
        "publication attaches exactly its new slots"
    );
    assert_count_only(&engine);
    assert_costing(&engine, wall, "t1-none");
}

/// Case 2: index 17 active with 0–3 free. The K=4 heuristic window
/// covers templates 0–3 only; publication must admit index 17's exact
/// closure set — the inversion Task 1.4 proved.
#[test]
fn holes_admit_index_17_despite_free_0_to_3() {
    let build = pub_build();
    let dir = pub_tmp("t2-holes");
    let mut stage = StageChild::spawn(&build.workload, &build.provider);
    for want in 0..18 {
        let (idx, _) = stage.alloc(0, -1);
        assert_eq!(idx, want, "first-free allocation order");
    }
    for idx in 0..17 {
        stage.free(idx);
    }
    let maps = MapLite::snapshot(stage.pid);
    let backends = stage.backend_addrs();
    let templates = stage.templates().expect("normal build shows its pool");
    let publish = stage.publish();
    let heap_indices: Vec<i64> = publish
        .elements
        .iter()
        .filter(|table| table.index >= 0)
        .map(|table| table.index)
        .collect();
    assert_eq!(heap_indices, vec![17], "only index 17 is published");
    assert_eq!(publish.elements.len(), 2, "heap 17 + legacy element");
    assert_contract_syms(&publish, &[]);

    let oracle = run_oracle(&build, &build.provider, "holes", 0, &dir);
    assert_eq!(oracle["total"].as_u64().unwrap(), 26);
    let free: Vec<i64> = oracle["free_at_call"]
        .as_array()
        .unwrap()
        .iter()
        .map(|value| value.as_i64().unwrap())
        .collect();
    for idx in 0..4 {
        assert!(free.contains(&idx), "index {idx} is free at call time");
    }
    assert_eq!(
        oracle["occupied_at_call"]
            .as_array()
            .unwrap()
            .iter()
            .map(|value| value.as_i64().unwrap())
            .collect::<Vec<_>>(),
        vec![17]
    );

    let started = Instant::now();
    let mut engine = engine_over_pids(&[stage.pid]);
    assert_eq!(engine.plan().slots.len(), 27, "scan-only baseline");
    let hooks = HookRegistry::builtin();
    let mut records = publish_records(stage.pid, &publish, &hooks);
    records.push(gfl_record(stage.pid, &publish.legacy, &hooks));
    let session = drain_records(&mut engine, records);
    let wall = started.elapsed();

    // Exact target set: heap 17 + legacy + the four visible templates.
    let visible = file_backed_templates(&maps, &templates);
    assert_eq!(visible.len(), 4);
    let heap17 = publish
        .elements
        .iter()
        .find(|table| table.index == 17)
        .expect("heap 17 published");
    let mut printed = vec![publish.legacy.clone(), heap17.clone()];
    printed.extend(visible.iter().map(|table| (*table).clone()));
    assert_eq!(slot_targets(&engine), printed_targets(&maps, &printed));
    assert_eq!(engine.plan().slots.len(), 34);
    assert_eq!(slot_object_keys(&engine).len(), 1, "provider only");

    // Both tables were published. Only the independent typed legacy return
    // supplies standard layout names; the opaque wrapper keeps unknown names.
    assert_eq!(
        live_instances(&engine),
        sorted_live(vec![
            (publish.legacy.addr, (2, 40), true, false),
            (heap17.addr, (3, 2), true, false),
        ])
    );
    assert_instance_entries(&engine, &maps, heap17, true);
    assert_instance_entries(&engine, &maps, &publish.legacy, true);
    let unlinked_live = engine
        .publish.modules
        .iter()
        .flat_map(|module| &module.scanned.interfaces)
        .filter(|interface| interface.table.is_none())
        .count();
    assert_eq!(
        unlinked_live, 1,
        "the typed legacy proof retains its unlinked opaque metadata"
    );
    let linkage_none: Vec<&str> = engine
        .plan()
        .modules
        .iter()
        .flat_map(|module| &module.tables)
        .filter(|table| table.file_offset.is_none())
        .map(|table| table.linkage)
        .collect();
    assert_eq!(linkage_none, vec!["heuristic", "live_return"]);

    // Opaque wrappers and raw templates carry no independent standard-layout
    // proof. Their targets remain observable with unknown API names.
    let template_auth = |_index: i64| false;
    let mut claimants: Vec<(&TablePrint, bool)> = vec![(&publish.legacy, true), (heap17, false)];
    claimants.extend(
        visible
            .iter()
            .map(|table| (*table, template_auth(table.index))),
    );
    assert_eq!(
        actual_slot_names(&engine),
        expected_slot_names(&maps, &claimants)
    );

    // Workload counts: all 26 oracle calls resolve; the 13 wrapper calls
    // land on admitted slots, the 13 nested backend calls are the
    // explicit out-of-publication gap.
    let coverage = split_coverage(&maps, &publish, &backends, &oracle);
    assert_eq!(coverage.admitted.len(), 6, "six idx17 closures called");
    assert!(
        coverage
            .admitted
            .iter()
            .all(|target| slot_targets(&engine).contains(target)),
        "every wrapper call is admitted"
    );
    assert_eq!(
        coverage.nested_backend.len(),
        6,
        "six nested backend targets"
    );
    assert!(
        coverage
            .nested_backend
            .iter()
            .all(|target| !slot_targets(&engine).contains(target)),
        "nested backend stays unadmitted: no publication names it"
    );

    assert_eq!(engine.plan().uncorroborated_candidates, 0);
    assert!(engine.plan().skipped.is_empty());
    let piece: Vec<(String, String, u64)> = printed
        .iter()
        .flat_map(|table| table_piece(table, &maps))
        .collect();
    assert_eq!(engine.plan().entries_seen, occurrence_distinct(&[piece]));
    assert_eq!(engine.plan().entries_seen, 588);

    assert_eq!(engine.budget.table_candidates_count(), 6);
    assert_eq!(engine.budget.decoded_table_entries_count(), 588);
    // The sweep's triple plus two live list elements.
    assert_eq!(engine.budget.interface_records_count(), 3);
    assert_eq!(
        session.attached_slots.iter().sum::<usize>(),
        engine.plan().slots.len() - 27,
        "publication attaches exactly its new slots"
    );
    assert_count_only(&engine);
    assert_costing(&engine, wall, "t2-holes");
}
