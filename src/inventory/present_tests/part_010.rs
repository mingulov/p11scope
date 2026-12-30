
/// Two modules sharing one path string (one file seen through two
/// mounts) each carry their JSON identity beside the path; unique
/// paths print bare.
#[test]
fn duplicate_provider_paths_carry_device_inode_identity() {
    use crate::discovery::caller_registry::ModuleId;
    let harness = varied_harness();
    let mut presentation = capture_for(&harness, &harness.render());
    let twin = presentation.modules[0].clone();
    let twin_id = ModuleId(9000);
    assert!(
        presentation
            .modules
            .iter()
            .all(|module| module.id != twin_id),
        "fixture must leave the twin id free"
    );
    let mut twin_view = twin.clone();
    twin_view.id = twin_id;
    twin_view.device_major = 7;
    twin_view.device_minor = 6;
    twin_view.inode = 4518;
    presentation.modules.push(twin_view);
    presentation.modules.sort_by_key(|module| module.id);
    let path = twin.paths.first().expect("fixture paths").clone();
    let first = module_display_name(&presentation, twin.id);
    let second = module_display_name(&presentation, twin_id);
    assert_ne!(first, second, "twins must read distinctly");
    for display in [&first, &second] {
        assert!(
            display.starts_with(&format!("{path} [dev ")),
            "identity sits beside the path: {display}"
        );
    }
    assert!(
        first.contains(&format!(
            " [dev {}:{} ino {}]",
            twin.device_major, twin.device_minor, twin.inode
        )),
        "{first}"
    );
    assert!(second.contains(" [dev 7:6 ino 4518]"), "{second}");
    // A module with a unique path prints bare.
    let unique = presentation
        .modules
        .iter()
        .find(|module| module.id != twin.id && module.id != twin_id)
        .expect("fixture has a third module");
    assert_eq!(
        module_display_name(&presentation, unique.id),
        unique.paths.first().expect("fixture paths").clone()
    );
}

/// A provider whose mapping callers agree on one container shows that
/// origin in brackets on its concise line.
#[test]
fn provider_line_carries_container_origin() {
    let harness = varied_harness();
    let mut presentation = capture_for(&harness, &harness.render());
    let module = presentation.modules[0].id;
    let callers: Vec<CallerId> = presentation
        .edges
        .iter()
        .filter(|edge| edge.module == module)
        .map(|edge| edge.caller)
        .collect();
    assert!(!callers.is_empty(), "fixture must map the first module");
    let docker = scope_metadata_for(&format!("system.slice/docker-{SCOPE_DOCKER_ID}.scope"));
    let rows: Vec<(
        CallerId,
        crate::caller_metadata::presentation::CallerMetadata,
    )> = callers.iter().map(|id| (*id, docker)).collect();
    presentation.caller_metadata = crate::caller_metadata::runtime::MetadataFrame::for_test(&rows);
    let concise = render_snapshot_with_verbosity(&presentation, crate::cli::TextVerbosity::Concise);
    let path = presentation.modules[0]
        .paths
        .first()
        .expect("fixture paths")
        .clone();
    let line = concise
        .lines()
        .find(|line| line.starts_with(path.as_str()))
        .unwrap_or_else(|| panic!("missing provider line for {path}:\n{concise}"));
    assert!(
        line.contains("[container 0123456789ab (docker, cgroup hint)]"),
        "{line}"
    );
}

/// Callers in two containers behind one provider read as multiple
/// origins rather than one wrong container.
#[test]
fn provider_line_with_split_callers_reads_multiple_origins() {
    let harness = varied_harness();
    let mut presentation = capture_for(&harness, &harness.render());
    let module = presentation.modules[0].id;
    let mut callers: Vec<CallerId> = presentation
        .edges
        .iter()
        .filter(|edge| edge.module == module)
        .map(|edge| edge.caller)
        .collect();
    callers.sort();
    callers.dedup();
    assert!(
        callers.len() >= 2,
        "fixture must map two callers to one module"
    );
    let docker = scope_metadata_for(&format!("system.slice/docker-{SCOPE_DOCKER_ID}.scope"));
    let pod = scope_metadata_for(&format!(
        "kubepods/burstable/pod{SCOPE_POD_UID}/{SCOPE_DOCKER_ID}"
    ));
    let rows: Vec<(
        CallerId,
        crate::caller_metadata::presentation::CallerMetadata,
    )> = callers
        .iter()
        .enumerate()
        .map(|(index, id)| (*id, if index == 0 { docker } else { pod }))
        .collect();
    presentation.caller_metadata = crate::caller_metadata::runtime::MetadataFrame::for_test(&rows);
    assert_eq!(
        module_display_name(&presentation, module)
            .strip_prefix(
                presentation.modules[0]
                    .paths
                    .first()
                    .expect("fixture paths")
                    .as_str()
            )
            .expect("display starts with the path"),
        " [multiple origins]"
    );
}

/// Same container, mixed freshness: a sampled row and its aged twin
/// are one origin, not multiple. The head shows the agreed container
/// with the freshest (sampled) label; per-caller lines keep each
/// row's own freshness marker.
#[test]
fn provider_line_with_same_container_mixed_freshness_shows_single_origin() {
    let harness = varied_harness();
    let mut presentation = capture_for(&harness, &harness.render());
    let module = presentation.modules[0].id;
    let mut callers: Vec<CallerId> = presentation
        .edges
        .iter()
        .filter(|edge| edge.module == module)
        .map(|edge| edge.caller)
        .collect();
    callers.sort();
    callers.dedup();
    assert!(
        callers.len() >= 2,
        "fixture must map two callers to one module"
    );
    let docker = scope_metadata_for(&format!("system.slice/docker-{SCOPE_DOCKER_ID}.scope"));
    let stale = docker.to_stale();
    let rows: Vec<(
        CallerId,
        crate::caller_metadata::presentation::CallerMetadata,
    )> = callers
        .iter()
        .enumerate()
        .map(|(index, id)| (*id, if index == 0 { docker } else { stale }))
        .collect();
    presentation.caller_metadata = crate::caller_metadata::runtime::MetadataFrame::for_test(&rows);
    assert_eq!(
        module_display_name(&presentation, module)
            .strip_prefix(
                presentation.modules[0]
                    .paths
                    .first()
                    .expect("fixture paths")
                    .as_str()
            )
            .expect("display starts with the path"),
        " [container 0123456789ab (docker, cgroup hint)]"
    );
}

/// Two containers sharing a 12-hex display prefix are two origins:
/// agreement compares full canonical IDs, never truncated prefixes,
/// so the head must not name one container for both.
#[test]
fn provider_line_with_shared_prefix_containers_reads_multiple_origins() {
    let harness = varied_harness();
    let mut presentation = capture_for(&harness, &harness.render());
    let module = presentation.modules[0].id;
    let mut callers: Vec<CallerId> = presentation
        .edges
        .iter()
        .filter(|edge| edge.module == module)
        .map(|edge| edge.caller)
        .collect();
    callers.sort();
    callers.dedup();
    assert!(
        callers.len() >= 2,
        "fixture must map two callers to one module"
    );
    let docker = scope_metadata_for(&format!("system.slice/docker-{SCOPE_DOCKER_ID}.scope"));
    let twin_id = format!("0123456789ab{}", "f".repeat(52));
    let twin = scope_metadata_for(&format!("system.slice/docker-{twin_id}.scope"));
    let rows: Vec<(
        CallerId,
        crate::caller_metadata::presentation::CallerMetadata,
    )> = callers
        .iter()
        .enumerate()
        .map(|(index, id)| (*id, if index == 0 { docker } else { twin }))
        .collect();
    presentation.caller_metadata = crate::caller_metadata::runtime::MetadataFrame::for_test(&rows);
    assert_eq!(
        module_display_name(&presentation, module)
            .strip_prefix(
                presentation.modules[0]
                    .paths
                    .first()
                    .expect("fixture paths")
                    .as_str()
            )
            .expect("display starts with the path"),
        " [multiple origins]"
    );
}

/// One docker-labeled caller plus one host caller: every labeled
/// caller agrees, so the head carries the agreed origin. The host
/// caller stays covered by the provider line above plus its own
/// scopeless per-caller row.
#[test]
fn provider_line_with_mixed_labeled_and_host_callers_shows_agreed_origin() {
    let harness = varied_harness();
    let mut presentation = capture_for(&harness, &harness.render());
    let module = presentation.modules[0].id;
    let mut callers: Vec<CallerId> = presentation
        .edges
        .iter()
        .filter(|edge| edge.module == module)
        .map(|edge| edge.caller)
        .collect();
    callers.sort();
    callers.dedup();
    assert!(
        callers.len() >= 2,
        "fixture must map two callers to one module"
    );
    let docker = scope_metadata_for(&format!("system.slice/docker-{SCOPE_DOCKER_ID}.scope"));
    let host = scope_metadata_for("user.slice/user-1000.slice/session-2.scope");
    let rows: Vec<(
        CallerId,
        crate::caller_metadata::presentation::CallerMetadata,
    )> = callers
        .iter()
        .enumerate()
        .map(|(index, id)| (*id, if index == 0 { docker } else { host }))
        .collect();
    presentation.caller_metadata = crate::caller_metadata::runtime::MetadataFrame::for_test(&rows);
    assert_eq!(
        module_display_name(&presentation, module)
            .strip_prefix(
                presentation.modules[0]
                    .paths
                    .first()
                    .expect("fixture paths")
                    .as_str()
            )
            .expect("display starts with the path"),
        " [container 0123456789ab (docker, cgroup hint)]"
    );
}

/// Two different docker containers behind one provider read as
/// multiple origins rather than one wrong container: same runtime
/// is not agreement.
#[test]
fn provider_line_with_two_docker_containers_reads_multiple_origins() {
    let harness = varied_harness();
    let mut presentation = capture_for(&harness, &harness.render());
    let module = presentation.modules[0].id;
    let mut callers: Vec<CallerId> = presentation
        .edges
        .iter()
        .filter(|edge| edge.module == module)
        .map(|edge| edge.caller)
        .collect();
    callers.sort();
    callers.dedup();
    assert!(
        callers.len() >= 2,
        "fixture must map two callers to one module"
    );
    let docker = scope_metadata_for(&format!("system.slice/docker-{SCOPE_DOCKER_ID}.scope"));
    let other_id = "fedcba9876543210fedcba9876543210fedcba9876543210fedcba9876543210";
    let other = scope_metadata_for(&format!("system.slice/docker-{other_id}.scope"));
    let rows: Vec<(
        CallerId,
        crate::caller_metadata::presentation::CallerMetadata,
    )> = callers
        .iter()
        .enumerate()
        .map(|(index, id)| (*id, if index == 0 { docker } else { other }))
        .collect();
    presentation.caller_metadata = crate::caller_metadata::runtime::MetadataFrame::for_test(&rows);
    assert_eq!(
        module_display_name(&presentation, module)
            .strip_prefix(
                presentation.modules[0]
                    .paths
                    .first()
                    .expect("fixture paths")
                    .as_str()
            )
            .expect("display starts with the path"),
        " [multiple origins]"
    );
}

/// Repeated scan-ceiling stops fold into one named counted row in
/// text (exact total, nothing hidden) while JSON keeps every
/// record: thirty per-pid ceiling trips — bare and wrapped wordings,
/// which the registry cannot merge — render as a single
/// `scan budget exhausted` line with the summed count, and an
/// unrelated row still renders on its own line. A no-table
/// diagnosis whose module path contains the ceiling sentence keeps
/// its diagnosed reason and discovery command on every surface:
/// producer-unrelated text never joins the fold. Driven through the
/// real registry-to-presentation path, like the slow-host shape.
#[test]
fn snapshot_folds_repeated_ceiling_stops_into_one_counted_row() {
    // The level is shared by all tests: another one may have set it.
    let _level =
        crate::cli::VerbosityTestGuard::set(crate::cli::TextVerbosity::Concise);
    use crate::discovery::scan::WORK_CEILING_REASON;
    let (mut harness, _caller) = single_caller_harness("present-ceiling-fold", 1);
    let wordings = [
        WORK_CEILING_REASON.to_string(),
        format!("memory scan refused: final mapping validation unavailable: {WORK_CEILING_REASON}"),
        format!(
            "memory scan refused: process generation changed during acquisition: {WORK_CEILING_REASON}"
        ),
    ];
    for index in 0u32..30 {
        harness
            .coordinator_mut()
            .registry_mut()
            .record_gap(RegistryGap {
                caller: None,
                module: None,
                pid: Some(1000 + index),
                subject: "capture discovery".into(),
                reason: wordings[index as usize % wordings.len()].clone(),
                budget: None,
                units: None,
            });
    }
    harness
        .coordinator_mut()
        .registry_mut()
        .record_gap(RegistryGap {
            caller: None,
            module: None,
            pid: None,
            subject: "exact image authority unavailable".into(),
            reason: "no BPF image identity".into(),
            budget: None,
            units: None,
        });
    let tricky_path = format!("/tmp/evil/{WORK_CEILING_REASON}/libprovider.so");
    let tricky_reason = crate::discovery::scan::no_table_found_reason(&tricky_path, false);
    harness
        .coordinator_mut()
        .registry_mut()
        .record_gap(RegistryGap {
            caller: None,
            module: None,
            pid: Some(2000),
            subject: tricky_path.clone(),
            reason: tricky_reason.clone(),
            budget: None,
            units: None,
        });
    harness.commit();
    let document = harness.render();
    let presentation = capture_for(&harness, &document);
    assert_eq!(
        presentation.gaps.len(),
        32,
        "every trip projects its own row: {:?}",
        presentation.gaps.len()
    );
    let snapshot = render_snapshot(&presentation);
    let folded: Vec<&str> = snapshot
        .lines()
        .filter(|line| line.contains(SCAN_BUDGET_REASON))
        .collect();
    assert_eq!(
        folded,
        [format!("  30 x capture discovery - {SCAN_BUDGET_REASON}").as_str()],
        "thirty ceiling trips fold into one exact counted row: {snapshot}"
    );
    let verbose = render_snapshot_with_verbosity(&presentation, crate::cli::TextVerbosity::Verbose);
    let folded_verbose: Vec<&str> = verbose
        .lines()
        .filter(|line| line.contains(SCAN_BUDGET_REASON))
        .collect();
    assert_eq!(
        folded_verbose,
        [format!("gap [capture discovery] {SCAN_BUDGET_REASON} (30 times)").as_str()],
        "verbose folds the same family the same way: {verbose}"
    );
    assert!(
        verbose.contains("gap [process identity checked from /proc (PID and start time), not by the kernel (exact image authority unavailable)] no BPF image identity"),
        "unrelated rows still render on their own line: {verbose}"
    );
    assert!(
        verbose.contains(&tricky_reason),
        "the no-table diagnosis keeps its reason and discovery command in text: {verbose}"
    );
    let out = crate::inventory::render_json_from_presentation(&presentation);
    let kept = out["gaps"].as_array().unwrap();
    assert_eq!(kept.len(), 32, "JSON keeps every record: {kept:?}");
    assert_eq!(
        kept.iter()
            .filter(|gap| gap["reason"] == SCAN_BUDGET_REASON)
            .count(),
        30,
        "every ceiling trip keeps its renamed record: {kept:?}"
    );
    let tricky_json = kept
        .iter()
        .find(|gap| gap["subject"] == tricky_path.as_str())
        .expect("the no-table record keeps its row");
    assert_eq!(
        tricky_json["reason"],
        tricky_reason.as_str(),
        "JSON keeps the diagnosed reason, never the folded one: {kept:?}"
    );
}

/// The ceiling fold sums repeats per subject at the first row's
/// position on both snapshot text renderers, and a lone trip
/// renders bare: two rows carrying repeats 3 and 2 fold into one
/// counted line with the exact total 5 (never the row count 2), a
/// singleton renders without any count marker, and interleaved
/// unrelated rows keep their own lines without reordering the
/// fold. JSON and the unfolded presentation list keep every
/// record with its identity and repeats.
#[test]
fn snapshot_ceiling_fold_sums_repeats_at_first_position_with_bare_singleton() {
    // The level is shared by all tests: another one may have set it.
    let _level =
        crate::cli::VerbosityTestGuard::set(crate::cli::TextVerbosity::Concise);
    use crate::discovery::scan::WORK_CEILING_REASON;
    let (mut harness, _caller) = single_caller_harness("present-ceiling-fold-repeats", 1);
    let record =
        |harness: &mut Harness, pid: Option<u32>, subject: &str, reason: &str, times: usize| {
            for _ in 0..times {
                harness
                    .coordinator_mut()
                    .registry_mut()
                    .record_gap(RegistryGap {
                        caller: None,
                        module: None,
                        pid,
                        subject: subject.into(),
                        reason: reason.into(),
                        budget: None,
                        units: None,
                    });
            }
        };
    record(&mut harness, None, "unrelated-a", "unrelated reason a", 1);
    record(
        &mut harness,
        Some(2000),
        "libother.so",
        WORK_CEILING_REASON,
        1,
    );
    record(&mut harness, None, "unrelated-b", "unrelated reason b", 1);
    record(
        &mut harness,
        Some(1000),
        "capture discovery",
        WORK_CEILING_REASON,
        3,
    );
    let wrapped =
        format!("memory scan refused: final mapping validation unavailable: {WORK_CEILING_REASON}");
    record(&mut harness, Some(1001), "capture discovery", &wrapped, 2);
    harness.commit();
    let document = harness.render();
    let presentation = capture_for(&harness, &document);
    assert_eq!(
        presentation.gaps.len(),
        5,
        "every distinct row projects: {:?}",
        presentation.gaps.len()
    );
    assert_eq!(
        presentation
            .gaps
            .iter()
            .map(|gap| gap.repeats)
            .collect::<Vec<_>>(),
        vec![1, 1, 1, 3, 2],
        "the unfolded list keeps every record with its repeats"
    );
    let snapshot = render_snapshot(&presentation);
    let lines: Vec<&str> = snapshot.lines().collect();
    let at = lines
        .iter()
        .position(|line| *line == "gaps: 5")
        .expect("the concise block headers the exact row count");
    assert_eq!(
        &lines[at..at + 5],
        &[
            "gaps: 5",
            "  1 x unrelated-a - unrelated reason a",
            format!("  libother.so - {SCAN_BUDGET_REASON}").as_str(),
            "  1 x unrelated-b - unrelated reason b",
            format!("  5 x capture discovery - {SCAN_BUDGET_REASON}").as_str(),
        ],
        "concise anchors each folded ceiling row to its first encounter: {snapshot}"
    );
    let verbose = render_snapshot_with_verbosity(&presentation, crate::cli::TextVerbosity::Verbose);
    let gap_lines: Vec<&str> = verbose
        .lines()
        .filter(|line| line.starts_with("gap ["))
        .collect();
    assert_eq!(
        gap_lines,
        [
            "gap [unrelated-a] unrelated reason a",
            "gap [libother.so] scan budget exhausted",
            "gap [unrelated-b] unrelated reason b",
            "gap [capture discovery] scan budget exhausted (5 times)",
        ],
        "verbose folds the same family at its first row: {verbose}"
    );
    let out = crate::inventory::render_json_from_presentation(&presentation);
    let kept = out["gaps"].as_array().unwrap();
    assert_eq!(kept.len(), 5, "JSON keeps every record: {kept:?}");
    assert_eq!(
        kept.iter()
            .map(|gap| gap["repeats"].as_u64().unwrap())
            .collect::<Vec<_>>(),
        vec![1, 1, 1, 3, 2],
        "JSON keeps every record's repeats: {kept:?}"
    );
    assert_eq!(
        kept.iter()
            .filter(|gap| gap["reason"] == SCAN_BUDGET_REASON)
            .count(),
        3,
        "every ceiling trip keeps its renamed record: {kept:?}"
    );
    // The shared cap covers the merged order: nineteen ordinary groups
    // plus two interleaved ceiling rows show twenty lines, then the
    // one-line remainder. The ceiling rows stay anchored instead of
    // jumping ahead and crowding ordinary groups out.
    let (mut capped, _caller) = single_caller_harness("present-ceiling-fold-cap", 1);
    let ordinary = |harness: &mut Harness, index: usize| {
        harness
            .coordinator_mut()
            .registry_mut()
            .record_gap(RegistryGap {
                caller: None,
                module: None,
                pid: None,
                subject: format!("ord-{index:02}"),
                reason: format!("reason {index:02}"),
                budget: None,
                units: None,
            });
    };
    let ceiling = |harness: &mut Harness, subject: &str, times: usize| {
        for _ in 0..times {
            harness
                .coordinator_mut()
                .registry_mut()
                .record_gap(RegistryGap {
                    caller: None,
                    module: None,
                    pid: Some(1000),
                    subject: subject.into(),
                    reason: WORK_CEILING_REASON.into(),
                    budget: None,
                    units: None,
                });
        }
    };
    ceiling(&mut capped, "ceil-first.so", 1);
    for index in 0..10 {
        ordinary(&mut capped, index);
    }
    ceiling(&mut capped, "ceil-mid.so", 2);
    for index in 10..19 {
        ordinary(&mut capped, index);
    }
    capped.commit();
    let capped_document = capped.render();
    let capped_presentation = capture_for(&capped, &capped_document);
    let capped_snapshot = render_snapshot(&capped_presentation);
    let capped_lines: Vec<&str> = capped_snapshot.lines().collect();
    let capped_at = capped_lines
        .iter()
        .position(|line| *line == "gaps: 21")
        .expect("the capped block headers the exact row count");
    let mut expected = vec![
        "gaps: 21".to_string(),
        "  ceil-first.so - scan budget exhausted".to_string(),
    ];
    for index in 0..10 {
        expected.push(format!("  1 x ord-{index:02} - reason {index:02}"));
    }
    expected.push("  2 x ceil-mid.so - scan budget exhausted".to_string());
    for index in 10..18 {
        expected.push(format!("  1 x ord-{index:02} - reason {index:02}"));
    }
    expected.push("  and 1 more group (--json has every item)".to_string());
    assert_eq!(
        &capped_lines[capped_at..capped_at + expected.len()],
        expected
            .iter()
            .map(String::as_str)
            .collect::<Vec<_>>()
            .as_slice(),
        "the merged order shares the cap with anchored ceiling rows: {capped_snapshot}"
    );
}

/// Concise ceiling anchors bound ranked intervals: each ordinary group
/// belongs to the interval its first row falls in (the folded ceiling
/// rows are the boundaries), ranks only within that interval, and the
/// merged sequence shares one cap. An earlier-source group whose rank
/// sorts later (`z-early` after `a-late` by subject) still reads ahead
/// of the ceiling it preceded, and a run of ceilings between two
/// ordinary groups never takes the earlier group's slot.
#[test]
fn concise_ceiling_anchors_rank_ordinary_groups_within_their_interval() {
    // The level is shared by all tests: another one may have set it.
    let _level =
        crate::cli::VerbosityTestGuard::set(crate::cli::TextVerbosity::Concise);
    use crate::discovery::scan::WORK_CEILING_REASON;
    let ordinary = |harness: &mut Harness, subject: &str| {
        harness
            .coordinator_mut()
            .registry_mut()
            .record_gap(RegistryGap {
                caller: None,
                module: None,
                pid: None,
                subject: subject.into(),
                reason: format!("{subject} reason"),
                budget: None,
                units: None,
            });
    };
    let ceiling = |harness: &mut Harness, subject: &str| {
        harness
            .coordinator_mut()
            .registry_mut()
            .record_gap(RegistryGap {
                caller: None,
                module: None,
                pid: Some(1000),
                subject: subject.into(),
                reason: WORK_CEILING_REASON.into(),
                budget: None,
                units: None,
            });
    };
    let concise = |harness: &Harness| {
        let document = harness.render();
        let presentation = capture_for(harness, &document);
        render_snapshot(&presentation)
    };
    let block = |snapshot: &str, header: &str, len: usize| -> Vec<String> {
        let lines: Vec<&str> = snapshot.lines().collect();
        let at = lines
            .iter()
            .position(|line| *line == header)
            .unwrap_or_else(|| panic!("missing {header}: {snapshot}"));
        lines[at..(at + len).min(lines.len())]
            .iter()
            .map(|line| line.to_string())
            .collect()
    };
    // Rank inversion: source order z-early, ceiling, a-late.
    let (mut inverted, _caller) = single_caller_harness("present-ceiling-interval", 1);
    ordinary(&mut inverted, "z-early");
    ceiling(&mut inverted, "libprovider.so");
    ordinary(&mut inverted, "a-late");
    inverted.commit();
    let snapshot = concise(&inverted);
    assert_eq!(
        block(&snapshot, "gaps: 3", 4),
        [
            "gaps: 3",
            "  1 x z-early - z-early reason",
            "  libprovider.so - scan budget exhausted",
            "  1 x a-late - a-late reason",
        ],
        "an earlier-source group keeps its place ahead of the ceiling: {snapshot}"
    );
    // Within one interval the existing rank still applies.
    let (mut ranked, _caller) = single_caller_harness("present-ceiling-interval-rank", 1);
    ordinary(&mut ranked, "z-early");
    ordinary(&mut ranked, "m-early");
    ceiling(&mut ranked, "libprovider.so");
    ordinary(&mut ranked, "y-late");
    ordinary(&mut ranked, "b-late");
    ranked.commit();
    let snapshot = concise(&ranked);
    assert_eq!(
        block(&snapshot, "gaps: 5", 6),
        [
            "gaps: 5",
            "  1 x m-early - m-early reason",
            "  1 x z-early - z-early reason",
            "  libprovider.so - scan budget exhausted",
            "  1 x b-late - b-late reason",
            "  1 x y-late - y-late reason",
        ],
        "each interval ranks its own groups: {snapshot}"
    );
    // A group with rows on both sides of a ceiling aggregates once, in
    // the interval of its first row.
    let (mut straddle, _caller) = single_caller_harness("present-ceiling-interval-straddle", 1);
    ordinary(&mut straddle, "z-early");
    ceiling(&mut straddle, "libprovider.so");
    straddle
        .coordinator_mut()
        .registry_mut()
        .record_gap(RegistryGap {
            caller: None,
            module: None,
            pid: Some(42),
            subject: "z-early".into(),
            reason: "z-early reason".into(),
            budget: None,
            units: None,
        });
    ordinary(&mut straddle, "a-late");
    straddle.commit();
    let snapshot = concise(&straddle);
    assert_eq!(
        block(&snapshot, "gaps: 4", 4),
        [
            "gaps: 4",
            "  2 x z-early - z-early reason",
            "  libprovider.so - scan budget exhausted",
            "  1 x a-late - a-late reason",
        ],
        "a straddling group reads once at its first interval: {snapshot}"
    );
    // Twenty ceilings between the two groups: the earlier group keeps
    // its slot, the cap cuts the ceiling run, and the remainder names
    // the rest.
    let (mut capped, _caller) = single_caller_harness("present-ceiling-interval-cap", 1);
    ordinary(&mut capped, "z-early");
    for index in 0..20 {
        ceiling(&mut capped, &format!("ceil-{index:02}.so"));
    }
    ordinary(&mut capped, "a-late");
    capped.commit();
    let snapshot = concise(&capped);
    let mut expected = vec![
        "gaps: 22".to_string(),
        "  1 x z-early - z-early reason".to_string(),
    ];
    for index in 0..19 {
        expected.push(format!("  ceil-{index:02}.so - scan budget exhausted"));
    }
    expected.push("  and 2 more groups (--json has every item)".to_string());
    assert_eq!(
        block(&snapshot, "gaps: 22", expected.len()),
        expected,
        "the earlier group keeps its slot under the shared cap: {snapshot}"
    );
}
