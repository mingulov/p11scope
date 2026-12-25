
#[test]
fn folded_deferral_gap_renders_a_single_concise_line() {
    // Deferred-gap fold, render twin: the per-receipt rows stay in
    // gaps[] but render as one concise line under the summary,
    // carrying the counts; the report stays PARTIAL, and no
    // "failed" line names a deferral.
    use crate::attach::capture::{AttachedEndpoint, ExtendReceipt};
    use crate::discovery::inventory_attach_set::tests as fx;
    use crate::inventory_present::{Presentation, render_snapshot_with_verbosity};
    let dir = tempfile::tempdir().unwrap();
    let a = fx::provider(&dir, "a.so", "provider-a");
    let pins = fx::pass_pins(&[(&a, "sha-a")]);
    let mut coordinator = coordinator();
    let policy = crate::plan::AdmissionPolicy::Inventory(coordinator.attach_set.budget());
    let absorbed = coordinator.attach_set.absorb(
        &fx::lower_named(
            std::slice::from_ref(&fx::module(&pins, &a, &fx::offsets(6))),
            &pins,
            policy,
        ),
        &pins,
    );
    let verdicts = absorbed.verdicts;
    let pid = std::process::id();
    let _caller = coordinator
        .adapter
        .admit(pid, ImageAuthority::ScanPinned, 50)
        .unwrap();
    let generation = Some(crate::inspect_system::MemberGeneration {
        start_time: crate::process::process_start_time(pid).ok(),
        exe: crate::discovery::caller_registry::read_exe_identity(pid),
    });
    let catalog = capture_catalog(&pins, &[&a], pid, generation);
    coordinator.begin_capture_coverage(CaptureScopeCoverage::System);
    coordinator.project_catalog(&catalog, &verdicts, 60);
    coordinator.registry.publish();
    let endpoint = |id: u32| absorbed.delta.endpoints[id as usize];
    let attach = |id: u32, at_ns: u64| {
        let target = endpoint(id);
        AttachedEndpoint {
            id: target.id,
            object: target.object,
            at_ns,
        }
    };
    for pass in 0..2u32 {
        let rest: Vec<_> = (2 * pass + 2..6).map(endpoint).collect();
        let objects: Vec<_> = rest.iter().map(|target| target.object).collect();
        coordinator.note_extend_receipt(
            &ExtendReceipt {
                attached: vec![
                    attach(2 * pass, 100 + u64::from(pass)),
                    attach(2 * pass + 1, 100 + u64::from(pass)),
                ],
                deferred: crate::discovery::inventory_attach_set::TargetDelta {
                    endpoints: rest,
                    objects,
                    info_revoked: vec![],
                },
                ..ExtendReceipt::default()
            },
            ReceiptKind::Pass,
        );
    }
    coordinator.note_extend_receipt(
        &ExtendReceipt {
            attached: vec![attach(4, 200), attach(5, 200)],
            ..ExtendReceipt::default()
        },
        ReceiptKind::Pass,
    );
    coordinator.commit_batch(false).unwrap();
    coordinator.end_capture_coverage(1000);
    coordinator.commit_batch(false).unwrap();
    let presentation = Presentation::capture(&coordinator, "workload", 50, 100, 1);
    let out = render_snapshot_with_verbosity(&presentation, crate::cli::TextVerbosity::Concise);
    assert!(
        out.contains("coverage: partial"),
        "the folded deferral keeps the report PARTIAL: {out}"
    );
    let deferred_lines: Vec<_> = out
        .lines()
        .filter(|line| line.contains("native endpoint attach deferred"))
        .collect();
    assert_eq!(
        deferred_lines.len(),
        1,
        "one concise line for the folded deferral: {out}"
    );
    assert!(
        deferred_lines[0].contains("4 endpoint(s)"),
        "the line carries the folded total (the tail truncates by design): {out}"
    );
    assert!(
        !out.contains("native endpoint attach failed"),
        "no failed line names a deferral: {out}"
    );
    let verbose = render_snapshot_with_verbosity(&presentation, crate::cli::TextVerbosity::Verbose);
    assert!(
        verbose.contains(
            "attach finished late: 4 endpoint(s) deferred over 2 passes \
                 (all attached by stop); counted uses are lower bounds"
        ),
        "verbose carries the full folded reason: {verbose}"
    );
    assert!(
        verbose.contains("still deferred when the receipt closed"),
        "verbose keeps the per-receipt rows: {verbose}"
    );
}

#[test]
fn a_deferral_revised_out_of_membership_still_counts_under_its_module() {
    // Deferred-gap fold, eviction twin: an endpoint deferred under A
    // whose membership is revised before stop (A re-lowers without
    // it) and never attaches still counts under A — never lost to
    // an unclaimed bucket no receipt ever staged, never "all
    // attached by stop" for an endpoint that never attached.
    use crate::attach::capture::{AttachedEndpoint, ExtendReceipt};
    use crate::discovery::inventory_attach_set::tests as fx;
    let dir = tempfile::tempdir().unwrap();
    let a = fx::provider(&dir, "a.so", "provider-a");
    let pins = fx::pass_pins(&[(&a, "sha-a")]);
    let mut coordinator = coordinator();
    let policy = crate::plan::AdmissionPolicy::Inventory(coordinator.attach_set.budget());
    let absorbed = coordinator.attach_set.absorb(
        &fx::lower_named(
            std::slice::from_ref(&fx::module(&pins, &a, &fx::offsets(2))),
            &pins,
            policy,
        ),
        &pins,
    );
    let verdicts = absorbed.verdicts;
    let pid = std::process::id();
    let _caller = coordinator
        .adapter
        .admit(pid, ImageAuthority::ScanPinned, 50)
        .unwrap();
    let generation = Some(crate::inspect_system::MemberGeneration {
        start_time: crate::process::process_start_time(pid).ok(),
        exe: crate::discovery::caller_registry::read_exe_identity(pid),
    });
    let catalog = capture_catalog(&pins, &[&a], pid, generation);
    coordinator.begin_capture_coverage(CaptureScopeCoverage::System);
    coordinator.project_catalog(&catalog, &verdicts, 60);
    coordinator.registry.publish();
    let endpoint = |id: u32| absorbed.delta.endpoints[id as usize];
    let kept = endpoint(0);
    let evicted = endpoint(1);
    coordinator.note_extend_receipt(
        &ExtendReceipt {
            attached: vec![AttachedEndpoint {
                id: kept.id,
                object: kept.object,
                at_ns: 100,
            }],
            deferred: crate::discovery::inventory_attach_set::TargetDelta {
                endpoints: vec![evicted],
                objects: vec![evicted.object],
                info_revoked: vec![],
            },
            ..ExtendReceipt::default()
        },
        ReceiptKind::Pass,
    );
    // Membership revised before stop: A re-lowers with only the
    // kept endpoint, so the deferred one is unindexed at fold time.
    let repolicy = crate::plan::AdmissionPolicy::Inventory(coordinator.attach_set.budget());
    coordinator.attach_set.absorb(
        &fx::lower_named(
            std::slice::from_ref(&fx::module(&pins, &a, &fx::offsets(1))),
            &pins,
            repolicy,
        ),
        &pins,
    );
    assert_eq!(
        coordinator
            .attach_set
            .modules_with_member(evicted.id)
            .count(),
        0,
        "the trigger is armed: the deferred endpoint is unindexed at fold time"
    );
    coordinator.commit_batch(false).unwrap();
    coordinator.end_capture_coverage(1000);
    coordinator.commit_batch(false).unwrap();
    let unfinished: Vec<_> = coordinator
        .registry
        .gaps()
        .iter()
        .filter(|gap| {
            gap.subject == "native endpoint attach deferred"
                && gap.reason.starts_with("attach unfinished at stop:")
        })
        .collect();
    assert_eq!(
        unfinished.len(),
        1,
        "the evicted deferral folds under its module, never lost: {:?}",
        coordinator.registry.gaps()
    );
    assert_eq!(
        unfinished[0].reason,
        "attach unfinished at stop: 1 endpoint(s) deferred over 1 pass \
             (1 still deferred at stop); counted uses are lower bounds"
    );
    assert!(
        unfinished[0].module.is_some(),
        "the folded gap attributes to the deferred module: {:?}",
        unfinished[0]
    );
    assert!(
        coordinator
            .registry
            .gaps()
            .iter()
            .all(|gap| !gap.reason.contains("all attached by stop")),
        "never 'all attached by stop' while a deferred endpoint never attached: {:?}",
        coordinator.registry.gaps()
    );
}

#[test]
fn a_shared_deferred_endpoint_counts_once_per_claiming_module() {
    // Deferred-gap fold, shared-target twin: one endpoint two
    // modules claim, deferred once and never attached, counts once
    // per claiming module — matching the per-receipt "1
    // endpoint(s)" each module staged — never twice per module.
    use crate::attach::capture::{AttachedEndpoint, ExtendReceipt};
    use crate::discovery::inventory_attach_set::tests as fx;
    let dir = tempfile::tempdir().unwrap();
    let a = fx::provider(&dir, "a.so", "provider-a");
    let b = fx::provider(&dir, "b.so", "provider-b");
    let pins = fx::pass_pins(&[(&a, "sha-a"), (&b, "sha-b")]);
    let mut coordinator = coordinator();
    let policy = crate::plan::AdmissionPolicy::Inventory(coordinator.attach_set.budget());
    let shared_offset = fx::offsets(2)[0];
    let absorbed = coordinator.attach_set.absorb(
        &fx::lower_named(
            &[
                fx::module(&pins, &a, &fx::offsets(2)),
                fx::module_with_targets(&pins, &b, &[(&a, shared_offset), (&b, 0x4000)]),
            ],
            &pins,
            policy,
        ),
        &pins,
    );
    let verdicts = absorbed.verdicts;
    let shared = absorbed
        .delta
        .endpoints
        .iter()
        .find(|target| {
            coordinator
                .attach_set
                .modules_with_member(target.id)
                .count()
                == 2
        })
        .copied()
        .expect("one endpoint both modules claim");
    let pid = std::process::id();
    let _caller = coordinator
        .adapter
        .admit(pid, ImageAuthority::ScanPinned, 50)
        .unwrap();
    let generation = Some(crate::inspect_system::MemberGeneration {
        start_time: crate::process::process_start_time(pid).ok(),
        exe: crate::discovery::caller_registry::read_exe_identity(pid),
    });
    let catalog = capture_catalog(&pins, &[&a, &b], pid, generation);
    coordinator.begin_capture_coverage(CaptureScopeCoverage::System);
    coordinator.project_catalog(&catalog, &verdicts, 60);
    coordinator.registry.publish();
    let others: Vec<AttachedEndpoint> = absorbed
        .delta
        .endpoints
        .iter()
        .filter(|target| target.id != shared.id)
        .map(|target| AttachedEndpoint {
            id: target.id,
            object: target.object,
            at_ns: 100,
        })
        .collect();
    assert_eq!(others.len(), 2, "two unshared endpoints attach: {others:?}");
    coordinator.note_extend_receipt(
        &ExtendReceipt {
            attached: others,
            deferred: crate::discovery::inventory_attach_set::TargetDelta {
                endpoints: vec![shared],
                objects: vec![shared.object],
                info_revoked: vec![],
            },
            ..ExtendReceipt::default()
        },
        ReceiptKind::Pass,
    );
    coordinator.commit_batch(false).unwrap();
    coordinator.end_capture_coverage(1000);
    coordinator.commit_batch(false).unwrap();
    let unfinished: Vec<_> = coordinator
        .registry
        .gaps()
        .iter()
        .filter(|gap| {
            gap.subject == "native endpoint attach deferred"
                && gap.reason.starts_with("attach unfinished at stop:")
        })
        .collect();
    assert_eq!(
        unfinished.len(),
        2,
        "each claiming module folds its own gap: {:?}",
        coordinator.registry.gaps()
    );
    for gap in &unfinished {
        assert_eq!(
            gap.reason,
            "attach unfinished at stop: 1 endpoint(s) deferred over 1 pass \
                 (1 still deferred at stop); counted uses are lower bounds",
            "one shared endpoint counts once per module: {gap:?}"
        );
    }
    let modules: std::collections::BTreeSet<_> = unfinished.iter().map(|gap| gap.module).collect();
    assert_eq!(
        modules.len(),
        2,
        "the two folded gaps attribute to distinct modules: {:?}",
        unfinished
    );
    assert!(
        modules.iter().all(|module| module.is_some()),
        "neither folded gap reports run-wide: {:?}",
        unfinished
    );
}

#[test]
fn deferral_summary_keeps_the_live_stream_index_equal_to_the_snapshot() {
    // Deferred-gap fold, wire twin: the fold appends its summaries
    // and never removes or reorders rows, so every live
    // `gap_recorded` index equals its final snapshot `gaps[]`
    // index, and the folded summary itself streams.
    use crate::attach::capture::{AttachedEndpoint, ExtendReceipt};
    use crate::discovery::inventory_attach_set::tests as fx;
    use crate::inventory_events::{EventWriter, GapEmitter};
    use crate::inventory_present::Presentation;
    let dir = tempfile::tempdir().unwrap();
    let a = fx::provider(&dir, "a.so", "provider-a");
    let pins = fx::pass_pins(&[(&a, "sha-a")]);
    let mut coordinator = coordinator();
    let policy = crate::plan::AdmissionPolicy::Inventory(coordinator.attach_set.budget());
    let absorbed = coordinator.attach_set.absorb(
        &fx::lower_named(
            std::slice::from_ref(&fx::module(&pins, &a, &fx::offsets(4))),
            &pins,
            policy,
        ),
        &pins,
    );
    let verdicts = absorbed.verdicts;
    let pid = std::process::id();
    let _caller = coordinator
        .adapter
        .admit(pid, ImageAuthority::ScanPinned, 50)
        .unwrap();
    let generation = Some(crate::inspect_system::MemberGeneration {
        start_time: crate::process::process_start_time(pid).ok(),
        exe: crate::discovery::caller_registry::read_exe_identity(pid),
    });
    let catalog = capture_catalog(&pins, &[&a], pid, generation);
    coordinator.begin_capture_coverage(CaptureScopeCoverage::System);
    coordinator.project_catalog(&catalog, &verdicts, 60);
    coordinator.registry.publish();
    let stream_dir = tempfile::tempdir().unwrap();
    let stream_path = stream_dir.path().join("events.jsonl");
    let mut writer = EventWriter::create(&stream_path, 1 << 20, 5).unwrap();
    let mut emitter = GapEmitter::new();
    let endpoint = |id: u32| absorbed.delta.endpoints[id as usize];
    let attach = |id: u32, at_ns: u64| {
        let target = endpoint(id);
        AttachedEndpoint {
            id: target.id,
            object: target.object,
            at_ns,
        }
    };
    let defer = |ids: &[u32]| -> crate::discovery::inventory_attach_set::TargetDelta {
        let endpoints: Vec<_> = ids.iter().map(|id| endpoint(*id)).collect();
        let objects: Vec<_> = endpoints.iter().map(|target| target.object).collect();
        crate::discovery::inventory_attach_set::TargetDelta {
            endpoints,
            objects,
            info_revoked: vec![],
        }
    };
    // Pass one defers two, pass two defers one; both stream
    // mid-run exactly as the pass loop emits them.
    coordinator.note_extend_receipt(
        &ExtendReceipt {
            attached: vec![attach(0, 100), attach(1, 100)],
            deferred: defer(&[2, 3]),
            ..ExtendReceipt::default()
        },
        ReceiptKind::Pass,
    );
    coordinator.commit_batch(false).unwrap();
    let first = Presentation::capture(&coordinator, "workload", 50, 100, 1);
    emitter.emit(&mut writer, &first.gaps, false, 100).unwrap();
    coordinator.note_extend_receipt(
        &ExtendReceipt {
            attached: vec![attach(2, 200)],
            deferred: defer(&[3]),
            ..ExtendReceipt::default()
        },
        ReceiptKind::Pass,
    );
    coordinator.commit_batch(false).unwrap();
    let second = Presentation::capture(&coordinator, "workload", 50, 200, 2);
    emitter.emit(&mut writer, &second.gaps, false, 200).unwrap();
    coordinator.note_extend_receipt(
        &ExtendReceipt {
            attached: vec![attach(3, 300)],
            ..ExtendReceipt::default()
        },
        ReceiptKind::Pass,
    );
    coordinator.end_capture_coverage(1000);
    coordinator.commit_batch(false).unwrap();
    let final_presentation = Presentation::capture(&coordinator, "workload", 50, 1000, 2);
    emitter
        .emit(&mut writer, &final_presentation.gaps, true, 1000)
        .unwrap();
    drop(writer);
    let body = std::fs::read_to_string(&stream_path).unwrap();
    let recorded: Vec<serde_json::Value> = body
        .lines()
        .filter_map(|line| serde_json::from_str(line).ok())
        .filter(|line: &serde_json::Value| line["kind"] == "gap_recorded")
        .map(|line| line["event"].clone())
        .collect();
    assert_eq!(
        recorded.len(),
        final_presentation.gaps.len(),
        "every snapshot gap streams exactly once across the fold: {recorded:?} vs {:?}",
        final_presentation.gaps
    );
    for (index, (event, gap)) in recorded
        .iter()
        .zip(final_presentation.gaps.iter())
        .enumerate()
    {
        assert_eq!(
            *event,
            crate::inventory_events::gap_payload(index, gap),
            "live index {index} equals its snapshot gaps[] row"
        );
    }
    assert!(
        final_presentation
            .gaps
            .iter()
            .any(|gap| gap.reason.starts_with("attach finished late:")),
        "the folded summary is itself a snapshot row: {:?}",
        final_presentation.gaps
    );
}

#[test]
fn non_nested_deferrals_summarize_to_the_distinct_total_with_its_peak() {
    // Deferred-gap fold, scenario D: passes deferring {0, 1} then
    // {2, 3} fold to the 4 distinct endpoints — the union — with
    // the per-pass peak beside it, never "up to 2" as if the peak
    // were the total.
    use crate::attach::capture::{AttachedEndpoint, ExtendReceipt};
    use crate::discovery::inventory_attach_set::tests as fx;
    let dir = tempfile::tempdir().unwrap();
    let a = fx::provider(&dir, "a.so", "provider-a");
    let pins = fx::pass_pins(&[(&a, "sha-a")]);
    let mut coordinator = coordinator();
    let policy = crate::plan::AdmissionPolicy::Inventory(coordinator.attach_set.budget());
    let absorbed = coordinator.attach_set.absorb(
        &fx::lower_named(
            std::slice::from_ref(&fx::module(&pins, &a, &fx::offsets(4))),
            &pins,
            policy,
        ),
        &pins,
    );
    let verdicts = absorbed.verdicts;
    let pid = std::process::id();
    let _caller = coordinator
        .adapter
        .admit(pid, ImageAuthority::ScanPinned, 50)
        .unwrap();
    let generation = Some(crate::inspect_system::MemberGeneration {
        start_time: crate::process::process_start_time(pid).ok(),
        exe: crate::discovery::caller_registry::read_exe_identity(pid),
    });
    let catalog = capture_catalog(&pins, &[&a], pid, generation);
    coordinator.begin_capture_coverage(CaptureScopeCoverage::System);
    coordinator.project_catalog(&catalog, &verdicts, 60);
    coordinator.registry.publish();
    let endpoint = |id: u32| absorbed.delta.endpoints[id as usize];
    let defer = |ids: &[u32]| -> crate::discovery::inventory_attach_set::TargetDelta {
        let endpoints: Vec<_> = ids.iter().map(|id| endpoint(*id)).collect();
        let objects: Vec<_> = endpoints.iter().map(|target| target.object).collect();
        crate::discovery::inventory_attach_set::TargetDelta {
            endpoints,
            objects,
            info_revoked: vec![],
        }
    };
    coordinator.note_extend_receipt(
        &ExtendReceipt {
            deferred: defer(&[0, 1]),
            ..ExtendReceipt::default()
        },
        ReceiptKind::Pass,
    );
    coordinator.note_extend_receipt(
        &ExtendReceipt {
            deferred: defer(&[2, 3]),
            ..ExtendReceipt::default()
        },
        ReceiptKind::Pass,
    );
    let attached: Vec<AttachedEndpoint> = (0..4)
        .map(|id| {
            let target = endpoint(id);
            AttachedEndpoint {
                id: target.id,
                object: target.object,
                at_ns: 300,
            }
        })
        .collect();
    coordinator.note_extend_receipt(
        &ExtendReceipt {
            attached,
            ..ExtendReceipt::default()
        },
        ReceiptKind::Pass,
    );
    coordinator.commit_batch(false).unwrap();
    coordinator.end_capture_coverage(1000);
    coordinator.commit_batch(false).unwrap();
    let finished: Vec<_> = coordinator
        .registry
        .gaps()
        .iter()
        .filter(|gap| {
            gap.subject == "native endpoint attach deferred"
                && gap.reason.starts_with("attach finished late:")
        })
        .collect();
    assert_eq!(
        finished.len(),
        1,
        "the two passes fold to one summary: {:?}",
        coordinator.registry.gaps()
    );
    assert_eq!(
        finished[0].reason,
        "attach finished late: 4 endpoint(s) deferred over 2 passes \
             (peak 2 in one pass; all attached by stop); counted uses are lower bounds"
    );
}

#[test]
fn two_deferring_modules_gain_separate_summaries() {
    // Deferred-gap fold, separation twin: two deferring modules
    // fold to exactly two summaries with per-module counts — never
    // merged across modules.
    use crate::attach::capture::{AttachedEndpoint, ExtendReceipt};
    use crate::discovery::inventory_attach_set::tests as fx;
    let dir = tempfile::tempdir().unwrap();
    let a = fx::provider(&dir, "a.so", "provider-a");
    let b = fx::provider(&dir, "b.so", "provider-b");
    let pins = fx::pass_pins(&[(&a, "sha-a"), (&b, "sha-b")]);
    let mut coordinator = coordinator();
    let policy = crate::plan::AdmissionPolicy::Inventory(coordinator.attach_set.budget());
    let absorbed_a = coordinator.attach_set.absorb(
        &fx::lower_named(
            std::slice::from_ref(&fx::module(&pins, &a, &fx::offsets(2))),
            &pins,
            policy,
        ),
        &pins,
    );
    let mut verdicts = absorbed_a.verdicts;
    let policy = crate::plan::AdmissionPolicy::Inventory(coordinator.attach_set.budget());
    let absorbed_b = coordinator.attach_set.absorb(
        &fx::lower_named(
            std::slice::from_ref(&fx::module(&pins, &b, &fx::offsets(3))),
            &pins,
            policy,
        ),
        &pins,
    );
    verdicts.extend(absorbed_b.verdicts);
    let pid = std::process::id();
    let _caller = coordinator
        .adapter
        .admit(pid, ImageAuthority::ScanPinned, 50)
        .unwrap();
    let generation = Some(crate::inspect_system::MemberGeneration {
        start_time: crate::process::process_start_time(pid).ok(),
        exe: crate::discovery::caller_registry::read_exe_identity(pid),
    });
    let catalog = capture_catalog(&pins, &[&a, &b], pid, generation);
    coordinator.begin_capture_coverage(CaptureScopeCoverage::System);
    coordinator.project_catalog(&catalog, &verdicts, 60);
    coordinator.registry.publish();
    let endpoints_a = absorbed_a.delta.endpoints.clone();
    let endpoints_b = absorbed_b.delta.endpoints.clone();
    let rest: Vec<_> = endpoints_a
        .iter()
        .chain(endpoints_b.iter())
        .copied()
        .collect();
    let objects: Vec<_> = rest.iter().map(|target| target.object).collect();
    coordinator.note_extend_receipt(
        &ExtendReceipt {
            deferred: crate::discovery::inventory_attach_set::TargetDelta {
                endpoints: rest,
                objects,
                info_revoked: vec![],
            },
            ..ExtendReceipt::default()
        },
        ReceiptKind::Pass,
    );
    let attached: Vec<AttachedEndpoint> = endpoints_a
        .iter()
        .chain(endpoints_b.iter())
        .map(|target| AttachedEndpoint {
            id: target.id,
            object: target.object,
            at_ns: 200,
        })
        .collect();
    coordinator.note_extend_receipt(
        &ExtendReceipt {
            attached,
            ..ExtendReceipt::default()
        },
        ReceiptKind::Pass,
    );
    coordinator.commit_batch(false).unwrap();
    coordinator.end_capture_coverage(1000);
    coordinator.commit_batch(false).unwrap();
    let finished: Vec<_> = coordinator
        .registry
        .gaps()
        .iter()
        .filter(|gap| {
            gap.subject == "native endpoint attach deferred"
                && gap.reason.starts_with("attach finished late:")
        })
        .collect();
    assert_eq!(
        finished.len(),
        2,
        "two deferring modules fold to two summaries: {:?}",
        coordinator.registry.gaps()
    );
    let mut reasons: Vec<&str> = finished.iter().map(|gap| gap.reason.as_str()).collect();
    reasons.sort_unstable();
    assert_eq!(
        reasons,
        [
            "attach finished late: 2 endpoint(s) deferred over 1 pass \
                 (all attached by stop); counted uses are lower bounds",
            "attach finished late: 3 endpoint(s) deferred over 1 pass \
                 (all attached by stop); counted uses are lower bounds",
        ]
    );
    let modules: std::collections::BTreeSet<_> = finished.iter().map(|gap| gap.module).collect();
    assert_eq!(
        modules.len(),
        2,
        "the two summaries attribute to distinct modules: {:?}",
        finished
    );
}

#[test]
fn partial_or_unrecorded_admission_is_never_watched() {
    use crate::discovery::inventory_attach_set::tests as fx;
    let dir = tempfile::tempdir().unwrap();
    let a = fx::provider(&dir, "a.so", "provider-a");
    let pins = fx::pass_pins(&[(&a, "sha-a")]);
    let module = fx::module(&pins, &a, &fx::offsets(2));
    let mut coordinator = coordinator();
    let policy = crate::plan::AdmissionPolicy::Inventory(coordinator.attach_set.budget());
    let absorbed = coordinator.attach_set.absorb(
        &fx::lower_named(std::slice::from_ref(&module), &pins, policy),
        &pins,
    );
    let key = absorbed.verdicts.keys().next().unwrap().clone();
    coordinator.begin_capture_coverage(CaptureScopeCoverage::System);
    coordinator.note_extend_receipt(
        &ExtendReceipt {
            attached: absorbed
                .delta
                .endpoints
                .iter()
                .map(|endpoint| crate::attach::capture::AttachedEndpoint {
                    id: endpoint.id,
                    object: endpoint.object,
                    at_ns: 10,
                })
                .collect(),
            ..ExtendReceipt::default()
        },
        ReceiptKind::Pass,
    );
    let whole = AttachVerdict::Admitted {
        endpoints: 2,
        reasons: Vec::new(),
    };
    assert_eq!(
        coordinator.capture_coverage_note(ScopeVerdict::Inside, &key, Some(&whole)),
        Some(CoverageNote::Watched { since_ns: 10 })
    );
    let partial = AttachVerdict::Admitted {
        endpoints: 2,
        reasons: vec![
            "admitted module needs 3 more; the set is full - 3 endpoints not added; kept its 2 retained endpoints"
                .into(),
        ],
    };
    assert_eq!(
        coordinator.capture_coverage_note(ScopeVerdict::Inside, &key, Some(&partial)),
        Some(CoverageNote::Unknown(UnknownReason::CapacityLimited(
            ENDPOINT_RESOURCE
        )))
    );
    let refused = AttachVerdict::Refused {
        reason: "no".into(),
    };
    assert_eq!(
        coordinator.capture_coverage_note(ScopeVerdict::Inside, &key, Some(&refused)),
        None
    );
    assert_eq!(
        coordinator.capture_coverage_note(ScopeVerdict::Inside, &key, None),
        None
    );
}

// ---- C3 review fixes: incarnation-scoped, demotable capture coverage ----

#[test]
fn collector_budget_excludes_all_retained_provider_anchors() {
    let mut scene = CaptureScene::new(3);
    let id = scene.pins.pinned().next().unwrap().id;
    let file = scene.pins.file_for(id).unwrap();
    let target = scene.pins.retain_inventory_target(id).unwrap();
    for physical_live in [false, true] {
        if physical_live {
            scene
                .coordinator
                .begin_capture_coverage(CaptureScopeCoverage::System);
        }
        for semantic_live in [false, true] {
            let budget = scene.coordinator.collector_budget(
                crate::discovery::scan::CaptureWorkBudget::default(),
                semantic_live,
            );
            assert_eq!(
                budget
                    .kernel_anchor_exclusions()
                    .excludes(&BTreeSet::from([target.object_key()]), &file,),
                physical_live || semantic_live,
                "physical={physical_live}, semantic={semantic_live}"
            );
        }
    }
}

#[test]
fn collector_budget_inherits_the_run_exclude_module_inputs() {
    let coordinator = InventoryCoordinator::new(
        Scope::Pid(std::process::id()),
        HookRegistry::builtin(),
        Vec::new(),
        vec![PathBuf::from("libp11-kit.so.0")],
        OsProcessSource,
        RegistryLimits::default_limits(),
    )
    .unwrap();
    for semantic_live in [false, true] {
        let budget = coordinator.collector_budget(
            crate::discovery::scan::CaptureWorkBudget::default(),
            semantic_live,
        );
        assert_eq!(
            budget.excludes(),
            &[PathBuf::from("libp11-kit.so.0")],
            "semantic_live={semantic_live}"
        );
    }
}

#[test]
fn absorb_catalog_excluded_surfaces_in_the_run_excluded_snapshot() {
    let mut coordinator = InventoryCoordinator::new(
        Scope::Pid(std::process::id()),
        HookRegistry::builtin(),
        Vec::new(),
        vec![
            PathBuf::from("libp11-kit.so.0"),
            PathBuf::from("libnothing.so"),
        ],
        OsProcessSource,
        RegistryLimits::default_limits(),
    )
    .unwrap();
    let record = || crate::discovery::scan::ExcludedRecord {
        pid: 100,
        path: "/opt/libp11-kit.so.0.4.8".into(),
        dev: 42,
        ino: 1001,
        via: PathBuf::from("libp11-kit.so.0"),
    };
    coordinator.absorb_catalog_excluded(vec![record()]);
    // Twice: multi-pass accumulation is idempotent.
    coordinator.absorb_catalog_excluded(vec![record()]);
    let (excluded, unmatched) = coordinator.excluded_snapshot();
    assert_eq!(excluded.len(), 1);
    assert_eq!(excluded[0].path, "/opt/libp11-kit.so.0.4.8");
    assert_eq!(excluded[0].processes, 1);
    assert_eq!(unmatched, vec!["libnothing.so".to_string()]);
}

/// A coordinator over a scripted process source, its attach set holding
/// one provider with `endpoints` entries, and that provider's catalog
/// for `pid`.
pub(super) struct CaptureScene {
    pub(super) _dir: tempfile::TempDir,
    pub(super) source: crate::discovery::caller_registry::tests::ScriptedSource,
    pub(super) coordinator:
        InventoryCoordinator<crate::discovery::caller_registry::tests::ScriptedSource>,
    pub(super) delta: TargetDelta,
    pub(super) verdicts: BTreeMap<AttachModuleKey, AttachVerdict>,
    pub(super) pins: crate::discovery::identity::PinnedObjects,
    pub(super) path: PathBuf,
}
