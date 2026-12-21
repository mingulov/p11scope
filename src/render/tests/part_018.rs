
#[test]
fn neutral_selection_states_preserve_baseline_completeness() {
    let neutral: Vec<(&str, NamedLoss)> = vec![
        ("observed", |ev| {
            ev.interface_selection.providers.push(SelectionProvider {
                module: 0,
                coverage: "observed",
            })
        }),
        ("absent covered", |ev| {
            ev.interface_selection.providers.push(SelectionProvider {
                module: 0,
                coverage: "absent_covered",
            })
        }),
        ("legacy absent", |ev| {
            ev.interface_selection
                .standard_exports
                .push(StandardExport {
                    module: 0,
                    status: "legacy_absent",
                })
        }),
        ("historical required absent", |ev| {
            ev.interface_selection
                .standard_exports
                .push(StandardExport {
                    module: 0,
                    status: "required_absent",
                })
        }),
        ("nonzero rv", |ev| {
            ev.interface_selection.tuples.push(selection_tuple(
                1,
                false,
                SelectionAuthority::None,
            ))
        }),
    ];
    for (name, apply) in neutral {
        let mut ev = evidence();
        apply(&mut ev);
        ev.verdict();
        assert_eq!(ev.completeness, "COMPLETE", "{name}");
    }
}

#[test]
fn descendant_gap_downgrades_only_covered_selection_states() {
    let mut selection = InterfaceSelection {
        providers: [
            "observed",
            "observed_uncovered",
            "absent_covered",
            "absent_uncovered",
        ]
        .into_iter()
        .enumerate()
        .map(|(module, coverage)| SelectionProvider {
            module: module as u32,
            coverage,
        })
        .collect(),
        ..Default::default()
    };

    selection.mark_descendant_gap();

    assert_eq!(
        selection
            .providers
            .iter()
            .map(|provider| provider.coverage)
            .collect::<Vec<_>>(),
        [
            "observed_uncovered",
            "observed_uncovered",
            "absent_uncovered",
            "absent_uncovered",
        ]
    );
}

/// The capture ended the ordinary way: the process is gone, its links and
/// views are released, and everything the capture *did* observe is still
/// reported. An exited target is not a discovery loss.
#[test]
fn an_active_to_empty_lifecycle_keeps_its_history_in_every_renderer() {
    let mut ev = evidence();
    ev.child_still_running = Some(false);
    // U-14: an ordinary exit of a scan-only target retires every key an
    // unpinned object loses, so active_slots reads 0 while `slots` keeps
    // the unchanged capture-lifetime allocation total.
    ev.active_slots = 0;
    ev.verdict();
    let reports = reports_fixture();

    let profile = profile_json(
        &reports,
        VersionedEvidence::wrap(&ev),
        &state_fixture(),
        &capture_fixture(),
        false,
    );
    let metrics = json(&reports, &ev, &capture_fixture(), false);
    let trace = trace_evidence_object(&ev);
    for document in [&profile["evidence"], &metrics["evidence"], &trace] {
        // History: the modules, the exact table entries, the surfaces and
        // skips, the allocated slots and the successful endpoints.
        assert_eq!(document["discovery"][0]["path"], "/opt/p11.so");
        assert_eq!(document["discovery"][0]["tables"][0]["entries"], 68);
        assert_eq!(document["surfaces"][0]["walk"], "full");
        assert_eq!(document["table_entries"], 68);
        assert_eq!(document["slots"], 68);
        assert_eq!(document["active_slots"], 0);
        assert_eq!(document["attached_probes"], 136);
        // No exit-generated discovery loss and no false reconciliation.
        for counter in [
            "discovery_ring_loss",
            "discovery_state_failures",
            "discovery_read_failures",
            "discovery_truncated",
            "state_reconciliations",
        ] {
            assert_eq!(document[counter], 0, "{counter} after an ordinary exit");
        }
    }
    // Aggregate calls and the exact function-module reference survive too.
    for document in [&profile, &metrics] {
        assert_eq!(document["functions"][0]["calls"], 1);
        assert_eq!(document["functions"][0]["module"]["ino"], 11);
        assert_eq!(document["capture"]["modules"][0]["path"], "/opt/p11.so");
    }
}

/// A slot discovered after the capture started renders exactly like one
/// from the initial plan, in both metrics and trace evidence — and an
/// in-flight call at the end still costs completeness.
#[test]
fn metrics_and_trace_render_a_slot_that_appeared_mid_capture() {
    let mut late = report("C_Encrypt", 5, 1, false);
    late.module = Some(crate::plan::ModuleId(0));
    let mut ev = evidence();
    ev.in_flight_at_end = 1;
    ev.verdict();

    let metrics = json(&[late.clone()], &ev, &capture_fixture(), false);
    assert_eq!(metrics["functions"][0]["names"][0], "C_Encrypt");
    assert_eq!(metrics["functions"][0]["calls"], 5);
    assert_eq!(metrics["functions"][0]["module"]["ino"], 11);
    assert_eq!(metrics["evidence"]["completeness"], "PARTIAL");
    assert_eq!(trace_evidence_object(&ev)["in_flight_at_end"], 1);
}

/// The one live-heading policy (plan Task 8 Step 2): every ordinary
/// heading is built from capture-lifetime provider facts, so a target that
/// exited — active topology empty — cannot print "no modules discovered"
/// beside the calls it is still reporting. Only a capture that never
/// accepted a provider says that.
#[test]
fn the_live_heading_names_capture_facts_never_the_active_topology() {
    let facts = CaptureFacts {
        discovery: DiscoveryEvidence {
            modules: vec![discovered_fixture()],
            ..DiscoveryEvidence::default()
        },
        ..CaptureFacts::default()
    };
    assert_eq!(facts.heading(), "/opt/p11.so");

    let mut ev = evidence();
    ev.child_still_running = Some(false);
    ev.verdict();
    let frame = live(
        &reports_fixture(),
        &ev,
        Duration::from_secs(1),
        &facts.heading(),
        "profile",
        CapturePolicy::Allowlisted,
    );
    assert!(frame.contains("/opt/p11.so"), "{frame}");
    assert!(!frame.contains("no modules discovered"), "{frame}");
    // Two providers are named as two, never as "the" module.
    let mut second = discovered_fixture();
    second.id = ModuleId(1);
    second.path = "/opt/other.so".into();
    let both = CaptureFacts {
        discovery: DiscoveryEvidence {
            modules: vec![discovered_fixture(), second],
            ..DiscoveryEvidence::default()
        },
        ..CaptureFacts::default()
    };
    assert_eq!(both.heading(), "/opt/p11.so (+1 more)");
    // And the honest empty case still says so.
    assert_eq!(CaptureFacts::default().heading(), "no modules discovered");
}

/// The empty heading must not contradict the refused-provider line:
/// zero accepted modules with refused providers reads as none
/// attached with the found count, not "no modules discovered".
#[test]
fn the_empty_heading_names_refused_providers_instead_of_none_found() {
    let facts = CaptureFacts {
        discovery: DiscoveryEvidence {
            modules_skipped: vec![SkippedOut {
                name: "/opt/p11.so".into(),
                reason: "whole refusal: needs 12 slots, 4 free".into(),
            }],
            ..DiscoveryEvidence::default()
        },
        ..CaptureFacts::default()
    };
    assert_eq!(facts.heading(), "none attached (1 found, refused)");
}

/// Excluding the only provider contradicts "no modules discovered":
/// the file was found (the report lists it with its identity), so
/// the empty heading names the exclusion instead.
#[test]
fn the_empty_heading_names_operator_exclusions_instead_of_none_found() {
    let facts = CaptureFacts {
        discovery: DiscoveryEvidence {
            excluded_modules: vec![ExcludedOut {
                path: "/opt/libonly.so".into(),
                dev: 8,
                ino: 99,
                processes: 1,
            }],
            ..DiscoveryEvidence::default()
        },
        ..CaptureFacts::default()
    };
    assert_eq!(facts.heading(), "none attached (1 excluded by you)");
}

/// Refused and excluded providers combine in the empty heading
/// instead of contradicting either line.
#[test]
fn the_empty_heading_combines_refused_and_excluded_providers() {
    let facts = CaptureFacts {
        discovery: DiscoveryEvidence {
            modules_skipped: vec![SkippedOut {
                name: "/opt/p11.so".into(),
                reason: "whole refusal: needs 12 slots, 4 free".into(),
            }],
            excluded_modules: vec![ExcludedOut {
                path: "/opt/libonly.so".into(),
                dev: 8,
                ino: 99,
                processes: 1,
            }],
            ..DiscoveryEvidence::default()
        },
        ..CaptureFacts::default()
    };
    assert_eq!(
        facts.heading(),
        "none attached (1 found, refused; 1 excluded by you)"
    );
}

/// A proxy closure still awaiting publication reads like nothing
/// mapped yet (the start gate's own rule), so the empty heading
/// says nothing was discovered instead of counting it found.
#[test]
fn the_empty_heading_ignores_a_closure_awaiting_publication() {
    let reason = "(a proxy closure array is admitted whole, but no table is published yet)";
    assert!(
        crate::plan::is_closure_awaiting_publication(reason),
        "the fixture must carry the awaiting-publication marker"
    );
    let facts = CaptureFacts {
        discovery: DiscoveryEvidence {
            modules_skipped: vec![SkippedOut {
                name: "/opt/proxy/libproxy.so".into(),
                reason: reason.into(),
            }],
            ..DiscoveryEvidence::default()
        },
        ..CaptureFacts::default()
    };
    assert_eq!(facts.heading(), "no modules discovered");
}

#[test]
fn headings_and_live_frames_escape_module_path_controls() {
    let mut facts = CaptureFacts {
        discovery: DiscoveryEvidence {
            modules: vec![discovered_fixture()],
            ..DiscoveryEvidence::default()
        },
        ..CaptureFacts::default()
    };
    facts.discovery.modules[0].path = "/opt/p\u{1b}[2Jevil\r.so".into();

    let heading = facts.heading();
    assert!(
        !heading.contains('\u{1b}') && !heading.contains('\r'),
        "{heading:?}"
    );
    assert!(heading.contains(r"\u{1b}[2Jevil\r"), "{heading:?}");

    let frame = live(
        &reports_fixture(),
        &evidence(),
        Duration::from_secs(1),
        &heading,
        "profile",
        CapturePolicy::Allowlisted,
    );
    assert!(
        !frame.contains("\u{1b}[2J"),
        "raw clear-screen sequence: {frame:?}"
    );
    assert!(frame.contains(r"\u{1b}[2Jevil\r"), "{frame:?}");
}

// SYSPLAN residual F-02 (RED): the terminal verdict splits clean-but-
// unproven from concrete-gap via a machine-readable drain_proven latch
// plus a verdict_detail enum. Terminal PARTIAL is kept, not deleted.
// GREEN: the gate works both ways — a proven drain survives the seal.
#[test]
fn terminal_seal_gates_complete_on_the_drain_proven_latch() {
    let mut proven = evidence();
    proven.drain_proven = true;
    proven.verdict();
    assert_eq!(proven.completeness, "COMPLETE");
    proven.mark_terminal_drain_unproven();
    assert_eq!(proven.completeness, "COMPLETE");
    let value = versioned_evidence(&proven);
    assert_eq!(value["drain_proven"], true);
    assert_eq!(value["verdict_detail"], "clean_proven");
}

fn stop(state: QuiescenceState, post_q_events: bool, post_q_discovery: bool) -> StopQuiescence {
    StopQuiescence {
        state,
        post_q_events,
        post_q_discovery,
    }
}

// SG-T7B (owner ruling B, 2026-09-25): a proven Q plus a drain to the
// Q positions sets the latch, so a clean Detailed x86_64 terminal
// document is COMPLETE / clean_proven, with the stop-gate outcome
// published beside it.
#[test]
#[cfg(target_arch = "x86_64")] // the drain proof applies on x86_64 only
fn a_proven_quiescence_seals_a_clean_terminal_document_complete() {
    let mut ev = evidence();
    ev.apply_stop_quiescence(stop(QuiescenceState::Proven, false, false));
    ev.settle_terminal(true);
    // The ordinary suite runs on x86_64, the architecture the proof covers.
    assert!(ev.drain_proven);
    assert_eq!(ev.completeness, "COMPLETE");
    assert_eq!(ev.verdict_detail, VERDICT_CLEAN_PROVEN);
    let value = versioned_evidence(&ev);
    assert_eq!(value["completeness"], "COMPLETE");
    assert_eq!(value["drain_proven"], true);
    assert_eq!(value["gap_classes"]["settlement"], "proven");
    assert_eq!(
        value["stop_quiescence"],
        serde_json::json!({
            "state": "proven",
            "post_q_events": false,
            "post_q_discovery": false,
        })
    );
    assert_eq!(verdict_reasons(&ev, false), "");
}

// Ruling B's conditions: either post-Q flag, an unproven Q, or no
// terminal Q forces the latch false before the seal, so a clean run
// stays PARTIAL / clean_but_unproven and says why in the document.
#[test]
fn post_q_flags_and_unproven_quiescence_keep_a_clean_terminal_partial() {
    for (name, cell) in [
        ("post-Q EVENTS", stop(QuiescenceState::Proven, true, false)),
        (
            "post-Q DISCOVERY",
            stop(QuiescenceState::Proven, false, true),
        ),
        ("both post-Q", stop(QuiescenceState::Proven, true, true)),
        ("unproven Q", stop(QuiescenceState::Unproven, false, false)),
        ("no Q", stop(QuiescenceState::NotReached, false, false)),
    ] {
        let mut ev = evidence();
        ev.drain_proven = true; // a stale latch must not survive
        ev.apply_stop_quiescence(cell);
        ev.settle_terminal(true);
        assert!(!ev.drain_proven, "{name}");
        assert_eq!(ev.completeness, "PARTIAL", "{name}");
        assert_eq!(ev.verdict_detail, VERDICT_CLEAN_BUT_UNPROVEN, "{name}");
        let value = versioned_evidence(&ev);
        assert_eq!(value["gap_classes"]["settlement"], "unproven", "{name}");
        assert_eq!(
            value["stop_quiescence"]["post_q_events"], cell.post_q_events,
            "{name}"
        );
        assert_eq!(
            value["stop_quiescence"]["post_q_discovery"], cell.post_q_discovery,
            "{name}"
        );
    }
}

// A proven drain never hides a concrete gap: loss stays PARTIAL with
// its own detail.
#[test]
fn a_proven_quiescence_keeps_a_lossy_terminal_partial() {
    let mut ev = evidence();
    ev.event_loss = 1;
    ev.apply_stop_quiescence(stop(QuiescenceState::Proven, false, false));
    ev.settle_terminal(true);
    assert_eq!(ev.drain_proven, DRAIN_PROOF_ARCH);
    assert_eq!(ev.completeness, "PARTIAL");
    assert_eq!(ev.verdict_detail, VERDICT_CONCRETE_GAP);
}

// arm64 keeps the unconditional PARTIAL: the architecture without the
// barrier argument never proves the drain, whatever the gate saw.
#[test]
fn the_drain_proof_is_scoped_to_the_x86_64_architecture() {
    let clean = stop(QuiescenceState::Proven, false, false);
    assert!(clean.proves_drain_on(true));
    assert!(!clean.proves_drain_on(false), "arm64 keeps PARTIAL");
    assert_eq!(clean.proves_drain(), cfg!(target_arch = "x86_64"));
}

#[test]
fn terminal_verdict_splits_clean_unproven_from_concrete_gap() {
    let mut clean = evidence();
    clean.verdict();
    assert_eq!(clean.completeness, "COMPLETE", "fixture must start clean");
    clean.mark_terminal_drain_unproven();
    let clean_value = versioned_evidence(&clean);
    assert_eq!(clean_value["completeness"], "PARTIAL");
    assert_eq!(clean_value["drain_proven"], false);
    assert_eq!(clean_value["verdict_detail"], "clean_but_unproven");

    let mut gappy = evidence();
    gappy.event_loss = 1;
    gappy.verdict();
    assert_eq!(gappy.completeness, "PARTIAL");
    gappy.mark_terminal_drain_unproven();
    let gappy_value = versioned_evidence(&gappy);
    assert_eq!(gappy_value["completeness"], "PARTIAL");
    assert_eq!(gappy_value["drain_proven"], false);
    assert_eq!(gappy_value["verdict_detail"], "concrete_gap");
}

// SYSPLAN residual F-01-partial (RED): the uretprobe/hazard override
// flag + reason is durable report evidence, not just a stderr warning.
#[test]
fn durable_evidence_records_uretprobe_override() {
    let value = versioned_evidence(&evidence());
    assert!(
        value.get("uretprobe_override").is_some(),
        "missing uretprobe_override in durable evidence: {value}"
    );
}

// SYSPLAN residual F-01 (GREEN): the override serializes as the exact
// flag plus the hazard reason, and the verdict ignores it (an accepted
// risk is disclosed, not a gap).
#[test]
fn uretprobe_override_serializes_flag_and_reason_without_forcing_partial() {
    let mut ev = evidence();
    ev.uretprobe_override = Some(UretprobeOverride {
        flag: "--allow-uretprobe-on-confined-target",
        reason: "unproven kernel with an unreadable target".into(),
    });
    ev.verdict();
    assert_eq!(ev.completeness, "COMPLETE");
    let value = versioned_evidence(&ev);
    assert_eq!(
        value["uretprobe_override"]["flag"],
        "--allow-uretprobe-on-confined-target"
    );
    assert_eq!(
        value["uretprobe_override"]["reason"],
        "unproven kernel with an unreadable target"
    );
}

// SYSPLAN residual F-08 (GREEN): `profile_json` only accepts the
// newtype, and the newtype carries exactly `versioned_evidence`.
#[test]
fn versioned_evidence_newtype_carries_the_versioned_shape() {
    let ev = evidence();
    let versioned = VersionedEvidence::wrap(&ev);
    assert_eq!(versioned.value(), &versioned_evidence(&ev));
    assert!(versioned.value().get("interface_selection").is_some());
    assert!(std::ptr::eq(versioned.evidence(), &ev));
}

// SYSPLAN residual F-26 (GREEN): the env snapshot records every known
// switch with its active value, without touching the process env.
#[test]
fn env_snapshot_records_active_values_through_an_injected_getter() {
    let snap = snapshot_env(|name| match name {
        "P11SCOPE_BROAD_ADMIT" => Some("1".into()),
        _ => None,
    });
    assert_eq!(snap.len(), P11SCOPE_ENV_VARS.len());
    assert_eq!(snap[0].name, "P11SCOPE_BROAD_ADMIT");
    assert_eq!(snap[0].value.as_deref(), Some("1"));
    assert!(snap[0].effect.contains("broad provider admission"));
    assert_eq!(snap[1].name, "P11SCOPE_LOADER_ENV_SANITIZED");
    assert_eq!(snap[1].value, None);
}

// SYSPLAN residual F-15 (RED): the handed-back orphan PID is named in
// machine-readable evidence, not dropped.
#[test]
fn durable_evidence_names_handoff_child_pid() {
    let value = versioned_evidence(&evidence());
    assert!(
        value.get("handoff_child_pid").is_some(),
        "missing handoff_child_pid in durable evidence: {value}"
    );
}

// SYSPLAN residual F-12 (RED): profile and metrics documents carry a
// machine-readable lane discriminator.
#[test]
fn profile_and_metrics_documents_carry_lane_discriminator() {
    let profile = profile_json(
        &reports_fixture(),
        VersionedEvidence::wrap(&evidence()),
        &state_fixture(),
        &capture_fixture(),
        false,
    );
    assert_eq!(profile["lane"], "profile");
    let metrics = json(&reports_fixture(), &evidence(), &capture_fixture(), false);
    assert_eq!(metrics["lane"], "metrics");
}

/// Human stdout/stderr text is plain ASCII: help, the concise and
/// verbose inventory/profile/trace views, coverage, and error
/// lines. Target-controlled data (paths, names) may legitimately
/// be non-ASCII; every fixture here is ASCII, so any non-ASCII
/// byte is p11scope's own vocabulary and fails.
#[test]
fn human_output_is_ascii_only() {
    fn assert_ascii(label: &str, text: &str) {
        if let Some((index, byte)) = text.bytes().enumerate().find(|(_, byte)| *byte > 127) {
            panic!("non-ASCII byte {byte:#x} at offset {index} in {label}: {text:?}");
        }
    }
    // Help: every topic plus the shared hint.
    for topic in [
        crate::cli::HelpTopic::Global,
        crate::cli::HelpTopic::Profile,
        crate::cli::HelpTopic::Trace,
        crate::cli::HelpTopic::Run,
        crate::cli::HelpTopic::Inspect,
        crate::cli::HelpTopic::Doctor,
        crate::cli::HelpTopic::Inventory,
        crate::cli::HelpTopic::InventoryDiff,
        crate::cli::HelpTopic::InventoryCbom,
    ] {
        assert_ascii("help", &topic.text());
    }
    assert_ascii("verbose hint", crate::cli::VERBOSE_HINT);
    // Inventory concise + verbose, with gap lines that exercise
    // the count marker, the tail truncation, and the coverage line.
    let mut harness = crate::discovery::inventory_workload::Harness::new(
        crate::discovery::caller_registry::RegistryLimits::default_limits(),
    )
    .unwrap();
    harness.stage_scale(&crate::discovery::inventory_workload::ScaleSpec {
        name: "ascii-scan",
        callers: 3,
        modules: 2,
        edges_per_caller: 2,
        endpoints_per_module: 4,
        first_pid: 70_000,
    });
    harness.commit();
    harness.advance(10);
    let mut presentation = crate::inventory_present::Presentation::capture(
        harness.coordinator(),
        "workload",
        1,
        2,
        1,
    );
    for (pid, subject) in [
        (
            11u32,
            "/usr/lib/x86_64-linux-gnu/softhsm/libsofthsm2.so (deleted)",
        ),
        (12u32, "kernel threads"),
    ] {
        presentation.gaps.push(crate::inventory_present::GapView {
            caller: None,
            module: None,
            pid: Some(pid),
            subject: subject.into(),
            reason: "replaced on disk while running; not examined, calls not counted".into(),
            budget: None,
            repeats: 1,
        });
    }
    for verbosity in [
        crate::cli::TextVerbosity::Concise,
        crate::cli::TextVerbosity::Verbose,
    ] {
        assert_ascii(
            "inventory snapshot",
            &crate::inventory_present::render_snapshot_with_verbosity(&presentation, verbosity),
        );
    }
    assert_ascii(
        "truncation mark",
        crate::inventory_dashboard::TRUNCATION_MARK,
    );
    // Profile summaries + live frames, concise through quiet,
    // over PARTIAL evidence with module gaps.
    let reports = reports_fixture();
    let mut ev = evidence();
    ev.event_loss = 12;
    ev.semantic_unverified_slots = 68;
    ev.discovery.conflicts = 1;
    ev.discovery.modules_skipped.push(SkippedOut {
        name: "/opt/x.so".into(),
        reason: "capacity".into(),
    });
    ev.verdict();
    for verbosity in [
        crate::cli::TextVerbosity::Concise,
        crate::cli::TextVerbosity::Verbose,
        crate::cli::TextVerbosity::Quiet,
    ] {
        assert_ascii(
            "scope summary",
            &scope_summary_with_verbosity("system", &reports, &ev, verbosity),
        );
    }
    for verbosity in [
        crate::cli::TextVerbosity::Concise,
        crate::cli::TextVerbosity::Verbose,
    ] {
        assert_ascii(
            "live frame",
            &live_scoped_with_verbosity(
                &reports,
                &ev,
                Duration::ZERO,
                "/opt/p11.so (+1 more)",
                "profile",
                CapturePolicy::Allowlisted,
                "system",
                &BTreeMap::new(),
                verbosity,
            ),
        );
    }
    // Trace header, one event line, and the tail lines.
    assert_ascii("trace header", crate::trace::identity_note());
    let event = p11scope_ebpf_common::Event {
        ts_ns: 1_000,
        duration_ns: 3_000,
        pid_tgid: (100u64 << 32) | 1,
        rv: 0,
        ..p11scope_ebpf_common::Event::default()
    };
    assert_ascii(
        "trace line",
        &crate::trace::format_line(&event, 0, "C_GetInfo", Some(7)),
    );
    assert_ascii(
        "trace lost",
        &crate::trace::lost_line(3).unwrap_or_default(),
    );
    assert_ascii("trace truncated", &crate::trace::truncated_line(100, true));
    assert_ascii(
        "trace capture",
        &crate::trace::capture_line(CapturePolicy::Allowlisted),
    );
    // Error lines.
    assert_ascii(
        "capacity error",
        &crate::capacity::inventory_endpoint_budget(Some(999_999)).unwrap_err(),
    );
    assert_ascii(
        "duration error",
        &crate::cli::parse_duration("bogus").unwrap_err(),
    );
}

fn large_reports(count: usize) -> Vec<SlotReport> {
    let mut out = Vec::with_capacity(count);
    for i in 0..count {
        let mut row = report(&format!("C_Sign{i:05}"), 100 + i as u64, 0, false);
        row.total_ns = 1_000 + i as u64;
        row.max_ns = 100;
        row.rv_counts.insert(0, 90 + i as u64);
        row.rv_counts.insert(5, 10);
        out.push(row);
    }
    out
}

fn large_state(mechanisms: u64) -> crate::semantics::State {
    let mut state =
        crate::semantics::State::with_policy(&init_plan(), CapturePolicy::Allowlisted);
    for id in 0..mechanisms {
        let event = init_event(0, 0x1000 + id, shape::NONE, 0, 0, 0);
        state.observe(&event);
    }
    state
}

fn large_evidence(skipped: usize) -> Evidence {
    let mut ev = evidence();
    ev.skipped = (0..skipped)
        .map(|i| SkippedOut {
            name: format!("skipped-{i:05}"),
            reason: format!("reason-{i:05}"),
        })
        .collect();
    ev.aliased = (0..100)
        .map(|i| vec![format!("alias-{i}"), format!("target-{i}")])
        .collect();
    ev.surfaces = vec![ok_surface(); 50];
    ev.verdict();
    ev
}

fn large_evidence_many_modules(skipped: usize, modules: usize) -> Evidence {
    let mut ev = large_evidence(skipped);
    ev.discovery.modules = (0..modules)
        .map(|i| {
            let mut module = discovered_fixture();
            module.id = ModuleId(i as u32);
            module.ino = 10_000 + i as u64;
            module.path = format!("/opt/peak-mod-{i:05}.so");
            module
        })
        .collect();
    ev.verdict();
    ev
}
