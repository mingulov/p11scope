
/// Hint negative control: unequal entries suggest nothing.
#[test]
fn unequal_entries_suggest_nothing() {
    let harness = varied_harness();
    let mut presentation = capture_for(&harness, &harness.render());
    for module in &mut presentation.modules {
        if module.admission == AdmissionState::Refused {
            module.admission = AdmissionState::Admitted;
        }
    }
    presentation.modules[0].paths = vec!["/opt/libfirst.so".into()];
    presentation.modules[0].admission_class = Some("exact".into());
    presentation.modules[1].paths = vec!["/opt/libsecond.so".into()];
    presentation.modules[1].admission_class = Some("exact".into());
    let first_id = presentation.modules[0].id;
    let second_id = presentation.modules[1].id;
    for edge in &mut presentation.edges {
        edge.entry_count = 0;
    }
    presentation
        .edges
        .iter_mut()
        .find(|edge| edge.module == first_id)
        .expect("a first edge")
        .entry_count = 9;
    presentation
        .edges
        .iter_mut()
        .find(|edge| edge.module == second_id)
        .expect("a second edge")
        .entry_count = 4;
    let summary = render_snapshot_summary(&presentation);
    assert!(
        !summary.contains("--forwarding-module"),
        "unequal entries suggest nothing: {summary}"
    );
}

/// A `--forwarding-module` input that matched no mapped file is named —
/// a declaration that matched nothing must never silently do nothing.
#[test]
fn unmatched_forwarding_inputs_are_named() {
    let harness = varied_harness();
    let mut presentation = capture_for(&harness, &harness.render());
    presentation.unmatched_forwarding = vec!["nope.so".into()];
    let summary = render_snapshot_summary(&presentation);
    assert!(
        summary.contains("nope.so") && summary.contains("forwarding"),
        "unmatched forwarding inputs are named: {summary}"
    );
}

/// The inventory JSON twin of the unmatched-forwarding text line: a
/// declaration that matched nothing is machine-readable, omitted when
/// empty.
#[test]
fn unmatched_forwarding_inputs_are_serialized() {
    let harness = varied_harness();
    let mut presentation = capture_for(&harness, &harness.render());
    presentation.unmatched_forwarding = vec!["nope.so".into()];
    let out = crate::inventory::render_json_from_presentation(&presentation);
    assert_eq!(out["unmatched_forwarding"][0], "nope.so");
    presentation.unmatched_forwarding = Vec::new();
    let empty = crate::inventory::render_json_from_presentation(&presentation);
    assert!(
        empty.get("unmatched_forwarding").is_none(),
        "empty unmatched_forwarding is omitted"
    );
}

/// The inventory forwarding line states the counting rule honestly:
/// provider edges are the logical totals, self-answered layer entries
/// stay in the forwarding line, and multi-provider layer entries count
/// at each — not an exactness claim the code does not have.
#[test]
fn forwarding_entries_line_states_the_counting_rule() {
    let harness = varied_harness();
    let mut presentation = capture_for(&harness, &harness.render());
    for module in &mut presentation.modules {
        if module.admission == AdmissionState::Refused {
            module.admission = AdmissionState::Admitted;
        }
    }
    assert!(presentation.modules.len() >= 2);
    presentation.modules[0].paths = vec!["/opt/libforward.so".into()];
    presentation.modules[0].admission_class = Some("closure_array".into());
    presentation.modules[1].paths = vec!["/opt/libbackend.so".into()];
    presentation.modules[1].admission_class = Some("exact".into());
    let fwd_id = presentation.modules[0].id;
    let prov_id = presentation.modules[1].id;
    for edge in &mut presentation.edges {
        edge.entry_count = 0;
    }
    presentation
        .edges
        .iter_mut()
        .find(|edge| edge.module == fwd_id)
        .expect("a forwarding edge")
        .entry_count = 500;
    presentation
        .edges
        .iter_mut()
        .find(|edge| edge.module == prov_id)
        .expect("a provider edge")
        .entry_count = 744;
    let summary = render_snapshot_summary(&presentation);
    assert!(
        summary.contains(
            "Provider edges, plus the layer edges of callers that entered no watched provider, are the logical totals; \
             entries a layer answered itself appear only here, \
             and a layer entry that reaches several providers counts at each."
        ),
        "honest counting rule stated: {summary}"
    );
    assert!(
        !summary
            .contains("Each forwarding-layer entry is counted at the provider it forwards into"),
        "no exactness claim beyond the code: {summary}"
    );
    assert!(
        !summary.contains("Each contains one provider entry on the same thread"),
        "no structural nesting claim: {summary}"
    );
}

/// Two callers share a closure-array layer; only one also uses the
/// provider. The closure edge of the provider-active caller splits to
/// forwarding; the closure-only caller's edge stays logical.
#[test]
fn closure_only_caller_edges_stay_logical_beside_an_active_caller() {
    let harness = varied_harness();
    let mut presentation = capture_for(&harness, &harness.render());
    for module in &mut presentation.modules {
        if module.admission == AdmissionState::Refused {
            module.admission = AdmissionState::Admitted;
        }
    }
    assert!(
        presentation.modules.len() >= 2,
        "the twin needs two modules: {}",
        presentation.modules.len()
    );
    presentation.modules[0].paths = vec!["/opt/libforward.so".into()];
    presentation.modules[0].admission_class = Some("closure_array".into());
    presentation.modules[1].paths = vec!["/opt/libbackend.so".into()];
    presentation.modules[1].admission_class = Some("exact".into());
    let fwd_id = presentation.modules[0].id;
    let prov_id = presentation.modules[1].id;
    let mut callers: Vec<CallerId> = presentation
        .edges
        .iter()
        .filter(|edge| edge.module == fwd_id)
        .map(|edge| edge.caller)
        .collect();
    callers.sort();
    callers.dedup();
    assert!(
        callers.len() >= 2,
        "the twin needs two callers at the layer: {}",
        callers.len()
    );
    for edge in &mut presentation.edges {
        edge.entry_count = 0;
    }
    presentation
        .edges
        .iter_mut()
        .find(|edge| edge.module == fwd_id && edge.caller == callers[0])
        .expect("an active-caller forwarding edge")
        .entry_count = 500;
    presentation
        .edges
        .iter_mut()
        .find(|edge| edge.module == prov_id && edge.caller == callers[0])
        .expect("an active-caller provider edge")
        .entry_count = 744;
    presentation
        .edges
        .iter_mut()
        .find(|edge| edge.module == fwd_id && edge.caller == callers[1])
        .expect("a closure-only forwarding edge")
        .entry_count = 22;
    let summary = render_snapshot_summary(&presentation);
    assert!(
        summary.contains("Forwarding-layer entries counted separately"),
        "forwarding split stated in plain words: {summary}"
    );
    assert!(
        summary.contains("/opt/libforward.so") && summary.contains("500"),
        "forwarding layer shown per layer: {summary}"
    );
    // Concise groups edges per provider, so the layer's module line honestly
    // sums all 522 observed entries; the split itself lives in the
    // forwarding line, which must exclude the closure-only caller's 22.
    let forwarding_line = summary
        .lines()
        .find(|line| line.contains("Forwarding-layer entries counted separately"))
        .expect("forwarding line present");
    assert!(
        !forwarding_line.contains("522"),
        "the closure-only caller's entries are not in the forwarding line: {summary}"
    );
    let document = crate::inventory::render_json_from_presentation(&presentation);
    assert_eq!(document["layer_totals"]["logical_entries"], 766);
    assert_eq!(document["layer_totals"]["forwarding_entries"], 500);
}

/// Lone-layer inventory twin: every edge sits at closure-array modules,
/// so no caller has a provider edge and all entries stay logical.
#[test]
fn lone_forwarding_layer_edges_stay_logical() {
    let harness = varied_harness();
    let mut presentation = capture_for(&harness, &harness.render());
    assert!(
        presentation.modules.len() >= 2,
        "the twin needs two modules: {}",
        presentation.modules.len()
    );
    presentation.modules[0].paths = vec!["/opt/libforward.so".into()];
    presentation.modules[0].admission_class = Some("closure_array".into());
    presentation.modules[1].paths = vec!["/opt/libother.so".into()];
    presentation.modules[1].admission_class = Some("closure_array".into());
    let fwd_id = presentation.modules[0].id;
    for edge in &mut presentation.edges {
        edge.entry_count = 0;
    }
    presentation
        .edges
        .iter_mut()
        .find(|edge| edge.module == fwd_id)
        .expect("a forwarding edge")
        .entry_count = 22;
    let summary = render_snapshot_summary(&presentation);
    assert!(
        !summary.contains("Forwarding-layer entries counted separately"),
        "no forwarding line without a provider edge: {summary}"
    );
    let document = crate::inventory::render_json_from_presentation(&presentation);
    assert_eq!(document["layer_totals"]["logical_entries"], 22);
    assert_eq!(document["layer_totals"]["forwarding_entries"], 0);
}

/// P1 shape per caller (controller ruling): a caller with a refused
/// backend keeps its layer edges logical even beside an unrelated active
/// provider. A disclosed overcount (697) beats hiding the caller's calls.
#[test]
fn refused_backend_keeps_caller_layer_edges_logical() {
    let harness = varied_harness();
    let mut presentation = capture_for(&harness, &harness.render());
    let admitted: Vec<crate::discovery::caller_registry::ModuleId> = presentation
        .modules
        .iter()
        .filter(|module| module.admission == AdmissionState::Admitted)
        .map(|module| module.id)
        .collect();
    assert!(
        admitted.len() >= 2,
        "the twin needs two admitted modules: {}",
        admitted.len()
    );
    let refused_id = presentation
        .modules
        .iter()
        .find(|module| module.admission == AdmissionState::Refused)
        .expect("varied harness carries a refused module")
        .id;
    let fwd_id = admitted[0];
    let unrelated_id = admitted[1];
    for module in &mut presentation.modules {
        if module.id == fwd_id {
            module.paths = vec!["/opt/libforward.so".into()];
            module.admission_class = Some("closure_array".into());
        } else if module.id == unrelated_id {
            module.paths = vec!["/opt/libunrelated.so".into()];
            module.admission_class = Some("exact".into());
        } else if module.id == refused_id {
            module.paths = vec!["/opt/libbackend.so".into()];
            module.admission_class = Some("exact".into());
        }
    }
    let caller = presentation
        .edges
        .iter()
        .find(|edge| edge.module == refused_id)
        .expect("an edge to the refused backend")
        .caller;
    for edge in &mut presentation.edges {
        edge.entry_count = 0;
    }
    presentation
        .edges
        .iter_mut()
        .find(|edge| edge.module == fwd_id && edge.caller == caller)
        .expect("the refused caller's layer edge")
        .entry_count = 695;
    presentation
        .edges
        .iter_mut()
        .find(|edge| edge.module == unrelated_id && edge.caller == caller)
        .expect("the refused caller's unrelated provider edge")
        .entry_count = 2;
    let summary = render_snapshot_summary(&presentation);
    assert!(
        !summary.contains("Forwarding-layer entries counted separately"),
        "no forwarding line when the caller's backend is refused: {summary}"
    );
    let document = crate::inventory::render_json_from_presentation(&presentation);
    assert_eq!(
        document["layer_totals"]["logical_entries"], 697,
        "a refused backend keeps the layer logical: {summary}"
    );
    assert_eq!(document["layer_totals"]["forwarding_entries"], 0);
}

#[test]
fn f7_snapshot_high_cardinality_allocation_baseline() {
    // Exercise the real renderer with all 4096 edges/children, rather than
    // timing a toy index or accidentally measuring an empty selection.
    use crate::discovery::caller_registry::instance_input::{
        InstanceLifecycle, RegistryInstanceId,
    };
    let mut harness = harness();
    harness.stage_scale(&ScaleSpec {
        name: "f7-snapshot-scale",
        callers: 4096,
        modules: 4096,
        edges_per_caller: 1,
        endpoints_per_module: 1,
        first_pid: 100_000,
    });
    harness.commit();
    let mut presentation = Presentation::capture(harness.coordinator(), "f7", 100, 200, 1);
    for id in 0..4096 {
        // 17 is coprime to 4096: every physical edge gets exactly one
        // child, interleaved against the globally increasing instance IDs.
        let edge = &presentation.edges[(id * 17) % 4096];
        let instance = RegistryInstanceId::from_raw(id as u32);
        presentation.instances.push(InstanceView {
            id: instance,
            caller: edge.caller,
            module: edge.module,
            state: InstanceLifecycle::Observed,
            reason: None,
            first_seen_ns: 100,
            last_seen_ns: 200,
        });
        presentation.semantic_edges.push(InstanceSemanticView {
            instance,
            caller: edge.caller,
            module: edge.module,
            api_returns: Some(1),
            saturated: false,
            historical_only_returns: 0,
            semantics: EdgeSemanticsView {
                label: "unknown (no operation evidence)",
                mechanisms: Vec::new(),
                operations: None,
            },
            lossy: false,
            reasons: Vec::new(),
        });
    }
    assert_eq!(presentation.edges.len(), 4096);
    assert_eq!(presentation.instances.len(), 4096);
    assert_eq!(presentation.semantic_edges.len(), 4096);
    presentation.render_index =
        PresentationRenderIndex::build(&presentation.instances, &presentation.semantic_edges);
    let (snapshot, allocations, bytes) = crate::test_alloc::count_allocs_during(|| {
        render_snapshot_with_verbosity(&presentation, crate::cli::TextVerbosity::Verbose)
    });
    assert_eq!(
        snapshot
            .lines()
            .filter(|line| line.starts_with("edge "))
            .count(),
        4096
    );
    assert_eq!(
        snapshot
            .lines()
            .filter(|line| line.starts_with("  instance "))
            .count(),
        4096
    );
    assert!(allocations > 0);
    assert!(bytes >= snapshot.len());
    eprintln!(
        "F7 snapshot baseline: edges=4096 children=4096 allocations={allocations} requested_bytes={bytes} output_bytes={}",
        snapshot.len(),
    );
}

#[test]
fn quiet_summary_omits_gap_lines_while_json_keeps_every_gap() {
    // JSON completeness: the concise quiet head drops every `gap [..]`
    // detail line, but the JSON document still carries each retained
    // gap with its exact subject, reason and budget, and the coverage
    // count line agrees with the JSON array length.
    let (mut harness, _caller) = single_caller_harness("present-quiet-json-gaps", 1);
    for (subject, budget) in [
        ("quiet coverage gap", None),
        (
            "quiet budget gap",
            Some(crate::discovery::caller_registry::BudgetRefusal {
                resource: "callers",
                limit: 1,
                requested: 2,
            }),
        ),
    ] {
        harness
            .coordinator_mut()
            .registry_mut()
            .record_gap(RegistryGap {
                caller: None,
                module: None,
                pid: Some(4242),
                subject: subject.into(),
                reason: format!("{subject} reason"),
                budget,
                units: None,
            });
    }
    harness.commit();
    let document = harness.render();
    let presentation = capture_for(&harness, &document);
    assert_eq!(presentation.gaps.len(), 2, "two retained gaps");
    let summary = render_snapshot_summary(&presentation);
    assert!(
        !summary.lines().any(|line| line.starts_with("gap [")),
        "the concise head carries no gap lines:\n{summary}"
    );
    let json = crate::inventory::render_json_from_presentation(&presentation);
    let gaps = json["gaps"].as_array().expect("the JSON gaps array");
    assert_eq!(gaps.len(), 2, "JSON keeps every gap: {json}");
    for view in &presentation.gaps {
        let row = gaps
            .iter()
            .find(|row| row["subject"].as_str() == Some(view.subject.as_str()))
            .unwrap_or_else(|| panic!("missing JSON gap for {}: {json}", view.subject));
        assert_eq!(row["reason"].as_str(), Some(view.reason.as_str()));
        match &view.budget {
            None => assert!(row["budget"].is_null(), "{row}"),
            Some(refusal) => {
                assert_eq!(row["budget"]["resource"].as_str(), Some(refusal.resource));
                assert_eq!(
                    row["budget"]["limit"].as_u64(),
                    Some(refusal.limit as u64),
                    "{row}"
                );
                assert_eq!(
                    row["budget"]["requested"].as_u64(),
                    Some(refusal.requested as u64),
                    "{row}"
                );
            }
        }
    }
    let coverage = summary
        .lines()
        .find(|line| line.starts_with("coverage: "))
        .expect("the quiet head keeps its coverage line");
    assert!(
        coverage.contains("2 gaps"),
        "the count line agrees with JSON: {coverage}"
    );
}

#[test]
fn partial_results_with_gaps_exit_zero_while_a_failed_sink_exits_one() {
    // CLI exit codes: named gaps are partial results, not failures.
    // The same gap-bearing report exits 0 when every sink lands, and
    // 1 only when a sink fails.
    struct FailingStdout;
    impl std::io::Write for FailingStdout {
        fn write(&mut self, _: &[u8]) -> std::io::Result<usize> {
            Err(std::io::Error::new(
                std::io::ErrorKind::BrokenPipe,
                "injected stdout failure",
            ))
        }
        fn flush(&mut self) -> std::io::Result<()> {
            Ok(())
        }
    }
    let (mut harness, _caller) = single_caller_harness("present-partial-exit", 1);
    harness
        .coordinator_mut()
        .registry_mut()
        .record_gap(RegistryGap {
            caller: None,
            module: None,
            pid: Some(4242),
            subject: "partial coverage gap".into(),
            reason: "partial coverage gap reason".into(),
            budget: None,
            units: None,
        });
    harness.commit();
    let document = harness.render();
    let presentation = capture_for(&harness, &document);
    assert_eq!(presentation.gaps.len(), 1, "one retained gap");
    let mut stdout = Vec::new();
    let ok = crate::inventory::finish_output(
        None,
        &mut crate::inventory::EventLogState::new(None),
        &mut crate::inventory::StreamState::new(),
        &presentation,
        true,
        false,
        &mut crate::inventory_output::WriterStdout(&mut stdout),
        None,
        None,
    );
    assert_eq!(ok.exit_code(), 0, "partial results exit 0");
    assert!(!stdout.is_empty(), "the report actually landed");
    let mut failed_stdout = FailingStdout;
    let failed = crate::inventory::finish_output(
        None,
        &mut crate::inventory::EventLogState::new(None),
        &mut crate::inventory::StreamState::new(),
        &presentation,
        true,
        false,
        &mut crate::inventory_output::WriterStdout(&mut failed_stdout),
        None,
        None,
    );
    assert_eq!(failed.exit_code(), 1, "a failed sink exits 1");
    assert!(
        failed.failures().iter().any(|line| line.contains("stdout")),
        "the failure names its sink: {:?}",
        failed.failures()
    );
}

#[test]
fn flagged_unregistered_mechanism_renders_row_without_name() {
    // Round-2 P2-b: a Detailed unregistered id (VALUE +
    // MECHANISM_UNREGISTERED) admitted by the edge renders an S1
    // mechanism row keyed by the raw id with no name; the inventory
    // JSON layer maps `None` to `null` (`mechanisms_json`).
    use crate::semantics_edge::{EdgeSemantics, SemanticCall};
    use p11scope_ebpf_common::capture;
    let mut edge = EdgeSemantics::default();
    edge.observe(&SemanticCall {
        function: "C_SignInit".into(),
        session: 7,
        mechanism: 0xCE53_43A9,
        capture: capture::MECHANISM_VALUE
            | capture::MECHANISM_UNREGISTERED
            | capture::OUTPUT_NON_NULL,
        ts_ns: 100,
        ..SemanticCall::default()
    });
    let view = super::semantics_view(Some(&edge), false);
    assert_eq!(view.mechanisms.len(), 1);
    let row = &view.mechanisms[0];
    assert_eq!(row.id, 0xCE53_43A9);
    assert_eq!(row.name, None);
    assert_eq!((row.calls, row.errors), (1, 0));
}

/// Observe one vendor mechanism id through the edge and return its
/// inventory row name. The `C_SignInit` carrier is incidental (an
/// admission vehicle); the row name depends only on the id resolving
/// through the display-only vendor table.
fn vendor_row_name(id: u64) -> Option<&'static str> {
    use crate::semantics_edge::{EdgeSemantics, SemanticCall};
    use p11scope_ebpf_common::capture;
    let mut edge = EdgeSemantics::default();
    edge.observe(&SemanticCall {
        function: "C_SignInit".into(),
        session: 7,
        mechanism: id,
        capture: capture::MECHANISM_VALUE | capture::OUTPUT_NON_NULL,
        ts_ns: 100,
        ..SemanticCall::default()
    });
    let view = super::semantics_view(Some(&edge), false);
    assert_eq!(view.mechanisms.len(), 1);
    let row = &view.mechanisms[0];
    assert_eq!(row.id, id);
    assert_eq!((row.calls, row.errors), (1, 0));
    row.name
}

#[test]
fn nss_mechanism_row_carries_vendor_name() {
    assert_eq!(
        vendor_row_name(0xCE53_437F),
        Some("CKM_NSS_ECDHE_NO_PAIRWISE_CHECK_KEY_PAIR_GEN")
    );
}

#[test]
fn cloudhsm_mechanism_row_carries_vendor_name() {
    assert_eq!(vendor_row_name(0x8000_1087), Some("CKM_CLOUDHSM_AES_GCM"));
}

#[test]
fn yubico_mechanism_row_carries_vendor_name() {
    assert_eq!(
        vendor_row_name(0xD955_4204),
        Some("CKM_YUBICO_AES_CCM_WRAP")
    );
}

#[test]
fn luna_mechanism_row_carries_vendor_name() {
    assert_eq!(vendor_row_name(0x8000_0A02), Some("CKM_NIST_PRF_KDF"));
}

/// CLI-1: the concise snapshot keeps the summary head, the limits
/// line and the `-v` hint; the `Details:` tail is verbose-only.
#[test]
fn concise_snapshot_keeps_head_limits_and_hint() {
    let harness = varied_harness();
    let presentation = Presentation::capture(harness.coordinator(), "workload", 1, 2, 1);
    let out = render_snapshot_with_verbosity(&presentation, crate::cli::TextVerbosity::Concise);
    assert!(out.contains("inventory workload ("), "{out}");
    assert!(out.contains("coverage: "), "{out}");
    assert!(out.contains("key operations: "), "{out}");
    assert!(out.contains("limits:"), "{out}");
    assert!(out.contains("Full budget detail: -v or --json."), "{out}");
    assert!(!out.contains("budgets:"), "{out}");
    assert!(!out.contains("Details:"), "{out}");
    assert!(!out.contains("gap ["), "{out}");
    assert!(out.contains(crate::cli::VERBOSE_HINT), "{out}");
}

/// v0.8.0: retired rows left the caller list after they were rendered;
/// the default headline still accounts for them in plain words,
/// split by whether they carried attributed calls.
#[test]
fn concise_snapshot_names_callers_retired_without_calls() {
    let harness = varied_harness();
    let mut presentation = Presentation::capture(harness.coordinator(), "workload", 1, 2, 1);
    presentation.budgets.callers_retired = 7;
    let out = render_snapshot_with_verbosity(&presentation, crate::cli::TextVerbosity::Concise);
    assert!(
        out.lines()
            .any(|line| line == "7 exited without attributed calls"),
        "{out}"
    );
    assert!(
        !out.lines().any(|line| line.contains("folded with")),
        "no with-calls line without folded calls: {out}"
    );
}

/// v0.8.0: callers folded with attributed calls name their folded
/// entry total on the headline; the without-calls line counts only
/// the remainder.
#[test]
fn concise_snapshot_names_folded_callers_with_calls() {
    let harness = varied_harness();
    let mut presentation = Presentation::capture(harness.coordinator(), "workload", 1, 2, 1);
    presentation.budgets.callers_retired = 7;
    presentation.budgets.callers_retired_with_calls = 5;
    presentation.budgets.edges_folded_entries = 144;
    let out = render_snapshot_with_verbosity(&presentation, crate::cli::TextVerbosity::Concise);
    assert!(
        out.lines()
            .any(|line| line == "2 exited without attributed calls"),
        "{out}"
    );
    assert!(
        out.lines()
            .any(|line| line == "5 departed callers folded with 144 calls"),
        "{out}"
    );
}

/// Folded modules stay visible in concise text: every module with a
/// departed aggregate gets its own summary line with counts and the
/// folded caller paths, and the empty-view absence line never prints
/// while folded associations exist.
#[test]
fn concise_snapshot_names_folded_modules_and_gates_the_absence_line() {
    let harness = varied_harness();
    let mut presentation = Presentation::capture(harness.coordinator(), "workload", 1, 2, 1);
    assert!(
        !presentation.modules.is_empty(),
        "fixture must map a module"
    );
    let module = presentation.modules[0].id;
    let name = module_display_name(&presentation, module);
    let mut departed = DepartedUse {
        callers: 2,
        edges: 3,
        entries: 9,
        identities_dropped: 3,
        ..Default::default()
    };
    for (slot, caller) in [4242u32, 4243].into_iter().enumerate() {
        let id = CallerId(caller);
        departed.identities.insert(
            id,
            DepartedIdentity {
                caller: id,
                pid: caller,
                start_time: Some(1000),
                incarnation: 0,
                exe: Some(ExeIdentity {
                    dev: 1,
                    ino: 100 + slot as u64,
                    mtime_secs: 10,
                    mtime_nanos: 0,
                    path: Some(format!("/bin/driver-{slot}")),
                }),
                authority: ImageAuthority::ScanPinned,
                lifecycle: CallerLifecycle::Exited,
                lifecycle_reason: Some("process exited (pid names no live process)".to_string()),
                first_seen_ns: 110,
                last_seen_ns: 190,
                exec_observed: true,
                metadata_status: None,
            },
        );
    }
    presentation.modules[0].departed_use = Some(departed);
    // Every live row folded: no edges left, but the module's folded
    // associations stay on the view.
    presentation.edges.clear();
    let out = render_snapshot_with_verbosity(&presentation, crate::cli::TextVerbosity::Concise);
    let line = out
        .lines()
        .find(|line| line.starts_with(&format!("{name}:")))
        .unwrap_or_else(|| panic!("concise names the folded module: {out}"));
    assert!(
        line.contains("2 departed callers")
            && line.contains("9 entries")
            && line.contains("3 edges"),
        "the folded line carries exact counts: {line}"
    );
    assert!(
        line.contains("driver-0") && line.contains("driver-1"),
        "the folded line names the folded caller paths: {line}"
    );
    assert!(
        line.contains("+3 identities past the bound"),
        "the folded line names the dropped identities: {line}"
    );
    assert!(
        !out.contains("No application/module associations observed"),
        "no absence line while folded associations exist: {out}"
    );
    // Mixed view: live edges keep their grouped line beside the
    // folded one.
    let mut mixed = Presentation::capture(harness.coordinator(), "workload", 1, 2, 1);
    assert!(!mixed.edges.is_empty(), "fixture must hold live edges");
    mixed.modules[0].departed_use = presentation.modules[0].departed_use.clone();
    let name = module_display_name(&mixed, mixed.modules[0].id);
    let out = render_snapshot_with_verbosity(&mixed, crate::cli::TextVerbosity::Concise);
    assert!(
        out.lines()
            .any(|line| line.starts_with(&format!("{name}:")) && line.contains("mapped by")),
        "the live grouped line stays: {out}"
    );
    assert!(
        out.lines()
            .any(|line| line.starts_with(&format!("{name}:")) && line.contains("departed")),
        "the folded line joins it: {out}"
    );
}

/// F1: the concise snapshot groups gap reasons with counts, so a
/// partial result names WHY (two distinct reasons both appear);
/// per-gap `gap [` lines stay verbose-only.
#[test]
fn concise_snapshot_groups_gap_reasons_with_counts() {
    let harness = varied_harness();
    let mut presentation = Presentation::capture(harness.coordinator(), "workload", 1, 2, 1);
    presentation.gaps.clear();
    presentation.gaps_suppressed = 0;
    presentation.gaps.push(GapView {
        caller: None,
        module: None,
        pid: None,
        subject: "Joint key operations unavailable; retained S1".into(),
        reason: "joint_birth_unoffered".into(),
        budget: None,
        repeats: 1,
    });
    presentation.gaps.push(GapView {
        caller: None,
        module: None,
        pid: None,
        subject: "fixture scope".into(),
        reason: "fixture reason".into(),
        budget: None,
        repeats: 1,
    });
    let out = render_snapshot_with_verbosity(&presentation, crate::cli::TextVerbosity::Concise);
    assert!(out.contains("coverage: partial"), "{out}");
    // Both plain reasons appear with counts; no per-gap flood.
    assert!(
        out.contains("no key session was offered to track"),
        "first gap reason missing: {out}"
    );
    assert!(
        out.contains("fixture reason"),
        "second gap reason missing: {out}"
    );
    assert!(!out.contains("gap ["), "{out}");
    let verbose = render_snapshot_with_verbosity(&presentation, crate::cli::TextVerbosity::Verbose);
    assert!(verbose.contains("gap ["), "{verbose}");
}

/// Concise inventory names missed short-lived processes with a pointer
/// to the right mode, not just "activity unknown" on the edges.
#[test]
fn concise_inventory_points_short_lived_misses_to_run() {
    let harness = varied_harness();
    let mut presentation = Presentation::capture(harness.coordinator(), "workload", 1, 2, 1);
    presentation.gaps.clear();
    presentation.gaps_suppressed = 0;
    presentation.gaps.push(GapView {
        caller: None,
        module: None,
        pid: None,
        subject: crate::discovery::engine::inventory_coordinator::SHORT_LIVED_NEVER_SCANNED_SUBJECT
            .into(),
        reason: crate::discovery::engine::inventory_coordinator::short_lived_never_scanned_reason(
            54, 0,
        ),
        budget: None,
        repeats: 1,
    });
    let out = render_snapshot_with_verbosity(&presentation, crate::cli::TextVerbosity::Concise);
    assert!(
        out.contains("54 short-lived process(es)"),
        "concise names the missed count: {out}"
    );
    assert!(
        out.contains("p11scope run"),
        "concise points to the one-shot mode: {out}"
    );
}

/// Concise inventory must not report "0 refused" without saying how
/// many endpoints were still deferred at stop: one plain line with
/// the summed stop-summary total and the lower-bounds caveat.
/// Per-receipt rows and finished-late modules contribute nothing.
#[test]
fn concise_inventory_names_deferred_at_stop_total() {
    let harness = varied_harness();
    let mut presentation = Presentation::capture(harness.coordinator(), "workload", 1, 2, 1);
    presentation.gaps.clear();
    presentation.gaps_suppressed = 0;
    for reason in [
        "attach unfinished at stop: 6734 endpoint(s) deferred over 4 passes (6734 still \
         deferred at stop); counted uses are lower bounds",
        "attach unfinished at stop: 5966 endpoint(s) deferred over 4 passes (1383 attached by \
         stop; 4583 still deferred at stop); counted uses are lower bounds",
        "attach finished late: 153 endpoint(s) deferred over 1 pass (all attached by stop); \
         counted uses are lower bounds",
        "6734 endpoint(s) still deferred when the receipt closed; counted uses are lower bounds",
    ] {
        presentation.gaps.push(GapView {
            caller: None,
            module: None,
            pid: None,
            subject: crate::discovery::engine::inventory_coordinator::DEFERRED_ATTACH_SUBJECT
                .into(),
            reason: reason.into(),
            budget: None,
            repeats: 1,
        });
    }
    let out = render_snapshot_with_verbosity(&presentation, crate::cli::TextVerbosity::Concise);
    assert!(
        out.contains("11317 endpoints still deferred at stop; counted uses are lower bounds."),
        "concise totals the stop-summary deferrals: {out}"
    );
}
