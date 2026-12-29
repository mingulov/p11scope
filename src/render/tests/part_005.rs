/// The loader carve forgives only scan-dependent parts (hits and
/// initial-set timing/capture) for proven pure-prearm modules;
/// non-scan loader evidence failures always gate.
#[test]
fn module_only_loader_carve_forgives_only_scan_dependent_parts() {
    let scan_incomplete = |ev: &mut Evidence| {
        ev.loader_discovery.hits = 5;
        ev.loader_discovery.initial_set_capture.none = 1;
        ev.loader_discovery.initial_set_timing.unproven = 1;
    };
    let mut ev = module_only_proved_evidence();
    scan_incomplete(&mut ev);
    ev.verdict();
    assert_eq!(ev.completeness, "COMPLETE", "proved forgives scan parts");
    // Unproved on the record itself (no assembled empty windows):
    // the loader carve closes even with no gap row filed.
    let mut ev = module_only_proved_evidence();
    ev.discovery.modules[0].unobserved_windows = None;
    scan_incomplete(&mut ev);
    ev.verdict();
    assert_eq!(ev.completeness, "PARTIAL", "unproved windows un-prove");
    assert!(
        ev.gap_classes
            .observation
            .causes
            .contains(&"loader_discovery"),
        "unproved: loader cause present: {:?}",
        ev.gap_classes.observation.causes
    );
    // A filed gap row beside a proved record gates via
    // `modules_skipped` itself; the loader carve reads the
    // record's proof, so no loader cause joins it.
    let mut ev = module_only_proved_evidence();
    ev.discovery.modules_skipped.push(SkippedOut {
        name: "/opt/p11.so".into(),
        reason: crate::discovery::engine::module_only::MODULE_ONLY_UNPROVEN_REASON.into(),
    });
    scan_incomplete(&mut ev);
    ev.verdict();
    assert_eq!(ev.completeness, "PARTIAL", "the filed gap still gates");
    assert!(
        !ev.gap_classes
            .observation
            .causes
            .contains(&"loader_discovery"),
        "proved record: no loader cause: {:?}",
        ev.gap_classes.observation.causes
    );
    let mut failures: Vec<fn(&mut Evidence)> = vec![
        |e: &mut Evidence| e.loader_discovery.state_read_failures = 1,
        |e: &mut Evidence| e.loader_discovery.strategies.unavailable = 1,
        |e: &mut Evidence| e.loader_discovery.strategies.dlopen_return = 1,
    ];
    for fail in failures.drain(..) {
        let mut ev = module_only_proved_evidence();
        scan_incomplete(&mut ev);
        fail(&mut ev);
        ev.verdict();
        assert_eq!(ev.completeness, "PARTIAL", "loader evidence still gates");
        assert!(
            ev.gap_classes
                .observation
                .causes
                .contains(&"loader_discovery")
        );
    }
    let mut ev = evidence();
    ev.discovery.modules = vec![discovered_fixture()];
    ev.discovery.discovery_mode = Some("module-only".to_string());
    scan_incomplete(&mut ev);
    ev.verdict();
    assert_eq!(ev.completeness, "PARTIAL", "scan-sourced never forgives");
    let mut ev = module_only_proved_evidence();
    ev.discovery.modules.push(discovered_fixture());
    scan_incomplete(&mut ev);
    ev.verdict();
    assert_eq!(ev.completeness, "PARTIAL", "a non-prearm module blocks");
    let mut ev = module_only_proved_evidence();
    ev.discovery.discovery_mode = None;
    scan_incomplete(&mut ev);
    ev.verdict();
    assert_eq!(ev.completeness, "PARTIAL", "no mode, no carve");
}
#[test]
fn manifest_object_fallback_renders_exact_bounded_path_free_partial_evidence() {
    let mut ev = evidence();
    ev.discovery.uncorroborated = 1;
    ev.discovery.manifest_object_fallbacks = vec![ManifestObjectFallback {
        manifest: 2,
        object: 7,
        reason: "identity_mismatch",
        replacement: ManifestReplacement {
            dev: (8, 1),
            ino: 19,
            sha256: "ab".repeat(32),
        },
    }];
    ev.verdict();
    let profile = profile_json(
        &reports_fixture(),
        VersionedEvidence::wrap(&ev),
        &state_fixture(),
        &capture_fixture(),
        false,
    );
    assert_eq!(profile["evidence"]["completeness"], "PARTIAL");
    assert_eq!(
        profile["evidence"]["manifest_object_fallbacks"],
        serde_json::json!([{
            "manifest": 2,
            "object": 7,
            "reason": "identity_mismatch",
            "replacement": {
                "dev": [8, 1],
                "ino": 19,
                "sha256": "ab".repeat(32),
            },
        }])
    );
    let rendered = profile.to_string();
    assert!(!rendered.contains("/private/"));
    assert!(!rendered.contains("\"pid\":"));
}
#[test]
fn p2_bracket_refusals_remain_distinct_finite_partial_evidence() {
    let mut ev = evidence();
    let reasons = [
        crate::discovery::scan::MAPPING_CHANGED_REASON,
        "memory scan refused: final mapping validation unavailable: PRIVATE_DETAIL",
    ];
    ev.skipped = reasons
        .iter()
        .map(|reason| {
            capture_skipped_out(&crate::discovery::scan::Skipped {
                subject: "/PRIVATE_PROVIDER_PATH".into(),
                reason: (*reason).into(),
            })
        })
        .collect();
    ev.verdict();
    assert_eq!(ev.completeness, "PARTIAL");
    for document in [
        profile_json(
            &reports_fixture(),
            VersionedEvidence::wrap(&ev),
            &state_fixture(),
            &capture_fixture(),
            false,
        ),
        json(&reports_fixture(), &ev, &capture_fixture(), false),
    ] {
        assert_eq!(document["evidence"]["completeness"], "PARTIAL");
        assert_eq!(
            document["evidence"]["skipped"],
            serde_json::json!([
                {"name":"discovery subject","reason":"discovery unavailable"},
                {"name":"discovery subject","reason":"discovery unavailable"}
            ])
        );
        assert!(!document.to_string().contains("PRIVATE_"));
    }
}
#[test]
fn bounded_decode_omissions_render_finite_partial_evidence() {
    use crate::discovery::scan::{Skipped, WORK_CEILING_REASON};
    let reasons = [
        (
            "capture table decode ceiling reached (512 candidates, 53248 entries); remaining \
             table data was not decoded",
            "discovery unavailable",
        ),
        (
            "capture interface decode ceiling reached (512 records); remaining interface data \
             was not decoded",
            "discovery unavailable",
        ),
        // The work ceiling folds to its own finite reason; the
        // decode ceilings stay generic.
        (WORK_CEILING_REASON, "scan budget exhausted"),
    ];
    for (reason, public) in reasons {
        let mut ev = evidence();
        ev.skipped = vec![capture_skipped_out(&Skipped {
            subject: "/private/provider.so".into(),
            reason: reason.into(),
        })];
        ev.verdict();
        assert_eq!(ev.completeness, "PARTIAL");
        let profile = profile_json(
            &reports_fixture(),
            VersionedEvidence::wrap(&ev),
            &state_fixture(),
            &capture_fixture(),
            false,
        );
        assert_eq!(profile["evidence"]["completeness"], "PARTIAL");
        assert_eq!(
            profile["evidence"]["skipped"][0],
            serde_json::json!({
                "name": "discovery subject",
                "reason": public,
            })
        );
        assert!(!profile.to_string().contains("/private/provider.so"));
    }
}
#[test]
fn v3_json_publishes_modules_and_per_function_module_identity() {
    let v = profile_json(
        &reports_fixture(),
        VersionedEvidence::wrap(&evidence()),
        &state_fixture(),
        &capture_fixture(),
        false,
    );
    assert_eq!(v["schema"], "p11scope/observed-profile/v3");
    assert_eq!(v["capture"]["modules"][0]["path"], "/opt/p11.so");
    assert_eq!(
        v["capture"]["modules"][0]["sha256"].as_str().unwrap().len(),
        64
    );
    assert!(
        v["capture"]["module"].is_null(),
        "v1's singular field is gone"
    );
    assert_eq!(v["evidence"]["authority"], "hash-pinned");
    assert_eq!(v["evidence"]["discovery"][0]["sources"][0], "scan");
    assert_eq!(v["functions"][0]["module"]["ino"], 11);
    assert_eq!(
        v["functions"][0]["module"]["dev"],
        serde_json::json!([8, 1])
    );
    assert_eq!(v["functions"][0]["module_ambiguous"], false);
}
/// A target two modules both hand out is counted, never attributed: guessing
/// an owner would attribute one provider's calls to another.
#[test]
fn an_ambiguous_slot_is_counted_but_never_attributed_to_a_module() {
    let mut report = report("C_Sign", 3, 0, false);
    report.module = None;
    report.module_ambiguous = true;
    let mut ev = evidence();
    ev.discovery.module_ambiguous = 1;
    ev.verdict();
    let v = profile_json(
        &[report],
        VersionedEvidence::wrap(&ev),
        &state_fixture(),
        &capture_fixture(),
        false,
    );
    assert_eq!(v["functions"][0]["module"], serde_json::Value::Null);
    assert_eq!(v["functions"][0]["module_ambiguous"], true);
    assert_eq!(v["functions"][0]["calls"], 3);
    assert_eq!(v["evidence"]["module_ambiguous"], 1);
    assert_eq!(v["evidence"]["completeness"], "PARTIAL");
}
#[test]
fn unknown_rows_carry_reasons_and_named_rows_omit_them() {
    // Unknown stays unknown only with a named reason; named rows omit
    // the key (absent, never null or empty).
    let mut unknown = report("unknown", 3, 0, false);
    unknown.unnamed_reasons = vec!["heuristic_table".into()];
    let named = report("C_Sign", 5, 0, false);
    let v = profile_json(
        &[unknown, named],
        VersionedEvidence::wrap(&evidence()),
        &state_fixture(),
        &capture_fixture(),
        false,
    );
    assert_eq!(
        v["functions"][0]["unnamed_reasons"],
        serde_json::json!(["heuristic_table"])
    );
    assert!(
        v["functions"][1].get("unnamed_reasons").is_none(),
        "named rows omit the key: {}",
        v["functions"][1]
    );
}
#[test]
fn retire_rename_cycles_keep_reasons_on_unknown_rows_only() {
    // Extend surgery can leave a retired unknown slot and a fresh
    // named slot sharing one AttachKey: retire drops the key from
    // the attach index while the slot keeps rendering, and a
    // reappearing key with different names takes a fresh slot (no
    // revivable clearance, names differ). The mirror happens when
    // the same key later reappears unknown: a retired named hole
    // beside an active unknown row. Reasons live in a per-key map,
    // so the lookup must gate on each slot's own names: unknown
    // rows carry `unnamed_reasons`, named rows omit it. Both
    // shapes and both directions are asserted at the rendered
    // JSON seam.
    use crate::discovery::identity::PinnedObjectId;
    use crate::plan::{AttachKey, AttachPlan, ModuleSummary, SelectionTableTarget};
    use scopekit_procfs::maps::{Device, ObjectKey};
    let object = PinnedObjectId(7);
    let module = || ModuleSummary {
        id: ModuleId(0),
        object,
        key: ObjectKey {
            device: Device { major: 8, minor: 1 },
            inode: 7,
        },
        path: "/opt/module7.so".into(),
        tables: vec![],
        interfaces: 0,
        source: "manifest",
        corroborated: false,
        skipped: vec![],
        admission_class: None,
    };
    let candidate = |name: &'static str, file_offset: u64| {
        let mut plan = AttachPlan::from_slots(vec![]);
        plan.modules = vec![module()];
        let allocated = plan.clone();
        plan.add_selection_table(
            &allocated,
            ModuleId(0),
            [SelectionTableTarget::provider_local(
                object,
                "/proc/self/fd/7".into(),
                file_offset,
                name,
            )],
        )
        .unwrap();
        plan
    };
    let mut plan = candidate("unknown", 0x10);
    plan.extend_exact(candidate("unknown", 0x20)).unwrap();
    plan.extend_exact(candidate("C_Login", 0x10)).unwrap();
    plan.extend_exact(candidate("unknown", 0x20)).unwrap();
    plan.extend_exact(candidate("unknown", 0x10)).unwrap();
    assert_eq!(plan.slots.len(), 5);
    let (retired, fresh) = (&plan.slots[0], &plan.slots[2]);
    assert_eq!(retired.names, ["unknown"]);
    assert_eq!(fresh.names, ["C_Login"]);
    assert_eq!(AttachKey::of(retired), AttachKey::of(fresh));
    assert!(!plan.is_active(0));
    assert_eq!(
        plan.unnamed_reasons_of(retired),
        ["selection_without_standard_proof"]
    );
    assert!(
        plan.unnamed_reasons_of(fresh).is_empty(),
        "a named slot carries no reason even with an unknown same-key sibling"
    );
    let (retired_named, fresh_unknown) = (&plan.slots[2], &plan.slots[4]);
    assert_eq!(retired_named.names, ["C_Login"]);
    assert_eq!(fresh_unknown.names, ["unknown"]);
    assert_eq!(AttachKey::of(retired_named), AttachKey::of(fresh_unknown));
    assert!(!plan.is_active(2));
    assert!(plan.is_active(4));
    assert_eq!(
        plan.unnamed_reasons_of(fresh_unknown),
        ["selection_without_standard_proof"]
    );
    assert!(
        plan.unnamed_reasons_of(retired_named).is_empty(),
        "a retired named hole reads no reason from its unknown same-key successor"
    );
    // Render level: the rows map names and reasons exactly like
    // the production SlotReport builders (metrics::slot_report and
    // the counter projection), which both delegate to
    // `unnamed_reasons_of` with no further gating.
    let row = |slot: &crate::plan::Slot| {
        let mut out = report(&slot.names.join("|"), 0, 0, slot.names.len() > 1);
        out.names = slot.names.clone();
        out.file_offset = slot.file_offset;
        out.unnamed_reasons = plan
            .unnamed_reasons_of(slot)
            .into_iter()
            .map(str::to_string)
            .collect();
        out
    };
    let v = profile_json(
        &[
            row(retired),
            row(fresh),
            row(fresh_unknown),
            row(retired_named),
        ],
        VersionedEvidence::wrap(&evidence()),
        &state_fixture(),
        &capture_fixture(),
        false,
    );
    assert_eq!(
        v["functions"][0]["unnamed_reasons"],
        serde_json::json!(["selection_without_standard_proof"])
    );
    assert!(
        v["functions"][1].get("unnamed_reasons").is_none(),
        "named row omits the key: {}",
        v["functions"][1]
    );
    assert_eq!(
        v["functions"][2]["unnamed_reasons"],
        serde_json::json!(["selection_without_standard_proof"])
    );
    assert!(
        v["functions"][3].get("unnamed_reasons").is_none(),
        "retired named row omits the key: {}",
        v["functions"][3]
    );
}
#[test]
fn interface_name_bytes_never_reach_capture_output() {
    // inspect may show names; capture output may not (spec §4.3, allowlist v1).
    // The count is the evidence; the bytes came out of a provider's memory.
    // Both places a name could reach the document are exercised: the
    // per-module discovery record, and the surface label a `--manifest`
    // interface produces — built here by the real labelling function, so
    // this fails if either starts carrying the recorded name.
    let mut ev = evidence();
    ev.discovery.modules[0].interfaces = 3;
    ev.surfaces.push(crate::plan::SurfaceSummary {
        source: crate::plan::source_label(
            &p11scope_manifest::manifest::SurfaceSource::Interface {
                index: 0,
                raw_name_hex: Some("504b4353203131".into()),
                name_lossy: Some("PKCS 11".into()),
                name_error: None,
                flags: 1,
                classification:
                    p11scope_manifest::manifest::InterfaceClassification::ExactStandard,
            },
        ),
        walk: "full".into(),
        acquisition: "ok".into(),
        functions: 92,
    });
    ev.verdict();
    let v = profile_json(
        &reports_fixture(),
        VersionedEvidence::wrap(&ev),
        &state_fixture(),
        &capture_fixture(),
        false,
    );
    let text = serde_json::to_string(&v).unwrap();
    assert!(
        !text.contains("PKCS 11"),
        "interface names must not be rendered in capture output: {text}"
    );
    assert_eq!(v["evidence"]["discovery"][0]["interfaces"], 3);
}
/// The copy-up layer marker travels only on the lower file's module
/// row: ordinary rows keep their exact key set, and the marked row
/// carries the finite `pre_copy_up` value.
#[test]
fn module_layer_serializes_only_on_pre_copy_up_rows() {
    let plain = discovered_fixture();
    let value = serde_json::to_value(&plain).unwrap();
    assert!(
        value.get("layer").is_none(),
        "ordinary rows carry no layer key: {value}"
    );
    let mut marked = plain;
    marked.layer = Some(ModuleLayer::PreCopyUp);
    let value = serde_json::to_value(&marked).unwrap();
    assert_eq!(value["layer"], "pre_copy_up", "{value}");
}
/// A container changed the time of a library: two files with one path, number
/// and digest. The counts of each can be told apart in the document.
#[test]
fn function_counts_name_the_changed_copy() {
    let before = discovered_fixture();
    let mut copy = discovered_fixture();
    copy.id = ModuleId(before.id.0 + 1);
    copy.layer = Some(ModuleLayer::ChangedCopy);
    let mut calls = [
        report("C_Sign", 65, 0, false),
        report("C_Sign", 26, 0, false),
    ];
    calls[0].module = Some(before.id);
    calls[1].module = Some(copy.id);
    let rows = functions_out(&calls, &[before, copy], false);
    let rows = serde_json::to_value(&rows).unwrap();
    assert_eq!(rows[0]["module"].get("layer"), None, "{rows}");
    assert_eq!(rows[1]["module"]["layer"], "changed_copy", "{rows}");
    assert_eq!(rows[0]["module"]["ino"], rows[1]["module"]["ino"]);
}
/// Under `-v`, function rows attributed to the lower file's module
/// carry "(file before copy-up)" so two rows sharing one merge path
/// stay distinguishable; concise shows the same counts unmarked.
#[test]
fn verbose_frame_marks_file_before_copy_up_rows() {
    let mut upper = discovered_fixture();
    upper.id = ModuleId(0);
    let mut lower = discovered_fixture();
    lower.id = ModuleId(1);
    lower.layer = Some(ModuleLayer::PreCopyUp);
    lower.sha256 = Some("22".repeat(32));
    let mut ev = evidence();
    ev.discovery.modules = vec![upper, lower];
    let mut fresh = report("C_Sign", 25, 0, false);
    fresh.module = Some(ModuleId(0));
    let mut stale = report("C_Sign", 7, 0, false);
    stale.module = Some(ModuleId(1));
    let frame = |verbosity| {
        live_scoped_with_verbosity(
            &[fresh.clone(), stale.clone()],
            &ev,
            Duration::ZERO,
            "/opt/p11.so (+1 more)",
            "profile",
            CapturePolicy::Allowlisted,
            "selected",
            &BTreeMap::new(),
            verbosity,
        )
    };
    let verbose = frame(crate::cli::TextVerbosity::Verbose);
    assert_eq!(
        verbose.matches("(file before copy-up)").count(),
        1,
        "{verbose}"
    );
    assert!(
        verbose.contains("C_Sign (file before copy-up)"),
        "{verbose}"
    );
    let concise = frame(crate::cli::TextVerbosity::Concise);
    assert!(
        !concise.contains("file before copy-up"),
        "concise stays unmarked: {concise}"
    );
    assert_eq!(
        concise.matches("C_Sign").count(),
        2,
        "concise keeps both rows: {concise}"
    );
    assert!(
        concise.contains("25") && concise.contains('7'),
        "concise keeps both counts: {concise}"
    );
}
/// F-13: the evidence line names why a verdict is PARTIAL, from the
/// same classes the verdict uses — including gates that used to have no
/// fragment (an unprotected live window) and the terminal seal alone.
/// The default profile text names capture-wide sessions and
/// logins from the reducer state the JSON already carries (no new
/// capture): one concise line beside the mechanisms section, fuller
/// accounting under `-v`, nothing when no session was opened,
/// inherited, or logged in.
#[test]
fn profile_text_names_sessions_and_logins() {
    use crate::semantics::SessionStats;
    let sessions = SessionStats {
        opened: 3,
        inherited: 0,
        closed: 1,
        async_opened: 0,
        peak_concurrent: 2,
    };
    let logins = BTreeMap::from([(1u32, 1u64)]);
    let frame = |verbosity| {
        live_scoped_with_verbosity_and_sessions(
            &[],
            &evidence(),
            Duration::ZERO,
            "/opt/p11.so",
            "profile",
            CapturePolicy::Allowlisted,
            "selected",
            &BTreeMap::new(),
            verbosity,
            &sessions,
            &logins,
        )
    };
    let concise = frame(crate::cli::TextVerbosity::Concise);
    assert!(
        concise.contains("sessions: 3 opened, peak 2 at once, 2 still open; logins: user x1"),
        "{concise}"
    );
    let verbose = frame(crate::cli::TextVerbosity::Verbose);
    assert!(
        verbose.contains(
            "sessions: 3 opened, 0 inherited, 1 closed, peak 2 at once, 2 still open; \
             logins: user x1"
        ),
        "{verbose}"
    );
    // Control: no sessions, no logins — no line.
    let quiet = live_scoped_with_verbosity_and_sessions(
        &[],
        &evidence(),
        Duration::ZERO,
        "/opt/p11.so",
        "profile",
        CapturePolicy::Allowlisted,
        "selected",
        &BTreeMap::new(),
        crate::cli::TextVerbosity::Concise,
        &SessionStats::default(),
        &BTreeMap::new(),
    );
    assert!(!quiet.contains("sessions:"), "{quiet}");
}
#[test]
fn live_view_names_why_the_verdict_is_partial() {
    let frame = |mutate: fn(&mut Evidence), seal: bool| {
        let mut ev = evidence();
        mutate(&mut ev);
        ev.verdict();
        if seal {
            ev.settle_terminal();
        }
        live_scoped_with_verbosity(
            &[],
            &ev,
            Duration::ZERO,
            "/opt/p11.so",
            "profile",
            CapturePolicy::Allowlisted,
            "selected",
            &BTreeMap::new(),
            crate::cli::TextVerbosity::Verbose,
        )
    };
    let out = frame(|ev| ev.event_loss = 12, false);
    assert!(
        out.contains(
            "-> PARTIAL - calls may be missing (observation lossy) \
             (12 call records lost (event_loss))"
        ),
        "{out}"
    );
    let out = frame(|ev| ev.semantic_unverified_slots = 68, true);
    assert!(
        out.contains(
            "-> PARTIAL - names unconfirmed (attribution withheld) \
             (function names follow the standard PKCS#11 table but their layout was not verified \
             from scan (a --manifest that agrees with the tables of the file confirms positions for mechanism decoding) (68 slots; semantic_unverified_slots))"
        ),
        "{out}"
    );
    let out = frame(|ev| ev.unprotected_live_windows = 1, false);
    assert!(
        out.contains(
            "calls made while probes were being attached may be missing \
             (unprotected_live_windows)"
        ),
        "{out}"
    );
    let out = frame(|ev| ev.pending_at_end = 2, false);
    assert!(
        out.contains("2 session-tracking gaps (pending_at_end)"),
        "{out}"
    );
    let out = frame(|_| {}, true);
    assert!(out.contains("end of capture not fully confirmed"), "{out}");
    let out = frame(|_| {}, false);
    assert!(out.trim_end().ends_with("-> COMPLETE"), "{out}");
}
fn ring_unexplained_fixture() -> (Evidence, Evidence) {
    let mut discovery = evidence();
    discovery.ring_accounting.discovery = Some(RingAccountEvidence {
        produced: 100,
        consumed: 80,
        dropped: 3,
        still_queued: Some(10),
        unexplained: Some(7),
    });
    let mut events = evidence();
    events.ring_accounting.events = Some(RingAccountEvidence {
        produced: 200,
        consumed: 190,
        dropped: 0,
        still_queued: Some(0),
        unexplained: Some(10),
    });
    (discovery, events)
}

/// RED twin: a measured nonzero unexplained remainder is a named
/// observation gap on its ring and forces PARTIAL, like any loss.
#[test]
fn unexplained_ring_remainder_is_a_named_gap() {
    let (mut discovery, mut events) = ring_unexplained_fixture();
    discovery.verdict();
    assert_eq!(discovery.completeness, "PARTIAL");
    assert!(
        discovery
            .gap_classes
            .observation
            .causes
            .contains(&"discovery_ring_unexplained"),
        "{:?}",
        discovery.gap_classes.observation.causes
    );
    events.verdict();
    assert_eq!(events.completeness, "PARTIAL");
    assert!(
        events
            .gap_classes
            .observation
            .causes
            .contains(&"events_ring_unexplained"),
        "{:?}",
        events.gap_classes.observation.causes
    );
    // Control: a balanced account gaps nothing.
    let mut clean = evidence();
    clean.ring_accounting.discovery = Some(RingAccountEvidence {
        produced: 100,
        consumed: 90,
        dropped: 0,
        still_queued: Some(10),
        unexplained: Some(0),
    });
    clean.ring_accounting.events = Some(RingAccountEvidence {
        produced: 50,
        consumed: 50,
        dropped: 0,
        still_queued: Some(0),
        unexplained: Some(0),
    });
    clean.verdict();
    assert_eq!(clean.completeness, "COMPLETE");
}

/// RED twin: -v names each ring's unexplained remainder with its
/// cause, so the loss is found without opening the JSON.
#[test]
fn verbose_view_names_each_rings_unexplained_remainder() {
    let (discovery, events) = ring_unexplained_fixture();
    for (mut ev, cause) in [
        (discovery, "discovery_ring_unexplained"),
        (events, "events_ring_unexplained"),
    ] {
        ev.verdict();
        let out = live_scoped_with_verbosity(
            &[],
            &ev,
            Duration::ZERO,
            "/opt/p11.so",
            "profile",
            CapturePolicy::Allowlisted,
            "selected",
            &BTreeMap::new(),
            crate::cli::TextVerbosity::Verbose,
        );
        assert!(out.contains(cause), "{out}");
        assert!(out.contains("unexplained"), "{out}");
    }
}
#[test]
fn live_view_shows_every_discovery_gap_behind_a_partial_verdict() {
    let mut ev = evidence();
    ev.discovery.conflicts = 1;
    ev.discovery.uncorroborated = 2;
    ev.discovery.module_ambiguous = 3;
    ev.discovery.modules_skipped.push(SkippedOut {
        name: "/opt/x.so".into(),
        reason: "capacity".into(),
    });
    ev.discovery.scan_unavailable = Some("ptrace".into());
    ev.verdict();
    let out = live(
        &[],
        &ev,
        Duration::ZERO,
        "/opt/p11.so",
        "profile",
        CapturePolicy::Allowlisted,
    );
    assert!(
        out.contains("manifest and scan disagree on 1 provider file"),
        "{out}"
    );
    assert!(
        out.contains("2 provider files not confirmed from a second source"),
        "{out}"
    );
    assert!(
        out.contains("3 functions claimed by two provider files"),
        "{out}"
    );
    assert!(out.contains("1 provider file not watched"), "{out}");
    assert!(out.contains("memory scan unavailable (ptrace)"), "{out}");
    assert!(out.contains("coverage: partial"), "{out}");
}

/// CLI-1/F2: the concise profile summary keeps totals with plain
/// coverage reasons and no machine names, plus the first module
/// gaps (file + remedy) so a refused provider is actionable.
#[test]
fn concise_profile_summary_keeps_plain_reasons_without_machine_names() {
    let mut ev = evidence();
    ev.event_loss = 12;
    ev.semantic_unverified_slots = 68;
    ev.discovery.conflicts = 1;
    ev.discovery.modules_skipped.push(SkippedOut {
        name: "/opt/x.so".into(),
        reason: "capacity".into(),
    });
    ev.verdict();
    let out = scope_summary_with_verbosity(
        "pid",
        &reports_fixture(),
        &ev,
        crate::cli::TextVerbosity::Concise,
    );
    assert!(out.contains("coverage: partial"), "{out}");
    assert!(out.contains("calls may be missing"), "{out}");
    assert!(out.contains("12 call records lost"), "{out}");
    assert!(out.contains("names unconfirmed"), "{out}");
    assert!(
        out.contains(
            "function names follow the standard PKCS#11 table but their layout was not verified \
             from scan (a --manifest that agrees with the tables of the file confirms positions for mechanism decoding)"
        ),
        "{out}"
    );
    assert!(
        out.contains("manifest and scan disagree on 1 provider file"),
        "{out}"
    );
    for machine in [
        "observation lossy",
        "attribution withheld",
        "semantics-unverified",
        "discovery conflicts",
        "event_loss",
    ] {
        assert!(!out.contains(machine), "{machine} leaked: {out}");
    }
    // F2: concise names the refused file with its remedy.
    assert!(out.contains("Module gaps (showing 1 of 1):"), "{out}");
    assert!(out.contains("/opt/x.so"), "{out}");
    assert!(
        out.contains("capture it alone with --module /opt/x.so"),
        "{out}"
    );
}

/// Concise default output names whole capacity refusals before proxy
/// awaiting-publication lines: with two proxy gaps first, the trust
/// and snap softokn capacity refusals take the two shown lines, so
/// the reader sees the real gaps without `-v`. Reasons are verbatim
/// rc16 report text.
#[test]
fn concise_gaps_name_capacity_refusals_before_proxy_lines() {
    const PROXY_AWAITING: &str = "a proxy closure array in a detailed capture attaches only its published tables, and none of its 67 lookalike function tables is published yet, so calls through it are not counted (a proxy closure array is admitted whole, as a prefix when named by the operator, or as published tables; an unnamed layer in a detailed capture attaches only its published tables); the providers it forwards to attach when they load";
    const TRUST_CAPACITY: &str = "module needs 68 more; only 512 attach slots are available; 317 are in use (317 active, 0 retired; held by /usr/lib/x86_64-linux-gnu/libsoftokn3.so 212, /usr/lib/x86_64-linux-gnu/opensc-pkcs11.so 105); 128 are reserved for providers with a corroborated function table - refusing to attach a prefix; to capture one provider, name it with --module <path>; to free slots, exclude an unneeded module with --exclude-module <name>";
    const SNAP_CAPACITY: &str = "module needs 212 more; only 512 attach slots are available; 317 are in use (317 active, 0 retired; held by /usr/lib/x86_64-linux-gnu/libsoftokn3.so 212, /usr/lib/x86_64-linux-gnu/opensc-pkcs11.so 105) - refusing to attach a prefix; to capture one provider, name it with --module <path>; to free slots, exclude an unneeded module with --exclude-module <name>";
    let mut ev = evidence();
    for name in [
        "/usr/lib/x86_64-linux-gnu/libp11-kit.so.0.4.8",
        "/snap/snapd-desktop-integration/391/gnome-platform/usr/lib/x86_64-linux-gnu/libp11-kit.so.0.4.5",
    ] {
        ev.discovery.modules_skipped.push(SkippedOut {
            name: name.into(),
            reason: PROXY_AWAITING.into(),
        });
    }
    ev.discovery.modules_skipped.push(SkippedOut {
        name: "/usr/lib/x86_64-linux-gnu/pkcs11/p11-kit-trust.so".into(),
        reason: TRUST_CAPACITY.into(),
    });
    ev.discovery.modules_skipped.push(SkippedOut {
        name: "/snap/firefox/9057/usr/lib/firefox/libsoftokn3.so".into(),
        reason: SNAP_CAPACITY.into(),
    });
    let out = concise_module_gap_lines(&ev);
    assert!(out.contains("Module gaps (showing 2 of 4):"), "{out}");
    assert!(out.contains("p11-kit-trust.so"), "{out}");
    assert!(
        out.contains("snap/firefox/9057/usr/lib/firefox/libsoftokn3.so"),
        "{out}"
    );
    assert!(
        !out.contains("libp11-kit.so"),
        "proxy lines rank below capacity refusals: {out}"
    );
}
