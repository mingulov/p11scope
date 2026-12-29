
/// CLI-1: the verbose profile summary pairs every machine name with
/// its plain reason and keeps the module-gap section.
#[test]
fn verbose_profile_summary_pairs_machine_names_with_plain_reasons() {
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
        crate::cli::TextVerbosity::Verbose,
    );
    assert!(
        out.contains("calls may be missing (observation lossy)"),
        "{out}"
    );
    assert!(out.contains("12 call records lost (event_loss)"), "{out}");
    assert!(
        out.contains("names unconfirmed (attribution withheld)"),
        "{out}"
    );
    assert!(
        out.contains(
            "mechanisms and sessions of some calls were not read, the function names are \
             not confirmed (a --manifest that agrees with the tables of the file confirms them) (68 slots; semantic_unverified_slots)"
        ),
        "{out}"
    );
    assert!(out.contains("(discovery_conflicts)"), "{out}");
    assert!(out.contains("Module gaps"), "{out}");
}

/// CLI-1: the quiet profile summary is totals and coverage only.
#[test]
fn quiet_profile_summary_keeps_totals_and_coverage_only() {
    let mut ev = evidence();
    ev.event_loss = 12;
    ev.semantic_unverified_slots = 68;
    ev.verdict();
    let out = scope_summary_with_verbosity(
        "pid",
        &reports_fixture(),
        &ev,
        crate::cli::TextVerbosity::Quiet,
    );
    assert!(out.contains("1 completed call;"), "{out}");
    assert!(out.contains("coverage: partial"), "{out}");
    assert!(!out.contains("Attribution:"), "{out}");
    assert!(!out.contains("Module gaps"), "{out}");
}

/// Item 25: the shared totals line singularizes one of each count.
#[test]
fn totals_line_singularizes_one() {
    assert_eq!(
        totals_line(1, 1, 1),
        "1 completed call; 1 returned error; 1 entry without an observed return."
    );
    assert_eq!(
        totals_line(2, 1, 0),
        "2 completed calls; 1 returned error; 0 entries without an observed return."
    );
    assert_eq!(
        totals_line(0, 0, 0),
        "0 completed calls; 0 returned errors; 0 entries without an observed return."
    );
}

/// CLI-1: a COMPLETE verdict reads `coverage: complete`.
#[test]
fn complete_coverage_reads_complete() {
    let mut ev = evidence();
    ev.verdict();
    assert_eq!(ev.completeness, "COMPLETE");
    for verbosity in [
        crate::cli::TextVerbosity::Concise,
        crate::cli::TextVerbosity::Verbose,
        crate::cli::TextVerbosity::Quiet,
    ] {
        let out = scope_summary_with_verbosity("pid", &reports_fixture(), &ev, verbosity);
        assert!(out.contains("coverage: complete"), "{verbosity:?}: {out}");
    }
}

/// CLI-1: the concise live frame keeps the tables and the `-v`
/// hint; the Evidence line is verbose-only.
#[test]
fn concise_live_frame_keeps_tables_and_hint_without_evidence() {
    let mut ev = evidence();
    ev.event_loss = 12;
    ev.verdict();
    let mechanisms: BTreeMap<u64, crate::semantics::MechStat> =
        [(0x250, mech_stat(8, 1))].into_iter().collect();
    let out = live_scoped_with_verbosity(
        &[report("C_Sign", 10, 0, false)],
        &ev,
        Duration::ZERO,
        "/opt/p11.so",
        "profile",
        CapturePolicy::Allowlisted,
        "pid",
        &mechanisms,
        crate::cli::TextVerbosity::Concise,
    );
    assert!(out.contains("FUNCTION"), "{out}");
    assert!(out.contains("C_Sign"), "{out}");
    assert!(out.contains("MECHANISM"), "{out}");
    assert!(out.contains("CKM_SHA256"), "{out}");
    assert!(out.contains("coverage: partial"), "{out}");
    assert!(!out.contains("Evidence:"), "{out}");
    assert!(out.contains(crate::cli::VERBOSE_HINT), "{out}");
}

/// CLI text: the concise metrics frame keeps the `-v` hint last —
/// the counter-collection block reads before it, so a
/// `--select-endpoint` report line inserted before the hint lands
/// after that block instead of orphaned past the hint.
#[test]
fn concise_counter_frame_reads_counter_block_before_hint() {
    // The level is shared by all tests: another one may have set it.
    let _level =
        crate::cli::VerbosityTestGuard::set(crate::cli::TextVerbosity::Concise);
    let mut fixture = crate::metrics::ConsumerFixture::new();
    let snapshot = fixture.fresh(CounterMode::Counts, 1, 5, None).unwrap();
    let mut ev = evidence();
    ev.verdict();
    let frame = live_snapshot_scoped(
        &snapshot,
        &ev,
        Duration::ZERO,
        "owned",
        "metrics",
        CapturePolicy::AggregateOnly,
        "pid",
        &BTreeMap::new(),
        None,
        &crate::semantics::SessionStats::default(),
        &BTreeMap::new(),
        false,
    );
    let hint = crate::cli::VERBOSE_HINT;
    assert!(frame.contains("Counter collection:"), "{frame}");
    assert!(
        frame.ends_with(&format!("{hint}\n")),
        "hint stays last: {frame}"
    );
    assert!(
        frame.find("Counter collection:").unwrap() < frame.find(hint).unwrap(),
        "counter block reads before the hint: {frame}"
    );
}

/// CLI-1: the verbose live frame keeps Evidence and no hint.
#[test]
fn verbose_live_frame_keeps_evidence_without_hint() {
    let mut ev = evidence();
    ev.event_loss = 12;
    ev.verdict();
    let out = live_scoped_with_verbosity(
        &[report("C_Sign", 10, 0, false)],
        &ev,
        Duration::ZERO,
        "/opt/p11.so",
        "profile",
        CapturePolicy::Allowlisted,
        "pid",
        &BTreeMap::new(),
        crate::cli::TextVerbosity::Verbose,
    );
    assert!(out.contains("Evidence:"), "{out}");
    assert!(!out.contains(crate::cli::VERBOSE_HINT), "{out}");
}

/// CLI-1: the quiet live frame is header, totals and coverage only.
#[test]
fn quiet_live_frame_keeps_header_totals_coverage_only() {
    let mut ev = evidence();
    ev.event_loss = 12;
    ev.verdict();
    let out = live_scoped_with_verbosity(
        &[report("C_Sign", 10, 0, false)],
        &ev,
        Duration::ZERO,
        "/opt/p11.so",
        "profile",
        CapturePolicy::Allowlisted,
        "pid",
        &BTreeMap::new(),
        crate::cli::TextVerbosity::Quiet,
    );
    assert!(out.contains("p11scope - PID scope"), "{out}");
    assert!(out.contains("10 completed calls;"), "{out}");
    assert!(out.contains("coverage: partial"), "{out}");
    assert!(!out.contains("FUNCTION"), "{out}");
    assert!(!out.contains("Evidence:"), "{out}");
    assert!(!out.contains(crate::cli::VERBOSE_HINT), "{out}");
}

/// The omission record the planner writes for an admitted provider whose
/// growth did not fit (`plan::tests` pins the planner to this shape).
const GROWTH_OMISSION_RECORD: &str = "admitted module needs 2 more; only 512 attach slots \
     are available; 511 are in use - 2 endpoints not attached; kept its 511 attached endpoints";

/// G-03: an admitted provider whose growth did not fit is partially
/// covered, not refused. The live view counts it apart from the modules
/// refused whole, the verdict stays PARTIAL, and the JSON evidence
/// carries the record verbatim.
#[test]
fn live_view_counts_a_partially_covered_module_apart_from_refused_ones() {
    let mut ev = evidence();
    ev.discovery.modules_skipped = vec![
        SkippedOut {
            name: "/opt/new.so".into(),
            reason: "module needs 3 more; only 512 attach slots are available; 511 are in \
                     use - refusing to attach a prefix"
                .into(),
        },
        SkippedOut {
            name: "/opt/grown.so".into(),
            reason: GROWTH_OMISSION_RECORD.into(),
        },
    ];
    ev.verdict();
    assert_eq!(ev.completeness, "PARTIAL");
    let out = live(
        &[],
        &ev,
        Duration::ZERO,
        "/opt/p11.so",
        "profile",
        CapturePolicy::Allowlisted,
    );
    assert!(out.contains("1 provider file not watched"), "{out}");
    assert!(out.contains("1 provider file partially covered"), "{out}");
    assert!(!out.contains("2 provider files not watched"), "{out}");
    let value = versioned_evidence(&ev);
    assert_eq!(value["modules_skipped"][1]["name"], "/opt/grown.so");
    assert_eq!(
        value["modules_skipped"][1]["reason"],
        GROWTH_OMISSION_RECORD
    );
}

/// Coverage line (tier-3 review of port3 fix2): one provider file
/// with both a growth omission and a capacity lowering counts one
/// partially covered file, not two records; a file with a whole
/// refusal and a lowering counts once, as not watched. The
/// module-gaps listing still carries both records verbatim — only
/// the coverage counts dedupe by file.
#[test]
fn one_module_with_omission_and_lowering_counts_one_file() {
    const LOWERING_RECORD: &str = "68 semantic endpoints attached count-only for capacity: \
         no room for fresh semantic cells; 2112 of 2112 attach slots are in use \
         (2044 active, 68 retired)";
    let omission = || SkippedOut {
        name: "/opt/p.so".into(),
        reason: GROWTH_OMISSION_RECORD.into(),
    };
    let lowering = || SkippedOut {
        name: "/opt/p.so".into(),
        reason: LOWERING_RECORD.into(),
    };
    let summary = |skipped: Vec<SkippedOut>| {
        let mut ev = evidence();
        ev.discovery.modules_skipped = skipped;
        ev.verdict();
        scope_summary_with_verbosity(
            "pid",
            &reports_fixture(),
            &ev,
            crate::cli::TextVerbosity::Concise,
        )
    };
    // Omission + lowering: one file partially covered.
    let out = summary(vec![omission(), lowering()]);
    assert!(out.contains("1 provider file partially covered"), "{out}");
    assert!(!out.contains("2 provider files partially covered"), "{out}");
    // Refusal + lowering: the file counts once, as not watched.
    // (The gaps listing below still names the lowering row
    // "partially covered"; only the count fragment dedupes.)
    let out = summary(vec![
        SkippedOut {
            name: "/opt/p.so".into(),
            reason: "module needs 68 more; only 512 attach slots are available; 480 are in \
                 use - refusing to attach a prefix"
                .into(),
        },
        lowering(),
    ]);
    assert!(out.contains("1 provider file not watched"), "{out}");
    assert!(
        !out.contains("provider file partially covered")
            && !out.contains("provider files partially covered"),
        "{out}"
    );
    // The listing still shows both records; only the counts dedupe.
    let mut ev = evidence();
    ev.discovery.modules_skipped = vec![omission(), lowering()];
    ev.verdict();
    let value = versioned_evidence(&ev);
    assert_eq!(value["modules_skipped"][0]["name"], "/opt/p.so");
    assert_eq!(value["modules_skipped"][1]["name"], "/opt/p.so");
    assert_eq!(value["modules_skipped"][1]["reason"], LOWERING_RECORD);
}

/// The terminal summary names a refused module with its reason in plain
/// words and the way to capture it alone.
#[test]
fn scope_summary_names_a_refused_module_with_its_hint() {
    let mut ev = evidence();
    ev.discovery.modules_skipped.push(SkippedOut {
        name: "/opt/p11-kit-trust.so".into(),
        reason: "module needs 68 more; only 512 attach slots are available; 480 are in use \
             (480 active, 0 retired; held by /opt/other.so 480) - refusing to attach a prefix"
            .into(),
    });
    ev.verdict();
    let text = scope_summary_with_verbosity(
        "pid",
        &reports_fixture(),
        &ev,
        crate::cli::TextVerbosity::Verbose,
    );
    assert!(text.contains("1 provider file not watched"), "{text}");
    assert!(text.contains("Module gaps (showing 1 of 1):"), "{text}");
    assert!(
        text.contains("/opt/p11-kit-trust.so: not attached - "),
        "{text}"
    );
    assert!(text.contains("module needs 68 more"), "{text}");
    assert!(
        text.contains("capture it alone with --module /opt/p11-kit-trust.so"),
        "{text}"
    );
}

/// The terminal summary explains withheld attribution in plain words:
/// how many mapped providers have no manifest at all, naming them, so
/// PARTIAL coverage reads as a cause rather than an alarm. Verbose
/// repeats the remedy when the observed calls could use one;
/// concise keeps it once in Coverage.
#[test]
fn scope_summary_names_providers_without_manifests() {
    let mut softhsm = discovered_fixture();
    softhsm.path = "/usr/lib64/pkcs11/libsofthsm2.so".into();
    softhsm.sources = vec!["scan", "manifest"];
    let mut nss = discovered_fixture();
    nss.id = ModuleId(1);
    nss.ino = 22;
    nss.path = "/opt/firefox/libsoftokn3.so".into();
    nss.sources = vec!["scan"];
    let mut ev = evidence();
    ev.discovery.modules = vec![softhsm, nss];
    ev.semantic_unverified_slots = 212;
    ev.verdict();
    let text = scope_summary_with_verbosity(
        "pid",
        &[unverified_report("C_SignInit", 1)],
        &ev,
        crate::cli::TextVerbosity::Verbose,
    );
    assert!(
        text.contains(
            "Attribution: 1 of 2 mapped provider files has no manifest (/opt/firefox/libsoftokn3.so); \
             counts since probes attached are exact, names are unconfirmed"
        ),
        "{text}"
    );
    assert!(
        text.contains("rerun with --manifest for provider files with unverified tables"),
        "{text}"
    );
}

/// A capture that lost something does not call its counts exact.
#[test]
fn attribution_line_claims_exact_counts_only_without_an_observation_gap() {
    let mut nss = discovered_fixture();
    nss.path = "/opt/firefox/libsoftokn3.so".into();
    nss.sources = vec!["scan"];
    let mut ev = evidence();
    ev.discovery.modules = vec![nss];
    ev.semantic_unverified_slots = 136;
    ev.event_loss = 1;
    ev.verdict();
    assert!(!ev.gap_classes.observation.causes.is_empty());
    let text = scope_summary_with_verbosity(
        "system",
        &[unverified_report("C_SignInit", 1)],
        &ev,
        crate::cli::TextVerbosity::Concise,
    );
    assert!(
        text.contains("has no manifest (/opt/firefox/libsoftokn3.so); names are unconfirmed"),
        "{text}"
    );
    assert!(!text.contains("are exact"), "{text}");
}

/// Verbose repeats the remedy only when the observed calls could
/// gain from a manifest: proven non-carrying calls keep the
/// factual line but drop "rerun with --manifest".
#[test]
fn scope_summary_without_manifest_relevant_calls_omits_the_remedy() {
    let mut nss = discovered_fixture();
    nss.path = "/opt/firefox/libsoftokn3.so".into();
    nss.sources = vec!["scan"];
    let mut ev = evidence();
    ev.discovery.modules = vec![nss];
    ev.semantic_unverified_slots = 136;
    ev.verdict();
    let text = scope_summary_with_verbosity(
        "pid",
        &[report("C_CloseSession", 6, 0, false)],
        &ev,
        crate::cli::TextVerbosity::Verbose,
    );
    assert!(
        text.contains(
            "Attribution: 1 of 1 mapped provider file has no manifest (/opt/firefox/libsoftokn3.so); \
             counts since probes attached are exact, names are unconfirmed"
        ),
        "{text}"
    );
    assert!(!text.contains("rerun with --manifest"), "{text}");
}

/// Twin: mechanism-carrying calls on layout-unproven slots keep
/// the verbose remedy: a manifest could attribute exactly them.
#[test]
fn scope_summary_with_unverified_carrying_calls_keeps_the_remedy() {
    let mut nss = discovered_fixture();
    nss.path = "/opt/firefox/libsoftokn3.so".into();
    nss.sources = vec!["scan"];
    let mut ev = evidence();
    ev.discovery.modules = vec![nss];
    ev.semantic_unverified_slots = 136;
    ev.verdict();
    let text = scope_summary_with_verbosity(
        "pid",
        &[unverified_report("C_SignInit", 2)],
        &ev,
        crate::cli::TextVerbosity::Verbose,
    );
    assert!(
        text.contains("rerun with --manifest for provider files with unverified tables"),
        "{text}"
    );
}

/// Plural twin: two unattested providers read as "have", naming both.
#[test]
fn scope_summary_names_providers_without_manifests_plural() {
    // The level is shared by all tests: another one may have set it.
    let _level =
        crate::cli::VerbosityTestGuard::set(crate::cli::TextVerbosity::Concise);
    let mut a = discovered_fixture();
    a.path = "/opt/a.so".into();
    a.sources = vec!["scan"];
    let mut b = discovered_fixture();
    b.id = ModuleId(1);
    b.ino = 22;
    b.path = "/opt/b.so".into();
    b.sources = vec!["scan", "prearm"];
    let mut c = discovered_fixture();
    c.id = ModuleId(2);
    c.ino = 33;
    c.path = "/opt/c.so".into();
    c.sources = vec!["scan", "manifest"];
    let mut ev = evidence();
    ev.discovery.modules = vec![a, b, c];
    ev.semantic_unverified_slots = 9;
    ev.verdict();
    let text = scope_summary("pid", &reports_fixture(), &ev);
    assert!(
        text.contains(
            "Attribution: 2 of 3 mapped provider files have no manifest (/opt/a.so, /opt/b.so); \
             counts since probes attached are exact, names are unconfirmed"
        ),
        "{text}"
    );
}

/// PID scope covers one process: the aggregate note stays silent,
/// and the header already named the scope, so no scope line repeats it.
#[test]
fn scope_summary_for_pid_scope_omits_the_aggregate_note() {
    let mut ev = evidence();
    ev.verdict();
    let text = scope_summary("pid", &reports_fixture(), &ev);
    assert!(!text.contains("Scope:"), "{text}");
    assert!(!text.contains("not per application"), "{text}");
}

/// Wider scopes keep the aggregate note: counts are not per application.
#[test]
fn scope_summary_for_wider_scopes_keeps_the_aggregate_note() {
    // The level is shared by all tests: another one may have set it.
    let _level =
        crate::cli::VerbosityTestGuard::set(crate::cli::TextVerbosity::Concise);
    let mut ev = evidence();
    ev.verdict();
    for scope in ["cgroup", "system", "selected"] {
        let text = scope_summary(scope, &reports_fixture(), &ev);
        assert!(
            text.contains(
                "Aggregate across the selected scope; counts are not per application."
            ),
            "{scope}: {text}"
        );
    }
}

/// A quiet window over mapped providers explains itself: no
/// PKCS#11 activity happened, providers are often called only at
/// startup, and a narrower scope names the wider target to try.
#[test]
fn scope_summary_with_zero_calls_over_mapped_providers_suggests_startup_attach() {
    // The level is shared by all tests: another one may have set it.
    let _level =
        crate::cli::VerbosityTestGuard::set(crate::cli::TextVerbosity::Concise);
    let mut ev = evidence();
    ev.discovery.modules = vec![discovered_fixture()];
    ev.verdict();
    for scope in ["pid", "cgroup", "selected"] {
        let text = scope_summary(scope, &[], &ev);
        assert!(
            text.contains("No completed calls observed"),
            "{scope}: {text}"
        );
        assert!(
            text.contains("No PKCS#11 calls were made in this window"),
            "{scope}: {text}"
        );
        assert!(
            text.contains("Attach before the target starts"),
            "{scope}: {text}"
        );
        assert!(text.contains("--system"), "{scope}: {text}");
    }
    let system = scope_summary("system", &[], &ev);
    assert!(
        system.contains("No PKCS#11 calls were made in this window"),
        "{system}"
    );
    assert!(
        system.contains("Attach before the targets start"),
        "{system}"
    );
    assert!(!system.contains("--system"), "{system}");
    // A window with calls, or with nothing mapped, stays silent.
    let busy = scope_summary("pid", &reports_fixture(), &ev);
    assert!(!busy.contains("were made in this window"), "{busy}");
    let mut bare = evidence();
    bare.discovery.modules = Vec::new();
    bare.verdict();
    let empty = scope_summary("pid", &[], &bare);
    assert!(!empty.contains("were made in this window"), "{empty}");
}

/// Under PARTIAL coverage the quiet-window startup sentence stays
/// silent: asserting that no calls were made would overclaim when
/// calls through unattached tables were explicitly not counted.
#[test]
fn scope_summary_with_zero_calls_under_partial_coverage_withholds_the_startup_hint() {
    // The level is shared by all tests: another one may have set it.
    let _level =
        crate::cli::VerbosityTestGuard::set(crate::cli::TextVerbosity::Concise);
    let mut ev = evidence();
    ev.discovery.modules = vec![discovered_fixture()];
    ev.discovery.modules_skipped.push(SkippedOut {
        name: "/opt/partial.so".into(),
        reason: "2 of 67 template tables attached; calls through the others are not counted (closure_prefix)".into(),
    });
    ev.verdict();
    assert_eq!(ev.completeness, "PARTIAL");
    let text = scope_summary("pid", &[], &ev);
    assert!(
        text.contains("No completed calls observed; coverage incomplete."),
        "{text}"
    );
    assert!(
        !text.contains("No PKCS#11 calls were made in this window"),
        "a partial window must not assert no calls happened: {text}"
    );
}

/// Zero calls with only attribution gaps (counts complete) must use
/// one consistent coverage statement, not "coverage incomplete"
/// beside "coverage: partial — counts complete".
#[test]
fn scope_summary_with_zero_calls_and_attribution_only_gaps_is_consistent() {
    let mut ev = evidence();
    ev.discovery.modules = vec![discovered_fixture()];
    ev.semantic_unverified_slots = 1;
    ev.verdict();
    assert_eq!(ev.completeness, "PARTIAL");
    assert_eq!(ev.verdict_detail, VERDICT_ATTRIBUTION_ONLY);
    let text =
        scope_summary_with_verbosity("pid", &[], &ev, crate::cli::TextVerbosity::Concise);
    assert!(text.contains("counts complete"), "{text}");
    assert!(
        !text.contains("coverage incomplete"),
        "one consistent coverage statement: {text}"
    );
}

/// No unverified slots, or every mapped provider attested (partial
/// manifest coverage): the machine fragment alone stands, with no
/// provider-manifest note.
#[test]
fn scope_summary_without_unattested_providers_shows_no_attribution_note() {
    let mut attested = discovered_fixture();
    attested.sources = vec!["scan", "manifest"];
    for unverified in [0, 5] {
        let mut ev = evidence();
        ev.discovery.modules = vec![attested.clone()];
        ev.semantic_unverified_slots = unverified;
        ev.verdict();
        let text = scope_summary("pid", &reports_fixture(), &ev);
        assert!(!text.contains("has no manifest"), "{text}");
        assert!(!text.contains("have no manifest"), "{text}");
    }
}

/// The terminal summary names a partially covered module: kept endpoints
/// stay counted, and the omission says what did not fit.
#[test]
fn scope_summary_names_a_partially_covered_module() {
    let mut ev = evidence();
    ev.discovery.modules_skipped.push(SkippedOut {
        name: "/opt/grown.so".into(),
        reason: GROWTH_OMISSION_RECORD.into(),
    });
    ev.verdict();
    let text = scope_summary_with_verbosity(
        "pid",
        &reports_fixture(),
        &ev,
        crate::cli::TextVerbosity::Verbose,
    );
    assert!(text.contains("1 provider file partially covered"), "{text}");
    assert!(
        text.contains("/opt/grown.so: partially covered - "),
        "{text}"
    );
    assert!(text.contains("kept its 511 attached endpoints"), "{text}");
    assert!(
        text.contains("capture it alone with --module /opt/grown.so"),
        "{text}"
    );
}

/// The terminal summary names a refused proxy closure array with its
/// lookalike reason and says that calls made to it are not counted.
#[test]
fn scope_summary_names_a_refused_closure_array_and_what_is_not_counted() {
    let mut trust = discovered_fixture();
    trust.id = ModuleId(1);
    trust.ino = 21;
    trust.path = "/opt/p11-kit-trust.so".into();
    let mut row = report("C_FindObjects", 744, 0, false);
    row.module = Some(ModuleId(1));
    let mut ev = evidence();
    ev.discovery.modules.push(trust);
    ev.discovery.modules_skipped.push(SkippedOut {
        name: "/opt/libp11-kit.so".into(),
        reason: format!(
            "module needs 6530 more; only 512 attach slots are available; 68 are in use \
             (68 active, 0 retired; held by /opt/p11-kit-trust.so 68) - refusing to attach a \
             prefix of its 64 lookalike function tables {}",
            crate::plan::CLOSURE_ARRAY_NOTE_DETAILED
        ),
    });
    ev.verdict();
    let text =
        scope_summary_with_verbosity("pid", &[row], &ev, crate::cli::TextVerbosity::Verbose);
    assert!(
        text.contains("/opt/libp11-kit.so: not attached - "),
        "{text}"
    );
    assert!(text.contains("64 lookalike function tables"), "{text}");
    // Planner/render junction: the gap line carries the planner's own
    // note verbatim.
    assert!(
        text.contains(crate::plan::CLOSURE_ARRAY_NOTE_DETAILED),
        "{text}"
    );
    assert!(
        text.contains("; no hooks on this file; calls made to it are not counted"),
        "{text}"
    );
    assert!(
        !text.contains("counted in the attached providers' totals"),
        "a remote backend is counted nowhere: {text}"
    );
}

/// Part 0: a prefix-admitted closure array names its covered templates
/// as partially covered, with no `--module` hint (the prefix already
/// counts; narrowing to it alone changes nothing).
#[test]
fn scope_summary_names_a_prefix_admitted_closure_array() {
    let mut ev = evidence();
    ev.discovery.modules_skipped.push(SkippedOut {
        name: "/opt/p11-kit-client.so".into(),
        reason: "4 of 64 template tables attached; calls through the others are not counted (closure_prefix)"
            .into(),
    });
    ev.verdict();
    let text = scope_summary_with_verbosity(
        "pid",
        &reports_fixture(),
        &ev,
        crate::cli::TextVerbosity::Verbose,
    );
    assert!(text.contains("1 provider file partially covered"), "{text}");
    assert!(
        text.contains("/opt/p11-kit-client.so: partially covered - "),
        "{text}"
    );
    assert!(text.contains("4 of 64 template tables attached"), "{text}");
    assert!(!text.contains("--module"), "{text}");
    assert!(
        text.contains("; calls made through functions without hooks are not counted"),
        "{text}"
    );
}

/// A report with few calls or none must not read as if the programs had made none, also
/// with `-q`.
#[test]
fn a_library_that_was_not_hooked_is_said_first() {
    let refusal = scopekit_uprobe_multi::UnsafeToClose.to_string();
    let first = |ev: &Evidence, reports: &[SlotReport]| {
        let quiet = crate::cli::TextVerbosity::Quiet;
        let text = scope_summary_with_verbosity("pid", reports, ev, quiet);
        text.lines().next().unwrap_or_default().to_owned()
    };
    let mut ev = evidence();
    assert!(!first(&ev, &[]).contains("CALLS"));
    ev.attach_failures = vec![format!("C_Sign: {refusal}")];
    let unnamed = first(&ev, &reports_fixture());
    assert!(unnamed.starts_with("CALLS CAN BE MISSING: no hooks in a library:"));
    ev.discovery.modules_skipped = vec![SkippedOut {
        name: "/app/provider.so".into(),
        reason: "calls may be missing: 9 of its functions could not be hooked safely on this kernel".into(),
    }];
    let named = first(&ev, &reports_fixture());
    assert!(named.contains("no hooks in /app/provider.so:") && named.contains("as root"));
    let frame = below_the_header(&format!("title\n{named}\n9 calls\n"), "caller: app");
    assert_eq!(frame, format!("title\n{named}\ncaller: app\n9 calls\n"));
    assert_eq!(below_the_header("title\n9 calls\n", "caller: app"), "title\ncaller: app\n9 calls\n");
    // The loader alone hides calls only of libraries that are opened later.
    ev.attach_failures.clear();
    ev.discovery.modules_skipped.clear();
    ev.skipped = vec![SkippedOut {
        name: "ld.so".into(),
        reason: LOADER_ON_OVERLAY_REASON.into(),
    }];
    assert!(first(&ev, &[]).contains("no hooks in the program loader:"));
    assert!(!first(&ev, &reports_fixture()).contains("CALLS"));
}
