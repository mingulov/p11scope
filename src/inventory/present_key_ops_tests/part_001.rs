use crate::key_operation_projection::{
    KeyAggRow, MetadataBlock, MetadataField, ObjectObservations, ObjectRow, ObsStatus,
    QueriesBlock, SECONDARY_ROLE, SessionRow, UnknownAggRow, key_row_json,
    object_observations_json,
};
use crate::keymeta::{EvidenceTag, KeyFamily, SizeDetail};
use crate::semantics_key_use::{FamilyState, InferredStatus, RowInference, SizeState};

/// A captured scale presentation carrying `observations`, the way the
/// live loop embeds a committed revision (mirrors
/// `key_operation_tests::harness_presentation`, which lives in another
/// test module).
fn key_ops_presentation(observations: ObjectObservations) -> Presentation {
    let mut harness = Harness::new(RegistryLimits::default_limits()).unwrap();
    harness.stage_scale(&ScaleSpec {
        name: "key-ops-text",
        callers: 1,
        modules: 1,
        edges_per_caller: 1,
        endpoints_per_module: 4,
        first_pid: 92_000,
    });
    harness.commit();
    let mut presentation = Presentation::capture(harness.coordinator(), "workload", 1, 2, 1);
    presentation.object_observations = observations;
    presentation
}

fn populated(revision: u64) -> ObjectObservations {
    let mut observations = ObjectObservations::unavailable(revision, "bootstrap_unavailable");
    observations.status = ObsStatus::Populated;
    observations.reason = "none";
    observations
}

fn key_row(
    category: &'static str,
    role: &'static str,
    completed: u64,
    failed: u64,
    active: u64,
    unit: &'static str,
) -> KeyAggRow {
    KeyAggRow {
        instance: "test-instance".to_string(),
        object: 11,
        category,
        role,
        metadata_at_use: "rsa_2048",
        unit,
        started: completed.saturating_add(failed).saturating_add(active),
        completed,
        failed,
        cancelled: 0,
        unknown: 0,
        active,
        key_join_lost: 0,
        inferred: Default::default(),
        type_established: false,
    }
}

fn unknown_row(
    category: &'static str,
    completed: u64,
    failed: u64,
    active: u64,
    unit: &'static str,
) -> UnknownAggRow {
    UnknownAggRow {
        category,
        reason: "unbound",
        unit,
        completed,
        failed,
        cancelled: 0,
        unknown: 0,
        active,
        mechanisms: Vec::new(),
    }
}

/// Blank-metadata object record (mirrors the N9 `churned` record in
/// `key_operation_tests`, which lives in another test module).
fn object_row(object: u64) -> ObjectRow {
    let blank = MetadataField {
        status: "absent",
        scalar: None,
        curve: None,
        source: None,
        reason: None,
    };
    let block = MetadataBlock {
        class: blank,
        key_type: blank,
        token: blank,
        value_len: blank,
        modulus_bits: blank,
        ec_params: blank,
        parameter_set: blank,
    };
    ObjectRow {
        object,
        session: 7,
        origin: "observed",
        creation: None,
        birth: None,
        lifetime: "destroyed",
        lifetime_reason: None,
        attribution: "valid",
        attribution_reason: None,
        requested: block,
        established: block,
        queries: QueriesBlock {
            class: "not_queried",
            key_type: "not_queried",
            token: "not_queried",
            value_len: "not_queried",
            modulus_bits: "not_queried",
            ec_params: "not_queried",
            parameter_set: "not_queried",
        },
        label: None,
        successful_references: 1,
        successful_key_references: 0,
        accessing_sessions: 1,
        creation_truncated: false,
    }
}

/// The single `key operations:` line of a snapshot.
fn key_ops_line(snapshot: &str) -> &str {
    let lines: Vec<&str> = snapshot
        .lines()
        .filter(|line| line.starts_with("key operations:"))
        .collect();
    assert_eq!(
        lines.len(),
        1,
        "exactly one key operations line:\n{snapshot}"
    );
    lines[0]
}

/// A proved-key row on one instance and object: the per-provider tests'
/// handle for attributing tallies to providers. Primary role, operation
/// unit — the grouping inputs under test are instance and category.
fn key_row_on(
    instance: &str,
    object: u64,
    category: &'static str,
    completed: u64,
    failed: u64,
    active: u64,
) -> KeyAggRow {
    let mut row = key_row(category, "key", completed, failed, active, "operations");
    row.instance = instance.to_string();
    row.object = object;
    row
}

/// Four keys over two providers: two sessions, four object rows, and
/// proved rows on instances `i0`/`i1` resolving to two provider
/// modules. The per-provider wrap test's fixture.
fn two_provider_presentation() -> Presentation {
    let mut observations = populated(3);
    observations.sessions.push(SessionRow {
        session: 7,
        origin: "opened",
        status: "live",
    });
    observations.sessions.push(SessionRow {
        session: 8,
        origin: "opened",
        status: "live",
    });
    for object in [11, 12, 13, 14] {
        observations.objects.push(object_row(object));
    }
    observations
        .key_operations
        .push(key_row_on("i0", 11, "sign", 2, 1, 0));
    observations
        .key_operations
        .push(key_row_on("i0", 12, "sign", 3, 0, 1));
    observations
        .key_operations
        .push(key_row_on("i1", 13, "decrypt", 4, 0, 0));
    observations
        .key_operations
        .push(key_row_on("i1", 14, "decrypt", 1, 2, 0));
    let mut presentation = key_ops_presentation(observations);
    // Non-hint tests run flag-on (the hint is pinned separately).
    presentation.key_sizes_requested = true;
    presentation.modules[0].paths = vec!["/usr/lib/x86_64-linux-gnu/softhsm/libsofthsm2.so".into()];
    let first_module = presentation.modules[0].id;
    let next_module = presentation
        .modules
        .iter()
        .map(|module| module.id.0)
        .max()
        .unwrap()
        + 1;
    let mut second = presentation.modules[0].clone();
    second.id = ModuleId(next_module);
    second.paths = vec!["/opt/vendor/libfoo-pkcs11.so".into()];
    presentation.modules.push(second);
    // Calls at both providers.
    let mut at_first = presentation.edges[0].clone();
    at_first.module = first_module;
    at_first.entry_count = 7;
    let mut at_second = at_first.clone();
    at_second.module = ModuleId(next_module);
    at_second.entry_count = 5;
    presentation.edges = vec![at_first, at_second];
    let caller = presentation.callers[0].id;
    // Only the fixture's instances resolve, whatever the harness carried.
    presentation.instances.clear();
    for (raw, module) in [(0u32, first_module), (1, ModuleId(next_module))] {
        presentation.instances.push(InstanceView {
            id: RegistryInstanceId::from_raw(raw),
            caller,
            module,
            state: InstanceLifecycle::Observed,
            reason: None,
            first_seen_ns: 100,
            last_seen_ns: 200,
        });
    }
    presentation
}

/// The dashboard H9 projection line at a wide viewport (mirrors
/// `key_operation_tests::dashboard_text`, which lives in another test
/// module).
fn dashboard_projection_line(presentation: &Presentation) -> String {
    let mut tail = LogTail::bounded();
    tail.push("p11scope: pass 1: key ops text");
    let frame = DisplayFrame {
        presentation: std::sync::Arc::new(presentation.clone()),
        log: tail.snapshot(),
    };
    let bytes = render_frame(
        &frame,
        Viewport {
            width: 300,
            height: 24,
        },
        &DashboardState::new(),
    );
    let text = String::from_utf8(bytes).expect("frames are valid UTF-8");
    text.replace("\x1b[H", "")
        .replace("\x1b[K", "")
        .lines()
        .find(|line| line.starts_with("keys revision"))
        .expect("projection line")
        .to_string()
}

/// Per-category (completed, failed, active) summed over a snapshot's
/// key-operations block: provider lines plus `unknown keys` lines.
/// Anything unexpected fails loudly, never parses silently.
fn snapshot_tallies(snapshot: &str) -> Vec<(&str, u64, u64, u64)> {
    use std::collections::BTreeMap;
    let mut tallies: BTreeMap<&str, (u64, u64, u64)> = BTreeMap::new();
    for line in key_ops_block(snapshot).iter().skip(1) {
        if line.starts_with("  not attributed:")
            || line.starts_with("  type unknown")
            || line.starts_with("  pqc keys:")
            || *line == "  no key operations observed"
        {
            continue;
        }
        // "  <provider>: <category> <completed> completed, <failed> returned
        // an error/errors, <active> active <unit> [(machine)]", or the same
        // shape under "unknown keys". Verbose machine suffixes never reach
        // the tally: the unit suffix gates the parse.
        let (_, segment) = line
            .split_once(": ")
            .unwrap_or_else(|| panic!("key-ops detail line without a tally: {line}"));
        let segment = segment.split_once(" (").map_or(segment, |(tally, _)| tally);
        // "<category> <completed> completed, <failed> returned an error/errors, <active> active <unit>"
        let (category, rest) = segment.split_once(' ').expect("category");
        let rest = rest
            .strip_suffix(" operations")
            .or_else(|| rest.strip_suffix(" message_contexts"))
            .expect("unit");
        let mut words = rest.split(' ');
        let completed: u64 = words.next().expect("completed").parse().expect("digits");
        assert_eq!(words.next(), Some("completed,"));
        let failed: u64 = words.next().expect("failed").parse().expect("digits");
        assert_eq!(words.next(), Some("returned"));
        match words.next() {
            Some("an") => {
                assert_eq!(failed, 1, "singular for one: {line}");
                assert_eq!(words.next(), Some("error,"));
            }
            Some("errors,") => {}
            other => panic!("failed noun: {other:?} in {line}"),
        }
        let active: u64 = words.next().expect("active").parse().expect("digits");
        assert_eq!(words.next(), Some("active"));
        assert_eq!(words.next(), None);
        let slot = tallies.entry(category).or_insert((0, 0, 0));
        slot.0 = slot.0.saturating_add(completed);
        slot.1 = slot.1.saturating_add(failed);
        slot.2 = slot.2.saturating_add(active);
    }
    tallies
        .into_iter()
        .map(|(category, (completed, failed, active))| (category, completed, failed, active))
        .collect()
}

/// Per-category (completed, failed, active) parsed from a dashboard
/// `keys revision` line.
fn dashboard_tallies(line: &str) -> Vec<(&str, u64, u64, u64)> {
    let tail = line.split(" | ").nth(2).expect("tally tail");
    let mut tallies = Vec::new();
    for segment in tail.split(", ") {
        // "<category> <completed>/<failed>/<active> <unit>"
        let (category, rest) = segment.split_once(' ').expect("category");
        let (counts, _unit) = rest.split_once(' ').expect("unit");
        let mut counts = counts.split('/');
        let completed: u64 = counts.next().expect("completed").parse().expect("digits");
        let failed: u64 = counts.next().expect("failed").parse().expect("digits");
        let active: u64 = counts.next().expect("active").parse().expect("digits");
        assert_eq!(counts.next(), None);
        tallies.push((category, completed, failed, active));
    }
    tallies
}

#[test]
fn key_ops_line_unavailable_names_reason() {
    // The level is shared by all tests: another one may have set it.
    let _level =
        crate::cli::VerbosityTestGuard::set(crate::cli::TextVerbosity::Concise);
    let presentation =
        key_ops_presentation(ObjectObservations::unavailable(7, "bootstrap_unavailable"));
    let snapshot = render_snapshot(&presentation);
    let lines: Vec<&str> = snapshot.lines().collect();
    let coverage = lines
        .iter()
        .position(|line| line.starts_with("coverage: "))
        .expect("coverage line");
    assert_eq!(
        lines[coverage + 1],
        "key operations: not available - per-key tracking never started, so no key can be named yet",
        "the unavailable line sits directly after coverage:\n{snapshot}"
    );
    assert_eq!(
        snapshot
            .lines()
            .filter(|line| line.starts_with("key operations:"))
            .count(),
        1,
        "exactly one key operations line:\n{snapshot}"
    );
}

/// A program that is never without a running call is told so, with rows from
/// before and without.
#[test]
fn key_ops_say_that_a_call_was_always_running() {
    let mut observations = populated(9);
    observations.status = ObsStatus::Partial;
    observations.reason = "call_always_running";
    let without = ObjectObservations::unavailable(9, "call_always_running");
    for observations in [observations, without] {
        let text = render_snapshot(&key_ops_presentation(observations));
        assert!(
            text.contains(
                "a call was running all the time, so some calls could not be tied to a key"
            ),
            "{text}"
        );
        assert!(!text.contains("call_always_running"), "{text}");
    }
}

/// Ruled contract: folded Joint rows render in text like JSON —
/// the rows stay beside a one-line coverage note naming why live
/// per-key tracking is unavailable (owner "data always" + "partial,
/// never stop"). The "no key can be named yet" sentence appears only
/// when there are truly no rows, never beside retained rows.
#[test]
fn key_ops_line_folded_rows_render_with_coverage_note() {
    let mut observations = populated(9);
    observations.status = ObsStatus::Partial;
    observations.reason = "live_joint_feed_absent";
    observations
        .key_operations
        .push(key_row("sign", "key", 4, 0, 0, "operations"));
    let presentation = key_ops_presentation(observations);
    let concise = render_snapshot_with_verbosity(&presentation, crate::cli::TextVerbosity::Concise);
    let block = key_ops_block(&concise);
    assert_eq!(
        block,
        vec![
            "key operations: 0 keys on 1 provider; rev 9 partial; 0 sessions",
            "  live per-key tracking unavailable; retained rows continue",
            "  unidentified provider: sign 4 completed, 0 returned errors, 0 active operations",
        ],
        "folded rows render beside the coverage note:\n{concise}"
    );
    assert!(
        !concise.contains("no key can be named yet"),
        "rows exist, so no such sentence:\n{concise}"
    );
    let verbose = render_snapshot_with_verbosity(&presentation, crate::cli::TextVerbosity::Verbose);
    assert!(
        verbose.contains(
            "  live per-key tracking unavailable; retained rows continue \
             (reason: live_joint_feed_absent)"
        ),
        "verbose pairs the machine reason:\n{verbose}"
    );
    // Positive control: JSON carries the same rows beside the same
    // status and reason.
    let document =
        serde_json::to_value(object_observations_json(&presentation.object_observations)).unwrap();
    assert_eq!(
        document.get("status").and_then(|value| value.as_str()),
        Some("partial")
    );
    assert_eq!(
        document.get("reason").and_then(|value| value.as_str()),
        Some("live_joint_feed_absent")
    );
    assert_eq!(
        document
            .get("key_operations")
            .and_then(serde_json::Value::as_array)
            .map(Vec::len),
        Some(1),
        "JSON keeps the folded row"
    );
}

/// Ruled contract, no-rows leg: a partial section with retained
/// counts but no key rows names plain counts in its coverage note —
/// still never the "no key can be named yet" sentence, which is
/// reserved for the truly rowless unavailable section.
#[test]
fn key_ops_line_folded_without_rows_names_plain_counts() {
    let mut observations = populated(9);
    observations.status = ObsStatus::Partial;
    observations.reason = "live_joint_feed_absent";
    observations.add_unattributed("started_before_attach", 2);
    let presentation = key_ops_presentation(observations);
    let concise = render_snapshot_with_verbosity(&presentation, crate::cli::TextVerbosity::Concise);
    let block = key_ops_block(&concise);
    assert_eq!(
        block,
        vec![
            "key operations: 0 keys on 0 providers; rev 9 partial; 0 sessions",
            "  live per-key tracking unavailable; plain counts only",
            "  no key operations observed",
            "  not attributed: started_before_attach 2",
        ],
        "counts render beside the coverage note:\n{concise}"
    );
    assert!(
        !concise.contains("no key can be named yet"),
        "counts exist, so no such sentence:\n{concise}"
    );
}

#[test]
fn key_ops_line_counts_not_attributed_beside_exact_rows() {
    // The level is shared by all tests: another one may have set it.
    let _level =
        crate::cli::VerbosityTestGuard::set(crate::cli::TextVerbosity::Concise);
    let mut observations = populated(9);
    observations.status = ObsStatus::Partial;
    observations.reason = "authority_lost";
    observations
        .key_operations
        .push(key_row("sign", "key", 4, 0, 0, "operations"));
    observations.add_unattributed("record_lost", 2);
    observations.add_unattributed("proof_refused_fallback", 3);
    let presentation = key_ops_presentation(observations);
    let snapshot = render_snapshot(&presentation);
    let block = key_ops_block(&snapshot);
    assert_eq!(
        block,
        vec![
            "key operations: 0 keys on 1 provider; rev 9 partial; 0 sessions",
            "  per-key tracking lost some calls; exact rows continue",
            "  unidentified provider: sign 4 completed, 0 returned errors, 0 active operations",
            "  not attributed: record_lost 2",
            "  not attributed: proof_refused_fallback 3",
        ],
        "exact rows stay, counts sit beside them in frozen order:\n{snapshot}"
    );
}

/// v0.7.0 issue 2: a partial section whose rows continue never reads
/// "stopped" — the reason names the loss while the exact rows beside
/// it continue. Both key rows and unknown rows count as continuing
/// rows; the machine reason stays `authority_lost` (verbose only).
#[test]
fn key_ops_line_partial_authority_lost_with_rows_names_continuing_rows() {
    // The level is shared by all tests: another one may have set it.
    let _level =
        crate::cli::VerbosityTestGuard::set(crate::cli::TextVerbosity::Concise);
    for (label, mut observations) in [
        ("key row", {
            let mut observations = populated(9);
            observations.status = ObsStatus::Partial;
            observations.reason = "authority_lost";
            observations
                .key_operations
                .push(key_row("sign", "key", 4, 0, 0, "operations"));
            observations
        }),
        ("unknown row", {
            let mut observations = populated(9);
            observations.status = ObsStatus::Partial;
            observations.reason = "authority_lost";
            observations
                .unknown_key_operations
                .push(unknown_row("sign", 4, 0, 0, "operations"));
            observations
        }),
    ] {
        observations.add_unattributed("record_lost", 2);
        let presentation = key_ops_presentation(observations);
        let snapshot = render_snapshot(&presentation);
        let block = key_ops_block(&snapshot);
        let reason = block
            .iter()
            .find(|line| line.contains("per-key tracking lost some calls"))
            .unwrap_or_else(|| panic!("{label}: the reason line: {snapshot}"));
        assert_eq!(
            *reason, "  per-key tracking lost some calls; exact rows continue",
            "{label}: the reason matches the continuing rows: {snapshot}"
        );
        let text = block.join("\n");
        assert!(
            !text.contains("stopped"),
            "{label}: nothing reads stopped while rows continue: {snapshot}"
        );
        assert!(
            !text.contains("authority_lost"),
            "{label}: concise keeps the machine reason out: {snapshot}"
        );
        let verbose =
            render_snapshot_with_verbosity(&presentation, crate::cli::TextVerbosity::Verbose);
        let verbose_block = key_ops_block(&verbose);
        assert!(
            verbose_block
                .iter()
                .any(|line| line.contains("(reason: authority_lost)")),
            "{label}: verbose keeps the machine reason: {verbose}"
        );
    }
}

/// v0.7.0 issue 2 (pin): a partial `authority_lost` section with no
/// rows at all (counts only) keeps reading "stopped" — nothing
/// continues, so the stopped wording is accurate there, as in the
/// unavailable section.
#[test]
fn key_ops_line_partial_authority_lost_without_rows_keeps_stopped() {
    // The level is shared by all tests: another one may have set it.
    let _level =
        crate::cli::VerbosityTestGuard::set(crate::cli::TextVerbosity::Concise);
    let mut observations = populated(9);
    observations.status = ObsStatus::Partial;
    observations.reason = "authority_lost";
    observations.add_unattributed("record_lost", 2);
    assert!(observations.key_operations.is_empty());
    assert!(observations.unknown_key_operations.is_empty());
    let presentation = key_ops_presentation(observations);
    let snapshot = render_snapshot(&presentation);
    let block = key_ops_block(&snapshot);
    assert!(
        block.contains(&"  per-key tracking stopped; plain counts are unaffected"),
        "counts-only partial keeps stopped: {snapshot}"
    );
}

/// DEMO-4: a first-observed key row under the `unknown` metadata
/// label reads in text as type unknown (not established while
/// observed), beside the exact tallies. The text claims no timing it
/// cannot prove (the key may predate attach or its attribute call may
/// simply be unobserved).
#[test]
fn key_ops_line_names_unknown_type_not_established_while_observed() {
    // The level is shared by all tests: another one may have set it.
    let _level =
        crate::cli::VerbosityTestGuard::set(crate::cli::TextVerbosity::Concise);
    let mut observations = populated(9);
    let mut row = key_row("sign", "key", 2, 0, 0, "operations");
    row.metadata_at_use = "unknown";
    observations.key_operations.push(row);
    let presentation = key_ops_presentation(observations);
    let snapshot = render_snapshot(&presentation);
    let block = key_ops_block(&snapshot);
    assert_eq!(
        block,
        vec![
            "key operations: 0 keys on 1 provider; rev 9 populated; 0 sessions",
            "  unidentified provider: sign 2 completed, 0 returned errors, 0 active operations",
            "  type unknown (not established while observed) (1 key row)",
        ],
        "the tallies stay exact, the unknown type is named, never guessed:\n{snapshot}"
    );
}

/// Controller KEYMETA-T1 rulings 2026-11-16, ruling 2: objects
/// created from templates beyond eight slots name the truncation in
/// verbose text with the same reason string the unseen fields carry
/// in JSON; concise stays quiet. Counts only — never object detail.
#[test]
fn key_ops_verbose_names_truncated_creation_templates() {
    let mut observations = populated(9);
    let mut first = object_row(11);
    first.creation_truncated = true;
    let mut second = object_row(12);
    second.creation_truncated = true;
    observations.objects.push(first);
    observations.objects.push(object_row(13));
    observations.objects.push(second);
    let presentation = key_ops_presentation(observations);
    let verbose = render_snapshot_with_verbosity(&presentation, crate::cli::TextVerbosity::Verbose);
    let block = key_ops_block(&verbose);
    assert!(
        block.contains(&"  template truncated (first 8 attributes captured) (2 objects)"),
        "verbose names the truncation count:\n{verbose}"
    );
    let concise = render_snapshot_with_verbosity(&presentation, crate::cli::TextVerbosity::Concise);
    assert!(
        !concise.contains("template truncated"),
        "concise stays quiet:\n{concise}"
    );
}

/// Verbose names unknown-row mechanism detail per row (name and
/// count); concise stays quiet.
#[test]
fn key_ops_verbose_names_unknown_row_mechanisms() {
    // The level is shared by all tests: another one may have set it.
    let _level =
        crate::cli::VerbosityTestGuard::set(crate::cli::TextVerbosity::Concise);
    use crate::key_operation_projection::UnknownMechCount;
    let mut observations = populated(9);
    let mut row = unknown_row("generate_key_pair", 2, 0, 0, "operations");
    row.reason = "not_applicable";
    row.mechanisms = vec![UnknownMechCount {
        mechanism: 0xCE53_4380,
        terminals: 2,
    }];
    observations.unknown_key_operations.push(row);
    let presentation = key_ops_presentation(observations);
    let verbose = render_snapshot_with_verbosity(&presentation, crate::cli::TextVerbosity::Verbose);
    let block = key_ops_block(&verbose);
    assert!(
        block.contains(
            &"  unknown key row generate_key_pair/not_applicable: CKM_NSS_ML_KEM_KEY_PAIR_GEN terminals=2"
        ),
        "verbose names the unknown-row mechanism:\n{verbose}"
    );
    let concise = render_snapshot(&presentation);
    assert!(
        !concise.contains("CKM_NSS_ML_KEM_KEY_PAIR_GEN"),
        "concise stays quiet:\n{concise}"
    );
}

/// Fix round 3: Edwards/Montgomery objects whose curve is mismatched or
/// unestablished name the curve reason in verbose text with the same
/// string the curve field carries in JSON; concise stays quiet. Counts
/// only — never object detail.
#[test]
fn key_ops_verbose_names_unusable_curve_reasons() {
    const CURVE_REASON: &str = "curve unusable for key type";
    let mut observations = populated(9);
    let mut first = object_row(11);
    first.established.ec_params.reason = Some(CURVE_REASON);
    let mut second = object_row(12);
    second.established.ec_params.reason = Some(CURVE_REASON);
    observations.objects.push(first);
    observations.objects.push(object_row(13));
    observations.objects.push(second);
    let presentation = key_ops_presentation(observations);
    let verbose = render_snapshot_with_verbosity(&presentation, crate::cli::TextVerbosity::Verbose);
    let block = key_ops_block(&verbose);
    let expected = format!("  {CURVE_REASON} (2 objects)");
    assert!(
        block.contains(&expected.as_str()),
        "verbose names the curve count:\n{verbose}"
    );
    let concise = render_snapshot_with_verbosity(&presentation, crate::cli::TextVerbosity::Concise);
    assert!(
        !concise.contains(CURVE_REASON),
        "concise stays quiet:\n{concise}"
    );
}

/// Fix round 4 (t3 M3): objects whose creation template was only
/// partly read name the partly-read reason in verbose text with the
/// same string the unseen fields carry in JSON; concise stays
/// quiet. Counts only — never object detail.
#[test]
fn key_ops_verbose_names_partly_read_templates() {
    const PARTLY_READ: &str = "template partly read";
    let mut observations = populated(9);
    let mut first = object_row(11);
    first.established.value_len.reason = Some(PARTLY_READ);
    let mut second = object_row(12);
    second.requested.ec_params.reason = Some(PARTLY_READ);
    observations.objects.push(first);
    observations.objects.push(object_row(13));
    observations.objects.push(second);
    let presentation = key_ops_presentation(observations);
    let verbose = render_snapshot_with_verbosity(&presentation, crate::cli::TextVerbosity::Verbose);
    let block = key_ops_block(&verbose);
    let expected = format!("  {PARTLY_READ} (2 objects)");
    assert!(
        block.contains(&expected.as_str()),
        "verbose names the partly-read count:\n{verbose}"
    );
    let concise = render_snapshot_with_verbosity(&presentation, crate::cli::TextVerbosity::Concise);
    assert!(
        !concise.contains(PARTLY_READ),
        "concise stays quiet:\n{concise}"
    );
}

#[test]
fn key_ops_line_not_requested_says_how_to_record() {
    let presentation =
        key_ops_presentation(ObjectObservations::unavailable(7, "journal_unavailable"));
    let snapshot = render_snapshot(&presentation);
    assert_eq!(
        key_ops_line(&snapshot),
        "key operations: not recorded; add --key-operations",
        "an option that was not given is named:\n{snapshot}"
    );
    let document = crate::inventory::render_json_from_presentation(&presentation);
    assert_eq!(
        document["object_observations"]["reason"],
        "journal_unavailable"
    );
}

/// The remedy gap the seal path notes when `--key-operations` was
/// requested but no semantic subset minted.
fn subset_refused_gap(reason: &str) -> GapView {
    GapView {
        caller: None,
        module: None,
        pid: None,
        subject: "key operations unavailable".into(),
        reason: reason.into(),
        budget: None,
        repeats: 1,
    }
}

#[test]
fn key_ops_line_subset_refused_names_manifest_for_softhsm() {
    // Requested tracking, refused subset, one SoftHSM module: the
    // line names the provider by file name like any other provider,
    // plus the rerun, never tracking-off.
    let mut presentation =
        key_ops_presentation(ObjectObservations::unavailable(7, "journal_unavailable"));
    presentation.modules[0].paths = vec!["/usr/lib64/pkcs11/libsofthsm2.so".into()];
    presentation.gaps.push(subset_refused_gap(
        "subset refused (incomplete_provider); provider function tables cannot be verified \
         without operator attestation: rerun with --manifest <manifest.json> for per-key rows; \
         broad inventory continues with S1 mechanisms and API results",
    ));
    let snapshot = render_snapshot(&presentation);
    assert_eq!(
        key_ops_line(&snapshot),
        "key operations: the function table of /usr/lib64/pkcs11/libsofthsm2.so cannot be verified \
         without --manifest; rerun with --manifest",
        "the SoftHSM line names the file and the rerun:\n{snapshot}"
    );
}

#[test]
fn key_ops_line_subset_refused_names_full_path_for_other_providers() {
    // Same refusal, an unfamiliar provider file: the line names the
    // file's full path, never a guessed product.
    let mut presentation =
        key_ops_presentation(ObjectObservations::unavailable(7, "journal_unavailable"));
    presentation.modules[0].paths = vec!["/opt/vendor/libfoo-pkcs11.so".into()];
    presentation.gaps.push(subset_refused_gap(
        "subset refused (incomplete_provider); rerun with --manifest <manifest.json>",
    ));
    let snapshot = render_snapshot(&presentation);
    assert_eq!(
        key_ops_line(&snapshot),
        "key operations: the function table of /opt/vendor/libfoo-pkcs11.so cannot be verified \
         without --manifest; rerun with --manifest",
        "generic providers read by full path:\n{snapshot}"
    );
}

#[test]
fn key_ops_line_subset_refused_without_single_module_stays_generic() {
    // Same refusal, zero or several modules: no single provider is
    // nameable, so the line stays generic but still remedies.
    for extra in [false, true] {
        let mut presentation =
            key_ops_presentation(ObjectObservations::unavailable(7, "journal_unavailable"));
        if extra {
            let mut second = presentation.modules[0].clone();
            second.paths = vec!["/opt/vendor/libfoo-pkcs11.so".into()];
            presentation.modules.push(second);
        } else {
            presentation.modules.clear();
        }
        presentation.gaps.push(subset_refused_gap(
            "subset refused (incomplete_provider); rerun with --manifest <manifest.json>",
        ));
        let snapshot = render_snapshot(&presentation);
        assert_eq!(
            key_ops_line(&snapshot),
            "key operations: provider function tables cannot be verified \
             without --manifest; rerun with --manifest",
            "extra={extra}: generic but remedied:\n{snapshot}"
        );
    }
}

#[test]
fn key_ops_line_requested_without_manifest_names_manifest() {
    let mut presentation =
        key_ops_presentation(ObjectObservations::unavailable(7, "journal_unavailable"));
    presentation.key_operations_requested = true;
    presentation.manifests_present = false;
    let snapshot = render_snapshot(&presentation);
    assert_eq!(
        key_ops_line(&snapshot),
        "key operations: requested, but per-key tracking needs --manifest",
        "requested without a manifest never reads 'off':\n{snapshot}"
    );
}

#[test]
fn key_ops_line_manifest_path_refusal_names_check_remedy() {
    // Manifest-path refusal: the summary names the file but remedies
    // with check-the-manifest, never the rerun.
    let mut presentation =
        key_ops_presentation(ObjectObservations::unavailable(7, "journal_unavailable"));
    presentation.modules[0].paths = vec!["/opt/vendor/libfoo-pkcs11.so".into()];
    presentation.gaps.push(subset_refused_gap(
        "subset refused (incomplete_provider); provider function tables cannot be verified \
         from the supplied --manifest inputs: check the manifest inputs for per-key rows; \
         broad inventory continues with S1 mechanisms and API results",
    ));
    let snapshot = render_snapshot(&presentation);
    assert_eq!(
        key_ops_line(&snapshot),
        "key operations: the function table of /opt/vendor/libfoo-pkcs11.so cannot be verified \
         from the supplied --manifest inputs; check the manifest",
        "manifest-path line checks, never reruns:\n{snapshot}"
    );
}

#[test]
fn key_ops_line_requested_with_manifest_and_no_gap_stays_off() {
    // The level is shared by all tests: another one may have set it.
    let _level =
        crate::cli::VerbosityTestGuard::set(crate::cli::TextVerbosity::Concise);
    // Requested with a manifest but no start was recorded and no gap
    // exists (no start was refused): the conservative fallthrough is
    // "off", and only the manifest-less request names --manifest.
    let mut presentation =
        key_ops_presentation(ObjectObservations::unavailable(7, "journal_unavailable"));
    presentation.key_operations_requested = true;
    presentation.manifests_present = true;
    let snapshot = render_snapshot(&presentation);
    assert_eq!(
        key_ops_line(&snapshot),
        "key operations: not reported (per-key tracking is off)",
        "manifested request without a gap stays off:\n{snapshot}"
    );
}

/// Item 6: concise folds a denied live-capture refusal to one short
/// clause; the full host summary stays verbose-only.
#[test]
fn concise_gap_summary_folds_denied_capture_refusal() {
    let mut presentation =
        key_ops_presentation(ObjectObservations::unavailable(7, "journal_unavailable"));
    presentation.gaps.clear();
    let stored = "live capture refused: live capture needs CAP_BPF (load BPF programs and attach \
        probes); needs CAP_PERFMON (load BPF programs alongside CAP_BPF): the kernel refused to load \
        p11scope's BPF programs (Operation not permitted). Grant the minimal set: sudo setcap \
        'cap_bpf,cap_checkpoint_restore,cap_dac_read_search,cap_perfmon,cap_sys_ptrace=ep' \
        /usr/bin/p11scope, or use 'p11scope inspect --pid N' for a scan without capture; grant \
        the minimal capability set for full capture (see 'p11scope doctor')";
    presentation
        .gaps
        .push(named_gap("native usage feed unavailable", stored));
    let concise = render_snapshot_with_verbosity(&presentation, crate::cli::TextVerbosity::Concise);
    let block = gaps_block(&concise);
    // The group line would run past 100 chars, so the reason gives way
    // (marked) while the short machine-name subject stays whole.
    assert_eq!(
        block,
        vec![
            "gaps: 1",
            "  1 x native usage feed unavailable - live capture refused (missing capabilities); run \
             'p11scope...",
        ],
        "the concise gaps block:\n{concise}"
    );
    assert!(
        block[1].chars().count() <= 100,
        "over 100 chars: {:?}",
        block[1]
    );
    assert!(!concise.contains("Operation not permitted"), "{concise}");
    let verbose = render_snapshot_with_verbosity(&presentation, crate::cli::TextVerbosity::Verbose);
    assert!(verbose.contains(stored), "{verbose}");
}

/// Item 6: a non-denied refusal (old kernel, verifier) folds without
/// sudo advice; sudo cannot help there.
#[test]
fn concise_gap_summary_folds_unproven_capture_refusal() {
    let mut presentation =
        key_ops_presentation(ObjectObservations::unavailable(7, "journal_unavailable"));
    presentation.gaps.clear();
    let stored = "live capture did not start: loading p11scope's BPF \
        programs failed (Permission denied); run 'p11scope doctor' for host readiness, or use \
        'p11scope inspect --pid N' for a scan without capture";
    presentation
        .gaps
        .push(named_gap("native usage feed unavailable", stored));
    let concise = render_snapshot_with_verbosity(&presentation, crate::cli::TextVerbosity::Concise);
    let block = gaps_block(&concise);
    assert_eq!(
        block,
        vec![
            "gaps: 1",
            "  1 x native usage feed unavailable - live capture did not start (see 'p11scope doctor')",
        ],
        "the concise gaps block:\n{concise}"
    );
    assert!(!concise.contains("sudo"), "{concise}");
    let verbose = render_snapshot_with_verbosity(&presentation, crate::cli::TextVerbosity::Verbose);
    assert!(verbose.contains(stored), "{verbose}");
}
