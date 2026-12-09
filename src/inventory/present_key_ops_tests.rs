//! SPDX-License-Identifier: GPL-3.0-or-later
//! SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
//! Family-28 key-operation text summary: the `key operations:` block
//! `render_snapshot` prints directly after the `coverage:` line — one
//! header line plus one indented line per provider and category. Counts
//! per operation category from the shared `ObjectObservations` — the
//! same tallies the dashboard line shows, never object identity.

use super::*;
use crate::discovery::caller_registry::ModuleId;
use crate::discovery::caller_registry::RegistryLimits;
use crate::discovery::caller_registry::instance_input::{InstanceLifecycle, RegistryInstanceId};
use crate::discovery::inventory_workload::{Harness, ScaleSpec};
use crate::inventory_dashboard::{DashboardState, DisplayFrame, LogTail, Viewport, render_frame};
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
        inferred: None,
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
fn key_ops_line_journal_unavailable_names_tracking_off() {
    let presentation =
        key_ops_presentation(ObjectObservations::unavailable(7, "journal_unavailable"));
    let snapshot = render_snapshot(&presentation);
    assert_eq!(
        key_ops_line(&snapshot),
        "key operations: not reported (per-key tracking is off)",
        "journal_unavailable names tracking off:\n{snapshot}"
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
    let stored = "live capture refused (live capture needs CAP_BPF (load BPF programs and attach \
        probes); needs CAP_PERFMON (load BPF programs alongside CAP_BPF): the kernel refused to load \
        p11scope's BPF programs (Operation not permitted). Grant the minimal set: sudo setcap \
        'cap_bpf,cap_checkpoint_restore,cap_dac_read_search,cap_perfmon,cap_sys_ptrace=ep' \
        /usr/bin/p11scope, or use 'p11scope inspect --pid N' for a scan without capture.); grant \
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
    let stored = "live capture refused (live capture did not start: loading p11scope's BPF \
        programs failed (Permission denied); run 'p11scope doctor' for host readiness, or use \
        'p11scope inspect --pid N' for a scan without capture.)";
    presentation
        .gaps
        .push(named_gap("native usage feed unavailable", stored));
    let concise = render_snapshot_with_verbosity(&presentation, crate::cli::TextVerbosity::Concise);
    let block = gaps_block(&concise);
    assert_eq!(
        block,
        vec![
            "gaps: 1",
            "  1 x native usage feed unavailable - live capture refused (see 'p11scope doctor')",
        ],
        "the concise gaps block:\n{concise}"
    );
    assert!(!concise.contains("sudo"), "{concise}");
    let verbose = render_snapshot_with_verbosity(&presentation, crate::cli::TextVerbosity::Verbose);
    assert!(verbose.contains(stored), "{verbose}");
}

/// The old-kernel auto-fallback gap folds to one short clause naming
/// the missing counts; the full host summary stays verbose-only.
#[test]
fn concise_gap_summary_folds_old_kernel_counts_gap() {
    let mut presentation =
        key_ops_presentation(ObjectObservations::unavailable(7, "journal_unavailable"));
    presentation.gaps.clear();
    let stored = "call counts unavailable on this host: live capture unavailable: attaching \
        p11scope's probes is not supported on this host (Operation not supported)";
    presentation
        .gaps
        .push(named_gap("native usage feed unavailable", stored));
    let concise = render_snapshot_with_verbosity(&presentation, crate::cli::TextVerbosity::Concise);
    let block = gaps_block(&concise);
    assert_eq!(
        block,
        vec![
            "gaps: 1",
            "  1 x native usage feed unavailable - call counts unavailable on this host (see \
             'p11scope doctor')",
        ],
        "the concise gaps block:\n{concise}"
    );
    assert!(
        block[1].chars().count() <= 100,
        "over 100 chars: {:?}",
        block[1]
    );
    assert!(!concise.contains("Invalid argument"), "{concise}");
    let verbose = render_snapshot_with_verbosity(&presentation, crate::cli::TextVerbosity::Verbose);
    assert!(verbose.contains(stored), "{verbose}");
}

#[test]
fn key_ops_line_manifest_path_refusal_without_single_module_stays_generic() {
    // Manifest-path refusal, zero or several modules: no single
    // provider is nameable, so the line stays generic but still
    // names the check remedy.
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
            "subset refused (incomplete_provider); provider function tables cannot be verified \
             from the supplied --manifest inputs: check the manifest inputs for per-key rows; \
             broad inventory continues with S1 mechanisms and API results",
        ));
        let snapshot = render_snapshot(&presentation);
        assert_eq!(
            key_ops_line(&snapshot),
            "key operations: provider function tables cannot be verified \
             from the supplied --manifest inputs; check the manifest",
            "extra={extra}: generic but checked:\n{snapshot}"
        );
    }
}

#[test]
fn key_ops_line_requested_but_refused_names_request_not_tracking_off() {
    // The flag was given but the seal refused (subset or journal
    // start): the `key operations unavailable` gap proves tracking was
    // wanted, so the header names the request and the cause, never
    // tracking-off — one wording per state (I1).
    for reason in [
        "subset refused; broad inventory continues with S1 mechanisms and API results",
        "journal-pair-missing: p11scope-journal-btf; broad inventory continues with S1 mechanisms and API results",
    ] {
        let mut presentation =
            key_ops_presentation(ObjectObservations::unavailable(7, "journal_unavailable"));
        presentation.gaps.push(GapView {
            caller: None,
            module: None,
            pid: None,
            subject: "key operations unavailable".into(),
            reason: reason.into(),
            budget: None,
            repeats: 1,
        });
        let snapshot = render_snapshot(&presentation);
        let line = key_ops_line(&snapshot);
        let want = format!(
            "key operations: requested, but per-key tracking did not start ({})",
            reason.split(';').next().unwrap().trim()
        );
        assert_eq!(line, want, "reason={reason:?}:\n{snapshot}");
        assert!(
            !line.contains("tracking is off"),
            "a refused request never reads tracking-off: {line}"
        );
    }
}

#[test]
fn key_ops_line_names_unreadable_kernel_config_with_next_step() {
    // The 0.7.2 container case: the typed refusal's operator text is the
    // gap's first segment, so the header carries the plain cause and the
    // next step on one line.
    let refusal = crate::inventory_semantics::SemanticRefusal::InstanceTracking(
        crate::attach::InstanceHooksCause::KernelConfigUnreadable,
    );
    let mut presentation =
        key_ops_presentation(ObjectObservations::unavailable(7, "journal_unavailable"));
    presentation.gaps.push(GapView {
        caller: None,
        module: None,
        pid: None,
        subject: "key operations unavailable".into(),
        reason: format!(
            "{}; broad inventory continues with S1 mechanisms and API results",
            refusal.plain_reason()
        ),
        budget: None,
        repeats: 1,
    });
    let snapshot = render_snapshot(&presentation);
    assert_eq!(
        key_ops_line(&snapshot),
        "key operations: requested, but per-key tracking did not start (no readable kernel \
         build config proves the kernel was built without LTO, so provider instances cannot \
         be tracked (instance_tracking_unavailable:kernel_config_unreadable), next: make \
         /boot/config-$(uname -r) readable to p11scope (in a container add -v \
         /boot:/boot:ro))",
        "{snapshot}"
    );
}

#[test]
fn key_ops_line_names_a_seal_that_no_provider_stayed_for() {
    // The owner's busy desktop: the header names the plain cause and the
    // next step, and no longer suggests narrowing to --pid or --module.
    let mut presentation =
        key_ops_presentation(ObjectObservations::unavailable(7, "journal_unavailable"));
    presentation.gaps.push(GapView {
        caller: None,
        module: None,
        pid: None,
        subject: "key operations unavailable".into(),
        reason: crate::inventory::unseated_scan_seal_reason(16, 5),
        budget: None,
        repeats: 1,
    });
    let snapshot = render_snapshot(&presentation);
    assert_eq!(
        key_ops_line(&snapshot),
        "key operations: requested, but per-key tracking did not start (no provider stayed \
         loaded for 8 consecutive scans (16 scans ran, longest 5), next: rerun with a longer \
         --duration or pass --manifest <manifest.json> for per-key rows)",
        "{snapshot}"
    );
}

#[test]
fn key_ops_line_populated_counts_primary_once() {
    let mut observations = populated(3);
    observations.sessions.push(SessionRow {
        session: 7,
        origin: "opened",
        status: "live",
    });
    observations.objects.push(object_row(11));
    observations
        .key_operations
        .push(key_row("sign", "key", 2, 1, 0, "operations"));
    // The secondary association stands beside the primary's row: its
    // large counts must never leak into the tally (H9 §82).
    observations
        .key_operations
        .push(key_row("sign", SECONDARY_ROLE, 100, 50, 25, "operations"));
    observations
        .unknown_key_operations
        .push(unknown_row("sign", 3, 0, 1, "operations"));
    let presentation = key_ops_presentation(observations);
    let snapshot = render_snapshot(&presentation);
    assert_eq!(
        key_ops_block(&snapshot),
        vec![
            "key operations: 1 key on 1 provider; rev 3 populated; 1 session",
            "  unidentified provider: sign 2 completed, 1 returned an error, 0 active operations",
            "  unknown keys: sign 3 completed, 0 returned errors, 1 active operations",
        ],
        "primary + unknown only, secondary never double-counted:\n{snapshot}"
    );
}

#[test]
fn key_ops_line_stale_shows_reason() {
    let mut observations = ObjectObservations::unavailable(9, "bootstrap_unavailable");
    observations.status = ObsStatus::Stale;
    observations.reason = "publication_budget_exhausted";
    let presentation = key_ops_presentation(observations);
    let snapshot = render_snapshot(&presentation);
    assert_eq!(
        key_ops_block(&snapshot),
        vec![
            "key operations: 0 keys on 0 providers; rev 9 stale; 0 sessions",
            "  key publication hit its budget; plain counts are unaffected",
            "  no key operations observed",
        ],
        "stale names its reason:\n{snapshot}"
    );
}

#[test]
fn key_ops_line_lossless_large_values() {
    let mut observations = populated(5);
    observations.key_operations.push(key_row(
        "sign",
        "key",
        18_446_744_073_709_551_614,
        0,
        0,
        "operations",
    ));
    observations
        .key_operations
        .push(key_row("verify", "key", u64::MAX, 0, 0, "operations"));
    let presentation = key_ops_presentation(observations);
    let snapshot = render_snapshot(&presentation);
    let block = key_ops_block(&snapshot);
    assert_eq!(
        block,
        vec![
            "key operations: 0 keys on 1 provider; rev 5 populated; 0 sessions",
            "  unidentified provider: sign 18446744073709551614 completed, 0 returned errors, 0 active operations",
            "  unidentified provider: verify 18446744073709551615 completed, 0 returned errors, 0 active operations",
        ],
        "u64 digits render exactly, categories in order:\n{snapshot}"
    );
    // The documented exception to the 100-char cap: exact digits win,
    // so a pathological tally beside a fixed label exceeds it rather
    // than truncating counts.
    assert!(
        block[2].chars().count() > 100,
        "counts stay exact past the cap: {:?}",
        block[2]
    );
}

#[test]
fn key_ops_line_matches_dashboard_tallies() {
    let mut observations = populated(11);
    observations.sessions.push(SessionRow {
        session: 7,
        origin: "opened",
        status: "live",
    });
    observations.objects.push(object_row(11));
    observations.objects.push(object_row(12));
    observations
        .key_operations
        .push(key_row("sign", "key", 2, 1, 3, "operations"));
    observations
        .key_operations
        .push(key_row("wrap", "wrapping_key", 4, 0, 1, "operations"));
    observations
        .key_operations
        .push(key_row("wrap", SECONDARY_ROLE, 40, 41, 42, "operations"));
    observations
        .unknown_key_operations
        .push(unknown_row("sign", 5, 6, 7, "operations"));
    let presentation = key_ops_presentation(observations.clone());
    let snapshot = render_snapshot(&presentation);
    let text_tallies = snapshot_tallies(&snapshot);
    let frame_line = dashboard_projection_line(&presentation);
    let frame_tallies = dashboard_tallies(&frame_line);
    assert_eq!(
        text_tallies, frame_tallies,
        "text and dashboard agree per category"
    );
    assert_eq!(
        text_tallies,
        vec![("sign", 7, 7, 10), ("wrap", 4, 0, 1)],
        "primary + unknown only, category order"
    );

    // Negative control: a different projection disagrees.
    let mut other = observations;
    other.key_operations[0].completed = 200;
    let other_presentation = key_ops_presentation(other);
    let other_line = dashboard_projection_line(&other_presentation);
    let other_frame = dashboard_tallies(&other_line);
    assert_ne!(
        text_tallies, other_frame,
        "the comparison is sensitive to the tallies"
    );
}

/// F5: the tally says what happened to the call ("returned an
/// error/errors"), not "failed" (which reads as an observer failure).
/// JSON keys stay `failed`.
#[test]
fn key_ops_tally_says_returned_an_error_not_failed() {
    let mut observations = populated(3);
    observations
        .key_operations
        .push(key_row("sign", "key", 2, 1, 0, "operations"));
    observations
        .key_operations
        .push(key_row("verify", "key", 5, 2, 0, "operations"));
    let presentation = key_ops_presentation(observations);
    let snapshot = render_snapshot(&presentation);
    let block = key_ops_block(&snapshot).join("\n");
    assert!(
        block.contains("1 returned an error"),
        "singular tally missing: {block}"
    );
    assert!(
        block.contains("2 returned errors"),
        "plural tally missing: {block}"
    );
    assert!(
        !block.contains(" failed"),
        "observer-failure wording leaked: {block}"
    );
}

/// F5: the dashboard projection line spells its fields (sessions,
/// keys, per-key rows, unattributed rows, revision, refused), not
/// `sess/obj/krows/urows/rev`.
#[test]
fn dashboard_projection_line_spells_fields() {
    let mut observations = populated(91);
    observations.status = ObsStatus::Populated;
    observations.reason = "none";
    observations.sessions.push(SessionRow {
        session: 7,
        origin: "opened",
        status: "live",
    });
    observations.objects.push(object_row(11));
    observations
        .key_operations
        .push(key_row("sign", "key", 2, 1, 0, "operations"));
    let presentation = key_ops_presentation(observations);
    let mut tail = LogTail::bounded();
    tail.push("p11scope: pass 1: f5");
    let frame = DisplayFrame {
        presentation: std::sync::Arc::new(presentation),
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
    let line = text
        .replace("\x1b[H", "")
        .replace("\x1b[K", "")
        .lines()
        .find(|line| line.contains("rev"))
        .expect("projection line")
        .to_string();
    for plain in [
        "revision",
        "sessions",
        "per-key rows",
        "unattributed rows",
        "refused",
    ] {
        assert!(line.contains(plain), "{plain} missing: {line}");
    }
    for abbrev in ["sess ", "krows", "urows", " rev "] {
        assert!(!line.contains(abbrev), "{abbrev} leaked: {line}");
    }
}

#[test]
fn key_ops_line_carries_no_object_identity() {
    let mut observations = populated(13);
    observations.sessions.push(SessionRow {
        session: 123_456_789,
        origin: "first_observed",
        status: "live",
    });
    let mut row = object_row(987_654_321_098);
    row.label = Some("label-7X-secret");
    row.requested.value_len = MetadataField {
        status: "value",
        scalar: Some(42421),
        curve: None,
        source: None,
        reason: None,
    };
    row.established.ec_params = MetadataField {
        status: "value",
        scalar: None,
        curve: Some("secp384r1"),
        source: Some("query"),
        reason: None,
    };
    observations.objects.push(row);
    let mut key = key_row("sign", "key", 2, 0, 1, "operations");
    key.instance = "instance-9Z-private".to_string();
    key.object = 987_654_321_098;
    observations.key_operations.push(key);
    let presentation = key_ops_presentation(observations.clone());
    let snapshot = render_snapshot(&presentation);
    // The whole concise block carries counts only, never identity — the
    // header and every provider line, not just the header.
    let block = key_ops_block(&snapshot).join("\n");
    for forbidden in [
        "987654321098",
        "123456789",
        "label-7X-secret",
        "42421",
        "secp384r1",
        "instance-9Z-private",
    ] {
        assert!(
            !block.contains(forbidden),
            "text block carries no object identity ({forbidden}): {block}"
        );
    }
    // Positive control: the JSON section still carries every token.
    let document = serde_json::to_string(&object_observations_json(&observations)).unwrap();
    for token in [
        "987654321098",
        "123456789",
        "label-7X-secret",
        "42421",
        "secp384r1",
        "instance-9Z-private",
    ] {
        assert!(
            document.contains(token),
            "JSON keeps the identity token ({token})"
        );
    }
}

fn named_gap(subject: &str, reason: &str) -> GapView {
    GapView {
        caller: None,
        module: None,
        pid: None,
        subject: subject.into(),
        reason: reason.into(),
        budget: None,
        repeats: 1,
    }
}

/// A linked lane with observed semantic calls and no Joint feed or
/// birth refusal names its `bootstrap_unavailable` once; the twins
/// (no calls, a named refusal, any other reason) add nothing.
#[test]
fn silent_bootstrap_unavailable_is_named_once() {
    let silent = ObjectObservations::unavailable(7, "bootstrap_unavailable");
    let gap = silent_bootstrap_gap(&silent, 1, &[named_gap("semantic input refused", "slot")])
        .expect("observed calls with no birth and no refusal are named");
    assert_eq!(gap.subject, "Joint birth unavailable; retained S1");
    assert_eq!(gap.reason, "joint_birth_unoffered");
    assert_eq!(gap.repeats, 1);
    assert!(
        silent_bootstrap_gap(&silent, 0, &[]).is_none(),
        "no observed calls: nothing owed"
    );
    let refused = [named_gap(
        "Joint birth unavailable; retained S1",
        "joint_birth_native_RowUnreadable",
    )];
    assert!(
        silent_bootstrap_gap(&silent, 1, &refused).is_none(),
        "a refusal already names it"
    );
    for reason in [
        "journal_unavailable",
        "proof_refused_fallback",
        "authority_lost",
    ] {
        let other = ObjectObservations::unavailable(7, reason);
        assert!(
            silent_bootstrap_gap(&other, 1, &[]).is_none(),
            "{reason} carries its own cause"
        );
    }
    assert!(silent_bootstrap_gap(&populated(7), 1, &[]).is_none());
}

/// The stream filter's matcher recognizes only the row the producer
/// emits: bare identities plus the synthesized subject and reason. A
/// retained row sharing the reason (or the subject with a real refusal
/// reason) must never match, so a future producer of the same reason
/// string cannot silently change filter behavior.
#[test]
fn synthetic_bootstrap_gap_matcher_rejects_near_misses() {
    use crate::discovery::caller_registry::{BudgetRefusal, CallerId};

    let silent = ObjectObservations::unavailable(7, "bootstrap_unavailable");
    let produced = silent_bootstrap_gap(&silent, 1, &[]).expect("silent bootstrap names its gap");
    assert!(
        is_synthetic_bootstrap_gap(&produced),
        "the producer's row is the row the matcher recognizes"
    );
    let synth = named_gap(
        JOINT_BIRTH_UNAVAILABLE_SUBJECT,
        JOINT_BIRTH_UNOFFERED_REASON,
    );
    assert!(
        is_synthetic_bootstrap_gap(&synth),
        "the bare synthesized row matches"
    );
    let mut with_caller = synth.clone();
    with_caller.caller = Some(CallerId(7));
    assert!(
        !is_synthetic_bootstrap_gap(&with_caller),
        "the same reason with a caller is a retained row"
    );
    let mut with_module = synth.clone();
    with_module.module = Some(ModuleId(9));
    assert!(
        !is_synthetic_bootstrap_gap(&with_module),
        "the same reason with a module is a retained row"
    );
    let mut with_pid = synth.clone();
    with_pid.pid = Some(1234);
    assert!(
        !is_synthetic_bootstrap_gap(&with_pid),
        "the same reason with a pid is a retained row"
    );
    let mut with_budget = synth.clone();
    with_budget.budget = Some(BudgetRefusal {
        resource: "edges",
        limit: 1,
        requested: 2,
    });
    assert!(
        !is_synthetic_bootstrap_gap(&with_budget),
        "the same reason with a budget is a retained row"
    );
    let retained_refusal = named_gap(
        JOINT_BIRTH_UNAVAILABLE_SUBJECT,
        "joint_birth_registration_Capacity",
    );
    assert!(
        !is_synthetic_bootstrap_gap(&retained_refusal),
        "the same subject with a real refusal reason is a retained row"
    );
    let other_subject = named_gap(
        "native usage feed unavailable",
        JOINT_BIRTH_UNOFFERED_REASON,
    );
    assert!(
        !is_synthetic_bootstrap_gap(&other_subject),
        "the same reason under another subject is a retained row"
    );
}

/// A deferred Joint birth already names the silent bootstrap: no
/// synthetic `joint_birth_unoffered` on top. The deferred subject
/// renders the late-start wording with its machine token beside
/// it; the deferred reason renders the deferred-capacity words
/// with its machine token beside it in verbose, never the
/// refusal fallback (a deferral is a counted delay, not a
/// refusal).
#[test]
fn silent_bootstrap_deferred_birth_is_named_once() {
    let silent = ObjectObservations::unavailable(7, "bootstrap_unavailable");
    let deferred = [named_gap(
        JOINT_BIRTH_DEFERRED_SUBJECT,
        "joint_birth_deferred_registration_Capacity",
    )];
    assert!(
        silent_bootstrap_gap(&silent, 1, &deferred).is_none(),
        "a deferred birth already names it"
    );
    let mut presentation =
        key_ops_presentation(ObjectObservations::unavailable(3, "bootstrap_unavailable"));
    presentation.gaps.push(named_gap(
        JOINT_BIRTH_DEFERRED_SUBJECT,
        "joint_birth_deferred_registration_Capacity",
    ));
    let verbose = render_snapshot_with_verbosity(&presentation, crate::cli::TextVerbosity::Verbose);
    assert!(
        verbose.contains(
            "Per-key tracking started late for this process; earlier calls keep plain counts"
        ),
        "{verbose}"
    );
    assert!(
        verbose.contains("(Joint birth deferred; retained S1 until re-offer)"),
        "{verbose}"
    );
    assert!(
        verbose.contains("per-key tracking for this process was deferred (capacity)"),
        "{verbose}"
    );
    assert!(
        verbose.contains("(joint_birth_deferred_registration_Capacity)"),
        "{verbose}"
    );
    assert!(
        !verbose.contains("per-key tracking refused this process"),
        "{verbose}"
    );
    let concise = render_snapshot_with_verbosity(&presentation, crate::cli::TextVerbosity::Concise);
    assert!(
        concise.contains("per-key tracking for this process was deferred (capacity)"),
        "{concise}"
    );
    assert!(
        !concise.contains("joint_birth_deferred_registration_Capacity"),
        "{concise}"
    );
    assert!(
        !concise.contains("per-key tracking refused this process"),
        "{concise}"
    );
    // Every other producible deferred token renders the same deferred
    // words, never the refusal fallback.
    for token in [
        "joint_birth_deferred_resource_capacity",
        "joint_birth_deferred_association_capacity",
        "joint_birth_deferred_registration_Storage",
    ] {
        let mut presentation =
            key_ops_presentation(ObjectObservations::unavailable(3, "bootstrap_unavailable"));
        presentation
            .gaps
            .push(named_gap(JOINT_BIRTH_DEFERRED_SUBJECT, token));
        let verbose =
            render_snapshot_with_verbosity(&presentation, crate::cli::TextVerbosity::Verbose);
        assert!(
            verbose.contains("per-key tracking for this process was deferred (capacity)"),
            "{token}: {verbose}"
        );
        assert!(
            verbose.contains(&format!("({token})")),
            "{token}: {verbose}"
        );
        assert!(
            !verbose.contains("per-key tracking refused this process"),
            "{token}: {verbose}"
        );
    }
}

/// The wiring's twin: a linked capture without any observed semantic
/// call has nothing to name, so its presentation adds no gap.
#[test]
fn presentation_without_semantic_calls_adds_no_bootstrap_gap() {
    let mut harness = Harness::new(RegistryLimits::default_limits()).unwrap();
    harness.stage_scale(&ScaleSpec {
        name: "idle-bootstrap",
        callers: 1,
        modules: 1,
        edges_per_caller: 1,
        endpoints_per_module: 4,
        first_pid: 93_000,
    });
    harness.commit();
    let presentation = Presentation::capture(harness.coordinator(), "workload", 1, 2, 1);
    assert_eq!(
        presentation.object_observations.reason,
        "bootstrap_unavailable"
    );
    assert!(presentation.semantic_edges.is_empty());
    assert!(
        presentation
            .gaps
            .iter()
            .all(|gap| gap.reason != "joint_birth_unoffered")
    );
}

/// The middle twin: one registered instance with zero reduced calls
/// still yields a semantic row, so its silent `bootstrap_unavailable`
/// is named. The gap fires on registration, not on observed calls.
#[test]
fn presentation_with_registered_instance_and_no_calls_names_bootstrap_gap() {
    use crate::attach::capture::NativeDomainId;
    use crate::discovery::caller_registry::ModuleKey;
    use crate::discovery::caller_registry::instance_input as instance;
    use crate::discovery::instances::InstanceId;
    use p11scope_ebpf_common::ImageIdentity;
    let mut harness = Harness::new(RegistryLimits::default_limits()).unwrap();
    harness.stage_scale(&ScaleSpec {
        name: "idle-registered",
        callers: 1,
        modules: 1,
        edges_per_caller: 1,
        endpoints_per_module: 4,
        first_pid: 94_000,
    });
    harness.commit();
    let caller = harness
        .coordinator()
        .adapter()
        .live_id(94_000)
        .expect("live caller");
    let module = ModuleKey::physical(8, 1, 100_000, Some("sha000000".into()), "/scale/m0.so");
    let domain = NativeDomainId::mint();
    let key = instance::key(
        domain,
        ImageIdentity {
            task_cookie: 1000,
            exec_id: 0,
        },
        InstanceId::from_raw(1),
        module,
    );
    harness
        .coordinator_mut()
        .registry_mut()
        .note_instance(instance::registration(key, caller, 100, None));
    harness.commit();
    let presentation = Presentation::capture(harness.coordinator(), "workload", 1, 2, 1);
    assert_eq!(
        presentation.object_observations.reason,
        "bootstrap_unavailable"
    );
    assert_eq!(presentation.semantic_edges.len(), 1);
    assert!(
        presentation
            .gaps
            .iter()
            .any(|gap| gap.reason == "joint_birth_unoffered"),
        "a registered instance with no calls is still owed a name"
    );
}

/// CLI-1/KEY-2: an unavailable key-operations section names its reason
/// in plain words; verbose pairs the machine reason beside it.
#[test]
fn unavailable_key_operations_name_plain_reason_with_machine_code() {
    for (reason, plain) in [
        (
            "bootstrap_unavailable",
            "per-key tracking never started, so no key can be named yet",
        ),
        (
            "authority_lost",
            "per-key tracking stopped; plain counts are unaffected",
        ),
        (
            "row_budget_exhausted",
            "per-key rows hit their budget; plain counts are unaffected",
        ),
    ] {
        let presentation = key_ops_presentation(ObjectObservations::unavailable(3, reason));
        let concise =
            render_snapshot_with_verbosity(&presentation, crate::cli::TextVerbosity::Concise);
        assert!(
            concise.contains(&format!("key operations: not available - {plain}")),
            "{reason}: {concise}"
        );
        assert!(!concise.contains(reason), "{reason} leaked: {concise}");
        let verbose =
            render_snapshot_with_verbosity(&presentation, crate::cli::TextVerbosity::Verbose);
        assert!(verbose.contains(plain), "{reason}: {verbose}");
        assert!(
            verbose.contains(&format!("(reason: {reason})")),
            "{reason}: {verbose}"
        );
    }
}

/// F3: the unlinked-journal, seal and fallback gaps render in plain
/// words with their machine tokens beside them (verbose); concise
/// must never see the raw `S1` / `joint_*` strings.
#[test]
fn joint_journal_seal_fallback_gaps_render_plain_words_with_machine_tokens() {
    let mut presentation =
        key_ops_presentation(ObjectObservations::unavailable(3, "bootstrap_unavailable"));
    presentation.gaps.push(GapView {
        caller: None,
        module: None,
        pid: None,
        subject: "per-key tracking is off; this capture keeps S1 mechanisms and API results".into(),
        reason: "joint_journal_unavailable".into(),
        budget: None,
        repeats: 1,
    });
    presentation.gaps.push(GapView {
        caller: None,
        module: None,
        pid: None,
        subject: "Joint key operations unavailable; retained S1".into(),
        reason: "joint_seal_h3_loss_history_loss".into(),
        budget: None,
        repeats: 1,
    });
    presentation.gaps.push(GapView {
        caller: None,
        module: None,
        pid: None,
        subject: "Joint key operations unavailable; retained S1".into(),
        reason: "joint_fallback_staging_full".into(),
        budget: None,
        repeats: 1,
    });
    let verbose = render_snapshot_with_verbosity(&presentation, crate::cli::TextVerbosity::Verbose);
    assert!(
        verbose.contains("per-key tracking is off; function and mechanism counts are unaffected"),
        "keeps-S1 subject needs a plain twin: {verbose}"
    );
    assert!(
        verbose.contains("per-key tracking ended early"),
        "joint_seal_* needs a plain twin: {verbose}"
    );
    assert!(
        verbose.contains("per-key tracking fell back to plain counts"),
        "joint_fallback_* needs a plain twin: {verbose}"
    );
    // The machine tokens stay beside the plain words in verbose text.
    assert!(
        verbose.contains("(joint_seal_h3_loss_history_loss)"),
        "{verbose}"
    );
    assert!(
        verbose.contains("(joint_fallback_staging_full)"),
        "{verbose}"
    );
    assert!(
        verbose.contains(
            "(per-key tracking is off; this capture keeps S1 mechanisms and API results)"
        ),
        "{verbose}"
    );
}

/// CLI-1/KEY-3: the Joint birth gap renders in plain words with the
/// machine subject and reason beside it.
#[test]
fn joint_birth_gap_renders_plain_words_with_machine_reason() {
    let mut presentation =
        key_ops_presentation(ObjectObservations::unavailable(3, "bootstrap_unavailable"));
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
        subject: JOINT_BIRTH_UNAVAILABLE_SUBJECT.into(),
        reason: "joint_birth_unoffered".into(),
        budget: None,
        repeats: 1,
    });
    let verbose = render_snapshot_with_verbosity(&presentation, crate::cli::TextVerbosity::Verbose);
    assert!(
        verbose.contains("Per-key tracking did not start for this process"),
        "{verbose}"
    );
    assert!(
        verbose.contains("no key session was offered to track"),
        "{verbose}"
    );
    assert!(verbose.contains("(joint_birth_unoffered)"), "{verbose}");
    assert!(
        verbose.contains("(Joint key operations unavailable; retained S1)"),
        "{verbose}"
    );
    assert!(
        verbose.contains("(Joint birth unavailable; retained S1)"),
        "{verbose}"
    );
}

/// A refused image stays S1 with a truthful plain reason: its calls
/// shed (or its records proved unusable) before tracking could cover
/// them, so per-key tracking cannot start from its first call. The
/// old "image changed" wording blamed an exec that never happened.
#[test]
fn joint_refused_image_gap_names_untracked_prefix_not_an_image_change() {
    let mut presentation =
        key_ops_presentation(ObjectObservations::unavailable(3, "bootstrap_unavailable"));
    for reason in ["joint_image_refused", "joint_birth_claim_ImageTainted"] {
        presentation.gaps.push(GapView {
            caller: None,
            module: None,
            pid: None,
            subject: JOINT_BIRTH_UNAVAILABLE_SUBJECT.into(),
            reason: reason.into(),
            budget: None,
            repeats: 1,
        });
    }
    let concise = render_snapshot_with_verbosity(&presentation, crate::cli::TextVerbosity::Concise);
    assert!(
        concise.contains("process was not tracked from its first call"),
        "{concise}"
    );
    assert!(
        !concise.contains("process image changed before tracking could start"),
        "stale exec-blaming text leaked: {concise}"
    );
    assert!(
        !concise.contains("joint_image_refused")
            && !concise.contains("joint_birth_claim_ImageTainted"),
        "machine reasons leaked to concise: {concise}"
    );
    let verbose = render_snapshot_with_verbosity(&presentation, crate::cli::TextVerbosity::Verbose);
    assert!(
        verbose.contains("process was not tracked from its first call"),
        "{verbose}"
    );
    assert!(verbose.contains("(joint_image_refused)"), "{verbose}");
    assert!(
        verbose.contains("(joint_birth_claim_ImageTainted)"),
        "{verbose}"
    );
}

/// Item 14: when --key-operations was requested but per-key tracking did
/// not start, the line names the request and the cause; without the
/// request gap it stays "not reported (per-key tracking is off)".
#[test]
fn key_ops_line_requested_but_not_started_names_cause() {
    let mut presentation =
        key_ops_presentation(ObjectObservations::unavailable(7, "journal_unavailable"));
    presentation.gaps.push(GapView {
        caller: None,
        module: None,
        pid: None,
        subject: "key operations unavailable".into(),
        reason:
            "test journal refused; broad inventory continues with S1 mechanisms and API results"
                .into(),
        budget: None,
        repeats: 1,
    });
    let snapshot =
        render_snapshot_with_verbosity(&presentation, crate::cli::TextVerbosity::Concise);
    assert!(
        key_ops_line(&snapshot)
            .starts_with("key operations: requested, but per-key tracking did not start"),
        "{snapshot}"
    );
    assert!(
        !key_ops_line(&snapshot).contains("not reported"),
        "{snapshot}"
    );
    let verbose = render_snapshot_with_verbosity(&presentation, crate::cli::TextVerbosity::Verbose);
    assert!(
        key_ops_line(&verbose)
            .starts_with("key operations: requested, but per-key tracking did not start"),
        "{verbose}"
    );
    let plain = key_ops_presentation(ObjectObservations::unavailable(7, "journal_unavailable"));
    assert_eq!(
        key_ops_line(&render_snapshot(&plain)),
        "key operations: not reported (per-key tracking is off)",
    );
}

/// I7: overlay-witness gap reasons render in plain words in text
/// (concise folds, verbose pairs the machine token beside them);
/// JSON keeps the stored reasons unchanged.
#[test]
fn overlay_witness_gap_reasons_render_plain_words_with_machine_tokens() {
    let cases = [
        (
            "original_file_unproven: the kernel witness proved another file",
            "mapping is another file, not the held file",
        ),
        (
            "original_file_unproven: witness query budget exhausted",
            "kernel proof budget exhausted",
        ),
        (
            "original_file_unproven: kernel witness unavailable",
            "kernel proof unavailable",
        ),
        (
            "original_file_unproven: kernel witness unavailable: \
             scoped collection deactivates the kernel proof",
            "kernel proof unavailable",
        ),
        (
            "original_file_unproven: witness anchor binding failed",
            "kernel proof anchor failed",
        ),
    ];
    // Concise: one gap at a time (no folding), plain only.
    for (reason, plain) in cases {
        let mut presentation =
            key_ops_presentation(ObjectObservations::unavailable(3, "bootstrap_unavailable"));
        presentation.gaps.clear();
        presentation
            .gaps
            .push(named_gap("/provider/lib.so", reason));
        let concise =
            render_snapshot_with_verbosity(&presentation, crate::cli::TextVerbosity::Concise);
        let block = gaps_block(&concise);
        assert_eq!(block.len(), 2, "header plus one group line: {concise}");
        assert!(block[1].contains(plain), "{reason}: {concise}");
        assert!(
            !concise.contains("original_file_unproven"),
            "{reason}: {concise}"
        );
        assert!(!concise.contains("kernel witness"), "{reason}: {concise}");
    }
    // Verbose: every gap line pairs plain words with the machine token.
    let mut presentation =
        key_ops_presentation(ObjectObservations::unavailable(3, "bootstrap_unavailable"));
    presentation.gaps.clear();
    for (reason, _) in cases {
        presentation
            .gaps
            .push(named_gap("/provider/lib.so", reason));
    }
    let verbose = render_snapshot_with_verbosity(&presentation, crate::cli::TextVerbosity::Verbose);
    for (reason, plain) in cases {
        assert!(verbose.contains(plain), "{reason}: {verbose}");
        assert!(
            verbose.contains(&format!("({reason})")),
            "{reason}: {verbose}"
        );
    }
    // JSON keeps the stored machine reasons.
    let document = crate::inventory::render_json_from_presentation(&presentation);
    let stored: Vec<&str> = document["gaps"]
        .as_array()
        .expect("gaps array")
        .iter()
        .map(|gap| gap["reason"].as_str().expect("reason"))
        .collect();
    for (reason, _) in cases {
        assert!(stored.contains(&reason), "{reason} missing: {stored:?}");
    }
}

/// The key-operations block: the header plus every indented detail line
/// that follows it, stopping at the next flush-left line.
fn key_ops_block(snapshot: &str) -> Vec<&str> {
    let lines: Vec<&str> = snapshot.lines().collect();
    let start = lines
        .iter()
        .position(|line| line.starts_with("key operations:"))
        .expect("key operations header");
    let mut block = vec![lines[start]];
    for line in &lines[start + 1..] {
        if line.starts_with(' ') {
            block.push(line);
        } else {
            break;
        }
    }
    block
}

/// The concise gaps block: the `gaps: N` header plus every indented
/// group line that follows it.
fn gaps_block(snapshot: &str) -> Vec<&str> {
    let lines: Vec<&str> = snapshot.lines().collect();
    let start = lines
        .iter()
        .position(|line| line.starts_with("gaps:"))
        .expect("gaps header");
    let mut block = vec![lines[start]];
    for line in &lines[start + 1..] {
        if line.starts_with(' ') {
            block.push(line);
        } else {
            break;
        }
    }
    block
}

/// Readable key operations: four keys over two providers render one
/// header line plus one line per provider, every line at most 100
/// chars, with no machine instance labels in concise text. The JSON
/// section keeps every per-key row.
#[test]
fn key_operations_line_wraps_per_provider() {
    let presentation = two_provider_presentation();
    let concise = render_snapshot_with_verbosity(&presentation, crate::cli::TextVerbosity::Concise);
    let block = key_ops_block(&concise);
    assert_eq!(
        block,
        vec![
            "key operations: 4 keys on 2 providers; rev 3 populated; 2 sessions",
            "  /opt/vendor/libfoo-pkcs11.so: decrypt 5 completed, 2 returned errors, 0 active operations",
            "  /usr/lib/x86_64-linux-gnu/softhsm/l...: sign 5 completed, 1 returned an error, 1 active operations",
        ],
        "header plus one line per provider:\n{concise}"
    );
    for line in &block {
        assert!(
            line.chars().count() <= 100,
            "over 100 chars: {line:?}:\n{concise}"
        );
    }
    assert!(!concise.contains("(i0)"), "{concise}");
    assert!(!concise.contains("(i1)"), "{concise}");
    // Positive control: the JSON section still carries every per-key row.
    let document =
        serde_json::to_value(object_observations_json(&presentation.object_observations)).unwrap();
    assert_eq!(
        document
            .get("key_operations")
            .and_then(serde_json::Value::as_array)
            .map(Vec::len),
        Some(4),
        "JSON keeps all four rows"
    );
}

/// Verbose keeps the machine instance labels beside the provider names.
#[test]
fn key_ops_verbose_provider_lines_keep_instance_labels() {
    let presentation = two_provider_presentation();
    let verbose = render_snapshot_with_verbosity(&presentation, crate::cli::TextVerbosity::Verbose);
    let block = key_ops_block(&verbose);
    assert_eq!(
        block,
        vec![
            "key operations: 4 keys on 2 providers; rev 3 populated; 2 sessions",
            "  /opt/vendor/libfoo-pkcs11.so: decrypt 5 completed, 2 returned errors, 0 active operations (i1)",
            "  /usr/lib/x86_64-linux-gnu/soft...: sign 5 completed, 1 returned an error, 1 active operations (i0)",
        ],
        "verbose keeps instance labels in parentheses:\n{verbose}"
    );
    for line in &block {
        assert!(
            line.chars().count() <= 100,
            "over 100 chars: {line:?}:\n{verbose}"
        );
    }
}

/// Rows whose instance resolves to no provider read under a fixed
/// label in concise text (never the raw instance string); verbose
/// names the instance in parentheses.
#[test]
fn key_ops_unresolved_instance_reads_unidentified_provider() {
    let mut observations = populated(3);
    observations.sessions.push(SessionRow {
        session: 7,
        origin: "opened",
        status: "live",
    });
    observations.objects.push(object_row(11));
    observations
        .key_operations
        .push(key_row("sign", "key", 2, 1, 0, "operations"));
    let mut presentation = key_ops_presentation(observations);
    presentation.key_sizes_requested = true;
    let concise = render_snapshot_with_verbosity(&presentation, crate::cli::TextVerbosity::Concise);
    let block = key_ops_block(&concise);
    assert_eq!(
        block,
        vec![
            "key operations: 1 key on 1 provider; rev 3 populated; 1 session",
            "  unidentified provider: sign 2 completed, 1 returned an error, 0 active operations",
        ],
        "unresolved instances read as unidentified:\n{concise}"
    );
    assert!(
        !block.iter().any(|line| line.contains("test-instance")),
        "raw instance label leaked:\n{concise}"
    );
    let verbose = render_snapshot_with_verbosity(&presentation, crate::cli::TextVerbosity::Verbose);
    let block = key_ops_block(&verbose);
    assert_eq!(
        block[1],
        "  unidentified provider: sign 2 completed, 1 returned an error, 0 active operations \
         (test-instance)",
        "verbose names the instance:\n{verbose}"
    );
}

/// A key row whose instance folded out of `instances[]` still groups
/// under its provider through the departed aggregate's
/// folded-instance map: the folded twin renders exactly like the
/// alive control, never as unidentified.
#[test]
fn key_ops_folded_instance_resolves_its_provider() {
    use crate::discovery::caller_registry::DepartedUse;
    let mut observations = populated(3);
    observations.sessions.push(SessionRow {
        session: 7,
        origin: "opened",
        status: "live",
    });
    observations.objects.push(object_row(11));
    observations
        .key_operations
        .push(key_row_on("i9", 11, "sign", 2, 1, 0));
    let mut live = key_ops_presentation(observations.clone());
    live.key_sizes_requested = true;
    let module = live.modules[0].id;
    let caller = live.callers[0].id;
    live.instances.clear();
    live.instances.push(InstanceView {
        id: RegistryInstanceId::from_raw(9),
        caller,
        module,
        state: InstanceLifecycle::Observed,
        reason: None,
        first_seen_ns: 100,
        last_seen_ns: 200,
    });
    let mut folded = key_ops_presentation(observations);
    folded.key_sizes_requested = true;
    folded.instances.clear();
    let folded_caller = folded.callers[0].id;
    folded.modules[0].departed_use = Some(DepartedUse {
        folded_instances: std::collections::BTreeMap::from([(
            RegistryInstanceId::from_raw(9),
            folded_caller,
        )]),
        ..DepartedUse::default()
    });
    for verbosity in [
        crate::cli::TextVerbosity::Concise,
        crate::cli::TextVerbosity::Verbose,
    ] {
        let live_text = render_snapshot_with_verbosity(&live, verbosity);
        let folded_text = render_snapshot_with_verbosity(&folded, verbosity);
        let live_block = key_ops_block(&live_text);
        let folded_block = key_ops_block(&folded_text);
        assert_eq!(
            folded_block, live_block,
            "folded renders exactly like live ({verbosity:?})"
        );
        assert!(
            !folded_block[1].contains("unidentified"),
            "the folded row keeps its provider ({verbosity:?}):\n{}",
            folded_block.join("\n")
        );
    }
}

/// A module with folded instances past the bound names the dropped
/// count on its verbose `departed use:` tail, beside the identities
/// and mechanisms tails. (Per-module detail is verbose-only by
/// position; concise returns above it.)
#[test]
fn departed_tail_names_folded_instances_past_the_bound() {
    use crate::discovery::caller_registry::DepartedUse;
    let mut presentation = key_ops_presentation(populated(3));
    presentation.modules[0].departed_use = Some(DepartedUse {
        callers: 2,
        edges: 3,
        entries: 5,
        folded_instances_dropped: 7,
        ..DepartedUse::default()
    });
    let text = render_snapshot_with_verbosity(&presentation, crate::cli::TextVerbosity::Verbose);
    assert!(
        text.contains("(+7 instances past the bound)"),
        "the tail names the dropped instances:\n{text}"
    );
}

/// Verbose instance labels are projection strings: controls escape
/// like every other snapshot field, so one row can never forge a
/// second output line.
#[test]
fn key_ops_verbose_instance_labels_escape_controls() {
    let mut observations = populated(3);
    observations
        .key_operations
        .push(key_row_on("i0\nX", 11, "sign", 2, 0, 0));
    let mut presentation = key_ops_presentation(observations);
    presentation.key_sizes_requested = true;
    let verbose = render_snapshot_with_verbosity(&presentation, crate::cli::TextVerbosity::Verbose);
    let block = key_ops_block(&verbose);
    assert_eq!(block.len(), 2, "header plus one provider line:\n{verbose}");
    assert!(
        block[1].contains("(i0\\nX)"),
        "the label escapes: {:?}",
        block[1]
    );
}

/// CLI-1: a provider group with hundreds of instances keeps its
/// verbose line within 100 chars — the instance-label suffix
/// truncates with a mark instead of growing unbounded, while the
/// tally stays exact. Both group shapes (identified and
/// unidentified) bound the suffix; concise stays suffix-free.
#[test]
fn key_ops_verbose_many_instances_stay_within_100_chars() {
    fn observations_with_instances(instances: &[String]) -> ObjectObservations {
        let mut observations = populated(3);
        observations.sessions.push(SessionRow {
            session: 7,
            origin: "opened",
            status: "live",
        });
        observations.objects.push(object_row(11));
        for instance in instances {
            observations
                .key_operations
                .push(key_row_on(instance, 11, "sign", 1, 0, 0));
        }
        observations
    }
    // Unidentified: no fixture instance resolves, so every row shares
    // the one fixed-label group and all labels land on one line.
    let labels: Vec<String> = (0..300).map(|i| format!("instance-{i:03}")).collect();
    let mut presentation = key_ops_presentation(observations_with_instances(&labels));
    presentation.key_sizes_requested = true;
    presentation.instances.clear();
    let verbose = render_snapshot_with_verbosity(&presentation, crate::cli::TextVerbosity::Verbose);
    let block = key_ops_block(&verbose);
    assert_eq!(block.len(), 2, "header plus one provider line:\n{verbose}");
    assert!(
        block[1].chars().count() <= 100,
        "over 100 chars: {:?}:\n{verbose}",
        block[1]
    );
    assert!(
        block[1].contains("..."),
        "truncation is marked: {:?}",
        block[1]
    );
    assert!(
        block[1].starts_with(
            "  unidentified provider: sign 300 completed, 0 returned errors, 0 active operations ("
        ),
        "the tally stays exact: {:?}",
        block[1]
    );
    let concise = render_snapshot_with_verbosity(&presentation, crate::cli::TextVerbosity::Concise);
    let block = key_ops_block(&concise);
    assert!(
        !block[1].contains("instance-"),
        "raw instance label leaked:\n{concise}"
    );
    // Identified: every label resolves to the one harness module, so
    // the provider-named group carries all 300 labels.
    let labels: Vec<String> = (0..300).map(|i| format!("i{i}")).collect();
    let mut presentation = key_ops_presentation(observations_with_instances(&labels));
    presentation.key_sizes_requested = true;
    let module = presentation.modules[0].id;
    let caller = presentation.callers[0].id;
    presentation.instances.clear();
    for (raw, label) in labels.iter().enumerate() {
        assert_eq!(
            RegistryInstanceId::from_raw(raw as u32).label(),
            *label,
            "fixture rows resolve to the harness module"
        );
        presentation.instances.push(InstanceView {
            id: RegistryInstanceId::from_raw(raw as u32),
            caller,
            module,
            state: InstanceLifecycle::Observed,
            reason: None,
            first_seen_ns: 100,
            last_seen_ns: 200,
        });
    }
    let verbose = render_snapshot_with_verbosity(&presentation, crate::cli::TextVerbosity::Verbose);
    let block = key_ops_block(&verbose);
    assert_eq!(block.len(), 2, "header plus one provider line:\n{verbose}");
    assert!(
        block[1].chars().count() <= 100,
        "over 100 chars: {:?}:\n{verbose}",
        block[1]
    );
    assert!(
        block[1].contains("..."),
        "truncation is marked: {:?}",
        block[1]
    );
}

/// A long provider file name together with hundreds of instance
/// labels still fits the verbose line within 100 chars: the name
/// and the suffix shrink cooperatively, both marked, while the
/// tally stays exact and the suffix keeps its closing paren.
#[test]
fn key_ops_verbose_long_name_many_instances_stay_within_100_chars() {
    let labels: Vec<String> = (0..300).map(|i| format!("i{i}")).collect();
    let mut observations = populated(3);
    observations.sessions.push(SessionRow {
        session: 7,
        origin: "opened",
        status: "live",
    });
    observations.objects.push(object_row(11));
    for instance in &labels {
        observations
            .key_operations
            .push(key_row_on(instance, 11, "sign", 1, 0, 0));
    }
    let mut presentation = key_ops_presentation(observations);
    presentation.key_sizes_requested = true;
    let basename = format!("lib{}.so", "p".repeat(194));
    assert_eq!(basename.chars().count(), 200);
    presentation.modules[0].paths = vec![format!("/opt/vendor/{basename}")];
    let module = presentation.modules[0].id;
    let caller = presentation.callers[0].id;
    presentation.instances.clear();
    for (raw, label) in labels.iter().enumerate() {
        assert_eq!(
            RegistryInstanceId::from_raw(raw as u32).label(),
            *label,
            "fixture rows resolve to the harness module"
        );
        presentation.instances.push(InstanceView {
            id: RegistryInstanceId::from_raw(raw as u32),
            caller,
            module,
            state: InstanceLifecycle::Observed,
            reason: None,
            first_seen_ns: 100,
            last_seen_ns: 200,
        });
    }
    let verbose = render_snapshot_with_verbosity(&presentation, crate::cli::TextVerbosity::Verbose);
    let block = key_ops_block(&verbose);
    assert_eq!(block.len(), 2, "header plus one provider line:\n{verbose}");
    let tally = "sign 300 completed, 0 returned errors, 0 active operations";
    assert!(
        block[1].contains(tally),
        "the tally stays exact: {:?}",
        block[1].chars().take(160).collect::<String>()
    );
    assert!(
        block[1].chars().count() <= 100,
        "over 100 chars ({}): {:?}:\n{verbose}",
        block[1].chars().count(),
        block[1].chars().take(160).collect::<String>()
    );
    assert!(
        block[1].contains("..."),
        "truncation is marked: {:?}",
        block[1].chars().take(160).collect::<String>()
    );
    assert!(
        block[1].starts_with("  /opt/vendor/lib"),
        "the provider name stays first: {:?}",
        block[1].chars().take(160).collect::<String>()
    );
    assert!(
        block[1].ends_with(')'),
        "the suffix keeps its closing paren: {:?}",
        block[1].chars().take(160).collect::<String>()
    );
}

/// Capture-wide unknown-key rows (no instance) read on their own
/// `unknown keys` lines, never merged into a provider's tallies.
#[test]
fn key_ops_unknown_bucket_reads_unknown_keys_lines() {
    let mut observations = populated(3);
    observations.sessions.push(SessionRow {
        session: 7,
        origin: "opened",
        status: "live",
    });
    observations.objects.push(object_row(11));
    observations
        .unknown_key_operations
        .push(unknown_row("sign", 3, 0, 1, "operations"));
    let mut presentation = key_ops_presentation(observations);
    presentation.key_sizes_requested = true;
    let concise = render_snapshot_with_verbosity(&presentation, crate::cli::TextVerbosity::Concise);
    let block = key_ops_block(&concise);
    assert_eq!(
        block,
        vec![
            "key operations: 1 key on 0 providers; rev 3 populated; 1 session",
            "  unknown keys: sign 3 completed, 0 returned errors, 1 active operations",
        ],
        "unknown rows stay separate:\n{concise}"
    );
    let verbose = render_snapshot_with_verbosity(&presentation, crate::cli::TextVerbosity::Verbose);
    let block = key_ops_block(&verbose);
    assert_eq!(
        block[1],
        "  unknown keys: sign 3 completed, 0 returned errors, 1 active operations (unbound)",
        "verbose names the machine reason:\n{verbose}"
    );
}

/// A same-thread nested row (e.g. the NSS self-test shape) tallies
/// under `unknown keys`: concise counts it, verbose names the
/// `same_thread_nested` reason (controller ruling v080-nss-ec-double
/// R2, renamed neutral in R3: the issuer is never proven).
#[test]
fn key_ops_same_thread_nested_row_names_its_reason() {
    let mut observations = populated(3);
    observations.sessions.push(SessionRow {
        session: 7,
        origin: "opened",
        status: "live",
    });
    observations.objects.push(object_row(11));
    observations.unknown_key_operations.push(UnknownAggRow {
        category: "sign",
        reason: crate::semantics_key_use::SAME_THREAD_NESTED_REASON,
        unit: "operations",
        completed: 1,
        failed: 0,
        cancelled: 0,
        unknown: 0,
        active: 0,
        mechanisms: Vec::new(),
    });
    let mut presentation = key_ops_presentation(observations);
    presentation.key_sizes_requested = true;
    let concise = render_snapshot_with_verbosity(&presentation, crate::cli::TextVerbosity::Concise);
    let block = key_ops_block(&concise);
    assert_eq!(
        block,
        vec![
            "key operations: 1 key on 0 providers; rev 3 populated; 1 session",
            "  unknown keys: sign 1 completed, 0 returned errors, 0 active operations",
        ],
        "concise counts the nested row:\n{concise}"
    );
    let verbose = render_snapshot_with_verbosity(&presentation, crate::cli::TextVerbosity::Verbose);
    let block = key_ops_block(&verbose);
    assert_eq!(
        block[1],
        "  unknown keys: sign 1 completed, 0 returned errors, 0 active operations (same_thread_nested)",
        "verbose names the machine reason:\n{verbose}"
    );
}

/// A very long provider file name truncates to keep the provider line
/// at most 100 chars; the tally itself is never truncated.
#[test]
fn key_ops_long_provider_name_truncates_line_to_100_chars() {
    let mut observations = populated(3);
    observations
        .key_operations
        .push(key_row_on("i0", 11, "sign", 2, 1, 0));
    let mut presentation = key_ops_presentation(observations);
    let basename = format!("lib{}.so", "p".repeat(110));
    presentation.modules[0].paths = vec![format!("/opt/vendor/{basename}")];
    let caller = presentation.callers[0].id;
    let module = presentation.modules[0].id;
    presentation.instances.clear();
    presentation.instances.push(InstanceView {
        id: RegistryInstanceId::from_raw(0),
        caller,
        module,
        state: InstanceLifecycle::Observed,
        reason: None,
        first_seen_ns: 100,
        last_seen_ns: 200,
    });
    let concise = render_snapshot_with_verbosity(&presentation, crate::cli::TextVerbosity::Concise);
    let block = key_ops_block(&concise);
    assert_eq!(block.len(), 2, "header plus one provider line:\n{concise}");
    let tally = "sign 2 completed, 1 returned an error, 0 active operations";
    assert!(
        block[1].ends_with(tally),
        "the tally stays exact: {:?}",
        block[1]
    );
    assert!(
        block[1].chars().count() <= 100,
        "over 100 chars: {:?}",
        block[1]
    );
    assert!(
        block[1].contains("..."),
        "truncation is marked: {:?}",
        block[1]
    );
    assert!(block[1].starts_with("  /opt/vendor/lib"), "{:?}", block[1]);
}

/// A non-`none` publication reason reads on its own indented line so
/// the header stays short; verbose pairs it with the machine reason.
#[test]
fn key_ops_stale_reason_reads_on_own_line() {
    let mut observations = ObjectObservations::unavailable(9, "bootstrap_unavailable");
    observations.status = ObsStatus::Stale;
    observations.reason = "publication_budget_exhausted";
    let presentation = key_ops_presentation(observations);
    let concise = render_snapshot_with_verbosity(&presentation, crate::cli::TextVerbosity::Concise);
    let block = key_ops_block(&concise);
    assert_eq!(
        block,
        vec![
            "key operations: 0 keys on 0 providers; rev 9 stale; 0 sessions",
            "  key publication hit its budget; plain counts are unaffected",
            "  no key operations observed",
        ],
        "stale names its reason on its own line:\n{concise}"
    );
    for line in &block {
        assert!(
            line.chars().count() <= 100,
            "over 100 chars: {line:?}:\n{concise}"
        );
    }
    let verbose = render_snapshot_with_verbosity(&presentation, crate::cli::TextVerbosity::Verbose);
    let block = key_ops_block(&verbose);
    assert_eq!(
        block[1],
        "  key publication hit its budget; plain counts are unaffected \
         (reason: publication_budget_exhausted)",
        "verbose pairs the machine reason:\n{verbose}"
    );
}

/// Readable gaps: three gap reasons render `gaps: 3` plus one indented
/// line each, every line at most 100 chars, in plain words; verbose
/// keeps the machine tokens in parentheses.
#[test]
fn gaps_line_lists_one_reason_per_line() {
    let mut presentation =
        key_ops_presentation(ObjectObservations::unavailable(7, "journal_unavailable"));
    presentation.gaps.clear();
    presentation.gaps.push(named_gap("scope-a", "reason-a"));
    presentation.gaps.push(named_gap("scope-b", "reason-b"));
    presentation
        .gaps
        .push(named_gap("key row", "foreign_or_unproven_caller"));
    let concise = render_snapshot_with_verbosity(&presentation, crate::cli::TextVerbosity::Concise);
    let block = gaps_block(&concise);
    assert_eq!(
        block,
        vec![
            "gaps: 3",
            "  1 x key row - caller not confirmed",
            "  1 x scope-a - reason-a",
            "  1 x scope-b - reason-b",
        ],
        "one indented line per reason:\n{concise}"
    );
    for line in &block {
        assert!(
            line.chars().count() <= 100,
            "over 100 chars: {line:?}:\n{concise}"
        );
    }
    assert!(
        !block
            .iter()
            .any(|line| line.contains("--json has every item")),
        "no collapsed suffix remains: {block:?}"
    );
    let verbose = render_snapshot_with_verbosity(&presentation, crate::cli::TextVerbosity::Verbose);
    assert!(
        verbose.contains("(foreign_or_unproven_caller)"),
        "verbose keeps the machine reason:\n{verbose}"
    );
}

/// The gaps block lists every group while the group count stays
/// within the fold boundary (twenty; beyond that the block folds,
/// pinned by `gaps_block_folds_beyond_twenty_groups`).
#[test]
fn gaps_block_lists_small_groups_without_fold() {
    let mut presentation =
        key_ops_presentation(ObjectObservations::unavailable(7, "journal_unavailable"));
    presentation.gaps.clear();
    for (subject, reason) in [
        ("scope-a", "reason-a"),
        ("scope-b", "reason-b"),
        ("scope-c", "reason-c"),
        ("scope-d", "reason-d"),
    ] {
        presentation.gaps.push(named_gap(subject, reason));
    }
    let concise = render_snapshot_with_verbosity(&presentation, crate::cli::TextVerbosity::Concise);
    let block = gaps_block(&concise);
    assert_eq!(block.len(), 5, "header plus four group lines: {block:?}");
    assert_eq!(block[0], "gaps: 4");
    assert!(
        !block.iter().any(|line| line.contains("more")),
        "nothing folds: {block:?}"
    );
}

/// A scope gap that explains missing counts reads first in the
/// concise gaps block, ahead of frequent per-object groups: a single
/// `stopped before attach` row must not sink under hundreds of
/// per-object rows or fold out of the block.
#[test]
fn gaps_block_lists_scope_gaps_before_frequent_object_gaps() {
    let mut presentation =
        key_ops_presentation(ObjectObservations::unavailable(7, "journal_unavailable"));
    presentation.gaps.clear();
    presentation.gaps.push(named_gap(
        "stopped before attach",
        "the completed collection applied scan-only",
    ));
    for index in 0..25 {
        let mut object_gap = named_gap(&format!("object-{index:02}"), "reason-x");
        object_gap.pid = Some(1000 + index);
        presentation.gaps.push(object_gap.clone());
        presentation.gaps.push(object_gap);
    }
    let concise = render_snapshot_with_verbosity(&presentation, crate::cli::TextVerbosity::Concise);
    let block = gaps_block(&concise);
    assert_eq!(block[0], "gaps: 51");
    assert!(
        block[1].contains("stopped before attach"),
        "the scope gap reads first: {block:?}"
    );
}

/// A `stopped before attach` gap explains missing counts, so it
/// ranks above pid-less per-object groups (attach-set refusals,
/// catalog skips): with twenty-five refusal groups it still reads
/// first, never folds out of the block.
#[test]
fn gaps_block_ranks_stopped_before_attach_above_pidless_refusals() {
    let mut presentation =
        key_ops_presentation(ObjectObservations::unavailable(7, "journal_unavailable"));
    presentation.gaps.clear();
    presentation.gaps.push(named_gap(
        "stopped before attach",
        "the completed collection applied scan-only",
    ));
    for index in 0..25 {
        presentation.gaps.push(named_gap(
            "inventory attach set refused module",
            &format!("fixture refusal {index:02}"),
        ));
    }
    let concise = render_snapshot_with_verbosity(&presentation, crate::cli::TextVerbosity::Concise);
    let block = gaps_block(&concise);
    assert_eq!(block[0], "gaps: 26");
    assert!(
        block[1].contains("stopped before attach"),
        "the count-explaining gap reads first: {block:?}"
    );
}

/// The stopped-before-attach gap keeps its counts clause in full:
/// "counts not attached" survives the 100-char cap and the internal
/// `pass-0` term stays out of the concise line, while verbose keeps
/// the stored reason beside the plain words.
#[test]
fn concise_gap_line_keeps_counts_clause_for_stopped_before_attach() {
    let mut presentation =
        key_ops_presentation(ObjectObservations::unavailable(7, "journal_unavailable"));
    presentation.gaps.clear();
    presentation.gaps.push(named_gap(
        "stopped before attach",
        "operator stop during pass-0 collection (5.21s elapsed); the completed collection applied scan-only: modules and callers shown, counts not attached",
    ));
    let concise = render_snapshot_with_verbosity(&presentation, crate::cli::TextVerbosity::Concise);
    let block = gaps_block(&concise);
    assert_eq!(block.len(), 2);
    assert!(block[1].contains("counts not attached"), "{block:?}");
    assert!(!block[1].contains("pass-0"), "{block:?}");
    let verbose = render_snapshot_with_verbosity(&presentation, crate::cli::TextVerbosity::Verbose);
    assert!(
        verbose.contains("operator stop during pass-0 collection"),
        "{verbose}"
    );
}

/// CLI-1: the concise gaps block stays bounded — beyond twenty
/// distinct groups it shows the first twenty (most frequent first)
/// plus one fold line, while the header count stays exact.
#[test]
fn gaps_block_folds_beyond_twenty_groups() {
    fn block_for(groups: usize) -> Vec<String> {
        let mut presentation =
            key_ops_presentation(ObjectObservations::unavailable(7, "journal_unavailable"));
        presentation.gaps.clear();
        for i in 0..groups {
            let subject = format!("scope-{i:02}");
            presentation.gaps.push(named_gap(&subject, "reason-x"));
        }
        let concise =
            render_snapshot_with_verbosity(&presentation, crate::cli::TextVerbosity::Concise);
        gaps_block(&concise)
            .iter()
            .map(std::string::ToString::to_string)
            .collect()
    }
    let at_boundary = block_for(20);
    assert_eq!(
        at_boundary.len(),
        21,
        "twenty groups still list every group: {at_boundary:?}"
    );
    assert!(
        !at_boundary.iter().any(|line| line.contains("more")),
        "nothing folds at the boundary: {at_boundary:?}"
    );
    let one_over = block_for(21);
    assert_eq!(
        one_over.len(),
        22,
        "header plus twenty groups plus the fold line: {one_over:?}"
    );
    assert_eq!(one_over[0], "gaps: 21");
    assert_eq!(
        one_over[21], "  and 1 more group (--json has every item)",
        "the fold line names the remainder: {one_over:?}"
    );
    let many = block_for(25);
    assert_eq!(
        many.len(),
        22,
        "header plus twenty groups plus the fold line: {many:?}"
    );
    assert_eq!(many[0], "gaps: 25", "the header count stays exact");
    assert_eq!(many[1], "  1 x scope-00 - reason-x");
    assert_eq!(many[20], "  1 x scope-19 - reason-x");
    assert_eq!(
        many[21], "  and 5 more groups (--json has every item)",
        "the fold line names the remainder: {many:?}"
    );
    for line in &many {
        assert!(
            line.chars().count() <= 100,
            "over 100 chars: {line:?}:\n{}",
            many.join("\n")
        );
    }
}

/// The fold header counts loss rows, not groups: 21 groups where
/// one group holds 3 rows read `gaps: 23` while the fold still
/// shows 20 groups plus `and 1 more group`.
#[test]
fn gaps_block_fold_header_counts_rows_not_groups() {
    let mut presentation =
        key_ops_presentation(ObjectObservations::unavailable(7, "journal_unavailable"));
    presentation.gaps.clear();
    for _ in 0..3 {
        presentation.gaps.push(named_gap("scope-hot", "reason-x"));
    }
    for i in 0..20 {
        let subject = format!("scope-{i:02}");
        presentation.gaps.push(named_gap(&subject, "reason-x"));
    }
    let concise = render_snapshot_with_verbosity(&presentation, crate::cli::TextVerbosity::Concise);
    let block = gaps_block(&concise);
    assert_eq!(
        block.len(),
        22,
        "header plus twenty groups plus the fold line: {block:?}"
    );
    assert_eq!(block[0], "gaps: 23", "the header counts rows, not groups");
    assert_eq!(block[1], "  3 x scope-hot - reason-x");
    assert_eq!(block[20], "  1 x scope-18 - reason-x");
    assert_eq!(
        block[21], "  and 1 more group (--json has every item)",
        "the fold line names the remainder: {block:?}"
    );
    for line in &block {
        assert!(
            line.chars().count() <= 100,
            "over 100 chars: {line:?}:\n{}",
            block.join("\n")
        );
    }
}

/// A very long gap subject truncates to keep the group line at most
/// 100 chars; the count and reason stay intact.
#[test]
fn gaps_long_subject_truncates_line_to_100_chars() {
    let mut presentation =
        key_ops_presentation(ObjectObservations::unavailable(7, "journal_unavailable"));
    presentation.gaps.clear();
    let subject = format!("/proc/11/root/{}_deleted.so", "d".repeat(150));
    presentation.gaps.push(named_gap(&subject, "reason-x"));
    let concise = render_snapshot_with_verbosity(&presentation, crate::cli::TextVerbosity::Concise);
    let block = gaps_block(&concise);
    assert_eq!(block.len(), 2, "header plus one group line: {block:?}");
    assert_eq!(block[0], "gaps: 1");
    assert!(
        block[1].ends_with(" - reason-x"),
        "the reason stays intact: {:?}",
        block[1]
    );
    assert!(
        block[1].chars().count() <= 100,
        "over 100 chars: {:?}",
        block[1]
    );
    assert!(
        block[1].contains("..."),
        "truncation is marked: {:?}",
        block[1]
    );
}

// ==================== F16 (7.05 PQC): PQC spotlight ====================

/// F16: the concise block spotlights proved PQC uses per parameter
/// set on their own line beside the exact per-provider tallies.
/// Secondary-role rows stand beside (never double-counted), non-PQC
/// rows contribute no segment, and the spotlight sits before the
/// `not attributed` / `type unknown` lines. No object identity anywhere.
#[test]
fn key_ops_line_spotlights_pqc_uses() {
    let mut observations = populated(9);
    let mut sign = key_row("sign", "key", 12, 0, 0, "operations");
    sign.metadata_at_use = "ml_dsa_65";
    observations.key_operations.push(sign);
    let mut verify = key_row("verify", "key", 3, 0, 0, "operations");
    verify.metadata_at_use = "ml_dsa_65";
    observations.key_operations.push(verify);
    observations
        .key_operations
        .push(key_row("sign", "key", 5, 0, 0, "operations"));
    let mut secondary = key_row("sign", SECONDARY_ROLE, 100, 0, 0, "operations");
    secondary.metadata_at_use = "ml_dsa_65";
    observations.key_operations.push(secondary);
    observations.add_unattributed("record_lost", 2);
    let presentation = key_ops_presentation(observations);
    let snapshot = render_snapshot(&presentation);
    let block = key_ops_block(&snapshot);
    // The tallies stay exact (parsed from the provider lines): 12 + 5
    // sign, 3 verify; the secondary 100 excluded.
    assert_eq!(
        snapshot_tallies(&snapshot),
        vec![("sign", 17, 0, 0), ("verify", 3, 0, 0)],
        "tallies intact: {snapshot}"
    );
    let spotlight = block
        .iter()
        .find(|line| line.starts_with("  pqc keys: "))
        .expect("the PQC spotlight line");
    assert_eq!(
        *spotlight, "  pqc keys: ML-DSA-65 sign: 12, ML-DSA-65 verify: 3",
        "one segment per (label, category): {snapshot}"
    );
    let text = block.join("\n");
    assert!(
        !text.contains("100"),
        "the secondary row never double-counts: {snapshot}"
    );
    let pqc = block
        .iter()
        .position(|line| line.starts_with("  pqc keys: "))
        .expect("spotlight");
    let unattributed = block
        .iter()
        .position(|line| line.starts_with("  not attributed:"))
        .expect("suffix");
    assert!(
        pqc < unattributed,
        "the spotlight precedes the suffixes: {snapshot}"
    );
    assert!(
        !text.contains("object#") && !text.contains("test-instance"),
        "counts only, never object identity: {snapshot}"
    );
}

/// F16 negative control: without PQC-labelled proved rows the block
/// shows no spotlight at all.
#[test]
fn key_ops_line_without_pqc_rows_shows_no_spotlight() {
    let mut observations = populated(9);
    observations
        .key_operations
        .push(key_row("sign", "key", 4, 0, 0, "operations"));
    let mut secondary = key_row("sign", SECONDARY_ROLE, 2, 0, 0, "operations");
    secondary.metadata_at_use = "ml_kem_768";
    observations.key_operations.push(secondary);
    let presentation = key_ops_presentation(observations);
    let snapshot = render_snapshot(&presentation);
    let block = key_ops_block(&snapshot);
    assert!(
        !block.iter().any(|line| line.starts_with("  pqc keys:")),
        "no spotlight without primary PQC rows: {snapshot}"
    );
    assert_eq!(snapshot_tallies(&snapshot), vec![("sign", 4, 0, 0)]);
}

/// F16: `-v` adds failed/active terminals to the same spotlight
/// segments, with the tallies' singular/plural nouns.
#[test]
fn key_ops_line_pqc_spotlight_verbose_adds_terminals() {
    let mut observations = populated(9);
    let mut sign = key_row("sign", "key", 12, 1, 0, "operations");
    sign.metadata_at_use = "ml_dsa_65";
    observations.key_operations.push(sign);
    let mut encap = key_row("encapsulate", "encapsulation_key", 7, 2, 1, "operations");
    encap.metadata_at_use = "ml_kem_768";
    observations.key_operations.push(encap);
    let presentation = key_ops_presentation(observations);
    let verbose = render_snapshot_with_verbosity(&presentation, crate::cli::TextVerbosity::Verbose);
    let block = key_ops_block(&verbose);
    let spotlight = block
        .iter()
        .find(|line| line.starts_with("  pqc keys: "))
        .expect("the verbose spotlight line");
    assert!(
        spotlight.contains("ML-DSA-65 sign: 12 completed, 1 returned an error, 0 active"),
        "singular noun: {verbose}"
    );
    assert!(
        spotlight.contains("ML-KEM-768 encapsulate: 7 completed, 2 returned errors, 1 active"),
        "plural nouns: {verbose}"
    );
    let concise = render_snapshot(&presentation);
    let short = key_ops_block(&concise);
    let brief = short
        .iter()
        .find(|line| line.starts_with("  pqc keys: "))
        .expect("the concise spotlight line");
    assert_eq!(
        *brief, "  pqc keys: ML-DSA-65 sign: 12, ML-KEM-768 encapsulate: 7",
        "concise shows completions only: {concise}"
    );
}

/// F16: the display map covers exactly the eighteen PQC labels —
/// every `is_pqc_metadata_label` member renders, nothing else does.
#[test]
fn pqc_display_label_covers_all_pqc_labels() {
    use crate::key_operation_projection::contract::METADATA_LABELS_V5;
    use crate::key_operation_projection::is_pqc_metadata_label;
    for label in METADATA_LABELS_V5 {
        assert_eq!(
            pqc_display_label(label).is_some(),
            is_pqc_metadata_label(label),
            "{label}"
        );
    }
    let displays: Vec<&str> = METADATA_LABELS_V5
        .iter()
        .filter_map(|label| pqc_display_label(label))
        .collect();
    assert_eq!(displays.len(), 18, "eighteen display names");
}

/// F16 residual (review item 8): spotlight segments sort by the
/// label's v5 vocabulary rank, not the display string — `ml_kem_512`
/// precedes `ml_kem_1024` even though both the label bytes and the
/// display bytes sort `1024` before `512` lexicographically.
#[test]
fn key_ops_line_pqc_spotlight_sorts_by_label() {
    let mut observations = populated(9);
    let mut wide = key_row("sign", "key", 4, 0, 0, "operations");
    wide.metadata_at_use = "ml_kem_1024";
    observations.key_operations.push(wide);
    let mut narrow = key_row("sign", "key", 6, 0, 0, "operations");
    narrow.metadata_at_use = "ml_kem_512";
    observations.key_operations.push(narrow);
    let segments = pqc_key_breakdown(&observations);
    assert_eq!(
        segments
            .iter()
            .map(|segment| segment.display)
            .collect::<Vec<_>>(),
        vec!["ML-KEM-512", "ML-KEM-1024"],
        "vocabulary order, not display order"
    );
    let presentation = key_ops_presentation(observations);
    let snapshot = render_snapshot(&presentation);
    let block = key_ops_block(&snapshot);
    let spotlight = block
        .iter()
        .find(|line| line.starts_with("  pqc keys: "))
        .unwrap_or_else(|| panic!("the spotlight line: {snapshot}"));
    assert_eq!(
        *spotlight, "  pqc keys: ML-KEM-512 sign: 6, ML-KEM-1024 sign: 4",
        "the line follows label order: {snapshot}"
    );
}

/// F16 residual (review item 8): the spotlight names segments with
/// proved completions only — a failed-only PQC row contributes no
/// segment, so no `: 0` segment renders.
#[test]
fn key_ops_line_pqc_spotlight_skips_zero_completed_segments() {
    let mut observations = populated(9);
    let mut failed_only = key_row("sign", "key", 0, 2, 0, "operations");
    failed_only.metadata_at_use = "ml_dsa_65";
    observations.key_operations.push(failed_only);
    assert!(
        pqc_key_breakdown(&observations).is_empty(),
        "no segment without a proved completion"
    );
    let presentation = key_ops_presentation(observations);
    let snapshot = render_snapshot(&presentation);
    let block = key_ops_block(&snapshot);
    assert!(
        !block.iter().any(|line| line.starts_with("  pqc keys:")),
        "no spotlight without a proved completion: {snapshot}"
    );
}

/// F16 residual (review item 8): the exact eighteen display strings
/// the concise spotlight renders, pinned label by label against the
/// capture contract's vocabulary table.
#[test]
fn pqc_display_label_pins_all_eighteen_display_strings() {
    for (label, display) in [
        ("ml_dsa_44", "ML-DSA-44"),
        ("ml_dsa_65", "ML-DSA-65"),
        ("ml_dsa_87", "ML-DSA-87"),
        ("ml_kem_512", "ML-KEM-512"),
        ("ml_kem_768", "ML-KEM-768"),
        ("ml_kem_1024", "ML-KEM-1024"),
        ("slh_dsa_sha2_128s", "SLH-DSA-SHA2-128S"),
        ("slh_dsa_shake_128s", "SLH-DSA-SHAKE-128S"),
        ("slh_dsa_sha2_128f", "SLH-DSA-SHA2-128F"),
        ("slh_dsa_shake_128f", "SLH-DSA-SHAKE-128F"),
        ("slh_dsa_sha2_192s", "SLH-DSA-SHA2-192S"),
        ("slh_dsa_shake_192s", "SLH-DSA-SHAKE-192S"),
        ("slh_dsa_sha2_192f", "SLH-DSA-SHA2-192F"),
        ("slh_dsa_shake_192f", "SLH-DSA-SHAKE-192F"),
        ("slh_dsa_sha2_256s", "SLH-DSA-SHA2-256S"),
        ("slh_dsa_shake_256s", "SLH-DSA-SHAKE-256S"),
        ("slh_dsa_sha2_256f", "SLH-DSA-SHA2-256F"),
        ("slh_dsa_shake_256f", "SLH-DSA-SHAKE-256F"),
    ] {
        assert_eq!(pqc_display_label(label), Some(display), "{label}");
    }
}

/// F16 residual (review item 8): the spotlight's rank table follows
/// the v5 vocabulary order exactly — the eighteen PQC labels of
/// `METADATA_LABELS_V5` in table order rank 0..18, and nothing else
/// ranks at all.
#[test]
fn pqc_label_rank_matches_v5_order() {
    use crate::key_operation_projection::contract::METADATA_LABELS_V5;
    use crate::key_operation_projection::is_pqc_metadata_label;
    let v5_pqc: Vec<&&str> = METADATA_LABELS_V5
        .iter()
        .filter(|label| is_pqc_metadata_label(label))
        .collect();
    assert_eq!(v5_pqc.len(), 18, "eighteen PQC labels in v5");
    for (rank, label) in v5_pqc.iter().enumerate() {
        assert_eq!(pqc_label_rank(label), Some(rank as u8), "{label}");
    }
    for label in ["rsa_2048", "unknown", "metadata_unknown", ""] {
        assert_eq!(pqc_label_rank(label), None, "{label}");
    }
}

// Task 7 (spec §17.5) provider/token/mechanism text twins: the concise
// provider line, the verbose token/mechanism lines, control escaping
// and per-caller slot disambiguation.

use crate::discovery::caller_registry::CallerId as InfoCallerId;
use crate::discovery::caller_registry::ModuleId as InfoModuleId;
use crate::inventory_provider_info::{
    MechanismRow as InfoMechanismRow, ProviderGaps as InfoGaps, ProviderInfo, ProviderObservations,
    TokenRow as InfoTokenRow,
};

fn provider_info_fixture() -> ProviderInfo {
    ProviderInfo {
        cryptoki_major: 3,
        cryptoki_minor: 1,
        manufacturer: Some("SoftHSM".to_string()),
        manufacturer_reason: None,
        description: Some("SoftHSM v2".to_string()),
        description_reason: None,
        flags: 0,
        library_major: 2,
        library_minor: 6,
    }
}

fn info_token_row(caller: u32, slot: u64) -> InfoTokenRow {
    InfoTokenRow {
        module: InfoModuleId(0),
        caller: InfoCallerId(caller),
        slot,
        manufacturer: Some("TokenMfr".to_string()),
        manufacturer_reason: None,
        model: Some("Model-X".to_string()),
        model_reason: None,
        hardware_major: 2,
        hardware_minor: 6,
        firmware_major: 2,
        firmware_minor: 7,
        flags: 6,
        pin_min_len: 4,
        pin_max_len: 255,
        completions: 12,
        changes: 1,
        instance: None,
    }
}

fn info_mechanism_row(caller: u32, slot: u64, mechanism: u64) -> InfoMechanismRow {
    InfoMechanismRow {
        module: InfoModuleId(0),
        caller: InfoCallerId(caller),
        slot,
        mechanism,
        min_key_size: 1024,
        max_key_size: 4096,
        flags: 1,
        completions: 2,
        changes: 0,
        instance: None,
    }
}

fn provider_presentation() -> Presentation {
    let mut presentation = key_ops_presentation(populated(1));
    presentation.modules[0].provider_info = Some(provider_info_fixture());
    presentation.provider_observations = Some(ProviderObservations {
        tokens: vec![info_token_row(0, 0)],
        mechanisms: vec![info_mechanism_row(0, 0, 1082)],
        gaps: InfoGaps::default(),
    });
    presentation
}

#[test]
fn provider_line_renders_pinned_wording() {
    let presentation = provider_presentation();
    let snapshot =
        render_snapshot_with_verbosity(&presentation, crate::cli::TextVerbosity::Concise);
    assert!(
        snapshot
            .lines()
            .any(|line| line == "provider: SoftHSM v2 2.6 (cryptoki 3.1, SoftHSM)"),
        "pinned provider line, got:\n{snapshot}"
    );
}

#[test]
fn provider_lines_absent_without_task7_content() {
    let presentation = key_ops_presentation(populated(1));
    for verbosity in [
        crate::cli::TextVerbosity::Concise,
        crate::cli::TextVerbosity::Verbose,
    ] {
        let snapshot = render_snapshot_with_verbosity(&presentation, verbosity);
        assert!(
            !snapshot.lines().any(|line| line.starts_with("provider:")),
            "no provider line without Task 7 content, got:\n{snapshot}"
        );
    }
    let document = crate::inventory::render_json_from_presentation(&presentation);
    assert!(document.get("provider_observations").is_none());
    assert!(
        document["modules"][0]
            .as_object()
            .expect("module object")
            .get("provider_info")
            .is_none()
    );
}

#[test]
fn provider_lines_absent_from_quiet_head() {
    let presentation = provider_presentation();
    let snapshot = render_snapshot_with_verbosity(&presentation, crate::cli::TextVerbosity::Quiet);
    assert!(
        !snapshot.lines().any(|line| line.starts_with("provider:")),
        "no provider line in quiet, got:\n{snapshot}"
    );
    assert!(
        !snapshot
            .lines()
            .any(|line| line.starts_with("  token slot")),
        "no token line in quiet, got:\n{snapshot}"
    );
    assert!(
        !snapshot
            .lines()
            .any(|line| line.starts_with("  mechanism 0x")),
        "no mechanism line in quiet, got:\n{snapshot}"
    );
    assert!(
        !snapshot.contains("provider info gaps:"),
        "got:\n{snapshot}"
    );
}

#[test]
fn provider_token_only_module_lists_rows_in_verbose_only() {
    // R13 token-only arm: a module with token/mechanism rows but no
    // completed C_GetInfo renders no provider line; verbose still
    // lists its rows, concise stays silent about them.
    let mut presentation = provider_presentation();
    presentation.modules[0].provider_info = None;
    let concise = render_snapshot_with_verbosity(&presentation, crate::cli::TextVerbosity::Concise);
    assert!(
        !concise.lines().any(|line| line.starts_with("provider:")),
        "no provider line without C_GetInfo facts, got:\n{concise}"
    );
    assert!(!concise.contains("token slot 0:"), "got:\n{concise}");
    let verbose = render_snapshot_with_verbosity(&presentation, crate::cli::TextVerbosity::Verbose);
    assert!(
        verbose
            .lines()
            .any(|line| line == "  token slot 0: TokenMfr Model-X fw 2.7 hw 2.6 pin 4-255"),
        "token row without provider line, got:\n{verbose}"
    );
    assert!(
        verbose
            .lines()
            .any(|line| line == "  mechanism 0x43a slot 0: limits 1024-4096, flags 0x1"),
        "mechanism row without provider line, got:\n{verbose}"
    );
}

/// Provider-block mechanism limit lines name the mechanism when
/// the id is known; an unregistered id keeps its bare hex, never a
/// guessed name.
#[test]
fn provider_mechanism_limit_lines_name_known_mechanisms() {
    let mut presentation = provider_presentation();
    presentation
        .provider_observations
        .as_mut()
        .expect("provider observations")
        .mechanisms[0]
        .mechanism = 0x40;
    let verbose = render_snapshot_with_verbosity(&presentation, crate::cli::TextVerbosity::Verbose);
    assert!(
        verbose.lines().any(|line| line
            == "  mechanism 0x40 (CKM_SHA256_RSA_PKCS) slot 0: limits 1024-4096, flags 0x1"),
        "known id carries its name, got:\n{verbose}"
    );
    let mut presentation = provider_presentation();
    let observations = presentation
        .provider_observations
        .as_mut()
        .expect("provider observations");
    observations.mechanisms[0].mechanism = 0x1234;
    let verbose = render_snapshot_with_verbosity(&presentation, crate::cli::TextVerbosity::Verbose);
    assert!(
        verbose
            .lines()
            .any(|line| line == "  mechanism 0x1234 slot 0: limits 1024-4096, flags 0x1"),
        "unknown id keeps bare hex, got:\n{verbose}"
    );
}

/// The schema text contract states the mechanism line exactly as
/// rendered: the optional ` (<name>)` after a known id, bare hex
/// otherwise. The bare-only spelling must not return.
#[test]
fn provider_mechanism_line_contract_states_the_optional_name() {
    const DOC: &str = include_str!("../../docs/schema/inventory-v1.md");
    assert!(
        DOC.contains("`mechanism 0x<id>[( <name>)] slot <N>"),
        "the contract states the optional name form"
    );
    assert!(
        DOC.contains("carries its `CKM_...` name in parentheses")
            && DOC.contains("unknown id keeps bare hex"),
        "the contract states known-name vs bare-hex"
    );
    assert!(
        !DOC.contains("`mechanism 0x<id> slot <N>"),
        "the stale bare-only spelling must not return"
    );
}

/// Output twins for the provider row contract (schema Text bullet):
/// with caller c0 on mechanism 2 and caller c1 on mechanism 1 in
/// one slot, the mechanism-1 row leads and neither row names its
/// caller. Insertion is deliberately scrambled: the order is the
/// sort's, never the ingest's.
#[test]
fn provider_mechanism_rows_sort_by_slot_mechanism_caller() {
    let mut presentation = provider_presentation();
    presentation
        .provider_observations
        .as_mut()
        .expect("observations")
        .mechanisms = vec![info_mechanism_row(0, 0, 2), info_mechanism_row(1, 0, 1)];
    let verbose = render_snapshot_with_verbosity(&presentation, crate::cli::TextVerbosity::Verbose);
    let lines: Vec<&str> = verbose
        .lines()
        .filter(|line| line.starts_with("  mechanism 0x"))
        .collect();
    assert_eq!(
        lines,
        vec![
            "  mechanism 0x1 (CKM_RSA_PKCS) slot 0: limits 1024-4096, flags 0x1",
            "  mechanism 0x2 (CKM_RSA_9796) slot 0: limits 1024-4096, flags 0x1",
        ]
    );
}

/// Mechanism rows sharing one (slot, mechanism) pair name their
/// caller; the pair sorts by caller.
#[test]
fn provider_mechanism_rows_sharing_a_pair_name_their_caller() {
    let mut presentation = provider_presentation();
    presentation
        .provider_observations
        .as_mut()
        .expect("observations")
        .mechanisms = vec![
        info_mechanism_row(1, 0, 1082),
        info_mechanism_row(0, 0, 1082),
    ];
    let verbose = render_snapshot_with_verbosity(&presentation, crate::cli::TextVerbosity::Verbose);
    let lines: Vec<&str> = verbose
        .lines()
        .filter(|line| line.starts_with("  mechanism 0x"))
        .collect();
    assert_eq!(
        lines,
        vec![
            "  mechanism 0x43a slot 0: limits 1024-4096, flags 0x1 (caller c0)",
            "  mechanism 0x43a slot 0: limits 1024-4096, flags 0x1 (caller c1)",
        ]
    );
}

/// Output twins for the token half of the row contract: three rows
/// across two slots render slot-ordered with per-slot caller marks;
/// a lone slot stays bare.
#[test]
fn provider_token_rows_sort_by_slot_caller_with_slot_suffixes() {
    let mut presentation = provider_presentation();
    presentation
        .provider_observations
        .as_mut()
        .expect("observations")
        .tokens = vec![
        info_token_row(1, 0),
        info_token_row(0, 1),
        info_token_row(0, 0),
    ];
    let verbose = render_snapshot_with_verbosity(&presentation, crate::cli::TextVerbosity::Verbose);
    let lines: Vec<&str> = verbose
        .lines()
        .filter(|line| line.starts_with("  token slot"))
        .collect();
    assert_eq!(
        lines,
        vec![
            "  token slot 0: TokenMfr Model-X fw 2.7 hw 2.6 pin 4-255 (caller c0)",
            "  token slot 0: TokenMfr Model-X fw 2.7 hw 2.6 pin 4-255 (caller c1)",
            "  token slot 1: TokenMfr Model-X fw 2.7 hw 2.6 pin 4-255",
        ]
    );
}

/// The row contract lives in exactly one place: the schema Text
/// bullet. Both provider-text rustdocs point at it; no source
/// comment anywhere else restates the rule. This pin file is the
/// check itself, so it is exempt from the scan and must name the
/// rule to check it.
#[test]
fn provider_row_contract_lives_only_in_schema() {
    let src = crate::test_support::split_sources::read("src/inventory/present.rs");
    const POINTER: &str =
        "Row contract: `docs/schema/inventory-v1.md` provider-observations Text bullet.";
    assert_eq!(
        src.matches(POINTER).count(),
        2,
        "both provider-text rustdocs point at the schema bullet"
    );
    const PHRASES: [&str; 7] = [
        "sort by (slot",
        "module name their caller",
        "(slot, mechanism, caller)",
        "caller[, mechanism]",
        "pair is shared",
        "pair name theirs",
        "name their caller when",
    ];
    const MARKERS: [&str; 6] = ["///", "//", "//!", "/*", "*/", "/**"];
    let root = std::path::PathBuf::from(env!("CARGO_MANIFEST_DIR"));
    let mut stack = vec![
        root.join("src"),
        root.join("crates"),
        root.join("tests"),
        root.join("examples"),
        root.join("build_support"),
    ];
    let mut files = vec![root.join("build.rs")];
    while let Some(dir) = stack.pop() {
        let entries = std::fs::read_dir(&dir)
            .unwrap_or_else(|_| panic!("row-contract scan reads {}", dir.display()));
        for entry in entries {
            let entry = entry.expect("row-contract scan reads an entry");
            let path = entry.path();
            if path.is_dir() {
                let name = entry.file_name();
                if name == "target" || name == ".git" {
                    continue;
                }
                stack.push(path);
            } else if path.extension().is_some_and(|ext| ext == "rs")
                && !path.ends_with("src/inventory/present_key_ops_tests.rs")
            {
                files.push(path);
            }
        }
    }
    assert!(
        !files.is_empty(),
        "the row-contract scan covers source files"
    );
    let mut hits = Vec::new();
    for path in &files {
        let text = std::fs::read_to_string(path)
            .unwrap_or_else(|_| panic!("row-contract scan reads {}", path.display()));
        let flat = text
            .split_whitespace()
            .filter(|token| !MARKERS.contains(token))
            .collect::<Vec<_>>()
            .join(" ");
        for phrase in PHRASES {
            if flat.contains(phrase) {
                hits.push(format!("{}: {phrase}", path.display()));
            }
        }
    }
    assert!(
        hits.is_empty(),
        "rule restatements outside the schema contract: {hits:?}"
    );
}

/// Output twins for module scoping: rows group by module even
/// when a later module holds lower-numbered slots, and each
/// module renders its token rows before its mechanism rows. The
/// cross-module section order itself is observed, not contractual.
#[test]
fn provider_rows_group_by_module_with_token_blocks_first() {
    let mut presentation = provider_presentation();
    let mut second = presentation.modules[0].clone();
    second.id = InfoModuleId(1);
    second.provider_info = None;
    presentation.modules.push(second);
    let mut m1_token = info_token_row(0, 0);
    m1_token.module = InfoModuleId(1);
    let mut m1_mech = info_mechanism_row(0, 0, 1);
    m1_mech.module = InfoModuleId(1);
    presentation
        .provider_observations
        .as_mut()
        .expect("observations")
        .tokens = vec![info_token_row(0, 5), m1_token];
    presentation
        .provider_observations
        .as_mut()
        .expect("observations")
        .mechanisms = vec![info_mechanism_row(0, 5, 2), m1_mech];
    let verbose = render_snapshot_with_verbosity(&presentation, crate::cli::TextVerbosity::Verbose);
    let lines: Vec<&str> = verbose
        .lines()
        .filter(|line| {
            line.starts_with("provider:")
                || line.starts_with("  token slot")
                || line.starts_with("  mechanism 0x")
        })
        .collect();
    assert_eq!(
        lines,
        vec![
            "provider: SoftHSM v2 2.6 (cryptoki 3.1, SoftHSM)",
            "  token slot 5: TokenMfr Model-X fw 2.7 hw 2.6 pin 4-255",
            "  mechanism 0x2 (CKM_RSA_9796) slot 5: limits 1024-4096, flags 0x1",
            "  token slot 0: TokenMfr Model-X fw 2.7 hw 2.6 pin 4-255",
            "  mechanism 0x1 (CKM_RSA_PKCS) slot 0: limits 1024-4096, flags 0x1",
        ]
    );
}

/// The schema text contract states the module grouping and the
/// token-before-mechanism block order.
#[test]
fn provider_row_contract_schema_states_module_scope() {
    const DOC: &str = include_str!("../../docs/schema/inventory-v1.md");
    let flat = DOC.split_whitespace().collect::<Vec<_>>().join(" ");
    assert!(
        flat.contains("Rows group by module, token rows before mechanism rows;"),
        "the schema states module grouping and block order"
    );
    assert!(
        flat.contains("the orders above apply within each module."),
        "the schema scopes the orders within each module"
    );
}

/// The schema text contract states the row orders and the
/// per-kind caller-suffix rule exactly as rendered. The stale
/// shared-slot sentence must not return.
#[test]
fn provider_row_contract_schema_states_order_and_suffixes() {
    const DOC: &str = include_str!("../../docs/schema/inventory-v1.md");
    let flat = DOC.split_whitespace().collect::<Vec<_>>().join(" ");
    assert!(
        flat.contains(
            "Token rows sort by (slot, caller) and name their caller when the slot is shared;"
        ),
        "the schema states the token order and suffix rule"
    );
    assert!(
        flat.contains(
            "mechanism rows sort by (slot, mechanism, caller) and name their caller when the (slot, mechanism) pair is shared (`(caller cN)`)."
        ),
        "the schema states the mechanism order and suffix rule"
    );
    assert!(
        !flat.contains("Rows sharing a slot within a module name their caller"),
        "the stale shared-slot sentence must not return"
    );
}

#[test]
fn provider_verbose_adds_token_and_mechanism_lines() {
    let presentation = provider_presentation();
    let verbose = render_snapshot_with_verbosity(&presentation, crate::cli::TextVerbosity::Verbose);
    assert!(
        verbose
            .lines()
            .any(|line| line == "  token slot 0: TokenMfr Model-X fw 2.7 hw 2.6 pin 4-255"),
        "pinned token line, got:\n{verbose}"
    );
    assert!(
        verbose
            .lines()
            .any(|line| line == "  mechanism 0x43a slot 0: limits 1024-4096, flags 0x1"),
        "pinned mechanism line, got:\n{verbose}"
    );
    let task7: Vec<&str> = verbose
        .lines()
        .filter(|line| {
            line.starts_with("provider:")
                || line.starts_with("  token slot")
                || line.starts_with("  mechanism 0x")
        })
        .collect();
    assert!(!task7.is_empty());
    assert!(
        task7.iter().all(|line| !line.contains("bits")),
        "raw numbers, never bits, got:\n{verbose}"
    );
    let concise = render_snapshot_with_verbosity(&presentation, crate::cli::TextVerbosity::Concise);
    assert!(!concise.contains("token slot 0:"));
    assert!(!concise.contains("mechanism 0x43a"));
}

#[test]
fn provider_text_escapes_controls_json_keeps_raw() {
    let mut presentation = provider_presentation();
    let info = presentation.modules[0]
        .provider_info
        .as_mut()
        .expect("provider info");
    info.manufacturer = Some("A\x1b[0m".to_string());
    info.description = Some("B\u{9b}0m".to_string());
    let observations = presentation
        .provider_observations
        .as_mut()
        .expect("observations");
    observations.tokens[0].model = Some("C\x07D".to_string());
    let verbose = render_snapshot_with_verbosity(&presentation, crate::cli::TextVerbosity::Verbose);
    let task7: Vec<&str> = verbose
        .lines()
        .filter(|line| {
            line.starts_with("provider:")
                || line.starts_with("  token slot")
                || line.starts_with("  mechanism 0x")
        })
        .collect();
    assert!(!task7.is_empty());
    assert!(
        task7.iter().all(|line| !line.contains('\x1b')),
        "ESC escaped, got:\n{verbose}"
    );
    assert!(
        task7.iter().all(|line| !line.contains('\u{9b}')),
        "C1 escaped, got:\n{verbose}"
    );
    assert!(
        task7.iter().any(|line| line.contains("\\u{1b}")),
        "escape_default spelling, got:\n{verbose}"
    );
    let document = crate::inventory::render_json_from_presentation(&presentation);
    assert_eq!(
        document["modules"][0]["provider_info"]["manufacturer"],
        "A\x1b[0m"
    );
    assert_eq!(
        document["provider_observations"]["tokens"][0]["model"],
        "C\x07D"
    );
}

#[test]
fn provider_text_disambiguates_shared_slots_per_caller() {
    let mut presentation = provider_presentation();
    let observations = presentation
        .provider_observations
        .as_mut()
        .expect("observations");
    observations.tokens.push(info_token_row(1, 0));
    observations.mechanisms.push(info_mechanism_row(1, 0, 1082));
    let verbose = render_snapshot_with_verbosity(&presentation, crate::cli::TextVerbosity::Verbose);
    assert!(
        verbose
            .lines()
            .any(|line| line
                == "  token slot 0: TokenMfr Model-X fw 2.7 hw 2.6 pin 4-255 (caller c0)"),
        "caller suffix on shared slot, got:\n{verbose}"
    );
    assert!(
        verbose
            .lines()
            .any(|line| line
                == "  token slot 0: TokenMfr Model-X fw 2.7 hw 2.6 pin 4-255 (caller c1)"),
        "caller suffix on shared slot, got:\n{verbose}"
    );

    let single = provider_presentation();
    let verbose = render_snapshot_with_verbosity(&single, crate::cli::TextVerbosity::Verbose);
    assert!(
        !verbose.contains("(caller c0)"),
        "no suffix when unambiguous, got:\n{verbose}"
    );
}

#[test]
fn provider_text_disambiguates_many_shared_slots() {
    // Output-preservation pin for the linear row renderer: every
    // shared slot names its caller, one line per row.
    let mut presentation = provider_presentation();
    let observations = presentation
        .provider_observations
        .as_mut()
        .expect("observations");
    observations.tokens.clear();
    observations.mechanisms.clear();
    for caller in 0..60u32 {
        observations
            .tokens
            .push(info_token_row(caller, u64::from(caller % 3)));
    }
    for caller in 0..60u32 {
        observations
            .mechanisms
            .push(info_mechanism_row(caller, 0, 1082));
    }
    let verbose = render_snapshot_with_verbosity(&presentation, crate::cli::TextVerbosity::Verbose);
    let token_lines: Vec<&str> = verbose
        .lines()
        .filter(|line| line.starts_with("  token slot"))
        .collect();
    assert_eq!(token_lines.len(), 60);
    assert!(
        token_lines.iter().all(|line| line.contains("(caller c")),
        "every shared slot names its caller, got:\n{verbose}"
    );
    let mechanism_lines: Vec<&str> = verbose
        .lines()
        .filter(|line| line.starts_with("  mechanism 0x"))
        .collect();
    assert_eq!(mechanism_lines.len(), 60);
    assert!(
        mechanism_lines
            .iter()
            .all(|line| line.contains("(caller c")),
        "every shared limit names its caller, got:\n{verbose}"
    );
}

#[test]
fn provider_refused_strings_render_unknown_marker() {
    let mut presentation = provider_presentation();
    let info = presentation.modules[0]
        .provider_info
        .as_mut()
        .expect("provider info");
    info.manufacturer = None;
    info.manufacturer_reason = Some("non_utf8_bytes");
    let concise = render_snapshot_with_verbosity(&presentation, crate::cli::TextVerbosity::Concise);
    assert!(
        concise
            .lines()
            .any(|line| line == "provider: SoftHSM v2 2.6 (cryptoki 3.1, ?)"),
        "refused manufacturer reads ?, got:\n{concise}"
    );
    let document = crate::inventory::render_json_from_presentation(&presentation);
    assert!(document["modules"][0]["provider_info"]["manufacturer"].is_null());
    assert_eq!(
        document["modules"][0]["provider_info"]["manufacturer_reason"],
        "non_utf8_bytes"
    );
}

#[test]
fn provider_gaps_render_verbose_only() {
    let mut presentation = provider_presentation();
    presentation
        .provider_observations
        .as_mut()
        .expect("observations")
        .gaps
        .return_deferred = 2;
    let verbose = render_snapshot_with_verbosity(&presentation, crate::cli::TextVerbosity::Verbose);
    assert!(
        verbose
            .lines()
            .any(|line| line == "  provider info gaps: info_return_deferred=2"),
        "gaps line, got:\n{verbose}"
    );
    let concise = render_snapshot_with_verbosity(&presentation, crate::cli::TextVerbosity::Concise);
    assert!(!concise.contains("provider info gaps:"));
}

/// The verbose gaps line names every nonzero reason in the fixed
/// contract order — the text twin of the JSON `gaps[]` order.
#[test]
fn provider_gaps_render_every_reason_in_fixed_order() {
    let mut presentation = provider_presentation();
    presentation
        .provider_observations
        .as_mut()
        .expect("observations")
        .gaps = crate::inventory_provider_info::ProviderGaps {
        aliased: 1,
        return_deferred: 2,
        return_refused_hazard: 9,
        caller_unavailable: 3,
        mechanism_refused: 4,
        tokens_refused: 5,
        mechanisms_refused: 6,
        tokens_departed: 7,
        mechanisms_departed: 8,
    };
    let verbose = render_snapshot_with_verbosity(&presentation, crate::cli::TextVerbosity::Verbose);
    assert!(
        verbose.lines().any(|line| line == "  provider info gaps: info_aliased_endpoint=1, info_return_deferred=2, info_return_refused_hazard=9, info_caller_unavailable=3, mechanism_info_refused=4, info_token_rows_refused=5, info_mechanism_rows_refused=6, info_token_departed_folded=7, info_mechanism_departed_folded=8"),
        "every reason in order, got:\n{verbose}"
    );
}

#[test]
fn provider_json_emits_v8_section_through_render_path() {
    let presentation = provider_presentation();
    let document = crate::inventory::render_json_from_presentation(&presentation);
    let section = &document["provider_observations"];
    assert_eq!(section["version"], 8);
    assert_eq!(section["tokens"][0]["slot"], 0);
    assert_eq!(section["tokens"][0]["manufacturer"], "TokenMfr");
    assert_eq!(section["mechanisms"][0]["mechanism"], 1082);
    assert_eq!(section["mechanisms"][0]["min_key_size"], 1024);
    assert_eq!(
        document["modules"][0]["provider_info"]["description"],
        "SoftHSM v2"
    );
}

// ---------------------------------------------------------------------------
// Keymeta Task 3 (R2 RED): inferred-key text twins (concise
// parenthetical, -v detail, off-mode hint). The GREEN commit renders
// them; every twin below fails until then.
// ---------------------------------------------------------------------------

/// One proved row with v7 inference attached.
fn key_row_inferred(
    object: u64,
    category: &'static str,
    role: &'static str,
    completed: u64,
    metadata: &'static str,
    inferred: RowInference,
) -> KeyAggRow {
    let mut row = key_row(category, role, completed, 0, 0, "operations");
    row.object = object;
    row.metadata_at_use = metadata;
    row.inferred = Some(inferred);
    row
}

fn inferred_rsa_2048(completions: u64) -> RowInference {
    RowInference {
        family: FamilyState {
            status: InferredStatus::Inferred,
            value: Some(KeyFamily::Rsa),
            completions,
            value_completions: completions,
            conflict_value: None,
            conflict_completions: 0,
            further: 0,
            reason: None,
            further_seen: 0,
        },
        size: SizeState {
            status: InferredStatus::Inferred,
            detail: Some((
                SizeDetail::Rsa {
                    size_class: Some(2048),
                    modulus_bytes: 256,
                },
                EvidenceTag::SignOutput,
            )),
            completions,
            conflict_detail: None,
            further: 0,
            reason: None,
            further_seen: Vec::new(),
            rsa_further_seen: [0; 32],
            wrapped_further_seen: None,
        },
    }
}

fn inferred_family_only(family: KeyFamily, completions: u64) -> RowInference {
    RowInference {
        family: FamilyState {
            status: InferredStatus::Inferred,
            value: Some(family),
            completions,
            value_completions: completions,
            conflict_value: None,
            conflict_completions: 0,
            further: 0,
            reason: None,
            further_seen: 0,
        },
        size: SizeState::default(),
    }
}

/// Concise tallies gain the parenthetical where inference adds
/// information (unknown-metadata rows): valued segments plus the
/// unknown residual.
#[test]
fn key_ops_concise_parenthetical_with_sizes() {
    let mut observations = populated(9);
    observations.key_operations.push(key_row_inferred(
        11,
        "sign",
        "key",
        10,
        "unknown",
        inferred_rsa_2048(10),
    ));
    observations.key_operations.push(key_row_inferred(
        12,
        "sign",
        "key",
        2,
        "unknown",
        RowInference::default(),
    ));
    let presentation = key_ops_presentation(observations);
    let snapshot =
        render_snapshot_with_verbosity(&presentation, crate::cli::TextVerbosity::Concise);
    let block = key_ops_block(&snapshot);
    assert!(
        block
            .iter()
            .any(|line| line.contains("(probably RSA 2048: 10; unknown: 2)")),
        "sign tally carries the parenthetical:\n{snapshot}"
    );
}

/// Without sizes the same tallies read family-only.
#[test]
fn key_ops_concise_parenthetical_family_only() {
    let mut observations = populated(9);
    observations.key_operations.push(key_row_inferred(
        11,
        "sign",
        "key",
        10,
        "unknown",
        inferred_family_only(KeyFamily::Rsa, 10),
    ));
    observations.key_operations.push(key_row_inferred(
        12,
        "sign",
        "key",
        2,
        "unknown",
        RowInference::default(),
    ));
    let presentation = key_ops_presentation(observations);
    let snapshot =
        render_snapshot_with_verbosity(&presentation, crate::cli::TextVerbosity::Concise);
    let block = key_ops_block(&snapshot);
    assert!(
        block
            .iter()
            .any(|line| line.contains("(probably RSA: 10; unknown: 2)")),
        "sign tally reads family-only:\n{snapshot}"
    );
}

/// No inferred content anywhere: concise renders exactly as today
/// (byte-stable when v7 is absent).
#[test]
fn key_ops_concise_stable_without_v7() {
    let mut observations = populated(9);
    observations
        .key_operations
        .push(key_row("sign", "key", 12, 0, 0, "operations"));
    let presentation = key_ops_presentation(observations);
    let snapshot =
        render_snapshot_with_verbosity(&presentation, crate::cli::TextVerbosity::Concise);
    let block = key_ops_block(&snapshot);
    assert!(
        block.iter().all(|line| !line.contains("probably")),
        "no parenthetical without inference:\n{snapshot}"
    );
    assert!(
        block
            .iter()
            .any(|line| line.contains("sign 12 completed, 0 returned errors")),
        "tally keeps today's shape:\n{snapshot}"
    );
}

/// `-v` details one line per inferred row, with the exact §10.3
/// fragments.
#[test]
fn key_ops_verbose_row_detail() {
    let mut observations = populated(9);
    observations.key_operations.push(key_row_inferred(
        11,
        "sign",
        "key",
        10,
        "unknown",
        inferred_rsa_2048(10),
    ));
    let mut presentation = key_ops_presentation(observations);
    presentation.key_sizes_requested = true;
    let snapshot =
        render_snapshot_with_verbosity(&presentation, crate::cli::TextVerbosity::Verbose);
    let block = key_ops_block(&snapshot);
    assert_eq!(
        block
            .iter()
            .find(|line| line.contains("probably RSA (from mechanism)"))
            .copied(),
        Some(
            "  key row test-instance object 11 sign key (unknown): probably RSA (from mechanism); RSA 2048 (from signature length)"
        ),
        "exact -v row line:\n{snapshot}"
    );
}

/// `-v` per-row detail is bounded: past the cap the block names the
/// hidden rows instead of printing one line per row.
#[test]
fn key_ops_verbose_row_detail_caps_with_a_more_line() {
    let mut observations = populated(9);
    for object in 0..40u64 {
        observations.key_operations.push(key_row_inferred(
            object,
            "sign",
            "key",
            1,
            "unknown",
            inferred_rsa_2048(1),
        ));
    }
    let mut presentation = key_ops_presentation(observations);
    presentation.key_sizes_requested = true;
    let snapshot =
        render_snapshot_with_verbosity(&presentation, crate::cli::TextVerbosity::Verbose);
    let block = key_ops_block(&snapshot);
    let shown = block
        .iter()
        .filter(|line| line.contains("key row "))
        .count();
    assert_eq!(shown, 32, "per-row detail is bounded:\n{snapshot}");
    assert!(
        block
            .iter()
            .any(|line| line.contains("and 8 more key rows")),
        "the overflow names the hidden rows:\n{snapshot}"
    );
}

/// `-v` conflict, unknown-reason, `+N more`, secret-key and XEdDSA
/// fragments.
#[test]
fn key_ops_verbose_conflict_and_reasons() {
    let mut observations = populated(9);
    observations.key_operations.push(key_row_inferred(
        11,
        "sign",
        "key",
        10,
        "unknown",
        RowInference {
            family: FamilyState {
                status: InferredStatus::Conflicting,
                value: Some(KeyFamily::Rsa),
                completions: 10,
                value_completions: 9,
                conflict_value: Some(KeyFamily::Ec),
                conflict_completions: 1,
                further: 2,
                reason: None,
                further_seen: 0,
            },
            size: SizeState {
                status: InferredStatus::Conflicting,
                detail: Some((
                    SizeDetail::Rsa {
                        size_class: Some(2048),
                        modulus_bytes: 256,
                    },
                    EvidenceTag::SignOutput,
                )),
                completions: 10,
                conflict_detail: Some((
                    SizeDetail::Rsa {
                        size_class: Some(3072),
                        modulus_bytes: 384,
                    },
                    EvidenceTag::SignOutput,
                )),
                further: 1,
                reason: None,
                further_seen: Vec::new(),
                rsa_further_seen: [0; 32],
                wrapped_further_seen: None,
            },
        },
    ));
    observations.key_operations.push(key_row_inferred(
        12,
        "verify",
        "key",
        3,
        "unknown",
        RowInference {
            family: FamilyState {
                status: InferredStatus::Inferred,
                value: Some(KeyFamily::Xeddsa),
                completions: 3,
                value_completions: 3,
                conflict_value: None,
                conflict_completions: 0,
                further: 0,
                reason: None,
                further_seen: 0,
            },
            size: SizeState {
                status: InferredStatus::Unknown,
                detail: None,
                completions: 3,
                conflict_detail: None,
                further: 0,
                reason: Some(crate::keymeta::REASON_VARIABLE_LENGTH_ENCODING),
                further_seen: Vec::new(),
                rsa_further_seen: [0; 32],
                wrapped_further_seen: None,
            },
        },
    ));
    observations.key_operations.push(key_row_inferred(
        13,
        "derive",
        "base_key",
        4,
        "unknown",
        inferred_family_only(KeyFamily::Secret, 4),
    ));
    let mut presentation = key_ops_presentation(observations);
    presentation.key_sizes_requested = true;
    let snapshot =
        render_snapshot_with_verbosity(&presentation, crate::cli::TextVerbosity::Verbose);
    let block = key_ops_block(&snapshot);
    for fragment in [
        "family conflicting (RSA: 9, EC: 1, +2 more)",
        "RSA 2048 (from signature length), +2 more conflicting size",
        "probably XEdDSA (from mechanism)",
        "size unknown (variable-length encoding)",
        "probably secret-key (from mechanism)",
    ] {
        assert!(
            block.iter().any(|line| line.contains(fragment)),
            "fragment {fragment:?}:\n{snapshot}"
        );
    }
}

/// Without `--key-sizes`, `-v` prints the one-line size hint once per
/// run; with the flag, or in concise text, it stays silent.
#[test]
fn key_ops_verbose_off_hint() {
    const HINT: &str = "sizes from operation lengths need --key-sizes (families, creation and token-reported sizes still shown)";
    let mut observations = populated(9);
    observations.key_operations.push(key_row_inferred(
        11,
        "sign",
        "key",
        10,
        "unknown",
        inferred_family_only(KeyFamily::Rsa, 10),
    ));
    // Flag off (the harness never requests sizes): hint once in -v.
    let presentation = key_ops_presentation(observations.clone());
    assert!(
        !presentation.key_sizes_requested,
        "the harness leaves sizes off"
    );
    let verbose = render_snapshot_with_verbosity(&presentation, crate::cli::TextVerbosity::Verbose);
    let block = key_ops_block(&verbose);
    assert_eq!(
        block.iter().filter(|line| line.contains(HINT)).count(),
        1,
        "hint exactly once:\n{verbose}"
    );
    // Concise stays silent even without the flag.
    let concise = render_snapshot_with_verbosity(&presentation, crate::cli::TextVerbosity::Concise);
    assert!(!concise.contains(HINT), "concise never hints:\n{concise}");
    // Flag on: silent in -v too.
    let mut presentation = key_ops_presentation(observations);
    presentation.key_sizes_requested = true;
    let verbose = render_snapshot_with_verbosity(&presentation, crate::cli::TextVerbosity::Verbose);
    assert!(!verbose.contains(HINT), "no hint with the flag:\n{verbose}");
}

/// A lone wrapped-material size tallies under its own label in
/// concise text.
#[test]
fn key_ops_concise_wrapped_material() {
    let mut observations = populated(9);
    observations.key_operations.push(key_row_inferred(
        11,
        "encrypt",
        "key",
        2,
        "unknown",
        RowInference {
            family: FamilyState {
                status: InferredStatus::Inferred,
                value: Some(KeyFamily::Aes),
                completions: 2,
                value_completions: 2,
                conflict_value: None,
                conflict_completions: 0,
                further: 0,
                reason: None,
                further_seen: 0,
            },
            size: SizeState {
                status: InferredStatus::Inferred,
                detail: Some((
                    SizeDetail::WrappedMaterial {
                        material_octets: 24,
                        octets: 32,
                    },
                    EvidenceTag::UnwrapInput,
                )),
                completions: 2,
                conflict_detail: None,
                further: 0,
                reason: None,
                further_seen: Vec::new(),
                rsa_further_seen: [0; 32],
                wrapped_further_seen: None,
            },
        },
    ));
    let presentation = key_ops_presentation(observations);
    let snapshot =
        render_snapshot_with_verbosity(&presentation, crate::cli::TextVerbosity::Concise);
    let block = key_ops_block(&snapshot);
    assert!(
        block
            .iter()
            .any(|line| line.contains("(probably AES wrapped material 24 bytes: 2)")),
        "wrapped tally:\n{snapshot}"
    );
}

/// A wrap tally names the operation the family was inferred from:
/// the family types the wrapping key (from the wrapping mechanism),
/// never the wrapped key.
#[test]
fn key_ops_wrap_tally_names_the_wrapping_key() {
    let mut observations = populated(9);
    observations.key_operations.push(key_row_inferred(
        11,
        "wrap",
        "wrapping_key",
        23,
        "unknown",
        inferred_family_only(KeyFamily::Des3, 23),
    ));
    let presentation = key_ops_presentation(observations);
    let snapshot =
        render_snapshot_with_verbosity(&presentation, crate::cli::TextVerbosity::Concise);
    let block = key_ops_block(&snapshot);
    assert!(
        block.iter().any(|line| line.contains(
            "wrap 23 completed, 0 returned errors, 0 active operations \
             (probably with DES3 wrapping key: 23)"
        )),
        "wrap tally names the wrapping key:\n{snapshot}"
    );
    assert!(
        block.iter().all(|line| !line.contains("(probably DES3:")),
        "no bare family segment on a wrap tally:\n{snapshot}"
    );
}

/// An unwrap tally names the unwrapping key for the same reason:
/// `probably DES3` alone reads as if DES3 keys were unwrapped.
#[test]
fn key_ops_unwrap_tally_names_the_unwrapping_key() {
    let mut observations = populated(9);
    observations.key_operations.push(key_row_inferred(
        11,
        "unwrap",
        "unwrapping_key",
        23,
        "unknown",
        inferred_family_only(KeyFamily::Des3, 23),
    ));
    let presentation = key_ops_presentation(observations);
    let snapshot =
        render_snapshot_with_verbosity(&presentation, crate::cli::TextVerbosity::Concise);
    let block = key_ops_block(&snapshot);
    assert!(
        block.iter().any(|line| line.contains(
            "unwrap 23 completed, 0 returned errors, 0 active operations \
             (probably with DES3 unwrapping key: 23)"
        )),
        "unwrap tally names the unwrapping key:\n{snapshot}"
    );
    assert!(
        block.iter().all(|line| !line.contains("(probably DES3:")),
        "no bare family segment on an unwrap tally:\n{snapshot}"
    );
}

/// The authenticated wrap categories carry the same nouns: the
/// mechanism still types the wrapping or unwrapping key.
#[test]
fn key_ops_authenticated_wrap_tallies_name_the_operation_key() {
    let mut observations = populated(9);
    observations.key_operations.push(key_row_inferred(
        11,
        "wrap_authenticated",
        "wrapping_key",
        4,
        "unknown",
        inferred_family_only(KeyFamily::Aes, 4),
    ));
    observations.key_operations.push(key_row_inferred(
        12,
        "unwrap_authenticated",
        "unwrapping_key",
        5,
        "unknown",
        inferred_family_only(KeyFamily::Aes, 5),
    ));
    let presentation = key_ops_presentation(observations);
    let snapshot =
        render_snapshot_with_verbosity(&presentation, crate::cli::TextVerbosity::Concise);
    let block = key_ops_block(&snapshot);
    for want in [
        "(probably with AES wrapping key: 4)",
        "(probably with AES unwrapping key: 5)",
    ] {
        assert!(
            block.iter().any(|line| line.contains(want)),
            "authenticated tally carries {want}:\n{snapshot}"
        );
    }
}

/// A combined family+size label on a wrap tally qualifies the
/// wrapping key, not the wrapped one.
#[test]
fn key_ops_wrap_tally_combined_size_names_the_wrapping_key() {
    let mut observations = populated(9);
    observations.key_operations.push(key_row_inferred(
        11,
        "wrap",
        "wrapping_key",
        10,
        "unknown",
        inferred_rsa_2048(10),
    ));
    let presentation = key_ops_presentation(observations);
    let snapshot =
        render_snapshot_with_verbosity(&presentation, crate::cli::TextVerbosity::Concise);
    let block = key_ops_block(&snapshot);
    assert!(
        block
            .iter()
            .any(|line| line.contains("(probably with RSA 2048 wrapping key: 10)")),
        "wrap tally qualifies the wrapping key:\n{snapshot}"
    );
}

/// A lone wrapped-material size on a wrap tally keeps its own label:
/// it is about the wrapped material, not the wrapping key, so no
/// operation-key noun joins it.
#[test]
fn key_ops_wrap_tally_wrapped_material_keeps_its_label() {
    let mut observations = populated(9);
    observations.key_operations.push(key_row_inferred(
        11,
        "wrap",
        "wrapping_key",
        2,
        "unknown",
        inferred_wrapped_material_only(24, 32, 2),
    ));
    let presentation = key_ops_presentation(observations);
    let snapshot =
        render_snapshot_with_verbosity(&presentation, crate::cli::TextVerbosity::Concise);
    let block = key_ops_block(&snapshot);
    assert!(
        block
            .iter()
            .any(|line| line.contains("(probably wrapped material 24 bytes: 2)")),
        "wrapped-material size keeps its label on a wrap tally:\n{snapshot}"
    );
}

/// Family plus wrapped-material size on a wrap tally: the family
/// names the wrapping key, the size keeps its wrapped-material
/// label, joined after a comma.
#[test]
fn key_ops_wrap_tally_family_and_wrapped_material_split() {
    let mut observations = populated(9);
    let mut inference = inferred_family_only(KeyFamily::Aes, 2);
    inference.size = wrapped_material_size(24, 32, 2);
    observations.key_operations.push(key_row_inferred(
        11,
        "wrap",
        "wrapping_key",
        2,
        "unknown",
        inference,
    ));
    let presentation = key_ops_presentation(observations);
    let snapshot =
        render_snapshot_with_verbosity(&presentation, crate::cli::TextVerbosity::Concise);
    let block = key_ops_block(&snapshot);
    assert!(
        block
            .iter()
            .any(|line| line
                .contains("(probably with AES wrapping key, wrapped material 24 bytes: 2)")),
        "wrap tally splits family and wrapped size:\n{snapshot}"
    );
}

/// A lone non-wrapped size on a wrap tally still names the
/// operation key: the length types the wrapping key's size, never
/// the wrapped material (KW lengths are `WrappedMaterial` and take
/// the bare label instead).
#[test]
fn key_ops_wrap_tally_size_only_names_the_wrapping_key() {
    let mut observations = populated(9);
    let mut inference = inferred_rsa_2048(10);
    inference.family = FamilyState::default();
    observations.key_operations.push(key_row_inferred(
        11,
        "wrap",
        "wrapping_key",
        10,
        "unknown",
        inference,
    ));
    let presentation = key_ops_presentation(observations);
    let snapshot =
        render_snapshot_with_verbosity(&presentation, crate::cli::TextVerbosity::Concise);
    let block = key_ops_block(&snapshot);
    assert!(
        block
            .iter()
            .any(|line| line.contains("(probably with RSA 2048 wrapping key: 10)")),
        "size-only wrap tally names the wrapping key:\n{snapshot}"
    );
}

/// A derive tally names the base key the same way wrap does: the
/// family comes from the derivation mechanism typing the base key,
/// never the derived key.
#[test]
fn key_ops_derive_tally_names_the_base_key() {
    let mut observations = populated(9);
    observations.key_operations.push(key_row_inferred(
        11,
        "derive",
        "base_key",
        7,
        "unknown",
        inferred_family_only(KeyFamily::Ec, 7),
    ));
    let presentation = key_ops_presentation(observations);
    let snapshot =
        render_snapshot_with_verbosity(&presentation, crate::cli::TextVerbosity::Concise);
    let block = key_ops_block(&snapshot);
    assert!(
        block.iter().any(|line| line.contains(
            "derive 7 completed, 0 returned errors, 0 active operations \
             (probably with EC base key: 7)"
        )),
        "derive tally names the base key:\n{snapshot}"
    );
    assert!(
        block.iter().all(|line| !line.contains("(probably EC:")),
        "no bare family segment on a derive tally:\n{snapshot}"
    );
}

/// The `-v` wrap row needs no rewording: its prefix already names the
/// role the inference attaches to, so `probably DES3 (from
/// mechanism)` reads as the unwrapping key's family. This pins that
/// explicit-role shape.
#[test]
fn key_ops_unwrap_verbose_row_keeps_role_explicit() {
    let mut observations = populated(9);
    observations.key_operations.push(key_row_inferred(
        11,
        "unwrap",
        "unwrapping_key",
        23,
        "unknown",
        inferred_family_only(KeyFamily::Des3, 23),
    ));
    let mut presentation = key_ops_presentation(observations);
    presentation.key_sizes_requested = true;
    let verbose = render_snapshot_with_verbosity(&presentation, crate::cli::TextVerbosity::Verbose);
    let block = key_ops_block(&verbose);
    assert!(
        block.iter().any(|line| line.contains(
            "key row test-instance object 11 unwrap unwrapping_key (unknown): \
             probably DES3 (from mechanism)"
        )),
        "verbose unwrap row names its role beside the inference:\n{verbose}"
    );
}

/// JSON needs no rewording either: the unwrap row carries its
/// explicit category and role beside the structured inferred
/// family, so no `probably` prose can misattach. This pins that
/// explicit shape.
#[test]
fn key_ops_unwrap_row_json_keeps_role_beside_inference() {
    let row = key_row_inferred(
        11,
        "unwrap",
        "unwrapping_key",
        23,
        "unknown",
        inferred_family_only(KeyFamily::Des3, 23),
    );
    let rendered = key_row_json(&row);
    assert_eq!(rendered["category"], "unwrap");
    assert_eq!(rendered["role"], "unwrapping_key");
    assert_eq!(rendered["inferred_family"]["status"], "inferred");
    assert_eq!(rendered["inferred_family"]["value"], "des3");
    assert_eq!(rendered["inferred_family"]["completions"], 23);
}

fn inferred_wrapped_material_only(
    material_octets: u64,
    octets: u64,
    completions: u64,
) -> RowInference {
    RowInference {
        family: FamilyState::default(),
        size: wrapped_material_size(material_octets, octets, completions),
    }
}

fn wrapped_material_size(material_octets: u64, octets: u64, completions: u64) -> SizeState {
    SizeState {
        status: InferredStatus::Inferred,
        detail: Some((
            SizeDetail::WrappedMaterial {
                material_octets,
                octets,
            },
            EvidenceTag::UnwrapInput,
        )),
        completions,
        conflict_detail: None,
        further: 0,
        reason: None,
        further_seen: Vec::new(),
        rsa_further_seen: [0; 32],
        wrapped_further_seen: None,
    }
}

/// An above-bound refusal renders `size unsupported (outside admission
/// bound)` only when that reason is set: the refused row names it,
/// while a retained inferred row keeps its value fragment instead.
#[test]
fn key_ops_verbose_outside_bound_only_when_set() {
    let wrapped_family = || FamilyState {
        status: InferredStatus::Unknown,
        value: None,
        completions: 1,
        value_completions: 0,
        conflict_value: None,
        conflict_completions: 0,
        further: 0,
        reason: Some(crate::keymeta::REASON_OPERATION_KEY_ONLY),
        further_seen: 0,
    };
    let mut observations = populated(9);
    observations.key_operations.push(key_row_inferred(
        11,
        "wrap",
        "wrapped_object",
        1,
        "unknown",
        RowInference {
            family: wrapped_family(),
            size: SizeState {
                status: InferredStatus::Unsupported,
                detail: None,
                completions: 1,
                conflict_detail: None,
                further: 0,
                reason: Some(crate::keymeta::REASON_OUTSIDE_ADMISSION_BOUND),
                further_seen: Vec::new(),
                rsa_further_seen: [0; 32],
                wrapped_further_seen: None,
            },
        },
    ));
    observations.key_operations.push(key_row_inferred(
        12,
        "wrap",
        "wrapped_object",
        2,
        "unknown",
        RowInference {
            family: wrapped_family(),
            size: SizeState {
                status: InferredStatus::Inferred,
                detail: Some((
                    SizeDetail::WrappedMaterial {
                        material_octets: 24,
                        octets: 32,
                    },
                    EvidenceTag::WrapOutput,
                )),
                completions: 2,
                conflict_detail: None,
                further: 0,
                reason: None,
                further_seen: Vec::new(),
                rsa_further_seen: [0; 32],
                wrapped_further_seen: None,
            },
        },
    ));
    let mut presentation = key_ops_presentation(observations);
    presentation.key_sizes_requested = true;
    let snapshot =
        render_snapshot_with_verbosity(&presentation, crate::cli::TextVerbosity::Verbose);
    let block = key_ops_block(&snapshot);
    let refused = block
        .iter()
        .find(|line| line.contains("object 11"))
        .expect("the refused row renders");
    assert!(
        refused.contains("size unsupported (outside admission bound)"),
        "refused row names the bound:\n{snapshot}"
    );
    let kept = block
        .iter()
        .find(|line| line.contains("object 12"))
        .expect("the retained row renders");
    assert!(
        !kept.contains("size unsupported"),
        "the retained row keeps its value:\n{snapshot}"
    );
    assert!(
        kept.contains("wrapped material 24 bytes (from 32-byte wrap output"),
        "the retained value renders:\n{snapshot}"
    );
}

/// An established-vs-inferred size mismatch says `conflicting` with
/// no phantom second side: `conflict_detail` is absent and `further`
/// is 0, so `-v` names the single inferred value against the
/// established label on the row.
#[test]
fn key_ops_verbose_size_conflict_established_mismatch() {
    let mut observations = populated(9);
    observations.key_operations.push(key_row_inferred(
        11,
        "sign",
        "key",
        10,
        "rsa_1024",
        RowInference {
            family: FamilyState {
                status: InferredStatus::Inferred,
                value: Some(KeyFamily::Rsa),
                completions: 10,
                value_completions: 10,
                conflict_value: None,
                conflict_completions: 0,
                further: 0,
                reason: None,
                further_seen: 0,
            },
            size: SizeState {
                status: InferredStatus::Conflicting,
                detail: Some((
                    SizeDetail::Rsa {
                        size_class: Some(2048),
                        modulus_bytes: 256,
                    },
                    EvidenceTag::SignOutput,
                )),
                completions: 10,
                conflict_detail: None,
                further: 0,
                reason: None,
                further_seen: Vec::new(),
                rsa_further_seen: [0; 32],
                wrapped_further_seen: None,
            },
        },
    ));
    let mut presentation = key_ops_presentation(observations);
    presentation.key_sizes_requested = true;
    let snapshot =
        render_snapshot_with_verbosity(&presentation, crate::cli::TextVerbosity::Verbose);
    let block = key_ops_block(&snapshot);
    let line = block
        .iter()
        .find(|line| line.contains("key row"))
        .expect("one row line");
    assert!(
        line.contains(
            "size conflicting (RSA 2048 (from signature length) vs established rsa_1024)"
        ),
        "the mismatch names both sides:\n{snapshot}"
    );
    assert!(
        !line.contains("more conflicting size"),
        "no phantom second side:\n{snapshot}"
    );
}

/// An established-vs-inferred size mismatch says `conflicting` in
/// `-v`: a key established as `rsa_3072` that produced a 256-byte
/// signature renders the inferred value against the established
/// label, never the bare value alone.
#[test]
fn key_ops_verbose_size_conflict_names_established_mismatch() {
    let mut observations = populated(9);
    observations.key_operations.push(key_row_inferred(
        11,
        "sign",
        "key",
        10,
        "rsa_3072",
        RowInference {
            family: FamilyState {
                status: InferredStatus::Inferred,
                value: Some(KeyFamily::Rsa),
                completions: 10,
                value_completions: 10,
                conflict_value: None,
                conflict_completions: 0,
                further: 0,
                reason: None,
                further_seen: 0,
            },
            size: SizeState {
                status: InferredStatus::Conflicting,
                detail: Some((
                    SizeDetail::Rsa {
                        size_class: Some(2048),
                        modulus_bytes: 256,
                    },
                    EvidenceTag::SignOutput,
                )),
                completions: 10,
                conflict_detail: None,
                further: 0,
                reason: None,
                further_seen: Vec::new(),
                rsa_further_seen: [0; 32],
                wrapped_further_seen: None,
            },
        },
    ));
    let mut presentation = key_ops_presentation(observations);
    presentation.key_sizes_requested = true;
    let snapshot =
        render_snapshot_with_verbosity(&presentation, crate::cli::TextVerbosity::Verbose);
    let block = key_ops_block(&snapshot);
    let line = block
        .iter()
        .find(|line| line.contains("key row"))
        .expect("one row line");
    assert!(
        line.contains(
            "size conflicting (RSA 2048 (from signature length) vs established rsa_3072)"
        ),
        "the mismatch names both sides:\n{snapshot}"
    );
}

/// A type-only conflict names the key type, never `unknown`: an
/// `unknown`-labeled row whose inferred EC size conflicts through
/// the key-type gate (no second inferred side) renders against the
/// established key type.
#[test]
fn key_ops_verbose_size_conflict_names_key_type_mismatch() {
    let mut observations = populated(9);
    observations.key_operations.push(key_row_inferred(
        11,
        "sign",
        "key",
        10,
        "unknown",
        RowInference {
            family: FamilyState {
                status: InferredStatus::Inferred,
                value: Some(KeyFamily::Ec),
                completions: 10,
                value_completions: 10,
                conflict_value: None,
                conflict_completions: 0,
                further: 0,
                reason: None,
                further_seen: 0,
            },
            size: SizeState {
                status: InferredStatus::Conflicting,
                detail: Some((
                    SizeDetail::Ec {
                        curve: Some("p256"),
                        octets: 64,
                    },
                    EvidenceTag::SignOutput,
                )),
                completions: 10,
                conflict_detail: None,
                further: 0,
                reason: None,
                further_seen: Vec::new(),
                rsa_further_seen: [0; 32],
                wrapped_further_seen: None,
            },
        },
    ));
    // The type-only setup this twin pins: frozen key-type evidence
    // with no combined label (assertions below unchanged).
    observations
        .key_operations
        .last_mut()
        .expect("one row")
        .type_established = true;
    let mut presentation = key_ops_presentation(observations);
    presentation.key_sizes_requested = true;
    let snapshot =
        render_snapshot_with_verbosity(&presentation, crate::cli::TextVerbosity::Verbose);
    let block = key_ops_block(&snapshot);
    let line = block
        .iter()
        .find(|line| line.contains("key row"))
        .expect("one row line");
    assert!(
        line.contains(
            "size conflicting (EC P-256 (from signature length) vs established key type)"
        ),
        "the type conflict names the key type:\n{snapshot}"
    );
    assert!(
        !line.contains("vs established unknown"),
        "no unknown established side:\n{snapshot}"
    );
}

/// A forward-filled row with zero completions (operation in flight
/// at capture end) contributes no valued tally segment: concise
/// never renders a `probably X: 0` segment.
#[test]
fn key_ops_concise_skips_zero_completed_valued_rows() {
    let mut observations = populated(9);
    observations.key_operations.push(key_row_inferred(
        11,
        "sign",
        "key",
        0,
        "unknown",
        inferred_rsa_2048(1),
    ));
    let presentation = key_ops_presentation(observations);
    let snapshot =
        render_snapshot_with_verbosity(&presentation, crate::cli::TextVerbosity::Concise);
    let block = key_ops_block(&snapshot);
    assert!(
        block.iter().all(|line| !line.contains("probably")),
        "no zero-count segment:\n{snapshot}"
    );
}

/// A genuinely typeless size conflict names no established side: an
/// `unknown`-labeled row without frozen key-type evidence whose
/// inferred EC size conflicts with no second side renders the
/// conflict without claiming an established key type.
#[test]
fn key_ops_verbose_size_conflict_without_type_names_no_established_side() {
    let mut observations = populated(9);
    observations.key_operations.push(key_row_inferred(
        11,
        "sign",
        "key",
        10,
        "unknown",
        RowInference {
            family: FamilyState {
                status: InferredStatus::Inferred,
                value: Some(KeyFamily::Ec),
                completions: 10,
                value_completions: 10,
                conflict_value: None,
                conflict_completions: 0,
                further: 0,
                reason: None,
                further_seen: 0,
            },
            size: SizeState {
                status: InferredStatus::Conflicting,
                detail: Some((
                    SizeDetail::Ec {
                        curve: Some("p256"),
                        octets: 64,
                    },
                    EvidenceTag::SignOutput,
                )),
                completions: 10,
                conflict_detail: None,
                further: 0,
                reason: None,
                further_seen: Vec::new(),
                rsa_further_seen: [0; 32],
                wrapped_further_seen: None,
            },
        },
    ));
    let mut presentation = key_ops_presentation(observations);
    presentation.key_sizes_requested = true;
    let snapshot =
        render_snapshot_with_verbosity(&presentation, crate::cli::TextVerbosity::Verbose);
    let block = key_ops_block(&snapshot);
    let line = block
        .iter()
        .find(|line| line.contains("key row"))
        .expect("one row line");
    assert!(
        line.contains("size conflicting (EC P-256 (from signature length))"),
        "the typeless conflict names no established side:\n{snapshot}"
    );
    assert!(
        !line.contains("vs established"),
        "no established side is claimed:\n{snapshot}"
    );
}

/// Type-only and typeless rows split their counts: one
/// `unknown`-labeled row with frozen key-type evidence and one
/// without render one size-unestablished line and one DEMO-4 line,
/// each with its own row — never a merged never-established count.
#[test]
fn key_ops_line_splits_type_only_from_typeless_counts() {
    let mut observations = populated(9);
    let mut typed = key_row("sign", "key", 2, 0, 0, "operations");
    typed.object = 11;
    typed.metadata_at_use = "unknown";
    typed.type_established = true;
    observations.key_operations.push(typed);
    let mut typeless = key_row("sign", "key", 3, 0, 0, "operations");
    typeless.object = 12;
    typeless.metadata_at_use = "unknown";
    observations.key_operations.push(typeless);
    let presentation = key_ops_presentation(observations);
    let snapshot = render_snapshot(&presentation);
    let block = key_ops_block(&snapshot);
    assert_eq!(
        block,
        vec![
            "key operations: 0 keys on 1 provider; rev 9 populated; 0 sessions",
            "  unidentified provider: sign 5 completed, 0 returned errors, 0 active operations",
            "  type unknown (not established while observed) (1 key row)",
            "  size unknown (key type established while observed) (1 key row)",
        ],
        "each footer keeps its own row:\n{snapshot}"
    );
}
