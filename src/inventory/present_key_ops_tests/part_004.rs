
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
    const DOC: &str = include_str!("../../../docs/schema/inventory-v1.md");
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
    const DOC: &str = include_str!("../../../docs/schema/inventory-v1.md");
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
    const DOC: &str = include_str!("../../../docs/schema/inventory-v1.md");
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
