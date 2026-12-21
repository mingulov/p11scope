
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
