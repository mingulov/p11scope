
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
    // The level is shared by all tests: another one may have set it.
    let _level =
        crate::cli::VerbosityTestGuard::set(crate::cli::TextVerbosity::Concise);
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
