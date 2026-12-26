
/// Weaker evidence never disturbs valued states: unlisted mechanisms
/// and unknown lengths after a value keep the value (counted).
#[test]
fn keymeta_weaker_evidence_never_disturbs_valued() {
    use crate::semantics_key_use::{FamilyState, SizeInput, SizeState};
    let mut family = FamilyState::default();
    family.accumulate_family(None, 0x0001);
    family.accumulate_family(None, 0x0500);
    assert_eq!(family.status, InferredStatus::Inferred);
    assert_eq!(family.value, Some(KeyFamily::Rsa));
    assert_eq!(family.completions, 2);
    assert_eq!(family.reason, None);
    let mut size = SizeState::default();
    size.accumulate_size(
        None,
        None,
        Some(0x0001),
        Some(EvidenceTag::SignOutput),
        SizeInput::Value(256),
    );
    size.accumulate_size(
        None,
        None,
        Some(0x1087),
        Some(EvidenceTag::EncryptOutput),
        SizeInput::Value(100),
    );
    assert_eq!(size.status, InferredStatus::Inferred);
    assert_eq!(size.completions, 2);
}

/// A later classified size replaces a detail-less `unsupported`
/// (flips to `inferred` with the new value); unknown evidence never
/// disturbs an unsupported one.
#[test]
fn keymeta_unsupported_yields_to_valued_pins_against_unknown() {
    use crate::semantics_key_use::{FamilyState, SizeInput, SizeState};
    let mut size = SizeState::default();
    size.accumulate_size(
        None,
        None,
        Some(0x0121),
        Some(EvidenceTag::EncryptOutput),
        SizeInput::Value(64),
    );
    assert_eq!(size.status, InferredStatus::Unsupported);
    size.accumulate_size(
        None,
        None,
        Some(0x0001),
        Some(EvidenceTag::SignOutput),
        SizeInput::Value(256),
    );
    assert_eq!(size.status, InferredStatus::Inferred);
    assert_eq!(size.reason, None);
    assert_eq!(
        size.detail.as_ref().map(|(detail, _)| detail),
        Some(&SizeDetail::Rsa {
            size_class: Some(2048),
            modulus_bytes: 256,
        })
    );
    assert_eq!(size.completions, 2);
    let mut size = SizeState::default();
    size.accumulate_size(
        None,
        None,
        Some(0x0121),
        Some(EvidenceTag::EncryptOutput),
        SizeInput::Value(64),
    );
    size.accumulate_size(
        None,
        None,
        Some(0x1087),
        Some(EvidenceTag::EncryptOutput),
        SizeInput::Value(100),
    );
    assert_eq!(size.status, InferredStatus::Unsupported);
    assert_eq!(size.reason, Some(crate::keymeta::REASON_NO_LENGTH_MAP));
    assert_eq!(size.completions, 2);
    let mut family = FamilyState::default();
    family.accumulate_family(None, 0x0001);
    family.accumulate_family(None, 0x1044);
    family.accumulate_family(None, 0x0360);
    assert_eq!(family.status, InferredStatus::Conflicting);
    assert_eq!(family.value, Some(KeyFamily::Rsa));
    assert_eq!(family.conflict_value, Some(KeyFamily::Ec));
    assert_eq!(family.further, 0);
    assert_eq!(family.completions, 3);
}

/// Wrapped rows count their wrap mechanisms (family evidence of
/// the operation-key limit), so the named reason shows with support.
#[test]
fn keymeta_wrapped_row_counts_wrap_mechanisms() {
    let ids = KeymetaCtx::object_ids(2);
    let mut ctx = KeymetaCtx::new();
    let wrapping = KeymetaCtx::receipt(ids[0], "C_WrapKey", 0, KeyRole::WrappingKey, None);
    let wrapped = KeymetaCtx::receipt(ids[1], "C_WrapKey", 1, KeyRole::WrappedKey, None);
    ctx.direct(
        "C_WrapKey",
        7,
        Some(0x2109),
        &[wrapping, wrapped],
        100,
        Some(LengthOutcome::Value(32)),
        None,
    )
    .expect("wrap completes");
    let inferred = ctx
        .inference(ids[1].as_u64(), "wrap", "wrapped_object", "unknown")
        .expect("the wrapped row infers");
    assert_eq!(inferred.family.status, InferredStatus::Unknown);
    assert_eq!(
        inferred.family.reason,
        Some(crate::keymeta::REASON_OPERATION_KEY_ONLY)
    );
    assert_eq!(inferred.family.completions, 1);
}

/// Size further-details count distinct sizes, never completions:
/// repeats of the third size leave `further` at 1 while the block
/// total keeps counting.
#[test]
fn keymeta_size_further_counts_distinct_once() {
    use crate::semantics_key_use::{SizeInput, SizeState};
    let mut state = SizeState::default();
    for length in [256u64, 384, 128, 128, 128] {
        state.accumulate_size(
            None,
            None,
            Some(0x0001),
            Some(EvidenceTag::SignOutput),
            SizeInput::Value(length),
        );
    }
    assert_eq!(state.status, InferredStatus::Conflicting);
    assert_eq!(state.further, 1);
    assert_eq!(state.completions, 5);
}

/// A terminal after its join is lost types and sizes nothing: the
/// proved row closes `key_join_lost`, the terminal counts once in
/// the unknown summary, and no family, size or mismatch accrues to
/// the historic key.
#[test]
fn keymeta_lost_join_has_no_inference() {
    use crate::semantics_key_use::{UNKNOWN_CATEGORIES, UNKNOWN_REASONS};
    let ids = KeymetaCtx::object_ids(1);
    let mut ctx = KeymetaCtx::new();
    let receipt = KeymetaCtx::receipt(ids[0], "C_SignInit", 0, KeyRole::OperationKey, None);
    ctx.start("C_SignInit", 7, Some(0x0001), &[receipt], 100);
    ctx.keyuse.retire_object(ids[0]);
    ctx.end(
        "C_Sign",
        7,
        CkRv::OK.0,
        op_capture(),
        200,
        Some(LengthOutcome::Value(256)),
        Some(255),
    );
    let buckets: Vec<_> = ctx.keyuse.aggregates().values().collect();
    assert_eq!(buckets.len(), 1, "one proved bucket");
    assert_eq!(
        (buckets[0].completed, buckets[0].key_join_lost),
        (0, 1),
        "the retired row closes lost, never completed"
    );
    let cat = UNKNOWN_CATEGORIES
        .iter()
        .position(|known| *known == "sign")
        .expect("sign category");
    let why = UNKNOWN_REASONS
        .iter()
        .position(|known| *known == "key_join_lost")
        .expect("lost reason");
    let unknown = &ctx.keyuse.unknown_counters()[cat * UNKNOWN_REASONS.len() + why];
    assert_eq!(unknown.completed, 1, "the terminal routes once to unknown");
    let inferred = ctx
        .inference(ids[0].as_u64(), "sign", "key", "unknown")
        .expect("the row retains its inference entry");
    assert_eq!(inferred.family.status, InferredStatus::Unknown);
    assert_eq!(inferred.family.value, None);
    assert_eq!(inferred.family.completions, 0);
    assert_eq!(inferred.size.status, InferredStatus::Unknown);
    assert_eq!(inferred.size.detail, None);
    assert_eq!(inferred.size.completions, 0);
    assert_eq!(
        ctx.keyuse.key_use_evidence().corroboration_mismatches,
        0,
        "a lost join feeds no mismatch denominator"
    );
}

/// The intact-binding control for the lost-join negative: the same
/// terminal through a live binding infers family and size and counts
/// its corroboration mismatch.
#[test]
fn keymeta_intact_join_infers_through_same_terminal() {
    use crate::semantics_key_use::{UNKNOWN_CATEGORIES, UNKNOWN_REASONS};
    let ids = KeymetaCtx::object_ids(1);
    let mut ctx = KeymetaCtx::new();
    let receipt = KeymetaCtx::receipt(ids[0], "C_SignInit", 0, KeyRole::OperationKey, None);
    ctx.start("C_SignInit", 7, Some(0x0001), &[receipt], 100);
    ctx.end(
        "C_Sign",
        7,
        CkRv::OK.0,
        op_capture(),
        200,
        Some(LengthOutcome::Value(256)),
        Some(255),
    );
    let buckets: Vec<_> = ctx.keyuse.aggregates().values().collect();
    assert_eq!(buckets.len(), 1, "one proved bucket");
    assert_eq!(
        (buckets[0].completed, buckets[0].key_join_lost),
        (1, 0),
        "the live row completes"
    );
    let cat = UNKNOWN_CATEGORIES
        .iter()
        .position(|known| *known == "sign")
        .expect("sign category");
    let why = UNKNOWN_REASONS
        .iter()
        .position(|known| *known == "key_join_lost")
        .expect("lost reason");
    let unknown = &ctx.keyuse.unknown_counters()[cat * UNKNOWN_REASONS.len() + why];
    assert_eq!(unknown.completed, 0, "no lost terminal routes unknown");
    let inferred = ctx
        .inference(ids[0].as_u64(), "sign", "key", "unknown")
        .expect("the row infers");
    assert_eq!(inferred.family.status, InferredStatus::Inferred);
    assert_eq!(inferred.family.value, Some(KeyFamily::Rsa));
    assert_eq!(inferred.family.completions, 1);
    assert_eq!(inferred.size.status, InferredStatus::Inferred);
    assert_eq!(
        inferred.size.detail.as_ref().map(|(detail, _)| detail),
        Some(&SizeDetail::Rsa {
            size_class: Some(2048),
            modulus_bytes: 256,
        })
    );
    assert_eq!(inferred.size.completions, 1);
    assert_eq!(
        ctx.keyuse.key_use_evidence().corroboration_mismatches,
        1,
        "the live terminal disagrees with its corroboration"
    );
}

/// Size further-details stay distinct past the remembered cap: 67
/// admitted RSA lengths plus two repeats of the last count 65
/// further distinct values, never 67, while the first two details
/// stay pinned.
#[test]
fn keymeta_size_further_stays_distinct_past_cap() {
    use crate::semantics_key_use::{SizeInput, SizeState};
    let mut state = SizeState::default();
    let mut lengths: Vec<u64> = (128u64..=194u64).collect();
    lengths.push(194);
    lengths.push(194);
    assert_eq!(lengths.len(), 69, "67 distinct plus two repeats");
    for length in lengths {
        state.accumulate_size(
            None,
            None,
            Some(0x0001),
            Some(EvidenceTag::SignOutput),
            SizeInput::Value(length),
        );
    }
    assert_eq!(state.status, InferredStatus::Conflicting);
    assert_eq!(state.completions, 69);
    assert_eq!(
        state.detail.as_ref().map(|(detail, _)| detail),
        Some(&SizeDetail::Rsa {
            size_class: Some(1024),
            modulus_bytes: 128,
        }),
        "the first length stays pinned"
    );
    assert_eq!(
        state.conflict_detail.as_ref().map(|(detail, _)| detail),
        Some(&SizeDetail::Rsa {
            size_class: None,
            modulus_bytes: 129,
        }),
        "the second length stays pinned"
    );
    assert_eq!(
        state.further, 65,
        "65 additional distinct values, repeats never recount"
    );
}
