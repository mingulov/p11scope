
/// 139-F2 twin (profile leg): profile rows without a usable id skip
/// into the same named counter.
#[test]
fn projection_profile_counts_mechanism_rows_with_invalid_ids() {
    let bytes = profile_v3_document(json!([
        {"name": "no-id", "ops": ["encrypt"], "calls": 3, "errors": 0},
        {"mechanism": "0x1087", "ops": ["encrypt"], "calls": 4, "errors": 0},
        {"mechanism": 4231, "mechanism_hex": "0x1087", "registered": true,
         "name": "CKM_AES_GCM", "ops": ["encrypt"], "calls": 10, "errors": 0}
    ]));
    let projection = parse_input(&bytes).unwrap();
    assert_eq!(projection.unknowns.mechanisms_skipped_invalid_id, 2);
    assert_eq!(projection.mechanisms.len(), 1);
    assert_eq!(projection.mechanisms[0].calls, 10);
    assert_eq!(projection.mechanisms[0].rows, 1);
}

/// The invalid-id markers ride only when nonzero, so clean inputs
/// render exactly as before.
#[test]
fn projection_omits_invalid_id_markers_when_every_row_carries_an_id() {
    let clean_inventory = inventory_document(
        vec![caller("c0", Some("/bin/driver"))],
        vec![module("m0", "/lib/p.so", Some(&"a".repeat(64)))],
        vec![edge(
            "c0",
            "m0",
            Some(vec![mechanism_row(
                4231,
                Some("CKM_AES_GCM"),
                &["encrypt"],
                10,
            )]),
        )],
    );
    let clean_profile = profile_v3_document(json!([
        {"mechanism": 4231, "mechanism_hex": "0x1087", "registered": true,
         "name": "CKM_AES_GCM", "ops": ["encrypt"], "calls": 10, "errors": 0}
    ]));
    for bytes in [&clean_inventory, &clean_profile] {
        let projection = parse_input(bytes).unwrap();
        assert_eq!(projection.unknowns.mechanisms_skipped_invalid_id, 0);
        let document = super::render::render_json(&projection);
        let properties = document["metadata"]["properties"]
            .as_array()
            .expect("metadata properties");
        assert!(
            properties
                .iter()
                .all(|property| property["name"] != "p11scope:mechanisms_skipped_invalid_id"),
            "no zero marker, got: {properties:?}"
        );
        let mut output = Vec::new();
        super::render::render_concise(&projection, &mut output).unwrap();
        let text = String::from_utf8(output).unwrap();
        assert!(!text.contains("invalid id"), "{text}");
    }
}

/// The public CBOM mapping note must match the shipped output. Each
/// claim pairs a documented anchor (an exact phrase in
/// `docs/cbom-export.md` or `docs/usage.md`) with the producer
/// evidence for it; a drift on either side fails naming the claim.
#[test]
fn cbom_export_note_matches_shipped_profile_and_skip_output() {
    let root = std::path::Path::new(env!("CARGO_MANIFEST_DIR"));
    let note =
        std::fs::read_to_string(root.join("docs/cbom-export.md")).expect("read the mapping note");
    let usage = std::fs::read_to_string(root.join("docs/usage.md")).expect("read the usage guide");
    // Anchors match modulo line wrapping, so doc reflow never reads
    // as drift.
    let flat = |text: &str| text.split_whitespace().collect::<Vec<_>>().join(" ");
    let note = flat(&note);
    let usage = flat(&usage);
    // The contradicted sentence stays gone.
    assert!(
        !note.contains("names are not in the published JSON and are never re-resolved here"),
        "stale profile-name sentence still in docs/cbom-export.md"
    );
    // Claim 1: profile v3 rows carry display names consumed first-wins.
    assert!(
        note.contains("keeps the first row name with the same first-wins rule as inventory edges"),
        "docs/cbom-export.md must document the profile first-wins name rule"
    );
    let bytes = profile_v3_document(json!([
        {"mechanism": 4231, "mechanism_hex": "0x1087", "registered": true,
         "name": "CKM_AES_GCM", "ops": ["encrypt"], "calls": 5, "errors": 0},
        {"mechanism": 1, "mechanism_hex": "0x1", "registered": true,
         "ops": ["digest"], "calls": 3, "errors": 0}
    ]));
    let projection = parse_input(&bytes).unwrap();
    let gcm = projection
        .mechanisms
        .iter()
        .find(|mechanism| mechanism.id == 4231)
        .expect("the named profile id");
    assert_eq!(
        gcm.name.as_deref(),
        Some("CKM_AES_GCM"),
        "profile-name claim: the row name is kept"
    );
    assert_eq!(
        projection.unknowns.mechanisms_unnamed, 1,
        "profile-name claim: only the nameless id counts"
    );
    let document = super::render::render_json(&projection);
    let algorithm = library_component(&document, "p11scope:mechanism:0x1087");
    assert_eq!(
        algorithm["cryptoProperties"]["algorithmProperties"]["primitive"], "ae",
        "profile-name claim: the named row classifies"
    );
    // Claim 2: bad-id rows count as a named unknown in both renders.
    assert!(
        note.contains("p11scope:mechanisms_skipped_invalid_id"),
        "docs/cbom-export.md must name the invalid-id unknown"
    );
    assert!(
        usage.contains("mechanism rows with invalid ids"),
        "docs/usage.md must list the invalid-id unknown"
    );
    let bytes = inventory_document(
        vec![caller("c0", Some("/bin/driver"))],
        vec![module("m0", "/lib/p.so", Some(&"a".repeat(64)))],
        vec![edge(
            "c0",
            "m0",
            Some(vec![
                json!({"operations": ["encrypt"], "calls": 3, "errors": 0}),
                mechanism_row(4231, Some("CKM_AES_GCM"), &["encrypt"], 10),
            ]),
        )],
    );
    let projection = parse_input(&bytes).unwrap();
    assert_eq!(
        projection.unknowns.mechanisms_skipped_invalid_id, 1,
        "invalid-id claim: the row counts"
    );
    let document = super::render::render_json(&projection);
    assert_eq!(
        metadata_value(&document, "p11scope:mechanisms_skipped_invalid_id"),
        "1",
        "invalid-id claim: the JSON property names it"
    );
    let mut output = Vec::new();
    super::render::render_concise(&projection, &mut output).unwrap();
    let text = String::from_utf8(output).unwrap();
    assert!(
        text.contains("1 mechanism row with invalid id skipped"),
        "invalid-id claim: the concise coverage names it, got: {text}"
    );
    // Claim 3: clean inputs render exactly as before.
    assert!(
        note.contains("so clean inputs render exactly as before"),
        "docs/cbom-export.md must state the nonzero-only marker rule"
    );
    let clean = inventory_document(
        vec![caller("c0", Some("/bin/driver"))],
        vec![module("m0", "/lib/p.so", Some(&"a".repeat(64)))],
        vec![edge(
            "c0",
            "m0",
            Some(vec![mechanism_row(
                4231,
                Some("CKM_AES_GCM"),
                &["encrypt"],
                10,
            )]),
        )],
    );
    let projection = parse_input(&clean).unwrap();
    let document = super::render::render_json(&projection);
    let properties = document["metadata"]["properties"]
        .as_array()
        .expect("metadata properties");
    assert!(
        properties
            .iter()
            .all(|property| property["name"] != "p11scope:mechanisms_skipped_invalid_id"),
        "nonzero-only claim: no marker on a clean input, got: {properties:?}"
    );
    // Claim 4: every malformed-row counter is documented (emission
    // is pinned per site; here the mapping note must name each key).
    for key in [
        "p11scope:tokens_skipped",
        "p11scope:mechanism_limits_skipped",
        "p11scope:instances_skipped",
        "p11scope:key_operations_skipped",
        "p11scope:objects_skipped_invalid_id",
    ] {
        assert!(
            note.contains(key),
            "docs/cbom-export.md must name the malformed-row unknown {key}"
        );
    }
    assert!(
        usage.contains("malformed token, limit, instance, key-operation and object rows"),
        "docs/usage.md must list the malformed-row unknowns"
    );
}

/// A profile input with a named-but-unclassifiable mechanism renders
/// the "named mechanism with unknown primitive" unknowns note beside
/// the unnamed-id note.
#[test]
fn projection_profile_v3_concise_separates_named_and_unnamed_unknowns() {
    let bytes = profile_v3_document(json!([
        {"mechanism": 4231, "mechanism_hex": "0x1087", "registered": true,
         "name": "CKM_AES_GCM", "ops": ["encrypt"], "calls": 5, "errors": 0},
        {"mechanism": 4240, "mechanism_hex": "0x1090", "registered": true,
         "name": "CKM_FUTURE_MECHANISM", "ops": ["frobnicate"], "calls": 2, "errors": 0},
        {"mechanism": 1, "mechanism_hex": "0x1", "registered": true,
         "ops": ["digest"], "calls": 3, "errors": 0}
    ]));
    let projection = parse_input(&bytes).unwrap();
    assert_eq!(projection.unknowns.mechanisms_unnamed, 1);
    assert_eq!(projection.unknowns.mechanisms_unknown_primitive, 2);
    let mut output = Vec::new();
    super::render::render_concise(&projection, &mut output).unwrap();
    let text = String::from_utf8(output).unwrap();
    assert!(text.contains("1 unnamed mechanism id"), "{text}");
    assert!(
        text.contains("1 named mechanism with unknown primitive"),
        "{text}"
    );
}

/// Provider-limit rows with a bad mechanism id count as invalid-id
/// skips, even when other keys are missing too; limit rows with a
/// valid id but missing keys, bounds or slot count as malformed
/// limit skips. Both name in JSON and concise text.
#[test]
fn projection_counts_limit_rows_with_invalid_ids_and_malformed_limits() {
    let mut missing_id = mechanism_limit_row("c0", 0, 4231);
    missing_id
        .as_object_mut()
        .expect("limit row")
        .remove("mechanism");
    let mut string_id = mechanism_limit_row("c0", 0, 4231);
    {
        let row = string_id.as_object_mut().expect("limit row");
        row["mechanism"] = json!("0x1087");
        row.remove("caller");
    }
    let mut missing_caller = mechanism_limit_row("c0", 0, 4231);
    missing_caller
        .as_object_mut()
        .expect("limit row")
        .remove("caller");
    let mut missing_bounds = mechanism_limit_row("c0", 0, 4231);
    missing_bounds
        .as_object_mut()
        .expect("limit row")
        .remove("min_key_size");
    let mut missing_slot = mechanism_limit_row("c0", 0, 4231);
    missing_slot
        .as_object_mut()
        .expect("limit row")
        .remove("slot");
    let bytes = inventory_document_with_info(
        vec![caller("c0", Some("/bin/driver"))],
        vec![module("m0", "/lib/p.so", Some(&"a".repeat(64)))],
        vec![],
        vec![],
        vec![
            missing_id,
            string_id,
            missing_caller,
            missing_bounds,
            missing_slot,
            mechanism_limit_row("c0", 0, 4231),
        ],
    );
    let projection = parse_input(&bytes).unwrap();
    assert_eq!(projection.unknowns.mechanisms_skipped_invalid_id, 2);
    assert_eq!(projection.unknowns.mechanism_limits_skipped, 3);
    assert_eq!(projection.unknowns.dangling_edge_refs, 0);
    // The one valid reporter still mints its limit-only mechanism.
    assert_eq!(projection.mechanisms.len(), 1);
    assert!(projection.mechanisms[0].limit_only);
    assert_eq!(projection.mechanisms[0].limits.len(), 1);
    let document = super::render::render_json(&projection);
    assert_eq!(
        metadata_value(&document, "p11scope:mechanisms_skipped_invalid_id"),
        "2"
    );
    assert_eq!(
        metadata_value(&document, "p11scope:mechanism_limits_skipped"),
        "3"
    );
    let mut output = Vec::new();
    super::render::render_concise(&projection, &mut output).unwrap();
    let text = String::from_utf8(output).unwrap();
    assert!(
        text.contains("2 mechanism rows with invalid ids skipped"),
        "{text}"
    );
    assert!(
        text.contains("3 malformed mechanism limit rows skipped"),
        "{text}"
    );
}

/// Token rows with missing join keys or missing slot/identity
/// attributes count as malformed token skips in both renders.
#[test]
fn projection_counts_malformed_token_rows() {
    let mut missing_caller = token_row("c0", 0);
    missing_caller
        .as_object_mut()
        .expect("token row")
        .remove("caller");
    let mut missing_slot = token_row("c0", 1);
    missing_slot
        .as_object_mut()
        .expect("token row")
        .remove("slot");
    let bytes = inventory_document_with_info(
        vec![caller("c0", Some("/bin/driver"))],
        vec![module_with_info("m0", "/lib/p.so", Some(&"a".repeat(64)))],
        vec![edge("c0", "m0", None)],
        vec![missing_caller, missing_slot, token_row("c0", 0)],
        vec![],
    );
    let projection = parse_input(&bytes).unwrap();
    assert_eq!(projection.unknowns.tokens_skipped, 2);
    assert_eq!(projection.tokens.len(), 1);
    let document = super::render::render_json(&projection);
    assert_eq!(metadata_value(&document, "p11scope:tokens_skipped"), "2");
    let mut output = Vec::new();
    super::render::render_concise(&projection, &mut output).unwrap();
    let text = String::from_utf8(output).unwrap();
    assert!(text.contains("2 malformed token rows skipped"), "{text}");
}

/// Live and folded instance rows with missing keys count as
/// malformed instance skips in both renders.
#[test]
fn projection_counts_malformed_instance_rows() {
    let mut document: Value = serde_json::from_slice(&inventory_document(
        vec![caller("c0", Some("/bin/driver"))],
        vec![module_with_departed(
            "m0",
            "/lib/p.so",
            &"b".repeat(64),
            departed_use(
                1,
                1,
                json!([]),
                vec![departed_identity("c0", Some("/bin/gone"), "exited")],
                false,
                0,
                departed_overflow(0, 0, 0),
            ),
        )],
        vec![],
    ))
    .unwrap();
    document["instances"] = json!([
        {"caller": "c0", "module": "m0"},
        {"id": "i0", "caller": "c0", "module": "m0"}
    ]);
    document["modules"][0]["departed_use"]["folded_instances"] = json!([
        {"id": "f0"},
        {"id": "f1", "caller": "c0"}
    ]);
    let projection = parse_input(&serde_json::to_vec(&document).unwrap()).unwrap();
    assert_eq!(projection.unknowns.instances_skipped, 2);
    let document = super::render::render_json(&projection);
    assert_eq!(metadata_value(&document, "p11scope:instances_skipped"), "2");
    let mut output = Vec::new();
    super::render::render_concise(&projection, &mut output).unwrap();
    let text = String::from_utf8(output).unwrap();
    assert!(text.contains("2 malformed instance rows skipped"), "{text}");
}

/// Key-operation rows with missing keys and object rows with a
/// missing or non-numeric id count in both renders; the missing-id
/// object is an invalid-id skip, not a non-key skip.
#[test]
fn projection_counts_malformed_key_operation_and_object_rows() {
    let mut document: Value = serde_json::from_slice(&inventory_document(
        vec![caller("c0", Some("/bin/driver"))],
        vec![module("m0", "/lib/p.so", Some(&"c".repeat(64)))],
        vec![edge("c0", "m0", None)],
    ))
    .unwrap();
    document["instances"] = json!([
        {"id": "i0", "caller": "c0", "module": "m0"}
    ]);
    document["object_observations"] = json!({
        "version": 9, "revision": 1, "status": "populated", "reason": "none",
        "objects": [
            {"object": 0, "label": "aes_128",
             "established": metadata_block(Some(4), Some(31), Some(16)),
             "successful_key_references": 1},
            {"label": "no-id",
             "established": metadata_block(Some(4), Some(31), Some(16))}
        ],
        "key_operations": [
            {"instance": "i0", "object": 0},
            {"object": 0}
        ],
        "unknown_key_operations": []
    });
    let projection = parse_input(&serde_json::to_vec(&document).unwrap()).unwrap();
    assert_eq!(projection.unknowns.key_operations_skipped, 1);
    assert_eq!(projection.unknowns.objects_skipped_invalid_id, 1);
    assert_eq!(projection.unknowns.objects_skipped_non_key, 0);
    assert_eq!(projection.unknowns.keys_unjoinable, 0);
    assert_eq!(projection.keys.len(), 1);
    let document = super::render::render_json(&projection);
    assert_eq!(
        metadata_value(&document, "p11scope:key_operations_skipped"),
        "1"
    );
    assert_eq!(
        metadata_value(&document, "p11scope:objects_skipped_invalid_id"),
        "1"
    );
    let mut output = Vec::new();
    super::render::render_concise(&projection, &mut output).unwrap();
    let text = String::from_utf8(output).unwrap();
    assert!(
        text.contains("1 malformed key-operation row skipped"),
        "{text}"
    );
    assert!(
        text.contains("1 object row with invalid id skipped"),
        "{text}"
    );
}

/// An edge without caller/module join keys counts as dangling while
/// a joined edge without mechanism claims counts separately.
#[test]
fn projection_counts_edges_with_missing_join_keys_as_dangling() {
    let mut keyless = edge("c0", "m0", None);
    keyless.as_object_mut().expect("edge").remove("caller");
    let bytes = inventory_document(
        vec![caller("c0", Some("/bin/driver"))],
        vec![module("m0", "/lib/p.so", Some(&"a".repeat(64)))],
        vec![keyless, edge("c0", "m0", None)],
    );
    let projection = parse_input(&bytes).unwrap();
    assert_eq!(projection.unknowns.dangling_edge_refs, 1);
    assert_eq!(projection.unknowns.edges_without_mechanisms, 1);
}

/// A token row naming an unknown caller counts as dangling and
/// mints no device.
#[test]
fn projection_counts_tokens_with_unknown_references_as_dangling() {
    let bytes = inventory_document_with_info(
        vec![caller("c0", Some("/bin/driver"))],
        vec![module("m0", "/lib/p.so", Some(&"a".repeat(64)))],
        vec![],
        vec![token_row("ghost", 0)],
        vec![],
    );
    let projection = parse_input(&bytes).unwrap();
    assert_eq!(projection.unknowns.dangling_edge_refs, 1);
    assert!(projection.tokens.is_empty());
}

/// A limit row naming an unknown caller counts as dangling and
/// reports no limits.
#[test]
fn projection_counts_limit_rows_with_unknown_references_as_dangling() {
    let bytes = inventory_document_with_info(
        vec![caller("c0", Some("/bin/driver"))],
        vec![module("m0", "/lib/p.so", Some(&"a".repeat(64)))],
        vec![],
        vec![],
        vec![mechanism_limit_row("ghost", 0, 4231)],
    );
    let projection = parse_input(&bytes).unwrap();
    assert_eq!(projection.unknowns.dangling_edge_refs, 1);
    assert!(projection.mechanisms.is_empty());
}

/// A profile module with a malformed digest counts and renders
/// without the digest.
#[test]
fn projection_profile_counts_modules_with_invalid_digests() {
    let mut document: Value = serde_json::from_slice(&profile_v3_document(json!([]))).unwrap();
    document["capture"]["modules"] = json!([
        {"path": "/lib/p.so", "dev": [8, 1], "ino": 7,
         "sha256": "not-a-digest", "build_id": null}
    ]);
    let projection = parse_input(&serde_json::to_vec(&document).unwrap()).unwrap();
    assert_eq!(projection.unknowns.modules_invalid_digest, 1);
    assert!(projection.providers[0].sha256.is_none());
}

/// A mechanism row without an id is counted, not projected.
#[test]
fn projection_profile_counts_a_row_with_a_bad_id() {
    let bytes = profile_v3_document(json!([
        {"mechanism": 4231, "mechanism_hex": "0x1087",
         "name": "CKM_AES_GCM", "ops": ["encrypt"], "calls": 5, "errors": 0},
        {"name": "no-id", "ops": ["encrypt"], "calls": 1, "errors": 0}
    ]));
    let projection = parse_input(&bytes).unwrap();
    assert_eq!(projection.mechanisms.len(), 1);
    assert_eq!(projection.unknowns.mechanisms_skipped_invalid_id, 1);
}

/// Only the current profile and key section convert; every other shape
/// is refused.
#[test]
fn cbom_refuses_older_profiles_and_key_sections() {
    let refusal = |document: Value| {
        parse_input(&serde_json::to_vec(&document).unwrap())
            .unwrap_err()
            .to_string()
    };
    let mut profile: Value = serde_json::from_slice(&profile_v3_document(json!([]))).unwrap();
    profile["schema"] = json!("p11scope/observed-profile/v2");
    assert_eq!(
        refusal(profile),
        "unsupported CBOM input schema: \"p11scope/observed-profile/v2\""
    );
    let mut inventory: Value = serde_json::from_slice(&keymeta_document()).unwrap();
    inventory["object_observations"]["version"] = json!(7);
    assert_eq!(
        refusal(inventory),
        "unsupported object_observations section version: 7"
    );
    let mut inventory: Value = serde_json::from_slice(&keymeta_document()).unwrap();
    inventory["object_observations"]["objects"][0]["established"]["class"]["source"] = Value::Null;
    assert_eq!(
        refusal(inventory),
        "object_observations: established class value has no known source"
    );
}

/// Two different names for one profile id keep the first: a later
/// spelling must not win.
#[test]
fn projection_profile_v3_keeps_the_first_of_conflicting_names() {
    let bytes = profile_v3_document(json!([
        {"mechanism": 4231, "mechanism_hex": "0x1087", "registered": true,
         "name": "CKM_AES_GCM", "ops": ["encrypt"], "calls": 5, "errors": 0},
        {"mechanism": 4231, "mechanism_hex": "0x1087", "registered": true,
         "name": "CKM_SHA256", "ops": ["digest"], "calls": 7, "errors": 0}
    ]));
    let projection = parse_input(&bytes).unwrap();
    assert_eq!(projection.mechanisms.len(), 1);
    let mechanism = &projection.mechanisms[0];
    assert_eq!(mechanism.name.as_deref(), Some("CKM_AES_GCM"));
    assert_eq!(mechanism.calls, 12);
    assert_eq!(mechanism.rows, 2);
    assert_eq!(mechanism.operations, vec!["digest", "encrypt"]);
    assert_eq!(projection.unknowns.mechanisms_unnamed, 0);
    assert_eq!(projection.unknowns.mechanisms_unknown_primitive, 0);
}

/// Valid token, limit, instance, key-operation and object rows trip
/// none of the malformed-row counters and emit no skip markers.
#[test]
fn projection_clean_auxiliary_rows_emit_no_skip_markers() {
    let mut document: Value = serde_json::from_slice(&inventory_document_with_info(
        vec![caller("c0", Some("/bin/driver"))],
        vec![module("m0", "/lib/p.so", Some(&"a".repeat(64)))],
        vec![edge(
            "c0",
            "m0",
            Some(vec![mechanism_row(
                4231,
                Some("CKM_AES_GCM"),
                &["encrypt"],
                10,
            )]),
        )],
        vec![token_row("c0", 0)],
        vec![mechanism_limit_row("c0", 0, 4231)],
    ))
    .unwrap();
    document["instances"] = json!([
        {"id": "i0", "caller": "c0", "module": "m0"}
    ]);
    document["object_observations"] = json!({
        "version": 9, "revision": 1, "status": "populated", "reason": "none",
        "objects": [
            {"object": 0, "label": "aes_128",
             "established": metadata_block(Some(4), Some(31), Some(16)),
             "successful_key_references": 1}
        ],
        "key_operations": [
            {"instance": "i0", "object": 0}
        ],
        "unknown_key_operations": []
    });
    let projection = parse_input(&serde_json::to_vec(&document).unwrap()).unwrap();
    // Every valid row landed, so the zero counters below are live.
    assert_eq!(projection.tokens.len(), 1);
    assert_eq!(projection.mechanisms.len(), 1);
    assert_eq!(projection.mechanisms[0].limits.len(), 1);
    assert_eq!(projection.keys.len(), 1);
    assert_eq!(projection.unknowns.keys_unjoinable, 0);
    assert_eq!(projection.unknowns.tokens_skipped, 0);
    assert_eq!(projection.unknowns.mechanism_limits_skipped, 0);
    assert_eq!(projection.unknowns.instances_skipped, 0);
    assert_eq!(projection.unknowns.key_operations_skipped, 0);
    assert_eq!(projection.unknowns.objects_skipped_invalid_id, 0);
    assert_eq!(projection.unknowns.mechanisms_skipped_invalid_id, 0);
    let document = super::render::render_json(&projection);
    let properties = document["metadata"]["properties"]
        .as_array()
        .expect("metadata properties");
    for key in [
        "p11scope:tokens_skipped",
        "p11scope:mechanism_limits_skipped",
        "p11scope:instances_skipped",
        "p11scope:key_operations_skipped",
        "p11scope:objects_skipped_invalid_id",
        "p11scope:mechanisms_skipped_invalid_id",
    ] {
        assert!(
            properties.iter().all(|property| property["name"] != key),
            "no zero marker for {key}, got: {properties:?}"
        );
    }
    let mut output = Vec::new();
    super::render::render_concise(&projection, &mut output).unwrap();
    let text = String::from_utf8(output).unwrap();
    for phrase in [
        "malformed token",
        "malformed mechanism limit",
        "malformed instance",
        "malformed key-operation",
        "invalid id",
    ] {
        assert!(
            !text.contains(phrase),
            "no zero phrase {phrase:?}, got: {text}"
        );
    }
}
