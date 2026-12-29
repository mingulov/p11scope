


/// The public CBOM mapping note must match the shipped output. Each
/// claim pairs a documented anchor (an exact phrase in
/// `docs/cbom-export.md`) with the producer
/// evidence for it; a drift on either side fails naming the claim.
#[test]
fn cbom_export_note_matches_shipped_profile_output() {
    let root = std::path::Path::new(env!("CARGO_MANIFEST_DIR"));
    let note =
        std::fs::read_to_string(root.join("docs/cbom-export.md")).expect("read the mapping note");
    // Anchors match modulo line wrapping, so doc reflow never reads
    // as drift.
    let flat = |text: &str| text.split_whitespace().collect::<Vec<_>>().join(" ");
    let note = flat(&note);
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

/// Token, limit, instance, key-operation and object rows all reach the BOM.
/// Valid token, limit, instance, key-operation and object rows trip
/// none of the malformed-row counters and emit no skip markers.
#[test]
fn projection_takes_every_auxiliary_row() {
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
            {"object": 0, "label": "aes_128", "creation": null,
             "established": metadata_block(Some(4), Some(31), Some(16)),
             "successful_key_references": 1}
        ],
        "key_operations": [
            {"instance": "i0", "object": 0}
        ],
        "unknown_key_operations": []
    });
    let projection = parse_input(&serde_json::to_vec(&document).unwrap()).unwrap();
    // Every valid row landed.
    assert_eq!(projection.tokens.len(), 1);
    assert_eq!(projection.mechanisms.len(), 1);
    assert_eq!(projection.mechanisms[0].limits.len(), 1);
    assert_eq!(projection.keys.len(), 1);
    assert_eq!(projection.unknowns.keys_unjoinable, 0);
}

/// A damaged row refuses the document and names the field; none is skipped.
#[test]
fn a_damaged_row_refuses_the_document() {
    let inventory: Value = serde_json::from_slice(&keymeta_document()).unwrap();
    let refused = |document: &Value, expected: &str| {
        let error = parse_input(&serde_json::to_vec(document).unwrap())
            .unwrap_err()
            .to_string();
        assert!(error.contains(expected), "{expected:?}: {error}");
    };
    assert!(parse_input(&serde_json::to_vec(&inventory).unwrap()).is_ok());
    let damage = |pointer: &str, value: Value, expected: &str| {
        let mut document = inventory.clone();
        *document.pointer_mut(pointer).unwrap() = value;
        refused(&document, expected);
    };
    damage("/callers/0/id", Value::Null, "id: expected string");
    damage(
        "/modules/0/identity/sha256",
        json!("not-a-digest"),
        "sha256: expected 64 ASCII hex digits",
    );
    damage("/edges/0/module", json!("missing"), "dangling reference");
    damage("/instances/0/caller", json!("ghost"), "dangling reference");
    damage(
        "/object_observations/objects/0/object",
        json!("0"),
        "object: expected u64",
    );
    damage(
        "/object_observations/key_operations/0/instance",
        Value::Null,
        "instance: expected string",
    );
    for (rows, row, expected) in [
        (
            "tokens",
            token_row("ghost", 0),
            "caller: dangling reference",
        ),
        (
            "mechanisms",
            mechanism_limit_row("ghost", 0, 1),
            "caller: dangling reference",
        ),
        ("tokens", json!({}), "missing required field"),
        ("mechanisms", json!({}), "missing required field"),
    ] {
        let mut document = inventory.clone();
        document["provider_observations"] =
            json!({"version": 8, "tokens": [], "mechanisms": [], "gaps": []});
        document["provider_observations"][rows] = json!([row]);
        refused(&document, expected);
    }
    for row in [
        json!({"name": "no-id", "ops": ["encrypt"], "calls": 3, "errors": 0}),
        json!({"mechanism": "0x1087", "ops": ["encrypt"], "calls": 4, "errors": 0}),
        json!({"mechanism": 1, "ops": ["encrypt"], "calls": "4", "errors": 0}),
    ] {
        let profile: Value = serde_json::from_slice(&profile_v3_document(json!([row]))).unwrap();
        refused(&profile, "mechanisms[0].");
    }
    let mut profile: Value = serde_json::from_slice(&profile_v3_document(json!([]))).unwrap();
    profile["capture"]["modules"] = json!([{"path": "/lib/p.so", "sha256": "not-a-digest"}]);
    refused(&profile, "sha256: expected 64 ASCII hex digits");
}
