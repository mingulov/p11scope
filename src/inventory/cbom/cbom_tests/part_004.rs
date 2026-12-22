
#[test]
fn cbom_folded_key_instance_stays_named_but_unjoinable() {
    // Characterization (the Opus-escalated join question): proved
    // key rows survive the fold, but their instance left
    // `instances[]`, so CBOM names the key without provider or
    // application edges. Counts stay exact; only the join degrades.
    // If the fold ever preserves folded join provenance, this twin
    // must move with it deliberately.
    let observations = json!({
        "version": 1, "revision": 1, "status": "populated", "reason": "none",
        "sessions": [{"session": 0, "origin": "opened", "status": "live"}],
        "objects": [
            {
                "object": 0, "session": 0, "origin": "created",
                "creation": "generate", "birth": {"start_ns": 1, "end_ns": 2},
                "lifetime": "live", "lifetime_reason": null,
                "attribution": "valid", "attribution_reason": null,
                "requested": metadata_block(Some(4), Some(31), Some(16)),
                "established": metadata_block(Some(4), Some(31), Some(16)),
                "queries": {"class": "established", "key_type": "established",
                            "token": "established", "value_len": "established",
                            "modulus_bits": "not_queried", "ec_params": "not_queried"},
                "label": "aes_128",
                "successful_references": 3, "successful_key_references": 3,
                "accessing_sessions": 1
            },
        ],
        "key_operations": [
            {"instance": "i0", "object": 0, "category": "encrypt", "role": "key",
             "metadata_at_use": "aes_128", "unit": "operations",
             "started": 3, "completed": 3, "failed": 0, "cancelled": 0,
             "unknown": 0, "active": 0, "key_join_lost": 0},
        ],
        "unknown_key_operations": [],
        "gaps": {"rows": [], "suppressed": 0},
        "budgets": {
            "key_rows": {"limit": 65536, "occupied": 1, "refused": 0},
            "object_rows": {"limit": 65536, "occupied": 1, "refused": 0},
            "unknown_rows": {"occupied": 0},
            "encoded_bytes": 100, "allocation_refused": false, "refusal_reason": "none"
        }
    });
    // Control: the live instance joins provider and application.
    let mut live: Value = serde_json::from_slice(&inventory_document(
        vec![caller("c0", Some("/bin/driver"))],
        vec![module("m0", "/lib/p.so", Some(&"c".repeat(64)))],
        vec![edge("c0", "m0", None)],
    ))
    .unwrap();
    live["instances"] = json!([
        {"id": "i0", "caller": "c0", "module": "m0", "state": "observed",
         "reason": null, "first_seen_ns": 110, "last_seen_ns": 190}
    ]);
    live["object_observations"] = observations.clone();
    let live = parse_input(&serde_json::to_vec(&live).unwrap()).unwrap();
    assert_eq!(live.object_observations, "populated");
    assert_eq!(live.keys.len(), 1);
    assert_eq!(live.unknowns.keys_unjoinable, 0);
    assert!(live.dependencies.contains(&(
        "p11scope:key:0".to_string(),
        "p11scope:module:0".to_string()
    )));
    assert!(live.dependencies.contains(&(
        "p11scope:key:0".to_string(),
        "p11scope:caller:0".to_string()
    )));
    // Folded: the same proved rows with the instance row gone and
    // the caller folded into `departed_use`.
    let mut folded: Value = serde_json::from_slice(&inventory_document(
        vec![],
        vec![module_with_departed(
            "m0",
            "/lib/p.so",
            &"c".repeat(64),
            departed_use(
                1,
                1,
                json!([]),
                vec![departed_identity("c0", Some("/bin/driver"), "exited")],
                false,
                0,
                departed_overflow(0, 0, 0),
            ),
        )],
        vec![],
    ))
    .unwrap();
    folded["object_observations"] = observations;
    let folded = parse_input(&serde_json::to_vec(&folded).unwrap()).unwrap();
    assert_eq!(folded.object_observations, "populated");
    assert_eq!(folded.keys.len(), 1);
    assert_eq!(
        folded.unknowns.keys_unjoinable, 1,
        "the folded instance cannot rejoin its key"
    );
    assert!(
        !folded
            .dependencies
            .iter()
            .any(|(from, _)| from == "p11scope:key:0"),
        "the named key carries no join edges: {:?}",
        folded.dependencies
    );
}

#[test]
fn cbom_departed_single_path_incomplete_withholds_and_counts_linkage() {
    // Every incomplete aggregate with rows withholds its
    // app->mechanism pairs and counts the module once, even with a
    // single path (or none): drops, saturation, a named/callers
    // mismatch, a pathless named sibling, or no paths at all.
    let row = || json!([mechanism_row(4231, Some("CKM_AES_GCM"), &["encrypt"], 10,)]);
    let named = || departed_identity("c0", Some("/bin/driver"), "exited");
    let shapes: Vec<(&str, Value, bool)> = vec![
        (
            "dropped",
            departed_use(
                2,
                1,
                row(),
                vec![named()],
                false,
                1,
                departed_overflow(0, 0, 0),
            ),
            true,
        ),
        (
            "saturated",
            departed_use(
                2,
                1,
                row(),
                vec![named()],
                true,
                1,
                departed_overflow(0, 0, 0),
            ),
            true,
        ),
        (
            "mismatch",
            departed_use(
                2,
                1,
                row(),
                vec![named()],
                false,
                0,
                departed_overflow(0, 0, 0),
            ),
            true,
        ),
        (
            "pathless_sibling",
            departed_use(
                2,
                1,
                row(),
                vec![named(), departed_identity("c1", None, "exited")],
                false,
                0,
                departed_overflow(0, 0, 0),
            ),
            true,
        ),
        (
            "zero_paths",
            departed_use(
                1,
                1,
                row(),
                vec![departed_identity("c0", None, "exited")],
                false,
                0,
                departed_overflow(0, 0, 0),
            ),
            false,
        ),
    ];
    for (name, departed, expect_app_join) in &shapes {
        let bytes = inventory_document(
            vec![],
            vec![module_with_departed(
                "m0",
                "/lib/p.so",
                &"d".repeat(64),
                departed.clone(),
            )],
            vec![],
        );
        let projection = parse_input(&bytes).unwrap();
        assert!(
            !projection.dependencies.iter().any(|(from, to)| {
                from.starts_with("p11scope:caller:") && to.starts_with("p11scope:mechanism:")
            }),
            "{name}: no guessed app->mechanism pairs, got: {:?}",
            projection.dependencies
        );
        if *expect_app_join {
            assert!(
                projection.dependencies.contains(&(
                    "p11scope:caller:0".to_string(),
                    "p11scope:module:0".to_string()
                )),
                "{name}: the named path still joins its provider, got: {:?}",
                projection.dependencies
            );
        }
        assert!(
            projection.dependencies.contains(&(
                "p11scope:module:0".to_string(),
                "p11scope:mechanism:0x1087".to_string()
            )),
            "{name}: the provider still joins its mechanism, got: {:?}",
            projection.dependencies
        );
        assert_eq!(
            projection.unknowns.departed_links_withheld, 1,
            "{name}: the withheld module counts"
        );
        let document = super::render::render_json(&projection);
        assert_eq!(
            metadata_value(&document, "p11scope:departed_links_withheld"),
            "1",
            "{name}: JSON names the withholding"
        );
        let mut concise = Vec::new();
        super::render::render_concise(&projection, &mut concise).unwrap();
        let concise = String::from_utf8(concise).unwrap();
        assert!(
            concise.contains("1 module with withheld departed mechanism linkage"),
            "{name}: coverage names the withholding, got:\n{concise}"
        );
    }
    // No mechanism rows means no pairs to withhold: the module stays
    // uncounted even for a multi-path aggregate.
    let quiet = departed_use(
        2,
        0,
        Value::Null,
        vec![
            departed_identity("c0", Some("/bin/first"), "exited"),
            departed_identity("c1", Some("/bin/second"), "exited"),
        ],
        false,
        0,
        departed_overflow(0, 0, 0),
    );
    let bytes = inventory_document(
        vec![],
        vec![module_with_departed(
            "m0",
            "/lib/p.so",
            &"d".repeat(64),
            quiet,
        )],
        vec![],
    );
    let projection = parse_input(&bytes).unwrap();
    assert_eq!(projection.unknowns.departed_links_withheld, 0);
}

#[test]
fn cbom_departed_rows_without_a_module_id_stay_named_unknowns() {
    let mut orphan = module_with_departed(
        "m0",
        "/lib/p.so",
        &"e".repeat(64),
        departed_use(
            1,
            1,
            json!([mechanism_row(4231, Some("CKM_AES_GCM"), &["encrypt"], 10,)]),
            vec![departed_identity("c0", Some("/bin/driver"), "exited")],
            false,
            0,
            departed_overflow(5, 50, 6),
        ),
    );
    orphan.as_object_mut().expect("module object").remove("id");
    let bytes = inventory_document(vec![], vec![orphan], vec![]);
    let projection = parse_input(&bytes).unwrap();
    // The malformed module counts, and so does its folded content.
    assert_eq!(projection.unknowns.modules_skipped, 1);
    assert_eq!(projection.unknowns.departed_mechs_overflow, 5);
    assert_eq!(projection.unknowns.departed_mechs_overflow_calls, 50);
    assert_eq!(projection.unknowns.departed_mechs_overflow_errors, 6);
    assert_eq!(projection.unknowns.dangling_edge_refs, 1);
    // Nothing joins a provider that was never minted.
    assert!(projection.providers.is_empty());
    assert!(projection.mechanisms.is_empty());
    assert!(projection.dependencies.is_empty());
    // The folded identity still rejoins its application.
    assert_eq!(projection.applications.len(), 1);
    assert_eq!(projection.applications[0].incarnations, 1);
    // JSON names the overflow; concise text names the rows too.
    let document = super::render::render_json(&projection);
    assert_eq!(
        metadata_value(&document, "p11scope:departed_mech_overflow"),
        "5"
    );
    let mut concise = Vec::new();
    super::render::render_concise(&projection, &mut concise).unwrap();
    let concise = String::from_utf8(concise).unwrap();
    assert!(
        concise.contains("5 departed mechanisms past bounds (50 calls, 6 errors)"),
        "coverage names the overflow, got:\n{concise}"
    );
    assert!(
        concise.contains("1 dangling edge reference"),
        "coverage names the unjoinable row, got:\n{concise}"
    );
}

// ---------------------------------------------------------------------------
// Keymeta Task 3 (R2 RED): K4 qualification, provenance tallies, HKDF key
// type and inferred exclusion. The GREEN commit renders them; the tally
// and HKDF twins fail until then (qualification and exclusion pin
// behavior that already holds).
// ---------------------------------------------------------------------------

/// One v7 inventory document: an HKDF object with mixed-source
/// established facts plus a deliberately mismatched inferred row
/// (RSA-2048 inferred on the HKDF key — CBOM must never repeat it).
fn keymeta_v7_document() -> Vec<u8> {
    let mut document: Value = serde_json::from_slice(&inventory_document(
        vec![caller("c0", Some("/bin/driver"))],
        vec![module("m0", "/lib/p.so", Some(&"c".repeat(64)))],
        vec![edge("c0", "m0", None)],
    ))
    .unwrap();
    document["instances"] = json!([
        {"id": "i0", "caller": "c0", "module": "m0", "state": "observed",
         "reason": null, "first_seen_ns": 110, "last_seen_ns": 190}
    ]);
    let slot = |value: Value, source: Value| json!({"status": "value", "value": value, "source": source, "reason": Value::Null});
    document["object_observations"] = json!({
        "version": 7, "revision": 1, "status": "populated", "reason": "none",
        "sessions": [{"session": 0, "origin": "opened", "status": "live"}],
        "objects": [
            {
                "object": 0, "session": 0, "origin": "created",
                "creation": "generate", "birth": {"start_ns": 1, "end_ns": 2},
                "lifetime": "live", "lifetime_reason": null,
                "attribution": "valid", "attribution_reason": null,
                "requested": metadata_block(Some(4), Some(66), Some(32)),
                "established": {
                    "class": slot(json!(4), json!("query")),
                    "key_type": slot(json!(66), json!("creation_success")),
                    "token": slot(json!(0), json!("query")),
                    "value_len": slot(json!(32), json!("creation_success")),
                    "modulus_bits": {"status": "unknown", "value": Value::Null},
                    "ec_params": {"status": "unknown", "value": Value::Null}
                },
                "queries": {"class": "established", "key_type": "established",
                            "token": "established", "value_len": "established",
                            "modulus_bits": "not_queried", "ec_params": "not_queried",
                            "parameter_set": "not_queried"},
                "label": "hkdf_256",
                "successful_references": 2,
                "successful_key_references": 2,
                "accessing_sessions": 1
            }
        ],
        "key_operations": [
            {
                "instance": "i0", "object": 0, "category": "sign",
                "role": "key", "metadata_at_use": "unknown",
                "unit": "operations", "started": 1, "completed": 1,
                "failed": 0, "cancelled": 0, "unknown": 0, "active": 0,
                "key_join_lost": 0,
                "inferred_family": {"status": "inferred", "value": "rsa",
                                    "completions": 1},
                "inferred_size": {"status": "inferred",
                                  "detail": {"kind": "rsa", "size_class": 2048,
                                             "modulus_bytes": 256,
                                             "evidence": "sign_output"},
                                  "completions": 1}
            }
        ],
        "unknown_key_operations": [],
        "unattributed": [],
        "gaps": {"rows": [], "suppressed": 0},
        "budgets": {
            "key_rows": {"limit": 65536, "occupied": 1, "refused": 0},
            "object_rows": {"limit": 8192, "occupied": 1, "refused": 0},
            "unknown_rows": {"occupied": 0},
            "encoded_bytes": 10,
            "allocation_refused": false,
            "refusal_reason": "none"
        }
    });
    serde_json::to_vec(&document).unwrap()
}

/// K4: `creation_success` facts qualify as established (promotion
/// soundness rests on provider compliance, like queries).
#[test]
fn cbom_qualifies_creation_success_as_established() {
    let projection = parse_input(&keymeta_v7_document()).unwrap();
    assert_eq!(projection.keys.len(), 1);
    assert_eq!(projection.keys[0].key_type, Some(66));
    assert_eq!(projection.keys[0].size_bits, Some(256));
}

/// The exporter records per-slot sources in metadata provenance
/// tallies (query vs creation_success vs unrecorded).
#[test]
fn cbom_records_source_provenance_tallies() {
    let projection = parse_input(&keymeta_v7_document()).unwrap();
    let document = super::render::render_json(&projection);
    let properties = document["metadata"]["properties"]
        .as_array()
        .expect("metadata properties");
    let tally = |name: &str| {
        properties
            .iter()
            .find(|prop| prop["name"] == name)
            .unwrap_or_else(|| panic!("{name} tally"))["value"]
            .as_str()
            .unwrap()
            .to_string()
    };
    assert_eq!(tally("p11scope:established_source_query"), "2");
    assert_eq!(tally("p11scope:established_source_creation_success"), "2");
    assert_eq!(tally("p11scope:established_source_unrecorded"), "0");
}

/// Key type 66 renders HKDF, never `unknown`.
#[test]
fn cbom_names_hkdf_key_type() {
    let projection = parse_input(&keymeta_v7_document()).unwrap();
    let document = super::render::render_json(&projection);
    let components = document["components"].as_array().expect("components");
    let key = components
        .iter()
        .find(|component| component["bom-ref"] == "p11scope:key:0")
        .expect("key component");
    let properties = key["properties"].as_array().expect("key properties");
    let key_type = properties
        .iter()
        .find(|prop| prop["name"] == "p11scope:key_type")
        .expect("key_type property");
    assert_eq!(key_type["value"], "66 (hkdf)");
}

/// Inferred facts never qualify for established CBOM fields: the
/// deliberately mismatched RSA-2048 inference leaves no trace.
#[test]
fn cbom_excludes_inferred_facts() {
    let projection = parse_input(&keymeta_v7_document()).unwrap();
    let document = super::render::render_json(&projection);
    let components = document["components"].as_array().expect("components");
    let key = components
        .iter()
        .find(|component| component["bom-ref"] == "p11scope:key:0")
        .expect("key component");
    let related = &key["cryptoProperties"]["relatedCryptoMaterialProperties"];
    assert_eq!(related["size"], 256, "established size only");
    let rendered = serde_json::to_string(key).unwrap();
    for leaked in ["rsa", "2048", "inferred"] {
        assert!(
            !rendered.contains(leaked),
            "no {leaked:?} leaks into the key component:\n{rendered}"
        );
    }
}

/// One proved key use on instance `i0`: the folded-instance twin's
/// key material, shared by the alive control and the folded case.
fn folded_key_observations() -> Value {
    json!({
        "version": 1, "revision": 1, "status": "populated", "reason": "none",
        "sessions": [{"session": 0, "origin": "opened", "status": "live"}],
        "objects": [
            {
                "object": 0, "session": 0, "origin": "created",
                "creation": "generate", "birth": {"start_ns": 1, "end_ns": 2},
                "lifetime": "live", "lifetime_reason": null,
                "attribution": "valid", "attribution_reason": null,
                "requested": metadata_block(Some(4), Some(31), Some(16)),
                "established": metadata_block(Some(4), Some(31), Some(16)),
                "queries": {"class": "established", "key_type": "established",
                            "token": "established", "value_len": "established",
                            "modulus_bits": "not_queried", "ec_params": "not_queried"},
                "label": "aes_128",
                "successful_references": 3, "successful_key_references": 3,
                "accessing_sessions": 1
            }
        ],
        "key_operations": [
            {"instance": "i0", "object": 0, "category": "encrypt", "role": "key",
             "metadata_at_use": "aes_128", "unit": "operations",
             "started": 3, "completed": 3, "failed": 0, "cancelled": 0,
             "unknown": 0, "active": 0, "key_join_lost": 0}
        ],
        "unknown_key_operations": [],
        "gaps": {"rows": [], "suppressed": 0},
        "budgets": {
            "key_rows": {"limit": 65536, "occupied": 1, "refused": 0},
            "object_rows": {"limit": 65536, "occupied": 1, "refused": 0},
            "unknown_rows": {"occupied": 0},
            "encoded_bytes": 100, "allocation_refused": false, "refusal_reason": "none"
        }
    })
}

/// A key row whose instance folded out of `instances[]` still joins
/// its provider and application through the departed aggregate's
/// folded-instance map: same edges as the alive control, nothing
/// unjoinable.
#[test]
fn cbom_folded_instance_rejoins_key_to_provider_and_application() {
    let mut control: Value = serde_json::from_slice(&inventory_document(
        vec![caller("c0", Some("/bin/driver"))],
        vec![module("m0", "/lib/p.so", Some(&"c".repeat(64)))],
        vec![edge("c0", "m0", None)],
    ))
    .unwrap();
    control["instances"] = json!([
        {"id": "i0", "caller": "c0", "module": "m0", "state": "observed",
         "reason": null, "first_seen_ns": 110, "last_seen_ns": 190}
    ]);
    control["object_observations"] = folded_key_observations();
    let control = parse_input(&serde_json::to_vec(&control).unwrap()).unwrap();
    assert!(control.dependencies.contains(&(
        "p11scope:key:0".to_string(),
        "p11scope:module:0".to_string()
    )));
    assert!(control.dependencies.contains(&(
        "p11scope:key:0".to_string(),
        "p11scope:caller:0".to_string()
    )));
    assert_eq!(control.unknowns.keys_unjoinable, 0);
    let mut departed = departed_use(
        1,
        1,
        json!([]),
        vec![departed_identity("c0", Some("/bin/driver"), "exited")],
        false,
        0,
        departed_overflow(0, 0, 0),
    );
    departed["folded_instances"] = json!([{"id": "i0", "caller": "c0"}]);
    departed["folded_instances_saturated"] = json!(false);
    departed["folded_instances_dropped"] = json!(0);
    let mut folded: Value = serde_json::from_slice(&inventory_document(
        vec![],
        vec![module_with_departed(
            "m0",
            "/lib/p.so",
            &"c".repeat(64),
            departed,
        )],
        vec![],
    ))
    .unwrap();
    folded["object_observations"] = folded_key_observations();
    let folded = parse_input(&serde_json::to_vec(&folded).unwrap()).unwrap();
    assert!(folded.dependencies.contains(&(
        "p11scope:key:0".to_string(),
        "p11scope:module:0".to_string()
    )));
    assert!(folded.dependencies.contains(&(
        "p11scope:key:0".to_string(),
        "p11scope:caller:0".to_string()
    )));
    assert_eq!(folded.unknowns.keys_unjoinable, 0);
}

/// Folded-instance rows convert like live rows, so they count the
/// same way toward the input row bound.
#[test]
fn cbom_folded_instance_rows_count_toward_the_row_bound() {
    let mut departed = departed_use(
        1,
        1,
        json!([]),
        vec![departed_identity("c0", Some("/bin/driver"), "exited")],
        false,
        0,
        departed_overflow(0, 0, 0),
    );
    departed["folded_instances"] = json!([
        {"id": "i0", "caller": "c0"},
        {"id": "i1", "caller": "c0"},
    ]);
    let bytes = inventory_document(
        vec![],
        vec![module_with_departed(
            "m0",
            "/lib/p.so",
            &"c".repeat(64),
            departed,
        )],
        vec![],
    );
    // 1 module + 1 folded identity + 2 folded instances = 4 rows.
    let limits = crate::inventory_diff::input::InputLimits {
        rows: 3,
        ..crate::inventory_diff::input::InputLimits::default()
    };
    let error = parse_input_with_limits(&bytes, limits)
        .unwrap_err()
        .to_string();
    assert!(error.contains("inventory row limit exceeded"), "{error}");
    assert!(parse_input(&bytes).is_ok());
}

/// Folded-instance drops and saturation stay named unknowns: summed
/// across modules, rendered only when nonzero, in JSON and both text
/// modes.
#[test]
fn cbom_folded_instance_bounds_stay_named_unknowns() {
    let mut departed = departed_use(
        1,
        1,
        json!([]),
        vec![departed_identity("c0", Some("/bin/driver"), "exited")],
        false,
        0,
        departed_overflow(0, 0, 0),
    );
    departed["folded_instances"] = json!([{"id": "i0", "caller": "c0"}]);
    departed["folded_instances_saturated"] = json!(true);
    departed["folded_instances_dropped"] = json!(7);
    let bytes = inventory_document(
        vec![],
        vec![module_with_departed(
            "m0",
            "/lib/p.so",
            &"c".repeat(64),
            departed,
        )],
        vec![],
    );
    let projection = parse_input(&bytes).unwrap();
    assert_eq!(projection.unknowns.departed_folded_instances_dropped, 7);
    assert_eq!(projection.unknowns.departed_folded_instances_saturated, 1);
    let document = super::render::render_json(&projection);
    assert_eq!(
        metadata_value(&document, "p11scope:departed_folded_instances_dropped"),
        "7"
    );
    assert_eq!(
        metadata_value(&document, "p11scope:departed_folded_instances_saturated"),
        "1"
    );
    let mut concise = Vec::new();
    super::render::render_concise(&projection, &mut concise).unwrap();
    let concise = String::from_utf8(concise).unwrap();
    assert!(
        concise.contains("7 departed folded instances dropped"),
        "concise names the dropped instances: {concise}"
    );
    assert!(
        concise.contains("1 module with saturated departed folded instances"),
        "concise names the saturated module: {concise}"
    );
    let mut verbose = Vec::new();
    super::render::render_verbose(&projection, &mut verbose).unwrap();
    let verbose = String::from_utf8(verbose).unwrap();
    assert!(
        verbose.contains("7 departed folded instances dropped"),
        "verbose names the dropped instances: {verbose}"
    );
    assert!(
        verbose.contains("1 module with saturated departed folded instances"),
        "verbose names the saturated module: {verbose}"
    );
}

/// A CBOM `-o` write failure (ENOSPC here) saves the rendered
/// document to the recovery dir instead of dropping it: the error
/// names the fallback, the saved bytes are the complete document
/// plus its newline, and no temp litters the destination.
#[test]
fn cbom_out_write_failure_saves_the_document_to_recovery() {
    use std::os::unix::fs::PermissionsExt as _;
    let dir = tempfile::tempdir().unwrap();
    std::fs::set_permissions(dir.path(), std::fs::Permissions::from_mode(0o700)).unwrap();
    let input = dir.path().join("input.json");
    let bytes = inventory_document(
        vec![caller("c0", Some("/bin/driver"))],
        vec![module("m0", "/lib/p.so", Some(&"c".repeat(64)))],
        vec![edge("c0", "m0", None)],
    );
    std::fs::write(&input, &bytes).unwrap();
    let out = dir.path().join("out.cdx.json");
    let recovered_base = dir.path().join("p11scope-recovered");
    let loaded = super::input::read_input(&input).unwrap();
    let held = crate::inventory::offline::HeldInputs::new(
        super::WORDING,
        &[(&input, &loaded.source)],
    )
    .unwrap();
    let document = super::render::render_json(&loaded.projection);
    let mut sink = crate::output::AtomicFile::create(&out).unwrap();
    sink.set_fail_write_with(libc::ENOSPC);
    let _override = crate::output::hold_recovered_override(&recovered_base);
    let error = held.write_output(&out, &document, sink, || {}).unwrap_err();
    let message = format!("{error:#}");
    assert!(
        message.contains("capture saved to"),
        "the error names the fallback, got: {message}"
    );
    assert!(!out.exists(), "the requested -o does not exist");
    let saved: Vec<std::path::PathBuf> = std::fs::read_dir(&recovered_base)
        .unwrap()
        .map(|entry| entry.unwrap().path())
        .collect();
    assert_eq!(saved.len(), 1, "one fallback file: {saved:?}");
    let mut expected = serde_json::to_vec(&document).unwrap();
    expected.push(b'\n');
    assert_eq!(
        std::fs::read(&saved[0]).unwrap(),
        expected,
        "the fallback holds the complete document"
    );
    assert!(
        message.contains(&saved[0].display().to_string()),
        "the error names the fallback path, got: {message}"
    );
    for entry in std::fs::read_dir(dir.path()).unwrap() {
        assert!(
            !entry
                .unwrap()
                .file_name()
                .to_string_lossy()
                .starts_with(".p11scope."),
            "no temp litters the destination"
        );
    }
}

fn profile_v3_document(mechanisms: Value) -> Vec<u8> {
    serde_json::to_vec(&json!({
        "schema": "p11scope/observed-profile/v3",
        "capture": {
            "mode": "profile",
            "start": "2026-11-07T00:00:00Z",
            "end": "2026-11-07T00:01:00Z",
            "modules": [
                {"path": "/lib/p.so", "dev": [8, 1], "ino": 7,
                 "sha256": "d".repeat(64), "build_id": null}
            ]
        },
        "evidence": {"completeness": "PARTIAL"},
        "functions": [],
        "mechanisms": mechanisms,
        "sessions": {}, "logins": {}, "templates": {"operations": []}, "cgroups": []
    }))
    .unwrap()
}

/// 139-F1 twin: profile-v3 mechanism rows carry their display name;
/// the projection keeps the row's name exactly like the edge fold,
/// and only truly nameless ids count as unnamed.
#[test]
fn projection_profile_v3_mechanism_rows_keep_their_names() {
    let bytes = profile_v3_document(json!([
        {"mechanism": 4231, "mechanism_hex": "0x1087", "registered": true,
         "name": "CKM_AES_GCM", "ops": ["encrypt"], "calls": 5, "errors": 1},
        {"mechanism": 4231, "mechanism_hex": "0x1087", "registered": true,
         "name": "CKM_AES_GCM", "ops": ["decrypt"], "calls": 7, "errors": 0},
        {"mechanism": 4240, "mechanism_hex": "0x1090", "registered": true,
         "name": "CKM_FUTURE_MECHANISM", "ops": ["frobnicate"], "calls": 2, "errors": 0},
        {"mechanism": 4240, "mechanism_hex": "0x1090", "registered": true,
         "ops": ["frobnicate"], "calls": 3, "errors": 0},
        {"mechanism": 4241, "mechanism_hex": "0x1091", "registered": true,
         "ops": ["digest"], "calls": 1, "errors": 0},
        {"mechanism": 4241, "mechanism_hex": "0x1091", "registered": true,
         "name": "CKM_SHA256", "ops": ["digest"], "calls": 4, "errors": 0},
        {"mechanism": 1, "mechanism_hex": "0x1", "registered": true,
         "ops": ["digest"], "calls": 3, "errors": 0}
    ]));
    let projection = parse_input(&bytes).unwrap();
    assert_eq!(projection.mechanisms.len(), 4);
    let gcm = projection
        .mechanisms
        .iter()
        .find(|mechanism| mechanism.id == 4231)
        .expect("the unioned id");
    assert_eq!(gcm.name.as_deref(), Some("CKM_AES_GCM"));
    assert_eq!(gcm.calls, 12);
    assert_eq!(gcm.errors, 1);
    assert_eq!(gcm.operations, vec!["decrypt", "encrypt"]);
    assert_eq!(gcm.rows, 2);
    let future = projection
        .mechanisms
        .iter()
        .find(|mechanism| mechanism.id == 4240)
        .expect("the named-then-nameless id");
    assert_eq!(future.name.as_deref(), Some("CKM_FUTURE_MECHANISM"));
    assert_eq!(future.calls, 5);
    assert_eq!(future.rows, 2);
    let filled = projection
        .mechanisms
        .iter()
        .find(|mechanism| mechanism.id == 4241)
        .expect("the nameless-then-named id");
    assert_eq!(filled.name.as_deref(), Some("CKM_SHA256"));
    assert_eq!(filled.calls, 5);
    assert_eq!(filled.rows, 2);
    let bare = projection
        .mechanisms
        .iter()
        .find(|mechanism| mechanism.id == 1)
        .expect("the nameless id");
    assert_eq!(bare.name, None);
    assert_eq!(projection.unknowns.mechanisms_unnamed, 1);
    // Only the future spelling and the nameless row defeat the
    // classifier; GCM and SHA256 name their primitives.
    assert_eq!(projection.unknowns.mechanisms_unknown_primitive, 2);
    // The names reach the rendered components, not the id fallback.
    let document = super::render::render_json(&projection);
    let algorithm = library_component(&document, "p11scope:mechanism:0x1087");
    assert_eq!(algorithm["name"], "CKM_AES_GCM");
    let bare_algorithm = library_component(&document, "p11scope:mechanism:0x1");
    assert_eq!(bare_algorithm["name"], "PKCS#11 mechanism 0x1");
}

/// 139-F2 twin (live-edge leg): rows without a usable mechanism id
/// count as named skips in both renders, never vanish.
#[test]
fn projection_counts_mechanism_rows_with_invalid_ids() {
    let bytes = inventory_document(
        vec![caller("c0", Some("/bin/driver"))],
        vec![module("m0", "/lib/p.so", Some(&"a".repeat(64)))],
        vec![edge(
            "c0",
            "m0",
            Some(vec![
                json!({"name": "no-id-row", "operations": ["encrypt"], "calls": 3, "errors": 0}),
                json!({"mechanism": "0x1087", "name": "string-id-row", "operations": ["encrypt"], "calls": 4, "errors": 0}),
                json!({"mechanism": -1, "name": "negative-id-row", "operations": ["encrypt"], "calls": 5, "errors": 0}),
                mechanism_row(4231, Some("CKM_AES_GCM"), &["encrypt"], 10),
            ]),
        )],
    );
    let projection = parse_input(&bytes).unwrap();
    assert_eq!(projection.unknowns.mechanisms_skipped_invalid_id, 3);
    assert_eq!(projection.unknowns.mechanisms_unnamed, 0);
    assert_eq!(projection.mechanisms.len(), 1);
    assert_eq!(projection.mechanisms[0].calls, 10);
    assert_eq!(projection.mechanisms[0].rows, 1);
    let document = super::render::render_json(&projection);
    assert_eq!(
        metadata_value(&document, "p11scope:mechanisms_skipped_invalid_id"),
        "3"
    );
    let mut output = Vec::new();
    super::render::render_concise(&projection, &mut output).unwrap();
    let text = String::from_utf8(output).unwrap();
    assert!(
        text.contains("3 mechanism rows with invalid ids skipped"),
        "{text}"
    );
}

/// 139-F2 twin (folded leg): departed aggregates skip bad-id rows
/// into the same named counter.
#[test]
fn projection_counts_folded_mechanism_rows_with_invalid_ids() {
    let departed = departed_use(
        1,
        1,
        json!([
            {"name": "no-id", "operations": ["encrypt"], "calls": 3, "errors": 0},
            {"mechanism": "xx", "operations": ["encrypt"], "calls": 1, "errors": 0},
            mechanism_row(4231, Some("CKM_AES_GCM"), &["encrypt"], 10),
        ]),
        vec![departed_identity("c0", Some("/bin/gone"), "exited")],
        false,
        0,
        departed_overflow(0, 0, 0),
    );
    let bytes = inventory_document(
        vec![],
        vec![module_with_departed(
            "m0",
            "/lib/p.so",
            &"b".repeat(64),
            departed,
        )],
        vec![],
    );
    let projection = parse_input(&bytes).unwrap();
    assert_eq!(projection.unknowns.mechanisms_skipped_invalid_id, 2);
    assert_eq!(projection.mechanisms.len(), 1);
    assert_eq!(projection.mechanisms[0].calls, 10);
    assert_eq!(projection.mechanisms[0].rows, 1);
}
