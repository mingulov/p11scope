
/// Historical v2 shape with an optional foreign scope key; v2 never
/// declares a scope, so any value here is ignored.
fn synthetic_v2_with_scope(scope: Option<Value>) -> Vec<u8> {
    let mut capture = json!({
        "mode": "profile",
        "modules": [],
        "start": "2026-01-02T03:04:05.001Z",
        "end": "2026-01-02T03:04:06.010Z"
    });
    if let Some(scope) = scope {
        capture["scope"] = scope;
    }
    serde_json::to_vec(&json!({
        "schema": "p11scope/observed-profile/v2",
        "capture": capture,
        "mechanisms": [],
        "evidence": {"completeness": "PARTIAL"}
    }))
    .unwrap()
}

/// A v3 document whose capture section is missing entirely.
fn synthetic_v3_without_capture() -> Vec<u8> {
    serde_json::to_vec(&json!({
        "schema": "p11scope/observed-profile/v3",
        "evidence": {"completeness": "PARTIAL"},
        "functions": [],
        "mechanisms": []
    }))
    .unwrap()
}

fn json_property(document: &Value, name: &str) -> Option<String> {
    document["metadata"]["properties"]
        .as_array()
        .expect("metadata properties")
        .iter()
        .find(|prop| prop["name"] == name)
        .map(|prop| prop["value"].as_str().expect("string value").to_string())
}

fn concise_head(projection: &super::input::Projection) -> String {
    let mut output = Vec::new();
    super::render::render_concise(projection, &mut output).unwrap();
    String::from_utf8(output)
        .unwrap()
        .lines()
        .next()
        .expect("head line")
        .to_string()
}

fn verbose_head(projection: &super::input::Projection) -> String {
    let mut output = Vec::new();
    super::render::render_verbose(projection, &mut output).unwrap();
    String::from_utf8(output)
        .unwrap()
        .lines()
        .next()
        .expect("head line")
        .to_string()
}

/// A schema-valid v3 `system` profile carries the enum into the
/// same JSON property inventory uses.
#[test]
fn profile_system_scope_reaches_json_properties() {
    let projection = parse_input(&fixture_profile_with_scope("system")).unwrap();
    assert_eq!(projection.scope_note.as_deref(), Some("system"));
    let document = super::render::render_json(&projection);
    assert_eq!(
        json_property(&document, "p11scope:scope").as_deref(),
        Some("system")
    );
}

/// A schema-valid v3 `cgroup` profile names its scope in the
/// normal, verbose and quiet text heads.
#[test]
fn profile_cgroup_scope_reaches_every_text_head() {
    let projection = parse_input(&fixture_profile_with_scope("cgroup")).unwrap();
    assert_eq!(projection.scope_note.as_deref(), Some("cgroup"));
    assert!(
        concise_head(&projection).contains("(scope cgroup)"),
        "concise names cgroup"
    );
    assert!(
        verbose_head(&projection).contains("(scope cgroup)"),
        "verbose names cgroup"
    );
    let _quiet = crate::cli::VerbosityTestGuard::set(crate::cli::TextVerbosity::Quiet);
    let mut output = Vec::new();
    super::render::render_concise(&projection, &mut output).unwrap();
    let text = String::from_utf8(output).unwrap();
    assert!(
        !text.contains(crate::cli::VERBOSE_HINT),
        "quiet mode is on: {text}"
    );
    assert!(
        text.lines()
            .next()
            .expect("head line")
            .contains("(scope cgroup)"),
        "quiet names cgroup: {text}"
    );
}

/// Every saved v3 `pid` profile keeps the bare enum in JSON and
/// text: no PID number, no caller path, still capture-global.
#[test]
fn saved_pid_profiles_keep_the_enum_without_a_target() {
    for (name, bytes) in [
        ("signer071", PROFILE071),
        ("plain071", PROFILE071_PLAIN),
        ("profile072", PROFILE072),
    ] {
        let source: Value = serde_json::from_slice(bytes).unwrap();
        assert_valid_v3(&source, name);
        assert_eq!(source["capture"]["scope"], "pid", "{name} declares pid");
        let caller_exe = source["capture"]["caller"]["exe"]
            .as_str()
            .expect("pid fixture names its caller");
        assert!(!caller_exe.is_empty(), "{name} caller is nontrivial");
        let projection = parse_input(bytes).unwrap();
        assert_eq!(projection.scope_note.as_deref(), Some("pid"), "{name}");
        assert!(
            projection.applications.is_empty(),
            "{name} stays capture-global"
        );
        assert!(projection.profile_note.is_some(), "{name} keeps its note");
        let document = super::render::render_json(&projection);
        assert_eq!(
            json_property(&document, "p11scope:scope").as_deref(),
            Some("pid"),
            "{name} json names only pid"
        );
        let rendered = serde_json::to_string(&document).unwrap();
        assert!(
            !rendered.contains(caller_exe),
            "{name} publishes no caller path"
        );
        assert!(
            concise_head(&projection).contains("(scope pid)"),
            "{name} concise names pid"
        );
        assert!(
            verbose_head(&projection).contains("(scope pid)"),
            "{name} verbose names pid"
        );
    }
}

/// Scope alone never changes the component graph: schema-valid
/// cgroup and system twins differ only in the scope property.
#[test]
fn profile_scope_twins_differ_only_in_scope() {
    let left = parse_input(&fixture_profile_with_scope("cgroup")).unwrap();
    let right = parse_input(&fixture_profile_with_scope("system")).unwrap();
    let mut left_json = super::render::render_json(&left);
    let mut right_json = super::render::render_json(&right);
    for document in [&mut left_json, &mut right_json] {
        let properties = document["metadata"]["properties"]
            .as_array_mut()
            .expect("metadata properties");
        properties.retain(|prop| prop["name"] != "p11scope:scope");
    }
    assert_eq!(left_json, right_json, "twins match without scope");
    assert_eq!(
        json_property(&super::render::render_json(&left), "p11scope:scope").as_deref(),
        Some("cgroup")
    );
    assert_eq!(
        json_property(&super::render::render_json(&right), "p11scope:scope").as_deref(),
        Some("system")
    );
}

/// Only the v3 declared enum becomes exported scope provenance:
/// every other cell (absent, empty, forged, wrong case, non-string,
/// control characters, missing capture, v2 foreign keys) stays
/// unknown in JSON and every text head; nothing is guessed.
#[test]
fn profile_undeclared_scope_stays_unknown_in_every_sink() {
    let cells: Vec<(&str, Vec<u8>)> = vec![
        ("v3-absent", synthetic_v3_with_scope(None)),
        ("v3-empty", synthetic_v3_with_scope(Some(json!("")))),
        ("v3-forged", synthetic_v3_with_scope(Some(json!("forged")))),
        (
            "v3-wrong-case-pid",
            synthetic_v3_with_scope(Some(json!("PID"))),
        ),
        (
            "v3-wrong-case-system",
            synthetic_v3_with_scope(Some(json!("System"))),
        ),
        ("v3-number", synthetic_v3_with_scope(Some(json!(123)))),
        ("v3-null", synthetic_v3_with_scope(Some(Value::Null))),
        (
            "v3-controls",
            synthetic_v3_with_scope(Some(json!("pid\x1b[31m"))),
        ),
        ("v3-no-capture", synthetic_v3_without_capture()),
        ("v2-absent", synthetic_v2_with_scope(None)),
        (
            "v2-foreign-system",
            synthetic_v2_with_scope(Some(json!("system"))),
        ),
        (
            "v2-foreign-forged",
            synthetic_v2_with_scope(Some(json!("forged"))),
        ),
    ];
    // Every cell runs even when an earlier one leaks, so one run
    // names each undeclared shape the boundary mishandles.
    let mut failures = Vec::new();
    for (name, bytes) in &cells {
        let projection = parse_input(bytes).unwrap();
        if projection.scope_note.is_some() {
            failures.push(format!("{name} carries a scope"));
        }
        let document = super::render::render_json(&projection);
        if json_property(&document, "p11scope:scope").is_some() {
            failures.push(format!("{name} json has a scope property"));
        }
        let concise = concise_head(&projection);
        if !concise.contains("(scope unknown)") {
            failures.push(format!("{name} concise leaks scope: {concise}"));
        }
        let verbose = verbose_head(&projection);
        if !verbose.contains("(scope unknown)") {
            failures.push(format!("{name} verbose leaks scope: {verbose}"));
        }
        if *name == "v3-controls" {
            let mut output = Vec::new();
            super::render::render_concise(&projection, &mut output).unwrap();
            let text = String::from_utf8(output).unwrap();
            if text.contains('\x1b') {
                failures.push(format!("{name} leaks a raw escape: {text:?}"));
            }
        }
    }
    assert!(
        failures.is_empty(),
        "undeclared scope leaked:\n{}",
        failures.join("\n")
    );
}

/// A real v0.7.1 metrics file is refused with the exact remedy.
#[test]
fn cbom_v071_metrics_refusal_is_exact() {
    let error = parse_input(METRICS071).unwrap_err().to_string();
    assert_eq!(
        error,
        "unsupported CBOM input schema: p11scope/observed-profile/v3-metrics: metrics output has no mechanism rows; capture without `--mode metrics`"
    );
}

#[test]
fn metrics_refusal_names_the_capture_remedy() {
    let error = parse_input(
        serde_json::to_vec(&json!({"schema": "p11scope/observed-profile/v3-metrics"}))
            .unwrap()
            .as_slice(),
    )
    .unwrap_err()
    .to_string();
    assert!(
        error.contains("p11scope/observed-profile/v3-metrics"),
        "{error}"
    );
    assert!(error.contains("no mechanism rows"), "{error}");
    assert!(
        error.contains("capture without `--mode metrics`"),
        "{error}"
    );
}

// Task 7 (spec §17.5) CBOM twins: supplier/version on the library,
// device token components, per-reporter mechanism limit properties,
// and the serial-absence proof.

fn provider_info_value() -> Value {
    json!({
        "cryptoki_major": 3,
        "cryptoki_minor": 1,
        "manufacturer": "SoftHSM",
        "description": "SoftHSM v2",
        "flags": 0,
        "library_major": 2,
        "library_minor": 6
    })
}

fn module_with_info(id: &str, path: &str, sha256: Option<&str>) -> Value {
    let mut module = module(id, path, sha256);
    module["provider_info"] = provider_info_value();
    module
}

fn token_row(caller: &str, slot: u64) -> Value {
    json!({
        "module": "m0",
        "caller": caller,
        "slot": slot,
        "manufacturer": "TokenMfr",
        "model": "Model-X",
        "hardware_major": 2,
        "hardware_minor": 6,
        "firmware_major": 2,
        "firmware_minor": 7,
        "flags": 6,
        "pin_min_len": 4,
        "pin_max_len": 255,
        "completions": 12,
        "changes": 1
    })
}

fn mechanism_limit_row(caller: &str, slot: u64, mechanism: u64) -> Value {
    json!({
        "module": "m0",
        "caller": caller,
        "slot": slot,
        "mechanism": mechanism,
        "min_key_size": 1024,
        "max_key_size": 4096,
        "flags": 1,
        "completions": 2,
        "changes": 0
    })
}

fn inventory_document_with_info(
    callers: Vec<Value>,
    modules: Vec<Value>,
    edges: Vec<Value>,
    tokens: Vec<Value>,
    mechanisms: Vec<Value>,
) -> Vec<u8> {
    serde_json::to_vec(&json!({
        "schema": "p11scope/inventory/v1",
        "scope": "pid:4242",
        "clock": {"basis": "CLOCK_MONOTONIC", "unit": "ns"},
        "observation": {"started_ns": 100, "ended_ns": 200, "passes": 1, "usage_feed": true},
        "budgets": {},
        "callers": callers,
        "modules": modules,
        "edges": edges,
        "provider_observations": {
            "version": 8,
            "tokens": tokens,
            "mechanisms": mechanisms,
            "gaps": []
        },
        "gaps": [],
        "gaps_suppressed": 0
    }))
    .unwrap()
}

fn library_component(document: &Value, bom_ref: &str) -> Value {
    document["components"]
        .as_array()
        .expect("components array")
        .iter()
        .find(|component| component["bom-ref"] == bom_ref)
        .unwrap_or_else(|| panic!("component {bom_ref}"))
        .clone()
}

fn walk_keys(node: &Value, found: &mut Vec<String>) {
    match node {
        Value::Object(map) => {
            for (key, value) in map {
                found.push(key.clone());
                walk_keys(value, found);
            }
        }
        Value::Array(items) => {
            for item in items {
                walk_keys(item, found);
            }
        }
        _ => {}
    }
}

#[test]
fn cbom_provider_gains_supplier_object_and_version() {
    let bytes = inventory_document_with_info(
        vec![caller("c0", Some("/bin/driver"))],
        vec![module_with_info("m0", "/lib/p.so", Some(&"a".repeat(64)))],
        vec![edge("c0", "m0", None)],
        vec![],
        vec![],
    );
    let projection = parse_input(&bytes).unwrap();
    assert_eq!(projection.providers.len(), 1);
    assert_eq!(projection.providers[0].name, "/lib/p.so");
    let document = super::render::render_json(&projection);
    let library = library_component(&document, "p11scope:module:0");
    assert_eq!(library["name"], "/lib/p.so");
    assert_eq!(library["supplier"], json!({"name": "SoftHSM"}));
    assert_eq!(library["version"], "2.6");
}

#[test]
fn cbom_refused_manufacturer_omits_supplier() {
    let mut info = provider_info_value();
    info["manufacturer"] = Value::Null;
    info["manufacturer_reason"] = json!("non_utf8_bytes");
    let mut module = module("m0", "/lib/p.so", Some(&"a".repeat(64)));
    module["provider_info"] = info;
    let bytes = inventory_document_with_info(
        vec![caller("c0", Some("/bin/driver"))],
        vec![module],
        vec![edge("c0", "m0", None)],
        vec![],
        vec![],
    );
    let projection = parse_input(&bytes).unwrap();
    assert_eq!(projection.providers[0].supplier, None);
    let document = super::render::render_json(&projection);
    let library = library_component(&document, "p11scope:module:0");
    assert!(library.get("supplier").is_none());
    assert_eq!(library["version"], "2.6");
}

#[test]
fn cbom_projection_rejects_unknown_info_version() {
    let bytes = serde_json::to_vec(&json!({
        "schema": "p11scope/inventory/v1",
        "scope": "pid:4242",
        "clock": {"basis": "CLOCK_MONOTONIC", "unit": "ns"},
        "observation": {"started_ns": 100, "ended_ns": 200, "passes": 1, "usage_feed": true},
        "budgets": {},
        "callers": [caller("c0", Some("/bin/driver"))],
        "modules": [module("m0", "/lib/p.so", Some(&"a".repeat(64)))],
        "edges": [edge("c0", "m0", None)],
        "provider_observations": {
            "version": 9,
            "tokens": [],
            "mechanisms": [],
            "gaps": []
        },
        "gaps": [],
        "gaps_suppressed": 0
    }))
    .unwrap();
    let error = parse_input(&bytes).unwrap_err().to_string();
    assert!(error.contains("provider_observations"), "{error}");
}

#[test]
fn cbom_token_projects_device_component() {
    let bytes = inventory_document_with_info(
        vec![caller("c0", Some("/bin/driver"))],
        vec![module_with_info("m0", "/lib/p.so", Some(&"a".repeat(64)))],
        vec![edge("c0", "m0", None)],
        vec![token_row("c0", 0)],
        vec![],
    );
    let projection = parse_input(&bytes).unwrap();
    assert_eq!(projection.tokens.len(), 1);
    let document = super::render::render_json(&projection);
    let device = library_component(&document, "p11scope:token:0");
    assert_eq!(device["type"], "device");
    assert_eq!(device["name"], "TokenMfr Model-X");
    let properties = device["properties"].as_array().expect("properties");
    let prop = |name: &str| {
        properties
            .iter()
            .find(|property| property["name"] == name)
            .unwrap_or_else(|| panic!("property {name}"))
            .get("value")
            .expect("value")
            .clone()
    };
    assert_eq!(prop("p11scope:hardware-version"), "2.6");
    assert_eq!(prop("p11scope:firmware-version"), "2.7");
    assert_eq!(prop("p11scope:token-flags"), "6");
    assert_eq!(prop("p11scope:pin-min-len"), "4");
    assert_eq!(prop("p11scope:pin-max-len"), "255");
    assert_eq!(prop("p11scope:slot"), "0");
    let dependencies = document["dependencies"].as_array().expect("dependencies");
    assert!(
        dependencies.iter().any(|dependency| {
            dependency["ref"] == "p11scope:token:0"
                && dependency["dependsOn"]
                    .as_array()
                    .expect("dependsOn")
                    .contains(&json!("p11scope:module:0"))
        }),
        "device links its library, got: {dependencies:?}"
    );
}

#[test]
fn cbom_token_devices_dedup_per_module_slot_identity() {
    // Same (module, slot, token identity) from two callers projects
    // one device; a conflicting identity on the same slot keeps its
    // own device (slot ids are per-process).
    let mut conflict = token_row("c2", 0);
    conflict["model"] = json!("Model-Y");
    let bytes = inventory_document_with_info(
        vec![
            caller("c0", Some("/bin/driver")),
            caller("c1", Some("/bin/other")),
            caller("c2", Some("/bin/third")),
        ],
        vec![module_with_info("m0", "/lib/p.so", Some(&"a".repeat(64)))],
        vec![
            edge("c0", "m0", None),
            edge("c1", "m0", None),
            edge("c2", "m0", None),
        ],
        vec![
            token_row("c0", 0),
            token_row("c1", 0),
            conflict,
            token_row("c0", 1),
        ],
        vec![],
    );
    let projection = parse_input(&bytes).unwrap();
    assert_eq!(projection.tokens.len(), 3);
    let mut names: Vec<(&str, u64)> = projection
        .tokens
        .iter()
        .map(|token| (token.name.as_str(), token.slot))
        .collect();
    names.sort_unstable();
    assert_eq!(
        names,
        vec![
            ("TokenMfr Model-X", 0),
            ("TokenMfr Model-X", 1),
            ("TokenMfr Model-Y", 0),
        ]
    );
    let mut refs: Vec<&str> = projection
        .tokens
        .iter()
        .map(|token| token.bom_ref.as_str())
        .collect();
    refs.sort_unstable();
    refs.dedup();
    assert_eq!(refs.len(), 3, "one bom-ref per device");
}

#[test]
fn cbom_never_emits_serial_keys() {
    let bytes = inventory_document_with_info(
        vec![caller("c0", Some("/bin/driver"))],
        vec![module_with_info("m0", "/lib/p.so", Some(&"a".repeat(64)))],
        vec![edge(
            "c0",
            "m0",
            Some(vec![mechanism_row(
                1082,
                Some("CKM_SHA256_RSA_PKCS"),
                &["sign"],
                4,
            )]),
        )],
        vec![token_row("c0", 0)],
        vec![mechanism_limit_row("c0", 0, 1082)],
    );
    let projection = parse_input(&bytes).unwrap();
    let document = super::render::render_json(&projection);
    let mut keys = Vec::new();
    walk_keys(&document, &mut keys);
    for key in &keys {
        let lowered = key.to_lowercase();
        for forbidden in ["serial", "label", "utctime"] {
            assert!(
                !lowered.contains(forbidden),
                "excluded key {key:?} in CBOM output"
            );
        }
    }
    let serialized = serde_json::to_string(&document).expect("serialize");
    assert!(!serialized.to_lowercase().contains("serial"));
}

#[test]
fn cbom_single_reporter_limits_are_plain() {
    let bytes = inventory_document_with_info(
        vec![caller("c0", Some("/bin/driver"))],
        vec![module("m0", "/lib/p.so", Some(&"a".repeat(64)))],
        vec![edge(
            "c0",
            "m0",
            Some(vec![mechanism_row(
                1082,
                Some("CKM_SHA256_RSA_PKCS"),
                &["sign"],
                4,
            )]),
        )],
        vec![],
        vec![mechanism_limit_row("c0", 0, 1082)],
    );
    let projection = parse_input(&bytes).unwrap();
    assert_eq!(projection.mechanisms.len(), 1);
    let document = super::render::render_json(&projection);
    let algorithm = library_component(&document, "p11scope:mechanism:0x43a");
    let properties = algorithm["properties"].as_array().expect("properties");
    let values: Vec<(&str, &str)> = properties
        .iter()
        .map(|property| {
            (
                property["name"].as_str().expect("name"),
                property["value"].as_str().expect("value"),
            )
        })
        .collect();
    assert!(values.contains(&("p11scope:min-key-size", "1024")));
    assert!(values.contains(&("p11scope:max-key-size", "4096")));
    assert!(values.contains(&("p11scope:mechanism-flags", "1")));
    assert!(values.contains(&("p11scope:mechanism-hw", "true")));
    assert!(
        !values
            .iter()
            .any(|(name, _)| name.contains("slot-limits-truncated"))
    );
    assert!(
        algorithm["description"]
            .as_str()
            .expect("description")
            .ends_with("; provider key-size limits in properties.")
    );
}

#[test]
fn cbom_multi_reporter_limits_are_suffixed() {
    let bytes = inventory_document_with_info(
        vec![
            caller("c0", Some("/bin/driver")),
            caller("c1", Some("/bin/other")),
        ],
        vec![module("m0", "/lib/p.so", Some(&"a".repeat(64)))],
        vec![edge(
            "c0",
            "m0",
            Some(vec![mechanism_row(
                1082,
                Some("CKM_SHA256_RSA_PKCS"),
                &["sign"],
                4,
            )]),
        )],
        vec![],
        vec![
            mechanism_limit_row("c0", 0, 1082),
            mechanism_limit_row("c1", 1, 1082),
        ],
    );
    let projection = parse_input(&bytes).unwrap();
    let document = super::render::render_json(&projection);
    let algorithm = library_component(&document, "p11scope:mechanism:0x43a");
    let properties = algorithm["properties"].as_array().expect("properties");
    let names: Vec<&str> = properties
        .iter()
        .map(|property| property["name"].as_str().expect("name"))
        .collect();
    assert!(names.contains(&"p11scope:slot-0:min-key-size"));
    assert!(names.contains(&"p11scope:slot-1:min-key-size"));
    assert!(!names.contains(&"p11scope:min-key-size"));
    assert!(!names.contains(&"p11scope:slot-limits-truncated"));
}

#[test]
fn cbom_limit_reporters_truncate_on_collision_and_cap() {
    // Two reporters sharing a slot id: no merge, truncation flag.
    let bytes = inventory_document_with_info(
        vec![
            caller("c0", Some("/bin/driver")),
            caller("c1", Some("/bin/other")),
        ],
        vec![module("m0", "/lib/p.so", Some(&"a".repeat(64)))],
        vec![edge(
            "c0",
            "m0",
            Some(vec![mechanism_row(
                1082,
                Some("CKM_SHA256_RSA_PKCS"),
                &["sign"],
                4,
            )]),
        )],
        vec![],
        vec![
            mechanism_limit_row("c0", 0, 1082),
            mechanism_limit_row("c1", 0, 1082),
        ],
    );
    let projection = parse_input(&bytes).unwrap();
    let document = super::render::render_json(&projection);
    let algorithm = library_component(&document, "p11scope:mechanism:0x43a");
    let properties = algorithm["properties"].as_array().expect("properties");
    let truncated = properties
        .iter()
        .find(|property| property["name"] == "p11scope:slot-limits-truncated")
        .expect("truncation flag")
        .get("value")
        .expect("value");
    assert_eq!(truncated, "true");

    // Seventeen reporters: sixteen report, truncation flag.
    let mut callers = Vec::new();
    let mut rows = Vec::new();
    for index in 0..17u64 {
        let id = format!("c{index}");
        callers.push(caller(&id, Some(&format!("/bin/app{index}"))));
        rows.push(mechanism_limit_row(&id, index, 1082));
    }
    let bytes = inventory_document_with_info(
        callers,
        vec![module("m0", "/lib/p.so", Some(&"a".repeat(64)))],
        vec![edge(
            "c0",
            "m0",
            Some(vec![mechanism_row(
                1082,
                Some("CKM_SHA256_RSA_PKCS"),
                &["sign"],
                4,
            )]),
        )],
        vec![],
        rows,
    );
    let projection = parse_input(&bytes).unwrap();
    let document = super::render::render_json(&projection);
    let algorithm = library_component(&document, "p11scope:mechanism:0x43a");
    let properties = algorithm["properties"].as_array().expect("properties");
    let names: Vec<&str> = properties
        .iter()
        .map(|property| property["name"].as_str().expect("name"))
        .collect();
    assert!(names.contains(&"p11scope:slot-15:min-key-size"));
    assert!(!names.contains(&"p11scope:slot-16:min-key-size"));
    assert!(names.contains(&"p11scope:slot-limits-truncated"));
}

#[test]
fn cbom_limit_only_mechanism_mints_algorithm_component() {
    let bytes = inventory_document_with_info(
        vec![caller("c0", Some("/bin/driver"))],
        vec![module("m0", "/lib/p.so", Some(&"a".repeat(64)))],
        vec![edge("c0", "m0", None)],
        vec![],
        vec![mechanism_limit_row("c0", 0, 4231)],
    );
    let projection = parse_input(&bytes).unwrap();
    assert_eq!(projection.mechanisms.len(), 1);
    assert_eq!(projection.mechanisms[0].id, 4231);
    assert_eq!(projection.unknowns.mechanisms_unnamed, 0);
    assert_eq!(projection.unknowns.mechanisms_unknown_primitive, 0);
    let document = super::render::render_json(&projection);
    let algorithm = library_component(&document, "p11scope:mechanism:0x1087");
    assert_eq!(algorithm["name"], "CKM_AES_GCM");
    let properties = algorithm["properties"].as_array().expect("properties");
    assert!(
        properties
            .iter()
            .any(|property| property["name"] == "p11scope:min-key-size")
    );
}

/// A limit-only component names provider-reported support
/// truthfully: the registered mechanism name (so classification
/// works), a description that says no use was observed, and the
/// `p11scope:limit_only` marker — while a mechanism with observed
/// use keeps the observed-operations description.
#[test]
fn cbom_limit_only_mechanism_names_support_truthfully() {
    let bytes = inventory_document_with_info(
        vec![caller("c0", Some("/bin/driver"))],
        vec![module("m0", "/lib/p.so", Some(&"a".repeat(64)))],
        vec![edge(
            "c0",
            "m0",
            Some(vec![mechanism_row(
                1082,
                Some("CKM_SHA256_RSA_PKCS"),
                &["sign"],
                4,
            )]),
        )],
        vec![],
        vec![
            mechanism_limit_row("c0", 0, 4231),
            mechanism_limit_row("c0", 0, 1082),
        ],
    );
    let projection = parse_input(&bytes).unwrap();
    let limit_only = projection
        .mechanisms
        .iter()
        .find(|mechanism| mechanism.id == 4231)
        .expect("the limit-only mechanism");
    assert!(limit_only.limit_only);
    assert_eq!(limit_only.name.as_deref(), Some("CKM_AES_GCM"));
    let document = super::render::render_json(&projection);
    let algorithm = library_component(&document, "p11scope:mechanism:0x1087");
    assert_eq!(algorithm["name"], "CKM_AES_GCM");
    assert_eq!(
        algorithm["description"],
        "Mechanism reported by the provider (C_GetMechanismInfo); no use observed."
    );
    assert_eq!(
        algorithm["cryptoProperties"]["algorithmProperties"]["primitive"],
        "ae"
    );
    let properties = algorithm["properties"].as_array().expect("properties");
    assert!(
        properties.iter().any(
            |property| property["name"] == "p11scope:limit_only" && property["value"] == "true"
        ),
        "the limit-only marker, got: {properties:?}"
    );
    let used = library_component(&document, "p11scope:mechanism:0x43a");
    assert_eq!(
        used["description"],
        "Mechanism observed initializing operations; carries no key size, curve or parameters; provider key-size limits in properties."
    );
    let properties = used["properties"].as_array().expect("properties");
    assert!(
        properties
            .iter()
            .all(|property| property["name"] != "p11scope:limit_only"),
        "a used mechanism carries no limit-only marker, got: {properties:?}"
    );
}

/// Limit-only MAC mechanisms classify as message authentication,
/// never block ciphers: the AES MAC spellings and their legacy
/// siblings (here DES) reach the MAC rule before the block-cipher
/// family fallback — with the support marker, zero calls and no
/// observed functions.
#[test]
fn cbom_limit_only_mac_mechanisms_classify_mac() {
    let bytes = inventory_document_with_info(
        vec![caller("c0", Some("/bin/driver"))],
        vec![module("m0", "/lib/p.so", Some(&"a".repeat(64)))],
        vec![edge("c0", "m0", None)],
        vec![],
        vec![
            mechanism_limit_row("c0", 0, 0x1083),
            mechanism_limit_row("c0", 0, 0x1084),
            mechanism_limit_row("c0", 0, 0x123),
        ],
    );
    let projection = parse_input(&bytes).unwrap();
    assert_eq!(projection.unknowns.mechanisms_unknown_primitive, 0);
    let document = super::render::render_json(&projection);
    for (id, name) in [
        (0x1083, "CKM_AES_MAC"),
        (0x1084, "CKM_AES_MAC_GENERAL"),
        (0x123, "CKM_DES_MAC"),
    ] {
        let algorithm = library_component(&document, &format!("p11scope:mechanism:0x{id:x}"));
        assert_eq!(
            algorithm["name"], name,
            "0x{id:x} keeps its registered name"
        );
        assert_eq!(
            algorithm["description"],
            "Mechanism reported by the provider (C_GetMechanismInfo); no use observed."
        );
        assert_eq!(
            algorithm["cryptoProperties"]["algorithmProperties"]["primitive"], "mac",
            "0x{id:x} classifies as a MAC"
        );
        assert!(
            algorithm["cryptoProperties"]["algorithmProperties"]
                .get("cryptoFunctions")
                .is_none(),
            "no observed functions on 0x{id:x}"
        );
        let properties = algorithm["properties"].as_array().expect("properties");
        let value = |key: &str| {
            properties
                .iter()
                .find(|property| property["name"] == key)
                .and_then(|property| property["value"].as_str())
        };
        assert_eq!(value("p11scope:limit_only"), Some("true"));
        assert_eq!(value("p11scope:calls"), Some("0"));
        assert_eq!(value("p11scope:functions"), Some(""));
    }
}
