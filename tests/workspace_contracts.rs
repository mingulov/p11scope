//! SPDX-License-Identifier: GPL-3.0-or-later
//! SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
//! Workspace contracts for v0.7.3 (scaffolding; M0.5 extends them).
//!
//! Each test pins one table under `architecture/` against the tree it
//! describes: the crate table against the manifests, the rename map against
//! its schema and bijection rule, the check configs against CI and the
//! feature table, the retired paths against their schema, and the size
//! ratchet against current file sizes. TOML and JSON go through the
//! well-known `toml` and `serde_json` crates (duplicate keys refused).

use std::collections::{BTreeMap, BTreeSet};
use std::path::Path;

/// One `[[table]]` block: table name plus its string/integer/boolean fields.
#[derive(Debug)]
struct TomlBlock {
    table: String,
    fields: BTreeMap<String, String>,
}

/// Scaffolding tables via the `toml` crate: root scalars plus `[[table]]`
/// arrays of scalar-only tables. Anything else (nested tables, inline
/// arrays, dates) is refused; duplicate keys fail inside the parser.
fn parse_toml_doc(text: &str, path: &str) -> Vec<TomlBlock> {
    let doc: toml::Table = text
        .parse()
        .unwrap_or_else(|error| panic!("{path}: invalid TOML: {error}"));
    fn scalar_fields(table: &toml::Table, path: &str, what: &str) -> BTreeMap<String, String> {
        let mut fields = BTreeMap::new();
        for (key, value) in table {
            let decoded = match value {
                toml::Value::String(text) => text.clone(),
                toml::Value::Integer(number) => number.to_string(),
                toml::Value::Boolean(flag) => flag.to_string(),
                _ => panic!("{path}: {what} key {key:?} is not a scalar"),
            };
            fields.insert(key.clone(), decoded);
        }
        fields
    }
    let mut blocks = Vec::new();
    let mut root = BTreeMap::new();
    let mut arrays: BTreeMap<&String, &Vec<toml::Value>> = BTreeMap::new();
    for (key, value) in &doc {
        match value {
            toml::Value::Array(items) => {
                arrays.insert(key, items);
            }
            scalar => {
                let mut single = toml::Table::new();
                single.insert(key.clone(), scalar.clone());
                root.extend(scalar_fields(&single, path, "root"));
            }
        }
    }
    blocks.push(TomlBlock {
        table: String::new(),
        fields: root,
    });
    for (table, items) in arrays {
        for item in items {
            let inner = item
                .as_table()
                .unwrap_or_else(|| panic!("{path}: [[{table}]] holds a non-table entry"));
            blocks.push(TomlBlock {
                table: table.clone(),
                fields: scalar_fields(inner, path, &format!("[[{table}]]")),
            });
        }
    }
    blocks
}

fn read_toml(path: &str) -> Vec<TomlBlock> {
    let text = std::fs::read_to_string(path).unwrap_or_else(|error| panic!("read {path}: {error}"));
    parse_toml_doc(&text, path)
}

fn check_schema(blocks: &[TomlBlock], path: &str, want: &str) {
    let root = &blocks[0];
    assert!(
        root.table.is_empty(),
        "{path}: first block must be the root table"
    );
    let schema = root
        .fields
        .get("schema")
        .unwrap_or_else(|| panic!("{path}: missing root `schema` key"));
    assert_eq!(schema, want, "{path}: wrong schema");
}

/// A JSON object that refuses duplicate keys (serde_json::Value would
/// silently keep the last). Used for every dynamic map this file reads.
struct StrictMap<V>(BTreeMap<String, V>);

impl<'de, V: serde::Deserialize<'de>> serde::Deserialize<'de> for StrictMap<V> {
    fn deserialize<D: serde::Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        struct StrictVisitor<V>(std::marker::PhantomData<V>);
        impl<'de, V: serde::Deserialize<'de>> serde::de::Visitor<'de> for StrictVisitor<V> {
            type Value = BTreeMap<String, V>;
            fn expecting(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
                f.write_str("an object with unique keys")
            }
            fn visit_map<A: serde::de::MapAccess<'de>>(
                self,
                mut access: A,
            ) -> Result<BTreeMap<String, V>, A::Error> {
                let mut map = BTreeMap::new();
                while let Some((key, value)) = access.next_entry::<String, V>()? {
                    if map.insert(key.clone(), value).is_some() {
                        return Err(serde::de::Error::custom(format!("duplicate key {key:?}")));
                    }
                }
                Ok(map)
            }
        }
        deserializer
            .deserialize_map(StrictVisitor(std::marker::PhantomData))
            .map(StrictMap)
    }
}

/// One ledger rename row (all four fields required).
#[derive(serde::Deserialize)]
struct RenameRow {
    target: String,
    old_name: String,
    new_target: String,
    new_name: String,
}

/// The shared rename map. Mover tables are checked as objects only;
/// their contents are the mover's. A draft top-level "renames" dict is
/// refused loudly instead of silently ignored.
#[derive(serde::Deserialize)]
struct RenameDoc {
    schema: String,
    #[serde(default)]
    ledger_renames: Vec<RenameRow>,
    #[serde(default)]
    files: Option<StrictMap<serde_json::Value>>,
    #[serde(default)]
    modules: Option<StrictMap<serde_json::Value>>,
    #[serde(default)]
    tests: Option<StrictMap<serde_json::Value>>,
    #[serde(default)]
    renames: Option<serde::de::IgnoredAny>,
}

/// One ledger rename row: (target, old_name, new_target, new_name).
type RenameRow4 = (String, String, String, String);

/// Mover-table entry counts: (files, modules, tests).
type MoverCounts = (usize, usize, usize);

/// Ledger rename rows plus mover-table entry counts.
fn parse_rename_map(text: &str, path: &str) -> (Vec<RenameRow4>, MoverCounts) {
    let doc: RenameDoc = serde_json::from_str(text)
        .unwrap_or_else(|error| panic!("{path}: invalid rename map JSON: {error}"));
    assert_eq!(
        doc.schema.as_str(),
        "p11scope-rename-map/1",
        "{path}: wrong or missing schema"
    );
    assert!(
        doc.renames.is_none(),
        "{path}: top-level 'renames' was removed; use 'ledger_renames' rows"
    );
    for (index, row) in doc.ledger_renames.iter().enumerate() {
        assert!(
            !row.target.is_empty()
                && !row.old_name.is_empty()
                && !row.new_target.is_empty()
                && !row.new_name.is_empty(),
            "{path}: ledger_renames row {index} has an empty field"
        );
    }
    let counts = (
        doc.files.as_ref().map(|table| table.0.len()).unwrap_or(0),
        doc.modules.as_ref().map(|table| table.0.len()).unwrap_or(0),
        doc.tests.as_ref().map(|table| table.0.len()).unwrap_or(0),
    );
    let rows = doc
        .ledger_renames
        .into_iter()
        .map(|row| (row.target, row.old_name, row.new_target, row.new_name))
        .collect();
    (rows, counts)
}
fn read_manifest(path: &str) -> toml::Table {
    let text = std::fs::read_to_string(path).unwrap_or_else(|error| panic!("read {path}: {error}"));
    text.parse()
        .unwrap_or_else(|error| panic!("{path}: invalid TOML: {error}"))
}

fn manifest_table<'a>(doc: &'a toml::Table, path: &str, key: &str) -> &'a toml::Table {
    doc.get(key)
        .and_then(|value| value.as_table())
        .unwrap_or_else(|| panic!("{path}: no [{key}] table"))
}

/// Feature names under `[features]` in a Cargo.toml (keys only).
fn cargo_features(path: &str) -> BTreeSet<String> {
    let doc = read_manifest(path);
    let features = manifest_table(&doc, path, "features");
    assert!(!features.is_empty(), "{path}: no [features] entries found");
    features.keys().cloned().collect()
}

/// Member paths under `[workspace] members = [...]` in a Cargo.toml.
fn cargo_workspace_members(path: &str) -> Vec<String> {
    let doc = read_manifest(path);
    let workspace = manifest_table(&doc, path, "workspace");
    let members = workspace
        .get("members")
        .and_then(|value| value.as_array())
        .unwrap_or_else(|| panic!("{path}: no [workspace] members list"));
    let members: Vec<String> = members
        .iter()
        .map(|value| {
            value
                .as_str()
                .unwrap_or_else(|| panic!("{path}: non-string member"))
                .to_owned()
        })
        .collect();
    assert!(!members.is_empty(), "{path}: no workspace members found");
    members
}

/// (name, license, publish) under `[package]` in a Cargo.toml.
fn cargo_package_identity(path: &str) -> (String, String, bool) {
    let doc = read_manifest(path);
    let package = manifest_table(&doc, path, "package");
    let string_field = |key: &str| {
        package
            .get(key)
            .and_then(|value| value.as_str())
            .unwrap_or_else(|| panic!("{path}: no [package] {key}"))
            .to_owned()
    };
    let publish = package
        .get("publish")
        .and_then(|value| value.as_bool())
        .unwrap_or_else(|| panic!("{path}: no [package] publish"));
    (string_field("name"), string_field("license"), publish)
}

/// Cargo arguments after `cargo +"..."` on `- run:` lines of a workflow.
/// A pinned-line extractor, not a YAML parser: it reads only the named
/// line range and refuses any line that is not exactly a pinned run.
fn workflow_cargo_commands(path: &str, first: usize, last: usize) -> Vec<String> {
    let text = std::fs::read_to_string(path).unwrap_or_else(|error| panic!("read {path}: {error}"));
    let mut commands = Vec::new();
    for (lineno, line) in text.lines().enumerate() {
        let lineno = lineno + 1;
        if lineno < first || lineno > last {
            continue;
        }
        let trimmed = line.trim();
        let Some(rest) = trimmed.strip_prefix("- run:") else {
            continue;
        };
        let rest = rest.trim();
        let marker = "cargo +\"$(cat .release-rust-version)\" ";
        let Some(args) = rest.strip_prefix(marker) else {
            panic!("{path}:{lineno}: not a pinned cargo run: {rest:?}")
        };
        commands.push(args.to_owned());
    }
    assert!(
        !commands.is_empty(),
        "{path}:{first}-{last}: no cargo runs found"
    );
    commands
}

#[test]
fn crates_table_matches_cargo_manifests() {
    let blocks = read_toml("architecture/crates.toml");
    check_schema(&blocks, "architecture/crates.toml", "p11scope-crates/1");
    let crates: Vec<&TomlBlock> = blocks
        .iter()
        .filter(|block| block.table == "crate")
        .collect();
    assert!(
        !crates.is_empty(),
        "architecture/crates.toml lists no crates"
    );
    let mut seen_paths = BTreeSet::new();
    for krate in &crates {
        let name = krate
            .fields
            .get("name")
            .unwrap_or_else(|| panic!("crate row without a name: {krate:?}"));
        let dir = krate
            .fields
            .get("path")
            .unwrap_or_else(|| panic!("crate {name} without a path"));
        let manifest = if dir == "." {
            "Cargo.toml".to_owned()
        } else {
            format!("{dir}/Cargo.toml")
        };
        assert!(
            seen_paths.insert(manifest.clone()),
            "duplicate crate path: {manifest}"
        );
        let (real_name, real_license, real_publish) = cargo_package_identity(&manifest);
        assert_eq!(&real_name, name, "{manifest}: name drift");
        assert_eq!(
            krate.fields.get("license").map(String::as_str),
            Some(real_license.as_str()),
            "{manifest}: license drift"
        );
        let want_publish = if real_publish { "true" } else { "false" };
        assert_eq!(
            krate.fields.get("publish").map(String::as_str),
            Some(want_publish),
            "{manifest}: publish drift"
        );
    }
    let members = cargo_workspace_members("Cargo.toml");
    for member in &members {
        let manifest = format!("{member}/Cargo.toml");
        assert!(
            seen_paths.contains(&manifest),
            "workspace member {member} missing from architecture/crates.toml"
        );
    }
    assert!(
        seen_paths.contains("Cargo.toml"),
        "root package missing from architecture/crates.toml"
    );
}

#[test]
fn rename_map_is_valid() {
    let path = "architecture/rename-map.json";
    let text = std::fs::read_to_string(path).unwrap_or_else(|error| panic!("read {path}: {error}"));
    let (rows, (files, modules, tests)) = parse_rename_map(&text, path);
    eprintln!(
        "rename map: {} ledger rows; mover tables files={files} modules={modules} tests={tests}",
        rows.len()
    );
    let olds: BTreeSet<(&str, &str)> = rows
        .iter()
        .map(|row| (row.0.as_str(), row.1.as_str()))
        .collect();
    assert_eq!(
        olds.len(),
        rows.len(),
        "{path}: two rows share one old identity (not a bijection)"
    );
    let news: BTreeSet<(&str, &str)> = rows
        .iter()
        .map(|row| (row.2.as_str(), row.3.as_str()))
        .collect();
    assert_eq!(
        news.len(),
        rows.len(),
        "{path}: two rows share one new identity (not a bijection)"
    );
}

#[test]
fn check_configs_cover_ci_and_features() {
    let path = "architecture/check-configs.toml";
    let blocks = read_toml(path);
    check_schema(&blocks, path, "p11scope-check-configs/1");
    let configs: Vec<&TomlBlock> = blocks
        .iter()
        .filter(|block| block.table == "config")
        .collect();
    assert!(!configs.is_empty(), "{path} lists no configs");
    let commands: BTreeSet<&str> = configs
        .iter()
        .map(|config| {
            config
                .fields
                .get("command")
                .map(String::as_str)
                .unwrap_or_else(|| panic!("config without a command: {config:?}"))
        })
        .collect();
    for want in workflow_cargo_commands(".github/workflows/ci.yml", 284, 296) {
        assert!(
            commands.contains(want.as_str()),
            "{path} misses the ci.yml command: {want:?}"
        );
    }
    // Exact feature table: one pinned (name, feature, command) row per
    // feature in the root manifest. A command that names a feature but
    // does not enable it fails here.
    let features = cargo_features("Cargo.toml");
    let mut actual: Vec<(String, String, String)> = configs
        .iter()
        .filter(|config| config.fields.contains_key("feature"))
        .map(|config| {
            (
                config
                    .fields
                    .get("name")
                    .cloned()
                    .unwrap_or_else(|| panic!("feature config without a name")),
                config.fields["feature"].clone(),
                config
                    .fields
                    .get("command")
                    .cloned()
                    .unwrap_or_else(|| panic!("feature config without a command")),
            )
        })
        .collect();
    actual.sort();
    let mut expected: Vec<(String, String, String)> = features
        .iter()
        .map(|feature| {
            let command = if feature == "default" {
                "check --locked --offline --workspace --all-targets".to_owned()
            } else if feature == "stub-object-attributes" {
                "check --locked --offline --workspace --all-targets --no-default-features --features stub-object-attributes"
                    .to_owned()
            } else {
                format!("check --locked --offline --workspace --all-targets --features {feature}")
            };
            (format!("feature-{feature}"), feature.clone(), command)
        })
        .collect();
    expected.sort();
    assert_eq!(
        actual, expected,
        "{path}: feature configs do not match the pinned table"
    );
}

#[test]
fn retired_paths_is_valid() {
    let path = "architecture/retired-paths.toml";
    let blocks = read_toml(path);
    check_schema(&blocks, path, "p11scope-retired-paths/1");
    for block in &blocks {
        if block.table.is_empty() {
            continue;
        }
        assert_eq!(
            block.table.as_str(),
            "retired",
            "{path}: unexpected table [[{}]]",
            block.table
        );
        assert!(
            block.fields.contains_key("old_path"),
            "{path}: retired row without old_path"
        );
        assert!(
            block.fields.contains_key("new_path"),
            "{path}: retired row without new_path"
        );
    }
}

#[test]
fn size_ratchet_holds() {
    let path = "architecture/size-ratchet.toml";
    let blocks = read_toml(path);
    check_schema(&blocks, path, "p11scope-size-ratchet/1");
    let files: Vec<&TomlBlock> = blocks
        .iter()
        .filter(|block| block.table == "file")
        .collect();
    assert!(!files.is_empty(), "{path} lists no files");
    for file in &files {
        let rel = file
            .fields
            .get("path")
            .unwrap_or_else(|| panic!("size row without a path: {file:?}"));
        let max: usize = file
            .fields
            .get("max_lines")
            .unwrap_or_else(|| panic!("size row for {rel} without max_lines"))
            .parse()
            .unwrap_or_else(|_| panic!("bad max_lines for {rel}"));
        let text =
            std::fs::read_to_string(rel).unwrap_or_else(|error| panic!("read {rel}: {error}"));
        let lines = text.lines().count();
        assert!(lines <= max, "{rel} grew to {lines} lines (ceiling {max})");
    }
}

#[test]
fn recipes_directory_exists() {
    assert!(
        Path::new("architecture/recipes").is_dir(),
        "architecture/recipes/ is missing"
    );
}

#[test]
#[should_panic(expected = "invalid TOML")]
fn scaffolding_toml_duplicate_key_reds() {
    parse_toml_doc("schema = \"x\"\nschema = \"y\"\n", "fixture");
}

#[test]
#[should_panic(expected = "duplicate field")]
fn rename_map_duplicate_key_reds() {
    parse_rename_map(
        r#"{"schema": "p11scope-rename-map/1", "ledger_renames": [],
            "ledger_renames": []}"#,
        "fixture",
    );
}
