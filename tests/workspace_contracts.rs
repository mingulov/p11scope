//! SPDX-License-Identifier: GPL-3.0-or-later
//! SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
//! Workspace contracts for v0.7.3 (scaffolding; M0.5 extends them).
//!
//! Each test pins one table under `architecture/` against the tree it
//! describes: the crate table against the manifests, the rename map against
//! its schema and bijection rule, the check configs against CI and the
//! feature table, the retired paths against their schema, and the size
//! ratchet against current file sizes. TOML and JSON are read by minimal
//! strict readers below (no new dependencies); M0.5 may replace them with
//! `toml`/`serde_json` through the integrator.

use std::collections::{BTreeMap, BTreeSet};
use std::path::Path;

/// One `[[table]]` block: table name plus its string/integer/boolean fields.
#[derive(Debug)]
struct TomlBlock {
    table: String,
    fields: BTreeMap<String, String>,
}

/// Minimal strict TOML reader for the scaffolding schemas only.
///
/// Accepts: blank lines, `#` comments, `schema = "..."`, `[[table]]`
/// headers, and `key = "string"` / `key = 123` / `key = true|false` lines.
/// Anything else (arrays, inline tables, dotted keys, escapes) is refused.
fn parse_scaffolding_toml(text: &str, path: &str) -> Vec<TomlBlock> {
    let mut blocks = vec![TomlBlock {
        table: String::new(),
        fields: BTreeMap::new(),
    }];
    for (lineno, raw) in text.lines().enumerate() {
        let lineno = lineno + 1;
        let line = raw.trim();
        if line.is_empty() || line.starts_with('#') {
            continue;
        }
        if line.starts_with("[[") && line.ends_with("]]") {
            let table = line[2..line.len() - 2].trim().to_owned();
            assert!(!table.is_empty(), "{path}:{lineno}: empty table header");
            blocks.push(TomlBlock {
                table,
                fields: BTreeMap::new(),
            });
            continue;
        }
        let (key, value) = line
            .split_once('=')
            .unwrap_or_else(|| panic!("{path}:{lineno}: not a key = value line: {raw:?}"));
        let key = key.trim().to_owned();
        assert!(
            !key.is_empty()
                && key
                    .bytes()
                    .all(|byte| byte.is_ascii_alphanumeric() || byte == b'_' || byte == b'-'),
            "{path}:{lineno}: bad key: {key:?}"
        );
        let value = value.trim();
        let decoded = if value.starts_with('"') {
            assert!(
                value.len() >= 2 && value.ends_with('"'),
                "{path}:{lineno}: unterminated string for {key:?}"
            );
            let inner = &value[1..value.len() - 1];
            assert!(
                !inner.contains(['"', '\\']),
                "{path}:{lineno}: escapes not allowed in {key:?}"
            );
            inner.to_owned()
        } else if value == "true"
            || value == "false"
            || (!value.is_empty() && value.bytes().all(|byte| byte.is_ascii_digit()))
        {
            value.to_owned()
        } else {
            panic!("{path}:{lineno}: unsupported value for {key:?}: {value:?}")
        };
        let current = blocks.last_mut().expect("at least the root block");
        assert!(
            current.fields.insert(key.clone(), decoded).is_none(),
            "{path}:{lineno}: duplicate key {key:?}"
        );
    }
    blocks
}

fn read_toml(path: &str) -> Vec<TomlBlock> {
    let text = std::fs::read_to_string(path).unwrap_or_else(|error| panic!("read {path}: {error}"));
    parse_scaffolding_toml(&text, path)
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

/// Minimal strict JSON reader for `architecture/rename-map.json`.
///
/// Accepts an object with a string "schema", an object "renames" mapping
/// strings to strings, and any other keys (ignored: the mover may add file
/// renames). Returns the renames. Refuses trailing data, duplicate keys
/// and malformed escapes.
/// Ledger rename rows: (target, old_name, new_target, new_name).
fn parse_rename_map(text: &str, path: &str) -> Vec<(String, String, String, String)> {
    let bytes = text.as_bytes();
    let mut pos = 0;
    let skip_ws = |pos: &mut usize| {
        while *pos < bytes.len() && matches!(bytes[*pos], b' ' | b'\t' | b'\n' | b'\r') {
            *pos += 1;
        }
    };
    let parse_string = |pos: &mut usize| -> String {
        assert_eq!(
            bytes.get(*pos),
            Some(&b'"'),
            "{path}: expected string at byte {pos}"
        );
        *pos += 1;
        let mut out = String::new();
        loop {
            let byte = *bytes
                .get(*pos)
                .unwrap_or_else(|| panic!("{path}: unterminated string"));
            *pos += 1;
            match byte {
                b'"' => break,
                b'\\' => {
                    let esc = *bytes
                        .get(*pos)
                        .unwrap_or_else(|| panic!("{path}: truncated escape"));
                    *pos += 1;
                    match esc {
                        b'"' => out.push('"'),
                        b'\\' => out.push('\\'),
                        b'/' => out.push('/'),
                        b'b' => out.push('\u{0008}'),
                        b'f' => out.push('\u{000C}'),
                        b'n' => out.push('\n'),
                        b'r' => out.push('\r'),
                        b't' => out.push('\t'),
                        b'u' => {
                            assert!(*pos + 4 <= bytes.len(), "{path}: truncated \\u escape");
                            let digits = std::str::from_utf8(&bytes[*pos..*pos + 4])
                                .unwrap_or_else(|_| panic!("{path}: bad \\u escape"));
                            let code = u32::from_str_radix(digits, 16)
                                .unwrap_or_else(|_| panic!("{path}: bad \\u escape"));
                            let ch = char::from_u32(code)
                                .unwrap_or_else(|| panic!("{path}: bad \\u escape"));
                            out.push(ch);
                            *pos += 4;
                        }
                        _ => panic!("{path}: bad escape \\{esc}"),
                    }
                }
                0x20.. => out.push(byte as char),
                _ => panic!("{path}: control byte in string"),
            }
        }
        out
    };
    skip_ws(&mut pos);
    assert_eq!(
        bytes.get(pos),
        Some(&b'{'),
        "{path}: top level must be an object"
    );
    pos += 1;
    let mut schema: Option<String> = None;
    let mut ledger_renames: Option<Vec<(String, String, String, String)>> = None;
    let mut seen_keys = BTreeSet::new();
    loop {
        skip_ws(&mut pos);
        if bytes.get(pos) == Some(&b'}') {
            pos += 1;
            break;
        }
        if !seen_keys.is_empty() {
            assert_eq!(
                bytes.get(pos),
                Some(&b','),
                "{path}: expected ',' at byte {pos}"
            );
            pos += 1;
            skip_ws(&mut pos);
        }
        let key = parse_string(&mut pos);
        assert!(
            seen_keys.insert(key.clone()),
            "{path}: duplicate key {key:?}"
        );
        skip_ws(&mut pos);
        assert_eq!(
            bytes.get(pos),
            Some(&b':'),
            "{path}: expected ':' after key {key:?}"
        );
        pos += 1;
        skip_ws(&mut pos);
        if key == "schema" {
            schema = Some(parse_string(&mut pos));
        } else if key == "ledger_renames" {
            assert_eq!(
                bytes.get(pos),
                Some(&b'['),
                "{path}: \"ledger_renames\" must be a list"
            );
            pos += 1;
            let mut rows = Vec::new();
            loop {
                skip_ws(&mut pos);
                if bytes.get(pos) == Some(&b']') {
                    pos += 1;
                    break;
                }
                if !rows.is_empty() {
                    assert_eq!(
                        bytes.get(pos),
                        Some(&b','),
                        "{path}: expected ',' in ledger_renames at byte {pos}"
                    );
                    pos += 1;
                    skip_ws(&mut pos);
                }
                assert_eq!(
                    bytes.get(pos),
                    Some(&b'{'),
                    "{path}: ledger_renames row {} must be an object",
                    rows.len(),
                );
                pos += 1;
                let mut row = BTreeMap::new();
                loop {
                    skip_ws(&mut pos);
                    if bytes.get(pos) == Some(&b'}') {
                        pos += 1;
                        break;
                    }
                    if !row.is_empty() {
                        assert_eq!(
                            bytes.get(pos),
                            Some(&b','),
                            "{path}: expected ',' in ledger_renames row"
                        );
                        pos += 1;
                        skip_ws(&mut pos);
                    }
                    let field = parse_string(&mut pos);
                    skip_ws(&mut pos);
                    assert_eq!(
                        bytes.get(pos),
                        Some(&b':'),
                        "{path}: expected ':' in ledger_renames row"
                    );
                    pos += 1;
                    skip_ws(&mut pos);
                    let value = parse_string(&mut pos);
                    assert!(
                        row.insert(field.clone(), value).is_none(),
                        "{path}: duplicate field {field:?} in ledger_renames"
                    );
                }
                for want in ["target", "old_name", "new_target", "new_name"] {
                    let value = row.get(want).unwrap_or_else(|| {
                        panic!("{path}: ledger_renames row {} lacks {want:?}", rows.len())
                    });
                    assert!(
                        !value.is_empty(),
                        "{path}: ledger_renames row {} has an empty {want:?}",
                        rows.len()
                    );
                }
                assert_eq!(
                    row.len(),
                    4,
                    "{path}: ledger_renames row {} has an unexpected key",
                    rows.len()
                );
                rows.push((
                    row["target"].clone(),
                    row["old_name"].clone(),
                    row["new_target"].clone(),
                    row["new_name"].clone(),
                ));
            }
            ledger_renames = Some(rows);
        } else if key == "files" || key == "modules" || key == "tests" {
            // Mover-owned tables: must be objects; contents are the mover's.
            assert_eq!(
                bytes.get(pos),
                Some(&b'{'),
                "{path}: {key:?} must be an object"
            );
            skip_json_value(bytes, &mut pos, path);
        } else if key == "renames" {
            panic!(
                "{path}: top-level 'renames' was removed; \
                 use 'ledger_renames' rows with targets"
            );
        } else {
            skip_json_value(bytes, &mut pos, path);
        }
    }
    skip_ws(&mut pos);
    assert!(
        pos == bytes.len(),
        "{path}: trailing data after the top-level object"
    );
    assert_eq!(
        schema.as_deref(),
        Some("p11scope-rename-map/1"),
        "{path}: wrong or missing schema"
    );
    ledger_renames.unwrap_or_default()
}

/// Skip one JSON value starting at `pos` (for ignored rename-map keys).
fn skip_json_value(bytes: &[u8], pos: &mut usize, path: &str) {
    let skip_ws = |pos: &mut usize| {
        while *pos < bytes.len() && matches!(bytes[*pos], b' ' | b'\t' | b'\n' | b'\r') {
            *pos += 1;
        }
    };
    skip_ws(pos);
    let byte = *bytes
        .get(*pos)
        .unwrap_or_else(|| panic!("{path}: truncated value at byte {pos}"));
    match byte {
        b'"' => {
            *pos += 1;
            let mut escaped = false;
            loop {
                let inner = *bytes
                    .get(*pos)
                    .unwrap_or_else(|| panic!("{path}: unterminated string"));
                *pos += 1;
                if escaped {
                    escaped = false;
                } else if inner == b'\\' {
                    escaped = true;
                } else if inner == b'"' {
                    break;
                }
            }
        }
        b'{' => {
            *pos += 1;
            skip_ws(pos);
            if bytes.get(*pos) == Some(&b'}') {
                *pos += 1;
                return;
            }
            loop {
                skip_json_value(bytes, pos, path);
                skip_ws(pos);
                assert_eq!(
                    bytes.get(*pos),
                    Some(&b':'),
                    "{path}: expected ':' at byte {pos}"
                );
                *pos += 1;
                skip_json_value(bytes, pos, path);
                skip_ws(pos);
                match bytes.get(*pos) {
                    Some(b',') => {
                        *pos += 1;
                    }
                    Some(b'}') => {
                        *pos += 1;
                        return;
                    }
                    _ => panic!("{path}: expected ',' or '}}' at byte {pos}"),
                }
            }
        }
        b'[' => {
            *pos += 1;
            skip_ws(pos);
            if bytes.get(*pos) == Some(&b']') {
                *pos += 1;
                return;
            }
            loop {
                skip_json_value(bytes, pos, path);
                skip_ws(pos);
                match bytes.get(*pos) {
                    Some(b',') => {
                        *pos += 1;
                    }
                    Some(b']') => {
                        *pos += 1;
                        return;
                    }
                    _ => panic!("{path}: expected ',' or ']' at byte {pos}"),
                }
            }
        }
        _ => {
            while *pos < bytes.len()
                && !matches!(bytes[*pos], b',' | b'}' | b']')
                && !bytes[*pos].is_ascii_whitespace()
            {
                *pos += 1;
            }
        }
    }
}

/// Feature names under `[features]` in a Cargo.toml (keys only).
fn cargo_features(path: &str) -> BTreeSet<String> {
    let text = std::fs::read_to_string(path).unwrap_or_else(|error| panic!("read {path}: {error}"));
    let mut features = BTreeSet::new();
    let mut in_features = false;
    for line in text.lines() {
        let trimmed = line.trim();
        if trimmed.starts_with('[') {
            in_features = trimmed == "[features]";
            continue;
        }
        if !in_features || trimmed.is_empty() || trimmed.starts_with('#') {
            continue;
        }
        if let Some((key, _)) = trimmed.split_once('=') {
            features.insert(key.trim().to_owned());
        }
    }
    assert!(!features.is_empty(), "{path}: no [features] entries found");
    features
}

/// Member paths under `[workspace] members = [...]` in a Cargo.toml.
fn cargo_workspace_members(path: &str) -> Vec<String> {
    let text = std::fs::read_to_string(path).unwrap_or_else(|error| panic!("read {path}: {error}"));
    let mut members = Vec::new();
    let mut in_workspace = false;
    for line in text.lines() {
        let trimmed = line.trim();
        if trimmed.starts_with('[') {
            in_workspace = trimmed == "[workspace]";
            continue;
        }
        if !in_workspace || !trimmed.starts_with("members") {
            continue;
        }
        let mut rest = trimmed;
        while let Some(start) = rest.find('"') {
            rest = &rest[start + 1..];
            let end = rest
                .find('"')
                .unwrap_or_else(|| panic!("{path}: unterminated members entry"));
            members.push(rest[..end].to_owned());
            rest = &rest[end + 1..];
        }
    }
    assert!(!members.is_empty(), "{path}: no workspace members found");
    members
}

/// (name, license, publish) under `[package]` in a Cargo.toml.
fn cargo_package_identity(path: &str) -> (String, String, bool) {
    let text = std::fs::read_to_string(path).unwrap_or_else(|error| panic!("read {path}: {error}"));
    let mut in_package = false;
    let mut name: Option<String> = None;
    let mut license: Option<String> = None;
    let mut publish: Option<bool> = None;
    for line in text.lines() {
        let trimmed = line.trim();
        if trimmed.starts_with('[') {
            in_package = trimmed == "[package]";
            continue;
        }
        if !in_package || trimmed.is_empty() || trimmed.starts_with('#') {
            continue;
        }
        let Some((key, value)) = trimmed.split_once('=') else {
            continue;
        };
        match key.trim() {
            "name" => {
                name = Some(value.trim().trim_matches('"').to_owned());
            }
            "license" => {
                license = Some(value.trim().trim_matches('"').to_owned());
            }
            "publish" => {
                publish = Some(match value.trim() {
                    "false" => false,
                    "true" => true,
                    other => panic!("{path}: bad publish value: {other:?}"),
                });
            }
            _ => {}
        }
    }
    (
        name.unwrap_or_else(|| panic!("{path}: no [package] name")),
        license.unwrap_or_else(|| panic!("{path}: no [package] license")),
        publish.unwrap_or_else(|| panic!("{path}: no [package] publish")),
    )
}

/// Cargo arguments after `cargo +"..."` on `- run:` lines of a workflow.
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
    let rows = parse_rename_map(&text, path);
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
