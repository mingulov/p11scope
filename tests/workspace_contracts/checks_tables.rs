//! SPDX-License-Identifier: GPL-3.0-or-later
//! SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
//! split-from: tests/workspace_contracts.rs

use super::*;
use std::collections::BTreeSet;
use std::path::{Path, PathBuf};

// Manifest readers (ported from task/v073-baseline).
fn read_manifest(root: &Path, rel: &str) -> toml::Table {
    let path = root.join(rel);
    let text = std::fs::read_to_string(&path)
        .unwrap_or_else(|error| panic!("read {}: {error}", path.display()));
    text.parse()
        .unwrap_or_else(|error| panic!("{}: invalid TOML: {error}", path.display()))
}

fn manifest_table<'a>(doc: &'a toml::Table, path: &str, key: &str) -> &'a toml::Table {
    doc.get(key)
        .and_then(|value| value.as_table())
        .unwrap_or_else(|| panic!("{path}: no [{key}] table"))
}

/// Member paths under `[workspace] members = [...]` in a Cargo.toml.
fn cargo_workspace_members(root: &Path) -> Vec<String> {
    let doc = read_manifest(root, "Cargo.toml");
    let workspace = manifest_table(&doc, "Cargo.toml", "workspace");
    let members = workspace
        .get("members")
        .and_then(|value| value.as_array())
        .unwrap_or_else(|| panic!("Cargo.toml: no [workspace] members list"));
    let members: Vec<String> = members
        .iter()
        .map(|value| {
            value
                .as_str()
                .unwrap_or_else(|| panic!("Cargo.toml: non-string member"))
                .to_owned()
        })
        .collect();
    assert!(
        !members.is_empty(),
        "Cargo.toml: no workspace members found"
    );
    members
}

/// (name, license, publish) under `[package]` in a Cargo.toml.
fn cargo_package_identity(root: &Path, rel: &str) -> (String, String, bool) {
    let doc = read_manifest(root, rel);
    let package = manifest_table(&doc, rel, "package");
    let string_field = |key: &str| {
        package
            .get(key)
            .and_then(|value| value.as_str())
            .unwrap_or_else(|| panic!("{rel}: no [package] {key}"))
            .to_owned()
    };
    let publish = package
        .get("publish")
        .and_then(|value| value.as_bool())
        .unwrap_or_else(|| panic!("{rel}: no [package] publish"));
    (string_field("name"), string_field("license"), publish)
}
/// Violations for the frozen-paths list under `root`.
pub(super) fn check_frozen(root: &Path) -> Vec<FrozenViolation> {
    let path = root.join("architecture/frozen-paths.txt");
    let text = match std::fs::read_to_string(&path) {
        Ok(text) => text,
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => {
            return vec![FrozenViolation::Missing];
        }
        Err(error) => panic!("read {}: {error}", path.display()),
    };
    let mut violations = Vec::new();
    let mut seen = BTreeSet::new();
    let mut prev: Option<String> = None;
    let mut rows = 0;
    for (index, raw) in text.lines().enumerate() {
        let line_number = index + 1;
        let line = raw.strip_suffix('\r').unwrap_or(raw);
        if line.is_empty() {
            violations.push(FrozenViolation::Blank { line: line_number });
            continue;
        }
        rows += 1;
        if let Some(prev) = &prev
            && line < prev.as_str()
        {
            violations.push(FrozenViolation::Unsorted {
                line: line_number,
                prev: prev.clone(),
                cur: line.to_owned(),
            });
        }
        if !seen.insert(line.to_owned()) {
            violations.push(FrozenViolation::Duplicate {
                path: line.to_owned(),
            });
        }
        prev = Some(line.to_owned());
    }
    if rows == 0 && violations.is_empty() {
        violations.push(FrozenViolation::Empty);
    }
    violations.sort();
    violations
}

/// Violations for the crate table under `root`.
pub(super) fn check_crate_identities(root: &Path) -> Vec<CrateViolation> {
    let mut violations = Vec::new();
    let rel = "architecture/crates.toml";
    let text = match std::fs::read_to_string(root.join(rel)) {
        Ok(text) => text,
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => {
            return vec![CrateViolation::MissingTable];
        }
        Err(error) => panic!("read {rel}: {error}"),
    };
    let blocks = parse_toml_doc(&text, rel);
    check_schema(&blocks, rel, "p11scope-crates/1");
    let mut index = 0;
    let mut seen_paths = BTreeSet::new();
    let mut crate_rows = 0;
    for block in &blocks {
        if block.table.is_empty() {
            continue;
        }
        if block.table != "crate" && block.table != "edge" {
            violations.push(CrateViolation::UnexpectedTable {
                table: block.table.clone(),
            });
            continue;
        }
        if block.table != "crate" {
            continue;
        }
        index += 1;
        crate_rows += 1;
        let row = block
            .fields
            .get("name")
            .cloned()
            .unwrap_or_else(|| format!("<row {index}>"));
        let mut missing: Option<&str> = None;
        for field in ["name", "path", "license", "publish"] {
            if !block.fields.contains_key(field) {
                missing = Some(field);
                break;
            }
        }
        if let Some(field) = missing {
            violations.push(CrateViolation::RowMissingField {
                row,
                field: field.to_owned(),
            });
            continue;
        }
        let dir = &block.fields["path"];
        let manifest = if dir == "." {
            "Cargo.toml".to_owned()
        } else {
            format!("{dir}/Cargo.toml")
        };
        if !seen_paths.insert(manifest.clone()) {
            violations.push(CrateViolation::DuplicatePath {
                manifest: manifest.clone(),
            });
        }
        if root.join(&manifest).symlink_metadata().is_err() {
            violations.push(CrateViolation::ManifestMissing {
                manifest: manifest.clone(),
            });
            continue;
        }
        let (real_name, real_license, real_publish) = cargo_package_identity(root, &manifest);
        let row_name = &block.fields["name"];
        let want_license = &block.fields["license"];
        let want_publish = &block.fields["publish"];
        if row_name != &real_name {
            violations.push(CrateViolation::Drift {
                manifest: manifest.clone(),
                field: "name".to_owned(),
                want: row_name.clone(),
                got: real_name,
            });
        }
        if want_license != &real_license {
            violations.push(CrateViolation::Drift {
                manifest: manifest.clone(),
                field: "license".to_owned(),
                want: want_license.clone(),
                got: real_license,
            });
        }
        let want_publish_flag = if real_publish { "true" } else { "false" };
        if want_publish != want_publish_flag {
            violations.push(CrateViolation::Drift {
                manifest: manifest.clone(),
                field: "publish".to_owned(),
                want: want_publish.clone(),
                got: want_publish_flag.to_owned(),
            });
        }
    }
    if crate_rows == 0 {
        violations.push(CrateViolation::NoCrates);
    }
    for member in cargo_workspace_members(root) {
        if !seen_paths.contains(&format!("{member}/Cargo.toml")) {
            violations.push(CrateViolation::MemberMissing { member });
        }
    }
    if !seen_paths.contains("Cargo.toml") {
        violations.push(CrateViolation::RootMissing);
    }
    violations.sort();
    violations
}

/// A string field of a metadata JSON value; anything else is a broken
/// producer and panics loudly.
fn json_str<'a>(value: &'a serde_json::Value, what: &str) -> &'a str {
    value
        .as_str()
        .unwrap_or_else(|| panic!("{what} is not a string: {value}"))
}

/// Violations for crate edges under `root` against metadata JSON.
pub(super) fn check_crate_edges(root: &Path, metadata_json: &str) -> Vec<EdgeViolation> {
    let mut violations = Vec::new();
    let rel = "architecture/crates.toml";
    let text = match std::fs::read_to_string(root.join(rel)) {
        Ok(text) => text,
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => {
            return vec![EdgeViolation::MissingTable];
        }
        Err(error) => panic!("read {rel}: {error}"),
    };
    let blocks = parse_toml_doc(&text, rel);
    check_schema(&blocks, rel, "p11scope-crates/1");
    let mut members = BTreeSet::new();
    let mut listed = BTreeSet::new();
    for block in &blocks {
        if block.table.is_empty() {
            continue;
        }
        if block.table == "crate" {
            if let Some(name) = block.fields.get("name") {
                members.insert(name.clone());
            }
            continue;
        }
        if block.table != "edge" {
            continue;
        }
        let row = format!(
            "{}->{}",
            block.fields.get("from").map(String::as_str).unwrap_or("?"),
            block.fields.get("to").map(String::as_str).unwrap_or("?")
        );
        let mut missing: Option<&str> = None;
        for field in ["from", "to", "kind"] {
            if !block.fields.contains_key(field) {
                missing = Some(field);
                break;
            }
        }
        if let Some(field) = missing {
            violations.push(EdgeViolation::RowMissingField {
                row,
                field: field.to_owned(),
            });
            continue;
        }
        listed.insert((
            block.fields["from"].clone(),
            block.fields["to"].clone(),
            block.fields["kind"].clone(),
        ));
    }
    let metadata: serde_json::Value = serde_json::from_str(metadata_json)
        .unwrap_or_else(|error| panic!("invalid cargo metadata JSON: {error}"));
    let packages = metadata
        .get("packages")
        .and_then(|value| value.as_array())
        .unwrap_or_else(|| panic!("cargo metadata has no packages array"));
    let mut actual = BTreeSet::new();
    for package in packages {
        let from = json_str(
            package.get("name").unwrap_or(&serde_json::Value::Null),
            "package name",
        );
        if !members.contains(from) {
            continue;
        }
        let dependencies = package
            .get("dependencies")
            .and_then(|value| value.as_array())
            .unwrap_or_else(|| panic!("package {from} has no dependencies array"));
        for dependency in dependencies {
            let to = json_str(
                dependency.get("name").unwrap_or(&serde_json::Value::Null),
                "dependency name",
            );
            if !members.contains(to) {
                continue;
            }
            let kind = match dependency.get("kind") {
                None | Some(serde_json::Value::Null) => "normal".to_owned(),
                Some(value) => json_str(value, "dependency kind").to_owned(),
            };
            actual.insert((from.to_owned(), to.to_owned(), kind));
        }
    }
    for (from, to, kind) in actual.difference(&listed) {
        violations.push(EdgeViolation::UnlistedEdge {
            from: from.clone(),
            to: to.clone(),
            kind: kind.clone(),
        });
    }
    for (from, to, kind) in listed.difference(&actual) {
        violations.push(EdgeViolation::StaleEdge {
            from: from.clone(),
            to: to.clone(),
            kind: kind.clone(),
        });
    }
    violations.sort();
    violations
}

/// The first `cargo` binary on PATH-like `path_var`.
pub(super) fn find_cargo_on_path(
    path_var: &std::ffi::OsStr,
    is_file: &dyn Fn(&Path) -> bool,
) -> Option<PathBuf> {
    for dir in std::env::split_paths(path_var) {
        let candidate = dir.join("cargo");
        if is_file(&candidate) {
            return Some(candidate);
        }
    }
    None
}

/// A working `cargo` binary: first on `PATH`, else the one that built
/// this test. The fallback matters because integration tests built on
/// another host keep that host's baked path.
fn cargo_binary() -> PathBuf {
    let is_file = |path: &Path| path.is_file();
    if let Some(path) = std::env::var_os("PATH")
        && let Some(found) = find_cargo_on_path(&path, &is_file)
    {
        return found;
    }
    let baked = PathBuf::from(env!("CARGO"));
    assert!(is_file(&baked), "cargo binary not found on PATH or CARGO");
    baked
}

/// `cargo metadata --no-deps` output for the tree under `root`.
/// Read-only (offline, locked, workspace members only); a failure panics.
pub(super) fn run_cargo_metadata(root: &Path) -> String {
    run_cargo_metadata_with(root, &cargo_binary())
}

/// Same, with an explicit cargo binary (lets twins observe argv).
pub(super) fn run_cargo_metadata_with(root: &Path, cargo: &Path) -> String {
    let output = std::process::Command::new(cargo)
        .args([
            "metadata",
            "--format-version=1",
            "--no-deps",
            "--offline",
            "--locked",
        ])
        .arg("--manifest-path")
        .arg(root.join("Cargo.toml"))
        .output()
        .expect("spawn cargo metadata");
    assert!(
        output.status.success(),
        "cargo metadata failed: {}",
        String::from_utf8_lossy(&output.stderr)
    );
    String::from_utf8(output.stdout).expect("cargo metadata output not UTF-8")
}
