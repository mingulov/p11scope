//! SPDX-License-Identifier: GPL-3.0-or-later
//! SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
//! MIRRORS role machinery: the `ported` vs `oracle-only` vocabulary,
//! cross-doc copy consistency, and the mechanical check of each role
//! against the crate's own `src/`. Split from `support/check.rs` under
//! the size ceiling; behavior-neutral home, no check logic changes.

#![allow(dead_code)]

use super::check::Row;
use super::resolve::{item_token_idents, resolve_file_fast};
use std::collections::{BTreeMap, BTreeSet};
use std::path::Path;

/// Split a MIRRORS role cell into (ported?, kind). `None` on any
/// vocabulary violation — the caller reports the cell.
pub fn split_mirror_role(role: &str) -> Option<(bool, &str)> {
    for (prefix, ported) in [("ported ", true), ("oracle-only ", false)] {
        if let Some(kind) = role.strip_prefix(prefix) {
            return match kind {
                "const" | "type" | "variant" | "fn" | "impl block" => Some((ported, kind)),
                _ => None,
            };
        }
    }
    None
}

/// The role kind must agree with the path shape: impl selectors name
/// impl blocks, other qualified paths name variants, bare paths name
/// top-level items.
pub fn role_shape_ok(path: &str, kind: &str) -> bool {
    if path.contains("::impl") {
        kind == "impl block"
    } else if path.contains("::") {
        kind == "variant"
    } else {
        matches!(kind, "const" | "type" | "fn")
    }
}

/// The role kind must agree with the resolved item kind.
pub fn role_kind_ok(role_kind: &str, item_kind: &str) -> bool {
    match role_kind {
        "fn" => item_kind == "fn",
        "const" => item_kind == "const" || item_kind == "static",
        "type" => matches!(
            item_kind,
            "struct" | "enum" | "union" | "trait" | "type" | "mod"
        ),
        "variant" => item_kind == "variant",
        "impl block" => item_kind == "impl",
        _ => false,
    }
}

/// Role copies: rows sharing (file, path) across docs are the same
/// attestation and must carry the identical role cell — a DIFFS,
/// MUTATION or README copy of a MIRRORS row cannot silently re-role it
/// (in particular, an `oracle-only` row stays `oracle-only` in every
/// copy).
pub fn role_copy_failures(rows: &[Row]) -> Vec<String> {
    let mut by_key: BTreeMap<(&str, &str), BTreeMap<&str, Vec<&str>>> = BTreeMap::new();
    for row in rows {
        by_key
            .entry((row.file.as_str(), row.path.as_str()))
            .or_default()
            .entry(row.role.as_str())
            .or_default()
            .push(row.doc.as_str());
    }
    let mut failures = Vec::new();
    for ((file, path), roles) in &by_key {
        if roles.len() > 1 {
            let detail: Vec<String> = roles
                .iter()
                .map(|(role, docs)| format!("{role:?} in {}", docs.join(",")))
                .collect();
            failures.push(format!(
                "{file} {path}: role copies disagree ({})",
                detail.join("; ")
            ));
        }
    }
    failures
}

/// Crate sources whose defined items the ported roles claim: `src/`
/// only, walked recursively. The `oracle/` generator holds verbatim app
/// copies by design and is never ported surface.
pub fn crate_src_texts(crate_dir: &Path) -> Result<Vec<(String, String)>, String> {
    let mut out = Vec::new();
    let mut stack = vec![crate_dir.join("src")];
    while let Some(dir) = stack.pop() {
        let mut entries: Vec<_> = std::fs::read_dir(&dir)
            .map_err(|e| format!("read {}: {e}", dir.display()))?
            .collect::<Result<_, _>>()
            .map_err(|e| format!("read entry: {e}"))?;
        entries.sort_by_key(|e| e.file_name());
        for entry in entries {
            let path = entry.path();
            if path.is_dir() {
                stack.push(path);
            } else if path.extension().is_some_and(|ext| ext == "rs") {
                let text = std::fs::read_to_string(&path)
                    .map_err(|e| format!("read {}: {e}", path.display()))?;
                out.push((path.display().to_string(), text));
            }
        }
    }
    if out.is_empty() {
        return Err("no crate src files".to_owned());
    }
    Ok(out)
}

/// Defined item paths over crate sources. Test-gated items are
/// excluded: a test helper sharing a ported name proves nothing. A
/// file that fails to parse REDs loudly — never skipped silently.
pub fn crate_defined_paths(files: &[(String, String)]) -> Result<BTreeSet<String>, Vec<String>> {
    let mut defined = BTreeSet::new();
    let mut failures = Vec::new();
    for (file, text) in files {
        match resolve_file_fast(text) {
            Ok(parsed) => {
                for (path, items) in &parsed.items {
                    if items.iter().any(|item| !item.test_context) {
                        defined.insert(path.clone());
                    }
                }
            }
            Err(error) => failures.push(format!("{file}: {error}")),
        }
    }
    if failures.is_empty() {
        Ok(defined)
    } else {
        Err(failures)
    }
}

/// Every ident token in the crate's items, unioned over sources.
/// Comments and string literals are excluded by construction, so prose
/// about the retained seam (in doc comments) never counts as code.
pub fn crate_ident_union(files: &[(String, String)]) -> Result<BTreeSet<String>, Vec<String>> {
    let mut union = BTreeSet::new();
    let mut failures = Vec::new();
    for (file, text) in files {
        match item_token_idents(text) {
            Ok(idents) => union.extend(idents),
            Err(error) => failures.push(format!("{file}: {error}")),
        }
    }
    if failures.is_empty() {
        Ok(union)
    } else {
        Err(failures)
    }
}

/// A row path as a defined-path key: selector suffixes (`()`, `[N]`)
/// stripped, mirroring the resolver's `split_ordinal` handling.
pub fn defined_key(path: &str) -> String {
    let base = path.strip_suffix("()").unwrap_or(path);
    match base.rsplit_once('[') {
        Some((head, tail))
            if !head.is_empty()
                && tail.ends_with(']')
                && !tail[..tail.len() - 1].is_empty()
                && tail[..tail.len() - 1].bytes().all(|b| b.is_ascii_digit()) =>
        {
            head.to_owned()
        }
        _ => base.to_owned(),
    }
}

/// Meaningful segments of a row path: `impl` pseudo-segments dropped
/// (no item is named one), selectors stripped.
pub fn meaningful_segments(path: &str) -> Vec<String> {
    defined_key(path)
        .split("::")
        .filter(|seg| *seg != "impl")
        .map(str::to_owned)
        .collect()
}

/// Role truth, checked mechanically against the crate code: every
/// `ported` row names an item the crate defines (exact defined path in
/// some `src/` file); every `oracle-only` row names nothing the
/// crate's code tokens contain. Unparsable roles are owned by
/// `parse_fences` and skipped here.
pub fn mirrors_role_failures(
    rows: &[Row],
    defined: &BTreeSet<String>,
    idents: &BTreeSet<String>,
) -> Vec<String> {
    let mut failures = Vec::new();
    for row in rows.iter().filter(|r| r.doc == "MIRRORS.md") {
        let here = format!("MIRRORS.md: {} {}", row.file, row.path);
        match split_mirror_role(&row.role) {
            Some((true, _)) => {
                let key = defined_key(&row.path);
                if !defined.contains(&key) {
                    failures.push(format!(
                        "{here}: role says ported but the crate defines no `{key}`"
                    ));
                }
            }
            Some((false, _)) => {
                for seg in meaningful_segments(&row.path) {
                    if idents.contains(&seg) {
                        failures.push(format!(
                            "{here}: role says oracle-only but crate code names `{seg}`"
                        ));
                    }
                }
            }
            None => {}
        }
    }
    failures
}
