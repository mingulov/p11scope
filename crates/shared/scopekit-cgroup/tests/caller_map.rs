//! SPDX-License-Identifier: GPL-3.0-or-later
//! SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
//!
//! Caller-map integrity: every doc row that names an app item resolves to
//! exactly one item at the pinned base with a matching token-stream hash.
//! Rows live in ` ```items ` fences (TSV: file, item path, sha256, claims,
//! role) inside the crate docs; one resolver (`support/resolve.rs`)
//! verifies every layer — CALLERS consumers, MIRRORS ported items, oracle
//! spans, prose mentions, doc paths. Zero or several matches is RED, and
//! so is any omission the reverse walk finds. No line pins: backticked
//! `path:NNN` spans are rejected outright.
//!
//! RED-first workflow: rows are drafted with wrong shas (or fences left
//! empty) and the failure output prints resolver-computed actuals, which
//! the author reviews against the p11-refs evidence before pasting. The
//! checked-in shas therefore attest reviewed (file, item) pairings, never
//! blind output agreement.

#[path = "support/resolve.rs"]
mod resolve;

use resolve::{
    ResolvedFile, ResolvedItem, base_file_text, base_path_exists, base_rs_files, extract_base_tree,
    is_strict_ancestor, resolve_file, resolve_file_fast, resolve_path, top_level_public,
    workspace_root,
};
use std::collections::{BTreeMap, BTreeSet};
use std::path::{Path, PathBuf};

/// Docs scanned for ```items fences (every crate-root `.md` is scanned;
//  counts below must cover each scanned file or the check REDs).
fn crate_docs(crate_dir: &Path) -> Vec<(String, String)> {
    let mut docs = Vec::new();
    let mut names: Vec<String> = std::fs::read_dir(crate_dir)
        .expect("read crate dir")
        .map(|e| {
            e.expect("dir entry")
                .file_name()
                .to_string_lossy()
                .into_owned()
        })
        .filter(|n| n.ends_with(".md"))
        .collect();
    names.sort();
    for name in names {
        let text = std::fs::read_to_string(crate_dir.join(&name)).expect("read crate doc");
        docs.push((name, text));
    }
    docs
}

/// One verified row: `file`, `item path`, `sha256`, comma `claims` (or
/// `-`). The fifth TSV cell (`role`) is human documentation: parsed and
/// validated (single line, no backticks) but never decided on.
#[derive(Clone, Debug)]
struct Row {
    doc: String,
    file: String,
    path: String,
    sha: String,
    claims: Vec<String>,
}

/// Extract every ```items fence row from every doc. Malformed rows RED.
fn parse_fences(docs: &[(String, String)]) -> Result<Vec<Row>, Vec<String>> {
    let mut rows = Vec::new();
    let mut errors = Vec::new();
    for (doc, text) in docs {
        let mut in_fence = false;
        for (index, line) in text.lines().enumerate() {
            let trimmed = line.trim_end();
            if trimmed == "```items" {
                if in_fence {
                    errors.push(format!("{doc}: nested ```items fence"));
                }
                in_fence = true;
                continue;
            }
            if trimmed == "```" {
                in_fence = false;
                continue;
            }
            if !in_fence {
                continue;
            }
            let line_no = index + 1;
            if trimmed.is_empty() || trimmed.starts_with('#') {
                continue;
            }
            let cols: Vec<&str> = line.split('\t').collect();
            if cols.len() != 5 {
                errors.push(format!(
                    "{doc}:{line_no}: fence row needs 5 tab columns, has {}",
                    cols.len()
                ));
                continue;
            }
            let (file, path, sha, claims, role) = (cols[0], cols[1], cols[2], cols[3], cols[4]);
            if file.is_empty() || file.chars().any(char::is_whitespace) {
                errors.push(format!("{doc}:{line_no}: bad file cell {file:?}"));
            }
            if path.is_empty() || path.chars().any(char::is_whitespace) {
                errors.push(format!("{doc}:{line_no}: bad item cell {path:?}"));
            }
            if sha.len() != 64
                || !sha
                    .bytes()
                    .all(|b| b.is_ascii_hexdigit() && !b.is_ascii_uppercase())
            {
                errors.push(format!("{doc}:{line_no}: bad sha cell {sha:?}"));
            }
            if role.is_empty() || role.contains('`') {
                errors.push(format!("{doc}:{line_no}: bad role cell"));
            }
            let mut parsed = Vec::new();
            if claims != "-" {
                for claim in claims.split(',') {
                    if !is_name(claim) {
                        errors.push(format!("{doc}:{line_no}: bad claim cell {claims:?}"));
                    } else {
                        parsed.push(claim.to_owned());
                    }
                }
                if parsed.is_empty() {
                    errors.push(format!("{doc}:{line_no}: bad claim cell {claims:?}"));
                }
            }
            rows.push(Row {
                doc: doc.clone(),
                file: file.to_owned(),
                path: path.to_owned(),
                sha: sha.to_owned(),
                claims: parsed,
            });
        }
        if in_fence {
            errors.push(format!("{doc}: unterminated ```items fence"));
        }
    }
    if errors.is_empty() {
        Ok(rows)
    } else {
        Err(errors)
    }
}

fn is_name(word: &str) -> bool {
    !word.is_empty()
        && word.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'_')
        && !word.bytes().next().is_some_and(|b| b.is_ascii_digit())
}

/// Expected fence row count per doc. Deliberate tripwire: adding or
/// removing rows means updating these numbers in the same patch.
const EXPECTED_COUNTS: &[(&str, usize)] = &[
    ("CALLERS.md", 169),
    ("DIFFS.md", 18),
    ("MIRRORS.md", 152),
    ("MUTATION.md", 10),
    ("ORACLE.md", 0),
    ("README.md", 7),
];

fn count_failures(rows: &[Row], expected: &[(&str, usize)]) -> Vec<String> {
    let mut failures = Vec::new();
    let mut counts: BTreeMap<&str, usize> = BTreeMap::new();
    for row in rows {
        *counts.entry(row.doc.as_str()).or_default() += 1;
    }
    for (doc, want) in expected {
        let got = counts.get(doc).copied().unwrap_or(0);
        if got != *want {
            failures.push(format!(
                "{doc}: fence holds {got} rows, want {want}; update EXPECTED_COUNTS with the rows"
            ));
        }
    }
    for doc in counts.keys() {
        if !expected.iter().any(|(d, _)| d == doc) {
            failures.push(format!("{doc}: fence rows but no EXPECTED_COUNTS pin"));
        }
    }
    failures
}

/// Resolve every row at base. Returns the resolved items keyed by
/// (file, path) plus one failure per unresolvable row.
fn resolve_all(
    root: &Path,
    rows: &[Row],
) -> (BTreeMap<(String, String), ResolvedItem>, Vec<String>) {
    let mut resolved = BTreeMap::new();
    let mut failures = Vec::new();
    let mut cache: BTreeMap<String, ResolvedFile> = BTreeMap::new();
    for row in rows {
        let here = format!("{}: {} {}", row.doc, row.file, row.path);
        let text = match base_file_text(root, &row.file) {
            Ok(text) => text,
            Err(error) => {
                failures.push(format!("{here}: {error}"));
                continue;
            }
        };
        let parsed = match cache.get(&row.file) {
            Some(done) => done,
            None => {
                let parsed = match resolve_file(&text) {
                    Ok(parsed) => parsed,
                    Err(error) => {
                        failures.push(format!("{here}: {error}"));
                        continue;
                    }
                };
                cache.insert(row.file.clone(), parsed);
                &cache[&row.file]
            }
        };
        match resolve_path(parsed, &row.path) {
            Ok(item) => {
                resolved.insert((row.file.clone(), row.path.clone()), item.clone());
            }
            Err(error) => failures.push(format!("{here}: {error}")),
        }
    }
    (resolved, failures)
}

/// Per-row rules over one resolved item (pure: negatives feed
/// synthetic items directly). The hash pins the item, every claim names
/// an ident in the item's own tokens, and CALLERS rows always claim.
/// Any module may have a row attesting its own tokens (a module's
/// token stream contains its descendants, so its claims verify
/// against the union); only test-module rows cover descendants — the
/// anti-blanket property lives in `cover_failures`, not here, so a
/// production module row can never silently cover production uses.
fn check_row_rules(row: &Row, item: &ResolvedItem) -> Vec<String> {
    let here = format!("{}: {} {}", row.doc, row.file, row.path);
    let mut failures = Vec::new();
    if item.sha256 != row.sha {
        failures.push(format!(
            "{here}: sha drift\n want {}\n got  {}{}",
            row.sha,
            item.sha256,
            actual_block(&row.file, &row.path, item),
        ));
    }
    if row.doc == "CALLERS.md" && row.claims.is_empty() {
        failures.push(format!("{here}: CALLERS rows must claim a ported item"));
    }
    for claim in &row.claims {
        if !item.idents.contains(claim) {
            failures.push(format!(
                "{here}: claimed {claim} names no ident in the item tokens"
            ));
        }
    }
    failures
}

/// Forward verification: every row resolves uniquely at base, then the
/// per-row rules apply.
fn verify_forward(
    root: &Path,
    rows: &[Row],
) -> (BTreeMap<(String, String), ResolvedItem>, Vec<String>) {
    let (resolved, mut failures) = resolve_all(root, rows);
    for row in rows {
        if let Some(item) = resolved.get(&(row.file.clone(), row.path.clone())) {
            failures.extend(check_row_rules(row, item));
        }
    }
    (resolved, failures)
}

fn actual_block(file: &str, path: &str, item: &ResolvedItem) -> String {
    format!(
        "\n actual row (review before pasting):\n{file}\t{path}\t{}",
        item.sha256
    )
}

/// Reverse universe: top-level MIRRORS names only (no `::`). Variant
/// names are deliberately excluded: bare words like `Complete` or `Pid`
/// would match unrelated idents tree-wide. Qualified variant uses
/// (`Enum::Variant`) always carry the enum name, so they are covered
/// through it; bare variant uses need an explicit variant import, and a
/// base-wide audit (see the class table) shows no external file imports
/// one — the defining files are excluded from the walk by construction.
fn mirrors_top_names(rows: &[Row]) -> BTreeSet<String> {
    rows.iter()
        .filter(|r| r.doc == "MIRRORS.md" && !r.path.contains("::"))
        .map(|r| r.path.strip_suffix("()").unwrap_or(&r.path).to_owned())
        .collect()
}

/// Mention universe: every MIRRORS last segment except `impl`
/// pseudo-segments (prose never cites those; method bodies are pinned
/// through their impl rows). Variants included: prose cites them bare.
fn mirrors_all_names(rows: &[Row]) -> BTreeSet<String> {
    rows.iter()
        .filter(|r| r.doc == "MIRRORS.md")
        .filter_map(|r| r.path.rsplit("::").next())
        .map(|last| last.strip_suffix("()").unwrap_or(last))
        .filter(|last| *last != "impl" && !last.starts_with("impl["))
        .map(str::to_owned)
        .collect()
}

/// Files whose self-uses the reverse walk skips (ported by
/// construction; their items are MIRRORS rows, verified forward).
const DEFINING_FILES: &[&str] = &[
    "src/scope/inventory_cgroup.rs",
    "src/caller_metadata/acquisition.rs",
    "src/caller_metadata.rs",
    "src/process/cgroup_context.rs",
];

/// One reverse hit: `name` used as an ident inside `path` of `file`.
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord)]
struct Hit {
    file: String,
    path: String,
    name: String,
}

/// Collect hits for `names` over file texts. Pure over text input
/// (the real test feeds the base tree; negatives feed snippets). A
/// file that fails to parse REDs loudly — never skipped silently.
fn collect_hits(files: &[(String, String)], names: &BTreeSet<String>) -> (Vec<Hit>, Vec<String>) {
    let mut hits = Vec::new();
    let mut failures = Vec::new();
    for (file, text) in files {
        let resolved = match resolve_file_fast(text) {
            Ok(resolved) => resolved,
            Err(error) => {
                failures.push(format!("{file}: {error}"));
                continue;
            }
        };
        failures.extend(tripwire_failures(file, text, &resolved));
        if DEFINING_FILES.contains(&file.as_str()) {
            continue;
        }
        for (path, items) in &resolved.items {
            for item in items {
                for name in names.intersection(&item.idents) {
                    hits.push(Hit {
                        file: file.clone(),
                        path: path.clone(),
                        name: name.clone(),
                    });
                }
            }
        }
    }
    hits.sort();
    hits.dedup();
    (hits, failures)
}

/// Attribution tripwire: every ident in the file's item tokens lands
/// in exactly the union of attributed and use sets. Pure over sets so
/// negatives can plant an inconsistency directly.
fn check_attribution(
    full: &BTreeSet<String>,
    attributed: &BTreeSet<String>,
    use_idents: &BTreeSet<String>,
) -> bool {
    let mut union = attributed.clone();
    union.extend(use_idents.iter().cloned());
    union == *full
}

fn tripwire_failures(file: &str, text: &str, resolved: &ResolvedFile) -> Vec<String> {
    let full = match resolve::item_token_idents(text) {
        Ok(full) => full,
        Err(error) => return vec![format!("{file}: {error}")],
    };
    let mut attributed = BTreeSet::new();
    for items in resolved.items.values() {
        for item in items {
            attributed.extend(item.idents.iter().cloned());
        }
    }
    if check_attribution(&full, &attributed, &resolved.use_idents) {
        Vec::new()
    } else {
        let mut union = attributed;
        union.extend(resolved.use_idents.iter().cloned());
        let missing: Vec<&String> = full.difference(&union).collect();
        let extra: Vec<&String> = union.difference(&full).collect();
        vec![format!(
            "{file}: attribution tripwire fired (missing: {missing:?}, extra: {extra:?})"
        )]
    }
}

/// Coverage: every hit needs an exact row, a test-ancestor row, or a
/// parent-type row for `::impl` header hits (one-time classified at
/// author time against the p11-refs evidence; the base is immutable so
/// the classification cannot rot).
fn cover_failures(
    rows: &[Row],
    resolved: &BTreeMap<(String, String), ResolvedItem>,
    hits: &[Hit],
) -> Vec<String> {
    let mut failures = Vec::new();
    let by_file: BTreeMap<&str, Vec<&Row>> = {
        let mut map: BTreeMap<&str, Vec<&Row>> = BTreeMap::new();
        for row in rows {
            map.entry(row.file.as_str()).or_default().push(row);
        }
        map
    };
    for hit in hits {
        let empty = Vec::new();
        let file_rows = by_file.get(hit.file.as_str()).unwrap_or(&empty);
        let covered = file_rows.iter().any(|row| {
            row.path == hit.path
                || (is_strict_ancestor(&row.path, &hit.path)
                    && is_test_module_row(resolved, row))
                // Twin paths (`Type::impl`, twin methods): an ordinal
                // row `path[N]` covers the collapsed hit.
                || row.path.starts_with(&format!("{}[", hit.path))
                || (hit.path.ends_with("::impl")
                    && row.path == hit.path.trim_end_matches("::impl"))
        });
        if !covered {
            failures.push(format!(
                "uncovered use: {} {} names {} (add a row or a test-ancestor row)",
                hit.file, hit.path, hit.name
            ));
        }
    }
    failures
}

fn is_test_module_row(resolved: &BTreeMap<(String, String), ResolvedItem>, row: &Row) -> bool {
    resolved
        .get(&(row.file.clone(), row.path.clone()))
        .is_some_and(|item| item.kind == "mod" && item.test_context)
}

/// Strip fenced code blocks (line ``` toggles), then pair backtick runs
/// sequentially (run-length aware, multiline spans allowed). An
/// unterminated fence or run REDs: either could hide a span.
fn code_spans(doc: &str, text: &str) -> Result<Vec<String>, String> {
    let mut prose = String::new();
    let mut in_fence = false;
    for line in text.lines() {
        if line.trim_start().starts_with("```") {
            in_fence = !in_fence;
            continue;
        }
        if !in_fence {
            prose.push_str(line);
            prose.push('\n');
        }
    }
    if in_fence {
        return Err(format!("{doc}: unterminated fenced block"));
    }
    let mut spans = Vec::new();
    let chars: Vec<char> = prose.chars().collect();
    let mut index = 0;
    while index < chars.len() {
        if chars[index] != '`' {
            index += 1;
            continue;
        }
        let mut run = 0;
        while chars.get(index + run) == Some(&'`') {
            run += 1;
        }
        let mut end = index + run;
        let mut closed = false;
        while end < chars.len() {
            if chars[end] == '`' {
                let mut run2 = 0;
                while chars.get(end + run2) == Some(&'`') {
                    run2 += 1;
                }
                if run2 == run {
                    spans.push(chars[index + run..end].iter().collect());
                    index = end + run2;
                    closed = true;
                    break;
                }
                end += run2;
            } else {
                end += 1;
            }
        }
        // The return doubles as loop termination: an unclosed run
        // must exit here, or `index` never advances past it.
        if !closed {
            return Err(format!("{doc}: unclosed backtick run"));
        }
    }
    Ok(spans)
}

/// Candidate item names inside one span: a bare name, or each `::`
/// segment that parses as a name (a trailing `()` is stripped).
fn span_names(span: &str) -> Vec<String> {
    let flat: String = span.split_whitespace().collect::<Vec<_>>().join(" ");
    let flat = flat.strip_suffix("()").unwrap_or(&flat).trim();
    if is_name(flat) {
        return vec![flat.to_owned()];
    }
    if !flat.contains("::") {
        return Vec::new();
    }
    flat.split("::")
        .filter(|seg| is_name(seg.trim()))
        .map(|seg| seg.trim().to_owned())
        .collect()
}

/// Every backticked MIRRORS name in a doc must appear in that doc's own
/// fence rows (as an item last segment or a claim). Colocated proof:
/// each doc vouches for exactly what it mentions.
fn mention_failures(
    docs: &[(String, String)],
    rows: &[Row],
    mirrors_names: &BTreeSet<String>,
) -> Vec<String> {
    let mut failures = Vec::new();
    let mut by_doc: BTreeMap<&str, BTreeSet<String>> = BTreeMap::new();
    for row in rows {
        let entry = by_doc.entry(row.doc.as_str()).or_default();
        if let Some(last) = row.path.rsplit("::").next() {
            let last = last.strip_suffix("()").unwrap_or(last);
            entry.insert(last.to_owned());
        }
        entry.extend(row.claims.iter().cloned());
    }
    let empty = BTreeSet::new();
    for (doc, text) in docs {
        let covered = by_doc.get(doc.as_str()).unwrap_or(&empty);
        let mut missing = BTreeSet::new();
        let spans = match code_spans(doc, text) {
            Ok(spans) => spans,
            Err(error) => {
                failures.push(error);
                continue;
            }
        };
        for span in spans {
            for name in span_names(&span) {
                if mirrors_names.contains(&name) && !covered.contains(&name) {
                    missing.insert(name);
                }
            }
        }
        for name in missing {
            failures.push(format!(
                "{doc}: mentions `{name}` with no fence row covering it"
            ));
        }
    }
    failures
}

/// Doc path hygiene: no line pins (``path:NNN``), no `...` placeholders;
/// every repo-looking path must exist (at base, on disk, or crate-
/// relative on disk). Runtime (`/...`) and ephemeral (`tmp/`, `target/`)
/// spans are out of scope by construction.
fn path_failures(root: &Path, crate_dir: &Path, docs: &[(String, String)]) -> Vec<String> {
    let mut failures = Vec::new();
    for (doc, text) in docs {
        let spans = match code_spans(doc, text) {
            Ok(spans) => spans,
            Err(error) => {
                failures.push(error);
                continue;
            }
        };
        for span in spans {
            if span.contains("...") {
                failures.push(format!("{doc}: unresolvable path span `{span}`"));
                continue;
            }
            if has_line_pin(&span) {
                failures.push(format!("{doc}: line pin `{span}` (no line pins)"));
                continue;
            }
            if !looks_like_repo_path(&span) {
                continue;
            }
            let exists = base_path_exists(root, &span)
                || crate_dir.join(&span).exists()
                || root.join(&span).exists();
            if !exists {
                failures.push(format!(
                    "{doc}: `{span}` names nothing (base, root or crate)"
                ));
            }
        }
    }
    failures
}

fn has_line_pin(span: &str) -> bool {
    // A colon directly followed by a digit (`path:NNN`). `Type::assoc`
    // never matches: the char after `:` is another colon or a letter.
    span.as_bytes()
        .windows(2)
        .any(|w| w[0] == b':' && w[1].is_ascii_digit())
}

fn looks_like_repo_path(span: &str) -> bool {
    span.contains('/')
        && !span.contains(char::is_whitespace)
        && !span.contains("://")
        && !span.starts_with('/')
        && !span.starts_with("tmp/")
        && !span.starts_with("target/")
}

/// Oracle span mirror. Duplicates `oracle/build.rs`' cut table
/// deliberately; `oracle_cuts_match_build_table` below fails loudly if
/// the two drift apart.
const ORACLE_SPANS: &[(usize, usize)] = &[(13, 259), (424, 671)];
const ORACLE_SPAN_FILE: &str = "src/caller_metadata.rs";

/// Files the oracle keeps whole (span = the entire file).
const WHOLE_FILES: &[&str] = &[
    "src/scope/inventory_cgroup.rs",
    "src/caller_metadata/acquisition.rs",
    "src/process/cgroup_context.rs",
];

/// Canonical MIRRORS enumeration of one text: top-level items in file
/// order (name, sha), variants as `Enum::Variant` right after their
/// enum, impl blocks as `Type::impl` in position. Imports, extern
/// crates, test-gated items and test modules are not ported surface.
/// Anything else is fail-closed.
fn enumerate_mirror_items(text: &str) -> Result<Vec<(String, String)>, String> {
    let parsed = resolve_file(text)?;
    let file: syn::File = syn::parse_file(text).map_err(|e| format!("syn parse failed: {e}"))?;
    // Impl blocks name `Type::impl` when unique, `Type::impl[i]` in file
    // order when several share a type.
    let mut impl_seen: BTreeMap<String, usize> = BTreeMap::new();
    let mut out = Vec::new();
    for item in &file.items {
        if matches!(item, syn::Item::Use(_) | syn::Item::ExternCrate(_)) {
            continue;
        }
        let raw = match item {
            syn::Item::Fn(item) => Some(item.sig.ident.to_string()),
            syn::Item::Struct(item) => Some(item.ident.to_string()),
            syn::Item::Enum(item) => Some(item.ident.to_string()),
            syn::Item::Union(item) => Some(item.ident.to_string()),
            syn::Item::Trait(item) => Some(item.ident.to_string()),
            syn::Item::Const(item) => Some(item.ident.to_string()),
            syn::Item::Static(item) => Some(item.ident.to_string()),
            syn::Item::Type(item) => Some(item.ident.to_string()),
            syn::Item::Mod(item) => Some(item.ident.to_string()),
            syn::Item::Impl(item) => match item.self_ty.as_ref() {
                syn::Type::Path(path) if path.qself.is_none() => path
                    .path
                    .segments
                    .last()
                    .map(|s| format!("{}::impl", s.ident)),
                _ => None,
            },
            _ => None,
        };
        let Some(raw) = raw else {
            return Err("unhandled top-level item".to_owned());
        };
        let name = match raw.rsplit_once("::impl") {
            Some((head, "")) => {
                let total = parsed.items.get(&raw).map_or(0, Vec::len);
                if total > 1 {
                    let seen = impl_seen.entry(raw.clone()).or_default();
                    let name = format!("{head}::impl[{seen}]");
                    *seen += 1;
                    name
                } else {
                    raw
                }
            }
            _ => raw,
        };
        let found = resolve_path(&parsed, &name).map_err(|e| format!("{name}: {e}"))?;
        if found.test_context {
            continue;
        }
        out.push((name.clone(), found.sha256.clone()));
        // Variants ride with their enum, in declaration order.
        if let syn::Item::Enum(en) = item {
            for variant in &en.variants {
                let vpath = format!("{name}::{}", variant.ident);
                let found = resolve_path(&parsed, &vpath).map_err(|e| format!("{vpath}: {e}"))?;
                out.push((vpath, found.sha256.clone()));
            }
        }
    }
    Ok(out)
}

fn check_mirror_file(failures: &mut Vec<String>, rows: &[Row], file: &str, text: &str) {
    let enumerated = match enumerate_mirror_items(text) {
        Ok(enumerated) => enumerated,
        Err(error) => {
            failures.push(format!("{file}: {error}"));
            return;
        }
    };
    let fenced: Vec<(String, String)> = rows
        .iter()
        .filter(|r| r.doc == "MIRRORS.md" && r.file == file)
        .map(|r| (r.path.clone(), r.sha.clone()))
        .collect();
    if enumerated != fenced {
        failures.push(format!(
            "{file}: canonical enumeration differs from MIRRORS fence\n want {enumerated:?}\n got  {fenced:?}"
        ));
    }
}

/// MIRRORS completeness: the fence rows for each ported file must be
/// exactly the canonical enumeration (paths and shas, in file order) —
/// whole files enumerated whole, the grammar file as its oracle spans.
/// This closes the loop both ways: forgotten items RED (no silent
/// omission from the ported surface) and the oracle line cuts are
/// proved to cover exactly whole items (a cut through an item breaks
/// parsing or the comparison). Lines stay the mechanical extraction;
/// items are the verified contract.
fn mirrors_complete_failures(root: &Path, rows: &[Row], spans: &[(usize, usize)]) -> Vec<String> {
    let mut failures = Vec::new();
    for file in WHOLE_FILES {
        match base_file_text(root, file) {
            Ok(text) => check_mirror_file(&mut failures, rows, file, &text),
            Err(error) => failures.push(error),
        }
    }
    match base_file_text(root, ORACLE_SPAN_FILE) {
        Ok(text) => {
            let lines: Vec<&str> = text.lines().collect();
            // Each span must parse standalone (a cut through an item
            // breaks its span); the fence pins their concatenation.
            let mut enumerated = Vec::new();
            for (start, end) in spans {
                if start < &1 || end < start || end > &lines.len() {
                    failures.push(format!("span {start}-{end} out of range"));
                    continue;
                }
                let cut = lines[start - 1..*end].join("\n");
                match enumerate_mirror_items(&cut) {
                    Ok(items) => enumerated.extend(items),
                    Err(error) => {
                        failures.push(format!("span {start}-{end}: {error}"));
                    }
                }
            }
            let fenced: Vec<(String, String)> = rows
                .iter()
                .filter(|r| r.doc == "MIRRORS.md" && r.file == ORACLE_SPAN_FILE)
                .map(|r| (r.path.clone(), r.sha.clone()))
                .collect();
            if enumerated != fenced {
                failures.push(format!(
                    "{ORACLE_SPAN_FILE}: span enumeration differs from MIRRORS fence\n want {enumerated:?}\n got  {fenced:?}"
                ));
            }
        }
        Err(error) => failures.push(error),
    }
    failures
}

fn crate_dir() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR"))
}

fn load_rows() -> (Vec<(String, String)>, Vec<Row>) {
    let root = workspace_root();
    resolve::assert_base_available(&root).expect("pinned base resolves");
    let docs = crate_docs(&crate_dir());
    let rows = parse_fences(&docs).expect("fences parse");
    (docs, rows)
}

#[test]
fn rows_resolve_and_match() {
    let (_docs, rows) = load_rows();
    let root = workspace_root();
    let (_resolved, failures) = verify_forward(&root, &rows);
    assert!(
        failures.is_empty(),
        "forward failures:\n{}",
        failures.join("\n")
    );
}

#[test]
fn reverse_coverage_closed() {
    let (_docs, rows) = load_rows();
    let root = workspace_root();
    let (resolved, forward) = verify_forward(&root, &rows);
    assert!(
        forward.is_empty(),
        "forward failures:\n{}",
        forward.join("\n")
    );
    let mut names = mirrors_top_names(&rows);
    assert!(!names.is_empty(), "MIRRORS fence holds no names");
    // Private helpers cannot be named cross-file: intersect with the
    // public names of the defining files (any `pub` form counts).
    let mut public = BTreeSet::new();
    for file in DEFINING_FILES {
        let text = base_file_text(&root, file).expect("defining file at base");
        public.extend(top_level_public(&text).expect("defining file parses"));
    }
    names.retain(|name| public.contains(name));
    assert!(!names.is_empty(), "no public MIRRORS names");
    let temp = tempfile::tempdir().expect("tempdir for base tree");
    extract_base_tree(&root, temp.path()).expect("extract base tree");
    let mut files = Vec::new();
    for rel in base_rs_files(&root).expect("base file list") {
        let disk = temp.path().join(&rel);
        let text = std::fs::read_to_string(&disk)
            .unwrap_or_else(|_| panic!("base file unreadable after extract: {rel}"));
        files.push((rel, text));
    }
    assert!(!files.is_empty(), "base tree walk found no files");
    let (hits, mut failures) = collect_hits(&files, &names);
    failures.extend(cover_failures(&rows, &resolved, &hits));
    assert!(
        failures.is_empty(),
        "reverse failures:\n{}",
        failures.join("\n")
    );
}

#[test]
fn prose_mentions_covered() {
    let (docs, rows) = load_rows();
    let names = mirrors_all_names(&rows);
    let failures = mention_failures(&docs, &rows, &names);
    assert!(
        failures.is_empty(),
        "mention failures:\n{}",
        failures.join("\n")
    );
}

#[test]
fn doc_paths_exist() {
    let (docs, _rows) = load_rows();
    let root = workspace_root();
    let failures = path_failures(&root, &crate_dir(), &docs);
    assert!(
        failures.is_empty(),
        "path failures:\n{}",
        failures.join("\n")
    );
}

/// Oracle cut drift check, pure over the build text so the sweep
/// can plant a drifted table directly.
fn oracle_cuts_present(build: &str, spans: &[(usize, usize)]) -> Vec<String> {
    let mut missing = Vec::new();
    for (start, end) in spans {
        if !build.contains(&format!("({start}, {end})")) {
            missing.push(format!(
                "build.rs cut table drifted from ORACLE_SPANS {start}-{end}"
            ));
        }
    }
    missing
}

#[test]
fn oracle_cuts_match_build_table() {
    let build = std::fs::read_to_string(crate_dir().join("oracle/build.rs")).expect("build.rs");
    let missing = oracle_cuts_present(&build, ORACLE_SPANS);
    assert!(missing.is_empty(), "{}", missing.join("\n"));
}

#[test]
fn mirrors_complete() {
    let (_docs, rows) = load_rows();
    let root = workspace_root();
    let failures = mirrors_complete_failures(&root, &rows, ORACLE_SPANS);
    assert!(
        failures.is_empty(),
        "completeness failures:\n{}",
        failures.join("\n")
    );
}

#[test]
fn row_counts_pinned() {
    let (_docs, rows) = load_rows();
    let failures = count_failures(&rows, EXPECTED_COUNTS);
    assert!(
        failures.is_empty(),
        "count failures:\n{}",
        failures.join("\n")
    );
}

// ---------------------------------------------------------------------------
// Negatives: each plants one defect class and asserts the check REDs it.
// The round sweep weakens each rule in turn; these tests are the killers.
// ---------------------------------------------------------------------------

fn planted_row(doc: &str, file: &str, path: &str, sha: &str, claims: &[&str]) -> Row {
    Row {
        doc: doc.to_owned(),
        file: file.to_owned(),
        path: path.to_owned(),
        sha: sha.to_owned(),
        claims: claims.iter().map(ToString::to_string).collect(),
    }
}

fn planted_item(sha: &str, kind: &str, test_context: bool, idents: &[&str]) -> ResolvedItem {
    ResolvedItem {
        sha256: sha.to_owned(),
        idents: idents.iter().map(ToString::to_string).collect(),
        test_context,
        kind: kind.to_owned(),
    }
}

const ZERO_SHA: &str = "0000000000000000000000000000000000000000000000000000000000000000";

#[test]
fn negative_phantom_file() {
    let root = workspace_root();
    let rows = vec![planted_row(
        "CALLERS.md",
        "src/nope.rs",
        "foo",
        ZERO_SHA,
        &["Bar"],
    )];
    let (_resolved, failures) = verify_forward(&root, &rows);
    assert_eq!(failures.len(), 1, "want exactly the phantom: {failures:?}");
    assert!(
        failures[0].contains("phantom file"),
        "wrong error: {}",
        failures[0]
    );
}

#[test]
fn negative_phantom_item() {
    let root = workspace_root();
    let rows = vec![planted_row(
        "MIRRORS.md",
        "src/caller_metadata.rs",
        "NopeMissing",
        ZERO_SHA,
        &[],
    )];
    let (_resolved, failures) = verify_forward(&root, &rows);
    assert_eq!(failures.len(), 1, "want exactly the phantom: {failures:?}");
    assert!(
        failures[0].contains("zero matches"),
        "wrong error: {}",
        failures[0]
    );
}

#[test]
fn negative_ambiguous_item() {
    let parsed =
        resolve_file("#[cfg(a)] fn twin() {}\n#[cfg(b)] fn twin() {}\n").expect("snippet parses");
    let error = resolve_path(&parsed, "twin").expect_err("twins must be ambiguous");
    assert!(error.contains("2 matches"), "wrong error: {error}");
}

#[test]
fn negative_impl_ordinal() {
    let parsed =
        resolve_file("struct T;\nimpl T {\n fn a(&self) {}\n}\nimpl T {\n fn b(&self) {}\n}\n")
            .expect("snippet parses");
    let err = resolve_path(&parsed, "T::impl").expect_err("two impls are ambiguous");
    assert!(err.contains("2 matches"), "wrong error: {err}");
    let first = resolve_path(&parsed, "T::impl[0]").expect("ordinal 0");
    let second = resolve_path(&parsed, "T::impl[1]").expect("ordinal 1");
    assert_ne!(first.sha256, second.sha256);
    let err = resolve_path(&parsed, "T::impl[2]").expect_err("ordinal 2 is out of range");
    assert!(err.contains("out of range"), "wrong error: {err}");
}

#[test]
fn negative_twin_method_ordinal() {
    // Two trait impls each define `from`: the bare path is ambiguous
    // and each twin resolves by file-order ordinal; an ordinal row
    // covers the collapsed reverse hit.
    let parsed = resolve_file(
        "struct T;\nstruct A;\nstruct B;\nimpl From<A> for T {\n fn from(_: A) -> Self { T }\n}\nimpl From<B> for T {\n fn from(_: B) -> Self { T }\n}\n",
    )
    .expect("snippet parses");
    let err = resolve_path(&parsed, "T::from").expect_err("twin methods are ambiguous");
    assert!(err.contains("2 matches"), "wrong error: {err}");
    let first = resolve_path(&parsed, "T::from[0]").expect("ordinal 0");
    let second = resolve_path(&parsed, "T::from[1]").expect("ordinal 1");
    assert_ne!(first.sha256, second.sha256);
    let err = resolve_path(&parsed, "T::from[2]").expect_err("ordinal 2 is out of range");
    assert!(err.contains("out of range"), "wrong error: {err}");
    let hit = Hit {
        file: "src/snippet.rs".to_owned(),
        path: "T::from".to_owned(),
        name: "A".to_owned(),
    };
    let row = planted_row(
        "CALLERS.md",
        "src/snippet.rs",
        "T::from[0]",
        ZERO_SHA,
        &["A"],
    );
    let mut resolved = BTreeMap::new();
    resolved.insert(
        ("src/snippet.rs".to_owned(), "T::from[0]".to_owned()),
        planted_item(ZERO_SHA, "method", false, &["A"]),
    );
    assert!(cover_failures(&[row], &resolved, &[hit]).is_empty());
}

#[test]
fn negative_wrong_sha() {
    let root = workspace_root();
    let text = base_file_text(&root, "src/caller_metadata.rs").expect("base file");
    let parsed = resolve_file(&text).expect("base parses");
    let item = resolve_path(&parsed, "parse_cgroup_membership").expect("real item");
    let mut bad = item.sha256.clone();
    bad.replace_range(0..1, if bad.starts_with('0') { "1" } else { "0" });
    let row = planted_row(
        "MIRRORS.md",
        "src/caller_metadata.rs",
        "parse_cgroup_membership",
        &bad,
        &[],
    );
    let failures = check_row_rules(&row, item);
    assert_eq!(failures.len(), 1, "want exactly the drift: {failures:?}");
    assert!(
        failures[0].contains("sha drift"),
        "wrong error: {}",
        failures[0]
    );
}

#[test]
fn negative_callers_requires_claim() {
    let row = planted_row("CALLERS.md", "src/x.rs", "user", ZERO_SHA, &[]);
    let item = planted_item(ZERO_SHA, "fn", false, &["Ported"]);
    let failures = check_row_rules(&row, &item);
    assert_eq!(
        failures.len(),
        1,
        "want exactly the claim rule: {failures:?}"
    );
    assert!(
        failures[0].contains("must claim"),
        "wrong error: {}",
        failures[0]
    );
}

#[test]
fn negative_bad_claim() {
    let row = planted_row("MIRRORS.md", "src/x.rs", "user", ZERO_SHA, &["NopeMissing"]);
    let item = planted_item(ZERO_SHA, "fn", false, &["Ported"]);
    let failures = check_row_rules(&row, &item);
    assert_eq!(
        failures.len(),
        1,
        "want exactly the claim rule: {failures:?}"
    );
    assert!(
        failures[0].contains("names no ident"),
        "wrong error: {}",
        failures[0]
    );
}

#[test]
fn negative_nontest_mod_row_covers_exact_only() {
    // Anti-blanket: a production module row attests its own tokens
    // (exact hit covered) but never its descendants (their hit stays
    // uncovered). The mod row is allowed; the blanket is not.
    let row = planted_row("CALLERS.md", "src/x.rs", "helpers", ZERO_SHA, &["Ported"]);
    let item = planted_item(ZERO_SHA, "mod", false, &["Ported"]);
    assert!(check_row_rules(&row, &item).is_empty());
    let mut resolved = BTreeMap::new();
    resolved.insert(("src/x.rs".to_owned(), "helpers".to_owned()), item);
    let own = Hit {
        file: "src/x.rs".to_owned(),
        path: "helpers".to_owned(),
        name: "Ported".to_owned(),
    };
    assert!(cover_failures(std::slice::from_ref(&row), &resolved, &[own]).is_empty());
    let inner = Hit {
        file: "src/x.rs".to_owned(),
        path: "helpers::user".to_owned(),
        name: "Ported".to_owned(),
    };
    let cover = cover_failures(&[row], &resolved, &[inner]);
    assert_eq!(cover.len(), 1, "descendant must stay uncovered: {cover:?}");
    assert!(
        cover[0].contains("uncovered use"),
        "wrong error: {}",
        cover[0]
    );
}

#[test]
fn negative_test_mod_row_passes_rules() {
    // Positive control: a test-context module row with a present claim
    // and matching sha is clean.
    let row = planted_row("CALLERS.md", "src/x.rs", "tests", ZERO_SHA, &["Ported"]);
    let item = planted_item(ZERO_SHA, "mod", true, &["Ported"]);
    assert!(check_row_rules(&row, &item).is_empty());
}

#[test]
fn negative_uncovered_hit() {
    let files = vec![(
        "src/snippet.rs".to_owned(),
        "fn user() {\n let control = CollectionControl::new();\n}\n".to_owned(),
    )];
    let names: BTreeSet<String> = ["CollectionControl".to_owned()].into_iter().collect();
    let (hits, failures) = collect_hits(&files, &names);
    assert!(failures.is_empty(), "collect must be clean: {failures:?}");
    assert_eq!(hits.len(), 1, "want the one hit: {hits:?}");
    assert_eq!(hits[0].path, "user");
    let resolved = BTreeMap::new();
    let cover = cover_failures(&[], &resolved, &hits);
    assert_eq!(cover.len(), 1, "want exactly uncovered: {cover:?}");
    assert!(
        cover[0].contains("uncovered use"),
        "wrong error: {}",
        cover[0]
    );
}

#[test]
fn negative_mod_hit_includes_descendants() {
    // A module's token stream contains its children: a name used in a
    // nested fn hits the module too, so module-row claims verify
    // against the union. Guards the merge-on-pop in the resolver.
    let files = vec![(
        "src/snippet.rs".to_owned(),
        "mod tests {\n fn u() {\n let c = CollectionControl::new();\n }\n}\n".to_owned(),
    )];
    let names: BTreeSet<String> = ["CollectionControl".to_owned()].into_iter().collect();
    let (hits, failures) = collect_hits(&files, &names);
    assert!(failures.is_empty(), "collect must be clean: {failures:?}");
    assert_eq!(hits.len(), 2, "want fn + module hits: {hits:?}");
    assert!(hits.iter().any(|h| h.path == "tests::u"));
    assert!(hits.iter().any(|h| h.path == "tests"));
}

#[test]
fn negative_use_import_is_no_hit() {
    let files = vec![(
        "src/snippet.rs".to_owned(),
        "use other::CollectionControl;\nfn user() {}\n".to_owned(),
    )];
    let names: BTreeSet<String> = ["CollectionControl".to_owned()].into_iter().collect();
    let (hits, failures) = collect_hits(&files, &names);
    assert!(failures.is_empty(), "collect must be clean: {failures:?}");
    assert!(hits.is_empty(), "bare use must not hit: {hits:?}");
}

#[test]
fn negative_impl_header_hit_shape() {
    // Documents the pseudo-path: header idents attribute to `Type::impl`
    // and are covered by a parent-type row.
    let files = vec![(
        "src/snippet.rs".to_owned(),
        "struct Local;\nimpl From<CollectionControl> for Local {}\n".to_owned(),
    )];
    let names: BTreeSet<String> = ["CollectionControl".to_owned()].into_iter().collect();
    let (hits, failures) = collect_hits(&files, &names);
    assert!(failures.is_empty(), "collect must be clean: {failures:?}");
    assert_eq!(hits.len(), 1, "want the header hit: {hits:?}");
    assert_eq!(hits[0].path, "Local::impl");
    let row = planted_row("CALLERS.md", "src/snippet.rs", "Local", ZERO_SHA, &[]);
    let mut resolved = BTreeMap::new();
    resolved.insert(
        ("src/snippet.rs".to_owned(), "Local".to_owned()),
        planted_item(ZERO_SHA, "struct", false, &[]),
    );
    assert!(cover_failures(&[row], &resolved, &hits).is_empty());
}

#[test]
fn negative_tripwire_fires_on_gap() {
    let full: BTreeSet<String> = ["a", "b"].into_iter().map(str::to_owned).collect();
    let attributed: BTreeSet<String> = ["a"].into_iter().map(str::to_owned).collect();
    let use_idents = BTreeSet::new();
    assert!(!check_attribution(&full, &attributed, &use_idents));
    let use_idents: BTreeSet<String> = ["b"].into_iter().map(str::to_owned).collect();
    assert!(check_attribution(&full, &attributed, &use_idents));
}

#[test]
fn negative_mention_without_row() {
    let docs = vec![(
        "X.md".to_owned(),
        "uses `CollectionControl` today\n".to_owned(),
    )];
    let names: BTreeSet<String> = ["CollectionControl".to_owned()].into_iter().collect();
    let failures = mention_failures(&docs, &[], &names);
    assert_eq!(failures.len(), 1, "want exactly the mention: {failures:?}");
    assert!(
        failures[0].contains("no fence row"),
        "wrong error: {}",
        failures[0]
    );
}

#[test]
fn negative_mention_covered_by_claim() {
    // Positive control: the name in claims covers the mention.
    let docs = vec![(
        "X.md".to_owned(),
        "uses `CollectionControl` today\n".to_owned(),
    )];
    let names: BTreeSet<String> = ["CollectionControl".to_owned()].into_iter().collect();
    let rows = vec![planted_row(
        "X.md",
        "src/y.rs",
        "user",
        ZERO_SHA,
        &["CollectionControl"],
    )];
    assert!(mention_failures(&docs, &rows, &names).is_empty());
}

#[test]
fn negative_missing_path() {
    let root = workspace_root();
    let docs = vec![("X.md".to_owned(), "see `src/nope.rs` here\n".to_owned())];
    let failures = path_failures(&root, &crate_dir(), &docs);
    assert_eq!(failures.len(), 1, "want exactly the path: {failures:?}");
    assert!(
        failures[0].contains("names nothing"),
        "wrong error: {}",
        failures[0]
    );
}

#[test]
fn negative_line_pin() {
    let root = workspace_root();
    let docs = vec![("X.md".to_owned(), "see `src/x.rs:12` here\n".to_owned())];
    let failures = path_failures(&root, &crate_dir(), &docs);
    assert_eq!(failures.len(), 1, "want exactly the pin: {failures:?}");
    assert!(
        failures[0].contains("line pin"),
        "wrong error: {}",
        failures[0]
    );
}

#[test]
fn negative_ellipsis_path() {
    let root = workspace_root();
    let docs = vec![("X.md".to_owned(), "see `a/.../b.rs` here\n".to_owned())];
    let failures = path_failures(&root, &crate_dir(), &docs);
    assert_eq!(failures.len(), 1, "want exactly the ellipsis: {failures:?}");
    assert!(
        failures[0].contains("unresolvable"),
        "wrong error: {}",
        failures[0]
    );
}

#[test]
fn negative_span_short() {
    // Off-by-one cut breaks the span parse (line 259 closes an item):
    // the cut error names the span.
    let (_docs, rows) = load_rows();
    let root = workspace_root();
    let failures = mirrors_complete_failures(&root, &rows, &[(13, 258), (424, 671)]);
    assert!(
        failures.iter().any(|f| f.contains("span 13-258:")),
        "want the cut error: {failures:?}"
    );
}

#[test]
fn negative_span_dropped() {
    // Spans that parse but do not cover the fence: the comparison
    // (not the cut parser) must RED.
    let (_docs, rows) = load_rows();
    let root = workspace_root();
    let failures = mirrors_complete_failures(&root, &rows, &[(13, 259)]);
    assert_eq!(
        failures.len(),
        1,
        "want exactly the comparison: {failures:?}"
    );
    assert!(
        failures[0].contains("span enumeration differs"),
        "wrong error: {}",
        failures[0]
    );
}

#[test]
fn negative_mirrors_row_missing() {
    // Dropping one MIRRORS row REDs completeness (when rows exist;
    // with an empty fence the span side already mismatches).
    let (_docs, mut rows) = load_rows();
    let root = workspace_root();
    if let Some(at) = rows.iter().position(|r| r.doc == "MIRRORS.md") {
        rows.remove(at);
    }
    let failures = mirrors_complete_failures(&root, &rows, ORACLE_SPANS);
    assert!(!failures.is_empty(), "missing row must RED");
}

#[test]
fn negative_count_mismatch() {
    let failures = count_failures(&[], &[("X.md", 1)]);
    assert_eq!(failures.len(), 1, "want exactly the count: {failures:?}");
}

#[test]
fn negative_malformed_fence_row() {
    let docs = vec![(
        "X.md".to_owned(),
        "```items\nonly-two\tcols\n```\n".to_owned(),
    )];
    let errors = parse_fences(&docs).expect_err("malformed row must RED");
    assert_eq!(errors.len(), 1, "want exactly the format: {errors:?}");
    assert!(
        errors[0].contains("5 tab columns"),
        "wrong error: {}",
        errors[0]
    );
}

#[test]
fn negative_fn_only_suffix() {
    // A struct and a fn may share a name (different namespaces): the
    // bare path is ambiguous and `()` selects the fn.
    let parsed = resolve_file("struct Twin;\nfn Twin() {}\n").expect("snippet parses");
    let err = resolve_path(&parsed, "Twin").expect_err("twin namespaces are ambiguous");
    assert!(err.contains("2 matches"), "wrong error: {err}");
    let only = resolve_path(&parsed, "Twin()").expect("suffix selects the fn");
    assert_eq!(only.kind, "fn");
}

#[test]
fn negative_bad_sha_cell() {
    let docs = vec![(
        "X.md".to_owned(),
        "```items\nsrc/x.rs\tuser\tZZZ\t-\trole\n```\n".to_owned(),
    )];
    let errors = parse_fences(&docs).expect_err("bad sha must RED");
    assert_eq!(errors.len(), 1, "want exactly the sha: {errors:?}");
    assert!(errors[0].contains("bad sha"), "wrong error: {}", errors[0]);
}

#[test]
fn negative_bad_claim_cell() {
    let docs = vec![(
        "X.md".to_owned(),
        format!("```items\nsrc/x.rs\tuser\t{ZERO_SHA}\t9bad\trole\n```\n"),
    )];
    let errors = parse_fences(&docs).expect_err("bad claim must RED");
    assert_eq!(
        errors.len(),
        2,
        "want the cell and empty-list errors: {errors:?}"
    );
    assert!(errors.iter().all(|e| e.contains("bad claim")));
}

#[test]
fn negative_bad_role_cell() {
    let docs = vec![(
        "X.md".to_owned(),
        format!("```items\nsrc/x.rs\tuser\t{ZERO_SHA}\t-\t`code`\n```\n"),
    )];
    let errors = parse_fences(&docs).expect_err("bad role must RED");
    assert_eq!(errors.len(), 1, "want exactly the role: {errors:?}");
    assert!(errors[0].contains("bad role"), "wrong error: {}", errors[0]);
}

#[test]
fn negative_bad_file_cell() {
    let docs = vec![(
        "X.md".to_owned(),
        format!("```items\nsrc/x y.rs\tuser\t{ZERO_SHA}\t-\trole\n```\n"),
    )];
    let errors = parse_fences(&docs).expect_err("bad file must RED");
    assert_eq!(errors.len(), 1, "want exactly the file: {errors:?}");
    assert!(errors[0].contains("bad file"), "wrong error: {}", errors[0]);
}

#[test]
fn negative_bad_item_cell() {
    let docs = vec![(
        "X.md".to_owned(),
        format!("```items\nsrc/x.rs\tmy item\t{ZERO_SHA}\t-\trole\n```\n"),
    )];
    let errors = parse_fences(&docs).expect_err("bad item must RED");
    assert_eq!(errors.len(), 1, "want exactly the item: {errors:?}");
    assert!(errors[0].contains("bad item"), "wrong error: {}", errors[0]);
}

#[test]
fn negative_defining_file_skipped() {
    // Self-uses inside a defining file are ported surface, not
    // consumers: the reverse walk never reports them.
    let files = vec![(
        "src/scope/inventory_cgroup.rs".to_owned(),
        "fn user() {\n let control = CollectionControl::new();\n}\n".to_owned(),
    )];
    let names: BTreeSet<String> = ["CollectionControl".to_owned()].into_iter().collect();
    let (hits, failures) = collect_hits(&files, &names);
    assert!(failures.is_empty(), "collect must be clean: {failures:?}");
    assert!(hits.is_empty(), "defining file must not hit: {hits:?}");
}

#[test]
fn negative_nested_fence() {
    let docs = vec![("X.md".to_owned(), "```items\n```items\n```\n".to_owned())];
    let errors = parse_fences(&docs).expect_err("nested fence must RED");
    assert!(
        errors.iter().any(|e| e.contains("nested")),
        "want nested: {errors:?}"
    );
}

#[test]
fn negative_unterminated_fence() {
    let docs = vec![(
        "X.md".to_owned(),
        "```items\nsrc/x.rs\ta\tb\tc\td\n".to_owned(),
    )];
    let errors = parse_fences(&docs).expect_err("unterminated fence must RED");
    assert!(
        errors.iter().any(|e| e.contains("unterminated")),
        "want open: {errors:?}"
    );
}

#[test]
fn negative_tripwire_wiring_reports_gap() {
    // A planted attribution gap (real tokens, empty attribution) must
    // fire through the wiring, not just the pure predicate.
    let text = "fn user() {\n let control = CollectionControl::new();\n}\n";
    let resolved = ResolvedFile {
        items: BTreeMap::new(),
        use_idents: BTreeSet::new(),
    };
    let failures = tripwire_failures("src/snippet.rs", text, &resolved);
    assert_eq!(failures.len(), 1, "want exactly the tripwire: {failures:?}");
    assert!(
        failures[0].contains("tripwire fired"),
        "wrong error: {}",
        failures[0]
    );
}

#[test]
fn negative_oracle_cut_drifted() {
    let build = "const SPANS: &[(usize, usize)] = &[(13, 259)];\n";
    let missing = oracle_cuts_present(build, ORACLE_SPANS);
    assert_eq!(
        missing.len(),
        1,
        "want exactly the drifted span: {missing:?}"
    );
    assert!(
        missing[0].contains("424-671"),
        "wrong error: {}",
        missing[0]
    );
}

#[test]
fn negative_unclosed_backtick() {
    let docs = vec![(
        "X.md".to_owned(),
        "uses `CollectionControl today\n".to_owned(),
    )];
    let names: BTreeSet<String> = ["CollectionControl".to_owned()].into_iter().collect();
    let failures = mention_failures(&docs, &[], &names);
    assert_eq!(
        failures.len(),
        1,
        "want exactly the unclosed run: {failures:?}"
    );
    assert!(
        failures[0].contains("unclosed"),
        "wrong error: {}",
        failures[0]
    );
}

#[test]
fn negative_unterminated_code_fence() {
    let docs = vec![("X.md".to_owned(), "```sh\necho hi\n".to_owned())];
    let root = workspace_root();
    let failures = path_failures(&root, &crate_dir(), &docs);
    assert_eq!(failures.len(), 1, "want exactly the fence: {failures:?}");
    assert!(
        failures[0].contains("unterminated"),
        "wrong error: {}",
        failures[0]
    );
}

#[test]
fn negative_double_colon_is_not_pin() {
    // Positive control: `Type::assoc` spans are names, never line pins.
    let root = workspace_root();
    let docs = vec![("X.md".to_owned(), "see `Type::assoc` here\n".to_owned())];
    assert!(path_failures(&root, &crate_dir(), &docs).is_empty());
}

#[test]
fn unit_top_level_public_forms() {
    let found = resolve::top_level_public(
        "pub struct A;\npub(crate) struct B;\npub(super) struct C;\nstruct D;\n",
    )
    .expect("snippet parses");
    let names: BTreeSet<String> = ["A", "B", "C"].into_iter().map(str::to_owned).collect();
    assert_eq!(found, names);
}

#[test]
fn unit_strict_ancestor() {
    assert!(is_strict_ancestor("a", "a::b"));
    assert!(is_strict_ancestor("a::b", "a::b::c"));
    assert!(!is_strict_ancestor("a", "a"));
    assert!(!is_strict_ancestor("a::b", "a::bc"));
    assert!(!is_strict_ancestor("a", "ab::c"));
    assert!(!is_strict_ancestor("a::b", "a"));
}

#[test]
fn unit_span_names() {
    assert_eq!(
        span_names("CollectionControl"),
        vec!["CollectionControl".to_owned()]
    );
    assert_eq!(
        span_names("Type::method"),
        vec!["Type".to_owned(), "method".to_owned()]
    );
    assert_eq!(span_names("answer()"), vec!["answer".to_owned()]);
    assert!(span_names("16 KiB").is_empty());
    assert!(span_names("a/b").is_empty());
    assert!(span_names("TODO(81-X6)").is_empty());
}

#[test]
fn unit_code_spans() {
    let text = "a `one` b\n```sh\necho `hidden`\n```\nc `two words` d\n";
    let spans = code_spans("X.md", text).expect("spans");
    assert_eq!(spans, vec!["one".to_owned(), "two words".to_owned()]);
    assert!(code_spans("X.md", "a `oops\n").is_err());
    assert!(code_spans("X.md", "```sh\necho hi\n").is_err());
}
