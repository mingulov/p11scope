//! SPDX-License-Identifier: GPL-3.0-or-later
//! SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
//! Shared caller-map check library: fence parsing, forward
//! resolution, reverse coverage, mention/path/count/mirror/oracle
//! rules. Included by both test targets; behavior-neutral home for
//! the logic the ratchet split moved out of `caller_map.rs`.

#![allow(dead_code)]

use super::resolve::{
    ResolvedFile, ResolvedItem, assert_base_available, base_file_text, base_path_exists,
    is_strict_ancestor, item_token_idents, resolve_file, resolve_file_fast, resolve_path,
    workspace_root,
};
use super::roles::{role_kind_ok, role_shape_ok, split_mirror_role};
use std::collections::{BTreeMap, BTreeSet};
use std::path::{Path, PathBuf};

/// Docs scanned for ```items fences (every crate-root `.md` is scanned;
//  counts below must cover each scanned file or the check REDs).
pub fn crate_docs(crate_dir: &Path) -> Vec<(String, String)> {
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
/// `-`), and the `role` cell. Outside MIRRORS the role is human
/// documentation (single line, no backticks); MIRRORS roles are a
/// checked vocabulary (`ported <kind>` vs `oracle-only <kind>`) and
/// copies of a MIRRORS row in other docs must repeat it verbatim.
#[derive(Clone, Debug)]
pub struct Row {
    pub doc: String,
    pub file: String,
    pub path: String,
    pub sha: String,
    pub claims: Vec<String>,
    pub role: String,
}

/// Extract every ```items fence row from every doc. Malformed rows RED.
pub fn parse_fences(docs: &[(String, String)]) -> Result<Vec<Row>, Vec<String>> {
    let mut rows = Vec::new();
    let mut errors = Vec::new();
    for (doc, text) in docs {
        let mut in_fence = false;
        for (index, line) in text.lines().enumerate() {
            let trimmed = line.trim_end();
            // A mistyped header (```items extra) must RED, never
            // silently skip validation of the rows beneath it. Only
            // outside a fence: inside, such a line is a malformed row
            // and keeps its row error.
            if !in_fence && trimmed.starts_with("```items") && trimmed != "```items" {
                errors.push(format!("{doc}: mistyped ```items fence header {trimmed:?}"));
                continue;
            }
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
            if doc == "MIRRORS.md" {
                match split_mirror_role(role) {
                    Some((_, kind)) if role_shape_ok(path, kind) => {}
                    Some((_, kind)) => errors.push(format!(
                        "{doc}:{line_no}: role kind {kind:?} contradicts path shape {path:?}"
                    )),
                    None => errors.push(format!(
                        "{doc}:{line_no}: bad role cell {role:?} (want `ported <kind>` or `oracle-only <kind>`)"
                    )),
                }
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
                role: role.to_owned(),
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

pub fn is_name(word: &str) -> bool {
    !word.is_empty()
        && word.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'_')
        && !word.bytes().next().is_some_and(|b| b.is_ascii_digit())
}

/// Expected fence row count per doc. Deliberate tripwire: adding or
/// removing rows means updating these numbers in the same patch.
pub const EXPECTED_COUNTS: &[(&str, usize)] = &[
    ("CALLERS.md", 169),
    ("DIFFS.md", 18),
    ("MIRRORS.md", 152),
    ("MUTATION.md", 10),
    ("ORACLE.md", 0),
    ("README.md", 7),
];

pub fn count_failures(rows: &[Row], expected: &[(&str, usize)]) -> Vec<String> {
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
pub fn resolve_all(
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
pub fn check_row_rules(row: &Row, item: &ResolvedItem) -> Vec<String> {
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
    if row.doc == "MIRRORS.md"
        && let Some((_, kind)) = split_mirror_role(&row.role)
        && !role_kind_ok(kind, &item.kind)
    {
        failures.push(format!(
            "{here}: role kind {kind:?} contradicts resolved item kind {:?}",
            item.kind
        ));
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
pub fn verify_forward(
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

pub fn actual_block(file: &str, path: &str, item: &ResolvedItem) -> String {
    format!(
        "\n actual row (review before pasting):\n{file}\t{path}\t{}",
        item.sha256
    )
}

/// Reverse universe: PORTED top-level MIRRORS names only (no `::`).
/// Oracle-only rows are not ported surface: their consumers are in-app
/// backend users, not crate callers, so they never enter the walk.
/// Variant names are deliberately excluded: bare words like `Complete`
/// or `Pid` would match unrelated idents tree-wide. Qualified variant
/// uses (`Enum::Variant`) always carry the enum name, so they are
/// covered through it; bare variant uses need an explicit variant
/// import, and a base-wide audit (see the class table) shows no
/// external file imports one — the defining files are excluded from
/// the walk by construction.
pub fn mirrors_top_names(rows: &[Row]) -> BTreeSet<String> {
    rows.iter()
        .filter(|r| r.doc == "MIRRORS.md" && !r.path.contains("::"))
        .filter(|r| split_mirror_role(&r.role).is_some_and(|(ported, _)| ported))
        .map(|r| r.path.strip_suffix("()").unwrap_or(&r.path).to_owned())
        .collect()
}

/// Mention universe: every MIRRORS last segment except `impl`
/// pseudo-segments (prose never cites those; method bodies are pinned
/// through their impl rows). Variants included: prose cites them bare.
/// Oracle-only names included: prose cites the retained seam, and each
/// citing doc still needs its own fence row for the name.
pub fn mirrors_all_names(rows: &[Row]) -> BTreeSet<String> {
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
pub const DEFINING_FILES: &[&str] = &[
    "src/scope/inventory_cgroup.rs",
    "src/caller_metadata/acquisition.rs",
    "src/caller_metadata.rs",
    "src/process/cgroup_context.rs",
];

/// One reverse hit: `name` used as an ident inside `path` of `file`.
/// `nth` is the producing item's index among same-path items in file
/// order (the resolver's `[N]` selector); 0 when the path is unique.
/// Twin uses bind to the twin row that pins them — no ordinal row
/// covers every twin use.
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub struct Hit {
    pub file: String,
    pub path: String,
    pub name: String,
    pub nth: usize,
}

/// Collect hits for `names` over file texts. Pure over text input
/// (the real test feeds the base tree; negatives feed snippets). A
/// file that fails to parse REDs loudly — never skipped silently.
pub fn collect_hits(
    files: &[(String, String)],
    names: &BTreeSet<String>,
) -> (Vec<Hit>, Vec<String>) {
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
            for (nth, item) in items.iter().enumerate() {
                for name in names.intersection(&item.idents) {
                    hits.push(Hit {
                        file: file.clone(),
                        path: path.clone(),
                        name: name.clone(),
                        nth,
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
pub fn check_attribution(
    full: &BTreeSet<String>,
    attributed: &BTreeSet<String>,
    use_idents: &BTreeSet<String>,
) -> bool {
    let mut union = attributed.clone();
    union.extend(use_idents.iter().cloned());
    union == *full
}

pub fn tripwire_failures(file: &str, text: &str, resolved: &ResolvedFile) -> Vec<String> {
    let full = match item_token_idents(text) {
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

/// Coverage: every hit needs an exact row claiming its name, a
/// test-ancestor row, or a parent-type row for `::impl` header hits
/// (one-time classified at author time against the p11-refs evidence;
/// the base is immutable so the classification cannot rot). Twin hits
/// bind to the twin row with the same index: `path[N]` covers only
/// `nth == N` uses. Test-ancestor rows cover wholesale by design (the
/// anti-blanket rule already confines that power to test modules);
/// `::impl` header hits are covered by the parent-type row, whose
/// claims verify against the type's own tokens rather than the header.
pub fn cover_failures(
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
        // Exact pin: the bare path (unique items) or `path[N]` for the
        // Nth twin — the same selector the forward resolver demands,
        // so a row that resolves is the row that covers. A bare row at
        // a twin path still fails forward (ambiguous), loudly.
        let pinned = format!("{}[{}]", hit.path, hit.nth);
        let covered = file_rows.iter().any(|row| {
            (((row.path == hit.path && hit.nth == 0) || row.path == pinned)
                && row.claims.iter().any(|claim| claim == &hit.name))
                || (is_strict_ancestor(&row.path, &hit.path) && is_test_module_row(resolved, row))
                || (hit.path.ends_with("::impl") && row.path == hit.path.trim_end_matches("::impl"))
        });
        if !covered {
            failures.push(format!(
                "uncovered use: {} {} names {} (add a row claiming it or a test-ancestor row)",
                hit.file, hit.path, hit.name
            ));
        }
    }
    failures
}

pub fn is_test_module_row(resolved: &BTreeMap<(String, String), ResolvedItem>, row: &Row) -> bool {
    resolved
        .get(&(row.file.clone(), row.path.clone()))
        .is_some_and(|item| item.kind == "mod" && item.test_context)
}

/// Strip fenced code blocks (line ``` toggles), then pair backtick runs
/// sequentially (run-length aware, multiline spans allowed). An
/// unterminated fence or run REDs: either could hide a span.
pub fn code_spans(doc: &str, text: &str) -> Result<Vec<String>, String> {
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
pub fn span_names(span: &str) -> Vec<String> {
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
pub fn mention_failures(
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
pub fn path_failures(root: &Path, crate_dir: &Path, docs: &[(String, String)]) -> Vec<String> {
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

pub fn has_line_pin(span: &str) -> bool {
    // A colon directly followed by a digit (`path:NNN`). `Type::assoc`
    // never matches: the char after `:` is another colon or a letter.
    span.as_bytes()
        .windows(2)
        .any(|w| w[0] == b':' && w[1].is_ascii_digit())
}

pub fn looks_like_repo_path(span: &str) -> bool {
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
pub const ORACLE_SPANS: &[(usize, usize)] = &[(13, 259), (424, 671)];
pub const ORACLE_SPAN_FILE: &str = "src/caller_metadata.rs";

/// Files the oracle keeps whole (span = the entire file).
pub const WHOLE_FILES: &[&str] = &[
    "src/scope/inventory_cgroup.rs",
    "src/caller_metadata/acquisition.rs",
    "src/process/cgroup_context.rs",
];

/// Canonical MIRRORS enumeration of one text: top-level items in file
/// order (name, sha), variants as `Enum::Variant` right after their
/// enum, impl blocks as `Type::impl` in position. Imports, extern
/// crates, test-gated items and test modules are not ported surface.
/// Anything else is fail-closed.
pub fn enumerate_mirror_items(text: &str) -> Result<Vec<(String, String)>, String> {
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

pub fn check_mirror_file(failures: &mut Vec<String>, rows: &[Row], file: &str, text: &str) {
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
pub fn mirrors_complete_failures(
    root: &Path,
    rows: &[Row],
    spans: &[(usize, usize)],
) -> Vec<String> {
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

pub fn crate_dir() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR"))
}

pub fn load_rows() -> (Vec<(String, String)>, Vec<Row>) {
    let root = workspace_root();
    assert_base_available(&root).expect("pinned base resolves");
    let docs = crate_docs(&crate_dir());
    let rows = parse_fences(&docs).expect("fences parse");
    (docs, rows)
}

/// Oracle cut drift check, pure over the build text so the sweep
/// can plant a drifted table directly.
pub fn oracle_cuts_present(build: &str, spans: &[(usize, usize)]) -> Vec<String> {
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
