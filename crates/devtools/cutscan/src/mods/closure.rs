//! SPDX-License-Identifier: GPL-3.0-or-later
//! SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
//! split-from: crates/devtools/cutscan/src/mods.rs

use super::*;

/// How the lenient resolver mapped a file. Provenance, never the
/// filename extension, decides what a dep-info entry is: rustc
/// accepts a `#[path]` module file with any extension, so filtering
/// by `.rs` would hide compiled sources (round-6 F1).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum FileProvenance {
    /// A `mod` target (any extension): mapped and walked.
    Module,
    /// A literal `include!` target (any extension): mapped, never
    /// walked (included content joins the includer's scope, which the
    /// naive walk does not model; modules hiding in it surface as
    /// dep-info diffs).
    Include,
    /// A literal `include_str!`/`include_bytes!` target (any
    /// extension): inert data, mapped, never walked.
    IncludeData,
}

/// Lenient closure from `rel`: the file map with per-file
/// provenance, the `OUT_DIR`-concat suffixes to evaluate against the
/// unit's supplied candidates, every include-adjacent invocation by
/// file, and every R2/R3 token hit by file (for the shape gate and
/// the allowlist).
#[derive(Debug)]
pub struct LenientClosure {
    pub files: HashMap<String, FileProvenance>,
    pub out_dir_suffixes: Vec<String>,
    pub raw: Vec<(String, LenientRawInclude)>,
    pub use_aliases: Vec<(String, LenientUseAlias)>,
    pub macro_defs: Vec<(String, LenientMacroDef)>,
}

/// Lenient closure file set from `rel` with per-file provenance:
/// filename-naive ownership plus exact inline-path and path-loaded
/// base tracking, first-visit wins, first-existing pick,
/// cfg-pruned, include targets mapped, everything undecidable
/// skipped (the dep-info comparison backstops every skip).
/// Provenance precedence is Module, then Include, then IncludeData.
/// Literal `include!` targets are walked as Rust source recursively
/// (round 9): their mods resolve, their includes record, and their
/// macro bodies face the token nets — everything included as code
/// is scanned exactly like a `.rs` file.
pub fn closure_files_lenient(
    source_root: &Path,
    rel: &str,
    is_active: &dyn Fn(&str) -> bool,
) -> Result<LenientClosure, String> {
    if !source_root.join(rel).is_file() {
        return Err(format!("depcheck {rel}: crate root is not a readable file"));
    }
    let mut walked = HashSet::new();
    let mut closure = LenientClosure {
        files: HashMap::new(),
        out_dir_suffixes: Vec::new(),
        raw: Vec::new(),
        use_aliases: Vec::new(),
        macro_defs: Vec::new(),
    };
    collect_lenient(
        source_root,
        rel,
        (rel, false),
        FileProvenance::Module,
        is_active,
        &mut walked,
        &mut closure,
    )?;
    Ok(closure)
}

/// Record an include mapping, upgrading toward compilation: Module
/// beats everything, Include beats IncludeData. A file the walk
/// reached as a module, or that any `include!` compiles, never
/// faces the data-ambiguity veto for lack of ordering luck.
pub(super) fn record_include_mapping(
    files: &mut HashMap<String, FileProvenance>,
    joined: String,
    prov: FileProvenance,
) {
    files
        .entry(joined)
        .and_modify(|kept| {
            if (*kept == FileProvenance::IncludeData && prov != FileProvenance::IncludeData)
                || (*kept == FileProvenance::Include && prov == FileProvenance::Module)
            {
                *kept = prov;
            }
        })
        .or_insert(prov);
}

/// Logical directory for declarations in scope context
/// `base_rel`/`base_via_path`: the base file's own base (mod-rs-like
/// for `mod.rs`/`main.rs`/`lib.rs` names, top-level test roots, and
/// `#[path]`-loaded files; `<stem>/` otherwise) plus the inline
/// segments. Modules use their own file as context; `include!`
/// targets inherit their includer's (their content splices into the
/// includer's scope, exactly like rustc). The `main.rs`/`lib.rs`
/// filename rule stays naive by design (only the dep-info diff can
/// tell a non-root `lib.rs` apart); everything else here matches
/// rustc exactly.
pub(super) fn lenient_inline_base(
    base_rel: &str,
    base_via_path: bool,
    inline_path: &[String],
) -> String {
    let file_name = base_rel.rsplit('/').next().unwrap_or(base_rel);
    let mut base = if base_via_path
        || file_name == "mod.rs"
        || file_name == "main.rs"
        || file_name == "lib.rs"
        || is_top_level_tests_file(base_rel)
    {
        parent_dir(base_rel)
    } else {
        let stem = file_name.strip_suffix(".rs").unwrap_or(file_name);
        join_segment(&parent_dir(base_rel), stem)
    };
    for segment in inline_path {
        base = join_segment(&base, segment);
    }
    base
}

/// Base directory for one naive declaration. Plain mods resolve
/// from the logical directory always. Explicit `#[path]` joins the
/// scope file's own directory at top level (probed: a top-level path
/// ignores the stem rule) but the logical directory when
/// inline-nested (probed: `m.rs` + `mod outer` + `#[path]` lands under
/// `m/outer/`).
pub(super) fn lenient_decl_base(base_rel: &str, base_via_path: bool, decl: &LenientDecl) -> String {
    if decl.path.is_some() && decl.inline_path.is_empty() {
        parent_dir(base_rel)
    } else {
        lenient_inline_base(base_rel, base_via_path, &decl.inline_path)
    }
}

/// `scope` is the `(file, via_path)` whose directory context
/// resolves this file's `mod` declarations: a module's own file, or
/// the includer's for `include!` targets (spliced scope).
pub(super) fn collect_lenient(
    root: &Path,
    rel: &str,
    scope: (&str, bool),
    prov: FileProvenance,
    is_active: &dyn Fn(&str) -> bool,
    walked: &mut HashSet<String>,
    closure: &mut LenientClosure,
) -> Result<(), String> {
    // First visit wins (naive aliasing included: a `#[path]` alias of
    // an already-walked file walks nothing new, and any ownership
    // divergence surfaces as a dep-info diff).
    if !walked.insert(rel.to_string()) {
        return Ok(());
    }
    // Include-compiled targets must read and tokenize (round 9):
    // rustc parses them, so an unreadable or unparseable one is a
    // typed refusal, never a silent skip. Module files keep the
    // lenient empty-on-unreadable rule (diff-backstopped).
    let text = match std::fs::read_to_string(root.join(rel)) {
        Ok(text) => text,
        Err(_) if prov == FileProvenance::Include => {
            return Err(format!("depcheck: unreadable include! target: {rel}"));
        }
        Err(_) => return Ok(()),
    };
    if prov == FileProvenance::Include && syn::parse_file(&text).is_err() {
        return Err(format!("depcheck: unparseable include! target: {rel}"));
    }
    // The walk's own provenance upgrades any earlier include
    // record (precedence); the walk governs recursion.
    record_include_mapping(&mut closure.files, rel.to_string(), prov);
    let found = mods_of_source_lenient(&text, is_active);
    for decl in found.decls {
        let base = lenient_decl_base(scope.0, scope.1, &decl);
        let candidates = match &decl.path {
            Some(path) => vec![join_unbounded(&base, path)],
            None => vec![
                join_segment(&base, &format!("{}.rs", decl.name)),
                join_segment(&join_segment(&base, &decl.name), "mod.rs"),
            ],
        };
        if let Some(child) = candidates
            .into_iter()
            .find(|candidate| root.join(candidate).is_file())
        {
            collect_lenient(
                root,
                &child,
                (&child, decl.path.is_some()),
                FileProvenance::Module,
                is_active,
                walked,
                closure,
            )?;
        }
    }
    // Include targets join the set WITHOUT marking walked: finding a
    // file through an include must never block its later module walk
    // (and vice versa). Provenance follows the Module > Include >
    // IncludeData precedence (never walk order). Literal `include!`
    // targets are then walked as Rust source recursively (round 9):
    // everything included as code is scanned exactly like a `.rs`
    // file, so compiled content cannot hide macros or includes.
    for include in &found.includes {
        let joined = join_unbounded(&parent_dir(rel), &include.target);
        if !include.data_only && !root.join(&joined).is_file() {
            // A literal `include!` target that cannot be read
            // refuses (round 9 rule 1); unprovable activity is no
            // excuse, and successful builds never have one.
            return Err(format!(
                "depcheck: unreadable include! target: {joined} (via {rel}:{})",
                include.line
            ));
        }
        if root.join(&joined).is_file() {
            record_include_mapping(
                &mut closure.files,
                joined.clone(),
                if include.data_only {
                    FileProvenance::IncludeData
                } else {
                    FileProvenance::Include
                },
            );
            if !include.data_only {
                collect_lenient(
                    root,
                    &joined,
                    scope,
                    FileProvenance::Include,
                    is_active,
                    walked,
                    closure,
                )?;
            }
        }
    }
    closure.out_dir_suffixes.extend(found.out_dir_suffixes);
    closure
        .raw
        .extend(found.raw.into_iter().map(|raw| (rel.to_string(), raw)));
    closure.use_aliases.extend(
        found
            .use_aliases
            .into_iter()
            .map(|hit| (rel.to_string(), hit)),
    );
    closure.macro_defs.extend(
        found
            .macro_defs
            .into_iter()
            .map(|hit| (rel.to_string(), hit)),
    );
    Ok(())
}

/// Canonicalize one compared path against the source root.
pub(super) fn canon_path(source_root: &Path, path: &str) -> Result<PathBuf, String> {
    let joined = if path.starts_with('/') {
        PathBuf::from(path)
    } else {
        source_root.join(path)
    };
    joined.canonicalize().map_err(|error| {
        format!(
            "depcheck: cannot resolve '{path}' against '{}': {error} (stale dep-info?)",
            source_root.display()
        )
    })
}

/// Render a canonical path for diff output (repo-relative when inside
/// the source root, absolute otherwise).
pub(super) fn display_path(source_root: &Path, path: &Path) -> String {
    let Ok(root) = source_root.canonicalize() else {
        return path.display().to_string();
    };
    path.strip_prefix(&root)
        .map(|rel| rel.display().to_string())
        .unwrap_or_else(|_| path.display().to_string())
}

/// Compare a resolver file set against dep-info prereqs EXACTLY
/// over EVERY entry: filename extension never proves an entry is
/// not Rust input (rustc accepts a `#[path]` module file with any
/// extension). Each dep-info entry passes ONLY by scanner
/// provenance: mapped by the resolver (module, `include!`, literal
/// `include_str!`/`include_bytes!` target, or evaluated
/// `OUT_DIR`-concat target — any extension). Data-only mappings
/// additionally need an allowlist row each (checked before this
/// comparison); anything here unexplained is a typed refusal naming
/// the file: resolver-only entries, dep-info-only `.rs` files
/// (unmapped sources), and dep-info-only non-`.rs` files with
/// unknown provenance (unmapped, whatever their bytes).
pub fn compare_sets(
    source_root: &Path,
    crate_rel: &str,
    resolver: &HashMap<String, FileProvenance>,
    depinfo: &[String],
) -> Result<(), String> {
    let mut resolver_set = HashSet::new();
    for rel in resolver.keys() {
        resolver_set.insert(canon_path(source_root, rel)?);
    }
    let mut depinfo_set = HashSet::new();
    for entry in depinfo {
        depinfo_set.insert(canon_path(source_root, entry)?);
    }
    let mut only_resolver: Vec<String> = resolver_set
        .difference(&depinfo_set)
        .map(|path| display_path(source_root, path))
        .collect();
    let mut only_source: Vec<String> = Vec::new();
    let mut unknown_provenance: Vec<String> = Vec::new();
    for path in depinfo_set.difference(&resolver_set) {
        let shown = display_path(source_root, path);
        if shown.ends_with(".rs") {
            only_source.push(shown);
        } else {
            // Unmapped, whatever the bytes: no scanner provenance,
            // no passage (round-7 F2: content sniffing removed).
            unknown_provenance.push(shown);
        }
    }
    only_resolver.sort();
    only_source.sort();
    unknown_provenance.sort();
    if !only_resolver.is_empty() || !only_source.is_empty() || !unknown_provenance.is_empty() {
        return Err(format!(
            "depcheck {crate_rel}: resolver-only: [{}]; dep-info-only: [{}]{}",
            only_resolver.join(", "),
            only_source.join(", "),
            if unknown_provenance.is_empty() {
                String::new()
            } else {
                format!("; unknown-provenance: [{}]", unknown_provenance.join(", "))
            }
        ));
    }
    Ok(())
}

/// Cross-check the naive resolver file set for the crate rooted at
/// `crate_rel` against rustc dep-info text EXACTLY. `out_dirs` are
/// the unit's supplied OUT_DIR candidates (typed provenance): when
/// the walk recorded `concat!(env!("OUT_DIR"), ...)` suffixes, the
/// unique candidate whose evaluated paths all appear in dep-info is
/// selected and its paths map as data; zero or several consistent
/// candidates refuse. `allow` authorizes data-only mappings by site:
/// every data-only-mapped site needs a row, and every data row must
/// fire (staleness). Returns the mapped file count on success.
/// Refuses when the dep-info does not even list the crate root
/// (wrong or stale unit selected); any other unexplained entry
/// (either side, any extension) is a typed refusal naming the file
/// (see `compare_sets`).
pub fn depcheck(
    source_root: &Path,
    crate_rel: &str,
    depinfo_text: &str,
    is_active: &dyn Fn(&str) -> bool,
    out_dirs: &[PathBuf],
    allow: &Allowlist,
) -> Result<usize, String> {
    let prereqs = parse_depinfo(depinfo_text)?;
    let mut closure = closure_files_lenient(source_root, crate_rel, is_active)?;
    let root_canon = canon_path(source_root, crate_rel)?;
    let mut listed = false;
    for entry in &prereqs {
        if canon_path(source_root, entry).is_ok_and(|path| path == root_canon) {
            listed = true;
            break;
        }
    }
    if !listed {
        return Err(format!(
            "depcheck {crate_rel}: dep-info does not list the crate root (wrong unit?)"
        ));
    }
    map_out_dir_targets(source_root, crate_rel, &mut closure, &prereqs, out_dirs)?;
    let mut used: std::collections::HashSet<usize> = std::collections::HashSet::new();
    check_triple_rows(crate_rel, &closure, allow, &mut used)?;
    let count = closure.files.len();
    compare_sets(source_root, crate_rel, &closure.files, &prereqs)?;
    allow.check_stale(
        &used,
        &[
            "include",
            "include_str",
            "include_bytes",
            "include_bytes_aligned",
            "attribute-doc",
        ],
        crate_rel,
    )?;
    Ok(count)
}

/// Every include-family site needs an exact triple row
/// (round 9 rule 2): `(including file, macro kind, literal
/// target-or-suffix)`, with attribute position forcing the
/// `attribute-doc` kind. Matching is exact and lineless: identical
/// sites share one row, and no row authorizes another target.
/// Unrowed sites refuse as ambiguous (a data include may launder
/// compilation; an `include!` site needs explicit compilation
/// authorization). Non-literal shapes without a recorded literal
/// belong to the gate (absolute). Consumed row indices go into
/// `used` for the staleness check.
pub(super) fn check_triple_rows(
    crate_rel: &str,
    closure: &LenientClosure,
    allow: &Allowlist,
    used: &mut std::collections::HashSet<usize>,
) -> Result<(), String> {
    let mut unrowed: Vec<String> = Vec::new();
    for (rel, raw) in &closure.raw {
        let last = raw.path.rsplit("::").next().unwrap_or(&raw.path);
        let known = last == "include"
            || last == "include_str"
            || last == "include_bytes"
            || last == "include_bytes_aligned";
        if !known {
            continue;
        }
        let kind = if raw.pos == MacroPos::Attr {
            "attribute-doc"
        } else {
            last
        };
        let detail = match &raw.shape {
            LenientArgShape::Literal(target) => target.clone(),
            LenientArgShape::OutDirConcat(suffix) | LenientArgShape::ManifestConcat(suffix) => {
                suffix.clone()
            }
            LenientArgShape::Other => continue,
        };
        let site = format!("{rel}:{}", raw.line);
        if !allow.consume_triple(used, rel, kind, &detail) {
            unrowed.push(format!("{site} -> {detail}"));
        }
    }
    unrowed.sort();
    unrowed.dedup();
    if !unrowed.is_empty() {
        return Err(format!(
            "depcheck {crate_rel}: ambiguous-provenance: [{}]",
            unrowed.join(", ")
        ));
    }
    Ok(())
}

/// Evaluate recorded `OUT_DIR`-concat suffixes against the supplied
/// candidates. A candidate is consistent when every evaluated path
/// resolves into the dep-info set; exactly one consistent candidate
/// maps its paths as data (data rows still authorize each site).
/// Vacuous (returns `None`) when no suffix was recorded. Refusals
/// name the suffixes and the candidate count: the caller must supply
/// the unit's OUT_DIR (twin: build-layout discovery; CLI: --out-dir).
/// Returns the selected candidate for per-site target resolution.
pub(super) fn map_out_dir_targets(
    source_root: &Path,
    crate_rel: &str,
    closure: &mut LenientClosure,
    prereqs: &[String],
    out_dirs: &[PathBuf],
) -> Result<Option<PathBuf>, String> {
    let mut suffixes = closure.out_dir_suffixes.clone();
    suffixes.sort();
    suffixes.dedup();
    if suffixes.is_empty() {
        return Ok(None);
    }
    let mut depinfo_set = HashSet::new();
    for entry in prereqs {
        if let Ok(canon) = canon_path(source_root, entry) {
            depinfo_set.insert(canon);
        }
    }
    let mut consistent: Vec<&PathBuf> = Vec::new();
    for candidate in out_dirs {
        let base = candidate.display().to_string();
        let mut ok = true;
        for suffix in &suffixes {
            // String concatenation, exactly like `concat!` (the
            // suffix starts with `/`, so this is not path joining).
            let evaluated = format!("{base}{suffix}");
            match canon_path(source_root, &evaluated) {
                Ok(canon) if depinfo_set.contains(&canon) => {}
                _ => {
                    ok = false;
                    break;
                }
            }
        }
        if ok {
            consistent.push(candidate);
        }
    }
    if consistent.len() != 1 {
        return Err(format!(
            "depcheck {crate_rel}: OUT_DIR unestablished for {} recorded suffix(es) \
             ({} of {} candidate(s) consistent with dep-info)",
            suffixes.len(),
            consistent.len(),
            out_dirs.len(),
        ));
    }
    let base = consistent[0].display().to_string();
    for suffix in &suffixes {
        record_include_mapping(
            &mut closure.files,
            format!("{base}{suffix}"),
            FileProvenance::IncludeData,
        );
    }
    Ok(Some(consistent[0].clone()))
}
