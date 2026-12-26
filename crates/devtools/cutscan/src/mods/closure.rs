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
