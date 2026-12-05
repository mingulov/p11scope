//! SPDX-License-Identifier: GPL-3.0-or-later
//! SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
//! `verify`: the proof, computed from the two trees and the spec, never
//! from an edit log. Deny by default. Every file compares byte-exactly
//! (line endings and the final newline included) except declared moved
//! spans, which compare as exact byte sequences at their new location;
//! anything else differing is a refusal. The allowed differences are
//! the six of the plan and nothing else:
//!
//! 1. `.component` inserted directly before `.field`, for a field of
//!    that component — and only for components the plan regrouped
//!    (in code; in strings only at `update` guard rows);
//! 2. in `struct Engine`: the listed fields removed, one component
//!    field added;
//! 3. the component struct: the same field tokens, attributes included,
//!    with `pub(super)`;
//! 4. in the constructor literal: the same `field: expression` entries,
//!    each expression token-equal, nested under the component, in the
//!    same relative order;
//! 5. for a lift: the method moved between `impl` blocks, with the
//!    body shortened (`self.component.` to `self.`) when the base is
//!    post-apply or byte-identical when the base is pre-apply (then
//!    the move needs a direct own-field use), and `.component`
//!    inserted at its call sites, in any file;
//! 6. `use` lines copied (and child-adapted) from the struct file into
//!    owner chunks.
//!
//! Regions 2-6 are recomputed from the base tree plus the spec (via the
//! same pure functions `apply` uses) and compared exactly; every other
//! line must pair 1:1 with insertions only. All Rust lexical decisions
//! come from the real lexer ([`crate::lex`]). Compiling proves the
//! rest: a missed site, or a segment at a non-`Engine` receiver, does
//! not compile.

use std::collections::{BTreeMap, BTreeSet};
use std::path::{Path, PathBuf};

use crate::edits::{
    GuardSegment, InsertTable, LineCheck, check_line_pair, guard_line_expected,
    guard_row_expectations,
};
use crate::files::{item_first_line, node_lines, parse_rs};
use crate::lex::Lexed;
use crate::plan::{ComponentState, replay_state};
use crate::report::{Record, Report};
use crate::shape::{StructShape, load_shape};
use crate::spec::Spec;
use crate::{RegroupError, read_text};

/// Rust-file predicate, single-sourced for both the Rust gates and
/// the non-Rust skip (a file named exactly `.rs` counts as Rust).
fn is_rs(rel: &Path) -> bool {
    rel.file_name()
        .is_some_and(|name| name.to_string_lossy().ends_with(".rs"))
}

/// Per-component base/head regroup states (`None` when that side's
/// struct shape does not load). Insertions are proven only for
/// components whose head state is known `Applied`.
struct Transitions<'a> {
    /// Component field name -> (base state, head state).
    states: BTreeMap<&'a str, (Option<ComponentState>, Option<ComponentState>)>,
}

impl<'a> Transitions<'a> {
    /// Components whose head state is known `Applied`: the only ones
    /// whose `.component` insertions verify accepts.
    fn regrouped(&self) -> BTreeSet<&'a str> {
        self.states
            .iter()
            .filter(|(_, (_, head))| matches!(head, Some(ComponentState::Applied)))
            .map(|(field, _)| *field)
            .collect()
    }
}

/// Run `verify` over `base` and `head` with `spec_path`.
pub fn verify(
    spec_path: &Path,
    base: &Path,
    head: &Path,
    names: &[String],
) -> Result<Report, RegroupError> {
    let spec = crate::spec::load(spec_path)?;
    let selected = spec.select(spec_path, names)?;
    let comp_names: Vec<String> = selected.iter().map(|comp| comp.field.clone()).collect();
    let mut report = Report::new("verify", spec_path, &comp_names);

    // Whole-tree file sets, no skips; symlinks refuse (unprovable).
    let (base_all, mut walker_records) = verify_files(base)?;
    let (head_all, mut head_records) = verify_files(head)?;
    walker_records.append(&mut head_records);
    let mut any_changed = !walker_records.is_empty();
    for record in walker_records {
        report.refuse();
        report.push(record);
    }

    // Non-Rust files must be byte-equal (regroup touches none).
    let non_rust = check_non_rust(base, head, &base_all, &head_all)?;
    any_changed |= !non_rust.is_empty();
    for record in non_rust {
        report.refuse();
        report.push(record);
    }

    // Rust files: added, deleted, or classified.
    let mut base_rs: BTreeSet<PathBuf> =
        base_all.into_iter().filter(|rel| is_rs(rel)).collect();
    let head_rs: BTreeSet<PathBuf> =
        head_all.into_iter().filter(|rel| is_rs(rel)).collect();
    for rel in base_rs.symmetric_difference(&head_rs) {
        report.refuse();
        any_changed = true;
        if base_rs.contains(rel) {
            report.push(Record::file(
                "file_deleted",
                rel,
                format!("{} is gone in head", rel.display()),
            ));
        } else {
            report.push(Record::file(
                "file_added",
                rel,
                format!("{} is new in head", rel.display()),
            ));
        }
    }
    base_rs.retain(|rel| head_rs.contains(rel));
    // Per-component transitions, up front: insertion proofs below
    // accept only regrouped components, and coherence ties the moves
    // together. Shapes that do not load leave transitions unknown
    // (insertions for those components refuse; coherence reports the
    // gap when the trees differ).
    let plain = spec.plain_names();
    let base_shape_opt = load_shape(
        &base.join(&spec.target.file),
        &spec.target.name,
        &spec.target.constructor,
        &plain,
    )?
    .ok();
    let head_shape_opt = load_shape(
        &head.join(&spec.target.file),
        &spec.target.name,
        &spec.target.constructor,
        &plain,
    )?
    .ok();
    let mut states = BTreeMap::new();
    for comp in &selected {
        let base_state = base_shape_opt
            .as_ref()
            .map(|shape| replay_state(comp, shape));
        let head_state = head_shape_opt
            .as_ref()
            .map(|shape| replay_state(comp, shape));
        states.insert(comp.field.as_str(), (base_state, head_state));
    }
    let transitions = Transitions { states };
    // Phase 1: the global lifted set. A lifted method's call sites
    // live in any file, so every file's union table needs every
    // file's lifts. Pure derivation, no report writes; denials fire
    // once in phase 2 from the same matcher.
    let mut global: BTreeMap<String, BTreeSet<String>> = BTreeMap::new();
    for rel in &base_rs {
        let base_text = read_text(&base.join(rel))?;
        let head_text = read_text(&head.join(rel))?;
        if base_text == head_text {
            continue;
        }
        let file = parse_rs(&base.join(rel))?;
        let Ok(head_file) = parse_rs(&head.join(rel)) else {
            continue;
        };
        // Files defining their own Engine never lift (forward skips
        // them too): their methods stay out of every table, and any
        // diff there denies through pairing.
        if rel.as_path() != spec.target.file.as_path()
            && crate::lift::defines_local_type(&file, &spec.target.name)
        {
            continue;
        }
        let base_lines: Vec<&str> = base_text.lines().collect();
        let head_lines: Vec<&str> = head_text.lines().collect();
        let (matched, _) = match_file_lifts(
            &file,
            &head_file,
            &base_lines,
            &head_lines,
            &spec.target.name,
            &selected,
        );
        for one in &matched {
            global
                .entry(selected[one.comp].field.clone())
                .or_default()
                .insert(one.head.name.clone());
        }
    }
    // Base-tree method probes for the lift gate: the same
    // collector forward lift uses (UFCS names included). Files the
    // collector skips (local definers) never match below either.
    let (base_methods, base_ufcs) = crate::lift::collect_engine_methods(base, &spec)?;
    // Phase 2: per-file classification with the global table.
    // Identical files skip the gate, unless a guard row names them:
    // rows are checked claims, and an update row on an unchanged
    // line must still prove the rewrite (a hand-made head may carry
    // rows for edits it never made).
    for rel in &base_rs {
        let base_text = read_text(&base.join(rel))?;
        let head_text = read_text(&head.join(rel))?;
        let rowed = spec.guard.iter().any(|row| row.file == *rel);
        if base_text == head_text && !rowed {
            continue;
        }
        if base_text != head_text {
            report.count("files_changed", 1);
            any_changed = true;
        }
        let file = parse_rs(&base.join(rel))?;
        let head_file = match parse_rs(&head.join(rel)) {
            Ok(file) => file,
            Err(error) => {
                report.refuse();
                report.push(Record::file(
                    "parse_refusal",
                    rel,
                    format!("head {} unparsable: {error}", rel.display()),
                ));
                continue;
            }
        };
        classify_file(
            &mut report,
            &spec,
            &selected,
            &global,
            &base_methods,
            &base_ufcs,
            &transitions,
            base_shape_opt.as_ref(),
            base,
            head,
            rel,
            &base_text,
            &head_text,
            &file,
            &head_file,
        )?;
    }
    // Phase 3: per-component state coherence. The region gates check
    // shapes; this ties them together: a component chunk without the
    // struct/constructor move (or vice versa) is not a regroup, even
    // when every region pairs.
    check_coherence(&mut report, &spec, &selected, &transitions, base, head, any_changed)?;
    Ok(report)
}

/// Whether `tree`'s owner file holds the component struct with
/// exactly the moved fields, plus the struct's first line when one
/// is found (a same-named struct with other fields reports its line
/// but counts as absent: the chunk gate reports the content, and a
/// fresh-chunk check must not be satisfied by the wrong block).
/// Unreadable/unparsable owners return `None`: the file-set and
/// parse gates own those verdicts.
fn chunk_present(
    tree: &Path,
    comp: &crate::spec::ComponentSpec,
) -> Result<Option<(bool, usize)>, RegroupError> {
    let text = match read_text(&tree.join(&comp.owner_file)) {
        Ok(text) => text,
        Err(_) => return Ok(None),
    };
    let file: syn::File = match syn::parse_str(&text) {
        Ok(file) => file,
        Err(_) => return Ok(None),
    };
    let want: BTreeSet<&str> = comp.fields.iter().map(String::as_str).collect();
    let mut found: Option<(bool, usize)> = None;
    for item in &file.items {
        if let syn::Item::Struct(item) = item
            && item.ident == comp.struct_name.as_str()
        {
            let (line, _) = node_lines(item);
            let names: BTreeSet<String> = match &item.fields {
                syn::Fields::Named(named) => named
                    .named
                    .iter()
                    .filter_map(|field| field.ident.as_ref().map(ToString::to_string))
                    .collect(),
                _ => BTreeSet::new(),
            };
            let exact = names.iter().map(String::as_str).collect::<BTreeSet<&str>>() == want;
            if exact {
                return Ok(Some((true, line)));
            }
            found.get_or_insert((false, line));
        }
    }
    Ok(Some(found.unwrap_or((false, 1))))
}

/// Per-component state transition over (base, head) shapes plus
/// chunk presence. Allowed: pristine/pristine with no fresh chunk
/// (no-op), pristine/applied with the chunk (forward regroup),
/// applied/applied (replay). Anything else is a typed refusal:
/// partial states, backwards moves, chunks without moves, moves
/// without chunks. Unknown transitions (a side's shape does not
/// load) refuse when the trees differ: an unreadable struct file
/// plus insertion-only diffs elsewhere is not a proof.
fn check_coherence(
    report: &mut Report,
    spec: &Spec,
    selected: &[&crate::spec::ComponentSpec],
    transitions: &Transitions,
    base: &Path,
    head: &Path,
    any_changed: bool,
) -> Result<(), RegroupError> {
    let mut unknown = false;
    for comp in selected {
        let (base_state, head_state) = transitions
            .states
            .get(comp.field.as_str())
            .copied()
            .unwrap_or((None, None));
        let (Some(base_state), Some(head_state)) = (base_state, head_state) else {
            unknown = true;
            continue;
        };
        if matches!(base_state, ComponentState::Partial { .. })
            || matches!(head_state, ComponentState::Partial { .. })
        {
            report.refuse();
            report.push(Record::site(
                "partial_state",
                &spec.target.file,
                1,
                1,
                format!(
                    "component `{}`: partial regroup (base {base_state:?}, head {head_state:?})",
                    comp.field
                ),
            ));
            continue;
        }
        // Unreadable/unparsable owners count as chunk-absent: a
        // chunk that cannot be proven present is not present (the
        // file-set and parse gates own the underlying verdicts when
        // the file was classified; unchanged garbage owners would
        // otherwise pass silently).
        let (chunk_base, _) = chunk_present(base, comp)?.unwrap_or((false, 1));
        let (chunk_head, chunk_line) = chunk_present(head, comp)?.unwrap_or((false, 1));
        match (base_state, head_state) {
            (ComponentState::Pristine, ComponentState::Pristine) => {
                if chunk_head && !chunk_base {
                    report.refuse();
                    report.push(Record::site(
                        "chunk_without_move",
                        &comp.owner_file,
                        chunk_line,
                        1,
                        format!(
                            "component `{}`: fresh chunk but struct and constructor unmoved",
                            comp.field
                        ),
                    ));
                }
            }
            (ComponentState::Pristine, ComponentState::Applied) => {
                if !chunk_head {
                    report.refuse();
                    report.push(Record::site(
                        "move_without_chunk",
                        &comp.owner_file,
                        1,
                        1,
                        format!(
                            "component `{}`: struct and constructor moved but no chunk in {}",
                            comp.field,
                            comp.owner_file.display()
                        ),
                    ));
                }
            }
            (ComponentState::Applied, ComponentState::Applied) => {
                if !chunk_head {
                    report.refuse();
                    report.push(Record::site(
                        "move_without_chunk",
                        &comp.owner_file,
                        1,
                        1,
                        format!(
                            "component `{}`: applied on both sides but no chunk in {}",
                            comp.field,
                            comp.owner_file.display()
                        ),
                    ));
                }
            }
            (ComponentState::Applied, ComponentState::Pristine) => {
                report.refuse();
                report.push(Record::site(
                    "state_regressed",
                    &spec.target.file,
                    1,
                    1,
                    format!(
                        "component `{}`: applied in base, pristine in head (inverse not modelled)",
                        comp.field
                    ),
                ));
            }
            _ => {}
        }
    }
    if unknown && any_changed {
        report.refuse();
        report.push(Record::file(
            "coherence_unproven",
            &spec.target.file,
            "struct shape unreadable on one side while the trees differ".to_string(),
        ));
    }
    Ok(())
}

/// Every non-Rust file in either whole tree must be byte-equal
/// (regroup touches none). Rust selection is [`is_rs`].
fn check_non_rust(
    base: &Path,
    head: &Path,
    base_all: &BTreeSet<PathBuf>,
    head_all: &BTreeSet<PathBuf>,
) -> Result<Vec<Record>, RegroupError> {
    let mut records = Vec::new();
    let union: BTreeSet<PathBuf> = base_all.union(&head_all).cloned().collect();
    for rel in union {
        if is_rs(&rel) {
            continue;
        }
        let in_base = base_all.contains(&rel);
        let in_head = head_all.contains(&rel);
        if in_base && in_head {
            let a = std::fs::read(base.join(&rel)).map_err(|error| RegroupError::Io {
                file: rel.display().to_string(),
                error,
            })?;
            let b = std::fs::read(head.join(&rel)).map_err(|error| RegroupError::Io {
                file: rel.display().to_string(),
                error,
            })?;
            if a != b {
                records.push(Record::file(
                    "non_rust_change",
                    &rel,
                    format!(
                        "{} differs (regroup touches no non-Rust files)",
                        rel.display()
                    ),
                ));
            }
        } else if in_base {
            records.push(Record::file(
                "file_deleted",
                &rel,
                format!("{} is gone in head", rel.display()),
            ));
        } else {
            records.push(Record::file(
                "file_added",
                &rel,
                format!("{} is new in head", rel.display()),
            ));
        }
    }
    Ok(records)
}

/// Every regular file under `root`: verify compares the whole
/// tree with no skip list, so any change outside the declared move
/// set — including under `third-party/` — is a refusal. Symlinks
/// and other non-regular files have no provable contents and become
/// typed refusals instead of being silently skipped. (Clean build
/// artifacts out of scratch trees before verifying; the comparison
/// itself excludes nothing.)
fn verify_files(root: &Path) -> Result<(BTreeSet<PathBuf>, Vec<Record>), RegroupError> {
    let mut out = BTreeSet::new();
    let mut records = Vec::new();
    let mut stack = vec![root.to_path_buf()];
    while let Some(dir) = stack.pop() {
        let entries = std::fs::read_dir(&dir).map_err(|error| RegroupError::Io {
            file: dir.display().to_string(),
            error,
        })?;
        for entry in entries {
            let entry = entry.map_err(|error| RegroupError::Io {
                file: dir.display().to_string(),
                error,
            })?;
            let path = entry.path();
            let file_type = entry.file_type().map_err(|error| RegroupError::Io {
                file: path.display().to_string(),
                error,
            })?;
            let rel = path
                .strip_prefix(root)
                .map_err(|_| RegroupError::Io {
                    file: path.display().to_string(),
                    error: std::io::Error::other("path escapes tree root"),
                })?
                .to_path_buf();
            if file_type.is_dir() {
                stack.push(path);
            } else if file_type.is_file() {
                out.insert(rel);
            } else if file_type.is_symlink() {
                records.push(Record::file(
                    "non_regular_file",
                    &rel,
                    format!(
                        "{} is a symlink (contents unprovable)",
                        rel.display()
                    ),
                ));
            } else {
                records.push(Record::file(
                    "non_regular_file",
                    &rel,
                    format!(
                        "{} is not a regular file (contents unprovable)",
                        rel.display()
                    ),
                ));
            }
        }
    }
    Ok((out, records))
}

/// Attribute an applied pending guard rewrite to its component:
/// the first non-allowed component whose singleton table rewrites
/// the row, if any.
fn pending_owner(
    base_text: &str,
    base_lex: &Lexed,
    row_line: usize,
    selected: &[&crate::spec::ComponentSpec],
    global: &BTreeMap<String, BTreeSet<String>>,
    allowed: &BTreeSet<&str>,
) -> Option<String> {
    for comp in selected {
        if allowed.contains(comp.field.as_str()) {
            continue;
        }
        let mut names: Vec<&str> = comp.fields.iter().map(String::as_str).collect();
        if let Some(methods) = global.get(comp.field.as_str()) {
            names.extend(methods.iter().map(String::as_str));
        }
        let table = InsertTable::new(&[(comp.field.as_str(), names.as_slice())]);
        if guard_row_expectations(base_text, base_lex, row_line, &table)
            .is_some_and(|expected| expected.count > 0)
        {
            return Some(comp.field.clone());
        }
    }
    None
}

/// Attribute a line-pair mismatch to a non-regrouped component:
/// re-prove the pair under each non-allowed component's singleton
/// table (fields plus its globally lifted methods). Returns the
/// first component whose insertions explain the pair, if any.
fn attribute_insertion(
    base: &[u8],
    base_classes: &[crate::lex::Class],
    head: &[u8],
    head_classes: &[crate::lex::Class],
    selected: &[&crate::spec::ComponentSpec],
    global: &BTreeMap<String, BTreeSet<String>>,
    allowed: &BTreeSet<&str>,
) -> Option<String> {
    for comp in selected {
        if allowed.contains(comp.field.as_str()) {
            continue;
        }
        let mut names: Vec<&str> = comp.fields.iter().map(String::as_str).collect();
        if let Some(methods) = global.get(comp.field.as_str()) {
            names.extend(methods.iter().map(String::as_str));
        }
        let table = InsertTable::new(&[(comp.field.as_str(), names.as_slice())]);
        if matches!(
            check_line_pair(base, base_classes, head, head_classes, &table),
            LineCheck::Insertions(_)
        ) {
            return Some(comp.field.clone());
        }
    }
    None
}

#[allow(clippy::too_many_arguments)]
fn classify_file(
    report: &mut Report,
    spec: &Spec,
    selected: &[&crate::spec::ComponentSpec],
    global: &BTreeMap<String, BTreeSet<String>>,
    base_methods: &[crate::lift::EngineMethod],
    base_ufcs: &BTreeSet<String>,
    transitions: &Transitions,
    base_shape_opt: Option<&StructShape>,
    base: &Path,
    _head: &Path,
    rel: &Path,
    base_text: &str,
    head_text: &str,
    file: &syn::File,
    head_file: &syn::File,
) -> Result<(), RegroupError> {
    let base_lex = crate::lex::lex(base_text);
    let head_lex = crate::lex::lex(head_text);
    // Terminator-inclusive lines: pairing and regions compare exact
    // bytes (indices match `lines()` numbering).
    let base_lines: Vec<&str> = base_text.split_inclusive('\n').collect();
    let head_lines: Vec<&str> = head_text.split_inclusive('\n').collect();
    // Masks: 1-based line numbers checked by exact recompute.
    let mut base_mask: BTreeSet<usize> = BTreeSet::new();
    let mut head_mask: BTreeSet<usize> = BTreeSet::new();
    // Insertion proofs accept only regrouped components.
    let allowed = transitions.regrouped();
    let table = union_table(selected, global, &allowed);

    // Base struct shape: every region recompute needs it.
    let Some(base_shape) = base_shape_opt else {
        report.refuse();
        report.push(Record::file(
            "struct_shape",
            &spec.target.file,
            "base struct unreadable",
        ));
        return Ok(());
    };

    // Struct and constructor regions (struct file only).
    if *rel == spec.target.file {
        check_struct_region(
            report,
            spec,
            selected,
            rel,
            &base_lines,
            &head_lines,
            file,
            head_file,
            &base_shape,
            &mut base_mask,
            &mut head_mask,
        )?;
        check_ctor_region(
            report,
            spec,
            selected,
            rel,
            &base_lines,
            &head_lines,
            head_text,
            &base_shape,
            &mut base_mask,
            &mut head_mask,
        )?;
        check_struct_imports(
            report,
            spec,
            selected,
            rel,
            &base_lines,
            &head_lines,
            base_text,
            head_text,
            &base_lex,
            &head_lex,
            &mut base_mask,
            &mut head_mask,
        );
    }

    // Component chunks (owner files).
    for comp in selected {
        if comp.owner_file == *rel {
            check_chunk(
                report,
                spec,
                comp,
                selected,
                base,
                rel,
                base_text,
                head_text,
                &base_lines,
                &head_lines,
                &base_lex,
                &head_lex,
                file,
                head_file,
                &base_shape,
                &mut base_mask,
                &mut head_mask,
            )?;
        }
    }

    // Lifted methods, derived from the diff (same file only).
    derive_lifts(
        report,
        spec,
        selected,
        global,
        base_methods,
        base_ufcs,
        &allowed,
        rel,
        base_text,
        head_text,
        &base_lines,
        &head_lines,
        &base_lex,
        &head_lex,
        file,
        head_file,
        &mut base_mask,
        &mut head_mask,
    )?;

    // Pair every unmasked line (positional, terminator-inclusive).
    let base_numbers: Vec<usize> = (1..=base_lines.len())
        .filter(|number| !base_mask.contains(number))
        .collect();
    let head_numbers: Vec<usize> = (1..=head_lines.len())
        .filter(|number| !head_mask.contains(number))
        .collect();
    if base_numbers.len() != head_numbers.len() {
        report.refuse();
        report.push(Record::site(
            "line_count",
            rel,
            1,
            1,
            format!(
                "unmasked lines differ: base {} vs head {}",
                base_numbers.len(),
                head_numbers.len()
            ),
        ));
        return Ok(());
    }
    // Base-to-head line map over the rests (positional).
    let rest_map: BTreeMap<usize, usize> = base_numbers
        .iter()
        .zip(head_numbers.iter())
        .map(|(base_no, head_no)| (*base_no, *head_no))
        .collect();

    // Guard update segments for this file: the gated table proves
    // paired lines (insertions only for regrouped components); the
    // full table (what `apply` would write) attributes the rest.
    let all_fields: BTreeSet<&str> =
        selected.iter().map(|comp| comp.field.as_str()).collect();
    let full_table = union_table(selected, global, &all_fields);
    let mut guard_segments: Vec<GuardSegment> = Vec::new();
    // Rows with pending full-table rewrites but no gated rewrite:
    // all pending updates are for non-regrouped components.
    let mut pending_rows: Vec<(usize, crate::edits::GuardExpectation)> = Vec::new();
    for row in &spec.guard {
        if row.file == *rel && row.action == crate::spec::GuardAction::Update {
            let gated = guard_row_expectations(base_text, &base_lex, row.line, &table);
            let full = guard_row_expectations(base_text, &base_lex, row.line, &full_table);
            match (&gated, &full) {
                (Some(gated), _) if gated.count > 0 => {
                    guard_segments.extend(gated.segments.clone());
                }
                (Some(gated), Some(full))
                    if gated.count == 0 && (gated.replayed || full.replayed) => {}
                (Some(_), Some(full)) if full.count > 0 => {
                    pending_rows.push((row.line, full.clone()));
                }
                (None, _) | (_, None) => {
                    report.refuse();
                    report.push(Record::site(
                        "guard_row_stale",
                        rel,
                        row.line,
                        1,
                        "guard row names no string literal here".to_string(),
                    ));
                }
                _ => {
                    report.refuse();
                    report.push(Record::site(
                        "guard_row_stale",
                        rel,
                        row.line,
                        1,
                        "guard row names no moved path to update".to_string(),
                    ));
                }
            }
        }
    }
    // Segments landing on masked lines refuse: masked bytes belong
    // to moved regions, and rows inside moved regions are not
    // modelled (forward would rewrite them before the move, so an
    // honest spec never places rows there).
    for segment in guard_segments.iter().chain(
        pending_rows
            .iter()
            .flat_map(|(_, full)| full.segments.iter()),
    ) {
        if base_mask.contains(&segment.line) {
            report.refuse();
            report.push(Record::site(
                "guard_row_stale",
                rel,
                segment.line,
                1,
                "guard row touches a moved region".to_string(),
            ));
        }
    }
    let guard_lines: BTreeSet<usize> =
        guard_segments.iter().map(|segment| segment.line).collect();
    // Pending rows decide here: head carrying the full rewrite on
    // every spanned line is an insertion without a regroup (named
    // precisely); anything else leaves the row unfulfilled. Both
    // refuse.
    for (row_line, full) in &pending_rows {
        let spanned: BTreeSet<usize> =
            full.segments.iter().map(|segment| segment.line).collect();
        let mut applied = true;
        let mut head_line = *row_line;
        for base_no in &spanned {
            let (Some(head_no), Some((bs, be))) =
                (rest_map.get(base_no).copied(), base_lex.line_range(*base_no))
            else {
                continue;
            };
            head_line = head_no;
            let Some((hs, he)) = head_lex.line_range(head_no) else {
                applied = false;
                break;
            };
            let matches = guard_line_expected(
                &base_text.as_bytes()[bs..be],
                &base_lex.classes()[bs..be],
                bs,
                &full.segments,
            )
            .is_some_and(|(expected, _)| expected == head_text.as_bytes()[hs..he]);
            if !matches {
                applied = false;
                break;
            }
        }
        if applied {
            let owner = pending_owner(base_text, &base_lex, *row_line, selected, global, &allowed)
                .unwrap_or_else(|| "<?>".to_string());
            report.refuse();
            report.push(Record::site(
                "insertion_without_regroup",
                rel,
                head_line,
                1,
                format!(
                    "guard rewrite for `{owner}`, but component `{owner}` did not regroup here"
                ),
            ));
        } else {
            report.refuse();
            report.push(Record::site(
                "guard_row_stale",
                rel,
                head_line,
                1,
                "guard row update not applied here".to_string(),
            ));
        }
    }
    let base_bytes = base_text.as_bytes();
    let head_bytes = head_text.as_bytes();
    let base_classes = base_lex.classes();
    let head_classes = head_lex.classes();
    let mut insertions = 0u64;
    for (base_no, head_no) in base_numbers.iter().zip(head_numbers.iter()) {
        let (Some((bs, be)), Some((hs, he))) = (
            base_lex.line_range(*base_no),
            head_lex.line_range(*head_no),
        ) else {
            report.refuse();
            report.push(Record::site(
                "line_count",
                rel,
                *head_no,
                1,
                "line range out of bounds".to_string(),
            ));
            continue;
        };
        // Guard-affected lines pair against the recomputed
        // expectation (rewritten literal bytes stay opaque); every
        // other line pairs base against head directly.
        let (expected, expected_classes) = if guard_lines.contains(base_no) {
            match guard_line_expected(
                &base_bytes[bs..be],
                &base_classes[bs..be],
                bs,
                &guard_segments,
            ) {
                Some(pair) => pair,
                None => {
                    report.refuse();
                    report.push(Record::site(
                        "guard_row_stale",
                        rel,
                        *head_no,
                        1,
                        "guard segments misaligned; refusing".to_string(),
                    ));
                    continue;
                }
            }
        } else {
            (base_bytes[bs..be].to_vec(), base_classes[bs..be].to_vec())
        };
        let head_line = &head_bytes[hs..he];
        let head_line_classes = &head_classes[hs..he];
        match check_line_pair(
            &expected,
            &expected_classes,
            head_line,
            head_line_classes,
            &table,
        ) {
            LineCheck::Equal => {}
            LineCheck::Insertions(count) => {
                insertions += count as u64;
            }
            LineCheck::Mismatch => {
                // Precise blame when a non-regrouped component
                // explains the pair; plain unexpected otherwise.
                if let Some(comp) = attribute_insertion(
                    &expected,
                    &expected_classes,
                    head_line,
                    head_line_classes,
                    selected,
                    global,
                    &allowed,
                ) {
                    report.refuse();
                    report.push(Record::site(
                        "insertion_without_regroup",
                        rel,
                        *head_no,
                        1,
                        format!(
                            "`.{comp}` inserted, but component `{comp}` did not regroup here"
                        ),
                    ));
                } else {
                    report.refuse();
                    report.push(Record::site(
                        "unexpected_diff",
                        rel,
                        *head_no,
                        1,
                        format!(
                            "line differs: {:?}",
                            String::from_utf8_lossy(head_line)
                        ),
                    ));
                }
            }
            LineCheck::Opaque => {
                report.refuse();
                report.push(Record::site(
                    "opaque_line",
                    rel,
                    *head_no,
                    1,
                    "unexplained difference touches a string or comment".to_string(),
                ));
            }
        }
    }
    report.count("insertions", insertions);
    Ok(())
}

/// Check the struct item: recompute the expected head region from the
/// base region plus the spec (the same function `apply` uses),
/// compare exact bytes, mask both.
#[allow(clippy::too_many_arguments)]
fn check_struct_region(
    report: &mut Report,
    spec: &Spec,
    selected: &[&crate::spec::ComponentSpec],
    rel: &Path,
    base_lines: &[&str],
    head_lines: &[&str],
    file: &syn::File,
    head_file: &syn::File,
    base_shape: &StructShape,
    base_mask: &mut BTreeSet<usize>,
    head_mask: &mut BTreeSet<usize>,
) -> Result<(), RegroupError> {
    let span_of = |parsed: &syn::File, lines: &[&str]| {
        let mut span = None;
        for item in &parsed.items {
            if let syn::Item::Struct(item) = item
                && item.ident == spec.target.name.as_str()
                && matches!(item.fields, syn::Fields::Named(_))
            {
                let (start, end) = node_lines(item);
                let first = item_first_line(lines, &item.attrs, start.min(end));
                span = Some((first, end));
            }
        }
        span
    };
    let (Some((base_first, base_last)), Some((head_first, head_last))) =
        (span_of(file, base_lines), span_of(head_file, head_lines))
    else {
        report.refuse();
        report.push(Record::file(
            "struct_shape",
            rel,
            "struct item missing on either side".to_string(),
        ));
        return Ok(());
    };
    // Mask both spans regardless of outcome.
    for number in base_first..=base_last {
        base_mask.insert(number);
    }
    for number in head_first..=head_last {
        head_mask.insert(number);
    }
    let actual: Vec<String> = head_lines
        .get(head_first - 1..head_last.min(head_lines.len()))
        .unwrap_or_default()
        .iter()
        .map(ToString::to_string)
        .collect();
    let Some(expected) = crate::apply::rebuild_struct_region(
        base_lines,
        base_first,
        base_last,
        base_shape,
        selected,
    ) else {
        report.refuse();
        report.push(Record::site(
            "struct_region",
            rel,
            head_first,
            1,
            "struct region is packed (two components claim one line)".to_string(),
        ));
        return Ok(());
    };
    if expected != actual {
        report.refuse();
        report.push(Record::site(
            "struct_region",
            rel,
            head_first,
            1,
            format!(
                "struct region differs: expected {} lines, head {} lines",
                expected.len(),
                actual.len()
            ),
        ));
    }
    Ok(())
}

/// Check the constructor literal: recompute nesting (the same
/// function `apply` uses), compare exact bytes, mask both.
#[allow(clippy::too_many_arguments)]
fn check_ctor_region(
    report: &mut Report,
    spec: &Spec,
    selected: &[&crate::spec::ComponentSpec],
    rel: &Path,
    base_lines: &[&str],
    head_lines: &[&str],
    head_text: &str,
    base_shape: &StructShape,
    base_mask: &mut BTreeSet<usize>,
    head_mask: &mut BTreeSet<usize>,
) -> Result<(), RegroupError> {
    // Literal spans from shapes (base) and a fresh head parse.
    let (base_first, base_last) = base_shape.literal_lines;
    // Empty declaration set: only spans are read from the head shape.
    let head_shape = load_shape_from_text(
        head_text,
        "head",
        &spec.target.name,
        &spec.target.constructor,
        &BTreeSet::new(),
    )?;
    let Some(head_shape) = head_shape else {
        report.refuse();
        report.push(Record::file(
            "ctor_shape",
            rel,
            "head constructor unreadable",
        ));
        return Ok(());
    };
    let (head_first, head_last) = head_shape.literal_lines;
    for number in base_first..=base_last {
        base_mask.insert(number);
    }
    for number in head_first..=head_last {
        head_mask.insert(number);
    }
    let actual: Vec<String> = head_lines
        .get(head_first - 1..head_last.min(head_lines.len()))
        .unwrap_or_default()
        .iter()
        .map(ToString::to_string)
        .collect();
    let Some(expected) = crate::apply::rebuild_ctor_region(
        base_lines,
        base_first,
        base_last,
        base_shape,
        selected,
    ) else {
        report.refuse();
        report.push(Record::site(
            "ctor_region",
            rel,
            head_first,
            1,
            "constructor region is packed (two components claim one line)".to_string(),
        ));
        return Ok(());
    };
    if expected != actual {
        report.refuse();
        report.push(Record::site(
            "ctor_region",
            rel,
            head_first,
            1,
            format!(
                "constructor region differs: expected {} lines, head {} lines",
                expected.len(),
                actual.len()
            ),
        ));
    }
    Ok(())
}

/// Check the struct file's component imports: per selected child
/// stem, the head must hold exactly one `use self::<stem>::{...};`
/// line (exact bytes, `\n`-terminated) naming the base set plus the
/// selected structs. Stem lines are found by the lexer (real `use`
/// openers, never comment/string text) and parsed by `syn`. Masks
/// both sides' stem lines. Other stems must pair byte-equal.
#[allow(clippy::too_many_arguments)]
fn check_struct_imports(
    report: &mut Report,
    spec: &Spec,
    selected: &[&crate::spec::ComponentSpec],
    rel: &Path,
    base_lines: &[&str],
    head_lines: &[&str],
    base_text: &str,
    head_text: &str,
    base_lex: &Lexed,
    head_lex: &Lexed,
    base_mask: &mut BTreeSet<usize>,
    head_mask: &mut BTreeSet<usize>,
) {
    let deny = |report: &mut Report, kind: &'static str, line: usize, detail: String| {
        report.refuse();
        report.push(Record::site(kind, rel, line, 1, detail));
    };
    /// Stem lines of one side: (1-based line, parsed struct set).
    /// Lines that open a stem-shaped `use` but do not parse land in
    /// `malformed` instead of silently pairing.
    fn stem_lines(
        lines: &[&str],
        text: &str,
        lex: &Lexed,
        stem: &str,
    ) -> (Vec<(usize, BTreeSet<String>)>, Vec<usize>) {
        let prefix = format!("use self::{stem}::");
        let mut matched = Vec::new();
        let mut malformed = Vec::new();
        for (index, _) in lines.iter().enumerate() {
            let line_no = index + 1;
            if !lex.line_opens_use(text, line_no) {
                continue;
            }
            let code = lex.code_bytes_on_line(text, line_no).unwrap_or_default();
            let code_str = std::str::from_utf8(&code).unwrap_or("");
            if !code_str.trim_start().starts_with(&prefix) {
                continue;
            }
            match crate::apply::parse_self_use(code_str, stem) {
                Some(set) => matched.push((line_no, set)),
                None => malformed.push(line_no),
            }
        }
        (matched, malformed)
    }
    let mut stems: BTreeMap<String, BTreeSet<String>> = BTreeMap::new();
    for comp in selected {
        if let crate::spec::OwnerKind::Child { stem } = comp.owner_kind(&spec.target.file) {
            stems
                .entry(stem)
                .or_default()
                .insert(comp.struct_name.clone());
        }
    }
    for (stem, structs) in &stems {
        let (base_matched, base_malformed) = stem_lines(base_lines, base_text, base_lex, stem);
        let (head_matched, head_malformed) = stem_lines(head_lines, head_text, head_lex, stem);
        for line_no in &base_malformed {
            deny(
                report,
                "struct_use_shape",
                *line_no,
                format!("base import for stem `{stem}` is not modelled"),
            );
        }
        for line_no in &head_malformed {
            deny(
                report,
                "struct_use_shape",
                *line_no,
                format!("head import for stem `{stem}` is not modelled"),
            );
        }
        let mut base_set = BTreeSet::new();
        for (line_no, set) in &base_matched {
            base_set.extend(set.iter().cloned());
            base_mask.insert(*line_no);
        }
        for line_no in base_malformed {
            base_mask.insert(line_no);
        }
        let head_at: Vec<usize> = head_matched.iter().map(|(line_no, _)| *line_no).collect();
        for line_no in &head_at {
            head_mask.insert(*line_no);
        }
        for line_no in head_malformed {
            head_mask.insert(line_no);
        }
        let mut expected = base_set.clone();
        expected.extend(structs.iter().cloned());
        if expected.is_empty() {
            if !head_at.is_empty() {
                deny(
                    report,
                    "struct_use",
                    head_at[0],
                    format!("stem `{stem}` gains an import"),
                );
            }
            continue;
        }
        let sorted: Vec<&str> = expected.iter().map(String::as_str).collect();
        let want = format!(
            "{}\n",
            crate::spec::ComponentSpec::import_line(stem, &sorted)
        );
        let exact = head_at.len() == 1
            && head_lines
                .get(head_at[0] - 1)
                .is_some_and(|line| *line == want);
        if !exact {
            deny(
                report,
                "struct_use",
                head_at.first().copied().unwrap_or(1),
                format!("stem `{stem}`: want `{}`", want.trim_end()),
            );
        }
    }
}

/// Load a struct shape from text (verify helper).
fn load_shape_from_text(
    text: &str,
    display: &str,
    struct_name: &str,
    ctor_name: &str,
    declared: &BTreeSet<&str>,
) -> Result<Option<StructShape>, RegroupError> {
    match crate::shape::load_shape_text(text, display, struct_name, ctor_name, declared)? {
        Ok(shape) => Ok(Some(shape)),
        Err(_) => Ok(None),
    }
}

/// Locate a component chunk: the struct block plus, above it, a
/// blank, an optional use-run whose lines satisfy `is_chunk_use`, and
/// the leading blank. Blankness and use-openers come from the lexer
/// (an empty line inside a multi-line string is not a separator).
/// Returns (top line, block end line).
fn chunk_span(
    text: &str,
    lex: &Lexed,
    file: &syn::File,
    struct_name: &str,
    is_chunk_use: &dyn Fn(usize) -> bool,
) -> Result<Option<(usize, usize)>, String> {
    let mut blocks = Vec::new();
    for item in &file.items {
        if let syn::Item::Struct(item) = item
            && item.ident == struct_name
        {
            blocks.push(node_lines(item));
        }
    }
    if blocks.len() > 1 {
        return Err("two component structs".to_string());
    }
    let Some((start, end)) = blocks.into_iter().next() else {
        return Ok(None);
    };
    let above_blank = |top: usize| top > 1 && lex.line_is_blank(top - 1);
    let mut top = start;
    if !above_blank(top) {
        return Err("chunk lacks its leading blank".to_string());
    }
    top -= 1;
    let mut run = 0;
    while top > 1 && is_chunk_use(top - 1) {
        run += 1;
        top -= 1;
    }
    if run > 0 {
        if !above_blank(top) {
            if top > 1 && lex.line_opens_use(text, top - 1) {
                return Err("foreign use above the chunk use-run".to_string());
            }
            return Err("chunk use-run lacks its leading blank".to_string());
        }
        top -= 1;
    }
    // A use line directly above the chunk top does not belong to it.
    if top > 1 && lex.line_opens_use(text, top - 1) {
        return Err("foreign use above the chunk".to_string());
    }
    Ok(Some((top, end)))
}

/// The 2021 std prelude value/type names (the 2024 prelude adds no
/// more of these kinds; pinned with the lane's toolchain): idents that
/// resolve without any import. Used only to excuse provided-but-prelude
/// idents from chunk-use demand, so a redundant prelude import in the
/// struct file does not force a use `apply` never adds. Staleness fails
/// closed (over-refusal on redundant imports, never a missed proof).
fn prelude_ambient(name: &str) -> bool {
    matches!(
        name,
        "Copy"
            | "Send"
            | "Sync"
            | "Sized"
            | "Unpin"
            | "Drop"
            | "Fn"
            | "FnMut"
            | "FnOnce"
            | "AsRef"
            | "AsMut"
            | "Into"
            | "From"
            | "Default"
            | "Iterator"
            | "Extend"
            | "IntoIterator"
            | "DoubleEndedIterator"
            | "ExactSizeIterator"
            | "Option"
            | "Some"
            | "None"
            | "Result"
            | "Ok"
            | "Err"
            | "drop"
            | "ToOwned"
            | "Borrow"
            | "BorrowMut"
            | "Box"
            | "String"
            | "ToString"
            | "Vec"
            | "Clone"
            | "PartialEq"
            | "PartialOrd"
            | "Eq"
            | "Ord"
            | "TryInto"
            | "TryFrom"
            | "FromIterator"
    )
}

/// Owner-module scope for chunk-use demand: top-level bound idents
/// outside fresh-chunk use-runs (replayed runs count as scope; fresh
/// runs start empty, so every fresh chunk is self-sufficient — the
/// same rule `apply`'s per-chunk fixups implement).
struct OwnerScope {
    /// Idents bound plainly (uses and items).
    plain: BTreeSet<String>,
    /// Idents bound only behind `cfg`/`cfg_attr` (feature-dependent).
    cfg_gated: BTreeSet<String>,
    /// A top-level glob use exists (scope unknowable beyond named binds).
    has_glob: bool,
}

/// True for `cfg`/`cfg_attr` attributes (feature-dependent scope).
fn is_cfg_attr(attr: &syn::Attribute) -> bool {
    attr.path().is_ident("cfg") || attr.path().is_ident("cfg_attr")
}

/// Collect owner scope from the parsed head owner file. `run_lines`
/// holds the 1-based lines of fresh-chunk use-runs in this file
/// (excluded: circular to assume); every other top-level use and
/// every top-level item counts.
fn owner_scope(owner_file: &syn::File, run_lines: &BTreeSet<usize>) -> OwnerScope {
    let mut scope = OwnerScope {
        plain: BTreeSet::new(),
        cfg_gated: BTreeSet::new(),
        has_glob: false,
    };
    for item in &owner_file.items {
        match item {
            syn::Item::Use(use_item) => {
                // Multi-line-spanning runs are excluded line-wise: skip
                // the item when any of its lines is a run line.
                let (start, end) = node_lines(use_item);
                if (start..=end).any(|line| run_lines.contains(&line)) {
                    continue;
                }
                let gated = use_item.attrs.iter().any(is_cfg_attr);
                match crate::apply::use_provides(use_item) {
                    Some(names) => {
                        let slot = if gated {
                            &mut scope.cfg_gated
                        } else {
                            &mut scope.plain
                        };
                        slot.extend(names);
                    }
                    None => {
                        scope.has_glob = true;
                    }
                }
            }
            syn::Item::Struct(item) => scope_item(&mut scope, &item.ident, &item.attrs),
            syn::Item::Enum(item) => scope_item(&mut scope, &item.ident, &item.attrs),
            syn::Item::Union(item) => scope_item(&mut scope, &item.ident, &item.attrs),
            syn::Item::Trait(item) => scope_item(&mut scope, &item.ident, &item.attrs),
            syn::Item::Type(item) => scope_item(&mut scope, &item.ident, &item.attrs),
            syn::Item::Const(item) => scope_item(&mut scope, &item.ident, &item.attrs),
            syn::Item::Static(item) => scope_item(&mut scope, &item.ident, &item.attrs),
            syn::Item::Mod(item) => scope_item(&mut scope, &item.ident, &item.attrs),
            // Functions, macros, impls, extern blocks and verbatim
            // items never resolve type-path idents in field position.
            _ => {}
        }
    }
    scope
}

/// Add one item ident to the scope, plain or cfg-gated.
fn scope_item(scope: &mut OwnerScope, ident: &syn::Ident, attrs: &[syn::Attribute]) {
    let slot = if attrs.iter().any(is_cfg_attr) {
        &mut scope.cfg_gated
    } else {
        &mut scope.plain
    };
    slot.insert(ident.to_string());
}

/// Every ident named by a chunk struct's field types and attributes
/// (paths, generics, bounds, derive/helper paths). String contents
/// and lifetimes never surface as idents.
fn chunk_type_idents(chunk: &syn::ItemStruct) -> BTreeSet<String> {
    use syn::visit::Visit as _;
    struct Collector {
        idents: BTreeSet<String>,
    }
    impl<'ast> syn::visit::Visit<'ast> for Collector {
        fn visit_ident(&mut self, node: &'ast syn::Ident) {
            self.idents.insert(node.to_string());
        }
    }
    let mut collector = Collector {
        idents: BTreeSet::new(),
    };
    for field in chunk.fields.iter() {
        collector.visit_type(&field.ty);
        for attr in &field.attrs {
            collector.visit_attribute(attr);
        }
    }
    collector.idents
}

/// Single-line plain `use` candidates in the base struct file: (line
/// text trimmed of comments, provided names). Bare-name imports
/// (`use foo;`, extern names that resolve without imports) and globs
/// never qualify — the same rule `apply`'s fixups use.
fn struct_use_candidates(base_text: &str, base_lex: &Lexed) -> Vec<(String, BTreeSet<String>)> {
    let mut out = Vec::new();
    for line_no in 1..=base_lex.line_count() {
        if !base_lex.line_opens_use(base_text, line_no) {
            continue;
        }
        let code = base_lex
            .code_bytes_on_line(base_text, line_no)
            .unwrap_or_default();
        let code_str = std::str::from_utf8(&code).unwrap_or("");
        let Some(item) = crate::apply::parse_use_line(code_str) else {
            continue;
        };
        if matches!(item.tree, syn::UseTree::Name(_)) {
            continue;
        }
        let Some(provides) = crate::apply::use_provides(&item) else {
            continue;
        };
        out.push((code_str.trim().to_string(), provides));
    }
    out
}

/// The exact set of adapted `use` lines a fresh chunk must carry:
/// one per needed ident (named by chunk types/attrs, uniquely
/// provided by a base struct-file use, outside owner scope and the
/// prelude). Same-file owners expect nothing (`apply` never fixes
/// imports there; a missing import refuses the run instead).
/// Refusals mirror `apply`'s fixup verdicts exactly.
#[allow(clippy::too_many_arguments)]
fn expected_chunk_uses(
    base_struct_text: &str,
    head_owner_file: &syn::File,
    chunk: &syn::ItemStruct,
    run_lines: &BTreeSet<usize>,
    comp: &crate::spec::ComponentSpec,
    same_file: bool,
) -> Result<BTreeSet<String>, Record> {
    let mut expected = BTreeSet::new();
    if same_file {
        return Ok(expected);
    }
    let base_lex = crate::lex::lex(base_struct_text);
    let candidates = struct_use_candidates(base_struct_text, &base_lex);
    let scope = owner_scope(head_owner_file, run_lines);
    for ident in chunk_type_idents(chunk) {
        let providers: Vec<&(String, BTreeSet<String>)> = candidates
            .iter()
            .filter(|(_, provides)| provides.contains(&ident))
            .collect();
        if providers.is_empty() {
            // Unprovided: resolves ambiently (prelude, extern crate,
            // owner item) or not at all — either way no import is
            // forward-producible, and compilation proves the rest.
            continue;
        }
        if scope.plain.contains(&ident) || prelude_ambient(&ident) {
            continue;
        }
        if scope.cfg_gated.contains(&ident) {
            return Err(Record::site(
                "chunk_use_cfg",
                &comp.owner_file,
                1,
                1,
                format!(
                    "component `{}`: `{ident}` is in scope only behind cfg; unprovable statically",
                    comp.field
                ),
            ));
        }
        if scope.has_glob {
            return Err(Record::site(
                "chunk_use_unmodelled",
                &comp.owner_file,
                1,
                1,
                format!(
                    "component `{}`: owner glob use meets needed `{ident}` outside named scope",
                    comp.field
                ),
            ));
        }
        if providers.len() > 1 {
            return Err(Record::site(
                "chunk_use_ambiguous",
                &comp.owner_file,
                1,
                1,
                format!(
                    "component `{}`: `{ident}` is provided by {} struct imports",
                    comp.field,
                    providers.len()
                ),
            ));
        }
        let Some(adapted) = crate::apply::adapt_use_for_child(&providers[0].0) else {
            return Err(Record::site(
                "chunk_use_unmodelled",
                &comp.owner_file,
                1,
                1,
                format!(
                    "component `{}`: cannot adapt the import providing `{ident}`",
                    comp.field
                ),
            ));
        };
        expected.insert(adapted);
    }
    Ok(expected)
}

/// Check one component chunk in an owner file: fresh chunks are
/// recomputed from the base struct plus the spec (block and use-run,
/// both exact bytes); replayed chunks must be byte-equal. Masks the
/// head chunk (and the base chunk on replay).
#[allow(clippy::too_many_arguments)]
fn check_chunk(
    report: &mut Report,
    spec: &Spec,
    comp: &crate::spec::ComponentSpec,
    selected: &[&crate::spec::ComponentSpec],
    base: &Path,
    rel: &Path,
    base_text: &str,
    head_text: &str,
    base_lines: &[&str],
    head_lines: &[&str],
    base_lex: &Lexed,
    head_lex: &Lexed,
    file: &syn::File,
    head_file: &syn::File,
    base_shape: &StructShape,
    base_mask: &mut BTreeSet<usize>,
    head_mask: &mut BTreeSet<usize>,
) -> Result<(), RegroupError> {
    let deny = |report: &mut Report, kind: &'static str, line: usize, detail: String| {
        report.refuse();
        report.push(Record::site(kind, rel, line, 1, detail));
    };
    // Chunk spans, located structurally (any real `use` opener
    // belongs to the run; exact bytes decide below).
    let base_chunk = chunk_span(
        base_text,
        base_lex,
        file,
        &comp.struct_name,
        &|line_no| base_lex.line_opens_use(base_text, line_no),
    );
    let head_chunk = chunk_span(
        head_text,
        head_lex,
        head_file,
        &comp.struct_name,
        &|line_no| head_lex.line_opens_use(head_text, line_no),
    );
    let base_has_chunk = matches!(&base_chunk, Ok(Some(_)));
    let head_chunk = match head_chunk {
        Ok(Some(chunk)) => chunk,
        Ok(None) => {
            // No chunk in head: either untouched (base has none either
            // and this component is not applied here) or deleted.
            if base_has_chunk {
                deny(
                    report,
                    "component_struct",
                    1,
                    format!("component `{}`: chunk deleted", comp.field),
                );
            }
            return Ok(());
        }
        Err(message) => {
            let kind = if message.starts_with("foreign use") {
                "chunk_use_foreign"
            } else {
                "component_struct"
            };
            deny(
                report,
                kind,
                1,
                format!("component `{}`: {message}", comp.field),
            );
            return Ok(());
        }
    };
    let (head_top, head_end) = head_chunk;
    // Head block span (without the use-run).
    let head_block = {
        let mut found = None;
        for item in &head_file.items {
            if let syn::Item::Struct(item) = item
                && item.ident == comp.struct_name.as_str()
            {
                found = Some(node_lines(item));
            }
        }
        found
    };
    let Some((block_start, block_end)) = head_block else {
        deny(
            report,
            "component_struct",
            head_top,
            format!("component `{}`: head block vanished", comp.field),
        );
        return Ok(());
    };
    // Relative paths in the head chunk rebind on the move (Self:
    // another type; self::/super::: another module): refuse, fresh
    // or replayed. Doc-string mentions never flag (only real paths).
    let same_file = comp.owner_file == spec.target.file;
    for item in &head_file.items {
        if let syn::Item::Struct(chunk) = item
            && chunk.ident == comp.struct_name.as_str()
        {
            for field in chunk.fields.iter() {
                let (names_self_ty, names_relative_mod) =
                    crate::shape::relative_path_flags(&field.ty, &field.attrs);
                let field_line = node_lines(field).0.min(node_lines(field).1);
                if names_self_ty {
                    deny(
                        report,
                        "relative_type",
                        field_line,
                        format!(
                            "component `{}`: chunk names `Self`, which rebinds on move",
                            comp.field
                        ),
                    );
                } else if names_relative_mod && !same_file {
                    deny(
                        report,
                        "relative_type",
                        field_line,
                        format!(
                            "component `{}`: chunk names a `self::`/`super::` root, which rebinds outside this file",
                            comp.field
                        ),
                    );
                }
            }
        }
    }
    match base_chunk {
        Ok(Some((base_top, base_end))) => {
            // Replay: byte-equal chunks (terminators included).
            let base_chunk_lines: Vec<&str> = base_lines
                .get(base_top - 1..base_end.min(base_lines.len()))
                .unwrap_or_default()
                .to_vec();
            let head_chunk_lines: Vec<&str> = head_lines
                .get(head_top - 1..head_end.min(head_lines.len()))
                .unwrap_or_default()
                .to_vec();
            for number in base_top..=base_end {
                base_mask.insert(number);
            }
            for number in head_top..=head_end {
                head_mask.insert(number);
            }
            if base_chunk_lines != head_chunk_lines {
                deny(
                    report,
                    "component_struct",
                    head_top,
                    format!("component `{}`: replayed chunk differs", comp.field),
                );
            }
            return Ok(());
        }
        Ok(None) => {}
        Err(message) => {
            deny(
                report,
                "component_struct",
                1,
                format!("component `{}`: base {message}", comp.field),
            );
            return Ok(());
        }
    }
    // Fresh: the expected block, recomputed (the same function
    // `apply` uses); visibility failures keep their verify kind.
    for number in head_top..=head_end {
        head_mask.insert(number);
    }
    let expected_block = match crate::apply::emit_chunk_block(base_shape, comp, &spec.target.file)
    {
        Ok(block) => block,
        Err(record) => {
            let detail = if record.kind == "field_missing" {
                format!("component `{}`: chunk without base fields", comp.field)
            } else {
                format!("component `{}`: visibility not modelled", comp.field)
            };
            deny(report, "component_struct", head_top, detail);
            return Ok(());
        }
    };
    let actual_block: Vec<String> = head_lines
        .get(block_start - 1..block_end.min(head_lines.len()))
        .unwrap_or_default()
        .iter()
        .map(ToString::to_string)
        .collect();
    if expected_block != actual_block {
        deny(
            report,
            "component_struct",
            block_start,
            format!(
                "component `{}`: block differs: expected {} lines, head {} lines",
                comp.field,
                expected_block.len(),
                actual_block.len()
            ),
        );
    }
    // Fresh: the expected use-run, recomputed exactly (blank, sorted
    // unique uses, blank). Scope excludes fresh-chunk runs in this
    // file (this chunk plus other components' fresh chunks here);
    // replayed runs count as scope.
    let mut run_lines: BTreeSet<usize> = (head_top..block_start).collect();
    for other in selected {
        if other.field == comp.field || other.owner_file != *rel {
            continue;
        }
        let base_has = chunk_present(base, other)
            .map(|found| found.is_some_and(|(present, _)| present))
            .unwrap_or(false);
        if base_has {
            continue;
        }
        if let Ok(Some((other_top, _))) = chunk_span(
            head_text,
            head_lex,
            head_file,
            &other.struct_name,
            &|line_no| head_lex.line_opens_use(head_text, line_no),
        ) {
            // Run lines above the other block: from its top to its
            // block start (recomputed, since chunk_span hides it).
            for item in &head_file.items {
                if let syn::Item::Struct(item) = item
                    && item.ident == other.struct_name.as_str()
                {
                    let (other_start, _) = node_lines(item);
                    run_lines.extend(other_top..other_start);
                }
            }
        }
    }
    let base_struct_text = read_text(&base.join(&spec.target.file))?;
    let chunk_item = head_file.items.iter().find_map(|item| {
        if let syn::Item::Struct(item) = item
            && item.ident == comp.struct_name.as_str()
        {
            Some(item)
        } else {
            None
        }
    });
    let Some(chunk_item) = chunk_item else {
        deny(
            report,
            "component_struct",
            head_top,
            format!("component `{}`: head block vanished", comp.field),
        );
        return Ok(());
    };
    let expected_uses = match expected_chunk_uses(
        &base_struct_text,
        head_file,
        chunk_item,
        &run_lines,
        comp,
        same_file,
    ) {
        Ok(uses) => uses,
        Err(record) => {
            report.refuse();
            report.push(record);
            return Ok(());
        }
    };
    let expected_run = crate::apply::chunk_run_text(&expected_uses.into_iter().collect::<Vec<_>>());
    let actual_run: Vec<String> = head_lines
        .get(head_top - 1..block_start.saturating_sub(1).min(head_lines.len()))
        .unwrap_or_default()
        .iter()
        .map(ToString::to_string)
        .collect();
    if expected_run != actual_run {
        deny(
            report,
            "chunk_use",
            head_top,
            format!(
                "component `{}`: use-run differs: expected {} lines, head {} lines",
                comp.field,
                expected_run.len(),
                actual_run.len()
            ),
        );
    }
    Ok(())
}

/// One method located in an impl block (1-based, attrs included).
#[derive(Debug, Clone)]
struct FoundMethod {
    name: String,
    first: usize,
    last: usize,
}

/// Every method of every inherent `impl Name` in `file`, grouped by
/// block order: Vec per block of (name, first, last).
fn impl_blocks_methods(file: &syn::File, lines: &[&str], name: &str) -> Vec<Vec<FoundMethod>> {
    let mut blocks = Vec::new();
    for item in &file.items {
        if let syn::Item::Impl(block) = item
            && block.trait_.is_none()
            && let syn::Type::Path(ty) = block.self_ty.as_ref()
            && ty.qself.is_none()
            && ty.path.is_ident(name)
        {
            let mut methods = Vec::new();
            for inner in &block.items {
                if let syn::ImplItem::Fn(method) = inner {
                    let (start, end) = node_lines(method);
                    methods.push(FoundMethod {
                        name: method.sig.ident.to_string(),
                        first: item_first_line(lines, &method.attrs, start.min(end)),
                        last: end,
                    });
                }
            }
            blocks.push(methods);
        }
    }
    blocks
}

/// Block spans (open, close, 1-based) of every inherent `impl Name`.
fn impl_blocks_spans(file: &syn::File, name: &str) -> Vec<(usize, usize)> {
    let mut out = Vec::new();
    for item in &file.items {
        if let syn::Item::Impl(block) = item
            && block.trait_.is_none()
            && let syn::Type::Path(ty) = block.self_ty.as_ref()
            && ty.qself.is_none()
            && ty.path.is_ident(name)
        {
            out.push(node_lines(block));
        }
    }
    out
}

/// One lift match in a file: vanished from impl Engine, appeared
/// in exactly one impl Component (same file).
struct FileMatch {
    /// Index into `selected`.
    comp: usize,
    /// The appeared head method.
    head: FoundMethod,
    /// Base span in impl Engine.
    base_span: (usize, usize),
}

/// A matching anomaly, rendered as a denial by the caller.
enum MatchAnomaly {
    /// Several impl blocks for one component: matching stops.
    ImplCount { comp_field: String },
    /// Left impl Engine without exactly one target.
    Deleted { name: String, line: usize },
    /// Appeared in impl Component from nowhere.
    Appeared {
        comp_struct: String,
        name: String,
        line: usize,
    },
}

/// Union insertion table: spec fields plus globally lifted
/// methods (a lifted method's call sites live in any file) — but
/// only for regrouped components. A pristine/pristine component has
/// zero insertions: anything else is `insertion_without_regroup`.
fn union_table<'a>(
    selected: &[&'a crate::spec::ComponentSpec],
    global: &'a BTreeMap<String, BTreeSet<String>>,
    allowed: &BTreeSet<&str>,
) -> InsertTable<'a> {
    let mut table_map: BTreeMap<&str, BTreeSet<&str>> = BTreeMap::new();
    for comp in selected {
        if !allowed.contains(comp.field.as_str()) {
            continue;
        }
        let slot = table_map.entry(comp.field.as_str()).or_default();
        for field in &comp.fields {
            slot.insert(field.as_str());
        }
        if let Some(methods) = global.get(comp.field.as_str()) {
            for method in methods {
                slot.insert(method.as_str());
            }
        }
    }
    InsertTable { map: table_map }
}

/// Gate one matched lift through the shared forward contract:
/// method shapes, exactly the target component used, and self-calls
/// that moved to the same component (a cross-component call cannot
/// resolve after the move, except onto a colliding same-named
/// method — which would be a silent behavior change, so forward's
/// looser union rule is tightened here deliberately).
#[allow(clippy::too_many_arguments)]
fn gate_matched_lift(
    report: &mut Report,
    selected: &[&crate::spec::ComponentSpec],
    matched: &[FileMatch],
    base_methods: &[crate::lift::EngineMethod],
    base_ufcs: &BTreeSet<String>,
    rel: &Path,
    one: &FileMatch,
) {
    use crate::lift::{CompUseError, calls_outside, check_method_shapes, resolve_comp_uses};
    let deny = |report: &mut Report, kind: &'static str, line: usize, detail: String| {
        report.refuse();
        report.push(Record::site(kind, rel, line, 1, detail));
    };
    let target = selected[one.comp].field.as_str();
    let name = one.head.name.as_str();
    let Some(probe) = base_methods
        .iter()
        .find(|method| method.file.as_path() == rel && method.name == name)
    else {
        deny(
            report,
            "method_not_liftable",
            one.head.first,
            format!("`{name}`: no base probe (foreign impl block)"),
        );
        return;
    };
    if let Err(shape) = check_method_shapes(probe, base_ufcs) {
        deny(
            report,
            "method_not_liftable",
            one.head.first,
            format!("`{name}`: {}", shape.reason()),
        );
        return;
    }
    match resolve_comp_uses(&probe.comp_uses, selected) {
        Ok(comp) if comp == target => {}
        Ok(other) => {
            deny(
                report,
                "lift_without_self_sites",
                one.head.first,
                format!("`{name}` uses `{other}`, not `{target}`"),
            );
            return;
        }
        Err(CompUseError::Several) => {
            deny(
                report,
                "lift_shared_uses",
                one.head.first,
                format!("`{name}` uses several components"),
            );
            return;
        }
        Err(error) => {
            deny(
                report,
                "lift_without_self_sites",
                one.head.first,
                format!("`{name}`: {}", error.reason()),
            );
            return;
        }
    }
    let allowed: BTreeSet<&str> = matched
        .iter()
        .filter(|other| other.comp == one.comp)
        .map(|other| other.head.name.as_str())
        .collect();
    if let Some(call) = calls_outside(&probe.self_calls, &allowed) {
        deny(
            report,
            "method_not_liftable",
            one.head.first,
            format!("`{name}` calls `{call}`, not moved with it"),
        );
    }
}

/// Match vanished with appeared (same file), purely: matches plus
/// anomalies, no report writes. Both the global pre-pass and the
/// per-file derivation use this, so they cannot drift.
fn match_file_lifts(
    file: &syn::File,
    head_file: &syn::File,
    base_lines: &[&str],
    head_lines: &[&str],
    target: &str,
    selected: &[&crate::spec::ComponentSpec],
) -> (Vec<FileMatch>, Vec<MatchAnomaly>) {
    let mut anomalies = Vec::new();
    let base_engine = impl_blocks_methods(file, base_lines, target);
    let head_engine = impl_blocks_methods(head_file, head_lines, target);
    let base_engine_names: BTreeMap<&str, (usize, usize)> = base_engine
        .iter()
        .flatten()
        .map(|method| (method.name.as_str(), (method.first, method.last)))
        .collect();
    let head_engine_names: BTreeSet<&str> = head_engine
        .iter()
        .flatten()
        .map(|method| method.name.as_str())
        .collect();
    // Per component: appeared methods.
    let mut appeared: BTreeMap<&str, Vec<FoundMethod>> = BTreeMap::new();
    for comp in selected {
        let base_comp = impl_blocks_methods(file, base_lines, &comp.struct_name);
        let head_comp = impl_blocks_methods(head_file, head_lines, &comp.struct_name);
        if base_comp.len() > 1 || head_comp.len() > 1 {
            anomalies.push(MatchAnomaly::ImplCount {
                comp_field: comp.field.clone(),
            });
            return (Vec::new(), anomalies);
        }
        let base_names: BTreeSet<&str> = base_comp
            .iter()
            .flatten()
            .map(|method| method.name.as_str())
            .collect();
        let mut new_here = Vec::new();
        for method in head_comp.iter().flatten() {
            if !base_names.contains(method.name.as_str()) {
                new_here.push(method.clone());
            }
        }
        appeared.insert(comp.field.as_str(), new_here);
    }
    let mut matched = Vec::new();
    for (name, span) in &base_engine_names {
        if head_engine_names.contains(name) {
            continue;
        }
        let mut at = Vec::new();
        for (index, comp) in selected.iter().enumerate() {
            if appeared[comp.field.as_str()]
                .iter()
                .any(|method| method.name.as_str() == *name)
            {
                at.push(index);
            }
        }
        if at.len() != 1 {
            anomalies.push(MatchAnomaly::Deleted {
                name: (*name).to_string(),
                line: span.0,
            });
            continue;
        }
        let comp = at[0];
        let head_found = appeared[selected[comp].field.as_str()]
            .iter()
            .find(|method| method.name.as_str() == *name)
            .expect("matched above")
            .clone();
        matched.push(FileMatch {
            comp,
            head: head_found,
            base_span: *span,
        });
    }
    for comp in selected {
        for method in &appeared[comp.field.as_str()] {
            if !matched.iter().any(|one| one.head.name == method.name) {
                anomalies.push(MatchAnomaly::Appeared {
                    comp_struct: comp.struct_name.clone(),
                    name: method.name.clone(),
                    line: method.first,
                });
            }
        }
    }
    (matched, anomalies)
}

/// Derive lifted methods in this file (vanished from impl Engine,
/// appeared in impl Component, same file), check their bodies by
/// pairing expected against head, and align the impl blocks.
/// `global` is the cross-file lifted set (call sites live anywhere);
/// the body table takes methods from it, like fields from the spec.
/// Insertions prove only for regrouped components.
#[allow(clippy::too_many_arguments)]
fn derive_lifts(
    report: &mut Report,
    spec: &Spec,
    selected: &[&crate::spec::ComponentSpec],
    global: &BTreeMap<String, BTreeSet<String>>,
    base_methods: &[crate::lift::EngineMethod],
    base_ufcs: &BTreeSet<String>,
    allowed: &BTreeSet<&str>,
    rel: &Path,
    base_text: &str,
    head_text: &str,
    base_lines: &[&str],
    head_lines: &[&str],
    base_lex: &Lexed,
    head_lex: &Lexed,
    file: &syn::File,
    head_file: &syn::File,
    base_mask: &mut BTreeSet<usize>,
    head_mask: &mut BTreeSet<usize>,
) -> Result<(), RegroupError> {
    let deny = |report: &mut Report, kind: &'static str, line: usize, detail: String| {
        report.refuse();
        report.push(Record::site(kind, rel, line, 1, detail));
    };
    let (matched, anomalies) = match_file_lifts(
        file,
        head_file,
        base_lines,
        head_lines,
        &spec.target.name,
        selected,
    );
    for anomaly in &anomalies {
        match anomaly {
            MatchAnomaly::ImplCount { comp_field } => {
                deny(
                    report,
                    "impl_count",
                    1,
                    format!("component `{comp_field}`: several impl blocks: not modelled"),
                );
                return Ok(());
            }
            MatchAnomaly::Deleted { name, line } => {
                deny(
                    report,
                    "method_deleted",
                    *line,
                    format!(
                        "`{name}` left impl {} without exactly one target",
                        spec.target.name
                    ),
                );
            }
            MatchAnomaly::Appeared {
                comp_struct,
                name,
                line,
            } => {
                deny(
                    report,
                    "method_appeared",
                    *line,
                    format!("`{name}` appeared in impl {comp_struct} from nowhere"),
                );
            }
        }
    }
    // Union table, gated on regrouped components.
    let table = union_table(selected, global, allowed);
    let base_bytes = base_text.as_bytes();
    let head_bytes = head_text.as_bytes();
    let base_classes = base_lex.classes();
    let head_classes = head_lex.classes();
    // Body check per lifted method: pair expected against head
    // line by line, terminator-inclusive. Post-apply bases shorten
    // (`self.comp.x` becomes `self.x`); pre-apply bases name fields
    // directly, and apply+lift compose to the identical body.
    for one in &matched {
        let comp = selected[one.comp];
        let head_found = &one.head;
        let (base_first, base_last) = one.base_span;
        let base_body: Vec<&str> = base_lines
            .get(base_first - 1..base_last.min(base_lines.len()))
            .unwrap_or_default()
            .to_vec();
        let head_body: Vec<&str> = head_lines
            .get(head_found.first - 1..head_found.last.min(head_lines.len()))
            .unwrap_or_default()
            .to_vec();
        let expected = match crate::edits::rewrite_self_prefix(
            &base_body.concat(),
            &comp.field,
        ) {
            Ok((text, _)) => text,
            Err(_) => {
                deny(
                    report,
                    "method_body",
                    head_found.first,
                    format!(
                        "`{}`: `self.{}` split across lines cannot shorten here",
                        head_found.name, comp.field
                    ),
                );
                continue;
            }
        };
        // Shared lift-candidacy gate: the move must satisfy the
        // same contract forward lift enforces (shapes, single owning
        // component, calls that moved along). Text pairing below is
        // not enough: `Self` or an unmodelled `self` changes meaning
        // even when every byte pairs.
        gate_matched_lift(
            report,
            selected,
            &matched,
            base_methods,
            base_ufcs,
            rel,
            one,
        );
        // Expected classes from a standalone lex: the rewrite only
        // deletes code spans, so token structure (hence classes) is
        // exact for every surviving byte.
        let expected_lex = crate::lex::lex(&expected);
        let expected_lines: Vec<&str> = expected.split_inclusive('\n').collect();
        if expected_lines.len() != head_body.len() {
            deny(
                report,
                "method_body",
                head_found.first,
                format!(
                    "`{}`: expected {} lines, head {} lines",
                    head_found.name,
                    expected_lines.len(),
                    head_body.len()
                ),
            );
            continue;
        }
        let expected_bytes = expected.as_bytes();
        let expected_classes = expected_lex.classes();
        for (index, got) in head_body.iter().enumerate() {
            let head_no = head_found.first + index;
            let (Some((es, ee)), Some((hs, he))) = (
                expected_lex.line_range(index + 1),
                head_lex.line_range(head_no),
            ) else {
                deny(
                    report,
                    "method_body",
                    head_no,
                    format!("`{}`: line range out of bounds", head_found.name),
                );
                break;
            };
            match check_line_pair(
                &expected_bytes[es..ee],
                &expected_classes[es..ee],
                &head_bytes[hs..he],
                &head_classes[hs..he],
                &table,
            ) {
                LineCheck::Equal => {}
                LineCheck::Insertions(count) => {
                    report.count("insertions", count as u64);
                }
                LineCheck::Mismatch => {
                    if let Some(owner) = attribute_insertion(
                        &expected_bytes[es..ee],
                        &expected_classes[es..ee],
                        &head_bytes[hs..he],
                        &head_classes[hs..he],
                        selected,
                        global,
                        allowed,
                    ) {
                        deny(
                            report,
                            "insertion_without_regroup",
                            head_no,
                            format!(
                                "`.{owner}` inserted, but component `{owner}` did not regroup here"
                            ),
                        );
                    } else {
                        deny(
                            report,
                            "method_body",
                            head_no,
                            format!("`{}` differs here: {got:?}", head_found.name),
                        );
                    }
                    break;
                }
                LineCheck::Opaque => {
                    deny(
                        report,
                        "method_body",
                        head_no,
                        format!(
                            "`{}` differs in a string or comment here",
                            head_found.name
                        ),
                    );
                    break;
                }
            }
        }
        for number in base_first..=base_last {
            base_mask.insert(number);
        }
        for number in head_found.first..=head_found.last {
            head_mask.insert(number);
        }
    }
    // Engine blocks: simulate removals for separator masking, then
    // align with pairing (forward never adds Engine lines).
    let base_engine_spans = impl_blocks_spans(file, &spec.target.name);
    let head_engine_spans = impl_blocks_spans(head_file, &spec.target.name);
    if base_engine_spans.len() != head_engine_spans.len() {
        deny(
            report,
            "impl_count",
            1,
            format!(
                "impl {} count changed ({} vs {})",
                spec.target.name,
                base_engine_spans.len(),
                head_engine_spans.len()
            ),
        );
        return Ok(());
    }
    for ((base_open, base_close), (head_open, head_close)) in
        base_engine_spans.iter().zip(head_engine_spans.iter())
    {
        // Simulate removals with tracked identities: dropped lines
        // (methods plus separators) mask on the base side.
        let mut sim: Vec<String> = base_lines
            .get(base_open - 1..(*base_close).min(base_lines.len()))
            .unwrap_or_default()
            .iter()
            .map(ToString::to_string)
            .collect();
        let mut ids: Vec<usize> = (*base_open..=*base_close).collect();
        let mut removals: Vec<(usize, usize)> = Vec::new();
        for span in matched
            .iter()
            .map(|one| one.base_span)
            .filter(|(first, _)| first >= base_open && first <= base_close)
        {
            removals.push((span.0 - *base_open + 1, span.1 - *base_open + 1));
        }
        removals.sort_by_key(|(first, _)| std::cmp::Reverse(*first));
        for (first, last) in &removals {
            for dropped in
                crate::lift::lift_remove_method_tracked(&mut sim, &mut ids, *first, *last)
            {
                base_mask.insert(dropped);
            }
        }
        let _ = (head_open, head_close);
    }
    // Comp blocks: carried base lines pair (insertion-aware); added
    // head lines must be exactly forward's scaffolding bytes.
    for comp in selected {
        let base_comp_spans = impl_blocks_spans(file, &comp.struct_name);
        let head_comp_spans = impl_blocks_spans(head_file, &comp.struct_name);
        if head_comp_spans.len() > base_comp_spans.len() + 1
            || head_comp_spans.len() < base_comp_spans.len()
        {
            deny(
                report,
                "impl_count",
                1,
                format!("component `{}`: impl count changed oddly", comp.field),
            );
            continue;
        }
        // Base block line numbers (unmasked) in order.
        let mut base_seq: Vec<usize> = Vec::new();
        for (open, close) in &base_comp_spans {
            for number in *open..=*close {
                if !base_mask.contains(&number) {
                    base_seq.push(number);
                }
            }
        }
        let created = base_comp_spans.is_empty() && !head_comp_spans.is_empty();
        let want_impl = format!("impl {} {{\n", comp.struct_name);
        for (open, close) in &head_comp_spans {
            // A created impl carries its leading blank outside the
            // block span; forward always adds exactly `"\n"`.
            if created {
                match head_lines.get(open.wrapping_sub(2)) {
                    Some(line) if *line == "\n" => {
                        head_mask.insert(open - 1);
                    }
                    _ => {
                        deny(
                            report,
                            "comp_impl_added",
                            *open,
                            format!(
                                "impl {} lacks its created leading blank",
                                comp.struct_name
                            ),
                        );
                    }
                }
            }
            let mut base_index = 0;
            for number in *open..=*close {
                if head_mask.contains(&number) {
                    continue;
                }
                let (Some((hs, he)), mut paired) =
                    (head_lex.line_range(number), false)
                else {
                    deny(
                        report,
                        "comp_impl_added",
                        number,
                        format!("impl {} line out of range", comp.struct_name),
                    );
                    continue;
                };
                let head_line = &head_bytes[hs..he];
                let head_line_classes = &head_classes[hs..he];
                if base_index < base_seq.len() {
                    let base_no = base_seq[base_index];
                    if let Some((bs, be)) = base_lex.line_range(base_no) {
                        match check_line_pair(
                            &base_bytes[bs..be],
                            &base_classes[bs..be],
                            head_line,
                            head_line_classes,
                            &table,
                        ) {
                            LineCheck::Equal | LineCheck::Insertions(_) => {
                                base_index += 1;
                                paired = true;
                            }
                            _ => {}
                        }
                    }
                }
                if paired {
                    continue;
                }
                // Added line: exactly `"\n"`, the impl opener, or the
                // closer — forward's scaffolding bytes, nothing else.
                if matches!(head_line, b"\n")
                    || head_line == want_impl.as_bytes()
                    || matches!(head_line, b"}\n")
                {
                    head_mask.insert(number);
                } else {
                    deny(
                        report,
                        "comp_impl_added",
                        number,
                        format!(
                            "impl {} gains code here: {:?}",
                            comp.struct_name,
                            String::from_utf8_lossy(head_line)
                        ),
                    );
                    base_index += 1;
                }
            }
            if base_index < base_seq.len() {
                deny(
                    report,
                    "comp_impl",
                    *open,
                    format!("impl {} lost base lines", comp.struct_name),
                );
            }
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn span_of(text: &str) -> Result<Option<(usize, usize)>, String> {
        let lex = crate::lex::lex(text);
        let file: syn::File = syn::parse_str(text).expect("parses");
        chunk_span(text, &lex, &file, "TraceState", &|line_no| {
            lex.line_opens_use(text, line_no)
        })
    }

    #[test]
    fn chunk_span_shapes() {
        // Struct on line 1: no room above is a clean refusal, never
        // an index panic (usize underflow in the old arithmetic).
        let text = "pub(super) struct TraceState {\n    pub(super) ta: u32,\n}\n";
        assert!(span_of(text).is_err());
        // Missing separating blank refuses cleanly.
        let text = "use a::B;\npub(super) struct TraceState {\n    pub(super) ta: u32,\n}\n";
        assert!(span_of(text).is_err());
        // Canonical fresh chunk locates (top, end).
        let text = "pub fn helper() -> u32 {\n    7\n}\n\nuse a::B;\n\npub(super) struct TraceState {\n    pub(super) ta: u32,\n}\n";
        assert_eq!(span_of(text).expect("locates"), Some((4, 9)));
        // A foreign use above the leading blank refuses distinctly.
        let text = "pub fn helper() -> u32 {\n    7\n}\n\nuse x::Foreign;\n\nuse a::B;\n\npub(super) struct TraceState {\n    pub(super) ta: u32,\n}\n";
        let error = span_of(text).expect_err("foreign use");
        assert!(error.starts_with("foreign use"), "{error}");
    }
}
