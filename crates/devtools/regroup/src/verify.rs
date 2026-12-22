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

use self::chunk::*;
use self::files::*;
use self::lifts::*;

mod chunk;
mod files;
mod lifts;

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
    let mut base_rs: BTreeSet<PathBuf> = base_all.into_iter().filter(|rel| is_rs(rel)).collect();
    let head_rs: BTreeSet<PathBuf> = head_all.into_iter().filter(|rel| is_rs(rel)).collect();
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
    check_coherence(
        &mut report,
        &spec,
        &selected,
        &transitions,
        base,
        head,
        any_changed,
    )?;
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
    let union: BTreeSet<PathBuf> = base_all.union(head_all).cloned().collect();
    for rel in &union {
        if is_rs(rel) {
            continue;
        }
        let in_base = base_all.contains(rel);
        let in_head = head_all.contains(rel);
        if in_base && in_head {
            let a = std::fs::read(base.join(rel)).map_err(|error| RegroupError::Io {
                file: rel.display().to_string(),
                error,
            })?;
            let b = std::fs::read(head.join(rel)).map_err(|error| RegroupError::Io {
                file: rel.display().to_string(),
                error,
            })?;
            if a != b {
                records.push(Record::file(
                    "non_rust_change",
                    rel,
                    format!(
                        "{} differs (regroup touches no non-Rust files)",
                        rel.display()
                    ),
                ));
            }
        } else if in_base {
            records.push(Record::file(
                "file_deleted",
                rel,
                format!("{} is gone in head", rel.display()),
            ));
        } else {
            records.push(Record::file(
                "file_added",
                rel,
                format!("{} is new in head", rel.display()),
            ));
        }
    }
    Ok(records)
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
        base_lines, base_first, base_last, base_shape, selected,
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
    let Some(expected) =
        crate::apply::rebuild_ctor_region(base_lines, base_first, base_last, base_shape, selected)
    else {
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
