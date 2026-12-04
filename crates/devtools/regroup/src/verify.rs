//! SPDX-License-Identifier: GPL-3.0-or-later
//! SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
//! `verify`: the proof, computed from the two trees and the spec, never
//! from an edit log. Deny by default. The allowed differences are the
//! six of the plan and nothing else:
//!
//! 1. `.component` inserted directly before `.field`, for a field of
//!    that component (in code; in strings only at `update` guard rows);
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
//! Regions 2-6 are recomputed from the base tree plus the spec and
//! compared exactly; every other line must pair 1:1 with insertions
//! only. Compiling proves the rest: a missed site, or a segment at a
//! non-`Engine` receiver, does not compile.

use std::collections::{BTreeMap, BTreeSet};
use std::path::{Path, PathBuf};

use crate::apply::adapt_use_for_child;
use crate::edits::{InsertTable, LineCheck, check_line_pair, rewrite_guards_in_strings};
use crate::files::{extend_up_over_attrs, node_lines, parse_rs};
use crate::plan::{ComponentState, replay_state};
use crate::report::{Record, Report};
use crate::shape::{StructShape, load_shape};
use crate::spec::Spec;
use crate::{RegroupError, read_text};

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
    for record in walker_records {
        report.refuse();
        report.push(record);
    }

    // Non-Rust files must be byte-equal (regroup touches none).
    for record in check_non_rust(base, head, &base_all, &head_all)? {
        report.refuse();
        report.push(record);
    }

    // Rust files: added, deleted, or classified.
    let is_rs = |rel: &PathBuf| {
        rel.file_name()
            .is_some_and(|name| name.to_string_lossy().ends_with(".rs"))
    };
    let mut base_rs: BTreeSet<PathBuf> =
        base_all.into_iter().filter(|rel| is_rs(rel)).collect();
    let head_rs: BTreeSet<PathBuf> =
        head_all.into_iter().filter(|rel| is_rs(rel)).collect();
    for rel in base_rs.symmetric_difference(&head_rs) {
        report.refuse();
        if base_rs.contains(rel) {
            report.push(Record::plain(
                "file_deleted",
                format!("{} is gone in head", rel.display()),
            ));
        } else {
            report.push(Record::plain(
                "file_added",
                format!("{} is new in head", rel.display()),
            ));
        }
    }
    base_rs.retain(|rel| head_rs.contains(rel));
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
        }
        let file = parse_rs(&base.join(rel))?;
        let head_file = match parse_rs(&head.join(rel)) {
            Ok(file) => file,
            Err(error) => {
                report.refuse();
                report.push(Record::plain(
                    "parse_refusal",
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
    check_coherence(&mut report, &spec, &selected, base, head)?;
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
/// without chunks. Components whose shapes do not load are
/// skipped: malformed trees are owned by the region gates, and
/// empty diffs stay clean.
fn check_coherence(
    report: &mut Report,
    spec: &Spec,
    selected: &[&crate::spec::ComponentSpec],
    base: &Path,
    head: &Path,
) -> Result<(), RegroupError> {
    let plain = spec.plain_names();
    let base_shape = match load_shape(
        &base.join(&spec.target.file),
        &spec.target.name,
        &spec.target.constructor,
        &plain,
    )? {
        Ok(shape) => shape,
        Err(_) => return Ok(()),
    };
    let head_shape = match load_shape(
        &head.join(&spec.target.file),
        &spec.target.name,
        &spec.target.constructor,
        &plain,
    )? {
        Ok(shape) => shape,
        Err(_) => return Ok(()),
    };
    for comp in selected {
        let base_state = replay_state(comp, &base_shape);
        let head_state = replay_state(comp, &head_shape);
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
        let chunk_base = chunk_present(base, comp)?;
        let chunk_head = chunk_present(head, comp)?;
        let (Some((chunk_base, _)), Some((chunk_head, chunk_line))) =
            (chunk_base, chunk_head)
        else {
            continue;
        };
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
            (ComponentState::Applied, ComponentState::Applied) => {}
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
    Ok(())
}

/// Every non-`.rs` file (outside skipped dirs) must be byte-equal.
fn check_non_rust(
    base: &Path,
    head: &Path,
    base_all: &BTreeSet<PathBuf>,
    head_all: &BTreeSet<PathBuf>,
) -> Result<Vec<Record>, RegroupError> {
    let mut records = Vec::new();
    let union: BTreeSet<PathBuf> = base_all.union(&head_all).cloned().collect();
    for rel in union {
        if rel.extension().is_some_and(|ext| ext == "rs") {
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
                records.push(Record::plain(
                    "non_rust_change",
                    format!(
                        "{} differs (regroup touches no non-Rust files)",
                        rel.display()
                    ),
                ));
            }
        } else if in_base {
            records.push(Record::plain(
                "file_deleted",
                format!("{} is gone in head", rel.display()),
            ));
        } else {
            records.push(Record::plain(
                "file_added",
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
                records.push(Record::plain(
                    "non_regular_file",
                    format!(
                        "{} is a symlink (contents unprovable)",
                        rel.display()
                    ),
                ));
            } else {
                records.push(Record::plain(
                    "non_regular_file",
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

#[allow(clippy::too_many_arguments)]
fn classify_file(
    report: &mut Report,
    spec: &Spec,
    selected: &[&crate::spec::ComponentSpec],
    global: &BTreeMap<String, BTreeSet<String>>,
    base_methods: &[crate::lift::EngineMethod],
    base_ufcs: &BTreeSet<String>,
    base: &Path,
    _head: &Path,
    rel: &Path,
    base_text: &str,
    head_text: &str,
    file: &syn::File,
    head_file: &syn::File,
) -> Result<(), RegroupError> {
    let base_lines: Vec<&str> = base_text.lines().collect();
    let head_lines: Vec<&str> = head_text.lines().collect();
    // Masks: 1-based line numbers checked by exact recompute.
    let mut base_mask: BTreeSet<usize> = BTreeSet::new();
    let mut head_mask: BTreeSet<usize> = BTreeSet::new();

    // Base struct shape: every region recompute needs it.
    let plain = spec.plain_names();
    let base_shape = match load_shape(
        &base.join(&spec.target.file),
        &spec.target.name,
        &spec.target.constructor,
        &plain,
    )? {
        Ok(shape) => shape,
        Err(_) => {
            report.refuse();
            report.push(Record::plain("struct_shape", "base struct unreadable"));
            return Ok(());
        }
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
                base,
                rel,
                &base_lines,
                &head_lines,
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
        rel,
        &base_lines,
        &head_lines,
        file,
        head_file,
        &mut base_mask,
        &mut head_mask,
    )?;

    // Pair every unmasked line.
    let base_rest: Vec<&str> = base_lines
        .iter()
        .enumerate()
        .filter(|(index, _)| !base_mask.contains(&(index + 1)))
        .map(|(_, line)| *line)
        .collect();
    let head_rest: Vec<&str> = head_lines
        .iter()
        .enumerate()
        .filter(|(index, _)| !head_mask.contains(&(index + 1)))
        .map(|(_, line)| *line)
        .collect();
    // Map head_rest index back to head line numbers for records.
    let head_numbers: Vec<usize> = head_lines
        .iter()
        .enumerate()
        .filter(|(index, _)| !head_mask.contains(&(index + 1)))
        .map(|(index, _)| index + 1)
        .collect();
    if base_rest.len() != head_rest.len() {
        report.refuse();
        report.push(Record::site(
            "line_count",
            rel,
            1,
            1,
            format!(
                "unmasked lines differ: base {} vs head {}",
                base_rest.len(),
                head_rest.len()
            ),
        ));
        return Ok(());
    }
    // Union table: moved fields plus globally lifted methods.
    let table = union_table(selected, global);
    // Update guard rows keyed by base line in this file.
    let mut updates: BTreeMap<usize, ()> = BTreeMap::new();
    for row in &spec.guard {
        if row.file == *rel && row.action == crate::spec::GuardAction::Update {
            updates.insert(row.line, ());
        }
    }
    // Base line numbers of the rest sequence.
    let base_numbers: Vec<usize> = base_lines
        .iter()
        .enumerate()
        .filter(|(index, _)| !base_mask.contains(&(index + 1)))
        .map(|(index, _)| index + 1)
        .collect();
    for (index, (base_line, head_line)) in base_rest.iter().zip(head_rest.iter()).enumerate() {
        let base_no = base_numbers[index];
        let head_no = head_numbers[index];
        if updates.contains_key(&base_no) {
            // Expected: base plus string rewrites, then code insertions.
            let Some((expected, _)) = rewrite_guards_in_strings(base_line, &table) else {
                report.refuse();
                report.push(Record::site(
                    "opaque_line",
                    rel,
                    head_no,
                    1,
                    "guard line is opaque".to_string(),
                ));
                continue;
            };
            match check_line_pair(&expected, head_line, &table) {
                LineCheck::Equal | LineCheck::Insertions(_) => {}
                LineCheck::Mismatch => {
                    report.refuse();
                    report.push(Record::site(
                        "unexpected_diff",
                        rel,
                        head_no,
                        1,
                        format!("guard line differs: {head_line:?}"),
                    ));
                }
                LineCheck::Opaque => {
                    report.refuse();
                    report.push(Record::site(
                        "opaque_line",
                        rel,
                        head_no,
                        1,
                        "guard line is opaque".to_string(),
                    ));
                }
            }
            continue;
        }
        match check_line_pair(base_line, head_line, &table) {
            LineCheck::Equal | LineCheck::Insertions(_) => {}
            LineCheck::Mismatch => {
                report.refuse();
                report.push(Record::site(
                    "unexpected_diff",
                    rel,
                    head_no,
                    1,
                    format!("line differs: {head_line:?}"),
                ));
            }
            LineCheck::Opaque => {
                report.refuse();
                report.push(Record::site(
                    "opaque_line",
                    rel,
                    head_no,
                    1,
                    "line touches a block comment or unterminated string".to_string(),
                ));
            }
        }
    }
    // Count insertions for the summary.
    let mut insertions = 0u64;
    for (base_line, head_line) in base_rest.iter().zip(head_rest.iter()) {
        if let LineCheck::Insertions(count) = check_line_pair(base_line, head_line, &table) {
            insertions += count as u64;
        }
    }
    report.count("insertions", insertions);
    Ok(())
}

/// Check the struct item: recompute the expected head region from the
/// base region plus the spec, compare exactly, mask both.
#[allow(clippy::too_many_arguments)]
fn check_struct_region(
    report: &mut Report,
    spec: &Spec,
    selected: &[&crate::spec::ComponentSpec],
    rel: &Path,
    base_lines: &[&str],
    head_lines: &[&str],
    base_shape: &StructShape,
    base_mask: &mut BTreeSet<usize>,
    head_mask: &mut BTreeSet<usize>,
) -> Result<(), RegroupError> {
    // Base struct span.
    let base_file: syn::File =
        syn::parse_str(&base_lines.join("\n")).map_err(|error| RegroupError::Parse {
            file: rel.display().to_string(),
            message: error.to_string(),
        })?;
    let mut base_span = None;
    for item in &base_file.items {
        if let syn::Item::Struct(item) = item
            && item.ident == spec.target.name.as_str()
            && matches!(item.fields, syn::Fields::Named(_))
        {
            let (start, end) = node_lines(item);
            let first = extend_up_over_attrs(base_lines, start.min(end));
            base_span = Some((first, end));
        }
    }
    let head_file: syn::File =
        syn::parse_str(&head_lines.join("\n")).map_err(|error| RegroupError::Parse {
            file: rel.display().to_string(),
            message: error.to_string(),
        })?;
    let mut head_span = None;
    for item in &head_file.items {
        if let syn::Item::Struct(item) = item
            && item.ident == spec.target.name.as_str()
            && matches!(item.fields, syn::Fields::Named(_))
        {
            let (start, end) = node_lines(item);
            let first = extend_up_over_attrs(head_lines, start.min(end));
            head_span = Some((first, end));
        }
    }
    let (Some((base_first, base_last)), Some((head_first, head_last))) = (base_span, head_span)
    else {
        report.refuse();
        report.push(Record::plain(
            "struct_shape",
            "struct item missing on either side".to_string(),
        ));
        return Ok(());
    };
    // Expected head region: base region minus moved decls plus one
    // component field line per pristine component at its first moved
    // field (single-pass simulation over base region lines).
    let mut moved_lines: BTreeSet<usize> = BTreeSet::new();
    let mut comp_at: BTreeMap<usize, &crate::spec::ComponentSpec> = BTreeMap::new();
    {
        let index = base_shape.field_index();
        for comp in selected {
            if !comp
                .fields
                .iter()
                .all(|field| index.contains_key(field.as_str()))
            {
                continue;
            }
            let mut first = usize::MAX;
            for field in &comp.fields {
                let decl = &base_shape.fields[index[field.as_str()]];
                first = first.min(decl.first_line);
                for line in decl.first_line..=decl.last_line {
                    moved_lines.insert(line);
                }
            }
            comp_at.insert(first, comp);
        }
    }
    let mut expected: Vec<String> = Vec::new();
    for number in base_first..=base_last {
        if let Some(comp) = comp_at.get(&number) {
            expected.push(format!(
                "{}{}: {},",
                base_shape.field_indent, comp.field, comp.struct_name
            ));
        }
        if !moved_lines.contains(&number) {
            expected.push(base_lines[number - 1].to_string());
        }
    }
    let actual: Vec<String> = head_lines[head_first - 1..head_last.min(head_lines.len())]
        .iter()
        .map(ToString::to_string)
        .collect();
    // Mask both spans regardless of outcome.
    for number in base_first..=base_last {
        base_mask.insert(number);
    }
    for number in head_first..=head_last {
        head_mask.insert(number);
    }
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

/// Check the constructor literal: recompute nesting, compare exactly.
#[allow(clippy::too_many_arguments)]
fn check_ctor_region(
    report: &mut Report,
    spec: &Spec,
    selected: &[&crate::spec::ComponentSpec],
    rel: &Path,
    base_lines: &[&str],
    head_lines: &[&str],
    base_shape: &StructShape,
    base_mask: &mut BTreeSet<usize>,
    head_mask: &mut BTreeSet<usize>,
) -> Result<(), RegroupError> {
    // Literal spans from shapes (base) and a fresh head parse.
    let (base_first, base_last) = base_shape.literal_lines;
    let head_text = head_lines.join("\n");
    // Empty declaration set: only spans are read from the head shape.
    let head_shape = load_shape_from_text(
        &head_text,
        "head",
        &spec.target.name,
        &spec.target.constructor,
        &BTreeSet::new(),
    )?;
    let Some(head_shape) = head_shape else {
        report.refuse();
        report.push(Record::plain("ctor_shape", "head constructor unreadable"));
        return Ok(());
    };
    let (head_first, head_last) = head_shape.literal_lines;
    // Simulate nesting per pristine component (base order within).
    let entry_index = base_shape.entry_index();
    let mut moved_lines: BTreeSet<usize> = BTreeSet::new();
    let mut nested_at: BTreeMap<usize, Vec<String>> = BTreeMap::new();
    for comp in selected {
        if !comp
            .fields
            .iter()
            .all(|field| entry_index.contains_key(field.as_str()))
        {
            continue;
        }
        let mut positions: Vec<usize> = comp
            .fields
            .iter()
            .map(|field| entry_index[field.as_str()])
            .collect();
        positions.sort_unstable();
        let first = base_shape.entries[positions[0]].first_line;
        let mut nested = vec![format!(
            "{}{}: {} {{",
            base_shape.entry_indent, comp.field, comp.struct_name
        )];
        for position in &positions {
            for line in &base_shape.entries[*position].text {
                nested.push(format!("    {line}"));
            }
            for line in
                base_shape.entries[*position].first_line..=base_shape.entries[*position].last_line
            {
                moved_lines.insert(line);
            }
        }
        nested.push(format!("{}}},", base_shape.entry_indent));
        nested_at.insert(first, nested);
    }
    let mut expected: Vec<String> = Vec::new();
    for number in base_first..=base_last {
        if let Some(nested) = nested_at.get(&number) {
            expected.extend(nested.clone());
        }
        if !moved_lines.contains(&number) {
            expected.push(base_lines[number - 1].to_string());
        }
    }
    let actual: Vec<String> = head_lines[head_first - 1..head_last.min(head_lines.len())]
        .iter()
        .map(ToString::to_string)
        .collect();
    for number in base_first..=base_last {
        base_mask.insert(number);
    }
    for number in head_first..=head_last {
        head_mask.insert(number);
    }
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
/// line naming the base set plus the selected structs. Masks both
/// sides' stem lines. Other stems must pair byte-equal.
#[allow(clippy::too_many_arguments)]
fn check_struct_imports(
    report: &mut Report,
    spec: &Spec,
    selected: &[&crate::spec::ComponentSpec],
    rel: &Path,
    base_lines: &[&str],
    head_lines: &[&str],
    base_mask: &mut BTreeSet<usize>,
    head_mask: &mut BTreeSet<usize>,
) {
    let deny = |report: &mut Report, kind: &'static str, line: usize, detail: String| {
        report.refuse();
        report.push(Record::site(kind, rel, line, 1, detail));
    };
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
        let prefix = format!("use self::{stem}::");
        let mut base_at = Vec::new();
        let mut base_set = BTreeSet::new();
        for (index, line) in base_lines.iter().enumerate() {
            if line.trim().starts_with(&prefix) {
                match crate::apply::parse_self_use(line.trim(), stem) {
                    Some(set) => {
                        base_set.extend(set);
                        base_at.push(index + 1);
                    }
                    None => {
                        deny(
                            report,
                            "struct_use_shape",
                            index + 1,
                            format!("base import for stem `{stem}` is not modelled"),
                        );
                        base_at.push(index + 1);
                    }
                }
            }
        }
        let mut head_at = Vec::new();
        for (index, line) in head_lines.iter().enumerate() {
            if line.trim().starts_with(&prefix) {
                match crate::apply::parse_self_use(line.trim(), stem) {
                    Some(_) => {
                        head_at.push(index + 1);
                    }
                    None => {
                        deny(
                            report,
                            "struct_use_shape",
                            index + 1,
                            format!("head import for stem `{stem}` is not modelled"),
                        );
                        head_at.push(index + 1);
                    }
                }
            }
        }
        for number in &base_at {
            base_mask.insert(*number);
        }
        for number in &head_at {
            head_mask.insert(*number);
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
        let want = crate::spec::ComponentSpec::import_line(stem, &sorted);
        if head_at.len() != 1 || head_lines[head_at[0] - 1] != want {
            deny(
                report,
                "struct_use",
                head_at.first().copied().unwrap_or(1),
                format!("stem `{stem}`: want `{want}`"),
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
/// the leading blank. Returns (top line, block end line, use lines).
fn chunk_span(
    lines: &[&str],
    file: &syn::File,
    struct_name: &str,
    is_chunk_use: &dyn Fn(&str) -> bool,
) -> Result<Option<(usize, usize, Vec<String>)>, String> {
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
    let mut top = start;
    if !lines
        .get(top - 2)
        .is_some_and(|line| line.trim().is_empty())
    {
        return Err("chunk lacks its leading blank".to_string());
    }
    top -= 1;
    let mut uses = Vec::new();
    while top > 1 {
        let line = lines[top - 2];
        if is_chunk_use(line) {
            uses.push(line.to_string());
            top -= 1;
        } else {
            break;
        }
    }
    uses.reverse();
    if !uses.is_empty() {
        if !lines
            .get(top - 2)
            .is_some_and(|line| line.trim().is_empty())
        {
            let above = lines.get(top - 2).map(|line| line.trim()).unwrap_or("");
            if above.starts_with("use ") || above.starts_with("pub use ") {
                return Err("foreign use above the chunk use-run".to_string());
            }
            return Err("chunk use-run lacks its leading blank".to_string());
        }
        top -= 1;
    }
    // A use line directly above the chunk top does not belong to it.
    if let Some(above) = lines.get(top.wrapping_sub(2)) {
        let trimmed = above.trim();
        if trimmed.starts_with("use ") || trimmed.starts_with("pub use ") {
            return Err("foreign use above the chunk".to_string());
        }
    }
    Ok(Some((top, end, uses)))
}

/// Check one component chunk in an owner file: fresh chunks are
/// recomputed from the base struct plus the spec; replayed chunks must
/// be byte-equal. Masks the head chunk (and the base chunk on replay).
#[allow(clippy::too_many_arguments)]
fn check_chunk(
    report: &mut Report,
    spec: &Spec,
    comp: &crate::spec::ComponentSpec,
    base: &Path,
    rel: &Path,
    base_lines: &[&str],
    head_lines: &[&str],
    head_file: &syn::File,
    base_shape: &StructShape,
    base_mask: &mut BTreeSet<usize>,
    head_mask: &mut BTreeSet<usize>,
) -> Result<(), RegroupError> {
    let deny = |report: &mut Report, kind: &'static str, line: usize, detail: String| {
        report.refuse();
        report.push(Record::site(kind, rel, line, 1, detail));
    };
    // Adapted use set from the base struct file.
    let base_struct_text = read_text(&base.join(&spec.target.file))?;
    let mut adapted: BTreeSet<String> = BTreeSet::new();
    for line in base_struct_text.lines() {
        let trimmed = line.trim();
        if (trimmed.starts_with("use ") || trimmed.starts_with("pub use "))
            && let Some(rewritten) = adapt_use_for_child(line)
        {
            adapted.insert(rewritten);
        }
    }
    let base_file: syn::File =
        syn::parse_str(&base_lines.join("\n")).map_err(|error| RegroupError::Parse {
            file: rel.display().to_string(),
            message: error.to_string(),
        })?;
    // Replay: the base already holds the struct.
    let base_chunk = chunk_span(base_lines, &base_file, &comp.struct_name, &|line| {
        let trimmed = line.trim();
        trimmed.starts_with("use ") || trimmed.starts_with("pub use ")
    });
    let head_chunk = chunk_span(head_lines, head_file, &comp.struct_name, &|line| {
        adapted.contains(line)
    });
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
    let (head_top, head_end, head_uses) = head_chunk;
    match base_chunk {
        Ok(Some((base_top, base_end, _))) => {
            // Replay: byte-equal chunks.
            let base_chunk_lines: Vec<&str> =
                base_lines[base_top - 1..base_end.min(base_lines.len())].to_vec();
            let head_chunk_lines: Vec<&str> =
                head_lines[head_top - 1..head_end.min(head_lines.len())].to_vec();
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
    // Fresh: recompute the expected block from base decls in base order.
    let index = base_shape.field_index();
    if !comp
        .fields
        .iter()
        .all(|field| index.contains_key(field.as_str()))
    {
        deny(
            report,
            "component_struct",
            head_top,
            format!("component `{}`: chunk without base fields", comp.field),
        );
        return Ok(());
    }
    let mut positions: Vec<usize> = comp
        .fields
        .iter()
        .map(|field| index[field.as_str()])
        .collect();
    positions.sort_unstable();
    let mut expected = vec![format!("pub(super) struct {} {{", comp.struct_name)];
    for position in &positions {
        match crate::apply::adjust_vis(&base_shape.fields[*position], comp, &spec.target.file) {
            Ok(decl) => expected.extend(decl),
            Err(_) => {
                deny(
                    report,
                    "component_struct",
                    head_top,
                    format!("component `{}`: visibility not modelled", comp.field),
                );
                return Ok(());
            }
        }
    }
    expected.push("}".to_string());
    // Head block lines (without the use-run).
    let (block_start, block_end) = {
        let mut found = None;
        for item in &head_file.items {
            if let syn::Item::Struct(item) = item
                && item.ident == comp.struct_name.as_str()
            {
                found = Some(node_lines(item));
            }
        }
        found.expect("chunk_span found the block")
    };
    let actual: Vec<String> = head_lines[block_start - 1..block_end.min(head_lines.len())]
        .iter()
        .map(ToString::to_string)
        .collect();
    for number in head_top..=head_end {
        head_mask.insert(number);
    }
    if expected != actual {
        deny(
            report,
            "component_struct",
            block_start,
            format!(
                "component `{}`: block differs: expected {} lines, head {} lines",
                comp.field,
                expected.len(),
                actual.len()
            ),
        );
    }
    // Use-run checks: unique and byte-sorted (forward keeps it so).
    let mut seen = BTreeSet::new();
    for line in &head_uses {
        if !seen.insert(line.clone()) {
            deny(
                report,
                "use_duplicated",
                block_start,
                format!("duplicate chunk use `{}`", line.trim()),
            );
        }
    }
    let mut sorted = head_uses.clone();
    sorted.sort();
    if sorted != head_uses {
        deny(
            report,
            "use_order",
            block_start,
            "chunk use-run is not sorted".to_string(),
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
                        first: extend_up_over_attrs(lines, start.min(end)),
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
/// methods (a lifted method's call sites live in any file).
fn union_table<'a>(
    selected: &[&'a crate::spec::ComponentSpec],
    global: &'a BTreeMap<String, BTreeSet<String>>,
) -> InsertTable<'a> {
    let mut table_map: BTreeMap<&str, BTreeSet<&str>> = BTreeMap::new();
    for comp in selected {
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
#[allow(clippy::too_many_arguments)]
fn derive_lifts(
    report: &mut Report,
    spec: &Spec,
    selected: &[&crate::spec::ComponentSpec],
    global: &BTreeMap<String, BTreeSet<String>>,
    base_methods: &[crate::lift::EngineMethod],
    base_ufcs: &BTreeSet<String>,
    rel: &Path,
    base_lines: &[&str],
    head_lines: &[&str],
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
    // Union table (spec fields plus globally lifted methods).
    let table = union_table(selected, global);
    // Body check per lifted method: pair expected against head
    // line by line. Post-apply bases shorten (`self.comp.x` becomes
    // `self.x`); pre-apply bases name fields directly, and apply+lift
    // compose to the identical body.
    for one in &matched {
        let comp = selected[one.comp];
        let head_found = &one.head;
        let (base_first, base_last) = one.base_span;
        let base_body: Vec<&str> =
            base_lines[base_first - 1..base_last.min(base_lines.len())].to_vec();
        let head_body: Vec<&str> =
            head_lines[head_found.first - 1..head_found.last.min(head_lines.len())].to_vec();
        let (expected, _count, multi) =
            crate::edits::rewrite_self_prefix(&base_body.join("\n"), &comp.field);
        if multi {
            deny(
                report,
                "method_body",
                head_found.first,
                format!("`{}`: opaque self use", head_found.name),
            );
            continue;
        }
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
        let expected_lines: Vec<&str> = expected.lines().collect();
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
        for (index, (want, got)) in expected_lines.iter().zip(head_body.iter()).enumerate() {
            match check_line_pair(want, got, &table) {
                LineCheck::Equal => {}
                LineCheck::Insertions(count) => {
                    report.count("insertions", count as u64);
                }
                _ => {
                    deny(
                        report,
                        "method_body",
                        head_found.first + index,
                        format!("`{}` differs here: {got:?}", head_found.name),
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
        let mut sim: Vec<String> = base_lines[*base_open - 1..(*base_close).min(base_lines.len())]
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
    // Comp blocks: added head lines must be blank, `impl`, or `}`.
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
        // Head lines in Comp blocks that are not moved methods and not
        // base lines (in order) are added: mask them after the shape
        // check. Collect base block lines (unmasked) in order.
        let mut base_seq: Vec<&str> = Vec::new();
        for (open, close) in &base_comp_spans {
            for number in *open..=*close {
                if !base_mask.contains(&number) {
                    base_seq.push(base_lines[number - 1]);
                }
            }
        }
        let created = base_comp_spans.is_empty() && !head_comp_spans.is_empty();
        for (open, close) in &head_comp_spans {
            // A created impl carries its leading blank outside the
            // block span; forward always adds exactly one.
            if created
                && let Some(prev) = open.checked_sub(2).and_then(|index| head_lines.get(index))
                && prev.trim().is_empty()
            {
                head_mask.insert(open - 1);
            }
            let mut base_index = 0;
            for number in *open..=*close {
                if head_mask.contains(&number) {
                    continue;
                }
                let line = head_lines[number - 1];
                if base_index < base_seq.len() {
                    match check_line_pair(base_seq[base_index], line, &table) {
                        LineCheck::Equal | LineCheck::Insertions(_) => {
                            base_index += 1;
                            continue;
                        }
                        _ => {}
                    }
                }
                // Added line: blank, impl opener, or closer only.
                let trimmed = line.trim();
                if trimmed.is_empty()
                    || trimmed == format!("impl {} {{", comp.struct_name)
                    || trimmed == "}"
                {
                    head_mask.insert(number);
                } else {
                    deny(
                        report,
                        "comp_impl_added",
                        number,
                        format!("impl {} gains code here: {line:?}", comp.struct_name),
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
