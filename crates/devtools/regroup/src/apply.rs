//! SPDX-License-Identifier: GPL-3.0-or-later
//! SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
//! `apply` (level 1): move the field declarations into the component
//! struct, regroup the one constructor literal, and rewrite every site
//! the compiler names. Sites come only from diagnostics whose type text
//! is the struct behind references or a `Box`; any other error restores
//! the tree and refuses with a typed record.
//!
//! `apply --inverse --reference DIR` undoes a regroup: fields move back
//! (visibility comes from the reference, with the content asserted
//! equal), the constructor un-nests, and `.component` segments are
//! stripped. The reference guides only visibility tokens; everything
//! else is recomputed from the regrouped tree and the spec.

use std::collections::{BTreeMap, BTreeSet};
use std::path::{Path, PathBuf};

use crate::cargo::{Classified, classify, resolve_span_file, run_check};
use crate::configs::{Config, Configs};
use crate::edits::{InsertTable, insert_segments, rewrite_guards_in_strings};
use crate::files::{LineMap, node_lines, parse_rs};
use crate::plan::{ComponentState, replay_state};
use crate::report::{Record, Report};
use crate::shape::{StructShape, load_shape};
use crate::spec::{ComponentSpec, GuardAction, Spec};
use crate::{RegroupError, read_text};

/// Diagnostic passes per configuration before `no_fixpoint`.
pub const MAX_PASSES: u32 = 10;
/// Use-fixup rounds per configuration pass before refusing.
pub const MAX_USE_ROUNDS: u32 = 5;

/// Run `apply`.
#[allow(clippy::too_many_arguments)]
pub fn apply(
    spec_path: &Path,
    tree: &Path,
    names: &[String],
    configs: &Configs,
    cargo: &[String],
    inverse: bool,
    reference: Option<&Path>,
) -> Result<Report, RegroupError> {
    let spec = crate::spec::load(spec_path)?;
    if inverse {
        let Some(reference) = reference else {
            return Err(RegroupError::Usage(
                "apply --inverse needs --reference DIR".to_string(),
            ));
        };
        return apply_inverse(&spec, spec_path, tree, names, reference);
    }
    if reference.is_some() {
        return Err(RegroupError::Usage(
            "--reference is only for --inverse".to_string(),
        ));
    }
    apply_forward(&spec, spec_path, tree, names, configs, cargo)
}

fn apply_forward(
    spec: &Spec,
    spec_path: &Path,
    tree: &Path,
    names: &[String],
    configs: &Configs,
    cargo: &[String],
) -> Result<Report, RegroupError> {
    let selected = spec.select(spec_path, names)?;
    let comp_names: Vec<String> = selected.iter().map(|comp| comp.field.clone()).collect();
    let mut report = Report::new("apply", spec_path, &comp_names);

    // Phase 0: the plan checks are the precondition. A tree that is not
    // plan-clean cannot be regrouped.
    let planned = crate::plan::plan_with(spec, spec_path, tree, names)?;
    if !planned.ok {
        report.refuse();
        for record in planned.records {
            report.push(record);
        }
        return Ok(report);
    }
    for record in planned.records {
        if record.kind == "already_applied" {
            report.push(record);
        }
    }

    // Type identity before any edit: every diagnostic the loop reads
    // must name the one proven target.
    let proof = match crate::cargo::prove_engine_unique(tree, spec) {
        Ok(proof) => proof,
        Err(record) => {
            report.refuse();
            report.push(record);
            return Ok(report);
        }
    };

    let mut session = Session::new(tree, cargo.to_vec());
    // Phase 1: guard updates. First, because guard rows name base-tree
    // line numbers and every later phase shifts lines. Guard rewrites
    // change content, never line counts.
    if let Err(record) = session.update_guards(spec, &selected, &mut report) {
        return session.refuse(report, record);
    }
    // Phase 2: struct-file imports for child owners (before any move,
    // so a rerun after a crash finds them in place).
    let shape = fresh_shape(tree, spec)?;
    if let Err(record) = session.ensure_struct_imports(spec, &selected, &shape, &mut report) {
        return session.refuse(report, record);
    }
    // Phase 3+4: struct and constructor edits per pristine component.
    for &comp in &selected {
        let shape = fresh_shape(tree, spec)?;
        match replay_state(comp, &shape) {
            ComponentState::Applied => {
                report.push(Record::plain(
                    "replay_skipped",
                    format!("component `{}`: already applied", comp.field),
                ));
            }
            ComponentState::Partial { .. } => {
                // Plan-clean trees never reach this; fail closed anyway.
                return session.refuse(
                    report,
                    Record::plain(
                        "partial_state",
                        format!("component `{}`: partial state", comp.field),
                    ),
                );
            }
            ComponentState::Pristine => {
                if let Err(record) = session.move_struct(spec, comp, &shape) {
                    return session.refuse(report, record);
                }
                let shape = fresh_shape(tree, spec)?;
                if let Err(record) = session.move_ctor(spec, comp, &shape) {
                    return session.refuse(report, record);
                }
                report.push(Record::plain(
                    "component_moved",
                    format!(
                        "component `{}`: {} fields to {}, constructor nested",
                        comp.field,
                        comp.fields.len(),
                        comp.owner_file.display()
                    ),
                ));
            }
        }
    }
    // Phase 5: the diagnostic loop, one configuration at a time.
    let fields = spec.field_owner(&selected);
    let methods: BTreeMap<&str, &str> = BTreeMap::new();
    for config in &configs.config {
        match session.fixpoint(
            spec,
            config,
            &fields,
            &methods,
            &proof,
            &mut report,
            PassMode::Apply,
        ) {
            Ok(passes) => {
                report.push(Record::plain(
                    "config_clean",
                    format!("config `{}`: clean after {passes} passes", config.name),
                ));
            }
            Err(record) => return session.refuse(report, record),
        }
    }
    session.commit();
    report.count("components", selected.len() as u64);
    Ok(report)
}

/// Reload the struct shape from the current tree.
/// Defense in depth behind [`crate::cargo::resolve_span_file`]:
/// session reads/writes only take clean relative paths. Unreachable
/// through the resolver (it guarantees all three properties), kept
/// so a future bypass fails closed here instead of escaping.
fn check_rel(rel: &Path) -> Result<(), RegroupError> {
    use std::path::Component;
    let clean = !rel.as_os_str().is_empty()
        && rel.components().all(|part| matches!(part, Component::Normal(_)));
    if clean {
        return Ok(());
    }
    Err(RegroupError::Io {
        file: rel.display().to_string(),
        error: std::io::Error::other("path escapes tree"),
    })
}

fn fresh_shape(tree: &Path, spec: &Spec) -> Result<StructShape, RegroupError> {
    let struct_path = tree.join(&spec.target.file);
    let plain = spec.plain_names();
    match load_shape(
        &struct_path,
        &spec.target.name,
        &spec.target.constructor,
        &plain,
    )? {
        Ok(shape) => Ok(shape),
        Err(_) => Err(RegroupError::Parse {
            file: spec.target.file.display().to_string(),
            message: "struct shape changed under apply; refusing".to_string(),
        }),
    }
}

/// An editing session: original file bytes for every touched file, so a
/// refusal restores the tree exactly.
pub struct Session<'a> {
    /// Tree root.
    pub tree: &'a Path,
    /// Cargo command prefix for the diagnostic loop.
    pub cargo: Vec<String>,
    original: BTreeMap<PathBuf, String>,
    committed: bool,
}

impl<'a> Session<'a> {
    /// Open a session over `tree` with an explicit cargo prefix
    /// (production passes [`crate::cargo::cargo_prefix`]; tests pass a
    /// fake).
    pub fn new(tree: &'a Path, cargo: Vec<String>) -> Self {
        Self {
            tree,
            cargo,
            original: BTreeMap::new(),
            committed: false,
        }
    }

    /// Current text of a tree-relative file.
    pub fn text(&self, rel: &Path) -> Result<String, RegroupError> {
        check_rel(rel)?;
        read_text(&self.tree.join(rel))
    }

    /// Write a tree-relative file, snapshotting its original bytes first.
    pub fn write(&mut self, rel: &Path, text: &str) -> Result<(), RegroupError> {
        check_rel(rel)?;
        let full = self.tree.join(rel);
        if !self.original.contains_key(rel) {
            let before = read_text(&full)?;
            self.original.insert(rel.to_path_buf(), before);
        }
        std::fs::write(&full, text).map_err(|error| RegroupError::Io {
            file: full.display().to_string(),
            error,
        })
    }

    /// Refuse: restore every touched file, attach the record, mark negative.
    pub fn refuse(mut self, mut report: Report, record: Record) -> Result<Report, RegroupError> {
        report.refuse();
        report.push(record);
        self.rollback()?;
        Ok(report)
    }

    /// Restore every touched file to its snapshot.
    pub fn rollback(&mut self) -> Result<(), RegroupError> {
        for (rel, before) in &self.original {
            let full = self.tree.join(rel);
            std::fs::write(&full, before).map_err(|error| RegroupError::Io {
                file: full.display().to_string(),
                error,
            })?;
        }
        self.original.clear();
        Ok(())
    }

    /// Keep the edits.
    pub fn commit(mut self) {
        self.committed = true;
        self.original.clear();
    }

    /// Ensure the struct file imports every selected child-owner
    /// component struct: one `use self::<stem>::{...};` line per owner
    /// stem, immediately before the struct item's attached attrs.
    /// Same-file owners need nothing; foreign owners refuse. Applied
    /// components assert their import is present.
    pub fn ensure_struct_imports(
        &mut self,
        spec: &Spec,
        selected: &[&ComponentSpec],
        shape: &StructShape,
        report: &mut Report,
    ) -> Result<(), Record> {
        use crate::spec::OwnerKind;
        // Needed structs per stem (pristine components only; applied
        // ones keep what they have).
        let mut need: BTreeMap<String, BTreeSet<String>> = BTreeMap::new();
        for comp in selected {
            match comp.owner_kind(&spec.target.file) {
                OwnerKind::SameFile => {}
                OwnerKind::Child { stem } => {
                    if crate::plan::replay_state(comp, shape)
                        == crate::plan::ComponentState::Pristine
                    {
                        need.entry(stem)
                            .or_default()
                            .insert(comp.struct_name.clone());
                    }
                }
                OwnerKind::Foreign => {
                    return Err(Record::plain(
                        "owner_not_child",
                        format!(
                            "component `{}`: owner {} is not the struct file or a direct child file",
                            comp.field,
                            comp.owner_file.display()
                        ),
                    ));
                }
            }
        }
        // Applied components assert presence.
        let text = self.text(&spec.target.file).map_err(|error| {
            Record::plain("io_error", format!("cannot reread struct file: {error}"))
        })?;
        for comp in selected {
            if crate::plan::replay_state(comp, shape) != crate::plan::ComponentState::Applied {
                continue;
            }
            if let OwnerKind::Child { stem } = comp.owner_kind(&spec.target.file) {
                let mut present = false;
                for line in text.lines() {
                    if let Some(set) = parse_self_use(line.trim(), &stem)
                        && set.contains(comp.struct_name.as_str())
                    {
                        present = true;
                    }
                }
                if !present {
                    return Err(Record::plain(
                        "struct_use_missing",
                        format!(
                            "component `{}`: applied but its struct import is gone",
                            comp.field
                        ),
                    ));
                }
            }
        }
        if need.is_empty() {
            return Ok(());
        }
        // Insert or merge per stem, before the struct's attached attrs.
        let struct_start = shape.struct_lines.0;
        let text_lines: Vec<&str> = text.lines().collect();
        let anchor = crate::files::extend_up_over_attrs(&text_lines, struct_start);
        let mut owned: Vec<String> = text_lines.iter().map(ToString::to_string).collect();
        let had_trailing = text.ends_with('\n');
        let mut stems: Vec<&String> = need.keys().collect();
        stems.sort();
        // Insert below earlier inserts: process stems in order at a
        // moving anchor.
        let mut at = anchor;
        for stem in stems {
            let prefix = format!("use self::{stem}::");
            let mut found = Vec::new();
            for (index, line) in owned.iter().enumerate() {
                if line.trim().starts_with(&prefix) {
                    found.push(index);
                }
            }
            if found.len() > 1 {
                return Err(Record::plain(
                    "struct_use_shape",
                    format!("two import lines for owner stem `{stem}`"),
                ));
            }
            if let Some(existing) = found.into_iter().next() {
                let Some(mut set) = parse_self_use(owned[existing].trim(), stem) else {
                    return Err(Record::plain(
                        "struct_use_shape",
                        format!("cannot parse import line for stem `{stem}`"),
                    ));
                };
                set.extend(need[stem].iter().cloned());
                let structs: Vec<&str> = set.iter().map(String::as_str).collect();
                owned[existing] = ComponentSpec::import_line(stem, &structs);
                report.push(Record::plain(
                    "struct_use_merged",
                    format!("owner stem `{stem}`: import extended"),
                ));
            } else {
                let structs: Vec<&str> = need[stem].iter().map(String::as_str).collect();
                owned.insert(at - 1, ComponentSpec::import_line(stem, &structs));
                at += 1;
                report.push(Record::plain(
                    "struct_use_added",
                    format!("owner stem `{stem}`: import added"),
                ));
            }
        }
        let mut new_text = owned.join("\n");
        if had_trailing {
            new_text.push('\n');
        }
        self.write(&spec.target.file, &new_text).map_err(|error| {
            Record::plain("io_error", format!("cannot write struct file: {error}"))
        })?;
        Ok(())
    }

    /// Move one component's declarations: out of the struct, into the
    /// appended chunk of the owner file, with visibility `pub(super)`.
    pub fn move_struct(
        &mut self,
        spec: &Spec,
        comp: &ComponentSpec,
        shape: &StructShape,
    ) -> Result<(), Record> {
        let index = shape.field_index();
        let mut moved: Vec<(usize, Vec<String>)> = Vec::new();
        for field in &comp.fields {
            let Some(position) = index.get(field.as_str()) else {
                return Err(Record::plain(
                    "field_missing",
                    format!("component `{}`: `{field}` vanished under apply", comp.field),
                ));
            };
            moved.push((*position, shape.fields[*position].text.clone()));
        }
        // Packed defence (the plan gate covers the normal path).
        let mut last = 0;
        let mut ordered: Vec<usize> = moved.iter().map(|(position, _)| *position).collect();
        ordered.sort_unstable();
        for position in &ordered {
            let field = &shape.fields[*position];
            if field.first_line <= last {
                return Err(Record::plain(
                    "struct_packed",
                    format!("component `{}`: packed struct layout", comp.field),
                ));
            }
            last = last.max(field.last_line);
        }
        // The block keeps base declaration order (never spec order):
        // relative order is then preserved and intra-component flips
        // are impossible. The spec order is documentary.
        moved.sort_by_key(|(position, _)| *position);
        let mut block = vec![format!("pub(super) struct {} {{", comp.struct_name)];
        for (position, _) in &moved {
            let decl = adjust_vis(&shape.fields[*position], comp, &spec.target.file)?;
            block.extend(decl);
        }
        block.push("}".to_string());

        // Rewrite the struct: drop moved lines, add the component field
        // where the first moved field stood.
        let struct_text = self.text(&spec.target.file).map_err(|error| {
            Record::plain("io_error", format!("cannot reread struct file: {error}"))
        })?;
        let lines: Vec<String> = struct_text.lines().map(str::to_string).collect();
        let had_trailing = struct_text.ends_with('\n');
        let mut remove: BTreeSet<usize> = BTreeSet::new();
        let mut first = usize::MAX;
        for (position, _) in &moved {
            let field = &shape.fields[*position];
            first = first.min(field.first_line);
            for line in field.first_line..=field.last_line {
                remove.insert(line);
            }
        }
        let indent = shape.field_indent.clone();
        let comp_line = format!("{indent}{}: {},", comp.field, comp.struct_name);
        let mut rebuilt = Vec::new();
        for (number, line) in lines.iter().enumerate() {
            let line_no = number + 1;
            if line_no == first {
                rebuilt.push(comp_line.clone());
            }
            if !remove.contains(&line_no) {
                rebuilt.push(line.clone());
            }
        }
        let mut new_text = rebuilt.join("\n");
        if had_trailing {
            new_text.push('\n');
        }
        self.write(&spec.target.file, &new_text).map_err(|error| {
            Record::plain("io_error", format!("cannot write struct file: {error}"))
        })?;

        // Append the chunk to the owner file.
        let owner_text = self.text(&comp.owner_file).map_err(|error| {
            Record::plain("io_error", format!("cannot reread owner file: {error}"))
        })?;
        if !owner_text.ends_with('\n') || owner_text.ends_with("\n\n") {
            return Err(Record::site(
                "trailing_blanks",
                &comp.owner_file,
                owner_text.lines().count().max(1),
                1,
                "owner file must end with exactly one newline; format it first".to_string(),
            ));
        }
        let mut chunk = vec![String::new()];
        chunk.extend(block);
        let mut new_owner = owner_text;
        new_owner.push_str(&chunk.join("\n"));
        new_owner.push('\n');
        self.write(&comp.owner_file, &new_owner).map_err(|error| {
            Record::plain("io_error", format!("cannot write owner file: {error}"))
        })?;
        Ok(())
    }

    /// Regroup the constructor entries under the component, in base
    /// relative order, re-indented one level.
    pub fn move_ctor(
        &mut self,
        spec: &Spec,
        comp: &ComponentSpec,
        shape: &StructShape,
    ) -> Result<(), Record> {
        let index = shape.entry_index();
        let mut moved: Vec<usize> = Vec::new();
        for field in &comp.fields {
            let Some(position) = index.get(field.as_str()) else {
                return Err(Record::plain(
                    "ctor_entry_missing",
                    format!(
                        "component `{}`: `{field}` has no constructor entry",
                        comp.field
                    ),
                ));
            };
            if shape.entries[*position].nested.is_some() {
                return Err(Record::plain(
                    "partial_state",
                    format!("component `{}`: entry `{field}` already nested", comp.field),
                ));
            }
            moved.push(*position);
        }
        moved.sort_unstable();
        let mut last = 0;
        for position in &moved {
            let entry = &shape.entries[*position];
            if entry.first_line <= last {
                return Err(Record::plain(
                    "ctor_packed",
                    format!("component `{}`: packed constructor layout", comp.field),
                ));
            }
            last = last.max(entry.last_line);
        }
        let text = self.text(&spec.target.file).map_err(|error| {
            Record::plain("io_error", format!("cannot reread struct file: {error}"))
        })?;
        let lines: Vec<String> = text.lines().map(str::to_string).collect();
        let had_trailing = text.ends_with('\n');
        let mut remove: BTreeSet<usize> = BTreeSet::new();
        for position in &moved {
            let entry = &shape.entries[*position];
            for line in entry.first_line..=entry.last_line {
                remove.insert(line);
            }
        }
        let first = shape.entries[moved[0]].first_line;
        let indent = shape.entry_indent.clone();
        let mut nested = vec![format!("{indent}{}: {} {{", comp.field, comp.struct_name)];
        for position in &moved {
            for line in &shape.entries[*position].text {
                nested.push(format!("    {line}"));
            }
        }
        nested.push(format!("{indent}}},"));
        let mut rebuilt = Vec::new();
        for (number, line) in lines.iter().enumerate() {
            let line_no = number + 1;
            if line_no == first {
                rebuilt.extend(nested.clone());
            }
            if !remove.contains(&line_no) {
                rebuilt.push(line.clone());
            }
        }
        let mut new_text = rebuilt.join("\n");
        if had_trailing {
            new_text.push('\n');
        }
        self.write(&spec.target.file, &new_text).map_err(|error| {
            Record::plain("io_error", format!("cannot write struct file: {error}"))
        })?;
        Ok(())
    }

    /// Apply `update` guard rows: rewrite moved path segments inside the
    /// string literals of those lines. A line that already carries the
    /// rewritten form replays silently.
    pub fn update_guards(
        &mut self,
        spec: &Spec,
        selected: &[&ComponentSpec],
        report: &mut Report,
    ) -> Result<(), Record> {
        let owned: Vec<Vec<&str>> = selected
            .iter()
            .map(|comp| comp.fields.iter().map(String::as_str).collect())
            .collect();
        let pairs: Vec<(&str, &[&str])> = selected
            .iter()
            .zip(owned.iter())
            .map(|(comp, names)| (comp.field.as_str(), names.as_slice()))
            .collect();
        let table = InsertTable::new(&pairs);
        for row in &spec.guard {
            if row.action != GuardAction::Update {
                continue;
            }
            let text = self.text(&row.file).map_err(|error| {
                Record::plain("io_error", format!("cannot reread guard file: {error}"))
            })?;
            let lines: Vec<&str> = text.lines().collect();
            let Some(line) = lines.get(row.line - 1) else {
                return Err(Record::site(
                    "guard_row_stale",
                    &row.file,
                    row.line,
                    1,
                    "guard row points past end of file".to_string(),
                ));
            };
            let Some((rewritten, count)) = rewrite_guards_in_strings(line, &table) else {
                return Err(Record::site(
                    "guard_opaque",
                    &row.file,
                    row.line,
                    1,
                    "guard line holds a block comment or unterminated string".to_string(),
                ));
            };
            if count == 0 {
                // Replay: the rewritten form is already there.
                let done = table.map.iter().any(|(comp, names)| {
                    names
                        .iter()
                        .any(|name| line.contains(&format!(".{comp}.{name}")))
                });
                if done {
                    report.push(Record::site(
                        "guard_replay_skipped",
                        &row.file,
                        row.line,
                        1,
                        "guard line already updated".to_string(),
                    ));
                    continue;
                }
                return Err(Record::site(
                    "guard_row_stale",
                    &row.file,
                    row.line,
                    1,
                    "guard line names no moved path to update".to_string(),
                ));
            }
            let mut owned: Vec<String> = lines.iter().map(ToString::to_string).collect();
            owned[row.line - 1] = rewritten;
            let mut new_text = owned.join("\n");
            if text.ends_with('\n') {
                new_text.push('\n');
            }
            self.write(&row.file, &new_text).map_err(|error| {
                Record::plain("io_error", format!("cannot write guard file: {error}"))
            })?;
        }
        Ok(())
    }
}

/// Replace a moved field's visibility with `pub(super)` on its
/// declaration lines (syn gives the spans; multi-line visibility is
/// refused as not modelled). Shared with `verify`, which recomputes
/// the expected block with this exact function.
pub(crate) fn adjust_vis(
    field: &crate::shape::FieldShape,
    comp: &ComponentSpec,
    struct_file: &Path,
) -> Result<Vec<String>, Record> {
    let mut text = field.text.clone();
    let stale = |what: &str| {
        Record::site(
            "vis_span",
            struct_file,
            field.first_line,
            1,
            format!(
                "component `{}`: cannot place `pub(super)` on `{}` ({what})",
                comp.field, field.name
            ),
        )
    };
    match field.vis {
        crate::shape::FieldVis::Inherited {
            ident_line,
            ident_col,
        } => {
            let Some(index) = ident_line.checked_sub(field.first_line) else {
                return Err(stale("ident above declaration"));
            };
            let Some(line) = text.get(index) else {
                return Err(stale("ident past declaration"));
            };
            if !line.is_char_boundary(ident_col) || line.len() < ident_col {
                return Err(stale("ident column is not a boundary"));
            }
            if line[ident_col..]
                .chars()
                .next()
                .is_none_or(|char| !(char.is_alphabetic() || char == '_'))
            {
                return Err(stale("ident column names no ident"));
            }
            let mut owned = line.to_string();
            owned.insert_str(ident_col, "pub(super) ");
            text[index] = owned;
        }
        crate::shape::FieldVis::Explicit {
            start_line,
            start_col,
            end_line,
            end_col,
        } => {
            if start_line != end_line {
                return Err(stale("multi-line visibility"));
            }
            let Some(index) = start_line.checked_sub(field.first_line) else {
                return Err(stale("visibility above declaration"));
            };
            let Some(line) = text.get(index) else {
                return Err(stale("visibility past declaration"));
            };
            if !line.is_char_boundary(start_col)
                || !line.is_char_boundary(end_col)
                || start_col >= end_col
                || end_col > line.len()
            {
                return Err(stale("visibility span is not on boundaries"));
            }
            if !line[start_col..end_col].starts_with("pub") {
                return Err(stale("visibility span names no visibility"));
            }
            let mut owned = line.to_string();
            owned.replace_range(start_col..end_col, "pub(super)");
            text[index] = owned;
        }
    }
    Ok(text)
}

/// What the diagnostic loop rewrites: fields (`apply`) or methods (`lift`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PassMode {
    /// Rewrite E0609 field sites; fix missing imports in owner files.
    Apply,
    /// Rewrite E0599 method sites; never touch imports.
    Lift,
}

impl<'a> Session<'a> {
    /// Run one configuration to fixpoint: rewrite classified sites until
    /// no target diagnostic is left, then require zero other errors.
    /// Returns the pass count. Knock-on errors (E0308 and friends) are
    /// tolerated while target sites remain; at fixpoint any remaining
    /// error refuses.
    #[allow(clippy::too_many_arguments)]
    pub fn fixpoint(
        &mut self,
        spec: &Spec,
        config: &Config,
        fields: &BTreeMap<&str, &str>,
        methods: &BTreeMap<&str, &str>,
        proof: &crate::cargo::EngineProof,
        report: &mut Report,
        mode: PassMode,
    ) -> Result<u32, Record> {
        let mut passes = 0u32;
        let mut use_rounds = 0u32;
        loop {
            passes += 1;
            if passes > MAX_PASSES {
                return Err(Record::plain(
                    "no_fixpoint",
                    format!(
                        "config `{}`: still rewriting after {MAX_PASSES} passes",
                        config.name
                    ),
                ));
            }
            let output = run_check(self.tree, config, &self.cargo).map_err(|error| {
                Record::plain("cargo_failed", format!("config `{}`: {error}", config.name))
            })?;
            if !output.success
                && !output
                    .diagnostics
                    .iter()
                    .any(|diagnostic| diagnostic.level == "error")
            {
                // The command failed before rustc produced error
                // diagnostics (or produced none at all): nothing was
                // checked, so this is a refusal, never clean.
                return Err(Record::plain(
                    "cargo_failed",
                    format!(
                        "config `{}`: check failed with no error diagnostics (exit {:?}; stderr: {})",
                        config.name,
                        output.code,
                        output.stderr_tail.trim(),
                    ),
                ));
            }
            let diags = output.diagnostics;
            let mut rewrites: BTreeMap<(PathBuf, usize, usize), (String, String)> = BTreeMap::new();
            let mut others: Vec<Record> = Vec::new();
            let mut use_errors = Vec::new();
            for diag in &diags {
                match classify(diag, proof, fields, methods) {
                    Classified::Field { field, comp, span }
                    | Classified::Method {
                        method: field,
                        comp,
                        span,
                    } => match resolve_span_file(self.tree, &span.file) {
                        Some(rel) => {
                            rewrites.insert((rel, span.byte_start, span.byte_end), (comp, field));
                        }
                        None => others.push(Record::plain(
                            "foreign_span",
                            format!(
                                "config `{}`: span outside the tree: {}",
                                config.name, span.file
                            ),
                        )),
                    },
                    Classified::LiteralOrPattern { kind, name, span } => {
                        let detail = match &span {
                            Some(span) => match resolve_span_file(self.tree, &span.file) {
                                Some(rel) => {
                                    let map = LineMap::new(&self.text(&rel).unwrap_or_default());
                                    let (line, col) = map.line_col(
                                        &self.text(&rel).unwrap_or_default(),
                                        span.byte_start,
                                    );
                                    return Err(Record::site(
                                        kind,
                                        &rel,
                                        line,
                                        col,
                                        format!(
                                            "config `{}`: `{name}` in a literal or pattern; \
                                             restructuring is not modelled",
                                            config.name
                                        ),
                                    ));
                                }
                                None => format!(
                                    "config `{}`: `{name}` in a literal or pattern outside the tree",
                                    config.name
                                ),
                            },
                            None => format!(
                                "config `{}`: `{name}` in a literal or pattern (no plain span)",
                                config.name
                            ),
                        };
                        return Err(Record::plain(kind, detail));
                    }
                    Classified::TypeMismatch {
                        name,
                        observed,
                        code,
                        span,
                    } => {
                        // A moved member on a foreign type never
                        // resolves: refuse at once, naming the
                        // observed text and the accepted spellings.
                        let code = code.as_deref().unwrap_or("error");
                        let detail = match &span {
                            Some(span) => match resolve_span_file(self.tree, &span.file) {
                                Some(rel) => {
                                    let map = LineMap::new(&self.text(&rel).unwrap_or_default());
                                    let (line, col) = map.line_col(
                                        &self.text(&rel).unwrap_or_default(),
                                        span.byte_start,
                                    );
                                    return Err(Record::site(
                                        "type_unmodelled",
                                        &rel,
                                        line,
                                        col,
                                        format!(
                                            "config `{}`: `{name}` on unmodelled type `{observed}` \
                                             ({code}); want one of: {}",
                                            config.name,
                                            proof.wanted(),
                                        ),
                                    ));
                                }
                                None => format!(
                                    "config `{}`: `{name}` on unmodelled type `{observed}` \
                                     ({code}) outside the tree; want one of: {}",
                                    config.name,
                                    proof.wanted(),
                                ),
                            },
                            None => format!(
                                "config `{}`: `{name}` on unmodelled type `{observed}` \
                                 ({code}, no plain span); want one of: {}",
                                config.name,
                                proof.wanted(),
                            ),
                        };
                        return Err(Record::plain("type_unmodelled", detail));
                    }
                    Classified::OtherError { diagnostic } => {
                        if mode == PassMode::Apply
                            && matches!(diagnostic.code.as_deref(), Some("E0432" | "E0433"))
                        {
                            use_errors.push(diagnostic);
                        } else {
                            push_other(&mut others, config, &diagnostic, self.tree);
                        }
                    }
                    Classified::NonError { .. } => {}
                }
            }
            if rewrites.is_empty() {
                if mode == PassMode::Apply && !use_errors.is_empty() {
                    use_rounds += 1;
                    if use_rounds > MAX_USE_ROUNDS {
                        return Err(Record::plain(
                            "use_fixpoint",
                            format!(
                                "config `{}`: imports still unresolved after {MAX_USE_ROUNDS} rounds",
                                config.name
                            ),
                        ));
                    }
                    let fixed = self.fixup_uses(spec, config, &use_errors)?;
                    if fixed == 0 {
                        // Present but still failing: not ours.
                        for diagnostic in &use_errors {
                            push_other(&mut others, config, diagnostic, self.tree);
                        }
                    } else {
                        report.count("uses_added", fixed);
                        continue;
                    }
                }
                if others.is_empty() {
                    return Ok(passes);
                }
                // Attach every remaining error: lift maps them to
                // methods, and a cap would turn reverts into refusals.
                for other in &others {
                    report.push(other.clone());
                }
                report.count("other_errors", others.len() as u64);
                return Err(Record::plain(
                    "other_errors",
                    format!(
                        "config `{}`: {} error(s) that are not regroup sites; tree restored",
                        config.name,
                        others.len()
                    ),
                ));
            }
            self.apply_rewrites(config, rewrites, report)?;
        }
    }

    /// Validate every rewrite span against the current bytes and insert
    /// the segments.
    fn apply_rewrites(
        &mut self,
        config: &Config,
        rewrites: BTreeMap<(PathBuf, usize, usize), (String, String)>,
        report: &mut Report,
    ) -> Result<(), Record> {
        let mut by_file: BTreeMap<PathBuf, Vec<(usize, usize, String, String)>> = BTreeMap::new();
        for ((rel, start, end), (comp, name)) in rewrites {
            by_file
                .entry(rel)
                .or_default()
                .push((start, end, comp, name));
        }
        for (rel, mut sites) in by_file {
            let text = self.text(&rel).map_err(|error| {
                Record::plain("io_error", format!("cannot reread site file: {error}"))
            })?;
            sites.sort_by_key(|(start, _, _, _)| *start);
            // Overlapping spans (two diagnostics, one site) collapse:
            // dedupe exact duplicates, refuse overlaps.
            let mut deduped: Vec<(usize, usize, String, String)> = Vec::new();
            for site in sites {
                if let Some(last) = deduped.last() {
                    if last.0 == site.0 && last.1 == site.1 {
                        if last.2 != site.2 || last.3 != site.3 {
                            return Err(Record::plain(
                                "span_conflict",
                                format!(
                                    "config `{}`: two rewrites at {}:{}",
                                    config.name,
                                    rel.display(),
                                    site.0
                                ),
                            ));
                        }
                        continue;
                    }
                    if site.0 < last.1 {
                        return Err(Record::plain(
                            "span_overlap",
                            format!(
                                "config `{}`: overlapping spans at {}:{}",
                                config.name,
                                rel.display(),
                                site.0
                            ),
                        ));
                    }
                }
                deduped.push(site);
            }
            let bytes = text.as_bytes();
            let map = LineMap::new(&text);
            let mut inserts: Vec<(usize, &str)> = Vec::new();
            for (start, end, comp, name) in &deduped {
                if start >= end || *end > bytes.len() || *start == 0 {
                    return Err(Record::plain(
                        "stale_span",
                        format!(
                            "config `{}`: span out of range at {}:{start}",
                            config.name,
                            rel.display()
                        ),
                    ));
                }
                if &bytes[*start..*end] != name.as_bytes() {
                    let (line, col) = map.line_col(&text, *start);
                    return Err(Record::site(
                        "stale_span",
                        &rel,
                        line,
                        col,
                        format!(
                            "config `{}`: span names {:?}, want `{name}`",
                            config.name,
                            String::from_utf8_lossy(&bytes[*start..*end]),
                        ),
                    ));
                }
                if bytes[*start - 1] != b'.' {
                    let (line, col) = map.line_col(&text, *start);
                    return Err(Record::site(
                        "span_not_member",
                        &rel,
                        line,
                        col,
                        format!(
                            "config `{}`: `{name}` is not a member access here",
                            config.name
                        ),
                    ));
                }
                // Skip `.comp.name` (already rewritten): replay-safe.
                // `start` is the name after its member dot, so the
                // `.comp` check excludes that dot.
                let back = format!(".{comp}");
                if text[..start.saturating_sub(1)].ends_with(back.as_str()) {
                    continue;
                }
                inserts.push((*start, comp.as_str()));
            }
            if inserts.is_empty() {
                continue;
            }
            let new_text = insert_segments(&text, &inserts).map_err(|offset| {
                let (line, col) = map.line_col(&text, offset.min(text.len()));
                Record::site(
                    "stale_span",
                    &rel,
                    line,
                    col,
                    format!("config `{}`: cannot insert before a member", config.name),
                )
            })?;
            self.write(&rel, &new_text).map_err(|error| {
                Record::plain("io_error", format!("cannot write site file: {error}"))
            })?;
            for (start, _, comp, name) in &deduped {
                if inserts.iter().any(|(offset, _)| offset == start) {
                    let (line, col) = map.line_col(&text, *start);
                    report.push(Record::site(
                        "site_rewritten",
                        &rel,
                        line,
                        col,
                        format!("config `{}`: `{comp}.{name}`", config.name),
                    ));
                    report.count("sites_rewritten", 1);
                }
            }
        }
        Ok(())
    }
}

impl<'a> Session<'a> {
    /// Copy missing imports for component-struct field types from the
    /// struct file into the owner chunk. Returns the number of lines
    /// added. Only E0432/E0433 diagnostics whose primary span sits in a
    /// component-struct region qualify; the rest are left for the
    /// fixpoint refusal.
    fn fixup_uses(
        &mut self,
        spec: &Spec,
        config: &Config,
        diags: &[crate::cargo::Diagnostic],
    ) -> Result<u64, Record> {
        let selected = spec
            .component
            .iter()
            .map(|comp| (comp.field.as_str(), comp))
            .collect::<BTreeMap<_, _>>();
        let mut fixed = 0u64;
        for diag in diags {
            let Some(span) = diag.spans.first() else {
                continue;
            };
            let Some(rel) = resolve_span_file(self.tree, &span.file) else {
                continue;
            };
            // Which component chunk holds this span?
            let mut target: Option<&ComponentSpec> = None;
            for comp in selected.values() {
                if comp.owner_file != rel || comp.owner_file == spec.target.file {
                    continue;
                }
                let file = parse_rs(&self.tree.join(&rel)).map_err(|error| {
                    Record::plain("parse_refusal", format!("owner unparsable: {error}"))
                })?;
                for item in &file.items {
                    if let syn::Item::Struct(item) = item
                        && item.ident == comp.struct_name.as_str()
                    {
                        let (start, end) = node_lines(item);
                        if span.line_start >= start && span.line_start <= end {
                            target = Some(comp);
                        }
                    }
                }
            }
            let Some(comp) = target else {
                continue;
            };
            let Some(ident) = last_backquoted_ident(&diag.message) else {
                continue;
            };
            // The struct file's original imports name this ident exactly once.
            let base = match self.original.get(&spec.target.file) {
                Some(text) => text.clone(),
                None => self.text(&spec.target.file).map_err(|error| {
                    Record::plain("io_error", format!("cannot reread struct: {error}"))
                })?,
            };
            let mut candidates = Vec::new();
            for line in base.lines() {
                let trimmed = line.trim();
                if !(trimmed.starts_with("use ") || trimmed.starts_with("pub use ")) {
                    continue;
                }
                if line
                    .split(|char: char| !(char.is_alphanumeric() || char == '_'))
                    .any(|word| word == ident)
                {
                    candidates.push(line.to_string());
                }
            }
            if candidates.is_empty() {
                return Err(Record::site(
                    "use_unresolved",
                    &rel,
                    span.line_start,
                    span.column_start,
                    format!(
                        "config `{}`: `{ident}` has no `use` line in {}",
                        config.name,
                        spec.target.file.display()
                    ),
                ));
            }
            if candidates.len() > 1 {
                return Err(Record::site(
                    "use_ambiguous",
                    &rel,
                    span.line_start,
                    span.column_start,
                    format!(
                        "config `{}`: `{ident}` matches {} `use` lines",
                        config.name,
                        candidates.len()
                    ),
                ));
            }
            let Some(adapted) = adapt_use_for_child(&candidates[0]) else {
                return Err(Record::site(
                    "use_not_modelled",
                    &rel,
                    span.line_start,
                    span.column_start,
                    format!(
                        "config `{}`: cannot adapt `{}` for a child module",
                        config.name,
                        candidates[0].trim()
                    ),
                ));
            };
            if self.insert_chunk_use(comp, &adapted)? {
                fixed += 1;
            }
        }
        Ok(fixed)
    }

    /// Insert a `use` line into the component chunk's use-run, keeping
    /// byte-sorted order and a single blank before the struct. Returns
    /// false when the line is already there.
    fn insert_chunk_use(&mut self, comp: &ComponentSpec, use_line: &str) -> Result<bool, Record> {
        let text = self
            .text(&comp.owner_file)
            .map_err(|error| Record::plain("io_error", format!("cannot reread owner: {error}")))?;
        let file = parse_rs(&self.tree.join(&comp.owner_file)).map_err(|error| {
            Record::plain("parse_refusal", format!("owner unparsable: {error}"))
        })?;
        let mut struct_start = None;
        for item in &file.items {
            if let syn::Item::Struct(item) = item
                && item.ident == comp.struct_name.as_str()
            {
                struct_start = Some(node_lines(item).0);
            }
        }
        let Some(start) = struct_start else {
            return Err(Record::plain(
                "use_anchor",
                format!("component `{}`: struct block not found", comp.field),
            ));
        };
        let mut lines: Vec<String> = text.lines().map(str::to_string).collect();
        // The use-run: contiguous `use` lines directly above the struct,
        // past one separating blank.
        let mut run_end = start - 1; // 1-based line above the struct
        if lines
            .get(run_end - 1)
            .is_some_and(|line| line.trim().is_empty())
        {
            run_end -= 1;
        }
        let mut run_start = run_end + 1;
        while run_start > 1 {
            let trimmed = lines[run_start - 2].trim();
            if trimmed.starts_with("use ") || trimmed.starts_with("pub use ") {
                run_start -= 1;
            } else {
                break;
            }
        }
        if lines[run_start - 1..run_end]
            .iter()
            .any(|line| line == use_line)
        {
            return Ok(false);
        }
        // 0-based, end-exclusive run bounds.
        let run_lo = run_start - 1;
        let mut run_hi = run_end;
        let mut position = run_lo;
        while position < run_hi && lines[position].as_str() < use_line {
            position += 1;
        }
        lines.insert(position, use_line.to_string());
        run_hi += 1;
        // Exactly one blank above the run and one below it.
        if run_lo > 0 && !lines[run_lo - 1].trim().is_empty() {
            lines.insert(run_lo, String::new());
            run_hi += 1;
        }
        if lines.get(run_hi).is_none_or(|line| !line.trim().is_empty()) {
            lines.insert(run_hi, String::new());
        }
        let mut new_text = lines.join("\n");
        new_text.push('\n');
        self.write(&comp.owner_file, &new_text)
            .map_err(|error| Record::plain("io_error", format!("cannot write owner: {error}")))?;
        Ok(true)
    }
}

/// Undo a regroup: fields move back (visibility comes from the
/// reference, with the content asserted equal), the constructor
/// un-nests, `.component` segments are stripped, guard updates are
/// reversed. No cargo runs; the caller byte-compares against the base.
fn apply_inverse(
    spec: &Spec,
    spec_path: &Path,
    tree: &Path,
    names: &[String],
    reference: &Path,
) -> Result<Report, RegroupError> {
    let selected = spec.select(spec_path, names)?;
    let comp_names: Vec<String> = selected.iter().map(|comp| comp.field.clone()).collect();
    let mut report = Report::new("apply", spec_path, &comp_names);
    report.push(Record::plain(
        "inverse",
        "inverse run; visibility comes from --reference",
    ));
    let mut session = Session::new(tree, Vec::new());
    // Struct imports first (mirrors forward order).
    if let Err(record) = session.inverse_struct_imports(spec, &selected, reference) {
        return session.refuse(report, record);
    }
    // Reference shapes for visibility restoration.
    let ref_struct_path = reference.join(&spec.target.file);
    let ref_plain = spec.plain_names();
    let ref_shape = match load_shape(
        &ref_struct_path,
        &spec.target.name,
        &spec.target.constructor,
        &ref_plain,
    )? {
        Ok(shape) => shape,
        Err(_) => {
            return Err(RegroupError::Parse {
                file: ref_struct_path.display().to_string(),
                message: "reference struct shape unreadable".to_string(),
            });
        }
    };
    for (position, &comp) in selected.iter().enumerate() {
        let pending: Vec<&ComponentSpec> = selected[position + 1..].to_vec();
        let block = match session.inverse_chunk(spec, comp) {
            Ok(block) => block,
            Err(record) => return session.refuse(report, record),
        };
        if let Err(record) =
            session.inverse_struct(spec, comp, &ref_shape, &block, &pending, reference)
        {
            return session.refuse(report, record);
        }
        let shape = fresh_shape(tree, spec)?;
        if let Err(record) =
            session.inverse_ctor(spec, comp, &shape, &ref_shape, &pending, reference)
        {
            return session.refuse(report, record);
        }
        report.push(Record::plain(
            "component_restored",
            format!(
                "component `{}`: fields, entries and chunk restored",
                comp.field
            ),
        ));
    }
    if let Err(record) = session.inverse_segments(spec, &selected) {
        return session.refuse(report, record);
    }
    session.commit();
    report.count("components", selected.len() as u64);
    Ok(report)
}

/// True when `line` contains `segment` immediately followed by
/// `name` (byte search, no allocation).
fn contains_pattern(line: &[u8], segment: &[u8], name: &[u8]) -> bool {
    if segment.len() + name.len() > line.len() {
        return false;
    }
    line.windows(segment.len() + name.len())
        .any(|window| window.starts_with(segment) && window[segment.len()..] == *name)
}

/// Byte-level: the line ends (modulo trailing whitespace) with a
/// `.{comp}` needle after a same-line receiver. Returns the needle
/// index. The caller checks code spans.
fn trailing_comp(bytes: &[u8], eol: &[(Vec<u8>, &BTreeSet<&str>)]) -> Option<usize> {
    let mut tail = bytes.len();
    while tail > 0 && bytes[tail - 1].is_ascii_whitespace() {
        tail -= 1;
    }
    for (index, (needle, _)) in eol.iter().enumerate() {
        if tail < needle.len() {
            continue;
        }
        let dot = tail - needle.len();
        if bytes[dot..tail] == needle[..]
            && bytes[..dot].iter().any(|byte| !byte.is_ascii_whitespace())
        {
            return Some(index);
        }
    }
    None
}

/// Byte offset of a trailing needle already matched by
/// [`trailing_comp`].
fn trailing_dot(bytes: &[u8], needle: &[u8]) -> Option<usize> {
    let mut tail = bytes.len();
    while tail > 0 && bytes[tail - 1].is_ascii_whitespace() {
        tail -= 1;
    }
    if tail < needle.len() {
        return None;
    }
    let dot = tail - needle.len();
    if bytes[dot..tail] == *needle {
        Some(dot)
    } else {
        None
    }
}

/// Mask-aware: the next line opens with `.{member}` (code dot,
/// ident member with a boundary) for a member of `names`.
fn next_opens_member(next: &str, names: &BTreeSet<&str>) -> bool {
    use crate::edits::{classify_line, is_ident_char, leading_member, string_spans};
    let (mask, block) = classify_line(next);
    if block || string_spans(next).is_none() {
        return false;
    }
    let Some(dot) = leading_member(next, &mask) else {
        return false;
    };
    let bytes = next.as_bytes();
    let mut end = dot + 1;
    while end < bytes.len() && is_ident_char(bytes[end]) {
        end += 1;
    }
    if end == dot + 1 || !bytes.get(end).is_none_or(|byte| !is_ident_char(*byte)) {
        return false;
    }
    names.contains(&next[dot + 1..end])
}

/// Byte-level: the line opens with `.{member}` plus a boundary for
/// a member of any table component (opaque-line check).
fn opens_member(next: &str, table: &BTreeMap<&str, BTreeSet<&str>>) -> bool {
    use crate::edits::is_ident_char;
    let bytes = next.as_bytes();
    let mut i = 0;
    while i < bytes.len() && bytes[i].is_ascii_whitespace() {
        i += 1;
    }
    if bytes.get(i) != Some(&b'.') {
        return false;
    }
    let mut end = i + 1;
    while end < bytes.len() && is_ident_char(bytes[end]) {
        end += 1;
    }
    if end == i + 1 || !bytes.get(end).is_none_or(|byte| !is_ident_char(*byte)) {
        return false;
    }
    table
        .values()
        .any(|names| names.contains(&next[i + 1..end]))
}

/// One pending component slot inside the replayed region: virtual
/// pristine line (its first field's first line), current span length,
/// and expected edge lines.
struct PendingSlot {
    /// Last pristine line of the pending field (skip to here).
    plast: usize,
    /// Current lines the slot occupies.
    span_len: usize,
    /// Expected first current line.
    first_text: String,
    /// Expected last current line.
    last_text: String,
}

/// Replay pristine interior lines, restoring moved runs and carrying
/// pending slots: every other line must match the current body byte
/// for byte (`rest` starts as the current interior minus this
/// comp's slot span). Positions come from the reference; content
/// comes from the current tree (keeps) or the reference (restored
/// declarations, for visibility). Any drift refuses: the tree is not
/// a forward product.
#[allow(clippy::too_many_arguments)]
fn replay_interior(
    pristine: &[String],
    current: &[String],
    base_line: usize,
    runs: &BTreeMap<usize, (usize, Vec<String>)>,
    slots: &BTreeMap<usize, PendingSlot>,
    skips: &BTreeMap<usize, usize>,
    opener: (&str, &str),
    closer: (&str, &str),
    rel: &Path,
    what: &str,
) -> Result<Vec<String>, Record> {
    let err = |line: usize, detail: String| Record::site("inverse_shape", rel, line, 1, detail);
    if opener.0 != opener.1 {
        return Err(err(
            base_line.saturating_sub(1),
            format!("{what} opener drifted"),
        ));
    }
    if closer.0 != closer.1 {
        return Err(err(
            base_line + pristine.len() + 1,
            format!("{what} closer drifted"),
        ));
    }
    let mut out = Vec::new();
    let mut rest = current;
    let mut no = 0;
    while no < pristine.len() {
        let line_no = base_line + no;
        if let Some((last, text)) = runs.get(&line_no) {
            out.extend(text.iter().cloned());
            no += last - line_no + 1;
            continue;
        }
        if let Some(slot) = slots.get(&line_no) {
            if rest.len() < slot.span_len {
                return Err(err(
                    line_no,
                    format!("{what}: current body too short at slot"),
                ));
            }
            if rest[0] != slot.first_text || rest[slot.span_len - 1] != slot.last_text {
                return Err(err(
                    line_no,
                    format!("{what}: slot drifted: not a forward product"),
                ));
            }
            out.extend(rest[..slot.span_len].iter().cloned());
            rest = &rest[slot.span_len..];
            no += slot.plast - line_no + 1;
            continue;
        }
        if let Some(last) = skips.get(&line_no) {
            // Pending sibling field: already covered by its slot.
            no += last - line_no + 1;
            continue;
        }
        if rest.is_empty() {
            return Err(err(line_no, format!("{what}: current body too short")));
        }
        if rest[0] != pristine[no] {
            return Err(err(
                line_no,
                format!(
                    "{what}: keep drifted: not a forward product: {:?}",
                    preview(&rest[0])
                ),
            ));
        }
        out.push(rest[0].clone());
        rest = &rest[1..];
        no += 1;
    }
    if !rest.is_empty() {
        return Err(err(
            base_line + pristine.len(),
            format!("{what}: extra lines in current body"),
        ));
    }
    Ok(out)
}

/// First 120 chars of a line for refusal details.
fn preview(line: &str) -> String {
    line.chars().take(120).collect()
}

/// Split a nested component block (`trace: TraceState { ... },`)
/// into per-entry unnested texts keyed by entry name. Parses the
/// nested struct literal so multi-line entries split exactly; entry
/// names must be the component's fields exactly.
fn split_nested_entries(
    entry_text: &[String],
    comp: &ComponentSpec,
    rel: &Path,
) -> Result<BTreeMap<String, Vec<String>>, Record> {
    let err = |what: String| {
        Record::site(
            "inverse_shape",
            rel,
            1,
            1,
            format!("component `{}`: {what}", comp.field),
        )
    };
    if entry_text.len() < 3 {
        return Err(err("nested block too short".to_string()));
    }
    let Some(colon) = entry_text[0].find(':') else {
        return Err(err("nested header lacks a colon".to_string()));
    };
    if entry_text[0][..colon].trim() != comp.field {
        return Err(err("nested header names another entry".to_string()));
    }
    if entry_text[entry_text.len() - 1].trim() != "}," {
        return Err(err("nested closer is not `},`".to_string()));
    }
    let mut nested = vec![entry_text[0][colon + 1..].trim_start().to_string()];
    nested.extend(entry_text[1..entry_text.len() - 1].iter().cloned());
    nested.push("}".to_string());
    let joined = nested.join("\n");
    let expr: syn::Expr =
        syn::parse_str(&joined).map_err(|error| err(format!("nested unparsable: {error}")))?;
    let syn::Expr::Struct(literal) = expr else {
        return Err(err("nested is not a struct literal".to_string()));
    };
    if literal.rest.is_some() {
        return Err(err("nested rest `..` is not modelled".to_string()));
    }
    let nested_lines: Vec<&str> = joined.lines().collect();
    let mut out: BTreeMap<String, Vec<String>> = BTreeMap::new();
    for field in &literal.fields {
        let syn::Member::Named(ident) = &field.member else {
            return Err(err("nested tuple field".to_string()));
        };
        let name = ident.to_string();
        if !comp.fields.iter().any(|candidate| candidate == &name) {
            return Err(err(format!("`{name}` is not a component entry")));
        }
        if out.contains_key(&name) {
            return Err(err(format!("`{name}` nested twice")));
        }
        let (start, end) = crate::files::node_lines(field);
        let first = crate::files::extend_up_over_attrs(&nested_lines, start.min(end));
        if first < 2 || end > nested_lines.len() - 1 {
            return Err(err(format!("`{name}` spans outside the nested block")));
        }
        let mut text = Vec::new();
        for line in &nested_lines[first - 1..end] {
            let Some(stripped) = line.strip_prefix("    ") else {
                return Err(err("nested line lacks one indent level".to_string()));
            };
            text.push(stripped.to_string());
        }
        out.insert(name, text);
    }
    if out.len() != comp.fields.len() {
        return Err(err(format!(
            "block holds {} entries, spec wants {}",
            out.len(),
            comp.fields.len()
        )));
    }
    Ok(out)
}

/// (file, line) set of `update` guard rows.
pub(crate) fn update_lines(spec: &Spec) -> BTreeSet<(PathBuf, usize)> {
    spec.guard
        .iter()
        .filter(|row| row.action == GuardAction::Update)
        .map(|row| (row.file.clone(), row.line))
        .collect()
}

/// Last backquoted ident of a diagnostic message (`.. \`a::B\`` -> `B`).
fn last_backquoted_ident(message: &str) -> Option<String> {
    let mut last = None;
    let mut rest = message;
    while let Some(open) = rest.find('`') {
        let after = &rest[open + 1..];
        let Some(close) = after.find('`') else {
            break;
        };
        last = Some(after[..close].to_string());
        rest = &after[close + 1..];
    }
    last.and_then(|quoted| {
        quoted
            .rsplit("::")
            .next()
            .filter(|ident| {
                !ident.is_empty()
                    && ident
                        .chars()
                        .all(|char| char.is_alphanumeric() || char == '_')
            })
            .map(str::to_string)
    })
}

impl<'a> Session<'a> {
    /// Restore the struct file's component imports from the reference:
    /// the current line per stem must name the reference set plus the
    /// selected structs, and is replaced by the reference's exact
    /// lines (or removed when the reference has none).
    fn inverse_struct_imports(
        &mut self,
        spec: &Spec,
        selected: &[&ComponentSpec],
        reference: &Path,
    ) -> Result<(), Record> {
        use crate::spec::OwnerKind;
        let mut stems: BTreeMap<String, BTreeSet<String>> = BTreeMap::new();
        for comp in selected {
            if let OwnerKind::Child { stem } = comp.owner_kind(&spec.target.file) {
                stems
                    .entry(stem)
                    .or_default()
                    .insert(comp.struct_name.clone());
            }
        }
        if stems.is_empty() {
            return Ok(());
        }
        let err = |what: String| Record::site("inverse_shape", &spec.target.file, 1, 1, what);
        let text = self
            .text(&spec.target.file)
            .map_err(|error| err(format!("cannot reread struct file: {error}")))?;
        let ref_text = read_text(&reference.join(&spec.target.file))
            .map_err(|error| err(format!("reference unreadable: {error}")))?;
        let mut owned: Vec<String> = text.lines().map(str::to_string).collect();
        let had_trailing = text.ends_with('\n');
        for (stem, structs) in &stems {
            let prefix = format!("use self::{stem}::");
            let current_at: Vec<usize> = owned
                .iter()
                .enumerate()
                .filter(|(_, line)| line.trim().starts_with(&prefix))
                .map(|(index, _)| index)
                .collect();
            if current_at.len() != 1 {
                return Err(err(format!(
                    "stem `{stem}`: want one import line, found {}",
                    current_at.len()
                )));
            }
            let Some(current_set) = parse_self_use(owned[current_at[0]].trim(), stem) else {
                return Err(err(format!("stem `{stem}`: import not modelled")));
            };
            let ref_lines: Vec<&str> = ref_text
                .lines()
                .filter(|line| line.trim().starts_with(&prefix))
                .collect();
            let mut ref_set = BTreeSet::new();
            for line in &ref_lines {
                match parse_self_use(line.trim(), stem) {
                    Some(set) => ref_set.extend(set),
                    None => {
                        return Err(err(format!("stem `{stem}`: reference import not modelled")));
                    }
                }
            }
            let mut want = ref_set.clone();
            want.extend(structs.iter().cloned());
            if current_set != want {
                return Err(err(format!(
                    "stem `{stem}`: import set is not forward output"
                )));
            }
            owned.remove(current_at[0]);
            for (at, line) in (current_at[0]..).zip(ref_lines.iter()) {
                owned.insert(at, (*line).to_string());
            }
        }
        let mut new_text = owned.join("\n");
        if had_trailing {
            new_text.push('\n');
        }
        self.write(&spec.target.file, &new_text)
            .map_err(|error| err(format!("cannot write struct file: {error}")))?;
        Ok(())
    }

    /// Remove one component's trailing chunk (use-run plus struct
    /// block) from its owner file. Returns the struct block lines
    /// (header, declarations, closer) for field restoration.
    fn inverse_chunk(&mut self, spec: &Spec, comp: &ComponentSpec) -> Result<Vec<String>, Record> {
        let inverse_err = |what: String| {
            Record::site(
                "inverse_shape",
                &comp.owner_file,
                1,
                1,
                format!("component `{}`: {what}", comp.field),
            )
        };
        let text = self
            .text(&comp.owner_file)
            .map_err(|error| inverse_err(format!("cannot reread owner: {error}")))?;
        let file = parse_rs(&self.tree.join(&comp.owner_file))
            .map_err(|error| inverse_err(format!("owner unparsable: {error}")))?;
        let mut found = None;
        for item in &file.items {
            if let syn::Item::Struct(item) = item
                && item.ident == comp.struct_name.as_str()
            {
                if found.is_some() {
                    return Err(inverse_err("two component structs".to_string()));
                }
                found = Some(node_lines(item));
            }
        }
        let Some((start, end)) = found else {
            return Err(inverse_err("component struct not found".to_string()));
        };
        let mut lines: Vec<String> = text.lines().map(str::to_string).collect();
        // The chunk is the struct block plus, above it, an optional
        // blank-separated use-run, plus the leading blank.
        let mut top = start;
        if lines
            .get(top - 2)
            .is_some_and(|line| line.trim().is_empty())
        {
            top -= 1;
            let mut run = 0;
            while top > 1 {
                let trimmed = lines[top - 2].trim();
                if trimmed.starts_with("use ") || trimmed.starts_with("pub use ") {
                    run += 1;
                    top -= 1;
                } else {
                    break;
                }
            }
            if run > 0 {
                // Each use must match a struct-file use (else the chunk
                // was hand-edited).
                let struct_text = self
                    .text(&spec.target.file)
                    .map_err(|error| inverse_err(format!("cannot reread struct file: {error}")))?;
                let struct_uses: BTreeSet<&str> = struct_text
                    .lines()
                    .filter(|line| {
                        let trimmed = line.trim();
                        trimmed.starts_with("use ") || trimmed.starts_with("pub use ")
                    })
                    .collect();
                for line in &lines[top..top + run] {
                    let adapted_back = unadapt_use_for_child(line);
                    if !struct_uses.contains(line.as_str())
                        && adapted_back.is_none_or(|back| !struct_uses.contains(back.as_str()))
                    {
                        return Err(inverse_err(format!(
                            "chunk use `{}` matches no struct-file use",
                            line.trim()
                        )));
                    }
                }
                if lines
                    .get(top - 2)
                    .is_some_and(|line| line.trim().is_empty())
                {
                    top -= 1;
                } else {
                    return Err(inverse_err("chunk lacks its leading blank".to_string()));
                }
            }
        } else {
            return Err(inverse_err("chunk lacks its leading blank".to_string()));
        }
        // Chunks stack in order; only this chunk (leading blank plus
        // the block, with its use-run) is removed, which restores bytes
        // regardless of neighbours.
        let block: Vec<String> = lines[start - 1..end].to_vec();
        lines.drain(top - 1..end);
        let mut new_text = lines.join("\n");
        new_text.push('\n');
        self.write(&comp.owner_file, &new_text)
            .map_err(|error| inverse_err(format!("cannot write owner: {error}")))?;
        Ok(block)
    }

    /// Move the fields back into the struct at the component field's
    /// position, restoring visibility from the reference. Field content
    /// comes from the current tree and is asserted equal to the
    /// reference modulo visibility.
    #[allow(clippy::too_many_arguments)]
    fn inverse_struct(
        &mut self,
        spec: &Spec,
        comp: &ComponentSpec,
        ref_shape: &StructShape,
        block: &[String],
        pending: &[&ComponentSpec],
        reference: &Path,
    ) -> Result<(), Record> {
        let inverse_err = |what: String| {
            Record::site(
                "inverse_shape",
                &spec.target.file,
                1,
                1,
                format!("component `{}`: {what}", comp.field),
            )
        };
        if block.len() < 3 {
            return Err(inverse_err("component block too short".to_string()));
        }
        let block_text = block.join("\n");
        let item: syn::ItemStruct = syn::parse_str(&block_text)
            .map_err(|error| inverse_err(format!("block unparsable: {error}")))?;
        if item.ident != comp.struct_name {
            return Err(inverse_err("block names another struct".to_string()));
        }
        let syn::Fields::Named(named) = &item.fields else {
            return Err(inverse_err("block is not a braced struct".to_string()));
        };
        let block_lines: Vec<&str> = block_text.lines().collect();
        let ref_index: BTreeMap<&str, &crate::shape::FieldShape> = ref_shape
            .fields
            .iter()
            .map(|field| (field.name.as_str(), field))
            .collect();
        // Restored declarations in reference order.
        let mut restored: BTreeMap<usize, Vec<String>> = BTreeMap::new();
        for field in &named.named {
            let Some(ident) = field.ident.as_ref() else {
                return Err(inverse_err("tuple field in block".to_string()));
            };
            let name = ident.to_string();
            let Some(ref_field) = ref_index.get(name.as_str()) else {
                return Err(inverse_err(format!("`{name}` is not a reference field")));
            };
            let (first, last) = node_lines(field);
            let first = extend_up(&block_lines, first.min(last));
            let decl: Vec<String> = block_lines[first - 1..last.min(block_lines.len())]
                .iter()
                .map(ToString::to_string)
                .collect();
            // Mask visibility on both sides and compare content.
            let current_masked = mask_vis(&decl, &name)
                .ok_or_else(|| inverse_err(format!("cannot mask vis on `{name}`")))?;
            let ref_masked = mask_ref_vis(ref_field)
                .ok_or_else(|| inverse_err(format!("cannot mask reference vis on `{name}`")))?;
            if current_masked != ref_masked {
                return Err(Record::site(
                    "inverse_vis_mismatch",
                    &spec.target.file,
                    1,
                    1,
                    format!(
                        "component `{}`: `{name}` differs from the reference",
                        comp.field
                    ),
                ));
            }
            // Take the reference declaration (restores visibility).
            let position = ref_shape
                .fields
                .iter()
                .position(|candidate| candidate.name == name)
                .expect("reference index agrees");
            restored.insert(position, ref_field.text.clone());
        }
        if restored.len() != comp.fields.len() {
            return Err(inverse_err(format!(
                "block holds {} fields, spec wants {}",
                restored.len(),
                comp.fields.len()
            )));
        }
        // Replay the reference interior: restored runs at moved
        // spans, pending slots carried, keeps validated byte-wise.
        let ref_text = read_text(&reference.join(&spec.target.file))
            .map_err(|error| inverse_err(format!("reference unreadable: {error}")))?;
        let ref_lines: Vec<&str> = ref_text.lines().collect();
        let (ref_open, ref_close) = ref_shape.struct_lines;
        if ref_open < 1 || ref_close <= ref_open || ref_close > ref_lines.len() + 1 {
            return Err(inverse_err("reference struct span odd".to_string()));
        }
        let pristine: Vec<String> = ref_lines[ref_open..ref_close - 1]
            .iter()
            .map(ToString::to_string)
            .collect();
        let mut runs: BTreeMap<usize, (usize, Vec<String>)> = BTreeMap::new();
        for (position, decl) in &restored {
            let field = &ref_shape.fields[*position];
            runs.insert(field.first_line, (field.last_line, decl.clone()));
        }
        let shape = fresh_shape(self.tree, spec)
            .map_err(|error| inverse_err(format!("struct unreadable: {error}")))?;
        let index = shape.field_index();
        let Some(position) = index.get(comp.field.as_str()) else {
            return Err(inverse_err("component field missing".to_string()));
        };
        let comp_field = &shape.fields[*position];
        if comp_field.first_line != comp_field.last_line {
            return Err(inverse_err("component field spans lines".to_string()));
        }
        let text = self
            .text(&spec.target.file)
            .map_err(|error| inverse_err(format!("cannot reread struct: {error}")))?;
        let had_trailing = text.ends_with('\n');
        let lines: Vec<String> = text.lines().map(str::to_string).collect();
        let (cur_open, cur_close) = shape.struct_lines;
        if cur_open < 1 || cur_close <= cur_open || cur_close > lines.len() + 1 {
            return Err(inverse_err("current struct span odd".to_string()));
        }
        let interior: Vec<String> = lines[cur_open..cur_close - 1].to_vec();
        // Consumable current body: interior minus this comp's slot.
        let slot_line = comp_field.first_line - 1;
        if slot_line < cur_open || slot_line >= cur_close - 1 {
            return Err(inverse_err("component field outside struct".to_string()));
        }
        let slot_at = slot_line - cur_open;
        let mut current = interior.clone();
        current.remove(slot_at);
        // Pending slots at virtual lines (first field's first line);
        // sibling fields skip (the slot covers them).
        let mut slots: BTreeMap<usize, PendingSlot> = BTreeMap::new();
        let mut skips: BTreeMap<usize, usize> = BTreeMap::new();
        for other in pending {
            let mut owned: Vec<&crate::shape::FieldShape> = ref_shape
                .fields
                .iter()
                .filter(|field| other.fields.iter().any(|name| name == &field.name))
                .collect();
            owned.sort_by_key(|field| field.first_line);
            let Some(first) = owned.first() else {
                return Err(inverse_err(format!(
                    "component `{}`: no reference field",
                    other.field
                )));
            };
            for sibling in &owned[1..] {
                skips.insert(sibling.first_line, sibling.last_line);
            }
            let Some(at) = index.get(other.field.as_str()) else {
                return Err(inverse_err(format!(
                    "component `{}`: slot missing: apply order?",
                    other.field
                )));
            };
            let slot_field = &shape.fields[*at];
            if slot_field.first_line != slot_field.last_line {
                return Err(inverse_err(format!(
                    "component `{}`: slot spans lines",
                    other.field
                )));
            }
            let expect = format!(
                "{}{}: {},",
                ref_shape.field_indent, other.field, other.struct_name
            );
            slots.insert(
                first.first_line,
                PendingSlot {
                    plast: first.last_line,
                    span_len: 1,
                    first_text: expect.clone(),
                    last_text: expect,
                },
            );
        }
        let rebuilt = replay_interior(
            &pristine,
            &current,
            ref_open + 1,
            &runs,
            &slots,
            &skips,
            (&lines[cur_open - 1], ref_lines[ref_open - 1]),
            (&lines[cur_close - 1], ref_lines[ref_close - 1]),
            &spec.target.file,
            "struct",
        )?;
        let mut owned = lines;
        owned.splice(cur_open..cur_close - 1, rebuilt);
        let mut new_text = owned.join("\n");
        if had_trailing {
            new_text.push('\n');
        }
        self.write(&spec.target.file, &new_text)
            .map_err(|error| inverse_err(format!("cannot write struct: {error}")))?;
        Ok(())
    }

    /// Un-nest the constructor entries back to reference positions.
    #[allow(clippy::too_many_arguments)]
    fn inverse_ctor(
        &mut self,
        spec: &Spec,
        comp: &ComponentSpec,
        shape: &StructShape,
        ref_shape: &StructShape,
        pending: &[&ComponentSpec],
        reference: &Path,
    ) -> Result<(), Record> {
        let inverse_err = |what: String| {
            Record::site(
                "inverse_shape",
                &spec.target.file,
                1,
                1,
                format!("component `{}`: {what}", comp.field),
            )
        };
        let index = shape.entry_index();
        let Some(position) = index.get(comp.field.as_str()) else {
            return Err(inverse_err("component entry missing".to_string()));
        };
        let entry = &shape.entries[*position];
        if entry.nested.as_deref() != Some(comp.struct_name.as_str()) {
            return Err(inverse_err("component entry is not nested".to_string()));
        }
        // Split the nested block per entry; forward preserves entry
        // bytes, so each must equal its reference entry exactly.
        let nested = split_nested_entries(&entry.text, comp, &spec.target.file)?;
        let ref_entries: BTreeMap<&str, &crate::shape::EntryShape> = ref_shape
            .entries
            .iter()
            .map(|entry| (entry.name.as_str(), entry))
            .collect();
        let mut runs: BTreeMap<usize, (usize, Vec<String>)> = BTreeMap::new();
        for (name, text) in &nested {
            let Some(ref_entry) = ref_entries.get(name.as_str()) else {
                return Err(inverse_err(format!("`{name}` is not a reference entry")));
            };
            if *text != ref_entry.text {
                return Err(inverse_err(format!(
                    "`{name}` differs from the reference entry"
                )));
            }
            runs.insert(ref_entry.first_line, (ref_entry.last_line, text.clone()));
        }
        // Replay the reference literal interior like the struct.
        let ref_text = read_text(&reference.join(&spec.target.file))
            .map_err(|error| inverse_err(format!("reference unreadable: {error}")))?;
        let ref_lines: Vec<&str> = ref_text.lines().collect();
        let (ref_open, ref_close) = ref_shape.literal_lines;
        if ref_open < 1 || ref_close <= ref_open || ref_close > ref_lines.len() + 1 {
            return Err(inverse_err("reference literal span odd".to_string()));
        }
        let pristine: Vec<String> = ref_lines[ref_open..ref_close - 1]
            .iter()
            .map(ToString::to_string)
            .collect();
        let text = self
            .text(&spec.target.file)
            .map_err(|error| inverse_err(format!("cannot reread struct: {error}")))?;
        let had_trailing = text.ends_with('\n');
        let lines: Vec<String> = text.lines().map(str::to_string).collect();
        let (cur_open, cur_close) = shape.literal_lines;
        if cur_open < 1 || cur_close <= cur_open || cur_close > lines.len() + 1 {
            return Err(inverse_err("current literal span odd".to_string()));
        }
        let interior: Vec<String> = lines[cur_open..cur_close - 1].to_vec();
        // Consumable current body: interior minus this comp's entry.
        if entry.first_line < 1
            || entry.first_line - 1 < cur_open
            || entry.last_line > cur_close - 1
        {
            return Err(inverse_err("component entry outside literal".to_string()));
        }
        let mut current = interior.clone();
        current.drain(entry.first_line - 1 - cur_open..entry.last_line - cur_open);
        let mut slots: BTreeMap<usize, PendingSlot> = BTreeMap::new();
        let mut skips: BTreeMap<usize, usize> = BTreeMap::new();
        for other in pending {
            let mut owned: Vec<&crate::shape::EntryShape> = ref_shape
                .entries
                .iter()
                .filter(|entry| other.fields.iter().any(|name| name == &entry.name))
                .collect();
            owned.sort_by_key(|entry| entry.first_line);
            let Some(first) = owned.first() else {
                return Err(inverse_err(format!(
                    "component `{}`: no reference entry",
                    other.field
                )));
            };
            for sibling in &owned[1..] {
                skips.insert(sibling.first_line, sibling.last_line);
            }
            let Some(at) = index.get(other.field.as_str()) else {
                return Err(inverse_err(format!(
                    "component `{}`: slot missing: apply order?",
                    other.field
                )));
            };
            let slot_entry = &shape.entries[*at];
            if slot_entry.nested.as_deref() != Some(other.struct_name.as_str()) {
                return Err(inverse_err(format!(
                    "component `{}`: slot is not nested",
                    other.field
                )));
            }
            let indent = &ref_shape.entry_indent;
            slots.insert(
                first.first_line,
                PendingSlot {
                    plast: first.last_line,
                    span_len: slot_entry.last_line - slot_entry.first_line + 1,
                    first_text: format!("{}{}: {} {{", indent, other.field, other.struct_name),
                    last_text: format!("{indent}}},"),
                },
            );
        }
        let rebuilt = replay_interior(
            &pristine,
            &current,
            ref_open + 1,
            &runs,
            &slots,
            &skips,
            (&lines[cur_open - 1], ref_lines[ref_open - 1]),
            (&lines[cur_close - 1], ref_lines[ref_close - 1]),
            &spec.target.file,
            "constructor",
        )?;
        let mut owned = lines;
        owned.splice(cur_open..cur_close - 1, rebuilt);
        let mut new_text = owned.join("\n");
        if had_trailing {
            new_text.push('\n');
        }
        self.write(&spec.target.file, &new_text)
            .map_err(|error| inverse_err(format!("cannot write struct: {error}")))?;
        Ok(())
    }

    /// Strip `.component` segments before moved field names across
    /// the tree (code only), and reverse `update` guard rows.
    fn inverse_segments(&mut self, spec: &Spec, selected: &[&ComponentSpec]) -> Result<(), Record> {
        let mut table: BTreeMap<&str, BTreeSet<&str>> = BTreeMap::new();
        for comp in selected {
            table.insert(
                comp.field.as_str(),
                comp.fields.iter().map(String::as_str).collect(),
            );
        }
        self.strip_segments_table(&table, &update_lines(spec))
    }

    /// Strip `.component` segments for an explicit table (fields or
    /// methods), reversing `update` guard rows. Shared with `lift`.
    pub(crate) fn strip_segments_table(
        &mut self,
        table: &BTreeMap<&str, BTreeSet<&str>>,
        updates: &BTreeSet<(PathBuf, usize)>,
    ) -> Result<(), Record> {
        use crate::edits::classify_line;
        use crate::files::rust_files;
        // Precomputed `.comp.` segments and member names: this loop
        // runs over every line of the tree.
        let segments: Vec<(Vec<u8>, Vec<&[u8]>)> = table
            .iter()
            .map(|(comp, names)| {
                (
                    format!(".{comp}.").into_bytes(),
                    names.iter().map(|name| name.as_bytes()).collect(),
                )
            })
            .collect();
        // Trailing `.comp` needles for the split-chain shape (the
        // member continues on the next line).
        let eol: Vec<(Vec<u8>, &BTreeSet<&str>)> = table
            .iter()
            .map(|(comp, names)| (format!(".{comp}").into_bytes(), names))
            .collect();
        for rel in rust_files(self.tree)
            .map_err(|error| Record::plain("io_error", format!("cannot walk tree: {error}")))?
        {
            let text = self.text(&rel).map_err(|error| {
                Record::plain("io_error", format!("cannot reread file: {error}"))
            })?;
            let had_trailing = text.ends_with('\n');
            let mut changed = false;
            let mut out_lines = Vec::new();
            let all_lines: Vec<&str> = text.lines().collect();
            for (number, line) in all_lines.iter().enumerate() {
                let line_no = number + 1;
                let line: &str = line;
                let (mask, block) = classify_line(line);
                let bytes = line.as_bytes();
                if block {
                    // Opaque lines must not carry a pattern.
                    for (segment, names) in &segments {
                        for name in names {
                            if contains_pattern(bytes, segment, name) {
                                return Err(Record::site(
                                    "inverse_opaque",
                                    &rel,
                                    line_no,
                                    1,
                                    format!(
                                        "block comment line carries `.{}.{}`",
                                        String::from_utf8_lossy(&segment[1..segment.len() - 1]),
                                        String::from_utf8_lossy(name)
                                    ),
                                ));
                            }
                        }
                    }
                    if trailing_comp(bytes, &eol).is_some()
                        && let Some(next) = all_lines.get(number + 1)
                        && opens_member(next, table)
                    {
                        return Err(Record::site(
                            "inverse_opaque",
                            &rel,
                            line_no,
                            1,
                            "block comment line ends with `.component`".to_string(),
                        ));
                    }
                    out_lines.push(line.to_string());
                    continue;
                }
                let in_update_row = updates.contains(&(rel.clone(), line_no));
                let spans = crate::edits::string_spans(line).unwrap_or_default();
                // Split chain: trailing code `.{comp}` whose member
                // continues on the next line. Code only: forward
                // never splits a path inside a string across lines.
                let mut end = bytes.len();
                if let Some(index) = trailing_comp(bytes, &eol)
                    && let Some(next) = all_lines.get(number + 1)
                    && let Some(dot) = trailing_dot(bytes, &eol[index].0)
                    && (dot..dot + eol[index].0.len()).all(|at| mask[at])
                    && next_opens_member(next, eol[index].1)
                {
                    end = dot;
                    changed = true;
                }
                let mut out: Vec<u8> = Vec::with_capacity(bytes.len());
                let mut i = 0;
                let mut stripped_here = 0u32;
                while i < end {
                    let code = mask[i];
                    let mut done = false;
                    // In code, or in strings of update rows, strip one
                    // `.comp` before a moved `.name`.
                    let in_string = spans.iter().any(|(start, end)| i >= *start && i < *end);
                    let eligible = code || (in_update_row && in_string);
                    if eligible && bytes[i] == b'.' {
                        for (segment, names) in &segments {
                            if bytes[i..].starts_with(segment) {
                                for name in names {
                                    if bytes[i + segment.len()..].starts_with(name)
                                        && bytes
                                            .get(i + segment.len() + name.len())
                                            .is_none_or(|byte| !crate::edits::is_ident_char(*byte))
                                    {
                                        out.push(b'.');
                                        i += segment.len();
                                        stripped_here += 1;
                                        changed = true;
                                        done = true;
                                        break;
                                    }
                                }
                            }
                            if done {
                                break;
                            }
                        }
                    }
                    if !done {
                        out.push(bytes[i]);
                        i += 1;
                    }
                }
                if in_update_row && stripped_here == 0 {
                    // The forward update must be visible here.
                    let still_forward = segments.iter().any(|(segment, names)| {
                        names
                            .iter()
                            .any(|name| contains_pattern(bytes, segment, name))
                    });
                    if still_forward {
                        return Err(Record::site(
                            "inverse_guard",
                            &rel,
                            line_no,
                            1,
                            "guard update present but not reversible here".to_string(),
                        ));
                    }
                }
                out_lines.push(String::from_utf8(out).map_err(|_| {
                    Record::site(
                        "inverse_shape",
                        &rel,
                        line_no,
                        1,
                        "stripping broke UTF-8".to_string(),
                    )
                })?);
            }
            if changed {
                let mut new_text = out_lines.join("\n");
                if had_trailing {
                    new_text.push('\n');
                }
                self.write(&rel, &new_text).map_err(|error| {
                    Record::plain("io_error", format!("cannot write file: {error}"))
                })?;
            }
        }
        Ok(())
    }
}

/// Extend upward over attrs/docs within a small line slice.
fn extend_up(lines: &[&str], line: usize) -> usize {
    crate::files::extend_up_over_attrs(lines, line)
}

/// Mask a current-tree declaration's visibility with `\0` for
/// comparison. Current declarations carry exactly `pub(super)` before
/// the field name (comments mentioning it do not count).
fn mask_vis(decl: &[String], name: &str) -> Option<Vec<String>> {
    let mut owned = decl.to_vec();
    for line in owned.iter_mut().rev() {
        let mut from = 0;
        while let Some(found) = line[from..].find("pub(super)") {
            let at = from + found;
            let after = line[at + "pub(super)".len()..].trim_start();
            if after.strip_prefix(name).is_some_and(|rest| {
                rest.chars()
                    .next()
                    .is_none_or(|char| !(char.is_alphanumeric() || char == '_'))
            }) {
                line.replace_range(at..at + "pub(super)".len(), "\0");
                return Some(owned);
            }
            from = at + 1;
        }
    }
    None
}

/// Parse a `use self::<stem>::X;` or `use self::<stem>::{A, B};`
/// line into its struct set. `None` for any other shape.
pub(crate) fn parse_self_use(line: &str, stem: &str) -> Option<BTreeSet<String>> {
    let prefix = format!("use self::{stem}::");
    let rest = line.strip_prefix(&prefix)?;
    let rest = rest.strip_suffix(';')?;
    if rest.is_empty() {
        return None;
    }
    let mut set = BTreeSet::new();
    if let Some(inner) = rest
        .strip_prefix('{')
        .and_then(|rest| rest.strip_suffix('}'))
    {
        for part in inner.split(',') {
            let name = part.trim();
            if name.is_empty()
                || !name
                    .chars()
                    .all(|char| char.is_alphanumeric() || char == '_')
            {
                return None;
            }
            set.insert(name.to_string());
        }
    } else {
        if !rest
            .chars()
            .all(|char| char.is_alphanumeric() || char == '_')
        {
            return None;
        }
        set.insert(rest.to_string());
    }
    if set.is_empty() { None } else { Some(set) }
}

/// Reverse [`adapt_use_for_child`]: strip one added `super::` when the
/// line is `super::`-rooted. The caller also tries the line verbatim,
/// because plain copies are unchanged.
fn unadapt_use_for_child(line: &str) -> Option<String> {
    let trimmed = line.trim();
    let (prefix, path) = ["pub use ", "use "]
        .into_iter()
        .find_map(|prefix| trimmed.strip_prefix(prefix).map(|rest| (prefix, rest)))?;
    path.strip_prefix("super::")
        .map(|rest| format!("{prefix}{rest}"))
}

/// Mask a reference declaration's visibility with `\0` for comparison.
fn mask_ref_vis(field: &crate::shape::FieldShape) -> Option<Vec<String>> {
    let mut owned = field.text.clone();
    match field.vis {
        crate::shape::FieldVis::Inherited {
            ident_line,
            ident_col,
        } => {
            let index = ident_line.checked_sub(field.first_line)?;
            let line = owned.get(index)?.clone();
            if !line.is_char_boundary(ident_col) || ident_col > line.len() {
                return None;
            }
            // Marker plus the space the current side's `pub(super) `
            // leaves behind, so both sides compare equal.
            let mut replaced = line;
            replaced.insert_str(ident_col, "\0 ");
            owned[index] = replaced;
            Some(owned)
        }
        crate::shape::FieldVis::Explicit {
            start_line,
            start_col,
            end_line,
            end_col,
        } => {
            if start_line != end_line {
                return None;
            }
            let index = start_line.checked_sub(field.first_line)?;
            let line = owned.get(index)?.clone();
            if !line.is_char_boundary(start_col)
                || !line.is_char_boundary(end_col)
                || start_col >= end_col
                || end_col > line.len()
            {
                return None;
            }
            let mut replaced = line;
            replaced.replace_range(start_col..end_col, "\0");
            owned[index] = replaced;
            Some(owned)
        }
    }
}

/// Adapt a struct-file `use` line for a direct child module (the owner):
/// `super::`-rooted paths gain one `super::`, `self::`-rooted paths
/// become `super::`-rooted, everything else copies verbatim. Returns
/// `None` for shapes outside the model (multi-line callers split lines
/// first; glob and nested roots are copied only when the head segment
/// is unambiguous).
pub fn adapt_use_for_child(line: &str) -> Option<String> {
    let trimmed = line.trim();
    let (prefix, path) = ["pub use ", "use "]
        .into_iter()
        .find_map(|prefix| trimmed.strip_prefix(prefix).map(|rest| (prefix, rest)))?;
    if path.starts_with("super::") {
        Some(format!("{prefix}super::{path}"))
    } else if let Some(rest) = path.strip_prefix("self::") {
        Some(format!("{prefix}super::{rest}"))
    } else {
        Some(trimmed.to_string())
    }
}

/// One non-rewrite error as a typed record naming the file and span.
fn push_other(
    others: &mut Vec<Record>,
    config: &Config,
    diagnostic: &crate::cargo::Diagnostic,
    _tree: &Path,
) {
    let code = diagnostic.code.as_deref().unwrap_or("?");
    let message = diagnostic.message.lines().next().unwrap_or("").to_string();
    match diagnostic.spans.first() {
        Some(span) => others.push(Record {
            kind: "other_error",
            file: Some(span.file.clone()),
            line: Some(span.line_start),
            column: Some(span.column_start),
            detail: format!("config `{}`: [{code}] {message}", config.name),
        }),
        None => others.push(Record::plain(
            "other_error",
            format!("config `{}`: [{code}] {message}", config.name),
        )),
    }
}
