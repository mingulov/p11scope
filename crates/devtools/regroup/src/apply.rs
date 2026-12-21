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
use crate::edits::{InsertTable, guard_row_expectations, insert_segments};
use crate::files::{LineMap, node_lines, parse_rs};
use crate::plan::{ComponentState, replay_state};
use crate::report::{Record, Report};
use crate::shape::{StructShape, load_shape, load_shape_split};
use crate::spec::{ComponentSpec, GuardAction, Spec};
use crate::{RegroupError, read_text};

pub(crate) use self::emit::*;
pub(crate) use self::inverse::*;
pub use self::strip::*;

mod emit;
mod inverse;
mod passes;
mod strip;
mod uses;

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
        && rel
            .components()
            .all(|part| matches!(part, Component::Normal(_)));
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
    match load_shape_split(
        &struct_path,
        &tree.join(spec.target.ctor_file()),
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

impl Drop for Session<'_> {
    /// Structural restore: a session dropped without [`Session::commit`]
    /// (notably the `?` early-returns after staging) rolls its touched
    /// files back to their snapshots. Best-effort I/O with a stderr
    /// note on failure; explicit [`Session::refuse`] and
    /// [`Session::rollback`] report I/O errors to the caller instead.
    fn drop(&mut self) {
        if self.committed || self.original.is_empty() {
            return;
        }
        for (rel, before) in &self.original {
            if let Err(error) = std::fs::write(self.tree.join(rel), before) {
                eprintln!(
                    "regroup: drop-rollback failed for {}: {error}",
                    rel.display()
                );
            }
        }
        self.original.clear();
    }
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
        // Stem lines are found by the lexer (real `use` openers) and
        // parsed by `syn`; comment/string text never matches.
        let text_lex = crate::lex::lex(&text);
        let stem_at = |text: &str, lex: &crate::lex::Lexed, stem: &str| {
            let prefix = format!("use self::{stem}::");
            let mut found = Vec::new();
            for line_no in 1..=lex.line_count() {
                if !lex.line_opens_use(text, line_no) {
                    continue;
                }
                let code = lex.code_bytes_on_line(text, line_no).unwrap_or_default();
                let code_str = std::str::from_utf8(&code).unwrap_or("");
                if code_str.trim_start().starts_with(&prefix) {
                    found.push(line_no);
                }
            }
            found
        };
        for comp in selected {
            if crate::plan::replay_state(comp, shape) != crate::plan::ComponentState::Applied {
                continue;
            }
            if let OwnerKind::Child { stem } = comp.owner_kind(&spec.target.file) {
                let mut present = false;
                for line_no in stem_at(&text, &text_lex, &stem) {
                    let code = text_lex
                        .code_bytes_on_line(&text, line_no)
                        .unwrap_or_default();
                    let code_str = std::str::from_utf8(&code).unwrap_or("");
                    if let Some(set) = parse_self_use(code_str, &stem)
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
        // Terminator-inclusive lines: carried bytes stay exact, and
        // rewritten import lines are canonical `\n`-terminated bytes
        // (the same bytes `verify` expects).
        let text_lines: Vec<&str> = text.split_inclusive('\n').collect();
        let anchor = shape.struct_first_line;
        let mut owned: Vec<String> = text_lines.iter().map(ToString::to_string).collect();
        let mut stems: Vec<&String> = need.keys().collect();
        stems.sort();
        // Insert below earlier inserts: process stems in order at a
        // moving anchor.
        let mut at = anchor;
        for stem in stems {
            let current = owned.concat();
            let current_lex = crate::lex::lex(&current);
            let found = stem_at(&current, &current_lex, stem);
            if found.len() > 1 {
                return Err(Record::plain(
                    "struct_use_shape",
                    format!("two import lines for owner stem `{stem}`"),
                ));
            }
            if let Some(existing) = found.into_iter().next() {
                let code = current_lex
                    .code_bytes_on_line(&current, existing)
                    .unwrap_or_default();
                let code_str = std::str::from_utf8(&code).unwrap_or("");
                let Some(mut set) = parse_self_use(code_str, stem) else {
                    return Err(Record::plain(
                        "struct_use_shape",
                        format!("cannot parse import line for stem `{stem}`"),
                    ));
                };
                set.extend(need[stem].iter().cloned());
                let structs: Vec<&str> = set.iter().map(String::as_str).collect();
                let Some(slot) = owned.get_mut(existing - 1) else {
                    return Err(Record::plain(
                        "struct_use_shape",
                        format!("import line out of range for stem `{stem}`"),
                    ));
                };
                *slot = format!("{}\n", ComponentSpec::import_line(stem, &structs));
                report.push(Record::plain(
                    "struct_use_merged",
                    format!("owner stem `{stem}`: import extended"),
                ));
            } else {
                let structs: Vec<&str> = need[stem].iter().map(String::as_str).collect();
                if at < 1 || at > owned.len() + 1 {
                    return Err(Record::plain(
                        "struct_use_shape",
                        format!("import anchor out of range for stem `{stem}`"),
                    ));
                }
                owned.insert(
                    at - 1,
                    format!("{}\n", ComponentSpec::import_line(stem, &structs)),
                );
                at += 1;
                report.push(Record::plain(
                    "struct_use_added",
                    format!("owner stem `{stem}`: import added"),
                ));
            }
        }
        self.write(&spec.target.file, &owned.concat())
            .map_err(|error| {
                Record::plain("io_error", format!("cannot write struct file: {error}"))
            })?;
        Ok(())
    }

    /// Move one component's declarations: out of the struct, into the
    /// appended chunk of the owner file, with visibility `pub(super)`.
    ///
    /// Byte-preserving: carried lines keep their exact terminators;
    /// synthetic lines (`<comp>: <Struct>,`) are emitted with `\n`.
    pub fn move_struct(
        &mut self,
        spec: &Spec,
        comp: &ComponentSpec,
        shape: &StructShape,
    ) -> Result<(), Record> {
        let index = shape.field_index();
        let mut moved: Vec<usize> = Vec::new();
        for field in &comp.fields {
            let Some(position) = index.get(field.as_str()) else {
                return Err(Record::plain(
                    "field_missing",
                    format!("component `{}`: `{field}` vanished under apply", comp.field),
                ));
            };
            moved.push(*position);
        }
        // Packed defence (the plan gate covers the normal path).
        let mut ordered = moved.clone();
        ordered.sort_unstable();
        let mut last = 0;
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
        // The chunk block (base declaration order, never spec order),
        // via the shared emitter `verify` recomputes with.
        let block = emit_chunk_block(shape, comp, &spec.target.file)?;

        // Rewrite the struct region via the shared rebuild (carried
        // lines keep exact bytes; the component line is synthetic).
        let struct_text = self.text(&spec.target.file).map_err(|error| {
            Record::plain("io_error", format!("cannot reread struct file: {error}"))
        })?;
        let lines: Vec<&str> = struct_text.split_inclusive('\n').collect();
        let (_, struct_end) = shape.struct_lines;
        let region_first = shape.struct_first_line;
        let Some(expected) =
            rebuild_struct_region(&lines, region_first, struct_end, shape, &[comp])
        else {
            return Err(Record::plain(
                "struct_packed",
                format!("component `{}`: packed struct layout", comp.field),
            ));
        };
        let mut owned: Vec<String> = lines.iter().map(ToString::to_string).collect();
        if region_first < 1
            || struct_end > owned.len()
            || region_first - 1 > struct_end.min(owned.len())
        {
            return Err(Record::plain(
                "struct_packed",
                format!("component `{}`: struct span out of range", comp.field),
            ));
        }
        owned.splice(region_first - 1..struct_end.min(owned.len()), expected);
        self.write(&spec.target.file, &owned.concat())
            .map_err(|error| {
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
        let mut new_owner = owner_text;
        new_owner.push('\n');
        new_owner.push_str(&block.concat());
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
        // Rewrite the literal region via the shared rebuild (carried
        // lines keep exact bytes; nesting lines are synthetic).
        let text = self.text(spec.target.ctor_file()).map_err(|error| {
            Record::plain("io_error", format!("cannot reread struct file: {error}"))
        })?;
        let lines: Vec<&str> = text.split_inclusive('\n').collect();
        let (literal_first, literal_last) = shape.literal_lines;
        let Some(expected) =
            rebuild_ctor_region(&lines, literal_first, literal_last, shape, &[comp])
        else {
            return Err(Record::plain(
                "ctor_packed",
                format!("component `{}`: packed constructor layout", comp.field),
            ));
        };
        let mut owned: Vec<String> = lines.iter().map(ToString::to_string).collect();
        if literal_first < 1
            || literal_last > owned.len()
            || literal_first - 1 > literal_last.min(owned.len())
        {
            return Err(Record::plain(
                "ctor_packed",
                format!("component `{}`: literal span out of range", comp.field),
            ));
        }
        owned.splice(literal_first - 1..literal_last.min(owned.len()), expected);
        self.write(spec.target.ctor_file(), &owned.concat())
            .map_err(|error| {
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
            // Lexer-grounded recompute, shared with `verify`: only the
            // row literals' bytes change; terminators are preserved by
            // splicing terminator-inclusive lines.
            let lexed = crate::lex::lex(&text);
            let Some(expected) = guard_row_expectations(&text, &lexed, row.line, &table) else {
                return Err(Record::site(
                    "guard_row_stale",
                    &row.file,
                    row.line,
                    1,
                    "guard row names no string literal with a moved path here".to_string(),
                ));
            };
            if expected.count == 0 {
                if expected.replayed {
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
            let Some(new_bytes) =
                crate::edits::apply_guard_segments(text.as_bytes(), &expected.segments)
            else {
                return Err(Record::site(
                    "guard_row_stale",
                    &row.file,
                    row.line,
                    1,
                    "guard rewrite misaligned; refusing".to_string(),
                ));
            };
            let new_text = String::from_utf8(new_bytes).map_err(|_| {
                Record::site(
                    "guard_row_stale",
                    &row.file,
                    row.line,
                    1,
                    "guard rewrite broke UTF-8".to_string(),
                )
            })?;
            self.write(&row.file, &new_text).map_err(|error| {
                Record::plain("io_error", format!("cannot write guard file: {error}"))
            })?;
        }
        Ok(())
    }
}

/// What the diagnostic loop rewrites: fields (`apply`) or methods (`lift`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PassMode {
    /// Rewrite E0609 field sites; fix missing imports in owner files.
    Apply,
    /// Rewrite E0599 method sites; never touch imports.
    Lift,
}

#[cfg(test)]
mod tests {
    use super::*;

    fn scratch(name: &str) -> PathBuf {
        let root = std::env::temp_dir().join(format!("p11-regroup-{name}-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&root);
        std::fs::create_dir_all(root.join("src")).expect("mkdir");
        std::fs::write(root.join("src/a.rs"), "before\n").expect("write");
        root
    }

    #[test]
    fn session_drop_rolls_back() {
        // A session dropped without commit (the `?` early-returns
        // after staging) restores every touched file.
        let tree = scratch("drop-rollback");
        {
            let mut session = Session::new(&tree, Vec::new());
            session
                .write(&PathBuf::from("src/a.rs"), "after\n")
                .expect("write");
            assert_eq!(
                std::fs::read_to_string(tree.join("src/a.rs")).expect("read"),
                "after\n"
            );
        }
        assert_eq!(
            std::fs::read_to_string(tree.join("src/a.rs")).expect("read"),
            "before\n"
        );
        let _ = std::fs::remove_dir_all(&tree);
    }

    #[test]
    fn session_commit_survives_drop() {
        // A committed session keeps its writes past the drop.
        let tree = scratch("drop-commit");
        {
            let mut session = Session::new(&tree, Vec::new());
            session
                .write(&PathBuf::from("src/a.rs"), "after\n")
                .expect("write");
            session.commit();
        }
        assert_eq!(
            std::fs::read_to_string(tree.join("src/a.rs")).expect("read"),
            "after\n"
        );
        let _ = std::fs::remove_dir_all(&tree);
    }
}
