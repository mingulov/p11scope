//! SPDX-License-Identifier: GPL-3.0-or-later
//! SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
//! `plan`: no edits. Per component: fields found, name clashes, the
//! drop-order table, the initialiser table, string literals naming a moved
//! path, and a site estimate.
//!
//! Verdict records (`ok: false` when any is present): `field_missing`,
//! `name_clash`, `drop_flip_uncovered`, `init_flip`, `guard_uncovered`,
//! `guard_row_stale`, `ctor_entry_missing`, `relative_type`,
//! `ctor_shape`, `struct_shape`, `partial_state`, `owner_missing`,
//! `parse_refusal`.

use std::collections::{BTreeMap, BTreeSet};
use std::path::{Path, PathBuf};

use crate::edits::string_hits;
use crate::files::{LineMap, node_lines, parse_rs, rust_files};
use crate::report::{Record, Report};
use crate::shape::{
    EntryShape, FieldShape, ShapeRefusal, StructShape, flips, load_shape_split, regrouped_order,
};
use crate::spec::{ComponentSpec, Spec};
use crate::{RegroupError, read_text};

/// Run `plan` over `tree` with `spec_path`, restricted to `names`
/// (empty means all components).
pub fn plan(spec_path: &Path, tree: &Path, names: &[String]) -> Result<Report, RegroupError> {
    let spec = crate::spec::load(spec_path)?;
    plan_with(&spec, spec_path, tree, names)
}

/// [`plan`] with a pre-loaded spec (tests).
pub fn plan_with(
    spec: &Spec,
    spec_path: &Path,
    tree: &Path,
    names: &[String],
) -> Result<Report, RegroupError> {
    let selected = spec.select(spec_path, names)?;
    let comp_names: Vec<String> = selected.iter().map(|comp| comp.field.clone()).collect();
    let mut report = Report::new("plan", spec_path, &comp_names);

    let struct_path = tree.join(&spec.target.file);
    let plain = spec.plain_names();
    let shape = match load_shape_split(
        &struct_path,
        &tree.join(spec.target.ctor_file()),
        &spec.target.name,
        &spec.target.constructor,
        &plain,
    )? {
        Ok(shape) => Some(shape),
        Err(refusal) => {
            push_shape_refusal(&mut report, &spec.target.file, &refusal, &spec.target);
            None
        }
    };

    // Owner files exist (apply refuses to create them: a new file needs
    // a `mod` declaration, which is not an allowed difference), and sit
    // in the struct file or a direct child file (otherwise the struct
    // file cannot import the component struct).
    for &comp in &selected {
        let owner = tree.join(&comp.owner_file);
        if !owner.is_file() {
            report.refuse();
            report.push(Record::plain(
                "owner_missing",
                format!(
                    "component `{}`: owner file {} does not exist",
                    comp.field,
                    comp.owner_file.display()
                ),
            ));
        } else {
            check_name_clash(&mut report, tree, comp)?;
        }
        if matches!(
            comp.owner_kind(&spec.target.file),
            crate::spec::OwnerKind::Foreign
        ) {
            report.refuse();
            report.push(Record::plain(
                "owner_not_child",
                format!(
                    "component `{}`: owner {} is not the struct file or a direct child file",
                    comp.field,
                    comp.owner_file.display()
                ),
            ));
        }
    }

    if let Some(shape) = &shape {
        // Per-component state first: pristine components get the full
        // checks; applied ones only the component-struct check; partial
        // ones are refusals.
        let mut pristine = Vec::new();
        for &comp in &selected {
            match replay_state(comp, shape) {
                ComponentState::Pristine => pristine.push(comp),
                ComponentState::Applied => {
                    report.push(Record::plain(
                        "already_applied",
                        format!(
                            "component `{}`: struct and constructor are regrouped",
                            comp.field
                        ),
                    ));
                    check_component_struct(&mut report, tree, comp)?;
                }
                ComponentState::Partial {
                    struct_done,
                    ctor_done,
                } => {
                    report.refuse();
                    report.push(Record::plain(
                        "partial_state",
                        format!(
                            "component `{}`: struct regrouped: {struct_done}, \
                             constructor regrouped: {ctor_done}",
                            comp.field,
                        ),
                    ));
                }
            }
        }
        check_fields(&mut report, &spec.target.file, &pristine, shape);
        check_component_field_absent(&mut report, &spec.target.file, &pristine, shape);
        check_ctor_cross(&mut report, spec.target.ctor_file(), &pristine, shape);
        check_drop_order(&mut report, &spec.target.file, spec, &pristine, shape);
        check_init_order(&mut report, spec.target.ctor_file(), &pristine, shape);
        check_packing(&mut report, &spec.target.file, shape);
        preview_struct_imports(&mut report, &spec.target.file, &pristine);
    }
    check_guards(&mut report, spec, tree, &selected)?;
    let mut type_defs: BTreeMap<String, u64> = BTreeMap::new();
    estimate_sites(&mut report, tree, &selected, &mut type_defs)?;
    check_plain_types(&mut report, spec, shape.as_ref(), &type_defs);

    report.count("components", selected.len() as u64);
    Ok(report)
}

/// Declared plain types must name at most one tree type definition
/// (ambiguous names refuse: the declaration would clear the wrong
/// type's flips), and each declaration is reported used or not.
fn check_plain_types(
    report: &mut Report,
    spec: &Spec,
    shape: Option<&StructShape>,
    type_defs: &BTreeMap<String, u64>,
) {
    let field_types: Vec<&str> = shape
        .map(|shape| shape.fields.iter().map(|field| field.ty.as_str()).collect())
        .unwrap_or_default();
    for row in &spec.plain_type {
        if type_defs.get(&row.name).copied().unwrap_or(0) > 1 {
            report.refuse();
            report.push(Record::plain(
                "plain_type_ambiguous",
                format!(
                    "plain_type `{}` names several tree types; qualify or rename",
                    row.name
                ),
            ));
            continue;
        }
        let used = field_types.iter().any(|ty| {
            ty.split(|char: char| !(char.is_alphanumeric() || char == '_'))
                .any(|word| word == row.name)
        });
        report.push(Record::plain(
            if used {
                "plain_type_used"
            } else {
                "plain_type_unused"
            },
            format!("plain_type `{}`: {}", row.name, row.reason),
        ));
    }
}

/// Regroup state of one component in this tree.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ComponentState {
    /// Fields and entries are in place; the component field is absent.
    Pristine,
    /// The struct holds the component field and the constructor nests
    /// its entries.
    Applied,
    /// Exactly one half holds: not modelled, always a refusal.
    Partial {
        /// The struct half is regrouped.
        struct_done: bool,
        /// The constructor half is regrouped.
        ctor_done: bool,
    },
}

/// Classify one component's regroup state (shared with `apply`).
pub fn replay_state(comp: &ComponentSpec, shape: &StructShape) -> ComponentState {
    let field_index = shape.field_index();
    let entry_index = shape.entry_index();
    let struct_moved = comp
        .fields
        .iter()
        .all(|field| !field_index.contains_key(field.as_str()));
    let struct_has_comp = field_index.contains_key(comp.field.as_str());
    let ctor_moved = comp
        .fields
        .iter()
        .all(|field| !entry_index.contains_key(field.as_str()));
    let ctor_has_comp = entry_index
        .get(comp.field.as_str())
        .is_some_and(|position| {
            shape.entries[*position].nested.as_deref() == Some(comp.struct_name.as_str())
        });
    let struct_done = struct_moved && struct_has_comp;
    let ctor_done = ctor_moved && ctor_has_comp;
    match (struct_done, ctor_done) {
        (true, true) => ComponentState::Applied,
        (false, false) => ComponentState::Pristine,
        _ => ComponentState::Partial {
            struct_done,
            ctor_done,
        },
    }
}

fn push_shape_refusal(
    report: &mut Report,
    struct_file: &Path,
    refusal: &ShapeRefusal,
    target: &crate::spec::StructSpec,
) {
    report.refuse();
    let (kind, detail, line) = match refusal {
        ShapeRefusal::StructNotFound => (
            "struct_shape",
            format!("struct `{}` with named fields not found", target.name),
            None,
        ),
        ShapeRefusal::StructAmbiguous => (
            "struct_shape",
            format!("two `struct {}` items", target.name),
            None,
        ),
        ShapeRefusal::CtorNotFound => (
            "ctor_shape",
            format!(
                "no inherent method `{}` on `{}`",
                target.constructor, target.name
            ),
            None,
        ),
        ShapeRefusal::CtorAmbiguous => (
            "ctor_shape",
            format!("two `{}` methods on `{}`", target.constructor, target.name),
            None,
        ),
        ShapeRefusal::CtorShape { line } => (
            "ctor_shape",
            format!(
                "constructor `{}` is not exactly one struct literal",
                target.constructor
            ),
            Some(*line),
        ),
        ShapeRefusal::FieldMissing(name) => (
            "field_missing",
            format!("field `{name}` is not a struct field"),
            None,
        ),
        ShapeRefusal::CtorMismatch(detail) => ("ctor_shape", detail.clone(), None),
    };
    match line {
        Some(line) => report.push(Record::site(kind, struct_file, line, 1, detail)),
        None => report.push(Record::plain(kind, detail)),
    }
}

/// The component struct name must not collide with an existing item
/// in the owner file, except the component struct itself (replay): a
/// struct with exactly the moved field names is the tool's own output.
fn check_name_clash(
    report: &mut Report,
    tree: &Path,
    comp: &ComponentSpec,
) -> Result<(), RegroupError> {
    let owner_path = tree.join(&comp.owner_file);
    let file = parse_rs(&owner_path)?;
    let want: BTreeSet<&str> = comp.fields.iter().map(String::as_str).collect();
    for item in &file.items {
        let (name, is_own_struct) = match item {
            syn::Item::Struct(item) => {
                let names: BTreeSet<String> = match &item.fields {
                    syn::Fields::Named(named) => named
                        .named
                        .iter()
                        .filter_map(|field| field.ident.as_ref().map(ToString::to_string))
                        .collect(),
                    _ => BTreeSet::new(),
                };
                let own = item.ident == comp.struct_name.as_str()
                    && names.iter().map(String::as_str).collect::<BTreeSet<&str>>() == want;
                (Some(item.ident.to_string()), own)
            }
            syn::Item::Enum(item) => (Some(item.ident.to_string()), false),
            syn::Item::Union(item) => (Some(item.ident.to_string()), false),
            syn::Item::Fn(item) => (Some(item.sig.ident.to_string()), false),
            syn::Item::Mod(item) => (Some(item.ident.to_string()), false),
            syn::Item::Trait(item) => (Some(item.ident.to_string()), false),
            syn::Item::Type(item) => (Some(item.ident.to_string()), false),
            syn::Item::Const(item) => (Some(item.ident.to_string()), false),
            syn::Item::Static(item) => (Some(item.ident.to_string()), false),
            _ => (None, false),
        };
        if name.as_deref() == Some(comp.struct_name.as_str()) && !is_own_struct {
            let (line, _) = node_lines(item);
            report.refuse();
            report.push(Record::site(
                "name_clash",
                &comp.owner_file,
                line,
                1,
                format!(
                    "component `{}`: `{}` already names an item",
                    comp.field, comp.struct_name
                ),
            ));
        }
    }
    Ok(())
}

/// For an applied component, the owner file must hold the component
/// struct with exactly the moved fields.
fn check_component_struct(
    report: &mut Report,
    tree: &Path,
    comp: &ComponentSpec,
) -> Result<(), RegroupError> {
    let owner_path = tree.join(&comp.owner_file);
    let file = parse_rs(&owner_path)?;
    let want: BTreeSet<&str> = comp.fields.iter().map(String::as_str).collect();
    for item in &file.items {
        if let syn::Item::Struct(item) = item
            && item.ident == comp.struct_name.as_str()
        {
            let names: BTreeSet<String> = match &item.fields {
                syn::Fields::Named(named) => named
                    .named
                    .iter()
                    .filter_map(|field| field.ident.as_ref().map(ToString::to_string))
                    .collect(),
                _ => BTreeSet::new(),
            };
            if names.iter().map(String::as_str).collect::<BTreeSet<&str>>() == want {
                let (line, _) = node_lines(item);
                report.push(Record::site(
                    "component_struct_present",
                    &comp.owner_file,
                    line,
                    1,
                    format!("component `{}`: struct holds the moved fields", comp.field),
                ));
                return Ok(());
            }
            let (line, _) = node_lines(item);
            report.refuse();
            report.push(Record::site(
                "component_struct_mismatch",
                &comp.owner_file,
                line,
                1,
                format!(
                    "component `{}`: struct fields differ from the spec",
                    comp.field
                ),
            ));
            return Ok(());
        }
    }
    report.refuse();
    report.push(Record::plain(
        "component_struct_mismatch",
        format!(
            "component `{}`: struct `{}` missing from {}",
            comp.field,
            comp.struct_name,
            comp.owner_file.display()
        ),
    ));
    Ok(())
}

fn check_fields(
    report: &mut Report,
    struct_file: &Path,
    selected: &[&ComponentSpec],
    shape: &StructShape,
) {
    let index = shape.field_index();
    for comp in selected {
        for field in &comp.fields {
            match index.get(field.as_str()) {
                Some(position) => {
                    let found: &FieldShape = &shape.fields[*position];
                    report.push(Record::site(
                        "field_found",
                        struct_file,
                        found.first_line,
                        1,
                        format!(
                            "component `{}`: `{}` : {} ({})",
                            comp.field,
                            field,
                            found.ty,
                            if found.plain_type {
                                "plain"
                            } else {
                                "non-plain"
                            },
                        ),
                    ));
                    // Relative paths rebind on a cross-type or
                    // cross-module move: never movable (Self) or only
                    // within the same file (self::/super::).
                    if found.names_self_ty {
                        report.refuse();
                        report.push(Record::site(
                            "relative_type",
                            struct_file,
                            found.first_line,
                            1,
                            format!(
                                "component `{}`: `{field}` names `Self`, which rebinds on move",
                                comp.field
                            ),
                        ));
                    } else if found.names_relative_mod
                        && !matches!(
                            comp.owner_kind(struct_file),
                            crate::spec::OwnerKind::SameFile
                        )
                    {
                        report.refuse();
                        report.push(Record::site(
                            "relative_type",
                            struct_file,
                            found.first_line,
                            1,
                            format!(
                                "component `{}`: `{field}` names a `self::`/`super::` root, which rebinds outside this file",
                                comp.field
                            ),
                        ));
                    }
                }
                None => {
                    report.refuse();
                    report.push(Record::plain(
                        "field_missing",
                        format!(
                            "component `{}`: `{field}` is not a struct field",
                            comp.field
                        ),
                    ));
                }
            }
        }
    }
}

/// The component's own field must be absent from a pristine struct
/// and constructor; a leftover is a clash, never silently reused.
fn check_component_field_absent(
    report: &mut Report,
    struct_file: &Path,
    pristine: &[&ComponentSpec],
    shape: &StructShape,
) {
    let field_index = shape.field_index();
    let entry_index = shape.entry_index();
    for comp in pristine {
        if let Some(position) = field_index.get(comp.field.as_str()) {
            report.refuse();
            report.push(Record::site(
                "name_clash",
                struct_file,
                shape.fields[*position].first_line,
                1,
                format!(
                    "component `{}`: the struct already has this field",
                    comp.field
                ),
            ));
        }
        if let Some(position) = entry_index.get(comp.field.as_str()) {
            report.refuse();
            report.push(Record::site(
                "name_clash",
                struct_file,
                shape.entries[*position].first_line,
                1,
                format!(
                    "component `{}`: the constructor already has this entry",
                    comp.field
                ),
            ));
        }
    }
}

/// Fields and entries that share a line (packed layouts) are not
/// modelled: line-based removal would destroy their neighbours.
fn check_packing(report: &mut Report, struct_file: &Path, shape: &StructShape) {
    let mut last = 0;
    for field in &shape.fields {
        if field.first_line <= last {
            report.refuse();
            report.push(Record::site(
                "struct_packed",
                struct_file,
                field.first_line,
                1,
                format!("`{}` shares a line; format the struct first", field.name),
            ));
        }
        last = last.max(field.last_line);
    }
    last = 0;
    for entry in &shape.entries {
        if entry.first_line <= last {
            report.refuse();
            report.push(Record::site(
                "ctor_packed",
                struct_file,
                entry.first_line,
                1,
                format!("`{}` shares a line; format the literal first", entry.name),
            ));
        }
        last = last.max(entry.last_line);
    }
}

/// Preview the struct-file import lines apply will add or merge,
/// one per child-owner stem.
fn preview_struct_imports(report: &mut Report, struct_file: &Path, pristine: &[&ComponentSpec]) {
    let mut need: BTreeMap<String, Vec<&str>> = BTreeMap::new();
    for comp in pristine {
        if let crate::spec::OwnerKind::Child { stem } = comp.owner_kind(struct_file) {
            need.entry(stem)
                .or_default()
                .push(comp.struct_name.as_str());
        }
    }
    for (stem, structs) in &need {
        report.push(Record::plain(
            "struct_use_preview",
            format!(
                "owner stem `{stem}`: {}",
                ComponentSpec::import_line(stem, structs)
            ),
        ));
    }
}

/// Every pristine struct field needs a constructor entry.
fn check_ctor_cross(
    report: &mut Report,
    struct_file: &Path,
    pristine: &[&ComponentSpec],
    shape: &StructShape,
) {
    let entry_index = shape.entry_index();
    for comp in pristine {
        for field in &comp.fields {
            match entry_index.get(field.as_str()) {
                Some(position) => {
                    let entry: &EntryShape = &shape.entries[*position];
                    if !entry.plain_init {
                        report.push(Record::site(
                            "init_nonplain",
                            struct_file,
                            entry.first_line,
                            1,
                            format!(
                                "component `{}`: `{}` initialiser is outside the plain list",
                                comp.field, field
                            ),
                        ));
                    }
                }
                None => {
                    report.refuse();
                    report.push(Record::plain(
                        "ctor_entry_missing",
                        format!(
                            "component `{}`: `{field}` has no constructor entry",
                            comp.field
                        ),
                    ));
                }
            }
        }
    }
    report.count("ctor_entries", shape.entries.len() as u64);
}

/// Drop-order flips for the selected set applied together, matched
/// against the spec's unordered reason pairs. Per the plan, a flip
/// needs a reason whenever EITHER side is outside the plain-data
/// list; an uncovered flip refuses (or the field stays out of the
/// component). Only both-plain flips pass without a reason.
fn check_drop_order(
    report: &mut Report,
    struct_file: &Path,
    spec: &Spec,
    selected: &[&ComponentSpec],
    shape: &StructShape,
) {
    let moved = spec.field_owner(selected);
    let mut comp_order: BTreeMap<&str, Vec<String>> = BTreeMap::new();
    for comp in selected {
        // Base declaration order, matching what apply emits.
        let mut in_base: Vec<String> = comp.fields.clone();
        let rank = shape.field_index();
        in_base.sort_by_key(|name| rank.get(name.as_str()).copied().unwrap_or(usize::MAX));
        comp_order.insert(comp.field.as_str(), in_base);
    }
    let base: Vec<String> = shape
        .fields
        .iter()
        .map(|field| field.name.clone())
        .collect();
    let new = regrouped_order(&base, &moved, &comp_order);
    let plain: BTreeMap<&str, bool> = shape
        .fields
        .iter()
        .map(|field| (field.name.as_str(), field.plain_type))
        .collect();
    let mut reasons: BTreeMap<(String, String), &str> = BTreeMap::new();
    for row in &spec.order_reason {
        let mut pair = [row.first.clone(), row.second.clone()];
        pair.sort();
        reasons.insert((pair[0].clone(), pair[1].clone()), row.reason.as_str());
    }
    let noted: BTreeSet<&str> = spec
        .component
        .iter()
        .flat_map(|comp| comp.drop_notes.keys().map(String::as_str))
        .collect();
    let mut uncovered = 0u64;
    for flip in flips(&base, &new) {
        let before_plain = plain.get(flip.before.as_str()).copied().unwrap_or(false);
        let after_plain = plain.get(flip.after.as_str()).copied().unwrap_or(false);
        let mut pair = [flip.before.clone(), flip.after.clone()];
        pair.sort();
        let covered = reasons.contains_key(&(pair[0].clone(), pair[1].clone()))
            || (spec.drop_order_reason.is_some()
                && !(noted.contains(flip.before.as_str()) && noted.contains(flip.after.as_str())));
        if (!before_plain || !after_plain) && !covered {
            uncovered += 1;
            report.refuse();
            report.push(Record::plain(
                "drop_flip_uncovered",
                format!(
                    "drop order flips {}~{} ({}/{}) with no [[order_reason]] row",
                    flip.before,
                    flip.after,
                    if before_plain { "plain" } else { "effectful" },
                    if after_plain { "plain" } else { "effectful" },
                ),
            ));
        } else {
            report.push(Record::plain(
                "drop_flip",
                format!(
                    "drop order flips {}~{} ({}/{}, {})",
                    flip.before,
                    flip.after,
                    if before_plain { "plain" } else { "effectful" },
                    if after_plain { "plain" } else { "effectful" },
                    if covered {
                        "reasoned"
                    } else {
                        "no reason needed"
                    },
                ),
            ));
        }
    }
    let _ = struct_file;
    report.count("drop_flips_uncovered", uncovered);
}

/// Initialiser-order flips: the plan's literal rule refuses when a
/// non-plain initialiser changes order relative to another non-plain
/// one. Reordering a pure initialiser (constant or constructor call)
/// against anything is unobservable, so single-sided flips are info.
fn check_init_order(
    report: &mut Report,
    struct_file: &Path,
    selected: &[&ComponentSpec],
    shape: &StructShape,
) {
    let mut moved: BTreeMap<&str, &str> = BTreeMap::new();
    let mut comp_order: BTreeMap<&str, Vec<String>> = BTreeMap::new();
    for comp in selected {
        for field in &comp.fields {
            moved.insert(field.as_str(), comp.field.as_str());
        }
        // Constructor entries nest in base relative order (never in
        // spec order): that minimises evaluation-order flips.
        let mut in_base: Vec<String> = comp.fields.clone();
        let rank = shape.entry_index();
        in_base.sort_by_key(|name| rank.get(name.as_str()).copied().unwrap_or(usize::MAX));
        comp_order.insert(comp.field.as_str(), in_base);
    }
    let base: Vec<String> = shape
        .entries
        .iter()
        .map(|entry| entry.name.clone())
        .collect();
    // Nested component entries are not plain orders; replay trees skip
    // this check (their order was accepted when first applied).
    if shape.entries.iter().any(|entry| entry.nested.is_some()) {
        return;
    }
    let new = regrouped_order(&base, &moved, &comp_order);
    let plain: BTreeMap<&str, bool> = shape
        .entries
        .iter()
        .map(|entry| (entry.name.as_str(), entry.plain_init))
        .collect();
    for flip in flips(&base, &new) {
        let before_plain = plain.get(flip.before.as_str()).copied().unwrap_or(false);
        let after_plain = plain.get(flip.after.as_str()).copied().unwrap_or(false);
        if !before_plain && !after_plain {
            report.refuse();
            let line = shape
                .entries
                .iter()
                .find(|entry| entry.name == flip.before)
                .map(|entry| entry.first_line)
                .unwrap_or(1);
            report.push(Record::site(
                "init_flip",
                struct_file,
                line,
                1,
                format!(
                    "initialiser order flips {}~{} (both non-plain): refusing",
                    flip.before, flip.after
                ),
            ));
        } else {
            report.push(Record::plain(
                "init_flip_plain",
                format!(
                    "initialiser order flips {}~{} (plain)",
                    flip.before, flip.after
                ),
            ));
        }
    }
}

/// String literals that name a moved path (`.field` inside a literal),
/// matched against the spec's guard rows.
fn check_guards(
    report: &mut Report,
    spec: &Spec,
    tree: &Path,
    selected: &[&ComponentSpec],
) -> Result<(), RegroupError> {
    let mut names = BTreeSet::new();
    for comp in selected {
        for field in &comp.fields {
            names.insert(field.as_str());
        }
    }
    let mut rows: BTreeMap<(PathBuf, usize), &crate::spec::GuardRow> = BTreeMap::new();
    for row in &spec.guard {
        rows.insert((row.file.clone(), row.line), row);
    }
    // A row belongs to whichever component moves the field it names, so it
    // is stale only when no component's field is there.
    let all_names: BTreeSet<&str> = spec
        .component
        .iter()
        .flat_map(|comp| comp.fields.iter().map(String::as_str))
        .collect();
    let mut used = BTreeSet::new();
    let mut candidates = 0u64;
    let mut excluded = 0u64;
    for rel in rust_files(tree)? {
        if spec
            .guard_exclude
            .iter()
            .any(|pattern| crate::files::matches_glob(pattern, &rel))
        {
            excluded += 1;
            continue;
        }
        let text = read_text(&tree.join(&rel))?;
        // Lexer-grounded scan: every string token is visible,
        // including multi-line literals; comments never hit.
        let lexed = crate::lex::lex(&text);
        let map = LineMap::new(&text);
        for hit in string_hits(&text, &lexed, &all_names) {
            if rows.contains_key(&(rel.clone(), hit.start_line)) {
                used.insert((rel.clone(), hit.start_line));
            }
        }
        for hit in string_hits(&text, &lexed, &names) {
            candidates += 1;
            let (_, column) = map.line_col(&text, hit.start);
            match rows.get(&(rel.clone(), hit.start_line)) {
                Some(row) => {
                    used.insert((rel.clone(), hit.start_line));
                    report.push(Record::site(
                        "guard_covered",
                        &rel,
                        hit.start_line,
                        column,
                        format!("guard {:?} covers this literal", row.action),
                    ));
                }
                None => {
                    report.refuse();
                    report.push(Record::site(
                        "guard_uncovered",
                        &rel,
                        hit.start_line,
                        column,
                        "string literal names a moved path with no [[guard]] row".to_string(),
                    ));
                }
            }
        }
    }
    for (file, line) in rows.keys() {
        if !used.contains(&(file.clone(), *line)) {
            report.refuse();
            report.push(Record::site(
                "guard_row_stale",
                file,
                *line,
                1,
                "guard row names no string literal with a moved path here".to_string(),
            ));
        }
    }
    report.count("guard_candidates", candidates);
    report.count("guard_excluded_files", excluded);
    Ok(())
}

/// Estimate of rewrite sites: member accesses naming a moved field (any
/// receiver), struct-literal fields and pattern fields. Labeled an
/// estimate: other types' same-named members count too.
fn estimate_sites(
    report: &mut Report,
    tree: &Path,
    selected: &[&ComponentSpec],
    type_defs: &mut BTreeMap<String, u64>,
) -> Result<(), RegroupError> {
    let mut names = BTreeSet::new();
    for comp in selected {
        for field in &comp.fields {
            names.insert(field.clone());
        }
    }
    let mut counts: BTreeMap<String, (u64, u64)> = BTreeMap::new();
    for rel in rust_files(tree)? {
        let path = tree.join(&rel);
        let file = match parse_rs(&path) {
            Ok(file) => file,
            Err(error) => {
                report.refuse();
                report.push(Record::plain(
                    "parse_refusal",
                    format!("cannot parse {}: {error}", rel.display()),
                ));
                continue;
            }
        };
        for item in &file.items {
            let name = match item {
                syn::Item::Struct(item) => Some(item.ident.to_string()),
                syn::Item::Enum(item) => Some(item.ident.to_string()),
                syn::Item::Union(item) => Some(item.ident.to_string()),
                syn::Item::Type(item) => Some(item.ident.to_string()),
                _ => None,
            };
            if let Some(name) = name {
                *type_defs.entry(name).or_insert(0) += 1;
            }
        }
        let mut visitor = SiteEstimate {
            names: &names,
            counts: BTreeMap::new(),
        };
        syn::visit::visit_file(&mut visitor, &file);
        for (name, (member, literal)) in visitor.counts {
            let slot = counts.entry(name).or_insert((0, 0));
            slot.0 += member;
            slot.1 += literal;
        }
    }
    let mut member_total = 0u64;
    let mut literal_total = 0u64;
    for comp in selected {
        let mut member = 0u64;
        let mut literal = 0u64;
        for field in &comp.fields {
            if let Some((found_member, found_literal)) = counts.get(field) {
                member += found_member;
                literal += found_literal;
            }
        }
        member_total += member;
        literal_total += literal;
        report.push(Record::plain(
            "site_estimate",
            format!(
                "component `{}`: estimate {member} member sites, {literal} literal/pattern sites (other types included)",
                comp.field
            ),
        ));
    }
    report.count("site_estimate_member", member_total);
    report.count("site_estimate_literal", literal_total);
    Ok(())
}

struct SiteEstimate<'a> {
    names: &'a BTreeSet<String>,
    counts: BTreeMap<String, (u64, u64)>,
}

impl SiteEstimate<'_> {
    fn hit(&mut self, member: &syn::Member, is_member: bool) {
        if let syn::Member::Named(ident) = member
            && self.names.contains(&ident.to_string())
        {
            let slot = self.counts.entry(ident.to_string()).or_insert((0, 0));
            if is_member {
                slot.0 += 1;
            } else {
                slot.1 += 1;
            }
        }
    }
}

impl<'ast> syn::visit::Visit<'ast> for SiteEstimate<'_> {
    fn visit_expr_field(&mut self, node: &'ast syn::ExprField) {
        self.hit(&node.member, true);
        syn::visit::visit_expr_field(self, node);
    }

    fn visit_field_value(&mut self, node: &'ast syn::FieldValue) {
        self.hit(&node.member, false);
        syn::visit::visit_field_value(self, node);
    }

    fn visit_field_pat(&mut self, node: &'ast syn::FieldPat) {
        self.hit(&node.member, false);
        syn::visit::visit_field_pat(self, node);
    }
}
