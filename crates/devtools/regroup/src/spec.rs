//! SPDX-License-Identifier: GPL-3.0-or-later
//! SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
//! The strict spec schema: `architecture/components/<struct>.toml`.
//!
//! Unknown keys are rejected (`deny_unknown_fields` everywhere), so a
//! misspelled key can never silently change meaning. The schema version is
//! required and must be 1.
//!
//! ```toml
//! schema_version = 1
//!
//! # Paths excluded from guard-literal scanning.
//! guard_exclude = ["crates/devtools/**"]
//!
//! [struct]
//! name = "Engine"
//! file = "src/discovery/engine.rs"
//! constructor = "empty"
//!
//! [[component]]
//! field = "trace"
//! struct_name = "TraceState"
//! owner_file = "src/discovery/engine/trace.rs"
//! fields = ["trace_seeds", "trace_by_view"]
//!
//! # Custom types the author asserts drop-trivial (no `Drop` impl,
//! # drop-trivial fields), so their flips need no pair reason. Each
//! # needs a reason citing the evidence.
//! [[plain_type]]
//! name = "TraceCandidate"
//! reason = "plain data struct, no Drop impl (engine.rs)"
//!
//! # One per flipped field pair that the plan reports where BOTH types
//! # are effectful (may run user code on drop). A flip without a
//! # reason is a refusal.
//! [[order_reason]]
//! first = "hooks"
//! second = "pinned"
//! reason = "<why this drop reorder is unobservable>"
//!
//! # One per string literal that names a moved path. A candidate literal
//! # without a row is a refusal.
//! [[guard]]
//! file = "src/run.rs"
//! line = 36770
//! action = "update" # or "keep"
//! ```

use std::collections::{BTreeMap, BTreeSet};
use std::path::{Path, PathBuf};

use serde::Deserialize;

use crate::{RegroupError, read_text};

/// Required schema version. Anything else is a schema error.
pub const SCHEMA_VERSION: u32 = 1;

/// A parsed and cross-checked component spec.
#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Spec {
    /// Must be [`SCHEMA_VERSION`].
    pub schema_version: u32,
    /// The struct whose fields move.
    #[serde(rename = "struct")]
    pub target: StructSpec,
    /// Fields that stay directly on the struct. Documentary, but no
    /// component may claim one.
    #[serde(default)]
    pub stay: Vec<String>,
    /// The components to build, in application order.
    #[serde(default)]
    pub component: Vec<ComponentSpec>,
    /// One reason covering every drop-order flip in which at most one
    /// field carries a drop note: it claims that the drop notes name every
    /// field whose drop reaches outside itself. A flip between two noted
    /// fields still needs its own `order_reason` row.
    #[serde(default)]
    pub drop_order_reason: Option<String>,
    /// Drop-order flip justifications, matched as unordered pairs.
    #[serde(default)]
    pub order_reason: Vec<OrderReason>,
    /// Drop-trivial custom types: no `Drop` impl and drop-trivial
    /// fields, so reordering their destruction is unobservable. Each
    /// needs a reason citing the evidence; ambiguous names refuse.
    #[serde(default)]
    pub plain_type: Vec<PlainType>,
    /// String-literal dispositions, one per candidate site.
    #[serde(default)]
    pub guard: Vec<GuardRow>,
    /// Tree-relative glob patterns excluded from guard-literal
    /// scanning and from the one-type-of-this-name proof (`*` within a
    /// segment, `**` across segments).
    #[serde(default)]
    pub guard_exclude: Vec<String>,
}

/// The struct whose fields move.
#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct StructSpec {
    /// Struct name, e.g. `Engine`.
    pub name: String,
    /// Path of the file holding the struct, relative to the tree root.
    pub file: PathBuf,
    /// Name of the one constructor function holding the struct literal.
    pub constructor: String,
    /// File holding the constructor, relative to the tree root, when an
    /// `impl` in a child file declares it. Unset means `file`. `plan`,
    /// `apply` and `lift` read it; `verify` and `--inverse` do not yet
    /// and refuse such a tree (no constructor in `file`).
    #[serde(default)]
    pub constructor_file: Option<PathBuf>,
    /// Exact module-qualified spelling rustc uses for the target in
    /// diagnostics (e.g. `engine::Engine`), behind references or a
    /// `Box`. The matcher accepts exactly this plus bare `name`;
    /// anything else refuses. Observed once per tree (first-hour
    /// style); unset means bare `name` only.
    #[serde(default)]
    pub diag_path: Option<String>,
}

impl StructSpec {
    /// The file holding the constructor's struct literal.
    pub fn ctor_file(&self) -> &Path {
        self.constructor_file.as_deref().unwrap_or(&self.file)
    }
}

/// One component: a field on the struct plus the struct behind it.
#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ComponentSpec {
    /// Field name added to the struct, e.g. `trace`.
    pub field: String,
    /// Component struct name, e.g. `TraceState`.
    pub struct_name: String,
    /// File receiving the component struct, relative to the tree root.
    /// May equal the struct file (pre-split trees). Otherwise it must
    /// be a direct child file of the struct file's module
    /// (`engine.rs` + `engine/trace.rs`), so the struct file can import
    /// the component as `use self::<stem>::<Struct>;`.
    pub owner_file: PathBuf,
    /// Fields moved into the component. The order is documentary; the
    /// tool preserves base relative order in the struct and the
    /// constructor, so intra-component flips are impossible.
    pub fields: Vec<String>,
    /// Documentary: the drop-order note of a sensitive field, keyed by
    /// a field of this component. It covers no flip by itself.
    #[serde(default)]
    pub drop_notes: BTreeMap<String, String>,
}

/// Where an owner file sits relative to the struct file.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum OwnerKind {
    /// The struct's own file: no import needed.
    SameFile,
    /// A direct child file: import as `use self::<stem>::...`.
    Child {
        /// File stem (module name), e.g. `trace`.
        stem: String,
    },
    /// Anything else: not modelled (the import path is unknowable
    /// without mod-tree resolution).
    Foreign,
}

impl ComponentSpec {
    /// Classify the owner file against the struct file.
    pub fn owner_kind(&self, struct_file: &Path) -> OwnerKind {
        if self.owner_file == struct_file {
            return OwnerKind::SameFile;
        }
        // Child layouts: `dir/mod.rs` + `dir/<stem>.rs`, or
        // `dir/<name>.rs` + `dir/<name>/<stem>.rs`.
        let owner_parent = self.owner_file.parent();
        let owner_stem = self
            .owner_file
            .file_stem()
            .map(|stem| stem.to_string_lossy().to_string());
        let struct_parent = struct_file.parent();
        let struct_name = struct_file
            .file_name()
            .map(|name| name.to_string_lossy().to_string());
        let struct_stem = struct_file
            .file_stem()
            .map(|stem| stem.to_string_lossy().to_string());
        let (Some(owner_parent), Some(owner_stem), Some(struct_parent)) =
            (owner_parent, owner_stem, struct_parent)
        else {
            return OwnerKind::Foreign;
        };
        // `mod.rs` style.
        if struct_name.as_deref() == Some("mod.rs")
            && owner_parent == struct_parent
            && self.owner_file.extension().is_some_and(|ext| ext == "rs")
        {
            return OwnerKind::Child { stem: owner_stem };
        }
        // `<name>.rs` + `<name>/<stem>.rs` style.
        if let Some(struct_stem) = struct_stem
            && struct_file.extension().is_some_and(|ext| ext == "rs")
            && self.owner_file.extension().is_some_and(|ext| ext == "rs")
            && owner_parent == struct_parent.join(&struct_stem)
        {
            return OwnerKind::Child { stem: owner_stem };
        }
        OwnerKind::Foreign
    }

    /// The struct-file import line for one owner stem and its structs
    /// (structs sorted byte-wise).
    pub fn import_line(stem: &str, structs: &[&str]) -> String {
        let mut sorted = structs.to_vec();
        sorted.sort_unstable();
        if sorted.len() == 1 {
            format!("use self::{stem}::{};", sorted[0])
        } else {
            format!("use self::{stem}::{{{}}};", sorted.join(", "))
        }
    }
}

/// Justification for one drop-order flip, matched as an unordered pair.
#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct OrderReason {
    /// One side of the flipped pair.
    pub first: String,
    /// The other side of the flipped pair.
    pub second: String,
    /// One-line reason (required, non-empty).
    pub reason: String,
}

/// A custom type the spec author asserts drop-trivial.
#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PlainType {
    /// Last path segment of the type, e.g. `TraceCandidate`.
    pub name: String,
    /// One-line reason citing the evidence (required, non-empty).
    pub reason: String,
}

/// Disposition of one string literal that names a moved path.
#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct GuardRow {
    /// File holding the literal, relative to the tree root.
    pub file: PathBuf,
    /// 1-based line number where the literal starts.
    pub line: usize,
    /// `update` rewrites `.name` to `.component.name` inside the literal;
    /// `keep` leaves the literal byte-equal (the literal must not quote a
    /// rewritten site then, or tests will fail).
    pub action: GuardAction,
}

/// Guard disposition.
#[derive(Debug, Deserialize, Clone, Copy, PartialEq, Eq)]
#[serde(rename_all = "lowercase")]
pub enum GuardAction {
    /// Rewrite moved path segments inside the literal.
    Update,
    /// Leave the literal byte-equal (verified).
    Keep,
}

/// Validate a `diag_path`: `::`-separated strict idents, the last
/// one exactly the struct name.
fn check_diag_path(path: &str, name: &str) -> Result<(), String> {
    if path.is_empty() {
        return Err("is empty".to_string());
    }
    let segments: Vec<&str> = path.split("::").collect();
    for segment in &segments {
        if !is_ident(segment) {
            return Err(format!("segment `{segment}` is not an ident"));
        }
    }
    if segments.last() != Some(&name) {
        return Err(format!("must end with `::{name}` (or be `{name}`)"));
    }
    Ok(())
}

/// Strict ASCII ident: `[A-Za-z_][A-Za-z0-9_]*`.
fn is_ident(segment: &str) -> bool {
    let mut chars = segment.chars();
    match chars.next() {
        Some(first) if first.is_ascii_alphabetic() || first == '_' => {}
        _ => return false,
    }
    chars.all(|char| char.is_ascii_alphanumeric() || char == '_')
}

/// Load and validate a spec file.
pub fn load(path: &Path) -> Result<Spec, RegroupError> {
    let text = read_text(path)?;
    let spec: Spec = toml::from_str(&text).map_err(|error| RegroupError::Schema {
        file: path.display().to_string(),
        message: format!("invalid spec TOML: {error}"),
    })?;
    spec.check(path)?;
    Ok(spec)
}

impl Spec {
    /// Cross-field validation beyond TOML shape.
    pub fn check(&self, path: &Path) -> Result<(), RegroupError> {
        let fail = |message: String| RegroupError::Schema {
            file: path.display().to_string(),
            message,
        };
        if self.schema_version != SCHEMA_VERSION {
            return Err(fail(format!(
                "schema_version is {}, want {SCHEMA_VERSION}",
                self.schema_version
            )));
        }
        if self.target.name.is_empty() {
            return Err(fail("struct.name is empty".to_string()));
        }
        if !is_ident(&self.target.name) {
            return Err(fail(format!(
                "struct.name `{}` is not an ident",
                self.target.name
            )));
        }
        if self.target.constructor.is_empty() {
            return Err(fail("struct.constructor is empty".to_string()));
        }
        if !is_ident(&self.target.constructor) {
            return Err(fail(format!(
                "struct.constructor `{}` is not an ident",
                self.target.constructor
            )));
        }
        if let Some(path) = &self.target.diag_path {
            check_diag_path(path, &self.target.name)
                .map_err(|detail| fail(format!("struct.diag_path {detail}")))?;
        }
        if self.component.is_empty() {
            return Err(fail("no [[component]] rows".to_string()));
        }
        let mut fields = BTreeSet::new();
        let mut comp_fields = BTreeSet::new();
        let mut struct_names = BTreeSet::new();
        for comp in &self.component {
            if comp.field.is_empty() || comp.struct_name.is_empty() {
                return Err(fail(
                    "component with empty field or struct_name".to_string(),
                ));
            }
            // Insertion segments (`.<field>.`) must hold no string or
            // comment delimiters: the names are idents, full stop.
            for (what, name) in [
                ("field", comp.field.as_str()),
                ("struct_name", comp.struct_name.as_str()),
            ] {
                if !is_ident(name) {
                    return Err(fail(format!(
                        "component `{}` has a non-ident {what} `{name}`",
                        comp.field
                    )));
                }
            }
            if comp.fields.is_empty() {
                return Err(fail(format!("component `{}` has no fields", comp.field)));
            }
            if !comp_fields.insert(comp.field.clone()) {
                return Err(fail(format!("component `{}` listed twice", comp.field)));
            }
            if !struct_names.insert(comp.struct_name.clone()) {
                return Err(fail(format!(
                    "struct_name `{}` listed twice",
                    comp.struct_name
                )));
            }
            for field in &comp.fields {
                if field.is_empty() {
                    return Err(fail(format!(
                        "component `{}` has an empty field",
                        comp.field
                    )));
                }
                if !is_ident(field) {
                    return Err(fail(format!(
                        "component `{}` moves non-ident `{field}`",
                        comp.field
                    )));
                }
                if !fields.insert(field.clone()) {
                    return Err(fail(format!("field `{field}` is in two components")));
                }
                if *field == comp.field {
                    return Err(fail(format!(
                        "component `{}` moves a field of its own name",
                        comp.field
                    )));
                }
            }
        }
        for field in &self.stay {
            if fields.contains(field) {
                return Err(fail(format!(
                    "field `{field}` is in `stay` and in a component"
                )));
            }
        }
        for comp in &self.component {
            for (field, note) in &comp.drop_notes {
                if !comp.fields.contains(field) || note.trim().is_empty() {
                    return Err(fail(format!(
                        "component `{}`: drop note for `{field}` is empty or names a \
                         field it does not move",
                        comp.field
                    )));
                }
            }
        }
        if let Some(reason) = &self.drop_order_reason
            && (reason.trim().is_empty() || reason.contains('\n'))
        {
            return Err(fail(
                "drop_order_reason must be one non-empty line".to_string(),
            ));
        }
        for row in &self.order_reason {
            if row.reason.trim().is_empty() {
                return Err(fail(format!(
                    "order_reason {}~{} has an empty reason",
                    row.first, row.second
                )));
            }
            if row.reason.contains('\n') {
                return Err(fail(format!(
                    "order_reason {}~{} reason must be one line",
                    row.first, row.second
                )));
            }
        }
        let mut plain_names = BTreeSet::new();
        for row in &self.plain_type {
            if row.name.trim().is_empty() {
                return Err(fail("plain_type with an empty name".to_string()));
            }
            if !plain_names.insert(row.name.clone()) {
                return Err(fail(format!("plain_type `{}` listed twice", row.name)));
            }
            if row.reason.trim().is_empty() {
                return Err(fail(format!(
                    "plain_type `{}` has an empty reason",
                    row.name
                )));
            }
            if row.reason.contains('\n') {
                return Err(fail(format!(
                    "plain_type `{}` reason must be one line",
                    row.name
                )));
            }
        }
        for pattern in &self.guard_exclude {
            if pattern.trim().is_empty() {
                return Err(fail("guard_exclude with an empty pattern".to_string()));
            }
        }
        let mut guards = BTreeSet::new();
        for row in &self.guard {
            if row.line == 0 {
                return Err(fail("guard row with line 0".to_string()));
            }
            if !guards.insert((row.file.clone(), row.line)) {
                return Err(fail(format!(
                    "two guard rows for {}:{}",
                    row.file.display(),
                    row.line
                )));
            }
        }
        Ok(())
    }

    /// The selected components: all of them, or the named subset in
    /// spec order. Unknown names are a schema error.
    pub fn select<'a>(
        &'a self,
        path: &Path,
        names: &[String],
    ) -> Result<Vec<&'a ComponentSpec>, RegroupError> {
        if names.is_empty() {
            return Ok(self.component.iter().collect());
        }
        let by_name: BTreeMap<&str, &ComponentSpec> = self
            .component
            .iter()
            .map(|comp| (comp.field.as_str(), comp))
            .collect();
        let mut out = Vec::new();
        for name in names {
            match by_name.get(name.as_str()) {
                Some(comp) => out.push(*comp),
                None => {
                    return Err(RegroupError::Schema {
                        file: path.display().to_string(),
                        message: format!("unknown component `{name}`"),
                    });
                }
            }
        }
        Ok(out)
    }

    /// Declared drop-trivial type names.
    pub fn plain_names(&self) -> BTreeSet<&str> {
        self.plain_type
            .iter()
            .map(|row| row.name.as_str())
            .collect()
    }

    /// Map every moved field to its component field name.
    pub fn field_owner<'a>(&self, selected: &[&'a ComponentSpec]) -> BTreeMap<&'a str, &'a str> {
        let mut map = BTreeMap::new();
        for comp in selected {
            for field in &comp.fields {
                map.insert(field.as_str(), comp.field.as_str());
            }
        }
        map
    }
}
