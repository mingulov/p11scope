//! SPDX-License-Identifier: GPL-3.0-or-later
//! SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
//! Running `cargo check` and classifying its JSON diagnostics.
//!
//! Sites come only from compiler diagnostics, never from field names.
//! A diagnostic selects a rewrite only when its type text unwraps to the
//! target struct (references and `Box` are transparent; module-qualified
//! paths such as `engine::Engine` are accepted because that is what rustc
//! prints) and its member name is in the moved set. Everything else is a
//! refusal or an unclassified error, never a silent skip.

use std::collections::BTreeMap;
use std::path::{Path, PathBuf};
use std::process::Command;

use serde::Deserialize;

use crate::RegroupError;
use crate::configs::Config;

/// Environment variable overriding the cargo command line prefix
/// (whitespace-separated; default `cargo`). The acceptance run sets it
/// to the `p11-lock` routing so every build holds a build slot.
pub const CARGO_ENV: &str = "REGROUP_CARGO";

/// Read the cargo command prefix.
pub fn cargo_prefix() -> Vec<String> {
    match std::env::var(CARGO_ENV) {
        Ok(value) if !value.trim().is_empty() => {
            value.split_whitespace().map(str::to_string).collect()
        }
        _ => vec!["cargo".to_string()],
    }
}

/// One compiler diagnostic of interest.
#[derive(Debug, Clone)]
pub struct Diagnostic {
    /// Error code (`E0609`, ...), if any.
    pub code: Option<String>,
    /// `error`, `warning`, ...
    pub level: String,
    /// The message text.
    pub message: String,
    /// Primary spans only.
    pub spans: Vec<DiagSpan>,
}

/// One primary span.
#[derive(Debug, Clone)]
pub struct DiagSpan {
    /// File name as reported by rustc.
    pub file: String,
    /// Byte offset of the span start.
    pub byte_start: usize,
    /// Byte offset of the span end.
    pub byte_end: usize,
    /// 1-based start line.
    pub line_start: usize,
    /// 1-based start column (Unicode scalar values).
    pub column_start: usize,
    /// True when the span went through a macro expansion.
    pub expanded: bool,
}

#[derive(Debug, Deserialize)]
struct MessageFormat {
    reason: Option<String>,
    message: Option<CompilerMessage>,
}

#[derive(Debug, Deserialize)]
struct CompilerMessage {
    code: Option<Code>,
    level: Option<String>,
    message: Option<String>,
    spans: Option<Vec<SpanJson>>,
}

#[derive(Debug, Deserialize)]
struct Code {
    code: Option<String>,
}

#[derive(Debug, Deserialize)]
struct SpanJson {
    file_name: Option<String>,
    byte_start: Option<usize>,
    byte_end: Option<usize>,
    line_start: Option<usize>,
    column_start: Option<usize>,
    is_primary: Option<bool>,
    expansion: Option<serde_json::Value>,
}

/// One `cargo check` run: parsed diagnostics plus the process
/// outcome. Callers must not treat an empty diagnostic vector as a
/// clean compile when the command itself failed (lock failure,
/// manifest error, runner failure): that is a typed refusal, never
/// clean.
pub struct CheckOutput {
    /// Every parsed `compiler-message` diagnostic.
    pub diagnostics: Vec<Diagnostic>,
    /// The command exited successfully.
    pub success: bool,
    /// Process exit code, when available.
    pub code: Option<i32>,
    /// Last kilobyte of stderr (lossy).
    pub stderr_tail: String,
}

/// Run `<prefix> check --locked --all-targets --message-format=json`
/// plus the config args with `tree` as the working directory. Returns
/// every `compiler-message` diagnostic. A failing check is not an
/// error here: diagnostics are the product.
pub fn run_check(
    tree: &Path,
    config: &Config,
    prefix: &[String],
) -> Result<CheckOutput, RegroupError> {
    let (program, rest) = prefix.split_first().expect("cargo prefix is never empty");
    let mut command = Command::new(program);
    command
        .args(rest)
        .arg("check")
        .arg("--locked")
        .arg("--all-targets")
        .arg("--message-format=json")
        .args(&config.args)
        .current_dir(tree);
    let output = command.output().map_err(|error| RegroupError::Cargo {
        config: config.name.clone(),
        message: format!("cannot run {}: {error}", prefix.join(" ")),
    })?;
    let stdout = String::from_utf8_lossy(&output.stdout);
    let mut out = Vec::new();
    for (index, line) in stdout.lines().enumerate() {
        let line = line.trim();
        if line.is_empty() {
            continue;
        }
        let parsed: MessageFormat =
            serde_json::from_str(line).map_err(|error| RegroupError::Cargo {
                config: config.name.clone(),
                message: format!("line {} is not JSON: {error}", index + 1),
            })?;
        if parsed.reason.as_deref() != Some("compiler-message") {
            continue;
        }
        let Some(message) = parsed.message else {
            continue;
        };
        let mut spans = Vec::new();
        for span in message.spans.unwrap_or_default() {
            if span.is_primary != Some(true) {
                continue;
            }
            let (
                Some(file),
                Some(byte_start),
                Some(byte_end),
                Some(line_start),
                Some(column_start),
            ) = (
                span.file_name,
                span.byte_start,
                span.byte_end,
                span.line_start,
                span.column_start,
            )
            else {
                continue;
            };
            spans.push(DiagSpan {
                file,
                byte_start,
                byte_end,
                line_start,
                column_start,
                expanded: span.expansion.is_some(),
            });
        }
        out.push(Diagnostic {
            code: message.code.and_then(|code| code.code),
            level: message.level.unwrap_or_default(),
            message: message.message.unwrap_or_default(),
            spans,
        });
    }
    let start = output.stderr.len().saturating_sub(1024);
    Ok(CheckOutput {
        diagnostics: out,
        success: output.status.success(),
        code: output.status.code(),
        stderr_tail: String::from_utf8_lossy(&output.stderr[start..]).into_owned(),
    })
}

/// How a diagnostic classifies for the rewrite loop.
#[derive(Debug, Clone)]
pub enum Classified {
    /// An E0609 site: insert `.component` at the span.
    Field {
        /// Moved field name.
        field: String,
        /// Owning component field name.
        comp: String,
        /// The single primary span.
        span: DiagSpan,
    },
    /// An E0599 site (lift only): insert `.component` at the span.
    Method {
        /// Lifted method name.
        method: String,
        /// Owning component field name.
        comp: String,
        /// The single primary span.
        span: DiagSpan,
    },
    /// A struct-literal or pattern site naming a moved member: the tool
    /// cannot restructure literals or patterns, so this is a refusal.
    LiteralOrPattern {
        /// Refusal kind: `literal_site` or `pattern_site`.
        kind: &'static str,
        /// Member name.
        name: String,
        /// The single primary span, when usable.
        span: Option<DiagSpan>,
    },
    /// A diagnostic naming a moved member on an unmodelled type: the
    /// member matches but the type text is not one of the proof's
    /// accepted spellings, so this is a refusal naming the observed
    /// text (a foreign `Engine`, or a `diag_path` to set).
    TypeMismatch {
        /// Moved member name.
        name: String,
        /// Observed type text, verbatim.
        observed: String,
        /// Diagnostic code, when present.
        code: Option<String>,
        /// The single primary span, when usable.
        span: Option<DiagSpan>,
    },
    /// An error that is not a rewrite: named in the fixpoint refusal.
    OtherError {
        /// The diagnostic, verbatim.
        diagnostic: Diagnostic,
    },
    /// Warnings and notes: ignored by the loop.
    NonError {
        /// The diagnostic, verbatim.
        diagnostic: Diagnostic,
    },
}

/// Classify one diagnostic. `fields` maps moved field -> component,
/// `methods` maps lifted method -> component (empty outside `lift`).
/// Type identity comes from the uniqueness `proof`: only its exact
/// spellings rewrite.
pub fn classify(
    diagnostic: &Diagnostic,
    proof: &EngineProof,
    fields: &BTreeMap<&str, &str>,
    methods: &BTreeMap<&str, &str>,
) -> Classified {
    if diagnostic.level != "error" {
        return Classified::NonError {
            diagnostic: diagnostic.clone(),
        };
    }
    match diagnostic.code.as_deref() {
        Some("E0609") => classify_e0609(diagnostic, proof, fields),
        // E0615 (method value taken) with a moved name is a field
        // access: methods are not values, so on a green base tree the
        // site read the field. Same-name field/method pairs
        // (`loader_arms`, `expected_target_exit`) surface here.
        Some("E0615") => classify_e0615(diagnostic, proof, fields),
        Some("E0599") => classify_e0599(diagnostic, proof, fields, methods),
        Some("E0560") => classify_member(diagnostic, proof, fields, methods, "literal_site"),
        Some("E0026") => classify_member(diagnostic, proof, fields, methods, "pattern_site"),
        Some("E0616") => classify_member(diagnostic, proof, fields, methods, "field_private"),
        _ => Classified::OtherError {
            diagnostic: diagnostic.clone(),
        },
    }
}

/// Proof that exactly one type named the target exists tree-wide,
/// in the spec's target file. The diagnostic matcher takes this
/// token instead of a bare name, so no call site can classify
/// without the uniqueness proof. Carries the accepted exact
/// spellings: bare `name`, plus the spec's `diag_path` when set.
pub struct EngineProof {
    pub(crate) paths: Vec<String>,
}

impl EngineProof {
    /// Accepted spellings, for refusal details.
    pub fn wanted(&self) -> String {
        self.paths
            .iter()
            .map(|path| format!("`{path}`"))
            .collect::<Vec<_>>()
            .join(", ")
    }
}

/// One same-named type definition found by the uniqueness scan.
struct EngineDef {
    file: PathBuf,
    line: usize,
    kind: &'static str,
}

/// Collector for same-named type definitions at every nesting
/// level: top-level items, inline modules, function bodies, impl
/// and trait bodies, associated types, and foreign types. A bare
/// `Engine` in diagnostics could resolve to any of these, so all
/// of them count toward the one-definition proof. Macro
/// expansions are opaque to syn and stay outside the syntactic
/// proof (see below).
struct EngineDefCollector<'a> {
    name: &'a str,
    defs: Vec<(usize, &'static str)>,
}

impl<'ast> syn::visit::Visit<'ast> for EngineDefCollector<'ast> {
    fn visit_item(&mut self, node: &'ast syn::Item) {
        if let Some((ident, kind)) = crate::files::type_item_kind(node)
            && ident == self.name
        {
            let (line, _) = crate::files::node_lines(node);
            self.defs.push((line, kind));
        }
        syn::visit::visit_item(self, node);
    }

    fn visit_impl_item_type(&mut self, node: &'ast syn::ImplItemType) {
        if node.ident == self.name {
            self.defs
                .push((node.ident.span().start().line, "assoc type"));
        }
        syn::visit::visit_impl_item_type(self, node);
    }

    fn visit_trait_item_type(&mut self, node: &'ast syn::TraitItemType) {
        if node.ident == self.name {
            self.defs
                .push((node.ident.span().start().line, "assoc type"));
        }
        syn::visit::visit_trait_item_type(self, node);
    }

    fn visit_foreign_item(&mut self, node: &'ast syn::ForeignItem) {
        if let syn::ForeignItem::Type(item) = node
            && item.ident == self.name
        {
            self.defs
                .push((item.ident.span().start().line, "extern type"));
        }
        syn::visit::visit_foreign_item(self, node);
    }
}

/// Prove tree-wide type identity for the target: exactly one
/// struct/enum/union/trait/type-alias named `spec.target.name`
/// exists at any nesting level, and it is a struct, enum or union
/// in the spec's target file. Anything else is a typed refusal
/// (fail closed: a second `Engine` anywhere could spell the
/// diagnostics the matcher reads). IO/parse failures refuse too:
/// an unscanned tree proves nothing.
///
/// Residual, decided explicitly: macro expansions are opaque, so
/// a macro-generated `Engine` is outside this syntactic proof. A
/// textual audit of the v0.7.3 tree found no macro body defining
/// one (the only syntactic match tree-wide is the target itself),
/// and a blanket refusal on item-position macros is infeasible
/// (289 in-tree, mostly test generators). If expansion-proof
/// identity is ever required, that needs a controller decision;
/// until then the proof covers every syntactic definition.
/// External crates are out of scope as before: the proof is over
/// the tree.
pub fn prove_engine_unique(
    tree: &Path,
    spec: &crate::spec::Spec,
) -> Result<EngineProof, crate::report::Record> {
    use crate::report::Record;
    let name = spec.target.name.as_str();
    let mut defs = Vec::new();
    for rel in crate::files::rust_files(tree).map_err(|error| {
        Record::plain(
            "io_error",
            format!("identity scan cannot walk tree: {error}"),
        )
    })? {
        // Excluded trees are not part of the struct's build (tool
        // fixtures declare their own same-named structs).
        if spec
            .guard_exclude
            .iter()
            .any(|pattern| crate::files::matches_glob(pattern, &rel))
        {
            continue;
        }
        let full = tree.join(&rel);
        let text = crate::read_text(&full).map_err(|error| {
            Record::plain(
                "io_error",
                format!(
                    "identity scan cannot read {rel}: {error}",
                    rel = rel.display()
                ),
            )
        })?;
        let file: syn::File = syn::parse_str(&text).map_err(|error| {
            Record::site(
                "parse_refusal",
                &rel,
                1,
                1,
                format!("identity scan cannot parse: {error}"),
            )
        })?;
        let mut collector = EngineDefCollector {
            name,
            defs: Vec::new(),
        };
        syn::visit::visit_file(&mut collector, &file);
        for (line, kind) in collector.defs {
            defs.push(EngineDef {
                file: rel.clone(),
                line,
                kind,
            });
        }
    }
    defs.sort_by(|a, b| (&a.file, a.line).cmp(&(&b.file, b.line)));
    let here = defs
        .iter()
        .filter(|def| def.file == spec.target.file)
        .count();
    let all: Vec<String> = defs
        .iter()
        .map(|def| format!("{}:{} ({})", def.file.display(), def.line, def.kind))
        .collect();
    if defs.len() != 1 || here != 1 {
        let detail = if defs.is_empty() {
            format!("no type named `{name}` in the tree")
        } else {
            format!(
                "{} types named `{name}` (want exactly one, in {}): {}",
                defs.len(),
                spec.target.file.display(),
                all.join(", ")
            )
        };
        return Err(Record::plain("engine_identity", detail));
    }
    let only = &defs[0];
    if !matches!(only.kind, "struct" | "enum" | "union") {
        return Err(Record::plain(
            "engine_identity",
            format!(
                "only `{name}` is a {} at {}:{}, not a struct/enum/union",
                only.kind,
                only.file.display(),
                only.line
            ),
        ));
    }
    let mut paths = vec![name.to_string()];
    if let Some(diag) = spec.target.diag_path.as_deref()
        && diag != name
    {
        paths.push(diag.to_string());
    }
    Ok(EngineProof { paths })
}

/// True when `text` is exactly one of the proof's accepted spellings
/// behind references or a `Box`: `&Engine`, `&mut engine::Engine`,
/// `&'a Engine`, `Box<Engine>`. Raw pointers are not references and
/// fail closed, as do generics, tuples, trait objects, closures and
/// other paths. Parsed with `syn`: peeling is structural, so
/// lifetimes, nesting and spacing cannot confuse it.
pub fn is_struct_type(text: &str, proof: &EngineProof) -> bool {
    let Ok(parsed) = syn::parse_str::<syn::Type>(text) else {
        return false;
    };
    let mut ty = &parsed;
    loop {
        match ty {
            syn::Type::Reference(reference) => {
                ty = &reference.elem;
            }
            syn::Type::Path(path) => match single_box_inner(path) {
                Some(inner) => {
                    ty = inner;
                }
                None => break,
            },
            _ => break,
        }
    }
    let syn::Type::Path(path) = ty else {
        return false;
    };
    if path.qself.is_some() || path.path.leading_colon.is_some() {
        return false;
    }
    let mut segments = Vec::new();
    for segment in &path.path.segments {
        if !matches!(segment.arguments, syn::PathArguments::None) {
            return false;
        }
        segments.push(segment.ident.to_string());
    }
    let spelled = segments.join("::");
    proof.paths.iter().any(|path| path == &spelled)
}

/// The inner type of exactly `Box<T>` (one type argument, no
/// qualifier, no leading colon): the only peelable path.
fn single_box_inner(path: &syn::TypePath) -> Option<&syn::Type> {
    if path.qself.is_some() || path.path.leading_colon.is_some() {
        return None;
    }
    let mut segments = path.path.segments.iter();
    let first = segments.next()?;
    if first.ident != "Box" || segments.next().is_some() {
        return None;
    }
    let syn::PathArguments::AngleBracketed(args) = &first.arguments else {
        return None;
    };
    if args.args.len() != 1 {
        return None;
    }
    let syn::GenericArgument::Type(inner) = &args.args[0] else {
        return None;
    };
    Some(inner)
}

/// Parse `` no field `f` on type `T` ``.
fn parse_no_field_on(message: &str) -> Option<(&str, &str)> {
    let rest = message.strip_prefix("no field `")?;
    let (field, rest) = rest.split_once('`')?;
    let rest = rest.strip_prefix(" on type `")?;
    let (ty, rest) = rest.split_once('`')?;
    if rest.is_empty() {
        Some((field, ty))
    } else {
        None
    }
}

/// Parse `` attempted to take value of method `m` on type `T` ``.
fn parse_method_value(message: &str) -> Option<(&str, &str)> {
    let rest = message.strip_prefix("attempted to take value of method `")?;
    let (method, rest) = rest.split_once('`')?;
    let rest = rest.strip_prefix(" on type `")?;
    let (ty, rest) = rest.split_once('`')?;
    if rest.is_empty() {
        Some((method, ty))
    } else {
        None
    }
}

/// Parse `` field `f` of struct `S` is private `` (returns type,
/// then field, like [`parse_has_no_field`]).
fn parse_field_private(message: &str) -> Option<(&str, &str)> {
    let rest = message.strip_prefix("field `")?;
    let (field, rest) = rest.split_once('`')?;
    let rest = rest.strip_prefix(" of struct `")?;
    let (ty, rest) = rest.split_once('`')?;
    if rest == " is private" {
        Some((ty, field))
    } else {
        None
    }
}

/// Parse `` no method named `m` found for ... `T` ... ``. The
/// receiver renders as `struct`, `enum`, `union`, `type`, a bare
/// path, or (for references) `mutable reference` / `shared
/// reference` / `reference`. Anything else fails closed.
fn parse_no_method(message: &str) -> Option<(&str, &str)> {
    let rest = message.strip_prefix("no method named `")?;
    let (method, rest) = rest.split_once('`')?;
    let rest = rest.strip_prefix(" found for ")?;
    let rest = rest
        .strip_prefix("struct `")
        .or_else(|| rest.strip_prefix("enum `"))
        .or_else(|| rest.strip_prefix("union `"))
        .or_else(|| rest.strip_prefix("type `"))
        .or_else(|| rest.strip_prefix("mutable reference `"))
        .or_else(|| rest.strip_prefix("shared reference `"))
        .or_else(|| rest.strip_prefix("reference `"))
        .or_else(|| rest.strip_prefix('`'))?;
    let (ty, _) = rest.split_once('`')?;
    Some((method, ty))
}

/// Parse `` struct `S` has no field named `f` `` (E0560/E0026 shape).
fn parse_has_no_field(message: &str) -> Option<(&str, &str)> {
    for prefix in ["struct `", "variant `"] {
        if let Some(rest) = message.strip_prefix(prefix) {
            let (ty, rest) = rest.split_once('`')?;
            let rest = rest.strip_prefix(" has no field named `")?;
            let (field, rest) = rest.split_once('`')?;
            if rest.is_empty() {
                return Some((ty, field));
            }
        }
    }
    None
}

/// The single usable primary span, if there is exactly one and it went
/// through no macro expansion.
fn single_plain_span(diagnostic: &Diagnostic) -> Option<DiagSpan> {
    if diagnostic.spans.len() != 1 {
        return None;
    }
    let span = diagnostic.spans[0].clone();
    if span.expanded { None } else { Some(span) }
}

/// A moved member on an unmodelled type: immediate named refusal
/// (our rewrites can never resolve it).
fn type_mismatch(diagnostic: &Diagnostic, name: &str, ty: &str) -> Classified {
    Classified::TypeMismatch {
        name: name.to_string(),
        observed: ty.to_string(),
        code: diagnostic.code.clone(),
        span: single_plain_span(diagnostic),
    }
}

fn classify_e0609(
    diagnostic: &Diagnostic,
    proof: &EngineProof,
    fields: &BTreeMap<&str, &str>,
) -> Classified {
    let other = || Classified::OtherError {
        diagnostic: diagnostic.clone(),
    };
    let Some((field, ty)) = parse_no_field_on(&diagnostic.message) else {
        return other();
    };
    let Some(comp) = fields.get(field) else {
        return other();
    };
    if !is_struct_type(ty, proof) {
        return type_mismatch(diagnostic, field, ty);
    }
    let Some(span) = single_plain_span(diagnostic) else {
        return other();
    };
    Classified::Field {
        field: field.to_string(),
        comp: comp.to_string(),
        span,
    }
}

fn classify_e0615(
    diagnostic: &Diagnostic,
    proof: &EngineProof,
    fields: &BTreeMap<&str, &str>,
) -> Classified {
    let other = || Classified::OtherError {
        diagnostic: diagnostic.clone(),
    };
    let Some((field, ty)) = parse_method_value(&diagnostic.message) else {
        return other();
    };
    let Some(comp) = fields.get(field) else {
        return other();
    };
    if !is_struct_type(ty, proof) {
        return type_mismatch(diagnostic, field, ty);
    }
    let Some(span) = single_plain_span(diagnostic) else {
        return other();
    };
    Classified::Field {
        field: field.to_string(),
        comp: comp.to_string(),
        span,
    }
}

fn classify_e0599(
    diagnostic: &Diagnostic,
    proof: &EngineProof,
    fields: &BTreeMap<&str, &str>,
    methods: &BTreeMap<&str, &str>,
) -> Classified {
    let other = || Classified::OtherError {
        diagnostic: diagnostic.clone(),
    };
    let Some((method, ty)) = parse_no_method(&diagnostic.message) else {
        return other();
    };
    let moved = methods.contains_key(method) || fields.contains_key(method);
    if !moved {
        return other();
    }
    if !is_struct_type(ty, proof) {
        return type_mismatch(diagnostic, method, ty);
    }
    let Some(span) = single_plain_span(diagnostic) else {
        return other();
    };
    // Methods first: call syntax resolves to the method when both a
    // lifted method and a moved field share the name.
    if let Some(comp) = methods.get(method) {
        return Classified::Method {
            method: method.to_string(),
            comp: comp.to_string(),
            span,
        };
    }
    // Otherwise a moved field called as a value (fn-pointer field):
    // only the regroup could have broken it on a green tree.
    let Some(comp) = fields.get(method) else {
        return other();
    };
    Classified::Field {
        field: method.to_string(),
        comp: comp.to_string(),
        span,
    }
}

fn classify_member(
    diagnostic: &Diagnostic,
    proof: &EngineProof,
    fields: &BTreeMap<&str, &str>,
    methods: &BTreeMap<&str, &str>,
    kind: &'static str,
) -> Classified {
    let other = || Classified::OtherError {
        diagnostic: diagnostic.clone(),
    };
    let parsed = if kind == "field_private" {
        parse_field_private(&diagnostic.message)
    } else {
        parse_has_no_field(&diagnostic.message)
    };
    let Some((ty, name)) = parsed else {
        return other();
    };
    if !fields.contains_key(name) && !methods.contains_key(name) {
        return other();
    }
    if !is_struct_type(ty, proof) {
        return type_mismatch(diagnostic, name, ty);
    }
    Classified::LiteralOrPattern {
        kind,
        name: name.to_string(),
        span: single_plain_span(diagnostic),
    }
}

/// Resolve a rustc-reported file name against `tree` to a clean
/// tree-relative path. Fails closed on anything that could escape:
/// any `..` component anywhere (relative `src/../../x` or absolute
/// non-normalized), absolute paths outside the canonicalized tree
/// root, empty results, and paths traversing symlink components out
/// of the tree (proven by canonicalizing the joined candidate).
/// Missing files also fail: an unscanned file proves nothing.
pub fn resolve_span_file(tree: &Path, reported: &str) -> Option<PathBuf> {
    use std::path::Component;
    let candidate = Path::new(reported);
    if candidate
        .components()
        .any(|part| matches!(part, Component::ParentDir))
    {
        return None;
    }
    let root = std::fs::canonicalize(tree).ok()?;
    let rel = if candidate.is_absolute() {
        let stripped = candidate.strip_prefix(&root).ok()?;
        if stripped
            .components()
            .any(|part| !matches!(part, Component::Normal(_)))
        {
            return None;
        }
        stripped.to_path_buf()
    } else {
        if candidate
            .components()
            .any(|part| matches!(part, Component::Prefix(_) | Component::RootDir))
        {
            return None;
        }
        candidate
            .components()
            .filter_map(|part| match part {
                Component::Normal(piece) => Some(piece),
                _ => None,
            })
            .collect()
    };
    if rel.as_os_str().is_empty() {
        return None;
    }
    // Physical containment: no symlink component may lead outside.
    let canon = std::fs::canonicalize(root.join(&rel)).ok()?;
    canon.strip_prefix(&root).ok()?;
    Some(rel)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn diag(code: &str, message: &str) -> Diagnostic {
        Diagnostic {
            code: Some(code.to_string()),
            level: "error".to_string(),
            message: message.to_string(),
            spans: vec![DiagSpan {
                file: "src/discovery/engine.rs".to_string(),
                byte_start: 10,
                byte_end: 21,
                line_start: 1,
                column_start: 11,
                expanded: false,
            }],
        }
    }

    fn proof(paths: &[&str]) -> EngineProof {
        EngineProof {
            paths: paths.iter().map(ToString::to_string).collect(),
        }
    }

    #[test]
    fn struct_types() {
        // Default proof (no diag_path): bare `Engine` only.
        let bare = proof(&["Engine"]);
        for yes in [
            "Engine",
            "&Engine",
            "&mut Engine",
            "&'a Engine",
            "&'a mut Engine",
            "Box<Engine>",
            "Box<Box<Engine>>",
            "&&Engine",
        ] {
            assert!(is_struct_type(yes, &bare), "{yes}");
        }
        for no in [
            "engine::Engine",
            "other::Engine",
            "crate::discovery::engine::Engine",
            "Engines",
            "MyEngine",
            "Engine2",
            "Option<Engine>",
            "&Option<Engine>",
            "Vec<Engine>",
            "dyn Engine",
            "(Engine, Engine)",
            "Engine<String>",
            "Engine<'static>",
            "Box<Engine, Global>",
            "*mut Engine",
            "*const Engine",
            "",
        ] {
            assert!(!is_struct_type(no, &bare), "{no:?}");
        }
        // Explicit diag_path: exactly it plus bare.
        let qualified = proof(&["Engine", "engine::Engine"]);
        for yes in [
            "Engine",
            "&Engine",
            "engine::Engine",
            "&mut engine::Engine",
            "Box<Engine>",
            "Box<&mut engine::Engine>",
        ] {
            assert!(is_struct_type(yes, &qualified), "{yes}");
        }
        for no in [
            "other::Engine",
            "crate::other::Engine",
            "dep::Engine",
            "engine2::Engine",
            "crate::discovery::engine::Engine",
            "Engines",
            "Option<Engine>",
            "dyn Engine",
            "",
        ] {
            assert!(!is_struct_type(no, &qualified), "{no:?}");
        }
    }

    #[test]
    fn e0609_shapes() {
        let fields: BTreeMap<&str, &str> = [("trace_seeds", "trace")].into_iter().collect();
        let empty: BTreeMap<&str, &str> = BTreeMap::new();
        let proof = proof(&["Engine", "engine::Engine"]);
        let hit = diag(
            "E0609",
            "no field `trace_seeds` on type `&mut engine::Engine`",
        );
        assert!(matches!(
            classify(&hit, &proof, &fields, &empty),
            Classified::Field { .. }
        ));
        // Another type's field is not a rewrite.
        let other = diag("E0609", "no field `trace_seeds` on type `&Candidate`");
        assert!(matches!(
            classify(&other, &proof, &fields, &empty),
            Classified::TypeMismatch { .. }
        ));
        // An unmoved field on Engine is not a rewrite.
        let unmoved = diag("E0609", "no field `views` on type `Engine`");
        assert!(matches!(
            classify(&unmoved, &proof, &fields, &empty),
            Classified::OtherError { .. }
        ));
        // A moved field on a foreign Engine refuses by name.
        let foreign = diag("E0609", "no field `trace_seeds` on type `&other::Engine`");
        assert!(matches!(
            classify(&foreign, &proof, &fields, &empty),
            Classified::TypeMismatch { .. }
        ));
    }

    #[test]
    fn e0599_and_literals() {
        let fields: BTreeMap<&str, &str> = [("trace_seeds", "trace")].into_iter().collect();
        let methods: BTreeMap<&str, &str> = [("service", "trace")].into_iter().collect();
        let proof = proof(&["Engine", "engine::Engine"]);
        let hit = diag(
            "E0599",
            "no method named `service` found for struct `engine::Engine` in the current scope",
        );
        assert!(matches!(
            classify(&hit, &proof, &fields, &methods),
            Classified::Method { .. }
        ));
        let lit = diag("E0560", "struct `Engine` has no field named `trace_seeds`");
        assert!(matches!(
            classify(&lit, &proof, &fields, &methods),
            Classified::LiteralOrPattern {
                kind: "literal_site",
                ..
            }
        ));
        // E0599 is inert without a lifted set.
        assert!(matches!(
            classify(&hit, &proof, &fields, &BTreeMap::new()),
            Classified::OtherError { .. }
        ));
        // A lifted method on a foreign Engine refuses by name.
        let foreign = diag(
            "E0599",
            "no method named `service` found for struct `other::Engine` in the current scope",
        );
        assert!(matches!(
            classify(&foreign, &proof, &fields, &methods),
            Classified::TypeMismatch { .. }
        ));
        // A moved field in a foreign literal refuses by name.
        let foreign_lit = diag(
            "E0560",
            "struct `other::Engine` has no field named `trace_seeds`",
        );
        assert!(matches!(
            classify(&foreign_lit, &proof, &fields, &methods),
            Classified::TypeMismatch { .. }
        ));
    }

    #[test]
    fn e0599_reference_phrasing() {
        let methods: BTreeMap<&str, &str> = [("advance", "trace")].into_iter().collect();
        let empty: BTreeMap<&str, &str> = BTreeMap::new();
        let proof = proof(&["Engine", "engine::Engine"]);
        for message in [
            "no method named `advance` found for mutable reference `&mut engine::Engine` in the current scope",
            "no method named `advance` found for shared reference `&engine::Engine` in the current scope",
        ] {
            let diag = diag("E0599", message);
            assert!(
                matches!(
                    classify(&diag, &proof, &empty, &methods),
                    Classified::Method { .. }
                ),
                "{message}"
            );
        }
    }

    #[test]
    fn e0615_e0599_field_and_e0616() {
        let fields: BTreeMap<&str, &str> = [("trace_seeds", "trace")].into_iter().collect();
        let empty: BTreeMap<&str, &str> = BTreeMap::new();
        let proof = proof(&["Engine", "engine::Engine"]);
        // E0615 with a moved name is a field access (same-name pair).
        let value = diag(
            "E0615",
            "attempted to take value of method `trace_seeds` on type `&mut engine::Engine`",
        );
        assert!(matches!(
            classify(&value, &proof, &fields, &empty),
            Classified::Field { .. }
        ));
        // E0615 on a foreign Engine refuses by name.
        let foreign_value = diag(
            "E0615",
            "attempted to take value of method `trace_seeds` on type `&other::Engine`",
        );
        assert!(matches!(
            classify(&foreign_value, &proof, &fields, &empty),
            Classified::TypeMismatch { .. }
        ));
        // E0599 with a moved field (fn-pointer call) rewrites too.
        let called = diag(
            "E0599",
            "no method named `trace_seeds` found for struct `engine::Engine` in the current scope",
        );
        assert!(matches!(
            classify(&called, &proof, &fields, &empty),
            Classified::Field { .. }
        ));
        // E0599 with a moved field on a foreign Engine refuses by name.
        let foreign_called = diag(
            "E0599",
            "no method named `trace_seeds` found for struct `other::Engine` in the current scope",
        );
        assert!(matches!(
            classify(&foreign_called, &proof, &fields, &empty),
            Classified::TypeMismatch { .. }
        ));
        // E0616 refuses with its own kind.
        let private = diag(
            "E0616",
            "field `trace_seeds` of struct `engine::Engine` is private",
        );
        assert!(matches!(
            classify(&private, &proof, &fields, &empty),
            Classified::LiteralOrPattern {
                kind: "field_private",
                ..
            }
        ));
        // E0616 on a foreign Engine refuses by name.
        let foreign_private = diag(
            "E0616",
            "field `trace_seeds` of struct `other::Engine` is private",
        );
        assert!(matches!(
            classify(&foreign_private, &proof, &fields, &empty),
            Classified::TypeMismatch { .. }
        ));
        // E0026 patterns refuse, and refuse by name on foreign types.
        let pattern = diag(
            "E0026",
            "struct `engine::Engine` has no field named `trace_seeds`",
        );
        assert!(matches!(
            classify(&pattern, &proof, &fields, &empty),
            Classified::LiteralOrPattern {
                kind: "pattern_site",
                ..
            }
        ));
        let foreign_pattern = diag(
            "E0026",
            "struct `other::Engine` has no field named `trace_seeds`",
        );
        assert!(matches!(
            classify(&foreign_pattern, &proof, &fields, &empty),
            Classified::TypeMismatch { .. }
        ));
    }
}
