//! SPDX-License-Identifier: GPL-3.0-or-later
//! SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
//! split-from: crates/devtools/regroup/src/verify.rs

use super::*;

/// The 2021 std prelude value/type names (the 2024 prelude adds no
/// more of these kinds; pinned with the lane's toolchain): idents that
/// resolve without any import. Used only to excuse provided-but-prelude
/// idents from chunk-use demand, so a redundant prelude import in the
/// struct file does not force a use `apply` never adds. Staleness fails
/// closed (over-refusal on redundant imports, never a missed proof).
pub(super) fn prelude_ambient(name: &str) -> bool {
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
pub(super) struct OwnerScope {
    /// Idents bound plainly (uses and items).
    pub(super) plain: BTreeSet<String>,
    /// Idents bound only behind `cfg`/`cfg_attr` (feature-dependent).
    pub(super) cfg_gated: BTreeSet<String>,
    /// A top-level glob use exists (scope unknowable beyond named binds).
    pub(super) has_glob: bool,
}

/// True for `cfg`/`cfg_attr` attributes (feature-dependent scope).
pub(super) fn is_cfg_attr(attr: &syn::Attribute) -> bool {
    attr.path().is_ident("cfg") || attr.path().is_ident("cfg_attr")
}

/// Collect owner scope from the parsed head owner file. `run_lines`
/// holds the 1-based lines of fresh-chunk use-runs in this file
/// (excluded: circular to assume); every other top-level use and
/// every top-level item counts.
pub(super) fn owner_scope(owner_file: &syn::File, run_lines: &BTreeSet<usize>) -> OwnerScope {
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
pub(super) fn scope_item(scope: &mut OwnerScope, ident: &syn::Ident, attrs: &[syn::Attribute]) {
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
pub(super) fn chunk_type_idents(chunk: &syn::ItemStruct) -> BTreeSet<String> {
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
pub(super) fn struct_use_candidates(
    base_text: &str,
    base_lex: &Lexed,
) -> Vec<(String, BTreeSet<String>)> {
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
pub(super) fn expected_chunk_uses(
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
pub(super) fn check_chunk(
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
    let base_chunk = chunk_span(base_text, base_lex, file, &comp.struct_name, &|line_no| {
        base_lex.line_opens_use(base_text, line_no)
    });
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
    let expected_block = match crate::apply::emit_chunk_block(base_shape, comp, &spec.target.file) {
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
