//! SPDX-License-Identifier: GPL-3.0-or-later
//! SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
//! split-from: crates/devtools/regroup/src/apply.rs

use super::*;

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

/// A carried line prepared for emission into a rebuilt region: the
/// terminator is preserved; an unterminated line (it sat at EOF)
/// gains `\n`, since it no longer does.
pub(super) fn emit_line(line: &str) -> String {
    if line.ends_with('\n') {
        line.to_string()
    } else {
        format!("{line}\n")
    }
}

/// Rebuild the struct-item region: base region lines minus moved
/// declarations plus one `<comp>: <Struct>,` line per moved component
/// at its first moved field. Carried lines keep exact bytes;
/// synthetic lines end with `\n` (forward's canonical emission).
/// Shared by `apply` (writes it) and `verify` (compares it exactly).
/// `None` on packed layouts (two components claiming one line).
pub(crate) fn rebuild_struct_region(
    base_lines: &[&str],
    base_first: usize,
    base_last: usize,
    shape: &StructShape,
    comps: &[&ComponentSpec],
) -> Option<Vec<String>> {
    let index = shape.field_index();
    let mut owner: BTreeMap<usize, &str> = BTreeMap::new();
    let mut comp_at: BTreeMap<usize, &ComponentSpec> = BTreeMap::new();
    for comp in comps {
        if !comp
            .fields
            .iter()
            .all(|field| index.contains_key(field.as_str()))
        {
            continue;
        }
        let mut first = usize::MAX;
        for field in &comp.fields {
            let decl = &shape.fields[index[field.as_str()]];
            first = first.min(decl.first_line);
            for line in decl.first_line..=decl.last_line {
                if owner.insert(line, comp.field.as_str()).is_some() {
                    // Packed: two components claim one line.
                    return None;
                }
            }
        }
        if comp_at.insert(first, comp).is_some() {
            return None;
        }
    }
    let mut expected: Vec<String> = Vec::new();
    for number in base_first..=base_last {
        if let Some(comp) = comp_at.get(&number) {
            expected.push(format!(
                "{}{}: {},\n",
                shape.field_indent, comp.field, comp.struct_name
            ));
        }
        if !owner.contains_key(&number) {
            expected.push(base_lines.get(number - 1)?.to_string());
        }
    }
    Some(expected)
}

/// Rebuild the constructor-literal region: moved entries nested under
/// their component in base relative order, re-indented one level.
/// Carried lines keep exact bytes (re-indented entries keep their
/// terminators); synthetic open/close lines end with `\n`. Shared by
/// `apply` and `verify`. `None` on packed layouts.
pub(crate) fn rebuild_ctor_region(
    base_lines: &[&str],
    base_first: usize,
    base_last: usize,
    shape: &StructShape,
    comps: &[&ComponentSpec],
) -> Option<Vec<String>> {
    let entry_index = shape.entry_index();
    let mut owner: BTreeMap<usize, &str> = BTreeMap::new();
    let mut nested_at: BTreeMap<usize, Vec<String>> = BTreeMap::new();
    for comp in comps {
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
        let first = shape.entries[*positions.first()?].first_line;
        let mut nested = vec![format!(
            "{}{}: {} {{\n",
            shape.entry_indent, comp.field, comp.struct_name
        )];
        for position in &positions {
            for line in &shape.entries[*position].text {
                nested.push(emit_line(&format!("    {line}")));
            }
            for line in shape.entries[*position].first_line..=shape.entries[*position].last_line {
                if owner.insert(line, comp.field.as_str()).is_some() {
                    return None;
                }
            }
        }
        nested.push(format!("{}}},\n", shape.entry_indent));
        if nested_at.insert(first, nested).is_some() {
            return None;
        }
    }
    let mut expected: Vec<String> = Vec::new();
    for number in base_first..=base_last {
        if let Some(nested) = nested_at.get(&number) {
            expected.extend(nested.iter().cloned());
        }
        if !owner.contains_key(&number) {
            expected.push(base_lines.get(number - 1)?.to_string());
        }
    }
    Some(expected)
}

/// Emit a component chunk block: `pub(super) struct` header, moved
/// declarations with `pub(super)` visibility in base order, closer.
/// Declaration lines come from the base struct with exact bytes
/// (visibility spliced into content, terminators preserved); the
/// header and closer end with `\n`. Shared by `apply` and `verify`.
pub(crate) fn emit_chunk_block(
    shape: &StructShape,
    comp: &ComponentSpec,
    struct_file: &Path,
) -> Result<Vec<String>, Record> {
    let index = shape.field_index();
    let mut positions: Vec<usize> = Vec::new();
    for field in &comp.fields {
        let Some(position) = index.get(field.as_str()) else {
            return Err(Record::plain(
                "field_missing",
                format!(
                    "component `{}`: `{field}` has no struct declaration",
                    comp.field
                ),
            ));
        };
        positions.push(*position);
    }
    positions.sort_unstable();
    let mut block = vec![format!("pub(super) struct {} {{\n", comp.struct_name)];
    for position in &positions {
        for decl_line in adjust_vis(&shape.fields[*position], comp, struct_file)? {
            block.push(emit_line(&decl_line));
        }
    }
    block.push("}\n".to_string());
    Ok(block)
}

/// A chunk use-run region's exact bytes: leading blank, sorted
/// unique uses, trailing blank (all `\n`-terminated); an empty run
/// is the single leading blank. Shared by forward (rebuilds the
/// region) and `verify` (compares it exactly).
pub(crate) fn chunk_run_text(uses_sorted_unique: &[String]) -> Vec<String> {
    if uses_sorted_unique.is_empty() {
        return vec!["\n".to_string()];
    }
    let mut out = vec!["\n".to_string()];
    for line in uses_sorted_unique {
        out.push(format!("{line}\n"));
    }
    out.push("\n".to_string());
    out
}
