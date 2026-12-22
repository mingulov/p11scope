//! SPDX-License-Identifier: GPL-3.0-or-later
//! SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
//! split-from: crates/devtools/regroup/src/apply.rs

use super::*;

/// Undo a regroup: fields move back (visibility comes from the
/// reference, with the content asserted equal), the constructor
/// un-nests, `.component` segments are stripped, guard updates are
/// reversed. No cargo runs; the caller byte-compares against the base.
pub(super) fn apply_inverse(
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

/// One pending component slot inside the replayed region: virtual
/// pristine line (its first field's first line), current span length,
/// and expected edge lines.
pub(super) struct PendingSlot {
    /// Last pristine line of the pending field (skip to here).
    pub(super) plast: usize,
    /// Current lines the slot occupies.
    pub(super) span_len: usize,
    /// Expected first current line.
    pub(super) first_text: String,
    /// Expected last current line.
    pub(super) last_text: String,
}

/// Replay pristine interior lines, restoring moved runs and carrying
/// pending slots: every other line must match the current body byte
/// for byte (`rest` starts as the current interior minus this
/// comp's slot span). Positions come from the reference; content
/// comes from the current tree (keeps) or the reference (restored
/// declarations, for visibility). Any drift refuses: the tree is not
/// a forward product.
#[allow(clippy::too_many_arguments)]
pub(super) fn replay_interior(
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
pub(super) fn preview(line: &str) -> String {
    line.chars().take(120).collect()
}

/// Split a nested component block (`trace: TraceState { ... },`)
/// into per-entry unnested texts keyed by entry name. Parses the
/// nested struct literal so multi-line entries split exactly; entry
/// names must be the component's fields exactly.
pub(super) fn split_nested_entries(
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
    nested.push("}\n".to_string());
    let joined = nested.concat();
    let expr: syn::Expr =
        syn::parse_str(&joined).map_err(|error| err(format!("nested unparsable: {error}")))?;
    let syn::Expr::Struct(literal) = expr else {
        return Err(err("nested is not a struct literal".to_string()));
    };
    if literal.rest.is_some() {
        return Err(err("nested rest `..` is not modelled".to_string()));
    }
    let nested_lines: Vec<&str> = joined.split_inclusive('\n').collect();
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
        let first = crate::files::item_first_line(&nested_lines, &field.attrs, start.min(end));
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
pub(super) fn last_backquoted_ident(message: &str) -> Option<String> {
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
