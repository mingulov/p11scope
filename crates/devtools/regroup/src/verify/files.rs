//! SPDX-License-Identifier: GPL-3.0-or-later
//! SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
//! split-from: crates/devtools/regroup/src/verify.rs

use super::*;

/// Every regular file under `root`: verify compares the whole
/// tree with no skip list, so any change outside the declared move
/// set — including under `third-party/` — is a refusal. Symlinks
/// and other non-regular files have no provable contents and become
/// typed refusals instead of being silently skipped. (Clean build
/// artifacts out of scratch trees before verifying; the comparison
/// itself excludes nothing.)
pub(super) fn verify_files(root: &Path) -> Result<(BTreeSet<PathBuf>, Vec<Record>), RegroupError> {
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
                records.push(Record::file(
                    "non_regular_file",
                    &rel,
                    format!("{} is a symlink (contents unprovable)", rel.display()),
                ));
            } else {
                records.push(Record::file(
                    "non_regular_file",
                    &rel,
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

/// Attribute an applied pending guard rewrite to its component:
/// the first non-allowed component whose singleton table rewrites
/// the row, if any.
pub(super) fn pending_owner(
    base_text: &str,
    base_lex: &Lexed,
    row_line: usize,
    selected: &[&crate::spec::ComponentSpec],
    global: &BTreeMap<String, BTreeSet<String>>,
    allowed: &BTreeSet<&str>,
) -> Option<String> {
    for comp in selected {
        if allowed.contains(comp.field.as_str()) {
            continue;
        }
        let mut names: Vec<&str> = comp.fields.iter().map(String::as_str).collect();
        if let Some(methods) = global.get(comp.field.as_str()) {
            names.extend(methods.iter().map(String::as_str));
        }
        let table = InsertTable::new(&[(comp.field.as_str(), names.as_slice())]);
        if guard_row_expectations(base_text, base_lex, row_line, &table)
            .is_some_and(|expected| expected.count > 0)
        {
            return Some(comp.field.clone());
        }
    }
    None
}

/// Attribute a line-pair mismatch to a non-regrouped component:
/// re-prove the pair under each non-allowed component's singleton
/// table (fields plus its globally lifted methods). Returns the
/// first component whose insertions explain the pair, if any.
pub(super) fn attribute_insertion(
    base: &[u8],
    base_classes: &[crate::lex::Class],
    head: &[u8],
    head_classes: &[crate::lex::Class],
    selected: &[&crate::spec::ComponentSpec],
    global: &BTreeMap<String, BTreeSet<String>>,
    allowed: &BTreeSet<&str>,
) -> Option<String> {
    for comp in selected {
        if allowed.contains(comp.field.as_str()) {
            continue;
        }
        let mut names: Vec<&str> = comp.fields.iter().map(String::as_str).collect();
        if let Some(methods) = global.get(comp.field.as_str()) {
            names.extend(methods.iter().map(String::as_str));
        }
        let table = InsertTable::new(&[(comp.field.as_str(), names.as_slice())]);
        if matches!(
            check_line_pair(base, base_classes, head, head_classes, &table),
            LineCheck::Insertions(_)
        ) {
            return Some(comp.field.clone());
        }
    }
    None
}

#[allow(clippy::too_many_arguments)]
pub(super) fn classify_file(
    report: &mut Report,
    spec: &Spec,
    selected: &[&crate::spec::ComponentSpec],
    global: &BTreeMap<String, BTreeSet<String>>,
    base_methods: &[crate::lift::EngineMethod],
    base_ufcs: &BTreeSet<String>,
    transitions: &Transitions,
    base_shape_opt: Option<&StructShape>,
    base: &Path,
    _head: &Path,
    rel: &Path,
    base_text: &str,
    head_text: &str,
    file: &syn::File,
    head_file: &syn::File,
) -> Result<(), RegroupError> {
    let base_lex = crate::lex::lex(base_text);
    let head_lex = crate::lex::lex(head_text);
    // Terminator-inclusive lines: pairing and regions compare exact
    // bytes (indices match `lines()` numbering).
    let base_lines: Vec<&str> = base_text.split_inclusive('\n').collect();
    let head_lines: Vec<&str> = head_text.split_inclusive('\n').collect();
    // Masks: 1-based line numbers checked by exact recompute.
    let mut base_mask: BTreeSet<usize> = BTreeSet::new();
    let mut head_mask: BTreeSet<usize> = BTreeSet::new();
    // Insertion proofs accept only regrouped components.
    let allowed = transitions.regrouped();
    let table = union_table(selected, global, &allowed);

    // Base struct shape: every region recompute needs it.
    let Some(base_shape) = base_shape_opt else {
        report.refuse();
        report.push(Record::file(
            "struct_shape",
            &spec.target.file,
            "base struct unreadable",
        ));
        return Ok(());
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
            file,
            head_file,
            base_shape,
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
            head_text,
            base_shape,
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
            base_text,
            head_text,
            &base_lex,
            &head_lex,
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
                selected,
                base,
                rel,
                base_text,
                head_text,
                &base_lines,
                &head_lines,
                &base_lex,
                &head_lex,
                file,
                head_file,
                base_shape,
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
        &allowed,
        rel,
        base_text,
        head_text,
        &base_lines,
        &head_lines,
        &base_lex,
        &head_lex,
        file,
        head_file,
        &mut base_mask,
        &mut head_mask,
    )?;

    // Pair every unmasked line (positional, terminator-inclusive).
    let base_numbers: Vec<usize> = (1..=base_lines.len())
        .filter(|number| !base_mask.contains(number))
        .collect();
    let head_numbers: Vec<usize> = (1..=head_lines.len())
        .filter(|number| !head_mask.contains(number))
        .collect();
    if base_numbers.len() != head_numbers.len() {
        report.refuse();
        report.push(Record::site(
            "line_count",
            rel,
            1,
            1,
            format!(
                "unmasked lines differ: base {} vs head {}",
                base_numbers.len(),
                head_numbers.len()
            ),
        ));
        return Ok(());
    }
    // Base-to-head line map over the rests (positional).
    let rest_map: BTreeMap<usize, usize> = base_numbers
        .iter()
        .zip(head_numbers.iter())
        .map(|(base_no, head_no)| (*base_no, *head_no))
        .collect();

    // Guard update segments for this file: the gated table proves
    // paired lines (insertions only for regrouped components); the
    // full table (what `apply` would write) attributes the rest.
    let all_fields: BTreeSet<&str> = selected.iter().map(|comp| comp.field.as_str()).collect();
    let full_table = union_table(selected, global, &all_fields);
    let mut guard_segments: Vec<GuardSegment> = Vec::new();
    // Rows with pending full-table rewrites but no gated rewrite:
    // all pending updates are for non-regrouped components.
    let mut pending_rows: Vec<(usize, crate::edits::GuardExpectation)> = Vec::new();
    for row in &spec.guard {
        if row.file == *rel && row.action == crate::spec::GuardAction::Update {
            let gated = guard_row_expectations(base_text, &base_lex, row.line, &table);
            let full = guard_row_expectations(base_text, &base_lex, row.line, &full_table);
            match (&gated, &full) {
                (Some(gated), _) if gated.count > 0 => {
                    guard_segments.extend(gated.segments.clone());
                }
                (Some(gated), Some(full))
                    if gated.count == 0 && (gated.replayed || full.replayed) => {}
                (Some(_), Some(full)) if full.count > 0 => {
                    pending_rows.push((row.line, full.clone()));
                }
                (None, _) | (_, None) => {
                    report.refuse();
                    report.push(Record::site(
                        "guard_row_stale",
                        rel,
                        row.line,
                        1,
                        "guard row names no string literal here".to_string(),
                    ));
                }
                _ => {
                    report.refuse();
                    report.push(Record::site(
                        "guard_row_stale",
                        rel,
                        row.line,
                        1,
                        "guard row names no moved path to update".to_string(),
                    ));
                }
            }
        }
    }
    // Segments landing on masked lines refuse: masked bytes belong
    // to moved regions, and rows inside moved regions are not
    // modelled (forward would rewrite them before the move, so an
    // honest spec never places rows there).
    for segment in guard_segments.iter().chain(
        pending_rows
            .iter()
            .flat_map(|(_, full)| full.segments.iter()),
    ) {
        if base_mask.contains(&segment.line) {
            report.refuse();
            report.push(Record::site(
                "guard_row_stale",
                rel,
                segment.line,
                1,
                "guard row touches a moved region".to_string(),
            ));
        }
    }
    let guard_lines: BTreeSet<usize> = guard_segments.iter().map(|segment| segment.line).collect();
    // Pending rows decide here: head carrying the full rewrite on
    // every spanned line is an insertion without a regroup (named
    // precisely); anything else leaves the row unfulfilled. Both
    // refuse.
    for (row_line, full) in &pending_rows {
        let spanned: BTreeSet<usize> = full.segments.iter().map(|segment| segment.line).collect();
        let mut applied = true;
        let mut head_line = *row_line;
        for base_no in &spanned {
            let (Some(head_no), Some((bs, be))) = (
                rest_map.get(base_no).copied(),
                base_lex.line_range(*base_no),
            ) else {
                continue;
            };
            head_line = head_no;
            let Some((hs, he)) = head_lex.line_range(head_no) else {
                applied = false;
                break;
            };
            let matches = guard_line_expected(
                &base_text.as_bytes()[bs..be],
                &base_lex.classes()[bs..be],
                bs,
                &full.segments,
            )
            .is_some_and(|(expected, _)| expected == head_text.as_bytes()[hs..he]);
            if !matches {
                applied = false;
                break;
            }
        }
        if applied {
            let owner = pending_owner(base_text, &base_lex, *row_line, selected, global, &allowed)
                .unwrap_or_else(|| "<?>".to_string());
            report.refuse();
            report.push(Record::site(
                "insertion_without_regroup",
                rel,
                head_line,
                1,
                format!(
                    "guard rewrite for `{owner}`, but component `{owner}` did not regroup here"
                ),
            ));
        } else {
            report.refuse();
            report.push(Record::site(
                "guard_row_stale",
                rel,
                head_line,
                1,
                "guard row update not applied here".to_string(),
            ));
        }
    }
    let base_bytes = base_text.as_bytes();
    let head_bytes = head_text.as_bytes();
    let base_classes = base_lex.classes();
    let head_classes = head_lex.classes();
    let mut insertions = 0u64;
    for (base_no, head_no) in base_numbers.iter().zip(head_numbers.iter()) {
        let (Some((bs, be)), Some((hs, he))) =
            (base_lex.line_range(*base_no), head_lex.line_range(*head_no))
        else {
            report.refuse();
            report.push(Record::site(
                "line_count",
                rel,
                *head_no,
                1,
                "line range out of bounds".to_string(),
            ));
            continue;
        };
        // Guard-affected lines pair against the recomputed
        // expectation (rewritten literal bytes stay opaque); every
        // other line pairs base against head directly.
        let (expected, expected_classes) = if guard_lines.contains(base_no) {
            match guard_line_expected(
                &base_bytes[bs..be],
                &base_classes[bs..be],
                bs,
                &guard_segments,
            ) {
                Some(pair) => pair,
                None => {
                    report.refuse();
                    report.push(Record::site(
                        "guard_row_stale",
                        rel,
                        *head_no,
                        1,
                        "guard segments misaligned; refusing".to_string(),
                    ));
                    continue;
                }
            }
        } else {
            (base_bytes[bs..be].to_vec(), base_classes[bs..be].to_vec())
        };
        let head_line = &head_bytes[hs..he];
        let head_line_classes = &head_classes[hs..he];
        match check_line_pair(
            &expected,
            &expected_classes,
            head_line,
            head_line_classes,
            &table,
        ) {
            LineCheck::Equal => {}
            LineCheck::Insertions(count) => {
                insertions += count as u64;
            }
            LineCheck::Mismatch => {
                // Precise blame when a non-regrouped component
                // explains the pair; plain unexpected otherwise.
                if let Some(comp) = attribute_insertion(
                    &expected,
                    &expected_classes,
                    head_line,
                    head_line_classes,
                    selected,
                    global,
                    &allowed,
                ) {
                    report.refuse();
                    report.push(Record::site(
                        "insertion_without_regroup",
                        rel,
                        *head_no,
                        1,
                        format!("`.{comp}` inserted, but component `{comp}` did not regroup here"),
                    ));
                } else {
                    report.refuse();
                    report.push(Record::site(
                        "unexpected_diff",
                        rel,
                        *head_no,
                        1,
                        format!("line differs: {:?}", String::from_utf8_lossy(head_line)),
                    ));
                }
            }
            LineCheck::Opaque => {
                report.refuse();
                report.push(Record::site(
                    "opaque_line",
                    rel,
                    *head_no,
                    1,
                    "unexplained difference touches a string or comment".to_string(),
                ));
            }
        }
    }
    report.count("insertions", insertions);
    Ok(())
}
