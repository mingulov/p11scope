//! SPDX-License-Identifier: GPL-3.0-or-later
//! SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
//! split-from: crates/devtools/regroup/src/apply.rs

use super::*;

impl<'a> Session<'a> {
    /// Restore the struct file's component imports from the reference:
    /// the current line per stem must name the reference set plus the
    /// selected structs, and is replaced by the reference's exact
    /// lines (or removed when the reference has none).
    pub(super) fn inverse_struct_imports(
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
        let ref_lex = crate::lex::lex(&ref_text);
        // Stem lines: real `use` openers (lexer) with the stem prefix
        // on comment-free code, parsed by `syn`.
        let stem_lines = |text: &str, lex: &crate::lex::Lexed, stem: &str| {
            let prefix = format!("use self::{stem}::");
            let mut out = Vec::new();
            for line_no in 1..=lex.line_count() {
                if !lex.line_opens_use(text, line_no) {
                    continue;
                }
                let code = lex.code_bytes_on_line(text, line_no).unwrap_or_default();
                let code_str = std::str::from_utf8(&code).unwrap_or("");
                if code_str.trim_start().starts_with(&prefix) {
                    out.push(line_no);
                }
            }
            out
        };
        let mut owned: Vec<String> = text.split_inclusive('\n').map(str::to_string).collect();
        for (stem, structs) in &stems {
            // Re-scan the current lines per stem: earlier stems shift
            // numbering when the reference set differs in size.
            let current = owned.concat();
            let current_lex = crate::lex::lex(&current);
            let current_at = stem_lines(&current, &current_lex, stem);
            if current_at.len() != 1 {
                return Err(err(format!(
                    "stem `{stem}`: want one import line, found {}",
                    current_at.len()
                )));
            }
            let code = current_lex
                .code_bytes_on_line(&current, current_at[0])
                .unwrap_or_default();
            let code_str = std::str::from_utf8(&code).unwrap_or("");
            let Some(current_set) = parse_self_use(code_str, stem) else {
                return Err(err(format!("stem `{stem}`: import not modelled")));
            };
            let mut ref_set = BTreeSet::new();
            let mut ref_lines = Vec::new();
            for line_no in stem_lines(&ref_text, &ref_lex, stem) {
                let code = ref_lex
                    .code_bytes_on_line(&ref_text, line_no)
                    .unwrap_or_default();
                let code_str = std::str::from_utf8(&code).unwrap_or("");
                match parse_self_use(code_str, stem) {
                    Some(set) => ref_set.extend(set),
                    None => {
                        return Err(err(format!("stem `{stem}`: reference import not modelled")));
                    }
                }
                let (start, end) = ref_lex.line_range(line_no).unwrap_or((0, 0));
                ref_lines.push(ref_text[start..end.min(ref_text.len())].to_string());
            }
            let mut want = ref_set.clone();
            want.extend(structs.iter().cloned());
            if current_set != want {
                return Err(err(format!(
                    "stem `{stem}`: import set is not forward output"
                )));
            }
            // Restore the reference lines' exact bytes (or absence).
            if current_at[0] < 1 || current_at[0] > owned.len() {
                return Err(err(format!("stem `{stem}`: import line out of range")));
            }
            let at = current_at[0] - 1;
            owned.remove(at);
            for (offset, line) in ref_lines.iter().enumerate() {
                owned.insert(at + offset, line.clone());
            }
        }
        self.write(&spec.target.file, &owned.concat())
            .map_err(|error| err(format!("cannot write struct file: {error}")))?;
        Ok(())
    }

    /// Remove one component's trailing chunk (use-run plus struct
    /// block) from its owner file. Returns the struct block lines
    /// (header, declarations, closer) for field restoration.
    pub(super) fn inverse_chunk(
        &mut self,
        spec: &Spec,
        comp: &ComponentSpec,
    ) -> Result<Vec<String>, Record> {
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
        let lex = crate::lex::lex(&text);
        let mut lines: Vec<String> = text.split_inclusive('\n').map(str::to_string).collect();
        // The chunk is the struct block plus, above it, an optional
        // blank-separated use-run, plus the leading blank. Blanks and
        // use-openers come from the lexer.
        let mut top = start;
        if start > 1 && lex.line_is_blank(start - 1) {
            top -= 1;
            let mut run = 0;
            while top > 1 && lex.line_opens_use(&text, top - 1) {
                run += 1;
                top -= 1;
            }
            if run > 0 {
                // Each use must match a struct-file use (else the chunk
                // was hand-edited). Compared trimmed of comments and
                // terminators: the run is removed wholesale below.
                let struct_text = self
                    .text(&spec.target.file)
                    .map_err(|error| inverse_err(format!("cannot reread struct file: {error}")))?;
                let struct_lex = crate::lex::lex(&struct_text);
                let mut struct_uses: BTreeSet<String> = BTreeSet::new();
                for line_no in 1..=struct_lex.line_count() {
                    if !struct_lex.line_opens_use(&struct_text, line_no) {
                        continue;
                    }
                    let code = struct_lex
                        .code_bytes_on_line(&struct_text, line_no)
                        .unwrap_or_default();
                    let code_str = std::str::from_utf8(&code).unwrap_or("");
                    struct_uses.insert(code_str.trim().to_string());
                }
                for number in top..top + run {
                    let code = lex.code_bytes_on_line(&text, number).unwrap_or_default();
                    let trimmed = std::str::from_utf8(&code).unwrap_or("").trim().to_string();
                    let adapted_back = unadapt_use_for_child(&trimmed);
                    if !struct_uses.contains(&trimmed)
                        && adapted_back.is_none_or(|back| !struct_uses.contains(&back))
                    {
                        return Err(inverse_err(format!(
                            "chunk use `{trimmed}` matches no struct-file use"
                        )));
                    }
                }
                if top > 1 && lex.line_is_blank(top - 1) {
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
        if start < 1 || end > lines.len() || top < 1 || top > start {
            return Err(inverse_err("chunk span out of range".to_string()));
        }
        let block: Vec<String> = lines[start - 1..end].to_vec();
        lines.drain(top - 1..end);
        let mut new_text = lines.concat();
        if !new_text.ends_with('\n') {
            new_text.push('\n');
        }
        self.write(&comp.owner_file, &new_text)
            .map_err(|error| inverse_err(format!("cannot write owner: {error}")))?;
        Ok(block)
    }

    /// Move the fields back into the struct at the component field's
    /// position, restoring visibility from the reference. Field content
    /// comes from the current tree and is asserted equal to the
    /// reference modulo visibility.
    #[allow(clippy::too_many_arguments)]
    pub(super) fn inverse_struct(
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
        let block_text = block.concat();
        let item: syn::ItemStruct = syn::parse_str(&block_text)
            .map_err(|error| inverse_err(format!("block unparsable: {error}")))?;
        if item.ident != comp.struct_name {
            return Err(inverse_err("block names another struct".to_string()));
        }
        let syn::Fields::Named(named) = &item.fields else {
            return Err(inverse_err("block is not a braced struct".to_string()));
        };
        let block_lines: Vec<&str> = block_text.split_inclusive('\n').collect();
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
            let first = crate::files::item_first_line(&block_lines, &field.attrs, first.min(last));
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
        // Terminator-inclusive lines: the replay is byte-exact.
        let ref_text = read_text(&reference.join(&spec.target.file))
            .map_err(|error| inverse_err(format!("reference unreadable: {error}")))?;
        let ref_lines: Vec<&str> = ref_text.split_inclusive('\n').collect();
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
        let lines: Vec<String> = text.split_inclusive('\n').map(str::to_string).collect();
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
                "{}{}: {},\n",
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
        self.write(&spec.target.file, &owned.concat())
            .map_err(|error| inverse_err(format!("cannot write struct: {error}")))?;
        Ok(())
    }

    /// Un-nest the constructor entries back to reference positions.
    #[allow(clippy::too_many_arguments)]
    pub(super) fn inverse_ctor(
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
        let ref_lines: Vec<&str> = ref_text.split_inclusive('\n').collect();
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
        let lines: Vec<String> = text.split_inclusive('\n').map(str::to_string).collect();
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
                    first_text: format!("{}{}: {} {{\n", indent, other.field, other.struct_name),
                    last_text: format!("{indent}}},\n"),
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
        self.write(&spec.target.file, &owned.concat())
            .map_err(|error| inverse_err(format!("cannot write struct: {error}")))?;
        Ok(())
    }

    /// Strip `.component` segments before moved field names across
    /// the tree (code only), and reverse `update` guard rows.
    pub(super) fn inverse_segments(
        &mut self,
        spec: &Spec,
        selected: &[&ComponentSpec],
    ) -> Result<(), Record> {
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
    /// Token-grounded: code `.comp.name` sequences, split chains
    /// (trailing code `.{comp}` with the member on the next line),
    /// and update-row string interiors. Comments pass through
    /// untouched (forward never writes them); anything else keeps its
    /// bytes. The caller byte-compares against the base.
    pub(crate) fn strip_segments_table(
        &mut self,
        table: &BTreeMap<&str, BTreeSet<&str>>,
        updates: &BTreeSet<(PathBuf, usize)>,
    ) -> Result<(), Record> {
        use crate::files::rust_files;
        // Owned needles: (comp, `.comp.` bytes, member names, `.comp` bytes).
        let needles: Vec<(String, Vec<u8>, Vec<Vec<u8>>)> = table
            .iter()
            .map(|(comp, names)| {
                (
                    (*comp).to_string(),
                    format!(".{comp}.").into_bytes(),
                    names.iter().map(|name| name.as_bytes().to_vec()).collect(),
                )
            })
            .collect();
        for rel in rust_files(self.tree)
            .map_err(|error| Record::plain("io_error", format!("cannot walk tree: {error}")))?
        {
            let text = self.text(&rel).map_err(|error| {
                Record::plain("io_error", format!("cannot reread file: {error}"))
            })?;
            let stripped = strip_segments_text(&text, &needles, &rel, updates)?;
            if stripped != text {
                self.write(&rel, &stripped).map_err(|error| {
                    Record::plain("io_error", format!("cannot write file: {error}"))
                })?;
            }
        }
        Ok(())
    }
}
