//! SPDX-License-Identifier: GPL-3.0-or-later
//! SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
//! split-from: crates/devtools/regroup/src/lift.rs

use super::*;

/// Undo a lift: every method in `impl Struct` that the reference
/// lacks moves back into `impl Engine` at reference order with
/// reference-matching blanks, bodies un-shortened; method call-site
/// segments are stripped; created impl blocks are removed.
pub(super) fn lift_inverse(
    spec: &Spec,
    spec_path: &Path,
    tree: &Path,
    names: &[String],
    reference: &Path,
) -> Result<Report, RegroupError> {
    let selected = spec.select(spec_path, names)?;
    let comp_names: Vec<String> = selected.iter().map(|comp| comp.field.clone()).collect();
    let mut report = Report::new("lift", spec_path, &comp_names);
    report.push(Record::plain(
        "inverse",
        "inverse run; method order and blanks come from --reference",
    ));
    let mut session = Session::new(tree, Vec::new());
    // Moved-back set per component: current impl Struct methods minus
    // reference impl Struct methods.
    let mut moved_back: BTreeMap<&str, Vec<String>> = BTreeMap::new();
    for &comp in &selected {
        let current_text = session.text(&comp.owner_file)?;
        let ref_text = read_text(&reference.join(&comp.owner_file))?;
        let current = impl_methods(&current_text, &comp.struct_name).map_err(|message| {
            RegroupError::Parse {
                file: comp.owner_file.display().to_string(),
                message,
            }
        })?;
        let prior =
            impl_methods(&ref_text, &comp.struct_name).map_err(|message| RegroupError::Parse {
                file: reference.join(&comp.owner_file).display().to_string(),
                message,
            })?;
        let prior_names: BTreeSet<&str> = prior.iter().map(|method| method.name.as_str()).collect();
        let back: Vec<String> = current
            .iter()
            .filter(|method| !prior_names.contains(method.name.as_str()))
            .map(|method| method.name.clone())
            .collect();
        moved_back.insert(comp.field.as_str(), back);
    }
    // Per file: remove from impl Struct, un-shorten, reinsert into impl
    // Engine at reference order with reference blanks.
    let mut by_file: BTreeMap<PathBuf, Vec<(&ComponentSpec, String)>> = BTreeMap::new();
    for &comp in &selected {
        for name in &moved_back[comp.field.as_str()] {
            by_file
                .entry(comp.owner_file.clone())
                .or_default()
                .push((comp, name.clone()));
        }
    }
    for (rel, methods) in &by_file {
        if let Err(record) = inverse_file(&mut session, spec, reference, rel, methods) {
            return session.refuse(report, record);
        }
        for (_, name) in methods {
            report.push(Record::site(
                "method_restored",
                rel,
                1,
                1,
                format!("`{name}` is back on impl {}", spec.target.name),
            ));
        }
    }
    // Remove emptied created impl blocks.
    for &comp in &selected {
        if let Err(record) = inverse_impl_cleanup(&mut session, reference, comp) {
            return session.refuse(report, record);
        }
    }
    // Strip method call-site segments whole-tree.
    let mut table: BTreeMap<&str, BTreeSet<&str>> = BTreeMap::new();
    for &comp in &selected {
        table.insert(
            comp.field.as_str(),
            moved_back[comp.field.as_str()]
                .iter()
                .map(String::as_str)
                .collect(),
        );
    }
    if let Err(record) = session.strip_segments_table(&table, &crate::apply::update_lines(spec)) {
        return session.refuse(report, record);
    }
    session.commit();
    Ok(report)
}

/// One method located in an impl block.
#[derive(Debug, Clone)]
pub(super) struct BlockMethod {
    /// Method name.
    pub(super) name: String,
    /// First line including attached attrs/docs.
    pub(super) first: usize,
    /// Last line.
    pub(super) last: usize,
}

/// Every method of every inherent `impl Struct` in `text`, in order.
pub(super) fn impl_methods(text: &str, struct_name: &str) -> Result<Vec<BlockMethod>, String> {
    let file: syn::File = syn::parse_str(text).map_err(|error| error.to_string())?;
    let lines: Vec<&str> = text.lines().collect();
    let mut out = Vec::new();
    for item in &file.items {
        if let syn::Item::Impl(block) = item
            && block.trait_.is_none()
            && let syn::Type::Path(ty) = block.self_ty.as_ref()
            && ty.qself.is_none()
            && ty.path.is_ident(struct_name)
        {
            for inner in &block.items {
                if let syn::ImplItem::Fn(method) = inner {
                    let (start, end) = node_lines(method);
                    out.push(BlockMethod {
                        name: method.sig.ident.to_string(),
                        first: item_first_line(&lines, &method.attrs, start.min(end)),
                        last: end,
                    });
                }
            }
        }
    }
    Ok(out)
}

/// Inherent impl blocks: (open line, close line, methods in order
/// with blanks around each).
pub(super) type EngineBlocks = Vec<(usize, usize, Vec<(String, bool, bool)>)>;

/// Inherent `impl Engine` blocks of `text`.
pub(super) fn engine_blocks(text: &str, struct_name: &str) -> Result<EngineBlocks, String> {
    let file: syn::File = syn::parse_str(text).map_err(|error| {
        let start = error.span().start();
        format!("{} at {}:{}", error, start.line, start.column)
    })?;
    let lines: Vec<&str> = text.split_inclusive('\n').collect();
    let lex = crate::lex::lex(text);
    let mut out = Vec::new();
    for item in &file.items {
        if let syn::Item::Impl(block) = item
            && block.trait_.is_none()
            && let syn::Type::Path(ty) = block.self_ty.as_ref()
            && ty.qself.is_none()
            && ty.path.is_ident(struct_name)
        {
            let (open, close) = node_lines(block);
            let mut methods = Vec::new();
            for inner in &block.items {
                if let syn::ImplItem::Fn(method) = inner {
                    let (start, end) = node_lines(method);
                    let first = item_first_line(&lines, &method.attrs, start.min(end));
                    let above_blank = first > 1 && lex.line_is_blank(first - 1);
                    let below_blank = lex.line_is_blank(end + 1);
                    methods.push((method.sig.ident.to_string(), above_blank, below_blank));
                }
            }
            out.push((open, close, methods));
        }
    }
    Ok(out)
}

/// Move one file's methods back: out of impl Struct (un-shortened),
/// into impl Engine at reference order with reference blanks.
pub(super) fn inverse_file(
    session: &mut Session,
    spec: &Spec,
    reference: &Path,
    rel: &Path,
    methods: &[(&ComponentSpec, String)],
) -> Result<(), Record> {
    let err = |what: String| Record::site("inverse_shape", rel, 1, 1, what);
    // Remove from impl Struct (descending by line), capturing bodies.
    // Terminator-inclusive lines: carried bytes stay exact.
    let text = session
        .text(rel)
        .map_err(|error| err(format!("cannot reread file: {error}")))?;
    let mut bodies: BTreeMap<String, Vec<String>> = BTreeMap::new();
    let mut owned: Vec<String> = text.split_inclusive('\n').map(str::to_string).collect();
    // Method names to keep during un-shortening: every method of each
    // touched impl Struct block (moved-back plus pre-existing).
    let mut keep_names: BTreeMap<&str, BTreeSet<String>> = BTreeMap::new();
    // Locate each method in its current impl Struct.
    let mut removals: Vec<(usize, usize, &ComponentSpec, String)> = Vec::new();
    for (comp, name) in methods {
        let all = impl_methods(&owned.concat(), &comp.struct_name)
            .map_err(|message| err(format!("file unparsable: {message}")))?;
        keep_names
            .entry(comp.field.as_str())
            .or_default()
            .extend(all.iter().map(|method| method.name.clone()));
        let found = all
            .into_iter()
            .find(|method| &method.name == name)
            .ok_or_else(|| err(format!("`{name}` is not in impl {}", comp.struct_name)))?;
        removals.push((found.first, found.last, comp, name.clone()));
    }
    removals.sort_by_key(|(first, _, _, _)| std::cmp::Reverse(*first));
    for (first, last, comp, name) in &removals {
        let body = owned[first - 1..*last].to_vec();
        lift_remove_method(&mut owned, *first, *last);
        let keep = &keep_names[comp.field.as_str()];
        bodies.insert(
            name.clone(),
            unshorten(comp, keep, &body.concat(), rel, name)?,
        );
    }
    let new_text = owned.concat();
    session
        .write(rel, &new_text)
        .map_err(|error| err(format!("cannot write file: {error}")))?;
    // Reference order and blanks per impl Engine block.
    let ref_text = read_text(&reference.join(rel))
        .map_err(|error| err(format!("reference unreadable: {error}")))?;
    let ref_blocks = engine_blocks(&ref_text, &spec.target.name)
        .map_err(|message| err(format!("reference unparsable: {message}")))?;
    // Assign each method to its reference block.
    let mut assignment: BTreeMap<String, usize> = BTreeMap::new();
    for (comp, name) in methods {
        let mut at = None;
        for (index, (_, _, names)) in ref_blocks.iter().enumerate() {
            if names.iter().any(|(candidate, _, _)| candidate == name) {
                at = Some(index);
                break;
            }
        }
        let Some(index) = at else {
            return Err(err(format!(
                "`{name}` is in no reference impl {} (component `{}`)",
                spec.target.name, comp.field
            )));
        };
        assignment.insert(name.clone(), index);
    }
    // Reinsert in reference order (re-parsing per method: positions
    // shift; method counts are small).
    for (block_index, (_, _, ref_names)) in ref_blocks.iter().enumerate() {
        for (name, ref_above, ref_below) in ref_names {
            if !assignment.get(name).is_some_and(|at| *at == block_index) {
                continue;
            }
            let Some(body) = bodies.get(name) else {
                continue;
            };
            let current = session
                .text(rel)
                .map_err(|error| err(format!("cannot reread file: {error}")))?;
            let cur_blocks = engine_blocks(&current, &spec.target.name)
                .map_err(|message| err(format!("file unparsable: {message}")))?;
            if cur_blocks.len() != ref_blocks.len() {
                return Err(err(format!(
                    "impl {} count changed ({} vs {})",
                    spec.target.name,
                    cur_blocks.len(),
                    ref_blocks.len()
                )));
            }
            // Nearest reference-predecessor present now.
            let position = ref_names
                .iter()
                .position(|(candidate, _, _)| candidate == name)
                .expect("name is in its block");
            let cur_names: BTreeSet<&str> = cur_blocks[block_index]
                .2
                .iter()
                .map(|(candidate, _, _)| candidate.as_str())
                .collect();
            let mut predecessor: Option<&str> = None;
            for (candidate, _, _) in ref_names.iter().take(position).rev() {
                if cur_names.contains(candidate.as_str()) {
                    predecessor = Some(candidate);
                    break;
                }
            }
            let mut owned: Vec<String> =
                current.split_inclusive('\n').map(str::to_string).collect();
            // Insertion index (0-based): after the predecessor's last
            // line, or after the block opener.
            let mut at = match predecessor {
                Some(before) => {
                    let cur = impl_methods(&current, &spec.target.name)
                        .map_err(|message| err(format!("file unparsable: {message}")))?;
                    cur.iter()
                        .find(|method| method.name == before)
                        .map(|method| method.last)
                        .ok_or_else(|| err(format!("`{before}` vanished under inverse")))?
                }
                None => cur_blocks[block_index].0,
            };
            // The above-blank always inserts: the body lands at `at`
            // and pushes any blank down, so a blank already there can
            // never serve the above gap (skipping starves stacked
            // reinserts). `at` is 1-based last line; the next 0-based
            // index is `at`.
            if *ref_above {
                owned.insert(at, "\n".to_string());
                at += 1;
            }
            for line in body {
                owned.insert(at, line.clone());
                at += 1;
            }
            // The below-blank inserts only when no later reinsert
            // lands between this method and the next line: the next
            // reference sibling moved back here brings its own
            // above-blank for that gap. A blank already there serves.
            let next_returns = ref_names
                .get(position + 1)
                .is_some_and(|(candidate, _, _)| {
                    assignment
                        .get(candidate)
                        .is_some_and(|at| *at == block_index)
                        && bodies.contains_key(candidate)
                });
            // Blankness from the lexer over the current lines.
            let below_serves = (|| {
                if at >= owned.len() {
                    // Nothing below: the file ending serves.
                    return true;
                }
                let lex = crate::lex::lex(&owned.concat());
                lex.line_is_blank(at + 1)
            })();
            if *ref_below && !next_returns && !below_serves {
                owned.insert(at, "\n".to_string());
            }
            let rebuilt = owned.concat();
            session
                .write(rel, &rebuilt)
                .map_err(|error| err(format!("cannot write file: {error}")))?;
        }
    }
    Ok(())
}

/// Split a moved-back method into its frozen prefix (attrs plus
/// signature, byte-identical through forward and inverse: the
/// receiver's `self` is never a shortened path) and the body from
/// its opening brace (the only part un-shortening may touch).
/// The brace line comes from `syn`, so comments cannot mislead it;
/// the brace itself is the first code `{` on that line. Also returns
/// the 1-based brace line for error offsets.
pub(super) fn split_sig_body(text: &str) -> Result<(String, String, usize), String> {
    use syn::spanned::Spanned as _;
    let method: syn::ItemFn =
        syn::parse_str(text).map_err(|error| format!("method unparsable: {error}"))?;
    let brace_line = method.block.span().start().line;
    let lexed = crate::lex::lex(text);
    let (start, end) = lexed
        .line_range(brace_line)
        .ok_or_else(|| "brace line out of range".to_string())?;
    let bytes = text.as_bytes();
    let at = (start..end)
        .find(|at| bytes[*at] == b'{' && lexed.class_at(*at) == crate::lex::Class::Code)
        .ok_or_else(|| "body brace not found".to_string())?;
    Ok((text[..at].to_string(), text[at..].to_string(), brace_line))
}

/// Un-shorten one moved-back method body. `keep` holds every method
/// name of the impl block the body leaves (moved-back plus
/// pre-existing): `self.<name>` stays for those. The signature is
/// frozen: only the body from its opening brace is rewritten.
pub(super) fn unshorten(
    comp: &ComponentSpec,
    keep: &BTreeSet<String>,
    body: &str,
    rel: &Path,
    name: &str,
) -> Result<Vec<String>, Record> {
    let err = |what: String| Record::site("inverse_shape", rel, 1, 1, what);
    let (prefix, suffix, brace_line) =
        split_sig_body(body).map_err(|message| err(format!("`{name}`: {message}")))?;
    let fields: BTreeSet<&str> = comp.fields.iter().map(String::as_str).collect();
    let methods: BTreeSet<&str> = keep.iter().map(String::as_str).collect();
    match crate::edits::unrewrite_self_prefix(&suffix, &comp.field, &fields, &methods) {
        Ok(text) => Ok((prefix + &text)
            .split_inclusive('\n')
            .map(str::to_string)
            .collect()),
        Err(line) => Err(Record::site(
            "inverse_ambiguous_self",
            rel,
            brace_line - 1 + line,
            1,
            format!("`{name}`: `self.<name>` is both a field and a method here"),
        )),
    }
}

/// Remove a created impl block emptied by the inverse: the reference
/// has no impl Struct and the current one holds no methods. The block
/// must be exactly `impl X {` plus `}` with the creation blank above.
pub(super) fn inverse_impl_cleanup(
    session: &mut Session,
    reference: &Path,
    comp: &ComponentSpec,
) -> Result<(), Record> {
    let err = |what: String| {
        Record::site(
            "inverse_shape",
            &comp.owner_file,
            1,
            1,
            format!("component `{}`: {what}", comp.field),
        )
    };
    let ref_text = read_text(&reference.join(&comp.owner_file))
        .map_err(|error| err(format!("reference unreadable: {error}")))?;
    let ref_file: syn::File =
        syn::parse_str(&ref_text).map_err(|error| err(format!("reference unparsable: {error}")))?;
    let ref_has_impl = ref_file.items.iter().any(|item| {
        matches!(item, syn::Item::Impl(block)
            if block.trait_.is_none()
                && matches!(block.self_ty.as_ref(), syn::Type::Path(ty)
                    if ty.qself.is_none() && ty.path.is_ident(&comp.struct_name)))
    });
    if ref_has_impl {
        return Ok(());
    }
    let text = session
        .text(&comp.owner_file)
        .map_err(|error| err(format!("cannot reread file: {error}")))?;
    let file: syn::File =
        syn::parse_str(&text).map_err(|error| err(format!("file unparsable: {error}")))?;
    let mut blocks = Vec::new();
    for item in &file.items {
        if let syn::Item::Impl(block) = item
            && block.trait_.is_none()
            && let syn::Type::Path(ty) = block.self_ty.as_ref()
            && ty.qself.is_none()
            && ty.path.is_ident(&comp.struct_name)
        {
            blocks.push((node_lines(block), block.items.len()));
        }
    }
    if blocks.is_empty() {
        return Ok(());
    }
    if blocks.len() > 1 {
        return Err(err("two impl blocks for the component".to_string()));
    }
    let ((open, close), items) = blocks[0];
    if items > 0 {
        return Err(err("impl block still holds items".to_string()));
    }
    if close != open + 1 {
        return Err(err("emptied impl block is not a bare pair".to_string()));
    }
    let mut owned: Vec<String> = text.split_inclusive('\n').map(str::to_string).collect();
    let lex = crate::lex::lex(&text);
    if open < 2 || !lex.line_is_blank(open - 1) {
        return Err(err("no creation blank above the impl block".to_string()));
    }
    // Below: EOF, a blank line, or anything else refuses (the created
    // block was trailing or blank-separated).
    let below_ok = close + 1 > owned.len() || lex.line_is_blank(close + 1);
    if !below_ok {
        return Err(err(
            "impl block is not trailing or blank-separated".to_string()
        ));
    }
    owned.drain(open - 2..close);
    let mut new_text = owned.concat();
    if !new_text.ends_with('\n') {
        new_text.push('\n');
    }
    session
        .write(&comp.owner_file, &new_text)
        .map_err(|error| err(format!("cannot write file: {error}")))?;
    Ok(())
}

/// Create `impl Struct { ... }` after a struct item ending at 1-based
/// `struct_end`, with single blanks around and between groups. Shared
/// with `verify`.
pub(crate) fn lift_create_impl(
    lines: &mut Vec<String>,
    struct_end: usize,
    struct_name: &str,
    groups: &[Vec<String>],
) {
    let mut at = struct_end;
    lines.insert(at, "\n".to_string());
    at += 1;
    lines.insert(at, format!("impl {struct_name} {{\n"));
    at += 1;
    let mut first = true;
    for group in groups {
        if !first {
            lines.insert(at, "\n".to_string());
            at += 1;
        }
        first = false;
        for line in group {
            lines.insert(at, line.clone());
            at += 1;
        }
    }
    lines.insert(at, "}\n".to_string());
    at += 1;
    // A blank below the closer only when a non-blank line follows
    // (nothing at EOF: the file ending owns the terminator).
    if at < lines.len() {
        let lex = crate::lex::lex(&lines.concat());
        // `at` is 0-based here: the line below is 1-based `at + 1`.
        if !lex.line_is_blank(at + 1) {
            lines.insert(at, "\n".to_string());
        }
    }
}
