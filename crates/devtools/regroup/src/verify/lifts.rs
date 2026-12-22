//! SPDX-License-Identifier: GPL-3.0-or-later
//! SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
//! split-from: crates/devtools/regroup/src/verify.rs

use super::*;

/// One method located in an impl block (1-based, attrs included).
#[derive(Debug, Clone)]
pub(super) struct FoundMethod {
    pub(super) name: String,
    pub(super) first: usize,
    pub(super) last: usize,
}

/// Every method of every inherent `impl Name` in `file`, grouped by
/// block order: Vec per block of (name, first, last).
pub(super) fn impl_blocks_methods(
    file: &syn::File,
    lines: &[&str],
    name: &str,
) -> Vec<Vec<FoundMethod>> {
    let mut blocks = Vec::new();
    for item in &file.items {
        if let syn::Item::Impl(block) = item
            && block.trait_.is_none()
            && let syn::Type::Path(ty) = block.self_ty.as_ref()
            && ty.qself.is_none()
            && ty.path.is_ident(name)
        {
            let mut methods = Vec::new();
            for inner in &block.items {
                if let syn::ImplItem::Fn(method) = inner {
                    let (start, end) = node_lines(method);
                    methods.push(FoundMethod {
                        name: method.sig.ident.to_string(),
                        first: item_first_line(lines, &method.attrs, start.min(end)),
                        last: end,
                    });
                }
            }
            blocks.push(methods);
        }
    }
    blocks
}

/// Block spans (open, close, 1-based) of every inherent `impl Name`.
pub(super) fn impl_blocks_spans(file: &syn::File, name: &str) -> Vec<(usize, usize)> {
    let mut out = Vec::new();
    for item in &file.items {
        if let syn::Item::Impl(block) = item
            && block.trait_.is_none()
            && let syn::Type::Path(ty) = block.self_ty.as_ref()
            && ty.qself.is_none()
            && ty.path.is_ident(name)
        {
            out.push(node_lines(block));
        }
    }
    out
}

/// One lift match in a file: vanished from impl Engine, appeared
/// in exactly one impl Component (same file).
pub(super) struct FileMatch {
    /// Index into `selected`.
    pub(super) comp: usize,
    /// The appeared head method.
    pub(super) head: FoundMethod,
    /// Base span in impl Engine.
    pub(super) base_span: (usize, usize),
}

/// A matching anomaly, rendered as a denial by the caller.
pub(super) enum MatchAnomaly {
    /// Several impl blocks for one component: matching stops.
    ImplCount { comp_field: String },
    /// Left impl Engine without exactly one target.
    Deleted { name: String, line: usize },
    /// Appeared in impl Component from nowhere.
    Appeared {
        comp_struct: String,
        name: String,
        line: usize,
    },
}

/// Union insertion table: spec fields plus globally lifted
/// methods (a lifted method's call sites live in any file) — but
/// only for regrouped components. A pristine/pristine component has
/// zero insertions: anything else is `insertion_without_regroup`.
pub(super) fn union_table<'a>(
    selected: &[&'a crate::spec::ComponentSpec],
    global: &'a BTreeMap<String, BTreeSet<String>>,
    allowed: &BTreeSet<&str>,
) -> InsertTable<'a> {
    let mut table_map: BTreeMap<&str, BTreeSet<&str>> = BTreeMap::new();
    for comp in selected {
        if !allowed.contains(comp.field.as_str()) {
            continue;
        }
        let slot = table_map.entry(comp.field.as_str()).or_default();
        for field in &comp.fields {
            slot.insert(field.as_str());
        }
        if let Some(methods) = global.get(comp.field.as_str()) {
            for method in methods {
                slot.insert(method.as_str());
            }
        }
    }
    InsertTable { map: table_map }
}

/// Gate one matched lift through the shared forward contract:
/// method shapes, exactly the target component used, and self-calls
/// that moved to the same component (a cross-component call cannot
/// resolve after the move, except onto a colliding same-named
/// method — which would be a silent behavior change, so forward's
/// looser union rule is tightened here deliberately).
#[allow(clippy::too_many_arguments)]
pub(super) fn gate_matched_lift(
    report: &mut Report,
    selected: &[&crate::spec::ComponentSpec],
    matched: &[FileMatch],
    base_methods: &[crate::lift::EngineMethod],
    base_ufcs: &BTreeSet<String>,
    rel: &Path,
    one: &FileMatch,
) {
    use crate::lift::{CompUseError, calls_outside, check_method_shapes, resolve_comp_uses};
    let deny = |report: &mut Report, kind: &'static str, line: usize, detail: String| {
        report.refuse();
        report.push(Record::site(kind, rel, line, 1, detail));
    };
    let target = selected[one.comp].field.as_str();
    let name = one.head.name.as_str();
    let Some(probe) = base_methods
        .iter()
        .find(|method| method.file.as_path() == rel && method.name == name)
    else {
        deny(
            report,
            "method_not_liftable",
            one.head.first,
            format!("`{name}`: no base probe (foreign impl block)"),
        );
        return;
    };
    if let Err(shape) = check_method_shapes(probe, base_ufcs) {
        deny(
            report,
            "method_not_liftable",
            one.head.first,
            format!("`{name}`: {}", shape.reason()),
        );
        return;
    }
    match resolve_comp_uses(&probe.comp_uses, selected) {
        Ok(comp) if comp == target => {}
        Ok(other) => {
            deny(
                report,
                "lift_without_self_sites",
                one.head.first,
                format!("`{name}` uses `{other}`, not `{target}`"),
            );
            return;
        }
        Err(CompUseError::Several) => {
            deny(
                report,
                "lift_shared_uses",
                one.head.first,
                format!("`{name}` uses several components"),
            );
            return;
        }
        Err(error) => {
            deny(
                report,
                "lift_without_self_sites",
                one.head.first,
                format!("`{name}`: {}", error.reason()),
            );
            return;
        }
    }
    let allowed: BTreeSet<&str> = matched
        .iter()
        .filter(|other| other.comp == one.comp)
        .map(|other| other.head.name.as_str())
        .collect();
    if let Some(call) = calls_outside(&probe.self_calls, &allowed) {
        deny(
            report,
            "method_not_liftable",
            one.head.first,
            format!("`{name}` calls `{call}`, not moved with it"),
        );
    }
}

/// Match vanished with appeared (same file), purely: matches plus
/// anomalies, no report writes. Both the global pre-pass and the
/// per-file derivation use this, so they cannot drift.
pub(super) fn match_file_lifts(
    file: &syn::File,
    head_file: &syn::File,
    base_lines: &[&str],
    head_lines: &[&str],
    target: &str,
    selected: &[&crate::spec::ComponentSpec],
) -> (Vec<FileMatch>, Vec<MatchAnomaly>) {
    let mut anomalies = Vec::new();
    let base_engine = impl_blocks_methods(file, base_lines, target);
    let head_engine = impl_blocks_methods(head_file, head_lines, target);
    let base_engine_names: BTreeMap<&str, (usize, usize)> = base_engine
        .iter()
        .flatten()
        .map(|method| (method.name.as_str(), (method.first, method.last)))
        .collect();
    let head_engine_names: BTreeSet<&str> = head_engine
        .iter()
        .flatten()
        .map(|method| method.name.as_str())
        .collect();
    // Per component: appeared methods.
    let mut appeared: BTreeMap<&str, Vec<FoundMethod>> = BTreeMap::new();
    for comp in selected {
        let base_comp = impl_blocks_methods(file, base_lines, &comp.struct_name);
        let head_comp = impl_blocks_methods(head_file, head_lines, &comp.struct_name);
        if base_comp.len() > 1 || head_comp.len() > 1 {
            anomalies.push(MatchAnomaly::ImplCount {
                comp_field: comp.field.clone(),
            });
            return (Vec::new(), anomalies);
        }
        let base_names: BTreeSet<&str> = base_comp
            .iter()
            .flatten()
            .map(|method| method.name.as_str())
            .collect();
        let mut new_here = Vec::new();
        for method in head_comp.iter().flatten() {
            if !base_names.contains(method.name.as_str()) {
                new_here.push(method.clone());
            }
        }
        appeared.insert(comp.field.as_str(), new_here);
    }
    let mut matched = Vec::new();
    for (name, span) in &base_engine_names {
        if head_engine_names.contains(name) {
            continue;
        }
        let mut at = Vec::new();
        for (index, comp) in selected.iter().enumerate() {
            if appeared[comp.field.as_str()]
                .iter()
                .any(|method| method.name.as_str() == *name)
            {
                at.push(index);
            }
        }
        if at.len() != 1 {
            anomalies.push(MatchAnomaly::Deleted {
                name: (*name).to_string(),
                line: span.0,
            });
            continue;
        }
        let comp = at[0];
        let head_found = appeared[selected[comp].field.as_str()]
            .iter()
            .find(|method| method.name.as_str() == *name)
            .expect("matched above")
            .clone();
        matched.push(FileMatch {
            comp,
            head: head_found,
            base_span: *span,
        });
    }
    for comp in selected {
        for method in &appeared[comp.field.as_str()] {
            if !matched.iter().any(|one| one.head.name == method.name) {
                anomalies.push(MatchAnomaly::Appeared {
                    comp_struct: comp.struct_name.clone(),
                    name: method.name.clone(),
                    line: method.first,
                });
            }
        }
    }
    (matched, anomalies)
}

/// Derive lifted methods in this file (vanished from impl Engine,
/// appeared in impl Component, same file), check their bodies by
/// pairing expected against head, and align the impl blocks.
/// `global` is the cross-file lifted set (call sites live anywhere);
/// the body table takes methods from it, like fields from the spec.
/// Insertions prove only for regrouped components.
#[allow(clippy::too_many_arguments)]
pub(super) fn derive_lifts(
    report: &mut Report,
    spec: &Spec,
    selected: &[&crate::spec::ComponentSpec],
    global: &BTreeMap<String, BTreeSet<String>>,
    base_methods: &[crate::lift::EngineMethod],
    base_ufcs: &BTreeSet<String>,
    allowed: &BTreeSet<&str>,
    rel: &Path,
    base_text: &str,
    head_text: &str,
    base_lines: &[&str],
    head_lines: &[&str],
    base_lex: &Lexed,
    head_lex: &Lexed,
    file: &syn::File,
    head_file: &syn::File,
    base_mask: &mut BTreeSet<usize>,
    head_mask: &mut BTreeSet<usize>,
) -> Result<(), RegroupError> {
    let deny = |report: &mut Report, kind: &'static str, line: usize, detail: String| {
        report.refuse();
        report.push(Record::site(kind, rel, line, 1, detail));
    };
    let (matched, anomalies) = match_file_lifts(
        file,
        head_file,
        base_lines,
        head_lines,
        &spec.target.name,
        selected,
    );
    for anomaly in &anomalies {
        match anomaly {
            MatchAnomaly::ImplCount { comp_field } => {
                deny(
                    report,
                    "impl_count",
                    1,
                    format!("component `{comp_field}`: several impl blocks: not modelled"),
                );
                return Ok(());
            }
            MatchAnomaly::Deleted { name, line } => {
                deny(
                    report,
                    "method_deleted",
                    *line,
                    format!(
                        "`{name}` left impl {} without exactly one target",
                        spec.target.name
                    ),
                );
            }
            MatchAnomaly::Appeared {
                comp_struct,
                name,
                line,
            } => {
                deny(
                    report,
                    "method_appeared",
                    *line,
                    format!("`{name}` appeared in impl {comp_struct} from nowhere"),
                );
            }
        }
    }
    // Union table, gated on regrouped components.
    let table = union_table(selected, global, allowed);
    let base_bytes = base_text.as_bytes();
    let head_bytes = head_text.as_bytes();
    let base_classes = base_lex.classes();
    let head_classes = head_lex.classes();
    // Body check per lifted method: pair expected against head
    // line by line, terminator-inclusive. Post-apply bases shorten
    // (`self.comp.x` becomes `self.x`); pre-apply bases name fields
    // directly, and apply+lift compose to the identical body.
    for one in &matched {
        let comp = selected[one.comp];
        let head_found = &one.head;
        let (base_first, base_last) = one.base_span;
        let base_body: Vec<&str> = base_lines
            .get(base_first - 1..base_last.min(base_lines.len()))
            .unwrap_or_default()
            .to_vec();
        let head_body: Vec<&str> = head_lines
            .get(head_found.first - 1..head_found.last.min(head_lines.len()))
            .unwrap_or_default()
            .to_vec();
        let expected = match crate::edits::rewrite_self_prefix(&base_body.concat(), &comp.field) {
            Ok((text, _)) => text,
            Err(_) => {
                deny(
                    report,
                    "method_body",
                    head_found.first,
                    format!(
                        "`{}`: `self.{}` split across lines cannot shorten here",
                        head_found.name, comp.field
                    ),
                );
                continue;
            }
        };
        // Shared lift-candidacy gate: the move must satisfy the
        // same contract forward lift enforces (shapes, single owning
        // component, calls that moved along). Text pairing below is
        // not enough: `Self` or an unmodelled `self` changes meaning
        // even when every byte pairs.
        gate_matched_lift(
            report,
            selected,
            &matched,
            base_methods,
            base_ufcs,
            rel,
            one,
        );
        // Expected classes from a standalone lex: the rewrite only
        // deletes code spans, so token structure (hence classes) is
        // exact for every surviving byte.
        let expected_lex = crate::lex::lex(&expected);
        let expected_lines: Vec<&str> = expected.split_inclusive('\n').collect();
        if expected_lines.len() != head_body.len() {
            deny(
                report,
                "method_body",
                head_found.first,
                format!(
                    "`{}`: expected {} lines, head {} lines",
                    head_found.name,
                    expected_lines.len(),
                    head_body.len()
                ),
            );
            continue;
        }
        let expected_bytes = expected.as_bytes();
        let expected_classes = expected_lex.classes();
        for (index, got) in head_body.iter().enumerate() {
            let head_no = head_found.first + index;
            let (Some((es, ee)), Some((hs, he))) = (
                expected_lex.line_range(index + 1),
                head_lex.line_range(head_no),
            ) else {
                deny(
                    report,
                    "method_body",
                    head_no,
                    format!("`{}`: line range out of bounds", head_found.name),
                );
                break;
            };
            match check_line_pair(
                &expected_bytes[es..ee],
                &expected_classes[es..ee],
                &head_bytes[hs..he],
                &head_classes[hs..he],
                &table,
            ) {
                LineCheck::Equal => {}
                LineCheck::Insertions(count) => {
                    report.count("insertions", count as u64);
                }
                LineCheck::Mismatch => {
                    if let Some(owner) = attribute_insertion(
                        &expected_bytes[es..ee],
                        &expected_classes[es..ee],
                        &head_bytes[hs..he],
                        &head_classes[hs..he],
                        selected,
                        global,
                        allowed,
                    ) {
                        deny(
                            report,
                            "insertion_without_regroup",
                            head_no,
                            format!(
                                "`.{owner}` inserted, but component `{owner}` did not regroup here"
                            ),
                        );
                    } else {
                        deny(
                            report,
                            "method_body",
                            head_no,
                            format!("`{}` differs here: {got:?}", head_found.name),
                        );
                    }
                    break;
                }
                LineCheck::Opaque => {
                    deny(
                        report,
                        "method_body",
                        head_no,
                        format!("`{}` differs in a string or comment here", head_found.name),
                    );
                    break;
                }
            }
        }
        for number in base_first..=base_last {
            base_mask.insert(number);
        }
        for number in head_found.first..=head_found.last {
            head_mask.insert(number);
        }
    }
    // Engine blocks: simulate removals for separator masking, then
    // align with pairing (forward never adds Engine lines).
    let base_engine_spans = impl_blocks_spans(file, &spec.target.name);
    let head_engine_spans = impl_blocks_spans(head_file, &spec.target.name);
    if base_engine_spans.len() != head_engine_spans.len() {
        deny(
            report,
            "impl_count",
            1,
            format!(
                "impl {} count changed ({} vs {})",
                spec.target.name,
                base_engine_spans.len(),
                head_engine_spans.len()
            ),
        );
        return Ok(());
    }
    for ((base_open, base_close), (head_open, head_close)) in
        base_engine_spans.iter().zip(head_engine_spans.iter())
    {
        // Simulate removals with tracked identities: dropped lines
        // (methods plus separators) mask on the base side.
        let mut sim: Vec<String> = base_lines
            .get(base_open - 1..(*base_close).min(base_lines.len()))
            .unwrap_or_default()
            .iter()
            .map(ToString::to_string)
            .collect();
        let mut ids: Vec<usize> = (*base_open..=*base_close).collect();
        let mut removals: Vec<(usize, usize)> = Vec::new();
        for span in matched
            .iter()
            .map(|one| one.base_span)
            .filter(|(first, _)| first >= base_open && first <= base_close)
        {
            removals.push((span.0 - *base_open + 1, span.1 - *base_open + 1));
        }
        removals.sort_by_key(|(first, _)| std::cmp::Reverse(*first));
        for (first, last) in &removals {
            for dropped in
                crate::lift::lift_remove_method_tracked(&mut sim, &mut ids, *first, *last)
            {
                base_mask.insert(dropped);
            }
        }
        let _ = (head_open, head_close);
    }
    // Comp blocks: carried base lines pair (insertion-aware); added
    // head lines must be exactly forward's scaffolding bytes.
    for comp in selected {
        let base_comp_spans = impl_blocks_spans(file, &comp.struct_name);
        let head_comp_spans = impl_blocks_spans(head_file, &comp.struct_name);
        if head_comp_spans.len() > base_comp_spans.len() + 1
            || head_comp_spans.len() < base_comp_spans.len()
        {
            deny(
                report,
                "impl_count",
                1,
                format!("component `{}`: impl count changed oddly", comp.field),
            );
            continue;
        }
        // Base block line numbers (unmasked) in order.
        let mut base_seq: Vec<usize> = Vec::new();
        for (open, close) in &base_comp_spans {
            for number in *open..=*close {
                if !base_mask.contains(&number) {
                    base_seq.push(number);
                }
            }
        }
        let created = base_comp_spans.is_empty() && !head_comp_spans.is_empty();
        let want_impl = format!("impl {} {{\n", comp.struct_name);
        for (open, close) in &head_comp_spans {
            // A created impl carries its leading blank outside the
            // block span; forward always adds exactly `"\n"`.
            if created {
                match head_lines.get(open.wrapping_sub(2)) {
                    Some(line) if *line == "\n" => {
                        head_mask.insert(open - 1);
                    }
                    _ => {
                        deny(
                            report,
                            "comp_impl_added",
                            *open,
                            format!("impl {} lacks its created leading blank", comp.struct_name),
                        );
                    }
                }
            }
            let mut base_index = 0;
            for number in *open..=*close {
                if head_mask.contains(&number) {
                    continue;
                }
                let (Some((hs, he)), mut paired) = (head_lex.line_range(number), false) else {
                    deny(
                        report,
                        "comp_impl_added",
                        number,
                        format!("impl {} line out of range", comp.struct_name),
                    );
                    continue;
                };
                let head_line = &head_bytes[hs..he];
                let head_line_classes = &head_classes[hs..he];
                if base_index < base_seq.len() {
                    let base_no = base_seq[base_index];
                    if let Some((bs, be)) = base_lex.line_range(base_no) {
                        match check_line_pair(
                            &base_bytes[bs..be],
                            &base_classes[bs..be],
                            head_line,
                            head_line_classes,
                            &table,
                        ) {
                            LineCheck::Equal | LineCheck::Insertions(_) => {
                                base_index += 1;
                                paired = true;
                            }
                            _ => {}
                        }
                    }
                }
                if paired {
                    continue;
                }
                // Added line: exactly `"\n"`, the impl opener, or the
                // closer — forward's scaffolding bytes, nothing else.
                if matches!(head_line, b"\n")
                    || head_line == want_impl.as_bytes()
                    || matches!(head_line, b"}\n")
                {
                    head_mask.insert(number);
                } else {
                    deny(
                        report,
                        "comp_impl_added",
                        number,
                        format!(
                            "impl {} gains code here: {:?}",
                            comp.struct_name,
                            String::from_utf8_lossy(head_line)
                        ),
                    );
                    base_index += 1;
                }
            }
            if base_index < base_seq.len() {
                deny(
                    report,
                    "comp_impl",
                    *open,
                    format!("impl {} lost base lines", comp.struct_name),
                );
            }
        }
    }
    Ok(())
}
