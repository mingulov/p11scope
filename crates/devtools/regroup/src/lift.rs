//! SPDX-License-Identifier: GPL-3.0-or-later
//! SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
//! `lift` (level 2): move the methods that use only one component's
//! fields, and call only such methods, into `impl <Component>` in the
//! same file. Inside a moved method `self.component.field` shortens to
//! `self.field`; callers are fixed through the E0599 loop. When the
//! borrow checker objects to a moved method, the method goes back and is
//! listed.
//!
//! `lift --inverse --reference DIR` moves the methods back into
//! `impl Engine` at their reference order, un-shortens `self.` to
//! `self.component.`, and strips method call-site segments.

use std::collections::{BTreeMap, BTreeSet};
use std::path::{Path, PathBuf};

use crate::apply::{PassMode, Session};
use crate::configs::Configs;
use crate::edits::rewrite_self_prefix;
use crate::files::{item_first_line, node_lines, parse_rs, rust_files};
use crate::plan::{ComponentState, replay_state};
use crate::report::{Record, Report};
use crate::shape::load_shape_split;
use crate::spec::{ComponentSpec, Spec};
use crate::{RegroupError, read_text};

pub(crate) use self::inverse::*;
pub use self::probe::*;
pub(crate) use self::ranges::*;

mod inverse;
mod probe;
mod ranges;

/// Run `lift`.
pub fn lift(
    spec_path: &Path,
    tree: &Path,
    names: &[String],
    configs: &Configs,
    cargo: &[String],
    inverse: bool,
    reference: Option<&Path>,
) -> Result<Report, RegroupError> {
    let spec = crate::spec::load(spec_path)?;
    if inverse {
        let Some(reference) = reference else {
            return Err(RegroupError::Usage(
                "lift --inverse needs --reference DIR".to_string(),
            ));
        };
        return lift_inverse(&spec, spec_path, tree, names, reference);
    }
    if reference.is_some() {
        return Err(RegroupError::Usage(
            "--reference is only for --inverse".to_string(),
        ));
    }
    lift_forward(&spec, spec_path, tree, names, configs, cargo)
}

fn lift_forward(
    spec: &Spec,
    spec_path: &Path,
    tree: &Path,
    names: &[String],
    configs: &Configs,
    cargo: &[String],
) -> Result<Report, RegroupError> {
    let selected = spec.select(spec_path, names)?;
    let comp_names: Vec<String> = selected.iter().map(|comp| comp.field.clone()).collect();
    let mut report = Report::new("lift", spec_path, &comp_names);

    // Level 1 must hold for every selected component.
    let struct_path = tree.join(&spec.target.file);
    let plain = spec.plain_names();
    let shape = match load_shape_split(
        &struct_path,
        &tree.join(spec.target.ctor_file()),
        &spec.target.name,
        &spec.target.constructor,
        &plain,
    )? {
        Ok(shape) => shape,
        Err(_) => {
            report.refuse();
            report.push(Record::plain("level1_missing", "struct shape unreadable"));
            return Ok(report);
        }
    };
    for &comp in &selected {
        if replay_state(comp, &shape) != ComponentState::Applied {
            report.refuse();
            report.push(Record::plain(
                "level1_missing",
                format!("component `{}`: level 1 is not applied", comp.field),
            ));
            return Ok(report);
        }
    }

    // Type identity before any move: every diagnostic the loop reads
    // must name the one proven target.
    let proof = match crate::cargo::prove_engine_unique(tree, spec) {
        Ok(proof) => proof,
        Err(record) => {
            report.refuse();
            report.push(record);
            return Ok(report);
        }
    };

    // Candidate analysis over the whole tree.
    let (methods, ufcs) = collect_engine_methods(tree, spec)?;
    let analysis = analyze(&selected, &methods, &ufcs);
    for refused in &analysis.refused {
        report.push(Record::site(
            "method_not_liftable",
            &refused.file,
            refused.line,
            1,
            format!("{}: {}", refused.name, refused.reason),
        ));
    }
    for candidate in &analysis.candidates {
        report.push(Record::site(
            "method_candidate",
            &candidate.file,
            candidate.line,
            1,
            format!("{}: into impl {}", candidate.name, candidate.struct_name),
        ));
    }
    if analysis.candidates.is_empty() {
        report.push(Record::plain("lift_empty", "no method qualifies"));
        return Ok(report);
    }

    // Batch move with revert iterations: restore and redo the kept set
    // until no lifted method is implicated, then run the E0599 loop.
    let mut session = Session::new(tree, cargo.to_vec());
    let mut kept: BTreeSet<(PathBuf, String)> = analysis
        .candidates
        .iter()
        .map(|candidate| (candidate.file.clone(), candidate.name.clone()))
        .collect();
    let by_key: BTreeMap<(PathBuf, String), &Candidate> = analysis
        .candidates
        .iter()
        .map(|candidate| ((candidate.file.clone(), candidate.name.clone()), candidate))
        .collect();
    // Method-name clashes in the target impl blocks refuse up front.
    for candidate in &analysis.candidates {
        if let Err(record) = check_method_clash(&session, candidate) {
            return session.refuse(report, record);
        }
    }
    let mut rounds = 0u32;
    loop {
        rounds += 1;
        if rounds > analysis.candidates.len() as u32 + 2 {
            return session.refuse(
                report,
                Record::plain("lift_fixpoint", "revert iterations did not converge"),
            );
        }
        // Restore and redo the kept set.
        session.rollback()?;
        let keep_list: Vec<&Candidate> = kept
            .iter()
            .filter_map(|key| by_key.get(key).copied())
            .collect();
        if let Err(record) = move_kept(&mut session, spec, &keep_list) {
            return session.refuse(report, record);
        }
        // E0599 loop per configuration, then borrow mapping. Site
        // records accumulate in a round scratch: a superseded round's
        // edits are restored, so its records must not linger.
        let mut lifted_map: BTreeMap<&str, &str> = BTreeMap::new();
        for candidate in &keep_list {
            lifted_map.insert(candidate.name.as_str(), candidate.comp.as_str());
        }
        let empty_fields: BTreeMap<&str, &str> = BTreeMap::new();
        let mut implicated: BTreeSet<(PathBuf, String)> = BTreeSet::new();
        let mut done = true;
        let mut round = Report::new("lift", spec_path, &comp_names);
        for config in &configs.config {
            // Fixpoint rewrites call sites; other errors are mapped.
            match session.fixpoint(
                spec,
                config,
                &empty_fields,
                &lifted_map,
                &proof,
                &mut round,
                PassMode::Lift,
            ) {
                Ok(passes) => {
                    round.push(Record::plain(
                        "config_clean",
                        format!("config `{}`: clean after {passes} passes", config.name),
                    ));
                }
                Err(record) => {
                    if record.kind != "other_errors" {
                        merge_round(&mut report, round);
                        return session.refuse(report, record);
                    }
                    // Map the round's remaining errors to lifted
                    // methods (no re-run: the fixpoint already
                    // consumed this configuration's diagnostics).
                    // Internal errors here still restore the tree.
                    let ranges = match lifted_ranges(&session, spec, &keep_list) {
                        Ok(ranges) => ranges,
                        Err(error) => {
                            merge_round(&mut report, round);
                            return session.refuse(
                                report,
                                Record::plain(
                                    "lift_internal",
                                    format!("cannot map errors to methods: {error}"),
                                ),
                            );
                        }
                    };
                    for other in round
                        .records
                        .iter()
                        .filter(|record| record.kind == "other_error")
                    {
                        let (Some(file), Some(line)) = (other.file.as_ref(), other.line) else {
                            continue;
                        };
                        let Some(rel) = crate::cargo::resolve_span_file(tree, file) else {
                            continue;
                        };
                        for candidate in &keep_list {
                            if let Some((start, end)) =
                                ranges.get(&(candidate.file.clone(), candidate.name.clone()))
                                && candidate.file == rel
                                && line >= *start
                                && line <= *end
                            {
                                implicated.insert((candidate.file.clone(), candidate.name.clone()));
                            }
                        }
                    }
                    if implicated.is_empty() {
                        merge_round(&mut report, round);
                        return session.refuse(report, record);
                    }
                    done = false;
                    break;
                }
            }
        }
        if done {
            // Merge the final round's records; superseded rounds stay
            // out.
            merge_round(&mut report, round);
            break;
        }
        // Revert the implicated methods (borrow errors and analysis
        // misses alike: any error inside a lifted method sends it back).
        for key in &implicated {
            kept.remove(key);
            if let Some(candidate) = by_key.get(key) {
                report.push(Record::site(
                    "method_reverted",
                    &candidate.file,
                    candidate.line,
                    1,
                    format!("{}: an error inside the lifted method", candidate.name),
                ));
            }
        }
        if kept.is_empty() {
            session.rollback()?;
            report.push(Record::plain("lift_empty", "every candidate reverted"));
            session.commit();
            return Ok(report);
        }
    }
    // Guard strings naming lifted methods: covered rows update, the
    // rest refuse (strings do not affect compilation, so this runs
    // after the loop; a refusal still restores everything).
    let final_methods: BTreeMap<&str, &str> = kept
        .iter()
        .filter_map(|key| by_key.get(key))
        .map(|candidate| (candidate.name.as_str(), candidate.comp.as_str()))
        .collect();
    if let Err(record) = lift_guards(&mut session, spec, &final_methods, &mut report) {
        return session.refuse(report, record);
    }
    session.commit();
    for key in &kept {
        if let Some(candidate) = by_key.get(key) {
            report.push(Record::site(
                "method_lifted",
                &candidate.file,
                candidate.line,
                1,
                format!("{}: into impl {}", candidate.name, candidate.struct_name),
            ));
        }
    }
    report.count("methods_lifted", kept.len() as u64);
    report.count("methods_reverted", (by_key.len() - kept.len()) as u64);
    Ok(report)
}

/// One inherent `impl Engine` method, located.
#[derive(Debug, Clone)]
pub struct EngineMethod {
    /// Tree-relative file.
    pub file: PathBuf,
    /// Method name.
    pub name: String,
    /// First line including attached attrs/docs.
    pub first_line: usize,
    /// Last line.
    pub last_line: usize,
    /// The method lines, exactly as written.
    pub text: Vec<String>,
    /// Receiver shape: `ref_self` (&self), `mut_self` (&mut self), other.
    pub receiver: Receiver,
    /// True for inherited (private) visibility: only private methods
    /// lift, because only engine-subtree callers can traverse the
    /// private component field to the moved method.
    pub private: bool,
    /// `self.<comp>` first segments used (post-level-1 paths).
    pub comp_uses: BTreeSet<String>,
    /// `self.<method>` calls.
    pub self_calls: BTreeSet<String>,
    /// `self` used in an unclassifiable way.
    pub self_other: bool,
    /// A macro in the body mentions `self`.
    pub macro_self: bool,
    /// A macro in the body names a `super`/`crate` path (macro
    /// expansion is opaque; module-relative paths inside one are
    /// not modelled).
    pub macro_path: bool,
    /// Mentions of `Self` (the type would change meaning).
    pub mentions_self_ty: bool,
}

/// Receiver shapes.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Receiver {
    /// `&self`.
    Ref,
    /// `&mut self`.
    Mut,
    /// Anything else (by value, boxed, none): never lifted.
    Other,
}

/// Greatest fixpoint: a private method qualifies for a component
/// when it uses only that component's first segments (at least one),
/// calls only qualified methods, has no unmodelled `self` use, and is
/// never named through a UFCS path (`Engine::method` sites are not
/// rewritten).
fn analyze(
    selected: &[&ComponentSpec],
    methods: &[EngineMethod],
    ufcs: &BTreeSet<String>,
) -> Analysis {
    let mut outcome = Analysis::default();
    let comp_of: BTreeMap<&str, &ComponentSpec> = selected
        .iter()
        .map(|comp| (comp.field.as_str(), *comp))
        .collect();
    // Pre-filter by receiver and self shape (shared gates; the
    // verifier applies the same checks to moved methods).
    let mut pure: BTreeMap<(PathBuf, String), (&EngineMethod, &str)> = BTreeMap::new();
    for method in methods {
        if let Err(shape) = check_method_shapes(method, ufcs) {
            outcome.refused.push(Refused {
                file: method.file.clone(),
                name: method.name.clone(),
                line: method.first_line,
                reason: shape.reason().to_string(),
            });
            continue;
        }
        match resolve_comp_uses(&method.comp_uses, selected) {
            Ok(comp) => {
                let spec = comp_of[comp.as_str()];
                pure.insert(
                    (method.file.clone(), method.name.clone()),
                    (method, spec.field.as_str()),
                );
            }
            Err(error) => outcome.refused.push(Refused {
                file: method.file.clone(),
                name: method.name.clone(),
                line: method.first_line,
                reason: error.reason(),
            }),
        }
    }
    // Fixpoint over self-calls: a call to a non-pure method disqualifies.
    // Calls resolve by name across the tree (methods are unique per
    // impl; overloads do not exist in Rust).
    let mut qualified: BTreeMap<(PathBuf, String), (&EngineMethod, &str)> = pure;
    loop {
        let names: BTreeSet<&str> = qualified
            .values()
            .map(|(method, _)| method.name.as_str())
            .collect();
        let mut drop_keys = Vec::new();
        for (key, (method, _)) in &qualified {
            // A call to a method that exists on Engine but is not
            // qualified disqualifies; a call to an unknown name
            // (trait or helper) disqualifies too.
            if calls_outside(&method.self_calls, &names).is_some() {
                drop_keys.push(key.clone());
            }
        }
        if drop_keys.is_empty() {
            break;
        }
        for key in drop_keys {
            if let Some((method, _)) = qualified.remove(&key) {
                outcome.refused.push(Refused {
                    file: method.file.clone(),
                    name: method.name.clone(),
                    line: method.first_line,
                    reason: "calls a method outside the component set".to_string(),
                });
            }
        }
    }
    for ((file, name), (method, comp)) in &qualified {
        let spec = comp_of[comp];
        outcome.candidates.push(Candidate {
            file: file.clone(),
            name: name.clone(),
            line: method.first_line,
            comp: comp.to_string(),
            struct_name: spec.struct_name.clone(),
        });
    }
    outcome
        .candidates
        .sort_by(|a, b| (&a.file, a.line).cmp(&(&b.file, b.line)));
    outcome
        .refused
        .sort_by(|a, b| (&a.file, a.line).cmp(&(&b.file, b.line)));
    outcome
}

/// Refuse when the target `impl Struct` already holds a method of this
/// name (moving would shadow or duplicate it).
fn check_method_clash(session: &Session, candidate: &Candidate) -> Result<(), Record> {
    let text = session
        .text(&candidate.file)
        .map_err(|error| Record::plain("io_error", format!("cannot reread file: {error}")))?;
    let _ = text;
    let file = parse_rs(&session.tree.join(&candidate.file))
        .map_err(|error| Record::plain("parse_refusal", format!("file unparsable: {error}")))?;
    for item in &file.items {
        if let syn::Item::Impl(block) = item
            && block.trait_.is_none()
            && let syn::Type::Path(ty) = block.self_ty.as_ref()
            && ty.qself.is_none()
            && ty.path.is_ident(&candidate.struct_name)
        {
            for inner in &block.items {
                if let syn::ImplItem::Fn(method) = inner
                    && method.sig.ident == candidate.name
                {
                    return Err(Record::site(
                        "method_clash",
                        &candidate.file,
                        candidate.line,
                        1,
                        format!(
                            "impl {} already holds `{}`",
                            candidate.struct_name, candidate.name
                        ),
                    ));
                }
            }
        }
    }
    Ok(())
}

/// Move the kept methods: out of `impl Engine`, into `impl Struct` in
/// the same file (created after the component struct when missing),
/// with `self.component.` shortened. Removal drops one adjacent blank
/// separator; insertion merges blanks (never doubles).
fn move_kept(session: &mut Session, spec: &Spec, kept: &[&Candidate]) -> Result<(), Record> {
    let mut by_file: BTreeMap<PathBuf, Vec<&Candidate>> = BTreeMap::new();
    for candidate in kept {
        by_file
            .entry(candidate.file.clone())
            .or_default()
            .push(*candidate);
    }
    for (rel, mut candidates) in by_file {
        candidates.sort_by_key(|candidate| candidate.line);
        let text = session
            .text(&rel)
            .map_err(|error| Record::plain("io_error", format!("cannot reread file: {error}")))?;
        let file = parse_rs(&session.tree.join(&rel))
            .map_err(|error| Record::plain("parse_refusal", format!("file unparsable: {error}")))?;
        // Locate each method's current lines by name within impl Engine.
        // Terminator-inclusive lines: carried bytes stay exact.
        let lines: Vec<&str> = text.split_inclusive('\n').collect();
        let mut moves: Vec<(usize, usize, Vec<String>, &Candidate)> = Vec::new();
        for candidate in &candidates {
            let found = find_engine_method(&file, &lines, &spec.target.name, &candidate.name)
                .ok_or_else(|| {
                    Record::site(
                        "method_vanished",
                        &rel,
                        candidate.line,
                        1,
                        format!("`{}` left impl Engine under lift", candidate.name),
                    )
                })?;
            moves.push((found.0, found.1, found.2, candidate));
        }
        // Rewrite bodies.
        let mut rewritten: Vec<(usize, usize, Vec<String>, &Candidate)> = Vec::new();
        for (first, last, method_lines, candidate) in moves {
            let joined = method_lines.concat();
            let (shortened, count) =
                rewrite_self_prefix(&joined, &candidate.comp).map_err(|stranded| {
                    Record::site(
                        "method_stranded",
                        &rel,
                        first + stranded.line - 1,
                        1,
                        format!(
                            "`{}`: `self.{}` split across lines cannot shorten here",
                            candidate.name, candidate.comp
                        ),
                    )
                })?;
            if count == 0 {
                return Err(Record::site(
                    "lift_without_self_sites",
                    &rel,
                    first,
                    1,
                    format!(
                        "`{}` uses no `self.{}` path",
                        candidate.name, candidate.comp
                    ),
                ));
            }
            rewritten.push((
                first,
                last,
                shortened
                    .split_inclusive('\n')
                    .map(str::to_string)
                    .collect(),
                candidate,
            ));
        }
        // Remove from impl Engine (descending) with the shared rule.
        let mut owned: Vec<String> = lines.iter().map(ToString::to_string).collect();
        let mut ordered = rewritten.clone();
        ordered.sort_by_key(|(first, _, _, _)| std::cmp::Reverse(*first));
        for (first, last, _, _) in &ordered {
            lift_remove_method(&mut owned, *first, *last);
        }
        // Insert into impl Struct per component (ascending base order).
        let mut by_struct: BTreeMap<&str, Vec<(Vec<String>, &Candidate)>> = BTreeMap::new();
        for (_, _, method_lines, candidate) in &rewritten {
            by_struct
                .entry(candidate.struct_name.as_str())
                .or_default()
                .push((method_lines.clone(), candidate));
        }
        for (struct_name, group) in &by_struct {
            // Find or create the impl block in the CURRENT text.
            let current = owned.concat();
            let parsed: syn::File = syn::parse_str(&current).map_err(|error| {
                Record::plain(
                    "parse_refusal",
                    format!("file unparsable mid-lift: {error}"),
                )
            })?;
            let mut anchors = Vec::new();
            for item in &parsed.items {
                if let syn::Item::Impl(block) = item
                    && block.trait_.is_none()
                    && let syn::Type::Path(ty) = block.self_ty.as_ref()
                    && ty.qself.is_none()
                    && ty.path.is_ident(struct_name)
                {
                    anchors.push(node_lines(block).1);
                }
            }
            if anchors.len() > 1 {
                return Err(Record::site(
                    "impl_count",
                    &rel,
                    1,
                    1,
                    format!("two inherent impl {struct_name} blocks: not modelled"),
                ));
            }
            let anchor = anchors.into_iter().next();
            let groups: Vec<Vec<String>> = group
                .iter()
                .map(|(method_lines, _)| method_lines.clone())
                .collect();
            match anchor {
                Some(close_line) => {
                    lift_insert_before_close(&mut owned, close_line, &groups);
                }
                None => {
                    // Create `impl Struct { ... }` after the struct item.
                    let mut struct_end = None;
                    for item in &parsed.items {
                        if let syn::Item::Struct(item) = item
                            && item.ident == *struct_name
                        {
                            struct_end = Some(node_lines(item).1);
                        }
                    }
                    let Some(end) = struct_end else {
                        return Err(Record::site(
                            "lift_anchor",
                            &rel,
                            1,
                            1,
                            format!("struct `{struct_name}` not found in its file"),
                        ));
                    };
                    if end == owned.len() && !current.ends_with('\n') {
                        // Creating after an unterminated last line
                        // would silently terminate it: refuse instead.
                        return Err(Record::site(
                            "lift_anchor",
                            &rel,
                            end,
                            1,
                            format!(
                                "struct `{struct_name}` is last without a newline; format it first"
                            ),
                        ));
                    }
                    lift_create_impl(&mut owned, end, struct_name, &groups);
                }
            }
        }
        let new_text = owned.concat();
        session
            .write(&rel, &new_text)
            .map_err(|error| Record::plain("io_error", format!("cannot write file: {error}")))?;
    }
    Ok(())
}

/// String literals naming lifted methods (`.method` inside a
/// literal) need guard rows: `update` rows rewrite, anything else
/// refuses.
fn lift_guards(
    session: &mut Session,
    spec: &Spec,
    methods: &BTreeMap<&str, &str>,
    report: &mut Report,
) -> Result<(), Record> {
    use crate::edits::{
        GuardSegment, InsertTable, apply_guard_segments, guard_row_expectations, string_hits,
    };
    use crate::spec::GuardAction;
    if methods.is_empty() {
        return Ok(());
    }
    let names: BTreeSet<&str> = methods.keys().copied().collect();
    let mut rows: BTreeMap<(PathBuf, usize), GuardAction> = BTreeMap::new();
    for row in &spec.guard {
        rows.insert((row.file.clone(), row.line), row.action);
    }
    // Component-grouped table for the rewrite.
    let mut by_comp: BTreeMap<&str, Vec<&str>> = BTreeMap::new();
    for (method, comp) in methods {
        by_comp.entry(*comp).or_default().push(*method);
    }
    let owned: Vec<(&str, &[&str])> = by_comp
        .iter()
        .map(|(comp, list)| (*comp, list.as_slice()))
        .collect();
    let table = InsertTable::new(&owned);
    for rel in rust_files(session.tree)
        .map_err(|error| Record::plain("io_error", format!("cannot walk tree: {error}")))?
    {
        if spec
            .guard_exclude
            .iter()
            .any(|pattern| crate::files::matches_glob(pattern, &rel))
        {
            continue;
        }
        let text = session
            .text(&rel)
            .map_err(|error| Record::plain("io_error", format!("cannot reread file: {error}")))?;
        // Lexer-grounded scan: every string token is visible,
        // including multi-line literals; comments never hit.
        let lexed = crate::lex::lex(&text);
        let mut segments: Vec<GuardSegment> = Vec::new();
        let mut updated_rows: BTreeSet<usize> = BTreeSet::new();
        for hit in string_hits(&text, &lexed, &names) {
            // Only literals naming a lifted method count (string_hits
            // already filtered by name set).
            match rows.get(&(rel.clone(), hit.start_line)) {
                Some(GuardAction::Update) => {
                    if !updated_rows.insert(hit.start_line) {
                        continue;
                    }
                    let Some(expected) =
                        guard_row_expectations(&text, &lexed, hit.start_line, &table)
                    else {
                        return Err(Record::site(
                            "guard_row_stale",
                            &rel,
                            hit.start_line,
                            1,
                            "guard row names no string literal here".to_string(),
                        ));
                    };
                    if expected.count == 0 {
                        if expected.replayed {
                            report.push(Record::site(
                                "guard_replay_skipped",
                                &rel,
                                hit.start_line,
                                1,
                                "guard line already updated".to_string(),
                            ));
                            continue;
                        }
                        return Err(Record::site(
                            "guard_row_stale",
                            &rel,
                            hit.start_line,
                            1,
                            "guard line names no lifted method to update".to_string(),
                        ));
                    }
                    segments.extend(expected.segments);
                }
                Some(GuardAction::Keep) => {}
                None => {
                    return Err(Record::site(
                        "guard_uncovered",
                        &rel,
                        hit.start_line,
                        1,
                        "string literal names a lifted method with no [[guard]] row".to_string(),
                    ));
                }
            }
        }
        if !segments.is_empty() {
            let Some(new_bytes) = apply_guard_segments(text.as_bytes(), &segments) else {
                return Err(Record::site(
                    "guard_row_stale",
                    &rel,
                    1,
                    1,
                    "guard rewrite misaligned; refusing".to_string(),
                ));
            };
            let new_text = String::from_utf8(new_bytes).map_err(|_| {
                Record::site(
                    "guard_row_stale",
                    &rel,
                    1,
                    1,
                    "guard rewrite broke UTF-8".to_string(),
                )
            })?;
            session.write(&rel, &new_text).map_err(|error| {
                Record::plain("io_error", format!("cannot write file: {error}"))
            })?;
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn flags(tokens: &str) -> (bool, bool, bool) {
        let stream: proc_macro2::TokenStream = tokens.parse().expect("tokens");
        let mut probe = SelfProbe {
            receiver: Receiver::Other,
            comp_uses: BTreeSet::new(),
            self_calls: BTreeSet::new(),
            self_other: false,
            macro_self: false,
            macro_path: false,
            mentions_self_ty: false,
        };
        flag_macro_tokens(&stream, &mut probe);
        (probe.macro_self, probe.mentions_self_ty, probe.macro_path)
    }

    #[test]
    fn macro_word_flags() {
        // (tokens, macro_self, mentions_self_ty, macro_path)
        for (tokens, want) in [
            ("Self :: marker ()", (false, true, false)),
            ("{ Self :: NAME }", (false, true, false)),
            ("[vec ![Self :: new ()]]", (false, true, false)),
            ("self . trace . ta", (true, false, false)),
            ("super :: limit :: MAX", (false, false, true)),
            ("crate :: LIM", (false, false, true)),
            ("\"self Self super crate\"", (true, true, true)),
            ("1 + 2", (false, false, false)),
            ("'a", (false, false, false)),
            (
                "itself selff Selfx cratey super_ Myself",
                (false, false, false),
            ),
            ("\"cratey Selfish\"", (false, false, false)),
        ] {
            assert_eq!(flags(tokens), want, "{tokens}");
        }
    }
}
