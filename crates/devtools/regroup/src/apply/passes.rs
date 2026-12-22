//! SPDX-License-Identifier: GPL-3.0-or-later
//! SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
//! split-from: crates/devtools/regroup/src/apply.rs

use super::*;

impl<'a> Session<'a> {
    /// Run one configuration to fixpoint: rewrite classified sites until
    /// no target diagnostic is left, then require zero other errors.
    /// Returns the pass count. Knock-on errors (E0308 and friends) are
    /// tolerated while target sites remain; at fixpoint any remaining
    /// error refuses.
    #[allow(clippy::too_many_arguments)]
    pub fn fixpoint(
        &mut self,
        spec: &Spec,
        config: &Config,
        fields: &BTreeMap<&str, &str>,
        methods: &BTreeMap<&str, &str>,
        proof: &crate::cargo::EngineProof,
        report: &mut Report,
        mode: PassMode,
    ) -> Result<u32, Record> {
        let mut passes = 0u32;
        let mut use_rounds = 0u32;
        loop {
            passes += 1;
            if passes > MAX_PASSES {
                return Err(Record::plain(
                    "no_fixpoint",
                    format!(
                        "config `{}`: still rewriting after {MAX_PASSES} passes",
                        config.name
                    ),
                ));
            }
            let output = run_check(self.tree, config, &self.cargo).map_err(|error| {
                Record::plain("cargo_failed", format!("config `{}`: {error}", config.name))
            })?;
            if !output.success
                && !output
                    .diagnostics
                    .iter()
                    .any(|diagnostic| diagnostic.level == "error")
            {
                // The command failed before rustc produced error
                // diagnostics (or produced none at all): nothing was
                // checked, so this is a refusal, never clean.
                return Err(Record::plain(
                    "cargo_failed",
                    format!(
                        "config `{}`: check failed with no error diagnostics (exit {:?}; stderr: {})",
                        config.name,
                        output.code,
                        output.stderr_tail.trim(),
                    ),
                ));
            }
            let diags = output.diagnostics;
            let mut rewrites: BTreeMap<(PathBuf, usize, usize), (String, String)> = BTreeMap::new();
            let mut others: Vec<Record> = Vec::new();
            let mut use_errors = Vec::new();
            for diag in &diags {
                match classify(diag, proof, fields, methods) {
                    Classified::Field { field, comp, span }
                    | Classified::Method {
                        method: field,
                        comp,
                        span,
                    } => match resolve_span_file(self.tree, &span.file) {
                        Some(rel) => {
                            rewrites.insert((rel, span.byte_start, span.byte_end), (comp, field));
                        }
                        None => others.push(Record::plain(
                            "foreign_span",
                            format!(
                                "config `{}`: span path refused (outside the tree, non-canonical, or unreadable): {}",
                                config.name, span.file
                            ),
                        )),
                    },
                    Classified::LiteralOrPattern { kind, name, span } => {
                        let detail = match &span {
                            Some(span) => match resolve_span_file(self.tree, &span.file) {
                                Some(rel) => {
                                    let map = LineMap::new(&self.text(&rel).unwrap_or_default());
                                    let (line, col) = map.line_col(
                                        &self.text(&rel).unwrap_or_default(),
                                        span.byte_start,
                                    );
                                    return Err(Record::site(
                                        kind,
                                        &rel,
                                        line,
                                        col,
                                        format!(
                                            "config `{}`: `{name}` in a literal or pattern; \
                                             restructuring is not modelled",
                                            config.name
                                        ),
                                    ));
                                }
                                None => format!(
                                    "config `{}`: `{name}` in a literal or pattern (span path refused)",
                                    config.name
                                ),
                            },
                            None => format!(
                                "config `{}`: `{name}` in a literal or pattern (no plain span)",
                                config.name
                            ),
                        };
                        return Err(Record::plain(kind, detail));
                    }
                    Classified::TypeMismatch {
                        name,
                        observed,
                        code,
                        span,
                    } => {
                        // A moved member on a foreign type never
                        // resolves: refuse at once, naming the
                        // observed text and the accepted spellings.
                        let code = code.as_deref().unwrap_or("error");
                        let detail = match &span {
                            Some(span) => match resolve_span_file(self.tree, &span.file) {
                                Some(rel) => {
                                    let map = LineMap::new(&self.text(&rel).unwrap_or_default());
                                    let (line, col) = map.line_col(
                                        &self.text(&rel).unwrap_or_default(),
                                        span.byte_start,
                                    );
                                    return Err(Record::site(
                                        "type_unmodelled",
                                        &rel,
                                        line,
                                        col,
                                        format!(
                                            "config `{}`: `{name}` on unmodelled type `{observed}` \
                                             ({code}); want one of: {}",
                                            config.name,
                                            proof.wanted(),
                                        ),
                                    ));
                                }
                                None => format!(
                                    "config `{}`: `{name}` on unmodelled type `{observed}` \
                                     ({code}, span path refused); want one of: {}",
                                    config.name,
                                    proof.wanted(),
                                ),
                            },
                            None => format!(
                                "config `{}`: `{name}` on unmodelled type `{observed}` \
                                 ({code}, no plain span); want one of: {}",
                                config.name,
                                proof.wanted(),
                            ),
                        };
                        return Err(Record::plain("type_unmodelled", detail));
                    }
                    Classified::OtherError { diagnostic } => {
                        if mode == PassMode::Apply
                            && matches!(diagnostic.code.as_deref(), Some("E0432" | "E0433"))
                        {
                            use_errors.push(diagnostic);
                        } else {
                            push_other(&mut others, config, &diagnostic, self.tree);
                        }
                    }
                    Classified::NonError { .. } => {}
                }
            }
            if rewrites.is_empty() {
                if mode == PassMode::Apply && !use_errors.is_empty() {
                    use_rounds += 1;
                    if use_rounds > MAX_USE_ROUNDS {
                        return Err(Record::plain(
                            "use_fixpoint",
                            format!(
                                "config `{}`: imports still unresolved after {MAX_USE_ROUNDS} rounds",
                                config.name
                            ),
                        ));
                    }
                    let fixed = self.fixup_uses(spec, config, &use_errors)?;
                    if fixed == 0 {
                        // Present but still failing: not ours.
                        for diagnostic in &use_errors {
                            push_other(&mut others, config, diagnostic, self.tree);
                        }
                    } else {
                        report.count("uses_added", fixed);
                        continue;
                    }
                }
                if others.is_empty() {
                    return Ok(passes);
                }
                // Attach every remaining error: lift maps them to
                // methods, and a cap would turn reverts into refusals.
                for other in &others {
                    report.push(other.clone());
                }
                report.count("other_errors", others.len() as u64);
                return Err(Record::plain(
                    "other_errors",
                    format!(
                        "config `{}`: {} error(s) that are not regroup sites; tree restored",
                        config.name,
                        others.len()
                    ),
                ));
            }
            self.apply_rewrites(config, rewrites, report)?;
        }
    }

    /// Validate every rewrite span against the current bytes and insert
    /// the segments.
    pub(super) fn apply_rewrites(
        &mut self,
        config: &Config,
        rewrites: BTreeMap<(PathBuf, usize, usize), (String, String)>,
        report: &mut Report,
    ) -> Result<(), Record> {
        let mut by_file: BTreeMap<PathBuf, Vec<(usize, usize, String, String)>> = BTreeMap::new();
        for ((rel, start, end), (comp, name)) in rewrites {
            by_file
                .entry(rel)
                .or_default()
                .push((start, end, comp, name));
        }
        for (rel, mut sites) in by_file {
            let text = self.text(&rel).map_err(|error| {
                Record::plain("io_error", format!("cannot reread site file: {error}"))
            })?;
            sites.sort_by_key(|(start, _, _, _)| *start);
            // Overlapping spans (two diagnostics, one site) collapse:
            // dedupe exact duplicates, refuse overlaps.
            let mut deduped: Vec<(usize, usize, String, String)> = Vec::new();
            for site in sites {
                if let Some(last) = deduped.last() {
                    if last.0 == site.0 && last.1 == site.1 {
                        if last.2 != site.2 || last.3 != site.3 {
                            return Err(Record::plain(
                                "span_conflict",
                                format!(
                                    "config `{}`: two rewrites at {}:{}",
                                    config.name,
                                    rel.display(),
                                    site.0
                                ),
                            ));
                        }
                        continue;
                    }
                    if site.0 < last.1 {
                        return Err(Record::plain(
                            "span_overlap",
                            format!(
                                "config `{}`: overlapping spans at {}:{}",
                                config.name,
                                rel.display(),
                                site.0
                            ),
                        ));
                    }
                }
                deduped.push(site);
            }
            let bytes = text.as_bytes();
            let map = LineMap::new(&text);
            let lex = crate::lex::lex(&text);
            let mut inserts: Vec<(usize, &str)> = Vec::new();
            for (start, end, comp, name) in &deduped {
                if start >= end || *end > bytes.len() || *start == 0 {
                    return Err(Record::plain(
                        "stale_span",
                        format!(
                            "config `{}`: span out of range at {}:{start}",
                            config.name,
                            rel.display()
                        ),
                    ));
                }
                if &bytes[*start..*end] != name.as_bytes() {
                    let (line, col) = map.line_col(&text, *start);
                    return Err(Record::site(
                        "stale_span",
                        &rel,
                        line,
                        col,
                        format!(
                            "config `{}`: span names {:?}, want `{name}`",
                            config.name,
                            String::from_utf8_lossy(&bytes[*start..*end]),
                        ),
                    ));
                }
                if bytes[*start - 1] != b'.' {
                    let (line, col) = map.line_col(&text, *start);
                    return Err(Record::site(
                        "span_not_member",
                        &rel,
                        line,
                        col,
                        format!(
                            "config `{}`: `{name}` is not a member access here",
                            config.name
                        ),
                    ));
                }
                // The span and its member dot must be code (never
                // string/comment bytes): defense in depth behind the
                // compiler, which only emits spans at real code.
                if !lex.is_code_range(*start, *end)
                    || lex.class_at(*start - 1) != crate::lex::Class::Code
                {
                    let (line, col) = map.line_col(&text, *start);
                    return Err(Record::site(
                        "span_opaque",
                        &rel,
                        line,
                        col,
                        format!("config `{}`: `{name}` span is not code here", config.name),
                    ));
                }
                // Skip `.comp.name` (already rewritten): replay-safe.
                // `start` is the name after its member dot, so the
                // `.comp` check excludes that dot.
                let back = format!(".{comp}");
                if text[..start.saturating_sub(1)].ends_with(back.as_str()) {
                    continue;
                }
                inserts.push((*start, comp.as_str()));
            }
            if inserts.is_empty() {
                continue;
            }
            let new_text = insert_segments(&text, &inserts).map_err(|offset| {
                let (line, col) = map.line_col(&text, offset.min(text.len()));
                Record::site(
                    "stale_span",
                    &rel,
                    line,
                    col,
                    format!("config `{}`: cannot insert before a member", config.name),
                )
            })?;
            self.write(&rel, &new_text).map_err(|error| {
                Record::plain("io_error", format!("cannot write site file: {error}"))
            })?;
            for (start, _, comp, name) in &deduped {
                if inserts.iter().any(|(offset, _)| offset == start) {
                    let (line, col) = map.line_col(&text, *start);
                    report.push(Record::site(
                        "site_rewritten",
                        &rel,
                        line,
                        col,
                        format!("config `{}`: `{comp}.{name}`", config.name),
                    ));
                    report.count("sites_rewritten", 1);
                }
            }
        }
        Ok(())
    }
}

impl<'a> Session<'a> {
    /// Copy missing imports for component-struct field types from the
    /// struct file into the owner chunk. Returns the number of lines
    /// added. Only E0432/E0433 diagnostics whose primary span sits in a
    /// component-struct region qualify; the rest are left for the
    /// fixpoint refusal.
    pub(super) fn fixup_uses(
        &mut self,
        spec: &Spec,
        config: &Config,
        diags: &[crate::cargo::Diagnostic],
    ) -> Result<u64, Record> {
        let selected = spec
            .component
            .iter()
            .map(|comp| (comp.field.as_str(), comp))
            .collect::<BTreeMap<_, _>>();
        let mut fixed = 0u64;
        for diag in diags {
            let Some(span) = diag.spans.first() else {
                continue;
            };
            let Some(rel) = resolve_span_file(self.tree, &span.file) else {
                continue;
            };
            // Which component chunk holds this span?
            let mut target: Option<&ComponentSpec> = None;
            for comp in selected.values() {
                if comp.owner_file != rel || comp.owner_file == spec.target.file {
                    continue;
                }
                let file = parse_rs(&self.tree.join(&rel)).map_err(|error| {
                    Record::plain("parse_refusal", format!("owner unparsable: {error}"))
                })?;
                for item in &file.items {
                    if let syn::Item::Struct(item) = item
                        && item.ident == comp.struct_name.as_str()
                    {
                        let (start, end) = node_lines(item);
                        if span.line_start >= start && span.line_start <= end {
                            target = Some(comp);
                        }
                    }
                }
            }
            let Some(comp) = target else {
                continue;
            };
            let Some(ident) = last_backquoted_ident(&diag.message) else {
                continue;
            };
            // The struct file's original imports name this ident exactly once.
            // Candidates are single-line plain uses (found by the lexer,
            // parsed by `syn`) binding the ident — the same rule `verify`
            // recomputes with. Bare-name imports bind extern names and
            // globs bind nothing provable: never candidates.
            let base = match self.original.get(&spec.target.file) {
                Some(text) => text.clone(),
                None => self.text(&spec.target.file).map_err(|error| {
                    Record::plain("io_error", format!("cannot reread struct: {error}"))
                })?,
            };
            let base_lex = crate::lex::lex(&base);
            let mut candidates = Vec::new();
            for line_no in 1..=base_lex.line_count() {
                if !base_lex.line_opens_use(&base, line_no) {
                    continue;
                }
                let code = base_lex
                    .code_bytes_on_line(&base, line_no)
                    .unwrap_or_default();
                let code_str = std::str::from_utf8(&code).unwrap_or("");
                let Some(item) = parse_use_line(code_str) else {
                    continue;
                };
                if matches!(item.tree, syn::UseTree::Name(_)) {
                    continue;
                }
                if use_provides(&item).is_some_and(|provides| provides.contains(ident.as_str())) {
                    candidates.push(code_str.trim().to_string());
                }
            }
            if candidates.is_empty() {
                return Err(Record::site(
                    "use_unresolved",
                    &rel,
                    span.line_start,
                    span.column_start,
                    format!(
                        "config `{}`: `{ident}` has no `use` line in {}",
                        config.name,
                        spec.target.file.display()
                    ),
                ));
            }
            if candidates.len() > 1 {
                return Err(Record::site(
                    "use_ambiguous",
                    &rel,
                    span.line_start,
                    span.column_start,
                    format!(
                        "config `{}`: `{ident}` matches {} `use` lines",
                        config.name,
                        candidates.len()
                    ),
                ));
            }
            let Some(adapted) = adapt_use_for_child(&candidates[0]) else {
                return Err(Record::site(
                    "use_not_modelled",
                    &rel,
                    span.line_start,
                    span.column_start,
                    format!(
                        "config `{}`: cannot adapt `{}` for a child module",
                        config.name,
                        candidates[0].trim()
                    ),
                ));
            };
            if self.insert_chunk_use(comp, &adapted)? {
                fixed += 1;
            }
        }
        Ok(fixed)
    }

    /// Insert a `use` line into the component chunk's use-run,
    /// rebuilding the run region (leading blank, sorted unique uses,
    /// trailing blank) via the shared [`chunk_run_text`] `verify`
    /// recomputes with. Returns false when the line is already there.
    pub(super) fn insert_chunk_use(
        &mut self,
        comp: &ComponentSpec,
        use_line: &str,
    ) -> Result<bool, Record> {
        let text = self
            .text(&comp.owner_file)
            .map_err(|error| Record::plain("io_error", format!("cannot reread owner: {error}")))?;
        let file = parse_rs(&self.tree.join(&comp.owner_file)).map_err(|error| {
            Record::plain("parse_refusal", format!("owner unparsable: {error}"))
        })?;
        let mut struct_start = None;
        for item in &file.items {
            if let syn::Item::Struct(item) = item
                && item.ident == comp.struct_name.as_str()
            {
                struct_start = Some(node_lines(item).0);
            }
        }
        let Some(start) = struct_start else {
            return Err(Record::plain(
                "use_anchor",
                format!("component `{}`: struct block not found", comp.field),
            ));
        };
        let lex = crate::lex::lex(&text);
        let mut lines: Vec<String> = text.split_inclusive('\n').map(str::to_string).collect();
        // The run region above the struct: a separating blank (a use
        // directly above the struct is malformed, never forward-made),
        // contiguous `use` lines above it, and the leading blank.
        if start < 2 {
            return Err(Record::plain(
                "use_anchor",
                format!(
                    "component `{}`: struct on line 1 has no room above",
                    comp.field
                ),
            ));
        }
        let below = start - 1;
        if !lex.line_is_blank(below) && lex.line_opens_use(&text, below) {
            return Err(Record::plain(
                "use_anchor",
                format!(
                    "component `{}`: use-run lacks its separating blank",
                    comp.field
                ),
            ));
        }
        // Region start: over the separating blank and use lines when
        // present (empty region at the struct otherwise: owner content
        // directly above means no run yet).
        let mut region_start = start;
        if lex.line_is_blank(below) {
            let mut at = below;
            while at > 1 && lex.line_opens_use(&text, at - 1) {
                at -= 1;
            }
            region_start = at;
            if at < below && at > 1 && lex.line_is_blank(at - 1) {
                region_start = at - 1;
            }
        }
        let region_end = start - 1;
        if region_start < 1
            || region_start - 1 > lines.len()
            || region_end > lines.len()
            || region_start - 1 > region_end
        {
            return Err(Record::plain(
                "use_anchor",
                format!("component `{}`: use-run out of range", comp.field),
            ));
        }
        // Current run uses (exact content, terminators stripped for
        // the set comparison); every non-blank region line must open
        // a `use`, or the region is malformed.
        let mut current: BTreeSet<String> = BTreeSet::new();
        for number in region_start..=region_end {
            let line = &lines[number - 1];
            let content = line.strip_suffix('\n').unwrap_or(line);
            let content = content.strip_suffix('\r').unwrap_or(content);
            if content.is_empty() {
                continue;
            }
            if !lex.line_opens_use(&text, number) {
                return Err(Record::plain(
                    "use_anchor",
                    format!(
                        "component `{}`: non-use line inside the use-run",
                        comp.field
                    ),
                ));
            }
            current.insert(content.to_string());
        }
        if current.contains(use_line) {
            return Ok(false);
        }
        current.insert(use_line.to_string());
        let rebuilt = chunk_run_text(&current.into_iter().collect::<Vec<_>>());
        lines.splice(region_start - 1..region_end, rebuilt);
        self.write(&comp.owner_file, &lines.concat())
            .map_err(|error| Record::plain("io_error", format!("cannot write owner: {error}")))?;
        Ok(true)
    }
}
